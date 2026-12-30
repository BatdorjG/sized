#define _GNU_SOURCE
#include "index.h"
#include <dirent.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

typedef sqlite3_int64 Id;

enum kind { DIRECTORY = 1, FILE_NODE, SYMLINK, OTHER };
enum { BUCKETS = 32768, MAX_PENDING = 65536 };

// Only directories stay resident. Files and the reverse index of hard links
// live in SQLite. Directory IDs and watch descriptors last for one watch session.
struct directory {
    Id id, bytes;
    dev_t dev;
    ino_t ino;
    int wd, missing;
    bool dirty, removed, inaccessible;
    uint64_t mark;
    struct directory *parent, *by_id, *by_watch, *changed;
    char name[];
};

struct change {
    struct change *next, *collision;
    int wd;
    char name[];
};

struct node {
    Id id, bytes;
    int kind;
};

enum query {
    FIND_INODE, FIND_NAME, ADD_NODE, ADD_NAME, SET_BYTES, PARENTS,
    REMOVE_NAME, REMOVE_NODE, FIRST_CHILD, NQUERIES
};

static const char *const sql[NQUERIES] = {
    [FIND_INODE] = "SELECT id, size, type FROM nodes WHERE device=? AND inode=?",
    [FIND_NAME]  = "SELECT id, size, type FROM entries JOIN nodes ON id=child_id"
                   " WHERE parent_id=? AND name=?",
    [ADD_NODE]   = "INSERT INTO nodes(device,inode,type,size) VALUES(?,?,?,?)",
    [ADD_NAME]   = "INSERT INTO entries(parent_id,name,child_id) VALUES(?,?,?)",
    [SET_BYTES]  = "UPDATE nodes SET size=? WHERE id=?",
    [PARENTS]    = "SELECT DISTINCT parent_id FROM entries WHERE child_id=?",
    [REMOVE_NAME]= "DELETE FROM entries WHERE parent_id=? AND name=?",
    [REMOVE_NODE]= "DELETE FROM nodes WHERE id=?",
    [FIRST_CHILD]= "SELECT name FROM entries WHERE parent_id=? LIMIT 1"
};

struct index_state {
    sqlite3 *db;
    sqlite3_stmt *stmt[NQUERIES];
    int notify, rootfd;
    struct stat excluded;
    struct directory *root, *dirty;
    struct directory *ids[BUCKETS], *watches[BUCKETS];
    struct change *pending, *events[BUCKETS];
    unsigned queued, scanned;
    uint64_t mark;
    bool lost;
};

// Database errors stop the service. An incomplete transaction rolls back,
// and the client can always use its own scanner.
static void check(struct index_state *s, int rc) {
    if (rc != SQLITE_OK) errx(1, "sizes.db: %s", sqlite3_errmsg(s->db));
}

static void exec_sql(struct index_state *s, const char *text) {
    check(s, sqlite3_exec(s->db, text, NULL, NULL, NULL));
}

static void bind_id(sqlite3_stmt *q, int pos, Id id) {
    if (sqlite3_bind_int64(q, pos, id) != SQLITE_OK) errx(1, "bind integer");
}

static sqlite3_stmt *by_name(struct index_state *s, enum query type, Id parent, const char *name) {
    sqlite3_stmt *q = s->stmt[type];
    bind_id(q, 1, parent);
    check(s, sqlite3_bind_blob(q, 2, name, (int)strlen(name), SQLITE_TRANSIENT));
    return q;
}

static bool step(sqlite3_stmt *q) {
    int rc = sqlite3_step(q);
    if (rc == SQLITE_ROW) return true;
    if (rc != SQLITE_DONE) errx(1, "sizes.db: %s", sqlite3_errmsg(sqlite3_db_handle(q)));
    sqlite3_reset(q);
    return false;
}

static struct node result(sqlite3_stmt *q) {
    struct node node = {0};
    if (step(q)) {
        node.id = sqlite3_column_int64(q, 0);
        node.bytes = sqlite3_column_int64(q, 1);
        node.kind = sqlite3_column_int(q, 2);
        sqlite3_reset(q);
    }
    return node;
}

static struct node lookup(struct index_state *s, uint64_t dev, uint64_t ino) {
    sqlite3_stmt *q = s->stmt[FIND_INODE];
    bind_id(q, 1, (Id)dev);
    bind_id(q, 2, (Id)ino);
    return result(q);
}

static void set_bytes(struct index_state *s, Id id, Id bytes) {
    sqlite3_stmt *q = s->stmt[SET_BYTES];
    bind_id(q, 1, bytes);
    bind_id(q, 2, id);
    step(q);
}

static Id insert_node(struct index_state *s, const struct stat *st, int kind, Id bytes) {
    sqlite3_stmt *q = s->stmt[ADD_NODE];
    bind_id(q, 1, (Id)st->st_dev);
    bind_id(q, 2, (Id)st->st_ino);
    bind_id(q, 3, kind);
    bind_id(q, 4, bytes);
    step(q);
    return sqlite3_last_insert_rowid(s->db);
}

static void insert_name(struct index_state *s, Id parent, const char *name, Id id) {
    sqlite3_stmt *q = by_name(s, ADD_NAME, parent, name);
    bind_id(q, 3, id);
    step(q);
}

static struct directory *directory_id(struct index_state *s, Id id) {
    for (struct directory *d = s->ids[id % BUCKETS]; d; d = d->by_id)
        if (d->id == id && !d->removed) return d;
    return NULL;
}

static struct directory *watched(struct index_state *s, int wd) {
    if (wd < 0) return NULL;
    for (struct directory *d = s->watches[wd % BUCKETS]; d; d = d->by_watch)
        if (d->wd == wd && !d->removed) return d;
    return NULL;
}

static void dirty(struct index_state *s, struct directory *d) {
    if (d->dirty) return;
    d->dirty = true;
    d->changed = s->dirty;
    s->dirty = d;
}

static void flush_dirs(struct index_state *s) {
    while (s->dirty) {
        struct directory *d = s->dirty;
        s->dirty = d->changed;
        if (d->removed) {
            struct directory **p = &s->ids[d->id % BUCKETS];
            while (*p != d) p = &(*p)->by_id;
            *p = d->by_id;
            free(d);
        } else {
            set_bytes(s, d->id, d->missing ? -1 : d->bytes);
            d->dirty = false;
        }
    }
}

static void inaccessible(struct index_state *s, struct directory *d, bool value) {
    if (d->inaccessible == value) return;
    d->inaccessible = value;
    for (; d; d = d->parent) {
        d->missing += value ? 1 : -1;
        dirty(s, d);
    }
}

// A mark identifies the union of the ancestor chains of one file's names.
// This makes a shared inode count once at their common ancestors.
static void adjust(struct index_state *s, struct directory *d, Id delta) {
    for (; d && d->mark != s->mark; d = d->parent) {
        d->mark = s->mark;
        if (!delta) continue;
        if (__builtin_add_overflow(d->bytes, delta, &d->bytes) || d->bytes < 0)
            errx(1, "directory size out of range");
        dirty(s, d);
    }
}

static bool adjust_links(struct index_state *s, Id id, Id delta) {
    sqlite3_stmt *q = s->stmt[PARENTS];
    bind_id(q, 1, id);
    bool found = false;
    s->mark++;
    while (step(q)) {
        struct directory *d = directory_id(s, sqlite3_column_int64(q, 0));
        if (!d) errx(1, "missing parent in sizes.db");
        adjust(s, d, delta);
        found = true;
    }
    return found;
}

static void remove_entry(struct index_state *s, struct directory *parent, const char *name) {
    struct node old = result(by_name(s, FIND_NAME, parent->id, name));
    if (!old.id) return;
    if (old.kind == DIRECTORY) {
        struct directory *d = directory_id(s, old.id);
        if (!d) errx(1, "missing directory in sizes.db");
        if (d->wd >= 0) {
            struct directory **p = &s->watches[d->wd % BUCKETS];
            while (*p != d) p = &(*p)->by_watch;
            *p = d->by_watch;
            inotify_rm_watch(s->notify, d->wd);
        }
        // The directory may have already disappeared. Walk its stored names.
        for (;;) {
            sqlite3_stmt *q = s->stmt[FIRST_CHILD];
            bind_id(q, 1, d->id);
            if (!step(q)) break;
            char *child = strdup((const char *)sqlite3_column_text(q, 0));
            if (!child) err(1, "strdup");
            sqlite3_reset(q);
            remove_entry(s, d, child);
            free(child);
        }
        inaccessible(s, d, false);
        d->removed = true;
        dirty(s, d);
    }
    step(by_name(s, REMOVE_NAME, parent->id, name));
    if (old.kind != DIRECTORY) {
        bool remains = adjust_links(s, old.id, 0);
        adjust(s, parent, -old.bytes);
        if (remains) return;
    }
    bind_id(s->stmt[REMOVE_NODE], 1, old.id);
    step(s->stmt[REMOVE_NODE]);
}

static void queue_change(struct index_state *s, int wd, const char *name) {
    unsigned hash = (unsigned)wd;
    for (const unsigned char *p = (const unsigned char *)name; *p; ++p)
        hash = hash * 33 + *p;
    size_t b = hash % BUCKETS;
    for (struct change *c = s->events[b]; c; c = c->collision)
        if (c->wd == wd && !strcmp(c->name, name)) return;
    if (s->queued == MAX_PENDING) {
        s->lost = true;
        return;
    }
    struct change *c = malloc(sizeof(*c) + strlen(name) + 1);
    if (!c) err(1, "malloc");
    c->wd = wd;
    strcpy(c->name, name);
    c->next = s->pending;
    s->pending = c;
    c->collision = s->events[b];
    s->events[b] = c;
    s->queued++;
}

// Drain during long scans too. Keep names to recheck, never a count of events.
static void collect(struct index_state *s) {
    _Alignas(struct inotify_event) char buf[65536];
    for (int batch = 0; batch < 16 && !s->lost; batch++) {
        ssize_t n = read(s->notify, buf, sizeof(buf));
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
        if (n <= 0) err(1, "read inotify");
        for (ssize_t i = 0; i < n;) {
            struct inotify_event *e = (void *)(buf + i);
            i += (ssize_t)(sizeof(*e) + e->len);
            if (e->mask & IN_Q_OVERFLOW) {
                s->lost = true;
                return;
            }
            struct directory *d = watched(s, e->wd);
            if (!d) continue;
            if (e->len) {
                queue_change(s, e->wd, e->name);
            } else if (e->mask & (IN_IGNORED | IN_UNMOUNT | IN_DELETE_SELF |
                                  IN_MOVE_SELF | IN_ATTRIB)) {
                if (e->mask & (IN_IGNORED | IN_UNMOUNT | IN_DELETE_SELF))
                    inaccessible(s, d, true);
                if (d->parent) queue_change(s, d->parent->wd, d->name);
                else if (!(e->mask & IN_ATTRIB)) s->lost = true;
            }
        }
    }
}

static unsigned watch_mask(void) {
    return IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_CLOSE_WRITE |
           IN_MODIFY | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR | IN_EXCL_UNLINK;
}

static struct directory *add_directory(struct index_state *s, struct directory *parent,
                                       const char *name, const struct stat *st) {
    struct directory *d = calloc(1, sizeof(*d) + strlen(name) + 1);
    if (!d) err(1, "calloc");
    strcpy(d->name, name);
    d->id = insert_node(s, st, DIRECTORY, 0);
    d->wd = -1;
    d->dev = st->st_dev;
    d->ino = st->st_ino;
    d->parent = parent;
    d->by_id = s->ids[d->id % BUCKETS];
    s->ids[d->id % BUCKETS] = d;
    if (parent) insert_name(s, parent->id, name, d->id);
    return d;
}

static int reopen(struct index_state *s, struct directory *d);
static void refresh(struct index_state *s, struct directory *parent, int fd,
                    const char *name, bool initial);

static void scan(struct index_state *s, struct directory *d, int fd) {
    // The open descriptor pins the directory, including across renames.
    // Install the watch BEFORE reading any of its children.
    char alias[64];
    snprintf(alias, sizeof(alias), "/proc/self/fd/%d", fd);
    int wd = inotify_add_watch(s->notify, alias, watch_mask());
    if (wd < 0) {
        if (errno != EACCES) err(1, "inotify_add_watch (check max_user_watches)");
        inaccessible(s, d, true);
        close(fd);
        return;
    }
    d->wd = wd;
    d->by_watch = s->watches[wd % BUCKETS];
    s->watches[wd % BUCKETS] = d;
    DIR *dir = fdopendir(fd);
    if (!dir) err(1, "fdopendir");
    while (!s->lost) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            if (errno) inaccessible(s, d, true);
            break;
        }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        if ((++s->scanned % 512) == 0) collect(s);
        refresh(s, d, dirfd(dir), entry->d_name, true);
    }
    closedir(dir);
}

static void refresh(struct index_state *s, struct directory *parent, int fd,
                    const char *name, bool initial) {
    struct stat st;
    if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
        if (errno == ENOENT) {
            if (!initial) remove_entry(s, parent, name);
        } else {
            inaccessible(s, parent, true);
        }
        return;
    }
    // Never cross onto another device or index writes to our own database.
    // The excluded directory has no cache key, so a direct query misses.
    if (st.st_dev != s->root->dev ||
        (st.st_dev == s->excluded.st_dev && st.st_ino == s->excluded.st_ino)) {
        if (!initial) remove_entry(s, parent, name);
        return;
    }

    int kind = S_ISDIR(st.st_mode) ? DIRECTORY : S_ISREG(st.st_mode) ? FILE_NODE :
               S_ISLNK(st.st_mode) ? SYMLINK : OTHER;
    Id bytes = kind == FILE_NODE || kind == SYMLINK ? st.st_size : 0;
    // A rename can make a singly linked file visible at two points during
    // the walk. Recheck identity even on the first visit to a directory.
    struct node old = result(by_name(s, FIND_NAME, parent->id, name));
    struct node node = lookup(s, st.st_dev, st.st_ino);
    if (old.id && (old.id != node.id || old.kind != kind)) {
        remove_entry(s, parent, name);
        old.id = 0;
        node = lookup(s, st.st_dev, st.st_ino);
    }
    if (node.id && node.kind != kind) {
        // A removed inode was reused before we saw its old name disappear.
        s->lost = true;
        return;
    }

    if (kind == DIRECTORY) {
        if (old.id) {
            struct directory *d = directory_id(s, old.id);
            if (d && !d->inaccessible && !faccessat(fd, name, R_OK | X_OK, AT_EACCESS))
                return;
            remove_entry(s, parent, name);
            node.id = 0;
        }
        if (node.id) {
            // A directory moved within the tree. Reconcile just this subtree.
            struct directory *previous = directory_id(s, node.id);
            if (!previous || !previous->parent) {
                inaccessible(s, parent, true);
                return;
            }
            for (struct directory *p = parent; p; p = p->parent) {
                if (p == previous) {
                    inaccessible(s, parent, true);
                    return;
                }
            }
            struct stat other;
            int prevfd = reopen(s, previous->parent);
            bool alias = prevfd >= 0 &&
                !fstatat(prevfd, previous->name, &other, AT_SYMLINK_NOFOLLOW) &&
                other.st_dev == st.st_dev && other.st_ino == st.st_ino;
            if (prevfd >= 0) close(prevfd);
            if (alias) {
                inaccessible(s, parent, true);
                return;
            }
            remove_entry(s, previous->parent, previous->name);
        }
        struct directory *d = add_directory(s, parent, name, &st);
        int child = openat(fd, name, O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC);
        if (child < 0) {
            if (errno == ENOENT || errno == ENOTDIR || errno == ELOOP)
                queue_change(s, parent->wd, name);
            inaccessible(s, d, true);
            return;
        }
        struct stat actual;
        if (fstat(child, &actual) || actual.st_dev != st.st_dev || actual.st_ino != st.st_ino) {
            close(child);
            queue_change(s, parent->wd, name);
            inaccessible(s, d, true);
            return;
        }
        scan(s, d, child);
        return;
    }

    if (old.id && old.bytes == bytes) return;
    if (node.id) {
        // Mark all parents that already count this inode, even for a zero delta.
        adjust_links(s, node.id, bytes - node.bytes);
        if (node.bytes != bytes) set_bytes(s, node.id, bytes);
    } else {
        node.id = insert_node(s, &st, kind, bytes);
        s->mark++;
    }
    if (!old.id) {
        insert_name(s, parent->id, name, node.id);
        adjust(s, parent, bytes);
    }
}

// Avoid keeping one open file descriptor per watch. Reopen from the pinned
// root with O_NOFOLLOW and verify each directory is still the indexed one.
static int reopen(struct index_state *s, struct directory *d) {
    if (!d->parent) return dup(s->rootfd);
    int parent = reopen(s, d->parent);
    if (parent < 0) return -1;
    int fd = openat(parent, d->name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(parent);
    struct stat st;
    if (fd >= 0 && !fstat(fd, &st) && st.st_dev == d->dev && st.st_ino == d->ino) return fd;
    if (fd >= 0) close(fd);
    queue_change(s, d->parent->wd, d->name);
    return -1;
}

int index_update(struct index_state *s) {
    collect(s);
    while (!s->lost && s->pending) {
        struct change *batch = s->pending;
        s->pending = NULL;
        s->queued = 0;
        memset(s->events, 0, sizeof(s->events));
        exec_sql(s, "BEGIN IMMEDIATE");
        while (batch) {
            struct change *c = batch;
            batch = c->next;
            struct directory *d = watched(s, c->wd);
            if (d && !s->lost) {
                int fd = reopen(s, d);
                if (fd >= 0) {
                    refresh(s, d, fd, c->name, false);
                    close(fd);
                }
            }
            free(c);
        }
        flush_dirs(s);
        exec_sql(s, s->lost ? "ROLLBACK" : "COMMIT");
        collect(s);
    }
    return s->lost ? -1 : 0;
}

struct index_state *index_open(const char *file, const char *root, const char *state) {
    struct index_state *s = calloc(1, sizeof(*s));
    if (!s) err(1, "calloc");
    s->rootfd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (s->rootfd < 0) err(1, "open %s", root);
    if (stat(state, &s->excluded)) err(1, "stat %s", state);
    s->notify = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (s->notify < 0) err(1, "inotify_init1");
    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOFOLLOW;
    check(s, sqlite3_open_v2(file, &s->db, flags, NULL));
    sqlite3_busy_timeout(s->db, 1000);
    sqlite3_stmt *meta;
    check(s, sqlite3_prepare_v2(s->db, "SELECT application_id, (SELECT count(*) FROM sqlite_master)"
          " FROM pragma_application_id", -1, &meta, NULL));
    if (!step(meta) || (sqlite3_column_int(meta, 0) != 0x53495a44 &&
                       sqlite3_column_int(meta, 1) != 0))
        errx(1, "refusing to overwrite an unrelated SQLite database");
    sqlite3_finalize(meta);
    exec_sql(s, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;"
                "PRAGMA foreign_keys=ON; PRAGMA cache_size=-16384;"
                "PRAGMA application_id=0x53495a44;"
                "CREATE TABLE IF NOT EXISTS nodes("
                "id INTEGER PRIMARY KEY,device INTEGER NOT NULL,inode INTEGER NOT NULL,"
                "type INTEGER NOT NULL,size INTEGER NOT NULL,UNIQUE(device,inode));"
                "CREATE TABLE IF NOT EXISTS entries("
                "parent_id INTEGER NOT NULL REFERENCES nodes(id),name BLOB NOT NULL,"
                "child_id INTEGER NOT NULL REFERENCES nodes(id),"
                "PRIMARY KEY(parent_id,name)) WITHOUT ROWID;"
                "CREATE INDEX IF NOT EXISTS idx_child ON entries(child_id)");
    for (int i = 0; i < NQUERIES; i++)
        check(s, sqlite3_prepare_v2(s->db, sql[i], -1, &s->stmt[i], NULL));
    return s;
}

int index_sync(struct index_state *s) {
    struct stat st;
    if (fstat(s->rootfd, &st)) err(1, "stat root");
    if (st.st_dev == s->excluded.st_dev && st.st_ino == s->excluded.st_ino)
        errx(1, "watch root must differ from the database directory");

    // Replace the previous snapshot atomically. A crash before COMMIT leaves
    // the old snapshot intact, and no socket is published during this walk.
    exec_sql(s, "BEGIN IMMEDIATE; DELETE FROM entries; DELETE FROM nodes");
    s->root = add_directory(s, NULL, "", &st);
    int fd = dup(s->rootfd);
    if (fd < 0) err(1, "dup");
    scan(s, s->root, fd);
    collect(s);
    flush_dirs(s);
    exec_sql(s, s->lost ? "ROLLBACK" : "COMMIT");
    if (s->lost) return -1;
    return index_update(s);
}

int index_fd(struct index_state *s) {
    return s->notify;
}

int index_size(struct index_state *s, uint64_t dev, uint64_t ino, uint64_t *bytes) {
    struct node n = lookup(s, dev, ino);
    if (!n.id || n.kind != DIRECTORY || n.bytes < 0) return 0;
    *bytes = (uint64_t)n.bytes;
    return 1;
}

void index_close(struct index_state *s) {
    close(s->notify);
    close(s->rootfd);
    for (int i = 0; i < NQUERIES; i++) sqlite3_finalize(s->stmt[i]);
    sqlite3_close(s->db);
    for (size_t i = 0; i < BUCKETS; i++) {
        while (s->ids[i]) {
            struct directory *d = s->ids[i];
            s->ids[i] = d->by_id;
            free(d);
        }
    }
    while (s->pending) {
        struct change *c = s->pending;
        s->pending = c->next;
        free(c);
    }
    free(s);
}
