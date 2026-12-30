#define _GNU_SOURCE
#include "index.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <err.h>

#define MAX_KEYS 4096
#define MAX_CLIENTS 32

static char *join(const char *dir, const char *name) {
    char *s;
    if (asprintf(&s, "%s/%s", dir, name) < 0) err(1, "asprintf");
    return s;
}

static void make_dirs(char *path) {
    if (*path != '/') errx(1, "State directory must be an absolute path");
    for (char *p = path + 1; ; p++) {
        if (*p && *p != '/') continue;
        char ch = *p;
        *p = 0;
        if (mkdir(path, 0700) && errno != EEXIST) err(1, "%s", path);
        *p = ch;
        if (!ch) return;
    }
}

static void check_private(const char *dir) {
    struct stat st;
    if (lstat(dir, &st) < 0) err(1, "%s", dir);
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077))
        errx(1, "Expected a private directory owned by this user at %s", dir);
}

// One packet per listing, with an eight-byte version tag followed by
// native uint64_t pairs (device, inode). Reply in exactly the same order.
static void respond(int fd, struct index_state *index) {
    uint64_t packet[1 + 2 * MAX_KEYS];
    ssize_t len = recv(fd, packet, sizeof(packet), MSG_TRUNC);
    if (len < 24 || (size_t)len > sizeof(packet) || (len - 8) % 16 ||
        memcmp(packet, "SIZED001", 8)) return;
    size_t count = ((size_t)len - 8) / 16;
    for (size_t i = 0; i < count; i++) {
        uint64_t dev = packet[1 + i * 2], ino = packet[2 + i * 2];
        if (!index_size(index, dev, ino, &packet[1 + i])) return;
    }
    // A new change during the lookup invalidates the whole response.
    struct pollfd watch = {index_fd(index), POLLIN, 0};
    if (poll(&watch, 1, 0) == 0)
        send(fd, packet, 8 + count * 8, MSG_NOSIGNAL);
}

static int serve(int listener, int stop, struct index_state *index) {
    struct pollfd fds[MAX_CLIENTS + 3] = {
        {index_fd(index), POLLIN, 0}, {listener, POLLIN, 0}, {stop, POLLIN, 0}
    };
    size_t n = 3;
    for (;;) {
        // Only use a timeout when a client has connected without sending.
        int ready = poll(fds, n, n == 3 ? -1 : 100);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) err(1, "poll");
        if (fds[2].revents || (fds[0].revents && index_update(index) < 0)) {
            for (size_t i = 3; i < n; i++) close(fds[i].fd);
            return fds[2].revents ? 0 : -1;
        }
        for (size_t i = n; i-- > 3; ) {
            if (ready && !fds[i].revents) continue;
            if (fds[i].revents & POLLIN) respond(fds[i].fd, index);
            close(fds[i].fd);
            fds[i] = fds[--n];
        }
        if (fds[1].revents & POLLIN) {
            int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (fd < 0) {
                if (errno == EINTR || errno == EAGAIN) continue;
                err(1, "accept");
            }
            struct ucred peer;
            socklen_t size = sizeof(peer);
            if (n == MAX_CLIENTS + 3 || getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size)
                || peer.uid != geteuid()) {
                close(fd);
            } else {
                fds[n++] = (struct pollfd){fd, POLLIN, 0};
            }
        }
    }
}

int main(int argc, char **argv) {
    const char *home = getenv("HOME");
    const char *runtime = getenv("XDG_RUNTIME_DIR");
    const char *state_home = getenv("XDG_STATE_HOME");
    if (argc > 2 || (argc == 2 && argv[1][0] == '-')) {
        fprintf(stderr, "Usage: sized [directory] (defaults to HOME)\n");
        return argc == 2 && !strcmp(argv[1], "--help") ? 0 : 2;
    }
    if (!home || !*home || !runtime || runtime[0] != '/')
        errx(1, "Set HOME and XDG_RUNTIME_DIR before starting sized");
    char *root = realpath(argc == 2 ? argv[1] : home, NULL);
    if (!root) err(1, "resolve watched directory");
    umask(0077);
    check_private(runtime);
    char *state = state_home && state_home[0] == '/' ?
                  join(state_home, "sized") : join(home, ".local/state/sized");
    make_dirs(state);
    check_private(state);
    char *file = join(state, "sizes.db");
    char *lock = join(runtime, "sized.lock");
    int lockfd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lockfd < 0 || flock(lockfd, LOCK_EX | LOCK_NB)) err(1, "cannot lock %s", lock);
    free(lock);
    char *db_lock = join(state, "writer.lock");
    int writer = open(db_lock, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (writer < 0 || flock(writer, LOCK_EX | LOCK_NB)) err(1, "cannot lock %s", db_lock);
    free(db_lock);

    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    int len = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/sized.sock", runtime);
    if (len < 0 || (size_t)len >= sizeof(addr.sun_path)) errx(1, "socket path too long");
    struct stat old;
    if (!lstat(addr.sun_path, &old)) {
        if (!S_ISSOCK(old.st_mode) || old.st_uid != geteuid())
            errx(1, "refusing to replace %s", addr.sun_path);
        if (unlink(addr.sun_path)) err(1, "unlink stale socket");
    }

    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    if (sigprocmask(SIG_BLOCK, &mask, NULL)) err(1, "sigprocmask");
    int stop = signalfd(-1, &mask, SFD_CLOEXEC);
    if (stop < 0) err(1, "signalfd");
    struct pollfd done = {stop, POLLIN, 0};
    while (poll(&done, 1, 0) == 0) {
        fprintf(stderr, "Syncing %s into %s\n", root, file);
        struct index_state *index = index_open(file, root, state);
        int status = index_sync(index);
        if (!status && poll(&done, 1, 0) == 0) {
            int listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) ||
                listen(listener, MAX_CLIENTS)) err(1, "listen on %s", addr.sun_path);
            fprintf(stderr, "Ready on %s\n", addr.sun_path);
            status = serve(listener, stop, index);
            close(listener);
            unlink(addr.sun_path);
        }
        index_close(index);
        if (!status) break;
        warnx("Lost watch coverage, resynchronizing");
        if (poll(&done, 1, 1000) != 0) break;
    }
    close(stop);
    close(writer);
    close(lockfd);
    free(file);
    free(state);
    free(root);
    return 0;
}
