// Test double for hosts that deny AF_UNIX bind. Only linked into test builds.
// Two inherited pipes carry small, atomic messages in place of SOCK_SEQPACKET.
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static int receive_fd(void) { return atoi(getenv("TEST_READ_FD")); }
static int send_fd(void) { return atoi(getenv("TEST_WRITE_FD")); }

int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t size) {
    (void)addr;
    (void)size;
    return dup2(receive_fd(), fd) < 0 ? -1 : 0;
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t size) {
    return __wrap_bind(fd, addr, size);
}

int __wrap_listen(int fd, int backlog) {
    (void)fd;
    (void)backlog;
    return 0;
}

int __wrap_accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags) {
    (void)addr;
    (void)len;
    (void)flags;
    struct pollfd p = {fd, POLLIN, 0};
    if (poll(&p, 1, 0) == 1 && (p.revents & POLLIN)) return dup(fd);
    errno = EAGAIN;
    return -1;
}

int __wrap_getsockopt(int fd, int level, int key, void *val, socklen_t *len) {
    (void)fd;
    (void)level;
    (void)key;
    (void)len;
    ((struct ucred *)val)->uid = geteuid();
    return 0;
}

ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags) {
    (void)fd;
    (void)flags;
    return write(send_fd(), buf, len);
}

ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags) {
    (void)flags;
    return read(fd, buf, len);
}
