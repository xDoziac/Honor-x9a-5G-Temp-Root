// rmo_ksu_client.c — the client half of the 'K' proxy request, linked into the pieces that
// run without root: the managers' JNI glue and the preload inside ksud.
//
// Request:  'K' u32 flavor u32 op u32 cap u32 len u8 arg[len]
// Answer:   i32 ret  u32 out_len  u8 arg[out_len]      (ret is 0 or up, or -errno)

#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "rmo_ksu.h"

static socklen_t address_of(struct sockaddr_un *address) {
    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    size_t length = strlen(RMO_SOCKET_NAME);
    address->sun_path[0] = '\0';
    memcpy(address->sun_path + 1, RMO_SOCKET_NAME, length);
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + length);
}

/* Abstract sockets carry no permissions, so the daemon is reachable from any app; the
 * decision who gets an answer is the daemon's (it looks at the caller's credentials). */
static int connect_daemon(int timeout_ms) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;

    struct sockaddr_un address;
    if (connect(fd, (struct sockaddr *)&address, address_of(&address)) < 0) {
        if (errno != EINPROGRESS) {
            int error = errno;
            close(fd);
            errno = error;
            return -1;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLOUT | POLLERR | POLLHUP };
        int rc;
        do { rc = poll(&pfd, 1, timeout_ms); } while (rc < 0 && errno == EINTR);
        int error = rc <= 0 ? (rc == 0 ? ETIMEDOUT : errno) : 0;
        socklen_t size = sizeof(int);
        if (!error && getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) < 0) error = errno;
        if (error) {
            close(fd);
            errno = error;
            return -1;
        }
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    return fd;
}

static int fill(int fd, void *buffer, size_t length) {
    unsigned char *p = buffer;
    while (length) {
        ssize_t n = read(fd, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n;
        length -= (size_t)n;
    }
    return 0;
}

static int flush(int fd, const void *buffer, size_t length) {
    const unsigned char *p = buffer;
    while (length) {
        ssize_t n = write(fd, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n;
        length -= (size_t)n;
    }
    return 0;
}

static uint32_t get32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put32(unsigned char *p, uint32_t value) {
    for (int i = 0; i < 4; i++) p[i] = (unsigned char)(value >> (8 * i));
}

int rmo_daemon_answers(int timeout_ms) {
    int fd = connect_daemon(timeout_ms);
    if (fd < 0) return 0;
    const char request = 'H';
    char answer = 0;
    int rc = flush(fd, &request, 1);
    if (rc == 0) rc = fill(fd, &answer, 1);
    close(fd);
    return rc == 0 && answer == 'R';
}

int rmo_ksu_ioctl(uint32_t op, void *arg, uint32_t len, uint32_t cap, uint32_t flavor) {
    if (len > RMO_KSU_ARG_MAX || cap > RMO_KSU_ARG_MAX) {
        errno = E2BIG;
        return -1;
    }
    int fd = connect_daemon(2000);
    if (fd < 0) {
        errno = ENODEV;    /* no daemon: as far as the caller knows, no KernelSU */
        return -1;
    }

    unsigned char header[17];
    header[0] = RMO_MODE_KSU_IOCTL;
    put32(header + 1, flavor);
    put32(header + 5, op);
    put32(header + 9, cap);
    put32(header + 13, len);
    int rc = flush(fd, header, sizeof(header));
    if (rc == 0 && len) rc = flush(fd, arg, len);

    unsigned char answer[8];
    if (rc == 0) rc = fill(fd, answer, sizeof(answer));
    int32_t ret = -EIO;
    uint32_t out_len = 0;
    if (rc == 0) {
        memcpy(&ret, answer, sizeof(ret));
        out_len = get32(answer + 4);
        if (out_len > cap) rc = -1;
        else if (out_len) rc = fill(fd, arg, out_len);
    }
    close(fd);
    if (rc != 0) {
        errno = EIO;
        return -1;
    }
    if (ret < 0) {
        errno = -ret;
        return -1;
    }
    return ret;
}
