// kshim.c — preloaded into the real ksud by the su daemon, which runs it as root on a
// manager's behalf.
//
// ksud expects a KernelSU kernel: a driver fd whose link reads "anon_inode:[ksu_driver]",
// and ioctls on that fd. Here the fd is any descriptor of ours (ksud only ever looks at its
// link) and each ioctl is carried to the daemon. A preloaded definition is the one every
// symbol lookup finds first, so interposition is all it takes: no code is patched.
//
// Anything else that happens to start with this library preloaded is left alone and has
// the preload removed for its own children.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "rmo_ksu.h"

#define DRIVER_LINK     "anon_inode:[ksu_driver]"

static int driver_fd = -1;
static char driver_path[48];
static uint32_t flavor = RMO_KSU_FLAVOR_UPSTREAM;

__attribute__((constructor)) static void kshim_start(void) {
    char exe[PATH_MAX];
    ssize_t length = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (length <= 0) return;
    exe[length] = '\0';
    const char *base = strrchr(exe, '/');
    base = base ? base + 1 : exe;

    /* ksud itself only: it is the one process that makes KernelSU calls. */
    if (strcmp(base, "libksud.so") != 0 && strcmp(base, "ksud") != 0) {
        unsetenv("LD_PRELOAD");
        return;
    }
    const char *named = getenv("RMO_KSU_FLAVOR");
    if (named) flavor = (uint32_t)strtoul(named, NULL, 10);

    driver_fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (driver_fd >= 0) snprintf(driver_path, sizeof(driver_path), "/proc/self/fd/%d", driver_fd);
    /* The root shell ksud goes on to start must not be preloaded. */
    unsetenv("LD_PRELOAD");
    unsetenv("RMO_KSU_FLAVOR");
}

static ssize_t driver_link(char *buffer, size_t size) {
    size_t length = sizeof(DRIVER_LINK) - 1;
    if (size < length) length = size;
    memcpy(buffer, DRIVER_LINK, length);
    return (ssize_t)length;
}

__attribute__((visibility("default")))
ssize_t readlinkat(int dirfd, const char *path, char *buffer, size_t size) {
    if (driver_fd >= 0 && dirfd == AT_FDCWD && path && strcmp(path, driver_path) == 0) {
        return driver_link(buffer, size);
    }
    return syscall(SYS_readlinkat, dirfd, path, buffer, size);
}

__attribute__((visibility("default")))
ssize_t readlink(const char *path, char *buffer, size_t size) {
    return readlinkat(AT_FDCWD, path, buffer, size);
}

/* How much each ioctl reads and may write back, taken from the UAPI structs. [cap] is what
 * the caller's buffer can take; it is larger than what came in only for the list calls,
 * where the header says how many entries were reserved. */
static int emulate(uint32_t op, void *arg) {
    uint8_t payload[RMO_KSU_ARG_MAX];
    void *buffer = arg;
    uint32_t len = 0, cap = 0;

    switch (op) {
        case KSU_IOCTL_GRANT_ROOT:
        case KSU_IOCTL_SET_INIT_PGRP:
        case KSU_IOCTL_DISABLE_ESCAPE_TO_ROOT:
            break;

        case KSU_IOCTL_GET_INFO:
            len = cap = (uint32_t)sizeof(struct ksu_get_info_cmd);
            break;

        case KSU_IOCTL_GET_INFO_LEGACY:
            len = cap = 12;
            break;

        case KSU_IOCTL_REPORT_EVENT:
        case KSU_IOCTL_GET_MANAGER_APPID:
        case KSU_IOCTL_GET_SULOG_FD:
            len = cap = 4;
            break;

        case KSU_IOCTL_CHECK_SAFEMODE:
        case KSU_IOCTL_GET_KERNEL_PATCH_IMPLEMENT:
            len = cap = 1;
            break;

        case KSU_IOCTL_UID_GRANTED_ROOT:
        case KSU_IOCTL_UID_SHOULD_UMOUNT:
        case KSU_IOCTL_NUKE_EXT4_SYSFS:
        case KSU_IOCTL_GET_WRAPPER_FD:
            len = cap = 8;
            break;

        case KSU_IOCTL_ADD_TRY_UMOUNT:
            len = cap = 16;
            break;

        case KSU_IOCTL_GET_APP_PROFILE:
        case KSU_IOCTL_SET_APP_PROFILE:
            len = cap = (uint32_t)sizeof(struct ksu_app_profile);
            break;

        case KSU_IOCTL_GET_FEATURE:
            len = cap = (uint32_t)sizeof(struct ksu_get_feature_cmd);
            break;

        case KSU_IOCTL_SET_FEATURE:
            len = cap = (uint32_t)sizeof(struct ksu_set_feature_cmd);
            break;

        case KSU_IOCTL_MANAGE_MARK:
            len = cap = (uint32_t)sizeof(struct ksu_manage_mark_cmd);
            break;

        case KSU_IOCTL_GET_FULL_VERSION:
            len = cap = 255;
            break;

        case KSU_IOCTL_HOOK_TYPE:
            len = cap = 32;
            break;

        case KSU_IOCTL_DYNAMIC_MANAGER:
            /* __u8 operation; unsigned int size; __u8 hash[64] */
            len = cap = 72;
            break;

        case KSU_IOCTL_NEW_GET_ALLOW_LIST:
        case KSU_IOCTL_NEW_GET_DENY_LIST:
        case KSU_IOCTL_GET_MANAGERS: {
            if (!arg) {
                errno = EFAULT;
                return -1;
            }
            uint32_t entry = op == KSU_IOCTL_GET_MANAGERS ? 5u : 4u;
            uint32_t reserved = (uint32_t)((const uint8_t *)arg)[0] | ((uint32_t)((const uint8_t *)arg)[1] << 8);
            cap = 4 + entry * reserved;
            if (cap > RMO_KSU_ARG_MAX) cap = RMO_KSU_ARG_MAX;
            len = 4;
            break;
        }

        case KSU_IOCTL_SET_SEPOLICY: {
            /* { __u64 data_len; __u64 data; }: the payload is what travels */
            struct {
                uint64_t data_len;
                uint64_t data;
            } command;
            if (!arg) {
                errno = EFAULT;
                return -1;
            }
            memcpy(&command, arg, sizeof(command));
            len = command.data_len > RMO_KSU_ARG_MAX ? RMO_KSU_ARG_MAX : (uint32_t)command.data_len;
            if (len) memcpy(payload, (const void *)(uintptr_t)command.data, len);
            buffer = payload;
            cap = 0;
            break;
        }

        default:
            errno = ENOTTY;
            return -1;
    }

    if (!buffer && len) {
        errno = EFAULT;
        return -1;
    }
    return rmo_ksu_ioctl(op, buffer, len, cap, flavor);
}

/* Bionic's ioctl is variadic and this one has to be too. KernelSU's are the only requests
 * answered here, and only on the driver fd; everything else goes to the kernel. */
__attribute__((visibility("default")))
int ioctl(int fd, int request, ...) {
    va_list arguments;
    va_start(arguments, request);
    void *arg = va_arg(arguments, void *);
    va_end(arguments);

    if (driver_fd < 0 || fd != driver_fd || _IOC_TYPE((unsigned int)request) != 'K') {
        return (int)syscall(SYS_ioctl, fd, request, arg);
    }
    return emulate((uint32_t)request, arg);
}
