// rmo_su.c — userspace su for a RAM-only root that comes from an init-context worker.
// Adapted from the GhostLock Xperia port's su_runtime.c ('H' hello, 'I' interactive).
//
// One binary, the role comes from argv:
//   rmo_su                       root shell (interactive on a terminal, otherwise reads stdin)
//   rmo_su -c "cmd"              run one command as root (its exit code becomes ours)
//   su [options] [user [cmd..]]  the same, with the command line apps expect of su; the
//                                options and their meaning are the ones of KernelSU's ksud
//   libksud.so <args>            overlaid on a KernelSU manager's ksud: run the real one as root
//   rmo_su prop NAME VALUE       set a property from the daemon's own label
//   rmo_su --allow UID           let an app uid use root; --deny UID removes it again
//   rmo_su ping                  exit 0 when the daemon answers
//   rmo_su daemon                the daemon itself; chain.sh starts it as root, once per boot
//
// The daemon is a descendant of the worker's shell, so it holds init's uid 0 and label. It
// pins that label before anything else: userspace SELinux checks (property_service above
// all) look at the caller's label, and the stock policy refuses "toolbox" where it allows
// "init". The kernel is permissive, so the checks that matter are the userspace ones.
//
// What the daemon starts for its clients takes the shell label instead (uid 0 under
// u:r:shell:s0, as `adb root` runs on a userdebug build): servicemanager only hands out a
// service to a caller whose label may find it, and init's may not find any.
//
// It is also where the KernelSU state lives (rmo_ksu_core.c): who may use root is answered
// from the managers' own allowlist, and the managers reach it through the 'K' and 'R' modes.
//
// Every connection is served by its own forked child, so one long-lived root process does
// not block the next client.
//
// A root command's output is the client's the moment it is written. The socket carries stdin
// and stdout and nothing else: the command's stderr and its exit status each travel on a
// descriptor the daemon hands over before anything runs. Nothing on the socket is ever held
// back, so a reader that keeps the connection open still gets every line as it comes (libsu's
// shell check waits for one; holding eight bytes back until end of file made it time out).

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "rmo_ksu.h"

extern char **environ;

#define SOCKET_NAME     RMO_SOCKET_NAME
#define STATE_DIR       "/data/adb/rmo_nx1"
/* The shims run as root inside su shells, so they call a copy of this binary that no one
 * but root can replace (the staged one sits in a shell-writable directory). */
#define STATE_BIN       STATE_DIR "/rmo_su"
#define SHIM_DIR        STATE_DIR "/bin"
/* What applies what ksud staged for the modules, once a module command is done (ksu_install.sh
 * stages it). */
#define MODULE_ACTIVATOR SHIM_DIR "/rmo_mod.sh"
#define KSU_SHIM        STATE_DIR "/libkshim.so"
#define INIT_CONTEXT    "u:r:init:s0"
#define SHELL_CONTEXT   "u:r:shell:s0"
#define SHELL_UID       2000
#define MAX_TEXT        (1024 * 1024)
#define MAX_PATH_TEXT   4096
#define MAX_ARGUMENTS   4096
#define REQUEST_TIMEOUT_MS 5000
#define SYSTEM_PATH     "/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:" \
                        "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin"
#define DEFAULT_SHELL   "/system/bin/sh"
/* Only used when zygote's environment cannot be read; the same list chain.sh falls back to. */
#define DEFAULT_BOOTCLASSPATH \
    "/apex/com.android.art/javalib/core-oj.jar:/apex/com.android.art/javalib/core-libart.jar:" \
    "/apex/com.android.art/javalib/okhttp.jar:/apex/com.android.art/javalib/bouncyycastle.jar:" \
    "/apex/com.android.art/javalib/apache-xml.jar:/system/framework/framework.jar:" \
    "/system/framework/framework-graphics.jar:/system/framework/ext.jar:" \
    "/system/framework/telephony-common.jar:/system/framework/voip-common.jar:" \
    "/system/framework/ims-common.jar:/system/framework/framework-magic.jar:" \
    "/system/framework/hnTelephony-common.jar:/system/framework/hnIms-common.jar:" \
    "/system/framework/com.hihonor.nfc.jar:/system/framework/org.ifaa.android.manager.jar:" \
    "/system/framework/hwperf.jar:/system/framework/hncustmagic.jar:" \
    "/system/framework/hncustframework.jar:/system/framework/servicehost.jar:" \
    "/system/framework/hwcustIms-common.jar:/system/framework/hwcustTelephony-common.jar:" \
    "/system/framework/hwIAwareAL.jar:/apex/com.android.i18n/javalib/core-icu4j.jar:" \
    "/apex/com.android.adservices/javalib/framework-adservices.jar:" \
    "/apex/com.android.adservices/javalib/framework-sdksandbox.jar:" \
    "/apex/com.android.appsearch/javalib/framework-appsearch.jar:" \
    "/apex/com.android.btservices/javalib/framework-bluetooth.jar:" \
    "/apex/com.android.conscrypt/javalib/conscrypt.jar:" \
    "/apex/com.android.ipsec/javalib/android.net.ipsec.ike.jar:" \
    "/apex/com.android.media/javalib/updatable-media.jar:" \
    "/apex/com.android.mediaprovider/javalib/framework-mediaprovider.jar:" \
    "/apex/com.android.mediaprovider/javalib/framework-pdf.jar:" \
    "/apex/com.android.mediaprovider/javalib/framework-photopicker.jar:" \
    "/apex/com.android.ondevicepersonalization/javalib/framework-ondevicepersonalization.jar:" \
    "/apex/com.android.os.statsd/javalib/framework-statsd.jar:" \
    "/apex/com.android.permission/javalib/framework-permission.jar:" \
    "/apex/com.android.permission/javalib/framework-permission-s.jar:" \
    "/apex/com.android.scheduling/javalib/framework-scheduling.jar:" \
    "/apex/com.android.sdkext/javalib/framework-sdkextensions.jar:" \
    "/apex/com.android.tethering/javalib/framework-connectivity.jar:" \
    "/apex/com.android.tethering/javalib/framework-connectivity-t.jar:" \
    "/apex/com.android.tethering/javalib/framework-tethering.jar:" \
    "/apex/com.android.uwb/javalib/framework-uwb.jar:" \
    "/apex/com.android.wifi/javalib/framework-wifi.jar:" \
    "/com.hihonor.hnextservices/javalib/framework-hnextservices.jar"

/* What the su command line reports when it is asked. */
#define SU_VERSION_TEXT     "32680-5:KernelSU"
#define SU_VERSION_CODE     "32680"

/* Status words: 8 bytes, little-endian. 0..255 is an exit code. */
#define EXIT_SIGNALLED  0x1000ULL   /* + signal number */
#define EXIT_REFUSED    0x3000ULL   /* the caller is not on the allowlist */

static int write_all(int fd, const void *buffer, size_t length) {
    const unsigned char *p = buffer;
    while (length) {
        ssize_t n = write(fd, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            if (n == 0) errno = EIO;
            return -1;
        }
        p += n;
        length -= (size_t)n;
    }
    return 0;
}

static int read_exact(int fd, void *buffer, size_t length) {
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

static uint32_t get32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int write_word(int fd, uint64_t word) {
    unsigned char bytes[8];
    for (int i = 0; i < 8; i++) bytes[i] = (unsigned char)(word >> (8 * i));
    return write_all(fd, bytes, sizeof(bytes));
}

/* Reads the daemon's 8-byte answer; -1 when the connection ended without one. */
static long long read_word(int fd) {
    unsigned char bytes[8];
    if (read_exact(fd, bytes, sizeof(bytes)) < 0) return -1;
    uint64_t word = 0;
    for (int i = 7; i >= 0; i--) word = (word << 8) | bytes[i];
    return (long long)word;
}

static void say_refused(void) {
    static const char message[] = "su: permission denied\n";
    (void)write_all(STDERR_FILENO, message, sizeof(message) - 1);
}

/* One byte that travels with the descriptors, so a peer that does not expect them (an older
 * copy on the other end) cannot mistake what it got for the answer to its request. */
#define CHANNELS_TAG '\x01'

/* Room for the two descriptors of a request; nothing ever sends more. */
union control_buffer {
    struct cmsghdr header;
    char bytes[CMSG_SPACE(sizeof(int) * 2)];
};

/* Hands [count] descriptors to the peer over the socket, in one message whose only byte
 * is [tag]. */
static int send_descriptors(int fd, char tag, const int *descriptors, int count) {
    struct iovec vector = { .iov_base = &tag, .iov_len = 1 };
    union control_buffer control;
    memset(&control, 0, sizeof(control));
    struct msghdr message;
    memset(&message, 0, sizeof(message));
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    message.msg_control = control.bytes;
    message.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)count);
    struct cmsghdr *part = CMSG_FIRSTHDR(&message);
    part->cmsg_level = SOL_SOCKET;
    part->cmsg_type = SCM_RIGHTS;
    part->cmsg_len = CMSG_LEN(sizeof(int) * (size_t)count);
    memcpy(CMSG_DATA(part), descriptors, sizeof(int) * (size_t)count);
    ssize_t n;
    do { n = sendmsg(fd, &message, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
    return n == 1 ? 0 : -1;
}

/* The first read on a socket that starts with descriptors has to be this one: a plain read
 * drops them. Takes up to [count] of them into [descriptors] (closed on exec; -1 for each
 * one that did not come) and returns their number. */
static int receive_descriptors(int fd, int *descriptors, int count) {
    unsigned char tag;
    struct iovec vector = { .iov_base = &tag, .iov_len = 1 };
    union control_buffer control;
    memset(&control, 0, sizeof(control));
    struct msghdr message;
    memset(&message, 0, sizeof(message));
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    message.msg_control = control.bytes;
    message.msg_controllen = sizeof(control.bytes);

    int received = 0;
    for (int i = 0; i < count; i++) descriptors[i] = -1;
    ssize_t n;
    do { n = recvmsg(fd, &message, MSG_CMSG_CLOEXEC); } while (n < 0 && errno == EINTR);
    if (n <= 0) return 0;

    for (struct cmsghdr *part = CMSG_FIRSTHDR(&message); part; part = CMSG_NXTHDR(&message, part)) {
        if (part->cmsg_level != SOL_SOCKET || part->cmsg_type != SCM_RIGHTS) continue;
        unsigned char *data = CMSG_DATA(part);
        unsigned char *end = (unsigned char *)part + part->cmsg_len;
        while (data + sizeof(int) <= end && received < count) {
            int passed;
            memcpy(&passed, data, sizeof(int));
            descriptors[received++] = passed;
            data += sizeof(int);
        }
    }
    return received;
}

static socklen_t make_socket_address(struct sockaddr_un *address) {
    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    size_t length = strlen(SOCKET_NAME);
    address->sun_path[0] = '\0';
    memcpy(address->sun_path + 1, SOCKET_NAME, length);
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + length);
}

static int create_server_socket(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    struct sockaddr_un address;
    socklen_t length = make_socket_address(&address);
    if (bind(fd, (struct sockaddr *)&address, length) < 0 ||
        listen(fd, 128) < 0) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    return fd;
}

/* Never block for long: a listener with a full accept queue (many clients probing at once)
 * would otherwise park the caller in connect() forever. */
static int connect_server(int timeout_ms) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;

    struct sockaddr_un address;
    socklen_t length = make_socket_address(&address);
    if (connect(fd, (struct sockaddr *)&address, length) < 0) {
        if (errno != EINPROGRESS) {
            int error = errno;
            close(fd);
            errno = error;
            return -1;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLOUT | POLLERR | POLLHUP };
        int rc;
        do { rc = poll(&pfd, 1, timeout_ms); } while (rc < 0 && errno == EINTR);
        if (rc <= 0) {
            int error = rc == 0 ? ETIMEDOUT : errno;
            close(fd);
            errno = error;
            return -1;
        }
        int error = 0;
        socklen_t error_length = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_length) < 0) {
            error = errno;
        }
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

static int probe_server(int timeout_ms) {
    int fd = connect_server(timeout_ms);
    if (fd < 0) return -1;

    const char request = 'H';
    char response = 0;
    int rc = write_all(fd, &request, sizeof(request));
    if (rc == 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN | POLLHUP | POLLERR };
        do { rc = poll(&pfd, 1, timeout_ms); } while (rc < 0 && errno == EINTR);
        if (rc > 0 && (pfd.revents & POLLIN)) {
            ssize_t n;
            do { n = read(fd, &response, sizeof(response)); }
            while (n < 0 && errno == EINTR);
            rc = n == 1 && response == 'R' ? 0 : -1;
        } else {
            rc = -1;
        }
    }
    close(fd);
    return rc;
}

static int wait_ready(int timeout_ms) {
    int remaining = timeout_ms > 0 ? timeout_ms : 0;
    for (;;) {
        int slice = remaining > 50 ? 50 : remaining;
        if (probe_server(slice) == 0) return 0;
        if (remaining == 0) return -1;
        usleep((useconds_t)slice * 1000);
        remaining -= slice;
    }
}

/* ---- daemon side ---------------------------------------------------------- */

/* uid 0, the shell and the installed KernelSU managers are always served; any other uid has
 * to be in the managers' allowlist. */
static int access_allowed(uid_t uid) {
    if (uid == 0 || uid == SHELL_UID) return 1;
    if (!ksu_uid_allowed(uid)) return 0;
    /* Apps go through "su"; the managers turn that off with their own su switch. */
    return ksu_su_for_apps_enabled();
}

/* One small /proc file, NUL-terminated; -1 when it cannot be read. */
static ssize_t read_small(const char *path, char *buffer, size_t size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n;
    do { n = read(fd, buffer, size); } while (n < 0 && errno == EINTR);
    close(fd);
    if (n < 0) return -1;
    buffer[n] = '\0';
    return n;
}

/* The process whose command line is exactly [name]. That first word is what app_process writes
 * for --nice-name and what `pidof` matches; /proc/<pid>/comm is "main" for zygote on this
 * device. With [parent] above 0, only a child of that process qualifies: a zygote child that
 * has not exec'd yet still carries zygote's command line. Returns 0 when there is none. */
static pid_t find_process(const char *name, pid_t parent) {
    DIR *processes = opendir("/proc");
    if (!processes) return 0;
    pid_t found = 0;
    struct dirent *entry;
    while (found == 0 && (entry = readdir(processes)) != NULL) {
        char *end = NULL;
        long pid = strtol(entry->d_name, &end, 10);
        if (!end || *end || pid <= 0) continue;
        char path[64], data[256];
        if (parent > 0) {
            snprintf(path, sizeof(path), "/proc/%ld/stat", pid);
            if (read_small(path, data, sizeof(data) - 1) <= 0) continue;
            const char *after = strrchr(data, ')');
            char state = 0;
            int ppid = 0;
            if (!after || sscanf(after + 1, " %c %d", &state, &ppid) != 2 || ppid != (int)parent) continue;
        }
        snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
        if (read_small(path, data, sizeof(data) - 1) <= 0 || strcmp(data, name) != 0) continue;
        found = (pid_t)pid;
    }
    closedir(processes);
    return found;
}

/* The worker's shell starts with an empty environment, and so does the daemon. app_process
 * (libsu root services, Shizuku) and the Android tools need what zygote was given, so
 * those keys are taken from there; the chain's defaults stand in when it cannot be read.
 * ANDROID_ART_ROOT, ANDROID_I18N_ROOT and ANDROID_TZDATA_ROOT are load-bearing: without
 * them a process whose classes.dex is not preopted (libsu's main.jar) dies while linking its
 * first framework classes, and app_process then exits 0 without a word. The preopted
 * /system/framework tools run regardless, which is why only the manager's root service
 * noticed. */
static void copy_framework_environment(void) {
    static const char *const keys[] = {
        "ANDROID_ROOT", "ANDROID_ASSETS", "ANDROID_DATA", "ANDROID_STORAGE", "ANDROID_ART_ROOT",
        "ANDROID_I18N_ROOT", "ANDROID_TZDATA_ROOT", "EXTERNAL_STORAGE", "ASEC_MOUNTPOINT",
        "DOWNLOAD_CACHE", "BOOTCLASSPATH", "DEX2OATBOOTCLASSPATH", "OEM_ROOT", "ODM_PRODUCT",
        "CUST_POLICY_DIRS", NULL,
    };

    /* The zygote every 64-bit app is forked from; system_server, its first child, stands in. */
    pid_t zygote = find_process("zygote64", 1);
    if (zygote <= 0) zygote = find_process("zygote", 1);
    if (zygote <= 0) zygote = find_process("system_server", 0);
    if (zygote > 0) {
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/environ", (int)zygote);
        size_t size = 0, capacity = 16384;
        char *data = malloc(capacity);
        if (data) {
            int fd = open(path, O_RDONLY | O_CLOEXEC);
            while (fd >= 0) {
                if (size + 4096 > capacity) {
                    char *grown = realloc(data, capacity * 2);
                    if (!grown) break;
                    data = grown;
                    capacity *= 2;
                }
                ssize_t n = read(fd, data + size, capacity - size - 1);
                if (n <= 0) break;
                size += (size_t)n;
            }
            if (fd >= 0) close(fd);
            data[size] = '\0';
            for (char *entry = data; entry < data + size; entry += strlen(entry) + 1) {
                char *value = strchr(entry, '=');
                if (!value) continue;
                *value++ = '\0';
                for (int i = 0; keys[i]; i++) {
                    if (strcmp(entry, keys[i]) == 0) (void)setenv(entry, value, 1);
                }
            }
            free(data);
        }
    }
    if (!getenv("BOOTCLASSPATH")) (void)setenv("BOOTCLASSPATH", DEFAULT_BOOTCLASSPATH, 1);
    (void)setenv("ANDROID_DATA", "/data", 0);
    (void)setenv("ANDROID_ROOT", "/system", 0);
    (void)setenv("EXTERNAL_STORAGE", "/sdcard", 0);
    (void)setenv("TMPDIR", "/data/local/tmp", 0);
    /* Nothing was read: the APEXes are where their names say on every device that has them. */
    (void)setenv("ANDROID_ART_ROOT", "/apex/com.android.art", 0);
    (void)setenv("ANDROID_I18N_ROOT", "/apex/com.android.i18n", 0);
    (void)setenv("ANDROID_TZDATA_ROOT", "/apex/com.android.tzdata", 0);
}

static void set_shell_environment(void) {
    (void)setenv("SHELL", DEFAULT_SHELL, 1);
    (void)setenv("USER", "root", 1);
    (void)setenv("LOGNAME", "root", 1);
    (void)setenv("HOME", "/data/local/tmp", 1);
    /* The shim directory first: its setprop goes through the daemon. */
    (void)setenv("PATH", SHIM_DIR ":" SYSTEM_PATH, 1);
    (void)setenv("PS1", "# ", 1);
}

/* Copies this binary next to the allowlist, root-only, and writes the setprop shim.
 * property_service judges the caller's label: the daemon (init) is believed, the children
 * of a su shell (toolbox) are refused for ctl.* and most system properties. */
static void install_shims(void) {
    static const char setprop[] =
        "#!/system/bin/sh\n"
        "# written by the rmo_nx1 su daemon\n"
        STATE_BIN " prop \"$1\" \"$2\" && exit 0\n"
        "exec /system/bin/setprop \"$@\"\n";
    (void)mkdir(STATE_DIR, 0700);
    (void)mkdir(SHIM_DIR, 0700);

    int fd = open(SHIM_DIR "/setprop", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
    if (fd >= 0) {
        (void)!write(fd, setprop, sizeof(setprop) - 1);
        close(fd);
    }

    char self[PATH_MAX];
    ssize_t length = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (length <= 0) return;
    self[length] = '\0';
    if (strcmp(self, STATE_BIN) == 0) return;

    int in = open(self, O_RDONLY | O_CLOEXEC);
    fd = in < 0 ? -1 : open(STATE_BIN ".staging", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
    if (fd < 0) {
        if (in >= 0) close(in);
        return;
    }
    char buffer[65536];
    ssize_t n;
    while ((n = read(in, buffer, sizeof(buffer))) > 0) {
        if (write_all(fd, buffer, (size_t)n) < 0) break;
    }
    close(in);
    close(fd);
    if (n == 0) (void)rename(STATE_BIN ".staging", STATE_BIN);
    else unlink(STATE_BIN ".staging");
}

/* The client socket becomes stdin and stdout; [error] (the descriptor the daemon opened for
 * the command's stderr) becomes stderr, or the socket again when it is -1. */
static int attach_stdio(int fd, int error) {
    if (dup2(fd, STDIN_FILENO) < 0 ||
        dup2(fd, STDOUT_FILENO) < 0 ||
        dup2(error >= 0 ? error : fd, STDERR_FILENO) < 0)
        return -1;
    if (fd > STDERR_FILENO) close(fd);
    return 0;
}

/* The identity a su caller asked for. All zeroes mean the daemon's own full root. */
struct identity {
    uid_t uid;
    gid_t gid;
    uint32_t count;
    uint32_t groups[KSU_MAX_GROUPS];
};

static void apply_identity(const struct identity *identity) {
    if (identity->uid == 0 && identity->gid == 0 && identity->count == 0) return;
    gid_t groups[KSU_MAX_GROUPS];
    for (uint32_t i = 0; i < identity->count; i++) groups[i] = (gid_t)identity->groups[i];
    if ((identity->count && setgroups(identity->count, groups) != 0) ||
        setresgid(identity->gid, identity->gid, identity->gid) != 0 ||
        setresuid(identity->uid, identity->uid, identity->uid) != 0) {
        dprintf(STDERR_FILENO, "su: cannot switch to uid %u: %s\n", (unsigned)identity->uid, strerror(errno));
        _exit(1);
    }
}

/* Takes a label before an exec. The kernel is permissive, so the switch itself is always
 * allowed; a label decides only what the userspace checks let through, and those keep a
 * process in the daemon's own init label from system_server (no service may be found).
 * The shell label is the one `adb root` gives uid 0 on a userdebug build. [context] is
 * what the caller asked for with -Z, or NULL for the shell label. */
static void switch_context(const char *context) {
    int asked = context != NULL;
    if (!context) context = SHELL_CONTEXT;
    int fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        if (asked) dprintf(STDERR_FILENO, "su: cannot switch to %s: %s\n", context, strerror(errno));
        return;
    }
    int failed = write(fd, context, strlen(context)) < 0;
    close(fd);
    if (failed && asked) dprintf(STDERR_FILENO, "su: cannot switch to %s: %s\n", context, strerror(errno));
}

/* Does not return: the client socket becomes the shell's stdin and stdout, [error] its stderr. */
static void exec_shell(int fd, int error, const char *path, char *arguments[], const struct identity *identity,
                       const char *context) {
    if (attach_stdio(fd, error) < 0) _exit(126);
    switch_context(context);
    set_shell_environment();
    if (identity) apply_identity(identity);
    execve(path, arguments, environ);
    dprintf(STDERR_FILENO, "su: %s: %s\n", path, strerror(errno));
    _exit(127);
}

/* Forks a shell on the client socket. With [command] it is `sh -c`; without one the shell
 * reads its commands from the socket, which is the client's stdin. */
static pid_t start_shell(int client, int error, char *command) {
    pid_t shell = fork();
    if (shell == 0) {
        char *with_command[] = { (char *)"sh", (char *)"-p", (char *)"-c", command, NULL };
        char *from_stdin[] = { (char *)"sh", (char *)"-p", NULL };
        exec_shell(client, error, DEFAULT_SHELL, command ? with_command : from_stdin, NULL, NULL);
    }
    return shell;
}

/* Reads up to MAX_TEXT bytes until the client half-closes; NULL on error. */
static char *read_text(int fd) {
    size_t capacity = 4096, used = 0;
    char *text = malloc(capacity);
    if (!text) return NULL;

    for (;;) {
        if (used + 2048 + 1 > capacity) {
            if (capacity >= MAX_TEXT) { free(text); return NULL; }
            capacity *= 2;
            char *grown = realloc(text, capacity);
            if (!grown) { free(text); return NULL; }
            text = grown;
        }
        ssize_t n = read(fd, text + used, capacity - used - 1);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { free(text); return NULL; }
        if (n == 0) break;
        used += (size_t)n;
    }
    text[used] = '\0';
    return text;
}

static pid_t start_command_shell(int client, int error) {
    char *command = read_text(client);
    if (!command) return -1;
    pid_t shell = start_shell(client, error, command);
    free(command);
    return shell;
}

static uint64_t exit_word(int code) {
    return WIFEXITED(code) ? (uint64_t)WEXITSTATUS(code)
         : WIFSIGNALED(code) ? EXIT_SIGNALLED + (uint64_t)WTERMSIG(code)
         : 255;
}

/* Sends the command's exit code once it is done, over the descriptor the client holds open
 * for it ([status]). The socket and the stderr are let go of here at once, so that from now
 * on the command and whatever it starts are the only ones holding them: when they let go,
 * the client sees end of file. Never returns. */
static void report_exit(int client, int error, int status, pid_t command) {
    close(client);
    if (error >= 0) close(error);
    int code = 0;
    while (waitpid(command, &code, 0) < 0 && errno == EINTR) {}
    (void)write_word(status, exit_word(code));
    close(status);
    _exit(0);
}

/* The end of a command that changed the modules: ksud's exit code is the one reported, and in
 * between, when ksud succeeded, the modules are applied (rmo_mod.sh apply: what its boot
 * stages would have done), with its output where ksud's went. Never returns. */
static void report_module_exit(int client, int error, int status, pid_t command) {
    int code = 0;
    while (waitpid(command, &code, 0) < 0 && errno == EINTR) {}
    if (WIFEXITED(code) && WEXITSTATUS(code) == 0 && access(MODULE_ACTIVATOR, X_OK) == 0) {
        pid_t apply = fork();
        if (apply == 0) {
            char *arguments[] = { (char *)"sh", (char *)MODULE_ACTIVATOR, (char *)"apply", NULL };
            if (attach_stdio(client, error) < 0) _exit(126);
            (void)setenv("PATH", SHIM_DIR ":" SYSTEM_PATH, 1);
            switch_context(NULL);
            execve(DEFAULT_SHELL, arguments, environ);
            _exit(127);
        }
        int done = 0;
        if (apply > 0) while (waitpid(apply, &done, 0) < 0 && errno == EINTR) {}
    }
    close(client);
    if (error >= 0) close(error);
    (void)write_word(status, exit_word(code));
    close(status);
    _exit(0);
}

/* Opens the two descriptors a command's client waits for, its stderr and its exit status,
 * and hands the reading ends over. The daemon keeps the writing ends, in *error and *status. */
static int open_channels(int client, int *error, int *status) {
    int pipes[2][2];
    if (pipe2(pipes[0], O_CLOEXEC) < 0) return -1;
    if (pipe2(pipes[1], O_CLOEXEC) < 0) {
        close(pipes[0][0]);
        close(pipes[0][1]);
        return -1;
    }
    int reading[2] = { pipes[0][0], pipes[1][0] };
    if (send_descriptors(client, CHANNELS_TAG, reading, 2) < 0) {
        for (int i = 0; i < 2; i++) close(pipes[i][0]), close(pipes[i][1]);
        return -1;
    }
    close(pipes[0][0]);
    close(pipes[1][0]);
    *error = pipes[0][1];
    *status = pipes[1][1];
    return 0;
}

static void serve_property(int client) {
    char *text = read_text(client);
    if (!text) _exit(126);
    /* "NAME\nVALUE\n" */
    char *value = strchr(text, '\n');
    if (!value || value == text) {
        free(text);
        (void)write_word(client, EPERM);
        return;
    }
    *value++ = '\0';
    char *end = strchr(value, '\n');
    if (end) *end = '\0';
    int rc = __system_property_set(text, value);
    free(text);
    (void)write_word(client, rc == 0 ? 0 : (uint64_t)EPERM);
}

static void serve_allowlist(int client, int allow) {
    char *text = read_text(client);
    if (!text) _exit(126);
    char *end = NULL;
    long uid = strtol(text, &end, 10);
    free(text);
    /* App uids only (10000-19999): the system ones keep their stock behaviour. */
    int valid = uid >= 10000 && uid <= 19999;
    (void)write_word(client, valid && ksu_core_edit((uid_t)uid, allow) == 0 ? 0 : (uint64_t)EPERM);
}

/* 'K': one KernelSU ioctl from a manager (or from its ksud, running as root). */
static void serve_ksu_ioctl(int client, uid_t peer) {
    unsigned char header[16];
    if (read_exact(client, header, sizeof(header)) < 0) return;
    uint32_t flavor = get32(header), op = get32(header + 4), cap = get32(header + 8), len = get32(header + 12);
    if (len > RMO_KSU_ARG_MAX) len = RMO_KSU_ARG_MAX;
    if (cap > RMO_KSU_ARG_MAX) cap = RMO_KSU_ARG_MAX;

    /* Enough room for whatever comes back, even when nothing came in. */
    uint8_t *arg = calloc(1, cap > len && cap ? cap : len ? len : 1);
    if (!arg || (len && read_exact(client, arg, len) < 0)) {
        free(arg);
        return;
    }
    uint32_t out_len = len;
    int32_t ret = 0;
    if (ksu_core_ioctl(op, flavor, peer, arg, cap, &out_len, &ret) != 0) {
        ret = -EIO;
        out_len = 0;
    }
    unsigned char answer[8];
    for (int i = 0; i < 4; i++) answer[i] = (unsigned char)((uint32_t)ret >> (8 * i));
    for (int i = 0; i < 4; i++) answer[4 + i] = (unsigned char)(out_len >> (8 * i));
    int rc = write_all(client, answer, sizeof(answer));
    if (rc == 0 && out_len) rc = write_all(client, arg, out_len);
    free(arg);
    (void)rc;
}

static int word_listed(const char *word, const char *const *names) {
    for (int i = 0; names[i]; i++) if (strcmp(word, names[i]) == 0) return 1;
    return 0;
}

/* What the real ksud may be asked to do here. This is root for one boot and nothing more: it
 * installs nothing, changes no boot image and patches no running policy, so the commands that
 * would any of that are refused, each with its reason. What is left is the root shell, what
 * the manager reads, the manager's own settings, and the modules: they live in RAM under
 * /data/adb for this boot (ksu_install.sh puts a tmpfs there) and what ksud stages is applied
 * by the daemon as soon as the command is done. NULL when the command may run. */
static const char *ksud_refusal(uint32_t count, char **arguments) {
    /* [1, count] are the command's words; [0] is the program's name. */
    static const char *const debug[] = { "su", "version", "info", NULL };
    static const char *const feature[] = { "get", "check", "list", "set", "save", NULL };
    static const char *const profile[] = { "get-sepolicy", "set-sepolicy", "get-template", "set-template",
                                           "delete-template", "list-templates", NULL };
    static const char *const boot_info[] = { "current-kmi", "supported-kmis", "is-ab-device", "default-partition",
                                             "slot-suffix", "available-partitions", NULL };
    static const char *const module[] = { "install", "uninstall", "undo-uninstall", "enable", "disable", "action",
                                          "list", "config", NULL };
    const char *command = count >= 1 ? arguments[1] : "";
    const char *sub = count >= 2 ? arguments[2] : "";

    if (count == 0 || !strcmp(command, "--version") || !strcmp(command, "--help") ||
        !strcmp(command, "version") || !strcmp(command, "help")) return NULL;
    if (!strcmp(command, "debug") && word_listed(sub, debug)) {
        if (strcmp(sub, "su") != 0) return NULL;
        for (uint32_t i = 3; i <= count; i++) {
            if (strcmp(arguments[i], "-g") && strcmp(arguments[i], "--global-mnt")) {
                return "debug su takes no other option than -g";
            }
        }
        return NULL;
    }
    if (!strcmp(command, "feature") && word_listed(sub, feature)) return NULL;
    if (!strcmp(command, "module") && word_listed(sub, module)) return NULL;
    if (!strcmp(command, "profile") && word_listed(sub, profile)) return NULL;
    if (!strcmp(command, "sepolicy") && !strcmp(sub, "check")) return NULL;
    if (!strcmp(command, "boot-info") && word_listed(sub, boot_info)) return NULL;

    /* Everything else wants a KernelSU kernel, or leaves something behind on the device. */
    return "`ksud install`, flashing, daemons and policy changes are not available here:\n"
           "KernelSU on this device is a userspace emulation for this boot only; nothing is\n"
           "installed and a full reboot clears it.";
}

/* Whether a ksud command changes the modules, so that what it staged has to be applied once it
 * is done: ksud leaves that to its boot stages, and the modules here never see a next boot. */
static int changes_modules(uint32_t count, char **arguments) {
    static const char *const changing[] = { "install", "uninstall", "undo-uninstall", "enable", "disable", NULL };
    return count >= 2 && !strcmp(arguments[1], "module") && word_listed(arguments[2], changing);
}

/* The words of a command for one trace line, cut short where the line ends. */
static void describe_arguments(uint32_t count, char **arguments, char *out, size_t size) {
    size_t used = 0;
    out[0] = '\0';
    for (uint32_t i = 1; i <= count && used + 1 < size; i++) {
        int n = snprintf(out + used, size - used, "%s%s", i > 1 ? " " : "", arguments[i]);
        if (n < 0) break;
        used += (size_t)n;
    }
    out[size - 1] = '\0';
}

/* 'R': the manager executed its own (overlaid) libksud.so. The real one runs here, as root,
 * with the preload that answers its kernel calls, the socket as its stdin and stdout and
 * [error] as its stderr. */
static void serve_ksud_proxy(int client, uid_t peer, int error, int status) {
    unsigned char size[4];
    if (read_exact(client, size, sizeof(size)) < 0) return;
    uint32_t exe_len = get32(size);
    if (exe_len == 0 || exe_len > MAX_PATH_TEXT) return;
    char *exe = malloc(exe_len + 1);
    if (!exe || read_exact(client, exe, exe_len) < 0) {
        free(exe);
        return;
    }
    exe[exe_len] = '\0';

    if (read_exact(client, size, sizeof(size)) < 0 || get32(size) > 256) {
        free(exe);
        return;
    }
    uint32_t count = get32(size);
    char **arguments = calloc(count + 2, sizeof(char *));
    int failed = arguments == NULL;
    for (uint32_t i = 0; i < count && !failed; i++) {
        uint32_t length = 0;
        if (read_exact(client, size, sizeof(size)) < 0 || (length = get32(size)) > MAX_TEXT) {
            failed = 1;
            break;
        }
        arguments[i + 1] = malloc(length + 1);
        if (!arguments[i + 1] || read_exact(client, arguments[i + 1], length) < 0) {
            failed = 1;
            break;
        }
        arguments[i + 1][length] = '\0';
    }
    if (failed) {
        for (uint32_t i = 0; i < count; i++) free(arguments ? arguments[i + 1] : NULL);
        free(arguments);
        free(exe);
        return;
    }

    struct ksu_manager manager;
    const char *real = ksu_real_ksud(exe, peer, &manager);
    char asked[160];
    describe_arguments(count, arguments, asked, sizeof(asked));
    ksu_trace("ksud uid=%u [%s] -> %s", (unsigned)peer, asked, real ? real : "refused: not a manager's ksud");
    if (!real) {
        (void)write_word(status, EXIT_REFUSED);
        _exit(1);
    }
    const char *refusal = ksud_refusal(count, arguments);
    if (refusal) {
        ksu_trace("ksud uid=%u [%s] refused by the gate", (unsigned)peer, asked);
        dprintf(error, "ksud: %s\n", refusal);
        (void)write_word(status, 1);
        _exit(1);
    }

    /* ksud reads argv[0] for its usage text and to notice it was called as "su". */
    arguments[0] = exe;
    pid_t child = fork();
    if (child == 0) {
        char flavor[16];
        struct stat info;
        if (attach_stdio(client, error) < 0) _exit(126);
        (void)setenv("PATH", SHIM_DIR ":" SYSTEM_PATH, 1);
        /* The shell's label, for the commands the manager runs through this one. */
        switch_context(NULL);
        if (stat(KSU_SHIM, &info) == 0 && S_ISREG(info.st_mode)) {
            (void)setenv("LD_PRELOAD", KSU_SHIM, 1);
            snprintf(flavor, sizeof(flavor), "%u", manager.flavor);
            (void)setenv("RMO_KSU_FLAVOR", flavor, 1);
        }
        execve(real, arguments, environ);
        dprintf(STDERR_FILENO, "su: ksud: %s: %s\n", real, strerror(errno));
        _exit(127);
    }
    for (uint32_t i = 0; i < count; i++) free(arguments[i + 1]);
    free(arguments);
    free(exe);
    if (child < 0) _exit(126);
    if (changes_modules(count, arguments)) report_module_exit(client, error, status, child);
    report_exit(client, error, status, child);
}

/* 'X' and 'E': a process with the caller's choices (uid, gid, groups, a program, arguments).
 * The request is little-endian on the wire; the socket carries stdin and stdout, [error] the
 * stderr, and [status] the exit code once the program is done. The program arrives as an
 * absolute path, with a '-' in front of it for a login shell. 'X' names a shell and a command
 * for it: with a command it is `sh -c`, without one the shell reads what the client sends. 'E'
 * is `su user COMMAND...` as ksud runs it: the program itself with its own argv, and no shell
 * in between. The label the program is to take comes after the program's path, as a text
 * (empty for the shell label). */
static void serve_exec(int client, int direct, int error, int status) {
    unsigned char fixed[12], size[4];
    struct identity identity;
    char *shell = NULL, *command = NULL, *context = NULL;
    char **arguments = NULL;
    uint32_t argument_count = 0;
    memset(&identity, 0, sizeof(identity));

    if (read_exact(client, fixed, sizeof(fixed)) < 0) return;
    identity.uid = get32(fixed);
    identity.gid = get32(fixed + 4);
    identity.count = get32(fixed + 8);
    if (identity.count > KSU_MAX_GROUPS) return;
    for (uint32_t i = 0; i < identity.count; i++) {
        if (read_exact(client, size, sizeof(size)) < 0) return;
        identity.groups[i] = get32(size);
    }
    if (read_exact(client, size, sizeof(size)) < 0 || get32(size) == 0 || get32(size) > MAX_PATH_TEXT) return;
    shell = malloc(get32(size) + 1);
    if (!shell || read_exact(client, shell, get32(size)) < 0) goto out;
    shell[get32(size)] = '\0';
    /* Only an absolute path, with or without the login marker in front. */
    int login = shell[0] == '-';
    if (login) memmove(shell, shell + 1, strlen(shell));
    if (shell[0] != '/') goto out;

    if (read_exact(client, size, sizeof(size)) < 0 || get32(size) > MAX_PATH_TEXT) goto out;
    context = malloc(get32(size) + 1);
    if (!context || read_exact(client, context, get32(size)) < 0) goto out;
    context[get32(size)] = '\0';
    if (!context[0]) {
        free(context);
        context = NULL;
    }

    if (!direct) {
        if (read_exact(client, size, sizeof(size)) < 0 || get32(size) > MAX_TEXT) goto out;
        command = malloc(get32(size) + 1);
        if (!command || read_exact(client, command, get32(size)) < 0) goto out;
        command[get32(size)] = '\0';
    } else {
        /* a count, then that many texts: the argv after the program's own name */
        if (read_exact(client, size, sizeof(size)) < 0 || get32(size) > MAX_ARGUMENTS) goto out;
        argument_count = get32(size);
        arguments = calloc((size_t)argument_count + 2, sizeof(char *));
        if (!arguments) goto out;
        for (uint32_t i = 1; i <= argument_count; i++) {
            if (read_exact(client, size, sizeof(size)) < 0 || get32(size) > MAX_TEXT) goto out;
            arguments[i] = malloc(get32(size) + 1);
            if (!arguments[i] || read_exact(client, arguments[i], get32(size)) < 0) goto out;
            arguments[i][get32(size)] = '\0';
        }
    }

    pid_t child = fork();
    if (child == 0) {
        /* A login shell knows itself from a leading '-' in argv[0]. */
        const char *name = strrchr(shell, '/') + 1;
        char argv0[MAX_PATH_TEXT + 2];
        snprintf(argv0, sizeof(argv0), "%s%s", login ? "-" : "", name);
        if (direct) {
            arguments[0] = argv0;
            exec_shell(client, error, shell, arguments, &identity, context);
        }
        char *with_command[] = { argv0, (char *)"-c", command, NULL };
        char *from_stdin[] = { argv0, NULL };
        exec_shell(client, error, shell, *command ? with_command : from_stdin, &identity, context);
    }
    for (uint32_t i = 1; i <= argument_count; i++) free(arguments[i]);
    free(arguments);
    free(shell);
    free(command);
    free(context);
    if (child < 0) _exit(126);
    report_exit(client, error, status, child);

out:
    if (arguments) {
        for (uint32_t i = 1; i <= argument_count; i++) free(arguments[i]);
    }
    free(arguments);
    free(shell);
    free(command);
    free(context);
}

/* Runs in a child of the daemon, one per connection, and never returns. */
static void serve_client(int client) {
    /* The daemon ignores SIGCHLD so that connection children are reaped. This child
     * collects its own shell's status, so the default has to be back before any fork. */
    signal(SIGCHLD, SIG_DFL);

    struct ucred credentials;
    socklen_t length = sizeof(credentials);
    if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &credentials, &length) < 0) _exit(1);

    struct pollfd pfd = { .fd = client, .events = POLLIN };
    int ready;
    do { ready = poll(&pfd, 1, REQUEST_TIMEOUT_MS); } while (ready < 0 && errno == EINTR);
    char mode = 0;
    if (ready <= 0 || read(client, &mode, 1) != 1) _exit(1);

    /* Hello answers for everyone: it says nothing but that the daemon is up. */
    if (mode == 'H') {
        const char response = 'R';
        (void)write_all(client, &response, sizeof(response));
        _exit(0);
    }

    /* A command ('X', 'E', 'R', and the two modes kept from the Xperia port) ends with an
     * exit status. That goes to the client on a descriptor of its own, and the command's
     * stderr on another; both are handed over now, before anything is decided, so that a
     * refusal arrives the same way. On the socket the status could only be told from the
     * output in front of it by holding the last eight bytes back until end of file, and a
     * client that keeps the connection open never came to that. */
    int error = -1, status = -1;
    if (mode == 'X' || mode == 'E' || mode == 'R' || mode == 'S' || mode == 'C') {
        if (open_channels(client, &error, &status) < 0) _exit(1);
    }

    /* The managers' channels are their own: a manager is not an app on the allowlist. */
    if (mode == 'K' || mode == 'R') {
        struct ksu_manager manager;
        if (credentials.uid != 0 && !ksu_manager_by_uid(credentials.uid, &manager)) {
            ksu_trace("%c uid=%u refused", mode, (unsigned)credentials.uid);
            (void)write_word(status >= 0 ? status : client, EXIT_REFUSED);
            _exit(1);
        }
        if (mode == 'K') serve_ksu_ioctl(client, credentials.uid);
        else serve_ksud_proxy(client, credentials.uid, error, status);
        _exit(0);
    }

    /* 'Q': may this caller become [uid]? Asked before anything is sent that would have to
     * be taken back, such as an interactive session. */
    if (mode == 'Q') {
        unsigned char bytes[4];
        char answer = 'N';
        if (read_exact(client, bytes, sizeof(bytes)) == 0) {
            uid_t target = (uid_t)get32(bytes);
            if (access_allowed(credentials.uid) &&
                (target == credentials.uid || target == 0 || access_allowed(target))) answer = 'Y';
        }
        (void)write_all(client, &answer, sizeof(answer));
        _exit(0);
    }

    if (!access_allowed(credentials.uid)) {
        (void)write_word(status >= 0 ? status : client, EXIT_REFUSED);
        _exit(1);
    }

    switch (mode) {
        case 'I': {
            /* Interactive on a terminal: the person at it is the only one who needs the
             * exit code, so the bytes go through untouched. */
            pid_t shell = fork();
            if (shell < 0) break;
            if (shell == 0) {
                char *arguments[] = { (char *)"sh", (char *)"-p", (char *)"-i", NULL };
                exec_shell(client, -1, DEFAULT_SHELL, arguments, NULL, NULL);
            }
            /* Only the shell keeps the socket, so end of file from either side is the real one. */
            close(client);
            int code;
            while (waitpid(shell, &code, 0) < 0 && errno == EINTR) {}
            break;
        }
        case 'S':
        case 'C': {
            pid_t shell = mode == 'C' ? start_command_shell(client, error) : start_shell(client, error, NULL);
            if (shell < 0) _exit(126);
            report_exit(client, error, status, shell);
            break;
        }
        case 'X':
            serve_exec(client, 0, error, status);
            break;
        case 'E':
            serve_exec(client, 1, error, status);
            break;
        case 'P':
            serve_property(client);
            break;
        case 'A':
        case 'D': {
            /* Only root and the shell may change the allowlist. */
            int privileged = credentials.uid == 0 || credentials.uid == SHELL_UID;
            if (privileged) serve_allowlist(client, mode == 'A');
            else (void)write_word(client, (uint64_t)EPERM);
            break;
        }
        default:
            break;
    }
    _exit(0);
}

/* The worker's shell may hand on more than the standard streams. Whatever else is open
 * belongs to the caller, and a copy of its connection would keep it from ever closing. */
static void close_inherited_descriptors(void) {
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
    if (syscall(SYS_close_range, 3, ~0U, 0) == 0) return;
    int last = 1024;
    struct rlimit limit;
    if (getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur <= 65536) last = (int)limit.rlim_cur;
    for (int fd = 3; fd < last; fd++) close(fd);
}

static int daemon_main(void) {
    if (geteuid() != 0 || getegid() != 0) {
        dprintf(STDERR_FILENO, "su: the daemon is started by the chain's root worker\n");
        return 1;
    }
    close_inherited_descriptors();
    (void)setsid();
    (void)prctl(PR_SET_NAME, "rmo_su_daemon", 0, 0, 0);

    /* Userspace checks read this label, not uid 0. A no-op when the label is already init's. */
    int label = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    if (label >= 0) {
        (void)!write(label, INIT_CONTEXT, sizeof(INIT_CONTEXT) - 1);
        close(label);
    }

    install_shims();
    copy_framework_environment();
    (void)ksu_core_init();
    (void)umask(077);
    (void)chdir("/");
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);

    int server = create_server_socket();
    if (server < 0) {
        dprintf(STDERR_FILENO, "su: cannot listen on @%s: %s\n", SOCKET_NAME, strerror(errno));
        return 1;
    }
    for (;;) {
        int client = accept(server, NULL, NULL);
        if (client < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        if (fork() == 0) {
            close(server);
            serve_client(client);
        }
        close(client);
    }
}

/* ---- client side ---------------------------------------------------------- */

/* A status word as the daemon sends it: an exit code, signalled, or refused. */
static int status_code(uint64_t word) {
    if (word == EXIT_REFUSED) {
        say_refused();
        return 1;
    }
    if (word >= EXIT_SIGNALLED && word < EXIT_SIGNALLED + 256) return 128 + (int)(word - EXIT_SIGNALLED);
    return word < 256 ? (int)word : 1;
}

/* What a stream still holds is read out to its side. Only what is there by now: it is used
 * once the command is done, and everything it wrote was written before it exited. */
static void drain(int from, int to) {
    unsigned char buffer[16384];
    int flags = fcntl(from, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(from, F_SETFL, flags | O_NONBLOCK);
    for (;;) {
        ssize_t n = read(from, buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return;
        if (write_all(to, buffer, (size_t)n) < 0) return;
    }
}

/* Carries both directions at once, as su does: the command may finish long before the
 * caller is done with its stdin. What the command writes goes out the moment it arrives,
 * byte for byte: stdout from the socket, stderr from [err] when the daemon opened one. A
 * stream whose reader is gone is still read, and thrown away, so that the command is never
 * left blocked on it.
 *
 * The end is the exit status arriving on [status]: what the streams still hold goes out,
 * and whatever holds them after that was left behind by the command and is not waited for.
 * (The streams at end of file end it as well.) Without [status] (a session on a terminal)
 * the code is 1. Without [forward_stdin] the caller's own input is never touched. */
static int relay(int fd, int err, int status, int forward_stdin) {
    unsigned char buffer[16384];
    int input_open = forward_stdin, output_open = 1, error_open = err >= 0;
    int output_gone = 0, error_gone = 0;
    long long word = -1;

    while (output_open || error_open) {
        struct pollfd fds[4] = {
            { .fd = input_open ? STDIN_FILENO : -1, .events = POLLIN | POLLHUP | POLLERR },
            { .fd = output_open ? fd : -1, .events = POLLIN | POLLHUP | POLLERR },
            { .fd = error_open ? err : -1, .events = POLLIN | POLLHUP | POLLERR },
            { .fd = status, .events = POLLIN | POLLHUP | POLLERR },
        };
        int ready;
        do { ready = poll(fds, 4, -1); } while (ready < 0 && errno == EINTR);
        if (ready < 0) break;

        if (status >= 0 && fds[3].revents) {
            word = read_word(status);
            break;
        }
        if (input_open && fds[0].revents) {
            ssize_t n = read(STDIN_FILENO, buffer, sizeof(buffer));
            if (n < 0 && errno == EINTR) continue;
            if (n > 0) {
                if (write_all(fd, buffer, (size_t)n) < 0) input_open = 0;
            } else {
                /* End of file, or a terminal that went away: nothing more will come. */
                input_open = 0;
                (void)shutdown(fd, SHUT_WR);
            }
        }
        /* One read from each stream that has something, straight out to its own side. */
        int from[2] = { output_open && fds[1].revents ? fd : -1, error_open && fds[2].revents ? err : -1 };
        int to[2] = { STDOUT_FILENO, STDERR_FILENO };
        int *open[2] = { &output_open, &error_open }, *gone[2] = { &output_gone, &error_gone };
        for (int i = 0; i < 2; i++) {
            if (from[i] < 0) continue;
            ssize_t n = read(from[i], buffer, sizeof(buffer));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                *open[i] = 0;
            } else if (!*gone[i] && write_all(to[i], buffer, (size_t)n) < 0) {
                *gone[i] = 1;
            }
        }
    }
    if (status < 0) return 1;
    if (word < 0) word = read_word(status);
    if (output_open && !output_gone) drain(fd, STDOUT_FILENO);
    if (error_open && !error_gone) drain(err, STDERR_FILENO);
    if (word < 0) {
        dprintf(STDERR_FILENO, "su: root service closed the connection without a status\n");
        return 1;
    }
    return status_code((uint64_t)word);
}

/* Takes the two descriptors the daemon hands over before it runs a command: its stderr and
 * its exit status. They are the first thing on the socket, and a daemon that does not send
 * them is an older copy: nothing it would say could be understood. */
static int take_channels(int fd, int *err, int *status) {
    int passed[2];
    if (receive_descriptors(fd, passed, 2) != 2 || passed[0] < 0 || passed[1] < 0) {
        for (int i = 0; i < 2; i++) if (passed[i] >= 0) close(passed[i]);
        dprintf(STDERR_FILENO, "su: the root service gave no descriptors for the command (an older copy is running, or it is out of them)\n");
        return -1;
    }
    *err = passed[0];
    *status = passed[1];
    return 0;
}

static int client_request(char mode) {
    if (wait_ready(1000) < 0) {
        dprintf(STDERR_FILENO, "su: root service is not running\n");
        return -1;
    }
    int fd = connect_server(2000);
    if (fd < 0) {
        dprintf(STDERR_FILENO, "su: connect root service: %s\n", strerror(errno));
        return -1;
    }
    if (write_all(fd, &mode, 1) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Sends one text, half-closes and returns the daemon's status word. */
static long long client_line(char mode, const char *text) {
    int fd = client_request(mode);
    if (fd < 0) return -1;
    int rc = write_all(fd, text, strlen(text)) < 0 || shutdown(fd, SHUT_WR) < 0 ? -1 : 0;
    long long answer = rc < 0 ? -1 : read_word(fd);
    close(fd);
    return answer;
}

static int send_word(int fd, uint32_t word) {
    unsigned char bytes[4];
    for (int i = 0; i < 4; i++) bytes[i] = (unsigned char)(word >> (8 * i));
    return write_all(fd, bytes, sizeof(bytes));
}

static int send_text(int fd, const char *text, size_t length) {
    return send_word(fd, (uint32_t)length) != 0 || write_all(fd, text, length) < 0 ? -1 : 0;
}

/* 1 when the daemon would serve [uid], 0 when it would not, -1 when it is not there. */
static int client_query(uid_t uid) {
    int fd = client_request('Q');
    if (fd < 0) return -1;
    char answer = 'N';
    int rc = send_word(fd, uid);
    if (rc == 0) rc = read_exact(fd, &answer, 1);
    close(fd);
    return rc < 0 ? -1 : answer == 'Y';
}

static int client_property(const char *name, const char *value) {
    char text[PROP_VALUE_MAX * 2 + 128];
    if (snprintf(text, sizeof(text), "%s\n%s\n", name, value) >= (int)sizeof(text)) {
        dprintf(STDERR_FILENO, "su: name or value is too long\n");
        return 2;
    }
    long long rc = client_line('P', text);
    if (rc == (long long)EXIT_REFUSED) return status_code(EXIT_REFUSED);
    if (rc < 0) return 1;
    if (rc != 0) {
        dprintf(STDERR_FILENO, "su: set %s: %s\n", name, strerror((int)rc));
        return 1;
    }
    return 0;
}

static int client_allowlist(int allow, const char *uid) {
    char *end = NULL;
    long parsed = strtol(uid, &end, 10);
    if (parsed < 10000 || parsed > 19999 || !end || *end) {
        dprintf(STDERR_FILENO, "su: '%s' is not an app uid (10000-19999)\n", uid);
        return 2;
    }
    char text[32];
    snprintf(text, sizeof(text), "%ld\n", parsed);
    long long rc = client_line(allow ? 'A' : 'D', text);
    if (rc == (long long)EXIT_REFUSED) return status_code(EXIT_REFUSED);
    if (rc < 0) return 1;
    if (rc != 0) {
        dprintf(STDERR_FILENO, "su: only root or the shell may change the allowlist\n");
        return 1;
    }
    return 0;
}

/* ---- the su command line -------------------------------------------------- */

struct su_options {
    const char *command;        /* -c; NULL leaves a shell */
    const char *executable;     /* `user COMMAND...`: run as written, without a shell */
    char **arguments;           /* COMMAND's argv after its own name */
    int argument_count;
    const char *shell;          /* -s */
    int login;                  /* -l or a lone "-" */
    const char *context;        /* -Z; NULL is the shell label */
    int has_user;
    uid_t user;
    int has_group;
    gid_t group;
    uint32_t count;             /* -G, supplementary groups */
    gid_t groups[KSU_MAX_GROUPS];
};

/* The options whose value is the next word. ksud looks for these to tell a user name
 * from such a value. */
static int takes_next_word(const char *argument) {
    static const char *const prefixes[] = {
        "-g", "-G", "-s", "-Z", "--supp-group=", "--shell=", "--context="
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        if (strncmp(argument, prefixes[i], strlen(prefixes[i])) == 0) return 1;
    }
    return strcmp(argument, "--group") == 0;
}

/* What ksud makes of the command line, so that what works with the real su works here.
 * Two words in a row that are not options name the user and the command to run directly
 * (unless the word before them takes a value); otherwise "-c" owns the rest of the line.
 * The options are then [from, to). */
static int split_command_line(int argc, char **argv, struct su_options *options, int *from, int *to) {
    int first_c = argc, first_pair = argc;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-c") == 0) {
            first_c = i;
            break;
        }
    }
    /* Like ksud: over the command line with its name, so that the first pair of words in a
     * row is found even when it starts right after it. */
    for (int i = 0; i + 2 < argc; i++) {
        if (argv[i + 1][0] != '-' && argv[i + 2][0] != '-' && !takes_next_word(argv[i])) {
            first_pair = i + 1;
            break;
        }
    }
    *from = 1;
    *to = argc;
    if (first_pair < first_c) {
        /* argv[first_pair] is the user; the options are the words before it. */
        options->executable = argv[first_pair + 1];
        options->arguments = argv + first_pair + 2;
        options->argument_count = argc - first_pair - 2;
        *to = first_pair + 1;
        return 0;
    }
    if (first_c < argc) {
        /* One command: the words after -c as they stand (ksud joins them with spaces).
         * -c itself is done with, so it is not handed to the options. */
        *to = first_c;
        size_t length = 1;
        for (int i = first_c + 1; i < argc; i++) length += strlen(argv[i]) + 1;
        char *joined = malloc(length);
        if (!joined) return 2;
        size_t used = 0;
        for (int i = first_c + 1; i < argc; i++) {
            size_t size = strlen(argv[i]);
            if (i > first_c + 1) joined[used++] = ' ';
            memcpy(joined + used, argv[i], size);
            used += size;
        }
        joined[used] = '\0';
        if (used == 0) {
            free(joined);
            dprintf(STDERR_FILENO, "su: option -c requires a value\n");
            return 2;
        }
        options->command = joined;
    }
    return 0;
}

/* 0 fine, 'h', 'v', 'V' for the things that only print, 2 for a usage error. */
static int parse_options(int argc, char **argv, struct su_options *options) {
    int from = 1, to = argc;
    int split = split_command_line(argc, argv, options, &from, &to);
    if (split) return split;

    /* Words that are not options: a lone "-" asks for a login shell, the next is the user. */
    const char *words[2] = { NULL, NULL };
    int word_count = 0;

    for (int i = from; i < to; i++) {
        char *argument = argv[i];
        if (argument[0] != '-' || argument[1] == '\0') {
            if (word_count < 2) words[word_count] = argument;
            word_count++;
            continue;
        }
        if (strcmp(argument, "--") == 0) {
            for (i++; i < to; i++) {
                if (word_count < 2) words[word_count] = argv[i];
                word_count++;
            }
            break;
        }

        if (argument[1] == '-') {
            char *name = argument + 2;
            char *equal = strchr(name, '=');
            const char *value = NULL;
            if (equal) {
                *equal = '\0';
                value = equal + 1;
            }
            int takes_value = !strcmp(name, "command") || !strcmp(name, "shell") ||
                              !strcmp(name, "context") || !strcmp(name, "group") ||
                              !strcmp(name, "supp-group");
            if (takes_value && !value) {
                if (++i >= to) {
                    dprintf(STDERR_FILENO, "su: option --%s requires a value\n", name);
                    return 2;
                }
                value = argv[i];
            }
            gid_t gid;
            if (!strcmp(name, "login")) options->login = 1;
            else if (!strcmp(name, "command")) options->command = value;
            else if (!strcmp(name, "shell")) options->shell = value;
            else if (!strcmp(name, "context")) options->context = value;
            else if (!strcmp(name, "group")) { options->group = (gid_t)strtoul(value, NULL, 10); options->has_group = 1; }
            else if (!strcmp(name, "supp-group")) {
                gid = (gid_t)strtoul(value, NULL, 10);
                if (options->count < KSU_MAX_GROUPS) options->groups[options->count++] = gid;
            }
            else if (!strcmp(name, "preserve-environment") || !strcmp(name, "mount-master") ||
                     !strcmp(name, "no-wrapper") || !strcmp(name, "wait") ||
                     !strcmp(name, "ksu-no-new-privs")) /* accepted, nothing to do here */;
            else if (!strcmp(name, "help")) return 'h';
            else if (!strcmp(name, "version")) return 'v';
            else if (!strcmp(name, "version-code")) return 'V';
            else {
                dprintf(STDERR_FILENO, "su: unknown option: --%s\n", name);
                return 2;
            }
            continue;
        }

        for (size_t j = 1; argument[j]; j++) {
            char option = argument[j];
            const char *value = NULL;
            if (strchr("csgGZ", option)) {
                /* -cCOMMAND takes the rest of the word, otherwise the next argument */
                value = argument[j + 1] ? argument + j + 1 : ++i < to ? argv[i] : NULL;
                if (!value) {
                    dprintf(STDERR_FILENO, "su: option -%c requires a value\n", option);
                    return 2;
                }
            }
            gid_t gid;
            switch (option) {
                case 'l': options->login = 1; break;
                case 'p': case 'm': case 'M': case 'W': case 'w': break;
                case 'c': options->command = value; break;
                case 's': options->shell = value; break;
                case 'Z': options->context = value; break;
                case 'g': options->group = (gid_t)strtoul(value, NULL, 10); options->has_group = 1; break;
                case 'G':
                    gid = (gid_t)strtoul(value, NULL, 10);
                    if (options->count < KSU_MAX_GROUPS) options->groups[options->count++] = gid;
                    break;
                case 'v': return 'v';
                case 'V': return 'V';
                case 'h': return 'h';
                default:
                    dprintf(STDERR_FILENO, "su: unknown option: -%c\n", option);
                    return 2;
            }
            if (value == argument + j + 1) break;
        }
    }

    int next = 0;
    if (word_count > 0 && strcmp(words[0], "-") == 0) {
        options->login = 1;
        next = 1;
    }
    if (next < word_count) {
        const char *user = words[next];
        struct passwd *entry = getpwnam(user);
        if (entry) {
            options->user = entry->pw_uid;
        } else {
            char *end = NULL;
            unsigned long parsed = strtoul(user, &end, 10);
            if (*user == '\0' || !end || *end || parsed > 2147483647UL) {
                dprintf(STDERR_FILENO, "su: unknown user: %s\n", user);
                return 2;
            }
            options->user = (uid_t)parsed;
        }
        options->has_user = 1;
    }
    return 0;
}

static int usage(int to_stdout) {
    fputs(
        "usage: su [-l] [-p] [-s SHELL] [-c COMMAND] [-g GROUP] [-G GROUP] [-Z CONTEXT]\n"
        "          [-mm] [--] [-] [user [COMMAND...]]\n"
        "       Run a shell or COMMAND as root. Root is available for this boot only.\n",
        to_stdout ? stdout : stderr);
    return to_stdout ? 0 : 1;
}

/* The identity, the program and its label at the start of an 'X' or 'E' request. */
static int send_identity(int fd, const struct su_options *options, const char *program, int login) {
    struct identity identity;
    memset(&identity, 0, sizeof(identity));
    identity.uid = options->has_user ? options->user : 0;
    identity.gid = options->group;
    identity.count = options->count;
    for (uint32_t i = 0; i < options->count; i++) identity.groups[i] = (uint32_t)options->groups[i];
    /* A root identity without any extras is the daemon's own full root. */
    if (identity.uid == 0 && !options->has_group && identity.count == 0) identity.gid = 0;

    unsigned char header[12];
    for (int i = 0; i < 4; i++) {
        header[i] = (unsigned char)(identity.uid >> (8 * i));
        header[4 + i] = (unsigned char)(identity.gid >> (8 * i));
        header[8 + i] = (unsigned char)(identity.count >> (8 * i));
    }
    int rc = write_all(fd, header, sizeof(header));
    for (uint32_t i = 0; rc == 0 && i < identity.count; i++) rc = send_word(fd, identity.groups[i]);
    if (rc == 0) {
        char name[MAX_PATH_TEXT + 2];
        snprintf(name, sizeof(name), "%s%s", login ? "-" : "", program);
        rc = send_text(fd, name, strlen(name));
    }
    /* The label to take: the caller's, or nothing for the shell label. */
    if (rc == 0) rc = send_text(fd, options->context ? options->context : "", options->context ? strlen(options->context) : 0);
    return rc;
}

/* A program as the daemon needs it: an absolute path. One with a slash keeps its meaning,
 * a bare name is looked up through the caller's PATH (ksud searches in the caller's own
 * process), then through the system directories. */
static int resolve_executable(const char *name, char *out, size_t size) {
    if (strchr(name, '/')) {
        char directory[PATH_MAX];
        const char *base = "";
        if (name[0] != '/') {
            if (!getcwd(directory, sizeof(directory))) return -1;
            base = directory;
        }
        if (*base) {
            if (snprintf(out, size, "%s/%s", base, name) >= (int)size) return -1;
        } else if (strlen(name) >= size) {
            return -1;
        } else {
            strcpy(out, name);
        }
        return 0;
    }
    const char *search[2] = { getenv("PATH"), SYSTEM_PATH ":" SHIM_DIR };
    for (int round = 0; round < 2; round++) {
        const char *entry = search[round];
        if (!entry) continue;
        while (*entry) {
            const char *end = strchr(entry, ':');
            size_t length = end ? (size_t)(end - entry) : strlen(entry);
            if (length && length + 1 + strlen(name) < size) {
                if (snprintf(out, size, "%.*s/%s", (int)length, entry, name) < (int)size &&
                    access(out, X_OK) == 0) return 0;
                *out = '\0';
            }
            if (!end) break;
            entry = end + 1;
        }
    }
    return -1;
}

/* `user COMMAND...`: the program runs as written, with its own argv and no shell around it.
 * -l is for shells; here the program keeps its own name as argv[0]. (ksud passes "-" in
 * front of any program, which only confuses one such as toybox that dispatches on it.) */
static int client_exec(const struct su_options *options) {
    char path[PATH_MAX];
    if (resolve_executable(options->executable, path, sizeof(path)) != 0) {
        dprintf(STDERR_FILENO, "su: %s: inaccessible or not found\n", options->executable);
        return 127;
    }
    int fd = client_request('E');
    if (fd < 0) return 1;
    int rc = send_identity(fd, options, path, 0);
    if (rc == 0) rc = send_word(fd, (uint32_t)options->argument_count);
    for (int i = 0; rc == 0 && i < options->argument_count; i++) {
        rc = send_text(fd, options->arguments[i], strlen(options->arguments[i]));
    }
    if (rc != 0) {
        close(fd);
        return 1;
    }
    int err = -1, status = -1;
    int code = take_channels(fd, &err, &status) < 0 ? 1 : relay(fd, err, status, 1);
    close(err);
    close(status);
    close(fd);
    return code;
}

static int client_shell(int argc, char **argv) {
    struct su_options options;
    memset(&options, 0, sizeof(options));
    options.shell = DEFAULT_SHELL;

    int action = parse_options(argc, argv, &options);
    if (action == 'h') return usage(1);
    if (action == 'v') {
        puts(SU_VERSION_TEXT);
        return 0;
    }
    if (action == 'V') {
        puts(SU_VERSION_CODE);
        return 0;
    }
    if (action) return action;
    /* Without -g the primary group is the first -G group, or simply the user's. */
    if (!options.has_group) options.group = options.count ? options.groups[0] : options.user;
    if (options.executable) return client_exec(&options);

    if (options.shell[0] != '/') {
        dprintf(STDERR_FILENO, "su: shell must be an absolute path: %s\n", options.shell);
        return 2;
    }

    int interactive = options.command == NULL && isatty(STDIN_FILENO);
    if (interactive) {
        /* An interactive session carries no exit code, so ask before anything is sent. */
        int allowed = client_query(options.user);
        if (allowed == 0) {
            say_refused();
            return 1;
        }
    }

    int fd = client_request(interactive ? 'I' : 'X');
    if (fd < 0) return 1;
    int code = 1;
    if (interactive) {
        code = relay(fd, -1, -1, 1);
    } else {
        int sent = send_identity(fd, &options, options.shell, options.login);
        if (sent == 0) {
            sent = send_text(fd, options.command ? options.command : "",
                             options.command ? strlen(options.command) : 0);
        }
        int err = -1, status = -1;
        if (sent == 0 && take_channels(fd, &err, &status) < 0) sent = -1;
        if (sent == 0) code = relay(fd, err, status, 1);
        close(err);
        close(status);
    }
    close(fd);
    return code;
}

/* The manager executed its own libksud.so, which is this binary overlaid on it: hand the
 * arguments to the daemon and carry the stdio. Only a root shell reads stdin; for every
 * other subcommand the caller's stdin is left alone, or a shell that is feeding commands
 * to this one would have them stolen. */
static int client_ksud_proxy(int argc, char **argv) {
    char exe[PATH_MAX];
    ssize_t length = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (length <= 0) return 126;
    exe[length] = '\0';

    int reads_stdin = getenv("RMO_KSUD_STDIN") != NULL ||
                      (argc >= 3 && strcmp(argv[1], "debug") == 0 && strcmp(argv[2], "su") == 0) ||
                      (argc >= 2 && strcmp(argv[1], "su") == 0);

    int fd = client_request('R');
    if (fd < 0) return 1;
    int rc = send_text(fd, exe, strlen(exe));
    /* The daemon runs the real ksud under this program's own name, so only what follows
     * the name travels: with the name sent too, ksud would see it as a subcommand. */
    if (rc == 0) rc = send_word(fd, (uint32_t)(argc > 0 ? argc - 1 : 0));
    for (int i = 1; rc == 0 && i < argc; i++) rc = send_text(fd, argv[i], strlen(argv[i]));
    if (rc != 0) {
        close(fd);
        return 1;
    }
    if (!reads_stdin) (void)shutdown(fd, SHUT_WR);
    int err = -1, status = -1;
    int code = take_channels(fd, &err, &status) < 0 ? 1 : relay(fd, err, status, reads_stdin);
    close(err);
    close(status);
    close(fd);
    return code;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);

    char self[PATH_MAX];
    ssize_t length = readlink("/proc/self/exe", self, sizeof(self) - 1);
    const char *base = NULL;
    if (length > 0) {
        self[length] = '\0';
        base = strrchr(self, '/');
        base = base ? base + 1 : self;
    }
    if (base && strcmp(base, "libksud.so") == 0) return client_ksud_proxy(argc, argv);

    if (argc >= 2 && strcmp(argv[1], "daemon") == 0) return daemon_main();
    if (argc == 2 && strcmp(argv[1], "ping") == 0) return probe_server(2000) == 0 ? 0 : 1;
    if (argc == 4 && strcmp(argv[1], "prop") == 0) return client_property(argv[2], argv[3]);
    if (argc == 3 && strcmp(argv[1], "--allow") == 0) return client_allowlist(1, argv[2]);
    if (argc == 3 && strcmp(argv[1], "--deny") == 0) return client_allowlist(0, argv[2]);
    if (argc == 2 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h"))) return usage(1);
    return client_shell(argc, argv);
}
