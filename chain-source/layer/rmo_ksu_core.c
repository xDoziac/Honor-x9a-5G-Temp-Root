// rmo_ksu_core.c — the KernelSU state the su daemon owns, and the handler behind the 'K'
// proxy request.
//
// It keeps to the kernel's own rules (KernelSU, kernel/policy/allowlist.c): profiles are keyed
// by uid, the manager and the shell are always allowed, system uids below 2000 never are, and
// the list lives in the file the kernel itself writes (/data/adb/ksu/.allowlist, same header),
// so the real ksud reads a list it understands.
//
// This file is linked into the daemon only.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "rmo_ksu.h"

#define KSU_WORKING_DIR     "/data/adb/ksu"
#define KSU_ALLOW_FILE      KSU_WORKING_DIR "/.allowlist"
/* While modules are in use the working directory is a tmpfs (ksu_install.sh); where the real
 * one was before that is bound to this, when there was one, and the list is kept there too. */
#define KSU_ALLOW_KEEP_DIR  "/dev/rmo_nx1/adb"
#define KSU_ALLOW_KEEP_FILE KSU_ALLOW_KEEP_DIR "/.allowlist"
#define KSU_ALLOW_MAGIC     0x7f4b5355u    /* what the kernel writes: ' KSU' */
#define KSU_ALLOW_VERSION   4u

#define RMO_KSU_DIR         "/data/adb/rmo_nx1/ksu"
#define KSU_MANAGERS_FILE   RMO_KSU_DIR "/managers"
#define KSU_FEATURES_FILE   RMO_KSU_DIR "/features"
#define KSU_LOCK_FILE       RMO_KSU_DIR "/lock"
#define KSU_TRACE_FILE      RMO_KSU_DIR "/trace"      /* exists -> requests go to the log */
#define KSU_TRACE_LOG       RMO_KSU_DIR "/trace.log"
#define KSU_TRACE_MAX       (256 * 1024)

#define PACKAGES_LIST       "/data/system/packages.list"

#define SHELL_UID           2000
#define SYSTEM_UID          1000
#define PER_USER_RANGE      100000
#define MAX_PROFILES        4096
#define MAX_MANAGERS        16

struct ksu_features {
    struct {
        uint64_t value;
        uint8_t supported;
        uint8_t forced;
    } entry[KSU_FEATURE_COUNT];
};

/* ---- small helpers --------------------------------------------------------- */

static uint16_t get16(const uint8_t *p) {
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put32(uint8_t *p, uint32_t value) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8 * i));
}

static int write_fd_all(int fd, const void *buffer, size_t length) {
    const uint8_t *p = buffer;
    while (length) {
        ssize_t n = write(fd, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n;
        length -= (size_t)n;
    }
    return 0;
}

static uint8_t *read_whole_file(const char *path, size_t *size) {
    FILE *file = fopen(path, "rb");
    if (!file) return NULL;
    size_t capacity = 16384, used = 0;
    uint8_t *data = malloc(capacity);
    if (!data) {
        fclose(file);
        return NULL;
    }
    for (;;) {
        if (used + 1 >= capacity) {
            if (capacity >= 8u * 1024 * 1024) break;
            capacity *= 2;
            uint8_t *grown = realloc(data, capacity);
            if (!grown) break;
            data = grown;
        }
        size_t n = fread(data + used, 1, capacity - used - 1, file);
        used += n;
        if (n == 0) break;
    }
    fclose(file);
    /* NUL-terminated one byte past the data, so text files are safe to scan as strings. */
    data[used] = '\0';
    *size = used;
    return data;
}

/* Writes [data] to [path] through a temporary file, so a reader never sees a half list. */
static int replace_file(const char *path, const void *data, size_t size) {
    char staging[PATH_MAX];
    if (snprintf(staging, sizeof(staging), "%s.tmp", path) >= (int)sizeof(staging)) return -1;
    int fd = open(staging, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    int failed = write_fd_all(fd, data, size) != 0;
    failed |= fsync(fd) != 0;
    failed |= close(fd) != 0;
    failed |= rename(staging, path) != 0;
    if (failed) unlink(staging);
    return failed ? -1 : 0;
}

/* Every read-modify-write of the state runs under this lock, which lives in its own file so
 * that replacing the state files never invalidates it. Returns an fd to close, or -1. */
static int lock_state(void) {
    int fd = open(KSU_LOCK_FILE, O_RDWR | O_CLOEXEC | O_CREAT, 0600);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_EX) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

void ksu_trace(const char *format, ...) {
    static int enabled = -1;
    if (enabled < 0) enabled = access(KSU_TRACE_FILE, F_OK) == 0;
    if (!enabled) return;

    int fd = open(KSU_TRACE_LOG, O_WRONLY | O_APPEND | O_CLOEXEC | O_CREAT, 0600);
    if (fd < 0) return;
    if (lseek(fd, 0, SEEK_END) > KSU_TRACE_MAX) {
        (void)!ftruncate(fd, 0);
        (void)!lseek(fd, 0, SEEK_SET);
    }
    char line[1024];
    /* The time (seconds and milliseconds) and the writer's pid come first: several processes
     * write here, and without the time their lines cannot be put in order afterwards. */
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    int used = snprintf(line, sizeof(line), "%lld.%03ld %u ", (long long)now.tv_sec,
                        now.tv_nsec / 1000000, (unsigned)getpid());
    va_list arguments;
    va_start(arguments, format);
    if (used > 0 && used < (int)sizeof(line)) {
        used += vsnprintf(line + used, sizeof(line) - (size_t)used, format, arguments);
    }
    va_end(arguments);
    if (used > 0 && used < (int)sizeof(line) - 1) {
        line[used++] = '\n';
        (void)write_fd_all(fd, line, (size_t)used);
    }
    close(fd);
}

/* ---- app profiles ---------------------------------------------------------- */

/* The caller frees the array; an unreadable or foreign file is an empty list. */
static struct ksu_app_profile *profiles_load(int *count) {
    *count = 0;
    size_t size = 0;
    uint8_t *data = read_whole_file(KSU_ALLOW_FILE, &size);
    if (!data || size < 8 || get32(data) != KSU_ALLOW_MAGIC || get32(data + 4) != KSU_ALLOW_VERSION) {
        free(data);
        return NULL;
    }
    size_t records = (size - 8) / sizeof(struct ksu_app_profile);
    if (records > MAX_PROFILES) records = MAX_PROFILES;
    struct ksu_app_profile *profiles = NULL;
    if (records > 0) {
        /* The file is the kernel's own struct image, so the native layout is the format. */
        profiles = malloc(records * sizeof(*profiles));
        if (profiles) {
            memcpy(profiles, data + 8, records * sizeof(*profiles));
            *count = (int)records;
        }
    }
    free(data);
    return profiles;
}

static int profiles_save(const struct ksu_app_profile *profiles, int count) {
    (void)mkdir(KSU_WORKING_DIR, 0700);
    size_t size = 8 + (size_t)count * sizeof(*profiles);
    uint8_t *data = malloc(size);
    if (!data) return -1;
    put32(data, KSU_ALLOW_MAGIC);
    put32(data + 4, KSU_ALLOW_VERSION);
    if (count > 0) memcpy(data + 8, profiles, (size_t)count * sizeof(*profiles));
    int rc = replace_file(KSU_ALLOW_FILE, data, size);
    /* A second copy for the next boot, beside the first one: as the kernel keeps its own list
     * on a KernelSU device. Nothing else of this boot is written anywhere but RAM. */
    if (rc == 0 && access(KSU_ALLOW_KEEP_DIR, W_OK) == 0) (void)replace_file(KSU_ALLOW_KEEP_FILE, data, size);
    free(data);
    return rc;
}

static int profile_index(const struct ksu_app_profile *profiles, int count, uid_t uid) {
    for (int i = 0; i < count; i++) {
        if ((uid_t)profiles[i].curr_uid == uid) return i;
    }
    return -1;
}

static int profile_valid(const struct ksu_app_profile *profile) {
    if (strnlen(profile->key, sizeof(profile->key)) >= sizeof(profile->key)) return 0;
    if (profile->version != KSU_APP_PROFILE_VER) return 0;
    if (profile->allow_su) {
        if (profile->rp_config.profile.groups_count > KSU_MAX_GROUPS) return 0;
        size_t length = strnlen(profile->rp_config.profile.selinux_domain, KSU_SELINUX_DOMAIN);
        if (length == 0 || length >= KSU_SELINUX_DOMAIN) return 0;
    }
    /* only the default non-root profile is stored under the nobody uid */
    if ((uid_t)profile->curr_uid == KSU_NOBODY_UID && strcmp(profile->key, "$") != 0) return 0;
    return 1;
}

/* Same effect as the kernel's ksu_set_app_profile: one entry per uid, replaced or added. */
static int profile_set(const struct ksu_app_profile *profile) {
    if (!profile_valid(profile)) return -EINVAL;

    int lock = lock_state();
    if (lock < 0) return -EIO;
    int count = 0;
    struct ksu_app_profile *profiles = profiles_load(&count);
    int result = 0;
    int index = profiles ? profile_index(profiles, count, (uid_t)profile->curr_uid) : -1;

    if (index < 0) {
        if (count >= MAX_PROFILES) {
            result = -E2BIG;
            goto out;
        }
        struct ksu_app_profile *grown = realloc(profiles, ((size_t)count + 1) * sizeof(*profiles));
        if (!grown) {
            result = -ENOMEM;
            goto out;
        }
        profiles = grown;
        index = count++;
    }
    memcpy(&profiles[index], profile, sizeof(*profile));
    if (profiles_save(profiles, count) != 0) result = -EIO;
    ksu_trace("profile %s uid=%d allow=%d -> %d", profile->key, (int)profile->curr_uid,
          profile->allow_su, result);

out:
    free(profiles);
    close(lock);
    return result;
}

/* ---- features -------------------------------------------------------------- */

static void features_default(struct ksu_features *features) {
    memset(features, 0, sizeof(*features));
    /* Only what this emulation really does: the su switch. The rest is reported as
     * unsupported, which hides the matching settings in the manager. */
    features->entry[KSU_FEATURE_SU_COMPAT].supported = 1;
    features->entry[KSU_FEATURE_SU_COMPAT].value = 1;
}

static void features_load(struct ksu_features *features) {
    features_default(features);
    size_t size = 0;
    char *data = (char *)read_whole_file(KSU_FEATURES_FILE, &size);
    if (!data) return;
    char *line = data;
    while (line < data + size) {
        char *end = strchr(line, '\n');
        if (end) *end++ = '\0';
        /* the buffer ends in a NUL, so the last line is a string too */
        unsigned id = 0, supported = 0, forced = 0;
        unsigned long long value = 0;
        if (sscanf(line, "%u %llu %u %u", &id, &value, &supported, &forced) == 4 &&
            id < KSU_FEATURE_COUNT) {
            features->entry[id].value = value;
            features->entry[id].supported = supported != 0;
            features->entry[id].forced = forced != 0;
        }
        line = end;
    }
    free(data);
}

static int features_save(const struct ksu_features *features) {
    char text[KSU_FEATURE_COUNT * 64];
    size_t used = 0;
    for (unsigned id = 0; id < KSU_FEATURE_COUNT; id++) {
        used += (size_t)snprintf(text + used, sizeof(text) - used, "%u %llu %u %u\n", id,
                                 (unsigned long long)features->entry[id].value,
                                 features->entry[id].supported, features->entry[id].forced);
    }
    return replace_file(KSU_FEATURES_FILE, text, used);
}

static int su_compat_enabled(void) {
    struct ksu_features features;
    features_load(&features);
    return features.entry[KSU_FEATURE_SU_COMPAT].value != 0;
}

/* ---- managers -------------------------------------------------------------- */

static int managers_load(struct ksu_manager *managers, int maximum) {
    FILE *file = fopen(KSU_MANAGERS_FILE, "r");
    if (!file) return 0;
    char line[1024];
    int count = 0;
    while (count < maximum && fgets(line, sizeof(line), file)) {
        struct ksu_manager manager;
        memset(&manager, 0, sizeof(manager));
        unsigned uid = 0, flavor = 0, uapi = 0;
        /* <package> <uid> <flavor> <uapi> */
        if (sscanf(line, "%255s %u %u %u", manager.package, &uid, &flavor, &uapi) == 4 &&
            flavor != RMO_KSU_FLAVOR_NONE) {
            manager.uid = (uid_t)uid;
            manager.flavor = flavor;
            manager.uapi = uapi;
            managers[count++] = manager;
        }
    }
    fclose(file);
    return count;
}

/* The package name and versionCode the system has on record for [uid]. */
static int package_of_uid(uid_t uid, char *name, size_t size, uint32_t *version) {
    FILE *file = fopen(PACKAGES_LIST, "r");
    if (!file) return 0;
    char line[4096];
    int found = 0;
    while (!found && fgets(line, sizeof(line), file)) {
        /* <package> <uid> <debuggable> <dataDir> <seInfo> <gids> <..> <versionCode> .. */
        char package[KSU_MAX_PACKAGE_NAME];
        unsigned listed = 0;
        if (sscanf(line, "%255s %u", package, &listed) != 2 || (uid_t)listed != uid) continue;
        size_t fields = 0;
        for (char *token = strtok(line, " \t\n"); token; token = strtok(NULL, " \t\n")) {
            if (fields++ != 7) continue;
            char *end = NULL;
            unsigned long code = strtoul(token, &end, 10);
            if (*end == '\0') {
                if (name) snprintf(name, size, "%s", package);
                if (version) *version = (uint32_t)code;
                found = 1;
            }
            break;
        }
    }
    fclose(file);
    return found;
}

static int manager_version(struct ksu_manager *manager) {
    uint32_t version = 0;
    if (!package_of_uid(manager->uid, NULL, 0, &version)) return 0;
    manager->version = version;
    return 1;
}

int ksu_manager_by_uid(uid_t uid, struct ksu_manager *manager) {
    struct ksu_manager managers[MAX_MANAGERS];
    int count = managers_load(managers, MAX_MANAGERS);
    for (int i = 0; i < count; i++) {
        if (managers[i].uid != uid) continue;
        if (!manager_version(&managers[i])) return 0;
        *manager = managers[i];
        return 1;
    }
    return 0;
}

static int manager_by_flavor(uint32_t flavor, struct ksu_manager *manager) {
    struct ksu_manager managers[MAX_MANAGERS];
    int count = managers_load(managers, MAX_MANAGERS);
    for (int i = 0; i < count; i++) {
        if (flavor != RMO_KSU_FLAVOR_NONE && managers[i].flavor != flavor) continue;
        if (!manager_version(&managers[i])) continue;
        *manager = managers[i];
        return 1;
    }
    return 0;
}

/* Who is asking: a registered manager speaks for itself (and cannot pick another's shape);
 * root takes the shape it names, because a manager's ksud runs as root on its behalf. */
static int resolve_caller(uid_t peer, uint32_t flavor, struct ksu_manager *manager, int *is_manager) {
    *is_manager = 0;
    if (peer == 0) return manager_by_flavor(flavor, manager);
    if (!ksu_manager_by_uid(peer, manager)) return 0;
    if (flavor != RMO_KSU_FLAVOR_NONE && flavor != manager->flavor) return 0;
    *is_manager = 1;
    return 1;
}

/* ---- access ---------------------------------------------------------------- */

static int profile_allows(uid_t uid) {
    int count = 0;
    struct ksu_app_profile *profiles = profiles_load(&count);
    int allowed = 0;
    if (profiles) {
        int index = profile_index(profiles, count, uid);
        allowed = index >= 0 && profiles[index].allow_su;
    }
    free(profiles);
    return allowed;
}

int ksu_uid_allowed(uid_t uid) {
    struct ksu_manager manager;
    if (uid == 0 || uid == SHELL_UID) return 1;         /* the kernel: allow_shell */
    if (ksu_manager_by_uid(uid, &manager)) return 1;
    if (uid < SHELL_UID && uid != SYSTEM_UID) return 0; /* forbid_system_uid */
    return profile_allows(uid);
}

int ksu_su_for_apps_enabled(void) {
    return su_compat_enabled();
}

/* --allow/--deny from the command line, through the same store the manager writes. */
int ksu_core_edit(uid_t uid, int allow) {
    char package[KSU_MAX_PACKAGE_NAME];
    uint32_t version = 0;
    struct ksu_app_profile profile;
    memset(&profile, 0, sizeof(profile));
    profile.version = KSU_APP_PROFILE_VER;
    profile.curr_uid = (__s32)uid;
    if (package_of_uid(uid, package, sizeof(package), &version)) {
        snprintf(profile.key, sizeof(profile.key), "%s", package);
    } else {
        snprintf(profile.key, sizeof(profile.key), "uid:%u", (unsigned)uid);
    }
    profile.allow_su = allow != 0;
    if (profile.allow_su) {
        /* the kernel's default root profile */
        profile.rp_config.use_default = true;
        profile.rp_config.profile.uid = 0;
        profile.rp_config.profile.gid = 0;
        profile.rp_config.profile.groups_count = 1;
        profile.rp_config.profile.capabilities.effective = ~0ULL;
        profile.rp_config.profile.capabilities.permitted = ~0ULL;
        snprintf(profile.rp_config.profile.selinux_domain, KSU_SELINUX_DOMAIN, "%s", KSU_KERNEL_SU_DOMAIN);
    } else {
        profile.nrp_config.use_default = true;
        profile.nrp_config.profile.umount_modules = true;
    }
    return profile_set(&profile);
}

int ksu_core_init(void) {
    (void)mkdir(KSU_WORKING_DIR, 0700);
    (void)mkdir(RMO_KSU_DIR, 0700);

    /* The chain's first su daemon kept its own uid list; carry it over once. */
    const char *legacy = "/data/adb/rmo_nx1/su_allow";
    FILE *file = fopen(legacy, "r");
    if (!file) return 0;
    char line[64];
    while (fgets(line, sizeof(line), file)) {
        long uid = strtol(line, NULL, 10);
        if (uid >= 10000 && uid <= 19999 && !profile_allows((uid_t)uid)) {
            (void)ksu_core_edit((uid_t)uid, 1);
        }
    }
    fclose(file);
    if (rename(legacy, "/data/adb/rmo_nx1/su_allow.migrated") != 0) unlink(legacy);
    return 0;
}

/* The real ksud behind an overlaid one. [exe] is the path the manager executed, which is
 * its own installed library; the package in that path has to be a manager, and it has to be
 * the caller's own. */
const char *ksu_real_ksud(const char *exe, uid_t peer, struct ksu_manager *manager) {
    static char real[PATH_MAX];
    char path[PATH_MAX];
    size_t length = strlen(exe);
    if (strncmp(exe, "/data/app/", 10) != 0 || length >= sizeof(path)) return NULL;
    if (length < 21 || strcmp(exe + length - 11, "/libksud.so") != 0) return NULL;
    snprintf(path, sizeof(path), "%s", exe);

    /* .../<package>-<suffix>/lib/<abi>/libksud.so -> <package>-<suffix> */
    for (int i = 0; i < 3; i++) {
        char *slash = strrchr(path, '/');
        if (!slash || slash <= path + 1) return NULL;
        *slash = '\0';
    }
    char *leaf = strrchr(path, '/');
    if (!leaf) return NULL;
    leaf++;
    /* Package names cannot contain '-', the install suffix can: cut at the first one. */
    char *suffix = strchr(leaf, '-');
    if (!suffix) return NULL;
    *suffix = '\0';

    struct ksu_manager managers[MAX_MANAGERS];
    int count = managers_load(managers, MAX_MANAGERS);
    struct ksu_manager *found = NULL;
    for (int i = 0; i < count; i++) {
        if (strcmp(managers[i].package, leaf) == 0) {
            found = &managers[i];
            break;
        }
    }
    if (!found || (peer != 0 && peer != found->uid)) return NULL;
    if (!manager_version(found)) return NULL;

    snprintf(real, sizeof(real), "%s/%s/libksud.so", RMO_KSU_DIR, found->package);
    struct stat status;
    /* Only the copy the chain's root step stashed, owned by root, is ever executed. */
    if (stat(real, &status) != 0 || !S_ISREG(status.st_mode) || status.st_uid != 0) return NULL;
    *manager = *found;
    return real;
}

/* ---- the ioctl handler ----------------------------------------------------- */

static void fill_allow_list(uint8_t *arg, uint32_t cap, uint32_t *len, uid_t manager_uid, int allow) {
    int count = 0;
    struct ksu_app_profile *profiles = profiles_load(&count);
    uint32_t capacity = cap >= 4 ? (cap - 4) / 4 : 0;
    uint32_t wanted = *len >= 2 ? get16(arg) : 0;
    if (wanted > capacity) wanted = capacity;

    uint32_t copied = 0, total = 0;
    for (int i = 0; i < count; i++) {
        if (!(profiles[i].allow_su == (allow != 0)) || (uid_t)profiles[i].curr_uid == manager_uid) continue;
        if (copied < wanted) put32(arg + 4 + 4 * copied++, (uint32_t)profiles[i].curr_uid);
        total++;
    }
    free(profiles);
    arg[0] = (uint8_t)copied;
    arg[1] = (uint8_t)(copied >> 8);
    arg[2] = (uint8_t)total;
    arg[3] = (uint8_t)(total >> 8);
    *len = 4 + 4 * copied;
}

/* Answers one ioctl for [peer]. [arg] holds *len bytes on the way in and gets up to [cap]
 * bytes of output; *ret is the ioctl's own return value (0 or up, or -errno). */
int ksu_core_ioctl(uint32_t op, uint32_t flavor, uid_t peer, uint8_t *arg, uint32_t cap, uint32_t *len,
                   int32_t *ret) {
    struct ksu_manager manager;
    int is_manager = 0;
    if (!resolve_caller(peer, flavor, &manager, &is_manager)) {
        ksu_trace("ioctl op=0x%x uid=%u refused", op, (unsigned)peer);
        *ret = -EACCES;
        return 0;
    }
    ksu_trace("ioctl op=0x%x uid=%u flavor=%u len=%u", op, (unsigned)peer, manager.flavor, *len);

    int resukisu = manager.flavor == RMO_KSU_FLAVOR_RESUKISU;

    switch (op) {
        case KSU_IOCTL_GRANT_ROOT:
            *ret = 0;
            return 0;

        case KSU_IOCTL_GET_INFO:
        case KSU_IOCTL_GET_INFO_LEGACY: {
            uint32_t size = op == KSU_IOCTL_GET_INFO ? 16 : 12;
            struct ksu_get_info_cmd info;
            if (*len < size || cap < size) {
                *ret = -EFAULT;
                return 0;
            }
            memset(&info, 0, sizeof(info));
            info.version = manager.version;
            info.flags = is_manager ? KSU_GET_INFO_FLAG_MANAGER : 0;
            info.features = resukisu ? KSU_FEATURE_SELINUX_HIDE + 1 : KSU_FEATURE_COUNT;
            info.uapi_version = manager.uapi;
            memcpy(arg, &info, size);
            *len = size;
            *ret = 0;
            return 0;
        }

        case KSU_IOCTL_REPORT_EVENT:
            /* EVENT_SERVICES answers whether its caller should start its own services */
            *ret = !resukisu && *len >= 4 && get32(arg) == KSU_EVENT_SERVICES ? 1 : 0;
            return 0;

        case KSU_IOCTL_CHECK_SAFEMODE:
            if (cap < 1) {
                *ret = -EFAULT;
                return 0;
            }
            arg[0] = 0;
            *len = 1;
            *ret = 0;
            return 0;

        case KSU_IOCTL_NEW_GET_ALLOW_LIST:
        case KSU_IOCTL_NEW_GET_DENY_LIST:
            if (*len < 4 || cap < 4) {
                *ret = -EFAULT;
                return 0;
            }
            fill_allow_list(arg, cap, len, manager.uid, op == KSU_IOCTL_NEW_GET_ALLOW_LIST);
            *ret = 0;
            return 0;

        case KSU_IOCTL_UID_GRANTED_ROOT:
        case KSU_IOCTL_UID_SHOULD_UMOUNT: {
            if (*len < 5 || cap < 5) {
                *ret = -EFAULT;
                return 0;
            }
            uid_t uid = (uid_t)get32(arg);
            arg[4] = op == KSU_IOCTL_UID_GRANTED_ROOT ? (uint8_t)ksu_uid_allowed(uid) : 0;
            *ret = 0;
            return 0;
        }

        case KSU_IOCTL_GET_MANAGER_APPID:
            if (cap < 4) {
                *ret = -EFAULT;
                return 0;
            }
            put32(arg, manager.uid % PER_USER_RANGE);
            *len = 4;
            *ret = 0;
            return 0;

        case KSU_IOCTL_GET_APP_PROFILE:
        case KSU_IOCTL_SET_APP_PROFILE: {
            uint32_t size = (uint32_t)sizeof(struct ksu_app_profile);
            if (*len < size || cap < size) {
                *ret = -EFAULT;
                return 0;
            }
            struct ksu_app_profile profile;
            memcpy(&profile, arg, sizeof(profile));
            if (op == KSU_IOCTL_SET_APP_PROFILE) {
                *ret = profile_set(&profile);
                return 0;
            }
            int count = 0;
            struct ksu_app_profile *profiles = profiles_load(&count);
            int index = profiles ? profile_index(profiles, count, (uid_t)profile.curr_uid) : -1;
            if (index < 0) {
                *ret = -ENOENT;
            } else {
                memcpy(arg, &profiles[index], sizeof(profile));
                *ret = 0;
            }
            free(profiles);
            return 0;
        }

        case KSU_IOCTL_GET_FEATURE:
        case KSU_IOCTL_SET_FEATURE: {
            struct ksu_get_feature_cmd cmd;
            if (*len < 16 || cap < 16) {
                *ret = -EFAULT;
                return 0;
            }
            memcpy(&cmd, arg, sizeof(cmd));
            if (op == KSU_IOCTL_SET_FEATURE) {
                int lock = lock_state();
                if (lock < 0) {
                    *ret = -EIO;
                    return 0;
                }
                struct ksu_features features;
                features_load(&features);
                if (cmd.feature_id >= KSU_FEATURE_COUNT || !features.entry[cmd.feature_id].supported) {
                    *ret = -EOPNOTSUPP;
                } else if (features.entry[cmd.feature_id].forced) {
                    *ret = -EPERM;
                } else {
                    features.entry[cmd.feature_id].value = cmd.value;
                    *ret = features_save(&features) == 0 ? 0 : -EIO;
                    ksu_trace("feature %u = %llu", cmd.feature_id, (unsigned long long)cmd.value);
                }
                close(lock);
                return 0;
            }
            struct ksu_features features;
            features_load(&features);
            cmd.value = 0;
            cmd.supported = 0;
            if (cmd.feature_id < KSU_FEATURE_COUNT && features.entry[cmd.feature_id].supported) {
                cmd.value = features.entry[cmd.feature_id].value;
                cmd.supported = resukisu ? 1
                    : (uint8_t)(KSU_FEATURE_FLAG_SUPPORTED |
                                (features.entry[cmd.feature_id].forced ? KSU_FEATURE_FLAG_FORCED : 0));
            }
            memcpy(arg, &cmd, sizeof(cmd));
            *ret = 0;
            return 0;
        }

        case KSU_IOCTL_MANAGE_MARK: {
            struct ksu_manage_mark_cmd cmd;
            if (*len < (uint32_t)sizeof(cmd) || cap < (uint32_t)sizeof(cmd)) {
                *ret = -EFAULT;
                return 0;
            }
            memcpy(&cmd, arg, sizeof(cmd));
            if (cmd.operation < KSU_MARK_GET || cmd.operation > KSU_MARK_REFRESH) {
                *ret = -EINVAL;
                return 0;
            }
            cmd.result = 0;
            memcpy(arg, &cmd, sizeof(cmd));
            *ret = 0;
            return 0;
        }

        case KSU_IOCTL_SET_SEPOLICY:
            /* Live policy patching is not something this emulation does; say so. */
            *ret = -ENOSYS;
            return 0;

        case KSU_IOCTL_GET_WRAPPER_FD:
            *ret = -EINVAL;
            return 0;

        case KSU_IOCTL_GET_SULOG_FD:
            *ret = -ENODEV;
            return 0;

        case KSU_IOCTL_NUKE_EXT4_SYSFS:
        case KSU_IOCTL_ADD_TRY_UMOUNT:
        case KSU_IOCTL_SET_INIT_PGRP:
        case KSU_IOCTL_DISABLE_ESCAPE_TO_ROOT:
            /* Kernel-side module work that has nothing to act on here. */
            *ret = 0;
            return 0;

        case KSU_IOCTL_GET_FULL_VERSION: {
            static const char text[] = "RMO-NX1 userspace KernelSU";
            uint32_t size = (uint32_t)sizeof(text);
            if (*len < size || cap < size) {
                *ret = -EFAULT;
                return 0;
            }
            memcpy(arg, text, size);
            *len = size;
            *ret = 0;
            return 0;
        }

        case KSU_IOCTL_HOOK_TYPE: {
            static const char text[] = "manual_hook";
            uint32_t size = (uint32_t)sizeof(text);
            if (*len < size || cap < size) {
                *ret = -EFAULT;
                return 0;
            }
            memcpy(arg, text, size);
            *len = size;
            *ret = 0;
            return 0;
        }

        case KSU_IOCTL_GET_KERNEL_PATCH_IMPLEMENT:
            if (cap < 1) {
                *ret = -EFAULT;
                return 0;
            }
            arg[0] = 1;    /* KERNEL_PATCH_ORIGINAL */
            *len = 1;
            *ret = 0;
            return 0;

        case KSU_IOCTL_DYNAMIC_MANAGER:
            *ret = -ENOENT;
            return 0;

        case KSU_IOCTL_GET_MANAGERS: {
            if (*len < 4 || cap < 9) {
                *ret = -EFAULT;
                return 0;
            }
            struct ksu_manager managers[MAX_MANAGERS];
            int count = managers_load(managers, MAX_MANAGERS);
            uint32_t capacity = (cap - 4) / 5;
            uint32_t copied = 0, total = 0;
            for (int i = 0; i < count; i++) {
                if (!manager_version(&managers[i])) continue;
                if (copied < capacity) {
                    put32(arg + 4 + 5 * copied, managers[i].uid);
                    arg[8 + 5 * copied] = 0;
                    copied++;
                }
                total++;
            }
            arg[0] = (uint8_t)copied;
            arg[1] = (uint8_t)(copied >> 8);
            arg[2] = (uint8_t)total;
            arg[3] = (uint8_t)(total >> 8);
            *len = 4 + 5 * copied;
            *ret = 0;
            return 0;
        }

        default:
            ksu_trace("ioctl op=0x%x uid=%u unknown", op, (unsigned)peer);
            *ret = -ENOTTY;
            return 0;
    }
}
