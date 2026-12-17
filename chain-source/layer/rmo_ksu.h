// rmo_ksu.h — shared by the su daemon, the ksud preload shim and the managers' JNI glue.
//
// It carries the KernelSU wire format (uapi as of KernelSU v3.3.1; Resukisu v4.2.0-rc3 is the
// same structs at UAPI 4 plus a few downstream ioctls) and the 'K' proxy request: one ioctl
// that an unprivileged process hands to the daemon instead of making it on a kernel fd.
#ifndef RMO_KSU_H
#define RMO_KSU_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <linux/ioctl.h>
#include <linux/types.h>

/* The daemon's abstract socket and its request modes. */
#define RMO_SOCKET_NAME         "rmo_nx1_su_v1"
#define RMO_MODE_KSU_IOCTL      'K'   /* one KernelSU ioctl, carried to the daemon */
#define RMO_MODE_KSUD_PROXY     'R'   /* run a manager's real ksud as root, stdio on the socket */

/* ---- uapi/app_profile.h ---------------------------------------------------- */

#define KSU_APP_PROFILE_VER     4
#define KSU_MAX_PACKAGE_NAME    256
#define KSU_MAX_GROUPS          32
#define KSU_SELINUX_DOMAIN      64
#define KSU_KERNEL_SU_DOMAIN    "u:r:ksu:s0"
#define KSU_NOBODY_UID          9999  /* the default non-root profile is stored under this uid */

struct ksu_root_profile {
    __s32 uid;
    __s32 gid;
    __u32 groups_count;
    __s32 groups[KSU_MAX_GROUPS];
    struct {
        __u64 effective;
        __u64 permitted;
        __u64 inheritable;
    } capabilities;
    char selinux_domain[KSU_SELINUX_DOMAIN];
    __s32 namespaces;
    __u64 flags;
};

struct ksu_non_root_profile {
    bool umount_modules;
};

struct ksu_app_profile {
    __u32 version;
    char key[KSU_MAX_PACKAGE_NAME];
    __s32 curr_uid;
    bool allow_su;
    union {
        struct {
            bool use_default;
            char template_name[KSU_MAX_PACKAGE_NAME];
            struct ksu_root_profile profile;
        } rp_config;
        struct {
            bool use_default;
            struct ksu_non_root_profile profile;
        } nrp_config;
    };
};

/* ---- uapi/feature.h -------------------------------------------------------- */

enum {
    KSU_FEATURE_SU_COMPAT = 0,
    KSU_FEATURE_KERNEL_UMOUNT = 1,
    KSU_FEATURE_SULOG = 2,
    KSU_FEATURE_ADB_ROOT = 3,
    KSU_FEATURE_SELINUX_HIDE = 4,
    KSU_FEATURE_SHELL_SU_ADB_ONLY = 6,
    KSU_FEATURE_COUNT = 7,      /* KSU_FEATURE_MAX at UAPI 5; UAPI 4 has no gap at 5 */
};

/* ---- uapi/supercall.h ------------------------------------------------------ */

#define KSU_GET_INFO_FLAG_LKM           (1U << 0)
#define KSU_GET_INFO_FLAG_MANAGER       (1U << 1)
#define KSU_GET_INFO_FLAG_LATE_LOAD     (1U << 2)
#define KSU_GET_INFO_FLAG_PR_BUILD      (1U << 3)
#define KSU_GET_INFO_FLAG_BUNDLED       (1U << 4)

#define KSU_FEATURE_FLAG_SUPPORTED      (1U << 0)
#define KSU_FEATURE_FLAG_FORCED         (1U << 1)

#define KSU_EVENT_POST_FS_DATA          1
#define KSU_EVENT_BOOT_COMPLETED        2
#define KSU_EVENT_MODULE_MOUNTED        3
#define KSU_EVENT_SERVICES              4

#define KSU_MARK_GET    1
#define KSU_MARK_MARK   2
#define KSU_MARK_UNMARK 3
#define KSU_MARK_REFRESH 4

struct ksu_get_info_cmd {
    __u32 version;
    __u32 flags;
    __u32 features;
    __u32 uapi_version;
};

struct ksu_report_event_cmd { __u32 event; };
struct ksu_check_safemode_cmd { __u8 in_safe_mode; };

/* count is the capacity on the way in and the number copied on the way out. */
struct ksu_new_get_allow_list_cmd {
    __u16 count;
    __u16 total_count;
    __u32 uids[];
};

struct ksu_uid_granted_root_cmd { __u32 uid; __u8 granted; };
struct ksu_uid_should_umount_cmd { __u32 uid; __u8 should_umount; };
struct ksu_get_manager_appid_cmd { __u32 appid; };
struct ksu_get_feature_cmd { __u32 feature_id; __u64 value; __u8 supported; };
struct ksu_set_feature_cmd { __u32 feature_id; __u64 value; };
struct ksu_manage_mark_cmd { __u32 operation; __s32 pid; __u32 result; };

/* Resukisu downstream */
struct ksu_get_full_version_cmd { char version_full[255]; };
struct ksu_hook_type_cmd { char hook_type[32]; };
struct ksu_get_kernel_patch_implement { __u8 type; };
struct ksu_manager_entry { __u32 uid; __u8 signature_index; } __attribute__((packed));
struct ksu_get_managers_cmd {
    __u16 count;
    __u16 total_count;
    struct ksu_manager_entry managers[];
} __attribute__((packed));

#define KSU_IOCTL_GRANT_ROOT                   _IOC(_IOC_NONE, 'K', 1, 0)
#define KSU_IOCTL_GET_INFO                     _IOR('K', 2, struct ksu_get_info_cmd)
#define KSU_IOCTL_GET_INFO_LEGACY              _IOC(_IOC_READ, 'K', 2, 0)
#define KSU_IOCTL_REPORT_EVENT                 _IOC(_IOC_WRITE, 'K', 3, 0)
#define KSU_IOCTL_SET_SEPOLICY                 _IOC(_IOC_READ | _IOC_WRITE, 'K', 4, 0)
#define KSU_IOCTL_CHECK_SAFEMODE               _IOC(_IOC_READ, 'K', 5, 0)
#define KSU_IOCTL_NEW_GET_ALLOW_LIST           _IOWR('K', 6, struct ksu_new_get_allow_list_cmd)
#define KSU_IOCTL_NEW_GET_DENY_LIST            _IOWR('K', 7, struct ksu_new_get_allow_list_cmd)
#define KSU_IOCTL_UID_GRANTED_ROOT             _IOC(_IOC_READ | _IOC_WRITE, 'K', 8, 0)
#define KSU_IOCTL_UID_SHOULD_UMOUNT            _IOC(_IOC_READ | _IOC_WRITE, 'K', 9, 0)
#define KSU_IOCTL_GET_MANAGER_APPID            _IOC(_IOC_READ, 'K', 10, 0)
#define KSU_IOCTL_GET_APP_PROFILE              _IOC(_IOC_READ | _IOC_WRITE, 'K', 11, 0)
#define KSU_IOCTL_SET_APP_PROFILE              _IOC(_IOC_WRITE, 'K', 12, 0)
#define KSU_IOCTL_GET_FEATURE                  _IOC(_IOC_READ | _IOC_WRITE, 'K', 13, 0)
#define KSU_IOCTL_SET_FEATURE                  _IOC(_IOC_WRITE, 'K', 14, 0)
#define KSU_IOCTL_GET_WRAPPER_FD               _IOC(_IOC_WRITE, 'K', 15, 0)
#define KSU_IOCTL_MANAGE_MARK                  _IOC(_IOC_READ | _IOC_WRITE, 'K', 16, 0)
#define KSU_IOCTL_NUKE_EXT4_SYSFS              _IOC(_IOC_WRITE, 'K', 17, 0)
#define KSU_IOCTL_ADD_TRY_UMOUNT               _IOC(_IOC_WRITE, 'K', 18, 0)
#define KSU_IOCTL_SET_INIT_PGRP                _IO('K', 19)
#define KSU_IOCTL_GET_SULOG_FD                 _IOW('K', 20, __u32)
#define KSU_IOCTL_DISABLE_ESCAPE_TO_ROOT       _IO('K', 21)

/* Resukisu downstream (not all of them exist at every version) */
#define KSU_IOCTL_GET_FULL_VERSION             _IOC(_IOC_READ, 'K', 100, 0)
#define KSU_IOCTL_HOOK_TYPE                    _IOC(_IOC_READ, 'K', 101, 0)
#define KSU_IOCTL_DYNAMIC_MANAGER              _IOC(_IOC_READ | _IOC_WRITE, 'K', 103, 0)
#define KSU_IOCTL_GET_MANAGERS                 _IOC(_IOC_READ | _IOC_WRITE, 'K', 105, 0)
#define KSU_IOCTL_GET_KERNEL_PATCH_IMPLEMENT   _IOC(_IOC_READ, 'K', 106, 0)

/* ---- personalities -------------------------------------------------------- */

/* Which manager family a request speaks for. The two installed managers expect different
 * UAPI numbers and answer different extra ioctls, so the "kernel" takes the shape of whoever
 * is asking. */
#define RMO_KSU_FLAVOR_NONE        0
#define RMO_KSU_FLAVOR_UPSTREAM    1   /* me.weishu.kernelsu */
#define RMO_KSU_FLAVOR_RESUKISU    2   /* com.resukisu.resukisu */

/* Largest argument any KSU ioctl carries: an app profile. */
#define RMO_KSU_ARG_MAX            4096

/* ---- what each piece asks of the others ------------------------------------ */

#include <sys/types.h>

/* One installed manager the emulation speaks for. Written by the chain's root step
 * (package, uid, flavor, uapi); the version is looked up when it is needed. */
struct ksu_manager {
    char package[KSU_MAX_PACKAGE_NAME];
    uid_t uid;
    uint32_t flavor;      /* RMO_KSU_FLAVOR_* */
    uint32_t uapi;        /* the UAPI number this manager expects of its kernel */
    uint32_t version;     /* its versionCode: what we report as the kernel's version */
};

/* The daemon's KernelSU state (rmo_ksu_core.c, linked into the daemon only). */
int ksu_core_init(void);
/* Answers one ioctl for [peer]: [arg] holds *len bytes in and gets up to [cap] bytes of
 * output, *ret is the ioctl's return value (0 or up, or -errno). */
int ksu_core_ioctl(uint32_t op, uint32_t flavor, uid_t peer, uint8_t *arg, uint32_t cap,
                   uint32_t *len, int32_t *ret);
int ksu_uid_allowed(uid_t uid);
int ksu_su_for_apps_enabled(void);
int ksu_manager_by_uid(uid_t uid, struct ksu_manager *manager);
int ksu_core_edit(uid_t uid, int allow);
/* The real ksud stashed for the manager whose (overlaid) library [exe] names, or NULL. */
const char *ksu_real_ksud(const char *exe, uid_t peer, struct ksu_manager *manager);
/* One line of the daemon's trace (root only, while the trace marker file exists): the time
 * in seconds and milliseconds, the writer's pid, then the text. */
void ksu_trace(const char *format, ...);

/* From an unprivileged process (the managers' JNI glue, the preload inside ksud): carry one
 * ioctl to the daemon. Returns the ioctl's value, or -1 with errno set. */
int rmo_ksu_ioctl(uint32_t op, void *arg, uint32_t len, uint32_t cap, uint32_t flavor);
/* 1 when the daemon answers at all (used to tell "not installed" from "not running"). */
int rmo_daemon_answers(int timeout_ms);

#endif /* RMO_KSU_H */
