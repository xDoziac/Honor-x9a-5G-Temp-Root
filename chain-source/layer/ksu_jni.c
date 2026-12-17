// ksu_jni.c — stands in for a KernelSU manager's libkernelsu.so.
//
// It offers the JNI entry points the manager's Kotlin expects (KernelSU's jni.cc, and for
// Resukisu its jni.c), but where the original calls a KernelSU kernel, this one carries the
// same ioctl to the su daemon. Built once per manager family:
//   -DKSU_JNI_PACKAGE=me_weishu_kernelsu -DKSU_JNI_PATH=me/weishu/kernelsu -DKSU_JNI_FLAVOR=1
//
// The original native library is not modified: the chain's root step bind-mounts this file
// over it in the manager's library directory, which lasts until the next reboot.

#include <jni.h>
#include <android/log.h>
#include <errno.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "rmo_ksu.h"

#ifndef KSU_JNI_PACKAGE
#error "KSU_JNI_PACKAGE must name the manager's Java package, with underscores"
#endif
#ifndef KSU_JNI_PATH
#error "KSU_JNI_PATH must name the manager's Java package, with slashes"
#endif
#ifndef KSU_JNI_FLAVOR
#error "KSU_JNI_FLAVOR must be an RMO_KSU_FLAVOR_* value"
#endif

#define STR2(x) #x
#define STR(x) STR2(x)
/* JOIN expands both sides before pasting; a direct a##b would keep "JAVA_PREFIX" literal. */
#define JOIN_IMPL(a, b) a##b
#define JOIN(a, b) JOIN_IMPL(a, b)
#define JAVA_PREFIX JOIN(Java_, KSU_JNI_PACKAGE)
#define NATIVE(method) JOIN(JAVA_PREFIX, JOIN(_Natives_, method))
#define MAGICA(method) JOIN(JAVA_PREFIX, JOIN(_magica_, method))
#define PROFILE_CLASS STR(KSU_JNI_PATH) "/Natives$Profile"
#define MANAGER_UAPI (KSU_JNI_FLAVOR == RMO_KSU_FLAVOR_RESUKISU ? 4u : 5u)
#define CAP_LAST_CAP 40

static void log_line(const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    __android_log_vprint(ANDROID_LOG_DEBUG, "RmoKsu", format, arguments);
    va_end(arguments);
}

/* ---- talking to the daemon ------------------------------------------------- */

static int32_t proxy(uint32_t op, void *arg, uint32_t len, uint32_t cap) {
    int32_t rc = rmo_ksu_ioctl(op, arg, len, cap, KSU_JNI_FLAVOR);
    if (rc < 0) log_line("%s: op=0x%x failed: %s", STR(KSU_JNI_PACKAGE), op, strerror(errno));
    return rc;
}

static int info_of(struct ksu_get_info_cmd *info) {
    memset(info, 0, sizeof(*info));
    return proxy(KSU_IOCTL_GET_INFO, info, (uint32_t)sizeof(*info), (uint32_t)sizeof(*info));
}

/* value 0..1; 0 when the feature is not supported, which the caller cannot tell apart
 * from "off" — the same as the original. */
static jboolean feature_value(uint32_t id) {
    struct ksu_get_feature_cmd command;
    memset(&command, 0, sizeof(command));
    command.feature_id = id;
    if (proxy(KSU_IOCTL_GET_FEATURE, &command, sizeof(command), sizeof(command)) < 0) return JNI_FALSE;
    return command.supported && command.value ? JNI_TRUE : JNI_FALSE;
}

static jboolean feature_set(uint32_t id, jboolean enabled) {
    struct ksu_set_feature_cmd command;
    memset(&command, 0, sizeof(command));
    command.feature_id = id;
    command.value = enabled ? 1 : 0;
    return proxy(KSU_IOCTL_SET_FEATURE, &command, sizeof(command), sizeof(command)) == 0
               ? JNI_TRUE : JNI_FALSE;
}

/* ---- Natives ---------------------------------------------------------------- */

JNIEXPORT jint JNICALL NATIVE(getVersion)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    struct ksu_get_info_cmd info;
    if (info_of(&info) < 0) return -1;
    return (jint)info.version;
}

JNIEXPORT jint JNICALL NATIVE(getKernelUAPIVersion)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    struct ksu_get_info_cmd info;
    if (info_of(&info) < 0) return 0;
    return (jint)info.uapi_version;
}

JNIEXPORT jint JNICALL NATIVE(getManagerUAPIVersion)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return (jint)MANAGER_UAPI;
}

JNIEXPORT jint JNICALL NATIVE(getSuperuserCount)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    uint8_t buffer[4];
    memset(buffer, 0, sizeof(buffer));
    if (proxy(KSU_IOCTL_NEW_GET_ALLOW_LIST, buffer, sizeof(buffer), sizeof(buffer)) < 0) return 0;
    return (jint)(buffer[2] | (buffer[3] << 8));    /* total_count */
}

JNIEXPORT jboolean JNICALL NATIVE(isSafeMode)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    uint8_t value = 0;
    (void)proxy(KSU_IOCTL_CHECK_SAFEMODE, &value, 1, 1);
    return value ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL NATIVE(isLkmMode)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    struct ksu_get_info_cmd info;
    if (info_of(&info) < 0 || info.version == 0) return JNI_FALSE;
    return info.flags & KSU_GET_INFO_FLAG_LKM ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL NATIVE(isLkmBundled)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    struct ksu_get_info_cmd info;
    if (info_of(&info) < 0) return JNI_FALSE;
    return info.flags & KSU_GET_INFO_FLAG_LKM && info.flags & KSU_GET_INFO_FLAG_BUNDLED
               ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL NATIVE(isLateLoadMode)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    struct ksu_get_info_cmd info;
    if (info_of(&info) < 0 || info.version == 0) return JNI_FALSE;
    return info.flags & KSU_GET_INFO_FLAG_LATE_LOAD ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL NATIVE(isManager)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    struct ksu_get_info_cmd info;
    if (info_of(&info) < 0 || info.version == 0) return JNI_FALSE;
    return info.flags & KSU_GET_INFO_FLAG_MANAGER ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL NATIVE(isPrBuild)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    struct ksu_get_info_cmd info;
    if (info_of(&info) < 0 || info.version == 0) return JNI_FALSE;
    return info.flags & KSU_GET_INFO_FLAG_PR_BUILD ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL NATIVE(uidShouldUmount)(JNIEnv *env, jobject thiz, jint uid) {
    (void)env;
    (void)thiz;
    uint8_t command[8];
    memset(command, 0, sizeof(command));
    command[0] = (uint8_t)uid;
    command[1] = (uint8_t)((uint32_t)uid >> 8);
    command[2] = (uint8_t)((uint32_t)uid >> 16);
    command[3] = (uint8_t)((uint32_t)uid >> 24);
    if (proxy(KSU_IOCTL_UID_SHOULD_UMOUNT, command, sizeof(command), sizeof(command)) < 0) return JNI_FALSE;
    return command[4] ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL NATIVE(isSuEnabled)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return feature_value(KSU_FEATURE_SU_COMPAT);
}

JNIEXPORT jboolean JNICALL NATIVE(setSuEnabled)(JNIEnv *env, jobject thiz, jboolean enabled) {
    (void)env;
    (void)thiz;
    return feature_set(KSU_FEATURE_SU_COMPAT, enabled);
}

JNIEXPORT jboolean JNICALL NATIVE(isKernelUmountEnabled)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return feature_value(KSU_FEATURE_KERNEL_UMOUNT);
}

JNIEXPORT jboolean JNICALL NATIVE(setKernelUmountEnabled)(JNIEnv *env, jobject thiz, jboolean enabled) {
    (void)env;
    (void)thiz;
    return feature_set(KSU_FEATURE_KERNEL_UMOUNT, enabled);
}

JNIEXPORT jboolean JNICALL NATIVE(isSelinuxHideEnabled)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return feature_value(KSU_FEATURE_SELINUX_HIDE);
}

JNIEXPORT jint JNICALL NATIVE(setSelinuxHideEnabled)(JNIEnv *env, jobject thiz, jboolean enabled) {
    (void)env;
    (void)thiz;
    return feature_set(KSU_FEATURE_SELINUX_HIDE, enabled) ? 0 : -errno;
}

JNIEXPORT jstring JNICALL NATIVE(getUserName)(JNIEnv *env, jobject thiz, jint uid) {
    (void)thiz;
    struct passwd *password = getpwuid((uid_t)uid);
    if (password && password->pw_name && password->pw_name[0] != '\0') {
        return (*env)->NewStringUTF(env, password->pw_name);
    }
    return NULL;
}

static jfieldID field(JNIEnv *env, jclass cls, const char *name, const char *signature) {
    return (*env)->GetFieldID(env, cls, name, signature);
}

static jmethodID method(JNIEnv *env, jclass cls, const char *name, const char *signature) {
    return (*env)->GetMethodID(env, cls, name, signature);
}

static void add_integer(JNIEnv *env, jobject list, jint value) {
    jclass integer_class = (*env)->FindClass(env, "java/lang/Integer");
    if (!integer_class) return;
    jmethodID constructor = method(env, integer_class, "<init>", "(I)V");
    jobject integer = constructor ? (*env)->NewObject(env, integer_class, constructor, value) : NULL;
    if (integer) {
        jclass list_class = (*env)->GetObjectClass(env, list);
        jmethodID add = list_class ? method(env, list_class, "add", "(Ljava/lang/Object;)Z") : NULL;
        if (add) (*env)->CallBooleanMethod(env, list, add, integer);
    }
    (*env)->DeleteLocalRef(env, integer);
    (*env)->DeleteLocalRef(env, integer_class);
}

static jint list_integer(JNIEnv *env, jobject list, jmethodID get, jmethodID value_of, jint index) {
    jobject integer = (*env)->CallObjectMethod(env, list, get, index);
    jint value = integer ? (*env)->CallIntMethod(env, integer, value_of) : -1;
    if (integer) (*env)->DeleteLocalRef(env, integer);
    return value;
}

JNIEXPORT jobject JNICALL NATIVE(getAppProfile)(JNIEnv *env, jobject thiz, jstring pkg, jint uid) {
    (void)thiz;
    if (!pkg || (*env)->GetStringLength(env, pkg) > KSU_MAX_PACKAGE_NAME) return NULL;

    struct ksu_app_profile profile;
    memset(&profile, 0, sizeof(profile));
    const char *name = (*env)->GetStringUTFChars(env, pkg, NULL);
    if (!name) return NULL;
    strncpy(profile.key, name, KSU_MAX_PACKAGE_NAME - 1);
    (*env)->ReleaseStringUTFChars(env, pkg, name);
    profile.version = KSU_APP_PROFILE_VER;
    profile.curr_uid = uid;

    /* As in the original: anything but a clean 0 means "no profile, use the default". */
    int use_default = proxy(KSU_IOCTL_GET_APP_PROFILE, &profile, sizeof(profile), sizeof(profile)) != 0;

    jclass cls = (*env)->FindClass(env, PROFILE_CLASS);
    if (!cls) return NULL;
    jmethodID constructor = method(env, cls, "<init>", "()V");
    jobject obj = constructor ? (*env)->NewObject(env, cls, constructor) : NULL;
    if (!obj) return NULL;

    jstring key = (*env)->NewStringUTF(env, profile.key);
    if (key) (*env)->SetObjectField(env, obj, field(env, cls, "name", "Ljava/lang/String;"), key);
    (*env)->SetIntField(env, obj, field(env, cls, "currentUid", "I"), (jint)profile.curr_uid);

    jfieldID allow_su_field = field(env, cls, "allowSu", "Z");
    jfieldID non_root_default_field = field(env, cls, "nonRootUseDefault", "Z");
    if (use_default) {
        /* no profile found, so just use default profile: don't allow root */
        (*env)->SetBooleanField(env, obj, allow_su_field, JNI_FALSE);
        (*env)->SetBooleanField(env, obj, non_root_default_field, JNI_TRUE);
        return obj;
    }

    if (profile.allow_su) {
        (*env)->SetBooleanField(env, obj, field(env, cls, "rootUseDefault", "Z"),
                                profile.rp_config.use_default ? JNI_TRUE : JNI_FALSE);
        if (profile.rp_config.template_name[0]) {
            jstring template = (*env)->NewStringUTF(env, profile.rp_config.template_name);
            if (template) {
                (*env)->SetObjectField(env, obj, field(env, cls, "rootTemplate", "Ljava/lang/String;"), template);
            }
        }
        (*env)->SetIntField(env, obj, field(env, cls, "uid", "I"), (jint)profile.rp_config.profile.uid);
        (*env)->SetIntField(env, obj, field(env, cls, "gid", "I"), (jint)profile.rp_config.profile.gid);

        uint32_t groups = profile.rp_config.profile.groups_count;
        if (groups > KSU_MAX_GROUPS) groups = KSU_MAX_GROUPS;
        jobject group_list = (*env)->GetObjectField(env, obj, field(env, cls, "groups", "Ljava/util/List;"));
        for (uint32_t i = 0; i < groups; i++) {
            add_integer(env, group_list, (jint)profile.rp_config.profile.groups[i]);
        }

        jobject capability_list = (*env)->GetObjectField(env, obj,
                                                         field(env, cls, "capabilities", "Ljava/util/List;"));
        for (int i = 0; i <= CAP_LAST_CAP; i++) {
            if (profile.rp_config.profile.capabilities.effective & (1ULL << i)) {
                add_integer(env, capability_list, (jint)i);
            }
        }

        jstring domain = (*env)->NewStringUTF(env, profile.rp_config.profile.selinux_domain);
        if (domain) (*env)->SetObjectField(env, obj, field(env, cls, "context", "Ljava/lang/String;"), domain);
        (*env)->SetIntField(env, obj, field(env, cls, "namespace", "I"),
                            (jint)profile.rp_config.profile.namespaces);
        (*env)->SetBooleanField(env, obj, allow_su_field, JNI_TRUE);
        (*env)->SetLongField(env, obj, field(env, cls, "flags", "J"),
                             (jlong)profile.rp_config.profile.flags);
    } else {
        (*env)->SetBooleanField(env, obj, non_root_default_field,
                                profile.nrp_config.use_default ? JNI_TRUE : JNI_FALSE);
        (*env)->SetBooleanField(env, obj, field(env, cls, "umountModules", "Z"),
                                profile.nrp_config.profile.umount_modules ? JNI_TRUE : JNI_FALSE);
    }
    return obj;
}

JNIEXPORT jboolean JNICALL NATIVE(setAppProfile)(JNIEnv *env, jobject thiz, jobject profile) {
    (void)thiz;
    jclass cls = (*env)->FindClass(env, PROFILE_CLASS);
    if (!cls || !profile) return JNI_FALSE;

    jobject key = (*env)->GetObjectField(env, profile, field(env, cls, "name", "Ljava/lang/String;"));
    if (!key || (*env)->GetStringLength(env, key) > KSU_MAX_PACKAGE_NAME) return JNI_FALSE;

    struct ksu_app_profile value;
    memset(&value, 0, sizeof(value));
    const char *name = (*env)->GetStringUTFChars(env, key, NULL);
    if (!name) return JNI_FALSE;
    strncpy(value.key, name, KSU_MAX_PACKAGE_NAME - 1);
    (*env)->ReleaseStringUTFChars(env, key, name);

    value.version = KSU_APP_PROFILE_VER;
    value.curr_uid = (*env)->GetIntField(env, profile, field(env, cls, "currentUid", "I"));
    jboolean allow_su = (*env)->GetBooleanField(env, profile, field(env, cls, "allowSu", "Z"));
    value.allow_su = allow_su ? true : false;

    if (allow_su) {
        value.rp_config.use_default =
            (*env)->GetBooleanField(env, profile, field(env, cls, "rootUseDefault", "Z")) ? true : false;
        jobject template = (*env)->GetObjectField(env, profile,
                                                  field(env, cls, "rootTemplate", "Ljava/lang/String;"));
        if (template) {
            const char *text = (*env)->GetStringUTFChars(env, template, NULL);
            if (text) {
                strncpy(value.rp_config.template_name, text, KSU_MAX_PACKAGE_NAME - 1);
                (*env)->ReleaseStringUTFChars(env, template, text);
            }
        }
        value.rp_config.profile.uid = (*env)->GetIntField(env, profile, field(env, cls, "uid", "I"));
        value.rp_config.profile.gid = (*env)->GetIntField(env, profile, field(env, cls, "gid", "I"));

        jobject groups = (*env)->GetObjectField(env, profile, field(env, cls, "groups", "Ljava/util/List;"));
        jclass list_class = (*env)->GetObjectClass(env, groups);
        jint count = (*env)->CallIntMethod(env, groups, method(env, list_class, "size", "()I"));
        if (count > KSU_MAX_GROUPS) return JNI_FALSE;
        value.rp_config.profile.groups_count = (uint32_t)count;
        jmethodID get = method(env, list_class, "get", "(I)Ljava/lang/Object;");
        jclass integer_class = (*env)->FindClass(env, "java/lang/Integer");
        jmethodID int_value = method(env, integer_class, "intValue", "()I");
        for (jint i = 0; i < count; i++) {
            value.rp_config.profile.groups[i] = list_integer(env, groups, get, int_value, i);
        }

        jobject capabilities = (*env)->GetObjectField(env, profile,
                                                      field(env, cls, "capabilities", "Ljava/util/List;"));
        jclass capability_class = (*env)->GetObjectClass(env, capabilities);
        count = (*env)->CallIntMethod(env, capabilities, method(env, capability_class, "size", "()I"));
        jmethodID capability_get = method(env, capability_class, "get", "(I)Ljava/lang/Object;");
        for (jint i = 0; i < count; i++) {
            jint bit = list_integer(env, capabilities, capability_get, int_value, i);
            if (bit >= 0 && bit <= 63) value.rp_config.profile.capabilities.effective |= 1ULL << bit;
        }

        jobject domain = (*env)->GetObjectField(env, profile, field(env, cls, "context", "Ljava/lang/String;"));
        if (domain) {
            const char *text = (*env)->GetStringUTFChars(env, domain, NULL);
            if (text) {
                strncpy(value.rp_config.profile.selinux_domain, text, KSU_SELINUX_DOMAIN - 1);
                (*env)->ReleaseStringUTFChars(env, domain, text);
            }
        }
        value.rp_config.profile.namespaces = (*env)->GetIntField(env, profile, field(env, cls, "namespace", "I"));
        value.rp_config.profile.flags = (uint64_t)(*env)->GetLongField(env, profile, field(env, cls, "flags", "J"));
    } else {
        value.nrp_config.use_default =
            (*env)->GetBooleanField(env, profile, field(env, cls, "nonRootUseDefault", "Z")) ? true : false;
        value.nrp_config.profile.umount_modules =
            (*env)->GetBooleanField(env, profile, field(env, cls, "umountModules", "Z")) ? true : false;
    }

    return proxy(KSU_IOCTL_SET_APP_PROFILE, &value, sizeof(value), sizeof(value)) == 0
               ? JNI_TRUE : JNI_FALSE;
}

/* The manager asks its app zygote to start ksud for a "late load" install. There is no
 * kernel to late-load here, so there is nothing to start. */
JNIEXPORT void JNICALL MAGICA(AppZygotePreload_forkDontCareAndExecKsud)
    (JNIEnv *env, jclass clazz, jstring ksud_path, jstring package_name) {
    (void)env;
    (void)clazz;
    (void)ksud_path;
    (void)package_name;
    log_line("magica late-load requested; nothing to do");
}

#if KSU_JNI_FLAVOR == RMO_KSU_FLAVOR_RESUKISU
/* Resukisu's additions over upstream. */

JNIEXPORT jboolean JNICALL NATIVE(isSuLogEnabled)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return feature_value(KSU_FEATURE_SULOG);
}

JNIEXPORT jboolean JNICALL NATIVE(setSuLogEnabled)(JNIEnv *env, jobject thiz, jboolean enabled) {
    (void)env;
    (void)thiz;
    return feature_set(KSU_FEATURE_SULOG, enabled);
}

JNIEXPORT jstring JNICALL NATIVE(getFullVersion)(JNIEnv *env, jobject thiz) {
    (void)thiz;
    struct ksu_get_full_version_cmd command;
    memset(&command, 0, sizeof(command));
    if (proxy(KSU_IOCTL_GET_FULL_VERSION, &command, sizeof(command), sizeof(command)) < 0) return NULL;
    command.version_full[sizeof(command.version_full) - 1] = '\0';
    return (*env)->NewStringUTF(env, command.version_full);
}

JNIEXPORT jstring JNICALL NATIVE(getHookType)(JNIEnv *env, jobject thiz) {
    (void)thiz;
    struct ksu_hook_type_cmd command;
    memset(&command, 0, sizeof(command));
    if (proxy(KSU_IOCTL_HOOK_TYPE, &command, sizeof(command), sizeof(command)) < 0) return NULL;
    command.hook_type[sizeof(command.hook_type) - 1] = '\0';
    return (*env)->NewStringUTF(env, command.hook_type);
}

JNIEXPORT jobject JNICALL NATIVE(getKernelPatchImplementation)(JNIEnv *env, jobject thiz) {
    (void)thiz;
    uint8_t type = 0;
    (void)proxy(KSU_IOCTL_GET_KERNEL_PATCH_IMPLEMENT, &type, 1, 1);
    jclass cls = (*env)->FindClass(env, STR(KSU_JNI_PATH) "/Natives$KernelPatchImplementation");
    if (!cls) return NULL;
    jobjectArray values = (jobjectArray)(*env)->CallStaticObjectMethod(
        env, cls, (*env)->GetStaticMethodID(env, cls, "values",
                                            "()[L" STR(KSU_JNI_PATH) "/Natives$KernelPatchImplementation;"));
    if (!values || type >= (uint8_t)(*env)->GetArrayLength(env, values)) return NULL;
    return (*env)->GetObjectArrayElement(env, values, (jsize)type);
}

/* A second, hash-registered manager is a Resukisu feature this emulation does not keep. */
JNIEXPORT jobject JNICALL NATIVE(getDynamicManager)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return NULL;
}

JNIEXPORT jobject JNICALL NATIVE(getManagersList)(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return NULL;
}

JNIEXPORT jint JNICALL NATIVE(restoreAllowlistFromFd)(JNIEnv *env, jobject thiz, jint fd, jintArray failed_uid) {
    (void)env;
    (void)thiz;
    (void)fd;
    (void)failed_uid;
    return 0;
}
#endif
