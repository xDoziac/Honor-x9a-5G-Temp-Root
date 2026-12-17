package org.lsposed.lsprivilege.chain

import java.io.File

/**
 * A device chain: one shell script plus the binaries it sequences, rooted through the
 * Shizuku UserService (shell uid, no seccomp) for a device build that the native backends
 * do not cover. The app never runs the chain itself; it stages the files from the APK and
 * the UserService runs the script, which stops at the first gate that does not hold.
 *
 * A chain is bound to one build: the kernel write needs exact offsets, the page-cache
 * trampoline lands at fixed file offsets and the bundled policy is the one this build
 * compiles at boot. [matches] is checked app-side (to offer the chain) and again in the
 * UserService (before anything is staged), and the script repeats it on the device.
 */
data class DeviceChain(
    val id: String,
    val buildFingerprint: String,
    val kernelRelease: String,
    /** Shell-owned directory the chain works in. */
    val homeDir: String,
    /** Files under assets/chain/[id]/ that are staged into [homeDir]; the script comes first. */
    val files: List<String>,
    /**
     * Staged client that hands a script to the chain's root worker once the chain has
     * completed in this boot. Must be one of [files].
     */
    val rootRunner: String = "df_file12",
    /**
     * The one root manager this chain installs a userspace layer for, or null when the
     * chain gives root only. It is opened when the chain completes: its installer stops
     * the manager so that it starts on the new files.
     */
    val managerPackage: String? = null,
) {
    init {
        require(rootRunner in files) { "root runner $rootRunner is not staged" }
    }

    val assetDir: String get() = "chain/$id"
    val script: String get() = files.first()

    fun matches(fingerprint: String, kernelRelease: String): Boolean =
        fingerprint == buildFingerprint && kernelRelease == this.kernelRelease

    companion object {
        const val RMO_NX1 = "RMO-NX1_5.4.274-qgki"

        /** The upstream KernelSU manager, the only manager the RMO-NX1 layer serves. */
        const val KERNELSU_MANAGER = "me.weishu.kernelsu"

        /** Shell-owned directory that is writable and executable for uid 2000. */
        const val DefaultHomeDir = "/data/local/tmp"
    }
}

object DeviceChains {
    /**
     * HONOR X9a 5G (RMO-NX1), MagicOS 7.1.0.337(C185E7R2P4), kernel 5.4.274-qgki.
     * CVE-2026-43499 (GhostLock) -> DirtyFrag trampoline in the libc++ page cache ->
     * uid-0 init-context worker -> enforcing-only flip + SID-preserving policy reload.
     *
     * On top of the root the chain starts a su daemon (rmo_su) and installs a userspace
     * KernelSU layer for the installed upstream manager: ksu_install.sh bind-mounts the
     * glue (libkernelsu-ksu.so) and the shim (libkshim.so) over two of its libraries and
     * puts su on PATH for apps. The modules the manager installs live in a tmpfs over
     * /data/adb for the boot; rmo_mod.sh, which the daemon runs after each of its module
     * commands, applies what ksud staged (files mounted, scripts run). RAM-only like the
     * root itself.
     */
    val RmoNx1 = DeviceChain(
        id = DeviceChain.RMO_NX1,
        buildFingerprint = "HONOR/RMO-NX1/HNRMO-Q:13/HONORRMO-N21/7.1.0.337C185E7R2P4:user/release-keys",
        kernelRelease = "5.4.274-qgki-g6bced53b6b8b",
        homeDir = DeviceChain.DefaultHomeDir,
        files = listOf(
            "chain.sh",
            "gl_ctrl2_armed",
            "df_connect12",
            "df_file12",
            "df_patch",
            "patch12.jar",
            "tr_shell_full.bin",
            "policy_rt.bin",
            "rmo_su",
            "libkshim.so",
            "libkernelsu-ksu.so",
            "ksu_install.sh",
            "rmo_mod.sh",
        ),
        managerPackage = DeviceChain.KERNELSU_MANAGER,
    )

    val all: List<DeviceChain> = listOf(RmoNx1)

    fun byId(id: String): DeviceChain? = all.firstOrNull { it.id == id }

    /** The chain for this exact device build, or null when the device is not one of them. */
    fun match(fingerprint: String, kernelRelease: String): DeviceChain? =
        all.firstOrNull { it.matches(fingerprint, kernelRelease) }

    /**
     * Whether a chain's effect is present right now. These devices boot enforcing, so a
     * permissive kernel means the chain has run in this boot; the effect is RAM-only.
     */
    fun isRootActiveInThisBoot(): Boolean =
        runCatching { File("/sys/fs/selinux/enforce").readText().trim() == "0" }.getOrDefault(false)
}
