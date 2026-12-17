package org.lsposed.lsprivilege.chain

/**
 * Root-side scripts for the RMO-NX1 chain. They run in the uid-0 worker's shell, which is
 * a fork of init and starts with an empty environment.
 */
object RootScripts {
    /** The Android tools refuse to start without these; the worker's shell has none. */
    private const val Preamble =
        "export PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:" +
            "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin\n"

    /**
     * Soft restart: zygote, system_server and every app come back (init respawns zygote by
     * itself) while the kernel keeps its state, so the root survives. Used after a change
     * that app processes only pick up when they are forked again.
     */
    val SoftReboot: String = Preamble + "kill -9 \$(pidof zygote64) \$(pidof zygote)\n"

    /** Full restart through init: clean shutdown, and the kernel state (the root) is gone. */
    val Reboot: String = Preamble + "/system/bin/setprop sys.powerctl reboot,shell || /system/bin/reboot\n"
}
