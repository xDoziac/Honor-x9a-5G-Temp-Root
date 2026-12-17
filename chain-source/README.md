# Chain source — RMO-NX1_5.4.274-qgki

The code behind the thirteen files the APK stages into `/data/local/tmp` and runs as the
Shizuku UserService. The chain is `scripts/chain.sh`; read its header first — it states the
exact device/build it is for, the exit codes, and the once-per-boot fire rule.

This is a port of **CVE-2026-43499 (GhostLock)**, public since July 2026, to the HONOR X9a 5G
(RMO-NX1). The exploit origin is the community `ghostlock-<device>` work and
CakesTwix/Android-CVE-2026-43499; the app it runs from is LSPosed's LSPrivilege (Apache-2.0).
Everything here is Apache-2.0 (see the repository `LICENSE`).

## Layout

| Dir | What |
|---|---|
| `exploit/` | The GhostLock fire and the DirtyFrag page-cache hook: C, arm64 asm, the Java hook, and their build scripts |
| `layer/` | The userspace root + KernelSU layer: the `su` daemon, the KernelSU core, the ksud shim, the JNI glue, and its build script |
| `scripts/` | `chain.sh`, `ksu_install.sh`, `rmo_mod.sh` — the exact pinned copies shipped in the APK |
| `prebuilt/` | `policy_rt.bin` — the stock SELinux policy binary of the firmware build (a dump, not buildable from source) |

## The thirteen files, and where each comes from

The authoritative copies are the APK assets (`source/app/src/main/assets/chain/RMO-NX1_5.4.274-qgki/`);
`chain.sh` checks every one against a SHA-256 pin at run time. The pins are listed in
`app/SHA256SUMS.txt` and in `chain.sh` itself.

| File | Built from | How |
|---|---|---|
| `gl_ctrl2_armed` | `exploit/gl_ctrl2.c` + `exploit/gl_uuid2_child.S` | `exploit/build_zero.cmd` (`-DARMED -fno-stack-protector -O2`) |
| `df_file12` | `exploit/df_file12.c` | `exploit/build_zero.cmd` or `build_df_file.cmd` |
| `df_connect12` | `exploit/df_connect12.c` | `exploit/build_payloads.cmd` |
| `df_patch` | `exploit/df_patch.c` | `exploit/build_payloads.cmd` |
| `tr_shell_full.bin` | `exploit/tr_shell12.S` | `exploit/build_payloads.cmd` (assemble, `objcopy -O binary`) |
| `patch12.jar` | `exploit/IpSecPatch12.java` | `exploit/build_payloads.cmd` (`javac`, then `d8` to a dex jar) |
| `policy_rt.bin` | — | `prebuilt/policy_rt.bin`, the firmware's own policy binary |
| `rmo_su` | `layer/rmo_su.c` + `layer/rmo_ksu_core.c` | `layer/build_ksu.cmd` |
| `libkshim.so` | `layer/kshim.c` + `layer/rmo_ksu_client.c` | `layer/build_ksu.cmd` |
| `libkernelsu-ksu.so` | `layer/ksu_jni.c` + `layer/rmo_ksu_client.c` | `layer/build_ksu.cmd` |
| `chain.sh` | `scripts/chain.sh` | the sequencer itself |
| `ksu_install.sh` | `scripts/ksu_install.sh` | installs the KernelSU layer + the RAM `/data/adb` |
| `rmo_mod.sh` | `scripts/rmo_mod.sh` | applies modules (mounts + stage scripts), run by the daemon |

`layer/rmo_ksu.h` is the shared header. `df_connect12`, `df_patch`, `tr_shell_full.bin` and
`patch12.jar` were built ad hoc during development; `build_payloads.cmd` documents the method
(reconstructed from the sources and the same NDK target as the saved scripts), not a saved
original script.

## Rebuilding

The build scripts are Windows `.cmd` files using the NDK r27c clang for
`--target=aarch64-linux-android29`. Host paths from the original builds were replaced with an
editable `NDK=` line at the top of each (and `JDK=`/`D8=` in `build_payloads.cmd`); run each
from its own directory. The KernelSU layer builds with `-Wall -Wextra` and no warnings.

A rebuilt file is not guaranteed bit-identical to the shipped one (compiler/NDK version,
flags). Because `chain.sh` pins every file, a rebuilt file means: put the new file into
`source/app/src/main/assets/chain/RMO-NX1_5.4.274-qgki/`, update its pin in `chain.sh` (and
`tools/apkchain.py`), and rebuild the APK. The shipped APKs are the verified ones.

`policy_rt.bin` cannot be rebuilt: it is the stock SELinux policy binary this exact firmware
compiles at boot, dumped from the phone (it cannot be read off an enforcing phone, so it is
bundled). The SID-preserving reload in the fire depends on it matching the build byte for byte.

## What the layer is, and is not

The root is real for the boot (a uid-0 worker in init's context, SELinux permissive). The
KernelSU part is a **userspace emulation**: bind mounts over the installed manager's own
`libkernelsu.so` and `libksud.so` let the manager's real `ksud` do the work while `rmo_su`
answers what the kernel would have. Modules are applied at once by `rmo_mod.sh` (the manager's
`ksud` stages them; there is no next boot here). It is not a kernel KernelSU install: no boot
patching, no Zygisk, `sepolicy.rule`/`initrc` have no counterpart, and a full reboot clears
everything. See the repository `README.md` for the user-facing limits.
