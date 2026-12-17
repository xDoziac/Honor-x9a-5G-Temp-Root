<!-- Modified 2026-12 for the HONOR X9a 5G (RMO-NX1) temp-root chain; this is not upstream LSPrivilege. -->
# LSPrivilege, with a chain for the HONOR X9a 5G

This is a fork of [LSPosed/LSPrivilege](https://github.com/LSPosed/LSPrivilege) with one device chain added. The first section is about the fork; everything after it is upstream's readme, about upstream's app.

## HONOR X9a 5G (RMO-NX1): temporary root

For one build only: **HONOR X9a 5G, MagicOS 7.1.0.337(C185E7R2P4), kernel 5.4.274-qgki-g6bced53b6b8b**, fingerprint `HONOR/RMO-NX1/HNRMO-Q:13/HONORRMO-N21/7.1.0.337C185E7R2P4:user/release-keys`. The chain checks both and stops on anything else. Bootloader locked or unlocked makes no difference; nothing is flashed.

**Use it**

1. Install the upstream [KernelSU](https://github.com/tiann/KernelSU) manager (built against 3.3.1) and this APK.
2. Start [Shizuku](https://shizuku.rikka.app/) through ADB (wireless debugging or a cable).
3. Open this app, tap the status card to let it use Shizuku, and tap **Run**.
4. The KernelSU manager opens by itself when the chain is done.

**What you get, until a full reboot:** root for the apps the manager allows (`su`), a working KernelSU manager (Superuser list, allow and deny), and KernelSU modules: install, enable, disable, uninstall and the action button in the manager, applied at once. A module's files are mounted over the system, directory by directory, and its `post-fs-data.sh`, `service.sh`, `boot-completed.sh`, `action.sh` and `uninstall.sh` run as root. Nothing asks for a reboot: a reboot ends all of it.

**How it works.** CVE-2026-43499 (GhostLock) is public since July 2026 ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-43499), Red Hat RHSB-2026-010). The chain uses it to get a uid-0 worker and to switch SELinux to permissive for the boot, then starts a `su` daemon and gives the installed KernelSU manager a userspace stand-in for the kernel part it expects (two bind mounts over its own libraries; its real `ksud` does the work). Everything lives in RAM: `/data/adb` becomes a tmpfs, so the modules installed in a boot never reach `/data`. What the chain leaves on `/data` is inert: its own files in `/data/local/tmp` (as an ADB push would) and, where `/data/adb/ksu` existed before, the manager's list of allowed apps.

**Limits, by design**

- One exploit run per boot. Running the chain again in the same boot only checks the state.
- The kernel is **permissive** for the rest of the boot.
- Modules: their mounts are visible to every app (the manager's "umount modules" setting does nothing); `sepolicy.rule` files are not applied (the policy is not patched); `initrc` files have no effect; there is no Zygisk, so a module that needs Zygisk or LSPosed does not work. A module that puts a file at the root of a partition, or a new directory there, has that partition covered whole (the stock mounts under it are put back on top). Uninstalling is immediate, so there is nothing to undo; installing over a module that is already active runs its start scripts again.
- `ksud install`, boot patching, soft reboot and policy changes are refused: KernelSU is not installed on the device.

**Credits.** Exploit chain and the RMO-NX1 work: this fork. App: LSPrivilege by LSPosed, Apache-2.0 (the files this fork changed say so in their first line). KernelSU manager by [tiann](https://github.com/tiann/KernelSU) (GPL-3.0), used as it is, not shipped here. `policy_rt.bin` in the chain is the stock SELinux policy binary of that firmware build.

---

# LSPrivilege

[中文](README_ZH.md)

LSPrivilege is a modular Android kernel privilege-escalation app for gaining temporary root on supported kernels and loading root managers such as KernelSU or APatch. It is designed to support multiple exploit backends rather than targeting a single vulnerability (currently shipping CVE-2026-43499, with additional backends planned).

## Use the app

1. Install a root manager APK from [KernelSU](https://github.com/tiann/KernelSU), [SukiSU Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra), [BakaSU/ReSukiSU](https://github.com/Baka-SU/BakaSU), [KowSU](https://github.com/KOWX712/KernelSU), or [APatch](https://github.com/bmax121/APatch).
2. Install the LSPrivilege APK and open it.
3. Check that your kernel is supported, then tap **Run**.

Support requires an exact `uname -r` match. Check the [supported devices](docs/kernel_profiles/SUPPORTED_DEVICES.md) for your kernel build.

If Shizuku is enabled, start it with ADB before running LSPrivilege. Tap LSPrivilege's status card to grant access.

Any root manager that ships `libksud.so` or `libapd.so` provides `ksud`/`apd` for module loading. The built-in list (KernelSU, SukiSU Ultra, ReSukiSU, BakaSU, KowSU, APatch) is auto-detected, and other managers can be picked in **Settings → Root manager**. Without `ksud`/`apd`, W1/W2 still grant uid 0 but no module is loaded.

## Add a kernel profile

You can import a profile without rebuilding the app:

- **Parse OTA link** accepts a full OTA ZIP URL.
- **Parse local image** accepts `boot.img` and an optional `xbl_config.img`.
- **Import offsets.conf (v2)** accepts a HOCON profile. **Import offsets.json (v1)** converts an older JSON report in the app.

Extractor output is an unverified candidate. The app checks missing or invalid fields before execution. Generating a profile does not prove device support. See the [porting guide](docs/kernel_profiles/README.md) for validation and built-in registration.

See the [MediaTek guide](docs/kernel_profiles/MEDIATEK.md) for image-based address recovery and the rooted-device fallback.

## Command-line tools

<details>
<summary>Run the native binary with an exported profile</summary>

Requires the Android NDK, `make`, Gradle, and ADB. An adb shell run skips the app's seccomp bypass stage.

```sh
make -C src lsprivilege
./gradlew exportKernelProfiles
adb push build/native/lsprivilege /data/local/tmp/lsprivilege
adb push "build/kernel-profiles/<release>.bin" /data/local/tmp/profile.bin
adb shell chmod 755 /data/local/tmp/lsprivilege
adb shell /data/local/tmp/lsprivilege --load-prebuilt-profile /data/local/tmp/profile.bin
```

</details>

<details>
<summary>Build and run the offset extractor</summary>

Requires Rust. The extractor accepts a boot image, a full OTA ZIP, or an HTTP(S) URL.

```sh
(cd tools/extract_rs && cargo build --release)
build/extract/release/lsprivilege-extract boot.img --xbl-config xbl_config.img --format conf --out profile.conf
build/extract/release/lsprivilege-extract OTA.zip --format conf --out profile.conf
```

Import `profile.conf` in the app. Omit `--xbl-config` if you do not have that image. The extractor rejects a patched `remove_waiter()` with exit code `6`.

</details>

## Reference

- [Profile schema](docs/kernel_profiles/PROFILE_SCHEMA.md) and [execution defaults](docs/kernel_profiles/defaults.md)
- [Native core](src/core/README.md)
- [Add a component](docs/development/adding-a-component.md), [engineering rules](docs/development/engineering-standards.md), and [writing rules](docs/development/documentation-standards.md)

## Credits and license

Licensed under [Apache License 2.0](LICENSE). Based on:

- [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia)
- [JoinChang/ghostlock-oneplus](https://github.com/JoinChang/ghostlock-oneplus)
- [x-spy/CVE-2026-43499-popsicle](https://github.com/x-spy/CVE-2026-43499-popsicle)
