# Honor X9a 5G Temp Root

Temporary root with working KernelSU modules for the **HONOR X9a 5G (RMO-NX1)** on one firmware build, from a standalone APK, with a locked bootloader. Nothing is flashed, nothing persists: a full reboot ends it.

- **Device:** HONOR X9a 5G (RMO-NX1)
- **Build:** MagicOS 7.1.0.337(C185E7R2P4), fingerprint `HONOR/RMO-NX1/HNRMO-Q:13/HONORRMO-N21/7.1.0.337C185E7R2P4:user/release-keys`
- **Kernel:** `5.4.274-qgki-g6bced53b6b8b`
- **Root manager:** the upstream [KernelSU](https://github.com/tiann/KernelSU) manager, 3.3.1
- **App:** X9a Temp Root (`com.rmonx1.temproot`) — a fork of LSPrivilege with its own package name,
  label and release signing key, so it does not install as or pass for upstream LSPrivilege.

The app checks the fingerprint and the kernel and stops on anything else.

## Use it

1. Install the upstream KernelSU manager (3.3.1) and [the APK](app/) from this repository.
2. Start [Shizuku](https://shizuku.rikka.app/) through ADB (wireless debugging or a cable).
3. Open the app, tap the status card to let it use Shizuku, and tap **Run**.
4. The KernelSU manager opens by itself when the chain is done.

The APK carries the whole chain; there is nothing to push to the phone.

## What you get, until a full reboot

- **Root** for the apps the manager allows (`su`), and a working KernelSU manager: Superuser list, allow and deny.
- **KernelSU modules**, from the manager's module screen: install, enable, disable, uninstall and the action button, all applied at once. A module's files are mounted over the system, directory by directory, and its `post-fs-data.sh`, `service.sh`, `boot-completed.sh`, `action.sh` and `uninstall.sh` run as root.
- Modules live in RAM: `/data/adb` is a tmpfs for the boot, so nothing a module installs reaches `/data`.

## How it works

The chain uses **CVE-2026-43499 (GhostLock)**, public since July 2026 ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-43499), Red Hat RHSB-2026-010), to get a uid-0 worker and to switch SELinux to permissive for the boot. On top of that it starts a `su` daemon and gives the installed KernelSU manager a userspace stand-in for the kernel part it expects: two bind mounts over the manager's own libraries, so that the manager's real `ksud` does the work and the daemon answers what the kernel would have. Modules are applied the moment the manager changes them, by what `ksud` leaves for its next boot: there is no next boot for them here.

`chain-source/` has the code of the chain with a readme of its own.

## Limits

- **One exploit run per boot.** Running the chain again in the same boot only checks the state.
- **The kernel is permissive** for the rest of the boot.
- **Modules:** their mounts are visible to every app (the manager's "umount modules" setting does nothing here); `sepolicy.rule` files are not applied; `initrc` files have no effect; there is no Zygisk, so a module that needs Zygisk or LSPosed does not work. A module that puts a file at the root of a partition, or a new directory there, has that partition covered whole (the stock mounts under it are put back on top). Uninstalling is immediate, so there is nothing to undo. Installing over a module that is already active runs its start scripts again.
- **Refused by design:** `ksud install`, boot patching, soft reboot, policy changes. KernelSU is not installed on the device.
- Nothing here supports another device or build.

For your own device only. The bug is public and patched upstream; check whether a firmware update for your device already contains the fix before relying on any of this.

## Repository

| Path | What |
|---|---|
| `app/` | The APKs (release and debug) and `SHA256SUMS.txt` |
| `source/` | The app: [LSPrivilege](https://github.com/LSPosed/LSPrivilege) by LSPosed, with the device chain added. The chain's files are in `source/app/src/main/assets/chain/RMO-NX1_5.4.274-qgki/`. |
| `chain-source/` | The chain's own sources: exploit, the root and KernelSU layer, the scripts, build scripts |
| `LICENSE` | Apache License 2.0 |

## Build from source

**The app:** JDK 21, the Android SDK with platform 37.2, NDK r27c, Rust and a POSIX `make` (upstream's readme has the details). In `source/`: `./gradlew assembleRelease`. The shipped APKs are signed with the project's release key, which is **not** in this repository. Building from source signs with your own keystore if `local.properties` sets `KEYSTORE_PATH`, `KEYSTORE_PASS`, `KEY_ALIAS` and `KEY_PASSWORD`, otherwise with the debug key. The Kotlin namespace stays `org.lsposed.lsprivilege`; only the installed `applicationId` and the label are this fork's own.

**The chain:** see [chain-source/README.md](chain-source/README.md). The chain checks the SHA-256 of its own files, so a rebuilt file has to be put into `chain.sh` (and the APK rebuilt) with it.

## Credits and license

- Exploit and RMO-NX1 chain: this repository. Everything here is under [Apache License 2.0](LICENSE).
- App: [LSPrivilege](https://github.com/LSPosed/LSPrivilege) by LSPosed, Apache-2.0. The files changed in this fork say so in their first line. Upstream's credits (CyberMeowfia, ghostlock-oneplus, CVE-2026-43499-popsicle) apply to the exploit's origin.
- KernelSU manager by [tiann](https://github.com/tiann/KernelSU), GPL-3.0: used as installed from its own releases, not shipped here.
- `policy_rt.bin` in the chain is the stock SELinux policy binary of the firmware build above.
