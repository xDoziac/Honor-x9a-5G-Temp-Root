#!/system/bin/sh
# Run as root (through df_file12), once the su daemon is up. Gives the installed KernelSU
# manager (me.weishu.kernelsu) a "kernel": installs the userspace KernelSU layer next to the
# su daemon and bind-mounts it over the manager's own libkernelsu.so and libksud.so. The
# mounts are RAM-only: a reboot removes them, and nothing on disk inside the manager changes.
#
# One manager at a time, and only this one. Whatever another manager was given before is
# taken back here first: overlays unmounted, its stash and glue removed, its entry dropped
# from the managers file, its processes restarted on their original files.
#
#   ksu_install.sh [--no-mount] [--restart-daemon] [--no-restart] [--relaunch]
# --no-restart leaves a running manager alone: its overlay is refreshed, but it keeps the
# libraries it started with (and the shells it made with them) until it is started again.
# Nothing changes for a manager that already runs on these exact files. One that was started
# before a file it has mapped was replaced is stopped and comes back on the new files when it
# is opened; with --relaunch it is started again right here, in the foreground.
#
# Last comes su for apps: a tmpfs holding qvirtmgr and su is bound over /product/bin, the
# first directory of every PATH, so that an app the manager allowed gets root when it runs
# "su". --no-path leaves /product/bin as it is.
#
# Before all that, KernelSU's own directory /data/adb becomes a tmpfs for the rest of the boot,
# holding only what the layer puts there: the modules the manager installs are files under it,
# and none of them is to reach /data. (This kernel also refuses /data as a layer of a module's
# overlay mount and takes tmpfs, so they could not be mounted from the real directory at all.)
# The one thing kept on the real directory is the list of allowed apps, where that directory
# existed before. With the modules come what applies them (rmo_mod.sh, which the daemon runs
# after each of the manager's module commands), ksud under the path its installer scripts call
# it by, and a metamodule of this device's own: nothing is mounted without one.
#
#   exit 0 all of it; 2 the layer itself failed; 3 the manager has its layer, but apps
#   have no su on their PATH.
export PATH=/product/bin:/apex/com.android.runtime/bin:/system/bin
export ANDROID_DATA=/data ANDROID_ROOT=/system
D=/data/local/tmp
S=/data/adb/rmo_nx1
MANAGER=me.weishu.kernelsu
FLAVOR=1        # RMO_KSU_FLAVOR_UPSTREAM: what KernelSU itself speaks
UAPI=5          # the kernel interface version KernelSU v3.3.1 expects
GLUE=libkernelsu-ksu.so
LABEL=u:object_r:apk_data_file:s0
changed=no      # set when a file a running manager may have mapped was replaced
# The worker's shell has no umask: files made here are for root alone.
umask 077
say() { echo "[ksu] $*"; }
mounted() { awk -v p="$1" '$5 == p { found = 1 } END { exit !found }' /proc/self/mountinfo; }
# ... and mounted from the layer's own directory, which is what this script binds. The path is
# the one inside the filesystem: under /data/adb on the real one, the directory itself in the
# tmpfs it is while the modules are in use.
ours() { awk -v p="$1" '$5 == p && $4 ~ "^(/adb)?/rmo_nx1/" { found = 1 } END { exit !found }' /proc/self/mountinfo; }
digest() { sha256sum "$1" 2>/dev/null | cut -c1-16; }
SU=$S/rmo_su
[ -x "$SU" ] || SU=$D/rmo_su

# The worker's shell has an empty environment; nothing here needs what zygote was given any
# more, because everything that talks to the system goes through a su shell, which has it.

# <package>-<suffix>/lib/arm64 under /data/app: where the installer unpacked the native libs.
app_dir() {  # app_dir PACKAGE
  for candidate in /data/app/*/"$1"-*; do
    if [ -f "$candidate/lib/arm64/libksud.so" ]; then echo "$candidate/lib/arm64"; return 0; fi
  done
  return 1
}

# Stops every process of an app. `am` is the proper way (the activity manager drops its tasks
# too), but it needs binder, which the worker's own shell has no label for: so it goes through
# the su daemon, whose shells take the shell label. Killing by uid is what is left otherwise.
force_stop() {  # force_stop PACKAGE UID
  if "$SU" -c "am force-stop $1" </dev/null >/dev/null 2>&1; then return 0; fi
  for status in /proc/[0-9]*/status; do
    if grep -q "^Uid:[[:space:]]*$2[[:space:]]" "$status" 2>/dev/null; then
      pid=${status#/proc/}; kill "${pid%/status}" 2>/dev/null
    fi
  done
}

launch() {  # launch PACKAGE
  component=$("$SU" -c "cmd package resolve-activity --brief $1" </dev/null 2>/dev/null | tail -n 1)
  case "$component" in
    "$1"/*) "$SU" -c "am start -n $component" </dev/null >/dev/null 2>&1 ;;
    *) "$SU" -c "monkey -p $1 -c android.intent.category.LAUNCHER 1" </dev/null >/dev/null 2>&1 ;;
  esac
}

running() {  # running PACKAGE
  uid=$(grep "^$1 " /data/system/packages.list | cut -d' ' -f2)
  [ -n "$uid" ] && grep -q "^Uid:[[:space:]]*$uid[[:space:]]" /proc/[0-9]*/status 2>/dev/null
}

# Binds SOURCE over TARGET. A bind stays with the inode it was made from, so when the layer's
# file was replaced an older overlay is taken down first; the very same file stays mounted.
overlay() {  # overlay SOURCE TARGET
  if ours "$2"; then
    [ "$(digest "$2")" = "$(digest "$1")" ] && return 0
    umount "$2" 2>/dev/null || umount -l "$2" 2>/dev/null
  fi
  mount -o bind "$1" "$2" || return 1
  changed=yes
}

# place FILE as a root-owned file with MODE and the label of an app's native library, or
# LABEL when one is given. A file that is already there, byte for byte, is left alone: a
# running manager keeps it mapped.
place() {  # place SOURCE TARGET MODE [LABEL]
  if [ -f "$2" ] && [ "$(digest "$2")" = "$(digest "$1")" ]; then chmod "$3" "$2" 2>/dev/null; return 0; fi
  cp "$1" "$2.tmp" || return 1
  chown 0:0 "$2.tmp" && chmod "$3" "$2.tmp" && chcon "${4:-$LABEL}" "$2.tmp" && mv -f "$2.tmp" "$2" || {
    rm -f "$2.tmp"; return 1; }
  changed=yes
}

# "<device> <type>" of the top mount at PATH: nothing when PATH is not a mount point.
mount_at() {
  awk -v p="$1" '$5 == p { for (i = 6; i < NF; i++) if ($i == "-") { d = $3; t = $(i + 1) } } END { print d, t }' \
    /proc/self/mountinfo
}

# ---- su where apps find it ------------------------------------------------------
# An app asks for root by running "su" and gets the first one on its PATH. On this device
# /product/bin is that first directory, and qvirtmgr is the only file in it: a tmpfs
# holding qvirtmgr unchanged and a copy of this program named su is bound over it, here
# in init's namespace, where /product is shared and slaved into zygote and so into every
# app that came from it: they all receive the mount as it is made, without being started
# again. Nothing on /product itself changes, and a reboot removes the mount.
#
# It is one mount, made once both files are there, so that no app sees the directory half
# done. With this toybox, mount -o rbind is not recursive and the propagation options have
# no single-argument form, so qvirtmgr is a copy and not a bind: its digest is taken from
# the original while that is still in view, and checked on every run.
su_on_path() {
  T=$S/path
  B=/product/bin
  mkdir -p "$T" || return 1
  # Which tmpfs is in view is read from the filesystem the directory resolves to, not from the
  # mount table: an entry there may be covered (the one over /data/adb covers an older tmpfs).
  parent=$(stat -c %d "$S")
  [ "$(stat -c %d "$T")" != "$parent" ] || mount -t tmpfs -o mode=0751,uid=0,gid=2000 tmpfs "$T" || return 1
  [ "$(stat -c %d "$T")" != "$parent" ] || return 1
  set -- $(mount_at "$B")
  if [ "$(stat -c %d "$B")" = "$(stat -c %d "$T")" ]; then in_view=no; else in_view=yes; fi
  # The original is in view only until the tmpfs is first bound over it.
  if [ "$in_view" = yes ] && { [ ! -f "$T/qvirtmgr" ] || [ ! -s "$S/ksu/qvirtmgr.sha256" ]; }; then
    cp "$B/qvirtmgr" "$T/qvirtmgr" || return 1
    chown 0:2000 "$T/qvirtmgr" && chmod 0755 "$T/qvirtmgr" &&
      chcon u:object_r:vendor_qvirtmgr_exec:s0 "$T/qvirtmgr" || return 1
    digest "$B/qvirtmgr" > "$S/ksu/qvirtmgr.sha256"
  fi
  [ "$(digest "$T/qvirtmgr")" = "$(cat "$S/ksu/qvirtmgr.sha256" 2>/dev/null)" ] || {
    say "FAIL the qvirtmgr copy is not the original"; return 1; }
  # This does not touch the manager, so `changed` stays what the overlay step left it.
  if [ ! -f "$T/su" ] || [ "$(digest "$T/su")" != "$(digest "$D/rmo_su")" ]; then
    cp "$D/rmo_su" "$T/su.tmp" && chown 0:0 "$T/su.tmp" && chmod 0755 "$T/su.tmp" &&
      chcon u:object_r:su_exec:s0 "$T/su.tmp" && mv -f "$T/su.tmp" "$T/su" || {
      rm -f "$T/su.tmp"; return 1; }
  fi
  chcon u:object_r:system_file:s0 "$T"
  if [ "$in_view" = yes ]; then
    [ -z "$1" ] || say "note: something else is mounted on $B; su goes on top of it"
    mount -o bind "$T" "$B" || return 1
  fi
  set -- $(mount_at "$B")
  [ "$(stat -c %d "$B")" = "$(stat -c %d "$T")" ] || { say "FAIL binding the tmpfs over $B"; return 1; }
  say "su: $B is the tmpfs now: qvirtmgr $(digest "$B/qvirtmgr") kept, su $(digest "$B/su") for whoever is allowed"
}

uid_of() { grep "^$1 " /data/system/packages.list | cut -d' ' -f2; }

# The daemon keeps its state under /data/adb/rmo_nx1: when that moves, it starts again there.
# pidof looks at the command line here, so the daemon is "rmo_su daemon" and not the name it
# gave itself; a client that happens to run must not be caught.
restart_daemon() {
  for pid in $(pidof rmo_su 2>/dev/null); do
    case "$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)" in *" daemon "*) kill "$pid" ;; esac
  done
  # As the chain starts it: from the worker, so uid 0 with init's label, detached.
  setsid "$D/rmo_su" daemon </dev/null >/dev/null 2>&1 &
  i=0; while [ $i -lt 40 ]; do "$D/rmo_su" ping >/dev/null 2>&1 && break; sleep 0.25; i=$((i+1)); done
  say "daemon restarted: $(ps -A -o PID,USER,LABEL,ARGS | grep 'rmo_su daemon' | grep -v grep)"
}

# ---- KernelSU's directory in RAM ------------------------------------------------------
# 1 when it is RAM already, 0 when it was made so now, 2 when that failed.
ram_adb() {
  set -- $(mount_at /data/adb)
  [ "$2" = tmpfs ] && return 1
  # Where the real directory stays reachable: for the list of allowed apps, which the daemon
  # goes on writing there, so that the next boot starts with it as it did before the modules.
  mkdir -p /dev/rmo_nx1 || return 2
  if [ -d /data/adb/ksu ]; then
    mkdir -p /dev/rmo_nx1/adb && mount -o bind /data/adb/ksu /dev/rmo_nx1/adb || return 2
    had_list=no; [ -f /dev/rmo_nx1/adb/.allowlist ] && had_list=yes
  fi
  mount -t tmpfs -o mode=0700 tmpfs /data/adb || return 2
  mkdir -p /data/adb/ksu && chmod 0700 /data/adb/ksu || return 2
  [ "$had_list" = yes ] && cp -p /dev/rmo_nx1/adb/.allowlist /data/adb/ksu/.allowlist
  say "/data/adb is a tmpfs now: the modules stay in RAM for the rest of this boot"
  # ksud rebuilds <its preinit directory>/modules.rc after every module command, and that is on
  # /metadata, a real partition; only a KernelSU kernel reads the file, at boot. The directory
  # is empty on this device, so a tmpfs over it takes the file instead of the partition.
  set -- $(mount_at /metadata/watchdog)
  [ "$2" = tmpfs ] || mount -t tmpfs -o mode=0770,uid=0,gid=1000 tmpfs /metadata/watchdog
  return 0
}

case " $* " in *" --restart-daemon "*) restart_daemon ;; esac
ram_adb; covered=$?
[ $covered -ne 2 ] || { say "FAIL /data/adb could not be made RAM"; exit 2; }
# A daemon that started before the directory moved holds the old one: this one starts on the new.
[ $covered -eq 0 ] && restart_daemon
SU=$S/rmo_su
[ -x "$SU" ] || SU=$D/rmo_su
"$SU" ping >/dev/null 2>&1 || { say "FAIL the su daemon is not running"; exit 2; }

mkdir -p "$S/ksu" "$S/jni" && chmod 0700 "$S/ksu" "$S/jni"
place "$D/libkshim.so" "$S/libkshim.so" 0600 || { say "FAIL libkshim.so"; exit 2; }
# The wrapper is the su binary itself: it recognises itself by the name it is mounted under.
place "$D/rmo_su" "$S/ksu/wrapper" 0755 || { say "FAIL wrapper"; exit 2; }
say "installed shim $(digest "$S/libkshim.so"), wrapper $(digest "$S/ksu/wrapper")"

# ---- one manager: this one ----------------------------------------------------
uid=$(uid_of "$MANAGER")
[ -n "$uid" ] || { say "FAIL $MANAGER is not installed"; exit 2; }
dir=$(app_dir "$MANAGER")
[ -n "$dir" ] || { say "FAIL $MANAGER has no installed native libraries"; exit 2; }
: > "$S/ksu/managers" && chmod 0600 "$S/ksu/managers"
echo "$MANAGER $uid $FLAVOR $UAPI" >> "$S/ksu/managers"
chmod 0600 "$S/ksu/trace" 2>/dev/null

# ---- whatever else was a manager is no longer --------------------------------
# Every overlay bound from the layer's directory that is not under the manager's own goes,
# whether or not anything is left that remembers who it was for.
awk -v d="$dir/" '$4 ~ "^/adb/rmo_nx1/" && index($5, d) != 1 { print $5 }' /proc/self/mountinfo |
while read -r p; do
  umount "$p" 2>/dev/null || umount -l "$p" 2>/dev/null
  say "took back the overlay on $p"
done
for other in "$S"/ksu/*/ "$S"/jni/*.so; do
  [ -e "$other" ] || continue
  if [ -d "$other" ]; then pkg=${other%/}; pkg=${pkg##*/}; else pkg=${other##*/}; pkg=${pkg%.so}; fi
  [ "$pkg" = "$MANAGER" ] && continue
  rm -rf "$S/ksu/$pkg" "$S/jni/$pkg.so"
  was=$(running "$pkg" && echo yes || echo no)
  force_stop "$pkg" "$(uid_of "$pkg")"
  say "$pkg: retired (not a manager any more; stash and glue removed; was running=$was)"
done

mkdir -p "$S/ksu/$MANAGER" && chmod 0700 "$S/ksu/$MANAGER"

# The real ksud, kept where only root reaches it. While no overlay is on it, the file in the
# manager's directory is the original, so it is taken from there. An overlay made before
# /data/adb became RAM points at a file that is no longer where it was: it comes down for the
# original to be read again.
if [ -f "$S/ksu/$MANAGER/libksud.so" ]; then
  say "$MANAGER uid=$uid: ksud stash kept $(digest "$S/ksu/$MANAGER/libksud.so")"
else
  if mounted "$dir/libksud.so"; then umount "$dir/libksud.so" 2>/dev/null || umount -l "$dir/libksud.so" 2>/dev/null; fi
  [ -f "$dir/libksud.so" ] || { say "FAIL $MANAGER: its ksud is nowhere to be taken from"; exit 2; }
  place "$dir/libksud.so" "$S/ksu/$MANAGER/libksud.so" 0700 || { say "FAIL stashing ksud"; exit 2; }
  say "$MANAGER uid=$uid: stashed its ksud $(digest "$S/ksu/$MANAGER/libksud.so")"
fi
place "$D/$GLUE" "$S/jni/$MANAGER.so" 0755 || { say "FAIL glue"; exit 2; }

# ---- what the modules need ---------------------------------------------------------
# ksud's installer scripts call it as /data/adb/ksud, and resetprop is a link to that name;
# module scripts find it in /data/adb/ksu/bin. The same real ksud, as a copy.
if [ ! -f /data/adb/ksud ] || [ "$(digest /data/adb/ksud)" != "$(digest "$S/ksu/$MANAGER/libksud.so")" ]; then
  cp "$S/ksu/$MANAGER/libksud.so" /data/adb/ksud.tmp && chown 0:0 /data/adb/ksud.tmp && chmod 0700 /data/adb/ksud.tmp &&
    mv -f /data/adb/ksud.tmp /data/adb/ksud || { rm -f /data/adb/ksud.tmp; say "FAIL /data/adb/ksud"; exit 2; }
fi
mkdir -p /data/adb/ksu/bin && chmod 0700 /data/adb/ksu/bin && ln -sf /data/adb/ksud /data/adb/ksu/bin/ksud
# What applies the result of a module command: the daemon runs it after each one.
mkdir -p "$S/bin" && chmod 0700 "$S/bin"
place "$D/rmo_mod.sh" "$S/bin/rmo_mod.sh" 0700 || { say "FAIL rmo_mod.sh"; exit 2; }
say "modules: ksud $(digest /data/adb/ksud), rmo_mod.sh $(digest "$S/bin/rmo_mod.sh")"
# The metamodule: a module like any other to ksud and the manager, which mount nothing without
# one, whose mount is rmo_mod.sh's. Its uninstall script has nothing to do: the mounts follow
# the enabled modules after every module command all the same.
meta=/data/adb/modules/rmo-meta
mkdir -p "$meta"
cat > "$meta/module.prop" <<EOF
id=rmo-meta
name=RMO overlay (this device's metamodule)
version=v1
versionCode=1
author=the RMO-NX1 chain
description=Mounts the files of the enabled modules over the system, directory by directory, all in RAM. It belongs to this chain: leave it enabled.
metamodule=1
EOF
printf '#!/system/bin/sh\nexec /system/bin/sh /data/adb/rmo_nx1/bin/rmo_mod.sh mount\n' > "$meta/metamount.sh"
printf '#!/system/bin/sh\n# The mounts follow the enabled modules once the daemon has applied the command.\nexit 0\n' \
  > "$meta/metauninstall.sh"
chmod 0644 "$meta/module.prop"; chmod 0755 "$meta/metamount.sh" "$meta/metauninstall.sh"
[ -L /data/adb/metamodule ] || ln -s "$meta" /data/adb/metamodule

case " $* " in
  *" --no-mount "*) say "$MANAGER: prepared, not mounted (--no-mount)"; exit 0 ;;
esac
failed=no       # set when one of the manager's overlays could not be made
path_failed=no  # set when su did not get onto PATH; the manager is served all the same
overlay "$S/jni/$MANAGER.so" "$dir/libkernelsu.so" || { say "FAIL mounting libkernelsu.so over $dir"; failed=yes; }
overlay "$S/ksu/wrapper" "$dir/libksud.so" || { say "FAIL mounting the wrapper over $dir/libksud.so"; failed=yes; }
say "$MANAGER: overlaid $dir"
say "  libkernelsu.so=$(digest "$dir/libkernelsu.so") libksud.so=$(digest "$dir/libksud.so")"

# ---- su on PATH -----------------------------------------------------------------
case " $* " in
  *" --no-path "*) say "su: /product/bin left as it is (--no-path)" ;;
  *) su_on_path || { say "FAIL putting su on PATH: apps will not find su; the manager is served all the same"; path_failed=yes; } ;;
esac

case " $* " in
  *" --no-restart "*)
    say "$MANAGER: left running (--no-restart; files replaced=$changed); it keeps what it started with until it is started again"
    [ "$failed" = yes ] && exit 2
    [ "$path_failed" = yes ] && exit 3
    exit 0 ;;
esac
# A manager that was started before a file it has mapped was replaced keeps the old one: it is
# stopped, and comes back on the new files either here or when it is opened. One that already
# runs on these very files is left alone.
was=$(running "$MANAGER" && echo yes || echo no)
if [ "$was" != yes ]; then
  say "$MANAGER: not running; it starts on the overlay when opened"
elif [ "$changed" = yes ]; then
  force_stop "$MANAGER" "$uid"
  case " $* " in
    *" --relaunch "*) launch "$MANAGER"; say "$MANAGER: stopped and started again on the new files" ;;
    *) say "$MANAGER: stopped (it ran on files that were replaced); it starts on the new ones when opened" ;;
  esac
else
  say "$MANAGER: left running on these very files"
fi
echo "[ksu] managers:"; sed 's/^/[ksu]   /' "$S/ksu/managers"
[ "$failed" = yes ] && exit 2
[ "$path_failed" = yes ] && exit 3
exit 0
