#!/system/bin/sh
# rmo_mod.sh — KernelSU modules on this device: what ksud's boot stages do for them, done at the
# moment a module changes instead of at the next boot (there is none for them: the modules live
# in a tmpfs over /data/adb, which ksu_install.sh puts there, and a reboot clears it). Run as
# root, in init's mount namespace, by the su daemon (rmo_su) right after the real ksud finished
# a module command for the manager.
#
#   rmo_mod.sh apply    what ksud staged becomes active, what was marked for removal goes, the
#                       mounts follow the enabled modules, and a module that has just become
#                       active gets the scripts a boot would have given it, once
#   rmo_mod.sh mount    only the mounts follow the enabled modules (the metamodule's metamount.sh)
#   rmo_mod.sh status   the plan and the mounts, for a look
#
# Mounts are made per directory: a module's directory is the first layer under the real one, as
# deep in the tree as its files allow, so that no more of the system is covered than the module
# touches. What this kernel takes, found by trying: an overlay with no writable layer needs two
# lower layers (there always are two here: the module's and the real one); /data is f2fs, which
# it refuses as a layer, while tmpfs is accepted, which is one more reason for modules to live
# in RAM. A directory that has to be covered whole and has stock mounts under it (none under
# /system, three under /vendor, nine under /product on this device) gets them back on top of
# the overlay, as they were. What is not emulated: hiding the mounts from chosen apps (the
# kernel's umount list), module sepolicy rules (the policy is not patched) and init rc files.
export PATH=/product/bin:/apex/com.android.runtime/bin:/system_ext/bin:/system/bin
exec </dev/null
A=/data/adb
M=$A/modules
U=$A/modules_update
K=$A/ksu
ST=$K/rmo                 # this script's own: the plan, the mounts it made, the scripts' logs
META=rmo-meta             # the metamodule ksu_install.sh lays down; this script is its mount
KSU_VER=3.3.1             # what the manager's ksud says of itself, unless it says otherwise below
KSU_VER_CODE=32680
KSU_UAPI_VER=5

say() { echo "[mod] $*"; }
reverse() { awk '{ line[NR] = $0 } END { for (i = NR; i >= 1; i--) print line[i] }'; }
v=$(/data/adb/ksud --version 2>/dev/null)
case "$v" in "ksud "*" (uapi: "*)
  KSU_VER=${v#ksud }; KSU_VER=${KSU_VER%% *}; KSU_UAPI_VER=${v##*uapi: }; KSU_UAPI_VER=${KSU_UAPI_VER%)*} ;;
esac

# ---- module scripts -------------------------------------------------------------------
# ksud runs them with the busybox it extracted, from the module's directory.
start_script() {   # in a subshell: replaces it with the script's interpreter
  if [ -x "$K/bin/busybox" ]; then exec "$K/bin/busybox" sh "$1"; else exec /system/bin/sh "$1"; fi
}
module_env() {   # in that subshell, first: the environment ksud gives a module's script
  export ASH_STANDALONE=1 KSU=true KSU_KERNEL_VER_CODE=$KSU_VER_CODE KSU_VER_CODE=$KSU_VER_CODE \
    KSU_VER=$KSU_VER KSU_UAPI_VER=$KSU_UAPI_VER KSU_RUNTIME_MODE=built-in PATH="$PATH:$K/bin" KSU_MODULE=$1
}

# run_script MODULE_DIR SCRIPT WAIT: WAIT > 0, it is followed for that many seconds (the limit a
# boot stage has in ksud) and what it printed is repeated here; WAIT 0, it is started and left
# alone in a session of its own, its output going to a log under $ST/log. stdin is closed either way.
run_script() {
  dir=$1; script=$dir/$2; wait_s=$3; id=$(basename "$dir")
  [ -f "$script" ] || return 0
  mkdir -p "$ST/log"; log=$ST/log/$id-$2.log
  if [ "$wait_s" -eq 0 ]; then
    ( cd "$dir" && module_env "$id" && exec setsid /system/bin/sh -c '
        if [ -x "$K/bin/busybox" ]; then exec "$K/bin/busybox" sh "$1"; else exec /system/bin/sh "$1"; fi' \
        sh "$script" </dev/null >>"$log" 2>&1 ) &
    say "$id: $2 started (its output goes to $log)"
    return 0
  fi
  : > "$log"
  ( cd "$dir" && module_env "$id" && start_script "$script" </dev/null >>"$log" 2>&1 ) &
  pid=$!; i=0
  while [ $i -lt $((wait_s * 10)) ] && kill -0 "$pid" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
  if kill -0 "$pid" 2>/dev/null; then
    say "$id: $2 still running after ${wait_s}s, not waited for (its output goes to $log)"
  else
    wait "$pid"; say "$id: $2 exit $?"
  fi
  [ -s "$log" ] && sed 's/^/      /' "$log"
}

# ---- mounts ---------------------------------------------------------------------------
# The module's system directory is /system, as ksud's installer lays it out, and a directory
# in it named like a partition (vendor, product, system_ext, odm, oem) is that partition.
#
# walk MODULE_DIR TARGET [top]: where the module's directory has to be mounted for its files to
# turn up under TARGET, as "TARGET MODULE_DIR" lines. As deep as possible: files need the
# mount in their own directory, a directory the system does not have needs it in the nearest
# one the system has (and everything under that one merges there as well). With [top], the
# partition directories and system/data are left out: the caller walks those itself.
walk() {
  top=$3
  [ -d "$1" ] || return 0
  files=
  for d in "$1"/* "$1"/.[!.]* "$1"/..?*; do
    [ -e "$d" ] || continue
    if [ -n "$top" ]; then case "${d##*/}" in data|vendor|product|system_ext|odm|oem) continue ;; esac; fi
    [ -d "$d" ] || files=yes
  done
  if [ -n "$files" ]; then echo "$2 $1"; return 0; fi
  for d in "$1"/* "$1"/.[!.]* "$1"/..?*; do
    [ -d "$d" ] || continue
    if [ -n "$top" ]; then case "${d##*/}" in data|vendor|product|system_ext|odm|oem) continue ;; esac; fi
    [ -d "$2/${d##*/}" ] || { echo "$2 $1"; return 0; }
  done
  for d in "$1"/* "$1"/.[!.]* "$1"/..?*; do
    [ -d "$d" ] || continue
    if [ -n "$top" ]; then case "${d##*/}" in data|vendor|product|system_ext|odm|oem) continue ;; esac; fi
    walk "$d" "$2/${d##*/}"
  done
}

# The mount every enabled module needs, by target: $ST/plan holds "N TARGET MODULE_DIR" (N the
# module's place in name order) and $ST/groups "TARGET;DIR:DIR...", shallow targets first.
plan() {
  : > "$ST/plan"; n=0
  for dir in "$M"/*; do
    { [ -f "$dir/module.prop" ] && [ ! -f "$dir/disable" ] && [ ! -f "$dir/remove" ]; } || continue
    { [ -d "$dir/system" ] && [ ! -f "$dir/skip_mount" ]; } || continue
    n=$((n + 1))
    walk "$dir/system" /system top
    for part in vendor product system_ext odm oem; do
      [ -d "$dir/system/$part" ] || continue
      if [ ! -d "/$part" ]; then say "$(basename "$dir"): system/$part is not mounted, there is no /$part here" >&2; continue; fi
      walk "$dir/system/$part" "/$part"
    done
    [ -e "$dir/system/data" ] || continue
    say "$(basename "$dir"): system/data is not mounted here" >&2
  done | sed "s|^|$n |" | sort -k2,2 -k1,1n > "$ST/plan"
  : > "$ST/groups"
  [ -s "$ST/plan" ] || return 0
  awk '{ if ($2 != last) { if (last != "") print last ";" lowers; last = $2; lowers = "" }
         lowers = lowers (lowers == "" ? "" : ":") $3 }
       END { if (last != "") print last ";" lowers }' "$ST/plan" |
    awk -F';' '{ print split($1, part, "/") "\t" $0 }' | sort -n | cut -f2 > "$ST/groups"
}

# The names of the modules behind "DIR:DIR..." lines.
ids_of() { echo "$1" | tr ':' '\n' | sed "s|^$M/||; s|/system.*||" | sort -u | tr '\n' ' '; }

# mount_again MOUNTPOINT: what was mounted there before a module's overlay covered it, mounted
# there again on top. The stock table was taken in mount_all, before any module mount.
mount_again() {
  root=$(awk -v p="$1" '$5 == p { print $4; exit }' "$ST/stock-mountinfo")
  line=$(awk -v p="$1" '$2 == p { print; exit }' "$ST/stock-mounts")
  source=$(echo "$line" | cut -d' ' -f1); type=$(echo "$line" | cut -d' ' -f3); options=$(echo "$line" | cut -d' ' -f4)
  if [ "$root" != "/" ] || [ -z "$type" ]; then
    say "cannot mount $1 again: it was ${root:-not mounted}"
    return 1
  fi
  case "$type" in
    tmpfs)
      # The only tmpfs under a partition is the one holding su for apps.
      if [ "$1" = /product/bin ] && [ -d /data/adb/rmo_nx1/path ]; then
        mount -o bind /data/adb/rmo_nx1/path "$1" 2>/dev/null
      else
        say "cannot mount $1 again: a tmpfs has nothing to be mounted from"; return 1
      fi ;;
    overlay) mount -t overlay -o "$options" overlay "$1" 2>/dev/null ;;
    *) mount -t "$type" -o "$options" "$source" "$1" 2>/dev/null ;;
  esac || return 1
  echo "$1" >> "$ST/mounts"
}

# mount_target TARGET DIR:DIR...: the module directories, in order, under the real directory.
mount_target() {
  target=$1; lowers=$2
  if [ ! -d "$target" ]; then say "cannot mount $target: there is no such directory on this device"; return 1; fi
  under=$(awk -v p="$target" 'index($5, p "/") == 1 { print $5 }' /proc/self/mountinfo)
  if [ -z "$under" ]; then
    mount -t overlay -o "ro,lowerdir=$lowers:$target" overlay "$target" 2>/dev/null || { say "FAIL mounting $target"; return 1; }
    echo "$target" >> "$ST/mounts"
    say "$target: $(ids_of "$lowers")"
    return 0
  fi
  # Something is mounted under the target. Only files: each goes over the file of its name and
  # the stock mounts stay as they are.
  if [ -z "$(echo "$lowers" | tr ':' '\n' | while read -r d; do find "$d" -mindepth 1 -type d 2>/dev/null; done | head -n 1)" ]; then
    echo "$lowers" | tr ':' '\n' | reverse | while read -r d; do
      for f in "$d"/* "$d"/.[!.]* "$d"/..?*; do
        [ -f "$f" ] || continue
        if [ ! -f "$target/${f##*/}" ]; then say "cannot add $target/${f##*/}: a new file where stock mounts are under"; continue; fi
        if mount -o bind "$f" "$target/${f##*/}" 2>/dev/null; then echo "$target/${f##*/}" >> "$ST/mounts"
        else say "FAIL mounting $target/${f##*/}"; fi
      done
    done
    say "$target: $(ids_of "$lowers") (their files one by one; the stock mounts under it stay)"
    return 0
  fi
  # A directory with stock mounts under it: the overlay covers them, so each comes back on top.
  mount -t overlay -o "ro,lowerdir=$lowers:$target" overlay "$target" 2>/dev/null || { say "FAIL mounting $target"; return 1; }
  echo "$target" >> "$ST/mounts"
  say "$target: $(ids_of "$lowers"), whole, with the stock mounts under it back on top:"
  echo "$under" | awk '{ print length($0) "\t" $0 }' | sort -n | cut -f2 | while read -r p; do
    mount_again "$p" && say "  $p again" || say "  FAIL $p"
  done
}

unmount_all() {
  [ -s "$ST/mounts" ] || return 0
  reverse < "$ST/mounts" | while read -r p; do
    umount "$p" 2>/dev/null || umount -l "$p" 2>/dev/null || say "warning: $p is still mounted"
  done
  : > "$ST/mounts"
}

mount_all() {
  mkdir -p "$ST"; : > "$ST/mounts"
  meta=$(readlink "$A/metamodule" 2>/dev/null)
  if [ -z "$meta" ] || [ ! -d "$meta" ] || [ -f "$meta/disable" ]; then
    say "no metamodule is enabled: nothing is mounted (a reboot brings the one this chain installs)"
    return 0
  fi
  cp /proc/self/mountinfo "$ST/stock-mountinfo"; cp /proc/self/mounts "$ST/stock-mounts"
  plan
  while IFS=';' read -r target lowers; do mount_target "$target" "$lowers"; done < "$ST/groups"
  say "modules mounted: $(wc -l < "$ST/plan" | tr -d ' ') mount point(s), $(cut -d' ' -f2 "$ST/plan" | sort -u | wc -l | tr -d ' ') target(s)"
}

# system.prop: what ksud applies at post-fs-data, with the resetprop it carries.
apply_props() {
  [ -f "$1/system.prop" ] || return 0
  while read -r line; do
    case "$line" in ''|'#'*) continue ;; esac
    /data/adb/ksud resetprop -n "${line%%=*}" "${line#*=}" 2>/dev/null
  done < "$1/system.prop"
}

case "$1" in
  mount)
    unmount_all
    mount_all ;;
  status)
    mkdir -p "$ST"; plan
    echo "== plan"; sed 's/^/  /' "$ST/plan"; echo "== mounts made"; sed 's/^/  /' "$ST/mounts" 2>/dev/null ;;
  apply)
    newly=""
    # 1. What ksud staged is what the next boot would have activated (handle_updated_modules).
    for dir in "$U"/*; do
      [ -d "$dir" ] && [ -f "$dir/module.prop" ] || continue
      id=$(basename "$dir"); old=$M/$id; disabled=no; removed=no
      [ -f "$old/disable" ] && disabled=yes
      [ -f "$old/remove" ] && removed=yes
      rm -rf "$old"; mv "$dir" "$old" || { say "FAIL activating $id"; continue; }
      rm -f "$old/update"
      [ "$disabled" = yes ] && : > "$old/disable"
      [ "$removed" = yes ] && : > "$old/remove"
      say "active now: $id $(sed -n 's/^version=//p' "$old/module.prop" | head -n 1)"
      if [ "$disabled$removed" = nono ]; then
        chcon -R u:object_r:system_file:s0 "$old/system" 2>/dev/null
        newly="$newly $id"
      fi
    done
    # 2. The mounts go back to the stock ones first (prune_modules would run on the unmounted system).
    unmount_all
    # 3. What was marked for removal goes for good, as at the next boot.
    for dir in "$M"/*; do
      [ -f "$dir/remove" ] || continue
      say "removing $(basename "$dir")"
      run_script "$dir" uninstall.sh 60
      rm -rf "$dir"
      [ "$(readlink "$A/metamodule" 2>/dev/null)" = "$dir" ] && rm -f "$A/metamodule"
    done
    rm -rf "$U"/* 2>/dev/null
    # 4. And the new ones get what a boot gives them, in the order a boot gives it.
    for id in $newly; do apply_props "$M/$id"; run_script "$M/$id" post-fs-data.sh 35; done
    mount_all
    for id in $newly; do
      run_script "$M/$id" post-mount.sh 35; run_script "$M/$id" service.sh 0; run_script "$M/$id" boot-completed.sh 0
    done ;;
  *) echo "usage: rmo_mod.sh apply|mount|status" >&2; exit 2 ;;
esac
