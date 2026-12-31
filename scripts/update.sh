#!/usr/bin/env bash
# Update from a local release archive with verification and rollback.
# usage: update.sh ARCHIVE.tar.gz [--yes]
#        update.sh ARCHIVE.tar.gz --check  only check the archive and say what would change
#        update.sh --rollback [--yes]      back to the version before the last update
#        update.sh --rollback --old-config [--yes]
#                   the same, with the configuration from before that update. For when the old
#                   version cannot read the present one. The present one is kept beside it.
set -euo pipefail
die() { echo "Error: $*" >&2; exit 1; }
rollback() {
  local lib=/usr/local/lib/titan bin=/usr/local/bin/titan t a f old_v
  local old=$lib/previous yes='' oldconf='' conf=/etc/titan
  for a in "$@"; do case $a in --yes) yes=1;; --old-config) oldconf=1;; *) die "unknown option $a";; esac; done
  [[ $EUID -eq 0 ]] || die 'run as root'
  [[ -x $old$bin ]] || die 'no previous version is stored'
  # The tunnels as they are now must be readable by the old version.
  if [[ -n $oldconf ]]; then
    [[ -d $conf/backup/tunnels ]] || die 'no configuration from before the update is stored; nothing changed'
    "$old$bin" check-config $conf/backup >/dev/null || die 'the previous version cannot read the stored configuration; nothing changed'
  else
    "$old$bin" check-config $conf >/dev/null || die "the previous version cannot read the present configuration; nothing changed. It does not know tunnels and settings that came with this version. Delete those tunnels first (titan delete NAME), or return with the configuration from before the update: titan update --rollback --old-config"
    # Versions before 0.1.6 do not look at the balancers here, and would start without those they cannot read.
    old_v=$("$old$bin" version | cut -d' ' -f2)
    older() { [[ $old_v != "$1" && $(printf '%s\n' "$old_v" "$1" | sort -V | head -n1) == "$old_v" ]]; }
    a=''; ! older 0.1.6 || a=$(grep -lE '^max_loss' "$conf"/balance/*.toml 2>/dev/null | head -n1) || :
    [[ -z $a ]] || die "$(basename "$a" .toml): TITAN $old_v does not know the packet loss limit of a fallback, its ports would stay closed; nothing changed. Take the limit out first: in the panel (balancer, Edit, 'Never, only when it is cut off') or with titan balancer save ... --max-loss off"
    a=''; ! older 0.1.4 || a=$(grep -lE '^strategy *= *"(quality|loss|speed)"' "$conf"/balance/*.toml 2>/dev/null | head -n1) || :
    [[ -z $a ]] || die "$(basename "$a" .toml): TITAN $old_v does not know the strategy of this balancer; nothing changed. Choose another one first"
  fi
  echo "Installed : $("$bin" version)"
  echo "Previous  : $("$old$bin" version)"
  if [[ -n $oldconf ]]; then
    echo "Tunnels   : those from before the update. What was made or changed since is kept in $conf/before-rollback and does not run."
    echo '            The other servers are not changed: return there too, or delete the halves that stay.'
  fi
  if [[ -z $yes ]]; then
    read -r -p 'Return to the previous version? Reverse tunnels reconnect. (yes/no) [no]: ' a
    [[ $a == yes ]] || { echo 'Nothing changed.'; exit 0; }
  fi
  t=$(mktemp -d)
  local files=("$bin" /usr/local/bin/titan-{panel,agent} "$lib"/{menu.sh,update.sh,uninstall.sh,benchmark.sh,backup.sh,titan-accel} "$lib"/nodes/titan-node-linux-{amd64,arm64}.tar.gz /etc/systemd/system/titan{,-accel,-panel,-agent}.service)
  local panel=/usr/local/bin/titan-panel agent=/usr/local/bin/titan-agent db=/var/lib/titan/panel.db extra=''
  if [[ -x $panel && -f /etc/titan/panel.toml && ! -e $old$panel ]]; then extra='the web panel'; fi
  if [[ -x $agent && -f /etc/titan/node.toml && ! -e $old$agent ]]; then extra='the node agent'; fi
  [[ -z $extra ]] || echo "Note      : the previous version has no web panel. Tunnels and ports keep working, $extra stops; its data is kept."
  # What the older version does not know keeps its files and comes back with the next update.
  if [[ -n $(ls /etc/titan/relay/*.toml 2>/dev/null) ]] && ! grep -qa 'titannode2_' "$old$agent" 2>/dev/null; then echo 'Note      : forwarded ports of DIRECT tunnels stop; the previous version does not know them. The tunnels stay.'; fi
  if [[ -f $db && -x $old$panel && $("$old$panel" schema) -lt 3 ]]; then echo 'Note      : additional Iran servers and their tunnels leave the panel; the previous version knows foreign servers only. They keep running.'; fi
  for f in "${files[@]}"; do if [[ -e $f ]]; then cp -a --parents "$f" "$t"; fi; done
  systemctl stop titan-panel titan-agent 2>/dev/null || true
  # The old panel must understand the database; a copy is made by the program itself.
  if [[ -x $old$panel && -f $db ]]; then cp -a "$db" "$t/panel.db"; "$panel" migrate "$("$old$panel" schema)" >/dev/null || die 'the panel database cannot go back; nothing else was changed'; fi
  if [[ -n $oldconf ]]; then
    # Stopped by the version that made them: interfaces and tables go with them.
    while read -r f; do [[ -z $f ]] || "$bin" stop "$f" --once >/dev/null 2>&1 || true; done < <(find $conf/tunnels -name '*.toml' -printf '%f\n' | sed 's/\.toml$//')
    systemctl stop titan; cp -a $conf "$t/conf"
    find $conf -mindepth 1 -maxdepth 1 ! -name backup ! -name before-rollback -exec rm -rf {} +
    # The stored copy stays until the old version really runs.
    cp -a $conf/backup/. $conf/; rm -f $conf/panel.db
    if [[ -f $conf/backup/panel.db ]]; then rm -f "$db"-wal "$db"-shm; install -m 0600 $conf/backup/panel.db "$db"; fi
  fi
  put() {
    cp -a --remove-destination "$1/usr" "$1/etc" /; systemctl daemon-reload
    if [[ -e $1$lib/titan-accel ]]; then systemctl try-restart titan-accel || true; fi # the one that belongs to this version
    systemctl restart titan && "$bin" list >/dev/null || return 1
    if [[ -e $1$panel && -f /etc/titan/panel.toml ]]; then systemctl start titan-panel || return 1; fi
    if [[ -e $1$agent && -f /etc/titan/node.toml ]]; then systemctl start titan-agent || return 1; fi
  }
  if put "$old"; then
    if [[ -n $oldconf ]]; then rm -rf $conf/before-rollback "$t/conf/backup" "$t/conf/before-rollback"; mv "$t/conf" $conf/before-rollback; fi
    if [[ ! -e $old$lib/titan-accel ]]; then # that version has no accelerator
      systemctl disable --now titan-accel 2>/dev/null || true
      if [[ -x $lib/titan-accel ]]; then "$lib/titan-accel" unload >/dev/null || true; fi
      rm -f "$lib/titan-accel" /etc/systemd/system/titan-accel.service; systemctl daemon-reload
    fi
    for f in "${files[@]}"; do
      if [[ -e $f && ! -e $old$f && $f != */titan-accel* ]]; then
        [[ $f != *.service ]] || systemctl disable --quiet "${f##*/}" 2>/dev/null || true
        rm -f "$f"
      fi
    done
    rmdir "$lib/nodes" 2>/dev/null || true; systemctl daemon-reload
    rm -rf "$old" "$t"; echo "$("$bin" version) runs again. $([[ -n $oldconf ]] && echo "The present configuration is in $conf/before-rollback." || echo "The configuration was kept.")"
  else
    if [[ -f $t/panel.db ]]; then rm -f "$db"-wal "$db"-shm; cp -a "$t/panel.db" "$db"; fi
    if [[ -n $oldconf ]]; then find $conf -mindepth 1 -maxdepth 1 ! -name backup ! -name before-rollback -exec rm -rf {} +; cp -a "$t/conf/." $conf/; fi
    put "$t" || true; rm -rf "$t"; die 'the previous version did not start; the installed version was restored'; fi
  exit 0
}
if [[ ${1:-} == --rollback ]]; then shift; rollback "$@"; fi
A=${1:-}; [[ -f $A ]] || die "archive not found: $A"
[[ $EUID -eq 0 ]] || die 'run as root'
[[ -f $A.sha256 ]] || die "checksum file $A.sha256 not found"
want=$(awk 'NR==1{print $1}' "$A.sha256"); have=$(sha256sum "$A" | awk '{print $1}')
[[ $want =~ ^[0-9a-f]{64}$ && $want == "$have" ]] || die 'archive checksum does not match'
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
tar -tzf "$A" | grep -qE '(^/|(^|/)\.\.(/|$))' && die 'archive contains unsafe paths'
tar -xzf "$A" -C "$T" --no-same-owner --no-same-permissions
mapfile -t dirs < <(find "$T" -mindepth 1 -maxdepth 1 -type d)
[[ ${#dirs[@]} -eq 1 && -f ${dirs[0]}/install.sh ]] || die 'not a TITAN release archive'
cur=$(/usr/local/bin/titan version 2>/dev/null || echo 'none')
new=$(cat "${dirs[0]}/VERSION" 2>/dev/null || echo unknown)
echo "Installed : $cur"
echo "Archive   : titan $new"
echo 'Note      : the checksum detects damage, it does not prove who built the archive.'
[[ ! -d /etc/titan/tunnels ]] || echo "Tunnels   : $(find /etc/titan/tunnels -name '*.toml' | wc -l), all kept. Those that carry connections of their own reconnect once."
if [[ ${2:-} == --check ]]; then
  (cd "${dirs[0]}" && sha256sum --quiet --strict -c SHA256SUMS) || die 'a file of the archive is damaged'
  [[ -x ${dirs[0]}/bin/titan ]] || die 'this archive holds sources only'
  "${dirs[0]}/bin/titan" version >/dev/null 2>&1 || die "this archive is not for $(uname -m)"
  [[ ! -d /etc/titan/tunnels ]] || "${dirs[0]}/bin/titan" check-config /etc/titan || die 'the new version cannot read the present configuration'
  echo 'Everything fits. Nothing was changed.'; exit 0
fi
if [[ ${2:-} != --yes ]]; then
  read -r -p 'Install this version? Reverse tunnels reconnect. (yes/no) [no]: ' a
  [[ $a == yes ]] || { echo 'Nothing changed.'; exit 0; }
fi
# Without a terminal the installer keeps the kind of installation and asks nothing.
bash "${dirs[0]}/install.sh" </dev/null
