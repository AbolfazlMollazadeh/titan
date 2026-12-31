#!/usr/bin/env bash
# Configuration, keys, nodes, port rules and records of this server in one file.
# usage: backup.sh backup FILE.tar.gz | restore FILE.tar.gz [--yes]
# The file holds private keys: whoever has it can pose as this server.
set -Eeuo pipefail
CONF=/etc/titan DATA=/var/lib/titan BIN=/usr/local/bin/titan PANEL=/usr/local/bin/titan-panel
die() { echo "Error: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die 'run as root'
[[ $# -ge 2 ]] || die 'usage: titan backup FILE.tar.gz | titan restore FILE.tar.gz [--yes]'
F=$2; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; umask 077
collect() { # DIR
  mkdir -p "$1"; if [[ -d $CONF ]]; then cp -a $CONF "$1/config"; rm -rf "$1/config/"{backup,before-restore,before-rollback}; fi
  if [[ -x $PANEL && -f $DATA/panel.db ]]; then "$PANEL" copy "$1/panel.db"; fi
  "$BIN" version >"$1/VERSION"
}
place() { # DIR : put a collection in place and start everything
  systemctl stop titan-panel titan-agent titan 2>/dev/null || true
  find $CONF -mindepth 1 -maxdepth 1 ! -name backup ! -name before-restore ! -name before-rollback -exec rm -rf {} +
  cp -a "$1/config/." $CONF/; chown -R root:root $CONF; chmod 0700 $CONF
  if [[ -f $1/panel.db && -x $PANEL ]]; then install -d -m 0700 $DATA; rm -f $DATA/panel.db{,-wal,-shm}; install -m 0600 "$1/panel.db" $DATA/panel.db; fi
  systemctl start titan && "$BIN" list >/dev/null || return 1
  if [[ -f $CONF/panel.toml && -x $PANEL ]]; then systemctl enable --quiet titan-panel; systemctl start titan-panel || return 1; fi
  if [[ -f $CONF/node.toml ]]; then systemctl enable --quiet titan-agent; systemctl start titan-agent || return 1; fi
}
case $1 in
  backup)
    [[ ! -e $F ]] || die "$F exists already"
    collect "$T/titan-backup"; tar -C "$T" -czf "$F" titan-backup
    echo "Saved to $F ($(du -h "$F" | cut -f1)). It holds private keys: keep it in a safe place.";;
  restore)
    [[ -f $F ]] || die "file not found: $F"
    # Names and types are checked before anything is unpacked.
    list=$(tar -tzvf "$F" 2>/dev/null) || die 'this is not a backup of TITAN'
    grep -qvE '^[-d]' <<<"$list" && die 'the backup contains links or devices'
    tar -tzf "$F" | grep -qvE '^titan-backup/' && die 'this is not a backup of TITAN'
    tar -tzf "$F" | grep -qE '(^|/)\.\.(/|$)' && die 'the backup contains unsafe paths'
    tar -C "$T" -xzf "$F" --no-same-owner; B=$T/titan-backup
    [[ -d $B/config/tunnels ]] || die 'this is not a backup of TITAN'
    "$BIN" check-config "$B/config" >/dev/null || die 'this version cannot read the backup; nothing changed'
    echo "Backup of $(cat "$B/VERSION"), $(find "$B/config/tunnels" -name '*.toml' | wc -l) tunnels."
    if [[ ${3:-} != --yes ]]; then
      read -r -p 'Replace the present configuration with it? Tunnels reconnect. (yes/no) [no]: ' a || a=no
      [[ $a == yes ]] || { echo 'Nothing changed.'; exit 0; }
    fi
    rm -rf $CONF/before-restore; collect "$T/now"
    if place "$B"; then cp -a "$T/now" $CONF/before-restore; echo "Restored. What was here before is in $CONF/before-restore."
    else place "$T/now" || true; die 'the restored configuration did not start; the one from before is back'; fi;;
  *) die 'usage: titan backup FILE.tar.gz | titan restore FILE.tar.gz [--yes]';;
esac
