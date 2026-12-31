#!/usr/bin/env bash
# Remove TITAN. Touches only TITAN-owned files, interfaces and nft tables.
# usage: uninstall.sh [--yes] [--purge]     --purge also deletes /etc/titan and /var/lib/titan
set -euo pipefail
YES='' PURGE=''
for a in "$@"; do case $a in --yes) YES=1;; --purge) PURGE=1;; *) echo "unknown option $a" >&2; exit 2;; esac; done
[[ $EUID -eq 0 ]] || { echo 'Error: run as root' >&2; exit 1; }
if [[ -z $YES ]]; then
  read -r -p 'Remove TITAN and all its tunnels from this server? (yes/no) [no]: ' a || a=no
  [[ $a == yes ]] || { echo 'Nothing changed.'; exit 0; }
  if [[ -z $PURGE ]]; then
    read -r -p 'Also delete the configuration, keys and records? (yes/no) [no]: ' a || a=no
    [[ $a != yes ]] || PURGE=1
  fi
fi
for u in titan-panel titan-agent titan titan-accel; do systemctl disable --now $u 2>/dev/null || true; done
if [[ -x /usr/local/lib/titan/titan-accel ]]; then /usr/local/lib/titan/titan-accel unload >/dev/null || true; fi
if [[ -x /usr/local/bin/titan ]]; then
  # Identified by interface alias, never by name.
  /usr/local/bin/titan purge
fi
rm -f /etc/systemd/system/titan{,-accel,-panel,-agent}.service /usr/local/bin/titan{,-panel,-agent}
rm -rf /usr/local/lib/titan /usr/local/share/doc/titan
systemctl daemon-reload
systemctl reset-failed titan titan-panel titan-agent 2>/dev/null || true
if [[ -n $PURGE ]]; then rm -rf /etc/titan /var/lib/titan; echo 'TITAN and its configuration were removed.'
else echo 'TITAN was removed. Configuration kept in /etc/titan and /var/lib/titan.'; fi
