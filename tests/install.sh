#!/usr/bin/env bash
# Installer life cycle on a DISPOSABLE systemd machine.
# usage: install.sh ARCHIVE before|after     (reboot between the two phases)
set -u
A=$(realpath "$1"); PHASE=$2; F=0
ok() { echo "PASS  $*"; }; bad() { echo "FAIL  $*"; F=1; }
check() { local d=$1 o; shift; if o=$("$@" 2>&1); then ok "$d"; else bad "$d :: ${o:0:500}"; fi; }
refute() { local d=$1 o; shift; if o=$("$@" 2>&1); then bad "$d :: ${o:0:300}"; else ok "$d"; fi; }
st() { titan status "$1" 2>/dev/null | awk -F': ' '/^Status/{print $2}'; }
wait_state() { local _; for _ in $(seq "${3:-60}"); do [ "$(st "$1")" = "$2" ] && return 0; sleep 1; done; echo "state $(st "$1")"; return 1; }
W=/root/titan-install-test
unpack() { rm -rf $W; mkdir -p $W; tar xzf "$A" -C $W; D=$(echo $W/*); }
snap() { ip -o addr show scope global | grep -v tt- ; ip route | grep -v tt-; nft list ruleset | grep -v titan; sysctl net.ipv4.ip_forward net.core.rmem_max net.ipv4.icmp_echo_ignore_all; }
echo "$(. /etc/os-release; echo "$PRETTY_NAME"), kernel $(uname -r), phase $PHASE"
if [ "$PHASE" = before ]; then
  snap >/root/snap.before; unpack
  echo x >>"$D/scripts/menu.sh"; refute 'damaged archive is refused' "$D/install.sh"
  [ ! -e /usr/local/bin/titan ] && ok '...and nothing was installed' || bad 'files installed'
  unpack
  # a service that cannot start must be rolled back completely
  printf '#!/bin/sh\n[ "$1" = engine ] && exit 1\necho titan broken\n' >"$D/bin/titan"; (cd "$D" && find . -type f ! -name SHA256SUMS -printf '%P\n' | xargs -d '\n' sha256sum >SHA256SUMS)
  refute 'failing first install' "$D/install.sh"
  [ ! -e /usr/local/bin/titan ] && [ ! -e /etc/systemd/system/titan.service ] && ok '...is rolled back' || bad 'first install not rolled back'
  unpack; check 'fresh install' "$D/install.sh"
  refute 'rollback without a previous version' bash /usr/local/lib/titan/update.sh --rollback --yes
  check 'service active' systemctl is-active titan; check 'service enabled' systemctl is-enabled titan
  check 'repeated install (idempotent)' "$D/install.sh"
  ip netns add far; ip link add far0 type veth peer name eth0 netns far; ip addr add 192.0.2.1/24 dev far0; ip link set far0 up
  check 'gre tunnel under the sandboxed unit' titan create --transport gre --role iran --remote 192.0.2.2
  check 'icmp tunnel (TUN) under the sandboxed unit' titan create --transport icmp --role iran --remote 192.0.2.2
  check 'mss clamp (nft) under the sandboxed unit' titan set gre-1 mss_clamp=true
  T=$(titan create --transport raptor --role iran --port 7000 --forward 443 | awk -F': ' '/^Pairing token/{print $2}')
  check 'reverse pair on one host' titan create --transport raptor --role foreign --server 127.0.0.1 --port 7000 --token "$T" --name peer
  check 'reverse Connected' wait_state peer Connected
  [ "$(stat -c %a /etc/titan/tunnels/peer.toml)" = 600 ] && ok 'configuration is 0600' || bad 'configuration mode'
  check 'no secrets in the journal' bash -c "! journalctl -u titan | grep -q '${T:7:30}'"
  runuser -u nobody -- titan list >/dev/null 2>&1 && bad 'unprivileged user may use the API' || ok 'unprivileged user is refused'
  S=$(ip -o link show tt-gre-1 | cut -d: -f1); systemctl restart titan
  [ "$(ip -o link show tt-gre-1 | cut -d: -f1)" = "$S" ] && ok 'kernel tunnel survives a service restart' || bad 'interface rebuilt'
  kill -9 "$(systemctl show -p MainPID --value titan)"; sleep 6; check 'systemd restarts a crashed engine' systemctl is-active titan
  # upgrade that fails must restore the old version
  unpack; printf '#!/bin/sh\n[ "$1" = engine ] && exit 1\necho titan broken\n' >"$D/bin/titan"; (cd "$D" && find . -type f ! -name SHA256SUMS -printf '%P\n' | xargs -d '\n' sha256sum >SHA256SUMS)
  refute 'failing upgrade' "$D/install.sh"; check '...old version runs again' titan list; check '...tunnels are back' wait_state peer Connected
  refute 'update without checksum file' bash /usr/local/lib/titan/update.sh "$W/none.tar.gz" --yes
  cp "$A" /root/u.tar.gz; echo "$(printf 0%.0s $(seq 64))  u.tar.gz" >/root/u.tar.gz.sha256; refute 'update with wrong checksum' bash /usr/local/lib/titan/update.sh /root/u.tar.gz --yes
  sha256sum /root/u.tar.gz >/root/u.tar.gz.sha256; check 'update from archive' bash /usr/local/lib/titan/update.sh /root/u.tar.gz --yes
  check 'tunnels Connected after update' wait_state peer Connected
  titan stop icmp-1 >/dev/null; echo 'now reboot and run phase "after"'
else
  check 'service active after reboot' systemctl is-active titan
  check 'reverse tunnel Connected after reboot' wait_state peer Connected 120
  [ "$(st icmp-1)" = Stopped ] && ok 'stopped tunnel stays stopped' || bad "icmp-1 is $(st icmp-1)"
  ip link add far0 type dummy; ip addr add 192.0.2.1/24 dev far0; ip link set far0 up
  check 'gre tunnel comes back when its network appears' bash -c 'for i in $(seq 60); do ip link show tt-gre-1 && exit 0; sleep 1; done; titan status gre-1; exit 1'
  ip link add keepme type dummy; nft add table inet keepme
  check 'uninstall' /usr/local/lib/titan/uninstall.sh --yes
  [ -z "$(ip -o link | grep tt-)" ] && ok 'no TITAN interfaces left' || bad 'interfaces left'
  nft list tables | grep -q titan && bad 'nft table left' || ok 'no TITAN nft tables left'
  [ -z "$(ls -d /usr/local/bin/titan /usr/local/lib/titan /etc/systemd/system/titan.service /run/titan 2>/dev/null)" ] && ok 'no program files left' || bad 'files left'
  [ -f /etc/titan/tunnels/gre-1.toml ] && ok 'configuration preserved by default' || bad 'configuration lost'
  ip link show keepme >/dev/null && nft list table inet keepme >/dev/null && ok 'unrelated interface and table untouched' || bad 'unrelated state removed'
  ip link del keepme; nft delete table inet keepme; ip link del far0
  unpack; check 'reinstall picks up the old configuration' "$D/install.sh"; check 'Connected again' wait_state peer Connected
  check 'uninstall --purge' /usr/local/lib/titan/uninstall.sh --yes --purge; [ ! -e /etc/titan ] && ok 'configuration removed by --purge' || bad 'configuration left'
  snap >/root/snap.after; diff <(sed 's/ *valid_lft.*//' /root/snap.before) <(sed 's/ *valid_lft.*//' /root/snap.after) >/root/snap.diff && ok 'addresses, routes, firewall and sysctls identical to before the installation' || bad "system state differs: $(cat /root/snap.diff)"
fi
echo "exit $F"; exit $F
