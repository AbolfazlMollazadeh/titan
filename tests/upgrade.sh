#!/usr/bin/env bash
# Upgrade with running tunnels on a DISPOSABLE systemd machine without TITAN.
# usage: upgrade.sh OLD_ARCHIVE NEW_ARCHIVE
set -u
OLD=$(realpath "$1") NEW=$(realpath "$2"); F=0
ok() { echo "PASS  $*"; }; bad() { echo "FAIL  $*"; F=1; }
[ ! -e /usr/local/bin/titan ] || { echo 'TITAN is already installed here' >&2; exit 2; }
W=$(mktemp -d); mkdir "$W/old" "$W/new"; tar xzf "$OLD" -C "$W/old"; tar xzf "$NEW" -C "$W/new"
OLD=$(echo "$W"/old/*) NEW=$(echo "$W"/new/*)
st() { titan status "$1" 2>/dev/null | awk -F': ' '/^Status/{print $2}'; }
wait_state() { local _; for _ in $(seq 60); do [ "$(st "$1")" = Connected ] && return 0; sleep 1; done; return 1; }
"$OLD/"install.sh >/dev/null && ok 'old version installed' || bad 'old version'
sha256sum /usr/local/bin/titan; OV=$(titan version | awk '{print $2}')
# RAPTOR cannot be made any more since 0.1.1.
case $OV in *alpha*) K=raptor;; *) K=hekaton;; esac
# the peer: plain iproute2 in a namespace
ip netns add far; ip link add far0 type veth peer name eth0 netns far; ip addr add 192.0.2.1/24 dev far0; ip link set far0 up
ip -n far addr add 192.0.2.2/24 dev eth0; ip -n far link set eth0 up; ip -n far link set lo up
ip -n far link add g type gre local 192.0.2.2 remote 192.0.2.1 ttl 64; ip -n far addr add 10.9.1.2/30 dev g; ip -n far link set g up
titan create --transport gre --role iran --remote 192.0.2.2 --address 10.9.1.1/30 --peer-address 10.9.1.2 >/dev/null
T=$(titan create --transport $K --role iran --port 7000 --forward 443 | awk -F': ' '/^Pairing token/{print $2}')
titan create --transport $K --role foreign --server 127.0.0.1 --port 7000 --token "$T" --name peer >/dev/null
wait_state gre-1 && wait_state peer && ok 'tunnels Connected on the old version' || bad 'not connected'
cp -a /etc/titan/tunnels "$W/conf"; id=$(cat /sys/class/net/tt-gre-1/ifindex)
ping -q -i 0.05 10.9.1.2 >"$W/ping" & p=$!
# a new version whose engine does not start, but which can migrate
broken() { # DIR : wrap its binary
  mv "$1/bin/titan" "$1/bin/real"; install -m 0755 "$1/bin/real" "$W/real"; rm "$1/bin/real"
  printf '#!/bin/sh\n[ "$1" = engine ] && exit 1\nexec %s "$@"\n' "$W/real" >"$1/bin/titan"; chmod 755 "$1/bin/titan"
}
cp -a "$NEW" "$W/bad"; broken "$W/bad"; (cd "$W/bad" && find . -type f ! -name SHA256SUMS -printf '%P\n' | xargs -d '\n' sha256sum >SHA256SUMS)
A=$(realpath "$2"); [ -f "$A.sha256" ] && { bash "$NEW/scripts/update.sh" "$A" --check >"$W/chk" 2>&1 && grep -q 'Nothing was changed' "$W/chk" && [ "$(titan version | cut -d" " -f2)" = "$OV" ] && ok 'a dry run checks the archive and changes nothing' || bad "$(cat "$W/chk")"; }
"$W/bad/install.sh" >"$W/badlog" 2>&1 && bad 'a broken upgrade reported success' || ok 'broken upgrade fails'
[ "$(titan version | cut -d" " -f2)" = "$OV" ] && diff -r "$W/conf" /etc/titan/tunnels >/dev/null && ok '...old version and old configuration are back' || bad "after a broken upgrade: $(titan version) $(cat "$W/badlog")"
wait_state gre-1 && wait_state peer && ok '...tunnels Connected' || bad 'not connected after a broken upgrade'
"$NEW/"install.sh >/dev/null && ok 'upgraded' || bad 'upgrade failed'
sha256sum /usr/local/bin/titan
wait_state gre-1 && wait_state peer && ok 'tunnels Connected on the new version' || bad 'not connected after the upgrade'
kill -INT $p; wait $p 2>/dev/null; l=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$W/ping")
[ "$l" = 0 ] && ok "GRE kept forwarding, $(sed -n 's/ packets transmitted.*//p' "$W/ping") pings, 0 lost" || bad "GRE lost $l % during the upgrade"
[ "$(cat /sys/class/net/tt-gre-1/ifindex)" = "$id" ] && ok 'GRE interface was adopted, not recreated' || bad 'GRE interface recreated'
d=$(diff -r "$W/conf" /etc/titan/tunnels | grep '^[<>]')
if [ "$OV" = 0.1.0-alpha.1 ]; then
  [ "$d" = '> allow_ports = "1-65535"' ] && ok 'only change: the old meaning of the missing allow_ports is written down' || bad "configuration changed: $d"
  titan status peer | grep -q 'Unrestricted' && ok 'the open tunnel is marked as unrestricted' || bad "$(titan status peer)"
else [ -z "$d" ] && ok 'configuration files unchanged' || bad "configuration changed: $d"; fi
# Tokens of alpha.1 do not name the ports; later ones do.
[ "$OV" = 0.1.0-alpha.1 ] && want=none || want=443
titan create --transport tcp --role foreign --server 127.0.0.1 --port 7000 --token "$T" --name fresh | grep -q "^Allowed ports *: $want" && ok "a new tunnel with an old token allows $want" || bad 'fresh tunnel'
titan delete fresh >/dev/null
# back and forth
titan set peer allow_ports=443 >/dev/null; wait_state peer; ping -q -i 0.05 10.9.1.2 >"$W/ping2" & p=$!
bash /usr/local/lib/titan/update.sh --rollback --yes >"$W/rb" && [ "$(titan version | cut -d" " -f2)" = "$OV" ] && ok "rolled back to $OV" || bad "rollback: $(cat "$W/rb")"
[ "$(sha256sum </usr/local/bin/titan)" = "$(sha256sum <"$OLD/bin/titan")" ] && ok 'the old binary is back, bit for bit' || bad 'other binary'
wait_state gre-1 && wait_state peer && ok 'tunnels Connected after the rollback' || bad 'not connected after the rollback'
titan settings peer | grep -qx 'allow_ports=443' && ok 'the port restriction survives the rollback' || bad "$(titan settings peer)"
"$NEW/"install.sh >/dev/null && ok 'upgraded again' || bad 'second upgrade failed'
wait_state gre-1 && wait_state peer && titan settings peer | grep -qx 'allow_ports=443' && ok 'Connected, restriction kept' || bad 'second upgrade'
kill -INT $p; wait $p 2>/dev/null
[ "$(cat /sys/class/net/tt-gre-1/ifindex)" = "$id" ] && ok 'GRE interface still the same' || bad 'GRE interface recreated'
# what only the new version knows
if titan methods >/dev/null 2>&1; then
  U=$(titan create --transport vip.udp --role iran --remote 192.0.2.2 --address 10.9.7.1/30 --peer-address 10.9.7.2 --name newkind 2>&1) && ok 'a tunnel of a new kind' || bad "$U"
  U=$(titan set newkind error_correction=strong 2>&1) && ok '...with a setting only this version has' || bad "$U"
  if [[ $OV = 0.1.[4-9]* ]]; then # no new kind of tunnel since 0.1.4: the way back is open, and the tunnel stays
    U=$(titan balancer save spare --ports 9777 --tunnels newkind,gre-1 --strategy failover --max-loss 5 2>&1) && ok 'a balancer that watches the loss' || bad "$U"
    if [[ $OV = 0.1.[45]* ]]; then # 0.1.6 and later know the loss limit
    bash /usr/local/lib/titan/update.sh --rollback --yes >"$W/rb" 2>&1 && bad 'rolled back over a setting the old version does not know' || { [ "$(titan version | cut -d" " -f2)" != "$OV" ] && wait_state peer && ok 'the rollback refuses, nothing changed' || bad "$(cat "$W/rb")"; }
    titan balancer save spare --ports 9777 --tunnels newkind,gre-1 --strategy failover --max-loss off >/dev/null 2>&1 && ok 'the loss limit is taken out' || bad 'max-loss off'
    fi
    bash /usr/local/lib/titan/update.sh --rollback --yes >"$W/rb" 2>&1 && [ "$(titan version | cut -d" " -f2)" = "$OV" ] && ok 'rolled back with a tunnel made by the new version' || bad "$(cat "$W/rb")"
    wait_state gre-1 && wait_state peer && ok '...the old tunnels are Connected' || bad 'not connected after the rollback'
    titan settings newkind | grep -qx 'error_correction=strong' && ip -o link | grep -q tt-newkind && ok '...the new tunnel is kept, with its setting' || bad "$(titan settings newkind 2>&1)"
    titan balancer | grep -q spare && ok '...the balancer too' || bad 'balancer lost'; titan balancer delete spare >/dev/null
    titan delete newkind --yes >/dev/null 2>&1 || titan delete newkind >/dev/null
  else
  bash /usr/local/lib/titan/update.sh --rollback --yes >"$W/rb" 2>&1 && bad 'rolled back over a tunnel the old version does not know' || ok 'the rollback refuses, and says how'
  grep -q -- '--old-config' "$W/rb" && [ "$(titan version | cut -d" " -f2)" != "$OV" ] && ok '...nothing changed' || bad "$(cat "$W/rb")"
  bash /usr/local/lib/titan/update.sh --rollback --old-config --yes >"$W/rb" 2>&1 && [ "$(titan version | cut -d" " -f2)" = "$OV" ] && ok 'rolled back with the configuration from before' || bad "$(cat "$W/rb")"
  wait_state gre-1 && wait_state peer && ok '...the old tunnels are Connected' || bad 'not connected after the rollback with the old configuration'
  [ -f /etc/titan/before-rollback/tunnels/newkind.toml ] && [ ! -e /etc/titan/tunnels/newkind.toml ] && [ -z "$(ip -o link | grep tt-newkind)" ] && ok '...the new tunnel is put aside, its interface is gone' || bad "$(ls /etc/titan /etc/titan/tunnels)"
  fi
  "$NEW/"install.sh >/dev/null && wait_state gre-1 && wait_state peer && ok 'upgraded a third time' || bad 'third upgrade'
  titan set peer allow_ports=443 >/dev/null; wait_state peer
fi
# the stored version turns out to be unusable
v=$(titan version); old=/usr/local/lib/titan/previous/usr/local/bin/titan; cp "$old" "$W/real"
printf '#!/bin/sh\n[ "$1" = engine ] && exit 1\nexec %s "$@"\n' "$W/real" >"$old"
bash /usr/local/lib/titan/update.sh --rollback --yes >/dev/null 2>&1 && bad 'broken rollback reported success' || ok 'broken rollback fails'
[ "$(titan version)" = "$v" ] && wait_state peer && ok '...and the installed version runs on' || bad "after a broken rollback: $(titan version)"
l=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$W/ping2")
[ "$l" = 0 ] && ok 'GRE lost nothing during rollback and second upgrade' || bad "GRE lost $l %"
[ "$(stat -c %a /etc/titan/backup)" = 700 ] && ok 'configuration backup is private' || bad 'backup mode'
tc qdisc show dev tt-gre-1 | grep -q tbf && bad 'a rate limit appeared' || ok 'no rate limit on GRE unless set'
titan set gre-1 rate_limit=100 >/dev/null && tc qdisc show dev tt-gre-1 | grep -q 'tbf 7474:' && ok 'rate_limit works under the sandboxed service' || bad 'rate_limit'
titan bench $K-1 --seconds 3 | grep -E 'Foreign|Traffic' || bad 'bench'
"$NEW/"uninstall.sh --yes --purge >/dev/null; ip link del far0; ip netns del far
[ -z "$(ip -o link | grep tt-)" ] && [ ! -e /usr/local/bin/titan ] && ok 'uninstalled' || bad 'leftovers'
rm -rf "$W"; exit $F
