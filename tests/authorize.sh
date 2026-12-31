#!/usr/bin/env bash
# Target port authorization: deny by default, old configurations, old peers.
# usage: authorize.sh TRANSPORT [OLD_BINARY]
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
T=$1 OLD=${2:-} N=$1-1 NEW=$BIN; TR=(python3 "$HERE/traffic.py")
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 fo eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns fo "${TR[@]}" serve 443,8443,9443 53 >/dev/null & PIDS+=($!)
engine ir; engine fo
both() { wait_state fo $N Connected && wait_state ir $N Connected; }
tcp() { ns us timeout 20 "${TR[@]}" tcp 10.60.0.1 "$1" 2 5000; }
F=443,8000=8443,53/udp
token() { awk -F': ' '/^Pairing token/{print $2}'; }
tok=$(t ir create --transport $T --role iran --port 7000 --forward $F | token)
o=$(t fo create --transport $T --role foreign --server 10.50.0.1 --port 7000 --token "$tok"); check 'connected' both
[[ $o == *'Allowed ports   : 53,443,8443'* ]] && ok 'the token hands over exactly the forwarded target ports' || bad "create says: $o"
check 'forwarded port works' tcp 443; check 'mapped port works' tcp 8000
o=$(ns us "${TR[@]}" udp 10.60.0.1 53 20 200 0); [[ $o == *'20/20 returned'* ]] && ok 'udp port works' || bad "udp: $o"
t ir set $N forward=443,9443,53/udp >/dev/null; both >/dev/null
refute 'a port added later by the Iran server is denied' tcp 9443; check 'the others still work' tcp 443
t fo status $N | grep -q '^Denied ports *: 9443' && ok 'denied port is shown on Foreign' || bad "$(t fo status $N)"
t ir status $N | grep -q '^Denied ports *: 9443' && ok 'denied port is shown on Iran' || bad "$(t ir status $N)"
t fo set $N allow_ports=443,9443 >/dev/null; both >/dev/null; check 'works once Foreign allows it' tcp 9443
t fo status $N | grep -q '^Denied' && bad 'denied port still shown' || ok 'denied port no longer shown'
ns us "${TR[@]}" udp 10.60.0.1 53 5 200 0 >/dev/null 2>&1; sleep 1
t fo status $N | grep -q '^Denied ports *: 53' && ok 'udp obeys the list as well' || bad "udp: $(t fo status $N)"
t fo set $N allow_ports=none >/dev/null; both >/dev/null; refute 'allow_ports=none denies everything' tcp 443
grep -q '^allow_ports = ""' "$W/fo/etc/tunnels/$N.toml" && ok 'stored explicitly' || bad 'none is not stored'
# a file without the setting, as written by 0.1.0-alpha.1
engine_stop fo; sed -i '/^allow_ports/d' "$W/fo/etc/tunnels/$N.toml"; engine fo; both >/dev/null
refute 'a missing setting denies as well' tcp 443
engine_stop fo; o=$(ns fo "$NEW" migrate-config "$W/fo/etc"); engine fo; both >/dev/null
check 'the migration keeps an old tunnel working' tcp 443
[[ $o == *"$N: "*'every target port'* ]] && t fo status $N | grep -q 'Unrestricted' && ok '...and says that it is unrestricted' || bad "migration: $o"
[ -z "$(ns fo "$NEW" migrate-config "$W/fo/etc")" ] && ok 'the migration is idempotent' || bad 'second migration changed something'
t fo delete $N >/dev/null
tok=$(t ir token $N | token); o=$(printf %s "$tok" | t fo create --transport $T --role foreign --server 10.50.0.1 --port 7000 --token - --allow-ports 443)
# The first peer stays pinned until the new token is used.
both >/dev/null; [[ $o == *'Allowed ports   : 443'* ]] && ok '--allow-ports overrides the token' || bad "override: $o"
check 'allowed port works' tcp 443; refute 'port from the token is not allowed' tcp 9443
if [ -n "$OLD" ]; then
  # rollback: the old binary reads what the new one wrote, and the limits hold
  engine_stop fo; BIN=$OLD; engine fo; BIN=$NEW; both >/dev/null
  check 'rolled back Foreign: allowed port works' tcp 443; refute 'rolled back Foreign: other port stays denied' tcp 9443
  o=$(t ir bench $N 2>&1); [[ $o == *'nothing was transferred'* || $o == *'measurement time reached'* ]] && ok 'benchmark with an old foreign server: measured, or refused without traffic' || bad "bench: $o"
  engine_stop ir; BIN=$OLD; engine ir; BIN=$NEW; both >/dev/null; check 'both rolled back' tcp 443
  engine_stop fo; engine fo; both >/dev/null; check 'old Iran, new Foreign' tcp 443
fi
