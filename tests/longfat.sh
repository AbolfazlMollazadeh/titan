#!/usr/bin/env bash
# Long, fast, lossy path: much more data is on its way than a link may store out of
# order, so bursts of the express lane overtake it. Every transfer must stay intact.
# Needs root, gcc, python3. usage: longfat.sh [TRANSPORT...]
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
[ $# = 0 ] && set -- hekaton
TR=(python3 "$HERE/traffic.py"); SIM=${NETSIM:-$W/netsim}; [ -x "$SIM" ] || gcc -O2 -o "$SIM" "$HERE/netsim.c" -lpthread || exit 2
for n in ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
"$SIM" ${P}ir eth0 ${P}fo eth0 150 400 15000 3 >"$W/sim" & PIDS+=($!); sleep 0.5
for n in ir fo; do ns $n ip link set eth0 mtu 1500 up; ns $n sysctl -qw net.ipv4.tcp_wmem='4096 65536 67108864' net.ipv4.tcp_rmem='4096 131072 67108864'; done
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns fo "${TR[@]}" serve 443 53 >/dev/null & PIDS+=($!)
engine ir || exit 1; engine fo || exit 1
echo '== 300 ms round trip, 400 Mbit/s, 3 % loss each way'
for T in "$@"; do
  tok=$(t ir create --transport "$T" --role iran --port 7000 --forward 443 | awk -F': ' '/^Pairing token/{print $2}')
  t fo create --transport "$T" --role foreign --server 10.50.0.1 --port 7000 --token "$tok" >/dev/null
  check "$T Connected" wait_state ir "$T-1" Connected 40; sleep 2
  for i in 1 2 3 4; do
    o=$(ns ir timeout 180 "${TR[@]}" tcp 10.50.0.1 443 1 120000000 2>&1) && ok "$T transfer $i: $o" || bad "$T transfer $i: ${o:-stalled}"
  done
  t ir delete "$T-1" >/dev/null; t fo delete "$T-1" >/dev/null
done
grep -hiE 'panick' "$W"/*/log && bad 'panic' || ok 'no panics'
