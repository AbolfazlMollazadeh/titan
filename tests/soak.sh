#!/usr/bin/env bash
# Continuous mixed load on all reverse transports at once.
# usage: soak.sh MINUTES
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
M=$1; TR=(python3 "$HERE/traffic.py"); TS=(tcp tcpmux wss quic raptor hekaton)
for n in ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link ir eth0 fo eth0; ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns fo "${TR[@]}" serve 443 53 >/dev/null & PIDS+=($!)
engine ir; engine fo
i=0; for T in "${TS[@]}"; do i=$((i+1))
  tok=$(t ir create --transport $T --role iran --port 700$i --forward "1000$i=443/tcp,1000$i=53/udp" | awk -F': ' '/^Pairing token/{print $2}')
  t fo create --transport $T --role foreign --server 10.50.0.1 --port 700$i --token "$tok" >/dev/null; wait_state ir $T-1 Connected >/dev/null || bad "$T not connected"
done
st() { local p; p=$(cat "$W/$1/pid"); echo "$(awk '/^VmRSS/{print $2}' /proc/$p/status) $(find /proc/$p/fd -mindepth 1 | wc -l)"; }
end=$((SECONDS+M*60)); n=0; next=$SECONDS
while [ $SECONDS -lt $end ]; do
  js=(); for i in 1 2 3 4 5 6; do ns ir "${TR[@]}" tcp 10.50.0.1 1000$i 40 100000 >"$W/o0$i" & js+=($!); ns ir "${TR[@]}" udp 10.50.0.1 1000$i 200 600 90 >"$W/o1$i" & js+=($!); done
  k=0; for j in "${js[@]}"; do wait "$j" || { FAIL=$((FAIL+1)); echo "round $n ${TS[$((k/2))]}: $(cat "$W/o$((k%2))$((k/2+1))")"; }; k=$((k+1)); done; n=$((n+1))
  if [ $SECONDS -ge $next ]; then next=$((next+60)); echo "$(date -u +%T) round $n failures $FAIL | RSS kB, fds: Iran $(st ir) | Foreign $(st fo)"; fi
done
for T in "${TS[@]}"; do t ir status $T-1 --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["name"], d["status"]["state"], d["counters"])'; done
[ $FAIL = 0 ] && ok "$M minutes, $n rounds, $((n*240)) TCP connections, no failure" || bad "$FAIL failed checks in $n rounds"
