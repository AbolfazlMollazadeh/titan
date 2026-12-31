#!/usr/bin/env bash
# Regression: restarting must never collide with the tunnel's own old sockets.
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
for n in ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link ir eth0 fo eth0; ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
engine ir; engine fo
for T in tcp wss hekaton; do
  tok=$(t ir create --transport $T --role iran --port 7000 --forward 443/both,8000-8050 | awk -F': ' '/^Pairing token/{print $2}')
  t fo create --transport $T --role foreign --server 10.50.0.1 --port 7000 --token "$tok" >/dev/null
  wait_state ir $T-1 Connected 20 >/dev/null; e=0
  for i in $(seq 15); do t ir restart $T-1 >/dev/null 2>"$W/err" || { e=$((e+1)); cat "$W/err"; }; [ $((i%3)) = 0 ] && sleep 1; done
  [ $e = 0 ] && ok "$T: 15 restarts" || bad "$T: $e of 15 restarts failed"
  check "$T: Connected afterwards" wait_state ir $T-1 Connected 45
  t ir delete $T-1 >/dev/null; t fo delete $T-1 >/dev/null
done
