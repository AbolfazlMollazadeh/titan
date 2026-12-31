#!/usr/bin/env bash
# Edits a tunnel repeatedly while its peer is (re)connecting: no edit may fail.
# usage: edit.sh TRANSPORT [SECONDS]
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
T=$1; for n in ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link ir eth0 fo eth0; ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
engine ir; engine fo; b=0; e=$((SECONDS+${2:-45})); i=0
while [ $SECONDS -lt $e ]; do i=$((i+1)); tok=$(t ir create --transport $T --role iran --port 7000 --forward 443,53/udp | awk -F': ' '/^Pairing token/{print $2}')
 t fo create --transport $T --role foreign --server 10.50.0.1 --port 7000 --token "$tok" >/dev/null
 for k in 1 2 3; do sleep 0.$((RANDOM%4)); o=$(t ir set $T-1 max_connections=$((2000+k)) 2>&1) || { b=$((b+1)); echo "$i.$k $o"; ns ir ss -lun | grep 7000; }; done
 wait_state ir $T-1 Connected 15 >/dev/null || { b=$((b+1)); echo "$i not connected"; ns ir ss -lun; t ir logs $T-1 | tail -4; }
 t ir delete $T-1 >/dev/null; t fo delete $T-1 >/dev/null; done
[ $b = 0 ] && ok "$T: $((i*3)) edits in $i rounds" || bad "$T: $b of $((i*3)) edits failed"
