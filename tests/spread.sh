#!/usr/bin/env bash
# Transfers that end just when a tunnel in the mode strong or max brings more links to them.
# usage: spread.sh [ROUNDS]
set -u
. "$(dirname -- "$0")/lib.sh"; trap 'finish; [ $FAIL = 0 ]' EXIT
R=${1:-60}; for n in ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link ir eth0 fo eth0; ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns fo python3 "$HERE/traffic.py" serve 443 53 >/dev/null 2>&1 & PIDS+=($!)
engine ir; engine fo; i=0
for a in "tcp strong 400000 2" "tcp max 262144 8" "hekaton max 300000 4" "hekaton strong 1500000 3" "wss strong 400000 4" "wss max 700000 6"; do
  set -- $a; i=$((i+1)); n=s$i; port=$((7000+i)); user=$((9000+i))
  tok=$(t ir create --transport $1 --name $n --role iran --port $port --forward $user=443 --mode $2 | awk -F': ' '/^Pairing token/{print $2}')
  t fo create --transport $1 --name $n --role foreign --server 10.50.0.1 --port $port --token "$tok" >/dev/null
  wait_state ir $n Connected 20 >/dev/null || { bad "$1 not connected"; continue; }
  b=0; for _ in $(seq $R); do o=$(ns ir python3 "$HERE/traffic.py" tcp 10.50.0.1 $user $4 $3 2>&1) || { b=$((b+1)); last=$o; }; done
  [ $b = 0 ] && ok "$1 $2: $R x $4 transfers of $3 bytes complete" || bad "$1 $2: $b of $R rounds: ${last:0:200}"
  t ir delete $n >/dev/null; t fo delete $n >/dev/null
done
