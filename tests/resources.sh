#!/usr/bin/env bash
# Idle footprint, connection scaling and leak detection.
# usage: resources.sh TRANSPORT [CONNECTIONS] [ROUNDS]
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
ulimit -n 100000
T=$1 C=${2:-2000} ROUNDS=${3:-8}; TR=(python3 "$HERE/traffic.py")
for n in ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link ir eth0 fo eth0; ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns fo "${TR[@]}" serve 443 53 >/dev/null & PIDS+=($!)
engine ir; engine fo
rss() { awk '/^VmRSS/{print $2}' "/proc/$(cat "$W/$1/pid")/status"; }
fds() { find "/proc/$(cat "$W/$1/pid")/fd" -mindepth 1 | wc -l; }
ticks() { awk '{print $14+$15}' "/proc/$(cat "$W/$1/pid")/stat"; }
echo "== $T"; echo "engine without tunnels: RSS $(rss ir) kB"
tok=$(t ir create --transport "$T" --role iran --port 7000 --forward 443,53/udp | awk -F': ' '/^Pairing token/{print $2}')
t fo create --transport "$T" --role foreign --server 10.50.0.1 --port 7000 --token "$tok" >/dev/null
wait_state ir "$T-1" Connected >/dev/null || { bad 'not connected'; exit; }
sleep 3; a=$(ticks ir) b=$(ticks fo); sleep 20
echo "idle, connected: Iran RSS $(rss ir) kB CPU $(awk "BEGIN{print ($(ticks ir)-$a)/20}")% | Foreign RSS $(rss fo) kB CPU $(awk "BEGIN{print ($(ticks fo)-$b)/20}")% of one core"
[ "$(rss ir)" -le 15360 ] && ok 'idle RSS within the 15 MB target (Iran)' || bad "idle RSS $(rss ir) kB exceeds 15 MB (Iran)"
[ "$(rss fo)" -le 15360 ] && ok 'idle RSS within the 15 MB target (Foreign)' || bad "idle RSS $(rss fo) kB exceeds 15 MB (Foreign)"
ns ir "${TR[@]}" hold 10.50.0.1 443 "$C" 5 >"$W/hold" & h=$!
for _ in $(seq 300); do [ -s "$W/hold" ] && break; sleep 0.1; done
echo "with $C open connections: Iran RSS $(rss ir) kB, Foreign RSS $(rss fo) kB ($(cat "$W/hold"))"
wait $h && ok "$C concurrent connections served" || bad "$C concurrent connections: $(cat "$W/hold")"
sleep 3; f0=$(fds ir) g0=$(fds fo); m=(); q=()
for _ in $(seq "$ROUNDS"); do
  ns ir "${TR[@]}" tcp 10.50.0.1 443 300 20000 >/dev/null || bad 'round failed'
  sleep 1; m+=("$(rss ir)"); q+=("$(rss fo)")
done
sleep 3
echo "RSS after each of $ROUNDS rounds x 300 connections: Iran ${m[*]} | Foreign ${q[*]}"
h1=${m[$((ROUNDS/2))]} h2=${m[$((ROUNDS-1))]}
[ $h2 -le $((h1 + h1/10 + 1024)) ] && ok "no memory growth in second half ($h1 -> $h2 kB)" || bad "memory grows $h1 -> $h2 kB"
f1=$(fds ir) g1=$(fds fo); [ "$f1" -le $((f0+20)) ] && [ "$g1" -le $((g0+20)) ] && ok "no descriptor leak ($f0->$f1, $g0->$g1)" || bad "descriptor leak ($f0->$f1, $g0->$g1)"
