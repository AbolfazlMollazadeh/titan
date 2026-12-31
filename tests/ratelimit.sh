#!/usr/bin/env bash
# `rate_limit` of direct tunnels: accuracy, live changes, ownership, adoption.
# usage: ratelimit.sh [gre|ipip|icmp|eoip...]
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
[ $# = 0 ] && set -- gre
echo "kernel $(uname -r)"
for n in ir fo; do ip netns add "$P$n"; ns $n ip link set lo up; done; link ir eth0 fo eth0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0; engine ir; engine fo
q() { ns ir tc qdisc show dev "$I"; }
rate() { # outer Mbit/s Iran sends during 3 s of iperf3, after 1 s of warm-up
  ns ir iperf3 -c 10.9.1.2 -t 5 >/dev/null 2>&1 & local p=$! a b; sleep 1
  a=$(ns ir cat /sys/class/net/eth0/statistics/tx_bytes); sleep 3; b=$(ns ir cat /sys/class/net/eth0/statistics/tx_bytes); wait $p; echo $(((b-a)*8/3000000)); }
within() { local r; r=$(rate); echo "$r Mbit/s"; [ "$r" -ge "$1" ] && [ "$r" -le "$2" ]; }
export SHOW=1
for T in "$@"; do
  N=$T-1 I=tt-$T-1; echo "== $T"
  t ir create --transport "$T" --role iran --remote 10.50.0.2 --address 10.9.1.1/30 --peer-address 10.9.1.2 >/dev/null
  t fo create --transport "$T" --role foreign --remote 10.50.0.1 --address 10.9.1.2/30 --peer-address 10.9.1.1 >/dev/null
  check "$T connected" wait_state ir "$N" Connected 25
  ns fo iperf3 -s >/dev/null 2>&1 & s=$!; PIDS+=("$s"); sleep 0.5
  idx=$(ns ir cat "/sys/class/net/$I/ifindex"); before=$(q)
  # Without other traffic: a saturated shaper drops packets by design.
  ns ir ping -q -i 0.02 -w 6 10.9.1.2 >"$W/ping" & pi=$!
  for r in 50 none 900 20 none 50 100 200 none 700; do t ir set "$N" rate_limit=$r >/dev/null || bad "$T rate_limit=$r"; sleep 0.3; done
  wait $pi; lost=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$W/ping")
  # Swapping a queue discards what is in it at that moment, at most a packet or two here.
  if awk "BEGIN{exit !($lost<=1)}"; then ok "$T 10 live changes, $lost % of pings lost"; else bad "$T lost $lost % while changing"; fi
  check "$T limit set live" t ir set "$N" rate_limit=50
  check "$T holds 50 Mbit/s" within 42 52
  check "$T limit raised live" t ir set "$N" rate_limit=200
  check "$T holds 200 Mbit/s" within 170 208
  if [ "$(ns ir cat "/sys/class/net/$I/ifindex")" = "$idx" ]; then ok "$T same interface"; else bad "$T interface was recreated"; fi
  refute "$T rejects 0" t ir set "$N" rate_limit=0
  refute "$T rejects 30001" t ir set "$N" rate_limit=30001
  # A crash loses nothing; a missing shaper is restored on adoption.
  engine_stop ir -KILL; ns ir tc qdisc del dev "$I" root 2>/dev/null; engine ir; wait_state ir "$N" Connected 25 >/dev/null
  # Userspace tunnels end with their engine, so theirs is a new interface.
  now=$(ns ir cat "/sys/class/net/$I/ifindex"); [[ $T =~ ^(icmp|eoip)$ ]] && now=$idx
  if [ "$now" = "$idx" ] && [[ $(q) == *"tbf 7474:"* ]]; then ok "$T adopted, shaper restored"; else bad "$T after restart: $(q)"; fi
  check "$T limit removed" t ir set "$N" rate_limit=none
  if [ "$(q)" = "$before" ]; then ok "$T original queue back"; else bad "$T queue is $(q), was $before"; fi
  ns ir tc qdisc add dev "$I" root handle 1: pfifo limit 77
  refute "$T foreign qdisc is not replaced" t ir set "$N" rate_limit=100
  t ir show "$N" 2>/dev/null | grep -q 'rate_limit.*100' && bad "$T failed change was stored"
  t ir set "$N" rate_limit=none >/dev/null 2>&1
  if [[ $(q) == *"pfifo 1: root"*"limit 77p"* ]]; then ok "$T foreign qdisc untouched"; else bad "$T foreign qdisc: $(q)"; fi
  t ir delete "$N" >/dev/null; t fo delete "$N" >/dev/null; kill $s
done
