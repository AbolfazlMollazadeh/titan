#!/usr/bin/env bash
# TITAN kernel tunnels against the same tunnels made by hand with iproute2.
# Both ends and iperf3 share this machine: only the ratio is meaningful.
# usage: bench-direct.sh [SECONDS] [ROUNDS]
set -u
. "$(dirname -- "$0")/lib.sh"
trap finish EXIT
D=${1:-4} R=${2:-3}
for n in ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link ir eth0 fo eth0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns ir ip addr add fd50::1/64 dev eth0 nodad; ns fo ip addr add fd50::2/64 dev eth0 nodad
ns fo iperf3 -s >/dev/null & PIDS+=($!)
engine ir; engine fo
measure() { ns ir iperf3 -c "$1" -t "$D" -O 1 -J | python3 -c 'import json,sys; d=json.load(sys.stdin)["end"]; print("%.2f" % (d["sum_received"]["bits_per_second"]/1e9))'; }
row() { printf '%-28s %s Gbit/s\n' "$1" "$2"; }
for r in $(seq "$R"); do
  echo "round $r"; row 'no tunnel' "$(measure 10.50.0.2)"
  for x in gre:gre:10.50.0 gre6:ip6gre:fd50:: ipip:ipip:10.50.0; do
    IFS=: read -r T K A <<<"$x"; case $T in gre6) l=fd50::1 r2=fd50::2;; *) l=$A.1 r2=$A.2;; esac
    t ir create --transport "$T" --role iran --remote $r2 --address 10.9.1.1/30 --peer-address 10.9.1.2 >/dev/null
    t fo create --transport "$T" --role foreign --remote $l --address 10.9.1.2/30 --peer-address 10.9.1.1 >/dev/null
    wait_state ir "$T-1" Connected 20 >/dev/null; mtu=$(ns ir cat "/sys/class/net/tt-$T-1/mtu"); row "$T, TITAN" "$(measure 10.9.1.2)"
    t ir delete "$T-1" >/dev/null; t fo delete "$T-1" >/dev/null
    ns ir ip link add x1 type $K local $l remote $r2; ns fo ip link add x1 type $K local $r2 remote $l
    ns ir ip addr add 10.9.1.1/30 dev x1; ns fo ip addr add 10.9.1.2/30 dev x1
    for n in ir fo; do ns $n ip link set x1 mtu "$mtu" up; done; row "$T, iproute2" "$(measure 10.9.1.2)"
    ns ir ip link del x1; ns fo ip link del x1
  done
done
