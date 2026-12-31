#!/usr/bin/env bash
# Single-host throughput of all reverse transports: user -> Iran -> Foreign -> iperf3,
# each in its own namespace, over veth. All ends share this machine's CPUs.
# usage: bench-reverse.sh [SECONDS] [TRANSPORT...]
set -u
. "$(dirname -- "$0")/lib.sh"
trap finish EXIT
S=${1:-5}; shift; TS=("$@"); [ $# = 0 ] && TS=(tcp tcpmux wss quic raptor hekaton)
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 fo eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns us ip route add default via 10.60.0.1; ns fo ip route add default via 10.50.0.1; ns ir sysctl -qw net.ipv4.ip_forward=1
ns fo iperf3 -s >/dev/null 2>&1 & PIDS+=($!)
engine ir; engine fo; sleep 1
echo "$(date -u +%F) kernel $(uname -r), $(nproc) x $(sed -n 's/^model name\t: //p' /proc/cpuinfo | head -1), MTU 1500, ${S}s per run"
ticks() { awk '{print $14+$15}' "/proc/$(cat "$W/$1/pid")/stat"; }
row() { # label target args...
  local label=$1 tgt=$2 a b o; shift 2; a=$(ticks ir) b=$(ticks fo)
  o=$(ns us iperf3 -c "$tgt" -t "$S" -J "$@" 2>&1); a=$(( $(ticks ir)-a )) b=$(( $(ticks fo)-b ))
  python3 -I -c '
import json,sys
try: e=json.loads(sys.argv[1])["end"]
except Exception: print(sys.argv[2],"failed",sys.argv[1][:200]); sys.exit()
r=e.get("sum_received") or e["sum"]; g=r["bits_per_second"]/1e9; s=float(sys.argv[5]); i,f=int(sys.argv[3])/100/s,int(sys.argv[4])/100/s
x="  loss %.2f%%"%e["sum"]["lost_percent"] if "lost_percent" in e.get("sum",{}) else ""
print(f"{sys.argv[2]:<26}{g:8.2f} Gbit/s   engine CPU: Iran {i:4.2f} + Foreign {f:4.2f} cores{x}")' "$o" "$label" $a $b "$S"
}
row 'no tunnel, 1 stream' 10.50.0.2; row 'no tunnel, 8 streams' 10.50.0.2 -P 8
for T in "${TS[@]}"; do
  tok=$(t ir create --transport $T --role iran --port 7000 --forward 5201/both | awk -F': ' '/^Pairing token/{print $2}')
  t fo create --transport $T --role foreign --server 10.50.0.1 --port 7000 --token "$tok" >/dev/null
  wait_state ir $T-1 Connected 20 >/dev/null; sleep 1
  row "$T, 1 stream" 10.60.0.1; row "$T, 8 streams" 10.60.0.1 -P 8; row "$T, 8 streams reverse" 10.60.0.1 -P 8 -R
  row "$T, UDP 1200 B 500 Mbit/s" 10.60.0.1 -u -b 500M -l 1200
  t ir status $T-1 | grep -E 'dropped' ; t ir delete $T-1 >/dev/null; t fo delete $T-1 >/dev/null
done
