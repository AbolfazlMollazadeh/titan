#!/usr/bin/env bash
# Measure throughput, latency and CPU cost against an iperf3 server you control.
# usage: benchmark.sh ADDRESS [SECONDS] [PORT]
#   peer:   iperf3 -s -B TUNNEL_ADDRESS
#   direct  tunnels: ADDRESS = the peer's tunnel address
#   reverse tunnels: ADDRESS = 127.0.0.1 on the Iran server, PORT = a forwarded port
# Each of the four tests lasts SECONDS and sends as much as the path carries.
# 'titan bench NAME' needs no iperf3.
set -euo pipefail
A=${1:?usage: benchmark.sh ADDRESS [SECONDS] [PORT]} S=${2:-10} PORT=${3:-5201}
[[ $S =~ ^[1-9][0-9]{0,3}$ ]] || { echo 'Error: SECONDS must be a whole number above 0' >&2; exit 1; }
for c in iperf3 python3 ping ip; do command -v $c >/dev/null || { echo "Error: $c is required" >&2; exit 1; }; done
DEV=$(ip -o route get "$A" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
echo "date: $(date -u +%FT%TZ)  kernel: $(uname -r)  cpus: $(nproc)  target: $A:$PORT via ${DEV:-lo}"
ping -c 50 -i 0.05 -q "$A" 2>/dev/null | tail -2 || echo 'ping: no answer'
cpu() { awk '/^cpu /{print $2+$3+$4+$7+$8+$9, $5+$6}' /proc/stat; }
run() {
  local name=$1 b0 i0 b1 i1 out; shift
  read -r b0 i0 < <(cpu)
  out=$(timeout $((S+20)) iperf3 -c "$A" -p "$PORT" -t "$S" -O 2 -J "$@" 2>/dev/null) || { echo "$name: failed"; return; }
  read -r b1 i1 < <(cpu)
  python3 -I -c '
import json,sys
n,busy,idle,cpus=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]),int(sys.argv[4]); e=json.load(sys.stdin)["end"]
r=e.get("sum_received") or e["sum"]; g=r["bits_per_second"]/1e9; c=cpus*busy/max(busy+idle,1)
x=" loss %.2f%% jitter %.3f ms"%(e["sum"]["lost_percent"],e["sum"]["jitter_ms"]) if "sum" in e else " retransmits %s"%e.get("sum_sent",{}).get("retransmits","-")
print(f"{n:<22} {g:7.2f} Gbit/s  {c:5.2f} cores busy (this host)  {c/max(g,1e-9):5.2f} cores/Gbps {x}")' \
    "$name" $((b1-b0)) $((i1-i0)) "$(nproc)" <<<"$out"
}
run 'TCP 1 stream'
run 'TCP 8 streams' -P 8
run 'TCP 8 streams reverse' -P 8 -R
run 'UDP 1200 B, 100 Mbit/s' -u -b 100M -l 1200 -w 2M
