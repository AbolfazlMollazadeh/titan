#!/usr/bin/env bash
# Reverse tunnels over an emulated long path (93 ms RTT): the defects found with
# the Iran-Finland results must stay fixed.  usage: wan.sh
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
SIM=${NETSIM:-$W/netsim}; [ -x "$SIM" ] || gcc -O2 -o "$SIM" "$HERE/netsim.c" -lpthread || exit 2
for n in us ir fo; do ip netns add "$P$n"; ns $n ip link set lo up; ns $n sysctl -qw net.ipv4.tcp_wmem="4096 65536 67108864" net.ipv4.tcp_rmem="4096 131072 67108864"; done
link us eth0 ir pub0; ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
path() { # RATE_MBIT BUFFER_KB LOSS_PERCENT
  "$SIM" "${P}ir" eth0 "${P}fo" eth0 46.5 "$@" >"$W/sim" & sp=$!; PIDS+=("$sp"); sleep 0.3
  ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
  for n in ir fo; do ns $n ip link set eth0 mtu 1500 up; engine $n; done
  ns fo iperf3 -s >/dev/null 2>&1 & ipf=$!; ns fo iperf3 -s -p 5202 >/dev/null 2>&1 & ipg=$!; PIDS+=("$ipf" "$ipg"); }
nopath() { for n in ir fo; do engine_stop $n; done; kill $ipf $ipg $sp 2>/dev/null; sleep 0.5; }
up() { local tok; tok=$(t ir create --transport "$1" --role iran --port 7000 --forward 5201/both,5202/both | awk -F': ' '/^Pairing token/{print $2}')
  t fo create --transport "$1" --role foreign --server 10.50.0.1 --port 7000 --token "$tok" >/dev/null; check "$1 connected" wait_state ir "$1-1" Connected 25; }
down() { t ir delete "$1" >/dev/null; t fo delete "$1" >/dev/null; }
get() { ns us timeout 25 iperf3 -c 10.60.0.1 -J "$@" | python3 -Ic 'import json,sys
e=json.load(sys.stdin)["end"]; r=e.get("sum_received") or e["sum"]
print("%d %.2f"%(r["bits_per_second"]/1e6, e["sum"].get("lost_percent",0) if "sum" in e else 0))'; }
least() { local min=$1 r; shift; read -r r _ < <(get "$@"); echo "$r Mbit/s"; [ "${r:-0}" -ge "$min" ]; }
loss() { local max=$1 r; shift; read -r _ r < <(get "$@"); echo "$r % lost"; awk -v a="${r:-100}" -v b="$max" 'BEGIN{exit !(a+0<=b+0)}'; }
export SHOW=1
path 1000 12000 0
up tcpmux; check "tcpmux stream is not held to 256 KiB per round trip" least 100 -t 6; down tcpmux-1
up raptor; check "raptor loses no UDP from a cold start (300 of 1000 Mbit/s)" loss 0.05 -u -b 300M -l 1200 -w 4M -t 4
check "...nor later" loss 0.05 -u -b 300M -l 1200 -w 4M -t 4; check "datagrams larger than a packet, as from WireGuard" loss 0.05 -u -b 200M -l 1452 -w 4M -t 4; check "raptor single stream" least 250 -t 6
down raptor-1; nopath
path 200 100 0
up raptor; check "raptor cold start on a path with little buffer (100 of 200 Mbit/s)" loss 0.5 -u -b 100M -l 1200 -w 4M -t 4; down raptor-1; nopath
path 200 200 0
up raptor; check "raptor under UDP overload" loss 70 -u -b 300M -l 1200 -w 4M -t 6
if [ "$(t ir logs raptor-1 | grep -c 'Session ended')" = 0 ]; then ok "raptor stayed connected"; else bad "raptor: $(t ir logs raptor-1 | tail -3)"; fi
if t ir status raptor-1 | grep -qE 'over limit *: [1-9]'; then ok "drops are visible in the status"; else bad "drops not visible: $(t ir status raptor-1)"; fi
check "raptor carries TCP afterwards" least 80 -t 6
t fo set raptor-1 connections=1 >/dev/null; wait_state ir raptor-1 Connected >/dev/null; wait_state fo raptor-1 Connected >/dev/null; sleep 1
get -u -b 300M -l 1200 -w 4M -t 9 >"$W/flood" & fl=$!; sleep 4; read -r _ small < <(get -p 5202 -u -b 1M -l 200 -t 4); wait $fl; read -r _ big <"$W/flood"
if awk -v s="$small" -v b="$big" 'BEGIN{exit !(s+0<b/2)}'; then ok "a small flow next to a flood on the same lane lost $small %, the flood $big %"; else bad "small flow lost $small %, flood $big %"; fi
t ir set raptor-1 fec=8 >/dev/null; wait_state ir raptor-1 Connected >/dev/null; wait_state fo raptor-1 Connected >/dev/null; sleep 1
check "large datagrams with FEC" loss 0.05 -u -b 30M -l 1452 -w 4M -t 4
down raptor-1; nopath
path 1000 4000 2
up quic; ns us timeout 12 iperf3 -c 10.60.0.1 -t 10 -P 4 >/dev/null 2>&1 & bg=$!; sleep 36
if [ "$(t ir logs quic-1 | grep -c 'Session ended')" = 0 ]; then ok "quic queue does not starve the keepalive"; else bad "quic: $(t ir logs quic-1 | tail -3)"; fi
wait $bg; nopath
