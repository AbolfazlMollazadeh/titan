#!/usr/bin/env bash
# Reverse transports over an impaired path (needs sch_netem and nftables).
# usage: loss.sh LOSS% DELAY_MS
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
L=${1:-3} D=${2:-20}; TR=(python3 "$HERE/traffic.py")
for n in ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link ir eth0 fo eth0; ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
# netem delays; nftables drops on arrival, after segmentation, because netem
# would lose a GSO super-packet as a whole. Real links lose single packets.
for n in ir fo; do ns $n ethtool -K eth0 gso off tso off gro off tx-udp-segmentation off >/dev/null 2>&1; done
for n in ir fo; do ns $n tc qdisc add dev eth0 root netem delay "${D}ms" 2ms reorder 2% limit 20000 || { skip 'no netem'; exit; }; done
for n in ir fo; do printf 'table inet loss {\nchain c { type filter hook input priority 0; iifname "eth0" numgen random mod 100 < %s drop; }\n}\n' "$L" | ns $n nft -f - || { skip 'no nftables'; exit; }; done
ns fo "${TR[@]}" serve 443 53 >/dev/null & PIDS+=($!)
engine ir || exit 1; engine fo || exit 1
echo "== $L% loss each way, ${D} ms delay each way"
one() { # transport label settings...
  local T=$1 label=$2 N=$1-1 tok r; shift 2
  tok=$(t ir create --transport "$T" --role iran --port 7000 --forward 443,53/udp | awk -F': ' '/^Pairing token/{print $2}')
  for s in "$@"; do t ir set "$N" "$s" >/dev/null; done
  t fo create --transport "$T" --role foreign --server 10.50.0.1 --port 7000 --token "$tok" >/dev/null
  wait_state ir "$N" Connected 40 >/dev/null || { bad "$label did not connect"; return; }; sleep 2
  r=$(ns ir "${TR[@]}" tcp 10.50.0.1 443 4 1000000) && ok "$label: $r" || bad "$label: $r"
  r=$(ns ir "${TR[@]}" udp 10.50.0.1 53 1000 400 0); case $r in *' 0 duplicated, 0 corrupted'*) ok "$label: $r";; *) bad "$label: $r";; esac
  t ir status "$N" | grep -E 'FEC|Latency' | sed 's/^/      /'
  t ir delete "$N" >/dev/null; t fo delete "$N" >/dev/null
}
one tcp TCP; one tcpmux TCPMux; one wss WSS; one quic QUIC; one raptor RAPTOR; one raptor 'RAPTOR fec=5' fec=5
