#!/usr/bin/env bash
# What is special about HEKATON: the express lane, its fallback, hostile traffic and
# interruptions, on an emulated path (tests/netsim.c). Needs root, gcc, python3, nftables.
# usage: hekaton.sh [LOSS%]
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
L=${1:-2}; TR=(python3 "$HERE/traffic.py"); SIM=${NETSIM:-$W/netsim}; [ -x "$SIM" ] || gcc -O2 -o "$SIM" "$HERE/netsim.c" -lpthread || exit 2
for n in ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
"$SIM" ${P}ir eth0 ${P}fo eth0 20 200 1500 "$L" >"$W/sim" & PIDS+=($!); sleep 0.5
for n in ir fo; do ns $n ip link set eth0 mtu 1500 up; done
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0; ns fo ip addr add 10.50.0.3/24 dev eth0
ns fo "${TR[@]}" serve 443 53 >/dev/null & PIDS+=($!)
engine ir || exit 1; engine fo || exit 1
tok=$(t ir create --transport hekaton --role iran --port 7000 --forward 443,53/udp | awk -F': ' '/^Pairing token/{print $2}')
t fo create --transport hekaton --role foreign --server 10.50.0.1 --port 7000 --token "$tok" >/dev/null
echo "== 40 ms round trip, 200 Mbit/s, $L % loss each way"
check 'Connected' wait_state ir hekaton-1 Connected 30; sleep 2
st() { t ir status hekaton-1 | sed -n "s/^$1 *: //p"; }
rss() { awk '/^VmRSS/{print int($2/1024)}' "/proc/$(cat "$W/$1/pid")/status"; }
SHOW=1
check 'TCP intact' ns ir "${TR[@]}" tcp 10.50.0.1 443 30 300000
check 'bursts intact' ns ir "${TR[@]}" tcp 10.50.0.1 443 200 20000
check 'UDP' ns ir "${TR[@]}" udp 10.50.0.1 53 1000 400 $((100-4*L))
E=$(st "Express lane"); [ -n "$E" ] && [[ $E != *"not "* ]] && ok "express lane: $E" || bad "express lane: $E"

echo '== hostile traffic'
cat >"$W/evil.py" <<'P'
import os, random, socket, sys, time
random.seed(7); end = time.time() + 8; n = c = 0; keep = []
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((sys.argv[2], 0))
while time.time() < end:
    for _ in range(200):
        try: u.sendto(random.randbytes(random.choice([0, 1, 11, 12, 27, 28, 60, 600, 1400])), (sys.argv[1], 7000)); n += 1
        except OSError: pass
    try:
        s = socket.create_connection((sys.argv[1], 7000), 1)
        s.sendall(random.choice([random.randbytes(500), b"\x16\x03\x01\xff\xff" + random.randbytes(900), b"GET / HTTP/1.1\r\n\r\n", b""])); c += 1; keep.append(s)
    except OSError: pass
print(f"{n} garbage datagrams, {c} garbage connections")
P
m=$(rss ir)
ns fo python3 -I "$W/evil.py" 10.50.0.1 10.50.0.3 >"$W/evil" & e=$!; sleep 1
check 'TCP intact meanwhile' ns ir "${TR[@]}" tcp 10.50.0.1 443 20 300000
wait $e; m2=$(rss ir); [ $((m2-m)) -lt 40 ] && ok "$(cat "$W/evil"): memory $m -> $m2 MB" || bad "memory $m -> $m2 MB"
[ "$(state ir hekaton-1)" = Connected ] && ok 'still Connected' || bad "$(state ir hekaton-1)"
# From the peer's own address, where only the encryption protects the lane.
ns fo python3 -I "$W/evil.py" 10.50.0.1 10.50.0.2 >"$W/evil" & e=$!; sleep 1
check 'TCP intact with garbage from the peer address' ns ir "${TR[@]}" tcp 10.50.0.1 443 20 300000; wait $e

echo '== UDP blocked on the way'
for n in ir fo; do printf 'table inet cut {\nchain c { type filter hook input priority 0; iifname "eth0" meta l4proto udp drop; }\n}\n' | ns $n nft -f - || skip 'no nftables'; done
check 'TCP intact without UDP' ns ir "${TR[@]}" tcp 10.50.0.1 443 100 20000
check 'user UDP falls back to TCP' bash -c "sleep 25; exec ip netns exec ${P}ir ${TR[*]} udp 10.50.0.1 53 300 400 95"
check 'TCP intact without UDP, again' ns ir "${TR[@]}" tcp 10.50.0.1 443 100 20000
echo "      express lane: $(st 'Express lane')"
for n in ir fo; do ns $n nft delete table inet cut; done

echo '== interruptions'
ns ir "${TR[@]}" tcp 10.50.0.1 443 4 30000000 >"$W/long" & l=$!; sleep 1.5
ns fo ip link set eth0 down; sleep 5; ns fo ip link set eth0 up
wait $l && ok "5 s outage during transfers: $(cat "$W/long")" || bad "5 s outage: $(cat "$W/long")"
ns fo ip link set eth0 down; sleep 45; ns fo ip link set eth0 up
check 'Connected after 45 s outage' wait_state ir hekaton-1 Connected 40
check 'TCP intact' ns ir "${TR[@]}" tcp 10.50.0.1 443 30 300000
engine_stop fo KILL; engine fo
check 'Connected after the peer was killed' bash -c 'sleep 3'; check '...verified' wait_state ir hekaton-1 Connected 40
check 'UDP' ns ir "${TR[@]}" udp 10.50.0.1 53 500 400 $((100-4*L))
grep -hiE 'panick' "$W"/*/log && bad 'panic' || ok 'no panics'
