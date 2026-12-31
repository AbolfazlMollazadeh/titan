#!/usr/bin/env bash
# An automatic MTU follows the path while the tunnel runs; a chosen one stays.
# usage: mtu.sh METHOD
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
T=$1; export TITAN_MTU_SECS=6
for n in us ir ro fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 ro a0; link ro b0 fo eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
ns ir ip addr add 10.50.1.1/24 dev eth0; ns ro ip addr add 10.50.1.9/24 dev a0; ns ro ip addr add 10.50.2.9/24 dev b0; ns fo ip addr add 10.50.2.2/24 dev eth0
ns ir ip route add 10.50.2.0/24 via 10.50.1.9; ns fo ip route add 10.50.1.0/24 via 10.50.2.9; ns ro sysctl -qw net.ipv4.ip_forward=1
ns fo python3 "$HERE/traffic.py" serve 443 443 >/dev/null & PIDS+=($!)
engine ir; engine fo
q() { local n=$1; shift; ip netns exec $P$n python3 -I "$HERE/ctl.py" "$W/$n/run/control.sock" "$@"; }
mtu() { q "$1" '{"op":"status","name":"d1"}' "d['status']['mtu']"; }
o=$(q ir "{\"op\":\"create\",\"spec\":{\"role\":\"iran\",\"transport\":\"$T\",\"name\":\"d1\",\"remote\":\"10.50.2.2\",\"forward\":\"8080=443/tcp\",\"settings\":[[\"mss_clamp\",\"true\"]]}}") && ok 'create on Iran' || { bad "create: $o"; exit; }
tok=$(python3 -I -c 'import json,sys;t=json.loads(sys.argv[1]).get("token");print(",\"token\":\"%s\""%t if t else "")' "$o")
check 'create on the foreign server' q fo "{\"op\":\"create\",\"spec\":{\"role\":\"foreign\",\"transport\":\"$T\",\"name\":\"d1\",\"remote\":\"10.50.1.1\",\"allow_ports\":\"443\"$tok}}"
check 'connects' wait_state ir d1 Connected 20
tcp() { ns us timeout 25 python3 "$HERE/traffic.py" tcp 10.60.0.1 8080 2 1000000; }
for _ in $(seq 30); do ns us timeout 9 python3 "$HERE/traffic.py" tcp 10.60.0.1 8080 1 100 >/dev/null 2>&1 && break; sleep .2; done
A=$(mtu ir); echo "      MTU $A"
small() { for _ in $(seq 60); do m=$(mtu ir) k=$(mtu fo); [ "$m" -lt "$A" ] && [ "$k" -lt "$A" ] && return 0; sleep .5; done; echo "$m $k"; return 1; }
back() { for _ in $(seq 60); do [ "$(mtu ir)" = "$A" ] && [ "$(mtu fo)" = "$A" ] && return 0; sleep .5; done; echo "$(mtu ir) $(mtu fo)"; return 1; }
narrow() { ns ro ip link set b0 mtu "$1"; ns fo ip link set eth0 mtu "$1"; }
ns ro nft add table ip x; ns ro nft 'add chain ip x o { type filter hook output priority 0; }'; ns ro nft add rule ip x o icmp type destination-unreachable drop
ns ro ip link set b0 mtu 1280
check 'the path gets narrower without a word: both ends follow' small; echo "      MTU $(mtu ir) / $(mtu fo)"
check 'payload intact' tcp
[ "$(ns ir cat "/sys/class/net/$(q ir '{"op":"status","name":"d1"}' "d['interface']")/mtu")" = "$(mtu ir)" ] && ok 'the interface has it' || bad 'interface'
check 'still the same connection' bash -c "[ $(q ir '{"op":"status","name":"d1"}' "d['counters']['reconnects']") -le 1 ]"
ns ro ip link set b0 mtu 1500
ns ir ip route flush cache; ns fo ip route flush cache
check 'wide again: back to the first value' back; check 'payload intact' tcp
q ir '{"op":"set","name":"d1","changes":[["mtu","1200"]]}' "'ok'" >/dev/null; sleep 9
[ "$(mtu ir)" = 1200 ] && ok 'a chosen MTU is left alone' || bad "chosen: $(mtu ir)"
