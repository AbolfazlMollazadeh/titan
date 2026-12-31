#!/usr/bin/env bash
# Error correction of TITAN UDP and VIP on a line that loses packets.
# usage: fec.sh METHOD [OLD_BINARY]   With an older release on the foreign server nothing may break.
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
T=$1 OLDB=${2:-}; NEW=$BIN
gcc -O2 -o "$W/netsim" "$HERE/netsim.c" -lpthread
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
"$W/netsim" ${P}ir eth0 ${P}fo eth0 10 200 4000 2 >"$W/sim" & PIDS+=($!); SIM=$!; sleep .4
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
for n in ir fo; do ns $n ip link set eth0 mtu 1500 up; done
ns fo python3 "$HERE/traffic.py" serve 443 443 >/dev/null & PIDS+=($!)
engine ir; [ -n "$OLDB" ] && BIN=$OLDB; engine fo; BIN=$NEW
q() { local n=$1; shift; ip netns exec $P$n python3 -I "$HERE/ctl.py" "$W/$n/run/control.sock" "$@"; }
st() { q "$1" '{"op":"status","name":"d1"}' "$2"; }
S() { q "$1" "{\"op\":\"set\",\"name\":\"d1\",\"changes\":[[\"$2\",\"$3\"]]}" "'ok'"; }
o=$(q ir "{\"op\":\"create\",\"spec\":{\"role\":\"iran\",\"transport\":\"$T\",\"name\":\"d1\",\"remote\":\"10.50.0.2\",\"forward\":\"8080=443/tcp,53=443/udp\"}}") && ok 'create on Iran'
tok=$(python3 -I -c 'import json,sys;t=json.loads(sys.argv[1]).get("token");print(",\"token\":\"%s\""%t if t else "")' "$o")
check 'create on the foreign server' q fo "{\"op\":\"create\",\"spec\":{\"role\":\"foreign\",\"transport\":\"$T\",\"name\":\"d1\",\"remote\":\"10.50.0.1\",\"allow_ports\":\"443\"$tok}}"
check 'connects' wait_state ir d1 Connected 20
tcp() { ns us timeout 25 python3 "$HERE/traffic.py" tcp 10.60.0.1 8080 3 1500000; }
for _ in $(seq 30); do ns us timeout 9 python3 "$HERE/traffic.py" tcp 10.60.0.1 8080 1 100 >/dev/null 2>&1 && break; sleep .2; done
check 'payload intact with 2 % loss' tcp
rec() { st "$1" "print(d['status'].get('fec_recovered', d.get('counters',{}).get('fec_recovered',0)))" | head -1; }
ec() { st ir "print(d['status']['active'].get('error_correction'))" | head -1; }
U() { ns us timeout 20 python3 "$HERE/traffic.py" udp 10.60.0.1 53 400 900 "$1"; }
sleep 1.2; echo "      $(ec)"
if [ -n "$OLDB" ]; then
  check 'the older end is recognised' st ir "d['status']['active']['error_correction']['peer_able'] is False"
  check 'and gets nothing it does not know' st ir "d['status']['active']['error_correction']['adds'] is None"
  exit
fi
check 'loss is seen and acted on' st ir "d['status']['active']['error_correction']['adds'] is not None"
for _ in $(seq 20); do st ir "d['status']['active']['error_correction']['loss_out'] is not None" >/dev/null && break; U 1 >/dev/null; sleep .5; done
check 'the other end tells what it misses' st ir "d['status']['active']['error_correction']['loss_out'] > 0.3"
tcp >/dev/null
check 'packets are repaired' bash -c "[ $(t ir status d1 --json | python3 -Ic 'import sys,re;print(re.search(r"\"fec_recovered\": ?(\d+)",sys.stdin.read())[1])') -gt 5 ]"
check 'datagrams: 98 % and more arrive both ways over 2 x 2 % loss' U 98
for n in ir fo; do check "off on $n" S $n error_correction off; done
check 'connects' wait_state ir d1 Connected 20; check 'payload intact without it' tcp
for n in ir fo; do check "strong on $n" S $n error_correction strong; done
check 'connects' wait_state ir d1 Connected 20; check 'payload intact with much of it' tcp
sleep 1.2; echo "      $(ec)"
check 'strong is at work' st ir "d['status']['active']['error_correction']['mode']=='strong' and d['status']['active']['error_correction']['adds'] is not None"
refute 'an unknown word is refused' S ir error_correction much
