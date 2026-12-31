#!/usr/bin/env bash
# One protocol is blocked between the servers: users go on over the other one, and back later.
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 fo eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns fo python3 "$HERE/traffic.py" serve 443 443 >/dev/null & PIDS+=($!)
engine ir; engine fo
q() { local n=$1; shift; ip netns exec $P$n python3 -I "$HERE/ctl.py" "$W/$n/run/control.sock" "$@"; }
o=$(q ir '{"op":"create","spec":{"role":"iran","transport":"vipudp","name":"d1","remote":"10.50.0.2"}}') && ok 'main tunnel, VIP UDP' || bad "$o"
q fo "{\"op\":\"create\",\"spec\":{\"role\":\"foreign\",\"transport\":\"vipudp\",\"name\":\"d1\",\"remote\":\"10.50.0.1\",\"allow_ports\":\"443\",\"token\":\"$(python3 -Ic 'import json,sys;print(json.loads(sys.argv[1])["token"])' "$o")\"}}" >/dev/null
tok=$(t ir create --transport tcp --name d2 --role iran --port 7001 --forward 8099=443 | awk -F': ' '/^Pairing token/{print $2}')
check 'backup, TCP' t fo create --transport tcp --name d2 --role foreign --server 10.50.0.1 --port 7001 --token "$tok" --allow-ports 443
check 'main connects' wait_state ir d1 Connected 20; check 'backup connects' wait_state ir d2 Connected 20
check 'balancer in the order main, spare' t ir balancer save both --ports 8080=443 --tunnels d1,d2 --strategy failover
one() { ns us timeout 9 python3 "$HERE/traffic.py" tcp 10.60.0.1 8080 1 100000; }
on() { t ir balancer list --json 2>/dev/null | python3 -Ic 'import json,sys;g=json.load(sys.stdin);g=g if isinstance(g,list) else g["balancers"];print(*[m["total"] for m in g[0]["members"]])'; }
for _ in $(seq 30); do one >/dev/null 2>&1 && break; sleep .2; done
[ $FAIL = 0 ] || exit; check 'users get through' one; echo "      users so far, main and spare: $(on)"
ns fo nft add table ip x; ns fo nft 'add chain ip x i { type filter hook input priority 0; }'; ns fo nft 'add chain ip x o { type filter hook output priority 0; }'
ns fo nft add rule ip x i iifname eth0 udp dport 1-65535 drop; ns fo nft add rule ip x o oifname eth0 udp dport 1-65535 drop
T0=$(date +%s); over() { for _ in $(seq 60); do ns us timeout 2 python3 "$HERE/traffic.py" tcp 10.60.0.1 8080 1 1000 >/dev/null 2>&1 && return 0; sleep .3; done; return 1; }
check 'UDP is blocked: users go on over TCP' over; D=$(($(date +%s)-T0)); echo "      after $D s; users: $(on)"
[ $D -le 25 ] && ok 'within 25 s' || bad "$D s"
check 'UDP users as well' ns us timeout 20 python3 "$HERE/traffic.py" udp 10.60.0.1 8080 50 300 90
ns fo nft delete table ip x
check 'the block is gone: main is back' wait_state ir d1 Connected 60
sleep 3; a=$(on); one >/dev/null; b=$(on); [ "${b% *}" -gt "${a% *}" ] && ok 'and gets the users again' || bad "$a / $b"
