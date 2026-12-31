#!/usr/bin/env bash
# Ports through a direct tunnel to services on the foreign server's loopback address, and the
# measurement between the two servers. usage: forward.sh TRANSPORT
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
T=$1 TR=(python3 "$HERE/traffic.py"); case $T in gre6|ip4ip6|ip6ip6) V=6;; *) V=4;; esac
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 fo eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns ir ip -6 addr add 2001:db8::1/64 dev eth0 nodad; ns fo ip -6 addr add 2001:db8::2/64 dev eth0 nodad
ns fo "${TR[@]}" serve 443,8443,9443 53 >/dev/null & PIDS+=($!)
engine ir; engine fo
A=10.50.0.1 B=10.50.0.2; [ $V = 6 ] && A=2001:db8::1 B=2001:db8::2
q() { local n=$1; shift; ip netns exec $P$n python3 -I "$HERE/ctl.py" "$W/$n/run/control.sock" "$@"; }
cr() { q ir "{\"op\":\"create\",\"spec\":{\"role\":\"iran\",\"transport\":\"$T\",\"name\":\"d1\",\"remote\":\"$B\",\"forward\":\"$1\"}}"; }
o=$(cr 8080=443/tcp,53/udp 2>&1) || { [[ $o == *'does not support'* ]] && skip "$T: not in this kernel" || bad "create: $o"; exit; }
ok "create on Iran with two ports"
tok=; [ $T = wireguard ] && tok=",\"token\":\"$(python3 -I -c 'import json,sys;print(json.loads(sys.argv[1])["token"])' "$o")\""
check 'create on the foreign server' q fo "{\"op\":\"create\",\"spec\":{\"role\":\"foreign\",\"transport\":\"$T\",\"name\":\"d1\",\"remote\":\"$A\",\"allow_ports\":\"443,53\"$tok}}"
check 'connects' wait_state ir d1 Connected
tcp() { ns us timeout 20 "${TR[@]}" tcp 10.60.0.1 "$1" 3 "${2:-300000}"; }
udp() { ns us timeout 20 "${TR[@]}" udp 10.60.0.1 "$1" "$2" "$3" "$4"; }
check 'TCP 8080 to loopback 443: payload and reply intact' tcp 8080
check 'UDP 53: payload and reply intact' udp 53 200 200 99
check 'large datagrams' udp 53 20 4000 90
check 'many UDP flows' ns us "${TR[@]}" flows 10.60.0.1 53 200 0
use() { q ir '{"op":"status","name":"d1"}' "[r for r in d['rules'] if r['id']==$1][0]['use']$2"; }
check 'the traffic went through the tunnel (its own counters)' q ir '{"op":"status","name":"d1"}' "d['counters']['rx_bytes']>900000 and d['counters']['tx_bytes']>900000"
[ "$(use 1 "['rx']")" = 900000 ] && ok 'bytes of the port are counted' || bad "use $(use 1)"
idx=$(ns ir cat /sys/class/net/tt-d1/ifindex)
ns us python3 -I - 10.60.0.1 8080 8 >"$W/stay" 2>&1 <<'P' & stay=$!
import socket, sys, time
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 5); s.settimeout(3); n = 0; end = time.time() + float(sys.argv[3])
while time.time() < end:
    s.sendall(b"x"); assert s.recv(10) == b"x"; n += 1; time.sleep(.05)
print("stayed", n)
P
sleep .5
R() { q ir "{\"op\":\"rules\",\"name\":\"d1\",\"changes\":[$1]}" "'ok'"; }
S() { q fo "{\"op\":\"set\",\"name\":\"d1\",\"changes\":[[\"$1\",\"$2\"]]}" "'ok'"; }
check 'one connection is counted' q ir '{"op":"status","name":"d1"}' "d['rules'][0]['use']['active']==1"
check 'add a port the foreign server does not allow' R '{"do":"add","ports":"8444=8443/tcp"}'
refute 'it stays closed' tcp 8444 100
check 'and that is reported' q ir '{"op":"status","name":"d1"}' "8443 in d['ports']['denied'] and d['rules'][2]['use']['failed']>0"
check 'allow it there' S allow_ports 443,8443,53
check 'it works at once' tcp 8444
check 'allow 5999' S allow_ports 443,8443,53,5999; check 'forward to it' R '{"do":"add","ports":"5999/tcp"}'; sleep 1.1 # one line per second in the log
refute 'refused, not silent' tcp 5999 100
check 'and named' bash -c "TITAN_RUN=$W/ir/run ip netns exec ${P}ir $BIN logs d1 | grep -q 'target port 5999: target refused the connection'"
check 'switch a port off' R '{"do":"edit","id":3,"enabled":false}'; refute 'it is closed' tcp 8444 100
check 'delete a port' R '{"do":"delete","id":4}'
check 'interface was never replaced' test "$(ns ir cat /sys/class/net/tt-d1/ifindex)" = "$idx"
wait $stay; check 'a user of another port noticed nothing' grep -q stayed "$W/stay"
ns ir python3 -I -m http.server 8555 --bind 0.0.0.0 >/dev/null 2>&1 & PIDS+=($!); for _ in $(seq 100); do ns ir ss -Hltn 'sport = :8555' | grep -q . && break; sleep .1; done
refute 'a port of another program is refused' R '{"do":"add","ports":"8555/tcp"}'
check 'and nothing has changed' q ir '{"op":"status","name":"d1"}' "len(d['rules'])==3"
check 'the check names the program and offers five free ports' q ir '{"op":"probe","ask":{"ports":[[false,8555]],"alternatives":5}}' "d['ports'][0]['by']=='python3' and len(d['alternatives'])==5"
# measurement
K=$(head -c32 /dev/zero | tr '\0' 'k' | base64 | tr '+/' '-_' | tr -d '=')
port=$(q fo "{\"op\":\"labserve\",\"name\":\"d1\",\"key\":\"$K\",\"id\":\"n2\",\"ttl\":60}" "str(d['port'])"); [ -n "$port" ] || port=$(q fo "{\"op\":\"labserve\",\"name\":\"d1\",\"key\":\"$(head -c32 /dev/zero | tr '\0' 'k' | base64)\",\"id\":\"n2\",\"ttl\":60}")
M() { echo "{\"op\":\"labmeasure\",\"name\":\"d1\",\"port\":$1,\"key\":\"$K\",\"id\":\"$2\",\"plan\":{\"warm_up\":1,\"seconds\":2,\"streams\":4,\"probes\":50,\"limit\":300000000,\"factor\":1.2,\"upload_first\":false}}"; }
o=$(q ir "$(M "$port" n2)"); echo "$o" >"${OUT:-$W}/measure-$T.json"
python3 -I -c 'import json,sys;d=json.loads(sys.argv[1]);print("PASS  measured: down %.0f, up %.0f Mbit/s, RTT %.2f/%.2f ms, loss %.1f%%"%(d["download"]["mbps"],d["upload"]["mbps"],d["idle"]["rtt_p50_ms"],d["idle"]["rtt_p95_ms"],d["idle"]["loss_percent"]));assert d["download"]["mbps"]>0<d["upload"]["mbps"]' "$o" && PASS=$((PASS+1)) || bad "measurement: $o"
refute 'an answer of another server does not count' q ir "$(M "$port" n3)"
check 'end the test service' q fo '{"op":"labstop","name":"d1"}'
refute 'the port is not open any more' q ir "$(M "$port" n2)"
check 'the test is in no port list' q ir '{"op":"status","name":"d1"}' "len(d['rules'])==3 and '$port' not in d['targets']"
# MTU
check 'path and MTU' q ir '{"op":"path","name":"d1"}' "d['path_mtu']==1500 and d['tunnel']['mtu_works'] is True and d['tunnel']['recommended']==d['tunnel']['mtu']"
check 'another MTU without a restart' q ir '{"op":"set","name":"d1","changes":[["mtu","1300"]]}'
[ "$(ns ir cat /sys/class/net/tt-d1/mtu) $(ns ir cat /sys/class/net/tt-d1/ifindex)" = "1300 $idx" ] && ok 'live interface has it' || bad 'MTU'
check 'traffic goes on' tcp 8080
ns ir ip link set eth0 mtu 1420; ns fo ip link set eth0 mtu 1420
check 'a narrower path is found to the byte' q ir '{"op":"path","name":"d1"}' "d['path_mtu']==1420"
# restart of both engines: everything is back, alpha.2 can still read the tunnel's own file
engine_stop ir; engine_stop fo; refute 'forward list is not in the tunnel file' grep -q 8080 "$W/ir/etc/tunnels/d1.toml"
engine ir; engine fo; check 'connects again' wait_state ir d1 Connected; check 'ports are back' tcp 8080; check 'UDP too' udp 53 50 200 99
# temporary tunnels
check 'temporary tunnel' q ir "{\"op\":\"create\",\"spec\":{\"role\":\"iran\",\"transport\":\"icmp\",\"name\":\"lab-1\",\"remote\":\"10.50.0.2\",\"key\":77,\"temporary\":10}}"
refute 'it is in no file' test -e "$W/ir/etc/tunnels/lab-1.toml"
refute 'it cannot be changed' q ir '{"op":"set","name":"lab-1","changes":[["mtu","1300"]]}'
check 'it expires with its interface' bash -c "for i in \$(seq 80); do ip netns exec ${P}ir ip link show tt-lab-1 >/dev/null 2>&1 || exit 0; sleep .2; done; exit 1"
check 'delete' q ir '{"op":"delete","name":"d1"}'; refute 'its port file is gone' test -e "$W/ir/etc/relay/d1.toml"
refute 'and the port' tcp 8080 100
