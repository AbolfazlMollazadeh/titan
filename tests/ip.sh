#!/usr/bin/env bash
# IP tunnels of 0.1.1 between two servers in network namespaces.
# usage: ip.sh METHOD [PART]   METHOD: udp rawtcp esp ipip gre icmp
#        vipicmp vipipip vipudp viptcp vipgre vipbip   PART: base (default) nft haproxy socks vip (settings of VIP)
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
T=$1 PART=${2:-base} VIP=; [[ $T == vip* ]] && VIP=1; TR=(python3 "$HERE/traffic.py")
export TITAN_RENEW_SECS=4      # new keys every few seconds, so that a short test sees them
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 fo eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns ir ip addr add 10.50.0.11/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns ir ip route add default via 10.60.0.2; ns fo ip route add default via 10.50.0.1
[ "$PART" = nft ] && ns ir sysctl -qw net.ipv4.ip_forward=1
ns fo "${TR[@]}" serve 443,8443,9443 53,443 >/dev/null & PIDS+=($!)
engine ir; engine fo
q() { local n=$1; shift; ip netns exec $P$n python3 -I "$HERE/ctl.py" "$W/$n/run/control.sock" "$@"; }
S() { q "$1" "{\"op\":\"set\",\"name\":\"d1\",\"changes\":[[\"$2\",\"$3\"]]}" "'ok'"; }
st() { q "$1" '{"op":"status","name":"d1"}' "$2"; }
E=titan F=8080=443/tcp,53/udp; case $PART in nft) E=nftables;; haproxy) E=haproxy F=8080=443/tcp;; esac
SOCKS=
if [ $PART = socks ]; then
  ip netns exec "${P}us" python3 -I "$HERE/socks.py" 10.60.0.2 1080 me hunter2 >"$W/socks" 2>&1 & PIDS+=($!); PX=$!
  ns ir sysctl -qw net.ipv4.ip_forward=1; ns us ip route replace 10.50.0.0/24 via 10.60.0.1
  SOCKS=',["role","client"],["socks_proxy","10.60.0.2:1080"],["socks_auth","me:hunter2"]'; sleep .5
fi
spec() { echo "\"transport\":\"$T\",\"name\":\"d1\""; }
I="\"role\":\"iran\",$(spec),\"remote\":\"10.50.0.2\",\"forward\":\"$F\",\"settings\":[[\"engine\",\"$E\"]$SOCKS]"
o=$(q ir "{\"op\":\"create\",\"spec\":{$I,\"dry\":true,\"operation\":\"op1\"}}") && ok "dry run: $(python3 -I -c 'import json,sys;d=json.loads(sys.argv[1]);print(d["source"],d["tunnel_interface"],d["mtu"],json.dumps(d["effective"]))' "$o")" || bad "dry run: $o"
refute 'the dry run made nothing' test -e "$W/ir/etc/tunnels/d1.toml"
refute 'its name is reserved' q ir "{\"op\":\"create\",\"spec\":{$I}}"
o=$(q ir "{\"op\":\"create\",\"spec\":{$I,\"operation\":\"op1\"}}" 2>&1) || { bad "create: $o"; t ir logs; exit; }
ok 'create on Iran'
o2=$(q ir "{\"op\":\"create\",\"spec\":{$I,\"operation\":\"op1\"}}" 2>&1); [ "$o" = "$o2" ] && ok 'repeating it makes no second one' || bad "repeat: $o2"
tok=$(python3 -I -c 'import json,sys;t=json.loads(sys.argv[1]).get("token");print(",\"token\":\"%s\""%t if t else "")' "$o")
sleep 1.5; [ "$(state ir d1)" = Waiting ] && ok 'without the peer: waiting, not connected' || bad "state $(state ir d1)"
RA=10.50.0.1; [ $PART = socks ] && RA=10.60.0.2   # the proxy is what the other server sees
G="\"role\":\"foreign\",$(spec),\"remote\":\"$RA\",\"allow_ports\":\"443,53\"$tok,\"settings\":[[\"engine\",\"$E\"]]"
check 'create on the foreign server' q fo "{\"op\":\"create\",\"spec\":{$G}}"
T0=$(date +%s%N); check 'connects' wait_state ir d1 Connected; echo "      after $(( ($(date +%s%N)-T0)/1000000 )) ms"
check 'the other end too' wait_state fo d1 Connected
check 'data was proven on both ends' st ir "d['status']['proven'] is not None and d['status']['degraded'] is None"
check 'on the foreign server as well' st fo "d['status']['proven'] is not None"
tcp() { ns us timeout 20 "${TR[@]}" tcp 10.60.0.1 "$1" 3 "${2:-300000}"; }
udp() { ns us timeout 20 "${TR[@]}" udp 10.60.0.1 "$1" "$2" "$3" "$4"; }
for _ in $(seq 30); do tcp 8080 100 >/dev/null 2>&1 && break; sleep .2; done
check "TCP through the port ($E): payload intact" tcp 8080
if [ $PART != haproxy ]; then check "UDP through the port ($E): payload intact" udp 53 200 200 99; check 'large datagrams' udp 53 20 4000 90; fi
if [ $PART = vip ]; then
  # Settings of VIP, on both ends.
  both() { S ir "$1" "$2" >/dev/null && S fo "$1" "$2" >/dev/null; }
  up() { wait_state ir d1 Connected 25 && for _ in $(seq 30); do tcp 8080 100 >/dev/null 2>&1 && break; sleep .2; done; }
  for a in chacha20-poly1305 aes-128-gcm; do check "cipher $a" both algorithm $a; check 'connects' up; check 'payload intact' tcp 8080 1000000; done
  check 'encryption off' both enable_encryption false; check 'connects' up; check 'payload intact' tcp 8080 1000000
  check 'on again, on one end only' S ir enable_encryption true; refute 'different ends do not connect' wait_state ir d1 Connected 4
  check 'and it is said' bash -c "sleep 2; grep -q 'the other end is set to' $W/ir/log $W/fo/log"
  check 'on on both' both enable_encryption true; check 'connects' up
  check 'own secret' both psk 'my own secret 0123456789'; check 'connects' up; st ir "[s for s in d['settings'] if s[0]=='psk'][0][1]=='set'" >/dev/null && ok 'it is not shown' || bad 'psk shown'
  grep -rq 'my own secret' "$W/ir/log" "$W/fo/log" && bad 'the secret in a log' || ok 'not in a log'
  check 'another health port' both health_port 4321; check 'connects' up; check 'payload intact' tcp 8080
  check 'fast' both tuning_profile fast; check 'connects' up; check 'latency' both tuning_profile latency; check 'connects' up; check 'payload intact' tcp 8080 1000000
  check 'back to balanced' both tuning_profile balanced
  [ $T = vipicmp ] && { check 'another ICMP type' both icmp_type 8; check 'connects' up; check 'payload intact' tcp 8080 1000000; }
  check 'buffers' both so_sndbuf 1048576; refute 'a heartbeat that cannot work' S ir heartbeat_timeout 5; check 'connects' up
  refute 'a second tunnel with the same number' q ir "{\"op\":\"create\",\"spec\":{\"role\":\"iran\",\"transport\":\"$T\",\"name\":\"d2\",\"remote\":\"10.50.0.2\"}}"
  # another tunnel of the family beside it, with a number of its own
  o=$(q ir "{\"op\":\"create\",\"spec\":{\"role\":\"iran\",\"transport\":\"$T\",\"name\":\"d2\",\"remote\":\"10.50.0.2\",\"port\":51999}}" 2>&1); tok2=$(python3 -I -c 'import json,sys;print(json.loads(sys.argv[1])["token"])' "$o")
  check 'a second one with another number' q fo "{\"op\":\"create\",\"spec\":{\"role\":\"foreign\",\"transport\":\"$T\",\"name\":\"d2\",\"remote\":\"10.50.0.1\",\"token\":\"$tok2\"}}"
  check 'both are connected' bash -c "for i in \$(seq 60); do s=\$(ip netns exec ${P}ir python3 -I $HERE/ctl.py $W/ir/run/control.sock '{\"op\":\"list\"}' \"sum(t['status']['state']=='connected' for t in d['tunnels'])\"); [ \"\$s\" = 2 ] && exit 0; sleep .3; done; echo \$s; exit 1"
  check 'the first still carries' tcp 8080 1000000
  # without automatic reconnect a lost tunnel stays down until somebody starts it
  check 'no automatic reconnect' both auto_reconnect false; both heartbeat_interval 2; both heartbeat_timeout 5; check 'connects' up
  engine_stop fo KILL; check 'peer gone: it gives up and says why' bash -c "for i in \$(seq 60); do ip netns exec ${P}ir python3 -I $HERE/ctl.py $W/ir/run/control.sock '{\"op\":\"status\",\"name\":\"d1\"}' \"'automatic reconnect is off' in d['status']['message']\" && exit 0; sleep .3; done; exit 1"
  engine fo; sleep 3; refute 'it stays down' wait_state ir d1 Connected 2; check 'start again' q ir '{"op":"restart","name":"d1"}'; check 'connects' up; check 'payload intact' tcp 8080
  for n in ir fo; do for d in d1 d2; do q $n '{"op":"delete","name":"'$d'"}' >/dev/null; done; ns $n ip -o link | grep -q 'titan:' && bad "interface left on $n" || ok "no interface left on $n"; ns $n nft list tables | grep -q titan_ && bad "table left on $n" || ok "no table left on $n"; ns $n ss -Hltn | grep -q ':51820' && bad 'port left' || ok 'no port left'; done
  exit 0
fi
[ $PART = haproxy ] && refute 'HAProxy refuses UDP' q ir '{"op":"rules","name":"d1","changes":[{"do":"add","ports":"53/udp"}]}'
A=$(st ir "d['address']['ip'] if isinstance(d['address'],dict) else d['address'].split('/')[0]"); B=$(st ir "d['peer_address']"); I1=$(st ir "d['interface']")
ns fo python3 -I "$HERE/traffic.py" serve 7001 7001 >/dev/null & PIDS+=($!); sleep .3
if [ $E = titan ]; then
  ns fo python3 -I "$HERE/inner.py" serve $B 7002 >/dev/null & PIDS+=($!); sleep .4
  check 'inner TCP, without the gateway' ns ir timeout 20 python3 -I "$HERE/inner.py" tcp $B 7002
  check 'inner UDP, without the gateway' ns ir timeout 20 python3 -I "$HERE/inner.py" udp $B 7002
fi
M=$(cat /sys/class/net/lo/mtu); M=$(ns ir cat /sys/class/net/$I1/mtu)
check "a packet of the full MTU $M" ns ir ping -c2 -W2 -M do -s $((M-28)) $B
check 'path and MTU' q ir '{"op":"path","name":"d1"}' "d['tunnel']['mtu_works'] is True"
if [ $E != titan ]; then
  ns fo python3 -I -m http.server 7003 --bind 0.0.0.0 >/dev/null 2>&1 & PIDS+=($!); sleep .5
  refute 'a port that is not allowed is closed, even inside the tunnel' ns ir timeout 3 python3 -I -c "import socket;socket.create_connection(('$B',7003),2)"
  check 'allow another target' S fo allow_ports 443,53,8443
  check 'add a port' q ir '{"op":"rules","name":"d1","changes":[{"do":"add","ports":"8444=8443/tcp"}]}'; sleep .5
  check 'it works' tcp 8444
  check 'and is counted' bash -c "sleep 3; ip netns exec ${P}ir python3 -I $HERE/ctl.py $W/ir/run/control.sock '{\"op\":\"status\",\"name\":\"d1\"}' \"d['rules'][0]['use']['rx']>800000 and d['rules'][-1]['use']['total']>0\""
  st ir "[r['use'] for r in d['rules']]" | sed 's/^/      use: /'
  check 'switch it off' q ir '{"op":"rules","name":"d1","changes":[{"do":"edit","id":'$(st ir "d['rules'][-1]['id']")',"enabled":false}]}'; sleep .5
  refute 'it is closed' tcp 8444 100
fi
if [ $PART = nft ]; then
  [ "$(ns ir nft list tables | grep -c titan_d1_fwd)" = 1 ] && ok 'one table' || bad "$(ns ir nft list tables)"
  ns ir nft add table inet mine; ns ir nft add chain inet mine c
  o=$(S ir flow_offload true 2>&1) && { ok 'flow offload accepted'; wait_state ir d1 Connected; sleep 1; check 'and works' tcp 8080 3000000; ns ir nft list flowtables | grep -A5 titan | head -8; } || skip "flow offload: $o"
fi
# measurement by the same engine
check 'still connected' wait_state ir d1 Connected; sleep .5
K=$(head -c32 /dev/zero | tr '\0' 'k' | base64 | tr '+/' '-_' | tr -d '=')
port=$(q fo "{\"op\":\"labserve\",\"name\":\"d1\",\"key\":\"$K\",\"id\":\"n2\",\"ttl\":60}" "str(d['port'])" 2>&1); [[ $port =~ ^[0-9]+$ ]] || port=$(q fo "{\"op\":\"labserve\",\"name\":\"d1\",\"key\":\"$(head -c32 /dev/zero | tr '\0' 'k' | base64)\",\"id\":\"n2\",\"ttl\":60}" "str(d['port'])")
for s in 1 8; do
  o=$(q ir "{\"op\":\"labmeasure\",\"name\":\"d1\",\"port\":$port,\"key\":\"$K\",\"id\":\"n2\",\"plan\":{\"warm_up\":1,\"seconds\":3,\"streams\":$s,\"probes\":50,\"upload_first\":false}}" 2>&1)
  python3 -I -c 'import json,sys;d=json.loads(sys.argv[1]);print("PASS  measured with %s stream(s): down %.0f, up %.0f Mbit/s, RTT %.2f ms"%(sys.argv[2],d["download"]["mbps"],d["upload"]["mbps"],d["idle"]["rtt_p50_ms"]))' "$o" $s && PASS=$((PASS+1)) || bad "measure: $o"
done
q fo '{"op":"labstop","name":"d1"}' >/dev/null
if [ $VIP ] || [ $T = udp ] || [ $T = rawtcp ] || [ $T = esp ]; then sleep 3; check 'keys were renewed' st ir "d['status']['state']=='connected'"; check 'without a disconnect' st ir "d['counters']['disconnects']==0"; fi
[ $T = esp ] && { ns ir ip -s xfrm state | grep -c '^src' | sed 's/^/      associations: /'; }
# failure and return of the peer
engine_stop fo KILL; [ $T = gre -o $T = ipip -o $T = esp ] && ns fo ip link set eth0 down
check 'peer gone: noticed' wait_state ir d1 Reconnecting 45
ns fo ip link set eth0 up; ns fo ip route replace default via 10.50.0.1; engine fo; T0=$(date +%s%N); check 'peer back: connected' wait_state ir d1 Connected 30; echo "      after $(( ($(date +%s%N)-T0)/1000000 )) ms"
for _ in $(seq 30); do tcp 8080 100 >/dev/null 2>&1 && break; sleep .2; done; check 'ports work again' tcp 8080
# settings that change the interface
check 'another name of the interface' S ir tun_name iranlink; check 'connects' wait_state ir d1 Connected; refute 'the old one is gone' ns ir ip link show $I1
sleep .5; check 'ports work' tcp 8080
if [ $VIP ] || [ $T = udp ] || [ $T = rawtcp ] || [ $T = icmp ]; then
  for n in ir fo; do check "without offload, one worker ($n)" S $n offload false; S $n workers 1 >/dev/null; done; check 'connects' wait_state ir d1 Connected 20; sleep 1
  check 'large transfers without offload' tcp 8080 3000000; for n in ir fo; do S $n offload true >/dev/null; S $n workers 0 >/dev/null; done; wait_state ir d1 Connected 20 >/dev/null
fi
check 'another MTU' S ir mtu 1300; [ "$(ns ir cat /sys/class/net/iranlink/mtu)" = 1300 ] && ok 'live' || bad mtu
if [ $VIP ]; then
  # Iran waits: the other end is told the new address.
  check 'another source' S ir local 10.50.0.11; check 'and the other end' S fo remote 10.50.0.11; check 'connects from there' wait_state ir d1 Connected 25
  check 'payload intact' tcp 8080
elif [ $PART != socks ]; then
check 'source from a pool' S ir ip_pool 10.50.0.11,10.50.0.1
if [ $T = udp ] || [ $T = rawtcp ] || [ $T = esp ]; then refute 'the server does not take another address' wait_state ir d1 Connected 5; check 'unless it may learn it' S fo learn_peer true; else check 'the other end learns the new address' S fo remote 10.50.0.11; fi
check 'connects from there' wait_state ir d1 Connected 20
check 'and says so' st ir "d['status']['source']=='10.50.0.11'"
refute 'an address of somebody else' S ir ip_pool 10.50.0.77
check 'still connected' wait_state ir d1 Connected 20
fi
# stop, start, boot
check 'stop now, keep "start with the server"' q ir '{"op":"stop","name":"d1","once":true}'
engine_stop ir; engine ir; sleep 1; check 'an engine restart keeps it stopped' st ir "d['status']['state']=='stopped' and d['enabled']"
check start q ir '{"op":"start","name":"d1","once":true}'; check 'connects' wait_state ir d1 Connected 20
engine_stop ir; engine ir; check 'and running' wait_state ir d1 Connected 20
grep -rq hunter2 "$W/ir/log" "$W/fo/log" && bad 'a password in a log' || ok 'no password in a log'
if [ $PART = socks ]; then
  check 'the proxy goes away: noticed' bash -c "kill $PX; for i in \$(seq 60); do s=\$(ip netns exec ${P}ir python3 -I $HERE/ctl.py $W/ir/run/control.sock '{\"op\":\"status\",\"name\":\"d1\"}' \"d['status']['message']\"); [[ \$s == *SOCKS5* ]] && echo \$s && exit 0; sleep .3; done; exit 1"
fi
check delete q ir '{"op":"delete","name":"d1"}'; check 'delete there' q fo '{"op":"delete","name":"d1"}'
for n in ir fo; do
  ns $n ip -o link | grep -q 'titan:\|tt-\|iranlink' && bad "interface left on $n" || ok "no interface left on $n"
  ns $n nft list tables | grep -q titan_ && bad "table left on $n: $(ns $n nft list tables)" || ok "no table left on $n"
  [ $T = esp ] && { [ -z "$(ns $n ip xfrm state)$(ns $n ip xfrm policy)" ] && ok "no IPsec left on $n" || bad "xfrm left on $n"; }
  find "$W/$n/etc" -type f | grep 'd1' && bad "file left on $n" || ok "no file left on $n"
done
[ $PART = nft ] && { ns ir nft list table inet mine >/dev/null && ok 'the table of somebody else is untouched' || bad 'foreign table'; }
exit 0
