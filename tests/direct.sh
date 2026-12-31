#!/usr/bin/env bash
# Direct tunnel integration test. Needs a kernel with GRE/IPIP/SIT/ip6tnl.
# usage: direct.sh [TRANSPORT...]
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
TR=(python3 "$HERE/traffic.py")
echo "kernel $(uname -r)"
for n in ir rt fo; do ip netns add $P$n; ns $n ip link set lo up; done
link ir eth0 rt a0; link rt b0 fo eth0
ns rt sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ns ir ip addr add 203.0.113.2/24 dev eth0; ns rt ip addr add 203.0.113.1/24 dev a0
ns fo ip addr add 198.51.100.2/24 dev eth0; ns rt ip addr add 198.51.100.1/24 dev b0
ns ir ip -6 addr add 2001:db8:1::2/64 dev eth0 nodad; ns rt ip -6 addr add 2001:db8:1::1/64 dev a0 nodad
ns fo ip -6 addr add 2001:db8:2::2/64 dev eth0 nodad; ns rt ip -6 addr add 2001:db8:2::1/64 dev b0 nodad
ns ir ip route add default via 203.0.113.1; ns fo ip route add default via 198.51.100.1
ns ir ip -6 route add default via 2001:db8:1::1; ns fo ip -6 route add default via 2001:db8:2::1
sleep 1
# unrelated state that must survive everything
ns ir ip link add keep0 type dummy; ns ir ip addr add 172.31.9.1/24 dev keep0; ns ir ip link set keep0 up
ns ir nft add table inet unrelated; ns ir nft add chain inet unrelated c
snapshot() { ns ir ip -o addr show keep0; ns ir ip -o addr show eth0; ns ir ip route show default; ns ir ip -6 route show default; ns ir nft list table inet unrelated; }
BEFORE=$(snapshot)
engine ir || exit 1; engine fo || exit 1

addr()  { t "$1" status "$2" --json | python3 -c 'import json,sys; s=dict(json.load(sys.stdin)["settings"]); print(s["peer_address"])'; }
mtu()   { t "$1" status "$2" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"]["mtu"])'; }
hdr()   { case $1 in *:*) echo 48;; *) echo 28;; esac; }
quick_traffic() { # NAME: both directions through the tunnel
  local a; a=$(addr ir "$1")
  ip netns exec "${P}fo" python3 - "$a" >/dev/null 2>&1 <<'PY' &
import socket,sys,threading
def srv(h):
    s=socket.create_server((h,7777),family=socket.AF_INET6 if ":" in h else socket.AF_INET)
    while True:
        c,_=s.accept()
        def f(c=c):
            while (d:=c.recv(65536)): c.sendall(d)
            c.close()
        threading.Thread(target=f,daemon=True).start()
srv(sys.argv[1])
PY
  local s=$!; sleep 1
  ns ir "${TR[@]}" tcp "$a" 7777 4 300000; local r=$?
  kill $s; wait $s 2>/dev/null; return $r
}

ALL=(gre gre6 ipip ip4ip6 ip6ip4 ip6ip6 icmp eoip)
[ $# -gt 0 ] && ALL=("$@")
declare -A OVER=([gre]=24 [gre6]=44 [ipip]=20 [ip6ip4]=20 [ip4ip6]=40 [ip6ip6]=40 [icmp]=32 [eoip]=42)
for T in "${ALL[@]}"; do
  echo "== $T"; N=$T-1
  case $T in gre6|ip4ip6|ip6ip6) I=2001:db8:1::2 F=2001:db8:2::2;; *) I=203.0.113.2 F=198.51.100.2;; esac
  check "$T create on Iran" t ir create --transport $T --role iran --remote $F
  refute "$T not Connected while the peer is missing" wait_state ir $N Connected 2
  check "$T create on Foreign" t fo create --transport $T --role foreign --remote $I
  check "$T Iran verified Connected" wait_state ir $N Connected 25
  check "$T Foreign verified Connected" wait_state fo $N Connected 25
  M=$(mtu ir $N); [ "$M" = $((1500-OVER[$T])) ] && ok "$T MTU $M derived" || bad "$T MTU is $M"
  A=$(addr ir $N); H=$(hdr $A)
  check "$T full-MTU packet passes with DF" ns ir ping -c2 -W3 -M "do" -s $((M-H)) "$A"
  refute "$T MTU+1 is refused with DF" ns ir ping -c1 -W2 -M "do" -s $((M-H+1)) "$A"
  check "$T fragmented 5000 byte ping" ns ir ping -c2 -W3 -M dont -s 5000 "$A"
  check "$T reverse direction ping" ns fo ping -c2 -W3 "$(addr fo $N)"
  SHOW=1; check "$T TCP integrity" quick_traffic $N; SHOW=
  if [ $T != icmp ] && [ $T != eoip ]; then
    IDX=$(ns ir cat /sys/class/net/tt-$N/ifindex)
    engine_stop ir -KILL; check "$T keeps forwarding with the engine killed" ns ir ping -c2 -W3 "$A"
    engine ir; check "$T re-verified after engine crash" wait_state ir $N Connected 25
    [ "$(ns ir cat /sys/class/net/tt-$N/ifindex)" = "$IDX" ] && ok "$T interface adopted, not rebuilt" || bad "$T interface rebuilt"
  fi
  ns ir ip link del tt-$N; sleep 1
  check "$T rebuilt after external deletion" wait_state ir $N Connected 30
  check "$T restart" t ir restart $N; check "$T Connected after restart" wait_state ir $N Connected 25
  t ir stop $N; refute "$T stop removes the interface" ns ir ip link show tt-$N
  t ir start $N; check "$T start" wait_state ir $N Connected 25
  check "$T edit MTU" t ir set $N mtu=1300
  [ "$(ns ir cat /sys/class/net/tt-$N/mtu)" = 1300 ] && ok "$T edit applied" || bad "$T edit not applied"
  check "$T delete" t ir delete $N; t fo delete $N >/dev/null
  refute "$T interface gone" ns ir ip link show tt-$N
done

if [ $# = 0 ]; then
echo "== standard interoperability (peer configured with iproute2, no TITAN)"
native() { local T=$1 kind=$2 l=$3 r=$4 in=$5 peer=$6; shift 6
  ns fo ip link add nat0 type "$kind" local "$l" remote "$r" "$@" && ns fo ip addr add "$in" dev nat0 && ns fo ip link set nat0 up
  t ir create --transport "$T" --role iran --remote "$l" --address "$peer" --peer-address "${in%/*}" >/dev/null
  check "$T interoperates with iproute2 '$kind $*'" wait_state ir "$T-1" Connected 20
  t ir delete "$T-1" >/dev/null; ns fo ip link del nat0; }
V4=(198.51.100.2 203.0.113.2) V6=(2001:db8:2::2 2001:db8:1::2)
native gre gre "${V4[@]}" 10.77.0.2/30 10.77.0.1/30
native gre6 ip6gre "${V6[@]}" 10.77.0.2/30 10.77.0.1/30
native ipip ipip "${V4[@]}" 10.77.0.2/30 10.77.0.1/30
native ip6ip4 sit "${V4[@]}" fd99::2/126 fd99::1/126
native ip4ip6 ip6tnl "${V6[@]}" 10.77.0.2/30 10.77.0.1/30 mode ipip6
native ip6ip6 ip6tnl "${V6[@]}" fd99::2/126 fd99::1/126 mode ip6ip6

echo "== conflicts, validation and rollback"
F=198.51.100.2
C=(t ir create --transport gre --role iran)
refute "subnet conflict with a local interface" "${C[@]}" --remote $F --address 172.31.9.5/30 --peer-address 172.31.9.6
refute "routing loop (peer inside tunnel subnet)" "${C[@]}" --remote $F --address 198.51.100.9/24 --peer-address 198.51.100.10
refute "own address as peer" "${C[@]}" --remote 203.0.113.2
refute "IPv6 peer for GRE" "${C[@]}" --remote 2001:db8:2::2
refute "garbage peer" "${C[@]}" --remote '1.2.3.4;reboot'
refute "bad MTU" "${C[@]}" --remote $F --mtu 100
ns ir ip link add tt-gre-1 type dummy
refute "foreign interface with our name is not taken over" "${C[@]}" --remote $F
check "...and still exists" ns ir ip link show tt-gre-1
ns ir ip link del tt-gre-1
ns ir ip link add other type gre local 203.0.113.2 remote $F
refute "identical existing kernel tunnel" "${C[@]}" --remote $F
check "...and still exists" ns ir ip link show other
ns ir ip link del other
[ -z "$(ls "$W/ir/etc/tunnels")" ] && ok "failed creates leave no configuration" || bad "leftover configuration"
[ -z "$(ns ir ip -o link | grep tt-)" ] && ok "failed creates leave no interfaces" || bad "leftover interface"
"${C[@]}" --remote $F >/dev/null; t fo create --transport gre --role foreign --remote 203.0.113.2 >/dev/null
wait_state ir gre-1 Connected 20 >/dev/null
refute "route over a local subnet refused" t ir set gre-1 routes=172.31.9.0/25
refute "default route refused" t ir set gre-1 routes=0.0.0.0/0
check "tunnel intact after refused edits" wait_state ir gre-1 Connected 20
check "owned route added" t ir set gre-1 routes=10.44.0.0/16
ns ir ip route show 10.44.0.0/16 | grep -q tt-gre-1 && ok "route present" || bad "route missing"
check "MSS clamp" t ir set gre-1 mss_clamp=true
ns ir nft list table inet titan_gre_1 | grep -q 'maxseg size set 1436' && ok "clamp uses the tunnel MTU" || bad "clamp missing"
t ir set gre-1 mss_clamp=false >/dev/null; refute "clamp table removed" ns ir nft list table inet titan_gre_1
SHOW=1; check "direct bench" t ir bench gre-1; SHOW=

echo "== path conditions"
ns rt ip link set b0 down; check "peer outage detected" wait_state ir gre-1 Reconnecting 30
ns rt ip link set b0 up; sleep 1; ns rt ip -6 addr add 2001:db8:2::1/64 dev b0 nodad 2>/dev/null
check "recovers after the outage" wait_state ir gre-1 Connected 30
if ns rt tc qdisc add dev b0 root netem loss 1% 2>/dev/null; then
  for l in 0% 1% 3% 5% 10%; do
    ns rt tc qdisc replace dev b0 root netem delay 10ms 3ms loss $l reorder 5%
    export SHOW=1; check "TCP intact with delay, reorder, loss $l" quick_traffic gre-1; unset SHOW
  done
  ns rt tc qdisc del dev b0 root
else skip "netem not available in this kernel"; fi
t ir delete gre-1 >/dev/null; t fo delete gre-1 >/dev/null
ns rt ip link set b0 mtu 1400; ns fo ip link set eth0 mtu 1400
"${C[@]}" --remote $F >/dev/null
[ "$(mtu ir gre-1)" = 1376 ] && ok "path MTU 1400 behind a router discovered (tunnel 1376)" || bad "path MTU: $(mtu ir gre-1)"
ns rt ip link set b0 mtu 1500; ns fo ip link set eth0 mtu 1500

echo "== unrelated state"
check "purge" t ir purge
[ "$(snapshot)" = "$BEFORE" ] && ok "unrelated interfaces, routes and firewall unchanged" || bad "unrelated state changed"
fi
grep -qi panic "$W"/*/log && bad "panic in log" || ok "no panics"
[ $FAIL = 0 ] || { echo "--- iran log"; tail -40 "$W/ir/log"; }
