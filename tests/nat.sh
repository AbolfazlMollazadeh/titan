#!/usr/bin/env bash
# The foreign server is behind NAT. Needs nftables NAT support.
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
TR=(python3 "$HERE/traffic.py")
for n in ir gw fo; do ip netns add $P$n; ns $n ip link set lo up; done
link ir eth0 gw wan; link gw lan fo eth0
ns ir ip addr add 203.0.113.2/24 dev eth0; ns gw ip addr add 203.0.113.1/24 dev wan
ns gw ip addr add 192.168.7.1/24 dev lan; ns fo ip addr add 192.168.7.2/24 dev eth0
ns fo ip route add default via 192.168.7.1; ns ir ip route add default via 203.0.113.1; ns gw sysctl -qw net.ipv4.ip_forward=1
nat() { printf 'flush ruleset\ntable ip nat {\n%s\nchain post { type nat hook postrouting priority 100; oifname "wan" %s; }\n}\n' "$1" "$2" | ns gw nft -f -; }
nat '' masquerade || { skip 'no nftables NAT'; exit; }
ns fo "${TR[@]}" serve 443 53 >/dev/null & PIDS+=($!)
engine ir; engine fo
echo '== masquerading NAT'
t fo discover 203.0.113.2 | grep -q 'likely' && ok 'private address recognised' || bad 'NAT hint missing'
for T in tcp tcpmux wss quic raptor hekaton; do
  tok=$(t ir create --transport $T --role iran --port 7000 --forward 443,53/udp | awk -F': ' '/^Pairing token/{print $2}')
  t fo create --transport $T --role foreign --server 203.0.113.2 --port 7000 --token "$tok" >/dev/null
  check "$T Connected" wait_state ir $T-1 Connected 20
  check "$T TCP" ns ir "${TR[@]}" tcp 127.0.0.1 443 5 200000; check "$T UDP" ns ir "${TR[@]}" udp 127.0.0.1 53 100 500 98
  t ir delete $T-1 >/dev/null; t fo delete $T-1 >/dev/null
done
echo '== 1:1 NAT (typical cloud server)'
nat 'chain pre { type nat hook prerouting priority -100; iifname "wan" dnat to 192.168.7.2; }' 'snat to 203.0.113.1'
# Linux conntrack translates GRE version 1 only for PPTP, so EoIP cannot pass.
for T in gre ipip icmp eoip; do
  check "$T create (Iran)" t ir create --transport $T --role iran --remote 203.0.113.1 --address 10.77.0.1/30 --peer-address 10.77.0.2
  t fo create --transport $T --role foreign --remote 203.0.113.2 --address 10.77.0.2/30 --peer-address 10.77.0.1 | grep -q 'public IP of this server' && ok "$T NAT guidance shown" || bad "$T no NAT guidance"
  if [ $T = eoip ]; then refute "$T does not pass Linux NAT and is not reported Connected" wait_state ir $T-1 Connected 10
    printf 'add table ip x\nadd chain ip x c { type filter hook prerouting priority 0; }\nadd rule ip x c ip protocol gre ct state invalid counter\n' | ns gw nft -f -; sleep 3
    ns gw nft list table ip x | grep -q 'packets [1-9]' && ok 'the NAT box classifies EoIP as invalid (cause confirmed)' || bad 'cause of the EoIP NAT failure not confirmed'
  else check "$T Connected through 1:1 NAT" wait_state ir $T-1 Connected 25; fi
  t ir delete $T-1 >/dev/null; t fo delete $T-1 >/dev/null
done
