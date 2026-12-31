#!/usr/bin/env bash
# titan diagnose: changes nothing, stays light, and names injected bottlenecks.
# CPU_MS=150: accepted cost of a 5 s measurement (raise it on an emulated CPU)
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
for n in a b; do ip netns add $P$n; ns $n ip link set lo up; done
link a eth0 b eth0; ns a ip addr add 10.9.0.1/24 dev eth0; ns b ip addr add 10.9.0.2/24 dev eth0; ns a ip route add default via 10.9.0.2
state_of() { ns a sysctl -a 2>/dev/null | grep -vE 'random|nr_|dentry|inode|file-nr|pid|sched_domain|conntrack_count|perf|ns_last|pty'
  ns a ip -d addr; ns a tc qdisc show; ns a ip route; ns a nft list ruleset; ns a ethtool -k eth0
  for f in /sys/class/net/eth0/queues/*/[rx]ps_cpus; do echo "$f $(ns a cat "$f" 2>/dev/null)"; done; }
sleep 3 # IPv6 addresses finish their duplicate check
state_of >"$W/s0"
o=$(ns a "$BIN" diagnose --seconds 1); check 'runs without an engine' [ $? = 0 ]
[[ $o == *'almost no traffic'* ]] && ok 'says when there is nothing to measure' || bad "$o"
ns a "$BIN" diagnose --seconds 1 --json | python3 -Ic 'import json,sys; d=json.load(sys.stdin); assert d["interfaces"][0]["interface"]=="eth0" and len(d["cpus"])>0 and "tx-tcp-segmentation" in d["interfaces"][0]["offloads"]' && ok 'JSON output' || bad 'JSON'
refute 'bad arguments are refused' "$BIN" diagnose --seconds 0; refute 'bad address' "$BIN" diagnose 1.2.3
if command -v strace >/dev/null; then
  ns a strace -f -o "$W/st" "$BIN" diagnose 10.9.0.2 --seconds 1 >/dev/null
  if grep -E 'open(at)?\(.*O_(WRONLY|RDWR|CREAT)|unlink|rename|mkdir|setsockopt|execve' "$W/st" | grep -vE 'execve\("'"$BIN"'|SOL_NETLINK|= -1|/dev/null'; then bad 'something was opened for writing'; else ok 'opens nothing for writing, starts no program'; fi
else skip 'strace is not installed'; fi
c=$( { TIMEFORMAT='%U %S'; time ns a "$BIN" diagnose --seconds 5 >/dev/null; } 2>&1 | awk '{print int(($1+$2)*1000)}'); [ "$c" -le "${CPU_MS:-150}" ] && ok "5 s of measuring cost $c ms of CPU time" || bad "cost $c ms"
if command -v iperf3 >/dev/null; then
  ns b iperf3 -s >/dev/null 2>&1 & PIDS+=($!); sleep 0.3
  # a queue that is too small for the offered load
  ns a tc qdisc add dev eth0 root tbf rate 50mbit burst 16kb limit 32kb; state_of >"$W/s1"
  ns a iperf3 -c 10.9.0.2 -u -b 200M -t 4 >/dev/null 2>&1 & p=$!; sleep 0.5; o=$(ns a "$BIN" diagnose --seconds 2); wait $p
  grep -q 'eth0 dropped packets: .*qdisc_drops' <<<"$o" && ok 'finds drops in a queueing discipline' || bad "$o"
  state_of >"$W/s2"; cmp -s "$W/s1" "$W/s2" && ok 'settings unchanged under load' || bad "$(diff "$W/s1" "$W/s2")"
  ns a tc qdisc del dev eth0 root
  # an application that does not read its socket
  ns a python3 -Ic 'import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(1,8,4096); s.bind(("10.9.0.1",9999)); time.sleep(8)' & PIDS+=($!)
  sleep 0.3; ns b python3 -Ic 'import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); e=time.time()+4
while time.time()<e: s.sendto(b"x"*500,("10.9.0.1",9999)); time.sleep(0.0005)' & p=$!
  sleep 0.5; o=$(ns a "$BIN" diagnose --seconds 2); wait $p
  grep -q 'Applications were too slow to read [1-9]' <<<"$o" && ok 'finds a UDP receiver that is too slow' || bad "$o"
  # loss on the path, none on this server
  ns b nft 'add table inet t; add chain inet t c {type filter hook input priority 0;}; add rule inet t c iifname eth0 tcp dport 5201 numgen random mod 100 < 3 drop'
  ns a iperf3 -c 10.9.0.2 -t 4 >/dev/null 2>&1 & p=$!; sleep 0.5; o=$(ns a "$BIN" diagnose --seconds 2); wait $p
  grep -A1 'segments sent were retransmissions' <<<"$o" | grep -q 'dropped nothing' && ok 'tells loss on the path from local drops' || bad "$o"
  # segmentation offload switched off
  ns a ethtool -K eth0 tso off gso off gro off >/dev/null 2>&1
  o=$(ns a "$BIN" diagnose --seconds 1); grep '^Offloads on' <<<"$o" | grep -q 'tx-tcp-segmentation\|tx-generic' && bad "$o" || ok 'shows switched off offloads'
  ns a ethtool -K eth0 tso on gso on gro off >/dev/null 2>&1; ns b nft delete table inet t
else skip 'iperf3 is not installed'; fi
state_of >"$W/s3"; cmp -s <(grep -v '^ *tx-\|^ *rx-' "$W/s0") <(grep -v '^ *tx-\|^ *rx-' "$W/s3") && ok 'the system is as before' || bad "$(diff "$W/s0" "$W/s3" | head)"
