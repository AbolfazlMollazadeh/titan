#!/usr/bin/env bash
# Speed of several Gbit/s over an emulated path of 93 ms, a few seconds per value.
# usage: bench-gigabit.sh "TRANSPORT..." MBIT BUFFER_KB LOSS_PERCENT [police]
# env: SECS, STREAMS="1 8", UP=1 (upload too), RIV=bbr:8 (that many foreign connections on the same path)
# Needs root, gcc, iperf3. HEKATON uses the accelerator if it is loaded on this machine.
. "$(dirname -- "$0")/lib.sh"; trap 'titan_accel_off; finish' EXIT
titan_accel_off(){ [ -n "$ACC" ] && "$B" accel disable >/dev/null 2>&1; true; }
B=${TITAN_BIN:-$BIN}
SIM=$W/fastsim; gcc -O2 -o "$SIM" "$HERE/fastsim.c" -lpthread -lm || exit 2; CC=${CC:-cubic}; S=${SECS:-6}
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; ns $n sysctl -qw net.ipv4.tcp_rmem="4096 131072 6291456" net.ipv4.tcp_wmem="4096 16384 4194304"; done
link us eth0 ir pub0; ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
$SIM ${P}ir eth0 ${P}fo eth0 46.5 $2 $3 $4 $5 >$W/sim & PIDS+=($!); SP=$!; sleep .3
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
for n in ir fo; do ns $n ip link set eth0 mtu 1500 up; engine $n; done
ns fo iperf3 -s >/dev/null 2>&1 & PIDS+=($!)
cpu(){ awk '{print $14+$15}' /proc/$1/stat; }
eng(){ cat $W/$1/pid; }
m(){ local l=$1; shift; local a=$(eng ir) b=$(eng fo); local x=$(cpu $a) y=$(cpu $b) z=$(cpu $SP) q=$(date +%s%N) o=$(awk '/^cpu /{print $5}' /proc/stat)
 ns us timeout 20 iperf3 -c 10.60.0.1 -t $S -i 0.5 -J "$@" >$W/j 2>&1
 local t=$(( ($(date +%s%N)-q)/10000000 ))
 python3 -Ic 'import json,sys
d=json.load(open(sys.argv[2])); i=d.get("intervals",[]); s=[x["sum"]["bits_per_second"]/1e6 for x in i]; v=s[4:] or [0]
a,b,c,t,idle=[int(x) for x in sys.argv[3:8]]
print("%-26s %6.0f  1st2s %5.0f | cpu ir %d%% fo %d%% sim %d%% idle %d%%"%(sys.argv[1], sum(v)/len(v), sum(s[:4])/4, a*100/t,b*100/t,c*100/t,idle*100/t), d.get("error",""))' "$l" $W/j $(( $(cpu $a)-x )) $(( $(cpu $b)-y )) $(( $(cpu $SP)-z )) $t $(( $(awk '/^cpu /{print $5}' /proc/stat)-o )); }
[ -n "$ACC" ] && "$B" accel enable 2>&1 | tail -1
for T in $1; do
 case $T in gre|ipip|icmp|eoip) 
  t ir create --transport $T --role iran --name x --remote 10.50.0.2 --address 10.9.0.1/30 --peer-address 10.9.0.2 --forward 5201 >$W/c 2>&1 || cat $W/c
  t fo create --transport $T --role foreign --name x --remote 10.50.0.1 --address 10.9.0.2/30 --peer-address 10.9.0.1 --allow-ports 5201 >$W/c 2>&1 || cat $W/c;;
 *) tok=$(t ir create --transport $T --name x --role iran --port 7000 --forward 5201/both | awk -F': ' '/^Pairing token/{print $2}')
  t fo create --transport $T --name x --role foreign --server 10.50.0.1 --port 7000 --token "$tok" >/dev/null;; esac
 wait_state ir x Connected 15; sleep .7; t fo status x | grep -i "link control"
 [ -n "$RIV" ] && { ns ir iperf3 -s -p 5300 >/dev/null 2>&1 & PIDS+=($!); ns ir sysctl -qw net.ipv4.tcp_rmem="4096 131072 67108864"; ns fo sysctl -qw net.ipv4.tcp_wmem="4096 16384 67108864"; sleep .2
  ns fo iperf3 -c 10.50.0.1 -p 5300 -t 25 -P ${RIV#*:} -C ${RIV%:*} -J >$W/r 2>&1 & sleep 3.5; }
 for k in ${STREAMS:-8}; do m "$T down $k" -P $k -R; [ -n "$UP" ] && m "$T up $k" -P $k; done
 [ -n "$RIV" ] && { kill -INT $(ip netns pids ${P}fo | while read p; do grep -qz -- "5300" /proc/$p/cmdline && echo $p; done) 2>/dev/null; sleep .4; python3 -Ic 'import json,sys
t=open(sys.argv[1]).read(); t=t[t.find("{"):]; i=json.JSONDecoder().raw_decode(t)[0]["intervals"][8:17]; print("rival up", round(sum(x["sum"]["bits_per_second"] for x in i)/max(1,len(i))/1e6))' $W/r; }
 kill -USR1 $SP; sleep .1; tail -2 $W/sim | cut -c1-140
 t ir delete x >/dev/null; t fo delete x >/dev/null
done
