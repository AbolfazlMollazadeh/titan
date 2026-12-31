#!/usr/bin/env bash
# One short, equal run per transport: speed, delay, CPU, memory, descriptors, before, during and
# after load, dropped connections and restarts of the peer. About 45 seconds, no phase above 5.
# usage: profile.sh TRANSPORT [OUTPUT.jsonl]     env: MBIT=2000 LOSS=0 MODE=normal TITAN_BIN
# Needs root, gcc, iperf3, python3.
set -u
. "$(dirname -- "$0")/lib.sh"; trap 'finish; [ $FAIL = 0 ]' EXIT
ulimit -n 100000 2>/dev/null; T=$1 OUT=${2:-/dev/stdout}; TR=(python3 "$HERE/traffic.py")
SIM=$W/fastsim; gcc -O2 -o "$SIM" "$HERE/fastsim.c" -lpthread -lm || exit 2
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; ns $n sysctl -qw net.ipv4.tcp_rmem="4096 131072 6291456" net.ipv4.tcp_wmem="4096 16384 4194304"; done
link us eth0 ir pub0; ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
"$SIM" ${P}ir eth0 ${P}fo eth0 46.5 ${MBIT:-2000} 16000 ${LOSS:-0} >"$W/sim" & PIDS+=($!); sleep .3
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
for n in ir fo; do ns $n ip link set eth0 mtu 1500 up; engine $n; done
ns fo iperf3 -s >/dev/null 2>&1 & PIDS+=($!); ns fo "${TR[@]}" serve 443 53 >/dev/null 2>&1 & PIDS+=($!)
F=5201/both,443,53/udp
case $T in tcp|tcpmux|wss|wsspool|h2|grpc|httpup|quic|raptor|hekaton)
 tok=$(t ir create --transport $T --name x --role iran --port 7000 --forward $F ${MODE:+--mode $MODE} | awk -F': ' '/^Pairing token/{print $2}')
 t fo create --transport $T --name x --role foreign --server 10.50.0.1 --port 7000 --token "$tok" >/dev/null;;
*) t ir create --transport $T --role iran --name x --remote 10.50.0.2 --local 10.50.0.1 --address 10.9.0.1/30 --peer-address 10.9.0.2 --forward $F >"$W/c" 2>&1 || { cat "$W/c"; bad create; exit; }
 t fo create --transport $T --role foreign --name x --remote 10.50.0.1 --local 10.50.0.2 --address 10.9.0.2/30 --peer-address 10.9.0.1 --allow-ports 5201,443,53 >"$W/c" 2>&1 || { cat "$W/c"; bad create; exit; };;
esac
wait_state ir x Connected 20 >/dev/null || { bad "$T not connected"; exit; }
pid() { cat "$W/$1/pid"; }
rss() { awk '/^VmRSS/{print $2}' /proc/$(pid $1)/status; }; peak() { awk '/^VmHWM/{print $2}' /proc/$(pid $1)/status; }
fds() { ls /proc/$(pid $1)/fd | wc -l; }; ticks() { awk '{print $14+$15}' /proc/$(pid $1)/stat; }; ms() { echo $(($(date +%s%N)/1000000)); }
R="$W/r"; put() { echo "$1 $2" >>"$R"; }
cpu() { local s=$1 l=$2 a=$(ticks ir) b=$(ticks fo) m=$(ms); shift 2; if [ "$s" = idle ]; then sleep 3; else "$@"; fi; m=$(($(ms)-m)); put cpu_${l}_iran $(awk "BEGIN{print ($(ticks ir)-$a)*1000/$m}"); put cpu_${l}_foreign $(awk "BEGIN{print ($(ticks fo)-$b)*1000/$m}"); }
sleep 1.5; cpu idle idle; for n in ir fo; do put ram_idle_$n $(rss $n); put fds_idle_$n $(fds $n); done
speed() { ns us timeout 15 iperf3 -c 10.60.0.1 -t 5 -P 8 -i 0.5 "$@" -J >"$W/j" 2>/dev/null; }
echo5() { python3 -Ic 'import json,sys
try: d=json.load(open(sys.argv[1])); v=[x["sum"]["bits_per_second"]/1e6 for x in d["intervals"]][4:]; print(round(sum(v)/len(v)))
except Exception: print(0)' "$W/j"; }
for n in ir fo; do echo 5 >/proc/$(pid $n)/clear_refs; done
cpu run down speed -R; put down_mbps $(echo5); cpu run up speed; put up_mbps $(echo5)
for n in ir fo; do put ram_peak_$n $(peak $n); done
u=$(ns us timeout 12 iperf3 -c 10.60.0.1 -u -b 100M -l 1200 -t 4 -R -J 2>/dev/null | python3 -Ic 'import json,sys
try: s=json.load(sys.stdin)["end"]["sum"]; print(round(s["lost_percent"],2), round(s["jitter_ms"],3))
except Exception: print(100, 0)'); put udp100_loss_pct ${u% *}; put udp100_jitter_ms ${u#* }
cat >"$W/lat.py" <<'P'
import socket,time,sys
s=socket.create_connection(("10.60.0.1",443),10); s.setsockopt(6,1,1); v=[]
for _ in range(20):
    t=time.time(); s.sendall(b"x"*64); n=0
    while n<64: n+=len(s.recv(64))
    v.append((time.time()-t)*1e3)
v=sorted(v[1:]); print(round(v[len(v)//2],1), round(v[-2],1))
P
l=$(ns us timeout 15 python3 "$W/lat.py"); put latency_p50_ms ${l% *}; put latency_p95_ms ${l#* }
# many users, held at once
ns us "${TR[@]}" hold 10.60.0.1 443 500 3 >"$W/hold" 2>&1 & h=$!; sleep .2
for _ in $(seq 80); do [ -s "$W/hold" ] && break; sleep .1; done; sleep .5
for n in ir fo; do put ram_500conns_$n $(rss $n); put fds_500conns_$n $(fds $n); done; wait $h && ok "$T 500 connections at once: $(cat "$W/hold")" || bad "$T hold: $(tail -c 200 "$W/hold")"
# create and close, both directions at once, content compared
for i in 1 2; do o=$(ns us timeout 40 "${TR[@]}" tcp 10.60.0.1 443 300 60000 2>&1) && ok "$T round $i: $o" || bad "$T round $i: ${o:0:300}"; done
# users that vanish in the middle of a transfer
for i in 1 2 3; do ns us timeout -s KILL 0.7 "${TR[@]}" tcp 10.60.0.1 443 100 3000000 >/dev/null 2>&1; done
sleep 4; fi1=$(fds fo)
# the peer dies and comes back
for i in 1 2; do engine_stop fo KILL; sleep .3; engine fo >/dev/null; wait_state ir x Connected 30 >/dev/null && wait_state fo x Connected 30 >/dev/null || bad "$T did not reconnect"; done
o=$(ns us timeout 20 "${TR[@]}" tcp 10.60.0.1 443 20 100000 2>&1) && ok "$T after reconnects: $o" || bad "$T after reconnects: ${o:0:300}"
sleep 6; cpu idle after; put ram_after_ir $(rss ir); put fds_after_ir $(fds ir); put fds_after_fo_churn $fi1
grep -hiE 'panick|deadlock' "$W"/*/log && bad "$T panic" || ok "$T no panic"
python3 -Ic 'import json,sys
d={"transport":sys.argv[1]}
for l in open(sys.argv[2]):
    k,v=l.split(); d[k]=float(v) if "." in v else int(v)
print(json.dumps(d))' $T "$R" >>"$OUT"
