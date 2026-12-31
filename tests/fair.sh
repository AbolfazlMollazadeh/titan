#!/usr/bin/env bash
# Two bulk transfers share an emulated 93 ms path; the second starts 3 s later.
# usage: fair.sh A B [RATE_MBIT BUFFER_KB LOSS]     A, B: raptor | quic | tcpmux | wss | cubic (no tunnel)
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish >/dev/null; [ $FAIL = 0 ]' EXIT
A=$1 B=$2; shift 2; [ $# = 0 ] && set -- 400 4600 0
SIM=${NETSIM:-$W/netsim}; [ -x "$SIM" ] || gcc -O2 -o "$SIM" "$HERE/netsim.c" -lpthread || exit 2
for n in us ir fo; do ip netns add "$P$n"; ns $n ip link set lo up; ns $n sysctl -qw net.ipv4.tcp_wmem="4096 65536 67108864" net.ipv4.tcp_rmem="4096 131072 67108864"; done
link us eth0 ir pub0; ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
"$SIM" "${P}ir" eth0 "${P}fo" eth0 46.5 "$@" >"$W/sim" & sp=$!; PIDS+=("$sp"); sleep 0.3
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
for n in ir fo; do ns $n ip link set eth0 mtu 1500 up; engine $n; done
i=0; for T in $A $B; do i=$((i+1)); ns fo iperf3 -s -p 520$i >/dev/null 2>&1 & PIDS+=($!)
  [ $T = cubic ] && continue
  tok=$(t ir create --transport $T --role iran --port 700$i --forward 520$i --name t$i | awk -F': ' '/^Pairing token/{print $2}')
  t fo create --transport $T --role foreign --server 10.50.0.1 --port 700$i --token "$tok" --name t$i >/dev/null; wait_state ir t$i Connected 25 || FAIL=1
done; sleep 1
go() { if [ "$2" = cubic ]; then ns ir iperf3 -c 10.50.0.2 -p 520$1 -C cubic -t "$3" -J; else ns us iperf3 -c 10.60.0.1 -p 520$1 -t "$3" -J; fi >"$W/r$1"; }
go 1 $A 17 & a=$!; sleep 3; go 2 $B 14 & b=$!; wait $a $b; kill -USR1 $sp; sleep 0.1
python3 -Ic 'import json,sys
r=[[round(i["sum"]["bits_per_second"]/1e6) for i in json.load(open(f))["intervals"]] for f in sys.argv[3:5]]
r[0]=r[0][3:]; n=min(map(len,r)); mean=lambda a,b: [sum(x[a:b])/max(1,b-a) for x in r]
for t,(a,b) in {"seconds 1-7":(0,7),"seconds 8-14":(7,14)}.items():
    x,y=mean(a,b); print(f"{sys.argv[1]} {x:.0f} | {sys.argv[2]} {y:.0f} Mbit/s, {t} together; fairness {(x+y)**2/(2*(x*x+y*y)):.2f}")
print("  ",*r[0]); print("  ",*r[1])' $A $B "$W/r1" "$W/r2" || FAIL=1
awk '/A.B/{l=$0} END{print "  ", l}' "$W/sim"
