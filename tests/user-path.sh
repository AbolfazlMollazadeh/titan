#!/usr/bin/env bash
# What one user gets: phone or computer - access line - Iran server - tunnel - service on the
# foreign server. The panel's test covers only the part between the two servers.
# usage: user-path.sh "TRANSPORT..." [ACCESS_LOSS_PERCENT...]
# env: STREAMS="1 6", SECS, URTT=30 (ms to the user), UMBIT=1000, UBUF=2000 (KB), LMBIT=3000, LLOSS=0, SYSCC=cubic (default of both servers), UP=1
# "relay" as transport is a plain TCP forwarder without TITAN on the Iran server, for comparison.
# Needs root, gcc, iperf3, python3.
. "$(dirname -- "$0")/lib.sh"; trap finish EXIT
SIM=$W/fastsim; gcc -O2 -o "$SIM" "$HERE/fastsim.c" -lpthread -lm || exit 2
S=${SECS:-7} LIST=$1; shift; [ $# = 0 ] && set -- 0 0.01 0.1
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; ns $n sysctl -qw net.ipv4.tcp_rmem="4096 131072 6291456" net.ipv4.tcp_wmem="4096 16384 4194304" net.ipv4.tcp_congestion_control=${SYSCC:-cubic}; done
$SIM ${P}ir eth0 ${P}fo eth0 46.5 ${LMBIT:-3000} 16000 ${LLOSS:-0} >"$W/sim" & PIDS+=($!); sleep .3
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
for n in ir fo; do ns $n ip link set eth0 mtu 1500 up; engine $n; done
ns fo iperf3 -s >/dev/null 2>&1 & PIDS+=($!)
cat >"$W/relay.py" <<'P'
import asyncio
async def cp(r, w):
    try:
        while (d := await r.read(262144)): w.write(d); await w.drain()
        w.write_eof()
    except OSError: w.close()
async def one(r, w):
    a, b = await asyncio.open_connection('10.50.0.2', 5201, limit=1 << 20); await asyncio.gather(cp(r, b), cp(a, w))
async def main(): await (await asyncio.start_server(one, '0.0.0.0', 5201, limit=1 << 20)).serve_forever()
asyncio.run(main())
P
for L in "$@"; do
 $SIM ${P}us eth0 ${P}ir pub0 $(python3 -c "print(${URTT:-30}/2)") ${UMBIT:-1000} ${UBUF:-2000} $L >"$W/usim" & US=$!; sleep .3
 ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0; ns us ip link set eth0 mtu 1500 up; ns ir ip link set pub0 mtu 1500 up
 for T in $LIST; do
  if [ $T = relay ]; then ns ir python3 "$W/relay.py" 2>/dev/null & R=$!; sleep .7
  else tok=$(t ir create --transport $T --name x --role iran --port 7000 --forward 5201/both | awk -F': ' '/^Pairing token/{print $2}')
   t fo create --transport $T --name x --role foreign --server 10.50.0.1 --port 7000 --token "$tok" >/dev/null; wait_state ir x Connected 15; sleep .7; fi
  for k in ${STREAMS:-1 6}; do for d in -R ${UP:+--}; do
   [ $d = -- ] && { d=; w=upload; } || w=download
   ns us timeout 25 iperf3 -c 10.60.0.1 -t $S -P $k $d -J >"$W/j" 2>&1
   CC=$(ns ir ss -tin sport = 5201 2>/dev/null | grep -oE '\b(cubic|bbr|hekaton)\b' | sort | uniq -c | tr -s ' \n' ' ')
   python3 -Ic 'import json,sys
d=json.load(open(sys.argv[2])); v=[x["sum"]["bits_per_second"]/1e6 for x in d["intervals"]]
print("%-46s %6.0f Mbit/s  first 2 s %5.0f"%(sys.argv[1], sum(v[2:])/max(1,len(v[2:])), sum(v[:2])/2), d.get("error",""))' "loss $L % $T $w, $k connection(s)" "$W/j"
  done; done
  if [ $T = relay ]; then kill $R; wait $R 2>/dev/null; else t ir delete x >/dev/null; t fo delete x >/dev/null; fi
 done
 kill $US; wait $US 2>/dev/null; sleep .3; ns ir ip link del pub0 2>/dev/null; ns us ip link del eth0 2>/dev/null
done
