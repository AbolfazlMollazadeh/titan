#!/usr/bin/env bash
# TITAN FUSION: paths are blocked and get lossy while packets go through the tunnel.
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
BIN=$(realpath "$BIN")
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done; link ir eth0 fo eth0; link us eth0 ir pub0
ns us ip addr add 198.51.100.2/24 dev eth0; ns ir ip addr add 198.51.100.1/24 dev pub0
ns ir ip addr add 192.0.2.1/24 dev eth0; ns fo ip addr add 192.0.2.2/24 dev eth0
engine ir || exit 1; engine fo || exit 1
o=$(t ir create --json --transport ip.fusion --role iran --name fu --remote 192.0.2.2 --forward 443 --mode "${MODE:-throughput}" 2>&1)
tok=$(python3 -c 'import json,sys;print(json.loads(sys.argv[1])["token"])' "$o") || { bad "$o"; exit; }
check 'the foreign end takes the code' t fo create --transport ip.fusion --role foreign --name fu --remote 192.0.2.1 --allow-ports 443 --token - <<<"$tok"
check 'connected' wait_state ir fu Connected; check 'on both ends' wait_state fo fu Connected
TO=$(t ir status fu --json | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d["peer_address"])') || exit
paths() { t "${1:-ir}" status fu | sed -n '/^Paths/,/^[A-Z]/p' | grep -E 'ESP|AH|GRE|L2TP|ICMP'; }
state_of() { paths ir | grep -q "$1 *$2"; }
block() { ns fo iptables -I INPUT -i eth0 -p "$1" -j DROP; }
pass() { ns fo iptables -D INPUT -i eth0 -p "$1" -j DROP; }
# Echoes through the tunnel, one every 5 ms: how many are missing, and the longest silence.
cat >"$W/stream.py" <<'PY'
import socket,sys,time,threading,struct
to,secs,size,most_lost,most_gap=sys.argv[1],float(sys.argv[2]),int(sys.argv[3]),float(sys.argv[4]),float(sys.argv[5])
burst=int(sys.argv[6]) if len(sys.argv)>6 else 1
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(1,33,8<<20); s.connect((to,9009)); s.settimeout(.5); got=[]; seen=set(); dup=0; end=[0]
def rx():
    global dup
    while not end[0] or time.time()<end[0]+.5:
        try: m=s.recv(3000)
        except OSError: continue
        n=struct.unpack("!I",m[:4])[0]; dup+=n in seen; seen.add(n); got.append((time.time(),n))
t=threading.Thread(target=rx); t.start(); t0=time.time(); n=0
while time.time()-t0<secs:
    s.send(struct.pack("!I",n)+bytes(size-4)); n+=1
    if n%burst==0: time.sleep(.005)
end[0]=time.time(); t.join()
T=[g[0] for g in got]; gap=max((b-a for a,b in zip(T,T[1:])),default=9)*1000
late=sum(b[1]<a[1] for a,b in zip(got,got[1:]))
lost=100*(n-len(seen))/n
print(f"{n} sent, {n-len(seen)} lost ({lost:.2f} %), longest silence {gap:.0f} ms, {dup} twice, {late} out of order")
sys.exit(lost>most_lost or gap>most_gap or dup>0)
PY
ns fo python3 -c "
import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(1,33,8<<20); s.bind(('0.0.0.0',9009))
while 1: d,a=s.recvfrom(3000); s.sendto(d,a)" & PIDS+=($!)
stream() { ns ir python3 "$W/stream.py" "$TO" "$@"; }
export SHOW=1; sleep 2
check 'a calm line, small packets' stream 3 100 0 60
check 'a calm line, large packets' stream 3 1200 0 60
paths
main=$(paths ir | sed -n 's/^\(Paths *:\)\? *:* *\([A-Z0-9]*\) *in use.*/\2/p' | head -1); echo "main: $main"
num() { case $1 in ESP) echo 50;; AH) echo 51;; GRE) echo 47;; L2TP) echo 115;; ICMP) echo 1;; esac; }
# Each path that is in use is blocked, one way only.
for size in ${SIZES:-100 1200 1201}; do for p in ESP AH GRE L2TP ICMP; do
  # 1201: about 20 Mbit/s, so that single parity packets cannot cover everything.
  if [ $size = 1201 ]; then most=30 burst=12; else most=1 burst=1; fi
  stream 2.5 $size $most 450 $burst >"$W/s.$p" 2>&1 & w=$!
  sleep 0.8; block "$(num $p)"; wait $w && ok "$p blocked, packets of $size: $(cat "$W/s.$p")" || bad "$p blocked, packets of $size: $(cat "$W/s.$p")"
  [ $size != 100 ] || { state_of $p down && ok "$p is shown as down" || bad "$p: $(paths)"; }
  pass "$(num $p)"; sleep 0.8
done; done
# One after the other, and all but the last stay blocked.
stream 9 100 6 1500 >"$W/all" & w=$!; for p in 50 51 47 115; do sleep 1.5; block $p; done
wait $w && ok "four of five blocked one by one: $(cat "$W/all")" || bad "four of five: $(cat "$W/all")"
check 'still connected, by ICMP alone' wait_state ir fu Connected 2; paths
refute 'no disconnect was noticed' grep -q 'went silent' "$W/ir/log" "$W/fo/log"
# A tunnel that starts while most is blocked.
t ir restart fu >/dev/null; check 'starts with ICMP alone' wait_state ir fu Connected
for p in 50 51 47; do pass $p; done; sleep 2; block 1; sleep 1; check 'and leaves it again' stream 2 1200 0 60; paths; pass 1; pass 115
sleep 11
# A path that loses a part of what it carries, in both directions.
lossy() { for n in ir fo; do ns $n iptables "$1" INPUT -i eth0 -p 50 -m statistic --mode random --probability 0.1 -j DROP; done; }
lossy -I; check '10 % lost on ESP, large packets' stream 8 1200 1 100 12; paths; lossy -D
ns fo python3 "$HERE/traffic.py" serve 443 443 >/dev/null & PIDS+=($!); sleep 1.5
check 'whole TCP connections' ns us timeout 30 python3 "$HERE/traffic.py" tcp 198.51.100.1 443 8 20000000
