#!/usr/bin/env bash
# Balancers and modes: one Iran server, two foreign servers, real transfers.
. "$(dirname "$0")/lib.sh"; trap finish EXIT
for n in ir fa fb us; do ip netns add "$P$n"; ns $n ip link set lo up; done
link ir a0 fa eth0; link ir b0 fb eth0; link ir u0 us eth0
ns ir ip addr add 10.71.0.1/24 dev a0; ns fa ip addr add 10.71.0.2/24 dev eth0
ns ir ip addr add 10.72.0.1/24 dev b0; ns fb ip addr add 10.72.0.2/24 dev eth0
ns ir ip addr add 10.73.0.1/24 dev u0; ns us ip addr add 10.73.0.2/24 dev eth0
cat >"$W/srv.py" <<'P'
import socket, sys, threading
me = sys.argv[1].encode()
def tcp():
    s = socket.create_server(("0.0.0.0", 8443), backlog=200)
    while 1:
        c, _ = s.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
def one(c):
    with c:
        f = c.makefile("rb"); l = f.readline().split()
        if l[0] == b"who": c.sendall(me)
        elif l[0] == b"hold": c.sendall(me); f.read()
        elif l[0] == b"get":
            n = int(l[1]); b = bytes(range(256)) * 256
            while n > 0: c.sendall(b[:min(n, len(b))]); n -= len(b)
        elif l[0] == b"put":
            import hashlib
            h, n = hashlib.sha256(), 0
            while d := f.read(65536): h.update(d); n += len(d)
            c.sendall(f"{n} {h.hexdigest()}".encode())
threading.Thread(target=tcp, daemon=True).start()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("0.0.0.0", 8443))
while 1:
    d, a = u.recvfrom(2000); u.sendto(me + b":" + d, a)
P
cat >"$W/user.py" <<'P'
import socket, sys, collections, hashlib, os, time
A = ("10.73.0.1", 443)
def con(line, src=None):
    s = socket.create_connection(A, 10, source_address=(src, 0) if src else None); s.sendall(line + b"\n"); return s
def rd(s):
    b = b""
    while d := s.recv(1 << 16): b += d
    return b
def udp(s, x=b"x"):
    s.send(x); return s.recv(99).split(b":")[0].decode()
w = sys.argv[1]
if w == "who": print(dict(sorted(collections.Counter(rd(con(b"who")).decode() for _ in range(int(sys.argv[2]))).items())))
elif w == "hold":
    s = [con(b"hold") for _ in range(int(sys.argv[2]))]; print(dict(sorted(collections.Counter(x.recv(9).decode() for x in s).items())))
elif w == "data":
    n = 30_000_000; assert rd(con(b"get %d" % n)) == (bytes(range(256)) * (n // 256 + 1))[:n]
    d = os.urandom(n); s = con(b"put"); s.sendall(d); s.shutdown(1); assert rd(s).decode() == f"{n} {hashlib.sha256(d).hexdigest()}"
elif w == "udp":
    ss = []
    for _ in range(int(sys.argv[2])):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(A); s.settimeout(8); ss.append(s)
    a = [udp(s) for s in ss]; assert all(udp(s) == x for s, x in zip(ss, a) for _ in range(3)), "a flow moved"
    print(dict(sorted(collections.Counter(a).items())))
elif w == "move":  # a flow and new users follow when a member goes down
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(A); s.settimeout(1); a = udp(s)
    print(a, flush=True); end = time.time() + 30
    while time.time() < end:
        try:
            if udp(s) != a: print("moved"); break
        except (TimeoutError, ConnectionError): pass
        time.sleep(.2)
    else: sys.exit("stayed")
P
ns fa python3 "$W/srv.py" A & PIDS+=($!); ns fb python3 "$W/srv.py" B & PIDS+=($!)
user() { ns us timeout 60 python3 "$W/user.py" "$@"; }
engine ir; engine fa; engine fb
TA=${1:-hekaton} TB=${2:-wss}
pair() { # name node transport server port
  local tok; tok=$(t ir create --transport "$3" --name "$1" --role iran --port "$5" --forward none ${6:-} ${7:-} | awk -F': ' '/^Pairing token/{print $2}')
  t "$2" create --transport "$3" --name "$1" --role foreign --server "$4" --port "$5" --token "$tok" --allow-ports "${ALLOW:-8443}" >/dev/null; }
if [ "$TB" = gre ]; then
  t ir create --transport gre --name tb --role iran --remote 10.72.0.2 >/dev/null; t fb create --transport gre --name tb --role foreign --remote 10.72.0.1 --allow-ports 8443 >/dev/null
else pair tb fb "$TB" 10.72.0.1 7001 --mode max; fi
pair ta fa "$TA" 10.71.0.1 7000 --mode strong
check "tunnel A connected" wait_state ir ta Connected; check "tunnel B connected" wait_state ir tb Connected
check "balancer created" t ir balancer save web --ports 443=8443/both --tunnels ta,tb
refute "the port cannot be used twice" t ir set ta forward=443
refute "a member cannot be deleted" t ir delete ta
refute "unknown tunnels are refused" t ir balancer save x --ports 444 --tunnels nope
refute "a foreign server has no balancers" t fa balancer save x --ports 444 --tunnels ta
[ "$(user hold 40)" = "{'A': 20, 'B': 20}" ] && ok "least: users are shared equally" || bad "least: $(user hold 40)"
check "30 MB both ways are intact" user data; check "again" user data
SHOW=1 check "UDP flows are shared and stay" user udp 20
t ir balancer save web --strategy round --tunnels ta:1,tb:3 >/dev/null
r=$(user who 40); [ "$r" = "{'A': 10, 'B': 30}" ] && ok "round: weights 1 and 3" || bad "round: $r"
t ir balancer save web --strategy source >/dev/null
r=$(user who 20); case $r in "{'A': 20}"|"{'B': 20}") ok "source: one address, one tunnel";; *) bad "source: $r";; esac
t ir balancer save web --strategy failover >/dev/null
r=$(user who 20); [ "$r" = "{'A': 20}" ] && ok "failover: the first tunnel" || bad "failover: $r"
user move >"$W/move" 2>&1 & M=$!; sleep 1; t fa stop ta >/dev/null; sleep .5
r=$(user who 10); [ "$r" = "{'B': 10}" ] && ok "failover: users go to the second tunnel" || bad "failover: $r"
wait $M && ok "a UDP flow moves to the second tunnel" || bad "UDP: $(cat "$W/move")"
t ir balancer list | grep -q degraded && ok "state: degraded" || bad "state: $(t ir balancer list)"
t fa start ta >/dev/null; check "tunnel A is back" wait_state ir ta Connected
r=$(user who 5); [ "$r" = "{'A': 5}" ] && ok "failover: back to the first" || bad "back: $r"
engine_stop ir; engine ir; check "after an engine restart" wait_state ir ta Connected 30; check "  tunnel B" wait_state ir tb Connected 30
check "  the balancer works" user data
check "stopped" t ir balancer stop web; refute "  the port is closed" user who 1
check "started" t ir balancer start web; check "  it works" user who 1
for s in loss quality speed; do check "strategy $s" t ir balancer save web --strategy $s; check "  data intact" user data; done; sleep 4; t ir balancer list --json | grep -q best_mbps && ok "  the speed is known" || bad "no speed"
refute "an unknown strategy" t ir balancer save web --strategy best
check "a tunnel leaves the balancer" t ir balancer save web --tunnels tb; check "  and can be deleted" t ir delete ta
check "deleted" t ir balancer delete web; refute "  the port is closed" user who 1
