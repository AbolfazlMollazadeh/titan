#!/usr/bin/env bash
# Port forwarding rules change while the tunnel runs: users of other ports notice nothing.
# usage: rules.sh TRANSPORT
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
T=$1 N=$1-1; TR=(python3 "$HERE/traffic.py")
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 fo eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns fo "${TR[@]}" serve 443,8443,9443 53 >/dev/null & PIDS+=($!)
engine ir; engine fo
tok=$(t ir create --transport $T --role iran --port 7000 --forward none | awk -F': ' '/^Pairing token/{print $2}')
t fo create --transport $T --role foreign --server 10.50.0.1 --port 7000 --token "$tok" >/dev/null
check "$T connects without any port" wait_state ir $N Connected
tcp() { ns us timeout 20 "${TR[@]}" tcp 10.60.0.1 "$1" 2 5000; }
col() { t ir port list --json | python3 -c "import json,sys;print([r for r in json.load(sys.stdin) if r['id']==$1][0]$2)"; }
# A user that stays: one echo every 50 ms on one connection.
cat >"$W/stay.py" <<'P'
import socket, sys, time
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 5); s.settimeout(3); n = 0; end = time.time() + float(sys.argv[3])
import hashlib
try:
    while time.time() < end:
        s.sendall(b"ping%d" % n); got = s.recv(100)
        if not got: raise OSError("closed")
        n += 1; time.sleep(.05)
except OSError as e: print("ended after", n, e); sys.exit(1)
print("stayed", n)
P
cat >"$W/echo.py" <<'P'
import socket, threading
def one(c):
    while True:
        try: d = c.recv(65536)
        except OSError: return
        if not d: return
        c.sendall(d)
def serve(p):
    l = socket.create_server(("127.0.0.1", p))
    while True: threading.Thread(target=one, args=(l.accept()[0],), daemon=True).start()
for p in (7001, 7002): threading.Thread(target=serve, args=(p,)).start()
P
ns fo python3 -I "$W/echo.py" & PIDS+=($!)
t fo set $N allow_ports=443,7001,7002,8443,53 >/dev/null
check 'add a rule' t ir port add $N 7001 --name Stay --description 'the one that must not notice'
check 'add a second' t ir port add $N 7002
ns us python3 -I "$W/stay.py" 10.60.0.1 7001 12 >"$W/stay" 2>&1 & a=$!
ns us python3 -I "$W/stay.py" 10.60.0.1 7002 12 >"$W/cut" 2>&1 & b=$!
sleep 1
[ "$(col 1 "['use']['active']")" = 1 ] && ok 'one connection counted' || bad "active: $(col 1 "['use']")"
pid=$(cat "$W/ir/pid")
check 'add 443 while others are in use' t ir port add $N 443/tcp; check '443 works at once' tcp 443
check 'add a mapped port' t ir port add $N 2000=8443/tcp --name Mapped; check 'mapped port works' tcp 2000
check 'change its target' t ir port edit $N 4 --ports 2000=443/tcp; check 'still works' tcp 2000
check 'add UDP' t ir port add $N 53/udp; o=$(ns us "${TR[@]}" udp 10.60.0.1 53 20 200 0); [[ $o == *'20/20'* ]] && ok 'UDP works' || bad "UDP $o"
check 'add a range' t ir port add $N 3000-3010=4000-4010/both
refute 'overlap within the tunnel' t ir port add $N 3005
refute 'the tunnel port itself' t ir port add $N 7000/both
ns ir python3 -c "import socket,time;s=socket.create_server(('0.0.0.0',5555));time.sleep(40)" & PIDS+=($!); sleep .3
refute 'a port another program uses' t ir port add $N 5555/tcp; check '443 works after the refused change' tcp 443
[ "$(t ir port list --json | grep -c 5555)" = 0 ] && ok 'nothing of the refused change is left' || bad 'refused rule stored'
check 'switch rule 2 off' t ir port disable $N 2
wait $b; grep -q ended "$W/cut" && ok "its user is disconnected: $(cat "$W/cut")" || bad "cut: $(cat "$W/cut")"
refute 'and the port is closed' tcp 7002
grep -q 7002 "$W/ir/etc/tunnels/$N.toml" && bad 'still in forward' || ok 'not in the forward setting any more'
check 'delete the mapped rule' t ir port delete $N 4; refute 'its port is closed' tcp 2000
t fo set $N allow_ports=443,7001,53 >/dev/null; [ "$(state fo $N)" = Connected ] && ok 'the foreign list changes without a reconnect' || bad 'foreign reconnected'
wait $a; r=$?; [ $r = 0 ] && ok "the user of the first port never noticed: $(cat "$W/stay")" || bad "$(cat "$W/stay")"
[ "$(cat "$W/ir/pid")" = "$pid" ] && [ "$(t ir status $N --json | grep -o '"disconnects":[0-9]*')" = '"disconnects":0' ] && ok 'the tunnel never disconnected' || bad 'tunnel disconnected'
[ "$(col 1 "['use']['rx']")" -gt 500 ] && ok "traffic counted per rule: $(col 1 "['use']")" || bad 'no traffic counted'
echo '== together with titan set and restarts'
check 'the old way' t ir set $N forward=443,7001
[ "$(col 1 "['name']")" = Stay ] && ok 'names survive titan set forward' || bad 'name lost'
[ "$(t ir port list --json | python3 -c "import json,sys;print(sum(r['enabled'] for r in json.load(sys.stdin)))")" = 2 ] && ok 'the rules follow the setting' || bad "$(t ir port list)"
engine_stop ir; engine ir; wait_state ir $N Connected 20 >/dev/null
[ "$(col 1 "['description']")" = 'the one that must not notice' ] && [ "$(col 2 "['enabled']")" = False ] && ok 'rules survive a restart' || bad "$(t ir port list)"
check 'switch on again' t ir port enable $N 2; check 'allow it' t fo set $N allow_ports=443,7001,7002; sleep .2
check 'a user can stay again' ns us python3 -I "$W/stay.py" 10.60.0.1 7002 1
tok=$(t ir create --transport $T --role iran --name other --port 7100 --forward none); refute 'a port of another tunnel' t ir port add other 443
t ir delete other >/dev/null; t ir delete $N >/dev/null; [ -z "$(ls "$W/ir/etc/rules")" ] && ok 'nothing left after delete' || bad "$(ls "$W/ir/etc/rules")"
