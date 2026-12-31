#!/usr/bin/env bash
# A stranger without a valid identity against a tunnel in use: refused inside the
# handshake, limited in number, and without effect on the peer. About 40 seconds.
# Needs root, openssl, python3. usage: strangers.sh [TRANSPORT]
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
T=${1:-hekaton} N=${1:-hekaton}-1; TR=(python3 "$HERE/traffic.py")
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 fo eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns fo "${TR[@]}" serve 443 53 >/dev/null & PIDS+=($!)
engine ir; engine fo
both() { wait_state fo $N Connected && wait_state ir $N Connected; }
tok=$(t ir create --transport $T --role iran --port 7000 --forward 443 | awk -F': ' '/^Pairing token/{print $2}')
t fo create --transport $T --role foreign --server 10.50.0.1 --port 7000 --token "$tok" >/dev/null; check 'connected' both
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=titan -keyout "$W/k" -out "$W/c" -days 2 2>/dev/null
s() { ns us timeout 6 openssl s_client -connect 10.60.0.1:7000 "$@" </dev/null 2>&1; }
o=$(s -tls1_2); [[ $o == *'alert protocol version'* || $o == *'no protocols'* ]] && ok 'TLS 1.2 is refused' || bad "TLS 1.2: ${o:0:300}"
cat >"$W/x.py" <<'P'
import socket, ssl, sys, threading, time, collections
mode, crt, key = sys.argv[1:4]; ip = ('10.60.0.1', 7000)
def one(cert, alpn=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
    if cert: c.load_cert_chain(crt, key)
    if alpn: c.set_alpn_protocols(alpn)
    try:
        with c.wrap_socket(socket.create_connection(ip, 5)) as s:
            s.settimeout(5); s.sendall(b'hello'); return 'data' if s.recv(100) else 'closed'
    except Exception as e: return str(e)
if mode in ('none', 'foreign'): print(one(mode == 'foreign', sys.argv[4:]))
elif mode == 'hold':
    # Connections that never say anything: the server must close all but a few at once.
    s = []
    for _ in range(300):
        try: s.append(socket.create_connection(ip, 2))
        except OSError: break
    time.sleep(1); n = 0
    for c in s:
        c.setblocking(False)
        try: c.recv(1)
        except BlockingIOError: n += 1
        except OSError: pass
    print(n, flush=True); time.sleep(float(sys.argv[4]))
else:
    r = collections.Counter(); end = time.time() + 6
    def run():
        while time.time() < end: r['ok' if (o := one(True, sys.argv[4:])) == 'data' else o] += 1
    w = [threading.Thread(target=run) for _ in range(32)]; [x.start() for x in w]; [x.join() for x in w]; print(dict(r))
P
AL=titan/1; [ $T = wss ] && AL=http/1.1
x() { ns us timeout 25 python3 "$W/x.py" "$1" "$W/c" "$W/k" "${@:2}" 2>&1; }
o=$(x none $AL); [[ ${o,,} == *'certificate required'* ]] && ok "no certificate: $o" || bad "no certificate: $o"
o=$(x foreign $AL); [[ ${o,,} == *'access denied'* ]] && ok "unknown certificate: $o" || bad "unknown certificate: $o"
x hold 9 >"$W/hold" & HP=$!; sleep 4; o=$(cat "$W/hold"); [ "${o:-999}" -le 16 ] && ok "of 300 silent connections of one address $o stay open" || bad "silent connections open: $o"
engine_stop fo; engine fo; check 'the peer connects meanwhile' both
check 'its users are served' ns us "${TR[@]}" tcp 10.60.0.1 443 20 200000; wait $HP
c0=$(awk '{print $14+$15}' /proc/$(cat "$W/ir/pid")/stat)
x flood $AL >"$W/flood" & HP=$!; sleep 1; check 'users are served during a flood of handshakes' ns us "${TR[@]}" tcp 10.60.0.1 443 20 200000; wait $HP
echo "   $(cat "$W/flood"), engine $(( $(awk '{print $14+$15}' /proc/$(cat "$W/ir/pid")/stat)-c0 )) ms/10 of CPU in about 7 s"
grep -q "'ok'" "$W/flood" && bad 'a stranger got data' || ok 'no stranger got in'
wait_state fo $N Connected 2 && ok 'peer still connected' || bad 'peer lost'
grep -hiE 'panick' "$W"/*/log && bad 'panic' || ok 'no panics'
grep -qE "$(cut -c1-40 <<<"$tok")|PRIVATE KEY" "$W"/ir/log "$W"/fo/log && bad 'secret in a log' || ok 'no secret in the logs'
