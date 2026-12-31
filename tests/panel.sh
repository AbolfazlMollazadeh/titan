#!/usr/bin/env bash
# Web panel, node agent and their work on both servers, in private namespaces.
# usage: panel.sh        TITAN_BIN names the engine; titan-panel and titan-agent are beside it.
# HOLD=1 leaves everything running for a browser until Enter is pressed.
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
D=$(dirname "$BIN")
for n in us ir fo f2; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 fo eth0; link ir eth1 f2 eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns ir ip addr add 10.51.0.1/24 dev eth1; ns f2 ip addr add 10.51.0.2/24 dev eth0; ns f2 ip route add default via 10.51.0.1; ns us ip route add default via 10.60.0.1
ns fo ip route add default via 10.50.0.1
ns fo python3 "$HERE/traffic.py" serve 443,8443,9443,3306 53 >/dev/null & PIDS+=($!)
engine ir; engine fo
export MALLOC_MMAP_THRESHOLD_=131072 MALLOC_ARENA_MAX=2 # as in the services
export TITAN_NO_START=1 TITAN_NODES=$W/nodes
panel() { TITAN_RUN=$W/ir/run TITAN_CONFIG=$W/ir/etc/tunnels TITAN_PANEL_DATA=$W/ir/data TITAN_PANEL_RUN=$W/ir/prun ns ir "$D/titan-panel" "$@"; }
agent() { local n=$1; shift; TITAN_RUN=$W/$n/run TITAN_CONFIG=$W/$n/etc/tunnels ns "$n" "$D/titan-agent" "$@"; }
export -f panel agent ns; export W P D
start_panel() { TITAN_RUN=$W/ir/run TITAN_CONFIG=$W/ir/etc/tunnels TITAN_PANEL_DATA=$W/ir/data TITAN_PANEL_RUN=$W/ir/prun ip netns exec ${P}ir "$D/titan-panel" serve >>"$W/ir/plog" 2>&1 & echo $! >"$W/ir/ppid"; PIDS+=($!); for _ in $(seq 50); do panel status 2>/dev/null | grep running | grep -qv 'not running' && return; sleep .1; done; cat "$W/ir/plog"; return 1; }
start_agent() { TITAN_RUN=$W/$1/run TITAN_CONFIG=$W/$1/etc/tunnels ip netns exec $P$1 "$D/titan-agent" run >>"$W/$1/alog" 2>&1 & echo $! >"$W/$1/apid"; PIDS+=($!); }
mkdir -p "$W/nodes" "$W/x"; echo package >"$W/nodes/titan-node-linux-amd64.tar.gz"
PW='Black&gold-2026'
refute 'a weak password is refused' bash -c 'echo short | panel setup --yes --port 9443 --path labpath1 --address 10.50.0.1 --password-stdin'
check 'set up' bash -c "echo '$PW' | panel setup --yes --port 9443 --path labpath1 --address 10.50.0.1 --password-stdin"
check 'configuration is readable by root only' bash -c '[ "$(stat -c %a $W/ir/etc/panel.toml $W/ir/data/panel.db $W/ir/etc/panel/key.pem | sort -u)" = 600 ]'
check 'the password is not stored' bash -c '! grep -rqa "Black&gold" $W/ir/etc $W/ir/data'
check 'panel starts' start_panel
if [ -n "${HOLD:-}" ]; then
  agent fo join "$(panel node add 'Frankfurt 1' | sed -n 's/.*titan node join //p')" --no-start; start_agent fo
  echo "NS=${P}us PNS=${P}ir W=$W"; read -r _; exit
fi
T=$HERE/panel_api.py
check 'agent refuses a damaged code' bash -c '! agent fo join titannode1_AAAA --no-start'
export PW HERE; export -f start_agent start_panel
start_agent_cmd() { :; }
ns us python3 -I "$T" "$W" "$PW" one | tee "$W/one"; PASS=$((PASS+$(grep -c ^PASS "$W/one"))); FAIL=$((FAIL+$(grep -c ^FAIL "$W/one")))
code=$(cat "$W/x/code"); [ -n "$code" ] || { bad 'no join code'; exit; }
check 'join' agent fo join "$code" --no-start; start_agent fo
check 'node connects' bash -c 'for i in $(seq 40); do panel node list | grep -q "Frankfurt 1.*connected" && exit 0; sleep .2; done; cat $W/fo/alog; exit 1'
check 'the secret is gone from the node after pairing' bash -c '! grep -q ^secret $W/fo/etc/node.toml'
agent f2 join "$code" --no-start >/dev/null; mkdir -p "$W/f2/run"; start_agent f2; sleep 2
check 'the code does not work twice' grep -q 'wrong, used or expired' "$W/f2/alog"
kill "$(cat "$W/f2/apid")"
ns us python3 -I "$T" "$W" "$PW" two | tee "$W/two"; PASS=$((PASS+$(grep -c ^PASS "$W/two"))); FAIL=$((FAIL+$(grep -c ^FAIL "$W/two")))
tcp() { ns us timeout 20 python3 "$HERE/traffic.py" tcp 10.60.0.1 "$1" 2 5000; }
check 'forwarded port works' tcp 8080
# Outages of the management do not reach the tunnels.
ns us python3 -I - 10.60.0.1 8080 14 >"$W/stay" 2>&1 <<'E2' & stay=$!
import socket,sys,time
s=socket.create_connection((sys.argv[1],int(sys.argv[2])),5); s.settimeout(4); t=time.time(); n=0
s.sendall((1<<40).to_bytes(8,'big') if False else b'')
while time.time()-t<float(sys.argv[3]): time.sleep(.2); s.getpeername(); n+=1
s.setblocking(False)
try: d=s.recv(1); print('closed' if d==b'' else 'open')
except BlockingIOError: print('open')
E2
kill -9 "$(cat "$W/ir/ppid")"; sleep 1
check 'panel killed: port still works' tcp 8080
check 'panel killed: CLI still works' t ir list
check 'port added with the CLI meanwhile' t ir port add t1 9000=9443/tcp --name FromCLI
start_panel
check 'panel back: node returns by itself' bash -c 'for i in $(seq 100); do panel node list | grep -q "Frankfurt 1.*connected" && exit 0; sleep .2; done; exit 1'
kill -9 "$(cat "$W/fo/apid")"; sleep .5
check 'agent killed: port still works' tcp 8080
ns us python3 -I "$T" "$W" "$PW" offline | tee "$W/off"; PASS=$((PASS+$(grep -c ^PASS "$W/off"))); FAIL=$((FAIL+$(grep -c ^FAIL "$W/off")))
start_agent fo
check 'node receives the ports it missed' bash -c 'for i in $(seq 60); do TITAN_RUN=$W/fo/run ns fo '"$BIN"' status t1 --json | grep -q "\"allow_ports\":\"[^\"]*8443" && exit 0; sleep .2; done; exit 1'
check 'and the port works' tcp 8444
wait $stay; check 'a user connected all the time' grep -q open "$W/stay"
ns us python3 -I "$T" "$W" "$PW" three | tee "$W/three"; PASS=$((PASS+$(grep -c ^PASS "$W/three"))); FAIL=$((FAIL+$(grep -c ^FAIL "$W/three")))
check 'no secret in any log' bash -c '! grep -aE "Black.gold|titannode1_|titan1_" $W/ir/plog $W/ir/log $W/fo/log $W/fo/alog'
check 'export with the CLI' bash -c 'panel export $W/x/day.csv && [ $(wc -l <$W/x/day.csv) -gt 5 ] && panel export $W/x/day.json && python3 -c "import json;d=json.load(open(\"$W/x/day.json\"));assert d[\"summary\"] and d[\"rows\"]"'
check 'database version can go back and forward' bash -c 'kill $(cat $W/ir/ppid); sleep .5; panel migrate 1 && panel migrate 2 && panel migrate 3 && panel status | grep -q "not running"'
