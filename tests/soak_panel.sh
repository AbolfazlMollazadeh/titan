#!/usr/bin/env bash
# The whole product under load for MINUTES (at most 30 before a release): transfers with checked
# contents, UDP, a panel in use, one connection held open; every 5 minutes the panel or the agent is killed.
# usage: soak_panel.sh MINUTES        output: one line per minute, then PASS/FAIL
set -u
H=$(cd "$(dirname "$0")" && pwd); M=${1:-30}; [ "$M" -le 30 ] || exit 2
L=$H/.soak_panel.$$.sh; trap 'rm -f "$L"' EXIT # beside the others, they find each other by their place
{ sed '/^if \[ -n "\${HOLD/,$d' "$H/panel.sh"; cat <<'E2'
agent fo join "$(panel node add 'Node' | sed -n 's/.*titan node join //p')" --no-start; start_agent fo; sleep 3
tok=$(t ir create --transport hekaton --role iran --port 7000 --forward 8080=443,8053=53/udp --name main | awk -F': ' '/^Pairing token/{print $2}')
t fo create --transport hekaton --role foreign --server 10.50.0.1 --port 7000 --token "$tok" --name main >/dev/null
wait_state ir main Connected 30 >/dev/null || { bad 'not connected'; exit; }
panel observe start 1 >/dev/null
pid() { case $1 in panel) cat "$W/ir/ppid";; agent) cat "$W/fo/apid";; *) cat "$W/$1/pid";; esac; }
rss() { awk '/^VmRSS/{printf "%.1f",$2/1024}' /proc/$(pid $1)/status 2>/dev/null; }
fds() { ls /proc/$(pid $1)/fd 2>/dev/null | wc -l; }
ns us python3 -I - 10.60.0.1 9443 "$PW" >/dev/null 2>&1 <<'E3' & PIDS+=($!)
import http.client,json,ssl,sys,time
c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE
k=""
while True:
    try:
        h=http.client.HTTPSConnection(sys.argv[1],int(sys.argv[2]),context=c,timeout=10)
        if not k:
            h.request("POST","/labpath1/api/login",json.dumps({"user":"admin","password":sys.argv[3]}),{"content-type":"application/json"}); r=h.getresponse(); r.read(); k=(r.getheader("set-cookie") or "").split(";")[0]
        h.request("GET","/labpath1/api/live",headers={"cookie":k}); r=h.getresponse()
        if r.status!=200: k=""; time.sleep(5); continue
        while r.read(4096): pass
    except Exception: time.sleep(2)
E3
ns us python3 -I - >"$W/held" <<'E4' & held=$!
import socket,time,os
s=socket.create_connection(("10.60.0.1",8080),10); s.settimeout(20); n=0; end=time.time()+MINUTES*60-20
while time.time()<end:
    d=os.urandom(999); s.sendall(d); g=b""
    while len(g)<999:
        x=s.recv(999-len(g))
        if not x: raise SystemExit("closed")
        g+=x
    assert g==d; n+=1; time.sleep(1)
print("held",n)
E4
for m in $(seq MINUTES); do e=$((SECONDS+60)); f=0; r=0; b=0
  while [ $SECONDS -lt $((e-6)) ]; do r=$((r+1)); b=$((b+48))
    ns us timeout 60 python3 "$HERE/traffic.py" tcp 10.60.0.1 8080 24 2000000 >"$W/tr" 2>&1 || { f=$((f+1)); cat "$W/tr"; }; done
  ns us timeout 20 python3 "$HERE/traffic.py" udp 10.60.0.1 8053 500 1000 99 >"$W/tr" 2>&1 || { f=$((f+1)); tail -2 "$W/tr"; }
  if [ $((m % 5)) = 0 ] && [ $m -lt MINUTES ]; then if [ $((m % 10)) = 0 ]; then kill -9 "$(pid agent)"; start_agent fo; w=agent; else kill -9 "$(pid panel)"; start_panel; w=panel; fi; else w=''; fi
  [ $f = 0 ] || bad "minute $m: $f failed"; while [ $SECONDS -lt $e ]; do sleep .5; done
  echo "minute $m: $r rounds, $((b*2)) MB both ways; MB engine $(rss ir) $(rss fo) panel $(rss panel) agent $(rss agent); files $(fds ir) $(fds fo) $(fds panel) $(fds agent) ${w:+| killed $w}"
done
wait $held; grep -q held "$W/held" && ok "one connection held through everything, $(cat "$W/held") exchanges" || bad "held connection: $(cat "$W/held")"
panel node list | grep -q connected && ok 'node connected at the end' || bad 'node'
panel export "$W/x/o.json" >/dev/null && python3 -Ic 'import json,sys;d=json.load(open(sys.argv[1]));print("PASS  observation has",len(d["rows"]),"rows")' "$W/x/o.json" || bad 'export'
grep -hiE 'panick' "$W"/*/*log && bad panic || ok 'no panics'
E2
} | sed "s/MINUTES/$M/g" >"$L"
bash "$L"
