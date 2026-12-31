#!/usr/bin/env bash
# Why does the panel hang when a new tunnel is made? Run on the Iran server. Reads only, changes nothing.
#   bash <(curl -fsSL https://raw.githubusercontent.com/AbolfazlMollazadeh/titan/main/scripts/panel-check.sh)
# Addresses are left out of what it prints.
set -u
RUN=${TITAN_RUN:-/run/titan} CONF=${TITAN_CONFIG:-/etc/titan/tunnels}
CONF=${CONF%/tunnels}
[[ $EUID -eq 0 ]] || { echo 'run as root (sudo -i first)'; exit 1; }
command -v titan-panel >/dev/null || { echo 'Run this on the server of the web panel (Iran).'; exit 1; }
took() { local a b r o; a=$(date +%s%N); o=$(timeout 60 "$@" 2>&1); r=$?; b=$(date +%s%N); echo "   $(((b - a) / 1000000)) ms, code $r: $(head -n1 <<<"$o" | cut -c1-200)"; }
ask() { python3 -I - "$RUN/control.sock" <<'P'
import socket, sys, json
s = socket.socket(socket.AF_UNIX); s.settimeout(50); s.connect(sys.argv[1]); s.sendall(b'{"op":"capabilities"}\n')
b = b""
while not b.endswith(b"\n"):
    x = s.recv(65536)
    if not x: break
    b += x
print(len(b), "bytes,", "ok" if b'"methods"' in b else b[:150])
P
}
export -f ask; export RUN
L=$(mktemp); trap 'rm -f "$L"' EXIT
main() {
  echo "== $(titan version 2>/dev/null) | $(. /etc/os-release; echo "$PRETTY_NAME") | $(uname -r) | mtu_probing $(cat /proc/sys/net/ipv4/tcp_mtu_probing)"
  echo "== services: $(systemctl is-active titan titan-panel 2>/dev/null | tr '\n' ' ') restarts $(systemctl show -p NRestarts --value titan-panel 2>/dev/null)"
  echo '== this server alone'; took bash -c ask
  echo '== nodes'; titan-panel node list
  titan-panel node list --json 2>/dev/null | python3 -I -c '
import json,sys
try: d=json.load(sys.stdin)
except Exception: d=[]
for n in (d.get("nodes",[]) if isinstance(d,dict) else d):
    if n.get("online") and n.get("role")!="iran": print(n["name"])' >/tmp/.titan-nodes.$$
  while read -r n; do echo "== with $n"; took titan-panel test 0 "$n" --dry </dev/null; done </tmp/.titan-nodes.$$
  rm -f /tmp/.titan-nodes.$$
  p=$(sed -n 's/^port *= *//p' "$CONF/panel.toml" | head -n1)
  echo '== connections to the panel'; ss -tinH state established "sport = :$p" | sed 's/^[ \t]*//' | grep -oE '^[0-9]+ +[0-9]+|\b(rto|rtt|mss|pmtu|advmss|cwnd|bytes_sent|bytes_retrans|bytes_received|retrans|lost|lastrcv|backoff):[^ ]+' | tr '\n' ' ' | sed -E 's/(^| )([0-9]+ +[0-9]+) /\n   queue \2 /g'; echo
  echo '== last messages'; journalctl -u titan-panel -n 20 --no-pager -o cat 2>/dev/null; journalctl -u titan -n 8 --no-pager -o cat 2>/dev/null
}
main 2>&1 | sed -E 's/([0-9]{1,3}\.){3}[0-9]{1,3}/IP/g; s/([0-9a-fA-F]{1,4}:){3,}[0-9a-fA-F:]+/IP6/g; s/titannode[12]_[A-Za-z0-9_-]+/CODE/g'
echo '== end. Send all of this.'
