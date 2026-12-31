#!/usr/bin/env bash
# The optional HEKATON accelerator on a DISPOSABLE systemd machine without TITAN.
# usage: accel.sh ARCHIVE [OLD_ARCHIVE]     OLD_ARCHIVE: a version without it, for the rollback
set -u
A=$(realpath "$1") O=${2:+$(realpath "$2")}; F=0
ok() { echo "PASS  $*"; }; bad() { echo "FAIL  $*"; F=1; }
[ ! -e /usr/local/bin/titan ] || { echo 'TITAN is already installed here' >&2; exit 2; }
W=$(mktemp -d); mkdir "$W/new" "$W/old"; tar xzf "$A" -C "$W/new"; N=$(echo "$W"/new/*)
CC=/proc/sys/net/ipv4/tcp_available_congestion_control
here() { grep -qw hekaton $CC; }
snap() { sysctl -a 2>/dev/null | grep -E '^net\.(core|ipv4\.(tcp|ip_)|ipv6\.conf\.all)' | grep -v 'available_congestion\|allowed_congestion\|tcp_mem\|udp_mem'; }
st() { titan status "$1" | sed -n "s/^$2 *: //p"; }
up() { local _; for _ in $(seq 40); do [ "$(st peer Status)" = Connected ] && return 0; sleep 1; done; return 1; }
uname -r; snap >"$W/before"
if [ -n "$O" ]; then tar xzf "$O" -C "$W/old"; "$W"/old/*/install.sh >/dev/null; fi
"$N/install.sh" >/dev/null && ok 'installed' || bad install
here && bad 'loaded without being asked' || ok 'not loaded unless asked'
systemctl is-enabled -q titan-accel && bad 'enabled without being asked' || ok 'not enabled unless asked'
T=$(titan create --transport hekaton --role iran --port 7000 --forward 9443=9444 | awk -F': ' '/^Pairing token/{print $2}')
titan create --transport hekaton --role foreign --server 127.0.0.1 --port 7000 --token "$T" --name peer >/dev/null
python3 -c '
import socketserver
class H(socketserver.BaseRequestHandler):
    def handle(self):
        while d := self.request.recv(65536): self.request.sendall(d)
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("127.0.0.1", 9444), H).serve_forever()' & py=$!
sleep 1; traffic() { python3 -c '
import socket, os, threading
s = socket.create_connection(("127.0.0.1", 9443)); s.settimeout(30); d = os.urandom(5000000); g = b""
threading.Thread(target=lambda: (s.sendall(d), s.shutdown(1))).start()
while x := s.recv(65536): g += x
assert g == d'; }
up && traffic && ok "works without it: $(st peer 'Link control')" || bad "without: $(titan status peer)"
if o=$(titan accel enable 2>&1); then
  here && ok 'loaded on request' || bad "$o"
  titan restart hekaton-1 >/dev/null; titan restart peer >/dev/null; sleep 2; up && traffic && [[ $(st peer 'Link control') == *ccelerator* || $(st peer 'Link control') == *HEKATON* ]] && ok "tunnel uses it: $(st peer 'Link control')" || bad "with: $(titan status peer)"
  titan accel status
  "$N/install.sh" >/dev/null && here && ok 'survives a repeated installation' || bad 'reinstall'
  systemctl restart titan-accel && here && up && ok 'reload with running tunnels' || bad 'reload'
  titan accel disable >/dev/null && ! here && ok 'unloaded on request' || bad 'disable'
  up && traffic && ok 'traffic goes on' || bad 'traffic after disable'
  titan accel enable >/dev/null
else
  ok "refused by this kernel: $o"; here && bad 'but loaded'
  up && traffic && ok 'the tunnel is not affected' || bad 'tunnel'
fi
snap >"$W/after"; diff "$W/before" "$W/after" >"$W/d" && ok 'no network setting changed' || bad "settings: $(cat "$W/d")"
if [ -n "$O" ]; then
  bash /usr/local/lib/titan/update.sh --rollback --yes >"$W/rb" 2>&1 && bad 'rollback with a HEKATON tunnel' || ok "rollback refused while HEKATON tunnels exist"
  titan delete peer >/dev/null; titan delete hekaton-1 >/dev/null
  bash /usr/local/lib/titan/update.sh --rollback --yes >"$W/rb" 2>&1 && ! here && [ ! -e /usr/local/lib/titan/titan-accel ] && [ ! -e /etc/systemd/system/titan-accel.service ] && ok "rolled back to $(titan version), accelerator gone" || bad "rollback: $(cat "$W/rb")"
  "$N/install.sh" --accel >/dev/null && ok 'upgraded with --accel' || bad 'install --accel'
fi
kill $py; "$N/uninstall.sh" --yes --purge >/dev/null; here && bad 'still loaded after uninstall' || ok 'uninstalled and unloaded'
[ -z "$(ls -d /sys/fs/bpf/titan* /etc/systemd/system/*titan* /etc/systemd/system/*/titan* /usr/local/lib/titan 2>/dev/null)" ] && ok 'nothing left' || bad "left: $(ls -d /sys/fs/bpf/titan* /etc/systemd/system/*titan* /usr/local/lib/titan 2>/dev/null)"
rm -rf "$W"; exit $F
