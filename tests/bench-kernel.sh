#!/usr/bin/env bash
# HEKATON and others against kernel tunnels on one emulated path (sch_netem). Relative numbers only.
# Kernel tunnels carry the users' own TCP end to end; reverse tunnels end it on both sides.
# usage: bench-kernel.sh [RATE_MBIT DELAY_MS LOSS%] SYSTEM...
#   SYSTEM: direct gre ipip wireguard hekaton tcp raptor quic.  Needs iperf3, python3; wg for wireguard
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish >/dev/null' EXIT
R=$1 D=$2 L=$3; shift 3; T=${SECS:-15}
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; ns $n sysctl -qw net.ipv4.tcp_wmem="4096 65536 33554432" net.ipv4.tcp_rmem="4096 131072 33554432" net.ipv4.tcp_no_metrics_save=1 net.ipv4.ip_forward=1; done
link us eth0 ir pub0; link ir eth0 fo eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0; ns us ip route add default via 10.60.0.1
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0; ns fo ip route add default via 10.50.0.1
for n in ir fo; do ns $n ethtool -K eth0 tso off gso off gro off tx-udp-segmentation off >/dev/null 2>&1
  ns $n tc qdisc add dev eth0 root handle 1: netem delay ${D}ms loss $L% rate ${R}mbit limit $((R*1000*D*2/8/1500 + R*1000*D/8/1500 + 30)) || exit 2; done
CC=$(grep -ow bbr /proc/sys/net/ipv4/tcp_available_congestion_control || echo cubic)
ns fo iperf3 -s >/dev/null 2>&1 & PIDS+=($!)
cat >"$W/req.py" <<'P'
import socket, sys, time, threading
if sys.argv[1] == "s":
    l = socket.create_server(("0.0.0.0", 5202), backlog=200)
    def one(c):
        with c:
            c.recv(300); c.sendall(b"x" * 30000)
    while True: threading.Thread(target=one, args=(l.accept()[0],), daemon=True).start()
r = []
for _ in range(40):
    t = time.time(); s = socket.create_connection((sys.argv[2], 5202), 20); s.sendall(b"r" * 300); n = 0
    while d := s.recv(65536): n += len(d)
    if n == 30000: r.append((time.time() - t) * 1000)
    s.close(); time.sleep(.15)
r.sort(); print(f"request p50 {r[len(r)//2]:.0f} p95 {r[int(len(r)*.95)-1]:.0f} ms, {40-len(r)} failed")
P
ns fo python3 "$W/req.py" s & PIDS+=($!)
engine ir; engine fo
up() { for n in ir fo; do ns $n ip link set $1 up; done; ns ir ip addr add 10.70.0.1/30 dev $1; ns fo ip addr add 10.70.0.2/30 dev $1; }
for s in "$@"; do H=10.70.0.2
  case $s in
    direct) H=10.50.0.2;;
    gre|ipip) ns ir ip link add x0 type $s local 10.50.0.1 remote 10.50.0.2 ttl 64 && ns fo ip link add x0 type $s local 10.50.0.2 remote 10.50.0.1 ttl 64 || { echo "$s | not available"; continue; }; up x0;;
    wireguard) ns ir ip link add x0 type wireguard && ns fo ip link add x0 type wireguard || { echo "$s | not available"; continue; }
      for n in ir fo; do wg genkey >"$W/$n.k"; wg pubkey <"$W/$n.k" >"$W/$n.p"; done
      ns ir wg set x0 listen-port 51820 private-key "$W/ir.k" peer "$(cat "$W/fo.p")" allowed-ips 0.0.0.0/0 endpoint 10.50.0.2:51820
      ns fo wg set x0 listen-port 51820 private-key "$W/fo.k" peer "$(cat "$W/ir.p")" allowed-ips 0.0.0.0/0 endpoint 10.50.0.1:51820; up x0;;
    *) H=10.60.0.1; tok=$(t ir create --transport $s --role iran --port 7000 --forward 5201,5202 --name x | awk -F': ' '/^Pairing token/{print $2}')
      t fo create --transport $s --role foreign --server 10.50.0.1 --port 7000 --token "$tok" --name x >/dev/null; wait_state ir x Connected 40 >/dev/null || { echo "$s | not connected"; t ir delete x; t fo delete x; continue; }; sleep 3;;
  esac
  # Users of kernel tunnels come from the tunnel address (NAT-less route back).
  [ $H = 10.70.0.2 ] && { ns ir ip route replace 10.60.0.0/24 dev pub0; ns fo ip route replace 10.60.0.0/24 dev x0; ns us ip route replace 10.70.0.0/30 via 10.60.0.1; }
  [ $H = 10.50.0.2 ] && ns fo ip route del 10.60.0.0/24 2>/dev/null
  for f in 1 8; do ns us iperf3 -c $H -t $T -P $f -R -C $CC -J 2>/dev/null | python3 -c 'import json,sys
try: print(f"'$s' | dl'$f' {json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6:.1f} Mbit/s")
except Exception as e: print("'$s' | dl'$f' FAILED", e)'; done
  echo "$s | $(ns us python3 "$W/req.py" c $H 2>&1 | tail -1)"
  case $s in gre|ipip|wireguard) for n in ir fo; do ns $n ip link del x0; done;; direct) ;; *) t ir delete x >/dev/null; t fo delete x >/dev/null;; esac
done
