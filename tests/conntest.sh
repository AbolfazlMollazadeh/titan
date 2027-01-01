#!/usr/bin/env bash
# The connection test between two servers.   usage: conntest.sh open | filtered | alone
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
BIN=$(realpath "$BIN") M=${1:-open}
for n in ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link ir eth0 fo eth0; ns ir ip addr add 192.0.2.1/24 dev eth0; ns fo ip addr add 192.0.2.2/24 dev eth0
DELAY=; ns ir tc qdisc add dev eth0 root netem delay 40ms limit 5000 2>/dev/null && DELAY=1
is() { python3 -I -c 'import json,sys
d={r["line"]:r for r in json.load(open(sys.argv[1]))["lines"]}; L=[r["line"] for r in json.load(open(sys.argv[1]))["lines"] if r["usable"]]
assert eval(sys.argv[2]), {k:(r["result"],r["to_other"],r["from_other"],r["rtt_ms"],r["fault"]) for k,r in d.items()}' "$W/$1.json" "$2"; }
if [ $M = alone ]; then
  refute 'nobody at the other end: ends and says so' ns ir "$BIN" conntest 192.0.2.2 --wait 3
  refute 'its own address is refused' ns ir "$BIN" conntest 192.0.2.1 --wait 3
  refute 'not an address' ns ir "$BIN" conntest example --wait 3; exit
fi
if [ $M = filtered ]; then
  rules() {
  ns fo iptables -F; ns ir iptables -F
  # As on real lines: the first packets from Iran pass, then TCP and UDP freeze. Others are blocked or lossy.
  for p in tcp udp; do ns fo iptables -A INPUT -i eth0 -p $p -m length --length 400: -m limit --limit 1/hour --limit-burst 5 -j ACCEPT; ns fo iptables -A INPUT -i eth0 -p $p -m length --length 400: -j DROP; done
  for p in 4 58 132; do ns fo iptables -A INPUT -i eth0 -p $p -j DROP; done; ns ir iptables -A INPUT -i eth0 -p 4 -j DROP; ns ir iptables -A INPUT -i eth0 -p 132 -j DROP
  ns ir iptables -A INPUT -i eth0 -p 47 -m statistic --mode random --probability .1 -j DROP
  }
  rules
  engine ir || exit 1; engine fo || exit 1
  m() { local n=$1; shift; TITAN_RUN=$W/$n/run TITAN_CONFIG=$W/$n/etc TITAN_BIN=$BIN MENU=$HERE/../scripts/menu.sh ns "$n" python3 -c "
import sys,os; sys.path.insert(0,'$HERE'); import menu
print(menu.session(dict(os.environ), $1, 120))"; }
  S='Select a number: ' TP="('Tunnel port',''),"; m fo "[('0. Connection test',None),('$S','0'),('$S','1'),('IP of the OTHER','192.0.2.1'),('best first',None),('make the tunnel','n'),('Press Enter',''),('$S','6')]" >"$W/fo.txt" & w=$!
  o=$(m ir "[('0. Connection test',None),('$S','0'),('$S','1'),('IP of the OTHER','192.0.2.2'),('best first',None),('make the tunnel','y'),('IRAN server',None),('$S',''),$TP('Ports for users',''),('Make it (y/N): ','y'),('Keep it private',None),('Press Enter',''),('$S','6')]") && ok 'menu: the test leads to a tunnel with the best method' || bad "menu: $o"
  rules; sed -n '/LINE/,/best/p' <<<"$o"; wait $w && ok 'the other end shows a result too' || bad "foreign: $(cat "$W/fo.txt")"
fi
ns fo "$BIN" --json conntest 192.0.2.1 >"$W/fo.json" & w=$!; sleep 1; check 'ends' ns ir "$BIN" --json conntest 192.0.2.2 </dev/null
ns fo true; wait $w
check 'foreign result' test -s "$W/fo.json"
if [ $M = open ]; then
  check 'an open line: all twenty good' is fo 'all(r["result"]=="GOOD" for r in d.values()) and len(L)==20-sum(r["note"] is not None for r in d.values())'
  check 'bandwidth measured' is fo 'all(r["down_mbps"] is not None and r["up_mbps"] is not None for r in d.values())'
  [ -z "$DELAY" ] && skip 'no netem here' || check 'the time of the way is right' is fo 'all(38<r["rtt_ms"]<60 for r in d.values())'
else
  check 'TCP, TLS, WS, HEKATON and UDP freeze' is fo 'all(d[k]["to_other"]>=d[k]["from_other"]<10 and not d[k]["usable"] for k in ("TCP","TLS","WS","HEKATON","UDP"))'
  check 'blocked, one way, lossy' is fo '[d[k]["result"] for k in ("IPIP","SCTP","Bare IP","GRE")]==["BLOCKED","BLOCKED","ONE WAY ONLY","WEAK"]'
  check 'ESP and ICMP recommended before GRE' is fo '[x for x in L if x in ("ICMP","GRE")]==["ICMP","GRE"] and len(L)>=11 and (d["ESP"]["note"] or L[0]=="ESP")'
fi
