#!/usr/bin/env bash
# The protocol scan between two servers, one line open, one filtered.   usage: protoscan.sh open | filtered | menu
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
BIN=$(realpath "$BIN") M=${1:-open}
for n in ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link ir eth0 fo eth0; ns ir ip addr add 192.0.2.1/24 dev eth0; ns fo ip addr add 192.0.2.2/24 dev eth0
is() { python3 -I -c 'import json,sys
v=json.load(open(sys.argv[1])); d={r["number"]:r for r in v["protocols"]}; w={k:r["result"] for k,r in d.items()}
assert eval(sys.argv[2]), (v["note"], {k:(r["result"],r["to_other"],r["from_other"],r["fault"]) for k,r in d.items()})' "$W/$1.json" "$2"; }
both() { ns fo "$BIN" --json protoscan 192.0.2.1 $2 >"$W/fo.json" & local w=$!; sleep 1; check 'ends' bash -c "ip netns exec ${P}ir '$BIN' --json protoscan 192.0.2.2 $1 >'$W/ir.json'"; wait $w; }
case $M in
  open) both --routing --routing
    for n in ir fo; do check "$n: an open line passes all thirty" is $n 'len(d)==30 and set(w.values())=={"GOOD"} and v["note"] is None'; done
    refute 'its own address is refused' ns ir "$BIN" protoscan 192.0.2.1 --wait 3
    refute 'nobody there: ends and says so' ns ir "$BIN" protoscan 192.0.2.2 --wait 3;;
  filtered)
    # Blocked both ways, blocked one way, frozen after a few, lossy.
    for p in 41 145; do ns fo iptables -A INPUT -p $p -j DROP; ns ir iptables -A INPUT -p $p -j DROP; done
    ns fo iptables -A INPUT -p 51 -j DROP
    ns fo iptables -A INPUT -p 141 -m limit --limit 1/hour --limit-burst 5 -j ACCEPT; ns fo iptables -A INPUT -p 141 -j DROP
    ns ir iptables -A INPUT -p 47 -m statistic --mode random --probability .1 -j DROP
    both --routing ''
    for n in ir fo; do check "$n: as filtered" is $n '[w[k] for k in (41,145,51,141,47)]==["BLOCKED","BLOCKED","ONE WAY ONLY","FREEZES","WEAK"] and len(d)==24 and all(x=="GOOD" for k,x in w.items() if k not in (41,145,51,141,47))'; done
    check 'says why the routing numbers are missing' is ir 'v["note"]';;
  menu)
    m() { local n=$1; shift; TITAN_RUN=$W/$n/run TITAN_CONFIG=$W/$n/etc TITAN_BIN=$BIN MENU=$HERE/../scripts/menu.sh ns "$n" python3 -c "
import sys,os; sys.path.insert(0,'$HERE'); import menu
print(menu.session(dict(os.environ), $1, 60))"; }
    engine ir || exit 1; engine fo || exit 1; S='Select a number: '
    steps() { echo "[('$S','0'),('$S','2'),('IP of the OTHER','$1'),('these six too','n'),('Pass both ways: 50 51 141',None),('Press Enter',''),('$S','6')]"; }
    m fo "$(steps 192.0.2.1)" >"$W/fo.txt" & w=$!; o=$(m ir "$(steps 192.0.2.2)") && ok 'menu on the Iran server' || bad "menu: $o"; wait $w && ok 'menu on the foreign server' || bad "$(cat "$W/fo.txt")"
    sed -n '/NO  PROTOCOL/,/Pass both/p' <<<"$o";;
esac
