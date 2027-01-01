#!/usr/bin/env bash
# The way of a person: the menu on the Iran server, its code pasted into the menu on the foreign server.
# usage: code.sh METHOD [BLOCK]   METHOD: direct.N reverse.N vip.N spoof (N = number in the menu)
#        BLOCK: protocols the line between the servers drops, for example "udp tcp"
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
BIN=$(realpath "$BIN") M=$1 BLOCK=${2:-}
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 fo eth0
ns us ip addr add 198.51.100.2/24 dev eth0; ns ir ip addr add 198.51.100.1/24 dev pub0
ns ir ip addr add 192.0.2.1/24 dev eth0; ns fo ip addr add 192.0.2.2/24 dev eth0
ns ir ip route add default via 192.0.2.2; ns fo ip route add default via 192.0.2.1
for p in $BLOCK; do ns fo iptables -A INPUT -i eth0 -p $p -j DROP; ns fo iptables -A OUTPUT -o eth0 -p $p -j DROP; done
engine ir || exit 1; engine fo || exit 1
ns fo python3 "$HERE/traffic.py" serve 443 443 >/dev/null & PIDS+=($!)
printf 'address = "192.0.2.1"\n' >"$W/ir/etc/panel.toml"
m() { local n=$1; shift; TITAN_RUN=$W/$n/run TITAN_CONFIG=$W/$n/etc TITAN_BIN=$BIN MENU=$HERE/../scripts/menu.sh ns "$n" python3 -c "
import sys,os; sys.path.insert(0,'$HERE'); import menu
print(menu.session(dict(os.environ), $1, 60))"; }
S='Select: '; f=${M%.*} i=${M#*.}
case $f in
  direct)  Q="('$S','1'),('$S','$i'),('IP of the FOREIGN','192.0.2.2')";;
  reverse) Q="('$S','2'),('$S','$i'),('Tunnel port','')";;
  vip)     Q="('$S','3'),('$S','$i'),('IP of the FOREIGN','192.0.2.2')";;
  spoof)   Q="('$S','4'),('IP of the FOREIGN','192.0.2.2'),('of THIS server','203.0.113.5'),('of the FOREIGN server','203.0.113.9')";;
esac
o=$(m ir "[('$S','1'),('$S','1'),$Q,('Ports for users',''),('Keep it private',None),('Press Enter',''),('$S','0'),('Press Enter',''),('$S','0')]") && ok "$M: made on Iran" || { bad "$M Iran: $o"; exit; }
code=$(grep -oE '^[A-Za-z0-9+/=]{60,}$' <<<"$o"); [ -n "$code" ] && ok "a code of ${#code} characters" || bad "no code: $o"
o=$(m fo "[('$S','1'),('$S','2'),('Code: ','${code:0:${#code}-9}'),('not complete',None),('Press Enter',''),('$S','0'),('Press Enter',''),('$S','0')]") && ok 'half a code is refused' || bad "half: $o"
# As copied from a narrow screen: with line breaks.
wrapped=$(fold -w 40 <<<"$code" | paste -sd'~' | sed 's/~/\\n/g')
o=$(m fo "[('$S','1'),('$S','2'),('Code: ','$wrapped'),('Connected: ',None),('Press Enter',''),('$S','3'),('Which one','1'),('$S','1'),('Connected',None),('Press Enter',''),('$S','0'),('Press Enter',''),('$S','0')]") && ok "the code alone connects it${BLOCK:+, with $BLOCK blocked}" || { bad "foreign: $o"; t ir logs | tail -8; t fo logs | tail -8; }
n=$(t ir list | sed -nE 's/^1\.[[:space:]]+([A-Za-z0-9_-]+).*/\1/p'); check 'Iran says so too' wait_state ir "$n" Connected
check 'a user gets through port 443' ns us timeout 30 python3 "$HERE/traffic.py" tcp 198.51.100.1 443 3 300000
if [ -n "${TWICE:-}" ]; then
  # A second one with the same method to the same server.
  o=$(m ir "[('$S','1'),('$S','1'),$Q,('Ports for users','2020=443'),('Keep it private',None),('Press Enter',''),('$S','0'),('Press Enter',''),('$S','0')]") && ok 'a second one to the same server' || bad "second: $o"
  code=$(grep -oE '^[A-Za-z0-9+/=]{60,}$' <<<"$o")
  m fo "[('$S','1'),('$S','2'),('Code: ','$code'),('Connected: ',None),('Press Enter',''),('$S','0'),('Press Enter',''),('$S','0')]" >"$W/2" && ok 'connects as well' || { bad "second foreign: $(cat "$W/2")"; t ir logs | tail -8; t fo logs | tail -8; }
  check 'a user gets through its port' ns us timeout 30 python3 "$HERE/traffic.py" tcp 198.51.100.1 2020 3 300000
  check 'and still through the first one' ns us timeout 30 python3 "$HERE/traffic.py" tcp 198.51.100.1 443 3 300000
fi
if [ -n "${HOLD:-}" ]; then sleep "$HOLD"; check "still up after $HOLD s" wait_state ir "$n" Connected 2; check 'without a disconnect' bash -c "[ \$(grep -c 'went silent' $W/ir/log $W/fo/log | awk -F: '{s+=\$2} END{print s}') = 0 ]"; fi
