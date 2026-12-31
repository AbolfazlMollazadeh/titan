#!/usr/bin/env bash
# What `titan` shows on a server without a panel and on a node. With a panel: tests/install_ask.py on a virtual machine.
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
BIN=$(realpath "$BIN")
for n in ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link ir eth0 fo eth0; ns ir ip addr add 192.0.2.1/24 dev eth0; ns fo ip addr add 192.0.2.2/24 dev eth0
ns ir ip route add default via 192.0.2.2; ns fo ip route add default via 192.0.2.1
engine ir || exit 1; engine fo || exit 1
m() { local n=$1; shift; TITAN_RUN=$W/$n/run TITAN_CONFIG=$W/$n/etc TITAN_BIN=$BIN MENU=$HERE/../scripts/menu.sh ns "$n" python3 -c "
import sys,os; sys.path.insert(0,'$HERE'); import menu
print(menu.session(dict(os.environ), $1))"; }
V=$("$BIN" version | awk '{print $2}'); S='Select: '
o=$(m ir "[('TITAN TUNNEL v$V',None),('No web panel is set up',None),('1. Set up the web panel here',None),('2. Connect this server to a panel',None),('3. Uninstall',None),('0. Exit',None),('$S','9'),('Enter a number between 0 and 3.',None),('$S','abc'),('Enter a number',None),('$S','99999999999999999999'),('Enter a number',None),('$S','2'),('Code: ','nonsense'),('join code',None),('Press Enter',''),('No web panel',None),('$S','0')]") && ok 'without a panel: three things, wrong input is asked again' || bad "none: $o"
n=0; for x in Tunnels 'Port Forwarding' Diagnostics HAProxy; do [[ $o != *"$x"* ]] || n=1; done; [ $n = 0 ] && ok 'no tunnels, ports or tests outside the panel' || bad "still there: $o"
: >"$W/fo/etc/node.toml"
o=$(m fo "[('This server is a node',None),('web panel on your Iran server',None),('1. Test the connection',None),('$S','2'),('Leave the panel? (y/N): ','n'),('Press Enter',''),('$S','0')]") && ok 'node: says so, leaving asks first' || bad "node: $o"
[ -f "$W/fo/etc/node.toml" ] && ok 'No keeps the node' || bad 'node.toml is gone'

# Panel (Iran) server: the command-line tunnel builder, and the ready foreign command it prints.
printf 'address = "192.0.2.1"\n' >"$W/ir/etc/panel.toml"
o=$(m ir "[('1. Create a tunnel (command line)',None),('$S','1'),('VIP ICMP',None),('2. Spoof',None),('$S','1'),('name for it','' ),('Public IP of the FOREIGN server','192.0.2.2'),('Ports for users','2053=443'),('Now run this on the FOREIGN server',None),('--role foreign --remote 192.0.2.1 --token - --allow-ports 443',None),('Press Enter',''),('$S','0')]") && ok 'panel menu: builds a tunnel and prints the foreign command' || bad "builder: $o"
rm -f "$W/ir/etc/panel.toml"
