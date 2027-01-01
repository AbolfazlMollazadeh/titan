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
V=$("$BIN" version | awk '{print $2}'); S='Select a number: '
o=$(m ir "[('v$V',None),('No web panel is set up',None),('0. Connection test',None),('1. Tunnels',None),('2. Spoof tester',None),('3. Set up the web panel',None),('4. Connect to a panel',None),('5. Uninstall',None),('6. Exit',None),('$S','9'),('enter a number between 0 and 6.',None),('$S','abc'),('enter a number',None),('$S','99999999999999999999'),('enter a number',None),('$S','4'),('Code: ','nonsense'),('join code',None),('Press Enter',''),('No web panel',None),('$S','6')]") && ok 'without a panel: three things, wrong input is asked again' || bad "none: $o"
n=0; for x in 'Port Forwarding' Diagnostics HAProxy; do [[ $o != *"$x"* ]] || n=1; done; [ $n = 0 ] && ok 'no tunnels, ports or tests outside the panel' || bad "still there: $o"
: >"$W/fo/etc/node.toml"
o=$(m fo "[('This server is a node',None),('web panel on your Iran server',None),('0. Connection test',None),('1. Tunnels',None),('2. Spoof tester',None),('6. Exit',None),('$S','4'),('Leave the panel? (y/N): ','n'),('Press Enter',''),('$S','6')]") && ok 'node: says so, leaving asks first' || bad "node: $o"
[ -f "$W/fo/etc/node.toml" ] && ok 'No keeps the node' || bad 'node.toml is gone'

# Panel (Iran) server: the command-line tunnel MANAGER — create, list, delete.
printf 'address = "192.0.2.1"\n' >"$W/ir/etc/panel.toml"
o=$(m ir "[('0. Connection test',None),('1. Tunnels',None),('7. Exit',None),('$S','1'),('1. Make a tunnel',None),('$S','1'),('3. VIP',None),('$S','3'),('1. ICMP',None),('$S','1'),('Made for what?',None),('$S',''),('Tunnel port',''),('IP of the FOREIGN server','192.0.2.2'),('Ports for users','2053=443'),('Make it (y/N): ','y'),('Now on the FOREIGN server',None),('Press Enter',''),('3. My tunnels',None),('$S','3'),('Which one','1'),('6. Delete',None),('$S','6'),('Delete ','y'),('Press Enter',''),('No tunnels',None),('$S','0'),('Press Enter',''),('$S','7')]") && ok 'panel menu: creates, lists and deletes from the CLI' || bad "manager: $o"
rm -f "$W/ir/etc/panel.toml"
