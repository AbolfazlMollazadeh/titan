#!/usr/bin/env bash
# One panel, two Iran and two foreign servers: roles, tunnels between two nodes that do not
# touch the panel's server, forwarded ports, comparison, partial failures, clean-up.
# usage: fleet.sh [STAGE...]     stages: base ip link balance compare paths failures cli (default: these), find, narrow (large packets vanish; PROBING=1: with tcp_mtu_probing)
# OLD=DIR OLDN="f1 ..." runs the engine and agent of these servers from an older release, for the stage mixed.
# HOLD=1 leaves everything running for a browser until Enter is pressed.
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
D=$(dirname "$BIN")
ip netns add ${P}sw; ns sw ip link set lo up; ns sw ip link add br0 type bridge; ns sw ip link set br0 up
i=0; for n in i1 i2 f1 f2 us; do
  i=$((i+1)); ip netns add $P$n; ns $n ip link set lo up; link $n eth0 sw p$n; ns sw ip link set p$n master br0
  ns $n ip addr add 10.70.0.$i/24 dev eth0
done
# A long way between the groups, with room for a real rate.
for n in f1 f2; do ns $n tc qdisc add dev eth0 root netem delay 10ms limit 50000 2>/dev/null || true; done
for n in f1 f2; do ns $n python3 "$HERE/traffic.py" serve 443,8443 5353 >/dev/null & PIDS+=($!); done
export TITAN_NO_START=1 TITAN_NODES=$W/nodes MALLOC_MMAP_THRESHOLD_=131072 MALLOC_ARENA_MAX=2
mkdir -p "$W/nodes" "$W/x"; echo package >"$W/nodes/titan-node-linux-amd64.tar.gz"
old() { [ -n "${OLD:-}" ] && [[ " ${OLDN:-f1} " == *" $1 "* ]]; }
for n in i1 i2 f1 f2; do if old $n; then new=$BIN; BIN=$OLD/titan; engine $n; BIN=$new; else engine $n; fi; done
penv() { env TITAN_RUN=$W/i1/run TITAN_CONFIG=$W/i1/etc/tunnels TITAN_PANEL_DATA=$W/i1/data TITAN_PANEL_RUN=$W/i1/prun "$@"; }
panel() { penv ip netns exec ${P}i1 "$D/titan-panel" "$@"; }
agent() { local n=$1; shift; TITAN_RUN=$W/$n/run TITAN_CONFIG=$W/$n/etc/tunnels ns "$n" "$D/titan-agent" "$@"; }
start_panel() { penv ip netns exec ${P}i1 "$D/titan-panel" serve >>"$W/i1/plog" 2>&1 & echo $! >"$W/i1/ppid"; PIDS+=($!); for _ in $(seq 50); do panel status 2>/dev/null | grep running | grep -qv 'not running' && return; sleep .1; done; cat "$W/i1/plog"; return 1; }
start_agent() { TITAN_RUN=$W/$1/run TITAN_CONFIG=$W/$1/etc/tunnels ip netns exec $P$1 "$(old $1 && echo "$OLD" || echo "$D")/titan-agent" run >>"$W/$1/alog" 2>&1 & echo $! >"$W/$1/apid"; PIDS+=($!); }
PW='Midnight-glass-2026'
echo "$PW" | panel setup --yes --port 9443 --path labpath1 --address 10.70.0.1 --password-stdin >/dev/null || { bad 'panel setup'; exit; }
start_panel || exit
join() { agent "$1" join "$(panel node add "$2" ${3:-} | sed -n 's/.*titan node join //p')" --no-start >"$W/x/join-$1" && start_agent "$1"; }
join i2 'Tehran 2' --iran; join f1 'Frankfurt'; join f2 'Helsinki'
check 'three nodes connect' bash -c "for i in \$(seq 50); do [ \$(TITAN_PANEL_RUN=$W/i1/prun TITAN_CONFIG=$W/i1/etc/tunnels ip netns exec ${P}i1 $D/titan-panel node list | grep -c connected) = 3 ] && exit 0; sleep .2; done; cat $W/*/alog; exit 1"
check 'an Iran node knows its role' grep -q 'additional Iran' "$W/x/join-i2"
printf '%s\n' "NS=$P" "W=$W" "PW=$PW" >"${LABINFO:-$W/x/info}"
if [ -n "${HOLD:-}" ]; then echo ready; read -r _; exit; fi
stage() { ns us python3 -I "$HERE/fleet_api.py" "$W" "$PW" "$P" "$1" 2>&1 | tee "$W/x/$1"; PASS=$((PASS+$(grep -c ^PASS "$W/x/$1"))); FAIL=$((FAIL+$(grep -c -E '^(FAIL|Traceback)' "$W/x/$1"))); }
cli() { # the same from the command line of root
  local o; w() { for _ in $(seq 120); do panel tunnels | grep -q "^$1 .*connected" && return; sleep .25; done; panel tunnels; return 1; }
  o=$(panel node list); grep -q 'Tehran 2 .*iran .*connected' <<<"$o" && ok 'node list shows the role' || bad "node list: $o"
  check 'tunnel add between two nodes' panel tunnel add 'Tehran 2' Frankfurt hekaton --name line --ports 8443=443
  check 'it connects' w line@1
  o=$(panel tunnel add 'Tehran 2' Helsinki tcp --port 7000 2>&1) && bad "taken port accepted: $o" || { [[ $o == *'free: '* && $o == *'nothing was created'* ]] && ok 'a taken port is refused with alternatives' || bad "$o"; }
  check 'direct tunnel with a port' panel tunnel add 0 Helsinki icmp --name flat --ports 8090=443; check 'it connects' w flat
  o=$(panel speed line --megabytes 200 --seconds 2 2>&1); grep -qE 'Download +: [0-9.]+ Mbit' <<<"$o" && ok 'speed' || bad "speed: $o"
  check 'MTU set and verified' panel mtu flat --set 1300; o=$(panel mtu flat 2>&1); grep -q 'mtu flat --set 1468' <<<"$o" && ok 'MTU check' || bad "mtu: $o"
  o=$(panel test 'Tehran 2' Helsinki --dry); [[ $(grep -c '^  ' <<<"$o") == 16 ]] && ok 'plan names all sixteen protocols' || bad "$o"
  o=$(panel test 'Tehran 2' Helsinki --protocols tcp,udp --seconds 2 2>&1); echo "$o"; grep -q 'Best overall *: [a-z]' <<<"$o" && grep -q 'Measured 2 of 2' <<<"$o" && ok 'comparison' || bad 'comparison'
  o=$(panel test 'Tehran 2' Helsinki --protocols tcp --megabytes 5 --seconds 2 2>&1); [[ $o == *'no effect'* && $o == *'Best overall'* ]] && ok 'an old --megabytes is accepted and has no effect' || bad "$o"
  check 'history' bash -c "[ \$(TITAN_PANEL_RUN=$W/i1/prun $D/titan-panel tests | wc -l) -ge 3 ]"
}
for s in ${*:-base ip link balance compare paths failures cli}; do if [ "$s" = cli ]; then cli; else stage "$s"; fi; done
check 'no secret in any log' bash -c "! grep -aE 'Midnight.glass|titannode[12]_|titan1_' $W/*/plog $W/*/log $W/*/alog"
