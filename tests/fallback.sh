#!/usr/bin/env bash
# Fallback: a tunnel loses packets, or is cut off, and users go on over the next protocol.
# usage: fallback.sh loss|cut FIRST SECOND [THIRD]     transports, e.g. tcp hekaton ws
# OLD=BINARY: an older release on the foreign server.
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
HOW=$1; shift; NEW=$BIN
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 fo eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns fo python3 "$HERE/traffic.py" serve 443 443 >/dev/null & PIDS+=($!)
engine ir; BIN=${OLD:-$BIN}; engine fo; BIN=$NEW
q() { local n=$1; shift; ip netns exec $P$n python3 -I "$HERE/ctl.py" "$W/$n/run/control.sock" "$@"; }
i=0; names=
for T in "$@"; do i=$((i+1)); n=d$i; port=$((7000+i)); names+=${names:+,}$n
  case $T in
    tcp|ws|wss|hekaton)
      tok=$(t ir create --transport $T --name $n --role iran --port $port --forward $((8100+i))=443 | awk -F': ' '/^Pairing token/{print $2}')
      check "$T" t fo create --transport $T --name $n --role foreign --server 10.50.0.1 --port $port --token "$tok" --allow-ports 443 ;;
    *) o=$(q ir "{\"op\":\"create\",\"spec\":{\"role\":\"iran\",\"transport\":\"$T\",\"name\":\"$n\",\"remote\":\"10.50.0.2\",\"port\":$port,\"address\":\"10.9.$i.1/30\",\"peer_address\":\"10.9.$i.2\"}}")
      check "$T" q fo "{\"op\":\"create\",\"spec\":{\"role\":\"foreign\",\"transport\":\"$T\",\"name\":\"$n\",\"remote\":\"10.50.0.1\",\"port\":$port,\"address\":\"10.9.$i.2/30\",\"peer_address\":\"10.9.$i.1\",\"allow_ports\":\"443\",\"token\":\"$(python3 -Ic 'import json,sys;print(json.loads(sys.argv[1])["token"])' "$o")\"}}" ;;
  esac
done
for k in $(seq $i); do check "tunnel $k connects" wait_state ir d$k Connected 20; done
refute 'a loss limit needs an order' t ir balancer save both --ports 8080=443 --tunnels $names --strategy least --max-loss 5
check 'fallback in this order, at 5 % loss' t ir balancer save both --ports 8080=443 --tunnels $names --strategy failover --max-loss 5
g() { t ir balancer list --json 2>/dev/null | python3 -Ic "import json,sys;g=json.load(sys.stdin)[0];m=g['members'];print($1)"; }
one() { ns us timeout 9 python3 "$HERE/traffic.py" tcp 10.60.0.1 8080 1 100000; }
for _ in $(seq 30); do one >/dev/null 2>&1 && break; sleep .2; done; check 'users get through' one
# Users that never stop: they show the loss of a tunnel over TCP.
load() { while [ -d "$W" ]; do ns us timeout 20 python3 "$HERE/traffic.py" tcp 10.60.0.1 8080 4 600000 >/dev/null 2>&1; sleep .3; done; }
load & PIDS+=($!)
serves() { for _ in $(seq $(($2*4))); do [ "$(g "g['serving']")" = "$1" ] && return; sleep .25; done; g "g['serving'],[(x['state'],x['loss_percent'],x['avoided']) for x in m]"; return 1; }
sleep 14; check 'a good line is left alone' serves d1 1
[ "$(g "m[0]['total']>3 and not any(x['total'] for x in m[1:])")" = True ] && ok 'the others have no users' || bad "$(g "[x['total'] for x in m]")"
trouble() { # tunnel per cent : in both directions
  local p=$((7000+$1)); ns fo nft add table ip x$1; for c in input output; do ns fo nft "add chain ip x$1 $c { type filter hook $c priority 0; }"
    for d in sport dport; do ns fo nft add rule ip x$1 $c meta l4proto { tcp, udp } th $d $p $([ $2 = 100 ] || echo "numgen random mod 100 < $2") drop; done; done; }
# Error correction repairs a lot; what it repairs is no reason to leave.
if [ "$HOW" = loss ]; then L=12 LIMIT=45; case $1 in *udp) L=40;; esac; else L=100 LIMIT=20; fi
T0=$(date +%s); trouble 1 $L; check "$L % of tunnel 1 are dropped: tunnel 2 takes over" serves d2 60; D=$(($(date +%s)-T0)); echo "      after $D s: $(g "[(x['state'],x['loss_percent'] and round(x['loss_percent'],1)) for x in m]")"
[ $D -le $LIMIT ] && ok "within $LIMIT s" || bad "$D s"
a=$(g "m[1]['total']"); check 'users get through' one; [ "$(g "m[1]['total']")" -gt "$a" ] && ok '...over tunnel 2' || bad 'not over tunnel 2'
t ir logs d1 | grep -q 'new users go over d2' && ok 'the log says so' || bad "$(t ir logs d1 | tail -3)"
if [ $i = 3 ]; then trouble 2 100; check 'tunnel 2 is cut off as well: tunnel 3' serves d3 25; check 'users get through' one; ns fo nft delete table ip x2; fi
T0=$(date +%s); ns fo nft delete table ip x1
if [ -n "${BACK-1}" ]; then check 'the line is good again: tunnel 1 is back' serves d1 150; D=$(($(date +%s)-T0)); echo "      after $D s"; [ $D -ge 45 ] && ok 'not at once' || bad "after $D s already"; check 'users get through' one; fi
