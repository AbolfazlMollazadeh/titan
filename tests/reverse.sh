#!/usr/bin/env bash
# Reverse transport integration test: user -> Iran -> tunnel -> Foreign -> service
# usage: reverse.sh TRANSPORT        SRV=fd50::1 runs the tunnel over IPv6
set -u
. "$(dirname -- "$0")/lib.sh"
T=$1 SRV=${SRV:-10.50.0.1}
trap 'finish; [ $FAIL = 0 ]' EXIT
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 fo eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
case $SRV in *:*) ns ir ip addr add fd50::1/64 dev eth0 nodad; ns fo ip addr add fd50::2/64 dev eth0 nodad;; esac
TR=(python3 "$HERE/traffic.py")
ns fo "${TR[@]}" serve 443,8443,9001,9002,9003 53,443 >"$W/svc" & PIDS+=($!)
ns fo iperf3 -s -p 5201 >/dev/null & PIDS+=($!)
engine ir || exit 1; engine fo || exit 1
echo "== $T via $SRV"

OUT=$(t ir create --transport "$T" --role iran --port 7000 --forward "443/both,8443,9001-9003=9001-9003,2222=22,53/udp,5201/both" 2>&1) || { bad "create iran: $OUT"; exit; }
ok "Iran tunnel created"
TOKEN=$(awk -F': ' '/^Pairing token/{print $2}' <<<"$OUT")
N=$T-1
check "Iran reports Waiting before any peer exists" wait_state ir $N Waiting 3
grep -qF -e "$TOKEN" "$W/ir/log" && bad "token leaked to log" || ok "token absent from log"
t ir status $N --json | grep -qE -e "${TOKEN:55:25}|secret" && bad "secret in status" || ok "status contains no secret"

t ir status $N 2>"$W/pipe" | true; [ -s "$W/pipe" ] && bad "closed output pipe: $(head -c 200 "$W/pipe")" || ok "closed output pipe is quiet"

echo "-- authentication"
# A valid-looking token with a different secret/fingerprint
BADTOK=$(t us --help >/dev/null; mkdir -p "$W/x/etc"; engine us >/dev/null; t us create --transport "$T" --role iran --port 7100 --forward 1 | awk -F': ' '/^Pairing token/{print $2}'; t us delete $N >/dev/null)
echo "$BADTOK" | t us create --transport "$T" --role foreign --server 10.60.0.1 --port 7000 --token - --name rogue >/dev/null
refute "wrong server identity never connects" wait_state us rogue Connected 4
check "client explains identity mismatch" bash -c "TITAN_RUN=$W/us/run ip netns exec ${P}us $BIN logs rogue | grep -qiE 'identity|token'"
t us delete rogue >/dev/null
refute "damaged token rejected locally" t us create --transport "$T" --role foreign --server 10.60.0.1 --port 7000 --token "${TOKEN}x"
check "garbage on tunnel port is survived" bash -c "head -c 20000 /dev/urandom | ip netns exec ${P}us timeout 3 nc -w1 10.60.0.1 7000; head -c 1200 /dev/urandom | ip netns exec ${P}us nc -u -w1 10.60.0.1 7000; true"
check "Iran still Waiting after hostile input" wait_state ir $N Waiting 2

echo "-- pairing"
echo "$TOKEN" | t fo create --transport "$T" --role foreign --server $SRV --port 7000 --token - >/dev/null && ok "Foreign tunnel created" || bad "Foreign create"
check "Foreign Connected" wait_state fo $N Connected; check "Iran Connected" wait_state ir $N Connected
grep -rq "enrollment" "$W/ir/etc" && bad "token not consumed" || ok "one-time token consumed on Iran"
grep -rq "enrollment" "$W/fo/etc" && bad "token kept on Foreign" || ok "token secret erased on Foreign"
echo "$TOKEN" | t us create --transport "$T" --role foreign --server 10.60.0.1 --port 7000 --token - --name thief >/dev/null
refute "reused token is refused" wait_state us thief Connected 4
check "refusal reason shown to the operator" bash -c "TITAN_RUN=$W/us/run ip netns exec ${P}us $BIN logs thief | grep -q 'not authorized'"
check "legitimate peer unaffected" wait_state ir $N Connected 2
t us delete thief >/dev/null

echo "-- TCP"
SHOW=1
check "single small" ns us "${TR[@]}" tcp 10.60.0.1 443 1 1000
check "20 parallel x 2 MB" ns us "${TR[@]}" tcp 10.60.0.1 8443 20 2000000
check "500 parallel x 20 kB" ns us "${TR[@]}" tcp 10.60.0.1 9002 500 20000
SHOW=
check "refused target closes the user connection" ns us "${TR[@]}" refused 10.60.0.1 2222
echo "-- UDP"
SHOW=1
for s in 20 512 1100 1400 4000 30000; do check "echo" ns us "${TR[@]}" udp 10.60.0.1 53 200 $s 99; done
SHOW=
echo "-- policy"
check "restrict target ports on Foreign" t fo set $N allow_ports=443,8443
wait_state fo $N Connected >/dev/null; wait_state ir $N Connected >/dev/null
check "allowed port works" ns us "${TR[@]}" tcp 10.60.0.1 443 3 5000
check "denied port is closed" ns us "${TR[@]}" refused 10.60.0.1 9001
t fo set $N allow_ports=any >/dev/null; wait_state fo $N Connected >/dev/null; wait_state ir $N Connected >/dev/null

echo "-- configuration conflicts"
ns ir nc -lk 10.60.0.1 6666 >/dev/null & PIDS+=($!); sleep 0.3
refute "edit to a busy port fails" t ir set $N forward=443,6666
check "previous configuration restored" wait_state ir $N Connected 40
check "traffic after rollback" ns us "${TR[@]}" tcp 10.60.0.1 443 3 5000
refute "second tunnel on the same port fails" t ir create --transport "$T" --role iran --port 7000 --forward 7777 --name dup
[ "$(find "$W/ir/etc/tunnels" "$W/ir/etc/rules" -name '*.toml' | wc -l)" = 2 ] && ok "failed create leaves no file" || bad "failed create left files"

echo "-- recovery"
engine_stop fo -KILL; check "Iran notices a killed peer" wait_state ir $N Reconnecting 45
engine fo; check "reconnects after peer crash" wait_state ir $N Connected 45
engine_stop ir -TERM && ok "Iran engine stops cleanly" || bad "Iran engine hung on SIGTERM"
engine ir; check "reconnects after Iran restart (config persisted)" wait_state fo $N Connected 45
wait_state ir $N Connected >/dev/null
check "traffic after both restarts" ns us "${TR[@]}" tcp 10.60.0.1 443 5 100000
t ir stop $N >/dev/null; check "stop" wait_state ir $N Stopped 3
refute "stopped tunnel does not listen" ns us nc -z -w1 10.60.0.1 443
t ir start $N >/dev/null; check "start" wait_state ir $N Connected 45

echo "-- built-in benchmark (functional check)"
export SHOW=1; check "bench" t ir bench $N; unset SHOW
check "delete" t ir delete $N
[ -z "$(ls "$W/ir/etc/tunnels")" ] && ok "configuration removed" || bad "configuration left behind"
grep -qi panic "$W"/*/log && bad "panic in log" || ok "no panics"
[ $FAIL = 0 ] || { echo "--- iran log"; tail -12 "$W/ir/log"; echo "--- foreign log"; tail -12 "$W/fo/log"; }
