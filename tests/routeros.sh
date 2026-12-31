#!/usr/bin/env bash
# Interoperability with a real MikroTik RouterOS 7 (for example CHR in a VM).
# usage: routeros.sh INTERFACE LOCAL4 ROUTER4 LOCAL6 ROUTER6
# The router must be reachable directly on INTERFACE and allow REST for "admin" without a password.
# LAB ONLY: creates and deletes tunnels and addresses on the router.
set -u
. "$(dirname -- "$0")/lib.sh"
I=$1 L4=$2 R4=$3 L6=$4 R6=$5
export TITAN_RUN=$W/run; mkdir -p "$W/etc"
"$BIN" engine --config "$W/etc" --run "$W/run" >"$W/log" 2>&1 & PIDS+=($!)
# shellcheck disable=SC2154
trap 'for n in $("$BIN" list --json | python3 -c "import json,sys; [print(t[\"name\"]) for t in json.load(sys.stdin)[\"tunnels\"]]"); do "$BIN" delete "$n" >/dev/null; done; finish; [ $FAIL = 0 ]' EXIT
rest() { local m=$1 p=$2; shift 2; curl -s --noproxy '*' -m 40 -u admin: -X "$m" -H 'content-type: application/json' "http://$R4/rest/$p" "$@"; }
field() { python3 -c 'import json,sys
d=json.load(sys.stdin); d=d[-1] if isinstance(d,list) else d; print(d.get(sys.argv[1],d))' "$1"; }
connected() { for _ in $(seq 60); do "$BIN" status "$1" | grep -q '^Status.*Connected' && return 0; sleep 0.5; done; "$BIN" status "$1"; "$BIN" logs "$1" | tail -4; return 1; }
sleep 1; echo "== RouterOS $(rest GET system/resource | field version), Linux $(uname -r), interface $I"
mkdir -p "$W/www"; head -c 400000 /dev/urandom >"$W/www/blob"; python3 -m http.server -d "$W/www" --bind :: 8099 >/dev/null 2>&1 & PIDS+=($!)

pair() { # TRANSPORT MENU OUTER INNER EXTRA_JSON TITAN_OPTION...
  local T=$1 menu=$2 outer=$3 inner=$4 extra=$5 l r ta tp pfx am id aid mtu out; shift 5
  if [ "$outer" = 6 ]; then l=$L6 r=$R6; else l=$L4 r=$R4; fi
  if [ "$inner" = 6 ]; then ta=fd99::1 tp=fd99::2 pfx=64 am=ipv6/address; else ta=10.99.0.1 tp=10.99.0.2 pfx=30 am=ip/address; fi
  echo "-- $T <-> /interface/$menu"
  out=$(rest PUT "interface/$menu" -d "{\"name\":\"tt\",\"local-address\":\"$r\",\"remote-address\":\"$l\"$extra}"); id=$(field .id <<<"$out")
  case $id in \**) ;; *) bad "$T: router refused the tunnel: $out"; return;; esac
  aid=$(rest PUT "$am" -d "{\"address\":\"$tp/$pfx\",\"interface\":\"tt\"$([ "$inner" = 6 ] && echo ',"advertise":"no"')}" | field .id)
  check "$T: create" "$BIN" create --transport "$T" --role iran --remote "$r" --local "$l" --address "$ta/$pfx" --peer-address "$tp" "$@"
  check "$T: verified Connected against RouterOS" connected "$T-1"
  mtu=$(cat "/sys/class/net/tt-$T-1/mtu"); echo "      MTU: TITAN $mtu, RouterOS $(rest GET "interface/tt" | field actual-mtu)"
  check "$T: Linux to router, 50 pings" ping -q -c 50 -i 0.02 -W 2 "$tp"
  out=$((mtu - ($inner == 6 ? 48 : 28)))
  check "$T: full-size packets ($mtu bytes, DF)" ping -q -M "do" -c 10 -i 0.05 -W 2 -s "$out" "$tp"
  out=$(rest POST ping -d "{\"address\":\"$ta\",\"count\":\"5\"}" | field received); [ "$out" = 5 ] && ok "$T: router to Linux, 5 pings" || bad "$T: router to Linux: $out"
  local h=$ta; [ "$inner" = 6 ] && h="[$ta]"
  out=$(rest POST tool/fetch -d "{\"url\":\"http://$h:8099/blob\",\"output\":\"none\"}"); grep -q finished <<<"$out" && ok "$T: router downloads 400 kB by TCP through the tunnel" || bad "$T: TCP download: ${out:0:300}"
  h=$tp; [ "$inner" = 6 ] && h="[$tp]"
  check "$T: HTTP request from Linux to the router through the tunnel" curl -sf --noproxy '*' -m 20 -g -u admin: -o /dev/null "http://$h/rest/system/resource"
  check "$T: still Connected" connected "$T-1"
  rest POST "interface/$menu/disable" -d "{\".id\":\"$id\"}" >/dev/null
  for _ in $(seq 60); do "$BIN" status "$T-1" | grep -q '^Status.*Connected' || break; sleep 1; done
  "$BIN" status "$T-1" | grep -q '^Status.*Connected' && bad "$T: still Connected with the router side disabled" || ok "$T: loss of the router is detected"
  rest POST "interface/$menu/enable" -d "{\".id\":\"$id\"}" >/dev/null; check "$T: recovers" connected "$T-1"
  "$BIN" delete "$T-1" >/dev/null; rest DELETE "$am/$aid" >/dev/null; rest DELETE "interface/$menu/$id" >/dev/null
}
pair gre gre 4 4 ''
pair gre6 gre6 6 4 ''
pair ipip ipip 4 4 ''
pair ip4ip6 ipipv6 6 4 ''
pair ip6ip6 ipipv6 6 6 ''
pair ip6ip4 6to4 4 6 ''
pair eoip eoip 4 4 ',"tunnel-id":"77"' --key 77
