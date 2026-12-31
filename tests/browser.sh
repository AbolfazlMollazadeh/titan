#!/usr/bin/env bash
# The panel in a real browser, against real engines and nodes (fleet.sh).
# usage: browser.sh OUTDIR PART     parts: work find compare widths motion webkit
set -u
H=$(cd "$(dirname "$0")" && pwd); OUT=${1:?output directory}; PART=${2:?part}; mkdir -p "$OUT"; F=$(mktemp -u); mkfifo "$F"; I=$(mktemp -u)
HOLD=1 LABINFO=$I bash "$H/fleet.sh" <"$F" >"$OUT/lab-$PART.log" 2>&1 & exec 9>"$F"; rm -f "$F"
for _ in $(seq 150); do [ -f "$I" ] && break; sleep .2; done
[ -f "$I" ] || { cat "$OUT/lab-$PART.log"; exit 1; }
. "$I"; rm -f "$I"
for i in 1 2; do echo "$W/i$i" >/dev/null; done; export LAB_W=$W LAB_NS=$NS
case $PART in
  webkit) ip netns exec "${NS}us" timeout "${LIMIT:-170}" python3 -I "$H/webkit.py" https://10.70.0.1:9443/labpath1/ "$PW" "$OUT"; r=$? ;;
  *) ip netns exec "${NS}us" timeout "${LIMIT:-170}" node "$H/browser.js" https://10.70.0.1:9443/labpath1/ "$PW" "$OUT" "$PART"; r=$? ;;
esac
echo >&9; wait; exit $r
