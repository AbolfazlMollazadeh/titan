#!/usr/bin/env bash
# shellcheck disable=SC2034
# Shared helpers. Everything runs in private network namespaces.
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
BIN=${TITAN_BIN:-$HERE/../bin/titan}; [ -x "$BIN" ] || BIN=$HERE/../target/release/titan
[ -x "$BIN" ] || { echo "no titan binary: set TITAN_BIN" >&2; exit 2; }
P=tl$$                       # namespace prefix, unique per run
W=$(mktemp -d /tmp/titan-lab.XXXXXX)
PASS=0 FAIL=0 SKIP=0
PIDS=()
export NO_COLOR=1

ok()   { PASS=$((PASS+1)); echo "PASS  $*"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL  $*"; }
skip() { SKIP=$((SKIP+1)); echo "SKIP  $*"; }
# check "description" command... ; output is shown on failure
check()  { local d=$1 o; shift; if o=$("$@" 2>&1); then ok "$d${SHOW:+ - $o}"; else bad "$d :: ${o:0:600}"; fi; }
refute() { local d=$1 o; shift; if o=$("$@" 2>&1); then bad "$d (unexpectedly succeeded) :: ${o:0:300}"; else ok "$d${SHOW:+ - ${o:0:200}}"; fi; }

ns() { local n=$1; shift; ip netns exec "$P$n" "$@"; }
t()  { local n=$1; shift; TITAN_RUN=$W/$n/run ns "$n" "$BIN" "$@"; }
engine() {   # engine NS : start an engine inside a namespace
  mkdir -p "$W/$1/etc"
  ip netns exec "$P$1" "$BIN" engine --config "$W/$1/etc" --run "$W/$1/run" >>"$W/$1/log" 2>&1 &
  local pid=$!; PIDS+=("$pid"); echo "$pid" >"$W/$1/pid"
  for _ in $(seq 100); do t "$1" list >/dev/null 2>&1 && return 0; sleep 0.1; done
  echo "engine $1 did not start"; cat "$W/$1/log"; return 1
}
engine_stop() { local p; p=$(cat "$W/$1/pid"); kill "${2:--TERM}" "$p" 2>/dev/null; for _ in $(seq 100); do kill -0 "$p" 2>/dev/null || return 0; sleep 0.1; done; return 1; }
state() { t "$1" status "$2" 2>/dev/null | awk -F': ' '/^Status/{print $2}'; }
wait_state() { for _ in $(seq $((${4:-15}*5))); do [ "$(state "$1" "$2")" = "$3" ] && return 0; sleep 0.2; done; echo "state is '$(state "$1" "$2")', wanted $3"; t "$1" logs "$2" | tail -5; return 1; }
finish() {
  local p; for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; sleep 0.3
  for p in $(ip netns list | awk '{print $1}' | grep "^$P"); do ip netns pids "$p" | xargs -r kill 2>/dev/null; ip netns del "$p"; done
  [ -n "${KEEP:-}" ] && echo "logs kept in $W" || rm -rf "$W"
  echo "RESULT pass=$PASS fail=$FAIL skip=$SKIP"
}
# link A ifA B ifB : veth pair between namespaces
link() { ip link add "$2" netns "$P$1" type veth peer name "$4" netns "$P$3"; ns "$1" ip link set "$2" up; ns "$3" ip link set "$4" up; }
