#!/usr/bin/env bash
# Idle cost of panel and agent, apart from the engine: PSS, RSS and CPU over 60 s.
# usage: res_panel.sh PID...      (names and values, one line each; read-only)
set -u
hz=$(getconf CLK_TCK); declare -A a
for p; do a[$p]=$(awk '{print $14+$15}' /proc/$p/stat); done; sleep "${SECS:-60}"
for p; do b=$(awk '{print $14+$15}' /proc/$p/stat)
  awk -v n="$(cat /proc/$p/comm)" -v c=$((b - a[$p])) -v hz="$hz" -v s="${SECS:-60}" '/^Rss/{r=$2}/^Pss:/{p=$2}/^Private/{u+=$2} END{printf "%-14s RSS %5.1f MB  PSS %5.1f MB  private %5.1f MB  CPU %.2f %% of one core\n", n, r/1024, p/1024, u/1024, 100*c/hz/s}' /proc/$p/smaps_rollup
done
