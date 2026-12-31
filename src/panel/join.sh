#!/usr/bin/env bash
# TITAN TUNNEL: set up this server as a node. Made by your panel for one use.
set -euo pipefail
main() {
  local URL='@URL@' PIN='@PIN@' CODE='@CODE@' SUM='' V='@VERSION@' A T
  die() { echo "Error: $*" >&2; exit 1; }
  [[ $EUID -eq 0 ]] || die 'run as root (sudo)'
  case $(uname -m) in x86_64) A=amd64;; aarch64) A=arm64;; *) die "no TITAN package for $(uname -m)";; esac
  case $A in
@SUMS@
  esac
  [[ -n $SUM ]] || die "the panel has no package for $A"
  T=$(mktemp -d); trap "rm -rf '$T'" EXIT
  echo "TITAN TUNNEL @VERSION@ - node ($A)"
  echo 'Downloading the node package from the panel ...'
  # Less than 10 kB/s for 20 seconds: the way to the panel is no good for this.
  if ! curl -fk -# --connect-timeout 15 --speed-limit 10000 --speed-time 20 --pinnedpubkey "sha256//$PIN" "$URL/$A.tar.gz" -o "$T/node.tar.gz"; then
    echo 'That did not work. Trying GitHub ...'
    curl -fL -# --proto '=https' --proto-redir '=https' --connect-timeout 15 --speed-limit 10000 --speed-time 30 -o "$T/full.tar.gz" \
      "https://github.com/AbolfazlMollazadeh/titan/releases/download/v$V/TITAN-v$V-linux-$A.tar.gz" || die 'the download failed. Is the command still valid? It works once, for 30 minutes'
    tar -xzOf "$T/full.tar.gz" "TITAN-v$V-linux-$A/nodes/titan-node-linux-$A.tar.gz" >"$T/node.tar.gz" || die 'the package is damaged'
  fi
  # The checksum is the panel's, wherever the package came from.
  echo "$SUM  $T/node.tar.gz" | sha256sum --quiet -c - || die 'the package is damaged, or not the one of this panel'
  mkdir "$T/x"; tar -xzf "$T/node.tar.gz" -C "$T/x" --no-same-owner --strip-components=1
  if [[ -n $CODE ]]; then bash "$T/x/install.sh" node --code - <<<"$CODE"; else bash "$T/x/install.sh" node; fi
}
main
