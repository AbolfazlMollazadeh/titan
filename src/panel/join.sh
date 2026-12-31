#!/usr/bin/env bash
# TITAN TUNNEL: set up this server as a node. Made by your panel for one use.
set -euo pipefail
main() {
  local URL='@URL@' PIN='@PIN@' CODE='@CODE@' SUM='' A T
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
  curl -fsSk --pinnedpubkey "sha256//$PIN" "$URL/$A.tar.gz" -o "$T/node.tar.gz" || die 'the download failed; is the code still valid?'
  echo "$SUM  $T/node.tar.gz" | sha256sum --quiet -c - || die 'the package is damaged'
  mkdir "$T/x"; tar -xzf "$T/node.tar.gz" -C "$T/x" --no-same-owner --strip-components=1
  if [[ -n $CODE ]]; then bash "$T/x/install.sh" node --code - <<<"$CODE"; else bash "$T/x/install.sh" node; fi
}
main
