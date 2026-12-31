#!/usr/bin/env bash
# Build a release archive. usage: scripts/package.sh amd64|arm64|source
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
V=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1); A=$1
case $A in amd64) R=x86_64-unknown-linux-gnu;; arm64) R=aarch64-unknown-linux-gnu;; source) R='';; *) echo 'amd64|arm64|source' >&2; exit 2;; esac
N=TITAN-v$V-$([ -n "$R" ] && echo "linux-$A" || echo source); S=$(mktemp -d); trap 'rm -rf "$S"' EXIT; D=$S/$N; mkdir "$D"
cp -a Cargo.toml Cargo.lock rustfmt.toml src vendor tests docs config packaging scripts README.md LICENSE THIRD-PARTY-NOTICES.txt SBOM.cdx.json CHANGELOG.md accel \
  install.sh uninstall.sh benchmark.sh "$D/"
rm -rf "$D/tests/__pycache__"
echo "$V" >"$D/VERSION"
sums() { (cd "$1" && find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum >SHA256SUMS); }
pack() { tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH:-1766534400}" -C "$1" -cf - "$2" | gzip -9n; }
target() { [ "$1" = amd64 ] && echo x86_64-unknown-linux-gnu || echo aarch64-unknown-linux-gnu; }
# What a foreign server gets: no panel, no sources, no tests.
node() { # ARCH OUT
  local n=titan-node-linux-$1 d; d=$S/node-$1/$n; mkdir -p "$d/bin" "$d/packaging" "$d/scripts" "$d/docs"
  for b in titan titan-agent; do install -m 0755 "target/$(target "$1")/release/$b" "$d/bin/$b"; done
  install -m 0755 "target/titan-accel-$1" "$d/bin/titan-accel"
  cp -a packaging/titan{,-accel,-agent}.service "$d/packaging/"; cp -a scripts/{menu,update,backup}.sh "$d/scripts/"; cp -a docs/CLI.md docs/VIP.md "$d/docs/"
  cp -a install.sh uninstall.sh benchmark.sh README.md LICENSE THIRD-PARTY-NOTICES.txt "$d/"; echo "$V" >"$d/VERSION"
  sums "$d"; pack "$S/node-$1" "$n" >"$2/$n.tar.gz"
}
if [ -n "$R" ]; then mkdir "$D/bin" "$D/nodes"; for b in titan titan-panel titan-agent; do install -m 0755 "target/$R/release/$b" "$D/bin/$b"; done
  install -m 0755 "target/titan-accel-$A" "$D/bin/titan-accel"; node amd64 "$D/nodes"; node arm64 "$D/nodes"
else echo 'SOURCE ONLY: contains no compiled binary. See docs/BUILD.md.' >"$D/SOURCE-ONLY.txt"; fi
sums "$D"
mkdir -p dist
pack "$S" "$N" >"dist/$N.tar.gz"
(cd dist && sha256sum "$N.tar.gz" >"$N.tar.gz.sha256" && cat "$N.tar.gz.sha256")
