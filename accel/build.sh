#!/usr/bin/env bash
# Build the accelerator loader. usage: accel/build.sh amd64|arm64 OUTPUT
# Needs clang, bpftool and a kernel with BTF, and static libbpf, libelf, zlib and
# libzstd for the target. SYSROOT: where the libraries of another architecture are.
set -euo pipefail
A=$1 OUT=$(realpath -m "$2"); cd -- "$(dirname -- "$0")"; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
case $A in amd64) CC=x86_64-linux-gnu-gcc M=x86_64-linux-gnu;; arm64) CC=aarch64-linux-gnu-gcc M=aarch64-linux-gnu;; *) echo 'amd64|arm64' >&2; exit 2;; esac
if [ ! -f hekaton.new.o ] || [ -n "${REBUILD:-}" ]; then
  B=${BPFTOOL:-$(ls /usr/lib/linux-tools*/*/bpftool /usr/lib/linux-tools-*/bpftool 2>/dev/null | head -1)}
  "$B" btf dump file /sys/kernel/btf/vmlinux format c >"$T/vmlinux.h"
  for v in new old; do
    clang -O2 -g -target bpf -mcpu=v3 -I"$T" -I/usr/include/x86_64-linux-gnu $([ $v = old ] && echo -DBEFORE_6_10) -c hekaton.bpf.c -o $v.o
    llvm-strip -g $v.o -o hekaton.$v.o; rm $v.o
  done
fi
L=${SYSROOT:-}/usr/lib/$M
$CC -O2 -Wall -static -s -DOBJ_NEW="\"$PWD/hekaton.new.o\"" -DOBJ_OLD="\"$PWD/hekaton.old.o\"" loader.c -o "$OUT" \
  -I"${SYSROOT:-}/usr/include" "$L/libbpf.a" "$L/libelf.a" "$L/libz.a" "$L/libzstd.a"
