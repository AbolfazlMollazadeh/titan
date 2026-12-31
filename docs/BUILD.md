# Build

    cargo build --release --locked          # Rust 1.89+, a C compiler and CMake

Portable binaries, as shipped (glibc 2.30+, cross compiles arm64 as well):

    pip install ziglang && cargo install --locked cargo-zigbuild
    cargo zigbuild --release --locked --target x86_64-unknown-linux-gnu.2.31
    cargo zigbuild --release --locked --target aarch64-unknown-linux-gnu.2.31
    accel/build.sh amd64 target/titan-accel-amd64      # clang, bpftool, static libbpf/libelf/zlib/libzstd, kernel BTF
    SYSROOT=... accel/build.sh arm64 target/titan-accel-arm64
    scripts/package.sh amd64                # writes dist/

`accel/hekaton.{new,old}.o` are the BPF objects for Linux 6.10+ and before, relocated to the running kernel when loaded
(CO-RE). They are rebuilt only with `REBUILD=1`. `titan-accel` is their loader, a separate GPL-compatible program.

Archives have fixed timestamps, owners and order. Binaries depend on the compiler version and the source path;
bit-for-bit reproducibility across machines has not been verified. Dependencies are locked in `Cargo.lock`
and listed in `SBOM.cdx.json` and `THIRD-PARTY-NOTICES.txt`.
