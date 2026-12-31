#!/usr/bin/env bash
# Build a Linux host cdylib against glibc 2.28. Recent Ubuntu and UBI9 libgcc_eh.a
# imports _dl_find_object@GLIBC_2.35 even with -static-libgcc.
set -euo pipefail
cd "$(dirname "$0")/../packages/rust"
toolchain="${SM9_LINUX_SYSROOT:-$(rustc --print sysroot)}"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

# Export just locked dependencies. No registry credentials, git directory or
# writable source trees are mounted into the container.
cargo vendor --locked --quiet "$scratch/vendor" >/dev/null
mkdir -p target/ubi8
image="gmkit-sm9-ubi8-$(id -u)"
docker build --tag "$image" - <<'DOCKERFILE'
FROM registry.access.redhat.com/ubi8/ubi-minimal:latest
RUN microdnf -y install gcc glibc-devel binutils && microdnf clean all
DOCKERFILE

docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$toolchain:/opt/rust:ro" \
  -v "$scratch/vendor:/vendor:ro" \
  -v "$PWD/Cargo.toml:/src/Cargo.toml:ro" \
  -v "$PWD/Cargo.lock:/src/Cargo.lock:ro" \
  -v "$PWD/gmkit-sm9:/src/gmkit-sm9:ro" \
  -v "$PWD/gmkit-sm9-ffi:/src/gmkit-sm9-ffi:ro" \
  -v "$PWD/gmkit-sm9-wasm:/src/gmkit-sm9-wasm:ro" \
  -v "$PWD/target/ubi8:/target" \
  -e HOME=/tmp -e CARGO_HOME=/tmp/.cargo -e CARGO_TARGET_DIR=/target \
  -w /src "$image" sh -ec '
    export PATH=/opt/rust/bin:$PATH
    mkdir -p "$CARGO_HOME"
    echo "[source.crates-io]
replace-with = \"vendored\"
[source.vendored]
directory = \"/vendor\"" > "$CARGO_HOME/config.toml"
    test "$(getconf GNU_LIBC_VERSION)" = "glibc 2.28"
    rustc --version
    cargo rustc --frozen --release --lib -p gmkit-sm9-ffi -- \
      -Lnative="$(dirname "$(cc -print-file-name=libgcc_eh.a)")" \
      -lstatic=gcc_eh -Clink-arg=-static-libgcc -Clink-arg=-Wl,--exclude-libs,libgcc.a:libgcc_eh.a
  '
