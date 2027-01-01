#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
cargo build --locked -p gmkit-ffi --release
target=$(cargo metadata --format-version 1 --no-deps --locked | python3 -c 'import json,sys;print(json.load(sys.stdin)["target_directory"])')
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Igmkit-ffi/include gmkit-ffi/tests/native.c \
  -L"$target/release" "-Wl,-rpath,$target/release" -lgmkit_ffi -o "$tmp/gmkit-test"
"$tmp/gmkit-test"
