#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
cargo build --locked -p gmkit-ffi --release
target=$(cargo metadata --format-version 1 --no-deps --locked | python3 -c 'import json,sys;print(json.load(sys.stdin)["target_directory"])')
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
case "$(uname -s)" in
  Darwin)
    cp "$target/release/libgmkit_ffi.dylib" "$tmp/"
    otool -D "$tmp/libgmkit_ffi.dylib" | grep -Fx '@rpath/libgmkit_ffi.dylib'
    ;;
  Linux) cp "$target/release/libgmkit_ffi.so" "$tmp/" ;;
  *) echo "native.sh supports macOS and Linux" >&2; exit 1 ;;
esac
common=(-Wall -Wextra -Werror -Igmkit-ffi/include gmkit-ffi/tests/native.c
  -L"$tmp" "-Wl,-rpath,$tmp" -lgmkit_ffi)
"${CC:-cc}" -std=c11 "${common[@]}" -o "$tmp/gmkit-test"
"$tmp/gmkit-test"
"${CXX:-c++}" -x c++ -std=c++17 "${common[@]}" -o "$tmp/gmkit-cxx-test"
"$tmp/gmkit-cxx-test"
