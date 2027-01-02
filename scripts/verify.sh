#!/usr/bin/env bash
# GMKit polyglot monorepo — run TS + Java + parity + TS build + Studio verification.
#
# Matches `make verify`. Useful for environments without GNU make.
# For TS tarball consumer/compat checks, run `npm run verify`; for docs and Rust/Wasm,
# run `npm run docs:verify` and Cargo checks in `packages/rust`.
#
# Usage:  ./scripts/verify.sh

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

step() {
  printf '\n\033[1;36m==> %s\033[0m\n' "$1"
}

step "npm: install"
npm ci

step "TS: type-check + test"
npm run test:ts

step "Java: full reactor test"
npm run test:java

step "Parity: shared vectors"
npm run parity

step "TS: build"
npm run build:ts

step "Studio: type-check + test + build"
npm run studio:verify

printf '\n\033[1;32mAll checks passed.\033[0m\n'
