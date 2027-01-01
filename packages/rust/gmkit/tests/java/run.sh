#!/usr/bin/env bash
# Requires JDK 25 and the Java build dependencies in the local Maven cache.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../../.." && pwd)
if [[ -n "${JAVA_HOME:-}" ]]; then
    export PATH="$JAVA_HOME/bin:$PATH"
fi
if [[ -z "${GMKIT_JAVA_CLASSES:-}" ]]; then
    mvn -o -B -ntp -f "$root/packages/java/pom.xml" -pl gmkit compile
    GMKIT_JAVA_CLASSES="$root/packages/java/gmkit/target/classes"
fi
bc="${GMKIT_BC_JAR:-$HOME/.m2/repository/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar}"
if [[ ! -f "$GMKIT_JAVA_CLASSES/cn/gmkit/integration/SM2Sm4Hybrid.class" || ! -f "$bc" ]]; then
    echo "Expected compiled GMKit Java classes and bcprov-jdk18on 1.87" >&2
    exit 1
fi
# Cargo launches the test in the crate directory. Resolve caller-relative paths here.
GMKIT_JAVA_CLASSES=$(cd "$GMKIT_JAVA_CLASSES" && pwd)
bc="$(cd "$(dirname "$bc")" && pwd)/$(basename "$bc")"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
classpath="$GMKIT_JAVA_CLASSES:$bc"
javac -proc:none --release 25 -encoding UTF-8 -cp "$classpath" -d "$tmp" "$here/SmPeer.java"
export GMKIT_PEER_CLASSPATH="$tmp:$classpath"
cargo test --locked --manifest-path "$root/packages/rust/Cargo.toml" -p gmkit \
    --no-default-features --features sm2,sm4 --test java_peer -- \
    --ignored --exact java_and_rust --nocapture | tee "$tmp/result"
# A feature gating error must never turn an empty test selection into success.
grep -q 'GMKit Rust/Java peer passed:' "$tmp/result"
