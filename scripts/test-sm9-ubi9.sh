#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jars=(aggregate/gmkit-sm9-*.jar)
test "${#jars[@]}" = 1
test -f "${jars[0]}"
bc="$(node --input-type=module -e 'import { bc } from "./scripts/sm9-runtime.mjs"; process.stdout.write(bc)')"
test -f "$bc"
docker run --rm --network none \
  -e LANG=C.UTF-8 -e LC_ALL=C.UTF-8 \
  -v "$PWD/${jars[0]}:/work/gmkit-sm9.jar:ro" \
  -v "$bc:/work/bc.jar:ro" \
  -v "$PWD/packages/java/gmkit-sm9/target/test-classes:/work/tests:ro" \
  -w /work eclipse-temurin:17-jre-ubi9-minimal sh -ec '
    test "$(getconf GNU_LIBC_VERSION)" = "glibc 2.34"
    java -Dgmkit.sm9.backend=jni -Dgmkit.sm9.requireNative=true \
      -Dgmkit.sm9.requireAbiv2=true -Dgmkit.sm9.expectBackend=JNI \
      -cp gmkit-sm9.jar:tests:bc.jar cn.gmkit.sm9.SM9PackagedRuntimeSmoke
  '
