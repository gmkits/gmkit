# GMKit polyglot monorepo — top-level entry points.
#
# Usage:
#   make verify        # TS + Java + parity + TS build + Studio verification (same scope as ./scripts/verify.sh)
#                      # Note: `npm run verify` additionally runs TS package/compat consumer checks;
#                      #       `npm run docs:verify` and `packages/rust` Cargo tests run separately.
#   make test-ts       # only TS tests (vitest)
#   make test-java     # only Java tests (Maven surefire)
#   make parity        # only the cross-language interop suite
#   make build-ts      # build TS package (tsup)
#   make build-java    # mvn -DskipTests install
#   make studio-verify # Studio type-check + unit tests + Vite build
#   make clean         # remove build artifacts in both stacks

SHELL := /bin/bash
.PHONY: verify test-ts test-java parity build-ts build-java studio-verify clean install-ts

install-ts:
	npm ci

test-ts: install-ts
	npm run test:ts

test-java:
	npm run test:java

parity:
	npm run parity

build-ts: install-ts
	npm run build:ts

build-java:
	npm run build:java

studio-verify: install-ts
	npm run studio:verify

verify: test-ts test-java parity build-ts studio-verify

clean:
	rm -rf packages/ts/dist node_modules packages/*/node_modules apps/*/node_modules
	mvn -f packages/java/pom.xml -B -ntp -q clean
