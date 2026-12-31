#!/usr/bin/env node

import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const STABLE_SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+$/;

const TARGET_PREFIX = Object.freeze({
  java: 'java-v',
  typescript: 'ts-v',
});

export function evaluateSnapshotSync({
  target,
  eventName,
  refType,
  ref,
  refName,
  version,
  publishInput = 'false',
}) {
  const prefix = TARGET_PREFIX[target];
  if (!prefix) {
    return { shouldSync: false, reason: `Unsupported snapshot target: ${target}` };
  }
  if (refType !== 'tag') {
    return { shouldSync: false, reason: `Snapshot sync requires a tag ref, got refType=${refType}` };
  }
  if (eventName === 'push') {
    if (ref !== `refs/tags/${refName}`) {
      return { shouldSync: false, reason: `Tag push ref mismatch: ref=${ref}, refName=${refName}` };
    }
  } else if (eventName === 'workflow_dispatch') {
    if (String(publishInput) !== 'true') {
      return { shouldSync: false, reason: 'Dry-run workflow_dispatch (publish != true) does not deploy snapshot' };
    }
  } else {
    return { shouldSync: false, reason: `Unsupported event for snapshot sync: ${eventName}` };
  }

  if (typeof refName !== 'string' || !refName.startsWith(prefix)) {
    return { shouldSync: false, reason: `Tag ${refName} does not match target prefix ${prefix}` };
  }
  const tagVersion = refName.slice(prefix.length);
  if (!STABLE_SEMVER_RE.test(tagVersion)) {
    return { shouldSync: false, reason: `Non-stable release tag ${refName} skips production API snapshot` };
  }
  if (!STABLE_SEMVER_RE.test(String(version ?? '')) || version !== tagVersion) {
    return {
      shouldSync: false,
      reason: `Package version (${version}) does not match stable tag version (${tagVersion})`,
    };
  }

  return {
    shouldSync: true,
    target,
    tag: refName,
    version: tagVersion,
  };
}

function parseCliArgs(argv) {
  const out = { assertMode: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--assert') {
      out.assertMode = true;
      continue;
    }
    if (!arg?.startsWith('--')) {
      throw new Error(`Invalid CLI flag: ${arg}`);
    }
    const val = argv[i + 1];
    if (val === undefined) {
      throw new Error(`Missing value for ${arg}`);
    }
    out[arg.slice(2)] = val;
    i += 1;
  }
  return out;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = parseCliArgs(process.argv.slice(2));
  const result = evaluateSnapshotSync({
    target: args.target,
    eventName: args['event-name'],
    refType: args['ref-type'],
    ref: args.ref,
    refName: args['ref-name'],
    version: args.version,
    publishInput: args['publish-input'],
  });
  if (!result.shouldSync) {
    process.stderr.write(`[sync-api-snapshot] ${result.reason}\n`);
    process.exitCode = args.assertMode ? 1 : 0;
  } else {
    process.stdout.write(`[sync-api-snapshot] OK ${result.target} ${result.tag} (${result.version})\n`);
  }
}
