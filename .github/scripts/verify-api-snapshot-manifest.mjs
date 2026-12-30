import { createHash } from 'node:crypto';
import { lstat, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const SNAPSHOT_MANIFEST_FILENAME = 'snapshot-manifest.json';

function compareCodepoints(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function isValidRelativeAssetPath(relPath) {
  if (typeof relPath !== 'string' || relPath.length === 0) return false;
  if (relPath.startsWith('/') || relPath.includes('\\') || relPath.includes('\0')) return false;
  const segments = relPath.split('/');
  return segments.every((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
}

async function collectSnapshotFiles(rootDir, currentDir = rootDir, out = []) {
  const entries = await readdir(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(currentDir, entry.name);
    const linkInfo = await lstat(fullPath);
    if (linkInfo.isSymbolicLink()) {
      throw new Error(`Snapshot directory must not contain symbolic links: ${fullPath}`);
    }
    if (linkInfo.isDirectory()) {
      await collectSnapshotFiles(rootDir, fullPath, out);
      continue;
    }
    if (!linkInfo.isFile()) {
      throw new Error(`Unsupported non-regular file in snapshot directory: ${fullPath}`);
    }
    const relPath = path.relative(rootDir, fullPath).split(path.sep).join('/');
    if (relPath === SNAPSHOT_MANIFEST_FILENAME) continue;
    const content = await readFile(fullPath);
    out.push({
      path: relPath,
      sha256: sha256Hex(content),
      size: content.byteLength,
    });
  }
  return out;
}

export function validateManifestMetadata(manifest, {
  expectedTarget,
  expectedChannel,
  expectedVersion,
  expectedTagCommit,
} = {}) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new Error('Invalid snapshot manifest: expected JSON object');
  }
  if (manifest.schemaVersion !== 1) {
    throw new Error(`Unsupported snapshot manifest schemaVersion: ${manifest.schemaVersion}`);
  }
  if (!['typescript', 'java'].includes(manifest.target)) {
    throw new Error(`Invalid snapshot manifest target: ${manifest.target}`);
  }
  if (expectedTarget && manifest.target !== expectedTarget) {
    throw new Error(`Snapshot target mismatch: expected=${expectedTarget}, manifest=${manifest.target}`);
  }
  if (!['snapshot', 'latest'].includes(manifest.channel)) {
    throw new Error(`Invalid snapshot manifest channel: ${manifest.channel}`);
  }
  if (expectedChannel && manifest.channel !== expectedChannel) {
    throw new Error(`Snapshot channel mismatch: expected=${expectedChannel}, manifest=${manifest.channel}`);
  }
  if (typeof manifest.version !== 'string' || !/^\d+\.\d+\.\d+$/.test(manifest.version)) {
    throw new Error(`Invalid snapshot manifest version: ${manifest.version}`);
  }
  if (expectedVersion && manifest.version !== expectedVersion) {
    throw new Error(`Snapshot version mismatch: expected=${expectedVersion}, manifest=${manifest.version}`);
  }

  const expectedTag = `${manifest.target === 'typescript' ? 'ts-v' : 'java-v'}${manifest.version}`;
  if (manifest.channel === 'snapshot') {
    if (manifest.sourceTag !== expectedTag) {
      throw new Error(`Snapshot sourceTag mismatch: expected=${expectedTag}, manifest=${manifest.sourceTag}`);
    }
  } else if (manifest.sourceTag !== null) {
    throw new Error(`Latest API manifest must set sourceTag to null, got: ${manifest.sourceTag}`);
  }

  if (typeof manifest.sourceCommit !== 'string' || !/^[0-9a-f]{40}$/.test(manifest.sourceCommit)) {
    throw new Error(`Invalid snapshot sourceCommit: ${manifest.sourceCommit}`);
  }
  if (typeof manifest.generatorCommit !== 'string' || !/^[0-9a-f]{40}$/.test(manifest.generatorCommit)) {
    throw new Error(`Invalid snapshot generatorCommit: ${manifest.generatorCommit}`);
  }
  if (expectedTagCommit && manifest.sourceCommit !== expectedTagCommit) {
    throw new Error(
      `Snapshot sourceCommit (${manifest.sourceCommit}) does not match immutable tag ${expectedTag} (${expectedTagCommit})`,
    );
  }

  if (!manifest.toolchain || typeof manifest.toolchain !== 'object' || Array.isArray(manifest.toolchain)) {
    throw new Error('Invalid snapshot manifest toolchain object');
  }
  if (typeof manifest.toolchain.node !== 'string' || manifest.toolchain.node.trim().length === 0) {
    throw new Error('Snapshot manifest toolchain.node is required');
  }
  if (manifest.target === 'typescript') {
    if (typeof manifest.toolchain.typedoc !== 'string' || !manifest.toolchain.typedoc.trim()) {
      throw new Error('TypeScript snapshot manifest toolchain.typedoc is required');
    }
  } else if (typeof manifest.toolchain.java !== 'string' || !manifest.toolchain.java.trim()) {
    throw new Error('Java snapshot manifest toolchain.java is required');
  }

  if (!Array.isArray(manifest.files) || manifest.files.length === 0) {
    throw new Error('Snapshot manifest files array must be non-empty');
  }
  if (manifest.fileCount !== manifest.files.length) {
    throw new Error(`Snapshot manifest fileCount (${manifest.fileCount}) !== files.length (${manifest.files.length})`);
  }

  let previousPath = null;
  let hasIndexHtml = false;
  for (const item of manifest.files) {
    if (!item || typeof item !== 'object') {
      throw new Error('Invalid file entry in snapshot manifest');
    }
    if (item.path === SNAPSHOT_MANIFEST_FILENAME) {
      throw new Error(`Snapshot manifest must not include itself (${SNAPSHOT_MANIFEST_FILENAME})`);
    }
    if (!isValidRelativeAssetPath(item.path)) {
      throw new Error(`Invalid relative file path in snapshot manifest: ${item.path}`);
    }
    if (previousPath !== null && compareCodepoints(previousPath, item.path) >= 0) {
      throw new Error(`Snapshot manifest files must be strictly sorted and unique (at ${item.path})`);
    }
    previousPath = item.path;
    if (typeof item.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(item.sha256)) {
      throw new Error(`Invalid SHA-256 digest for ${item.path}: ${item.sha256}`);
    }
    if (!Number.isInteger(item.size) || item.size < 0) {
      throw new Error(`Invalid byte size for ${item.path}: ${item.size}`);
    }
    if (item.path === 'index.html') hasIndexHtml = true;
  }
  if (!hasIndexHtml) {
    throw new Error('Snapshot manifest must contain index.html');
  }
}

export async function verifySnapshotDirectory({
  dir,
  expectedTarget,
  expectedChannel,
  expectedVersion,
  expectedTagCommit,
}) {
  const resolvedDir = path.resolve(dir);
  const manifestPath = path.join(resolvedDir, SNAPSHOT_MANIFEST_FILENAME);
  let raw;
  try {
    raw = await readFile(manifestPath, 'utf8');
  } catch {
    throw new Error(`Missing ${SNAPSHOT_MANIFEST_FILENAME} in ${resolvedDir}`);
  }
  let manifest;
  try {
    manifest = JSON.parse(raw);
  } catch (error) {
    throw new Error(`Invalid JSON in ${manifestPath}: ${error instanceof Error ? error.message : String(error)}`);
  }

  validateManifestMetadata(manifest, {
    expectedTarget,
    expectedChannel,
    expectedVersion,
    expectedTagCommit,
  });

  const actualFiles = await collectSnapshotFiles(resolvedDir);
  actualFiles.sort((a, b) => compareCodepoints(a.path, b.path));

  const expectedByPath = new Map(manifest.files.map((item) => [item.path, item]));
  const actualByPath = new Map(actualFiles.map((item) => [item.path, item]));

  for (const [relPath, expected] of expectedByPath) {
    const actual = actualByPath.get(relPath);
    if (!actual) {
      throw new Error(`Missing snapshot file listed in ${SNAPSHOT_MANIFEST_FILENAME}: ${relPath}`);
    }
    if (actual.size !== expected.size || actual.sha256 !== expected.sha256) {
      throw new Error(
        `Tampered snapshot file ${relPath}: expected sha256=${expected.sha256} (${expected.size}B), actual sha256=${actual.sha256} (${actual.size}B)`,
      );
    }
  }

  for (const relPath of actualByPath.keys()) {
    if (!expectedByPath.has(relPath)) {
      throw new Error(`Unlisted extra file in snapshot directory: ${relPath}`);
    }
  }

  return manifest;
}

export async function writeSnapshotManifest({
  outputDir,
  target,
  channel,
  version,
  sourceTag,
  sourceCommit,
  generatorCommit,
  toolchain,
}) {
  const resolvedDir = path.resolve(outputDir);
  const manifestPath = path.join(resolvedDir, SNAPSHOT_MANIFEST_FILENAME);
  await rm(manifestPath, { force: true });

  const files = await collectSnapshotFiles(resolvedDir);
  files.sort((a, b) => compareCodepoints(a.path, b.path));

  const manifest = {
    schemaVersion: 1,
    target,
    channel,
    version,
    sourceTag: channel === 'snapshot' ? sourceTag : null,
    sourceCommit,
    generatorCommit,
    toolchain,
    fileCount: files.length,
    files,
  };

  validateManifestMetadata(manifest, {
    expectedTarget: target,
    expectedChannel: channel,
    expectedVersion: version,
  });

  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  await verifySnapshotDirectory({
    dir: resolvedDir,
    expectedTarget: target,
    expectedChannel: channel,
    expectedVersion: version,
  });
  return manifest;
}

export function checkSnapshotOverwritePolicy(localManifest, remoteManifest, { expectedTarget, expectedVersion }) {
  validateManifestMetadata(localManifest, {
    expectedTarget,
    expectedChannel: 'snapshot',
    expectedVersion,
  });
  validateManifestMetadata(remoteManifest, {
    expectedTarget,
    expectedChannel: 'snapshot',
    expectedVersion,
  });
  if (remoteManifest.sourceCommit !== localManifest.sourceCommit) {
    throw new Error(
      `Refusing silent overwrite of ${expectedTarget}@${expectedVersion}: remote sourceCommit (${remoteManifest.sourceCommit}) differs from local sourceCommit (${localManifest.sourceCommit})`,
    );
  }
}

function parseCliArgs(argv) {
  const options = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--print-sha256sum') {
      options.printSha256sum = true;
    } else if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) {
        options[key] = true;
      } else {
        options[key] = next;
        i += 1;
      }
    }
  }
  return options;
}

const isCliEntry = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isCliEntry) {
  try {
    const args = parseCliArgs(process.argv.slice(2));
    if (args['verify-dir']) {
      const manifest = await verifySnapshotDirectory({
        dir: String(args['verify-dir']),
        expectedTarget: args.target ? String(args.target) : undefined,
        expectedChannel: args.channel ? String(args.channel) : undefined,
        expectedVersion: args.version ? String(args.version) : undefined,
        expectedTagCommit: args['tag-commit'] ? String(args['tag-commit']) : undefined,
      });
      if (args.printSha256sum) {
        for (const file of manifest.files) {
          process.stdout.write(`${file.sha256}  ${file.path}\n`);
        }
      }
    } else if (args['check-overwrite']) {
      const localManifest = JSON.parse(await readFile(String(args.local), 'utf8'));
      const remoteManifest = JSON.parse(await readFile(String(args.remote), 'utf8'));
      checkSnapshotOverwritePolicy(localManifest, remoteManifest, {
        expectedTarget: String(args.target),
        expectedVersion: String(args.version),
      });
    } else if (args['verify-remote-manifest']) {
      const remoteManifest = JSON.parse(await readFile(String(args.manifest), 'utf8'));
      validateManifestMetadata(remoteManifest, {
        expectedTarget: String(args.target),
        expectedChannel: 'snapshot',
        expectedVersion: String(args.version),
        expectedTagCommit: args['tag-commit'] ? String(args['tag-commit']) : undefined,
      });
    } else {
      throw new Error('Expected --verify-dir, --check-overwrite, or --verify-remote-manifest');
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
