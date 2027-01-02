import { execSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const require = createRequire(import.meta.url);
const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';

const maxPackedKB = Number(process.env.PACK_MAX_KB || 540);
const maxUnpackedKB = Number(process.env.UNPACKED_MAX_KB || 1800);
const maxGmSubpathKB = Number(process.env.GM_SUBPATH_MAX_KB || 135);
const allowSourceMap = process.env.ALLOW_SOURCEMAP === '1';

let stdout = '';
try {
  stdout = execSync(`${npmCmd} pack --json --dry-run --loglevel error`, {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
} catch (error) {
  const stderr = error?.stderr ? String(error.stderr) : '';
  const message = stderr || String(error);
  console.error('[audit-pack-size] npm pack failed.');
  console.error(message);
  process.exit(1);
}

let packInfo;
try {
  const data = JSON.parse(stdout);
  // npm 11 返回数组，npm 12 在 workspace 中返回以包名为键的对象。
  const candidates = Array.isArray(data)
    ? data
    : data?.name
      ? [data]
      : Object.values(data ?? {});
  if (candidates.length !== 1) {
    throw new Error(`expected one package, received ${candidates.length}`);
  }
  [packInfo] = candidates;
} catch (error) {
  console.error('[audit-pack-size] Failed to parse npm pack json output.');
  console.error(String(error));
  process.exit(1);
}

const packedKB = packInfo.size / 1024;
const unpackedKB = packInfo.unpackedSize / 1024;
const files = [...packInfo.files].sort((a, b) => b.size - a.size);
const mapFiles = files.filter((file) => file.path.endsWith('.map'));
const packedPaths = new Set(files.map((file) => file.path.replace(/\\/g, '/')));

console.log('[audit-pack-size] npm package preview');
console.log(`- name: ${packInfo.name}@${packInfo.version}`);
console.log(`- tarball: ${packInfo.filename}`);
console.log(`- packed size: ${packedKB.toFixed(2)} KB`);
console.log(`- unpacked size: ${unpackedKB.toFixed(2)} KB`);
console.log(`- file count: ${packInfo.entryCount}`);
console.log('- top files:');
for (const file of files.slice(0, 10)) {
  console.log(`  - ${file.path} (${(file.size / 1024).toFixed(2)} KB)`);
}

const violations = [];
const subpaths = ['index', 'gm', 'hash', 'aead', 'kdf', 'pqc', 'hybrid'];
const requiredFiles = [
  'LICENSE',
  'README.md',
  'THIRD_PARTY_NOTICES.md',
  'dist/index.global.js',
  'package.json',
  ...subpaths.flatMap((name) => [
    `dist/${name}.js`,
    `dist/node-${name}.js`,
    `dist/${name}.cjs`,
    `dist/${name}.d.ts`,
    `dist/${name}.d.cts`,
  ]),
];
for (const requiredFile of requiredFiles) {
  if (!packedPaths.has(requiredFile)) {
    violations.push(`required package file is missing: ${requiredFile}`);
  }
}

function collectModuleGraph(entryRelPath) {
  const visited = new Map();
  const queue = [entryRelPath];
  while (queue.length > 0) {
    const current = queue.shift();
    if (visited.has(current)) continue;
    const absPath = path.join(root, current);
    if (!packedPaths.has(current)) {
      violations.push(`module graph dependency missing from pack: ${current}`);
      continue;
    }
    const code = readFileSync(absPath, 'utf8');
    visited.set(current, code);
    const importRegex = /\b(?:from\s*|import\s*|require\s*\(\s*)['"](\.[^'"]+)['"]/g;
    let match;
    while ((match = importRegex.exec(code)) !== null) {
      const spec = match[1];
      const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(current), spec));
      if (!visited.has(resolved)) {
        queue.push(resolved);
      }
    }
  }
  return visited;
}

for (const name of subpaths) {
  // CJS 与 ESM 都使用包内共享文件，缺失任一文件会导致已发布入口在加载时失败。
  collectModuleGraph(`dist/${name}.cjs`);
  collectModuleGraph(`dist/node-${name}.js`);
  const graph = collectModuleGraph(`dist/${name}.js`);
  for (const [chunkPath, code] of graph.entries()) {
    if (/\bfrom\s*['"]node:|import\s*['"]node:/.test(code)) {
      violations.push(`browser ESM graph for dist/${name}.js contains node:* builtin import in ${chunkPath}`);
    }
  }
  if (name === 'gm' || name === 'hash' || name === 'aead' || name === 'kdf') {
    let totalBytes = 0;
    for (const [chunkPath, code] of graph.entries()) {
      totalBytes += Buffer.byteLength(code, 'utf8');
      if (/ml-kem-768|ml-dsa-65/.test(code)) {
        violations.push(`non-PQC subpath dist/${name}.js unexpectedly pulls PQC code via ${chunkPath}`);
      }
      if (name !== 'kdf' && /argon2Sync/.test(code)) {
        violations.push(`lightweight subpath dist/${name}.js unexpectedly pulls Argon2 code via ${chunkPath}`);
      }
    }
    if (name === 'gm' || name === 'hash' || name === 'aead') {
      console.log(`- gmkitx/${name} browser ESM graph: ${(totalBytes / 1024).toFixed(2)} KB (${graph.size} file(s))`);
    }
    if (name === 'gm' && totalBytes / 1024 > maxGmSubpathKB) {
      violations.push(`gmkitx/gm browser ESM graph ${(totalBytes / 1024).toFixed(2)} KB exceeds ${maxGmSubpathKB} KB`);
    }
  }
}

const notices = readFileSync(path.join(root, 'THIRD_PARTY_NOTICES.md'), 'utf8');
const bundledDependencies = ['@noble/curves', '@noble/hashes', '@noble/ciphers', '@noble/post-quantum'];
const manifest = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'));
for (const dependency of bundledDependencies) {
  if (manifest.dependencies?.[dependency]) {
    violations.push(`${dependency} must not be a runtime dependency because it is bundled into dist`);
  }
  const depPkgPath = path.join(path.dirname(require.resolve(dependency)), 'package.json');
  const installedVersion = JSON.parse(readFileSync(depPkgPath, 'utf8')).version;
  if (!notices.includes(`\`${dependency}\` ${installedVersion}`)) {
    violations.push(`THIRD_PARTY_NOTICES.md is out of sync with installed ${dependency}@${installedVersion}`);
  }
}
if (!notices.includes('Thomas Pornin')) {
  violations.push('THIRD_PARTY_NOTICES.md is missing @noble/ciphers copyright attribution');
}

const declarationFiles = files
  .map((file) => file.path.replace(/\\/g, '/'))
  .filter((filePath) => filePath.endsWith('.d.ts') || filePath.endsWith('.d.cts'));

for (const declarationFile of declarationFiles) {
  const declarationPath = path.join(root, declarationFile);
  if (packedPaths.has(declarationFile)) {
    const declarations = readFileSync(declarationPath, 'utf8');
    if (/\bfrom\s+['"]@noble\//.test(declarations) || /\bimport\(['"]@noble\//.test(declarations)) {
      violations.push(`${declarationFile} leaks @noble types to package consumers`);
    }
  }
}

if (packedKB > maxPackedKB) {
  violations.push(`packed size ${packedKB.toFixed(2)} KB exceeds ${maxPackedKB} KB`);
}
if (unpackedKB > maxUnpackedKB) {
  violations.push(`unpacked size ${unpackedKB.toFixed(2)} KB exceeds ${maxUnpackedKB} KB`);
}
if (!allowSourceMap && mapFiles.length > 0) {
  violations.push(`source map files detected (${mapFiles.length})`);
}

if (violations.length > 0) {
  console.error('\n[audit-pack-size] FAILED');
  for (const violation of violations) {
    console.error(`- ${violation}`);
  }
  console.error('\nHint: disable sourcemap for release build or raise limits via PACK_MAX_KB / UNPACKED_MAX_KB.');
  process.exit(1);
}

console.log('\n[audit-pack-size] PASS');
