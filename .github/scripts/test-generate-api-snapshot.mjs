import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  SNAPSHOT_MANIFEST_FILENAME,
  verifySnapshotDirectory,
} from './verify-api-snapshot-manifest.mjs';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, '..', '..');
const generatorScript = path.join(scriptDir, 'generate-api-snapshot.mjs');

const headCommit = execFileSync('git', ['rev-parse', '--verify', 'HEAD'], {
  cwd: repoRoot,
  encoding: 'utf8',
}).trim();
const ts0101TagCommit = execFileSync('git', ['rev-parse', '--verify', 'refs/tags/ts-v0.10.1^{commit}'], {
  cwd: repoRoot,
  encoding: 'utf8',
}).trim();

function runGenerator(env) {
  return spawnSync(process.execPath, [generatorScript], {
    cwd: repoRoot,
    env: { ...process.env, ...env },
    encoding: 'utf8',
  });
}

test('快照生成必须核对不可变 tag 与 sourceCommit，拒绝错误版本或非 tag 提交', async () => {
  const tempRoot = await mkdtemp(path.join(os.tmpdir(), 'gmkit-gen-snap-neg-'));
  try {
    // 1) 当前 HEAD 的 package.json 版本虽仍为 0.10.1，但提交并非 ts-v0.10.1，必须拒绝作为 snapshot 生成
    if (headCommit !== ts0101TagCommit) {
      const wrongCommitRes = runGenerator({
        API_TARGET: 'typescript',
        API_CHANNEL: 'snapshot',
        API_VERSION: '0.10.1',
        API_SOURCE_TAG: 'ts-v0.10.1',
        API_SOURCE_ROOT: repoRoot,
        API_OUTPUT_DIR: path.join(tempRoot, 'out-wrong-commit'),
      });
      assert.notEqual(wrongCommitRes.status, 0);
      assert.match(wrongCommitRes.stderr, /does not match immutable release tag ts-v0\.10\.1/);
    }

    // 2) API_SOURCE_TAG 与 API_VERSION 不一致必须失败
    const wrongTagRes = runGenerator({
      API_TARGET: 'typescript',
      API_CHANNEL: 'snapshot',
      API_VERSION: '0.10.1',
      API_SOURCE_TAG: 'ts-v0.10.0',
      API_SOURCE_ROOT: repoRoot,
      API_OUTPUT_DIR: path.join(tempRoot, 'out-wrong-tag'),
    });
    assert.notEqual(wrongTagRes.status, 0);
    assert.match(wrongTagRes.stderr, /Snapshot tag\/version mismatch/);

    // 3) 不存在的稳定版本 tag 必须失败
    const missingTagRes = runGenerator({
      API_TARGET: 'typescript',
      API_CHANNEL: 'snapshot',
      API_VERSION: '9.9.9',
      API_SOURCE_ROOT: repoRoot,
      API_OUTPUT_DIR: path.join(tempRoot, 'out-missing-tag'),
    });
    assert.notEqual(missingTagRes.status, 0);
    assert.match(missingTagRes.stderr, /refs\/tags\/ts-v9\.9\.9/);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test('从真实不可变 tag ts-v0.10.1 生成快照应准确区分 sourceCommit 与 generatorCommit 并产出完整 SHA-256 清单', async () => {
  const tempRoot = await mkdtemp(path.join(os.tmpdir(), 'gmkit-gen-snap-tag-'));
  const worktreeDir = path.join(tempRoot, 'ts-v0.10.1-src');
  const outputDir = path.join(tempRoot, 'snapshot-out');

  execFileSync('git', ['worktree', 'add', '--detach', worktreeDir, 'refs/tags/ts-v0.10.1'], {
    cwd: repoRoot,
    stdio: 'ignore',
  });
  try {
    const res = runGenerator({
      API_TARGET: 'typescript',
      API_CHANNEL: 'snapshot',
      API_VERSION: '0.10.1',
      API_SOURCE_TAG: 'ts-v0.10.1',
      API_SOURCE_ROOT: worktreeDir,
      API_OUTPUT_DIR: outputDir,
    });
    assert.equal(res.status, 0, res.stderr || res.stdout);

    const manifest = await verifySnapshotDirectory({
      dir: outputDir,
      expectedTarget: 'typescript',
      expectedChannel: 'snapshot',
      expectedVersion: '0.10.1',
      expectedTagCommit: ts0101TagCommit,
    });
    assert.equal(manifest.sourceTag, 'ts-v0.10.1');
    assert.equal(manifest.sourceCommit, ts0101TagCommit);
    assert.equal(manifest.generatorCommit, headCommit);
    assert.notEqual(manifest.sourceCommit, manifest.generatorCommit);
    assert.equal(typeof manifest.toolchain.node, 'string');
    assert.equal(typeof manifest.toolchain.typedoc, 'string');
    assert.equal(typeof manifest.toolchain.typescript, 'string');
    assert.equal(manifest.files.some((item) => item.path === SNAPSHOT_MANIFEST_FILENAME), false);
    assert.equal(manifest.files.some((item) => item.path === 'index.html'), true);

    const rawManifest = JSON.parse(await readFile(path.join(outputDir, SNAPSHOT_MANIFEST_FILENAME), 'utf8'));
    assert.equal(rawManifest.fileCount, rawManifest.files.length);
  } finally {
    try {
      execFileSync('git', ['worktree', 'remove', '--force', worktreeDir], { cwd: repoRoot, stdio: 'ignore' });
    } catch {
      // fallback cleanup below
    }
    await rm(tempRoot, { recursive: true, force: true });
  }
});
