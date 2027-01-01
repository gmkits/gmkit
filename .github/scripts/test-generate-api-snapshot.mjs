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
import { evaluateSnapshotSync } from './should-sync-api-snapshot.mjs';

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

test('正式带连字符前缀标签 java-v0.11.0 / java-v0.11.1 / ts-v0.11.1 精确触发快照，预发布与演练一律跳过', () => {
  for (const [target, tag, version] of [
    ['java', 'java-v0.11.0', '0.11.0'],
    ['java', 'java-v0.11.1', '0.11.1'],
    ['typescript', 'ts-v0.11.1', '0.11.1'],
  ]) {
    const pushRes = evaluateSnapshotSync({
      target,
      eventName: 'push',
      refType: 'tag',
      ref: `refs/tags/${tag}`,
      refName: tag,
      version,
    });
    assert.equal(pushRes.shouldSync, true, `push ${tag} should sync`);

    const dispatchRes = evaluateSnapshotSync({
      target,
      eventName: 'workflow_dispatch',
      refType: 'tag',
      ref: `refs/tags/${tag}`,
      refName: tag,
      version,
      publishInput: 'true',
    });
    assert.equal(dispatchRes.shouldSync, true, `dispatch ${tag} publish=true should sync`);
  }

  for (const invalidCase of [
    {
      label: 'java prerelease tag',
      target: 'java',
      eventName: 'push',
      refType: 'tag',
      ref: 'refs/tags/java-v0.11.0-rc.1',
      refName: 'java-v0.11.0-rc.1',
      version: '0.11.0-rc.1',
    },
    {
      label: 'ts prerelease tag on dispatch',
      target: 'typescript',
      eventName: 'workflow_dispatch',
      refType: 'tag',
      ref: 'refs/tags/ts-v0.11.1-beta.1',
      refName: 'ts-v0.11.1-beta.1',
      version: '0.11.1-beta.1',
      publishInput: 'true',
    },
    {
      label: 'dry-run workflow_dispatch publish=false',
      target: 'java',
      eventName: 'workflow_dispatch',
      refType: 'tag',
      ref: 'refs/tags/java-v0.11.0',
      refName: 'java-v0.11.0',
      version: '0.11.0',
      publishInput: 'false',
    },
    {
      label: 'branch ref instead of tag',
      target: 'typescript',
      eventName: 'workflow_dispatch',
      refType: 'branch',
      ref: 'refs/heads/main',
      refName: 'main',
      version: '0.11.1',
      publishInput: 'true',
    },
    {
      label: 'cross-target tag mismatch',
      target: 'java',
      eventName: 'push',
      refType: 'tag',
      ref: 'refs/tags/ts-v0.11.1',
      refName: 'ts-v0.11.1',
      version: '0.11.1',
    },
    {
      label: 'version mismatch against tag suffix',
      target: 'java',
      eventName: 'push',
      refType: 'tag',
      ref: 'refs/tags/java-v0.11.0',
      refName: 'java-v0.11.0',
      version: '0.11.1',
    },
  ]) {
    const res = evaluateSnapshotSync(invalidCase);
    assert.equal(res.shouldSync, false, `${invalidCase.label} must not sync`);
  }
});

test('工作流 YAML 不再出现 !contains(github.ref_name, "-")、tag 抢跑触发器及无提交锁定的双端标签漂移', async () => {
  const publishJava = await readFile(path.join(repoRoot, '.github', 'workflows', 'publish-java.yml'), 'utf8');
  const publishTs = await readFile(path.join(repoRoot, '.github', 'workflows', 'publish-ts.yml'), 'utf8');
  const snapshotWf = await readFile(path.join(repoRoot, '.github', 'workflows', 'docs-api-snapshot.yml'), 'utf8');
  const releaseWf = await readFile(path.join(repoRoot, '.github', 'workflows', 'release.yml'), 'utf8');

  assert.equal(publishJava.includes("!contains(github.ref_name, '-')"), false);
  assert.equal(publishTs.includes("!contains(github.ref_name, '-')"), false);
  assert.equal(publishJava.includes('!contains(needs.verify-release.outputs.version, \'-\')'), true);
  assert.equal(publishTs.includes('!contains(needs.publish.outputs.version, \'-\')'), true);
  assert.equal(publishJava.includes('should-sync-api-snapshot.mjs'), true);
  assert.equal(publishTs.includes('should-sync-api-snapshot.mjs'), true);

  // docs-api-snapshot.yml 仅允许在发布成功后通过 workflow_dispatch 触发，且顶层并发组按 target/ref 隔离避免排队被顶替
  assert.equal(/^\s*push:\s*$/m.test(snapshotWf), false);
  assert.equal(snapshotWf.includes('docs-api-snapshot-${{ inputs.target }}-${{ inputs.mode }}-${{ inputs.ref }}'), true);

  // release.yml 支持锁定目标 commit 并校验同版本兄弟标签解引用一致
  assert.equal(releaseWf.includes('PINNED_COMMIT: ${{ inputs.commit }}'), true);
  assert.equal(releaseWf.includes('refs/tags/$SIBLING_TAG^{commit}'), true);

  // 只有通过候选包矩阵且重建哈希一致的 Java 制品才能发布并同步 API。
  assert.equal(publishJava.includes('for module in gmkit gmkit-sm9 gmkit-message; do'), true);
  assert.equal(publishJava.includes('test-java-packaged.mjs --dir candidate'), true);
  assert.equal(publishJava.includes('--java-only --dir candidate'), true);
  assert.equal(publishJava.includes('sm9-runtime-bundle'), false);
  assert.match(publishJava, /sync-api-snapshot:[\s\S]+?- maven-central[\s\S]+?-f sync_site=true/u);
  assert.match(publishJava, /--require-signatures[\s\S]*?release-summary\/\$module-candidate\.sha256[\s\S]*?test "\$\(sha256sum "\$jar".*? = "\$expected"[\s\S]*?-Prelease,central-publish/u);
});
