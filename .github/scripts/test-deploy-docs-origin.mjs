import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  SNAPSHOT_MANIFEST_FILENAME,
  writeSnapshotManifest,
} from './verify-api-snapshot-manifest.mjs';

const repoRoot = path.resolve(import.meta.dirname, '..', '..');
const script = '.github/scripts/deploy-docs-origin.sh';

function gitBashCommand() {
  if (process.platform !== 'win32') return 'bash';
  const execPath = execFileSync('git', ['--exec-path'], { encoding: 'utf8' }).trim();
  return path.resolve(execPath, '..', '..', '..', 'bin', 'bash.exe');
}

function bashPath(file) {
  const normalized = file.replaceAll('\\', '/');
  if (process.platform !== 'win32') return normalized;
  return normalized.replace(/^([A-Za-z]):\//, (_, drive) => `/${drive.toLowerCase()}/`);
}

function resolveTagCommit(tag) {
  return execFileSync('git', ['rev-parse', '--verify', `refs/tags/${tag}^{commit}`], {
    cwd: repoRoot,
    encoding: 'utf8',
  }).trim();
}

const headCommit = execFileSync('git', ['rev-parse', '--verify', 'HEAD'], {
  cwd: repoRoot,
  encoding: 'utf8',
}).trim();
const ts0101Commit = resolveTagCommit('ts-v0.10.1');
const java0101Commit = resolveTagCommit('java-v0.10.1');
const otherCommit = '1111111111111111111111111111111111111111';

function run(envOverrides, extraEnv = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(gitBashCommand(), [script], {
      cwd: repoRoot,
      env: {
        ...process.env,
        DOCS_VALIDATE_ONLY: 'true',
        DOCS_SOURCE_DIR: bashPath(envOverrides.sourceDir),
        DOCS_REMOTE_DIR: envOverrides.remoteDir,
        DEPLOY_COMMIT: 'test-commit',
        SSH_PRIVATE_KEY: 'test-key',
        SSH_REMOTE_USER: 'test-user',
        SSH_REMOTE_HOST: 'test-host',
        SSH_HOST_FINGERPRINT: 'SHA256:test-fingerprint',
        DOCS_DEPLOY_MODE: envOverrides.mode ?? 'site',
        API_LANGUAGE: envOverrides.language ?? 'typescript',
        API_VERSION: envOverrides.version ?? '0.10.1',
        ...extraEnv,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', reject);
    child.on('exit', (code) => resolve({ code, stdout, stderr }));
  });
}

async function createSnapshotArtifact(dir, {
  target = 'typescript',
  channel = 'snapshot',
  version = '0.10.1',
  sourceCommit = target === 'typescript' ? ts0101Commit : java0101Commit,
  generatorCommit = headCommit,
} = {}) {
  await rm(dir, { recursive: true, force: true });
  await mkdir(path.join(dir, 'assets'), { recursive: true });
  await writeFile(path.join(dir, 'index.html'), `<!doctype html><title>${target} ${version}</title>`, 'utf8');
  await writeFile(path.join(dir, 'assets', 'main.js'), 'console.log("ok");\n', 'utf8');
  return writeSnapshotManifest({
    outputDir: dir,
    target,
    channel,
    version,
    sourceTag: channel === 'snapshot' ? `${target === 'typescript' ? 'ts-v' : 'java-v'}${version}` : null,
    sourceCommit,
    generatorCommit,
    toolchain: target === 'typescript'
      ? { node: process.version, typedoc: '0.28.20', typescript: '5.9.3' }
      : { node: process.version, java: '21', maven: '3.9', mavenJavadocPlugin: '3.7.0' },
  });
}

const temporary = await mkdtemp(path.join(os.tmpdir(), 'gmkit-deploy-contract-'));
try {
  // 1) 主站部署契约与 ssh-keyscan 错误透传
  const site = path.join(temporary, 'site');
  await mkdir(site, { recursive: true });
  await writeFile(path.join(site, 'index.html'), '<!doctype html>');
  await writeFile(path.join(site, 'deployment.json'), '{"commit":"test-commit"}');

  const valid = await run({ sourceDir: site, remoteDir: '/home/gmkit-site/www/' });
  assert.equal(valid.code, 0, valid.stderr);

  const scanFailure = path.join(temporary, 'scan-failure.sh');
  await writeFile(scanFailure, 'ssh-keyscan() { echo "fixture: resolution failed" >&2; return 1; }\n');
  const failedScan = await run({ sourceDir: site, remoteDir: '/home/gmkit-site/www/' }, {
    DOCS_VALIDATE_ONLY: 'false',
    BASH_ENV: bashPath(scanFailure),
  });
  assert.equal(failedScan.code, 1);
  assert.match(failedScan.stderr, /fixture: resolution failed/);
  assert.match(failedScan.stderr, /ssh-keyscan failed/);

  const wrongRemote = await run({ sourceDir: site, remoteDir: '/tmp/site/' });
  assert.notEqual(wrongRemote.code, 0);
  assert.match(wrongRemote.stderr, /Refusing unexpected remote directory/);

  const missingArtifact = await run({ sourceDir: temporary, remoteDir: '/home/gmkit-site/www/' });
  assert.notEqual(missingArtifact.code, 0);
  assert.match(missingArtifact.stderr, /artifact is incomplete/);

  const unsupportedMode = await run({
    sourceDir: site,
    remoteDir: '/home/gmkit-site/www/',
    mode: 'unknown',
  });
  assert.notEqual(unsupportedMode.code, 0);
  assert.match(unsupportedMode.stderr, /Unsupported DOCS_DEPLOY_MODE/);

  // 2) API latest / snapshot 本地清单与摘要核验正例
  for (const language of ['typescript', 'java']) {
    for (const mode of ['api-latest', 'api-snapshot']) {
      const channel = mode === 'api-latest' ? 'latest' : 'snapshot';
      const artifactDir = path.join(temporary, `${language}-${channel}`);
      await createSnapshotArtifact(artifactDir, { target: language, channel, version: '0.10.1' });
      const suffix = mode === 'api-latest' ? 'latest' : 'versions/0.10.1';
      const api = await run({
        sourceDir: artifactDir,
        remoteDir: `/home/gmkit-site/www/api/${language}/${suffix}/`,
        mode,
        language,
      });
      assert.equal(api.code, 0, api.stderr);
    }
  }

  // 3) API 快照负例：预览版本、未知语言、未知 tag、缺失清单、sourceCommit 不匹配、自引用、缺文件、篡改文件、多出未登记文件
  const preview = await run({
    sourceDir: site,
    remoteDir: '/home/gmkit-site/www/api/typescript/versions/0.10.1-rc.1/',
    mode: 'api-snapshot',
    version: '0.10.1-rc.1',
  });
  assert.notEqual(preview.code, 0);
  assert.match(preview.stderr, /stable semantic version/);

  const badLanguage = await run({
    sourceDir: site,
    remoteDir: '/home/gmkit-site/www/api/unknown/latest/',
    mode: 'api-latest',
    language: 'unknown',
  });
  assert.notEqual(badLanguage.code, 0);

  const missingManifest = await run({
    sourceDir: site,
    remoteDir: '/home/gmkit-site/www/api/typescript/versions/0.10.1/',
    mode: 'api-snapshot',
    language: 'typescript',
    version: '0.10.1',
  });
  assert.notEqual(missingManifest.code, 0);
  assert.match(missingManifest.stderr, /Missing snapshot-manifest\.json/);

  const unknownTagDir = path.join(temporary, 'unknown-tag');
  await createSnapshotArtifact(unknownTagDir, { target: 'typescript', channel: 'snapshot', version: '9.9.9', sourceCommit: ts0101Commit });
  const unknownTag = await run({
    sourceDir: unknownTagDir,
    remoteDir: '/home/gmkit-site/www/api/typescript/versions/9.9.9/',
    mode: 'api-snapshot',
    language: 'typescript',
    version: '9.9.9',
  });
  assert.notEqual(unknownTag.code, 0);
  assert.match(unknownTag.stderr, /Immutable release tag refs\/tags\/ts-v9\.9\.9 does not exist/);

  const wrongSourceCommitDir = path.join(temporary, 'wrong-source-commit');
  await createSnapshotArtifact(wrongSourceCommitDir, {
    target: 'typescript',
    channel: 'snapshot',
    version: '0.10.1',
    sourceCommit: otherCommit,
  });
  const wrongSource = await run({
    sourceDir: wrongSourceCommitDir,
    remoteDir: '/home/gmkit-site/www/api/typescript/versions/0.10.1/',
    mode: 'api-snapshot',
    language: 'typescript',
    version: '0.10.1',
  });
  assert.notEqual(wrongSource.code, 0);
  assert.match(wrongSource.stderr, /does not match immutable tag ts-v0\.10\.1/);

  const tamperedDir = path.join(temporary, 'tampered');
  await createSnapshotArtifact(tamperedDir, { target: 'typescript', channel: 'snapshot', version: '0.10.1' });
  await writeFile(path.join(tamperedDir, 'index.html'), '<!doctype html><title>TAMPERED</title>', 'utf8');
  const tampered = await run({
    sourceDir: tamperedDir,
    remoteDir: '/home/gmkit-site/www/api/typescript/versions/0.10.1/',
    mode: 'api-snapshot',
    language: 'typescript',
    version: '0.10.1',
  });
  assert.notEqual(tampered.code, 0);
  assert.match(tampered.stderr, /Tampered snapshot file index\.html/);

  const missingFileDir = path.join(temporary, 'missing-file');
  await createSnapshotArtifact(missingFileDir, { target: 'typescript', channel: 'snapshot', version: '0.10.1' });
  await rm(path.join(missingFileDir, 'assets', 'main.js'));
  const missingFile = await run({
    sourceDir: missingFileDir,
    remoteDir: '/home/gmkit-site/www/api/typescript/versions/0.10.1/',
    mode: 'api-snapshot',
    language: 'typescript',
    version: '0.10.1',
  });
  assert.notEqual(missingFile.code, 0);
  assert.match(missingFile.stderr, /Missing snapshot file listed in snapshot-manifest\.json: assets\/main\.js/);

  const extraFileDir = path.join(temporary, 'extra-file');
  await createSnapshotArtifact(extraFileDir, { target: 'typescript', channel: 'snapshot', version: '0.10.1' });
  await writeFile(path.join(extraFileDir, 'unlisted.html'), 'unlisted', 'utf8');
  const extraFile = await run({
    sourceDir: extraFileDir,
    remoteDir: '/home/gmkit-site/www/api/typescript/versions/0.10.1/',
    mode: 'api-snapshot',
    language: 'typescript',
    version: '0.10.1',
  });
  assert.notEqual(extraFile.code, 0);
  assert.match(extraFile.stderr, /Unlisted extra file in snapshot directory: unlisted\.html/);

  const selfListedDir = path.join(temporary, 'self-listed');
  const selfManifest = await createSnapshotArtifact(selfListedDir, { target: 'typescript', channel: 'snapshot', version: '0.10.1' });
  selfManifest.files.push({
    path: SNAPSHOT_MANIFEST_FILENAME,
    sha256: '0'.repeat(64),
    size: 10,
  });
  selfManifest.files.sort((a, b) => (a.path < b.path ? -1 : 1));
  selfManifest.fileCount = selfManifest.files.length;
  await writeFile(path.join(selfListedDir, SNAPSHOT_MANIFEST_FILENAME), JSON.stringify(selfManifest, null, 2), 'utf8');
  const selfListed = await run({
    sourceDir: selfListedDir,
    remoteDir: '/home/gmkit-site/www/api/typescript/versions/0.10.1/',
    mode: 'api-snapshot',
    language: 'typescript',
    version: '0.10.1',
  });
  assert.notEqual(selfListed.code, 0);
  assert.match(selfListed.stderr, /must not include itself/);

  // 4) versions.json 本地契约校验（含不存在的 tag 拦截）
  const manifestDir = path.join(temporary, 'manifest-pkg');
  await mkdir(manifestDir, { recursive: true });
  for (const content of [
    '{broken',
    '{}',
    '{"packages":[{"id":"java","versions":[{"version":"../bad"}]}]}',
    '{"packages":[{"id":"java","versions":[{"version":"9.9.9"}]}]}',
  ]) {
    await writeFile(path.join(manifestDir, 'versions.json'), content);
    const invalid = await run({ sourceDir: manifestDir, remoteDir: '/home/gmkit-site/www/api/', mode: 'api-manifest' });
    assert.notEqual(invalid.code, 0, content);
  }
  await writeFile(
    path.join(manifestDir, 'versions.json'),
    JSON.stringify({ packages: [{ id: 'java', versions: [{ version: '0.10.1' }] }] }),
  );
  const manifestOk = await run({ sourceDir: manifestDir, remoteDir: '/home/gmkit-site/www/api/', mode: 'api-manifest' });
  assert.equal(manifestOk.code, 0, manifestOk.stderr);

  // 5) 模拟远端源站全链路验证：部署后远端 SHA-256 核对、同版本不同 sourceCommit 拒绝静默覆盖、远端篡改阻断、无清单旧快照禁止发布到 versions.json
  const fakeOriginSite = path.join(temporary, 'fake-origin-www');
  await mkdir(fakeOriginSite, { recursive: true });
  const mockRemoteEnv = path.join(temporary, 'mock-remote.sh');
  await writeFile(mockRemoteEnv, `
ssh-keyscan() {
  echo "test-host ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGmkitTestHostKey00000000000000000000000000"
}
ssh-keygen() {
  echo "256 SHA256:test-fingerprint test-host (ED25519)"
}
ssh() {
  while [[ $# -gt 1 ]]; do shift; done
  bash -c "$1"
}
rsync() {
  while [[ $# -gt 2 ]]; do shift; done
  local src="$1"
  local dst="$2"
  local dst_path="\${dst#*:}"
  mkdir -p "$dst_path"
  rm -rf "$dst_path"/*
  cp -R "\${src%/}"/. "$dst_path"/
  if [[ "\${MOCK_CORRUPT_REMOTE:-false}" == "true" ]]; then
    printf 'corrupted' >> "$dst_path/index.html"
  fi
}
`, 'utf8');

  const validTsSnap = path.join(temporary, 'ts-snap-live');
  await createSnapshotArtifact(validTsSnap, { target: 'typescript', channel: 'snapshot', version: '0.10.1' });
  const remoteTsDir = `${bashPath(fakeOriginSite)}/api/typescript/versions/0.10.1/`;

  // 5a) 首次远端部署并通过远端逐文件 SHA-256 校验
  const firstDeploy = await run(
    { sourceDir: validTsSnap, remoteDir: remoteTsDir, mode: 'api-snapshot', language: 'typescript', version: '0.10.1' },
    { DOCS_VALIDATE_ONLY: 'false', DOCS_SITE_ROOT: bashPath(fakeOriginSite), BASH_ENV: bashPath(mockRemoteEnv) },
  );
  assert.equal(firstDeploy.code, 0, firstDeploy.stderr);

  // 5b) 同版本、相同 sourceCommit 但新的 generatorCommit 重建允许幂等更新
  const rebuiltSameSource = path.join(temporary, 'ts-snap-rebuilt');
  await createSnapshotArtifact(rebuiltSameSource, {
    target: 'typescript',
    channel: 'snapshot',
    version: '0.10.1',
    sourceCommit: ts0101Commit,
    generatorCommit: '2222222222222222222222222222222222222222',
  });
  const sameSourceDeploy = await run(
    { sourceDir: rebuiltSameSource, remoteDir: remoteTsDir, mode: 'api-snapshot', language: 'typescript', version: '0.10.1' },
    { DOCS_VALIDATE_ONLY: 'false', DOCS_SITE_ROOT: bashPath(fakeOriginSite), BASH_ENV: bashPath(mockRemoteEnv) },
  );
  assert.equal(sameSourceDeploy.code, 0, sameSourceDeploy.stderr);

  // 5c) 若远端已存在不同 sourceCommit 的同版本快照，必须拒绝静默覆盖且保留原远端内容
  const remoteManifestPath = path.join(fakeOriginSite, 'api', 'typescript', 'versions', '0.10.1', SNAPSHOT_MANIFEST_FILENAME);
  const conflictedRemote = JSON.parse(await readFile(remoteManifestPath, 'utf8'));
  conflictedRemote.sourceCommit = otherCommit;
  await writeFile(remoteManifestPath, JSON.stringify(conflictedRemote, null, 2), 'utf8');
  await writeFile(path.join(fakeOriginSite, 'api', 'typescript', 'versions', '0.10.1', 'sentinel.txt'), 'preserve-me', 'utf8');

  const conflictDeploy = await run(
    { sourceDir: validTsSnap, remoteDir: remoteTsDir, mode: 'api-snapshot', language: 'typescript', version: '0.10.1' },
    { DOCS_VALIDATE_ONLY: 'false', DOCS_SITE_ROOT: bashPath(fakeOriginSite), BASH_ENV: bashPath(mockRemoteEnv) },
  );
  assert.notEqual(conflictDeploy.code, 0);
  assert.match(conflictDeploy.stderr, /Refusing silent overwrite of typescript@0\.10\.1/);
  assert.equal(await readFile(path.join(fakeOriginSite, 'api', 'typescript', 'versions', '0.10.1', 'sentinel.txt'), 'utf8'), 'preserve-me');

  // 5d) 远端传输损坏时部署后 SHA-256 核对必须失败
  await rm(path.join(fakeOriginSite, 'api', 'typescript', 'versions', '0.10.1'), { recursive: true, force: true });
  const corruptedRemoteDeploy = await run(
    { sourceDir: validTsSnap, remoteDir: remoteTsDir, mode: 'api-snapshot', language: 'typescript', version: '0.10.1' },
    {
      DOCS_VALIDATE_ONLY: 'false',
      DOCS_SITE_ROOT: bashPath(fakeOriginSite),
      BASH_ENV: bashPath(mockRemoteEnv),
      MOCK_CORRUPT_REMOTE: 'true',
    },
  );
  assert.notEqual(corruptedRemoteDeploy.code, 0);

  // 5e) 历史无清单远端目录（仅有 index.html 无 snapshot-manifest.json）不能被当作可信来源发布进 versions.json
  const legacyJavaRemote = path.join(fakeOriginSite, 'api', 'java', 'versions', '0.10.1');
  await mkdir(legacyJavaRemote, { recursive: true });
  await writeFile(path.join(legacyJavaRemote, 'index.html'), '<!doctype html><title>Legacy unverified</title>', 'utf8');

  const unmanifestedPublish = await run(
    { sourceDir: manifestDir, remoteDir: `${bashPath(fakeOriginSite)}/api/`, mode: 'api-manifest' },
    { DOCS_VALIDATE_ONLY: 'false', DOCS_SITE_ROOT: bashPath(fakeOriginSite), BASH_ENV: bashPath(mockRemoteEnv) },
  );
  assert.notEqual(unmanifestedPublish.code, 0);
  assert.match(unmanifestedPublish.stderr, /lacks snapshot-manifest\.json; rebuild from immutable release tag/);

  // 从不可变 tag 重建补录 java@0.10.1 清单后，versions.json 发布成功
  const validJavaSnap = path.join(temporary, 'java-snap-live');
  await createSnapshotArtifact(validJavaSnap, { target: 'java', channel: 'snapshot', version: '0.10.1' });
  const javaSnapDeploy = await run(
    {
      sourceDir: validJavaSnap,
      remoteDir: `${bashPath(fakeOriginSite)}/api/java/versions/0.10.1/`,
      mode: 'api-snapshot',
      language: 'java',
      version: '0.10.1',
    },
    { DOCS_VALIDATE_ONLY: 'false', DOCS_SITE_ROOT: bashPath(fakeOriginSite), BASH_ENV: bashPath(mockRemoteEnv) },
  );
  assert.equal(javaSnapDeploy.code, 0, javaSnapDeploy.stderr);

  const verifiedPublish = await run(
    { sourceDir: manifestDir, remoteDir: `${bashPath(fakeOriginSite)}/api/`, mode: 'api-manifest' },
    { DOCS_VALIDATE_ONLY: 'false', DOCS_SITE_ROOT: bashPath(fakeOriginSite), BASH_ENV: bashPath(mockRemoteEnv) },
  );
  assert.equal(verifiedPublish.code, 0, verifiedPublish.stderr);

  console.log('[docs-deploy-contract] PASS');
} finally {
  await rm(temporary, { recursive: true, force: true });
}
