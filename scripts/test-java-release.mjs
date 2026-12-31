import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { checkJavaOnly, verifyCandidate } from './audit-maven-release.mjs'

const workflow = await readFile(new URL('../.github/workflows/publish-java.yml', import.meta.url), 'utf8')

test('both Java preflights install locally and only the Central step deploys', () => {
  const commands = workflow.replace(/\\\r?\n/gu, ' ').split(/\r?\n(?= {0,8}\S)/u)
    .filter(block => /\bmvn\s/u.test(block))
  const preflights = commands.filter(block => block.includes('-Prelease') && /\binstall\b/u.test(block) && !block.includes('central-publish'))
  assert.equal(preflights.length, 2)
  for (const [i, dir] of ['maven-release', 'signed-maven-release'].entries()) {
    const command = preflights[i]
    assert.ok(command.includes('-Dmaven.repo.local=${{ runner.temp }}/' + dir + '"'))
    assert.match(command, /-pl gmkit-bom,gmkit,gmkit-sm9 -am/u)
    assert.match(command, /\sinstall\s*$/u)
    assert.doesNotMatch(command, /DeploymentRepository/u)
  }
  const deployments = commands.filter(block => /\bdeploy\b/u.test(block))
  assert.equal(deployments.length, 1)
  assert.match(deployments[0], /-Prelease,central-publish/u)
})

test('Central publishes the same Java candidate that passed every smoke job', () => {
  assert.doesNotMatch(workflow, /sm9-native|sm9-runtime-bundle|assemble-sm9-runtime|native-build|rustup|cargo/iu)
  const packaged = workflow.slice(workflow.indexOf('  package-runtime:'), workflow.indexOf('  test-packaged-runtime:'))
  const smoke = workflow.slice(workflow.indexOf('  test-packaged-runtime:'), workflow.indexOf('  maven-central:'))
  const central = workflow.slice(workflow.indexOf('  maven-central:'), workflow.indexOf('  sync-api-snapshot:'))
  assert.ok(packaged.includes('name: gmkit-sm9-java-candidate'))
  assert.ok(smoke.includes('name: gmkit-sm9-java-candidate'))
  for (const job of [packaged, central]) {
    assert.ok(job.includes('gmkit-sm9-candidate.sha256'))
    assert.ok(job.includes('release-summary/source.commit'))
  }
  for (const os of ['ubuntu-24.04', 'ubuntu-24.04-arm', 'macos-15-intel', 'macos-latest', 'windows-2022']) {
    assert.ok(smoke.includes(os))
  }
  for (const jdk of ['8', '17', '21', '25']) assert.ok(smoke.includes(`'${jdk}'`))
  assert.match(smoke, /--candidate candidate --summary release-summary[\s\S]*?--source-commit "\$GITHUB_SHA"[\s\S]*?test-compile[\s\S]*?matrix\.java[\s\S]*?test-sm9-packaged\.mjs --java-only --dir candidate/u)
  assert.match(central, /needs:[\s\S]*?- test-packaged-runtime[\s\S]*?environment: maven-central/u)
  assert.match(central, /--require-signatures[\s\S]*?test "\$actual_sm9_sha" = "\$expected_sm9_sha"[\s\S]*?-Prelease,central-publish[\s\S]*?sha256sum -c/u)
  assert.doesNotMatch(central, /-Dgpg\.skip/u)
})

test('release and source JARs reject stale native, embedded BC and mixed-version resources', () => {
  checkJavaOnly(['META-INF/LICENSE', 'META-INF/NOTICE', 'cn/gmkit/sm9/SM9JniBackend.class',
    'META-INF/versions/22/cn/gmkit/sm9/SM9FfmBackend.class'], 'gmkit-sm9')
  for (const entry of [
    'native/linux-aarch64/libgmkitsm9.so',
    'native/empty-file',
    'META-INF/gmkit/sm9-native.properties',
    'META-INF/gmkit/sm9-native.sha256',
    'META-INF/licenses/rust/THIRD-PARTY.txt',
    'META-INF/licenses/gmssl/LICENSE',
    'META-INF/versions/9/native/linux/data',
    'META-INF/versions/22/org/bouncycastle/crypto/Example.class',
    'nested/bcprov.jar', 'lib/gmssl.so.3', 'lib/gmkit.DLL', 'lib/engine.dylib', 'engine.wasm',
  ]) {
    assert.throws(() => checkJavaOnly([entry], 'gmkit-sm9'), /不得内嵌/u, entry)
  }
})

test('smoke accepts only the release version, source revision and exact candidate bytes', async t => {
  const summary = await mkdtemp(join(tmpdir(), 'gmkit-release-sample-'))
  t.after(() => rm(summary, { recursive: true, force: true }))
  const dir = join(summary, 'candidate')
  await mkdir(dir)
  const revision = 'd'.repeat(40)
  const jar = join(dir, 'gmkit-sm9-1.2.3.jar')
  await writeFile(join(summary, 'source.commit'), revision + '\n')
  await writeFile(join(summary, 'gmkit-sm9-candidate.sha256'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n')
  await writeFile(jar, 'abc')
  await verifyCandidate(dir, summary, '1.2.3', revision)
  await assert.rejects(verifyCandidate(dir, summary, '1.2.4', revision), /exactly one candidate/u)
  await assert.rejects(verifyCandidate(dir, summary, '1.2.3', 'e'.repeat(40)), /source mismatch/u)
  await writeFile(jar, 'abcd')
  await assert.rejects(verifyCandidate(dir, summary, '1.2.3', revision), /SHA-256 mismatch/u)
  await writeFile(join(dir, 'extra.jar'), 'abc')
  await assert.rejects(verifyCandidate(dir, summary, '1.2.3', revision), /exactly one candidate/u)
})

test('BC must be a regular compile dependency managed by the published parent', async t => {
  const tmp = await mkdtemp(join(tmpdir(), 'gmkit-release-pom-'))
  t.after(() => rm(tmp, { recursive: true, force: true }))
  const parent = join(tmp, 'parent.pom')
  const child = join(tmp, 'sm9.pom')
  const java = join(import.meta.dirname, '../packages/java')
  const base = await readFile(join(java, 'pom.xml'), 'utf8')
  const sm9 = await readFile(join(java, 'gmkit-sm9/pom.xml'), 'utf8')
  const version = base.match(/<version>([^<]+)<\/version>/u)[1]
  const compile = spawnSync('javac', ['-proc:none', '-d', tmp, join(import.meta.dirname, 'sm9/ReleasePomCheck.java')],
    { encoding: 'utf8' })
  assert.equal(compile.status, 0, compile.stderr)
  const run = () => spawnSync('java', ['-cp', tmp, 'ReleasePomCheck', parent, child, version], { encoding: 'utf8' })
  await writeFile(parent, base)
  await writeFile(child, sm9)
  const positive = run()
  assert.equal(positive.status, 0, positive.stderr)
  for (const entry of ['<scope>test</scope>', '<optional>true</optional>', '<version>1.86</version>']) {
    await writeFile(child, sm9.replace('<artifactId>bcprov-jdk18on</artifactId>', '$&' + entry))
    const negative = run()
    assert.notEqual(negative.status, 0)
    assert.match(negative.stderr, /non-optional compile dependency/u)
  }
  await writeFile(child, sm9)
  await writeFile(parent, base.replace('<bouncycastle.version>1.87', '<bouncycastle.version>1.86'))
  assert.match(run().stderr, /Expected Bouncy Castle 1\.87/u)
})
