import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { checkArtifacts, checkJavaOnly, javaModules, verifyCandidate } from './audit-maven-release.mjs'

const workflow = await readFile(new URL('../.github/workflows/publish-java.yml', import.meta.url), 'utf8')

test('the release includes the parent, BOM and all three runtime modules only', () => {
  const artifacts = ['gmkit-parent', 'gmkit-bom', 'gmkit', 'gmkit-sm9', 'gmkit-message']
  checkArtifacts(artifacts)
  for (const missing of artifacts) {
    assert.throws(() => checkArtifacts(artifacts.filter(name => name !== missing)), /发布仓库/u)
  }
  assert.throws(() => checkArtifacts([...artifacts, 'gmkit-benchmarks']), /发布仓库/u)
})

test('both Java preflights install locally and only the Central step deploys', () => {
  const reactor = `-pl gmkit-bom,${javaModules.join(',')} -am`
  const commands = workflow.replace(/\\\r?\n/gu, ' ').split(/\r?\n(?= {0,8}\S)/u)
    .filter(block => /\bmvn\s/u.test(block))
  const preflights = commands.filter(block => block.includes('-Prelease') && /\binstall\b/u.test(block) && !block.includes('central-publish'))
  assert.equal(preflights.length, 2)
  for (const [i, dir] of ['maven-release', 'signed-maven-release'].entries()) {
    const command = preflights[i]
    assert.ok(command.includes('-Dmaven.repo.local=${{ runner.temp }}/' + dir + '"'))
    assert.ok(command.includes(reactor))
    assert.match(command, /\sinstall\s*$/u)
    assert.doesNotMatch(command, /DeploymentRepository/u)
  }
  const deployments = commands.filter(block => /\bdeploy\b/u.test(block))
  assert.equal(deployments.length, 1)
  assert.match(deployments[0], /-Prelease,central-publish/u)
  assert.ok(deployments[0].includes(reactor))
})

test('Central publishes the same Java candidate that passed every smoke job', () => {
  assert.doesNotMatch(workflow, /sm9-native|sm9-runtime-bundle|assemble-sm9-runtime|native-build|rustup|cargo/iu)
  const packaged = workflow.slice(workflow.indexOf('  package-runtime:'), workflow.indexOf('  test-packaged-runtime:'))
  const smoke = workflow.slice(workflow.indexOf('  test-packaged-runtime:'), workflow.indexOf('  maven-central:'))
  const central = workflow.slice(workflow.indexOf('  maven-central:'), workflow.indexOf('  sync-api-snapshot:'))
  assert.ok(packaged.includes('name: gmkit-java-candidate'))
  assert.ok(packaged.includes('path: ${{ runner.temp }}/candidate/'))
  assert.ok(smoke.includes('name: gmkit-java-candidate'))
  for (const job of [packaged, central]) {
    assert.ok(job.includes(`for module in ${javaModules.join(' ')}; do`))
    assert.ok(job.includes('release-summary/$module-candidate.sha256'))
    assert.ok(job.includes('release-summary/source.commit'))
  }
  assert.ok(packaged.includes('cmp "$RUNNER_TEMP/maven-release/cn/gmkit/$module/$VERSION/$jar" "packages/java/$module/target/$jar"'))
  assert.ok(packaged.includes('cp "packages/java/$module/target/$jar" "$RUNNER_TEMP/candidate/$jar"'))
  assert.ok(packaged.includes('sha256sum "$RUNNER_TEMP/candidate/$jar"'))
  assert.ok(central.includes('cmp "$RUNNER_TEMP/signed-maven-release/cn/gmkit/$module/$version/$module-$version.jar" "$jar"'))
  assert.ok(central.includes('sha256sum "$jar" "packages/java/$module/target/$module-$version-sources.jar"'))
  for (const os of ['ubuntu-24.04', 'ubuntu-24.04-arm', 'macos-15-intel', 'macos-latest', 'windows-2022']) {
    assert.ok(smoke.includes(os))
  }
  for (const jdk of ['8', '17', '21', '25']) assert.ok(smoke.includes(`'${jdk}'`))
  assert.match(smoke, /--candidate candidate --summary release-summary[\s\S]*?--source-commit "\$GITHUB_SHA"[\s\S]*?test-compile[\s\S]*?matrix\.java[\s\S]*?test-sm9-packaged\.mjs --java-only --dir candidate/u)
  assert.ok(smoke.includes('test-java-packaged.mjs --dir candidate --version "${{ needs.verify-release.outputs.version }}"'))
  assert.match(central, /needs:[\s\S]*?- test-packaged-runtime[\s\S]*?environment: maven-central/u)
  assert.match(central, /--require-signatures[\s\S]*?test "\$\(sha256sum "\$jar".*? = "\$expected"[\s\S]*?audited-jars\.sha256[\s\S]*?-Prelease,central-publish[\s\S]*?sha256sum -c/u)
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
  await writeFile(join(summary, 'source.commit'), revision + '\n')
  for (const name of javaModules) {
    const hash = createHash('sha256').update(name).digest('hex')
    await writeFile(join(summary, `${name}-candidate.sha256`), hash + '\n')
    await writeFile(join(dir, `${name}-1.2.3.jar`), name)
  }
  const verify = () => verifyCandidate(dir, summary, '1.2.3', revision)
  await verify()
  await assert.rejects(verifyCandidate(dir, summary, '1.2.4', revision), /exactly the candidate JARs/u)
  await assert.rejects(verifyCandidate(dir, summary, '1.2.3', 'e'.repeat(40)), /source mismatch/u)
  for (const name of javaModules) {
    const jar = join(dir, `${name}-1.2.3.jar`)
    await writeFile(jar, 'changed')
    await assert.rejects(verify(), /SHA-256 mismatch/u)
    await rm(jar)
    await assert.rejects(verify(), /exactly the candidate JARs/u)
    const stale = join(dir, `${name}-1.2.2.jar`)
    await writeFile(stale, name)
    await assert.rejects(verify(), /exactly the candidate JARs/u)
    await rm(stale)
    await writeFile(jar, name)
  }
  await writeFile(join(dir, 'extra.jar'), 'abc')
  await assert.rejects(verify(), /exactly the candidate JARs/u)
})

test('published POMs must inherit BC and keep the message dependencies and BOM in lockstep', async t => {
  const tmp = await mkdtemp(join(tmpdir(), 'gmkit-release-pom-'))
  t.after(() => rm(tmp, { recursive: true, force: true }))
  const parent = join(tmp, 'parent.pom')
  const child = join(tmp, 'sm9.pom')
  const message = join(tmp, 'message.pom')
  const bom = join(tmp, 'bom.pom')
  const java = join(import.meta.dirname, '../packages/java')
  const base = await readFile(join(java, 'pom.xml'), 'utf8')
  const sm9 = await readFile(join(java, 'gmkit-sm9/pom.xml'), 'utf8')
  const messagePom = await readFile(join(java, 'gmkit-message/pom.xml'), 'utf8')
  const bomPom = await readFile(join(java, 'gmkit-bom/pom.xml'), 'utf8')
  const version = base.match(/<version>([^<]+)<\/version>/u)[1]
  const compile = spawnSync('javac', ['-proc:none', '-d', tmp, join(import.meta.dirname, 'sm9/ReleasePomCheck.java')],
    { encoding: 'utf8' })
  assert.equal(compile.status, 0, compile.stderr)
  const run = () => spawnSync('java', ['-cp', tmp, 'ReleasePomCheck', parent, child, version, message, bom], { encoding: 'utf8' })
  await writeFile(parent, base)
  await writeFile(child, sm9)
  await writeFile(message, messagePom)
  await writeFile(bom, bomPom)
  const positive = run()
  assert.equal(positive.status, 0, positive.stderr)
  for (const entry of ['<scope>test</scope>', '<optional>true</optional>', '<version>1.86</version>']) {
    await writeFile(child, sm9.replace('<artifactId>bcprov-jdk18on</artifactId>', '$&' + entry))
    const negative = run()
    assert.notEqual(negative.status, 0)
    assert.match(negative.stderr, /non-optional compile dependency/u)
  }
  await writeFile(child, sm9)
  await writeFile(message, messagePom.replace('<artifactId>bcprov-jdk18on</artifactId>', '$&<optional>true</optional>'))
  assert.match(run().stderr, /gmkit-message requires a non-optional compile dependency/u)
  await writeFile(message, messagePom.replace('${project.version}', '0.10.1'))
  assert.match(run().stderr, /gmkit-message must depend on gmkit/u)
  await writeFile(message, messagePom)
  await writeFile(bom, bomPom.replace('<artifactId>gmkit-message</artifactId>', '<artifactId>missing</artifactId>'))
  assert.match(run().stderr, /gmkit-bom must manage gmkit-message/u)
  await writeFile(bom, bomPom)
  await writeFile(parent, base.replace('<bouncycastle.version>1.87', '<bouncycastle.version>1.86'))
  assert.match(run().stderr, /Expected Bouncy Castle 1\.87/u)
})
