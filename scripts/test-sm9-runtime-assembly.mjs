#!/usr/bin/env node
import assert from 'node:assert/strict'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { assemble } from './assemble-sm9-runtime.mjs'
import { expectedSymbols, nativePath, platformFiles, platforms, rust, sha256, verifyBundle, verifyExports } from './sm9-runtime.mjs'

// Minimal machine headers for assembly tests only. Native jobs build and
// execute real libraries on each host and check their complete export table.
function fixture(platform) {
  const bytes = Buffer.alloc(128)
  const arm = platform.endsWith('-aarch64')
  if (platform.startsWith('linux')) {
    bytes.writeUInt32LE(0x464c457f, 0)
    bytes.set([2, 1], 4)
    bytes.writeUInt16LE(3, 16)
    bytes.writeUInt16LE(arm ? 183 : 62, 18)
  } else if (platform.startsWith('darwin')) {
    bytes.writeUInt32LE(0xfeedfacf, 0)
    bytes.writeUInt32LE(arm ? 0x100000c : 0x1000007, 4)
    bytes.writeUInt32LE(6, 12)
  } else {
    bytes.writeUInt16LE(0x5a4d, 0)
    bytes.writeUInt32LE(64, 60)
    bytes.writeUInt32LE(0x4550, 64)
    bytes.writeUInt16LE(0x8664, 68)
    bytes.writeUInt16LE(0x2000, 86)
  }
  return bytes
}

test('one binary per target, reproducible metadata, no stale or misplaced content', async t => {
  const root = await mkdtemp(join(tmpdir(), 'gmkit-sm9-assembly-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const input = join(root, 'input')
  const output = join(root, 'output')
  const commit = 'a'.repeat(40)
  for (const platform of platforms) {
    const dir = join(input, 'sm9-native-' + platform)
    await mkdir(dir, { recursive: true })
    await writeFile(join(dir, platformFiles[platform]), fixture(platform))
  }
  await assemble(input, output, commit)
  const metadata = join(output, 'META-INF/gmkit')
  const manifest = await readFile(join(metadata, 'sm9-native.sha256'), 'utf8')
  const hashes = platforms.map(p => sha256(fixture(p)) + '  ' + nativePath(p)).sort()
  assert.equal(hashes.length, 5)
  assert.equal(manifest, hashes.join('\n') + '\n')
  const props = await readFile(join(metadata, 'sm9-native.properties'), 'utf8')
  for (const field of ['bundle.format=2', 'engine=gmkit-sm9-rs', 'abi.version=2',
    'linux.glibc.max=2.34', 'source.commit=' + commit, 'platforms=' + platforms.join(','),
    'cargo.lock.sha256=' + sha256(await readFile(join(rust, 'Cargo.lock')))]) {
    assert.ok(props.split('\n').includes(field), field)
  }
  await assert.rejects(verifyBundle(output, 'b'.repeat(40)), /metadata/)
  await writeFile(join(metadata, 'sm9-native.sha256'), manifest + hashes[0] + '\n')
  await assert.rejects(verifyBundle(output, commit), /SHA-256/)
  await assemble(input, output, commit, ['linux-aarch64'])
  await verifyBundle(output, commit, ['linux-aarch64'])
  await assert.rejects(verifyBundle(output, commit), /metadata/)
  const windows = join(input, 'sm9-native-windows-x86_64')
  await writeFile(join(windows, 'gmssl.dll'), 'legacy')
  await assert.rejects(assemble(input, output, commit), /Expected only/)
  await rm(join(windows, 'gmssl.dll'))
  await writeFile(join(windows, 'gmkitsm9.dll'), fixture('darwin-x86_64'))
  await assert.rejects(assemble(input, output, commit), /architecture/)
  await rm(join(windows, 'gmkitsm9.dll'))
  await assert.rejects(assemble(input, output, commit), /windows-x86_64\/gmkitsm9\.dll/)
  await verifyBundle(output, commit, ['linux-aarch64'])
})

test('strict 30+30 legacy and 4+4 v2 export sets for nm and PE listings', async () => {
  const names = [...await expectedSymbols()]
  assert.equal(await verifyExports(names.map(n => '0100 T _' + n).join('\n')), 68)
  assert.equal(await verifyExports(names.map(n => '  1  0  100 ' + n).join('\n')), 68)
  await assert.rejects(verifyExports(names.slice(1).join('\n')), /Missing/)
  await assert.rejects(verifyExports([...names, 'gmkit_sm9_test_panic'].join('\n')), /unexpected/)
})

test('both Java preflights install locally and only the Central step deploys', async () => {
  const workflow = await readFile(new URL('../.github/workflows/publish-java.yml', import.meta.url), 'utf8')
  const commands = workflow.replace(/\\\r?\n/gu, ' ').split(/\r?\n(?= {0,8}\S)/u)
    .filter(block => /\bmvn\s/u.test(block))
  const preflights = commands.filter(block => block.includes('-Psm9-runtime-bundle,release') && !block.includes('central-publish'))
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
  assert.match(deployments[0], /-Psm9-runtime-bundle,release,central-publish/u)
})
