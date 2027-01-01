#!/usr/bin/env node

import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, readdir, rm, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(import.meta.dirname, '..')
export const javaModules = Object.freeze(['gmkit', 'gmkit-sm9', 'gmkit-message'])

export function checkArtifacts(names) {
  const expected = ['gmkit-parent', 'gmkit-bom', ...javaModules].sort()
  const actual = [...names].sort()
  if (actual.length !== expected.length || actual.some((name, index) => name !== expected[index])) {
    throw new Error(`发布仓库应只包含 ${expected.join(', ')}，实际为：${actual.join(', ')}`)
  }
}

function parseArgs(argv) {
  const args = new Map()
  for (let index = 0; index < argv.length; index += 1) {
    const key = argv[index]
    if (!key?.startsWith('--')) throw new Error(`参数格式错误：${key}`)
    if (key === '--require-signatures') {
      args.set('require-signatures', 'true')
      continue
    }
    const value = argv[index + 1]
    if (!value) throw new Error(`缺少 ${key} 的值`)
    args.set(key.slice(2), value)
    index += 1
  }
  return args
}

function required(args, key) {
  const value = args.get(key)
  if (!value) throw new Error(`缺少参数 --${key}`)
  return value
}

async function requireFile(path) {
  if (!(await stat(path).catch(() => null))?.isFile()) {
    throw new Error(`缺少发布文件：${path}`)
  }
}

async function verifyArtifact(repository, artifact, version, files, signatures) {
  const directory = join(repository, 'cn', 'gmkit', artifact, version)
  for (const suffix of files) {
    const file = join(directory, `${artifact}-${version}${suffix}`)
    await requireFile(file)
    if (signatures) {
      await requireFile(`${file}.asc`)
      execFileSync('gpg', ['--batch', '--no-auto-key-retrieve', '--verify', `${file}.asc`, file], { stdio: 'pipe' })
    }
  }
}

async function collectFiles(dir, suffix) {
  const out = []
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) out.push(...await collectFiles(full, suffix))
    else if (entry.isFile() && (!suffix || entry.name.endsWith(suffix))) out.push(full)
  }
  return out.sort()
}

async function verifyRuntimeJar(jarFile, label, requiredEntries) {
  execFileSync('jar', ['--validate', '--file', jarFile], { stdio: 'pipe' })
  const listing = execFileSync('jar', ['--list', '--file', jarFile], { encoding: 'utf8' })
    .split(/\r?\n/u)
    .filter(Boolean)
  for (const requiredEntry of requiredEntries) {
    if (!listing.includes(requiredEntry)) {
      throw new Error(`${label} 发布 JAR 缺少必需的条目：${requiredEntry}`)
    }
  }
  if (label === 'gmkit-sm9' || label === 'gmkit-message') {
    checkJavaOnly(listing, label)
    const moduleInfo = execFileSync('jar', ['--describe-module', '--file', jarFile, '--release', '9'], { encoding: 'utf8' })
    const directives = moduleInfo.split(/\r?\n/u).map(line => line.trim())
    const required = ['requires org.bouncycastle.provider']
    if (label === 'gmkit-message') {
      required.push('exports cn.gmkit.message', 'requires cn.gmkit transitive', 'requires cn.gmkit.sm9 transitive')
    }
    for (const directive of required) {
      if (!directives.includes(directive)) throw new Error(`${label} missing JPMS directive: ${directive}`)
    }
  }
  const leakedJava = listing.filter((entry) => entry.endsWith('.java'))
  if (leakedJava.length > 0) {
    throw new Error(`${label} 运行时 JAR 不得包含 .java 源文件：${leakedJava.join(', ')}`)
  }
  const extractDir = await mkdtemp(join(tmpdir(), `gmkit-mr-audit-${label}-`))
  try {
    execFileSync('jar', ['--extract', '--file', jarFile], { cwd: extractDir })
    const manifest = await readFile(join(extractDir, 'META-INF', 'MANIFEST.MF'), 'utf8')
    if (label === 'gmkit-message' && !/^Automatic-Module-Name:\s*cn\.gmkit\.message\r?$/mu.test(manifest)) {
      throw new Error('gmkit-message must declare Automatic-Module-Name: cn.gmkit.message')
    }
    const hasVersionedEntries = listing.some(entry => entry.startsWith('META-INF/versions/'))
    if (hasVersionedEntries && !/^Multi-Release:\s*true\r?$/mu.test(manifest)) {
      throw new Error(`${label} 发布 JAR 的 MANIFEST.MF 未声明 Multi-Release: true`)
    }
    const classFiles = await collectFiles(extractDir, '.class')
    for (const cls of classFiles) {
      const rel = cls.slice(extractDir.length + 1).replaceAll('\\', '/')
      const buf = await readFile(cls)
      if (buf.readUInt32BE(0) !== 0xcafebabe) {
        throw new Error(`${label} 非法 class 魔数：${rel}`)
      }
      const major = buf.readUInt16BE(6)
      const mrMatch = /^META-INF\/versions\/(\d+)\//u.exec(rel)
      const expectedMajor = mrMatch ? 44 + Number(mrMatch[1]) : 52
      if (major !== expectedMajor) {
        throw new Error(`${label} 字节码版本不匹配（${rel} 期望 major=${expectedMajor}，实际=${major}）`)
      }
    }
  } finally {
    await rm(extractDir, { recursive: true, force: true })
  }
}

async function verifySourcesJar(sourcesJarFile, label, requiredSourceEntries) {
  const listing = execFileSync('jar', ['--list', '--file', sourcesJarFile], { encoding: 'utf8' })
    .split(/\r?\n/u)
    .filter(Boolean)
  if (label === 'gmkit-sm9' || label === 'gmkit-message') checkJavaOnly(listing, label + '-sources')
  const forbidden = listing.filter((entry) =>
    entry.startsWith('native/')
    || /\.(?:class|so|dylib|dll)$/iu.test(entry)
    || /\.so\.\d+$/iu.test(entry))
  if (forbidden.length > 0) {
    throw new Error(`${label}-sources.jar 不得包含二进制或编译产物：\n${forbidden.join('\n')}`)
  }
  for (const requiredEntry of requiredSourceEntries) {
    if (!listing.includes(requiredEntry)) {
      throw new Error(`${label}-sources.jar 缺少必需的源码或授权条目：${requiredEntry}`)
    }
  }
}

// The public runtime and sources must remain independent of optional native builds.
// Check the whole listing, including versioned subdirectories and stale metadata.
export function checkJavaOnly(listing, label) {
  for (const raw of listing) {
    const entry = raw.replaceAll('\\', '/')
    if (/(?:^|\/)(?:native|META-INF\/licenses\/(?:rust|gmssl)|org\/bouncycastle)(?:\/|$)/iu.test(entry)
        || /(?:^|\/)META-INF\/gmkit\/sm9-native(?:\.|$)/iu.test(entry)
        || /\.(?:so(?:\.\d+)*|dylib|dll|jnilib|wasm|jar)$/iu.test(entry)) {
      throw new Error(`${label} 不得内嵌原生资源或第三方库：${entry}`)
    }
  }
}

// The smoke test must see exactly the JARs whose bytes will be checked again before Central.
export async function verifyCandidate(directory, summary, version, sourceCommit) {
  const names = javaModules.map(name => `${name}-${version}.jar`)
  const files = await readdir(directory, { withFileTypes: true })
  if (files.length !== names.length || files.some(file => !file.isFile() || !names.includes(file.name))) {
    throw new Error(`Expected exactly the candidate JARs: ${names.join(', ')}`)
  }
  const revision = await readFile(join(summary, 'source.commit'), 'utf8')
  if (revision.trim() !== sourceCommit) throw new Error('Java candidate source mismatch')
  for (const module of javaModules) {
    const expected = await readFile(join(summary, `${module}-candidate.sha256`), 'utf8')
    const jar = await readFile(join(directory, `${module}-${version}.jar`))
    const actual = createHash('sha256').update(jar).digest('hex')
    if (actual !== expected.trim()) throw new Error(`${module} candidate SHA-256 mismatch`)
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  const version = required(args, 'version')
  const sourceCommit = required(args, 'source-commit')
  const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim()
  if (!/^[0-9a-f]{40}$/u.test(sourceCommit) || sourceCommit !== head) throw new Error('Source commit mismatch')
  if (args.has('candidate')) {
    if (args.has('repository') || args.has('require-signatures')) throw new Error('Conflicting audit modes')
    return verifyCandidate(required(args, 'candidate'), required(args, 'summary'), version, sourceCommit)
  }
  const repository = resolve(required(args, 'repository'))
  const signatures = args.get('require-signatures') === 'true'
  const groupDir = join(repository, 'cn', 'gmkit')
  const actualArtifacts = (await readdir(groupDir, { withFileTypes: true }))
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
  checkArtifacts(actualArtifacts)

  await verifyArtifact(repository, 'gmkit-parent', version, ['.pom'], signatures)
  await verifyArtifact(repository, 'gmkit-bom', version, ['.pom'], signatures)
  for (const module of javaModules) {
    await verifyArtifact(repository, module, version, ['.pom', '.jar', '-sources.jar', '-javadoc.jar'], signatures)
  }
  execFileSync('java', [
    join(root, 'scripts/sm9/ReleasePomCheck.java'),
    join(groupDir, 'gmkit-parent', version, `gmkit-parent-${version}.pom`),
    join(groupDir, 'gmkit-sm9', version, `gmkit-sm9-${version}.pom`),
    version,
    join(groupDir, 'gmkit-message', version, `gmkit-message-${version}.pom`),
    join(groupDir, 'gmkit-bom', version, `gmkit-bom-${version}.pom`),
  ], { stdio: 'inherit' })
  await verifyRuntimeJar(join(groupDir, 'gmkit', version, `gmkit-${version}.jar`), 'gmkit', [
    'META-INF/versions/9/module-info.class',
    'META-INF/versions/11/cn/gmkit/aead/ChaCha20JcaBridge.class',
    'META-INF/versions/21/cn/gmkit/hash/Sha3JcaBridge.class',
    'META-INF/versions/25/cn/gmkit/hash/Sha3JcaBridge.class',
    'META-INF/versions/25/cn/gmkit/kdf/HkdfJcaBridge.class',
    'META-INF/versions/25/cn/gmkit/pqc/PqcJcaBridge.class',
  ])
  await verifySourcesJar(join(groupDir, 'gmkit', version, `gmkit-${version}-sources.jar`), 'gmkit', [
    'META-INF/LICENSE',
    'META-INF/versions/9/module-info.java',
    'META-INF/versions/11/cn/gmkit/aead/ChaCha20JcaBridge.java',
    'META-INF/versions/21/cn/gmkit/hash/Sha3JcaBridge.java',
    'META-INF/versions/25/cn/gmkit/hash/Sha3JcaBridge.java',
    'META-INF/versions/25/cn/gmkit/kdf/HkdfJcaBridge.java',
    'META-INF/versions/25/cn/gmkit/pqc/PqcJcaBridge.java',
  ])
  await verifyRuntimeJar(join(groupDir, 'gmkit-sm9', version, `gmkit-sm9-${version}.jar`), 'gmkit-sm9', [
    'META-INF/LICENSE',
    'META-INF/NOTICE',
    'cn/gmkit/sm9/SM9PureBackend.class',
    'cn/gmkit/sm9/SM9NativeBridgeV2.class',
    'META-INF/versions/9/module-info.class',
    'META-INF/versions/22/cn/gmkit/sm9/SM9FfmBackend.class',
    'META-INF/versions/22/cn/gmkit/sm9/SM9RuntimeSelector.class',
  ])
  await verifySourcesJar(join(groupDir, 'gmkit-sm9', version, `gmkit-sm9-${version}-sources.jar`), 'gmkit-sm9', [
    'META-INF/LICENSE',
    'META-INF/NOTICE',
    'cn/gmkit/sm9/SM9PureBackend.java',
    'META-INF/versions/9/module-info.java',
    'META-INF/versions/22/cn/gmkit/sm9/SM9FfmBackend.java',
    'META-INF/versions/22/cn/gmkit/sm9/SM9RuntimeSelector.java',
  ])
  const messageTypes = ['GmMessage', 'Envelopes', 'Signatures', 'AgreementInfo']
  await verifyRuntimeJar(join(groupDir, 'gmkit-message', version, `gmkit-message-${version}.jar`), 'gmkit-message', [
    'META-INF/LICENSE',
    'META-INF/versions/9/module-info.class',
    ...messageTypes.map(name => `cn/gmkit/message/${name}.class`),
  ])
  await verifySourcesJar(join(groupDir, 'gmkit-message', version, `gmkit-message-${version}-sources.jar`), 'gmkit-message', [
    'META-INF/LICENSE',
    'META-INF/versions/9/module-info.java',
    ...messageTypes.map(name => `cn/gmkit/message/${name}.java`),
  ])

  process.stdout.write(`Maven release audit passed: cn.gmkit:*:${version}\n`)
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    process.stderr.write(`${error.stack ?? error.message}\n`)
    process.exitCode = 1
  })
}
