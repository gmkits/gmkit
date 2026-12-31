#!/usr/bin/env node

import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdtemp, readFile, readdir, rm, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { verifyLinuxRuntimeDirectory } from './verify-sm9-linux-abi.mjs'

const nativeEntries = Object.freeze([
  'native/darwin-aarch64/libgmkitsm9.dylib',
  'native/darwin-aarch64/libgmssl.3.dylib',
  'native/darwin-x86_64/libgmkitsm9.dylib',
  'native/darwin-x86_64/libgmssl.3.dylib',
  'native/linux-aarch64/libgmkitsm9.so',
  'native/linux-aarch64/libgmssl.so.3',
  'native/linux-x86_64/libgmkitsm9.so',
  'native/linux-x86_64/libgmssl.so.3',
  'native/windows-x86_64/gmkitsm9.dll',
  'native/windows-x86_64/gmssl.dll',
])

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
    if (signatures) await requireFile(`${file}.asc`)
  }
}

async function sha256(path) {
  return createHash('sha256').update(await readFile(path)).digest('hex')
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

async function verifyMultiReleaseJar(jarFile, label, requiredMrEntries) {
  execFileSync('jar', ['--validate', '--file', jarFile], { stdio: 'pipe' })
  const listing = execFileSync('jar', ['--list', '--file', jarFile], { encoding: 'utf8' })
    .split(/\r?\n/u)
    .filter(Boolean)
  for (const requiredEntry of requiredMrEntries) {
    if (!listing.includes(requiredEntry)) {
      throw new Error(`${label} 发布 JAR 缺少必需的 Multi-Release 条目（请确认使用 JDK 25+ 构建）：${requiredEntry}`)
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
    if (!/^Multi-Release:\s*true\r?$/mu.test(manifest)) {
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

async function verifySm9Jar(jarFile, gmsslCommit) {
  const listing = execFileSync('jar', ['--list', '--file', jarFile], { encoding: 'utf8' })
    .split(/\r?\n/u)
    .filter(Boolean)
  const actualNative = listing.filter((entry) => entry.startsWith('native/') && !entry.endsWith('/')).sort()
  if (JSON.stringify(actualNative) !== JSON.stringify(nativeEntries)) {
    throw new Error(`SM9 native 文件清单不正确：\n${actualNative.join('\n')}`)
  }

  for (const entry of [
    'META-INF/LICENSE',
    'META-INF/NOTICE',
    'META-INF/licenses/gmssl/LICENSE',
    'META-INF/gmkit/sm9-native.properties',
    'META-INF/gmkit/sm9-native.sha256',
  ]) {
    if (!listing.includes(entry)) throw new Error(`SM9 JAR 缺少 ${entry}`)
  }

  const extractDir = await mkdtemp(join(tmpdir(), 'gmkit-sm9-audit-'))
  try {
    execFileSync('jar', ['--extract', '--file', jarFile], { cwd: extractDir })
    const properties = await readFile(join(extractDir, 'META-INF', 'gmkit', 'sm9-native.properties'), 'utf8')
    if (!properties.includes(`gmssl.commit=${gmsslCommit}`)) {
      throw new Error(`SM9 JAR 未记录 GmSSL commit ${gmsslCommit}`)
    }
    if (!properties.includes('linux.build.baseline=ubuntu-24.04') || !properties.includes('linux.glibc.max=2.34')) {
      throw new Error('SM9 JAR 未记录 Linux 构建基线与 GLIBC 符号上限元数据')
    }

    let hasReadelf = false
    try {
      execFileSync('readelf', ['--version'], { stdio: 'ignore' })
      hasReadelf = true
    } catch {
      hasReadelf = false
    }
    if (hasReadelf) {
      for (const linuxPlatform of ['linux-x86_64', 'linux-aarch64']) {
        verifyLinuxRuntimeDirectory(join(extractDir, 'native', linuxPlatform), '2.34')
      }
    }

    const manifest = await readFile(join(extractDir, 'META-INF', 'gmkit', 'sm9-native.sha256'), 'utf8')
    const declared = new Map(manifest.trim().split(/\r?\n/u).map((line) => {
      const match = /^([0-9a-f]{64})  (native\/.+)$/u.exec(line)
      if (!match) throw new Error(`非法 SHA-256 记录：${line}`)
      return [match[2], match[1]]
    }))
    for (const entry of nativeEntries) {
      const actual = await sha256(join(extractDir, ...entry.split('/')))
      if (declared.get(entry) !== actual) throw new Error(`SHA-256 不匹配：${entry}`)
    }
    if (declared.size !== nativeEntries.length) throw new Error('SHA-256 清单包含非预期文件')
  } finally {
    await rm(extractDir, { recursive: true, force: true })
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  const repository = resolve(required(args, 'repository'))
  const version = required(args, 'version')
  const gmsslCommit = required(args, 'gmssl-commit')
  const signatures = args.get('require-signatures') === 'true'
  const groupDir = join(repository, 'cn', 'gmkit')
  const expectedArtifacts = ['gmkit', 'gmkit-bom', 'gmkit-parent', 'gmkit-sm9']
  const actualArtifacts = (await readdir(groupDir, { withFileTypes: true }))
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort()
  if (JSON.stringify(actualArtifacts) !== JSON.stringify(expectedArtifacts)) {
    throw new Error(`发布仓库只能包含四个 artifact，实际为：${actualArtifacts.join(', ')}`)
  }

  await verifyArtifact(repository, 'gmkit-parent', version, ['.pom'], signatures)
  await verifyArtifact(repository, 'gmkit-bom', version, ['.pom'], signatures)
  await verifyArtifact(repository, 'gmkit', version, ['.pom', '.jar', '-sources.jar', '-javadoc.jar'], signatures)
  await verifyArtifact(repository, 'gmkit-sm9', version, ['.pom', '.jar', '-sources.jar', '-javadoc.jar'], signatures)
  await verifyMultiReleaseJar(join(groupDir, 'gmkit', version, `gmkit-${version}.jar`), 'gmkit', [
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
  await verifyMultiReleaseJar(join(groupDir, 'gmkit-sm9', version, `gmkit-sm9-${version}.jar`), 'gmkit-sm9', [
    'META-INF/versions/9/module-info.class',
    'META-INF/versions/22/cn/gmkit/sm9/SM9FfmBackend.class',
    'META-INF/versions/22/cn/gmkit/sm9/SM9RuntimeSelector.class',
  ])
  await verifySourcesJar(join(groupDir, 'gmkit-sm9', version, `gmkit-sm9-${version}-sources.jar`), 'gmkit-sm9', [
    'META-INF/LICENSE',
    'META-INF/NOTICE',
    'META-INF/versions/9/module-info.java',
    'META-INF/versions/22/cn/gmkit/sm9/SM9FfmBackend.java',
    'META-INF/versions/22/cn/gmkit/sm9/SM9RuntimeSelector.java',
  ])
  await verifySm9Jar(join(groupDir, 'gmkit-sm9', version, `gmkit-sm9-${version}.jar`), gmsslCommit)

  process.stdout.write(`Maven release audit passed: cn.gmkit:*:${version}\n`)
}

main().catch((error) => {
  process.stderr.write(`${error.stack ?? error.message}\n`)
  process.exitCode = 1
})
