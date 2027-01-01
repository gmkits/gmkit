import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFile, readdir } from 'node:fs/promises'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'

export const root = resolve(import.meta.dirname, '..')
export const bc = resolve(process.env.SM9_BC_JAR || join(homedir(),
  '.m2/repository/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar'))
export const rust = join(root, 'packages/rust')
export const platformFiles = Object.freeze({
  'linux-x86_64': 'libgmkitsm9.so',
  'linux-aarch64': 'libgmkitsm9.so',
  'darwin-x86_64': 'libgmkitsm9.dylib',
  'darwin-aarch64': 'libgmkitsm9.dylib',
  'windows-x86_64': 'gmkitsm9.dll',
})
export const platforms = Object.keys(platformFiles)
export const nativePath = platform => 'native/' + platform + '/' + platformFiles[platform]
export const sha256 = data => createHash('sha256').update(data).digest('hex')
export const currentCommit = () => execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim()

export async function properties(commit, targets = platforms) {
  if (!/^[0-9a-f]{40}$/u.test(commit)) throw new Error('Invalid source commit: ' + commit)
  const lock = await readFile(join(rust, 'Cargo.lock'))
  return [
    'bundle.format=2',
    'abi.version=2',
    'engine=gmkit-sm9-rs',
    'source.commit=' + commit,
    'cargo.lock.sha256=' + sha256(lock),
    'linux.build.baseline=ubi8',
    'linux.glibc.max=2.34',
    'platforms=' + targets.join(','),
    '',
  ].join('\n')
}

// Validate the file type and machine too. A copied library for the wrong
// architecture can still have every required symbol and a correct checksum.
export function checkMachine(platform, data) {
  const arch = platform.split('-')[1]
  const arm = arch === 'aarch64'
  const magic = data.length >= 64 && data.readUInt32LE(0)
  let valid = false
  if (platform.startsWith('linux-')) {
    valid = magic === 0x464c457f && data[4] === 2 && data[5] === 1 &&
      data.readUInt16LE(16) === 3 && data.readUInt16LE(18) === (arm ? 183 : 62)
  } else if (platform.startsWith('darwin-')) {
    valid = magic === 0xfeedfacf && data.readUInt32LE(4) === (arm ? 0x100000c : 0x1000007) &&
      data.readUInt32LE(12) === 6
  } else if (platform === 'windows-x86_64' && magic && data.readUInt16LE(0) === 0x5a4d) {
    const pe = data.readUInt32LE(60)
    valid = pe + 24 <= data.length && data.readUInt32LE(pe) === 0x4550 &&
      data.readUInt16LE(pe + 4) === 0x8664 && (data.readUInt16LE(pe + 22) & 0x2000) !== 0
  }
  if (!valid || !platforms.includes(platform)) throw new Error('Wrong SM9 binary type or architecture: ' + platform)
}

export async function expectedSymbols() {
  const header = await readFile(join(rust, 'gmkit-sm9-ffi/include/gmkitsm9.h'), 'utf8')
  const java = await readFile(join(root, 'packages/java/gmkit-sm9/src/main/java/cn/gmkit/sm9/SM9NativeBridge.java'), 'utf8')
  const c = [...header.matchAll(/^(?:int32_t|int64_t|void) (gmkit_sm9_\w+)\(/gmu)].map(m => m[1])
  const jni = [...java.matchAll(/static native \S+ (sm9\w+)\(/gu)].map(m => 'Java_cn_gmkit_sm9_SM9NativeBridge_' + m[1])
  const v2 = ['sm9AbiVersion', 'sm9Open', 'sm9Call', 'sm9Close'].map(name => 'Java_cn_gmkit_sm9_SM9NativeBridgeV2_' + name)
  const all = new Set([...c, ...jni, ...v2])
  if (c.length !== 34 || jni.length !== 30 || all.size !== 68) throw new Error('SM9 ABI declarations are incomplete')
  return all
}

export async function verifyExports(text) {
  const actual = new Set([...text.matchAll(/\b_?((?:Java_cn_gmkit_sm9_|gmkit_sm9_)\w+)\b/gu)].map(m => m[1]))
  const expected = await expectedSymbols()
  const missing = [...expected].filter(name => !actual.has(name))
  const extra = [...actual].filter(name => !expected.has(name))
  if (missing.length || extra.length) {
    throw new Error('SM9 ABI mismatch. Missing [' + missing + '], unexpected [' + extra + ']')
  }
  return actual.size
}

async function dumpbin() {
  const locator = join(process.env['ProgramFiles(x86)'], 'Microsoft Visual Studio/Installer/vswhere.exe')
  const paths = execFileSync(locator, ['-latest', '-products', '*', '-find', 'VC/Tools/MSVC/**/bin/Hostx64/x64/dumpbin.exe'], { encoding: 'utf8' })
  const tool = paths.trim().split(/\r?\n/u)[0]
  if (!tool) throw new Error('Visual Studio x64 dumpbin.exe not found')
  return tool
}

export async function auditBinary(platform, file) {
  checkMachine(platform, await readFile(file))
  const result = (exe, args) => execFileSync(exe, [...args, file], { encoding: 'utf8' })
  let symbols
  if (platform === 'windows-x86_64') {
    const tool = await dumpbin()
    symbols = result(tool, ['/exports'])
    if (/gmssl|libcrypto/iu.test(result(tool, ['/dependents']))) throw new Error('Unexpected Windows crypto dependency')
  } else if (platform.startsWith('darwin-')) {
    symbols = result('nm', ['-gU'])
    if (/gmssl|libcrypto/iu.test(result('otool', ['-L']))) throw new Error('Unexpected macOS crypto dependency')
  } else {
    symbols = result('nm', ['-D', '--defined-only'])
  }
  console.log('SM9 native ABI verified (' + await verifyExports(symbols) + ' symbols): ' + platform)
}

export async function verifyBundle(dir, commit, targets = platforms) {
  const metadata = join(dir, 'META-INF/gmkit')
  const actual = await readFile(join(metadata, 'sm9-native.properties'), 'utf8')
  if (actual !== await properties(commit, targets)) throw new Error('SM9 bundle metadata mismatch')
  const resources = join(dir, 'native')
  const listing = await readdir(resources)
  if (listing.sort().join() !== [...targets].sort().join()) throw new Error('SM9 bundle platforms mismatch')
  const hashes = []
  for (const platform of targets) {
    const files = await readdir(join(resources, platform))
    if (files.length !== 1 || files[0] !== platformFiles[platform]) throw new Error('Unexpected files for ' + platform)
    const path = nativePath(platform)
    const bin = await readFile(join(dir, path))
    checkMachine(platform, bin)
    hashes.push(sha256(bin) + '  ' + path)
  }
  const manifest = await readFile(join(metadata, 'sm9-native.sha256'), 'utf8')
  if (manifest !== hashes.sort().join('\n') + '\n') throw new Error('SM9 bundle SHA-256 mismatch')
}
