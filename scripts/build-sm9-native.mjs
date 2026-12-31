#!/usr/bin/env node
import { execFileSync } from 'node:child_process'
import { copyFile, mkdir, mkdtemp, readdir, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { assemble } from './assemble-sm9-runtime.mjs'
import { auditBinary, currentCommit, platformFiles, root, rust, verifyBundle } from './sm9-runtime.mjs'
import { verifyLinuxRuntimeDirectory } from './verify-sm9-linux-abi.mjs'

const { values } = parseArgs({ options: {
  platform: { type: 'string', default: 'current' },
  'build-root': { type: 'string' },
  stage: { type: 'boolean' },
  test: { type: 'boolean' },
  clean: { type: 'boolean' },
  'package-runtime': { type: 'boolean' },
} })
const os = process.platform === 'win32' ? 'windows' : process.platform
const arch = { arm64: 'aarch64', x64: 'x86_64' }[process.arch]
const platform = os + '-' + arch
const library = platformFiles[platform]
if (!library || !['current', platform].includes(values.platform)) {
  throw new Error('SM9 build target must match supported host: ' + platform)
}
const target = join(root, 'packages/java/gmkit-sm9/target')
const output = resolve(values['build-root'] ?? join(root, 'packages/java/target/sm9-native'))
const runtime = join(output, platform, 'runtime')
const staged = join(target, 'generated-resources/sm9-runtime')
const binary = join(runtime, library)
const commit = currentCommit()
const run = (exe, args, cwd = root) => execFileSync(exe, args, { cwd, stdio: 'inherit' })
const cargo = args => run('cargo', args, rust)

function maven(args) {
  const options = ['-f', 'packages/java/pom.xml', '-B', '-ntp', '-pl', 'gmkit-sm9', ...args]
  if (process.platform === 'win32') {
    run('cmd.exe', ['/d', '/c', 'mvn.cmd', ...options])
  } else {
    run('mvn', options)
  }
}

async function build() {
  if (values.clean) cargo(['clean', '-p', 'gmkit-sm9-ffi'])
  const args = ['rustc', '--lib', '--release', '--locked', '-p', 'gmkit-sm9-ffi']
  if (os === 'linux') {
    // Rust std requests -lgcc_s explicitly. Resolve the unwind symbols
    // statically first, then check the actual ELF imports with readelf.
    const eh = execFileSync('cc', ['-print-file-name=libgcc_eh.a'], { encoding: 'utf8' }).trim()
    if (eh === 'libgcc_eh.a') throw new Error('GCC static unwind archive missing')
    args.push('--', '-Lnative=' + dirname(eh), '-lstatic=gcc_eh', '-Clink-arg=-static-libgcc',
      '-Clink-arg=-Wl,--exclude-libs,libgcc.a:libgcc_eh.a')
  }
  cargo(args)
  const metadata = JSON.parse(execFileSync('cargo', ['metadata', '--locked', '--no-deps', '--format-version', '1'], { cwd: rust }))
  const compiled = join(metadata.target_directory, 'release', library)
  await auditBinary(platform, compiled)
  await mkdir(runtime, { recursive: true })
  // Clean only known legacy outputs under the selected platform.
  for (const stale of ['libgmssl.so.3', 'libgmssl.3.dylib', 'gmssl.dll']) await rm(join(runtime, stale), { force: true })
  await copyFile(compiled, binary)
  if (os === 'linux') console.log(verifyLinuxRuntimeDirectory(runtime))
  console.log('SM9 runtime: ' + binary)
}

async function packageRuntime() {
  maven(['-Prelease', '-Dgpg.skip=true', '-DskipTests', 'package'])
  const jars = (await readdir(target)).filter(file => /^gmkit-sm9-[0-9].*\.jar$/u.test(file) && !/-(?:sources|javadoc)\.jar$/u.test(file))
  if (jars.length !== 1) throw new Error('Expected one SM9 runtime JAR in ' + target)
  const dir = await mkdtemp(join(tmpdir(), 'sm9-package-'))
  try {
    run('jar', ['xf', join(target, jars[0])], dir)
    await verifyBundle(dir, commit, [platform])
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

await build()
if (values.stage || values['package-runtime']) {
  // Maven's resource copier does not delete obsolete generated files.
  for (const path of ['native', 'META-INF/gmkit', 'META-INF/licenses/gmssl']) {
    await rm(join(target, 'classes', path), { recursive: true, force: true })
  }
  await assemble(output, staged, commit, [platform])
}
if (values['package-runtime']) await packageRuntime()
if (values.test) {
  cargo(['test', '--locked', '-p', 'gmkit-sm9', '-p', 'gmkit-sm9-ffi'])
  run(process.execPath, [join(rust, 'gmkit-sm9-ffi/tests/test-jvm.mjs')])
  maven(['-Dgmkit.sm9.requireNative=true', '-Dgmkit.sm9.backend=jni', '-Dgmkit.sm9.native.path=' + binary, 'test'])
}
