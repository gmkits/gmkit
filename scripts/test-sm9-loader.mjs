import { withPeer, run } from './sm9-peer.mjs'
import { digest } from './sm9-vectors.mjs'
import { readFileSync, mkdirSync, writeFileSync, copyFileSync, readdirSync } from 'node:fs'
import { join, delimiter, resolve } from 'node:path'
import { platform, arch } from 'node:process'

const lib = resolve(process.argv[2])
const platformId = (platform === 'win32' ? 'windows' : platform) + '-' + (arch === 'arm64' ? 'aarch64' : 'x86_64')
const file = platform === 'win32' ? 'gmkitsm9.dll' : 'libgmkitsm9.' + (platform === 'darwin' ? 'dylib' : 'so')
const name = 'cn.gmkit.sm9.AbiProbe'
const off = 'false/0/0'
withPeer(({ dir }) => {
  const classes = join(dir, 'probe')
  mkdirSync(classes)
  run('javac', ['--release', '8', '-Xlint:-options', '-cp', lib, '-d', classes, 'scripts/sm9/AbiProbe.java'])
  const old = join(dir, 'native', platformId, file)
  // Keep the genuine MR classes, but isolate system-path fixtures from any
  // native resources already present in the release candidate.
  run('jar', ['xf', lib, 'cn', 'META-INF/versions/22/cn'], { cwd: classes })
  const cp = [join(classes, 'META-INF/versions/22'), classes].join(delimiter)
  for (const id of readdirSync(join(dir, 'native'))) {
    const folder = join(dir, 'native', id)
    const bridge = readdirSync(folder).find(f => f.includes('gmkitsm9'))
    run('java', ['-cp', cp, name, 'exports', join(folder, bridge)])
  }
  const path = f => '-Dgmkit.sm9.native.path=' + f
  function check(backend, expected, opts, detail = [], deny = false) {
    run('java', [deny ? '--illegal-native-access=deny' : '--enable-native-access=ALL-UNNAMED',
      '-Dgmkit.sm9.backend=' + backend, ...opts, '-cp', cp, name, expected,
      backend === 'pure' ? 'Pure-Java' : backend.toUpperCase(), ...detail])
  }
  check('pure', 'true/0/2', ['-Dgmkit.sm9.requireAbiv2=true'])
  check('pure', off, ['-Dgmkit.sm9.requireNative=true'])
  for (const backend of ['jni', 'ffm']) {
    check(backend, 'true/1/1', [path(old)])
    check(backend, off, [path(old), '-Dgmkit.sm9.requireAbiv2=true'])
    check(backend, off, [path(old)], [], true)
  }
  // macOS and Linux use the system C compiler for disposable loader fixtures.
  if (platform !== 'win32') {
    const probe = 'Java_cn_gmkit_sm9_SM9NativeBridge_sm9Sign'
    const three = 'long long ' + probe + 'CtxNew(void){return 1;} int ' + probe +
      'Init(void){return 1;} void ' + probe + 'CtxFree(void){}'
    for (const [id, code] of Object.entries({
      empty: 'void empty(void){}', three,
      partial: three + ' int gmkit_sm9_encrypt(void){return 0;}',
      unknown: three + ' int Java_cn_gmkit_sm9_SM9NativeBridgeV2_sm9AbiVersion(void){return 99;}'
    })) {
      const folder = join(dir, id)
      mkdirSync(folder)
      const src = join(folder, 'fixture.c')
      const so = join(folder, file)
      writeFileSync(src, code)
      run('cc', ['-shared', '-fPIC', '-o', so, src])
      check('jni', off, [path(so)])
      check('ffm', off, [path(so)])
      if (id !== 'partial') check('jni', id === 'three' ? 'true/1/1' : off,
        ['-Djava.library.path=' + folder], id === 'three' ? ['late'] : [])
    }
  }
  const meta = join(classes, 'META-INF/gmkit')
  const resource = 'native/' + platformId + '/' + file
  mkdirSync(meta, { recursive: true })
  mkdirSync(join(classes, 'native', platformId), { recursive: true })
  writeFileSync(join(meta, 'sm9-native.properties'), 'bundle.format=2\nabi.version=2\nengine=gmkit-sm9-rs\n')
  writeFileSync(join(meta, 'sm9-native.sha256'), digest(readFileSync(old)) + '  ' + resource + '\n')
  for (const backend of ['jni', 'ffm']) check(backend, off, [])
  writeFileSync(join(classes, resource), 'tampered')
  for (const backend of ['jni', 'ffm']) check(backend, off, [])
  copyFileSync(old, join(classes, resource))
  for (const backend of ['jni', 'ffm']) check(backend, off, [])
  console.log('SM9 external, partial, denied and misdeclared library checks passed')
})
