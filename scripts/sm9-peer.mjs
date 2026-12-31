import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir, homedir } from 'node:os'
import { join, resolve, delimiter } from 'node:path'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'
import { digest, registry, audit } from './sm9-vectors.mjs'

export const run = (cmd, args, options = {}) => execFileSync(cmd, args, { stdio: 'inherit', ...options })
export const bc = process.env.SM9_BC_JAR || join(homedir(),
  '.m2/repository/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar')

export function withPeer(action) {
  const dir = mkdtempSync(join(tmpdir(), 'sm9-peer-'))
  try {
    const name = 'gmkit-sm9-0.10.3.jar'
    const jar = resolve(process.env.SM9_V1_JAR || join(dir, name))
    if (!process.env.SM9_V1_JAR) {
      run('curl', ['--retry', '3', '-fsSL', '-o', jar,
        'https://repo.maven.apache.org/maven2/cn/gmkit/gmkit-sm9/0.10.3/' + name])
    }
    assert.equal(digest(readFileSync(jar)), 'f44cda24dc38a9ae7a91e1547968f739fddf924b5d8d5fe39e76a2eac03df201')
    run('jar', ['xf', jar, 'native', 'META-INF/gmkit/sm9-native.sha256'], { cwd: dir })
    const pins = readFileSync(join(dir, 'META-INF/gmkit/sm9-native.sha256'), 'utf8').trim().split(/\r?\n/)
    assert.equal(pins.length, 10)
    for (const line of pins) {
      const [sha, file] = line.split(/\s+/)
      assert.equal(digest(readFileSync(join(dir, file))), sha, file)
    }
    const classes = join(dir, 'consumer-classes')
    mkdirSync(classes)
    run('javac', ['--release', '8', '-Xlint:-options', '-cp', jar, '-d', classes, 'scripts/sm9/LegacyPeer.java'])
    const data = join(dir, 'data')
    mkdirSync(data)
    function peer(mode, path = data, impl = 'JNI', lib = jar, main = 'LegacyPeer', opts = [], capture = false) {
      if (lib !== jar && process.env.SM9_TEST_LIBRARY && impl !== 'Pure-Java') opts = [...opts, '-Dgmkit.sm9.native.path=' + process.env.SM9_TEST_LIBRARY]
      const policy = impl === 'Pure-Java' ? 'pure' : impl.toLowerCase()
      const output = run('java', ['--enable-native-access=ALL-UNNAMED', '-Dgmkit.sm9.backend=' + policy,
        ...opts, '-cp', [classes, lib, bc].join(delimiter), main, path, mode, impl], capture ? { stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8', timeout: 120000 } : { timeout: 120000 })
    if (capture) process.stdout.write(output)
    return output
    }
    return action({ dir, jar, data, peer, classes })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

if (resolve(process.argv[1]) === fileURLToPath(import.meta.url)) withPeer(({ peer }) => {
  assert(existsSync(bc), 'run Maven test first to resolve bcprov')
  legacyCases(peer, undefined, 'JNI', undefined, 'M1/v1/legacy')
  peer('consume')
  peer('consume', undefined, 'Pure-Java')
})

export function legacyCases(peer, data, impl, lib, target) {
  const cases = registry()
  const applicable = cases.filter(c => c.targets.includes(target))
  const output = peer('produce', data, impl, lib, 'LegacyPeer', [], true)
  const rows = [...output.matchAll(/^legacy-(\d+) (pass|reject)$/gm)].map(([, n, outcome]) =>
    ({ id: 'legacy-' + n, input: { bytes: Number(n) }, suite: 'loader-v1-compat', outcome }))
  assert.equal(rows.length, applicable.length)
  audit(cases, target, rows)
}
