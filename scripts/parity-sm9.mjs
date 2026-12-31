import assert from 'node:assert/strict'
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { join, resolve, delimiter } from 'node:path'
import { withPeer, legacyCases, run } from './sm9-peer.mjs'
import { registry, audit, digest } from './sm9-vectors.mjs'

const cases = registry()
const rust = resolve('packages/rust')
const capture = { stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8', timeout: 240000 }
const jar = process.argv[2]
const candidate = jar || 'packages/java/gmkit-sm9/target/classes'
const backends = jar ? ['Pure-Java', 'JNI', 'FFM'] : ['Pure-Java']
const modes = ['xor', 'ecb', 'cbc-zero', 'cbc-prefix']
function boundary(bytes) {
  return { bytes, fill: 0, sha256: digest(Buffer.alloc(bytes)) }
}

// Reconstruct the observation from the test output. Never substitute a registered
// payload or outcome for one the runner failed to report.
function auditUnits(target, log) {
  const results = []
  for (const [, id, outcome, value] of log.matchAll(/SM9CASE ([a-z0-9-]+) (pass|reject)(?: ([0-9a-f]+))?/g)) {
    const [op, side, n] = id.split('-')
    let input
    if (op === 'der') input = { side, ...boundary(Number(n)) }
    else if (op === 'padded') input = { scheme: 'cbc-prefix', ...boundary(Number(side)), derLength: 16777365 }
    else if (id.startsWith('fixed-zero-k1-')) input = { scheme: modes[Number(value)] }
    else if (id === 'fixed-signature') {
      input = { id: fromHex(value.slice(0, 10)), message: fromHex(value.slice(10, 50)), signature: value.slice(50) }
    } else if (id === 'fixed-kem') {
      input = { id: fromHex(value.slice(0, 6)), raw: value.slice(6, 136), key: value.slice(136) }
    } else if (id.endsWith('-exchange')) {
      input = { hid: parseInt(value.slice(0, 2), 16), first: fromHex(value.slice(2, 12)),
        second: fromHex(value.slice(12, 18)), key: value.slice(18, 50), s1: value.slice(50, 114), s2: value.slice(114) }
    } else {
      const scheme = { xor: 'xor', ecb: 'ecb', prefix: 'cbc-prefix', printed: 'cbc-prefix', zero: 'cbc-zero' }[n]
      input = { scheme, message: fromHex(value.slice(0, 40)), c2: value.slice(40, -64), c3: value.slice(-64) }
    }
    const suite = op === 'der' ? 'public-vector' : id === 'fixed-historical-exchange'
      ? 'internal-historical-hid02' : 'internal-deterministic-hook'
    results.push({ id, input, suite, outcome })
  }
  audit(cases, target, results)
}

function fromHex(hex) { return Buffer.from(hex, 'hex').toString('utf8') }

function publicInput(id, value, data) {
  if (id.startsWith('interop-')) return { value }
  if (id === 'kem-blob') {
    const read = name => readFileSync(join(data, name)).toString('hex')
    return { raw: value, key: read('local.key'), der: read('blob.der'), local: read('package.der') }
  }
  if (id.startsWith('kem-reject-')) return { raw: value }
  if (id === 'der-too-large') return boundary(Number(value))
  const [op, ...rest] = id.split('-')
  if (op === 'kem' || op === 'kex') return { op, bytes: Number(value) }
  return { scheme: rest.join('-'), utf8: fromHex(value), ...(op === 'tamper' ? { flipLast: 1 } : {}) }
}

function unitTests() {
  const cargo = run('cargo', ['test', '-p', 'gmkit-sm9', '--locked', '--lib', '--',
    '--nocapture', '--test-threads=1'], { ...capture, cwd: rust })
  auditUnits('M2/rust/unit', cargo)
  const java = run('mvn', ['-B', '-ntp', '-f', 'packages/java/pom.xml', '-pl', 'gmkit-sm9',
    '-Dgmkit.sm9.backend=pure', '-Dtest=SM9Pure*Test', 'clean', 'test'], capture)
  auditUnits('M2/pure/unit', java)
}

function prepare(data, target) {
  const lines = []
  for (const { id, input } of cases.filter(c => c.targets.includes(target))) {
    if (id.startsWith('interop-')) continue
    if (id === 'kem-blob') {
      for (const [name, value] of [['blob.der', input.der], ['local.key', input.key], ['package.der', input.local]]) {
        writeFileSync(join(data, name), Buffer.from(value, 'hex'))
      }
    }
    const payload = input.raw ?? input.bytes ?? Buffer.from(input.utf8).toString('hex')
    lines.push(id + ' ' + payload)
  }
  writeFileSync(join(data, 'cases.txt'), lines.join('\n') + '\n')
}

function check(target, log, data) {
  const results = log.trim().split(/\r?\n/).map(line => {
    const [id, outcome, value] = line.split(' ')
    assert(value, 'Missing SM9 input ' + id)
    const suite = 'public-vector'
    const input = publicInput(id, value, data)
    return { id, outcome, suite, input }
  })
  audit(cases, target, results)
}

if (!jar) unitTests()
run('cargo', ['build', '--locked', '-p', 'gmkit-sm9', '--example', 'interop', '--release'], { cwd: rust })
const cli = resolve(rust, process.env.CARGO_TARGET_DIR || 'target', 'release/examples',
  process.platform === 'win32' ? 'interop.exe' : 'interop')
withPeer(({ dir, data, peer, classes }) => {
  const driver = jar ? 'PublicPeer' : 'ParityPeer'
  run('javac', ['--release', '8', '-Xlint:-options', '-cp', [candidate, classes].join(delimiter),
    '-d', classes, 'scripts/sm9/' + driver + '.java'])
  const rustPeer = (folder, mode, opts) => run(cli, [folder, mode], opts)
  if (jar) peer('produce')
  else legacyCases(peer, data, 'JNI', undefined, 'M1/v1/legacy')
  rustPeer(data, 'consume-v1')
  const remote = join(dir, 'rust')
  mkdirSync(remote)
  rustPeer(remote, 'produce')
  peer('consume', remote)
  const rustTarget = jar ? 'M3/rust/api' : 'M2/rust/api'
  prepare(remote, rustTarget)
  check(rustTarget, rustPeer(remote, 'cases', capture), remote)
  for (const backend of backends) {
    const engine = backend === 'Pure-Java' ? 'pure' : backend.toLowerCase()
    const target = (jar ? 'M3/' : 'M2/') + engine
    const folder = join(dir, engine)
    mkdirSync(folder)
    function extended(mode, path) {
      return peer(mode, path, backend, candidate, jar ? 'PublicPeer' : 'cn.gmkit.sm9.ParityPeer',
        ['-Dsm9.cli=' + cli, '-Dgmkit.sm9.requireAbiv2=true'], true)
    }
    peer('consume', data, backend, candidate)
    peer('consume', remote, backend, candidate, 'LegacyPeer', ['-Dpeer.dual=true'])
    const read = extended('consume', remote)
    if (jar) legacyCases(peer, folder, backend, candidate, target + '/legacy')
    else peer('produce', folder, backend, candidate)
    rustPeer(folder, 'consume-v1')
    const written = extended('produce', folder)
    peer('consume', folder)
    peer('consume', folder, backend, candidate, 'LegacyPeer', ['-Dpeer.dual=true'])
    rustPeer(folder, 'consume')
    prepare(folder, target + '/api')
    check(target + '/api', read + written + extended('cases', folder), folder)
    console.log('SM9 bidirectional PEM, signatures, IBE, KEM and confirmed KEX passed:', backend)
  }
})
