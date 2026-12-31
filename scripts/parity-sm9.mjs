import assert from 'node:assert/strict'
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { withPeer, legacyCases, run } from './sm9-peer.mjs'
import { registry, audit, digest } from './sm9-vectors.mjs'

const cases = registry()
const rust = resolve('packages/rust')
const capture = { stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8', timeout: 240000 }
const jar = process.argv[2]
const candidate = jar || 'packages/java/gmkit-sm9/target/classes'
const backends = jar ? ['Pure-Java', 'JNI', 'FFM'] : ['Pure-Java']
const units = {
  'fixed-signature': ['alice_signature', 'standardSignature'],
  'fixed-kem': ['bob_kem', 'standardKem'],
  'fixed-exchange': ['confirmed_exchange', 'standardExchange'],
  'fixed-historical-exchange': ['historical_hid02', 'historicalExchangeHid02'],
  'fixed-ibe-xor': ['standard_xor', 'standardIbeXor'],
  'fixed-ibe-ecb': ['historical_ecb', 'historicalIbeEcb'],
  'fixed-ibe-prefix': ['standard_prefixed_cbc', 'standardIbePrefixedIv'],
  'fixed-ibe-printed': ['reject_printed_cbc', 'standardIbePrefixedIv'],
  'fixed-ibe-zero': ['zero_iv_cbc', 'projectIbeZeroIv'],
  'fixed-zero-k1': ['zero_k1', 'allZeroK1ForEachScheme']
}

function auditUnits(target, log) {
  const results = []
  for (const [id, names] of Object.entries(units)) {
    const name = names[target.includes('/rust/') ? 0 : 1]
    assert.equal(log.replace(/SM9CASE [^\n]*\n/g, '').split('::' + name + ' ... ok').length, 2, name)
    const { suite, input } = cases.find(c => c.id === id)
    results.push({ id, suite, input, outcome: id === 'fixed-ibe-printed' ? 'reject' : 'pass' })
  }
  for (const [, id, outcome] of log.matchAll(/SM9CASE ([a-z0-9-]+) (pass|reject)/g)) {
    const { input, suite } = cases.find(c => c.id === id)
    assert.equal(digest(Buffer.alloc(input.bytes, input.fill)), input.sha256)
    results.push({ id, input, suite, outcome })
  }
  audit(cases, target, results)
}

function unitTests() {
  const cargo = run('cargo', ['test', '-p', 'gmkit-sm9', '--locked', '--lib', '--',
    '--nocapture', '--test-threads=1'], { ...capture, cwd: rust })
  auditUnits('M2/rust/unit', cargo)
  const java = run('mvn', ['-B', '-ntp', '-f', 'packages/java/pom.xml', '-pl', 'gmkit-sm9',
    '-Dgmkit.sm9.backend=pure', '-Dtest=SM9Pure*Test', 'clean', 'test'], capture)
  const report = readFileSync('packages/java/gmkit-sm9/target/surefire-reports/TEST-cn.gmkit.sm9.SM9PureVectorTest.xml', 'utf8')
  assert(!report.includes('<skipped'))
  const names = [...report.matchAll(/<testcase name="([^"]+)"/g)].map(m => '::' + m[1] + ' ... ok')
  auditUnits('M2/pure/unit', java + names.join('\n'))
}

function prepare(data, target) {
  const lines = []
  for (const { id, input } of cases.filter(c => c.targets.includes(target))) {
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

function check(target, log) {
  const results = log.trim().split(/\r?\n/).map(line => {
    const [id, outcome] = line.split(' ')
    const { suite, input } = cases.find(c => c.id === id)
    return { id, outcome, suite, input }
  })
  audit(cases, target, results)
}

if (!jar) unitTests()
run('cargo', ['build', '--locked', '-p', 'gmkit-sm9', '--example', 'interop', '--release'], { cwd: rust })
const cli = join(process.env.CARGO_TARGET_DIR || join(rust, 'target'), 'release/examples',
  process.platform === 'win32' ? 'interop.exe' : 'interop')
withPeer(({ dir, data, peer }) => {
  run('javac', ['--release', '8', '-Xlint:-options', '-cp', candidate, '-d', dir, 'scripts/sm9/ParityPeer.java'])
  const rustPeer = (folder, mode, opts) => run(cli, [folder, mode], opts)
  peer('produce')
  rustPeer(data, 'consume-v1')
  const remote = join(dir, 'rust')
  mkdirSync(remote)
  rustPeer(remote, 'produce')
  peer('consume', remote)
  prepare(remote, 'M2/rust/api')
  check('M2/rust/api', rustPeer(remote, 'cases', capture))
  for (const backend of backends) {
    const engine = backend === 'Pure-Java' ? 'pure' : backend.toLowerCase()
    const target = (jar ? 'M3/' : 'M2/') + engine
    const folder = join(dir, engine)
    mkdirSync(folder)
    function extended(mode, path) {
      return peer(mode, path, backend, candidate, 'cn.gmkit.sm9.ParityPeer',
        ['-Dsm9.cli=' + cli, '-Dgmkit.sm9.requireAbiv2=true'], mode === 'cases')
    }
    peer('consume', data, backend, candidate)
    peer('consume', remote, backend, candidate, 'LegacyPeer', ['-Dpeer.dual=true'])
    extended('consume', remote)
    if (jar) legacyCases(peer, folder, backend, candidate, target + '/legacy')
    else peer('produce', folder, backend, candidate)
    extended('produce', folder)
    peer('consume', folder)
    peer('consume', folder, backend, candidate, 'LegacyPeer', ['-Dpeer.dual=true'])
    rustPeer(folder, 'consume')
    prepare(folder, target + '/api')
    check(target + '/api', extended('cases', folder))
    console.log('SM9 bidirectional PEM, signatures, IBE, KEM and confirmed KEX passed:', backend)
  }
})
