// Optional, offline test. Supply bcprov-jdk18on 1.87 as argv[2] or SM9_BC_JAR.
// The JVM classpath contains only the independent peer and Bouncy Castle.
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, renameSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { bc, run } from './sm9-peer.mjs'

const jar = resolve(process.argv[2] || bc)
assert(statSync(jar, { throwIfNoEntry: false })?.isFile(),
  `Missing local bcprov-jdk18on 1.87 at ${jar}. Set SM9_BC_JAR or supply the JAR path.`)
const rust = fileURLToPath(new URL('../packages/rust/', import.meta.url))
const driver = fileURLToPath(new URL('sm9/BcPeer.java', import.meta.url))
const cli = process.env.SM9_RUST_INTEROP ? resolve(process.env.SM9_RUST_INTEROP)
  : resolve(rust, process.env.CARGO_TARGET_DIR || 'target', 'release/examples',
    process.platform === 'win32' ? 'interop.exe' : 'interop')

const dir = mkdtempSync(join(tmpdir(), 'gmkit-sm9-bc-'))
try {
  run('javac', ['--release', '8', '-Xlint:-options', '-proc:none', '-cp', jar, '-d', dir, driver])
  if (!process.env.SM9_RUST_INTEROP) {
    run('cargo', ['build', '--frozen', '-p', 'gmkit-sm9', '--release', '--example', 'interop'], { cwd: rust })
  }
  run(cli, [dir, 'produce'])
  run('java', ['-cp', [dir, jar].join(delimiter), 'BcPeer', dir], { timeout: 120000 })
  // Require fresh BC outputs. Reusing Rust's own artifacts must not pass the reverse test.
  for (const name of ['sig.der', 'kem.raw', 'kem.key']) {
    const before = join(dir, name)
    const after = join(dir, 'bc-' + name)
    assert(!readFileSync(before).equals(readFileSync(after)), 'No fresh BC output for ' + name)
    renameSync(after, before)
  }
  run(cli, [dir, 'consume'])
  console.log('SM9 Rust ↔ Bouncy Castle signatures and KEM passed with explicit wire conversions')
} finally {
  rmSync(dir, { recursive: true, force: true })
}
