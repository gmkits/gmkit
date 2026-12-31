// Optional offline SM9 exchange test with a local bcprov-jdk18on 1.87.
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { bc, run } from './sm9-peer.mjs'

const jar = resolve(process.argv[2] || bc)
assert(statSync(jar, { throwIfNoEntry: false })?.isFile(),
  `Missing local bcprov-jdk18on 1.87 at ${jar}. Set SM9_BC_JAR or supply the JAR path.`)
const rust = fileURLToPath(new URL('../packages/rust/', import.meta.url))
const driver = fileURLToPath(new URL('sm9/BcExchangePeer.java', import.meta.url))
const cli = process.env.SM9_RUST_INTEROP ? resolve(process.env.SM9_RUST_INTEROP)
  : resolve(rust, process.env.CARGO_TARGET_DIR || 'target', 'release/examples',
    process.platform === 'win32' ? 'interop.exe' : 'interop')

const dir = mkdtempSync(join(tmpdir(), 'gmkit-sm9-bc-exchange-'))
try {
  run('javac', ['--release', '8', '-Xlint:-options', '-proc:none', '-cp', jar, '-d', dir, driver])
  if (!process.env.SM9_RUST_INTEROP) {
    run('cargo', ['build', '--frozen', '-p', 'gmkit-sm9', '--release', '--example', 'interop'], { cwd: rust })
  }
  run(cli, [dir, 'produce'], { timeout: 120000 })
  run('java', ['-cp', [dir, jar].join(delimiter), 'BcExchangePeer', dir, cli], { timeout: 120000 })
} finally {
  rmSync(dir, { recursive: true, force: true })
}
