// Local synthetic HTTPS origin. Nothing, including disposable test PEMs, leaves the machine.
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
const { chromium } = createRequire(new URL('../../../../docs/site/package.json', import.meta.url))('playwright');

const cwd = fileURLToPath(new URL('../../', import.meta.url));
const wasm = await readFile(process.argv[2] ??
  new URL('../../target/wasm32-unknown-unknown/release/gmkit_ffi.wasm', import.meta.url));
const js = await readFile(new URL('../js/gmkit.mjs', import.meta.url));
const dir = await mkdtemp(join(tmpdir(), 'gmkit-test-'));
const fixture = name => join(dir, name);
const peer = action => execFileSync('cargo', [
  'run', '--locked', '--quiet', '--release', '-p', 'gmkit-sm9', '--example', 'interop', '--', dir, action,
], { cwd, stdio: 'inherit' });
let browser;
try {
  peer('produce');
  const files = new Map([
    ['/', ['text/html', '<!doctype html><title>GMKit Wasm test</title>']],
    ['/gmkit.mjs', ['text/javascript', js]],
    ['/gmkit.wasm', ['application/wasm', wasm]],
  ]);
  for (const file of ['sign-user.pem', 'sign-public.pem', 'enc-user.pem', 'enc-public.pem', 'sig.der', 'xor.der']) {
    files.set('/' + file, ['application/octet-stream', await readFile(fixture(file))]);
  }
  browser = await chromium.launch();
  const page = await browser.newPage({ serviceWorkers: 'block' });
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    const response = url.origin === 'https://gmkit.invalid' && files.get(url.pathname);
    return response
      ? route.fulfill({ contentType: response[0], body: response[1], headers: { 'cache-control': 'no-store' } })
      : route.abort();
  });
  await page.goto('https://gmkit.invalid/');
  const result = await page.evaluate(async () => {
    const { loadGmkit } = await import('/gmkit.mjs');
    const get = async path => new Uint8Array(await (await fetch(path)).arrayBuffer());
    const gm = await loadGmkit(await WebAssembly.compileStreaming(fetch('/gmkit.wasm')));
    const encode = s => new TextEncoder().encode(s);
    const msg = encode('gmkit-sm9');
    const pass = encode('test-pass');
    const alice = encode('Alice');
    const bob = encode('Bob');
    const sk = gm.sm2Generate();
    try {
      if (!gm.sm2Verify(gm.sm2Public(sk), alice, msg, gm.sm2Sign(sk, alice, msg))) {
        throw Error('Browser SM2 signature mismatch');
      }
      if (!gm.sm9Verify(await get('/sign-public.pem'), alice, msg, await get('/sig.der'))) {
        throw Error('Native SM9 signature mismatch');
      }
      const plain = gm.sm9Decrypt(await get('/enc-user.pem'), pass, bob, await get('/xor.der'));
      if (new TextDecoder().decode(plain) !== 'gmkit-sm9') throw Error('Native SM9 IBE mismatch');
      return {
        sig: Array.from(gm.sm9Sign(await get('/sign-user.pem'), pass, msg)),
        xor: Array.from(gm.sm9Encrypt(await get('/enc-public.pem'), bob, msg)),
      };
    } finally {
      sk.fill(0);
      pass.fill(0);
    }
  });
  await writeFile(fixture('sig.der'), Uint8Array.from(result.sig));
  await writeFile(fixture('xor.der'), Uint8Array.from(result.xor));
  peer('consume');
  console.log('Chromium ' + browser.version() + ' passed Web Crypto, SM2 and native ↔ Wasm SM9 signatures and IBE');
} finally {
  try { await browser?.close(); } finally { await rm(dir, { recursive: true, force: true }); }
}
