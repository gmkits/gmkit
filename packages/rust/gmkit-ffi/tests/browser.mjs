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
    const { loadGmkit, MessageAttrs, MessageContent, MessageKind } = await import('/gmkit.mjs');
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
      const verifyPem = await get('/sign-public.pem');
      const signPem = await get('/sign-user.pem');
      const decryptPem = await get('/enc-user.pem');
      const encryptPem = await get('/enc-public.pem');
      if (!gm.sm9Verify(verifyPem, alice, msg, await get('/sig.der'))) {
        throw Error('Native SM9 signature mismatch');
      }
      const plain = gm.sm9Decrypt(decryptPem, pass, bob, await get('/xor.der'));
      if (new TextDecoder().decode(plain) !== 'gmkit-sm9') throw Error('Native SM9 IBE mismatch');
      const start = encode('20260101000000Z');
      const signer = gm.messageSm9Identifier(alice, start);
      const differentSigner = gm.messageSm9Identifier(alice, encode('20260102000000Z'));
      const recipient = gm.messageSm9Identifier(bob, start);
      const signed = gm.messageSm9Sign(MessageContent.Attached, MessageAttrs.Digest,
        signPem, pass, signer, msg);
      if (gm.messageInfo(signed).join() !== [9, MessageKind.SignedData, 2].join() ||
          !gm.messageSm9Verify(MessageContent.Attached, verifyPem, signer, signed, new Uint8Array()) ||
          gm.messageSm9Verify(MessageContent.Attached, verifyPem, differentSigner, signed, new Uint8Array()) ||
          new TextDecoder().decode(gm.messageSm9ReadSigned(verifyPem, signer, signed)) !== 'gmkit-sm9') {
        throw Error('SM9 SignedData mismatch');
      }
      for (const invalid of [new Uint8Array(), Uint8Array.of(0xff)]) {
        try {
          gm.messageSm9Verify(MessageContent.Attached, verifyPem, invalid, signed, new Uint8Array());
          throw Error('SM9 malformed identifier did not raise a parameter error');
        } catch (error) {
          if (error.code !== -1) throw error;
        }
      }
      const direct = gm.messageSm9Encrypt(encryptPem, recipient, msg);
      if (gm.messageInfo(direct).join() !== [9, MessageKind.EncryptedData, 2].join() ||
          new TextDecoder().decode(gm.messageSm9Decrypt(decryptPem, pass, recipient, direct)) !== 'gmkit-sm9') {
        throw Error('SM9 EncryptedData mismatch');
      }
      for (const kind of [MessageKind.AuthEnvelopedData, MessageKind.EnvelopedData]) {
        const sealed = gm.messageSm9Seal(kind, encryptPem, recipient, msg);
        const opened = gm.messageSm9Open(kind, decryptPem, pass, recipient, sealed);
        if (gm.messageInfo(sealed).join() !== [9, kind, 2].join() ||
            new TextDecoder().decode(opened) !== 'gmkit-sm9') {
          throw Error('SM9 envelope mismatch');
        }
      }
      for (const version of [1, 2]) {
        const seal = gm.messageSm9SignAndSeal(version, MessageAttrs.Digest, signPem, pass, signer,
          encryptPem, recipient, msg);
        const open = expected => gm.messageSm9OpenSigned(expected, verifyPem, signer,
          decryptPem, pass, recipient, seal);
        if (gm.messageInfo(seal).join() !== [9, MessageKind.SignedAndEnvelopedData, version].join() ||
            new TextDecoder().decode(open(version)) !== 'gmkit-sm9') {
          throw Error('SM9 signed envelope mismatch');
        }
        try {
          open(3 - version);
          throw Error('SM9 wrong signed envelope version accepted');
        } catch (error) {
          if (error.code !== -2) throw error;
        }
      }
      return {
        sig: Array.from(gm.sm9Sign(signPem, pass, msg)),
        xor: Array.from(gm.sm9Encrypt(encryptPem, bob, msg)),
      };
    } finally {
      sk.fill(0);
      pass.fill(0);
    }
  });
  await writeFile(fixture('sig.der'), Uint8Array.from(result.sig));
  await writeFile(fixture('xor.der'), Uint8Array.from(result.xor));
  peer('consume');
  console.log('Chromium ' + browser.version() + ' passed Web Crypto, SM2, SM9 messages and native ↔ Wasm SM9 signatures and IBE');
} finally {
  try { await browser?.close(); } finally { await rm(dir, { recursive: true, force: true }); }
}
