// Run with Node 22 after building the release wasm32-unknown-unknown module.
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { GmkitError, loadGmkit } from '../js/gmkit.mjs';

const path = process.argv[2] ??
  new URL('../../target/wasm32-unknown-unknown/release/gmkit_ffi.wasm', import.meta.url);
const wasm = await readFile(path);
const module = await WebAssembly.compile(wasm);
const gm = await loadGmkit(wasm);
const utf8 = s => new TextEncoder().encode(s);
const hex = s => Uint8Array.from(Buffer.from(s, 'hex'));
const error = code => e => e instanceof GmkitError && e.code === code;
const empty = new Uint8Array();
const abc = utf8('abc');
const hash = hex('66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0');
assert.deepEqual(gm.sm3(Buffer.from('_abc_').subarray(1, 4)), hash);
assert.deepEqual(gm.hmacSm3(utf8('key'), abc),
  hex('28e63256e7c5a087b1f073265dc53092163f7b82729735d06f28f10af9d52393'));
assert.equal(gm.hkdfSm3(48, abc, empty, empty).length, 48);
assert.throws(() => gm.hkdfSm3(8161, abc, empty, empty), error(-1));
assert.equal(gm.memory, undefined);
assert.ok(Object.isFrozen(gm));

const id = utf8('身份标识');
const sk = gm.sm2Generate();
try {
  const pk = gm.sm2Public(sk);
  const sig = gm.sm2Sign(sk, id, abc);
  assert.equal(gm.sm2Verify(pk, id, abc, sig), true);
  assert.equal(gm.sm2Verify(pk, empty, abc, sig), false);
  const ct = gm.sm2Encrypt(pk, abc);
  assert.deepEqual(gm.sm2Decrypt(sk, ct), abc);
  ct[65] ^= 1;
  assert.throws(() => gm.sm2Decrypt(sk, ct), error(-2));

  for (const crypto of [null, {}, { getRandomValues: buf => buf },
    { getRandomValues() { throw new Error('unavailable'); } },
    { getRandomValues: buf => buf.subarray(1) }, { getRandomValues: async buf => buf }]) {
    const limited = await loadGmkit(module, { crypto });
    assert.throws(() => limited.sm2Generate(), error(-4));
    assert.throws(() => limited.sm2Sign(sk, id, abc), error(-4));
    assert.throws(() => limited.sm2Encrypt(pk, abc), error(-4));
    assert.equal(limited.sm2Verify(pk, id, abc, sig), true);
    assert.deepEqual(limited.sm3(abc), hash);
  }
} finally {
  sk.fill(0);
}

let randomBytes;
const guarded = await loadGmkit(module, {
  crypto: {
    getRandomValues(buf) {
      randomBytes = buf;
      assert.equal(buf.buffer.byteLength, buf.byteLength);
      assert.throws(() => guarded.sm3(abc), /re-enter/);
      return webcrypto.getRandomValues(buf);
    },
  },
});
guarded.sm2Generate().fill(0);
assert.ok(randomBytes.every(b => b === 0));
assert.deepEqual(guarded.sm3(abc), hash);

const key = new Uint8Array(16);
const options = [6, 0, 16, key, new Uint8Array(12), id];
const cipher = gm.sm4Encrypt(...options, abc);
assert.deepEqual(gm.sm4Decrypt(...options, cipher), abc);
cipher[cipher.length - 1] ^= 1;
assert.throws(() => gm.sm4Decrypt(...options, cipher), error(-2));
assert.deepEqual(gm.zuc128(key, key, new Uint8Array(8)), hex('27bede74018082da'));
assert.equal(gm.eea3(0xffffffff, 31, 1, 9, key, abc).length, 2);
assert.equal(gm.eia3(0xffffffff, 31, 1, 9, key, abc).length, 4);

// GB/T 38635.2-2020 A.2, also exercised by Java SM9PublicVectorsTest.
const master = utf8(`-----BEGIN SM9 SIGN MASTER PUBLIC KEY-----
MIGFA4GCAASfZAgLMIT3M+SK/0tBtWUBHOBxHF45LPsKsbZ5G5TECCnboRYVLR94
bOhD7SSjtXNBTSF3OGqS3Y8U1laW6l4yaYUJOKvqARK1cyn0R+Ogy60+L9sad/M1
6J4UCNDvHCVB4ApT3aUy2hp84Ce3pG90EAboX1zf8HMOdcBftOMhbQ==
-----END SM9 SIGN MASTER PUBLIC KEY-----
`);
const message = utf8('Chinese IBS standard');
const sig = hex('30660420823C4B21E4BD2DFE1ED92C606653E996668563152FC33F55D7BFBB9BD9705ADB' +
  '0342000473BF96923CE58B6AD0E13E9643A406D8EB98417C50EF1B29CEF9ADB48B6D598C' +
  '856712F1C2E0968AB7769F42A99586AED139D5B8B3E15891827CC2ACED9BAA05');
assert.equal(gm.sm9Verify(master, utf8('Alice'), message, sig), true);
assert.equal(gm.sm9Verify(master, utf8('Bob'), message, sig), false);
const point = hex('041EDEE2C3F465914491DE44CEFB2CB434AB02C308D9DC5E2067B4FED5AAAC8A0F' +
  '1C9B4C435ECA35AB83BB734174C0F78FDE81A53374AFF3B3602BBC5E37BE9A4C');
assert.deepEqual(gm.sm9KemFromDer(gm.sm9KemToDer(point)), point);

for (const n of [0x100000000, -1, 0.5, NaN, Infinity, '8', 8n]) {
  assert.throws(() => gm.hkdfSm3(n, abc, empty, empty), TypeError);
}
assert.throws(() => gm.sm2Sign(key, abc), TypeError);
assert.throws(() => gm.sm3('abc'), TypeError);
assert.throws(() => gm.sm3(new Uint16Array(1)), TypeError);
const shadowed = abc.slice();
Object.defineProperty(shadowed, 'byteLength', { value: gm.capacity + 1 });
assert.deepEqual(gm.sm3(shadowed), hash);
assert.throws(() => gm.sm3(new Uint8Array(gm.capacity + 1)), error(-3));
assert.throws(() => gm.hmacSm3(key, new Uint8Array(gm.capacity)), error(-3));
assert.throws(() => gm.sm3(new Uint8Array(gm.capacity - 31)), error(-3));
assert.equal(gm.sm3(new Uint8Array(gm.capacity - 32)).length, 32);
assert.deepEqual(gm.sm3(abc), hash);
console.log('GMKit browser/Node loader passed');
