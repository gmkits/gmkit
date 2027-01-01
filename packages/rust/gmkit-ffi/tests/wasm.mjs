// Run with Node 22 after building gmkit-ffi for wasm32-unknown-unknown.
// This is also a minimal host example. Use one instance per concurrent caller.
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';

const file = process.argv[2] ??
  new URL('../../target/wasm32-unknown-unknown/release/gmkit_ffi.wasm', import.meta.url);
const module = await WebAssembly.compile(await readFile(file));
assert.deepEqual(WebAssembly.Module.imports(module), [
  { module: 'gmkit', name: 'fill_random', kind: 'function' },
]);

const utf8 = value => new TextEncoder().encode(value);
const hex = value => Uint8Array.from(Buffer.from(value, 'hex'));
const vectors = async name => JSON.parse(await readFile(
  new URL('../../../../vectors/' + name + '.json', import.meta.url), 'utf8'));
const { cases, defaults } = await vectors('interop');

function secureFill(bytes) {
  webcrypto.getRandomValues(bytes);
  return bytes.length;
}

function load(fill) {
  // A Wasm import must exist at instantiation time, even in a host with no CSPRNG.
  const { exports: api } = new WebAssembly.Instance(module, {
    gmkit: {
      fill_random(pointer, length) {
        if (!fill) return -1;
        try {
          const bytes = new Uint8Array(api.memory.buffer, pointer >>> 0, length >>> 0);
          return fill(bytes);
        } catch {
          return -1;
        }
      },
    },
  });
  assert.equal(api.gmkit_abi_version(), 1);
  const start = api.gmkit_v1_buffer() >>> 0;
  const capacity = api.gmkit_v1_capacity() >>> 0;
  assert.ok(capacity > 0 && start + capacity <= api.memory.buffer.byteLength);
  // Calls that allocate inside Wasm can invalidate a view by growing memory.
  const view = () => new Uint8Array(api.memory.buffer, start, capacity);

  // Pack each input into its own span. The last pair is the output span.
  function call(name, args, size, expected = size) {
    const params = [];
    let offset = 0;
    try {
      for (const arg of args) {
        if (typeof arg === 'number') {
          params.push(arg);
        } else {
          assert.ok(arg instanceof Uint8Array);
          assert.ok(offset + arg.length + size <= capacity);
          view().set(arg, offset);
          params.push(arg.length ? start + offset : 0, arg.length);
          offset += arg.length;
        }
      }
      assert.ok(offset + size <= capacity);
      view().fill(0xa5, offset, offset + size);
      const op = api['gmkit_v1_' + name];
      assert.equal(op.length, params.length + 2, name + ' ABI arity');
      const written = op(...params, start + offset, size);
      assert.equal(written, expected, name);
      const output = view().subarray(offset, offset + size);
      if (written < 0) {
        assert.ok(output.every(byte => byte === 0), name + ' exposed stale output after failure');
        return;
      }
      assert.ok(written <= size);
      return output.slice(0, written);
    } finally {
      api.gmkit_v1_clear();
    }
  }
  return { call, api, view, start, capacity };
}

const { call, api, view, start, capacity } = load(secureFill);
// Every public one-shot prototype must match its Wasm export, including
// methods not directly called by this low-level host. GMKIT_IN and GMKIT_OUT
// each expand to two parameters. Buffer management is Wasm-only.
const header = await readFile(new URL('../include/gmkit.h', import.meta.url), 'utf8');
const declared = new Set();
for (const [, name, params] of header.matchAll(/^int32_t (gmkit_v1_\w+)\(([^;]*)\);/gm)) {
  assert.ok(!declared.has(name), 'duplicate C declaration for ' + name);
  declared.add(name);
  const arity = (params.match(/\buint32_t\b/g) ?? []).length +
    2 * (params.match(/\bGMKIT_(IN|OUT)\b/g) ?? []).length;
  assert.equal(api[name]?.length, arity, name + ' header/Wasm arity');
}
const wasmOnly = new Set(['gmkit_v1_buffer', 'gmkit_v1_capacity', 'gmkit_v1_clear']);
assert.deepEqual(declared, new Set(Object.keys(api).filter(
  name => name.startsWith('gmkit_v1_') && !wasmOnly.has(name))));
const abc = utf8('abc');
const empty = new Uint8Array();
const sm9Digest = new Uint8Array(await readFile(
  new URL('../../../../vectors/messages/sm9-b6.der', import.meta.url)));
assert.deepEqual(call('message_digest', [9, 0, abc], sm9Digest.length), sm9Digest);
assert.deepEqual(call('message_info', [sm9Digest], 3), Uint8Array.of(9, 7, 2));
call('message_info', [sm9Digest], 2, -3);
call('message_info', [Uint8Array.of(...sm9Digest, 0)], 3, -1);
call('message_data', [258, abc], 32, -1);
call('message_digest', [2, 256, abc], 128, -1);
call('message_digest_verify', [9, 0, sm9Digest, abc], 1, -1);
call('message_digest_verify', [2, 0, sm9Digest, empty], 1, -1);
assert.deepEqual(call('message_digest_verify', [9, 0, sm9Digest, empty], 1), Uint8Array.of(1));
assert.deepEqual(call('message_read_digest', [9, sm9Digest], 3), abc);
sm9Digest[sm9Digest.length - 1] ^= 1;
call('message_read_digest', [9, sm9Digest], 32, -2);
call('message_digest_verify', [9, 0, sm9Digest, empty], 1, -2);
const digest = hex('66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0');
assert.deepEqual(call('sm3', [abc], 32), digest);
assert.deepEqual(call('sm3', [new Uint8Array()], 32),
  hex('1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b'));
assert.deepEqual(call('hmac_sm3', [utf8('key'), abc], 32),
  hex('28e63256e7c5a087b1f073265dc53092163f7b82729735d06f28f10af9d52393'));
const kdf = cases.find(v => v.id === 'kdf-hkdf-sm3-context');
const params = [hex(kdf.ikmHex), hex(kdf.saltHex), hex(kdf.infoHex)];
assert.deepEqual(call('hkdf_sm3', [kdf.length, ...params], kdf.length), hex(kdf.expected.hex));
call('hkdf_sm3', [255 * 32 + 1, ...params], 32, -1);

const sm4Modes = { ECB: 1, CBC: 2, CTR: 3, CFB: 4, OFB: 5, GCM: 6, CCM: 7 };
const seen = new Set();
for (const v of cases.filter(v => v.algo === 'SM4')) {
  const data = v.inputHex === undefined ? utf8(v.input) : hex(v.inputHex);
  const args = [sm4Modes[v.mode], { NONE: 0, PKCS7: 1, ZERO: 2 }[v.padding], v.tagLength ?? 0,
    hex(v.keyHex), hex(v.ivHex ?? ''), hex(v.aadHex ?? '')];
  const expected = hex(v.expected.cipherHex + (v.expected.tagHex ?? ''));
  const ciphertext = call('sm4_encrypt', [...args, data], expected.length);
  assert.deepEqual(ciphertext, expected, v.id);
  assert.deepEqual(call('sm4_decrypt', [...args, ciphertext], data.length), data, v.id);
  if (v.tagLength) {
    ciphertext[ciphertext.length - 1] ^= 1;
    call('sm4_decrypt', [...args, ciphertext], Math.max(1, data.length), -2);
  }
  seen.add(v.mode);
}
assert.deepEqual(seen, new Set(Object.keys(sm4Modes)));

const zero = cases.find(v => v.id === 'zuc-keystream-zero');
const zeros = new Uint8Array(zero.lengthBytes);
assert.deepEqual(call('zuc128', [hex(zero.keyHex), hex(zero.ivHex), zeros], zeros.length),
  hex(zero.expected.hex));
const zuc = cases.find(v => v.id === 'zuc-encrypt-mixed-unicode');
const text = utf8(zuc.input);
assert.deepEqual(call('zuc128', [hex(defaults.zucKeyHex), hex(defaults.zucIvHex), text], text.length),
  hex(zuc.expected.cipherHex));
for (const v of cases.filter(v => ['eea3', 'eea3-encrypt', 'eia3'].includes(v.op))) {
  const data = v.inputHex !== undefined ? hex(v.inputHex) :
    v.input !== undefined ? utf8(v.input) : new Uint8Array(Math.ceil(v.bitLength / 8));
  const args = [v.count, v.bearer, v.direction, v.bitLength ?? data.length * 8,
    hex(v.keyHex ?? defaults.zucKeyHex), data];
  if (v.op === 'eia3') {
    assert.deepEqual(call('eia3', args, 4), hex(v.expected.macHex), v.id);
  } else {
    assert.deepEqual(call('eea3', args, data.length), hex(v.expected.cipherHex ?? v.expected.hex), v.id);
  }
}
for (const op of ['eea3', 'eia3']) {
  const key = hex(defaults.zucKeyHex);
  call(op, [0, 256, 0, 24, key, abc], 4, -1);
  call(op, [0, 0, 2, 24, key, abc], 4, -1);
  call(op, [0, 0, 0, 25, key, abc], 4, -1);
}

const { input } = (await vectors('sm9')).find(v => v.id === 'kem-blob');
const point = hex(input.raw);
const der = hex(input.der);
assert.deepEqual(call('sm9_kem_to_der', [point], der.length), der);
assert.deepEqual(call('sm9_kem_from_der', [der], point.length), point);
const compressed = point.slice(0, 33);
compressed[0] = 2 | (point.at(-1) & 1);
const shortDer = Uint8Array.of(3, 34, 0, ...compressed);
assert.deepEqual(call('sm9_kem_to_der', [compressed], shortDer.length), shortDer);
assert.deepEqual(call('sm9_kem_from_der', [shortDer], compressed.length), compressed);
call('sm9_kem_from_der', [Uint8Array.of(...der, 0)], point.length, -1);

const id = utf8('用户-🧸');
const message = utf8('Hello GMKit');
const sk = call('sm2_generate', [], 32);
try {
  const pk = call('sm2_public', [sk], 65);
  assert.equal(pk[0], 4);
  const issuer = hex('3000');
  const signer = call('message_sm2_identifier', [issuer, hex('80')], 8);
  assert.deepEqual(signer, hex('3006300002020080'));
  call('message_sm2_identifier', [issuer, hex('0001')], 8, -1);
  call('message_sm2_sign', [1, 2, sk, id, signer, message], 512, -1);
  call('message_sm2_sign', [0, 1, sk, id, signer, message], 16, -3);
  const signature = call('sm2_sign', [sk, id, message], 64);
  assert.deepEqual(call('sm2_verify', [pk, id, message, signature], 1), Uint8Array.of(1));
  call('sm2_verify', [pk, abc, message, signature], 1, -2);
  signature[0] ^= 1;
  call('sm2_verify', [pk, id, message, signature], 1, -2);
  const ciphertext = call('sm2_encrypt', [pk, message], message.length + 97);
  assert.equal(ciphertext[0], 4);
  assert.deepEqual(call('sm2_decrypt', [sk, ciphertext], message.length), message);
  ciphertext[65] ^= 1;
  call('sm2_decrypt', [sk, ciphertext], message.length, -2);

  for (const fill of [undefined, bytes => bytes.length, bytes => bytes.fill(0).length,
    bytes => secureFill(bytes) - 1, () => { throw new Error('host'); }]) {
    const bad = load(fill);
    bad.call('sm2_generate', [], 32, -4);
    bad.call('sm2_sign', [sk, id, message], 64, -4);
    bad.call('sm2_encrypt', [pk, message], message.length + 97, -4);
    bad.call('message_sm2_sign', [0, 1, sk, id, signer, message], 512, -4);
    bad.call('message_sm2_seal', [8, pk, signer, message], 512, -4);
    bad.call('message_encrypt_cbc', [2, new Uint8Array(16), message], 512, -4);
    assert.deepEqual(bad.call('sm3', [abc], 32), digest);
  }
} finally {
  sk.fill(0);
}

// Deliberately bypass the packing helper for malformed inputs. A span must be
// inside the designated buffer even if the pointer lies in linear memory.
const end = start + capacity;
call('sm3', [abc], 31, -3);
for (const [p, n] of [[end, 1], [end - 1, 2], [0xffffffff, 4], [start, 0xffffffff], [start, 4]]) {
  view().fill(0x55, 0, 33);
  assert.equal(api.gmkit_v1_sm3(p, n, start, 32), -1);
  assert.ok(view().subarray(0, 32).every(byte => byte === 0));
  assert.equal(view()[32], 0x55);
}
view().set(abc);
view().fill(0xaa, capacity - 31);
assert.equal(api.gmkit_v1_sm3(start, 3, end - 31, 32), -1);
assert.ok(view().subarray(capacity - 31).every(byte => byte === 0xaa));
assert.equal(api.gmkit_v1_sm3(start, 3, end - 32, 32), 32);
assert.deepEqual(view().slice(-32), digest);
view().fill(0xaa);
api.gmkit_v1_clear();
assert.ok(view().every(byte => byte === 0));
api.memory.grow(1);
assert.deepEqual(call('sm3', [abc], 32), digest);
console.log('GMKit Wasm ABI v1 passed (SM2/3/4/9, DER messages, ZUC, bounds, cleanup and host entropy)');
