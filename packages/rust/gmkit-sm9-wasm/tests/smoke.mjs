import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { createKemCodec } from '../examples/kem.mjs';

const file = process.argv[2] ??
  new URL('../../target/wasm32-unknown-unknown/release/gmkit_sm9_wasm.wasm', import.meta.url);
const { instance, module } = await WebAssembly.instantiate(await readFile(file), {});
assert.deepEqual(WebAssembly.Module.imports(module), []);
assert.deepEqual(WebAssembly.Module.exports(module).filter(e => e.kind === 'function').map(e => e.name).sort(), [
  'gmkit_sm9_wasm_buffer',
  'gmkit_sm9_wasm_capacity',
  'gmkit_sm9_wasm_kem_from_der',
  'gmkit_sm9_wasm_kem_to_der',
]);
const { kemToDer, kemFromDer } = createKemCodec(instance);
const api = instance.exports;
const capacity = api.gmkit_sm9_wasm_capacity();
assert.equal(capacity, 68);
const buffer = () => new Uint8Array(api.memory.buffer, api.gmkit_sm9_wasm_buffer(), capacity);
const empty = new Uint8Array(capacity);
const hex = s => Uint8Array.from(Buffer.from(s, 'hex'));
const vectors = JSON.parse(await readFile(new URL('../../../../vectors/sm9.json', import.meta.url), 'utf8'));
const { input } = vectors.find(v => v.id === 'kem-blob');
const raw = hex(input.raw);
const der = hex(input.der);

// Check the same GB/T 41389-2022 A.6 bytes used for Rust, Java, FFM and JNI.
const encoded = kemToDer(raw);
assert.deepEqual(buffer(), empty);
assert.deepEqual(kemFromDer(encoded), raw);
assert.deepEqual(encoded, der);
const compressed = raw.slice(0, 33);
compressed[0] = 2 | (raw.at(-1) & 1);
const shortDer = Uint8Array.of(3, 34, 0, ...compressed);
assert.deepEqual(kemToDer(compressed), shortDer);
assert.deepEqual(kemFromDer(shortDer), compressed);

for (const { id, input: bad } of vectors.filter(v => v.id.startsWith('kem-reject-'))) {
  assert.throws(() => kemToDer(hex(bad.raw)), RangeError, id);
  assert.deepEqual(buffer(), empty);
}
for (const invalid of [raw, hex(input.local), der.slice(1), Uint8Array.of(...shortDer, 0)]) {
  assert.throws(() => kemFromDer(invalid), RangeError);
}
assert.throws(() => kemToDer(input.raw), TypeError);

// Bypass the JS helper to test the raw ABI's own bounds checks and clearing.
for (const op of [api.gmkit_sm9_wasm_kem_to_der, api.gmkit_sm9_wasm_kem_from_der]) {
  for (const len of [0, 69, 0xffffffff]) {
    buffer().fill(0xaa);
    assert.equal(op(len), 0);
    assert.deepEqual(buffer(), empty);
  }
}
buffer().fill(0xaa);
buffer().set(shortDer);
assert.equal(api.gmkit_sm9_wasm_kem_from_der(shortDer.length), compressed.length);
assert.deepEqual(buffer(), Uint8Array.of(...compressed, ...empty.slice(compressed.length)));
api.memory.grow(1);
assert.deepEqual(kemToDer(raw), der);
assert.deepEqual(kemToDer(vm.runInNewContext('new Uint8Array(arr)', { arr: [...raw] })), der);
assert.deepEqual(buffer(), empty);
console.log('SM9 bare Wasm KEM codec passed (standard vector, compression, rejection and buffer reuse)');
