// Build gmkit-ffi for wasm32-unknown-unknown in release mode before running.
// Requires a JDK with source-file launch support and a local bcprov 1.87 JAR.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { access, readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const jar = process.env.GMKIT_BC_JAR || join(homedir(),
  '.m2/repository/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar');
await access(jar);
const peer = fileURLToPath(new URL('./Sm4Peer.java', import.meta.url));
const output = execFileSync('java', ['-cp', jar, peer], { encoding: 'utf8' });
const file = process.argv[2] ??
  new URL('../../target/wasm32-unknown-unknown/release/gmkit_ffi.wasm', import.meta.url);
const { instance } = await WebAssembly.instantiate(await readFile(file), {
  gmkit: { fill_random() { throw new Error('SM4 with an explicit nonce must not request entropy'); } },
});
const api = instance.exports;
assert.equal(api.gmkit_abi_version(), 1);
const start = api.gmkit_v1_buffer() >>> 0;
const capacity = api.gmkit_v1_capacity() >>> 0;
const aad = Buffer.from('record');
const plaintext = Buffer.from('message');

// Match GCM/CCM in gmkit.h. Only use the exported scratch region.
function invoke(operation, mode, nonce, tag, input, size, rejected = false) {
  const args = [mode === 'GCM' ? 6 : 7, 0, tag];
  const label = [mode, nonce, tag, operation].join(':');
  const view = () => new Uint8Array(api.memory.buffer, start, capacity);
  let offset = 0;
  try {
    for (const data of [Buffer.alloc(16, tag), Buffer.alloc(nonce, nonce), aad, input]) {
      view().set(data, offset);
      args.push(start + offset, data.length);
      offset += data.length;
    }
    assert.ok(offset + size <= capacity, label);
    view().fill(0xa5, offset, offset + size);
    const result = api['gmkit_v1_sm4_' + operation](...args, start + offset, size);
    assert.equal(result, rejected ? -2 : size, label);
    // Growth may invalidate previous memory views. Copy before clearing.
    const bytes = Buffer.from(view().subarray(offset, offset + size));
    if (rejected) assert.deepEqual(bytes, Buffer.alloc(size), label + ' failure cleanup');
    return bytes;
  } finally {
    api.gmkit_v1_clear();
  }
}

// Reconstruct the required set independently of Java's iteration and output order.
const pending = new Set();
for (const [mode, nonces, tags] of [
  ['GCM', [12, 13, 14, 15, 16], [12, 13, 14, 15, 16]],
  ['CCM', [7, 8, 9, 10, 11, 12, 13], [4, 6, 8, 10, 12, 14, 16]],
]) {
  for (const n of nonces) for (const t of tags) pending.add([mode, n, t].join(':'));
}
assert.equal(pending.size, 74);
for (const row of output.trim().split(/\r?\n/u)) {
  const match = /^(GCM|CCM):(\d+):(\d+) ([0-9a-f]+)$/u.exec(row);
  assert.ok(match, 'Unexpected BC output: ' + row);
  const [, mode, n, t, hex] = match;
  const id = [mode, n, t].join(':');
  assert.ok(pending.delete(id), 'Unexpected or duplicate case ' + id);
  const nonce = Number(n);
  const tag = Number(t);
  assert.equal(hex.length, 2 * (plaintext.length + tag), id);
  const sealed = Buffer.from(hex, 'hex');
  assert.deepEqual(invoke('encrypt', mode, nonce, tag, plaintext, sealed.length), sealed, id);
  assert.deepEqual(invoke('decrypt', mode, nonce, tag, sealed, plaintext.length), plaintext, id);
  sealed[sealed.length - 1] ^= 1;
  invoke('decrypt', mode, nonce, tag, sealed, plaintext.length, true);
}
assert.deepEqual([...pending], [], 'Missing SM4 cases');
console.log('SM4 BC 1.87 ↔ Wasm passed 74 nonce/tag combinations (25 GCM, 49 CCM), including tamper checks');
