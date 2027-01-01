// Each entry describes the u32 selectors, Uint8Array inputs and output bound.
// A dynamic bound receives the final input's byte length and all arguments.
const methods = {
  sm3: [0, 1, 32],
  hmac_sm3: [0, 2, 32],
  hkdf_sm3: [1, 3, (_, args) => args[0]],
  zuc128: [0, 3, n => n],
  eea3: [4, 2, (_, args) => Math.ceil(args[3] / 8)],
  eia3: [4, 2, 4],
  sm4_encrypt: [3, 4, n => n + 16],
  sm4_decrypt: [3, 4, n => n],
  sm2_generate: [0, 0, 32],
  sm2_public: [0, 1, 65],
  sm2_sign: [0, 3, 64],
  sm2_verify: [0, 4, 1],
  sm2_encrypt: [0, 2, n => n + 97],
  sm2_decrypt: [0, 2, n => n],
  sm9_kem_to_der: [0, 1, 68],
  sm9_kem_from_der: [0, 1, 65],
  sm9_sign: [0, 3, 104],
  sm9_verify: [0, 4, 1],
  sm9_encrypt: [0, 3, n => n + 128],
  sm9_decrypt: [0, 4, n => n],
};

const errors = ['invalid input', 'authentication failed', 'buffer too small',
  'secure randomness unavailable', 'internal error'];
// Node Buffers and Uint8Array subclasses may shadow the byteLength property.
const byteLength = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;

export class GmkitError extends Error {
  constructor(method, code) {
    super(method + ': ' + (errors[-code - 1] ?? 'unknown ABI error'));
    this.name = 'GmkitError';
    this.code = code;
  }
}

/**
 * Load trusted gmkit_ffi.wasm bytes or a compiled WebAssembly.Module.
 * Methods follow include/gmkit.h in camelCase with pointers, byte lengths and
 * output parameters omitted. Example: gm.sm2Sign(secretKey, id, message).
 * Verify methods return booleans. Other results are independent Uint8Arrays.
 * Wipe sensitive inputs and results when finished. Pass crypto: null to disable
 * operations requiring randomness. Use only a trusted Web Crypto provider.
 */
export async function loadGmkit(source, { crypto = globalThis.crypto } = {}) {
  const module = source instanceof WebAssembly.Module ? source : await WebAssembly.compile(source);
  let busy = false;
  function fill_random(ptr, len) {
    if (!busy || !crypto || len <= 0 || len > 65536) return -1;
    // A host callback must never receive a view of the instance's memory.
    const bytes = new Uint8Array(len);
    try {
      if (crypto.getRandomValues(bytes) !== bytes || byteLength.call(bytes) !== len) return -1;
      new Uint8Array(wasm.memory.buffer, ptr >>> 0, len).set(bytes);
      return len;
    } catch {
      return -1;
    } finally {
      if (byteLength.call(bytes)) Uint8Array.prototype.fill.call(bytes, 0);
    }
  }

  const { exports: wasm } = new WebAssembly.Instance(module, { gmkit: { fill_random } });
  if (wasm.gmkit_abi_version?.() !== 1) throw new Error('Expected GMKit ABI v1');
  const start = wasm.gmkit_v1_buffer() >>> 0;
  const capacity = wasm.gmkit_v1_capacity() >>> 0;
  if (!start || !capacity || start + capacity > wasm.memory.buffer.byteLength ||
      typeof wasm.gmkit_v1_clear !== 'function') {
    throw new Error('Invalid GMKit scratch buffer');
  }

  const gm = { capacity };
  for (const [name, [numbers, inputs, bound]] of Object.entries(methods)) {
    const fn = wasm['gmkit_v1_' + name];
    if (fn?.length !== numbers + inputs * 2 + 2) throw new Error('Invalid ABI for ' + name);
    const verify = name.endsWith('_verify');
    const method = name.replace(/_(.)/g, (_, letter) => letter.toUpperCase());
    gm[method] = (...args) => {
      if (busy) throw new Error('Cannot re-enter a GMKit instance');
      busy = true;
      try {
        if (args.length !== numbers + inputs) throw new TypeError('Wrong arity for ' + method);
        const params = args.slice(0, numbers);
        for (const n of params) {
          if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new TypeError('Expected u32');
        }
        let used = 0;
        let length = 0;
        for (let i = numbers; i < args.length; i++) {
          const data = args[i];
          if (!(data instanceof Uint8Array) || !ArrayBuffer.isView(data)) {
            throw new TypeError('Expected Uint8Array');
          }
          length = byteLength.call(data);
          if (length > capacity - used) throw new GmkitError(method, -3);
          const ptr = start + used;
          new Uint8Array(wasm.memory.buffer, ptr, length).set(data);
          params.push(length ? ptr : 0, length);
          used += length;
        }
        const max = typeof bound === 'number' ? bound : bound(length, args);
        const size = Math.min(max, capacity - used);
        const out = start + used;
        const written = fn(...params, out, size);
        if (verify && written === -2) return false;
        if (written < 0) throw new GmkitError(method, written);
        if (written > size) throw new GmkitError(method, -5);
        // Wasm allocation can grow memory and detach every previous view.
        const result = new Uint8Array(wasm.memory.buffer, out, written);
        if (verify) return written === 1 && result[0] === 1;
        return result.slice();
      } finally {
        wasm.gmkit_v1_clear();
        busy = false;
      }
    };
  }
  return Object.freeze(gm);
}
