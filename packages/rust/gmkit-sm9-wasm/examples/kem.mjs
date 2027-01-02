const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype);
const byteLength = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteLength').get;
const typedArrayTag = Object.getOwnPropertyDescriptor(typedArrayProto, Symbol.toStringTag).get;

// One synchronous codec per private WebAssembly instance. Public ciphertext only.
export function createKemCodec(instance) {
  const api = instance.exports;
  const offset = api.gmkit_sm9_wasm_buffer();
  const capacity = api.gmkit_sm9_wasm_capacity();
  // A call can grow memory. Never cache a typed-array view across calls.
  const buffer = () => new Uint8Array(api.memory.buffer, offset, capacity);

  function convert(operation, bytes) {
    try {
      if (!ArrayBuffer.isView(bytes) || typedArrayTag.call(bytes) !== 'Uint8Array') {
        throw new TypeError('Expected Uint8Array');
      }
      const len = byteLength.call(bytes);
      if (len > capacity) throw new RangeError('SM9 KEM input too long');
      buffer().set(bytes);
      const written = operation(len);
      if (written <= 0 || written > capacity) throw new RangeError('Invalid SM9 KEM ciphertext');
      return buffer().slice(0, written);
    } finally {
      buffer().fill(0);
    }
  }

  return {
    kemToDer: bytes => convert(api.gmkit_sm9_wasm_kem_to_der, bytes),
    kemFromDer: bytes => convert(api.gmkit_sm9_wasm_kem_from_der, bytes),
  };
}
