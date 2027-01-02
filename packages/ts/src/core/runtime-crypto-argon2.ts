import { argon2id as nobleArgon2id } from '@noble/hashes/argon2.js';
import { getNodeCrypto } from './runtime-crypto-base';
import { constantTimeEqual } from './utils';

let cachedNodeArgon2: boolean | null = null;

export function nodeSupportsArgon2id(): boolean {
  const nc = getNodeCrypto();
  if (!nc || typeof nc.argon2Sync !== 'function') return false;
  if (cachedNodeArgon2 !== null) return cachedNodeArgon2;
  try {
    const msg = new Uint8Array([1, 2, 3, 4]);
    const salt = new Uint8Array(8).fill(7);
    const out = new Uint8Array(
      nc.argon2Sync('argon2id', {
        message: msg,
        nonce: salt,
        parallelism: 1,
        tagLength: 16,
        memory: 32,
        passes: 1,
      }),
    );
    const expected = nobleArgon2id(msg, salt, { t: 1, m: 32, p: 1, dkLen: 16, version: 0x13 });
    cachedNodeArgon2 = constantTimeEqual(out, expected);
  } catch {
    cachedNodeArgon2 = false;
  }
  return cachedNodeArgon2;
}
