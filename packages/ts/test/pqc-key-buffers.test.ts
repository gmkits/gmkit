import { afterEach, describe, expect, it, vi } from 'vitest';
import * as runtime from '../src/core/runtime-crypto';
import { mlKem768Keygen, mlKem768Decapsulate, ML_KEM_768_SIZES } from '../src/crypto/pqc';

afterEach(() => vi.restoreAllMocks());

describe('Node 后端的临时私钥缓冲区', () => {
  const sizes = ML_KEM_768_SIZES;
  const spkiPrefix = Uint8Array.of(0x30, 1);
  const pkcs8ExpandedPrefix = Uint8Array.of(0x30, 2);

  it('导出后擦除原始 Buffer，同时保留返回给调用者的展开密钥', () => {
    const der = Buffer.alloc(pkcs8ExpandedPrefix.length + sizes.secretKey, 0xa5);
    const spki = Buffer.alloc(spkiPrefix.length + sizes.publicKey);
    der.set(pkcs8ExpandedPrefix);
    spki.set(spkiPrefix);
    const nc = {
      generateKeyPairSync: () => ({ privateKey: { export: () => der }, publicKey: { export: () => spki } }),
    };
    vi.spyOn(runtime, 'getNodeMlKemCodec').mockReturnValue({ nc, spkiPrefix, pkcs8ExpandedPrefix });
    const { secretKey } = mlKem768Keygen();
    expect(der.every(b => b === 0)).toBe(true);
    expect(secretKey.length).toBe(sizes.secretKey);
    expect(secretKey.every(b => b === 0xa5)).toBe(true);
  });

  it('导入报错时清理 DER，不覆盖用户传入的原始私钥', () => {
    const secret = new Uint8Array(sizes.secretKey).fill(0x5a);
    const createPrivateKey = vi.fn((_input: { key: Uint8Array }) => { throw new Error('import failed'); });
    vi.spyOn(runtime, 'getNodeMlKemCodec').mockReturnValue({
      nc: { createPrivateKey }, spkiPrefix, pkcs8ExpandedPrefix,
    });
    expect(() => mlKem768Decapsulate(secret, new Uint8Array(sizes.ciphertext))).toThrow('import failed');
    const der = createPrivateKey.mock.calls[0][0].key;
    expect(der.length).toBe(secret.length + pkcs8ExpandedPrefix.length);
    expect(der.every(b => b === 0)).toBe(true);
    expect(secret.every(b => b === 0x5a)).toBe(true);
  });
});
