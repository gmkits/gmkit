import { afterEach, describe, expect, it, vi } from 'vitest';
import * as aead from '../src/crypto/aead';
import * as kdf from '../src/crypto/kdf';
import {
  hybridOpen,
  hybridOpenAsync,
  hybridSeal,
  hybridSealAsync,
  sm2MlKem768Keygen,
  x25519MlKem768Keygen,
} from '../src/crypto/hybrid';

afterEach(() => vi.restoreAllMocks());

// 保留实际派生结果的引用，不复制或打印密钥内容。
function expectWiped(buffers: Uint8Array[], lengths: number[]): void {
  expect(buffers.map((bytes) => bytes.length)).toEqual(lengths);
  expect(buffers.every((bytes) => bytes.every((byte) => byte === 0))).toBe(true);
}

describe('GMH1 临时密钥的生命周期', () => {
  it('同步封装、解封和认证失败后均清理共享密钥与 SM4 密钥', () => {
    const { publicKey, secretKey } = sm2MlKem768Keygen();
    const original = secretKey.slice();
    const pt = Uint8Array.of(1, 2, 3);
    const derive = vi.spyOn(kdf, 'hkdf');
    const check = () => {
      expectWiped(derive.mock.results.map((r) => r.value), [32, 16]);
      derive.mockClear();
    };

    const envelope = hybridSeal(publicKey, pt, { suite: 'SM2-MLKEM768-SM4GCM' });
    check();
    expect(hybridOpen(secretKey, envelope)).toEqual(pt);
    check();
    expect(() => hybridOpen(secretKey, envelope, Uint8Array.of(1))).toThrow();
    check();
    expect(secretKey).toEqual(original);
  });

  it('异步 AES-GCM 完成后再清理，认证失败时也不改动调用者私钥和信封', async () => {
    const { publicKey, secretKey } = x25519MlKem768Keygen();
    const original = secretKey.slice();
    const pt = Uint8Array.of(4, 5, 6);
    const derive = vi.spyOn(kdf, 'hkdfAsync');
    const check = async () => {
      expectWiped(await Promise.all(derive.mock.results.map((r) => r.value)), [32, 32]);
      derive.mockClear();
    };

    const envelope = await hybridSealAsync(publicKey, pt, { suite: 'X25519-MLKEM768-AES256GCM' });
    await check();
    const snapshot = envelope.slice();
    const open = aead.aes256GcmOpenAsync;
    vi.spyOn(aead, 'aes256GcmOpenAsync').mockImplementationOnce(async (...args) => {
      // 模拟后端延后读取密钥，防止误删 return await 导致提前清理。
      await Promise.resolve();
      return open(...args);
    });
    expect(await hybridOpenAsync(secretKey, envelope)).toEqual(pt);
    await check();
    await expect(hybridOpenAsync(secretKey, envelope, Uint8Array.of(1))).rejects.toThrow();
    await check();
    expect(secretKey).toEqual(original);
    expect(envelope).toEqual(snapshot);
  });

  it('AEAD 密钥尚未派生就失败时，仍清理已生成的共享密钥', async () => {
    const { publicKey } = sm2MlKem768Keygen();
    const derive = vi.spyOn(kdf, 'hkdf');
    vi.spyOn(kdf, 'hkdfAsync').mockRejectedValueOnce(new Error('KDF unavailable'));
    await expect(hybridSealAsync(publicKey, Uint8Array.of(1))).rejects.toThrow('KDF unavailable');
    expectWiped(derive.mock.results.map((r) => r.value), [32]);
  });
});
