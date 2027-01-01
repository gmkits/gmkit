import { afterEach, describe, expect, it } from 'vitest';
import {
  CipherMode,
  PaddingMode,
  SHA256,
  SHA384,
  SHA512,
  SM2,
  SM2CipherMode,
  SM2Sm4Hybrid,
  SM3,
  SM3HashState,
  SM4,
  ZUC,
  bytesToHex,
  configureCryptoBackend,
  getCryptoBackendReport,
  hexToBytes,
  hmacSha256Bytes,
  hmacSha256BytesAsync,
  hmacSha384Bytes,
  hmacSha384BytesAsync,
  hmacSha512Bytes,
  hmacSha512BytesAsync,
  sha256Bytes,
  sha256BytesAsync,
  sha384Bytes,
  sha384BytesAsync,
  sha512Bytes,
  sha512BytesAsync,
  sm2CiphertextFromDer,
  sm2CiphertextToDer,
  sm2CompressPublicKey,
  sm2DecryptBytes,
  sm2EncryptBytes,
  sm2GenerateKeyPairBytes,
  sm2GetPublicKeyFromPrivateKeyBytes,
  sm2SignBytes,
  sm2Sm4HybridDecrypt,
  sm2Sm4HybridDecryptBytes,
  sm2Sm4HybridEncrypt,
  sm2Verify,
  sm3DigestBytes,
  sm3HmacBytes,
  sm4DecryptBytes,
  sm4EncryptBytes,
  stringToBytes,
  zucDecryptBytes,
  zucEncryptBytes,
  zucKeystream,
  zucKeystreamBytes,
} from '../src/index';
import * as hashSubpath from '../src/crypto/hash';
import * as gmSubpath from '../src/subpaths/gm';

afterEach(() => {
  configureCryptoBackend('auto');
});

describe('0.11.0 宿主原生加速（SM3 / SM4 / SHA-2）与 pure-ts 逐字节一致性', () => {
  it('CryptoBackendReport 正确报告 sm3 / sm4 / sha2 的原生与回退状态', () => {
    const autoReport = getCryptoBackendReport();
    expect(autoReport.mode).toBe('auto');
    expect(autoReport.syncBackends.sm3).toBe('node:crypto');
    expect(autoReport.syncBackends.sm4).toBe('node:crypto');
    expect(autoReport.syncBackends.sha2).toBe('node:crypto');
    expect(['webcrypto', 'node:crypto']).toContain(autoReport.asyncBackends.sha2);

    configureCryptoBackend('pure-ts');
    const pureReport = getCryptoBackendReport();
    expect(pureReport.syncBackends.sm3).toBe('pure-ts');
    expect(pureReport.syncBackends.sm4).toBe('pure-ts');
    expect(pureReport.syncBackends.sha2).toBe('pure-ts');
    expect(pureReport.asyncBackends.sha2).toBe('pure-ts');
  });

  it('SM3 / HMAC-SM3 / 增量状态在 auto 与 pure-ts 模式下输出逐字节一致', () => {
    const payload = new Uint8Array(4099);
    for (let i = 0; i < payload.length; i++) payload[i] = (i * 37 + 13) & 0xff;
    const shortKey = stringToBytes('gmkit-hmac-short');
    const longKey = new Uint8Array(96).fill(0xa5);

    const autoDigest = sm3DigestBytes(payload);
    const autoMacShort = sm3HmacBytes(shortKey, payload);
    const autoMacLong = sm3HmacBytes(longKey, payload);
    const autoStreaming = new SM3()
      .update(payload.subarray(0, 17))
      .update(payload.subarray(17, 1024))
      .update(payload.subarray(1024))
      .digestBytes();

    configureCryptoBackend('pure-ts');
    expect(sm3DigestBytes(payload)).toEqual(autoDigest);
    expect(sm3HmacBytes(shortKey, payload)).toEqual(autoMacShort);
    expect(sm3HmacBytes(longKey, payload)).toEqual(autoMacLong);
    expect(
      new SM3()
        .update(payload.subarray(0, 17))
        .update(payload.subarray(17, 1024))
        .update(payload.subarray(1024))
        .digestBytes()
    ).toEqual(autoStreaming);

    const rawState = new SM3HashState().update('abc');
    expect(bytesToHex(rawState.digestBytes())).toBe(
      '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0'
    );
    expect(() => rawState.update('x')).toThrow();
    expect(() => rawState.digestBytes()).toThrow();
    rawState.reset().update('abc');
    expect(bytesToHex(rawState.digestBytes())).toBe(
      '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0'
    );
  });

  it('SM4 七种工作模式（含 4112B+ GCM 跨字节进位与查表 GHASH）在 auto 与 pure-ts 下完全一致', () => {
    const key = hexToBytes('0123456789abcdeffedcba9876543210');
    const iv16 = hexToBytes('000102030405060708090a0b0c0d0eff'); // 末尾 ff 覆盖 CTR 跨字节进位
    const iv12 = hexToBytes('000102030405060708090a0b');
    const aad = stringToBytes('gmkit-0.11.0-aad-segment');
    const payload = new Uint8Array(4371); // > 4096B 触发 GHASH 大表与 GCM 低位进位，且非 16B 对齐
    for (let i = 0; i < payload.length; i++) payload[i] = (i * 73 + 5) & 0xff;

    for (const mode of [
      CipherMode.ECB,
      CipherMode.CBC,
      CipherMode.CTR,
      CipherMode.CFB,
      CipherMode.OFB,
    ]) {
      const opts = mode === CipherMode.ECB
        ? { mode, padding: PaddingMode.PKCS7 }
        : { mode, padding: PaddingMode.PKCS7, iv: iv16 };
      const autoEnc = sm4EncryptBytes(key, payload, opts);
      configureCryptoBackend('pure-ts');
      const pureEnc = sm4EncryptBytes(key, payload, opts);
      expect(autoEnc.ciphertext).toEqual(pureEnc.ciphertext);
      expect(sm4DecryptBytes(key, autoEnc, opts)).toEqual(payload);
      configureCryptoBackend('auto');
      expect(sm4DecryptBytes(key, pureEnc, opts)).toEqual(payload);
    }

    // GCM（含空明文、大明文与篡改拒绝）
    for (const msg of [new Uint8Array(0), payload]) {
      const autoGcm = sm4EncryptBytes(key, msg, { mode: CipherMode.GCM, iv: iv12, aad });
      configureCryptoBackend('pure-ts');
      const pureGcm = sm4EncryptBytes(key, msg, { mode: CipherMode.GCM, iv: iv12, aad });
      expect(autoGcm.ciphertext).toEqual(pureGcm.ciphertext);
      expect(autoGcm.tag).toEqual(pureGcm.tag);
      expect(sm4DecryptBytes(key, autoGcm, { mode: CipherMode.GCM, iv: iv12, aad })).toEqual(msg);
      configureCryptoBackend('auto');
      expect(sm4DecryptBytes(key, pureGcm, { mode: CipherMode.GCM, iv: iv12, aad })).toEqual(msg);

      const badTag = new Uint8Array(autoGcm.tag!);
      badTag[0] ^= 0x01;
      expect(() =>
        sm4DecryptBytes(key, { ciphertext: autoGcm.ciphertext, tag: badTag }, { mode: CipherMode.GCM, iv: iv12, aad })
      ).toThrow(/Authentication tag verification failed/);
    }

    // SM4 class encryptBytes / decryptBytes
    const sm4Obj = new SM4(key, { mode: CipherMode.GCM, iv: iv12 });
    const objEnc = sm4Obj.encryptBytes(payload, { aad });
    expect(sm4Obj.decryptBytes(objEnc, { aad })).toEqual(payload);
  });

  it('SHA-2 同步/异步/增量接口与 gmkitx/hash 子路径在双后端下完全一致', async () => {
    const msg = new Uint8Array(1500).fill(0x6d);
    const key = stringToBytes('sha2-hmac-key');
    const emptyKey = new Uint8Array(0);

    const a256 = sha256Bytes(msg);
    const a384 = sha384Bytes(msg);
    const a512 = sha512Bytes(msg);
    const m256 = hmacSha256Bytes(key, msg);
    const m384 = hmacSha384Bytes(key, msg);
    const m512 = hmacSha512Bytes(key, msg);
    const mEmpty = hmacSha256Bytes(emptyKey, msg);

    expect(await sha256BytesAsync(msg)).toEqual(a256);
    expect(await sha384BytesAsync(msg)).toEqual(a384);
    expect(await sha512BytesAsync(msg)).toEqual(a512);
    expect(await hmacSha256BytesAsync(key, msg)).toEqual(m256);
    expect(await hmacSha384BytesAsync(key, msg)).toEqual(m384);
    expect(await hmacSha512BytesAsync(key, msg)).toEqual(m512);
    expect(await hmacSha256BytesAsync(emptyKey, msg)).toEqual(mEmpty);

    const s256 = new SHA256().update(msg.subarray(0, 300)).update(msg.subarray(300)).digestBytes();
    const s384 = new SHA384().update(msg).digestBytes();
    const s512 = new SHA512().update(msg).digestBytes();
    expect(s256).toEqual(a256);
    expect(s384).toEqual(a384);
    expect(s512).toEqual(a512);

    configureCryptoBackend('pure-ts');
    expect(sha256Bytes(msg)).toEqual(a256);
    expect(sha384Bytes(msg)).toEqual(a384);
    expect(sha512Bytes(msg)).toEqual(a512);
    expect(hmacSha256Bytes(key, msg)).toEqual(m256);
    expect(hmacSha384Bytes(key, msg)).toEqual(m384);
    expect(hmacSha512Bytes(key, msg)).toEqual(m512);
    expect(new SHA256().update(msg).digestBytes()).toEqual(a256);
    expect(hashSubpath.sha3_256(msg).length).toBe(32);
    expect(hashSubpath.shake256(msg, 48).length).toBe(48);
    expect(hashSubpath.hmacSha3_256(key, msg).length).toBe(32);
  });
});

describe('SM2 / ZUC Bytes-First 接口、GM/T 0009-2023 DER 密文与 SM2Sm4Hybrid', () => {
  it('SM2 *Bytes、压缩/无前缀/C1C2C3 密文转标准 DER 序列及异常拒绝', () => {
    const kp = sm2GenerateKeyPairBytes();
    expect(kp.privateKey.length).toBe(32);
    expect(kp.publicKey.length).toBe(65);
    expect(sm2GetPublicKeyFromPrivateKeyBytes(kp.privateKey)).toEqual(kp.publicKey);
    expect(sm2GetPublicKeyFromPrivateKeyBytes(kp.privateKey, true).length).toBe(33);

    const msg = new Uint8Array([0, 1, 2, 253, 254, 255]);
    const ctC1C3C2 = sm2EncryptBytes(kp.publicKey, msg, { mode: SM2CipherMode.C1C3C2 });
    const derFromC1C3C2 = sm2CiphertextToDer(ctC1C3C2, { mode: SM2CipherMode.C1C3C2 });
    expect(derFromC1C3C2[0]).toBe(0x30);
    expect(sm2CiphertextFromDer(derFromC1C3C2, { mode: SM2CipherMode.C1C3C2 })).toEqual(ctC1C3C2);
    expect(sm2DecryptBytes(kp.privateKey, derFromC1C3C2)).toEqual(msg);

    // 同一组 C1/C2/C3 排列为 C1C2C3 时，编码出的 ASN.1 DER 必须与 C1C3C2 完全逐字节相等（HASH 在前，CipherText 在后）
    const c1 = ctC1C3C2.subarray(0, 65);
    const c3 = ctC1C3C2.subarray(65, 97);
    const c2 = ctC1C3C2.subarray(97);
    const ctC1C2C3 = new Uint8Array(ctC1C3C2.length);
    ctC1C2C3.set(c1, 0);
    ctC1C2C3.set(c2, 65);
    ctC1C2C3.set(c3, 65 + c2.length);

    const derFromC1C2C3 = sm2CiphertextToDer(ctC1C2C3, { mode: SM2CipherMode.C1C2C3 });
    expect(derFromC1C2C3).toEqual(derFromC1C3C2);
    expect(sm2CiphertextFromDer(derFromC1C2C3, { mode: SM2CipherMode.C1C2C3 })).toEqual(ctC1C2C3);

    // 压缩 C1 与无 04 前缀 64B C1 也能规范编码为同一 DER
    const compressedC1 = hexToBytes(sm2CompressPublicKey(c1));
    const compressedRaw = new Uint8Array(compressedC1.length + 32 + c2.length);
    compressedRaw.set(compressedC1, 0);
    compressedRaw.set(c3, compressedC1.length);
    compressedRaw.set(c2, compressedC1.length + 32);
    expect(sm2CiphertextToDer(compressedRaw)).toEqual(derFromC1C3C2);

    const prefixlessRaw = ctC1C3C2.subarray(1);
    expect(sm2CiphertextToDer(prefixlessRaw)).toEqual(derFromC1C3C2);

    // 篡改尾随字节必须拒绝
    const trailingDer = new Uint8Array(derFromC1C3C2.length + 1);
    trailingDer.set(derFromC1C3C2, 0);
    expect(() => sm2CiphertextFromDer(trailingDer)).toThrow();

    // 签名与 SM2 类实例 *Bytes
    const rawSig = sm2SignBytes(kp.privateKey, msg);
    expect(rawSig.length).toBe(64);
    expect(sm2Verify(kp.publicKey, msg, rawSig)).toBe(true);

    const derSig = sm2SignBytes(kp.privateKey, msg, { signatureFormat: 'der' });
    expect(derSig[0]).toBe(0x30);
    expect(sm2Verify(kp.publicKey, msg, derSig, { signatureFormat: 'der' })).toBe(true);

    const sm2Obj = new SM2({
      publicKey: bytesToHex(kp.publicKey),
      privateKey: bytesToHex(kp.privateKey),
    });
    expect(sm2Obj.decryptBytes(sm2Obj.encryptBytes(msg))).toEqual(msg);
    expect(sm2Verify(kp.publicKey, msg, sm2Obj.signBytes(msg))).toBe(true);
  });

  it('ZUC *Bytes 接口与既有 Hex 接口逐字节对齐', () => {
    const key = new Uint8Array(16).fill(0x11);
    const iv = new Uint8Array(16).fill(0x22);
    const plain = new Uint8Array([10, 20, 30, 40, 50]);

    const ct = zucEncryptBytes(key, iv, plain);
    expect(zucDecryptBytes(key, iv, ct)).toEqual(plain);
    expect(bytesToHex(zucKeystreamBytes(key, iv, 19))).toBe(zucKeystream(key, iv, 19));
    expect(new ZUC(key, iv).encryptBytes(plain)).toEqual(ct);
  });

  it('SM2Sm4Hybrid 强制 AEAD（GCM 16B Tag / CCM）并拦截降级与篡改', () => {
    const kp = sm2GenerateKeyPairBytes();
    const plaintext = 'GMKit SM2+SM4 AEAD Hybrid 混合加密测试 🚀';
    const aad = 'order-id=20270101';

    const gcmPayload = sm2Sm4HybridEncrypt(kp.publicKey, plaintext, { aad });
    expect(gcmPayload.mode).toBe('gcm');
    expect(gcmPayload.padding).toBe('none');
    expect(gcmPayload.iv.length).toBe(12);
    expect(gcmPayload.tag.length).toBe(16);
    expect(sm2Sm4HybridDecrypt(kp.privateKey, gcmPayload)).toBe(plaintext);

    // CCM 模式与面向对象入口
    const hybrid = new SM2Sm4Hybrid();
    const ccmPayload = hybrid.encrypt(kp.publicKey, new Uint8Array(0), {
      mode: 'ccm',
      tagLength: 12,
      aad,
    });
    expect(ccmPayload.mode).toBe('ccm');
    expect(ccmPayload.tag.length).toBe(12);
    expect(hybrid.decryptBytes(kp.privateKey, ccmPayload)).toEqual(new Uint8Array(0));

    // 阻断未认证模式降级（在调用 SM2 解封前直接拒绝，即使传入非法私钥也会因模式检查先报错）
    expect(() =>
      sm2Sm4HybridEncrypt(kp.publicKey, plaintext, { mode: 'cbc' as any })
    ).toThrow(/AEAD mode/);
    expect(() =>
      sm2Sm4HybridDecryptBytes('invalid-private-key', { ...gcmPayload, mode: 'ctr' as any })
    ).toThrow(/AEAD mode/);

    // 阻断 GCM 标签截断
    expect(() =>
      sm2Sm4HybridEncrypt(kp.publicKey, plaintext, { mode: 'gcm', tagLength: 12 })
    ).toThrow(/16-byte authentication tag/);
    expect(() =>
      sm2Sm4HybridDecryptBytes('invalid-private-key', { ...gcmPayload, tag: gcmPayload.tag.subarray(0, 12) })
    ).toThrow(/16-byte authentication tag/);

    // 篡改密文或 AAD 必须认证失败
    const tamperedTag = new Uint8Array(gcmPayload.tag);
    tamperedTag[0] ^= 0xff;
    expect(() =>
      sm2Sm4HybridDecryptBytes(kp.privateKey, { ...gcmPayload, tag: tamperedTag })
    ).toThrow();
    expect(gmSubpath.sm2Sm4HybridDecrypt(kp.privateKey, gcmPayload)).toBe(plaintext);
  });
});
