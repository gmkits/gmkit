import { afterEach, describe, expect, it } from 'vitest';
import {
  AEAD_NONCE_LENGTH,
  AEAD_TAG_LENGTH,
  aes256GcmDecrypt,
  aes256GcmEncrypt,
  aes256GcmOpen,
  aes256GcmOpenAsync,
  aes256GcmSeal,
  aes256GcmSealAsync,
  aesGcmGenerateKey,
  aesGcmGenerateNonce,
  aesGcmOpen,
  aesGcmSeal,
  argon2id,
  argon2idAsync,
  bytesToHex,
  chacha20Poly1305Decrypt,
  chacha20Poly1305Encrypt,
  chacha20Poly1305Open,
  chacha20Poly1305OpenAsync,
  chacha20Poly1305Seal,
  chacha20Poly1305SealAsync,
  configureCryptoBackend,
  getCryptoBackendMode,
  getCryptoBackendReport,
  hexToBytes,
  hkdf,
  hkdfAsync,
  hkdfExpand,
  hkdfExtract,
  hmacSha3_256,
  hmacSha3_384,
  hmacSha3_512,
  hybridOpen,
  hybridOpenAsync,
  hybridSeal,
  hybridSealAsync,
  type HybridSealSuite,
  ML_DSA_65_SIZES,
  ML_DSA_87_SIZES,
  ML_KEM_1024_SIZES,
  ML_KEM_768_SIZES,
  mlDsa65Keygen,
  mlDsa65Sign,
  mlDsa65Verify,
  mlDsa65VerifyAsync,
  mlDsa87Keygen,
  mlDsa87Sign,
  mlDsa87Verify,
  mlDsa87VerifyAsync,
  mlKem1024Decapsulate,
  mlKem1024Encapsulate,
  mlKem1024Keygen,
  mlKem768Decapsulate,
  mlKem768Encapsulate,
  mlKem768EncapsulateAsync,
  mlKem768Keygen,
  pbkdf2,
  pbkdf2Async,
  sha3_256,
  sha3_384,
  sha3_512,
  shake128,
  shake256,
  SM2_MLKEM768_SIZES,
  sm2MlKem768Decapsulate,
  sm2MlKem768Encapsulate,
  sm2MlKem768Keygen,
  stringToBytes,
  X25519_MLKEM768_SIZES,
  x25519Keygen,
  x25519MlKem768Decapsulate,
  x25519MlKem768Encapsulate,
  x25519MlKem768Keygen,
  x25519SharedSecret,
  x25519SharedSecretAsync,
  XCHACHA20_NONCE_LENGTH,
  xchacha20Poly1305Open,
  xchacha20Poly1305Seal,
} from '../src/index';

afterEach(() => {
  configureCryptoBackend('auto');
});

describe('宿主原生优先密码后端（Node / WebCrypto / pure-ts 一致性）', () => {
  it('默认启用 auto 模式并在 Node 环境识别原生能力', () => {
    expect(getCryptoBackendMode()).toBe('auto');
    const autoReport = getCryptoBackendReport();
    expect(autoReport.hasNodeCrypto).toBe(true);
    expect(autoReport.syncBackends.aesGcm).toBe('node:crypto');
    expect(autoReport.syncBackends.chacha20Poly1305).toBe('node:crypto');
    expect(autoReport.syncBackends.sha3).toBe('node:crypto');
    expect(autoReport.syncBackends.hkdf).toBe('node:crypto');
    expect(autoReport.syncBackends.pbkdf2).toBe('node:crypto');
    expect(autoReport.syncBackends.x25519).toBe('node:crypto');

    configureCryptoBackend('pure-ts');
    const pureReport = getCryptoBackendReport();
    expect(pureReport.mode).toBe('pure-ts');
    expect(pureReport.syncBackends.aesGcm).toBe('pure-ts');
    expect(pureReport.asyncBackends.aesGcm).toBe('pure-ts');
  });

  it('AES-GCM / ChaCha20-Poly1305 / XChaCha20-Poly1305 在 auto、WebCrypto 与 pure-ts 下字节一致且拒绝篡改', async () => {
    const key256 = aesGcmGenerateKey(256);
    const key128 = aesGcmGenerateKey(128);
    const nonce12 = aesGcmGenerateNonce();
    const nonce24 = new Uint8Array(XCHACHA20_NONCE_LENGTH).fill(0x5a);
    const pt = stringToBytes('GMKit 256-bit AEAD 数据与认证绑定');
    const aad = stringToBytes('tenant=gmkit;v=1');

    expect(key256.length).toBe(32);
    expect(key128.length).toBe(16);
    expect(nonce12.length).toBe(AEAD_NONCE_LENGTH);

    // AES-128 & AES-256
    const aes128Sealed = aesGcmSeal(key128, nonce12, pt, aad);
    expect(aesGcmOpen(key128, nonce12, aes128Sealed, aad)).toEqual(pt);

    const nativeAes = aes256GcmSeal(key256, nonce12, pt, aad);
    const webAes = await aes256GcmSealAsync(key256, nonce12, pt, aad);
    configureCryptoBackend('pure-ts');
    const pureAes = aes256GcmSeal(key256, nonce12, pt, aad);
    configureCryptoBackend('auto');

    expect(nativeAes).toEqual(pureAes);
    expect(webAes).toEqual(pureAes);
    expect(await aes256GcmOpenAsync(key256, nonce12, nativeAes, aad)).toEqual(pt);

    const detached = aes256GcmEncrypt(key256, nonce12, pt, aad);
    expect(detached.tag.length).toBe(AEAD_TAG_LENGTH);
    expect(aes256GcmDecrypt(key256, nonce12, detached.ciphertext, detached.tag, aad)).toEqual(pt);

    // Tamper tests
    const tamperedAes = new Uint8Array(nativeAes);
    tamperedAes[0] ^= 0x01;
    expect(() => aes256GcmOpen(key256, nonce12, tamperedAes, aad)).toThrow(/authentication failed/i);
    await expect(aes256GcmOpenAsync(key256, nonce12, tamperedAes, aad)).rejects.toThrow(/authentication failed/i);
    expect(() => aes256GcmOpen(key256, nonce12, nativeAes, stringToBytes('wrong-aad'))).toThrow();

    // RFC 8439 §2.8.2 ChaCha20-Poly1305 标准测试向量
    const rfcKey = hexToBytes('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
    const rfcNonce = hexToBytes('070000004041424344454647');
    const rfcAad = hexToBytes('50515253c0c1c2c3c4c5c6c7');
    const rfcPt = stringToBytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
    const rfcDetached = chacha20Poly1305Encrypt(rfcKey, rfcNonce, rfcPt, rfcAad);
    expect(bytesToHex(rfcDetached.tag)).toBe('1ae10b594f09e26a7e902ecbd0600691');

    const nativeChacha = chacha20Poly1305Seal(rfcKey, rfcNonce, rfcPt, rfcAad);
    configureCryptoBackend('pure-ts');
    const pureChacha = chacha20Poly1305Seal(rfcKey, rfcNonce, rfcPt, rfcAad);
    configureCryptoBackend('auto');
    expect(nativeChacha).toEqual(pureChacha);
    expect(await chacha20Poly1305OpenAsync(rfcKey, rfcNonce, await chacha20Poly1305SealAsync(rfcKey, rfcNonce, rfcPt, rfcAad), rfcAad)).toEqual(rfcPt);
    expect(chacha20Poly1305Decrypt(rfcKey, rfcNonce, rfcDetached.ciphertext, rfcDetached.tag, rfcAad)).toEqual(rfcPt);
    expect(() => chacha20Poly1305Open(rfcKey, rfcNonce, nativeChacha, new Uint8Array([0]))).toThrow();

    // XChaCha20-Poly1305
    const xSealed = xchacha20Poly1305Seal(key256, nonce24, pt, aad);
    expect(xchacha20Poly1305Open(key256, nonce24, xSealed, aad)).toEqual(pt);
    const badX = new Uint8Array(xSealed);
    badX[badX.length - 1] ^= 0xff;
    expect(() => xchacha20Poly1305Open(key256, nonce24, badX, aad)).toThrow();
  });

  it('SHA-3 / SHAKE / HKDF（含 SM3）/ PBKDF2 / Argon2id 在原生与 pure-ts 后端输出一致', async () => {
    const abc = stringToBytes('abc');
    expect(bytesToHex(sha3_256(abc))).toBe('3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532');
    expect(bytesToHex(sha3_384(abc))).toBe(
      'ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25',
    );
    expect(sha3_512(abc).length).toBe(64);
    expect(shake128(abc, 40).length).toBe(40);
    expect(shake256(abc, 64).length).toBe(64);
    expect(hmacSha3_256(abc, abc).length).toBe(32);
    expect(hmacSha3_384(abc, abc).length).toBe(48);
    expect(hmacSha3_512(abc, abc).length).toBe(64);

    // RFC 5869 Test Case 1 (HKDF-SHA256)
    const ikm = new Uint8Array(22).fill(0x0b);
    const salt = hexToBytes('000102030405060708090a0b0c');
    const info = hexToBytes('f0f1f2f3f4f5f6f7f8f9');
    const expectedOkm = '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865';
    expect(bytesToHex(hkdf('sha256', ikm, salt, info, 42))).toBe(expectedOkm);
    expect(bytesToHex(await hkdfAsync('sha256', ikm, salt, info, 42))).toBe(expectedOkm);
    expect(bytesToHex(hkdfExpand('sha256', hkdfExtract('sha256', ikm, salt), info, 42))).toBe(expectedOkm);

    // HKDF-SM3 & PBKDF2-SM3 auto (OpenSSL 3) vs pure-ts parity
    const nativeSm3Hkdf = hkdf('sm3', ikm, salt, info, 48);
    const nativeSm3Pbkdf2 = pbkdf2('sm3', abc, salt, 1200, 32);
    const webSha256Pbkdf2 = await pbkdf2Async('sha256', abc, salt, 1200, 32);

    configureCryptoBackend('pure-ts');
    expect(bytesToHex(sha3_256(abc))).toBe('3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532');
    expect(hkdf('sm3', ikm, salt, info, 48)).toEqual(nativeSm3Hkdf);
    expect(pbkdf2('sm3', abc, salt, 1200, 32)).toEqual(nativeSm3Pbkdf2);
    expect(pbkdf2('sha256', abc, salt, 1200, 32)).toEqual(webSha256Pbkdf2);
    configureCryptoBackend('auto');

    // Argon2id sync & async parity
    const a2Salt = new Uint8Array(16).fill(0x31);
    const a2Opts = { timeCost: 2, memoryCostKiB: 256, parallelism: 1, tagLength: 32 };
    const a2Sync = argon2id(abc, a2Salt, a2Opts);
    const a2Async = await argon2idAsync(abc, a2Salt, a2Opts);
    expect(a2Sync.length).toBe(32);
    expect(a2Async).toEqual(a2Sync);
  });

  it('X25519、ML-KEM-768/1024 与 ML-DSA-65/87 往返、上下文隔离及低阶点防护', async () => {
    // RFC 7748 §6.1 X25519 标准向量
    const aliceSk = hexToBytes('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    const bobSk = hexToBytes('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
    const alice = x25519Keygen(aliceSk);
    const bob = x25519Keygen(bobSk);
    expect(bytesToHex(alice.publicKey)).toBe('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a');
    expect(bytesToHex(bob.publicKey)).toBe('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
    const expectedShared = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';
    expect(bytesToHex(x25519SharedSecret(alice.secretKey, bob.publicKey))).toBe(expectedShared);
    expect(bytesToHex(await x25519SharedSecretAsync(bob.secretKey, alice.publicKey))).toBe(expectedShared);

    // 拒绝全零低阶点公钥
    expect(() => x25519SharedSecret(alice.secretKey, new Uint8Array(32))).toThrow(/low-order|all-zero/i);
    await expect(x25519SharedSecretAsync(alice.secretKey, new Uint8Array(32))).rejects.toThrow();

    // ML-KEM-768 & ML-KEM-1024
    const kem768 = mlKem768Keygen(new Uint8Array(64).fill(0x12));
    expect(kem768.publicKey.length).toBe(ML_KEM_768_SIZES.publicKey);
    expect(kem768.secretKey.length).toBe(ML_KEM_768_SIZES.secretKey);
    const enc768 = await mlKem768EncapsulateAsync(kem768.publicKey);
    expect(enc768.ciphertext.length).toBe(ML_KEM_768_SIZES.ciphertext);
    expect(mlKem768Decapsulate(kem768.secretKey, enc768.ciphertext)).toEqual(enc768.sharedSecret);
    // FIPS 203 隐式拒绝：篡改密文产生不同伪随机密钥而非崩溃泄露侧信道
    const tamperedKemCt = new Uint8Array(enc768.ciphertext);
    tamperedKemCt[10] ^= 0x80;
    expect(mlKem768Decapsulate(kem768.secretKey, tamperedKemCt)).not.toEqual(enc768.sharedSecret);

    const kem1024 = mlKem1024Keygen(new Uint8Array(64).fill(0x34));
    expect(kem1024.publicKey.length).toBe(ML_KEM_1024_SIZES.publicKey);
    const enc1024 = mlKem1024Encapsulate(kem1024.publicKey, new Uint8Array(32).fill(0x56));
    expect(mlKem1024Decapsulate(kem1024.secretKey, enc1024.ciphertext)).toEqual(enc1024.sharedSecret);

    // ML-DSA-65 & ML-DSA-87
    const msg = stringToBytes('NIST FIPS 204 post-quantum signature');
    const ctx = stringToBytes('gmkit-ca-v1');
    const dsa65 = mlDsa65Keygen(new Uint8Array(32).fill(0x78));
    expect(dsa65.publicKey.length).toBe(ML_DSA_65_SIZES.publicKey);
    expect(dsa65.secretKey.length).toBe(ML_DSA_65_SIZES.secretKey);
    const sig65 = mlDsa65Sign(dsa65.secretKey, msg, { context: ctx, deterministic: true });
    expect(sig65.length).toBe(ML_DSA_65_SIZES.signature);
    expect(mlDsa65Verify(dsa65.publicKey, msg, sig65, { context: ctx })).toBe(true);
    expect(await mlDsa65VerifyAsync(dsa65.publicKey, msg, sig65, { context: ctx })).toBe(true);
    expect(mlDsa65Verify(dsa65.publicKey, msg, sig65)).toBe(false);
    const badSig65 = new Uint8Array(sig65);
    badSig65[42] ^= 0x01;
    expect(mlDsa65Verify(dsa65.publicKey, msg, badSig65, { context: ctx })).toBe(false);

    const dsa87 = mlDsa87Keygen(new Uint8Array(32).fill(0x9a));
    expect(dsa87.publicKey.length).toBe(ML_DSA_87_SIZES.publicKey);
    const sig87 = mlDsa87Sign(dsa87.secretKey, msg);
    expect(sig87.length).toBe(ML_DSA_87_SIZES.signature);
    expect(await mlDsa87VerifyAsync(dsa87.publicKey, msg, sig87)).toBe(true);
  });

  it('SM2-MLKEM768 / X25519-MLKEM768 混合 KEM 与全部四组 GMH1 混合信封套件正常工作并防降级篡改', async () => {
    const sm2Hyb = sm2MlKem768Keygen();
    expect(sm2Hyb.publicKey.length).toBe(SM2_MLKEM768_SIZES.publicKey);
    expect(sm2Hyb.secretKey.length).toBe(SM2_MLKEM768_SIZES.secretKey);
    const sm2Kem = sm2MlKem768Encapsulate(sm2Hyb.publicKey);
    expect(sm2MlKem768Decapsulate(sm2Hyb.secretKey, sm2Kem.ciphertext)).toEqual(sm2Kem.sharedSecret);

    const xHyb = x25519MlKem768Keygen();
    expect(xHyb.publicKey.length).toBe(X25519_MLKEM768_SIZES.publicKey);
    expect(xHyb.secretKey.length).toBe(X25519_MLKEM768_SIZES.secretKey);
    const xKem = x25519MlKem768Encapsulate(xHyb.publicKey);
    expect(x25519MlKem768Decapsulate(xHyb.secretKey, xKem.ciphertext)).toEqual(xKem.sharedSecret);

    const pt = stringToBytes('机密业务报文：即使未来 256 位 ECC 失效，格密码分量仍保护数据机密性');
    const aad = stringToBytes('doc-id=2026-12-31');

    const suites: Array<{ suite: HybridSealSuite; pub: Uint8Array; sec: Uint8Array }> = [
      { suite: 'SM2-MLKEM768-AES256GCM', pub: sm2Hyb.publicKey, sec: sm2Hyb.secretKey },
      { suite: 'SM2-MLKEM768-SM4GCM', pub: sm2Hyb.publicKey, sec: sm2Hyb.secretKey },
      { suite: 'X25519-MLKEM768-AES256GCM', pub: xHyb.publicKey, sec: xHyb.secretKey },
      { suite: 'X25519-MLKEM768-XCHACHA20POLY1305', pub: xHyb.publicKey, sec: xHyb.secretKey },
    ];

    for (const { suite, pub, sec } of suites) {
      const env = hybridSeal(pub, pt, { suite, aad });
      expect(hybridOpen(sec, env, aad)).toEqual(pt);

      const asyncEnv = await hybridSealAsync(pub, pt, { suite, aad });
      expect(await hybridOpenAsync(sec, asyncEnv, aad)).toEqual(pt);

      // 篡改信封内 KEM 密文或 AAD 必须导致 AEAD 认证失败
      const tamperedKem = new Uint8Array(env);
      tamperedKem[12] ^= 0x01;
      expect(() => hybridOpen(sec, tamperedKem, aad)).toThrow();
      expect(() => hybridOpen(sec, env, stringToBytes('tampered-aad'))).toThrow();
    }
  });
});
