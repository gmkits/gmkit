import { createRequire } from 'node:module';
import vm from 'node:vm';
import { afterEach, describe, expect, it } from 'vitest';
import {
  aes256GcmOpen,
  aes256GcmOpenAsync,
  aes256GcmSeal,
  aes256GcmSealAsync,
  argon2id,
  argon2idAsync,
  chacha20Poly1305OpenAsync,
  chacha20Poly1305Seal,
  chacha20Poly1305SealAsync,
  CipherMode,
  clearCustomRNG,
  configureCryptoBackend,
  configureRNG,
  getEnvReport,
  getRandomBytes,
  hkdf,
  hkdfAsync,
  hmacSha256Bytes,
  hmacSha256BytesAsync,
  hybridOpen,
  hybridOpenAsync,
  hybridSeal,
  hybridSealAsync,
  mlDsa65Keygen,
  mlDsa65Sign,
  mlDsa65VerifyAsync,
  mlKem768Decapsulate,
  mlKem768EncapsulateAsync,
  mlKem768Keygen,
  pbkdf2,
  pbkdf2Async,
  setCustomRNG,
  sha256Bytes,
  sha256BytesAsync,
  sha3_256,
  SM2,
  sm2CiphertextFromDer,
  sm2CiphertextToDer,
  sm2DecryptBytes,
  sm2EncryptBytes,
  sm2GenerateKeyPairBytes,
  sm2SignBytes,
  sm2Sm4HybridDecryptBytes,
  sm2Sm4HybridEncrypt,
  sm2Verify,
  sm4DecryptBytes,
  sm4EncryptBytes,
  x25519Keygen,
  x25519MlKem768Keygen,
  x25519SharedSecret,
  x25519SharedSecretAsync,
  zucDecryptBytes,
  zucEncryptBytes,
} from '../src';
import { registerNodeRequire } from '../src/core/utils';

function crossRealmBytes(values: ArrayLike<number>): Uint8Array {
  return vm.runInNewContext('new Uint8Array(arr)', { arr: Array.from(values) }) as Uint8Array;
}

describe('Release Audit Regressions (TS-01..TS-05)', () => {
  afterEach(() => {
    clearCustomRNG();
    configureRNG('warn');
    configureCryptoBackend('auto');
  });

  it('TS-01: registerNodeRequire enables strict CSPRNG & hasNodeCrypto when WebCrypto and getBuiltinModule are absent', () => {
    const origCrypto = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
    const origGetBuiltin = Object.getOwnPropertyDescriptor(process, 'getBuiltinModule');
    registerNodeRequire(createRequire(import.meta.url));
    Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
    Object.defineProperty(process, 'getBuiltinModule', { value: undefined, configurable: true });

    try {
      expect(getEnvReport().hasNodeCrypto).toBe(true);
      configureRNG('strict');
      const rand = getRandomBytes(32);
      expect(rand).toBeInstanceOf(Uint8Array);
      expect(rand).toHaveLength(32);
    } finally {
      if (origCrypto) Object.defineProperty(globalThis, 'crypto', origCrypto);
      else Reflect.deleteProperty(globalThis, 'crypto');
      if (origGetBuiltin) Object.defineProperty(process, 'getBuiltinModule', origGetBuiltin);
      else Reflect.deleteProperty(process, 'getBuiltinModule');
    }
  });

  it('TS-02: *Async APIs snapshot caller Uint8Array buffers synchronously before first await', async () => {
    const origData = new Uint8Array([10, 20, 30, 40, 50]);
    const origKey = new Uint8Array(32).fill(0x33);
    const origNonce = new Uint8Array(12).fill(0x44);
    const origAad = new Uint8Array([1, 2, 3]);
    const origSalt = new Uint8Array(16).fill(0x55);

    // SHA-256 & HMAC-SHA256
    const shaData = new Uint8Array(origData);
    const shaPromise = sha256BytesAsync(shaData);
    shaData.fill(0);
    expect(await shaPromise).toEqual(sha256Bytes(origData));

    const hmacKey = new Uint8Array(origKey);
    const hmacData = new Uint8Array(origData);
    const hmacPromise = hmacSha256BytesAsync(hmacKey, hmacData);
    hmacKey.fill(0);
    hmacData.fill(0);
    expect(await hmacPromise).toEqual(hmacSha256Bytes(origKey, origData));

    // AES-256-GCM & ChaCha20-Poly1305
    const expectedAes = aes256GcmSeal(origKey, origNonce, origData, origAad);
    const mutKey = new Uint8Array(origKey);
    const mutNonce = new Uint8Array(origNonce);
    const mutPt = new Uint8Array(origData);
    const mutAad = new Uint8Array(origAad);
    const sealPromise = aes256GcmSealAsync(mutKey, mutNonce, mutPt, mutAad);
    mutKey.fill(0);
    mutNonce.fill(0);
    mutPt.fill(0);
    mutAad.fill(0);
    expect(await sealPromise).toEqual(expectedAes);

    const mutOpenKey = new Uint8Array(origKey);
    const mutOpenNonce = new Uint8Array(origNonce);
    const mutSealed = new Uint8Array(expectedAes);
    const mutOpenAad = new Uint8Array(origAad);
    const openPromise = aes256GcmOpenAsync(mutOpenKey, mutOpenNonce, mutSealed, mutOpenAad);
    mutOpenKey.fill(0);
    mutOpenNonce.fill(0);
    mutSealed.fill(0);
    mutOpenAad.fill(0);
    expect(await openPromise).toEqual(origData);

    const expectedChacha = chacha20Poly1305Seal(origKey, origNonce, origData, origAad);
    const chKey = new Uint8Array(origKey);
    const chNonce = new Uint8Array(origNonce);
    const chPt = new Uint8Array(origData);
    const chAad = new Uint8Array(origAad);
    const chSealP = chacha20Poly1305SealAsync(chKey, chNonce, chPt, chAad);
    chKey.fill(0);
    chNonce.fill(0);
    chPt.fill(0);
    chAad.fill(0);
    expect(await chSealP).toEqual(expectedChacha);

    const chOpenKey = new Uint8Array(origKey);
    const chOpenNonce = new Uint8Array(origNonce);
    const chSealed = new Uint8Array(expectedChacha);
    const chOpenAad = new Uint8Array(origAad);
    const chOpenP = chacha20Poly1305OpenAsync(chOpenKey, chOpenNonce, chSealed, chOpenAad);
    chOpenKey.fill(0);
    chOpenNonce.fill(0);
    chSealed.fill(0);
    chOpenAad.fill(0);
    expect(await chOpenP).toEqual(origData);

    // HKDF, PBKDF2, Argon2id
    const hkIkm = new Uint8Array(origKey);
    const hkSalt = new Uint8Array(origSalt);
    const hkInfo = new Uint8Array(origAad);
    const hkP = hkdfAsync('sha256', hkIkm, hkSalt, hkInfo, 32);
    hkIkm.fill(0);
    hkSalt.fill(0);
    hkInfo.fill(0);
    expect(await hkP).toEqual(hkdf('sha256', origKey, origSalt, origAad, 32));

    const pbPwd = new Uint8Array(origData);
    const pbSalt = new Uint8Array(origSalt);
    const pbP = pbkdf2Async('sha256', pbPwd, pbSalt, 1000, 32);
    pbPwd.fill(0);
    pbSalt.fill(0);
    expect(await pbP).toEqual(pbkdf2('sha256', origData, origSalt, 1000, 32));

    const arOpts = { timeCost: 1, memoryCostKiB: 32, parallelism: 1, tagLength: 16 };
    const arPwd = new Uint8Array(origData);
    const arSalt = new Uint8Array(origSalt);
    const arP = argon2idAsync(arPwd, arSalt, arOpts);
    arPwd.fill(0);
    arSalt.fill(0);
    expect(await arP).toEqual(argon2id(origData, origSalt, arOpts));

    // X25519, ML-KEM, ML-DSA, Hybrid
    const xA = x25519Keygen(new Uint8Array(32).fill(5));
    const xB = x25519Keygen(new Uint8Array(32).fill(6));
    const expectedX = x25519SharedSecret(xA.secretKey, xB.publicKey);
    const mutXSk = new Uint8Array(xA.secretKey);
    const mutXPk = new Uint8Array(xB.publicKey);
    const xP = x25519SharedSecretAsync(mutXSk, mutXPk);
    mutXSk.fill(0);
    mutXPk.fill(0);
    expect(await xP).toEqual(expectedX);

    const kemKp = mlKem768Keygen(new Uint8Array(64).fill(7));
    const mutKemPk = new Uint8Array(kemKp.publicKey);
    const kemP = mlKem768EncapsulateAsync(mutKemPk);
    mutKemPk.fill(0);
    const kemEnc = await kemP;
    expect(mlKem768Decapsulate(kemKp.secretKey, kemEnc.ciphertext)).toEqual(kemEnc.sharedSecret);

    const dsaKp = mlDsa65Keygen(new Uint8Array(32).fill(8));
    const dsaSig = mlDsa65Sign(dsaKp.secretKey, origData, { deterministic: true });
    const mutDsaPk = new Uint8Array(dsaKp.publicKey);
    const mutDsaMsg = new Uint8Array(origData);
    const mutDsaSig = new Uint8Array(dsaSig);
    const dsaP = mlDsa65VerifyAsync(mutDsaPk, mutDsaMsg, mutDsaSig);
    mutDsaPk.fill(0);
    mutDsaMsg.fill(0);
    mutDsaSig.fill(0);
    expect(await dsaP).toBe(true);

    const hybKp = x25519MlKem768Keygen({
      classicalSeed: new Uint8Array(32).fill(9),
      mlKemSeed: new Uint8Array(64).fill(10),
    });
    const mutHybPk = new Uint8Array(hybKp.publicKey);
    const mutHybPt = new Uint8Array(origData);
    const mutHybAad = new Uint8Array(origAad);
    const hybSealP = hybridSealAsync(mutHybPk, mutHybPt, {
      suite: 'X25519-MLKEM768-AES256GCM',
      aad: mutHybAad,
    });
    mutHybPk.fill(0);
    mutHybPt.fill(0);
    mutHybAad.fill(0);
    const env = await hybSealP;

    const mutHybSk = new Uint8Array(hybKp.secretKey);
    const mutEnv = new Uint8Array(env);
    const mutHybOpenAad = new Uint8Array(origAad);
    const hybOpenP = hybridOpenAsync(mutHybSk, mutEnv, mutHybOpenAad);
    mutHybSk.fill(0);
    mutEnv.fill(0);
    mutHybOpenAad.fill(0);
    expect(await hybOpenP).toEqual(origData);
  });

  it('TS-03: SM2.prototype.verify accepts Uint8Array signature from signBytes()', () => {
    const key = SM2.generateKeyPair();
    const rawSig = key.signBytes('gmkit-ts03');
    expect(key.verify('gmkit-ts03', rawSig)).toBe(true);
    expect(key.verify('tampered', rawSig)).toBe(false);
  });

  it('TS-05: cross-realm vm Uint8Array inputs succeed across Guomi, AEAD, KDF, PQC, and Hybrid APIs', () => {
    setCustomRNG((len) => crossRealmBytes(new Uint8Array(len).fill(0x2a)));
    expect(getRandomBytes(8)).toEqual(new Uint8Array(8).fill(0x2a));
    clearCustomRNG();

    const sm2Kp = sm2GenerateKeyPairBytes();
    const xrPriv = crossRealmBytes(sm2Kp.privateKey);
    const xrPub = crossRealmBytes(sm2Kp.publicKey);
    const xrMsg = crossRealmBytes([1, 2, 3, 4]);

    const sm2Ct = sm2EncryptBytes(xrPub, xrMsg);
    const sm2Der = sm2CiphertextToDer(crossRealmBytes(sm2Ct));
    const sm2Raw = sm2CiphertextFromDer(crossRealmBytes(sm2Der));
    expect(sm2DecryptBytes(xrPriv, crossRealmBytes(sm2Raw))).toEqual(new Uint8Array([1, 2, 3, 4]));
    const sm2Sig = sm2SignBytes(xrPriv, xrMsg);
    expect(sm2Verify(xrPub, xrMsg, crossRealmBytes(sm2Sig))).toBe(true);

    const sm4Key = crossRealmBytes(new Uint8Array(16).fill(0x11));
    const sm4Iv = crossRealmBytes(new Uint8Array(12).fill(0x22));
    const sm4Res = sm4EncryptBytes(sm4Key, xrMsg, { mode: CipherMode.GCM, iv: sm4Iv, aad: xrMsg });
    expect(
      sm4DecryptBytes(sm4Key, crossRealmBytes(sm4Res.ciphertext), {
        mode: CipherMode.GCM,
        iv: sm4Iv,
        aad: xrMsg,
        tag: crossRealmBytes(sm4Res.tag!),
      }),
    ).toEqual(new Uint8Array([1, 2, 3, 4]));

    const gmHyb = sm2Sm4HybridEncrypt(xrPub, xrMsg, { iv: sm4Iv, aad: xrMsg });
    expect(
      sm2Sm4HybridDecryptBytes(xrPriv, {
        ...gmHyb,
        encryptedKey: crossRealmBytes(gmHyb.encryptedKey),
        ciphertext: crossRealmBytes(gmHyb.ciphertext),
        iv: crossRealmBytes(gmHyb.iv),
        tag: crossRealmBytes(gmHyb.tag),
        aad: crossRealmBytes(gmHyb.aad!),
      }),
    ).toEqual(new Uint8Array([1, 2, 3, 4]));

    const zucKey = crossRealmBytes(new Uint8Array(16).fill(0x77));
    const zucIv = crossRealmBytes(new Uint8Array(16).fill(0x88));
    const zucCt = zucEncryptBytes(zucKey, zucIv, xrMsg);
    expect(zucDecryptBytes(zucKey, zucIv, crossRealmBytes(zucCt))).toEqual(new Uint8Array([1, 2, 3, 4]));

    const aesKey = crossRealmBytes(new Uint8Array(32).fill(0x99));
    const aesSealed = aes256GcmSeal(aesKey, sm4Iv, xrMsg, xrMsg);
    expect(aes256GcmOpen(aesKey, sm4Iv, crossRealmBytes(aesSealed), xrMsg)).toEqual(new Uint8Array([1, 2, 3, 4]));

    expect(sha3_256(xrMsg)).toHaveLength(32);
    expect(hkdf('sha256', aesKey, sm4Iv, xrMsg, 32)).toHaveLength(32);

    const xKp = x25519Keygen(crossRealmBytes(new Uint8Array(32).fill(3)));
    expect(x25519SharedSecret(crossRealmBytes(xKp.secretKey), crossRealmBytes(xKp.publicKey))).toHaveLength(32);

    const hybKp = x25519MlKem768Keygen({
      classicalSeed: crossRealmBytes(new Uint8Array(32).fill(4)),
      mlKemSeed: crossRealmBytes(new Uint8Array(64).fill(5)),
    });
    const hybEnv = hybridSeal(crossRealmBytes(hybKp.publicKey), xrMsg, {
      suite: 'X25519-MLKEM768-AES256GCM',
      aad: xrMsg,
    });
    expect(hybridOpen(crossRealmBytes(hybKp.secretKey), crossRealmBytes(hybEnv), xrMsg)).toEqual(
      new Uint8Array([1, 2, 3, 4]),
    );

    // Cross-realm Uint8Array subclasses (e.g., cross-realm Buffer) succeed, while spoofed non-Uint8Array views fail
    const xrSubclass = vm.runInNewContext(
      'class CustomBuffer extends Uint8Array {}; new CustomBuffer([1, 2, 3, 4])',
    ) as Uint8Array;
    expect(sha3_256(xrSubclass)).toEqual(sha3_256(new Uint8Array([1, 2, 3, 4])));

    const spoofedInt8 = vm.runInNewContext(
      'const v = new Int8Array([1, 2, 3, 4]); Object.defineProperty(v, "constructor", { value: { name: "Uint8Array" } }); v',
    ) as unknown as Uint8Array;
    expect(() => sha3_256(spoofedInt8)).toThrow(/Uint8Array/);

    const spoofedClamped = vm.runInNewContext(
      'const v = new Uint8ClampedArray([1, 2, 3, 4]); Object.defineProperty(v, "constructor", { value: { name: "Uint8Array" } }); v',
    ) as unknown as Uint8Array;
    expect(() => sha3_256(spoofedClamped)).toThrow(/Uint8Array/);
  });

  it('rejects malformed async inputs cleanly across hybridOpenAsync and pbkdf2Async', async () => {
    const hybKp = x25519MlKem768Keygen({
      classicalSeed: new Uint8Array(32).fill(4),
      mlKemSeed: new Uint8Array(64).fill(5),
    });
    await expect(hybridOpenAsync(hybKp.secretKey, new Uint8Array([1, 2]))).rejects.toThrow(/truncated header/);
    await expect(pbkdf2Async('sha256', new Uint8Array([1, 2, 3]), new Uint8Array(4), 1000, 32)).rejects.toThrow(
      /salt length/,
    );
  });

  it('ratchets fallback RNG across frozen clocks/PRNG while keeping 0.x warn default in restricted hosts', () => {
    const origCryptoDesc = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
    const origProcess = (globalThis as any).process;
    const origMathRandom = Math.random;
    const origDateNow = Date.now;
    const origPerfDesc = Object.getOwnPropertyDescriptor(globalThis, 'performance');
    const warnings: string[] = [];
    const origWarn = console.warn;
    try {
      clearCustomRNG();
      Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
      (globalThis as any).process = undefined;
      registerNodeRequire(null);
      Math.random = () => 0.1234567890123456;
      Date.now = () => 1700000000000;
      Object.defineProperty(globalThis, 'performance', { value: { now: () => 42.5 }, configurable: true });
      console.warn = (msg?: unknown) => {
        warnings.push(String(msg));
      };

      // Default 0.x policy ('warn') succeeds and emits warning once
      const first = getRandomBytes(64);
      const second = getRandomBytes(64);
      const large = getRandomBytes(150);
      expect(first).toHaveLength(64);
      expect(second).toHaveLength(64);
      expect(large).toHaveLength(150);
      expect(first).not.toEqual(second);
      expect(first.subarray(0, 32)).not.toEqual(first.subarray(32, 64));
      expect(warnings).toHaveLength(1);

      configureRNG('strict');
      expect(() => getRandomBytes(16)).toThrow(/No cryptographically secure random generator available/);
    } finally {
      console.warn = origWarn;
      Math.random = origMathRandom;
      Date.now = origDateNow;
      if (origPerfDesc) {
        Object.defineProperty(globalThis, 'performance', origPerfDesc);
      }
      if (origCryptoDesc) {
        Object.defineProperty(globalThis, 'crypto', origCryptoDesc);
      }
      (globalThis as any).process = origProcess;
      registerNodeRequire(createRequire(import.meta.url));
      configureRNG('warn');
    }
  });

  it('keeps SM2 default 16-byte userId across omitted and empty-string inputs while rejecting mismatched custom IDs', () => {
    const { privateKey, publicKey } = SM2.generateKeyPair();
    const sigOmitted = sm2SignBytes(privateKey, 'gmkit-userid-check');
    const sigEmpty = sm2SignBytes(privateKey, 'gmkit-userid-check', { userId: '' });
    const sigCustom = sm2SignBytes(privateKey, 'gmkit-userid-check', { userId: 'service-a' });

    expect(sm2Verify(publicKey, 'gmkit-userid-check', sigOmitted, { userId: '1234567812345678' })).toBe(true);
    expect(sm2Verify(publicKey, 'gmkit-userid-check', sigOmitted, { userId: '' })).toBe(true);
    expect(sm2Verify(publicKey, 'gmkit-userid-check', sigEmpty)).toBe(true);
    expect(sm2Verify(publicKey, 'gmkit-userid-check', sigOmitted, { userId: 'service-a' })).toBe(false);
    expect(sm2Verify(publicKey, 'gmkit-userid-check', sigCustom)).toBe(false);
    expect(sm2Verify(publicKey, 'gmkit-userid-check', sigCustom, { userId: 'service-a' })).toBe(true);
  });
});
