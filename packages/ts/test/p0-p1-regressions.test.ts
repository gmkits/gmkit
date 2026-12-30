import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  SM2,
  SM4,
  CipherMode,
  OutputFormat,
  asn1ToXml,
  autoDecodeString,
  bytesToBase64,
  bytesToHex,
  clearCustomRNG,
  configureRNG,
  encodeOutput,
  encodeSignature,
  getRandomBytes,
  hexToBytes,
  normalizeInput,
  signatureToXml,
  sm2DecryptBytes,
  sm2GenerateKeyPair,
  sm2Sign,
  sm2Verify,
  sm4Decrypt,
  sm4Encrypt,
} from '../src/index';

describe('0.10.2 P0/P1 regressions', () => {
  afterEach(() => {
    clearCustomRNG();
    configureRNG('warn');
    vi.restoreAllMocks();
  });

  it('new SM4(key) without mode emits legacy ECB compatibility warning once', () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const sm4 = new SM4('0123456789abcdeffedcba9876543210');
    const encrypted = sm4.encrypt('hello');
    expect(sm4.decrypt(encrypted)).toBe('hello');
    expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('legacy ECB compatibility mode'));
  });

  it('hexToBytes rejects non-ASCII characters, bare 0x, and non-string values', () => {
    expect(() => hexToBytes('中文')).toThrow(/Invalid hex/);
    expect(() => hexToBytes('0x中文')).toThrow(/Invalid hex/);
    expect(() => hexToBytes('12€4')).toThrow(/Invalid hex/);
    expect(() => hexToBytes('0x')).toThrow(/Invalid hex/);
    expect(() => hexToBytes('0X')).toThrow(/Invalid hex/);
    expect(() => hexToBytes(1234 as unknown as string)).toThrow(/expected string/);
  });

  it('normalizeInput and encodeOutput reject invalid runtime types/formats', () => {
    expect(() => normalizeInput(null as unknown as string)).toThrow(/expected string or Uint8Array/);
    expect(() => normalizeInput(123 as unknown as string)).toThrow(/expected string or Uint8Array/);
    expect(() => normalizeInput(new Uint16Array([1, 2]) as unknown as Uint8Array)).toThrow(
      /expected string or Uint8Array/
    );
    expect(() => encodeOutput(new Uint8Array([1, 2]), 'utf8' as unknown as 'hex')).toThrow(
      /Unsupported output format/
    );
  });

  it('autoDecodeString decodes 0x-prefixed Base64 without misclassifying as hex and rejects garbage', () => {
    // Base64 payload starting with "0x" (bytes [0xd3, 0x14, 0x7b])
    const sample = new Uint8Array([0xd3, 0x14, 0x7b, 0x01, 0x02, 0x03]);
    const b64 = bytesToBase64(sample);
    expect(b64.startsWith('0x')).toBe(true);
    expect(autoDecodeString(b64)).toEqual(sample);
    expect(autoDecodeString('0x48656c6c6f')).toEqual(hexToBytes('48656c6c6f'));
    expect(() => autoDecodeString('not-valid-hex-or-base64!!!')).toThrow(/Invalid encoded string/);
  });

  it('getRandomBytes fallback uses 256-bit multi-source mixing and preserves RangeError', () => {
    const savedCrypto = globalThis.crypto;
    Reflect.deleteProperty(globalThis, 'crypto');
    try {
      configureRNG('allow');
      const a = getRandomBytes(32);
      const b = getRandomBytes(32);
      expect(a).toHaveLength(32);
      expect(b).toHaveLength(32);
      expect(bytesToHex(a)).not.toBe(bytesToHex(b));
    } finally {
      if (savedCrypto !== undefined) {
        Object.defineProperty(globalThis, 'crypto', {
          value: savedCrypto,
          configurable: true,
          writable: true,
        });
      }
    }
    expect(() => getRandomBytes(Number.MAX_SAFE_INTEGER)).toThrow(RangeError);
  });

  it('asn1ToXml rejects non-zero-length NULL and signatureToXml handles 64-byte 0x30 raw signatures', () => {
    expect(() => asn1ToXml(new Uint8Array([0x05, 0x01, 0x00]))).toThrow(/NULL must have zero length/);
    const rawStartingWith30 = new Uint8Array(64).fill(0x11);
    rawStartingWith30[0] = 0x30;
    const xml = signatureToXml(rawStartingWith30, { signatureFormat: 'auto' });
    expect(xml).toContain(`<r>${bytesToHex(rawStartingWith30.subarray(0, 32))}</r>`);
  });

  it('sm2Verify auto mode accepts 64-byte canonical DER signatures and decryptAsn1 rejects empty C2', () => {
    const kp = sm2GenerateKeyPair();
    const rawHex = sm2Sign(kp.privateKey, 'auto-der-64-test');
    expect(sm2Verify(kp.publicKey, 'auto-der-64-test', rawHex, { signatureFormat: 'auto' })).toBe(true);

    // 29-byte r and 29-byte s (with MSB < 0x80) encode to 2 + (2+29) + (2+29) = 64-byte canonical DER
    const r29 = '01'.repeat(29);
    const s29 = '02'.repeat(29);
    const der64 = encodeSignature(r29, s29);
    expect(der64.length).toBe(64);
    expect(der64[0]).toBe(0x30);
    // Verify parses canonical 64-byte DER cleanly and returns false mathematically without throwing
    expect(sm2Verify(kp.publicKey, 'auto-der-64-test', der64, { signatureFormat: 'auto' })).toBe(false);

    // Empty C2 in ASN.1 SM2Cipher: SEQUENCE { INTEGER 1, INTEGER 1, OCTET STRING(32), OCTET STRING(0) }
    const emptyC2Asn1 = new Uint8Array([
      0x30, 42,
      0x02, 0x01, 0x01,
      0x02, 0x01, 0x01,
      0x04, 32, ...new Uint8Array(32).fill(0xaa),
      0x04, 0x00,
    ]);
    expect(() => sm2DecryptBytes(kp.privateKey, emptyC2Asn1)).toThrow(/C2 must not be empty/);
  });

  it('SM2 class validates curveParams and publicKey eagerly and auto-derives publicKey from privateKey', () => {
    const kp = sm2GenerateKeyPair();
    const fromPrivCtor = new SM2({ privateKey: kp.privateKey });
    expect(fromPrivCtor.getPublicKey()).toBe(kp.publicKey);
    expect(() => new SM2({ publicKey: '04' + '00'.repeat(64) })).toThrow();
    expect(() => new SM2(kp, { p: '1234' })).toThrow(/Custom SM2 curve parameters are not supported/);
    const validInstance = new SM2(kp);
    expect(() => validInstance.setCurveParams({ a: 'deadbeef' })).toThrow(
      /Custom SM2 curve parameters are not supported/
    );
  });

  it('SM4 rejects null encryptedData, invalid AAD runtime objects, and decodes 0x Base64 ciphertext', () => {
    const key = '0123456789abcdeffedcba9876543210';
    const iv16 = '000102030405060708090a0b0c0d0e0f';
    const iv12 = '000102030405060708090a0b';

    expect(() => sm4Decrypt(key, null as unknown as string, { mode: CipherMode.CBC, iv: iv16 })).toThrow();
    expect(() =>
      sm4Encrypt(key, 'msg', {
        mode: CipherMode.GCM,
        iv: iv12,
        aad: { bad: true } as unknown as string,
      })
    ).toThrow(/Invalid AAD/);

    const encrypted = sm4Encrypt(key, 'base64-roundtrip', {
      mode: CipherMode.GCM,
      iv: iv12,
      outputFormat: OutputFormat.BASE64,
    });
    expect(sm4Decrypt(key, encrypted, { mode: CipherMode.GCM, iv: iv12 })).toBe('base64-roundtrip');
  });
});
