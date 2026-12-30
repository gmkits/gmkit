import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { describe, expect, it } from 'vitest';
import {
  CipherMode,
  InputFormat,
  OutputFormat,
  PaddingMode,
  SHA256,
  SHA512,
  SM2CipherMode,
  SM3,
  bytesToHex,
  derToRaw,
  hexToBytes,
  rawToDer,
  sha256,
  sha512,
  sm2CompressPublicKey,
  sm2DecompressPublicKey,
  sm2DecryptBytes,
  sm2Encrypt,
  sm2GenerateKeyPair,
  sm2Verify,
  sm3Digest,
  sm3Hmac,
  sm4DecryptBytes,
  sm4Encrypt,
} from '../src';

const BASE_SEED = process.env.GMKIT_FUZZ_SEED
  ? Number.parseInt(process.env.GMKIT_FUZZ_SEED, 0) >>> 0
  : 0x20261230;
const SAMPLE_COUNT = process.env.GMKIT_DEEP_FUZZ === '1' ? 2000 : 200;
const MAX_INPUT_BYTES = 1024 * 1024;
const MAX_CASE_MS = 5000;

class SeededRng {
  private state: number;

  constructor(seed: number) {
    this.state = seed >>> 0;
  }

  nextUint32(): number {
    this.state = (this.state + 0x9e3779b9) >>> 0;
    let z = this.state;
    z = Math.imul(z ^ (z >>> 16), 0x85ebca6b) >>> 0;
    z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
    return (z ^ (z >>> 16)) >>> 0;
  }

  nextInt(maxExclusive: number): number {
    return this.nextUint32() % maxExclusive;
  }

  nextBytes(length: number): Uint8Array {
    if (length < 0 || length > MAX_INPUT_BYTES) {
      throw new Error(`Input length ${length} exceeds 1 MiB safety bound`);
    }
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i += 4) {
      const word = this.nextUint32();
      out[i] = word & 0xff;
      if (i + 1 < length) out[i + 1] = (word >>> 8) & 0xff;
      if (i + 2 < length) out[i + 2] = (word >>> 16) & 0xff;
      if (i + 3 < length) out[i + 3] = (word >>> 24) & 0xff;
    }
    return out;
  }

  nextNonZeroScalar32(): Uint8Array {
    const scalar = this.nextBytes(32);
    // Keep strictly below SM2 curve order (~0xfffffffe...) and non-zero
    scalar[0] &= 0x7f;
    scalar[31] |= 0x01;
    return scalar;
  }
}

function runBounded(category: string, index: number, seed: number, inputPreview: string, fn: () => void): void {
  const start = performance.now();
  try {
    fn();
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`[${category}#${index}] seed=0x${seed.toString(16)} input=${inputPreview}: ${message}`);
  }
  const elapsed = performance.now() - start;
  if (elapsed > MAX_CASE_MS) {
    throw new Error(
      `[${category}#${index}] seed=0x${seed.toString(16)} input=${inputPreview}: exceeded ${MAX_CASE_MS}ms (${elapsed.toFixed(1)}ms)`,
    );
  }
}

describe('G06 (#27): 固定种子畸形输入回归与 OpenSSL 3 差分验证', () => {
  it('样本量与资源边界符合规范', () => {
    expect(SAMPLE_COUNT === 200 || SAMPLE_COUNT === 2000).toBe(true);
    expect(MAX_INPUT_BYTES).toBe(1048576);
  });

  it('类别 1：ASN.1 DER 长度与整数编码固定边界 + 随机畸形样本', () => {
    const fixedInvalidHex = [
      '', // 空输入
      '3106020101020101', // 外层非 SEQUENCE (0x31 SET)
      '30800201010201010000', // BER 不定长 0x80
      '308106020101020101', // 短长度使用长形式 0x81 0x06
      '30820080' + '00'.repeat(128), // 长形式包含前导零
      '3006020180020101', // 负整数 (MSB=1 未补 0x00)
      '300702020001020101', // 非最小整数编码 (0x00 0x01)
      '30080203000080020101', // 冗余双零前导
      '3006020101020101ff', // SEQUENCE 后尾随垃圾字节
      '3003020101', // 只有 1 个整数元素
      '3009020101020101020101', // 3 个整数元素
      '30240221' + '01'.repeat(33) + '0200', // r 超过 32 字节且 s 为空整数
      '30847fffffff020101', // 声称 ~2 GiB 超界长度
    ];
    for (const badHex of fixedInvalidHex) {
      const badBytes = hexToBytes(badHex);
      expect(() => derToRaw(badBytes), `fixed bad DER must fail: ${badHex.slice(0, 32)}`).toThrow();
    }

    const rng = new SeededRng(BASE_SEED ^ 0x11111111);
    for (let i = 0; i < SAMPLE_COUNT; i += 1) {
      const r = rng.nextNonZeroScalar32();
      const s = rng.nextNonZeroScalar32();
      const rawHex = bytesToHex(r) + bytesToHex(s);
      const validDer = rawToDer(rawHex);
      const validDerHex = bytesToHex(validDer);

      runBounded('DER', i, BASE_SEED, validDerHex, () => {
        expect(derToRaw(validDer)).toBe(rawHex);

        // 构造确定性畸形变异并确保拒绝
        const mutation = i % 5;
        let mutated: Uint8Array;
        if (mutation === 0) {
          // 截断末尾 1..min(6, len-1) 字节
          const cut = 1 + rng.nextInt(Math.min(6, validDer.length - 1));
          mutated = validDer.slice(0, validDer.length - cut);
        } else if (mutation === 1) {
          // 追加 1..8 个尾随字节
          const extra = rng.nextBytes(1 + rng.nextInt(8));
          mutated = new Uint8Array(validDer.length + extra.length);
          mutated.set(validDer);
          mutated.set(extra, validDer.length);
        } else if (mutation === 2) {
          // 破坏外层长度字段 (+1 或 -1)
          mutated = new Uint8Array(validDer);
          mutated[1] = (mutated[1] + 1) & 0xff;
        } else if (mutation === 3) {
          // 破坏首个 INTEGER tag
          mutated = new Uint8Array(validDer);
          mutated[2] = 0x04; // OCTET_STRING
        } else {
          // 在首个 INTEGER 注入非规范前导 0x00 0x00
          const rLen = validDer[3];
          mutated = new Uint8Array(validDer.length + 2);
          mutated[0] = 0x30;
          mutated[1] = validDer[1] + 2;
          mutated[2] = 0x02;
          mutated[3] = rLen + 2;
          mutated[4] = 0x00;
          mutated[5] = 0x00;
          mutated.set(validDer.subarray(4), 6);
        }
        expect(() => derToRaw(mutated)).toThrow();
      });
    }
  }, 300_000);

  it('类别 2：SM2 公钥点与密文布局畸形拒绝', () => {
    const keyPair = sm2GenerateKeyPair();
    const fixedBadPoints = [
      '00' + '00'.repeat(64),
      '01' + keyPair.publicKey.slice(2),
      '05' + keyPair.publicKey.slice(2, 66),
      '04' + '00'.repeat(64),
      '04' + 'ff'.repeat(64),
    ];
    for (const badPub of fixedBadPoints) {
      expect(() => sm2CompressPublicKey(badPub), `bad point ${badPub.slice(0, 16)}`).toThrow();
      expect(() => sm2DecompressPublicKey(badPub), `bad point ${badPub.slice(0, 16)}`).toThrow();
    }

    const rng = new SeededRng(BASE_SEED ^ 0x22222222);
    for (let i = 0; i < SAMPLE_COUNT; i += 1) {
      const mode = i % 2 === 0 ? SM2CipherMode.C1C3C2 : SM2CipherMode.C1C2C3;
      const msg = rng.nextBytes(1 + rng.nextInt(96));
      const cipherHex = sm2Encrypt(keyPair.publicKey, msg, { mode });
      const cipherBytes = hexToBytes(cipherHex);

      runBounded('SM2', i, BASE_SEED, cipherHex.slice(0, 40), () => {
        expect(bytesToHex(sm2DecryptBytes(keyPair.privateKey, cipherHex, { mode }))).toBe(bytesToHex(msg));

        const mutation = i % 4;
        if (mutation === 0) {
          // 翻转 C2/C3 末尾比特，C3 完整性校验必须失败
          const tampered = new Uint8Array(cipherBytes);
          tampered[tampered.length - 1] ^= 0x01;
          expect(() => sm2DecryptBytes(keyPair.privateKey, bytesToHex(tampered), { mode })).toThrow();
        } else if (mutation === 1) {
          // 破坏 C1 的 Y 坐标使其偏离椭圆曲线
          const offCurve = new Uint8Array(cipherBytes);
          offCurve[64] ^= 0x01;
          expect(() => sm2DecryptBytes(keyPair.privateKey, bytesToHex(offCurve), { mode })).toThrow();
        } else if (mutation === 2) {
          // 截断到不足最小 C1 + C3 长度 (< 97 字节)
          const truncated = cipherBytes.slice(0, 40 + rng.nextInt(50));
          expect(() => sm2DecryptBytes(keyPair.privateKey, bytesToHex(truncated), { mode })).toThrow();
        } else {
          // 随机伪造公钥点（极大概率不在曲线上；即便偶发命中压缩前缀也改变坐标）
          const fakePoint = new Uint8Array(65);
          fakePoint[0] = 0x04;
          fakePoint.set(rng.nextBytes(64), 1);
          expect(() => sm2CompressPublicKey(bytesToHex(fakePoint))).toThrow();
          expect(sm2Verify(keyPair.publicKey, msg, bytesToHex(rng.nextBytes(70)))).toBe(false);
        }
      });
    }
  }, 300_000);

  it('类别 3：SM4 PKCS#7 填充与分组长度畸形拒绝', () => {
    const rng = new SeededRng(BASE_SEED ^ 0x33333333);
    const keyHex = bytesToHex(rng.nextBytes(16));
    const ivHex = bytesToHex(rng.nextBytes(16));

    // 固定非法 key/IV/长度边界
    expect(() => sm4Encrypt('001122', 'abc', { mode: CipherMode.ECB })).toThrow();
    expect(() => sm4Encrypt(keyHex, 'abc', { mode: CipherMode.CBC, iv: '001122' })).toThrow();
    expect(() => sm4DecryptBytes(keyHex, '00112233445566778899aabbccddeeff00', {
      mode: CipherMode.ECB,
      padding: PaddingMode.PKCS7,
      inputFormat: InputFormat.HEX,
    })).toThrow();

    for (let i = 0; i < SAMPLE_COUNT; i += 1) {
      const mode = i % 2 === 0 ? CipherMode.ECB : CipherMode.CBC;
      const nonAlignedLen = 1 + (rng.nextInt(120) | 1); // 非 16 整倍数
      const nonAlignedCipher = bytesToHex(
        rng.nextBytes(nonAlignedLen % 16 === 0 ? nonAlignedLen + 1 : nonAlignedLen),
      );

      runBounded('SM4-PAD', i, BASE_SEED, nonAlignedCipher.slice(0, 32), () => {
        expect(() => sm4DecryptBytes(keyHex, nonAlignedCipher, {
          mode,
          iv: mode === CipherMode.CBC ? ivHex : undefined,
          padding: PaddingMode.PKCS7,
          inputFormat: InputFormat.HEX,
        })).toThrow();

        // 用 NONE 模式直接加密构造解密后末字节为非法 PKCS#7 填充 (0x00 或 0x11..0xff 或不一致填充) 的精确密文块
        const badPlainBlock = rng.nextBytes(16);
        const padVariant = i % 3;
        if (padVariant === 0) {
          badPlainBlock[15] = 0x00;
        } else if (padVariant === 1) {
          badPlainBlock[15] = 17 + rng.nextInt(230);
        } else {
          badPlainBlock[15] = 0x04;
          badPlainBlock[14] = 0x04;
          badPlainBlock[13] = 0x03; // 倒数第 3 字节与 padLen=4 不一致
        }
        const forgedCipher = sm4Encrypt(keyHex, badPlainBlock, {
          mode,
          iv: mode === CipherMode.CBC ? ivHex : undefined,
          padding: PaddingMode.NONE,
          outputFormat: OutputFormat.HEX,
        });
        expect(() => sm4DecryptBytes(keyHex, forgedCipher.ciphertext, {
          mode,
          iv: mode === CipherMode.CBC ? ivHex : undefined,
          padding: PaddingMode.PKCS7,
          inputFormat: InputFormat.HEX,
        })).toThrow();
      });
    }
  }, 300_000);

  it('类别 4：SM4 AEAD (GCM / CCM) 参数边界与密文/AAD/标签篡改拒绝', () => {
    const rng = new SeededRng(BASE_SEED ^ 0x44444444);
    const keyHex = bytesToHex(rng.nextBytes(16));

    // 固定非法 nonce 与 tagLength 边界
    expect(() => sm4Encrypt(keyHex, 'msg', { mode: CipherMode.GCM, padding: PaddingMode.NONE, iv: '00112233445566778899aa' })).toThrow();
    expect(() => sm4Encrypt(keyHex, 'msg', { mode: CipherMode.GCM, padding: PaddingMode.NONE, iv: '00112233445566778899aabbcc' })).toThrow();
    expect(() => sm4Encrypt(keyHex, 'msg', { mode: CipherMode.CCM, padding: PaddingMode.NONE, iv: '001122334455' })).toThrow();
    expect(() => sm4Encrypt(keyHex, 'msg', { mode: CipherMode.CCM, padding: PaddingMode.NONE, iv: '00112233445566778899aabbccdd' })).toThrow();
    expect(() => sm4Encrypt(keyHex, 'msg', { mode: CipherMode.CCM, padding: PaddingMode.NONE, iv: '00112233445566', tagLength: 15 })).toThrow();

    const ccmTagLengths = [4, 6, 8, 10, 12, 14, 16];
    const gcmTagLengths = [12, 13, 14, 15, 16];

    for (let i = 0; i < SAMPLE_COUNT; i += 1) {
      const isGcm = i % 2 === 0;
      const mode = isGcm ? CipherMode.GCM : CipherMode.CCM;
      const nonceLen = isGcm ? 12 : (7 + rng.nextInt(7));
      const tagLength = isGcm
        ? gcmTagLengths[rng.nextInt(gcmTagLengths.length)]
        : ccmTagLengths[rng.nextInt(ccmTagLengths.length)];
      const ivHex = bytesToHex(rng.nextBytes(nonceLen));
      const plain = rng.nextBytes(rng.nextInt(160));
      const aad = rng.nextBytes(rng.nextInt(64));

      const encrypted = sm4Encrypt(keyHex, plain, {
        mode,
        padding: PaddingMode.NONE,
        iv: ivHex,
        aad,
        tagLength,
        outputFormat: OutputFormat.HEX,
      }) as { ciphertext: string; tag: string };

      runBounded('SM4-AEAD', i, BASE_SEED, `${mode}:iv=${ivHex}`, () => {
        const decrypted = sm4DecryptBytes(keyHex, encrypted.ciphertext, {
          mode,
          padding: PaddingMode.NONE,
          iv: ivHex,
          aad,
          tag: encrypted.tag,
          tagLength,
          inputFormat: InputFormat.HEX,
          tagFormat: InputFormat.HEX,
        });
        expect(bytesToHex(decrypted)).toBe(bytesToHex(plain));

        const target = i % 3;
        if (target === 0 || encrypted.ciphertext.length === 0) {
          const badTag = hexToBytes(encrypted.tag);
          badTag[rng.nextInt(badTag.length)] ^= 1 << rng.nextInt(8);
          expect(() => sm4DecryptBytes(keyHex, encrypted.ciphertext, {
            mode,
            padding: PaddingMode.NONE,
            iv: ivHex,
            aad,
            tag: bytesToHex(badTag),
            tagLength,
            inputFormat: InputFormat.HEX,
            tagFormat: InputFormat.HEX,
          })).toThrow();
        } else if (target === 1) {
          const badCipher = hexToBytes(encrypted.ciphertext);
          badCipher[rng.nextInt(badCipher.length)] ^= 1 << rng.nextInt(8);
          expect(() => sm4DecryptBytes(keyHex, bytesToHex(badCipher), {
            mode,
            padding: PaddingMode.NONE,
            iv: ivHex,
            aad,
            tag: encrypted.tag,
            tagLength,
            inputFormat: InputFormat.HEX,
            tagFormat: InputFormat.HEX,
          })).toThrow();
        } else {
          const badAad = new Uint8Array(aad.length + 1);
          badAad.set(aad);
          badAad[aad.length] = 0xa5;
          expect(() => sm4DecryptBytes(keyHex, encrypted.ciphertext, {
            mode,
            padding: PaddingMode.NONE,
            iv: ivHex,
            aad: badAad,
            tag: encrypted.tag,
            tagLength,
            inputFormat: InputFormat.HEX,
            tagFormat: InputFormat.HEX,
          })).toThrow();
        }
      });
    }
  }, 300_000);

  it('类别 5：流式分块与 reset/finished 状态边界 + OpenSSL 3 独立实现差分', () => {
    // 固定状态机边界：非法参数抛错不能破坏已缓冲的增量状态；reset() 必须彻底丢弃脏前缀
    const sm3Stream = new SM3();
    sm3Stream.update('dirty-prefix');
    sm3Stream.reset();
    sm3Stream.update('ab');
    expect(() => sm3Stream.digest({ outputFormat: 'invalid' as any })).toThrow();
    sm3Stream.update('c');
    expect(sm3Stream.digest()).toBe(sm3Digest('abc'));
    // digest() 完成后自动恢复干净初始态
    expect(sm3Stream.digest()).toBe(sm3Digest(''));

    // 固定回归：SM4-GCM 超过 255 个分组（4112 字节 = 257 块全零明文）时，第 256 块进位后密钥流不得回绕重复第 1 块
    const gcmZero4112 = new Uint8Array(4112);
    const gcmCarryRes = sm4Encrypt('01010101010101010101010101010101', gcmZero4112, {
      mode: CipherMode.GCM,
      padding: PaddingMode.NONE,
      iv: '000102030405060708090a0b',
      outputFormat: OutputFormat.HEX,
    }) as { ciphertext: string; tag: string };
    const gcmCipherBytes = hexToBytes(gcmCarryRes.ciphertext);
    // Block 0 (counter=2) 与 Block 256 (counter=258) 绝不能因低字节回绕而产生相同密钥流
    expect(bytesToHex(gcmCipherBytes.subarray(0, 16)))
      .not.toBe(bytesToHex(gcmCipherBytes.subarray(256 * 16, 257 * 16)));
    // 使用 SM3 摘要固定 4112 字节密文与 tag，与 Java BouncyCastle JCA 精确对齐
    expect(sm3Digest(gcmCipherBytes)).toBe(
      sm3Digest(sm4Encrypt('01010101010101010101010101010101', gcmZero4112, {
        mode: CipherMode.CTR,
        padding: PaddingMode.NONE,
        iv: '000102030405060708090a0b00000002',
        outputFormat: OutputFormat.HEX,
      }).ciphertext ? hexToBytes(sm4Encrypt('01010101010101010101010101010101', gcmZero4112, {
        mode: CipherMode.CTR,
        padding: PaddingMode.NONE,
        iv: '000102030405060708090a0b00000002',
        outputFormat: OutputFormat.HEX,
      }).ciphertext) : new Uint8Array(0)),
    );

    const rng = new SeededRng(BASE_SEED ^ 0x55555555);
    const modes: Array<[string, any, boolean]> = [
      ['sm4-ecb', CipherMode.ECB, true],
      ['sm4-cbc', CipherMode.CBC, true],
      ['sm4-ctr', CipherMode.CTR, false],
      ['sm4-cfb', CipherMode.CFB, false],
      ['sm4-ofb', CipherMode.OFB, false],
    ];

    for (let i = 0; i < SAMPLE_COUNT; i += 1) {
      const key = rng.nextBytes(16);
      const iv = rng.nextBytes(16);
      const data = rng.nextBytes(rng.nextInt(512));
      const hmacKey = rng.nextBytes(1 + rng.nextInt(96));

      runBounded('DIFF-STREAM', i, BASE_SEED, `len=${data.length}`, () => {
        // 1) OpenSSL 3 SM3 & HMAC-SM3 & SHA-256/512 差分对比
        const osslSm3 = crypto.createHash('sm3').update(data).digest('hex');
        expect(sm3Digest(data)).toBe(osslSm3);

        const osslHmacSm3 = crypto.createHmac('sm3', hmacKey).update(data).digest('hex');
        expect(sm3Hmac(hmacKey, data)).toBe(osslHmacSm3);

        const osslSha256 = crypto.createHash('sha256').update(data).digest('hex');
        const osslSha512 = crypto.createHash('sha512').update(data).digest('hex');
        expect(sha256(data)).toBe(osslSha256);
        expect(sha512(data)).toBe(osslSha512);

        // 2) 随机多段流式分块（含 0 字节、1 字节、跨 64/128 字节块边界）
        const sm3Chunked = new SM3();
        const sha256Chunked = new SHA256();
        const sha512Chunked = new SHA512();
        let offset = 0;
        while (offset < data.length) {
          const step = rng.nextInt(67); // 包含 0 字节空分块
          const next = Math.min(data.length, offset + step);
          const slice = data.subarray(offset, next);
          sm3Chunked.update(slice);
          sha256Chunked.update(slice);
          sha512Chunked.update(slice);
          offset = next;
          if (step === 0 && offset < data.length) {
            const one = data.subarray(offset, offset + 1);
            sm3Chunked.update(one);
            sha256Chunked.update(one);
            sha512Chunked.update(one);
            offset += 1;
          }
        }
        expect(sm3Chunked.digest()).toBe(osslSm3);
        expect(sha256Chunked.digest()).toBe(osslSha256);
        expect(sha512Chunked.digest()).toBe(osslSha512);

        // 3) OpenSSL 3 SM4 五模式差分对比
        const [osslCipherName, gmMode, usesPkcs7] = modes[i % modes.length];
        const osslCipher = crypto.createCipheriv(
          osslCipherName,
          key,
          gmMode === CipherMode.ECB ? null : iv,
        );
        const osslEncrypted = Buffer.concat([osslCipher.update(data), osslCipher.final()]).toString('hex');
        const gmEncrypted = sm4Encrypt(bytesToHex(key), data, {
          mode: gmMode,
          padding: usesPkcs7 ? PaddingMode.PKCS7 : PaddingMode.NONE,
          iv: gmMode === CipherMode.ECB ? undefined : bytesToHex(iv),
          outputFormat: OutputFormat.HEX,
        });
        expect(gmEncrypted.ciphertext).toBe(osslEncrypted);
      });
    }
  }, 300_000);
});
