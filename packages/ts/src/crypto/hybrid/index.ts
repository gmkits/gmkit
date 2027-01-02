/**
 * 抗 ECC 风险双保险混合 KEM 与 `GMH1` 混合加密信封模块（Bytes-First 稳定契约）。
 *
 * 包含两组混合 KEM：
 * - `SM2-MLKEM768`：国密 `sm2p256v1` 临时-静态 ECDH + NIST FIPS 203 `ML-KEM-768`，经 `HKDF-SM3` 绑定转录导出 32B 共享密钥。
 * - `X25519-MLKEM768`：RFC 7748 `X25519` + `ML-KEM-768`，经 `HKDF-SHA256` 绑定转录导出 32B 共享密钥。
 *
 * 以及 `GMH1` 二进制混合加密信封（`hybridSeal` / `hybridOpen` 及 WebCrypto 优先的 `hybridSealAsync` / `hybridOpenAsync`），
 * 只要经典椭圆曲线与格密码 `ML-KEM-768` 其中任意一者未被攻破，密文机密性即保持成立。
 */

import {
  bytesToHex,
  getRandomBytes,
  isBytes,
  stringToBytes,
  toNativeBytes,
  uint32ToBytes4BE,
} from '../../core/utils';
import { CipherMode, PaddingMode } from '../../types/constants';
import {
  AEAD_NONCE_LENGTH,
  AEAD_TAG_LENGTH,
  aes256GcmOpen,
  aes256GcmOpenAsync,
  aes256GcmSeal,
  aes256GcmSealAsync,
  XCHACHA20_NONCE_LENGTH,
  xchacha20Poly1305Open,
  xchacha20Poly1305Seal,
} from '../aead';
import { hkdf, hkdfAsync } from '../kdf';
import {
  type ByteKeyPair,
  type KemEncapsulation,
  ML_KEM_768_SIZES,
  mlKem768Decapsulate,
  mlKem768Encapsulate,
  mlKem768EncapsulateAsync,
  mlKem768Keygen,
  X25519_KEY_LENGTH,
  x25519Keygen,
  x25519PublicFromPrivate,
  x25519SharedSecret,
  x25519SharedSecretAsync,
} from '../pqc';
import { hexToBigInt, sm2 as sm2Curve, SM2_CURVE_PARAMS } from '../sm2/curve';
import { decryptBytes as sm4DecryptBytes, encryptBytes as sm4EncryptBytes } from '../sm4';

/** 混合加密信封（`GMH1`）支持的算法套件名称。 */
export type HybridSealSuite =
  | 'SM2-MLKEM768-AES256GCM'
  | 'SM2-MLKEM768-SM4GCM'
  | 'X25519-MLKEM768-AES256GCM'
  | 'X25519-MLKEM768-XCHACHA20POLY1305';

/** 混合加密信封 `hybridSeal` 可选参数。 */
export interface HybridSealOptions {
  /** 算法套件（默认 `'SM2-MLKEM768-AES256GCM'`）。 */
  suite?: HybridSealSuite;
  /** 可选业务附加认证数据（与信封头部及 KEM 密文共同绑定进 AEAD Tag）。 */
  aad?: Uint8Array;
}

/** 混合加密信封确定性测试种子（供跨语言互操作向量固定输出使用）。 */
export interface HybridKemDeterministicSeed {
  /** 经典分量 32 字节临时私钥种子（SM2 标量或 X25519 私钥）。 */
  classicalSeed: Uint8Array;
  /** ML-KEM-768 密钥生成 64 字节种子或封装 32 字节种子。 */
  mlKemSeed: Uint8Array;
}

/** `SM2-MLKEM768` 标准尺寸常量（字节）。 */
export const SM2_MLKEM768_SIZES = {
  /** 组合公钥字节数（1249 = 65 + 1184）。 */
  publicKey: 65 + ML_KEM_768_SIZES.publicKey,   // 1249
  /** 组合私钥字节数（2432 = 32 + 2400）。 */
  secretKey: 32 + ML_KEM_768_SIZES.secretKey,   // 2432
  /** 组合封装密文字节数（1153 = 65 + 1088）。 */
  ciphertext: 65 + ML_KEM_768_SIZES.ciphertext, // 1153
  /** 派生共享密钥字节数（32）。 */
  sharedSecret: 32,
} as const;

/** `X25519-MLKEM768` 标准尺寸常量（字节）。 */
export const X25519_MLKEM768_SIZES = {
  /** 组合公钥字节数（1216 = 32 + 1184）。 */
  publicKey: X25519_KEY_LENGTH + ML_KEM_768_SIZES.publicKey,   // 1216
  /** 组合私钥字节数（2432 = 32 + 2400）。 */
  secretKey: X25519_KEY_LENGTH + ML_KEM_768_SIZES.secretKey,   // 2432
  /** 组合封装密文字节数（1120 = 32 + 1088）。 */
  ciphertext: X25519_KEY_LENGTH + ML_KEM_768_SIZES.ciphertext, // 1120
  /** 派生共享密钥字节数（32）。 */
  sharedSecret: 32,
} as const;

const GMH1_MAGIC = new Uint8Array([0x47, 0x4d, 0x48, 0x31]); // "GMH1"
const SM2_ORDER_N = hexToBigInt(SM2_CURVE_PARAMS.n);
const INFO_X25519_KEM = stringToBytes('gmkit-hybrid-kem-v1:X25519-MLKEM768');
const INFO_SM2_KEM = stringToBytes('gmkit-hybrid-kem-v1:SM2-MLKEM768');
const INFO_SEAL_PREFIX = stringToBytes('gmkit-hybrid-seal-v1');

interface SuiteSpec {
  id: number;
  name: HybridSealSuite;
  kem: 'sm2-mlkem768' | 'x25519-mlkem768';
  kdfHash: 'sm3' | 'sha256';
  kemCtLength: number;
  nonceLength: number;
  keyLength: number;
  aead: 'aes-256-gcm' | 'sm4-gcm' | 'xchacha20-poly1305';
}

const SUITE_BY_NAME: Record<HybridSealSuite, SuiteSpec> = {
  'SM2-MLKEM768-AES256GCM': {
    id: 0x01,
    name: 'SM2-MLKEM768-AES256GCM',
    kem: 'sm2-mlkem768',
    kdfHash: 'sm3',
    kemCtLength: SM2_MLKEM768_SIZES.ciphertext,
    nonceLength: AEAD_NONCE_LENGTH,
    keyLength: 32,
    aead: 'aes-256-gcm',
  },
  'SM2-MLKEM768-SM4GCM': {
    id: 0x02,
    name: 'SM2-MLKEM768-SM4GCM',
    kem: 'sm2-mlkem768',
    kdfHash: 'sm3',
    kemCtLength: SM2_MLKEM768_SIZES.ciphertext,
    nonceLength: AEAD_NONCE_LENGTH,
    keyLength: 16,
    aead: 'sm4-gcm',
  },
  'X25519-MLKEM768-AES256GCM': {
    id: 0x03,
    name: 'X25519-MLKEM768-AES256GCM',
    kem: 'x25519-mlkem768',
    kdfHash: 'sha256',
    kemCtLength: X25519_MLKEM768_SIZES.ciphertext,
    nonceLength: AEAD_NONCE_LENGTH,
    keyLength: 32,
    aead: 'aes-256-gcm',
  },
  'X25519-MLKEM768-XCHACHA20POLY1305': {
    id: 0x04,
    name: 'X25519-MLKEM768-XCHACHA20POLY1305',
    kem: 'x25519-mlkem768',
    kdfHash: 'sha256',
    kemCtLength: X25519_MLKEM768_SIZES.ciphertext,
    nonceLength: XCHACHA20_NONCE_LENGTH,
    keyLength: 32,
    aead: 'xchacha20-poly1305',
  },
};

const SUITE_BY_ID = new Map<number, SuiteSpec>(
  Object.values(SUITE_BY_NAME).map((spec) => [spec.id, spec]),
);

function ensureBytes(value: unknown, label: string): Uint8Array {
  if (!isBytes(value)) {
    throw new Error(`Invalid ${label}: expected Uint8Array`);
  }
  return toNativeBytes(value);
}

function ensureExactLength(value: Uint8Array, expected: number, label: string): Uint8Array {
  const native = ensureBytes(value, label);
  if (native.length !== expected) {
    throw new Error(`Invalid ${label} length: expected ${expected} bytes, received ${native.length}`);
  }
  return native;
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const arr of arrays) total += arr.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

function parseSm2Scalar(secretBytes: Uint8Array, label: string): bigint {
  const nativeSecret = ensureExactLength(secretBytes, 32, label);
  const scalar = hexToBigInt(bytesToHex(nativeSecret));
  if (scalar <= 0n || scalar >= SM2_ORDER_N) {
    throw new Error(`Invalid ${label}: scalar must be in [1, n - 1]`);
  }
  return scalar;
}

function generateSm2PrivateScalarBytes(seed?: Uint8Array): Uint8Array {
  if (seed !== undefined) {
    const nativeSeed = ensureExactLength(seed, 32, 'SM2 scalar seed');
    parseSm2Scalar(nativeSeed, 'SM2 scalar seed');
    return new Uint8Array(nativeSeed);
  }
  for (let attempt = 0; attempt < 16; attempt++) {
    const candidate = getRandomBytes(32);
    const k = hexToBigInt(bytesToHex(candidate));
    if (k >= 1n && k < SM2_ORDER_N) {
      return candidate;
    }
  }
  throw new Error('Failed to sample valid SM2 scalar from RNG');
}

function parseSm2UncompressedPoint(pointBytes: Uint8Array, label: string) {
  const nativePoint = ensureExactLength(pointBytes, 65, label);
  if (nativePoint[0] !== 0x04) {
    throw new Error(`Invalid ${label}: expected uncompressed point starting with 0x04`);
  }
  const point = sm2Curve.Point.fromHex(bytesToHex(nativePoint));
  point.assertValidity();
  if (point.equals(sm2Curve.Point.ZERO)) {
    throw new Error(`Invalid ${label}: point at infinity`);
  }
  return point;
}

function sm2PublicFromPrivateBytes(secretBytes: Uint8Array): Uint8Array {
  const d = parseSm2Scalar(secretBytes, 'SM2 secretKey');
  return sm2Curve.Point.BASE.multiply(d).toBytes(false);
}

function sm2EcdhSharedXY(scalarBytes: Uint8Array, peerPubBytes: Uint8Array, label: string): Uint8Array {
  const k = parseSm2Scalar(scalarBytes, `${label} scalar`);
  const peerPoint = parseSm2UncompressedPoint(peerPubBytes, `${label} publicKey`);
  const sharedPoint = peerPoint.multiply(k);
  if (sharedPoint.equals(sm2Curve.Point.ZERO)) {
    throw new Error(`Invalid ${label}: ECDH produced point at infinity`);
  }
  // 非压缩点 `0x04 || X(32B) || Y(32B)` 去掉首字节即为 64 字节 `X || Y`
  return sharedPoint.toBytes(false).slice(1);
}

// ============================================================================
// Hybrid KEM 1: X25519-MLKEM768
// ============================================================================

/**
 * 生成 `X25519-MLKEM768` 混合密钥对（公钥 1216 字节，私钥 2432 字节）。
 *
 * @param seed - 可选确定性种子 `{ classicalSeed (32B), mlKemSeed (64B) }`
 * @returns 组合后的混合密钥对
 * @throws 种子长度非法或随机源不可用时抛出错误
 */
export function x25519MlKem768Keygen(seed?: HybridKemDeterministicSeed): ByteKeyPair {
  const xKp = x25519Keygen(seed?.classicalSeed);
  const pqKp = mlKem768Keygen(seed?.mlKemSeed);
  return {
    publicKey: concatBytes(xKp.publicKey, pqKp.publicKey),
    secretKey: concatBytes(xKp.secretKey, pqKp.secretKey),
  };
}

/**
 * 使用 `X25519-MLKEM768` 公钥执行混合密钥封装（输出 1120 字节封装密文与 32 字节共享密钥）。
 *
 * @param publicKey - 1216 字节接收方混合公钥（`x25519_pk(32B) || mlkem768_pk(1184B)`）
 * @param seed - 可选确定性临时种子 `{ classicalSeed (32B), mlKemSeed (32B) }`
 * @returns `{ ciphertext (1120B), sharedSecret (32B) }`
 * @throws 公钥长度非法或对端 X25519 公钥为低阶点时抛出错误
 */
export function x25519MlKem768Encapsulate(
  publicKey: Uint8Array,
  seed?: HybridKemDeterministicSeed,
): KemEncapsulation {
  const nativePub = ensureExactLength(publicKey, X25519_MLKEM768_SIZES.publicKey, 'X25519-MLKEM768 publicKey');
  const peerXPub = nativePub.subarray(0, X25519_KEY_LENGTH);
  const peerPqPub = nativePub.subarray(X25519_KEY_LENGTH);

  const ephX = x25519Keygen(seed?.classicalSeed);
  const xSs = x25519SharedSecret(ephX.secretKey, peerXPub);
  const pqEnc = mlKem768Encapsulate(peerPqPub, seed?.mlKemSeed);

  const ikm = concatBytes(xSs, pqEnc.sharedSecret);
  const info = concatBytes(INFO_X25519_KEM, ephX.publicKey, peerXPub);
  const sharedSecret = hkdf('sha256', ikm, undefined, info, 32);

  return {
    ciphertext: concatBytes(ephX.publicKey, pqEnc.ciphertext),
    sharedSecret,
  };
}

/**
 * 使用 `X25519-MLKEM768` 私钥解封装 1120 字节混合密文，恢复 32 字节共享密钥。
 *
 * @param secretKey - 2432 字节接收方混合私钥（`x25519_sk(32B) || mlkem768_sk(2400B)`）
 * @param ciphertext - 1120 字节混合封装密文（`x25519_eph_pk(32B) || mlkem768_ct(1088B)`）
 * @returns 32 字节混合共享密钥
 * @throws 私钥/密文长度非法或 X25519 临时公钥为低阶点时抛出错误
 */
export function x25519MlKem768Decapsulate(secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  const nativeSecret = ensureExactLength(secretKey, X25519_MLKEM768_SIZES.secretKey, 'X25519-MLKEM768 secretKey');
  const nativeCt = ensureExactLength(ciphertext, X25519_MLKEM768_SIZES.ciphertext, 'X25519-MLKEM768 ciphertext');

  const xSk = nativeSecret.subarray(0, X25519_KEY_LENGTH);
  const pqSk = nativeSecret.subarray(X25519_KEY_LENGTH);
  const ephXPub = nativeCt.subarray(0, X25519_KEY_LENGTH);
  const pqCt = nativeCt.subarray(X25519_KEY_LENGTH);

  const ownXPub = x25519PublicFromPrivate(xSk);
  const xSs = x25519SharedSecret(xSk, ephXPub);
  const pqSs = mlKem768Decapsulate(pqSk, pqCt);

  const ikm = concatBytes(xSs, pqSs);
  const info = concatBytes(INFO_X25519_KEM, ephXPub, ownXPub);
  return hkdf('sha256', ikm, undefined, info, 32);
}

// ============================================================================
// Hybrid KEM 2: SM2-MLKEM768 (Guomi + Post-Quantum Dual Assurance)
// ============================================================================

/**
 * 生成 `SM2-MLKEM768` 国密+后量子混合密钥对（公钥 1249 字节，私钥 2432 字节）。
 *
 * @param seed - 可选确定性种子 `{ classicalSeed (32B), mlKemSeed (64B) }`
 * @returns 组合后的混合密钥对
 * @throws 种子超出曲线阶范围、长度非法或随机源不可用时抛出错误
 */
export function sm2MlKem768Keygen(seed?: HybridKemDeterministicSeed): ByteKeyPair {
  const sm2Sk = generateSm2PrivateScalarBytes(seed?.classicalSeed);
  const sm2Pk = sm2PublicFromPrivateBytes(sm2Sk);
  const pqKp = mlKem768Keygen(seed?.mlKemSeed);
  return {
    publicKey: concatBytes(sm2Pk, pqKp.publicKey),
    secretKey: concatBytes(sm2Sk, pqKp.secretKey),
  };
}

/**
 * 使用 `SM2-MLKEM768` 公钥执行混合密钥封装（输出 1153 字节封装密文与 32 字节共享密钥）。
 *
 * @param publicKey - 1249 字节接收方混合公钥（`sm2_pk(65B) || mlkem768_pk(1184B)`）
 * @param seed - 可选确定性临时种子 `{ classicalSeed (32B), mlKemSeed (32B) }`
 * @returns `{ ciphertext (1153B), sharedSecret (32B) }`
 * @throws 公钥点不在 `sm2p256v1` 曲线上或长度非法时抛出错误
 */
export function sm2MlKem768Encapsulate(
  publicKey: Uint8Array,
  seed?: HybridKemDeterministicSeed,
): KemEncapsulation {
  const nativePub = ensureExactLength(publicKey, SM2_MLKEM768_SIZES.publicKey, 'SM2-MLKEM768 publicKey');
  const peerSm2Pub = nativePub.subarray(0, 65);
  const peerPqPub = nativePub.subarray(65);

  const ephSm2Sk = generateSm2PrivateScalarBytes(seed?.classicalSeed);
  const ephSm2Pub = sm2PublicFromPrivateBytes(ephSm2Sk);
  const sm2Ss = sm2EcdhSharedXY(ephSm2Sk, peerSm2Pub, 'SM2-MLKEM768 peer');
  const pqEnc = mlKem768Encapsulate(peerPqPub, seed?.mlKemSeed);

  const ikm = concatBytes(sm2Ss, pqEnc.sharedSecret);
  const info = concatBytes(INFO_SM2_KEM, ephSm2Pub, peerSm2Pub);
  const sharedSecret = hkdf('sm3', ikm, undefined, info, 32);

  return {
    ciphertext: concatBytes(ephSm2Pub, pqEnc.ciphertext),
    sharedSecret,
  };
}

/**
 * 使用 `SM2-MLKEM768` 私钥解封装 1153 字节混合密文，恢复 32 字节共享密钥。
 *
 * @param secretKey - 2432 字节接收方混合私钥（`sm2_sk(32B) || mlkem768_sk(2400B)`）
 * @param ciphertext - 1153 字节混合封装密文（`sm2_eph_pk(65B) || mlkem768_ct(1088B)`）
 * @returns 32 字节混合共享密钥
 * @throws 私钥标量非法、临时公钥点不在 `sm2p256v1` 曲线上或长度错误时抛出错误
 */
export function sm2MlKem768Decapsulate(secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  const nativeSecret = ensureExactLength(secretKey, SM2_MLKEM768_SIZES.secretKey, 'SM2-MLKEM768 secretKey');
  const nativeCt = ensureExactLength(ciphertext, SM2_MLKEM768_SIZES.ciphertext, 'SM2-MLKEM768 ciphertext');

  const sm2Sk = nativeSecret.subarray(0, 32);
  const pqSk = nativeSecret.subarray(32);
  const ephSm2Pub = nativeCt.subarray(0, 65);
  const pqCt = nativeCt.subarray(65);

  const ownSm2Pub = sm2PublicFromPrivateBytes(sm2Sk);
  const sm2Ss = sm2EcdhSharedXY(sm2Sk, ephSm2Pub, 'SM2-MLKEM768 ephemeral');
  const pqSs = mlKem768Decapsulate(pqSk, pqCt);

  const ikm = concatBytes(sm2Ss, pqSs);
  const info = concatBytes(INFO_SM2_KEM, ephSm2Pub, ownSm2Pub);
  return hkdf('sm3', ikm, undefined, info, 32);
}

// ============================================================================
// Hybrid Seal Envelope (`GMH1`)
// ============================================================================

function resolveSuite(suiteName?: HybridSealSuite): SuiteSpec {
  const name = suiteName ?? 'SM2-MLKEM768-AES256GCM';
  const spec = SUITE_BY_NAME[name];
  if (!spec) {
    throw new Error(`Unsupported hybrid seal suite: ${String(name)}`);
  }
  return spec;
}

function buildHeader(suiteId: number): Uint8Array {
  const header = new Uint8Array(5);
  header.set(GMH1_MAGIC, 0);
  header[4] = suiteId;
  return header;
}

function buildBoundAad(header: Uint8Array, encapsulatedKey: Uint8Array, callerAad?: Uint8Array): Uint8Array {
  const aadBytes = callerAad ?? new Uint8Array(0);
  return concatBytes(header, encapsulatedKey, uint32ToBytes4BE(aadBytes.length), aadBytes);
}

function sm4GcmSealRaw(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
  const res = sm4EncryptBytes(key, plaintext, {
    mode: CipherMode.GCM,
    padding: PaddingMode.NONE,
    iv: nonce,
    aad,
    tagLength: AEAD_TAG_LENGTH,
  });
  if (!res.tag) {
    throw new Error('SM4-GCM encryption failed to produce authentication tag');
  }
  return concatBytes(res.ciphertext, res.tag);
}

function sm4GcmOpenRaw(key: Uint8Array, nonce: Uint8Array, sealed: Uint8Array, aad: Uint8Array): Uint8Array {
  if (sealed.length < AEAD_TAG_LENGTH) {
    throw new Error('Invalid SM4-GCM sealed payload');
  }
  const ct = sealed.subarray(0, sealed.length - AEAD_TAG_LENGTH);
  const tag = sealed.subarray(sealed.length - AEAD_TAG_LENGTH);
  try {
    return sm4DecryptBytes(key, ct, {
      mode: CipherMode.GCM,
      padding: PaddingMode.NONE,
      iv: nonce,
      aad,
      tag,
    });
  } catch {
    throw new Error('Hybrid seal AEAD authentication failed');
  }
}

function parseEnvelopeHeader(envelope: Uint8Array) {
  const nativeEnv = ensureBytes(envelope, 'GMH1 hybrid envelope');
  if (nativeEnv.length < 5) {
    throw new Error('Invalid GMH1 hybrid envelope: truncated header');
  }
  for (let i = 0; i < 4; i++) {
    if (nativeEnv[i] !== GMH1_MAGIC[i]) {
      throw new Error('Invalid GMH1 hybrid envelope: bad magic header');
    }
  }
  const spec = SUITE_BY_ID.get(nativeEnv[4]);
  if (!spec) {
    throw new Error(`Unsupported GMH1 hybrid suite ID: 0x${nativeEnv[4].toString(16).padStart(2, '0')}`);
  }
  const minLength = 5 + spec.kemCtLength + spec.nonceLength + AEAD_TAG_LENGTH;
  if (nativeEnv.length < minLength) {
    throw new Error(`Invalid GMH1 hybrid envelope: expected at least ${minLength} bytes, received ${nativeEnv.length}`);
  }
  const header = nativeEnv.subarray(0, 5);
  const kemEnd = 5 + spec.kemCtLength;
  const nonceEnd = kemEnd + spec.nonceLength;
  const encapsulatedKey = nativeEnv.subarray(5, kemEnd);
  const nonce = nativeEnv.subarray(kemEnd, nonceEnd);
  const aeadSealed = nativeEnv.subarray(nonceEnd);
  return { spec, header, encapsulatedKey, nonce, aeadSealed };
}

/**
 * 使用混合公钥将任意二进制明文封装为 `GMH1` 自描述混合加密信封。
 *
 * @param recipientPublicKey - 接收方混合公钥（`SM2-*` 套件为 1249 字节，`X25519-*` 套件为 1216 字节）
 * @param plaintext - 待加密原始明文字节
 * @param options - 可选套件名称（默认 `'SM2-MLKEM768-AES256GCM'`）与附加认证数据 `aad`
 * @returns `GMH1` 格式二进制信封：`magic(4B) || suiteId(1B) || kemCt || nonce || ciphertext || tag(16B)`
 * @throws 公钥与套件不匹配、参数类型非法或随机源不可用时抛出错误
 */
export function hybridSeal(
  recipientPublicKey: Uint8Array,
  plaintext: Uint8Array,
  options?: HybridSealOptions,
): Uint8Array {
  const nativePub = ensureBytes(recipientPublicKey, 'Hybrid recipientPublicKey');
  const nativePt = ensureBytes(plaintext, 'Hybrid plaintext');
  const nativeAad = options?.aad !== undefined ? ensureBytes(options.aad, 'Hybrid aad') : undefined;

  const spec = resolveSuite(options?.suite);
  const kemRes = spec.kem === 'sm2-mlkem768'
    ? sm2MlKem768Encapsulate(nativePub)
    : x25519MlKem768Encapsulate(nativePub);

  let aeadKey: Uint8Array | undefined;
  try {
    const header = buildHeader(spec.id);
    const nonce = getRandomBytes(spec.nonceLength);
    const sealInfo = concatBytes(INFO_SEAL_PREFIX, header);
    aeadKey = hkdf(spec.kdfHash, kemRes.sharedSecret, nonce, sealInfo, spec.keyLength);
    const effectiveAad = buildBoundAad(header, kemRes.ciphertext, nativeAad);

    let aeadSealed: Uint8Array;
    if (spec.aead === 'aes-256-gcm') {
      aeadSealed = aes256GcmSeal(aeadKey, nonce, nativePt, effectiveAad);
    } else if (spec.aead === 'sm4-gcm') {
      aeadSealed = sm4GcmSealRaw(aeadKey, nonce, nativePt, effectiveAad);
    } else {
      aeadSealed = xchacha20Poly1305Seal(aeadKey, nonce, nativePt, effectiveAad);
    }

    return concatBytes(header, kemRes.ciphertext, nonce, aeadSealed);
  } finally {
    kemRes.sharedSecret.fill(0);
    aeadKey?.fill(0);
  }
}

/**
 * 验证并开启 `GMH1` 混合加密信封（自动按信封内 `suiteId` 路由，并校验绑定的信封头、KEM 密文与业务 `aad`）。
 *
 * @param recipientSecretKey - 接收方 2432 字节混合私钥
 * @param envelope - `GMH1` 二进制信封字节数组
 * @param aad - 可选业务附加认证数据（须与 `hybridSeal` 传入一致）
 * @returns 验证通过并解密后的原始明文字节
 * @throws 信封格式错误、套件不匹配或 AEAD 认证标签校验失败时抛出错误
 */
export function hybridOpen(
  recipientSecretKey: Uint8Array,
  envelope: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  const nativeSecret = ensureBytes(recipientSecretKey, 'Hybrid recipientSecretKey');
  const nativeAad = aad !== undefined ? ensureBytes(aad, 'Hybrid aad') : undefined;
  const { spec, header, encapsulatedKey, nonce, aeadSealed } = parseEnvelopeHeader(envelope);

  const sharedSecret = spec.kem === 'sm2-mlkem768'
    ? sm2MlKem768Decapsulate(nativeSecret, encapsulatedKey)
    : x25519MlKem768Decapsulate(nativeSecret, encapsulatedKey);

  let aeadKey: Uint8Array | undefined;
  try {
    const sealInfo = concatBytes(INFO_SEAL_PREFIX, header);
    aeadKey = hkdf(spec.kdfHash, sharedSecret, nonce, sealInfo, spec.keyLength);
    const effectiveAad = buildBoundAad(header, encapsulatedKey, nativeAad);

    if (spec.aead === 'aes-256-gcm') {
      return aes256GcmOpen(aeadKey, nonce, aeadSealed, effectiveAad);
    }
    if (spec.aead === 'sm4-gcm') {
      return sm4GcmOpenRaw(aeadKey, nonce, aeadSealed, effectiveAad);
    }
    return xchacha20Poly1305Open(aeadKey, nonce, aeadSealed, effectiveAad);
  } finally {
    sharedSecret.fill(0);
    aeadKey?.fill(0);
  }
}

/**
 * 异步执行混合信封加密（在浏览器 / Edge Worker 中对 `X25519`、`HKDF-SHA256`、`AES-256-GCM` 等步骤优先委托原生 `WebCrypto` `crypto.subtle`）。
 *
 * @param recipientPublicKey - 接收方混合公钥
 * @param plaintext - 待加密原始明文字节
 * @param options - 可选套件名称与附加认证数据 `aad`
 * @returns 解析为 `GMH1` 二进制信封的 Promise
 * @throws 公钥或参数非法时抛出错误
 */
export async function hybridSealAsync(
  recipientPublicKey: Uint8Array,
  plaintext: Uint8Array,
  options?: HybridSealOptions,
): Promise<Uint8Array> {
  const pubSnap = new Uint8Array(ensureBytes(recipientPublicKey, 'Hybrid recipientPublicKey'));
  const plainSnap = new Uint8Array(ensureBytes(plaintext, 'Hybrid plaintext'));
  const aadSnap = options?.aad !== undefined ? new Uint8Array(ensureBytes(options.aad, 'Hybrid aad')) : undefined;

  const spec = resolveSuite(options?.suite);
  let kemRes: KemEncapsulation;
  if (spec.kem === 'x25519-mlkem768') {
    ensureExactLength(pubSnap, X25519_MLKEM768_SIZES.publicKey, 'X25519-MLKEM768 publicKey');
    const peerXPub = pubSnap.subarray(0, X25519_KEY_LENGTH);
    const peerPqPub = pubSnap.subarray(X25519_KEY_LENGTH);
    const ephX = x25519Keygen();
    const [xSs, pqEnc] = await Promise.all([
      x25519SharedSecretAsync(ephX.secretKey, peerXPub),
      mlKem768EncapsulateAsync(peerPqPub),
    ]);
    const ciphertext = concatBytes(ephX.publicKey, pqEnc.ciphertext);
    const sharedSecret = await hkdfAsync(
      'sha256',
      concatBytes(xSs, pqEnc.sharedSecret),
      undefined,
      concatBytes(INFO_X25519_KEM, ephX.publicKey, peerXPub),
      32,
    );
    kemRes = { ciphertext, sharedSecret };
  } else {
    kemRes = sm2MlKem768Encapsulate(pubSnap);
  }

  let aeadKey: Uint8Array | undefined;
  try {
    const header = buildHeader(spec.id);
    const nonce = getRandomBytes(spec.nonceLength);
    const sealInfo = concatBytes(INFO_SEAL_PREFIX, header);
    aeadKey = await hkdfAsync(spec.kdfHash, kemRes.sharedSecret, nonce, sealInfo, spec.keyLength);
    const effectiveAad = buildBoundAad(header, kemRes.ciphertext, aadSnap);

    let aeadSealed: Uint8Array;
    if (spec.aead === 'aes-256-gcm') {
      aeadSealed = await aes256GcmSealAsync(aeadKey, nonce, plainSnap, effectiveAad);
    } else if (spec.aead === 'sm4-gcm') {
      aeadSealed = sm4GcmSealRaw(aeadKey, nonce, plainSnap, effectiveAad);
    } else {
      aeadSealed = xchacha20Poly1305Seal(aeadKey, nonce, plainSnap, effectiveAad);
    }

    return concatBytes(header, kemRes.ciphertext, nonce, aeadSealed);
  } finally {
    kemRes.sharedSecret.fill(0);
    aeadKey?.fill(0);
  }
}

/**
 * 异步验证并开启 `GMH1` 混合加密信封（浏览器 / Worker 下优先调用原生 `WebCrypto` `crypto.subtle`）。
 *
 * @param recipientSecretKey - 接收方 2432 字节混合私钥
 * @param envelope - `GMH1` 二进制信封字节数组
 * @param aad - 可选业务附加认证数据
 * @returns 解析为解密后明文字节的 Promise
 * @throws 信封损坏或认证失败时抛出错误
 */
export async function hybridOpenAsync(
  recipientSecretKey: Uint8Array,
  envelope: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  const secSnap = new Uint8Array(ensureBytes(recipientSecretKey, 'Hybrid recipientSecretKey'));
  let sharedSecret: Uint8Array | undefined;
  let aeadKey: Uint8Array | undefined;
  try {
    const envSnap = new Uint8Array(ensureBytes(envelope, 'GMH1 hybrid envelope'));
    const aadSnap = aad !== undefined ? new Uint8Array(ensureBytes(aad, 'Hybrid aad')) : undefined;
    const { spec, header, encapsulatedKey, nonce, aeadSealed } = parseEnvelopeHeader(envSnap);
    if (spec.kem === 'x25519-mlkem768') {
      ensureExactLength(secSnap, X25519_MLKEM768_SIZES.secretKey, 'X25519-MLKEM768 secretKey');
      const xSk = secSnap.subarray(0, X25519_KEY_LENGTH);
      const pqSk = secSnap.subarray(X25519_KEY_LENGTH);
      const ephXPub = encapsulatedKey.subarray(0, X25519_KEY_LENGTH);
      const pqCt = encapsulatedKey.subarray(X25519_KEY_LENGTH);
      const ownXPub = x25519PublicFromPrivate(xSk);
      const xSs = await x25519SharedSecretAsync(xSk, ephXPub);
      const pqSs = mlKem768Decapsulate(pqSk, pqCt);
      sharedSecret = await hkdfAsync(
        'sha256',
        concatBytes(xSs, pqSs),
        undefined,
        concatBytes(INFO_X25519_KEM, ephXPub, ownXPub),
        32,
      );
    } else {
      sharedSecret = sm2MlKem768Decapsulate(secSnap, encapsulatedKey);
    }

    const sealInfo = concatBytes(INFO_SEAL_PREFIX, header);
    aeadKey = await hkdfAsync(spec.kdfHash, sharedSecret, nonce, sealInfo, spec.keyLength);
    const effectiveAad = buildBoundAad(header, encapsulatedKey, aadSnap);

    if (spec.aead === 'aes-256-gcm') {
      return await aes256GcmOpenAsync(aeadKey, nonce, aeadSealed, effectiveAad);
    }
    if (spec.aead === 'sm4-gcm') {
      return sm4GcmOpenRaw(aeadKey, nonce, aeadSealed, effectiveAad);
    }
    return xchacha20Poly1305Open(aeadKey, nonce, aeadSealed, effectiveAad);
  } finally {
    secSnap.fill(0);
    sharedSecret?.fill(0);
    aeadKey?.fill(0);
  }
}
