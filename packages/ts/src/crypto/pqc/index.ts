/**
 * 后量子密码（NIST FIPS 203 ML-KEM / FIPS 204 ML-DSA）与现代椭圆曲线密钥协商（RFC 7748 X25519）模块（Bytes-First 稳定契约，宿主原生优先）。
 *
 * 执行策略：
 * - `X25519`：Node.js 下同步调用优先委托 `node:crypto`（RFC 8410 DER 包装），浏览器异步调用优先委托 `WebCrypto` `crypto.subtle`。
 * - `ML-KEM-768/1024` 与 `ML-DSA-65/87`：Node 24+（OpenSSL 3.5+）无种子且未覆盖自定义随机源时优先委托 `node:crypto` 原生实现；
 *   异步接口优先探测宿主 `WebCrypto` `crypto.subtle`，不支持时无缝回退至 `@noble/post-quantum`。
 */

import { x25519 as nobleX25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import {
  getNodeCrypto,
  getNodeMlDsaCodec,
  getNodeMlKemCodec,
  getSubtleCrypto,
  nodeSupportsX25519,
  webSupportsX25519,
  X25519_PKCS8_PREFIX,
  X25519_SPKI_PREFIX,
} from '../../core/runtime-crypto';
import { constantTimeEqual, getRandomBytes, hasCustomRNG, isBytes, toNativeBytes } from '../../core/utils';

/** 原始字节格式的非对称密钥对。 */
export interface ByteKeyPair {
  /** 原始公钥字节数组。 */
  publicKey: Uint8Array;
  /** 原始私钥字节数组（ML-KEM / ML-DSA 为 FIPS 标准展开私钥编码，X25519 为 32 字节标量）。 */
  secretKey: Uint8Array;
}

/** KEM 密钥封装输出。 */
export interface KemEncapsulation {
  /** 发送给接收方的封装密文字节数组。 */
  ciphertext: Uint8Array;
  /** 双方一致派生的 32 字节共享密钥。 */
  sharedSecret: Uint8Array;
}

/** ML-DSA（FIPS 204）签名可选参数。 */
export interface MlDsaSignOptions {
  /** 可选域分隔上下文（0~255 字节，默认为空字节串）。 */
  context?: Uint8Array;
  /** 是否使用确定性签名模式（默认 `false` 使用对冲随机签名以提高抗侧信道与故障注入能力）。 */
  deterministic?: boolean;
}

/** ML-DSA（FIPS 204）验签可选参数。 */
export interface MlDsaVerifyOptions {
  /** 可选域分隔上下文（0~255 字节，须与签名端一致）。 */
  context?: Uint8Array;
}

/** ML-KEM-768 标准尺寸常量（字节）。 */
export const ML_KEM_768_SIZES = {
  /** 公钥字节数（1184）。 */
  publicKey: 1184,
  /** 展开私钥字节数（2400）。 */
  secretKey: 2400,
  /** 封装密文字节数（1088）。 */
  ciphertext: 1088,
  /** 共享密钥字节数（32）。 */
  sharedSecret: 32,
  /** 密钥生成确定性种子字节数（64）。 */
  seed: 64,
} as const;

/** ML-KEM-1024 标准尺寸常量（字节）。 */
export const ML_KEM_1024_SIZES = {
  /** 公钥字节数（1568）。 */
  publicKey: 1568,
  /** 展开私钥字节数（3168）。 */
  secretKey: 3168,
  /** 封装密文字节数（1568）。 */
  ciphertext: 1568,
  /** 共享密钥字节数（32）。 */
  sharedSecret: 32,
  /** 密钥生成确定性种子字节数（64）。 */
  seed: 64,
} as const;

/** ML-DSA-65 标准尺寸常量（字节）。 */
export const ML_DSA_65_SIZES = {
  /** 公钥字节数（1952）。 */
  publicKey: 1952,
  /** 展开私钥字节数（4032）。 */
  secretKey: 4032,
  /** 签名字节数（3309）。 */
  signature: 3309,
  /** 密钥生成确定性种子字节数（32）。 */
  seed: 32,
} as const;

/** ML-DSA-87 标准尺寸常量（字节）。 */
export const ML_DSA_87_SIZES = {
  /** 公钥字节数（2592）。 */
  publicKey: 2592,
  /** 展开私钥字节数（4896）。 */
  secretKey: 4896,
  /** 签名字节数（4627）。 */
  signature: 4627,
  /** 密钥生成确定性种子字节数（32）。 */
  seed: 32,
} as const;

/** X25519 标准尺寸常量（字节）。 */
export const X25519_KEY_LENGTH = 32;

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

function validateContext(context?: Uint8Array): Uint8Array | undefined {
  if (context === undefined) return undefined;
  const native = ensureBytes(context, 'ML-DSA context');
  if (native.length > 255) {
    throw new Error(`Invalid ML-DSA context length: expected at most 255 bytes, received ${native.length}`);
  }
  return native.length > 0 ? native : undefined;
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) {
    acc |= bytes[i];
  }
  return acc === 0;
}

function wrapPrefix(prefix: Uint8Array, body: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(prefix.length + body.length);
  out.set(prefix, 0);
  out.set(body, prefix.length);
  return out;
}

// 只清理本次调用新建的 DER 副本。同步导入完成后 KeyObject 独立持有密钥。
function importNodePrivateKey(
  nc: { createPrivateKey(options: { key: Uint8Array; format: 'der'; type: 'pkcs8' }): unknown },
  prefix: Uint8Array,
  secret: Uint8Array,
) {
  const der = wrapPrefix(prefix, secret);
  try {
    return nc.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  } finally {
    der.fill(0);
  }
}

function toSafeBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(bytes);
}

// ============================================================================
// X25519 (RFC 7748)
// ============================================================================

/**
 * 生成 RFC 7748 X25519 密钥对（32 字节私钥 + 32 字节公钥）。
 *
 * @param seed - 可选 32 字节确定性私钥种子；省略时从安全随机源生成
 * @returns 包含 32 字节 `publicKey` 与 `secretKey` 的密钥对
 * @throws 种子长度不是 32 字节或随机源不可用时抛出错误
 */
export function x25519Keygen(seed?: Uint8Array): ByteKeyPair {
  const secretKey = seed !== undefined
    ? new Uint8Array(ensureExactLength(seed, X25519_KEY_LENGTH, 'X25519 seed'))
    : getRandomBytes(X25519_KEY_LENGTH);
  return {
    publicKey: x25519PublicFromPrivate(secretKey),
    secretKey,
  };
}

/**
 * 从 32 字节 X25519 私钥派生对应 32 字节公钥。Node.js 下优先调用 `node:crypto`。
 *
 * @param secretKey - 32 字节 X25519 私钥
 * @returns 32 字节 X25519 公钥
 * @throws 私钥长度不是 32 字节时抛出错误
 */
export function x25519PublicFromPrivate(secretKey: Uint8Array): Uint8Array {
  const nativeSecret = ensureExactLength(secretKey, X25519_KEY_LENGTH, 'X25519 secretKey');
  if (nodeSupportsX25519()) {
    const nc = getNodeCrypto();
    const priv = importNodePrivateKey(nc, X25519_PKCS8_PREFIX, nativeSecret);
    const spki = new Uint8Array(nc.createPublicKey(priv).export({ format: 'der', type: 'spki' }));
    return spki.slice(X25519_SPKI_PREFIX.length);
  }
  return nobleX25519.getPublicKey(nativeSecret);
}

/**
 * 计算 RFC 7748 X25519 32 字节共享密钥，并按 RFC 7748 §6.1 拒绝低阶点产生的全零共享密钥。
 * Node.js 下优先调用 `node:crypto.diffieHellman`。
 *
 * @param secretKey - 己方 32 字节 X25519 私钥
 * @param peerPublicKey - 对端 32 字节 X25519 公钥
 * @returns 32 字节原始共享密钥（建议再经 HKDF 派生会话密钥）
 * @throws 密钥长度非法或对端公钥为低阶点（共享密钥全零）时抛出错误
 */
export function x25519SharedSecret(secretKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
  const nativeSecret = ensureExactLength(secretKey, X25519_KEY_LENGTH, 'X25519 secretKey');
  const nativePeer = ensureExactLength(peerPublicKey, X25519_KEY_LENGTH, 'X25519 peerPublicKey');

  let shared: Uint8Array;
  if (nodeSupportsX25519()) {
    try {
      const nc = getNodeCrypto();
      const priv = importNodePrivateKey(nc, X25519_PKCS8_PREFIX, nativeSecret);
      const pub = nc.createPublicKey({
        key: wrapPrefix(X25519_SPKI_PREFIX, nativePeer),
        format: 'der',
        type: 'spki',
      });
      shared = new Uint8Array(nc.diffieHellman({ privateKey: priv, publicKey: pub }));
    } catch {
      throw new Error('Invalid X25519 peerPublicKey: low-order point produced all-zero shared secret');
    }
  } else {
    try {
      shared = nobleX25519.getSharedSecret(nativeSecret, nativePeer);
    } catch {
      throw new Error('Invalid X25519 peerPublicKey: low-order point produced all-zero shared secret');
    }
  }

  if (isAllZero(shared)) {
    throw new Error('Invalid X25519 peerPublicKey: low-order point produced all-zero shared secret');
  }
  return shared;
}

/**
 * 异步计算 RFC 7748 X25519 32 字节共享密钥（浏览器 / Worker 下优先调用原生 `WebCrypto` `crypto.subtle`）。
 *
 * @param secretKey - 己方 32 字节 X25519 私钥
 * @param peerPublicKey - 对端 32 字节 X25519 公钥
 * @returns 解析为 32 字节共享密钥的 Promise
 * @throws 密钥长度非法或对端公钥为低阶点时抛出错误
 */
export async function x25519SharedSecretAsync(
  secretKey: Uint8Array,
  peerPublicKey: Uint8Array,
): Promise<Uint8Array> {
  const nativeSecret = ensureExactLength(secretKey, X25519_KEY_LENGTH, 'X25519 secretKey');
  const peerSnap = toSafeBufferSource(ensureExactLength(peerPublicKey, X25519_KEY_LENGTH, 'X25519 peerPublicKey'));
  const secretSnap = toSafeBufferSource(nativeSecret);

  try {
    if (await webSupportsX25519()) {
      const subtle = getSubtleCrypto()!;
      const pkcs8 = wrapPrefix(X25519_PKCS8_PREFIX, secretSnap);
      try {
        const priv = await subtle.importKey(
          'pkcs8',
          pkcs8,
          { name: 'X25519' },
          false,
          ['deriveBits'],
        );
        const pub = await subtle.importKey(
          'raw',
          peerSnap,
          { name: 'X25519' },
          false,
          [],
        );
        const bits = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, priv, 256));
        if (isAllZero(bits)) {
          throw new Error('Invalid X25519 peerPublicKey: low-order point produced all-zero shared secret');
        }
        return bits;
      } catch {
        throw new Error('Invalid X25519 peerPublicKey: low-order point produced all-zero shared secret');
      } finally {
        pkcs8.fill(0);
      }
    }
    return x25519SharedSecret(secretSnap, peerSnap);
  } finally {
    secretSnap.fill(0);
  }
}

// ============================================================================
// ML-KEM-768 & ML-KEM-1024 (NIST FIPS 203)
// ============================================================================

// 仅在运行时自检通过且导出结构匹配时使用原生展开私钥。Buffer.slice 会共享内存，
// 因此返回前显式复制密钥，再清空 Node 导出的原始缓冲区。
function tryNodeKeygen(
  alg: 'ml-kem-768' | 'ml-kem-1024' | 'ml-dsa-65' | 'ml-dsa-87',
  codec: ReturnType<typeof getNodeMlKemCodec> | ReturnType<typeof getNodeMlDsaCodec>,
  sizes: { publicKey: number; secretKey: number },
): ByteKeyPair | null {
  if (!codec?.pkcs8ExpandedPrefix) return null;
  const pair = codec.nc.generateKeyPairSync(alg);
  const spki: Uint8Array = pair.publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8: Uint8Array = pair.privateKey.export({ format: 'der', type: 'pkcs8' });
  try {
    const pubOffset = codec.spkiPrefix.length;
    const secOffset = codec.pkcs8ExpandedPrefix.length;
    if (
      spki.length !== pubOffset + sizes.publicKey || pkcs8.length !== secOffset + sizes.secretKey
      || !constantTimeEqual(spki.subarray(0, pubOffset), codec.spkiPrefix)
      || !constantTimeEqual(pkcs8.subarray(0, secOffset), codec.pkcs8ExpandedPrefix)
    ) return null;
    return {
      publicKey: new Uint8Array(spki.subarray(pubOffset)),
      secretKey: new Uint8Array(pkcs8.subarray(secOffset)),
    };
  } finally {
    pkcs8.fill(0);
  }
}

function mlKemKeygenInternal(
  alg: 'ml-kem-768' | 'ml-kem-1024',
  nobleImpl: typeof ml_kem768,
  sizes: typeof ML_KEM_768_SIZES | typeof ML_KEM_1024_SIZES,
  seed?: Uint8Array,
): ByteKeyPair {
  if (seed !== undefined) {
    const nativeSeed = ensureExactLength(seed, sizes.seed, `${alg.toUpperCase()} seed`);
    const kp = nobleImpl.keygen(nativeSeed);
    return { publicKey: kp.publicKey, secretKey: kp.secretKey };
  }
  if (!hasCustomRNG()) {
    const codec = getNodeMlKemCodec(alg);
    const native = tryNodeKeygen(alg, codec, sizes);
    if (native) return native;
  }
  const randomSeed = getRandomBytes(sizes.seed);
  const kp = nobleImpl.keygen(randomSeed);
  return { publicKey: kp.publicKey, secretKey: kp.secretKey };
}

function mlKemEncapsulateInternal(
  alg: 'ml-kem-768' | 'ml-kem-1024',
  nobleImpl: typeof ml_kem768,
  sizes: typeof ML_KEM_768_SIZES | typeof ML_KEM_1024_SIZES,
  publicKey: Uint8Array,
  seed?: Uint8Array,
): KemEncapsulation {
  const nativePub = ensureExactLength(publicKey, sizes.publicKey, `${alg.toUpperCase()} publicKey`);
  if (seed !== undefined) {
    const nativeSeed = ensureExactLength(seed, 32, `${alg.toUpperCase()} encapsulate seed`);
    const res = nobleImpl.encapsulate(nativePub, nativeSeed);
    return { ciphertext: res.cipherText, sharedSecret: res.sharedSecret };
  }
  if (!hasCustomRNG()) {
    const codec = getNodeMlKemCodec(alg);
    if (codec) {
      const pubObj = codec.nc.createPublicKey({
        key: wrapPrefix(codec.spkiPrefix, nativePub),
        format: 'der',
        type: 'spki',
      });
      const res = codec.nc.encapsulate(pubObj);
      return {
        ciphertext: new Uint8Array(res.ciphertext),
        sharedSecret: new Uint8Array(res.sharedKey),
      };
    }
  }
  const rand = getRandomBytes(32);
  const res = nobleImpl.encapsulate(nativePub, rand);
  return { ciphertext: res.cipherText, sharedSecret: res.sharedSecret };
}

function mlKemDecapsulateInternal(
  alg: 'ml-kem-768' | 'ml-kem-1024',
  nobleImpl: typeof ml_kem768,
  sizes: typeof ML_KEM_768_SIZES | typeof ML_KEM_1024_SIZES,
  secretKey: Uint8Array,
  ciphertext: Uint8Array,
): Uint8Array {
  const nativeSecret = ensureExactLength(secretKey, sizes.secretKey, `${alg.toUpperCase()} secretKey`);
  const nativeCt = ensureExactLength(ciphertext, sizes.ciphertext, `${alg.toUpperCase()} ciphertext`);
  const codec = getNodeMlKemCodec(alg);
  if (codec && codec.pkcs8ExpandedPrefix) {
    const privObj = importNodePrivateKey(codec.nc, codec.pkcs8ExpandedPrefix, nativeSecret);
    return new Uint8Array(codec.nc.decapsulate(privObj, nativeCt));
  }
  return nobleImpl.decapsulate(nativeCt, nativeSecret);
}

/**
 * 生成 NIST FIPS 203 ML-KEM-768 密钥对（公钥 1184 字节，私钥 2400 字节）。
 *
 * @param seed - 可选 64 字节确定性种子（`d || z`）；省略时使用安全随机源（Node 24+ 优先调用原生 OpenSSL 3.5）
 * @returns 包含 `publicKey`（1184B）与 `secretKey`（2400B）的密钥对
 * @throws 种子长度不是 64 字节或随机源不可用时抛出错误
 */
export function mlKem768Keygen(seed?: Uint8Array): ByteKeyPair {
  return mlKemKeygenInternal('ml-kem-768', ml_kem768, ML_KEM_768_SIZES, seed);
}

/**
 * 使用 ML-KEM-768 公钥执行密钥封装，生成 1088 字节封装密文与 32 字节共享密钥。
 *
 * @param publicKey - 1184 字节 ML-KEM-768 公钥
 * @param seed - 可选 32 字节确定性封装随机种子；省略时使用安全随机源（Node 24+ 优先调用原生 `crypto.encapsulate`）
 * @returns `{ ciphertext (1088B), sharedSecret (32B) }`
 * @throws 公钥或种子长度非法时抛出错误
 */
export function mlKem768Encapsulate(publicKey: Uint8Array, seed?: Uint8Array): KemEncapsulation {
  return mlKemEncapsulateInternal('ml-kem-768', ml_kem768, ML_KEM_768_SIZES, publicKey, seed);
}

/**
 * 使用 ML-KEM-768 私钥解封装 1088 字节密文，恢复 32 字节共享密钥。
 *
 * @param secretKey - 2400 字节 ML-KEM-768 私钥
 * @param ciphertext - 1088 字节 ML-KEM-768 封装密文
 * @returns 32 字节共享密钥（遵循 FIPS 203 隐式拒绝机制）
 * @throws 私钥或密文长度不是标准长度时抛出错误
 */
export function mlKem768Decapsulate(secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  return mlKemDecapsulateInternal('ml-kem-768', ml_kem768, ML_KEM_768_SIZES, secretKey, ciphertext);
}

/**
 * 异步执行 ML-KEM-768 密钥封装（浏览器 `WebCrypto` 开放 `ML-KEM-768` 时优先委托原生实现，否则回退同步路径）。
 *
 * @param publicKey - 1184 字节 ML-KEM-768 公钥
 * @returns 解析为 `{ ciphertext (1088B), sharedSecret (32B) }` 的 Promise
 * @throws 公钥长度非法时抛出错误
 */
export async function mlKem768EncapsulateAsync(publicKey: Uint8Array): Promise<KemEncapsulation> {
  const pubSnap = toSafeBufferSource(ensureExactLength(publicKey, ML_KEM_768_SIZES.publicKey, 'ML-KEM-768 publicKey'));
  const subtle = getSubtleCrypto() as any;
  if (subtle && typeof subtle.encapsulateBits === 'function' && !hasCustomRNG()) {
    try {
      const pubKey = await subtle.importKey(
        'raw-public',
        pubSnap,
        { name: 'ML-KEM-768' },
        false,
        ['encapsulateBits'],
      );
      const res = await subtle.encapsulateBits({ name: 'ML-KEM-768' }, pubKey);
      return {
        ciphertext: new Uint8Array(res.ciphertext),
        sharedSecret: new Uint8Array(res.sharedKey),
      };
    } catch {
      // WebCrypto 尚未支持 ML-KEM-768，无缝回退
    }
  }
  return mlKem768Encapsulate(pubSnap);
}

/**
 * 异步执行 ML-KEM-768 解封装。
 *
 * @param secretKey - 2400 字节 ML-KEM-768 私钥
 * @param ciphertext - 1088 字节封装密文
 * @returns 解析为 32 字节共享密钥的 Promise
 * @throws 私钥或密文长度非法时抛出错误
 */
export async function mlKem768DecapsulateAsync(
  secretKey: Uint8Array,
  ciphertext: Uint8Array,
): Promise<Uint8Array> {
  return mlKem768Decapsulate(secretKey, ciphertext);
}

/**
 * 生成 NIST FIPS 203 ML-KEM-1024 密钥对（公钥 1568 字节，私钥 3168 字节，NIST 安全等级 5）。
 *
 * @param seed - 可选 64 字节确定性种子；省略时使用安全随机源
 * @returns 包含 `publicKey`（1568B）与 `secretKey`（3168B）的密钥对
 * @throws 种子长度不是 64 字节或随机源不可用时抛出错误
 */
export function mlKem1024Keygen(seed?: Uint8Array): ByteKeyPair {
  return mlKemKeygenInternal('ml-kem-1024', ml_kem1024, ML_KEM_1024_SIZES, seed);
}

/**
 * 使用 ML-KEM-1024 公钥执行密钥封装，生成 1568 字节封装密文与 32 字节共享密钥。
 *
 * @param publicKey - 1568 字节 ML-KEM-1024 公钥
 * @param seed - 可选 32 字节确定性封装随机种子
 * @returns `{ ciphertext (1568B), sharedSecret (32B) }`
 * @throws 公钥或种子长度非法时抛出错误
 */
export function mlKem1024Encapsulate(publicKey: Uint8Array, seed?: Uint8Array): KemEncapsulation {
  return mlKemEncapsulateInternal('ml-kem-1024', ml_kem1024, ML_KEM_1024_SIZES, publicKey, seed);
}

/**
 * 使用 ML-KEM-1024 私钥解封装 1568 字节密文，恢复 32 字节共享密钥。
 *
 * @param secretKey - 3168 字节 ML-KEM-1024 私钥
 * @param ciphertext - 1568 字节 ML-KEM-1024 封装密文
 * @returns 32 字节共享密钥
 * @throws 私钥或密文长度不是标准长度时抛出错误
 */
export function mlKem1024Decapsulate(secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  return mlKemDecapsulateInternal('ml-kem-1024', ml_kem1024, ML_KEM_1024_SIZES, secretKey, ciphertext);
}

/**
 * 异步执行 ML-KEM-1024 密钥封装（宿主 `WebCrypto` 支持时优先调用原生实现）。
 *
 * @param publicKey - 1568 字节 ML-KEM-1024 公钥
 * @returns 解析为 `{ ciphertext (1568B), sharedSecret (32B) }` 的 Promise
 * @throws 公钥长度非法时抛出错误
 */
export async function mlKem1024EncapsulateAsync(publicKey: Uint8Array): Promise<KemEncapsulation> {
  const pubSnap = toSafeBufferSource(ensureExactLength(publicKey, ML_KEM_1024_SIZES.publicKey, 'ML-KEM-1024 publicKey'));
  const subtle = getSubtleCrypto() as any;
  if (subtle && typeof subtle.encapsulateBits === 'function' && !hasCustomRNG()) {
    try {
      const pubKey = await subtle.importKey(
        'raw-public',
        pubSnap,
        { name: 'ML-KEM-1024' },
        false,
        ['encapsulateBits'],
      );
      const res = await subtle.encapsulateBits({ name: 'ML-KEM-1024' }, pubKey);
      return {
        ciphertext: new Uint8Array(res.ciphertext),
        sharedSecret: new Uint8Array(res.sharedKey),
      };
    } catch {
      // 回退同步路径
    }
  }
  return mlKem1024Encapsulate(pubSnap);
}

/**
 * 异步执行 ML-KEM-1024 解封装。
 *
 * @param secretKey - 3168 字节 ML-KEM-1024 私钥
 * @param ciphertext - 1568 字节封装密文
 * @returns 解析为 32 字节共享密钥的 Promise
 * @throws 私钥或密文长度非法时抛出错误
 */
export async function mlKem1024DecapsulateAsync(
  secretKey: Uint8Array,
  ciphertext: Uint8Array,
): Promise<Uint8Array> {
  return mlKem1024Decapsulate(secretKey, ciphertext);
}

// ============================================================================
// ML-DSA-65 & ML-DSA-87 (NIST FIPS 204)
// ============================================================================

function mlDsaKeygenInternal(
  alg: 'ml-dsa-65' | 'ml-dsa-87',
  nobleImpl: typeof ml_dsa65,
  sizes: typeof ML_DSA_65_SIZES | typeof ML_DSA_87_SIZES,
  seed?: Uint8Array,
): ByteKeyPair {
  if (seed !== undefined) {
    const nativeSeed = ensureExactLength(seed, sizes.seed, `${alg.toUpperCase()} seed`);
    const kp = nobleImpl.keygen(nativeSeed);
    return { publicKey: kp.publicKey, secretKey: kp.secretKey };
  }
  if (!hasCustomRNG()) {
    const codec = getNodeMlDsaCodec(alg);
    const native = tryNodeKeygen(alg, codec, sizes);
    if (native) return native;
  }
  const kp = nobleImpl.keygen(getRandomBytes(sizes.seed));
  return { publicKey: kp.publicKey, secretKey: kp.secretKey };
}

function mlDsaSignInternal(
  alg: 'ml-dsa-65' | 'ml-dsa-87',
  nobleImpl: typeof ml_dsa65,
  sizes: typeof ML_DSA_65_SIZES | typeof ML_DSA_87_SIZES,
  secretKey: Uint8Array,
  message: Uint8Array,
  options?: MlDsaSignOptions,
): Uint8Array {
  const nativeSecret = ensureExactLength(secretKey, sizes.secretKey, `${alg.toUpperCase()} secretKey`);
  const nativeMessage = ensureBytes(message, `${alg.toUpperCase()} message`);
  const context = validateContext(options?.context);
  const deterministic = options?.deterministic === true;

  if (!context && !deterministic && !hasCustomRNG()) {
    const codec = getNodeMlDsaCodec(alg);
    if (codec && codec.pkcs8ExpandedPrefix) {
      const privObj = importNodePrivateKey(codec.nc, codec.pkcs8ExpandedPrefix, nativeSecret);
      return new Uint8Array(codec.nc.sign(null, nativeMessage, privObj));
    }
  }

  const extraEntropy = deterministic ? false : getRandomBytes(32);
  return nobleImpl.sign(nativeMessage, nativeSecret, {
    extraEntropy,
    ...(context ? { context } : {}),
  });
}

function mlDsaVerifyInternal(
  alg: 'ml-dsa-65' | 'ml-dsa-87',
  nobleImpl: typeof ml_dsa65,
  sizes: typeof ML_DSA_65_SIZES | typeof ML_DSA_87_SIZES,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  options?: MlDsaVerifyOptions,
): boolean {
  const nativePub = ensureExactLength(publicKey, sizes.publicKey, `${alg.toUpperCase()} publicKey`);
  const nativeMsg = ensureBytes(message, `${alg.toUpperCase()} message`);
  const nativeSig = ensureBytes(signature, `${alg.toUpperCase()} signature`);
  const context = validateContext(options?.context);
  if (nativeSig.length !== sizes.signature) return false;

  if (!context) {
    const codec = getNodeMlDsaCodec(alg);
    if (codec) {
      try {
        const pubObj = codec.nc.createPublicKey({
          key: wrapPrefix(codec.spkiPrefix, nativePub),
          format: 'der',
          type: 'spki',
        });
        return Boolean(codec.nc.verify(null, nativeMsg, pubObj, nativeSig));
      } catch {
        return false;
      }
    }
  }

  try {
    return nobleImpl.verify(nativeSig, nativeMsg, nativePub, context ? { context } : undefined);
  } catch {
    return false;
  }
}

/**
 * 生成 NIST FIPS 204 ML-DSA-65 密钥对（公钥 1952 字节，私钥 4032 字节，NIST 安全等级 3）。
 *
 * @param seed - 可选 32 字节确定性种子；省略时使用安全随机源
 * @returns 包含 `publicKey`（1952B）与 `secretKey`（4032B）的密钥对
 * @throws 种子长度不是 32 字节或随机源不可用时抛出错误
 */
export function mlDsa65Keygen(seed?: Uint8Array): ByteKeyPair {
  return mlDsaKeygenInternal('ml-dsa-65', ml_dsa65, ML_DSA_65_SIZES, seed);
}

/**
 * 使用 ML-DSA-65 私钥对消息生成 3309 字节数字签名。
 *
 * @param secretKey - 4032 字节 ML-DSA-65 私钥
 * @param message - 待签名原始消息字节
 * @param options - 可选域分隔 `context`（`<=255` 字节）与 `deterministic` 标志
 * @returns 3309 字节 ML-DSA-65 签名字节数组
 * @throws 私钥长度非法、`context` 超过 255 字节或随机源不可用时抛出错误
 */
export function mlDsa65Sign(
  secretKey: Uint8Array,
  message: Uint8Array,
  options?: MlDsaSignOptions,
): Uint8Array {
  return mlDsaSignInternal('ml-dsa-65', ml_dsa65, ML_DSA_65_SIZES, secretKey, message, options);
}

/**
 * 验证 ML-DSA-65 数字签名。
 *
 * @param publicKey - 1952 字节 ML-DSA-65 公钥
 * @param message - 原始消息字节
 * @param signature - 3309 字节待验证签名
 * @param options - 可选域分隔 `context`（须与签名端一致）
 * @returns 签名有效返回 `true`，签名长度不符、篡改或验签失败返回 `false`
 * @throws 公钥长度非法、参数不是 `Uint8Array` 或 `context` 超过 255 字节时抛出错误
 */
export function mlDsa65Verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  options?: MlDsaVerifyOptions,
): boolean {
  return mlDsaVerifyInternal('ml-dsa-65', ml_dsa65, ML_DSA_65_SIZES, publicKey, message, signature, options);
}

/**
 * 异步验证 ML-DSA-65 数字签名（浏览器 `WebCrypto` 支持 `ML-DSA-65` 时优先调用原生 `crypto.subtle`）。
 *
 * @param publicKey - 1952 字节 ML-DSA-65 公钥
 * @param message - 原始消息字节
 * @param signature - 3309 字节待验证签名
 * @param options - 可选域分隔 `context`
 * @returns 解析为验签布尔结果（有效返回 `true`，失败返回 `false`）的 Promise
 * @throws 公钥长度非法或 `context` 超过 255 字节时抛出错误
 */
export async function mlDsa65VerifyAsync(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  options?: MlDsaVerifyOptions,
): Promise<boolean> {
  const pubSnap = toSafeBufferSource(ensureExactLength(publicKey, ML_DSA_65_SIZES.publicKey, 'ML-DSA-65 publicKey'));
  const msgSnap = toSafeBufferSource(ensureBytes(message, 'ML-DSA-65 message'));
  const sigSnap = toSafeBufferSource(ensureBytes(signature, 'ML-DSA-65 signature'));
  const context = validateContext(options?.context);
  const contextSnap = context ? new Uint8Array(context) : undefined;
  if (sigSnap.length !== ML_DSA_65_SIZES.signature) return false;

  const subtle = getSubtleCrypto() as any;
  if (subtle && !contextSnap) {
    try {
      const pubKey = await subtle.importKey(
        'raw-public',
        pubSnap,
        { name: 'ML-DSA-65' },
        false,
        ['verify'],
      );
      const ok = await subtle.verify(
        { name: 'ML-DSA-65' },
        pubKey,
        sigSnap,
        msgSnap,
      );
      return Boolean(ok);
    } catch {
      // 当前 WebCrypto 尚未支持 ML-DSA-65，回退同步路径
    }
  }
  return mlDsa65Verify(pubSnap, msgSnap, sigSnap, contextSnap ? { context: contextSnap } : undefined);
}

/**
 * 生成 NIST FIPS 204 ML-DSA-87 密钥对（公钥 2592 字节，私钥 4896 字节，NIST 安全等级 5）。
 *
 * @param seed - 可选 32 字节确定性种子；省略时使用安全随机源
 * @returns 包含 `publicKey`（2592B）与 `secretKey`（4896B）的密钥对
 * @throws 种子长度不是 32 字节或随机源不可用时抛出错误
 */
export function mlDsa87Keygen(seed?: Uint8Array): ByteKeyPair {
  return mlDsaKeygenInternal('ml-dsa-87', ml_dsa87, ML_DSA_87_SIZES, seed);
}

/**
 * 使用 ML-DSA-87 私钥对消息生成 4627 字节数字签名。
 *
 * @param secretKey - 4896 字节 ML-DSA-87 私钥
 * @param message - 待签名原始消息字节
 * @param options - 可选域分隔 `context` 与 `deterministic` 标志
 * @returns 4627 字节 ML-DSA-87 签名字节数组
 * @throws 私钥长度非法、`context` 超过 255 字节或随机源不可用时抛出错误
 */
export function mlDsa87Sign(
  secretKey: Uint8Array,
  message: Uint8Array,
  options?: MlDsaSignOptions,
): Uint8Array {
  return mlDsaSignInternal('ml-dsa-87', ml_dsa87, ML_DSA_87_SIZES, secretKey, message, options);
}

/**
 * 验证 ML-DSA-87 数字签名。
 *
 * @param publicKey - 2592 字节 ML-DSA-87 公钥
 * @param message - 原始消息字节
 * @param signature - 4627 字节待验证签名
 * @param options - 可选域分隔 `context`
 * @returns 签名有效返回 `true`，签名无效或验签失败返回 `false`
 * @throws 公钥长度非法、参数不是 `Uint8Array` 或 `context` 超过 255 字节时抛出错误
 */
export function mlDsa87Verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  options?: MlDsaVerifyOptions,
): boolean {
  return mlDsaVerifyInternal('ml-dsa-87', ml_dsa87, ML_DSA_87_SIZES, publicKey, message, signature, options);
}

/**
 * 异步验证 ML-DSA-87 数字签名（宿主 `WebCrypto` 支持时优先调用原生实现）。
 *
 * @param publicKey - 2592 字节 ML-DSA-87 公钥
 * @param message - 原始消息字节
 * @param signature - 4627 字节待验证签名
 * @param options - 可选域分隔 `context`
 * @returns 解析为验签布尔结果（有效返回 `true`，失败返回 `false`）的 Promise
 * @throws 公钥长度非法或 `context` 超过 255 字节时抛出错误
 */
export async function mlDsa87VerifyAsync(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  options?: MlDsaVerifyOptions,
): Promise<boolean> {
  const pubSnap = toSafeBufferSource(ensureExactLength(publicKey, ML_DSA_87_SIZES.publicKey, 'ML-DSA-87 publicKey'));
  const msgSnap = toSafeBufferSource(ensureBytes(message, 'ML-DSA-87 message'));
  const sigSnap = toSafeBufferSource(ensureBytes(signature, 'ML-DSA-87 signature'));
  const context = validateContext(options?.context);
  const contextSnap = context ? new Uint8Array(context) : undefined;
  if (sigSnap.length !== ML_DSA_87_SIZES.signature) return false;

  const subtle = getSubtleCrypto() as any;
  if (subtle && !contextSnap) {
    try {
      const pubKey = await subtle.importKey(
        'raw-public',
        pubSnap,
        { name: 'ML-DSA-87' },
        false,
        ['verify'],
      );
      const ok = await subtle.verify(
        { name: 'ML-DSA-87' },
        pubKey,
        sigSnap,
        msgSnap,
      );
      return Boolean(ok);
    } catch {
      // 回退同步路径
    }
  }
  return mlDsa87Verify(pubSnap, msgSnap, sigSnap, contextSnap ? { context: contextSnap } : undefined);
}
