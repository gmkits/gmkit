/**
 * 现代哈希（FIPS 202 SHA-3 / SHAKE）与密钥派生（HKDF / PBKDF2 / Argon2id）模块（Bytes-First 稳定契约，宿主原生优先）。
 *
 * 执行策略：
 * - Node.js（18~24+）：`SHA3-*`、`SHAKE*`、`HMAC-SHA3`、`HKDF`（含 OpenSSL 3 `'sm3'`）、`PBKDF2`
 *   以及 Node 24.7+ 原生 `argon2Sync('argon2id', ...)` 优先委托 `node:crypto` 原生 C 实现。
 * - 浏览器 / Edge Worker：`hkdfAsync`、`pbkdf2Async` 优先委托 `WebCrypto`（`crypto.subtle`）；
 *   其余算法或旧宿主无缝回退至 `@noble/hashes` 与内置 SM3 实现。
 */

import {
  argon2id as nobleArgon2id,
  argon2idAsync as nobleArgon2idAsync,
} from '@noble/hashes/argon2.js';
import {
  expand as nobleHkdfExpand,
  extract as nobleHkdfExtract,
  hkdf as nobleHkdf,
} from '@noble/hashes/hkdf.js';
import { pbkdf2 as noblePbkdf2, pbkdf2Async as noblePbkdf2Async } from '@noble/hashes/pbkdf2.js';
import {
  sha256 as nobleSha256,
  sha384 as nobleSha384,
  sha512 as nobleSha512,
} from '@noble/hashes/sha2.js';
import { sha3_256 as nobleSha3_256 } from '@noble/hashes/sha3.js';
import { nodeSupportsArgon2id } from '../../core/runtime-crypto-argon2';
import {
  getNodeCrypto,
  getSubtleCrypto,
  nodeSupportsHash,
} from '../../core/runtime-crypto-base';
import { isBytes, toNativeBytes } from '../../core/utils';
import { SM3HashState } from '../sm3';

export {
  hmacSha3_256,
  hmacSha3_384,
  hmacSha3_512,
  sha3_256,
  sha3_384,
  sha3_512,
  shake128,
  shake256,
} from './sha3';

/** HKDF 与 PBKDF2 支持的底层伪随机哈希算法标识。 */
export type KdfHashAlgorithm = 'sm3' | 'sha256' | 'sha384' | 'sha512' | 'sha3-256';

/** RFC 9106 Argon2id 口令派生参数。 */
export interface Argon2idOptions {
  /** 时间开销（迭代轮数 `t`，默认 `3`，必须为 `>= 1` 的整数）。 */
  timeCost?: number;
  /** 内存开销（单位 KiB，`m`，默认 `65536` 即 64 MiB，必须 `>= 8 * parallelism`）。 */
  memoryCostKiB?: number;
  /** 并行通道数（`p`，默认 `1`，必须为 `1..255` 的整数）。 */
  parallelism?: number;
  /** 输出派生密钥字节数（默认 `32`，必须为 `>= 4` 的整数）。 */
  tagLength?: number;
  /** 可选服务端胡椒密钥（pepper / secret `K`）。 */
  secret?: Uint8Array;
  /** 可选关联上下文数据（associated data `X`）。 */
  associatedData?: Uint8Array;
}

const SM3_OUTPUT_LEN = 32;
const SM3_BLOCK_LEN = 64;

function ensureBytes(value: unknown, label: string): Uint8Array {
  if (!isBytes(value)) {
    throw new Error(`Invalid ${label}: expected Uint8Array`);
  }
  return toNativeBytes(value);
}

function assertPositiveInt(value: number, min: number, max: number, label: string): void {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`Invalid ${label}: expected integer in [${min}, ${max}], received ${String(value)}`);
  }
}

function hashOutputLength(hash: KdfHashAlgorithm): number {
  switch (hash) {
    case 'sm3':
    case 'sha256':
    case 'sha3-256':
      return 32;
    case 'sha384':
      return 48;
    case 'sha512':
      return 64;
    default:
      throw new Error(`Unsupported KDF hash algorithm: ${String(hash)}`);
  }
}

function webCryptoHashName(hash: KdfHashAlgorithm): 'SHA-256' | 'SHA-384' | 'SHA-512' | null {
  switch (hash) {
    case 'sha256':
      return 'SHA-256';
    case 'sha384':
      return 'SHA-384';
    case 'sha512':
      return 'SHA-512';
    default:
      return null;
  }
}

function resolveNobleHash(hash: Exclude<KdfHashAlgorithm, 'sm3'>) {
  switch (hash) {
    case 'sha256':
      return nobleSha256;
    case 'sha384':
      return nobleSha384;
    case 'sha512':
      return nobleSha512;
    case 'sha3-256':
      return nobleSha3_256;
    default:
      throw new Error(`Unsupported KDF hash algorithm: ${String(hash)}`);
  }
}

function toSafeBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(bytes);
}

function sm3HmacBytes(key: Uint8Array, message: Uint8Array): Uint8Array {
  if (nodeSupportsHash('sm3')) {
    const nc = getNodeCrypto();
    return new Uint8Array(nc.createHmac('sm3', key).update(message).digest());
  }
  const actualKey = key.length > SM3_BLOCK_LEN
    ? new SM3HashState().update(key).digestBytes()
    : key;
  const paddedKey = new Uint8Array(SM3_BLOCK_LEN);
  paddedKey.set(actualKey, 0);

  const ipad = new Uint8Array(SM3_BLOCK_LEN);
  const opad = new Uint8Array(SM3_BLOCK_LEN);
  for (let i = 0; i < SM3_BLOCK_LEN; i++) {
    ipad[i] = paddedKey[i] ^ 0x36;
    opad[i] = paddedKey[i] ^ 0x5c;
  }
  const inner = new SM3HashState().update(ipad).update(message).digestBytes();
  return new SM3HashState().update(opad).update(inner).digestBytes();
}

function hkdfExtractSm3(ikm: Uint8Array, salt?: Uint8Array): Uint8Array {
  const effectiveSalt = salt && salt.length > 0 ? salt : new Uint8Array(SM3_OUTPUT_LEN);
  return sm3HmacBytes(effectiveSalt, ikm);
}

function hkdfExpandSm3(prk: Uint8Array, info: Uint8Array | undefined, length: number): Uint8Array {
  if (prk.length < SM3_OUTPUT_LEN) {
    throw new Error(`Invalid HKDF-SM3 PRK length: expected at least ${SM3_OUTPUT_LEN} bytes`);
  }
  const maxLen = 255 * SM3_OUTPUT_LEN;
  assertPositiveInt(length, 1, maxLen, 'HKDF output length');
  const infoBytes = info ?? new Uint8Array(0);
  const blocks = Math.ceil(length / SM3_OUTPUT_LEN);
  const okm = new Uint8Array(blocks * SM3_OUTPUT_LEN);
  let prev: Uint8Array = new Uint8Array(0);
  const counter = new Uint8Array(1);

  for (let i = 1; i <= blocks; i++) {
    counter[0] = i;
    const msg = new Uint8Array(prev.length + infoBytes.length + 1);
    msg.set(prev, 0);
    msg.set(infoBytes, prev.length);
    msg.set(counter, prev.length + infoBytes.length);
    prev = sm3HmacBytes(prk, msg);
    okm.set(prev, (i - 1) * SM3_OUTPUT_LEN);
  }
  return okm.slice(0, length);
}

function pbkdf2Sm3Fallback(password: Uint8Array, salt: Uint8Array, iterations: number, length: number): Uint8Array {
  const blocks = Math.ceil(length / SM3_OUTPUT_LEN);
  const derived = new Uint8Array(blocks * SM3_OUTPUT_LEN);
  const saltWithIndex = new Uint8Array(salt.length + 4);
  saltWithIndex.set(salt, 0);
  const view = new DataView(saltWithIndex.buffer);

  for (let block = 1; block <= blocks; block++) {
    view.setUint32(salt.length, block, false);
    let u = sm3HmacBytes(password, saltWithIndex);
    const t = new Uint8Array(u);
    for (let iter = 2; iter <= iterations; iter++) {
      u = sm3HmacBytes(password, u);
      for (let j = 0; j < SM3_OUTPUT_LEN; j++) {
        t[j] ^= u[j];
      }
    }
    derived.set(t, (block - 1) * SM3_OUTPUT_LEN);
  }
  return derived.slice(0, length);
}

/**
 * 执行 RFC 5869 HKDF Extract 阶段，生成固定长度伪随机密钥（PRK）。
 *
 * @param hash - 底层哈希算法（`'sm3' | 'sha256' | 'sha384' | 'sha512' | 'sha3-256'`）
 * @param ikm - 输入密钥材料（高熵共享密钥或主密钥，禁止直接传低熵明文口令）
 * @param salt - 可选盐值字节；未传或为空时按 RFC 5869 使用全零 HashLen 字节
 * @returns 伪随机密钥 PRK 字节数组
 * @throws 参数类型或哈希标识不受支持时抛出错误
 */
export function hkdfExtract(
  hash: KdfHashAlgorithm,
  ikm: Uint8Array,
  salt?: Uint8Array,
): Uint8Array {
  const nativeIkm = ensureBytes(ikm, 'HKDF ikm');
  const nativeSalt = salt !== undefined ? ensureBytes(salt, 'HKDF salt') : undefined;
  const hLen = hashOutputLength(hash);
  if (nodeSupportsHash(hash)) {
    const effectiveSalt = nativeSalt && nativeSalt.length > 0 ? nativeSalt : new Uint8Array(hLen);
    return new Uint8Array(getNodeCrypto().createHmac(hash, effectiveSalt).update(nativeIkm).digest());
  }
  if (hash === 'sm3') {
    return hkdfExtractSm3(nativeIkm, nativeSalt);
  }
  const h = resolveNobleHash(hash);
  return nobleHkdfExtract(h, nativeIkm, nativeSalt && nativeSalt.length > 0 ? nativeSalt : undefined);
}

/**
 * 执行 RFC 5869 HKDF Expand 阶段，从 PRK 扩展出指定长度的子密钥（OKM）。
 *
 * @param hash - 底层哈希算法
 * @param prk - Extract 阶段生成的伪随机密钥（长度不少于对应哈希输出长度）
 * @param info - 可选上下文与协议绑定标签字节
 * @param length - 目标输出密钥字节长度（`1 .. 255 * HashLen`）
 * @returns 派生出的 `length` 字节密钥材料
 * @throws `prk` 过短、`length` 越界或参数类型非法时抛出错误
 */
export function hkdfExpand(
  hash: KdfHashAlgorithm,
  prk: Uint8Array,
  info: Uint8Array | undefined,
  length: number,
): Uint8Array {
  const nativePrk = ensureBytes(prk, 'HKDF prk');
  const nativeInfo = info !== undefined ? ensureBytes(info, 'HKDF info') : undefined;
  const hLen = hashOutputLength(hash);
  if (nativePrk.length < hLen) {
    throw new Error(`Invalid HKDF PRK length: expected at least ${hLen} bytes`);
  }
  assertPositiveInt(length, 1, 255 * hLen, 'HKDF output length');
  if (hash === 'sm3') {
    return hkdfExpandSm3(nativePrk, nativeInfo, length);
  }
  const h = resolveNobleHash(hash);
  return nobleHkdfExpand(h, nativePrk, nativeInfo, length);
}

/**
 * 执行完整 RFC 5869 HKDF（Extract-and-Expand）密钥派生。Node.js 下优先调用 `crypto.hkdfSync`（含 `'sm3'`）。
 *
 * @param hash - 底层哈希算法（`'sm3' | 'sha256' | 'sha384' | 'sha512' | 'sha3-256'`）
 * @param ikm - 输入密钥材料字节
 * @param salt - 可选盐值字节
 * @param info - 可选上下文绑定字节（推荐包含协议版本与用途域分隔符）
 * @param length - 目标输出密钥字节长度
 * @returns 派生出的 `length` 字节密钥材料
 * @throws 参数类型、`length` 越界或哈希算法非法时抛出错误
 */
export function hkdf(
  hash: KdfHashAlgorithm,
  ikm: Uint8Array,
  salt: Uint8Array | undefined,
  info: Uint8Array | undefined,
  length: number,
): Uint8Array {
  const nativeIkm = ensureBytes(ikm, 'HKDF ikm');
  const nativeSalt = salt !== undefined ? ensureBytes(salt, 'HKDF salt') : undefined;
  const nativeInfo = info !== undefined ? ensureBytes(info, 'HKDF info') : undefined;
  const hLen = hashOutputLength(hash);
  assertPositiveInt(length, 1, 255 * hLen, 'HKDF output length');

  const nc = getNodeCrypto();
  if (nc && typeof nc.hkdfSync === 'function' && nodeSupportsHash(hash)) {
    const buf = nc.hkdfSync(
      hash,
      nativeIkm,
      nativeSalt ?? new Uint8Array(0),
      nativeInfo ?? new Uint8Array(0),
      length,
    );
    return new Uint8Array(buf);
  }

  if (hash === 'sm3') {
    return hkdfExpandSm3(hkdfExtractSm3(nativeIkm, nativeSalt), nativeInfo, length);
  }
  const h = resolveNobleHash(hash);
  return nobleHkdf(h, nativeIkm, nativeSalt && nativeSalt.length > 0 ? nativeSalt : undefined, nativeInfo, length);
}

/**
 * 异步执行 RFC 5869 HKDF（浏览器 `WebCrypto` 支持 `SHA-256/384/512` 时优先调用原生 `crypto.subtle`）。
 *
 * @param hash - 底层哈希算法
 * @param ikm - 输入密钥材料字节
 * @param salt - 可选盐值字节
 * @param info - 可选上下文绑定字节
 * @param length - 目标输出密钥字节长度
 * @returns 解析为派生密钥字节数组的 Promise
 * @throws 参数类型、`length` 越界或哈希算法非法时抛出错误
 */
export async function hkdfAsync(
  hash: KdfHashAlgorithm,
  ikm: Uint8Array,
  salt: Uint8Array | undefined,
  info: Uint8Array | undefined,
  length: number,
): Promise<Uint8Array> {
  const ikmSnap = toSafeBufferSource(ensureBytes(ikm, 'HKDF ikm'));
  const saltSnap = salt !== undefined ? toSafeBufferSource(ensureBytes(salt, 'HKDF salt')) : undefined;
  const infoSnap = info !== undefined ? toSafeBufferSource(ensureBytes(info, 'HKDF info')) : undefined;
  const hLen = hashOutputLength(hash);
  assertPositiveInt(length, 1, 255 * hLen, 'HKDF output length');

  const webHash = webCryptoHashName(hash);
  const subtle = getSubtleCrypto();
  if (subtle && webHash && ikmSnap.length > 0) {
    const baseKey = await subtle.importKey('raw', ikmSnap, 'HKDF', false, ['deriveBits']);
    const bits = await subtle.deriveBits(
      {
        name: 'HKDF',
        hash: webHash,
        salt: saltSnap && saltSnap.length > 0 ? saltSnap : new Uint8Array(hLen),
        info: infoSnap ?? new Uint8Array(0),
      },
      baseKey,
      length * 8,
    );
    return new Uint8Array(bits);
  }
  return hkdf(hash, ikmSnap, saltSnap, infoSnap, length);
}

/**
 * 执行 RFC 8018 PBKDF2 口令密钥派生。Node.js 下优先调用 `crypto.pbkdf2Sync`（含 `'sm3'`）。
 *
 * @param hash - 底层哈希算法（`'sm3' | 'sha256' | 'sha384' | 'sha512' | 'sha3-256'`）
 * @param password - 口令原始字节（调用方可用 `stringToBytes` 将 UTF-8 口令编码为字节）
 * @param salt - 盐值字节（长度不少于 8 字节，推荐 16 字节随机盐）
 * @param iterations - 迭代次数（必须 `>= 1000`；在线认证建议 `>= 600000` 或优先使用 {@link argon2id}）
 * @param length - 目标输出字节数（`1..1024`）
 * @returns 派生出的 `length` 字节密钥
 * @throws 盐过短、迭代次数小于 1000 或参数类型非法时抛出错误
 */
export function pbkdf2(
  hash: KdfHashAlgorithm,
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  length: number,
): Uint8Array {
  const nativePassword = ensureBytes(password, 'PBKDF2 password');
  const nativeSalt = ensureBytes(salt, 'PBKDF2 salt');
  hashOutputLength(hash);
  if (nativeSalt.length < 8) {
    throw new Error(`Invalid PBKDF2 salt length: expected at least 8 bytes, received ${nativeSalt.length}`);
  }
  assertPositiveInt(iterations, 1000, 100_000_000, 'PBKDF2 iterations');
  assertPositiveInt(length, 1, 1024, 'PBKDF2 output length');

  const nc = getNodeCrypto();
  if (nc && typeof nc.pbkdf2Sync === 'function' && nodeSupportsHash(hash)) {
    return new Uint8Array(nc.pbkdf2Sync(nativePassword, nativeSalt, iterations, length, hash));
  }

  if (hash === 'sm3') {
    return pbkdf2Sm3Fallback(nativePassword, nativeSalt, iterations, length);
  }
  const h = resolveNobleHash(hash);
  return noblePbkdf2(h, nativePassword, nativeSalt, { c: iterations, dkLen: length });
}

/**
 * 异步执行 RFC 8018 PBKDF2（浏览器优先调用 `WebCrypto` `crypto.subtle`，Node 优先使用异步线程池 `crypto.pbkdf2`）。
 *
 * @param hash - 底层哈希算法
 * @param password - 口令原始字节
 * @param salt - 盐值字节（长度不少于 8 字节）
 * @param iterations - 迭代次数（`>= 1000`）
 * @param length - 目标输出字节数（`1..1024`）
 * @returns 解析为派生密钥字节数组的 Promise
 * @throws 参数违反长度或迭代次数约束时抛出错误
 */
export async function pbkdf2Async(
  hash: KdfHashAlgorithm,
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  length: number,
): Promise<Uint8Array> {
  const passwordSnap = toSafeBufferSource(ensureBytes(password, 'PBKDF2 password'));
  try {
    const saltSnap = toSafeBufferSource(ensureBytes(salt, 'PBKDF2 salt'));
    hashOutputLength(hash);
    if (saltSnap.length < 8) {
      throw new Error(`Invalid PBKDF2 salt length: expected at least 8 bytes, received ${saltSnap.length}`);
    }
    assertPositiveInt(iterations, 1000, 100_000_000, 'PBKDF2 iterations');
    assertPositiveInt(length, 1, 1024, 'PBKDF2 output length');
    const webHash = webCryptoHashName(hash);
    const subtle = getSubtleCrypto();
    if (subtle && webHash && passwordSnap.length > 0) {
      const baseKey = await subtle.importKey('raw', passwordSnap, 'PBKDF2', false, ['deriveBits']);
      const bits = await subtle.deriveBits(
        {
          name: 'PBKDF2',
          hash: webHash,
          salt: saltSnap,
          iterations,
        },
        baseKey,
        length * 8,
      );
      return new Uint8Array(bits);
    }

    const nc = getNodeCrypto();
    if (nc && typeof nc.pbkdf2 === 'function' && nodeSupportsHash(hash)) {
      return await new Promise<Uint8Array>((resolve, reject) => {
        nc.pbkdf2(passwordSnap, saltSnap, iterations, length, hash, (err: Error | null, derivedKey: Uint8Array) => {
          if (err) reject(err);
          else resolve(new Uint8Array(derivedKey));
        });
      });
    }

    if (hash === 'sm3') {
      return pbkdf2Sm3Fallback(passwordSnap, saltSnap, iterations, length);
    }
    const h = resolveNobleHash(hash);
    return await noblePbkdf2Async(h, passwordSnap, saltSnap, { c: iterations, dkLen: length });
  } finally {
    passwordSnap.fill(0);
  }
}

function validateArgon2Params(password: Uint8Array, salt: Uint8Array, options: Argon2idOptions) {
  const nativePassword = ensureBytes(password, 'Argon2id password');
  const nativeSalt = ensureBytes(salt, 'Argon2id salt');
  if (nativeSalt.length < 8) {
    throw new Error(`Invalid Argon2id salt length: expected at least 8 bytes, received ${nativeSalt.length}`);
  }
  const timeCost = options.timeCost ?? 3;
  const parallelism = options.parallelism ?? 1;
  const memoryCostKiB = options.memoryCostKiB ?? 65536;
  const tagLength = options.tagLength ?? 32;

  assertPositiveInt(timeCost, 1, 1_000_000, 'Argon2id timeCost');
  assertPositiveInt(parallelism, 1, 255, 'Argon2id parallelism');
  assertPositiveInt(memoryCostKiB, 8 * parallelism, 4_194_304, 'Argon2id memoryCostKiB');
  assertPositiveInt(tagLength, 4, 1024, 'Argon2id tagLength');
  const nativeSecret = options.secret !== undefined ? ensureBytes(options.secret, 'Argon2id secret') : undefined;
  const nativeAd = options.associatedData !== undefined
    ? ensureBytes(options.associatedData, 'Argon2id associatedData')
    : undefined;

  return {
    nativePassword,
    nativeSalt,
    nativeSecret,
    nativeAd,
    timeCost,
    parallelism,
    memoryCostKiB,
    tagLength,
  };
}

/**
 * 执行 RFC 9106 Argon2id（v0x13）内存硬口令哈希与密钥派生。
 * Node 24.7+ 下优先调用 `node:crypto.argon2Sync` 原生实现，其余环境自动使用 `@noble/hashes/argon2`。
 *
 * @param password - 口令原始字节
 * @param salt - 盐值字节（长度不少于 8 字节，推荐 16 字节随机盐）
 * @param options - 可选时间、内存、并行度与标签长度参数（默认 `t=3, m=65536 KiB, p=1, tagLength=32`）
 * @returns 派生出的 `tagLength` 字节输出
 * @throws 盐长度不足 8 字节，或时间/内存/并行度违反 RFC 9106 约束时抛出错误
 */
export function argon2id(
  password: Uint8Array,
  salt: Uint8Array,
  options: Argon2idOptions = {},
): Uint8Array {
  const {
    nativePassword,
    nativeSalt,
    nativeSecret,
    nativeAd,
    timeCost,
    parallelism,
    memoryCostKiB,
    tagLength,
  } = validateArgon2Params(password, salt, options);

  if (nodeSupportsArgon2id()) {
    const nc = getNodeCrypto();
    const res = nc.argon2Sync('argon2id', {
      message: nativePassword,
      nonce: nativeSalt,
      parallelism,
      tagLength,
      memory: memoryCostKiB,
      passes: timeCost,
      ...(nativeSecret ? { secret: nativeSecret } : {}),
      ...(nativeAd ? { associatedData: nativeAd } : {}),
    });
    return new Uint8Array(res);
  }

  return nobleArgon2id(nativePassword, nativeSalt, {
    t: timeCost,
    m: memoryCostKiB,
    p: parallelism,
    dkLen: tagLength,
    version: 0x13,
    ...(nativeSecret ? { key: nativeSecret } : {}),
    ...(nativeAd ? { personalization: nativeAd } : {}),
  });
}

/**
 * 异步执行 RFC 9106 Argon2id（Node 24.7+ 调用 libuv 线程池 `crypto.argon2`，浏览器采用分片让出事件循环的异步实现）。
 *
 * @param password - 口令原始字节
 * @param salt - 盐值字节（长度不少于 8 字节）
 * @param options - 可选时间、内存、并行度与标签长度参数
 * @returns 解析为派生密钥字节数组的 Promise
 * @throws 参数违反 RFC 9106 约束时抛出错误
 */
export async function argon2idAsync(
  password: Uint8Array,
  salt: Uint8Array,
  options: Argon2idOptions = {},
): Promise<Uint8Array> {
  const {
    nativePassword,
    nativeSalt,
    nativeSecret,
    nativeAd,
    timeCost,
    parallelism,
    memoryCostKiB,
    tagLength,
  } = validateArgon2Params(password, salt, options);

  const passwordSnap = toSafeBufferSource(nativePassword);
  const saltSnap = toSafeBufferSource(nativeSalt);
  const secretSnap = nativeSecret ? toSafeBufferSource(nativeSecret) : undefined;
  const adSnap = nativeAd ? toSafeBufferSource(nativeAd) : undefined;

  try {
    if (nodeSupportsArgon2id()) {
      const nc = getNodeCrypto();
      if (typeof nc.argon2 === 'function') {
        return await new Promise<Uint8Array>((resolve, reject) => {
          nc.argon2(
            'argon2id',
            {
              message: passwordSnap,
              nonce: saltSnap,
              parallelism,
              tagLength,
              memory: memoryCostKiB,
              passes: timeCost,
              ...(secretSnap ? { secret: secretSnap } : {}),
              ...(adSnap ? { associatedData: adSnap } : {}),
            },
            (err: Error | null, derived: Uint8Array) => {
              if (err) reject(err);
              else resolve(new Uint8Array(derived));
            },
          );
        });
      }
    }

    return await nobleArgon2idAsync(passwordSnap, saltSnap, {
      t: timeCost,
      m: memoryCostKiB,
      p: parallelism,
      dkLen: tagLength,
      version: 0x13,
      ...(secretSnap ? { key: secretSnap } : {}),
      ...(adSnap ? { personalization: adSnap } : {}),
    });
  } finally {
    passwordSnap.fill(0);
    secretSnap?.fill(0);
  }
}
