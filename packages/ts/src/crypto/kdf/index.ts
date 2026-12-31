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
import { hmac as nobleHmac } from '@noble/hashes/hmac.js';
import { pbkdf2 as noblePbkdf2, pbkdf2Async as noblePbkdf2Async } from '@noble/hashes/pbkdf2.js';
import {
  sha256 as nobleSha256,
  sha384 as nobleSha384,
  sha512 as nobleSha512,
} from '@noble/hashes/sha2.js';
import {
  sha3_256 as nobleSha3_256,
  sha3_384 as nobleSha3_384,
  sha3_512 as nobleSha3_512,
  shake128 as nobleShake128,
  shake256 as nobleShake256,
} from '@noble/hashes/sha3.js';
import {
  getNodeCrypto,
  getSubtleCrypto,
  nodeSupportsArgon2id,
  nodeSupportsHash,
} from '../../core/runtime-crypto';
import { SM3HashState } from '../sm3';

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

function assertUint8Array(value: unknown, label: string): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new Error(`Invalid ${label}: expected Uint8Array`);
  }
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
 * 计算 FIPS 202 SHA3-256 摘要（32 字节）。Node.js 下优先委托 `node:crypto`。
 *
 * @param data - 输入原始字节
 * @returns 32 字节 SHA3-256 摘要
 * @throws `data` 不是 `Uint8Array` 时抛出错误
 */
export function sha3_256(data: Uint8Array): Uint8Array {
  assertUint8Array(data, 'SHA3-256 input');
  if (nodeSupportsHash('sha3-256')) {
    return new Uint8Array(getNodeCrypto().createHash('sha3-256').update(data).digest());
  }
  return nobleSha3_256(data);
}

/**
 * 计算 FIPS 202 SHA3-384 摘要（48 字节）。Node.js 下优先委托 `node:crypto`。
 *
 * @param data - 输入原始字节
 * @returns 48 字节 SHA3-384 摘要
 * @throws `data` 不是 `Uint8Array` 时抛出错误
 */
export function sha3_384(data: Uint8Array): Uint8Array {
  assertUint8Array(data, 'SHA3-384 input');
  if (nodeSupportsHash('sha3-384')) {
    return new Uint8Array(getNodeCrypto().createHash('sha3-384').update(data).digest());
  }
  return nobleSha3_384(data);
}

/**
 * 计算 FIPS 202 SHA3-512 摘要（64 字节）。Node.js 下优先委托 `node:crypto`。
 *
 * @param data - 输入原始字节
 * @returns 64 字节 SHA3-512 摘要
 * @throws `data` 不是 `Uint8Array` 时抛出错误
 */
export function sha3_512(data: Uint8Array): Uint8Array {
  assertUint8Array(data, 'SHA3-512 input');
  if (nodeSupportsHash('sha3-512')) {
    return new Uint8Array(getNodeCrypto().createHash('sha3-512').update(data).digest());
  }
  return nobleSha3_512(data);
}

/**
 * 计算 FIPS 202 SHAKE128 可扩展输出（XOF）。Node.js 下优先委托 `node:crypto`。
 *
 * @param data - 输入原始字节
 * @param outputLength - 输出字节长度（默认 `32`，范围 `1..65536`）
 * @returns 指定长度的 SHAKE128 输出字节
 * @throws 参数类型或 `outputLength` 越界时抛出错误
 */
export function shake128(data: Uint8Array, outputLength = 32): Uint8Array {
  assertUint8Array(data, 'SHAKE128 input');
  assertPositiveInt(outputLength, 1, 65536, 'SHAKE128 outputLength');
  if (nodeSupportsHash('shake128')) {
    return new Uint8Array(getNodeCrypto().createHash('shake128', { outputLength }).update(data).digest());
  }
  return nobleShake128(data, { dkLen: outputLength });
}

/**
 * 计算 FIPS 202 SHAKE256 可扩展输出（XOF）。Node.js 下优先委托 `node:crypto`。
 *
 * @param data - 输入原始字节
 * @param outputLength - 输出字节长度（默认 `64`，范围 `1..65536`）
 * @returns 指定长度的 SHAKE256 输出字节
 * @throws 参数类型或 `outputLength` 越界时抛出错误
 */
export function shake256(data: Uint8Array, outputLength = 64): Uint8Array {
  assertUint8Array(data, 'SHAKE256 input');
  assertPositiveInt(outputLength, 1, 65536, 'SHAKE256 outputLength');
  if (nodeSupportsHash('shake256')) {
    return new Uint8Array(getNodeCrypto().createHash('shake256', { outputLength }).update(data).digest());
  }
  return nobleShake256(data, { dkLen: outputLength });
}

/**
 * 计算 HMAC-SHA3-256（32 字节）。Node.js 下优先委托 `node:crypto`。
 *
 * @param key - HMAC 密钥字节
 * @param data - 待认证消息字节
 * @returns 32 字节消息认证码
 * @throws `key` 或 `data` 不是 `Uint8Array` 时抛出错误
 */
export function hmacSha3_256(key: Uint8Array, data: Uint8Array): Uint8Array {
  assertUint8Array(key, 'HMAC-SHA3-256 key');
  assertUint8Array(data, 'HMAC-SHA3-256 data');
  if (nodeSupportsHash('sha3-256')) {
    return new Uint8Array(getNodeCrypto().createHmac('sha3-256', key).update(data).digest());
  }
  return nobleHmac(nobleSha3_256, key, data);
}

/**
 * 计算 HMAC-SHA3-384（48 字节）。Node.js 下优先委托 `node:crypto`。
 *
 * @param key - HMAC 密钥字节
 * @param data - 待认证消息字节
 * @returns 48 字节消息认证码
 * @throws `key` 或 `data` 不是 `Uint8Array` 时抛出错误
 */
export function hmacSha3_384(key: Uint8Array, data: Uint8Array): Uint8Array {
  assertUint8Array(key, 'HMAC-SHA3-384 key');
  assertUint8Array(data, 'HMAC-SHA3-384 data');
  if (nodeSupportsHash('sha3-384')) {
    return new Uint8Array(getNodeCrypto().createHmac('sha3-384', key).update(data).digest());
  }
  return nobleHmac(nobleSha3_384, key, data);
}

/**
 * 计算 HMAC-SHA3-512（64 字节）。Node.js 下优先委托 `node:crypto`。
 *
 * @param key - HMAC 密钥字节
 * @param data - 待认证消息字节
 * @returns 64 字节消息认证码
 * @throws `key` 或 `data` 不是 `Uint8Array` 时抛出错误
 */
export function hmacSha3_512(key: Uint8Array, data: Uint8Array): Uint8Array {
  assertUint8Array(key, 'HMAC-SHA3-512 key');
  assertUint8Array(data, 'HMAC-SHA3-512 data');
  if (nodeSupportsHash('sha3-512')) {
    return new Uint8Array(getNodeCrypto().createHmac('sha3-512', key).update(data).digest());
  }
  return nobleHmac(nobleSha3_512, key, data);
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
  assertUint8Array(ikm, 'HKDF ikm');
  if (salt !== undefined) assertUint8Array(salt, 'HKDF salt');
  const hLen = hashOutputLength(hash);
  if (nodeSupportsHash(hash)) {
    const effectiveSalt = salt && salt.length > 0 ? salt : new Uint8Array(hLen);
    return new Uint8Array(getNodeCrypto().createHmac(hash, effectiveSalt).update(ikm).digest());
  }
  if (hash === 'sm3') {
    return hkdfExtractSm3(ikm, salt);
  }
  const h = resolveNobleHash(hash);
  return nobleHkdfExtract(h, ikm, salt && salt.length > 0 ? salt : undefined);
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
  assertUint8Array(prk, 'HKDF prk');
  if (info !== undefined) assertUint8Array(info, 'HKDF info');
  const hLen = hashOutputLength(hash);
  if (prk.length < hLen) {
    throw new Error(`Invalid HKDF PRK length: expected at least ${hLen} bytes`);
  }
  assertPositiveInt(length, 1, 255 * hLen, 'HKDF output length');
  if (hash === 'sm3') {
    return hkdfExpandSm3(prk, info, length);
  }
  const h = resolveNobleHash(hash);
  return nobleHkdfExpand(h, prk, info, length);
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
  assertUint8Array(ikm, 'HKDF ikm');
  if (salt !== undefined) assertUint8Array(salt, 'HKDF salt');
  if (info !== undefined) assertUint8Array(info, 'HKDF info');
  const hLen = hashOutputLength(hash);
  assertPositiveInt(length, 1, 255 * hLen, 'HKDF output length');

  const nc = getNodeCrypto();
  if (nc && typeof nc.hkdfSync === 'function' && nodeSupportsHash(hash)) {
    const buf = nc.hkdfSync(
      hash,
      ikm,
      salt ?? new Uint8Array(0),
      info ?? new Uint8Array(0),
      length,
    );
    return new Uint8Array(buf);
  }

  if (hash === 'sm3') {
    return hkdfExpandSm3(hkdfExtractSm3(ikm, salt), info, length);
  }
  const h = resolveNobleHash(hash);
  return nobleHkdf(h, ikm, salt && salt.length > 0 ? salt : undefined, info, length);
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
  assertUint8Array(ikm, 'HKDF ikm');
  if (salt !== undefined) assertUint8Array(salt, 'HKDF salt');
  if (info !== undefined) assertUint8Array(info, 'HKDF info');
  const hLen = hashOutputLength(hash);
  assertPositiveInt(length, 1, 255 * hLen, 'HKDF output length');

  const webHash = webCryptoHashName(hash);
  const subtle = getSubtleCrypto();
  if (subtle && webHash && ikm.length > 0) {
    const baseKey = await subtle.importKey('raw', toSafeBufferSource(ikm), 'HKDF', false, ['deriveBits']);
    const bits = await subtle.deriveBits(
      {
        name: 'HKDF',
        hash: webHash,
        salt: toSafeBufferSource(salt && salt.length > 0 ? salt : new Uint8Array(hLen)),
        info: toSafeBufferSource(info ?? new Uint8Array(0)),
      },
      baseKey,
      length * 8,
    );
    return new Uint8Array(bits);
  }
  return hkdf(hash, ikm, salt, info, length);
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
  assertUint8Array(password, 'PBKDF2 password');
  assertUint8Array(salt, 'PBKDF2 salt');
  hashOutputLength(hash);
  if (salt.length < 8) {
    throw new Error(`Invalid PBKDF2 salt length: expected at least 8 bytes, received ${salt.length}`);
  }
  assertPositiveInt(iterations, 1000, 100_000_000, 'PBKDF2 iterations');
  assertPositiveInt(length, 1, 1024, 'PBKDF2 output length');

  const nc = getNodeCrypto();
  if (nc && typeof nc.pbkdf2Sync === 'function' && nodeSupportsHash(hash)) {
    return new Uint8Array(nc.pbkdf2Sync(password, salt, iterations, length, hash));
  }

  if (hash === 'sm3') {
    return pbkdf2Sm3Fallback(password, salt, iterations, length);
  }
  const h = resolveNobleHash(hash);
  return noblePbkdf2(h, password, salt, { c: iterations, dkLen: length });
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
  assertUint8Array(password, 'PBKDF2 password');
  assertUint8Array(salt, 'PBKDF2 salt');
  hashOutputLength(hash);
  if (salt.length < 8) {
    throw new Error(`Invalid PBKDF2 salt length: expected at least 8 bytes, received ${salt.length}`);
  }
  assertPositiveInt(iterations, 1000, 100_000_000, 'PBKDF2 iterations');
  assertPositiveInt(length, 1, 1024, 'PBKDF2 output length');

  const webHash = webCryptoHashName(hash);
  const subtle = getSubtleCrypto();
  if (subtle && webHash && password.length > 0) {
    const baseKey = await subtle.importKey('raw', toSafeBufferSource(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await subtle.deriveBits(
      {
        name: 'PBKDF2',
        hash: webHash,
        salt: toSafeBufferSource(salt),
        iterations,
      },
      baseKey,
      length * 8,
    );
    return new Uint8Array(bits);
  }

  const nc = getNodeCrypto();
  if (nc && typeof nc.pbkdf2 === 'function' && nodeSupportsHash(hash)) {
    return new Promise<Uint8Array>((resolve, reject) => {
      nc.pbkdf2(password, salt, iterations, length, hash, (err: Error | null, derivedKey: Uint8Array) => {
        if (err) reject(err);
        else resolve(new Uint8Array(derivedKey));
      });
    });
  }

  if (hash === 'sm3') {
    return pbkdf2Sm3Fallback(password, salt, iterations, length);
  }
  const h = resolveNobleHash(hash);
  return noblePbkdf2Async(h, password, salt, { c: iterations, dkLen: length });
}

function validateArgon2Params(password: Uint8Array, salt: Uint8Array, options: Argon2idOptions) {
  assertUint8Array(password, 'Argon2id password');
  assertUint8Array(salt, 'Argon2id salt');
  if (salt.length < 8) {
    throw new Error(`Invalid Argon2id salt length: expected at least 8 bytes, received ${salt.length}`);
  }
  const timeCost = options.timeCost ?? 3;
  const parallelism = options.parallelism ?? 1;
  const memoryCostKiB = options.memoryCostKiB ?? 65536;
  const tagLength = options.tagLength ?? 32;

  assertPositiveInt(timeCost, 1, 1_000_000, 'Argon2id timeCost');
  assertPositiveInt(parallelism, 1, 255, 'Argon2id parallelism');
  assertPositiveInt(memoryCostKiB, 8 * parallelism, 4_194_304, 'Argon2id memoryCostKiB');
  assertPositiveInt(tagLength, 4, 1024, 'Argon2id tagLength');
  if (options.secret !== undefined) assertUint8Array(options.secret, 'Argon2id secret');
  if (options.associatedData !== undefined) assertUint8Array(options.associatedData, 'Argon2id associatedData');

  return { timeCost, parallelism, memoryCostKiB, tagLength };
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
  const { timeCost, parallelism, memoryCostKiB, tagLength } = validateArgon2Params(password, salt, options);

  if (nodeSupportsArgon2id()) {
    const nc = getNodeCrypto();
    const res = nc.argon2Sync('argon2id', {
      message: password,
      nonce: salt,
      parallelism,
      tagLength,
      memory: memoryCostKiB,
      passes: timeCost,
      ...(options.secret ? { secret: options.secret } : {}),
      ...(options.associatedData ? { associatedData: options.associatedData } : {}),
    });
    return new Uint8Array(res);
  }

  return nobleArgon2id(password, salt, {
    t: timeCost,
    m: memoryCostKiB,
    p: parallelism,
    dkLen: tagLength,
    version: 0x13,
    ...(options.secret ? { key: options.secret } : {}),
    ...(options.associatedData ? { personalization: options.associatedData } : {}),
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
  const { timeCost, parallelism, memoryCostKiB, tagLength } = validateArgon2Params(password, salt, options);

  if (nodeSupportsArgon2id()) {
    const nc = getNodeCrypto();
    if (typeof nc.argon2 === 'function') {
      return new Promise<Uint8Array>((resolve, reject) => {
        nc.argon2(
          'argon2id',
          {
            message: password,
            nonce: salt,
            parallelism,
            tagLength,
            memory: memoryCostKiB,
            passes: timeCost,
            ...(options.secret ? { secret: options.secret } : {}),
            ...(options.associatedData ? { associatedData: options.associatedData } : {}),
          },
          (err: Error | null, derived: Uint8Array) => {
            if (err) reject(err);
            else resolve(new Uint8Array(derived));
          },
        );
      });
    }
  }

  return nobleArgon2idAsync(password, salt, {
    t: timeCost,
    m: memoryCostKiB,
    p: parallelism,
    dkLen: tagLength,
    version: 0x13,
    ...(options.secret ? { key: options.secret } : {}),
    ...(options.associatedData ? { personalization: options.associatedData } : {}),
  });
}
