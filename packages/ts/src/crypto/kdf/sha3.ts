/**
 * FIPS 202 SHA-3 摘要、SHAKE 可扩展输出（XOF）与 HMAC-SHA3 独立子模块（零 Argon2 / 零后量子依赖）。
 */

import { hmac as nobleHmac } from '@noble/hashes/hmac.js';
import {
  sha3_256 as nobleSha3_256,
  sha3_384 as nobleSha3_384,
  sha3_512 as nobleSha3_512,
  shake128 as nobleShake128,
  shake256 as nobleShake256,
} from '@noble/hashes/sha3.js';
import { getNodeCrypto, nodeSupportsHash } from '../../core/runtime-crypto-base';
import { isBytes, toNativeBytes } from '../../core/utils';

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

/**
 * 计算 FIPS 202 SHA3-256 摘要（32 字节）。Node.js 下优先委托 `node:crypto`。
 *
 * @param data - 输入原始字节
 * @returns 32 字节 SHA3-256 摘要
 * @throws `data` 不是 `Uint8Array` 时抛出错误
 */
export function sha3_256(data: Uint8Array): Uint8Array {
  const nativeData = ensureBytes(data, 'SHA3-256 input');
  if (nodeSupportsHash('sha3-256')) {
    return new Uint8Array(getNodeCrypto().createHash('sha3-256').update(nativeData).digest());
  }
  return nobleSha3_256(nativeData);
}

/**
 * 计算 FIPS 202 SHA3-384 摘要（48 字节）。Node.js 下优先委托 `node:crypto`。
 *
 * @param data - 输入原始字节
 * @returns 48 字节 SHA3-384 摘要
 * @throws `data` 不是 `Uint8Array` 时抛出错误
 */
export function sha3_384(data: Uint8Array): Uint8Array {
  const nativeData = ensureBytes(data, 'SHA3-384 input');
  if (nodeSupportsHash('sha3-384')) {
    return new Uint8Array(getNodeCrypto().createHash('sha3-384').update(nativeData).digest());
  }
  return nobleSha3_384(nativeData);
}

/**
 * 计算 FIPS 202 SHA3-512 摘要（64 字节）。Node.js 下优先委托 `node:crypto`。
 *
 * @param data - 输入原始字节
 * @returns 64 字节 SHA3-512 摘要
 * @throws `data` 不是 `Uint8Array` 时抛出错误
 */
export function sha3_512(data: Uint8Array): Uint8Array {
  const nativeData = ensureBytes(data, 'SHA3-512 input');
  if (nodeSupportsHash('sha3-512')) {
    return new Uint8Array(getNodeCrypto().createHash('sha3-512').update(nativeData).digest());
  }
  return nobleSha3_512(nativeData);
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
  const nativeData = ensureBytes(data, 'SHAKE128 input');
  assertPositiveInt(outputLength, 1, 65536, 'SHAKE128 outputLength');
  if (nodeSupportsHash('shake128')) {
    return new Uint8Array(getNodeCrypto().createHash('shake128', { outputLength }).update(nativeData).digest());
  }
  return nobleShake128(nativeData, { dkLen: outputLength });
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
  const nativeData = ensureBytes(data, 'SHAKE256 input');
  assertPositiveInt(outputLength, 1, 65536, 'SHAKE256 outputLength');
  if (nodeSupportsHash('shake256')) {
    return new Uint8Array(getNodeCrypto().createHash('shake256', { outputLength }).update(nativeData).digest());
  }
  return nobleShake256(nativeData, { dkLen: outputLength });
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
  const nativeKey = ensureBytes(key, 'HMAC-SHA3-256 key');
  const nativeData = ensureBytes(data, 'HMAC-SHA3-256 data');
  if (nodeSupportsHash('sha3-256')) {
    return new Uint8Array(getNodeCrypto().createHmac('sha3-256', nativeKey).update(nativeData).digest());
  }
  return nobleHmac(nobleSha3_256, nativeKey, nativeData);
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
  const nativeKey = ensureBytes(key, 'HMAC-SHA3-384 key');
  const nativeData = ensureBytes(data, 'HMAC-SHA3-384 data');
  if (nodeSupportsHash('sha3-384')) {
    return new Uint8Array(getNodeCrypto().createHmac('sha3-384', nativeKey).update(nativeData).digest());
  }
  return nobleHmac(nobleSha3_384, nativeKey, nativeData);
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
  const nativeKey = ensureBytes(key, 'HMAC-SHA3-512 key');
  const nativeData = ensureBytes(data, 'HMAC-SHA3-512 data');
  if (nodeSupportsHash('sha3-512')) {
    return new Uint8Array(getNodeCrypto().createHmac('sha3-512', nativeKey).update(nativeData).digest());
  }
  return nobleHmac(nobleSha3_512, nativeKey, nativeData);
}
