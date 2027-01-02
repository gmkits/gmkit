/**
 * `gmkitx/hash` 统一字节级（Bytes-First）哈希、可扩展输出函数（XOF）与 HMAC 子路径（对齐 Java `cn.gmkit.hash`）。
 *
 * 包含算法：
 * - 国密 `SM3`：`sm3DigestBytes`、`sm3HmacBytes`、`SM3HashState`（Node 18~24+ 优先委托 OpenSSL 3 原生实现）
 * - `SHA-2`（FIPS 180-4）：`sha256Bytes`、`sha384Bytes`、`sha512Bytes`、`hmacSha256Bytes`、`hmacSha384Bytes`、`hmacSha512Bytes`
 *   及优先委托浏览器 `WebCrypto` `crypto.subtle` 的 `*Async` 异步接口
 * - `SHA-3` 与 `SHAKE`（FIPS 202）：`sha3_256`、`sha3_384`、`sha3_512`、`shake128`、`shake256`、`hmacSha3_256`、`hmacSha3_384`、`hmacSha3_512`
 */

import {
  digestBytes as sm3DigestBytesImpl,
  hmacBytes as sm3HmacBytesImpl,
  SM3HashState,
} from '../sm3';

/**
 * 计算国密 SM3 摘要并返回 32 字节原始输出。
 * @param data - 输入数据（UTF-8 字符串或 `Uint8Array`）
 * @returns 32 字节 SM3 摘要
 * @throws 输入类型不受支持或宿主文本编码器失败时抛出错误
 */
export function sm3DigestBytes(data: string | Uint8Array): Uint8Array {
  return sm3DigestBytesImpl(data);
}

/**
 * 计算国密 HMAC-SM3 并返回 32 字节原始输出。
 * @param key - HMAC 密钥（UTF-8 字符串或 `Uint8Array`）
 * @param data - 待认证消息（UTF-8 字符串或 `Uint8Array`）
 * @returns 32 字节 HMAC-SM3 输出
 * @throws 密钥或消息类型不受支持时抛出错误
 */
export function sm3HmacBytes(key: string | Uint8Array, data: string | Uint8Array): Uint8Array {
  return sm3HmacBytesImpl(key, data);
}

export { SM3HashState };

export {
  sha256Bytes,
  sha384Bytes,
  sha512Bytes,
  sha256BytesAsync,
  sha384BytesAsync,
  sha512BytesAsync,
  hmacSha256Bytes,
  hmacSha384Bytes,
  hmacSha512Bytes,
  hmacSha256BytesAsync,
  hmacSha384BytesAsync,
  hmacSha512BytesAsync,
} from '../sha';

export {
  sha3_256,
  sha3_384,
  sha3_512,
  shake128,
  shake256,
  hmacSha3_256,
  hmacSha3_384,
  hmacSha3_512,
} from '../kdf/sha3';
