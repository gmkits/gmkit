/**
 * 现代 256 位认证加密（AEAD）模块（Bytes-First 稳定契约，宿主原生优先）。
 *
 * 包含算法：
 * - AES-GCM（NIST SP 800-38D，支持 128/256 位密钥，默认推荐 256 位 AES-256-GCM）
 * - ChaCha20-Poly1305（RFC 8439，256 位密钥 + 96 位 Nonce）
 * - XChaCha20-Poly1305（draft-irtf-cfrg-xchacha，256 位密钥 + 192 位扩展 Nonce）
 *
 * 执行策略：
 * - 同步 API：在 Node.js 环境优先委托 `node:crypto`（AES-NI / ARMv8 硬件指令集与 OpenSSL 原生实现），浏览器同步场景自动回退 `@noble/ciphers`。
 * - 异步 `*Async` API：在浏览器 / Edge Worker / Node 环境优先委托 `WebCrypto`（`crypto.subtle`），不支持时自动回退同步路径。
 */

import { gcm } from '@noble/ciphers/aes.js';
import { chacha20poly1305, xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { getNodeCrypto, getSubtleCrypto, nodeSupportsCipher } from '../../core/runtime-crypto-base';
import { getRandomBytes, isBytes, toNativeBytes } from '../../core/utils';

/** AEAD 认证标签固定字节数（128 位）。 */
export const AEAD_TAG_LENGTH = 16;

/** AES-GCM 与 ChaCha20-Poly1305 标准 Nonce 字节数（96 位）。 */
export const AEAD_NONCE_LENGTH = 12;

/** XChaCha20-Poly1305 扩展 Nonce 字节数（192 位）。 */
export const XCHACHA20_NONCE_LENGTH = 24;

/** AEAD 256 位对称密钥字节数（32 字节）。 */
export const AEAD_KEY_256_LENGTH = 32;

/** 分离式 AEAD 加密结果（密文与 16 字节认证标签独立保存）。 */
export interface AeadDetachedResult {
  /** 不含认证标签的密文字节。 */
  ciphertext: Uint8Array;
  /** 16 字节认证标签（MAC / Tag）。 */
  tag: Uint8Array;
}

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

function ensureAesKey(key: Uint8Array): Uint8Array {
  const native = ensureBytes(key, 'AES-GCM key');
  if (native.length !== 16 && native.length !== 32) {
    throw new Error(`Invalid AES-GCM key length: expected 16 or 32 bytes, received ${native.length}`);
  }
  return native;
}

function normalizeOptionalAad(aad?: Uint8Array): Uint8Array | undefined {
  if (aad === undefined) return undefined;
  const native = ensureBytes(aad, 'aad');
  return native.length > 0 ? native : undefined;
}

function splitSealed(sealed: Uint8Array): AeadDetachedResult {
  const ctLen = sealed.length - AEAD_TAG_LENGTH;
  return {
    ciphertext: sealed.slice(0, ctLen),
    tag: sealed.slice(ctLen),
  };
}

function joinCiphertextAndTag(ciphertext: Uint8Array, tag: Uint8Array, algoLabel: string): Uint8Array {
  const nativeCt = ensureBytes(ciphertext, `${algoLabel} ciphertext`);
  const nativeTag = ensureExactLength(tag, AEAD_TAG_LENGTH, `${algoLabel} tag`);
  const combined = new Uint8Array(nativeCt.length + AEAD_TAG_LENGTH);
  combined.set(nativeCt, 0);
  combined.set(nativeTag, nativeCt.length);
  return combined;
}

function concatChunks(a: Uint8Array, b: Uint8Array, c?: Uint8Array): Uint8Array {
  const total = a.length + b.length + (c ? c.length : 0);
  const out = new Uint8Array(total);
  out.set(a, 0);
  out.set(b, a.length);
  if (c) out.set(c, a.length + b.length);
  return out;
}

function toSafeBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(bytes);
}

/**
 * 生成 AES-GCM 随机密钥。
 *
 * @param bits - 密钥位数，支持 `256`（默认，32 字节）或 `128`（16 字节）
 * @returns 随机密钥字节数组
 * @throws 当 `bits` 不是 128 或 256，或运行环境缺少安全随机源时抛出错误
 */
export function aesGcmGenerateKey(bits: 128 | 256 = 256): Uint8Array {
  if (bits !== 128 && bits !== 256) {
    throw new Error(`Unsupported AES-GCM key size: ${String(bits)} bits (expected 128 or 256)`);
  }
  return getRandomBytes(bits >>> 3);
}

/**
 * 生成 12 字节 AES-GCM 随机 Nonce。
 *
 * @returns 12 字节随机 Nonce
 * @throws 运行环境缺少安全随机源时抛出错误
 */
export function aesGcmGenerateNonce(): Uint8Array {
  return getRandomBytes(AEAD_NONCE_LENGTH);
}

/**
 * 使用 AES-GCM（128 或 256 位密钥）加密并返回合并格式 `ciphertext || tag(16B)`。
 * Node.js 下优先调用 `node:crypto` 原生实现。
 *
 * @param key - 16 字节（AES-128）或 32 字节（AES-256）密钥
 * @param nonce - 12 字节不重复 Nonce
 * @param plaintext - 待加密原始明文字节
 * @param aad - 可选附加认证数据（不加密但参与完整性绑定）
 * @returns 末尾附带 16 字节认证标签的密文字节
 * @throws 密钥、Nonce 或参数类型非法时抛出错误
 */
export function aesGcmSeal(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  const nativeKey = ensureAesKey(key);
  const nativeNonce = ensureExactLength(nonce, AEAD_NONCE_LENGTH, 'AES-GCM nonce');
  const nativePt = ensureBytes(plaintext, 'AES-GCM plaintext');
  const cleanAad = normalizeOptionalAad(aad);

  const cipherName = nativeKey.length === 32 ? 'aes-256-gcm' : 'aes-128-gcm';
  if (nodeSupportsCipher(cipherName)) {
    const nc = getNodeCrypto();
    const cipher = nc.createCipheriv(cipherName, nativeKey, nativeNonce, { authTagLength: AEAD_TAG_LENGTH });
    if (cleanAad) cipher.setAAD(cleanAad);
    const p1 = cipher.update(nativePt);
    const p2 = cipher.final();
    const tag = cipher.getAuthTag();
    return concatChunks(p1, p2, tag);
  }
  return gcm(nativeKey, nativeNonce, cleanAad).encrypt(nativePt);
}

/**
 * 解密 AES-GCM 合并格式 `ciphertext || tag(16B)` 并验证认证标签。
 * Node.js 下优先调用 `node:crypto` 原生实现。
 *
 * @param key - 16 字节或 32 字节密钥
 * @param nonce - 12 字节 Nonce
 * @param sealed - 合并密文 `ciphertext || tag(16B)`
 * @param aad - 可选附加认证数据（须与加密端一致）
 * @returns 验证通过并解密后的原始明文字节
 * @throws 参数长度非法或认证标签校验失败时抛出错误
 */
export function aesGcmOpen(
  key: Uint8Array,
  nonce: Uint8Array,
  sealed: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  const nativeKey = ensureAesKey(key);
  const nativeNonce = ensureExactLength(nonce, AEAD_NONCE_LENGTH, 'AES-GCM nonce');
  const nativeSealed = ensureBytes(sealed, 'AES-GCM sealed payload');
  if (nativeSealed.length < AEAD_TAG_LENGTH) {
    throw new Error(`Invalid AES-GCM sealed payload: expected at least ${AEAD_TAG_LENGTH} bytes`);
  }
  const cleanAad = normalizeOptionalAad(aad);

  const cipherName = nativeKey.length === 32 ? 'aes-256-gcm' : 'aes-128-gcm';
  if (nodeSupportsCipher(cipherName)) {
    try {
      const nc = getNodeCrypto();
      const ctLen = nativeSealed.length - AEAD_TAG_LENGTH;
      const decipher = nc.createDecipheriv(cipherName, nativeKey, nativeNonce, { authTagLength: AEAD_TAG_LENGTH });
      if (cleanAad) decipher.setAAD(cleanAad);
      decipher.setAuthTag(nativeSealed.subarray(ctLen));
      const p1 = decipher.update(nativeSealed.subarray(0, ctLen));
      const p2 = decipher.final();
      return concatChunks(p1, p2);
    } catch {
      throw new Error('AES-GCM authentication failed');
    }
  }

  try {
    return gcm(nativeKey, nativeNonce, cleanAad).decrypt(nativeSealed);
  } catch {
    throw new Error('AES-GCM authentication failed');
  }
}

/**
 * 异步执行 AES-GCM 加密（浏览器 / Worker 下优先调用原生 `WebCrypto` `crypto.subtle`）。
 *
 * @param key - 16 字节或 32 字节密钥
 * @param nonce - 12 字节 Nonce
 * @param plaintext - 待加密原始明文字节
 * @param aad - 可选附加认证数据
 * @returns 解析为合并密文 `ciphertext || tag(16B)` 的 Promise
 * @throws 密钥、Nonce 或参数类型非法时抛出错误
 */
export async function aesGcmSealAsync(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  const keySnap = toSafeBufferSource(ensureAesKey(key));
  const nonceSnap = toSafeBufferSource(ensureExactLength(nonce, AEAD_NONCE_LENGTH, 'AES-GCM nonce'));
  const plaintextSnap = toSafeBufferSource(ensureBytes(plaintext, 'AES-GCM plaintext'));
  const cleanAad = normalizeOptionalAad(aad);
  const aadSnap = cleanAad ? toSafeBufferSource(cleanAad) : undefined;
  const subtle = getSubtleCrypto();
  if (subtle) {
    const cryptoKey = await subtle.importKey('raw', keySnap, { name: 'AES-GCM' }, false, ['encrypt']);
    const params = {
      name: 'AES-GCM',
      iv: nonceSnap,
      tagLength: 128,
      ...(aadSnap ? { additionalData: aadSnap } : {}),
    };
    const encrypted = await subtle.encrypt(params, cryptoKey, plaintextSnap);
    return new Uint8Array(encrypted);
  }
  return aesGcmSeal(keySnap, nonceSnap, plaintextSnap, aadSnap);
}

/**
 * 异步执行 AES-GCM 解密并验证标签（浏览器 / Worker 下优先调用原生 `WebCrypto` `crypto.subtle`）。
 *
 * @param key - 16 字节或 32 字节密钥
 * @param nonce - 12 字节 Nonce
 * @param sealed - 合并密文 `ciphertext || tag(16B)`
 * @param aad - 可选附加认证数据
 * @returns 解析为解密后明文字节的 Promise
 * @throws 参数非法或认证标签校验失败时抛出错误
 */
export async function aesGcmOpenAsync(
  key: Uint8Array,
  nonce: Uint8Array,
  sealed: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  const keySnap = toSafeBufferSource(ensureAesKey(key));
  const nonceSnap = toSafeBufferSource(ensureExactLength(nonce, AEAD_NONCE_LENGTH, 'AES-GCM nonce'));
  const sealedSnap = toSafeBufferSource(ensureBytes(sealed, 'AES-GCM sealed payload'));
  if (sealedSnap.length < AEAD_TAG_LENGTH) {
    throw new Error(`Invalid AES-GCM sealed payload: expected at least ${AEAD_TAG_LENGTH} bytes`);
  }
  const cleanAad = normalizeOptionalAad(aad);
  const aadSnap = cleanAad ? toSafeBufferSource(cleanAad) : undefined;
  const subtle = getSubtleCrypto();
  if (subtle) {
    try {
      const cryptoKey = await subtle.importKey('raw', keySnap, { name: 'AES-GCM' }, false, ['decrypt']);
      const params = {
        name: 'AES-GCM',
        iv: nonceSnap,
        tagLength: 128,
        ...(aadSnap ? { additionalData: aadSnap } : {}),
      };
      const decrypted = await subtle.decrypt(params, cryptoKey, sealedSnap);
      return new Uint8Array(decrypted);
    } catch {
      throw new Error('AES-GCM authentication failed');
    }
  }
  return aesGcmOpen(keySnap, nonceSnap, sealedSnap, aadSnap);
}

/**
 * 使用 AES-GCM 加密并返回分离的 `{ ciphertext, tag }`。
 *
 * @param key - 16 字节或 32 字节密钥
 * @param nonce - 12 字节 Nonce
 * @param plaintext - 待加密原始明文字节
 * @param aad - 可选附加认证数据
 * @returns 分离的密文与 16 字节认证标签
 * @throws 密钥、Nonce 或参数类型非法时抛出错误
 */
export function aesGcmEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): AeadDetachedResult {
  return splitSealed(aesGcmSeal(key, nonce, plaintext, aad));
}

/**
 * 验证分离的 16 字节认证标签并解密 AES-GCM 密文。
 *
 * @param key - 16 字节或 32 字节密钥
 * @param nonce - 12 字节 Nonce
 * @param ciphertext - 不含标签的密文字节
 * @param tag - 16 字节认证标签
 * @param aad - 可选附加认证数据
 * @returns 解密后的原始明文字节
 * @throws 参数非法或认证标签校验失败时抛出错误
 */
export function aesGcmDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  return aesGcmOpen(key, nonce, joinCiphertextAndTag(ciphertext, tag, 'AES-GCM'), aad);
}

/**
 * 使用强制 256 位密钥的 AES-256-GCM 加密并返回 `ciphertext || tag(16B)`。
 *
 * @param key - 32 字节（256 位）密钥
 * @param nonce - 12 字节不重复 Nonce
 * @param plaintext - 待加密明文字节
 * @param aad - 可选附加认证数据
 * @returns 末尾附带 16 字节认证标签的密文字节
 * @throws 密钥不是 32 字节或参数非法时抛出错误
 */
export function aes256GcmSeal(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  const nativeKey = ensureExactLength(key, AEAD_KEY_256_LENGTH, 'AES-256-GCM key');
  return aesGcmSeal(nativeKey, nonce, plaintext, aad);
}

/**
 * 使用强制 256 位密钥的 AES-256-GCM 解密 `ciphertext || tag(16B)`。
 *
 * @param key - 32 字节（256 位）密钥
 * @param nonce - 12 字节 Nonce
 * @param sealed - 合并密文 `ciphertext || tag(16B)`
 * @param aad - 可选附加认证数据
 * @returns 解密后的明文字节
 * @throws 密钥不是 32 字节或认证标签校验失败时抛出错误
 */
export function aes256GcmOpen(
  key: Uint8Array,
  nonce: Uint8Array,
  sealed: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  const nativeKey = ensureExactLength(key, AEAD_KEY_256_LENGTH, 'AES-256-GCM key');
  return aesGcmOpen(nativeKey, nonce, sealed, aad);
}

/**
 * 异步执行强制 256 位密钥的 AES-256-GCM 加密（优先调用原生 `WebCrypto` `crypto.subtle`）。
 *
 * @param key - 32 字节（256 位）密钥
 * @param nonce - 12 字节 Nonce
 * @param plaintext - 待加密明文字节
 * @param aad - 可选附加认证数据
 * @returns 解析为合并密文 `ciphertext || tag(16B)` 的 Promise
 * @throws 密钥不是 32 字节或参数非法时抛出错误
 */
export async function aes256GcmSealAsync(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  const nativeKey = ensureExactLength(key, AEAD_KEY_256_LENGTH, 'AES-256-GCM key');
  return aesGcmSealAsync(nativeKey, nonce, plaintext, aad);
}

/**
 * 异步执行强制 256 位密钥的 AES-256-GCM 解密（优先调用原生 `WebCrypto` `crypto.subtle`）。
 *
 * @param key - 32 字节（256 位）密钥
 * @param nonce - 12 字节 Nonce
 * @param sealed - 合并密文 `ciphertext || tag(16B)`
 * @param aad - 可选附加认证数据
 * @returns 解析为解密后明文字节的 Promise
 * @throws 密钥不是 32 字节或认证标签校验失败时抛出错误
 */
export async function aes256GcmOpenAsync(
  key: Uint8Array,
  nonce: Uint8Array,
  sealed: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  const nativeKey = ensureExactLength(key, AEAD_KEY_256_LENGTH, 'AES-256-GCM key');
  return aesGcmOpenAsync(nativeKey, nonce, sealed, aad);
}

/**
 * 使用强制 256 位密钥的 AES-256-GCM 分离式加密。
 *
 * @param key - 32 字节（256 位）密钥
 * @param nonce - 12 字节 Nonce
 * @param plaintext - 待加密明文字节
 * @param aad - 可选附加认证数据
 * @returns 分离的密文与 16 字节认证标签
 * @throws 密钥不是 32 字节或参数非法时抛出错误
 */
export function aes256GcmEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): AeadDetachedResult {
  const nativeKey = ensureExactLength(key, AEAD_KEY_256_LENGTH, 'AES-256-GCM key');
  return aesGcmEncrypt(nativeKey, nonce, plaintext, aad);
}

/**
 * 使用强制 256 位密钥的 AES-256-GCM 分离式解密。
 *
 * @param key - 32 字节（256 位）密钥
 * @param nonce - 12 字节 Nonce
 * @param ciphertext - 不含标签的密文字节
 * @param tag - 16 字节认证标签
 * @param aad - 可选附加认证数据
 * @returns 解密后的明文字节
 * @throws 密钥不是 32 字节或认证标签校验失败时抛出错误
 */
export function aes256GcmDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  const nativeKey = ensureExactLength(key, AEAD_KEY_256_LENGTH, 'AES-256-GCM key');
  return aesGcmDecrypt(nativeKey, nonce, ciphertext, tag, aad);
}

/**
 * 生成 32 字节 ChaCha20-Poly1305 随机密钥。
 *
 * @returns 32 字节随机密钥
 * @throws 运行环境缺少安全随机源时抛出错误
 */
export function chacha20Poly1305GenerateKey(): Uint8Array {
  return getRandomBytes(AEAD_KEY_256_LENGTH);
}

/**
 * 生成 12 字节 ChaCha20-Poly1305 随机 Nonce。
 *
 * @returns 12 字节随机 Nonce
 * @throws 运行环境缺少安全随机源时抛出错误
 */
export function chacha20Poly1305GenerateNonce(): Uint8Array {
  return getRandomBytes(AEAD_NONCE_LENGTH);
}

/**
 * 使用 RFC 8439 ChaCha20-Poly1305 加密并返回 `ciphertext || tag(16B)`。
 * Node.js 下优先调用 `node:crypto` 原生实现。
 *
 * @param key - 32 字节密钥
 * @param nonce - 12 字节不重复 Nonce
 * @param plaintext - 待加密明文字节
 * @param aad - 可选附加认证数据
 * @returns 末尾附带 16 字节 Poly1305 标签的密文字节
 * @throws 密钥或 Nonce 长度非法时抛出错误
 */
export function chacha20Poly1305Seal(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  const nativeKey = ensureExactLength(key, AEAD_KEY_256_LENGTH, 'ChaCha20-Poly1305 key');
  const nativeNonce = ensureExactLength(nonce, AEAD_NONCE_LENGTH, 'ChaCha20-Poly1305 nonce');
  const nativePt = ensureBytes(plaintext, 'ChaCha20-Poly1305 plaintext');
  const cleanAad = normalizeOptionalAad(aad);

  if (nodeSupportsCipher('chacha20-poly1305')) {
    const nc = getNodeCrypto();
    const cipher = nc.createCipheriv('chacha20-poly1305', nativeKey, nativeNonce, { authTagLength: AEAD_TAG_LENGTH });
    if (cleanAad) cipher.setAAD(cleanAad, { plaintextLength: nativePt.length });
    const p1 = cipher.update(nativePt);
    const p2 = cipher.final();
    const tag = cipher.getAuthTag();
    return concatChunks(p1, p2, tag);
  }
  return chacha20poly1305(nativeKey, nativeNonce, cleanAad).encrypt(nativePt);
}

/**
 * 验证并解密 RFC 8439 ChaCha20-Poly1305 合并密文 `ciphertext || tag(16B)`。
 * Node.js 下优先调用 `node:crypto` 原生实现。
 *
 * @param key - 32 字节密钥
 * @param nonce - 12 字节 Nonce
 * @param sealed - 合并密文 `ciphertext || tag(16B)`
 * @param aad - 可选附加认证数据
 * @returns 解密后的明文字节
 * @throws 参数非法或 Poly1305 标签验证失败时抛出错误
 */
export function chacha20Poly1305Open(
  key: Uint8Array,
  nonce: Uint8Array,
  sealed: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  const nativeKey = ensureExactLength(key, AEAD_KEY_256_LENGTH, 'ChaCha20-Poly1305 key');
  const nativeNonce = ensureExactLength(nonce, AEAD_NONCE_LENGTH, 'ChaCha20-Poly1305 nonce');
  const nativeSealed = ensureBytes(sealed, 'ChaCha20-Poly1305 sealed payload');
  if (nativeSealed.length < AEAD_TAG_LENGTH) {
    throw new Error(`Invalid ChaCha20-Poly1305 sealed payload: expected at least ${AEAD_TAG_LENGTH} bytes`);
  }
  const cleanAad = normalizeOptionalAad(aad);

  if (nodeSupportsCipher('chacha20-poly1305')) {
    try {
      const nc = getNodeCrypto();
      const ctLen = nativeSealed.length - AEAD_TAG_LENGTH;
      const decipher = nc.createDecipheriv('chacha20-poly1305', nativeKey, nativeNonce, { authTagLength: AEAD_TAG_LENGTH });
      if (cleanAad) decipher.setAAD(cleanAad, { plaintextLength: ctLen });
      decipher.setAuthTag(nativeSealed.subarray(ctLen));
      const p1 = decipher.update(nativeSealed.subarray(0, ctLen));
      const p2 = decipher.final();
      return concatChunks(p1, p2);
    } catch {
      throw new Error('ChaCha20-Poly1305 authentication failed');
    }
  }

  try {
    return chacha20poly1305(nativeKey, nativeNonce, cleanAad).decrypt(nativeSealed);
  } catch {
    throw new Error('ChaCha20-Poly1305 authentication failed');
  }
}

/**
 * 异步执行 ChaCha20-Poly1305 加密（宿主 `WebCrypto` 支持时优先调用原生实现，否则回退 `node:crypto` 或 `@noble/ciphers`）。
 *
 * @param key - 32 字节密钥
 * @param nonce - 12 字节 Nonce
 * @param plaintext - 待加密明文字节
 * @param aad - 可选附加认证数据
 * @returns 解析为合并密文 `ciphertext || tag(16B)` 的 Promise
 * @throws 密钥或 Nonce 长度非法时抛出错误
 */
export async function chacha20Poly1305SealAsync(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  const keySnap = toSafeBufferSource(ensureExactLength(key, AEAD_KEY_256_LENGTH, 'ChaCha20-Poly1305 key'));
  const nonceSnap = toSafeBufferSource(ensureExactLength(nonce, AEAD_NONCE_LENGTH, 'ChaCha20-Poly1305 nonce'));
  const plaintextSnap = toSafeBufferSource(ensureBytes(plaintext, 'ChaCha20-Poly1305 plaintext'));
  const cleanAad = normalizeOptionalAad(aad);
  const aadSnap = cleanAad ? toSafeBufferSource(cleanAad) : undefined;
  const subtle = getSubtleCrypto();
  if (subtle) {
    try {
      const cryptoKey = await subtle.importKey('raw', keySnap, { name: 'ChaCha20-Poly1305' }, false, ['encrypt']);
      const encrypted = await subtle.encrypt(
        {
          name: 'ChaCha20-Poly1305',
          iv: nonceSnap,
          ...(aadSnap ? { additionalData: aadSnap } : {}),
        },
        cryptoKey,
        plaintextSnap,
      );
      return new Uint8Array(encrypted);
    } catch {
      // 当前浏览器/宿主 WebCrypto 尚未开放 ChaCha20-Poly1305，无缝回退
    }
  }
  return chacha20Poly1305Seal(keySnap, nonceSnap, plaintextSnap, aadSnap);
}

/**
 * 异步执行 ChaCha20-Poly1305 解密并验证标签。
 *
 * @param key - 32 字节密钥
 * @param nonce - 12 字节 Nonce
 * @param sealed - 合并密文 `ciphertext || tag(16B)`
 * @param aad - 可选附加认证数据
 * @returns 解析为解密后明文字节的 Promise
 * @throws 参数非法或认证失败时抛出错误
 */
export async function chacha20Poly1305OpenAsync(
  key: Uint8Array,
  nonce: Uint8Array,
  sealed: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  const keySnap = toSafeBufferSource(ensureExactLength(key, AEAD_KEY_256_LENGTH, 'ChaCha20-Poly1305 key'));
  const nonceSnap = toSafeBufferSource(ensureExactLength(nonce, AEAD_NONCE_LENGTH, 'ChaCha20-Poly1305 nonce'));
  const sealedSnap = toSafeBufferSource(ensureBytes(sealed, 'ChaCha20-Poly1305 sealed payload'));
  if (sealedSnap.length < AEAD_TAG_LENGTH) {
    throw new Error(`Invalid ChaCha20-Poly1305 sealed payload: expected at least ${AEAD_TAG_LENGTH} bytes`);
  }
  const cleanAad = normalizeOptionalAad(aad);
  const aadSnap = cleanAad ? toSafeBufferSource(cleanAad) : undefined;
  const subtle = getSubtleCrypto();
  if (subtle) {
    let importedKey: CryptoKey | undefined;
    try {
      importedKey = await subtle.importKey('raw', keySnap, { name: 'ChaCha20-Poly1305' }, false, ['decrypt']);
    } catch {
      // WebCrypto 不支持该算法时保持 undefined 并回退
    }
    if (importedKey) {
      try {
        const decrypted = await subtle.decrypt(
          {
            name: 'ChaCha20-Poly1305',
            iv: nonceSnap,
            ...(aadSnap ? { additionalData: aadSnap } : {}),
          },
          importedKey,
          sealedSnap,
        );
        return new Uint8Array(decrypted);
      } catch {
        throw new Error('ChaCha20-Poly1305 authentication failed');
      }
    }
  }
  return chacha20Poly1305Open(keySnap, nonceSnap, sealedSnap, aadSnap);
}

/**
 * 使用 RFC 8439 ChaCha20-Poly1305 分离式加密。
 *
 * @param key - 32 字节密钥
 * @param nonce - 12 字节 Nonce
 * @param plaintext - 待加密明文字节
 * @param aad - 可选附加认证数据
 * @returns 分离的密文与 16 字节标签
 * @throws 密钥或 Nonce 长度非法时抛出错误
 */
export function chacha20Poly1305Encrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): AeadDetachedResult {
  return splitSealed(chacha20Poly1305Seal(key, nonce, plaintext, aad));
}

/**
 * 验证分离标签并解密 RFC 8439 ChaCha20-Poly1305 密文。
 *
 * @param key - 32 字节密钥
 * @param nonce - 12 字节 Nonce
 * @param ciphertext - 不含标签的密文字节
 * @param tag - 16 字节 Poly1305 标签
 * @param aad - 可选附加认证数据
 * @returns 解密后的明文字节
 * @throws 参数非法或认证失败时抛出错误
 */
export function chacha20Poly1305Decrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  return chacha20Poly1305Open(key, nonce, joinCiphertextAndTag(ciphertext, tag, 'ChaCha20-Poly1305'), aad);
}

/**
 * 生成 32 字节 XChaCha20-Poly1305 随机密钥。
 *
 * @returns 32 字节随机密钥
 * @throws 运行环境缺少安全随机源时抛出错误
 */
export function xchacha20Poly1305GenerateKey(): Uint8Array {
  return getRandomBytes(AEAD_KEY_256_LENGTH);
}

/**
 * 生成 24 字节 XChaCha20-Poly1305 扩展随机 Nonce（适合高并发无状态随机 Nonce 场景）。
 *
 * @returns 24 字节随机 Nonce
 * @throws 运行环境缺少安全随机源时抛出错误
 */
export function xchacha20Poly1305GenerateNonce(): Uint8Array {
  return getRandomBytes(XCHACHA20_NONCE_LENGTH);
}

/**
 * 使用 XChaCha20-Poly1305（24 字节 Nonce）加密并返回 `ciphertext || tag(16B)`。
 *
 * @param key - 32 字节密钥
 * @param nonce - 24 字节 Nonce
 * @param plaintext - 待加密明文字节
 * @param aad - 可选附加认证数据
 * @returns 末尾附带 16 字节 Poly1305 标签的密文字节
 * @throws 密钥或 Nonce 长度非法时抛出错误
 */
export function xchacha20Poly1305Seal(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  const nativeKey = ensureExactLength(key, AEAD_KEY_256_LENGTH, 'XChaCha20-Poly1305 key');
  const nativeNonce = ensureExactLength(nonce, XCHACHA20_NONCE_LENGTH, 'XChaCha20-Poly1305 nonce');
  const nativePt = ensureBytes(plaintext, 'XChaCha20-Poly1305 plaintext');
  return xchacha20poly1305(nativeKey, nativeNonce, normalizeOptionalAad(aad)).encrypt(nativePt);
}

/**
 * 验证并解密 XChaCha20-Poly1305 合并密文 `ciphertext || tag(16B)`。
 *
 * @param key - 32 字节密钥
 * @param nonce - 24 字节 Nonce
 * @param sealed - 合并密文 `ciphertext || tag(16B)`
 * @param aad - 可选附加认证数据
 * @returns 解密后的明文字节
 * @throws 参数非法或 Poly1305 标签校验失败时抛出错误
 */
export function xchacha20Poly1305Open(
  key: Uint8Array,
  nonce: Uint8Array,
  sealed: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  const nativeKey = ensureExactLength(key, AEAD_KEY_256_LENGTH, 'XChaCha20-Poly1305 key');
  const nativeNonce = ensureExactLength(nonce, XCHACHA20_NONCE_LENGTH, 'XChaCha20-Poly1305 nonce');
  const nativeSealed = ensureBytes(sealed, 'XChaCha20-Poly1305 sealed payload');
  if (nativeSealed.length < AEAD_TAG_LENGTH) {
    throw new Error(`Invalid XChaCha20-Poly1305 sealed payload: expected at least ${AEAD_TAG_LENGTH} bytes`);
  }
  try {
    return xchacha20poly1305(nativeKey, nativeNonce, normalizeOptionalAad(aad)).decrypt(nativeSealed);
  } catch {
    throw new Error('XChaCha20-Poly1305 authentication failed');
  }
}

/**
 * 异步执行 XChaCha20-Poly1305 加密（与异步 AEAD 接口保持签名一致）。
 *
 * @param key - 32 字节密钥
 * @param nonce - 24 字节 Nonce
 * @param plaintext - 待加密明文字节
 * @param aad - 可选附加认证数据
 * @returns 解析为合并密文 `ciphertext || tag(16B)` 的 Promise
 * @throws 密钥或 Nonce 长度非法时抛出错误
 */
export async function xchacha20Poly1305SealAsync(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  return xchacha20Poly1305Seal(key, nonce, plaintext, aad);
}

/**
 * 异步执行 XChaCha20-Poly1305 解密并验证标签。
 *
 * @param key - 32 字节密钥
 * @param nonce - 24 字节 Nonce
 * @param sealed - 合并密文 `ciphertext || tag(16B)`
 * @param aad - 可选附加认证数据
 * @returns 解析为解密后明文字节的 Promise
 * @throws 参数非法或认证标签校验失败时抛出错误
 */
export async function xchacha20Poly1305OpenAsync(
  key: Uint8Array,
  nonce: Uint8Array,
  sealed: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  return xchacha20Poly1305Open(key, nonce, sealed, aad);
}

/**
 * 使用 XChaCha20-Poly1305 分离式加密。
 *
 * @param key - 32 字节密钥
 * @param nonce - 24 字节 Nonce
 * @param plaintext - 待加密明文字节
 * @param aad - 可选附加认证数据
 * @returns 分离的密文与 16 字节标签
 * @throws 密钥或 Nonce 长度非法时抛出错误
 */
export function xchacha20Poly1305Encrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): AeadDetachedResult {
  return splitSealed(xchacha20Poly1305Seal(key, nonce, plaintext, aad));
}

/**
 * 验证分离标签并解密 XChaCha20-Poly1305 密文。
 *
 * @param key - 32 字节密钥
 * @param nonce - 24 字节 Nonce
 * @param ciphertext - 不含标签的密文字节
 * @param tag - 16 字节 Poly1305 标签
 * @param aad - 可选附加认证数据
 * @returns 解密后的明文字节
 * @throws 参数非法或认证失败时抛出错误
 */
export function xchacha20Poly1305Decrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  return xchacha20Poly1305Open(key, nonce, joinCiphertextAndTag(ciphertext, tag, 'XChaCha20-Poly1305'), aad);
}
