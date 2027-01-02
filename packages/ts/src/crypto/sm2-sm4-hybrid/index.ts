/**
 * 面向国密合规场景的 SM2 + SM4 认证混合加密模块（对齐 Java `cn.gmkit.integration.SM2Sm4Hybrid`）。
 *
 * 安全设计边界：
 * 1. 仅允许受认证的 AEAD 对称模式（默认 `'gcm'` 12 字节随机 Nonce + 固定 16 字节认证标签，或 `'ccm'`）；
 *    在加密与解密两侧均前置拦截 `'ecb'` / `'cbc'` / `'ctr'` / `'cfb'` / `'ofb'` 等未认证模式，
 *    且解密侧在调用 SM2 私钥解封前完成载荷模式与标签长度校验，阻断模式降级与 GCM 标签截断攻击。
 * 2. 加密侧先使用接收方 SM2 公钥封装 16 字节一次性会话密钥，确保非法公钥在对大报文做对称加密前快速失败。
 * 3. 加密与解密的 `finally` 分支均确定性擦除一次性 16 字节 SM4 会话密钥。
 */

import {
  bytesToString,
  decodeInput,
  getRandomBytes,
  isBytes,
  normalizeInput,
  toNativeBytes,
  type BytesLike,
} from '../../core/utils';
import {
  CipherMode,
  InputFormat,
  PaddingMode,
  SM2CipherMode,
} from '../../types/constants';
import {
  decryptBytes as sm2DecryptBytes,
  encryptBytes as sm2EncryptBytes,
} from '../sm2';
import {
  decryptBytes as sm4DecryptBytes,
  encryptBytes as sm4EncryptBytes,
} from '../sm4';

/** `SM2 + SM4` 经典国密混合加密允许的 AEAD 工作模式。 */
export type SM2Sm4HybridMode = 'gcm' | 'ccm';

/** `sm2Sm4HybridEncrypt` 加密选项。 */
export interface SM2Sm4HybridOptions {
  /** SM4 认证加密模式（默认 `'gcm'`；仅允许 `'gcm'` 或 `'ccm'`）。 */
  mode?: SM2Sm4HybridMode;
  /** 可选 IV / Nonce（省略时自动生成 12 字节安全随机值；GCM 要求 12 字节，CCM 要求 7~13 字节）。 */
  iv?: BytesLike;
  /** 可选附加认证数据（AAD，字符串按 UTF-8 编码）。 */
  aad?: string | Uint8Array;
  /** 认证标签字节长度（GCM 固定必须为 `16`；CCM 允许 `4..16` 的偶数，默认 `16`）。 */
  tagLength?: number;
}

/**
 * `SM2 + SM4` 混合加密结构化载荷（所有字节字段在构造与返回时均做防御性拷贝）。
 */
export interface SM2Sm4HybridPayload {
  /** SM2（`C1C3C2`）保护后的 16 字节 SM4 会话密钥密文。 */
  encryptedKey: Uint8Array;
  /** SM4 AEAD 业务密文字节。 */
  ciphertext: Uint8Array;
  /** 本次加密使用的 IV / Nonce 字节。 */
  iv: Uint8Array;
  /** 可选 AEAD 附加认证数据（未提供时为 `undefined`）。 */
  aad?: Uint8Array;
  /** AEAD 认证标签字节（GCM 固定 16 字节）。 */
  tag: Uint8Array;
  /** 对称认证加密模式（`'gcm'` 或 `'ccm'`）。 */
  mode: SM2Sm4HybridMode;
  /** 流式 AEAD 固定无分组填充（`'none'`）。 */
  padding: 'none';
}

const DEFAULT_AEAD_NONCE_BYTES = 12;
const DEFAULT_AEAD_TAG_BYTES = 16;
const SM4_KEY_BYTES = 16;

function cloneBytes(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(bytes);
}

function requireHybridAeadMode(mode: unknown): SM2Sm4HybridMode {
  if (mode === CipherMode.GCM) return 'gcm';
  if (mode === CipherMode.CCM) return 'ccm';
  throw new Error(
    `SM2Sm4Hybrid requires an authenticated AEAD mode ('gcm' or 'ccm'), rejected mode: ${String(mode)}`
  );
}

function resolveIvBytes(iv: BytesLike | undefined, mode: SM2Sm4HybridMode): Uint8Array {
  if (iv === undefined) {
    return getRandomBytes(DEFAULT_AEAD_NONCE_BYTES);
  }
  const decoded = isBytes(iv) ? cloneBytes(iv) : decodeInput(iv, InputFormat.HEX);
  if (mode === 'gcm' && decoded.length !== 12) {
    throw new Error('SM2Sm4Hybrid requires a 12-byte IV in GCM mode');
  }
  if (mode === 'ccm' && (decoded.length < 7 || decoded.length > 13)) {
    throw new Error('SM2Sm4Hybrid requires a 7-13 byte nonce in CCM mode');
  }
  return decoded;
}

function resolveOptionalAad(aad?: string | Uint8Array): Uint8Array | undefined {
  if (aad === undefined) return undefined;
  return cloneBytes(normalizeInput(aad));
}

/**
 * 使用接收方 SM2 公钥和一次性 SM4 AEAD 会话密钥加密任意长度数据。
 *
 * @param publicKey - 接收方 SM2 公钥（字节数组或十六进制字符串）
 * @param plaintext - 待加密的 UTF-8 字符串或原始字节（允许空字节数组）
 * @param options - 可选 AEAD 模式（`'gcm'` 或 `'ccm'`）、IV/Nonce、AAD 与标签长度
 * @returns 结构化的 {@link SM2Sm4HybridPayload}
 * @throws 公钥非法、模式非 AEAD、GCM 标签长度非 16 字节、IV 长度不合法或随机源失败时抛出错误
 */
export function sm2Sm4HybridEncrypt(
  publicKey: BytesLike,
  plaintext: string | Uint8Array,
  options?: SM2Sm4HybridOptions
): SM2Sm4HybridPayload {
  const mode = options?.mode === undefined ? 'gcm' : requireHybridAeadMode(options.mode);
  const tagLength = options?.tagLength ?? DEFAULT_AEAD_TAG_BYTES;
  if (mode === 'gcm' && tagLength !== DEFAULT_AEAD_TAG_BYTES) {
    throw new Error('SM2Sm4Hybrid requires a 16-byte authentication tag in GCM mode');
  }
  if (
    mode === 'ccm'
    && (!Number.isInteger(tagLength) || tagLength < 4 || tagLength > 16 || tagLength % 2 !== 0)
  ) {
    throw new Error('SM2Sm4Hybrid requires an even CCM tag length between 4 and 16 bytes');
  }

  const plainBytes = normalizeInput(plaintext);
  const ivBytes = resolveIvBytes(options?.iv, mode);
  const aadBytes = resolveOptionalAad(options?.aad);
  const sessionKey = getRandomBytes(SM4_KEY_BYTES);

  try {
    const encryptedKey = sm2EncryptBytes(publicKey, sessionKey, { mode: SM2CipherMode.C1C3C2 });
    const cipherResult = sm4EncryptBytes(sessionKey, plainBytes, {
      mode,
      padding: PaddingMode.NONE,
      iv: ivBytes,
      aad: aadBytes,
      tagLength,
    });
    if (!cipherResult.tag) {
      throw new Error('SM2Sm4Hybrid AEAD encryption did not produce an authentication tag');
    }
    return {
      encryptedKey: cloneBytes(encryptedKey),
      ciphertext: cloneBytes(cipherResult.ciphertext),
      iv: cloneBytes(ivBytes),
      aad: aadBytes ? cloneBytes(aadBytes) : undefined,
      tag: cloneBytes(cipherResult.tag),
      mode,
      padding: 'none',
    };
  } finally {
    sessionKey.fill(0);
  }
}

/**
 * 使用接收方 SM2 私钥解密 {@link SM2Sm4HybridPayload} 并返回原始明文字节。
 *
 * @param privateKey - 接收方 32 字节 SM2 私钥或十六进制字符串
 * @param payload - `sm2Sm4HybridEncrypt` 产出的混合加密载荷
 * @returns 通过 AEAD 认证校验的原始明文字节
 * @throws 载荷缺失、模式非 AEAD、标签长度非法、SM2 解封失败或 SM4 AEAD 认证失败时抛出错误
 */
export function sm2Sm4HybridDecryptBytes(
  privateKey: BytesLike,
  payload: SM2Sm4HybridPayload
): Uint8Array {
  if (!payload || typeof payload !== 'object') {
    throw new Error('Invalid SM2Sm4Hybrid payload: expected object');
  }
  const mode = requireHybridAeadMode(payload.mode);
  if (payload.padding !== undefined && payload.padding !== PaddingMode.NONE) {
    throw new Error(`Invalid SM2Sm4Hybrid padding: expected 'none', received ${String(payload.padding)}`);
  }
  if (!isBytes(payload.encryptedKey) || payload.encryptedKey.length === 0) {
    throw new Error('Invalid SM2Sm4Hybrid payload: missing encryptedKey bytes');
  }
  if (!isBytes(payload.ciphertext)) {
    throw new Error('Invalid SM2Sm4Hybrid payload: missing ciphertext bytes');
  }
  if (!isBytes(payload.iv)) {
    throw new Error('Invalid SM2Sm4Hybrid payload: missing iv bytes');
  }
  if (mode === 'gcm' && payload.iv.length !== 12) {
    throw new Error('SM2Sm4Hybrid requires a 12-byte IV in GCM mode');
  }
  if (mode === 'ccm' && (payload.iv.length < 7 || payload.iv.length > 13)) {
    throw new Error('SM2Sm4Hybrid requires a 7-13 byte nonce in CCM mode');
  }
  if (!isBytes(payload.tag) || payload.tag.length === 0) {
    throw new Error('SM2Sm4Hybrid payload is missing required AEAD authentication tag');
  }
  if (mode === 'gcm' && payload.tag.length !== DEFAULT_AEAD_TAG_BYTES) {
    throw new Error('SM2Sm4Hybrid requires a 16-byte authentication tag in GCM mode');
  }
  if (mode === 'ccm' && (payload.tag.length < 4 || payload.tag.length > 16 || payload.tag.length % 2 !== 0)) {
    throw new Error('SM2Sm4Hybrid requires an even CCM tag length between 4 and 16 bytes');
  }
  if (payload.aad !== undefined && !isBytes(payload.aad)) {
    throw new Error('Invalid SM2Sm4Hybrid payload: aad must be Uint8Array when provided');
  }

  const encryptedKeyBytes = toNativeBytes(payload.encryptedKey);
  const ciphertextBytes = toNativeBytes(payload.ciphertext);
  const ivBytes = toNativeBytes(payload.iv);
  const tagBytes = toNativeBytes(payload.tag);
  const aadBytes = payload.aad !== undefined ? toNativeBytes(payload.aad) : undefined;

  const sessionKey = sm2DecryptBytes(privateKey, encryptedKeyBytes, { mode: SM2CipherMode.C1C3C2 });
  try {
    if (sessionKey.length !== SM4_KEY_BYTES) {
      throw new Error(`Invalid decapsulated SM4 session key length: expected 16, received ${sessionKey.length}`);
    }
    return sm4DecryptBytes(sessionKey, ciphertextBytes, {
      mode,
      padding: PaddingMode.NONE,
      iv: ivBytes,
      aad: aadBytes,
      tag: tagBytes,
      tagLength: tagBytes.length,
    });
  } finally {
    sessionKey.fill(0);
  }
}

/**
 * 使用接收方 SM2 私钥解密 {@link SM2Sm4HybridPayload} 并按 UTF-8 解码为字符串。
 *
 * @param privateKey - 接收方 32 字节 SM2 私钥或十六进制字符串
 * @param payload - 混合加密载荷
 * @returns UTF-8 明文字符串
 * @throws 解密、认证或 UTF-8 解码失败时抛出错误
 */
export function sm2Sm4HybridDecrypt(
  privateKey: BytesLike,
  payload: SM2Sm4HybridPayload
): string {
  return bytesToString(sm2Sm4HybridDecryptBytes(privateKey, payload));
}

/**
 * `SM2 + SM4` 经典国密混合加密面向对象入口（对齐 Java `SM2Sm4Hybrid` 类）。
 */
export class SM2Sm4Hybrid {
  /** 创建 `SM2Sm4Hybrid` 实例。 */
  constructor() {}

  /**
   * 加密数据并返回混合加密载荷。
   * @param publicKey - 接收方 SM2 公钥
   * @param plaintext - 原文字符串或字节数组
   * @param options - 可选 AEAD 模式、IV、AAD 与标签长度
   * @returns 混合加密载荷
   * @throws 参数或随机源无效时抛出错误
   */
  encrypt(
    publicKey: BytesLike,
    plaintext: string | Uint8Array,
    options?: SM2Sm4HybridOptions
  ): SM2Sm4HybridPayload {
    return sm2Sm4HybridEncrypt(publicKey, plaintext, options);
  }

  /**
   * 解密混合加密载荷并返回原始字节。
   * @param privateKey - 接收方 SM2 私钥
   * @param payload - 混合加密载荷
   * @returns 原始明文字节
   * @throws 载荷非法、SM2 解封失败或 AEAD 认证失败时抛出错误
   */
  decryptBytes(privateKey: BytesLike, payload: SM2Sm4HybridPayload): Uint8Array {
    return sm2Sm4HybridDecryptBytes(privateKey, payload);
  }

  /**
   * 解密混合加密载荷并返回 UTF-8 字符串。
   * @param privateKey - 接收方 SM2 私钥
   * @param payload - 混合加密载荷
   * @returns UTF-8 明文字符串
   * @throws 载荷非法、SM2 解封失败、AEAD 认证失败或 UTF-8 解码失败时抛出错误
   */
  decrypt(privateKey: BytesLike, payload: SM2Sm4HybridPayload): string {
    return sm2Sm4HybridDecrypt(privateKey, payload);
  }
}
