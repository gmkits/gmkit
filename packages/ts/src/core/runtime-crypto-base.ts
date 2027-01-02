/**
 * 宿主原生密码后端基础探测层（零 `@noble/*` 依赖）。
 *
 * 将国密（SM3 / SM4）、SHA-2 与对称 AEAD 所需的 `node:crypto` / `WebCrypto` 探测独立于此模块，
 * 避免 `gmkitx/gm`、`gmkitx/hash`、`gmkitx/aead` 子路径静态卷入 `@noble/post-quantum` 与 `argon2`。
 */

import { constantTimeEqual, loadBuiltinNodeCrypto } from './utils';

/** 密码算法执行后端策略：`auto` 优先调用宿主原生实现，`pure-ts` 强制走内置纯 TypeScript 实现。 */
export type CryptoBackendMode = 'auto' | 'pure-ts';

/** 单类算法在当前运行时的实际承载后端标识。 */
export type CryptoBackendKind = 'node:crypto' | 'webcrypto' | 'pure-ts';

// RFC 8410 X25519 ASN.1 DER 固定前缀（SPKI 12 字节 + 32 字节公钥；PKCS#8 16 字节 + 32 字节私钥）
export const X25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
]);
export const X25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
]);

let backendMode: CryptoBackendMode = 'auto';

/**
 * 配置现代密码模块的后端选择策略。
 *
 * @param mode - `'auto'`（默认，优先使用 Node 18+ 原生 `node:crypto` 或浏览器 `WebCrypto`）或 `'pure-ts'`（强制使用内置纯 TS 实现）
 * @remarks 这是模块级配置。默认 `'auto'` 按宿主能力选择 OpenSSL 或 WebCrypto，硬件加速取决于运行时和 CPU。`'pure-ts'` 主要供跨后端一致性回归测试使用。
 * @throws 传入未知策略字符串时抛出错误
 */
export function configureCryptoBackend(mode: CryptoBackendMode): void {
  if (mode !== 'auto' && mode !== 'pure-ts') {
    throw new Error("Invalid crypto backend mode: expected 'auto' or 'pure-ts'");
  }
  backendMode = mode;
}

/**
 * 读取当前现代密码模块的后端选择策略。
 *
 * @returns 当前生效的 {@link CryptoBackendMode}
 */
export function getCryptoBackendMode(): CryptoBackendMode {
  return backendMode;
}

let cachedNodeHashes: Set<string> | null = null;
let cachedNodeCiphers: Set<string> | null = null;

/** 获取原生 `node:crypto`（仅在 `'auto'` 模式且宿主为 Node.js 时返回）。 */
export function getNodeCrypto(): any | null {
  if (backendMode === 'pure-ts') return null;
  return loadBuiltinNodeCrypto();
}

/** 获取宿主 `WebCrypto` `SubtleCrypto` 实例（仅在 `'auto'` 模式下返回）。 */
export function getSubtleCrypto(): SubtleCrypto | null {
  if (backendMode === 'pure-ts') return null;
  const subtle = (globalThis as any).crypto?.subtle;
  return subtle && typeof subtle.encrypt === 'function' ? (subtle as SubtleCrypto) : null;
}

export function nodeSupportsCipher(cipherName: string): boolean {
  const nc = getNodeCrypto();
  if (!nc || typeof nc.getCiphers !== 'function') return false;
  if (!cachedNodeCiphers) {
    cachedNodeCiphers = new Set<string>(nc.getCiphers());
  }
  return cachedNodeCiphers.has(cipherName);
}

export function nodeSupportsHash(hashName: string): boolean {
  const nc = getNodeCrypto();
  if (!nc || typeof nc.getHashes !== 'function') return false;
  if (!cachedNodeHashes) {
    cachedNodeHashes = new Set<string>(nc.getHashes());
  }
  return cachedNodeHashes.has(hashName);
}

const SM3_ABC_VECTOR = new Uint8Array([
  0x66, 0xc7, 0xf0, 0xf4, 0x62, 0xee, 0xed, 0xd9,
  0xd1, 0xf2, 0xd4, 0x6b, 0xdc, 0x10, 0xe4, 0xe2,
  0x41, 0x67, 0xc4, 0x87, 0x5c, 0xf2, 0xf7, 0xa2,
  0x29, 0x7d, 0xa0, 0x2b, 0x8f, 0x4b, 0xa8, 0xe0,
]);

const SM4_STD_INPUT = new Uint8Array([
  0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
  0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
]);

const SM4_STD_ECB_VECTOR = new Uint8Array([
  0x68, 0x1e, 0xdf, 0x34, 0xd2, 0x06, 0x96, 0x5e,
  0x86, 0xb3, 0xe9, 0x4f, 0x53, 0x6e, 0x42, 0x46,
]);

let cachedNodeSm3: boolean | null = null;
export function nodeSupportsSm3(): boolean {
  const nc = getNodeCrypto();
  if (
    !nc
    || typeof nc.createHash !== 'function'
    || typeof nc.createHmac !== 'function'
    || !nodeSupportsHash('sm3')
  ) {
    return false;
  }
  if (cachedNodeSm3 !== null) return cachedNodeSm3;
  try {
    const abc = new Uint8Array([0x61, 0x62, 0x63]);
    const digest = new Uint8Array(nc.createHash('sm3').update(abc).digest());
    const mac = new Uint8Array(nc.createHmac('sm3', abc).update(abc).digest());
    cachedNodeSm3 = constantTimeEqual(digest, SM3_ABC_VECTOR) && mac.length === 32;
  } catch {
    cachedNodeSm3 = false;
  }
  return cachedNodeSm3;
}

let cachedNodeSha2: boolean | null = null;
export function nodeSupportsSha2(): boolean {
  const nc = getNodeCrypto();
  if (
    !nc
    || typeof nc.createHash !== 'function'
    || typeof nc.createHmac !== 'function'
    || !nodeSupportsHash('sha256')
    || !nodeSupportsHash('sha384')
    || !nodeSupportsHash('sha512')
  ) {
    return false;
  }
  if (cachedNodeSha2 !== null) return cachedNodeSha2;
  try {
    const out = new Uint8Array(nc.createHash('sha256').update(new Uint8Array([0x61, 0x62, 0x63])).digest());
    cachedNodeSha2 = out.length === 32 && out[0] === 0xba && out[1] === 0x78;
  } catch {
    cachedNodeSha2 = false;
  }
  return cachedNodeSha2;
}

export type NodeSm4CipherName = 'sm4-ecb' | 'sm4-cbc' | 'sm4-ctr' | 'sm4-cfb' | 'sm4-ofb';

let cachedNodeSm4SelfTest: boolean | null = null;
export function nodeSupportsSm4Cipher(cipherName: NodeSm4CipherName): boolean {
  const nc = getNodeCrypto();
  if (
    !nc
    || typeof nc.createCipheriv !== 'function'
    || typeof nc.createDecipheriv !== 'function'
    || !nodeSupportsCipher(cipherName)
  ) {
    return false;
  }
  if (cachedNodeSm4SelfTest === null) {
    try {
      const c = nc.createCipheriv('sm4-ecb', SM4_STD_INPUT, null);
      c.setAutoPadding(false);
      const p1 = c.update(SM4_STD_INPUT);
      const p2 = c.final();
      const out = new Uint8Array(p1.length + p2.length);
      out.set(p1, 0);
      out.set(p2, p1.length);
      cachedNodeSm4SelfTest = constantTimeEqual(out, SM4_STD_ECB_VECTOR);
    } catch {
      cachedNodeSm4SelfTest = false;
    }
  }
  return cachedNodeSm4SelfTest;
}

export function nodeSupportsSm4(): boolean {
  return (
    nodeSupportsSm4Cipher('sm4-ecb')
    && nodeSupportsSm4Cipher('sm4-cbc')
    && nodeSupportsSm4Cipher('sm4-ctr')
  );
}

export function nodeSupportsX25519(): boolean {
  const nc = getNodeCrypto();
  return Boolean(
    nc
    && typeof nc.createPrivateKey === 'function'
    && typeof nc.createPublicKey === 'function'
    && typeof nc.diffieHellman === 'function',
  );
}

let cachedWebX25519: boolean | null = null;
export async function webSupportsX25519(): Promise<boolean> {
  const subtle = getSubtleCrypto();
  if (!subtle) return false;
  if (cachedWebX25519 !== null) return cachedWebX25519;
  try {
    const testPub = new Uint8Array(32);
    testPub[0] = 9;
    await subtle.importKey('raw', testPub, { name: 'X25519' }, false, []);
    cachedWebX25519 = true;
  } catch {
    cachedWebX25519 = false;
  }
  return cachedWebX25519;
}
