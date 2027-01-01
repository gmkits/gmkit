/**
 * 宿主原生密码后端探测与包装层（Node 18~24+ `node:crypto` / 浏览器 `WebCrypto` 优先，纯 TS 兜底）。
 *
 * 设计约束：
 * 1. 不出现静态 `import 'node:crypto'`，通过 `process.getBuiltinModule('node:crypto')`（Node 20.16+/22+/24+ ESM & CJS）
 *    与动态 CJS `require` 获取 Node 原生模块，确保 Vite / Rollup / Webpack / 浏览器 IIFE 产物零 Node polyfill 污染。
 * 2. 对 Node 24+（OpenSSL 3.5+）新增的 `ML-KEM`、`ML-DSA` 与 `argon2Sync`，在首次调用时执行一次微基准自检，
 *    确认 DER 编解码与输出字节同标准一致后启用原生加速，否则无缝回退至 `@noble/*`。
 * 3. 对浏览器 / Edge Worker 提供 `WebCrypto`（`globalThis.crypto.subtle`）异步优先通道。
 */

import { argon2id as nobleArgon2id } from '@noble/hashes/argon2.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { constantTimeEqual, loadBuiltinNodeCrypto } from './utils';

/** 密码算法执行后端策略：`auto` 优先调用宿主原生实现，`pure-ts` 强制走内置纯 TypeScript 实现。 */
export type CryptoBackendMode = 'auto' | 'pure-ts';

/** 单类算法在当前运行时的实际承载后端标识。 */
export type CryptoBackendKind = 'node:crypto' | 'webcrypto' | 'pure-ts';

/** 当前运行环境的密码后端路由探测报告。 */
export interface CryptoBackendReport {
  /** 当前配置的后端模式（默认 `'auto'`）。 */
  mode: CryptoBackendMode;
  /** 是否检测到可用的 `node:crypto` 模块。 */
  hasNodeCrypto: boolean;
  /** 是否检测到可用的浏览器/宿主 `crypto.subtle`（WebCrypto）。 */
  hasWebCryptoSubtle: boolean;
  /** 当前 Node.js 版本字符串（非 Node 环境为 `null`）。 */
  nodeVersion: string | null;
  /** 当前 OpenSSL 版本字符串（非 Node 环境为 `null`）。 */
  opensslVersion: string | null;
  /** 各算法族在同步调用路径下的承载后端。 */
  syncBackends: {
    /** SM3 / HMAC-SM3 同步后端。 */
    sm3: CryptoBackendKind;
    /** SM4（ECB/CBC/CTR/CFB/OFB 及 GCM 计数器流）同步后端。 */
    sm4: CryptoBackendKind;
    /** SHA-2（SHA-256/384/512 与 HMAC-SHA2）同步后端。 */
    sha2: CryptoBackendKind;
    /** AES-GCM 同步后端。 */
    aesGcm: CryptoBackendKind;
    /** ChaCha20-Poly1305 同步后端。 */
    chacha20Poly1305: CryptoBackendKind;
    /** XChaCha20-Poly1305 同步后端。 */
    xchacha20Poly1305: CryptoBackendKind;
    /** SHA-3 / SHAKE 同步后端。 */
    sha3: CryptoBackendKind;
    /** HKDF 同步后端。 */
    hkdf: CryptoBackendKind;
    /** PBKDF2 同步后端。 */
    pbkdf2: CryptoBackendKind;
    /** Argon2id 同步后端。 */
    argon2id: CryptoBackendKind;
    /** X25519 同步后端。 */
    x25519: CryptoBackendKind;
    /** ML-KEM 同步后端。 */
    mlKem: CryptoBackendKind;
    /** ML-DSA 同步后端。 */
    mlDsa: CryptoBackendKind;
  };
  /** 各算法族在异步（`*Async`）调用路径下的优先承载后端。 */
  asyncBackends: {
    /** SHA-2（SHA-256/384/512 与 HMAC-SHA2）异步后端。 */
    sha2: CryptoBackendKind;
    /** AES-GCM 异步后端。 */
    aesGcm: CryptoBackendKind;
    /** HKDF（SHA-2）异步后端。 */
    hkdfSha2: CryptoBackendKind;
    /** PBKDF2（SHA-2）异步后端。 */
    pbkdf2Sha2: CryptoBackendKind;
    /** Argon2id 异步后端。 */
    argon2id: CryptoBackendKind;
    /** X25519 异步后端。 */
    x25519: CryptoBackendKind;
    /** ML-KEM 异步后端。 */
    mlKem: CryptoBackendKind;
    /** ML-DSA 异步后端。 */
    mlDsa: CryptoBackendKind;
  };
}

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
 * @param mode - `'auto'`（默认，优先使用 Node 18~24+ 原生 `node:crypto` 或浏览器 `WebCrypto`）或 `'pure-ts'`（强制使用内置纯 TS 实现）
 * @remarks 这是模块级配置。生产环境保持默认 `'auto'` 即可自动利用宿主硬件指令集与 OpenSSL 3.5 / WebCrypto 原生实现；`'pure-ts'` 主要供跨后端一致性回归测试使用。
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

let cachedNodeCrypto: any | null | undefined;
let cachedNodeHashes: Set<string> | null = null;
let cachedNodeCiphers: Set<string> | null = null;

/** 获取原生 `node:crypto`（仅在 `'auto'` 模式且宿主为 Node.js 时返回）。 */
export function getNodeCrypto(): any | null {
  if (backendMode === 'pure-ts') return null;
  if (cachedNodeCrypto !== undefined) return cachedNodeCrypto;
  cachedNodeCrypto = loadBuiltinNodeCrypto();
  return cachedNodeCrypto;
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

let cachedNodeArgon2: boolean | null = null;
export function nodeSupportsArgon2id(): boolean {
  const nc = getNodeCrypto();
  if (!nc || typeof nc.argon2Sync !== 'function') return false;
  if (cachedNodeArgon2 !== null) return cachedNodeArgon2;
  try {
    const msg = new Uint8Array([1, 2, 3, 4]);
    const salt = new Uint8Array(8).fill(7);
    const out = new Uint8Array(
      nc.argon2Sync('argon2id', {
        message: msg,
        nonce: salt,
        parallelism: 1,
        tagLength: 16,
        memory: 32,
        passes: 1,
      }),
    );
    const expected = nobleArgon2id(msg, salt, { t: 1, m: 32, p: 1, dkLen: 16, version: 0x13 });
    cachedNodeArgon2 = constantTimeEqual(out, expected);
  } catch {
    cachedNodeArgon2 = false;
  }
  return cachedNodeArgon2;
}

export interface DerCodecHeaders {
  spkiPrefix: Uint8Array;
  pkcs8ExpandedPrefix: Uint8Array | null;
}

const cachedNodeKemCodecs = new Map<'ml-kem-768' | 'ml-kem-1024', DerCodecHeaders | null>();
const cachedNodeDsaCodecs = new Map<'ml-dsa-65' | 'ml-dsa-87', DerCodecHeaders | null>();

function findSubarrayPrefix(der: Uint8Array, rawTail: Uint8Array): Uint8Array | null {
  if (der.length <= rawTail.length) return null;
  const prefixLen = der.length - rawTail.length;
  const tail = der.subarray(prefixLen);
  if (!constantTimeEqual(tail, rawTail)) return null;
  return der.slice(0, prefixLen);
}

/**
 * 探测 Node 24+（OpenSSL 3.5+）原生 `ML-KEM` 支持并提取精确 SPKI/PKCS#8 前缀。
 */
export function getNodeMlKemCodec(
  alg: 'ml-kem-768' | 'ml-kem-1024',
): { nc: any; spkiPrefix: Uint8Array; pkcs8ExpandedPrefix: Uint8Array | null } | null {
  const nc = getNodeCrypto();
  if (
    !nc
    || typeof nc.generateKeyPairSync !== 'function'
    || typeof nc.encapsulate !== 'function'
    || typeof nc.decapsulate !== 'function'
  ) {
    return null;
  }
  if (!cachedNodeKemCodecs.has(alg)) {
    try {
      const nobleImpl = alg === 'ml-kem-768' ? ml_kem768 : ml_kem1024;
      const rawPubLen = alg === 'ml-kem-768' ? 1184 : 1568;
      const rawSecLen = alg === 'ml-kem-768' ? 2400 : 3168;

      const kp = nc.generateKeyPairSync(alg);
      const spki = new Uint8Array(kp.publicKey.export({ format: 'der', type: 'spki' }));
      if (spki.length <= rawPubLen) {
        cachedNodeKemCodecs.set(alg, null);
        return null;
      }
      const spkiPrefix = spki.slice(0, spki.length - rawPubLen);
      const rawPub = spki.slice(spki.length - rawPubLen);

      // 与 @noble/post-quantum 交叉验证：使用 noble 封装，Node 原生解封装必须得到同一 32B 共享密钥
      const nobleEnc = nobleImpl.encapsulate(rawPub);
      const nodeSs = new Uint8Array(nc.decapsulate(kp.privateKey, nobleEnc.cipherText));
      if (!constantTimeEqual(nodeSs, nobleEnc.sharedSecret)) {
        cachedNodeKemCodecs.set(alg, null);
        return null;
      }

      // 检查 OpenSSL 3.5 PKCS#8 是否直接接受展开格式私钥包装
      let pkcs8ExpandedPrefix: Uint8Array | null = null;
      try {
        const pkcs8 = new Uint8Array(kp.privateKey.export({ format: 'der', type: 'pkcs8' }));
        if (pkcs8.length > rawSecLen) {
          const candidatePrefix = pkcs8.slice(0, pkcs8.length - rawSecLen);
          const testNobleKp = nobleImpl.keygen(new Uint8Array(64).fill(0x42));
          const wrapped = new Uint8Array(candidatePrefix.length + rawSecLen);
          wrapped.set(candidatePrefix, 0);
          wrapped.set(testNobleKp.secretKey, candidatePrefix.length);
          const importedPriv = nc.createPrivateKey({ key: wrapped, format: 'der', type: 'pkcs8' });
          const derivedSpki = new Uint8Array(
            nc.createPublicKey(importedPriv).export({ format: 'der', type: 'spki' }),
          );
          if (findSubarrayPrefix(derivedSpki, testNobleKp.publicKey)) {
            pkcs8ExpandedPrefix = candidatePrefix;
          }
        }
      } catch {
        pkcs8ExpandedPrefix = null;
      }

      cachedNodeKemCodecs.set(alg, { spkiPrefix, pkcs8ExpandedPrefix });
    } catch {
      cachedNodeKemCodecs.set(alg, null);
    }
  }
  const headers = cachedNodeKemCodecs.get(alg);
  return headers ? { nc, ...headers } : null;
}

/**
 * 探测 Node 24+（OpenSSL 3.5+）原生 `ML-DSA` 支持并提取精确 SPKI/PKCS#8 前缀。
 */
export function getNodeMlDsaCodec(
  alg: 'ml-dsa-65' | 'ml-dsa-87',
): { nc: any; spkiPrefix: Uint8Array; pkcs8ExpandedPrefix: Uint8Array | null } | null {
  const nc = getNodeCrypto();
  if (
    !nc
    || typeof nc.generateKeyPairSync !== 'function'
    || typeof nc.sign !== 'function'
    || typeof nc.verify !== 'function'
  ) {
    return null;
  }
  if (!cachedNodeDsaCodecs.has(alg)) {
    try {
      const nobleImpl = alg === 'ml-dsa-65' ? ml_dsa65 : ml_dsa87;
      const rawPubLen = alg === 'ml-dsa-65' ? 1952 : 2592;
      const rawSecLen = alg === 'ml-dsa-65' ? 4032 : 4896;

      const kp = nc.generateKeyPairSync(alg);
      const spki = new Uint8Array(kp.publicKey.export({ format: 'der', type: 'spki' }));
      if (spki.length <= rawPubLen) {
        cachedNodeDsaCodecs.set(alg, null);
        return null;
      }
      const spkiPrefix = spki.slice(0, spki.length - rawPubLen);
      const rawPub = spki.slice(spki.length - rawPubLen);
      const msg = new Uint8Array([0x67, 0x6d, 0x6b, 0x69, 0x74]);
      const nodeSig = new Uint8Array(nc.sign(null, msg, kp.privateKey));
      if (!nobleImpl.verify(nodeSig, msg, rawPub)) {
        cachedNodeDsaCodecs.set(alg, null);
        return null;
      }

      let pkcs8ExpandedPrefix: Uint8Array | null = null;
      try {
        const pkcs8 = new Uint8Array(kp.privateKey.export({ format: 'der', type: 'pkcs8' }));
        if (pkcs8.length > rawSecLen) {
          const candidatePrefix = pkcs8.slice(0, pkcs8.length - rawSecLen);
          const testNobleKp = nobleImpl.keygen(new Uint8Array(32).fill(0x24));
          const wrapped = new Uint8Array(candidatePrefix.length + rawSecLen);
          wrapped.set(candidatePrefix, 0);
          wrapped.set(testNobleKp.secretKey, candidatePrefix.length);
          const importedPriv = nc.createPrivateKey({ key: wrapped, format: 'der', type: 'pkcs8' });
          const testSig = new Uint8Array(nc.sign(null, msg, importedPriv));
          if (nobleImpl.verify(testSig, msg, testNobleKp.publicKey)) {
            pkcs8ExpandedPrefix = candidatePrefix;
          }
        }
      } catch {
        pkcs8ExpandedPrefix = null;
      }

      cachedNodeDsaCodecs.set(alg, { spkiPrefix, pkcs8ExpandedPrefix });
    } catch {
      cachedNodeDsaCodecs.set(alg, null);
    }
  }
  const headers = cachedNodeDsaCodecs.get(alg);
  return headers ? { nc, ...headers } : null;
}

/**
 * 返回当前运行时的密码算法后端能力与路由报告（不改变全局状态）。
 *
 * @returns 包含同步与异步各算法族实际承载后端的 {@link CryptoBackendReport}
 */
export function getCryptoBackendReport(): CryptoBackendReport {
  const proc = (globalThis as any).process;
  const rawNodePresent = Boolean(proc?.versions?.node);
  const nc = getNodeCrypto();
  const subtle = getSubtleCrypto();

  const hasNodeSm3 = nodeSupportsSm3();
  const hasNodeSm4 = nodeSupportsSm4();
  const hasNodeSha2 = nodeSupportsSha2();
  const hasNodeAes = nodeSupportsCipher('aes-256-gcm');
  const hasNodeChacha = nodeSupportsCipher('chacha20-poly1305');
  const hasNodeSha3 = nodeSupportsHash('sha3-256') && nodeSupportsHash('shake256');
  const hasNodeHkdf = Boolean(nc && typeof nc.hkdfSync === 'function' && nodeSupportsHash('sha256'));
  const hasNodePbkdf2 = Boolean(nc && typeof nc.pbkdf2Sync === 'function' && nodeSupportsHash('sha256'));
  const hasNodeArgon2 = nodeSupportsArgon2id();
  const hasNodeX25519 = nodeSupportsX25519();
  const hasNodeMlKem = getNodeMlKemCodec('ml-kem-768') !== null;
  const hasNodeMlDsa = getNodeMlDsaCodec('ml-dsa-65') !== null;

  return {
    mode: backendMode,
    hasNodeCrypto: nc !== null,
    hasWebCryptoSubtle: subtle !== null,
    nodeVersion: rawNodePresent ? String(proc.versions.node) : null,
    opensslVersion: rawNodePresent && proc.versions?.openssl ? String(proc.versions.openssl) : null,
    syncBackends: {
      sm3: hasNodeSm3 ? 'node:crypto' : 'pure-ts',
      sm4: hasNodeSm4 ? 'node:crypto' : 'pure-ts',
      sha2: hasNodeSha2 ? 'node:crypto' : 'pure-ts',
      aesGcm: hasNodeAes ? 'node:crypto' : 'pure-ts',
      chacha20Poly1305: hasNodeChacha ? 'node:crypto' : 'pure-ts',
      xchacha20Poly1305: 'pure-ts',
      sha3: hasNodeSha3 ? 'node:crypto' : 'pure-ts',
      hkdf: hasNodeHkdf ? 'node:crypto' : 'pure-ts',
      pbkdf2: hasNodePbkdf2 ? 'node:crypto' : 'pure-ts',
      argon2id: hasNodeArgon2 ? 'node:crypto' : 'pure-ts',
      x25519: hasNodeX25519 ? 'node:crypto' : 'pure-ts',
      mlKem: hasNodeMlKem ? 'node:crypto' : 'pure-ts',
      mlDsa: hasNodeMlDsa ? 'node:crypto' : 'pure-ts',
    },
    asyncBackends: {
      sha2: subtle ? 'webcrypto' : (hasNodeSha2 ? 'node:crypto' : 'pure-ts'),
      aesGcm: subtle ? 'webcrypto' : (hasNodeAes ? 'node:crypto' : 'pure-ts'),
      hkdfSha2: subtle ? 'webcrypto' : (hasNodeHkdf ? 'node:crypto' : 'pure-ts'),
      pbkdf2Sha2: subtle ? 'webcrypto' : (hasNodePbkdf2 ? 'node:crypto' : 'pure-ts'),
      argon2id: hasNodeArgon2 ? 'node:crypto' : 'pure-ts',
      x25519: subtle ? 'webcrypto' : (hasNodeX25519 ? 'node:crypto' : 'pure-ts'),
      mlKem: hasNodeMlKem ? 'node:crypto' : 'pure-ts',
      mlDsa: hasNodeMlDsa ? 'node:crypto' : 'pure-ts',
    },
  };
}
