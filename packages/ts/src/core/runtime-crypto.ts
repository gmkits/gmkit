/**
 * 宿主原生密码后端探测与包装层（Node 18+ `node:crypto` / 浏览器 `WebCrypto` 优先，纯 TS 兜底）。
 *
 * 设计约束：
 * 1. 不出现静态 `import 'node:crypto'`，通过 `process.getBuiltinModule('node:crypto')`（Node 20.16+/22+/24+ ESM & CJS）
 *    与动态 CJS `require` 获取 Node 原生模块，确保 Vite / Rollup / Webpack / 浏览器 IIFE 产物零 Node polyfill 污染。
 * 2. 对 Node 24+（OpenSSL 3.5+）新增的 `ML-KEM`、`ML-DSA` 与 `argon2Sync`，在首次调用时执行一次兼容性自检，
 *    确认 DER 编解码与输出字节同标准一致后启用原生加速，否则无缝回退至 `@noble/*`。
 * 3. 对浏览器 / Edge Worker 提供 `WebCrypto`（`globalThis.crypto.subtle`）异步优先通道。
 */

import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { nodeSupportsArgon2id } from './runtime-crypto-argon2';
import {
  configureCryptoBackend,
  getCryptoBackendMode,
  getNodeCrypto,
  getSubtleCrypto,
  nodeSupportsCipher,
  nodeSupportsHash,
  nodeSupportsSha2,
  nodeSupportsSm3,
  nodeSupportsSm4,
  nodeSupportsSm4Cipher,
  nodeSupportsX25519,
  webSupportsX25519,
  X25519_PKCS8_PREFIX,
  X25519_SPKI_PREFIX,
  type CryptoBackendKind,
  type CryptoBackendMode,
  type NodeSm4CipherName,
} from './runtime-crypto-base';
import { constantTimeEqual } from './utils';

export {
  configureCryptoBackend,
  getCryptoBackendMode,
  getNodeCrypto,
  getSubtleCrypto,
  nodeSupportsArgon2id,
  nodeSupportsCipher,
  nodeSupportsHash,
  nodeSupportsSha2,
  nodeSupportsSm3,
  nodeSupportsSm4,
  nodeSupportsSm4Cipher,
  nodeSupportsX25519,
  webSupportsX25519,
  X25519_PKCS8_PREFIX,
  X25519_SPKI_PREFIX,
  type CryptoBackendKind,
  type CryptoBackendMode,
  type NodeSm4CipherName,
};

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
 * 返回当前运行时的密码算法后端能力与路由报告。具体调用还取决于密钥编码、种子和随机源配置。
 *
 * @returns 描述各算法族首选后端的 {@link CryptoBackendReport}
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
    mode: getCryptoBackendMode(),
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
