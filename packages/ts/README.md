# gmkitx (TypeScript / JavaScript)

`gmkitx` 是 GMKit 的零运行时依赖 TypeScript/JavaScript 密码包，提供国密算法（`SM2`、`SM3`、`SM4`、`ZUC`）、256 位现代认证加密（`AES-256-GCM`、`ChaCha20-Poly1305`、`XChaCha20-Poly1305`）、现代哈希与密钥派生（`SHA-3`、`SHAKE`、`HKDF`、`PBKDF2`、`Argon2id`）以及 NIST 后量子与混合加密（`ML-KEM-768/1024`、`ML-DSA-65/87`、`X25519`、`SM2-MLKEM768`、`X25519-MLKEM768`）。

> 当前 `0.x` 版本尚未完成独立第三方安全审计。新增子路径采用 `1.0` Bytes-First（`Uint8Array`）稳定契约；上线前请核对随机源策略（生产建议 `configureRNG('strict')`）、Nonce 唯一性与密钥管理方案。

## 安装与子路径导入

```bash
npm install gmkitx@0.12.0
```

支持 Node.js 18+、现代浏览器和 Edge Worker。生产部署建议选择仍在维护的 Node LTS。Node 24 和 26 会按算法及密钥格式探测原生能力，硬件加速由 CPU 和运行时决定。

ESM 与 CommonJS 各自在同一安装副本内共享随机源和后端配置。混用两种模块格式时需分别配置。手工部署请保留完整的 `dist` 目录，单脚本宿主可选 `dist/index.global.js`。

| 导入路径 | 用途 | 代表导出 |
|:--|:--|:--|
| `gmkitx` | 聚合根入口（含 `0.x` 兼容入口与全部命名空间） | `sm2`, `sm3`, `sm4`, `zuc`, `sha`, `hash`, `aead`, `kdf`, `pqc`, `hybrid` |
| `gmkitx/gm` | 纯国密子路径（不含后量子模块体积与无前缀旧别名） | `sm2GenerateKeyPair`, `sm2Sign`, `sm2Sm4HybridEncrypt`, `sm3Digest`, `sm4Encrypt`, `zucEncrypt` |
| `gmkitx/hash` | 统一字节级哈希、XOF 与 HMAC（对齐 Java `cn.gmkit.hash`） | `sm3DigestBytes`, `sha256Bytes`, `sha256BytesAsync`, `sha3_256`, `shake256`, `hmacSha3_256` |
| `gmkitx/aead` | 256 位认证加密（`node:crypto` / `WebCrypto` 优先） | `aes256GcmSeal`, `aes256GcmSealAsync`, `chacha20Poly1305Seal`, `xchacha20Poly1305Seal` |
| `gmkitx/kdf` | `SHA-3` / `SHAKE` 与密钥派生 | `sha3_256`, `shake256`, `hkdf`, `hkdfAsync`, `pbkdf2`, `argon2id`, `argon2idAsync` |
| `gmkitx/pqc` | NIST FIPS 203/204 后量子密码与 `X25519` | `mlKem768Keygen`, `mlKem768Encapsulate`, `mlDsa65Sign`, `x25519SharedSecret` |
| `gmkitx/hybrid` | 抗 ECC 风险混合 KEM 与 `GMH1` 混合加密信封 | `sm2MlKem768Keygen`, `x25519MlKem768Keygen`, `hybridSeal`, `hybridOpen` |

## 快速验证

```ts
import { sm3Digest, stringToBytes, bytesToString } from 'gmkitx/gm';
import { sm2MlKem768Keygen, hybridSeal, hybridOpen } from 'gmkitx/hybrid';

// 1. 国密 SM3 固定向量自检
if (sm3Digest('abc') !== '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0') {
  throw new Error('SM3 vector mismatch');
}

// 2. 国密 SM2 + 后量子 ML-KEM-768 + AES-256-GCM 混合信封加密与开启
const recipient = sm2MlKem768Keygen();
const aad = stringToBytes('tenant=demo;v=1');
const envelope = hybridSeal(recipient.publicKey, stringToBytes('敏感业务载荷'), {
  suite: 'SM2-MLKEM768-AES256GCM',
  aad,
});
const plain = bytesToString(hybridOpen(recipient.secretKey, envelope, aad));
```

## 文档与本地校验

- [快速入门](https://gmkit.cn/guide/typescript.html) · [1.0.0 稳定 API 路线图](https://gmkit.cn/guide/v1-roadmap.html)
- [TypeScript 使用手册](https://gmkit.cn/manual/typescript/) · [TypeScript API 说明书](https://gmkit.cn/api/typescript/)
- [旧系统迁移指南](https://gmkit.cn/manual/migration.html)

```bash
npm run verify -w packages/ts
```

Apache License 2.0，见 [LICENSE](LICENSE)。内联组件许可证声明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
