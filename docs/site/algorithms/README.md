---
title: 算法与协议能力
description: 对照国密、认证加密、摘要、密钥派生、后量子密码与 GMH1 信封的双语言能力和协议字段。
icon: shield
category:
  - 算法
tag:
  - 算法
  - 后量子
  - 跨语言
---

# 算法与协议能力

选择算法名称可查看协议字段、长度和标准依据。选择 Java 或 TypeScript 列中的入口可查看具体调用、默认值和错误处理。

## 双语言支持矩阵

<ApiTable class="language-matrix" label="双语言算法与协议支持矩阵" min-width="60rem">

| 算法与协议 | Java | TypeScript | 支持范围 |
|:--|:--|:--|:--|
| [SM2](/algorithms/SM2.html) | [cn.gmkit.sm2](/manual/java/api/sm2.html) | [gmkitx/gm](/manual/typescript/api/sm2.html) | 签名验签、加解密、公钥压缩和密钥交换 |
| [SM3](/algorithms/SM3.html) | [cn.gmkit.sm3](/manual/java/api/sm3.html) | [gmkitx/gm](/manual/typescript/api/sm3.html) | 256 位摘要和 HMAC-SM3 |
| [SM4](/algorithms/SM4.html) | [cn.gmkit.sm4](/manual/java/api/sm4.html) | [gmkitx/gm](/manual/typescript/api/sm4.html) | GCM、CCM、CBC、CTR、CFB、OFB 和 ECB |
| [ZUC](/algorithms/ZUC.html) | [cn.gmkit.zuc](/manual/java/api/zuc.html) | [gmkitx/gm](/manual/typescript/api/zuc.html) | ZUC-128、128-EEA3 加密和 128-EIA3 完整性保护 |
| [SM9](/algorithms/SM9.html) | [gmkit-sm9 独立包](/manual/java/api/sm9.html) | 暂不提供 | 标识签名、IBE、密钥封装、密钥交换和 PEM。IBE 旧入口上限 255 字节，选项式入口上限 16 MiB |
| [SHA-2](/algorithms/SHA.html) | [Sha2](/manual/java/api/hash.html) | [gmkitx](/manual/typescript/api/sha.html) | SHA-256、SHA-384、SHA-512 和对应 HMAC |
| [认证加密](/algorithms/AEAD.html) | [cn.gmkit.aead](/manual/java/api/aead.html) | [gmkitx/aead](/manual/typescript/api/aead.html) | AES-128/256-GCM、ChaCha20-Poly1305、XChaCha20-Poly1305 |
| [SHA-3 与 SHAKE](/algorithms/KDF.html) | [Sha3](/manual/java/api/hash.html) | [gmkitx/kdf](/manual/typescript/api/kdf.html) | SHA3-256/384/512、HMAC-SHA3、SHAKE128/256 |
| [密钥派生](/algorithms/KDF.html) | [cn.gmkit.kdf](/manual/java/api/kdf.html) | [gmkitx/kdf](/manual/typescript/api/kdf.html) | HKDF（含 SM3）、PBKDF2、Argon2id |
| [密钥封装、签名与协商](/algorithms/PQC-HYBRID.html) | [cn.gmkit.pqc](/manual/java/api/pqc.html) | [gmkitx/pqc](/manual/typescript/api/pqc.html) | 后量子 ML-KEM-768/1024、ML-DSA-65/87 和经典 X25519 |
| [混合加密](/algorithms/PQC-HYBRID.html) | [cn.gmkit.hybrid](/manual/java/api/hybrid.html) | [gmkitx/hybrid](/manual/typescript/api/hybrid.html) | SM2 或 X25519 与 ML-KEM-768 组合，支持四种 GMH1 信封套件 |

</ApiTable>

Java 还提供 [SM2 + SM4 载荷对象](/manual/java/api/integration.html)，用于 Java 进程内传递加密结果。与 TypeScript 交换 GMH1 信封时，请使用 `HybridSeal` 和 `hybridSeal`。

## 跨语言通用约定

- **原始字节。** AEAD、KDF、PQC 和 GMH1 接口使用 `byte[]` 或 `Uint8Array` 传入密钥、消息和密文。需要文本传输时，双方约定小写 Hex 或标准 RFC 4648 Base64。
- **文本编码。** 消息、口令和关联数据由字符串转换成字节时，双方统一使用 UTF-8。
- **字段长度。** AES-GCM 和 ChaCha20-Poly1305 使用 12 字节 nonce，XChaCha20-Poly1305 使用 24 字节 nonce。ZUC 的 `bitLength` 以比特计。
- **互操作验证。** `vectors/interop.json` 收录 70 组共享用例，覆盖国密、AEAD、SHA-3、KDF、PQC 和四种 GMH1 套件。接入时请对照[跨语言协议示例](/manual/interoperability.html)核对双方实际字段。
