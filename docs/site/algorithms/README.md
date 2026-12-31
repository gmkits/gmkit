---
title: 算法与协议能力
description: 对照国密（SM2/SM3/SM4/ZUC/SM9）、256 位 AEAD、SHA-3/KDF 与 NIST 后量子混合加密的双语言能力与协议字段。
icon: shield
category:
  - 算法
tag:
  - 算法
  - 后量子
  - 跨语言
---

# 算法与协议能力

本目录聚焦算法选型、二进制协议布局、跨语言参数对齐与标准依据。具体函数签名、重载、返回值和异常条件统一维护在 [TypeScript 说明书](/api/typescript/) 与 [Java 说明书](/api/java/) 中。

## 双语言支持矩阵

<ApiTable label="GMKit 算法支持矩阵" min-width="70rem">

| 算法族 | Java `cn.gmkit` | TypeScript `gmkitx` | 关键协议能力 |
|:--|:--:|:--:|:--|
| [SM2](/algorithms/SM2) | `cn.gmkit.sm2` | `gmkitx/gm` | 256 位 `sm2p256v1` 密钥、公钥压缩、加解密、签名验签、密钥交换 |
| [SM3](/algorithms/SM3) | `cn.gmkit.sm3` | `gmkitx/gm` | 256 位国密杂凑与 HMAC-SM3 |
| [SM4](/algorithms/SM4) | `cn.gmkit.sm4` | `gmkitx/gm` | 128 位分组密码：GCM、CCM、CBC、CTR、CFB、OFB、ECB |
| [ZUC](/algorithms/ZUC) | `cn.gmkit.zuc` | `gmkitx/gm` | ZUC-128、3GPP 128-EEA3 消息加密、128-EIA3 完整性认证 |
| [SM9](/algorithms/SM9.html) | `cn.gmkit:gmkit-sm9` | 不提供 | 五平台本地库（JNI / JDK 22+ FFM）与零警告纯 Java 双引擎标识签名与标识加密（`GM/T 0044.1~4-2025`） |
| [SHA-2](/algorithms/SHA) | `cn.gmkit.hash.Sha2` | `gmkitx` (`sha`) | FIPS 180-4 SHA-256 / SHA-384 / SHA-512 与对应 HMAC |
| [256 位 AEAD](/algorithms/AEAD) | `cn.gmkit.aead` | `gmkitx/aead` | `AES-128/256-GCM`、`ChaCha20-Poly1305`（12B Nonce）、`XChaCha20-Poly1305`（24B Nonce） |
| [SHA-3 与 KDF](/algorithms/KDF) | `cn.gmkit.{hash,kdf}` | `gmkitx/kdf` | `SHA3-256/384/512`、`SHAKE128/256`、`HKDF`（含 SM3）、`PBKDF2`、`Argon2id` |
| [后量子与混合加密](/algorithms/PQC-HYBRID) | `cn.gmkit.{pqc,hybrid}` | `gmkitx/{pqc,hybrid}` | `ML-KEM-768/1024`、`ML-DSA-65/87`、`X25519`、`SM2-MLKEM768`、`X25519-MLKEM768` 与 `GMH1` 信封 |

</ApiTable>

## 跨语言通用约定

- **Bytes-First 二进制协议**：`aead`、`kdf`、`pqc`、`hybrid` 全系接收并返回原始字节（`Uint8Array` / `byte[]`），跨网传输时由业务层显式编码为小写 Hex 或标准 RFC 4648 Base64。
- **文本统一 UTF-8**：所有涉及字符串转字节的摘要、口令和关联数据均固定采用 UTF-8 编码。
- **共享向量锁定**：`vectors/interop.json` 包含 70 组双向验证用例，覆盖国密、AEAD、SHA-3/KDF、PQC 及四套 `GMH1` 混合加密信封。
