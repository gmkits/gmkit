---
title: 1.0.0 稳定 API 规范与演进路线图
description: 说明 GMKit 从 0.10.3 到 1.0.0 的多算法架构、Bytes-First 契约、GMH1 混合信封格式与破坏性清理计划。
icon: milestone
order: 5
category:
  - 使用指南
tag:
  - 1.0.0
  - 路线图
  - 架构
---

# 1.0.0 稳定 API 规范与演进路线图

GMKit 正在从单一国密库演进为覆盖 **国密 + 256 位现代认证加密/KDF + NIST 后量子与混合加密** 的多语言密码基础库。本页列出 `0.10.3 -> 0.11.0 -> 1.0.0` 的里程碑边界、新模块稳定 API 设计准则以及 `1.0.0` 计划移除的历史包袱，供新项目按 `1.0` 形态直接接入。

## 三阶段里程碑

<ApiTable label="GMKit 0.10.3 至 1.0.0 演进节奏" min-width="70rem">

| 里程碑 | 核心交付内容 | 兼容性边界 |
|:--|:--|:--|
| **`0.10.3`（当前基线）** | 开放 TS 多子路径 `gmkitx/{gm,aead,kdf,pqc,hybrid}` 与 Java 子包 `cn.gmkit.{aead,hash,kdf,pqc,hybrid}`；交付 `AES-256-GCM`、`ChaCha20/XChaCha20-Poly1305`、`SHA-3/SHAKE`、`HKDF/PBKDF2/Argon2id`、`ML-KEM-768/1024`、`ML-DSA-65/87`、`X25519` 与 `GMH1` 混合加密；接入 Node 24+ 与 WebCrypto 原生优先适配层 | 新增模块直接锁定 `1.0` Bytes-First 契约；`0.10.x` 国密调用保持向后兼容 |
| **`0.11.0`（下一迭代）** | 补齐经典高安全级非对称算法（`P-384` / `P-521`、`Ed25519` / `Ed448` / `X448`、`RSA-OAEP/PSS` 3072/4096）、全算法通用 `PKCS#8` / `X.509 SPKI` PEM 编解码器与流式对称处理接口 | 增量扩展，不破坏 `0.10.3` 已交付接口 |
| **`1.0.0`（正式稳定版）** | 移除无算法前缀旧别名、`export default`、启发式 `autoDecodeString`/`decodeAuto`；默认 `RNGPolicy` 切换为 `'strict'`；`SM4` 移除隐式默认 `ECB`；未认证块模式与 `SHA-1`、`no-Z` 迁入显式 `legacy` 命名空间；SM2 空 `userId: ''` 对齐 `GM/T 0009-2023`（`ENTL = 0`） | 主版本破坏性切分，此后锁定 `1.x` 语义化兼容承诺 |

</ApiTable>

## `1.0` 稳定 API 的四条设计准则

1. **Bytes-First（原始字节优先，零编码猜测）**：所有密钥、Nonce、盐、AAD、明文、密文与签名在 `aead`、`kdf`、`pqc`、`hybrid` 模块中均固定为 `Uint8Array`（TypeScript）与 `byte[]`（Java）。文本与 Hex/Base64 编解码仅在业务序列化边界显式调用。
2. **单包多子路径 / 单主构件多子包**：
   - TypeScript 保持单一 npm 包 `gmkitx`（零运行时依赖），按 `gmkitx/gm`、`gmkitx/aead`、`gmkitx/kdf`、`gmkitx/pqc`、`gmkitx/hybrid` 切分构建块，仅引入国密或 AEAD 时不会加载后量子模块体积。
   - Java 保持单一主构件 `cn.gmkit:gmkit`（Java 8 基线，仅依赖 `bcprov-jdk15to18:1.87`），按职责拆分子包。
3. **宿主原生优先，纯实现无缝兜底**：TypeScript 在 Node 18~24+ 优先调用 `node:crypto`（含 Node 24+ / OpenSSL 3.5 原生 `ML-KEM`、`ML-DSA`、`Argon2id`），在浏览器 `*Async` 接口优先调用 `WebCrypto` `crypto.subtle`；Java 对 `AES-GCM`、`SHA-2`、`SHA-3` 优先调用 JVM JCA 硬件指令集。
4. **防降级自描述加密信封**：跨语言混合加密信封 `GMH1` 在二进制头中固化魔数与套件 ID，并将头部和 KEM 密文绑定进 AEAD AAD，任何篡改在解密前直接拒绝。

## `GMH1` 跨语言混合加密信封规范

二进制布局：

```text
+------------+------------+-------------------+---------------+------------------+-----------+
| Magic (4B) | Suite (1B) | Encapsulated Key  |  Nonce (12/24)| AEAD Ciphertext  | Tag (16B) |
|  "GMH1"    | 0x01..0x04 | 1153B 或 1120B    |  12B 或 24B   |   |plaintext|    |  128-bit  |
+------------+------------+-------------------+---------------+------------------+-----------+
```

<ApiTable label="GMH1 混合信封套件参数" min-width="70rem">

| `suiteId` | 套件标识 | KEM 公钥 / 密文 | Nonce | KDF 与对称 AEAD |
|:--:|:--|:--:|:--:|:--|
| `0x01` | `SM2-MLKEM768-AES256GCM` | 1249 B / 1153 B | 12 B | `HKDF-SM3` → `AES-256-GCM`（32B key） |
| `0x02` | `SM2-MLKEM768-SM4GCM` | 1249 B / 1153 B | 12 B | `HKDF-SM3` → `SM4-GCM`（16B key） |
| `0x03` | `X25519-MLKEM768-AES256GCM` | 1216 B / 1120 B | 12 B | `HKDF-SHA256` → `AES-256-GCM`（32B key） |
| `0x04` | `X25519-MLKEM768-XCHACHA20POLY1305` | 1216 B / 1120 B | 24 B | `HKDF-SHA256` → `XChaCha20-Poly1305`（32B key） |

</ApiTable>

认证绑定附加数据为 `effectiveAad = header(5B) || encapsulatedKey || uint32BE(aad.length) || aad`，在 `vectors/interop.json` 中由 Java 与 TypeScript 双向验证。

## 新项目 `1.0-ready` 接入对照

- **立即采用**：子路径导入（`gmkitx/gm`、`gmkitx/aead`、`gmkitx/kdf`、`gmkitx/pqc`、`gmkitx/hybrid`）、Java 新子包（`cn.gmkit.{aead,hash,kdf,pqc,hybrid}`）、显式 `configureRNG('strict')`、显式 `InputFormat` / `OutputFormat` 以及非空 `SM2 userId`。
- **禁止新接入**：无算法前缀旧函数（`sign`、`verify`、`digest`、`hmac`、`generateKeyPair`）、`export default`、`autoDecodeString` / `ByteEncodings.decodeAuto`、省略 `SM4` `mode` 的隐式 `ECB` 调用。详细替换表见 [旧系统迁移指南](/manual/migration.html)。
