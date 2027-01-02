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

GMKit 正在从单一国密库演进为覆盖 **国密 + 256 位现代认证加密/KDF + NIST 后量子与混合加密** 的多语言密码基础库。本页列出 `0.10.3 -> 0.11.0 -> 0.12.0 -> 1.0.0` 的里程碑边界、新模块稳定 API 设计准则以及 `1.0.0` 计划移除的历史包袱，供新项目按 `1.0` 形态直接接入。

## 版本里程碑

<ApiTable label="GMKit 0.10.3 至 1.0.0 演进节奏" min-width="70rem">

| 里程碑 | 核心交付内容 | 兼容性边界 |
|:--|:--|:--|
| **`0.10.3`（架构奠基）** | 开放 TS 多子路径 `gmkitx/{gm,aead,kdf,pqc,hybrid}` 与 Java 子包 `cn.gmkit.{aead,hash,kdf,pqc,hybrid}`；交付 `AES-256-GCM`、`ChaCha20/XChaCha20-Poly1305`、`SHA-3/SHAKE`、`HKDF/PBKDF2/Argon2id`、`ML-KEM-768/1024`、`ML-DSA-65/87`、`X25519` 与 `GMH1` 混合加密；接入 Node 24+ 与 WebCrypto 原生优先适配层；Java 全面落地 `bcprov-jdk18on:1.87` 与 `Multi-Release JAR`（`JDK 9 / 11 / 22 FFM / 25 JCA PQC`）及 `Module.isNativeAccessEnabled()` + 纯 Java `SM9` 零警告回退 | 新增模块直接锁定 `1.0` Bytes-First 契约；`0.10.x` 国密调用与 JDK 8 根字节码基线保持向后兼容 |
| **`0.11.0`** | Java `gmkit-sm9` 标准包默认使用 Java 和 BC 1.87，新增 KEM、密钥交换、四种 IBE 方案、压缩点与内存 PEM；TypeScript `gmkitx` 接入 OpenSSL 3 原生 `SM3`/`SM4`/`SHA-2` 加速与零拷贝查表 `SM4-GCM` `GHASH`，补齐 `gmkitx/hash` 子路径、`SM2Sm4Hybrid`、SM2 DER 密文编解码及全算法对称 `*Bytes` 入口 | 保留无选项入口、外部 v1 库兼容、JDK 8 根字节码与 TS `0.10.x` 调用兼容 |
| **`0.12.0`（当前基线）** | Java 发布 `cn.gmkit:gmkit-message`（`GB/T 35275-2026` 与 `GB/T 47471-2026` 国标消息），补齐 SM2 签名与密钥交换原始字节 ID、`SM9EncKey.matchesIdentity`、空密文往返与 `SM4-CCM` RFC 3610 载荷校验；TypeScript 修复 Node 18+ ESM 系统随机源、剥离轻量子路径后量子体积、加固异步入参快照与跨上下文 `Uint8Array` 兼容 | 保持 `0.x` 公开 API、JDK 8 基线与历史消费者二进制/源码兼容 |
| **`1.0.0`（正式稳定版）** | 移除无算法前缀旧别名、`export default`、启发式 `autoDecodeString`/`decodeAuto`；`SM4` 移除隐式默认 `ECB`；未认证块模式与 `SHA-1`、`no-Z` 迁入显式 `legacy` 命名空间；默认 `RNGPolicy` 是否变更待结合小程序宿主生态进一步评估；SM2 默认身份继续遵循 `GB/T 35276-2017` 与 `GM/T 0009-2023` 第 10 章的 16 字节 `1234567812345678`，零长度或二进制原始 ID 由显式字节入口承载 | 主版本破坏性切分，此后锁定 `1.x` 语义化兼容承诺 |

</ApiTable>

## `1.0` 稳定 API 的四条设计准则

1. **Bytes-First（原始字节优先，零编码猜测）**：所有密钥、Nonce、盐、AAD、明文、密文与签名在 `aead`、`kdf`、`pqc`、`hybrid` 模块中均固定为 `Uint8Array`（TypeScript）与 `byte[]`（Java）。文本与 Hex/Base64 编解码仅在业务序列化边界显式调用。
2. **单包多子路径 / 单主构件多子包**：
   - TypeScript 保持单一 npm 包 `gmkitx`（零运行时依赖），按 `gmkitx/gm`、`gmkitx/hash`、`gmkitx/aead`、`gmkitx/kdf`、`gmkitx/pqc`、`gmkitx/hybrid` 切分构建块，仅引入国密、哈希或 AEAD 时不会加载后量子模块体积。
   - Java 主包 `cn.gmkit:gmkit` 按职责拆分子包，`cn.gmkit:gmkit-sm9` 可独立引入。两者均支持 Java 8+。
3. **宿主原生优先，纯实现无缝兜底**：TypeScript 在 Node 18~24+ 优先调用 `node:crypto`（含 Node 24+ / OpenSSL 3.5 原生 `ML-KEM`、`ML-DSA`、`Argon2id`），在浏览器 `*Async` 接口优先调用 `WebCrypto` `crypto.subtle`；Java 主包对 `AES-GCM`、`SHA-2`、`SHA-3` 优先使用可用的 JCA 实现。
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

## Java 多版本 JAR 与 SM9 运行方式

Java 主包与 SM9 独立包均保留 Java 8 根字节码。JVM 按当前版本和类名加载适用的多版本类。两个包的普通 Maven 依赖都包含 `bcprov-jdk18on:1.87`。不同 JDK 的 Provider、JIT 和硬件能力会影响实际性能。

<ApiTable label="GMKit Java 多版本 JAR 的职责" min-width="62rem">

| JAR 层级 | 主包 `cn.gmkit:gmkit` | 独立包 `cn.gmkit:gmkit-sm9` |
|:--|:--|:--|
| 根目录 | Java 8 基线，使用 JCA 与 BC 原语 | 默认 Java 后端和可选 JNI 桥接 |
| `META-INF/versions/9/` | JPMS 模块声明 | JPMS 模块声明 |
| `META-INF/versions/11/` | JCA ChaCha20-Poly1305 等 | 沿用已有实现 |
| `META-INF/versions/21/` | 通过 JCA MessageDigest 处理 SHA3 | 沿用已有实现 |
| `META-INF/versions/22/` | 沿用已有实现 | 提供可选 FFM 桥接。标准包仍默认使用 Java 后端 |
| `META-INF/versions/25/` | JCA ML-KEM、ML-DSA、HKDF 等 | 沿用已有实现 |

</ApiTable>

### Java、Rust 和 WebAssembly

- **Java 0.12.0** 使用 BC 的群运算、配对、SM3 和 SM4 等原语。GMKit 维护协议、点压缩与兼容策略。标准 JAR 不内置原生库。显式选择 JNI 或 FFM 时需提供匹配的同版本动态库（含 v2 操作 15 和 16）。
- **Rust** 在 `packages/rust` 工作区内维护独立的 `gmkit`、`gmkit-sm9`、`gmkit-asn1` 与 `gmkit-message` 实现。可选桥接库 `gmkitsm9` 同时导出 Java JNI 和 FFM 所需的接口。Rust 包尚未发布到 crates.io。
- **WebAssembly** 区分两类构建产物：轻量 `gmkit-sm9-wasm` 仅提供公开 KEM 密文点与 DER 之间的转换；通用 `gmkit-ffi` 配合 `gmkit.mjs` 加载器提供国密基础原语与单签名人/单接收者写入范围的国标消息接口。`gmkitx/sm9` 正式 npm 子路径仍在规划中。

## 新项目 `1.0-ready` 接入对照

- **立即采用**：子路径导入（`gmkitx/gm`、`gmkitx/hash`、`gmkitx/aead`、`gmkitx/kdf`、`gmkitx/pqc`、`gmkitx/hybrid`）、Java 新子包（`cn.gmkit.{aead,hash,kdf,pqc,hybrid}` 与 `cn.gmkit.message`）、受控服务端/浏览器显式 `configureRNG('strict')`（小程序若有同步随机源先 `setCustomRNG`）、显式 `InputFormat` / `OutputFormat` 以及两端一致的 `SM2 userId`。
- **禁止新接入**：无算法前缀旧函数（`sign`、`verify`、`digest`、`hmac`、`generateKeyPair`）、`export default`、`autoDecodeString` / `ByteEncodings.decodeAuto`、省略 `SM4` `mode` 的隐式 `ECB` 调用。详细替换表见 [旧系统迁移指南](/manual/migration.html)。
