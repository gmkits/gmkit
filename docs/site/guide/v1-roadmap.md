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
| **`0.10.3`（当前基线）** | 开放 TS 多子路径 `gmkitx/{gm,aead,kdf,pqc,hybrid}` 与 Java 子包 `cn.gmkit.{aead,hash,kdf,pqc,hybrid}`；交付 `AES-256-GCM`、`ChaCha20/XChaCha20-Poly1305`、`SHA-3/SHAKE`、`HKDF/PBKDF2/Argon2id`、`ML-KEM-768/1024`、`ML-DSA-65/87`、`X25519` 与 `GMH1` 混合加密；接入 Node 24+ 与 WebCrypto 原生优先适配层；Java 全面落地 `bcprov-jdk18on:1.87` 与 `Multi-Release JAR`（`JDK 9 / 11 / 22 FFM / 25 JCA PQC`）及 `Module.isNativeAccessEnabled()` + 纯 Java `SM9` 零警告回退 | 新增模块直接锁定 `1.0` Bytes-First 契约；`0.10.x` 国密调用与 JDK 8 根字节码基线保持向后兼容 |
| **`0.11.0`（下一迭代）** | 落地纯 Rust 自包含 `SM9` 引擎（单 `cdylib` 替代 `libgmssl` + `libgmkitsm9` 双库，同时服务 JDK 22+ FFM 与 JDK 8~21 JNI，计划在 0.11.1 同源编译 `.wasm` 开放 TS `gmkitx/sm9`）；补齐 `P-384/P-521`、`Ed25519/Ed448/X448`、`RSA-OAEP/PSS`、通用 `PKCS#8`/`SPKI` PEM 与流式对称接口 | 增量扩展，不破坏 `0.10.3` 已交付接口，继续保留 JDK 8 根字节码兼容 |
| **`1.0.0`（正式稳定版）** | 移除无算法前缀旧别名、`export default`、启发式 `autoDecodeString`/`decodeAuto`；默认 `RNGPolicy` 切换为 `'strict'`；`SM4` 移除隐式默认 `ECB`；未认证块模式与 `SHA-1`、`no-Z` 迁入显式 `legacy` 命名空间；SM2 空 `userId: ''` 对齐 `GM/T 0009-2023`（`ENTL = 0`） | 主版本破坏性切分，此后锁定 `1.x` 语义化兼容承诺 |

</ApiTable>

## `1.0` 稳定 API 的四条设计准则

1. **Bytes-First（原始字节优先，零编码猜测）**：所有密钥、Nonce、盐、AAD、明文、密文与签名在 `aead`、`kdf`、`pqc`、`hybrid` 模块中均固定为 `Uint8Array`（TypeScript）与 `byte[]`（Java）。文本与 Hex/Base64 编解码仅在业务序列化边界显式调用。
2. **单包多子路径 / 单主构件多子包**：
   - TypeScript 保持单一 npm 包 `gmkitx`（零运行时依赖），按 `gmkitx/gm`、`gmkitx/aead`、`gmkitx/kdf`、`gmkitx/pqc`、`gmkitx/hybrid` 切分构建块，仅引入国密或 AEAD 时不会加载后量子模块体积。
   - Java 保持单一主构件 `cn.gmkit:gmkit`（Java 8 根字节码基线，仅依赖 `bcprov-jdk18on:1.87`，在 JDK 9~25 下自动启用 `Multi-Release` 多版本优化），按职责拆分子包。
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

## Java `Multi-Release JAR` 与 JDK 22+ FFM 零警告架构（`0.10.3` 已内置）及 `0.11.0` 纯 Rust `SM9` 规划

自 `0.10.3` 起，`cn.gmkit:gmkit` 与 `cn.gmkit:gmkit-sm9` 已在不放弃 JDK 8 兼容性的前提下全面构建为标准 `Multi-Release JAR`（底层配合 `bcprov-jdk18on:1.87` 与 `-Xlint:-options` 编译零警告），并在 `0.11.0` 进一步将原生层收敛为纯 Rust Java 后端核心：

<ApiTable label="GMKit Java Multi-Release JAR 版本分层与零警告路由" min-width="72rem">

| JAR 层级 | 激活运行时 | 关键 JEP | 主包 `cn.gmkit:gmkit` 加速策略 | `cn.gmkit:gmkit-sm9` 桥接与零警告策略 |
|:--|:--|:--|:--|:--|
| 根目录 `/` | **JDK 8~21** | Java SE 8 (`major=52`) | JCA `AES/GCM/NoPadding`、`SHA-2` + `bcprov-jdk18on`（含裸 32B `X25519` 无 DER 快速路径） | **JDK 8~21** 优先走 **JNI**（无内置原生库架构自动回退纯 Java） |
| `META-INF/versions/9/` | **JDK 9+** | JEP 238 / JEP 261 | 显式 `module-info.class` | 显式 `module-info.class` |
| `META-INF/versions/11/` | **JDK 11+** | JEP 329 | `ChaCha20-Poly1305` 委托 JCA `Cipher`（受限 JCA 自动回退 BC） | 复用 JDK 9 模块层 |
| `META-INF/versions/21/` | **JDK 21 LTS+** | HotSpot SHA-3 Intrinsics | `SHA3-256/384/512` 委托具备硬件指令内联的 JCA `MessageDigest` | 复用 JDK 9 模块层 |
| `META-INF/versions/22/` | **JDK 22+** | **JEP 454（FFM 正式转正）** | 复用 JDK 21 JCA 层 | **切换至 Panama FFM（`java.lang.foreign`）**：检测 `Module.isNativeAccessEnabled()`，已授权时走 FFM 直连 `gmkit_sm9_*` C-ABI（SHA-256 篡改校验 fail-closed），未传 `--enable-native-access` 裸跑时自动走内置纯 Java `SM9` 引擎（与 GmSSL PEM/签名/密文逐字节互通），**消除 `WARNING: A restricted method...` 控制台告警** |
| `META-INF/versions/25/` | **JDK 25 LTS+** | JEP 496 / 497 / 510 | `MlKem`、`MlDsa`、`Hkdf(SHA-2)`、`HmacSHA3-*` 直接委托 JDK 25 标准 JCA `KEM` / `Signature` / `KDF` / `Mac` | 复用 JDK 22 FFM 与零警告权限感知层 |

</ApiTable>

### 纯 Rust `SM9` Java 后端收敛（`0.11.0`）

- **单库自包含替代双 C 动态库**：以纯 Rust crate `packages/rust/gmkit-sm9` 实现 `GM/T 0044.1~4-2025` 与 `GM/T 0044.5-2016`（`GB/T 38635.1~2-2020`）BN256 塔式扩域与 R-ate 双线性对及 `PBES2(PBKDF2-HMAC-SM3, SM4-CBC)` 加密 PEM 兼容层；每个平台由原先 `libgmssl` + `libgmkitsm9` 两个动态库收敛为 **1 个无需外部 GmSSL的 `cdylib`**，同时导出 C-ABI（供 JDK 22+ FFM 调用）与 JNI 符号（供 JDK 8~21 调用）。
- **0.11.1 规划 · 同源编译 WebAssembly 开放 `gmkitx/sm9`**：同一份 Rust 核心同步编译为 `wasm32-unknown-unknown` 轻量 `.wasm`，在 TypeScript 侧新增按需加载子路径 `gmkitx/sm9`，实现前后端 `SM9` 标识密码互通。

## 新项目 `1.0-ready` 接入对照

- **立即采用**：子路径导入（`gmkitx/gm`、`gmkitx/aead`、`gmkitx/kdf`、`gmkitx/pqc`、`gmkitx/hybrid`）、Java 新子包（`cn.gmkit.{aead,hash,kdf,pqc,hybrid}`）、显式 `configureRNG('strict')`、显式 `InputFormat` / `OutputFormat` 以及非空 `SM2 userId`。
- **禁止新接入**：无算法前缀旧函数（`sign`、`verify`、`digest`、`hmac`、`generateKeyPair`）、`export default`、`autoDecodeString` / `ByteEncodings.decodeAuto`、省略 `SM4` `mode` 的隐式 `ECB` 调用。详细替换表见 [旧系统迁移指南](/manual/migration.html)。
