---
title: 主流密码库横向对比
description: 横向对比 GMKit 与 Hutool Crypto、Bouncy Castle、sm-crypto、Noble 及 Tongsuo/GmSSL 的定位、算法范围与协议边界。
icon: scale-balanced
order: 3
category:
  - 使用指南
tag:
  - 横向对比
  - Hutool
  - Bouncy Castle
  - 选型
---

# 主流密码库横向对比

工程选型时，单一密码库很难同时覆盖所有运行时与合规诉求。本页将 GMKit（Java `0.11.0`、TypeScript `0.10.3`）与 Java、TypeScript/JavaScript 及原生 C 生态中常用的代表性密码库进行客观横向对比，明确各自的设计定位、算法覆盖、工程边界与协作方式。

::: info 对照口径说明
本页仅基于各开源项目的公开版本特性、依赖结构与本仓库实测互操作范围进行归纳（Java 侧基于 `hutool-crypto 5.8.43` 与 `bcprov-jdk18on 1.87` 实测 fixture），不构成第三方产品的安全评估结论。
:::

## 核心定位速览

<ApiTable label="主流密码库设计定位对比" min-width="72rem">

| 密码库 | 目标运行时 | 核心定位 | 依赖与分发特征 |
|:--|:--|:--|:--|
| **GMKit**（`cn.gmkit` / `gmkitx`） | Java 8+ & TypeScript（Node 18~24+ / 浏览器 / Edge） | 国密 + 256 位现代 AEAD/KDF + NIST 后量子与混合信封的**同源双栈互操作库** | TS 零运行时依赖（宿主原生优先 + 纯 TS 回退）；Java 主包仅依赖 `bcprov-jdk18on`（兼容 JDK 8 并启用 JDK 9~25 多版本优化）；`gmkit-sm9` 单 JAR 内置五平台原生库 |
| **Hutool Crypto**（`cn.hutool:hutool-crypto`） | Java 8+ | 面向日常业务开发的 Java 综合工具包密码门面 | 依赖 `hutool-core`，使用国密/ECC 时需业务方自行引入并管理 Bouncy Castle 版本 |
| **Bouncy Castle**（`org.bouncycastle:bcprov-*`） | Java / C# | 密码学基础原语与 JCA Provider 工业底座（GMKit Java 底层亦使用其原语） | 提供 ASN.1、PKIX、CMS 和 SM9 双线性配对等接口，Java 1.87 的 SM9 互通范围见下表 |
| **`sm-crypto` / `gm-crypto`** | JavaScript / Node.js | 前端社区早期轻量国密工具包 | 聚焦 `SM2/SM3/SM4` 基础接口；多以字符串/Hex 隐式入参为主，不含后量子、现代 256 位 AEAD 与同源后端包 |
| **`@noble/*` 系列**（`curves` / `hashes` / `ciphers` / `post-quantum`） | TypeScript / JavaScript | 国际现代密码学零依赖可审计纯 TS 原语标杆（`gmkitx` 纯 TS 回退层基于此构建） | 纯 JS/TS 实现，覆盖国际 ECC、AEAD、KDF 与 FIPS 203/204，但不含 `SM2/SM4/ZUC/HKDF-SM3` 等国密算法，也不内置宿主原生路由 |
| **Tongsuo（铜锁）/ GmSSL** | C / C++（及各语言 FFI 绑定） | 原生 C 密码引擎、国密 TLS（TLCP/RFC 8998）与命令行工具栈 | C 原生吞吐高、支持 `SM9` 与传输层协议栈；跨平台应用分发需自行处理多架构交叉编译与 FFI/JNI 生命周期 |

</ApiTable>

## Java 生态横向对比（GMKit vs Hutool vs Bouncy Castle）

对于 Java 服务端团队，最常见的选型疑问是：“项目里已经有 `hutool-crypto` 或 `Bouncy Castle`，它与 `cn.gmkit` 的差异在哪里？”

<ApiTable label="Java 密码库能力矩阵" min-width="76rem">

| 能力维度 | GMKit Java (`0.11.0`) | Hutool Crypto (`5.8.x`) | Bouncy Castle (`1.87`) |
|:--|:--|:--|:--|
| **SM2 加解密 / 签名 / 密钥交换** | 支持 `C1C3C2`/`C1C2C3`、`RAW`/`DER`、显式 `userId`、带 `S1`/`S2` 确认的两轮密钥交换 | 支持加解密与签名验签门面；密钥交换与跨端字段约定需结合底层 BC 自行封装 | 提供完整 `SM2Engine`、`SM2Signer`、`SM2KeyExchange` 底层原语，需业务层自行编排参数 |
| **SM3 / HMAC-SM3** | 支持一次性与多编码摘要、`HMAC-SM3`、`HKDF-SM3`、`PBKDF2-SM3` | 支持 `SmUtil.sm3` 与 `HMac(HmacAlgorithm.HmacSM3)` | 提供 `SM3Digest`、`HMac`、`HKDFBytesGenerator` 原语 |
| **SM4 工作模式** | 统一覆盖 `ECB`/`CBC`/`CTR`/`CFB`/`OFB`/`GCM`/`CCM` 七种模式与 AEAD AAD/Tag 校验 | 常用对称模式可通过 `SmUtil.sm4` 与 `SymmetricCrypto` 构造；AEAD Tag 分离/合并与跨端对齐需手工处理 | 提供全部底层分组模式与 `GCMBlockCipher`/`CCMBlockCipher` |
| **ZUC（祖冲之）与 3GPP 空口算法** | 内置 `ZUC-128` 流加密、字/字节密钥流、非整字节尾比特掩码 `128-EEA3` 与 `128-EIA3` MAC | `ZUC` 仅覆盖基础流加密包装，未针对非整字节比特流 `EEA3`/`EIA3` 提供跨语言锁定门面 | 提供 `Zuc128Engine` 与 `Zuc128Mac` 原语，需熟悉比特长度与 IV 拼装细节 |
| **SM9 标识密码（GM/T 0044-2025）** | 独立包 `cn.gmkit:gmkit-sm9` 提供签名、IBE、密钥封装和密钥交换。五平台 Rust 动态库支持 JNI 和 FFM，另有纯 Java 实现 | **不支持** | Java 1.87 支持签名、KEM、密钥交换与 IBE。[SM9Engine](https://github.com/bcgit/bc-java/blob/r1rv87/core/src/main/java/org/bouncycastle/crypto/engines/SM9Engine.java) 支持 XOR 和 SM4-ECB，未提供 2025 版的零 IV CBC 模式 |
| **256 位现代 AEAD** | `cn.gmkit.aead`：`AES-128/256-GCM`（委托 JVM JCA 硬件加速）、`ChaCha20-Poly1305`、`XChaCha20-Poly1305`（24B Nonce） | 支持 JCA/BC 对称封装（如 AES-GCM），不含开箱即用的 `XChaCha20-Poly1305` Bytes-First 门面 | 支持全部底层 AEAD 原语 |
| **现代哈希与口令硬化 KDF** | `cn.gmkit.hash` / `cn.gmkit.kdf`：`SHA-2`、`SHA-3`/`SHAKE`、`HKDF`（5 种哈希）、`PBKDF2`、`Argon2id`（v0x13 含 `secret` 胡椒密钥） | 支持常见摘要与 `PBKDF2`；`Argon2id` 与 `HKDF-SM3` 需直接调 BC 原语 | 提供 `Argon2BytesGenerator`、`SHAKEDigest` 等底层原语 |
| **NIST 后量子密码（PQC）** | `cn.gmkit.pqc`：FIPS 203 `ML-KEM-768/1024`、FIPS 204 `ML-DSA-65/87`（支持 `context` 域分隔）及 `X25519`（拒绝全零低阶点） | **不支持** | `1.87` 已内置 `MLKEM*` / `MLDSA*` 底层参数与生成器（GMKit Java 底层即封装于此） |
| **抗 ECC 风险混合加密信封** | `cn.gmkit.hybrid`：`SM2-MLKEM768` / `X25519-MLKEM768` 混合 KEM + 四套自描述 `GMH1` 二进制信封（防头部/套件降级），且与前端 `gmkitx` 逐字节互通 | **不支持**（`SM2` 无内置混合信封；GMKit 另提供 `SM2Sm4Hybrid` 强制拦截未认证模式降级） | 需自行设计经典+PQC 组合 KDF 转录绑定与信封协议格式 |
| **X.509 证书 / PKCS#12 / CMS / RSA** | **不在范围内**（专注密码原语与跨语言二进制信封） | **支持**（`KeyUtil`、`PemUtil`、RSA/DSA/证书链读写丰富） | **全面支持**（`bcpkix` / `bctls` 行业标准实现） |
| **跨端前端配套与共享测试向量** | 同仓库配套 npm `gmkitx`，由 **70 组共享 JSON 向量**在 CI 双向强制对账 | 无官方同源前端包，前后端对接易因默认 `C1C2C3`/`C1C3C2`、ASN.1 或 `userId` 差异踩坑 | 无官方同源 TypeScript 包 |

</ApiTable>

### 与 Hutool 的核心架构差异

1. **二进制契约 vs 字符串便捷推断**：Hutool 面向通用业务脚本提供了大量自动处理 Hex/Base64/UTF-8 的重载；而在跨语言加密协议中，诸如以 `0x` 开头的合法 Base64 或非 UTF-8 原始密文字节极易在隐式转换中损坏。GMKit 新增的 `1.0` 标准模块全部采用 **Bytes-First（`byte[]` / `Uint8Array`）** 契约，将编码转换严格收敛在序列化边界。
2. **协议防降级与安全默认边界**：例如在 `SM2 + SM4` 混合加密场景中，`SM2Sm4Hybrid` 与 `GMH1` `HybridSeal` 强制要求受认证的 AEAD 模式（`GCM` 固定 16 字节标签），并在私钥解封或业务解密前校验绑定的头部与 AAD，从 API 层面阻断将密文模式篡改为 `CTR`/`CBC` 的选择密文降级攻击。
3. **前后端统一线格式**：以往“后端 Hutool + 前端 `sm-crypto`”是最常见的联调排障重灾区（公钥是否带 `04`、密文是否带 ASN.1 头、签名是 `r||s` 还是 `DER`、默认 `C1C2C3` 还是 `C1C3C2`）。GMKit 在同一仓库内维护 Java 与 TypeScript 两端实现，一套 `GMH1` 信封或 `SM2`/`SM4-GCM` 参数无需二次适配即可跨进程互通。

::: tip 存量 Hutool 项目共存建议
如果现有 Java 系统已大量使用 Hutool 处理常规工具类、RSA 或 X.509 证书，**无需卸载 Hutool**。只需在 `dependencyManagement` 中统一 Bouncy Castle 产物族（避免 `bcprov-jdk15on`、`bcprov-jdk15to18`、`bcprov-jdk18on` 混用），即可按需引入 `cn.gmkit:gmkit`。SM9 需单独引入 `cn.gmkit:gmkit-sm9`。对接验证代码见 [Java 与 Hutool 对接指南](/integrations/java-hutool.html)。
:::

## TypeScript / Web 生态横向对比（`gmkitx` vs `sm-crypto` vs `@noble/*`）

<ApiTable label="TypeScript / JavaScript 密码库能力矩阵" min-width="76rem">

| 能力维度 | `gmkitx` (`0.10.3`) | `sm-crypto` / `gm-crypto` | `@noble/*` 原语家族 | 原生 `node:crypto` / `WebCrypto` |
|:--|:--|:--|:--|:--|
| **国密四件套（SM2/SM3/SM4/ZUC）** | 全覆盖（含 SM2 密钥交换、SM4 七模式 GCM/CCM、ZUC 非整字节 `EEA3`/`EIA3`） | 仅覆盖 SM2/SM3/SM4 子集（普遍缺少 SM2 密钥交换、SM4-CCM 或 ZUC 3GPP 算法） | **不支持** | 浏览器 `WebCrypto` **不支持国密**；Node 依赖底层 OpenSSL 编译选项（部分发行版禁用 SM2/ZUC） |
| **256 位 AEAD / SHA-3 / Argon2id** | `gmkitx/aead` 与 `gmkitx/kdf` 全覆盖（含 `XChaCha20-Poly1305` 与 `HKDF-SM3`） | **不支持** | 分散在 `@noble/ciphers` 与 `@noble/hashes` 多个独立包中（不含 `HKDF-SM3`） | `WebCrypto` 不支持 `XChaCha20`、`SHA-3` 与 `Argon2id`；Node 24+ 才原生提供 `argon2Sync` |
| **后量子（ML-KEM / ML-DSA）与混合信封** | `gmkitx/pqc` 与 `gmkitx/hybrid`（内置 `SM2-MLKEM768` 与 `X25519-MLKEM768` 四套 `GMH1` 信封） | **不支持** | `@noble/post-quantum` 提供底层 FIPS 203/204 原语，不含国密混合 KEM 与 `GMH1` 信封封装 | 浏览器 `WebCrypto` 尚未普及标准 ML-KEM/ML-DSA 接口；Node 需 24+（OpenSSL 3.5+） |
| **宿主原生硬件加速路由** | **自动感知**：Node 18~24+ 优先调 `node:crypto`（含 Node 24+ 原生 PQC/Argon2id），浏览器 `*Async` 优先调 `crypto.subtle`，缺失时自动回退纯 TS | 纯 JS 大数运算，无宿主原生委托 | 纯 TS 实现，需调用方自行编写 `WebCrypto` / `node:crypto` 分支切换代码 | 原生 C/硬件指令性能高，但跨运行时（Node 18 vs 24 vs 浏览器 vs 小程序/Worker）能力碎片化 |
| **零运行时依赖与按需分包** | **0 `dependencies`**；支持 `gmkitx/{gm,aead,kdf,pqc,hybrid}` 独立子路径 Tree-shaking，且不向浏览器 bundle 注入 `node:crypto` 导入 | 多数带 `jsbn` 等旧大数依赖，CommonJS 单入口为主 | 模块化纯 ESM、零依赖 | 宿主内置 |

</ApiTable>

## 选型决策建议

| 你的实际场景 | 推荐选型 |
|:--|:--|
| **Java + Web/Node/小程序跨端系统**，需要国密、256 位 AEAD 或抗 ECC 风险混合加密开箱互通 | **GMKit**（后端 `cn.gmkit:gmkit` + 前端 `gmkitx`） |
| **Java 服务端需要 SM9 标识密码**（无证书按邮箱/手机号/设备 ID 加解密或签名），希望免去 C 编译运维 | **GMKit SM9**（`cn.gmkit:gmkit-sm9` 五平台单 JAR） |
| **担心 256 位素数域 ECC（如 `sm2p256v1`）长期安全裕度或量子威胁**，需平滑升级双保险加密 | **GMKit Hybrid**（`SM2-MLKEM768-AES256GCM` 或 `X25519-MLKEM768-XCHACHA20POLY1305`） |
| **纯 Java 内部管理系统**，已深度绑定 Hutool 且仅需简单本地 AES/RSA/X.509 `.pfx`/`.cer` 证书解析 | 继续使用 **Hutool Crypto** + **Bouncy Castle**；涉及跨端国密或混合信封时局部引入 GMKit |
| **需要构建 PKI CA、签发 X.509 国密双证书、解析 CMS/PKCS#7 签章结构（如对接 `GM/T 0031-2025`）** | **Bouncy Castle (`bcpkix`)** 或专业硬件密码机（HSM）/ 电子签章中间件 |
| **网关层国密 HTTPS / TLCP 双向握手卸载**（Nginx / Envoy / C++ 反向代理） | **Tongsuo（铜锁）** 或支持 RFC 8998 / TLCP 的网关组件 |

延伸阅读：

- 算法与协议参数设计：[算法选择与协议设计](/guide/about-guomi.html)
- `1.0` 子路径架构与演进计划：[1.0 架构与路线图](/guide/v1-roadmap.html)
- 存量 Hutool / Bouncy Castle 对接与依赖排重：[Java 与 Hutool 对接指南](/integrations/java-hutool.html)
- 跨语言确定性向量清单：[共享测试向量](/standards/interop-vectors.html)
