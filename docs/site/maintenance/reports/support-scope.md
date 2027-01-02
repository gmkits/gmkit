---
title: 项目支持范围
description: 汇总 GMKit Java 与 TypeScript 当前发布制品、平台、算法和明确不支持范围。
icon: info
order: 1
category: [项目参考]
tag: [支持矩阵, TypeScript, Java]
---

# 项目支持范围

本页给出 GMKit 各发布单元的能力边界。它用于判断应该依赖哪个模块，不替代具体算法页和 API 声明。

## 发布单元

| 单元 | 使用场景 | 独立发布 | 不包含 |
|:--|:--|:--|:--|
| `gmkitx` | 浏览器、Node.js、受限 JavaScript 运行时（含根入口与 `gm`/`hash`/`aead`/`kdf`/`pqc`/`hybrid` 六个子路径） | npm | SM9、RSA、原生动态库、国标 CMS 消息容器 |
| `cn.gmkit:gmkit` | JVM 后端和 Java 应用（国密、AEAD、哈希、KDF、PQC 与混合加密） | Maven | SM9、国标 CMS 消息容器、原生动态库 |
| `cn.gmkit:gmkit-sm9` | Java SM9 协议与 BC 原语 | Maven | 原生动态库、SM2/SM3/SM4/ZUC 通用 API |
| `cn.gmkit:gmkit-message` | Java `GB/T 35275-2026`（SM2）与 `GB/T 47471-2026`（SM9）八类国标消息 | Maven | 证书信任链校验、KMS 密钥托管、原生动态库 |
| Rust 工作区（`packages/rust`） | `gmkit`、`gmkit-sm9`、`gmkit-asn1`、`gmkit-message` 与 FFI/Wasm 适配器 | 源码工作区（暂未发布 crates.io） | Java 非国密 AEAD / PQC 模块 |
| 技术文档 | API、协议边界和可执行示例 | 站点部署 | 业务密钥管理方案 |
| GMKit Studio | 独立开发者工具站 | Web 应用 | 算法包发布承诺 |

## 算法矩阵

| 算法 | TypeScript | Java | 说明 |
|:--|:--:|:--:|:--|
| SM2 | 支持 | 支持 | 加解密、签名验签、密钥交换；跨语言必须固定格式和 userId |
| SM3 | 支持 | 支持 | 摘要与 HMAC；TS 另有增量状态类 |
| SM4 | 支持 | 支持 | ECB/CBC/CTR/CFB/OFB/GCM/CCM；新协议优先 AEAD |
| ZUC-128 | 支持 | 支持 | 通用密钥流、128-EEA3、128-EIA3 |
| ZUC-256 | 不支持 | 不支持 | 不应从 ZUC-128 API 推断支持 |
| SHA-1/2 | 支持 | 使用 JDK | SHA-1 只用于旧协议兼容 |
| SM9 | 不支持 | 支持 | 独立引入 `gmkit-sm9`，支持签名、IBE、KEM、密钥交换与 PEM |

## 运行环境

- `gmkitx` 包声明 `engines.node >= 18.0.0`（零运行时依赖）；CI 在 Node.js 18、20、22、24 上执行真实 tarball 包消费（ESM、CJS、浏览器 IIFE 与 6 个子路径）验证。
- Monorepo 根工程安装、全量测试与文档站构建要求 Node.js 22.15 及以上（CI 在 Node.js 22 与 24 上执行完整构建门禁）。
- Java 主包、`gmkit-sm9` 与 `gmkit-message` 均保持 Java 8 API/根字节码基线；CI 在 JDK 8、11、17、21、25 上验证运行与多版本 JAR 路由。
- 标准 `gmkit-sm9` JAR 在 Java 8+ 使用 BC 1.87，默认在 JVM 内运行。Rust 工作区最低编译器基线为 `rust-version = "1.95"`，暂未单独发布至 crates.io。
- 可选的原生构建覆盖 Linux x86_64/aarch64（glibc 2.34 及以上）、macOS x86_64/aarch64、Windows x86_64。该范围只适用于原生库。[SM9 启动检查](/manual/java/sm9.html#支持平台与启动检查)说明如何选择后端。

## 不作出的承诺

- Java 和 TypeScript 不承诺相同 API、ABI、类结构或异常类型。
- 项目向量不等于外部标准向量；单元测试不等于第三方安全审计或产品认证。
- JavaScript 运行时不保证严格常量时间和所有敏感内存副本可清除。
- 默认 RNG 的兼容降级不具备密码学安全性；安全部署必须使用可验证的 CSPRNG。
- 工具站和跨语言示例不是密钥托管、证书信任、访问控制或防重放系统。

## 选择入口

- 浏览器或 Node.js：从 [TypeScript 快速入门](/guide/typescript.html)和 [TypeScript API 说明书](/api/typescript/)开始。
- Java 后端：从 [Java 快速入门](/guide/java.html)和对应[算法文档](/algorithms/)开始。
- 跨语言协议：先固定[互操作向量字段](/standards/interop-vectors)，再做双向测试。
- 发布评估：阅读[验证模型](/maintenance/reports/validation-model)和[安全保证边界](/maintenance/reports/security-boundaries)。
