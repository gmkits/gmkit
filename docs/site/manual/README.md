---
title: GMKit 使用手册
description: 从安装验证到协议接入和高级能力，按任务学习 gmkitx 0.12.0 与 GMKit Java 0.12.0 的用法。
pageInfo: false
contributors: false
editLink: false
icon: book-open
category:
  - 使用手册
tag:
  - TypeScript
  - Java
  - 任务指南
---

# GMKit 使用手册

本手册对应 `gmkitx 0.12.0` 和 GMKit Java `0.12.0`。首次使用请按 [TypeScript 快速入门](/guide/typescript.html)或 [Java 快速入门](/guide/java.html)安装依赖。已完成安装可以直接[按任务查找](#按任务查找)。

## 按项目语言阅读

<div class="doc-path-grid">
  <a class="doc-path-card" href="/manual/typescript/">
    <span class="doc-path-label">gmkitx / 0.12.0</span>
    <strong>TypeScript 使用手册</strong>
    <small>选择 Node.js 或浏览器的导入方式，检查随机源，按需加载算法。</small>
  </a>
  <a class="doc-path-card" href="/manual/java/">
    <span class="doc-path-label">cn.gmkit / 0.12.0</span>
    <strong>Java 使用手册</strong>
    <small>配置 Java 8+、Provider 和安全上下文，选择主包或独立 SM9 包。</small>
  </a>
  <a class="doc-path-card" href="/manual/interoperability.html">
    <span class="doc-path-label">Java ↔ TypeScript</span>
    <strong>跨语言协议接入</strong>
    <small>固定 UTF-8、Base64、DER、C1C3C2、GCM 字段和协议版本。</small>
  </a>
  <a class="doc-path-card" href="/manual/migration.html">
    <span class="doc-path-label">仅维护旧系统</span>
    <strong>旧系统迁移</strong>
    <small>查询已发布兼容入口的替代 API、协议风险、双算步骤和下线条件。</small>
  </a>
</div>

## 按任务查找

同一行的两个入口可以对照阅读。跨端传输时，请先约定[编码、字段单位和失败处理](/api/common.html)。

| 业务任务 | TypeScript | Java |
|:--|:--|:--|
| 处理文本、字节和密钥编码 | [编码与错误](/manual/typescript/data.html) | [核心类型与异常](/manual/java/core.html) |
| 用 SM2 签名、验签或交换密钥 | [SM2 实例](/manual/typescript/sm2.html) | [SM2 实例](/manual/java/sm2.html) |
| 计算 SM3 摘要与 HMAC | [一次性与增量计算](/manual/typescript/digest-hmac.html) | [SM3 与 HMAC](/manual/java/sm3.html) |
| 用 SM4-GCM 保护订单 | [加密与篡改测试](/manual/typescript/sm4.html) | [加密与篡改测试](/manual/java/sm4.html) |
| 处理 ZUC 密钥流、EEA3 和 EIA3 | [ZUC](/manual/typescript/zuc.html) | [ZUC](/manual/java/zuc.html) |
| 使用 AES-GCM、ChaCha20 或 XChaCha20 的认证加密 | [AEAD](/manual/typescript/api/aead.html) | [AEAD](/manual/java/api/aead.html) |
| 计算 SHA 摘要或可变长度输出 | [统一字节哈希](/manual/typescript/api/hash.html) / [SHA-2](/manual/typescript/api/sha.html) / [SHA-3 与 SHAKE](/manual/typescript/api/kdf.html) | [Sha2 与 Sha3](/manual/java/api/hash.html) |
| 用 HKDF、PBKDF2 或 Argon2id 派生密钥 | [KDF](/manual/typescript/api/kdf.html) | [KDF](/manual/java/api/kdf.html) |
| 接入 ML-KEM、ML-DSA 或 X25519 | [密钥封装、签名与协商](/manual/typescript/api/pqc.html) | [密钥封装、签名与协商](/manual/java/api/pqc.html) |
| 跨端加密与打开 GMH1 信封 | [hybridSeal / hybridOpen](/manual/typescript/api/hybrid.html) | [HybridSeal](/manual/java/api/hybrid.html) |

### 平台专有能力

- **TypeScript** 可为受限运行环境[配置随机源与文本编解码器](/manual/typescript/advanced.html)。
- **Java** 可使用独立的 [SM9 制品](/manual/java/sm9.html)完成标识签名、验签、IBE、密钥封装、密钥交换和 PEM 导入导出。进程内组合 [SM2 + SM4](/manual/java/hybrid.html) 时使用 Java 载荷对象，跨端 GMH1 信封另有独立的二进制格式。

## 阅读顺序

1. **验证安装。** 用 SM3 的 `abc` 固定向量核对依赖和编码。
2. **运行任务示例。** 对随机密文和签名验证能否解密、验签和拒绝篡改。只有固定向量需要逐字节比较结果。
3. **对齐协议。** 双方约定 `userId`、模式、nonce、AAD、tag、编码和载荷版本。
4. **迁移旧数据。** 维护旧系统时，核对替代 API、行为差异和验收步骤。

## 查到哪一层就够了

[算法与协议](/algorithms/) 用于选择方案和核对字段。[API 说明书](/api/) 列出参数、默认值、返回值和异常。排查不同版本的行为差异时，可按项目依赖查阅[已发布版本签名索引](/api/#已发布版本签名索引)。
