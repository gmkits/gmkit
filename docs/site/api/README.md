---
title: API 说明书
description: 按语言阅读 GMKit 使用说明，并从已发布版本签名索引核对历史制品。
pageInfo: false
contributors: false
editLink: false
icon: code
category:
  - API 说明书
tag:
  - API
  - TypeDoc
  - Javadoc
---

# API 说明书

选择语言查看参数、默认值、返回值和错误处理。若需核对某个已发布版本的函数或类，可直接跳到[版本签名索引](#已发布版本签名索引)。

<div class="doc-path-grid">
  <a class="doc-path-card" href="/manual/typescript/api/">
    <span class="doc-path-label">npm / gmkitx</span>
    <strong>TypeScript API 说明书</strong>
    <small>浏览器与 Node.js 的导入方式、选项、返回值和状态变化。</small>
  </a>
  <a class="doc-path-card" href="/manual/java/api/">
    <span class="doc-path-label">Maven / cn.gmkit</span>
    <strong>Java API 说明书</strong>
    <small>主包和 SM9 独立包的类、重载、异常和资源管理。</small>
  </a>
  <a class="doc-path-card" href="/api/common.html">
    <span class="doc-path-label">双语言协议</span>
    <strong>公共输入与安全约定</strong>
    <small>统一 UTF-8、Hex、Base64、随机源、Provider、ASN.1 和失败语义。</small>
  </a>
  <a class="doc-path-card" href="#已发布版本签名索引">
    <span class="doc-path-label">历史制品</span>
    <strong>已发布版本签名索引</strong>
    <small>按 npm 或 Maven 制品版本核对函数、成员、字段和弃用标记。</small>
  </a>
</div>

## 查一个 API 的顺序

先选择模块，再核对参数单位、编码和返回类型。运行示例时，同时检查正确输入和错误身份、篡改数据或认证标签不匹配的情况。

| 模块 | TypeScript | Java |
|:--|:--|:--|
| 通用能力 | [类型、编码与随机源](/manual/typescript/api/common.html) | [核心工具与 Provider](/manual/java/api/core.html) |
| 国密 | [SM2](/manual/typescript/api/sm2.html) · [SM3](/manual/typescript/api/sm3.html) · [SM4](/manual/typescript/api/sm4.html) · [ZUC](/manual/typescript/api/zuc.html) | [SM2](/manual/java/api/sm2.html) · [SM3](/manual/java/api/sm3.html) · [SM4](/manual/java/api/sm4.html) · [ZUC](/manual/java/api/zuc.html) · [SM9](/manual/java/api/sm9.html) |
| 国标消息 | — | [SM2 与 SM9 消息格式（gmkit-message）](/manual/java/api/message.html) |
| 认证加密 | [AES-GCM 与 ChaCha20 系列](/manual/typescript/api/aead.html) | [AES-GCM 与 ChaCha20 系列](/manual/java/api/aead.html) |
| 摘要与密钥派生 | [SHA-2](/manual/typescript/api/sha.html) · [SHA-3、SHAKE 与 KDF](/manual/typescript/api/kdf.html) | [SHA-2、SHA-3 与 SHAKE](/manual/java/api/hash.html) · [KDF](/manual/java/api/kdf.html) |
| 密钥封装、签名与协商 | [ML-KEM、ML-DSA 与 X25519](/manual/typescript/api/pqc.html) | [ML-KEM、ML-DSA 与 X25519](/manual/java/api/pqc.html) |
| 混合加密 | [GMH1](/manual/typescript/api/hybrid.html) | [GMH1](/manual/java/api/hybrid.html) · [SM2 + SM4 载荷对象](/manual/java/api/integration.html) |

<ApiPackageSummary />

[算法与协议](/algorithms/) 解释标准和跨端字段。[公共 API 覆盖数据](/api/public-api.html)列出当前构建的公开成员。

## 已发布版本签名索引

按 npm 锁定文件或 Maven 的实际解析结果选择版本即可打开快照。有关生成范围，请查阅 [TypeDoc 索引说明](/api/typescript/)和 [Javadoc 索引说明](/api/java/)。

<ApiVersionCatalog />

## 阅读示例的约定

- TypeScript 示例均从 `gmkitx` 根入口或公开子路径（如 `gmkitx/gm`、`gmkitx/hybrid`）导入，不使用 `src/*`、`dist/*` 等深度路径。
- Java 的国标消息示例依赖 `cn.gmkit:gmkit-message`。若目标版本尚未在 Maven Central 发布，请从同版本源码构建。
- 示例中的 Hex 默认不带 `0x`，字符串消息默认使用 UTF-8。
- 订单示例使用约定的身份和 AAD，国标或第三方固定向量保留标准原文。
- 请同时检查成功与失败断言。通过示例测试不代表已完成安全审计或产品认证。
