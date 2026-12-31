---
home: true
title: GMKit 文档
description: GMKit 0.10.3 的国密、256 位现代 AEAD/KDF、NIST 后量子与混合加密 Java/TypeScript 文档。
heroText: GMKit
tagline: 国密 + 256 位现代 AEAD/KDF + NIST 后量子与抗 ECC 风险混合加密多语言工具库
actions:
  - text: 五分钟快速入门
    link: /guide/
    type: primary
  - text: 1.0 架构与演进路线图
    link: /guide/v1-roadmap.html
    type: primary
  - text: 主流密码库横向对比
    link: /guide/comparison.html
    type: secondary
  - text: 按任务查手册
    link: /manual/
    type: secondary
  - text: 查 API 参数
    link: /api/
    type: secondary
features:
  - title: 国密与现代/后量子双栈覆盖
    details: 除 SM2/SM3/SM4/ZUC/SM9 外，原生提供 AES-256-GCM、XChaCha20-Poly1305、SHA-3、HKDF-SM3、Argon2id、ML-KEM、ML-DSA 与混合加密信封。
  - title: Bytes-First 与宿主原生优先
    details: 新增模块统一采用原始字节契约；TypeScript 自动优先委托 Node 24+ node:crypto 与浏览器 WebCrypto，Java 优先调用 JVM 硬件指令集。
  - title: 70 组跨语言向量与实测示例
    details: 协议头部、Nonce、AAD、Tag 与混合信封格式均由 Java ↔ TypeScript 双向向量和 CI 可执行示例锁定。
---

## 当前发布包

<ApiTable label="GMKit 当前发布包" min-width="68rem">

| 发布包 | 当前版本 | 入口 | 当前实现范围 |
|:--|:--|:--|:--|
| `cn.gmkit:gmkit` | `0.10.3` | [Java 快速入门](/guide/java.html) | `SM2/SM3/SM4/ZUC` + `AES-GCM`、`ChaCha20/XChaCha20-Poly1305`、`SHA-2/SHA-3/SHAKE`、`HKDF/PBKDF2/Argon2id`、`ML-KEM`、`ML-DSA`、`X25519`、`GMH1` 混合加密 |
| `cn.gmkit:gmkit-sm9` | `0.10.3` | [Java SM9 手册](/manual/java/sm9.html) | Java SM9 API 与单 JAR 内置五平台 JNI/GmSSL 运行库 |
| `gmkitx` | `0.10.3` | [TypeScript 快速入门](/guide/typescript.html) | 根入口及 `gmkitx/{gm,aead,kdf,pqc,hybrid}` 多子路径导出（零运行时依赖，Node 24+ 与 WebCrypto 原生优先；不含 SM9） |

</ApiTable>

::: warning 安全状态
GMKit 当前发布包尚未完成独立第三方安全审计。固定向量和单元测试只能证明已覆盖参数下的字节行为，不能替代密码产品认证、密钥托管设计或目标运行环境的安全评估。
:::

## 核心接入路径

<div class="doc-path-grid">
  <a class="doc-path-card" href="/guide/">
    <span class="doc-path-label">01 · 快速验证</span>
    <strong>五分钟跑通固定向量</strong>
    <small>选择 TypeScript 或 Java，完成安装、固定摘要校验与首次加解密往返测试。</small>
  </a>
  <a class="doc-path-card" href="/guide/v1-roadmap.html">
    <span class="doc-path-label">02 · 1.0 稳定契约</span>
    <strong>1.0 演进与抗 ECC 风险架构</strong>
    <small>查阅多子路径边界、宿主原生优先路由、GMH1 混合信封格式与 1.0.0 破坏性清理清单。</small>
  </a>
  <a class="doc-path-card" href="/manual/typescript/">
    <span class="doc-path-label">03 · npm: gmkitx</span>
    <strong>TypeScript / Web / Node 接入</strong>
    <small>按国密、256 位 AEAD、KDF、后量子与混合信封模块查阅调用方式与篡改拒绝断言。</small>
  </a>
  <a class="doc-path-card" href="/manual/java/">
    <span class="doc-path-label">04 · Maven: cn.gmkit</span>
    <strong>Java 服务端接入</strong>
    <small>兼容 Java 8+，按子包选用国密、SM9、256 位 AEAD、Argon2id 或跨语言混合加密信封。</small>
  </a>
</div>

## 专题查阅导航

<div class="gmkit-topic-grid">
  <a class="doc-path-card" href="/algorithms/">
    <span class="doc-path-label">Algorithms</span>
    <strong>算法选型与协议字段</strong>
    <small>对照国密、256 位 AEAD、SHA-3/KDF 与 NIST 后量子混合加密的参数与适用场景。</small>
  </a>
  <a class="doc-path-card" href="/api/">
    <span class="doc-path-label">Public API</span>
    <strong>API 说明书</strong>
    <small>按模块检索双语言方法签名、参数长度、返回结构与错误触发条件。</small>
  </a>
  <a class="doc-path-card" href="/manual/interoperability.html">
    <span class="doc-path-label">Interop</span>
    <strong>跨语言协议接入</strong>
    <small>对齐 Java 与 TypeScript 之间的编码、Nonce/AAD/Tag、GMH1 信封与共享向量。</small>
  </a>
  <a class="doc-path-card" href="/standards/">
    <span class="doc-path-label">Standards</span>
    <strong>标准依据与对照</strong>
    <small>核对 GM/T 2023~2025 现行标准、NIST FIPS 203/204、RFC 8439/9106 与测试向量。</small>
  </a>
  <a class="doc-path-card" href="/integrations/">
    <span class="doc-path-label">Ecosystem</span>
    <strong>外部生态集成与横向对比</strong>
    <small>查看 Hutool、Bouncy Castle、Noble 等横向对比及 Go、Python、Rust 联调代码。</small>
  </a>
  <a class="doc-path-card" href="/manual/migration.html">
    <span class="doc-path-label">Migration</span>
    <strong>0.x 旧入口向 1.0 迁移</strong>
    <small>汇总无前缀旧别名、自动编码猜测、no-Z 与隐式 ECB 向 1.0 稳定契约的迁移步骤。</small>
  </a>
</div>

包版本和入口由 [`catalog/packages.json`](https://github.com/gmkits/gmkit/blob/main/docs/site/catalog/packages.json) 维护。新增能力以实际发布制品和测试结果为准，目录登记不代表安全认证结论。

## 关联站点与配套生态

<div class="gmkit-eco-grid">
  <article class="gmkit-eco-card gmkit-eco-card--amber">
    <div class="gmkit-eco-head">
      <div>
        <a class="gmkit-eco-title" href="https://bz.gmkit.cn" target="_blank" rel="noopener noreferrer">密码标准文档库 ↗</a>
        <span class="gmkit-eco-domain">bz.gmkit.cn</span>
      </div>
      <span class="gmkit-eco-badge">标准全文检索</span>
    </div>
    <p class="gmkit-eco-desc">收录 311 份标准文档，含 93 部 GB/T 密码国家标准、160 部现行 GM/T 行业标准（已同步至 2025 版，另将 19 部历史替代标准独立归入废止对照）、16 份 GM/Y 研究报告与 15 份英文标准。</p>
    <div class="gmkit-eco-links">
      <a href="https://bz.gmkit.cn/?q=SM2" target="_blank" rel="noopener noreferrer">SM2 标准 ↗</a>
      <a href="https://bz.gmkit.cn/?q=0044" target="_blank" rel="noopener noreferrer">SM9 标准 ↗</a>
      <a href="https://bz.gmkit.cn/?q=0009" target="_blank" rel="noopener noreferrer">GM/T 0009 ↗</a>
      <a href="https://bz.gmkit.cn/?q=0031" target="_blank" rel="noopener noreferrer">GM/T 0031 ↗</a>
      <a href="https://bz.gmkit.cn" target="_blank" rel="noopener noreferrer">全部标准 ↗</a>
    </div>
  </article>

  <article class="gmkit-eco-card gmkit-eco-card--teal">
    <div class="gmkit-eco-head">
      <div>
        <a class="gmkit-eco-title" href="https://api.oldletter.cn" target="_blank" rel="noopener noreferrer">尺素工作台 · 尺素 API ↗</a>
        <span class="gmkit-eco-domain">api.oldletter.cn</span>
      </div>
      <span class="gmkit-eco-badge">REST &amp; MCP 平台</span>
    </div>
    <p class="gmkit-eco-desc">离线可控的国标数据与算法服务底座，提供保结构脱敏、空间大地测量、法定调休日历、证照质检工作台及在线 REST / MCP 调试。</p>
    <div class="gmkit-eco-links">
      <a href="https://api.oldletter.cn" target="_blank" rel="noopener noreferrer">打开工作台 ↗</a>
      <a href="https://api.oldletter.cn/explorer" target="_blank" rel="noopener noreferrer">接口调试与 MCP ↗</a>
      <a href="https://github.com/gmkits/api-assets" target="_blank" rel="noopener noreferrer">离线引擎仓库 ↗</a>
    </div>
  </article>

  <article class="gmkit-eco-card gmkit-eco-card--slate">
    <div class="gmkit-eco-head">
      <div>
        <a class="gmkit-eco-title" href="https://oldletter.cn" target="_blank" rel="noopener noreferrer">沐木技术博客 ↗</a>
        <span class="gmkit-eco-domain">oldletter.cn</span>
      </div>
      <span class="gmkit-eco-badge">15 专栏 · 66 篇</span>
    </div>
    <p class="gmkit-eco-desc">聚焦密码学可证明安全推导、国密双证书与数字信封、跨语言密码互操作验证、分布式数据工程与 JVM 运行时的架构手记。</p>
    <div class="gmkit-eco-links">
      <a href="https://oldletter.cn/series/%E5%9B%BD%E5%AF%86%E5%B7%A5%E7%A8%8B%E5%AE%9E%E6%88%98/" target="_blank" rel="noopener noreferrer">国密实战专栏 ↗</a>
      <a href="https://oldletter.cn/series/%E5%AF%86%E7%A0%81%E5%AD%A6%E4%BD%93%E7%B3%BB/" target="_blank" rel="noopener noreferrer">密码学专栏 ↗</a>
      <a href="https://oldletter.cn/series/" target="_blank" rel="noopener noreferrer">全部专栏 ↗</a>
    </div>
  </article>
</div>

## 文档目录结构

```text
docs/site/
├── guide/                  安装验收、算法选型、安全边界与 1.0 路线图
├── manual/typescript/      TypeScript 任务手册与中文 API 详解（含 aead/kdf/pqc/hybrid）
├── manual/java/            Java 任务手册与中文 API 详解（含 aead/hash/kdf/pqc/hybrid）
├── algorithms/             国密、256 位 AEAD、KDF 与后量子混合加密协议说明
├── api/                    API 总入口、公共约定与覆盖清单
├── standards/              现行国密标准参考与共享互操作向量
├── integrations/           Hutool / Go / Python / Rust / Web Crypto 集成示例
└── maintenance/            架构、性能基准、发布审计与部署治理
```
