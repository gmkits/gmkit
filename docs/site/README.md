---
home: true
title: GMKit 文档
description: GMKit 0.10.3 国密标准、256 位现代认证加密、密钥派生与 NIST 后量子混合加密的 Java / TypeScript 文档。
heroText: GMKit
heroImage: /logo.svg
heroAlt: GMKit 标识
tagline: 国密现行标准、256 位现代 AEAD / KDF 与 NIST 后量子混合加密的 Java & TypeScript 同源互操作工具库
actions:
  - text: 五分钟快速入门
    link: /guide/
    type: primary
  - text: API 说明书
    link: /api/
    type: secondary
  - text: 1.0 架构与路线图
    link: /guide/v1-roadmap.html
    type: secondary
  - text: 主流密码库对比
    link: /guide/comparison.html
    type: secondary
features:
  - title: 国密 + 现代 256 位 + 后量子同源双栈
    details: 统一覆盖 SM2/SM3/SM4/ZUC/SM9、AES-256-GCM、XChaCha20-Poly1305、SHA-3/HKDF/Argon2id、ML-KEM、ML-DSA 与防降级 GMH1 混合加密信封。
  - title: Multi-Release JAR 与宿主原生优先
    details: Java 采用 JDK 8~25 多版本 JAR（bcprov-jdk18on + JCA + JDK 22+ Panama FFM 与零警告纯 Java SM9）；TypeScript 零依赖，自动优先调度 Node 18~24+ 与 WebCrypto。
  - title: Bytes-First 契约与 70 组双向向量
    details: 新增模块统一采用原始字节契约，消除字符串编码隐式猜测；协议头部、Nonce、AAD、Tag 与混合信封均由 Java 与 TypeScript 双向向量和 CI 实测样例锁定。
---

## 快速安装与运行时基线

<div class="gmkit-install-grid">
  <section class="gmkit-install-card">
    <div class="gmkit-install-head">
      <strong>TypeScript / Node.js / Web</strong>
      <span class="gmkit-install-badge">npm: gmkitx@0.10.3</span>
    </div>
    <pre class="gmkit-install-cmd">npm install gmkitx@0.10.3</pre>
    <p class="gmkit-install-note">零运行时依赖；支持 <code>gmkitx/{gm,aead,kdf,pqc,hybrid}</code> 按需子路径导入，自动优先委托 Node 18~24+ <code>node:crypto</code> 与浏览器 <code>WebCrypto</code>。</p>
  </section>
  <section class="gmkit-install-card">
    <div class="gmkit-install-head">
      <strong>Java 服务端（JDK 8 ~ 25）</strong>
      <span class="gmkit-install-badge">Maven: cn.gmkit:0.10.3</span>
    </div>
    <pre class="gmkit-install-cmd">cn.gmkit:gmkit:0.10.3        # 主包（Multi-Release JAR）
cn.gmkit:gmkit-sm9:0.10.3    # 可选 SM9（FFM / JNI / 纯 Java）</pre>
    <p class="gmkit-install-note">根字节码兼容 Java 8，JDK 9~25 自动启用 JCA 多版本硬件加速；<code>gmkit-sm9</code> 在 JDK 22+ 支持 Panama FFM 与零警告纯 Java 双引擎。</p>
  </section>
</div>

## 当前发布制品（v0.10.3）

<ApiTable label="GMKit 当前发布制品" min-width="68rem">

| 发布制品 | 当前版本 | 入口 | 当前实现范围与运行时架构 |
|:--|:--|:--|:--|
| `cn.gmkit:gmkit` | `0.10.3` | [Java 快速入门](/guide/java.html) | `Multi-Release JAR (JDK 8~25)`：`SM2/SM3/SM4/ZUC` + `AES-GCM`、`ChaCha20/XChaCha20-Poly1305`、`SHA-2/SHA-3/SHAKE`、`HKDF/PBKDF2/Argon2id`、`ML-KEM`、`ML-DSA`、`X25519`、`GMH1` 混合加密 |
| `cn.gmkit:gmkit-sm9` | `0.10.3` | [Java SM9 手册](/manual/java/sm9.html) | `Multi-Release JAR`：遵循 `GM/T 0044.1~4-2025`，内置五平台本地库（JDK 8~21 JNI / JDK 22+ Panama FFM）与零依赖零警告纯 Java SM9 引擎 |
| `gmkitx` | `0.10.3` | [TypeScript 快速入门](/guide/typescript.html) | 聚合根入口及 `gmkitx/{gm,aead,kdf,pqc,hybrid}` 多子路径导出（零运行时依赖，Node 18~24+ 与 WebCrypto 原生优先；当前不含 SM9） |

</ApiTable>

::: warning 安全状态
GMKit 当前发布包尚未完成独立第三方安全审计。固定向量、跨语言互操作测试和单元测试只能证明已覆盖参数下的字节行为，不能替代商用密码产品认证、密钥托管设计或目标运行环境的安全评估。
:::

## 架构与算法能力矩阵

<div class="gmkit-arch-grid">
  <article class="gmkit-arch-card">
    <strong>国密现行标准体系（2020 ~ 2025）</strong>
    <p>对齐现行国家标准与 2023~2025 行业标准修订，覆盖椭圆曲线公钥、杂凑、分组认证加密、序列密码与标识密码。</p>
    <div class="gmkit-pill-row">
      <span>SM2 (GM/T 0009-2023)</span>
      <span>SM3 / HMAC-SM3</span>
      <span>SM4-GCM / CCM</span>
      <span>ZUC-128 / EEA3 / EIA3</span>
      <span>SM9 (GM/T 0044-2025)</span>
    </div>
  </article>
  <article class="gmkit-arch-card">
    <strong>256 位认证加密与现代密钥派生</strong>
    <p>弥补传统 128 位分组密钥与短随机 Nonce 限制，提供高吞吐 256 位对称 AEAD、SHA-3 可扩展输出与内存硬化口令派生。</p>
    <div class="gmkit-pill-row">
      <span>AES-256-GCM</span>
      <span>ChaCha20-Poly1305</span>
      <span>XChaCha20-Poly1305 (24B Nonce)</span>
      <span>SHA-3 / SHAKE256</span>
      <span>HKDF-SM3</span>
      <span>Argon2id v0x13</span>
    </div>
  </article>
  <article class="gmkit-arch-card">
    <strong>NIST 后量子与抗 ECC 风险混合信封</strong>
    <p>内置格密码 KEM 与数字签名，并通过自描述二进制信封将经典 ECDH 与 ML-KEM-768 转录强绑定，抵御头部与套件降级。</p>
    <div class="gmkit-pill-row">
      <span>ML-KEM-768 / 1024</span>
      <span>ML-DSA-65 / 87</span>
      <span>X25519</span>
      <span>SM2-MLKEM768</span>
      <span>X25519-MLKEM768</span>
      <span>GMH1 Binary Envelope</span>
    </div>
  </article>
  <article class="gmkit-arch-card">
    <strong>跨端字节级互通与多运行时门禁</strong>
    <p>同一仓库维护 Java 与 TypeScript 实现，通过共享向量与外部密码库实测 fixture 消除跨端编码、填充与标签拼接分歧。</p>
    <div class="gmkit-pill-row">
      <span>70 Interop Vectors</span>
      <span>Hutool 5.8.43 对账</span>
      <span>JDK 8 / 17 / 21 / 25</span>
      <span>Node 18 ~ 24+</span>
      <span>Browser WebCrypto</span>
    </div>
  </article>
</div>

## 核心接入路径

<div class="doc-path-grid">
  <a class="doc-path-card" href="/guide/">
    <span class="doc-path-label">01 / 快速验证</span>
    <strong>五分钟跑通固定向量</strong>
    <small>选择 TypeScript 或 Java，完成依赖锁定、SM3 固定摘要校验、首次加解密往返与篡改拒绝断言。</small>
  </a>
  <a class="doc-path-card" href="/guide/v1-roadmap.html">
    <span class="doc-path-label">02 / 1.0 稳定契约</span>
    <strong>1.0 演进与多版本运行时架构</strong>
    <small>查阅多子路径边界、JDK 8~25 Multi-Release / FFM 路由、GMH1 混合信封布局与 1.0.0 清理清单。</small>
  </a>
  <a class="doc-path-card" href="/manual/typescript/">
    <span class="doc-path-label">03 / npm: gmkitx</span>
    <strong>TypeScript / Web / Node 接入</strong>
    <small>按国密、256 位 AEAD、KDF、后量子与混合信封模块查阅可运行样例、随机源策略与异常边界。</small>
  </a>
  <a class="doc-path-card" href="/manual/java/">
    <span class="doc-path-label">04 / Maven: cn.gmkit</span>
    <strong>Java 服务端接入</strong>
    <small>兼容 Java 8~25，按子包选用国密、SM9 双引擎、256 位 AEAD、Argon2id 或跨语言混合加密信封。</small>
  </a>
</div>

## 专题查阅导航

<div class="gmkit-topic-grid">
  <a class="doc-path-card" href="/algorithms/">
    <span class="doc-path-label">Algorithms</span>
    <strong>算法选型与协议字段</strong>
    <small>对照国密、256 位 AEAD、SHA-3 / KDF 与 NIST 后量子混合加密的参数长度与适用场景。</small>
  </a>
  <a class="doc-path-card" href="/api/">
    <span class="doc-path-label">Public API</span>
    <strong>API 说明书与历史快照</strong>
    <small>按模块检索双语言方法签名、参数约束、失败触发条件及各已发布版本的 TypeDoc / Javadoc 快照。</small>
  </a>
  <a class="doc-path-card" href="/manual/interoperability.html">
    <span class="doc-path-label">Interop</span>
    <strong>跨语言协议接入</strong>
    <small>对齐 Java 与 TypeScript 之间的编码边界、Nonce / AAD / Tag、GMH1 信封与共享测试向量。</small>
  </a>
  <a class="doc-path-card" href="/standards/">
    <span class="doc-path-label">Standards</span>
    <strong>现行标准依据与废止对照</strong>
    <small>核对 GM/T 2023~2025 现行标准（含 GM/T 0031-2025、0044-2025）、NIST FIPS 203/204 与 RFC 9106。</small>
  </a>
  <a class="doc-path-card" href="/integrations/">
    <span class="doc-path-label">Ecosystem</span>
    <strong>外部生态对接与横向对比</strong>
    <small>查看与 Hutool、Bouncy Castle、Noble 的能力对比，以及 Go、Python、Rust、WebCrypto 联调代码。</small>
  </a>
  <a class="doc-path-card" href="/manual/migration.html">
    <span class="doc-path-label">Migration</span>
    <strong>0.x 旧入口向 1.0 迁移</strong>
    <small>汇总无前缀旧别名、自动编码猜测、no-Z 签名与隐式 ECB 向 1.0 Bytes-First 契约的迁移步骤。</small>
  </a>
</div>

发布版本与公共入口清单由仓库 [`catalog/packages.json`](https://github.com/gmkits/gmkit/blob/main/docs/site/catalog/packages.json) 统一驱动并与 CI 发布流水线校验同步。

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
        <a class="gmkit-eco-title" href="https://api.oldletter.cn" target="_blank" rel="noopener noreferrer">尺素工作台与 API ↗</a>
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
      <span class="gmkit-eco-badge">15 专栏 / 66 篇</span>
    </div>
    <p class="gmkit-eco-desc">聚焦密码学可证明安全推导、国密双证书与数字信封、跨语言密码互操作验证、分布式数据工程与 JVM 运行时的架构手记。</p>
    <div class="gmkit-eco-links">
      <a href="https://oldletter.cn/series/%E5%9B%BD%E5%AF%86%E5%B7%A5%E7%A8%8B%E5%AE%9E%E6%88%98/" target="_blank" rel="noopener noreferrer">国密实战专栏 ↗</a>
      <a href="https://oldletter.cn/series/%E5%AF%86%E7%A0%81%E5%AD%A6%E4%BD%93%E7%B3%BB/" target="_blank" rel="noopener noreferrer">密码学专栏 ↗</a>
      <a href="https://oldletter.cn/series/" target="_blank" rel="noopener noreferrer">全部专栏 ↗</a>
    </div>
  </article>
</div>
