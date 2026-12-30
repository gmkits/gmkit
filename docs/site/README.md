---
home: true
title: GMKit 文档
description: GMKit 0.10.2 的 Java 与 TypeScript 快速入门、任务手册、API 参数和跨语言协议文档。
heroText: GMKit
tagline: Java 与 TypeScript 国密多语言工具库 · 先跑通固定向量，再对齐跨端协议边界
actions:
  - text: 五分钟快速入门
    link: /guide/
    type: primary
  - text: 按任务查手册
    link: /manual/
    type: primary
  - text: 跨语言协议接入
    link: /manual/interoperability.html
    type: secondary
  - text: 查 API 参数
    link: /api/
    type: secondary
features:
  - title: 业务流程可直接复现
    details: 安装、签名验签、认证加密、摘要和篡改拒绝测试均绑定由 CI 执行的示例源码。
  - title: 协议字段写到字节
    details: userId、DER、C1C3C2、nonce、AAD、tag、bitLength 和文本编码均给出明确边界。
  - title: 新接入与旧兼容隔离
    details: 主手册聚焦标准参数约定；弃用入口、自动识别和历史载荷兼容集中在迁移附录。
---

## 当前发布包

<ApiTable label="GMKit 当前发布包" min-width="68rem">

| 发布包 | 当前版本 | 入口 | 当前实现范围 |
|:--|:--|:--|:--|
| `cn.gmkit:gmkit` | `0.10.2` | [Java 快速入门](/guide/java.html) | SM2、SM3、SM4、ZUC |
| `cn.gmkit:gmkit-sm9` | `0.10.2` | [Java SM9 手册](/manual/java/sm9.html) | Java API 与 JAR 内五平台 JNI/GmSSL 运行库 |
| `gmkitx` | `0.10.2` | [TypeScript 快速入门](/guide/typescript.html) | SM2、SM3、SM4、ZUC、SHA；不包含 SM9 |

</ApiTable>

::: warning 安全状态
GMKit 当前发布包尚未完成独立第三方安全审计。固定向量和单元测试只能证明已覆盖行为，不能替代密码产品认证、密钥管理设计或目标运行环境的安全评估。
:::

## 核心接入路径

<div class="doc-path-grid">
  <a class="doc-path-card" href="/guide/">
    <span class="doc-path-label">01 · 快速验证</span>
    <strong>五分钟跑通固定向量</strong>
    <small>选择 TypeScript 或 Java，完成依赖引入、编码核对与最小往返测试。</small>
  </a>
  <a class="doc-path-card" href="/manual/typescript/">
    <span class="doc-path-label">02 · npm: gmkitx</span>
    <strong>接入 TypeScript 业务</strong>
    <small>按数据编码、SM2、摘要/HMAC、SM4 与 ZUC 顺序核对正负向断言。</small>
  </a>
  <a class="doc-path-card" href="/manual/java/">
    <span class="doc-path-label">03 · cn.gmkit</span>
    <strong>接入 Java 服务端业务</strong>
    <small>配置 Provider 与安全上下文，按需选用核心包、SM9 或 SM2+SM4 混合加密。</small>
  </a>
  <a class="doc-path-card" href="/manual/interoperability.html">
    <span class="doc-path-label">04 · Java ↔ TS</span>
    <strong>固定跨语言协议载荷</strong>
    <small>对齐 UTF-8、Base64、DER、C1C3C2、GCM 参数与共享向量 Schema 版本。</small>
  </a>
</div>

## 专题查阅导航

<div class="gmkit-topic-grid">
  <a class="doc-path-card" href="/algorithms/">
    <span class="doc-path-label">Algorithms</span>
    <strong>算法能力与边界</strong>
    <small>按 SM2、SM3、SM4、ZUC、SM9、SHA 查阅双端支持范围与标准来源。</small>
  </a>
  <a class="doc-path-card" href="/api/">
    <span class="doc-path-label">Public API</span>
    <strong>API 说明书</strong>
    <small>任务路径明确后，直接检索参数类型、返回值、默认值与方法重载。</small>
  </a>
  <a class="doc-path-card" href="/standards/">
    <span class="doc-path-label">Standards</span>
    <strong>协议与标准依据</strong>
    <small>核对 GM/T 0009 参数约定、共享互操作测试向量与合规证据边界。</small>
  </a>
  <a class="doc-path-card" href="/integrations/">
    <span class="doc-path-label">Ecosystem</span>
    <strong>多语言集成示例</strong>
    <small>查看 Hutool、Go、Python、Rust 与 Web Crypto 对接验证代码。</small>
  </a>
  <a class="doc-path-card" href="/manual/migration.html">
    <span class="doc-path-label">Migration</span>
    <strong>旧系统迁移附录</strong>
    <small>仅在维护历史弃用入口或处理无显式格式旧载荷时按章查阅。</small>
  </a>
  <a class="doc-path-card" href="/maintenance/">
    <span class="doc-path-label">Governance</span>
    <strong>架构与发布治理</strong>
    <small>查看基准测试、发布审计、扩展包契约与文档构建部署门禁。</small>
  </a>
</div>

包版本和入口由 [`catalog/packages.json`](https://github.com/gmkits/gmkit/blob/main/docs/site/catalog/packages.json) 维护。新增能力以实际发布制品和测试结果为准，目录登记不代表安全认证或标准合规结论。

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
    <p class="gmkit-eco-desc">收录 311 份标准文档，含 93 部 GB/T 密码国家标准、160 部现行 GM/T 行业标准（已同步至 2025 版，另将 19 部历史替代标准独立归入废止对照）、16 份 GM/Y 研究报告与 15 份英文标准，核对算法参数时可按标准号直达原文分页阅读。</p>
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

站点源码固定在 `docs/site`；根目录 `docs` 保存不依赖站点构建的项目级策略文件。算法包放在 `packages`，应用放在 `apps`，文档门户不是 npm 或 Maven 发布包。移动源码目录不会改变 `gmkit.cn` 上的页面 URL。

```text
docs/site/
├── guide/                  安装、环境检查和首次运行
├── manual/typescript/      TypeScript 任务手册
│   └── api/                TypeScript 中文 API 详解
├── manual/java/            Java 任务手册
│   └── api/                Java 中文 API 详解
├── algorithms/             算法输入输出、标准来源和未覆盖边界
├── api/                    API 门户入口、公共协议和覆盖清单
├── integrations/           Go/Python/Rust/Hutool 等第三方集成示例
├── extensions/             扩展包登记和交付契约
├── maintenance/            发布、部署、验证和架构维护
├── examples/               被 CI 执行的示例源码
└── catalog/                发布包和文档入口注册表
```

`manual/<language>/api/` 是面向开发者的中文 API 说明，负责参数编码、默认值、错误条件、状态变化、生命周期和安全边界。`api/<language>/` 只作为自动生成签名索引入口；TypeDoc 与 Javadoc 的 HTML 由构建任务写入站点产物，不提交到源码目录。旧的 `/api/typescript/<algorithm>.html` 和 `/api/java/<algorithm>.html` 链接由站点重定向到新的中文说明路径。
