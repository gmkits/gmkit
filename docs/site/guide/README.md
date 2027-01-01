---
title: 开始使用
description: 从运行环境、开发语言和业务目标出发，选择 GMKit 的最短接入路径。
pageInfo: false
contributors: false
editLink: false
icon: play
order: 1
category:
  - 开始使用
tag:
  - 快速入门
  - Java
  - TypeScript
---

# 开始使用

按项目语言安装 `gmkitx 0.10.3` 或 GMKit Java `0.11.0`，再用同一个 SM3 摘要检查结果。浏览器和 Java 服务一起接入时，可以直接对照[跨语言协议示例](/manual/interoperability.html)。

<div class="quickstart-grid">
  <article class="quickstart-card">
    <code class="quickstart-artifact">gmkitx</code>
    <h2>TypeScript / JavaScript</h2>
    <p>浏览器和 Node.js 18+ 可用。支持 ESM、CommonJS 和浏览器脚本。</p>
    <a class="quickstart-action" href="/guide/typescript.html">5 分钟开始 <span aria-hidden="true">→</span></a>
  </article>
  <article class="quickstart-card">
    <code class="quickstart-artifact">cn.gmkit:gmkit</code>
    <h2>Java</h2>
    <p>适用于 Java 8+。使用 SM9 时另加 gmkit-sm9 依赖。</p>
    <a class="quickstart-action" href="/guide/java.html">5 分钟开始 <span aria-hidden="true">→</span></a>
  </article>
</div>

## 四步完成首次接入

<ol class="quickstart-flow">
  <li><strong>安装</strong><span>锁定对应制品的版本，检查包入口、字符编码和安全随机源。</span></li>
  <li><strong>核对摘要</strong><span>对 <code>abc</code> 计算 SM3，核对完整的 64 位十六进制结果。</span></li>
  <li><strong>运行示例</strong><span>用 SM2 签名并验签，或用 SM4-GCM 加密再解密一笔订单。</span></li>
  <li><strong>验证失败处理</strong><span>把金额改为 <code>99.00</code> 后重新验签，或修改认证标签后尝试解密，确认应用拒绝这笔订单。</span></li>
</ol>

## 跑通以后

| 想做什么 | 推荐阅读 |
|:--|:--|
| 签名验签、加密数据、计算摘要或 HMAC | [TypeScript 手册](/manual/typescript/#按任务阅读) · [Java 手册](/manual/java/#按任务阅读) |
| 选择 AEAD、派生密钥或接入后量子算法 | [任务目录](/manual/#按任务查找) · [双语言支持矩阵](/algorithms/#双语言支持矩阵) |
| 对照参数、返回值和异常 | [TypeScript API](/manual/typescript/api/#api-目录) · [Java API](/manual/java/api/#api-目录) |
| 确定协议字段与适用范围 | [算法与协议](/algorithms/) · [按用途选择密码方案](/guide/security.html#按用途选择密码方案) |
| 处理依赖、编码、身份或认证失败 | [故障排查](/guide/troubleshooting.html) · [旧系统迁移](/manual/migration.html) |

::: warning 发布状态
当前 `0.x` 版本允许在变更记录和迁移说明中调整接口。项目尚未完成独立第三方安全审计；固定向量、单元测试和互操作测试不能替代业务协议评审、密码产品认证或目标环境安全评估。
:::
