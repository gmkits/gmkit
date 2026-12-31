---
title: Java 快速入门
description: 安装 GMKit 0.11.0，检查 Java 8、Bouncy Castle Provider、安全上下文和 SM3 固定向量。
pageInfo: false
contributors: false
editLink: false
icon: coffee
order: 4
category:
  - 使用指南
  - Java
tag:
  - Maven
  - Java 8
  - SM9
---

# Java 快速入门

使用 Java 8+ 和 JUnit 5 验证主包的安装、Provider、安全随机源和 SM3 摘要。国密、AEAD、密钥派生和后量子算法都在主包中，只有 [SM9 需要独立依赖](#sm9-依赖按需添加)。

## 1. 安装主包

```xml
<dependency>
  <groupId>cn.gmkit</groupId>
  <artifactId>gmkit</artifactId>
  <version>0.11.0</version>
</dependency>
```

Gradle 项目可在 `dependencies` 中加入 `implementation("cn.gmkit:gmkit:0.11.0")`。

## 2. 运行最小验证

将以下代码保存到已配置 JUnit 5 的项目中，文件路径为 `src/test/java/cn/gmkit/ManualJavaStartTest.java`。示例单独创建 BC Provider，保留 JVM 原有的 Provider 顺序。

<!-- code-sample id="guide-java-start" steps="创建 Provider|生成 SM2 密钥|计算 SM3 固定向量|随机源断言" -->
```java
<!-- @include: ../../../packages/java/gmkit/src/test/java/cn/gmkit/ManualJavaStartTest.java#manual-java-start -->
```

如果已经克隆 GMKit 仓库，可在仓库根目录直接运行这个测试。

```bash
mvn -f packages/java/pom.xml -B -ntp \
  -pl gmkit -Dtest=ManualJavaStartTest test
```

<ApiTable label="Java 最小验证结果" min-width="60rem">

| 检查项 | 通过条件 | 还没有证明什么 |
|:--|:--|:--|
| Provider | 取得名为 `BC` 的实例，关闭自动注册 | 全局 Provider 顺序适合所有应用 |
| 安全上下文 | `SecureRandom` 和 Provider 可解析 | 生产密钥存储与轮换已经完成 |
| SM2 密钥 | 私钥 64 个 Hex 字符，公钥为非压缩点 | 证书、身份绑定和授权已经完成 |
| SM3 固定向量 | `abc` 得到 `66c7…a8e0` | 签名、认证加密和跨语言协议已经接通 |

</ApiTable>

## 3. 接着完成业务任务

<div class="doc-path-grid doc-path-grid-compact">
  <a class="doc-path-card" href="/manual/java/core.html">
    <span class="doc-path-label">先固定环境</span>
    <strong>编码、Provider 与异常</strong>
    <small>明确 UTF-8、Hex/Base64、安全上下文和服务错误映射。</small>
  </a>
  <a class="doc-path-card" href="/manual/java/sm2.html">
    <span class="doc-path-label">身份与小数据</span>
    <strong>标准 SM2 签名和加解密</strong>
    <small>使用非空 userId、标准 Z、DER 签名和 C1C3C2 密文。</small>
  </a>
  <a class="doc-path-card" href="/manual/java/sm4.html">
    <span class="doc-path-label">业务数据</span>
    <strong>SM4-GCM 认证加密</strong>
    <small>配置 nonce、AAD 和 tag，并确认认证失败不返回明文。</small>
  </a>
  <a class="doc-path-card" href="/manual/java/sm9.html">
    <span class="doc-path-label">独立制品</span>
    <strong>评估并接入 SM9</strong>
    <small>检查后端，按需使用标识签名、IBE、密钥封装、密钥交换和 PEM。</small>
  </a>
</div>

以下任务直接使用主包。

- 计算 [SM3 与 HMAC](/manual/java/sm3.html)、[SHA-2、SHA-3 与 SHAKE](/manual/java/api/hash.html)，或接入 [ZUC、EEA3 与 EIA3](/manual/java/zuc.html)。
- 用 [AES-GCM 或 ChaCha20 系列](/manual/java/api/aead.html)加密数据，用 [HKDF、PBKDF2 或 Argon2id](/manual/java/api/kdf.html) 派生密钥。
- 接入 [ML-KEM、ML-DSA 与 X25519](/manual/java/api/pqc.html)，或与 TypeScript 交换 [GMH1 信封](/manual/java/api/hybrid.html)。
- 在 Java 进程内组合 [SM2 + SM4](/manual/java/hybrid.html)，通过载荷对象传递加密结果。

查重载和异常可直接打开 [Java API 目录](/manual/java/api/#api-目录)。兼容旧数据时请查看[旧系统迁移](/manual/migration.html)。

## SM9 依赖按需添加

```xml
<dependency>
  <groupId>cn.gmkit</groupId>
  <artifactId>gmkit-sm9</artifactId>
  <version>0.11.0</version>
</dependency>
```

Gradle 项目可加入 `implementation("cn.gmkit:gmkit-sm9:0.11.0")`。仅使用 SM9 时无需再添加 `cn.gmkit:gmkit`。

Java 8+ 默认在 JVM 内运行，标准 JAR 不含动态库。Maven 和 Gradle 会自动引入 `org.bouncycastle:bcprov-jdk18on:1.87`。手动部署时请将 BC 一并放到类路径上。无需配置原生访问参数。

启动时通过 `SM9.isAvailable()` 和 `SM9.nativeVersion()` 检查后端。使用密钥封装、密钥交换、选项式 IBE 或内存 PEM 前，确认 `SM9.capabilityLevel() == 2`。用 try-with-resources 关闭密钥、签名上下文、封装结果和交换会话。详见 [SM9 使用手册](/manual/java/sm9.html) 和 [SM9 API](/manual/java/api/sm9.html)。

::: warning 上线边界
当前发布包尚未完成独立第三方安全审计。固定向量和示例测试不能替代 Provider 策略、密钥管理、协议评审、密码产品认证或目标环境安全评估。
:::
