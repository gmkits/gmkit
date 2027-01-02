---
title: Java 使用手册
description: 从依赖和 Provider 校验开始，按业务任务使用 GMKit Java 0.12.0。
pageInfo: false
contributors: false
editLink: false
icon: coffee
category:
  - 使用手册
  - Java
tag:
  - Maven
  - Java 8
  - Bouncy Castle
---

# Java 使用手册

本手册对应 GMKit Java `0.12.0`。已有项目可直接查看[各模块的类和方法](#主线入口)，或[按任务阅读](#按任务阅读)示例。

## 选择制品

主包适用于 Java 8+，包含 SM2、SM3、SM4、ZUC、认证加密、摘要、密钥派生、后量子密码和 GMH1 混合加密。

```xml
<dependency>
  <groupId>cn.gmkit</groupId>
  <artifactId>gmkit</artifactId>
  <version>0.12.0</version>
</dependency>
```

SM9 标识签名、IBE、密钥封装和密钥交换由独立制品提供。仅需 SM9 时可以单独引入。

```xml
<dependency>
  <groupId>cn.gmkit</groupId>
  <artifactId>gmkit-sm9</artifactId>
  <version>0.12.0</version>
</dependency>
```

`gmkit-sm9` 支持 Java 8+。Maven 会自动引入 `bcprov-jdk18on:1.87`，标准包默认使用 Java 后端，无需部署动态库。可选原生后端和常见配置见 [SM9 运行环境说明](/manual/java/api/sm9.html)。

## 首次运行

下面的 JUnit 测试不注册全局 Provider。它创建一个 BC Provider 实例，连同 `SecureRandom` 放入 `GmSecurityContext`，随后验证 SM2 密钥生成和 SM3 固定向量。

<!-- code-sample id="manual-java-start" steps="创建 Provider|生成 SM2 密钥|计算 SM3 固定向量|随机源断言" -->
```java
<!-- @include: ../../../../packages/java/gmkit/src/test/java/cn/gmkit/ManualJavaStartTest.java#manual-java-start -->
```

在 GMKit 仓库根目录执行以下命令可运行本手册的主包样例。

```bash
cd packages/java
mvn -B -ntp -pl gmkit \
  -Dtest=ManualJavaStartTest,ManualJavaCoreTest,ManualJavaSm2Test,ManualJavaSm3Test,ManualJavaSm4Test,ManualJavaZucTest \
  test
```

## Provider 策略

<ApiTable label="Java Provider 策略" min-width="68rem">

| 策略 | 配置 | 对 JVM 全局状态的影响 | 使用位置 |
|:--|:--|:--|:--|
| 默认上下文 | `new SM2()`、`new SM4()` | 首次取 Provider 时确保 BC 已注册 | 独立应用、简单接入 |
| 显式且不注册 | `registerProvider(false)` | 不修改 `Security` Provider 列表 | 容器、共享 JVM、测试 |
| 显式且自动注册 | `registerProvider(true)` | 调用 `context.provider()` 时按需注册 | 应用启动层统一管理 |

</ApiTable>

同一业务模块应把一个不可变 `GmSecurityContext` 传给 `SM2` 和 `SM4`。不要在请求处理中反复修改 JVM Provider 顺序。

## 主线入口

| 模块 | 常用入口 | 用途 |
|:--|:--|:--|
| [核心工具](/manual/java/api/core.html) | `GmSecurityContext`、`BcProviders` | 管理随机源与 Provider |
| [SM2](/manual/java/api/sm2.html) | `new SM2(context)`、`SM2Util` | 标准签名、验签、加解密和密钥交换 |
| [SM3](/manual/java/api/sm3.html) | `SM3Util.digestHex`、`SM3Util.hmacHex` | 摘要与消息认证 |
| [SM4](/manual/java/api/sm4.html) | `new SM4(context)`、`SM4Options` | 设置模式、nonce、AAD 与 tag |
| [ZUC](/manual/java/api/zuc.html) | `ZUC` | 密钥流、EEA3 和 EIA3 |
| [SM9 独立包](/manual/java/api/sm9.html) | `SM9` | 标识签名、IBE、KEM、密钥交换、PEM 和句柄管理 |
| [国标消息（gmkit-message）](/manual/java/api/message.html) | `GmMessage` | SM2 与 SM9 消息的 DER 编解码、签名、数字信封和密钥协商信息 |
| [认证加密](/manual/java/api/aead.html) | `AesGcm`、`ChaCha20Poly1305`、`XChaCha20Poly1305` | 合并或分离认证标签 |
| [摘要与 HMAC](/manual/java/api/hash.html) | `Sha2`、`Sha3` | SHA-2、SHA-3 与 SHAKE |
| [密钥派生](/manual/java/api/kdf.html) | `Hkdf.derive`、`Pbkdf2.derive`、`Argon2id.derive` | 派生子密钥或从口令派生密钥 |
| [后量子密码与 X25519](/manual/java/api/pqc.html) | `MlKem`、`MlDsa`、`X25519` | 密钥封装、数字签名或密钥协商 |
| [混合密钥封装与 GMH1](/manual/java/api/hybrid.html) | `HybridKem`、`HybridSeal` | 与 TypeScript 交换二进制信封 |
| [SM2 + SM4](/manual/java/api/integration.html) | `SM2Sm4Hybrid` | 在 Java 进程内传递载荷对象 |

## 按任务阅读

<div class="doc-path-grid">
  <a class="doc-path-card" href="/manual/java/core.html"><span class="doc-path-label">基础</span><strong>核心类型与错误</strong><small>编码、字节、Provider、安全上下文和异常。</small></a>
  <a class="doc-path-card" href="/manual/java/sm2.html"><span class="doc-path-label">身份与密钥</span><strong>SM2</strong><small>标准 Z 签名、C1C3C2 加解密和密钥交换。</small></a>
  <a class="doc-path-card" href="/manual/java/sm3.html"><span class="doc-path-label">摘要与认证</span><strong>SM3</strong><small>固定向量、HMAC、String、byte[] 和 Charset。</small></a>
  <a class="doc-path-card" href="/manual/java/sm4.html"><span class="doc-path-label">业务数据</span><strong>SM4</strong><small>GCM、AAD、tag、二进制和认证失败。</small></a>
  <a class="doc-path-card" href="/manual/java/zuc.html"><span class="doc-path-label">协议指定</span><strong>ZUC</strong><small>密钥流、EEA3、EIA3 和 bitLength。</small></a>
  <a class="doc-path-card" href="/manual/java/sm9.html"><span class="doc-path-label">独立制品</span><strong>SM9</strong><small>平台检查、KGC、身份私钥、IBE、KEM、密钥交换和 PEM。</small></a>
  <a class="doc-path-card" href="/manual/java/hybrid.html"><span class="doc-path-label">大消息</span><strong>SM2 + SM4</strong><small>会话 key、GCM 载荷、篡改失败和 schema。</small></a>
</div>

可在 [Java API 说明书](/manual/java/api/)核对重载和异常，在 [Javadoc 签名索引](/api/java/)对照已发布版本。兼容旧接口时，请查阅[旧系统迁移](/manual/migration.html)。
