---
title: Java 256 位 AEAD API
description: 说明 cn.gmkit.aead 包的 AesGcm、ChaCha20Poly1305、XChaCha20Poly1305 与 AeadResult 全部公共成员、参数约束与异常语义。
pageInfo: false
contributors: false
editLink: false
icon: lock
order: 8
category:
  - API 说明书
  - Java
tag:
  - Java
  - AEAD
  - AES-GCM
---

# Java 256 位 AEAD API

本页覆盖 `cn.gmkit.aead` 包中的 `AesGcm`、`ChaCha20Poly1305`、`XChaCha20Poly1305` 与 `AeadResult`。全部方法遵循 `1.0` Bytes-First 编码约定，直接接收并返回 `byte[]`，无隐式字符串解析；参数错误或认证标签校验失败时统一抛出 `GmkitException`。

运行时安全特性：`AesGcm` 默认优先调用标准 JCA `AES/GCM/NoPadding` 以利用 HotSpot AES-NI / ARMv8 硬件指令集，在受密钥策略限制的旧 Java 8 环境自动回退内置 BouncyCastle 引擎；`AeadResult` 对构造入参与 getter 返回值均执行防御性拷贝。

## `AeadResult` 值对象

<ApiTable label="cn.gmkit.aead.AeadResult 公共成员" min-width="64rem">

| 成员 | 签名 | 返回与说明 |
|:--|:--|:--|
| 构造器 | `AeadResult(byte[] ciphertext, byte[] tag)` | 校验 `ciphertext` 非空且 `tag` 精确为 16 字节，内部克隆数组 |
| `ciphertext` | `byte[] ciphertext()` | 返回不含认证标签的密文字节副本 |
| `tag` | `byte[] tag()` | 返回 16 字节认证标签副本 |
| `toCombined` | `byte[] toCombined()` | 拼接返回标准合并传输格式 `ciphertext \|\| tag(16B)` |

</ApiTable>

## `AesGcm`、`ChaCha20Poly1305` 与 `XChaCha20Poly1305`

<ApiTable label="cn.gmkit.aead 常量与静态方法" min-width="72rem">

| 类 | 公开常量 | 公开静态方法 | 边界与失败语义 |
|:--|:--|:--|:--|
| `AesGcm` | `TAG_LENGTH = 16`<br>`NONCE_LENGTH = 12`<br>`KEY_128_LENGTH = 16`<br>`KEY_256_LENGTH = 32` | `generateKey()`（默认 256 位）<br>`generateKey(int bits)`<br>`generateNonce()`<br>`seal(key, nonce, plaintext)`<br>`seal(key, nonce, plaintext, aad)`<br>`open(key, nonce, sealed)`<br>`open(key, nonce, sealed, aad)`<br>`encrypt(key, nonce, plaintext, aad)`<br>`decrypt(key, nonce, ciphertext, tag, aad)` | `key` 仅接受 16 或 32 字节，`nonce` 固定 12 字节；标签不匹配抛 `GmkitException` |
| `ChaCha20Poly1305` | `KEY_LENGTH = 32`<br>`NONCE_LENGTH = 12`<br>`TAG_LENGTH = 16` | `generateKey()`<br>`generateNonce()`<br>`seal(key, nonce, plaintext)`<br>`seal(key, nonce, plaintext, aad)`<br>`open(key, nonce, sealed)`<br>`open(key, nonce, sealed, aad)`<br>`encrypt(key, nonce, plaintext, aad)`<br>`decrypt(key, nonce, ciphertext, tag, aad)` | RFC 8439 标准，`key` 固定 32B、`nonce` 固定 12B；认证失败抛 `GmkitException` |
| `XChaCha20Poly1305` | `KEY_LENGTH = 32`<br>`NONCE_LENGTH = 24`<br>`TAG_LENGTH = 16` | `generateKey()`<br>`generateNonce()`（24B）<br>`seal(key, nonce, plaintext)`<br>`seal(key, nonce, plaintext, aad)`<br>`open(key, nonce, sealed)`<br>`open(key, nonce, sealed, aad)`<br>`encrypt(key, nonce, plaintext, aad)`<br>`decrypt(key, nonce, ciphertext, tag, aad)` | 24 字节扩展随机安全 Nonce；认证失败抛 `GmkitException` |

</ApiTable>

## 实测调用样例

<!-- code-sample id="api-java-aead-01" steps="执行 AES-256-GCM 合并与分离式加密解密往返断言|执行 XChaCha20-Poly1305 扩展 Nonce 往返断言|篡改认证标签触发异常拒绝断言" -->
```java
<!-- @include: ../../../../../packages/java/gmkit/src/test/java/cn/gmkit/PublicApiManualExamplesTest.java#java-aead-example -->
```
