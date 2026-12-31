---
title: Java 现代密钥派生 (KDF) API
description: 说明 cn.gmkit.kdf 包的 Hkdf、HkdfHash、Pbkdf2、Argon2id 与 Argon2idOptions 全部公共成员、默认参数和异常边界。
pageInfo: false
contributors: false
editLink: false
icon: key
order: 10
category:
  - API 说明书
  - Java
tag:
  - Java
  - HKDF
  - PBKDF2
  - Argon2id
---

# Java 现代密钥派生 (KDF) API

本页覆盖 `cn.gmkit.kdf` 包中的 `HkdfHash`、`Hkdf`、`Pbkdf2`、`Argon2id` 与 `Argon2idOptions`（含内部类 `Argon2idOptions.Builder`）。全系采用 `byte[]` 原始字节编码，跨语言与 TypeScript `gmkitx/kdf` 字节级一致；参数违规时统一抛出 `GmkitException`。

## `HkdfHash`、`Hkdf` 与 `Pbkdf2`

<ApiTable label="cn.gmkit.kdf HKDF 与 PBKDF2 公共成员" min-width="72rem">

| 类型 | 常量 / 枚举值 | 方法签名 | 返回与失败语义 |
|:--|:--|:--|:--|
| `HkdfHash` | `SM3`<br>`SHA256`<br>`SHA384`<br>`SHA512`<br>`SHA3_256` | `int digestLength()` | 返回对应底层哈希输出长度（32 / 48 / 64 字节） |
| `Hkdf` | — | `byte[] extract(HkdfHash hash, byte[] ikm, byte[] salt)`<br>`byte[] expand(HkdfHash hash, byte[] prk, byte[] info, int length)`<br>`byte[] derive(HkdfHash hash, byte[] ikm, byte[] salt, byte[] info, int length)` | `salt` 为 `null` 或空数组时按 RFC 5869 取全零字节；`prk < digestLength` 或 `length` 超出 `1..255*HashLen` 时抛 `GmkitException` |
| `Pbkdf2` | `MIN_SALT_LENGTH = 8`<br>`MIN_ITERATIONS = 1000` | `byte[] derive(HkdfHash hash, byte[] password, byte[] salt, int iterations, int length)` | 直接对原始 `byte[]` 运算；`salt < 8B`、`iterations < 1000` 或 `length` 超出 `1..1024` 时抛 `GmkitException` |

</ApiTable>

## `Argon2id` 与 `Argon2idOptions`

<ApiTable label="cn.gmkit.kdf Argon2id 与配置构建器公共成员" min-width="72rem">

| 类型 | 公开常量 | 构造器 / 方法 | 说明与安全边界 |
|:--|:--|:--|:--|
| `Argon2id` | `MIN_SALT_LENGTH = 8` | `byte[] derive(byte[] password, byte[] salt)`<br>`byte[] derive(byte[] password, byte[] salt, Argon2idOptions options)` | 固定 RFC 9106 `v0x13`；`salt < 8B` 时抛 `GmkitException`，运行结束后自动清理内部 `Argon2Parameters` |
| `Argon2idOptions` | `DEFAULT_TIME_COST = 3`<br>`DEFAULT_MEMORY_COST_KIB = 65536`<br>`DEFAULT_PARALLELISM = 1`<br>`DEFAULT_TAG_LENGTH = 32` | `static Argon2idOptions defaults()`<br>`static Builder builder()`<br>`int timeCost()`<br>`int memoryCostKiB()`<br>`int parallelism()`<br>`int tagLength()`<br>`byte[] secret()`<br>`byte[] associatedData()` | 不可变配置对象；`secret()` 与 `associatedData()` 返回防御性副本 |
| `Argon2idOptions.Builder` | — | `Builder()`<br>`Builder timeCost(int)`<br>`Builder memoryCostKiB(int)`<br>`Builder parallelism(int)`<br>`Builder tagLength(int)`<br>`Builder secret(byte[])`<br>`Builder associatedData(byte[])`<br>`Argon2idOptions build()` | `build()` 校验 `timeCost >= 1`、`parallelism 1..255`、`memoryCostKiB >= 8 * parallelism`、`tagLength 4..1024` |

</ApiTable>

## 实测调用样例

<!-- code-sample id="api-java-kdf-01" steps="执行 HKDF-SM3 与 Argon2id 密钥派生并校验长度断言|传入不足 8 字节短盐触发非法参数拒绝断言" -->
```java
<!-- @include: ../../../../../packages/java/gmkit/src/test/java/cn/gmkit/PublicApiManualExamplesTest.java#java-kdf-example -->
```
