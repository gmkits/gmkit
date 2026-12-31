---
title: Java SHA-2 与 SHA-3 哈希 API
description: 说明 cn.gmkit.hash 包的 Sha2 与 Sha3 摘要、SHAKE 可扩展输出及 HMAC 全部公共静态方法。
pageInfo: false
contributors: false
editLink: false
icon: hash
order: 9
category:
  - API 说明书
  - Java
tag:
  - Java
  - SHA-2
  - SHA-3
  - SHAKE
---

# Java SHA-2 与 SHA-3 哈希 API

本页覆盖 `cn.gmkit.hash` 包中的 `Sha2` 与 `Sha3`。原始输入与输出采用 `byte[]` 编码，同时提供明确带 `*Hex` 后缀的小写十六进制输出方法，默认无状态、线程安全。参数为空或长度越界时统一抛出 `GmkitException`。

## `Sha2`（FIPS 180-4）

<ApiTable label="cn.gmkit.hash.Sha2 公共方法" min-width="68rem">

| 方法 | 输入 | 返回值 | 说明与失败边界 |
|:--|:--|:--|:--|
| `sha256(byte[] data)` / `sha256Hex(byte[] data)` | 非空 `byte[]` | 32B `byte[]` / 64 字符小写 Hex | 委托 JVM JCA `SHA-256`；`data == null` 抛 `GmkitException` |
| `sha384(byte[] data)` / `sha384Hex(byte[] data)` | 非空 `byte[]` | 48B `byte[]` / 96 字符小写 Hex | 委托 JVM JCA `SHA-384` |
| `sha512(byte[] data)` / `sha512Hex(byte[] data)` | 非空 `byte[]` | 64B `byte[]` / 128 字符小写 Hex | 委托 JVM JCA `SHA-512` |
| `hmacSha256(byte[] key, byte[] data)` | 任意长度非 null `key`、`data` | 32B `byte[]` | 非空 `key` 走 JCA `HmacSHA256`，零长度 `key` 自动由 BouncyCastle RFC 2104 处理 |
| `hmacSha384(byte[] key, byte[] data)` | 任意长度非 null `key`、`data` | 48B `byte[]` | 返回 48 字节 MAC |
| `hmacSha512(byte[] key, byte[] data)` | 任意长度非 null `key`、`data` | 64B `byte[]` | 返回 64 字节 MAC |

</ApiTable>

## `Sha3`（FIPS 202 SHA-3 / SHAKE / HMAC-SHA3）

<ApiTable label="cn.gmkit.hash.Sha3 公共方法" min-width="70rem">

| 方法 | 输入 | 返回值 | 说明与失败边界 |
|:--|:--|:--|:--|
| `sha3_256(byte[] data)` / `sha3_256Hex(byte[] data)` | 非空 `byte[]` | 32B `byte[]` / 64 字符小写 Hex | JDK 9+ 优先调用原生 JCA `SHA3-256`，Java 8 回退 BouncyCastle |
| `sha3_384(byte[] data)` / `sha3_384Hex(byte[] data)` | 非空 `byte[]` | 48B `byte[]` / 96 字符小写 Hex | FIPS 202 384 位摘要 |
| `sha3_512(byte[] data)` / `sha3_512Hex(byte[] data)` | 非空 `byte[]` | 64B `byte[]` / 128 字符小写 Hex | FIPS 202 512 位摘要 |
| `shake128(byte[] data, int outputLength)` | `outputLength` `1..65536` | `outputLength` 字节 `byte[]` | 长度超出 `1..65536` 时抛 `GmkitException` |
| `shake256(byte[] data, int outputLength)` | `outputLength` `1..65536` | `outputLength` 字节 `byte[]` | 256 位安全强度可扩展输出函数（XOF） |
| `hmacSha3_256(key, data)` / `hmacSha3_384(key, data)` / `hmacSha3_512(key, data)` | 非 null `key`、`data` | 32 / 48 / 64B `byte[]` | 基于 Keccak 海绵结构的 HMAC |

</ApiTable>

## 实测调用样例

<!-- code-sample id="api-java-hash-01" steps="计算 SHA3-256 摘要并校验标准固定向量断言|计算 SHAKE256 与 HMAC-SHA3 并校验输出长度断言|传入越界长度触发非法参数拒绝断言" -->
```java
<!-- @include: ../../../../../packages/java/gmkit/src/test/java/cn/gmkit/PublicApiManualExamplesTest.java#java-hash-example -->
```
