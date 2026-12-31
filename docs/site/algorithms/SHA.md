---
title: SHA 系列密码杂凑算法
description: 对照 TypeScript 与 Java 的 SHA-2、SHA-3、SHAKE、HMAC 接口和输入输出，说明 SHA-1 兼容边界。
icon: fingerprint
order: 6
category: [算法]
tag: [SHA-1, SHA-256, SHA-384, SHA-512, SHA-3, SHAKE, HMAC]
---

# SHA 系列密码杂凑算法

Java 和 TypeScript 都提供 SHA-2、SHA-3、SHAKE 以及 HMAC-SHA2 和 HMAC-SHA3。TypeScript 还提供 SHA-1，供既有协议兼容使用。

## 算法选择

<ApiTable class="language-matrix" label="SHA 算法对照表" min-width="60rem">

| 算法 | TypeScript | Java | 输出 |
|:--|:--|:--|:--|
| SHA-256 | `sha256`、`SHA256` | `Sha2.sha256` | 32 字节 |
| SHA-384 | `sha384`、`SHA384` | `Sha2.sha384` | 48 字节 |
| SHA-512 | `sha512`、`SHA512` | `Sha2.sha512` | 64 字节 |
| HMAC-SHA2 | `hmacSha256`、`hmacSha384`、`hmacSha512` | `Sha2` 的同名方法 | 32、48 或 64 字节 |
| SHA-3 | `sha3_256`、`sha3_384`、`sha3_512` | `Sha3` 的同名方法 | 32、48 或 64 字节 |
| HMAC-SHA3 | `hmacSha3_256`、`hmacSha3_384`、`hmacSha3_512` | `Sha3` 的同名方法 | 32、48 或 64 字节 |
| SHAKE | `shake128`、`shake256` | `Sha3.shake128`、`Sha3.shake256` | 双方约定字节数 |
| SHA-1（旧协议） | `sha1`、`SHA1` | 主包未封装 | 20 字节 |

</ApiTable>

TypeScript 从 [`gmkitx`](/manual/typescript/api/sha.html) 导入 SHA-1 和 SHA-2，从 [`gmkitx/kdf`](/manual/typescript/api/kdf.html) 导入 SHA-3 和 SHAKE。Java 使用 [`cn.gmkit.hash` 下的 Sha2 和 Sha3](/manual/java/api/hash.html)。两端都未提供 SHA-224 和 HMAC-SHA-1。

## 输入、输出和状态

- **TypeScript 的 SHA-1 与 SHA-2** 接收 UTF-8 字符串或 `Uint8Array`，默认输出 Hex，可选 Base64。四个增量类支持 `update`、`digest`、`reset`、`setOutputFormat` 和 `getOutputFormat`。
- **增量状态** 在 `digest()` 后自动重置。连续调用两次时，第二次得到空消息摘要。不同异步任务应各自持有实例，分块方式不应改变最终结果。
- **TypeScript 的 SHA-3 与 SHAKE** 使用 `Uint8Array` 输入和输出。Java 使用 `byte[]`，固定长度摘要另有 `*Hex` 方法。
- **跨端比较** 时先将结果转成同一编码。对 SHAKE 还要指定相同的输出字节数，详见 [SHA-3 与密钥派生](/algorithms/KDF.html)。

## `abc` 固定结果

<ApiTable label="SHA abc 固定结果" min-width="72rem">

| 算法 | Hex 摘要 |
|:--|:--|
| SHA-1 | `a9993e364706816aba3e25717850c26c9cd0d89d` |
| SHA-256 | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| SHA-384 | `cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7` |
| SHA-512 | `ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f` |

</ApiTable>

HMAC-SHA-256 的 RFC 4231 test case 1 使用 20 个 `0x0b` 字节作为 key、ASCII `Hi There` 作为消息，期望结果为 `b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7`。这里的 key 是原始字节，不是字符串 `"0b0b..."`。

## 使用边界

- SHA-1 不用于新签名、证书、文件去重安全边界或任何依赖抗碰撞性的设计。
- 普通 SHA 不适合存储用户密码；选择 Argon2id、scrypt、bcrypt 等专用方案。
- 普通摘要不能认证发送者。共享密钥协议使用 HMAC，并固定消息规范化和编码。
- HMAC key 使用随机字节或 KDF 输出；验证时按原始字节比较，不先转字符串。

## 验证依据

- FIPS PUB 180-4、FIPS 202
- RFC 4231
- [TypeScript SHA 可执行案例](/manual/typescript/api/sha.html#可执行案例)
- [TypeScript SHA-3 与 SHAKE 示例](/manual/typescript/api/kdf.html#实测调用样例)
- [Java SHA-2、SHA-3 与 SHAKE API](/manual/java/api/hash.html)
