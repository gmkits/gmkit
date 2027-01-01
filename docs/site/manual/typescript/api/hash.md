---
title: TypeScript SHA-2 与 SHA-3 统一字节哈希 API
description: 说明 gmkitx/hash 子路径与根 hash 命名空间的 SM3、SHA-2、SHA-3、SHAKE 及 HMAC 原始字节接口。
pageInfo: false
contributors: false
editLink: false
icon: hash
order: 7
category:
  - API 说明书
  - TypeScript
tag:
  - TypeScript
  - SM3
  - SHA-2
  - SHA-3
  - SHAKE
---

# TypeScript SHA-2 与 SHA-3 统一字节哈希 API

本页覆盖 `gmkitx/hash` 子路径与根入口 `hash` 命名空间（与 Java `cn.gmkit.hash` 模块职责对齐）。该子路径面向二进制协议与跨语言流水线，全部一次性函数默认返回原始字节 `Uint8Array`，省去十六进制或 Base64 字符串往返编码开销。

运行时安全加速：在默认 `configureCryptoBackend('auto')` 模式下，Node.js 18~24+ 中的 `SM3`、`SHA-2`、`SHA-3`、`SHAKE` 及对应 HMAC 优先委托原生 `node:crypto`（OpenSSL 3）；浏览器环境下的 `sha256BytesAsync` 等 `*Async` 异步接口优先委托 `WebCrypto` `crypto.subtle`，零长度 HMAC 密钥或受限宿主自动回退内置纯 TypeScript 实现。

## 导入方式

<!-- code-reference -->
```ts
import {
  SM3HashState,
  hmacSha256Bytes,
  hmacSha256BytesAsync,
  hmacSha384Bytes,
  hmacSha384BytesAsync,
  hmacSha3_256,
  hmacSha3_384,
  hmacSha3_512,
  hmacSha512Bytes,
  hmacSha512BytesAsync,
  sha256Bytes,
  sha256BytesAsync,
  sha384Bytes,
  sha384BytesAsync,
  sha3_256,
  sha3_384,
  sha3_512,
  sha512Bytes,
  sha512BytesAsync,
  shake128,
  shake256,
  sm3DigestBytes,
  sm3HmacBytes,
} from 'gmkitx/hash';
```

## 国密 `SM3` 与增量状态

<ApiTable label="gmkitx/hash 中的 SM3 字节接口" min-width="68rem">

| 导出 | 输入编码 | 返回值 | 说明与失败边界 |
|:--|:--|:--|:--|
| `sm3DigestBytes(data)` | `string`（UTF-8）或 `Uint8Array` | 32 字节 `Uint8Array` | Node 优先调用 OpenSSL 3 `sm3`；输入类型非法时抛出 `Error` |
| `sm3HmacBytes(key, data)` | `string`（UTF-8）或 `Uint8Array` | 32 字节 `Uint8Array` | 计算 `HMAC-SM3` 原始字节；退出前清零纯 TS 分支内层密钥垫 |
| `SM3HashState` | `update(chunk)` 分块输入 | `digestBytes(): Uint8Array` | 低层流式状态；完成摘要后需显式 `reset()` 才能复用，重复完成会抛 `Error` |

</ApiTable>

## `SHA-2`（FIPS 180-4 同步与 WebCrypto 异步接口）

<ApiTable label="gmkitx/hash 中的 SHA-2 与 HMAC-SHA2 接口" min-width="72rem">

| 函数 | 输入编码 | 返回值 | 说明与失败边界 |
|:--|:--|:--|:--|
| `sha256Bytes(data)` / `sha384Bytes(data)` / `sha512Bytes(data)` | `string`（UTF-8）或 `Uint8Array` | 32 / 48 / 64 字节 `Uint8Array` | 同步计算摘要；Node 优先走 `node:crypto`，输入类型非法时抛 `Error` |
| `sha256BytesAsync(data)` / `sha384BytesAsync(data)` / `sha512BytesAsync(data)` | `string`（UTF-8）或 `Uint8Array` | `Promise<Uint8Array>` | 异步摘要；浏览器与 Worker 优先走 `crypto.subtle.digest`，非法输入 reject |
| `hmacSha256Bytes(key, data)` / `hmacSha384Bytes(key, data)` / `hmacSha512Bytes(key, data)` | `key`、`data` 为 UTF-8 字符串或 `Uint8Array` | 32 / 48 / 64 字节 `Uint8Array` | 同步计算 `HMAC-SHA2`；支持任意长度密钥，输入类型非法时抛 `Error` |
| `hmacSha256BytesAsync(key, data)` / `hmacSha384BytesAsync(key, data)` / `hmacSha512BytesAsync(key, data)` | `key`、`data` 为 UTF-8 字符串或 `Uint8Array` | `Promise<Uint8Array>` | 异步 `HMAC-SHA2`；非空密钥优先走 `WebCrypto`，零长度密钥自动回退 RFC 2104 同步路径 |

</ApiTable>

## `SHA-3`、`SHAKE` 与 `HMAC-SHA3`（FIPS 202）

这组接口要求严格传入 `Uint8Array`（文本需先通过 `stringToBytes` 编码为 UTF-8 字节），与 `gmkitx/kdf` 共享同一实现。

<ApiTable label="gmkitx/hash 中的 SHA-3 与 SHAKE 接口" min-width="72rem">

| 函数 | 参数摘要 | 返回值 | 失败与异常触发条件 |
|:--|:--|:--|:--|
| `sha3_256(data)` / `sha3_384(data)` / `sha3_512(data)` | `data: Uint8Array` | 32 / 48 / 64 字节 `Uint8Array` | `data` 不是 `Uint8Array` 时抛出 `Error` |
| `shake128(data, outputLength?)` | `outputLength` 默认 `32`（`1..65536`） | 指定长度 `Uint8Array` | `data` 非 `Uint8Array` 或 `outputLength` 超出 `1..65536` 时抛出 `Error` |
| `shake256(data, outputLength?)` | `outputLength` 默认 `64`（`1..65536`） | 指定长度 `Uint8Array` | `data` 非 `Uint8Array` 或 `outputLength` 超出 `1..65536` 时抛出 `Error` |
| `hmacSha3_256(key, data)` / `hmacSha3_384(key, data)` / `hmacSha3_512(key, data)` | `(key: Uint8Array, data: Uint8Array)` | 32 / 48 / 64 字节 `Uint8Array` | `key` 或 `data` 不是 `Uint8Array` 时抛出 `Error` |

</ApiTable>

## 安全使用说明

- 摘要与 `SHAKE` 可扩展输出不携带密钥，不能替代消息认证码或数字签名。
- 校验外部传入的 `HMAC` 字节时，应先检查字节长度，再通过 `constantTimeEqual` 比较原始字节。
- 口令存储不应直接单次调用 `SM3`、`SHA-2` 或 `SHA-3`，请改用 `gmkitx/kdf` 中的 `argon2id` 或 `pbkdf2`。

## 实测调用样例

<!-- code-sample id="api-ts-hash-01" steps="计算 SM3 与 SHA-256 原始字节摘要并校验固定向量断言|计算 SHA3-256、SHAKE256 与 HMAC-SHA3 并校验输出长度断言|传入越界输出长度触发非法参数拒绝断言" -->
```ts
<!-- @include: ../../../examples/node/public-api-manual.mjs#ts-hash-example -->
```
