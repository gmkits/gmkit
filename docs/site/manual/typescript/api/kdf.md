---
title: TypeScript SHA-3 与密钥派生 API
description: 说明 gmkitx/kdf 的 SHA-3、SHAKE、HMAC-SHA3、HKDF（含 SM3）、PBKDF2 与 Argon2id 接口、默认参数和异常边界。
pageInfo: false
contributors: false
editLink: false
icon: key
order: 8
category:
  - API 说明书
  - TypeScript
tag:
  - TypeScript
  - SHA-3
  - HKDF
  - Argon2id
---

# TypeScript SHA-3 与密钥派生 API

本页覆盖 `gmkitx/kdf` 子路径及根入口 `kdf` 命名空间的全部公开类型与函数。输入与返回统一采用原始字节 `Uint8Array` 编码；口令文本应先通过 `stringToBytes` 编码为 UTF-8 字节再传入。

运行时安全加速：在 Node.js 环境，`SHA-3`、`SHAKE`、`HMAC-SHA3`、`HKDF`（含 `'sm3'`）、`PBKDF2` 以及 Node 24.7+ 原生 `argon2id` 优先委托 `node:crypto`；浏览器下 `hkdfAsync` 与 `pbkdf2Async` 优先委托 `WebCrypto` `crypto.subtle`。

## 导入方式

<!-- code-reference -->
```ts
import {
  argon2id,
  argon2idAsync,
  hkdf,
  hkdfAsync,
  hkdfExpand,
  hkdfExtract,
  hmacSha3_256,
  hmacSha3_384,
  hmacSha3_512,
  pbkdf2,
  pbkdf2Async,
  sha3_256,
  sha3_384,
  sha3_512,
  shake128,
  shake256,
  type Argon2idOptions,
  type KdfHashAlgorithm,
} from 'gmkitx/kdf';
```

## 类型与默认参数

<ApiTable label="KDF 类型与默认配置" min-width="68rem">

| 类型 / 字段 | 取值范围 / 默认值 | 说明 |
|:--|:--|:--|
| `KdfHashAlgorithm` | `'sm3' \| 'sha256' \| 'sha384' \| 'sha512' \| 'sha3-256'` | `hkdf` 与 `pbkdf2` 支持的底层哈希标识 |
| `Argon2idOptions.timeCost` | 整数 `>= 1`，默认 `3` | Argon2id 迭代轮数 `t` |
| `Argon2idOptions.memoryCostKiB` | 整数 `>= 8 * parallelism`，默认 `65536`（64 MiB） | 内存矩阵大小（单位 KiB） |
| `Argon2idOptions.parallelism` | 整数 `1..255`，默认 `1` | 并行通道数 `p` |
| `Argon2idOptions.tagLength` | 整数 `4..1024`，默认 `32` | 输出密钥字节长度 |
| `Argon2idOptions.secret` | `Uint8Array \| undefined` | 可选服务端胡椒密钥（pepper） |
| `Argon2idOptions.associatedData` | `Uint8Array \| undefined` | 可选关联上下文数据 |

</ApiTable>

## 函数清单与失败语义

<ApiTable label="gmkitx/kdf 公开函数" min-width="72rem">

| 函数 | 参数摘要 | 返回值 | 失败与异常触发条件 |
|:--|:--|:--|:--|
| `sha3_256(data)` / `sha3_384(data)` / `sha3_512(data)` | `data: Uint8Array` | 32 / 48 / 64 字节摘要 | `data` 不是 `Uint8Array` 时抛错 |
| `shake128(data, outputLength?)` | `outputLength` 默认 `32`（`1..65536`） | 指定长度 `Uint8Array` | 参数非字节数组或长度越界时抛错 |
| `shake256(data, outputLength?)` | `outputLength` 默认 `64`（`1..65536`） | 指定长度 `Uint8Array` | 参数非字节数组或长度越界时抛错 |
| `hmacSha3_256` / `hmacSha3_384` / `hmacSha3_512` | `(key: Uint8Array, data: Uint8Array)` | 32 / 48 / 64 字节 MAC | `key` 或 `data` 不是 `Uint8Array` 时抛错 |
| `hkdfExtract(hash, ikm, salt?)` | `hash: KdfHashAlgorithm`, `ikm: Uint8Array` | 固定 `HashLen` 字节 PRK | 未知哈希标识或非 `Uint8Array` 时抛错 |
| `hkdfExpand(hash, prk, info, length)` | `prk` `>= HashLen`, `length` `1..255*HashLen` | `length` 字节子密钥 | `prk` 过短或 `length` 越界时抛错 |
| `hkdf(hash, ikm, salt, info, length)` | 一步完成 Extract + Expand | `length` 字节子密钥 | 参数非法或 `length` 越界时抛错 |
| `hkdfAsync(hash, ikm, salt, info, length)` | 异步 HKDF（SHA-2 优先走 `WebCrypto`） | `Promise<Uint8Array>` | 参数非法或 `length` 越界时 reject |
| `pbkdf2(hash, password, salt, iterations, length)` | `salt >= 8B`, `iterations >= 1000`, `length 1..1024` | `length` 字节派生密钥 | 盐不足 8 字节或迭代数低于 1000 时抛错 |
| `pbkdf2Async(hash, password, salt, iterations, length)` | 异步 PBKDF2（优先走 `WebCrypto` / Node 异步池） | `Promise<Uint8Array>` | 违反盐长度或迭代数约束时 reject |
| `argon2id(password, salt, options?)` | `salt >= 8B`，可选 `Argon2idOptions` | `tagLength`（默认 32）字节输出 | 盐不足 8 字节或内存/并行度参数非法时抛错 |
| `argon2idAsync(password, salt, options?)` | 异步 Argon2id | `Promise<Uint8Array>` | 违反 RFC 9106 参数约束时 reject |

</ApiTable>

## 实测调用样例

<!-- code-sample id="api-ts-kdf-01" steps="计算 SHA3-256 并校验固定向量断言|执行 HKDF-SM3 与 Argon2id 密钥派生断言|传入过短盐值触发非法参数拒绝断言" -->
```ts
<!-- @include: ../../../examples/node/public-api-manual.mjs#ts-kdf-example -->
```
