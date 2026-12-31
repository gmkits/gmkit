---
title: TypeScript 256 位 AEAD API
description: 说明 gmkitx/aead 的 AES-GCM、AES-256-GCM、ChaCha20-Poly1305 与 XChaCha20-Poly1305 同步及 WebCrypto 异步接口。
pageInfo: false
contributors: false
editLink: false
icon: lock
order: 7
category:
  - API 说明书
  - TypeScript
tag:
  - TypeScript
  - AEAD
  - WebCrypto
---

# TypeScript 256 位 AEAD API

本页覆盖 `gmkitx/aead` 子路径及根入口 `aead` 命名空间的全部公开常量、类型与函数。该模块遵循 `1.0` Bytes-First 编码约定：所有密钥、Nonce、明文、附加认证数据（AAD）和返回值均为 `Uint8Array`，无隐式字符串默认猜测。

运行时安全加速：同步函数在 Node.js 环境优先调用 `node:crypto` 原生实现；`*Async` 异步函数在浏览器与 Edge Worker 环境优先调用 `WebCrypto` `crypto.subtle`，宿主未支持时自动回退内置纯 TS 实现。

## 导入方式

<!-- code-reference -->
```ts
import {
  AEAD_KEY_256_LENGTH,
  AEAD_NONCE_LENGTH,
  AEAD_TAG_LENGTH,
  XCHACHA20_NONCE_LENGTH,
  aes256GcmDecrypt,
  aes256GcmEncrypt,
  aes256GcmOpen,
  aes256GcmOpenAsync,
  aes256GcmSeal,
  aes256GcmSealAsync,
  aesGcmDecrypt,
  aesGcmEncrypt,
  aesGcmGenerateKey,
  aesGcmGenerateNonce,
  aesGcmOpen,
  aesGcmOpenAsync,
  aesGcmSeal,
  aesGcmSealAsync,
  chacha20Poly1305Decrypt,
  chacha20Poly1305Encrypt,
  chacha20Poly1305GenerateKey,
  chacha20Poly1305GenerateNonce,
  chacha20Poly1305Open,
  chacha20Poly1305OpenAsync,
  chacha20Poly1305Seal,
  chacha20Poly1305SealAsync,
  xchacha20Poly1305Decrypt,
  xchacha20Poly1305Encrypt,
  xchacha20Poly1305GenerateKey,
  xchacha20Poly1305GenerateNonce,
  xchacha20Poly1305Open,
  xchacha20Poly1305OpenAsync,
  xchacha20Poly1305Seal,
  xchacha20Poly1305SealAsync,
  type AeadDetachedResult,
} from 'gmkitx/aead';
```

根入口同时导出聚合命名空间 `aead`。

## 常量与返回类型

<ApiTable label="AEAD 常量与结构类型" min-width="64rem">

| 导出名称 | 类型 / 值 | 说明 |
|:--|:--|:--|
| `AEAD_TAG_LENGTH` | `16` | 认证标签固定长度（16 字节 / 128 位） |
| `AEAD_NONCE_LENGTH` | `12` | `AES-GCM` 与 `ChaCha20-Poly1305` 标准 Nonce 长度（12 字节） |
| `XCHACHA20_NONCE_LENGTH` | `24` | `XChaCha20-Poly1305` 扩展 Nonce 长度（24 字节） |
| `AEAD_KEY_256_LENGTH` | `32` | 256 位对称密钥固定字节长度 |
| `AeadDetachedResult` | `{ ciphertext: Uint8Array; tag: Uint8Array }` | 分离式加密返回结构，`ciphertext` 不含标签，`tag` 固定 16 字节 |

</ApiTable>

## 函数清单与失败语义

<ApiTable label="gmkitx/aead 公开函数" min-width="72rem">

| 函数 | 参数摘要 | 返回值 | 失败与异常触发条件 |
|:--|:--|:--|:--|
| `aesGcmGenerateKey(bits?)` | `bits`: `128 \| 256`（默认 `256`） | 16 或 32 字节 `Uint8Array` | `bits` 非 `128/256` 或 `strict` 策略下无 CSPRNG 时抛错 |
| `aesGcmGenerateNonce()` | 无 | 12 字节随机 `Uint8Array` | 无安全随机源时按 RNG 策略处理 |
| `aesGcmSeal(key, nonce, plaintext, aad?)` | `key` 16/32B, `nonce` 12B | 合并密文 `ciphertext \|\| tag(16B)` | 密钥或 Nonce 长度不符、非 `Uint8Array` 时抛错 |
| `aesGcmOpen(key, nonce, sealed, aad?)` | `key` 16/32B, `nonce` 12B, `sealed` `>=16B` | 解密后原始明文 `Uint8Array` | 长度非法或认证标签校验失败时抛 `Error` |
| `aesGcmSealAsync` / `aesGcmOpenAsync` | 同 `aesGcmSeal` / `aesGcmOpen` | `Promise<Uint8Array>` | 浏览器优先走 `WebCrypto`，标签校验失败时 Promise reject |
| `aesGcmEncrypt` / `aesGcmDecrypt` | 分离标签加密 / 传入独立 16B `tag` 解密 | `AeadDetachedResult` / `Uint8Array` | `tag` 非 16B 或认证失败时抛错 |
| `aes256GcmSeal` / `aes256GcmOpen` | 强制要求 32 字节（256 位）`key`，12B `nonce` | `Uint8Array` | 传入 16 字节密钥或标签不匹配时直接抛错 |
| `aes256GcmSealAsync` / `aes256GcmOpenAsync` | 同 `aes256GcmSeal` / `aes256GcmOpen` | `Promise<Uint8Array>` | 密钥非 32B 或认证失败时 reject |
| `aes256GcmEncrypt` / `aes256GcmDecrypt` | 强制 32B `key` 的分离式加解密 | `AeadDetachedResult` / `Uint8Array` | 密钥非 32B、`tag` 非 16B 或认证失败时抛错 |
| `chacha20Poly1305GenerateKey()` / `chacha20Poly1305GenerateNonce()` | 无 | 32B 随机密钥 / 12B 随机 Nonce | 缺少可用随机源时抛错 |
| `chacha20Poly1305Seal` / `chacha20Poly1305Open` | `key` 32B, `nonce` 12B | 合并密文 / 明文 `Uint8Array` | 长度非法或 Poly1305 标签认证失败时抛错 |
| `chacha20Poly1305SealAsync` / `chacha20Poly1305OpenAsync` | 同上 | `Promise<Uint8Array>` | 认证失败时 reject |
| `chacha20Poly1305Encrypt` / `chacha20Poly1305Decrypt` | `key` 32B, `nonce` 12B, 独立 16B `tag` | `AeadDetachedResult` / `Uint8Array` | 长度非法或认证失败时抛错 |
| `xchacha20Poly1305GenerateKey()` / `xchacha20Poly1305GenerateNonce()` | 无 | 32B 随机密钥 / 24B 随机 Nonce | 缺少可用随机源时抛错 |
| `xchacha20Poly1305Seal` / `xchacha20Poly1305Open` | `key` 32B, `nonce` 24B | 合并密文 / 明文 `Uint8Array` | 长度非法或认证失败时抛错 |
| `xchacha20Poly1305SealAsync` / `xchacha20Poly1305OpenAsync` | 同上 | `Promise<Uint8Array>` | 认证失败时 reject |
| `xchacha20Poly1305Encrypt` / `xchacha20Poly1305Decrypt` | `key` 32B, `nonce` 24B, 独立 16B `tag` | `AeadDetachedResult` / `Uint8Array` | 长度非法或认证失败时抛错 |

</ApiTable>

## 实测调用样例

<!-- code-sample id="api-ts-aead-01" steps="生成密钥与随机参数|执行 AES-256-GCM 加密与解密往返断言|执行 XChaCha20-Poly1305 加密并校验长度断言|篡改密文触发认证失败断言" -->
```ts
<!-- @include: ../../../examples/node/public-api-manual.mjs#ts-aead-example -->
```
