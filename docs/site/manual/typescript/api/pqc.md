---
title: TypeScript 后量子密码与 X25519 API
description: 说明 gmkitx/pqc 的 ML-KEM-768/1024、ML-DSA-65/87 与 X25519 密钥、封装、签名验签接口及安全边界。
pageInfo: false
contributors: false
editLink: false
icon: shield
order: 9
category:
  - API 说明书
  - TypeScript
tag:
  - TypeScript
  - PQC
  - ML-KEM
  - ML-DSA
---

# TypeScript 后量子密码与 X25519 API

本页覆盖 `gmkitx/pqc` 子路径及根入口 `pqc` 命名空间的全部常量、类型与函数。全部公钥、展开私钥、封装密文、签名与共享密钥均采用 FIPS 203、FIPS 204 和 RFC 7748 原始字节（`Uint8Array`）编码，默认不包裹 PEM 文本。

运行时安全加速：`X25519` 在 Node.js 优先委托 `node:crypto`、在浏览器异步路径优先委托 `WebCrypto`；`ML-KEM` 与 `ML-DSA` 在 Node 24+（OpenSSL 3.5+）优先委托 `node:crypto` 原生实现，其余环境自动使用内置 `@noble/post-quantum`。

## 导入方式

<!-- code-reference -->
```ts
import {
  ML_DSA_65_SIZES,
  ML_DSA_87_SIZES,
  ML_KEM_1024_SIZES,
  ML_KEM_768_SIZES,
  X25519_KEY_LENGTH,
  mlDsa65Keygen,
  mlDsa65Sign,
  mlDsa65Verify,
  mlDsa65VerifyAsync,
  mlDsa87Keygen,
  mlDsa87Sign,
  mlDsa87Verify,
  mlDsa87VerifyAsync,
  mlKem1024Decapsulate,
  mlKem1024DecapsulateAsync,
  mlKem1024Encapsulate,
  mlKem1024EncapsulateAsync,
  mlKem1024Keygen,
  mlKem768Decapsulate,
  mlKem768DecapsulateAsync,
  mlKem768Encapsulate,
  mlKem768EncapsulateAsync,
  mlKem768Keygen,
  x25519Keygen,
  x25519PublicFromPrivate,
  x25519SharedSecret,
  x25519SharedSecretAsync,
  type ByteKeyPair,
  type KemEncapsulation,
  type MlDsaSignOptions,
  type MlDsaVerifyOptions,
} from 'gmkitx/pqc';
```

## 尺寸常量与结构类型

<ApiTable label="PQC 与 X25519 常量及类型" min-width="68rem">

| 导出名称 | 字段 / 字节长度 | 说明 |
|:--|:--|:--|
| `ML_KEM_768_SIZES` | `publicKey: 1184, secretKey: 2400, ciphertext: 1088, sharedSecret: 32, seed: 64` | FIPS 203 等级 3 参数尺寸 |
| `ML_KEM_1024_SIZES` | `publicKey: 1568, secretKey: 3168, ciphertext: 1568, sharedSecret: 32, seed: 64` | FIPS 203 等级 5 参数尺寸 |
| `ML_DSA_65_SIZES` | `publicKey: 1952, secretKey: 4032, signature: 3309, seed: 32` | FIPS 204 等级 3 参数尺寸 |
| `ML_DSA_87_SIZES` | `publicKey: 2592, secretKey: 4896, signature: 4627, seed: 32` | FIPS 204 等级 5 参数尺寸 |
| `X25519_KEY_LENGTH` | `32` | X25519 公钥、私钥与共享密钥字节数 |
| `ByteKeyPair` | `{ publicKey: Uint8Array; secretKey: Uint8Array }` | 原始字节非对称密钥对返回对象 |
| `KemEncapsulation` | `{ ciphertext: Uint8Array; sharedSecret: Uint8Array }` | KEM 封装密文与 32 字节共享密钥 |
| `MlDsaSignOptions` | `{ context?: Uint8Array; deterministic?: boolean }` | 签名域分隔上下文（`<=255B`）与确定性开关（默认 `false`） |
| `MlDsaVerifyOptions` | `{ context?: Uint8Array }` | 验签域分隔上下文（须与签名端一致） |

</ApiTable>

## 函数清单与失败语义

<ApiTable label="gmkitx/pqc 公开函数" min-width="72rem">

| 函数 | 参数摘要 | 返回值 | 失败与异常触发条件 |
|:--|:--|:--|:--|
| `x25519Keygen(seed?)` | 可选 32B `seed` | `ByteKeyPair`（各 32B） | `seed` 非 32B 或无安全随机源时抛错 |
| `x25519PublicFromPrivate(secretKey)` | 32B `secretKey` | 32B 公钥 `Uint8Array` | 私钥非 32B 时抛错 |
| `x25519SharedSecret(secretKey, peerPublicKey)` | 各 32B | 32B 共享密钥 `Uint8Array` | 长度非法或对端为产生全零结果的低阶点公钥时抛错 |
| `x25519SharedSecretAsync(secretKey, peerPublicKey)` | 各 32B | `Promise<Uint8Array>` | 低阶点公钥或非法长度时 reject |
| `mlKem768Keygen(seed?)` / `mlKem1024Keygen(seed?)` | 可选 64B `seed` | `ByteKeyPair` | `seed` 非 64B 时抛错 |
| `mlKem768Encapsulate(publicKey, seed?)` / `mlKem1024Encapsulate(...)` | `publicKey` 1184/1568B，可选 32B `seed` | `KemEncapsulation` | 公钥或种子长度不符时抛错 |
| `mlKem768Decapsulate(secretKey, ciphertext)` / `mlKem1024Decapsulate(...)` | 展开私钥 + 封装密文 | 32B `sharedSecret` | 长度不符时抛错；密文被篡改时按 FIPS 203 隐式拒绝返回伪随机值 |
| `mlKem768EncapsulateAsync` / `mlKem768DecapsulateAsync` | 异步封装与解封装 | `Promise` | 长度非法时 reject |
| `mlKem1024EncapsulateAsync` / `mlKem1024DecapsulateAsync` | 异步封装与解封装 | `Promise` | 长度非法时 reject |
| `mlDsa65Keygen(seed?)` / `mlDsa87Keygen(seed?)` | 可选 32B `seed` | `ByteKeyPair` | `seed` 非 32B 时抛错 |
| `mlDsa65Sign(secretKey, message, options?)` / `mlDsa87Sign(...)` | 私钥 4032/4896B + 消息字节 | 3309 / 4627B 签名 `Uint8Array` | 私钥长度错误或 `context > 255B` 时抛错 |
| `mlDsa65Verify(publicKey, message, signature, options?)` / `mlDsa87Verify(...)` | 公钥 + 消息 + 签名 | `boolean` | 签名损坏或 `context` 不一致返回 `false`；公钥长度非法抛错 |
| `mlDsa65VerifyAsync` / `mlDsa87VerifyAsync` | 异步验签 | `Promise<boolean>` | 公钥长度非法或 `context > 255B` 时 reject |

</ApiTable>

## 实测调用样例

<!-- code-sample id="api-ts-pqc-01" steps="执行 ML-KEM-768 密钥生成与封装解封装往返断言|执行 ML-DSA-65 域分隔签名与验签成功断言|篡改上下文与低阶点输入触发验签失败及拒绝断言" -->
```ts
<!-- @include: ../../../examples/node/public-api-manual.mjs#ts-pqc-example -->
```
