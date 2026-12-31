---
title: TypeScript 抗 ECC 风险混合加密 API
description: 说明 gmkitx/hybrid 的 SM2-MLKEM768、X25519-MLKEM768 混合 KEM 与 GMH1 自描述混合加密信封接口。
pageInfo: false
contributors: false
editLink: false
icon: shield
order: 10
category:
  - API 说明书
  - TypeScript
tag:
  - TypeScript
  - 混合加密
  - SM2-MLKEM768
---

# TypeScript 抗 ECC 风险混合加密 API

本页覆盖 `gmkitx/hybrid` 子路径及根入口 `hybrid` 命名空间的全部常量、类型与函数。全部输入输出采用 `Uint8Array` 原始字节编码，`hybridSeal` 默认使用 `'SM2-MLKEM768-AES256GCM'` 套件生成跨语言互通的 `GMH1` 二进制信封。

安全保证：混合 KEM 将经典曲线共享秘密与 `ML-KEM-768` 共享秘密连同双方公钥转录一并输入 `HKDF`；`GMH1` 信封将 5 字节头部与 KEM 密文绑定至对称 AEAD 的附加认证数据中，任何篡改均直接导致开启失败并抛出异常。

## 导入方式

<!-- code-reference -->
```ts
import {
  SM2_MLKEM768_SIZES,
  X25519_MLKEM768_SIZES,
  hybridOpen,
  hybridOpenAsync,
  hybridSeal,
  hybridSealAsync,
  sm2MlKem768Decapsulate,
  sm2MlKem768Encapsulate,
  sm2MlKem768Keygen,
  x25519MlKem768Decapsulate,
  x25519MlKem768Encapsulate,
  x25519MlKem768Keygen,
  type HybridKemDeterministicSeed,
  type HybridSealOptions,
  type HybridSealSuite,
} from 'gmkitx/hybrid';
```

## 尺寸常量与配置类型

<ApiTable label="混合 KEM 与 GMH1 信封类型" min-width="70rem">

| 导出名称 | 定义 / 数值 | 说明 |
|:--|:--|:--|
| `SM2_MLKEM768_SIZES` | `publicKey: 1249, secretKey: 2432, ciphertext: 1153, sharedSecret: 32` | 国密 `SM2(65B)` + `ML-KEM-768` 尺寸 |
| `X25519_MLKEM768_SIZES` | `publicKey: 1216, secretKey: 2432, ciphertext: 1120, sharedSecret: 32` | `X25519(32B)` + `ML-KEM-768` 尺寸 |
| `HybridSealSuite` | `'SM2-MLKEM768-AES256GCM' \| 'SM2-MLKEM768-SM4GCM' \| 'X25519-MLKEM768-AES256GCM' \| 'X25519-MLKEM768-XCHACHA20POLY1305'` | 四组跨语言 `GMH1` 套件名称 |
| `HybridSealOptions` | `{ suite?: HybridSealSuite; aad?: Uint8Array }` | `suite` 默认 `'SM2-MLKEM768-AES256GCM'` |
| `HybridKemDeterministicSeed` | `{ classicalSeed: Uint8Array; mlKemSeed: Uint8Array }` | 供测试向量固定输出使用的确定性种子 |

</ApiTable>

## 函数清单与失败语义

<ApiTable label="gmkitx/hybrid 公开函数" min-width="72rem">

| 函数 | 参数摘要 | 返回值 | 失败与异常触发条件 |
|:--|:--|:--|:--|
| `sm2MlKem768Keygen(seed?)` | 可选确定性种子（32B + 64B） | `ByteKeyPair`（1249B / 2432B） | 标量越界 `[1, n-1]` 或种子长度错误时抛错 |
| `sm2MlKem768Encapsulate(publicKey, seed?)` | 1249B 混合公钥 | `KemEncapsulation`（1153B / 32B） | SM2 公钥不在曲线上、非 `0x04` 开头或长度非法时抛错 |
| `sm2MlKem768Decapsulate(secretKey, ciphertext)` | 2432B 私钥 + 1153B 密文 | 32B 混合共享密钥 `Uint8Array` | 临时 SM2 点不在曲线上或长度不符时抛错 |
| `x25519MlKem768Keygen(seed?)` | 可选确定性种子（32B + 64B） | `ByteKeyPair`（1216B / 2432B） | 种子长度错误时抛错 |
| `x25519MlKem768Encapsulate(publicKey, seed?)` | 1216B 混合公钥 | `KemEncapsulation`（1120B / 32B） | 对端 X25519 为低阶点或长度非法时抛错 |
| `x25519MlKem768Decapsulate(secretKey, ciphertext)` | 2432B 私钥 + 1120B 密文 | 32B 混合共享密钥 `Uint8Array` | 临时 X25519 为低阶点或长度非法时抛错 |
| `hybridSeal(recipientPublicKey, plaintext, options?)` | 混合公钥 + 明文字节 + 可选套件与 `aad` | `GMH1` 二进制信封 `Uint8Array` | 公钥长度与所选套件不匹配或类型错误时抛错 |
| `hybridOpen(recipientSecretKey, envelope, aad?)` | 2432B 混合私钥 + `GMH1` 信封 + 可选 `aad` | 解密后原始明文 `Uint8Array` | 魔数/套件未知、KEM 密文或 `aad` 被篡改导致认证失败时抛错 |
| `hybridSealAsync` / `hybridOpenAsync` | 同 `hybridSeal` / `hybridOpen` | `Promise<Uint8Array>` | 浏览器优先委托 `WebCrypto`；篡改或格式错误时 reject |

</ApiTable>

## 实测调用样例

<!-- code-sample id="api-ts-hybrid-01" steps="生成国密加后量子混合密钥对|执行 GMH1 混合信封加密与解密往返断言|篡改信封头部或关联数据触发认证失败断言" -->
```ts
<!-- @include: ../../../examples/node/public-api-manual.mjs#ts-hybrid-example -->
```
