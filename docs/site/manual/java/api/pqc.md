---
title: Java 后量子密码与 X25519 API
description: 说明 cn.gmkit.pqc 包的 MlKem、MlKemVariant、MlDsa、MlDsaVariant、X25519、ByteKeyPair 与 KemEncapsulation 全部公共成员。
pageInfo: false
contributors: false
editLink: false
icon: shield
order: 11
category:
  - API 说明书
  - Java
tag:
  - Java
  - PQC
  - ML-KEM
  - ML-DSA
---

# Java 后量子密码与 X25519 API

本页覆盖 `cn.gmkit.pqc` 包中的 `ByteKeyPair`、`KemEncapsulation`、`X25519`、`MlKemVariant`、`MlKem`、`MlDsaVariant` 与 `MlDsa`。所有密钥与密文/签名采用 FIPS 203、FIPS 204 与 RFC 7748 原始 `byte[]` 编码（私钥默认输出标准展开格式），与 TypeScript `gmkitx/pqc` 直接字节级互通。

## 值对象与 `X25519`

<ApiTable label="ByteKeyPair、KemEncapsulation 与 X25519 公共成员" min-width="70rem">

| 类型 | 常量 / 构造器 | 方法 | 返回与安全边界 |
|:--|:--|:--|:--|
| `ByteKeyPair` | `ByteKeyPair(byte[] publicKey, byte[] secretKey)` | `byte[] publicKey()`<br>`byte[] secretKey()` | 构造器要求非空数组并防御性拷贝；getter 返回新副本 |
| `KemEncapsulation` | `KemEncapsulation(byte[] ciphertext, byte[] sharedSecret)` | `byte[] ciphertext()`<br>`byte[] sharedSecret()` | 保存 KEM 封装密文与 32 字节共享密钥副本 |
| `X25519` | `KEY_LENGTH = 32` | `ByteKeyPair keygen()`<br>`ByteKeyPair keygen(byte[] seed)`<br>`byte[] publicFromPrivate(byte[] secretKey)`<br>`byte[] sharedSecret(byte[] secretKey, byte[] peerPublicKey)` | 长度非 32B 或对端为低阶点（共享密钥全零）时抛 `GmkitException` |

</ApiTable>

## `MlKemVariant`、`MlKem`、`MlDsaVariant` 与 `MlDsa`

<ApiTable label="NIST FIPS 203 ML-KEM 与 FIPS 204 ML-DSA 公共成员" min-width="72rem">

| 类型 | 枚举值 / 常量 | 方法签名 | 返回与失败语义 |
|:--|:--|:--|:--|
| `MlKemVariant` | `ML_KEM_768`<br>`ML_KEM_1024` | `int publicKeyLength()`<br>`int secretKeyLength()`<br>`int ciphertextLength()`<br>`int sharedSecretLength()`<br>`int seedLength()` | `768`：`1184 / 2400 / 1088 / 32 / 64`<br>`1024`：`1568 / 3168 / 1568 / 32 / 64` |
| `MlKem` | `ENCAPSULATE_SEED_LENGTH = 32` | `ByteKeyPair keygen(MlKemVariant variant)`<br>`ByteKeyPair keygen(MlKemVariant variant, byte[] seed)`<br>`KemEncapsulation encapsulate(MlKemVariant variant, byte[] publicKey)`<br>`KemEncapsulation encapsulate(MlKemVariant variant, byte[] publicKey, byte[] seed)`<br>`byte[] decapsulate(MlKemVariant variant, byte[] secretKey, byte[] ciphertext)` | 长度错误或公钥系数违反 FIPS 203 模数检查时抛 `GmkitException` |
| `MlDsaVariant` | `ML_DSA_65`<br>`ML_DSA_87` | `int publicKeyLength()`<br>`int secretKeyLength()`<br>`int signatureLength()`<br>`int seedLength()` | `65`：`1952 / 4032 / 3309 / 32`<br>`87`：`2592 / 4896 / 4627 / 32` |
| `MlDsa` | `MAX_CONTEXT_LENGTH = 255` | `ByteKeyPair keygen(MlDsaVariant variant)`<br>`ByteKeyPair keygen(MlDsaVariant variant, byte[] seed)`<br>`byte[] sign(MlDsaVariant variant, byte[] secretKey, byte[] message)`<br>`byte[] sign(MlDsaVariant variant, byte[] secretKey, byte[] message, byte[] context, boolean deterministic)`<br>`boolean verify(MlDsaVariant variant, byte[] publicKey, byte[] message, byte[] signature)`<br>`boolean verify(MlDsaVariant variant, byte[] publicKey, byte[] message, byte[] signature, byte[] context)` | `sign` 默认采用随机化对冲模式；`verify` 在签名损坏或上下文不一致时返回 `false`，公钥长度或 `context > 255B` 时抛 `GmkitException` |

</ApiTable>

## 实测调用样例

<!-- code-sample id="api-java-pqc-01" steps="执行 ML-KEM-768 封装解封装往返断言|执行 ML-DSA-65 签名与验签成功断言|篡改上下文或传入全零低阶点触发验签失败与异常拒绝断言" -->
```java
<!-- @include: ../../../../../packages/java/gmkit/src/test/java/cn/gmkit/PublicApiManualExamplesTest.java#java-pqc-example -->
```
