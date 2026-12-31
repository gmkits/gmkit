---
title: Java 抗 ECC 风险混合加密 API
description: 说明 cn.gmkit.hybrid 包的 HybridKem、HybridKemSuite、HybridSeal 与 HybridSealSuite 全部公共成员及 GMH1 信封约定。
pageInfo: false
contributors: false
editLink: false
icon: shield
order: 12
category:
  - API 说明书
  - Java
tag:
  - Java
  - 混合加密
  - GMH1
---

# Java 抗 ECC 风险混合加密 API

本页覆盖 `cn.gmkit.hybrid` 包中的 `HybridKemSuite`、`HybridKem`、`HybridSealSuite` 与 `HybridSeal`。该包全部采用原始 `byte[]` 二进制编码，提供跨语言互通的经典+后量子双保险混合加密协议（与 TypeScript `gmkitx/hybrid` 字节级兼容），区别于仅限 Java 内存值对象的历史类 `cn.gmkit.integration.SM2Sm4Hybrid`。

默认套件：`HybridSeal.seal(recipientPublicKey, plaintext)` 默认采用 `HybridSealSuite.SM2_MLKEM768_AES256GCM`（`0x01`）；开启失败或篡改时统一抛出 `GmkitException`，绝不返回未验证明文。

## `HybridKemSuite` 与 `HybridKem`

<ApiTable label="cn.gmkit.hybrid 混合 KEM 公共成员" min-width="70rem">

| 类型 | 枚举值 | 方法签名 | 返回与安全边界 |
|:--|:--|:--|:--|
| `HybridKemSuite` | `SM2_MLKEM768`<br>`X25519_MLKEM768` | `int publicKeyLength()`<br>`int secretKeyLength()`<br>`int ciphertextLength()`<br>`int sharedSecretLength()` | `SM2_MLKEM768`：`1249 / 2432 / 1153 / 32`<br>`X25519_MLKEM768`：`1216 / 2432 / 1120 / 32` |
| `HybridKem` | — | `ByteKeyPair keygen(HybridKemSuite suite)`<br>`ByteKeyPair keygen(HybridKemSuite suite, byte[] classicalSeed, byte[] mlKemSeed)`<br>`KemEncapsulation encapsulate(HybridKemSuite suite, byte[] publicKey)`<br>`KemEncapsulation encapsulate(HybridKemSuite suite, byte[] publicKey, byte[] classicalSeed, byte[] mlKemSeed)`<br>`byte[] decapsulate(HybridKemSuite suite, byte[] secretKey, byte[] ciphertext)` | 强制校验 `sm2p256v1` 非压缩曲线点合法性与 `X25519` 非全零输出，转录绑定临时公钥与接收方静态公钥 |

</ApiTable>

## `HybridSealSuite` 与 `HybridSeal`

<ApiTable label="cn.gmkit.hybrid GMH1 混合加密信封公共成员" min-width="72rem">

| 类型 | 枚举值 | 方法签名 | 返回与失败语义 |
|:--|:--|:--|:--|
| `HybridSealSuite` | `SM2_MLKEM768_AES256GCM`<br>`SM2_MLKEM768_SM4GCM`<br>`X25519_MLKEM768_AES256GCM`<br>`X25519_MLKEM768_XCHACHA20POLY1305` | `byte suiteId()`<br>`String wireName()`<br>`HybridKemSuite kemSuite()`<br>`HkdfHash kdfHash()`<br>`int nonceLength()`<br>`int aeadKeyLength()`<br>`static HybridSealSuite fromSuiteId(byte id)`<br>`static HybridSealSuite fromWireName(String wireName)` | 编号依次为 `0x01..0x04`；未知编号或名称抛 `GmkitException` |
| `HybridSeal` | — | `byte[] seal(byte[] recipientPublicKey, byte[] plaintext)`<br>`byte[] seal(HybridSealSuite suite, byte[] recipientPublicKey, byte[] plaintext, byte[] aad)`<br>`byte[] open(byte[] recipientSecretKey, byte[] envelope)`<br>`byte[] open(byte[] recipientSecretKey, byte[] envelope, byte[] aad)` | 输出与解析 `GMH1` 信封；任何针对魔数、套件号、KEM 密文或 `aad` 的篡改均抛 `GmkitException` |

</ApiTable>

## 实测调用样例

<!-- code-sample id="api-java-pqc-hybrid-01" steps="生成 SM2 加 ML-KEM-768 混合密钥对|执行 GMH1 混合信封封装与开启往返断言|篡改信封字节触发认证失败异常拒绝断言" -->
```java
<!-- @include: ../../../../../packages/java/gmkit/src/test/java/cn/gmkit/PublicApiManualExamplesTest.java#java-pqc-hybrid-example -->
```
