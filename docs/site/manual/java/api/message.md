---
title: Java 国标消息 API
description: 使用 Java 构造、解析和验证 SM2 与 SM9 国标消息，处理分离签名、数字信封及密钥协商参数。
pageInfo: false
contributors: false
editLink: false
icon: shield
order: 13
category: [API 说明书, Java]
tag: [SM2, SM9, Java]
---

# Java 国标消息 API

`cn.gmkit.message` 处理 GB/T 35275—2026 的 SM2 消息和 GB/T 47471—2026 的 SM9 消息。它把原始字节、身份、算法参数和签名等字段封装成可传输的 ASN.1 ContentInfo。

```xml
<dependency>
  <groupId>cn.gmkit</groupId>
  <artifactId>gmkit-message</artifactId>
  <version>0.12.0</version>
</dependency>
```

`cn.gmkit:gmkit-message:0.12.0` 支持 Java 8+，Maven Central 正式版发布后会自动传递引入同版本的 `cn.gmkit:gmkit`、`cn.gmkit:gmkit-sm9` 与 `bcprov-jdk18on:1.87`（也可通过 `cn.gmkit:gmkit-bom:0.12.0` 统一管理版本）；若在源码分支候选阶段本地试用，先执行 `mvn -f packages/java/pom.xml -DskipTests install` 将同版本构件安装到本地仓库。

## 从一条分离摘要开始

发送方单独传送文件及其摘要消息。接收方解析消息后，将实际收到的文件字节交给 `verifyDigest`。下面的 JUnit 测试展示原文和篡改后的两种结果。

<!-- code-sample id="api-java-message-01" steps="准备原文和分离摘要|解析消息并验证原文的成功断言|篡改原文后验证失败断言" -->
```java
<!-- @include: ../../../../../packages/java/gmkit-message/src/test/java/cn/gmkit/message/GmMessageTest.java#java-message-example -->
```

`GmMessage.digested(profile, content, detached)` 计算 SM3 摘要。`detached` 为 `true` 时，`content()` 返回 `null`，校验时必须提供原文。为 `false` 时，原文已内嵌，使用 `verifyDigest(null)`。零长度数组代表实际存在的空内容。签名消息也遵循这套传参规则。

摘要相同只能说明两份数据相符。如果接收者需要确认发送人，请使用签名消息，并从可信渠道获得验签密钥。

## 选择协议与消息类型

发送方用 `Profile.SM2` 或 `Profile.SM9` 选择协议，通过 `encoded()` 取得 DER。接收方用 `GmMessage.parse(der)` 解析整条消息，先核对 `profile()` 和 `type()` 是否符合业务约定，再调用对应的验证或解密方法。

<ApiTable label="两种协议对应的八类消息" min-width="55rem">

| `MessageType` | 创建消息 | 接收处理 |
|:--|:--|:--|
| `DATA` | `GmMessage.data(profile, content)` | `content()` 读取原始字节 |
| `DIGESTED_DATA` | `GmMessage.digested` | `verifyDigest` 校验摘要 |
| `SIGNED_DATA` | `Signer.sign`、`Signatures.sign` | `Verifier.verify`、`Signatures.verifyAll` |
| `ENVELOPED_DATA` | `Envelopes.seal` | `Envelopes.open` |
| `AUTH_ENVELOPED_DATA` | `Envelopes.authenticate` | `Envelopes.openAuthenticated` |
| `SIGNED_AND_ENVELOPED_DATA` | `Envelopes.signAndSeal`、`signAndSealAll` | `Envelopes.openSigned`、`openSignedAll` |
| `ENCRYPTED_DATA` | `Envelopes.encrypt`、`encryptSm9` | `Envelopes.decrypt`、`decryptSm9` |
| `KEY_AGREEMENT_INFO` | `AgreementInfo.sm2`、`sm9` | `AgreementInfo.from` |

</ApiTable>

`GmMessage.parse` 拒绝尾随字节、未知 OID 和不合规的结构，解析失败抛出 `IllegalArgumentException`。成功解析后仍需验签、检查摘要或完成鉴别解密。

- `GmMessage.MAX_ENCODED_SIZE` 为 16 MiB 加 4096 字节，计入整个消息的编码开销。建议读入内存前就限制输入大小。嵌套深度最多 24，每个容器最多 256 个直接子项，整条消息最多 32768 个节点。
- `GmMessage.parseBer(input)` 仅兼容 Data 和 DigestedData，允许 SEQUENCE 与显式 `[0]` 容器采用不定长编码，输出规范 DER。带签名或鉴别码的消息应保留原始编码并使用 `parse`。

## 区分消息身份与签名 ID

`MessageIdentity.profile()` 表示标识所属的协议。`encoded()` 返回完整标识的 DER。`equals` 和 `hashCode` 同时考虑协议和完整编码，SM9 的有效期和扩展字段也会影响比较。

### SM2 证书标识

用 `MessageIdentity.fromCertificate(certificateDer)` 从证书读取签发者和序列号，也可以用 `MessageIdentity.sm2(issuerNameDer, serial)` 直接构造。应用负责验证证书可信性以及公钥和证书的对应关系。SM2 标识上调用 `identityData()` 会抛出 `IllegalStateException`。

签名双方另行约定计算 ZA 的用户 ID。`Signer.sm2(id, privateKeyHex, userId)` 和 `Verifier.sm2(id, publicKeyHex, userId)` 接受字符串，空字符串使用默认 ID。协议指定二进制 ID 时，使用 `Signer.sm2Exact` 和 `Verifier.sm2Exact`，最后一个参数传入相同的原始字节。空数组表示显式零长度 ID，详见 [SM2 签名](./sm2.html#签名-api)。

### SM9 标识

`MessageIdentity.sm9(rawBytes, "20260507123456Z")` 使用原始标识和 UTC 生效时间。接收已有标识可用 `MessageIdentity.parse(Profile.SM9, identifierDer)` 保留扩展字段。密码运算只使用 `identityData()` 返回的原始字节副本。

`Signer.sm9(id, key)` 核实签名私钥与标识的实际归属，已绑定的标签也必须匹配。`RecipientKey.sm9(id, key)` 同样核实解密私钥与接收者标识的双线性配对归属。旧版原生后端如果缺少私钥归属检查接口，导入 PEM 后创建签名者或接收者密钥会失败。此时可使用默认的纯 Java 后端，或更新配套原生库。`Verifier.sm9(id, master)` 使用可信的签名主公钥。调用方负责保持密钥对象有效并在使用后关闭，详见 [SM9 二进制身份](./sm9.html#二进制身份)。

## 签名与信任判断

单人签名使用 `signer.sign(content, detached, signedAttrs)`，接收方调用 `verifier.verify(message, detachedContent)`。启用 `signedAttrs` 后，签名属性包含原文的 SM3 摘要，签名输入采用通用 SET 标签的 DER 编码。

多人签名使用 `Signatures.sign(content, detached, signedAttrs, first, second)`。`Signatures.verifyAll(message, detachedContent, firstVerifier, secondVerifier)` 要求预期签名者集合完全匹配且所有签名都通过。收到内嵌内容时 `detachedContent` 传 `null`。

对于 SignedData，`Signatures.verifyWithPolicy(message, detachedContent, policy, verifiers)` 返回 `Signatures.VerificationResult`。

- `INVALID_SIGNATURE` 表示签名失败或签名者集合不符，此时跳过策略。
- `UNTRUSTED` 表示全部签名通过，应用的信任策略拒绝该消息。
- `TRUSTED` 表示验签和信任策略都通过。策略只调用一次，策略抛出的异常由调用方处理。

SignedData 与签封均可通过 `Signatures.signerIdentities(message)` 读取按 DER 顺序排列的只读签名者列表。`credentials(message)` 和 `revocations(message)` 分别返回含 `[0] IMPLICIT` 和 `[1] IMPLICIT` 标签的 DER 副本，缺省时返回 `null`。

`Signatures.withMaterials(message, credentials, revocations)` 将替换后的材料放入新消息，传 `null` 可删除对应字段。集合按 DER 排序，至少含一项，每项为非空 SEQUENCE。这些附带材料可以被替换。应用应独立检查证书链、身份关联、用途、有效期及吊销状态。

## 数字信封与加密数据

通过 `Recipient` 指定发送方使用的公钥，通过 `RecipientKey` 指定接收方使用的私钥。多接收者必须使用同一协议。

<ApiTable label="为接收者选择封装方式" min-width="50rem">

| 方案 | 发送方 | 接收方 |
|:--|:--|:--|
| SM2 公钥加密 | `Recipient.sm2(id, publicKeyHex)` | `RecipientKey.sm2(id, privateKeyHex)` |
| SM9 标识加密 | `Recipient.sm9(id, master)` | `RecipientKey.sm9(id, key)` |
| SM9 直接密钥封装 | `Recipient.kem(id, master)` | `RecipientKey.sm9(id, key)` |

</ApiTable>

前两种方案为每个接收者分别封装同一把随机内容密钥。直接 KEM 只允许一个接收者，传输 SM9KeyBlob1。

### 鉴别数字信封

使用 `Envelopes.authenticate(mode, authAttrsDer, data, recipients)`，选择 `SM4CipherMode.GCM` 或 `SM4CipherMode.CCM`。写入时生成 12 字节 nonce 和 16 字节标签。鉴别属性为完整 DER SET OF Attribute，缺省时传 `null`。

接收端的 `openAuthenticated(message, key)` 默认要求 GCM、16 字节标签和无属性。使用其他参数时，调用 `openAuthenticated(message, key, mode, expectedAttrsDer)` 或 `openAuthenticated(message, key, mode, tagLength, expectedAttrsDer)`。`authenticatedAttributes(message)` 可读取消息携带的属性，预期值应从独立的可信配置取得。

### 普通信封与签封

- `Envelopes.seal(data, recipients)` 和 `open(message, key)` 使用 SM4-CBC 与 PKCS#7。CBC 自身不提供内容鉴别，解密前需独立验证真实性。
- 单人签封使用 `signAndSeal(signer, version, signedAttrs, data, recipients)` 和 `openSigned(message, key, verifier, expectedVersion)`。多人签封使用 `signAndSealAll(signers, version, signedAttrs, data, recipients)` 和 `openSignedAll(message, key, expectedVersion, verifiers)`。
- 双方须事先约定版本。版本 1 签署明文，SM9 版本 2 签署接收者集合与加密内容信息的 DER 拼接。应用在验签解密成功后、使用明文前完成信任判断。

### 已有密钥与加密内容字段

如双方已共享 16 字节密钥，可用 `Envelopes.encrypt(profile, key, plaintext)` 和 `decrypt(message, key)` 处理 SM4-CBC 加密数据，同样需要独立的真实性验证。使用 SM9 标识加密时，`encryptSm9(master, id, plaintext)` 和 `decryptSm9(message, key)` 采用 XOR 与 SM3 认证。

高层解密方法要求内嵌密文、无共享信息且内层为 Data。处理其他格式时，`EncryptedContentInfo.from(message)` 可读取以下字段。

- `type()` 为内层消息类型，`algorithm()` 返回加密算法 OID。`iv()` 返回 IV 或 nonce，SM9 XOR 返回 `null`。`tagLength()` 以字节表示鉴别标签长度，无标签时为 0。
- `ciphertext()`、`sharedInfo1()`、`sharedInfo2()` 在字段缺省时返回 `null`。三个字段在 SM2 中依次使用标签 `[0]`、`[1]`、`[2]`，在 SM9 中依次使用 `[2]`、`[0]`、`[1]`。

## 密钥协商信息

`AgreementInfo.from(message)` 只读取公开参数。`point()` 返回临时公钥原始点。密钥派生与确认由外层协商会话完成。

- `AgreementInfo.sm2(point, certificateDer, id)` 写入证书和用户 ID，接收端分别用 `certificate()` 和 `userId()` 读取。`initiator()` 和 `responder()` 返回 `null`，`hid()` 返回 −1。
- `AgreementInfo.sm9(point, a, b, hid)` 携带双方标识，`initiator()` 和 `responder()` 返回发起方和响应方。`hid()` 默认值 3 在 DER 中省略。`certificate()` 和 `userId()` 返回 `null`。

## 核对 OID

消息类型 OID 由 `Profile.oid(MessageType)` 取得。SM2 的前缀为 `1.2.156.10197.6.1.4.2`，SM9 为 `1.2.156.10197.6.1.4.4`。例如 `DIGESTED_DATA` 在两种协议中的末段分别为 10 和 7，`AUTH_ENVELOPED_DATA` 分别为 11 和 8。

`GmOids` 提供算法 OID 字符串。下表用于识别协议字段，各高层入口可用的算法和模式以上文为准。

<ApiTable label="GmOids 算法常量" min-width="45rem">

| 用途 | 常量 |
|:--|:--|
| SM2 | `SM2`、`SM2_SIGNATURE`、`SM2_EXCHANGE`、`SM2_ENCRYPTION`、`SM2_WITH_SM3` |
| SM9 | `SM9`、`SM9_SIGNATURE`、`SM9_EXCHANGE`、`SM9_ENCRYPTION`、`SM9_KEM`、`SM9_WITH_SM3` |
| SM9 组合加密 | `SM9_COMBINED_ENCRYPTION`、`SM9_XOR`、`SM9_SM4_ECB`、`SM9_SM4_CBC`、`SM9_SM4_CFB`、`SM9_SM4_OFB` |
| 摘要与消息认证 | `SM3`、`SM3_256`、`HMAC_SM3` |
| SM4 | `SM4_ECB`、`SM4_CBC`、`SM4_CFB`、`SM4_OFB`、`SM4_MAC`、`SM4_CTR`、`SM4_BC`、`SM4_OFBNLF`、`SM4_XTS`、`SM4_GCM`、`SM4_CCM`、`SM4_EAX` |

</ApiTable>
