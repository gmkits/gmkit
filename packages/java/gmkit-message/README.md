# GMKit Message

Java 8 及以上版本可使用 `cn.gmkit.message` 包收发 GB/T 35275—2026 SM2 消息与 GB/T 47471—2026 SM9 消息。模块依赖同一源码版本的 `gmkit`、`gmkit-sm9` 和 BC Java。构建模块并执行测试可在 `packages/java` 下运行以下命令。

```sh
mvn -o -pl gmkit-message -am test
```

离线构建需预先缓存 Maven 依赖。Java 消息模块和 Rust 模块共享 [OID 与示例](../../../vectors/messages/README.md)。

## 入口与支持范围

| 消息类型 | 创建 | 读取或验证 |
|---|---|---|
| Data | `GmMessage.data` | `content` |
| DigestedData | `GmMessage.digested` | `verifyDigest` |
| SignedData | `Signer.sign`、`Signatures.sign` | `Verifier.verify`、`Signatures.verifyAll`、`Signatures.verifyWithPolicy` |
| EnvelopedData | `Envelopes.seal` | `Envelopes.open` |
| AuthEnvelopedData | `Envelopes.authenticate` | `Envelopes.openAuthenticated` |
| EncryptedData | `Envelopes.encrypt`、`encryptSm9` | `Envelopes.decrypt`、`decryptSm9` |
| SignedAndEnvelopedData | `Envelopes.signAndSeal`、`signAndSealAll` | `Envelopes.openSigned`、`openSignedAll` |
| KeyAgreementInfo | `AgreementInfo.sm2`、`sm9` | `AgreementInfo.from` |

每个构造入口返回 `GmMessage`，通过 `encoded()` 获取规范 DER。接收方用 `GmMessage.parse(bytes)` 解析完整 ContentInfo。解析阶段检查结构和算法约定，信任链、吊销状态、用途与有效期仍由应用验证。消息体不能省略。签名、摘要允许分离内容，传入空字节数组代表真实的零长度数据，`null` 代表缺省。高层解密只接受内嵌密文、不带共享信息的 Data。对嵌套内容、分离密文和共享信息，可用 `EncryptedContentInfo.from(message)` 读取后按业务协议处理。

显式兼容入口 `parseBer` 仅供 Data 和 DigestedData 使用，允许 SEQUENCE 和显式 [0] 的不定长容器。禁止通过该入口重编码带签名或鉴别码的消息。单条 DER 消息上限为 16 MiB 加 4096 字节，最多 32768 个节点，每个容器最多 256 个直接子项，嵌套深度上限为 24。外部提供的大文件应在读入内存前限制大小。

## 附带身份的签名

以下代码假定 `certificateDer` 已经由应用验证，`publicKeyHex` 与证书匹配，`privateKeyHex` 是相应签名私钥。证书标识用于选择签名者，SM2 的 ZA 用户 ID 由业务协议单独约定。

```java
MessageIdentity id = MessageIdentity.fromCertificate(certificateDer);
Signer sender = Signer.sm2(id, privateKeyHex, SM2.DEFAULT_USER_ID);
byte[] wire = sender.sign(content, true, true).encoded();
Verifier receiver = Verifier.sm2(id, publicKeyHex, SM2.DEFAULT_USER_ID);
boolean accepted = receiver.verify(GmMessage.parse(wire), content);
```

这里启用分离内容和签名属性。关闭分离内容时，验签的第二个参数应传 `null`。启用签名属性后，会写入 SM3 摘要属性，并签署通用 SET 标签的 DER 编码。多签名验证使用 `Signatures.verifyAll(message, detached, first, second)`，要求预期签名者和消息中的签名者集合完全一致。

- `Signer.sm2` 和 `Verifier.sm2` 沿用空字符串映射到标准默认 ID 的规则。
- `sm2Exact` 对原始字节逐字节计算 ZA，空数组代表显式空 ID。
- `MessageIdentity.sm9(identityData, "20260507123456Z")` 创建含 UTC 起始时间的标识。可选扩展字段通过 `MessageIdentity.parse(Profile.SM9, identifierDer)` 保留。SM9 运算使用 `identityData()` 返回的原始字节，线上完整标识通过 `encoded()` 传输。

## 签名人和信任材料

SignedData 与 SignedAndEnvelopedData 都可用 `Signatures.signerIdentities(message)` 读取按 DER 顺序排列的只读签名人列表。凭据集合 `Signatures.credentials(message)` 和吊销集合 `Signatures.revocations(message)` 分别返回带 `[0] IMPLICIT`、`[1] IMPLICIT` 标签的完整 DER 副本，字段缺省时返回 `null`。

`Signatures.withMaterials(message, credentials, revocations)` 返回新消息，保留原有签名及签名覆盖的内容。两个参数分别替换对应字段，传 `null` 删除该字段。集合须按 DER 排序，至少包含一项，每项均须为非空 SEQUENCE。附带材料可以被替换，应用应独立验证其来源、与预期签名人的关联、有效期及吊销状态。

对上面的分离签名，应用可以提供 `Predicate<GmMessage> trustPolicy`。验签使用调用方提供的预期公钥，凭据集合不会自动成为信任锚。

```java
Signatures.VerificationResult result = Signatures.verifyWithPolicy(
        GmMessage.parse(wire), content, trustPolicy, receiver);
```

签名无效或签名人集合不匹配时，返回 `INVALID_SIGNATURE`，跳过策略。全部签名通过后只调用一次策略，拒绝时返回 `UNTRUSTED`，接受时返回 `TRUSTED`。策略抛出的异常由调用方处理。`verifyWithPolicy` 仅适用于 SignedData。签封由应用在 `openSigned` 或 `openSignedAll` 验签解密成功后、使用明文前完成信任判断。

## SM9 鉴别信封

以下示例中 `master` 是可信加密主公钥，`userKey` 是绑定到接收者原始标识的 SM9 解密私钥。调用方负责管理、关闭这两个对象。

```java
MessageIdentity recipient = MessageIdentity.parse(Profile.SM9, identifierDer);
Recipient target = Recipient.kem(recipient, master);
GmMessage sealed = Envelopes.authenticate(SM4CipherMode.GCM, null, plaintext, target);
RecipientKey key = RecipientKey.sm9(recipient, userKey);
byte[] recovered = Envelopes.openAuthenticated(GmMessage.parse(sealed.encoded()), key);
```

- 鉴别信封默认接收 SM4-GCM、16 字节标签和缺省属性。需要 CCM、不同的标签长度或鉴别属性时，应使用带期望参数的重载，由应用独立提供预期值。写入使用 12 字节 nonce 和 16 字节标签。
- KEM 限单接收者，传输仅包含 SM9KeyBlob1。多个接收者应使用 `Recipient.sm9` 或同属 SM2 协议的 `Recipient.sm2`，每人分别封装同一把随机生成的内容密钥。SM9 公钥加密采用 XOR 与标准 SM3 认证。
- 普通数字信封、签封以及对称 EncryptedData 采用 SM4-CBC 和 PKCS#7。普通 CBC 不提供内容鉴别，应用需在解密前独立验证真实性。签封版本必须由调用方选择，版本 1 签署明文，SM9 版本 2 签署接收者集合与加密内容信息的 DER 拼接。
- 密钥协商消息只传送公开参数，由外层 SM2 或 SM9 会话处理密钥派生和确认。SM9 的 `hid` 默认值为 3，按 DER 规则省略。

## SM9 二进制标识与用户私钥 PEM

原始标识可含零字节和非 UTF-8 字节。加密与签名主密钥都提供 `extractKeyForId(byte[])`。用户私钥用 `getIdBytes()` 取标识副本，文本入口返回原字符串的 UTF-8 字节，二进制入口不做转码。二进制入口的 `getId()` 返回 `null`。未绑定身份的旧签名私钥两个访问器均返回 `null`。

```java
byte[] id = recipient.identityData();
byte[] pem = userKey.toEncryptedPemForId(password, id);
try (SM9EncKey imported = SM9EncKey.fromEncryptedPemForId(password, pem, id)) {
    byte[] recovered = Envelopes.openAuthenticated(sealed, RecipientKey.sm9(recipient, imported));
}
```

`SM9SignKey` 与 `SM9EncKey` 使用相同的内存接口。文件入口为 `exportEncryptedPrivateKeyInfoPemForId` 和 `importEncryptedPrivateKeyInfoPemForId`。带标识的导出在写入前核对对象绑定的标识，沿用既有加密 PEM 格式。PEM 不保存标识，导入时传入的字节只建立本地关联。`Signer.sm9` 与 `RecipientKey.sm9` 会先核对本地标签（如有），再分别用 `SM9SignKey.matchesIdentity` 与 `SM9EncKey.matchesIdentity` 检查导入的私钥是否与指定标识及内嵌主公钥一致。文件导入时未传标识标签的私钥也要通过该检查，并由 `RecipientKey.sm9` 按核验通过的标识解封 KEM 或 IBE 密钥包。主公钥的可信来源仍由应用确认。

纯 Java 后端直接支持两项身份核验。可选 JNI/FFM 原生后端为导入的签名私钥与解密私钥分别增加了 v2 操作 15 和操作 16。旧版本原生库若未实现这两个操作，创建签名者或接收者密钥会直接报错，请同步升级到 `0.12.0` 原生库或使用默认 Java 后端。
