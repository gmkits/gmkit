# GMKit Message

独立的 Rust 消息模块，使用 GMKit 的 SM2、SM3、SM4、SM9。对应 GB/T 35275—2026 和 GB/T 47471—2026。依赖方向是 `gmkit-message → gmkit + gmkit-asn1`。本地示例如下。

```rust
use gmkit_message::{Family, digest, verified_digest};
let der = digest(Family::Sm9, b"abc", false)?;
assert_eq!(verified_digest(Family::Sm9, &der, None)?, b"abc");
# Ok::<(), gmkit_message::Error>(())
```

```rust
use gmkit::sm2::PrivateKey;
use gmkit_message::{Family, identity, envelope::{Recipient, Receiver, seal_auth, open_auth}};
let key = PrivateKey::generate()?;
let public = key.public_key();
// 测试使用空 Name 和序列号 1。应用应从已校验证书提取。
let identifier = &identity::sm2(b"\x30\0", 1)?;
let bob = Recipient::Sm2 { identifier, public: &public };
let der = seal_auth(Family::Sm2, &[bob], b"hello")?;
let opened = open_auth(&der, Receiver::Sm2 { identifier, private: &key })?;
assert_eq!(opened.as_slice(), b"hello");
# Ok::<(), gmkit_message::Error>(())
```

| 消息 | 接口 | 当前范围 |
|---|---|---|
| Data | `data / read_data` | 原始字节，区分空值与缺省 |
| DigestedData | `digest / verified_digest` | 附载或分离，SM3 摘要不验证来源 |
| SignedData | `signed::sign / verify` | 各方完整标识和可信公钥，单签或同协议多签，支持分离内容和签名属性 |
| EnvelopedData | `envelope::seal / open` | SM4-CBC，SM2 或 SM9 IBE 支持多接收者，SM9 KEM 限单接收者 |
| AuthEnvelopedData | `seal_auth / open_auth` 及 `_with` | 默认 SM4-GCM、12 字节 nonce、16 字节标签、无属性。可显式选择 CCM、标签长度和属性 |
| SignedAndEnvelopedData | `signed::sign_and_seal / open_signed` | v1 绑定明文。SM9 另有 v2，绑定接收者集合与加密内容信息，先验签再解密 |
| EncryptedData | `envelope::encrypt / decrypt`，`encrypt_sm9 / decrypt_sm9` | 外部 SM4 密钥加 CBC，或 SM9 的 XOR 和标准 SM3 认证 |
| KeyAgreementInfo | `agreement::AgreementInfo` | 只交换公开字段。使用底层会话完成计算和密钥确认 |

### 调用约定

- `ContentInfo::parse` 只检查通用容器。`inspect` 检查支持的消息结构、算法和版本。`read_content` 暴露尚未验证的内容，处理业务前使用相应验签、鉴别解密或摘要检查接口。凭据与吊销材料由应用验证，内嵌证书和标识不能自动建立信任。
- `signed::verify_with_policy` 在所有预期签名都通过后调用应用的信任策略，区分 `InvalidSignature`、`Untrusted` 和 `Trusted`。调用方只应接受 `Trusted`。结构或参数错误仍返回 `Err`。策略应依赖外部信任锚，核实签名人、公钥归属、用途、有效期及吊销状态。
- `signed::with_materials` 为签名与签封附加或替换两个可选的 IMPLICIT 字段。传入完整的 `[0]` 证书或参数集合与 `[1]` 吊销集合，传入 `None` 清除相应字段。这些材料不在签名覆盖范围内。可由 `SignedData` 和 `SignedEnvelopeInfo` 读取。
- 签名属性开启时生成 CMS messageDigest 属性，按完整 DER SET OF 签名，线上换为隐式标签。authAttrs 同样按完整 DER SET OF 作 AAD。已有外部签名或 AAD 属性时，应用需校验所需的业务含义。未附属性时签原始内容值。
- SM2 证书定位符与参与 ZA 的用户 ID 分离。`Sm2` 将空 ID 映射到 `1234567812345678`，`Sm2Exact` 保留零长度或任意二进制 ID。SM9 使用完整 GM/T 0090 Identifier 传输，取 identityData 原字节参与密码操作。解析标识不判断有效期是否覆盖当前时刻。
- 仅将 KEM 密文点作为 SM9KeyBlob1 写入消息。含明文密钥的 SM9KeyPackage 保留在本地。普通 CBC 信封与外部对称密钥 CBC 消息没有独立认证，新接入优先使用鉴别数字信封。
- 支持的高层操作以 Data 为内层内容。签名、签封所带证书、公开参数和吊销集合按未受信任字段读取。现阶段不自动构造信任链、查询吊销状态或解释任意自定义属性。外层 DER 长度上限 16 MiB + 4096 字节，最多 24 层嵌套、32768 个节点、每个容器最多 256 个子项。
- 默认严格 DER。仅 `parse_ber` 显式兼容 Data、DigestedData 的不定长 SEQUENCE 与显式 `[0]` 容器。保留规范原始值，拒绝尾随数据。签名和信封不通过 BER 归一化路径。
- 协议 OID 采用 GB/T 33560—2026 附录 A 的分配。SM4-GCM、CCM 分别为 `1.2.156.10197.1.104.10`、`1.2.156.10197.1.104.11`，SM9 KEM 为 `1.2.156.10197.1.302.4`。不能用同号的其他库常量替代。OID、设备标识与 ABI 类型码分别管理。
