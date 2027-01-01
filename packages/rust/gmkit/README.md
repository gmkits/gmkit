# GMKit Rust

在 Rust 进程内使用 SM2、SM3、SM4、SM9、ZUC 和 SM2 + SM4 混合加密。无需 JVM、JNI、外部密码动态库或构建脚本下载。当前提供本地源码依赖，尚未发布到 crates.io。

## 在应用中接入

假设应用目录和 gmkit 仓库同级，在应用的 `Cargo.toml` 中加入以下依赖。

```toml
[dependencies]
gmkit = { path = "../gmkit/packages/rust/gmkit" }
```

下面的示例演示接收方生成 SM2 密钥、发送方封装一条带认证的消息以及接收方验证附加数据。实际应用需要从可信渠道取得接收方公钥。

```rust
# #[cfg(all(feature = "sm2", feature = "sm4"))]
# fn main() -> gmkit::Result<()> {
use gmkit::{hybrid, sm2::PrivateKey};

let recipient = PrivateKey::generate()?;
let aad = b"record-42";
let envelope = hybrid::seal(&recipient.public_key(), b"hello", aad)?;
let clear = hybrid::open(&recipient, &envelope, aad)?;
assert_eq!(clear.as_slice(), b"hello");
assert!(hybrid::open(&recipient, &envelope, b"other").is_err());
# Ok(())
# }
# #[cfg(not(all(feature = "sm2", feature = "sm4")))]
# fn main() {}
```

`hybrid::seal` 为每条消息生成一把 SM4 密钥和 12 字节随机 nonce，使用 SM4-GCM 和 16 字节标签。`seal_with` 也支持 CCM。传输 `encrypted_key`、`ciphertext`、`nonce`、`tag`、`mode` 五个字段，双方独立约定 AAD 和允许的模式。应用自行规定字段的外层编码。

## 按需编译

默认开启表中所有软件算法和 `sm4-simd`。例如只需要摘要时可用 `default-features = false, features = ["sm3"]`。仅使用 SM9 也可以直接依赖同一工作区的 `gmkit-sm9`。

| Cargo feature | Rust 入口与范围 |
| --- | --- |
| `sm2` | `sm2::{PrivateKey, PublicKey}`、密钥生成及导入导出、签验、ZA 和消息摘要、加解密、`exchange::Exchange` 密钥交换。自动启用 SM3 |
| `sm3` | `sm3::digest`、流式 `Hasher`、HMAC 和校验、计数器 KDF、HKDF 一次派生及分步提取和扩展、PBKDF2-HMAC-SM3 |
| `sm4` | `sm4::{encrypt, decrypt, Options}`，ECB / CBC / CTR / CFB128 / OFB / GCM / CCM |
| `sm4-simd` | 启用 SM4 以及 gmcrypto-core 的位切片 SIMD 后端。可用指令取决于编译目标和 CPU |
| `zuc` | `zuc::{encrypt, decrypt, keystream, keystream_words}` 和 `Radio`，支持 ZUC-128、128-EEA3 和 128-EIA3 |
| `sm9` | `gmkit::sm9` 直接导出项目的 SM9 主密钥、身份私钥、签验、IBE、KEM、双方确认的交换和 PEM 接口 |
| `sm2` 和 `sm4` | `hybrid::{seal, seal_with, open}` 与 Java `SM2Sm4Hybrid` 交换字段 |

`device::{DeviceKey, crypt_block}` 是 SM1、SM7 的设备对接接口。调用方用厂商 SDK 实现绑定密钥句柄的单块操作。当前没有捆绑厂商 SDK，无软件回退，也没有实机验证。

## 与 Java 约定的字节格式

- SM2 接受原始身份字节，空身份采用 `1234567812345678`。私钥为 32 字节大端数，支持未加密 PKCS#8。公钥支持 SEC1 压缩或非压缩形式、SPKI。签名格式显式选择 64 字节 `r || s` 或 DER，常规签名包含 ZA。预摘要和不带 ZA 的接口仅供协议明确约定时使用。
- SM2 新密文默认 `C1C3C2`，可选 `C1C2C3`。DER 转换用 `ciphertext_to_der` 和 `ciphertext_from_der`。交换双方要预先约定同一密钥长度，Java 的 `keyBits = 256` 对应 Rust 的 `key_length_bytes = 32`。仅约定 8 的整数倍位数，确认值本身不协商长度。优先使用 `respond`、`initiate`、`confirm` 完成双方确认。
- SM4 新协议建议使用 `Options::gcm` 或 `Options::ccm`，同一密钥下 nonce 必须唯一。Rust 与 Java 分开传递密文和标签。GCM 的 nonce 和标签均为 12 至 16 字节。CCM 的 nonce 为 7 至 13 字节，标签为 4 至 16 的偶数字节。其余五种模式不认证消息。兼容默认值为 ECB 加 PKCS#7，零填充会丢失末尾的零字节。
- SM3 的 HKDF 输出为 1 至 8160 字节。PBKDF2 的盐至少 8 字节，迭代次数 1000 至 100000000，输出 1 至 1024 字节。这些是互通边界，应用还需限制外部输入的计算成本。
- ZUC 的 COUNT、BEARER、方向和位长按 3GPP 接口传递。`Radio::eea3` 输出按 32 位字对齐的密钥流，`eea3_encrypt` 按请求位数异或，末尾未用位清零。单次最大 16 MiB。
- SM9 默认以原始点字节传输 KEM 密文。DER 转换使用 `kem_to_der` 和 `kem_from_der`。`KemEncapsulation::to_package_der` 包含秘密，不能用作公开密文。两种 CBC 格式都使用 `EnType = 2`，必须事先选定 IV 规则。

## 运行边界

原生使用系统随机源。直接使用裸 Wasm 核心时，按所选模块分别注册 `gmkit::install_host_random` 和 `gmkit::sm9::install_host_random`。工作区的 `gmkit-ffi` 已负责注册。每次调用都需要可信的同步安全随机源。

私钥、派生结果和部分临时值使用可清零的容器。调用方负责管理自己持有的明文、原始密钥和导出副本。当前没有独立密码学审计，不承诺整个调用链恒定时间或清除依赖内部的所有副本。
