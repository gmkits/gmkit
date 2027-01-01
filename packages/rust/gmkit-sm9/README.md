# gmkit-sm9

Rust 应用可直接使用这个库完成 SM9 签名、验签、身份加密（IBE）、密钥封装（KEM）和密钥交换（KEX）。运行时无需 JVM 或外部动态库。

当前版本尚未发布到 crates.io。在应用的 `Cargo.toml` 中添加本地依赖，并按实际目录调整路径。

```toml
[dependencies]
gmkit-sm9 = { path = "../gmkit/packages/rust/gmkit-sm9" }
```

## 用接收方身份封装一把密钥

这个示例在一个进程内演示密钥生成中心、发送方和接收方的操作。实际部署时，主私钥留在密钥生成中心，接收方通过安全渠道取得自己的私钥，发送方使用经过认证的主公钥。身份按原始字节处理，双方需要约定相同的编码和密钥长度。

```rust
use gmkit_sm9::{EncMaster, Result};

fn main() -> Result<()> {
    let id = b"bob@example.org";
    let authority = EncMaster::generate()?;
    let recipient = authority.extract(id)?;
    let public_pem = authority.to_public_pem()?;

    let sender = EncMaster::from_public_pem(&public_pem)?;
    let sealed = sender.encapsulate(id, 32, false)?;
    // 只发送 ciphertext。false 表示使用未压缩的原始点。
    let received = recipient.decapsulate(id, &sealed.ciphertext, 32)?;
    assert!(received == sealed.secret);
    Ok(())
}
```

若对端要求 DER，发送前用 `kem_to_der` 包装原始点，接收后用 `kem_from_der` 还原。注意 `KemEncapsulation::to_package_der` 会把秘密密钥一起编码，只适用于受保护的本地存储。

## 其他入口

| 用途 | 公开接口 |
| --- | --- |
| 签名与验签 | `SignMaster` 签发用户私钥，`SignContext` 分段接收消息，调用 `sign` 或 `verify` 后上下文被消耗 |
| 身份加密 | `EncMaster::encrypt` 和 `EncUser::decrypt` 配合 `EncryptOptions`、`DecryptOptions` 使用 |
| 双向确认的密钥交换 | 创建 `KexSession` 时启用确认，双方交换公开点并调用 `receive`，各自通过 `confirm` 校验对方的确认值后再调用 `key` |

当前实现不承诺所有运算均为常量时间，也无法保证清除编译器和依赖内部产生的全部临时副本。示例使用原生平台的系统随机源。裸 Wasm 目标需要宿主提供随机源，目前尚未提供完整的 JavaScript 接口。
