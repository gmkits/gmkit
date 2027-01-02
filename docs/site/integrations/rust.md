---
title: Rust 对接指南
description: 使用固定 RustCrypto crate 版本对照 GMKit 的 SM3、SM4 和确定性结果。
icon: code
order: 7
category: [集成示例, Rust]
tag: [Rust, RustCrypto, SM3, SM4]
---

# Rust 对接指南

本页使用 RustCrypto `sm3 = 0.5.0`、`sm4 = 0.6.0`，最低 Rust 版本由这些 crate 决定。仓库 fixture 提交 `Cargo.lock` 并真实编译；旧文档中的 `sm3 0.10`、`sm4 0.5` API 已不作为当前基线。

## Rust 工作区与两种 Wasm 产物

仓库的 `packages/rust` 工作区包含 `gmkit`（SM2/SM3/SM4/ZUC 与混合封装）、`gmkit-sm9`、`gmkit-asn1`、`gmkit-message`（`GB/T 35275-2026` 与 `GB/T 47471-2026` 国标消息）以及两类桥接/Wasm 适配器，可作为本地路径依赖，使用方法见 [Rust 库说明](https://github.com/gmkits/gmkit/tree/main/packages/rust)。当前尚未发布到 crates.io。Rust 版本独立实现密码运算，运行时不依赖 JVM 或 Bouncy Castle。

Java 标准包采用 BC 原语和 GMKit 协议。跨语言对接时，Java 字符串入口按 UTF-8 编码，Java `*ForId(byte[])` 与 Rust `&[u8]` 入口则直接按原始字节处理身份。KEM 默认传输裸点，DER 需要显式转换，详情见 [SM9 手册](/manual/java/sm9.html#密钥封装)。两类 Wasm 产物的职责边界不同：轻量 `gmkit-sm9-wasm` 仅提供公开 KEM 密文点与 DER 编解码；通用 `gmkit-ffi` 配合 `gmkit.mjs` 提供一次性国密原语及单签名人/单接收者写入范围的国标消息接口（多签名或复杂会话请使用 Rust 或 Java 原生模块）。

## 依赖与验证

```toml
[dependencies]
hex-literal = "0.4.1"
sm3 = "0.5.0"
sm4 = "0.6.0"
```

```bash
cd docs/site/examples/rust
cargo test --locked
```

<!-- code-sample id="integrations-rust-01" steps="SM3 摘要|SM3 向量断言|准备 SM4 单分组向量|SM4 单分组加密|SM4 向量断言" -->
```rust
use hex_literal::hex;
use sm3::{Digest, Sm3};
use sm4::cipher::{BlockCipherEncrypt, KeyInit};
use sm4::Sm4;

// 1. SM3 摘要：计算标准输入 abc 的摘要。
let digest = Sm3::digest(b"abc");

// 2. SM3 向量断言：结果必须等于公开固定值。
assert_eq!(digest[..], hex!("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"));

// 3. 准备 SM4 单分组向量：固定 16 字节 key 和 plaintext。
let cipher = Sm4::new(&hex!("0123456789abcdeffedcba9876543210").into());
let mut ciphertext = hex!("0123456789abcdeffedcba9876543210").into();

// 4. SM4 单分组加密：原地把 plaintext 分组改写为 ciphertext。
cipher.encrypt_block(&mut ciphertext);

// 5. SM4 向量断言：单分组密文必须等于公开固定值。
assert_eq!(ciphertext[..], hex!("681edf34d206965e86b3e94f536e4246"));
```

`sm4` crate 提供分组原语，不自动替你设计 CBC/GCM、填充或密文封装。业务应选成熟 mode/AEAD crate，并为完整协议做互操作测试。

## SM2 选型

Rust 国密生态存在 `libsm`、其他 SM2 crate 及 OpenSSL/GmSSL 绑定，不同项目的维护状态和数据格式差异明显。本仓库当前不对某个 Rust SM2 库做发布级兼容承诺，因此本页不放未经 CI 编译的大段 SM2 样例。

选择后必须冻结：公私钥编码、C1 布局、密文排列、签名 raw/DER、userId、输入编码，并验证双向加解密与验签。FFI 绑定还需核对 native 库版本、错误码和内存所有权。

## 工程约束

- 提交 `Cargo.lock`，CI 使用 `cargo test --locked`。
- 不在业务层手写 padding、MAC 或 ASN.1。
- 对 secret 类型启用可用的 `zeroize` feature，但要理解这不能清除所有复制和日志。
- 升级 RustCrypto 主次版本时按 breaking change 处理并重新编译示例。
