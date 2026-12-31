# GMKit SM9

从仓库根目录验证 Rust 工作区。

```sh
cargo fmt --manifest-path packages/rust/Cargo.toml --all --check
cargo clippy --manifest-path packages/rust/Cargo.toml --workspace --all-targets --locked -- -D warnings
cargo test --manifest-path packages/rust/Cargo.toml --workspace --locked
```

`gmkit-sm9` 不负责文件操作、原生库加载或外部句柄。调用方传入身份的原始字节，不做编码猜测或空白修剪。
SM9 群运算和配对采用 `sm9_core`，SM3、SM4、PBKDF2 与 HMAC 采用 RustCrypto。
核心 crate 禁止 unsafe。此限制不覆盖依赖的内部实现，也不表示所有运算均已通过恒定时间或独立安全审计。
长期私钥以可擦除字节数组持有。调用方取得的副本由调用方负责清零，第三方库算术产生的临时值不在此保证内。
