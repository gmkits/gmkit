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

## 随机源与可移植性

原生构建始终使用系统随机源。裸 WebAssembly 核心不链接 getrandom、wasm-bindgen 或 js-sys。宿主适配层须在实例初始化时通过 `install_host_random` 注册一次密码学安全的随机字节提供者，并报告实际写入长度。缺失、失败、短写和重复注册均返回错误。此接口仅在裸 Wasm 目标编译，当前未提供 JS 绑定。

```sh
cargo check --manifest-path packages/rust/Cargo.toml --locked -p gmkit-sm9 --target wasm32-unknown-unknown
```

SM9 核心对自己持有的私钥字节、KDF 分块和交换确认中间摘要使用 `Zeroizing`。在密钥派生、签名、封装和交换中，承载秘密标量、私钥点与配对结果的受保护局部变量会在退出作用域时覆盖为相应的公开单位元。此措施只能覆盖这些变量自身的存储。依赖 `sm9_core 0.5.1` 的标量乘法与幂运算仍涉及依赖输入的控制流，其中的域元素与群元素也可能产生不可控副本。不要将本构建标为恒定时间或完整栈擦除实现。要求此类保证的环境应在采用前完成底层实现替换与独立审核。
