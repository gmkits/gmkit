# GmKit SM9 Rust 工作区

Rust 应用只依赖 [gmkit-sm9](gmkit-sm9/README.md)。它可以单独打包和测试，不依赖 Java、JNI 或 WebAssembly 适配层。当前工作区禁止发布，版本号沿用项目候选版本。

| 目录 | 职责 |
| --- | --- |
| `gmkit-sm9/src/lib.rs` | 公开 Rust API、错误类型和长度上限 |
| `gmkit-sm9/src/math/` | SM9 参数、基域与标量域、扩域、G1/G2 和 R-ate 配对 |
| `gmkit-sm9/src/codec/` | 点编码、DER 和原始 KEM 密文的显式转换 |
| `gmkit-sm9/src/keys/` | 主密钥、用户密钥、身份派生及内存 PEM |
| `gmkit-sm9/src/protocol/` | 签名、IBE、KEM、带确认的密钥交换 |
| `gmkit-sm9/src/primitives/` | 随机源、敏感值生命周期、SM4 分组与填充 |
| `gmkit-sm9-ffi/` | C ABI、Java JNI 和 FFM，负责句柄、文件与外部缓冲区 |
| [gmkit-sm9-wasm](gmkit-sm9-wasm/README.md) | 裸 Wasm 适配器，当前只导出公开 KEM 点与 DER 转换 |

两个适配器各自依赖同一 Rust 库，彼此没有依赖。身份参数按原始字节处理。Rust API 不暴露具体数学类型，Java 和 Wasm 不共享指针或会话句柄。Java 标准包使用 BC 的原语和 GMKit 的协议实现，不需要 Rust 工具链或动态库。

## 实现依据和边界

Rust 的 SM9 实现由项目维护。参数与标准向量见 [向量清单](../../vectors/sm9.json)。协议结果与 [Java 实现](../java/README.md) 和 BC 1.87 公开接口交叉验证。SM9 协议和域分层参考 [gmsm](https://pkg.go.dev/github.com/emmansun/gmsm/sm9) 与 [GmSSL 3.2.0](https://github.com/guanzhi/GmSSL/blob/v3.2.0/src/sm9_z256.c)。历史 GmSSL 3.1.1 数据另做回归。Rust 的定长整数与模运算使用 [RustCrypto crypto-bigint](https://github.com/RustCrypto/crypto-bigint)，SM3、SM4、PBKDF2 和 HMAC 也使用 RustCrypto。运行时无需第三方 SM9 实现。

- 生成元倍乘使用有界的公共预计算表。每个主公钥及由其派生的用户共享该公钥的配对值，独立导入的密钥使用自己的缓存。缓存不保存会话随机数或共享密钥。
- 输入点在导入时检查编码和曲线约束。G2 额外检查子群。私钥点与主密钥标量在受保护的存储中持有，导出 PEM 时才将点转换成字节。
- 核心 crate 禁止 unsafe。受保护的变量退出作用域时通过 `Zeroizing` 覆盖，调用方取得的副本由调用方处理。无法保证编译器或依赖内部产生的副本全部被清除。当前实现未经过独立密码学审计，不承诺端到端常量时间。
- 原生构建使用操作系统随机源。裸 Wasm 核心不链接 getrandom、wasm-bindgen 或 js-sys。将来对接需要随机数的协议时，宿主适配层必须通过 `install_host_random` 注册一次安全随机源并报告写入长度。缺失、失败、短写和重复注册均报错。

## 在本目录验证

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo package --locked -p gmkit-sm9
cargo bench --locked -p gmkit-sm9 --bench operations
cargo build --locked --release -p gmkit-sm9-wasm --target wasm32-unknown-unknown
node gmkit-sm9-wasm/tests/smoke.mjs
```

性能测试预热后取七组耗时中位数，默认在内存中生成测试套件。设置 `GMKIT_SM9_BENCH_FIXTURES` 可以复用 `interop produce` 生成的测试目录。只使用一次性测试密钥，目录含未加密的派生密钥。

在仓库根目录运行 `npm run test:sm9-bc` 验证与本地 Bouncy Castle 1.87 的签名、KEM、IBE 和交换互通。可用 `SM9_BC_JAR` 指定 JAR。两端显式处理封装差异，测试不需要把 BC 引入 Rust 运行时。
