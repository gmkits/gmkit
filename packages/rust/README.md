# GMKit Rust 工作区

应用可以直接依赖 [gmkit](gmkit/README.md)。只需要 SM9 时也可以使用 [gmkit-sm9](gmkit-sm9/README.md)。收发 SM2 或 SM9 国标消息时使用 [gmkit-message](gmkit-message/README.md)。这些 crate 可独立测试，运行无需 JVM。当前沿用工作区版本，未发布到 crates.io。

| 目录 | 职责 |
| --- | --- |
| [gmkit](gmkit/README.md) | 按需启用 SM2、SM3、SM4、ZUC、SM9，提供混合加密和设备接口 |
| [gmkit-asn1](gmkit-asn1/src/lib.rs) | 受长度、嵌套和节点数限制的 DER 读写，提供受限 BER 转换 |
| [gmkit-message](gmkit-message/README.md) | GB/T 35275—2026 和 GB/T 47471—2026 各八类消息，独立处理协议、版本、标识、签名和信封 |
| [gmkit-ffi](gmkit-ffi/README.md) | C ABI v1、裸 Wasm、浏览器和 Node 的 JS 加载器，统一管理调用缓冲区 |
| [gmkit-sm9](gmkit-sm9/README.md) | 项目自有的 SM9 协议、数学运算、密钥和编码实现 |
| `gmkit-sm9-ffi/` | 既有的 SM9 C 句柄、JNI 和 FFM 接口 |
| [gmkit-sm9-wasm](gmkit-sm9-wasm/README.md) | 仅处理 SM9 公开 KEM 密文点的轻量 Wasm 转换器 |

`gmkit-ffi` 依赖 `gmkit` 和 `gmkit-message`。后者基于 `gmkit` 和 `gmkit-asn1`，因此只使用算法的应用无需引入消息模块。两个原有适配器分别直接依赖 `gmkit-sm9`。核心 crate 禁止自身使用 unsafe，原始指针留在适配层。Java 标准包使用 BC 和 GMKit 的 Java 实现，保持独立构建和发布。

## 实现来源

通用原语优先复用有独立测试的 Rust 库，减少重复维护曲线算术、分组模式和密钥派生的成本。GMKit 负责跨语言必须一致的协议行为，包括身份字节、编码、参数校验、错误分类和密钥确认。升级依赖时需要同时检查共享向量与实际 Java 对端，避免上游默认值变化影响已存数据。直接依赖见 [gmkit 清单](gmkit/Cargo.toml) 与 [SM9 清单](gmkit-sm9/Cargo.toml)，实际测试版本见 [Cargo.lock](Cargo.lock)。

| 范围 | 工程选择和验证方式 |
| --- | --- |
| SM2 | 通过 [RustCrypto sm2](https://docs.rs/sm2/0.14.0/sm2/) 复用曲线、签名和加密原语。身份、公钥封装、原始密文、DER 和密钥确认对照 [BC 1.87](https://github.com/bcgit/bc-java/blob/r1rv87/core/src/main/java/org/bouncycastle/crypto/agreement/SM2KeyExchange.java) 与 [GmSSL](https://github.com/guanzhi/GmSSL/blob/master/src/sm2_exch.c) |
| SM3 / SM4 | 摘要、HMAC、KDF 和常规分组模式复用 RustCrypto。GCM / CCM 使用 [gmcrypto-core](https://crates.io/crates/gmcrypto-core/1.21.1)，通过 [RFC 8998 附录 A](https://www.rfc-editor.org/rfc/rfc8998.html#appendix-A) 与 BC 1.87 核对 |
| ZUC | 通过 [zuc 0.4.1](https://docs.rs/zuc/0.4.1/zuc/) 封装 ZUC-128 和移动通信接口，按共享向量验证位长、字节序和尾位 |
| SM1 / SM7 | 依据[专用芯片与接口说明](https://www.xzcca.gov.cn/gzdt_74/tzgg/202103/t20210317_196371.html)提供设备密钥接口。需要集成相应厂商 SDK，当前仅验证参数检查和设备错误传递 |

[SM2 身份与签名](gmkit/src/sm2/signature.rs)区分默认身份和精确字节，[密钥交换](gmkit/src/sm2/exchange.rs)通过一次性状态控制双方确认。[SM3 接口](gmkit/src/sm3.rs)分别暴露计数器 KDF、HKDF 与 PBKDF2，后两项调用同名依赖。[SM4 认证加密](gmkit/src/sm4/aead.rs)在调用底层库前检查 nonce、标签与消息长度。`sm4-simd` 只为 `gmcrypto-core` 启用相应实现，实际加速取决于目标平台。

消息层由项目维护 [ASN.1 读写](gmkit-asn1/src/lib.rs)、[OID 映射](gmkit-message/src/oid.rs)、[签名](gmkit-message/src/signed.rs)与[信封](gmkit-message/src/envelope.rs)。独立维护这一层可以对不可信输入统一限制大小、深度和元素数量，并按消息类型检查允许的标识及参数。应用仍需自行建立证书信任和身份绑定。

### SM9

Rust 的 SM9 实现由项目维护。参数与标准向量见 [向量清单](../../vectors/sm9.json)。协议结果与 [Java 实现](../java/README.md) 和 BC 1.87 公开接口交叉验证。SM9 协议和域分层参考 [gmsm](https://pkg.go.dev/github.com/emmansun/gmsm/sm9) 与 [GmSSL 3.2.0](https://github.com/guanzhi/GmSSL/blob/v3.2.0/src/sm9_z256.c)。历史 GmSSL 3.1.1 数据另做回归。Rust 的定长整数与模运算使用 [RustCrypto crypto-bigint](https://github.com/RustCrypto/crypto-bigint)，SM3、SM4、PBKDF2 和 HMAC 也使用 RustCrypto。运行时无需第三方 SM9 实现。

- [域与曲线](gmkit-sm9/src/math/mod.rs)、[双线性对](gmkit-sm9/src/math/pairing.rs)、[协议](gmkit-sm9/src/protocol/mod.rs)和[密钥](gmkit-sm9/src/keys/mod.rs)由本项目实现。这让 Rust、C 和 Wasm 可共用一套编码、密钥生命周期和协议选项，也意味着项目要自行维护这些实现的正确性和安全性。BC 与 GmSSL 用于对照，无需在用户环境中安装。
- 生成元倍乘使用有界的公共预计算表。每个主公钥及由其派生的用户共享该公钥的配对值，独立导入的密钥使用自己的缓存。缓存不保存会话随机数或共享密钥。
- 输入点在导入时检查编码和曲线约束。G2 额外检查子群。私钥点与主密钥标量在受保护的存储中持有，导出 PEM 时才将点转换成字节。
- 核心 crate 禁止 unsafe。受保护的变量退出作用域时通过 `Zeroizing` 覆盖，调用方取得的副本由调用方处理。无法保证编译器或依赖内部产生的副本全部被清除。当前实现未经过独立密码学审计，不承诺端到端常量时间。
- 原生构建使用操作系统随机源。裸 Wasm 使用宿主提供的安全随机源。缺失、失败、短写或大块全零输出会让依赖随机性的操作失败。宿主本身必须可信。

## 验证与性能

工作区最低支持 Rust 1.95。CI 用 1.95.0 在锁定依赖下检查所有本地目标、两个裸 Wasm 适配器，并运行工作区测试。

```sh
rustup toolchain install 1.95.0 --profile minimal --target wasm32-unknown-unknown
cargo +1.95.0 check --locked --workspace --all-targets
cargo +1.95.0 check --locked --target wasm32-unknown-unknown -p gmkit-ffi -p gmkit-sm9-wasm
cargo +1.95.0 test --locked --workspace
```

在本目录使用 Rust 1.101.0、Node 22 和 JDK 25。先安装 wasm32-unknown-unknown 目标并运行 `cargo fetch --locked` 缓存依赖。Java 对照脚本离线编译，需要本机已缓存 Maven 构建依赖和 BC 1.87。浏览器测试使用仓库的 Playwright 和本机 Chromium，测试页面完全由本机提供。

```sh
cargo fmt --all --check
RUSTDOCFLAGS='-D warnings -D missing_docs' cargo doc --locked -p gmkit-asn1 -p gmkit-sm9 -p gmkit -p gmkit-message --no-deps
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo test --locked -p gmkit --no-default-features --features sm2,sm4,zuc --test interop
cargo test --locked -p gmkit-message --no-default-features
mvn -o -B -ntp -f ../java/pom.xml -pl gmkit-message -am compile
cargo test --locked -p gmkit-message --test java -- --ignored
GMKIT_JAVA_CLASSES=../java/gmkit/target/classes bash gmkit/tests/java/run.sh
bash gmkit-ffi/tests/native.sh
cargo build --locked --release --target wasm32-unknown-unknown -p gmkit-ffi -p gmkit-sm9-wasm
node gmkit-sm9-wasm/tests/smoke.mjs
node gmkit-ffi/tests/wasm.mjs
node gmkit-ffi/tests/loader.mjs
node gmkit-ffi/tests/sm4-peer.mjs
node gmkit-ffi/tests/browser.mjs
python3 tests/package.py
```

- [共享向量](../../vectors/interop.json)中有 51 项由 [Rust 清单](gmkit/tests/interop.ids) 逐一检查。Java 双进程测试单独运行，覆盖不同编码的 SM2 签名和密文、双方确认、HKDF、PBKDF2 和 GCM / CCM 混合加密。私钥及协商密钥保留在各自进程内。
- [消息互通测试](gmkit-message/tests/java.rs)单独启动 Java 对端，两端分别生成和接收八类消息。测试用的一次性密钥经进程管道传递，显式空 ID、二进制标识、分离内容、带属性签名、KEM 和两种签封版本均单独验证。OID 和标准附录样例见[共享清单](../../vectors/messages/README.md)。
- [BC 对照测试](gmkit-ffi/tests/sm4-peer.mjs)用 25 组 GCM 和 49 组 CCM 参数核对 Wasm 与 Java，检查解密、篡改拒绝和输出清理。浏览器用 Web Crypto 提供随机数，与原生 Rust 双向交换 SM9 签名和 XOR 密文。
- 在仓库根目录执行 `npm run test:sm9-vectors`、`npm run parity:sm9`、`npm run test:sm9-bc`，可复核 SM9 向量、历史兼容、纯 Java 与 BC 的独立对照。BC 对端需要显式统一编码与交换用的 HID，不能假定所有默认参数均相同。
- 要缩小交付文件，可用 Binaryen 134 执行 `wasm-opt --all-features -Oz --strip-debug --strip-producers target/wasm32-unknown-unknown/release/gmkit_ffi.wasm -o target/gmkit_ffi.min.wasm`。以上四个 `gmkit-ffi/tests/*.mjs` 测试均可传入优化后文件的路径。

### 基准

```sh
cargo bench --locked -p gmkit --bench sm4 --no-default-features --features sm4
cargo bench --locked -p gmkit --bench sm4 --no-default-features --features sm4-simd
cargo bench --locked -p gmkit-sm9 --bench operations
```

Apple M4 Pro 原生构建，12 字节 nonce、16 字节标签、空 AAD，七组采样中位数。下表是单次加密耗时，包含公开 API 的分配成本。不同 CPU、编译器和 Wasm 目标需重新测量。

| 模式和长度 | `sm4` | `sm4-simd` |
| --- | ---: | ---: |
| GCM 32 B | 141.93 µs | 36.32 µs |
| GCM 8192 B | 14378.58 µs | 873.47 µs |
| CCM 32 B | 194.21 µs | 39.39 µs |
| CCM 8192 B | 28545.91 µs | 3605.15 µs |

SM9 性能测试默认在内存中生成一次性测试密钥。设置 `GMKIT_SM9_BENCH_FIXTURES` 可以复用 `interop produce` 生成的测试目录。目录包含未加密的派生密钥，仅使用一次性测试材料。

## 原计划复核与后续工作

| 范围 | 本版已有 | 尚需完成 |
| --- | --- | --- |
| Rust 软件算法 | 覆盖当前 Java 主包中的国密算法和独立 SM9 协议，按字节对齐 | Java 的非国密 AEAD、通用哈希、PQC 与混合 PQC 未迁移。SM1、SM7 仍需 SDK 和设备验收 |
| C 与 Wasm | 一次性 ABI、JS 加载器和真实浏览器互通 | 多步会话、完整 SM9 密钥生命周期和 KEM 封装解封尚未进入通用 ABI。原有 SM9 句柄 ABI 保持独立 |
| M4 / M5 | 已有裸 Wasm、压缩后回归和 Chromium 实测 | `gmkitx/sm9` 正式子路径、TypeDoc 搜索、密钥对象序列化与销毁、单份 npm 候选包的 Node 18/20/22/24 ESM / CJS 与浏览器验收仍是独立工作 |
| 发布准备 | `tests/package.py` 在离线环境打包并用独立应用消费四个解包后的 crate | 当前 `publish = false`。发布前核实包名、版本和许可证，按依赖关系先发布 `gmkit-sm9`、`gmkit-asn1`，再发布 `gmkit`，最后发布 `gmkit-message`。通用 C ABI 本轮实机仅覆盖 macOS arm64，Linux、Windows 等仍需对应产物和实机验证 |
| 标准和安全 | 保留历史向量来源、严格区分原始 KEM 点与含秘密的密钥包 | `GM/T 0044.1~5-2025` 版本替代关系已核实，第 5 部分（参数定义）全量参数及新增说明的逐项核对按里程碑持续推进。互通验证不提供认证或独立审计结论，常量时间与临时副本清理仍需专项评估 |

在仓库根目录运行 `node scripts/generate-sm9-notices.mjs --suite-stdout` 可生成通用原生库与 Wasm 的第三方说明。原有 Java SM9 许可证清单由 `--check` 单独核对。
