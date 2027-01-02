# GMKit — 国密、256 位现代密码与后量子混合加密多语言工具库

GMKit 提供 Java、TypeScript/JavaScript 和独立的 [Rust 国密库](packages/rust/README.md)。项目在覆盖国密标准算法（`SM2`、`SM3`、`SM4`、`ZUC`、`SM9`）的基础上，针对 256 位素数域椭圆曲线数学风险与量子计算迁移需求，原生提供 **256 位现代认证加密（AEAD）**、**SHA-3 / SHAKE / HKDF / Argon2id 密钥派生** 以及 **NIST FIPS 203/204 后量子与经典+格密码双保险混合加密**，并通过共享向量库 [`vectors/interop.json`](vectors/interop.json) 保证 Java 与 TypeScript 字节级互通。

当前 Java 与 TypeScript（`gmkitx`）最新版本均为 `0.12.0`。新增的 `hash`、`aead`、`kdf`、`pqc`、`hybrid` 模块直接采用 **`1.0` Bytes-First（原始字节优先）稳定 API 契约**；`0.x` 历史国密兼容入口在 `1.0.0` 切分前继续可用。详细演进计划见 [`docs/specs/plans/2026-12-31-v1.0-roadmap.md`](docs/specs/plans/2026-12-31-v1.0-roadmap.md) 与 [`docs/API_STABILITY.md`](docs/API_STABILITY.md)。

## 仓库拓扑

```text
gmkit/
├── packages/
│   ├── ts/             # npm: gmkitx（零运行时依赖；Node 24+ 与 WebCrypto 原生优先，支持多子路径导出）
│   ├── java/           # Java 8+，基础包 gmkit、标识密码包 gmkit-sm9、消息包 gmkit-message
│   └── rust/           # 国密算法库、独立 SM9 库、C ABI、Wasm 和可选 JNI / FFM 桥接
├── apps/
│   └── gmkit-studio/   # Vue 3 + Vite 本地交互式密码工作台
├── docs/
│   ├── site/           # VuePress 文档站点与 CI 实测代码片段
│   ├── specs/plans/    # 1.0.0 架构与破坏性演进路线图规范
│   └── API_STABILITY.md
└── vectors/            # Java ↔ TypeScript 共享向量、SM9 向量及国标消息样例
```

## 算法与模块矩阵

| 类别 | 算法 / 协议 | Java (`cn.gmkit`) | TypeScript (`gmkitx`) | 关键说明 |
|:--|:--|:--|:--|:--|
| 国密公钥与标识 | `SM2` / `SM9` | `cn.gmkit.sm2` / `gmkit-sm9` | `gmkitx/gm`（仅 SM2） | SM2 固定 256 位 `sm2p256v1`；SM9 独立包提供标识签名、IBE、KEM、密钥交换与 PEM |
| 国标消息 | GB/T 35275—2026 与 GB/T 47471—2026 | [gmkit-message](packages/java/gmkit-message/README.md) | [独立 Wasm 加载器](packages/rust/gmkit-ffi/README.md) | [Rust 与 Java](packages/rust/gmkit-message/README.md) 均可处理数据、签名、数字信封、签封、加密、密钥协商信息、摘要及鉴别数字信封 |
| 国密杂凑与对称 | `SM3` / `SM4` / `ZUC` | `cn.gmkit.{sm3,sm4,zuc}` | `gmkitx/gm` | SM3 摘要与 HMAC；SM4-GCM/CCM/CBC 等；ZUC-128 / EEA3 / EIA3 |
| 256 位现代 AEAD | `AES-256-GCM` / `ChaCha20-Poly1305` / `XChaCha20-Poly1305` | `cn.gmkit.aead` | `gmkitx/aead` | 弥补 SM4 无 256 位密钥限制；支持合并 `seal/open` 与分离标签 |
| 现代杂凑与 KDF | `SHA-2` / `SHA-3` / `SHAKE` / `HKDF` / `PBKDF2` / `Argon2id` | `cn.gmkit.{hash,kdf}` | `gmkitx/{hash,kdf}`、`sha` | `HKDF` 与 `PBKDF2` 同时支持 `SM3`、`SHA-2`、`SHA3-256`；`Argon2id` v0x13 |
| 后量子与现代协商 | `ML-KEM-768/1024` / `ML-DSA-65/87` / `X25519` | `cn.gmkit.pqc` | `gmkitx/pqc` | NIST FIPS 203 格密钥封装、FIPS 204 格数字签名、RFC 7748 密钥协商 |
| 抗 ECC 风险混合加密 | `SM2-MLKEM768` / `X25519-MLKEM768` + `GMH1` 信封 | `cn.gmkit.hybrid` | `gmkitx/hybrid` | 经典 ECDH + 格密码 KEM 双保险组合，头部与 KEM 密文强绑定防降级 |

国标消息模块随 Java `0.12.0`（`cn.gmkit:gmkit-message`）与本地 Rust / Wasm 提供；npm `gmkitx 0.12.0` 不内置该模块。两端共享 [48 项 OID 和公开样例](vectors/messages/README.md)。应用应单独校验证书、标识和吊销状态。

### 运行时与依赖

- **TypeScript (`gmkitx`)**：运行时自动识别宿主能力——在 Node.js（18~24+）优先调用原生 `node:crypto`（含 OpenSSL 3 原生 `SM3`、`SM4`、`SHA-2`、`SM3-HKDF`、`AES-GCM`、`ChaCha20-Poly1305`、`SHA-3`/`SHAKE`、`X25519` 以及 Node 24+ / OpenSSL 3.5 原生 `ML-KEM`、`ML-DSA`、`Argon2id`）；在浏览器与 Edge Worker 的 `*Async` 接口优先调用 `WebCrypto`（`crypto.subtle`），且 `SM4-GCM` 全面启用零拷贝查表加速 `GHASH`；宿主未提供的算法自动无缝回退至内联的纯 TypeScript 实现。
- **Java 主包** `cn.gmkit:gmkit` 使用 Java 8 基线和多版本 JAR。主包按 JVM 版本使用可用的 JCA 实现，例如 JDK 11 的 ChaCha20-Poly1305 和 JDK 25 的 ML-KEM、ML-DSA、HKDF。实际性能取决于 Provider、JVM 和硬件。
- **Java SM9** 只需引入 `cn.gmkit:gmkit-sm9`。与主包一样，Maven 会传递引入 `org.bouncycastle:bcprov-jdk18on:1.87`。标准 JAR 不含原生库，默认使用 Java 后端。BC 提供群运算、配对等原语，GMKit 实现 SM9 协议、压缩点与兼容格式。接入和升级请看 [Java SM9 手册](docs/site/manual/java/sm9.md)。
- **Rust** 可在本地直接依赖 [gmkit](packages/rust/gmkit/README.md) 使用 SM2、SM3、SM4、ZUC、SM9 和 SM2 + SM4 混合加密。另提供 [C ABI 与 Wasm](packages/rust/gmkit-ffi/README.md)。当前未发布到 crates.io，Java 标准包不依赖 Rust。

## 常用验证命令

```bash
npm ci
npm run verify          # TypeScript + Java 全量测试、跨语言 parity、打包与历史消费者兼容回归
npm run parity          # 单独运行 Java ↔ TypeScript 70 组共享向量对账
npm run studio:verify   # 构建并校验 GMKit Studio 工作台
npm run docs:verify     # 生成 TypeDoc/Javadoc、校验 API 覆盖、执行文档示例、链接与四视口布局检查
```

## 文档导航

- [快速入门](https://gmkit.cn/guide/)
- [1.0.0 稳定 API 规范与演进路线图](https://gmkit.cn/guide/v1-roadmap.html)
- [TypeScript 包说明](packages/ts/README.md) · [Java 包说明](packages/java/README.md)
- [共享互操作向量说明](vectors/README.md) · [API 稳定性策略](docs/API_STABILITY.md)
- [VuePress 文档门户源码](docs/site/README.md) · [GMKit Studio 工作台](apps/gmkit-studio/README.md)

## 许可证

Apache License 2.0，见 [LICENSE](LICENSE)。`gmkitx` 内联组件的 MIT 许可证声明见 [packages/ts/THIRD_PARTY_NOTICES.md](packages/ts/THIRD_PARTY_NOTICES.md)。
