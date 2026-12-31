# GMKit — 国密、256 位现代密码与后量子混合加密多语言工具库

GMKit 是面向 Java 与 TypeScript/JavaScript 的多语言密码工具库仓库。项目在覆盖国密标准算法（`SM2`、`SM3`、`SM4`、`ZUC`、`SM9`）的基础上，针对 256 位素数域椭圆曲线数学风险与量子计算迁移需求，原生提供 **256 位现代认证加密（AEAD）**、**SHA-3 / SHAKE / HKDF / Argon2id 密钥派生** 以及 **NIST FIPS 203/204 后量子与经典+格密码双保险混合加密**，并通过共享向量库 [`vectors/interop.json`](vectors/interop.json) 保证 Java 与 TypeScript 字节级互通。

当前 Java 候选版本为 `0.11.0`，TypeScript 保持 `0.10.3`。新增的 `aead`、`kdf`、`pqc`、`hybrid` 模块直接采用 **`1.0` Bytes-First（原始字节优先）稳定 API 契约**；`0.x` 历史国密兼容入口在 `1.0.0` 切分前继续可用。详细演进计划见 [`docs/specs/plans/2026-12-31-v1.0-roadmap.md`](docs/specs/plans/2026-12-31-v1.0-roadmap.md) 与 [`docs/API_STABILITY.md`](docs/API_STABILITY.md)。

## 仓库拓扑

```text
gmkit/
├── packages/
│   ├── ts/             # npm: gmkitx（零运行时依赖；Node 24+ 与 WebCrypto 原生优先，支持多子路径导出）
│   ├── java/           # Maven: cn.gmkit:gmkit（Java 8+）与 cn.gmkit:gmkit-sm9（JNI / FFM / 纯 Java）
│   └── rust/           # SM9 核心与五平台 JNI / FFM 动态库
├── apps/
│   └── gmkit-studio/   # Vue 3 + Vite 本地交互式密码工作台
├── docs/
│   ├── site/           # VuePress 文档站点与 CI 实测代码片段
│   ├── specs/plans/    # 1.0.0 架构与破坏性演进路线图规范
│   └── API_STABILITY.md
└── vectors/            # Java ↔ TypeScript 的 70 组共享向量及单独的 SM9 向量
```

## 算法与模块矩阵

| 类别 | 算法 / 协议 | Java (`cn.gmkit`) | TypeScript (`gmkitx`) | 关键说明 |
|:--|:--|:--|:--|:--|
| 国密公钥与标识 | `SM2` / `SM9` | `cn.gmkit.sm2` / `gmkit-sm9` | `gmkitx/gm`（仅 SM2） | SM2 固定 256 位 `sm2p256v1`；SM9 独立包提供标识签名、IBE、KEM、密钥交换与 PEM |
| 国密杂凑与对称 | `SM3` / `SM4` / `ZUC` | `cn.gmkit.{sm3,sm4,zuc}` | `gmkitx/gm` | SM3 摘要与 HMAC；SM4-GCM/CCM/CBC 等；ZUC-128 / EEA3 / EIA3 |
| 256 位现代 AEAD | `AES-256-GCM` / `ChaCha20-Poly1305` / `XChaCha20-Poly1305` | `cn.gmkit.aead` | `gmkitx/aead` | 弥补 SM4 无 256 位密钥限制；支持合并 `seal/open` 与分离标签 |
| 现代杂凑与 KDF | `SHA-2` / `SHA-3` / `SHAKE` / `HKDF` / `PBKDF2` / `Argon2id` | `cn.gmkit.{hash,kdf}` | `gmkitx/kdf`、`sha` | `HKDF` 与 `PBKDF2` 同时支持 `SM3`、`SHA-2`、`SHA3-256`；`Argon2id` v0x13 |
| 后量子与现代协商 | `ML-KEM-768/1024` / `ML-DSA-65/87` / `X25519` | `cn.gmkit.pqc` | `gmkitx/pqc` | NIST FIPS 203 格密钥封装、FIPS 204 格数字签名、RFC 7748 密钥协商 |
| 抗 ECC 风险混合加密 | `SM2-MLKEM768` / `X25519-MLKEM768` + `GMH1` 信封 | `cn.gmkit.hybrid` | `gmkitx/hybrid` | 经典 ECDH + 格密码 KEM 双保险组合，头部与 KEM 密文强绑定防降级 |

### 宿主原生加速策略

- **TypeScript (`gmkitx`)**：运行时自动识别宿主能力——在 Node.js（18~24+）优先调用原生 `node:crypto`（含 OpenSSL 3 `SM3-HKDF`、`AES-GCM`、`ChaCha20-Poly1305`、`SHA-3`/`SHAKE`、`X25519` 以及 Node 24+ / OpenSSL 3.5 原生 `ML-KEM`、`ML-DSA`、`Argon2id`）；在浏览器与 Edge Worker 的 `*Async` 接口优先调用 `WebCrypto`（`crypto.subtle`）；宿主未提供的算法自动无缝回退至内联的纯 TypeScript 实现。
- **Java (`cn.gmkit:gmkit` & `cn.gmkit:gmkit-sm9`)**：采用标准 `Multi-Release JAR`（根类保持 Java 8 `major=52` 兼容，底层依赖 `bcprov-jdk18on:1.87`）——主包在 JDK 8 走 JCA `AES-GCM`/`SHA-2`，在 JDK 9+ 启用 `module-info.class` 与 JCA `SHA3-*`，在 JDK 11+ 启用 JCA `ChaCha20-Poly1305`/`X25519`，在 JDK 25+ 直接启用 JCA 原生 `ML-KEM`/`ML-DSA`/`HKDF`。
- **Java SM9** 由独立的 `cn.gmkit:gmkit-sm9` 提供。每个平台内置一个 Rust 动态库，供 JDK 8–21 的 JNI 或 JDK 22+ 授权后的 FFM 使用。JDK 22+ 默认未启用原生访问时可使用纯 Java 后端。`SM9.capabilityLevel()` 返回 `2` 时可使用新接口，旧版密文兼容范围见 [SM9 手册](docs/site/manual/java/sm9.md)。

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
