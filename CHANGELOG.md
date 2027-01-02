# CHANGELOG

## 0.12.0 - 2027-01-02

- **Java 与 Rust 国标消息模块（`gmkit-message`）与二进制身份支持**：
  - 新增 `cn.gmkit:gmkit-message`（纳入 `gmkit-bom` 与 Maven 发布序列，先生成暂存包校验签名与候选哈希后再上传）及 Rust `gmkit-message` 与通用 `gmkit-ffi` / `gmkit.mjs` Wasm 适配器：Java 与 Rust 模块覆盖 `GB/T 35275-2026`（SM2）与 `GB/T 47471-2026`（SM9）八类消息、受限 BER 读取与多签名策略，`gmkit-ffi` Wasm 适配器提供一次性国密原语及单签/单接收者写入范围消息子集，并配套 `GB/T 33560-2026` / `35275-2026` / `47471-2026` 共 48 条 OID 与 DER 对照记录。
  - Java `SM2` 新增 `signExact` / `verifyExact`，`SM2KeyExchangeOptions` 新增 `selfIdBytes` / `peerIdBytes`（允许显式零长度 `byte[0]` 与任意 `< 8192` 字节二进制 ID，同时更正 `GM/T 0009-2023` 第 10 章 16 字节默认用户标识说明）；`gmkit-sm9` 新增二进制身份接口（含 `decryptForId`、`kemDecapsulateForId`）及 `SM9SignKey.matchesIdentity` / `SM9EncKey.matchesIdentity` 双线性配对归属校验，并在 `RecipientKey.sm9` 中支持核验并解封无标签文件导入私钥。
  - 修复 Java `SM4.decryptHex` 与 `ZUC.decryptHexToUtf8` / `decryptBase64ToUtf8` 对零长度空密文 `""` 的对称往返支持，并在 `SM4-CCM` 与消息信封中补充 RFC 3610 `q = 15 - ivLen` 载荷上限校验与 `GmkitException` 异常归一化。
- **TypeScript `gmkitx 0.12.0` 运行时加固与子路径瘦身**：
  - 新增 Node ESM 条件入口并通过 `createRequire` 预注册 `node:crypto`，消除模块导入阶段的随机数调用，使 Node 18.0+ ESM 与 CJS 均可在 `configureRNG('strict')` 下直接启用系统 CSPRNG；保持小程序默认 `'warn'` 兼容策略，将回退池升级为带 256 位持久熵池与 Fast-Key-Erasure 棘轮的 ChaCha20 DRBG，并隔离无 `console.warn` 宿主的日志调用异常。
  - 拆分原生探测层为无依赖基础层、Argon2 层与后量子层，使 `gmkitx/gm`、`gmkitx/hash`、`gmkitx/aead` 与 `gmkitx/kdf` 浏览器分包不再牵连后量子模块体积；补齐聚合命名空间与默认导出对象属性的 `@deprecated` 类型声明提示。
  - 所有 `*Async` 接口在首个 `await` 前同步快照调用方 `Uint8Array` 并在 `finally` 中清零口令/私钥副本；`SM2.prototype.verify` 放宽签名入参为 `BytesLike`；全量改用跨上下文内部槽位字节判定以兼容 `node:vm` 与浏览器 `iframe`；同步 `THIRD_PARTY_NOTICES.md` 锁定依赖版本与署名校验。
- **Rust 与 GMKit Studio 修复**：
  - Rust 工作区显式声明 `rust-version = "1.95"`，补齐 `gmkit`、`gmkit-sm9`、`gmkit-asn1`、`gmkit-message` 全量公开 API Rustdoc（开启 `-D missing_docs` CI 门禁），支持独立打包测试、精确原始身份会话测试与真实跨上下文 `WebAssembly.Module` 校验。
  - GMKit Studio 对齐哈希/密钥工具页签与真实实现（补齐 RFC 2202 `HMAC-MD5`、保持 JSON 原文摘要/HMAC 语义、RSA `JWK <-> PEM` 完整性校验与 OpenSSH 密钥输出），在 `PEM/DER` 中基于 ASN.1 结构拦截私钥与公开标签冲突并全量覆盖敏感字段掩码/复制隔离，将 `web-tree-sitter` 两个 `.wasm` 资源随构建独立分发、按需预检二进制头加载以支持 `cURL` 转换与异常恢复，并按工具分类懒加载收缩首屏脚本体积。

## 0.11.0 - 2027-01-01

- Java 独立包 `gmkit-sm9` 支持密钥封装、双向确认的密钥交换、四种 IBE 方案、压缩点和内存 PEM。保留 `0.10.3` 无选项 IBE 写入格式和长度限制。
- `gmkit-sm9` 标准 JAR 不再内置平台动态库。Java 8+ 默认使用基于 Bouncy Castle 1.87 的 Java 后端，Maven 自动引入 `bcprov-jdk18on`。手动维护类路径的应用需补齐该依赖。Rust 实现独立维护，JNI 和 FFM 供需要原生库的部署选用。
- TypeScript `gmkitx 0.11.0` 原生加速与双端模块对齐：
  - 在 `configureCryptoBackend('auto')` 默认模式下，Node 18~24+ 自动将 `SM3`（一次性与增量 `SM3` / `SM3HashState` / `HMAC-SM3`）、`SM4`（`ECB`/`CBC`/`CTR`/`CFB`/`OFB` 与 `GCM` 密钥流）及 `SHA-2` 委托给 OpenSSL 3 原生 `node:crypto`，浏览器 `*Async` 摘要与 HMAC 委托给 `WebCrypto` `crypto.subtle`；`SM4-GCM` 全平台替换为零拷贝查表加速 `GHASH`；`getCryptoBackendReport()` 新增 `sm3`、`sm4` 与 `sha2` 后端探测字段。
  - 新增 `gmkitx/hash` 子路径与根 `hash` 命名空间（对齐 Java `cn.gmkit.hash`），聚合 `SM3`、`SHA-2`（同步与异步）及 `SHA-3`/`SHAKE`/`HMAC-SHA3` 全部原始字节接口。
  - 新增国密认证混合加密 `sm2Sm4HybridEncrypt`、`sm2Sm4HybridDecrypt`、`sm2Sm4HybridDecryptBytes` 与 `SM2Sm4Hybrid` 类（对齐 Java `cn.gmkit.integration.SM2Sm4Hybrid`），强制要求 `GCM`（固定 16 字节标签）或 `CCM` 模式，在私钥解封前拦截未认证模式降级并在 `finally` 中擦除一次性会话密钥。
  - 新增 `GM/T 0009-2023` §7.2 标准 ASN.1 DER 密文转换函数 `sm2CiphertextToDer` 与 `sm2CiphertextFromDer`，并补齐 `SM2`、`SM3`、`SM4`、`ZUC` 与 `SHA-2` 对称的 `*Bytes` 原始字节入口。

## 0.10.3 - 2026-12-31

### Architecture & Multi-Algorithm Expansion (`1.0` Foundation)

- **`1.0` Bytes-First 多子路径与多子包架构落地**：在保持 `0.10.x` 国密公开 API 调用兼容的前提下，TypeScript `gmkitx` 开放 `gmkitx/gm`、`gmkitx/aead`、`gmkitx/kdf`、`gmkitx/pqc`、`gmkitx/hybrid` 按需分包导入（零运行时依赖）；Java `cn.gmkit:gmkit` 新增 `cn.gmkit.aead`、`cn.gmkit.hash`、`cn.gmkit.kdf`、`cn.gmkit.pqc`、`cn.gmkit.hybrid` 五个子包（保持 Java 8 基线，零新增第三方依赖）。
- **抗 ECC 风险后量子与双保险混合加密（`pqc` / `hybrid`）**：双语言同步交付 NIST FIPS 203 `ML-KEM-768` / `ML-KEM-1024`、NIST FIPS 204 `ML-DSA-65` / `ML-DSA-87`、RFC 7748 `X25519`（强制拒绝全零低阶点），以及经典+格密码双保险混合 KEM（`SM2-MLKEM768`、`X25519-MLKEM768`）和 `GMH1` 自描述混合加密信封（支持 `SM2-MLKEM768-AES256GCM`、`SM2-MLKEM768-SM4GCM`、`X25519-MLKEM768-AES256GCM`、`X25519-MLKEM768-XCHACHA20POLY1305` 四组套件，头部与 KEM 密文强绑定防降级）。
- **256 位现代认证加密（`aead`）**：双语言新增 `AES-GCM`（128/256 位密钥，主推 `AES-256-GCM`）、RFC 8439 `ChaCha20-Poly1305` 与 24 字节扩展 Nonce `XChaCha20-Poly1305`，同时支持合并格式 `seal`/`open` 与分离标签格式 `encrypt`/`decrypt`。
- **现代哈希与密钥派生（`kdf` / `hash`）**：双语言新增 FIPS 202 `SHA3-256/384/512`、`SHAKE128/256`、`HMAC-SHA3`、支持 `SM3`/`SHA-2`/`SHA3-256` 的 RFC 5869 `HKDF` 与 RFC 8018 `PBKDF2`，以及 RFC 9106 `Argon2id`（v0x13 内存硬口令派生）；Java 同步补齐 `cn.gmkit.hash.Sha2` 工具类。
- **宿主原生优先密码后端与 Java `Multi-Release JAR` / JDK 22+ FFM 零警告架构**：
  - TypeScript 新增无 bundler 污染的原生路由适配层（`configureCryptoBackend` / `getCryptoBackendReport`），在 Node 18~24+ 自动委托 `node:crypto`（含 OpenSSL 3 `SM3-HKDF` 及 Node 24+ / OpenSSL 3.5 原生 `ML-KEM`、`ML-DSA`、`Argon2id`），在浏览器 `*Async` 接口自动委托 `WebCrypto` `crypto.subtle`，不支持时无缝回退内置纯 TS 实现。
  - Java `cn.gmkit:gmkit` 升级为 `Multi-Release JAR`（根类保持 Java 8 `major=52`，底层切换至 `bcprov-jdk18on:1.87` 并配置 `-Xlint:-options` 编译零警告）：`META-INF/versions/9` 提供正式 `module-info.class`；`META-INF/versions/11` 委托 JCA 原生 `ChaCha20-Poly1305`（JEP 329，受限 JCA 环境自动回退 BC）；`META-INF/versions/21` 委托具备硬件内联的 JCA `SHA3-*`；`META-INF/versions/25` 直接委托 JDK 25 原生 `javax.crypto.KEM`（`ML-KEM`，JEP 496）、`Signature`（`ML-DSA`，JEP 497，含展开私钥完整性校验）、`javax.crypto.KDF`（`HKDF-SHA2`，JEP 510）与 `HmacSHA3-*`。
  - Java `cn.gmkit:gmkit-sm9` 同步升级为 `Multi-Release JAR`（`versions/{9,22}`）：原生 C 桥接库同时导出平坦 C-ABI（`gmkit_sm9_*`）与 JNI 符号；JDK 8~21 走 JNI，**JDK 22+（JEP 454）自动切换至 Project Panama FFM（`java.lang.foreign`）**，并通过 `Module.isNativeAccessEnabled()` 智能识别模块权限——开启 `--enable-native-access` 时走 FFM 原生高速通道，未传任何 JVM 参数裸跑时自动切入内置零外部依赖纯 Java `SM9` 引擎（与 GmSSL PKCS#8 `PBES2` 加密 PEM、签名及 IBE 密文逐字节互通），实现 **JDK 8~25+ 编译期与运行期双零警告**。
- **跨语言共享向量扩展至 70 组**：在 `vectors/interop.json` 与 Draft 2020-12 Schema 中新增 20 组 `AEAD`、`SHA-3/SHAKE`、`HKDF-SM3/SHA256`、`Argon2id`、`X25519`、`ML-KEM`、`ML-DSA` 与四套 `GMH1` 混合加密信封的双向对账测试。
- **文档体系重构与 `1.0.0` 路线图发布**：清理过期散落文档，发布 `1.0.0` 稳定 API 设计规范与破坏性升级路线图（`docs/specs/plans/2026-12-31-v1.0-roadmap.md` 与 `/guide/v1-roadmap.html`），重写算法选型与安全边界指南，并补齐双语言 9 个新模块 API 说明书及 CI 实测示例。

## 0.10.2 - 2026-12-30

### Security & Critical Fixes

- **Java `SM2Sm4Hybrid` 阻断未认证模式降级与 GCM 标签截断**：加密与解密侧均强制要求 AEAD 模式（`GCM` 固定 16 字节认证标签，或 `CCM`），在执行 SM2 私钥解封前拦截篡改 `mode` 为 `CTR`/`CBC` 等未认证模式的载荷；同时前置校验接收方公钥并在 `finally` 中清零一次性 SM4 会话密钥。
- **Java `gmkit-sm9` 句柄并发安全与公开主密钥防护**：为 `SM9SignMasterKey`、`SM9EncMasterKey`、`SM9SignKey`、`SM9EncKey` 与 `SM9Signature` 引入读写锁保护，消除并发 `close()` 导致的底层重复释放与悬垂指针风险；拦截对 `importPublicMasterKeyPem` 仅公开主密钥调用私钥派生或加密导出的误用。
- **SM9 JNI 原生层（`gmkitsm9.c`）与加载器加固**：全量改用基于 `volatile` 的 `secure_free` 防止编译器优化消除密钥清零；私钥 PEM 导出前先校验口令并在类 Unix/Windows 下收紧文件权限至用户读写（`0600`），检查 `fclose` 刷盘返回值；`SM9NativeBridge` 及时清零口令字节数组；`SM9NativeLoader` 支持引导类加载器回退、流式 SHA-256 校验并在校验或加载失败时立即清理临时目录。
- **Java `SM2Ciphertexts` ASN.1 DER `C1C2C3` 标准序修复**：严格遵循 `GM/T 0009-2023` §7.2 `SM2Cipher ::= SEQUENCE { XCoordinate, YCoordinate, HASH, CipherText }`，消除 `C1C2C3` 原始输入下 `encodeDer` / `decodeDer` 误反转 `C3` 与 `C2` ASN.1 元素顺序的互操作缺陷。
- **TypeScript 输入校验、侧信道防护与编码消歧**：修复 `hexToBytes` 对非 ASCII 字符静默产出零字节的问题；为 `sm2Sign` 私钥模逆 `(1 + d)^-1` 引入随机标量盲化；统一修复双端自动解码（`autoDecodeString` / `ByteEncodings.decodeAuto`）将 `0x` 开头合法 Base64 误判为 Hex 的缺陷；支持 `auto` 验签模式识别 64 字节规范化 DER 签名并拒绝全零 Raw 签名与空 `C2` ASN.1 密文；清零 SM3/SM4 模块级复用工作缓冲区；将无 CSPRNG 受限环境的兼容降级池升级为多源 256 位混洗状态并保留 `RangeError`。
- **依赖与制品合规**：升级 Java `bcprov-jdk15to18` 至 `1.87`，移除 `gmkit` 主包未使用的 `bcpkix`/`bcutil` 依赖并补齐 `Automatic-Module-Name`；修正 Apache-2.0 许可证版权署名并独立打包上游 GmSSL 许可证；拆分 `gmkitx` ESM/CJS TypeScript 类型声明入口（`.d.ts` / `.d.cts`）。
- **GMKit Studio 修复并纳入 CI 门禁**：保留 Base64 摘要大小写、补齐真实 `HMAC-SHA1` 实现、修正 ZUC `EEA3` 多字节 UTF-8 比特长度与 Unicode 代理对转义，并在 CI 中新增独立 `studio` 验证任务。
- **2025 版国密标准文档同步**：更新文档库统计与标准对照表，同步 `GM/T 0031-2025`（安全电子签章，替代废止的 2014 版）、`GM/T 0044.1~4-2025`（SM9，替代废止的 2016 版）、`GM/T 0006-2023`、`GM/T 0028-2024` 与 `GM/Y 5001-2025` 版本依据及实现边界。
- 修复 TypeScript SM4-CTR 与 SM4-GCM 计数器跨 `0xff` 字节进位丢失问题：此前对 `Uint8Array` 执行 `++counter[i] !== 0` 因返回未截断的 `256` 导致高位不进位（影响 CTR 跨字节边界互操作及 GCM 单消息超过 4064 字节后的计数器进位）。新增 OpenSSL 3 交叉核验共享向量与 4112 字节 GCM 进位回归。
- 强化 Java `SM2Signatures.derToRaw` 的规范化 DER 回编等价校验并统一封装 `GmkitException`，同时将 `SM2KeyOps` 非曲线公钥点解码异常统一包装为 `GmkitException`。
- 补齐 RFC 8998 SM4-GCM/CCM、OpenSSL 3 SM4 CTR/CFB/OFB、ETSI/SAGE 128-EIA3 577-bit 非整字节标准向量及双端固定种子畸形输入与差分回归套件。
- 修复 Java SM2 无点前缀密文的格式误判：X 坐标首字节为 `04` 时仍按完整曲线点校验恢复前缀，保留 C1C3C2/C1C2C3 兼容与 C3 完整性校验。新增固定临时标量项目回归，不改公开 API。
- 修复 SM9 主密钥 PEM 导入：兼容 DER 省略标量前导零的规范编码，并拒绝原加密主密钥解析路径误报成功的错误输入。公开 API 和导出格式不变。
- 增加固定标量、错误密码、非法标量、损坏封装与 PRF 省略兼容回归。这些是项目回归样本，不是 SM9 国标向量；native 行为由五平台 Action 验证。

## 0.10.1 - 2026-07-20

### Release correction

- Retried the Java test release after the first `0.10.0` tag was rejected by
  Maven Central authentication; `0.10.0` remains an unpublished failed tag.
- Limited the Central reactor to `gmkit-parent`, `gmkit-bom`, `gmkit`, and
  `gmkit-sm9`; internal `gmkit-benchmarks` is not included in the upload.

## 0.10.0 - 2026-07-19

### Monorepo merge

- Merged the TypeScript and Java stacks into a single polyglot monorepo.
  The TypeScript stack now lives under `packages/ts/`, the Java stack under
  `packages/java/`, the documentation portal under `docs/site/`, demo apps under `apps/`,
  and cross-language vectors under `vectors/`.
- TypeScript npm package name remains `gmkitx`; Java Maven coordinates
  remain `cn.gmkit:gmkit:0.10.0`.
- Kept deprecated TypeScript top-level compatibility aliases such as
  `generateKeyPair`, `sign`, `verify`, `digest`, and `hmac` so existing
  consumers can upgrade safely. New code should use `sm2GenerateKeyPair`,
  `sm2Sign`, `sm2Verify`, `sm3Digest`, `sm3Hmac`, or the algorithm namespaces.
- CI rebuilt into `ci.yml`, `parity.yml`, `sm9-native.yml`, `docs.yml`,
  `publish-ts.yml`, and `publish-java.yml` with monorepo `paths:` filters.
- Release tag pattern updated: TS only accepts `ts-v*`, Java only accepts
  `java-v*`; unprefixed `v*` tags no longer publish either language.
- Added the Vue3 + Vite GMKit Studio application under `apps/gmkit-studio/`.
  Studio is not part of the npm or Maven release artifacts.
- Added `vectors/interop.json` shared cross-language vectors, consumed by
  `packages/ts/test/interop-compliance.test.ts` and
  `cn.gmkit.InteropComplianceTest` (Maven test-resources mount + zero-dep
  classpath loader `cn.gmkit.test.Vectors`).

### Java SM9 packaging and release

- Consolidated the Java SM9 API, JNI bridge, and Linux x86_64/aarch64,
  macOS x86_64/aarch64, and Windows x86_64 runtimes into the single
  `cn.gmkit:gmkit-sm9` dependency. Applications that do not use SM9 continue
  to depend only on `cn.gmkit:gmkit` and do not download native files.
- Removed the unpublished `gmkit-sm9-native-*` modules. `SM9NativeLoader`
  still prefers an explicit `gmkit.sm9.native.path`, then system libraries,
  then the current platform resource from the aggregate JAR.
- Fixed the packaged GmSSL source commit and added license, NOTICE, platform,
  filename, and SHA-256 manifests to the aggregate SM9 artifact.
- Maven Central publishing now audits and deploys only `gmkit-parent`,
  `gmkit-bom`, `gmkit`, and `gmkit-sm9`. The benchmark module is never
  deployed.
- Java release CI builds five native runtimes, assembles one SM9 JAR, and
  consumes that same JAR on all five platforms before Central publishing.
  The packaged-runtime test covers standard UTF-8 SM9 identities including
  Chinese, supplementary-plane emoji, surrounding spaces, and embedded NUL,
  plus Unicode PEM passwords and file paths.
  npm publishing now uses Trusted Publisher with GitHub OIDC.

### Fixed

- Corrected ZUC EEA3/EIA3 to the 3GPP TS 35.221/35.222 IV layouts, key-stream sizing, final MAC word, non-byte-aligned masking, and parameter validation. Added `eea3Encrypt` while retaining the older `eea3` key-stream API.
- Added binary-safe `sm2DecryptBytes`, `sm4DecryptBytes`, and `zucDecryptBytes` APIs so arbitrary plaintext bytes are not forced through UTF-8 decoding.
- Hardened SM2 DER ciphertext parsing, userId ENTL bounds, standard-curve enforcement, signing-scalar validation, key-pair consistency checks, all-zero KDF retry, empty-plaintext rejection, and key-exchange length validation without changing the empty-userId compatibility fallback.
- Added a deterministic SM2 key-exchange vector whose shared key and S1/S2 confirmation tags are consumed by both TypeScript and Java/Bouncy Castle.
- Passed SM9 identities across JNI as standard UTF-8 bytes with an explicit length instead of JNI Modified UTF-8 plus `strlen`; validation now preserves significant surrounding whitespace.
- Passed SM9 PEM passwords and paths as explicit standard UTF-8 bytes, used wide-character file APIs on Windows, rejected embedded NUL, and cleared temporary native password buffers.
- Bounded SM9 DER ciphertext before JNI decryption, queried GmSSL output length before writing the fixed plaintext buffer, and cleared native plaintext after returning it to Java.
- Replaced SM3 chunk accumulation with a true incremental compression state and added fixed HMAC-SM3 verification.
- Added matching TypeScript and Java/Bouncy Castle fixed outputs for SM4 CTR/CFB/OFB/GCM/CCM and runtime validation for unsupported SHA output formats.
- Validated RNG policies and custom RNG output, split Web Crypto requests at the 65536-byte platform limit, and kept the default warning compatibility fallback plus opt-in strict mode.
- Reset reusable SHA-1/256/384/512 instances after `digest()` so implementation behavior now matches the documented streaming contract.
- Made Java and TypeScript parity fail closed on missing, empty, malformed, duplicated, unsupported, or zero-match shared vectors. Java now consumes every SM2/SM3/SM4/ZUC case instead of skipping SM2.
- Rejected malformed and non-canonical Base64 input, including invalid padding and non-zero pad bits, while retaining explicit unpadded decoding compatibility.
- Rejected truncated or excessively nested ASN.1 input in the public XML visualization helper.
- Updated the inlined Noble curve/hash implementation and the Vitest/Vite build chain. The release audit covered the dependency graph available at release time; current workspace and documentation-tooling audit results are reported separately and are not implied by this historical note.
- Added real npm tarball install tests for ESM, CommonJS, browser IIFE, and deprecated compatibility aliases across the supported Node.js release matrix.

- **TS SM4 CK table — GB/T 32907-2016 conformance fix**.
  The `CK[i]` constant generation in `packages/ts/src/crypto/sm4/index.ts` omitted
  the standard's required `×7 mod 256` multiplier, producing wrong round
  keys for every SM4 block encryption. Bug surfaced when the InteropCompliance
  suite was extended to verify Java↔TS bit-for-bit equality, and root-caused
  by verifying BouncyCastle SM4 passes GB/T 32907-2016 §A.1 standard vector
  while TS did not. Fix: `CK[i]` bytes now `((4i+j)*7) & 0xff`.
  TS now produces `681edf34d206965e86b3e94f536e4246` for the official
  standard input. All 6 affected vectors in `vectors/interop.json` regenerated
  from the corrected implementation (3 sm4-ecb-*, 3 sm4-cbc-*); both stacks
  now produce byte-identical output. `cn.gmkit.InteropComplianceTest`
  now consumes the same complete dynamic case set as TypeScript.

### Added

- Added `test/aligned-gm-coverage.test.ts` to align TypeScript SM2, SM3, SM4, and ZUC behavior with the Java-side test口径 where the same algorithms are supported.
- Added Unicode coverage for Chinese text, emoji, mixed Unicode, newlines, tabs, surrounding spaces, symbols, long text, and binary `Uint8Array` payloads.
- Added stricter ZUC project vectors for key stream bytes, key stream words, UTF-8 payload encryption, Base64 ciphertext, binary payloads, EEA3, and EIA3.
- Extended `packages/ts/test/interop-compliance.test.ts` and `vectors/interop.json` with strict SM4 ciphertext assertions and shared ZUC/SM3 project vectors.

### Documentation

- Reworked all existing public documentation pages instead of deleting the
  Go, Python, Rust, Hutool, international-algorithm, performance, and
  maintenance pages. Each page now states its implementation source,
  protocol boundary, version scope, and reproducible verification command.
- Added executable release examples for the built gmkitx package, Web Crypto
  AES-GCM/RSA-OAEP, Go gmsm, Python gmssl, RustCrypto SM3/SM4, and
  Hutool/Bouncy Castle. Added a Java documentation test that compiles the
  current fluent GMKit Java API examples.
- Added documentation link/API audits and wired the checks, external-language
  toolchains, example tests, and VuePress build into the docs workflow.
- Removed unsupported or unverifiable claims from the docs, including a
  non-existent GMKit Java SHA module, stale JavaBean accessors, floating CDN
  versions, unqualified performance numbers, and ordinary SM3/SHA password
  storage advice.
- Corrected the README and VuePress docs support matrix: TypeScript supports SM2, SM3, SM4, ZUC-128, and SHA; it does not support SM9.
- Documented the SM2 public-key, C1C3C2/C1C2C3, ASN.1 DER ciphertext, raw/DER signature, and default userId boundaries.
- Documented SM4 mode, padding, IV/nonce, tag length, and AAD requirements for ECB/CBC/CTR/CFB/OFB/GCM/CCM.
- Documented that ZUC fixed values in this repository are project alignment vectors unless explicitly marked as external standard vectors.
- Added runnable self-test commands for build, type-check, unit tests, and a Node `dist` SM3 example.
- Added npm third-party notices for bundled noble code and package-audit gates for required files, runtime dependency leakage, and public declaration imports.
- Reworked the public documentation into release-oriented architecture,
  support matrix, validation model, security-boundary, compatibility,
  benchmark, distribution, and release pages. Documentation CI now checks
  manifest versions, all TypeScript exports, fixture dependency versions,
  vector structure, links, navigation, and executable ESM/CJS/IIFE examples.

### Fixed

- Replaced stale SM4 interop expectations after the standard CK correction and made the assertions strict across both implementations.
- Covered invalid ZUC key/IV length, invalid hex/base64 ciphertext, invalid EEA3/EIA3 parameters, and tampered SM4 AEAD tag behavior in tests.

### Compatibility

- Deprecated TypeScript top-level compatibility aliases remain available.
  Downstream code should migrate to prefixed functions or algorithm namespaces
  without requiring a flag-day upgrade.
- Empty SM2 `userId` values continue to select `DEFAULT_USER_ID`. RNG defaults
  to warning-and-fallback compatibility in runtimes without CSPRNG; strict
  consumers can opt into `configureRNG('strict')`.
- SM9 remains unsupported in TypeScript; no C, WASM, or native wrapper was added.
- `0.x` remains the public testing line. The project will enter the formal
  stability line at `1.x`; testing status does not permit silent API removal.
