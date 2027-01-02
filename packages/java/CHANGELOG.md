# CHANGELOG

## 0.12.0 - 2027-01-02

- 新增 `cn.gmkit:gmkit-message` 制品并纳入 `cn.gmkit:gmkit-bom`，支持 `GB/T 35275-2026`（SM2）与 `GB/T 47471-2026`（SM9）八类 ASN.1 `ContentInfo` 消息的编解码、多方签验、数字信封、签封、密钥协商信息及受限 BER 读取。
- `SM2` 新增 `signExact` / `verifyExact` 二进制签名者 ID 接口；`SM2KeyExchangeOptions` 新增 `selfIdBytes` / `peerIdBytes`（允许显式零长度 `byte[0]` 与任意 `< 8192` 字节原始身份，同时保留字符串入口 `null`/`""` 回退默认 ID 的 `0.x` 兼容语义）。
- `gmkit-sm9` 新增 `*ForId` 二进制身份系列方法，并为 `SM9SignKey` 与 `SM9EncKey` 均提供 `matchesIdentity(byte[])` 数学配对归属核验（覆盖纯 Java 后端与 v2 C ABI `ENC_KEY_MATCHES_ID`）；`RecipientKey.sm9` 强制校验解密私钥与目标身份匹配。
- 修复 `ZUC.decryptHexToUtf8`、`ZUC.decryptBase64ToUtf8` 与 `SM4.decryptHex`（流/AEAD 模式）对空字符串 `""`（0 字节密文）的对称解密支持，继续拒绝 `null` 与纯空白字符串。
- `SM4CipherProcessor` 在 `CCM` 模式下前置校验 RFC 3610 `q = 15 - iv.length` 最大载荷字节数并将底层 `IllegalStateException` 统一封装为 `GmkitException`；`Envelopes` 对 12 字节随机数 `SM4-CCM` 明确限制消息长度不超过 `16,777,215` 字节。

## 0.11.0 - 2027-01-01

- `gmkit-sm9` 新增 `SM9.kemEncapsulate`、`SM9.kemDecapsulate` 与 `SM9.keyExchange`。密钥长度按字节指定，范围为 1–1024。双向确认模式下，双方各自验证对端确认值后才能读取密钥。
- 带选项的 IBE 支持 XOR、SM4-ECB、零 IV CBC 和前置 IV CBC。单次明文上限 16 MiB，默认使用标准 SM3 认证。无选项入口保留 1–255 字节和旧版 HMAC 写入格式，v2 后端同时读取该范围内的标准与旧版未压缩 XOR 密文。
- 新增压缩点、内存 PEM 和 `SM9.capabilityLevel()`。标准 JAR 不再附带动态库。默认 Java 后端支持等级 `2`，JNI 与 FFM 可按需选用。外部 `0.10.3` 原生库仅支持等级 `1`。
- 主包与独立 SM9 包保持 Java 8 基线。`gmkit-sm9` 新增编译及运行时依赖 `org.bouncycastle:bcprov-jdk18on:1.87`，Maven 和 Gradle 自动解析。手动部署时须将 BC 加入类路径。

## 0.10.3 - 2026-12-31

- **新增五大 `1.0` Bytes-First 密码子包（零新增第三方依赖，保持 Java 8 兼容）**：
  - `cn.gmkit.aead`：`AesGcm`（优先调用 JVM JCA `AES/GCM/NoPadding` 硬件指令集，兼容回退 BouncyCastle）、`ChaCha20Poly1305`、`XChaCha20Poly1305`（24 字节随机安全 Nonce）与不可变 `AeadResult`。
  - `cn.gmkit.hash`：`Sha2`（`SHA-256/384/512` 与 `HMAC-SHA2`）和 `Sha3`（`SHA3-256/384/512`、`SHAKE128/256` 与 `HMAC-SHA3`）。
  - `cn.gmkit.kdf`：原生支持 `SM3` / `SHA-2` / `SHA3-256` 的 RFC 5869 `Hkdf`、字节级 RFC 8018 `Pbkdf2` 以及 RFC 9106 `Argon2id`（`v0x13`）与 `Argon2idOptions`。
  - `cn.gmkit.pqc`：NIST FIPS 203 `MlKem`（`ML_KEM_768`、`ML_KEM_1024`）、NIST FIPS 204 `MlDsa`（`ML_DSA_65`、`ML_DSA_87`）、RFC 7748 `X25519`（强制拦截低阶点全零输出）及不可变值对象 `ByteKeyPair`、`KemEncapsulation`。
  - `cn.gmkit.hybrid`：`HybridKem`（`SM2_MLKEM768`、`X25519_MLKEM768`）与跨语言互通的 `GMH1` 混合加密信封 `HybridSeal`（四组套件，与 TypeScript `gmkitx/hybrid` 通过 `vectors/interop.json` 双向字节级验证）。
- **Java `Multi-Release JAR`（`JDK 8 / 9 / 11 / 21 / 22 FFM / 25 JCA PQC`）与全版本零警告适配**：
  - 底层 Bouncy Castle 切换至 `bcprov-jdk18on:1.87`（根字节码保持 Java 8 `major=52` 与 Animal Sniffer `java18` 兼容，自动启用 JDK 9~25 多版本优化），配置 `-Xlint:-options` 消除高版本 JDK 编译警告。
  - `cn.gmkit:gmkit` 内置 `META-INF/versions/{9,11,21,25}`：提供正式 JPMS `module-info.class`，在 JDK 11+ 启用 JCA `ChaCha20-Poly1305`（受限 JCA 自动回退 BC；`X25519` 保持裸 32 字节无 DER 高速路径），在具备硬件内联的 JDK 21+ 启用 JCA `SHA3-*`，并在 JDK 25+ 直接启用 JCA 原生 `ML-KEM`（`javax.crypto.KEM`）、`ML-DSA`（`Signature`，前置展开私钥完整性校验）、`HKDF-SHA2`（`javax.crypto.KDF`）与 `HmacSHA3-*`。
  - `cn.gmkit:gmkit-sm9` 内置 `META-INF/versions/{9,22}` 与零依赖纯 Java `SM9` 回退引擎：原生库同时导出平坦 C-ABI（`gmkit_sm9_*`）与 JNI 符号（双端强制 $G_2$ 素数阶子群校验、主公私钥配对校验与 PBKDF2 迭代上限防护）；JDK 8~21 走 JNI，JDK 22+ 在获授 `--enable-native-access` 时切换至 **Project Panama FFM（`java.lang.foreign`）**，未加参数裸跑时通过 `Module.isNativeAccessEnabled()` 无警告自动切入纯 Java `SM9` 引擎（与 GmSSL PKCS#8 `PBES2` 加密 PEM、DER 签名及 IBE 密文双向互通），消除 JDK 22/24/25 的 `WARNING: A restricted method...` 控制台告警。
- **清理过期文档**：移除 `packages/java/docs/github-actions.md` 与 `packages/java/docs/performance.md` 过期独立说明，统一归入主站点与 `1.0.0` 演进规范。

## 0.10.2 - 2026-12-30

- **混合加密 `SM2Sm4Hybrid` 强制 AEAD 认证模式**：加密与解密侧均要求 `GCM`（固定 16 字节认证标签）或 `CCM`，在 SM2 私钥解封前拒绝篡改 `mode` 为 `CTR`/`CBC` 等未认证模式的载荷及截断标签；前置校验接收方公钥并在 `finally` 中清零一次性 SM4 会话密钥。
- **`gmkit-sm9` 句柄并发防护、公开主密钥保护与 JNI/加载器加固**：为全部 SM9 `AutoCloseable` 句柄引入读写锁，阻止并发 `close()` 导致的重复释放与悬垂指针；拦截对仅公开主密钥调用私钥派生或加密导出；`gmkitsm9.c` 全面改用 `volatile` `secure_free` 清零敏感结构、收紧导出私钥 PEM 文件权限（`0600`）并检查 `fclose`；`SM9NativeLoader` 支持流式 SHA-256 校验并在失败时即时清理临时文件。
- **修复 `SM2Ciphertexts` ASN.1 DER `C1C2C3` 编码顺序**：统一按 `GM/T 0009-2023` §7.2 `SEQUENCE { XCoordinate, YCoordinate, HASH, CipherText }` 编解码。
- **编码与签名校验修复**：修复 `ByteEncodings.decodeAuto` 对 `0x` 开头合法 Base64 字符串的 Hex 误判；`SM2Signatures` 拒绝全零 Raw 签名，并在 `AUTO` 模式下支持识别 64 字节规范化 DER 签名；`BcProviders.registerIfNeeded(null)` 统一抛出 `GmkitException`。
- **依赖与制品元数据治理**：升级 `bcprov-jdk15to18` 至 `1.87`，移除 `gmkit` 主包未使用的 `bcpkix`/`bcutil` 依赖，为主包与 `gmkit-sm9` 补齐 `Automatic-Module-Name`，更新 Apache-2.0 版权署名并独立打包上游 GmSSL 许可证。
- 强化 `SM2Signatures.derToRaw` 规范化 DER 校验（拒绝非 `SEQUENCE` 标签、BER 非最小长度及整数冗余前导零）并统一抛出 `GmkitException`；将 `SM2KeyOps` 非曲线公钥点解码异常统一封装为 `GmkitException`。
- 修复无 `04` 点前缀的 SM2 密文在 X 坐标首字节恰为 `04` 时偶发解密失败的问题；两个排列模式都有确定性回归及篡改拒绝断言。
- SM9 签名/加密主密钥导入改用受检查的 JNI 解析路径，修复固定 GmSSL 版本要求 DER 标量恰为 32 字节导致的导出后无法重新导入问题，以及加密主密钥解析失败时误返回成功的问题；保留 GmSSL PEM/PBES2 导出格式和 PRF 省略时的 SM3 兼容行为。

## 0.10.1 - 2026-07-20

### Fixed

- Prepared a retry release after Maven Central rejected the unpublished
  `0.10.0` upload with HTTP 401.
- Excluded the internal benchmark module from the Central publishing reactor.

## 0.10.0 - 2026-07-19

### Added

- Added the `cn.gmkit.zuc.ZUC` and `cn.gmkit.zuc.ZUCUtil` ZUC-128 APIs for key stream generation, encryption/decryption, Base64/hex helpers, EEA3, and EIA3-compatible MAC output.
- Added Java ZUC tests for project key stream vectors, Unicode payloads, empty payloads, binary payloads, Base64 ciphertext, EEA3/EIA3, utility facade delegation, and invalid inputs.
- Strengthened SM2 tests with compressed public keys, both `C1C3C2` and `C1C2C3`, raw/DER signatures, wrong userId checks, Chinese text, emoji, mixed Unicode, newlines, tabs, spaces, and long text.
- Strengthened SM3 tests with fixed project vectors for empty, ASCII, Chinese, emoji, mixed Unicode, newlines/tabs, spaces, symbols, and long text.
- Strengthened SM4 tests with fixed CTR/CFB/OFB/GCM/CCM outputs shared with TypeScript, plus Unicode payloads, long text, AAD, and tag verification.
- Strengthened SM9 tests for native-gated Unicode signing/verifying and IBE encryption/decryption, including wrong identity and tampered data coverage.
- Made shared-vector tests fail closed and required Java to consume every SM2/SM3/SM4/ZUC parity case.

### Changed

- Consolidated the SM9 Java API, JNI bridge, and five supported platform runtimes into the single `cn.gmkit:gmkit-sm9` dependency.
- Removed the unpublished `gmkit-sm9-native-*` modules and simplified the BOM to manage only `gmkit` and `gmkit-sm9`.
- Kept the native loading order compatible: explicit `gmkit.sm9.native.path`, system library lookup, then the current platform resource from the aggregate JAR.
- Added fixed GmSSL source metadata, Apache-2.0/GmSSL notices, and SHA-256 manifests for all ten packaged dynamic-library files.
- Restricted Maven Central publication to `gmkit-parent`, `gmkit-bom`, `gmkit`, and `gmkit-sm9`; `gmkit-benchmarks` is excluded from deployment.
- Rebuilt release CI to assemble one multi-platform SM9 JAR and consume-test that same JAR on Linux x86_64/aarch64, macOS x86_64/aarch64, and Windows x86_64 before publication.

### Documentation

- Updated the README support matrix to include ZUC in the main Java runtime and to keep SM9 documented as an independent JNI/GmSSL module.
- Documented SM2 public-key formats, `C1C3C2`/`C1C2C3`, DER/ASN.1 ciphertext helpers, raw/DER signatures, default userId, and empty-plaintext behavior.
- Documented SM4 mode, padding, IV/nonce, tag length, and AAD requirements.
- Documented the SM9 JNI/native loading order, single-dependency runtime packaging, unsupported platforms, 255-byte single-encryption limit, and lack of SM9 key exchange support.

### Fixed

- Added explicit ZUC validation and tests for invalid key/IV length, invalid hex/base64, negative lengths, null payloads, invalid bearer, and invalid direction.
- Restored the documented SM2 compatibility rule that `null` and empty user IDs both resolve to `SM2.DEFAULT_USER_ID`, including key-exchange identities.
- Passed SM9 PEM passwords and paths through JNI as standard UTF-8, used wide-character file APIs on Windows, rejected embedded NUL, and covered Unicode PEM round trips in native CI.
- Rejected SM9 DER ciphertext above 367 bytes before JNI, queried the GmSSL plaintext size before decryption, and cleared the native plaintext buffer after returning it to Java.
- Updated the `gmkit` module description to match the implemented SM2/SM3/SM4/ZUC support.

### Compatibility

- The main `gmkit` artifact now exposes new ZUC public APIs; no existing SM2/SM3/SM4 API was removed.
- Applications that do not need SM9 still depend only on `gmkit`; applications that need SM9 add only `gmkit-sm9` and no platform-specific dependency.
- SM9 remains native-gated: when no supported bundled runtime, system library, or explicit native path is available, `SM9.isAvailable()` is false and native-dependent tests are skipped.
- ZUC fixed values are project alignment vectors shared with TypeScript tests unless separately identified as external standard vectors.
