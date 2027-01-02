# API 稳定性与 1.0 演进策略

GMKit 当前处于 `0.10.x` 向 `1.0.0` 过渡的收敛阶段：`0.10.3` 起新增的多子路径与新算法模块直接采用 **`1.0` Bytes-First 稳定契约**，而 `0.x` 历史国密兼容入口继续保留至 `1.0.0` 正式切分点。

## 稳定性分级

| 级别 | 定义 | 变更要求 |
|:--|:--|:--|
| 稳定候选（`1.0-ready`） | `0.10.3` 起交付的 Bytes-First 子路径与子包（TS `gmkitx/{gm,aead,kdf,pqc,hybrid}` 及 `0.11.0` 新增的 `gmkitx/hash`；Java `cn.gmkit.{aead,hash,kdf,pqc,hybrid}` 及 `0.12.0` 新增的 `cn.gmkit:gmkit-message`） | 保持二进制输入输出契约稳定，直通 `1.0.0` |
| 公开兼容（`0.x`） | `gmkitx` 根入口与 `cn.gmkit.{sm2,sm3,sm4,zuc,core,sm9}` 现有公开 API | `0.10.x`、`0.11.x`、`0.12.x` 周期内保持调用兼容；`1.0.0` 破坏性收口前必须提供替代项与迁移说明 |
| 弃用（Deprecated） | 仍可编译和运行，但已标记 `@deprecated` / `@Deprecated` 的历史入口 | 计划在 `1.0.0` 移除或迁入 `legacy` 命名空间，新代码禁止继续接入 |
| 内部（Internal） | 未从 `package.json#exports` 或 Java 公共类暴露的包内支持类型与测试辅助类 | 可随实现调整，不提供兼容承诺 |

TypeScript 与 Java 独立发布，但通过 `vectors/interop.json` 共享跨语言二进制协议向量。

## TypeScript 公共边界

`packages/ts/package.json#exports` 开放以下公共导入路径：

- `gmkitx`：聚合根入口（含国密与现代密码命名空间）
- `gmkitx/gm`：国密算法子路径（`sm2`、`sm3`、`sm4`、`zuc` 及 `SM2Sm4Hybrid`）
- `gmkitx/hash`：统一字节级哈希、可扩展输出函数（XOF）与 HMAC（`SM3`、`SHA-2`、`SHA-3`、`SHAKE`）
- `gmkitx/aead`：256 位现代认证加密（`AES-GCM`、`ChaCha20-Poly1305`、`XChaCha20-Poly1305`）
- `gmkitx/kdf`：`SHA-3` / `SHAKE` 与密钥派生（`HKDF`、`PBKDF2`、`Argon2id`）
- `gmkitx/pqc`：后量子密码与椭圆曲线密钥协商（`ML-KEM-768/1024`、`ML-DSA-65/87`、`X25519`）
- `gmkitx/hybrid`：国密/国际 + 后量子混合 KEM 与 `GMH1` 混合加密信封
- `gmkitx/package.json`：包清单元数据

`src/crypto/*`、`src/core/*` 等源码目录不属于公开子路径，调用方不应绕过 `exports` 深度导入。

### 历史入口与迁移计划

下表记录 `0.12.0` 的声明状态。未来调整仍以对应版本的发行说明为准，读取旧数据时应沿用原协议。

| 旧入口 / 旧行为 | 推荐替代项 | 当前声明 | 后续计划 |
|:--|:--|:--|:--|
| `generateKeyPair` / `getPublicKeyFromPrivateKey` / `compressPublicKey` / `decompressPublicKey` | `sm2GenerateKeyPair` / `sm2GetPublicKeyFromPrivateKey` / `sm2CompressPublicKey` / `sm2DecompressPublicKey` | 已标 `@deprecated` | `1.0.0` 移除 |
| `sign` / `verify` / `keyExchange` | `sm2Sign` / `sm2Verify` / `sm2KeyExchange` | 已标 `@deprecated` | `1.0.0` 移除 |
| `digest` / `hmac` | `sm3Digest` / `sm3Hmac` | 已标 `@deprecated` | `1.0.0` 移除 |
| `export default` 聚合对象 | 具名导入或子路径导入（`gmkitx/gm`、`gmkitx/aead` 等） | 兼容保留 | `1.0.0` 移除 |
| `autoDecodeString` | `decodeInput(v, InputFormat.HEX/BASE64)`、`hexToBytes` 或 `base64ToBytes` | 兼容保留 | `1.0.0` 移除 |
| `setRNGPolicy(p)` | `configureRNG(p)`，沿用同一策略参数 | 最迟于 `ts-v0.10.2` 已标 `@deprecated` | `1.0.0` 移除 |
| `sm3.sm3Digest` | `sm3.digest` 或顶层 `sm3Digest` | 已标 `@deprecated` | `1.0.0` 移除 |
| `sha1` / `SHA1` | 新协议使用 `sha256` / `SHA256`，旧摘要仍按原算法读取 | 已标 `@deprecated` | 迁入 `legacy` |
| `eea3` 字对齐密钥流 | 加密消息使用 `eea3Encrypt`，注意返回值语义不同 | 兼容保留 | 迁入 `legacy` |

### `0.10.x ~ 0.12.x` 已固定兼容行为

- `sm2DecryptBytes`、`sm4DecryptBytes`、`zucDecryptBytes` 是任意二进制明文入口；`aead`、`pqc`、`hybrid`、`kdf` 全系原生只接收并返回 `Uint8Array`。
- `eea3Encrypt` 是标准 3GPP EEA3 消息加密入口；旧 `eea3` 在 `0.x` 继续返回字对齐密钥流。
- SM2 默认用户身份标识遵循 `GB/T 35276-2017` 第 10 章与 `GM/T 0009-2023` 第 10 章的 16 字节 `'1234567812345678'`；字符串入口省略 `userId` 或传入 `''` 均选择该默认 ID。确需零长度（`ENTL = 0`）或二进制原始 ID 时，使用 Java `SM2.signExact` / `verifyExact` / `selfIdBytes` 或 Rust `sign_exact` / `Exchange::new_exact`。
- `0.x` 中 RNG 默认策略保持 `warn`（兼顾无 WebCrypto 的小程序宿主，缺少 `console.warn` 时亦不中断）；需强制拒绝回退的服务端或受控应用应显式调用 `configureRNG('strict')`，未来主版本是否调整全局默认值列为待评估。

## Java 公共边界

Java 公开 API 以发布 JAR 中的 `cn.gmkit` 公共类型为准。主包、SM9 独立包与国标消息包均保留 Java 8 字节码与 API 基线，并依赖 `org.bouncycastle:bcprov-jdk18on:1.87`。

- 国密模块：`cn.gmkit.sm2`、`cn.gmkit.sm3`、`cn.gmkit.sm4`、`cn.gmkit.zuc`、`cn.gmkit.integration`、`cn.gmkit.core`
- 现代认证加密：`cn.gmkit.aead`（`AesGcm`、`ChaCha20Poly1305`、`XChaCha20Poly1305`、`AeadResult`）
- 现代哈希与消息认证：`cn.gmkit.hash`（`Sha2`、`Sha3`）
- 密钥派生与口令硬化：`cn.gmkit.kdf`（`Hkdf`、`HkdfHash`、`Pbkdf2`、`Argon2id`、`Argon2idOptions`）
- 后量子与现代密钥协商：`cn.gmkit.pqc`（`MlKem`、`MlKemVariant`、`MlDsa`、`MlDsaVariant`、`X25519`、`ByteKeyPair`、`KemEncapsulation`）
- 混合加密模块：`cn.gmkit.hybrid`（`HybridKem`、`HybridKemSuite`、`HybridSeal`、`HybridSealSuite`）
- 独立包 `cn.gmkit:gmkit-sm9` 提供 `cn.gmkit.sm9`。默认 Java 后端通过 BC 提供底层运算，原生桥接属于可选部署方式。
- 独立包 `cn.gmkit:gmkit-message`（`0.12.0` 新增）提供 `cn.gmkit.message`，封装 `GB/T 35275-2026` 与 `GB/T 47471-2026` 八类国标消息。

- **源码已标记 `@Deprecated`（最迟见于 `java-v0.10.2`）**：`SM2.GM_2023_USER_ID`、`SM2Util.GM_2023_USER_ID`、`SM2` / `SM2Util` 的 `signWithoutZ`、`verifyWithoutZ`、`computeEWithoutZ`（2 个重载）及 `SM2SignOptions` / `SM2VerifyOptions` 的 `skipZComputation`（共 14 处成员），计划在 `1.0.0` 移除或迁入兼容命名空间（`SM2.computeE(..., boolean)` 本身未弃用，新代码应固定传 `false`）。
- **迁移建议（当前未加 `@Deprecated` 注解）**：`ByteEncodings.decodeAuto` 在 `0.x` 保留兼容，新协议应显式使用 `ByteEncodings.decode(value, InputFormat.HEX/BASE64, label)`，计划在 `1.0.0` 收敛。

## 共享协议数据与变更门禁

`vectors/interop.json` 的 case `id` 视为稳定测试标识。任何公开 API 或跨语言协议变更均须满足：

1. 更新 TypeScript 类型声明、Javadoc 及站点 API 覆盖清单。
2. 通过 `0.10.1` 历史消费者兼容验证（`0.x` 周期内）与新子路径打包消费测试。
3. 在 `vectors/interop.json` 中补齐 Java ↔ TypeScript 双向字节级互操作向量并通过 `npm run parity`。
4. 在 [2026-12-31-v1.0-roadmap.md](specs/plans/2026-12-31-v1.0-roadmap.md) 与 `CHANGELOG.md` 中登记里程碑影响。

完整公开符号清单见 [docs/site/api/public-api.md](site/api/public-api.md)。

## SM9 v2

Java 0.11.0 及 0.12.0 保留 0.10.3 的无选项加密格式、Java 8 调用和 v1 原生入口。标准 JAR 不内置原生库。扩展能力需检查 `SM9.capabilityLevel()`。KEM 默认传输裸点，完整密钥包只能用于本地归档。兼容范围、大小限制和诊断约定见 [SM9 手册](site/manual/java/sm9.md)。独立用例集位于 `vectors/sm9.json`。
