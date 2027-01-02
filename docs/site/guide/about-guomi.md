---
title: 算法选择与协议设计
description: 在国密合规、256 位现代认证加密、密钥派生与抗 ECC 风险后量子混合加密之间制定清晰的协议方案。
icon: compass
order: 2
category:
  - 使用指南
tag:
  - 算法选择
  - 后量子
  - 协议设计
---

# 算法选择与协议设计

`SM2` 仅定义在单一 256 位素数域曲线 `sm2p256v1` 上（无 384/521 位参数集），`SM4` 固定为 128 位密钥。结合 [2026 年 12 月素数域椭圆曲线与格密码研究](/guide/crypto-research-2026-12.html)，新系统在满足国密互操作的同时，应针对**长周期机密数据**和**高吞吐 256 位认证加密**采用分层密码策略。

## 场景选型矩阵

<ApiTable label="GMKit 多算法选型矩阵" min-width="72rem">

| 业务场景 | 推荐算法与模块 | 选型依据与注意事项 |
|:--|:--|:--|
| 抗 ECC 风险 + 国密双保险数据加密 | `SM2-MLKEM768-AES256GCM` 或 `SM2-MLKEM768-SM4GCM`（`gmkitx/hybrid`、`cn.gmkit.hybrid.HybridSeal`） | 同时结合 `sm2p256v1` ECDH 与格密码 `ML-KEM-768`（`HKDF-SM3` 派生），任一数学难题成立即保持机密性 |
| 国际通用抗量子混合加密 | `X25519-MLKEM768-AES256GCM` 或 `X25519-MLKEM768-XCHACHA20POLY1305` | 对齐主流 TLS/现代应用混合架构；`XChaCha20-Poly1305` 的 24B Nonce 适合无状态随机生成 |
| 后量子密钥封装 / 数字签名 | `ML-KEM-768/1024`、`ML-DSA-65/87`（`gmkitx/pqc`、`cn.gmkit.pqc`） | NIST FIPS 203/204 标准；注意公钥（1184~2592B）与签名（3309~4627B）体积远大于传统 ECC |
| 256 位对称认证加密 | `AES-256-GCM`、`ChaCha20-Poly1305`、`XChaCha20-Poly1305`（`gmkitx/aead`、`cn.gmkit.aead`） | 提供 256 位对称安全裕度与 128 位认证标签；有 AES-NI 硬件时优先 `AES-256-GCM`，随机 Nonce 优先 `XChaCha20-Poly1305` |
| 纯国密对称认证加密 | `SM4-GCM` 或 `SM4-CCM`（`gmkitx/gm`、`cn.gmkit.sm4`） | 对接 RFC 8998 或国密业务系统；禁止在新协议中使用无认证的 `ECB` 或裸 `CBC` |
| 纯国密身份签名与交换 | `SM2`（`gmkitx/gm`、`cn.gmkit.sm2`） | 跨端须固定非空 `userId`、公钥压缩格式、`raw/der` 签名格式及 `C1C3C2` 密文排列 |
| 标识密码（按身份派生密钥） | `SM9`（`cn.gmkit:gmkit-sm9`） | Java 8+ 默认使用 BC 原语，GMKit 负责签名、IBE、KEM、密钥交换与编码。接入前核对身份规则和主公钥分发方式 |
| 高熵会话密钥派生 | `HKDF`（支持 `SM3`、`SHA-256/384/512`、`SHA3-256`） | 将 ECDH / KEM 共享秘密派生为对称子密钥，在 `info` 中写入协议版本与用途标签 |
| 用户口令存储与口令派生密钥 | `Argon2id`（首选）或高迭代 `PBKDF2`（`gmkitx/kdf`、`cn.gmkit.kdf`） | `Argon2id`（RFC 9106）通过内存硬化抵御 GPU/ASIC 暴力破解；严禁单次 `SM3`/`SHA-256` 存口令 |
| 摘要校验与消息认证码 | `SM3`、`SHA-256/384/512`、`SHA3-256/384/512`、`SHAKE256` 及对应 `HMAC` | 公开文件完整性核对需配合数字签名确认发布者身份；避免 `hash(key + msg)` 自制 MAC |
| 3GPP 无线通信机密性与完整性 | `ZUC-128` `eea3Encrypt` / `eia3` | 须传入精确的 `COUNT`、`BEARER`、`DIRECTION` 与比特长度 `bitLength` |

</ApiTable>

## 关键协议约定

### 1. Bytes-First 二进制边界

`gmkitx/{aead,kdf,pqc,hybrid}` 与 Java `cn.gmkit.{aead,hash,kdf,pqc,hybrid}` 全部直接接收并返回原始字节（`Uint8Array` / `byte[]`），彻底消除“输入字符串被误判为 Hex、Base64 或 UTF-8”的隐患。业务层如需 JSON/HTTP 传输，应在序列化边界显式调用 `bytesToBase64` / `base64ToBytes` 或 `HexCodec`。

### 2. Nonce 策略：12 字节计数器 vs 24 字节随机

- `AES-GCM`、`ChaCha20-Poly1305` 与 `SM4-GCM` 使用 **12 字节（96 位）Nonce**：单把长期密钥随机生成 Nonce 时受生日界约束（建议单密钥加密不超过 $2^{32}$ 条消息，或使用单调计数器/每次会话经 `HKDF` 派生新密钥，如 `GMH1` 混合信封每次封装均生成全新一次性密钥）。
- 多节点无状态服务若需在**同一长期静态密钥**下直接随机生成 Nonce，应选用 **24 字节（192 位）Nonce** 的 `XChaCha20-Poly1305`。

### 3. 国密历史互操作注意事项

- **SM2**：固定 `userId`（`GB/T 35276-2017` 与 `GM/T 0009-2023` 第 10 章均规定无特殊约定时默认身份为 16 字节 `1234567812345678`，字符串入口省略或传入 `''` 均选择该默认 ID；确需零长度或二进制原始 ID 的特殊协议使用 Java/Rust 的 `signExact` / `verifyExact` / `*IdBytes` 入口，注意遵循 `GM/T 0016/0018-2023` 的 SKF/SDF 国密硬件不支持 0 字节 ID 的 `Z` 预处理）、密文排列（`C1C3C2`）与签名格式（`der` 或 64B `raw`）。
- **现行标准依据**：SM2/SM9 消息格式 `GB/T 35275-2026` 与 `GB/T 47471-2026`、密码应用标识 `GB/T 33560-2026`、SM9 `GM/T 0044.1~5-2025`、安全电子签章 `GM/T 0031-2025`、密码模块 `GM/T 0028-2024` 等版本对照见 [协议与标准](/standards/)。

## 合规与基准说明

文档仅描述密码实现与跨语言协议边界，不构成商用密码产品型号认证或法律意见。各运行时的吞吐与内存开销受宿主原生支持（如 Node 24+ OpenSSL 3.5、浏览器 `WebCrypto`、JVM AES-NI 指令集）影响显著，上线前请在目标生产环境实测。
