---
title: 256 位认证加密 (AEAD)
description: AES-256-GCM、ChaCha20-Poly1305 与 XChaCha20-Poly1305 的参数尺寸、合并与分离格式及 Nonce 安全边界。
icon: lock
category:
  - 算法
tag:
  - AEAD
  - AES-256-GCM
  - ChaCha20-Poly1305
---

# 256 位认证加密 (AEAD)

国密 `SM4` 仅定义 128 位密钥。针对需要 **256 位对称安全强度**（抵御 Grover 量子搜索折半效应）或高并发随机 Nonce 的现代业务协议，GMKit 在 TypeScript（`gmkitx/aead`）与 Java（`cn.gmkit.aead`）双端提供三组标准 AEAD 算法。

## 参数与尺寸对照

<ApiTable label="256 位 AEAD 算法参数" min-width="68rem">

| 算法 | 标准依据 | 密钥长度 | Nonce 长度 | Tag 长度 | 推荐场景 |
|:--|:--|:--:|:--:|:--:|:--|
| `AES-GCM` | NIST SP 800-38D | 32 B（256 位，亦兼容 16 B） | 12 B | 16 B | 服务器/现代终端具备 AES-NI 或 ARMv8 硬件加速时的首选 |
| `ChaCha20-Poly1305` | RFC 8439 | 32 B（256 位） | 12 B | 16 B | 无硬件 AES 指令集的受限设备或与 TLS/WireGuard 协议对齐 |
| `XChaCha20-Poly1305` | draft-irtf-cfrg-xchacha | 32 B（256 位） | 24 B | 16 B | 单把长期密钥下由多节点无状态直接随机生成 Nonce 的存储/消息加密 |

</ApiTable>

## 跨语言二进制载荷格式

双端同时提供两种无歧义布局：

1. **合并格式（`seal` / `open`）**：输出 `ciphertext || tag(16B)`，总长度为 `plaintext.length + 16` 字节，与 WebCrypto `AES-GCM`、RFC 5116 和 Java JCA `Cipher.doFinal` 原生输出一致。
2. **分离格式（`encrypt` / `decrypt`）**：独立返回 `ciphertext` 与 16 字节 `tag`（TypeScript `AeadDetachedResult` / Java `AeadResult`），便于将认证标签存入独立元数据列。

Nonce 不隐式拼接在 `seal` 返回值内，调用方应按协议约定将 `nonce || sealed` 顺序拼接或存入独立字段，并在解密时原样传入相同的 `aad`。

## 宿主原生加速路径

- **TypeScript**：Node.js 下 `aesGcmSeal`/`Open` 与 `chacha20Poly1305Seal`/`Open` 自动调用 `node:crypto` 原生实现；浏览器下 `aesGcmSealAsync`/`OpenAsync` 自动调用 `WebCrypto` `crypto.subtle`。
- **Java** 的 `AesGcm` 优先通过 JCA `AES/GCM/NoPadding` 运行。是否使用硬件加速由 JVM、Provider 和处理器决定。受密钥策略限制时可回退至 Bouncy Castle 轻量级引擎。

详细调用签名见 [TypeScript AEAD API](/manual/typescript/api/aead.html) 与 [Java AEAD API](/manual/java/api/aead.html)。
