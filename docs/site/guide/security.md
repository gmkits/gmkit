---
title: 安全边界
description: 核对宿主原生后端、随机源策略、Nonce 约束、后量子与混合加密边界及认证失败处理。
icon: shield
order: 3
category:
  - 使用指南
tag:
  - 安全
  - 密钥管理
  - 后量子
---

# 安全边界

::: danger 上线前提
GMKit 尚未完成独立第三方安全审计，也不替代 KMS/HSM 密钥托管、PKI 证书信任链校验、会话防重放或主机运行环境加固。请勿把向量测试通过等同于系统整体安全评估。
:::

## 按用途选择密码方案

近期素数域椭圆曲线研究进展对长周期机密性方案的影响参见 [格密码、P-256 与 SM2 的近期研究](/guide/crypto-research-2026-12.html)。

<ApiTable label="密码任务、约束条件与 GMKit 对应模块" min-width="68rem">

| 任务 | 安全使用条件 | 对应模块 |
|:--|:--|:--|
| 传输链路保护（HTTPS / RPC） | 使用 TLS 1.3，优先协商 `X25519MLKEM768` 等后量子混合组，独立校验证书链与域名身份 | 操作系统 / 网关 TLS 协议栈 |
| 长周期敏感数据混合加密（防未来 ECC 或量子突破） | 采用经典 ECDH + 格密码 KEM 双保险组合，将套件头、KEM 密文与业务上下文绑定进 AEAD AAD | TS：`gmkitx/hybrid`（`hybridSeal`）<br>Java：`cn.gmkit.hybrid.HybridSeal` |
| 256 位业务报文或文件块认证加密 | 同一密钥下每条消息使用唯一 Nonce；解密通过 128 位 Tag 校验前严禁向下游传递明文 | TS：`gmkitx/aead`<br>Java：`cn.gmkit.aead` |
| 国密对称认证加密 | 使用 `SM4-GCM` 或 `SM4-CCM`，连同密文保存 Nonce、Tag 及重建 AAD 所需元数据 | TS：`gmkitx/gm`（`sm4`）<br>Java：`cn.gmkit.sm4` |
| 数字签名与长期代码/文档验签 | 国密互操作用 `SM2`（固定 `userId` 与 DER/RAW 格式）；长周期抗量子验签采用 `ML-DSA-65` 或 `ML-DSA-87`，用 `context` 隔离不同业务域 | TS：`gmkitx/gm`、`gmkitx/pqc`<br>Java：`cn.gmkit.sm2`、`cn.gmkit.pqc` |
| 双方共享密钥建立与派生 | 协商或解封装得到的原始共享秘密必须经 `HKDF`（`SM3` 或 `SHA-256`）及明确 `info` 标签派生对称会话密钥 | TS：`gmkitx/pqc` + `gmkitx/kdf`<br>Java：`cn.gmkit.pqc` + `cn.gmkit.kdf` |
| 登录口令哈希与口令派生密钥 | 使用 `Argon2id`（每条记录独立 16 字节以上随机盐，按主机内存与并发实测 `memoryCostKiB` 与 `timeCost`） | TS：`gmkitx/kdf`（`argon2id`）<br>Java：`cn.gmkit.kdf.Argon2id` |

</ApiTable>

## 宿主原生后端与侧信道边界

JavaScript JIT 与垃圾回收无法在纯脚本层承诺严格恒定时间或物理内存擦除。为此，`gmkitx` 默认开启 `configureCryptoBackend('auto')` 原生优先机制：

- **Node.js（18~24+）**：自动通过 `node:crypto` 调用底层 OpenSSL C/汇编实现（含硬件 AES-NI `AES-GCM`、`ChaCha20-Poly1305`、`SHA-3`/`SHAKE`、`HKDF-SM3`/`SHA-2`、`PBKDF2`、`X25519`，以及 Node 24+ / OpenSSL 3.5 原生 `ML-KEM`、`ML-DSA`、`Argon2id`）。
- **浏览器 / Edge Worker**：调用 `*Async` 接口（如 `aes256GcmSealAsync`、`hkdfAsync`、`pbkdf2Async`、`x25519SharedSecretAsync`、`hybridSealAsync`）时优先委托宿主 `WebCrypto`（`crypto.subtle`）。
- **纯 TS 兜底**：仅在宿主未提供对应算法（如浏览器端国密 `SM2/SM3/SM4/ZUC` 或旧运行时的 `ML-KEM`）时回退至内置纯 TS 实现。可通过 `getCryptoBackendReport()` 在启动阶段审计实际命中的后端。

## 随机源策略

密钥生成、封装、Nonce 采样以及 SM2/ML-DSA 随机化签名均依赖密码学安全随机数生成器（CSPRNG）。`0.10.x` 为兼容受限小程序保留默认 `'warn'`，`1.0.0` 将切换为默认 `'strict'`。生产环境应在进程启动时显式开启严格策略：

<!-- code-sample id="guide-security-01" steps="启用严格策略|检查当前运行时的原生密码后端报告" -->
```ts
import { configureRNG, getCryptoBackendReport } from 'gmkitx';

// 1. 启用严格策略：环境缺少系统 CSPRNG 时立即拒绝生成密钥与随机 Nonce。
configureRNG('strict');

// 2. 检查当前运行时的原生密码后端报告。
const backend = getCryptoBackendReport();
if (!backend.hasNodeCrypto && !backend.hasWebCryptoSubtle) {
  throw new Error('Production environment lacks native crypto support');
}
```

## Nonce 与认证错误处理

<ApiTable label="AEAD 与流密码 Nonce 约束" min-width="62rem">

| 算法 / 模式 | Nonce / IV 长度 | 安全要求 |
|:--|:--:|:--|
| `AES-128/256-GCM`、`ChaCha20-Poly1305`、`SM4-GCM` | 12 字节 | 同一密钥下严禁重用；重用会直接破坏认证标签防伪造能力并泄露明文异或 |
| `XChaCha20-Poly1305` | 24 字节 | 允许在单把长期密钥下由 CSPRNG 直接随机采样 Nonce |
| `SM4-CCM` | 7~13 字节 | 同一密钥下严禁重用，长度决定单条消息最大字节上限 |
| `ZUC-128` / `SM4-CTR/CFB/OFB` | 16 字节 | 仅提供机密性、无完整性认证；重用密钥流会导致明文直接暴露 |

</ApiTable>

- **统一认证拒绝**：`aes256GcmOpen`、`chacha20Poly1305Open`、`xchacha20Poly1305Open`、`hybridOpen` 与 Java 对应 `open`/`decrypt` 在 Tag、头部或 AAD 不匹配时均直接抛出异常，不返回部分明文。对外接口应统一返回通用鉴权/解密失败响应，避免暴露细粒度预言信息。
- **低阶点与曲线点校验**：`X25519` 在双端均强制拒绝产生全零共享秘密的低阶点公钥；`SM2-MLKEM768` 强制校验非压缩公钥位于 `sm2p256v1` 曲线且非无穷远点。

## 漏洞报告

报告潜在安全缺陷时请勿附带真实生产密钥或业务敏感明文，优先通过维护者私密联系渠道提交复现条件与受影响版本范围。
