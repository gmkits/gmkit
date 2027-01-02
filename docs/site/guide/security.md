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

- **Node.js** 通过 `node:crypto` 按运行时能力选择实现。Node 24、26 可探测原生 ML-KEM、ML-DSA 和 Argon2id。硬件加速取决于 CPU、OpenSSL 构建、算法和模式。
- **浏览器 / Edge Worker**：调用 `*Async` 接口（如 `aes256GcmSealAsync`、`hkdfAsync`、`pbkdf2Async`、`x25519SharedSecretAsync`、`hybridSealAsync`）时优先委托宿主 `WebCrypto`（`crypto.subtle`）。
- **纯 TS 路径** 处理宿主不支持的算法、确定性种子等特殊参数以及显式指定 `pure-ts` 的调用。`getCryptoBackendReport()` 展示算法族的可用后端，具体调用还取决于参数、密钥格式和随机源配置。

## 随机源策略

密钥生成、封装、Nonce 采样以及 SM2/ML-DSA 随机化签名均依赖密码学安全随机数生成器（CSPRNG）。`gmkitx 0.12.0` 按固定优先级读取同一模块实例中的随机源：`setCustomRNG` 显式注入 > `Web Crypto`（`crypto.getRandomValues`） > Node.js 内置 `node:crypto.randomBytes`（ESM 与 CJS 均支持） > 兼容回退池。

同一安装副本中，根入口与各子路径在同一模块格式内共享策略和注入源。混用 `import` 和 `require`、加载多份包、跨 Worker 或另行引入 IIFE 时，需对每个独立实例配置。小程序打包时请保留入口引用的共享文件，直接复制脚本时可选用独立的 `dist/index.global.js`。

为照顾缺少 `Web Crypto` 的小程序与受限沙箱，`0.12.0` 继续保持默认 `'warn'`（首次回退仅提示一次，缺少 `console.warn` 时也不会中断；未来主版本是否变更全局默认值列为待评估）。不同宿主的接入方式应分开处理：

<ApiTable label="不同 JavaScript 宿主的随机源接入路径" min-width="64rem">

| 宿主类型 | 接入建议 |
|:--|:--|
| 无 `Web Crypto` 且无同步随机字节接口的受限小程序 | 保留默认 `'warn'` 兼容，摘要、验签等无需新随机数的调用不受影响；但回退池输出不能承诺密码学不可预测性，涉及生产密钥或长期 Nonce 的业务应先在宿主侧解决安全随机源 |
| 提供可信同步随机字节 API 的小程序宿主 | 启动时对同一 `gmkitx` 导入实例注册 `setCustomRNG((len) => ...)`，每次返回全新且长度精确的 `Uint8Array`（切勿传入 `Promise`、异步回调或复用的静态缓冲区） |
| 仅提供异步随机接口的宿主 | 在应用异步初始化阶段预先向宿主取足随机材料或把调用收敛在业务异步适配层；现有同步签名与密钥接口不会自动 `await Promise` |
| 浏览器、Node.js 或明确拒绝降级的受控业务 | 在启动阶段显式调用 `configureRNG('strict')` 并实际执行一次随机取样校验（无需以 `crypto.subtle` 是否存在作为随机源判据） |

</ApiTable>

需要强制拒绝无 CSPRNG 降级的应用，可在进程启动时执行以下显式预检（普通默认兼容路径无需调用；注入源的随机质量由宿主负责）：

<!-- code-sample id="guide-security-01" steps="按需注册宿主同步随机源|启用严格策略并执行一次取样校验" -->
```ts
import { configureRNG, getRandomBytes, setCustomRNG } from 'gmkitx';

export function initStrictHost(source?: (len: number) => Uint8Array): void {
  // 1. 按需注册宿主同步随机源：仅在小程序等需自带同步 CSPRNG 的宿主传入。
  if (source) {
    setCustomRNG(source);
  }

  // 2. 启用严格策略并执行一次取样校验：缺少可用 CSPRNG 或返回长度异常时立即抛错。
  configureRNG('strict');
  getRandomBytes(16).fill(0);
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
