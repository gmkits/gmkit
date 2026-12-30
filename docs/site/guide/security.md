---
title: 安全边界
description: 上线前检查随机源、密钥生命周期、IV 与 nonce、认证失败和运行环境限制。
icon: shield
order: 3
category:
  - 使用指南
tag:
  - 安全
  - 密钥管理
---

# 安全边界

::: danger 上线前提
GMKitX 尚未完成独立第三方安全审计，也不负责密钥托管、证书信任、协议防重放或运行环境加固。请勿把单元测试通过等同于完成安全评估。
:::

## 按用途选择密码方案

先确定接收方要验证什么、数据要保密多久，再确定协议由哪一层执行。下表中的 TLS、后量子方案和口令存储均由对应组件提供。近期研究对这些选择的影响见[格密码、P-256 与 SM2 的近期研究](/guide/crypto-research-2026-12.html)。

<ApiTable label="密码用途、算法与实现组件" min-width="65rem">

| 任务 | 选择与使用条件 | 实现组件 |
|:--|:--|:--|
| 保护网站或 API 的连接 | 使用 TLS 1.3。双方支持时优先协商混合组 `X25519MLKEM768`。分别检查实际协商组和证书的根、中间 CA；前者决定如何建立会话密钥，后者决定浏览器是否信任身份。国密互通按对端协议选择 SM 套件。[Chrome 建议](https://blog.google/security/keeping-https-connections-safe-in-chrome/) · [RFC 8998](https://www.rfc-editor.org/info/rfc8998/) | 维护中的 TLS 协议栈或网关 |
| 加密并验证文件或业务消息 | 通用协议用 AES-GCM 或 ChaCha20-Poly1305；国密协议用 SM4-GCM 或 SM4-CCM。同一密钥下每条消息使用唯一 nonce，连同密文保存 nonce、认证标签及重建 AAD 所需字段。解密通过认证后才交付明文。ECB、裸 CBC 仅用于读取或对接指定旧格式。[可运行的 SM4-GCM 示例](/manual/typescript/sm4.html) · [TLS 1.3 中的 AEAD](https://www.rfc-editor.org/rfc/rfc8446) | SM4 用 GMKit；AES 和 ChaCha20 用系统密码库或成熟外部库 |
| 验证签名 | 国密互操作用 SM2，约定用户标识、消息字节和 raw/DER 编码。长期签名系统评估 ML-DSA；需要基于哈希的后量子签名时，比较 SLH-DSA 的签名大小、签发耗时与设备验签能力。[SM2 手册](/algorithms/SM2.html) · [NIST 签名标准](https://csrc.nist.gov/News/2024/postquantum-cryptography-fips-approved/) | SM2 用 GMKit；后量子签名用支持标准的密码库或签名服务 |
| 在双方之间建立密钥 | 国密协议规定 SM2 密钥交换时，按协议核对双方身份、角色和确认值。长期系统评估 ML-KEM，由上层协议完成身份认证和密钥派生，再用会话密钥加密数据。[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | SM2 用 GMKit；ML-KEM 由协议栈或外部密码库提供 |
| 校验文件内容 | 有可信参考摘要时，计算 SHA-256 或 SM3 并比较。发布者身份另用签名验证。[摘要接口](/algorithms/SHA.html) | SM3 用 GMKit；SHA-256 用 gmkitx 或 JDK |
| 验证共享密钥双方的消息 | 按协议用 HMAC-SHA-256 或 HMAC-SM3，双方约定消息字节和密钥。需要同时保密时选择上面的认证加密方案。[摘要与 HMAC 手册](/manual/typescript/digest-hmac.html) | gmkitx；Java 用 JDK 的 HMAC-SHA-256 或 GMKit 的 HMAC-SM3 |
| 存储登录口令 | 使用 Argon2id，为每条口令记录生成独立随机盐，保存盐、算法版本、成本参数和验证值。以可承受的内存、并发量和登录延迟实测成本。单次 SHA-256 或 SM3 的计算速度会让攻击者也能快速试猜。[RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) | 维护中的口令哈希库或身份服务 |

</ApiTable>

## 随机数

密钥生成、SM2 加密和签名依赖随机数。默认策略是 `warn`：缺少 CSPRNG 时打印一次警告并继续兼容运行。这是为了不直接破坏受限小程序，但降级随机源不具备密码学安全性。

安全敏感应用应选择其一：

<!-- code-sample id="guide-security-01" steps="启用严格策略|注入平台随机源" -->
```ts
import { configureRNG, setCustomRNG } from 'gmkitx';

// 1. 启用严格策略：环境没有 CSPRNG 时立即拒绝随机操作。
configureRNG('strict');

// 2. 注入平台随机源：受限平台应接入自身保证的 CSPRNG。
setCustomRNG((length) => platformSecureRandom(length));
```

不得在生产环境注入固定种子或确定性测试 RNG。
自定义 RNG 必须返回精确长度的 `Uint8Array`；库会拒绝错误类型和长度。Web Crypto 请求超过 65536 字节时会自动分块，避免把平台单次调用上限误判为“没有 CSPRNG”。

## 密钥生命周期

- 不要把私钥、SM4 key 或 HMAC key 写入源码、URL、日志和前端持久化存储。
- 浏览器端长期密钥会暴露给同源脚本、扩展、XSS 和调试工具；高价值密钥优先保留在服务端、HSM 或受控密钥服务中。
- `Uint8Array.fill(0)` 只能尽力覆盖当前缓冲区，不能保证 JavaScript 引擎、复制值或垃圾回收内存中的所有副本被清除。
- 定义密钥版本、轮换、吊销、备份和灾难恢复流程。

## IV 与 nonce

<ApiTable label="IV 与 nonce 要求" min-width="58rem">

| 模式 | 要求 |
|:--|:--|
| SM4-GCM | 同一 key 下 nonce 必须唯一；推荐 12 字节 |
| SM4-CCM | 同一 key 下 nonce 必须唯一；长度 7-13 字节 |
| SM4-CTR/CFB/OFB/CBC | 同一 key 下不得按会泄露模式的方式重复 IV；具体生成方式应写入协议 |
| ZUC | 同一 key/IV 会产生相同密钥流，严禁复用 |

</ApiTable>

随机 nonce 需要评估碰撞概率；高吞吐系统更适合使用持久化计数器、分区前缀或经过证明的 nonce 分配方案。

## 认证与错误处理

- 新协议优先 SM4-GCM/CCM，并在解密成功前不处理明文。
- CBC/CTR/CFB/OFB 和通用 ZUC 不提供认证，不能单独抵御篡改。
- 验签失败、tag 不匹配、SM2 C3 不匹配都应视为认证失败；不要继续使用输出。
- 对外错误响应不应泄露密钥、明文、完整堆栈或可用于构造解密预言的细粒度差异。

## JavaScript 运行环境

JavaScript JIT、共享运行时和垃圾回收使严格常量时间和内存清除难以保证。对于侧信道威胁高、合规要求强或长期持有主密钥的系统，应评估经审计的本地动态库（native）模块、受控 Java 服务或硬件密码模块。

## 漏洞报告

安全问题不要附带真实密钥或生产数据。优先通过仓库维护者提供的私密渠道报告；若只能使用 GitHub Issues，请先提交不含利用细节的最小说明。
