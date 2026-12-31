---
title: SHA-3 与现代密钥派生 (KDF)
description: FIPS 202 SHA-3/SHAKE、RFC 5869 HKDF（支持 SM3）、RFC 8018 PBKDF2 与 RFC 9106 Argon2id 的协议参数与用途边界。
icon: key
category:
  - 算法
tag:
  - SHA-3
  - HKDF
  - Argon2id
---

# SHA-3 与现代密钥派生 (KDF)

不要用同一种函数同时处理“高熵共享秘密扩展”和“低熵人工口令存储”。GMKit 在 `gmkitx/kdf` 与 `cn.gmkit.{hash,kdf}` 中按职责拆分为三类原语。

## 原语分工与标准依据

<ApiTable label="现代哈希与 KDF 分工" min-width="70rem">

| 原语 | 标准依据 | 输入前提 | 典型输出 | 适用场景 |
|:--|:--|:--|:--|:--|
| `SHA3-256/384/512`、`HMAC-SHA3` | NIST FIPS 202 / RFC 2104 | 任意长度消息（及高熵密钥） | 32 / 48 / 64 B | 海绵结构（Keccak）摘要与消息认证，与 Merkle-Damgård 结构（SHA-2/SM3）形成代数异构备份 |
| `SHAKE128` / `SHAKE256` | NIST FIPS 202 | 任意长度种子或转录字节 | 1~65536 B 可变长度 | 后量子算法内部采样、任意长度流式伪随机扩展（XOF） |
| `HKDF`（`SM3` / `SHA-2` / `SHA3-256`） | RFC 5869 | **高熵**输入密钥材料（ECDH / KEM 共享秘密） | 1 ~ `255 * HashLen` B | 从单一主密钥或混合共享秘密按 `info` 域分隔派生多把独立子密钥 |
| `Argon2id`（v0x13） | RFC 9106 | **低熵**人工口令 + 不少于 8B（推荐 16B）随机盐 | 默认 32 B | 用户登录口令哈希存储、客户端助记词/主口令派生本地加密密钥 |
| `PBKDF2`（`SM3` / `SHA-2` / `SHA3-256`） | RFC 8018 | 低熵人工口令 + 随机盐 + 迭代次数（`>= 1000`） | 1~1024 B | 对接仅支持传统 FIPS/国密口令派生的存量协议（新系统优先 `Argon2id`） |

</ApiTable>

## 关键参数约束

1. **`HKDF` 域分隔**：同一共享秘密派生加密密钥与 MAC 密钥时，必须传入不同的 `info`（例如 `gmkit-app-v1:enc` 与 `gmkit-app-v1:mac`）。国密混合协议可直接选用 `'sm3'` / `HkdfHash.SM3`。
2. **`Argon2id` 成本校准**：默认参数为 `timeCost = 3`、`memoryCostKiB = 65536`（64 MiB）、`parallelism = 1`、`tagLength = 32`。服务端认证接口须根据目标机器可用内存与并发登录峰值压测调整，防止超大 `memoryCostKiB` 在高并发下引发 OOM 拒绝服务。
3. **跨语言口令字节**：Java `Pbkdf2` 与 `Argon2id` 均直接接收 `byte[]`（而非 JCE 仅接收 `char[]` 的实现），确保 UTF-8 文本与任意二进制密钥材料同 TypeScript 100% 字节一致。

详细接口见 [TypeScript KDF API](/manual/typescript/api/kdf.html)、[Java Hash API](/manual/java/api/hash.html) 与 [Java KDF API](/manual/java/api/kdf.html)。
