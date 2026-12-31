---
title: 后量子密码与抗 ECC 风险混合加密
description: NIST FIPS 203 ML-KEM、FIPS 204 ML-DSA、RFC 7748 X25519 以及 SM2-MLKEM768 / X25519-MLKEM768 混合加密规范。
icon: shield
category:
  - 算法
tag:
  - 后量子
  - ML-KEM
  - ML-DSA
  - 混合加密
---

# 后量子密码与抗 ECC 风险混合加密

针对素数域 256 位椭圆曲线的潜在数学分析进展与“先截获后解密（Harvest Now, Decrypt Later）”量子威胁，GMKit 在 `gmkitx/{pqc,hybrid}` 与 `cn.gmkit.{pqc,hybrid}` 中提供 NIST 标准格密码原语及经典+后量子双保险混合加密协议。

## 原语字节尺寸表

<ApiTable label="后量子、X25519 与混合 KEM 尺寸对照" min-width="72rem">

| 算法 / 套件 | 标准 / 协议 | 公钥长度 | 私钥长度（展开格式） | 密文 / 签名长度 | 共享密钥 |
|:--|:--|:--:|:--:|:--:|:--:|
| `ML-KEM-768` | NIST FIPS 203（安全等级 3） | 1184 B | 2400 B | 密文 1088 B | 32 B |
| `ML-KEM-1024` | NIST FIPS 203（安全等级 5） | 1568 B | 3168 B | 密文 1568 B | 32 B |
| `ML-DSA-65` | NIST FIPS 204（安全等级 3） | 1952 B | 4032 B | 签名 3309 B | — |
| `ML-DSA-87` | NIST FIPS 204（安全等级 5） | 2592 B | 4896 B | 签名 4627 B | — |
| `X25519` | RFC 7748 | 32 B | 32 B | — | 32 B |
| `SM2-MLKEM768` | `gmkit-hybrid-kem-v1` | 1249 B | 2432 B | 密文 1153 B | 32 B |
| `X25519-MLKEM768` | `gmkit-hybrid-kem-v1` | 1216 B | 2432 B | 密文 1120 B | 32 B |

</ApiTable>

## 双保险混合 KEM 组合原理

混合 KEM 将经典椭圆曲线 ECDH 与模格 `ML-KEM-768` 的共享秘密以及双方公钥转录一并输入 `HKDF`：

- **`SM2-MLKEM768`（国密 + 后量子）**：
  - 公钥为 `sm2_uncompressed_pk(65B) || mlkem768_pk(1184B)`；密文为 `sm2_eph_pk(65B) || mlkem768_ct(1088B)`。
  - 发送方校验接收方 `sm2_pk` 位于 `sm2p256v1` 曲线且非无穷远点，计算共享点 `S = [k]P_B` 的 `X_S || Y_S`（64B），再按 `HKDF-SM3(ikm = sm2_xy || mlkem_ss, info = "gmkit-hybrid-kem-v1:SM2-MLKEM768" || sm2_eph_pk || sm2_pk, L = 32)` 派生最终共享密钥。
- **`X25519-MLKEM768`（国际通用 + 后量子）**：
  - 公钥为 `x25519_pk(32B) || mlkem768_pk(1184B)`；密文为 `x25519_eph_pk(32B) || mlkem768_ct(1088B)`。
  - 强制拒绝全零 `X25519` 低阶点输出，按 `HKDF-SHA256(ikm = x25519_ss || mlkem_ss, info = "gmkit-hybrid-kem-v1:X25519-MLKEM768" || x25519_eph_pk || x25519_pk, L = 32)` 派生最终共享密钥。

在此构造下，攻击者必须**同时**攻破经典椭圆曲线离散对数与模格 Module-LWE 难题才能恢复会话密钥。

## `GMH1` 混合加密信封与防篡改绑定

`hybridSeal` / `HybridSeal.seal` 直接将明文封装为带 5 字节头（`"GMH1" || suiteId`）的自描述二进制信封，支持四组套件：`SM2-MLKEM768-AES256GCM`（`0x01`）、`SM2-MLKEM768-SM4GCM`（`0x02`）、`X25519-MLKEM768-AES256GCM`（`0x03`）与 `X25519-MLKEM768-XCHACHA20POLY1305`（`0x04`）。完整的头部和 KEM 密文均作为前缀绑定入对称 AEAD 的 AAD 中，任何字节篡改均在开启信封时触发认证异常。

详细 API 说明见 [TypeScript PQC API](/manual/typescript/api/pqc.html)、[TypeScript Hybrid API](/manual/typescript/api/hybrid.html)、[Java PQC API](/manual/java/api/pqc.html) 与 [Java Hybrid API](/manual/java/api/hybrid.html)。
