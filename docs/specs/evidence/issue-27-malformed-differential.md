# Issue #27（G06）：算法畸形输入与独立实现差分回归规范

## 1. 种子、样本量与资源边界

- **固定默认种子**：`0x20261230`（可通过环境变量 `GMKIT_FUZZ_SEED` 覆盖复现任意样本）。
- **样本规模**：
  - PR / 常态 CI：每大类 **200** 个可复现随机样本（固定边界用例单独断言，不计入 200 例配额）。
  - 手动深测（`GMKIT_DEEP_FUZZ=1`）：每大类 **2000** 个样本。
- **资源与超时上限**：
  - 单个输入最大长度：`<= 1 MiB`（`1,048,576` 字节）。
  - 单例耗时上限：`<= 5000 ms`；超时直接判测试失败并打印 `seed`、类别和输入摘要，**不计为非法输入被正确拒绝**。

## 2. 类别与预期行为表

| 类别 | 固定边界（不计入随机配额） | 随机样本（200 / 2000 例） | 预期行为 |
|:--|:--|:--|:--|
| 1. ASN.1 DER 长度与整数编码 | 空输入、非 `0x30` 外层 tag、不定长 `0x80`、短长度误用长形式 `0x81 0x05`、长形式前导零 `0x82 0x00 0x80`、负整数（MSB=1 未补 `0x00`）、冗余 `0x00 0x00` 前导零、序列尾随垃圾字节、元素个数 `!= 2`、整数 `> 32` 字节 | 随机结构变异 DER 字节流 + 合法 `(r, s)` 往返 | 非规范/截断/越界 DER 一律抛错拒绝；合法最小编码 `(r, s)` 精确往返 |
| 2. SM2 公钥点与密文布局 | 非法点前缀 `0x00/0x01/0x05`、非曲线点、全零坐标、截断 `C1`/`C3` | 随机非曲线坐标、随机 `C1C3C2`/`C1C2C3` 密文与 `C2`/`C3` 比特翻转 | 非曲线点与篡改/截断密文一律拒绝，不返回伪明文 |
| 3. SM4 分组填充与密钥/IV 边界 | 非 16 字节密钥/IV、非 16 字节倍数 ECB/CBC 密文、`pad=0`、`pad=17`、尾部填充字节不一致 | 随机加密后篡改明文块尾部的 PKCS#7 填充区密文或随机非整块密文 | 非法长度与损坏 PKCS#7 填充一律抛错拒绝 |
| 4. SM4 AEAD (`GCM`/`CCM`) 参数与认证 | GCM 非 12 字节 nonce、CCM `<7` 或 `>13` 字节 nonce、非法 `tagLength`、缺失 `tag` | 随机明文/AAD 加密后对密文、AAD 或 tag 随机翻转 1–8 bit | 参数越界与任何密文/AAD/tag 篡改均在输出明文前拒绝 |
| 5. 流式分块/状态生命周期与独立实现差分 | `digest()` 自动重置、中途 `reset()` 丢弃脏前缀、非法参数抛错保留未完成流式状态 | 随机多段 `0/1/奇数字节` 分块增量更新 + 确定性算法对比独立 Oracle | 多段分块与单次计算严格一致；与独立密码库字节级输出完全一致 |

## 3. 独立对照实现（Oracle）声明

- **TypeScript (`packages/ts/test/malformed-differential.test.ts`)**：
  - 对照实现：Node.js 内置 `node:crypto`（底层为独立 C 实现 **OpenSSL 3.x**，与 GMKit 纯 TypeScript 实现无共享代码）。
  - 对照范围：`sm3`（GB/T 32905-2016）、`hmac-sm3`（RFC 2104 / GM/T 0004）、`sha256` / `sha512`（FIPS 180-4）、`sm4-ecb` / `sm4-cbc` / `sm4-ctr` / `sm4-cfb` / `sm4-ofb`（GB/T 32907-2016 / ISO/IEC 10116）。
- **Java (`packages/java/gmkit/src/test/java/cn/gmkit/MalformedAndDifferentialTest.java`)**：
  - 对照实现：直接使用标准 JCA `MessageDigest` / `Mac` / `Cipher` 接口调用 `org.bouncycastle.jce.provider.BouncyCastleProvider`（`bcprov-jdk18on:1.83`）标准变换名称（`SM3`、`HMac-SM3`、`SM4/ECB/PKCS7Padding`、`SM4/CBC/PKCS7Padding`、`SM4/CTR/NoPadding`、`SM4/CFB/NoPadding`、`SM4/OFB/NoPadding`、`SM4/GCM/NoPadding`、`SM4/CCM/NoPadding`），独立校验 GMKit 封装层、参数编排及纯逻辑路径，同时与共享 JSON 中经 OpenSSL 3 / RFC 8998 验证的数据交叉闭环。

## 4. 本轮差分测试真实发现并修复的实现缺陷

- **触发种子与样本**：`[DIFF-STREAM#112] seed=0x20261230`（430 字节随机输入，`sm4-ctr` 分支）。
- **根因**：`packages/ts/src/crypto/sm4/index.ts` 中 `CTR` 加解密与 `GCM` `incrementGCMCounter` 使用了 `if (++counterBlock[j] !== 0) break;`。在 JavaScript 中，对 `Uint8Array` 元素执行前置自增表达式返回的是截断前的 `Number`（`255 + 1 === 256 !== 0`），导致 `0xff -> 0x00` 时循环提前 `break`，丢失全部高位字节进位（使 `SM4-CTR` 跨 `0xff` 字节边界与标准/Java/OpenSSL 不互通，且 `SM4-GCM` 单条消息超过 254 个分组即 4064 字节后密钥流每 4096 字节重复回绕）。
- **修复与固化回归**：
  1. 先保留失败复现并将其缩减为共享互操作向量 `sm4-ctr-counter-carry`（`ivHex=000102030405060708090a0b0c0d0eff`，35 字节输入，经 OpenSSL 3 独立核验）以及双端 4112 字节（257 块）`SM4-GCM` 进位回归。
  2. 将三处计数器递增修复为先写回 `Uint8Array`（`counter[i] = (counter[i] + 1) & 0xff`）再读取截断后的字节判零进位，重跑双端测试与 OpenSSL 3 差分全部通过。
- **Java DER 规范化与公钥点异常契约修复**：
  1. `SM2Signatures.derToRaw` 原实现直接委托 BouncyCastle `StandardDSAEncoding.decode` 且只捕获 `IOException`，导致遇到非 `SEQUENCE` 标签（如 `0x31 SET`）时泄漏 `ClassCastException`，并放行部分 BER 非最小长度/冗余前导零编码。现已补充 `[8, 72]` 长度与 `0x30` 头检查、规范化 DER 重编码等价校验及统一 `GmkitException` 封装。
  2. `SM2KeyOps.toPublicKeyPoint` 原实现未捕获 `ECCurve.decodePoint` 的 `IllegalArgumentException`，现已统一包装为契约声明的 `GmkitException("无效的 SM2 公钥点")`。


