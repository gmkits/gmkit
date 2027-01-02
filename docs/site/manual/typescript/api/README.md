---
title: TypeScript API 说明书
description: 查阅 gmkitx 的公共工具、国密、SHA、AEAD、密钥派生、后量子密码及 GMH1 接口。
pageInfo: false
contributors: false
editLink: false
icon: code
category:
  - API 说明书
  - TypeScript
tag:
  - TypeScript
  - gmkitx
  - API
---

# TypeScript API 说明书

`gmkitx 0.12.0` 提供 TypeScript 和 JavaScript 接口。按模块查看参数、默认值、编码、状态变化和失败行为。首次使用可先[安装并验证依赖](#安装)。

<ApiPackageSummary package-id="typescript" />

::: warning 使用前先确认安全边界
当前发布包尚未完成独立第三方安全审计。固定向量和自动测试用于发现实现偏差，不能替代密码产品认证、协议评审、密钥管理或目标运行环境的安全评估。
:::

## API 目录

<div class="doc-path-grid">
  <a class="doc-path-card" href="./common.html">
    <span class="doc-path-label">公共基础入口</span>
    <strong>公共类型与工具</strong>
    <small>格式常量、Hex/Base64、UTF-8、RNG、环境、字节和 ASN.1。</small>
  </a>
  <a class="doc-path-card" href="./sm2.html">
    <span class="doc-path-label">公钥密码</span>
    <strong>SM2</strong>
    <small>密钥、加解密、身份绑定签名、raw/DER、密钥交换和 SM2 类。</small>
  </a>
  <a class="doc-path-card" href="./sm3.html">
    <span class="doc-path-label">国密摘要</span>
    <strong>SM3</strong>
    <small>一次性摘要、HMAC、自动复用类和低层增量状态。</small>
  </a>
  <a class="doc-path-card" href="./sm4.html">
    <span class="doc-path-label">对称密码</span>
    <strong>SM4</strong>
    <small>七种模式、padding、GCM/CCM、tag、二进制解密和类工厂。</small>
  </a>
  <a class="doc-path-card" href="./zuc.html">
    <span class="doc-path-label">流密码与 3GPP</span>
    <strong>ZUC</strong>
    <small>ZUC-128、byte/word/bit 长度、EEA3、EIA3 和底层状态。</small>
  </a>
  <a class="doc-path-card" href="./sha.html">
    <span class="doc-path-label">国际摘要</span>
    <strong>SHA-2</strong>
    <small>SHA-256/384/512、HMAC、增量类和 SHA-1 旧协议边界。</small>
  </a>
  <a class="doc-path-card" href="./hash.html">
    <span class="doc-path-label">gmkitx/hash</span>
    <strong>统一字节哈希</strong>
    <small>SM3、SHA-2（同步与 WebCrypto 异步）、SHA-3、SHAKE 与 HMAC 原始字节接口。</small>
  </a>
  <a class="doc-path-card" href="./aead.html">
    <span class="doc-path-label">gmkitx/aead</span>
    <strong>认证加密 (AEAD)</strong>
    <small>AES-128/256-GCM、ChaCha20-Poly1305、XChaCha20-Poly1305 与异步接口。</small>
  </a>
  <a class="doc-path-card" href="./kdf.html">
    <span class="doc-path-label">gmkitx/kdf</span>
    <strong>SHA-3 与密钥派生</strong>
    <small>SHA-3、SHAKE、HMAC-SHA3、HKDF（含 SM3）、PBKDF2 与 Argon2id。</small>
  </a>
  <a class="doc-path-card" href="./pqc.html">
    <span class="doc-path-label">gmkitx/pqc</span>
    <strong>后量子密码与 X25519</strong>
    <small>NIST FIPS 203 ML-KEM-768/1024、FIPS 204 ML-DSA-65/87 与 X25519。</small>
  </a>
  <a class="doc-path-card" href="./hybrid.html">
    <span class="doc-path-label">gmkitx/hybrid</span>
    <strong>混合加密与 GMH1</strong>
    <small>SM2-MLKEM768、X25519-MLKEM768 混合 KEM 与跨语言 GMH1 混合信封。</small>
  </a>
</div>

核对某个已发布版本的函数签名和类型时，查看 [TypeDoc 签名索引](/api/typescript/)。

## 安装

```bash
npm install gmkitx@0.12.0
```

发布包支持 Node.js 18+、ESM、CommonJS 和浏览器 IIFE，自带 TypeScript 声明。按需加载时，可从 `gmkitx` 包根或下列六个公开子路径导入。

<ApiTable label="gmkitx 发布入口与子路径" min-width="68rem">

| 环境 / 子路径 | 导入方式 | 发布文件 | 说明 |
|:--|:--|:--|:--|
| 聚合根入口（ESM） | `import { sm3Digest, aes256GcmSeal } from 'gmkitx'` | `dist/index.js` | 包含全部国密与现代/后量子命名空间及具名导出 |
| 国密子路径 | `import { sm2Sign, sm3Digest, sm4Encrypt } from 'gmkitx/gm'` | `dist/gm.js` | 仅含 SM2/SM3/SM4/ZUC 与 `SM2Sm4Hybrid`，不含后量子模块体积 |
| 统一字节哈希子路径 | `import { sm3DigestBytes, sha256Bytes, sha3_256 } from 'gmkitx/hash'` | `dist/hash.js` | 统一原始字节输出，覆盖 SM3、SHA-2、SHA-3、SHAKE 与 HMAC |
| 认证加密子路径 | `import { aes256GcmSeal, xchacha20Poly1305Seal } from 'gmkitx/aead'` | `dist/aead.js` | 使用原始字节，提供同步和异步接口 |
| SHA-3 与 KDF 子路径 | `import { sha3_256, hkdf, argon2id } from 'gmkitx/kdf'` | `dist/kdf.js` | 使用原始字节，含 `HKDF-SM3` 与 `Argon2id` |
| 后量子与 X25519 子路径 | `import { mlKem768Keygen, mlDsa65Sign, x25519Keygen } from 'gmkitx/pqc'` | `dist/pqc.js` | NIST FIPS 203/204 与 RFC 7748 |
| 混合加密子路径 | `import { sm2MlKem768Keygen, hybridSeal } from 'gmkitx/hybrid'` | `dist/hybrid.js` | 混合 KEM 与 `GMH1` 加密信封 |
| CommonJS | `const aead = require('gmkitx/aead')` | `dist/*.cjs` | 所有公开子路径均同步提供 `.cjs` 与 `.d.cts` |
| 浏览器脚本 | `GMKit.sm3Digest('abc')` | `dist/index.global.js` | 全局对象名固定为 `GMKit` |

</ApiTable>

应用只使用 `package.json#exports` 声明的上述子路径，不深度导入内部 `dist/chunk-*` 或 `src/*`。

## 30 秒确认安装正确

<!-- code-sample id="api-typescript-index-01" steps="计算摘要|固定向量断言" -->
```ts
import { sm3Digest } from 'gmkitx';

// 1. 计算摘要：使用标准输入 abc 计算 SM3。
const expected = '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0';
const actual = sm3Digest('abc');

// 2. 固定向量断言：摘要必须与标准结果完全一致。
if (actual !== expected) {
  throw new Error(`SM3 vector mismatch: ${actual}`);
}
```

这个固定向量同时检查包入口、UTF-8 文本路径和摘要输出，不涉及随机源。随后按 [TypeScript 使用手册](/manual/typescript/) 完成随机源、SM2 签名和 SM4-GCM 认证失败测试。

## 三种主线使用方式

### 1. 具名导出：应用代码首选

<!-- code-reference -->
```ts
import {
  CipherMode,
  getRandomBytes,
  sm2GenerateKeyPair,
  sm2Sign,
  sm2Verify,
  sm3Digest,
  sm4Decrypt,
  sm4Encrypt,
} from 'gmkitx';
```

带算法前缀的名称在调用点就能看出归属，也利于静态分析和 tree-shaking。类型使用 `import type`，避免把纯类型误当运行时值：

<!-- code-reference -->
```ts
import type { KeyPair, SM4Options } from 'gmkitx';
```

### 2. 算法命名空间：按模块组织

根入口导出十个算法命名空间对象：`sm2`、`sm3`、`sm4`、`zuc`、`sha`、`hash`、`aead`、`kdf`、`pqc`、`hybrid`。每个对象聚合同模块公开函数，适合按职责注入或分组检索。

<!-- code-sample id="api-typescript-index-04" steps="生成密钥|计算摘要|长度断言" -->
```ts
import { sm2, sm3 } from 'gmkitx';

// 1. 生成密钥：通过 SM2 命名空间取得算法入口。
const keys = sm2.generateKeyPair();

// 2. 计算摘要：通过 SM3 命名空间计算 abc 的摘要。
const digest = sm3.digest('abc');

// 3. 长度断言：SM3 的 Hex 输出固定为 64 个字符。
if (digest.length !== 64) throw new Error('SM3 output length mismatch');
```

命名空间中的短名称不是弃用别名。例如 `sm2.sign`、`sm3.digest` 是正常成员；只有包根的无算法前缀 `sign`、`digest` 等旧名称被弃用。

### 3. 类：保存配置或增量状态

<!-- code-reference -->
```ts
import { SM2, SM3, SM4, SHA256, ZUC } from 'gmkitx';
```

<ApiTable label="TypeScript 类的状态用途" min-width="66rem">

| 类 | 保存什么 | 复用时要注意什么 |
|:--|:--|:--|
| `SM2` | 可选私钥、公钥 | 实例可能持有长期密钥；身份和签名格式仍按每次调用传入 |
| `SM3` | 增量摘要状态、输出格式 | `digest()` 后自动清空消息状态，输出格式保留 |
| `SM4` | key、mode、padding、IV/nonce | 不自动更换 nonce；GCM/CCM/CTR 复用前必须更新 IV |
| `ZUC` | key、IV | 每次运算从同一 key/IV 起点重建；不会自动推进或换 IV |
| `SHA256/384/512` | 增量摘要状态、输出格式 | `digest()` 后自动清空消息状态 |

</ApiTable>

可变类不要跨异步任务共享。具体构造器、setter、reset 和生命周期见对应算法页。

## 浏览器脚本

不经过 bundler 时可加载固定版本的 IIFE：

```html
<script src="https://cdn.jsdelivr.net/npm/gmkitx@0.12.0/dist/index.global.js"></script>
<script>
  // 1. 准备固定向量：浏览器样例使用公开的 SM3 abc 结果。
  const expected = '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0';

  // 2. 计算摘要：IIFE 构建通过全局 GMKit 对象调用 SM3。
  const actual = GMKit.sm3Digest('abc');

  // 3. 固定向量断言：结果不一致时立即终止页面自检。
  if (actual !== expected) throw new Error('SM3 browser vector mismatch');
</script>
```

生产页面固定完整版本，不使用浮动版本 URL。还应设置合适的 CSP，并按部署流程校验第三方脚本完整性；页面脚本一旦遭到 XSS，JavaScript 中的明文和密钥都可能被读取。

## 运行环境检查

现代 Node 和浏览器通常已有 UTF-8 与 Web Crypto。受限小程序需要在应用启动时检查并注入宿主能力：

<!-- code-sample id="api-typescript-index-08" steps="启用严格随机策略|检查密码能力|检查文本能力" -->
```ts
import {
  configureRNG,
  getEnvReport,
  getRandomBytes,
} from 'gmkitx';

// 1. 启用严格随机策略：没有安全随机源时禁止继续运行（小程序兼容路径无需启用 strict）。
configureRNG('strict');

// 2. 检查密码能力：实际取样一次以确认当前实例的随机源（含 setCustomRNG、WebCrypto 或 Node crypto）可用。
getRandomBytes(16).fill(0);

// 3. 检查文本能力：缺失原生编码器时在存在控制台的环境记录 fallback。
const env = getEnvReport();
if ((!env.hasTextEncoder || !env.hasTextDecoder) && typeof console?.warn === 'function') {
  console.warn('当前宿主将使用内部 UTF-8 fallback，或需要注入 TextCodec');
}
```

Node 18+ 在 ESM 条件入口与 CommonJS 下均会预注册 `node:crypto`，`getEnvReport()` 会同时反映 `hasNodeCrypto: true` 与 `hasWebCrypto`。浏览器打包环境与受限小程序中 `hasNodeCrypto` 为 `false`。随机源与 `TextCodec` 的精确优先级见 [公共类型与工具](./common.html)。

## 输入与返回值总则

<ApiTable label="TypeScript API 总体约定" min-width="70rem">

| 情况 | 约定 | 例外或下一步 |
|:--|:--|:--|
| 消息 `string` | UTF-8 | key、IV、nonce、密文等字段按具体参数的 Hex/Base64 约定 |
| 原始二进制 | `Uint8Array` | 不要经过字符串中转 |
| 输出编码 | 没有跨算法统一默认值 | 每个函数页列出确切默认值；跨系统调用显式传格式 |
| 文本解密 | 返回 `string` | 二进制使用 `sm2DecryptBytes`、`sm4DecryptBytes`、`zucDecryptBytes` |
| SM2 验签不接受 | 返回 `false` | 0.12.0 的 TypeScript SM2 验签会把解析和参数错误一并收敛为 `false` |
| AEAD 认证失败 | 抛出 `Error` | 不返回未认证明文 |
| 其他参数错误 | 抛出 `Error` | 不使用 `null` 作为通用失败值 |

</ApiTable>

稳定协议必须保存格式、算法模式、字段长度和版本，调用时显式传 `InputFormat`、签名格式或密文排列。自动识别规则只在[旧系统迁移](/manual/migration.html#密文和签名自动识别)中使用。

## 错误处理示例

<!-- code-sample id="api-typescript-index-09" steps="准备输入|SM2 签名|SM2 验签|篡改断言" -->
```ts
import {
  sm2GenerateKeyPair,
  sm2Sign,
  sm2Verify,
} from 'gmkitx';

// 1. 准备输入：正常订单与金额被修改的订单分开保存。
const keys = sm2GenerateKeyPair();
const message = 'order=GMKIT-DEMO-0001&amount=88.00';
const receivedMessage = 'order=GMKIT-DEMO-0001&amount=99.00';

// 2. SM2 签名：签名端固定 userId 和 DER 编码。
const signature = sm2Sign(keys.privateKey, message, {
  userId: 'merchant@gmkit.cn',
  signatureFormat: 'der',
});

// 3. SM2 验签：签名不匹配、解析错误或参数非法都会返回 false。
const verified = sm2Verify(keys.publicKey, receivedMessage, signature, {
  userId: 'merchant@gmkit.cn',
  signatureFormat: 'der',
  inputFormat: 'hex',
});

// 4. 篡改断言：金额变化后不得验证成功。
if (verified) throw new Error('tampered order must not verify');
```

`sm2Verify` 对验签失败统一返回 `false`。如需区分格式错误，请在验签前检查输入。其他算法的失败行为各不相同，例如 SM4-GCM 的 tag 错误会抛异常。

## 兼容导入

<details>
<summary>只在迁移整体导入的旧代码时展开</summary>

包命名空间导入会取得全部根导出：

<!-- code-sample id="api-typescript-index-06" steps="计算摘要" -->
```ts
import * as gmkit from 'gmkitx';

// 1. 计算摘要：包命名空间中使用带算法前缀的公开名称。
const digest = gmkit.sm3Digest('abc');
```

默认聚合导出为旧整体导入和 IIFE 兼容保留：

<!-- code-sample id="api-typescript-index-07" steps="计算摘要" -->
```ts
import GMKit from 'gmkitx';

// 1. 计算摘要：默认聚合导出只用于迁移旧整体导入。
const digest = GMKit.sm3Digest('abc');
```

新 ESM/CommonJS 代码使用具名导出。无算法前缀的 `sign`、`digest` 等名称和完整替代表见[旧系统迁移](/manual/migration.html#typescript-无前缀别名)。

</details>

## 已发布版本签名

本说明书解释用途、约束和案例。需要核对某个历史 npm 制品的逐成员 TypeScript 签名时，从 [已发布版本签名索引](/api/#已发布版本签名索引) 选择与 lockfile 相同的版本。

## 接下来

- [TypeScript 使用手册](/manual/typescript/)：按业务任务完成环境自检、签名和认证加密闭环
- [跨语言公共约定](/api/common.html)：统一编码、错误和安全边界
- [常见问题与故障排查](/guide/troubleshooting.html)
- [安全边界](/guide/security.html)
