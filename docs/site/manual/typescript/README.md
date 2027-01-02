---
title: TypeScript 使用手册
description: 按任务使用 gmkitx 0.12.0 的国密、认证加密、摘要、密钥派生、后量子密码与 GMH1 信封。
pageInfo: false
contributors: false
editLink: false
icon: code
category:
  - 使用手册
  - TypeScript
tag:
  - gmkitx
  - Node.js
  - 浏览器
---

# TypeScript 使用手册

本手册对应 `gmkitx 0.12.0`。[按任务阅读](#按任务阅读)可找到完整的业务示例，[常用入口](#常用入口)列出各子路径和常用函数。

## 安装

发布包支持 Node.js 18+。在项目目录中安装依赖，并将锁定文件一同提交。

```bash
npm install gmkitx@0.12.0
```

<ApiTable label="TypeScript 加载方式" min-width="58rem">

| 环境 | 写法 | 入口文件 | 约束 |
|:--|:--|:--|:--|
| ESM / TypeScript | `import { sm3Digest } from 'gmkitx'` | `dist/index.js` | 包声明 `sideEffects: false`，支持按具名导出使用 |
| CommonJS | `const { sm3Digest } = require('gmkitx')` | `dist/index.cjs` | Node.js 18 及以上 |
| 浏览器脚本 | `GMKit.sm3Digest('abc')` | `dist/index.global.js` | 全局对象名固定为 `GMKit`，页面必须由 HTTPS 提供安全随机源 |

</ApiTable>

在浏览器中使用全局对象时，可用以下脚本固定版本。

```html
<script src="https://cdn.jsdelivr.net/npm/gmkitx@0.12.0/dist/index.global.js"></script>
```

不要深度导入未写入 `exports` 的 `dist/*` 文件。稳定的包入口只有 `gmkitx`、`gmkitx/{gm,hash,aead,kdf,pqc,hybrid}` 和 `gmkitx/package.json`。

## 首次运行

将下面的 Node.js 示例保存为 `gmkit-check.mjs`，运行 `node gmkit-check.mjs`。12 字节随机值用于验证安全随机源是否可用。业务代码还需约定 nonce 的保存和去重方式。

<!-- code-sample id="manual-ts-start" steps="检查运行环境|配置随机源|计算固定向量|非法参数断言" -->
```js
import assert from 'node:assert/strict';
import { configureRNG, getEnvReport, getRandomBytes, sm3Digest } from 'gmkitx';

<!-- @include: ../../examples/node/manual-typescript-start.mjs#manual-ts-start -->

console.log('TypeScript manual start example passed');
```

通过所有检查后，终端会显示以下信息。

```text
TypeScript manual start example passed
```

## 开始前固定四条数据规则

1. 业务字符串按 UTF-8 处理，任意二进制使用 `Uint8Array`。
2. key、IV、nonce、公钥、私钥的字符串形式按各 API 规定使用 Hex。
3. 密文、签名和 tag 进入协议时，明确保存 `hex` 或 `base64`，接收端传入对应 `InputFormat`。
4. 正式环境在首次随机操作前调用 `configureRNG('strict')`。没有 CSPRNG 时让进程启动失败，不继续生成密钥、签名或 nonce。

## 按任务阅读

<div class="doc-path-grid">
  <a class="doc-path-card" href="/manual/typescript/data.html"><span class="doc-path-label">基础</span><strong>数据、编码与错误</strong><small>先固定 UTF-8、字节、Hex、Base64 和失败语义。</small></a>
  <a class="doc-path-card" href="/manual/typescript/sm2.html"><span class="doc-path-label">身份与密钥</span><strong>SM2</strong><small>签名验签、小数据加解密、公钥处理和密钥交换。</small></a>
  <a class="doc-path-card" href="/manual/typescript/digest-hmac.html"><span class="doc-path-label">摘要与认证</span><strong>SM3、SHA-2、HMAC</strong><small>固定向量、共享密钥认证和增量摘要。</small></a>
  <a class="doc-path-card" href="/manual/typescript/sm4.html"><span class="doc-path-label">业务数据</span><strong>SM4</strong><small>先完成 GCM，再按既有协议选择 CCM 或非 AEAD 模式。</small></a>
  <a class="doc-path-card" href="/manual/typescript/zuc.html"><span class="doc-path-label">协议指定</span><strong>ZUC</strong><small>密钥流、EEA3、EIA3 和 bitLength。</small></a>
  <a class="doc-path-card" href="/manual/typescript/advanced.html"><span class="doc-path-label">受限环境</span><strong>高级能力</strong><small>自定义 RNG、TextCodec、ASN.1 和低层状态。</small></a>
</div>

## 常用入口

一次性操作优先使用具名导出。下表的函数名可以直接在对应 API 页中查找。

| 模块与导入路径 | 常用入口 |
|:--|:--|
| [公共工具](/manual/typescript/api/common.html) · `gmkitx/gm` | `configureRNG`、`getEnvReport`、`hexToBytes`、`bytesToBase64` |
| [SM2](/manual/typescript/api/sm2.html) · `gmkitx/gm` | `sm2GenerateKeyPair`、`sm2Sign`、`sm2Verify`、`sm2Encrypt`、`sm2Decrypt`、`sm2KeyExchange` |
| [SM3](/manual/typescript/api/sm3.html) · `gmkitx/gm` | `sm3Digest`、`sm3Hmac` |
| [SM4](/manual/typescript/api/sm4.html) · `gmkitx/gm` | `sm4Encrypt`、`sm4Decrypt`、`sm4DecryptBytes` |
| [ZUC](/manual/typescript/api/zuc.html) · `gmkitx/gm` | `zucEncrypt`、`zucDecryptBytes`、`zucKeystream`、`zucKeystreamWords`、`eea3Encrypt`、`eia3` |
| [SHA-2 与 HMAC](/manual/typescript/api/sha.html) / `gmkitx` | `sha256`、`sha384`、`sha512`、`hmacSha256` |
| [统一字节哈希](/manual/typescript/api/hash.html) / `gmkitx/hash` | `sm3DigestBytes`、`sha256Bytes`、`sha256BytesAsync`、`sha3_256`、`shake256` |
| [认证加密](/manual/typescript/api/aead.html) · `gmkitx/aead` | `aes256GcmSeal`、`aes256GcmOpen`、`chacha20Poly1305Seal`、`xchacha20Poly1305Seal` |
| [SHA-3、SHAKE 与密钥派生](/manual/typescript/api/kdf.html) · `gmkitx/kdf` | `sha3_256`、`shake256`、`hkdf`、`pbkdf2`、`argon2id` |
| [后量子密码与 X25519](/manual/typescript/api/pqc.html) · `gmkitx/pqc` | `mlKem768Keygen`、`mlKem768Encapsulate`、`mlDsa65Sign`、`mlDsa65Verify`、`x25519SharedSecret` |
| [混合密钥封装与 GMH1](/manual/typescript/api/hybrid.html) · `gmkitx/hybrid` | `sm2MlKem768Keygen`、`hybridSeal`、`hybridOpen` |

处理分块数据时可使用 `SM3`、`SHA256`、`SHA384` 或 `SHA512` 的增量接口。需要保留密钥、配置或会话状态时，可使用 `SM2`、`SM4` 或 `ZUC` 实例。使用 GCM 时，同一密钥下每条消息都需使用不同的 nonce。

兼容已发布的旧接口时，请查阅[旧系统迁移](/manual/migration.html)。

## 对接完成条件

- 固定向量通过，运行环境报告符合部署要求。
- 每个外部字符串字段都有明确编码，不依赖内容猜测格式。
- 签名验签同时保存 `userId`、签名结构和外层编码。
- 认证加密同时保存 nonce、AAD 约定、ciphertext、tag、编码和 schema 版本。
- 测试覆盖正确输入、篡改输入和格式非法输入。

可在 [TypeScript API 说明书](/manual/typescript/api/)核对参数和默认值，在 [TypeDoc 签名索引](/api/typescript/)对照已发布版本。
