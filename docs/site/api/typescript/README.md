---
title: TypeScript 生成签名索引
description: 由 TypeDoc 从 gmkitx 公共入口生成的 TypeScript 签名、类型和成员索引。
pageInfo: false
contributors: false
editLink: false
icon: code
category:
  - API 说明书
  - TypeScript
tag:
  - TypeDoc
  - 生成索引
---

# TypeScript 生成签名索引

要查已发布 npm 包的函数签名、类型和类成员，请打开[已发布版本签名索引](/api/#已发布版本签名索引)，在 **npm / TypeDoc** 中选择锁定文件记录的版本。

## 中文 API 说明

[TypeScript API 说明书](/manual/typescript/api/#api-目录)给出了公开子路径、默认值、编码和失败行为。也可以直接进入具体模块。

- [公共类型与工具](/manual/typescript/api/common.html)、[SM2](/manual/typescript/api/sm2.html)、[SM3](/manual/typescript/api/sm3.html)、[SM4](/manual/typescript/api/sm4.html) 和 [ZUC](/manual/typescript/api/zuc.html)。
- [SHA-2](/manual/typescript/api/sha.html)、[认证加密](/manual/typescript/api/aead.html)、[SHA-3、SHAKE 与密钥派生](/manual/typescript/api/kdf.html)。
- [ML-KEM、ML-DSA 与 X25519](/manual/typescript/api/pqc.html)、[GMH1 混合信封](/manual/typescript/api/hybrid.html)。

## 生成内容

TypeDoc 根据对应的 `ts-vX.Y.Z` 标签生成，列出 `packages/ts/src/index.ts` 的公共导出。子路径可用的名称请对照[导入方式](/manual/typescript/api/#安装)。涉及跨端数据时，另请核对[协议字段与编码](/manual/interoperability.html)。
