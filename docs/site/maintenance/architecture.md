---
title: Monorepo 架构与模块边界
description: 说明 packages、apps、docs、vectors 的职责、依赖方向和公共边界。
icon: sitemap
order: 1
category: [项目维护, 架构]
tag: [Monorepo, TypeScript, Java, 模块边界]
---

# Monorepo 架构与模块边界

GMKit 在同一仓库维护 TypeScript、Java、Rust、文档和 Studio 应用。各语言独立管理 API、依赖和构建产物，通过共享向量与跨进程测试核对协议。

## 仓库结构

```text
gmkit/
├── packages/
│   ├── ts/                 # npm 包 gmkitx（含根入口、6 个子路径与 Node ESM 条件入口）
│   ├── java/               # Maven 多模块工程（gmkit / gmkit-sm9 / gmkit-message / gmkit-bom）
│   └── rust/               # Rust 工作区（gmkit / gmkit-sm9 / gmkit-asn1 / gmkit-message 与 FFI/Wasm 桥接）
├── docs/
│   ├── site/               # VuePress 全项目文档门户与可执行示例
│   └── API_STABILITY.md    # 项目级 API 稳定性策略
├── apps/
│   └── gmkit-studio/       # GMKit Studio V5 Vue3 工具站
├── vectors/                # Java/TypeScript 共享互操作数据
├── scripts/                # 仓库级验证和 native 构建脚本
├── .github/workflows/      # CI、parity、文档和发布工作流
├── package.json            # npm workspace 与统一命令
└── package-lock.json       # workspace 唯一依赖锁文件
```

`packages/ts` 和 `packages/java` 是可发布算法实现；`docs/site`、`apps/gmkit-studio` 和仓库脚本不进入 npm 或 Maven 主包。根级 `vectors` 是测试协议，不是运行时依赖。

## 文档源码边界

```text
docs/site/
├── guide/                  快速入门和环境排查
├── manual/typescript/      TypeScript 任务手册
│   └── api/                TypeScript 中文 API 详解
├── manual/java/            Java 任务手册
│   └── api/                Java 中文 API 详解
├── algorithms/             算法、协议字段和标准证据
├── api/                    API 门户、公共约定和覆盖清单
├── integrations/           第三方语言或框架集成示例
├── extensions/             可独立发布的未来扩展包契约
├── maintenance/            项目维护和发布说明
├── examples/               由文档 CI 实际执行的示例源码
└── catalog/                制品、版本和文档入口注册表
```

`manual/<language>/api/` 是面向开发者的中文逐成员说明；`api/<language>/` 是自动生成签名索引的稳定入口。TypeDoc 和 Javadoc 的 HTML 只在构建时写入 `.vuepress/public/api/`，不会与手写 Markdown 混放。旧 API 说明 URL 通过 redirect 配置迁移到 `manual/<language>/api/`，生成索引 URL 和历史版本 URL 保持独立。

## TypeScript 包

```text
packages/ts/
├── src/
│   ├── crypto/             # SM2、SM3、SM4、ZUC、SHA-2/3、AEAD、KDF、PQC 与 Hybrid 实现
│   ├── core/               # 编解码、随机源、ASN.1 与宿主原生后端路由（无依赖分层）
│   ├── subpaths/           # gmkitx/gm 子路径聚合
│   ├── node-entries/       # Node 18+ ESM 条件入口（预注册局部 node:crypto）
│   ├── types/              # 公共常量与类型
│   └── index.ts            # 根聚合入口
├── test/                   # 单测、标准向量、负向和互操作测试
├── bench/                  # Vitest benchmark 场景
└── dist/                   # 浏览器 ESM、Node ESM、CJS、IIFE 和 .d.ts / .d.cts 类型声明
```

### 依赖方向

```mermaid
flowchart LR
  Entry["src/index.ts"] --> Algorithms["crypto/*"]
  Entry --> Core["core/*"]
  Entry --> Types["types/*"]
  Algorithms --> Core
  Algorithms --> Types
  SM2["crypto/sm2"] --> Curves["@noble/curves"]
  SHA["crypto/sha"] --> Hashes["@noble/hashes"]
```

- `src/index.ts` 决定 npm 公共导出面。业务代码不应导入未由包 `exports` 开放的内部路径。
- 算法层可以依赖 `core` 和 `types`；公共工具层不得反向依赖算法模块。
- SM2 曲线运算委托给 `@noble/curves`，SHA/HMAC-SHA 委托给 `@noble/hashes`；SM3、SM4 和 ZUC 主流程位于本仓库。发布构建把 noble 代码内联到 ESM/CJS/IIFE，并随包附带 MIT 声明，因此消费者不再承担 noble 的 Node engine 和类型依赖。
- 每个算法同时提供函数式入口和类入口，但两者必须共享实现和错误语义，不能形成两套算法代码。

### 一次调用的处理链

1. 顶层具名导出或算法命名空间接收调用。
2. `core/utils.ts` 按显式格式解析文本、hex、base64 或字节输入。
3. 算法模块校验 key、IV/nonce、模式、长度和格式参数。
4. 核心算法只处理确定的字节语义。
5. 返回值按 `OutputFormat` 编码；AEAD 使用结构化的 `ciphertext` 与 `tag`。

文本解密和二进制解密有意分开。`sm2DecryptBytes`、`sm4DecryptBytes`、`zucDecryptBytes` 不经过 UTF-8，避免任意字节被不可逆替换。

## Java 工程

| 模块 | 发布边界 |
|:--|:--|
| `gmkit` | SM2、SM3、SM4、ZUC、现代 AEAD/哈希/KDF、PQC 和混合加密的 Java 主包 |
| `gmkit-bom` | Maven 依赖版本对齐（覆盖 `gmkit`、`gmkit-sm9`、`gmkit-message`） |
| `gmkit-sm9` | Java 8+ 的独立 SM9 API 与协议实现。依赖 BC 1.87，标准包不附带动态库 |
| `gmkit-message` | Java 8+ 的 `GB/T 35275-2026`（SM2）与 `GB/T 47471-2026`（SM9）国标消息模块 |
| `gmkit-benchmarks` | JMH 基准，不是业务运行时依赖，不参与 Maven Central 发布 |

主包、SM9 独立包与消息包都依赖 `org.bouncycastle:bcprov-jdk18on:1.87`。Java 8 根类提供基础实现。JDK 9+ 可按类加载对应的多版本实现。标准 SM9 后端在 JVM 内使用 BC 的群运算、配对和 SM3、SM4 等原语。协议与密钥生命周期由 GMKit 管理，应用无需配置原生访问。

## Rust 与可选桥接

`packages/rust` 工作区维护独立的 `gmkit`、`gmkit-sm9`、`gmkit-asn1` 与 `gmkit-message` 库，可独立编译测试，尚未对外发布到 crates.io。各桥接与 Wasm 产物的职责边界分开：

- `gmkit-sm9-ffi`（`gmkitsm9`）提供可选的 Java SM9 JNI 和 FFM 动态库（含 v2 操作 15/16 导入私钥身份核验）。选择该部署路径时需提供同版本目标架构动态库。
- `gmkit-sm9-wasm` 轻量 Wasm 仅提供公开 KEM 密文点与 DER 之间的转换。
- `gmkit-ffi` 配合 `gmkit.mjs` 提供通用 C ABI 与浏览器/Node Wasm 一次性调用（覆盖国密原语及单签/单接收者写入范围的国标消息接口），没有对外发布 `gmkitx/sm9` npm 子路径。

Java 与 Rust 通过 `vectors/sm9.json` 和跨进程互通测试核对 SM9 行为。原生桥接和 Wasm 都不进入 Maven 标准 JAR 的运行时依赖。

## 跨语言边界

Java 和 TypeScript 不共享源码，也不承诺类名、参数对象或 ABI 相同。两端只在明确的协议字段上对齐：

| 算法 | 共享协议字段 |
|:--|:--|
| SM2 | userId、C1 排列、公钥表示、raw/DER、输入输出编码 |
| SM3 | 原始字节、UTF-8 约定和摘要编码 |
| SM4 | mode、padding、IV/nonce、AAD、tag 和 tag 长度 |
| ZUC | key、IV、COUNT、BEARER、DIRECTION 和消息 bit length |

`vectors/interop.json` 由两端测试消费。带标准来源的 case 可作为外部固定向量证据；`project` case 只能证明两端在已固定参数下输出一致，不能用项目自身输出证明算法正确。

## 随机源与兼容层

密钥生成、SM2 加密和 SM2 签名通过统一随机源入口取随机数。默认策略为 `warn`，用于兼容缺少 Web Crypto 的旧小程序：运行时发出一次警告后使用非密码学降级源。安全敏感环境应启用 `configureRNG('strict')`，受限平台应通过 `setCustomRNG()` 注入平台 CSPRNG。

无算法前缀的旧顶层名称仍在 `src/index.ts` 导出并标记 deprecated。兼容层只转发到推荐 API，不维护旧算法分支。SM2 的空 `userId` 同样保留历史回落语义；这类行为属于版本兼容协议，不能在小版本中静默改变。

## 测试分层

| 层级 | 主要证据 | 不能证明的内容 |
|:--|:--|:--|
| 单元与属性测试 | 边界、往返、状态转换、错误输入 | 全部协议组合正确 |
| 外部标准向量 | 指定算法和指定参数的固定结果 | 未覆盖模式或部署安全 |
| Java/TS parity | 共享载荷的跨语言一致性 | API/ABI 相同或独立正确性 |
| 外部语言 fixture | 文档中的固定依赖示例可编译运行 | 外部库全部 API 可互操作 |
| 可选原生构建 CI | JNI、FFM 桥接可在目标环境中加载和运行 | 未受测的系统与 CPU 组合可用 |

发布前命令和 CI 责任见[发布流程](/maintenance/publishing)，算法安全边界见[安全使用指南](/guide/security)。

## 修改规则

1. 新增公开 API 时更新 `src/index.ts`、类型测试、API 清单和 CHANGELOG。
2. 修改确定性算法结果时同时提供外部证据，并运行完整 parity。
3. 修改协议默认值时先判断是否破坏旧调用；兼容行为不能由“标准推荐”直接覆盖。
4. 新增跨语言示例必须有锁定依赖和失败退出的 fixture，并进入 docs CI。
5. 扩展可选 SM9 原生平台时，补齐对应构建、资源与 SHA-256 清单及实际消费测试。标准 Maven 制品应单独验证默认 Java 后端，并检查包内没有遗留的动态库。

## 构建产物

TypeScript 发布浏览器 ESM、Node ESM 条件入口、CommonJS、浏览器 IIFE 和 `.d.ts` / `.d.cts`（含根入口与 6 个公开子路径）。Java 通过 Maven Central 发布 parent、BOM、主 JAR、`gmkit-sm9` 标准 JAR 与 `gmkit-message` JAR。文档站、Studio 与可选原生构建分别维护。

- [公共 API 覆盖数据](/api/public-api)
- [共享互操作向量](/standards/interop-vectors)
- [项目支持范围](/maintenance/reports/support-scope)
