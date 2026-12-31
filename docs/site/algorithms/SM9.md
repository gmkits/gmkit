---
title: SM9 标识密码算法
description: 说明 Java SM9 的采用前提、身份与密钥角色、平台限制和标准验证证据。
icon: key
order: 5
category: [算法]
tag: [SM9, Java, FFM, JNI, KEM, KEX]
---

# SM9 标识密码算法

SM9 让发送方用接收者的身份和可信的主公钥加密消息或封装密钥。用户私钥由密钥生成中心（KGC）按身份派生。双方也可以通过密钥交换协商会话密钥。

Java 独立制品 `cn.gmkit:gmkit-sm9:0.11.0` 提供一次性与流式签名、验签、基于身份的加密（IBE）、密钥封装（KEM）、密钥交换（KEX）和 PEM 导入导出。`gmkitx 0.10.3` 暂不提供 SM9。

<div class="doc-path-grid doc-path-grid-compact">
  <a class="doc-path-card" href="/manual/java/api/sm9.html">
    <span class="doc-path-label">Java / gmkit-sm9</span>
    <strong>SM9 API 说明书</strong>
    <small>依赖、后端诊断、签名、IBE、KEM、密钥交换、PEM 和可执行案例。</small>
  </a>
  <a class="doc-path-card" href="#验证证据">
    <span class="doc-path-label">Rust / Pure-Java</span>
    <strong>标准对标证据</strong>
    <small>固定派生向量、FFM / JNI / 纯 Java 双向互通与五平台聚合 JAR 分层验收。</small>
  </a>
</div>

## 采用前先回答五个问题

<ApiTable label="SM9 采用前提" min-width="72rem">

| 主题 | 项目必须明确的答案 | GMKit 不负责的部分 |
|:--|:--|:--|
| 对端协议 | 对端实现、身份字节、签名/密文/PEM 格式 | 不保证未测试实现自动互操作 |
| KGC | 主私钥生成、隔离、备份、轮换和审计 | 不提供 KGC 服务或 HSM 托管 |
| 身份体系 | 登记、派生、分发、注销和重新签发 | 不提供身份目录与吊销协议 |
| 部署平台 | OS/CPU、JVM 版本、原生访问参数或纯 Java 性能预算 | 需业务方根据吞吐评估启用本地库还是纯 Java 引擎 |
| 合规与运营 | 适用标准、准入要求、灾备和密钥职责分离 | 文档与测试不构成认证结论 |

</ApiTable>

SM9 的接入成本主要来自密钥基础设施、身份治理、对端生态和本地动态库运维。是否采用应依据协议要求和部署条件评估，不应只因 API 可以调用就引入。

## 身份与密钥角色

<ApiTable label="SM9 身份与密钥角色" min-width="70rem">

| 角色 | 是否保密 | 可以做什么 | 不可以做什么 |
|:--|:--:|:--|:--|
| KGC 主私钥 | 是 | 为身份派生用户私钥；导出时使用口令加密 PEM | 不能分发给普通验签方或加密方 |
| 公开主密钥 | 否 | 验证身份签名，或为指定身份执行 IBE 加密与 KEM 封装 | 不能派生用户私钥 |
| 身份绑定的用户私钥 | 是 | 执行该身份的签名、IBE 解密、KEM 解封或密钥交换 | 不能改绑到另一个身份 |
| 身份字符串 | 通常公开 | 参与派生、验签和加解密 | 不能在协议不同层随意 trim、改大小写或归一化 |

</ApiTable>

身份按 UTF-8 原样转换。首尾空格会进入身份字节，全空白身份会被拒绝；派生、验签和 IBE 两端必须使用完全相同的字节。中文、emoji 和非 BMP 字符由 Java/JNI 测试覆盖，业务协议仍应明确 Unicode 规范化策略。

## 功能和数据边界

<ApiTable label="SM9 功能与限制" min-width="70rem">

| 能力 | 当前行为 | 需要写入协议的内容 |
|:--|:--|:--|
| 签名 | DER 编码，支持压缩和未压缩签名点 | 身份 UTF-8、消息字节、点格式 |
| IBE 旧入口 | 1–255 字节明文，完整 DER 最多 367 字节 | 未压缩 XOR，写入历史 HMAC，v2 后端兼读标准 SM3 |
| IBE 选项式入口 | 1 字节到 16 MiB 明文，完整 DER 最多 16,777,365 字节 | 接收身份、四种方案之一、认证策略与点格式 |
| KEM | 派生 1–1024 字节密钥，只传密文点 | 密钥长度，以及裸点或 DER 编码 |
| 密钥交换 | 使用 `hid=0x03`，派生 1–1024 字节密钥 | 双方身份、角色、长度和是否启用双向确认 |
| PEM | 支持文件与内存，私钥使用口令加密 PEM | 口令策略、文件权限、路径编码和轮换 |
| 流式签名 | 多次 `update` 后 `sign` 或 `verify`，可 `reset` 复用 | 分块顺序，并发任务各用独立上下文 |

</ApiTable>

**密钥长度只计密钥本身。** 以派生 32 字节的 KEM 为例，未压缩的密文点是 65 字节，使用 DER `SM9KeyBlob1` 则是 68 字节。完整 `SM9KeyPackage` 是 104 字节，其中含明文密钥，只能用于受保护的本地归档。选择压缩点时，线上裸点为 33 字节。

IBE 的两种 CBC 方案共享 `EnType=2`。双方必须约定是固定全零 IV，还是把随机 IV 写在 `C2` 开头。后者的认证值覆盖 IV。详见 [Java SM9 使用手册](/manual/java/sm9.html)。

## 大数据采用混合加密

SM9 的单次 IBE 接口不定义文件格式。需要用 IBE 保护已有会话密钥时，可以按以下流程设计协议。

1. 生成随机 16 字节 SM4 会话 key。
2. 使用 SM4-GCM 或 CCM 认证加密业务数据。
3. 使用接收方身份和 SM9 公开主密钥保护会话 key。
4. 在载荷中记录版本、身份、SM4 mode、nonce、AAD、ciphertext、tag 和 SM9 密文编码。

如需直接派生会话密钥，也可改用 KEM。调用方需定义字段顺序、长度、编码和升级规则。

## 受支持平台

聚合 JAR 为每个平台提供一个 Rust 动态库，同时支持 JNI 和 FFM。使用原生后端时只加载当前平台的库。

<ApiTable label="SM9 本地动态库平台" min-width="68rem">

| 平台标识 | 系统与架构 | JNI / FFM 动态库 |
|:--|:--|:--|
| `linux-x86_64` | Linux x86-64 | `libgmkitsm9.so` |
| `linux-aarch64` | Linux AArch64 | `libgmkitsm9.so` |
| `darwin-x86_64` | macOS Intel | `libgmkitsm9.dylib` |
| `darwin-aarch64` | macOS Apple Silicon | `libgmkitsm9.dylib` |
| `windows-x86_64` | Windows x86-64 | `gmkitsm9.dll` |

</ApiTable>

JDK 8–21 可通过 JNI 使用原生库，JDK 22+ 在获准原生访问后可使用 FFM。JDK 22+ 未授权时默认使用纯 Java，也可通过 `-Dgmkit.sm9.backend=pure` 显式选择。生产要求原生实现时可设置 `-Dgmkit.sm9.requireNative=true`，并在启动时检查 [当前后端与能力等级](/manual/java/sm9.html#支持平台与启动检查)。

## 句柄与 PEM 边界

- 密钥、签名上下文、封装结果和交换会话使用 try-with-resources 关闭。`close()` 可重复调用。
- 句柄封装内部通过读写锁协调 JNI 调用与 `close()`，防止并发关闭造成底层悬垂指针或重复释放；`SM9Signature` 流式上下文在单次签名或验签任务中仍应按单任务独占使用。
- 通过 `importPublicMasterKeyPem` 导入的公开主密钥可用于验签、IBE 加密或 KEM 封装；对其调用 `extractKey` 或 `exportEncryptedMasterKeyInfoPem` 会直接抛出 `SM9Exception`。
- 关闭后再次执行 native 操作会抛 `SM9Exception`；`getId()` 仍可读取已保存的 Java 元数据。不要把同一句柄交给多个都负责关闭它的组件。
- JAR 内置的动态库在加载前按清单校验 SHA-256。清单用于发现缺失和内容损坏，不替代制品签名；显式路径和系统库由部署方验证来源，不套用 JAR 内清单。
- PEM 口令和路径按 UTF-8 处理；Windows native 使用宽字符文件 API。口令或路径包含 NUL 时拒绝。
- 公开主密钥可以分发，主私钥和用户私钥只能以受控方式保存；口令加密 PEM 不替代文件权限、密钥托管和审计。

## 验证证据

项目依据 `GM/T 0044.1~4-2025` 核对算法流程，使用 `GB/T 38635.2-2020` 和 `GB/T 41389-2022` 的样例核对数值与编码。`GM/T 0044.5-2016` 的历史样例单独标注在 `vectors/sm9.json` 中。

<ApiTable label="SM9 三层验证证据" min-width="66rem">

| 层级 | 核对内容 | 验证范围 |
|:--|:--|:--|
| Rust 核心与纯 Java | 固定随机数、固定 IV、签名、IBE、KEM、交换点与确认值 | 逐字节对照公开样例、历史回归和项目夹具 |
| Java 调用 | JNI、FFM 与纯 Java 后端互通，旧版密文读取，错误身份、篡改、长度与句柄关闭 | 公开接口的结果和失败行为 |
| 聚合 JAR | 五个平台加载同一候选制品，检查实际后端、符号、摘要和平台基线 | 验证打包和加载路径，业务方仍需评审 KGC 与部署环境 |

</ApiTable>

核对附录时需注意以下差异。

- `GB/T 38635.2-2020` 附录 A.3 第 21 页声明 `hid=0x03`，第 22 页有一行身份转录以 `02` 结尾。公开接口采用 `03`，交换点、密钥和双方确认值与附录结果一致。`02` 仅用于历史向量测试。
- 同一标准附录 A.5 第 36 页的前置 IV 样例中，印刷的 `C3` 与去掉 IV 再认证的结果一致。项目按完整 `C2` 计算 `SM3(C2 || K2)`，保留印刷密文作为拒绝用例，把包含 IV 的重算结果标记为项目夹具。

固定值仅用于测试。业务端应验证随机输出能否正确验签、解密或解封，确认篡改输入被拒绝。完整案例见 [Java SM9 API 说明书](/manual/java/api/sm9.html#可执行案例)。
