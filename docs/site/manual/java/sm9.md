---
title: Java SM9 使用手册
description: 使用 GMKit Java 0.12.0 管理身份密钥，完成签名、IBE 加解密、密钥封装、双向确认的密钥交换和 PEM 导入导出。
pageInfo: false
contributors: false
editLink: false
icon: shield-keyhole
category: [使用手册, Java]
tag: [SM9, IBE, KEM, KEX, PEM]
---

# Java SM9 使用手册

安装 [`cn.gmkit:gmkit-sm9:0.12.0`](/guide/java.html#sm9-依赖按需添加) 后，先选择对端协议需要的操作。

| 任务 | 入口 | 发送给对端的内容 |
|:--|:--|:--|
| 验证消息来源 | [标识签名与验签](#签名与流式签名) | 消息和 DER 签名 |
| 向指定身份发送数据 | [IBE](#ibe-明文限制) | 完整 DER 密文 |
| 为指定身份封装密钥 | [KEM](#密钥封装) | 密文点 `C` |
| 双方共同协商密钥 | [密钥交换](#双向确认的密钥交换) | 临时点和约定的确认值 |

双方应先约定身份的 UTF-8 字节、密钥生成中心（KGC）、主公钥的可信分发方式和密钥轮换规则。同一个身份在派生和使用时必须保持字节一致。

## 支持平台与启动检查

**Java 8 及以上版本默认使用 Java 后端。** Maven 或 Gradle 解析 `gmkit-sm9` 时会同时引入 `org.bouncycastle:bcprov-jdk18on:1.87`。手动部署需同时提供这两个 JAR。标准包无需安装 Rust、GmSSL 或添加 `--enable-native-access`，也不含平台动态库。

| 启动检查 | 标准包默认结果 | 异常时如何处理 |
|:--|:--|:--|
| `SM9.isAvailable()` | `true` | 为 `false` 时停止密码操作，读取 `SM9.nativeLoadErrorMessage()` |
| `SM9.nativeVersion()` | 包含 `Pure-Java` 和 BC API 基线版本 | 检查实际加载的依赖版本和 JVM 参数 |
| `SM9.capabilityLevel()` | `2`，可使用扩展操作 | `1` 代表旧原生库，`0` 表示后端不可用；注意对导入私钥执行 `matchesIdentity`（v2 操作 15 和 16）在选用原生库时还要求同版 `0.12.0` 动态库 |
| `SM9.nativeAbiVersion()` | `0`，当前使用 Java 实现 | 只有要求原生实现时才检查此值大于 `0` |

从 `0.10.3` 升级时，如仅需 Java 实现，移除原有的原生库路径和强制原生参数即可。仍可使用 `-Dgmkit.sm9.backend=pure` 显式选择 Java。`SM9.nativePlatform()` 仅用于诊断，未列入原生构建矩阵的系统也能运行 Java 后端。

### 可选的原生后端

有原生部署需求时，可通过 `-Dgmkit.sm9.native.path` 指定可信库的绝对路径，或自行构建带有对应动态库的 JAR。部署方负责核验外部库的来源。以下平台表仅适用于可选的 Rust 原生构建。

<ApiTable label="SM9 可选原生构建平台" min-width="62rem">

| 平台标识 | 操作系统 | CPU | 动态库与最低 ABI 基线 |
|:--|:--|:--|:--|
| `linux-x86_64` | Linux (glibc) | x86-64 | `libgmkitsm9.so`，`glibc >= 2.34` |
| `linux-aarch64` | Linux (glibc) | AArch64 | `libgmkitsm9.so`，`glibc >= 2.34` |
| `darwin-x86_64` | macOS | Intel x86-64 | `libgmkitsm9.dylib` |
| `darwin-aarch64` | macOS | Apple Silicon | `libgmkitsm9.dylib` |
| `windows-x86_64` | Windows | x86-64 | `gmkitsm9.dll`，MSVC x64 |

</ApiTable>

- JNI 可用 `-Dgmkit.sm9.backend=jni` 选择。FFM 需要打包后的多版本 JAR 和 JDK 22+，用 `-Dgmkit.sm9.backend=ffm` 选择。两者可调用同一份 Rust 动态库。
- 在 JDK 22+ 上使用原生后端时，类路径应用可指定 `--enable-native-access=ALL-UNNAMED`，模块路径应用可指定 `--enable-native-access=cn.gmkit.sm9`。仅授权原生访问不会让标准包默认改走本地库。
- 要求原生实现时设置 `-Dgmkit.sm9.requireNative=true`，不要与 `backend=pure` 同用。显式路径错误、已声明的库缺失或完整性校验失败时，应用应停止并排查配置。
- macOS 的 Universal2 动态库按当前 JVM 架构选择切片。Linux 的 glibc 基线仅针对上述原生构建，使用默认 Java 后端不受此限制。

## 四种密钥角色

Java 用四种句柄表示下面六类密钥材料。每个主密钥句柄既可以只含主公钥，也可以持有完整密钥。

<ApiTable label="SM9 密钥角色" min-width="72rem">

| 对象 | 私密性 | 由谁持有 | 用途 |
|:--|:--|:--|:--|
| 签名主私钥 | 最高机密 | KGC | 派生用户签名私钥 |
| 签名主公钥 | 可分发 | 验签方 | 配合签名者 ID 验证签名 |
| 加密主私钥 | 最高机密 | KGC | 派生用户加密私钥 |
| 加密主公钥 | 可分发 | 发送方 | 按接收者 ID 加密或封装密钥 |
| 用户签名私钥 | 机密、绑定 ID | 签名者 | 生成签名 |
| 用户解密私钥 | 机密、绑定 ID | 接收者 | IBE 解密、KEM 解封和密钥交换 |

</ApiTable>

签名和加密分别使用 `SM9SignMasterKey` 和 `SM9EncMasterKey`。只有完整密钥能调用 `extractKey(id)`。用户私钥分别用 `SM9SignKey` 和 `SM9EncKey` 表示。

## 端到端样例

下面的测试展示后端检查、KGC 派生、加密 PEM 导入导出、签名验签、错误身份、旧入口 IBE 的 255 字节上限和流式签名。所有句柄均由 try-with-resources 关闭。

<!-- code-sample id="manual-java-sm9" steps="检查后端|准备参数|生成签名 KGC 主密钥|派生签名身份私钥|导入签名材料|SM9 签名|SM9 验签|验签失败断言|生成加密 KGC 主密钥|导入加密材料|SM9 IBE 加密|SM9 IBE 解密|身份失败断言|长度失败断言|流式 SM9 签名" -->
```java
<!-- @include: ../../../../packages/java/gmkit-sm9/src/test/java/cn/gmkit/sm9/ManualJavaSm9UserGuideTest.java#manual-java-sm9 -->
```

## 签名与流式签名

- `SM9.sign`/`SM9.verify` 为一次性门面，内部创建并关闭 `SM9Signature`。
- `SM9Signature(true)` 是签名上下文，`SM9Signature(false)` 是验签上下文。
- `update(byte[])` 或 `update(data, offset, length)` 可分块输入。
- `SM9.sign(signKey, data)` 输出含未压缩点的 DER 签名。流式签名的 `signer.sign(signKey)` 等同于 `signer.sign(signKey, false)`。等级 `2` 可通过 `SM9.sign(signKey, data, true)` 或 `signer.sign(signKey, true)` 压缩签名点，两种验签入口均接受两种编码。
- 身份或消息不匹配时验签返回 `false`；空参数、关闭后的句柄或本地调用错误抛 `SM9Exception`。
- 同一个上下文不能并发处理两条消息；需要重用时先 `reset(doSign)`，并保证前一操作已结束。

## IBE 明文限制

**先确认调用的是哪个重载。** 不带选项的 `SM9.encrypt(master, id, data)` 保留 `0.10.3` 格式，明文为 1–255 字节，输出未压缩 XOR 密文并使用历史 HMAC。对应的 `SM9.decrypt(key, cipher)` 只接受该长度范围内的未压缩 XOR 密文，完整 DER 最多 367 字节。等级 `2` 的旧入口兼读标准 SM3 与历史 HMAC，`0.10.3` 节点只读历史 HMAC。

新协议在加密和解密时分别传 `SM9EncryptOptions.defaults()` 和 `SM9DecryptOptions.defaults()`，默认使用 XOR 和标准 SM3 认证。选项式入口支持 1 字节到 16 MiB 明文，完整 DER 上限为 16,777,365 字节。解密接受两种点格式，认证失败时不返回明文。

| `Sm9CipherScheme` | `EnType` | `C2` 布局 |
|:--|:--|:--|
| `KDF_STREAM_XOR` | 0 | 明文与派生密钥流异或 |
| `SM4_ECB_PKCS7` | 1 | SM4-ECB 密文，使用 PKCS#7 填充 |
| `SM4_CBC_ZERO_IV` | 2 | 固定零 IV，密文中不携带 IV |
| `SM4_CBC_PREFIXED_IV` | 2 | 随机 16 字节 IV 后接 CBC 密文，认证覆盖 IV |

通过 `new SM9EncryptOptions(scheme, macMode, compressed)` 选择方案和点格式，接收端通过 `new SM9DecryptOptions(scheme, macPolicy)` 指定相同方案。两种 CBC 共用 `EnType=2`，**必须提前约定 IV 布局**，无法保证自动识别误配。

迁移旧版时，先升级接收端。只有 XOR 允许 `Sm9MacMode.GMSSL_LEGACY_HMAC`、`Sm9DecryptMacPolicy.STRICT_GMSSL_LEGACY_HMAC` 和 `Sm9DecryptMacPolicy.DUAL_READ_COMPAT`。需要让旧节点读到时，继续使用无选项加密入口。全部完成迁移后再切换为 `STANDARD_SM3` 写入与 `STRICT_STANDARD_SM3` 读取。

直接与 BC 1.87 的 `SM9Engine` 对接时，推荐使用未压缩点并确认消息长度。该引擎只提供 STREAM 和 SM4 两种模式，无法直接接收 GMKit 的 DER 密文。详见 [BC 互操作范围](/integrations/java-hutool.html#sm9-与-bc-互操作)。

## 密钥封装

1. 发送方调用 `SM9.kemEncapsulate(master, id, keyLengthBytes)` 创建 `Sm9KemEncapsulation`，用 `keyBytes()` 取得本地密钥副本。
2. **只发送 `ciphertextBytes()`**。默认是未压缩 65 字节裸点，额外传入 `true` 可压缩为 33 字节。
3. 接收方调用 `SM9.kemDecapsulate(key, rawPoint, keyLengthBytes)` 解封。双方约定的密钥长度为 1–1024 字节。KEM 本身不认证业务消息。

对端需要 DER `SM9KeyBlob1` 时，用 `ciphertextDer()` 或 `SM9KeyPackage.toDer(rawPoint)` 导出，收到后先调用 `SM9KeyPackage.fromDer(der)` 再解封。`SM9KeyPackage.encode(result)` 生成的完整归档**包含明文密钥**，只在受保护的本地环境中与 `decode` 配合使用。完整归档不能作为传输密文。

大文件可先封装 16 字节会话密钥，再用 SM4-GCM 加密业务数据。双方还要约定唯一 nonce、AAD、认证标签和外层协议格式。`gmkit-sm9` 不定义流式文件容器。

## 双向确认的密钥交换

两端调用 `SM9.keyExchange(key, peerId, initiator, keyLengthBytes, confirm, compressed)` 创建 `SM9KeyExchange`，使用各自的 `SM9EncKey` 和对端身份。公开接口固定 `hid=0x03`，密钥长度为 1–1024 字节。发起方传 `initiator=true`，响应方传 `false`。双方都启用 `confirm=true` 时按下列顺序通信。

1. 双方先各自调用 `publicPoint()` 保存本方临时点。发起方将 `RA` 发给响应方。
2. 响应方调用 `receive(RA, new byte[0])` 得到 `S1`，把 `RB` 和 `S1` 返回。此时还不能读取密钥。
3. 发起方调用 `receive(RB, S1)`。验证通过后取得 `S2` 并发给响应方，此时发起方可以调用 `keyBytes()`。
4. 响应方调用 `confirm(S2)`，成功后才能通过 `keyBytes()` 读取会话密钥。

`receive` 或 `confirm` 失败会关闭会话。重新交换时需要双方重新创建会话。若双方事先约定关闭确认，双方都对收到的点调用 `receive(peerPoint, new byte[0])`，返回空数组，随后可读本方派生结果。

## PEM

<ApiTable label="SM9 PEM 操作" min-width="72rem">

| 材料 | 导出 | 导入 | 保护 |
|:--|:--|:--|:--|
| 签名/加密主私钥 | `exportEncryptedMasterKeyInfoPem` | `importEncryptedMasterKeyInfoPem` | 口令加密 |
| 签名/加密主公钥 | `exportPublicMasterKeyPem` | `importPublicMasterKeyPem` | 公开材料，不使用口令 |
| 用户签名/解密私钥 | `exportEncryptedPrivateKeyInfoPem` | `importEncryptedPrivateKeyInfoPem` | 口令加密，解密私钥需要原始 ID，签名私钥可传 null |

</ApiTable>

以上六类材料也支持在内存中导入导出。主私钥和用户私钥使用 `toEncryptedPem(password)` 与 `fromEncryptedPem(password, pem)`，用户私钥导入时还要追加 `id`。`SM9EncKey.fromEncryptedPem` 要求传入派生时的非空白身份。`SM9SignKey.fromEncryptedPem` 允许传 `null`，传入字符串时必须非空白，验签时仍须使用原始身份。公开主密钥使用 `toPublicPem(compressed)` 与 `fromPublicPem(pem)`。

通过宿主文件系统导出时，Java 和可选 Rust 后端均拒绝指向其他文件的符号链接及悬空链接。

- 主公钥新建时采用系统常规权限，在 Unix 上受 `umask` 限制。覆盖已有普通文件时保留原文件及其权限，可用于可写的单文件挂载。
- 加密私钥先写入同目录下仅所有者可访问的临时文件，再原子替换目标。Unix 权限为 `0600`，Windows 使用所有者访问控制列表。目标目录必须可写且支持原子替换。只允许写入目标文件的挂载可改用内存 PEM 接口，由宿主管理持久化。

PEM 口令从秘密管理系统读取，避免写入源码、命令历史或日志。

## 资源关闭

`SM9SignMasterKey`、`SM9EncMasterKey`、`SM9SignKey`、`SM9EncKey`、`SM9Signature`、`Sm9KemEncapsulation` 和 `SM9KeyExchange` 均实现 `AutoCloseable`，推荐用 try-with-resources 管理。

`close()` 可重复调用。密钥和签名上下文关闭时会等待已持锁的操作结束。关闭后再执行密码操作会抛 `SM9Exception`，仍可用 `getId()` 读取用户私钥的身份。签名上下文和交换会话应按任务独占。调用方负责清除已取出的密钥副本和包含密钥的完整归档。

## 标准证据

`vectors/sm9.json` 分别记录标准向量、历史向量和项目夹具。固定输入测试核对签名、KEM、交换点、确认值和四类 IBE 密文。历史 `hid=0x02` 只用于内部回归。随机输出通过验签、解密、解封和双向交换验证。

Java 与 Rust 采用独立实现，使用相同的协议和测试向量。Java 依赖 BC 原语，Rust 数学层由 GMKit 维护，定长整数运算采用 RustCrypto 的 `crypto-bigint`。测试不构成独立安全审计或产品认证，两种实现均不承诺端到端常量时间。

完整句柄成员、异常和诊断入口见 [Java SM9 API](/manual/java/api/sm9.html)。算法与编码差异见 [SM9 验证证据](/algorithms/SM9.html#验证证据)。
