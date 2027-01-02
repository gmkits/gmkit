---
title: Java SM9 API
description: 查阅 Java SM9 后端诊断、签名、IBE、KEM、密钥交换、文件与内存 PEM、资源关闭。
pageInfo: false
contributors: false
editLink: false
icon: id-card
order: 6
category:
  - API 说明书
  - Java
tag:
  - SM9
  - JNI
  - Rust
  - IBE
---

# Java SM9 API

`cn.gmkit:gmkit-sm9` 提供标识签名与验签、基于身份的加解密、文件和内存 PEM、流式签名、KEM 与带确认的密钥交换。

采用 SM9 前，应确认对端协议、身份规范化规则、主公钥的可信来源、密钥生成中心（KGC）的隔离方式和合规要求。

::: tip 接入前先检查后端
请按 [Java SM9 使用手册](/manual/java/sm9.html) 依次完成平台诊断、KGC/用户密钥、签名、IBE、密钥封装与交换、PEM 和资源关闭。随机签名与密文只做性质断言，固定标准证据单独列出。
:::

## 依赖与运行平台

SM9 位于独立制品，不包含在 `cn.gmkit:gmkit` 主包中：

```xml
<dependency>
  <groupId>cn.gmkit</groupId>
  <artifactId>gmkit-sm9</artifactId>
  <version>0.12.0</version>
</dependency>
```

该制品支持 Java 8+。Maven 将 `org.bouncycastle:bcprov-jdk18on:1.87` 作为编译和运行时依赖传递给应用。标准 JAR 不内置动态库，默认在 JVM 内调用 BC 的群运算、配对、SM3、HMAC、PBKDF2 与 SM4。GMKit 实现协议流程、点编码和 DER / PEM 处理。

模块化应用在 `module-info.java` 中声明 `requires cn.gmkit.sm9;`，并将 `bcprov-jdk18on` 放入模块路径。SM9 模块依赖 `org.bouncycastle.provider`，应用调用 GMKit 的 SM9 接口无需注册全局 Provider。

<ApiTable label="SM9 后端选择" min-width="56rem">

| 运行方式 | 配置 | 使用条件 |
|:--|:--|:--|
| 标准包默认 | 无需参数 | Java 8+，运行时类路径或模块路径包含 BC |
| 显式 Java | `-Dgmkit.sm9.backend=pure` | 与默认 Java 后端相同 |
| JNI | `-Dgmkit.sm9.backend=jni` | 单独提供与 JVM 架构匹配的动态库 |
| FFM | `-Dgmkit.sm9.backend=ffm` | JDK 22+，使用多版本 JAR、原生访问授权及匹配的动态库 |

</ApiTable>

指定外部原生库时使用 `-Dgmkit.sm9.native.path`，路径错误时保留失败信息。原生构建平台与权限配置详见 [SM9 启动检查](/manual/java/sm9.html#支持平台与启动检查)。

## 公开类型

<ApiTable label="Java SM9 类型分工" min-width="68rem">

| 类型 | 保存的能力 | 是否需要关闭 |
|:--|:--|:--:|
| `SM9` | 可用性诊断和一次性门面方法 | 否 |
| `SM9SignMasterKey` | KGC 签名主密钥或可分发的签名主公钥 | 是 |
| `SM9SignKey` | 与身份派生关系对应的用户签名私钥 | 是 |
| `SM9Signature` | 可增量更新的签名/验签上下文 | 是 |
| `SM9EncMasterKey` | KGC 加密主密钥或可分发的加密主公钥 | 是 |
| `SM9EncKey` | 与身份绑定的用户解密私钥 | 是 |
| `SM9EncryptOptions` | IBE 加密方案、认证算法和点压缩设置 | 否 |
| `SM9DecryptOptions` | IBE 解密方案和认证验收策略 | 否 |
| `Sm9CipherScheme` | XOR、SM4-ECB 和两种 SM4-CBC 方案 | 否 |
| `Sm9MacMode` | 加密时写入标准 SM3 或历史 HMAC | 否 |
| `Sm9DecryptMacPolicy` | 解密时接受标准、历史或两种认证格式 | 否 |
| `Sm9KemEncapsulation` | 密钥封装结果，含本地密钥和可传输的密文点 | 是 |
| `SM9KeyPackage` | 密文点和完整密钥包的 DER 编解码 | 否 |
| `SM9KeyExchange` | 一次密钥交换会话，可要求双向确认 | 是 |
| `SM9Exception` | 参数、句柄、PEM、I/O 或后端操作失败 | 否 |
| `SM9UnsupportedPlatformException` | 运行环境或配置使后端不可用 | 否 |

</ApiTable>

## 启动诊断

<!-- code-reference -->
```java
SM9.isAvailable()
SM9.nativeVersion()
SM9.nativePlatform()
SM9.nativeLoadErrorMessage()
SM9.nativeAbiVersion()
SM9.capabilityLevel()
```

<ApiTable label="SM9 启动诊断" min-width="58rem">

| 方法 | 返回 |
|:--|:--|
| `isAvailable()` | 当前后端是否可用。纯 Java 后端可用时也返回 `true` |
| `nativeVersion()` | 后端版本标识，后端不可用时仍可读取 |
| `nativePlatform()` | 如 `linux-x86_64`；无法映射时为 `unsupported` |
| `nativeLoadErrorMessage()` | 后端可用时为 `null`，否则为加载诊断 |
| `nativeAbiVersion()` | 原生 ABI 版本。纯 Java 和后端不可用时均为 `0` |
| `capabilityLevel()` | `0` 不可用，`1` 外部旧库，`2` 支持扩展功能的原生库或纯 Java 后端。旧原生 v2 的限制见[后端检查](/manual/java/sm9.html#支持平台与启动检查) |

</ApiTable>

<!-- code-sample id="api-java-sm9-02" steps="检查后端|诊断失败" -->
```java
// 1. 检查后端：应用启动时确认 SM9 可用。
if (!SM9.isAvailable()) {
    // 2. 诊断失败：记录平台和加载原因，但不记录任何密钥材料。
    throw new IllegalStateException(
        "SM9 unavailable on " + SM9.nativePlatform()
            + ": " + SM9.nativeLoadErrorMessage());
}
```

需要原生库时检查 `nativeAbiVersion() > 0`，需要选项式 IBE、KEM 或密钥交换时检查 `capabilityLevel() == 2`。后端不可用时，诊断方法仍可调用，生成密钥等操作会抛 `SM9UnsupportedPlatformException`。健康检查只记录平台标识和错误原因，避免记录密钥或 PEM 口令。

## 门面方法

`SM9` 提供一次性操作：

<!-- code-reference -->
```java
SM9SignMasterKey generateSignMasterKey()
SM9EncMasterKey generateEncMasterKey()
SM9SignKey extractSignKey(SM9SignMasterKey master, String id)
SM9EncKey extractEncKey(SM9EncMasterKey master, String id)

byte[] sign(SM9SignKey signKey, byte[] data)
byte[] sign(SM9SignKey signKey, byte[] data, boolean compressed)
boolean verify(
    SM9SignMasterKey masterPublicKey,
    String id,
    byte[] data,
    byte[] signature)

byte[] encrypt(
    SM9EncMasterKey masterPublicKey,
    String id,
    byte[] plaintext)
byte[] decrypt(SM9EncKey encKey, byte[] ciphertext)
```

<ApiTable label="SM9 门面方法" min-width="72rem">

| 方法 | 输入 | 返回/失败语义 |
|:--|:--|:--|
| `generateSignMasterKey` | 无 | 新的签名主密钥句柄，后端不可用或生成失败时抛异常 |
| `generateEncMasterKey` | 无 | 新的加密主密钥句柄，后端不可用或生成失败时抛异常 |
| `extractSignKey` | 非空主密钥、非空白 ID | 新的用户签名私钥句柄 |
| `extractEncKey` | 非空主密钥、非空白 ID | 新的用户解密私钥句柄 |
| `sign` | 非空签名私钥、非 `null` 数据 | DER 签名；空消息合法 |
| `verify` | 主公钥、ID、数据、签名 | 数学验证通过为 `true`；签名、身份或消息不匹配为 `false` |
| `encrypt` | 加密主公钥、接收方 ID、1–255 字节明文 | DER 密文 |
| `decrypt` | 用户解密私钥、1–367 字节密文 | 原始明文字节 |

</ApiTable>

门面会为一次性签名/验签自动创建并关闭 `SM9Signature`，但传入的密钥对象仍由调用方关闭。门面不复制或接管密钥对象所有权。

## 签名密钥类型

### `SM9SignMasterKey`

<!-- code-reference -->
```java
static SM9SignMasterKey generate()
SM9SignKey extractKey(String id)
void exportEncryptedMasterKeyInfoPem(String password, String file)
static SM9SignMasterKey importEncryptedMasterKeyInfoPem(
    String password, String file)
void exportPublicMasterKeyPem(String file)
static SM9SignMasterKey importPublicMasterKeyPem(String file)
void close()
```

完整主密钥由 KGC 保存，用于派生用户签名私钥；只含公开部分的导入对象可分发给验签方，不能派生用户私钥。

### `SM9SignKey`

<!-- code-reference -->
```java
String getId()
void exportEncryptedPrivateKeyInfoPem(String password, String file)
static SM9SignKey importEncryptedPrivateKeyInfoPem(
    String password, String file, String id)
void close()
```

签名私钥 PEM 不携带可供应用校验的身份绑定信息。导入方法允许 `id` 为 null，此时 `getId()` 也返回 null；签名运算仍可执行，但验签方必须使用派生该私钥时的原始身份。应用应把身份与 PEM 作为同一条受保护记录保存，不能把 `id` 当作可任意替换的显示标签。

<ApiTable label="SM9 签名密钥权限" min-width="68rem">

| 对象来源 | 可派生用户私钥 | 可签名 | 可验签 | 可导出内容 |
|:--|:--:|:--:|:--:|:--|
| `SM9SignMasterKey.generate()` / 加密主密钥 PEM | 是 | 通过派生的 `SM9SignKey` | 是 | 加密主私钥 PEM、公开主密钥 PEM |
| `importPublicMasterKeyPem()` | 否 | 否 | 是 | 公开主密钥 PEM |
| `SM9SignKey` | 不适用 | 是 | 否 | 口令加密用户私钥 PEM |

</ApiTable>

## 签名示例

<!-- code-sample id="api-java-sm9-06" steps="准备身份与消息|创建 KGC 主密钥并派生身份签名私钥，句柄由 try-with-resources 关闭|SM9 签名|SM9 验签|失败断言" -->
```java
// 1. 准备身份与消息：正常订单和篡改金额分别保存为 UTF-8 字节。
byte[] data = "order=GMKIT-DEMO-0001&amount=88.00"
    .getBytes(java.nio.charset.StandardCharsets.UTF_8);
byte[] tampered = "order=GMKIT-DEMO-0001&amount=99.00"
    .getBytes(java.nio.charset.StandardCharsets.UTF_8);
String id = "warehouse@gmkit.cn";

// 2. 创建 KGC 主密钥并派生身份签名私钥，句柄由 try-with-resources 关闭。
try (SM9SignMasterKey master = SM9.generateSignMasterKey();
     SM9SignKey userKey = SM9.extractSignKey(master, id)) {
    // 3. SM9 签名：使用与 id 绑定的用户私钥。
    byte[] signature = SM9.sign(userKey, data);

    // 4. SM9 验签：相同身份和原消息必须验证成功。
    if (!SM9.verify(master, id, data, signature)) {
        throw new IllegalStateException("SM9 verification failed");
    }

    // 5. 失败断言：身份或消息任一变化都必须验证失败。
    if (SM9.verify(master, "other@gmkit.cn", data, signature)
            || SM9.verify(master, id, tampered, signature)) {
        throw new IllegalStateException("SM9 accepted changed identity or message");
    }
}
```

签名、身份或消息不匹配时验签返回 `false`。`SM9Signature.verify` 将后端返回码 `1` 解释为成功，其他返回码统一解释为 `false`，因此无法仅靠这个返回值区分签名不匹配、DER 解析失败与后端错误。参数非法、句柄已关闭或上下文模式/状态错误会抛 `SM9Exception`。缺失 JNI 入口会包装为 `SM9Exception`，JVM 致命错误仍会传播。签名含随机性，不要把一次运行得到的签名字节写成固定标准向量。

## 加密密钥类型

### `SM9EncMasterKey`

<!-- code-reference -->
```java
static final int MAX_PLAINTEXT_SIZE  // 255

static SM9EncMasterKey generate()
SM9EncKey extractKey(String id)
byte[] encrypt(byte[] plaintext, String id)
void exportEncryptedMasterKeyInfoPem(String password, String file)
static SM9EncMasterKey importEncryptedMasterKeyInfoPem(
    String password, String file)
void exportPublicMasterKeyPem(String file)
static SM9EncMasterKey importPublicMasterKeyPem(String file)
void close()
```

完整主密钥由 KGC 保存并派生用户解密私钥；公开主密钥可分发给加密方，公开部分不能派生用户私钥。

### `SM9EncKey`

<!-- code-reference -->
```java
static final int MAX_CIPHERTEXT_SIZE  // 367

String getId()
byte[] decrypt(byte[] ciphertext)
void exportEncryptedPrivateKeyInfoPem(String password, String file)
static SM9EncKey importEncryptedPrivateKeyInfoPem(
    String password, String file, String id)
void close()
```

<ApiTable label="SM9 加密密钥权限" min-width="68rem">

| 对象来源 | 可派生用户私钥 | 可加密 | 可解密 | 可导出内容 |
|:--|:--:|:--:|:--:|:--|
| `SM9EncMasterKey.generate()` / 加密主密钥 PEM | 是 | 是 | 通过派生的 `SM9EncKey` | 加密主私钥 PEM、公开主密钥 PEM |
| `importPublicMasterKeyPem()` | 否 | 是 | 否 | 公开主密钥 PEM |
| `SM9EncKey` | 不适用 | 否 | 是 | 口令加密用户私钥 PEM |

</ApiTable>

无选项 IBE 入口的单次明文必须为 1–255 字节；API 接收 `byte[]`，因此单位始终是实际字节数。若业务先把 `String` 转成 UTF-8，应检查编码后的数组长度，而不是 Java 字符数。DER 密文必须为 1–367 字节。更大数据应使用混合加密：随机生成 16 字节 SM4 会话 key，用 SM4-GCM 等认证加密处理正文，只用 SM9 保护会话 key。算法、接收方身份、nonce、AAD、tag 和载荷版本都必须随密文保存。

<!-- code-sample id="api-java-sm9-09" steps="准备接收方身份和不超过 255 字节的订单明文|创建 KGC 加密主密钥并派生接收方身份私钥|SM9 IBE 加密|SM9 IBE 解密|成功断言" -->
```java
// 1. 准备接收方身份和不超过 255 字节的订单明文。
byte[] plaintext =
    "order=GMKIT-DEMO-0001&amount=88.00"
        .getBytes(java.nio.charset.StandardCharsets.UTF_8);
String id = "warehouse@gmkit.cn";

// 2. 创建 KGC 加密主密钥并派生接收方身份私钥。
try (SM9EncMasterKey master = SM9.generateEncMasterKey();
     SM9EncKey userKey = SM9.extractEncKey(master, id)) {
    // 3. SM9 IBE 加密：使用主公钥能力和接收方身份保护明文。
    byte[] ciphertext = SM9.encrypt(master, id, plaintext);

    // 4. SM9 IBE 解密：使用身份私钥恢复原始订单字节。
    byte[] decrypted = SM9.decrypt(userKey, ciphertext);

    // 5. 成功断言：解密结果必须与原始明文一致。
    if (!java.util.Arrays.equals(plaintext, decrypted)) {
        throw new IllegalStateException("SM9 IBE round-trip failed");
    }
}
```

无选项入口会在进入后端运算前拒绝 256 字节明文并抛出 `SM9Exception`。

<!-- code-sample id="api-java-sm9-10" steps="创建 KGC 加密主密钥，句柄由 try-with-resources 关闭|构造超长输入|长度失败断言" -->
```java
// 1. 创建 KGC 加密主密钥，句柄由 try-with-resources 关闭。
try (SM9EncMasterKey master = SM9.generateEncMasterKey()) {
    // 2. 构造超长输入：比单次 IBE 上限多 1 字节。
    byte[] tooLong = new byte[SM9EncMasterKey.MAX_PLAINTEXT_SIZE + 1];

    // 3. 长度失败断言：256 字节明文必须在进入本地运算前被拒绝。
    try {
        SM9.encrypt(master, "warehouse@gmkit.cn", tooLong);
        throw new IllegalStateException("256-byte plaintext must fail");
    } catch (SM9Exception expected) {
        // 预期：无选项 IBE 只接受 1–255 字节。
    }
}
```

## 流式 `SM9Signature`

<!-- code-reference -->
```java
new SM9Signature(boolean doSign)
void reset(boolean doSign)
SM9Signature update(byte[] data)
SM9Signature update(byte[] data, int offset, int length)
byte[] sign(SM9SignKey signKey)
byte[] sign(SM9SignKey signKey, boolean compressed)
boolean verify(
    byte[] signature,
    SM9SignMasterKey masterPublicKey,
    String id)
void close()
```

`doSign=true` 初始化签名模式，false 初始化验签模式。`reset` 可在同一未关闭句柄上开始新操作；`update` 的零长度区间合法，越界区间抛异常。

<ApiTable label="SM9Signature 状态变化" min-width="68rem">

| 调用 | 前置条件 | 返回/后续状态 |
|:--|:--|:--|
| `new SM9Signature(true)` | 后端可用 | 新签名上下文 |
| `new SM9Signature(false)` | 后端可用 | 新验签上下文 |
| `update(data)` | `data != null` | 返回当前对象，可链式调用；空数组不改变状态 |
| `update(data, offset, length)` | 区间位于数组内 | 处理指定区间；`length == 0` 合法 |
| `sign(signKey)` | 签名模式、私钥未关闭 | 等同于 `sign(signKey, false)`，返回含未压缩点的 DER 签名 |
| `sign(signKey, true)` | 签名模式、私钥未关闭、功能等级 `2` | 返回含压缩点的 DER 签名 |
| `verify(signature, master, id)` | 验签模式、主公钥未关闭 | 返回 `true`/`false` |
| `reset(doSign)` | 上下文未关闭 | 丢弃上一轮状态并选择新模式 |
| `close()` | 任意 | 释放句柄；重复调用安全 |

</ApiTable>

<!-- code-sample id="api-java-sm9-12" steps="准备分块消息|创建 KGC 密钥、身份私钥、签名上下文和验签上下文|流式签名|流式验签|成功断言" -->
```java
// 1. 准备分块消息：8192 字节分成两个 4096 字节片段。
byte[] data = new byte[8192];

// 2. 创建 KGC 密钥、身份私钥、签名上下文和验签上下文。
try (SM9SignMasterKey master = SM9.generateSignMasterKey();
     SM9SignKey userKey = master.extractKey("stream@example");
     SM9Signature signer = new SM9Signature(true);
     SM9Signature verifier = new SM9Signature(false)) {
    // 3. 流式签名：按顺序追加两个片段，再生成签名。
    signer.update(data, 0, 4096).update(data, 4096, 4096);
    byte[] signature = signer.sign(userKey);

    // 4. 流式验签：验签端追加完整消息并使用相同身份。
    verifier.update(data);

    // 5. 成功断言：分块签名必须验证成功。
    if (!verifier.verify(signature, master, "stream@example")) {
        throw new IllegalStateException("stream verification failed");
    }
}
```

一旦进入后端的 `sign` 或 `verify` 完成阶段，重用同一对象前先调用 `reset(...)`，验签返回 `false` 也一样。参数、密钥句柄或压缩能力的前置校验失败时保留累计消息，可以改用有效参数重试。每条消息使用独立上下文，避免不同任务交错追加数据。

## 二进制身份

[国标消息](./message.html) 中的 SM9 标识含有 `identityData`。直接使用这段非空的原始字节，保留零字节和非 UTF-8 字节。以下接口在 `cn.gmkit:gmkit-sm9:0.12.0` 中提供。

<ApiTable label="SM9 二进制身份接口" min-width="60rem">

| 对象 | 方法 | 用途 |
|:--|:--|:--|
| `SM9SignMasterKey`、`SM9EncMasterKey` | `extractKeyForId(identityData)` | 分别派生用户签名私钥或解密私钥 |
| `SM9SignKey`、`SM9EncKey` | `getIdBytes()` | 返回身份字节副本，字符串入口返回 UTF-8 字节 |
| `SM9SignKey`、`SM9EncKey` | `matchesIdentity(identityData)` | 核实签名私钥或解密私钥与指定身份是否匹配，未绑定标签的私钥也可检查。原生后端需支持操作 15、16 |
| `SM9Signature` | `verifyForId(signature, masterPublicKey, identityData)` | 验签模式下，使用签名主公钥和指定身份核验已输入的消息 |
| `SM9EncMasterKey` | `encryptForId(plaintext, identityData, options)` | 按指定选项加密 1 字节至 16 MiB 的原文 |
| `SM9EncKey` | `decryptForId(ciphertext, identityData, options)` | 按指定身份与解密选项认证并解密密文，若已绑定其他身份则拒绝 |
| `SM9` | `kemEncapsulateForId(master, identityData, keyLengthBytes, compressed)` | 为指定接收者封装密钥 |
| `SM9` | `kemDecapsulateForId(key, identityData, raw, keyLengthBytes)` | 按指定身份解封密文裸点，若已绑定其他身份则拒绝 |
| `SM9` | `keyExchangeForId(key, peerIdentityData, initiator, keyLengthBytes, confirm, compressed)` | 用对端身份、角色及确认选项创建交换会话 |

</ApiTable>

通过二进制入口创建的私钥，`getId()` 返回 `null`。文件导入时未传身份标签的私钥，`getId()` 和 `getIdBytes()` 都返回 `null`。

`SM9SignKey` 和 `SM9EncKey` 均提供以下加密 PEM 接口。

- 内存读写使用 `toEncryptedPemForId(password, expectedId)` 和 `fromEncryptedPemForId(password, pem, identityData)`。
- 文件读写使用 `exportEncryptedPrivateKeyInfoPemForId(password, file, expectedId)` 和 `importEncryptedPrivateKeyInfoPemForId(password, file, identityData)`。

导出时核对绑定的身份。PEM 中没有身份字段，应用需单独保存身份。导入时传入的标签只建立本地关联。使用签名或解密私钥前可通过 `matchesIdentity` 核实归属。使用外部原生库时，先核对[版本与扩展操作](/manual/java/sm9.html#支持平台与启动检查)。

## PEM 与身份

- PEM 文件路径和口令必须非空白且不能包含 `\0`；I/O、口令或格式错误抛 `SM9Exception`。API 接受 `String` 路径，不接受 `Path` 重载。
- 主私钥和用户私钥只提供口令加密 PEM 导出；公开主密钥可独立导出。
- 字符串入口的用户 ID 使用 Java `String` 的 UTF-8 字节。首尾空格保留，全空白 ID 被拒绝，内嵌 `\0` 作为身份字节参与运算。
- 文件导入 `importEncryptedPrivateKeyInfoPem` 保留传入的 `id`。签名私钥可传 `null`，解密时必须持有原始非空白身份。
- 内存导入 `SM9SignKey.fromEncryptedPem(password, pem, id)` 接受 `null`，传入字符串时必须非空白。`SM9EncKey.fromEncryptedPem(password, pem, id)` 始终要求非空白身份。应用应把身份和 PEM 绑定保存。
- 不要把用户 ID、文件路径或口令自动 trim 后再调用，否则可能改变身份或目标文件。
- 主公钥导出遵循系统默认权限，覆盖时保留原权限。私钥通过同目录下的受限临时文件原子替换。具体限制见 [PEM 文件权限](/manual/java/sm9.html#pem)。
- 生产口令不应硬编码在源码或日志中。

下面的测试式示例把 KGC 持有的主私钥留在生成端，只向验签端交付公开主密钥，同时把身份和用户私钥作为一条记录保存：

<!-- code-sample id="api-java-sm9-13" steps="准备 PEM 路径、身份、测试口令和订单消息|生成 KGC 签名主密钥，并派生身份私钥|导出 PEM|重新导入公开主密钥和口令加密身份私钥|SM9 签名|SM9 验签断言" -->
```java
// 1. 准备 PEM 路径、身份、测试口令和订单消息。
java.nio.file.Path directory = java.nio.file.Files.createTempDirectory("gmkit-sm9-");
java.nio.file.Path publicPem = directory.resolve("sign-master-public.pem");
java.nio.file.Path userPem = directory.resolve("warehouse-sign-key.pem");
String id = "warehouse@gmkit.cn";
String testPassword = "manual-test-only"; // 仅限测试；生产环境从密钥系统读取。
byte[] message = "order=GMKIT-DEMO-0001&amount=88.00"
    .getBytes(java.nio.charset.StandardCharsets.UTF_8);

// 2. 生成 KGC 签名主密钥，并派生身份私钥。
try (SM9SignMasterKey master = SM9.generateSignMasterKey();
     SM9SignKey userKey = master.extractKey(id)) {
    // 3. 导出 PEM：公开主密钥明文导出，身份私钥使用口令加密。
    master.exportPublicMasterKeyPem(publicPem.toString());
    userKey.exportEncryptedPrivateKeyInfoPem(testPassword, userPem.toString());
}

// 4. 重新导入公开主密钥和口令加密身份私钥。
try (SM9SignMasterKey verifierKey =
         SM9SignMasterKey.importPublicMasterKeyPem(publicPem.toString());
     SM9SignKey importedUserKey =
         SM9SignKey.importEncryptedPrivateKeyInfoPem(
             testPassword, userPem.toString(), id)) {
    // 5. SM9 签名：使用重新导入的身份私钥。
    byte[] signature = SM9.sign(importedUserKey, message);

    // 6. SM9 验签断言：导入的主公钥必须验证同一身份的签名。
    if (!SM9.verify(verifierKey, id, message, signature)) {
        throw new IllegalStateException("imported SM9 keys do not match");
    }
}
```

示例里的随机主密钥和随机签名没有固定字面值；断言验证的是 PEM 往返与身份绑定。实际测试应在 `finally` 中删除临时文件；业务代码还应采用受控目录、最小文件权限和明确的密钥销毁策略。

## 生命周期与异常

`SM9SignMasterKey`、`SM9SignKey`、`SM9EncMasterKey`、`SM9EncKey`、`SM9Signature`、`Sm9KemEncapsulation` 和 `SM9KeyExchange` 均实现 `AutoCloseable`。用 try-with-resources 分别管理每个对象，`close()` 可重复调用。

- 密钥句柄和签名上下文用读写锁保护。`close()` 会等待已持锁的操作结束。若关闭先完成，后续需要该句柄的操作会抛 `SM9Exception`。`getId()` 在关闭后仍可读取。
- 锁只保护单次调用。一次签名的多次 `update` 与最终 `sign`、一次交换的收发与确认均需由同一任务按顺序完成。
- `extractKey(id)` 返回独立句柄，主密钥和用户私钥的关闭互不影响。
- 封装结果与交换会话关闭时会清除内部密钥，后续 `keyBytes()` 会抛 `SM9Exception`。调用方仍需清除之前取出的密钥副本。封装结果的公开密文点仍可读取。

两个公开异常类型的签名如下：

<!-- code-reference -->
```java
public SM9Exception(String message);
public SM9Exception(String message, Throwable cause);

public SM9UnsupportedPlatformException(String message);
public SM9UnsupportedPlatformException(String message, Throwable cause);
```

`SM9UnsupportedPlatformException` 继承 `SM9Exception`，表示运行环境或配置使后端不可用。其他参数、PEM、I/O、句柄与后端操作问题使用 `SM9Exception`。两者都是非受检异常。

## 选项式 IBE

`SM9.capabilityLevel()` 返回 2 代表支持 v2 扩展，1 表示外部旧库，0 表示初始化失败。旧原生 v2 库可能缺少 `matchesIdentity` 所需的操作 15、16。核验导入私钥时请使用默认的纯 Java 后端或配套的 `0.12.0` 原生库。`SM9.nativeAbiVersion()` 只报告原生 ABI，Pure-Java 和不可用状态都返回 0。设置 `-Dgmkit.sm9.requireAbiv2=true` 可拒绝 v1。若还要求原生实现，同时设置 `-Dgmkit.sm9.requireNative=true`。

历史入口保持 255 字节上限。选项式入口要求明文在 1 到 `MAX_SINGLE_IBE_PLAINTEXT_BYTES`（16 MiB）之间，接收的密文最多 `MAX_SINGLE_IBE_CIPHERTEXT_BYTES`（16,777,365）字节，去填充后还会检查实际长度。可以调用 `SM9.encrypt(master, id, plaintext, options)` 或 `master.encrypt(plaintext, id, options)`。解密用 `SM9.decrypt(key, ciphertext, options)` 或 `key.decrypt(ciphertext, options)`。

- `SM9EncryptOptions.defaults()` 和 `SM9DecryptOptions.defaults()` 选择 `KDF_STREAM_XOR` 和标准 SM3 认证。默认写未压缩点，读取兼容两种点编码。
- `new SM9EncryptOptions(scheme, macMode, compressed)` 选择方案、认证算法和点压缩。`Sm9MacMode` 的 `STANDARD_SM3` 用于新报文，`GMSSL_LEGACY_HMAC` 只用于 XOR 兼容写入。
- `new SM9DecryptOptions(scheme, macPolicy)` 选择方案和验收策略。`Sm9DecryptMacPolicy` 默认 `STRICT_STANDARD_SM3`。迁移 XOR 报文时可以改用 `DUAL_READ_COMPAT`，仅接收旧格式时用 `STRICT_GMSSL_LEGACY_HMAC`。选项对象不可变，可用 `scheme()`、`macMode()`、`compressed()` 或 `macPolicy()` 查询。
- `Sm9CipherScheme` 还支持 `SM4_ECB_PKCS7`、`SM4_CBC_ZERO_IV` 和 `SM4_CBC_PREFIXED_IV`。后两者共用 EnType 2。双方必须事先选定零 IV 或前置随机 IV，解密端无法可靠推断两者。前置模式认证包含 IV 的全部密文。

## KEM 和密钥交换

`SM9.kemEncapsulate(master, id, keyLengthBytes)` 返回 `Sm9KemEncapsulation`。最后追加 `true` 可以压缩密文点。`ciphertextBytes()` 返回供对端接收的裸点，默认 65 字节，压缩后为 33 字节。接收者调用 `SM9.kemDecapsulate(key, raw, keyLengthBytes)`。两端约定相同长度，范围为 1 至 `MAX_DERIVED_KEY_BYTES`（1024）字节。应用协议负责身份认证和密钥使用约束。

| 用途 | 编码 | 解码 |
| --- | --- | --- |
| 传输裸点 | `ciphertextBytes()` | `kemDecapsulate` 直接接收 |
| 传输 DER BIT STRING | `ciphertextDer()` 或 `SM9KeyPackage.toDer(raw)` | `SM9KeyPackage.fromDer(der)` 后再解封 |
| 本地保存完整密钥包 | `SM9KeyPackage.encode(result)` | `SM9KeyPackage.decode(der)` 返回需关闭的结果 |

完整包包含明文密钥，禁止发送或写日志。32 字节密钥配未压缩点时，完整包为 104 字节，单独的 BIT STRING 为 68 字节。

`SM9.keyExchange(key, peerId, initiator, keyLengthBytes, confirm, compressed)` 创建一次性的 `SM9KeyExchange`，复用加密用户私钥，身份域固定为 03。双方先取 `publicPoint()`，再交换临时点。启用确认时按下表执行。

| 角色 | 操作 | 结果 |
| --- | --- | --- |
| 响应方 | `b.receive(ra, new byte[0])` | 返回 S1 |
| 发起方 | `a.receive(rb, s1)` | 验证 S1 后返回 S2，允许取密钥 |
| 响应方 | `b.confirm(s2)` | 验证 S2 后允许取密钥 |

关闭确认时双方都向 `receive` 的第二个参数传入空数组，返回空数组后可取密钥。确认失败会关闭会话。交换会话和封装结果都用 `keyBytes()` 返回密钥副本，调用方须在使用后清零副本并通过 `close()` 释放对象。完整演示可运行 `mvn -f packages/java/pom.xml -pl gmkit-sm9 -Dtest=SM9V2Test test`。

## 内存 PEM 和压缩签名

四种密钥对象都可用 `toEncryptedPem(password)` 导出私钥。主密钥使用 `fromEncryptedPem(password, pem)` 读取，用户私钥另需第三个参数 `id`。两种主公钥支持 `toPublicPem(compressed)` 和 `fromPublicPem(pem)`。公开密钥不能派生用户私钥。一次性签名调用 `SM9.sign(signKey, data, true)`，流式签名调用 `signer.sign(signKey, true)`，均可压缩签名点。显式传 `false` 和省略压缩参数等价，外部等级 `1` 库也可使用。等级 `2` 的验签入口接受两种格式。跨版本发送前须确认接收端支持压缩。

## 标准与发布证据

<ApiTable label="SM9 三层验证证据" min-width="72rem">

| 层级 | 实际执行内容 | 能证明什么 |
|:--|:--|:--|
| Rust 与 Java | GB/T 38635.2-2020 和 GB/T 41389-2022 的签名、封装、交换、加密与编码向量 | 按相同的固定输入核对两端的输出 |
| 标准 JAR | 默认后端、身份校验、消息篡改、IBE、长度上限、PEM、关闭后访问 | Java API 与 BC 依赖在目标 JVM 中可用 |
| 可选原生构建 | 在目标平台检查 JNI、FFM、动态库加载和 Unicode PEM | 选配的动态库可在对应环境执行 |

</ApiTable>

固定用例登记在 `vectors/sm9.json`。GB/T 38635.2-2020 附录 A.5 印刷页 36 的认证值可按去掉 IV 后的密文复现。项目把原样例登记为拒绝用例，完整认证前置 IV 的重算值另列为项目夹具。

随机生成的密钥、签名和密文用于行为回归。原生测试结果仅覆盖对应平台和实际受测构建。

## 可执行案例

第一段测试签名、错误身份、消息篡改、IBE 和 256 字节失败。第二段测试口令加密用户私钥与公开主密钥的 PEM 往返。默认 Java 后端可直接运行这两段示例。

::: details 查看测试源码
<!-- code-sample id="api-java-sm9-15" steps="准备身份与消息|创建 KGC 主密钥并派生身份私钥|SM9 签名|SM9 验签|身份失败断言|消息篡改断言|SM9 IBE 加密|SM9 IBE 解密|成功断言|长度失败断言" -->
```java
<!-- @include: ../../../../../packages/java/gmkit-sm9/src/test/java/cn/gmkit/sm9/SM9ManualExamplesTest.java#java-sm9-example -->
```

<!-- code-sample id="api-java-sm9-16" steps="准备身份、订单消息和临时 PEM 文件路径|生成 KGC 签名主密钥，并导出可分发的主公钥 PEM|派生身份私钥，并使用口令加密后写入 PEM|重新导入加密身份私钥，并用它签名订单消息|导入主公钥 PEM，使用相同身份完成验签|成功断言" -->
```java
<!-- @include: ../../../../../packages/java/gmkit-sm9/src/test/java/cn/gmkit/sm9/SM9KeyPemTest.java#java-sm9-pem-example -->
```
:::

在仓库根目录执行 `npm run parity:sm9` 可以运行跨进程互操作测试。原生构建和本机验证使用 `node scripts/build-sm9-native.mjs --stage --test --package-runtime`。

## 公共项覆盖

本页覆盖基础接口和 v2 选项、KEM、密钥交换的公开类型和成员。内部加载、桥接和后端实现不属于公共 API。

## 相关页面

- [SM9 平台与验证边界](/algorithms/SM9.html)
- [Java API 首页](/api/java/)
