---
title: Java 与 Hutool 对接指南
description: 说明已有 Hutool 与 Bouncy Castle 项目的协议对接、版本边界和迁移路径。
icon: java
order: 4
category: [集成示例, Java]
tag: [Java, Hutool, Bouncy Castle, 互操作]
---

# Java 与 Hutool 对接指南

新项目优先使用同仓库的 `cn.gmkit:gmkit`，安装与用法见 [Java 快速入门](/guide/java.html) 和 [Java API 说明书](/api/java/)；关于 GMKit 与 `hutool-crypto`、Bouncy Castle 等密码库的能力矩阵与选型边界，见 [主流密码库横向对比](/guide/comparison.html)。本页保留给已有 Hutool/Bouncy Castle 项目，明确版本与迁移边界。

## 已验证版本

```xml
<dependency>
  <groupId>cn.hutool</groupId>
  <artifactId>hutool-crypto</artifactId>
  <version>5.8.43</version>
</dependency>
<dependency>
  <groupId>org.bouncycastle</groupId>
  <artifactId>bcprov-jdk18on</artifactId>
  <version>1.87</version>
</dependency>
```

仓库 fixture：

```bash
mvn -f docs/site/examples/hutool/pom.xml -B -ntp test
```

它验证 Hutool SM3 入口与 BC SM4 原语能在固定版本组合下加载并通过标准向量：

<!-- code-sample id="integrations-java-hutool-01" steps="SM3 摘要|SM3 向量断言|准备 SM4 单分组向量|SM4 单分组加密|SM4 向量断言" -->
```java
import cn.hutool.core.util.HexUtil;
import cn.hutool.crypto.SmUtil;
import org.bouncycastle.crypto.engines.SM4Engine;
import org.bouncycastle.crypto.params.KeyParameter;

// 1. SM3 摘要：通过 Hutool 入口计算标准输入 abc。
String digest = SmUtil.sm3("abc");

// 2. SM3 向量断言：摘要必须等于公开固定值。
if (!"66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0".equals(digest)) {
    throw new IllegalStateException("SM3 vector mismatch: " + digest);
}

// 3. 准备 SM4 单分组向量：固定 16 字节 key 和 plaintext。
byte[] key = HexUtil.decodeHex("0123456789abcdeffedcba9876543210");
byte[] plaintext = HexUtil.decodeHex("0123456789abcdeffedcba9876543210");
byte[] ciphertext = new byte[16];

// 4. SM4 单分组加密：直接调用 BC 分组原语，不包含模式和填充。
SM4Engine engine = new SM4Engine();
engine.init(true, new KeyParameter(key));
engine.processBlock(plaintext, 0, ciphertext, 0);

// 5. SM4 向量断言：单分组密文必须等于公开固定值。
if (!"681edf34d206965e86b3e94f536e4246".equals(HexUtil.encodeHexStr(ciphertext))) {
    throw new IllegalStateException("SM4 vector mismatch");
}
```

## Bouncy Castle 产物族

同一进程不要混用 `jdk15on`、`jdk15to18`、`jdk18on` 产物族，否则可能出现重复类或 `NoSuchMethodError`。用 Maven dependency tree 检查实际解析结果：

```bash
mvn dependency:tree -Dincludes=org.bouncycastle
```

Java 主包和 `gmkit-sm9:0.11.0` 都通过 Maven 引入 `org.bouncycastle:bcprov-jdk18on:1.87`。`jdk18on` 对应 Java 8 及以上版本。若现有平台仍使用 `jdk15on` 或 `jdk15to18`，应在引入它的依赖项上排除旧制品，再通过 `dependencyManagement` 统一 `jdk18on` 版本并运行回归测试。

BC 1.87 使用多版本 JAR。根类面向 Java 8，`META-INF/versions/` 含 9、11、15、17、23 和 25 版目录。JVM 按类选择适用的实现。例如，JDK 23+ 可使用相应版本的 `org.bouncycastle.util.Pack`。采用多版本 JAR 本身不能说明某个算法使用了硬件指令，也不能推断吞吐量。

## SM9 与 BC 互操作

`cn.gmkit:gmkit-sm9` 使用 BC 的底层运算。GMKit 自行处理身份派生、协议流程、点压缩、密钥交换确认、兼容策略和 DER / PEM。直接调用 BC 轻量级 API 的对端需先约定以下字段。

<ApiTable label="SM9 与 BC 1.87 轻量级接口对接" min-width="60rem">

| 操作 | GMKit | BC 1.87 对端 |
|:--|:--|:--|
| 签名 | DER 序列，含 `h` 与签名点 | `SM9Signer` 读写 32 字节 `h` 和 65 字节未压缩点的拼接结果 |
| KEM | 默认传输 65 字节未压缩点，含 `04` 前缀，密钥长度按字节计 | `SM9KEMGenerator` 和 `SM9KEMExtractor` 使用 64 字节坐标，密钥长度按位计 |
| IBE | DER 序列包含 `EnType`、`C1`、`C3`、`C2` | `SM9Engine` 接收未压缩点的 64 字节坐标，后接 `C3` 和 `C2`，模式单独指定 |
| 密钥交换 | `hid=0x03`，可要求双向确认 | 调用 `generateExchangeKey(id, (byte) 0x03)` 生成交换专用密钥。默认 `0x02` 与 GMKit 的确认值不匹配 |

</ApiTable>

测试命令 `npm run test:sm9-bc` 使用独立进程和临时密钥，在显式转换编码后核对 Rust 与 BC 1.87 的双向结果。IBE 样例覆盖标准 SM3 认证的 XOR（9 和 39 字节）以及 SM4-ECB（39 字节）。BC 1.87 的 `SM9Engine` 拒绝 16 字节的 STREAM 明文和短于 16 字节的 SM4 明文。它还会拒绝旧版 HMAC 密文，`SM9Cipher` 也不能解析压缩的 `C1`。这些限制仅针对直接使用上述 BC 接口的对端。

BC 1.87 的 `SM9Engine` 未提供 CBC 模式。双方均使用 GMKit 时可按协议选用零 IV CBC 或前置 IV CBC，两种模式的区别见 [SM9 手册](/manual/java/sm9.html#ibe-明文限制)。密钥交换对接测试让 BC 分别充当发起方和响应方，核对双方的确认值与会话密钥。

## Hutool 与 GMKit 实测互通参数对照

基于 `hutool-crypto 5.8.43`、`cn.gmkit:gmkit 0.10.3` 与 `gmkitx 0.10.3` 的跨进程双向实测，各算法默认行为与互通配置如下：

<ApiTable label="Hutool 与 GMKit 互通参数对齐表" min-width="70rem">

| 算法场景 | Hutool `5.8.43` 默认行为 | GMKit Java / `gmkitx` 对接配置 | 互通注意事项 |
|:--|:--|:--|:--|
| **SM2 密钥编码** | `getQ(false)` 输出 `04` 开头 65B 公钥，`getQ(true)` 输出 33B 压缩公钥；`getDHex()` 返回 `BigInteger` 十六进制 | 双端均直接支持 `04` 非压缩与 `02/03` 压缩公钥 | `getDHex()` 在私钥高位小于 `0x10` 时可能不足 64 个十六进制字符，传入严格校验端前建议左补 `0` 至 64 位 |
| **SM2 加解密** | `SmUtil.sm2()` 默认输出 `0x04` 前缀 + `C1C3C2` 原始拼接；可调 `setMode(SM2Engine.Mode.C1C2C3)` | 与 GMKit 默认 `C1C3C2` 一致，直接双向加解密 | 若一端显式改为 `C1C2C3`，对端解密时须同步传入 `C1C2C3` |
| **SM2 签名与验签** | **默认输出 ASN.1 `DER`（`0x30` 开头）**，默认 `userId` 为 `1234567812345678` | **GMKit 默认签出 64B `RAW`（`r\|\|s`）**；直接将 64B `RAW` 传给默认 Hutool `verify` 会返回 `false` | **二选一对齐**：① GMKit 签名设 `DER`（验签设 `DER` 或 `AUTO`）；② Hutool 实例调用 `.usePlainEncoding()` 切换为 64B `RAW` |
| **SM3 / HMAC-SM3** | `SmUtil.sm3()`、`SmUtil.hmacSm3(key)` | `SM3Util.digestHex` / `hmac`、`sm3Digest` / `sm3Hmac` | 零转换逐字节一致 |
| **SM4（ECB/CBC/CTR/CFB/OFB）** | `Mode.CBC` + `Padding.PKCS5Padding`（JCE 下等同 16B 分组 PKCS#7），流模式用 `NoPadding` | `SM4CipherMode` + `SM4Padding.PKCS7` / `NONE` | 16 字节 IV 一致时三端直接双向加解密 |
| **SM4-GCM** | `new SM4("GCM", "NoPadding", key, nonce12)` 返回 JCE 合并格式 **`ciphertext \|\| tag(16B)`** | GMKit `SM4` 返回分离的 `ciphertext` 与 `tag` | Hutool 密文末尾 16 字节拆为 `tag` 传给 GMKit；GMKit 密文拼接 `Bytes.concat(ct, tag)` 传给 Hutool |
| **ZUC-128 与 AES-256-GCM** | `new ZUC(ZUCAlgorithm.ZUC_128, key16, iv16)`；`new AES("GCM", "NoPadding", key32, nonce12)` | `ZUC.encrypt`/`decrypt`；`AesGcm.seal`/`open` 与 `aes256GcmSealAsync`/`OpenAsync` | 零拆切直接双向互通 |

</ApiTable>

先用固定密钥做双向解密和验签，再迁移业务。不要比较随机 SM2 密文或签名的完整字面值。

## GMKit Java 最小自检

<!-- code-sample id="integrations-java-hutool-02" steps="SM3 摘要|固定向量断言" -->
```java
import cn.gmkit.sm3.SM3Util;

// 1. SM3 摘要：通过 GMKit Java 计算标准输入 abc。
String actual = SM3Util.digestHex("abc");

// 2. 固定向量断言：摘要必须等于公开固定值。
if (!"66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0".equals(actual)) {
    throw new IllegalStateException("GMKit Java SM3 mismatch: " + actual);
}
```

完整主包测试：

```bash
mvn -f packages/java/pom.xml -B -ntp -pl gmkit test
npm run parity
```

## Java 8 与 JCE

现代 Java 运行时通常已启用 unlimited cryptography policy，但旧 Oracle JDK 8 小版本可能有限制。不要只读文档猜测，启动时检查 `Cipher.getMaxAllowedKeyLength("AES")`。这主要影响 AES 等国际算法；SM2/SM3/SM4 仍要核对 Provider 能力。
