# GMKit Java (`cn.gmkit`)

GMKit Java 的 0.12.0 版本提供三个可按需引入的 Maven 制品，均支持 Java 8+。`cn.gmkit:gmkit` 提供 SM2、SM3、SM4、ZUC、认证加密、摘要与密钥派生、后量子密码和 GMH1 混合加密。`cn.gmkit:gmkit-sm9` 提供 SM9 标识密码。`cn.gmkit:gmkit-message` 提供 [GB/T 35275—2026 与 GB/T 47471—2026 国标消息处理](gmkit-message/README.md)。

> 当前 `0.x` 版本尚未完成独立第三方安全审计。主包使用 `GmkitException`，独立 SM9 包使用 `SM9Exception`。

## Maven 依赖

主包（Java 8 字节码与 API 基线）：

```xml
<dependency>
  <groupId>cn.gmkit</groupId>
  <artifactId>gmkit</artifactId>
  <version>0.12.0</version>
</dependency>
```

仅使用 SM9 时引入以下制品即可。

```xml
<dependency>
  <groupId>cn.gmkit</groupId>
  <artifactId>gmkit-sm9</artifactId>
  <version>0.12.0</version>
</dependency>
```

构造或验证国标消息时可引入 `cn.gmkit:gmkit-message:0.12.0`（或通过 `cn.gmkit:gmkit-bom:0.12.0` 统一管理三个模块版本）。

两个制品均通过 Maven 传递依赖 `org.bouncycastle:bcprov-jdk18on:1.87`。手动部署时须将该 JAR 加入运行时类路径。已有 Bouncy Castle 的项目应核对依赖树，避免将 `jdk18on` 与 `jdk15on`、`jdk15to18` 混用。

### SM9 运行方式

标准 JAR 不含动态库。默认 Java 后端使用 Bouncy Castle 的群运算、双线性配对、SM3 和 SM4 等原语，GMKit 负责协议、编码、密钥生命周期和旧格式兼容。无需安装 Rust、GmSSL 或配置原生访问权限。

从 `0.10.3` 升级时，应用可继续使用原有方法和 `-Dgmkit.sm9.backend=pure`。启动时用 `SM9.isAvailable()` 检查后端，扩展接口要求 `SM9.capabilityLevel() == 2`。Java 后端的 `SM9.nativeAbiVersion()` 为 `0`。如确实要求 JNI 或 FFM，请单独提供匹配的原生库并按 [SM9 运行说明](https://gmkit.cn/manual/java/sm9.html) 配置。

### 在不同 JDK 上测量 SM9

在仓库根目录用 JDK 25 打包一次，然后在每个待测 JDK 上运行同一个基准 JAR。以下命令测量单线程、复用密钥时的签名、验签、IBE 加解密和 KEM 封装与解封装。消息为 64 字节，KEM 输出为 32 字节。

```sh
mvn -f packages/java/pom.xml -pl gmkit-benchmarks -am -DskipTests package
java -jar packages/java/gmkit-benchmarks/target/gmkit-benchmarks-0.12.0.jar \
  '.*SM9Benchmark.*' -f 2 -wi 3 -w 1s -i 5 -r 1s -t 1 \
  -jvmArgs '-Dgmkit.sm9.backend=pure' -rf json -rff sm9-jmh.json
```

签名、验签、封装及复用解密私钥的密钥交换在再次使用公开配对值时启用 BC 的固定底数预计算。每个已建表的公开配对值约占 24 KiB，首次调用和密钥交换中的临时配对值使用通用路径。预热后的基准不代表首次调用延迟。JVM 会按版本加载适用的类，实际性能仍取决于 CPU、JIT 和负载。JDK 版本本身不能证明启用了 SM9 专用硬件指令。

## 子包划分

| Java 包 | 核心公共类 | 职责 |
|:--|:--|:--|
| `cn.gmkit.{sm2,sm3,sm4,zuc,core}` | `SM2`, `SM3`, `SM4`, `ZUC`, `HexCodec`, `GmSecurityContexts` | 国密核心算法、严格编解码与安全上下文 |
| `cn.gmkit.aead` | `AesGcm`, `ChaCha20Poly1305`, `XChaCha20Poly1305`, `AeadResult` | 认证加密，`AesGcm` 优先调用 JCA |
| `cn.gmkit.hash` | `Sha2`, `Sha3` | `SHA-256/384/512`、`SHA3-256/384/512`、`SHAKE128/256` 与对应 HMAC |
| `cn.gmkit.kdf` | `Hkdf`, `HkdfHash`, `Pbkdf2`, `Argon2id`, `Argon2idOptions` | 支持 `SM3` / `SHA-2` / `SHA3-256` 的 HKDF/PBKDF2 与 RFC 9106 Argon2id |
| `cn.gmkit.pqc` | `MlKem`, `MlKemVariant`, `MlDsa`, `MlDsaVariant`, `X25519`, `ByteKeyPair` | NIST FIPS 203/204 后量子 KEM/签名与 RFC 7748 X25519 |
| `cn.gmkit.hybrid` | `HybridKem`, `HybridKemSuite`, `HybridSeal`, `HybridSealSuite` | `SM2-MLKEM768` / `X25519-MLKEM768` 混合 KEM 与跨语言 `GMH1` 混合信封 |
| `cn.gmkit.sm9`（`gmkit-sm9`） | `SM9`, `SM9SignMasterKey`, `SM9EncMasterKey` | 标识签名、IBE、KEM、密钥交换与文件或内存 PEM |
| `cn.gmkit.message`（`gmkit-message`） | `GmMessage`, `Signatures`, `Envelopes`, `AgreementInfo` | SM2 与 SM9 消息的 DER 编解码、签验、加解密、协商字段与受限 BER 读取 |

## 快速验证

```java
import cn.gmkit.hybrid.HybridKem;
import cn.gmkit.hybrid.HybridKemSuite;
import cn.gmkit.hybrid.HybridSeal;
import cn.gmkit.hybrid.HybridSealSuite;
import cn.gmkit.pqc.ByteKeyPair;
import cn.gmkit.sm3.SM3Util;
import java.nio.charset.StandardCharsets;

// 1. SM3 固定向量自检
if (!"66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        .equals(SM3Util.digestHex("abc"))) {
    throw new IllegalStateException("SM3 vector mismatch");
}

// 2. SM2 + ML-KEM-768 + AES-256-GCM 跨语言混合信封加解密（与 TypeScript hybridSeal 字节互通）
ByteKeyPair recipient = HybridKem.keygen(HybridKemSuite.SM2_MLKEM768);
byte[] aad = "tenant=demo;v=1".getBytes(StandardCharsets.UTF_8);
byte[] envelope = HybridSeal.seal(
    HybridSealSuite.SM2_MLKEM768_AES256GCM,
    recipient.publicKey(),
    "敏感业务载荷".getBytes(StandardCharsets.UTF_8),
    aad);
byte[] plain = HybridSeal.open(recipient.secretKey(), envelope, aad);
```

## 文档与本地校验

- [Java 快速入门](https://gmkit.cn/guide/java.html) · [1.0.0 稳定 API 路线图](https://gmkit.cn/guide/v1-roadmap.html)
- [Java 使用手册](https://gmkit.cn/manual/java/) · [Java API 说明书](https://gmkit.cn/api/java/)
- [Java SM9 手册](https://gmkit.cn/manual/java/sm9.html) · [跨语言协议接入](https://gmkit.cn/manual/interoperability.html)

```bash
mvn -f packages/java/pom.xml -B -ntp test
```

Apache License 2.0，见 [LICENSE](LICENSE)。
