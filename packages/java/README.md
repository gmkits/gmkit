# GMKit Java (`cn.gmkit`)

GMKit Java 主包 `cn.gmkit:gmkit` 为标准 `Multi-Release JAR`（根字节码保持 Java 8 `major=52` 基线，仅依赖 `bcprov-jdk18on:1.87`，零新增第三方依赖），在 JDK 9/11/25 下自动分层启用 JPMS `module-info.class` 与 JVM JCA 原生指令集（含 JDK 11 `ChaCha20-Poly1305`/`X25519` 及 JDK 25 `ML-KEM`/`ML-DSA`/`HKDF`），统一提供国密算法（`SM2`、`SM3`、`SM4`、`ZUC`）、256 位现代认证加密、现代哈希与密钥派生以及 NIST 后量子与 `GMH1` 混合加密；`SM9` 标识密码由独立五平台聚合包 `cn.gmkit:gmkit-sm9`（内置 JDK 8~21 JNI、JDK 22+ Project Panama FFM 与零警告纯 Java 回退引擎）提供。

> 当前 `0.x` 版本尚未完成独立第三方安全审计。新增子包采用 `1.0` Bytes-First（`byte[]`）稳定契约，全部操作错误统一抛出 `GmkitException`。

## Maven 依赖

主包（Java 8 字节码与 API 基线）：

```xml
<dependency>
  <groupId>cn.gmkit</groupId>
  <artifactId>gmkit</artifactId>
  <version>0.11.0</version>
</dependency>
```

仅在需要 SM9 标识密码时额外引入：

```xml
<dependency>
  <groupId>cn.gmkit</groupId>
  <artifactId>gmkit-sm9</artifactId>
  <version>0.11.0</version>
</dependency>
```

## 子包划分

| Java 包 | 核心公共类 | 职责 |
|:--|:--|:--|
| `cn.gmkit.{sm2,sm3,sm4,zuc,core}` | `SM2`, `SM3`, `SM4`, `ZUC`, `HexCodec`, `GmSecurityContexts` | 国密核心算法、严格编解码与安全上下文 |
| `cn.gmkit.aead` | `AesGcm`, `ChaCha20Poly1305`, `XChaCha20Poly1305`, `AeadResult` | 256 位现代认证加密（`AesGcm` 优先调用 JVM JCA 硬件指令集） |
| `cn.gmkit.hash` | `Sha2`, `Sha3` | `SHA-256/384/512`、`SHA3-256/384/512`、`SHAKE128/256` 与对应 HMAC |
| `cn.gmkit.kdf` | `Hkdf`, `HkdfHash`, `Pbkdf2`, `Argon2id`, `Argon2idOptions` | 支持 `SM3` / `SHA-2` / `SHA3-256` 的 HKDF/PBKDF2 与 RFC 9106 Argon2id |
| `cn.gmkit.pqc` | `MlKem`, `MlKemVariant`, `MlDsa`, `MlDsaVariant`, `X25519`, `ByteKeyPair` | NIST FIPS 203/204 后量子 KEM/签名与 RFC 7748 X25519 |
| `cn.gmkit.hybrid` | `HybridKem`, `HybridKemSuite`, `HybridSeal`, `HybridSealSuite` | `SM2-MLKEM768` / `X25519-MLKEM768` 混合 KEM 与跨语言 `GMH1` 混合信封 |
| `cn.gmkit.sm9`（`gmkit-sm9`） | `SM9`, `SM9SignMasterKey`, `SM9EncMasterKey` | 标识签名、IBE、KEM、密钥交换与文件或内存 PEM。五平台 Rust 动态库提供 JNI/FFM，另有纯 Java 实现 |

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
