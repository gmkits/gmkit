# GMKit C ABI v1 与 WebAssembly

[gmkit.h](include/gmkit.h) 定义 20 个原有的一次性字节接口和 30 个国标消息扩展接口。原生构建产出 `libgmkit_ffi` 动态库和静态库。裸 Wasm 导出同一组函数，另有缓冲区管理接口。它们与原来的 `gmkitsm9` 句柄库独立，Java 标准包继续使用 BC。

## 构建和使用

在 `packages/rust` 运行以下命令。

```sh
cargo build --locked --release -p gmkit-ffi
rustup target add wasm32-unknown-unknown
cargo build --locked --release -p gmkit-ffi --target wasm32-unknown-unknown
bash gmkit-ffi/tests/native.sh
node gmkit-ffi/tests/wasm.mjs
node gmkit-ffi/tests/loader.mjs
```

### C 和 C++

```c
#include "gmkit.h"
int main(void) {
    const uint8_t msg[] = {'a', 'b', 'c'};
    uint8_t digest[32];
    if (gmkit_abi_version() != 1) return 1;
    int32_t n = gmkit_v1_sm3(msg, sizeof msg, digest, sizeof digest);
    return n == 32 && digest[0] == 0x66 ? 0 : 1;
}
```

在 macOS 或 Linux 将示例保存为 `demo.c` 后可编译运行。完整的调用与失败处理见 [native.c](tests/native.c)。

```sh
cc -std=c11 demo.c -Igmkit-ffi/include -Ltarget/release -lgmkit_ffi -Wl,-rpath,"$PWD/target/release" -o demo
./demo
```

### 浏览器和 Node

部署 [gmkit.mjs](js/gmkit.mjs) 和 `target/wasm32-unknown-unknown/release/gmkit_ffi.wasm`。浏览器的 Wasm 响应类型为 `application/wasm`，使用能提供 Web Crypto 的可信环境。

```js
import { loadGmkit } from './gmkit.mjs'
const module = await WebAssembly.compileStreaming(fetch('./gmkit_ffi.wasm'))
const gm = await loadGmkit(module)
const msg = new TextEncoder().encode('hello')
const id = new Uint8Array()
const sk = gm.sm2Generate()
try {
  const pk = gm.sm2Public(sk)
  const sig = gm.sm2Sign(sk, id, msg)
  if (!gm.sm2Verify(pk, id, msg, sig)) throw new Error('验签失败')
} finally {
  sk.fill(0)
}
```

Node 22 可使用 `const gm = await loadGmkit(await readFile('./gmkit_ffi.wasm'))`，`readFile` 来自 `node:fs/promises`。加载后方法为同步调用，参数按头文件顺序，省略指针长度与输出参数。字节输入使用 `Uint8Array`。返回独立的 `Uint8Array`，验签返回布尔值，输入或运行错误抛出异常。`GmkitError.code` 保留 ABI 负错误码。密钥、明文和导出副本由调用者清理。

| JS 方法 | 约定 |
| --- | --- |
| `sm3`、`hmacSm3`、`hkdfSm3` | HKDF 参数顺序为输出字节数、IKM、盐、info |
| `zuc128`、`eea3`、`eia3` | ZUC-128、EEA3 的异或接口可用于加解密。两个无线接口先传 COUNT、BEARER、方向和位数，再传密钥和数据 |
| `sm4Encrypt`、`sm4Decrypt` | 先传模式、填充、标签字节数，再传密钥、IV、AAD、数据。GCM 为 `6, 0, 16`，CCM 可用 `7, 0, 16`。认证模式采用 `ciphertext || tag`，与 Rust 和 Java 的分字段接口对接时按约定长度拆分。其他模式标签长度为零 |
| `sm2Generate`、`sm2Public`、`sm2Sign`、`sm2Verify`、`sm2Encrypt`、`sm2Decrypt` | 私钥 32 字节，公钥输出 65 字节，签名 `r || s` 为 64 字节，空身份使用默认值，密文采用 `C1C3C2` |
| `sm9Sign`、`sm9Verify`、`sm9Encrypt`、`sm9Decrypt` | 用户私钥为加密 PEM，口令按字节输入。验签和加密使用对应主公钥 PEM。默认标准 XOR 身份加密 |
| `sm9KemToDer`、`sm9KemFromDer` | 公开 KEM 密文点与 DER 显式转换。封装和解封本身使用 Rust 的 `gmkit::sm9` |

## GB/T 35275—2026 与 GB/T 47471—2026

本组一次性接口以 DER 字节串传递消息。C 函数前缀为 `gmkit_v1_message_`，JS 方法以 `message` 开头。加载器仍可使用未包含消息接口的旧 v1 Wasm 文件，如需扩展请检查 `typeof gm.messageInfo === 'function'`。原生调用者应使用包含这些导出符号的新版库。

```js
import { loadGmkit, MessageContent, MessageAttrs } from './gmkit.mjs'

// sk 为 32 字节的 SM2 签名私钥，cert 为对应证书 DER，pk 为接收方信任的 SEC1 公钥。
async function example(wasm, sk, cert, pk, data) {
  const gm = await loadGmkit(wasm)
  const id = new TextEncoder().encode('1234567812345678')
  const signer = gm.messageSm2CertIdentifier(cert)
  const der = gm.messageSm2Sign(MessageContent.Attached, MessageAttrs.None, sk, id, signer, data)
  return gm.messageSm2ReadSigned(pk, id, signer, der)
}
```

| JS 调用 | 约定 |
| --- | --- |
| `messageInfo(der)` | 校验消息结构并返回 3 个字节，依次为 `MessageFamily`（SM2 是 2、SM9 是 9）、`MessageKind`、内部版本号（无版本为 0）。类型编号使用本地枚举，独立于 OID 尾号 |
| `messageData(family, bytes)`、`messageReadData(family, der)` | 编码和读取 Data |
| `messageDigest(family, detached, bytes)`、`messageDigestVerify(family, detached, der, external)`、`messageReadDigest(family, der)` | 生成 DigestedData、校验摘要、校验后读取附载内容。摘要无法认证发送者 |
| `messageSm2CertIdentifier(cert)`、`messageSm2Identifier(issuer, serial)` | 从证书 DER 提取颁发者与序列号，或传入颁发者 Name DER 和最短无符号大端正整数。含符号补零的 DER 整数值至多 20 字节 |
| `messageSm9Identifier(id, validStart)` | 用二进制标识及 UTC 时间的 ASCII 字节（`YYYYMMDDhhmmssZ`）构造 GM/T 0090 Identifier |
| `messageSm2Sign(detached, attrs, sk, id, signer, data)`、`messageSm9Sign(detached, attrs, pem, password, signer, data)` | 生成 SignedData。SM2 的用户 ID 与证书定位信息分开传入。SM9 传加密用户签名私钥 PEM |
| `messageSm2Verify(detached, pk, id, signer, der, external)`、`messageSm9Verify(detached, pem, signer, der, external)` | 按期望的签名者和公钥验签。SM9 传签名主公钥 PEM |
| `messageSm2ReadSigned(pk, id, signer, der)`、`messageSm9ReadSigned(pem, signer, der)` | 验签通过后才返回附载内容，失败抛出异常 |
| `messageEncryptCbc(family, key, data)`、`messageDecryptCbc(family, key, der)` | EncryptedData。外部提供 16 字节 SM4 密钥，采用 CBC 和 PKCS#7，需要独立的完整性保护 |
| `messageSm9Encrypt(pem, recipient, data)`、`messageSm9Decrypt(pem, password, recipient, der)` | 直接用 SM9 XOR 和标准 SM3 封装 EncryptedData，收件人标识另行传递 |
| `messageSm2Seal(kind, pk, recipient, data)`、`messageSm9Seal(kind, pem, recipient, data)` | 单接收者数字信封，推荐选择 `MessageKind.AuthEnvelopedData`。SM9 传加密主公钥 PEM，使用 KEM，线上只携带公开点 |
| `messageSm2Open(kind, sk, recipient, der)`、`messageSm9Open(kind, pem, password, recipient, der)` | 匹配预期信封类型和接收者。SM9 传加密的用户解密私钥 PEM |
| `messageSm2SignAndSeal(attrs, signSk, id, signer, encPk, recipient, data)`、`messageSm2OpenSigned(signPk, id, signer, decSk, recipient, der)` | SM2 签名及数字信封，固定 v1。解封时校验签名后才输出原文 |
| `messageSm9SignAndSeal(version, attrs, signUserPem, password, signer, encMasterPem, recipient, data)`、`messageSm9OpenSigned(version, signMasterPem, signer, decUserPem, password, recipient, der)` | SM9 签名及数字信封。v1 签名覆盖原文，v2 覆盖接收者集合和加密内容信息的 DER 拼接，双方必须指定同一版本 |
| `messageSm2Agreement(point, cert, id)`、`messageSm9Agreement(hid, point, initiator, responder)`、`messageAgreementField(family, field, der)` | 组装或读取 KeyAgreementInfo 公开字段。临时公钥用原始点，`field` 见 `AgreementField`，SM9 默认 hid 取 3。会话、密钥导出和双方确认由协商协议处理 |

- 以上 `signer`、`recipient`、`initiator`、`responder` 传完整 DER 标识。验证时由调用者提供可信公钥及期望标识。消息解析和签名校验均不建立证书链或标识发布者信任，也不检查有效期、撤销状态。
- `detached` 使用 `MessageContent.Attached`（0）或 `Detached`（1）。附载时 `external` 必须为空，分离时传实际原文，支持零字节原文。签名属性选择 `MessageAttrs.None`（0）或 `Digest`（1），后者将摘要放入 messageDigest 属性并签 DER SET。
- CBC 外部密钥须为 16 字节。密钥长度错误或期望标识的 DER 格式错误属于输入错误（`-1`）。标识格式正确但与消息不匹配属于认证失败（`-2`）。
- `Verify` 类方法在认证失败时返回 `false`，输入错误仍会抛异常。`Read`、`Open` 类方法在失败时均抛异常。C 调用者可为编码预留所有字节输入长度之和再加 1024 字节，读取时预留消息的长度。请先检查整数加法与下文的内存上限。
- `Seal` 和 `SignAndSeal` 只生成单接收者信封，SM9 使用直接 KEM。`Open` 和 `OpenSigned` 可按调用者提供的完整 DER 标识，从多个 SM2 或 SM9 IBE 接收者中匹配一位。直接 SM9 KEM 在生成和解封时都只允许一个接收者。签名和验签均只支持一个签名者。
- 鉴别数字信封 `AuthEnvelopedData` 使用 SM4-GCM，两端均要求 16 字节标签且不含鉴别属性（`authAttrs`）。生成时使用 12 字节随机 nonce，省略未鉴别属性（`unauthAttrs`）。解封时接受 12 至 16 字节 nonce，忽略格式有效的 `unauthAttrs`，标签校验通过后才返回原文。
- 普通数字信封 `EnvelopedData` 使用 SM4-CBC 和 PKCS#7，解封前必须另行认证数据。调用者应按协议独立指定预期类型与版本，避免从未验证的消息推断。两种类型之间不会自动回退。
- 如需处理多签名者消息、生成多接收者信封、使用 CCM 或自定义鉴别属性，请使用 [Rust 消息接口](../gmkit-message)。

## 调用契约

- 调用前校验 `gmkit_abi_version() == 1`。每个输入用指针和 `uint32_t` 字节数表示，末尾是唯一的输出指针和容量。可用空指针表示长度为零的缓冲区。返回非负值为实际写入字节数，验签成功写入单字节 `01`。任何负值均须丢弃输出。
- `-1` 表示参数或编码错误，`-2` 表示认证或验签失败，`-3` 表示输出容量不足，`-4` 表示随机源错误，`-5` 表示捕获了原生 unwind。Wasm trap、进程中止和分配失败无法统一转换为错误码。
- 原生调用者保证内存有效且在调用期间独占输出。输入之间可以重叠，输出与任何输入都不能重叠。单个范围上限为 16 MiB 加 4096 字节，各算法另有自身限制。库不能检查悬空指针。正常返回时清零有效输出的剩余部分，失败时清零已验证的输出。无效目标地址与拒绝重入时不触碰目标。
- 手写 Wasm 宿主仅可在 `gmkit_v1_buffer()` 起始的 `gmkit_v1_capacity()` 范围内分配所有输入和输出，共享 1 MiB。调用可能使线性内存增长，返回后应重新获取视图，复制结果并在 `finally` 调用 `gmkit_v1_clear()`。同一实例串行使用，耗时操作可放到 Worker。
- 唯一导入 `gmkit.fill_random(ptr, len) -> i32` 由可信宿主同步写入恰好 `len` 个安全随机字节并返回实写长度。失败返回负数，不可抛出异常、保留指针或重入。JS 适配器封装了这些步骤，缺少安全随机源时仍可用摘要、验签等无需随机数的方法。
- 需要会话状态的交换、SM9 主密钥管理、多种 IBE 模式和流式摘要目前请直接使用 Rust API。旧版 SM9 JNI / FFM 句柄继续由独立的 `gmkit-sm9-ffi` 维护。
