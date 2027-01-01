# GMKit C ABI v1 与 WebAssembly

[gmkit.h](include/gmkit.h) 定义 20 个一次性字节接口。原生构建产出 `libgmkit_ffi` 动态库和静态库。裸 Wasm 导出同一组函数，另有缓冲区管理接口。它们与原来的 `gmkitsm9` 句柄库独立，Java 标准包继续使用 BC。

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

## 调用契约

- 调用前校验 `gmkit_abi_version() == 1`。每个输入用指针和 `uint32_t` 字节数表示，末尾是唯一的输出指针和容量。可用空指针表示长度为零的缓冲区。返回非负值为实际写入字节数，验签成功写入单字节 `01`。任何负值均须丢弃输出。
- `-1` 表示参数或编码错误，`-2` 表示认证或验签失败，`-3` 表示输出容量不足，`-4` 表示随机源错误，`-5` 表示捕获了原生 unwind。Wasm trap、进程中止和分配失败无法统一转换为错误码。
- 原生调用者保证内存有效且在调用期间独占输出。输入之间可以重叠，输出与任何输入都不能重叠。单个范围上限为 16 MiB 加 4096 字节，各算法另有自身限制。库不能检查悬空指针。正常返回时清零有效输出的剩余部分，失败时清零已验证的输出。无效目标地址与拒绝重入时不触碰目标。
- 手写 Wasm 宿主仅可在 `gmkit_v1_buffer()` 起始的 `gmkit_v1_capacity()` 范围内分配所有输入和输出，共享 1 MiB。调用可能使线性内存增长，返回后应重新获取视图，复制结果并在 `finally` 调用 `gmkit_v1_clear()`。同一实例串行使用，耗时操作可放到 Worker。
- 唯一导入 `gmkit.fill_random(ptr, len) -> i32` 由可信宿主同步写入恰好 `len` 个安全随机字节并返回实写长度。失败返回负数，不可抛出异常、保留指针或重入。JS 适配器封装了这些步骤，缺少安全随机源时仍可用摘要、验签等无需随机数的方法。
- 需要会话状态的交换、混合消息的字段管理、SM9 主密钥管理、多种 IBE 模式和流式摘要目前请直接使用 Rust API。旧版 SM9 JNI / FFM 句柄继续由独立的 `gmkit-sm9-ffi` 维护。
