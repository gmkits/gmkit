# gmkit-sm9-wasm

这个内部适配层通过裸 WebAssembly 调用 `gmkit-sm9` 的 `kem_to_der` 和 `kem_from_der`。首个示例只转换公开的 KEM 密文点 C，保留压缩形式。它不读取本地密钥包，不接入私钥、随机源或文件系统，也未发布为 npm 子路径。

在仓库根目录使用已经安装的 `wasm32-unknown-unknown` 目标和 Node.js 18 或更高版本运行。

```sh
cargo build --manifest-path packages/rust/Cargo.toml --locked --release -p gmkit-sm9-wasm --target wasm32-unknown-unknown
node packages/rust/gmkit-sm9-wasm/tests/smoke.mjs
```

可将优化后的 `.wasm` 文件路径作为测试脚本的首个参数。测试沿用 [SM9 向量](../../../vectors/sm9.json) 中的 `kem-blob`，并核对压缩点、错误输入、内存增长与缓冲区复用。

## 调用

[宿主示例](examples/kem.mjs) 只需要原生 WebAssembly API。传入模块字节 `wasm` 和 `Uint8Array` 类型的原始密文点 `point` 即可。

```js
import { createKemCodec } from './examples/kem.mjs'

const { instance } = await WebAssembly.instantiate(wasm, {})
const { kemToDer, kemFromDer } = createKemCodec(instance)
const der = kemToDer(point)
const restored = kemFromDer(der)
```

每个实例独占一个 68 字节的输入输出缓冲区。同一实例的调用应同步串行完成。宿主通过 `gmkit_sm9_wasm_buffer` 和 `gmkit_sm9_wasm_capacity` 获取偏移及容量，写入输入后调用 `gmkit_sm9_wasm_kem_to_der` 或 `gmkit_sm9_wasm_kem_from_der`，参数仅为字节长度。成功时函数返回输出长度，缓冲区尾部归零。输入无效时函数返回 0 并清空缓冲区。

宿主每次调用后重新获取内存视图，复制结果并清空缓冲区。若 WebAssembly 发生陷阱，宿主应丢弃该实例。这个内部接口仅用于公开数据，后续私钥操作需要单独设计宿主随机源和句柄生命周期。
