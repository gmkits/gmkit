# SM9 v2 接口与验收契约

Java 0.11.0 仅包含 M1–M3。TS 保持 0.10.3。M4–M5 另行验证 WASM 和 0.11.1。下表是验收要求，实际结果以测试记录为准。

## 一、标准条款、数学编码与向量分类契约

### 1.1 标准条款引用与数值向量出处严格分离

- **算法条款来源 vs 逐字节向量来源**：
  - 本地现行 `GM/T 0044.1~4-2025` 正文用于锁定**算法流程、编码条款与错误边界**（其中 `0044.2-2025` 与 `0044.4-2025` 本地文本不含完整数值样例附录）；
  - `vectors/sm9.json` 中凡标记 `sourceCategory = "standard-vector"` 的条目，必须附带**可逐字节核对的具体标准号、附录号与印刷页码**：
    - `GB/T 38635.2-2020` 附录 A.2（签名）、附录 A.3（密钥交换，印刷页 21–22）、附录 A.4（KEM，印刷页 31，含完整中间值）、附录 A.5（公钥加密，印刷页 36，前置 16B IV CBC）；
    - `GB/T 41389-2022` 附录 A.2~A.6（印刷页 14–18，重点用于核对 ASN.1 DER / `SM9KeyPackage` 编码）；
  - `sourceCategory = "historical-standard-vector"`：国家密码管理局第 54 号公告已宣布 `GM/T 0044.5-2016` 自 2026-07-01 废止并发布 `0044.5-2025`（当前尚未获取 `0044.5-2025` 全文），故 `0044.5-2016` 附录 B.2（内部 `hid = 0x02` 交换）与附录 D.2（`SM4_ECB_PKCS7`）保留为历史标准回归向量；
  - `sourceCategory = "project-fixture"`：标准条款规定了算法分支但无独立全文样例（如 `GM/T 0044.4-2025` §7.1.1 A6.b 全零 IV CBC、16 MiB 边界与负例），由项目按标准公式构造并显式标注来源。
- **`GB/T 38635.2-2020` 附录 A.3 原文差异注记**：
  该标准附录 A.3 印刷页 21 声明 `hid = 0x03`，但印刷页 22 的 B1~B7 推导中有一处 `ID_A || hid` 十六进制串以 `02` 结尾。向量元数据如实记录该原文注记：既不将该行笔误当作公开接口暴露 `0x02` 的依据，也不把项目按 `0x03` 修正重算的值伪标为标准印刷原文。公开密钥交换配置统一遵循 `GB/T 41389-2022` §6.2.6 与 §6.3.8 固定的 **`hid = 0x03`**。

### 1.2 $\mathbb{G}_1$ / $\mathbb{G}_2$ 点压缩规则、KEM 三层尺寸与派生密钥长度

1. **点编码与压缩标志位（`GM/T 0044.1-2025` §7.2.6–§7.2.9、附录 A.4.2–A.4.3 印刷页 18；`GB/T 41389-2022` §6.1.3 印刷页 4）**：
   - BN256 素数 $p \equiv 5 \pmod 8$，$\mathbb{F}_p$ 开方采用 Atkin 确定性常数时间公式并回验平方；仅接受 `0x04`（未压缩）与 `0x02` / `0x03`（压缩），拒绝无穷远点、混合编码、奇偶失配及非子群点（$\mathbb{G}_2$ 强制执行曲线方程与扭曲子群 Frobenius 校验）。
   - **$\mathbb{G}_1$ 点**：未压缩 `65 B`（`0x04 || X(32B) || Y(32B)`），压缩 `33 B`（`0x02/0x03 || X(32B)`，标志位取整数 $y \in [0, p-1]$ 的最低位 $y \bmod 2$）。
   - **$\mathbb{G}_2$ 点**（$\mathbb{F}_{p^2} = \mathbb{F}_p[u]/(u^2 + 2)$）：统一按分量数学含义锁定**高次项（$u$ 系数）在前、低次常数项在后**，即 $x = x_{\text{high}} u + x_{\text{low}}$、$y = y_{\text{high}} u + y_{\text{low}}$：
     - 未压缩 `129 B`：`0x04 || X_high(32B) || X_low(32B) || Y_high(32B) || Y_low(32B)`；
     - 压缩 `65 B`：`0x02/0x03 || X_high(32B) || X_low(32B)`，**压缩标志位无条件取低次常数项 $y_{\text{low}}$ 的最低比特（$y_{\text{low}} \bmod 2$，`0` 对应 `0x02`，`1` 对应 `0x03`，无 $y_{\text{low}} = 0$ 改取高次项的分支）**。
   - **64 字节裸坐标转录范围**：进入 `KDF` 与 `S1 / S2` 哈希转录的 `64 B` 裸坐标 `X || Y`（不含 `PC` 字节）**仅适用于标准指定的 $\mathbb{G}_1$ 协议点（IBE 的 `C1`、KEM 的 `C`、KEX 的 `R_A` 与 `R_B`）**，不适用于 $\mathbb{G}_2$。
2. **KEM 三层编码尺寸区分（对齐 `GB/T 41389-2022` §6.1.3–§6.1.6 及附录 A.6 印刷页 18 的 32 B 密钥样例）**：
   - **本地被封装密钥 `K`**：原始 `keyLengthBytes` 字节（附录 A.4 与 A.6 样例为 **`32 B` / `0x0100` bit**）；
   - **线上交换密文点 `C`**：
     - 裸 $\mathbb{G}_1$ 点字节串：未压缩 **`65 B`**（`04 || X || Y`）或压缩 **`33 B`**（`02/03 || X`）；
     - ASN.1 DER `SM9KeyBlob1`（`BIT STRING` 含 `00` unused-bits 字节）：未压缩时为 **`68 B`**（`03 42 00 || 65B`）；
   - **完整本地归档/标准测试包 `SM9KeyPackage ::= SEQUENCE { K OCTET STRING, C BIT STRING }`**：当 `K = 32 B`（`04 20 ...` 占 34 B）且 `C` 未压缩（68 B）时，总 DER 长度为 **`104 B`**（`30 66` + 102 B）。公开封装 API 返回物理隔离的内存对象 `Sm9KemEncapsulation`（线上仅传输 `C`），`SM9KeyPackage` 仅作为显式本地编解码辅助工具方法提供。
3. **KEX 与 KEM 派生密钥长度契约**：
   - 公开 API 参数 `keyLengthBytes` 统一以**字节**为单位（底层换算 `klen = keyLengthBytes * 8` bit）：例如 `GB/T 38635.2-2020` 附录 A.3（印刷页 22）密钥交换样例为 **`16 B`（`0x80` bit）**，附录 A.4（印刷页 31）与 `GB/T 41389-2022` 附录 A.6（印刷页 18）KEM 样例为 **`32 B`（`0x0100` bit）**。
   - **项目防御上限**：设定 `MAX_DERIVED_KEY_BYTES = 1024`（即合法范围 `1..=1024` B，明确标注为 GMKit 项目实现上限而非国标常数），必测边界：`0`（拒绝）、`1`（成功）、`1024`（成功）、`1025`（拒绝）。
   - **公开 KEX `hid = 0x03` 与确认红线**：公开 KEX 固定使用 `hid = 0x03`（复用 `SM9EncMasterKey` 与 `SM9EncKey`）；当开启双向确认（`confirm = true`）时，发起方必须在常量时间验过响应方 `S1`（前缀 `0x82`）后、响应方必须在常量时间验过发起方 `S2`（前缀 `0x83`）后才能取得会话密钥 `SK`；任一步校验失败立即擦除内部临时标量 `r` 与候选 `SK` 并关闭会话。

---

## 二、完整双向兼容表、四种 IBE 方案与双层长度防线

### 2.1 旧入口写入兼容 + 跨接收端 3×3 读取兼容完整契约

1. **旧入口写入承诺（确保 `0.10.3` 旧节点无损可读）**：
   - 既有无选项重载 `SM9.encrypt(SM9EncMasterKey, String, byte[])` 与 `SM9EncMasterKey.encrypt(byte[], String)` 在 **v2 JNI、v2 FFM 与 v2 Pure-Java** 三个后端上，**固定保持输出 `GMSSL_LEGACY_HMAC` + `KDF_STREAM_XOR` (`EnType=0`) + 未压缩 `C1` + 明文 `1..255 B`（完整 DER `<= 367 B`）**，对 `0 B` 与 `>= 256 B` 明文保持抛 `SM9Exception` 拒绝，绝不因新增 `SM9EncryptOptions` 默认采用严格国标而改变旧重载的写入格式。
   - **强制跨版本实测**：由 v2 JNI、v2 FFM、v2 Pure 分别调用旧入口加密，交给真实 `0.10.3`（或加载外部 `0.10.3` v1 库）的 `SM9.decrypt(key, ct)` 验证成功恢复明文。
2. **读写 MAC 枚举物理拆分与 3×3 接收端读取矩阵**：
   - 写入枚举 `Sm9MacMode`：`STANDARD_SM3`（新接口默认）、`GMSSL_LEGACY_HMAC`（仅限搭配 `KDF_STREAM_XOR`）；
   - 读取枚举 `Sm9DecryptMacPolicy`：`STRICT_STANDARD_SM3`（新接口默认）、`DUAL_READ_COMPAT`、`STRICT_GMSSL_LEGACY_HMAC`（后两者仅限搭配 `KDF_STREAM_XOR`，违例在构造 `SM9DecryptOptions` 时直接抛参错）。
   - 固定密文跨接收端读取矩阵（前两行输入均为未压缩 `C1`、`KDF_STREAM_XOR`、明文 `1..255 B`、DER `<= 367 B`）：

| 发送端生成的固定密文 | `0.10.3` 或加载外部 v1 库的旧入口<br>`SM9.decrypt(key, ct)` | v2（JNI / FFM / Pure）旧入口<br>`SM9.decrypt(key, ct)` | v2 新入口默认严格配置<br>`SM9.decrypt(key, ct, SM9DecryptOptions)` |
| :--- | :---: | :---: | :---: |
| 历史 `GMSSL_LEGACY_HMAC` | **成功** | **成功** | **拒绝** |
| 国标 `STANDARD_SM3` | **拒绝** | **成功** | **成功** |
| 国标 `STANDARD_SM3`（压缩 `C1` 或明文 `256 B`，仍为 `XOR`） | **拒绝** | **拒绝** | **成功**（按启用压缩点/新上限的配置验收） |

### 2.2 四种标准 IBE 加密方案完整对照表

| `Sm9CipherScheme` | `EnType` | 标准条款依据 | KDF 拆分与 `K1 == 0` 规则 | IV 规则与 `C2` 布局 | 新接口默认与配置约束 |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `KDF_STREAM_XOR` | `0` | `GM/T 0044.4-2025` §7.1.1 A6.a / §7.2.1 B3.a | `K1 = K[0..mLen]`, `K2 = K[mLen..mLen+32]`；**`K1` 全零时加密重抽 `r`、解密拒绝** | 无 IV；`C2 = M ^ K1`（`mLen` 字节） | **新接口默认方案**；唯一允许搭配 `GMSSL_LEGACY_HMAC` / `DUAL_READ_COMPAT` 的方案 |
| `SM4_ECB_PKCS7` | `1` | `GM/T 0044.5-2016` 附录 D.2（历史回归） | `K1 = K[0..16]`, `K2 = K[16..48]`；**16B `K1` 全零时加密重抽 `r`、解密拒绝** | 无 IV；`C2 = SM4-ECB-PKCS7(K1, M)` | 解密须在 `SM9DecryptOptions` 显式指定 `SM4_ECB_PKCS7` |
| `SM4_CBC_ZERO_IV` | `2` | `GM/T 0044.4-2025` §7.1.1 A6.b / §7.2.1 B3.b | `K1 = K[0..16]`, `K2 = K[16..48]`；**16B `K1` 全零时加密重抽 `r`、解密拒绝** | 固定全零 `IV = [0; 16]`（不写入 `C2`）；`C2 = SM4-CBC-PKCS7(K1, 0^16, M)` | 与 `PREFIXED_IV` 共享 `EnType=2`，须由协议事先约定并在 `SM9DecryptOptions` 显式指定 |
| `SM4_CBC_PREFIXED_IV` | `2` | `GB/T 38635.2-2020` §9.2 A6.b / §9.4 B3.b & 附录 A.5 | `K1 = K[0..16]`, `K2 = K[16..48]`；**16B `K1` 全零时加密重抽 `r`、解密拒绝** | 生产用 CSPRNG 生成 16B `IV`（测试夹具支持固定 IV）；`C2 = IV \|\| SM4-CBC-PKCS7(K1, IV, M)`，`C3 = SM3(C2 \|\| K2)` | 解密须显式指定 `SM4_CBC_PREFIXED_IV`（要求 `C2.len >= 32` 且为 16 倍数） |

- **可判定冲突拒绝与 `EnType=2` 边界说明**：凡 `EnType` 与 `SM9DecryptOptions.scheme()` 不一致、点格式不符合策略、长度越界或 `C3` 认证不匹配的**可判定冲突**，均在各自检查阶段失败且保证零明文输出；两个共享 `EnType=2` 的 CBC 变体靠双方协议预先约定单一配置，绝不试解猜测，且不承诺两者互相误配时必定能从密文本身识别。

### 2.3 双层长度检查与内外层 DER 长度阶跃点

- **上限常量与防溢出**：
  - `MAX_SINGLE_IBE_PLAINTEXT_BYTES = 16,777,216`（`16 MiB`）；最宽合法密文上限 `MAX_SINGLE_IBE_CIPHERTEXT_BYTES = 16,777,365`（`16 MiB + 149 B`）；`MAX_DERIVED_KEY_BYTES = 1,024`。所有 `checked_mul(8)`、PKCS#7 填充长度与 TLV 长度累加（`checked_add`）均在分配前完成检查（大文件流式协议归入后续独立设计，不在本版冒充现成文件格式）。
- **解密端双层检查**：①预检拒绝 `der.len > 16,777,365`、非最小化 DER 及结构可判定的 `C2` 越界；②对等长边界（如 `SM4_CBC_PREFIXED_IV` 下 `16,777,216 B` 明文 + 16B 填充与 `16,777,217 B` 明文 + 15B 填充均产出 `16,777,365 B` DER），先验 `C3` 认证，内部解密去填充后再校验 `1 <= plain_len <= 16,777,216`，超限则清零内部缓冲并拒绝返回（用两份已认证的等长夹具样本 + `16,777,366 B` 样本专项验证）。
- **已核对的 DER 长度字段阶跃点（均纳入回归用例，以未压缩 `C1` + `XOR` 为基准核对外层切换）**：
  - **外层 `SEQUENCE` 长度字节切换对应的明文字节数**：`20 / 21`（1B -> 2B `81 80`）、`147 / 148`（2B `81 FF` -> 3B `82 01 00`）、`65,426 / 65,427`（3B `82 FF FF` -> 4B `83 01 00 00`）、`16,777,105 / 16,777,106`（4B `83 FF FF FF` -> 5B `84 01 00 00 00`）；
  - **内层 `C2 OCTET STRING` 长度字节切换对应的 `C2` 字节数**：`127 / 128`、`255 / 256`（同时为旧接口明文上限）、`65,535 / 65,536`、`16,777,215 / 16,777,216`。

---

## 三、原生加载、JNI 探针边界、`IllegalCallerException` 防护与 FFI 安全契约

### 3.1 加载校验、JNI 抽查边界与 `--illegal-native-access=deny` 防崩溃

1. **内置单库 vs 外部库导出符号校验边界**：
   - **内置 `bundle.format=2` 资源与 FFM 路径**：构建/发版阶段由 `nm` / PE 导出表全量核验 30 个 v1 C 符号 + 30 个 v1 JNI 符号 + v2 C/JNI 符号集合；FFM 运行时对 `v2` 全量绑定 v1+v2 C 符号，无 v2 探针时必须完整绑定全部 30 个 v1 C 符号（部分缺失即报残缺库失败，**不触发** `missingCAbiSymbols` 回退）。
   - **外部 JNI 库（无 v2 探针）的精确承诺边界**：
     - 当通过显式文件属性 `-Dgmkit.sm9.native.path=/path/to/lib` 加载时，Java 加载器直接解析该二进制文件（ELF `.dynsym` / Mach-O 符号表 / PE Export Table）核对全部 **30 个 `Java_cn_gmkit_sm9_SM9NativeBridge_*` 符号**齐全后才允许标记为 `nativeAbiVersion = 1`，因此显式路径下的空库与**“恰好仅含 3 个探针符号的残缺库”**均在初始化阶段直接被拦截失败；
     - 当通过不透明系统路径 `System.loadLibrary("gmkitsm9")`（Java 8 无法取得底层文件路径）命中无 v2 探针的外部库时，三步可执行探针（`sm9SignCtxNew -> sm9SignInit -> sm9SignCtxFree`）用于拦截空库或无关动态库；文档如实说明系统路径下的三步探针属于初始化抽查（完整 v1 兼容仅针对经核验的官方 `0.10.3` 发行库），同时在 `SM9JniBackend` 所有方法外层统一捕获 `UnsatisfiedLinkError` 并封装为 `SM9Exception`（杜绝残缺系统库向业务层裸抛 `Error`）。
   - 独立子进程测试矩阵覆盖：①真实 `0.10.3` 双库、②无符号空库、③**仅导出 3 个探针入口的残缺夹具库**、④未知 ABI 版本 `99` 夹具库、⑤内置摘要/资源损坏 JAR。
2. **修复 JDK 24/25+ `--illegal-native-access=deny` 初始化崩溃与精确后端断言**：
   - 在 SM9NativeLoader.java 与 SM9JniBackend.java 中补齐对 **`IllegalCallerException`（及受限原生调用抛出的 `RuntimeException`）** 的捕获——确保在 JDK 25 `--illegal-native-access=deny` 且强制 `-Dgmkit.sm9.backend=jni` 或显式 `native.path` 时，`SM9.isAvailable()` 安全返回 `false` 并通过 `nativeLoadErrorMessage()` 报告受限访问拒绝，**绝不抛出 `ExceptionInInitializerError`**（纳入独立子进程必测用例）。
   - 升级 SM9PackagedRuntimeSmoke.java 支持 `-Dgmkit.sm9.expectBackend=FFM|JNI|Pure-Java` 精确后端枚举断言，并在五平台 FFM 冒烟命令中显式传入 **`-Dgmkit.sm9.backend=ffm -Dgmkit.sm9.requireNative=true -Dgmkit.sm9.expectBackend=FFM`**（封堵 `requireNative=true` 在默认 `auto` 策略下回退至 JNI 的路径）。

### 3.2 Rust 核心静态规则、句柄并发、FFI 切片与 v1/v2 ABI 细则（完整保留）

- **Crate 分层与 Clippy 门禁**：`packages/rust/gmkit-sm9` 开启 `#![forbid(unsafe_code)]` 与 `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]`；`gmkit-sm9-ffi` / `gmkit-sm9-wasm` 顶层开启 `#![deny(unsafe_code)]`，仅在导出函数边界局部标注 `#[allow(unsafe_code)]`（Rust 2024 对应 `#[unsafe(no_mangle)]`）；Linux FFI 构建采用 `-C link-arg=-static-libgcc` 并通过 `GLIBC <= 2.34` 与 UBI9 容器验证。
- **句柄类型隔离、在途关闭与 Panic 边界**：
  - `AtomicI64` 注册表按 `SignMaster`、`SignUser`、`EncMaster`、`EncUser`、`SignContext(Mutex<SignCtxState>)`、`KexSession(Mutex<KexSessionState>)` 强类型分表存储，跨类型传参直接失败；
  - `*_free` 幂等移除注册表项（传入 `0` 或重复关闭无操作），并发在途调用持有的 `Arc` 在最后一个强引用退出时触发 `ZeroizeOnDrop` 擦除私钥/标量；
  - 全部 C-ABI 与 JNI 入口顶层包裹 `std::panic::catch_unwind`，将可展开 panic 转化为各签名对应的失败返回值（`0L` / `0` / `null` / `void`）并将受影响的可变会话标记为失效，由独立 JVM 子进程测试验证。
- **C `update` vs JNI `update` 及 v1 / v2 输出缓冲区精确规则**：
  - **C `gmkit_sm9_sign_update` / `verify_update`**：先校验句柄有效、上下文处于对应活动态且 `data_len >= 0`；当 `data_len == 0` 时接受 `(NULL, 0)` 并直接返回 `1`（不调用 `from_raw_parts(null, 0)`）；`data_len > 0` 时要求 `data != NULL`。
  - **JNI `sm9SignUpdate` / `sm9VerifyUpdate`**：要求 `jbyteArray != null`、`offset >= 0`、`length >= 0` 且 `offset <= arrayLen - length`；校验通过后若 `length == 0` 则转发为 C 层 `(NULL, 0)` 以复用句柄状态校验。
  - **v1 固定容量要求**：完整保留 `gmkit_sm9_sign_finish` 要求 `sig_cap >= SM9_SIGNATURE_SIZE`、`gmkit_sm9_encrypt` 要求 `int64_t out_cap >= 367`（`int32_t *out_len`）、`gmkit_sm9_decrypt` 要求 `int64_t out_cap >= 255`（`int32_t *out_len`）；其余全部 v1 C/JNI 函数拒绝任何 `NULL` 指针、空数组引用或 `<= 0` 长度。
  - **v2 大小查询与失败写零规则**：v2 变长输出 C 函数使用 `int64_t out_cap` 与 `int64_t *out_len`；当 `out_ptr == NULL` 且 `out_len != NULL` 时写入所需最大字节数并返回 `1`，**且长度查询不得消耗、推进或终结任何签名/KEX 会话状态**；调用失败时仅在 `out_len != NULL` 时写 `*out_len = 0`，且在认证通过前绝不向 `out_ptr` 写出未认证明文。调用方负责保证指针在当次同步调用栈内有效、对齐合法且输入输出区间不重叠。

---

## 四、按阶段/套件适用集合核对的互操作矩阵与 M3~M5 交付闭环

### 4.1 按（阶段、套件、实现、入口）核对适用 Case ID 集合

`vectors/sm9.json` 为每条用例显式声明适用套件标签（`public-vector`、`internal-historical-hid02`、`internal-deterministic-hook`、`loader-v1-compat`），严禁为跑内部测试而在正式 `gmkitx-*.tgz` npm 包中导出内部随机源或 KDF 故障注入钩子：

| 验收组合 | 必测适用集合与核对规则 |
| :--- | :--- |
| **M2：`gmkit-sm9` Rust 核心 + Java `SM9PureBackend`** | `public-vector` + `internal-historical-hid02`（`0044.5-2016` B.2）+ 仅在测试构建/包级私有测试可见的确定性随机/固定 IV 与四模式 `K1 == 0` 分支用例 |
| **M3：Java（JNI / FFM / Pure）+ Rust 测试 CLI** | 每个公开可调用入口的 `public-vector` 固定输入校验 + 跨进程双向往返（含随机签名、随机 IV CBC、6 类文件与内存 PEM、KEM、`hid=0x03` KEX 的对端解算验证） |
| **M3：外部 `0.10.3` v1 夹具与异常加载器套件** | `loader-v1-compat`：v2 旧入口写 -> `0.10.3` 读、`0.10.3` 写 -> v2 双读、v1 拒绝 v2 扩展能力，以及空库/3 探针残缺库/未知版本/内置损坏/`--illegal-native-access=deny` 子进程断言 |
| **M5：正式候选 `gmkitx-*.tgz`（Node 18~24 + Chromium）** | Node ESM/CJS 与真实浏览器可见的全部 `public-vector` 解码/验签/解密/解封与三端字节往返 + 公开负例（篡改、越界、缺随机源、`#secretKey` 序列化/展开/日志脱敏及 `zeroize()` 边界） |

- **零漏测铁律**：每个组合的执行器必须将实际运行通过的 ID 集合与清单中声明归属该组合的 ID 集合做精确集合相等断言——缺失、重复 ID、同一 ID 篡改负载、零执行或必测后端被跳过一律判败；既有 `npm run parity`（`vectors/interop.json`）与 Java / TS `0.10.1` 消费者回归保持独立必跑。

### 4.2 M3 ~ M5 关键工程与单候选制品闭环清单

1. **分版文档同步与线上切换时序（M3）**：
   - `DocsHome.vue` 与 `DocsLayout.vue` 按 `catalog/packages.json` 拆分读取 TS 与 Java 版本（连同 guide/java.md 的主包/Gradle/SM9 依赖片段、manual/java/sm9.md 的 KEX 支持说明、`manual/java/api/sm9.md` 与 `api/manual-coverage.json` 一并更新，Playwright 逐项校验 5 个安装标签展示与复制文本）；
   - **避免主站提前展示未发布版本**：因 `main` 推送会自动触发 `docs.yml` 部署 `gmkit.cn`，M2/M3 功能合入 `main` 时先保持对外文档展示已发布版本（或在发版准备提交中先完成五平台构建验收，待 `java-v0.11.0` Maven Central 可下载确认后再合入对外安装版本号切换与快照更新）。
2. **工作流监听路径补齐**：
   - `ci.yml`、`docs.yml` 与 `sm9-native.yml` 的 `push` / `pull_request` 均加入 `'packages/rust/**'`，`sm9-native.yml` 同时监听 `'vectors/sm9*'` 与 `'scripts/*sm9*'`，分别覆盖仅改 Rust 与仅改向量的 PR。


## 五、首批接口约定

KEM 的 `ciphertextBytes()` 和解封入口只交换裸点。默认 65 B，显式压缩后 33 B。独立 BIT STRING 转换分别得到 68 B 和 36 B。包含密钥的完整包只供本地显式归档。禁止将完整包发送给对端或打印到日志。

新 IBE 入口默认写未压缩点，读入接受两种点格式。仅 XOR 可以显式使用历史 HMAC 或双读，并适用新长度上限。压缩短报文和 256 B 未压缩报文分别验收，均须由 v2 新入口读取。无选项接口上限固定不变。

| 后端 | isAvailable | nativeAbiVersion | capabilityLevel |
| --- | --- | --- | --- |
| JNI / FFM v2 | true | 2 | 2 |
| 外部 v1 | true | 1 | 1 |
| Pure-Java | true | 0 | 2 |
| 初始化失败或策略拒绝 | false | 0 | 0 |

`gmkit.sm9.requireAbiv2=true` 要求能力 2，`gmkit.sm9.requireNative=true` 排除 Pure。内置 format 2 缺件、摘要错误、探针缺失或 ABI 未知均停止加载。只有外部库可以在没有 v2 探针时按 v1 校验。

每个验收观察值包含阶段、套件、实现、入口、用例 ID、载荷摘要和实际结果。独立保存的清单要求各项恰好出现一次。无可用环境的组合必须单列未验收。

## 六、原文样例核验记录

- GB/T 38635.2-2020 附录 A.5 印刷页 36 的前置 IV CBC 样例中，按去掉 IV 的密文与 K2 计算可以复现印刷的 C3（12af…b03c）。GMKit 对携带 IV 的完整 C2 做认证。原样转录用例应拒绝，按完整 C2 重算的 97db…9a34 作为项目正例。两种 CBC 配置均不尝试另一种认证规则。
- 历史 GM/T 0044.5-2016 B.2 的响应方纵坐标取印刷页 13 的完整转录。两种身份域的确认值和会话密钥分别验收。
