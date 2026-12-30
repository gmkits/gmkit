# Issue #35：SM9 Linux 构建基线、ABI 支持下限与 GmSSL 来源核查记录

## 1. 构建基线与 ABI 下限决策

- **问题根因**：此前 `linux-x86_64` 与发布聚合任务使用浮动标签 `ubuntu-latest`（随 GitHub Runner 迁移至 Ubuntu 26，导致 `GLIBC_2.40+` 符号静默漂移），而 `linux-aarch64` 使用 `ubuntu-24.04-arm`，双架构构建基线不一致且缺乏 ELF 符号门禁。
- **锁定策略**：
  - `sm9-native.yml` 与 `publish-java.yml` 全部 Linux 任务显式固定为 `ubuntu-24.04`（x86_64）与 `ubuntu-24.04-arm`（aarch64），移除浮动 `ubuntu-latest`；同时将已退役的 `macos-14` Apple Silicon runner 更新为 `macos-15`。
  - 经远端 `readelf` 实测（Run `52744718094`）：
    - `linux-x86_64`：`libgmssl.so.3` 最高引用 `GLIBC_2.34`（`NEEDED=[libc.so.6]`），`libgmkitsm9.so` 最高引用 `GLIBC_2.4`（`NEEDED=[libc.so.6, libgmssl.so.3]`）。
    - `linux-aarch64`：`libgmssl.so.3` 最高引用 `GLIBC_2.34`（`NEEDED=[ld-linux-aarch64.so.1, libc.so.6]`），`libgmkitsm9.so` 最高引用 `GLIBC_2.17`（`NEEDED=[ld-linux-aarch64.so.1, libc.so.6, libgmssl.so.3]`）。
  - 因此将 Linux 预编译动态库符号上限门禁收紧并锁定为 **`GLIBC <= 2.34`**，声明最低 ABI 基线为 **`glibc >= 2.34`**（覆盖 RHEL 9 / Rocky 9 / AlmaLinux 9、Ubuntu 22.04 LTS+、Debian 12+、Ubuntu 24.04 LTS+）。
  - 明确不将未验证的 Alpine/musl 或低于 `glibc 2.34` 的旧发行版列为预编译 JAR 支持范围；旧环境需按同 commit 自行编译并通过 `-Dgmkit.sm9.native.path` 挂载。

## 2. ELF 动态依赖与符号版本门禁

- **校验脚本**：`scripts/verify-sm9-linux-abi.mjs`（单测 `scripts/test-sm9-linux-abi.mjs` 已接入 `npm run test:sm9-bundle`）。
- **动态依赖白名单（`readelf -d`）**：
  - `libgmssl.so.3`：仅允许系统基础 C 运行时（`libc.so.6`、`libm.so.6`、`libpthread.so.0`、`libdl.so.2`、`ld-linux-*.so.*`），禁止泄漏宿主 OpenSSL 或第三方动态库。
  - `libgmkitsm9.so`：除上述基础运行时外，必须且仅额外依赖同目录 `libgmssl.so.3`。
- **GLIBC 符号上限（`readelf -V`）**：所有引用符号版本必须 `<= GLIBC_2.34`；超出上限或未解析出版本表一律失败。
- **元数据与聚合审计**：`META-INF/gmkit/sm9-native.properties` 新增 `linux.build.baseline=ubuntu-24.04` 与 `linux.glibc.max=2.34`，由 `scripts/audit-maven-release.mjs` 在打包与发布前强制校验（Linux 环境下同时对聚合 JAR 内双架构 `.so` 执行 `readelf` 核验）。
- **最低基线与现代双环境消费验证**：同一聚合 JAR 同时在最低基线容器 `eclipse-temurin:17-jre-ubi9-minimal`（启动时通过 `getconf GNU_LIBC_VERSION` 强制断言 `glibc 2.34`）与现代宿主 `ubuntu-24.04`（`glibc 2.39`）执行 `SM9PackagedRuntimeSmoke`，覆盖 JNI 加载、主密钥与用户密钥生成、一次性与流式 `SM9Signature`（含 `reset`）、IBE 加解密、Unicode 路径加密 PEM 导入导出及 `close()` 释放后拒绝操作。

## 3. 上游 GmSSL 锁定来源与修复核查（核查日期：2026-12-30）

- **上游仓库**：`https://github.com/guanzhi/GmSSL`
- **锁定 Commit**：`d655c06b3a6b0fe8cff900f293bf0e5aac6eb0a2`（提交日期 `2023-12-12T08:05:31Z`，版本 `3.1.1`）
- **Git Tree SHA**：`32a7e345e351489246d1d1efb7bd426baf6e65bd`
- **公开安全公告与后续提交适用性核查**：
  1. GitHub Security Advisories（`repos/guanzhi/GmSSL/security-advisories`）：0 条已发布仓库公告。
  2. 上游 `02cfe3f3aa2fcb97cfd5defc522f389bf44b2d11`（2024-06-13，`sm9_enc_master_key_info_decrypt_from_der` 解码失败误返回 `1`）：**已在本项目 JNI 层完整缓解**——`packages/java/gmkit-sm9/src/main/c/gmkitsm9.c` 的 `master_key_info_decrypt_from_pem`（提交 `a85b0eb`）接管了签名与加密主密钥 PEM 解密、PBES2 参数校验、前导零标量左补齐与 `[1, N-1]` 范围检查，不调用存在返回值缺陷的上游函数，且有 `SM9MasterKeyPemTest` 回归覆盖。
  3. 上游 2024-04 之后对 `sm9_*` 文件的重命名与 X.509 集成重构（如 `fea2b018dc`、`cac8f394a0`、`08b925207e`）：属于 GmSSL `3.2.0-dev` 开发分支 API 重构；GMKit `gmkit-sm9` 不暴露 GmSSL X.509 层接口。
  4. 上游 2026-12 的 SM2 点校验提交（`f4ad938463`、`0f8aa58449`）与 P-256/TLS 1.3 提交（`c5ee40e3df`、`97c6d33a11`）：GMKit 的 SM2/SM3/SM4/ZUC 均由纯 Java / 纯 TypeScript 模块独立实现，不经过 `gmkit-sm9` JNI 调用 GmSSL 的 SM2 或 TLS 栈，因此不适用于 `gmkit-sm9` 调用路径。
