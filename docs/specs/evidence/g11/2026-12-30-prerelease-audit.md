# G11（#32）：发布前全栈依赖安全公告复核、制品保留策略与总表核查（2026-12-30）

## 1. 检索范围、数据源与时间戳

- **检索日期**：`2026-12-30`（UTC `2026-12-30T13:20Z`）
- **公告数据源**：
  - OSV 官方批量检索接口：`https://api.osv.dev/v1/querybatch` 与单条详情 `https://api.osv.dev/v1/vulns/<ID>`
  - npm 官方安全审计接口：`https://registry.npmjs.org/-/npm/v1/security/audits`（`npm audit --registry=https://registry.npmjs.org`）
  - GitHub Security Advisories（上游 GmSSL）：`https://api.github.com/repos/guanzhi/GmSSL/security-advisories`
- **版本与发布红线核验**：未创建任何 `ts-v*` / `java-v*` 标签，未上传 npm 或 Maven Central，`publish-java.yml` 仅以 `publish=false` 执行验证。

---

## 2. Maven 编译/运行时与测试依赖公告复核

### 2.1 ` org.bouncycastle` 运行时依赖升级（`1.83` → `1.87`）

对升级前的 `org.bouncycastle:{bcprov,bcpkix,bcutil}-jdk15to18:1.83` 执行精确 Maven 坐标 OSV 检索，检出 2026 年 9–12 月新增的 **6 条安全公告**：

| 公告 ID | 严重度 | 影响模块 | 摘要与可达性评估 | 处置结果 |
|:--|:--|:--|:--|:--|
| `GHSA-qp49-qgx5-5m26` | HIGH | `bcprov-jdk15to18` | Lazy ASN.1 sequence forcing 重置嵌套深度保护导致 DoS；**在 `cn.gmkit:gmkit` 解析不可信 SM2 DER 签名/密文路径上直接可达** | 升级至 `1.87` 已修复 |
| `GHSA-9pwp-9qqc-pr26` | CRITICAL | `bcprov-jdk15to18` | `rfc822Name` / URI 末尾点号绕过 Name Constraints（X.509 证书链校验，GMKit 核心不暴露证书链验证，但下游共享 classpath 可能受影响） | 升级至 `1.87` 已修复 |
| `GHSA-574f-3g2m-x479` | CRITICAL | `bcprov-jdk15to18` | GOST 28147 CTR 模式 255 块后重用密钥流（GMKit 不调用 GOST） | 升级至 `1.87` 已修复 |
| `GHSA-cggx-vw4r-j93f` | HIGH | `bcprov-jdk15to18` | RSA PKCS#1 验签在省略 `NULL` 的 `DigestInfo` 上跳过末尾哈希字节（GMKit 不暴露 RSA） | 升级至 `1.87` 已修复 |
| `GHSA-c3fc-8qff-9hwx` | MODERATE | `bcprov-jdk15to18` | LDAP store 注入（GMKit 不调用 LDAP store） | 升级至 `1.87` 已修复 |
| `GHSA-wg6q-6289-32hp` | MODERATE | `bcpkix-jdk15to18` | `bcpkix` 弱密码算法默认使用风险 | 升级至 `1.87` 已修复 |

- **兼容性回归修复**：BouncyCastle `1.85+` / `1.87` 修复 `GHSA-qp49-qgx5-5m26` 后，`StandardDSAEncoding.INSTANCE.decode` 对畸形 ASN.1 DER 签名由抛出 `IOException` 改为抛出 `IllegalArgumentException`。G06 `MalformedAndDifferentialTest` 捕获该行为变化后，`SM2DigestSigner.verifySignature` 已同步捕获 `IOException | RuntimeException` 并统一返回 `false`，保持验签契约与 Java 8 字节码基线（`major=52`）不变。
- **升级后 OSV 复核结果（`2026-12-30`）**：

| Maven 坐标 | 版本 | Scope（`gmkit` / `gmkit-sm9`） | OSV 检出公告数 |
|:--|:--|:--|:--:|
| `org.bouncycastle:bcprov-jdk15to18` | `1.87` | `compile` / `test` | **0** |
| `org.bouncycastle:bcpkix-jdk15to18` | `1.87` | `compile` / — | **0** |
| `org.bouncycastle:bcutil-jdk15to18` | `1.87` | `compile` / — | **0** |
| `com.networknt:json-schema-validator` | `2.0.4` | `test` / — | **0** |
| `org.junit.jupiter:junit-jupiter` | `5.10.2` | `test` / `test` | **0** |
| `cn.hutool:hutool-crypto`（文档示例） | `5.8.43` | `docs/site/examples/hutool` | **0** |

---

## 3. npm 工作区依赖复核

- **`packages/ts`（`gmkitx` 发布包）**：
  - `dependencies`：**0 个运行时依赖**（纯自包含 TypeScript/ESM/CJS/IIFE 产物）。
  - `npm audit -w packages/ts --registry=https://registry.npmjs.org`：**0 vulnerabilities**（PR #36 / Issue #23）。
- **`apps/gmkit-studio`**：
  - `npm audit -w apps/gmkit-studio --registry=https://registry.npmjs.org`：**0 vulnerabilities**（PR #37 / Issue #33，`node-forge@^1.6.0`、`dompurify@^3.5.2`）。
- **`docs/site`（仅静态站点构建工具链，不进入任何发布库）**：
  - **0 critical vulnerabilities**；剩余告警均为 `vuepress@2.0.0-rc.33` / `vuepress-theme-hope@2.0.0-rc.112`（上游依赖 `domutils` / `parse5`）及 `typedoc@0.28.20`（`minimatch`）构建期传递依赖，`npm audit fix --force` 会将 `typedoc` 降级至不兼容的 `0.23.x`，已在 Issue #24 逐项记录影响面（仅消费仓库受控 Markdown/源码，不处理外部不可信输入，不随 npm/Maven 发布）。

---

## 4. Native GmSSL 来源与 Linux ABI 基线复核

- **上游锁定 Commit**：`https://github.com/guanzhi/GmSSL` `d655c06b3a6b0fe8cff900f293bf0e5aac6eb0a2`（`v3.1.1`，Git Tree `32a7e345e351489246d1d1efb7bd426baf6e65bd`）。
- **OSV commit 检索与 GitHub Security Advisories**：**0 条公开漏洞公告**。
- **上游后续补丁包含关系**：`02cfe3f3aa`（加密主密钥 DER 解码错误返回值）已由本仓 `gmkitsm9.c` 的 `master_key_info_decrypt_from_pem` 独立接管并由 `SM9MasterKeyPemTest` 覆盖；上游 SM2/TLS 1.3 提交不经过 `gmkit-sm9` JNI 路径（详见 `docs/specs/evidence/issue-35-sm9-linux-abi.md`）。
- **Linux ABI 门禁**：构建固定于 `ubuntu-24.04` / `ubuntu-24.04-arm`，`scripts/verify-sm9-linux-abi.mjs` 强制校验 ELF `NEEDED` 白名单与 `GLIBC <= 2.34`，并在 `eclipse-temurin:17-jre-ubi9-minimal`（`glibc 2.34`）与 `ubuntu-24.04`（`glibc 2.39`）双环境完成聚合 JAR 冒烟消费验证。

---

## 5. 制品保留策略与下载后 SHA-256 校验

- `.github/workflows/docs.yml`：站点包 `retention-days: 30`，`deployment.json` + 全站逐文件 `site-sha256.txt` 摘要构件 `retention-days: 90`；部署 Job 下载后强制核对当前 `GITHUB_SHA` 与逐文件 `sha256sum -c`。
- `.github/workflows/docs-api-snapshot.yml`：快照包 `retention-days: 30`，`snapshot-manifest.json` + `versions.json` 摘要构件 `retention-days: 90`；部署 Job 下载后强制比对清单一致性，远端部署前后执行 `verify-api-snapshot-manifest.mjs` 与 `sha256sum -c`。
- `.github/workflows/publish-java.yml`：`gmkit-sm9-aggregate` 与 `sm9-runtime-bundle` 提升至 `retention-days: 30`，新增 `gmkit-java-release-summary-*`（`retention-days: 90`）；下游五平台测试与发布 Job 下载后先核对 SHA-256 再执行。

---

## 6. 剩余唯一外部阻塞项（按用户要求暂缓）

- G02–G10、#33、#35 全部 11 项代码与工具链治理 Issue 均已通过远端 CI 合并并关闭。
- 仅 **CN 源站 SSH 连通性**（对应 `#22` G01 生产部署尾项与 `#32` G11 生产域名 `gmkit.cn/deployment.json` 复验）按用户“源站先不管”指示保持暂缓，`#21`、`#22`、`#32` 保持 OPEN 并如实标记为外部源站待恢复状态，不伪造生产部署通过。
