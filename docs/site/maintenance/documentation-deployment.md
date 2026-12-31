---
title: 文档构建与部署
description: 说明 VuePress、TypeDoc、Javadoc、版本快照、链接检查和部署产物流程。
icon: cloud-upload
category:
  - 项目维护
tag:
  - VuePress
  - EdgeOne
  - GitHub Actions
---

# 文档构建与部署

`.github/workflows/docs.yml` 在 Pull Request 和 `main` 上都执行 `docs:verify`，并上传验证过的站点产物。Pull Request 只验证。`main` 推送只有在安装页对应的制品均可下载时才部署。确认线上版本时，检查部署任务及 `deployment.json` 中的提交号。

## 本地验证

文档工具链与 CI 统一使用 Node.js 22.15+ 和 JDK 21（设置 `JAVA_HOME`）；这是构建要求，不改变发布 Java 库的 Java 8 运行基线。旧 JDK 的 Javadoc 可能生成失效锚点，不能用缓存产物代替当前 JDK 的生成结果。

```bash
npm ci
npm run docs:verify
```

`docs:verify` 会构建 gmkitx，生成 TypeDoc 与 Java/SM9 聚合 Javadoc，检查公开 API、版本、措辞、部署契约和链接，再执行 Node、Go、Python、Rust、Hutool 示例。SM9 普通文档测试只检查平台诊断和后端不可用时的行为。Java Javadoc 使用 `doclint=all`，公共成员缺少参数、返回值或异常说明时会失败。SM9 原生库在五个平台分别执行测试。

VuePress 使用锁文件安装的工具链，Rolldown 正确性和未知警告直接使构建失败，仅自身的性能报告按下文策略完整输出（配置依据见 [Vite build.rolldownOptions](https://vite.dev/config/build-options.html#build-rolldownoptions)）。浏览器兼容数据库的更新时间提示不属于打包器警告，应在依赖维护时单独更新。内容关键词、TypeDoc 参数标签和成员覆盖检查可以防止遗漏，但不能证明注释语义正确，仍需对照实现和可执行示例审查。

构建后链接门禁枚举全部 HTML（包括 TypeDoc/Javadoc），检查本地页面、资源和锚点；扩展名省略的路径按 `.html` 或目录首页解析，缺页不会退回 SPA 首页。此命令不访问外部站点，外链可用性不属于这项本地验证的证据。

Rust 示例默认使用临时 Cargo 缓存下载锁定依赖。若本机证书吊销服务或 registry 不可达，`docs:verify` 会失败，不自动跳过或关闭证书校验。可在 `docs/site/examples/rust` 运行 `cargo test --locked --offline`，或在运行 `docs:verify` 时显式设置 `CARGO_HOME` 指向已有缓存并设置 `CARGO_NET_OFFLINE=true`。这仍会真实编译、执行所有示例，缺少缓存即失败；报告必须注明离线依赖条件，不能声称全新依赖下载已通过。脚本不会删除外部指定的 Cargo 缓存。

## 部署顺序

`docs:build` 在 VuePress 完成渲染后执行静态压缩，覆盖最终 HTML 和生成 API。gzip/Brotli/Zstd 分别使用级别 6/5/3，最多同时处理四个文件；原文件始终保留，仅保存体积更小的副本。正确性/未知 warning 和压缩失败都返回非零，不允许以缺失副本掩盖错误。Zstd 使用 Node.js 内置 zlib，要求 Node.js 22.15 及以上。

唯一单独分类的诊断是 Rolldown 自身的 `PLUGIN_TIMINGS`：完整传递给默认日志，不关闭检测。它反映插件与 link 阶段的耗时比例，不表示输出错误，正常 Vue/CSS 编译也可能触发。策略测试验证未知代码、插件自报或相同消息子串不能绕过门禁；[上游定义](https://rolldown.rs/reference/InputOptions.checks#bundlertimings)说明了计时口径。

`deployment.json` 和 `api/versions.json` 由后续部署或快照步骤更新，因此排除压缩并清理旧副本，避免源站优先返回过期压缩内容。

部署前按 `docs/site/catalog/packages.json` 分别读取 npm 和 Maven 版本，检查 `gmkitx` 压缩包、`gmkit-parent` 和 `gmkit-bom` 的 POM，以及 `gmkit` 和 `gmkit-sm9` 的 POM 与 JAR。检查允许 HTTPS 重定向，每轮只重试尚不可用的文件。

| 触发方式 | 制品仍不可下载时的处理 |
| --- | --- |
| `main` 推送 | 间隔 5 秒检查两轮，仍缺失时保留构建产物并在摘要中说明跳过部署 |
| 手动 `deploy=true` 或正式发版联动 | 每分钟重试一次，最多检查 16 轮，耗尽后任务失败并列出缺失文件 |

主站更新按以下顺序执行。

1. Action 写入 `deployment.json`，记录 commit、构建时间、Action run 和 Java/TypeScript 版本。
2. 上传产物并完成上述制品检查后，核对站点 SHA-256 和提交号，通过 rsync 部署到 CN 源站的 `/home/gmkit-site/www/`。
3. 源站检查首页、TypeDoc、Javadoc 和 `deployment.json` 中的 commit。
4. 源站验证通过后，调用中国大陆 EdgeOne 的 `CreatePurgeTask`，同时刷新 `gmkit.cn` 与 `www.gmkit.cn`。
5. 轮询 `https://gmkit.cn/deployment.json`，直到读取到本次 commit，并确认 `https://www.gmkit.cn/deployment.json` 通过 HTTPS 跳转到规范域名的同一路径。

rsync 使用 `--delay-updates --delete-delay`。主站更新包括两种语言的最新 API，排除 `/api/*/versions/` 和 `/api/versions.json`，保留快照工作流维护的历史 API 和版本索引。

## GitHub Secrets

部署使用仓库已有的国内主机、账号、私钥和 EdgeOne 中国大陆凭据：

| Secret | 用途 |
|:--|:--|
| `USER` | 国内源站的 SSH 用户 |
| `SSH_KEY` | 部署私钥 |
| `CN_HOST` | 国内源站地址 |
| `CN_SSH_HOST_FINGERPRINT` | 可信渠道核对的 SSH `SHA256:` 主机指纹 |
| `TENCENT_SECRET_ID_CN`、`TENCENT_SECRET_KEY_CN` | EdgeOne 中国大陆 API 凭据 |
| `EDGEONE_ZONE_ID_CN` | `gmkit.cn` 所属 EdgeOne Zone |

指纹必须在可信主机控制台或云平台控制面核对，不能把首次 `ssh-keyscan` 的输出直接当作可信值。部署脚本只把与预置指纹匹配的主机公钥写入临时 `known_hosts`；缺少 secret 或指纹不匹配时直接失败。

## 手动执行

手动运行 `docs.yml` 默认只验证并上传产物。若版本快照已验证，只有主站部署失败，待制品同步完成后在默认分支选择 `deploy=true` 重跑整站验证和部署。

EdgeOne 请求失败、限流重试耗尽、源站校验失败、CDN 未读到本次 commit，或 `www` 没有通过 HTTPS 跳转到规范域名，都会使工作流失败。`https://gmkit.cn` 是规范域名；`https://www.gmkit.cn` 只作为兼容入口，不维护第二份站点内容。

## API 版本快照

稳定版实际发布成功后，`publish-java.yml` 或 `publish-ts.yml` 在默认分支异步启动 `docs-api-snapshot.yml`。发布工作流只确认触发成功，站点更新结果要查看对应的 **Docs API Snapshot** 运行记录。预发布和演练不会触发同步。

快照使用当前文档工具链，按 `java-v<version>` 或 `ts-v<version>` 不可变标签提取源码。发布联动先等待制品可下载，再把单语言 API 部署到对应目录。

- TypeScript：`/api/typescript/versions/<version>/`
- Java：`/api/java/versions/<version>/`

工作流只将源站已有 `index.html` 和 `snapshot-manifest.json` 的快照列入 `api/versions.json`，逐一核对标签提交。本次发布的快照缺失或提交不符时，清单更新失败。

正式发版传入 `sync_site=true`。快照和清单通过公网验证后，工作流再调用 `docs.yml` 更新主站和最新 API。两次部署共用 `docs-production-deploy` 并发组，按顺序执行。快照或清单失败时，修复原因后可在默认分支重跑对应的快照工作流，保留原标签并设置 `mode=snapshot`、`deploy=true`、`publish_manifest=true` 和 `sync_site=true`。无需重新发布包。

历史快照回填时使用 `deploy=true`，保留默认的 `sync_site=false`，只更新指定快照和可选的版本清单。例如首次回填可按以下顺序执行。

1. `java-v0.10.0`，`publish_manifest=false`。
2. `java-v0.10.1`，`publish_manifest=false`。
3. `ts-v0.10.1`，`publish_manifest=true`。

手动运行还可以用 `mode=latest` 与指定 `ref` 只重建某一语言的 latest API。该入口不修改版本清单，也不替代 `docs.yml` 的整站部署。
