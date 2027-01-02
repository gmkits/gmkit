# GMKit Studio V5 工具站

GMKit Studio 是 monorepo 内的 Vue3 + Vite + TypeScript 工具站应用。V5 不再是产品展示页，而是面向开发者的在线工具体验：顶部搜索、左侧分类、中间工具网格/工作台、右侧预留投放 rail。

## 结构

- 首页只显示最近使用或常用工具，不重复渲染分类分组。
- 分类使用 query 驱动，例如 `/?category=crypto`。
- 工具统一使用 `/tools/:toolId` 路由。
- 最近使用保存在 `localStorage: gmkit_recent_tools_v5`，最多 8 个。
- 右侧 rail 仅保留空槽位，不包含广告文案。

## 工具能力

- GMKit：SM2、SM3、SM4、ZUC 使用 workspace 依赖 `gmkitx` 真实执行。
- SM9：不在 TypeScript 中实现；保留 Java API / WASM runtime 边界，未配置时直接报错。
- 输出：密钥、公钥、私钥、压缩公钥、Hex、Base64、PEM、JWK 等多结果不再塞进一个 JSON，而是以独立字段卡片展示并支持单独复制；私钥、对称密钥（含 `oct` JWK）与派生密钥默认全掩码隐藏，普通“复制”“复制全部”与“交换”不会在未显式展开前泄露敏感字段。
- PEM/DER 互转保留 DER 字节，双向核对单个容器与 PEM 标签。PKCS#8 私钥使用 `PRIVATE KEY`，加密的 PKCS#8 使用 `ENCRYPTED PRIVATE KEY`，SEC1 使用 `EC PRIVATE KEY`。PKCS#1 的 RSA 私钥和公钥分别使用 `RSA PRIVATE KEY` 和 `RSA PUBLIC KEY`，SPKI 公钥使用 `PUBLIC KEY`。标签不匹配或结构未知时拒绝转换。容器检查不能证明密钥有效或证书可信。
- JSON：专用 `JsonWorkspace` + Web Worker，支持格式化、压缩、校验、修复、JSONPath、Schema、树视图和错误行列定位。
- 通用工具：AES/RSA/PBKDF2、3DES、摘要、编码、JWT、YAML/TOML、Mock、UUID/ULID/Cron、文本处理、CIDR/UA/DNS/cURL 等均通过浏览器 API 或成熟依赖真实执行。
- 非国密依赖：JWT 使用 `jose`，Diff 使用 `diff`，大小写转换使用 `change-case`，Slug 使用 `slugify`，HTTP 状态码使用 `statuses`。
- 网络工具会发真实请求；请求失败时展示错误，不返回 mock 成功。

## 输入输出约定

- 生成类工具优先输出可复制字段，例如 `privateKeyHex`、`publicKeyBase64`、`compressedPublicKeyHex`、`keyHex`、`ivBase64`。
- RSA 生成密钥需先选择用途：`OAEP 加解密` 生成加解密 JWK/PEM，`PSS 签名验签` 生成签名验签 JWK/PEM。
- RSA 加解密和签名验签的工作台输入使用 JSON，字段名支持 `publicJwk`、`privateJwk`、`message`、`ciphertext`、`signature`。
- SM2 公钥压缩/解压是独立页签，直接输入公钥 Hex 或 `{ "publicKey": "..." }`。
- 可输入密钥或口令的工具，以及包含敏感输出的操作，点击“交换”仅将主输出移入输入框并清除原输入。主输出为隐藏字段时需先显示。普通摘要和编码工具仍支持双向交换。
- 修改输入、选项或交换内容会使旧任务失效。后台计算可能继续，但迟到的结果不会覆盖当前内容和选项。
- 选项面板按当前页签过滤；页面上出现的选项都必须被 runner 实际使用。

## 命令

```bash
npm run dev -w apps/gmkit-studio
npm run type-check -w apps/gmkit-studio
npm run test:unit -w apps/gmkit-studio
npm run build -w apps/gmkit-studio
```

根目录快捷命令：

```bash
npm run studio:dev
npm run studio:type-check
npm run studio:build
```

## 说明

- V5 视觉参考 `gmkit-studio-clean-vue-redesign-v5.html`，但实现是组件化 Vue 工程，不复制静态 HTML。
- `curlconverter` 会按需动态加载；构建时可能出现其 `web-tree-sitter` 相关 warning，不影响构建退出码。
