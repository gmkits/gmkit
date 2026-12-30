---
title: 格密码、P-256 与 SM2 的近期研究
description: 核对 2026 年两轮密码研究披露、离散对数预印本和浏览器证书政策，判断它们对 GMKit 接入的影响。
category: [使用指南]
tag: [SM2, ECC, 后量子密码]
---

# 格密码、P-256 与 SM2 的近期研究

**核查日期：2026 年 12 月 6 日。** 对 GMKit 接入方，目前有期限的工作是检查对外网站的证书链。对采用标准 SM2 的业务，本轮公开材料尚未给出在现实预算内由公钥恢复私钥的结果。对需要保密多年或服役多年的系统，现在就有理由规划后量子迁移。[Chrome 安全团队公告](https://blog.google/security/keeping-https-connections-safe-in-chrome/) · [NSA 迁移说明](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)

## 哪些事情已经公开？

- **11 月 16 日，第一轮格密码研究向专家披露。** Anthropic 报告了一种量子算法，针对部分结构化格问题。随着底层环的次数增大，估算的求解成本比此前预期增长得慢。ML-KEM 和 ML-DSA 的现行参数固定这个次数，通过改变模的秩来调整强度。把新方法代入这些具体参数，成本远高于已知方法。CIRG 于 11 月 30 日公布评估；英国 NCSC 于 12 月 1 日维持后量子迁移建议。[CIRG 技术评估](https://cirg.org/statements/1/) · [NCSC 声明](https://www.ncsc.gov.uk/news/ncsc-statement-on-recent-post-quantum-cryptography-research)
- **11 月 24 日，独立团队提交离散对数预印本，12 月 3 日修订。** 作者在给定张量收缩构造成立的前提下，给出适用于素域上素数阶椭圆曲线的经典、确定性次指数算法。渐近界描述输入位数增长时所需资源怎样变化。判断它在 256 位时是否有优势，还需要该点上的时间、内存和与已有方法的比较。摘要没有报告恢复实际 P-256 私钥的演示或成本。[IACR 论文与修订记录](https://eprint.iacr.org/2026/3020)
- **12 月 2 日，第二轮披露进入公众视野。** 美国 ONCD、NSA 和 CISA 表示，研究机构报告了涉及部分在用密码系统的发现，当前评估认为对公众没有即时、广泛的威胁。公告没有列出具体算法、参数或攻击成本。[政府联合声明](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
- **12 月 3 日，浏览器公布产品措施。** Chrome 公布了涉及 ECDSA P-256 CA 密钥的信任变更日期。Mozilla 表示将优先使用混合后量子密钥协商，在无法协商混合方案时提高 P-384 的优先级。这两项决定分别关系到证书验证和连接协商。[Chrome 公告](https://blog.google/security/keeping-https-connections-safe-in-chrome/) · [Mozilla 公告](https://blog.mozilla.org/en/mozilla/post-quantum-transition/)
- **12 月 5 日，Anthropic 与 OpenAI 说明第二轮发现的性质。** 两家公司分别发现了部分在用密码系统的底层数学弱点，并明确说明这些发现独立于第一轮格密码论文，也不影响 NIST 后量子标准。双方限制了方法的披露。现有信息无法据此确定目标就是 P-256 或 SM2，也无法认定 11 月 24 日的预印本使用了相同方法。[两家公司联合声明](https://www.anthropic.com/news/joint-statement-cryptography)

## 我的证书链需要处理吗？

Chrome 计划自 **2027 年 3 月 15 日**起，停止信任链至 ECDSA P-256 CA 密钥的网站证书。打开浏览器的证书查看器，查看网站实际使用的证书路径，逐张检查中间 CA 和根 CA 的**主体公钥算法与命名曲线**。曲线可能显示为 `P-256`、`secp256r1` 或 `prime256v1`。只看「签名算法 ECDSA with SHA-256」无法判断该证书持有者公钥的曲线。[Chrome 安全团队公告](https://blog.google/security/keeping-https-connections-safe-in-chrome/)

若任一 CA 使用 P-256，请在截止日前向 CA 或托管商申请能链至其他受信 CA 密钥的新证书，部署后重新查看实际路径。换一把网站叶证书私钥、继续由原来的受影响 CA 链签发，仍会遇到信任问题。如果只有叶证书使用 P-256，上述 CA 规则不会单独触发；Chrome 也建议网站迁移自己的 P-256 密钥。TLS 握手所协商的密钥交换组要在连接信息中另行核对。[Chrome 的范围与站点建议](https://blog.google/security/keeping-https-connections-safe-in-chrome/)

## 同为 256 位，SM2 受多大影响？

GMKit 的 Java 和 TypeScript SM2 接口都使用 `sm2p256v1`。它与 P-256 都是在约 256 位素域上定义的曲线，但素数、曲线系数和基点等参数不同。SM2 签名还把用户标识纳入摘要。用户标识影响签名互通，无法提高从公钥求离散对数的难度。通用离散对数方法如果在两条曲线上都适用且成本足够低，两者都要重新评估；依赖某条曲线特殊参数的结果，则需要逐项核对前提。[SM2 参数与签名规范](https://www.rfc-editor.org/info/rfc8998/) · [GMKit 的 SM2 协议字段](/algorithms/SM2.html)

**对普通项目，直接从公钥算出一把正确生成的强随机私钥，按已知通用经典方法仍然极难。** 假设只给出公钥，私钥从约 256 位素数阶的群中均匀选取，Pollard ρ 一类通用方法所需的群运算数量级约为 2<sup>128</sup>。即便假设每秒完成一万亿次群运算，折算约为 1.1 × 10<sup>19</sup> 年。这是针对一种方法的数量级换算；其中的速度是假设值，不能用来给尚未公开的方法定价。[NIST 密钥强度指南](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) · [离散对数论文的计算模型](https://eprint.iacr.org/2026/3020)

实际决策取决于资产。人选口令可以被猜测；泄露的私钥可以被直接使用；这两种情况都绕开了上述数学计算。需要保密十几年的档案还要考虑密文今天被留存、将来被解密。设备固件的风险有所不同：若设备多年只认识一种签名算法，即使轮换签名密钥，也难以替换设备中的验证机制。优先为这两类长期资产评估迁移，普通业务先按用途选择协议、核查证书链并保护密钥。[NSA 对长期数据与固件的建议](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) · [按用途选择密码方案](/guide/security.html#按用途选择密码方案)
