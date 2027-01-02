import { docSearchPlugin } from './search';
import { codeSamplesPlugin } from './code-samples';
import { defineUserConfig } from 'vuepress';
import { hopeTheme } from 'vuepress-theme-hope';
import { viteBundler } from '@vuepress/bundler-vite';
import { handleBuildWarning } from '../scripts/build-warnings.mjs';

const hiddenContributors = new Set(['Copilot', 'copilot-swe-agent[bot]']);

const contributorInfo = [
  {
    username: 'yulin',
    name: 'mumu',
    alias: ['mumu', 'linyuliu', 'yulin'],
    emailAlias: ['yulin.1996@foxmail.com'],
  },
];

// 目录和文章的上下篇导航共用同一份路由与短标题。
function section(text: string, rows: [string, string, string?][]) {
  return {
    text,
    children: rows.map(([text, path, glyph]) => ({
      text, link: path.endsWith('/') ? path : path + '.html', glyph,
    })),
  };
}

export default defineUserConfig({
  lang: 'zh-CN',
  title: 'GMKit',
  description: 'GMKit — 国密、256 位现代密码与 NIST 后量子混合加密 Java / TypeScript 工具库文档',
  base: '/',

  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/logo.svg' }],
    ['link', { rel: 'alternate icon', href: '/favicon.ico' }],
  ],
  shouldPrefetch: false,

  bundler: viteBundler({
    viteOptions: {
      ssr: {
        noExternal: ['@vuepress/theme-helper'],
      },
      build: {
        rolldownOptions: {
          onwarn: handleBuildWarning,
        },
      },
    },
  }),

  plugins: [codeSamplesPlugin(), docSearchPlugin()],
  theme: hopeTheme({
    hostname: 'https://gmkit.cn',
    logo: '/logo.svg',

    repo: 'gmkits/gmkit',
    docsDir: 'docs/site',
    docsBranch: 'main',

    pageInfo: false,
    titleIcon: false,
    breadcrumbIcon: false,
    toc: { levels: [2, 3] },

    navbar: [
      { text: '文档', link: '/' },
      { text: '使用手册', link: '/manual/' },
      { text: 'API 参考', link: '/api/' },
      { text: '集成示例', link: '/integrations/' },
      { text: '标准库', link: 'https://bz.gmkit.cn' },
    ],

    sidebar: [
      section('开始使用', [
        ['概览', '/', 'home'],
        ['快速入门', '/guide/', 'rocket'],
        ['TypeScript 入门', '/guide/typescript', 'ts'],
        ['Java 入门', '/guide/java', 'java'],
        ['环境与验收', '/guide/getting-started', 'checklist'],
      ]),
      section('算法指南', [
        ['算法总览', '/algorithms/', 'grid'],
        ['SM2 公钥密码', '/algorithms/SM2', 'key'],
        ['SM3 消息摘要', '/algorithms/SM3', 'hash'],
        ['SM4 分组密码', '/algorithms/SM4', 'lock'],
        ['ZUC 序列密码', '/algorithms/ZUC', 'wave'],
        ['SM9 标识密码', '/algorithms/SM9', 'fingerprint'],
        ['AEAD 认证加密', '/algorithms/AEAD', 'shield'],
        ['SHA 哈希算法', '/algorithms/SHA', 'binary'],
        ['KDF 密钥派生', '/algorithms/KDF', 'tree'],
        ['后量子与混合加密', '/algorithms/PQC-HYBRID', 'layers'],
      ]),
      section('使用手册', [
        ['按任务查找', '/manual/', 'book'],
        ['跨语言互操作', '/manual/interoperability', 'swap'],
        ['旧系统迁移', '/manual/migration', 'box'],
      ]),
      section('TypeScript 手册', [
        ['环境与安装', '/manual/typescript/'],
        ['字节与编码', '/manual/typescript/data'],
        ['SM2 签名与加密', '/manual/typescript/sm2'],
        ['摘要与 HMAC', '/manual/typescript/digest-hmac'],
        ['SM4 加密', '/manual/typescript/sm4'],
        ['ZUC 密钥流', '/manual/typescript/zuc'],
        ['高级用法', '/manual/typescript/advanced'],
      ]),
      section('Java 手册', [
        ['环境与安装', '/manual/java/'],
        ['核心工具', '/manual/java/core'],
        ['SM2 签名与加密', '/manual/java/sm2'],
        ['SM3 摘要与 HMAC', '/manual/java/sm3'],
        ['SM4 加密', '/manual/java/sm4'],
        ['ZUC 密钥流', '/manual/java/zuc'],
        ['SM9 标识密码', '/manual/java/sm9'],
        ['SM2 + SM4 集成', '/manual/java/hybrid'],
      ]),
      section('API 参考', [
        ['API 总览', '/api/'],
        ['公共约定', '/api/common'],
        ['TypeDoc 签名索引', '/api/typescript/'],
        ['Javadoc 签名索引', '/api/java/'],
        ['公共 API 覆盖', '/api/public-api'],
      ]),
      section('TypeScript API', [
        ['TypeScript API 总览', '/manual/typescript/api/'],
        ['公共工具', '/manual/typescript/api/common'],
        ['SM2', '/manual/typescript/api/sm2'],
        ['SM3', '/manual/typescript/api/sm3'],
        ['SM4', '/manual/typescript/api/sm4'],
        ['ZUC', '/manual/typescript/api/zuc'],
        ['SHA', '/manual/typescript/api/sha'],
        ['SHA-2 与 SHA-3', '/manual/typescript/api/hash'],
        ['AEAD', '/manual/typescript/api/aead'],
        ['SHA-3 与 KDF', '/manual/typescript/api/kdf'],
        ['后量子算法', '/manual/typescript/api/pqc'],
        ['GMH1 混合加密', '/manual/typescript/api/hybrid'],
      ]),
      section('Java API', [
        ['Java API 总览', '/manual/java/api/'],
        ['核心工具', '/manual/java/api/core'],
        ['SM2', '/manual/java/api/sm2'],
        ['SM3', '/manual/java/api/sm3'],
        ['SM4', '/manual/java/api/sm4'],
        ['ZUC', '/manual/java/api/zuc'],
        ['SM9', '/manual/java/api/sm9'],
        ['国标消息（源码版）', '/manual/java/api/message'],
        ['AEAD', '/manual/java/api/aead'],
        ['SHA-2 与 SHA-3', '/manual/java/api/hash'],
        ['密钥派生', '/manual/java/api/kdf'],
        ['后量子算法', '/manual/java/api/pqc'],
        ['GMH1 混合加密', '/manual/java/api/hybrid'],
        ['SM2 + SM4 集成', '/manual/java/api/integration'],
      ]),
      section('集成与扩展', [
        ['集成示例', '/integrations/'],
        ['Java 与 Hutool', '/integrations/java-hutool'],
        ['Go', '/integrations/go'],
        ['Python', '/integrations/python'],
        ['Rust', '/integrations/rust'],
        ['Web Crypto', '/integrations/web-crypto'],
        ['扩展包', '/extensions/'],
        ['接入契约', '/extensions/package-contract'],
        ['交付清单', '/extensions/documentation-checklist'],
      ]),
      section('选型与标准', [
        ['算法与协议设计', '/guide/about-guomi'],
        ['安全边界', '/guide/security'],
        ['常见问题', '/guide/troubleshooting'],
        ['密码库对比', '/guide/comparison'],
        ['密码技术调研', '/guide/crypto-research-2026-12'],
        ['协议与标准', '/standards/'],
        ['GM/T 0009 合规性', '/standards/GMT-0009-COMPLIANCE'],
        ['GM/T 0009 速查', '/standards/GMT-0009-快速参考'],
        ['互操作向量', '/standards/interop-vectors'],
      ]),
      section('项目维护', [
        ['维护指南', '/maintenance/'],
        ['1.0 路线图', '/guide/v1-roadmap'],
        ['项目架构', '/maintenance/architecture'],
        ['发布流程', '/maintenance/publishing'],
        ['文档部署', '/maintenance/documentation-deployment'],
        ['发布审计', '/maintenance/release-audit'],
        ['性能基准', '/maintenance/performance/benchmarks'],
        ['性能优化', '/maintenance/performance/optimization'],
        ['支持范围', '/maintenance/reports/support-scope'],
        ['验证模型', '/maintenance/reports/validation-model'],
        ['安全边界报告', '/maintenance/reports/security-boundaries'],
        ['SM2 兼容性', '/maintenance/reports/sm2-compatibility'],
      ]),
    ],

    plugins: {
      photoSwipe: false,
      icon: false,
      copyCode: { showInMobile: true },
      git: {
        updatedTime: true,
        contributors: {
          info: contributorInfo,
          transform: (contributors) =>
            contributors
              .filter(
                ({ name, username }) =>
                  !hiddenContributors.has(name) && !hiddenContributors.has(username),
              )
              .sort((a, b) => b.commits - a.commits)
              .slice(0, 2),
        },
      },
      readingTime: { wordPerMinute: 200 },
      copyright: false,
      redirect: {
        config: {
          '/api/typescript/common.html': '/manual/typescript/api/common.html',
          '/api/typescript/sm2.html': '/manual/typescript/api/sm2.html',
          '/api/typescript/sm3.html': '/manual/typescript/api/sm3.html',
          '/api/typescript/sm4.html': '/manual/typescript/api/sm4.html',
          '/api/typescript/zuc.html': '/manual/typescript/api/zuc.html',
          '/api/typescript/sha.html': '/manual/typescript/api/sha.html',
          '/api/java/core.html': '/manual/java/api/core.html',
          '/api/java/sm2.html': '/manual/java/api/sm2.html',
          '/api/java/sm3.html': '/manual/java/api/sm3.html',
          '/api/java/sm4.html': '/manual/java/api/sm4.html',
          '/api/java/zuc.html': '/manual/java/api/zuc.html',
          '/api/java/sm9.html': '/manual/java/api/sm9.html',
          '/api/java/integration.html': '/manual/java/api/integration.html',
        },
      },
    },

    markdown: {
      gfm: true,
      breaks: true,
      linkify: true,
      footnote: true,
      tasklist: true,
      component: true,
      vPre: true,
      codeTabs: true,
      tabs: true,
    },
    lastUpdated: true,
    copyright: false,
    footer:
      '<a href="https://bz.gmkit.cn" target="_blank" rel="noopener noreferrer">密码标准文档库</a> &nbsp;/&nbsp; <a href="https://api.oldletter.cn" target="_blank" rel="noopener noreferrer">尺素工作台 &amp; API</a> &nbsp;/&nbsp; <a href="https://oldletter.cn" target="_blank" rel="noopener noreferrer">沐木技术博客</a><br>Apache-2.0 Licensed | Copyright © 2026 mumu | <a class="icp-link" href="https://beian.miit.gov.cn/" target="_blank" rel="noopener noreferrer">备案号：京ICP备2023009505号-2</a>',
    displayFooter: true,
    author: { name: 'mumu', email: 'yulin.1996@foxmail.com' },
    metaLocales: { editLink: '在 GitHub 上编辑此页' },
  }),
});
