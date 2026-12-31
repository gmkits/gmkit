import { readFile } from 'node:fs/promises';
import type { App, Page, PageHeader, PluginObject } from 'vuepress';

export interface SearchPage {
  path: string;
  title: string;
  aliases: string;
  sections: [title: string, slug: string, methods?: string][];
}

const aliases: Record<string, string> = {
  '/guide/': '快速入门 安装 快速开始 quickstart install',
  '/guide/typescript.html': '安装 JavaScript Node.js WebCrypto 浏览器 npm gmkitx',
  '/guide/java.html': '安装 Maven Gradle JDK gmkit-sm9',
  '/algorithms/SM2.html': '国密 非对称加密 ECC SM2P256V1',
  '/algorithms/SM3.html': '国密 哈希 hash HMAC-SM3',
  '/algorithms/SM4.html': '国密 对称加密 SM4-GCM SM4-CCM CBC CTR CFB OFB ECB',
  '/algorithms/SM9.html': '国密 身份加密 IBE IBS',
  '/algorithms/ZUC.html': '国密 流密码 ZUC128 3GPP',
  '/algorithms/AEAD.html': 'AES-GCM AES-256-GCM ChaCha20-Poly1305 XChaCha20-Poly1305',
  '/algorithms/KDF.html': 'SHA3 SHAKE HKDF PBKDF2 Argon2id',
  '/algorithms/PQC-HYBRID.html': 'PQC post-quantum hybrid Kyber Dilithium X25519 GMH1 ML-KEM-768 ML-KEM-1024 ML-DSA-65 ML-DSA-87',
};

function indexPage(page: Page, symbols: string[] = []): SearchPage {
  const sections: SearchPage['sections'] = [];
  const methods = page.markdownEnv.gmkitMethods as Map<string, Set<string>> | undefined;
  function visit(header: PageHeader) {
    const names = methods?.get(header.slug);
    const section: SearchPage['sections'][number] = [header.title, header.slug];
    if (names?.size) section.push([...names].join(' '));
    sections.push(section);
    header.children.forEach(visit);
  }
  page.headers.forEach(visit);

  const tags = page.frontmatter.tag;
  const terms = [
    aliases[page.path],
    Array.isArray(tags) ? tags.join(' ') : tags,
    ...symbols.map((symbol) => symbol.split('.').at(-1)),
  ];
  return { path: page.path, title: page.title, aliases: terms.filter(Boolean).join(' '), sections };
}

async function writeIndex(app: App) {
  // 导出名和 Java 类型沿用文档覆盖清单，开发时也无需解析 TypeDoc / Javadoc 产物。
  const coverage = JSON.parse(await readFile(app.dir.source('api/manual-coverage.json'), 'utf8'));
  const symbols = { ...coverage.typescript, ...coverage.java };
  const pages = app.pages
    .filter((page) => page.filePathRelative?.endsWith('.md'))
    .map((page) => indexPage(page, symbols[page.filePathRelative!]));
  await app.writeTemp('gmkit-search.js', `export default ${JSON.stringify(pages)};\n`);
}

export function docSearchPlugin(): PluginObject {
  return {
    name: 'gmkit-doc-search',
    extendsMarkdown(md) {
      // 直接复用 Markdown 的锚点，保留同名小节的序号。只提取 API 说明里的方法名。
      md.core.ruler.push('gmkit-search-methods', ({ tokens, env }) => {
        if (!/^manual\/(java|typescript)\/api\//.test(env.filePathRelative)) return;
        const methods = new Map<string, Set<string>>();
        env.gmkitMethods = methods;
        let slug: string | null = null;
        function collect(code: string) {
          if (!slug) return;
          for (const match of code.matchAll(/\b([A-Za-z_$][\w$]*(?:\.[\w$]+)*)\s*\(/g)) {
            if (!methods.has(slug)) methods.set(slug, new Set());
            methods.get(slug)!.add(match[1]);
          }
        }
        tokens.forEach((token, i) => {
          if (token.type === 'heading_open' && /^h[23]$/.test(token.tag)) {
            const id = token.attrGet('id');
            slug = typeof id === 'string' ? id : null;
          } else if (token.type === 'fence' && tokens[i - 1]?.content.includes('code-reference')) {
            collect(token.content);
          } else if (token.type === 'inline') {
            for (const child of token.children ?? []) {
              if (child.type === 'code_inline') collect(child.content);
            }
          }
        });
      });
    },
    onPrepared: writeIndex,
    onPageUpdated: (...args) => writeIndex(args[0]),
  };
}
