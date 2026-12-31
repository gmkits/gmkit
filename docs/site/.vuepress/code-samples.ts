import { readFileSync, realpathSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';
import type { Plugin } from 'vuepress/core';
import { extractRegion } from '../scripts/code-sample-audit.mjs';

// Markdown 的普通 include 会跳过代码围栏。只展开审阅过的示例区域，
// 在高亮之前替换 token 内容，保持源码为纯代码，不解析其中的 Markdown。
export function codeSamplesPlugin(): Plugin {
  return (app) => {
    const root = realpathSync(app.dir.source('../..'));
    return {
      name: 'gmkit-code-samples',
      extendsMarkdown(md) {
        md.core.ruler.after('block', 'gmkit-samples', ({ tokens, env, Token }) => {
          for (const [index, token] of tokens.entries()) {
            if (token.type !== 'fence' || !token.content.includes('@include:')) continue;
            token.content = token.content.replace(
              /^<!--\s*@include:\s+([^#\s]+)#([\w-]+)\s*-->$/gm,
              (_, path, region) => {
                const file = realpathSync(resolve(dirname(env.filePath), path));
                const source = relative(root, file).replaceAll('\\', '/');
                if (!/^(?:docs\/site\/examples\/node\/[\w-]+\.mjs|packages\/java\/gmkit(?:-sm9)?\/src\/test\/java\/[\w/-]+\.java)$/.test(source)) {
                  throw new Error('文档示例来源不在允许的测试目录内 ' + source);
                }
                const code = extractRegion(readFileSync(file, 'utf8'), region);
                if (code === null) throw new Error('文档示例缺失 ' + source + '#' + region);
                const samples = (env.gmkitSamples ??= []) as string[];
                samples.push(file);
                // 部分示例共用文件顶部的导入、测试数据和初始化代码。
                const link = new Token('html_block', '', 0);
                link.content = '<p class="gm-sample-source"><a href="https://github.com/gmkits/gmkit/blob/main/'
                  + source + '" target="_blank" rel="noopener noreferrer">在 GitHub 查看完整示例 ↗</a></p>\n';
                tokens.splice(index + 1, 0, link);
                const indent = Math.min(...[...code.matchAll(/^([ \t]*)\S/gm)].map(m => m[1].length));
                return code.split('\n').map(line => line.slice(indent)).join('\n');
              },
            );
          }
        });
      },
      extendsPage({ deps, markdownEnv }) {
        const samples = markdownEnv.gmkitSamples as string[] | undefined;
        if (samples) deps.push(...samples);
      },
    };
  };
}
