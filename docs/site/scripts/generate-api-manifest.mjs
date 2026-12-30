import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeTypeScriptPublicApi } from './ts-api-symbols.mjs';

const docsRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(docsRoot, '..', '..');
const catalog = JSON.parse(await readFile(path.join(docsRoot, 'catalog', 'packages.json'), 'utf8'));
const output = path.join(docsRoot, '.vuepress', 'public', 'api', 'manifest.json');

// 统计数据必须来自本次生成的签名产物与编译器符号表，避免手写 API 数量随版本漂移。
const typeDoc = JSON.parse(await readFile(path.join(docsRoot, '.vuepress', 'api-typescript.json'), 'utf8'));
const tsCompilerReport = analyzeTypeScriptPublicApi(
  path.join(repoRoot, 'packages', 'ts', 'src', 'index.ts'),
  path.join(repoRoot, 'packages', 'ts', 'tsconfig.json'),
);
const typescriptRootExports = (typeDoc.children ?? []).filter(({ name }) => name !== 'default').length;
if (typescriptRootExports !== tsCompilerReport.summary.typescriptRootExports) {
  throw new Error(
    `TypeDoc 与 TypeScript Compiler API 顶层导出不一致: typedoc=${typescriptRootExports}, compiler=${tsCompilerReport.summary.typescriptRootExports}`,
  );
}
const javaTypeSearch = await readFile(
  path.join(docsRoot, '.vuepress', 'public', 'api', 'java', 'latest', 'type-search-index.js'),
  'utf8',
);
const javaTypes = JSON.parse(javaTypeSearch.match(/typeSearchIndex = (\[.*?\]);/s)?.[1] ?? '[]');
const javaPublicTypes = javaTypes.filter(({ p, l }) => p && typeof l === 'string' && !l.includes('.')).length;
const javaDoclet = JSON.parse(await readFile(path.join(docsRoot, '.vuepress', 'api-java-doclet.json'), 'utf8'));
if (javaPublicTypes !== javaDoclet.summary?.javaPublicTypes) {
  throw new Error(
    `Javadoc 搜索索引与 JDK 21 Doclet 顶层类型统计不一致: searchIndex=${javaPublicTypes}, doclet=${javaDoclet.summary?.javaPublicTypes}`,
  );
}

if (typescriptRootExports === 0 || javaPublicTypes === 0) {
  throw new Error('API 生成清单缺少 TypeScript 或 Java 公共类型统计');
}

const manifest = {
  schemaVersion: 2,
  generatedAt: new Date().toISOString(),
  packages: catalog.packages.map(
    ({
      id,
      name,
      status,
      ecosystem,
      coordinates,
      version,
      tagPrefix,
      guide,
      manual,
      api,
      capabilities,
    }) => ({
      id,
      name,
      status,
      ecosystem,
      coordinates,
      version,
      tagPrefix,
      guide,
      manual,
      api,
      capabilities,
      apiSummary: {
        typescriptRootExports: id === 'typescript' ? typescriptRootExports : undefined,
        typescriptPublicMembers: id === 'typescript' ? tsCompilerReport.summary.typescriptPublicMembers : undefined,
        typescriptCallableOverloads: id === 'typescript' ? tsCompilerReport.summary.typescriptCallableOverloads : undefined,
        typescriptDeprecatedExports: id === 'typescript' ? tsCompilerReport.summary.typescriptDeprecatedExports : undefined,
        javaPublicTypes: id === 'java' ? javaPublicTypes : undefined,
        javaPublicNestedTypes: id === 'java' ? javaDoclet.summary.javaPublicNestedTypes : undefined,
        javaPublicMembers: id === 'java' ? javaDoclet.summary.javaPublicMembers : undefined,
        javaPublicCallables: id === 'java' ? javaDoclet.summary.javaPublicCallables : undefined,
      },
    }),
  ),
};

for (const entry of manifest.packages) {
  for (const [key, value] of Object.entries(entry.apiSummary)) {
    if (value === undefined) delete entry.apiSummary[key];
  }
}

await mkdir(path.dirname(output), { recursive: true });
await writeFile(output, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
console.log(`[docs-api] API manifest written to ${path.relative(repoRoot, output)}`);
