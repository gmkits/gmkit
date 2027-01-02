import { execFileSync } from 'node:child_process';
import { cp, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeTypeScriptPublicApi } from '../../docs/site/scripts/ts-api-symbols.mjs';
import { writeSnapshotManifest } from './verify-api-snapshot-manifest.mjs';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const gitRoot = path.resolve(process.env.GMKIT_GIT_ROOT ?? repoRoot);
const docsRoot = path.join(repoRoot, 'docs', 'site');
const target = process.env.API_TARGET;
const sourceRoot = path.resolve(process.env.API_SOURCE_ROOT ?? '');
const output = path.resolve(process.env.API_OUTPUT_DIR ?? '');
const expectedVersion = process.env.API_VERSION;
const channel = process.env.API_CHANNEL ?? 'snapshot';
const explicitSourceTag = process.env.API_SOURCE_TAG;

if (!['typescript', 'java'].includes(target)) throw new Error('API_TARGET must be typescript or java');
if (!process.env.API_SOURCE_ROOT || !process.env.API_OUTPUT_DIR) {
  throw new Error('API_SOURCE_ROOT and API_OUTPUT_DIR are required');
}
if (!expectedVersion || !/^\d+\.\d+\.\d+$/.test(expectedVersion)) {
  throw new Error('API_VERSION must be a stable semantic version');
}
if (!['latest', 'snapshot'].includes(channel)) throw new Error('API_CHANNEL must be latest or snapshot');

function isInside(parent, candidate) {
  const relative = path.relative(path.resolve(parent), candidate);
  return relative !== '' && !relative.startsWith('..') && !path.isAbsolute(relative);
}

const allowedOutputRoots = [os.tmpdir(), process.env.RUNNER_TEMP].filter(Boolean);
if (!allowedOutputRoots.some((root) => isInside(root, output))) {
  throw new Error(`API_OUTPUT_DIR must be below a temporary directory: ${output}`);
}

function run(command, args, options = {}) {
  console.log(`[api-snapshot] $ ${command} ${args.join(' ')}`);
  execFileSync(command, args, { stdio: 'inherit', ...options });
}

function quoteForCmd(value) {
  return /[\s&()^|<>]/.test(value) ? `"${value.replaceAll('"', '""')}"` : value;
}

function runMaven(args, options = {}) {
  if (process.platform === 'win32') {
    run(process.env.ComSpec ?? 'cmd.exe', [
      '/d',
      '/s',
      '/c',
      ['mvn', ...args].map(quoteForCmd).join(' '),
    ], options);
    return;
  }
  run('mvn', args, options);
}

async function requireFile(file, label) {
  try {
    if ((await stat(file)).isFile()) return;
  } catch {
    // 统一在下面报告与发布路径相关的错误。
  }
  throw new Error(`${label} 不存在: ${file}`);
}

function publicExportNames(source) {
  const names = new Set();
  for (const match of source.matchAll(/^export\s+(?:declare\s+)?(?:const|let|var|function|class|interface|enum|type)\s+([A-Za-z_$][\w$]*)/gm)) {
    names.add(match[1]);
  }
  for (const match of source.matchAll(/^export\s+(?:type\s+)?\{([\s\S]*?)\}\s+from\s+['"][^'"]+['"];?/gm)) {
    for (const entry of match[1].split(',')) {
      const cleaned = entry.trim().replace(/^type\s+/, '');
      if (cleaned) names.add(cleaned.split(/\s+as\s+/).at(-1));
    }
  }
  return [...names].sort();
}

function collectNames(value, names = new Set()) {
  if (Array.isArray(value)) {
    for (const entry of value) collectNames(entry, names);
  } else if (value && typeof value === 'object') {
    if (typeof value.name === 'string') names.add(value.name);
    for (const entry of Object.values(value)) collectNames(entry, names);
  }
  return names;
}

function cliPath(value) {
  return process.platform === 'win32' ? value.replaceAll('\\', '/') : value;
}

function readGitCommit(cwd, rev) {
  try {
    const resolved = execFileSync('git', ['rev-parse', '--verify', rev], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    if (!/^[0-9a-f]{40}$/.test(resolved)) {
      throw new Error(`Invalid commit hash for ${rev}: ${resolved}`);
    }
    return resolved;
  } catch (error) {
    throw new Error(`Failed to resolve Git revision ${rev} in ${cwd}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function readCommandVersionLine(command, args) {
  const result = execFileSync(command, args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return result.split(/\r?\n/).find((line) => line.trim().length > 0)?.trim() ?? 'unknown';
}

const generatorCommit = readGitCommit(gitRoot, 'HEAD');
const sourceCommit = readGitCommit(sourceRoot, 'HEAD');
const expectedTag = `${target === 'typescript' ? 'ts-v' : 'java-v'}${expectedVersion}`;

if (channel === 'snapshot') {
  if (explicitSourceTag && explicitSourceTag !== expectedTag) {
    throw new Error(`Snapshot tag/version mismatch: API_SOURCE_TAG=${explicitSourceTag}, expected=${expectedTag}`);
  }
  const tagCommit = readGitCommit(gitRoot, `refs/tags/${expectedTag}^{commit}`);
  if (sourceCommit !== tagCommit) {
    throw new Error(
      `Snapshot sourceCommit (${sourceCommit}) does not match immutable release tag ${expectedTag} (${tagCommit})`,
    );
  }
}

await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });

let toolchain;
if (target === 'typescript') {
  const packageJson = JSON.parse(await readFile(path.join(sourceRoot, 'packages', 'ts', 'package.json'), 'utf8'));
  if (packageJson.version !== expectedVersion) {
    throw new Error(`TypeScript tag version mismatch: expected=${expectedVersion}, package=${packageJson.version}`);
  }

  const typedoc = path.join(repoRoot, 'node_modules', 'typedoc', 'bin', 'typedoc');
  const dependencyLink = path.join(sourceRoot, 'node_modules');
  let createdDependencyLink = false;
  try {
    await stat(dependencyLink);
  } catch {
    // 历史 tag 单独 checkout 时不安装第二份依赖，只链接当前已锁定的 workspace 依赖。
    await symlink(
      path.join(repoRoot, 'node_modules'),
      dependencyLink,
      process.platform === 'win32' ? 'junction' : 'dir',
    );
    createdDependencyLink = true;
  }
  const temporary = await mkdtemp(path.join(os.tmpdir(), 'gmkit-typedoc-'));
  const reflection = path.join(temporary, 'typedoc-snapshot.json');
  const snapshotTsconfig = path.join(temporary, 'tsconfig.snapshot.json');
  const snapshotOptions = path.join(temporary, 'typedoc.snapshot.json');
  const entryPoint = path.join(sourceRoot, 'packages', 'ts', 'src', 'index.ts');
  await writeFile(snapshotTsconfig, `${JSON.stringify({
    extends: cliPath(path.join(sourceRoot, 'packages', 'ts', 'tsconfig.json')),
    compilerOptions: {
      rootDir: cliPath(path.join(sourceRoot, 'packages', 'ts', 'src')),
      typeRoots: [cliPath(path.join(repoRoot, 'node_modules', '@types'))],
      types: ['node'],
    },
    include: [cliPath(path.join(sourceRoot, 'packages', 'ts', 'src', '**', '*'))],
    exclude: [],
  }, null, 2)}\n`, 'utf8');
  const hostedBaseUrl = channel === 'latest'
    ? 'https://gmkit.cn/api/typescript/latest/'
    : `https://gmkit.cn/api/typescript/versions/${expectedVersion}/`;
  const typedocOptions = JSON.parse(await readFile(path.join(docsRoot, 'typedoc.json'), 'utf8'));
  await writeFile(snapshotOptions, `${JSON.stringify({
    ...typedocOptions,
    $schema: undefined,
    entryPoints: [cliPath(entryPoint)],
    tsconfig: cliPath(snapshotTsconfig),
    out: cliPath(output),
    json: cliPath(reflection),
    // 快照与主站使用同一份 TypeScript 手册入口，避免 tag 构建因旧目录路径失败。
    readme: cliPath(path.join(docsRoot, 'manual', 'typescript', 'README.md')),
    customCss: cliPath(path.join(docsRoot, '.vuepress', 'styles', 'typedoc.css')),
    hostedBaseUrl,
    // 历史 tag 的注释不能回写；当前 main 仍由 docs:verify 以 warning-as-error 门禁。
    treatWarningsAsErrors: false,
    validation: {
      ...typedocOptions.validation,
      notDocumented: false,
    },
    requiredToBeDocumented: [],
  }, null, 2)}\n`, 'utf8');
  try {
    run(process.execPath, [typedoc,
      '--options', cliPath(snapshotOptions),
    ], { cwd: docsRoot });

    const documented = collectNames(JSON.parse(await readFile(reflection, 'utf8')));
    const compilerExports = analyzeTypeScriptPublicApi(entryPoint, snapshotTsconfig).rootExportNames;
    const missing = compilerExports.filter((name) => !documented.has(name));
    if (missing.length > 0) throw new Error(`TypeDoc 缺少公开导出: ${missing.join(', ')}`);
    await requireFile(path.join(output, 'index.html'), 'TypeDoc 首页');
    const typedocPkg = JSON.parse(await readFile(path.join(repoRoot, 'node_modules', 'typedoc', 'package.json'), 'utf8'));
    const tsPkg = JSON.parse(await readFile(path.join(repoRoot, 'node_modules', 'typescript', 'package.json'), 'utf8'));
    toolchain = {
      node: process.version,
      typedoc: typedocPkg.version,
      typescript: tsPkg.version,
    };
    console.log(`[api-snapshot] TypeScript ${expectedVersion}: ${compilerExports.length} 个编译器顶层导出`);
  } finally {
    await rm(temporary, { recursive: true, force: true });
    if (createdDependencyLink) await rm(dependencyLink, { recursive: true, force: true });
  }
} else {
  const pom = await readFile(path.join(sourceRoot, 'packages', 'java', 'pom.xml'), 'utf8');
  const actualVersion = pom.match(/<artifactId>gmkit-parent<\/artifactId>\s*<version>([^<]+)<\/version>/)?.[1];
  if (actualVersion !== expectedVersion) {
    throw new Error(`Java tag version mismatch: expected=${expectedVersion}, pom=${actualVersion ?? '<missing>'}`);
  }

  // The same generator also checks out tags predating the messages module.
  const hasMessages = /<module>\s*gmkit-message\s*<\/module>/.test(pom);
  runMaven([
    '-f', path.join(sourceRoot, 'packages', 'java', 'pom.xml'),
    '-B',
    '-ntp',
    '-pl', hasMessages ? 'gmkit,gmkit-sm9,gmkit-message' : 'gmkit,gmkit-sm9',
    '-am',
    '-DskipTests',
    '-Ddoclint=all',
    // 历史不可变 tag 的 Javadoc 警告不可回写；latest 仍强制 warning-as-error。
    `-Dmaven.javadoc.failOnWarnings=${channel === 'latest'}`,
    'org.apache.maven.plugins:maven-javadoc-plugin:3.7.0:aggregate',
  ], { cwd: sourceRoot });

  const generated = path.join(sourceRoot, 'packages', 'java', 'target', 'site', 'apidocs');
  await cp(generated, output, { recursive: true });
  // OpenJDK/Temurin 不打包 Oracle 专有 DejaVu 字体，移除缺失的 @import 避免浏览器 404（兼容 JDK 21 与 JDK 23/25 目录布局）。
  for (const relCss of ['stylesheet.css', 'resource-files/stylesheet.css']) {
    const stylesheetPath = path.join(output, ...relCss.split('/'));
    const dejavuPath = relCss.startsWith('resource-files/')
      ? path.join(output, 'resource-files', 'fonts', 'dejavu.css')
      : path.join(output, 'resources', 'fonts', 'dejavu.css');
    try {
      await stat(dejavuPath);
    } catch {
      try {
        const css = await readFile(stylesheetPath, 'utf8');
        const cleaned = css.replace(/^\s*@import\s+url\(['"](?:resources\/)?fonts\/dejavu\.css['"]\);\s*\r?\n?/m, '');
        if (cleaned !== css) await writeFile(stylesheetPath, cleaned, 'utf8');
      } catch {
        // ignore if stylesheet path does not exist for this JDK version
      }
    }
  }
  for (const [relative, label] of [
    ['index.html', 'Javadoc 首页'],
    ['cn/gmkit/sm2/SM2.html', 'SM2 Javadoc'],
    ['cn/gmkit/sm3/SM3.html', 'SM3 Javadoc'],
    ['cn/gmkit/sm4/SM4.html', 'SM4 Javadoc'],
    ['cn/gmkit/zuc/ZUC.html', 'ZUC Javadoc'],
    ['cn/gmkit/sm9/SM9.html', 'SM9 Javadoc'],
    ...(hasMessages ? [['cn/gmkit/message/GmMessage.html', 'GMKit Message Javadoc']] : []),
  ]) {
    await requireFile(path.join(output, ...relative.split('/')), label);
  }
  const javaExe = process.env.JAVA_HOME
    ? path.join(process.env.JAVA_HOME, 'bin', process.platform === 'win32' ? 'java.exe' : 'java')
    : 'java';
  const javaVersion = (() => {
    try {
      const out = execFileSync(javaExe, ['-version'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
      return out.split(/\r?\n/)[0]?.trim() || 'unknown';
    } catch (error) {
      const stderr = error?.stderr?.toString?.() ?? '';
      return stderr.split(/\r?\n/).find((line) => line.trim())?.trim() || 'unknown';
    }
  })();
  const mavenVersion = process.platform === 'win32'
    ? 'maven-javadoc-plugin:3.7.0'
    : readCommandVersionLine('mvn', ['--version']);
  toolchain = {
    node: process.version,
    java: javaVersion,
    maven: mavenVersion,
    mavenJavadocPlugin: '3.7.0',
  };
  console.log(`[api-snapshot] Java ${expectedVersion}: 核心与 SM9 Javadoc 已生成`);
}

await writeSnapshotManifest({
  outputDir: output,
  target,
  channel,
  version: expectedVersion,
  sourceTag: channel === 'snapshot' ? expectedTag : null,
  sourceCommit,
  generatorCommit,
  toolchain,
});
console.log(`[api-snapshot] Manifest written: source=${sourceCommit.slice(0, 12)} generator=${generatorCommit.slice(0, 12)}`);
