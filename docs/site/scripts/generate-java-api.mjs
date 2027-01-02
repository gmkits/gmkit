import { cp, mkdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { generateRepoJavaDocletInventory, javaModules } from './java-api-doclet.mjs';

const docsRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(docsRoot, '..', '..');
const javaRoot = path.join(repoRoot, 'packages', 'java');
const javaPom = path.join(javaRoot, 'pom.xml');
const checkstyleConfig = path.join(javaRoot, 'config', 'checkstyle-javadoc.xml');
const generated = path.join(javaRoot, 'target', 'site', 'apidocs');
const destination = path.join(docsRoot, '.vuepress', 'public', 'api', 'java', 'latest');

function quoteForCmd(value) {
  return /[\s&()^|<>]/.test(value) ? `"${value.replaceAll('"', '""')}"` : value;
}

function runMaven(args) {
  const command = process.platform === 'win32' ? (process.env.ComSpec ?? 'cmd.exe') : 'mvn';
  const commandArgs = process.platform === 'win32'
    ? ['/d', '/s', '/c', ['mvn', ...args].map(quoteForCmd).join(' ')]
    : args;

  return new Promise((resolve, reject) => {
    console.log(`[docs-api] $ mvn ${args.join(' ')}`);
    const child = spawn(command, commandArgs, {
      cwd: repoRoot,
      env: process.env,
      shell: false,
      stdio: 'inherit',
    });
    child.on('error', reject);
    child.on('exit', (code) => code === 0
      ? resolve()
      : reject(new Error(`Maven API documentation command exited with code ${code}`)));
  });
}

await runMaven([
  '-f', javaPom,
  '-B', '-ntp',
  '-pl', javaModules.join(','),
  '-am',
  '-DskipTests',
  `-Dcheckstyle.config.location=${checkstyleConfig}`,
  '-Dcheckstyle.consoleOutput=true',
  '-Dcheckstyle.failOnViolation=true',
  'compile',
  'org.apache.maven.plugins:maven-checkstyle-plugin:3.6.0:check',
]);

// JDK 切换不会使 Maven 的源码时间戳缓存失效；文档门禁必须使用本次工具链重新生成。
await rm(path.join(javaRoot, 'target', 'maven-javadoc-plugin-stale-data.txt'), { force: true });
await rm(generated, { recursive: true, force: true });

await runMaven([
  '-f', javaPom,
  '-B', '-ntp',
  '-pl', javaModules.join(','),
  '-am',
  '-DskipTests',
  '-Ddoclint=all',
  '-Dmaven.javadoc.failOnWarnings=true',
  'org.apache.maven.plugins:maven-javadoc-plugin:3.7.0:aggregate',
]);

await readFile(path.join(generated, 'index.html'));
// OpenJDK/Temurin 不打包 Oracle 专有 DejaVu 字体文件，但 stylesheet.css 仍保留该 @import，会在真实浏览器触发 404。
// JDK <= 22 输出 stylesheet.css + resources/fonts/dejavu.css；JDK 23+ 输出 resource-files/stylesheet.css + resource-files/fonts/dejavu.css。
for (const candidate of [
  {
    stylesheet: path.join(generated, 'stylesheet.css'),
    dejavu: path.join(generated, 'resources', 'fonts', 'dejavu.css'),
    importPattern: /^\s*@import\s+url\(['"]resources\/fonts\/dejavu\.css['"]\);\s*\r?\n?/m,
  },
  {
    stylesheet: path.join(generated, 'resource-files', 'stylesheet.css'),
    dejavu: path.join(generated, 'resource-files', 'fonts', 'dejavu.css'),
    importPattern: /^\s*@import\s+url\(['"]fonts\/dejavu\.css['"]\);\s*\r?\n?/m,
  },
]) {
  const hasStylesheet = await stat(candidate.stylesheet).then(() => true, () => false);
  if (!hasStylesheet) continue;
  const hasDejavu = await stat(candidate.dejavu).then(() => true, () => false);
  if (!hasDejavu) {
    const css = await readFile(candidate.stylesheet, 'utf8');
    const cleaned = css.replace(candidate.importPattern, '');
    if (cleaned !== css) await writeFile(candidate.stylesheet, cleaned, 'utf8');
  }
}
await rm(destination, { recursive: true, force: true });
await mkdir(path.dirname(destination), { recursive: true });
await cp(generated, destination, { recursive: true });
console.log(`[docs-api] Java Javadoc copied to ${path.relative(repoRoot, destination)}`);
await generateRepoJavaDocletInventory(path.join(docsRoot, '.vuepress', 'api-java-doclet.json'));
