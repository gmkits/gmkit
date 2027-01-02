import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { javaModules } from '../../../scripts/audit-maven-release.mjs';

export { javaModules };

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const docsRoot = path.resolve(scriptDir, '..');
const repoRoot = path.resolve(docsRoot, '..', '..');
export const javaSourceRoots = javaModules.map((name) =>
  path.join(repoRoot, 'packages', 'java', name, 'src', 'main', 'java'));

const docletSource = path.join(scriptDir, 'java', 'GmkitApiInventoryDoclet.java');

function javaTool(name) {
  const exe = process.platform === 'win32' ? `${name}.exe` : name;
  if (process.env.JAVA_HOME) {
    return path.join(process.env.JAVA_HOME, 'bin', exe);
  }
  return exe;
}

async function collectJavaFiles(directory) {
  const files = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...await collectJavaFiles(full));
    else if (entry.isFile() && entry.name.endsWith('.java')) files.push(full);
  }
  return files.sort();
}

// 各模块的 Java 源文件一起交给 Doclet。外部依赖由主包提供，无需安装未发布的子模块。
async function resolveMavenCompileClasspath() {
  const tempFile = path.join(os.tmpdir(), `gmkit-doclet-cp-${process.pid}-${Date.now()}.txt`);
  const javaPom = path.join(repoRoot, 'packages', 'java', 'pom.xml');
  const cmd = process.platform === 'win32' ? (process.env.ComSpec ?? 'cmd.exe') : 'mvn';
  const mvnArgs = [
    '-f', javaPom,
    '-B', '-ntp', '-q',
    '-pl', 'gmkit',
    'dependency:build-classpath',
    `-Dmdep.outputFile=${tempFile}`,
  ];
  const args = process.platform === 'win32'
    ? ['/d', '/s', '/c', ['mvn', ...mvnArgs].map((v) => (/[\s&()^|<>]/.test(v) ? `"${v}"` : v)).join(' ')]
    : mvnArgs;
  try {
    execFileSync(cmd, args, { cwd: repoRoot, stdio: 'inherit' });
    return (await readFile(tempFile, 'utf8')).trim();
  } finally {
    await rm(tempFile, { force: true });
  }
}

export async function runJavaApiDoclet({
  sourceRoots,
  outputPath,
  classpath = '',
  allowViolations = false,
}) {
  const tempDir = await mkdtemp(path.join(os.tmpdir(), 'gmkit-doclet-classes-'));
  const targetJson = outputPath ? path.resolve(outputPath) : path.join(tempDir, 'inventory.json');
  try {
    const compile = spawnSync(javaTool('javac'), [
      '--release', '21',
      '-encoding', 'UTF-8',
      '-d', tempDir,
      docletSource,
    ], { encoding: 'utf8' });
    if (compile.status !== 0) {
      throw new Error(`编译 GmkitApiInventoryDoclet 失败（需 JDK 21 文档工具链）:\n${compile.stderr || compile.stdout}`);
    }

    const javaFiles = [];
    for (const root of sourceRoots) {
      javaFiles.push(...await collectJavaFiles(path.resolve(root)));
    }
    if (javaFiles.length === 0) {
      throw new Error('Doclet 未找到任何 Java 源文件');
    }

    const javadocArgs = [
      '-encoding', 'UTF-8',
      '-quiet',
      '-doclet', 'GmkitApiInventoryDoclet',
      '-docletpath', tempDir,
      '-sourcepath', sourceRoots.map((r) => path.resolve(r)).join(path.delimiter),
      '-out', targetJson,
    ];
    if (classpath) {
      javadocArgs.push('-classpath', classpath);
    }
    javadocArgs.push(...javaFiles);

    const run = spawnSync(javaTool('javadoc'), javadocArgs, { encoding: 'utf8' });
    const reportText = await readFile(targetJson, 'utf8').catch(() => '');
    const report = reportText ? JSON.parse(reportText) : null;

    if (!allowViolations && (run.status !== 0 || !report || (report.violations?.length ?? 0) > 0)) {
      const details = report?.violations?.join('\n- ') || run.stderr || run.stdout;
      throw new Error(`Java Doclet 公共成员分析失败:\n- ${details}`);
    }
    return {
      exitCode: run.status ?? 1,
      stderr: run.stderr,
      report,
    };
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
}

export async function generateRepoJavaDocletInventory(
  outputPath = path.join(docsRoot, '.vuepress', 'api-java-doclet.json'),
) {
  const classpath = await resolveMavenCompileClasspath();
  const { report } = await runJavaApiDoclet({
    sourceRoots: javaSourceRoots,
    outputPath,
    classpath,
    allowViolations: false,
  });
  console.log(
    `[docs-api] Java Doclet inventory written to ${path.relative(repoRoot, outputPath)} `
    + `(${report.summary.javaPublicTypes} top-level types, ${report.summary.javaPublicMembers} public members)`,
  );
  return report;
}

export function verifyJavaManualAgainstDoclet({ docletReport, manualCoverage, manualPages }) {
  const failures = [];
  const topLevelTypes = (docletReport?.types ?? []).filter((t) => !t.nested);
  const assigned = new Map();

  for (const [relativePage, fqcns] of Object.entries(manualCoverage.java ?? {})) {
    for (const fqcn of fqcns) {
      if (assigned.has(fqcn)) {
        failures.push(`api/manual-coverage.json 重复映射 Java 类型 ${fqcn}`);
      }
      assigned.set(fqcn, relativePage);
    }
  }

  for (const topType of topLevelTypes) {
    if (!assigned.has(topType.fqcn)) {
      failures.push(`api/manual-coverage.json 缺少 Doclet 解析的 Java 公共类型: ${topType.fqcn}`);
    }
  }
  for (const mappedFqcn of assigned.keys()) {
    if (!topLevelTypes.some((t) => t.fqcn === mappedFqcn)) {
      failures.push(`api/manual-coverage.json 包含非公开或不存在的 Java 类型: ${mappedFqcn}`);
    }
  }

  for (const typeEntry of docletReport?.types ?? []) {
    const relativePage = assigned.get(typeEntry.topLevelFqcn);
    const content = relativePage ? manualPages.get(relativePage) : null;
    if (!relativePage || !content) continue;

    if (!new RegExp(`\\b${typeEntry.simpleName.replaceAll('$', '\\$')}\\b`).test(content)) {
      failures.push(`${relativePage} 缺少 Java 公共类型说明: ${typeEntry.fqcn}`);
    }
    for (const memberName of typeEntry.memberNames ?? []) {
      if (!new RegExp(`\\b${memberName.replaceAll('$', '\\$')}\\b`).test(content)) {
        failures.push(`${relativePage} 缺少 Doclet 解析的 Java 公共成员: ${typeEntry.fqcn}.${memberName}`);
      }
    }
  }

  return failures;
}
