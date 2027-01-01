#!/usr/bin/env node

import { execFileSync } from 'node:child_process';
import { readdir, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const BASE_ALLOWED_NEEDED = new Set([
  'libc.so.6',
  'libm.so.6',
  'libpthread.so.0',
  'libdl.so.2',
  'ld-linux-x86-64.so.2',
  'ld-linux-aarch64.so.1',
]);

export function parseVersionTuple(version) {
  const parts = String(version).split('.').map((part) => {
    if (!/^\d+$/.test(part)) throw new Error(`非法版本号格式：${version}`);
    return Number(part);
  });
  if (parts.length < 2 || parts.length > 3) {
    throw new Error(`GLIBC 版本号必须为 2 至 3 段数字：${version}`);
  }
  return [parts[0], parts[1], parts[2] ?? 0];
}

export function compareVersionTuples(left, right) {
  for (let index = 0; index < 3; index += 1) {
    if (left[index] !== right[index]) return left[index] - right[index];
  }
  return 0;
}

export function parseReadelfOutput(dynamicText, versionText) {
  const needed = [];
  for (const match of dynamicText.matchAll(/\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]/g)) {
    needed.push(match[1]);
  }
  const glibcVersions = new Set();
  for (const match of versionText.matchAll(/\bGLIBC_(\d+\.\d+(?:\.\d+)?)\b/g)) {
    glibcVersions.add(match[1]);
  }
  return {
    needed: [...new Set(needed)].sort(),
    glibcVersions: [...glibcVersions].sort((a, b) => compareVersionTuples(parseVersionTuple(a), parseVersionTuple(b))),
  };
}

export function verifyLinuxElfText({ fileName, dynamicText, versionText, maxGlibc = '2.34' }) {
  const maxTuple = parseVersionTuple(maxGlibc);
  const { needed, glibcVersions } = parseReadelfOutput(dynamicText, versionText);
  if (needed.length === 0) {
    throw new Error(`${fileName} 未解析出任何 ELF NEEDED 动态依赖，readelf 输出异常`);
  }
  if (glibcVersions.length === 0) {
    throw new Error(`${fileName} 未解析出任何 GLIBC 符号版本，拒绝静默放行`);
  }

  if (fileName !== 'libgmkitsm9.so') throw new Error('Unexpected SM9 runtime library: ' + fileName);
  for (const lib of needed) {
    if (!BASE_ALLOWED_NEEDED.has(lib)) {
      throw new Error(fileName + ' 存在超出基线白名单的动态库依赖：' + lib);
    }
  }
  if (!needed.includes('libc.so.6')) throw new Error('libgmkitsm9.so missing libc.so.6');

  const violations = glibcVersions.filter(
    (version) => compareVersionTuples(parseVersionTuple(version), maxTuple) > 0,
  );
  if (violations.length > 0) {
    throw new Error(
      `${fileName} 依赖高于基线 GLIBC_${maxGlibc} 的符号版本：${violations.map((v) => `GLIBC_${v}`).join(', ')}`,
    );
  }

  return {
    fileName,
    needed,
    maxObservedGlibc: glibcVersions.at(-1),
    glibcVersions,
  };
}

export function verifyLinuxRuntimeDirectory(directory, maxGlibc = '2.34') {
  const fileName = 'libgmkitsm9.so';
  const fullPath = path.join(directory, fileName);
  const dynamicText = execFileSync('readelf', ['-d', fullPath], { encoding: 'utf8' });
  const versionText = execFileSync('readelf', ['-V', fullPath], { encoding: 'utf8' });
  return [verifyLinuxElfText({ fileName, dynamicText, versionText, maxGlibc })];
}

async function main() {
  const args = process.argv.slice(2);
  let dir = '';
  let maxGlibc = '2.34';
  for (let index = 0; index < args.length; index += 2) {
    const flag = args[index];
    const value = args[index + 1];
    if (flag === '--dir' && value) dir = path.resolve(value);
    else if (flag === '--max-glibc' && value) maxGlibc = value;
    else throw new Error(`用法: node scripts/verify-sm9-linux-abi.mjs --dir <runtimeDir> [--max-glibc 2.34]`);
  }
  if (!dir || !(await stat(dir).catch(() => null))?.isDirectory()) {
    throw new Error(`无效的 Linux runtime 目录：${dir || '<empty>'}`);
  }
  const entries = await readdir(dir);
  if (entries.length !== 1 || entries[0] !== 'libgmkitsm9.so') throw new Error('Expected only libgmkitsm9.so in ' + dir);
  const reports = verifyLinuxRuntimeDirectory(dir, maxGlibc);
  for (const report of reports) {
    console.log(
      `[sm9-linux-abi] PASS ${report.fileName}: max=GLIBC_${report.maxObservedGlibc} (<= GLIBC_${maxGlibc}), needed=[${report.needed.join(', ')}]`,
    );
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error(error.stack ?? error.message);
    process.exitCode = 1;
  });
}
