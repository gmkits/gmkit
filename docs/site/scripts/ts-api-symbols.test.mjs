import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { analyzeTypeScriptPublicApi, verifyTypeDocAgainstCompilerSymbols } from './ts-api-symbols.mjs';

test('Compiler API 精确解析重载、重导出、deprecated 别名与同名不同命名空间成员，并拦截缺失负例', async () => {
  const tempDir = await mkdtemp(path.join(os.tmpdir(), 'gmkit-ts-symbols-'));
  try {
    const helperFile = path.join(tempDir, 'helper.ts');
    const entryFile = path.join(tempDir, 'index.ts');

    await writeFile(helperFile, `
export function encrypt(key: string, data: string): string;
export function encrypt(key: Uint8Array, data: Uint8Array): Uint8Array;
export function encrypt(key: string | Uint8Array, data: string | Uint8Array): string | Uint8Array {
  return typeof data === 'string' ? data : new Uint8Array(data);
}

/** @deprecated 请使用 prefixedDigest */
export function legacyDigest(msg: string): string {
  return msg;
}
`, 'utf8');

    await writeFile(entryFile, `
import * as helper from './helper';
export { encrypt as reExportedEncrypt, legacyDigest } from './helper';

/** @namespace */
export const alpha = {
  process(input: string): string { return input; },
};

/** @namespace */
export const beta = {
  process(input: number): number { return input; },
};

export class Engine {
  private secretState = 0;
  static create(): Engine { return new Engine(); }
  run(input: string): string;
  run(input: Uint8Array): Uint8Array;
  run(input: string | Uint8Array): string | Uint8Array {
    void this.secretState;
    return input;
  }
}
`, 'utf8');

    const report = analyzeTypeScriptPublicApi(entryFile);
    assert.deepEqual(report.rootExportNames, ['Engine', 'alpha', 'beta', 'legacyDigest', 'reExportedEncrypt']);

    const reExport = report.symbols.find((s) => s.name === 'reExportedEncrypt');
    assert.equal(reExport?.isAlias, true);
    assert.equal(reExport?.overloadCount, 2, '实现签名不应计入公开重载数量');

    const deprecated = report.symbols.find((s) => s.name === 'legacyDigest');
    assert.equal(deprecated?.isDeprecated, true);

    const engine = report.symbols.find((s) => s.name === 'Engine');
    assert.equal(engine?.members.some((m) => m.name === 'secretState'), false, 'private 成员不得暴露为公开成员');
    assert.equal(engine?.members.find((m) => m.name === 'run')?.overloadCount, 2);

    // 同名不同容器成员分别记录完整限定名
    assert.ok(report.members.some((m) => m.qualifiedName === 'alpha.process'));
    assert.ok(report.members.some((m) => m.qualifiedName === 'beta.process'));

    const validTypeDoc = {
      children: [
        { name: 'reExportedEncrypt', signatures: [{}, {}] },
        { name: 'legacyDigest', signatures: [{}] },
        { name: 'alpha', children: [{ name: 'process', signatures: [{}] }] },
        { name: 'beta', children: [{ name: 'process', signatures: [{}] }] },
        {
          name: 'Engine',
          children: [
            { name: 'constructor', signatures: [{}] },
            { name: 'create', signatures: [{}] },
            { name: 'run', signatures: [{}, {}] },
          ],
        },
      ],
    };
    const manualCoverage = {
      typescript: {
        'manual/typescript/api/common.md': ['Engine', 'alpha', 'beta', 'legacyDigest', 'reExportedEncrypt'],
      },
    };
    const manualPages = new Map([
      ['manual/typescript/api/common.md', 'Engine create run alpha beta process legacyDigest reExportedEncrypt'],
    ]);

    assert.deepEqual(
      verifyTypeDocAgainstCompilerSymbols({
        compilerReport: report,
        typeDocReflection: validTypeDoc,
        manualCoverage,
        manualPages,
      }),
      [],
    );

    // 负例 1：删除一个函数或方法重载签名必须失败
    const missingOverloadTypeDoc = JSON.parse(JSON.stringify(validTypeDoc));
    missingOverloadTypeDoc.children[0].signatures.pop();
    const overloadFailures = verifyTypeDocAgainstCompilerSymbols({
      compilerReport: report,
      typeDocReflection: missingOverloadTypeDoc,
      manualCoverage,
      manualPages,
    });
    assert.ok(overloadFailures.some((msg) => msg.includes('重载签名数量不一致: reExportedEncrypt')));

    // 负例 2：遗漏一个 deprecated 兼容别名必须失败
    const missingAliasTypeDoc = JSON.parse(JSON.stringify(validTypeDoc));
    missingAliasTypeDoc.children = missingAliasTypeDoc.children.filter((c) => c.name !== 'legacyDigest');
    const aliasFailures = verifyTypeDocAgainstCompilerSymbols({
      compilerReport: report,
      typeDocReflection: missingAliasTypeDoc,
      manualCoverage,
      manualPages,
    });
    assert.ok(aliasFailures.some((msg) => msg.includes('缺少编译器公开导出: legacyDigest')));

    // 负例 3：手册遗漏命名空间或类成员说明必须失败
    const incompleteManualPages = new Map([
      ['manual/typescript/api/common.md', 'Engine create alpha beta legacyDigest reExportedEncrypt'],
    ]);
    const manualFailures = verifyTypeDocAgainstCompilerSymbols({
      compilerReport: report,
      typeDocReflection: validTypeDoc,
      manualCoverage,
      manualPages: incompleteManualPages,
    });
    assert.ok(manualFailures.some((msg) => msg.includes('Engine.run')));
    assert.ok(manualFailures.some((msg) => msg.includes('alpha.process')));
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});
