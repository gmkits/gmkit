import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { javaModules, javaSourceRoots, runJavaApiDoclet } from './java-api-doclet.mjs';

test('站点生成与 Doclet 覆盖 Java 父 POM 中所有公开模块和手册映射', async () => {
  const pom = await readFile(new URL('../../../packages/java/pom.xml', import.meta.url), 'utf8');
  const modules = Array.from(pom.matchAll(/<module>([^<]+)<\/module>/g), ([, name]) => name.trim())
    .filter((name) => name !== 'gmkit-bom' && name !== 'gmkit-benchmarks');
  assert.deepEqual([...javaModules].sort(), modules.sort());
  const coverage = JSON.parse(await readFile(new URL('../api/manual-coverage.json', import.meta.url), 'utf8'));
  for (const [index, name] of javaModules.entries()) {
    const root = javaSourceRoots[index];
    assert.equal(path.basename(path.resolve(root, '../../..')), name);
    const sources = Object.values(coverage.java).flat().map((fqcn) =>
      path.join(root, ...fqcn.split('.')) + '.java');
    assert.ok(sources.some((file) => existsSync(file)), `${name} 缺少对应的手册源码`);
  }
});

test('JDK 21 Doclet 精确区分公共重载、泛型/数组参数、继承文档与同名不同包类型，并拒绝缺文档负例', async () => {
  const tempRoot = await mkdtemp(path.join(os.tmpdir(), 'gmkit-doclet-test-'));
  try {
    const pkgA = path.join(tempRoot, 'demo', 'alpha');
    const pkgB = path.join(tempRoot, 'demo', 'beta');
    await mkdir(pkgA, { recursive: true });
    await mkdir(pkgB, { recursive: true });

    await writeFile(path.join(pkgA, 'Processor.java'), `
package demo.alpha;

import java.util.List;

/**
 * 基础处理器接口。
 */
public interface Processor {
    /**
     * 处理字节数组片段。
     *
     * @param input 字节数组
     * @param offset 起始偏移
     * @param length 字节长度
     * @return 处理后结果
     */
    byte[] process(byte[] input, int offset, int length);

    /**
     * 处理泛型字符串列表。
     *
     * @param items 待处理列表
     * @return 拼接摘要
     */
    String process(List<String> items);
}
`, 'utf8');

    await writeFile(path.join(pkgA, 'Codec.java'), `
package demo.alpha;

import java.util.List;

/**
 * Alpha 编解码器（测试继承文档、嵌套类与重载区分）。
 */
public class Codec implements Processor {
    /** 默认块大小。 */
    public static final int BLOCK_SIZE = 16;

    /** 创建默认实例。 */
    public Codec() {}

    @Override
    public byte[] process(byte[] input, int offset, int length) {
        return input;
    }

    /** {@inheritDoc} */
    @Override
    public String process(List<String> items) {
        return String.join(",", items);
    }

    /**
     * 嵌套构建器。
     */
    public static final class Builder {
        /** 创建构建器。 */
        public Builder() {}

        /**
         * 构建 Codec 实例。
         *
         * @return Codec 实例
         */
        public Codec build() {
            return new Codec();
        }
    }
}
`, 'utf8');

    // 同名类位于另一个包 demo.beta.Codec
    await writeFile(path.join(pkgB, 'Codec.java'), `
package demo.beta;

/**
 * Beta 同名编解码器。
 */
public final class Codec {
    /** 创建 Beta Codec。 */
    public Codec() {}
}
`, 'utf8');

    const valid = await runJavaApiDoclet({
      sourceRoots: [tempRoot],
      allowViolations: false,
    });
    assert.equal(valid.report.summary.javaPublicTypes, 3, 'Processor + alpha.Codec + beta.Codec');
    assert.equal(valid.report.summary.javaPublicNestedTypes, 1, 'alpha.Codec.Builder');
    assert.deepEqual(valid.report.violations, []);

    const alphaCodec = valid.report.types.find((t) => t.fqcn === 'demo.alpha.Codec');
    const signatures = alphaCodec.members.map((m) => m.signature);
    assert.ok(signatures.includes('process(byte[], int, int)'), '数组重载签名被精确提取');
    assert.ok(signatures.includes('process(java.util.List<java.lang.String>)'), '泛型重载签名被精确提取');

    // 负例：新增一个缺少 Javadoc/@param/@return 的公开重载，必须精准失败
    await writeFile(path.join(pkgB, 'Codec.java'), `
package demo.beta;

/**
 * Beta 同名编解码器。
 */
public final class Codec {
    /** 创建 Beta Codec。 */
    public Codec() {}

    /**
     * 已文档化的单参数重载。
     *
     * @param data 原始字节
     * @return 编码字符串
     */
    public String encode(byte[] data) {
        return "";
    }

    public String encode(byte[] data, boolean urlSafe) {
        return "";
    }
}
`, 'utf8');

    const invalid = await runJavaApiDoclet({
      sourceRoots: [tempRoot],
      allowViolations: true,
    });
    assert.notEqual(invalid.exitCode, 0);
    assert.ok(
      invalid.report.violations.some((v) => v.includes('demo.beta.Codec#encode(byte[], boolean)')),
      `应精确定位缺少说明的重载签名，实际: ${invalid.report.violations.join('; ')}`,
    );
    await assert.rejects(() => runJavaApiDoclet({ sourceRoots: [tempRoot], allowViolations: false }));
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});
