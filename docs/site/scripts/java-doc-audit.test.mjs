import assert from 'node:assert/strict';
import test from 'node:test';
import { auditJavaVersions, auditSm9Types } from './java-doc-audit.mjs';

const xml = (artifact, version) => `<dependency>
  <groupId>cn.gmkit</groupId>
  <artifactId>${artifact}</artifactId>
  <version>${version}</version>
</dependency>`;

test('both Maven snippets must match the POM even when the page heading is current', () => {
  const index = 'manual/java/api/README.md';
  const page = `GMKit Java \`0.11.0\`\n${xml('gmkit', '0.10.3')}\n${xml('gmkit-sm9', '0.10.3')}`;
  const failures = auditJavaVersions(index, page, '0.11.0');
  assert.equal(failures.length, 2);
  assert.match(failures[0], /cn\.gmkit:gmkit 版本 0\.10\.3/u);
  assert.match(failures[1], /cn\.gmkit:gmkit-sm9 版本 0\.10\.3/u);
  assert.deepEqual(auditJavaVersions(index, page.replaceAll('0.10.3', '0.11.0'), '0.11.0'), []);
});

test('stale Gradle coordinates and headings fail while npm and compatibility notes are independent', () => {
  const guide = 'guide/java.md';
  const page = 'GMKit Java 0.11.0 和 gmkitx@0.10.3。外部 `0.10.3` 原生库只支持等级 1。';
  const gradle = 'implementation("cn.gmkit:gmkit-sm9:0.10.3")';
  assert.deepEqual(auditJavaVersions(guide, page, '0.11.0'), []);
  assert.equal(auditJavaVersions(guide, page + gradle, '0.11.0').length, 1);
  for (const heading of ['GMKit 0.10.3', 'GMKit Java `0.10.3`', '`gmkit 0.10.3`']) {
    assert.equal(auditJavaVersions('manual/java/sm3.md', heading, '0.11.0').length, 1);
  }
});

test('SM9 type count, ownership table and lifecycle list follow the Java declarations', () => {
  const index = '<a href="./sm9.html"><span>2 个公开类型</span></a>';
  const types = [
    { name: 'SM9', fqcn: 'cn.gmkit.sm9.SM9', source: 'public final class SM9 {}' },
    { name: 'SM9KeyExchange', fqcn: 'cn.gmkit.sm9.SM9KeyExchange',
      source: 'public final class SM9KeyExchange implements AutoCloseable {}' },
    { name: 'SM2', fqcn: 'cn.gmkit.sm2.SM2', source: 'public class SM2 {}' },
  ];
  const page = `
## 公开类型

| \`SM9\` | 门面 | 否 |
| \`SM9KeyExchange\` | 交换 | 是 |

## 生命周期与异常

\`SM9KeyExchange\` 实现 \`AutoCloseable\`。

## 其他内容

\`SM9KeyExchange\``;
  assert.deepEqual(auditSm9Types(index, page.replaceAll('\n', '\r\n'), types), []);
  assert.equal(auditSm9Types(index.replace('2 个', '1 个'), page, types).length, 1);
  assert.match(auditSm9Types(index, page.replace('是', '否'), types)[0], /关闭要求/u);
  assert.match(auditSm9Types(index, page.replace('`SM9KeyExchange` 实现', '实现'), types)[0], /生命周期/u);
  assert.match(auditSm9Types(index, page.replace('| `SM9` | 门面 | 否 |', ''), types)[0], /公开类型表/u);
});
