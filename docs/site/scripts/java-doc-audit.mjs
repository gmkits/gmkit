// Check each dependency, even on pages that also mention the correct version,
// npm releases or older compatibility boundaries.
export function auditJavaVersions(relative, content, expected) {
  const failures = [];
  const check = (label, actual) => {
    if (actual !== expected) failures.push(`${relative}: ${label} 版本 ${actual} 与 Java 清单 ${expected} 不符`);
  };
  for (const [block] of content.matchAll(/<dependency>[\s\S]*?<\/dependency>/gu)) {
    if (!/<groupId>\s*cn\.gmkit\s*<\/groupId>/u.test(block)) continue;
    const artifact = block.match(/<artifactId>([^<]+)<\/artifactId>/u)?.[1]?.trim();
    const version = block.match(/<version>([^<]+)<\/version>/u)?.[1]?.trim();
    if (version) check(`cn.gmkit:${artifact}`, version);
  }
  for (const [, label, version] of content.matchAll(/\b(cn\.gmkit:gmkit(?:-[\w-]+)?):([\w.+-]+)/gu)) {
    check(label, version);
  }
  for (const [, version] of content.matchAll(/\bgmkit(?: java)?\s+`?(\d+\.\d+\.\d+(?:-[\w.-]+)?)/giu)) {
    check('GMKit Java', version);
  }
  return failures;
}

export function auditSm9Types(index, page, javaTypes) {
  const types = javaTypes.filter(({ fqcn }) => fqcn.startsWith('cn.gmkit.sm9.'));
  const failures = [];
  const count = index.match(/href="\.\/sm9\.html">\s*<span[^>]*>(\d+)\s*个公开类型/u)?.[1];
  if (Number(count) !== types.length) {
    failures.push(`manual/java/api/README.md: SM9 公开类型数量应为 ${types.length}`);
  }
  const normalized = page.replaceAll('\r\n', '\n');
  const section = name => normalized.split(`\n## ${name}\n`)[1]?.split('\n## ')[0] ?? '';
  const rows = [...section('公开类型').matchAll(/^\|\s*`(\w+)`\s*\|[^|\n]+\|\s*(是|否)\s*\|/gmu)];
  const lifecycle = section('生命周期与异常');
  if (rows.length !== types.length) {
    failures.push(`manual/java/api/sm9.md: 公开类型表应有 ${types.length} 行`);
  }
  for (const { name, source } of types) {
    const closeable = /implements\s+[^{]*\bAutoCloseable\b/u.test(source);
    const row = rows.find(([, type]) => type === name);
    if (row?.[2] !== (closeable ? '是' : '否')) {
      failures.push(`manual/java/api/sm9.md: 公开类型表缺少 ${name} 或关闭要求不符`);
    }
    if (closeable && !lifecycle.includes(`\`${name}\``)) {
      failures.push(`manual/java/api/sm9.md: 生命周期与异常缺少 ${name}`);
    }
  }
  return failures;
}
