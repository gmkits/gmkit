import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { checkPackages, packageUrls } from './check-docs-packages.mjs';

const catalog = { packages: [{ id: 'typescript', version: '0.10.3' }, { id: 'java', version: '0.11.0' }] };
const readWorkflow = name => readFile(new URL(`../workflows/${name}.yml`, import.meta.url), 'utf8');
const quiet = { sleep: async () => {}, log: () => {} };

test('message coordinates follow the published catalog or the selected Java source tag', async () => {
  const tagged = { target: 'java', version: '1.0.0' };
  const javaPom = await readFile(new URL('../../packages/java/pom.xml', import.meta.url), 'utf8');
  const messageUrls = urls => urls.filter(url => url.includes('/gmkit-message/'));
  const base = 'https://repo.maven.apache.org/maven2/cn/gmkit/gmkit-message/1.0.0/gmkit-message-1.0.0';
  const expected = [base + '.pom', base + '.jar'];
  const published = { packages: [catalog.packages[0], {
    id: 'java', version: '1.0.0', coordinates: ['cn.gmkit:gmkit-message'],
  }] };
  assert.deepEqual(messageUrls(packageUrls(catalog)), []);
  assert.deepEqual(messageUrls(packageUrls(published)), expected);
  assert.deepEqual(messageUrls(packageUrls(null, { ...tagged, javaPom })), expected);
  assert.deepEqual(messageUrls(packageUrls(published, { ...tagged, javaPom: '<module>gmkit</module>' })), []);
  assert.equal(await checkPackages(null, {
    ...quiet, ...tagged, javaPom, required: false,
    request: async url => ({ status: url === expected[1] ? 404 : 200 }),
  }), false);
});

test('the npm tarball, both Maven modules and both POM-only artifacts are required', () => {
  const urls = packageUrls(catalog);
  assert.equal(urls.length, 7);
  assert.ok(urls.includes('https://registry.npmjs.org/gmkitx/-/gmkitx-0.10.3.tgz'));
  for (const name of ['gmkit-parent', 'gmkit-bom', 'gmkit', 'gmkit-sm9']) {
    const base = `https://repo.maven.apache.org/maven2/cn/gmkit/${name}/0.11.0/${name}-0.11.0`;
    assert.ok(urls.includes(`${base}.pom`));
    assert.equal(urls.includes(`${base}.jar`), ['gmkit', 'gmkit-sm9'].includes(name));
  }
  assert.throws(() => packageUrls({ packages: [] }), /invalid java/);
  assert.deepEqual(
    packageUrls(null, { target: 'typescript', version: '1.0.0' }),
    ['https://registry.npmjs.org/gmkitx/-/gmkitx-1.0.0.tgz'],
  );
  assert.equal(packageUrls(null, { target: 'java', version: '0.10.4' }).length, 6);
  assert.ok(packageUrls(null, { target: 'java', version: '0.10.4' }).every(url => url.includes('/0.10.4/')));
  assert.throws(() => packageUrls(catalog, { version: '0.11.0' }), /requires --target/);
  assert.throws(() => packageUrls(catalog, { target: 'rust', version: '0.11.0' }), /Unknown package target/);
});

test('single-target snapshot check succeeds during dual release while full catalog soft-skips until sibling is live', async () => {
  const dualCatalog = { packages: [{ id: 'typescript', version: '1.0.0' }, { id: 'java', version: '1.0.0' }] };
  let javaLive = false;
  const request = async url => {
    if (url.includes('registry.npmjs.org')) return { status: 200 };
    return { status: javaLive ? 200 : 404 };
  };
  assert.equal(
    await checkPackages(null, { ...quiet, required: true, target: 'typescript', version: '1.0.0', request }),
    true,
  );
  assert.equal(await checkPackages(dualCatalog, { ...quiet, required: false, request }), false);
  javaLive = true;
  assert.equal(
    await checkPackages(null, { ...quiet, required: true, target: 'java', version: '1.0.0', request }),
    true,
  );
  assert.equal(await checkPackages(dualCatalog, { ...quiet, required: false, request }), true);
});

test('propagation delays retry only pending URLs and allow HTTPS CDN downloads', async () => {
  const requested = [];
  const waits = [];
  let attempts = 0;
  const published = await checkPackages(catalog, {
    required: true,
    log: quiet.log,
    sleep: async ms => waits.push(ms),
    request: async (url, options) => {
      requested.push([url, options]);
      if (url.includes('gmkit-bom')) {
        if (++attempts === 1) return { status: 404 };
        if (attempts === 2) throw new Error('timeout');
      }
      return { status: 200, url: 'https://cdn.example.test/artifact' };
    },
  });
  assert.equal(published, true);
  assert.equal(attempts, 3);
  assert.deepEqual(waits, [60_000, 60_000]);
  assert.equal(requested.length, 9);
  assert.ok(requested.every(([, options]) => options.redirect === 'follow' && options.signal));
});

test('a CDN that disallows HEAD is probed with a bounded GET', async () => {
  const calls = [];
  let cancelled = 0;
  const published = await checkPackages(catalog, {
    ...quiet,
    request: async (url, options) => {
      if (!url.endsWith('.tgz')) return { status: 200 };
      calls.push(options);
      return options.method === 'HEAD' ? { status: 405 }
        : { status: 206, body: { cancel: async () => { cancelled++; } } };
    },
  });
  assert.equal(published, true);
  assert.deepEqual(calls.map(item => item.method), ['HEAD', 'GET']);
  assert.equal(calls[1].headers.Range, 'bytes=0-0');
  assert.equal(cancelled, 1);
});

test('a missing BOM skips a candidate push but fails an explicit deployment after bounded retries', async () => {
  let attempts = 0;
  const request = async url => {
    if (url.includes('gmkit-bom')) {
      attempts++;
      return { status: 404 };
    }
    return { status: 200 };
  };
  assert.equal(await checkPackages(catalog, { ...quiet, required: false, request }), false);
  assert.equal(attempts, 2);
  attempts = 0;
  await assert.rejects(checkPackages(catalog, { ...quiet, required: true, request }), /blocked.*gmkit-bom/);
  assert.equal(attempts, 16);
});

test('release synchronization follows the verified immutable snapshot, never a dry run or latest rebuild', async () => {
  for (const target of ['java', 'ts']) {
    const publish = await readWorkflow(`publish-${target}`);
    const sync = publish.slice(publish.indexOf('  sync-api-snapshot:'));
    assert.match(sync, /should-sync-api-snapshot\.mjs[\s\S]+gh workflow run docs-api-snapshot\.yml/u);
    assert.match(sync, /-f publish_manifest=true\s+\\\s+-f sync_site=true/u);
    assert.doesNotMatch(sync, /gh workflow run docs\.yml/u);
  }
  const snapshot = await readWorkflow('docs-api-snapshot');
  assert.match(snapshot, /sync_site:[\s\S]*?type: boolean\s+default: false/u);
  const preflight = snapshot.indexOf('node .github/scripts/check-docs-packages.mjs');
  assert.ok(preflight > 0 && preflight < snapshot.indexOf('\n  deploy:'));
  assert.match(snapshot, /--target "\$\{\{ needs\.resolve\.outputs\.target \}\}"[\s\S]*?--version "\$\{\{ steps\.package\.outputs\.version \}\}"/u);
  const site = snapshot.slice(snapshot.indexOf('  sync-site:'));
  assert.match(site, /needs: \[resolve, deploy\]/u);
  for (const check of ['inputs.sync_site', "outputs.mode == 'snapshot'", "outputs.deploy == 'true'",
    "outputs.publish_manifest == 'true'", "needs.deploy.result == 'success'"]) {
    assert.ok(site.includes(check));
  }
  assert.match(site, /uses: \.\/\.github\/workflows\/docs\.yml\s+with:\s+deploy: true\s+require_packages: false/u);
  const docs = await readWorkflow('docs');
  assert.match(docs, /workflow_call:\s+inputs:\s+deploy:[\s\S]*?require_packages:/u);
  assert.match(docs, /DOCS_DEPLOY_REQUIRED: \$\{\{ \(github\.event_name == 'workflow_dispatch' && inputs\.deploy\) \|\| \(github\.event_name == 'workflow_call' && inputs\.deploy && inputs\.require_packages\) \}\}/u);
  assert.match(docs, /needs\.build\.outputs\.packages_published == 'true'/u);
  assert.doesNotMatch(docs, /gh workflow run /u);
});

test('Windows notice checks stop on the first failing command', async () => {
  const workflow = await readWorkflow('sm9-native');
  const start = workflow.indexOf('- name: Verify notices and native assembly');
  assert.notEqual(start, -1);
  const step = workflow.slice(start, workflow.indexOf('- name:', start + 1));
  assert.match(step, /shell: bash\s+run: \|\s+set -euo pipefail/u);
  assert.match(step, /node scripts\/generate-sm9-notices\.mjs --check\s+npm run test:sm9-bundle/u);
});
