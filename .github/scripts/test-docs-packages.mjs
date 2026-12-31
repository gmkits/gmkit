import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { checkPackages, packageUrls } from './check-docs-packages.mjs';

const catalog = { packages: [{ id: 'typescript', version: '0.10.3' }, { id: 'java', version: '0.11.0' }] };
const readWorkflow = name => readFile(new URL(`../workflows/${name}.yml`, import.meta.url), 'utf8');
const quiet = { sleep: async () => {}, log: () => {} };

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
  const preflight = snapshot.indexOf('run: node .github/scripts/check-docs-packages.mjs');
  assert.ok(preflight > 0 && preflight < snapshot.indexOf('\n  deploy:'));
  const site = snapshot.slice(snapshot.indexOf('  sync-site:'));
  assert.match(site, /needs: \[resolve, deploy\]/u);
  for (const check of ['inputs.sync_site', "outputs.mode == 'snapshot'", "outputs.deploy == 'true'",
    "outputs.publish_manifest == 'true'", "needs.deploy.result == 'success'"]) {
    assert.ok(site.includes(check));
  }
  assert.match(site, /uses: \.\/\.github\/workflows\/docs\.yml\s+with:\s+deploy: true/u);
  const docs = await readWorkflow('docs');
  assert.match(docs, /workflow_call:\s+inputs:\s+deploy:/u);
  assert.match(docs, /DOCS_DEPLOY_REQUIRED: \$\{\{ inputs\.deploy \|\| false \}\}/u);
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
