import { appendFile, readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

function targetUrls(id, version) {
  if (!/^\d+\.\d+\.\d+$/u.test(version)) throw new Error(`Missing or invalid ${id} release version`);
  if (id === 'typescript') return [`https://registry.npmjs.org/gmkitx/-/gmkitx-${version}.tgz`];
  if (id === 'java') {
    const urls = [];
    for (const name of ['gmkit-parent', 'gmkit-bom', 'gmkit', 'gmkit-sm9']) {
      const base = `https://repo.maven.apache.org/maven2/cn/gmkit/${name}/${version}/${name}-${version}`;
      urls.push(`${base}.pom`);
      if (name === 'gmkit' || name === 'gmkit-sm9') urls.push(`${base}.jar`);
    }
    return urls;
  }
  throw new Error(`Unknown package target: ${id}`);
}

export function packageUrls(catalog, { target, version } = {}) {
  function catalogVersion(id) {
    const value = catalog?.packages?.find(pkg => pkg.id === id)?.version;
    if (!/^\d+\.\d+\.\d+$/u.test(value)) throw new Error(`Missing or invalid ${id} release version`);
    return value;
  }
  if (version !== undefined && target === undefined) {
    throw new Error('Explicit --version requires --target');
  }
  if (target !== undefined) {
    if (target !== 'typescript' && target !== 'java') throw new Error(`Unknown package target: ${target}`);
    return targetUrls(target, version ?? catalogVersion(target));
  }
  const java = catalogVersion('java');
  const ts = catalogVersion('typescript');
  return [...targetUrls('typescript', ts), ...targetUrls('java', java)];
}

async function probe(url, request) {
  try {
    // Some CDNs redirect downloads or do not support HEAD. Read at most one
    // range and cancel the stream if the server ignores Range and sends a JAR.
    const options = { redirect: 'follow', signal: AbortSignal.timeout(15_000) };
    let response = await request(url, { ...options, method: 'HEAD' });
    if (response.status === 405 || response.status === 501) {
      response = await request(url, { ...options, method: 'GET', headers: { Range: 'bytes=0-0' } });
      await response.body?.cancel();
    }
    if (response.url && !response.url.startsWith('https://')) return 'insecure redirect';
    return response.status === 200 || response.status === 206 ? null : `HTTP ${response.status}`;
  } catch (error) {
    return error.message;
  }
}

// A normal push may precede publication. Release and manual deployment runs
// have a longer window for registry propagation, and must fail on timeout.
export async function checkPackages(catalog, {
  required, target, version, request = fetch, sleep = delay, log = console.log,
} = {}) {
  const attempts = required ? 16 : 2;
  const interval = required ? 60_000 : 5_000;
  let pending = packageUrls(catalog, { target, version });
  for (let i = 1; i <= attempts; i++) {
    const results = await Promise.all(pending.map(async url => ({ url, error: await probe(url, request) })));
    const missing = results.filter(result => result.error !== null);
    if (!missing.length) return true;
    pending = missing.map(result => result.url);
    log(`Registry check ${i}/${attempts}: ${missing.map(item => `${item.error} ${item.url}`).join(', ')}`);
    if (i < attempts) await sleep(interval);
  }
  if (required) throw new Error(`Deployment blocked. Package downloads unavailable: ${pending.join(', ')}`);
  return false;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({
    options: {
      target: { type: 'string' },
      version: { type: 'string' },
    },
    strict: true,
  });
  const catalog = values.target && values.version
    ? null
    : JSON.parse(await readFile(new URL('../../docs/site/catalog/packages.json', import.meta.url), 'utf8'));
  const published = await checkPackages(catalog, {
    required: process.env.DOCS_DEPLOY_REQUIRED === 'true',
    target: values.target,
    version: values.version,
  });
  if (!published) {
    const summary = 'Verified site retained. Deployment skipped pending package availability.';
    console.warn(`::warning::${summary}`);
    if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, `${summary}\n`);
  }
  if (process.env.GITHUB_OUTPUT) await appendFile(process.env.GITHUB_OUTPUT, `published=${published}\n`);
}
