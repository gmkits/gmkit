#!/usr/bin/env node

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFile, mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const packageRoot = path.resolve(scriptDir, '..');
const repoRoot = path.resolve(packageRoot, '..', '..');
const tscBin = path.join(repoRoot, 'node_modules', 'typescript', 'bin', 'tsc');

function runNpm(args, cwd) {
  const npmExecPath = process.env.npm_execpath;
  if (npmExecPath) {
    execFileSync(process.execPath, [npmExecPath, ...args], { cwd, stdio: 'inherit' });
    return;
  }
  const npmCommand = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  execFileSync(npmCommand, args, { cwd, stdio: 'inherit' });
}

const legacyTsFixture = `
import gmkitDefault, {
  CipherMode,
  DEFAULT_USER_ID,
  InputFormat,
  OutputFormat,
  PaddingMode,
  SHA256,
  SM2,
  SM2CipherMode,
  SM3,
  SM4,
  ZUC,
  digest,
  eea3,
  eia3,
  generateKeyPair,
  hmac,
  sha1,
  sha256,
  sign,
  sm2,
  sm2Decrypt,
  sm2Encrypt,
  sm2GenerateKeyPair,
  sm2Sign,
  sm2Verify,
  sm3,
  sm3Digest,
  sm3Hmac,
  sm4,
  sm4Decrypt,
  sm4Encrypt,
  verify,
  zuc,
  zucKeystream,
  type BytesLike,
  type KeyPair,
  type RNGPolicy,
  type SM4Options,
} from 'gmkitx';

const policy: RNGPolicy = 'warn';
const payload: BytesLike = 'legacy-0.10.1-consumer';
const pair: KeyPair = generateKeyPair();
const modernPair: KeyPair = sm2GenerateKeyPair();
const sigDefault: string = sign(pair.privateKey, payload);
const verifiedEmptyId: boolean = verify(pair.publicKey, payload, sigDefault, { userId: '' });
const verifiedModern: boolean = sm2Verify(modernPair.publicKey, payload, sm2Sign(modernPair.privateKey, payload));
const cipherText: string = sm2Encrypt(pair.publicKey, 'hello', { mode: SM2CipherMode.C1C3C2 });
const plainText: string = sm2Decrypt(pair.privateKey, cipherText, { mode: SM2CipherMode.C1C3C2 });

const sm3Hex: string = digest('abc');
const sm3Mac: string = hmac('key', 'abc');
const sha1Hex: string = sha1('abc');
const sha256Hex: string = sha256('abc');

const sm4Opts: SM4Options = {
  mode: CipherMode.GCM,
  padding: PaddingMode.NONE,
  iv: '000102030405060708090a0b',
  outputFormat: OutputFormat.BASE64,
};
const sm4Res = sm4Encrypt('0123456789abcdeffedcba9876543210', 'gmkit', sm4Opts);
const sm4Plain: string = sm4Decrypt('0123456789abcdeffedcba9876543210', sm4Res, {
  ...sm4Opts,
  inputFormat: InputFormat.BASE64,
  tagFormat: InputFormat.BASE64,
});

const eeaStream: string = eea3('00'.repeat(16), 1, 2, 0, 64);
const eiaMac: string = eia3('00'.repeat(16), 1, 2, 0, 'abc');
const ks: string = zucKeystream('00'.repeat(16), '00'.repeat(16), 8);

const oopSm2 = new SM2();
const oopSm3 = new SM3();
const oopSm4 = new SM4('0123456789abcdeffedcba9876543210', { mode: CipherMode.ECB });
const oopZuc = new ZUC('00'.repeat(16), '00'.repeat(16));
const oopSha = new SHA256();

void [
  gmkitDefault.sm3Digest === sm3Digest,
  DEFAULT_USER_ID === '1234567812345678',
  policy,
  verifiedEmptyId,
  verifiedModern,
  plainText,
  sm3Hex,
  sm3Mac,
  sha1Hex,
  sha256Hex,
  sm4Plain,
  eeaStream,
  eiaMac,
  ks,
  sm2.SM2,
  sm3.digest,
  sm4.encrypt,
  zuc.eia3,
  oopSm2,
  oopSm3,
  oopSm4,
  oopZuc,
  oopSha,
];
`;

const esmRuntimeCompat = `
import assert from 'node:assert/strict';
import gmkitDefault, {
  CipherMode,
  DEFAULT_USER_ID,
  InputFormat,
  OutputFormat,
  PaddingMode,
  digest,
  eea3,
  generateKeyPair,
  hmac,
  sha1,
  sign,
  sm2Sign,
  sm2Verify,
  sm3Digest,
  sm3Hmac,
  sm4Decrypt,
  sm4Encrypt,
  verify,
} from 'gmkitx';

// 1) deprecated 别名与现代导出语义完全一致
assert.equal(digest('abc'), sm3Digest('abc'));
assert.equal(hmac('secret', 'abc'), sm3Hmac('secret', 'abc'));
assert.equal(sha1('abc'), 'a9993e364706816aba3e25717850c26c9cd0d89d');
assert.equal(eea3('00'.repeat(16), 0, 0, 0, 64).length, 16);

// 2) 空 userId 默认回退到 DEFAULT_USER_ID ('1234567812345678')
const kp = generateKeyPair();
const sigEmpty = sign(kp.privateKey, 'compat-msg', { userId: '' });
assert.equal(verify(kp.publicKey, 'compat-msg', sigEmpty, { userId: DEFAULT_USER_ID }), true);
assert.equal(sm2Verify(kp.publicKey, 'compat-msg', sm2Sign(kp.privateKey, 'compat-msg'), { userId: '' }), true);

// 3) 旧版省略 mode 默认 ECB/PKCS7 兼容行为 + Hex/Base64 编码约定
const key = '0123456789abcdeffedcba9876543210';
const legacyEcb = sm4Encrypt(key, 'legacy-default');
assert.equal(sm4Decrypt(key, legacyEcb), 'legacy-default');
const b64Cbc = sm4Encrypt(key, 'b64-payload', {
  mode: CipherMode.CBC,
  padding: PaddingMode.PKCS7,
  iv: '000102030405060708090a0b0c0d0e0f',
  outputFormat: OutputFormat.BASE64,
});
assert.equal(sm4Decrypt(key, b64Cbc, {
  mode: CipherMode.CBC,
  padding: PaddingMode.PKCS7,
  iv: '000102030405060708090a0b0c0d0e0f',
  inputFormat: InputFormat.BASE64,
}), 'b64-payload');
assert.equal(gmkitDefault.sm3Digest('abc'), sm3Digest('abc'));
`;

const cjsRuntimeCompat = `
'use strict';
const assert = require('node:assert/strict');
const gmkit = require('gmkitx');

assert.equal(gmkit.digest('abc'), gmkit.sm3Digest('abc'));
assert.equal(gmkit.hmac('k', 'v'), gmkit.sm3Hmac('k', 'v'));
const kp = gmkit.generateKeyPair();
const sig = gmkit.sign(kp.privateKey, 'cjs-compat', { userId: '' });
assert.equal(gmkit.verify(kp.publicKey, 'cjs-compat', sig), true);
`;

const tempRoot = await mkdtemp(path.join(os.tmpdir(), 'gmkitx-compat-0.10.1-'));
try {
  const packDir = path.join(tempRoot, 'pack');
  const consumerDir = path.join(tempRoot, 'consumer');
  await mkdir(packDir);
  await mkdir(consumerDir);

  runNpm(['pack', '--json', '--pack-destination', packDir], packageRoot);
  const tarballs = (await readdir(packDir)).filter((name) => name.endsWith('.tgz'));
  assert.equal(tarballs.length, 1, 'expected single gmkitx tarball');
  const tarball = path.join(packDir, tarballs[0]);

  await writeFile(
    path.join(consumerDir, 'package.json'),
    JSON.stringify({ name: 'gmkitx-0.10.1-compat-fixture', private: true, type: 'module' }, null, 2),
    'utf8',
  );
  runNpm(['install', '--ignore-scripts', '--no-audit', '--no-fund', '--package-lock=false', tarball], consumerDir);

  // 1) TypeScript 类型兼容检查（针对已安装候选 tarball 的 dist/*.d.ts）
  await writeFile(path.join(consumerDir, 'legacy-consumer.ts'), legacyTsFixture, 'utf8');
  await writeFile(path.join(consumerDir, 'tsconfig.json'), JSON.stringify({
    compilerOptions: {
      target: 'ES2022',
      module: 'ESNext',
      moduleResolution: 'Bundler',
      strict: true,
      noEmit: true,
      skipLibCheck: false,
    },
    include: ['legacy-consumer.ts'],
  }, null, 2), 'utf8');
  execFileSync(process.execPath, [tscBin, '-p', path.join(consumerDir, 'tsconfig.json')], {
    cwd: consumerDir,
    stdio: 'inherit',
  });

  // 同一份 0.11.0 消费代码分别走 NodeNext 的 import 和 require 类型声明，并运行实际输出。
  const fixture = path.join(scriptDir, 'fixtures', 'consumer-0.11.0.ts');
  const sources = ['consumer-0.11.0.mts', 'consumer-0.11.0.cts'];
  for (const file of sources) await copyFile(fixture, path.join(consumerDir, file));
  const options = { cwd: consumerDir, stdio: 'inherit' };
  execFileSync(process.execPath, [tscBin, '--strict', '--module', 'NodeNext', '--target', 'ES2022', ...sources], options);
  for (const file of ['consumer-0.11.0.mjs', 'consumer-0.11.0.cjs']) {
    execFileSync(process.execPath, [file], options);
  }
  console.log('[compat-0.11.0-ts] PASS: NodeNext ESM/CJS, hash, SM2 DER and authenticated envelope');

  // 2) ESM 与 CJS 旧调用运行时行为检查
  await writeFile(path.join(consumerDir, 'compat.mjs'), esmRuntimeCompat, 'utf8');
  await writeFile(path.join(consumerDir, 'compat.cjs'), cjsRuntimeCompat, 'utf8');
  execFileSync(process.execPath, [path.join(consumerDir, 'compat.mjs')], { cwd: consumerDir, stdio: 'inherit' });
  execFileSync(process.execPath, [path.join(consumerDir, 'compat.cjs')], { cwd: consumerDir, stdio: 'inherit' });

  // 3) 隔离进程内 RNG warn / strict / 自定义源语义核验（屏蔽 WebCrypto 与 node:crypto 模拟受限宿主）
  const rngDisablePrelude = `
Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
import Module from 'node:module';
const origLoad = Module._load;
Module._load = function(request, parent, isMain) {
  if (request === 'crypto' || request === 'node:crypto') {
    throw new Error('simulated restricted runtime without node:crypto');
  }
  return origLoad.apply(this, arguments);
};
`;

  await writeFile(path.join(consumerDir, 'rng-warn.mjs'), `${rngDisablePrelude}
const { getRandomBytes } = await import('gmkitx');
const a = getRandomBytes(16);
const b = getRandomBytes(16);
if (a.length !== 16 || b.length !== 16) process.exit(1);
`, 'utf8');
  const warnRun = spawnSync(process.execPath, [path.join(consumerDir, 'rng-warn.mjs')], {
    cwd: consumerDir,
    encoding: 'utf8',
  });
  assert.equal(warnRun.status, 0, `RNG default warn mode failed: ${warnRun.stderr}`);
  assert.match(warnRun.stderr + warnRun.stdout, /CSPRNG|random|warn|insecure|降级/i);

  await writeFile(path.join(consumerDir, 'rng-strict.mjs'), `${rngDisablePrelude}
import assert from 'node:assert/strict';
const { configureRNG, getRandomBytes, setCustomRNG, clearCustomRNG } = await import('gmkitx');
configureRNG('strict');
assert.throws(() => getRandomBytes(16));
setCustomRNG((len) => new Uint8Array(len).fill(0x5a));
const custom = getRandomBytes(4);
assert.deepEqual([...custom], [0x5a, 0x5a, 0x5a, 0x5a]);
clearCustomRNG();
assert.throws(() => getRandomBytes(4));
`, 'utf8');
  const strictRun = spawnSync(process.execPath, [path.join(consumerDir, 'rng-strict.mjs')], {
    cwd: consumerDir,
    encoding: 'utf8',
  });
  assert.equal(strictRun.status, 0, `RNG strict/custom mode check failed: ${strictRun.stderr}`);

  console.log('[compat-0.10.1-ts] PASS: TypeScript types, ESM/CJS aliases, defaults, and isolated RNG policies verified');
} finally {
  await rm(tempRoot, { recursive: true, force: true });
}
