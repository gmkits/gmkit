#!/usr/bin/env node

import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { copyFile, mkdtemp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const packageRoot = path.resolve(scriptDir, '..');
const args = process.argv.slice(2);
if (args.length !== 0 && (args.length !== 2 || args[0] !== '--tarball' || !args[1].endsWith('.tgz'))) {
  throw new Error('usage: test-package-consumer.mjs [--tarball <path.tgz>]');
}
// CI 在新 Node 构建一次，再让旧 Node 消费同一个制品，不安装开发依赖。
const suppliedTarball = args.length === 2 ? path.resolve(args[1]) : undefined;

function runNpm(args, cwd) {
  const npmExecPath = process.env.npm_execpath;
  if (npmExecPath) {
    execFileSync(process.execPath, [npmExecPath, ...args], { cwd, stdio: 'inherit' });
    return;
  }
  const npmCommand = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  execFileSync(npmCommand, args, { cwd, stdio: 'inherit' });
}

function runNode(script, cwd) {
  execFileSync(process.execPath, [script], { cwd, stdio: 'inherit' });
}

const esmConsumer = `
import assert from 'node:assert/strict';
import gmkit, { DEFAULT_USER_ID, SM2, digest, sm2GenerateKeyPair, sm3Digest } from 'gmkitx';
import * as api from 'gmkitx';

const expected = '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0';
assert.equal(sm3Digest('abc'), expected);
assert.equal(digest('abc'), expected);
assert.equal(gmkit.sm3Digest('abc'), expected);
assert.equal(DEFAULT_USER_ID, '1234567812345678');
assert.equal(api.getEnvReport().hasNodeCrypto, true);
// 验证在未调用 setCustomRNG 时，所有 Node 18~24+ ESM 环境直接开启 strict 均可使用系统 CSPRNG。
api.configureRNG('strict');
const keyPair = sm2GenerateKeyPair();
assert.match(keyPair.privateKey, /^[0-9a-f]{64}$/u);
assert.match(keyPair.publicKey, /^04[0-9a-f]{128}$/u);
const sm2Instance = new SM2(keyPair);
const message = 'GMKit package consumer';
const rawSigBytes = sm2Instance.signBytes(message, { userId: '' });
assert.equal(sm2Instance.verify(message, rawSigBytes, { userId: '' }), true);
const signature = api.sm2Sign(keyPair.privateKey, message, { userId: '' });
assert.equal(api.sm2Verify(keyPair.publicKey, message, signature), true);
assert.equal(api.sm2Decrypt(keyPair.privateKey, api.sm2Encrypt(keyPair.publicKey, message)), message);
const key = '0123456789abcdeffedcba9876543210';
const options = { mode: api.CipherMode.CBC, iv: '00'.repeat(16) };
assert.equal(api.sm4Decrypt(key, api.sm4Encrypt(key, message, options), options), message);
assert.equal(api.zucKeystream('00'.repeat(16), '00'.repeat(16), 8), '27bede74018082da');
assert.equal('sm9' in api, false);

// 验证新增多子路径 ESM 导入
const gmSubpath = await import('gmkitx/gm');
const hashSubpath = await import('gmkitx/hash');
const aeadSubpath = await import('gmkitx/aead');
const kdfSubpath = await import('gmkitx/kdf');
const pqcSubpath = await import('gmkitx/pqc');
const hybridSubpath = await import('gmkitx/hybrid');

assert.equal(gmSubpath.sm3Digest('abc'), expected);
assert.equal('digest' in gmSubpath, false);
assert.equal(Buffer.from(hashSubpath.sm3DigestBytes('abc')).toString('hex'), expected);
assert.equal((await hashSubpath.sha256BytesAsync('abc')).length, 32);

const kpBytes = gmSubpath.sm2GenerateKeyPairBytes();
const derCt = gmSubpath.sm2CiphertextToDer(gmSubpath.sm2EncryptBytes(kpBytes.publicKey, 'DER round-trip'));
assert.equal(gmSubpath.sm2Decrypt(kpBytes.privateKey, gmSubpath.sm2CiphertextFromDer(derCt)), 'DER round-trip');
const gmHybridPayload = gmSubpath.sm2Sm4HybridEncrypt(kpBytes.publicKey, 'GM hybrid payload', { aad: 'ctx' });
assert.equal(gmSubpath.sm2Sm4HybridDecrypt(kpBytes.privateKey, gmHybridPayload), 'GM hybrid payload');

const aesKey = aeadSubpath.aesGcmGenerateKey(256);
const aesNonce = aeadSubpath.aesGcmGenerateNonce();
const plainBytes = new TextEncoder().encode('GMKit AEAD + PQC');
const sealed = await aeadSubpath.aes256GcmSealAsync(aesKey, aesNonce, plainBytes);
assert.deepEqual(await aeadSubpath.aes256GcmOpenAsync(aesKey, aesNonce, sealed), plainBytes);

const derived = await kdfSubpath.hkdfAsync('sha256', aesKey, aesNonce, plainBytes, 32);
assert.equal(derived.length, 32);

const kemKp = pqcSubpath.mlKem768Keygen();
const enc = pqcSubpath.mlKem768Encapsulate(kemKp.publicKey);
assert.deepEqual(pqcSubpath.mlKem768Decapsulate(kemKp.secretKey, enc.ciphertext), enc.sharedSecret);

const hybKp = hybridSubpath.sm2MlKem768Keygen();
const envelope = hybridSubpath.hybridSeal(hybKp.publicKey, plainBytes, { suite: 'SM2-MLKEM768-AES256GCM' });
assert.deepEqual(hybridSubpath.hybridOpen(hybKp.secretKey, envelope), plainBytes);
`;

const cjsConsumer = `
'use strict';
const assert = require('node:assert/strict');
const gmkit = require('gmkitx');
const gm = require('gmkitx/gm');
const hash = require('gmkitx/hash');
const aead = require('gmkitx/aead');
const kdf = require('gmkitx/kdf');
const pqc = require('gmkitx/pqc');
const hybrid = require('gmkitx/hybrid');

const expected = '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0';
assert.equal(gmkit.sm3Digest('abc'), expected);
assert.equal(gm.sm3Digest('abc'), expected);
assert.equal(Buffer.from(hash.sm3DigestBytes('abc')).toString('hex'), expected);
assert.equal(gmkit.digest('abc'), expected);
assert.equal(gmkit.default.sm3Digest('abc'), expected);
assert.equal(gmkit.DEFAULT_USER_ID, '1234567812345678');

const key = new Uint8Array(32).fill(7);
const nonce = new Uint8Array(24).fill(3);
const pt = new Uint8Array([1, 2, 3, 4]);
assert.deepEqual(aead.xchacha20Poly1305Open(key, nonce, aead.xchacha20Poly1305Seal(key, nonce, pt)), pt);
assert.equal(kdf.sha3_256(pt).length, 32);
const dsaKp = pqc.mlDsa65Keygen(new Uint8Array(32).fill(9));
const sig = pqc.mlDsa65Sign(dsaKp.secretKey, pt, { deterministic: true });
assert.equal(pqc.mlDsa65Verify(dsaKp.publicKey, pt, sig), true);
const xHyb = hybrid.x25519MlKem768Keygen({
  classicalSeed: new Uint8Array(32).fill(5),
  mlKemSeed: new Uint8Array(64).fill(6),
});
const env = hybrid.hybridSeal(xHyb.publicKey, pt, { suite: 'X25519-MLKEM768-XCHACHA20POLY1305' });
assert.deepEqual(hybrid.hybridOpen(xHyb.secretKey, env), pt);
`;

const tempRoot = await mkdtemp(path.join(tmpdir(), 'gmkitx-package-consumer-'));
try {
  const packDir = path.join(tempRoot, 'pack');
  const consumerDir = path.join(tempRoot, 'consumer');
  await mkdir(packDir);
  await mkdir(consumerDir);

  // 只测试真实 tarball，避免源码目录或 workspace 链接掩盖 exports/files 配置错误。
  let tarball = suppliedTarball;
  if (!tarball) {
    runNpm(['pack', '--json', '--pack-destination', packDir], packageRoot);
    const tarballs = (await readdir(packDir)).filter((name) => name.endsWith('.tgz'));
    if (tarballs.length !== 1) {
      throw new Error(`expected one gmkitx tarball, received ${tarballs.length}`);
    }
    tarball = path.join(packDir, tarballs[0]);
  }

  await writeFile(
    path.join(consumerDir, 'package.json'),
    JSON.stringify({ name: 'gmkitx-release-consumer', private: true, type: 'module' }, null, 2),
    'utf8',
  );
  runNpm(
    ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--package-lock=false', tarball],
    consumerDir,
  );

  const installedManifest = JSON.parse(
    await readFile(path.join(consumerDir, 'node_modules', 'gmkitx', 'package.json'), 'utf8'),
  );
  const expectedManifest = JSON.parse(await readFile(path.join(packageRoot, 'package.json'), 'utf8'));
  if (installedManifest.name !== expectedManifest.name || installedManifest.version !== expectedManifest.version) {
    throw new Error('consumer tarball does not match the source package name/version');
  }
  if (installedManifest.dependencies && Object.keys(installedManifest.dependencies).length > 0) {
    throw new Error('gmkitx tarball unexpectedly contains runtime dependencies');
  }
  const installedPackages = (await readdir(path.join(consumerDir, 'node_modules')))
    .filter((name) => name !== '.package-lock.json');
  if (installedPackages.length !== 1 || installedPackages[0] !== 'gmkitx') {
    throw new Error(`consumer unexpectedly installed additional packages: ${installedPackages.join(', ')}`);
  }

  const esmPath = path.join(consumerDir, 'consumer.mjs');
  const node18EsmSimPath = path.join(consumerDir, 'consumer-node18-esm-sim.mjs');
  const cjsPath = path.join(consumerDir, 'consumer.cjs');
  const node18EsmSimConsumer = `
import assert from 'node:assert/strict';
const warnings = [];
console.warn = (...args) => warnings.push(args.join(' '));
// 模拟 Node 18.0~18.20 ESM：既无 globalThis.crypto，也无 process.getBuiltinModule
Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
Object.defineProperty(process, 'getBuiltinModule', { value: undefined, configurable: true });

const rootMod = await import('gmkitx');
const gmMod = await import('gmkitx/gm');
const aeadMod = await import('gmkitx/aead');

assert.deepEqual(warnings, [], 'importing gmkitx in Node 18 ESM must not emit RNG fallback warning');
assert.equal(rootMod.getEnvReport().hasNodeCrypto, true);
rootMod.configureRNG('strict');
const kp = gmMod.sm2GenerateKeyPair();
assert.match(kp.privateKey, /^[0-9a-f]{64}$/u);
assert.equal(aeadMod.aesGcmGenerateKey(256).length, 32);
assert.deepEqual(warnings, [], 'keygen in Node 18 ESM must use node:crypto without RNG warnings');
`;
  await writeFile(esmPath, esmConsumer, 'utf8');
  await writeFile(node18EsmSimPath, node18EsmSimConsumer, 'utf8');
  await writeFile(cjsPath, cjsConsumer, 'utf8');
  runNode(esmPath, consumerDir);
  runNode(node18EsmSimPath, consumerDir);
  runNode(cjsPath, consumerDir);
  const rngPath = path.join(consumerDir, 'check-package-rng.mjs');
  await copyFile(path.join(scriptDir, 'check-package-rng.mjs'), rngPath);
  runNode(rngPath, consumerDir);

  const globalBundle = await readFile(
    path.join(consumerDir, 'node_modules', 'gmkitx', installedManifest.jsdelivr),
    'utf8',
  );
  // 告警只在每个模块首次降级时触发，分别加载新实例以覆盖实际的日志调用。
  for (const mode of ['normal', 'absent', 'missing', 'throwing', 'getter']) {
    let attempts = 0;
    const logger = {
      warn() {
        attempts++;
        if (mode === 'throwing') throw new Error('host logger unavailable');
      },
    };
    if (mode === 'getter') {
      Object.defineProperty(logger, 'warn', { get() { throw new Error('cannot read logger'); } });
    }
    const host = { console: mode === 'absent' ? undefined : mode === 'missing' ? {} : logger };
    vm.runInNewContext(globalBundle, host);
    assert.equal(host.GMKit.getRandomBytes(8).length, 8);
    assert.equal(host.GMKit.getRandomBytes(8).length, 8);
    assert.equal(attempts, mode === 'normal' || mode === 'throwing' ? 1 : 0, mode);
  }
  const sandbox = { console, Uint8Array, TextEncoder, TextDecoder };
  vm.runInNewContext(globalBundle, sandbox, { filename: installedManifest.jsdelivr });
  const expected = '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0';
  if (sandbox.GMKit?.sm3Digest('abc') !== expected) {
    throw new Error('browser IIFE entry did not expose a working GMKit global');
  }
  const iifeKey = new sandbox.Uint8Array(32).fill(11);
  const iifeNonce = new sandbox.Uint8Array(12).fill(22);
  const iifePt = new sandbox.Uint8Array([65, 66, 67]);
  const iifeSealed = sandbox.GMKit.aes256GcmSeal(iifeKey, iifeNonce, iifePt);
  const iifeOpened = sandbox.GMKit.aes256GcmOpen(iifeKey, iifeNonce, iifeSealed);
  if (iifeOpened.length !== 3 || iifeOpened[0] !== 65 || iifeOpened[2] !== 67) {
    throw new Error('browser IIFE pure-TS fallback failed for AES-256-GCM');
  }

  process.stdout.write(`gmkitx package consumer passed on Node ${process.version}\n`);
} finally {
  await rm(tempRoot, { recursive: true, force: true });
}
