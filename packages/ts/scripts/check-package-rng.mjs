import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';

// 由 test-package-consumer 复制到独立的安装目录执行，避免使用 workspace 中的源码。
const require = createRequire(import.meta.url);
const entries = ['gmkitx', 'gmkitx/gm', 'gmkitx/aead', 'gmkitx/pqc', 'gmkitx/hybrid'];

function checkEntries([root, gm, aead, pqc, hybrid]) {
  const operations = [
    () => root.getRandomBytes(12),
    () => gm.sm2GenerateKeyPair(),
    () => aead.aesGcmGenerateKey(256),
    () => pqc.mlKem768Keygen(),
    () => hybrid.x25519MlKem768Keygen(),
  ];
  root.configureRNG('strict');
  for (const run of operations) {
    assert.throws(run, /No cryptographically secure random generator/);
  }
  let calls = 0;
  root.setCustomRNG(length => {
    calls++;
    return Uint8Array.from(randomBytes(length));
  });
  assert.equal(gm.hasCustomRNG(), true);
  for (const run of operations) {
    const before = calls;
    run();
    assert.ok(calls > before, 'subpath failed to use the injected source');
  }
  gm.clearCustomRNG();
  assert.equal(root.hasCustomRNG(), false);
  assert.throws(operations[2], /No cryptographically secure random generator/);
}

// 模拟没有系统随机接口的宿主。noble 在加载时探测 Web Crypto，必须在导入前设定一致的宿主环境。
const originalProcess = globalThis.process;
const cryptoDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
try {
  Object.defineProperty(globalThis, 'crypto', { configurable: true, value: undefined });
  const cjs = entries.map(specifier => require(specifier));
  const esm = await Promise.all(entries.map(specifier => import(specifier)));
  globalThis.process = undefined;
  checkEntries(cjs);
  checkEntries(esm);
} finally {
  globalThis.process = originalProcess;
  if (cryptoDescriptor) Object.defineProperty(globalThis, 'crypto', cryptoDescriptor);
  else delete globalThis.crypto;
}
