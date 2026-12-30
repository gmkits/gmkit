#!/usr/bin/env node

import assert from 'node:assert/strict';
import test from 'node:test';
import { verifyLinuxElfText } from './verify-sm9-linux-abi.mjs';

const VALID_GMSSL_DYNAMIC = `
Dynamic section at offset 0x9ef00 contains 25 entries:
  Tag        Type                         Name/Value
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
 0x000000000000000e (SONAME)             Library soname: [libgmssl.so.3]
`;

const VALID_BRIDGE_DYNAMIC = `
Dynamic section at offset 0x5d80 contains 26 entries:
  Tag        Type                         Name/Value
 0x0000000000000001 (NEEDED)             Shared library: [libgmssl.so.3]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
`;

const VALID_VERSION_INFO = `
Version needs section '.gnu.version_r' contains 1 entries:
  0x0000: Version: 1  File: libc.so.6  Cnt: 4
  0x0010:   Name: GLIBC_2.38  Flags: none  Version: 5
  0x0020:   Name: GLIBC_2.17  Flags: none  Version: 4
  0x0030:   Name: GLIBC_2.14  Flags: none  Version: 3
  0x0040:   Name: GLIBC_2.2.5  Flags: none  Version: 2
`;

test('接受符合 GLIBC <= 2.39 且动态依赖在白名单内的 libgmssl.so.3 与 libgmkitsm9.so', () => {
  const gmssl = verifyLinuxElfText({
    fileName: 'libgmssl.so.3',
    dynamicText: VALID_GMSSL_DYNAMIC,
    versionText: VALID_VERSION_INFO,
    maxGlibc: '2.39',
  });
  assert.equal(gmssl.maxObservedGlibc, '2.38');
  assert.deepEqual(gmssl.needed, ['libc.so.6']);

  const bridge = verifyLinuxElfText({
    fileName: 'libgmkitsm9.so',
    dynamicText: VALID_BRIDGE_DYNAMIC,
    versionText: `${VALID_VERSION_INFO}\n  0x0050:   Name: GLIBC_2.39  Flags: none  Version: 6\n`,
    maxGlibc: '2.39',
  });
  assert.equal(bridge.maxObservedGlibc, '2.39');
  assert.deepEqual(bridge.needed, ['libc.so.6', 'libgmssl.so.3']);
});

test('拒绝超出声明基线的 GLIBC_2.40 / Ubuntu 26 漂移符号', () => {
  assert.throws(
    () => verifyLinuxElfText({
      fileName: 'libgmssl.so.3',
      dynamicText: VALID_GMSSL_DYNAMIC,
      versionText: `${VALID_VERSION_INFO}\n  0x0050:   Name: GLIBC_2.41  Flags: none  Version: 7\n`,
      maxGlibc: '2.39',
    }),
    /依赖高于基线 GLIBC_2\.39 的符号版本：GLIBC_2\.41/,
  );
});

test('拒绝白名单外的宿主动态库泄漏或缺失 GLIBC 版本表', () => {
  assert.throws(
    () => verifyLinuxElfText({
      fileName: 'libgmssl.so.3',
      dynamicText: `${VALID_GMSSL_DYNAMIC}\n 0x0000000000000001 (NEEDED)             Shared library: [libcrypto.so.3]\n`,
      versionText: VALID_VERSION_INFO,
      maxGlibc: '2.39',
    }),
    /超出基线白名单的动态库依赖：libcrypto\.so\.3/,
  );

  assert.throws(
    () => verifyLinuxElfText({
      fileName: 'libgmkitsm9.so',
      dynamicText: VALID_GMSSL_DYNAMIC,
      versionText: VALID_VERSION_INFO,
      maxGlibc: '2.39',
    }),
    /必须显式依赖 libgmssl\.so\.3/,
  );

  assert.throws(
    () => verifyLinuxElfText({
      fileName: 'libgmssl.so.3',
      dynamicText: VALID_GMSSL_DYNAMIC,
      versionText: 'No version information found in this file.',
      maxGlibc: '2.39',
    }),
    /未解析出任何 GLIBC 符号版本/,
  );
});
