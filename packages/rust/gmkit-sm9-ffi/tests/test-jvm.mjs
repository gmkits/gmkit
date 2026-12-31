#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const crate = resolve(here, '..');
const target = resolve(crate, '../target/ffi-test');
const library = { linux: 'libgmkitsm9.so', darwin: 'libgmkitsm9.dylib', win32: 'gmkitsm9.dll' }[process.platform];
if (!library) throw new Error('Unsupported native test platform');

// The deliberate panic symbol must never be present in a packaged release.
execFileSync('cargo', [
  'build', '--locked', '-p', 'gmkit-sm9-ffi', '--features', 'panic-test', '--target-dir', target,
], { cwd: crate, stdio: 'inherit' });
execFileSync('java', [
  '--enable-native-access=ALL-UNNAMED', '-Xcheck:jni', join(here, 'cn/gmkit/sm9/SM9FfiTest.java'), join(target, 'debug', library),
], { stdio: 'inherit' });
