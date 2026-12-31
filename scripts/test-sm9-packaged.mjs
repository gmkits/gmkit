#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import { access, readdir } from 'node:fs/promises'
import { delimiter, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { root } from './sm9-runtime.mjs'

const { values } = parseArgs({ options: { dir: { type: 'string', default: 'aggregate' } } })
const dir = resolve(values.dir)
const jars = (await readdir(dir)).filter(name => /^gmkit-sm9-[0-9].*\.jar$/u.test(name) && !/-(?:sources|javadoc)\.jar$/u.test(name))
if (jars.length !== 1) throw new Error('Expected one SM9 candidate JAR in ' + dir)
const classes = join(root, 'packages/java/gmkit-sm9/target/test-classes')
const classpath = join(dir, jars[0]) + delimiter + classes
const smoke = 'cn.gmkit.sm9.SM9PackagedRuntimeSmoke'
await access(join(classes, 'cn/gmkit/sm9/SM9PackagedRuntimeSmoke.class'))
await access(join(classes, 'cn/gmkit/sm9/SM9PublicVectorsTest.class'))

function run(args) {
  const result = spawnSync('java', [...args, '-cp', classpath, smoke], {
    encoding: 'utf8', maxBuffer: 8 * 1024 * 1024,
  })
  if (result.error) throw result.error
  process.stdout.write(result.stdout)
  process.stderr.write(result.stderr)
  if (result.status !== 0 || /WARNING:|restricted method|illegal native access/iu.test(result.stderr)) {
    throw new Error('Packaged runtime smoke failed: ' + args.join(' '))
  }
}
run(['--enable-native-access=ALL-UNNAMED', '-Dgmkit.sm9.backend=jni',
  '-Dgmkit.sm9.requireNative=true', '-Dgmkit.sm9.requireAbiv2=true', '-Dgmkit.sm9.expectBackend=JNI'])
run(['--enable-native-access=ALL-UNNAMED', '-Dgmkit.sm9.backend=ffm',
  '-Dgmkit.sm9.requireNative=true', '-Dgmkit.sm9.requireAbiv2=true', '-Dgmkit.sm9.expectBackend=FFM'])
// Preserve the zero-warning auto-selection check with no native access.
run(['-Dgmkit.sm9.expectBackend=Pure-Java'])
