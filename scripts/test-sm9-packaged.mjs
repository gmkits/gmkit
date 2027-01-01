#!/usr/bin/env node
import { execFileSync, spawnSync } from 'node:child_process'
import { access, readdir } from 'node:fs/promises'
import { delimiter, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { checkJavaOnly } from './audit-maven-release.mjs'
import { bc, root } from './sm9-runtime.mjs'

const { values } = parseArgs({ options: {
  dir: { type: 'string', default: 'aggregate' },
  'java-only': { type: 'boolean', default: false },
} })
const dir = resolve(values.dir)
const jars = (await readdir(dir)).filter(name => /^gmkit-sm9-[0-9].*\.jar$/u.test(name) && !/-(?:sources|javadoc)\.jar$/u.test(name))
if (jars.length !== 1) throw new Error('Expected one SM9 candidate JAR in ' + dir)
const classes = join(root, 'packages/java/gmkit-sm9/target/test-classes')
const candidate = join(dir, jars[0])
const classpath = [candidate, classes, bc].join(delimiter)
const smoke = 'cn.gmkit.sm9.SM9PackagedRuntimeSmoke'
await access(bc)
await access(join(classes, 'cn/gmkit/sm9/SM9PackagedRuntimeSmoke.class'))
await access(join(classes, 'cn/gmkit/sm9/SM9PublicVectorsTest.class'))

function run(args, main = ['-cp', classpath, smoke]) {
  const result = spawnSync('java', [...args, ...main], {
    encoding: 'utf8', maxBuffer: 8 * 1024 * 1024,
  })
  if (result.error) throw result.error
  process.stdout.write(result.stdout)
  process.stderr.write(result.stderr)
  if (result.status !== 0 || /WARNING:|restricted method|illegal native access/iu.test(result.stderr)) {
    throw new Error('Packaged runtime smoke failed: ' + args.join(' '))
  }
}
if (values['java-only']) {
  // Use JDK 8-compatible jar options. Standard candidates must work without any JVM flags.
  const entries = execFileSync('jar', ['tf', candidate], { encoding: 'utf8' }).split(/\r?\n/u)
  checkJavaOnly(entries, jars[0])
  const consumer = 'cn.gmkit.sm9.consumer.SM9ConsumerSmoke'
  run([], ['-cp', [candidate, classes].join(delimiter), consumer, 'missing'])
  if (process.env.SM9_OLD_BC_JAR) {
    await access(process.env.SM9_OLD_BC_JAR)
    run([], ['-cp', [candidate, classes, process.env.SM9_OLD_BC_JAR].join(delimiter), consumer, 'missing'])
  }
  const version = spawnSync('java', ['-version'], { encoding: 'utf8' })
  if (version.status !== 0) throw new Error('Cannot identify Java runtime')
  if (/version "1\.8\./u.test(version.stderr + version.stdout)) {
    run([], ['-cp', classpath, consumer, 'classpath'])
  } else {
    // Only the consumer is on the classpath. BC must resolve through the module descriptor.
    run(['--module-path', [candidate, bc].join(delimiter), '--add-modules', 'cn.gmkit.sm9'],
      ['-cp', classes, consumer, 'module-path'])
  }
} else {
  for (const backend of ['JNI', 'FFM']) {
    run(['--enable-native-access=ALL-UNNAMED', '-Dgmkit.sm9.backend=' + backend.toLowerCase(),
      '-Dgmkit.sm9.requireNative=true', '-Dgmkit.sm9.requireAbiv2=true', '-Dgmkit.sm9.expectBackend=' + backend])
  }
}
// Check automatic selection with no native access on the standard JAR and the optional JDK 25 bundle.
run(['-Dgmkit.sm9.expectBackend=Pure-Java', '-Dgmkit.sm9.expectVersion=BC'])
