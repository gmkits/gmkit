#!/usr/bin/env node
import { execFileSync, spawnSync } from 'node:child_process'
import { access, mkdir, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { javaModules } from './audit-maven-release.mjs'
import { bc } from './sm9-runtime.mjs'

const { values } = parseArgs({ options: { dir: { type: 'string' }, version: { type: 'string' } } })
if (!values.dir || !values.version) throw new Error('Expected --dir and --version')
const jars = javaModules.map(name => resolve(values.dir, name + '-' + values.version + '.jar'))
for (const jar of [...jars, bc]) await access(jar)
const dependencies = [...jars, bc].join(delimiter)
const sources = join(import.meta.dirname, 'java-consumer')
const consumer = join(sources, 'MessageConsumer.java')
const main = 'gmkit.consumer.MessageConsumer'
const runtime = spawnSync('java', ['-version'], { encoding: 'utf8' })
if (runtime.status !== 0) throw new Error('Cannot identify Java runtime')
const java8 = /version "1\.8\./u.test(runtime.stderr + runtime.stdout)

// Do not put a Maven build directory or the project test classes on either path.
const work = await mkdtemp(join(tmpdir(), 'gmkit-java-consumer-'))
try {
  const options = { cwd: work, stdio: 'inherit' }
  const compile = ['-proc:none', '-encoding', 'UTF-8']
  const classes = join(work, 'classes')
  // JDK 8 javac requires its destination directory to exist.
  await mkdir(classes)
  execFileSync('javac', [...compile, '-cp', dependencies, '-d', classes, consumer], options)
  execFileSync('java', ['-cp', [classes, dependencies].join(delimiter), main], options)
  console.log('Java candidate classpath smoke passed')
  if (!java8) {
    const modules = join(work, 'modules')
    execFileSync('javac', [...compile, '--module-path', dependencies, '-d', modules,
      join(sources, 'module-info.java'), consumer], options)
    execFileSync('java', ['--module-path', [modules, dependencies].join(delimiter),
      '--module', 'gmkit.consumer/' + main], options)
    console.log('Java candidate JPMS smoke passed')
  }
} finally {
  await rm(work, { recursive: true, force: true })
}
