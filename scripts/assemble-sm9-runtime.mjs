#!/usr/bin/env node
import { lstat, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { dirname, join, parse, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { checkMachine, nativePath, platformFiles, platforms, properties, sha256, verifyBundle } from './sm9-runtime.mjs'

async function readPlatform(input, platform) {
  const file = platformFiles[platform]
  // download-artifact preserves artifact names. Also accept local build trees.
  for (const dir of [join(input, 'sm9-native-' + platform), join(input, platform, 'runtime'), join(input, platform)]) {
    const src = join(dir, file)
    if (!(await lstat(src).catch(() => null))?.isFile()) continue
    const files = await readdir(dir)
    if (files.length !== 1) throw new Error('Expected only ' + file + ' in ' + dir)
    const data = await readFile(src)
    checkMachine(platform, data)
    return data
  }
  throw new Error('Missing native library: ' + platform + '/' + file)
}

export async function assemble(input, output, commit, targets = platforms) {
  if (!targets.length || targets.some(target => !platforms.includes(target))) throw new Error('Unknown SM9 platform')
  if (output === parse(output).root || output === resolve('.') || input === output) {
    throw new Error('Unsafe output directory: ' + output)
  }
  const props = await properties(commit, targets)
  // Check every source before changing an existing output tree.
  const binaries = new Map()
  for (const platform of targets) binaries.set(nativePath(platform), await readPlatform(input, platform))
  const metadata = join(output, 'META-INF/gmkit')
  await rm(join(output, 'native'), { recursive: true, force: true })
  await rm(metadata, { recursive: true, force: true })
  const hashes = []
  for (const [path, data] of binaries) {
    const target = join(output, path)
    await mkdir(dirname(target), { recursive: true })
    await writeFile(target, data)
    hashes.push(sha256(data) + '  ' + path)
  }
  await mkdir(metadata, { recursive: true })
  await writeFile(join(metadata, 'sm9-native.properties'), props)
  await writeFile(join(metadata, 'sm9-native.sha256'), hashes.sort().join('\n') + '\n')
  await verifyBundle(output, commit, targets)
  console.log('SM9 runtime bundle assembled: ' + output)
}

if (resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({ options: {
    input: { type: 'string' }, output: { type: 'string' }, 'source-commit': { type: 'string' },
  } })
  if (!values.input || !values.output || !values['source-commit']) {
    throw new Error('Required: --input DIR --output DIR --source-commit SHA')
  }
  await assemble(resolve(values.input), resolve(values.output), values['source-commit'])
}
