import { test } from 'node:test'
import assert from 'node:assert/strict'
import { audit, manifest, registry } from './sm9-vectors.mjs'

const target = 'M2/pure/ibe'
const item = { id: 'xor-1', sourceCategory: 'project-fixture', source: 'boundary',
  suite: 'public-vector', targets: [target], input: { bytes: 1 }, expect: 'pass' }
const result = { ...item, outcome: 'pass' }

test('schema, provenance and unique IDs', () => {
  assert.throws(() => manifest([]))
  assert.throws(() => manifest([item, item]))
  for (const patch of [{ targets: [target, target] }, { sourceCategory: 'standard-vector' },
    { suite: 'unknown' }, { targets: [] }, { input: {} }]) {
    assert.throws(() => manifest([{ ...item, ...patch }]))
  }
})

test('require each applicable result once, with the original payload and outcome', () => {
  const check = rows => audit([item], target, rows)
  check([result])
  for (const rows of [[], [result, result], [{ ...result, outcome: 'reject' }],
    [{ ...result, id: 'wrong' }], [{ ...result, input: { bytes: 2 } }]]) {
    assert.throws(() => check(rows))
  }
  assert.throws(() => audit([item], 'M3/jni/ibe', [result]))
  assert.throws(() => audit([{ ...item, expect: 'reject' }], target, [result]))
})

if (process.argv.includes('--registered')) test('pinned SM9 cases', registry)
