import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import Ajv from 'ajv/dist/2020.js'

const read = file => readFileSync(new URL('../vectors/' + file, import.meta.url), 'utf8')
const validate = new Ajv().compile(JSON.parse(read('sm9.schema.json')))
export const digest = bytes => createHash('sha256').update(bytes).digest('hex')
const payload = input => digest(JSON.stringify(input))

export function manifest(cases) {
  assert(validate(cases), JSON.stringify(validate.errors))
  const ids = new Set()
  const rows = []
  for (const item of cases) {
    const { id, source, sourceCategory, suite, targets, input, expect } = item
    assert(!ids.has(id), 'duplicate SM9 ID ' + id)
    ids.add(id)
    if (sourceCategory !== 'project-fixture') {
      assert.match(source, /^(GB|GM)\/T [\d.]+-\d{4} [A-Z]\.\d+ p\.\d+/)
    }
    for (const target of targets) rows.push([target, suite, id, payload(input), expect].join(' '))
  }
  return rows.sort()
}

export function registry() {
  const cases = JSON.parse(read('sm9.json'))
  assert.deepEqual(manifest(cases), read('sm9.expected').trim().split(/\r?\n/))
  return cases
}

// Each runner must submit its actual inputs and result after the operation completes.
export function audit(cases, target, results) {
  const required = manifest(cases).filter(row => row.startsWith(target + ' '))
  assert(required.length, 'unregistered target ' + target)
  const actual = results.map(({ suite, id, input, outcome }) =>
    [target, suite, id, payload(input), outcome].join(' '))
  assert.deepEqual(actual.sort(), required, 'SM9 results differ for ' + target)
  console.log(target, actual.length, 'checked')
}
