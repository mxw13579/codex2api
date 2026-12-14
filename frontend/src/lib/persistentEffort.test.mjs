import assert from 'node:assert/strict'
import test from 'node:test'
import { persistentPayloadOption, supportsPersistentEffort } from './persistentEffort.ts'

const astra = 'gpt-6.3-astra'

test('only the exact Astra 6.3 base model supports persistent', () => {
  assert.equal(supportsPersistentEffort(' GPT-6.3-ASTRA '), true)
  for (const model of ['', '*', 'gpt-6.3-*', 'gpt-6.2-astra', 'gpt-6.3-sol', `${astra}(high)`, `${astra}-mini`]) {
    assert.equal(supportsPersistentEffort(model), false, model)
  }
})

test('persistent maps to disabled only for a single explicit Astra 6.3 target', () => {
  assert.deepEqual(persistentPayloadOption([astra]), { label: 'persistent', value: 'disabled' })
  for (const models of [[], ['*'], ['gpt-6.3-*'], ['gpt-5.5'], [astra, '*'], [astra, 'gpt-5.5']]) {
    assert.equal(persistentPayloadOption(models), undefined)
  }
})
