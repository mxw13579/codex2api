import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readFileSync } from 'node:fs'
import { executionBody, modes, parseExecution } from './guardV2Execution.ts'

const inactive = { enabled: true, active: false, revision: 0, rules: 'off', l1a: false, l1b: 'third_party', degraded: 0 }
const live = { ...inactive, active: true, revision: 2, rules: 'required', degraded: 42 }
const activate = { action: 'activate', revision: 2, rules: 'required', l1a: false, l1b: 'third_party' }
const deactivate = { action: 'deactivate' }

test('strict execution status and write acknowledgements', () => {
  for (const state of [inactive, live, { ...inactive, enabled: false }]) assert.deepEqual(parseExecution(state), state)
  const { degraded, ...missingCount } = live
  for (const bad of [null, {}, [], missingCount, { ...inactive, revision: 1 }, { ...inactive, rules: 'observe' },
    ...[null, -1, 1.5, false, '1', 2 ** 53, NaN].map(degraded => ({ ...live, degraded })),
    ...[{ enabled: false }, { enabled: 'true' }, { active: 1 }, { rules: 'skip' }, { l1a: true },
      { l1b: 'local' }, { revision: 0 }, { revision: 2.5 }, { revision: 2147483648 }, { extra: true }]
      .map(change => ({ ...live, ...change }))]) assert.equal(parseExecution(bad), null)
  assert.deepEqual(parseExecution(live, activate), live)
  assert.deepEqual(parseExecution({ ...inactive, degraded }, deactivate), { ...inactive, degraded })
  assert.equal(parseExecution(live, deactivate), null)
  assert.equal(parseExecution(inactive, activate), null)
  assert.equal(parseExecution({ ...live, rules: 'off' }, activate), null)
  assert.equal(parseExecution({ ...live, revision: 3 }, activate), null)
})

test('only fixed execution fields reach the wire', () => {
  assert.deepEqual(modes, ['off', 'observe', 'required'])
  for (const action of [deactivate, ...modes.map(rules => ({ ...activate, rules }))]) {
    assert.deepEqual(JSON.parse(executionBody({ ...action, url: 'fixture', key: 'fixture', text: 'fixture', degraded: 5 })), action)
  }
  for (const change of [{ action: 'rollback' }, { action: 'other' }, { revision: '2' }, { rules: 'skip' }, { l1a: true }, { l1b: 'local' }]) {
    assert.throws(() => executionBody({ ...activate, ...change }))
  }
})

test('execution labels, sharing notice and degradation policy in all three locales', () => {
  const locales = ['zh', 'zh-TW', 'en'].map(lang => JSON.parse(readFileSync(new URL(`../locales/${lang}.json`, import.meta.url))).promptFilter.guardV2Execution)
  for (const labels of locales) {
    assert.deepEqual(Object.keys(labels).sort(), Object.keys(locales[0]).sort())
    assert.match(labels.warning, /OpenAI/)
    assert.match(labels.failurePolicy, /不计通过|不計通過|not passed/)
    assert.ok(labels.deactivate && labels.degraded && labels.inactive && labels.filterOff)
    assert.ok(!('legacy' in labels) && !('rollback' in labels))
    assert.ok(Object.values(labels).every(value => value.trim()))
  }
})
