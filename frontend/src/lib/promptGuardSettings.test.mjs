import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { optionalOverrideValue, readOptionalPositiveInteger } from './promptGuardSettings.ts'
import { patchAdvancedConfigDocument } from '../types.ts'

test('optional overrides are read strictly and cleared with null', () => {
  assert.equal(readOptionalPositiveInteger(120), 120)
  for (const value of [0, -1, 1.5, '120', null, undefined, Number.NaN]) {
    assert.equal(readOptionalPositiveInteger(value), undefined)
  }
  assert.equal(optionalOverrideValue(undefined), null)
  assert.equal(optionalOverrideValue(2), 2)
  assert.equal(optionalOverrideValue(false), false)
})

test('clearing a session override preserves dormant settings and sends null', () => {
  const guard = { mode: 'inherit', layers: { system: { mode: 'enforce', threshold: 150, strict_only: false, future: 1 } } }
  const raw = JSON.stringify({ guard, enforcement: { conversation_lock_ttl_hours: 168, conversation_lock_ttl_minutes: 30 } })
  const result = patchAdvancedConfigDocument(raw, [
    { path: ['enforcement', 'conversation_lock_ttl_minutes'], value: optionalOverrideValue(undefined) },
  ])
  assert.equal(result.ok, true)
  const saved = JSON.parse(result.serialized)
  assert.deepEqual(saved.guard, guard)
  assert.equal(saved.enforcement.conversation_lock_ttl_minutes, null)
  assert.equal(saved.enforcement.conversation_lock_ttl_hours, 168)
})

test('conversation lock controls do not seed optional defaults', () => {
  const source = readFileSync(new URL('../pages/PromptFilter.tsx', import.meta.url), 'utf8')
  const start = source.indexOf('  enforcement: {', source.indexOf('const defaultAdvancedProtection'))
  const defaults = source.slice(start, source.indexOf('\n', start))
  assert.notEqual(start, -1)
  for (const field of ['conversation_lock_trigger_count', 'conversation_lock_window_minutes', 'conversation_lock_ttl_minutes']) {
    assert.ok(source.includes(`updateEnforcementOverride('${field}'`))
    assert.equal(defaults.includes(field), false, `enforcement defaults must not seed ${field}`)
  }
  assert.doesNotMatch(source, /resolvePromptGuardEffectiveState|updateGuardLayer|cyber_only_enforcement/)
})

test('prompt filter page labels are present without locale fallback', () => {
  const source = readFileSync(new URL('../pages/PromptFilter.tsx', import.meta.url), 'utf8')
  const keys = new Set(Array.from(source.matchAll(/'promptFilter\.([\w.]+)'/g), match => match[1]))
  for (const name of ['zh', 'en', 'zh-TW']) {
    const { promptFilter } = JSON.parse(readFileSync(new URL(`../locales/${name}.json`, import.meta.url), 'utf8'))
    for (const key of keys) {
      const label = key.split('.').reduce((section, part) => section?.[part], promptFilter)
      assert.ok(typeof label === 'string' && label.trim(), `${name}: promptFilter.${key}`)
    }
  }
})

test('session copy exists in every locale', () => {
  for (const name of ['zh', 'en', 'zh-TW']) {
    const { promptFilter } = JSON.parse(readFileSync(new URL(`../locales/${name}.json`, import.meta.url), 'utf8'))
    for (const key of ['conversationLockTriggerCount', 'conversationLockWindowMinutes', 'conversationLockTTLMinutes', 'sessionOnlyEnforcement']) {
      assert.equal(typeof promptFilter[key], 'string', `${name}: promptFilter.${key}`)
      assert.equal(typeof promptFilter.help[key], 'string', `${name}: promptFilter.help.${key}`)
    }
    assert.equal(typeof promptFilter.conversationLockOptionalHint, 'string')
  }
})
