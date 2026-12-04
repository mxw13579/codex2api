import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

import { patchAdvancedConfigDocument } from '../types.ts'
import {
  normalizePromptFilterOuterMode,
  normalizePromptGuardGlobalMode,
  optionalOverrideValue,
  promptGuardLayerAcceptsEnforcementOverrides,
  promptGuardLayerIsEnforceableAuxiliary,
  readOptionalPositiveInteger,
  readPromptGuardStrictOnly,
  resolvePromptGuardEffectiveState,
  strictOnlySettingValue,
} from './promptGuardSettings.ts'

test('effective guard mode follows the backend resolution rules', () => {
  const cases = [
    // [outer, guard.mode, effectiveMode, actionLevel, mismatch, stricter]
    ['monitor', 'inherit', 'shadow', 'shadow', false, false],
    ['warn', 'inherit', 'warn', 'warn', false, false],
    ['block', 'inherit', 'enforce', 'enforce', false, false],
    ['monitor', 'enforce', 'enforce', 'enforce', true, true],
    ['monitor', 'warn', 'warn', 'warn', true, true],
    ['warn', 'enforce', 'enforce', 'enforce', true, true],
    ['block', 'shadow', 'shadow', 'shadow', true, false],
    ['block', 'warn', 'warn', 'warn', true, false],
    ['warn', 'shadow', 'shadow', 'shadow', true, false],
    ['monitor', 'shadow', 'shadow', 'shadow', false, false],
    ['block', 'enforce', 'enforce', 'enforce', false, false],
    // guard.mode=off hands requests to the legacy filter, which follows the outer mode.
    ['monitor', 'off', 'off', 'shadow', false, false],
    ['block', 'off', 'off', 'enforce', false, false],
  ]
  for (const [outer, guard, effectiveMode, actionLevel, mismatch, stricter] of cases) {
    const state = resolvePromptGuardEffectiveState({ enabled: true, outerMode: outer, guardMode: guard })
    const label = `${outer}/${guard}`
    assert.equal(state.effectiveMode, effectiveMode, label)
    assert.equal(state.actionLevel, actionLevel, label)
    assert.equal(state.mismatch, mismatch, label)
    assert.equal(state.stricterThanOuter, stricter, label)
  }
})

test('disabled filter never reports a mismatch', () => {
  const state = resolvePromptGuardEffectiveState({ enabled: false, outerMode: 'monitor', guardMode: 'enforce' })
  assert.equal(state.effectiveMode, 'off')
  assert.equal(state.mismatch, false)
  assert.equal(state.stricterThanOuter, false)
})

test('mode normalization matches backend fallbacks', () => {
  assert.equal(normalizePromptFilterOuterMode(' BLOCK '), 'block')
  assert.equal(normalizePromptFilterOuterMode('Warn'), 'warn')
  assert.equal(normalizePromptFilterOuterMode(''), 'monitor')
  assert.equal(normalizePromptFilterOuterMode('future'), 'monitor')
  assert.equal(normalizePromptGuardGlobalMode(' Enforce '), 'enforce')
  assert.equal(normalizePromptGuardGlobalMode(undefined), 'inherit')
  assert.equal(normalizePromptGuardGlobalMode('future_mode'), 'inherit')
  const unknownGuard = resolvePromptGuardEffectiveState({ enabled: true, outerMode: 'monitor', guardMode: 'future_mode' })
  assert.equal(unknownGuard.mismatch, false)
})

test('optional overrides are read strictly and cleared with null', () => {
  assert.equal(readOptionalPositiveInteger(120), 120)
  for (const value of [0, -1, 1.5, '120', null, undefined, Number.NaN]) {
    assert.equal(readOptionalPositiveInteger(value), undefined)
  }
  assert.equal(readPromptGuardStrictOnly(true), 'true')
  assert.equal(readPromptGuardStrictOnly(false), 'false')
  assert.equal(readPromptGuardStrictOnly(undefined), 'default')
  assert.equal(readPromptGuardStrictOnly(null), 'default')
  assert.equal(strictOnlySettingValue('true'), true)
  assert.equal(strictOnlySettingValue('false'), false)
  assert.equal(strictOnlySettingValue('default'), undefined)
  assert.equal(optionalOverrideValue(undefined), null)
  assert.equal(optionalOverrideValue(2), 2)
  assert.equal(optionalOverrideValue(false), false)
})

test('clearing an override sends null so the merged document drops the key', () => {
  const raw = JSON.stringify({
    guard: { mode: 'inherit', layers: { system: { mode: 'enforce', threshold: 150, strict_only: false, future: 1 } } },
    enforcement: { conversation_lock_ttl_hours: 168, conversation_lock_ttl_minutes: 30 },
  })
  const result = patchAdvancedConfigDocument(raw, [
    { path: ['guard', 'layers', 'system', 'threshold'], value: optionalOverrideValue(undefined) },
    { path: ['guard', 'layers', 'system', 'strict_only'], value: optionalOverrideValue(strictOnlySettingValue('default')) },
    { path: ['enforcement', 'conversation_lock_ttl_minutes'], value: optionalOverrideValue(undefined) },
  ])
  assert.equal(result.ok, true)
  const saved = JSON.parse(result.serialized)
  assert.equal(saved.guard.layers.system.threshold, null)
  assert.equal(saved.guard.layers.system.strict_only, null)
  assert.equal(saved.guard.layers.system.mode, 'enforce')
  assert.equal(saved.guard.layers.system.future, 1)
  assert.equal(saved.enforcement.conversation_lock_ttl_minutes, null)
  assert.equal(saved.enforcement.conversation_lock_ttl_hours, 168)
})

test('enforceable layers and override inputs match the backend', () => {
  // security/promptfilter/profile.go guardAuxiliaryOriginEnforceable
  for (const layer of ['tool_arguments', 'tool_output', 'system', 'developer', 'instructions']) {
    assert.equal(promptGuardLayerIsEnforceableAuxiliary(layer), true, layer)
    assert.equal(promptGuardLayerAcceptsEnforcementOverrides(layer), true, layer)
  }
  assert.equal(promptGuardLayerIsEnforceableAuxiliary('current_user'), false)
  assert.equal(promptGuardLayerAcceptsEnforcementOverrides('current_user'), true)
  // Audit-only layers never warn or block: no warn/enforce option, no threshold
  // or strict_only input.
  for (const layer of ['history', 'attachment_refs', 'session_context', 'attachment_content']) {
    assert.equal(promptGuardLayerIsEnforceableAuxiliary(layer), false, layer)
    assert.equal(promptGuardLayerAcceptsEnforcementOverrides(layer), false, layer)
  }
})

test('Prompt Filter editor exposes v2 guard and conversation lock controls without default writes', () => {
  const source = readFileSync(new URL('../pages/PromptFilter.tsx', import.meta.url), 'utf8')
  for (const fragment of [
    "['guard', 'cyber_only_enforcement']",
    "'threshold'",
    "'strict_only'",
    "'conversation_lock_trigger_count'",
    "'conversation_lock_window_minutes'",
    "'conversation_lock_ttl_minutes'",
    'resolvePromptGuardEffectiveState',
    "path: ['guard', 'mode'], value: 'shadow'",
  ]) {
    assert.equal(source.includes(fragment), true, `missing v2 control: ${fragment}`)
  }
  // New optional fields are never seeded into the editor defaults, so an
  // untouched form cannot write 0/false over the backend defaults.
  const guardDefaultsStart = source.indexOf('const defaultPromptGuard')
  const guardDefaults = source.slice(guardDefaultsStart, source.indexOf('\n}\n', guardDefaultsStart))
  const enforcementDefaultsStart = source.indexOf('  enforcement: {', source.indexOf('const defaultAdvancedProtection'))
  const enforcementDefaults = source.slice(enforcementDefaultsStart, source.indexOf('\n', enforcementDefaultsStart))
  assert.notEqual(guardDefaultsStart, -1)
  assert.notEqual(enforcementDefaultsStart, -1)
  for (const field of ['cyber_only_enforcement', 'threshold', 'strict_only']) {
    assert.equal(guardDefaults.includes(field), false, `guard defaults must not seed ${field}`)
  }
  for (const field of ['conversation_lock_trigger_count', 'conversation_lock_window_minutes', 'conversation_lock_ttl_minutes']) {
    assert.equal(enforcementDefaults.includes(field), false, `enforcement defaults must not seed ${field}`)
  }
})

test('v2 guard copy exists in every locale', () => {
  for (const name of ['zh', 'en', 'zh-TW']) {
    const locale = JSON.parse(readFileSync(new URL(`../locales/${name}.json`, import.meta.url), 'utf8'))
    const guard = locale.promptFilter.guard
    for (const key of ['cyberOnlyEnforcement', 'cyberOnlyEnforcementHint', 'layerThreshold', 'layerThresholdHint', 'layerStrictOnly', 'layerStrictOnlyHint', 'auxiliaryEnforceHint', 'auditOnlyLayerHint']) {
      assert.equal(typeof guard[key], 'string', `${name}: promptFilter.guard.${key}`)
    }
    for (const option of ['default', 'true', 'false']) {
      assert.equal(typeof guard.strictOnlyOptions[option], 'string', `${name}: strictOnlyOptions.${option}`)
    }
    for (const key of ['enforceTitle', 'warnTitle', 'enforceDescription', 'warnDescription', 'relaxedTitle', 'relaxedDescription', 'switchToShadow', 'switchConfirmTitle', 'switchConfirmDescription', 'switchConfirm']) {
      assert.equal(typeof guard.effectiveBanner[key], 'string', `${name}: effectiveBanner.${key}`)
    }
    for (const key of ['conversationLockTriggerCount', 'conversationLockWindowMinutes', 'conversationLockTTLMinutes', 'conversationLockOptionalHint']) {
      assert.equal(typeof locale.promptFilter[key], 'string', `${name}: promptFilter.${key}`)
    }
    for (const key of ['conversationLockTriggerCount', 'conversationLockWindowMinutes', 'conversationLockTTLMinutes']) {
      assert.equal(typeof locale.promptFilter.help[key], 'string', `${name}: promptFilter.help.${key}`)
    }
  }
})
