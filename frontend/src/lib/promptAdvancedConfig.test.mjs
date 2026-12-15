import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { keywordDraft, keywordPatch, keywordCounts, keywordOutcome, keywordLines, keywordTestPayload } from './keywordPreblock.ts'
import { parseLocalTemplateStatus } from './localTemplateStatus.ts'
import { normalizePromptFilterForm, promptFilterSavePayload } from './promptGuardSettings.ts'

import {
  parseAdvancedConfigDocument,
  patchAdvancedConfigDocument,
  readAdvancedConfigPath,
} from '../types.ts'

test('keyword edits preserve independent settings, future fields and disabled lists', () => {
  const other = { template_block_enabled: true, sidecar: { mode: 'warn' }, review_adapter: { future: true }, guard: { mode: 'shadow' }, extra: 7 }
  const group = { id: 'poster', all: ['blue', 'green'], future: 5 }
  const raw = JSON.stringify({ ...other, keyword_preblock: { mode: 'block', phrases: ['poster'], groups: [group], extra: 4 } })
  const disabled = patchAdvancedConfigDocument(raw, [keywordPatch('mode', 'off')])
  assert.deepEqual(disabled.value, { ...other, keyword_preblock: { mode: 'off', phrases: ['poster'], groups: [group], extra: 4 } })
  const draft = keywordDraft(disabled.value.keyword_preblock)
  const edited = patchAdvancedConfigDocument(disabled.serialized, [keywordPatch('groups', [{ ...draft.groups[0], id: 'print' }]), keywordPatch('phrases', keywordLines(''))])
  assert.deepEqual(edited.value.keyword_preblock.groups, [{ ...group, id: 'print' }])
  const cleared = patchAdvancedConfigDocument(edited.serialized, [keywordPatch('groups', []), keywordPatch('mode', 'shadow')])
  assert.deepEqual(cleared.value, { ...other, keyword_preblock: { mode: 'shadow', phrases: [], groups: [], extra: 4 } })
})

test('keyword drafts start empty, preserve editing lines and count normalized distinct entries per list', () => {
  assert.deepEqual(keywordDraft(undefined), { mode: 'off', phrases: [], groups: [] })
  const phrases = keywordLines('Blue   print\nblue\tPRINT\n```\n海报\n')
  assert.equal(phrases.at(-1), '')
  const draft = keywordDraft({ mode: 'shadow', phrases, groups: [{ id: 'a', all: ['blue', 'BLUE', 'green'] }] })
  assert.deepEqual(keywordCounts(draft), { phrases: 2, groups: 1, members: 2 })
  assert.equal(keywordDraft({ mode: 'future' }).mode, 'future')
  assert.equal(keywordOutcome({ matched: false, mode: 'block' }), 'miss')
  assert.equal(keywordOutcome({ matched: true, mode: 'block', phrase_index: 1 }), 'block')
  assert.equal(keywordOutcome({ matched: true, mode: 'shadow', group_id: 'a' }), 'shadow')
})

test('keyword draft test sends only matcher fields and synthetic input, without changing the document', () => {
  const config = { mode: 'shadow', phrases: [], groups: [{ id: 'print', all: ['blue', 'poster'] }] }
  const draft = keywordDraft({ ...config, extra: true, groups: [{ ...config.groups[0], future: 1 }] })
  assert.deepEqual(keywordTestPayload(draft, 'blue poster'), { keyword_preblock: config, text: 'blue poster' })
  assert.equal(draft.groups[0].future, 1)
})

test('keyword editor translations have the same modes, outcomes and statistics placeholders', () => {
  for (const lang of ['zh', 'zh-TW', 'en']) {
    const strings = JSON.parse(readFileSync(new URL(`../locales/${lang}.json`, import.meta.url))).promptFilter.keywordPreblock
    for (const mode of ['off', 'shadow', 'block']) assert.ok(strings.mode[mode])
    for (const outcome of ['miss', 'shadow', 'block']) assert.ok(strings.result[outcome])
    for (const name of ['checks', 'shadow_hits', 'blocks']) assert.ok(strings.stats.includes(`{{${name}}}`))
    assert.ok(strings.warning.includes('Guard'))
  }
})

test('advanced config parsing keeps invalid input distinct from defaults', () => {
  assert.deepEqual(parseAdvancedConfigDocument('{broken'), {
    ok: false,
    value: null,
    error: 'invalid_json',
  })
  assert.deepEqual(parseAdvancedConfigDocument('[]'), {
    ok: false,
    value: null,
    error: 'root_not_object',
  })

  const failedPatch = patchAdvancedConfigDocument('{broken', [
    { path: ['guard', 'mode'], value: 'enforce' },
  ])
  assert.equal(failedPatch.ok, false)
  assert.equal(failedPatch.serialized, '{broken')
})

test('field-level advanced config patches preserve unknown nested fields and enum values', () => {
  const raw = JSON.stringify({
    future_top_level: { enabled: true, revision: 7 },
    guard: {
      mode: 'future_mode',
      future_guard_option: { sample: 0.25 },
      provider_profiles: {
        openai: 'future_profile',
        future_provider: 'strict-plus',
      },
      layers: {
        current_user: { mode: 'enforce', future_layer_option: 'keep-me' },
        future_layer: { mode: 'observe-plus' },
      },
      performance: {
        shadow_workers: 2,
        future_queue_policy: 'adaptive',
      },
    },
    sidecar: { mode: 'future_sidecar_mode', future_sidecar_option: 9 },
  })

  const result = patchAdvancedConfigDocument(raw, [
    { path: ['guard', 'layers', 'current_user', 'mode'], value: 'warn' },
  ])
  assert.equal(result.ok, true)
  const saved = JSON.parse(result.serialized)
  assert.deepEqual(saved.future_top_level, { enabled: true, revision: 7 })
  assert.equal(saved.guard.mode, 'future_mode')
  assert.deepEqual(saved.guard.future_guard_option, { sample: 0.25 })
  assert.equal(saved.guard.provider_profiles.openai, 'future_profile')
  assert.equal(saved.guard.provider_profiles.future_provider, 'strict-plus')
  assert.equal(saved.guard.layers.current_user.future_layer_option, 'keep-me')
  assert.equal(saved.guard.layers.current_user.mode, 'warn')
  assert.equal(saved.guard.layers.future_layer.mode, 'observe-plus')
  assert.equal(saved.guard.performance.shadow_workers, 2)
  assert.equal(saved.guard.performance.future_queue_policy, 'adaptive')
  assert.equal(saved.sidecar.mode, 'future_sidecar_mode')
  assert.equal(saved.sidecar.future_sidecar_option, 9)
})

test('local template status keeps effective switch, readiness and process counters independent', () => {
  const sidecar = { template_checks: 0, template_blocks: 0, template_groups: 38, template_fingerprints: 55 }
  for (const enabled of [true, false]) {
    for (const healthy of [true, false]) {
      const local = { source: 'local', enabled, healthy, sidecar }
      assert.deepEqual(parseLocalTemplateStatus(local), local)
    }
  }
  const local = { source: 'local', enabled: false, healthy: true, sidecar: { ...sidecar, template_checks: 12, template_blocks: 3 } }
  assert.deepEqual(parseLocalTemplateStatus({ ...local, base_url: 'fixture', sidecar: { ...local.sidecar, detail: 'fixture' } }), local)
  for (const invalid of [null, {}, { enabled: true, healthy: true, base_url: 'fixture', sidecar },
    { ...local, source: 'sidecar' }, { ...local, healthy: 1 }, { ...local, enabled: 'true' }, { ...local, sidecar: null },
    ...Object.keys(sidecar).flatMap(key => [undefined, -1, '0', 1.5, 2 ** 53].map(value => ({ ...local, sidecar: { ...sidecar, [key]: value } }))),
  ]) assert.equal(parseLocalTemplateStatus(invalid), null)
})

test('template panel only requests local status and keeps the optional external connection separate', () => {
  const page = readFileSync(new URL('../pages/PromptFilter.tsx', import.meta.url), 'utf8')
  const consoleSource = readFileSync(new URL('../components/PromptSidecarConsole.tsx', import.meta.url), 'utf8')
  assert.match(page, /advancedDocument\.value\?\.template_block_enabled === true/)
  assert.doesNotMatch(page, /checked=\{templateBlockEnabled\}/)
  assert.match(page, /<PromptSidecarConsole\s+templateBlockEnabled=\{templateBlockEnabled\}/)
  assert.match(page, /onTemplateBlockChange=\{\(value\) => applyAdvancedPatches\(\[\{ path: \['template_block_enabled'\], value \}\]\)\}/)
  assert.match(consoleSource, /checked=\{templateBlockEnabled\}\s+onCheckedChange=\{onTemplateBlockChange\}\s+disabled=\{saving \|\| hasUnsavedError\}/)
  assert.doesNotMatch(consoleSource, /sidecarConfig|clearPromptFilterSidecarCache|normalizeSidecarPolicy|baseURL|guardV2|failurePolicy/)
  assert.match(page, /path: \['sidecar', 'base_url'\]/)
  const api = readFileSync(new URL('../api.ts', import.meta.url), 'utf8')
  assert.match(api, /getLocalTemplateStatus:[^=]*=>\s*request<unknown>\('\/prompt-filter\/sidecar\/status'/)
  assert.deepEqual([...consoleSource.matchAll(/api\.(\w+)\(/g)].map(match => match[1]), ['getLocalTemplateStatus'])
  assert.match(consoleSource, /parseLocalTemplateStatus\(result\)/)
  assert.match(consoleSource, /\[revision, saving\]/)
  assert.match(consoleSource, /status\.enabled \? t\('promptFilter\.sidecarConsole\.enabled'/)
  assert.match(consoleSource, /status\.healthy \? t\('promptFilter\.sidecarConsole\.ready'/)
  for (const field of ['checks', 'blocks', 'groups', 'fingerprints']) {
    assert.ok(consoleSource.includes(`metrics?.template_${field} ?? '-'`))
  }

  for (const name of ['zh', 'zh-TW', 'en']) {
    const { promptFilter } = JSON.parse(readFileSync(new URL(`../locales/${name}.json`, import.meta.url), 'utf8'))
    assert.ok(promptFilter.templateBlockEnabled)
    assert.match(promptFilter.views.sidecar, /本地|本機|Local/)
    assert.match(promptFilter.help.templateBlockEnabled, /不需要 Sidecar|Neither check requires Sidecar/)
    assert.match(promptFilter.guardV2.title, /外审|外審|external review/)
    assert.doesNotMatch(promptFilter.guardV2Execution.degraded, /模板|範本|template/i)
    for (const key of ['enabled', 'disabled', 'ready', 'notReady', 'unavailable', 'templateChecks', 'templateBlocks',
      'templateGroups', 'templateFingerprints', 'counters', 'externalReview', 'address']) {
      assert.ok(promptFilter.sidecarConsole[key]?.trim(), `${name}: ${key}`)
    }
  }
})

test('template blocking round-trips without resubmitting stale Sidecar or keyword settings', () => {
  const original = { sidecar: { enabled: false, base_url: 'invalid-old-address', future_option: 7 },
    keyword_preblock: { mode: 'block', phrases: ['orchid poster demo'] }, guard: { mode: 'shadow' }, future_root: true }
  let raw = JSON.stringify(original)
  for (const enabled of [true, false]) {
    const settings = { prompt_filter_enabled: true, prompt_filter_advanced_config: raw }
    const result = patchAdvancedConfigDocument(raw, [{ path: ['template_block_enabled'], value: enabled }])
    assert.equal(result.ok, true)
    const form = { ...normalizePromptFilterForm(settings), prompt_filter_advanced_config: result.serialized }
    assert.deepEqual(promptFilterSavePayload(form, settings), {
      prompt_filter_advanced_config: JSON.stringify({ template_block_enabled: enabled }),
    })
    raw = result.serialized
    assert.deepEqual(parseAdvancedConfigDocument(raw).value, { ...original, template_block_enabled: enabled })
  }

  const templateOnly = patchAdvancedConfigDocument('{}', [{ path: ['template_block_enabled'], value: true }])
  assert.deepEqual(templateOnly.value, { template_block_enabled: true })
  const withModel = patchAdvancedConfigDocument(templateOnly.serialized, [{ path: ['sidecar', 'enabled'], value: true }])
  assert.deepEqual(withModel.value, { template_block_enabled: true, sidecar: { enabled: true } })
})

test('removing one known override does not rebuild its parent object', () => {
  const raw = JSON.stringify({
    guard: {
      provider_profiles: {
        openai: 'balanced',
        future_provider: 'future_profile',
      },
    },
  })
  const result = patchAdvancedConfigDocument(raw, [{
    path: ['guard', 'provider_profiles', 'openai'],
    remove: true,
  }])
  assert.equal(result.ok, true)
  assert.equal(readAdvancedConfigPath(result.value, ['guard', 'provider_profiles', 'openai']), undefined)
  assert.equal(readAdvancedConfigPath(result.value, ['guard', 'provider_profiles', 'future_provider']), 'future_profile')
})

test('review adapter patches preserve prompts, payload templates, and unknown fields', () => {
  const raw = JSON.stringify({
    review_adapter: {
      request_mode: 'moderations',
      future_response_parser: 'v2',
    },
    future_root: true,
  })
  const result = patchAdvancedConfigDocument(raw, [
    { path: ['review_adapter', 'request_mode'], value: 'chat_completions' },
    { path: ['review_adapter', 'scope'], value: 'local_candidates' },
    { path: ['review_adapter', 'system_prompt'], value: 'system' },
    { path: ['review_adapter', 'user_prompt_template'], value: '<user_input>{{text}}</user_input>' },
    { path: ['review_adapter', 'payload_template'], value: '{"input":"{{user_prompt}}"}' },
    { path: ['review_adapter', 'confidence_threshold'], value: 0.72 },
  ])
  assert.equal(result.ok, true)
  const saved = JSON.parse(result.serialized)
  assert.equal(saved.review_adapter.request_mode, 'chat_completions')
  assert.equal(saved.review_adapter.scope, 'local_candidates')
  assert.equal(saved.review_adapter.user_prompt_template, '<user_input>{{text}}</user_input>')
  assert.equal(saved.review_adapter.payload_template, '{"input":"{{user_prompt}}"}')
  assert.equal(saved.review_adapter.confidence_threshold, 0.72)
  assert.equal(saved.review_adapter.future_response_parser, 'v2')
  assert.equal(saved.future_root, true)
})

test('Chinese historical profile names do not expose internal enum values', () => {
  const locale = JSON.parse(readFileSync(new URL('../locales/zh.json', import.meta.url), 'utf8'))
  for (const profile of ['balanced', 'strict', 'research']) {
    assert.notEqual(locale.promptFilter.guard.profiles[profile].label.toLowerCase(), profile)
  }
})

test('hidden runtime settings survive visible editor patches', () => {
  const raw = JSON.stringify({
    guard: {
      performance: {
        max_segments: 64,
        max_current_user_bytes: 131072,
        max_auxiliary_bytes: 32768,
        scan_chunk_bytes: 8192,
        scan_overlap_bytes: 512,
        future_budget_strategy: 'adaptive',
      },
    },
    sidecar: {
      enabled: false,
      scan_clean_enabled: true,
      sample_percent: 9,
      cache_ttl_seconds: 4321,
    },
    attachment: {
      enabled: false,
      max_bytes: 524288,
      cache_ttl_seconds: 987,
    },
    output: {
      enabled: false,
      strict_only: true,
      buffer_bytes: 8192,
      overlap_bytes: 1024,
    },
    newapi: {
      enabled: false,
      secret: 'retired-global-secret',
      offense_window_seconds: 86400,
      ban_after: 2,
      max_clock_skew_seconds: 240,
    },
  })
  const result = patchAdvancedConfigDocument(raw, [
    { path: ['guard', 'default_profile'], value: 'strict' },
    { path: ['sidecar', 'enabled'], value: true },
    { path: ['attachment', 'enabled'], value: true },
    { path: ['output', 'strict_only'], value: false },
    { path: ['newapi', 'enabled'], remove: true },
    { path: ['newapi', 'secret'], remove: true },
    { path: ['newapi', 'offense_window_seconds'], remove: true },
    { path: ['newapi', 'ban_after'], remove: true },
  ])
  assert.equal(result.ok, true)
  const saved = JSON.parse(result.serialized)
  assert.equal(saved.guard.default_profile, 'strict')
  assert.equal(saved.guard.performance.max_segments, 64)
  assert.equal(saved.guard.performance.max_current_user_bytes, 131072)
  assert.equal(saved.guard.performance.future_budget_strategy, 'adaptive')
  assert.equal(saved.sidecar.enabled, true)
  assert.equal(saved.sidecar.scan_clean_enabled, true)
  assert.equal(saved.sidecar.sample_percent, 9)
  assert.equal(saved.sidecar.cache_ttl_seconds, 4321)
  assert.equal(saved.attachment.enabled, true)
  assert.equal(saved.attachment.max_bytes, 524288)
  assert.equal(saved.attachment.cache_ttl_seconds, 987)
  assert.equal(saved.output.strict_only, false)
  assert.equal(saved.output.buffer_bytes, 8192)
  assert.equal(saved.output.overlap_bytes, 1024)
  assert.equal(saved.newapi.enabled, undefined)
  assert.equal(saved.newapi.secret, undefined)
  assert.equal(saved.newapi.offense_window_seconds, undefined)
  assert.equal(saved.newapi.ban_after, undefined)
  assert.equal(saved.newapi.max_clock_skew_seconds, 240)
})

test('Prompt Filter editor does not render runtime tuning controls', () => {
  const source = readFileSync(new URL('../pages/PromptFilter.tsx', import.meta.url), 'utf8')
  const editorStart = source.indexOf('function AdvancedProtectionEditor(')
  const editorEnd = source.indexOf('\nfunction AdvancedPanel(', editorStart)
  assert.notEqual(editorStart, -1)
  assert.notEqual(editorEnd, -1)
  const editorSource = source.slice(editorStart, editorEnd)
  const forbiddenFragments = [
    'promptFilter.guard.performance.',
    'scan_clean_enabled',
    'sample_percent',
    'async_shadow_auxiliary_enabled',
    'exact_segment_cache_enabled',
    'shadow_queue_size',
    'shadow_workers',
    'buffer_bytes',
    'overlap_bytes',
    'max_clock_skew_seconds',
  ]
  for (const fragment of forbiddenFragments) {
    assert.equal(editorSource.includes(fragment), false, `internal control leaked into editor source: ${fragment}`)
  }
})

test('conversation CY locks expose a bounded automatic expiry control', () => {
  const source = readFileSync(new URL('../pages/PromptFilter.tsx', import.meta.url), 'utf8')
  assert.match(source, /conversation_lock_ttl_hours: 168/)
  assert.match(source, /user_cyber_cooldown_minutes: 30/)
  assert.match(source, /conversationLockTTL/)
  assert.match(source, /userCyberCooldownMinutes/)
  assert.match(source, /min=\{1\} max=\{720\}/)
  assert.match(source, /min=\{1\} max=\{1440\}/)
})

test('conversation lock is independent of retired terminal scoring', () => {
  const source = readFileSync(new URL('../pages/PromptFilter.tsx', import.meta.url), 'utf8')
  const zh = JSON.parse(readFileSync(new URL('../locales/zh.json', import.meta.url), 'utf8'))
  assert.match(source, /conversation_lock_enabled: true/)
  assert.match(source, /update\('enforcement', \{ conversation_lock_enabled: next \}\)/)
  assert.match(source, /<SwitchField[^>]+conversationLockEnabled/)
  assert.doesNotMatch(source, /<SwitchRow/)
  assert.match(zh.promptFilter.help.conversationLockEnabled, /上游明确返回 cyber_policy/)
})

test('local block message editor round-trips through enforcement config', () => {
  const source = readFileSync(new URL('../pages/PromptFilter.tsx', import.meta.url), 'utf8')
  const locales = ['en', 'zh', 'zh-TW'].map((name) => JSON.parse(readFileSync(new URL(`../locales/${name}.json`, import.meta.url), 'utf8')))

  assert.match(source, /local_block_message: string/)
  assert.match(source, /local_block_message: ''/)
  assert.match(source, /typeof enforcement\.local_block_message === 'string'/)
  assert.doesNotMatch(source, /maxLength=\{2000\}/)
  assert.match(source, /Array\.from\(event\.target\.value\)\.slice\(0, 2000\)\.join\(''\)/)
  assert.match(source, /promptFilter\.localBlockMessagePlaceholder/)
  for (const locale of locales) {
    assert.equal(typeof locale.promptFilter.localBlockMessage, 'string')
    assert.equal(typeof locale.promptFilter.localBlockMessagePlaceholder, 'string')
    assert.equal(typeof locale.promptFilter.help.localBlockMessage, 'string')
  }
})
