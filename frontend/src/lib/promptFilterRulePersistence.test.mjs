import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { normalizePromptFilterForm, promptFilterSavePayload } from './promptGuardSettings.ts'

const settings = {
  prompt_filter_enabled: false,
  prompt_filter_log_matches: true,
  prompt_filter_custom_patterns: '[{"id":"old"}]',
  prompt_filter_review_api_key: 'fixture',
  prompt_filter_advanced_config: JSON.stringify({
    guard: { mode: 'enforce' }, sidecar: { mode: 'shadow', base_url: 'http://127.0.0.1:18081' },
    keyword_preblock: { mode: 'shadow', phrases: ['poster'], future: true },
    enforcement: { conversation_lock_ttl_minutes: 30, future: false },
    intelligence: { auto_add: true }, extra: 1,
  }),
}

test('ordinary settings saves cannot submit stale rules, retired settings, or a prompt snapshot', () => {
  const source = readFileSync(new URL('../pages/Settings.tsx', import.meta.url), 'utf8')
  const save = source.slice(source.indexOf('const handleSaveSettings = async () =>'), source.indexOf('const handleTestImageStorage'))
  assert.match(save, /Object.keys\(payload\)[\s\S]*key.startsWith\('prompt_filter_'\)\) delete payload\[key\][\s\S]*api.updateSettings\(payload\)/)
  assert.match(source, /autoSaveBooleanField\('prompt_filter_enabled', checked\)/)
  assert.doesNotMatch(source, /prompt_filter_(mode|review_|custom_patterns)/)
  assert.deepEqual(promptFilterSavePayload(settings, settings), {})
  assert.deepEqual(promptFilterSavePayload({ ...settings, prompt_filter_enabled: true }, settings), { prompt_filter_enabled: true })
})

test('prompt settings submit only changed live fields and explicit override clears', () => {
  const form = normalizePromptFilterForm(settings)
  const doc = JSON.parse(form.prompt_filter_advanced_config)
  doc.guard.mode = 'shadow'
  doc.sidecar.mode = 'warn'
  doc.intelligence.auto_add = false
  doc.enforcement.terminal_categories = ['fixture']
  doc.enforcement.local_severe_strike_enabled = true
  doc.session = { enabled: true }
  doc.risk = { enabled: true }
  doc.enforcement.session_only_enforcement = null
  doc.enforcement.cyb_strike_enabled = true
  doc.output = { enabled: true, strict_only: true }
  doc.intelligence.queries = ['fixture']
  doc.sidecar.base_url = 'http://localhost:18081'
  doc.keyword_preblock.mode = 'block'
  doc.enforcement.conversation_lock_ttl_minutes = null
  doc.template_block_enabled = true
  form.prompt_filter_advanced_config = JSON.stringify(doc)
  form.prompt_filter_log_matches = false
  const payload = promptFilterSavePayload(form, settings)
  assert.deepEqual(Object.keys(payload).sort(), ['prompt_filter_advanced_config', 'prompt_filter_log_matches'])
  assert.equal(payload.prompt_filter_log_matches, false)
  assert.deepEqual(JSON.parse(payload.prompt_filter_advanced_config), {
    template_block_enabled: true, sidecar: { base_url: 'http://localhost:18081' },
    keyword_preblock: { mode: 'block' },
    enforcement: { conversation_lock_ttl_minutes: null, session_only_enforcement: null, cyb_strike_enabled: true },
    output: { enabled: true, strict_only: true }, intelligence: { queries: ['fixture'] },
  })
  assert.equal(JSON.parse(settings.prompt_filter_advanced_config).intelligence.auto_add, true)
})

test('retired review, rule, test and cache operations have no API or UI entry points', () => {
  const api = readFileSync(new URL('../api.ts', import.meta.url), 'utf8')
  const page = readFileSync(new URL('../pages/PromptFilter.tsx', import.meta.url), 'utf8')
  assert.doesNotMatch(api, /\/prompt-filter\/(review\/|rules|test|sidecar\/cache)/)
  assert.doesNotMatch(page, /RulesView|RulePatternTester|testPromptFilter|prompt_filter_(mode|custom_patterns|review_|threshold)|exact_segment_cache|applyRecommendedProtection/)
  assert.match(page, /<GuardV2Status filterEnabled=\{data.settings\?\.prompt_filter_enabled === true\}/)
  assert.doesNotMatch(page, /localSevereStrikeEnabled|local_severe_strike_enabled|update\('(session|risk)'/)
  assert.match(page, /<KeywordPreblockEditor/)
  assert.match(page, /<PromptRequestRecords/)
  assert.match(api, /export class AdminAPIError extends Error/)
  assert.match(api, /throw new AdminAPIError\(res.status,/)
})
