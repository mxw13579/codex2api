import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

import {
  PAYLOAD_RULE_GROUPS,
  countPayloadRules,
  parseRuleEntries,
  readDeveloperPromptParams,
  serializeRuleEntries,
  writeDeveloperPromptParams,
} from './payloadRulesModel.ts'

const PROMPT = 'You are Codex, a test prompt for the admin editor.\nKeep <b>markup</b> & "quotes".'

const RULES = {
  default: [{ models: ['*'], params: { instructions: 'fallback' } }],
  filter: [{ params: ['metadata.debug'] }],
  developer_prompt: [
    {
      models: ['gpt-6.2-sol', 'gpt-6.2-astra'],
      headers: { 'X-Client': 'web' },
      match: { 'text.verbosity': 'low' },
      not_exist: ['previous_response_id'],
      api_key_names: ['team-a'],
      account_plans: ['pro'],
      params: {
        text: PROMPT,
        detect_prefixes: ['You are Codex, a test prompt', 'You are Codex, another model'],
        skip_when_client_instructions: false,
        codex_user_agent_is_codex: true,
      },
    },
    { params: { text: 'You are Codex, a second rule with defaults.' } },
  ],
}

test('developer_prompt is a known group and is counted', () => {
  assert.ok(PAYLOAD_RULE_GROUPS.includes('developer_prompt'))
  assert.equal(countPayloadRules(JSON.stringify(RULES)), 4)
})

test('developer_prompt rules survive parse -> serialize with every gate and param', () => {
  const entries = parseRuleEntries(JSON.stringify(RULES))
  assert.ok(entries)
  assert.equal(entries.filter((entry) => entry.group === 'developer_prompt').length, 2)
  const roundTrip = JSON.parse(serializeRuleEntries(entries))
  assert.deepEqual(roundTrip, RULES)
  // 再来一轮结果不变（页面用它判断有没有未保存的改动）。
  assert.equal(serializeRuleEntries(parseRuleEntries(serializeRuleEntries(entries))), serializeRuleEntries(entries))
})

test('a developer_prompt-only config written in JSON mode is kept', () => {
  const raw = JSON.stringify({ developer_prompt: [{ params: { text: PROMPT } }] })
  const entries = parseRuleEntries(raw)
  assert.deepEqual(JSON.parse(serializeRuleEntries(entries)), JSON.parse(raw))
})

test('editing another group in visual mode keeps the developer_prompt group', () => {
  const entries = parseRuleEntries(JSON.stringify(RULES))
  const edited = entries.map((entry) =>
    entry.group === 'default' ? { ...entry, params: { instructions: 'changed' } } : entry,
  )
  const out = JSON.parse(serializeRuleEntries(edited))
  assert.deepEqual(out.developer_prompt, RULES.developer_prompt)
  assert.equal(out.default[0].params.instructions, 'changed')
  // 删掉其它分组的规则也不影响它。
  const onlyPrompt = JSON.parse(serializeRuleEntries(edited.filter((entry) => entry.group !== 'filter')))
  assert.deepEqual(onlyPrompt.developer_prompt, RULES.developer_prompt)
})

test('developer_prompt switches default to on, like the backend', () => {
  assert.deepEqual(readDeveloperPromptParams({ text: PROMPT }), {
    text: PROMPT,
    detectPrefixes: [],
    skipWhenClientInstructions: true,
    codexUserAgentIsCodex: true,
  })
  const fields = readDeveloperPromptParams(RULES.developer_prompt[0].params)
  assert.equal(fields.skipWhenClientInstructions, false)
  assert.equal(fields.codexUserAgentIsCodex, true)
  assert.deepEqual(fields.detectPrefixes, RULES.developer_prompt[0].params.detect_prefixes)
})

test('writing developer_prompt params keeps keys the form does not show', () => {
  const original = { text: 'old', detect_prefixes: ['You are Codex, a test prompt'], future_key: { a: 1 } }
  const out = writeDeveloperPromptParams(original, {
    text: PROMPT,
    detectPrefixes: ['You are Codex, a test prompt'],
    skipWhenClientInstructions: true,
    codexUserAgentIsCodex: false,
  })
  assert.deepEqual(out, {
    text: PROMPT,
    detect_prefixes: ['You are Codex, a test prompt'],
    future_key: { a: 1 },
    codex_user_agent_is_codex: false,
  })
  // 原对象不被改动。
  assert.deepEqual(original, { text: 'old', detect_prefixes: ['You are Codex, a test prompt'], future_key: { a: 1 } })
})

test('unchanged developer_prompt params round-trip through the form exactly', () => {
  for (const rule of RULES.developer_prompt) {
    const out = writeDeveloperPromptParams(rule.params, readDeveloperPromptParams(rule.params))
    assert.deepEqual(out, rule.params)
  }
})

test('detect_prefixes with commas, case variants and edge whitespace round-trip verbatim', () => {
  // 后端对每个标记做 strings.TrimSpace 再校验和使用；前端原样存，不多改也不少改。
  const prefixes = ['You are Codex, a test prompt', 'you are codex, a test prompt', '  You are Codex, padded marker  ']
  const raw = JSON.stringify({ developer_prompt: [{ params: { text: PROMPT, detect_prefixes: prefixes } }] })
  const [entry] = parseRuleEntries(raw)
  const fields = readDeveloperPromptParams(entry.params)
  assert.deepEqual(fields.detectPrefixes, prefixes)
  const saved = JSON.parse(serializeRuleEntries([{ ...entry, params: writeDeveloperPromptParams(entry.params, fields) }]))
  assert.deepEqual(saved.developer_prompt[0].params.detect_prefixes, prefixes)
  assert.equal(saved.developer_prompt[0].params.detect_prefixes.length, 3)
})

test('emptying detect_prefixes drops the key so the backend derives the marker', () => {
  const out = writeDeveloperPromptParams(
    { text: PROMPT, detect_prefixes: ['You are Codex, a test prompt'], skip_when_client_instructions: true },
    { text: PROMPT, detectPrefixes: [], skipWhenClientInstructions: true, codexUserAgentIsCodex: true },
  )
  assert.deepEqual(out, { text: PROMPT, skip_when_client_instructions: true })
})

test('the rules page wires the developer_prompt template, meta and locale text', () => {
  const page = readFileSync(new URL('../pages/PayloadRules.tsx', import.meta.url), 'utf8')
  assert.ok(page.includes("export { PAYLOAD_RULE_GROUPS, countPayloadRules } from '@/lib/payloadRulesModel'"))
  assert.ok(page.includes("if (entry.group === 'developer_prompt') return 'developerPrompt'"))
  assert.ok(page.includes("labelKey: 'payloadRules.groupDeveloperPrompt'"))
  for (const lang of ['zh', 'en']) {
    const locale = JSON.parse(readFileSync(new URL(`../locales/${lang}.json`, import.meta.url), 'utf8')).payloadRules
    for (const key of [
      'groupDeveloperPrompt',
      'tplDevPromptTitle',
      'tplDevPromptDesc',
      'devPromptNotice',
      'devPromptTextPlaceholder',
      'devPromptPrefixesLabel',
      'devPromptPrefixesPlaceholder',
      'devPromptPrefixesHint',
      'devPromptSkipClientLabel',
      'devPromptSkipClientHint',
      'devPromptCodexUALabel',
      'devPromptCodexUAHint',
      'devPromptGateHint',
      'devPromptNewlineHint',
    ]) {
      assert.equal(typeof locale[key], 'string', `${lang}: payloadRules.${key}`)
    }
    assert.equal(typeof locale.docs.groups.developerPrompt, 'string', `${lang}: docs.groups.developerPrompt`)
  }
})
