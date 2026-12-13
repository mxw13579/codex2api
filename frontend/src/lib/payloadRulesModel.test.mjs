import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import test from 'node:test'

import {
  ASTRA63_TEMPLATE,
  PAYLOAD_RULE_GROUPS,
  countPayloadRules,
  isAstra63Candidate,
  parseRuleEntries,
  prepareAstra63Upgrade,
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

const ASTRA = 'gpt-6.3-astra'
const template = JSON.parse(readFileSync(new URL('./codexAstra63.json', import.meta.url), 'utf8'))
const newMarker = template.text.trimStart().split('\n', 1)[0].trim()
const oldMarker = PROMPT.split('\n', 1)[0]
const [candidate] = parseRuleEntries(JSON.stringify({ developer_prompt: [{
  ...RULES.developer_prompt[0], models: [ASTRA], not_match: { stream: false }, exist: ['input'],
  api_key_ids: ['1'], group_ids: ['2'], group_names: ['team'], account_group_ids: ['3'], account_group_names: ['group'],
}] }))

// Only the synthetic fixture stands in for the old release. Hash the bundled bytes for real.
function mockOldDigest(t) {
  const subtle = globalThis.crypto.subtle
  const digest = subtle.digest.bind(subtle)
  t.mock.method(subtle, 'digest', async (algorithm, bytes) => {
    if (algorithm === 'SHA-256' && Buffer.from(bytes).equals(Buffer.from(PROMPT))) {
      return Uint8Array.from(Buffer.from('aa47d2dee261594c4944241b646088730d74d87afa4da8d2da0554540a5e7623', 'hex')).buffer
    }
    return digest(algorithm, bytes)
  })
}

test('bundled Astra 6.3 template matches the pinned release and raw UTF-8 SHA-256', () => {
  assert.equal(ASTRA63_TEMPLATE.version, '0.177.4')
  assert.equal(ASTRA63_TEMPLATE.sha256, '6e6fec53f844610a8e2283eb363f6796ac96ae04a6ac9cdbaab04edc1b968655')
  assert.equal(createHash('sha256').update(template.text).digest('hex'), ASTRA63_TEMPLATE.sha256)
  assert.ok(newMarker.length >= 16)
})

test('Astra draft only splits the exact model, preserving gates, switches, order and existing markers', async (t) => {
  mockOldDigest(t)
  const models = ['first', ASTRA, 'last', ASTRA]
  const params = { ...candidate.params, detect_prefixes: ['  ' + oldMarker + '  ', 'another synthetic marker'], extra: 1 }
  const entry = { ...candidate, models, params }
  const before = serializeRuleEntries([entry])
  const draft = await prepareAstra63Upgrade(entry)
  assert.ok(Array.isArray(draft) && draft.length === 2)
  assert.equal(serializeRuleEntries([entry]), before)
  const [remaining, upgraded] = draft
  assert.deepEqual(remaining, { ...entry, models: ['first', 'last'] })
  assert.deepEqual({ ...upgraded, params: null }, { ...entry, models: [ASTRA], params: null })
  assert.ok(upgraded.params.text === template.text)
  assert.ok(JSON.stringify(upgraded.params.detect_prefixes) === JSON.stringify([...params.detect_prefixes, newMarker]))
  assert.deepEqual({ ...upgraded.params, text: null, detect_prefixes: null }, { ...params, text: null, detect_prefixes: null })
  assert.ok(await prepareAstra63Upgrade(upgraded) === 'current')
})

test('single-model upgrade keeps implicit switches and recognizes both default markers', async (t) => {
  mockOldDigest(t)
  const draft = await prepareAstra63Upgrade({ ...candidate, params: { text: PROMPT } })
  assert.ok(Array.isArray(draft) && draft.length === 1)
  assert.deepEqual(draft[0].models, [ASTRA])
  assert.deepEqual(Object.keys(draft[0].params).sort(), ['detect_prefixes', 'text'])
  assert.ok(JSON.stringify(draft[0].params.detect_prefixes) === JSON.stringify([oldMarker, newMarker]))
  for (const text of [PROMPT + '\n', PROMPT.replace('\n', '\r\n'), ' ' + PROMPT]) {
    assert.ok(await prepareAstra63Upgrade({ ...candidate, params: { text } }) === 'custom')
  }
})

test('custom text, wildcards, near matches and other groups cannot be upgraded', async () => {
  assert.ok(await prepareAstra63Upgrade(candidate) === 'custom')
  for (const models of [[], ['*'], ['gpt-6.3-*'], [ASTRA, 'gpt-*'], ['gpt-6.2-astra'], [ASTRA + ' '], [ASTRA.toUpperCase()]]) {
    assert.equal(isAstra63Candidate({ ...candidate, models }), false)
    assert.ok(await prepareAstra63Upgrade({ ...candidate, models }) === null)
  }
  assert.ok(await prepareAstra63Upgrade({ ...candidate, group: 'override' }) === null)
})

test('Astra upgrade fails closed if WebCrypto fails or the target digest differs', async (t) => {
  const digest = t.mock.method(globalThis.crypto.subtle, 'digest', async () => { throw new Error('unavailable') })
  assert.ok(await prepareAstra63Upgrade(candidate) === 'cryptoUnavailable')
  digest.mock.mockImplementation(async () => new ArrayBuffer(32))
  mockOldDigest(t)
  assert.ok(await prepareAstra63Upgrade(candidate) === 'invalidTemplate')
})

test('the Astra upgrade action and its statuses are localized', () => {
  for (const lang of ['zh', 'zh-TW', 'en']) {
    const locale = JSON.parse(readFileSync(new URL(`../locales/${lang}.json`, import.meta.url), 'utf8')).payloadRules.astra63
    for (const key of ['upgrade', 'hint', 'drafted', 'current', 'custom', 'cryptoUnavailable', 'invalidTemplate']) {
      assert.equal(typeof locale[key], 'string', `${lang}: payloadRules.astra63.${key}`)
    }
  }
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
