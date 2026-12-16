import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { parseProfile, profileEditor, profileUpdate, saveProfile } from './guardV2Profile.ts'

const draft = {
  provider: 'openai_compatible', model: 'omni-moderation-latest',
  slot_count: 1, max_concurrent: 4, rpm_limit: 60, timeout_ms: 5000,
}
const initial = { revision: 0, configured: false, available_slots: 0, draft }
const saved = { ...initial, revision: 1, configured: true }

test('accepts only the fixed profile schema and bounded integer metadata', () => {
  assert.deepEqual(parseProfile(initial), initial)
  assert.ok(parseProfile({ ...saved, revision: 2147483647, available_slots: 64 }))
  for (const patch of [{ revision: -1 }, { revision: 2147483648 }, { revision: false }, { configured: 0 },
    { available_slots: 65 }, { available_slots: -1 }, { available_slots: '1' }, { extra: null },
    ...[{ model: 'other' }, { provider: 'other' }, { extra: 1 }, { timeout_ms: undefined },
      { rpm_limit: true }, { slot_count: '2' }, { max_concurrent: 1.5 }].map(change => ({ draft: { ...draft, ...change } })),
  ]) assert.equal(parseProfile({ ...initial, ...patch }), null)
})

test('SQLite is response-only metadata and unknown storage never defaults to memory', async () => {
  const persistent = { ...initial, storage: 'sqlite' }
  assert.deepEqual(parseProfile(persistent), persistent)
  const editor = profileEditor(persistent)
  editor.inputs.timeout_ms = '800'
  const next = { ...saved, storage: 'sqlite', draft: { ...draft, timeout_ms: 800 } }
  let body
  const result = await saveProfile(editor, async update => { body = update; return next })
  assert.deepEqual(body, { revision: 0, draft: next.draft })
  assert.deepEqual(result, { editor: profileEditor(next), message: 'saved' })
  for (const patch of [{ path: '/fixture.db' }, { draft: { ...next.draft, storage: 'sqlite' } },
    ...[undefined, null, false, '', 'memory', 'SQLite', '/fixture.db', {}].map(storage => ({ storage }))]) {
    const malformed = { ...next, ...patch }
    assert.equal(parseProfile(malformed), null)
    assert.deepEqual(await saveProfile(editor, async () => malformed), { editor, message: 'unavailable' })
  }
})

test('numeric edits have exact bounds and cannot introduce free-form fields', () => {
  const { inputs } = profileEditor(initial)
  for (const [field, low, high] of [['slot_count', 1, 64], ['max_concurrent', 1, 256], ['rpm_limit', 1, 100000], ['timeout_ms', 100, 30000]]) {
    for (const n of [low, high]) assert.equal(profileUpdate(0, { ...inputs, [field]: String(n) }).draft[field], n)
    for (const bad of [String(low - 1), String(high + 1), '', ' 100', '1e2', '100.0', true, 100]) {
      assert.equal(profileUpdate(0, { ...inputs, [field]: bad }), null)
    }
  }
  assert.equal(profileUpdate(0, { ...inputs, extra: 'fixture' }), null)
})

test('zero available slots still allow a revisioned draft-only update', async () => {
  const editor = profileEditor(initial)
  editor.inputs.slot_count = '3'
  const next = { ...saved, draft: { ...draft, slot_count: 3 } }
  let body
  const result = await saveProfile(editor, async update => { body = update; return next })
  assert.deepEqual(body, { revision: 0, draft: next.draft })
  assert.deepEqual(result, { editor: profileEditor(next), message: 'saved' })
})

test('conflict keeps edits and blocks another write until explicit reload', async () => {
  const editor = profileEditor(initial)
  editor.inputs.rpm_limit = '123'
  let calls = 0
  const write = async () => { calls++; throw { status: 409, details: 'fixture' } }
  const conflict = await saveProfile(editor, write)
  assert.deepEqual(conflict, { editor: { ...editor, conflict: true }, message: 'conflict' })
  assert.deepEqual(await saveProfile(conflict.editor, write), conflict)
  assert.equal(calls, 1)
  assert.equal(profileEditor(saved).conflict, false)
})

test('errors and inconsistent acknowledgments never replace edits or report success', async () => {
  const editor = profileEditor(initial)
  for (const write of [async () => { throw { status: 503, details: 'fixture' } }, async () => initial,
    async () => ({ ...saved, revision: 2 }), async () => ({ ...saved, draft: { ...draft, rpm_limit: 61 } })]) {
    assert.deepEqual(await saveProfile(editor, write), { editor, message: 'unavailable' })
  }
  assert.deepEqual(await saveProfile(editor, async () => { throw { status: 400 } }), { editor, message: 'invalid' })
})

test('all three locales have matching nonempty editor labels', () => {
  const labels = ['en', 'zh', 'zh-TW'].map(lang => JSON.parse(readFileSync(new URL(`../locales/${lang}.json`, import.meta.url), 'utf8')).promptFilter.guardV2Profile)
  for (const locale of labels) {
    assert.deepEqual(Object.keys(locale).sort(), Object.keys(labels[0]).sort())
    assert.match(locale.sqlite, /SQLite/)
    assert.ok(locale.memory && locale.memory !== locale.sqlite)
    for (const label of Object.values(locale)) assert.ok(label.trim())
  }
})
