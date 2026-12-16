import assert from 'node:assert/strict'
import test from 'node:test'
import { counters, parseSlots, slotBody } from './guardV2Slots.ts'
import zh from '../locales/zh.json' with { type: 'json' }
import tw from '../locales/zh-TW.json' with { type: 'json' }
import en from '../locales/en.json' with { type: 'json' }

const generation = 'a'.repeat(32)
const row = { slot: 1, enabled: true, calls: 10, in_flight: 1, http_ok: 4, failed: 3, cancelled: 2 }
const pool = { generation, revision: 0, slots: [row] }
const update = { generation, revision: 0, slot: 1, enabled: false }

test('strict version, slot limits and counter accounting', () => {
  const slots = Array.from({ length: 64 }, (_, i) => ({ ...row, slot: i + 1 }))
  assert.deepEqual(parseSlots(pool), pool)
  assert.ok(parseSlots({ ...pool, revision: 2147483647, slots }))
  for (const patch of [{ extra: true }, { generation: generation.toUpperCase() }, { generation: 'a' },
    { revision: -1 }, { revision: 2147483648 }, { revision: false }, { slots: [] }, { slots: [row, row] },
    { slots: [...slots, { ...row, slot: 65 }] }, { slots: [null] }]) {
    assert.equal(parseSlots({ ...pool, ...patch }), null)
  }
  for (const patch of [{ extra: true }, { enabled: 1 }, { enabled: false }, { slot: 0 }, { calls: 11 },
    { calls: 8, in_flight: -1 }, { calls: 2 ** 54, http_ok: 2 ** 54 }, ...counters.map(k => ({ [k]: false }))]) {
    assert.equal(parseSlots({ ...pool, slots: [{ ...row, ...patch }] }), null)
  }
})

test('only send the requested toggle and verify the acknowledgement', () => {
  assert.deepEqual(JSON.parse(slotBody({ ...update, extra: true, slots: [row] })), update)
  for (const patch of [{ slot: 65 }, { slot: 0 }, { enabled: 'false' }, { revision: 0.5 }, { generation: null }]) {
    assert.throws(() => slotBody({ ...update, ...patch }))
  }
  const ack = { generation, revision: 1, slots: [{ ...row, enabled: false }, { ...row, slot: 2 }] }
  assert.deepEqual(parseSlots(ack, update), ack)
  for (const patch of [{ generation: 'b'.repeat(32) }, { revision: 0 }, { revision: 2 }, { slots: [row] }]) {
    assert.equal(parseSlots({ ...ack, ...patch }, update), null)
  }
})

test('all three locales include counters and confirmation placeholders', () => {
  for (const locale of [zh, tw, en]) {
    const labels = locale.promptFilter.guardV2Slots
    assert.deepEqual(Object.keys(labels).sort(), Object.keys(zh.promptFilter.guardV2Slots).sort())
    for (const key of counters) assert.ok(labels[key])
    for (const key of ['confirmEnable', 'confirmDisable']) assert.ok(labels[key].includes('{{slot}}'))
  }
})
