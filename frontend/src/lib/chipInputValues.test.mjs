import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

import { appendChipValue, chipCommitKey, chipValueExists, splitChipDraft } from './chipInputValues.ts'

const MARKER = 'You are Codex, a test prompt'

test('literal mode keeps commas inside one chip', () => {
  assert.deepEqual(appendChipValue([], MARKER, true), [MARKER])
  // 输入或粘贴带逗号的文本不切分，整段留在草稿里等回车。
  assert.deepEqual(splitChipDraft([], MARKER, true), { next: null, draft: MARKER })
  assert.deepEqual(splitChipDraft([], 'a, b, c,', true), { next: null, draft: 'a, b, c,' })
  assert.equal(chipCommitKey(',', true), false)
  assert.equal(chipCommitKey('Enter', true), true)
})

test('literal mode dedups case-sensitively and keeps values verbatim', () => {
  const first = appendChipValue([], MARKER, true)
  const both = appendChipValue(first, MARKER.toLowerCase(), true)
  assert.deepEqual(both, [MARKER, MARKER.toLowerCase()])
  assert.equal(appendChipValue(both, MARKER, true), null)
  assert.deepEqual(appendChipValue([], '  padded marker text  ', true), ['  padded marker text  '])
  assert.equal(appendChipValue([], '   ', true), null)
  assert.equal(chipValueExists([MARKER], MARKER.toUpperCase(), true), false)
})

test('default mode is unchanged: trims, splits on commas, dedups case-insensitively', () => {
  assert.deepEqual(appendChipValue(['gpt-5.5'], '  GPT-5.6  '), ['gpt-5.5', 'GPT-5.6'])
  assert.equal(appendChipValue(['gpt-5.5'], 'GPT-5.5'), null)
  assert.equal(appendChipValue([], '   '), null)
  assert.deepEqual(splitChipDraft(['a'], 'A, b ,, c, d'), { next: ['a', 'b', 'c'], draft: ' d' })
  assert.deepEqual(splitChipDraft(['a'], 'a,'), { next: null, draft: '' })
  assert.deepEqual(splitChipDraft([], 'no comma'), { next: null, draft: 'no comma' })
  assert.equal(chipCommitKey(','), true)
  assert.equal(chipCommitKey('Enter'), true)
  assert.equal(chipCommitKey('a'), false)
})

test('ChipInput defaults to the old behaviour and the marker field opts into literal mode', () => {
  const chip = readFileSync(new URL('../components/ChipInput.tsx', import.meta.url), 'utf8')
  assert.ok(chip.includes('literal = false,'))
  assert.ok(chip.includes('appendChipValue(valueRef.current, tag, literal)'))
  assert.ok(chip.includes('splitChipDraft(valueRef.current, e.target.value, literal)'))
  const page = readFileSync(new URL('../pages/PayloadRules.tsx', import.meta.url), 'utf8')
  assert.match(page, /<ChipInput\s+literal\s+value=\{form\.detectPrefixes\}/)
  // 其它使用方都没开 literal。
  assert.equal((page.match(/<ChipInput\s+literal/g) ?? []).length, 1)
})
