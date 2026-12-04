import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const load = (name) => JSON.parse(readFileSync(new URL(`../locales/${name}.json`, import.meta.url), 'utf8'))
const zh = load('zh')
const en = load('en')
const zhTW = load('zh-TW')

function leaves(node, prefix = '') {
  if (node === null || typeof node !== 'object') return [[prefix, node]]
  return Object.entries(node).flatMap(([key, value]) => leaves(value, prefix ? `${prefix}.${key}` : key))
}

function lookup(root, path) {
  return path.split('.').reduce((node, key) => (node && typeof node === 'object' ? node[key] : undefined), root)
}

const placeholders = (value) => [...String(value).matchAll(/\{\{\s*(\w+)\s*\}\}/g)].map((m) => m[1]).sort()

// Keys added with the ban capture panel (ops.tabs.captures + ops.banCaptures).
const banCaptureKeys = [
  ['ops.tabs.captures', zh.ops.tabs.captures],
  ...leaves(zh.ops.banCaptures, 'ops.banCaptures'),
]

test('ban capture panel keys exist in every locale with matching placeholders', () => {
  assert.ok(banCaptureKeys.length > 80, 'expected the full ban capture key set')
  for (const [path, zhValue] of banCaptureKeys) {
    for (const [name, locale] of [['en', en], ['zh-TW', zhTW]]) {
      const value = lookup(locale, path)
      assert.equal(typeof value, 'string', `${name} is missing ${path}`)
      assert.ok(value.trim() !== '', `${name} has an empty ${path}`)
      assert.deepEqual(placeholders(value), placeholders(zhValue), `${name} ${path} placeholders differ from zh`)
    }
  }
})

test('zh-TW ban capture strings are Traditional Chinese', () => {
  const simplifiedOnly = /[号档设启录缓储载压删销动过为这个条网关审择调户应时间]/u
  for (const [path] of banCaptureKeys) {
    const value = lookup(zhTW, path)
    assert.ok(!simplifiedOnly.test(value), `zh-TW ${path} still contains Simplified characters: ${value}`)
  }
  assert.equal(zhTW.ops.tabs.captures, '封號抓包')
})
