import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { loadGuardV2Status, parseGuardV2Status } from './guardV2Status.ts'

const status = {
  protocol: 'guard-v2', policy_version: 'local-v2-1', mode: 'v2', provider_ready: false,
  requests: 0, provider_calls: 0, incomplete: 0, violations: 0,
  quota: { configured: false, in_flight: 0, max_concurrent: 0, rpm_limit: 0, rpm_used: 0, cooldown_seconds: 0 },
}

test('valid zero totals are distinct from missing quota and unavailable status', () => {
  assert.deepEqual(parseGuardV2Status(status), {
    ready: false, partial: false, requests: 0, provider_calls: 0, incomplete: 0, violations: 0, quota: null,
  })
  assert.equal(parseGuardV2Status({ ...status, provider_ready: true }).ready, false)
})

test('readiness, partial coverage, actual calls and shared quota are independent; extra fields are dropped', () => {
  const result = parseGuardV2Status({
    ...status, provider_ready: true, requests: 9, provider_calls: 4, incomplete: 5, violations: 1,
    error: 'fixture', provider_id: 'fixture',
    quota: { configured: true, in_flight: 0, max_concurrent: 2, rpm_used: 4, rpm_limit: 8, cooldown_seconds: 3, project: 'fixture' },
  })
  assert.deepEqual(result, {
    ready: true, partial: true, requests: 9, provider_calls: 4, incomplete: 5, violations: 1,
    quota: { in_flight: 0, max_concurrent: 2, rpm_used: 4, rpm_limit: 8, cooldown_seconds: 3 },
  })
})

test('missing, wrapped, wrong-version and malformed snapshots fail closed', () => {
  for (const input of [null, [], { data: status }, ...Object.keys(status).map(key => ({ ...status, [key]: undefined })),
    ...Object.keys(status.quota).map(key => ({ ...status, quota: { ...status.quota, [key]: undefined } })),
    ...[{ protocol: 'other' }, { mode: 'legacy' }, { policy_version: 'other' }, { provider_ready: 1 },
      { requests: false }, { provider_calls: '0' }, { incomplete: -1 }, { violations: 1.5 },
      { quota: { ...status.quota, configured: 'true' } }, { quota: { ...status.quota, rpm_used: 2 ** 53 } },
    ].map(patch => ({ ...status, ...patch })),
  ]) assert.equal(parseGuardV2Status(input), null)
})

test('503 and cancellation never surface raw errors or substitute zero totals', async () => {
  const controller = new AbortController()
  assert.equal(await loadGuardV2Status(async () => { throw new Error('503 fixture') }, controller.signal), null)
  controller.abort()
  assert.equal(await loadGuardV2Status(async signal => { signal.throwIfAborted(); return status }, controller.signal), null)
})

test('all three locales have matching nonempty panel labels', () => {
  const labels = ['en', 'zh', 'zh-TW'].map(lang => JSON.parse(readFileSync(new URL(`../locales/${lang}.json`, import.meta.url), 'utf8')).promptFilter.guardV2)
  for (const locale of labels) {
    assert.deepEqual(Object.keys(locale).sort(), Object.keys(labels[0]).sort())
    for (const label of Object.values(locale)) assert.ok(label.trim())
  }
})
