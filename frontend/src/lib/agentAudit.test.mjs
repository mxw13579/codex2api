import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { parseAgentAudit } from './agentAudit.ts'

const audit = {
  kind: 'pi', declared: 'opencode', declared_version: '1.2.3', status: 'conflicting',
  protocol: 'chat_completions', matched_tools: 2, codex_structure: false,
}

test('legacy or malformed audits do not add details', () => {
  for (const raw of [undefined, '', ' ', '{', 'null', '[]', '{}', JSON.stringify({ ...audit, status: {} })]) {
    assert.equal(parseAgentAudit(raw), null)
  }
})

test('a conflicting declaration owns its version and does not determine the prompt decision', () => {
  assert.deepEqual(parseAgentAudit(JSON.stringify({ ...audit, prompt_action: 'client_preserved' })), {
    kind: 'pi', declared: 'opencode', declaredVersion: '1.2.3', status: 'conflicting',
    protocol: 'chat_completions', promptAction: 'client_preserved',
  })
})

test('optional fields stay empty rather than inferring a version or prompt action', () => {
  for (const prompt_action of [undefined, '', 'unrecognized']) {
    const parsed = parseAgentAudit(JSON.stringify({ ...audit, declared_version: undefined, prompt_action }))
    assert.equal(parsed.declaredVersion, '')
    assert.equal(parsed.promptAction, undefined)
  }
})

test('each locale covers smart mode and all supported audit values', () => {
  const fields = {
    kind: ['kinds', ['unknown', 'pi', 'opencode', 'claude_code', 'omp', 'dsh', 'codex', 'sdk']],
    status: ['statuses', ['unknown', 'uncertain', 'consistent', 'conflicting']],
    protocol: ['protocols', ['responses', 'chat_completions', 'messages']],
    prompt_action: ['actions', ['agent_preserved', 'client_prefixed', 'client_preserved', 'developer_added', 'default_added', 'not_added']],
  }
  for (const lang of ['zh', 'en', 'zh-TW']) {
    const { settings, usage } = JSON.parse(readFileSync(new URL(`../locales/${lang}.json`, import.meta.url), 'utf8'))
    assert.ok(settings.clientCompatSmart && settings.clientCompatSmartDesc)
    for (const [field, [group, values]] of Object.entries(fields)) {
      for (const value of values) {
        const parsed = parseAgentAudit(JSON.stringify({ ...audit, [field]: value }))
        assert.equal(parsed[field === 'prompt_action' ? 'promptAction' : field], value)
        assert.ok(usage.agentAudit[group][value], `${lang}: ${field}=${value}`)
      }
    }
  }
})
