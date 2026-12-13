const kinds = ['unknown', 'pi', 'opencode', 'claude_code', 'omp', 'dsh', 'codex', 'sdk'] as const
const statuses = ['unknown', 'uncertain', 'consistent', 'conflicting'] as const
const protocols = ['responses', 'chat_completions', 'messages'] as const
const promptActions = ['agent_preserved', 'client_prefixed', 'client_preserved', 'developer_added', 'default_added', 'not_added'] as const

// Only expose the fields used by the UA details. Never infer a decision from the UA.
export function parseAgentAudit(raw?: string) {
  if (!raw) return null
  let audit: Record<string, unknown> | null
  try {
    audit = JSON.parse(raw)
  } catch {
    return null
  }
  if (!audit) return null

  const kind = kinds.find(value => value === audit.kind)
  const declared = kinds.find(value => value === audit.declared)
  const status = statuses.find(value => value === audit.status)
  const protocol = protocols.find(value => value === audit.protocol)
  if (!kind || !declared || !status || !protocol) return null

  return {
    kind,
    declared,
    declaredVersion: typeof audit.declared_version === 'string' ? audit.declared_version.trim() : '',
    status,
    protocol,
    promptAction: promptActions.find(value => value === audit.prompt_action),
  }
}
