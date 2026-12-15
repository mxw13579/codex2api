export const modes = ['off', 'observe', 'required'] as const
export type Rules = typeof modes[number]
type Layers = { revision: number; rules: Rules; l1a: false; l1b: 'third_party' }
export type Execution = Layers & { enabled: boolean; active: boolean; degraded: number }
export type Action = ({ action: 'activate' } & Layers) | { action: 'deactivate' }

function validRevision(value: number) {
  return Number.isInteger(value) && value > 0 && value <= 2147483647
}

export function parseExecution(value: unknown, action?: Action): Execution | null {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 7) return null
  const { enabled, active, revision, rules, l1a, l1b, degraded } = value as Execution
  if (!Number.isSafeInteger(degraded) || degraded < 0) return null
  if (typeof enabled !== 'boolean' || typeof active !== 'boolean' || l1a !== false || l1b !== 'third_party' ||
      !modes.includes(rules) || (active ? !enabled || !validRevision(revision) : revision !== 0 || rules !== 'off')) return null
  if (action && (!enabled || (action.action === 'deactivate' ? active :
    !active || revision !== action.revision || rules !== action.rules))) return null
  return { enabled, active, revision, rules, l1a, l1b, degraded }
}

// Reconstruct the wire payload rather than forwarding form or response fields.
export function executionBody(action: Action) {
  if (action.action === 'deactivate') return JSON.stringify({ action: 'deactivate' })
  if (action.action !== 'activate' || !validRevision(action.revision) || !modes.includes(action.rules) ||
      action.l1a !== false || action.l1b !== 'third_party') throw new Error('Invalid execution action')
  return JSON.stringify({ action: 'activate', revision: action.revision, rules: action.rules, l1a: false, l1b: 'third_party' })
}
