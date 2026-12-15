import type { LocalTemplateStatus } from '../types'

function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

// Older gateways serve remote probe results on the same path. Never report
// those as local readiness, or infer the effective switch from the form draft.
export function parseLocalTemplateStatus(value: unknown): LocalTemplateStatus | null {
  if (!value || typeof value !== 'object') return null
  const { source, enabled, healthy, sidecar } = value as Record<string, unknown>
  if (source !== 'local' || typeof enabled !== 'boolean' || typeof healthy !== 'boolean' ||
      !sidecar || typeof sidecar !== 'object') return null
  const { template_checks, template_blocks, template_groups, template_fingerprints } = sidecar as Record<string, unknown>
  if (!isCount(template_checks) || !isCount(template_blocks) || !isCount(template_groups) || !isCount(template_fingerprints)) return null
  return { source, enabled, healthy, sidecar: { template_checks, template_blocks, template_groups, template_fingerprints } }
}
