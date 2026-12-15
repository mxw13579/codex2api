import type { SystemSettings } from '../types'

export function readOptionalPositiveInteger(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0 ? value : undefined
}

// The settings API treats null as deletion in the advanced merge patch.
export function optionalOverrideValue<T extends number | boolean>(value: T | undefined): T | null {
  return value === undefined ? null : value
}

export function normalizePromptFilterForm(settings?: SystemSettings | null) {
  return {
    prompt_filter_enabled: settings?.prompt_filter_enabled === true,
    prompt_filter_log_matches: settings?.prompt_filter_log_matches ?? true,
    prompt_filter_advanced_config: settings?.prompt_filter_advanced_config || '{}',
  }
}

// Only submit edited fields. Never replay an old settings snapshot (including
// legacy keys, rules, credentials or unedited settings from a concurrent tab).
export function promptFilterSavePayload(form: ReturnType<typeof normalizePromptFilterForm>, settings: SystemSettings) {
  const base = normalizePromptFilterForm(settings)
  const payload: Partial<SystemSettings> = {}
  if (form.prompt_filter_enabled !== base.prompt_filter_enabled) payload.prompt_filter_enabled = form.prompt_filter_enabled
  if (form.prompt_filter_log_matches !== base.prompt_filter_log_matches) payload.prompt_filter_log_matches = form.prompt_filter_log_matches
  if (form.prompt_filter_advanced_config !== base.prompt_filter_advanced_config) {
    const before = JSON.parse(base.prompt_filter_advanced_config)
    const after = JSON.parse(form.prompt_filter_advanced_config)
    const patch: Record<string, unknown> = {}
    if (after.template_block_enabled !== before.template_block_enabled) patch.template_block_enabled = after.template_block_enabled
    const editable = {
      sidecar: ['base_url'],
      keyword_preblock: ['mode', 'phrases', 'groups'],
      enforcement: ['local_block_message', 'conversation_lock_enabled', 'conversation_lock_ttl_hours',
        'conversation_lock_ttl_minutes', 'conversation_lock_trigger_count', 'conversation_lock_window_minutes',
        'user_cyber_cooldown_minutes', 'session_only_enforcement', 'cyb_strike_enabled'],
      output: ['enabled', 'strict_only'],
      intelligence: ['enabled', 'interval_hours', 'queries', 'max_search_results', 'model_enabled', 'model', 'max_model_calls'],
    }
    for (const [section, fields] of Object.entries(editable)) {
      const changes = Object.entries(after[section] ?? {}).filter(([key, value]) =>
        fields.includes(key) && JSON.stringify(value) !== JSON.stringify(before[section]?.[key]))
      if (changes.length) patch[section] = Object.fromEntries(changes)
    }
    if (Object.keys(patch).length) payload.prompt_filter_advanced_config = JSON.stringify(patch)
  }
  return payload
}
