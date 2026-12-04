// Helpers for the Prompt Guard settings editor. The effective-mode resolution
// mirrors the backend: security/promptfilter/profile.go resolveGuardGlobalMode
// (an explicit guard.mode wins; inherit maps monitor->shadow, warn->warn,
// block->enforce) and proxy/prompt_guard.go, where guard.mode=off hands the
// request to the legacy filter that follows the outer prompt_filter_mode.

export type PromptFilterOuterMode = 'monitor' | 'warn' | 'block'
export type PromptGuardGlobalModeValue = 'inherit' | 'off' | 'shadow' | 'warn' | 'enforce'
export type PromptGuardActionLevel = 'off' | 'shadow' | 'warn' | 'enforce'
export type PromptGuardStrictOnlySetting = 'default' | 'true' | 'false'

export interface PromptGuardEffectiveState {
  enabled: boolean
  outerMode: PromptFilterOuterMode
  guardMode: PromptGuardGlobalModeValue
  /** Guard mode the outer prompt_filter_mode alone resolves to. */
  outerGuardMode: Exclude<PromptGuardActionLevel, 'off'>
  /** GuardPipeline global mode resolved by the backend. */
  effectiveMode: PromptGuardActionLevel
  /** guard.mode=off falls back to the legacy filter, which follows the outer mode. */
  legacyFallback: boolean
  /** Strength of the action actually applied to matching requests. */
  actionLevel: PromptGuardActionLevel
  /** The applied action differs from what the outer mode suggests. */
  mismatch: boolean
  /** The applied action is stricter than the outer mode suggests. */
  stricterThanOuter: boolean
}

const guardGlobalModes: readonly PromptGuardGlobalModeValue[] = ['inherit', 'off', 'shadow', 'warn', 'enforce']

const actionRank: Record<PromptGuardActionLevel, number> = {
  off: 0,
  shadow: 1,
  warn: 2,
  enforce: 3,
}

function normalizedString(value: unknown): string {
  return typeof value === 'string' ? value.trim().toLowerCase() : ''
}

/** Matches promptfilter.NormalizeConfig: anything but block/warn is monitor. */
export function normalizePromptFilterOuterMode(value: unknown): PromptFilterOuterMode {
  const mode = normalizedString(value)
  if (mode === 'block') return 'block'
  if (mode === 'warn') return 'warn'
  return 'monitor'
}

/** Matches promptfilter.normalizeGuardMode with the inherit fallback. */
export function normalizePromptGuardGlobalMode(value: unknown): PromptGuardGlobalModeValue {
  const mode = normalizedString(value)
  return (guardGlobalModes as readonly string[]).includes(mode) ? mode as PromptGuardGlobalModeValue : 'inherit'
}

export function promptGuardModeForOuterMode(mode: PromptFilterOuterMode): Exclude<PromptGuardActionLevel, 'off'> {
  switch (mode) {
    case 'block':
      return 'enforce'
    case 'warn':
      return 'warn'
    default:
      return 'shadow'
  }
}

export function resolvePromptGuardEffectiveState(input: {
  enabled: unknown
  outerMode: unknown
  guardMode: unknown
}): PromptGuardEffectiveState {
  const enabled = input.enabled === true
  const outerMode = normalizePromptFilterOuterMode(input.outerMode)
  const guardMode = normalizePromptGuardGlobalMode(input.guardMode)
  const outerGuardMode = promptGuardModeForOuterMode(outerMode)
  if (!enabled) {
    return {
      enabled,
      outerMode,
      guardMode,
      outerGuardMode,
      effectiveMode: 'off',
      legacyFallback: false,
      actionLevel: 'off',
      mismatch: false,
      stricterThanOuter: false,
    }
  }
  const effectiveMode: PromptGuardActionLevel = guardMode === 'inherit' ? outerGuardMode : guardMode
  const legacyFallback = effectiveMode === 'off'
  const actionLevel: PromptGuardActionLevel = legacyFallback ? outerGuardMode : effectiveMode
  return {
    enabled,
    outerMode,
    guardMode,
    outerGuardMode,
    effectiveMode,
    legacyFallback,
    actionLevel,
    mismatch: actionLevel !== outerGuardMode,
    stricterThanOuter: actionRank[actionLevel] > actionRank[outerGuardMode],
  }
}

/**
 * Auxiliary layers that may be explicitly set to warn/enforce. Mirrors
 * security/promptfilter/profile.go guardAuxiliaryOriginEnforceable.
 */
export const promptGuardEnforceableAuxiliaryLayers: readonly string[] = ['tool_arguments', 'tool_output', 'system', 'developer', 'instructions']

export function promptGuardLayerIsEnforceableAuxiliary(layer: string): boolean {
  return promptGuardEnforceableAuxiliaryLayers.includes(layer)
}

/**
 * Whether a layer's threshold / strict_only overrides can take effect: the
 * current user and the enforceable auxiliary layers. Audit-only layers never
 * warn or block, so the editor does not offer overrides for them.
 */
export function promptGuardLayerAcceptsEnforcementOverrides(layer: string): boolean {
  return layer === 'current_user' || promptGuardLayerIsEnforceableAuxiliary(layer)
}

/** Returns a positive integer override, or undefined when unset/invalid. */
export function readOptionalPositiveInteger(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0 ? value : undefined
}

export function readPromptGuardStrictOnly(value: unknown): PromptGuardStrictOnlySetting {
  if (value === true) return 'true'
  if (value === false) return 'false'
  return 'default'
}

/**
 * Value to write for an optional override. The settings API merges the
 * submitted advanced config into the persisted document (JSON merge patch), so
 * clearing an override must send null to delete the stored key; omitting the
 * key would silently keep the previous value. Unset overrides are never written
 * as 0 or false.
 */
export function optionalOverrideValue<T extends number | boolean>(value: T | undefined): T | null {
  return value === undefined ? null : value
}

export function strictOnlySettingValue(setting: PromptGuardStrictOnlySetting): boolean | undefined {
  if (setting === 'true') return true
  if (setting === 'false') return false
  return undefined
}
