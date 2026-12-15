function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

export function parseGuardV2Status(value: unknown) {
  if (!record(value) || value.protocol !== 'guard-v2' || value.policy_version !== 'local-v2-1' || value.mode !== 'v2') return null
  const { provider_ready, requests, provider_calls, incomplete, violations, quota } = value
  if (typeof provider_ready !== 'boolean' || !count(requests) || !count(provider_calls) ||
      !count(incomplete) || !count(violations) || !record(quota)) return null
  const { configured, in_flight, max_concurrent, rpm_limit, rpm_used, cooldown_seconds } = quota
  if (typeof configured !== 'boolean' || !count(in_flight) || !count(max_concurrent) ||
      !count(rpm_limit) || !count(rpm_used) || !count(cooldown_seconds)) return null

  // Keep only displayable fields, never arbitrary response properties.
  return {
    ready: provider_ready && configured,
    partial: incomplete > 0,
    requests, provider_calls, incomplete, violations,
    quota: configured ? { in_flight, max_concurrent, rpm_limit, rpm_used, cooldown_seconds } : null,
  }
}

export type GuardV2Snapshot = NonNullable<ReturnType<typeof parseGuardV2Status>>

export async function loadGuardV2Status(read: (signal: AbortSignal) => Promise<unknown>, signal: AbortSignal) {
  try {
    return parseGuardV2Status(await read(signal))
  } catch {
    return null
  }
}
