export const counters = ['calls', 'in_flight', 'http_ok', 'failed', 'cancelled'] as const
export type Slot = { slot: number; enabled: boolean } & Record<typeof counters[number], number>
export type SlotSnapshot = { generation: string; revision: number; slots: Slot[] }
export type SlotUpdate = Omit<SlotSnapshot, 'slots'> & Pick<Slot, 'slot' | 'enabled'>

function validVersion({ generation, revision }: Omit<SlotSnapshot, 'slots'>) {
  return typeof generation === 'string' && /^[a-f0-9]{32}$/.test(generation) &&
    Number.isInteger(revision) && revision >= 0 && revision <= 2147483647
}

export function parseSlots(value: unknown, update?: SlotUpdate): SlotSnapshot | null {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 3) return null
  const { generation, revision, slots } = value as SlotSnapshot
  if (!validVersion({ generation, revision }) || !Array.isArray(slots) || slots.length < 1 || slots.length > 64) return null
  for (const [i, row] of slots.entries()) {
    if (!row || typeof row !== 'object' || Array.isArray(row) || Object.keys(row).length !== 7 ||
        row.slot !== i + 1 || typeof row.enabled !== 'boolean' ||
        counters.some(k => !Number.isSafeInteger(row[k]) || row[k] < 0) ||
        row.calls !== row.in_flight + row.http_ok + row.failed + row.cancelled) return null
  }
  if (!slots.some(row => row.enabled)) return null
  // The UI only submits actual changes, never idempotent writes.
  if (update && (generation !== update.generation || revision !== update.revision + 1 ||
      slots[update.slot - 1]?.enabled !== update.enabled)) return null
  return { generation, revision, slots }
}

export function slotBody({ generation, revision, slot, enabled }: SlotUpdate) {
  if (!validVersion({ generation, revision }) || !Number.isInteger(slot) || slot < 1 || slot > 64 ||
      typeof enabled !== 'boolean') throw new Error('Invalid slot update')
  return JSON.stringify({ generation, revision, slot, enabled })
}
