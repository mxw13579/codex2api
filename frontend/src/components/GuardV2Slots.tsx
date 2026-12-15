import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { api } from '../api'
import { counters, parseSlots, type Slot, type SlotSnapshot, type SlotUpdate } from '../lib/guardV2Slots'

export default function GuardV2Slots() {
  const { t } = useTranslation()
  const label = (key: string) => t(`promptFilter.guardV2Slots.${key}`)
  const [snapshot, setSnapshot] = useState<SlotSnapshot | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const pending = useRef<AbortController | null>(null)
  useEffect(() => () => pending.current?.abort(), [])

  async function request(update?: SlotUpdate) {
    if (pending.current) return
    const controller = new AbortController()
    pending.current = controller
    setBusy(true)
    setError('')
    try {
      const data = update ? await api.postGuardV2Slot(update, controller.signal) :
        await api.getGuardV2Slots(controller.signal)
      if (controller.signal.aborted) return
      const next = parseSlots(data, update)
      setSnapshot(next)
      if (!next) setError('unavailable')
    } catch (err) {
      if (controller.signal.aborted) return
      setSnapshot(null)
      setError(err && typeof err === 'object' && 'status' in err && err.status === 409 ? 'conflict' : 'unavailable')
    } finally {
      pending.current = null
      if (!controller.signal.aborted) setBusy(false)
    }
  }

  const enabledCount = snapshot?.slots.filter(row => row.enabled).length
  const last = (row: Slot) => row.enabled && enabledCount === 1
  function toggle(row: Slot) {
    if (!snapshot || pending.current || last(row)) return
    const message = t(`promptFilter.guardV2Slots.${row.enabled ? 'confirmDisable' : 'confirmEnable'}`, { slot: row.slot })
    if (window.confirm(message)) {
      void request({ generation: snapshot.generation, revision: snapshot.revision, slot: row.slot, enabled: !row.enabled })
    }
  }

  return <details className="mt-4 min-w-0 border-t pt-3" onToggle={({ currentTarget }) => {
    if (currentTarget.open) void request()
  }}>
    <summary className="cursor-pointer font-semibold">{label('title')}</summary>
    <div className="mt-3 grid min-w-0 gap-3">
      <p className="text-muted-foreground">{label('scope')}</p>
      <div className="flex flex-wrap items-center gap-3">
        <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void request()}>{label('reload')}</Button>
        <span role="status">{busy ? t('common.loading') : error ? label(error) : ''}</span>
      </div>
      {snapshot && <div className="overflow-x-auto">
        <table className="w-full whitespace-nowrap text-start tabular-nums" aria-label={label('title')}>
          <thead><tr>{['slot', 'state', ...counters, 'action'].map(key =>
            <th key={key} scope="col" className="px-2 py-1 text-start">{label(key)}</th>)}</tr></thead>
          <tbody>{snapshot.slots.map(row => <tr key={row.slot} className="border-t">
            <th scope="row" className="px-2 text-start">{row.slot}</th>
            <td className="px-2">{label(row.enabled ? 'enabled' : 'disabled')}</td>
            {counters.map(key => <td key={key} className="px-2">{row[key]}</td>)}
            <td className="px-2 py-1"><Button type="button" size="sm" variant="outline"
              disabled={busy || last(row)} onClick={() => toggle(row)}>
              {label(row.enabled ? 'disable' : 'enable')}
            </Button></td>
          </tr>)}</tbody>
        </table>
      </div>}
    </div>
  </details>
}
