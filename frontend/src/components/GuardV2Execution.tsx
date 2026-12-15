import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/select'
import { api } from '../api'
import { modes, parseExecution, type Action, type Execution, type Rules } from '../lib/guardV2Execution'
import type { ProfileEditor } from '../lib/guardV2Profile'

export default function GuardV2Execution({ draft, filterEnabled }: { draft: ProfileEditor['profile'] | null; filterEnabled: boolean }) {
  const { t } = useTranslation()
  const label = (key: string) => t(`promptFilter.guardV2Execution.${key}`)
  const [open, setOpen] = useState(false)
  const [state, setState] = useState<Execution | null>(null)
  const [rules, setRules] = useState<Rules>('off')
  const [backend, setBackend] = useState<Execution['l1b']>('third_party')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const pending = useRef<AbortController | null>(null)
  useEffect(() => () => pending.current?.abort(), [])

  async function request(action?: Action) {
    if (pending.current) return
    const controller = new AbortController()
    pending.current = controller
    setBusy(true)
    setError('')
    try {
      const data = action ? await api.postGuardV2Execution(action, controller.signal) :
        await api.getGuardV2Execution(controller.signal)
      if (controller.signal.aborted) return
      const result = parseExecution(data, action)
      setState(result)
      setRules(result?.rules ?? 'off')
      if (!result) setError('unknown')
    } catch (err) {
      if (!controller.signal.aborted) {
        setState(null)
        const status = err && typeof err === 'object' && 'status' in err ? err.status : undefined
        setError(status === 412 ? 'filterOff' : status === 409 ? 'conflict' : 'unknown')
      }
    } finally {
      pending.current = null
      if (!controller.signal.aborted) setBusy(false)
    }
  }

  const draftReady = draft?.configured && draft.revision > 0 && draft.draft.slot_count === draft.available_slots
  const eligible = filterEnabled && state?.enabled && draftReady &&
    !(state.revision === draft.revision && state.rules === rules)
  function activate() {
    if (!eligible || !draft || pending.current) return
    if (window.confirm(`${label('draft')}: ${draft.revision} · L0: ${label(rules)}\n${label('warning')}`)) {
      void request({ action: 'activate', revision: draft.revision, rules, l1a: false, l1b: backend })
    }
  }

  return <details className="mt-4 border-t pt-3" onToggle={({ currentTarget }) => {
    setOpen(currentTarget.open)
    if (currentTarget.open) void request()
  }}>
    <summary className="cursor-pointer font-semibold">{label('title')}</summary>
    {open && <div className="mt-3 grid gap-3">
      <p className="text-muted-foreground">{label('conditions')}</p>
      <div className="flex flex-wrap items-center gap-3">
        <strong role="status">{busy ? t('common.loading') : error ? label(error) : !state?.enabled ? label('disabled') : !filterEnabled ? label('filterOff') : state.active ?
          `${label('active')}: ${state.revision} · L0: ${label(state.rules)} · L1-A: ${label('off')} · L1-B: ${label('third')}` :
          label('inactive')}</strong>
        <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void request()}>{label('refresh')}</Button>
      </div>
      {state && <p>{label('degraded')}: {state.degraded}</p>}
      <p className="text-muted-foreground">{label('failurePolicy')}</p>
      {draft?.configured && <p>{label('draft')}: {draft.revision}
        {state && state.revision !== draft.revision && ` · ${label('unapplied')}`}</p>}
      <div className="flex flex-wrap items-center gap-4">
        <div className="flex items-center gap-2">L0
          <Select aria-label="L0" className="w-auto" compact disabled={busy || !state?.enabled}
            value={rules} options={modes.map(value => ({ value, label: label(value) }))}
            onValueChange={value => setRules(value as Rules)} />
        </div>
        <label><input type="checkbox" disabled checked={false} /> {label('business')}</label>
        <div className="flex flex-wrap items-center gap-2">L1-B
          <Select aria-label="L1-B" className="w-auto" compact disabled={busy || !state?.enabled}
            value={backend} options={[{ value: 'third_party', label: label('third') }]}
            onValueChange={value => { if (value === 'third_party') setBackend(value) }} />
          <label className="text-muted-foreground"><input type="radio" disabled checked={false} /> {label('local')}</label>
        </div>
      </div>
      {!draftReady && <p>{label('needsDraft')}</p>}
      <p className="text-amber-700 dark:text-amber-400">{label('warning')}</p>
      <div className="flex flex-wrap gap-2">
        <Button type="button" size="sm" disabled={busy || !eligible}
          onClick={activate}>{label('activate')}</Button>
        <Button type="button" size="sm" variant="outline" disabled={busy || state?.active === false}
          onClick={() => void request({ action: 'deactivate' })}>{label('deactivate')}</Button>
      </div>
      <p className="text-muted-foreground">{label('scope')}</p>
    </div>}
  </details>
}
