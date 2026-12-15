import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import GuardV2Profile from './GuardV2Profile'
import GuardV2Slots from './GuardV2Slots'
import GuardV2Execution from './GuardV2Execution'
import type { ProfileEditor } from '../lib/guardV2Profile'
import { loadGuardV2Status, type GuardV2Snapshot } from '../lib/guardV2Status'
import { Button } from '@/components/ui/button'

export default function GuardV2Status({ filterEnabled }: { filterEnabled: boolean }) {
  const { t } = useTranslation()
  const pending = useRef<AbortController | null>(null)
  const [snapshot, setSnapshot] = useState<GuardV2Snapshot | null>(null)
  const [draft, setDraft] = useState<ProfileEditor['profile'] | null>(null)
  const [loading, setLoading] = useState(false)

  useEffect(() => () => pending.current?.abort(), [])

  async function refresh() {
    pending.current?.abort()
    const controller = new AbortController()
    pending.current = controller
    setSnapshot(null)
    setLoading(true)
    const result = await loadGuardV2Status(api.getGuardV2Status, controller.signal)
    if (controller.signal.aborted) return
    setSnapshot(result)
    setLoading(false)
  }

  const quota = snapshot?.quota
  return (
    <details className="rounded-xl border bg-card p-4 text-sm" onToggle={({ currentTarget, target }) => {
      if (target !== currentTarget) return
      if (currentTarget.open) void refresh()
      else {
        pending.current?.abort()
        setSnapshot(null)
        setLoading(false)
      }
    }}>
      <summary className="cursor-pointer font-semibold">{t('promptFilter.guardV2.title')}</summary>
      <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
        <p role="status">
          {loading ? t('common.loading') : !snapshot ? t('promptFilter.guardV2.unavailable') :
            snapshot.ready ? t('promptFilter.guardV2.ready') : t('promptFilter.guardV2.notReady')}
        </p>
        <Button type="button" size="sm" variant="outline" disabled={loading} onClick={() => void refresh()}>
          {t('common.refresh')}
        </Button>
      </div>
      {snapshot && <>
        <h3 className="mt-4 font-medium">{t('promptFilter.guardV2.process')}</h3>
        {snapshot.partial && <p className="mt-1 text-amber-700 dark:text-amber-400">{t('promptFilter.guardV2.partial')}</p>}
        <dl className="mt-2 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {(['requests', 'provider_calls', 'incomplete', 'violations'] as const).map(key => (
            <div key={key}>
              <dt className="text-muted-foreground">{t(`promptFilter.guardV2.${key}`)}</dt>
              <dd className="font-semibold tabular-nums">{snapshot[key]}</dd>
            </div>
          ))}
        </dl>
        <h3 className="mt-4 font-medium">{t('promptFilter.guardV2.quota')}</h3>
        {quota ? <dl className="mt-2 grid gap-3 tabular-nums sm:grid-cols-3">
          <div><dt className="text-muted-foreground">{t('promptFilter.guardV2.concurrent')}</dt><dd>{quota.in_flight} / {quota.max_concurrent}</dd></div>
          <div><dt className="text-muted-foreground">{t('promptFilter.guardV2.rpm')}</dt><dd>{quota.rpm_used} / {quota.rpm_limit}</dd></div>
          <div><dt className="text-muted-foreground">{t('promptFilter.guardV2.cooldown')}</dt><dd>{quota.cooldown_seconds}</dd></div>
        </dl> : <p className="mt-1 text-muted-foreground">{t('promptFilter.guardV2.unconfigured')}</p>}
      </>}
      <GuardV2Profile onDraft={setDraft} />
      <GuardV2Execution draft={draft} filterEnabled={filterEnabled} />
      <GuardV2Slots />
    </details>
  )
}
