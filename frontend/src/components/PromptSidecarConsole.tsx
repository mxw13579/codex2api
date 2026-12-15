import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import { parseLocalTemplateStatus } from '../lib/localTemplateStatus'
import type { LocalTemplateStatus } from '../types'
import { Button } from './ui/button'
import { Card, CardContent } from './ui/card'
import { Switch } from './ui/switch'

type Props = {
  templateBlockEnabled: boolean
  onTemplateBlockChange: (value: boolean) => void
  saving: boolean
  hasUnsavedError: boolean
}

export function PromptSidecarConsole({ templateBlockEnabled, onTemplateBlockChange, saving, hasUnsavedError }: Props) {
  const { t } = useTranslation()
  const [status, setStatus] = useState<LocalTemplateStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    setStatus(null)
    setLoading(true)
    if (saving) return
    const controller = new AbortController()
    api.getLocalTemplateStatus(controller.signal).then(result => {
      if (!controller.signal.aborted) setStatus(parseLocalTemplateStatus(result))
    }).catch(() => {
      if (!controller.signal.aborted) setStatus(null)
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false)
    })
    return () => controller.abort()
  }, [revision, saving])
  const metrics = status?.sidecar
  return <Card>
    <CardContent className="space-y-5">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h3 className="font-semibold">{t('promptFilter.templateBlockEnabled')}</h3>
          <p className="mt-1 text-sm text-muted-foreground">{t('promptFilter.help.templateBlockEnabled')}</p>
        </div>
        <Switch aria-label={t('promptFilter.templateBlockEnabled')}
          checked={templateBlockEnabled}
          onCheckedChange={onTemplateBlockChange}
          disabled={saving || hasUnsavedError} />
      </div>
      <div className="flex flex-wrap items-center justify-between gap-4 border-t pt-4 text-sm">
        <div role="status" className="flex flex-wrap gap-4 font-semibold">
          {loading ? t('common.loading') : !status ? t('promptFilter.sidecarConsole.unavailable') : <>
            <span>{status.enabled ? t('promptFilter.sidecarConsole.enabled') : t('promptFilter.sidecarConsole.disabled')}</span>
            <span className={status.healthy ? '' : 'text-destructive'}>
              {status.healthy ? t('promptFilter.sidecarConsole.ready') : t('promptFilter.sidecarConsole.notReady')}
            </span>
          </>}
        </div>
        <Button variant="outline" disabled={loading} onClick={() => setRevision(value => value + 1)}>{t('common.refresh')}</Button>
      </div>
      <div className="flex flex-wrap gap-4 text-sm tabular-nums">
        <span>{t('promptFilter.sidecarConsole.templateGroups')} {metrics?.template_groups ?? '-'}</span>
        <span>{t('promptFilter.sidecarConsole.templateFingerprints')} {metrics?.template_fingerprints ?? '-'}</span>
        <span>{t('promptFilter.sidecarConsole.templateChecks')} {metrics?.template_checks ?? '-'}</span>
        <span>{t('promptFilter.sidecarConsole.templateBlocks')} {metrics?.template_blocks ?? '-'}</span>
      </div>
      <p className="text-sm text-muted-foreground">{t('promptFilter.sidecarConsole.counters')}</p>
    </CardContent>
  </Card>
}
