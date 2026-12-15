import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import { keywordCounts, keywordDraft, keywordLines, keywordOutcome, keywordPatch } from '../lib/keywordPreblock'
import type { KeywordHit, KeywordStats } from '../lib/keywordPreblock'
import type { AdvancedConfigPatch } from '../types'
import { getErrorMessage } from '../utils/error'
import { Button } from './ui/button'
import { Input } from './ui/input'
import { Select } from './ui/select'

const area = 'mt-1 block w-full rounded-md border bg-background p-2 text-sm text-foreground'

function Stats() {
  const { t } = useTranslation(undefined, { keyPrefix: 'promptFilter.keywordPreblock' })
  const [stats, setStats] = useState<KeywordStats | null>(null)
  const [failed, setFailed] = useState(false)
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    setFailed(false)
    setStats(null)
    api.getKeywordPreblockStats(controller.signal).then(data => {
      if (!controller.signal.aborted) setStats(data)
    }).catch(() => {
      if (!controller.signal.aborted) setFailed(true)
    })
    return () => controller.abort()
  }, [revision])
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-3">
      <div aria-live="polite">
        <p className="text-muted-foreground">{t('window')}</p>
        {failed ? t('unavailable') : stats ? t('stats', stats) : '…'}
      </div>
      <Button type="button" size="sm" variant="outline" onClick={() => setRevision(n => n + 1)}>{t('refresh')}</Button>
    </div>
  )
}

export default function KeywordPreblockEditor({ value, enabled, disabled, onPatch }: {
  value: unknown
  enabled: boolean
  disabled: boolean
  onPatch: (patch: AdvancedConfigPatch) => void
}) {
  const { t } = useTranslation(undefined, { keyPrefix: 'promptFilter.keywordPreblock' })
  const draft = useMemo(() => keywordDraft(value), [value])
  const counts = useMemo(() => keywordCounts(draft), [draft])
  const [text, setText] = useState('')
  const [testing, setTesting] = useState(false)
  const [result, setResult] = useState<{ key: string; hit?: KeywordHit; error?: string }>()
  const key = JSON.stringify([draft, text])
  const hit = result?.key === key ? result.hit : undefined
  const modes = ['off', 'shadow', 'block'].map(mode => ({ label: t(`mode.${mode}`), value: mode }))
  if (!modes.some(option => option.value === draft.mode)) modes.push({ label: draft.mode, value: draft.mode })

  async function testDraft() {
    setTesting(true)
    setResult(undefined)
    try {
      setResult({ key, hit: await api.testKeywordPreblock(draft, text) })
    } catch (error) {
      setResult({ key, error: getErrorMessage(error) })
    } finally {
      setTesting(false)
    }
  }

  return (
    <section className="space-y-3 rounded-xl border p-4 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">{t('title')}</h3>
        <Select aria-label={t('title')} disabled={disabled} value={draft.mode} options={modes}
          onValueChange={mode => onPatch(keywordPatch('mode', mode))} />
      </div>
      <p className="rounded-md border border-[hsl(var(--warning))]/30 bg-[hsl(var(--warning-bg))] p-3 text-xs leading-5">
        {t('warning')} {!enabled && <strong>{t('inactive')}</strong>}
      </p>
      <fieldset disabled={disabled} className="min-w-0 space-y-3">
        <label className="block">{t('phrases')}
          <textarea rows={4} className={area} value={draft.phrases.join('\n')}
            onChange={e => onPatch(keywordPatch('phrases', keywordLines(e.target.value)))} />
        </label>
        <p className="text-xs text-muted-foreground">{t('groups')}</p>
        {draft.groups.map((group, index) => {
          const update = (patch: Partial<typeof group>) => onPatch(keywordPatch('groups',
            draft.groups.map((item, i) => i === index ? { ...item, ...patch } : item)))
          return (
            <div key={index} className="space-y-2 rounded-lg border p-3">
              <div className="flex items-center gap-2">
                <Input aria-label={t('id')} placeholder={t('id')} value={group.id} onChange={e => update({ id: e.target.value })} />
                <Button type="button" size="sm" variant="outline" onClick={() => onPatch(keywordPatch('groups', draft.groups.filter((_, i) => i !== index)))}>{t('remove')}</Button>
              </div>
              <textarea aria-label={t('groups')} rows={3} className={area} value={group.all.join('\n')}
                onChange={e => update({ all: keywordLines(e.target.value) })} />
            </div>
          )
        })}
        <Button type="button" variant="outline" size="sm" onClick={() => onPatch(keywordPatch('groups', [...draft.groups, { id: '', all: [] }]))}>{t('add')}</Button>
        <p className="text-xs text-muted-foreground">{t('counts', counts)}</p>
        <label className="block border-t pt-3">{t('sample')}
          <textarea rows={3} className={area} value={text} onChange={e => setText(e.target.value)} />
        </label>
        <Button type="button" size="sm" variant="outline" disabled={testing || !text.trim()} onClick={testDraft}>{testing ? '…' : t('test')}</Button>
        <div role="status" className="break-words">
          {result?.key === key && result.error && <span className="text-destructive">{result.error}</span>}
          {hit && <span>{t(`result.${keywordOutcome(hit)}`)} {hit.matched && <>
            · {hit.source} · {hit.group_id ? t('groupHit', { id: hit.group_id }) : t('phraseHit', { index: hit.phrase_index })}
          </>}</span>}
        </div>
      </fieldset>
      <Stats />
    </section>
  )
}
