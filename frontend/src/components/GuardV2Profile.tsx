import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { api } from '../api'
import {
  parseProfile, profileEditor, profileFields, profileLimits, profileUpdate, saveProfile, type ProfileEditor,
} from '../lib/guardV2Profile'

export default function GuardV2Profile({ onDraft }: { onDraft: (profile: ProfileEditor['profile'] | null) => void }) {
  const { t } = useTranslation()
  const label = (key: string) => t(`promptFilter.guardV2Profile.${key}`)
  const pending = useRef<AbortController | null>(null)
  const [busy, setBusy] = useState(false)
  const [editor, setEditor] = useState<ProfileEditor | null>(null)
  const [message, setMessage] = useState('')
  useEffect(() => () => pending.current?.abort(), [])

  async function request(action: 'load' | 'save') {
    if (pending.current) return
    const controller = new AbortController()
    pending.current = controller
    const { signal } = controller
    onDraft(null)
    setBusy(true)
    setMessage('')
    try {
      if (action === 'save' && editor) {
        const result = await saveProfile(editor, update => api.putGuardV2Profile(update, signal))
        if (signal.aborted) return
        setEditor(result.editor)
        if (result.message === 'saved') onDraft(result.editor.profile)
        setMessage(result.message)
      } else {
        const profile = parseProfile(await api.getGuardV2Profile(signal))
        if (signal.aborted) return
        if (profile) {
          setEditor(profileEditor(profile))
          onDraft(profile)
        } else setMessage('unavailable')
      }
    } catch {
      if (!signal.aborted) setMessage('unavailable')
    } finally {
      pending.current = null
      if (!signal.aborted) setBusy(false)
    }
  }

  const valid = editor && profileUpdate(editor.profile.revision, editor.inputs)
  return (
    <details className="mt-4 border-t pt-3" onToggle={({ currentTarget }) => {
      if (currentTarget.open && !editor) void request('load')
    }}>
      <summary className="cursor-pointer font-semibold">{label('title')}</summary>
      <p className="mt-2 text-muted-foreground">{label('notice')}</p>
      {editor && <>
        <p className="mt-1">{label(editor.profile.storage === 'sqlite' ? 'sqlite' : 'memory')}</p>
        <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1">
          <span>{t('promptFilter.guardV2Execution.draft')}: {editor.profile.revision}</span>
          <span>{label('model')}: {editor.profile.draft.model}</span>
          <span>{label('available')}: {editor.profile.available_slots}</span>
          <span>{label(editor.profile.configured ? 'configured' : 'initial')}</span>
        </div>
        <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {profileFields.map(key => {
            const [min, max] = profileLimits[key]
            return <label key={key} className="grid gap-1">
              {label(key)} ({min}–{max})
              <input className="min-w-0 rounded-md border bg-background px-3 py-2 tabular-nums"
                type="number" inputMode="numeric" min={min} max={max} step={1} required disabled={busy}
                value={editor.inputs[key]} onChange={event => {
                  onDraft(null)
                  setEditor({ ...editor, inputs: { ...editor.inputs, [key]: event.currentTarget.value } })
                  setMessage('')
                }} />
            </label>
          })}
        </div>
        {Number(editor.inputs.slot_count) > editor.profile.available_slots &&
          <p className="mt-2 text-amber-700 dark:text-amber-400">{label('notReady')}</p>}
        {editor.conflict && <p role="alert" className="mt-2 text-destructive">{label('conflict')}</p>}
      </>}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        {editor && <Button type="button" size="sm" disabled={busy || !valid || editor.conflict}
          onClick={() => void request('save')}>{label('save')}</Button>}
        <Button type="button" size="sm" variant="outline" disabled={busy}
          onClick={() => void request('load')}>{label(editor ? 'reload' : 'retry')}</Button>
        <span role="status">{busy ? t('common.loading') : editor && !valid ? label('invalid') :
          message && message !== 'conflict' ? label(message) : null}</span>
      </div>
    </details>
  )
}
