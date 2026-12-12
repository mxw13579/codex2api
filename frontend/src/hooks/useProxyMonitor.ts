import { useEffect, useMemo, useRef, useState } from 'react'
import { AdminAPIError, api } from '../api.ts'
import { createProxyMonitorReader, proxyExitControls, type ExitAction } from '../lib/accountProxyMonitor.ts'
import type { AccountRow, ProxyMonitorSnapshot } from '../types'

type MonitorNotice = {
  kind: 'saved' | 'conflict' | 'saveFailed'
  message?: string
}

type MonitorSelection = {
  id: number
  paused: boolean
  saving: boolean
  notice?: MonitorNotice
}

export function proxyMonitorSaveError(error: unknown): MonitorNotice {
  if (!(error instanceof AdminAPIError) || error.status !== 409) return { kind: 'saveFailed' }

  // The API also uses the raw response body as a fallback message.
  const { details, message } = error
  if (details && typeof details === 'object' && 'error' in details && details.error === message && message.trim()) {
    return { kind: 'conflict', message: message.trim() }
  }
  return { kind: 'conflict' }
}

export function isProxyMonitorAccount(account: AccountRow) {
  return (
    account.multi_proxy?.enabled === true &&
    !account.openai_responses_api &&
    !account.grok_api &&
    !account.claude_api &&
    !account.antigravity_api &&
    !account.kiro_api &&
    !account.opencode_api &&
    !account.agent_identity
  )
}

export function useProxyMonitor(accounts: AccountRow[], visible: boolean) {
  const [selection, setSelection] = useState<MonitorSelection | null>(null)
  const [detail, setDetail] = useState<AccountRow>()
  const [detailFailed, setDetailFailed] = useState(false)
  const writing = useRef(new Set<number>())
  const [snapshots, setSnapshots] = useState<Record<string, ProxyMonitorSnapshot>>()
  const [loading, setLoading] = useState(false)
  const [failed, setFailed] = useState(false)
  const refreshRef = useRef<(() => void) | null>(null)
  const unavailable = useRef(false)

  // Keep the batch stable across live row updates and reordering.
  const idsKey = useMemo(() => {
    if (!visible) return ''
    return accounts
      .filter(isProxyMonitorAccount)
      .map(row => row.id)
      .sort((a, b) => a - b)
      .join(',')
  }, [accounts, visible])
  const account = visible && selection
    ? accounts.find(row => row.id === selection.id && isProxyMonitorAccount(row))
    : undefined
  const detailId = account?.id
  const paused = !!account && !!selection?.paused
  const saving = !!account && !!selection?.saving
  const currentDetail = detail && detail.id === detailId ? detail : undefined
  const snapshot = detailId === undefined ? undefined : snapshots?.[detailId]
  const controls = useMemo(() => failed ? null : proxyExitControls(currentDetail, snapshot),
    [failed, currentDetail, snapshot])
  const disabled = paused || loading || failed || detailFailed || saving

  useEffect(() => {
    if (detailId === undefined) {
      setSelection(null)
      setDetail(undefined)
      setDetailFailed(false)
    }
  }, [detailId])

  useEffect(() => {
    if (!idsKey) {
      setSnapshots(undefined)
      setLoading(false)
      setFailed(unavailable.current)
      return
    }
    if (saving) return
    const read = createProxyMonitorReader(api, idsKey.split(',').map(Number), detailId)
    const interval = detailId === undefined ? 5000 : 3000
    let timer: number | undefined
    let current: AbortController | undefined

    const cancel = () => {
      window.clearTimeout(timer)
      current?.abort()
      current = undefined
    }

    const poll = async (forceDetail = false) => {
      if (document.hidden) return
      cancel()
      const request = new AbortController()
      current = request
      setLoading(detailId !== undefined)
      timer = window.setTimeout(() => request.abort(), 10000)
      try {
        const sample = await read(request.signal, forceDetail)
        if (current !== request) return
        setSnapshots(sample.snapshots)
        unavailable.current = false
        setFailed(false)
        if (sample.detail !== undefined) {
          setDetail(sample.detail ?? undefined)
          setDetailFailed(sample.detail === null)
        }
      } catch (error) {
        // A timeout still belongs to this request. Superseded requests are ignored.
        if (current !== request) return
        unavailable.current = error instanceof AdminAPIError && (error.status === 403 || error.status === 404)
        setFailed(true)
      } finally {
        if (current === request) {
          window.clearTimeout(timer)
          current = undefined
          setLoading(false)
          if (!paused && !unavailable.current && !document.hidden) {
            timer = window.setTimeout(poll, interval)
          }
        }
      }
    }

    const syncVisibility = () => {
      if (document.hidden || paused || unavailable.current) {
        cancel()
        setLoading(false)
      } else {
        void poll(true)
      }
    }
    refreshRef.current = () => void poll(true)
    document.addEventListener('visibilitychange', syncVisibility)
    syncVisibility()
    return () => {
      document.removeEventListener('visibilitychange', syncVisibility)
      refreshRef.current = null
      cancel()
    }
  }, [idsKey, detailId, selection, paused, saving])

  const apply = async (index: number, action: ExitAction) => {
    if (!selection || !controls || disabled || writing.current.has(selection.id) || document.hidden) return
    const patch = controls.patch(index, action)
    if (!patch) return
    const pending = { ...selection, saving: true }
    writing.current.add(selection.id)
    setSelection(pending)
    setDetail(undefined)
    let notice: MonitorNotice = { kind: 'saved' }
    try {
      await api.updateAccountScheduler(selection.id, patch)
    } catch (error) {
      notice = proxyMonitorSaveError(error)
    } finally {
      // Restart both reads on success, conflict or ambiguous failure. A reopened
      // dialog for this account also needs fresh data, but not the old notice.
      writing.current.delete(selection.id)
      setSelection(prev => prev?.id === selection.id
        ? { ...prev, saving: false, notice: prev === pending ? notice : undefined }
        : prev)
    }
  }

  return {
    account, snapshots, paused, loading, failed, detailFailed, saving,
    detail: currentDetail, controls, disabled, apply,
    notice: selection?.notice?.kind, conflictMessage: selection?.notice?.message,
    open: (row: AccountRow) => {
      setDetail(undefined)
      setDetailFailed(false)
      setSelection({ id: row.id, paused: false, saving: writing.current.has(row.id) })
    },
    close: () => setSelection(null),
    togglePause: () => setSelection(prev => prev && { ...prev, paused: !prev.paused }),
    refresh: () => refreshRef.current?.(),
  }
}
