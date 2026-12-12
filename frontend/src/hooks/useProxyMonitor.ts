import { useEffect, useMemo, useRef, useState } from 'react'
import { AdminAPIError, api } from '../api'
import type { AccountRow, ProxyMonitorSnapshot } from '../types'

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
  const [detail, setDetail] = useState<{ id: number; paused: boolean } | null>(null)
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
  const account = visible && detail
    ? accounts.find(row => row.id === detail.id && isProxyMonitorAccount(row))
    : undefined
  const detailId = account?.id
  const paused = !!account && !!detail?.paused

  useEffect(() => {
    if (detail && detailId === undefined) setDetail(null)
  }, [detail, detailId])

  useEffect(() => {
    if (!idsKey) {
      setSnapshots(undefined)
      setLoading(false)
      setFailed(unavailable.current)
      return
    }
    const ids = idsKey.split(',').map(Number)
    const interval = detailId === undefined ? 5000 : 3000
    let timer: number | undefined
    let current: AbortController | undefined

    const cancel = () => {
      window.clearTimeout(timer)
      current?.abort()
      current = undefined
    }

    const poll = async () => {
      if (document.hidden) return
      cancel()
      const request = new AbortController()
      current = request
      setLoading(detailId !== undefined)
      timer = window.setTimeout(() => request.abort(), 10000)
      try {
        const response = await api.getAccountProxyMonitor(ids, request.signal)
        if (current !== request) return
        setSnapshots(response.accounts)
        unavailable.current = false
        setFailed(false)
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
        void poll()
      }
    }
    refreshRef.current = poll
    document.addEventListener('visibilitychange', syncVisibility)
    syncVisibility()
    return () => {
      document.removeEventListener('visibilitychange', syncVisibility)
      refreshRef.current = null
      cancel()
    }
  }, [idsKey, detailId, paused])

  return {
    account, snapshots, paused, loading, failed,
    open: (row: AccountRow) => setDetail({ id: row.id, paused: false }),
    close: () => setDetail(null),
    togglePause: () => setDetail(prev => prev && { ...prev, paused: !prev.paused }),
    refresh: () => refreshRef.current?.(),
  }
}
