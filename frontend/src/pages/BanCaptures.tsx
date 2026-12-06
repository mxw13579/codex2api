import { useCallback, useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Clock3,
  Copy,
  Download,
  Eye,
  FileArchive,
  Play,
  RefreshCw,
  Save,
  Search,
  ShieldAlert,
  Square,
  Trash2,
} from 'lucide-react'
import { api } from '../api'
import OpsTabs from '../components/OpsTabs'
import PageHeader from '../components/PageHeader'
import { StatTile } from '../components/StatTile'
import StateShell from '../components/StateShell'
import { useToast } from '../hooks/useToast'
import { formatBeijingTime } from '../utils/time'
import type {
  BanCaptureArchiveMeta,
  BanCapturePacketRecord,
  BanCaptureSettings,
  BanCaptureStatus,
} from '../types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = bytes
  let idx = 0
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024
    idx++
  }
  return `${v >= 100 || idx === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[idx]}`
}

function formatDurationSec(sec: number): string {
  if (!Number.isFinite(sec) || sec <= 0) return '0s'
  const m = Math.floor(sec / 60)
  const s = Math.floor(sec % 60)
  if (m <= 0) return `${s}s`
  return `${m}m ${s}s`
}

function splitCSV(text: string): string[] {
  return text
    .split(/[,，\n]/)
    .map((item) => item.trim())
    .filter(Boolean)
}

function splitAccountIDs(text: string): number[] {
  return splitCSV(text)
    .map((item) => Number(item))
    .filter((n) => Number.isInteger(n) && n > 0)
}

function prettyJSON(raw?: string): string {
  if (!raw) return ''
  try {
    return JSON.stringify(JSON.parse(raw), null, 2)
  } catch {
    return raw
  }
}

function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export default function BanCaptures() {
  const { t } = useTranslation()
  const { showToast } = useToast()

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [status, setStatus] = useState<BanCaptureStatus | null>(null)
  const [archives, setArchives] = useState<BanCaptureArchiveMeta[]>([])

  // Editable settings form state
  const [form, setForm] = useState<BanCaptureSettings | null>(null)
  const [endpointsText, setEndpointsText] = useState('')
  const [bodyKeywordsText, setBodyKeywordsText] = useState('')
  const [uaKeywordsText, setUaKeywordsText] = useState('')
  const [accountIDsText, setAccountIDsText] = useState('')
  const [sessionKeywordsText, setSessionKeywordsText] = useState('')
  const [saving, setSaving] = useState(false)
  const [arming, setArming] = useState(false)
  const [pruning, setPruning] = useState(false)

  // Archive list filters
  const [kindFilter, setKindFilter] = useState('all')
  const [searchQuery, setSearchQuery] = useState('')
  const [downloadingKey, setDownloadingKey] = useState<string | null>(null)

  // Packet inspector modal state
  const [inspectArchive, setInspectArchive] = useState<BanCaptureArchiveMeta | null>(null)
  const [inspectLoading, setInspectLoading] = useState(false)
  const [inspectRecords, setInspectRecords] = useState<BanCapturePacketRecord[]>([])
  const [inspectTotal, setInspectTotal] = useState(0)
  const [selectedIndex, setSelectedIndex] = useState<number>(0)
  const [fullRecord, setFullRecord] = useState<BanCapturePacketRecord | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [sideTab, setSideTab] = useState<'inbound' | 'outbound' | 'response'>('outbound')

  const hydrateForm = useCallback((settings: BanCaptureSettings) => {
    setForm(settings)
    setEndpointsText((settings.filter?.endpoints ?? []).join(', '))
    setBodyKeywordsText((settings.filter?.body_keywords ?? []).join(', '))
    setUaKeywordsText((settings.filter?.ua_keywords ?? []).join(', '))
    setAccountIDsText((settings.filter?.account_ids ?? []).join(', '))
    setSessionKeywordsText((settings.filter?.session_keywords ?? []).join(', '))
  }, [])

  const loadAll = useCallback(
    async (syncForm: boolean) => {
      try {
        const [st, arch] = await Promise.all([
          api.getBanCaptureStatus(),
          api.listBanCaptureArchives({ kind: kindFilter, q: searchQuery.trim() }),
        ])
        setStatus(st)
        setArchives(arch.archives ?? [])
        if (syncForm) {
          hydrateForm(st.settings)
        }
        setError(null)
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load ban captures')
      } finally {
        setLoading(false)
      }
    },
    [hydrateForm, kindFilter, searchQuery],
  )

  useEffect(() => {
    void loadAll(true)
  }, [loadAll])

  // Periodic background refresh of live stats & archives
  useEffect(() => {
    const timer = window.setInterval(() => {
      void loadAll(false)
    }, 10000)
    return () => window.clearInterval(timer)
  }, [loadAll])

  const handleSaveSettings = async () => {
    if (!form) return
    setSaving(true)
    try {
      const payload: BanCaptureSettings = {
        ...form,
        filter: {
          transport: form.filter?.transport || 'all',
          endpoints: splitCSV(endpointsText),
          body_keywords: splitCSV(bodyKeywordsText),
          ua_keywords: splitCSV(uaKeywordsText),
          account_ids: splitAccountIDs(accountIDsText),
          session_keywords: splitCSV(sessionKeywordsText),
        },
      }
      const updated = await api.updateBanCaptureSettings(payload)
      setStatus(updated)
      hydrateForm(updated.settings)
      showToast(t('ops.banCaptures.settingsSaved'), 'success')
      void loadAll(false)
    } catch (err) {
      showToast(err instanceof Error ? err.message : t('ops.banCaptures.settingsSaveFailed'), 'error')
    } finally {
      setSaving(false)
    }
  }

  const handleToggleArm = async () => {
    if (!status) return
    setArming(true)
    try {
      if (status.armed.active) {
        const res = await api.disarmBanCapture()
        setStatus(res.status)
        showToast(t('ops.banCaptures.disarmedToast'), 'success')
      } else {
        const res = await api.armBanCapture({
          minutes: form?.armed_window_minutes ?? status.settings.armed_window_minutes,
          reason: 'manual_admin',
        })
        setStatus(res.status)
        showToast(t('ops.banCaptures.armedToast'), 'success')
      }
      void loadAll(false)
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Operation failed', 'error')
    } finally {
      setArming(false)
    }
  }

  const handlePruneExpired = async () => {
    setPruning(true)
    try {
      const res = await api.pruneBanCaptureArchives()
      setStatus(res.status)
      showToast(t('ops.banCaptures.prunedToast', { count: res.pruned }), 'success')
      void loadAll(false)
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Prune failed', 'error')
    } finally {
      setPruning(false)
    }
  }

  const handleDownload = async (archive: BanCaptureArchiveMeta, format: 'jsonl' | 'zst') => {
    const key = `${archive.id}:${format}`
    setDownloadingKey(key)
    try {
      const blob = await api.downloadBanCaptureArchive(archive.id, format)
      const ext = format === 'zst' ? '.jsonl.zst' : '.jsonl'
      triggerBlobDownload(blob, `${archive.id}${ext}`)
    } catch (err) {
      showToast(err instanceof Error ? err.message : t('ops.banCaptures.downloadFailed'), 'error')
    } finally {
      setDownloadingKey(null)
    }
  }

  const handleDeleteArchive = async (archive: BanCaptureArchiveMeta) => {
    if (!window.confirm(t('ops.banCaptures.confirmDelete', { id: archive.id }))) {
      return
    }
    try {
      const res = await api.deleteBanCaptureArchive(archive.id)
      setStatus(res.status)
      showToast(t('ops.banCaptures.deletedToast'), 'success')
      void loadAll(false)
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Delete failed', 'error')
    }
  }

  const openInspector = async (archive: BanCaptureArchiveMeta) => {
    setInspectArchive(archive)
    setInspectRecords([])
    setInspectTotal(0)
    setSelectedIndex(0)
    setFullRecord(null)
    setSideTab('outbound')
    setInspectLoading(true)
    try {
      const pageRes = await api.getBanCaptureArchiveRecords(archive.id, { page: 1, pageSize: 100, previewBytes: 2048 })
      setInspectRecords(pageRes.records ?? [])
      setInspectTotal(pageRes.total ?? 0)
      if ((pageRes.records ?? []).length > 0) {
        void loadFullRecord(archive.id, 0)
      }
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Failed to open archive', 'error')
    } finally {
      setInspectLoading(false)
    }
  }

  const loadFullRecord = async (archiveID: string, index: number) => {
    setSelectedIndex(index)
    setDetailLoading(true)
    try {
      const res = await api.getBanCaptureArchiveRecord(archiveID, index)
      setFullRecord(res.record)
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Failed to load packet detail', 'error')
    } finally {
      setDetailLoading(false)
    }
  }

  const activeRecord = useMemo(() => {
    if (fullRecord) return fullRecord
    return inspectRecords[selectedIndex] ?? null
  }, [fullRecord, inspectRecords, selectedIndex])

  const handleCopyRecord = async () => {
    if (!activeRecord) return
    try {
      await navigator.clipboard.writeText(JSON.stringify(activeRecord, null, 2))
      showToast(t('ops.banCaptures.copySuccess'), 'success')
    } catch {
      showToast('Copy failed', 'error')
    }
  }

  return (
    <StateShell
      variant="page"
      loading={loading}
      error={error}
      onRetry={() => void loadAll(true)}
      loadingTitle={t('ops.loadingTitle')}
      loadingDescription={t('ops.loadingDesc')}
      errorTitle={t('ops.errorTitle')}
    >
      <>
        <PageHeader
          title={t('ops.banCaptures.title')}
          description={t('ops.banCaptures.description')}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant={status?.armed.active ? 'destructive' : 'default'}
                disabled={arming}
                onClick={() => void handleToggleArm()}
              >
                {status?.armed.active ? <Square className="size-3.5" /> : <Play className="size-3.5" />}
                {status?.armed.active ? t('ops.banCaptures.disarmNow') : t('ops.banCaptures.armNow')}
              </Button>
              <Button variant="outline" disabled={pruning} onClick={() => void handlePruneExpired()}>
                <Trash2 className="size-3.5" />
                {t('ops.banCaptures.pruneExpired')}
              </Button>
              <Button variant="outline" onClick={() => void loadAll(false)}>
                <RefreshCw className="size-3.5" />
                {t('common.refresh')}
              </Button>
            </div>
          }
        />
        <OpsTabs />

        {/* Runtime Status Tiles */}
        <div className="mb-5 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <StatTile
            label={t('ops.banCaptures.stats.recorder')}
            value={
              status?.settings.enabled
                ? t('ops.banCaptures.stats.recorderEnabled')
                : t('ops.banCaptures.stats.recorderDisabled')
            }
            sub={t('ops.banCaptures.stats.trackedMeta', {
              accounts: status?.stats.tracked_accounts ?? 0,
              records: status?.stats.rolling_records ?? 0,
              disk: formatBytes(status?.stats.rolling_disk_bytes ?? 0),
              raw: formatBytes(status?.stats.rolling_raw_bytes ?? 0),
            })}
            icon={<ShieldAlert className="size-4" />}
            tone={status?.settings.enabled ? 'success' : 'neutral'}
          />
          <StatTile
            label={t('ops.banCaptures.stats.armed')}
            value={
              status?.armed.active
                ? t('ops.banCaptures.stats.armedActive')
                : t('ops.banCaptures.stats.armedStandby')
            }
            sub={
              status?.armed.active
                ? t('ops.banCaptures.stats.armedMeta', {
                    remaining: formatDurationSec(status.armed.remaining_sec),
                    count: status.armed.captured_count,
                    mb: status.armed.captured_raw_mb.toFixed(1),
                  })
                : `${status?.settings.rolling_window_minutes ?? 10}m`
            }
            icon={<Play className="size-4" />}
            tone={status?.armed.active ? 'warning' : 'neutral'}
          />
          <StatTile
            label={t('ops.banCaptures.stats.archives')}
            value={String(status?.stats.archive_count ?? 0)}
            sub={t('ops.banCaptures.stats.archivesMeta', {
              ban: status?.stats.ban_archive_count ?? 0,
              cond: status?.stats.conditional_archive_count ?? 0,
              disk: formatBytes(status?.stats.archive_disk_bytes ?? 0),
            })}
            icon={<FileArchive className="size-4" />}
            tone="info"
          />
          <StatTile
            label={t('ops.banCaptures.stats.retention')}
            value={t('ops.banCaptures.stats.retentionDays', {
              days: status?.settings.archive_retention_days ?? 7,
            })}
            sub={t('ops.banCaptures.stats.retentionDir', {
              dir: status?.stats.storage_dir ?? '',
            })}
            icon={<Clock3 className="size-4" />}
            tone="neutral"
          />
        </div>

        {/* Policy Note Banner */}
        <div className="mb-5 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-[13px] text-amber-800 dark:text-amber-200">
          {t('ops.banCaptures.policyNote')}
        </div>

        {/* Settings Card */}
        {form && (
          <Card className="mb-6">
            <CardContent className="pt-5">
              <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-[15px] font-semibold">{t('ops.banCaptures.settingsTitle')}</h2>
                <Button size="sm" disabled={saving} onClick={() => void handleSaveSettings()}>
                  <Save className="size-3.5" />
                  {saving ? t('ops.banCaptures.saving') : t('ops.banCaptures.saveSettings')}
                </Button>
              </div>

              <div className="mb-4 flex flex-wrap items-center gap-6">
                <label className="inline-flex cursor-pointer items-center gap-2 text-[13px] font-medium">
                  <input
                    type="checkbox"
                    className="size-4 rounded border-border accent-primary"
                    checked={form.enabled}
                    onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
                  />
                  {t('ops.banCaptures.enabledLabel')}
                </label>
                <label className="inline-flex cursor-pointer items-center gap-2 text-[13px] font-medium">
                  <input
                    type="checkbox"
                    className="size-4 rounded border-border accent-primary"
                    checked={form.auto_arm_on_ban}
                    onChange={(e) => setForm({ ...form, auto_arm_on_ban: e.target.checked })}
                  />
                  {t('ops.banCaptures.autoArmLabel')}
                </label>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                  {t('ops.banCaptures.rollingWindowLabel')}
                  <Input
                    type="number"
                    min={1}
                    max={60}
                    value={form.rolling_window_minutes}
                    onChange={(e) => setForm({ ...form, rolling_window_minutes: Number(e.target.value) || 10 })}
                  />
                </label>
                <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                  {t('ops.banCaptures.globalMaxLabel')}
                  <Input
                    type="number"
                    min={1}
                    max={256}
                    value={form.global_rolling_max_gb}
                    onChange={(e) => setForm({ ...form, global_rolling_max_gb: Number(e.target.value) || 32 })}
                  />
                </label>
                <label className="flex flex-col gap-1 text-[12px] font-medium text-foreground">
                  {t('ops.banCaptures.retentionDaysLabel')}
                  <Input
                    type="number"
                    min={1}
                    max={90}
                    value={form.archive_retention_days}
                    onChange={(e) => setForm({ ...form, archive_retention_days: Number(e.target.value) || 7 })}
                  />
                </label>
                <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                  {t('ops.banCaptures.armedMinutesLabel')}
                  <Input
                    type="number"
                    min={1}
                    max={120}
                    value={form.armed_window_minutes}
                    onChange={(e) => setForm({ ...form, armed_window_minutes: Number(e.target.value) || 15 })}
                  />
                </label>
                <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                  {t('ops.banCaptures.armedMaxRecordsLabel')}
                  <Input
                    type="number"
                    min={10}
                    max={5000}
                    value={form.armed_max_records}
                    onChange={(e) => setForm({ ...form, armed_max_records: Number(e.target.value) || 500 })}
                  />
                </label>
                <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                  {t('ops.banCaptures.armedMaxMBLabel')}
                  <Input
                    type="number"
                    min={16}
                    max={8192}
                    value={form.armed_max_mb}
                    onChange={(e) => setForm({ ...form, armed_max_mb: Number(e.target.value) || 1024 })}
                  />
                </label>
                <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                  {t('ops.banCaptures.filterTransport')}
                  <Select
                    value={form.filter?.transport || 'all'}
                    onValueChange={(value) =>
                      setForm({ ...form, filter: { ...form.filter, transport: value } })
                    }
                    options={[
                      { value: 'all', label: t('ops.banCaptures.transportAll') },
                      { value: 'websocket', label: t('ops.banCaptures.transportWS') },
                      { value: 'http', label: t('ops.banCaptures.transportHTTP') },
                    ]}
                  />
                </label>
              </div>

              <div className="mt-4 border-t border-border pt-4">
                <div className="mb-2 text-[12px] font-semibold text-muted-foreground">
                  {t('ops.banCaptures.filterTitle')}
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                  <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                    {t('ops.banCaptures.filterEndpoints')}
                    <Input
                      value={endpointsText}
                      placeholder={t('ops.banCaptures.filterEndpointsPlaceholder')}
                      onChange={(e) => setEndpointsText(e.target.value)}
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                    {t('ops.banCaptures.filterBodyKeywords')}
                    <Input
                      value={bodyKeywordsText}
                      placeholder={t('ops.banCaptures.filterBodyPlaceholder')}
                      onChange={(e) => setBodyKeywordsText(e.target.value)}
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                    {t('ops.banCaptures.filterUAKeywords')}
                    <Input
                      value={uaKeywordsText}
                      placeholder={t('ops.banCaptures.filterUAPlaceholder')}
                      onChange={(e) => setUaKeywordsText(e.target.value)}
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                    {t('ops.banCaptures.filterAccountIDs')}
                    <Input
                      value={accountIDsText}
                      placeholder={t('ops.banCaptures.filterAccountIDsPlaceholder')}
                      onChange={(e) => setAccountIDsText(e.target.value)}
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-[12px] text-muted-foreground sm:col-span-2">
                    {t('ops.banCaptures.filterSessionKeywords')}
                    <Input
                      value={sessionKeywordsText}
                      onChange={(e) => setSessionKeywordsText(e.target.value)}
                    />
                  </label>
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {/* Archives List Card */}
        <Card>
          <CardContent className="pt-5">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-[15px] font-semibold">{t('ops.banCaptures.archivesTitle')}</h2>
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative w-64">
                  <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-muted-foreground" />
                  <Input
                    className="pl-8"
                    value={searchQuery}
                    placeholder={t('ops.banCaptures.searchPlaceholder')}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                </div>
                <Select
                  className="w-36"
                  value={kindFilter}
                  onValueChange={setKindFilter}
                  options={[
                    { value: 'all', label: t('ops.banCaptures.kindAll') },
                    { value: 'ban_freeze', label: t('ops.banCaptures.kindBan') },
                    { value: 'conditional', label: t('ops.banCaptures.kindConditional') },
                  ]}
                />
              </div>
            </div>

            {archives.length === 0 ? (
              <div className="rounded-xl border border-dashed border-border py-12 text-center">
                <FileArchive className="mx-auto mb-3 size-8 text-muted-foreground/60" />
                <div className="text-[14px] font-semibold">{t('ops.banCaptures.emptyTitle')}</div>
                <div className="mx-auto mt-1 max-w-lg text-[13px] text-muted-foreground">
                  {t('ops.banCaptures.emptyDesc', {
                    minutes: status?.settings.rolling_window_minutes ?? 10,
                  })}
                </div>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('ops.banCaptures.colTime')}</TableHead>
                      <TableHead>{t('ops.banCaptures.colType')}</TableHead>
                      <TableHead>{t('ops.banCaptures.colAccount')}</TableHead>
                      <TableHead className="text-right">{t('ops.banCaptures.colCount')}</TableHead>
                      <TableHead className="text-right">{t('ops.banCaptures.colSize')}</TableHead>
                      <TableHead className="text-right">{t('ops.banCaptures.colActions')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {archives.map((arch) => (
                      <TableRow key={arch.id}>
                        <TableCell className="whitespace-nowrap font-geist-mono text-[12px]">
                          <div>{formatBeijingTime(arch.created_at)}</div>
                          <div className="text-[11px] text-muted-foreground">
                            {t('ops.banCaptures.expiresAt', { time: formatBeijingTime(arch.expires_at) })}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant={arch.kind === 'ban_freeze' ? 'destructive' : 'secondary'}>
                            {arch.kind === 'ban_freeze'
                              ? t('ops.banCaptures.kindBan')
                              : t('ops.banCaptures.kindConditional')}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap items-center gap-1.5 text-[13px]">
                            {arch.account_id ? (
                              <span className="font-geist-mono font-semibold">#{arch.account_id}</span>
                            ) : null}
                            {arch.account_email ? (
                              <span className="text-muted-foreground">{arch.account_email}</span>
                            ) : null}
                            {arch.plan_type ? <Badge variant="outline">{arch.plan_type}</Badge> : null}
                            {arch.ban_code ? (
                              <Badge variant="destructive" className="font-geist-mono text-[11px]">
                                {arch.ban_code}
                              </Badge>
                            ) : null}
                          </div>
                          {arch.ban_message ? (
                            <div className="mt-0.5 max-w-md truncate text-[12px] text-muted-foreground" title={arch.ban_message}>
                              {arch.ban_message}
                            </div>
                          ) : arch.trigger_reason ? (
                            <div className="mt-0.5 text-[12px] text-muted-foreground">{arch.trigger_reason}</div>
                          ) : null}
                          {arch.linked_account_ids && arch.linked_account_ids.length > 0 && (
                            <div className="mt-0.5 text-[11px] text-amber-600 dark:text-amber-400">
                              {t('ops.banCaptures.linkedSeats', { ids: arch.linked_account_ids.join(', ') })}
                            </div>
                          )}
                        </TableCell>
                        <TableCell className="text-right font-geist-mono text-[13px] tabular-nums">
                          {arch.record_count}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right font-geist-mono text-[12px] tabular-nums">
                          <div>{formatBytes(arch.compressed_bytes)}</div>
                          <div className="text-[11px] text-muted-foreground">
                            {formatBytes(arch.raw_bytes)}
                          </div>
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <Button size="sm" variant="outline" onClick={() => void openInspector(arch)}>
                              <Eye className="size-3.5" />
                              {t('ops.banCaptures.inspect')}
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={downloadingKey === `${arch.id}:jsonl`}
                              onClick={() => void handleDownload(arch, 'jsonl')}
                            >
                              <Download className="size-3.5" />
                              {t('ops.banCaptures.downloadJsonl')}
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={downloadingKey === `${arch.id}:zst`}
                              onClick={() => void handleDownload(arch, 'zst')}
                            >
                              {t('ops.banCaptures.downloadZst')}
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="text-destructive hover:text-destructive"
                              onClick={() => void handleDeleteArchive(arch)}
                            >
                              <Trash2 className="size-3.5" />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Packet Inspector Dialog */}
        <Dialog open={Boolean(inspectArchive)} onOpenChange={(open) => !open && setInspectArchive(null)}>
          <DialogContent className="max-w-5xl">
            <DialogHeader>
              <DialogTitle className="font-geist-mono text-[15px]">
                {t('ops.banCaptures.inspectorTitle')} — {inspectArchive?.id}
              </DialogTitle>
              <DialogDescription>{t('ops.banCaptures.inspectorDesc')}</DialogDescription>
            </DialogHeader>

            {inspectLoading ? (
              <div className="py-12 text-center text-[13px] text-muted-foreground">
                {t('ops.banCaptures.loadingRecords')}
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                {/* Left: Captured Request Timeline */}
                <div className="max-h-[65vh] space-y-1.5 overflow-y-auto rounded-lg border border-border p-2 lg:col-span-4">
                  <div className="px-2 py-1 text-[11px] font-semibold text-muted-foreground">
                    Total: {inspectTotal}
                  </div>
                  {inspectRecords.map((rec, idx) => {
                    const isSelected = idx === selectedIndex
                    const isErr = (rec.response?.status_code ?? 0) >= 400
                    return (
                      <button
                        key={rec.id || idx}
                        type="button"
                        onClick={() => inspectArchive && void loadFullRecord(inspectArchive.id, idx)}
                        className={`w-full rounded-md border px-2.5 py-2 text-left transition-colors ${
                          isSelected
                            ? 'border-primary bg-primary/10'
                            : 'border-transparent hover:bg-muted/60'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1 text-[11px] font-geist-mono">
                          <span>#{rec.account_id} · {rec.transport || 'http'}</span>
                          <Badge variant={isErr ? 'destructive' : 'outline'} className="px-1.5 py-0 text-[10px]">
                            {rec.response?.status_code || 0}
                          </Badge>
                        </div>
                        <div className="mt-0.5 truncate text-[12px] font-medium">
                          {rec.endpoint || rec.outbound?.url || '/v1/responses'}
                        </div>
                        <div className="mt-0.5 flex items-center justify-between text-[11px] text-muted-foreground">
                          <span className="truncate">{rec.model || '-'}</span>
                          <span className="shrink-0">{rec.duration_ms}ms</span>
                        </div>
                        <div className="text-[10px] text-muted-foreground">
                          {formatBeijingTime(rec.captured_at)}
                        </div>
                      </button>
                    )
                  })}
                </div>

                {/* Right: Dual-View Packet Details */}
                <div className="flex max-h-[65vh] flex-col overflow-hidden rounded-lg border border-border lg:col-span-8">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/30 px-3 py-2">
                    <div className="flex items-center gap-1.5">
                      {(['inbound', 'outbound', 'response'] as const).map((tabKey) => (
                        <Button
                          key={tabKey}
                          size="sm"
                          variant={sideTab === tabKey ? 'default' : 'ghost'}
                          onClick={() => setSideTab(tabKey)}
                        >
                          {tabKey === 'inbound'
                            ? t('ops.banCaptures.tabInbound')
                            : tabKey === 'outbound'
                              ? t('ops.banCaptures.tabOutbound')
                              : t('ops.banCaptures.tabResponse')}
                        </Button>
                      ))}
                    </div>
                    <Button size="sm" variant="outline" disabled={!activeRecord} onClick={() => void handleCopyRecord()}>
                      <Copy className="size-3.5" />
                      {t('ops.banCaptures.copyJson')}
                    </Button>
                  </div>

                  <div className="flex-1 space-y-3 overflow-y-auto p-3 text-[12px]">
                    {detailLoading || !activeRecord ? (
                      <div className="py-8 text-center text-muted-foreground">
                        {t('ops.banCaptures.loadingRecords')}
                      </div>
                    ) : sideTab === 'response' ? (
                      <>
                        <div className="flex flex-wrap items-center gap-2 font-geist-mono">
                          <Badge variant={activeRecord.response.status_code >= 400 ? 'destructive' : 'outline'}>
                            HTTP {activeRecord.response.status_code}
                          </Badge>
                          {activeRecord.response.error_code && (
                            <Badge variant="destructive">{activeRecord.response.error_code}</Badge>
                          )}
                          <span>{activeRecord.duration_ms}ms</span>
                        </div>
                        <div>
                          <div className="mb-1 font-semibold text-muted-foreground">{t('ops.banCaptures.headers')}</div>
                          <pre className="max-h-40 overflow-auto rounded-md bg-muted/50 p-2.5 font-geist-mono text-[11px]">
                            {(activeRecord.response.headers ?? [])
                              .map((h) => `${h.key}: ${h.value}`)
                              .join('\n') || '(none)'}
                          </pre>
                        </div>
                        <div>
                          <div className="mb-1 font-semibold text-muted-foreground">{t('ops.banCaptures.body')}</div>
                          <pre className="max-h-72 overflow-auto rounded-md bg-muted/50 p-2.5 font-geist-mono text-[11px] whitespace-pre-wrap break-all">
                            {prettyJSON(activeRecord.response.error_body) || t('ops.banCaptures.noBody')}
                          </pre>
                        </div>
                      </>
                    ) : (
                      (() => {
                        const side = sideTab === 'inbound' ? activeRecord.inbound : activeRecord.outbound
                        return (
                          <>
                            <div className="flex flex-wrap items-center gap-2 font-geist-mono text-[11px] text-muted-foreground">
                              <span className="font-semibold text-foreground">{side.method || 'POST'}</span>
                              <span className="break-all">{side.url || activeRecord.endpoint || '-'}</span>
                              <span>({formatBytes(side.body_bytes)})</span>
                            </div>
                            {(side.integrity ||
                              side.body_truncated ||
                              (side.omitted_images ?? 0) > 0 ||
                              (side.omitted_encrypted ?? 0) > 0) && (
                              <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                                {side.integrity === 'ok' && (
                                  <span className="text-muted-foreground">{t('ops.banCaptures.integrityOk')}</span>
                                )}
                                {side.integrity && side.integrity !== 'ok' && (
                                  <Badge variant="destructive">
                                    {side.integrity === 'mismatch'
                                      ? t('ops.banCaptures.integrityMismatch')
                                      : side.integrity === 'missing_fragments'
                                        ? t('ops.banCaptures.integrityMissing')
                                        : side.integrity === 'read_error'
                                          ? t('ops.banCaptures.integrityReadError')
                                          : side.integrity}
                                  </Badge>
                                )}
                                {side.body_truncated && (
                                  <Badge
                                    variant="outline"
                                    className="border-amber-500/50 text-amber-700 dark:text-amber-300"
                                  >
                                    {t('ops.banCaptures.bodyTruncatedPrefix', {
                                      bytes: side.body_bytes.toLocaleString(),
                                    })}
                                  </Badge>
                                )}
                                {(side.omitted_images ?? 0) > 0 && (
                                  <span className="text-muted-foreground">
                                    {t('ops.banCaptures.omittedImages', {
                                      n: side.omitted_images,
                                      size: formatBytes(side.omitted_image_bytes ?? 0),
                                    })}
                                  </span>
                                )}
                                {(side.omitted_encrypted ?? 0) > 0 && (
                                  <span className="text-muted-foreground">
                                    {t('ops.banCaptures.omittedEncrypted', {
                                      n: side.omitted_encrypted,
                                      size: formatBytes(side.omitted_encrypted_bytes ?? 0),
                                    })}
                                  </span>
                                )}
                              </div>
                            )}
                            <div>
                              <div className="mb-1 font-semibold text-muted-foreground">{t('ops.banCaptures.headers')}</div>
                              <pre className="max-h-44 overflow-auto rounded-md bg-muted/50 p-2.5 font-geist-mono text-[11px]">
                                {(side.headers ?? []).map((h) => `${h.key}: ${h.value}`).join('\n') || '(none)'}
                              </pre>
                            </div>
                            <div>
                              <div className="mb-1 font-semibold text-muted-foreground">{t('ops.banCaptures.body')}</div>
                              <pre className="max-h-80 overflow-auto rounded-md bg-muted/50 p-2.5 font-geist-mono text-[11px] whitespace-pre-wrap break-all">
                                {prettyJSON(side.body) || t('ops.banCaptures.noBody')}
                              </pre>
                            </div>
                          </>
                        )
                      })()
                    )}
                  </div>
                </div>
              </div>
            )}
          </DialogContent>
        </Dialog>
      </>
    </StateShell>
  )
}
