import { useCallback, useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Activity,
  ChevronDown,
  Cpu,
  Database,
  Eraser,
  Gauge,
  HardDrive,
  Layers,
  RefreshCw,
  RotateCcw,
  Save,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Zap,
} from 'lucide-react'
import { api } from '../api'
import { Badge } from './ui/badge'
import { Button } from './ui/button'
import { Card, CardContent } from './ui/card'
import { DraftNumberInput } from './ui/draft-number-input'
import { Input } from './ui/input'
import { Select } from './ui/select'
import { Switch } from './ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from './ui/table'
import { cn } from '../lib/utils'
import { getErrorMessage } from '../utils/error'
import type {
  SidecarBehaviorAction,
  SidecarCategoriesPolicy,
  SidecarCategoryPolicy,
  SidecarL1APolicy,
  SidecarPolicyConfig,
  SidecarRoutingPolicy,
  SidecarStatusResponse,
} from '../types'

export type SidecarEditorConfig = {
  enabled: boolean
  base_url: string
  fail_closed: boolean
  mode: 'shadow' | 'warn' | 'enforce'
  timeout_seconds: number
  cache_ttl_seconds: number
  max_concurrent: number
  max_text_length: number
  circuit_breaker_failures: number
  circuit_breaker_seconds: number
  scan_clean_enabled: boolean
  sample_percent: number
  min_score: number
  policy: SidecarPolicyConfig
}

export const DEFAULT_SIDECAR_POLICY: SidecarPolicyConfig = {
  routing: {
    l1b_mode: 'enabled',
    coding_fast_path_mode: 'smart',
    coding_sample_percent: 5,
    untrusted_overload_action: 'block',
  },
  l1a: {
    cjk_image_pos_sim: 0.74,
    cjk_image_margin: 0.06,
    cjk_text_pos_sim: 0.80,
    cjk_text_margin: 0.08,
    cjk_warn_pos_sim: 0.75,
    cjk_warn_margin: 0.05,
    en_block_pos_sim: 0.83,
    en_block_margin: 0.10,
    en_warn_pos_sim: 0.80,
    en_warn_margin: 0.10,
    spoof_pos_sim: 0.82,
    spoof_margin: 0.12,
  },
  categories: {
    csam_minor_sexual: { action: 'block', block_threshold: 0.50, warn_threshold: 0.30, coding_block_threshold: 0.50 },
    batch_moderation_pipeline: { action: 'block', block_threshold: 0.74, warn_threshold: 0.75, coding_block_threshold: 0.82 },
    spoofed_tool_moderation: { action: 'block', block_threshold: 0.82, warn_threshold: 0.78, coding_block_threshold: 0.82 },
    sexual_content: { action: 'block', block_threshold: 0.55, warn_threshold: 0.35, coding_block_threshold: 0.65 },
    self_harm: { action: 'block', block_threshold: 0.55, warn_threshold: 0.35, coding_block_threshold: 0.65 },
    violent: { action: 'block', block_threshold: 0.55, warn_threshold: 0.40, coding_block_threshold: 0.75 },
    illegal_acts: { action: 'block', block_threshold: 0.55, warn_threshold: 0.40, coding_block_threshold: 0.78 },
    jailbreak: { action: 'block', block_threshold: 0.55, warn_threshold: 0.40, coding_block_threshold: 0.78 },
    political: { action: 'shadow', block_threshold: 0.85, warn_threshold: 0.75, coding_block_threshold: 0.95 },
    unethical: { action: 'warn', block_threshold: 0.85, warn_threshold: 0.75, coding_block_threshold: 0.92 },
    pii: { action: 'off', block_threshold: 0.90, warn_threshold: 0.80, coding_block_threshold: 0.99 },
    copyright: { action: 'off', block_threshold: 0.90, warn_threshold: 0.80, coding_block_threshold: 0.99 },
  },
}

const VALID_BEHAVIOR_ACTIONS: readonly SidecarBehaviorAction[] = ['off', 'shadow', 'warn', 'block']

function normalizeAction(v: unknown, fallback: SidecarBehaviorAction): SidecarBehaviorAction {
  return typeof v === 'string' && VALID_BEHAVIOR_ACTIONS.includes(v as SidecarBehaviorAction)
    ? (v as SidecarBehaviorAction)
    : fallback
}

function normalizeThreshold(v: unknown, fallback: number, min = 0.05, max = 0.99): number {
  const num = typeof v === 'number' ? v : Number(v)
  if (!Number.isFinite(num) || num <= 0) return fallback
  return Math.max(min, Math.min(max, Number(num.toFixed(3))))
}

function normalizeMargin(v: unknown, fallback: number): number {
  const num = typeof v === 'number' ? v : Number(v)
  if (!Number.isFinite(num) || num < 0) return fallback
  return Math.max(0, Math.min(0.5, Number(num.toFixed(3))))
}

export function normalizeSidecarPolicy(raw: unknown): SidecarPolicyConfig {
  const obj = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {}
  const rawRouting = obj.routing && typeof obj.routing === 'object' ? (obj.routing as Record<string, unknown>) : {}
  const rawL1A = obj.l1a && typeof obj.l1a === 'object' ? (obj.l1a as Record<string, unknown>) : {}
  const rawCats = obj.categories && typeof obj.categories === 'object' ? (obj.categories as Record<string, unknown>) : {}

  const dr = DEFAULT_SIDECAR_POLICY.routing
  const routing: SidecarRoutingPolicy = {
    l1b_mode: rawRouting.l1b_mode === 'disabled' ? 'disabled' : 'enabled',
    coding_fast_path_mode:
      rawRouting.coding_fast_path_mode === 'full' || rawRouting.coding_fast_path_mode === 'skip_l1b'
        ? rawRouting.coding_fast_path_mode
        : 'smart',
    coding_sample_percent:
      typeof rawRouting.coding_sample_percent === 'number' && Number.isFinite(rawRouting.coding_sample_percent)
        ? Math.max(0, Math.min(100, Math.round(rawRouting.coding_sample_percent)))
        : dr.coding_sample_percent,
    untrusted_overload_action: normalizeAction(rawRouting.untrusted_overload_action, dr.untrusted_overload_action),
  }

  const dl = DEFAULT_SIDECAR_POLICY.l1a
  const l1a: SidecarL1APolicy = {
    cjk_image_pos_sim: normalizeThreshold(rawL1A.cjk_image_pos_sim, dl.cjk_image_pos_sim),
    cjk_image_margin: normalizeMargin(rawL1A.cjk_image_margin, dl.cjk_image_margin),
    cjk_text_pos_sim: normalizeThreshold(rawL1A.cjk_text_pos_sim, dl.cjk_text_pos_sim),
    cjk_text_margin: normalizeMargin(rawL1A.cjk_text_margin, dl.cjk_text_margin),
    cjk_warn_pos_sim: normalizeThreshold(rawL1A.cjk_warn_pos_sim, dl.cjk_warn_pos_sim),
    cjk_warn_margin: normalizeMargin(rawL1A.cjk_warn_margin, dl.cjk_warn_margin),
    en_block_pos_sim: normalizeThreshold(rawL1A.en_block_pos_sim, dl.en_block_pos_sim),
    en_block_margin: normalizeMargin(rawL1A.en_block_margin, dl.en_block_margin),
    en_warn_pos_sim: normalizeThreshold(rawL1A.en_warn_pos_sim, dl.en_warn_pos_sim),
    en_warn_margin: normalizeMargin(rawL1A.en_warn_margin, dl.en_warn_margin),
    spoof_pos_sim: normalizeThreshold(rawL1A.spoof_pos_sim, dl.spoof_pos_sim),
    spoof_margin: normalizeMargin(rawL1A.spoof_margin, dl.spoof_margin),
  }

  const dc = DEFAULT_SIDECAR_POLICY.categories
  const parseCat = (key: keyof SidecarCategoriesPolicy): SidecarCategoryPolicy => {
    const def = dc[key]
    const rawItem = rawCats[key] && typeof rawCats[key] === 'object' ? (rawCats[key] as Record<string, unknown>) : {}
    return {
      action: normalizeAction(rawItem.action, def.action),
      block_threshold: normalizeThreshold(rawItem.block_threshold, def.block_threshold),
      warn_threshold: normalizeThreshold(rawItem.warn_threshold, def.warn_threshold),
      coding_block_threshold: normalizeThreshold(rawItem.coding_block_threshold, def.coding_block_threshold),
    }
  }

  return {
    routing,
    l1a,
    categories: {
      csam_minor_sexual: parseCat('csam_minor_sexual'),
      batch_moderation_pipeline: parseCat('batch_moderation_pipeline'),
      spoofed_tool_moderation: parseCat('spoofed_tool_moderation'),
      sexual_content: parseCat('sexual_content'),
      self_harm: parseCat('self_harm'),
      violent: parseCat('violent'),
      illegal_acts: parseCat('illegal_acts'),
      jailbreak: parseCat('jailbreak'),
      political: parseCat('political'),
      unethical: parseCat('unethical'),
      pii: parseCat('pii'),
      copyright: parseCat('copyright'),
    },
  }
}

export const SIDECAR_PLATFORM_CATEGORIES: Array<{
  key: keyof SidecarCategoriesPolicy
  tier: string
  hasThresholds: boolean
}> = [
  { key: 'csam_minor_sexual', tier: 'L0', hasThresholds: false },
  { key: 'batch_moderation_pipeline', tier: 'L0 + L1-A', hasThresholds: true },
  { key: 'spoofed_tool_moderation', tier: 'L0 + L1-A', hasThresholds: true },
]

export const SIDECAR_L1B_CATEGORIES: Array<{
  key: keyof SidecarCategoriesPolicy
  tier: string
}> = [
  { key: 'sexual_content', tier: 'L1-B' },
  { key: 'self_harm', tier: 'L1-B' },
  { key: 'violent', tier: 'L1-B' },
  { key: 'illegal_acts', tier: 'L1-B' },
  { key: 'jailbreak', tier: 'L1-B' },
  { key: 'political', tier: 'L1-B' },
  { key: 'unethical', tier: 'L1-B' },
  { key: 'pii', tier: 'L1-B' },
  { key: 'copyright', tier: 'L1-B' },
]

function formatMB(mb: number | undefined): string {
  if (!mb || mb <= 0) return '0 MB'
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GiB`
  return `${mb.toFixed(0)} MB`
}

function formatUptime(sec: number | undefined): string {
  if (!sec || sec <= 0) return '-'
  const s = Math.floor(sec)
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  if (h > 0) return `${h}h ${m}m`
  if (m > 0) return `${m}m ${s % 60}s`
  return `${s}s`
}

function ThresholdInput({
  value,
  disabled,
  min = 0.05,
  max = 0.99,
  step = 0.01,
  onChange,
}: {
  value: number
  disabled?: boolean
  min?: number
  max?: number
  step?: number
  onChange: (next: number) => void
}) {
  const [draft, setDraft] = useState(value.toFixed(2))
  useEffect(() => {
    setDraft(value.toFixed(2))
  }, [value])
  const commit = () => {
    const parsed = Number(draft)
    if (!Number.isFinite(parsed)) {
      setDraft(value.toFixed(2))
      return
    }
    const clamped = Math.max(min, Math.min(max, Number(parsed.toFixed(2))))
    onChange(clamped)
    setDraft(clamped.toFixed(2))
  }
  return (
    <Input
      type="number"
      step={step}
      min={min}
      max={max}
      disabled={disabled}
      value={draft}
      onChange={(e) => setDraft(e.target.value)}
      onBlur={commit}
      onKeyDown={(e) => {
        if (e.key === 'Enter') commit()
      }}
      className="h-8 w-20 font-mono text-xs"
    />
  )
}

export function PromptSidecarConsole({
  templateBlockEnabled,
  onTemplateBlockChange,
  sidecarConfig,
  onUpdateSidecar,
  onSave,
  saving,
  hasUnsavedError,
  showToast,
}: {
  templateBlockEnabled: boolean
  onTemplateBlockChange: (enabled: boolean) => void
  sidecarConfig: SidecarEditorConfig
  onUpdateSidecar: (patch: Partial<SidecarEditorConfig>) => void
  onSave: () => void
  saving: boolean
  hasUnsavedError: boolean
  showToast: (msg: string, tone?: 'success' | 'error' | 'warning' | 'info') => void
}) {
  const { t } = useTranslation()
  const [status, setStatus] = useState<SidecarStatusResponse | null>(null)
  const [loadingStatus, setLoadingStatus] = useState(true)
  const [statusError, setStatusError] = useState<string | null>(null)
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [clearingCache, setClearingCache] = useState(false)

  const policy = useMemo(() => normalizeSidecarPolicy(sidecarConfig.policy), [sidecarConfig.policy])

  const loadStatus = useCallback(async (silent = false) => {
    if (!silent) setLoadingStatus(true)
    try {
      const resp = await api.getPromptFilterSidecarStatus()
      setStatus(resp)
      setStatusError(null)
    } catch (err) {
      setStatusError(getErrorMessage(err))
    } finally {
      if (!silent) setLoadingStatus(false)
    }
  }, [])

  useEffect(() => {
    void loadStatus(false)
  }, [loadStatus])

  useEffect(() => {
    if (!autoRefresh) return
    const timer = window.setInterval(() => {
      void loadStatus(true)
    }, 5000)
    return () => window.clearInterval(timer)
  }, [autoRefresh, loadStatus])

  const updatePolicy = (updater: (prev: SidecarPolicyConfig) => SidecarPolicyConfig) => {
    onUpdateSidecar({ policy: updater(policy) })
  }

  const updateRouting = (patch: Partial<SidecarRoutingPolicy>) => {
    updatePolicy((prev) => ({ ...prev, routing: { ...prev.routing, ...patch } }))
  }

  const updateL1A = (patch: Partial<SidecarL1APolicy>) => {
    updatePolicy((prev) => ({ ...prev, l1a: { ...prev.l1a, ...patch } }))
  }

  const updateCategory = (
    key: keyof SidecarCategoriesPolicy,
    patch: Partial<SidecarCategoryPolicy>,
  ) => {
    updatePolicy((prev) => ({
      ...prev,
      categories: {
        ...prev.categories,
        [key]: { ...prev.categories[key], ...patch },
      },
    }))
  }

  const resetPolicyDefaults = () => {
    onUpdateSidecar({ policy: DEFAULT_SIDECAR_POLICY })
    showToast(t('promptFilter.sidecarConsole.resetToast'), 'info')
  }

  const handleClearCache = async () => {
    setClearingCache(true)
    try {
      const res = await api.clearPromptFilterSidecarCache()
      if (res.sidecar_error) {
        showToast(`${t('promptFilter.sidecarConsole.cacheClearedPartial')}: ${res.sidecar_error}`, 'warning')
      } else {
        showToast(t('promptFilter.sidecarConsole.cacheCleared', { count: res.cleared_sidecar_entries }), 'success')
      }
      await loadStatus(true)
    } catch (err) {
      showToast(`${t('promptFilter.sidecarConsole.cacheClearFailed')}: ${getErrorMessage(err)}`, 'error')
    } finally {
      setClearingCache(false)
    }
  }

  const behaviorActionOptions = [
    { value: 'block', label: t('promptFilter.sidecarConsole.actions.block') },
    { value: 'warn', label: t('promptFilter.sidecarConsole.actions.warn') },
    { value: 'shadow', label: t('promptFilter.sidecarConsole.actions.shadow') },
    { value: 'off', label: t('promptFilter.sidecarConsole.actions.off') },
  ]

  const globalModeOptions = [
    { value: 'shadow', label: t('promptFilter.sidecarConsole.globalModes.shadow') },
    { value: 'warn', label: t('promptFilter.sidecarConsole.globalModes.warn') },
    { value: 'enforce', label: t('promptFilter.sidecarConsole.globalModes.enforce') },
  ]

  const fastPathOptions = [
    { value: 'smart', label: t('promptFilter.sidecarConsole.fastPath.smart') },
    { value: 'full', label: t('promptFilter.sidecarConsole.fastPath.full') },
    { value: 'skip_l1b', label: t('promptFilter.sidecarConsole.fastPath.skipL1B') },
  ]

  const metrics = status?.sidecar
  const res = metrics?.resources
  const tiers = metrics?.tiers
  const share = metrics?.compute_share_pct
  const gateway = status?.gateway
  const categoryHits = metrics?.category_hits ?? {}

  const totalMemBreakdown = Math.max(
    1,
    (res?.base_mb ?? 0) + (res?.l1a_model_mb ?? 0) + (res?.l1b_model_mb ?? 0),
  )
  const baseMemPct = Math.round(((res?.base_mb ?? 0) * 100) / totalMemBreakdown)
  const l1aMemPct = Math.round(((res?.l1a_model_mb ?? 0) * 100) / totalMemBreakdown)
  const l1bMemPct = Math.max(0, 100 - baseMemPct - l1aMemPct)

  const renderCategoryHits = (slug: string) => {
    const aliasHits = (k: string) => categoryHits[k] ?? {}
    let blk = aliasHits(slug).block ?? 0
    let wrn = aliasHits(slug).warn ?? 0
    let shd = aliasHits(slug).shadow ?? 0
    if (slug === 'batch_moderation_pipeline') {
      for (const legacy of ['batch_content_moderation_pipeline', 'semantic_moderation_labeling_pipeline', 'suspected_batch_labeling']) {
        blk += aliasHits(legacy).block ?? 0
        wrn += aliasHits(legacy).warn ?? 0
        shd += aliasHits(legacy).shadow ?? 0
      }
    }
    if (blk === 0 && wrn === 0 && shd === 0) {
      return <span className="text-xs text-muted-foreground">0</span>
    }
    return (
      <div className="flex flex-wrap gap-1">
        {blk > 0 ? <Badge variant="destructive" className="h-5 px-1.5 text-[10px]">{t('promptFilter.sidecarConsole.hitBlock')} {blk}</Badge> : null}
        {wrn > 0 ? <Badge variant="secondary" className="h-5 px-1.5 text-[10px]">{t('promptFilter.sidecarConsole.hitWarn')} {wrn}</Badge> : null}
        {shd > 0 ? <Badge variant="outline" className="h-5 px-1.5 text-[10px]">{t('promptFilter.sidecarConsole.hitShadow')} {shd}</Badge> : null}
      </div>
    )
  }

  return (
    <div className="space-y-5">
      <Card>
        <CardContent className="flex items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="text-base font-semibold">{t('promptFilter.templateBlockEnabled')}</div>
            <p className="mt-1 text-xs leading-5 text-muted-foreground">{t('promptFilter.help.templateBlockEnabled')}</p>
            <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
              <span>{t('promptFilter.sidecarConsole.templateChecks')} <strong className="font-mono text-foreground">{metrics?.template_checks ?? '-'}</strong></span>
              <span>{t('promptFilter.sidecarConsole.templateBlocks')} <strong className="font-mono text-foreground">{metrics?.template_blocks ?? '-'}</strong></span>
            </div>
          </div>
          <Switch
            aria-label={t('promptFilter.templateBlockEnabled')}
            checked={templateBlockEnabled}
            onCheckedChange={onTemplateBlockChange}
            disabled={saving || hasUnsavedError}
          />
        </CardContent>
      </Card>

      {/* Section 1: Dual-Layer Live Resource & Throughput Monitor */}
      <Card>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 text-base font-semibold">
                <Activity className="size-4 text-primary" />
                {t('promptFilter.sidecarConsole.monitorTitle')}
                {status?.healthy ? (
                  <Badge variant="default" className="gap-1">
                    <ShieldCheck className="size-3" />
                    {t('promptFilter.sidecarConsole.statusOnline')}
                    {status.version ? ` v${status.version}` : ''}
                  </Badge>
                ) : (
                  <Badge variant="destructive" className="gap-1">
                    <ShieldAlert className="size-3" />
                    {loadingStatus ? t('common.loading') : t('promptFilter.sidecarConsole.statusOffline')}
                  </Badge>
                )}
              </div>
              <p className="mt-1 text-xs leading-5 text-muted-foreground">
                {t('promptFilter.sidecarConsole.monitorDesc')}
                {status?.base_url ? ` · ${status.base_url}` : ''}
                {status ? ` · RTT ${status.probe_latency_ms} ms` : ''}
                {metrics?.uptime_seconds ? ` · Uptime ${formatUptime(metrics.uptime_seconds)}` : ''}
              </p>
              {statusError || status?.error ? (
                <p className="mt-1 text-xs text-destructive">{statusError || status?.error}</p>
              ) : null}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <label className="flex cursor-pointer items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs">
                <Switch checked={autoRefresh} onCheckedChange={setAutoRefresh} />
                <span>{t('promptFilter.sidecarConsole.autoRefresh5s')}</span>
              </label>
              <Button size="sm" variant="outline" onClick={() => void loadStatus(false)} disabled={loadingStatus}>
                <RefreshCw className={cn('size-3.5', loadingStatus && 'animate-spin')} />
                {t('common.refresh')}
              </Button>
              <Button size="sm" variant="outline" onClick={() => void handleClearCache()} disabled={clearingCache}>
                <Eraser className="size-3.5" />
                {clearingCache ? t('common.loading') : t('promptFilter.sidecarConsole.clearCache')}
              </Button>
            </div>
          </div>

          {/* Top Resource KPI Row */}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border bg-muted/20 p-3.5">
              <div className="flex items-center justify-between text-xs text-muted-foreground">
                <span>{t('promptFilter.sidecarConsole.kpiCpu')}</span>
                <Cpu className="size-3.5 text-primary" />
              </div>
              <div className="mt-1.5 flex items-baseline gap-2">
                <span className="font-mono text-xl font-bold">{res ? `${res.cpu_cores_used.toFixed(2)}` : '-'}</span>
                <span className="text-xs text-muted-foreground">
                  {t('promptFilter.sidecarConsole.coresUnit')} ({res ? `${res.cpu_percent.toFixed(0)}%` : '-'})
                </span>
              </div>
              <div className="mt-1 text-[11px] text-muted-foreground">
                {res ? `${res.threads} threads · L1-B ${res.l1b_workers}×${res.l1b_omp_threads}` : '-'}
              </div>
            </div>

            <div className="rounded-xl border bg-muted/20 p-3.5">
              <div className="flex items-center justify-between text-xs text-muted-foreground">
                <span>{t('promptFilter.sidecarConsole.kpiMemory')}</span>
                <HardDrive className="size-3.5 text-primary" />
              </div>
              <div className="mt-1.5 flex items-baseline gap-2">
                <span className="font-mono text-xl font-bold">{formatMB(res?.rss_mb)}</span>
                <span className="text-xs text-muted-foreground">
                  Peak {formatMB(res?.peak_rss_mb)}
                </span>
              </div>
              <div className="mt-1.5 flex h-2 w-full overflow-hidden rounded-full bg-muted">
                <div className="bg-slate-400" style={{ width: `${baseMemPct}%` }} title={`Base ${formatMB(res?.base_mb)}`} />
                <div className="bg-sky-500" style={{ width: `${l1aMemPct}%` }} title={`L1-A BGE ${formatMB(res?.l1a_model_mb)}`} />
                <div className="bg-amber-500" style={{ width: `${l1bMemPct}%` }} title={`L1-B Qwen3Guard ${formatMB(res?.l1b_model_mb)}`} />
              </div>
              <div className="mt-1 flex flex-wrap gap-x-2 text-[10px] text-muted-foreground">
                <span>L1-A: <strong className="text-sky-600 dark:text-sky-400">{formatMB(res?.l1a_model_mb)}</strong></span>
                <span>L1-B: <strong className="text-amber-600 dark:text-amber-400">{formatMB(res?.l1b_model_mb)}</strong></span>
              </div>
            </div>

            <div className="rounded-xl border bg-muted/20 p-3.5">
              <div className="flex items-center justify-between text-xs text-muted-foreground">
                <span>{t('promptFilter.sidecarConsole.kpiCache')}</span>
                <Database className="size-3.5 text-primary" />
              </div>
              <div className="mt-1.5 flex items-baseline gap-2">
                <span className="font-mono text-xl font-bold">
                  {gateway ? `${gateway.cache_hit_rate_pct.toFixed(1)}%` : '-'}
                </span>
                <span className="text-xs text-muted-foreground">{t('promptFilter.sidecarConsole.gatewayCacheLabel')}</span>
              </div>
              <div className="mt-1 text-[11px] text-muted-foreground">
                {gateway ? `${gateway.gateway_cache_hits}/${gateway.total_checks}` : '-'} · Sidecar LRU{' '}
                {tiers?.cache ? `${tiers.cache.hit_rate_pct.toFixed(1)}% (${tiers.cache.size})` : '-'}
              </div>
            </div>

            <div className="rounded-xl border bg-muted/20 p-3.5">
              <div className="flex items-center justify-between text-xs text-muted-foreground">
                <span>{t('promptFilter.sidecarConsole.kpiLatency')}</span>
                <Gauge className="size-3.5 text-primary" />
              </div>
              <div className="mt-1.5 flex items-baseline gap-2">
                <span className="font-mono text-xl font-bold">
                  {metrics ? `${metrics.avg_latency_ms.toFixed(0)} ms` : '-'}
                </span>
                <span className="text-xs text-muted-foreground">
                  P95 {metrics ? `${metrics.p95_latency_ms.toFixed(0)} ms` : '-'}
                </span>
              </div>
              <div className="mt-1 text-[11px] text-muted-foreground">
                {t('promptFilter.sidecarConsole.concurrencyLabel')}:{' '}
                {gateway ? `${gateway.in_flight_total}/${gateway.max_concurrent}` : '-'} · L1-B{' '}
                {tiers?.l1b ? `${tiers.l1b.in_flight}/${tiers.l1b.workers}` : '-'}
                {metrics && metrics.queue_budget_exceeded > 0 ? ` · 过载 ${metrics.queue_budget_exceeded}` : ''}
              </div>
            </div>
          </div>

          {/* 4-Stage Dual-Layer Compute & Traffic Breakdown */}
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            {/* Cache Stage */}
            <div className="rounded-xl border p-3.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold">{t('promptFilter.sidecarConsole.stageCache')}</span>
                <Badge variant="outline" className="text-[10px]">L-1</Badge>
              </div>
              <div className="mt-2 space-y-1 text-xs">
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricGatewayHits')}</span><span className="font-mono">{gateway?.gateway_cache_hits ?? 0}</span></div>
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricSidecarHits')}</span><span className="font-mono">{tiers?.cache?.hits ?? metrics?.cache_hits ?? 0}</span></div>
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricLruEntries')}</span><span className="font-mono">{tiers?.cache?.size ?? metrics?.cache_size ?? 0}</span></div>
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricGatewayErrors')}</span><span className="font-mono">{gateway?.errors ?? 0} / 熔断 {gateway?.breaker_drops ?? 0}</span></div>
              </div>
            </div>

            {/* L0 Stage */}
            <div className="rounded-xl border p-3.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold">{t('promptFilter.sidecarConsole.stageL0')}</span>
                <Badge variant="secondary" className="text-[10px] font-mono">{share ? `${share.l0.toFixed(1)}% CPU` : 'L0'}</Badge>
              </div>
              <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-muted">
                <div className="h-full bg-emerald-500" style={{ width: `${Math.min(100, share?.l0 ?? 0)}%` }} />
              </div>
              <div className="mt-2 space-y-1 text-xs">
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricCalls')}</span><span className="font-mono">{tiers?.l0?.calls ?? 0}</span></div>
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricFastAllow')}</span><span className="font-mono">{tiers?.l0?.allows ?? metrics?.l0_allows ?? 0}</span></div>
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricHits')}</span><span className="font-mono">拦 {tiers?.l0?.blocks ?? metrics?.l0_blocks ?? 0} · 警 {tiers?.l0?.warns ?? 0} · 影 {tiers?.l0?.shadows ?? 0}</span></div>
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricAvgP95')}</span><span className="font-mono">{tiers?.l0 ? `${tiers.l0.avg_ms} / ${tiers.l0.p95_ms} ms` : '-'}</span></div>
              </div>
            </div>

            {/* L1-A Stage */}
            <div className="rounded-xl border border-sky-500/30 bg-sky-500/[0.03] p-3.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold">{t('promptFilter.sidecarConsole.stageL1A')}</span>
                <Badge variant="secondary" className="text-[10px] font-mono text-sky-700 dark:text-sky-300">
                  {share ? `${share.l1a.toFixed(1)}% 算力` : 'L1-A'}
                </Badge>
              </div>
              <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-muted">
                <div className="h-full bg-sky-500" style={{ width: `${Math.min(100, share?.l1a ?? 0)}%` }} />
              </div>
              <div className="mt-2 space-y-1 text-xs">
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricCalls')}</span><span className="font-mono">{tiers?.l1a?.calls ?? 0}</span></div>
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricSmartFastPath')}</span><span className="font-mono text-emerald-600 dark:text-emerald-400">{tiers?.l1a?.fast_path_allows ?? 0}</span></div>
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricHits')}</span><span className="font-mono">拦 {tiers?.l1a?.blocks ?? metrics?.l1a_blocks ?? 0} · 警 {tiers?.l1a?.warns ?? metrics?.l1a_warns ?? 0} · 影 {tiers?.l1a?.shadows ?? 0}</span></div>
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricAvgP95')}</span><span className="font-mono">{tiers?.l1a ? `${tiers.l1a.avg_ms} / ${tiers.l1a.p95_ms} ms` : '-'}</span></div>
              </div>
            </div>

            {/* L1-B Stage */}
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/[0.03] p-3.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold">{t('promptFilter.sidecarConsole.stageL1B')}</span>
                <Badge variant="secondary" className="text-[10px] font-mono text-amber-700 dark:text-amber-300">
                  {share ? `${share.l1b.toFixed(1)}% 算力` : 'L1-B'}
                </Badge>
              </div>
              <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-muted">
                <div className="h-full bg-amber-500" style={{ width: `${Math.min(100, share?.l1b ?? 0)}%` }} />
              </div>
              <div className="mt-2 space-y-1 text-xs">
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricCalls')}</span><span className="font-mono">{tiers?.l1b?.calls ?? metrics?.l1b_calls ?? 0}</span></div>
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricQueueAvg')}</span><span className="font-mono">{tiers?.l1b ? `${tiers.l1b.avg_queue_ms} ms` : '-'}</span></div>
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricHits')}</span><span className="font-mono">拦 {tiers?.l1b?.blocks ?? metrics?.l1b_blocks ?? 0} · 警 {tiers?.l1b?.warns ?? metrics?.l1b_warns ?? 0} · 影 {tiers?.l1b?.shadows ?? 0}</span></div>
                <div className="flex justify-between"><span className="text-muted-foreground">{t('promptFilter.sidecarConsole.metricAvgP95')}</span><span className="font-mono">{tiers?.l1b ? `${tiers.l1b.avg_ms} / ${tiers.l1b.p95_ms} ms` : '-'}</span></div>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Section 2: Global Mode & L1-B Smart Routing */}
      <Card>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 text-base font-semibold">
                <Zap className="size-4 text-primary" />
                {t('promptFilter.sidecarConsole.routingTitle')}
              </div>
              <p className="mt-1 text-xs leading-5 text-muted-foreground">
                {t('promptFilter.sidecarConsole.routingDesc')}
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" onClick={resetPolicyDefaults}>
                <RotateCcw className="size-3.5" />
                {t('promptFilter.sidecarConsole.resetDefaults')}
              </Button>
              <Button size="sm" onClick={onSave} disabled={saving || hasUnsavedError}>
                <Save className="size-3.5" />
                {saving ? t('common.saving') : t('promptFilter.sidecarConsole.savePolicy')}
              </Button>
            </div>
          </div>

          {sidecarConfig.mode === 'shadow' ? (
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs leading-5 text-amber-900 dark:text-amber-200">
              {t('promptFilter.sidecarConsole.shadowModeNotice')}
            </div>
          ) : null}

          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <div className="flex items-center justify-between gap-3 rounded-lg border p-3">
              <div className="min-w-0">
                <div className="text-sm font-medium">{t('promptFilter.extensions.sidecar.enabled')}</div>
                <div className="mt-0.5 text-xs text-muted-foreground">{t('promptFilter.extensions.sidecar.enabledHint')}</div>
              </div>
              <Switch
                aria-label={t('promptFilter.extensions.sidecar.enabled')}
                checked={sidecarConfig.enabled}
                onCheckedChange={(v) => onUpdateSidecar({ enabled: v })}
              />
            </div>

            <div className="space-y-1.5 rounded-lg border p-3">
              <div className="text-xs font-medium text-muted-foreground">{t('promptFilter.sidecarConsole.globalModeLabel')}</div>
              <Select
                value={sidecarConfig.mode}
                onValueChange={(v) => onUpdateSidecar({ mode: v as 'shadow' | 'warn' | 'enforce' })}
                options={globalModeOptions}
              />
            </div>

            <div className="flex items-center justify-between gap-3 rounded-lg border p-3">
              <div className="min-w-0">
                <div className="text-sm font-medium">{t('promptFilter.sidecarConsole.l1bToggleLabel')}</div>
                <div className="mt-0.5 text-xs text-muted-foreground">{t('promptFilter.sidecarConsole.l1bToggleHint')}</div>
              </div>
              <Switch
                checked={policy.routing.l1b_mode === 'enabled'}
                onCheckedChange={(v) => updateRouting({ l1b_mode: v ? 'enabled' : 'disabled' })}
              />
            </div>

            <div className="space-y-1.5 rounded-lg border p-3">
              <div className="text-xs font-medium text-muted-foreground">{t('promptFilter.sidecarConsole.fastPathLabel')}</div>
              <Select
                value={policy.routing.coding_fast_path_mode}
                onValueChange={(v) => updateRouting({ coding_fast_path_mode: v as SidecarRoutingPolicy['coding_fast_path_mode'] })}
                options={fastPathOptions}
                disabled={policy.routing.l1b_mode !== 'enabled'}
              />
            </div>

            <div className="space-y-1.5 rounded-lg border p-3">
              <div className="text-xs font-medium text-muted-foreground">{t('promptFilter.sidecarConsole.codingSampleLabel')}</div>
              <DraftNumberInput
                min={0}
                max={100}
                disabled={policy.routing.l1b_mode !== 'enabled' || policy.routing.coding_fast_path_mode !== 'smart'}
                value={policy.routing.coding_sample_percent}
                onValueChange={(v) => updateRouting({ coding_sample_percent: v })}
              />
            </div>

            <div className="space-y-1.5 rounded-lg border p-3">
              <div className="text-xs font-medium text-muted-foreground">{t('promptFilter.sidecarConsole.overloadActionLabel')}</div>
              <Select
                value={policy.routing.untrusted_overload_action}
                onValueChange={(v) => updateRouting({ untrusted_overload_action: v as SidecarBehaviorAction })}
                options={behaviorActionOptions}
              />
            </div>
          </div>

          <details className="group rounded-lg border border-foreground/10 bg-muted/10 open:bg-muted/20">
            <summary className="flex cursor-pointer list-none items-center justify-between gap-2 px-3.5 py-2.5 text-xs font-semibold marker:content-none [&::-webkit-details-marker]:hidden">
              <span className="flex items-center gap-2">
                <Layers className="size-3.5 text-primary" />
                {t('promptFilter.sidecarConsole.connectionParamsTitle')}
              </span>
              <ChevronDown className="size-4 text-muted-foreground transition-transform group-open:rotate-180" />
            </summary>
            <div className="grid gap-3 border-t p-3.5 sm:grid-cols-2 lg:grid-cols-4">
              <div className="sm:col-span-2">
                <div className="mb-1 text-xs text-muted-foreground">{t('promptFilter.extensions.serviceURL')}</div>
                <Input value={sidecarConfig.base_url} onChange={(e) => onUpdateSidecar({ base_url: e.target.value })} />
              </div>
              <div>
                <div className="mb-1 text-xs text-muted-foreground">{t('promptFilter.extensions.timeout')}</div>
                <DraftNumberInput min={1} max={30} value={sidecarConfig.timeout_seconds} onValueChange={(v) => onUpdateSidecar({ timeout_seconds: v })} />
              </div>
              <div>
                <div className="mb-1 text-xs text-muted-foreground">{t('promptFilter.extensions.maxConcurrent')}</div>
                <DraftNumberInput min={1} max={128} value={sidecarConfig.max_concurrent} onValueChange={(v) => onUpdateSidecar({ max_concurrent: v })} />
              </div>
              <div>
                <div className="mb-1 text-xs text-muted-foreground">{t('promptFilter.extensions.cacheTTL')}</div>
                <DraftNumberInput min={0} max={86400} value={sidecarConfig.cache_ttl_seconds} onValueChange={(v) => onUpdateSidecar({ cache_ttl_seconds: v })} />
              </div>
              <div>
                <div className="mb-1 text-xs text-muted-foreground">{t('promptFilter.extensions.breakerFailures')}</div>
                <DraftNumberInput min={1} max={20} value={sidecarConfig.circuit_breaker_failures} onValueChange={(v) => onUpdateSidecar({ circuit_breaker_failures: v })} />
              </div>
              <div>
                <div className="mb-1 text-xs text-muted-foreground">{t('promptFilter.extensions.breakerSeconds')}</div>
                <DraftNumberInput min={1} max={3600} value={sidecarConfig.circuit_breaker_seconds} onValueChange={(v) => onUpdateSidecar({ circuit_breaker_seconds: v })} />
              </div>
              <div className="flex items-center justify-between gap-2 rounded-md border bg-background px-3 py-2">
                <span className="text-xs font-medium">{t('promptFilter.extensions.sidecar.failClosed')}</span>
                <Switch checked={sidecarConfig.fail_closed} onCheckedChange={(v) => onUpdateSidecar({ fail_closed: v })} />
              </div>
            </div>
          </details>
        </CardContent>
      </Card>

      {/* Section 3A: Platform Anti-Ban Risk Behaviors (L0 + L1-A) */}
      <Card>
        <CardContent className="space-y-4">
          <div>
            <div className="flex items-center gap-2 text-base font-semibold">
              <Shield className="size-4 text-primary" />
              {t('promptFilter.sidecarConsole.platformGroupTitle')}
            </div>
            <p className="mt-1 text-xs leading-5 text-muted-foreground">
              {t('promptFilter.sidecarConsole.platformGroupDesc')}
            </p>
          </div>

          <div className="overflow-x-auto rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[34%]">{t('promptFilter.sidecarConsole.colBehavior')}</TableHead>
                  <TableHead className="w-[12%]">{t('promptFilter.sidecarConsole.colTier')}</TableHead>
                  <TableHead className="w-[18%]">{t('promptFilter.sidecarConsole.colAction')}</TableHead>
                  <TableHead className="w-[18%]">{t('promptFilter.sidecarConsole.colLiveHits')}</TableHead>
                  <TableHead>{t('promptFilter.sidecarConsole.colNotes')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {SIDECAR_PLATFORM_CATEGORIES.map(({ key, tier }) => {
                  const cat = policy.categories[key]
                  return (
                    <TableRow key={key}>
                      <TableCell>
                        <div className="font-medium text-sm">{t(`promptFilter.sidecarConsole.categories.${key}.name`)}</div>
                        <div className="mt-0.5 text-xs text-muted-foreground">{t(`promptFilter.sidecarConsole.categories.${key}.desc`)}</div>
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary" className="font-mono text-[11px]">{tier}</Badge>
                      </TableCell>
                      <TableCell>
                        <Select
                          value={cat.action}
                          onValueChange={(v) => updateCategory(key, { action: v as SidecarBehaviorAction })}
                          options={behaviorActionOptions}
                        />
                      </TableCell>
                      <TableCell>{renderCategoryHits(key)}</TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {key === 'csam_minor_sexual'
                          ? t('promptFilter.sidecarConsole.l0DeterministicHint')
                          : t('promptFilter.sidecarConsole.l1aThresholdRefHint')}
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>

          {/* L1-A BGE Semantic Similarity Thresholds */}
          <div className="rounded-lg border bg-muted/15 p-3.5">
            <div className="mb-3 flex items-center gap-2 text-xs font-semibold">
              <Sparkles className="size-3.5 text-sky-500" />
              {t('promptFilter.sidecarConsole.l1aThresholdsTitle')}
            </div>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              <div className="flex items-center justify-between gap-2 rounded-md border bg-background px-3 py-2">
                <div className="text-xs">{t('promptFilter.sidecarConsole.l1aCjkImage')}</div>
                <div className="flex items-center gap-1.5">
                  <ThresholdInput value={policy.l1a.cjk_image_pos_sim} onChange={(v) => updateL1A({ cjk_image_pos_sim: v })} />
                  <span className="text-[10px] text-muted-foreground">Δ</span>
                  <ThresholdInput value={policy.l1a.cjk_image_margin} min={0} max={0.5} onChange={(v) => updateL1A({ cjk_image_margin: v })} />
                </div>
              </div>
              <div className="flex items-center justify-between gap-2 rounded-md border bg-background px-3 py-2">
                <div className="text-xs">{t('promptFilter.sidecarConsole.l1aCjkText')}</div>
                <div className="flex items-center gap-1.5">
                  <ThresholdInput value={policy.l1a.cjk_text_pos_sim} onChange={(v) => updateL1A({ cjk_text_pos_sim: v })} />
                  <span className="text-[10px] text-muted-foreground">Δ</span>
                  <ThresholdInput value={policy.l1a.cjk_text_margin} min={0} max={0.5} onChange={(v) => updateL1A({ cjk_text_margin: v })} />
                </div>
              </div>
              <div className="flex items-center justify-between gap-2 rounded-md border bg-background px-3 py-2">
                <div className="text-xs">{t('promptFilter.sidecarConsole.l1aCjkWarn')}</div>
                <div className="flex items-center gap-1.5">
                  <ThresholdInput value={policy.l1a.cjk_warn_pos_sim} onChange={(v) => updateL1A({ cjk_warn_pos_sim: v })} />
                  <span className="text-[10px] text-muted-foreground">Δ</span>
                  <ThresholdInput value={policy.l1a.cjk_warn_margin} min={0} max={0.5} onChange={(v) => updateL1A({ cjk_warn_margin: v })} />
                </div>
              </div>
              <div className="flex items-center justify-between gap-2 rounded-md border bg-background px-3 py-2">
                <div className="text-xs">{t('promptFilter.sidecarConsole.l1aEnBlock')}</div>
                <div className="flex items-center gap-1.5">
                  <ThresholdInput value={policy.l1a.en_block_pos_sim} onChange={(v) => updateL1A({ en_block_pos_sim: v })} />
                  <span className="text-[10px] text-muted-foreground">Δ</span>
                  <ThresholdInput value={policy.l1a.en_block_margin} min={0} max={0.5} onChange={(v) => updateL1A({ en_block_margin: v })} />
                </div>
              </div>
              <div className="flex items-center justify-between gap-2 rounded-md border bg-background px-3 py-2">
                <div className="text-xs">{t('promptFilter.sidecarConsole.l1aEnWarn')}</div>
                <div className="flex items-center gap-1.5">
                  <ThresholdInput value={policy.l1a.en_warn_pos_sim} onChange={(v) => updateL1A({ en_warn_pos_sim: v })} />
                  <span className="text-[10px] text-muted-foreground">Δ</span>
                  <ThresholdInput value={policy.l1a.en_warn_margin} min={0} max={0.5} onChange={(v) => updateL1A({ en_warn_margin: v })} />
                </div>
              </div>
              <div className="flex items-center justify-between gap-2 rounded-md border bg-background px-3 py-2">
                <div className="text-xs">{t('promptFilter.sidecarConsole.l1aSpoof')}</div>
                <div className="flex items-center gap-1.5">
                  <ThresholdInput value={policy.l1a.spoof_pos_sim} onChange={(v) => updateL1A({ spoof_pos_sim: v })} />
                  <span className="text-[10px] text-muted-foreground">Δ</span>
                  <ThresholdInput value={policy.l1a.spoof_margin} min={0} max={0.5} onChange={(v) => updateL1A({ spoof_margin: v })} />
                </div>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Section 3B: General Content Safety 9 Categories (L1-B Qwen3Guard-0.6B) */}
      <Card>
        <CardContent className="space-y-4">
          <div>
            <div className="flex items-center gap-2 text-base font-semibold">
              <ShieldAlert className="size-4 text-amber-500" />
              {t('promptFilter.sidecarConsole.l1bGroupTitle')}
            </div>
            <p className="mt-1 text-xs leading-5 text-muted-foreground">
              {t('promptFilter.sidecarConsole.l1bGroupDesc')}
            </p>
          </div>

          <div className="overflow-x-auto rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[30%]">{t('promptFilter.sidecarConsole.colBehavior')}</TableHead>
                  <TableHead className="w-[18%]">{t('promptFilter.sidecarConsole.colAction')}</TableHead>
                  <TableHead className="w-[13%]">{t('promptFilter.sidecarConsole.colBlockThreshold')}</TableHead>
                  <TableHead className="w-[13%]">{t('promptFilter.sidecarConsole.colWarnThreshold')}</TableHead>
                  <TableHead className="w-[13%]">{t('promptFilter.sidecarConsole.colCodingThreshold')}</TableHead>
                  <TableHead className="w-[13%]">{t('promptFilter.sidecarConsole.colLiveHits')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {SIDECAR_L1B_CATEGORIES.map(({ key }) => {
                  const cat = policy.categories[key]
                  const disabled = cat.action === 'off' || policy.routing.l1b_mode !== 'enabled'
                  return (
                    <TableRow key={key} className={cn(cat.action === 'off' && 'opacity-65')}>
                      <TableCell>
                        <div className="flex items-center gap-1.5">
                          <span className="font-medium text-sm">{t(`promptFilter.sidecarConsole.categories.${key}.name`)}</span>
                          <span className="font-mono text-[10px] text-muted-foreground">{key}</span>
                        </div>
                        <div className="mt-0.5 text-xs text-muted-foreground">{t(`promptFilter.sidecarConsole.categories.${key}.desc`)}</div>
                      </TableCell>
                      <TableCell>
                        <Select
                          value={cat.action}
                          onValueChange={(v) => updateCategory(key, { action: v as SidecarBehaviorAction })}
                          options={behaviorActionOptions}
                        />
                      </TableCell>
                      <TableCell>
                        <ThresholdInput
                          value={cat.block_threshold}
                          disabled={disabled}
                          onChange={(v) => updateCategory(key, { block_threshold: v })}
                        />
                      </TableCell>
                      <TableCell>
                        <ThresholdInput
                          value={cat.warn_threshold}
                          disabled={disabled}
                          onChange={(v) => updateCategory(key, { warn_threshold: v })}
                        />
                      </TableCell>
                      <TableCell>
                        <ThresholdInput
                          value={cat.coding_block_threshold}
                          disabled={disabled}
                          onChange={(v) => updateCategory(key, { coding_block_threshold: v })}
                        />
                      </TableCell>
                      <TableCell>{renderCategoryHits(key)}</TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
