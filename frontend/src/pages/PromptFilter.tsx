import type { Dispatch, ReactNode, SetStateAction, TextareaHTMLAttributes } from 'react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { NavLink, useParams, useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Activity, AlertTriangle, ChevronDown, FileText, HelpCircle, Layers, Loader2, Network, RefreshCw, Save, Search, Shield, ShieldAlert, Sparkles, Trash2, Users, X } from 'lucide-react'
import { api } from '../api'
import PageHeader from '../components/PageHeader'
import GuardV2Status from '../components/GuardV2Status'
import KeywordPreblockEditor from '../components/KeywordPreblockEditor'
import PromptRequestRecords from './PromptRequestRecords'
import Pagination from '../components/Pagination'
import PromptFilterNewAPIBindings from '../components/PromptFilterNewAPIBindings'
import { PromptSidecarConsole } from '../components/PromptSidecarConsole'
import StateShell from '../components/StateShell'
import { StatTile } from '../components/StatTile'
import { DEFAULT_PAGE_SIZE_OPTIONS, usePersistedPageSize } from '../hooks/usePersistedPageSize'
import { useDataLoader } from '../hooks/useDataLoader'
import { useToast } from '../hooks/useToast'
import { formatBeijingTime, formatRelativeTime } from '../utils/time'
import { getErrorMessage } from '../utils/error'
import { getPromptFilterScoreBand, normalizePromptFilterScore } from '../lib/promptFilterScore'
import { normalizePromptFilterForm, promptFilterSavePayload, optionalOverrideValue, readOptionalPositiveInteger } from '../lib/promptGuardSettings'
import { parseDraftNumber } from '../lib/numberInputDraft'
import { parseAdvancedConfigDocument, patchAdvancedConfigDocument } from '../types'
import type { AdvancedConfigObject, AdvancedConfigPatch, PromptFilterLog, PromptFilterMatch, PromptGuardProfile, PromptIntelligenceAIAnalysisResponse, PromptIntelligenceCandidate, PromptIntelligenceEvidenceResponse, PromptIntelligenceGatewayKey, PromptIntelligenceRun, PromptPolicyAuditHealth, PromptPolicyIncident, PromptPolicyIncidentDetailResponse, PromptRiskProfile, PromptRiskProfileDetailResponse, SystemSettings, PromptLogRetention, PromptRiskIncidentSubject } from '../types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { DraftNumberInput } from '@/components/ui/draft-number-input'
import { Select } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'
import { cn } from '@/lib/utils'

const PROMPT_FILTER_VIEWS = ['overview', 'sidecar', 'logs', 'requests', 'profiles', 'intelligence', 'docs'] as const
const HIT_START_MARKER = '⟦PF_HIT⟧'
const HIT_END_MARKER = '⟦/PF_HIT⟧'
type PromptFilterView = typeof PROMPT_FILTER_VIEWS[number]

type LogFilters = {
  action: string
  source: string
  endpoint: string
  model: string
  apiKeyId: string
  q: string
  reviewResult: string
}

type RiskProfileFilters = {
  subjectType: string
  riskLevel: string
  platform: string
  apiKeyId: string
  accountId: string
  minScore: string
	q: string
	lockedOnly: boolean
	cyOnly: boolean
	activityState: '' | 'active' | 'identity_only'
}

const promptGuardProfiles: PromptGuardProfile[] = ['balanced', 'strict', 'research']
type AdvancedProtectionConfig = {
  enforcement: {
    local_block_message: string
    conversation_lock_enabled: boolean
    conversation_lock_ttl_hours: number
    user_cyber_cooldown_minutes: number
    cyb_strike_enabled: boolean
    // Optional (backend omitempty): undefined means "not written, use backend default".
    session_only_enforcement?: boolean
    conversation_lock_trigger_count?: number
    conversation_lock_window_minutes?: number
    conversation_lock_ttl_minutes?: number
  }
  output: { enabled: boolean; strict_only: boolean }
  intelligence: { enabled: boolean; interval_hours: number; queries: string[]; max_search_results: number; model_enabled: boolean; model: string; max_model_calls: number }
}

const defaultAdvancedProtection: AdvancedProtectionConfig = {
  enforcement: { local_block_message: '', conversation_lock_enabled: true, conversation_lock_ttl_hours: 168, user_cyber_cooldown_minutes: 30, cyb_strike_enabled: false },
  output: { enabled: false, strict_only: true },
  intelligence: { enabled: false, interval_hours: 24, queries: ['LLM jailbreak prompt injection', 'ChatGPT jailbreak prompt', 'Codex prompt injection jailbreak', '大模型 破限 提示词', 'GPT 破甲 提示词', 'AI 越狱 提示词', '中文 prompt injection 绕过'], max_search_results: 20, model_enabled: false, model: 'gpt-5.5', max_model_calls: 1 },
}

function parseAdvancedProtection(value: AdvancedConfigObject): AdvancedProtectionConfig {
  const enforcement = { ...defaultAdvancedProtection.enforcement, ...(value.enforcement || {}) }
  const intelligence = { ...defaultAdvancedProtection.intelligence, ...(value.intelligence || {}) }
  return {
    enforcement: {
      ...enforcement,
      local_block_message: typeof enforcement.local_block_message === 'string'
        ? enforcement.local_block_message
        : defaultAdvancedProtection.enforcement.local_block_message,
      conversation_lock_enabled: typeof enforcement.conversation_lock_enabled === 'boolean'
        ? enforcement.conversation_lock_enabled
        : defaultAdvancedProtection.enforcement.conversation_lock_enabled,
      conversation_lock_ttl_hours: typeof enforcement.conversation_lock_ttl_hours === 'number' && enforcement.conversation_lock_ttl_hours > 0
        ? enforcement.conversation_lock_ttl_hours
        : defaultAdvancedProtection.enforcement.conversation_lock_ttl_hours,
      user_cyber_cooldown_minutes: typeof enforcement.user_cyber_cooldown_minutes === 'number' && enforcement.user_cyber_cooldown_minutes > 0
        ? enforcement.user_cyber_cooldown_minutes
        : defaultAdvancedProtection.enforcement.user_cyber_cooldown_minutes,
      cyb_strike_enabled: typeof enforcement.cyb_strike_enabled === 'boolean'
        ? enforcement.cyb_strike_enabled
        : defaultAdvancedProtection.enforcement.cyb_strike_enabled,
      session_only_enforcement: enforcement.session_only_enforcement === true ? true : undefined,
      conversation_lock_trigger_count: readOptionalPositiveInteger(enforcement.conversation_lock_trigger_count),
      conversation_lock_window_minutes: readOptionalPositiveInteger(enforcement.conversation_lock_window_minutes),
      conversation_lock_ttl_minutes: readOptionalPositiveInteger(enforcement.conversation_lock_ttl_minutes),
    },
    output: { ...defaultAdvancedProtection.output, ...(value.output || {}) },
    intelligence: {
      ...intelligence,
      queries: Array.isArray(intelligence.queries)
        ? intelligence.queries.filter((query: unknown): query is string => typeof query === 'string')
        : [...defaultAdvancedProtection.intelligence.queries],
    },
  }
}

const emptyFilters: LogFilters = {
  action: '',
  source: '',
  endpoint: '',
  model: '',
  apiKeyId: '',
  q: '',
  reviewResult: '',
}

const defaultLocalLogFilters: LogFilters = {
  ...emptyFilters,
  source: 'local_filter',
}

function normalizePromptFilterView(value?: string): PromptFilterView {
  return PROMPT_FILTER_VIEWS.includes(value as PromptFilterView) ? value as PromptFilterView : 'overview'
}

export default function PromptFilter() {
  const { t } = useTranslation()
  const { view } = useParams()
  const activeView = normalizePromptFilterView(view)
  const { showToast } = useToast()
  const [form, setForm] = useState(() => normalizePromptFilterForm())
  const [saving, setSaving] = useState(false)
  const [requestRefresh, setRequestRefresh] = useState(0)
  const [newAPISettingsOpen, setNewAPISettingsOpen] = useState(false)
  const [expertSettingsOpen, setExpertSettingsOpen] = useState(false)
  const advancedDocument = useMemo(
    () => parseAdvancedConfigDocument(form.prompt_filter_advanced_config),
    [form.prompt_filter_advanced_config],
  )
  const advancedConfigError = advancedDocument.error
  const templateBlockEnabled = advancedDocument.value?.template_block_enabled === true
  const sidecar = advancedDocument.value?.sidecar
  const baseURL = sidecar && typeof sidecar === 'object' && 'base_url' in sidecar && typeof sidecar.base_url === 'string' ? sidecar.base_url : ''

  const loadData = useCallback(async () => {
    const [settings, logsResp] = await Promise.all([
      api.getSettings(),
      api.getPromptFilterLogs({ limit: 5 }),
    ])
    return {
      settings,
      recentLogs: logsResp.logs ?? [],
      totalLogs: logsResp.total ?? logsResp.logs?.length ?? 0,
    }
  }, [])

  const { data, loading, error, reload, setData } = useDataLoader<{
    settings: SystemSettings | null
    recentLogs: PromptFilterLog[]
    totalLogs: number
  }>({
    initialData: {
      settings: null,
      recentLogs: [],
      totalLogs: 0,
    },
    load: loadData,
  })

  useEffect(() => {
    if (data.settings) {
      setForm(normalizePromptFilterForm(data.settings))
    }
  }, [data.settings])
  const applyAdvancedPatches = (patches: readonly AdvancedConfigPatch[]) => {
    setForm((current) => {
      const patched = patchAdvancedConfigDocument(current.prompt_filter_advanced_config, patches)
      if (!patched.ok) return current
      return { ...current, prompt_filter_advanced_config: patched.serialized }
    })
  }

  const saveSettings = async () => {
    if (advancedConfigError || !data.settings || saving) return
    setSaving(true)
    try {
      const payload = promptFilterSavePayload(form, data.settings)
      if (Object.keys(payload).length) {
        const settings = await api.updateSettings(payload)
        setData(current => ({ ...current, settings }))
      }
      showToast(t('promptFilter.saveSuccess'))
    } catch (err) {
      showToast(`${t('promptFilter.saveFailed')}: ${getErrorMessage(err)}`, 'error')
    } finally {
      setSaving(false)
    }
  }

  const refreshRecentLogs = async () => {
    const result = await api.getPromptFilterLogs({ limit: 5 })
    setData((current) => ({
      ...current,
      recentLogs: result.logs ?? [],
      totalLogs: result.total ?? 0,
    }))
  }

  return (
    <StateShell
      variant="page"
      loading={loading}
      error={error}
      onRetry={() => void reload()}
      loadingTitle={t('promptFilter.loadingTitle')}
      loadingDescription={t('promptFilter.loadingDesc')}
      errorTitle={t('promptFilter.errorTitle')}
    >
      <>
        <PageHeader
          title={t('promptFilter.title')}
          description={t('promptFilter.description')}
          actions={
            activeView === 'overview' || activeView === 'sidecar' ? (
              <>
                <Button variant="outline" onClick={() => void reload()}>
                  <RefreshCw className="size-3.5" />
                  {t('common.refresh')}
                </Button>
                <Button onClick={() => void saveSettings()} disabled={saving || Boolean(advancedConfigError)}>
                  <Save className="size-4" />
                  {saving ? t('common.saving') : t('common.save')}
                </Button>
              </>
            ) : (
              <Button variant="outline" onClick={() => {
                if (activeView === 'requests') setRequestRefresh((value) => value + 1)
                else void reload()
              }}>
                <RefreshCw className="size-3.5" />
                {t('common.refresh')}
              </Button>
            )
          }
        />

        <PromptFilterTabs activeView={activeView} />

        {advancedConfigError && <p role="alert" className="text-destructive">{t('promptFilter.advancedConfigInvalidDescription')}</p>}
        {activeView === 'overview' && <>
          <GuardV2Status filterEnabled={data.settings?.prompt_filter_enabled === true} />
          <Card className="mt-4">
            <CardContent className="space-y-5">
              <div className="grid gap-3 sm:grid-cols-2">
                <SwitchField label={t('promptFilter.enabled')} hint={t('promptFilter.guardV2Execution.conditions')}
                  checked={form.prompt_filter_enabled} disabled={saving}
                  onCheckedChange={value => setForm(current => ({ ...current, prompt_filter_enabled: value }))} />
                <SwitchField label={t('promptFilter.logMatches')} checked={form.prompt_filter_log_matches} disabled={saving}
                  onCheckedChange={value => setForm(current => ({ ...current, prompt_filter_log_matches: value }))} />
              </div>
              <Button variant="outline" asChild><NavLink to="/prompt-filter/sidecar">{t('promptFilter.templateBlockEnabled')}</NavLink></Button>
            <div className="rounded-xl border p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-sm font-semibold"><Network className="size-4 text-primary" />{t('promptFilter.newapiAdapterSummary')}</div>
                  <p className="mt-1 text-xs leading-5 text-muted-foreground">{t('promptFilter.newapiAdapterDesc')}</p>
                </div>
                <Button type="button" variant="outline" onClick={() => setNewAPISettingsOpen((open) => !open)}>
                  {newAPISettingsOpen ? t('promptFilter.collapseNewAPISettings') : t('promptFilter.configureNewAPISettings')}
                  <ChevronDown className={cn('size-4 transition-transform', newAPISettingsOpen && 'rotate-180')} />
                </Button>
              </div>
              {newAPISettingsOpen ? (
                <div className="mt-4 border-t pt-4">
                  <PromptFilterNewAPIBindings />
                </div>
              ) : null}
            </div>

            <KeywordPreblockEditor
              value={advancedDocument.value?.keyword_preblock}
              enabled={form.prompt_filter_enabled}
              disabled={saving || Boolean(advancedConfigError)}
              onPatch={(patch) => applyAdvancedPatches([patch])}
            />

            <div className="rounded-xl border p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-sm font-semibold"><Layers className="size-4 text-primary" />{t('promptFilter.expertSettingsSummary')}</div>
                  <p className="mt-1 text-xs leading-5 text-muted-foreground">{t('promptFilter.expertSettingsDesc')}</p>
                </div>
                <Button type="button" variant="outline" onClick={() => setExpertSettingsOpen((open) => !open)}>
                  {expertSettingsOpen ? t('promptFilter.collapseExpertSettings') : t('promptFilter.openExpertSettings')}
                  <ChevronDown className={cn('size-4 transition-transform', expertSettingsOpen && 'rotate-180')} />
                </Button>
              </div>

              {expertSettingsOpen ? (
                <div className="mt-4 space-y-5 border-t pt-4">
                  <AdvancedProtectionEditor value={form.prompt_filter_advanced_config} onChange={(value) => setForm((current) => ({ ...current, prompt_filter_advanced_config: value }))} />
                </div>
              ) : null}
            </div>
            </CardContent>
          </Card>
      <Card className="mt-4">
        <CardContent>
          <div className="mb-4 flex items-center justify-between gap-3 max-sm:flex-col max-sm:items-stretch">
            <SectionTitle title={t('promptFilter.recentLogsTitle')} />
            <Button variant="outline" asChild>
              <NavLink to="/prompt-filter/logs">{t('promptFilter.viewAllLogs')}</NavLink>
            </Button>
          </div>
          <PromptFilterLogsTable logs={data.recentLogs} compact />
        </CardContent>
      </Card>
        </>}
        {activeView === 'sidecar' && <>
          <PromptSidecarConsole
            templateBlockEnabled={templateBlockEnabled}
            onTemplateBlockChange={(value) => applyAdvancedPatches([{ path: ['template_block_enabled'], value }])}
            saving={saving}
            hasUnsavedError={Boolean(advancedConfigError)}
          />
          <details className="mt-4 rounded-xl border bg-card p-4 text-sm">
            <summary className="cursor-pointer font-semibold">{t('promptFilter.sidecarConsole.externalReview')}</summary>
            <label className="my-3 grid gap-2">{t('promptFilter.sidecarConsole.address')}
              <Input value={baseURL} disabled={saving || Boolean(advancedConfigError)}
                onChange={event => applyAdvancedPatches([{ path: ['sidecar', 'base_url'], value: event.target.value }])} />
            </label>
            <NavLink className="text-primary underline" to="/prompt-filter/overview">{t('promptFilter.guardV2.title')}</NavLink>
          </details>
        </>}

        {activeView === 'logs' ? <LogsView onPromptLogsChanged={refreshRecentLogs} /> : null}

        {activeView === 'requests' ? <PromptRequestRecords refresh={requestRefresh} /> : null}

        {activeView === 'profiles' ? <RiskProfilesView /> : null}

        {activeView === 'intelligence' ? <IntelligenceView /> : null}

        {activeView === 'docs' ? <DocsView /> : null}

      </>
    </StateShell>
  )
}

function PromptFilterTabs({ activeView }: { activeView: PromptFilterView }) {
  const { t } = useTranslation()
  const tabs = [
    { view: 'overview' as const, label: t('promptFilter.views.overview'), to: '/prompt-filter/overview' },
    { view: 'sidecar' as const, label: t('promptFilter.views.sidecar'), to: '/prompt-filter/sidecar' },
    { view: 'logs' as const, label: t('promptFilter.views.logs'), to: '/prompt-filter/logs' },
    { view: 'requests' as const, label: t('promptFilter.requests.tab'), to: '/prompt-filter/requests' },
    { view: 'profiles' as const, label: t('promptFilter.views.profiles'), to: '/prompt-filter/profiles' },
    { view: 'intelligence' as const, label: t('promptFilter.views.intelligence'), to: '/prompt-filter/intelligence' },
    { view: 'docs' as const, label: t('promptFilter.views.docs'), to: '/prompt-filter/docs' },
  ]
  const tabCount = tabs.length
  const activeIndex = Math.max(0, tabs.findIndex((tab) => tab.view === activeView))
  return (
    <div className="mb-5 flex justify-center">
      <div
        className="relative flex max-w-[1040px] w-full items-center gap-1 overflow-x-auto rounded-2xl border border-border bg-background/80 p-1 shadow-sm backdrop-blur-lg [-ms-overflow-style:none] [scrollbar-width:none] [&::-webkit-scrollbar]:hidden sm:grid"
        style={{ gridTemplateColumns: `repeat(${tabCount}, minmax(0, 1fr))` }}
        role="tablist"
      >
        <div
          className="pointer-events-none absolute left-1 top-1 hidden h-[calc(100%-0.5rem)] rounded-xl border border-primary/15 bg-primary/8 transition-transform duration-300 ease-out sm:block"
          style={{ width: `calc((100% - 0.5rem) / ${tabCount})`, transform: `translateX(${activeIndex * 100}%)` }}
        />
        {tabs.map((tab) => {
          const active = activeView === tab.view
          return (
            <NavLink
              key={tab.view}
              to={tab.to}
              role="tab"
              aria-selected={active}
              className={`relative z-10 flex h-9 shrink-0 items-center justify-center rounded-xl px-3 text-sm font-semibold transition-colors whitespace-nowrap ${
                active ? 'text-primary max-sm:bg-primary/10 max-sm:border max-sm:border-primary/20' : 'text-muted-foreground hover:text-foreground'
              }`}
            >
              {tab.label}
            </NavLink>
          )
        })}
      </div>
    </div>
  )
}

function AdvancedProtectionEditor({
  value,
  onChange,
}: {
  value: string
  onChange: (value: string) => void
}) {
  const { t } = useTranslation()
  const document = useMemo(() => parseAdvancedConfigDocument(value), [value])
  const config = useMemo(
    () => parseAdvancedProtection(document.value ?? {}),
    [document.value],
  )
  const applyPatches = (patches: readonly AdvancedConfigPatch[]) => {
    const result = patchAdvancedConfigDocument(value, patches)
    if (!result.ok) return
    onChange(result.serialized)
  }
  const update = <K extends keyof AdvancedProtectionConfig>(section: K, patch: Partial<AdvancedProtectionConfig[K]>) => {
    applyPatches(Object.entries(patch).map(([key, next]) => ({ path: [section, key], value: next })))
  }
  const setBool = <K extends keyof AdvancedProtectionConfig>(section: K, key: string, next: boolean) => {
    update(section, { [key]: next } as never)
  }
  const queryCount = config.intelligence.queries.length
  const updateEnforcementOverride = (
    key: 'conversation_lock_trigger_count' | 'conversation_lock_window_minutes' | 'conversation_lock_ttl_minutes',
    next: number | undefined,
  ) => {
    applyPatches([{ path: ['enforcement', key], value: optionalOverrideValue(next) }])
  }
  const updateSessionOnlyEnforcement = (next: boolean) => {
    applyPatches([{ path: ['enforcement', 'session_only_enforcement'], value: optionalOverrideValue(next ? true : undefined) }])
  }

  if (!document.ok) {
    return (
      <div role="alert" className="rounded-lg border border-destructive/30 bg-destructive/[0.06] p-4">
        <div className="flex items-start gap-3">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-destructive" />
          <div className="min-w-0">
            <div className="font-semibold text-foreground">{t('promptFilter.advancedConfigInvalidTitle')}</div>
            <p className="mt-1 text-sm leading-6 text-muted-foreground">{t('promptFilter.advancedConfigInvalidDescription')}</p>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="space-y-3">
      <SectionTitle title={t('promptFilter.advancedVisualTitle')} />
      <div className="grid gap-3">
        <AdvancedPanel title={t('promptFilter.conversationLockEnabled')}>
            <CompactField label={t('promptFilter.localBlockMessage')} hint={t('promptFilter.help.localBlockMessage')}>
              <Textarea
                rows={3}
                value={config.enforcement.local_block_message}
                placeholder={t('promptFilter.localBlockMessagePlaceholder')}
                onChange={(event) => update('enforcement', { local_block_message: Array.from(event.target.value).slice(0, 2000).join('') })}
              />
            </CompactField>
            <SwitchField label={t('promptFilter.conversationLockEnabled')} hint={t('promptFilter.help.conversationLockEnabled')} checked={config.enforcement.conversation_lock_enabled} onCheckedChange={(next) => update('enforcement', { conversation_lock_enabled: next })} />
            <SwitchField label={t('promptFilter.sessionOnlyEnforcement')} hint={t('promptFilter.help.sessionOnlyEnforcement')} checked={config.enforcement.session_only_enforcement === true} onCheckedChange={updateSessionOnlyEnforcement} />
            {config.enforcement.conversation_lock_enabled ? <div className="space-y-2">
              <div className="grid gap-3 sm:grid-cols-2">
                <CompactField label={t('promptFilter.conversationLockTTL')} hint={t('promptFilter.help.conversationLockTTL')}><DraftNumberInput min={1} max={720} value={config.enforcement.conversation_lock_ttl_hours} onValueChange={(next) => update('enforcement', { conversation_lock_ttl_hours: next })} /></CompactField>
                <CompactField label={t('promptFilter.conversationLockTTLMinutes')} hint={t('promptFilter.help.conversationLockTTLMinutes')}>
                  <OptionalNumberInput
                    min={1}
                    max={43200}
                    value={config.enforcement.conversation_lock_ttl_minutes}
                    placeholder={t('promptFilter.conversationLockTTLMinutesPlaceholder')}
                    onValueChange={(next) => updateEnforcementOverride('conversation_lock_ttl_minutes', next)}
                  />
                </CompactField>
                <CompactField label={t('promptFilter.conversationLockTriggerCount')} hint={t('promptFilter.help.conversationLockTriggerCount')}>
                  <OptionalNumberInput
                    min={1}
                    max={10}
                    value={config.enforcement.conversation_lock_trigger_count}
                    placeholder={t('promptFilter.conversationLockTriggerCountPlaceholder')}
                    onValueChange={(next) => updateEnforcementOverride('conversation_lock_trigger_count', next)}
                  />
                </CompactField>
                <CompactField label={t('promptFilter.conversationLockWindowMinutes')} hint={t('promptFilter.help.conversationLockWindowMinutes')}>
                  <OptionalNumberInput
                    min={1}
                    max={1440}
                    value={config.enforcement.conversation_lock_window_minutes}
                    placeholder={t('promptFilter.conversationLockWindowMinutesPlaceholder')}
                    onValueChange={(next) => updateEnforcementOverride('conversation_lock_window_minutes', next)}
                  />
                </CompactField>
                <CompactField label={t('promptFilter.userCyberCooldownMinutes')} hint={t('promptFilter.help.userCyberCooldownMinutes')}><DraftNumberInput min={1} max={1440} value={config.enforcement.user_cyber_cooldown_minutes} onValueChange={(next) => update('enforcement', { user_cyber_cooldown_minutes: next })} /></CompactField>
              </div>
              <p className="text-[11px] leading-relaxed text-muted-foreground">{t('promptFilter.conversationLockOptionalHint')}</p>
            </div> : null}
            <SwitchField label={t('promptFilter.cybStrikeEnabled')} hint={t('promptFilter.help.cybStrikeEnabled')} checked={config.enforcement.cyb_strike_enabled} disabled={config.enforcement.session_only_enforcement === true} onCheckedChange={(next) => update('enforcement', { cyb_strike_enabled: next })} />
        </AdvancedPanel>
        <AdvancedPanel title={t('promptFilter.outputScanTitle')}>
          <div className="flex items-center gap-3">
            <Switch checked={config.output.enabled} onCheckedChange={(next) => setBool('output', 'enabled', next)} />
            <span className="text-sm text-muted-foreground">{t('promptFilter.outputSimplifiedDesc')}</span>
          </div>
          {config.output.enabled ? <div className="mt-3"><SwitchField label={t('promptFilter.strictOnly')} hint={t('promptFilter.help.strictOnly')} checked={config.output.strict_only} onCheckedChange={(next) => setBool('output', 'strict_only', next)} /></div> : null}
        </AdvancedPanel>
        <AdvancedPanel
          title={t('promptFilter.intelligence.configTitle')}
          footer={(
            <details className="group rounded-md border border-foreground/15 bg-muted/15 open:bg-muted/25 dark:border-foreground/20">
              <summary className="flex h-9 cursor-pointer list-none items-center justify-between gap-2 px-3 text-sm font-medium marker:content-none [&::-webkit-details-marker]:hidden">
                <span className="flex items-center gap-2">
                  {t('promptFilter.intelligence.queries')}
                  <Badge variant="outline" className="h-5 font-normal">{queryCount}</Badge>
                </span>
                <ChevronDown className="size-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-180" />
              </summary>
              <div className="space-y-3 border-t px-3 py-3">
                <CompactField label={t('promptFilter.intelligence.queries')} hint={t('promptFilter.help.queries')}>
                  <Textarea
                    rows={3}
                    value={config.intelligence.queries.join('\n')}
                    placeholder="LLM jailbreak prompt injection"
                    onChange={(e) => update('intelligence', {
                      queries: e.target.value.split('\n').map((item) => item.trim()).filter(Boolean),
                    })}
                  />
                </CompactField>
                <div className="rounded-md bg-muted/50 p-2.5">
                  <div className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                    {t('promptFilter.intelligence.builtinQueries')}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {['LLM jailbreak prompt injection', 'ChatGPT jailbreak prompt', 'Codex prompt injection jailbreak', '大模型 破限 提示词', 'GPT 破甲 提示词', 'AI 越狱 提示词', '中文 prompt injection 绕过'].map((query) => (
                      <Badge key={query} variant="outline" className="text-[11px] font-normal">{query}</Badge>
                    ))}
                  </div>
                </div>
              </div>
            </details>
          )}
        >
          <div className="grid grid-cols-2 gap-x-3 gap-y-3 sm:grid-cols-4">
            <SwitchField
              label={t('promptFilter.intelligence.scheduleEnabled')}
              hint={t('promptFilter.help.scheduleEnabled')}
              checked={config.intelligence.enabled}
              onCheckedChange={(next) => setBool('intelligence', 'enabled', next)}
            />
            <CompactField label={t('promptFilter.intelligence.intervalHours')} hint={t('promptFilter.help.intervalHours')}>
              <DraftNumberInput min={1} max={720} value={config.intelligence.interval_hours} onValueChange={(v) => update('intelligence', { interval_hours: v })} />
            </CompactField>
            <CompactField label={t('promptFilter.intelligence.maxResults')} hint={t('promptFilter.help.maxResults')}>
              <DraftNumberInput min={1} max={100} value={config.intelligence.max_search_results} onValueChange={(v) => update('intelligence', { max_search_results: v })} />
            </CompactField>
            <SwitchField
              label={t('promptFilter.intelligence.modelEnabled')}
              hint={t('promptFilter.help.modelEnabled')}
              checked={config.intelligence.model_enabled}
              onCheckedChange={(next) => setBool('intelligence', 'model_enabled', next)}
            />
            <CompactField label={t('promptFilter.intelligence.model')} hint={t('promptFilter.help.model')}>
              <Input value={config.intelligence.model} onChange={(e) => update('intelligence', { model: e.target.value })} />
            </CompactField>
            <CompactField label={t('promptFilter.intelligence.maxModelCalls')} hint={t('promptFilter.help.maxModelCalls')}>
              <DraftNumberInput min={0} max={3} value={config.intelligence.max_model_calls} onValueChange={(v) => update('intelligence', { max_model_calls: v })} />
            </CompactField>
          </div>
        </AdvancedPanel>
      </div>
    </div>
  )
}

function FieldHint({ label, hint }: { label: string; hint?: string }) {
  if (!hint) return null
  return (
    <TooltipProvider delayDuration={150}>
      <Tooltip>
        <TooltipTrigger asChild>
          <button type="button" aria-label={`${label} help`} className="shrink-0 text-muted-foreground hover:text-primary" onClick={(event) => event.preventDefault()}>
            <HelpCircle className="size-3" />
          </button>
        </TooltipTrigger>
        <TooltipContent className="max-w-[320px] whitespace-normal leading-relaxed">{hint}</TooltipContent>
      </Tooltip>
    </TooltipProvider>
  )
}

function AdvancedPanel({
  title,
  hint,
  children,
  footer,
}: {
  title: string
  hint?: string
  children: ReactNode
  footer?: ReactNode
}) {
  return (
    <div className="flex h-full min-h-0 flex-col gap-3 rounded-lg border border-border/60 bg-background p-3.5 shadow-sm">
      <div className="flex h-5 items-center gap-1.5">
        <h3 className="text-sm font-semibold leading-none text-foreground">{title}</h3>
        <FieldHint label={title} hint={hint} />
      </div>
      <div className="min-w-0 flex-1">{children}</div>
      {footer ? <div className="mt-auto min-w-0">{footer}</div> : null}
    </div>
  )
}

function SoftCodeBlock({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <pre
      className={cn(
        'overflow-x-auto rounded-lg border border-foreground/10 bg-muted/40 p-3 font-mono text-xs leading-6 text-foreground/85 shadow-none',
        'dark:border-foreground/12 dark:bg-muted/30 dark:text-foreground/80',
        className,
      )}
    >
      <code className="whitespace-pre-wrap break-all">{children}</code>
    </pre>
  )
}

function CompactField({
  label,
  hint,
  children,
}: {
  label: string
  hint?: string
  children: ReactNode
}) {
  return (
    <label className="flex min-w-0 flex-col gap-1.5">
      <span className="flex h-4 items-center gap-1 truncate text-xs font-medium leading-none text-muted-foreground">
        <span className="truncate">{label}</span>
        <FieldHint label={label} hint={hint} />
      </span>
      <div className="min-w-0 [&_input]:h-9 [&_input]:border-border/60 [&_input]:shadow-none">
        {children}
      </div>
    </label>
  )
}

function SwitchField({
  label,
  hint,
  checked,
  disabled,
  onCheckedChange,
}: {
  label: string
  hint?: string
  checked: boolean
  disabled?: boolean
  onCheckedChange: (checked: boolean) => void
}) {
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <span className="flex h-4 items-center gap-1 truncate text-xs font-medium leading-none text-muted-foreground">
        <span className="truncate">{label}</span>
        <FieldHint label={label} hint={hint} />
      </span>
      <div className={cn('flex h-9 items-center rounded-md border border-foreground/15 bg-transparent px-3 dark:border-foreground/20 dark:bg-input/30', disabled && 'opacity-50')}>
        <Switch aria-label={label} checked={checked} disabled={disabled} onCheckedChange={onCheckedChange} />
      </div>
    </div>
  )
}

// Integer input for optional overrides: an empty field reports undefined so the
// caller can leave the backend default in place instead of writing 0.
function OptionalNumberInput({
  value,
  onValueChange,
  min,
  max,
  placeholder,
}: {
  value: number | undefined
  onValueChange: (value: number | undefined) => void
  min: number
  max: number
  placeholder?: string
}) {
  const [draft, setDraft] = useState<string | null>(null)
  return (
    <Input
      type="number"
      inputMode="numeric"
      step={1}
      min={min}
      max={max}
      placeholder={placeholder}
      value={draft ?? (value === undefined ? '' : String(value))}
      onChange={(event) => {
        const raw = event.currentTarget.value
        setDraft(raw)
        if (!raw.trim()) {
          if (value !== undefined) onValueChange(undefined)
          return
        }
        const parsed = parseDraftNumber(raw, { integer: true, min, max })
        if (parsed !== null && parsed !== value) onValueChange(parsed)
      }}
      onBlur={() => setDraft(null)}
    />
  )
}

function IntelligenceView() {
  const { t } = useTranslation()
  const { showToast } = useToast()
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<PromptIntelligenceRun | null>(null)
  const [history, setHistory] = useState<PromptIntelligenceRun[]>([])
  const [historyTotal, setHistoryTotal] = useState(0)
  const [historyPage, setHistoryPage] = useState(1)
  const [historyPageSize, setHistoryPageSize] = useState(10)
  const [historyLoading, setHistoryLoading] = useState(false)
  const [candidates, setCandidates] = useState<PromptIntelligenceCandidate[]>([])
  const [candidateTotal, setCandidateTotal] = useState(0)
  const [candidateLoading, setCandidateLoading] = useState(false)
  const [candidateStatus, setCandidateStatus] = useState('pending')
  const [candidateQuery, setCandidateQuery] = useState('')
  const [candidateQueryDraft, setCandidateQueryDraft] = useState('')
  const [candidatePage, setCandidatePage] = useState(1)
  const [candidatePageSize, setCandidatePageSize] = useState(20)
  const [candidateAction, setCandidateAction] = useState<number | null>(null)
  const [evidenceLoading, setEvidenceLoading] = useState<number | null>(null)
  const [evidenceDialog, setEvidenceDialog] = useState<PromptIntelligenceEvidenceResponse | null>(null)
  const [dismissTarget, setDismissTarget] = useState<PromptIntelligenceCandidate | null>(null)
  const [aiTarget, setAITarget] = useState<PromptIntelligenceCandidate | null>(null)
  const [aiModel, setAIModel] = useState('')
  const [aiAPIKeyID, setAIAPIKeyID] = useState('0')
  const [aiLoading, setAILoading] = useState(false)
  const [aiResult, setAIResult] = useState<PromptIntelligenceAIAnalysisResponse | null>(null)
  const [gatewayKeys, setGatewayKeys] = useState<PromptIntelligenceGatewayKey[]>([])
  const candidateLoadSequence = useRef(0)

  const loadHistory = useCallback(async (page = historyPage) => {
    setHistoryLoading(true)
    try {
      const value = await api.getPromptIntelligenceHistory(page, historyPageSize)
      setHistory(value.runs)
      setHistoryTotal(value.total)
    } catch (error) {
      showToast(getErrorMessage(error), 'error')
    } finally {
      setHistoryLoading(false)
    }
  }, [historyPage, historyPageSize, showToast])

  const loadCandidates = useCallback(async () => {
    const sequence = candidateLoadSequence.current + 1
    candidateLoadSequence.current = sequence
    setCandidateLoading(true)
    try {
      const value = await api.getPromptIntelligenceCandidates({ page: candidatePage, pageSize: candidatePageSize, status: candidateStatus, q: candidateQuery.trim() })
      if (candidateLoadSequence.current !== sequence) return
      setCandidates(value.candidates)
      setCandidateTotal(value.total)
    } catch (error) {
      if (candidateLoadSequence.current !== sequence) return
      showToast(getErrorMessage(error), 'error')
    } finally {
      if (candidateLoadSequence.current === sequence) setCandidateLoading(false)
    }
  }, [candidatePage, candidatePageSize, candidateQuery, candidateStatus, showToast])

  useEffect(() => { void loadHistory() }, [loadHistory])
  useEffect(() => { void loadCandidates() }, [loadCandidates])

  const run = async () => {
    setRunning(true)
    try {
      const value = await api.runPromptIntelligence()
      setResult(value)
      setHistoryPage(1)
      await Promise.all([loadHistory(1), loadCandidates()])
      showToast(t('promptFilter.intelligence.runSuccess', { count: value.candidates.length }))
    } catch (error) {
      showToast(getErrorMessage(error), 'error')
    } finally {
      setRunning(false)
    }
  }

  const dismiss = async () => {
    if (!dismissTarget) return
    setCandidateAction(dismissTarget.id)
    try {
      await api.dismissPromptIntelligenceCandidate(dismissTarget.id)
      showToast(t('promptFilter.intelligence.dismissSuccess'))
      setDismissTarget(null)
      await loadCandidates()
    } catch (error) {
      showToast(getErrorMessage(error), 'error')
    } finally {
      setCandidateAction(null)
    }
  }

  const viewEvidence = async (candidate: PromptIntelligenceCandidate) => {
    setEvidenceLoading(candidate.id)
    try {
      setEvidenceDialog(await api.getPromptIntelligenceCandidateEvidence(candidate.id))
    } catch (error) {
      showToast(getErrorMessage(error), 'error')
    } finally {
      setEvidenceLoading(null)
    }
  }

  const openAIAnalysis = async (candidate: PromptIntelligenceCandidate) => {
    setAITarget(candidate)
    const persisted = candidate.latest_ai_analysis ?? null
    setAIModel(persisted?.provider === 'account_pool' ? persisted.model : '')
    setAIAPIKeyID('0')
    setAIResult(persisted)
    if (!gatewayKeys.length) {
      try {
        const response = await api.getPromptIntelligenceAIProviders()
        setGatewayKeys(response.gateway_keys.filter((key) => key.status === 'active'))
      } catch {
        setGatewayKeys([])
      }
    }
  }

  const runAIAnalysis = async () => {
    if (!aiTarget) return
    setAILoading(true)
    try {
      const value = await api.analyzePromptIntelligenceCandidate(aiTarget.id, {
        provider: 'account_pool',
        model: aiModel.trim() || undefined,
        api_key_id: Number(aiAPIKeyID) || undefined,
        identity_update_mode: 'suggest',
      })
      setAIResult(value)
      showToast(t('promptFilter.intelligence.aiAnalysisSuccess'))
      await loadCandidates()
    } catch (error) {
      showToast(getErrorMessage(error), 'error')
    } finally {
      setAILoading(false)
    }
  }

  const lifecycleLabel = (status: string) => t(`promptFilter.intelligence.lifecycle.${status}`, { defaultValue: status || '-' })
  const sourceLabel = (source?: string) => t(`promptFilter.intelligence.source.${source || 'unknown'}`, { defaultValue: source || '-' })
  // 标题统一带上候选 ID（#417）：列表、证据和归因弹窗都用它，
  // 与上游 CY 事件详情里的「候选 · #ID」一一对应。
  const candidateTitle = (candidate: PromptIntelligenceCandidate) => `#${candidate.id} · ${candidate.kind === 'evidence'
    ? t(candidate.lifecycle_status === 'published' ? 'promptFilter.intelligence.attributedEvidence' : 'promptFilter.intelligence.awaitingAttribution')
    : candidate.name || t('promptFilter.intelligence.unnamedRule')}`

  const candidateLifecycleLabel = (candidate: PromptIntelligenceCandidate) => candidate.kind === 'evidence' && candidate.lifecycle_status === 'published'
    ? t('promptFilter.intelligence.attributed')
    : lifecycleLabel(candidate.lifecycle_status)

  return (
    <div className="space-y-5">
      <Card>
        <CardContent className="p-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold">{t('promptFilter.intelligence.title')}</h2>
              <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t('promptFilter.intelligence.description')}</p>
            </div>
            <Button onClick={() => void run()} disabled={running}>
              <Search className="size-4" />
              {running ? t('promptFilter.intelligence.running') : t('promptFilter.intelligence.run')}
            </Button>
          </div>
          <div className="mt-4 rounded-lg border border-[hsl(var(--warning))]/30 bg-[hsl(var(--warning-bg))] p-3 text-sm text-muted-foreground">
            {t('promptFilter.intelligence.auditHint')}
          </div>
        </CardContent>
      </Card>

      {result ? (
        <Card>
          <CardContent className="p-5">
            <div className="mb-4 flex flex-wrap gap-3 text-sm text-muted-foreground">
              <span>{t('promptFilter.intelligence.sources')}: {result.sources.length}</span>
              <span>{t('promptFilter.intelligence.modelCalls')}: {result.model_calls}</span>
              <span>{t('promptFilter.intelligence.candidates')}: {result.candidates.length}</span>
              <span>{t('promptFilter.intelligence.staged')}: {result.staged}</span>
            </div>
            {result.errors.length ? <div className="mb-4 rounded-lg border border-destructive/30 p-3 text-sm text-destructive">{result.errors.join('；')}</div> : null}
            <p className="text-sm text-muted-foreground">{t('promptFilter.intelligence.resultHint')}</p>
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardContent className="p-5">
          <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold">{t('promptFilter.intelligence.reviewTitle')}</h2>
              <p className="mt-1 text-sm text-muted-foreground">{t('promptFilter.intelligence.reviewDesc')}</p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={candidateStatus}
                onValueChange={(value) => { setCandidateStatus(value); setCandidatePage(1) }}
                options={['pending', 'published', 'dismissed', 'all'].map((status) => ({ value: status, label: lifecycleLabel(status) }))}
              />
              <Input
                className="w-56"
                placeholder={t('promptFilter.intelligence.searchPlaceholder')}
                value={candidateQueryDraft}
                onChange={(event) => setCandidateQueryDraft(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter') {
                    setCandidatePage(1)
                    setCandidateQuery(candidateQueryDraft)
                  }
                }}
              />
              <Button size="sm" onClick={() => { setCandidatePage(1); setCandidateQuery(candidateQueryDraft) }}>
                <Search className="size-4" />
                {t('promptFilter.intelligence.search')}
              </Button>
              <Button variant="outline" size="sm" onClick={() => void loadCandidates()} disabled={candidateLoading}>
                <RefreshCw className="size-4" />
                {t('common.refresh')}
              </Button>
            </div>
          </div>
          <div className="mb-3 text-xs text-muted-foreground">{t('promptFilter.intelligence.reviewCount', { count: candidateTotal })}</div>
          <div className="overflow-x-auto rounded-lg border border-border bg-card">
            {/* 固定列宽：规则正则和说明只能在第一列内换行，不能横向压到来源 / 状态列上。 */}
            <Table className="min-w-[1280px] table-fixed">
            <TableHeader>
              <TableRow>
                <TableHead>{t('promptFilter.intelligence.ruleOrEvidence')}</TableHead>
                <TableHead className="w-[150px]">{t('promptFilter.intelligence.sourceLabel')}</TableHead>
                <TableHead className="w-[100px]">{t('promptFilter.intelligence.statusLabel')}</TableHead>
                <TableHead className="w-[70px]">{t('promptFilter.intelligence.evidenceCount')}</TableHead>
                <TableHead className="w-[160px]">{t('promptFilter.intelligence.lastSeen')}</TableHead>
                <TableHead className="w-[430px] text-right">{t('common.actions')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {candidates.map((candidate) => (
                <TableRow key={candidate.id}>
                  <TableCell className="min-w-0 whitespace-normal align-top">
                    <div className="flex flex-wrap items-center gap-2 font-medium">
                      {candidateTitle(candidate)}
                      <Badge variant="outline">{candidate.kind === 'evidence' ? t('promptFilter.intelligence.evidenceOnly') : candidate.change_type === 'update' ? t('promptFilter.intelligence.update') : t('promptFilter.intelligence.new')}</Badge>
                      {candidate.ai_analyzed ? (
                        <Badge className="bg-sky-500/12 text-sky-600 dark:bg-sky-500/20 dark:text-sky-400">
                          {t('promptFilter.intelligence.aiLearned')}
                          {candidate.ai_analysis_count && candidate.ai_analysis_count > 1 ? ` ×${candidate.ai_analysis_count}` : ''}
                        </Badge>
                      ) : null}
                    </div>
                    {candidate.pattern ? <code className="mt-1 block whitespace-pre-wrap break-all text-xs text-muted-foreground">{candidate.pattern}</code> : null}
                    {candidate.kind === 'pattern' ? (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        <Badge variant="outline">{t('promptFilter.intelligence.category')}: {candidate.category || '-'}</Badge>
                        <Badge variant="outline">{t('promptFilter.intelligence.weight')}: {candidate.weight}</Badge>
                        {candidate.strict ? <Badge variant="outline" className="border-destructive/40 text-destructive">strict</Badge> : null}
                      </div>
                    ) : null}
                    {candidate.sample_preview ? <p className="mt-1 line-clamp-2 break-words text-xs text-muted-foreground">{candidate.sample_preview}</p> : null}
                    {candidate.rationale ? <p className="mt-1 break-words text-xs text-muted-foreground">{candidate.rationale}</p> : null}
                  </TableCell>
                  <TableCell className="align-top"><Badge variant="outline">{sourceLabel(candidate.source)}</Badge></TableCell>
                  <TableCell className="align-top"><Badge variant="outline">{candidateLifecycleLabel(candidate)}</Badge></TableCell>
                  <TableCell className="align-top">{candidate.evidence_count}</TableCell>
                  <TableCell className="whitespace-nowrap align-top text-sm text-muted-foreground">{candidate.last_seen_at ? formatBeijingTime(candidate.last_seen_at) : '-'}</TableCell>
                  <TableCell className="whitespace-normal align-top">
                    <div className="flex flex-wrap justify-end gap-2">
                      <Button size="sm" variant="outline" disabled={evidenceLoading === candidate.id} onClick={() => void viewEvidence(candidate)}>
                        <FileText className="size-4" />
                        {t('promptFilter.intelligence.viewEvidence')}
                      </Button>
                      {candidate.kind === 'evidence' && (candidate.lifecycle_status === 'pending' || candidate.ai_analyzed) ? (
                          <Button size="sm" variant="outline" disabled={candidateAction === candidate.id} onClick={() => void openAIAnalysis(candidate)}>
                            <Sparkles className="size-4" />
                            {candidate.ai_analyzed ? t('promptFilter.intelligence.aiViewResult') : t('promptFilter.intelligence.aiAnalyze')}
                          </Button>
                      ) : null}
                      {candidate.lifecycle_status === 'pending' ? (
                        <Button size="sm" variant="outline" disabled={candidateAction === candidate.id} onClick={() => setDismissTarget(candidate)}>
                          {t('promptFilter.intelligence.dismiss')}
                        </Button>
                      ) : null}
                    </div>
                  </TableCell>
                </TableRow>
              ))}
              {!candidateLoading && !candidates.length ? <TableRow><TableCell colSpan={6} className="py-8 text-center text-muted-foreground">{t('promptFilter.intelligence.noReviewCandidates')}</TableCell></TableRow> : null}
            </TableBody>
          </Table>
          </div>
          <Pagination
            page={candidatePage}
            totalPages={Math.max(1, Math.ceil(candidateTotal / candidatePageSize))}
            totalItems={candidateTotal}
            pageSize={candidatePageSize}
            onPageChange={setCandidatePage}
            onPageSizeChange={(next) => { setCandidatePage(1); setCandidatePageSize(next) }}
            pageSizeOptions={DEFAULT_PAGE_SIZE_OPTIONS}
          />
        </CardContent>
      </Card>

      <Card>
        <CardContent className="p-5">
          <div className="mb-4 flex items-center justify-between"><div><h2 className="text-base font-semibold">{t('promptFilter.intelligence.historyTitle')}</h2><p className="mt-1 text-sm text-muted-foreground">{t('promptFilter.intelligence.historyDesc')}</p></div><Button variant="outline" size="sm" onClick={() => void loadHistory()} disabled={historyLoading}><RefreshCw className="size-4" />{t('common.refresh')}</Button></div>
          <div className="space-y-3">
            {history.map((run, index) => (
              <div key={`${run.started_at}-${index}`} className="rounded-lg border p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-medium">{formatBeijingTime(run.started_at)}</div>
                  <div className="flex flex-wrap gap-2">
                    <Badge variant="outline">{t('promptFilter.intelligence.sources')} {run.sources.length}</Badge>
                    <Badge variant="outline">{t('promptFilter.intelligence.candidates')} {run.candidates.length}</Badge>
                    <Badge variant="outline">{t('promptFilter.intelligence.staged')} {run.staged ?? run.added ?? 0}</Badge>
                    <Badge variant="outline">{t('promptFilter.intelligence.modelCalls')} {run.model_calls}</Badge>
                  </div>
                </div>
                <div className="mt-3 grid gap-2 md:grid-cols-2">
                  {run.sources.map((source) => (
                    <a key={source.url} href={source.url} target="_blank" rel="noreferrer" className="rounded-md bg-muted/40 p-2 text-sm hover:text-primary">
                      <div className="font-medium">{source.title}</div>
                      <div className="truncate text-xs text-muted-foreground">{source.url}</div>
                    </a>
                  ))}
                </div>
                {run.candidates.length ? (
                  <details className="group mt-3 rounded-md border bg-muted/10">
                    <summary className="flex cursor-pointer list-none items-center justify-between px-3 py-2 text-sm font-medium marker:content-none [&::-webkit-details-marker]:hidden">
                      {t('promptFilter.intelligence.historyCandidates')}
                      <ChevronDown className="size-4 text-muted-foreground transition-transform group-open:rotate-180" />
                    </summary>
                    <div className="space-y-2 border-t p-3">
                      {run.candidates.map((candidate, candidateIndex) => (
                        <div key={`${candidate.name}-${candidate.pattern}-${candidateIndex}`} className="rounded-md bg-background p-3 text-sm">
                          <div className="flex flex-wrap items-center gap-2 font-medium">
                            {candidate.name || t('promptFilter.intelligence.unnamedRule')}
                            <Badge variant="outline">{(candidate.change_type || candidate.status) === 'update' ? t('promptFilter.intelligence.update') : t('promptFilter.intelligence.new')}</Badge>
                          </div>
                          {candidate.pattern ? <code className="mt-1 block break-all text-xs text-muted-foreground">{candidate.pattern}</code> : null}
                        </div>
                      ))}
                    </div>
                  </details>
                ) : null}
                {run.errors.length ? <div className="mt-3 text-sm text-destructive">{run.errors.join('；')}</div> : null}
              </div>
            ))}
            {!historyLoading && !history.length ? <div className="py-8 text-center text-muted-foreground">{t('promptFilter.intelligence.noHistory')}</div> : null}
          </div>
          <Pagination
            page={historyPage}
            totalPages={Math.max(1, Math.ceil(historyTotal / historyPageSize))}
            totalItems={historyTotal}
            pageSize={historyPageSize}
            onPageChange={setHistoryPage}
            onPageSizeChange={(next) => { setHistoryPage(1); setHistoryPageSize(next) }}
            pageSizeOptions={DEFAULT_PAGE_SIZE_OPTIONS}
          />
        </CardContent>
      </Card>

      <Dialog open={Boolean(aiTarget)} onOpenChange={(open) => { if (!open && !aiLoading) { setAITarget(null); setAIResult(null) } }}>
        <DialogContent className="max-h-[90vh] max-w-4xl overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{t('promptFilter.intelligence.aiAnalysisTitle')}</DialogTitle>
            <DialogDescription>{t('promptFilter.intelligence.aiAnalysisDesc')}</DialogDescription>
          </DialogHeader>
          {aiTarget?.sample_preview ? (
            <div className="rounded-lg border border-[hsl(var(--warning))]/30 bg-[hsl(var(--warning-bg))] p-3 text-sm whitespace-pre-wrap break-words">
              {aiTarget.sample_preview}
            </div>
          ) : null}
          <div className="grid gap-4 md:grid-cols-2">
            <Field label={t('promptFilter.intelligence.aiModel')} hint={t('promptFilter.intelligence.aiModelHint')}>
              <Input value={aiModel} onChange={(event) => setAIModel(event.target.value)} placeholder={t('promptFilter.intelligence.aiModelDefault')} />
            </Field>
              <Field label={t('promptFilter.intelligence.aiGatewayKey')} hint={t('promptFilter.intelligence.aiGatewayKeyHint')}>
                <Select
                  value={aiAPIKeyID}
                  onValueChange={setAIAPIKeyID}
                  options={[
                    { value: '0', label: t('promptFilter.intelligence.aiGatewayKeyAuto') },
                    ...gatewayKeys.map((key) => ({ value: String(key.id), label: `${key.name || `#${key.id}`} · ${key.masked}` })),
                  ]}
                />
              </Field>
          </div>

          {aiResult ? (
            <div className="space-y-4 rounded-xl border p-4">
              <div className="flex flex-wrap items-center gap-2">
                <Badge>{t(`promptFilter.intelligence.aiDecision.${aiResult.decision.decision}`, { defaultValue: aiResult.decision.decision })}</Badge>
                <Badge className="bg-sky-500/12 text-sky-600 dark:bg-sky-500/20 dark:text-sky-400">{t('promptFilter.intelligence.aiLearned')}</Badge>
                <Badge variant="outline">{t('promptFilter.intelligence.aiConfidence')}: {(aiResult.decision.confidence * 100).toFixed(0)}%</Badge>
                <Badge variant="outline">{aiResult.provider} · {aiResult.model}</Badge>
                {aiResult.evidence_basis === 'context_only' ? <Badge variant="secondary">{t('promptFilter.intelligence.aiContextOnlyBasis')}</Badge> : null}
              </div>
              <p className="text-sm">{aiResult.decision.reason || t('promptFilter.intelligence.aiNoReason')}</p>
              {aiResult.decision.rule ? (
                <div className="rounded-lg border p-3">
                  <div className="font-medium">{t('promptFilter.intelligence.aiRuleSuggestion')}</div>
                  <div className="mt-2 flex flex-wrap gap-2 text-xs">
                    <Badge variant="outline">{aiResult.decision.rule.name}</Badge>
                    <Badge variant="outline">{aiResult.decision.rule.category}</Badge>
                    <Badge variant="outline">{t('promptFilter.intelligence.weight')}: {aiResult.decision.rule.weight}</Badge>
                  </div>
                  <code className="mt-2 block break-all rounded bg-muted/40 p-2 text-xs">{aiResult.decision.rule.pattern}</code>
                  {aiResult.rule_candidate ? <p className="mt-2 text-xs text-[hsl(var(--success))]">{t('promptFilter.intelligence.aiRuleStaged')}</p> : null}
                  {aiResult.rule_error ? <p className="mt-2 text-xs text-destructive">{aiResult.rule_error}</p> : null}
                </div>
              ) : null}
              {aiResult.decision.identity_patch ? (
                <div className="rounded-lg border p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-medium">{t('promptFilter.intelligence.aiIdentitySuggestion')}</div>
                    {aiResult.identity_update.applied ? (
                      <Badge className="bg-[hsl(var(--success-bg))] text-[hsl(var(--success))]">{t('promptFilter.intelligence.identityAppliedBadge')}</Badge>
                    ) : aiResult.identity_update.rolled_back ? (
                      <Badge variant="outline">{t('promptFilter.intelligence.identityRolledBackBadge')}</Badge>
                    ) : aiResult.identity_update.block_reason ? (
                      <Badge variant="outline">{t('promptFilter.intelligence.identityBlockedBadge')}</Badge>
                    ) : (
                      <Badge variant="outline">{t('promptFilter.intelligence.identityPendingBadge')}</Badge>
                    )}
                  </div>
                  <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
                    {aiResult.decision.identity_patch.clauses.map((clause, index) => <li key={`${clause}-${index}`}>{clause}</li>)}
                  </ul>
                  {aiResult.identity_update.block_reason ? <p className="mt-2 text-xs text-[hsl(var(--warning))]">{aiResult.identity_update.block_reason}</p> : null}
                </div>
              ) : null}
            </div>
          ) : null}
          <DialogFooter>
            <Button variant="outline" disabled={aiLoading} onClick={() => { setAITarget(null); setAIResult(null) }}>{t('common.close')}</Button>
            <Button disabled={aiLoading || !aiTarget || aiTarget.lifecycle_status !== 'pending' || Boolean(aiResult?.identity_update.applied)} onClick={() => void runAIAnalysis()}>
              <Sparkles className="size-4" />
              {aiLoading ? t('promptFilter.intelligence.aiAnalyzing') : aiResult ? t('promptFilter.intelligence.aiRunAgain') : t('promptFilter.intelligence.aiRunAnalysis')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={Boolean(evidenceDialog)} onOpenChange={(open) => { if (!open) setEvidenceDialog(null) }}>
        <DialogContent className="max-h-[85vh] max-w-4xl overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{t('promptFilter.intelligence.evidenceTitle')}</DialogTitle>
            <DialogDescription>{evidenceDialog ? candidateTitle(evidenceDialog.candidate) : ''}</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            {evidenceDialog?.evidence.map((evidence) => (
              <div key={evidence.id} className="rounded-lg border p-4">
                <div className="mb-2 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                  <Badge variant="outline">{sourceLabel(evidence.source_kind)}</Badge>
                  {evidence.protocol ? <span>{evidence.protocol}</span> : null}
                  {evidence.provider ? <span>{evidence.provider}</span> : null}
                  {evidence.model ? <span>{evidence.model}</span> : null}
                  {evidence.api_key_name ? <span>{evidence.api_key_name}</span> : null}
                  <span>{formatBeijingTime(evidence.observed_at)}</span>
                </div>
                {evidence.incident_id ? (
                  <div className="mb-3">
                    <div className="mb-1 text-xs font-semibold text-muted-foreground">{t('promptFilter.cyberRiskSubjects')} · <span className="font-mono font-normal">{evidence.incident_id.slice(0, 8)}</span></div>
                    <PromptRiskSubjectList subjects={evidence.risk_subjects ?? []} compact />
                  </div>
                ) : null}
                {evidence.sample_preview ? <p className="whitespace-pre-wrap break-words text-sm">{evidence.sample_preview}</p> : null}
                {evidence.source_ref ? <p className="mt-2 break-all text-xs text-muted-foreground">{t('promptFilter.intelligence.sourceReference')}: {evidence.source_ref}</p> : null}
                {Object.keys(evidence.metadata || {}).length ? <SoftCodeBlock className="mt-3">{JSON.stringify(evidence.metadata, null, 2)}</SoftCodeBlock> : null}
              </div>
            ))}
            {evidenceDialog && !evidenceDialog.evidence.length ? <div className="py-8 text-center text-muted-foreground">{t('promptFilter.intelligence.noEvidence')}</div> : null}
          </div>
          <DialogFooter><Button variant="outline" onClick={() => setEvidenceDialog(null)}>{t('common.close')}</Button></DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={Boolean(dismissTarget)} onOpenChange={(open) => { if (!open && candidateAction === null) setDismissTarget(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('promptFilter.intelligence.dismissTitle')}</DialogTitle>
            <DialogDescription>{t('promptFilter.intelligence.dismissDesc', { name: dismissTarget ? candidateTitle(dismissTarget) : '' })}</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" disabled={candidateAction !== null} onClick={() => setDismissTarget(null)}>{t('common.cancel')}</Button>
            <Button variant="destructive" disabled={candidateAction !== null} onClick={() => void dismiss()}>{t('promptFilter.intelligence.dismiss')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

    </div>
  )
}

function DocsView() {
  const { t } = useTranslation()
  return <Card><CardContent className="space-y-3 text-sm leading-6">
    <SectionTitle title={t('promptFilter.templateBlockEnabled')} />
    <p>{t('promptFilter.help.templateBlockEnabled')}</p>
    <p>{t('promptFilter.keywordPreblock.warning')}</p>
    <SectionTitle title={t('promptFilter.guardV2Execution.title')} />
    <p>{t('promptFilter.guardV2Execution.conditions')}</p>
    <p>{t('promptFilter.guardV2Execution.warning')}</p>
    <p>{t('promptFilter.guardV2Execution.scope')}</p>
    <p>{t('promptFilter.guardV2Execution.failurePolicy')}</p>
  </CardContent></Card>
}

function PromptLogFilterControls({
  draftFilters,
  setDraftFilters,
  onApply,
  onReset,
  loading,
  showAction = false,
  showSource = false,
  showReviewResult = false,
}: {
  draftFilters: LogFilters
  setDraftFilters: Dispatch<SetStateAction<LogFilters>>
  onApply: () => void
  onReset: () => void
  loading: boolean
  showAction?: boolean
  showSource?: boolean
  showReviewResult?: boolean
}) {
  const { t } = useTranslation()

  return (
    <>
      <div className="mb-3 grid grid-cols-[repeat(auto-fit,minmax(160px,1fr))] gap-3">
        {showReviewResult ? (
          <Field label={t('promptFilter.reviewResultFilter')}>
            <Select
              value={draftFilters.reviewResult}
              onValueChange={(value) => setDraftFilters((current) => ({ ...current, reviewResult: value }))}
              options={[
                { label: t('common.all'), value: '' },
                { label: t('promptFilter.labels.reviewFlagged'), value: 'flagged' },
                { label: t('promptFilter.labels.reviewCleared'), value: 'cleared' },
                { label: t('promptFilter.reviewResultError'), value: 'error' },
              ]}
            />
          </Field>
        ) : null}
        {showAction ? (
          <Field label={t('promptFilter.reviewFinalAction')}>
            <Select
              value={draftFilters.action}
              onValueChange={(value) => setDraftFilters((current) => ({ ...current, action: value }))}
              options={[
                { label: t('common.all'), value: '' },
                { label: t('promptFilter.modeBlock'), value: 'block' },
                { label: t('promptFilter.modeWarn'), value: 'warn' },
                { label: t('promptFilter.actionAllow'), value: 'allow' },
              ]}
            />
          </Field>
        ) : null}
        {showSource ? (
          <Field label={t('promptFilter.source')}>
            <Select
              value={draftFilters.source}
              onValueChange={(value) => setDraftFilters((current) => ({ ...current, source: value }))}
              options={[
                { label: t('common.all'), value: '' },
                { label: t('promptFilter.sources.local_filter'), value: 'local_filter' },
                { label: t('promptFilter.sources.upstream_cyber_policy'), value: 'upstream_cyber_policy' },
              ]}
            />
          </Field>
        ) : null}
        <Field label={t('promptFilter.endpoint')}>
          <Input value={draftFilters.endpoint} onChange={(event) => setDraftFilters((current) => ({ ...current, endpoint: event.target.value }))} placeholder="/v1/responses" />
        </Field>
        <Field label={t('promptFilter.model')}>
          <Input value={draftFilters.model} onChange={(event) => setDraftFilters((current) => ({ ...current, model: event.target.value }))} placeholder="gpt-5.5" />
        </Field>
        <Field label={t('promptFilter.apiKeyId')}>
          <Input value={draftFilters.apiKeyId} onChange={(event) => setDraftFilters((current) => ({ ...current, apiKeyId: event.target.value }))} placeholder="ID" />
        </Field>
        <Field label={t('promptFilter.keyword')}>
          <Input value={draftFilters.q} onChange={(event) => setDraftFilters((current) => ({ ...current, q: event.target.value }))} placeholder={t('promptFilter.keywordPlaceholder')} />
        </Field>
      </div>
      <div className="mb-4 flex flex-wrap gap-2">
        <Button onClick={onApply} disabled={loading}>
          <Search className="size-4" />
          {t('promptFilter.applyFilters')}
        </Button>
        <Button variant="outline" onClick={onReset} disabled={loading}>
          <X className="size-4" />
          {t('promptFilter.resetFilters')}
        </Button>
      </div>
    </>
  )
}

type PromptLogClearSection = 'incidents' | 'review' | 'local'

function LogsView({ onPromptLogsChanged }: { onPromptLogsChanged: () => Promise<void> }) {
  const { t } = useTranslation()
  const { showToast } = useToast()
  const [searchParams] = useSearchParams()
  const auditReference = searchParams.get('audit')?.trim() || ''
  const initialLogFilters = () => ({ ...emptyFilters, q: auditReference })
  const initialLocalLogFilters = () => ({ ...defaultLocalLogFilters, q: auditReference })
  const [incidentDraftFilters, setIncidentDraftFilters] = useState<LogFilters>(initialLogFilters)
  const [incidentFilters, setIncidentFilters] = useState<LogFilters>(initialLogFilters)
  const [reviewDraftFilters, setReviewDraftFilters] = useState<LogFilters>(initialLogFilters)
  const [reviewFilters, setReviewFilters] = useState<LogFilters>(initialLogFilters)
  const [localDraftFilters, setLocalDraftFilters] = useState<LogFilters>(initialLocalLogFilters)
  const [localFilters, setLocalFilters] = useState<LogFilters>(initialLocalLogFilters)
  const [logPage, setLogPage] = useState(1)
  const [logPageSize, setLogPageSize] = usePersistedPageSize('prompt_filter_logs', 20, DEFAULT_PAGE_SIZE_OPTIONS)
  const [reviewPage, setReviewPage] = useState(1)
  const [reviewPageSize, setReviewPageSize] = usePersistedPageSize('prompt_review_logs', 20, DEFAULT_PAGE_SIZE_OPTIONS)
  const [incidentPage, setIncidentPage] = useState(1)
  const [incidentPageSize, setIncidentPageSize] = usePersistedPageSize('prompt_policy_incidents', 20, DEFAULT_PAGE_SIZE_OPTIONS)
  const [logs, setLogs] = useState<PromptFilterLog[]>([])
  const [total, setTotal] = useState(0)
  const [reviewLogs, setReviewLogs] = useState<PromptFilterLog[]>([])
  const [reviewTotal, setReviewTotal] = useState(0)
  const [incidents, setIncidents] = useState<PromptPolicyIncident[]>([])
  const [incidentTotal, setIncidentTotal] = useState(0)
  const [localLoading, setLocalLoading] = useState(false)
  const [reviewLoading, setReviewLoading] = useState(false)
  const [incidentLoading, setIncidentLoading] = useState(false)
  const [localError, setLocalError] = useState<string | null>(null)
  const [reviewError, setReviewError] = useState<string | null>(null)
  const [incidentError, setIncidentError] = useState<string | null>(null)
  const [clearingSection, setClearingSection] = useState<PromptLogClearSection | null>(null)
  const [retention, setRetention] = useState<PromptLogRetention | null>(null)
  const [retentionDraft, setRetentionDraft] = useState<number>(7)
  const [retentionSaving, setRetentionSaving] = useState(false)
  const [retentionRunning, setRetentionRunning] = useState(false)
  const loadRetention = useCallback(async () => {
    try {
      const next = await api.getPromptLogRetention()
      setRetention(next)
      setRetentionDraft(next.retention_days)
      setRetentionRunning(next.running)
    } catch {
      /* 保留设置读取失败不影响日志页其它功能 */
    }
  }, [])
  useEffect(() => {
    void loadRetention()
  }, [loadRetention])
  const saveRetention = async () => {
    setRetentionSaving(true)
    try {
      const next = await api.updatePromptLogRetention(retentionDraft)
      setRetention(next)
      showToast(t('promptFilter.retention.saved', { days: next.retention_days }))
    } catch (err) {
      showToast(`${t('promptFilter.retention.saveFailed')}: ${getErrorMessage(err)}`, 'error')
    } finally {
      setRetentionSaving(false)
    }
  }
  const runRetentionNow = async () => {
    try {
      await api.runPromptLogRetention()
      setRetentionRunning(true)
      showToast(t('promptFilter.retention.started'))
    } catch (err) {
      showToast(`${t('promptFilter.retention.runFailed')}: ${getErrorMessage(err)}`, 'error')
    }
  }
  const [auditHealth, setAuditHealth] = useState<PromptPolicyAuditHealth | null>(null)
  const [auditHealthOpen, setAuditHealthOpen] = useState(false)
  const [auditHealthLoading, setAuditHealthLoading] = useState(false)
  const [auditHealthError, setAuditHealthError] = useState<string | null>(null)

  const loadLocalLogs = useCallback(async (pageOverride?: number) => {
    setLocalLoading(true)
    setLocalError(null)
    try {
      const result = await api.getPromptFilterLogs({
        page: pageOverride ?? logPage,
        pageSize: logPageSize,
        action: localFilters.action,
        source: localFilters.source,
        endpoint: localFilters.endpoint,
        model: localFilters.model,
        apiKeyId: localFilters.apiKeyId,
        q: localFilters.q,
      })
      setLogs(result.logs ?? [])
      setTotal(result.total ?? 0)
    } catch (err) {
      setLocalError(getErrorMessage(err))
    } finally {
      setLocalLoading(false)
    }
  }, [localFilters, logPage, logPageSize])

  const loadReviewLogs = useCallback(async (pageOverride?: number) => {
    setReviewLoading(true)
    setReviewError(null)
    try {
      const result = await api.getPromptFilterLogs({
        page: pageOverride ?? reviewPage,
        pageSize: reviewPageSize,
        action: reviewFilters.action,
        endpoint: reviewFilters.endpoint,
        model: reviewFilters.model,
        apiKeyId: reviewFilters.apiKeyId,
        q: reviewFilters.q,
        reviewed: true,
        reviewResult: reviewFilters.reviewResult,
      })
      setReviewLogs(result.logs ?? [])
      setReviewTotal(result.total ?? 0)
    } catch (err) {
      setReviewError(getErrorMessage(err))
    } finally {
      setReviewLoading(false)
    }
  }, [reviewFilters, reviewPage, reviewPageSize])

  // 后台清理进行中时轮询状态，跑完后刷新日志计数。
  useEffect(() => {
    if (!retentionRunning) return
    const timer = window.setInterval(async () => {
      try {
        const next = await api.getPromptLogRetention()
        setRetention(next)
        if (!next.running) {
          setRetentionRunning(false)
          setLogPage(1)
          setReviewPage(1)
          await Promise.all([loadReviewLogs(1), loadLocalLogs(1)])
        }
      } catch {
        /* ignore */
      }
    }, 2000)
    return () => window.clearInterval(timer)
  }, [retentionRunning, loadReviewLogs, loadLocalLogs])


  const loadIncidents = useCallback(async () => {
    setIncidentLoading(true)
    setIncidentError(null)
    try {
      const result = await api.getPromptPolicyIncidents({
        page: incidentPage,
        pageSize: incidentPageSize,
        endpoint: incidentFilters.endpoint,
        model: incidentFilters.model,
        apiKeyId: incidentFilters.apiKeyId,
        q: incidentFilters.q,
      })
      setIncidents(result.incidents ?? [])
      setIncidentTotal(result.total ?? 0)
    } catch (err) {
      setIncidentError(getErrorMessage(err))
    } finally {
      setIncidentLoading(false)
    }
  }, [incidentFilters, incidentPage, incidentPageSize])

  useEffect(() => {
    void loadLocalLogs()
  }, [loadLocalLogs])

  useEffect(() => {
    void loadReviewLogs()
  }, [loadReviewLogs])

  useEffect(() => {
    void loadIncidents()
  }, [loadIncidents])

  const refreshAll = useCallback(async () => {
    await Promise.all([loadIncidents(), loadReviewLogs(), loadLocalLogs()])
  }, [loadIncidents, loadLocalLogs, loadReviewLogs])

  const showAuditHealth = async () => {
    setAuditHealthOpen(true)
    setAuditHealthLoading(true)
    setAuditHealthError(null)
    try {
      setAuditHealth(await api.getPromptPolicyAuditHealth())
    } catch (err) {
      setAuditHealthError(getErrorMessage(err))
    } finally {
      setAuditHealthLoading(false)
    }
  }

  const clearLogSection = async (section: PromptLogClearSection) => {
    setClearingSection(section)
    try {
      if (section === 'incidents') {
        await api.clearPromptPolicyIncidents()
        setIncidents([])
        setIncidentTotal(0)
        setIncidentPage(1)
        showToast(t('promptFilter.cyberIncidentsCleared'))
        return
      }

      await api.clearPromptFilterLogs(section === 'review' ? { reviewed: true } : { source: 'local_filter' })
      // 清空现已改为后台分批执行：先刷新一次，再轮询到清理结束后自动再刷新。
      setRetentionRunning(true)
      // The two panels are projections of the same persisted rows. A reviewed
      // local-filter row appears in both, so either cleanup must refresh both
      // projections instead of leaving the other panel with stale records.
      setLogPage(1)
      setReviewPage(1)
      await Promise.all([loadReviewLogs(1), loadLocalLogs(1)])
      if (section === 'review') {
        showToast(t('promptFilter.reviewLogsCleared'))
      } else {
        showToast(t('promptFilter.localLogsCleared'))
      }

      try {
        await onPromptLogsChanged()
      } catch {
        showToast(t('promptFilter.logSummaryRefreshFailed'), 'warning')
      }
    } catch (err) {
      showToast(`${t('promptFilter.clearFailed')}: ${getErrorMessage(err)}`, 'error')
    } finally {
      setClearingSection(null)
    }
  }

  const anyLoading = localLoading || reviewLoading || incidentLoading || clearingSection !== null
  const logTotalPages = Math.max(1, Math.ceil(total / logPageSize))
  const reviewTotalPages = Math.max(1, Math.ceil(reviewTotal / reviewPageSize))
  const incidentTotalPages = Math.max(1, Math.ceil(incidentTotal / incidentPageSize))

  return (
    <Card>
      <CardContent>
        <div className="mb-4 flex items-center justify-between gap-3 max-sm:flex-col max-sm:items-stretch">
          <div>
            <SectionTitle title={t('promptFilter.logsTitle')} />
            <p className="mt-1 text-xs text-muted-foreground">{t('promptFilter.auditRecordsCount', { incidents: incidentTotal, reviews: reviewTotal, logs: total })}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" onClick={() => void refreshAll()} disabled={anyLoading}>
              <RefreshCw className="size-3.5" />
              {t('promptFilter.refreshAllLogs')}
            </Button>
          </div>
        </div>

        <div className="space-y-5">
          <section className="rounded-xl border p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="text-sm font-semibold">{t('promptFilter.retention.title')}</div>
                <p className="mt-1 text-xs text-muted-foreground">{t('promptFilter.retention.description')}</p>
                <p className="mt-1 text-xs text-muted-foreground">
                  {retention?.last_run_at
                    ? t('promptFilter.retention.lastRun', {
                        time: new Date(retention.last_run_at).toLocaleString(),
                        logs: retention.last_deleted_logs,
                        events: retention.last_deleted_events,
                        sources: retention.last_deleted_sources,
                        seconds: (retention.last_duration_ms / 1000).toFixed(1),
                      })
                    : t('promptFilter.retention.neverRun')}
                  {retention?.last_error ? ` · ${t('promptFilter.retention.lastError', { error: retention.last_error })}` : ''}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-muted-foreground">{t('promptFilter.retention.daysLabel')}</span>
                <div className="w-24">
                  <DraftNumberInput min={0} max={365} value={retentionDraft} onValueChange={(v) => setRetentionDraft(v)} />
                </div>
                <Button size="sm" variant="outline" onClick={() => void saveRetention()} disabled={retentionSaving || retention?.retention_days === retentionDraft}>
                  {retentionSaving ? t('promptFilter.retention.saving') : t('common.save')}
                </Button>
                <Button size="sm" variant="outline" onClick={() => void runRetentionNow()} disabled={retentionRunning || clearingSection !== null || (retention?.retention_days ?? 0) <= 0}>
                  {retentionRunning ? <Loader2 className="size-3.5 animate-spin" /> : <Trash2 className="size-3.5" />}
                  {retentionRunning ? t('promptFilter.retention.running') : t('promptFilter.retention.runNow')}
                </Button>
              </div>
            </div>
          </section>

          <section className="rounded-xl border p-4">
            <div className="mb-3 flex items-start justify-between gap-3">
              <div>
                <div className="text-sm font-semibold">{t('promptFilter.cyberIncidentsTitle')} · {incidentTotal}</div>
                <p className="mt-1 text-xs text-muted-foreground">{t('promptFilter.sectionRefreshHint')}</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="outline" onClick={() => void showAuditHealth()} disabled={auditHealthLoading}>
                  <Activity className="size-3.5" />
                  {t('promptFilter.auditHealth.action')}
                </Button>
                <Button size="sm" variant="outline" onClick={() => void loadIncidents()} disabled={incidentLoading || clearingSection !== null}>
                  <RefreshCw className="size-3.5" />
                  {t('common.refresh')}
                </Button>
                <Button size="sm" variant="outline" className="text-destructive hover:text-destructive" onClick={() => void clearLogSection('incidents')} disabled={clearingSection !== null}>
                  <Trash2 className="size-3.5" />
                  {clearingSection === 'incidents' ? t('promptFilter.clearing') : t('promptFilter.clearCyberIncidents')}
                </Button>
              </div>
            </div>
            <PromptLogFilterControls
              draftFilters={incidentDraftFilters}
              setDraftFilters={setIncidentDraftFilters}
              onApply={() => { setIncidentPage(1); setIncidentFilters(incidentDraftFilters) }}
              onReset={() => { setIncidentDraftFilters(emptyFilters); setIncidentFilters(emptyFilters); setIncidentPage(1) }}
              loading={incidentLoading}
            />
            <StateShell loading={incidentLoading} error={incidentError} isEmpty={!incidentLoading && incidents.length === 0} onRetry={() => void loadIncidents()} emptyTitle={t('promptFilter.noCyberIncidents')}>
              <PromptPolicyIncidentsTable incidents={incidents} onDeleted={async () => { await loadIncidents(); setIncidentPage((current) => Math.min(current, Math.max(1, Math.ceil(Math.max(0, incidentTotal - 1) / incidentPageSize)))) }} />
              <Pagination page={incidentPage} totalPages={incidentTotalPages} totalItems={incidentTotal} pageSize={incidentPageSize} onPageChange={setIncidentPage} onPageSizeChange={(next) => { setIncidentPage(1); setIncidentPageSize(next) }} pageSizeOptions={DEFAULT_PAGE_SIZE_OPTIONS} />
            </StateShell>
          </section>

          <section className="rounded-xl border p-4">
            <div className="mb-3 flex items-start justify-between gap-3">
              <div>
                <div className="text-sm font-semibold">{t('promptFilter.reviewHistoryTitle')} · {reviewTotal}</div>
                <p className="mt-1 text-xs leading-5 text-muted-foreground">{t('promptFilter.reviewHistoryDesc')}</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="outline" onClick={() => void loadReviewLogs()} disabled={reviewLoading || clearingSection !== null}>
                  <RefreshCw className="size-3.5" />
                  {t('common.refresh')}
                </Button>
                <Button size="sm" variant="outline" className="text-destructive hover:text-destructive" onClick={() => void clearLogSection('review')} disabled={clearingSection !== null}>
                  <Trash2 className="size-3.5" />
                  {clearingSection === 'review' ? t('promptFilter.clearing') : t('promptFilter.clearReviewLogs')}
                </Button>
              </div>
            </div>
            <PromptLogFilterControls
              draftFilters={reviewDraftFilters}
              setDraftFilters={setReviewDraftFilters}
              onApply={() => { setReviewPage(1); setReviewFilters(reviewDraftFilters) }}
              onReset={() => { setReviewDraftFilters(emptyFilters); setReviewFilters(emptyFilters); setReviewPage(1) }}
              loading={reviewLoading}
              showAction
              showReviewResult
            />
            <StateShell loading={reviewLoading} error={reviewError} isEmpty={!reviewLoading && reviewLogs.length === 0} onRetry={() => void loadReviewLogs()} emptyTitle={t('promptFilter.reviewHistoryEmpty')}>
              <PromptReviewLogsTable logs={reviewLogs} />
              <Pagination page={reviewPage} totalPages={reviewTotalPages} totalItems={reviewTotal} pageSize={reviewPageSize} onPageChange={setReviewPage} onPageSizeChange={(next) => { setReviewPage(1); setReviewPageSize(next) }} pageSizeOptions={DEFAULT_PAGE_SIZE_OPTIONS} />
            </StateShell>
          </section>

          <section className="rounded-xl border p-4">
            <div className="mb-3 flex items-start justify-between gap-3">
              <div>
                <div className="text-sm font-semibold">{t('promptFilter.localAuditLogsTitle')} · {total}</div>
                <p className="mt-1 text-xs text-muted-foreground">{t('promptFilter.sectionRefreshHint')}</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="outline" onClick={() => void loadLocalLogs()} disabled={localLoading || clearingSection !== null}>
                  <RefreshCw className="size-3.5" />
                  {t('common.refresh')}
                </Button>
                <Button size="sm" variant="outline" className="text-destructive hover:text-destructive" onClick={() => void clearLogSection('local')} disabled={clearingSection !== null}>
                  <Trash2 className="size-3.5" />
                  {clearingSection === 'local' ? t('promptFilter.clearing') : t('promptFilter.clearLocalLogs')}
                </Button>
              </div>
            </div>
            <PromptLogFilterControls
              draftFilters={localDraftFilters}
              setDraftFilters={setLocalDraftFilters}
              onApply={() => { setLogPage(1); setLocalFilters(localDraftFilters) }}
              onReset={() => { setLocalDraftFilters(defaultLocalLogFilters); setLocalFilters(defaultLocalLogFilters); setLogPage(1) }}
              loading={localLoading}
              showAction
              showSource
            />
            <StateShell loading={localLoading} error={localError} isEmpty={!localLoading && logs.length === 0} onRetry={() => void loadLocalLogs()} emptyTitle={t('promptFilter.noLogs')}>
              <PromptFilterLogsTable logs={logs} />
              <Pagination page={logPage} totalPages={logTotalPages} totalItems={total} pageSize={logPageSize} onPageChange={setLogPage} onPageSizeChange={(next) => { setLogPage(1); setLogPageSize(next) }} pageSizeOptions={DEFAULT_PAGE_SIZE_OPTIONS} />
            </StateShell>
          </section>
        </div>
      </CardContent>
      <Dialog open={auditHealthOpen} onOpenChange={setAuditHealthOpen}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>{t('promptFilter.auditHealth.title')}</DialogTitle>
            <DialogDescription>{t('promptFilter.auditHealth.description')}</DialogDescription>
          </DialogHeader>
          {auditHealthLoading ? (
            <div className="py-8 text-center text-sm text-muted-foreground">{t('common.loading')}</div>
          ) : auditHealthError ? (
            <div className="rounded-lg border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">{auditHealthError}</div>
          ) : auditHealth ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant={auditHealth.ok ? 'default' : 'destructive'}>
                  {auditHealth.ok ? t('promptFilter.auditHealth.healthy') : t('promptFilter.auditHealth.degraded')}
                </Badge>
                <span className="text-sm text-muted-foreground">{t('promptFilter.auditHealth.incidentCount', { count: auditHealth.incident_count })}</span>
              </div>
              <div className="grid gap-3 sm:grid-cols-3">
                <AuditHealthFlag label={t('promptFilter.auditHealth.storage')} enabled={auditHealth.storage_ready} />
                <AuditHealthFlag label={t('promptFilter.auditHealth.promptFilter')} enabled={auditHealth.prompt_filter_enabled} />
                <AuditHealthFlag label={t('promptFilter.auditHealth.conversationLock')} enabled={auditHealth.conversation_lock_enabled} />
                <AuditHealthMetric label={t('promptFilter.auditHealth.queuePending')} value={auditHealth.queue.pending_high + auditHealth.queue.pending_low} />
                <AuditHealthMetric label={t('promptFilter.auditHealth.queueFailures')} value={auditHealth.queue.failed + auditHealth.queue.dropped_high} danger={auditHealth.queue.failed + auditHealth.queue.dropped_high > 0} />
              </div>
              {auditHealth.latest_incident_id ? (
                <div className="rounded-lg border p-3 text-sm">
                  <div className="text-xs text-muted-foreground">{t('promptFilter.auditHealth.latestIncident')}</div>
                  <div className="mt-1 break-all font-mono text-xs">{auditHealth.latest_incident_id}</div>
                  {auditHealth.latest_incident_at ? <div className="mt-1 text-xs text-muted-foreground">{formatBeijingTime(auditHealth.latest_incident_at)}</div> : null}
                </div>
              ) : (
                <div className="rounded-lg border border-dashed p-3 text-sm text-muted-foreground">{t('promptFilter.auditHealth.noIncident')}</div>
              )}
            </div>
          ) : null}
          <DialogFooter>
            <Button variant="outline" onClick={() => setAuditHealthOpen(false)}>{t('common.close')}</Button>
            <Button onClick={() => void showAuditHealth()} disabled={auditHealthLoading}>
              <RefreshCw className="size-4" />
              {t('common.refresh')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  )
}

function AuditHealthFlag({ label, enabled }: { label: string; enabled: boolean }) {
  const { t } = useTranslation()
  return (
    <div className="rounded-lg border p-3">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className={cn('mt-1 text-sm font-medium', enabled ? 'text-[hsl(var(--success))]' : 'text-destructive')}>
        {enabled ? t('common.enabled') : t('common.disabled')}
      </div>
    </div>
  )
}

function AuditHealthMetric({ label, value, danger = false }: { label: string; value: ReactNode; danger?: boolean }) {
  return (
    <div className="rounded-lg border p-3">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className={cn('mt-1 text-sm font-semibold', danger && 'text-destructive')}>{value}</div>
    </div>
  )
}

const emptyRiskProfileFilters: RiskProfileFilters = {
  subjectType: 'newapi_user',
  riskLevel: '',
  platform: '',
  apiKeyId: '',
  accountId: '',
  minScore: '',
	q: '',
	lockedOnly: false,
	cyOnly: false,
	activityState: '',
}

function RiskProfilesView() {
  const { t } = useTranslation()
  const [draftFilters, setDraftFilters] = useState<RiskProfileFilters>(emptyRiskProfileFilters)
  const [filters, setFilters] = useState<RiskProfileFilters>(emptyRiskProfileFilters)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = usePersistedPageSize('prompt_risk_profiles', 20, DEFAULT_PAGE_SIZE_OPTIONS)
  const [profiles, setProfiles] = useState<PromptRiskProfile[]>([])
  const [total, setTotal] = useState(0)
  const [scoringVersion, setScoringVersion] = useState('')
  const [guardrail, setGuardrail] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const loadProfiles = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const result = await api.getPromptRiskProfiles({
        page,
        pageSize,
        subjectType: filters.subjectType,
        riskLevel: filters.riskLevel,
        platform: filters.platform,
        apiKeyId: filters.apiKeyId,
        accountId: filters.accountId,
        minScore: filters.minScore,
        q: filters.q,
        lockedOnly: filters.lockedOnly,
		cyOnly: filters.cyOnly,
		activityState: filters.activityState,
      })
      setProfiles(result.profiles ?? [])
      setTotal(result.total ?? 0)
      setScoringVersion(result.scoring_version ?? '')
      setGuardrail(result.guardrail ?? '')
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }, [filters, page, pageSize])

  useEffect(() => {
    void loadProfiles()
  }, [loadProfiles])

  const applyFilters = () => {
    setPage(1)
    setFilters(draftFilters)
  }
  const resetFilters = () => {
    setDraftFilters(emptyRiskProfileFilters)
    setFilters(emptyRiskProfileFilters)
    setPage(1)
  }
  const totalPages = Math.max(1, Math.ceil(total / pageSize))
  const pageSummary = useMemo(() => {
    const summary = { frozen: 0, cy: 0, critical: 0, high: 0 }
    for (const profile of profiles) {
      if (promptRiskFreezeClass(profile) !== 'none') summary.frozen += 1
      if (profile.upstream_cy_count > 0) summary.cy += 1
      if (profile.risk_level === 'critical') summary.critical += 1
      if (profile.risk_level === 'high') summary.high += 1
    }
    return summary
  }, [profiles])

  return (
    <Card>
      <CardContent>
        <div className="mb-4 flex items-start justify-between gap-3 max-sm:flex-col max-sm:items-stretch">
          <div>
            <SectionTitle title={t('promptFilter.risk.title')} />
            <p className="mt-1 text-sm text-muted-foreground">{t('promptFilter.risk.description')}</p>
          </div>
          <Button variant="outline" onClick={() => void loadProfiles()} disabled={loading}>
            <RefreshCw className="size-3.5" />
            {t('common.refresh')}
          </Button>
        </div>

        <div className="mb-4 rounded-lg border border-[hsl(var(--warning))]/30 bg-[hsl(var(--warning-bg))] p-3 text-sm text-[hsl(var(--warning))]">
          <div className="flex items-start gap-2"><ShieldAlert className="mt-0.5 size-4 shrink-0" /><span>{guardrail || t('promptFilter.risk.guardrail')}</span></div>
          {scoringVersion ? <div className="mt-1 pl-6 font-mono text-xs opacity-75">{scoringVersion}</div> : null}
        </div>

        <div className="mb-4 grid gap-2 sm:grid-cols-4">
          {[
            [t('promptFilter.risk.summary.total'), total],
            [t('promptFilter.risk.summary.frozen'), pageSummary.frozen],
            [t('promptFilter.risk.summary.cy'), pageSummary.cy],
            [t('promptFilter.risk.summary.highCritical'), pageSummary.high + pageSummary.critical],
          ].map(([label, value]) => <div key={String(label)} className="rounded-lg border bg-muted/20 px-3 py-2"><div className="text-xs text-muted-foreground">{label}</div><div className="mt-1 font-mono text-lg font-semibold">{value}</div></div>)}
        </div>

        <div className="mb-4 flex flex-wrap items-center gap-2 rounded-lg border bg-muted/20 p-3">
          <Button size="sm" variant={!draftFilters.lockedOnly && !draftFilters.cyOnly && draftFilters.subjectType === 'newapi_user' ? 'default' : 'outline'} onClick={() => { setDraftFilters((current) => ({ ...current, subjectType: 'newapi_user', lockedOnly: false, cyOnly: false })); setFilters((current) => ({ ...current, subjectType: 'newapi_user', lockedOnly: false, cyOnly: false })); setPage(1) }}>
            <Users className="size-4" />{t('promptFilter.risk.peopleProfiles')}
          </Button>
          <Button size="sm" variant={!draftFilters.lockedOnly && !draftFilters.cyOnly && draftFilters.subjectType === '' ? 'default' : 'outline'} onClick={() => { setDraftFilters((current) => ({ ...current, subjectType: '', lockedOnly: false, cyOnly: false })); setFilters((current) => ({ ...current, subjectType: '', lockedOnly: false, cyOnly: false })); setPage(1) }}>
            <Network className="size-4" />{t('promptFilter.risk.allObjects')}
          </Button>
          <Button size="sm" variant={draftFilters.lockedOnly ? 'destructive' : 'outline'} onClick={() => { setDraftFilters((current) => ({ ...current, subjectType: '', lockedOnly: true, cyOnly: false })); setFilters((current) => ({ ...current, subjectType: '', lockedOnly: true, cyOnly: false })); setPage(1) }}>
            <ShieldAlert className="size-4" />{t('promptFilter.risk.lockedProfiles')}
          </Button>
          <Button size="sm" variant={draftFilters.cyOnly ? 'default' : 'outline'} onClick={() => { setDraftFilters((current) => ({ ...current, subjectType: '', lockedOnly: false, cyOnly: true })); setFilters((current) => ({ ...current, subjectType: '', lockedOnly: false, cyOnly: true })); setPage(1) }}>
            <ShieldAlert className="size-4" />{t('promptFilter.risk.upstreamCYProfiles')}
          </Button>
          <Button size="sm" variant={!draftFilters.cyOnly && draftFilters.subjectType === 'api_key' ? 'default' : 'outline'} onClick={() => { setDraftFilters((current) => ({ ...current, subjectType: 'api_key', lockedOnly: false, cyOnly: false })); setFilters((current) => ({ ...current, subjectType: 'api_key', lockedOnly: false, cyOnly: false })); setPage(1) }}>
            {t('promptFilter.risk.apiKeyProfiles')}
          </Button>
          <Button size="sm" variant={!draftFilters.cyOnly && draftFilters.subjectType === 'upstream_account' ? 'default' : 'outline'} onClick={() => { setDraftFilters((current) => ({ ...current, subjectType: 'upstream_account', lockedOnly: false, cyOnly: false })); setFilters((current) => ({ ...current, subjectType: 'upstream_account', lockedOnly: false, cyOnly: false })); setPage(1) }}>
            {t('promptFilter.risk.upstreamAccountProfiles')}
          </Button>
          <span className="text-xs leading-5 text-muted-foreground">{draftFilters.lockedOnly ? t('promptFilter.risk.lockedProfilesHint') : draftFilters.cyOnly ? t('promptFilter.risk.upstreamCYProfilesHint') : draftFilters.subjectType === 'newapi_user' ? t('promptFilter.risk.peopleProfilesHint') : t('promptFilter.risk.nonPersonHint')}</span>
        </div>

        <div className="mb-4 grid grid-cols-[repeat(auto-fit,minmax(155px,1fr))] gap-3">
          <Field label={t('promptFilter.risk.subjectType')}>
            <Select value={draftFilters.subjectType} onValueChange={(value) => setDraftFilters((current) => ({ ...current, subjectType: value }))} options={[
              { label: t('common.all'), value: '' },
              ...['newapi_user', 'session', 'api_key', 'client_ip', 'upstream_account'].map((value) => ({ label: t(`promptFilter.risk.subjects.${value}`), value })),
            ]} />
          </Field>
          <Field label={t('promptFilter.risk.level')}>
            <Select value={draftFilters.riskLevel} onValueChange={(value) => setDraftFilters((current) => ({ ...current, riskLevel: value }))} options={[
              { label: t('common.all'), value: '' },
              ...['low', 'observed', 'elevated', 'high', 'critical'].map((value) => ({ label: t(`promptFilter.risk.levels.${value}`), value })),
            ]} />
          </Field>
          <Field label={t('promptFilter.risk.platform')}><Input value={draftFilters.platform} onChange={(event) => setDraftFilters((current) => ({ ...current, platform: event.target.value }))} placeholder="newapi" /></Field>
          <Field label={t('promptFilter.apiKeyId')}><Input value={draftFilters.apiKeyId} onChange={(event) => setDraftFilters((current) => ({ ...current, apiKeyId: event.target.value }))} placeholder="ID" /></Field>
          <Field label={t('promptFilter.risk.accountId')}><Input value={draftFilters.accountId} onChange={(event) => setDraftFilters((current) => ({ ...current, accountId: event.target.value }))} placeholder="ID" /></Field>
          <Field label={t('promptFilter.risk.minScore')}><Input type="number" min={0} max={100} value={draftFilters.minScore} onChange={(event) => setDraftFilters((current) => ({ ...current, minScore: event.target.value }))} placeholder="0" /></Field>
          <Field label={t('promptFilter.risk.activityState')}><Select value={draftFilters.activityState} onValueChange={(value) => setDraftFilters((current) => ({ ...current, activityState: value as RiskProfileFilters['activityState'] }))} options={[
            { label: t('common.all'), value: '' },
            { label: t('promptFilter.risk.activityStates.active'), value: 'active' },
            { label: t('promptFilter.risk.activityStates.identityOnly'), value: 'identity_only' },
          ]} /></Field>
          <Field label={t('promptFilter.keyword')}><Input value={draftFilters.q} onChange={(event) => setDraftFilters((current) => ({ ...current, q: event.target.value }))} placeholder={t('promptFilter.risk.keywordPlaceholder')} /></Field>
        </div>
        <div className="mb-4 flex flex-wrap gap-2">
          <Button onClick={applyFilters}><Search className="size-4" />{t('promptFilter.applyFilters')}</Button>
          <Button variant="outline" onClick={resetFilters}><X className="size-4" />{t('promptFilter.resetFilters')}</Button>
          <span className="self-center text-xs text-muted-foreground">{loading ? t('common.loading') : t('promptFilter.risk.recordsCount', { total })}</span>
        </div>

        <StateShell loading={loading} error={error} isEmpty={!loading && profiles.length === 0} onRetry={() => void loadProfiles()} emptyTitle={t('promptFilter.risk.empty')}>
          <RiskProfilesTable profiles={profiles} />
          <Pagination page={page} totalPages={totalPages} totalItems={total} pageSize={pageSize} onPageChange={setPage} onPageSizeChange={(next) => { setPage(1); setPageSize(next) }} pageSizeOptions={DEFAULT_PAGE_SIZE_OPTIONS} />
        </StateShell>
      </CardContent>
    </Card>
  )
}

function promptRiskIdentityPrimary(profile: Pick<PromptRiskProfile, 'subject_display' | 'newapi_user_name' | 'newapi_user_email'>) {
  return profile.newapi_user_name || profile.newapi_user_email || profile.subject_display || '-'
}

type PromptRiskFreezeClass = 'none' | 'conversation' | 'user_cooldown' | 'fingerprint_replay'

function promptRiskFreezeClass(profile: PromptRiskProfile): PromptRiskFreezeClass {
  const lock = profile.conversation_lock
  if (!lock || lock.status !== 'active') return 'none'
  if (lock.restriction_scope === 'user_cooldown') return 'user_cooldown'
  if (lock.restriction_scope === 'fingerprint_replay' || lock.identity_kind === 'fingerprint_replay') return 'fingerprint_replay'
  return 'conversation'
}

function promptRiskIdentityKind(profile: PromptRiskProfile) {
  if (profile.subject_type === 'newapi_user') return profile.is_person ? 'newapi_user' : 'unverified_user'
  return profile.subject_type
}

function formatPromptRestrictionRemaining(seconds?: number) {
  const total = Math.max(0, Math.ceil(Number(seconds) || 0))
  if (total <= 0) return '-'
  const minutes = Math.ceil(total / 60)
  if (minutes < 60) return `${minutes}m`
  const hours = Math.floor(minutes / 60)
  const remainder = minutes % 60
  return remainder > 0 ? `${hours}h ${remainder}m` : `${hours}h`
}

function RiskProfilesTable({ profiles }: { profiles: PromptRiskProfile[] }) {
  const { t } = useTranslation()
  return (
    <div className="overflow-x-auto rounded-lg border border-border">
      <Table>
        <TableHeader><TableRow>
          <TableHead>{t('promptFilter.risk.identity')}</TableHead>
          <TableHead>{t('promptFilter.risk.freezeStatus')}</TableHead>
          <TableHead>{t('promptFilter.risk.score')}</TableHead>
          <TableHead>{t('promptFilter.risk.recent')}</TableHead>
          <TableHead>{t('promptFilter.risk.evidence')}</TableHead>
          <TableHead>{t('promptFilter.risk.scope')}</TableHead>
          <TableHead>{t('promptFilter.risk.recommendation')}</TableHead>
          <TableHead className="text-right">{t('promptFilter.cyberDetail')}</TableHead>
        </TableRow></TableHeader>
        <TableBody>{profiles.map((profile) => (
          <TableRow key={`${profile.subject_type}:${profile.subject_key}`}>
            <TableCell>
              <div className="flex items-center gap-2"><Users className="size-4 text-muted-foreground" /><span className="font-medium">{promptRiskIdentityPrimary(profile)}</span></div>
              {profile.newapi_user_id || profile.newapi_user_email ? <div className="mt-1 text-xs text-muted-foreground">{profile.newapi_user_id ? `${t('promptFilter.risk.userId')} #${profile.newapi_user_id}` : ''}{profile.newapi_user_id && profile.newapi_user_email ? ' · ' : ''}{profile.newapi_user_email || ''}</div> : null}
              <div className="mt-1 flex flex-wrap gap-1"><Badge variant={profile.is_person ? 'default' : 'outline'}>{profile.is_person ? t('promptFilter.risk.person') : t('promptFilter.risk.nonPerson')}</Badge><Badge variant="outline">{t(`promptFilter.risk.subjects.${profile.subject_type}`)}</Badge><Badge variant="outline">{t('promptFilter.risk.identitySource')}: {t(`promptFilter.risk.identityKinds.${promptRiskIdentityKind(profile)}`)}</Badge></div>
              <div className="mt-1 flex flex-wrap gap-1 text-[11px] text-muted-foreground">{profile.platform ? <span>{profile.platform}</span> : null}{profile.newapi_user_group ? <span>{t('promptFilter.risk.userGroup')}: {profile.newapi_user_group}</span> : null}<span className="font-mono">{profile.subject_key.slice(0, 18)}</span></div>
            </TableCell>
            <TableCell>
              <div className="flex flex-wrap items-center gap-1.5"><Badge variant={promptRiskFreezeClass(profile) === 'none' ? 'outline' : 'destructive'}>{t(`promptFilter.risk.freezeStates.${promptRiskFreezeClass(profile)}`)}</Badge>{profile.conversation_lock?.status === 'active' ? <span className="font-mono text-xs text-muted-foreground">{formatPromptRestrictionRemaining(profile.conversation_lock.remaining_seconds)}</span> : null}</div>
              {profile.conversation_lock?.status === 'active' ? <div className="mt-1 max-w-[180px] truncate text-xs text-muted-foreground" title={profile.conversation_lock.reason_code}>{profile.conversation_lock.reason_code}</div> : <div className="mt-1 text-xs text-muted-foreground">{t('promptFilter.risk.freezeHint')}</div>}
            </TableCell>
            <TableCell><div className="flex items-center gap-2"><span className="font-mono text-lg font-semibold">{profile.risk_score}</span><Badge className={promptRiskBadgeClass(profile.risk_level)}>{t(`promptFilter.risk.levels.${profile.risk_level}`)}</Badge></div><div className="text-xs text-muted-foreground">{t('promptFilter.risk.identityConfidence')} {profile.identity_confidence}%</div></TableCell>
            <TableCell className="font-mono text-xs">{profile.has_activity ? <><div>10m {profile.events_10m} · 24h {profile.events_24h}</div><div className="mt-1 text-muted-foreground">7d {profile.events_7d} · 30d {profile.events_30d}</div></> : <><div className="font-sans text-muted-foreground">{t('promptFilter.risk.noAttributedRequests')}</div>{profile.identity_updated_at ? <div className="mt-1 text-muted-foreground">{formatBeijingTime(profile.identity_updated_at)}</div> : null}</>}</TableCell>
            <TableCell className="text-xs"><div>CY {profile.upstream_cy_count} · {t('promptFilter.risk.miss')} {profile.confirmed_miss_count}</div><div className="mt-1 text-muted-foreground">{t('promptFilter.risk.block')} {profile.local_block_count} · {t('promptFilter.risk.repeat')} {profile.repeated_fingerprints}</div></TableCell>
            <TableCell className="text-xs"><div>{profile.api_key_name || profile.api_key_masked || (profile.api_key_id ? `Key #${profile.api_key_id}` : '-')}</div><div className="mt-1 max-w-[180px] truncate text-muted-foreground" title={profile.account_name}>{profile.account_name || (profile.account_id ? `Account #${profile.account_id}` : '-')}</div></TableCell>
            <TableCell><div className="flex max-w-[240px] flex-wrap gap-1">{profile.recommended_actions.map((action) => <Badge key={action} variant="outline">{t(`promptFilter.risk.actions.${action}`)}</Badge>)}</div></TableCell>
            <TableCell className="text-right"><PromptRiskProfileDetailButton profile={profile} /></TableCell>
          </TableRow>
        ))}</TableBody>
      </Table>
    </div>
  )
}

function PromptRiskProfileDetailButton({ profile }: { profile: PromptRiskProfile }) {
  const { t } = useTranslation()
  const { showToast } = useToast()
  const [open, setOpen] = useState(false)
  const [unlockingConversation, setUnlockingConversation] = useState(false)
  const [detail, setDetail] = useState<PromptRiskProfileDetailResponse | null>(null)
  const [eventPage, setEventPage] = useState(1)
  const [eventPageSize, setEventPageSize] = usePersistedPageSize('prompt_risk_profile_events', 20, DEFAULT_PAGE_SIZE_OPTIONS)
  const [trustEventPage, setTrustEventPage] = useState(1)
  const [trustEventPageSize, setTrustEventPageSize] = usePersistedPageSize('prompt_risk_profile_trust_events', 20, DEFAULT_PAGE_SIZE_OPTIONS)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const loadDetail = useCallback(async () => {
    if (!open) return
    setLoading(true)
    setError(null)
    try {
      setDetail(await api.getPromptRiskProfile(profile.subject_type, profile.subject_key, eventPage, eventPageSize, trustEventPage, trustEventPageSize))
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }, [eventPage, eventPageSize, open, profile.subject_key, profile.subject_type, trustEventPage, trustEventPageSize])

  useEffect(() => { void loadDetail() }, [loadDetail])
  const item = detail?.profile ?? profile
  const totalPages = Math.max(1, Math.ceil((detail?.event_total ?? 0) / eventPageSize))
  const trustEventTotalPages = Math.max(1, Math.ceil((detail?.trust_event_total ?? 0) / trustEventPageSize))
  const unlockConversation = async () => {
    const lock = item.conversation_lock
    const userCooldown = lock?.restriction_scope === 'user_cooldown' || item.subject_type === 'newapi_user'
    const scope = userCooldown ? 'user_cooldown' : 'conversation'
    if (!lock || !window.confirm(t(userCooldown ? 'promptFilter.risk.conversationLock.confirmUserCooldown' : 'promptFilter.risk.conversationLock.confirm'))) return
    const reason = window.prompt(t('promptFilter.risk.conversationLock.unlockReasonPrompt'), t(isFingerprintReplay ? 'promptFilter.risk.conversationLock.fingerprintReplayUnlockReason' : userCooldown ? 'promptFilter.risk.conversationLock.userCooldownUnlockReason' : 'promptFilter.risk.conversationLock.conversationUnlockReason'))
    if (reason === null || !reason.trim()) return
    setUnlockingConversation(true)
    try {
      const result = await api.unlockPromptConversation(lock.lock_key, reason.trim(), scope)
      showToast(t(userCooldown ? 'promptFilter.risk.conversationLock.userCooldownUnlocked' : 'promptFilter.risk.conversationLock.unlocked', { count: result.unlocked_count }))
      await loadDetail()
    } catch (err) {
      showToast(getErrorMessage(err), 'error')
    } finally {
      setUnlockingConversation(false)
    }
  }
  const activeRestriction = item.conversation_lock
  const isUserCooldown = activeRestriction?.restriction_scope === 'user_cooldown' || item.subject_type === 'newapi_user'
  const isFingerprintReplay = activeRestriction?.restriction_scope === 'fingerprint_replay'
  const isLocalRestriction = !isUserCooldown && !isFingerprintReplay && activeRestriction?.reason_code !== 'upstream_cyber_policy'
  const auditReference = activeRestriction?.incident_id || activeRestriction?.request_id || activeRestriction?.decision_id?.replace(/^local-block:/, '') || ''
  return <>
    <Button size="sm" variant="outline" onClick={() => { setEventPage(1); setTrustEventPage(1); setOpen(true) }}>{t('promptFilter.cyberDetail')}</Button>
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent className="flex max-h-[90vh] flex-col overflow-hidden sm:max-w-6xl">
        <DialogHeader className="shrink-0 pr-8"><DialogTitle>{t('promptFilter.risk.detailTitle')}</DialogTitle><DialogDescription>{promptRiskIdentityPrimary(item)} · {t(`promptFilter.risk.subjects.${item.subject_type}`)}</DialogDescription></DialogHeader>
        <div className="min-h-0 flex-1 overflow-y-auto pr-1">
        {loading && !detail ? <div className="py-8 text-center text-sm text-muted-foreground">{t('common.loading')}</div> : error ? <div className="text-sm text-destructive">{error}</div> : <div className="space-y-4">
          <div className="rounded-lg border border-[hsl(var(--warning))]/30 bg-[hsl(var(--warning-bg))] p-3 text-sm text-[hsl(var(--warning))]">{detail?.guardrail || t('promptFilter.risk.guardrail')}</div>
          {item.conversation_lock?.status === 'active' ? <div className="rounded-lg border border-destructive/35 bg-destructive/5 p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div><div className="flex items-center gap-2 font-semibold text-destructive"><ShieldAlert className="size-4" />{t(isUserCooldown ? 'promptFilter.risk.conversationLock.userCooldownTitle' : isFingerprintReplay ? 'promptFilter.risk.conversationLock.fingerprintReplayTitle' : 'promptFilter.risk.conversationLock.title')}<Badge variant="destructive">{t(isUserCooldown ? 'promptFilter.risk.conversationLock.userCooldownActive' : isFingerprintReplay ? 'promptFilter.risk.conversationLock.fingerprintReplayActive' : 'promptFilter.risk.conversationLock.active')}</Badge></div><p className="mt-1 text-xs leading-5 text-muted-foreground">{t(isUserCooldown ? 'promptFilter.risk.conversationLock.userCooldownDescription' : isFingerprintReplay ? 'promptFilter.risk.conversationLock.fingerprintReplayDescription' : isLocalRestriction ? 'promptFilter.risk.conversationLock.localDescription' : 'promptFilter.risk.conversationLock.description')}</p></div>
              <Button size="sm" variant="destructive" disabled={unlockingConversation} onClick={() => void unlockConversation()}>{t(isUserCooldown ? 'promptFilter.risk.conversationLock.unlockUserCooldown' : isFingerprintReplay ? 'promptFilter.risk.conversationLock.fingerprintReplayUnlock' : 'promptFilter.risk.conversationLock.unlock')}</Button>
            </div>
            <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4"><PromptPolicyDetailField label={t('promptFilter.risk.conversationLock.lockedAt')} value={formatBeijingTime(item.conversation_lock.locked_at)} /><PromptPolicyDetailField label={t('promptFilter.risk.conversationLock.expiresAt')} value={item.conversation_lock.expires_at ? formatBeijingTime(item.conversation_lock.expires_at) : '-'} /><PromptPolicyDetailField label={t('promptFilter.risk.conversationLock.remaining')} value={formatPromptRestrictionRemaining(item.conversation_lock.remaining_seconds)} /><PromptPolicyDetailField label={t('promptFilter.risk.conversationLock.reason')} value={isUserCooldown ? 'user_cyber_cooldown' : item.conversation_lock.reason_code || 'conversation_cyber_locked'} /><PromptPolicyDetailField label={t('promptFilter.colEndpoint')} value={item.conversation_lock.endpoint || '-'} /><PromptPolicyDetailField label={t('promptFilter.reviewModel')} value={item.conversation_lock.model || '-'} /><PromptPolicyDetailField label={t('promptFilter.risk.conversationLock.auditReference')} value={auditReference || '-'} /><PromptPolicyDetailField label={t('promptFilter.risk.conversationLock.decisionId')} value={item.conversation_lock.decision_id || '-'} /></div>
            {auditReference ? <div className="mt-3 flex flex-wrap items-center gap-2"><Button size="sm" variant="outline" asChild><NavLink to={`/prompt-filter/logs?audit=${encodeURIComponent(auditReference)}`}><Search className="size-3.5" />{t('promptFilter.risk.conversationLock.openAudit')}</NavLink></Button><span className="font-mono text-xs text-muted-foreground">{auditReference}</span></div> : null}
          </div> : null}
          <div className="rounded-lg border bg-muted/20 p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex flex-wrap items-center gap-2 font-semibold"><Shield className="size-4" />{t('promptFilter.risk.trust.title')}{item.trust_policy ? <Badge variant="outline">{t(`promptFilter.risk.trust.status.${item.trust_policy.status}`, { defaultValue: item.trust_policy.status })}</Badge> : null}</div>
                <p className="mt-1 max-w-3xl text-xs leading-5 text-muted-foreground">{t('promptFilter.risk.trust.description')}</p>
              </div>
            </div>
            {item.trust_policy ? <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4"><PromptPolicyDetailField label={t('promptFilter.risk.trust.source')} value={t(`promptFilter.risk.trust.sources.${item.trust_policy.source || 'manual'}`)} /><PromptPolicyDetailField label={t('promptFilter.risk.trust.validUntil')} value={formatBeijingTime(item.trust_policy.valid_until)} /><PromptPolicyDetailField label={t('promptFilter.risk.trust.threshold')} value={String(item.trust_policy.risk_threshold)} /><PromptPolicyDetailField label={t('promptFilter.risk.trust.bypassCount')} value={String(item.trust_policy.bypass_count)} /><PromptPolicyDetailField label={t('promptFilter.risk.trust.modelReviewCount')} value={String(item.trust_policy.model_review_count ?? 0)} /><PromptPolicyDetailField label={t('promptFilter.risk.trust.lastModelReview')} value={item.trust_policy.last_model_review_at ? formatBeijingTime(item.trust_policy.last_model_review_at) : '-'} /><PromptPolicyDetailField label={t('promptFilter.risk.trust.lastEvaluation')} value={item.trust_policy.last_evaluated_at ? `${item.trust_policy.last_risk_score} · ${formatBeijingTime(item.trust_policy.last_evaluated_at)}` : '-'} /></div> : <p className="mt-3 text-xs text-muted-foreground">{item.is_person ? t('promptFilter.risk.trust.notEnabled') : t('promptFilter.risk.trust.personOnly')}</p>}
          </div>
          {detail?.adaptive_review_basis ? <div className="rounded-lg border border-[hsl(var(--info))]/25 bg-[hsl(var(--info-bg))] p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div><div className="font-semibold">{t('promptFilter.risk.trust.basisTitle')}</div><p className="mt-1 text-xs leading-5 text-muted-foreground">{t('promptFilter.risk.trust.basisDescription')}</p></div>
              <Badge variant="outline">{t(`promptFilter.risk.trust.decisions.${detail.adaptive_review_basis.decision}`, { defaultValue: detail.adaptive_review_basis.decision })}</Badge>
            </div>
            <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
              <PromptPolicyDetailField label={t('promptFilter.risk.trust.cleanReviews')} value={`${detail.adaptive_review_basis.clean_review_count} / ${detail.adaptive_review_basis.min_clean_reviews}`} />
              <PromptPolicyDetailField label={t('promptFilter.risk.trust.observationPeriod')} value={`${detail.adaptive_review_basis.observation_hours}h / ${detail.adaptive_review_basis.min_observation_hours}h`} />
              <PromptPolicyDetailField label={t('promptFilter.risk.trust.positiveEvidence')} value={String(detail.adaptive_review_basis.positive_evidence_count)} />
              <PromptPolicyDetailField label={t('promptFilter.risk.trust.riskBoundary')} value={`${item.risk_score} / ${detail.adaptive_review_basis.risk_threshold}`} />
              <PromptPolicyDetailField label={t('promptFilter.risk.trust.sampleRate')} value={`${detail.adaptive_review_basis.sample_percent}%`} />
              <PromptPolicyDetailField label={t('promptFilter.risk.trust.forceReviewInterval')} value={`${detail.adaptive_review_basis.force_review_interval_minutes} min`} />
              <PromptPolicyDetailField label={t('promptFilter.risk.trust.lastCleanReview')} value={detail.adaptive_review_basis.last_clean_at ? formatBeijingTime(detail.adaptive_review_basis.last_clean_at) : '-'} />
              <PromptPolicyDetailField label={t('promptFilter.risk.trust.nextForcedReview')} value={detail.adaptive_review_basis.force_review_due ? t('promptFilter.risk.trust.reviewDueNow') : detail.adaptive_review_basis.next_forced_review_at ? formatBeijingTime(detail.adaptive_review_basis.next_forced_review_at) : '-'} />
            </div>
            <div className="mt-3 rounded-md border bg-background/70 px-3 py-2 text-xs leading-5 text-muted-foreground">{item.trust_policy?.reason || t('promptFilter.risk.trust.basisFallbackReason')}</div>
          </div> : null}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <StatTile label={t('promptFilter.risk.totalScore')} value={item.risk_score} sub={<Badge className={promptRiskBadgeClass(item.risk_level)}>{t(`promptFilter.risk.levels.${item.risk_level}`)}</Badge>} />
            <StatTile label={t('promptFilter.risk.localSignal')} value={item.score_breakdown.local_signal} />
            <StatTile label={t('promptFilter.risk.upstreamSignal')} value={item.score_breakdown.upstream_signal} />
            <StatTile label={t('promptFilter.risk.recurrence')} value={item.score_breakdown.recurrence} />
          </div>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <PromptPolicyDetailField label={t('promptFilter.risk.identity')} value={`${promptRiskIdentityPrimary(item)} · ${item.is_person ? t('promptFilter.risk.person') : t('promptFilter.risk.nonPerson')}`} />
            <PromptPolicyDetailField label={t('promptFilter.risk.identityConfidence')} value={`${item.identity_confidence}%`} />
            <PromptPolicyDetailField label={t('promptFilter.cyberSourceKey')} value={item.api_key_name || item.api_key_masked || (item.api_key_id ? `#${item.api_key_id}` : '-')} />
            <PromptPolicyDetailField label={t('promptFilter.cyberAccount')} value={item.account_name || (item.account_id ? `#${item.account_id}` : '-')} />
            <PromptPolicyDetailField label={t('promptFilter.risk.userId')} value={item.newapi_user_id ? `#${item.newapi_user_id}` : '-'} />
            <PromptPolicyDetailField label={t('promptFilter.risk.userName')} value={item.newapi_user_name || '-'} />
            <PromptPolicyDetailField label={t('promptFilter.risk.userEmail')} value={item.newapi_user_email || '-'} />
            <PromptPolicyDetailField label={t('promptFilter.risk.userGroup')} value={item.newapi_user_group || '-'} />
            <PromptPolicyDetailField label={t('promptFilter.risk.profileState')} value={t(item.has_activity ? 'promptFilter.risk.activeProfile' : 'promptFilter.risk.identityOnly')} />
            <PromptPolicyDetailField label={t('promptFilter.risk.identitySource')} value={item.identity_source || '-'} />
          </div>
          <div><div className="mb-2 text-sm font-semibold">{t('promptFilter.risk.eventHistory')} · {detail?.event_total ?? 0}</div>
            <div className="overflow-x-auto rounded-lg border border-border"><Table><TableHeader><TableRow><TableHead>{t('promptFilter.colTime')}</TableHead><TableHead>{t('promptFilter.risk.eventKind')}</TableHead><TableHead>{t('promptFilter.risk.requestEvidence')}</TableHead><TableHead>{t('promptFilter.colEndpoint')}</TableHead><TableHead>{t('promptFilter.risk.scope')}</TableHead></TableRow></TableHeader><TableBody>
              {(detail?.events ?? []).map((event) => <TableRow key={event.id}><TableCell className="whitespace-nowrap text-xs">{formatBeijingTime(event.created_at)}</TableCell><TableCell><Badge variant="outline">{t(`promptFilter.risk.events.${event.event_kind}`)}</Badge>{event.action || event.local_outcome ? <div className="mt-1 text-[11px] text-muted-foreground">{event.action || '-'} · {event.local_outcome || '-'}</div> : null}</TableCell><TableCell className="text-xs"><div className="font-mono">{event.request_risk_score} × {event.evidence_confidence}%</div>{event.reason_code ? <div className="mt-1 text-muted-foreground">{event.reason_code}</div> : null}{event.prompt_preview ? <div className="mt-1 max-w-[360px] line-clamp-2" title={event.prompt_preview}>{event.prompt_preview}</div> : null}{event.incident_id || event.prompt_filter_log_id || event.request_correlation_id ? <div className="mt-1 font-mono text-[10px] text-muted-foreground" title={event.incident_id || event.request_correlation_id}>{event.incident_id ? `incident ${event.incident_id}` : event.prompt_filter_log_id ? `log #${event.prompt_filter_log_id}` : `request ${event.request_correlation_id}`}</div> : null}</TableCell><TableCell><div className="font-mono text-xs">{event.endpoint || '-'}</div><div className="text-xs text-muted-foreground">{event.model || '-'}</div></TableCell><TableCell className="text-xs"><div>{event.newapi_user_name || (event.newapi_user_id ? `${t('promptFilter.risk.userId')} #${event.newapi_user_id}` : event.api_key_name || event.api_key_masked || '-')}</div><div className="text-muted-foreground">{event.newapi_user_group ? `${event.newapi_user_group} · ` : ''}{event.account_name || '-'}</div></TableCell></TableRow>)}
            </TableBody></Table></div>
            <Pagination page={eventPage} totalPages={totalPages} totalItems={detail?.event_total ?? 0} pageSize={eventPageSize} onPageChange={setEventPage} onPageSizeChange={(next) => { setEventPage(1); setEventPageSize(next) }} pageSizeOptions={DEFAULT_PAGE_SIZE_OPTIONS} />
          </div>
          <div><div className="mb-2 text-sm font-semibold">{t('promptFilter.risk.trust.history')} · {detail?.trust_event_total ?? 0}</div><div className="overflow-x-auto rounded-lg border"><Table><TableHeader><TableRow><TableHead>{t('promptFilter.colTime')}</TableHead><TableHead>{t('promptFilter.risk.trust.operation')}</TableHead><TableHead>{t('promptFilter.risk.score')}</TableHead><TableHead>{t('promptFilter.risk.trust.requestAudit')}</TableHead><TableHead>{t('promptFilter.risk.trust.reason')}</TableHead></TableRow></TableHeader><TableBody>{detail?.trust_events.map((event) => <TableRow key={event.id}><TableCell className="whitespace-nowrap text-xs">{formatBeijingTime(event.created_at)}</TableCell><TableCell><Badge variant="outline">{t(`promptFilter.risk.trust.events.${event.event_type}`, { defaultValue: event.event_type })}</Badge></TableCell><TableCell className="font-mono text-xs">{event.risk_score}{event.risk_level ? ` · ${t(`promptFilter.risk.levels.${event.risk_level}`, { defaultValue: event.risk_level })}` : ''}</TableCell><TableCell className="font-mono text-[10px] text-muted-foreground" title={event.request_id_hash}>{event.request_id_hash ? event.request_id_hash.slice(0, 20) : '-'}</TableCell><TableCell className="text-xs">{event.reason || '-'}</TableCell></TableRow>)}{!detail?.trust_events.length ? <TableRow><TableCell colSpan={5} className="py-6 text-center text-muted-foreground">{t('promptFilter.risk.trust.noHistory')}</TableCell></TableRow> : null}</TableBody></Table></div><Pagination page={trustEventPage} totalPages={trustEventTotalPages} totalItems={detail?.trust_event_total ?? 0} pageSize={trustEventPageSize} onPageChange={setTrustEventPage} onPageSizeChange={(next) => { setTrustEventPage(1); setTrustEventPageSize(next) }} pageSizeOptions={DEFAULT_PAGE_SIZE_OPTIONS} /></div>
        </div>}
        </div>
      </DialogContent>
    </Dialog>
  </>
}

function promptRiskBadgeClass(level: PromptRiskProfile['risk_level']) {
  switch (level) {
    case 'critical': return 'border-red-500/30 bg-red-500/12 text-red-600 dark:bg-red-500/20 dark:text-red-400'
    case 'high': return 'border-orange-500/30 bg-orange-500/12 text-orange-600 dark:bg-orange-500/20 dark:text-orange-400'
    case 'elevated': return 'border-amber-500/30 bg-amber-500/12 text-amber-600 dark:bg-amber-500/20 dark:text-amber-400'
    case 'observed': return 'border-blue-500/30 bg-blue-500/12 text-blue-600 dark:bg-blue-500/20 dark:text-blue-400'
    default: return 'border-emerald-500/30 bg-emerald-500/12 text-emerald-600 dark:bg-emerald-500/20 dark:text-emerald-400'
  }
}

function PromptPolicyIncidentsTable({ incidents, onDeleted }: { incidents: PromptPolicyIncident[]; onDeleted: () => Promise<void> }) {
  const { t } = useTranslation()
  return (
    <div className="overflow-x-auto rounded-lg border border-border">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('promptFilter.colTime')}</TableHead>
            <TableHead>{t('promptFilter.cyberUpstream')}</TableHead>
            <TableHead>{t('promptFilter.cyberLocalResult')}</TableHead>
            <TableHead>{t('promptFilter.cyberSourceKey')}</TableHead>
            <TableHead>{t('promptFilter.cyberAccount')}</TableHead>
            <TableHead>{t('promptFilter.colScore')}</TableHead>
            <TableHead>{t('promptFilter.colEndpoint')}</TableHead>
            <TableHead>{t('promptFilter.cyberAttempt')}</TableHead>
            <TableHead className="text-right">{t('promptFilter.cyberDetail')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {incidents.length === 0 ? (
            <TableRow><TableCell colSpan={9} className="py-8 text-center text-sm text-muted-foreground">{t('promptFilter.noCyberIncidents')}</TableCell></TableRow>
          ) : incidents.map((incident) => (
            <TableRow key={incident.incident_id}>
              <TableCell className="whitespace-nowrap text-xs">{formatBeijingTime(incident.created_at)}</TableCell>
              <TableCell><Badge variant="destructive">{incident.upstream_error_code || 'cyber_policy'} · {incident.status_code || '-'}</Badge></TableCell>
              <TableCell>
                <div className="flex flex-wrap items-center gap-1">
                  <Badge variant="outline">{t(`promptFilter.cyberState.${incident.local_evaluation_state}`)}</Badge>
                  <Badge variant="secondary">{t(`promptFilter.cyberOutcome.${incident.local_outcome}`)}</Badge>
                  <Badge variant={incident.local_comparison === 'confirmed_miss' ? 'destructive' : 'outline'}>{t(`promptFilter.cyberComparisonStatus.${incident.local_comparison}`)}</Badge>
                </div>
              </TableCell>
              <TableCell>
                <div className="max-w-[160px] truncate text-sm" title={incident.api_key_name}>{incident.api_key_name || incident.api_key_masked || '-'}</div>
                <div className="font-mono text-xs text-muted-foreground">#{incident.api_key_id || '-'}{incident.api_key_masked ? ` · ${incident.api_key_masked}` : ''}</div>
              </TableCell>
              <TableCell>
                <div className="max-w-[180px] truncate text-sm" title={incident.account_name}>{incident.account_name || `#${incident.account_id || '-'}`}</div>
                <div className="max-w-[200px] truncate text-xs text-muted-foreground" title={incident.account_group_names?.join(', ')}>{incident.account_group_names?.join(', ') || '-'}</div>
				{incident.routing_snapshot_state === 'current_inferred' ? <div className="text-[11px] text-[hsl(var(--warning))]">{t('promptFilter.cyberRoutingState.current_inferred')}</div> : null}
              </TableCell>
              <TableCell className="font-mono text-xs">{formatPromptPolicyScore(incident.local_score, t('promptFilter.cyberUnscored'))} / {formatPromptPolicyScore(incident.local_audit_score, t('promptFilter.cyberUnscored'))}</TableCell>
              <TableCell><div className="font-mono text-xs">{incident.endpoint || '-'}</div><div className="text-xs text-muted-foreground">{incident.model || '-'}</div></TableCell>
              <TableCell className="font-mono text-xs">{incident.transport || '-'} · #{incident.attempt_index || '-'}</TableCell>
              <TableCell className="text-right"><PromptPolicyIncidentDetailButton incident={incident} onDeleted={onDeleted} /></TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}

function PromptPolicyIncidentDetailButton({ incident, onDeleted }: { incident: PromptPolicyIncident; onDeleted: () => Promise<void> }) {
  const { t } = useTranslation()
  const { showToast } = useToast()
  const [open, setOpen] = useState(false)
  const [loading, setLoading] = useState(false)
  const [detail, setDetail] = useState<PromptPolicyIncidentDetailResponse | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [deleting, setDeleting] = useState(false)
  const show = async () => {
    setOpen(true)
    if (detail || loading) return
    setLoading(true)
    setError(null)
    try {
      setDetail(await api.getPromptPolicyIncident(incident.incident_id))
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }
  const item = detail?.incident ?? incident
  const content = (item.prompt_text || item.prompt_preview || '').trim()
  const deleteIncident = async () => {
    if (!window.confirm(t('promptFilter.deleteCyberIncidentConfirm'))) return
    setDeleting(true)
    try {
      await api.deletePromptPolicyIncident(item.incident_id)
      setOpen(false)
      showToast(t('promptFilter.cyberIncidentDeleted'))
      await onDeleted()
    } catch (err) {
      showToast(`${t('promptFilter.clearFailed')}: ${getErrorMessage(err)}`, 'error')
    } finally {
      setDeleting(false)
    }
  }
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => void show()}>{t('promptFilter.cyberDetail')}</Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="flex max-h-[90vh] flex-col overflow-hidden sm:max-w-4xl">
          <DialogHeader className="shrink-0 pr-8">
            <DialogTitle>{t('promptFilter.cyberDetailTitle')}</DialogTitle>
            <DialogDescription className="break-all font-mono">{item.incident_id}</DialogDescription>
          </DialogHeader>
          <div className="min-h-0 flex-1 overflow-y-auto pr-1">
          {loading ? <div className="py-8 text-center text-sm text-muted-foreground">{t('common.loading')}</div> : error ? <div className="text-sm text-destructive">{error}</div> : (
            <div className="space-y-4 text-sm">
              {item.local_evaluation_state === 'legacy_unknown' ? <div className="rounded-md border border-[hsl(var(--warning))]/30 bg-[hsl(var(--warning-bg))] p-3 text-[hsl(var(--warning))]">{t('promptFilter.cyberLegacyUnknown')}</div> : null}
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                <PromptPolicyDetailField label={t('promptFilter.cyberUpstream')} value={`${item.status_code || '-'} · ${item.upstream_error_code || 'cyber_policy'}`} />
                <PromptPolicyDetailField label={t('promptFilter.cyberLocalResult')} value={`${t(`promptFilter.cyberState.${item.local_evaluation_state}`)} · ${t(`promptFilter.cyberOutcome.${item.local_outcome}`)}`} />
                <PromptPolicyDetailField label={t('promptFilter.cyberComparison')} value={t(`promptFilter.cyberComparisonStatus.${item.local_comparison}`)} />
                <PromptPolicyDetailField label={t('promptFilter.executionScore')} value={formatPromptPolicyScore(item.local_score, t('promptFilter.cyberUnscored'))} />
                <PromptPolicyDetailField label={t('promptFilter.auditScore')} value={formatPromptPolicyScore(item.local_audit_score, t('promptFilter.cyberUnscored'))} />
                <PromptPolicyDetailField label={t('promptFilter.cyberProtocolTransport')} value={`${item.protocol || '-'} · ${item.transport || '-'}`} />
                <PromptPolicyDetailField label={t('promptFilter.model')} value={item.model || '-'} />
                <PromptPolicyDetailField label={t('promptFilter.cyberSourceKey')} value={`${item.api_key_name || item.api_key_masked || '-'} · #${item.api_key_id || '-'}`} />
                <PromptPolicyDetailField label={t('promptFilter.cyberAccountAttempt')} value={`${item.account_name || '-'} · #${item.account_id || '-'} · ${t('promptFilter.cyberAttempt')} #${item.attempt_index || '-'}`} />
                <PromptPolicyDetailField label={t('promptFilter.cyberAccountPlatform')} value={item.account_platform || item.platform || '-'} />
				<PromptPolicyDetailField label={t('promptFilter.cyberRoutingSource')} value={t(`promptFilter.cyberRoutingState.${item.routing_snapshot_state || 'unavailable'}`)} />
                <PromptPolicyDetailField label={t('promptFilter.risk.newapiIdentity')} value={item.newapi_user_id ? `${item.newapi_platform || '-'} · ${item.newapi_user_id} · ${item.newapi_policy_status || '-'}` : '-'} />
                <PromptPolicyDetailField label={t('promptFilter.cyberGroups')} value={item.account_group_names?.join(', ') || item.account_group_ids?.join(', ') || '-'} />
                <PromptPolicyDetailField label={t('promptFilter.cyberKeyAllowedGroups')} value={item.api_key_allowed_group_names?.join(', ') || item.api_key_allowed_group_ids?.join(', ') || '-'} />
                <PromptPolicyDetailField label={t('promptFilter.cyberPromptAvailable')} value={item.prompt_available ? t('promptFilter.testResultYes') : t('promptFilter.testResultNo')} />
                <PromptPolicyDetailField label={t('promptFilter.cyberCandidate')} value={detail?.candidate ? `${detail.candidate.status} · #${detail.candidate.id}` : '-'} />
              </div>
              {(item.local_reason || item.local_reason_code) ? <PromptPolicyDetailField label={t('promptFilter.cyberReason')} value={item.local_reason || item.local_reason_code} /> : null}
              {detail && detail.matches.length > 0 ? <div><div className="mb-2 font-semibold">{t('promptFilter.testResultMatches')}</div><div className="flex flex-wrap gap-1.5">{detail.matches.map((match, index) => <Badge key={`${match.name}-${index}`} variant="secondary">{match.name} · {match.weight}</Badge>)}</div></div> : null}
              {detail ? (
                <div>
                  <div className="mb-2 font-semibold">{t('promptFilter.cyberRiskSubjects')}</div>
                  <PromptRiskSubjectList subjects={detail.risk_subjects ?? []} />
                </div>
              ) : null}
              {content ? <div><div className="mb-2 font-semibold">{t('promptFilter.userPromptLabel')}</div><pre className="max-h-[45vh] overflow-auto whitespace-pre-wrap break-words rounded-md border border-border bg-muted/30 p-3 text-xs">{content}</pre></div> : null}
              <div className="flex justify-end border-t pt-3"><Button size="sm" variant="outline" className="text-destructive hover:text-destructive" onClick={() => void deleteIncident()} disabled={deleting}>{deleting ? t('promptFilter.clearing') : t('promptFilter.deleteCyberIncident')}</Button></div>
            </div>
          )}
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}

// CY 关联的画像主体列表：上游 CY 事件详情与 CY 学习审核的证据详情共用，
// 人员主体排在最前，每个主体可直接打开画像详情。
function PromptRiskSubjectList({ subjects, compact = false }: { subjects: PromptRiskIncidentSubject[]; compact?: boolean }) {
  const { t } = useTranslation()
  if (subjects.length === 0) {
    return <p className="text-xs text-muted-foreground">{t('promptFilter.cyberRiskSubjectsEmpty')}</p>
  }
  return (
    <div className={compact ? 'space-y-1' : 'space-y-1.5'}>
      {subjects.map((subject) => (
        <div key={`${subject.subject_type}:${subject.subject_key}`} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-muted/20 px-2.5 py-2">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge variant={subject.subject_type === 'newapi_user' ? 'default' : 'outline'}>{t(`promptFilter.risk.subjects.${subject.subject_type}`, { defaultValue: subject.subject_type })}</Badge>
              <span className="font-medium">{subject.subject_display || subject.subject_key}</span>
              {subject.is_person ? <Badge variant="secondary">{t('promptFilter.risk.personVerified')}</Badge> : null}
            </div>
            <div className="mt-1 flex flex-wrap gap-x-2 text-[11px] text-muted-foreground">
              {subject.newapi_user_id ? <span>{t('promptFilter.risk.userId')} #{subject.newapi_user_id}</span> : null}
              {subject.newapi_user_email ? <span>{subject.newapi_user_email}</span> : null}
              {subject.newapi_user_name ? <span>{subject.newapi_user_name}</span> : null}
              {subject.newapi_user_group ? <span>{t('promptFilter.risk.userGroup')}: {subject.newapi_user_group}</span> : null}
              {subject.platform ? <span>{subject.platform}</span> : null}
              <span className="font-mono">{subject.subject_key.slice(0, 18)}</span>
              <span>{t('promptFilter.cyberRiskSubjectEvents', { count: subject.event_count })}</span>
            </div>
          </div>
          <PromptRiskProfileDetailButton profile={riskSubjectToProfileStub(subject)} />
        </div>
      ))}
    </div>
  )
}

function riskSubjectToProfileStub(subject: PromptRiskIncidentSubject): PromptRiskProfile {
  return {
    subject_type: subject.subject_type,
    subject_key: subject.subject_key,
    subject_display: subject.subject_display || subject.subject_key,
    platform: subject.platform,
    newapi_user_id: subject.newapi_user_id,
    newapi_user_name: subject.newapi_user_name,
    newapi_user_email: subject.newapi_user_email,
    newapi_user_group: subject.newapi_user_group,
    is_person: subject.is_person,
    identity_confidence: subject.identity_confidence,
    risk_score: 0,
    risk_level: 'low',
    recommended_actions: [],
    score_breakdown: { local_signal: 0, upstream_signal: 0, recurrence: 0, identity_confidence: subject.identity_confidence },
    has_activity: subject.event_count > 0,
    latest_at: new Date(0).toISOString(),
    event_count: subject.event_count,
    events_10m: 0,
    events_24h: 0,
    events_7d: 0,
  } as unknown as PromptRiskProfile
}

function PromptPolicyDetailField({ label, value }: { label: string; value: string }) {
  return <div className="rounded-md border border-border bg-muted/20 p-2.5"><div className="text-xs font-semibold text-muted-foreground">{label}</div><div className="mt-1 break-words">{value}</div></div>
}

function formatPromptPolicyScore(value: number | null | undefined, unscored: string) {
  return value === null || value === undefined ? unscored : String(value)
}

function promptFilterDecisionSource(log: PromptFilterLog): 'model' | 'local' | 'combined' | 'conversation' | null {
  if (log.action !== 'block' && log.action !== 'warn') return null
  if (log.reason_code === 'conversation_cyber_locked') return 'conversation'
  const model = Boolean(log.reviewed && log.review_flagged)
  const local = log.score > 0 || parseLogMatches(log.matched_patterns).length > 0
  if (model && local) return 'combined'
  if (model) return 'model'
  if (local) return 'local'
  return null
}

function PromptReviewLogsTable({ logs }: { logs: PromptFilterLog[] }) {
  const { t } = useTranslation()
  return (
    <div className="overflow-x-auto rounded-lg border border-border">
      <Table className="min-w-[980px] table-fixed">
        <TableHeader>
          <TableRow>
            <TableHead className="w-[150px]">{t('promptFilter.colTime')}</TableHead>
            <TableHead className="w-[330px]">{t('promptFilter.reviewRequest')}</TableHead>
            <TableHead className="w-[300px]">{t('promptFilter.reviewResponse')}</TableHead>
            <TableHead className="w-[110px]">{t('promptFilter.reviewFinalAction')}</TableHead>
	            <TableHead>{t('promptFilter.reviewHistoryScope')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {logs.length === 0 ? (
            <TableRow><TableCell colSpan={5} className="h-24 text-center text-muted-foreground">{t('promptFilter.reviewHistoryEmpty')}</TableCell></TableRow>
          ) : logs.map((log) => {
            const reviewFailed = Boolean(log.review_error)
            const confidence = typeof log.review_confidence === 'number' ? log.review_confidence.toFixed(2) : t('promptFilter.notScored')
            const threshold = typeof log.review_threshold === 'number' ? log.review_threshold.toFixed(2) : '-'
            const moderationCategory = log.review_request_mode === 'moderations'
              ? log.review_reason?.match(/^moderation decision:\s+(\S+)/)?.[1]
              : undefined
            return (
              <TableRow key={`review-${log.id}`}>
                <TableCell className="align-top">
                  <div className="font-medium">{formatRelativeTime(log.created_at, { variant: 'compact' })}</div>
                  <div className="mt-1 text-xs text-muted-foreground">{formatBeijingTime(log.created_at)}</div>
                  {typeof log.review_latency_ms === 'number' ? <div className="mt-1 font-mono text-xs text-muted-foreground">{log.review_latency_ms} ms</div> : null}
                </TableCell>
                <TableCell className="align-top">
                  <div className="flex flex-wrap gap-1.5">
                    <Badge variant="outline">{log.review_model || '-'}</Badge>
                    {log.review_request_mode ? <Badge variant="secondary">{log.review_request_mode}</Badge> : null}
                  </div>
                  <div className="mt-2 font-mono text-xs">{log.endpoint || '-'}</div>
                  <div className="font-mono text-xs text-muted-foreground">{log.model || '-'}</div>
                  {log.review_endpoint ? <div className="mt-1 break-all text-[11px] text-muted-foreground">→ {log.review_endpoint}</div> : null}
                  <div className="mt-2 line-clamp-3 break-words rounded-md bg-muted/40 px-2 py-1.5 text-xs leading-5" title={stripHitMarkers(log.text_preview || '')}>
                    {log.text_preview ? <HighlightedPromptPreview text={log.text_preview} /> : t('promptFilter.reviewRequestUnavailable')}
                  </div>
                </TableCell>
                <TableCell className="align-top">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant={reviewFailed || log.review_flagged ? 'destructive' : 'default'}>
                      {reviewFailed ? t('promptFilter.reviewResultError') : log.review_flagged ? t('promptFilter.labels.reviewFlagged') : t('promptFilter.labels.reviewCleared')}
                    </Badge>
                    <span className="font-mono text-xs">{moderationCategory ? `${moderationCategory} ` : ''}{confidence} / {threshold}</span>
                  </div>
                  {log.review_reason ? <p className="mt-2 text-xs leading-5">{log.review_reason}</p> : null}
                  {log.review_error ? <p className="mt-2 break-words text-xs leading-5 text-destructive">{log.review_error}</p> : null}
                </TableCell>
                <TableCell className="align-top">
                  <ActionBadge action={log.action} />
                  {promptFilterDecisionSource(log) ? <div className="mt-1 text-[11px] font-medium text-muted-foreground">{t(`promptFilter.decisionSource.${promptFilterDecisionSource(log)}`)}</div> : null}
                </TableCell>
                <TableCell className="align-top text-xs">
                  <div>{log.api_key_name || log.api_key_masked || (log.api_key_id ? `#${log.api_key_id}` : '-')}</div>
                  {log.newapi_policy_status === 'unbound' ? <div className="mt-1 text-[11px] text-amber-700 dark:text-amber-300">{t('apiKeys.promptFilterIdentityUnbound')}</div> : null}
                  {log.newapi_user_id ? <div className="mt-1 truncate text-muted-foreground" title={log.newapi_user_id}>{t('promptFilter.newapiUser')} {log.newapi_user_id}</div> : null}
                  {log.request_correlation_id ? <div className="mt-1 truncate font-mono text-[11px] text-muted-foreground" title={log.request_correlation_id}>{log.request_correlation_id}</div> : null}
                </TableCell>
              </TableRow>
            )
          })}
        </TableBody>
      </Table>
    </div>
  )
}

function PromptFilterLogsTable({ logs, compact = false }: { logs: PromptFilterLog[]; compact?: boolean }) {
  const { t } = useTranslation()
  return (
    <div className="overflow-hidden rounded-lg border border-border">
      <Table className={cn('table-fixed', compact ? 'min-w-[1180px]' : 'min-w-[1420px]')}>
        <TableHeader>
          <TableRow>
            <TableHead className={compact ? 'w-[96px]' : 'w-[150px]'}>{t('promptFilter.colTime')}</TableHead>
            <TableHead className={compact ? 'w-[166px]' : 'w-[180px]'}>{t('promptFilter.colAction')}</TableHead>
            <TableHead className={compact ? 'w-[150px]' : 'w-[180px]'}>{t('promptFilter.colEndpoint')}</TableHead>
            <TableHead className={compact ? 'w-[144px]' : 'w-[156px]'}>{t('promptFilter.colScore')}</TableHead>
            <TableHead className={compact ? 'w-[190px]' : 'w-[230px]'}>{t('promptFilter.colMatch')}</TableHead>
            <TableHead className={compact ? 'w-[132px]' : 'w-[170px]'}>{t('promptFilter.colApiKey')}</TableHead>
            <TableHead>{t('promptFilter.colPreview')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {logs.length === 0 ? (
            <TableRow>
              <TableCell colSpan={7} className="h-24 text-center text-muted-foreground">{t('promptFilter.noLogs')}</TableCell>
            </TableRow>
          ) : logs.map((log) => <PromptFilterLogRow key={log.id} log={log} compact={compact} />)}
        </TableBody>
      </Table>
    </div>
  )
}

function SectionTitle({ title }: { title: string }) {
  return <h3 className="text-base font-semibold leading-tight text-foreground">{title}</h3>
}

function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="block min-w-0 space-y-2">
      <span className="flex items-center gap-1.5 text-sm font-semibold leading-none text-foreground">
        {label}
        {hint ? <TooltipProvider delayDuration={150}><Tooltip><TooltipTrigger asChild><button type="button" aria-label={`${label} help`} className="text-muted-foreground hover:text-primary" onClick={(event) => event.preventDefault()}><HelpCircle className="size-3.5" /></button></TooltipTrigger><TooltipContent className="max-w-[320px] whitespace-normal leading-relaxed">{hint}</TooltipContent></Tooltip></TooltipProvider> : null}
      </span>
      {children}
    </label>
  )
}

function Textarea({ className, ...props }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return (
    <textarea
      className={cn(
        'w-full min-w-0 resize-y rounded-md border border-input bg-transparent px-3 py-2 text-sm leading-5 shadow-xs outline-none transition-[color,box-shadow] placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:pointer-events-none disabled:opacity-50 dark:bg-input/30',
        className
      )}
      {...props}
    />
  )
}

function HighlightedPromptPreview({ text, className }: { text: string; className?: string }) {
  const parts = parseHitMarkedText(text)
  return <HighlightedParts parts={parts} className={className} />
}

function HighlightedPromptText({ text, terms, className }: { text: string; terms: string[]; className?: string }) {
  return <HighlightedParts parts={splitTextByHitTerms(text, terms)} className={className} />
}

function HighlightedParts({ parts, className }: { parts: Array<{ text: string; hit: boolean }>; className?: string }) {
  return (
    <span className={className}>
      {parts.map((part, index) => part.hit ? (
        <mark key={index} className="rounded bg-[hsl(var(--warning))]/25 px-1 py-0.5 font-medium text-foreground dark:bg-[hsl(var(--warning))]/30">
          {part.text}
        </mark>
      ) : <span key={index}>{part.text}</span>)}
    </span>
  )
}

function parseHitMarkedText(text: string): Array<{ text: string; hit: boolean }> {
  const parts: Array<{ text: string; hit: boolean }> = []
  let cursor = 0
  while (cursor < text.length) {
    const start = text.indexOf(HIT_START_MARKER, cursor)
    if (start < 0) {
      parts.push({ text: text.slice(cursor), hit: false })
      break
    }
    const end = text.indexOf(HIT_END_MARKER, start + HIT_START_MARKER.length)
    if (end < 0) {
      parts.push({ text: text.slice(cursor), hit: false })
      break
    }
    if (start > cursor) {
      parts.push({ text: text.slice(cursor, start), hit: false })
    }
    parts.push({ text: text.slice(start + HIT_START_MARKER.length, end), hit: true })
    cursor = end + HIT_END_MARKER.length
  }
  return parts.length ? parts : [{ text, hit: false }]
}

function extractHitTerms(text: string): string[] {
  const terms: string[] = []
  for (const part of parseHitMarkedText(text)) {
    const term = stripHitMarkers(part.text).trim()
    if (part.hit && term && !terms.some((existing) => existing.toLowerCase() === term.toLowerCase())) {
      terms.push(term)
    }
  }
  return terms
}

function splitTextByHitTerms(text: string, terms: string[]): Array<{ text: string; hit: boolean }> {
  const normalizedTerms = terms
    .map((term) => term.trim())
    .filter((term) => term.length > 0)
    .sort((a, b) => b.length - a.length)
  if (text === '' || normalizedTerms.length === 0) {
    return [{ text, hit: false }]
  }

  const lowerText = text.toLowerCase()
  const parts: Array<{ text: string; hit: boolean }> = []
  let cursor = 0
  while (cursor < text.length) {
    let bestIndex = -1
    let bestTerm = ''
    for (const term of normalizedTerms) {
      const index = lowerText.indexOf(term.toLowerCase(), cursor)
      if (index >= 0 && (bestIndex < 0 || index < bestIndex || (index === bestIndex && term.length > bestTerm.length))) {
        bestIndex = index
        bestTerm = term
      }
    }
    if (bestIndex < 0) {
      parts.push({ text: text.slice(cursor), hit: false })
      break
    }
    if (bestIndex > cursor) {
      parts.push({ text: text.slice(cursor, bestIndex), hit: false })
    }
    parts.push({ text: text.slice(bestIndex, bestIndex + bestTerm.length), hit: true })
    cursor = bestIndex + bestTerm.length
  }
  return parts.length ? parts : [{ text, hit: false }]
}

function stripHitMarkers(text: string): string {
  return text.split(HIT_START_MARKER).join('').split(HIT_END_MARKER).join('')
}

function parseSidecarLogSummary(log: PromptFilterLog): {
  tier: string
  rawAction: string
  categories: string[]
  cleanReason: string
} | null {
  if (log.review_model !== 'semantic-sidecar') return null
  const reason = (log.review_reason || '').trim()
  let tier = (log.review_request_mode || '').trim().toUpperCase()
  const tierMatch = reason.match(/\[tier:\s*([^\]]+)\]/i)
  if (!tier && tierMatch) {
    tier = tierMatch[1].trim().toUpperCase()
  }
  if (!tier) {
    if (/\bL0\b/i.test(reason)) tier = 'L0'
    else if (/\bL1-B\b/i.test(reason)) tier = 'L1-B'
    else if (/\bL1-A\b/i.test(reason)) tier = 'L1-A'
    else if (/queue budget|overload_untrusted_lane/i.test(reason)) tier = 'QUEUE_BUDGET'
    else tier = 'SIDECAR'
  }

  let rawAction = ''
  const rawActionMatch = reason.match(/\[raw_action:\s*([^\]]+)\]/i)
  if (rawActionMatch) {
    rawAction = rawActionMatch[1].trim().toLowerCase()
  } else if (log.action === 'block' || log.score >= 85) {
    rawAction = 'block'
  } else if (log.action === 'warn' || log.score > 0) {
    rawAction = 'warn'
  }

  const normalizeCategoryKey = (raw: string): string => {
    const k = raw.trim().toLowerCase()
    if (
      k === 'batch_content_moderation_pipeline' ||
      k === 'semantic_moderation_labeling_pipeline' ||
      k === 'suspected_batch_labeling'
    ) {
      return 'batch_moderation_pipeline'
    }
    if (k === 'spoofed_tool_moderation_pipeline') {
      return 'spoofed_tool_moderation'
    }
    return k
  }

  const catMatch = reason.match(/\[categories:\s*([^\]]+)\]/i)
  const categories = catMatch
    ? Array.from(new Set(catMatch[1].split(',').map(normalizeCategoryKey).filter(Boolean)))
    : []

  const cleanReason = reason
    .replace(/^(\[(?:tier|raw_action|categories):[^\]]*\]\s*)+/i, '')
    .trim()

  return { tier, rawAction, categories, cleanReason }
}

function PromptFilterLogRow({ log, compact }: { log: PromptFilterLog; compact?: boolean }) {
  const { t } = useTranslation()
  const matches = parseLogMatches(log.matched_patterns)
  const sidecarSummary = parseSidecarLogSummary(log)
  const [expanded, setExpanded] = useState(false)
  const [detailOpen, setDetailOpen] = useState(false)
  const fullText = (log.full_text || '').trim()
  const hasFull = fullText.length > 0
  const matchContext = (log.match_context || '').trim()
  const userPrompt = (log.text_preview || '').trim()
  const primaryOriginLabel = log.primary_origin
    ? t(`promptFilter.origins.${log.primary_origin}`, { defaultValue: log.primary_origin })
    : t('promptFilter.origins.unknown')
  const policyProfileLabel = log.policy_profile && promptGuardProfiles.includes(log.policy_profile as PromptGuardProfile)
    ? t(`promptFilter.guard.profiles.${log.policy_profile}.label`)
    : t('promptFilter.guard.unknownProfile')
  const hitTerms = extractHitTerms(matchContext || userPrompt)
  const fallbackPreview = log.error_code || log.review_error || ''
  const auxiliaryOrigin = Boolean(log.primary_origin && log.primary_origin !== 'current_user')
  const userPromptLabel = !matchContext && auxiliaryOrigin
    ? t('promptFilter.legacyRequestPreviewLabel')
    : t('promptFilter.userPromptLabel')
  const legacyMissingMatchContext = !matchContext && !userPrompt && !fullText &&
    auxiliaryOrigin
  const auditScore = typeof log.audit_score === 'number' ? log.audit_score : undefined
  const apiKeyLabel = log.api_key_name || log.api_key_masked || '-'
  const decisionSource = promptFilterDecisionSource(log)
  const hasPreviewDetail = Boolean(matchContext || userPrompt || hasFull)
  return (
    <>
    <TableRow>
      <TableCell className={compact ? 'w-[92px] min-w-0' : 'w-[150px] min-w-0'}>
        <div className="font-medium text-foreground">{formatRelativeTime(log.created_at, { variant: 'compact' })}</div>
        {!compact ? <div className="text-xs text-muted-foreground">{formatBeijingTime(log.created_at)}</div> : null}
      </TableCell>
      <TableCell className="min-w-0 align-top whitespace-normal">
        <div className="min-w-0 rounded-lg border border-border/70 bg-muted/20 p-2">
          <div className="flex min-w-0 flex-wrap items-center gap-1.5">
            <ActionBadge action={log.action} />
            {decisionSource ? <Badge variant="outline" className="max-w-full text-[10px]" title={t(`promptFilter.decisionSource.${decisionSource}`)}>{t(`promptFilter.decisionSource.${decisionSource}`)}</Badge> : null}
            {log.policy_profile ? (
              <span className="min-w-0 truncate text-[11px] font-semibold text-muted-foreground" title={policyProfileLabel}>
                {policyProfileLabel}
              </span>
            ) : null}
            {log.newapi_policy_status === 'unbound' ? (
              <Badge variant="secondary" className="w-fit max-w-full truncate text-[10px]">
                {t('apiKeys.promptFilterScopeGlobal')}
              </Badge>
            ) : null}
          </div>
          <div className="mt-2 space-y-1 text-[11px] leading-4 text-muted-foreground">
            {log.primary_origin ? (
              <div className="flex min-w-0 items-center gap-1.5" title={`${t('promptFilter.triggerOrigin')}: ${primaryOriginLabel}`}>
                <FileText className="size-3 shrink-0 text-[hsl(var(--info))]" />
                <span className="min-w-0 truncate">{primaryOriginLabel}</span>
              </div>
            ) : null}
            {log.review_model ? (
              <div className="flex min-w-0 items-center gap-1.5">
                <Sparkles className={cn('size-3 shrink-0', log.review_error || !log.reviewed ? 'text-muted-foreground' : log.review_flagged ? 'text-destructive' : 'text-[hsl(var(--success))]')} />
                <span className="min-w-0 truncate">{log.review_error || !log.reviewed ? t('promptFilter.reviewResultError') : log.review_flagged ? t('promptFilter.labels.reviewFlagged') : t('promptFilter.labels.reviewCleared')}</span>
              </div>
            ) : null}
            {log.newapi_policy_status ? (
              <div className="flex min-w-0 items-center gap-1.5" title={log.newapi_decision_id || undefined}>
                <Network className={cn('size-3 shrink-0', log.newapi_policy_status === 'verification_failed' ? 'text-destructive' : 'text-muted-foreground')} />
                <span className="min-w-0 truncate">{t(`promptFilter.newapiPolicyStatus.${log.newapi_policy_status}`)}</span>
              </div>
            ) : null}
          </div>
          {log.strike_eligible || log.source === 'upstream_cyber_policy' ? (
            <div className="mt-2 flex flex-wrap gap-1">
              {log.strike_eligible ? <Badge variant="destructive" className="text-[10px]">{t('promptFilter.labels.strike')}</Badge> : null}
              {log.source === 'upstream_cyber_policy' ? <Badge variant="outline" className="text-[10px]">{t('promptFilter.labels.upstream')}</Badge> : null}
            </div>
          ) : null}
        </div>
      </TableCell>
      <TableCell>
        <div className="truncate font-mono text-xs text-foreground">{log.endpoint || '-'}</div>
        <div className="truncate font-mono text-xs text-muted-foreground">{log.model || '-'}</div>
        {log.protocol || log.provider ? (
          <div className="mt-1 flex flex-wrap gap-1">
            {log.protocol ? <Badge variant="outline" className="text-[10px]">{log.protocol}</Badge> : null}
            {log.provider ? <Badge variant="secondary" className="text-[10px]">{log.provider}</Badge> : null}
          </div>
        ) : null}
      </TableCell>
      <TableCell>
        <div className="space-y-2">
          <LogScoreMeter
            label={t('promptFilter.executionScore')}
            score={log.score}
            suffix={` / ${log.threshold}`}
            tone="execution"
            description={t('promptFilter.executionScoreHint')}
          />
          {auditScore !== undefined ? (
            <LogScoreMeter
              label={t('promptFilter.shadowAuditScore')}
              score={auditScore}
              tone="audit"
              description={t('promptFilter.shadowAuditScoreHint')}
            />
          ) : null}
        </div>
      </TableCell>
      <TableCell className={cn('min-w-0 align-top whitespace-normal', compact ? 'w-[190px]' : 'w-[230px]')}>
        {matches.length ? (
          <div className="min-w-0 space-y-1.5">
            {matches.slice(0, 3).map((match, index) => (
              <div
                key={`${match.name}-${index}`}
                className="min-w-0 overflow-hidden rounded-md border border-border/70 bg-muted/25 px-2 py-1.5"
                title={`${match.name} · ${match.weight}`}
              >
                <div className="flex min-w-0 items-start gap-1.5">
                  <span className={cn('mt-1 size-1.5 shrink-0 rounded-full', match.strict ? 'bg-destructive' : 'bg-[hsl(var(--warning))]')} />
                  <span className="min-w-0 break-words font-mono text-[11px] leading-4 text-foreground">{match.name.split('_').join('_\u200b')}</span>
                </div>
                <div className="mt-1 pl-3 font-mono text-[10px] text-muted-foreground">{t('promptFilter.ruleWeight')} {match.weight}</div>
              </div>
            ))}
            {matches.length > 3 ? <Badge variant="secondary" className="text-[10px]">+{matches.length - 3}</Badge> : null}
          </div>
        ) : sidecarSummary ? (
          <div className="min-w-0 space-y-1.5" title={sidecarSummary.cleanReason || log.review_reason || undefined}>
            <div className="flex flex-wrap items-center gap-1">
              <Badge
                variant={sidecarSummary.tier === 'QUEUE_BUDGET' ? 'destructive' : 'secondary'}
                className={cn(
                  'h-5 px-1.5 font-mono text-[10px]',
                  sidecarSummary.tier === 'L0' && 'border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
                  sidecarSummary.tier === 'L1-A' && 'border-sky-500/40 bg-sky-500/15 text-sky-700 dark:text-sky-300',
                  sidecarSummary.tier === 'L1-B' && 'border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300',
                )}
              >
                {t(`promptFilter.sidecarConsole.tierLabels.${sidecarSummary.tier}`, { defaultValue: sidecarSummary.tier })}
              </Badge>
              {sidecarSummary.rawAction ? (
                <Badge
                  variant={sidecarSummary.rawAction === 'block' ? 'destructive' : 'outline'}
                  className="h-5 px-1.5 text-[10px]"
                >
                  {log.reason_code === 'prompt_policy_sidecar_shadow'
                    ? `${t('promptFilter.sidecarConsole.shadowHitPrefix')}${t(`promptFilter.sidecarConsole.actions.${sidecarSummary.rawAction}`, { defaultValue: sidecarSummary.rawAction })}`
                    : t(`promptFilter.sidecarConsole.actions.${sidecarSummary.rawAction}`, { defaultValue: sidecarSummary.rawAction })}
                </Badge>
              ) : null}
            </div>
            {sidecarSummary.categories.length > 0 ? (
              <div className="flex flex-wrap gap-1">
                {sidecarSummary.categories.map((cat) => (
                  <Badge key={cat} variant="outline" className="h-5 max-w-full truncate px-1.5 text-[10px]" title={cat}>
                    {t(`promptFilter.sidecarConsole.categories.${cat}.name`, { defaultValue: cat })}
                  </Badge>
                ))}
              </div>
            ) : null}
            <div className="font-mono text-[10px] text-muted-foreground">
              {typeof log.review_confidence === 'number' ? `conf ${log.review_confidence.toFixed(2)}` : ''}
              {typeof log.review_confidence === 'number' && typeof log.review_latency_ms === 'number' ? ' · ' : ''}
              {typeof log.review_latency_ms === 'number' ? `${log.review_latency_ms} ms` : ''}
            </div>
          </div>
        ) : <span className="text-muted-foreground">-</span>}
      </TableCell>
      <TableCell className="align-top">
        <div className="whitespace-normal break-all font-mono text-[11px] leading-4 text-foreground" title={apiKeyLabel}>{apiKeyLabel}</div>
        {!compact && log.client_ip ? <div className="text-xs text-muted-foreground">{log.client_ip}</div> : null}
        {!compact && log.newapi_platform ? <div className="truncate text-xs text-muted-foreground">NewAPI: {log.newapi_platform}</div> : null}
        {!compact && log.newapi_user_id ? <div className="truncate font-mono text-[11px] text-muted-foreground" title={log.newapi_user_id}>{t('promptFilter.newapiUser')} {log.newapi_user_id}</div> : null}
        {!compact && log.newapi_request_id ? <div className="truncate font-mono text-[11px] text-muted-foreground" title={log.newapi_request_id}>{t('promptFilter.newapiRequest')} {log.newapi_request_id}</div> : null}
      </TableCell>
      <TableCell className="min-w-0">
        <div
          className={cn('space-y-1.5', hasPreviewDetail && 'cursor-pointer rounded-md transition-colors hover:bg-muted/40')}
          role={hasPreviewDetail ? 'button' : undefined}
          tabIndex={hasPreviewDetail ? 0 : undefined}
          onClick={hasPreviewDetail ? () => setDetailOpen(true) : undefined}
          onKeyDown={hasPreviewDetail ? (event) => {
            if (event.key === 'Enter' || event.key === ' ') {
              event.preventDefault()
              setDetailOpen(true)
            }
          } : undefined}
        >
          {matchContext ? (
            <div className="min-w-0 rounded-md border border-[hsl(var(--warning))]/20 bg-[hsl(var(--warning-bg))] px-2 py-1.5">
              <div className="mb-0.5 flex min-w-0 items-center gap-1 text-[10px] font-semibold text-[hsl(var(--warning))]">
                <span className="shrink-0">{t('promptFilter.matchContextLabel')}</span>
                <span aria-hidden="true" className="text-[hsl(var(--warning))]/60">·</span>
                <span className="truncate" title={`${t('promptFilter.triggerOrigin')}: ${primaryOriginLabel}`}>{primaryOriginLabel}</span>
              </div>
              <div
                className={cn('break-words text-xs leading-5 text-foreground', compact ? 'line-clamp-2' : 'line-clamp-3')}
                title={stripHitMarkers(matchContext)}
              >
                <HighlightedPromptPreview text={matchContext} />
              </div>
            </div>
          ) : null}
          {userPrompt ? (
            <div className="min-w-0 px-0.5">
              <div className="mb-0.5 text-[10px] font-semibold text-muted-foreground">{userPromptLabel}</div>
              <div className="truncate text-xs leading-5 text-muted-foreground" title={stripHitMarkers(userPrompt)}>
                <HighlightedPromptPreview text={userPrompt} />
              </div>
            </div>
          ) : null}
          {!matchContext && !userPrompt ? (
            legacyMissingMatchContext ? (
              <div className="rounded-md border border-dashed border-border bg-muted/30 px-2 py-1.5 text-xs leading-5 text-muted-foreground">
                {t('promptFilter.legacyMissingMatchContext')}
              </div>
            ) : (
              <div className="truncate text-muted-foreground" title={fallbackPreview}>{fallbackPreview || '-'}</div>
            )
          ) : null}
        </div>
        {hasFull ? (
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="mt-1 inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
          >
            <ChevronDown className={`size-3 transition-transform ${expanded ? 'rotate-180' : ''}`} />
            {expanded ? t('promptFilter.collapseFullText') : t('promptFilter.viewFullText')}
          </button>
        ) : null}
        {!compact && log.review_model ? <div className="mt-1 truncate text-xs text-muted-foreground">{log.review_model}</div> : null}
        {hasPreviewDetail ? (
          <Dialog open={detailOpen} onOpenChange={setDetailOpen}>
            <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
              <DialogHeader>
                <DialogTitle>{t('promptFilter.previewDetailTitle')}</DialogTitle>
                <DialogDescription className="break-all font-mono text-xs">
                  {formatBeijingTime(log.created_at)} · {log.endpoint || '-'} · {log.model || '-'}
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-4 text-sm">
                {matchContext ? (
                  <div>
                    <div className="mb-2 flex flex-wrap items-baseline gap-1.5">
                      <span className="font-semibold">{t('promptFilter.matchContextLabel')}</span>
                      <span className="text-xs text-muted-foreground">{t('promptFilter.triggerOrigin')}: {primaryOriginLabel}</span>
                    </div>
                    <pre className="max-h-[30vh] overflow-auto whitespace-pre-wrap break-words rounded-md border border-[hsl(var(--warning))]/30 bg-[hsl(var(--warning-bg))] p-3 text-xs leading-relaxed text-foreground"><HighlightedPromptPreview text={matchContext} /></pre>
                  </div>
                ) : null}
                {userPrompt ? (
                  <div>
                    <div className="mb-2 font-semibold">{userPromptLabel}</div>
                    <pre className="max-h-[30vh] overflow-auto whitespace-pre-wrap break-words rounded-md border border-border bg-muted/30 p-3 text-xs leading-relaxed text-foreground"><HighlightedPromptPreview text={userPrompt} /></pre>
                  </div>
                ) : null}
                {hasFull ? (
                  <div>
                    <div className="mb-2 flex items-center justify-between gap-2">
                      <span className="font-semibold">{t('promptFilter.fullTextTitle')}</span>
                      <button
                        type="button"
                        onClick={() => void navigator.clipboard?.writeText(fullText)}
                        className="text-xs font-medium text-primary hover:underline"
                      >
                        {t('common.copy')}
                      </button>
                    </div>
                    <pre className="max-h-[40vh] overflow-auto whitespace-pre-wrap break-words rounded-md border border-border bg-muted/30 p-3 text-xs leading-relaxed text-foreground"><HighlightedPromptText text={fullText} terms={hitTerms} /></pre>
                  </div>
                ) : null}
              </div>
            </DialogContent>
          </Dialog>
        ) : null}
      </TableCell>
    </TableRow>
    {expanded && hasFull ? (
      <TableRow>
        <TableCell colSpan={7} className="bg-muted/30">
          <div className="mb-1.5 flex items-center justify-between">
            <span className="text-xs font-semibold text-muted-foreground">{t('promptFilter.fullTextTitle')}</span>
            <button
              type="button"
              onClick={() => void navigator.clipboard?.writeText(fullText)}
              className="text-xs font-medium text-primary hover:underline"
            >
              {t('common.copy')}
            </button>
          </div>
          <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-md border border-border bg-background p-3 text-xs leading-relaxed text-foreground"><HighlightedPromptText text={fullText} terms={hitTerms} /></pre>
        </TableCell>
      </TableRow>
    ) : null}
    </>
  )
}

function LogScoreMeter({
  label,
  score,
  suffix = '',
  tone,
  description,
}: {
  label: string
  score: number
  suffix?: string
  tone: 'execution' | 'audit'
  description: string
}) {
  const normalizedScore = normalizePromptFilterScore(score)
  const scoreBand = getPromptFilterScoreBand(score)
  const meterClass = tone === 'audit'
    ? scoreBand === 'high'
      ? 'bg-violet-500'
      : scoreBand === 'medium'
        ? 'bg-indigo-500'
        : 'bg-sky-500'
    : scoreBand === 'high'
      ? 'bg-destructive'
      : scoreBand === 'medium'
        ? 'bg-[hsl(var(--warning))]'
        : 'bg-[hsl(var(--success))]'

  return (
    <div className="min-w-0" title={description}>
      <div className="flex items-baseline justify-between gap-1 text-[11px]">
        <span className="truncate font-medium text-muted-foreground">{label}</span>
        <span className="shrink-0 font-semibold text-foreground">
          {score}
          <span className="font-normal text-muted-foreground">{suffix}</span>
        </span>
      </div>
      <div
        className="mt-1 h-1.5 overflow-hidden rounded-full bg-muted"
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={normalizedScore}
        aria-valuetext={String(score)}
      >
        <div className={cn('h-full rounded-full transition-[width]', meterClass)} style={{ width: `${normalizedScore}%` }} />
      </div>
      {tone === 'audit' ? (
        <div className="mt-1 text-[10px] leading-4 text-muted-foreground">{description}</div>
      ) : null}
    </div>
  )
}

function ActionBadge({ action }: { action: string }) {
  const { t } = useTranslation()
  if (action === 'block') return <Badge variant="destructive">{t('promptFilter.modeBlock')}</Badge>
  if (action === 'warn') return <Badge variant="outline" className="border-[hsl(var(--warning))]/30 text-[hsl(var(--warning))]">{t('promptFilter.modeWarn')}</Badge>
  return <Badge variant="outline">{t('promptFilter.actionAllow')}</Badge>
}

function parseLogMatches(raw: string): PromptFilterMatch[] {
  if (!raw) return []
  try {
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed as PromptFilterMatch[] : []
  } catch {
    return []
  }
}
