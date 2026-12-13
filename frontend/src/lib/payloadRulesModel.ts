// Payload 改写规则的纯数据模型：解析、序列化、计数，以及 developer_prompt 参数的读写。
// 规则页（PayloadRules.tsx）和系统设置页共用；不依赖 React，node --test 直接测。

import astra63 from './codexAstra63.json' with { type: 'json' }

// 分组顺序与后端 PayloadRuleSet 的字段顺序一致；不在列表里的分组会在解析时被丢掉，
// 所以新增分组必须加到这里。
export const PAYLOAD_RULE_GROUPS = [
  'default',
  'default_raw',
  'override',
  'override_raw',
  'append',
  'filter',
  'developer_prompt',
] as const
export type RuleGroup = (typeof PAYLOAD_RULE_GROUPS)[number]

export function countPayloadRules(raw: string): number {
  try {
    const parsed = JSON.parse(raw || '{}') as Record<string, unknown>
    return PAYLOAD_RULE_GROUPS.reduce((sum, group) => {
      const rules = parsed[group]
      return sum + (Array.isArray(rules) ? rules.length : 0)
    }, 0)
  } catch {
    return 0
  }
}

export interface RuleEntry {
  group: RuleGroup
  models: string[]
  headers: Record<string, string>
  match: Record<string, unknown>
  notMatch: Record<string, unknown>
  exist: string[]
  notExist: string[]
  /** 下游 API Key 身份匹配门（字符串数组，支持通配符 *，组内 OR） */
  apiKeyIds: string[]
  apiKeyNames: string[]
  /** 账号分组身份匹配门（字符串数组，支持通配符 *，组内 OR）——匹配 Key 允许的组 */
  groupIds: string[]
  groupNames: string[]
  /** 账号门——匹配本次实际调度选中账号的组/套餐（issue #410） */
  accountGroupIds: string[]
  accountGroupNames: string[]
  accountPlans: string[]
  /** filter 组为字段路径数组，其余组为 路径→值（developer_prompt 为它自己的四个参数） */
  params: Record<string, unknown> | string[]
}

export function parseRuleEntries(raw: string): RuleEntry[] | null {
  let parsed: Record<string, unknown>
  try {
    parsed = JSON.parse(raw || '{}') as Record<string, unknown>
  } catch {
    return null
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return null
  const entries: RuleEntry[] = []
  for (const group of PAYLOAD_RULE_GROUPS) {
    const rules = parsed[group]
    if (rules === undefined) continue
    if (!Array.isArray(rules)) return null
    for (const rule of rules) {
      if (rule === null || typeof rule !== 'object') return null
      const r = rule as Record<string, unknown>
      entries.push({
        group,
        models: Array.isArray(r.models) ? r.models.map(String) : [],
        headers: (r.headers && typeof r.headers === 'object' && !Array.isArray(r.headers) ? r.headers : {}) as Record<string, string>,
        match: (r.match && typeof r.match === 'object' && !Array.isArray(r.match) ? r.match : {}) as Record<string, unknown>,
        notMatch: (r.not_match && typeof r.not_match === 'object' && !Array.isArray(r.not_match) ? r.not_match : {}) as Record<string, unknown>,
        exist: Array.isArray(r.exist) ? r.exist.map(String) : [],
        notExist: Array.isArray(r.not_exist) ? r.not_exist.map(String) : [],
        apiKeyIds: Array.isArray(r.api_key_ids) ? r.api_key_ids.map(String) : [],
        apiKeyNames: Array.isArray(r.api_key_names) ? r.api_key_names.map(String) : [],
        groupIds: Array.isArray(r.group_ids) ? r.group_ids.map(String) : [],
        groupNames: Array.isArray(r.group_names) ? r.group_names.map(String) : [],
        accountGroupIds: Array.isArray(r.account_group_ids) ? r.account_group_ids.map(String) : [],
        accountGroupNames: Array.isArray(r.account_group_names) ? r.account_group_names.map(String) : [],
        accountPlans: Array.isArray(r.account_plans) ? r.account_plans.map(String) : [],
        params: group === 'filter'
          ? (Array.isArray(r.params) ? r.params.map(String) : [])
          : ((r.params && typeof r.params === 'object' && !Array.isArray(r.params) ? r.params : {}) as Record<string, unknown>),
      })
    }
  }
  return entries
}

export function serializeRuleEntries(entries: RuleEntry[]): string {
  const out: Record<string, unknown[]> = {}
  for (const group of PAYLOAD_RULE_GROUPS) {
    const rules = entries
      .filter((entry) => entry.group === group)
      .map((entry) => {
        const rule: Record<string, unknown> = {}
        if (entry.models.length > 0) rule.models = entry.models
        if (Object.keys(entry.headers).length > 0) rule.headers = entry.headers
        if (Object.keys(entry.match).length > 0) rule.match = entry.match
        if (Object.keys(entry.notMatch).length > 0) rule.not_match = entry.notMatch
        if (entry.exist.length > 0) rule.exist = entry.exist
        if (entry.notExist.length > 0) rule.not_exist = entry.notExist
        if (entry.apiKeyIds.length > 0) rule.api_key_ids = entry.apiKeyIds
        if (entry.apiKeyNames.length > 0) rule.api_key_names = entry.apiKeyNames
        if (entry.groupIds.length > 0) rule.group_ids = entry.groupIds
        if (entry.groupNames.length > 0) rule.group_names = entry.groupNames
        if (entry.accountGroupIds.length > 0) rule.account_group_ids = entry.accountGroupIds
        if (entry.accountGroupNames.length > 0) rule.account_group_names = entry.accountGroupNames
        if (entry.accountPlans.length > 0) rule.account_plans = entry.accountPlans
        rule.params = entry.params
        return rule
      })
    if (rules.length > 0) out[group] = rules
  }
  return Object.keys(out).length === 0 ? '{}' : JSON.stringify(out, null, 2)
}

// ==================== developer_prompt 参数 ====================

/** 编辑表单展示的 developer_prompt 参数。两个开关缺省为开，与后端一致。 */
export interface DeveloperPromptFields {
  text: string
  detectPrefixes: string[]
  skipWhenClientInstructions: boolean
  codexUserAgentIsCodex: boolean
}

/** 从规则 params 读出表单字段；开关没写或不是 false 时按开处理（后端缺省 true）。 */
export function readDeveloperPromptParams(params: Record<string, unknown> | string[]): DeveloperPromptFields {
  const p = Array.isArray(params) ? {} : params
  return {
    text: typeof p.text === 'string' ? p.text : '',
    detectPrefixes: Array.isArray(p.detect_prefixes) ? p.detect_prefixes.map(String) : [],
    skipWhenClientInstructions: p.skip_when_client_instructions !== false,
    codexUserAgentIsCodex: p.codex_user_agent_is_codex !== false,
  }
}

/**
 * 把表单字段写回 params。以原 params 为底，表单没展示的键原样保留；
 * detect_prefixes 原样写出（不去首尾空白、不去重，后端会逐个 TrimSpace 再校验），
 * 为空时不写（后端取 text 首行）；开关为开且原来没写时不写，为关或原来就写了时显式写出。
 */
export function writeDeveloperPromptParams(
  original: Record<string, unknown> | string[],
  fields: DeveloperPromptFields,
): Record<string, unknown> {
  const base = Array.isArray(original) ? {} : original
  const out: Record<string, unknown> = { ...base, text: fields.text }
  const prefixes = [...fields.detectPrefixes]
  if (prefixes.length > 0) out.detect_prefixes = prefixes
  else delete out.detect_prefixes
  const writeSwitch = (key: string, value: boolean) => {
    if (!value || key in base) out[key] = value
    else delete out[key]
  }
  writeSwitch('skip_when_client_instructions', fields.skipWhenClientInstructions)
  writeSwitch('codex_user_agent_is_codex', fields.codexUserAgentIsCodex)
  return out
}

const OLD_ASTRA_SHA256 = 'aa47d2dee261594c4944241b646088730d74d87afa4da8d2da0554540a5e7623'
export const ASTRA63_MODEL = 'gpt-6.3-astra'
export const ASTRA63_TEMPLATE = { version: astra63.version, sha256: astra63.sha256 }

export function isAstra63Candidate(entry: RuleEntry): boolean {
  // 混有通配符时，拆分后旧规则仍可能命中目标模型。
  return entry.group === 'developer_prompt' && entry.models.includes(ASTRA63_MODEL) &&
    !entry.models.some((model) => model.includes('*') || model.includes('?'))
}

async function sha256(text: string): Promise<string> {
  const bytes = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, '0')).join('')
}

export async function prepareAstra63Upgrade(entry: RuleEntry): Promise<
  RuleEntry[] | 'current' | 'custom' | 'cryptoUnavailable' | 'invalidTemplate' | null
> {
  if (!isAstra63Candidate(entry) || Array.isArray(entry.params)) return null
  const { text, detectPrefixes } = readDeveloperPromptParams(entry.params)
  if (text === astra63.text) return 'current'
  if (!globalThis.crypto?.subtle) return 'cryptoUnavailable'
  try {
    if (await sha256(text) !== OLD_ASTRA_SHA256) return 'custom'
    if (await sha256(astra63.text) !== astra63.sha256) return 'invalidTemplate'
  } catch {
    return 'cryptoUnavailable'
  }

  // 显式标记会取代后端的首行默认值；保留原标记并兼容两版客户端。
  for (const prompt of [text, astra63.text]) {
    const marker = prompt.trimStart().split(/\r?\n/, 1)[0].trim()
    if (!detectPrefixes.some((prefix) => prefix.trim() === marker)) detectPrefixes.push(marker)
  }
  const upgraded = {
    ...entry,
    models: [ASTRA63_MODEL],
    params: { ...entry.params, text: astra63.text, detect_prefixes: detectPrefixes },
  }
  const others = entry.models.filter((model) => model !== ASTRA63_MODEL)
  return others.length ? [{ ...entry, models: others }, upgraded] : [upgraded]
}
