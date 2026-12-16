import type { AdvancedConfigPatch } from '../types'

export type KeywordGroup = { id: string; all: string[] }
export type KeywordDraft = { mode: string; phrases: string[]; groups: KeywordGroup[] }
export type KeywordHit = { matched: boolean; mode: string; source?: string; phrase_index?: number; group_id?: string }
export type KeywordStats = { checks: number; shadow_hits: number; blocks: number }

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : []
}

export function keywordDraft(value: unknown): KeywordDraft {
  const raw = value as Partial<KeywordDraft> | undefined
  return {
    mode: raw?.mode || 'off',
    phrases: strings(raw?.phrases),
    groups: Array.isArray(raw?.groups) ? raw.groups.map(group => ({ ...group, id: group?.id ?? '', all: strings(group?.all) })) : [],
  }
}

export function keywordPatch<K extends keyof KeywordDraft>(key: K, value: KeywordDraft[K]): AdvancedConfigPatch {
  return { path: ['keyword_preblock', key], value }
}

// Keep trailing blank lines while typing. Only the server normalizes saved rules.
export function keywordLines(value: string) {
  return value === '' ? [] : value.split(/\r?\n/)
}

function distinct(lines: string[]) {
  // Mirror normalizeForScan's single-rune lowercase and whitespace folding for display only.
  const normalized = lines.map(line => {
    const lower = Array.from(line.replace(/```/g, ' '), ch => ch === 'İ' ? 'i' : ch.toLowerCase()).join('')
    return lower.replace(/[\p{Cc}\p{White_Space}]+/gu, ' ').replace(/^ | $/g, '')
  })
  return new Set(normalized.filter(Boolean)).size
}

export function keywordCounts(draft: KeywordDraft) {
  return {
    phrases: distinct(draft.phrases), groups: draft.groups.length,
    members: draft.groups.reduce((sum, group) => sum + distinct(group.all), 0),
  }
}

export function keywordTestPayload({ mode, phrases, groups }: KeywordDraft, text: string) {
  return { keyword_preblock: { mode, phrases, groups: groups.map(({ id, all }) => ({ id, all })) }, text }
}

export function keywordOutcome(hit: KeywordHit) {
  return !hit.matched ? 'miss' : hit.mode === 'block' ? 'block' : 'shadow'
}
