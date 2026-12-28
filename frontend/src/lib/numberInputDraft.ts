export interface DraftNumberOptions {
  integer?: boolean;
  min?: number;
  max?: number;
  emptyValue?: number;
}

export interface DraftNumberUpdate {
  draft: string;
  value: number;
  changed: boolean;
}

function normalizeDraftNumber(
  value: number,
  options: DraftNumberOptions,
): number {
  let normalized = value;
  if (typeof options.min === "number") {
    normalized = Math.max(options.min, normalized);
  }
  if (typeof options.max === "number") {
    normalized = Math.min(options.max, normalized);
  }
  return normalized;
}

export function parseDraftNumber(
  raw: string,
  options: DraftNumberOptions = {},
): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed)) return null;
  if (options.integer && !Number.isInteger(parsed)) return null;
  return normalizeDraftNumber(parsed, options);
}

export function updateDraftNumber(
  raw: string,
  currentValue: number,
  options: DraftNumberOptions = {},
): DraftNumberUpdate {
  const parsed = parseDraftNumber(raw, options);
  return {
    draft: raw,
    value: parsed ?? currentValue,
    changed: parsed !== null && parsed !== currentValue,
  };
}

// 不夹取、不取整：只有原样合法的输入才返回数值。用于误填代价高的字段，
// 避免把 0 或 1.5 悄悄改写成另一个会立即生效的值。
export function parseExactDraftNumber(
  raw: string,
  options: DraftNumberOptions = {},
): number | null {
  const parsed = parseDraftNumber(raw, options);
  return parsed !== null && parsed === Number(raw.trim()) ? parsed : null;
}

export function commitDraftNumber(
  raw: string,
  currentValue: number,
  options: DraftNumberOptions = {},
): number {
  if (!raw.trim()) {
    return options.emptyValue ?? currentValue;
  }
  return parseDraftNumber(raw, options) ?? currentValue;
}
