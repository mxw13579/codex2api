import type { AccountImportCounts, AccountMultiProxy, AccountRow } from "../types";
import { proxyIsUsable, type ProxyBindingProxy } from "./accountProxyBinding.ts";

export type MultiProxySource = Pick<
  AccountRow,
  | "multi_proxy"
  | "base_concurrency_override"
  | "base_concurrency_effective"
  | "openai_responses_api"
  | "grok_api"
  | "claude_api"
  | "antigravity_api"
  | "kiro_api"
  | "opencode_api"
  | "agent_identity"
> & { proxy_url?: string | null };

interface ManualProxyRow {
  url: string;
  concurrency: string;
}

export interface MultiProxyDraft {
  enabled: boolean;
  values: ReadonlyMap<number, string>;
  initial?: ReadonlyMap<number, string>;
  manual?: readonly ManualProxyRow[];
  initialManual?: readonly ManualProxyRow[];
  initialEffective?: number;
  missingBaseOverride?: boolean;
  missingProxyUrl?: boolean;
}

export function newMultiProxyDraft(): MultiProxyDraft {
  return { enabled: false, values: new Map() };
}

export function accountMultiProxyDraft(
  account: MultiProxySource,
): MultiProxyDraft | undefined {
  if (
    account.openai_responses_api ||
    account.grok_api ||
    account.claude_api ||
    account.antigravity_api ||
    account.kiro_api ||
    account.opencode_api ||
    account.agent_identity
  ) {
    return undefined;
  }

  const config = account.multi_proxy;
  const values = new Map<number, string>();
  const manual: ManualProxyRow[] = [];
  for (const proxy of config?.proxies ?? []) {
    const concurrency = String(proxy.concurrency);
    if (proxy.proxy_id !== undefined) values.set(proxy.proxy_id, concurrency);
    else if (proxy.proxy_url) manual.push({ url: proxy.proxy_url.trim(), concurrency });
  }
  return {
    enabled: config?.enabled ?? false,
    values,
    initial: config?.enabled ? values : undefined,
    manual,
    initialManual: config?.enabled ? manual : undefined,
    initialEffective: account.base_concurrency_effective,
    missingBaseOverride: account.base_concurrency_override === undefined,
    missingProxyUrl: account.proxy_url === undefined,
  };
}

export function filledProxyRows(draft: MultiProxyDraft): ManualProxyRow[] {
  // 默认空行和刚添加的空行不影响已有绑定。
  return (draft.manual ?? []).filter((row) => row.url.trim() || row.concurrency !== "1");
}

export function pastedProxyRows(text: string, firstConcurrency: string): ManualProxyRow[] {
  const rows: ManualProxyRow[] = [];
  for (const line of text.split(/\r\n?|\n/)) {
    const [address, limit] = line.split("\t");
    const url = address.trim();
    if (!url) continue;
    rows.push({ url, concurrency: limit?.trim() || (rows.length ? "1" : firstConcurrency) });
  }
  return rows;
}

export function validProxyConcurrency(input: string): boolean {
  const value = Number(input);
  return /^\d+$/.test(input) && Number.isSafeInteger(value) && value > 0;
}

export function resolveMultiProxy(draft?: MultiProxyDraft, resinEnabled = false): {
  // 关闭时为 0，启用但配置无效时为 null。
  total: number | null;
  fields: { multi_proxy?: AccountMultiProxy };
} {
  if (!draft?.enabled) {
    return {
      total: 0,
      fields: draft?.initial ? { multi_proxy: { enabled: false, proxies: [] } } : {},
    };
  }

  let total = 0;
  let changed = draft.initial?.size !== draft.values.size;
  const proxies: AccountMultiProxy["proxies"] = [];
  for (const [proxy_id, input] of draft.values) {
    if (!Number.isSafeInteger(proxy_id) || proxy_id < 1 || !validProxyConcurrency(input)) {
      return { total: null, fields: {} };
    }
    const concurrency = Number(input);
    total += concurrency;
    if (draft.initial?.get(proxy_id) !== String(concurrency)) changed = true;
    proxies.push({ proxy_id, concurrency });
  }
  const initialManual = draft.initialManual ?? [];
  const manual = filledProxyRows(draft);
  if (manual.length !== initialManual.length) changed = true;
  for (const [index, row] of manual.entries()) {
    const proxy_url = row.url.trim();
    if (!proxy_url || !validProxyConcurrency(row.concurrency)) return { total: null, fields: {} };
    const concurrency = Number(row.concurrency);
    total += concurrency;
    const initial = initialManual[index];
    if (initial?.url !== proxy_url || initial.concurrency !== String(concurrency)) changed = true;
    proxies.push({ proxy_url, concurrency });
  }
  if (!total || !Number.isSafeInteger(total)) return { total: null, fields: {} };
  if (resinEnabled && changed) return { total: null, fields: {} };
  return { total, fields: changed ? { multi_proxy: { enabled: true, proxies } } : {} };
}

export function effectiveMultiProxyConcurrency(
  draft: MultiProxyDraft,
  resolved: ReturnType<typeof resolveMultiProxy>,
  byId: ReadonlyMap<number, ProxyBindingProxy>,
  resinEnabled: boolean,
): number | null {
  if (!draft.enabled || resinEnabled) return 0;
  if (resolved.total === null) return null;
  if (!resolved.fields.multi_proxy && draft.initialEffective !== undefined) {
    return draft.initialEffective;
  }
  let effective = resolved.total;
  for (const [id, input] of draft.values) {
    const proxy = byId.get(id);
    if (!proxy || !proxyIsUsable(proxy)) effective -= Number(input);
  }
  return effective;
}

// 原来启用多代理时，详情里的生效值是代理总和，无法据此推断关闭后的分组/全局值。
export function inheritedBaseConcurrency(draft: MultiProxyDraft | undefined, effective: number) {
  return draft?.initial ? null : effective;
}

export function schedulerConcurrencyFields(
  draft: MultiProxyDraft | undefined,
  base: number | null,
  proxyUrl: string,
  resinEnabled = false,
) {
  const { fields, total } = resolveMultiProxy(draft, resinEnabled);
  if (total === null) return null;
  // 即使多代理未变化而省略 multi_proxy，也不能写回隐藏的手动设置。
  if (draft?.enabled) return fields;
  // lite 未下发的手动值不能在关闭多代理时被空表单清除。
  const url = proxyUrl.trim();
  return {
    ...fields,
    ...(draft?.missingBaseOverride && base === null ? {} : { base_concurrency_override: base }),
    ...(draft?.missingProxyUrl && !url ? {} : { proxy_url: url || null }),
  };
}

export function accountAddFeedback(multiProxy: boolean, counts?: AccountImportCounts) {
  if (!multiProxy) return { key: "accounts.addSuccess", type: "success" } as const;
  const { success = 0, updated = 0, duplicate = 0, failed = 0 } = counts ?? {};
  if (updated || duplicate) {
    return {
      key: "accounts.multiProxyRetained",
      type: failed ? "warning" : "info",
      values: { success, updated, duplicate, failed },
    } as const;
  }
  if (failed) {
    return success
      ? { key: "accounts.importCompleted", type: "warning" } as const
      : { key: "accounts.importFailed", type: "error" } as const;
  }
  return success
    ? { key: "accounts.addSuccess", type: "success" } as const
    : { key: "accounts.multiProxyNewOnly", type: "info" } as const;
}
