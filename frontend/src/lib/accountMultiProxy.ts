import type { AccountImportCounts, AccountMultiProxy, AccountRow } from "../types";
import { proxyIsUsable, type ProxyBindingProxy } from "./accountProxyBinding.ts";
import { resolveCountryCode } from "./proxyCountry.ts";

export type MultiProxySource = Pick<
  AccountRow,
  | "multi_proxy"
  | "proxy_country_code"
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
  countryCode?: string;
}

interface InitialPoolEntry {
  concurrency: string;
  countryCode: string;
  manualBefore: number;
}

export interface MultiProxyDraft {
  enabled: boolean;
  countryCode?: string;
  initialCountryCode?: string;
  values: ReadonlyMap<number, string>;
  countries?: ReadonlyMap<number, string>;
  initial?: ReadonlyMap<number, InitialPoolEntry>;
  manual?: readonly ManualProxyRow[];
  initialManual?: readonly ManualProxyRow[];
  initialEffective?: number;
  initialBaseOverride?: number | null;
  initialProxyUrl?: string | null;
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

  const countryCode = resolveCountryCode(account.proxy_country_code);
  const config = account.multi_proxy;
  const values = new Map<number, string>();
  const countries = new Map<number, string>();
  const initial = new Map<number, InitialPoolEntry>();
  const manual: ManualProxyRow[] = [];
  for (const proxy of config?.proxies ?? []) {
    const concurrency = String(proxy.concurrency);
    const code = resolveCountryCode(proxy.country_code);
    if (proxy.proxy_id !== undefined) {
      values.set(proxy.proxy_id, concurrency);
      countries.set(proxy.proxy_id, code);
      initial.set(proxy.proxy_id, { concurrency, countryCode: code, manualBefore: manual.length });
    } else if (proxy.proxy_url) {
      manual.push({ url: proxy.proxy_url.trim(), concurrency, ...(code && { countryCode: code }) });
    }
  }
  return {
    enabled: config?.enabled ?? false,
    countryCode,
    initialCountryCode: countryCode,
    values,
    countries,
    initial: config?.enabled ? initial : undefined,
    manual,
    initialManual: config?.enabled ? manual : undefined,
    initialEffective: account.base_concurrency_effective,
    initialBaseOverride: account.base_concurrency_override,
    initialProxyUrl: account.proxy_url,
  };
}

export function resetFixedCountryOnChange(draft: MultiProxyDraft | undefined, url: string) {
  if (draft?.initialCountryCode && draft.countryCode === draft.initialCountryCode &&
      url.trim() !== draft.initialProxyUrl?.trim()) {
    return { ...draft, countryCode: "" };
  }
  return draft;
}

export function filledProxyRows(draft: MultiProxyDraft): ManualProxyRow[] {
  // 默认空行和刚添加的空行不影响已有绑定。
  return (draft.manual ?? []).filter((row) => row.url.trim() || row.concurrency !== "1" || row.countryCode);
}

export function pastedProxyRows(text: string, firstConcurrency: string, firstRow?: ManualProxyRow): ManualProxyRow[] {
  const rows: ManualProxyRow[] = [];
  for (const line of text.split(/\r\n?|\n/)) {
    const [address, limit, country] = line.split("\t");
    const url = address.trim();
    if (!url) continue;
    const keepFirst = !rows.length && (!firstRow?.url.trim() || firstRow.url.trim() === url);
    const countryCode = resolveCountryCode(country ?? (keepFirst ? firstRow?.countryCode : undefined));
    rows.push({
      url,
      concurrency: limit?.trim() || (rows.length ? "1" : firstConcurrency),
      ...(countryCode && { countryCode }),
    });
  }
  return rows;
}

export function validProxyConcurrency(input: string): boolean {
  const value = Number(input);
  return /^\d+$/.test(input) && Number.isSafeInteger(value) && value > 0;
}

export function resolveMultiProxy(draft?: MultiProxyDraft, resinEnabled = false, fixedURL?: string): {
  // 关闭时为 0，启用但配置无效时为 null。
  total: number | null;
  fields: { multi_proxy?: AccountMultiProxy; proxy_country_code?: string };
  countryOnly?: boolean;
} {
  if (!draft?.enabled) {
    const code = resolveCountryCode(draft?.countryCode);
    const changedURL = fixedURL !== undefined && fixedURL.trim() !== (draft?.initialProxyUrl ?? "").trim();
    const previous = changedURL ? "" : draft?.initialCountryCode ?? "";
    return {
      total: 0,
      fields: {
        ...(draft?.initial && { multi_proxy: { enabled: false, proxies: [] } }),
        ...(code !== previous && { proxy_country_code: code }),
      },
    };
  }

  let total = 0;
  let changed = draft.initial?.size !== draft.values.size;
  let countryChanged = false;
  const pool = new Map<number, AccountMultiProxy["proxies"][number]>();
  for (const [proxy_id, input] of draft.values) {
    if (!Number.isSafeInteger(proxy_id) || proxy_id < 1 || !validProxyConcurrency(input)) {
      return { total: null, fields: {} };
    }
    const concurrency = Number(input);
    total += concurrency;
    const initial = draft.initial?.get(proxy_id);
    const code = resolveCountryCode(draft.countries?.get(proxy_id));
    if (initial?.concurrency !== String(concurrency)) changed = true;
    if (initial?.countryCode !== code) countryChanged = true;
    pool.set(proxy_id, { proxy_id, concurrency, ...((code || initial?.countryCode) && { country_code: code }) });
  }
  const manualProxies: AccountMultiProxy["proxies"] = [];
  const initialManual = draft.initialManual ?? [];
  const initialCountries = new Map(initialManual.map(row => [row.url, row.countryCode]));
  const manual = filledProxyRows(draft);
  if (manual.length !== initialManual.length) changed = true;
  for (const [index, row] of manual.entries()) {
    const proxy_url = row.url.trim();
    if (!proxy_url || !validProxyConcurrency(row.concurrency)) return { total: null, fields: {} };
    const concurrency = Number(row.concurrency);
    total += concurrency;
    const initial = initialManual[index];
    if (initial?.url !== proxy_url || initial.concurrency !== String(concurrency)) changed = true;
    const code = resolveCountryCode(row.countryCode);
    if ((initial?.countryCode ?? "") !== code) countryChanged = true;
    const includeCountry = code || initialCountries.get(proxy_url);
    manualProxies.push({ proxy_url, concurrency, ...(includeCountry && { country_code: code }) });
  }
  if (!total || !Number.isSafeInteger(total)) return { total: null, fields: {} };
  if (!changed && !countryChanged) return { total, fields: {} };
  if (resinEnabled) return { total: null, fields: {} };

  // 两种出口分开编辑，保存时按原池条目前的手填行数恢复交错顺序。
  const proxies: AccountMultiProxy["proxies"] = [];
  let nextManual = 0;
  for (const [id, entry] of draft.initial ?? []) {
    const proxy = pool.get(id);
    if (!proxy) continue;
    while (nextManual < entry.manualBefore && nextManual < manualProxies.length) {
      proxies.push(manualProxies[nextManual++]);
    }
    proxies.push(proxy);
    pool.delete(id);
  }
  for (const proxy of pool.values()) proxies.push(proxy);
  while (nextManual < manualProxies.length) proxies.push(manualProxies[nextManual++]);
  return {
    total,
    fields: { multi_proxy: { enabled: true, proxies } },
    ...(!changed && { countryOnly: true }),
  };
}

export function effectiveMultiProxyConcurrency(
  draft: MultiProxyDraft,
  resolved: ReturnType<typeof resolveMultiProxy>,
  byId: ReadonlyMap<number, ProxyBindingProxy>,
  resinEnabled: boolean,
): number | null {
  if (!draft.enabled || resinEnabled) return 0;
  if (resolved.total === null) return null;
  if ((!resolved.fields.multi_proxy || resolved.countryOnly) && draft.initialEffective !== undefined) {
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
  const { fields, total } = resolveMultiProxy(draft, resinEnabled, proxyUrl);
  if (total === null) return null;
  // 即使多代理未变化而省略 multi_proxy，也不能写回隐藏的手动设置。
  if (draft?.enabled) return fields;
  // 精简列表可能缺少手动设置。单改国家时也省略未修改的地址和并发。
  const url = proxyUrl.trim();
  const countryChanged = fields.proxy_country_code !== undefined;
  const skipBase = draft && (countryChanged || draft.initialBaseOverride === undefined)
    && base === (draft.initialBaseOverride ?? null);
  const skipUrl = draft && (countryChanged || draft.initialProxyUrl === undefined)
    && url === (draft.initialProxyUrl ?? "").trim();
  return {
    ...fields,
    ...(!skipBase && { base_concurrency_override: base }),
    ...(!skipUrl && { proxy_url: url || null }),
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
