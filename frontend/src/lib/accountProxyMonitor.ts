import type { api } from "../api";
import type { AccountRow, ProxyMonitorExit, ProxyMonitorSnapshot, UpdateAccountSchedulerRequest } from "../types";
import {
  formatProxyEndpoint,
  proxyCountryCode,
  type ProxyBindingContext,
} from "./accountProxyBinding.ts";

// Keep each exit's color stable across samples, including when it becomes idle.
const exitColors = ["#0ea5e9", "#8b5cf6", "#14b8a6", "#f59e0b", "#ec4899", "#6366f1", "#84cc16", "#06b6d4"];
const errorCodes = new Set(["dial_timeout", "dial_failed", "transport", "rate_limit", "server", "upstream", "overloaded"]);

function displayEndpoint(endpoint: string) {
  if (!endpoint) return "—";
  const host = endpoint.includes("://") ? formatProxyEndpoint(endpoint).split("://")[1] : endpoint;
  return host && /^(?:[\w.*-]+|\[[a-f\d:.*]+\])(?::\d+)?$/i.test(host) ? host : "—";
}

function matchesManualEndpoint(url: string | undefined, endpoint: string) {
  if (!url || !endpoint) return false;
  try {
    const config = new URL(url);
    const host = displayEndpoint(endpoint);
    if (!config.host || host === "—") return false;
    // URL normalizes explicit default ports, e.g. :80 on HTTP proxies.
    return new URL(`${config.protocol}//${host}`).host === config.host;
  } catch {
    return false;
  }
}

// A reader belongs to one visible batch and one dialog lifetime. Undefined
// detail keeps the last read, while null invalidates it after a failed read.
export function createProxyMonitorReader(
  source: Pick<typeof api, "getAccount" | "getAccountProxyMonitor">,
  ids: number[],
  detailId?: number,
) {
  let refreshDetail = true;
  return async (signal: AbortSignal, force = false) => {
    const readNow = detailId !== undefined && (force || refreshDetail);
    const [batch, initial] = await Promise.allSettled([
      source.getAccountProxyMonitor(ids, signal, detailId),
      readNow ? source.getAccount(detailId, signal) : undefined,
    ]);
    signal.throwIfAborted();
    if (batch.status === "rejected") throw batch.reason;
    const snapshots = batch.value.accounts;
    if (detailId === undefined) return { snapshots };
    // An external drain can first appear in a monitor-only sample.
    const sampledDrain = !!snapshots[detailId]?.exits?.some(exit => exit.draining);
    if (!readNow && !sampledDrain) return { snapshots };
    try {
      if (initial.status === "rejected") throw initial.reason;
      const detail = readNow ? initial.value : await source.getAccount(detailId, signal);
      signal.throwIfAborted();
      refreshDetail = sampledDrain || !!detail?.egress_runtime?.draining_indexes?.length;
      return { snapshots, detail: detail?.id === detailId ? detail : null };
    } catch {
      signal.throwIfAborted();
      refreshDetail = sampledDrain;
      return { snapshots, detail: null };
    }
  };
}

export type ExitAction = "drain" | "cancel" | "remove";

// Runtime IDs only include managed exits and may be sorted independently of indexes.
function matchesRuntime(ids: number[], indexes: number[], poolIds: (number | undefined)[]) {
  if (!Array.isArray(ids) || !Array.isArray(indexes) || new Set(indexes).size !== indexes.length) return false;
  const remaining = new Set(ids);
  if (remaining.size !== ids.length) return false;
  for (const index of indexes) {
    if (!Number.isSafeInteger(index) || index < 0 || index >= poolIds.length) return false;
    const id = poolIds[index];
    if (id !== undefined && !remaining.delete(id)) return false;
  }
  return remaining.size === 0;
}

// Only a detail response can supply the revision and the ordered configuration.
// A manual URL may also have a pool display ID, which is never a write target.
export function proxyExitControls(detail?: AccountRow, snapshot?: ProxyMonitorSnapshot) {
  if (snapshot?.single) return null;
  const runtime = detail?.egress_runtime;
  const config = detail?.multi_proxy;
  if (!runtime || typeof runtime.revision !== "string" || !runtime.revision.trim() ||
      !config?.enabled || !Array.isArray(config.proxies) || !config.proxies.length ||
      !snapshot?.sampled_at || !Array.isArray(snapshot.exits) || snapshot.exits.length !== config.proxies.length) return null;

  const { proxies } = config;
  const poolIds = proxies.map(proxy => proxy?.proxy_id);
  const { revision, draining_ids, removable_ids, draining_indexes, removable_indexes } = runtime;
  if (!matchesRuntime(draining_ids, draining_indexes, poolIds) ||
      !matchesRuntime(removable_ids, removable_indexes, poolIds)) return null;
  const draining = new Set(draining_indexes);
  if (removable_indexes.some(index => !draining.has(index))) return null;
  const managed = new Set<number>();
  const serving = new Set<number>();
  const seen = new Set<number>();
  for (const exit of snapshot.exits) {
    const { index, proxy_id, concurrency, available } = exit;
    const proxy = proxies[index];
    if (!Number.isSafeInteger(index) || !proxy || seen.has(index) || typeof available !== "boolean" ||
        exit.draining !== draining.has(index) || !Number.isSafeInteger(concurrency) ||
        concurrency <= 0 || concurrency !== proxy.concurrency || proxy_id !== proxy.proxy_id) return null;
    if (proxy_id === undefined) {
      if (!matchesManualEndpoint(proxy.proxy_url, exit.endpoint)) return null;
    } else {
      if (!Number.isSafeInteger(proxy_id) || proxy_id <= 0 || managed.has(proxy_id)) return null;
      managed.add(proxy_id);
    }
    seen.add(index);
    if (available && !exit.draining) serving.add(index);
  }

  function canDrain(index: number) {
    return seen.has(index) && !draining.has(index) && serving.size > (serving.has(index) ? 1 : 0);
  }
  function canRemove(index: number) {
    return serving.size > 0 && draining.has(index) && removable_indexes.includes(index);
  }
  function patch(index: number, action: ExitAction): UpdateAccountSchedulerRequest | null {
    if (action === "remove") {
      if (!canRemove(index)) return null;
      const remaining = proxies.filter((_, position) => position !== index)
        .map(({ proxy_id, proxy_url, concurrency, country_code }) => ({
          ...(proxy_id === undefined ? { proxy_url } : { proxy_id }), concurrency,
          ...(country_code !== undefined && { country_code }),
        }));
      return { expected_revision: revision, multi_proxy: { enabled: true, proxies: remaining } };
    }
    const next = new Set(draining);
    if (action === "drain" && canDrain(index)) next.add(index);
    else if (action === "cancel" && draining.has(index)) next.delete(index);
    else return null;
    if (managed.size === proxies.length) {
      const ids = [...next].map(position => poolIds[position]!).sort((a, b) => a - b);
      return { expected_revision: revision, draining_ids: ids };
    }
    return { expected_revision: revision, draining_indexes: [...next].sort((a, b) => a - b) };
  }
  return { revision, canDrain, canRemove, patch };
}

// Keep failing exits in the compact list even when they are configured last.
const statusPriority = {
  dialError: 0, error: 1, unavailable: 2, connecting: 3,
  full: 4, assigned: 5, healthy: 6, idle: 7,
};

function exitStatus(exit: ProxyMonitorExit, active: boolean): keyof typeof statusPriority {
  if (!exit.available) return "unavailable";
  if (exit.errors_60s > 0 && (!exit.success_60s || !exit.last_success_at ||
    (exit.last_error_at && Date.parse(exit.last_error_at) > Date.parse(exit.last_success_at)))) {
    if (exit.last_error === "dial_timeout" || exit.last_error === "dial_failed") return "dialError";
    return "error";
  }
  if (exit.concurrency > 0 && exit.occupied >= exit.concurrency) return "full";
  if (exit.success_60s > 0) return "healthy";
  if (exit.ws_dialing > 0) return "connecting";
  return active ? "assigned" : "idle";
}

export function proxyMonitorRows(
  account: AccountRow,
  ctx: ProxyBindingContext,
  snapshot: ProxyMonitorSnapshot,
) {
  const entries = snapshot.single ? undefined : account.multi_proxy?.proxies;
  const singleUrl = snapshot.single ? account.proxy_url?.trim() : undefined;
  return (snapshot.exits ?? []).map(({ country_code, ...exit }) => {
    const endpoint = exit.endpoint || (singleUrl ? formatProxyEndpoint(singleUrl) : "");
    const singleMatch = singleUrl && matchesManualEndpoint(singleUrl, endpoint);
    const config = entries?.[exit.index];
    // A sampled index can refer to a different exit after a reorder.
    const matches = config && config.proxy_id === exit.proxy_id &&
      (exit.proxy_id !== undefined || matchesManualEndpoint(config.proxy_url, exit.endpoint));
    // A masked endpoint cannot distinguish two accounts on the same proxy
    // server. In that case only the sample itself identifies its country.
    const ambiguous = matches && !exit.proxy_id && entries?.some(other =>
      other !== config && matchesManualEndpoint(other.proxy_url, exit.endpoint));
    const manualUrl = singleMatch ? singleUrl : matches && !ambiguous && config.proxy_url?.trim();
    const proxy = exit.proxy_id !== undefined
      ? ctx.byId.get(exit.proxy_id)
      : manualUrl ? ctx.managed.get(manualUrl) : undefined;
    const code = singleMatch ? account.proxy_country_code ?? country_code
      : ambiguous || !entries ? country_code : matches ? config.country_code ?? country_code : undefined;
    const ip = proxy?.test_status === "success" ? proxy.test_ip?.trim() : undefined;
    // A sticky session or an idle socket alone does not indicate recent traffic.
    const active = exit.dispatches_60s > 0 || exit.success_60s > 0 || exit.occupied > 0 ||
      exit.ws_busy > 0 || exit.ws_dialing > 0;
    return {
      ...exit,
      endpoint: displayEndpoint(endpoint),
      last_error: exit.last_error && errorCodes.has(exit.last_error) ? exit.last_error : undefined,
      country: proxyCountryCode(code, proxy),
      manual: !snapshot.single && exit.proxy_id === undefined,
      displayId: exit.proxy_id ?? proxy?.id,
      ip: ip && /^[\da-f:.]+$/i.test(ip) ? ip : undefined,
      color: exitColors[exit.index % exitColors.length],
      active,
      status: exitStatus(exit, active),
    };
  }).sort((a, b) => a.index - b.index);
}

export type MonitorRow = ReturnType<typeof proxyMonitorRows>[number];

export function proxyMonitorTotals(rows: MonitorRow[]) {
  const totals = { success: 0, assigned: 0, active: 0, occupied: 0, capacity: 0, sticky: 0, errors: 0 };
  for (const row of rows) {
    totals.success += row.success_60s;
    totals.assigned += row.dispatches_60s;
    if (row.success_60s > 0) totals.active++;
    totals.occupied += row.occupied;
    if (row.available && !row.draining) totals.capacity += row.concurrency;
    totals.sticky += row.sticky_sessions;
    totals.errors += row.errors_60s;
  }
  return totals;
}

// A missing counter on a legacy exit makes that account-wide measurement unknown.
// Occupancy peaks are not additive because exits can peak at different times.
const loadCounters = [
  "sent_1s", "sent_10s", "sent_60s", "accepted_60s", "retries_60s", "overloaded_10s", "overloaded_60s",
  "before_content_overloaded_60s", "committed_overloaded_60s", "retry_overloaded_60s",
  "input_tokens_60s", "output_tokens_60s", "cached_tokens_60s", "usage_samples_60s",
  "ws_sent_60s", "http_sent_60s", "ws_overloaded_60s", "http_overloaded_60s",
  "ws_new_60s", "http_new_60s", "ws_reused_60s", "http_reused_60s", "ws_success_60s", "http_success_60s",
  "ws_handshakes_60s", "ws_handshake_failures_60s", "ws_read_failures_60s",
  "ws_idle_failed_frames_60s", "ws_peer_closes_60s",
  "rate_limited_60s", "transport_errors_60s",
] as const;

export type ProxyLoad = Pick<ProxyMonitorExit, typeof loadCounters[number]>;

export function proxyMonitorLoad(rows: MonitorRow[]): ProxyLoad {
  const load: ProxyLoad = {};
  if (!rows.length) return load;
  for (const key of loadCounters) {
    let total: number | undefined = 0;
    for (const row of rows) {
      const value = row[key];
      if (value == null) {
        total = undefined;
        break;
      }
      total += value;
    }
    if (total !== undefined) load[key] = total;
  }
  return load;
}

export function overloadRate(overloaded: number | undefined, success: number, errors: number) {
  const completed = success + errors;
  return overloaded !== undefined && completed > 0 ? 100 * overloaded / completed : undefined;
}

export function retryShare({ retries_60s, sent_60s }: ProxyLoad) {
  return retries_60s !== undefined && sent_60s !== undefined && sent_60s > 0
    ? 100 * retries_60s / sent_60s : undefined;
}

export function proxyFailoverSummary(rows: MonitorRow[]) {
  if (rows.length < 2) return;
  const exits: MonitorRow[] = [];
  let assigned = 0;
  let success: number | undefined = 0;
  for (const row of rows) {
    if (!row.total_failovers) continue;
    exits.push(row);
    assigned += row.total_failovers;
    if (row.total_failover_success == null) success = undefined;
    else if (success !== undefined) success += row.total_failover_success;
  }
  if (exits.length) return { exits, assigned, success };
}

export function proxyTrendExits(rows: MonitorRow[]) {
  if (rows.length < 2) return [];
  return rows.flatMap(({ index, history }) => history?.length ? [{ id: `E${index + 1}`, history }] : []);
}

export function proxyMinuteTrend(history: ProxyMonitorSnapshot["history"]) {
  return (history ?? []).slice(-15).map(point => ({
    ...point,
    rate: overloadRate(point.overloaded, point.success, point.errors),
    tokens: point.input_tokens + point.output_tokens,
  }));
}

type MinutePoint = ReturnType<typeof proxyMinuteTrend>[number];

// Keep a zero baseline for reported counters and omit rows missing from the entire window.
export function proxyMinuteScale(points: MinutePoint[], key: keyof MinutePoint) {
  if (key === "rate") return 100;
  let max: number | undefined;
  for (const point of points) {
    const value = point[key];
    if (value != null) max = Math.max(max ?? 1, value);
  }
  return max;
}

export function compactProxyRows(rows: MonitorRow[]) {
  if (rows.length <= 4) return rows;
  return [...rows].sort((a, b) => (b.overloaded_60s ?? 0) - (a.overloaded_60s ?? 0) ||
    Number(!!b.draining) - Number(!!a.draining) ||
    statusPriority[a.status] - statusPriority[b.status]).slice(0, 4);
}

export function proxySuccessBuckets(rows: MonitorRow[]) {
  return Array.from({ length: 12 }, (_, index) => {
    const parts = rows.filter((row) => row.buckets_5s[index] > 0);
    const total = parts.reduce((sum, row) => sum + row.buckets_5s[index], 0);
    return { index, parts, total };
  });
}
