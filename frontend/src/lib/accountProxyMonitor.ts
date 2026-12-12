import type { AccountRow, ProxyMonitorExit, ProxyMonitorSnapshot } from "../types";
import {
  formatProxyCountry,
  formatProxyEndpoint,
  type ProxyBindingContext,
} from "./accountProxyBinding.ts";

// Keep each exit's color stable across samples, including when it becomes idle.
const exitColors = ["#0ea5e9", "#8b5cf6", "#14b8a6", "#f59e0b", "#ec4899", "#6366f1", "#84cc16", "#06b6d4"];
const errorCodes = new Set(["dial_timeout", "dial_failed", "transport", "rate_limit", "server", "upstream"]);

function displayEndpoint(endpoint: string) {
  const host = endpoint.includes("://") ? formatProxyEndpoint(endpoint).split("://")[1] : endpoint;
  return host && /^(?:[\w.*-]+|\[[a-f\d:.*]+\])(?::\d+)?$/i.test(host) ? host : "—";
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
  return snapshot.exits.map((exit) => {
    const config = account.multi_proxy?.proxies[exit.index];
    const proxy = exit.proxy_id === undefined
      ? ctx.managed.get(config?.proxy_url?.trim() ?? "")
      : ctx.byId.get(exit.proxy_id);
    // A sticky session or an idle socket alone does not indicate recent traffic.
    const active = exit.dispatches_60s > 0 || exit.success_60s > 0 || exit.occupied > 0 ||
      exit.ws_busy > 0 || exit.ws_dialing > 0;
    return {
      ...exit,
      endpoint: displayEndpoint(exit.endpoint),
      last_error: exit.last_error && errorCodes.has(exit.last_error) ? exit.last_error : undefined,
      country: formatProxyCountry(proxy),
      displayId: exit.proxy_id ?? proxy?.id,
      ip: proxy?.test_status === "success" ? proxy.test_ip?.trim() : undefined,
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
    if (row.available) totals.capacity += row.concurrency;
    totals.sticky += row.sticky_sessions;
    totals.errors += row.errors_60s;
  }
  return totals;
}

export function compactProxyRows(rows: MonitorRow[]) {
  if (rows.length <= 4) return rows;
  return [...rows].sort((a, b) => statusPriority[a.status] - statusPriority[b.status]).slice(0, 4);
}

export function proxySuccessBuckets(rows: MonitorRow[]) {
  return Array.from({ length: 12 }, (_, index) => {
    const parts = rows.filter((row) => row.buckets_5s[index] > 0);
    const total = parts.reduce((sum, row) => sum + row.buckets_5s[index], 0);
    return { index, parts, total };
  });
}
