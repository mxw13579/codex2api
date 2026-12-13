import { useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity, AlertTriangle, Ban, CircleCheck, CircleDashed, Gauge, Pause,
  Hourglass, Pencil, PhoneOff, Play, Radio, RefreshCw, Send, Trash2, Undo2,
} from "lucide-react";
import type { AccountRow, ProxyMonitorSnapshot } from "../types";
import type { useProxyMonitor } from "../hooks/useProxyMonitor";
import { proxyExitInfo, type ProxyBindingContext } from "../lib/accountProxyBinding";
import { countryName } from "../lib/proxyCountry.ts";
import ProxyCountryFlag from "./ProxyCountryFlag";
import {
  compactProxyRows, overloadRate, proxyFailoverSummary, proxyMinuteScale, proxyMinuteTrend, proxyMonitorLoad,
  proxyMonitorRows, proxyMonitorTotals, proxySuccessBuckets, proxyTrendExits, retryShare, type MonitorRow, type ProxyLoad,
} from "../lib/accountProxyMonitor";
import { cn } from "../lib/utils";
import { formatBeijingTime } from "../utils/time";
import { Button } from "./ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "./ui/dialog";
import { Select } from "./ui/select";

interface MonitorProps {
  account: AccountRow;
  ctx: ProxyBindingContext;
  snapshot?: ProxyMonitorSnapshot;
  onEdit: () => void;
}

type Monitor = ReturnType<typeof useProxyMonitor>;
type ExitActions = Pick<Monitor, "controls" | "disabled" | "apply">;

interface MonitorDialogProps extends MonitorProps {
  monitor: Monitor;
}

const danger = "text-rose-700 dark:text-rose-300";
const warning = "text-amber-700 dark:text-amber-300";
const statusStyle = {
  unavailable: { icon: Ban, tone: danger },
  dialError: { icon: PhoneOff, tone: danger },
  error: { icon: AlertTriangle, tone: danger },
  connecting: { icon: Radio, tone: "text-sky-700 dark:text-sky-300" },
  full: { icon: Gauge, tone: warning },
  healthy: { icon: CircleCheck, tone: "text-emerald-700 dark:text-emerald-300" },
  assigned: { icon: Send, tone: "text-violet-700 dark:text-violet-300" },
  idle: { icon: CircleDashed, tone: "text-muted-foreground" },
};

function ExitCountry({ code, compact = false }: { code: string; compact?: boolean }) {
  const { t, i18n } = useTranslation();
  const name = code ? countryName(code, i18n.language) : t("accounts.multiProxyUnknownCountry");
  return (
    <span className="inline-flex shrink-0 items-center gap-1 font-medium" title={name}>
      <ProxyCountryFlag code={code} className={compact ? (code ? "w-3.5" : "size-3") : undefined} />
      {!compact && name}
    </span>
  );
}

function ExitMark({ row, compact = false }: { row: MonitorRow; compact?: boolean }) {
  return (
    <span className="inline-flex min-w-0 items-center gap-1 font-mono">
      <span className="size-2 shrink-0 rounded-sm" style={{ backgroundColor: row.color }} />
      {compact && <ExitCountry code={row.country} compact />}
      <span className="truncate">{compact && row.displayId !== undefined ? `#${row.displayId}` : `E${row.index + 1}`}</span>
    </span>
  );
}

export function ProxyMonitorCell({ account, ctx, snapshot, onOpen, onEdit }: MonitorProps & { onOpen: () => void }) {
  const { t, i18n } = useTranslation();
  const rows = snapshot ? proxyMonitorRows(account, ctx, snapshot) : [];
  const visible = compactProxyRows(rows);
  const totals = proxyMonitorTotals(rows);
  const peak = Math.max(1, ...rows.map((row) => row.success_60s));
  const count = snapshot ? rows.length : account.multi_proxy?.proxies?.length ?? 0;
  const summary = t("accounts.proxyMonitor.activeCount", { active: snapshot ? totals.active : "—", total: count });
  const overloaded = rows.some(row => (row.overloaded_60s ?? 0) > 0);
  const descriptions = rows.map((row) => [
    `E${row.index + 1}`,
    row.manual && t("accounts.proxyMonitor.manual"),
    row.displayId !== undefined && `#${row.displayId}`,
    row.country ? countryName(row.country, i18n.language) : t("accounts.multiProxyUnknownCountry"),
    row.endpoint,
    row.draining && t("accounts.proxyMonitor.draining"),
    t(`accounts.proxyMonitor.status.${row.status}`),
    row.overloaded_60s !== undefined && `${t("accounts.proxyMonitor.overload")} ${row.overloaded_60s} · ${percent(overloadRate(row.overloaded_60s, row.success_60s, row.errors_60s))}`,
    t("accounts.proxyMonitor.traffic", { assigned: row.dispatches_60s, success: row.success_60s }),
  ].filter(Boolean).join(" · "));
  const title = [t("accounts.proxyMonitor.title"), summary, ...descriptions].join("\n");

  return (
    <span className={cn("relative inline-flex w-40 max-w-full rounded-lg border bg-card text-card-foreground", overloaded && "border-rose-500/50")}>
      <Button
        type="button" variant="ghost" title={title} aria-label={title} aria-haspopup="dialog"
        className="grid h-auto w-full min-w-0 grid-cols-1 gap-1 px-1.5 py-1.5 text-left text-[10px] leading-3 tabular-nums"
        onClick={(event) => { event.stopPropagation(); onOpen(); }}
      >
        <span className="flex items-center justify-between gap-1 pr-5 text-muted-foreground" title={summary}>
          <span className="inline-flex items-center gap-1"><Activity className="size-3" />{snapshot ? totals.active : "—"}/{count}</span>
          <span className="truncate"><strong className="text-foreground">{snapshot ? totals.success : "—"}</strong> RPM</span>
        </span>
        {visible.map((row) => {
          const { icon: Icon, tone } = statusStyle[row.status];
          const hasOverload = (row.overloaded_60s ?? 0) > 0;
          return (
            <span key={row.index} className={cn("grid grid-cols-[42%_1fr_auto] items-center gap-1", hasOverload && "rounded bg-rose-500/10")}>
              <ExitMark row={row} compact />
              <span className="h-1.5 min-w-0 flex-1 overflow-hidden rounded-full bg-muted">
                <span className="block h-full rounded-full" style={{
                  width: `${row.success_60s / peak * 100}%`, minWidth: row.success_60s ? 3 : 0, backgroundColor: row.color,
                }} />
              </span>
              <span className={cn("inline-flex min-w-0 items-center gap-1", hasOverload ? danger : row.draining ? warning : tone)}>
                {row.draining && <Hourglass className="size-3" />}
                {hasOverload ? (
                  <strong className="truncate">{t("accounts.proxyMonitor.overload")} {row.overloaded_60s}</strong>
                ) : (
                  <>
                    {!row.draining && <Icon className="size-3" />}
                    <span className="truncate">{row.success_60s || t(row.draining ? "accounts.proxyMonitor.draining" : `accounts.proxyMonitor.status.${row.status}`)}</span>
                  </>
                )}
              </span>
            </span>
          );
        })}
        {rows.length > visible.length && <span className="text-right text-muted-foreground">+{rows.length - visible.length}</span>}
        {!rows.length && (
          <span className="flex min-w-0 items-center gap-1 text-muted-foreground">
            {!snapshot && account.multi_proxy?.proxies?.slice(0, 4).map((entry, index) => (
              <ExitCountry key={index} code={proxyExitInfo(entry, ctx).countryCode} compact />
            ))}
            <span className="truncate">{t(snapshot ? "accounts.proxyMonitor.empty" : "accounts.proxyMonitor.pending")}</span>
          </span>
        )}
      </Button>
      <Button
        type="button" size="icon-xs" variant="ghost" className="absolute top-0 right-0 text-muted-foreground"
        title={t("accounts.proxyMonitor.edit")} aria-label={t("accounts.proxyMonitor.edit")}
        onClick={(event) => { event.stopPropagation(); onEdit(); }}
      >
        <Pencil />
      </Button>
    </span>
  );
}

const compactNumber = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });

function percent(rate: number | undefined) {
  if (rate === undefined) return "—";
  if (rate > 0 && rate < 0.1) return "<0.1%";
  return `${Number(rate.toFixed(1))}%`;
}

function counts(...values: (number | undefined)[]) {
  return values.map(value => value ?? "—").join(" / ");
}

const wsCounters = [
  { key: "ws_handshakes", label: "wsHandshakes", color: "bg-emerald-500" },
  { key: "ws_handshake_failures", label: "wsHandshakeFailures", color: "bg-rose-500" },
  { key: "ws_read_failures", label: "wsReadFailures", color: "bg-red-500" },
  { key: "ws_idle_failed_frames", label: "wsIdleFailedFrames", color: "bg-orange-500" },
  { key: "ws_peer_closes", label: "wsPeerCloses", color: "bg-slate-500" },
] as const;

function LoadMetrics({ load, success, errors }: { load: ProxyLoad; success: number; errors: number }) {
  const { t } = useTranslation();
  if (!Object.keys(load).length) return null;
  const rate = overloadRate(load.overloaded_60s, success, errors);
  const tokens = load.input_tokens_60s !== undefined && load.output_tokens_60s !== undefined
    ? compactNumber.format(load.input_tokens_60s + load.output_tokens_60s) : "—";
  const summary = [
    [t("accounts.proxyMonitor.overloadWindow"), counts(load.overloaded_10s, load.overloaded_60s), !!load.overloaded_60s],
    [t("accounts.proxyMonitor.rateWindow"), percent(rate), !!rate],
    [t("accounts.proxyMonitor.sentWindow"), counts(load.sent_1s, load.sent_10s, load.sent_60s)],
    ["TPM", tokens],
  ] as const;
  const protocols = [
    ["sent", load.ws_sent_60s, load.http_sent_60s],
    ["successful", load.ws_success_60s, load.http_success_60s],
    ["overload", load.ws_overloaded_60s, load.http_overloaded_60s],
    ["new", load.ws_new_60s, load.http_new_60s],
    ["reused", load.ws_reused_60s, load.http_reused_60s],
  ] as const;
  return (
    <div className="min-w-0 space-y-1 text-[11px] text-muted-foreground [overflow-wrap:anywhere]">
      <div className="grid grid-cols-2 gap-x-2 gap-y-1 sm:grid-cols-4">
        {summary.map(([label, value, highlight]) => (
          <span key={label}>
            {label}
            <b className={cn("block text-sm text-foreground", highlight && danger)}>{value}</b>
          </span>
        ))}
      </div>
      <details>
        <summary className="cursor-pointer py-1 font-medium hover:text-foreground">{t("accounts.proxyMonitor.breakdown")}</summary>
        <div className="space-y-2 rounded-lg bg-muted/40 p-2">
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            <span>{t("accounts.proxyMonitor.accepted")} <b className="text-foreground">{load.accepted_60s ?? "—"}</b></span>
            <span>{t("accounts.proxyMonitor.retries")} <b className="text-foreground">{load.retries_60s ?? "—"}</b></span>
            <span>{t("accounts.proxyMonitor.retryShare")} <b className="text-foreground">{percent(retryShare(load))}</b></span>
            <span>429 <b className={cn(!!load.rate_limited_60s && warning)}>{load.rate_limited_60s ?? "—"}</b></span>
            <span>{t("accounts.proxyMonitor.reason.transport")} <b className={cn(!!load.transport_errors_60s && danger)}>{load.transport_errors_60s ?? "—"}</b></span>
          </div>
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            <span>{t("accounts.proxyMonitor.beforeContentOverload")} <b className="text-foreground">{load.before_content_overloaded_60s ?? "—"}</b></span>
            <span>{t("accounts.proxyMonitor.committedOverload")} <b className="text-foreground">{load.committed_overloaded_60s ?? "—"}</b></span>
            <span>{t("accounts.proxyMonitor.retryOverload")} <b className="text-foreground">{load.retry_overloaded_60s ?? "—"}</b></span>
          </div>
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            <span>{t("accounts.proxyMonitor.tokens")} <b className="text-foreground">{counts(load.input_tokens_60s, load.output_tokens_60s)}</b></span>
            <span>{t("accounts.proxyMonitor.cached")} <b className="text-foreground">{load.cached_tokens_60s ?? "—"}</b></span>
            <span>{t("accounts.proxyMonitor.samples")} <b className="text-foreground">{load.usage_samples_60s ?? "—"}</b></span>
          </div>
          {wsCounters.some(({ key }) => load[`${key}_60s`] != null) && (
            <div className="space-y-1 border-t pt-1.5">
              <dl className="grid grid-cols-2 gap-x-2 gap-y-1 sm:grid-cols-5">
                {wsCounters.map(({ key, label }) => {
                  const value = load[`${key}_60s`];
                  const failed = key === "ws_handshake_failures" || key === "ws_read_failures";
                  return (
                    <div key={key}>
                      <dt>{key === "ws_idle_failed_frames" && "↳ "}{t(`accounts.proxyMonitor.${label}`)}</dt>
                      <dd className={cn("font-semibold text-foreground", failed && !!value && danger)}>{value ?? "—"}</dd>
                    </div>
                  );
                })}
              </dl>
              <p>{t("accounts.proxyMonitor.wsIdleFailedNote")}</p>
            </div>
          )}
          <table className="w-full table-fixed text-right [overflow-wrap:anywhere]">
            <thead><tr><th /><th scope="col">WS</th><th scope="col">HTTP</th></tr></thead>
            <tbody>{protocols.map(([key, ws, http]) => (
              <tr key={key} className="border-t text-foreground">
                <th scope="row" className="py-0.5 text-left font-medium text-muted-foreground">{t(`accounts.proxyMonitor.${key}`)}</th>
                <td className={cn(key === "overload" && !!ws && danger)}>{ws ?? "—"}</td>
                <td className={cn(key === "overload" && !!http && danger)}>{http ?? "—"}</td>
              </tr>
            ))}</tbody>
          </table>
          <p>{t("accounts.proxyMonitor.method")}</p>
        </div>
      </details>
    </div>
  );
}

function trendValue(value: number | undefined) {
  if (value == null) return "—";
  return value >= 100_000 ? compactNumber.format(value) : value;
}

function MinuteTrend({ rows, history }: { rows: MonitorRow[]; history: ProxyMonitorSnapshot["history"] }) {
  const { t } = useTranslation();
  const [selected, setSelected] = useState<number>();
  const [exitId, setExitId] = useState("account");
  const exits = proxyTrendExits(rows);
  const activeExit = exits.find(exit => exit.id === exitId);
  const points = proxyMinuteTrend(activeExit?.history ?? history);
  const latest = points[points.length - 1];
  if (!latest) return null;
  const current = points.find(point => point.minute === selected) ?? latest;
  const selectMinute = (minute: number) => setSelected(minute === latest.minute ? undefined : minute);
  const time = (minute: number) => formatBeijingTime(new Date(minute * 1000).toISOString()).slice(11, 16);
  const metrics = [
    { key: "overloaded", label: "overload", color: "bg-rose-500" },
    { key: "rate", label: "rate", color: "bg-orange-500" },
    { key: "sent", label: "sent", color: "bg-sky-500" },
    { key: "retries", label: "retries", color: "bg-amber-500" },
    { key: "retry_overloaded", label: "retryOverloadTrend", color: "bg-rose-500" },
    { key: "ws_reused", label: "wsReused", color: "bg-blue-500" },
    ...wsCounters,
    { key: "tokens", label: "TPM", color: "bg-teal-500" },
    { key: "cached_tokens", label: "cached", color: "bg-cyan-500" },
    { key: "peak_occupied", label: "peak", color: "bg-violet-500" },
  ] as const;
  const series = metrics.flatMap(({ key, label, color }) => {
    const max = proxyMinuteScale(points, key);
    if (max === undefined) return [];
    return [{ key, label: label === "TPM" ? label : t(`accounts.proxyMonitor.${label}`), color, max }];
  });
  const details = (point: typeof current) => [
    `WS / HTTP ${counts(point.ws_sent, point.http_sent)}`,
    `${t("accounts.proxyMonitor.results")} ${counts(point.success, point.errors)}`,
    `${t("accounts.proxyMonitor.tokens")} ${counts(point.input_tokens, point.output_tokens)}`,
  ];
  const minuteLabel = (point: typeof current) => [
    time(point.minute),
    ...series.map(({ key, label }) => `${label} ${key === "rate" ? percent(point.rate) : point[key] ?? "—"}`),
    ...details(point),
  ].join(" · ");
  return (
    <figure className="min-w-0 space-y-2 rounded-xl border bg-muted/20 px-2 py-2 [overflow-wrap:anywhere] sm:px-3">
      <figcaption className="flex flex-wrap items-center justify-between gap-1">
        <div className="flex flex-wrap items-center gap-2 font-medium">
          {t("accounts.proxyMonitor.trend")}
          {exits.length > 0 && (
            <Select compact className="w-36 max-w-full" triggerClassName="text-xs"
              aria-label={t("accounts.proxyMonitor.trendScope")} value={activeExit?.id ?? "account"}
              onValueChange={setExitId}
              options={[
                { value: "account", label: t("accounts.proxyMonitor.accountTotal") },
                ...exits.map(({ id }) => ({ value: id, label: id })),
              ]}
            />
          )}
        </div>
        <span className="text-[11px] text-muted-foreground">{t("accounts.proxyMonitor.partial")}</span>
      </figcaption>
      <div className="grid grid-cols-[fit-content(40%)_minmax(0,1fr)_3rem] gap-x-1.5 gap-y-0.5 text-[10px] text-muted-foreground sm:gap-x-3"
        style={{ gridTemplateRows: `repeat(${series.length}, minmax(1.75rem, auto))` }}>
        <div className="row-span-full grid grid-rows-subgrid text-right">
          {series.map(({ key, label, max }) => (
            <span key={key} className="flex flex-col justify-center leading-tight">
              <b className="text-[11px] font-medium text-foreground">{key === "ws_idle_failed_frames" && "↳ "}{label}</b>
              <span>0–{key === "rate" ? "100%" : compactNumber.format(max)}</span>
            </span>
          ))}
        </div>
        <div className="row-span-full grid min-w-0 touch-pan-y grid-rows-subgrid"
          style={{ gridTemplateColumns: `repeat(${points.length}, minmax(0, 1fr))` }}
          onPointerMove={event => {
            if (event.pointerType !== "touch") return;
            const { left, width } = event.currentTarget.getBoundingClientRect();
            const index = Math.floor((event.clientX - left) / width * points.length);
            if (points[index]) selectMinute(points[index].minute);
          }}>
          {points.map(point => (
            <button key={point.minute} type="button" aria-pressed={point === current}
              aria-label={minuteLabel(point)}
              className={cn(
                "row-span-full grid min-w-0 cursor-pointer grid-rows-subgrid rounded-sm outline-offset-1 hover:bg-muted focus-visible:outline-2",
                point === current && "bg-primary/10 ring-1 ring-primary/40",
              )}
              onMouseEnter={() => selectMinute(point.minute)} onFocus={() => selectMinute(point.minute)}
              onClick={() => selectMinute(point.minute)}>
              {series.map(({ key, color, max }) => {
                const value = point[key];
                return (
                  <span key={key} className="flex min-w-0 items-end justify-center border-b border-border">
                    {value == null ? <span className="mb-1 h-px w-2/3 max-w-2 bg-muted-foreground" /> : (
                      <span className={cn("w-2/3 max-w-7 rounded-t-sm", color)} style={{
                        height: `${100 * value / max}%`, minHeight: value ? 2 : 0,
                      }} />
                    )}
                  </span>
                );
              })}
            </button>
          ))}
        </div>
        <div className="row-span-full grid grid-rows-subgrid text-right text-[11px] font-medium text-foreground">
          {series.map(({ key }) => {
            const value = current[key];
            const highlight = key === "overloaded" || key === "ws_handshake_failures" || key === "ws_read_failures";
            return (
              <span key={key} className={cn("self-center", highlight && !!value && danger)} title={key === "rate" ? percent(value) : counts(value)}>
                {key === "rate" ? percent(value) : trendValue(value)}
              </span>
            );
          })}
        </div>
        <div className="col-start-2 flex justify-between">
          <span>{time(points[0].minute)}</span>
          {points.length > 4 && <span className="hidden sm:inline">{time(points[Math.floor(points.length / 2)].minute)}</span>}
          {points.length > 1 && <span>{time(latest.minute)}</span>}
        </div>
        <strong className="text-right text-foreground">{time(current.minute)}</strong>
      </div>
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-[11px]">
        {details(current).map(text => <span key={text}>{text}</span>)}
        {current.cached_tokens != null && <span>{t("accounts.proxyMonitor.cached")} {current.cached_tokens}</span>}
      </div>
      {series.some(({ key }) => key === "ws_idle_failed_frames") && (
        <p className="text-[11px] text-muted-foreground">{t("accounts.proxyMonitor.wsIdleFailedNote")}</p>
      )}
    </figure>
  );
}

function Overview({ rows, history }: { rows: MonitorRow[]; history: ProxyMonitorSnapshot["history"] }) {
  const { t } = useTranslation();
  const totals = proxyMonitorTotals(rows);
  const load = proxyMonitorLoad(rows);
  const failovers = proxyFailoverSummary(rows);
  const successChart = <SuccessChart rows={rows} traffic={t("accounts.proxyMonitor.traffic", {
    assigned: totals.assigned, success: totals.success,
  })} />;
  const metrics = [
    [t("accounts.proxyMonitor.rpm"), totals.success],
    [t("accounts.proxyMonitor.active"), `${totals.active} / ${rows.length}`],
    [t("accounts.proxyMonitor.sticky"), totals.sticky],
    [t("accounts.proxyMonitor.inUse"), totals.occupied],
    [t("accounts.proxyMonitor.capacity"), totals.capacity],
    [t("accounts.proxyMonitor.errors"), totals.errors, totals.errors > 0 && danger],
  ] as const;
  return (
    <>
      <div className="overflow-hidden rounded-xl border bg-card">
        <dl className="grid grid-cols-3 gap-px bg-border sm:grid-cols-6">
          {metrics.map(([label, value, tone]) => (
            <div key={label} className="flex flex-col justify-between bg-card px-2 py-1.5 sm:px-3">
              <dt className="text-[11px] text-muted-foreground">{label}</dt>
              <dd className={cn("text-base font-semibold tracking-tight", tone)}>{value}</dd>
            </div>
          ))}
        </dl>
        {!!Object.keys(load).length && <div className="border-t px-2 pt-2 pb-1 sm:px-3">
          <LoadMetrics load={load} success={totals.success} errors={totals.errors} />
        </div>}
        {failovers && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t px-2 py-1.5 text-[11px] sm:px-3">
            <span className="text-muted-foreground">{t("accounts.proxyMonitor.failoverExits")}</span>
            {failovers.exits.map(row => (
              <span key={row.index} className="inline-flex items-center gap-1.5">
                <ExitMark row={row} /> <b>{counts(row.total_failover_success, row.total_failovers)}</b>
              </span>
            ))}
            {failovers.exits.length > 1 && (
              <span>{t("accounts.proxyMonitor.failoverTotal")} <b>{counts(failovers.success, failovers.assigned)}</b></span>
            )}
          </div>
        )}
      </div>
      {history?.length ? (
        <>
          <MinuteTrend rows={rows} history={history} />
          <details>
            <summary className="cursor-pointer py-1 text-muted-foreground hover:text-foreground">{t("accounts.proxyMonitor.chart")}</summary>
            {successChart}
          </details>
        </>
      ) : successChart}
    </>
  );
}

function SuccessChart({ rows, traffic }: { rows: MonitorRow[]; traffic: string }) {
  const { t } = useTranslation();
  const [selected, setSelected] = useState<number | null>(null);
  const buckets = proxySuccessBuckets(rows);
  const peak = Math.max(...buckets.map((bucket) => bucket.total));
  const hovered = selected === null ? null : buckets[selected];
  const windowLabel = (index: number, total: number) => t("accounts.proxyMonitor.bucket", {
    start: 60 - index * 5, end: 55 - index * 5, total,
  });

  return (
    <figure className="min-w-0 space-y-2 rounded-xl border bg-muted/20 px-3 py-2.5">
      <figcaption className="flex flex-wrap items-center justify-between gap-1">
        <span className="font-medium">{t("accounts.proxyMonitor.chart")}</span>
        <span className="text-[11px] text-muted-foreground">{traffic}</span>
      </figcaption>
      <div className="flex flex-wrap gap-x-4 gap-y-1 pb-1 text-[11px] tabular-nums">
        {rows.map((row) => (
          <span key={row.index} className="inline-flex items-center gap-1.5">
            <ExitMark row={row} compact />
            <span className="text-muted-foreground">{row.success_60s} RPM</span>
          </span>
        ))}
      </div>
      <div className="relative ml-7 grid h-24 grid-cols-12 border-y" onMouseLeave={() => setSelected(null)}>
        <span className="pointer-events-none absolute inset-x-0 top-1/2 border-t border-dashed" />
        <span className="absolute top-0 -left-1 -translate-x-full -translate-y-1/2 text-[10px] text-muted-foreground">{peak || 1}</span>
        <span className="absolute bottom-0 -left-1 -translate-x-full translate-y-1/2 text-[10px] text-muted-foreground">0</span>
        {buckets.map(({ index, parts, total }) => (
          <Button
            key={index} type="button" variant="ghost"
            className={cn("relative h-full min-w-0 items-end rounded-sm px-[14%] py-0 hover:bg-muted", hovered && index !== selected && "opacity-50")}
            aria-label={[windowLabel(index, total), ...parts.map((row) => `E${row.index + 1} · ${row.buckets_5s[index]}`)].join(", ")}
            onMouseEnter={() => setSelected(index)} onFocus={() => setSelected(index)}
            onClick={() => setSelected(index)} onBlur={() => setSelected(null)}
          >
            <span className="flex w-full flex-col-reverse overflow-hidden rounded-t-sm" style={{ height: `${total / (peak || 1) * 100}%` }}>
              {parts.map((row) => (
                <span key={row.index} style={{ flex: row.buckets_5s[index], backgroundColor: row.color }} />
              ))}
            </span>
          </Button>
        ))}
        {hovered ? (
          <div role="tooltip" className={cn(
            "pointer-events-none absolute bottom-full z-10 mb-1 max-w-full rounded-lg border bg-popover px-3 py-2 text-[11px] text-popover-foreground shadow-md",
            hovered.index < 6 ? "left-0" : "right-0",
          )}>
            <div className="font-semibold">{windowLabel(hovered.index, hovered.total)}</div>
            <div className="flex flex-wrap gap-x-3 gap-y-0.5">
              {hovered.parts.map((row) => (
                <span key={row.index} className="inline-flex items-center gap-1.5">
                  <ExitMark row={row} /><strong>{row.buckets_5s[hovered.index]}</strong>
                </span>
              ))}
            </div>
          </div>
        ) : !peak && (
          <span className="pointer-events-none absolute inset-0 m-auto h-fit w-fit rounded-md bg-card px-2 py-1 text-muted-foreground">
            {t("accounts.proxyMonitor.noSuccess")}
          </span>
        )}
      </div>
      <div className="ml-7 flex justify-between text-[10px] text-muted-foreground">
        {[60, 45, 30, 15, 0].map((seconds) => <span key={seconds}>{-seconds}s</span>)}
      </div>
    </figure>
  );
}

function ExitControls({ row, actions }: { row: MonitorRow; actions: ExitActions }) {
  const { t } = useTranslation();
  const [confirming, setConfirming] = useState(false);
  const { controls, disabled, apply } = actions;
  const removable = controls?.canRemove(row.index);
  const last = controls && !row.draining && !controls.canDrain(row.index);
  const label = `E${row.index + 1}`;
  const toggle = t(row.draining ? "accounts.proxyMonitor.cancelDrain" : "accounts.proxyMonitor.startDrain");
  const remove = t("accounts.multiProxyRemove");

  return (
    <div className="flex flex-wrap items-center justify-end gap-2">
      {row.draining && controls && (
        <span className={cn("mr-auto inline-flex items-center gap-1", removable ? statusStyle.healthy.tone : warning)}>
          {removable ? <CircleCheck className="size-3.5" /> : <Hourglass className="size-3.5" />}
          {t(removable ? "accounts.proxyMonitor.removable" : "accounts.proxyMonitor.waiting")}
        </span>
      )}
      {last && <span className="mr-auto text-muted-foreground">{t("accounts.proxyMonitor.lastExit")}</span>}
      <Button type="button" size="sm" variant="outline" className="h-10 text-xs sm:h-8"
        disabled={disabled || !controls || !!last} aria-label={`${toggle} ${label}`}
        onClick={() => void apply(row.index, row.draining ? "cancel" : "drain")}>
        {row.draining ? <Undo2 /> : <Hourglass />}{toggle}
      </Button>
      {row.draining && (
        <Button type="button" size="sm" variant="outline" className={cn("h-10 text-xs sm:h-8", danger)}
          disabled={disabled || !removable} aria-label={`${remove} ${label}`} onClick={() => setConfirming(true)}>
          <Trash2 />{remove}
        </Button>
      )}
      {removable && confirming && (
        <Dialog open onOpenChange={setConfirming}>
          <DialogContent className="sm:max-w-sm">
            <DialogHeader>
              <DialogTitle>{remove}</DialogTitle>
              <DialogDescription className="break-all">
                {t("accounts.proxyMonitor.confirmRemove", { exit: `${label} · ${row.endpoint}` })}
              </DialogDescription>
            </DialogHeader>
            <div className="flex flex-wrap justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setConfirming(false)}>{t("common.cancel")}</Button>
              <Button type="button" variant="destructive" disabled={disabled} onClick={() => {
                setConfirming(false);
                void apply(row.index, "remove");
              }}>{remove}</Button>
            </div>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}

function ExitDetails({ row, actions }: { row: MonitorRow; actions?: ExitActions }) {
  const { t } = useTranslation();
  const { icon: Icon, tone } = statusStyle[row.status];
  const usage = row.concurrency > 0 ? Math.min(100, row.occupied / row.concurrency * 100) : 0;
  const issues = [
    [t("accounts.proxyMonitor.overload"), row.total_overloaded], ["429", row.total_429], ["5xx", row.total_5xx],
    [t("accounts.proxyMonitor.reason.dial_timeout"), row.total_dial_timeouts],
    [t("accounts.proxyMonitor.reason.transport"), row.total_transport_errors],
  ] as const;
  const latestError = [
    row.last_error && t(`accounts.proxyMonitor.reason.${row.last_error}`),
    row.last_error_at && formatBeijingTime(row.last_error_at),
  ].filter(Boolean).join(" · ");

  return (
    <article className={cn("min-w-0 space-y-2 px-3 py-3", !!row.overloaded_60s && "bg-rose-500/5")}>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <ExitMark row={row} />
        {!!row.overloaded_60s && <span className={cn("inline-flex items-center gap-1 font-medium", danger)}>
          <AlertTriangle className="size-3" />{t("accounts.proxyMonitor.overload")} {row.overloaded_60s}
        </span>}
        {actions && row.draining && <span className={cn("inline-flex items-center gap-1 rounded-md bg-amber-500/10 px-1.5 py-0.5 font-medium", warning)}>
          <Hourglass className="size-3" />{t("accounts.proxyMonitor.draining")}
        </span>}
        <ExitCountry code={row.country} />
        {row.displayId !== undefined && <span className="font-mono text-muted-foreground">#{row.displayId}</span>}
        {row.manual && <span className="text-muted-foreground">{t("accounts.proxyMonitor.manual")}</span>}
        <span className="order-last w-full break-all font-mono text-muted-foreground sm:order-none sm:w-auto">{row.endpoint}{row.ip && ` → ${row.ip}`}</span>
        <span className={cn("ml-auto inline-flex items-center gap-1 rounded-md bg-muted/60 px-1.5 py-0.5 font-medium", tone)}>
          <span className="inline-flex items-center gap-1.5 font-semibold tabular-nums">{row.success_60s} RPM</span>
          {(!row.overloaded_60s || row.status !== "healthy") && (
            <><Icon className="size-3.5" />{t(`accounts.proxyMonitor.status.${row.status}`)}</>
          )}
        </span>
      </div>
      <div className="grid gap-2 sm:grid-cols-[1fr_2fr] sm:gap-5">
        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">{t("accounts.proxyMonitor.occupied")}</span>
            <strong>{row.occupied} / {row.concurrency}</strong>
          </div>
          <div className="h-1.5 overflow-hidden rounded-full bg-muted">
            <div className="h-full rounded-full transition-[width]" style={{ width: `${usage}%`, backgroundColor: row.color }} />
          </div>
          <div className="flex justify-between gap-2 text-[11px] text-muted-foreground">
            <span>{t("accounts.proxyMonitor.sticky")} <b className="text-foreground">{row.sticky_sessions}</b></span>
            <span className={cn(row.errors_60s > 0 && danger)}>{t("accounts.proxyMonitor.errors")} <b>{row.errors_60s}</b></span>
          </div>
        </div>
        <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
          <span>{t("accounts.proxyMonitor.assigned")} <b className="text-foreground">{row.dispatches_60s}</b></span>
          <span>{t("accounts.proxyMonitor.success")} <b className="text-foreground">{row.success_10s} / {row.success_60s}</b></span>
          <span>{t("accounts.proxyMonitor.totalAssigned")} <b className="text-foreground">{row.total_dispatches}</b></span>
          <span>{t("accounts.proxyMonitor.totalSuccess")} <b className="text-foreground">{row.total_success}</b></span>
          <span>{t("accounts.proxyMonitor.ws")} <b className="text-foreground">{row.ws_busy} / {row.ws_idle}</b></span>
          <span className={cn(row.ws_dialing > 0 && statusStyle.connecting.tone)}>{t("accounts.proxyMonitor.dialing")} <b>{row.ws_dialing}</b></span>
          {row.peak_occupied_60s !== undefined && <span>{t("accounts.proxyMonitor.peakWindow")} <b className="text-foreground">{row.peak_occupied_60s}</b></span>}
        </div>
      </div>
      {actions && <LoadMetrics load={proxyMonitorLoad([row])} success={row.success_60s} errors={row.errors_60s} />}
      <div className="space-y-1 border-t border-dashed pt-1.5 text-[11px] text-muted-foreground">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span>{t("accounts.proxyMonitor.totalErrors")}</span>
          {issues.map(([label, value]) => value !== undefined && <span key={label}>{label} <b className={cn(value > 0 && warning)}>{value}</b></span>)}
        </div>
        <div className="flex flex-wrap justify-between gap-x-3 gap-y-1">
          <span>{t("accounts.proxyMonitor.lastSuccess")} {formatBeijingTime(row.last_success_at, "—")}</span>
          <span className={cn(row.errors_60s > 0 && danger)}>{t("accounts.proxyMonitor.lastError")} {latestError || "—"}</span>
        </div>
      </div>
      {actions && <ExitControls key={`${actions.controls?.revision}-${actions.controls?.canRemove(row.index)}`} row={row} actions={actions} />}
    </article>
  );
}

export function AccountProxyMonitor({
  account, ctx, snapshot, monitor, onEdit,
}: MonitorDialogProps) {
  const { t } = useTranslation();
  const { paused, loading, failed, detailFailed, saving, notice, controls } = monitor;
  const rows = snapshot ? proxyMonitorRows(account, ctx, snapshot) : [];
  const pauseAction = t(paused ? "accounts.proxyMonitor.resume" : "accounts.proxyMonitor.pause");

  return (
    <Dialog open onOpenChange={(open) => { if (!open) monitor.close(); }}>
      <DialogContent className="flex flex-col gap-0 overflow-hidden p-0 sm:max-w-[min(48rem,calc(100%-2rem))] sm:p-0">
        <DialogHeader className="shrink-0 gap-2 border-b px-4 py-3 text-left">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pr-7">
            <DialogTitle className="text-base">{t("accounts.proxyMonitor.title")}</DialogTitle>
            <DialogDescription className="flex min-w-0 items-center gap-2 text-xs">
              <span className="truncate">{account.name || account.email}</span>
              <span className="shrink-0 font-mono">#{account.id}</span>
            </DialogDescription>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button type="button" size="sm" variant="outline" className={cn("text-xs", !paused && !failed && statusStyle.healthy.tone)}
              disabled={saving} onClick={monitor.togglePause} title={pauseAction} aria-label={pauseAction}>
              {paused ? <Play className="size-3" /> : <Pause className="size-3" />}
              {t(paused ? "accounts.proxyMonitor.paused" : "accounts.proxyMonitor.live")}
            </Button>
            <Button type="button" size="icon-sm" variant="ghost" disabled={loading || saving} onClick={monitor.refresh}
              title={t("common.refresh")} aria-label={t("common.refresh")}>
              <RefreshCw className={cn("size-3.5", loading && "animate-spin")} />
            </Button>
            <Button type="button" size="sm" variant="ghost" className="text-xs" disabled={saving || (loading && !monitor.detail)} onClick={onEdit}>
              <Pencil className="size-3" />{t("accounts.proxyMonitor.edit")}
            </Button>
            {snapshot && <span className="ml-auto text-[11px] tabular-nums text-muted-foreground">
              {t("accounts.proxyMonitor.updated", { time: formatBeijingTime(snapshot.sampled_at) })}
            </span>}
          </div>
          {saving ? <p role="status" className="text-xs">{t("accounts.proxyMonitor.saving")}</p> : notice && (
            <p role={notice === "saved" ? "status" : "alert"} className={cn("text-xs", notice === "saved" ? statusStyle.healthy.tone : danger)}>
              {monitor.conflictMessage ?? t(`accounts.proxyMonitor.${notice}`)}
            </p>
          )}
          {(failed || detailFailed) ? (
            <p role="alert" className={cn("text-xs", danger)}>{t("accounts.proxyMonitor.failed")}</p>
          ) : !snapshot?.single && !controls && !saving && monitor.detail && rows.length > 0 && (
            <p role="status" className={cn("text-xs", warning)}>{t("accounts.proxyMonitor.readOnly")}</p>
          )}
        </DialogHeader>
        <div className="min-h-0 space-y-3 overflow-y-auto overscroll-contain p-3 text-xs tabular-nums sm:p-4">
          {rows.length ? (
            <>
              <Overview key={account.id} rows={rows} history={snapshot?.history} />
              <section className="divide-y overflow-hidden rounded-xl border bg-card text-card-foreground">
                {rows.map((row) => <ExitDetails key={row.index} row={row} actions={snapshot?.single ? undefined : monitor} />)}
              </section>
              <p className="text-[11px] text-muted-foreground">{t("accounts.proxyMonitor.scope")}</p>
            </>
          ) : !failed && (
            <p role="status" className="py-10 text-center text-muted-foreground">
              {snapshot ? t("accounts.proxyMonitor.empty") : loading ? t("common.loading") : t("accounts.proxyMonitor.pending")}
            </p>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
