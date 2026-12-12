import { useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Activity, AlertTriangle, Ban, CircleCheck, CircleDashed, Gauge, Pause,
  Pencil, PhoneOff, Play, Radio, RefreshCw, Send,
} from "lucide-react";
import type { AccountRow, ProxyMonitorSnapshot } from "../types";
import type { ProxyBindingContext } from "../lib/accountProxyBinding";
import {
  compactProxyRows, proxyMonitorRows, proxyMonitorTotals, proxySuccessBuckets,
  type MonitorRow,
} from "../lib/accountProxyMonitor";
import { cn } from "../lib/utils";
import { formatBeijingTime } from "../utils/time";
import { Button } from "./ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "./ui/dialog";

interface MonitorProps {
  account: AccountRow;
  ctx: ProxyBindingContext;
  snapshot?: ProxyMonitorSnapshot;
  onEdit: () => void;
}

interface MonitorDialogProps extends MonitorProps {
  paused: boolean;
  loading: boolean;
  failed: boolean;
  onPause: () => void;
  onRefresh: () => void;
  onClose: () => void;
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

function ExitMark({ row, compact = false }: { row: MonitorRow; compact?: boolean }) {
  return (
    <span className="inline-flex min-w-0 items-center gap-1 font-mono">
      <span className="size-2 shrink-0 rounded-sm" style={{ backgroundColor: row.color }} />
      <span className="truncate">{compact && row.displayId !== undefined ? `#${row.displayId}` : `E${row.index + 1}`}</span>
    </span>
  );
}

export function ProxyMonitorCell({ account, ctx, snapshot, onOpen, onEdit }: MonitorProps & { onOpen: () => void }) {
  const { t } = useTranslation();
  const rows = snapshot ? proxyMonitorRows(account, ctx, snapshot) : [];
  const visible = compactProxyRows(rows);
  const totals = proxyMonitorTotals(rows);
  const peak = Math.max(1, ...rows.map((row) => row.success_60s));
  const count = snapshot ? rows.length : account.multi_proxy?.proxies.length ?? 0;
  const summary = t("accounts.proxyMonitor.activeCount", { active: snapshot ? totals.active : "—", total: count });
  const descriptions = rows.map((row) => [
    `E${row.index + 1}`,
    row.displayId === undefined ? t("accounts.proxyMonitor.manual") : `#${row.displayId}`,
    row.country,
    row.endpoint,
    t(`accounts.proxyMonitor.status.${row.status}`),
    t("accounts.proxyMonitor.traffic", { assigned: row.dispatches_60s, success: row.success_60s }),
  ].filter(Boolean).join(" · "));
  const title = [t("accounts.proxyMonitor.title"), summary, ...descriptions].join("\n");

  return (
    <span className="relative inline-flex w-40 max-w-full rounded-lg border bg-card text-card-foreground">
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
          return (
            <span key={row.index} className="grid grid-cols-[32%_1fr_auto] items-center gap-1">
              <ExitMark row={row} compact />
              <span className="h-1.5 min-w-0 flex-1 overflow-hidden rounded-full bg-muted">
                <span className="block h-full rounded-full" style={{
                  width: `${row.success_60s / peak * 100}%`, minWidth: row.success_60s ? 3 : 0, backgroundColor: row.color,
                }} />
              </span>
              <span className={cn("inline-flex min-w-0 items-center gap-1", tone)}>
                <Icon className="size-3" />
                {row.success_60s === 0 && (
                  <span className="truncate">{t(`accounts.proxyMonitor.status.${row.status}`)}</span>
                )}
                {row.success_60s > 0 && <span className="min-w-3 text-right">{row.success_60s}</span>}
              </span>
            </span>
          );
        })}
        {rows.length > visible.length && <span className="text-right text-muted-foreground">+{rows.length - visible.length}</span>}
        {!rows.length && <span className="truncate text-muted-foreground">{t(snapshot ? "accounts.proxyMonitor.empty" : "accounts.proxyMonitor.pending")}</span>}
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

function Overview({ rows }: { rows: MonitorRow[] }) {
  const { t } = useTranslation();
  const totals = proxyMonitorTotals(rows);
  const metrics = [
    [t("accounts.proxyMonitor.rpm"), totals.success],
    [t("accounts.proxyMonitor.active"), `${totals.active} / ${rows.length}`],
    [t("accounts.proxyMonitor.sticky"), totals.sticky],
    [t("accounts.proxyMonitor.occupied"), `${totals.occupied} / ${totals.capacity}`],
    [t("accounts.proxyMonitor.errors"), totals.errors, totals.errors > 0 && danger],
  ] as const;
  return (
    <>
      <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-xl border bg-border sm:grid-cols-5">
        {metrics.map(([label, value, tone]) => (
          <div key={label} className="bg-card px-3 py-2 first:col-span-2 sm:first:col-span-1">
            <dt className="text-[11px] text-muted-foreground">{label}</dt>
            <dd className={cn("text-lg font-semibold tracking-tight", tone)}>{value}</dd>
          </div>
        ))}
      </dl>
      <SuccessChart rows={rows} traffic={t("accounts.proxyMonitor.traffic", {
        assigned: totals.assigned, success: totals.success,
      })} />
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

function ExitDetails({ row }: { row: MonitorRow }) {
  const { t } = useTranslation();
  const { icon: Icon, tone } = statusStyle[row.status];
  const usage = row.concurrency > 0 ? Math.min(100, row.occupied / row.concurrency * 100) : 0;
  const issues = [
    ["429", row.total_429], ["5xx", row.total_5xx],
    [t("accounts.proxyMonitor.reason.dial_timeout"), row.total_dial_timeouts],
    [t("accounts.proxyMonitor.reason.transport"), row.total_transport_errors],
  ] as const;
  const latestError = [
    row.last_error && t(`accounts.proxyMonitor.reason.${row.last_error}`),
    row.last_error_at && formatBeijingTime(row.last_error_at),
  ].filter(Boolean).join(" · ");

  return (
    <article className="min-w-0 space-y-2 px-3 py-3">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <ExitMark row={row} />
        <span className="font-medium">{row.country || t("accounts.multiProxyUnknownCountry")}</span>
        {row.displayId !== undefined && <span className="font-mono text-muted-foreground">#{row.displayId}</span>}
        {row.proxy_id === undefined && <span className="text-muted-foreground">{t("accounts.proxyMonitor.manual")}</span>}
        <span className="order-last w-full break-all font-mono text-muted-foreground sm:order-none sm:w-auto">{row.endpoint}{row.ip && ` → ${row.ip}`}</span>
        <span className={cn("ml-auto inline-flex items-center gap-1 rounded-md bg-muted/60 px-1.5 py-0.5 font-medium", tone)}>
          <span className="inline-flex items-center gap-1.5 font-semibold tabular-nums">{row.success_60s} RPM</span>
          <Icon className="size-3.5" />{t(`accounts.proxyMonitor.status.${row.status}`)}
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
        </div>
      </div>
      <div className="space-y-1 border-t border-dashed pt-1.5 text-[11px] text-muted-foreground">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span>{t("accounts.proxyMonitor.totalErrors")}</span>
          {issues.map(([label, value]) => <span key={label}>{label} <b className={cn(value > 0 && warning)}>{value}</b></span>)}
        </div>
        <div className="flex flex-wrap justify-between gap-x-3 gap-y-1">
          <span>{t("accounts.proxyMonitor.lastSuccess")} {formatBeijingTime(row.last_success_at, "—")}</span>
          <span className={cn(row.errors_60s > 0 && danger)}>{t("accounts.proxyMonitor.lastError")} {latestError || "—"}</span>
        </div>
      </div>
    </article>
  );
}

export function AccountProxyMonitor({
  account, ctx, snapshot, paused, loading, failed, onPause, onRefresh, onClose, onEdit,
}: MonitorDialogProps) {
  const { t } = useTranslation();
  const rows = snapshot ? proxyMonitorRows(account, ctx, snapshot) : [];
  const pauseAction = t(paused ? "accounts.proxyMonitor.resume" : "accounts.proxyMonitor.pause");

  return (
    <Dialog open onOpenChange={(open) => { if (!open) onClose(); }}>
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
              onClick={onPause} title={pauseAction} aria-label={pauseAction}>
              {paused ? <Play className="size-3" /> : <Pause className="size-3" />}
              {t(paused ? "accounts.proxyMonitor.paused" : "accounts.proxyMonitor.live")}
            </Button>
            <Button type="button" size="icon-sm" variant="ghost" disabled={loading} onClick={onRefresh}
              title={t("common.refresh")} aria-label={t("common.refresh")}>
              <RefreshCw className={cn("size-3.5", loading && "animate-spin")} />
            </Button>
            <Button type="button" size="sm" variant="ghost" className="text-xs" onClick={onEdit}>
              <Pencil className="size-3" />{t("accounts.proxyMonitor.edit")}
            </Button>
            {snapshot && <span className="ml-auto text-[11px] tabular-nums text-muted-foreground">
              {t("accounts.proxyMonitor.updated", { time: formatBeijingTime(snapshot.sampled_at) })}
            </span>}
          </div>
          {failed && <p role="alert" className={cn("text-xs", danger)}>{t("accounts.proxyMonitor.failed")}</p>}
        </DialogHeader>
        <div className="min-h-0 space-y-3 overflow-y-auto overscroll-contain p-3 text-xs tabular-nums sm:p-4">
          {rows.length ? (
            <>
              <Overview rows={rows} />
              <section className="divide-y overflow-hidden rounded-xl border bg-card text-card-foreground">
                {rows.map((row) => <ExitDetails key={row.index} row={row} />)}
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
