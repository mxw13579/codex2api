import { Plus, X } from "lucide-react";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import type { ProxyRow } from "../api";
import {
  effectiveMultiProxyConcurrency,
  filledProxyRows,
  pastedProxyRows,
  resolveMultiProxy,
  validProxyConcurrency,
  type MultiProxyDraft,
} from "../lib/accountMultiProxy";
import { formatProxyCountry, formatProxyShortName, proxyIsUsable } from "../lib/accountProxyBinding";
import { countryName } from "../lib/proxyCountry";
import ProxyCountrySelect from "./ProxyCountrySelect";
import { Input } from "./ui/input";

const PAGE_SIZE = 50;
const emptyRow = { url: "", concurrency: "1", countryCode: "" };
const rowGrid = "grid grid-cols-[minmax(0,1fr)_5rem_2rem] gap-2 @sm:grid-cols-[minmax(0,1fr)_5.5rem_6.5rem_2rem]";

function proxyDetails(proxy: ProxyRow | undefined, unknownCountry: string) {
  const shortName = proxy ? formatProxyShortName(proxy, proxy.url) : "";
  // 短名解析失败会回退到原始 URL，不能用于展示或搜索。
  const name = shortName === proxy?.url.trim() ? "" : shortName;
  const tested = proxy?.test_status === "success" ? proxy : undefined;
  return {
    name,
    country: formatProxyCountry(tested) || unknownCountry,
    location: tested?.test_location?.trim() ?? "",
    ip: tested?.test_ip?.trim() ?? "",
  };
}

function matchesProxy(id: number, proxy: ProxyRow | undefined, keyword: string, unknownCountry: string) {
  if (!keyword) return true;
  const { name, country, location, ip } = proxyDetails(proxy, unknownCountry);
  return `#${id} ${name} ${country} ${location} ${ip}`.toLowerCase().includes(keyword);
}

interface AccountMultiProxyFieldProps {
  proxies: ProxyRow[];
  resinEnabled: boolean;
  value: MultiProxyDraft;
  onChange: (value: MultiProxyDraft) => void;
}

export default function AccountMultiProxyField({
  proxies,
  resinEnabled,
  value,
  onChange,
}: AccountMultiProxyFieldProps) {
  const { t, i18n } = useTranslation();
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const unknownCountry = t("accounts.multiProxyUnknownCountry");
  const { available, unavailableRows } = useMemo(() => {
    const available = new Map<number, ProxyRow>();
    const unavailableRows = new Map<number, ProxyRow>();
    if (value.enabled) {
      for (const proxy of proxies) {
        if (proxy.url.trim() && proxyIsUsable(proxy)) available.set(proxy.id, proxy);
        else unavailableRows.set(proxy.id, proxy);
      }
    }
    return { available, unavailableRows };
  }, [proxies, value.enabled]);
  const keyword = query.trim().toLowerCase();
  const matches = useMemo(() => {
    const ids = Array.from(available.keys());
    // 打开时把原绑定放在前面，编辑过程中保持顺序，避免勾选时跨页跳动。
    const initial = value.initial;
    if (initial) ids.sort((a, b) => Number(initial.has(b)) - Number(initial.has(a)));
    if (!keyword) return ids;
    return ids.filter((id) => matchesProxy(id, available.get(id), keyword, unknownCountry));
  }, [available, keyword, unknownCountry, value.initial]);
  const unavailable = Array.from(value.values.keys()).filter((id) => !available.has(id));
  const unavailableMatches = unavailable.filter((id) =>
    matchesProxy(id, unavailableRows.get(id), keyword, unknownCountry),
  );
  const options = unavailableMatches.length ? [...unavailableMatches, ...matches] : matches;
  const pages = Math.max(1, Math.ceil(options.length / PAGE_SIZE));
  const current = Math.min(page, pages);
  const visible = options.slice((current - 1) * PAGE_SIZE, current * PAGE_SIZE);
  const resolved = resolveMultiProxy(value);
  const { total } = resolved;
  const effective = effectiveMultiProxyConcurrency(value, resolved, available, resinEnabled);
  const rows = value.manual?.length ? value.manual : [emptyRow];
  const selected = value.values.size + filledProxyRows(value).length;

  function replaceRow(index: number, replacements: typeof rows) {
    const manual = [...rows.slice(0, index), ...replacements, ...rows.slice(index + 1)];
    onChange({ ...value, manual });
  }

  function update(id: number, input: string | null) {
    const values = new Map(value.values);
    if (input === null) values.delete(id);
    else values.set(id, input);
    onChange({ ...value, values });
  }

  function setMode(enabled: boolean) {
    setQuery("");
    setPage(1);
    onChange({ ...value, enabled });
  }

  return (
    <div className="@container min-w-0 space-y-2 rounded-xl border border-border/70 bg-muted/20 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-sm font-semibold">{t("accounts.proxyMode")}</span>
        <div role="group" aria-label={t("accounts.proxyMode")} className="flex rounded-lg bg-muted p-1 text-xs font-medium">
          <button
            type="button"
            aria-pressed={!value.enabled}
            className="rounded-md px-3 py-1.5 text-muted-foreground aria-pressed:bg-background aria-pressed:text-foreground aria-pressed:shadow-sm"
            onClick={() => setMode(false)}
          >
            {t("accounts.singleProxyMode")}
          </button>
          <button
            type="button"
            aria-pressed={value.enabled}
            className="rounded-md px-3 py-1.5 text-muted-foreground aria-pressed:bg-background aria-pressed:text-foreground aria-pressed:shadow-sm disabled:opacity-50"
            disabled={resinEnabled && !value.enabled}
            onClick={() => setMode(true)}
          >
            {t("accounts.multiProxyMode")}
          </button>
        </div>
      </div>
      {!value.enabled && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="text-muted-foreground">{t("accounts.proxyCountryOptional")}</span>
          <ProxyCountrySelect
            className="h-8 w-26"
            label={t("accounts.proxyCountry")}
            value={value.countryCode ?? ""}
            onChange={(countryCode) => onChange({ ...value, countryCode })}
          />
        </div>
      )}
      {(value.enabled || resinEnabled) && (
        <p className="text-xs text-muted-foreground">
          {t(resinEnabled ? "accounts.multiProxyResin" : "accounts.multiProxyHint")}
        </p>
      )}
      {value.enabled && (
        <fieldset disabled={resinEnabled} className="min-w-0 space-y-1.5 text-xs">
          <div className={`${rowGrid} font-medium`}>
            <span>{t("accounts.multiProxyAddress")}</span>
            <span>{t("accounts.concurrency")}</span>
            <span className="hidden @sm:block">{t("accounts.proxyCountry")}</span>
          </div>
          <div className="max-h-56 space-y-1.5 overflow-y-auto">
            {rows.map((row, index) => (
              <div key={index} className={`${rowGrid} items-center`}>
                <Input
                  className="h-8"
                  autoComplete="off"
                  autoFocus={index > 0 && index === rows.length - 1 && !row.url}
                  spellCheck={false}
                  placeholder={t("accounts.multiProxyAddress")}
                  aria-label={`${t("accounts.multiProxyAddress")} ${index + 1}`}
                  aria-invalid={!row.url.trim() && (row.concurrency !== "1" || !!row.countryCode)}
                  value={row.url}
                  onChange={(event) => {
                    const url = event.target.value;
                    const changed = row.url.trim() !== url.trim() && value.initialManual?.some(initial =>
                      initial.url === row.url.trim() && initial.countryCode === row.countryCode);
                    replaceRow(index, [{ ...row, url, countryCode: changed ? "" : row.countryCode }]);
                  }}
                  onPaste={(event) => {
                    const text = event.clipboardData.getData("text/plain");
                    if (!/[\r\n\t]/.test(text)) return;
                    event.preventDefault();
                    const pasted = pastedProxyRows(text, row.concurrency, row);
                    if (pasted.length) replaceRow(index, pasted);
                  }}
                />
                <Input
                  className="h-8"
                  inputMode="numeric"
                  aria-label={`${t("accounts.concurrency")} ${index + 1}`}
                  aria-invalid={!validProxyConcurrency(row.concurrency)}
                  value={row.concurrency}
                  onChange={(event) => replaceRow(index, [{ ...row, concurrency: event.target.value }])}
                />
                <div className="col-span-full row-start-2 flex flex-wrap items-center justify-between gap-1 @sm:col-span-1 @sm:row-auto">
                  <span className="text-muted-foreground @sm:hidden">{t("accounts.proxyCountryOptional")}</span>
                  <ProxyCountrySelect
                    className="h-8 w-26"
                    label={`${t("accounts.proxyCountry")} ${index + 1}`}
                    value={row.countryCode ?? ""}
                    disabled={resinEnabled}
                    onChange={(countryCode) => replaceRow(index, [{ ...row, countryCode }])}
                  />
                </div>
                <button
                  type="button"
                  className="grid size-8 place-items-center rounded-md text-muted-foreground hover:bg-muted hover:text-destructive disabled:opacity-40"
                  aria-label={`${t("accounts.multiProxyRemove")} ${index + 1}`}
                  disabled={rows.length === 1 && !row.url && row.concurrency === "1" && !row.countryCode}
                  onClick={() => replaceRow(index, [])}
                >
                  <X className="size-4" />
                </button>
              </div>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <button
              type="button"
              className="flex items-center gap-1 py-1 font-medium text-primary hover:underline disabled:opacity-50"
              onClick={() => onChange({ ...value, manual: [...rows, emptyRow] })}
            >
              <Plus className="size-3.5" />
              {t("accounts.multiProxyAdd")}
            </button>
            <span className="text-muted-foreground">{t("accounts.multiProxyPaste")}</span>
          </div>
        </fieldset>
      )}
      {value.enabled && available.size + unavailable.length > 0 && (
        <details open={!!value.initial?.size} className="space-y-2">
          <summary className="cursor-pointer text-xs font-medium">
            {t("accounts.multiProxyPool", { selected: value.values.size })}
          </summary>
          {(available.size + unavailable.length > 5 || query) && (
            <Input
              type="search"
              aria-label={t("accounts.multiProxySearch")}
              placeholder={t("accounts.multiProxySearch")}
              value={query}
              onChange={(event) => {
                setQuery(event.target.value);
                setPage(1);
              }}
            />
          )}
          <fieldset
            key={`${current}-${keyword}`}
            disabled={resinEnabled}
            className="max-h-56 min-w-0 divide-y divide-border/60 overflow-y-auto"
          >
            {visible.map((id) => {
              const proxy = available.get(id);
              const { name, country, ip } = proxyDetails(proxy ?? unavailableRows.get(id), unknownCountry);
              const input = value.values.get(id);
              const selectedCountry = input !== undefined ? value.countries?.get(id) ?? "" : "";
              return (
                <div key={id} className="flex min-h-10 flex-wrap items-center gap-2 py-1">
                  <label className="flex min-w-0 flex-[1_1_12rem] cursor-pointer items-center gap-2 text-xs">
                    <input
                      type="checkbox"
                      className="size-3.5 shrink-0"
                      checked={input !== undefined}
                      onChange={(event) => update(id, event.target.checked ? "1" : null)}
                    />
                    <span className="min-w-0">
                      <span className="flex items-center gap-2">
                        <span className="shrink-0 text-muted-foreground">#{id}</span>
                        {name && <span className="truncate" title={name}>{name}</span>}
                      </span>
                      {!proxy && <span className="block text-destructive">{t("accounts.multiProxyUnavailable")}</span>}
                      <span className="block text-muted-foreground [overflow-wrap:anywhere]">
                        {countryName(selectedCountry, i18n.language) || country}{ip && ` · ${ip}`}
                      </span>
                    </span>
                  </label>
                  {input !== undefined && (
                    <div className="ml-auto flex min-w-0 flex-wrap items-center gap-2">
                      <label className="flex items-center gap-2 text-xs text-muted-foreground">
                        {t("accounts.concurrency")}
                        <Input
                          className="h-8 w-20 text-foreground"
                          inputMode="numeric"
                          aria-label={`#${id} ${t("accounts.concurrency")}`}
                          disabled={!proxy}
                          aria-invalid={!validProxyConcurrency(input)}
                          value={input}
                          onChange={(event) => update(id, event.target.value)}
                        />
                      </label>
                      <ProxyCountrySelect
                        className="h-8 w-26"
                        label={`#${id} ${t("accounts.proxyCountry")}`}
                        value={selectedCountry}
                        disabled={resinEnabled}
                        onChange={(code) => {
                          const countries = new Map(value.countries);
                          countries.set(id, code);
                          onChange({ ...value, countries });
                        }}
                      />
                    </div>
                  )}
                </div>
              );
            })}
          </fieldset>
          {pages > 1 && (
            <div className="flex items-center justify-between gap-2 text-xs">
              <button
                type="button"
                className="p-1 disabled:opacity-50"
                disabled={current === 1}
                onClick={() => setPage(current - 1)}
              >
                {t("common.prev")}
              </button>
              {current} / {pages}
              <button
                type="button"
                className="p-1 disabled:opacity-50"
                disabled={current === pages}
                onClick={() => setPage(current + 1)}
              >
                {t("common.next")}
              </button>
            </div>
          )}
          {keyword && options.length === 0 && (
            <p className="text-xs text-muted-foreground">{t("common.noData")}</p>
          )}
        </details>
      )}
      {value.enabled && (
        <p
          aria-live="polite"
          className={total === null ? "text-xs text-destructive" : "text-xs font-semibold"}
        >
          {total === null
            ? t("accounts.multiProxyInvalid")
            : t("accounts.multiProxyTotal", { total, selected })}
          {total !== null && effective !== total && (
            <span className="ml-2 text-destructive">{t("accounts.multiProxyEffective", { total: effective })}</span>
          )}
        </p>
      )}
    </div>
  );
}
