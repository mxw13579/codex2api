import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { buildProxyBindingContext } from "./accountProxyBinding.ts";
import {
  compactProxyRows, proxyMonitorRows, proxyMonitorTotals, proxySuccessBuckets,
} from "./accountProxyMonitor.ts";

function exit(index, overrides = {}) {
  return {
    index, endpoint: "egress.example:8080", available: true, concurrency: 3,
    occupied: 0, sticky_sessions: 0, dispatches_60s: 0, success_60s: 0, success_10s: 0,
    total_dispatches: 0, total_success: 0, total_429: 0, total_5xx: 0,
    total_transport_errors: 0, total_dial_timeouts: 0, errors_60s: 0,
    buckets_5s: Array(12).fill(0), ws_busy: 0, ws_idle: 0, ws_dialing: 0,
    ...overrides,
  };
}

function rowsFor(exits) {
  return proxyMonitorRows({}, buildProxyBindingContext({}), { exits });
}

test("recent assignments, successful requests and live use are independent of idle sockets and lifetime errors", () => {
  const rows = rowsFor([
    exit(0, { ws_idle: 2, sticky_sessions: 1, total_dial_timeouts: 2, last_error: "dial_timeout" }),
    exit(1, { dispatches_60s: 3 }),
    exit(2, { success_60s: 2, dispatches_60s: 2 }),
    exit(3, { ws_dialing: 1, occupied: 1 }),
    exit(4, { occupied: 3 }),
    exit(5, { available: false }),
    exit(6, { ws_busy: 1 }),
  ]);
  assert.deepEqual(rows.map((row) => row.status), [
    "idle", "assigned", "healthy", "connecting", "full", "unavailable", "assigned",
  ]);
  assert.deepEqual(proxyMonitorTotals(rows), {
    active: 1, assigned: 5, success: 2, sticky: 1, occupied: 4, capacity: 18, errors: 0,
  });
});

test("the compact list surfaces dial problems without changing the detail order or exit colors", () => {
  const rows = rowsFor([
    exit(0), exit(1), exit(2), exit(3, { errors_60s: 2, last_error: "transport" }),
    exit(4, { errors_60s: 1, last_error: "dial_failed" }),
    exit(5, { errors_60s: 3, last_error: "dial_timeout", dispatches_60s: 3 }),
  ]);
  const visible = compactProxyRows(rows);
  assert.deepEqual(visible.map((row) => row.status), ["dialError", "dialError", "error", "idle"]);
  assert.equal(visible[0].color, rows[4].color);
  assert.equal(proxyMonitorTotals(rows).errors, 6);
  assert.equal(proxyMonitorTotals(rows).active, 0);
  assert.deepEqual(rows.map((row) => row.index), [0, 1, 2, 3, 4, 5]);
});

test("manual exits use config indices and never expose the proxy URI, credentials, labels or raw errors", () => {
  const url = "socks5://fixture:synthetic@manual.example:1080";
  const ctx = buildProxyBindingContext({ proxies: [
    { id: 22, url, enabled: true, label: url, test_status: "success", test_location: "JP·Tokyo" },
    { id: 7, url: "http://pool.example:8080", enabled: true, test_status: "success", test_location: "FR·Paris" },
  ] });
  const account = { multi_proxy: { enabled: true, proxies: [{ proxy_id: 7 }, { proxy_url: url }] } };
  const rows = proxyMonitorRows(account, ctx, { exits: [
    exit(2, { endpoint: "fixture:synthetic@bad.example", last_error: url }),
    exit(1, { endpoint: url }),
    exit(0, { proxy_id: 7, endpoint: "http://pool.example:8080/?token=synthetic" }),
  ] });
  assert.deepEqual(rows.map((row) => row.country), ["FR", "JP", ""]);
  assert.deepEqual(rows.map((row) => row.endpoint), ["pool.example:8080", "manual.example:1080", "—"]);
  assert.equal(rows[1].proxy_id, undefined);
  assert.equal(rows[1].displayId, 22);
  assert.doesNotMatch(JSON.stringify(rows), /fixture|synthetic|:\/\/|@/);
});

test("12 five-second buckets sum only successes in oldest-to-newest order", () => {
  const first = exit(0, { dispatches_60s: 9, success_60s: 4 });
  const second = exit(1, { success_60s: 5 });
  first.buckets_5s[0] = 1;
  first.buckets_5s[11] = 3;
  second.buckets_5s[11] = 5;
  const buckets = proxySuccessBuckets(rowsFor([first, second]));
  assert.deepEqual(buckets.map((bucket) => bucket.total), [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8]);
  assert.deepEqual(buckets[11].parts.map((row) => row.index), [0, 1]);
});

test("monitor translations have the same keys and interpolation variables", () => {
  function shape(value) {
    if (typeof value === "string") return (value.match(/{{\w+}}/g) ?? []).sort();
    return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, shape(child)]));
  }
  const [zh, tw, en] = ["zh", "zh-TW", "en"].map((language) => {
    const file = new URL(`../locales/${language}.json`, import.meta.url);
    return shape(JSON.parse(readFileSync(file, "utf8")).accounts.proxyMonitor);
  });
  assert.deepEqual(tw, zh);
  assert.deepEqual(en, zh);
});
