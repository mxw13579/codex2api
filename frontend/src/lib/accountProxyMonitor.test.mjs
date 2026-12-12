import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { api } from "../api.ts";
import { proxyMonitorSaveError } from "../hooks/useProxyMonitor.ts";
import { buildProxyBindingContext } from "./accountProxyBinding.ts";
import {
  compactProxyRows, createProxyMonitorReader, proxyExitControls, proxyMonitorRows, proxyMonitorTotals, proxySuccessBuckets,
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

function mix(draining = [], removable = []) {
  const proxies = [
    { proxy_id: 31, concurrency: 3 },
    { proxy_url: "socks5://manual.example:1080", concurrency: 2 },
    { proxy_url: "http://other.example:80", concurrency: 4 },
    { proxy_id: 16, concurrency: 1 },
  ];
  const ids = (indexes) => indexes.map(index => proxies[index].proxy_id).filter(Boolean);
  const detail = {
    id: 42, multi_proxy: { enabled: true, proxies },
    egress_runtime: {
      revision: "rev-A", can_switch: false, fixed_pinned: false,
      draining_ids: ids(draining), removable_ids: ids(removable),
      draining_indexes: draining, removable_indexes: removable,
    },
  };
  const snapshot = {
    sampled_at: "2026-01-01T00:00:00Z",
    exits: proxies.map(({ proxy_id, concurrency }, index) => exit(index, {
      proxy_id, concurrency, draining: draining.includes(index),
      endpoint: ["pool.example:80", "manual.example:1080", "other.example:80", "pool.example:81"][index],
    })),
  };
  return { detail, snapshot };
}

test("matching exits prefer configured and sampled countries before successful probes", () => {
  const { detail, snapshot } = mix();
  const proxies = detail.multi_proxy.proxies;
  proxies[0].country_code = "JP";
  proxies[1].country_code = "US";
  for (const sample of snapshot.exits) sample.country_code = "CA";
  delete snapshot.exits[3].country_code;
  const ctx = buildProxyBindingContext({ proxies: [
    { id: 31, url: "http://pool.example:80", test_status: "success", test_location: "英国" },
    { id: 16, url: "http://pool.example:81", test_status: "success", test_location: "法国·巴黎" },
    { id: 12, url: proxies[2].proxy_url, test_status: "success", test_location: "日本" },
  ] });
  snapshot.exits.reverse();
  const rows = proxyMonitorRows(detail, ctx, snapshot);
  assert.deepEqual(rows.map(row => row.country), ["JP", "US", "CA", "FR"]);
  assert.equal(rowsFor([exit(0, { country_code: "GB" })])[0].country, "GB");
});

test("a stale snapshot cannot transfer country labels across reordered pool or manual exits", () => {
  const { detail, snapshot } = mix();
  const entries = detail.multi_proxy.proxies;
  entries.forEach((entry, index) => {
    entry.country_code = ["JP", "DE", "US", "FR"][index];
    snapshot.exits[index].country_code = entry.country_code;
  });
  const ctx = buildProxyBindingContext({});
  for (const order of [[3, 2, 1, 0], [1, 0, 3, 2]]) {
    detail.multi_proxy.proxies = order.map(index => entries[index]);
    const rows = proxyMonitorRows(detail, ctx, snapshot);
    assert.deepEqual(rows.map(row => row.country), ["", "", "", ""]);
  }
});

test("shared endpoints display only the sampled country without borrowing credentials or a pool ID", () => {
  const proxies = [
    { proxy_url: "http://first@shared.invalid:8080" },
    { proxy_url: "http://second@shared.invalid:8080", country_code: "GB" },
  ];
  const exits = [
    exit(0, { endpoint: "shared.invalid:8080", country_code: "GB" }),
    exit(1, { endpoint: "shared.invalid:8080" }),
  ];
  const ctx = buildProxyBindingContext({ proxies: [
    { id: 55, url: proxies[0].proxy_url, test_status: "success", test_ip: "192.0.2.1", test_location: "美国" },
  ] });
  const rows = proxyMonitorRows({ multi_proxy: { enabled: true, proxies } }, ctx, { exits });
  assert.deepEqual(rows.map(row => row.country), ["GB", ""]);
  assert.doesNotMatch(JSON.stringify(rows), /first|second|displayId|192\.0\.2/);
});

test("drain and cancel replace the full set of configuration positions, including manual exits", () => {
  const { detail, snapshot } = mix([1, 3]);
  snapshot.exits.reverse();
  const controls = proxyExitControls(detail, snapshot);
  const expected = (draining_indexes) => ({ expected_revision: "rev-A", draining_indexes });
  assert.deepEqual(controls.patch(0, "drain"), expected([0, 1, 3]));
  assert.deepEqual(controls.patch(2, "drain"), expected([1, 2, 3]));
  assert.deepEqual(controls.patch(1, "cancel"), expected([3]));
  assert.deepEqual(controls.patch(3, "cancel"), expected([1]));
  assert.equal(controls.patch(1, "drain"), null);
  assert.equal(controls.patch(2, "cancel"), null);
  assert.equal(controls.patch(4, "drain"), null);
  assert.deepEqual(detail.egress_runtime.draining_indexes, [1, 3]);
  const last = mix([1]);
  assert.deepEqual(proxyExitControls(last.detail, last.snapshot).patch(1, "cancel"), expected([]));
});

test("removal requires a drained, removable index and preserves the latest detail order and values", () => {
  const { detail, snapshot } = mix([0, 1, 2], [0, 1]);
  detail.egress_runtime.revision = "rev-B";
  snapshot.exits.reverse();
  const controls = proxyExitControls(detail, snapshot);
  const [pool, manual, other, remaining] = detail.multi_proxy.proxies;
  const expected = (proxies) => ({ expected_revision: "rev-B", multi_proxy: { enabled: true, proxies } });
  assert.deepEqual(controls.patch(0, "remove"), expected([manual, other, remaining]));
  assert.deepEqual(controls.patch(1, "remove"), expected([pool, other, remaining]));
  assert.equal(controls.patch(2, "remove"), null);
  assert.equal(controls.patch(3, "remove"), null);
  assert.equal(detail.multi_proxy.proxies.length, 4);
});

test("new traffic capacity excludes draining and unavailable exits, but counts their live occupancy", () => {
  const { detail, snapshot } = mix([1, 3], [3]);
  snapshot.exits[2].available = false;
  snapshot.exits[1].occupied = 2;
  const totals = proxyMonitorTotals(rowsFor(snapshot.exits));
  assert.equal(totals.capacity, 3);
  assert.equal(totals.occupied, 2);
  const controls = proxyExitControls(detail, snapshot);
  assert.equal(controls.patch(0, "drain"), null);
  assert.equal(controls.canRemove(3), true);
  snapshot.exits[0].available = false;
  const isolated = proxyExitControls(detail, snapshot);
  assert.equal(isolated.patch(3, "remove"), null);
  assert.deepEqual(isolated.patch(1, "cancel").draining_indexes, [3]);
  const rows = rowsFor([exit(0), exit(1), exit(2), exit(3), exit(4, { draining: true, success_60s: 2 })]);
  assert.equal(compactProxyRows(rows)[0].index, 4);
});

test("missing, legacy, incomplete and misaligned samples cannot enable writes", () => {
  assert.equal(proxyExitControls(), null);
  assert.equal(proxyExitControls(mix().detail), null);
  for (const mutate of [
    ({ detail }) => delete detail.egress_runtime,
    ({ detail }) => { detail.egress_runtime.revision = " "; },
    ({ detail }) => { detail.multi_proxy.enabled = false; },
    ({ detail }) => delete detail.egress_runtime.draining_indexes,
    ({ detail }) => { detail.egress_runtime.removable_indexes = [4]; },
    ({ detail }) => { detail.egress_runtime.draining_indexes = [1, 1]; },
    ({ snapshot }) => { snapshot.exits = null; },
    ({ snapshot }) => { snapshot.exits = []; },
    ({ snapshot }) => snapshot.exits.pop(),
    ({ snapshot }) => { snapshot.exits[1].index = 2; },
    ({ snapshot }) => { snapshot.exits[2].index = -1; },
    ({ snapshot }) => { snapshot.exits[0].proxy_id = 16; },
    ({ snapshot }) => { snapshot.exits[1].proxy_id = 31; },
    ({ snapshot }) => { snapshot.exits[1].endpoint = "other.example:1080"; },
    ({ snapshot }) => { snapshot.exits[1].concurrency = 6; },
    ({ snapshot }) => { snapshot.exits[1].draining = false; },
    ({ snapshot }) => delete snapshot.exits[2].draining,
  ]) {
    const fixture = mix([1]);
    mutate(fixture);
    assert.equal(proxyExitControls(fixture.detail, fixture.snapshot), null, String(mutate));
  }
});

test("lists never read details, dialogs refresh on demand and while an external drain is active", async () => {
  let data = mix();
  const reads = [];
  const source = {
    getAccountProxyMonitor: async () => ({ accounts: { 42: data.snapshot } }),
    getAccount: async id => { reads.push(id); return data.detail; },
  };
  const signal = new AbortController().signal;
  const list = createProxyMonitorReader(source, [41, 42]);
  await list(signal, true);
  assert.deepEqual(reads, []);
  const read = createProxyMonitorReader(source, [41, 42], 42);
  assert.equal((await read(signal)).detail, data.detail);
  assert.equal((await read(signal)).detail, undefined);
  await read(signal, true);
  assert.deepEqual(reads, [42, 42]);
  data = mix([1]);
  await list(signal);
  assert.equal((await read(signal)).detail, data.detail);
  data = mix([1], [1]);
  assert.deepEqual((await read(signal)).detail.egress_runtime.removable_indexes, [1]);
  data = mix();
  assert.equal((await read(signal)).detail, data.detail);
  assert.equal((await read(signal)).detail, undefined);
  assert.equal(reads.length, 5);
});

test("a missing snapshot and legacy detail stay read-only until a matching manual refresh", async () => {
  const { detail, snapshot } = mix();
  const source = {
    getAccountProxyMonitor: async () => ({ accounts: {} }),
    getAccount: async () => ({ ...detail, egress_runtime: undefined }),
  };
  const signal = new AbortController().signal;
  const read = createProxyMonitorReader(source, [42], 42);
  const first = await read(signal);
  assert.equal(proxyExitControls(first.detail, first.snapshots[42]), null);
  source.getAccountProxyMonitor = async () => ({ accounts: { 42: snapshot } });
  source.getAccount = async () => detail;
  const sample = await read(signal);
  assert.equal(sample.detail, undefined);
  assert.equal(proxyExitControls(first.detail, sample.snapshots[42]), null);
  const refreshed = await read(signal, true);
  assert.equal(proxyExitControls(refreshed.detail, refreshed.snapshots[42]).canDrain(0), true);
});

test("a failed or wrong-account detail invalidates controls and an aborted read cannot publish a stale sample", async () => {
  const { detail, snapshot } = mix([1]);
  let resolve;
  const source = {
    getAccountProxyMonitor: async () => ({ accounts: { 42: snapshot } }),
    getAccount: async () => { throw new Error("fixture"); },
  };
  const read = createProxyMonitorReader(source, [42], 42);
  const controller = new AbortController();
  assert.deepEqual(await read(controller.signal), { snapshots: { 42: snapshot }, detail: null });
  source.getAccount = async () => ({ ...detail, id: 41 });
  assert.equal((await read(controller.signal)).detail, null);
  source.getAccount = () => new Promise(done => { resolve = done; });
  const old = read(controller.signal);
  controller.abort();
  source.getAccount = async () => detail;
  assert.equal((await read(new AbortController().signal)).detail, detail);
  resolve(mix().detail);
  await assert.rejects(old, { name: "AbortError" });
});

test("only a structured scheduler 409 supplies the monitor conflict message", async (t) => {
  const storage = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", { configurable: true, value: { getItem: () => null } });
  t.after(() => {
    if (storage) Object.defineProperty(globalThis, "localStorage", storage);
    else delete globalThis.localStorage;
  });
  const reason = "出口仍有请求占用，请稍后重试。";
  const body = JSON.stringify({ error: reason });
  const responses = t.mock.method(globalThis, "fetch", async () => { throw new Error("unexpected request"); });
  for (const [status, text, expected] of [
    [409, body, { kind: "conflict", message: reason }],
    [409, "", { kind: "conflict" }],
    [409, "raw response", { kind: "conflict" }],
    [409, JSON.stringify({ error: "  " }), { kind: "conflict" }],
    [409, JSON.stringify({ error: { message: reason } }), { kind: "conflict" }],
    [500, body, { kind: "saveFailed" }],
  ]) {
    responses.mock.mockImplementationOnce(async () => new Response(text, { status }));
    await assert.rejects(api.updateAccountScheduler(42, {}), (error) => {
      assert.deepEqual(proxyMonitorSaveError(error), expected);
      return true;
    });
  }
  assert.deepEqual(proxyMonitorSaveError(new Error(reason)), { kind: "saveFailed" });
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
