import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { api } from "../api.ts";
import { isProxyMonitorAccount, proxyMonitorSaveError } from "../hooks/useProxyMonitor.ts";
import { buildProxyBindingContext } from "./accountProxyBinding.ts";
import {
  compactProxyRows, createProxyMonitorReader, overloadRate, proxyExitControls, proxyFailoverSummary, proxyMinuteScale, proxyMinuteTrend,
  proxyMonitorLoad, proxyMonitorRows, proxyMonitorTotals, proxySuccessBuckets, proxyTrendExits, retryShare,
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

test("monitor eligibility matches both single and multi-exit Codex accounts", () => {
  assert.equal(isProxyMonitorAccount({ id: 42 }), true);
  assert.equal(isProxyMonitorAccount(mix().detail), true);
  for (const flag of ["openai_responses_api", "grok_api", "claude_api", "antigravity_api", "kiro_api", "opencode_api", "agent_identity"]) {
    assert.equal(isProxyMonitorAccount({ ...mix().detail, [flag]: true }), false, flag);
  }
});

test("pool samples use their own IDs for probe results after reordering", () => {
  const ctx = buildProxyBindingContext({ proxies: [
    { id: 22, url: "http://second.example:1080", test_status: "success", test_location: "日本·东京", test_ip: "192.0.2.1" },
    { id: 9, url: "http://bad.example:8080", test_status: "error", test_location: "US", test_ip: "192.0.2.2" },
  ] });
  const account = { multi_proxy: { enabled: true, proxies: [{ proxy_id: 9 }, { proxy_id: 22 }] } };
  const rows = proxyMonitorRows(account, ctx, { exits: [exit(1, { proxy_id: 9 }), exit(0, { proxy_id: 22 })] });
  assert.deepEqual(rows.map(row => row.displayId), [22, 9]);
  assert.deepEqual(rows.map(row => row.country), ["JP", ""]);
  assert.deepEqual(rows.map(row => row.ip), ["192.0.2.1", undefined]);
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
  assert.equal(rows[0].manual, false);
  assert.equal(rows[1].manual, true);
  assert.equal(rows[1].proxy_id, undefined);
  assert.equal(rows[1].displayId, 22);
  assert.doesNotMatch(JSON.stringify(rows), /fixture|synthetic|:\/\/|@/);
});

test("single exits match the configured host, mask URLs and ignore stale multi-exit configuration", () => {
  const { detail, snapshot } = mix([1], [1]);
  snapshot.single = true;
  assert.equal(proxyExitControls(detail, snapshot), null);
  const url = "http://fixture:synthetic@single.example:80/path?token=synthetic";
  detail.proxy_url = url;
  detail.proxy_country_code = "JP";
  const ctx = buildProxyBindingContext({ proxies: [
    { id: 12, url, enabled: true, label: url, test_status: "success", test_location: "US", test_ip: url },
  ] });
  for (const endpoint of ["single.example:80", "", url]) {
    snapshot.exits = [exit(0, { endpoint, last_error: "overloaded", country_code: "FR" })];
    const [row] = proxyMonitorRows(detail, ctx, snapshot);
    assert.equal(row.country, "JP");
    assert.equal(row.manual, false);
    assert.equal(row.displayId, 12);
    assert.equal(row.last_error, "overloaded");
    assert.match(row.endpoint, /^single\.example(:80)?$/);
    assert.doesNotMatch(JSON.stringify(row), /fixture|synthetic|:\/\/|@|path/);
  }
  snapshot.exits = [exit(0, { endpoint: "old.example:80", country_code: "FR" })];
  const [stale] = proxyMonitorRows(detail, ctx, snapshot);
  assert.equal(stale.manual, false);
  assert.equal(stale.displayId, undefined);
  assert.equal(stale.country, "FR");
});

test("compact rows prioritize recent overloads even after a later success", () => {
  const rows = rowsFor([
    exit(0, { total_overloaded: 200 }), exit(1), exit(2), exit(3, { draining: true }),
    exit(4, { overloaded_60s: 1, errors_60s: 1 }),
    exit(5, { overloaded_60s: 3, errors_60s: 4, success_60s: 9, last_success_at: "2026-01-01T00:00:30Z" }),
  ]);
  assert.deepEqual(compactProxyRows(rows).map(row => row.index), [5, 4, 3, 0]);
  assert.equal(rows[5].index, 5);
});

test("account overload rate uses completed attempts, with missing counters distinct from zero", () => {
  const rows = rowsFor([
    exit(0, { success_60s: 1, errors_60s: 1, overloaded_60s: 1, sent_60s: 12, ws_new_60s: 3,
      peak_occupied_60s: 4, input_tokens_60s: 50, cached_tokens_60s: 30, retries_60s: 1 }),
    exit(1, { success_60s: 95, errors_60s: 3, overloaded_60s: 1, sent_60s: 100, ws_new_60s: 5,
      peak_occupied_60s: 7, input_tokens_60s: 250, cached_tokens_60s: 120, draining: true }),
  ]);
  const load = proxyMonitorLoad(rows);
  const totals = proxyMonitorTotals(rows);
  assert.deepEqual(load, { overloaded_60s: 2, sent_60s: 112, ws_new_60s: 8, input_tokens_60s: 300, cached_tokens_60s: 150 });
  assert.equal(overloadRate(load.overloaded_60s, totals.success, totals.errors), 2);
  assert.equal(overloadRate(0, 0, 0), undefined);
  assert.equal(overloadRate(0, 0, 5), 0);
  assert.equal(overloadRate(undefined, 4, 1), undefined);
  assert.deepEqual(proxyMonitorLoad(rowsFor([exit(0)])), {});
});

test("overload counters stay independent and retry share uses total sends across exits", () => {
  const rows = rowsFor([
    exit(0, { sent_60s: 5, retries_60s: 2, before_content_overloaded_60s: 3,
      committed_overloaded_60s: 1, retry_overloaded_60s: 2 }),
    exit(1, { sent_60s: 15, retries_60s: 0, before_content_overloaded_60s: 2,
      committed_overloaded_60s: 2, retry_overloaded_60s: 0 }),
  ]);
  const load = proxyMonitorLoad(rows);
  assert.deepEqual(load, {
    sent_60s: 20, retries_60s: 2, before_content_overloaded_60s: 5,
    committed_overloaded_60s: 3, retry_overloaded_60s: 2,
  });
  assert.equal(retryShare(load), 10);
  assert.equal(retryShare(proxyMonitorLoad([rows[1]])), 0);
  assert.equal(retryShare({ retries_60s: 0, sent_60s: 0 }), undefined);
  assert.equal(retryShare({ retries_60s: 2 }), undefined);
  const legacy = proxyMonitorLoad([rows[0], exit(1, { sent_60s: 3 })]);
  assert.deepEqual(legacy, { sent_60s: 8 });
  assert.equal(retryShare(legacy), undefined);
});

test("WS counters sum across exits without adding idle failed frames to read failures again", () => {
  const first = {
    ws_handshakes_60s: 8, ws_handshake_failures_60s: 1, ws_read_failures_60s: 5,
    ws_idle_failed_frames_60s: 2, ws_peer_closes_60s: 0,
  };
  const second = {
    ws_handshakes_60s: 4, ws_handshake_failures_60s: 2, ws_read_failures_60s: 3,
    ws_idle_failed_frames_60s: 1, ws_peer_closes_60s: 6,
  };
  const rows = rowsFor([exit(0, first), exit(1, second)]);
  assert.deepEqual(proxyMonitorLoad([rows[0]]), first);
  assert.deepEqual(proxyMonitorLoad(rows), {
    ws_handshakes_60s: 12, ws_handshake_failures_60s: 3, ws_read_failures_60s: 8,
    ws_idle_failed_frames_60s: 3, ws_peer_closes_60s: 6,
  });
  const partial = exit(1, { ws_read_failures_60s: 0, ws_peer_closes_60s: 0 });
  assert.deepEqual(proxyMonitorLoad([rows[0], partial]), { ws_read_failures_60s: 5, ws_peer_closes_60s: 0 });
  assert.deepEqual(proxyMonitorLoad([rows[0], exit(1)]), {});
});

test("process failover counts include only receiving exits and do not inflate recent traffic", () => {
  const rows = rowsFor([
    exit(0, { total_transport_errors: 4, total_failovers: 0, total_failover_success: 0 }),
    exit(1, { proxy_id: 31, dispatches_60s: 2, success_60s: 1, total_failovers: 3, total_failover_success: 2 }),
    exit(2, { total_failovers: 1, total_failover_success: 0 }),
  ]);
  assert.deepEqual(proxyFailoverSummary(rows), { exits: rows.slice(1), assigned: 4, success: 2 });
  assert.equal(proxyMonitorTotals(rows).assigned, 2);
  assert.equal(proxyMonitorTotals(rows).success, 1);
  assert.deepEqual(proxyMonitorLoad(rows), {});
});

test("failovers hide single, legacy and unused exits and distinguish zero successes from unknown", () => {
  const receiver = exit(1, { total_failovers: 2, total_failover_success: 0 });
  assert.equal(proxyFailoverSummary(rowsFor([receiver])), undefined);
  assert.equal(proxyFailoverSummary(rowsFor([exit(0), exit(1, { total_failovers: 0 })])), undefined);
  const rows = rowsFor([exit(0), receiver]);
  assert.deepEqual(proxyFailoverSummary(rows), { exits: [rows[1]], assigned: 2, success: 0 });
  assert.equal(proxyFailoverSummary(rowsFor([exit(0, { total_failovers: 1 }), receiver])).success, undefined);
});

test("trend options use only exit numbers and available history, preserving configuration order", () => {
  const first = [{ minute: 60, overloaded: 2 }];
  const last = [{ minute: 60, overloaded: 7 }];
  const rows = rowsFor([
    exit(3, { history: last, proxy_id: 42 }), exit(1), exit(2, { history: [] }), exit(0, { history: first }),
  ]);
  assert.deepEqual(proxyTrendExits(rows), [{ id: "E1", history: first }, { id: "E4", history: last }]);
  assert.deepEqual(proxyTrendExits([rows[0]]), []);
  assert.deepEqual(proxyTrendExits(rows.slice(1, 3)), []);
});

test("minute trends keep the latest 15 timestamps and include the partial minute", () => {
  assert.deepEqual(proxyMinuteTrend(undefined), []);
  const history = Array.from({ length: 16 }, (_, i) => ({
    minute: 1767225600 + 60 * i, sent: 12, success: 3, errors: 2, overloaded: 1,
    input_tokens: 150, output_tokens: 40, peak_occupied: 3, ws_sent: 8, http_sent: 4,
  }));
  Object.assign(history[15], { success: 0, errors: 0, overloaded: 0 });
  const trend = proxyMinuteTrend(history);
  assert.deepEqual(trend.map(point => point.minute), history.slice(1).map(point => point.minute));
  assert.deepEqual(trend[0], { ...history[1], tokens: 190, rate: 20 });
  assert.equal(trend[14].rate, undefined);
});

test("minute charts scale each reported series independently and preserve unknown and zero values", () => {
  const base = {
    sent: 40, success: 15, errors: 5, overloaded: 2, input_tokens: 200, output_tokens: 15,
    ws_sent: 30, http_sent: 10, peak_occupied: 4,
  };
  const counters = {
    retries: 7, retry_overloaded: 1, ws_reused: 24, cached_tokens: 150,
    ws_handshakes: 6, ws_handshake_failures: 2, ws_read_failures: 5,
    ws_idle_failed_frames: 3, ws_peer_closes: 0,
  };
  const history = [
    { minute: 60, ...base },
    { minute: 120, ...base, ...counters },
    { minute: 180, ...base, ws_handshakes: 0, ws_read_failures: 9 },
  ];
  const trend = proxyMinuteTrend(history);
  assert.deepEqual(trend[1], { ...history[1], rate: 10, tokens: 215 });
  assert.equal(trend[0].ws_handshakes, undefined);
  assert.equal(trend[2].ws_handshakes, 0);
  assert.equal(proxyMinuteScale(trend, "rate"), 100);
  for (const [key, peak] of Object.entries({ ...counters, ws_read_failures: 9, ws_peer_closes: 1 })) {
    assert.equal(proxyMinuteScale(trend, key), peak, key);
    assert.equal(proxyMinuteScale([trend[0]], key), undefined, key);
  }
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

function mix(draining = [], removable = [], poolOnly = false) {
  const proxies = [
    { proxy_id: 31, concurrency: 3 },
    poolOnly ? { proxy_id: 58, concurrency: 2 } : { proxy_url: "socks5://manual.example:1080", concurrency: 2 },
    poolOnly ? { proxy_id: 7, concurrency: 4 } : { proxy_url: "http://other.example:80", concurrency: 4 },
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
      ...(proxy_id !== undefined && { proxy_id }), concurrency, draining: draining.includes(index),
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

test("managed exits use the complete ID set, independent of snapshot and runtime order", () => {
  const { detail, snapshot } = mix([1, 3], [1], true);
  snapshot.exits.reverse();
  detail.egress_runtime.draining_ids.reverse();
  const controls = proxyExitControls(detail, snapshot);
  const expected = (draining_ids) => ({ expected_revision: "rev-A", draining_ids });
  assert.deepEqual(controls.patch(0, "drain"), expected([16, 31, 58]));
  assert.deepEqual(controls.patch(2, "drain"), expected([7, 16, 58]));
  assert.deepEqual(controls.patch(1, "cancel"), expected([16]));
  assert.deepEqual(controls.patch(3, "cancel"), expected([58]));
  assert.deepEqual(detail.egress_runtime.draining_ids, [16, 58]);
  detail.egress_runtime.removable_ids = [16];
  assert.equal(proxyExitControls(detail, snapshot), null);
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
    ({ detail }) => delete detail.egress_runtime.draining_ids,
    ({ detail }) => delete detail.egress_runtime.removable_ids,
    ({ detail }) => { detail.egress_runtime.draining_ids = [31]; },
    ({ detail }) => { detail.egress_runtime.removable_ids = [31]; detail.egress_runtime.removable_indexes = [0]; },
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
    ({ snapshot }) => delete snapshot.exits[0].proxy_id,
    ({ detail, snapshot }) => { detail.multi_proxy.proxies[0].proxy_id = snapshot.exits[0].proxy_id = 0; },
    ({ detail, snapshot }) => { detail.multi_proxy.proxies[0].proxy_id = snapshot.exits[0].proxy_id = 16; },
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

function mockAdminAPI(t) {
  const storage = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", { configurable: true, value: { getItem: () => null } });
  t.after(() => {
    if (storage) Object.defineProperty(globalThis, "localStorage", storage);
    else delete globalThis.localStorage;
  });
  return t.mock.method(globalThis, "fetch", async () => { throw new Error("unexpected request"); });
}

test("batch reads scope history to the open account; writes send only public fields", async t => {
  const responses = mockAdminAPI(t);
  const { detail, snapshot } = mix([1], [1]);
  detail.multi_proxy.proxies[0].extra = "not a scheduler field";
  detail.multi_proxy.proxies[2].country_code = "JP";
  const signal = new AbortController().signal;
  for (const id of [undefined, 42]) {
    responses.mock.mockImplementationOnce(async (path, init) => {
      assert.equal(path, `/api/admin/accounts/proxy-monitor?ids=41,42&observations=1${id ? "&detail_id=42" : ""}`);
      assert.equal(init.signal, signal);
      return Response.json({ accounts: { 42: snapshot } });
    });
    assert.deepEqual((await api.getAccountProxyMonitor([41, 42], signal, id)).accounts[42], snapshot);
  }
  const controls = proxyExitControls(detail, snapshot);
  for (const [index, action, payload] of [
    [3, "drain", { draining_indexes: [1, 3] }],
    [1, "cancel", { draining_indexes: [] }],
    [1, "remove", { multi_proxy: { enabled: true, proxies: [
      { proxy_id: 31, concurrency: 3 }, { proxy_url: "http://other.example:80", concurrency: 4, country_code: "JP" }, { proxy_id: 16, concurrency: 1 },
    ] } }],
  ]) {
    responses.mock.mockImplementationOnce(async (path, init) => {
      assert.equal(path, "/api/admin/accounts/42/scheduler");
      assert.equal(init.method, "PATCH");
      assert.deepEqual(JSON.parse(init.body), { expected_revision: "rev-A", ...payload });
      return Response.json({});
    });
    await api.updateAccountScheduler(42, controls.patch(index, action));
  }
  assert.equal(responses.mock.callCount(), 5);
});

test("only a structured scheduler 409 supplies the monitor conflict message", async (t) => {
  const responses = mockAdminAPI(t);
  const reason = "出口仍有请求占用，请稍后重试。";
  const body = JSON.stringify({ error: reason });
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
    const { accounts, common } = JSON.parse(readFileSync(file, "utf8"));
    for (const value of [common.cancel, common.refresh, common.loading, accounts.multiProxyRemove, accounts.multiProxyUnknownCountry]) {
      assert.ok(value?.trim(), language);
    }
    const labels = accounts.proxyMonitor;
    for (const key of ["wsHandshakes", "wsHandshakeFailures", "wsReadFailures", "wsIdleFailedFrames",
      "wsPeerCloses", "wsReused", "retryOverloadTrend", "cached", "retries", "failoverExits", "failoverTotal"]) {
      assert.ok(labels[key]?.trim(), `${language} ${key}`);
    }
    assert.match(labels.wsIdleFailedNote, /response\.failed/);
    return shape(labels);
  });
  assert.deepEqual(tw, zh);
  assert.deepEqual(en, zh);
});
