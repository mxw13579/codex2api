import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  accountAddFeedback,
  accountMultiProxyDraft,
  effectiveMultiProxyConcurrency,
  inheritedBaseConcurrency,
  newMultiProxyDraft,
  pastedProxyRows,
  resetFixedCountryOnChange,
  resolveMultiProxy,
  schedulerConcurrencyFields,
} from "./accountMultiProxy.ts";
import {
  buildQuickConfigSavePayload,
  canSaveQuickConfig,
  formStateFromAccount,
} from "./accountQuickConfig.ts";

const config = {
  enabled: true,
  proxies: [
    { proxy_id: 7, concurrency: 2 },
    { proxy_id: 9, concurrency: 3 },
  ],
};
const account = {
  id: 42,
  base_concurrency_override: 4,
  proxy_url: "http://proxy.example.test:8080",
};

test("manual creation starts empty, totals unique proxy IDs and omits disabled settings", () => {
  const draft = newMultiProxyDraft();
  assert.deepEqual(resolveMultiProxy(draft).fields, {});
  draft.enabled = true;
  draft.values.set(7, "1").set(9, "3").set(7, "2");
  assert.deepEqual(resolveMultiProxy(draft), { total: 5, fields: { multi_proxy: config } });
  assert.deepEqual(resolveMultiProxy({ ...draft, enabled: false }).fields, {});
  assert.deepEqual(newMultiProxyDraft(), { enabled: false, values: new Map() });
});

test("multiline and spreadsheet paste create URL-only exits without a proxy pool", () => {
  const manual = pastedProxyRows("\r\n  exit-a  \r\n\nexit-b\t 3 \nexit-c\r", "2");
  assert.deepEqual(manual, [
    { url: "exit-a", concurrency: "2" },
    { url: "exit-b", concurrency: "3" },
    { url: "exit-c", concurrency: "1" },
  ]);
  const draft = { ...newMultiProxyDraft(), enabled: true, manual };
  const resolved = resolveMultiProxy(draft);
  assert.equal(resolved.total, 6);
  assert.equal(effectiveMultiProxyConcurrency(draft, resolved, new Map(), false), 6);
  assert.deepEqual(resolved.fields.multi_proxy, {
    enabled: true,
    proxies: [
      { proxy_url: "exit-a", concurrency: 2 },
      { proxy_url: "exit-b", concurrency: 3 },
      { proxy_url: "exit-c", concurrency: 1 },
    ],
  });
  assert.deepEqual(resolveMultiProxy({ ...draft, enabled: false }).fields, {});
  assert.equal(resolveMultiProxy(draft, true).total, null);
});

test("single country is optional on add and an explicit clear on edit", () => {
  const draft = newMultiProxyDraft();
  draft.countryCode = "新加坡";
  assert.deepEqual(resolveMultiProxy(draft).fields, { proxy_country_code: "SG" });
  draft.countryCode = "";
  assert.deepEqual(resolveMultiProxy(draft).fields, {});

  const form = formStateFromAccount({ ...account, proxy_country_code: "jp" });
  assert.equal(resetFixedCountryOnChange(form.multiProxy, account.proxy_url).countryCode, "JP");
  const replacement = "http://changed.invalid";
  const changed = resetFixedCountryOnChange(form.multiProxy, replacement);
  assert.equal(changed.countryCode, "");
  assert.equal(schedulerConcurrencyFields({ ...changed, countryCode: "JP" }, 4, replacement).proxy_country_code, "JP");
  assert.equal(form.multiProxy.countryCode, "JP");
  assert.deepEqual(resolveMultiProxy(form.multiProxy).fields, {});
  form.multiProxy.countryCode = "";
  assert.deepEqual(resolveMultiProxy(form.multiProxy).fields, { proxy_country_code: "" });
  const { payload } = buildQuickConfigSavePayload(form, true);
  assert.equal(payload.proxy_country_code, "");
  assert.equal("proxy_url" in payload, false);
  assert.equal("base_concurrency_override" in payload, false);
  form.multiProxy.countryCode = "GB";
  assert.deepEqual(schedulerConcurrencyFields(form.multiProxy, 4, account.proxy_url), { proxy_country_code: "GB" });
  assert.deepEqual(schedulerConcurrencyFields(form.multiProxy, 3, ""), {
    proxy_country_code: "GB", proxy_url: null, base_concurrency_override: 3,
  });
});

test("spreadsheet countries normalize independently and stay local to each exit", () => {
  const manual = pastedProxyRows("a\t2\t 美国 \r\nb\t\tJapan\nc\t3\tgb\nd\t1\tunknown\ne\t1\t", "4");
  const draft = {
    ...newMultiProxyDraft(), enabled: true, countryCode: "HK", manual,
    values: new Map([[7, "2"]]), countries: new Map([[7, "CA"]]),
  };
  assert.deepEqual(resolveMultiProxy(draft).fields, {
    multi_proxy: { enabled: true, proxies: [
      { proxy_id: 7, concurrency: 2, country_code: "CA" },
      { proxy_url: "a", concurrency: 2, country_code: "US" },
      { proxy_url: "b", concurrency: 1, country_code: "JP" },
      { proxy_url: "c", concurrency: 3, country_code: "GB" },
      { proxy_url: "d", concurrency: 1 },
      { proxy_url: "e", concurrency: 1 },
    ] },
  });
  draft.enabled = false;
  assert.deepEqual(resolveMultiProxy(draft).fields, { proxy_country_code: "HK" });
  const original = { url: "first", concurrency: "3", countryCode: "DE" };
  assert.deepEqual(pastedProxyRows("other\t2", "3", original), [{ url: "other", concurrency: "2" }]);
  assert.deepEqual(pastedProxyRows("first\nsecond", "3", original), [
    { url: "first", concurrency: "3", countryCode: "DE" },
    { url: "second", concurrency: "1" },
  ]);
  assert.deepEqual(pastedProxyRows("first\t2\t", "3", original), [{ url: "first", concurrency: "2" }]);
});

test("country-only edits preserve mixed exit order, IDs, addresses and effective capacity", () => {
  const proxies = [
    { proxy_url: "first", concurrency: 1, country_code: "US" },
    { proxy_id: 9, concurrency: 2, country_code: "GB" },
    { proxy_url: "second", concurrency: 3 },
    { proxy_id: 7, concurrency: 4 },
  ];
  const form = formStateFromAccount({
    ...account, proxy_country_code: "SG", base_concurrency_effective: 8,
    multi_proxy: { enabled: true, proxies },
  });
  const draft = form.multiProxy;
  assert.equal(draft.manual[0].countryCode, "US");
  assert.equal(draft.countries.get(9), "GB");
  assert.deepEqual(resolveMultiProxy(draft).fields, {});
  draft.values = new Map([[7, "4"], [9, "2"]]);
  draft.countries = new Map([[7, "JP"], [9, ""]]);
  const resolved = resolveMultiProxy(draft);
  assert.equal(effectiveMultiProxyConcurrency(draft, resolved, new Map(), false), 8);
  assert.deepEqual(resolved.fields.multi_proxy.proxies, [
    proxies[0], { proxy_id: 9, concurrency: 2, country_code: "" }, proxies[2], { ...proxies[3], country_code: "JP" },
  ]);
  assert.equal(resolveMultiProxy(draft, true).total, null);
  draft.countries = new Map([[9, "GB"]]);
  draft.manual = [{ ...draft.manual[0], countryCode: "" }, { ...draft.manual[1], countryCode: "HK" }];
  const { payload } = buildQuickConfigSavePayload(form, true);
  assert.deepEqual(payload.multi_proxy.proxies, [
    { proxy_url: "first", concurrency: 1, country_code: "" }, proxies[1], { ...proxies[2], country_code: "HK" }, proxies[3],
  ]);
  assert.equal("proxy_country_code" in payload, false);
  assert.equal("proxy_url" in payload, false);
  assert.equal("base_concurrency_override" in payload, false);
});

test("blank default rows are optional but each filled exit needs a positive safe integer", () => {
  const blank = { url: "  ", concurrency: "1" };
  const draft = { ...newMultiProxyDraft(), enabled: true, manual: [blank] };
  assert.equal(resolveMultiProxy(draft).total, null);
  draft.values.set(7, "2");
  assert.equal(resolveMultiProxy(draft).total, 2);
  for (const concurrency of ["", "0", "-2", "1.5", "1e2", "9007199254740991"]) {
    draft.manual = [{ url: "exit-a", concurrency }];
    assert.equal(resolveMultiProxy(draft).total, null);
  }
  draft.manual = [{ ...blank, concurrency: "3" }];
  assert.equal(resolveMultiProxy(draft).total, null);
  draft.manual = [{ ...blank, countryCode: "US" }];
  assert.equal(resolveMultiProxy(draft).total, null);
});

test("mixed bindings retain IDs and server capacity until a manual exit changes", () => {
  const multi_proxy = {
    enabled: true,
    proxies: [
      { proxy_id: 7, proxy_url: "pool-entry", concurrency: 2 },
      { proxy_url: "exit-a", concurrency: 3 },
      { proxy_url: "exit-b", concurrency: 4 },
    ],
  };
  const form = formStateFromAccount({ ...account, multi_proxy, base_concurrency_effective: 5 });
  const draft = form.multiProxy;
  assert.deepEqual(draft.manual, [{ url: "exit-a", concurrency: "3" }, { url: "exit-b", concurrency: "4" }]);
  draft.manual = [{ url: " exit-a ", concurrency: "03" }, draft.manual[1], { url: "", concurrency: "1" }];
  assert.deepEqual(resolveMultiProxy(draft, true), { total: 9, fields: {} });
  assert.equal(effectiveMultiProxyConcurrency(draft, resolveMultiProxy(draft), new Map(), false), 5);
  draft.manual = [{ url: " exit-c ", concurrency: "3" }, draft.manual[1]];
  assert.deepEqual(buildQuickConfigSavePayload(form, true).payload.multi_proxy.proxies, [
    { proxy_id: 7, concurrency: 2 },
    { proxy_url: "exit-c", concurrency: 3 },
    { proxy_url: "exit-b", concurrency: 4 },
  ]);
  assert.equal(effectiveMultiProxyConcurrency(draft, resolveMultiProxy(draft), new Map(), false), 7);
  assert.equal(resolveMultiProxy(draft, true).total, null);
  draft.manual = [];
  assert.deepEqual(resolveMultiProxy(draft).fields.multi_proxy.proxies, [config.proxies[0]]);
});

test("manual-only bindings can be switched off, restored and edited", () => {
  const multi_proxy = { enabled: true, proxies: [{ proxy_url: "exit-a", concurrency: 2 }] };
  const draft = accountMultiProxyDraft({ ...account, multi_proxy });
  draft.enabled = false;
  assert.deepEqual(schedulerConcurrencyFields(draft, 4, account.proxy_url), {
    multi_proxy: { enabled: false, proxies: [] }, base_concurrency_override: 4, proxy_url: account.proxy_url,
  });
  draft.enabled = true;
  assert.deepEqual(schedulerConcurrencyFields(draft, 4, account.proxy_url), {});
  draft.manual = [{ url: "exit-a", concurrency: "5" }];
  assert.deepEqual(schedulerConcurrencyFields(draft, 4, account.proxy_url), {
    multi_proxy: { enabled: true, proxies: [{ proxy_url: "exit-a", concurrency: 5 }] },
  });
});

test("an enabled draft requires at least one proxy and positive integer limits", () => {
  const form = formStateFromAccount(account);
  form.multiProxy.enabled = true;
  for (const values of [
    [], [[0, "1"]], [[1, "3"], [2, "0"]], [[1, "9007199254740991"], [2, "1"]],
    ...["", "-2", "1.5", "1e2", "2x", " 3", "9007199254740992"].map((input) => [[7, input]]),
  ]) {
    form.multiProxy.values = new Map(values);
    assert.equal(resolveMultiProxy(form.multiProxy).total, null);
    assert.equal(schedulerConcurrencyFields(form.multiProxy, 4, account.proxy_url), null);
    assert.equal(canSaveQuickConfig({ status: "ready", saving: false, form, accountId: 42 }), false);
    assert.deepEqual(buildQuickConfigSavePayload(form, true), { ok: false, error: "invalid_multi_proxy" });
  }
});

test("legacy and disabled accounts retain the manual payload, including explicit clears", () => {
  const legacy = buildQuickConfigSavePayload(formStateFromAccount(account), true);
  assert.equal(legacy.ok, true);
  assert.equal("multi_proxy" in legacy.payload, false);
  assert.equal("proxy_country_code" in legacy.payload, false);
  assert.equal(legacy.payload.base_concurrency_override, 4);
  assert.equal(legacy.payload.proxy_url, account.proxy_url);
  const form = formStateFromAccount({ ...account, multi_proxy: { ...config, enabled: false } });
  assert.deepEqual(buildQuickConfigSavePayload(form, true), legacy);
  form.proxyUrl = "  ";
  form.concurrencyMode = "default";
  assert.deepEqual(buildQuickConfigSavePayload(form, true).payload, {
    ...legacy.payload, proxy_url: null, base_concurrency_override: null,
  });
});

test("unchanged multi-proxy edits omit both hidden manual fields and the binding", () => {
  const form = formStateFromAccount({ ...account, multi_proxy: config });
  form.tags = ["edited"];
  form.proxyUrl = "";
  form.concurrencyInput = "0";
  const { payload } = buildQuickConfigSavePayload(form, true);
  assert.deepEqual(payload.tags, ["edited"]);
  assert.equal("multi_proxy" in payload, false);
  assert.equal("proxy_url" in payload, false);
  assert.equal("base_concurrency_override" in payload, false);
  const reordered = { ...form.multiProxy, values: new Map([[9, "3"], [7, "02"]]) };
  assert.deepEqual(schedulerConcurrencyFields(reordered, 4, account.proxy_url), {});
});

test("enabling and editing use per-proxy limits while disabling restores the manual override", () => {
  const form = formStateFromAccount(account);
  form.multiProxy = { ...form.multiProxy, enabled: true, values: new Map([[7, "2"], [9, "3"]]) };
  form.concurrencyInput = "";
  const result = buildQuickConfigSavePayload(form, true);
  assert.equal(result.ok, true);
  assert.deepEqual(result.payload.multi_proxy, config);
  assert.equal("proxy_url" in result.payload, false);
  assert.equal("base_concurrency_override" in result.payload, false);

  const existing = formStateFromAccount({ ...account, multi_proxy: config });
  existing.multiProxy.values = new Map([[9, "6"]]);
  const edited = buildQuickConfigSavePayload(existing, true).payload;
  assert.equal("proxy_url" in edited, false);
  assert.equal("base_concurrency_override" in edited, false);
  assert.deepEqual(edited.multi_proxy, {
    enabled: true, proxies: [{ proxy_id: 9, concurrency: 6 }],
  });
  existing.multiProxy.enabled = false;
  const disabled = buildQuickConfigSavePayload(existing, true).payload;
  assert.deepEqual(disabled.multi_proxy, { enabled: false, proxies: [] });
  assert.equal(disabled.base_concurrency_override, 4);
  assert.equal(disabled.proxy_url, account.proxy_url);
  existing.proxyUrl = " http://other.example.test:8080 ";
  existing.concurrencyInput = "8";
  assert.deepEqual(buildQuickConfigSavePayload(existing, true).payload, {
    ...disabled, proxy_url: "http://other.example.test:8080", base_concurrency_override: 8,
  });
  existing.concurrencyInput = "0";
  assert.equal(buildQuickConfigSavePayload(existing, true).error, "invalid_concurrency");
});

test("missing lite manual fields are omitted until the user supplies values", () => {
  for (const multi_proxy of [undefined, config]) {
    const form = formStateFromAccount({ id: 42, multi_proxy, base_concurrency_effective: 5 });
    form.multiProxy.enabled = false;
    const { payload } = buildQuickConfigSavePayload(form, true);
    assert.equal("base_concurrency_override" in payload, false);
    assert.equal("proxy_url" in payload, false);
    if (multi_proxy) assert.deepEqual(payload.multi_proxy, { enabled: false, proxies: [] });
    form.concurrencyMode = "custom";
    form.concurrencyInput = "7";
    form.proxyUrl = account.proxy_url;
    const edited = buildQuickConfigSavePayload(form, true).payload;
    assert.equal(edited.base_concurrency_override, 7);
    assert.equal(edited.proxy_url, account.proxy_url);
  }
});

test("effective preview respects zero, excludes unavailable IDs after edits and blocks Resin", () => {
  const draft = accountMultiProxyDraft({ ...account, multi_proxy: config, base_concurrency_effective: 0 });
  const byId = new Map([[7, { enabled: true }], [9, { enabled: true, test_status: "error" }]]);
  const effective = (resin = false) => effectiveMultiProxyConcurrency(draft, resolveMultiProxy(draft), byId, resin);
  assert.equal(effective(), 0);
  draft.values = new Map([[7, "4"], [9, "3"], [11, "1"]]);
  assert.equal(effective(), 4);
  assert.equal(effective(true), 0);
  byId.get(7).enabled = false;
  assert.equal(effective(), 0);
  assert.equal(resolveMultiProxy(draft).total, 8);
});

test("disabling multi-proxy never presents its total as inherited concurrency", () => {
  const form = formStateFromAccount({ id: 42, multi_proxy: config, base_concurrency_override: null });
  form.multiProxy.enabled = false;
  assert.equal(inheritedBaseConcurrency(form.multiProxy, 5), null);
  assert.equal(buildQuickConfigSavePayload(form, true).payload.base_concurrency_override, null);
  assert.equal(inheritedBaseConcurrency(newMultiProxyDraft(), 5), 5);
  assert.equal(inheritedBaseConcurrency(undefined, 5), 5);
});

test("Resin blocks new or changed bindings even if settings arrive after enabling", () => {
  const draft = { ...newMultiProxyDraft(), enabled: true, values: new Map([[7, "2"]]) };
  assert.deepEqual(resolveMultiProxy(draft, true), { total: null, fields: {} });
  const form = formStateFromAccount({ ...account, multi_proxy: config });
  const options = { status: "ready", saving: false, form, accountId: 42, resinEnabled: true };
  assert.equal(canSaveQuickConfig(options), true);
  assert.deepEqual(schedulerConcurrencyFields(form.multiProxy, 4, account.proxy_url, true), {});
  form.multiProxy.values = draft.values;
  assert.equal(canSaveQuickConfig(options), false);
  assert.deepEqual(buildQuickConfigSavePayload(form, true, true), { ok: false, error: "invalid_multi_proxy" });
  form.multiProxy.enabled = false;
  assert.equal(canSaveQuickConfig(options), true);
  const { payload } = buildQuickConfigSavePayload(form, true, true);
  assert.deepEqual(payload.multi_proxy, { enabled: false, proxies: [] });
  assert.equal(payload.proxy_url, account.proxy_url);
  assert.equal(payload.base_concurrency_override, 4);
});

test("token imports report retained settings for updates, skips and mixed batches", () => {
  for (const counts of [
    { updated: 1 }, { duplicate: 1 }, { success: 2, updated: 1, duplicate: 3, failed: 1 },
  ]) {
    const feedback = accountAddFeedback(true, counts);
    assert.equal(feedback.key, "accounts.multiProxyRetained");
    assert.equal(feedback.type, counts.failed ? "warning" : "info");
    assert.deepEqual(feedback.values, { success: 0, updated: 0, duplicate: 0, failed: 0, ...counts });
  }
  assert.equal(accountAddFeedback(true, { success: 1 }).key, "accounts.addSuccess");
  assert.equal(accountAddFeedback(true, { failed: 1 }).type, "error");
  assert.equal(accountAddFeedback(true).key, "accounts.multiProxyNewOnly");
  assert.equal(accountAddFeedback(false, { updated: 1 }).key, "accounts.addSuccess");
});

test("both editors hide manual controls and Resin leaves the off action available", () => {
  const full = readFileSync(new URL("../pages/Accounts.tsx", import.meta.url), "utf8");
  const quick = readFileSync(new URL("../components/AccountQuickConfigSheet.tsx", import.meta.url), "utf8");
  const field = readFileSync(new URL("../components/AccountMultiProxyField.tsx", import.meta.url), "utf8");
  assert.match(full, /hidden=\{editMultiProxy\?\.enabled\}/);
  assert.match(full, /!editMultiProxy\?\.enabled && \(\s*<div[^>]*>\s*\{renderProxyInput\(\{\s*value: editProxyUrl/);
  assert.match(quick, /hidden=\{form\.multiProxy\?\.enabled\}/);
  assert.match(quick, /!form\.multiProxy\?\.enabled && \([\s\S]*?value=\{form\.proxyUrl\}/);
  assert.match(field, /disabled=\{resinEnabled && !value\.enabled\}/);
});

test("duplicate response IDs appear once and other account types keep manual concurrency", () => {
  const multi_proxy = { ...config, proxies: [...config.proxies, config.proxies[0]] };
  const draft = accountMultiProxyDraft({ multi_proxy });
  assert.deepEqual(resolveMultiProxy(draft), { total: 5, fields: {} });
  for (const flag of [
    "openai_responses_api", "grok_api", "claude_api", "antigravity_api",
    "kiro_api", "opencode_api", "agent_identity",
  ]) {
    const form = formStateFromAccount({ ...account, [flag]: true, multi_proxy });
    assert.equal(form.multiProxy, undefined);
    const { payload } = buildQuickConfigSavePayload(form, true);
    assert.equal("multi_proxy" in payload, false);
    assert.equal(payload.base_concurrency_override, 4);
  }
});
