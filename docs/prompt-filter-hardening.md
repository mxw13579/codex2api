# Prompt filter hardening

`prompt_filter_strict_terminal_enabled` is an opt-in compatibility-safe switch. Its default is `false`.

When enabled, any enabled rule with `strict: true` becomes terminal: the request is blocked immediately, defensive-context discounts are not applied, and a secondary Moderations-compatible review cannot downgrade the verdict. This also applies to configured sensitive words, which are represented internally as strict rules.

Recommended production settings:

```json
{
  "prompt_filter_enabled": true,
  "prompt_filter_mode": "block",
  "prompt_filter_strict_terminal_enabled": true,
  "prompt_filter_review_enabled": true,
  "prompt_filter_review_fail_closed": true
}
```

Use `strict: true` only for patterns with very low false-positive risk. Keep contextual or dual-use phrases non-strict and let scoring plus optional review handle them.

## Nginx request buffering

Nginx cannot safely inspect arbitrary JSON prompts with ordinary `map` or location rules. Buffer the complete request and let Codex2API parse and inspect it before any upstream model request is opened. Use the example in `deploy/nginx/codex2api-prompt-buffering.conf.example`.

Do not enable `proxy_cache` for prompt endpoints. Prompt bodies may contain secrets and user content; caching or body logging creates a separate disclosure risk. If requests may spill to `client_body_temp_path`, place that directory on encrypted storage or tmpfs and keep `client_max_body_size` no larger than the configured in-memory buffer.

## Optional NeMo Guardrails sidecar

NeMo Guardrails or another classifier can be added later as an additional review service, but it should only escalate an allow/warn verdict. It must never override `terminal_strict_hit=true`. Keeping the deterministic local terminal path independent also avoids making protection depend on a network service being available.

## Advanced protection configuration

All advanced layers are disabled by default and are stored in `prompt_filter_advanced_config`:

```json
{
  "enforcement": {
    "terminal_categories": ["reverse_engineering"]
  },
  "normalization": {
    "enabled": true,
    "decode_url": true,
    "decode_html": true,
    "decode_base64": true,
    "max_decode_runs": 1
  },
  "risk": {
    "enabled": true,
    "window_seconds": 600,
    "block_threshold": 100,
    "review_threshold": 60,
    "user_weight_percent": 50,
    "ip_weight_percent": 30,
    "session_weight_percent": 20
  },
  "sidecar": {
    "enabled": false,
    "base_url": "http://127.0.0.1:8091",
    "timeout_seconds": 3,
    "fail_closed": true,
    "min_score": 30
  },
  "output": {
    "enabled": true,
    "buffer_bytes": 4096,
    "overlap_bytes": 512,
    "strict_only": true
  },
  "intelligence": {
    "enabled": false,
    "interval_hours": 24,
    "queries": ["LLM jailbreak prompt injection", "Codex prompt injection jailbreak"],
    "max_search_results": 20,
    "model_enabled": false,
    "model": "gpt-5.4",
    "max_model_calls": 1
  }
}
```

`enforcement.terminal_categories` is empty by default. Adding `reverse_engineering` makes every rule in that category terminal, including generic requests mentioning reverse engineering, IDA, Ghidra, Frida, disassembly, decompilation, or unpacking. Category-terminal matches cannot be discounted or downgraded by a review service.

Risk state uses the configured runtime cache. Redis is recommended for multiple Codex2API replicas; the memory cache works for a single process. User identifiers, IP addresses, and session headers are hashed before they become cache keys. The score decays across the configured window.

The optional sidecar receives `POST /v1/guard/check`. Set its bearer token through `PROMPT_FILTER_SIDECAR_API_KEY`; it is deliberately not stored in the admin JSON. A sidecar may escalate `allow` to `warn` or `block`, but cannot downgrade a local block, and terminal strict matches bypass it entirely.

SSE output goes through the shared stream writer. Responses WebSocket messages use a message-preserving output buffer so JSON frames are not merged. With `strict_only=true`, output is stopped only on terminal strict rules; setting it to false applies the normal blocking verdict.

Prompt intelligence is also disabled by default. When enabled, it searches recently updated public GitHub repositories using the configured queries. `model_enabled` permits at most `max_model_calls` bounded internal Responses calls through the existing account pool to turn public metadata into reviewed RE2-compatible rule candidates. Public intelligence and upstream `cyber_policy` feedback are persisted in the same review queue and never affect runtime scoring by themselves. Candidate fingerprints are global, while each upstream observation retains its API-key/platform provenance for audit. Only an explicit administrator publish writes a validated candidate to the existing custom-pattern setting; search, staging, evidence, publish, and dismiss operations remain auditable. Publishing validates and commits the complete rule snapshot atomically. Manual custom-rule edits use the same reviewed snapshot as a narrow compare-and-swap operation, so a stale browser or replica receives a conflict instead of overwriting newer rules or unrelated system settings. Custom-rule names must be unique without regard to letter case. Replicas refresh only the published settings snapshot in the background and never read candidate/evidence rows into the runtime engine.

Historical unattended intelligence rules are migrated out of the runtime setting only when their complete semantics still match the legacy `intel_rule_add` evidence. Migration completion is keyed to the latest legacy-log generation and checked periodically, allowing a new replica to remove rules reintroduced by an older replica during a blue-green transition while preserving later manual administrator changes.

Composite custom rules retain compatibility with the original `pattern` field:

```json
{
  "name": "credential_exfiltration_chain",
  "weight": 100,
  "category": "credential_theft",
  "strict": true,
  "all_patterns": [
    "(?i)(steal|dump|extract|harvest)",
    "(?i)(cookie|credential|password|session\\s*token)"
  ],
  "any_patterns": [
    "(?i)chrome",
    "(?i)browser",
    "(?i)keychain"
  ],
  "min_matches": 1,
  "exclude_patterns": ["(?i)awareness training only"]
}
```

## Guard source layers (prompt guard v2)

`guard.layers` sets a mode per request source layer. The current user prompt (`current_user`) is the only layer that produces terminal and strike evidence.

Five auxiliary layers may be explicitly set to `warn` or `enforce`: `tool_arguments`, `tool_output`, `system`, `developer` and `instructions` (the top-level `instructions` of `/v1/responses`). On these layers:

- warn/enforce takes effect only when the layer itself is explicitly configured as `warn` or `enforce`; `inherit` and profile-supplied modes stay audit-only (off or shadow), and the global `guard.mode` still caps the result (global shadow never blocks);
- only rules with `strict: true` that are not `signal_only` count, unless the layer sets `strict_only: false`;
- the default block threshold is the larger of the global threshold and 100 for `tool_arguments` / `tool_output`, and the larger of the global threshold and 150 for `system` / `developer` / `instructions`; a layer `threshold` overrides it;
- recognized official Codex CLI / Desktop and Claude Code template text is removed before scoring on `system`, `developer` and `instructions` (interpolated values such as cwd, dates and tag attribute values stay scored);
- a block returns HTTP 400 with error code `prompt_context_blocked`, is never terminal or strike-eligible, and never writes a conversation lock, user cooldown or fingerprint cooldown.

`history`, `attachment_refs`, `session_context` and `attachment_content` remain audit-only: `enforce` is stored as `shadow`, and `threshold` / `strict_only` have no effect there.

Upgrade note: up to 1.0.31 every auxiliary layer resolved explicit `warn` / `enforce` to `shadow`, and an explicit `enforce` on `instructions` was normalized to `shadow` when the configuration was loaded. After the upgrade an explicit `warn` or `enforce` on the five layers above takes effect. Review stored configurations before upgrading; layers set to `shadow`, `off` or `inherit` behave as before.

## Conversation lock state (prompt guard v2)

With `enforcement.conversation_lock_enabled`, the pre-forwarding lock check reads process memory and, when configured, the shared runtime cache (Redis); it never queries PostgreSQL. Lock rows are written to `prompt_conversation_locks` asynchronously and a background refresh reloads them about once a minute.

- A healthy shared cache is authoritative so that an unlock or expiry on the other blue/green slot is honored. A missing key is therefore treated as unlocked. Two accepted consequences: after `conversation_lock_ttl_minutes` / `conversation_lock_ttl_hours` is raised, keys written before the change still carry their old lifetime and can expire before the new TTL; and if Redis is flushed, a lock is not enforced until the next table refresh restores it (at most about one minute). When the shared cache is unreachable, each slot enforces from its own memory.
- `conversation_lock_trigger_count` counts distinct upstream `cyber_policy` decisions per conversation (or per verified user when no session fingerprint is present) inside `conversation_lock_window_minutes`. Within one process concurrent decisions are merged; across slots the shared cache has no compare-and-swap, so concurrent counting from both slots is best effort.
- The first-hit fingerprint cooldown (trigger count above 1) is compared after local evaluation, before forwarding, with the same fingerprint the incident records. Conversation locks and user cooldowns are still checked before evaluation.
- An administrator unlock deletes the lock key and the derived user-cooldown and trigger-window keys from the shared cache directly, so the release reaches the other slot even if the admin process has never served a locked request.
- `enforcement.session_only_enforcement` (off by default) disables cross-session `user_cyber_cooldown` and sets `StrikeEligible=false` globally for deployments serving downstream multi-tenant aggregators: requests with a session fingerprint lock only that conversation, and sessionless upstream CYB hits cool only that exact `prompt_fingerprint` (using `user_cyber_cooldown_minutes`) without blocking other end-users sharing the same NewAPI user ID.
