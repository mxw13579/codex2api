# UUIDv7 identity creation times

`CODEX_IDENTITY_V2_FROM_UNIX_MS` controls the timestamp bits of the UUIDv7
identities the gateway derives for upstream requests. It is loaded once at
process startup. Invalid values prevent startup. `/health` exposes the
effective value as `codex_identity_v2_from_unix_ms`, and the startup log
prints it.

| Value | Effect |
| --- | --- |
| empty / unset | Enabled. Cutoff = `1738281600000` (2025-01-31T00:00:00Z), the end of the legacy placeholder window. |
| `0` | Legacy behavior: every derived identity uses the fixed 2025-01 placeholder time. |
| any other value in `[1, 2^48)` | Enabled with that Unix millisecond cutoff. |

## Timestamp rule

For every affected identity the timestamp is chosen as follows (the other
bits are always derived from the existing per-account / per-API-key seed):

1. If the source value is an RFC 4122 UUIDv7 whose timestamp is at or after
   the cutoff and no more than 10 minutes in the future, take that timestamp
   **shifted back** by δ (see `CODEX_IDENTITY_SOURCE_TIME` below; with `keep`
   the source timestamp is used unchanged, as in 1.0.29). δ is a
   deterministic number of milliseconds in `[60 s, 2 h)` derived from the call
   site's existing seed (which contains the upstream account) plus the source
   value, so the same conversation shows different timestamp bits on
   different accounts, and none of them equals the client's own creation
   time. If the shifted timestamp would be earlier than the cutoff, rule 2 / 3
   applies instead.
2. Otherwise, if the account's pool-join time is known, round it down to the
   UTC hour and use a deterministic instant within the hour before that, i.e.
   within `[join time - 2h, join time]`. Rounding makes the result insensitive
   to the few seconds between the in-memory join time of an account added at
   runtime and its database `created_at` loaded after a restart (only a join
   time that straddles an hour boundary differs). This does not depend on the
   current time and never lies in the future.
3. Otherwise, keep the legacy placeholder time.

With `0`, rules 1 and 2 are disabled and every identity is byte-for-byte
identical to the legacy mapping (the account-scoped cache key below is the
only exception).

Affected identities: the outbound `prompt_cache_key` (and the session header
that falls back to it), session/thread IDs and `x-client-request-id` of the
fingerprint modes, `window_id`, `context_window_id`, and the lineage fields
(`parent_thread_id`, `forked_from_thread_id`). For the `session` / `full`
fingerprint modes the account-level session ID uses rule 2 instead of the
old "pool-join time plus up to 30 days", which put new accounts' IDs in the
future. Account installation UUIDs, `turn_started_at_unix_ms` and key-only
fallbacks are unchanged.

`x-client-request-id`: when it equals the client's own thread / session ID it
takes the outbound `Thread-Id` / `Session-Id`; otherwise (1.0.30 and later) it
is derived from the upstream account plus the original value with the same
timestamp rule, instead of being forwarded verbatim. The `device`
fingerprint mode does not converge session-level identities and leaves it
untouched; with fingerprinting `off` nothing is rewritten.

Turn IDs (`codex_turn_id_scope_mode`, see `codex_turn_scope.go`) do not use
the cutoff, but a UUIDv7 turn ID follows the same source-time switch: with
`shift` its timestamp is the source timestamp minus a δ derived from the
account-scoped turn seed; with `keep` it is preserved. After the shift a
derived `turn_id` no longer equals `turn_started_at_unix_ms`, which is
intentionally left untouched.

## Source time: `CODEX_IDENTITY_SOURCE_TIME`

| Value | Effect |
| --- | --- |
| empty / unset / `shift` | Default. Rule 1 (and the account-scoped cache key and turn-ID branches below) use the source timestamp minus δ, δ ∈ `[60 s, 2 h)` from (seed, source value). |
| `keep` | 1.0.29 timestamp behavior: the source timestamp is kept exactly, so the identities this switch controls (session/thread/window, lineage fields, `prompt_cache_key`, turn IDs) are byte-for-byte identical to 1.0.29. Not covered by this switch: an `x-client-request-id` that differs from the client's thread/session ID is account-derived since 1.0.30 under either value (1.0.29 forwarded it verbatim); with `keep` that derived value keeps the source timestamp. |

Read once at startup; any other value prevents startup. The effective value is
printed in the startup log and exposed by `/health` as
`codex_identity_source_time`. The meaning of `CODEX_IDENTITY_V2_FROM_UNIX_MS`
is unchanged (`0` still selects the complete legacy placeholder mapping);
note that with `0` the account-scoped cache key branch below is shifted under
`shift`, not kept. Switching between `shift` and `keep` changes the
timestamp bits of every derived ID from a recent UUIDv7, which costs one
round of upstream prompt-cache misses. Upgrading to this version with the
variable unset is the same as switching from `keep` to `shift`: every
in-flight conversation presents new session/thread IDs and a new
`prompt_cache_key` upstream, so their upstream prompt caches all miss once,
at roughly the same time, right after the rollout. Set `keep` for the rollout
if that burst must be avoided.

## Account-scoped cache key

Independently of this switch, the outbound `prompt_cache_key` is derived once
more per upstream account at the outbound boundary (HTTP `/responses`,
`/responses/compact` and the WebSocket `response.create` frame and
handshake). The same downstream conversation therefore presents different
cache keys on different accounts. Whatever the cutoff switch, a source UUIDv7
whose timestamp is outside the legacy placeholder window (at or after
2025-01-31T00:00:00Z) and no more than 10 minutes in the future is based on
its own timestamp here: shifted back by δ (seed = account + value) under the
default `CODEX_IDENTITY_SOURCE_TIME=shift`, kept exactly under `keep`. Per-request
keys of session-less HTTP requests therefore stay "shortly before now" (never
in the future, never pushed back into the 2025-01 placeholder window) even
with `0`; a shifted value earlier than 2025-01-31T00:00:00Z, and all other
inputs, follow the rule above. Local keys (WebSocket pool keys, account
affinity) keep using the un-derived value, so connection partitioning is
unchanged.

In the `single_machine_multi_window` fingerprint mode, when the client's own
cache key is its session ID (the explicit session value equals the session the
client reports, and any `prompt_cache_key` it sent equals that session too),
the outbound `prompt_cache_key` is the converged `session-id` instead, so the
two stay byte-for-byte equal as they are for the official client. Requests
whose cache key differs from their session keep the account-scoped key above.

## Operating notes

Keep the value identical across restarts, deployments and replicas: changing
it changes derived IDs, which costs one round of upstream prompt-cache misses
and changes the session identities presented upstream. Derived values depend
on the configured value, the account's database ID and pool-join time, and,
through rule 1, on the current time: a source UUIDv7 more than 10 minutes in
the future falls back to rule 2 or 3 until the clock catches up, after which it
keeps its own time, so its derived value changes once. No mapping database is
needed for stability across restarts.

Severe client clock skew can misclassify source IDs. Opaque strings and
UUIDv4 have no creation time and use rule 2/3.
