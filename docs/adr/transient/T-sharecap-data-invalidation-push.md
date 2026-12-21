# T-sharecap-data-invalidation-push: ShareCap::Data invalidation push

- **Status:** Proposed
- **Target slot:** A03
- **Date:** 2026-12-21
- **Decision owners:** David Irvine
- **Reviewers:** Claude, Codex, Neon
- **Supersedes:** none
- **Superseded by:** none
- **Related:** #1094, A04, A10

## Context

`ShareCap::Data` (#1094 slices D1 and D2) lets a grantee read and write a group KV store held open on a granted agent over `/grants/data/:agent/:group/:store` without replicating the store locally. Prior to v0.67, grantees received no push notification when the grantor's copy of a granted store mutated (`put`, `delete`, or self-keyed quota eviction), forcing grantee clients to poll `/grants/data/*` in violation of the standing push/wake rule.

## Decision Drivers

- All channels must be push/wake; grantee agents and applications must re-read `/grants/data/*` only when notified and never need to poll.
- Bidirectional wire compatibility with v0.65 and v0.66 peers in both directions (`old -> new` and `new -> old`), using zero new capability bits (and never bit 30, reserved for #2373).
- An old grantee must never display an invalidation frame as a user DM, enqueue it as a stranger DM request, or record it in durable DM history.
- Bounded fan-out and rate on the grantor, immediate stop on grant revocation or expiry, cryptographic grantor binding on the grantee, and zero leakage of store values or key names in invalidation frames.

## Considered Options

1. Allocate a new route-gated capability bit (bit 31) and a new DM prefix. Rejected: consumes the last bit below 32 unnecessarily when `x0x-data-reply-v1\0` (`DATA_READ_V1`, bit 20) already owns a non-durable typed route on all data-capable peers.
2. Combine explicit opt-in (`watch: true`) on `DataReadRequest` / `DataWriteRequest` with carrying `DataChangedNotice` (`"kind": "data_changed"`) under `DATA_READ_REPLY_DM_PREFIX` (`x0x-data-reply-v1\0`). Chosen: double-belted backward compatibility with no new capability bit and no protocol version bump.

## Decision

### Wire format and capability gating

1. **Grantee opt-in on data access requests:** `DataReadRequest` (`x0x-data-read-v1\0`) and `DataWriteRequest` (`x0x-data-write-v1\0`) gain an additive optional field `watch: Option<bool>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`). `DataReadReply` (`x0x-data-reply-v1\0`) gains `watch_registered: Option<bool>`, omitted whenever `watch` was not requested.
2. **Invalidation notice frame:** When an opted-in grantee is authorized for `(group, store)`, the grantor registers `(grantee_agent, grantee_machine)` in a bounded watch table (`256` watched stores max, `64` watchers per store max, LRU-evicted). On store mutation (`put`, `delete`, or self-keyed eviction, driven by `Agent::subscribe_kv_changes`), an event-driven coalescer (200 ms merge window, 1 000 ms minimum interval per store) re-evaluates `share_grant_access_nonblocking` for each watcher. Expired, revoked, or blocked watchers are pruned without sending (`Busy` retains the watcher and reschedules after the per-store minimum interval); active watchers receive a `DataChangedNotice` prefixed with `x0x-data-reply-v1\0`:
   ```json
   {"kind":"data_changed","grant_id":"<64-hex>","group_id":"<group>","store_id":"<store>","revision":1}
   ```
   The frame carries no store values and no key names, and reuses `CapabilityRegistry::DATA_READ_V1` (bit 20).

### Bidirectional compatibility analysis

- **New grantee -> old grantor:** v0.65/v0.66 `DataReadRequest` and `DataWriteRequest` do not set `deny_unknown_fields`; serde ignores `"watch":true` and returns a normal `DataReadReply` (`watch_registered: None`). The grantee continues serving explicit on-demand reads and writes.
- **Old grantee -> new grantor:** v0.65/v0.66 requests omit `watch`, decoding as `watch: None`. The grantor registers no watch, omits `watch_registered` from the reply (byte-identical to v0.66), and sends zero invalidation frames to that grantee.
- **Defense in depth on `x0x-data-reply-v1\0`:** Even if a v0.65/v0.66 daemon ever received a `DataChangedNotice` (for instance after a downgrade on the same agent key), `DATA_READ_REPLY_DM_PREFIX` is already in `PRODUCTION_TYPED_DM_PREFIXES` and routed by `with_typed_payload_route` to `run_data_read_consumer`, bypassing generic `/direct/events`, `dm_requests`, and `history.db`. On v0.65/v0.66, `DataReadReply::decode` rejects the JSON (missing `request_id` and `status`) and drops it silently.

### Grantee verification and local push surfaces

On receipt of a transport-verified (`typed.verified`) `DataChangedNotice`, the grantee checks per-sender inbound rate limits, verifies that `grant_id` matches a held `Received` `ShareGrant` active at `now`, verifies `grant.agents.contains(&sender)` and a matching `ShareCap::Data { group, store, .. }`, rejects blocked/mismatched contacts and revoked grants/agents/machines/bindings (or `revocation_resync_required`), and enforces strictly increasing `revision` per `(grant_id, agent_id, group_id, store_id)`. Accepted notices are retained (latest revision per key, up to 256 entries, re-checked for live grant validity at replay time) and pushed as `grant.data_changed` (`{grant_id, agent_id, group_id, store_id, revision, received_at}`) across:

- `GET /events` (live + `?backfill=N` before `live`, with lag `resync` for `"grant.data_changed"`),
- `GET /ws` (`WsOutbound::GrantDataChanged`, live + `?backfill=N` and group-topic `subscribe` `backfill`, with `resync` stream `"grant.data_changed"`),
- `GET /rider/events` (live + `?backfill=N`, scoped to riders carrying `scratch:read` or `scratch:read_write` whose live granted `groups` include `group_id` for `store_id == "scratch"`),
- `[[notify.webhook]]` (`events` selector `"grant.data_changed"` or `"grant"`, fast lane with SQLite deduplication and retained cursor backfill).

## Consequences

Grantee agents and UIs re-read `/grants/data/:agent/:group/:store` reactively on `grant.data_changed` and reconcile missed invalidations on reconnect via `?backfill=N` without polling. Watch state is in-memory and re-established automatically on the grantee's first read or write after a grantor restart.

## Validation

- Unit tests verifying bidirectional wire compatibility between v0.66 (`LegacyDataReadRequest`, `LegacyDataWriteRequest`, `LegacyDataReadReply`) and v0.67 structs, and confirming `DataChangedNotice` classifies `Ephemeral` (`protocol/data_access`).
- Behavioural tests covering store mutation (`put`, `delete`, self-keyed eviction) -> active grantee receives notice -> `grant.data_changed` emitted on `/events`, `/ws`, scoped `/rider/events`, and webhooks; `?backfill=N` replay and live deduplication; revoked and expired grants receiving nothing; forged notices from non-grantors or wrong stores ignored; unopted legacy grantees receiving nothing; and 200 ms burst coalescing plus 1 s per-store rate capping.
