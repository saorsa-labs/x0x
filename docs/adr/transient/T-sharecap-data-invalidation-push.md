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
2. **Watch:** an authorized request with `watch: true` registers the grantee for `(group, store)`, at most 64 grantees per store and 256 stores. With no room, watches whose grant ended are removed; if there is still none, the reply says `watch_registered: false`. No live watch is evicted. A later request without `watch` ends the watch, because it comes from a daemon that cannot read notices. A watch registers even when the store is not open at that moment, so the grantee hears when it changes.
3. **Invalidation notice frame:** on a store change (`put`, `delete`, self-keyed eviction or merged record, from `Agent::subscribe_kv_changes`), a coalescer (200 ms merge window, at most one flush per store per second) evaluates each watcher and sends a `DataChangedNotice` prefixed with `x0x-data-reply-v1\0`:
   ```json
   {"kind":"data_changed","grant_id":"<64-hex>","group_id":"<group>","store_id":"<store>","revision":1}
   ```
   The frame carries no store values and no key names, and reuses `CapabilityRegistry::DATA_READ_V1` (bit 20).

### No silent loss

- A watch ends only when no active, unrevoked grant can cover it, or its grantee is blocked or revoked. A watcher that cannot be evaluated now (no evidence for a user grant, a revocation resync hold) is kept.
- `Busy` evaluations are retried alone; watchers that were already told are not sent the notice again.
- A notice that is not acknowledged is parked, and sent again when the grantee is seen: a fresh capability advert, a new binding, a connection, or presence. There is no retry timer.
- Watches are kept in `<data_dir>/data-watches.json`. After a restart the grantor sends each watcher one notice, so a grantee that only listens learns to re-read.
- `revision` is `max(previous + 1, Unix ms)`. The file reserves revisions one day ahead, so a restart continues above every revision sent, even if the clock went back.

### Bidirectional compatibility analysis

- **New grantee -> old grantor:** v0.65/v0.66 `DataReadRequest` and `DataWriteRequest` do not set `deny_unknown_fields`; serde ignores `"watch":true` and returns a normal `DataReadReply` (`watch_registered: None`). The grantee continues serving explicit on-demand reads and writes.
- **Old grantee -> new grantor:** v0.65/v0.66 requests omit `watch`, decoding as `watch: None`. The grantor registers no watch, omits `watch_registered` from the reply (byte-identical to v0.66), and sends zero invalidation frames to that grantee.
- **Defense in depth on `x0x-data-reply-v1\0`:** Even if a v0.65/v0.66 daemon ever received a `DataChangedNotice` (for instance after a downgrade on the same agent key), `DATA_READ_REPLY_DM_PREFIX` is already in `PRODUCTION_TYPED_DM_PREFIXES` and routed by `with_typed_payload_route` to `run_data_read_consumer`, bypassing generic `/direct/events`, `dm_requests`, and `history.db`. On v0.65/v0.66, `DataReadReply::decode` rejects the JSON (missing `request_id` and `status`) and drops it silently.

### Grantee verification and local push surfaces

On a transport-verified (`typed.verified`) `DataChangedNotice` the grantee first looks up the received grant and checks that it names the sender and the store. Only then does the notice use the per-sender rate limit (60 per 10 s) or one of 16 slots, so strangers cannot suppress a grantor. It then checks the grant window, contact trust and revocation (grant, agent, machine and binding), and requires a higher `revision` than the last one for `(grant_id, agent_id, group_id, store_id)`. The latest notice per key is retained with its sender machine (up to 256 entries), and the same checks run again at replay.

A grantor's notice that is dropped by a limit, or that cannot be verified during a revocation resync hold, causes one `resync` for `grant.data_changed` at the end of the 10 s window.

Accepted notices are pushed as `grant.data_changed` (`{grant_id, agent_id, group_id, store_id, revision, received_at}`) on:

- `GET /events` and `GET /ws`, live and with `?backfill=N` before `live`, for the durable owner token only;
- `[[notify.webhook]]` (`events` selector `"grant.data_changed"` or `"grant"`), with a `resync` item when events were lost.

Riders do not get the event. `/grants/data/*` needs the durable owner token, so a rider could not re-read the store, and the event would show it the grant id and the grantor. `scratch:read` covers the local group's scratch store, not a store on another agent.

## Consequences

Grantee agents and UIs re-read `/grants/data/:agent/:group/:store` on `grant.data_changed` or `resync`, and use `?backfill=N` on reconnect. They do not poll. A grantee that is told `watch_registered: false` gets no push from that agent.

## Validation

- Wire compatibility between v0.66 structs and v0.67 structs in both directions; `DataChangedNotice` classifies as `Ephemeral`.
- Store mutation to local event on `/events`, `/ws` and webhooks; nothing for riders and session tokens; replay on `/events?backfill=N` and `/ws?backfill=N`; one delivery when replay and live overlap.
- Grantor restart with a live grantee; an undelivered notice sent again when the grantee is seen; `Busy` retry; a kept watch without evidence; a full store.
- Stranger flood, limit overflow with one `resync`, and revoked, blocked, expired, re-pinned and forged senders.
