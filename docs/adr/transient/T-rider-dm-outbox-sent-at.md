# T-rider-dm-outbox-sent-at: durable offline outbox and wire sent_at_ms for rider DMs

- **Status:** Proposed
- **Target slot:** A04
- **Date:** 2026-12-21
- **Decision owners:** David Irvine
- **Reviewers:** Claude, Codex, Neon
- **Supersedes:** none
- **Superseded by:** none
- **Related:** #1109, #2378, #2469, #2657, A07, A15

## Context

`POST /rider/dm/send` (`x0x harness dm`) previously ran a single synchronous send and returned HTTP `502` when the target daemon was offline or a transient network error occurred, leaving callers with no durable delivery path short of retry-polling. In addition, neither `RiderDmEnvelope` (`application/x0x-rider-dm+json`) nor `OwnerRiderDmEnvelope` (`application/x0x-owner-rider-dm+json`, `x0x-owner-rider-dm-v1\0`) carried a sender-authored timestamp inside the signed payload: when `DirectSendOutbox` retried a queued DM later, it built a fresh outer `DmEnvelope` with a new `created_at_unix_ms`, causing a DM queued longer than `DM_WAKE_MAX_AGE_MS` (15 minutes) to appear fresh on arrival and wake the recipient harness instead of landing inbox-only as `stale_dm`.

## Decision Drivers

- Agents must never need to retry-poll offline rider DMs; offline sends must queue durably and deliver on reconnect.
- Delayed outbox deliveries older than 15 minutes must land in `/rider/inbox` without waking the harness (`stale_dm`), while future-skewed sender clocks must never extend the 15-minute wake window.
- Every wire change must remain two-way backward compatible with v0.65 and v0.66 peers with no protocol version bump and no unnecessary capability bit allocation.
- Outbox retries of rider DMs must preserve idempotency (`logical_id`), expiry, terminal receipts, and live outbound DM allow-policy and machine-binding checks.

## Considered Options

1. Bump the DM or rider envelope version and gate on a new capability bit. Rejected: v0.65 and v0.66 decoders do not set `#[serde(deny_unknown_fields)]` on `RiderDmEnvelope` or `OwnerRiderDmEnvelope`, so an optional JSON field requires neither a version bump nor a capability bit.
2. Route retryable `POST /rider/dm/send` failures into `DirectSendOutbox` (`202 Accepted`) and carry optional `sent_at_ms` inside `RiderDmEnvelope` and `OwnerRiderDmEnvelope`. Chosen.

## Decision

1. **Additive optional `sent_at_ms` on wire envelopes.** Both `RiderDmEnvelope` and `OwnerRiderDmEnvelope` gain an optional `sent_at_ms: Option<u64>` JSON field (`#[serde(default, skip_serializing_if = "Option::is_none")]`). The serialized inner payload sits inside `DmEnvelope` AEAD ciphertext and is covered by the sender daemon's ML-DSA-65 `"x0x-dm-v1"` signature. Certificate and delegation expiry verification continue to evaluate exclusively against local `seen_at_secs`.
   A replay under a caller-supplied `logical_id` repeats the first bytes, including the first `sent_at_ms`; they come from the held outbox entry or the outbound DM history row. When DM history is off or `dm_recording = "ephemeral"`, those bytes cannot be recovered after the send, so a send with a caller-supplied `logical_id` omits `sent_at_ms`. Reuse of a `logical_id` by the same rider with a different body or target sub-agent is `409 idempotency_conflict` on the loopback, synchronous and queued paths. The same rule applies to an owner-to-rider send (`target_sub_agent_id` on `POST /direct/send`) while its DM history row is kept. Two concurrent sends of one message can stamp different `sent_at_ms` values; the first committed history row decides, and both sends use its bytes.
2. **Recipient timestamp clamping.** On inbound DM history ingest (`dm_inbox::inbound_dm_history_record`, raw-QUIC inbound history, loopback `outbound_dm_record`, and grant-released `accept_claimed_requests`), when the inner `RiderDmEnvelope` or `OwnerRiderDmEnvelope` carries a positive `sent_at_ms` (`1..=i64::MAX as u64`), `x0xd` records `min(inner_sent_at_ms, seen_at_ms)` (or `min(inner_sent_at_ms, received_at_ms)` for released `dm_requests`) as the history row's `sent_at_ms`. `0`, non-integer, negative, overflow, or absent values are ignored and leave existing behaviour unchanged.
3. **Durable outbox queueing on `POST /rider/dm/send`.** `POST /rider/dm/send` uses durable application-ACK semantics under an explicit or auto-generated `logical_id` (`auto:<uuid-v4>`). Online deliveries return `200 OK` (`outcome: "delivered"`). Explicit `deliver_until_ms` requests and retryable synchronous failures (default 24-hour horizon via `queue_on_ack_timeout_ms`; `0` opts out) enqueue the exact serialized `RiderDmEnvelope` bytes (preserving original `sent_at_ms`) into `DirectSendOutbox` and return `202 Accepted` (`outcome: "queued"`, `logical_id`, `request_id`, `deliver_until_ms`, `events_path`). Non-retryable errors (`400`, `401`, `403`, `409 idempotency_conflict`, `413`, and bound-machine mismatch `503 recipient_machine_changed`) retain their synchronous status. Before each queued retry attempt, `AgentDirectSendTransport` re-checks sender sub-agent revocation, the liveness and `dm:send` scope of the sending token family, the delegation in the queued bytes (against the local clock), and `require_owner_allows_dm`, binding delivery to the admitted machine. The token check is necessary because removing a harness (`DELETE /owner/riders/:id`) ends the token family and writes no agent revocation. A PoP refresh keeps the family live, so its queued sends continue until the delegation in their bytes expires; they then end with `delegation_expired`, because the recipient ACKs an envelope before it checks the delegation. Busy trust evidence keeps the send queued.
4. **Pushed outcomes.** The end of a queued rider DM is pushed to its sender as a `dm_outcome` event on `/rider/events`, and the last 24 hours of outcomes are sent again on connect. A rider sees only its own sends. The response no longer has `receipt_path`, because rider tokens cannot use `/direct/receipts`. A token without `inbox:read` does not learn the outcome.
5. **Isolation in the shared outbox.** A rider's `request_id` is derived from `(logical_id, sender daemon, sender sub-agent, recipient)` under its own domain-separation context, so rider ids cannot meet the ids of the owner or of another rider. The recipient sees an opaque 16-byte id as before. Quotas limit one rider to 32 sends (2 MiB) for each recipient and 128 (4 MiB) in total, and all riders together to 48 (3 MiB) and 768 (24 MiB). The outcome ledger keeps sends for 24 hours after they end, so held plus ended sends are also limited, to 512 for one rider and 2048 for all riders.
6. **Compatibility and capability gating.**
   - *Old sender (v0.65/v0.66) -> New receiver (v0.67):* `sent_at_ms` is absent, deserializes as `None`, and falls back to outer `DmEnvelope::created_at_unix_ms` (or `received_at_ms`).
   - *New sender (v0.67) -> Old receiver (v0.65/v0.66):* Neither `RiderDmEnvelope` nor `OwnerRiderDmEnvelope` uses `deny_unknown_fields`, so v0.65/v0.66 receivers ignore `"sent_at_ms"` and verify/deliver the message normally. `OwnerRiderDmEnvelope` remains gated on existing capability bit 28 (`OWNER_RIDER_DM_V1`); no new capability bit is allocated (bit 30 remains untouched).
   - *Downgrade:* the outbox database gains one nullable column (`terminal_outcomes.rider_json`) and keeps its schema version. An older binary ignores that column and the `rider_dm` option of a queued send, so it retries queued rider DMs without the sender and policy checks. Before a downgrade, let queued rider DMs drain if that matters.

## Consequences

Offline rider DMs queue durably across restarts for up to 24 hours without client retry-polling. Outbox deliveries delayed beyond 15 minutes retain their original `sent_at_ms`, stay unread in `/rider/inbox`, and emit `stale_dm` audit outcomes instead of waking the target harness late. Callers inspecting `POST /rider/dm/send` responses should read `outcome` (`"delivered"` on `200` vs `"queued"` on `202`).

- **Durable ACK on the synchronous path.** `POST /rider/dm/send` now requires the durable application ACK. A recipient with no current durable-ACK advert, which previously got a gossip-acknowledged delivery, is queued instead, or gets `502` with `--no-queue`.
- **Contact writes.** A rider send records a DM interaction. This can add an `Unknown` contact and a machine record to the owner's contact store for a target that a received grant admits. It gives no trust.
- **Replay provenance.** A replay repeats the stored bytes. After a token refresh they carry the earlier delegation. When that delegation has expired and no receipt proves delivery of those bytes, a synchronous replay sends nothing and gets `403` with `reason: "delegation_expired"`; use a new `logical_id`. With DM history off, a replay after a refresh builds different bytes and gets `409`. A replay more than 15 minutes after the first send keeps the first `sent_at_ms`, so it does not wake the recipient; use a new `logical_id` for a new wake.

## Validation

Verify offline `POST /rider/dm/send` returns `202 Accepted` (`outcome: "queued"`) with a durable outbox entry; verify that `/rider/events` pushes `delivered`, `expired` and `failed` to the sending rider only and replays them on connect; verify the rider quotas and that the owner can still queue; verify that rider, other-rider and owner `logical_id` values do not meet; verify outbox delivery preserves original `sent_at_ms` across retries; verify a queued DM delivered within 15 minutes wakes the harness while one queued longer than 15 minutes lands in `/rider/inbox` unread without waking (`stale_dm`); verify future-skewed, `0`, invalid, and absent `sent_at_ms` values; verify decode compatibility in both directions against the v0.65/v0.66 envelope struct shape; verify policy/revocation re-checks on queued rider DM retries.
