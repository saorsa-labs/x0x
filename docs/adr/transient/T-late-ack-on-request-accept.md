# T-late-ack-on-request-accept: late durable v2 ACK when a queued stranger DM is approved

- **Status:** Proposed
- **Target slot:** A07
- **Date:** 2026-12-21
- **Decision owners:** David Irvine
- **Reviewers:** Claude, Codex
- **Supersedes:** none
- **Superseded by:** none
- **Related:** A07, ADR 0030, #1109, #2007, #2454, #2470

## Context

When a verified non-trusted sender delivers a durable direct message, the recipient stores the request in `dm_requests.db` (7-day TTL) and returns a v2 policy-refusal ACK (`DmAckOutcome::RejectedByPolicy { reason: "queued_pending_approval" }`). Previously, approving that request via `POST /direct/requests/:id/accept` (or releasing it via an active `dm` share grant or `Trusted` contact promotion) committed the message locally on the recipient without sending any wire notification to the sender. In addition, the sender outbox recorded `queued_pending_approval` as terminal `failed` (`recipient_rejected`) without pinning the recipient machine, so the sender had no push notification and could not distinguish an approved request from an unapproved one.

## Decision Drivers

- Agents and UIs must receive push notifications when a queued DM is approved and must never need to poll receipts.
- Wire frames must remain two-way compatible with v0.65 and v0.66 peers with no protocol version bump and no new capability bit.
- Dropping a queued request (`DELETE /direct/requests/:id`) must stay silent on the wire so strangers gain no rejection or operator-timing oracle.
- Late ACKs must satisfy the same ML-DSA-65 agent signature, machine origin attestation, revocation, ADR-0043 pairing, and pinned-machine digest checks as existing durable v2 ACKs.

## Considered Options

1. Introduce a new control DM payload or `DmAckOutcome` variant gated on a capability bit. Rejected: existing v2 `DmBody::Ack(DmAckBody { acks_request_id, outcome: DmAckOutcome::Accepted })` frames already carry exact durable-commit semantics and require no new wire variant or capability bit.
2. Reuse the existing signed, machine-attested v2 `DmBody::Ack(Accepted)` frame on durable commit of an approved request, retain the sender's pending-approval state for the 7-day request TTL, settle via `settle_late_ack`, and push `direct_send.delivered` (`late: true`). Chosen.

## Decision

When the recipient durably commits a queued request (`POST /direct/requests/:id/accept`, active `dm` `ShareGrant` release, or durable-owner `Trusted` promotion), and the stored request has `protocol_version >= 2`, `origin_authenticated == true`, and a stored ML-DSA-65 public key matching `sender_agent_id`:

1. The recipient upgrades the `(sender_agent_id, request_id)` replay-cache entry from `queued_pending_approval` to a durable `Accepted` binding and sends an existing `DmEnvelope` (`protocol_version = 2`, `DmBody::Ack(DmAckBody { acks_request_id: request_id, outcome: DmAckOutcome::Accepted })`) signed by the recipient agent key and attested by the recipient machine key, addressed only to `sender_agent_id`.
2. `DELETE /direct/requests/:id` sends nothing on the wire, whether or not `block_sender` is set.
3. When a durable send (synchronous `POST /direct/send` or queued `DirectSendOutbox`) receives an authenticated `queued_pending_approval` v2 ACK, the sender does not retry and does not record terminal `failed`. Instead, it records `status: "pending"` (`reason: "queued_pending_approval"`, outbound history `pending`) with the attempted payload digest and authenticated recipient machine in `direct_send_outbox.db` for up to 7 days (`REQUEST_TTL_MS`).
4. When the late v2 `Accepted` ACK arrives from that exact recipient agent and pinned machine, `DirectSendOutbox::settle_late_ack` settles the outcome as `delivered_late` (or `delivered` if an obligation was still held), mirrors `delivered` to `history.db`, and pushes `direct_send.delivered` (`late: true`, `logical_id`, `request_id`, `agent_id`, `status`, `payload_digest`, `delivered_at_ms`, with no payload bytes) onto `GET /events`, `GET /direct/events`, `GET /ws`, and `GET /ws/direct`.

## Consequences

- **Wire compatibility and capability gating:** No wire schema, enum variant, or protocol version changes. No capability bit is allocated or required (bit 30 remains reserved and untouched; bit 31 is not needed).
  - *New recipient -> old v0.65/v0.66 sender:* The late frame is a standard v2 `DmBody::Ack(Accepted)` envelope. An old sender verifies the envelope, sees no open waiter in `InFlightAcks`, forwards `OrphanDurableAck` to `DirectSendOutbox::settle_late_ack`, and ignores it cleanly (or settles `delivered_late` if an earlier timeout attempt had already pinned the machine) with zero unknown-variant counters and zero state corruption.
  - *New sender -> old v0.65/v0.66 recipient:* Outbound DM wire bytes are unchanged. If the old recipient queues the DM and later approves it locally without sending a late ACK, the new sender retains `pending` (`reason: "queued_pending_approval"`) until the 7-day request TTL expires and then prunes the record cleanly.
- **Privacy and security:** Forged late ACKs from third-party agents or unpinned machines fail envelope verification or `only_attempted` machine-pin matching and are ignored. Silent drops avoid leaking operator rejection timing.

## Validation

- End-to-end two-daemon wire tests verify synchronous and outbox sends receiving `queued_pending_approval` (never `failed`), recipient `POST /direct/requests/:id/accept`, wire late v2 ACK verification, sender `delivered_late` receipt, `history.db` `delivered` state, and `direct_send.delivered` (`late: true`) emission without payload leakage.
- Grant-release tests verify active `dm` `ShareGrant` release emits the same late v2 ACK and settles the sender.
- Drop tests verify `DELETE /direct/requests/:id` emits zero frames on both the sender inbox topic and the compatibility bus.
- Adversarial tests verify forged third-party ACKs and unpinned-machine ACKs are rejected.
- Backward-compatibility tests verify an unmodified old-sender state handles the late v2 ACK bytes with zero `wire_compat` unknown-variant increments and no state corruption, and that 7-day pending-approval retention survives restarts past the 24-hour terminal-outcome prune window.
