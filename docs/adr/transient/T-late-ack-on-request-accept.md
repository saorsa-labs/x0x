# T-late-ack-on-request-accept: late durable v2 ACK when a queued stranger DM is approved

- **Status:** Proposed
- **Target slot:** A07
- **Date:** 2026-12-21
- **Decision owners:** David Irvine
- **Reviewers:** Fable, Helium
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
   - **Owed ACK.** The wire has no receipt for an ACK, so the recipient stores the owed ACK in `dm_requests.db` (`owed_late_acks`, at most 1,024 rows and 64 per sender, kept until the request's own 7-day expiry) before the first publication. The direct-send worker publishes it again on the sender's `PeerConnected`, `AgentOnline` or capability advert. No new timer: a wake inside the retry delay waits for the existing 2-second outbox tick. The delay follows the outbox retry schedule (2 s to 30 min; at most 15 s after a reconnect). A row is retired after 8 publications over a live connection or 64 attempts in all, and is dropped if the sender is revoked or blocked. Signing, revocation and pairing gates run before each publication.
   - **No history commit.** With `dm_recording = "ephemeral"` or history disabled there is no durable row. The ACK is then sent only if at least one live subscriber received the released DM. This is the one case where a v2 `Accepted` ACK states owner approval and release, not a durable commit; ADR 0030 and the `ephemeral` rule in A07 otherwise stand, and folding this record into A07 must state the exception.
   - **No connection evidence.** A stored request does not show that the sender is online. The recipient routes the ACK to the stored machine only while a current authenticated binding names that machine, and never marks the sender connected.
2. `DELETE /direct/requests/:id` sends nothing on the wire, whether or not `block_sender` is set.
3. When a durable send (synchronous `POST /direct/send` or queued `DirectSendOutbox`) receives an authenticated `queued_pending_approval` v2 ACK, the sender does not retry and does not record terminal `failed`. Instead, it records `status: "pending"` (`reason: "queued_pending_approval"`, outbound history `pending_approval`) with the attempted payload digest and authenticated recipient machine in `direct_send_outbox.db` for up to 7 days (`REQUEST_TTL_MS`). The window starts when the recipient first holds the send; a resend does not extend it. If no ACK arrives by then, or the send is the oldest past the cap of 4,096 pending approvals, the receipt and outbound history read `expired` and the sender pushes `direct_send.expired` with `reason` `approval_timeout` or `approval_evicted`. An ACK in the next 24 hours still settles the send. If `POST /direct/send` cannot store this record, history reads `ack_unknown`. Any other held send also reads `pending_approval` in history, but without this record nothing settles or expires that row.
4. When the late v2 `Accepted` ACK arrives from that exact recipient agent and pinned machine, `DirectSendOutbox::settle_late_ack` settles the outcome as `delivered_late` (or `delivered` if an obligation was still held), mirrors `delivered` to `history.db`, and pushes `direct_send.delivered` (`late: true`, `logical_id`, `request_id`, `agent_id`, `status`, `payload_digest`, `delivered_at_ms`, with no payload bytes) onto `GET /events`, `GET /direct/events`, `GET /ws`, and `GET /ws/direct`. This also holds when a later resend under the same id timed out first. A subscriber that lags gets a `resync` frame with `stream: "direct_send"` and reads the receipts of the sends it holds as `pending`.
5. **Rider sends.** A queued rider DM (`POST /rider/dm/send`) that the recipient holds for approval follows the same pending-approval record. Its `logical_id` and the sending rider's `sub_agent_id` are kept for as long as the approval is pending, including past the 24-hour outcome window and across a restart, so a late ACK on day 2 to 7 still names the rider on `direct_send.delivered` (`late: true`). When a pending approval ends as `expired` (`approval_timeout` or `approval_evicted`), the event is built like every other terminal event, so it carries the rider's `sub_agent_id` and reaches that rider on `/rider/events`. The expiry restarts the 24-hour window for the `logical_id` and rider attribution, so a late ACK in the 24 hours after the expiry still names the rider. `direct_send.failed` carries an additive `reason` (the stored failure reason, or `null`).

## Consequences

- **Wire compatibility and capability gating:** No wire schema, enum variant, or protocol version changes. No capability bit is allocated or required (bit 30 remains reserved and untouched; bit 31 is not needed).
  - *New recipient -> old v0.65/v0.66 sender:* The late frame is a standard v2 `DmBody::Ack(Accepted)` envelope. An old sender verifies the envelope, sees no open waiter in `InFlightAcks`, forwards `OrphanDurableAck` to `DirectSendOutbox::settle_late_ack`, and ignores it cleanly (or settles `delivered_late` if an earlier timeout attempt had already pinned the machine) with zero unknown-variant counters and zero state corruption.
  - *New sender -> old v0.65/v0.66 recipient:* Outbound DM wire bytes are unchanged. If the old recipient queues the DM and later approves it locally without sending a late ACK, the new sender retains `pending` (`reason: "queued_pending_approval"`) until the 7-day request TTL expires, then the receipt and outbound history read `expired`.
- **Privacy and security:** Forged late ACKs from third-party agents or unpinned machines fail envelope verification or `only_attempted` machine-pin matching and are ignored. Silent drops avoid leaking operator rejection timing.

## Validation

- End-to-end two-daemon wire tests verify synchronous and outbox sends receiving `queued_pending_approval` (never `failed`), recipient `POST /direct/requests/:id/accept`, wire late v2 ACK verification, sender `delivered_late` receipt, `history.db` `delivered` state, and `direct_send.delivered` (`late: true`) emission without payload leakage.
- Grant-release tests verify active `dm` `ShareGrant` release emits the same late v2 ACK and settles the sender.
- Drop tests verify `DELETE /direct/requests/:id` emits zero frames on both the sender inbox topic and the compatibility bus.
- Adversarial tests verify forged third-party ACKs and unpinned-machine ACKs are rejected.
- Offline tests verify that an ACK lost at accept time is published again after the sender reconnects, and that owed rows survive a restart.
- Backward-compatibility tests verify that the late frame decodes as a plain v2 `Ack(Accepted)` with zero `wire_compat` unknown-variant increments, that a sender with no pending record ignores it, and that 7-day pending-approval retention survives restarts past the 24-hour terminal-outcome prune window.
