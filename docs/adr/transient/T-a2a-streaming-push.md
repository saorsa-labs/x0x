# T-a2a-streaming-push: A2A-over-x0x streaming and push notifications

- **Status:** Proposed
- **Target slot:** A01
- **Date:** 2026-12-21
- **Decision owners:** David Irvine
- **Reviewers:** pending
- **Supersedes:** none
- **Superseded by:** none
- **Related:** #112, v0.67 item 7.7, ADR 0017 (slot A01), `docs/design/a2a-over-x0x-binding.md`

## Context

`src/a2a/binding.rs` previously shipped only unary A2A-over-x0x request/response
correlation (`message/send`, `tasks/get`, `tasks/cancel`). Async tasks required
clients to poll `tasks/get`, and the served Agent Card at
`GET /.well-known/agent-card.json` kept `capabilities.streaming` and
`capabilities.pushNotifications` at `false`.

## Decision

Implement `message/stream`, `tasks/resubscribe`, and
`tasks/pushNotificationConfig/{set,get,delete}` over the existing `a2a/1` DM
envelope without bumping `X0X_BINDING_VERSION` and without allocating any new
capability bit (bit 30 remains reserved and untouched; bit 31 is unused).

### Wire changes (additive, backward compatible)

- New optional members on `BindingEnvelope`, all
  `#[serde(default, skip_serializing_if = "Option::is_none")]`:
  - `seq: Option<u64>`
  - `stream: Option<bool>`
  - `taskId: Option<String>`
  Unary `request` and `response` envelopes omit all three fields, keeping
  unary serialization byte-identical to v0.65/v0.66.
- New string `kind` values: `"stream"`, `"stream-end"`, `"stream-cancel"`,
  `"push"`.
- `"push"` carries an ML-DSA-65 signed `SignedPushPayload` (domain
  `x0x-a2a-push-v1\0`) bound to the sender's `AgentId`.

### Compatibility analysis

- **Old sender -> new receiver:** v0.65/v0.66 `a2a/1` envelopes omit `seq`,
  `stream`, and `taskId`; they deserialize as `None` and follow the unchanged
  unary path.
- **New sender -> old receiver:** v0.65/v0.66 receivers ignore unknown JSON
  members and skip unknown `kind` values (`stream`, `stream-end`,
  `stream-cancel`, `push`) without error or misdelivery. A new client sending
  `message/stream` (`kind: "request"`) to an old server receives JSON-RPC
  `-32601` (or times out), surfaced via
  `BindingError::should_fallback_to_tasks_get()`.
- **Capability gating:** no new capability bit is needed because `a2a/1`
  already specifies unknown-kind skipping and unknown-member ignoring.

### Security invariants

- All stream openings, resubscriptions, cancellations, and push config CRUD
  require `DirectMessage.verified == true` and task ownership (`-32005`
  otherwise).
- `x0x://agent/` push targets must match the task owner.
- `x0x://topic/` push targets must stay under `a2a.push.<taskId>`.
- HTTP webhook callbacks are SSRF-guarded against loopback, private, link-local,
  CGNAT, multicast, documentation, reserved, and IPv4-mapped/NAT64/6to4/Teredo
  embedded addresses, `localhost`/`*.local`, embedded credentials, redirects,
  and non-HTTPS schemes (loopback HTTP requires explicit opt-in via
  `PushPolicy::allow_insecure_loopback`).
- Inbound `a2a/1` stream/push control envelopes classify as `protocol/a2a`
  (`Ephemeral`) in history and surface locally on `GET /events` (SSE) and
  `GET /ws` only after verification and trust checks.

## Consequences

`GET /.well-known/agent-card.json` flips `capabilities.streaming` and
`capabilities.pushNotifications` to `true`. Local consumers receive pushed
events (`a2a.stream`, `a2a.stream_end`, `a2a.push`) over existing SSE/WebSocket
surfaces without polling timers. Large-artifact transfer remains deferred.

## Validation

- Unit tests: legacy v0.65 decode, unary field omission, unknown-kind skip,
  stream reordering/dedupe/gap/auth refusals, SSRF/topic/agent validation,
  ML-DSA-65 push signing/tamper detection, webhook auth headers, local event
  bridge filtering, history classification, and Agent Card flags.
- Loopback QUIC integration tests (`tests/a2a_binding_integration.rs`): ordered
  stream to terminal, resubscribe replay + live tail, unauthorized subscriber
  refusal, verified DM push + credential redaction + SSRF rejection, and old
  peer `-32601` fallback error.
