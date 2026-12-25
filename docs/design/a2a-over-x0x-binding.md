# A2A-over-x0x Transport Binding

> **Status:** Unary (§4), streaming/resubscribe (§5), and push notifications
> (§6) implemented; large-artifact transfer (§7) remains a design sketch.
> **Date:** 2026-12-21
> **Relates to:** A2A spec §5 (Protocol Binding Requirements) and §12 (Custom
> Binding Guidelines); `x0x-transport-protocol-id.md`; `a2a-agent-card-adapter.md`.

## 1. Purpose

A2A standardizes *what* agents exchange (Task / Message / Part / Artifact) and
ships three transports: JSON-RPC, gRPC, HTTP+JSON/REST. A2A §12 explicitly
permits **custom bindings**. This document defines a custom binding that carries
A2A's data model over **x0x** instead of HTTP — giving A2A peers post-quantum,
NAT-traversing, registry-free delivery while keeping A2A application semantics
unchanged.

Tagline: **"A2A semantics, x0x delivery."**

## 2. What the binding replaces vs keeps

| A2A concern | Standard HTTP binding | A2A-over-x0x binding |
|-------------|----------------------|----------------------|
| Endpoint identity | HTTPS URL | x0x `AgentId` (32-byte) |
| Transport | HTTP/SSE | x0x QUIC DM (`RawQuicAcked`) + gossip |
| Connection auth | TLS + OAuth2/OIDC/mTLS/API key | QUIC ML-DSA-65 handshake + `AgentCertificate` |
| Request/response | HTTP req/resp | Request/response correlation over DM (§4) |
| Streaming (`message/stream`) | SSE | DM stream / `RawQuicAcked` chunks (§5) |
| Push notifications | webhook POST | signed DM push or webhook POST (§6) |
| **Data model (Task/Message/Part/Artifact)** | unchanged | **unchanged** |

The A2A data model is carried inside a JSON-RPC envelope. Unary packet 1 sets
the JSON-RPC `id` to the same opaque string as the binding `corrId`; response
admission requires an exact echo (§4). Later capabilities in the table are
design targets, not a claim of complete binding conformance.

## 3. Addressing & Discovery

- An A2A-over-x0x agent is addressed by its `AgentId`, expressed as
  `x0x://agent/<base64url-card>` (the existing `AgentCard.to_link()`).
- The agent advertises this binding in its A2A Agent Card via
  `supportedInterfaces` (see `a2a-agent-card-adapter.md`), with a transport
  token such as `transport: "x0x"` and `url: "x0x://agent/<id>"`.
- Discovery uses x0x's existing mechanisms (`/agents/find/:agent_id` FOAF,
  social card exchange) — no registry, no DNS.

## 4. Unary methods (message/send, tasks/get, tasks/cancel, …)

Packet 1 carries unary request/response through `send_direct_with_config`,
preferring `RawQuicAcked` and retaining the configured delivery fallback:

```
A2A client                                   A2A server (x0x agent)
   │  DM payload = {                              │
   │    "x0xBinding": "a2a/1",                    │
   │    "corrId": "<opaque-corr-id>",                       │
   │    "kind": "request",                        │
   │    "jsonrpc": { "id": "<opaque-corr-id>", ... }│
   │  }                                           │
   ├─────── send_direct(serverAgentId) ──────────▶
   │                                              │ process; produce A2A result
   ◀────── DM { corrId, kind:"response", jsonrpc:{result|error} } ─┤
```

- Correlation: `corrId` is opaque. Peers echo it verbatim and must not parse it
  as a bare UUID. `BindingSession::call` emits `<uuid>-<call-token>` and uses
  that exact string as the JSON-RPC `id`. Every public `call` allocates a fresh
  ID; the API does not accept a caller-supplied ID for retries.
- Response admission: a pending call accepts only a response with verified
  provenance from the expected peer, literal `"jsonrpc": "2.0"`, the exact
  echoed JSON-RPC `id`, and exactly one of `result` or a well-formed `error`.
  JSON `null` is a valid result. A refused response leaves the waiter pending;
  an unverified response cannot complete a call even from the claimed peer.
  A legitimate raw response from an as-yet-unlearned peer can carry
  `verified=false` and leave the call to time out until real authenticated
  AgentId→MachineId identity evidence is available. A successful connection
  or a connected-registry route alone does not establish that evidence.
  Later discovery does not retroactively admit an already discarded response;
  the handler may already have run, so retrying can duplicate side effects.
- Lifetime: the waiter is registered before sending and removed on completion,
  send failure, timeout or cancellation. A late response without a pending
  call is ignored. This is in-flight correlation, not a durable replay cache.
- Delivery and retries: a DM ACK is not proof that the A2A handler completed.
  A timeout leaves the application outcome unknown: the request may be
  unapplied, or its side effects may already have happened without an admitted
  response. Packet 1 provides no server-side durable deduplication or
  idempotency guarantee by `corrId`; a new call, or a replayed request with the
  same ID, can duplicate side effects. Applications must decide whether an
  operation is safe to retry or provide their own idempotency mechanism.
- Max payload: 4,194,247 bytes per `MAX_DIRECT_QUIC_PAYLOAD_BYTES`; the larger-artifact mapping
  in §7 remains a future binding design.

## 5. Streaming (`message/stream`, `tasks/resubscribe`)

A2A streaming yields a sequence of `Task` / `statusUpdate` / `artifactUpdate`
events. Over x0x (same `x0xBinding: "a2a/1"` version, no new capability bit):

- Open with a `request` DM carrying `message/stream` (or `tasks/resubscribe`
  with optional `afterSeq`), the additive `"stream": true` envelope member, and
  an optional `"taskId": "<id>"`.
- The server streams only when `"stream": true` is present. A request for these
  methods without it (a v0.65/v0.66 client) is answered as unary: by the
  application's unary handler, or with `-32601` at once when there is none.
- Server validates `DirectMessage.verified == true`, assigns task IDs on the
  server (ignoring client-supplied IDs on `message/stream`), and binds each
  task to the authenticated originating `AgentId`. `tasks/resubscribe` answers
  any peer other than the task owner with `-32001`, the same as for a task that
  does not exist, and returns a
  clear `-32602` error (`data.evicted = true`) when `afterSeq` predates the
  retained replay buffer. An `afterSeq` at or above the next sequence is also
  refused with `-32602` (`data.nextSeq` gives that sequence).
- Server runs stream feeders outside the unary handler semaphore under separate
  per-peer/total stream caps, retains tasks under per-owner/total caps, and
  evicts terminal tasks after `task_retention_after_terminal`. At a cap, the
  oldest terminal task is evicted to admit a new one. A task with an
  undelivered push (§6) is kept past the retention period, and another owner's
  new tasks never evict it.
- A `stream-cancel` stops the frames, not the task, so the owner can
  resubscribe. `StreamRequestContext::subscriber_gone` tells the handler; a
  handler without detached work should return on it to release the task slot.
- A `corrId` or JSON-RPC `id` longer than 256 bytes in a stream request is
  refused with `-32600`. A task id has the same limit.
- A `stream-cancel` can arrive before the request it cancels. The server holds it
  for 60 s (64 per peer, 1,024 in total) and answers that request with an error.
  No task is created. Use a new `corrId` for each stream.
- A receiver (an embedded session or `x0xd`) answers a verified `stream` frame
  with `stream-cancel` when nothing on that agent has the `corrId` open, as after
  a restart or a lost cancel. An application that opens streams with raw DMs in
  a process that also runs a `BindingSession` gets its streams cancelled.
- A `stream` frame without `seq` is a probe: it carries no event, and a receiver
  that has the stream open ignores it. The server probes a peer's streams when
  that peer reconnects and when it reaches a stream limit, so a stream that is
  idle is also released after its subscriber is gone. A disconnect alone does not
  end a stream.
- Server emits ordered `RawQuicAcked`-preferred DMs with
  `{ "x0xBinding": "a2a/1", "corrId": "...", "kind": "stream", "seq": N, "taskId": "...", "jsonrpc": { "jsonrpc": "2.0", "result": <event>, "id": "..." } }`,
  terminated by `kind: "stream-end"` at `seq: next_seq`.
- An event with `"final": true` and state `input-required` or `auth-required`
  ends the open streams, not the task. The client resubscribes with the `seq` of
  that event to get the events that follow its answer.
- When a frame or a `stream-end` fails to send, the server keeps it and tries
  again: when the peer reconnects or sends any binding message, or after a
  backoff of 1 s to 300 s. The client drops a repeated `seq`. The server stops
  after `PushPolicy::retry_deadline` (24 h) without a successful send. The stream
  counts against the stream caps until then. If the subscriber falls behind the
  live event buffer in that time, or an event cannot be sent at all (for example
  above the DM cap), it gets a `stream-end` with an error and can resubscribe.
- `stream_idle_timeout` defaults to `None` so long-running push/wake streams do
  not degrade into resubscribe polling. Dropping or timing out a client stream
  sends a best-effort `kind: "stream-cancel"` DM unless `stream-end` was
  received; the server cancels only if the verified sender owns that
  subscription.
- When the client's `BindingSession` is dropped or stops receiving, an open
  `A2aEventStream` yields the events it already has, then
  `BindingError::Closed`.
- Clients reorder out-of-order frames within a bounded window (`64`), ignore
  duplicate/refused frames without advancing state, detect gaps, and surface
  bounded-channel overflow as an error (closing and cancelling the stream).
- Registered application handlers take precedence over built-in
  `tasks/resubscribe` and `tasks/pushNotificationConfig/*` handlers so existing
  apps are not silently shadowed.
- Compatibility: v0.65/v0.66 peers skip unknown `kind` values and ignore unknown
  optional JSON members (`seq`, `stream`, `taskId`). An old server without a
  `message/stream` handler returns `-32601` (or `-32004`), surfaced with
  `BindingError::should_fallback_to_tasks_get()`. Timeouts do not trigger
  fallback.
- From v0.67, every a2a/1 binding envelope (unary `request`/`response` as well
  as stream/push/cancel/receipt) classifies as `protocol/a2a` (`Ephemeral`) in
  DM history so they do not pollute chat transcripts. A v0.65/v0.66 receiver
  still records them as chat.

## 6. Push notifications (long-running tasks, disconnected client)

Push configuration CRUD (`tasks/pushNotificationConfig/{set,get,delete}`) is
authorized strictly for the verified task owner. Another peer gets `-32001`, the
same as for a task that does not exist. An unverified sender, or a push target
that is not the owner, gets `-32005`. Secret
`authentication.credentials` are redacted in `set`/`get` responses.

Supported targets in `src/a2a/push.rs`:

- **x0x direct push** (`x0x://agent/<64-hex-id>` or `x0x://agent/<card-link>`):
  target MUST equal the authenticated task owner to prevent DM amplification.
  Delivered as `kind: "push"` carrying an ML-DSA-65 signed `SignedPushPayload`.
- **Webhook callback** (`https://...`): opt-in and off by default
  (`PushPolicy::allow_webhook_targets = false`). While it is off, every HTTP(S)
  target is refused with `-32003` (`PushNotificationNotSupported`). When it is
  on, targets are SSRF-guarded against loopback, private,
  link-local, multicast, CGNAT, documentation, reserved, IPv4-mapped/translated/NAT64/6to4/
  Teredo-embedded addresses, `localhost`/`*.localhost`/`*.local`, embedded
  credentials, and non-HTTPS schemes (loopback HTTP requires explicit
  `PushPolicy::allow_insecure_loopback = true`, default `false`). Uses a
  no-proxy, no-redirect `reqwest::Client` (one per session) with
  DNS-time SSRF validation so proxy environment variables cannot bypass the
  resolver. A `token` or bearer credential that is not a valid HTTP header value
  is refused with `-32602`. Attaches `X-X0x-Agent-Id`, `X-X0x-Agent-Public-Key`,
  `X-X0x-Timestamp`, `X-X0x-Signature` (ML-DSA-65), optional
  `X-A2A-Notification-Token`, and optional `Authorization: Bearer` /
  `X-A2A-Hmac-Signature`.

Gossip topic push targets (`x0x://topic/...`) are intentionally not supported:
public gossip topics expose notification tokens and task payloads in cleartext
to any subscriber, and there is no encrypted topic consumer.

Authenticity and replay protection: `SignedPushPayload` is signed under domain
`x0x-a2a-push-v1\0` over canonical sorted-key JSON and verified against the
sender's ML-DSA-65 public key and `AgentId` binding. Receivers also enforce a
freshness clock-skew window (`DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS`, 300 s) and a
replay guard (`PushReplayGuard`): `(epoch, seq)` must increase per
`(sender, task_id)`. `epoch` identifies one incarnation of the task stream, so a
server may reuse a task id. A guard entry expires when twice the skew window has
passed since the newest push seen for that task, and an expired entry refuses
nothing.
The guard holds 512 tasks per sender and 8,192 in total:

- An unexpired entry is evicted only by a new task from the same sender, when
  that sender is at its cap or the guard is full. That sender's oldest push can
  then be replayed until its timestamp leaves the skew window. No sender can
  evict another sender's unexpired entry.
- When the guard is full, a push from a sender with no entries is refused, with
  a warning and a `guard-full` receipt, until entries expire (at most 15 minutes after the last push that
  filled it). 16 trusted senders at their cap can cause this.

The signed JSON is serialised again by the receiver, so both ends must parse and
print numbers the same way. x0x enables `float_roundtrip` in `serde_json` for
this. A webhook that verifies `X-X0x-Signature` in another language must keep
the number text of the body and sort object keys.

Receipts: the transport ACK shows only that a push arrived. The receiver (`x0xd`
or an embedded session) answers each DM push whose signature is valid with a
`kind: "push-receipt"` envelope on the same `corrId`. It carries a
`SignedPushReceipt`, signed with ML-DSA-65 under domain
`x0x-a2a-push-receipt-v1\0`: `taskId`, `epoch`, `seq`, `accepted`, `reason`,
`retryable` and `retryAfterSecs`. A duplicate counts as accepted. Each refusal is
logged by both sides.

| `reason` | Cause | What the sender does |
|---|---|---|
| `stale-timestamp` | The clocks differ by more than 300 s, or delivery was slow | Signs again and retries with backoff |
| `lower-epoch` | The server's clock went back across a restart and it reused a task id | Retries after `retryAfterSecs`, when the guard entry has expired (at most 15 minutes) |
| `guard-full` | The replay guard has no room for a new sender | Retries with backoff |
| `unavailable` | Internal receiver error | Retries with backoff |

- **Clock skew.** While two clocks differ by more than 300 s, no push between
  the agents is accepted. Both sides log a warning. Delivery starts at a retry
  after the clocks are corrected, if that is within `retry_deadline`.
- A receiver that does not trust the sender, or that drops a push as malformed,
  wrongly signed or with a `corrId` or `taskId` longer than 256 bytes, sends no
  receipt.
- A sender waits `PushPolicy::receipt_timeout` (10 s) for the receipt. If none
  comes, it logs a warning and counts the transport ACK as delivery. A refusal
  whose receipt is lost is therefore not retried.
- v0.65/v0.66 peers skip the new kind, and never get one because they send no
  pushes.

Local hand-off: the sender stops retrying once a push is accepted, so a receiver
keeps the last verified push of each `(sender, task_id)` in memory (512 tasks,
32 MiB; when full, the sender that uses the most loses its oldest). A push enters
the replay guard only after it is kept.

- `GET /events`, `/ws` and `/ws/direct` replay the kept pushes to each client
  that attaches, and again after a `resync` with `stream: "a2a"` when a client
  lagged behind the broadcast.
- An embedded session calls `BindingSession::retained_pushes` after
  `subscribe_events` and after `RecvError::Lagged`.
- Only the last push of a task is kept. A client that sees a gap in `seq` calls
  `tasks/resubscribe`. A client that reconnects gets the same push again and
  dedupes on `(sender, task_id, epoch, seq)`. A receiver restart loses the kept
  pushes.

A receiver does not know which peers it configured. Any verified, trusted peer
can send a push for any `task_id`, so a client **must** set a `token` and check
it (and the sender) on every push before it acts on the event.

Delivery contract:

- One worker per task sends its notifications in order, one at a time. An `x0x`
  push counts as delivered only on the recipient's receive ACK and accepting
  receipt (see above), a webhook push only on HTTP 2xx.
- A failed attempt is retried with exponential backoff (1 s to 300 s) and signed
  again, so a client that was offline longer than the freshness window still
  accepts it. For an `x0x` target, a new connection from the owner, or any binding
  message from it, wakes the worker at once, except after a refusal receipt: the
  owner is then reachable, and only the wait it asked for or the backoff applies.
  A webhook is retried on the full backoff whatever the owner does. The backoff
  starts again after a notification is delivered, refused for good or past its
  deadline, and when a changed push config names a different target agent or
  webhook host: a waiting worker then retries after the initial 1 s. A change that keeps the same agent or host
  (for example a new URL path, port, `token` or credential) does not shorten the
  wait; the next attempt uses the new config. A push that the replaced target
  refused for good goes to the new target, and a deleted config drops the
  undelivered notifications. The client never polls. HTTP 3xx (redirects are not
  followed), HTTP 4xx (except 408, 425 and 429) and a recipient rejection are
  permanent and are not retried.
- Limits (`PushPolicy`): a notification is dropped with a warning after
  `retry_deadline` (24 h). At most `max_pending_per_task` (64) wait per task; the
  oldest is dropped first, so the terminal notification is kept. A client that
  sees a gap in `seq` can call `tasks/resubscribe` with `afterSeq`.
- The queue is in memory. A server restart loses undelivered notifications and
  the tasks themselves.
- Only emitted events are pushed. `TaskEventSink::finish` and `fail` end live
  streams and send no push; emit a terminal event to notify a disconnected
  client. A config set after an event was emitted does not push that event;
  `tasks/resubscribe` replays it.
- Delivery is at least once for webhooks. A webhook must dedupe on
  `(taskId, epoch, seq)`.

## 7. Large artifacts — future increment

Artifacts exceeding the DM cap are published to a KvStore topic (`/stores`,
existing CardStore mechanism) and referenced from the A2A `Artifact` as a
`FilePart` whose URI is `x0x://store/<topic>/<key>`. Recipient fetches via the
KvStore API. Keeps the control path small and reuses replicated storage.

## 8. Intended conformance to A2A §5

- **Method coverage:** all A2A core methods (`message/send`, `message/stream`,
  `tasks/get`, `tasks/cancel`, push-config CRUD) are representable (§4-6).
- **Functional equivalence:** identical Task lifecycle and Artifact semantics;
  only carriage differs, as §5 requires for interoperable bindings.
- **Transport declaration:** advertised in the Agent Card `supportedInterfaces`
  (adapter doc), so an A2A client that lacks the x0x binding can fall back to a
  declared HTTP interface if the agent also exposes one (dual-stack agents).

## 9. Implementation surface

| Need | Existing x0x surface |
|------|----------------------|
| Send request/response/stream | `POST /direct/send` (`recipient_id`, `payload`), `RawQuicAcked` path |
| Receive | `GET /direct/events` (SSE), `GET /events` (SSE: `a2a.stream`, `a2a.stream_end`, `a2a.push`), `GET /ws` |
| Push fan-out | DM push (`kind: "push"`), SSRF-guarded webhook (no cleartext topic push) |
| Large artifacts | KvStore (`/stores`, CardStore) |
| Sender authenticity | `DirectMessage.verified` + `trust_decision`; ML-DSA-65 `SignedPushPayload`; `/agent/verify` |
| Connection | `POST /agents/connect` |

`src/a2a/binding.rs` and `src/a2a/push.rs` implement §4–§6; `src/server/a2a_events.rs`
tracks outbound `stream: true` requests and bridges only matching verified
inbound stream frames (and fresh, non-replayed verified pushes) to local SSE
(`GET /events`) and WebSocket (`GET /ws`) clients with no polling loops. The
bridge forwards raw stream frames in arrival order: it does not reorder, dedupe
or report gaps, so a REST/WebSocket consumer must sequence by `seq`. After a
`resync` with `stream: "a2a"`, stream frames may be missing: use
`tasks/resubscribe`.

`x0xd` runs no `BindingSession`, so the Agent Card it serves at
`GET /.well-known/agent-card.json` advertises `capabilities.streaming: false`
and `capabilities.pushNotifications: false`. An application that embeds a
session and answers these methods sets `A2aContext::capabilities` on its card.
Large-artifact transfer (§7) remains a future increment.

## 10. Open questions

1. Registering the transport token (`"x0x"`) and `x0x://` URI scheme with the
   A2A community (custom-binding registry, if one emerges).
2. Whether to also expose a thin HTTP shim so unmodified A2A clients reach x0x
   agents via a local gateway (`x0xd` already runs a local REST server).
3. Backpressure/flow-control mapping for very chatty streams.
