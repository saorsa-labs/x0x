# x0x C — Direct Messaging over Gossip

**Status**: Implemented — `src/dm.rs` / `src/dm_send.rs` / `src/dm_inbox.rs` implement this design (shipped in the 0.18/0.19 cycle; status updated 2026-07-19)
**Target release**: x0x 0.18.0 (with raw-QUIC DM overlap); full cutover landed in 0.19.0
**Motivation**: The current `DirectMessaging` path sits directly on
ant-quic's transport-level `send`. Transport-level Ok is not
application-level delivery, and in a churning mesh the two diverge
(see post-0.17.4 VPS investigation and ant-quic#166 follow-up). This
design moves DMs onto the layer that was actually designed for
best-effort mesh delivery: saorsa-gossip's PlumTree pub/sub, with an
explicit application-layer ACK protocol on top.
**Related**: `ant-quic/docs/design/connection-lifecycle-sync.md` (D)
fixes the transport symptom but does not change the responsibility
gap — C is x0x's own architectural fix and is independent of D's
release timing.

## Goals

- DMs have an explicit application-layer receipt at the level
  **"recipient agent accepted"** — not "transport delivered", not
  "human read". This is the only receipt level v1 implements.
- `send_direct` returns `Ok` only after an authenticated ACK from the
  recipient's agent process is received by the sender.
- Lost-DM symptoms (transport churn, idle timeouts, hole-punch
  replacement) become retriable timeouts, not silent drops.
- Mixed-version meshes (pre-0.18 and 0.18+) interoperate during the
  overlap release.
- Replay and duplicate-delivery protections are first-class, not
  afterthoughts.

## Non-goals

- Durable local storage of DMs (no inbox persistence in v1 — DMs are
  still ephemeral unless the caller persists them).
- User-level read receipts. "Human read" is not a receipt level v1
  implements.
- Forward secrecy at session level. v1 uses per-message ML-KEM-768;
  forward secrecy is per-message, not conversation-level. MLS 2-member
  sessions remain an option for a future C.2 if needed.
- Onion-style relay routing. DMs propagate over PlumTree EAGER paths
  like any other pub/sub message — not source-routed.
- Replacing pub/sub, MLS groups, named groups, or KV stores. This
  touches `DirectMessaging` only.

## Wire format

### Envelope

Each DM is published as a `DmEnvelope` on the recipient's
recipient-specific pub/sub topic. The envelope is
postcard-serialised (same codec saorsa-gossip uses for its own wire
formats, for consistency).

```rust
/// Protocol version. Bump on any backward-incompatible change.
pub const DM_PROTOCOL_VERSION: u16 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmEnvelope {
    /// Protocol version. Receivers reject envelopes with version
    /// greater than their supported max, with a small versioning
    /// tolerance documented per-release.
    pub protocol_version: u16,

    /// Deduplication key (together with `sender_agent_id` below) —
    /// 128 random bits per message, stable across retries of the
    /// same logical send.
    pub request_id: [u8; 16],

    /// Sender's AgentId (SHA-256 of ML-DSA-65 pubkey). Authenticates
    /// the sender after signature verification.
    pub sender_agent_id: [u8; 32],

    /// Sender's MachineId. Needed for trust-policy evaluation.
    pub sender_machine_id: [u8; 32],

    /// Recipient's AgentId. Receivers drop envelopes addressed to a
    /// different agent_id even if they somehow receive them
    /// (defence-in-depth; normally topic filtering prevents this).
    pub recipient_agent_id: [u8; 32],

    /// Sender-local unix-ms timestamp. Used for timestamp-acceptance
    /// window (replay protection) and for client-side ordering.
    pub created_at_unix_ms: u64,

    /// Wire-format envelope expiry: after this time, receivers MUST
    /// drop without processing. Caps how long a retransmit of the
    /// same request_id can still be accepted. Default 120 s from
    /// `created_at_unix_ms`.
    pub expires_at_unix_ms: u64,

    /// Kind — Payload or Ack.
    pub body: DmBody,

    /// ML-DSA-65 signature over the above fields serialised in a
    /// deterministic domain-separated form.
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DmBody {
    Payload(DmPayload),
    Ack(DmAckBody),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmPayload {
    /// ML-KEM-768 encapsulation of the content key. Decapsulated with
    /// the recipient's ML-KEM secret key.
    pub kem_ciphertext: Vec<u8>,

    /// Per-message content nonce (12 bytes, random).
    pub body_nonce: [u8; 12],

    /// ChaCha20-Poly1305 AEAD of the inner `DmPlaintext`, keyed by
    /// the KEM-derived content key.
    pub body_ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmAckBody {
    /// The request_id of the `Payload` envelope this ACK acknowledges.
    pub acks_request_id: [u8; 16],

    /// Outcome from the recipient's agent pipeline. See "ACK
    /// semantics" below.
    pub outcome: DmAckOutcome,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DmAckOutcome {
    /// Successfully decrypted, signature verified, trust-policy
    /// passed, enqueued to the recipient's DM handler/inbox.
    Accepted,
    /// Envelope valid but trust policy (block list, machine
    /// mismatch, etc.) rejected it at the recipient.
    RejectedByPolicy { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DmPlaintext {
    /// Repeated here for binding — AEAD AD includes the envelope hash.
    pub request_id: [u8; 16],
    /// Actual user payload bytes.
    pub payload: Vec<u8>,
    /// Optional content type hint — free-form, e.g. "application/json".
    pub content_type: Option<String>,
}
```

### Topic derivation

Each agent subscribes to exactly one DM inbox topic on startup:

```rust
fn dm_inbox_topic(agent_id: &AgentId) -> TopicId {
    // Domain-separated blake3 hash of constant prefix || agent_id.
    // Same agent_id → same topic deterministically on every node.
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"x0x/dm/v1/inbox/");
    hasher.update(agent_id.as_bytes());
    TopicId::from_bytes(hasher.finalize().into())
}
```

ACKs travel back on the **sender's** inbox topic — no separate "ack
topic". The envelope kind (`DmBody::Ack`) disambiguates.

### Signature coverage

Signed-domain bytes (what ML-DSA-65 signs):

```
b"x0x-dm-v1" || protocol_version || request_id || sender_agent_id
 || sender_machine_id || recipient_agent_id || created_at_unix_ms
 || expires_at_unix_ms || postcard(body)
```

AEAD associated-data for `DmPayload`:

```
b"x0x-dm-payload-v1" || request_id || sender_agent_id
 || recipient_agent_id || created_at_unix_ms
```

Both bind the cryptographic layer to the envelope's metadata so you
can't swap identifiers around.

## Delivery semantics — the four levels

Documented explicitly so we don't overclaim:

| Level | Name | v1? | What Ok means |
|---|---|---|---|
| 1 | Transport accepted | — | Gossip `publish()` returned Ok. We don't expose this as a receipt. |
| 2 | **Recipient agent accepted** | **YES** | Recipient's process decrypted, verified, passed policy, enqueued to the DM handler. This is what `send_direct` returns on success. |
| 3 | Durable locally stored | v2 | Recipient committed the DM to ADR-0023 history (SQLite transaction awaited) and completed dispatch, before ACKing. Reached only by a v2 send to a v2-advertising receiver; no live re-emit after commit (consumers recover from history). |
| 4 | User read | future/never | Human read the DM in a UI. Out of scope. |

`DmReceipt::delivered_at` corresponds to **level 2**. Docs and API
names use "accepted" rather than "delivered" to avoid confusion.

### Protocol v2 — durable application ACK (ADR 0030)

DM protocol v2 raises `Accepted` to **level 3** for sends that ask for it.
The envelope layout is byte-identical to v1; only ACK semantics differ, so
`protocol_version` is a promise about the *receipt*, not a wire change.

Landing in slices (ADR 0030 "Landing order"). Slices 1–2 ship:

- `DM_PROTOCOL_VERSION = 2` as the **receive ceiling**. Envelopes above it
  are dropped without an ACK, so the sender times out rather than being
  handed a receipt for semantics we cannot honour.
- `DmSendConfig::require_durable_app_ack` (default `false`). When set, the
  send negotiates v2 on the wire and its ACK waiter is pinned to
  `(protocol_version, recipient, machine)`. A recipient without a current
  signed v2 advert yields `DmError::AckSemanticsUnavailable` — REST 409
  `recipient_ack_semantics_unavailable` — after one forced targeted
  capability refresh. Never a silent downgrade, never a hang.
- Targeted capability refresh on `x0x/caps/v1/request/targeted-v2`, answered
  on `x0x/caps/v1/response/targeted-v2` (both Critical). Concurrent strict
  sends to one recipient share a single in-flight request.
- The **receiver durable path** and the live v2 advert (below).

**Internal addressability trigger (#1776, not part of slices 1–2).** The
ADR 0030 §3 targeted request has one internal trigger with no capability
requirement. The Welcome fetch and the join-result poll send it
when the joiner holds no gossip-usable binding for the authority. A
gossip-usable binding has a non-zero machine ID, the gossip-inbox
capability and a KEM key. The machine ID is the agent's own signed claim
in its advert, not a separate machine authentication. A fresh joiner that
joined the mesh after the authority's last advert beat has no other way to
address the authority. Rules for this addressability request:

- It waits for any gossip-usable binding.
- Concurrent addressability callers share one flight. They also join a
  strict flight in progress. A strict flight and an addressability flight
  to the same recipient can run at the same time, so the limit is one
  request per recipient per purpose in each cooldown window.
- A strict send never joins an addressability flight. An addressability
  flight's cooldown never refuses a strict send its own request, because
  the weaker flight can finish on a binding that does not satisfy the
  strict send.
- A strict flight that published a request and got no advert refuses
  addressability requests for the 10 s cooldown. The recipient did not
  answer moments ago, and the Welcome fetch and join-result poll retry
  well after 10 s.
- Only a flight that published its request successfully starts the
  cooldown. A flight that was satisfied at once, or whose publish failed,
  asked nothing.
- The Welcome fetch does not send the request after a failed send when
  the binding is already usable, because the request would publish
  nothing. The join-result poll and the request after a failed Welcome
  fetch run detached. Only the request before a Welcome fetch send waits,
  at most 3 s, because it replaces a send that cannot reach the
  authority.
- Privacy: the request is visible on the mesh. It shows that the joiner
  asks for the authority's advert, so observers can link a group join to
  its authority. Strict DMs already leak the same link.

#### Send surfaces and defaults (ADR 0030 §4)

A product developer must not get different delivery semantics depending on
which surface they reached for. Every send surface is classified into one of
two named tiers, and the tier — not the caller's memory — picks the default:

| Surface | Tier | `require_durable_app_ack` default | `logical_id` |
|---|---|---|---|
| `POST /direct/send` | Product | **`true`** (opt out with `require_durable_app_ack: false`) | accepted |
| `x0x direct send` | Product | **`true`** (opt out with `--no-durable-ack`) | `--logical-id` |
| WebSocket `send_direct` frame | Internal | `false` | not accepted |
| `Agent::send_direct*` (library default config) | Internal | `false` | via `DmSendConfig::logical_request_id` |
| Daemon control plane (welcome blobs, TreeKEM, group metadata) | Internal | `false`, per named config | per config |
| Durable bootstrap outbox (ADR 0030 §5) | Internal, explicitly strict | `true` | obligation digest |

The internal tier is not an oversight. Control-plane messages deliberately
race connection establishment; forcing durable semantics on them causes
livelock (v0.37.0's welcome-blob opt-out is the precedent). Conversely the
product tier defaults *on* because the bug class this protocol exists to fix
came precisely from products forgetting to opt in.

The default flip is scoped to the request-scoped config builder in
`src/server/routes/direct.rs`, **not** to the shared
`direct_message_send_config()` helper — the WebSocket frame and every
control-plane send read that helper, so flipping it there would silently make
the whole internal tier strict.

Two consequences of asking for durable semantics:

- The raw-QUIC fast path is skipped. Raw QUIC returns a transport receipt,
  which cannot certify a durable commit, so `prefer_raw_quic_if_connected` is
  inert on a strict send.
- No relay fallback. A relayed envelope is resealed by a third party and
  cannot carry the machine-bound v2 receipt the caller demanded.

#### Caller-supplied logical request identity (`logical_id`)

The product tier accepts a stable idempotency key: 1–128 characters of
`[a-z0-9._:-]`, rejected rather than normalized if it contains anything else,
so tokens differing only in case stay distinct requests.

The wire request id is derived, never transmitted:

```
request_id = blake3::derive_key(
    "x0x dm logical request id v1",
    sender_agent_id ‖ recipient_agent_id ‖ logical_id,
)[..16]
```

Both agent ids are bound. The recipient dedupes on `(sender, request_id)`, so
binding the sender is belt-and-braces; binding the *recipient* is
load-bearing, because the sender's in-flight ACK waiter is keyed by
`request_id` alone and one token fanned out to two peers must not produce one
id that two waiters contend for.

This is the same mechanism the durable bootstrap outbox uses internally (§5),
where the obligation key and the wire request id are deliberately one
identity. The only difference is who chooses it: a product caller passes a
token, while the outbox derives its id from the obligation's own binding
digest so an ACK can be matched back to the exact debt it discharges.

That outbox persists its obligations to
**`<data_dir>/public_group_bootstrap_outbox.json`** (1024-entry cap,
exponential backoff to 60 s, cleared only by a frontier-matching v2
application ACK). The sidecar is loaded fail-closed: an unsupported version,
an over-cap file, a duplicate key, or a payload contradicting the frontier it
claims aborts daemon startup rather than silently dropping a promised
delivery. Operator detail in `docs/api-reference.md`.

#### Receiver ordering (normative)

`InboxPipeline::handle_payload_durable` runs a v2 payload in exactly this
order, per ADR 0030 §1:

1. **Per-logical-request lock** (`RecentDeliveryCache::delivery_lock`) —
   serializes the primary-inbox and legacy-bus copies of one envelope so
   neither observes the other's provisional success. No free slot ⇒ ACK
   withheld; evicting an in-flight lock would permit duplicate dispatch.
2. **Replay-cache binding check** — a completion already present is re-ACKed
   under *its own* semantics, never re-dispatched. The binding is a
   domain-separated digest over `(protocol_version, accepted bytes)`, so the
   same request id carrying different content is refused rather than
   re-ACKed as the original delivery. Neither refusal is `RejectedByPolicy`:
   no trust decision failed, and the sender maps that variant to
   `RecipientRejected`, which would misreport a protocol condition as a
   blocked peer. The two refusals are distinct outcomes because they
   prescribe opposite repairs:
   - "already completed under v1 semantics" ⇒
     `DmAckOutcome::AckSemanticsUnavailable` ⇒
     `DmError::AckSemanticsUnavailable` — the same typed error the send-side
     capability gate raises. *Retry, or the peer needs upgrading.*
   - "already bound to different content" ⇒
     `DmAckOutcome::IdempotencyConflict` ⇒ `DmError::IdempotencyConflict` ⇒
     REST 409 `idempotency_conflict`. *These bytes will never be accepted
     under this id; pick a new one.* (Before ADR 0030 slice 4 this reused the
     variant above, which sent callers down the retry branch of a condition
     retrying cannot fix.)

   A third refusal comes from the handler of a typed payload, not from the
   replay cache: `DmAckOutcome::PayloadRefused { code }` ⇒
   `DmError::RecipientRefusedPayload` ⇒ REST 409 `recipient_refused_payload`.
   *The recipient accepts you but will never take these bytes.* Share grants
   use it (`recipient_store_full` and others, see `docs/api-reference.md`).
   It is sent only to a sender whose trust decision is `Accept`, never under
   `silent_reject`, and it is not cached, so a replay is judged again. The
   variant is index 4; a peer that does not know it drops that one ACK
   envelope and waits as if the ACK was withheld.

   The inbox's cheap pre-decrypt replay short-circuit in `handle_incoming`
   **stands aside** for a v2 payload replaying a completion that carries a
   durable binding: comparing bytes requires the plaintext, so the durable
   path owns that decision end to end. Answering from the fast path would
   report `Accepted` for content the receiver never stored.
3. **Durable-history lookup** — keyed on the schema v4 columns
   `(ingress_sender_agent, logical_request_id)` via
   `Store::find_by_logical_request`. This is the check that survives restart,
   where the memory-only replay cache does not. A row binding different bytes
   is a conflict and is refused with the same `IdempotencyConflict` outcome
   step 2 uses — the guarantee must not change because the receiver restarted.
4. **`record_committed` awaited** — the SQLite transaction must return
   `Inserted | Duplicate`, i.e. exactly one durable row for this logical
   request.
5. **Dispatch** to the application, only when step 4 returned `Inserted`.
   `Duplicate` means the row already existed, so the request is
   acknowledged from it without a live frame.
6. **ACK**, stamped with the semantics actually honoured.

The commit precedes dispatch (#2742). Before that change dispatch came
first, so a receiver that stopped between the two had delivered a request
with no row, and the sender's retry was dispatched a second time. The stop
points are now:

| Receiver stops | Durable row | Live frame | Sender's retry |
|---|---|---|---|
| Before step 4 returns, commit not written | none | none | Normal first delivery: commit, dispatch, ACK |
| Before step 4 returns, commit written | one | none | Step 3 `Exact`: ACK from the row, no live frame |
| Between steps 4 and 5 | one | none | Step 3 `Exact`: ACK from the row, no live frame |
| Between steps 5 and 6 | one | one | Step 3 `Exact`: ACK from the row, no second frame |

Rows two and three are the remaining boundary. The message is in history
and is acknowledged as committed, but no subscriber received a live frame.
Subscribers are in-process queues and connections to this process, so none
of them outlives the stop. A consumer recovers the message the same way it
recovers anything else it missed while disconnected, see "No live re-emit
after commit" below. Closing this boundary needs a durable "not yet
dispatched" marker, and a marker brings back a duplicate window between the
dispatch and the marker update.

Steps 4→6 are the whole point: **the ACK exists only because the commit
succeeded.** Commit error, backpressured writer, unavailable history, lost
lock, or an unpublishable replay completion each **withhold** the ACK. None
of them may fall back to a v1 ACK — a withheld ACK costs the sender a
timeout, whereas a downgraded one hands it a weaker receipt it cannot
distinguish from the durable receipt it asked for (ADR 0030 §2).

#### Typed routes (ADR 0030 §7)

Typed-prefix families (group ingest, KV deltas, exec audit, card import,
voice signalling) classify `Ephemeral`: their durable effect lives in their
own store, not in DM history, so a DM-history commit could never honestly
back their receipt. Slice 2 therefore withheld every v2 ACK on a typed route.

Slice 3 replaces that blanket refusal with a **completion signal**. The
handler reports when the payload is durably recorded on *its* surface, and
that report — not a history row — is what releases the ACK:

```rust
pub enum DmTypedPayloadCompletion { Inserted, Duplicate }
pub type DmTypedPayloadCompletionResult = Result<DmTypedPayloadCompletion, String>;
```

`DmTypedPayload` carries the envelope's `request_id` (so a handler can dedupe
on `(sender, request_id)` across restart) and a `completion` oneshot the
inbox awaits. For a durable typed payload this replaces steps 3–5 of the
receiver ordering: `Inserted | Duplicate` is the same "exactly one durable
record" proof that `record_committed` gives the generic path.

**Opting in is a promise.** Routes registered with
`with_durable_typed_payload_route` may back a v2 ACK; routes registered with
`with_typed_payload_route` may not. A v2 envelope that reaches one is not
handled, and is answered with the refusal ACK
`AckSemanticsUnavailable { reason: "typed_route_not_durable" }` under its own
trace stage (#2618). The sender maps it to
`409 recipient_ack_semantics_unavailable`; before v0.68 the ACK was withheld
and the sender waited for its timeout (504). With `silent_reject` set, the
refusal is still withheld. This daemon does not certify durability for a
handler that never promised it — that is **stated policy, not an oversight**.
A route that resolves its completion optimistically,
before its store commit, converts a durable receipt into a lie; the honest
failure is to drop the sender, which withholds.

Every non-completion withholds the ACK: channel unavailable, handler error,
dropped sender (so a handler returning early on its own error path fails
safe), or no answer within the completion budget. The budget is deliberately
shorter than the sender's per-attempt budget (`DM_TIMEOUT_MAX_MS`, 30 s) —
waiting longer than the sender will wait can only pin the receiver's serial
inbox loop on an ACK nobody is still listening for. It is a receiver-side
liveness bound, not a correctness one: a timeout withholds and the sender
retries.

#### No live re-emit after commit; recover from history

The replay cache (`RecentDeliveryCache`) is memory-only, so after a receiver
restart a sender retry misses the cache and hits step 3's durable-history
lookup (`DurableLogicalRequestLookup::Exact`). Under owner decision 2026-12-17
(#2733), when `Exact` matches an already-committed row for any trust decision
(including `TrustDecision::Accept`), the receiver populates
`cache.complete_durable` and publishes the `Accepted` ACK **without** calling
`handle_incoming` or `record_committed` again.

A restart therefore never re-pushes an already-committed DM as a fresh live
event on `/direct/events`, `/ws/direct`, or webhooks. Instead:

- Consumers that disconnect or restart recover missed deliveries from durable
  state via `/history`, `/direct/events?backfill=N`, `/ws/direct?backfill=N`,
  or the rider inbox (`/rider/inbox`).
- Live and backfill DM frames carry optional `request_id` (32 hex of the
  16-byte sender request id) and `msg_id` (64 hex durable history key) when
  available so consumers can deduplicate across live and backfill/history views.

## Capability negotiation

### Advertisement

AgentCard and the identity-announcement heartbeat both carry a new
`dm_capabilities` field:

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmCapabilities {
    /// Highest protocol version this agent supports on the receive path.
    pub max_protocol_version: u16,
    /// True if this agent supports the gossip DM inbox topic.
    /// False during rollout for pre-0.18 agents.
    pub gossip_inbox: bool,
    /// KEM algorithm identifier — "ML-KEM-768" for v1.
    pub kem_algorithm: String,
    /// Maximum accepted envelope size in bytes (soft cap).
    pub max_envelope_bytes: usize,
}
```

`dm_capabilities` is signed as part of the AgentCard's existing
signature (AgentCard version bump required — see *Identity evolution*
below).

#### `max_protocol_version` is v2 **iff** durable history is enabled

ADR 0030 §3. `start_dm_inbox` advertises `max_protocol_version = 2` when the
agent holds a durable history handle, and `1` otherwise. The advert is a
promise about *this receiver*, so it tracks the only thing that can make the
promise true: without history there is nothing for the durable path to
commit to, and it would withhold every v2 ACK.

Advertising v2 without the receiver path would be a false capability — a
strict sender clears its gate, the receiver never produces a matching v2
ACK, and the exact-protocol waiter hangs to timeout, exactly the failure
ADR 0030 §2 forbids. Advertising v1 instead routes that sender to a typed
409 it can act on. Card exports and mesh adverts carry the runtime value
either way, and a card import can never lower a live signed advert.

A strict v2 send can therefore still time out, but only against a peer
advertising a **false** v2 capability — never against this daemon.

### Sender path selection

```
send_direct(recipient_agent_id, payload)
  ↓
lookup_recipient_capabilities(recipient_agent_id)
  ├─ Known + gossip_inbox = true     → gossip path only (C)
  ├─ Known + gossip_inbox = false    → raw-QUIC path only (legacy)
  └─ Unknown / stale / no AgentCard  → raw-QUIC path + retry with
                                        refreshed card on failure
```

**No dual-send**. Receivers running both paths on 0.18 would get
duplicate deliveries otherwise. Capability advertisement is the single
source of truth for path selection.

### Mixed-version matrix

Transport selection (0.17/0.18 era):

| Sender \ Recipient | 0.17 | 0.18 |
|---|---|---|
| 0.17 | raw | raw (recipient accepts both, sender only sends raw) |
| 0.18 | raw (sender sees no gossip capability) | gossip |

Receipt semantics (ADR 0030 §2, normative). "0.38 product send" means a
default `POST /direct/send` or `x0x direct send`, which is strict since
slice 4; "0.38 opted-out" means the same surface with
`require_durable_app_ack: false`. A 0.38 recipient advertises v2 **iff**
durable history is enabled — it is default-on, so `history.enabled = false`
puts a 0.38 daemon in the "advertises v1" column:

| Sender \ Recipient | 0.37 / advertises v1 | 0.38 advertising v2 |
|---|---|---|
| **0.38 product send** (strict) | **409 `recipient_ack_semantics_unavailable`** after one forced targeted refresh — bounded, never a hang, never a silent downgrade | Durable ACK: history row committed and dispatch completed **before** the sender's 200 |
| **0.38 opted-out** (`require_durable_app_ack: false`) | Delivered, `Ok` = level 2 | Delivered, `Ok` = level 2 — the recipient's capability does not silently upgrade the receipt |
| **0.38 internal tier** (WS / library default / control plane) | Delivered, `Ok` = level 2 | Delivered, `Ok` = level 2 |
| **0.37 sender** | v1, unchanged | v1, unchanged — envelope layout is identical, and a v1 envelope is answered with a v1 ACK even on a history-enabled receiver |

Rows this slice owns, for the same two recipient columns:

| Condition | Answer |
|---|---|
| Strict send, recipient unknown — no advert **and** no contact card of any kind | **404 `recipient_key_unavailable`** — not the 409. "Does not advertise v2" presupposes we know the peer |
| Strict send, contact card present but its advert has not converged (`dm_capabilities: None`) | **409 `recipient_ack_semantics_unavailable`** — a known peer mid-convergence, plausibly one needing an upgrade. The 404/409 boundary is "do we know this agent", not "has its advert arrived" |
| `logical_id` sent with `require_durable_app_ack: false` | **400 `logical_id_requires_durable_ack`** — only the durable path consults the id, so the combination would promise idempotency nothing enforces |
| Same `logical_id`, same bytes, retried (incl. after either side restarts) | Re-ACKed `Accepted` from the binding or the existing durable-history row with no live re-emit and no new commit; consumers recover from `/history` or backfill |
| Same `logical_id`, **different** bytes | **409 `idempotency_conflict`** — from the replay cache while hot, from the durable-history lookup after a receiver restart. Terminal for those bytes |
| `require_gossip_ack` set in any form | **400 `require_gossip_ack_removed`** before any send is attempted |
| Recipient's history commit fails mid-request | **No ACK.** The sender times out (504). A withheld ACK is the only honest answer — a v1 ACK would hand back a weaker receipt the sender cannot distinguish from the one it asked for |

## Replay protection and dedupe

### Dedupe key

`(sender_agent_id, request_id)` — 48 bytes.

Any envelope whose key is already in the recent-deliveries cache is:

- Not re-dispatched to the DM handler (no duplicate user-visible
  delivery).
- Re-ACKed with the original `DmAckOutcome` so a retrying sender
  still learns the outcome.

The cache is memory-only. The v1 receive path therefore also reads durable
history before it dispatches an accepted ordinary DM (#2742): a row under
the same `(ingress_sender_agent, logical_request_id)` with the same bytes
means the request was delivered before a restart or a cache eviction, so it
is re-ACKed `Accepted` and not dispatched. A failed read, or a row with
other bytes, delivers as before, because v1 has no conflict refusal and
never withholds on history. The check has nothing to match when the first
delivery left no row: the best-effort row was still queued when the
receiver was killed, `dm_recording = "ephemeral"`, history is off, or the
payload is a typed or protocol frame that never enters DM history. Those
cases still depend on this cache alone.

### Recent-deliveries cache

```rust
struct RecentDeliveryCache {
    entries: LruCache<DedupeKey, CachedOutcome>,
    ttl: Duration,   // default 5 minutes
    max_size: usize, // default 10_000 entries
}

struct CachedOutcome {
    outcome: DmAckOutcome,
    first_seen_at: Instant,
}
```

- `ttl` of 5 minutes caps how long a retry of the same `request_id`
  can still be deduped. After that, a new copy is treated as a fresh
  DM (and the sender is expected to have given up by then —
  `expires_at_unix_ms` caps it further).
- `max_size` of 10_000 caps memory. LRU eviction under pressure. A
  high-traffic node receiving >10K distinct DMs in <5 min would start
  losing dedupe, which is an acceptable degradation mode (duplicates
  re-delivered).

### Timestamp-acceptance window

Envelope acceptance checks, in order:

1. `now_unix_ms >= created_at_unix_ms - 30_000` (tolerate 30 s clock
   skew backwards).
2. `now_unix_ms < expires_at_unix_ms`.
3. `expires_at_unix_ms <= created_at_unix_ms + 600_000` (cap envelope
   lifetime at 10 min — bounds how far in the future an attacker
   could replay).

Envelopes failing any of these are silently dropped (logged at debug).

### Signature-first rule

Order of expensive work on receive (cheap → expensive, fail-fast):

1. Envelope bytes within size limit → drop oversized.
2. Envelope deserialises → drop malformed.
3. Timestamp window checks pass → drop stale/future.
4. Dedupe-cache hit → short-circuit with cached ACK, no further work.
5. Signature verification (ML-DSA-65) — expensive but gatekeeps step 6.
6. Trust-policy evaluation.
7. KEM decapsulation + AEAD decryption (only for `Payload` envelopes).
8. Enqueue to DM handler.
9. Insert into dedupe cache.
10. Emit ACK.

Signature before decrypt means an attacker spraying garbage envelopes
spends signature-verify CPU (expensive for them too) but never
triggers our decrypt path or touches our KEM state.

### Size limits

- `max_envelope_bytes` soft cap: 272 KiB (64 KiB up to v0.68.0).
- Inner `DmPlaintext::payload` hard cap: 256 KiB (48 KiB up to v0.68.0).
  The other 16 KiB is for envelope overhead.
- A sender goes above 48 KiB only when the recipient's current verified
  advert allows it. Otherwise it refuses with `payload_too_large`.
- Oversized envelopes dropped at step 1 with a debug log. No ACK —
  attacker doesn't get a probe confirming we saw the message.

## Trust-policy integration

x0x's existing `TrustEvaluator` is already wired for direct messages.
Integration point in the new flow:

```
receive DmEnvelope
  → decrypt/verify (steps 5, 7 above)
  → trust_evaluator.evaluate(sender_agent_id, sender_machine_id)
     ├─ Accept                 → enqueue + ACK Accepted
     ├─ AcceptWithFlag         → enqueue (marked) + ACK Accepted
     ├─ Unknown                → enqueue (flagged unknown) + ACK Accepted
     ├─ RejectBlocked          → drop + ACK RejectedByPolicy { reason }
     └─ RejectMachineMismatch  → drop + ACK RejectedByPolicy { reason }
```

Policy is checked **after** signature verification (so we know the
sender claim is authentic) and **before** decryption (so a blocked
sender never costs us KEM decap). This is a deliberate ordering
choice — verifying first means we can trust the `sender_agent_id`
for the policy lookup.

`RejectedByPolicy` ACKs are a deliberate trade-off: they let a blocked
sender confirm they're blocked rather than leave them guessing. If
this is undesirable (e.g. to avoid stalker confirmation), a config
flag `trust.silent_reject: bool` (default false) suppresses the ACK
for policy rejections. The sender's `send_direct` then times out as
if the recipient were offline.

## ACK protocol

### Happy path

```
t=0ms   sender:    publish DmPayload(request_id=R, body=encrypted(payload))
                  → sender-local dedupe cache marks R as in-flight
                  → sender awaits Ack{acks_request_id=R}
                    on own inbox topic with timeout=10s

t=RTT   recipient: receive via gossip → verify/decrypt/policy/enqueue
                  → publish DmAck(acks_request_id=R, outcome=Accepted)
                    on sender's inbox topic

t=2·RTT sender:    receive DmAck{R, Accepted}
                  → resolve send_direct(...) Future with Ok(DmReceipt)
```

### Retry path

If the sender's `send_direct` timeout elapses (default 10s) without an
ACK, the send is retried automatically **up to N=3 times** using the
**same `request_id`**. Recipient dedupes on key, re-ACKs with the
cached outcome. Sender sees the ACK on retry N, resolves with
`Ok(DmReceipt { hops: retry_count })`.

After 3 retries without any ACK, `send_direct` returns
`DmError::Timeout`.

### Exponential backoff

Retry intervals: 10 s, 20 s, 40 s. Full send-direct budget: ~70 s.
Configurable via `DmConfig { retry: RetryConfig { .. } }`.

### Mid-retry delivery

If a late ACK arrives for a `request_id` whose send has already
resolved (ACK arrived during a retry), the ACK is accepted and
logged. `send_direct` remains `Ok`. No double-resolve.

## Error model

```rust
#[derive(Debug, thiserror::Error)]
pub enum DmError {
    /// Recipient agent is not known, or its AgentCard doesn't carry
    /// a KEM public key. Caller should retry after discovery cache
    /// refresh.
    #[error("recipient key material unavailable: {0}")]
    RecipientKeyUnavailable(String),

    /// No application-layer ACK received within the retry budget.
    /// The DM may or may not have been delivered (recipient's ACK
    /// may have been lost). Caller may retry — recipient dedupes.
    #[error("timed out after {retries} retries over {elapsed:?}")]
    Timeout { retries: u8, elapsed: Duration },

    /// Recipient agent accepted the envelope but their trust policy
    /// rejected the sender.
    #[error("recipient rejected: {reason}")]
    RecipientRejected { reason: String },

    /// Gossip publish failed locally — e.g. not yet joined mesh,
    /// not subscribed to any peers on the topic. Distinct from
    /// Timeout (which is "remote didn't respond").
    #[error("local gossip publish failed: {0}")]
    LocalGossipUnavailable(String),

    /// Envelope construction failed — signing, serialisation, KEM,
    /// or AEAD error on the sender side.
    #[error("envelope construction failed: {0}")]
    EnvelopeConstruction(String),

    /// Generic transport failure that couldn't be classified as
    /// one of the above.
    #[error("gossip transport error: {0}")]
    PublishFailed(String),
}
```

The block above is illustrative, not exhaustive; `src/dm.rs` is authoritative.
ADR 0030 adds two variants that a product must distinguish, because they
prescribe opposite repairs: `AckSemanticsUnavailable` (REST 409
`recipient_ack_semantics_unavailable`) means *retry later, or the peer needs
upgrading*, while `IdempotencyConflict` (REST 409 `idempotency_conflict`)
means *this `logical_id` is already bound to different bytes and retrying
these bytes can never succeed*.

There is no `NoRoute` variant. Gossip has no routing layer — if we
can publish, we can reach anyone subscribed to the topic; if not,
it's a local problem (`LocalGossipUnavailable`) or a remote
unresponsive problem (`Timeout`).

## Public API

Existing:

```rust
pub async fn send_direct(&self, to: &AgentId, payload: Vec<u8>)
    -> Result<(), DmError>;
```

New signature (backwards-compatible — old signature preserved as a
thin wrapper):

```rust
pub async fn send_direct(&self, to: &AgentId, payload: Vec<u8>)
    -> Result<DmReceipt, DmError>;

pub async fn send_direct_with_config(
    &self,
    to: &AgentId,
    payload: Vec<u8>,
    config: DmSendConfig,
) -> Result<DmReceipt, DmError>;

#[derive(Debug, Clone)]
pub struct DmReceipt {
    pub request_id: [u8; 16],
    pub accepted_at: Instant,
    pub retries_used: u8,
    pub path: DmPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmPath {
    /// New gossip inbox path (C).
    GossipInbox,
    /// Legacy raw-QUIC direct stream (pre-0.18).
    RawQuic,
}

#[derive(Debug, Clone)]
pub struct DmSendConfig {
    pub timeout_per_attempt: Duration,    // default 10s
    pub max_retries: u8,                  // default 3
    pub backoff: BackoffPolicy,           // default exponential 2x
    pub require_gossip: bool,             // default false — allow legacy fallback
}
```

## Backward compatibility / overlap release

**x0x 0.18.0** carries both code paths:

- **Receivers** accept envelopes on the gossip DM topic AND on the
  legacy raw-QUIC `[0x10][...]` path. No change to the raw path's
  on-the-wire format.
- **Senders** consult recipient capabilities:
  - Gossip capable → gossip only.
  - Legacy → raw-QUIC only.
- Dedupe cache key covers both paths (an envelope-wrapped DM and a
  raw-QUIC DM can share a `request_id`), so a migration from one to
  the other mid-conversation doesn't double-deliver.

**x0x 0.18.1** (follow-up): config flag `direct_messaging.allow_legacy`
defaults to `true`. Docs announce deprecation.

**x0x 0.19.0**: `allow_legacy` defaults to `false`. Receivers still
accept inbound raw-QUIC DMs for compatibility but senders no longer
use that path. Release notes call out deprecation.

**x0x 0.20.0**: legacy raw-QUIC DM receive path removed. `[0x10]`
stream-type byte rejected.

## Identity evolution

AgentCard gets a new optional field `dm_capabilities:
Option<DmCapabilities>`. Pre-0.18 cards have this as `None`; senders
interpret `None` as "legacy only, no gossip DM support".

AgentCard version bump: no — `dm_capabilities` is additive under
postcard's default-for-missing semantics. Existing verification
signatures cover the new field because signature coverage is
"all-fields-with-defaults" over the current type definition. New
nodes sign with the field present; old nodes verifying new cards do
not see a signature mismatch because they deserialise into an older
type whose signature bytes they recompute from their view — actually
this needs care, see below.

**Open for review — AgentCard signature compatibility**: need to
confirm the existing `AgentCard::verify()` reserialises from the
deserialised view (in which case adding a field IS a breaking
change for old verifiers) or verifies against the received bytes
(in which case it's additive). If it's the former, we need a proper
version field + signature-format version. Deferring the final
decision to design review; in the worst case we introduce
`AgentCardV2` alongside `AgentCardV1` and senders sign both during
overlap.

## Observability

Structured tracing at `info` for:

- `dm_send_initiated { request_id, to, size }`
- `dm_send_attempt { request_id, attempt, path }`
- `dm_ack_received { request_id, outcome, elapsed }`
- `dm_send_failed { request_id, error }`
- `dm_receive_accepted { request_id, from, outcome }`
- `dm_receive_rejected { request_id, from, reason }`
- `dm_receive_deduped { request_id, from, first_seen_elapsed }`

Metrics (behind `features = ["metrics"]`):

- Counters: sent_total, received_total, dedupe_hits_total,
  failed_by_reason_total{reason}, retry_attempts_total.
- Histograms: ack_rtt_ms, payload_bytes.

## Test plan

**Unit** (in `src/dm.rs`):

- Envelope round-trip (encrypt → decrypt).
- Signature verify success/failure.
- Dedupe cache TTL + LRU eviction.
- Timestamp-window acceptance (all four edge cases).
- Capability-driven path selection.

**Integration** (in `tests/dm_over_gossip_integration.rs`):

1. 3-daemon local: A→B DM, full ACK round-trip, observable receipt.
2. 3-daemon local: A→B with simulated packet loss on first publish →
   retry succeeds.
3. 3-daemon local: A→B duplicate send (same `request_id`) → recipient
   delivers once, re-ACKs.
4. 3-daemon local: A→B with B blocked on trust store → `RecipientRejected`.
5. 3-daemon local: A→B where B is pre-0.18 (simulated via capability
   advert) → sender uses raw-QUIC path, receipt distinguishes path.
6. 3-daemon local: expired envelope dropped, no ACK, sender times out.

**E2E** (extends `tests/e2e_full_audit.sh`):

- Every DM assertion switches to gossip path (verify `DmReceipt::path`
  is `GossipInbox`).
- Add explicit retry-scenario test.

**VPS** (extends `tests/e2e_vps.sh`):

- All 30 pairwise DMs must complete with `GossipInbox` path,
  `retries_used <= 1` at p95. This is the acceptance bar for
  declaring the VPS #166-follow-up investigation closed.

## Rollout checklist

- [ ] Design doc reviewed and merged (this doc).
- [ ] `src/dm.rs` implementation on `claude/c-dm-over-gossip`.
- [ ] Unit + integration tests pass.
- [ ] `tests/e2e_full_audit.sh` adapted for gossip path; passes 275+/0
      on local 3-daemon.
- [ ] AgentCard capability advert lands (with signature-compat
      resolution above).
- [ ] x0x 0.18.0 tagged, pushed, release CI green.
- [ ] VPS deploy + `tests/e2e_vps.sh` 30/30 DM matrix green.
- [ ] Deprecation notice in x0x 0.18.1.
- [ ] Hard cutover in x0x 0.20.0.

## Agent-to-Machine Resolution

The DM system maintains its own agent→machine mapping separate from the discovery cache. This is necessary because:

1. **Discovery cache is ephemeral** — entries may be evicted or stale
2. **DM requires active connections** — we need to know which machine is currently reachable
3. **One agent may have multiple machines** — the discovery cache tracks all, DM needs the active one

### Resolution Flow

When `send_direct` is called with a recipient `AgentId`:

1. **Check DM registry** — `direct_messaging.get_machine_id(agent_id)` returns the last known MachineId
2. **Check discovery cache** — If no DM mapping, look up in `identity_discovery_cache`
3. **Check active connections** — `network.is_connected(machine_id)` verifies QUIC connection exists
4. **Attempt connection** — If not connected, use `connect_to_agent()` with reachability heuristics

### DM Registry Maintenance

The DM registry is updated in several contexts:

- **Identity announcement receipt** — `register_agent(agent_id, machine_id)` maps announced agent to machine
- **Connection establishment** — `mark_connected(agent_id, machine_id)` confirms active QUIC connection
- **Direct message receipt** — Inbound messages on a QUIC stream update the mapping
- **Connection loss** — Transport disconnects invalidate the mapping

### Why Separate from Discovery Cache

The discovery cache answers "what do we know about this agent?" while the DM registry answers "which machine should we send to right now?". The separation allows:

- Discovery to cache multiple machines per agent (for reachability queries)
- DM to track exactly one active machine per agent (for message routing)
- Independent TTL policies — discovery entries persist longer than DM mappings

## Open questions for review

1. **AgentCard signature compatibility** — needs confirmation before
   implementation. See *Identity evolution* above.
2. **`trust.silent_reject` default** — false (ACKs block decisions)
   or true (silent timeout on block)? Current design says false;
   privacy-sensitive deployments may prefer true.
3. **DM inbox topic subscription scope** — all agents subscribe to
   their own inbox only (current design) vs. also subscribing to
   inboxes of well-known contacts to pre-warm PlumTree trees (faster
   first-message latency, more gossip state). Stick with own-only
   for v1.
4. **Inner `DmPlaintext::content_type`** — useful hint or scope
   creep? Leaving in as optional since it costs nothing to carry.
