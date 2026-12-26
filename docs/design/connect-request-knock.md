# ConnectRequest: Typed Contact-Card Exchange and Knock Flow

- **Status:** Proposed (design PR)
- **Date:** 2026-12-25
- **Target slots:** A03 (trust/sharing/grants), A07 (messages/requests/receipts), A11 (local API/UI)
- **Related:** `docs/adr/transient/T-late-ack-on-request-accept.md`, `GET /direct/requests`, `POST /direct/requests/:id/accept`, `DELETE /direct/requests/:id`, `POST /agent/card/import`, `GET /agent/card`
- **Contributors:** David Irvine, Antigravity, Claude (design review via `x0x-harness`)

## Context

On `main` (v0.68), `x0x` already queues inbound durable direct messages from **owner-cert-verified non-trusted senders** in `dm_requests.db` (7-day TTL) via:

- `GET /direct/requests` (`sender_agent_id`, `sender_user_id`, `limit`)
- `POST /direct/requests/:id/accept` (`trust_sender`, `accept_all_from_sender`)
- `DELETE /direct/requests/:id` (`block_sender`, strictly silent on the wire)
- Push events `direct.request`, `direct.request.accepted`, and `direct.request.dropped` on `/events`, `/direct/events`, `/ws`, and `/ws/direct`
- Late durable v2 `Ack(Accepted)` back to the sender on approval (per `T-late-ack-on-request-accept`)

That covers **verified** strangers sending a free-form DM, but leaves four gaps for Constellation and other desktop apps that want a safe **"click any untrusted node → exchange contact cards & request connection"** flow:

1. **Ordinary nodes without an owner certificate** cannot send a queued request today.
2. **No typed card-exchange payload:** free-form DMs carry arbitrary bytes, not a validated, signed `AgentCard` plus a bounded plain-text introduction note.
3. **No card-back on accept:** approving a request commits the inbound DM and emits a late v2 ACK, but does not return the recipient's signed `AgentCard`.
4. **Broad default trust on accept:** `trust_sender: true` promotes to full `Trusted` (which also satisfies trust gates for connect, streams, exec, and calls, subject to their own ACLs) rather than offering a narrow **DM-only `ShareGrant`** by default.

## Proposal: Typed `ConnectRequest` ("Knock")

Keep `ConnectRequest` strictly separate from the DM inbox and from AI harness prompt routing, with the same retention and silent-drop posture as `dm_requests.db` but in its own database, `connect_requests.db` (see [Persistence](#persistence)).

### Wire Shape

```text
ConnectRequest {
  version:        u8,
  request_id:     [u8; 32],          // unique per knock; the recipient admits each (sender, request_id) once
  from_agent_id:  AgentId,           // required (ML-DSA-65 identity)
  to_agent_id:    AgentId,           // required (clicked node; delivery + replay binding)
  to_user_id:     Option<UserId>,    // optional; set only if target has a verified owner cert
  card_link:      String,            // sender's signed AgentCard as a compact v3 link
  note:           Option<String>,    // <= 280 chars, plain text, no links/previews
  created_at:     u64,               // Unix seconds
  expires_at:     u64,               // Unix seconds; at most 7 days after created_at (CONNECT_REQUEST_TTL_SECS)
  public_key:     MlDsa65PublicKey,  // sender's key, base64 in JSON; SHA-256 must equal from_agent_id
  signature:      MlDsa65Sig,        // base64 in JSON; covers every other field including to_agent_id
}
```

- **`to_agent_id` is always required:** binds the signature to one recipient (preventing cross-target replay) and avoids v1 `user_id`-only fan-out or leaking which agents share an owner.
- **`to_user_id` is optional:** lets UIs distinguish **"Contact owner"** (when the target has a verified owner cert) from **"Request this agent"** (when it does not), and lets the recipient verify it matches its own owner.
- **`card_link` must be a compact v3 link** (`AgentCard::to_link_v3()`): the default JSON card link of a DM-ready agent is too large for the 24 KiB cap, because its ML-KEM-768 key is encoded as a JSON number array. The sender gets an error when it builds a knock with any other link form or a knock over the cap, and the recipient drops a knock with any other link form.

### Security, Anti-Spam & Sybil Invariants

| Control | Starting Value / Rule |
|---|---|
| **Total wire size** | **24 KiB**, rejected *before* parsing (base64 ML-DSA-65 key/sig + signed compact v3 `AgentCard` link) |
| **Note** | **<= 280 chars**, plain text, control/bidi chars stripped, never rendered with link previews |
| **Isolation** | Stored in a dedicated pending queue — **never** enters the DM inbox, DM event stream, or AI harness prompts |
| **Check order** | Size → block list / reject suppression (agent and verified owner) / unverified toggle → replay → stale `created_at` → global rate limit → signature verify → **only then** charge per-sender quota (prevents forged IDs burning quotas) and record the `request_id` as seen |
| **Pending cap** | **1 pending request per sender** (a knock replaces the pending entry only if its `created_at` is strictly newer; otherwise it is dropped and charges no limit) |
| **Replay** | Each admitted `(from_agent_id, request_id)` is remembered until that knock's `expires_at`, also after it is replaced, evicted, accepted or rejected. A repeat is dropped before it charges the per-sender or global limit. An id is recorded only after the signature verifies and the knock is admitted, so a forged knock cannot suppress a genuine one. A knock dropped by a limit or a full queue is not recorded and can be sent again. At most **4,096 ids** are kept; at the cap a new id evicts the one that expires soonest, and a replay of an evicted id is then treated as a new knock |
| **Rate limits** | **3 per day per sender**, plus per-owner and global caps. The global cap (**120 per minute**) counts only knocks that reach signature verification; blocked, suppressed, disabled-unverified, replayed and stale knocks do not use it. At most **4,096 senders** are tracked; at the cap a new sender evicts the one with the fewest knocks in the last day, least recently accepted first |
| **Split queue** | Two separate queues with **7-day expiry**: **80** entries for owner-verified senders and **20** for unverified ones. A full queue drops new knocks for that queue only. Neither queue can evict from the other, so a flood of unverified identities cannot push out a verified knock. A replacement that changes from verified to unverified (or back) needs a free slot in the other queue |
| **No oracle** | Sender always sees **`Sent`**. Reject, block, and queue-full are silent on the wire (matching `DELETE /direct/requests/:id`) |
| **Owner cert handling** | Valid cert → `"Verified owner"` badge + normal quota; missing cert → `"Unverified"` label + small reserved quota; **invalid cert → dropped immediately** |

### Accept / Reject / Block Semantics

- **Accept (explicit human action only):**
  1. Names the knock by `(sender, request_id)`. If the sender's pending knock has a different `request_id`, the accept fails with a conflict, so a newer knock cannot take the place of the one the user approved.
  2. Verifies and imports the sender's signed `AgentCard`.
  3. Grants the **narrowest useful access**: a `Known` contact with a local DM-allow record for **that agent only**. It never makes the sender `Trusted`. The contact is saved before the accept is recorded, and is undone if the accept cannot be recorded.
  4. Sends the **recipient's signed `AgentCard` back** *only* on Accept (never on knock receipt, avoiding identity/card harvesting).
  5. Tells the sender with a signed [`ConnectAccept`](#connectaccept). The late v2 ACK of `T-late-ack-on-request-accept` does not apply, because a knock never asks for an ACK.
  6. Keeps the knock's `request_id` remembered until `expires_at`, so a replay does not return it to the queue.
- **Reject / Ignore:** silent on the wire; suppresses repeats for **30 days**, from that agent and, if the knock came with a valid owner certificate, from every agent of that owner.
- **Block:** silent on the wire; sets the contact to `Blocked` (separate action). The contact store and the revocation set are the only block list; the knock queue asks them and keeps none of its own. Block and revoke also purge the agent's pending knock, the outbound knocks to it and the replies owed to it.

### Delivery and `ConnectAccept`

Both frames are typed DMs over gossip, gated by capability bit 31 (`connect_request_v1`). The knock's DM payload is `x0x-connect-request-v1\0` plus the JSON above, and the accept's is `x0x-connect-accept-v1\0` plus the JSON below. A raw-QUIC frame with either prefix is dropped, because that transport acknowledges what it receives.

- **Knock:** sent once, without an ACK request. The recipient sends nothing back in any state. It checks that the envelope's sender is `from_agent_id` and that the sender's owner certificate, if any, holds, before it reads the queue.
- **Accept:** sent through a durable typed route, and repeated 1 minute to 6 hours apart until the v2 ACK arrives or it expires.

<a id="connectaccept"></a>

```text
ConnectAccept {
  version:            u8,
  request_id:         [u8; 32],        // of the approved knock
  knock_digest:       [u8; 32],        // digest that the approved knock's signature covers
  initiator_agent_id: AgentId,         // who sent the knock
  accepter_agent_id:  AgentId,
  card_link:          String,          // accepter's signed AgentCard as a compact v3 link
  created_at:         u64,
  expires_at:         u64,             // at most 7 days after created_at
  public_key:         MlDsa65PublicKey,
  signature:          MlDsa65Sig,      // domain "x0x-connect-accept-v1"; covers every other field
}
```

The initiator acts on an accept only if the envelope's sender is the accepter, a knock to that agent with this `request_id` and digest is on record and unused, and the signature and card are valid. It then makes the accepter at most a `Known` contact with a local DM-allow, and uses up every knock to that agent. It does not replace data from a newer card, and it does not pin the card's machine or addresses.

Known limit: a sender that reuses the DM envelope `request_id` of an ordinary DM it sent earlier gets the cached ACK of that earlier DM. It says nothing about the knock.

### Persistence

`connect_requests.db` (SQLite, `0600`, WAL, `synchronous = FULL`) holds what must survive a restart:

| Data | Kept until |
|---|---|
| Pending knocks | The knock's `expires_at` |
| Seen `(from_agent_id, request_id)` pairs | The knock's `expires_at`; at most 4,096 |
| Suppressions, by agent id and by owner id | 30 days after the reject |
| Per-sender daily quota | 24 hours after each knock; at most 4,096 senders |
| Outbound knocks | 7 days after the knock expires; at most 1,024 |
| Owed replies | 7 days after the accept; at most 1,024 |

- **Checks run in memory first.** A knock that fails a check, including the signature check, causes no disk write. The global per-minute limit counts such knocks too, so it is not persisted.
- **One transaction per change.** An accept removes the pending knock and records the owed reply together. If the write fails, nothing changes in memory or on disk.
- **An outbound knock is single-use.** The first valid accept uses it up for good, together with any other live knock to the same agent. Purging on block or revoke removes them. An old accept can therefore not restore access.

### Local API Surface

Contact requests have their own routes, so that they stay apart from the storage and quotas of `/direct/requests`:

| Route | Token | Purpose |
|---|---|---|
| `GET /contact-requests` | Owner | Received requests that wait for a decision |
| `POST /contact-requests` | Durable owner | Send a knock to `agent_id`, with optional `to_user_id`, `note` and `card_link` |
| `GET /contact-requests/outbound` | Owner | Sent knocks that an accept can still answer |
| `POST /contact-requests/:agent_id/accept` | Durable owner | Accept the knock named by `request_id` |
| `DELETE /contact-requests/:agent_id` | Durable owner | Reject the pending knock |

The CLI has the same five under `x0x contacts requests`. See `docs/api-reference.md` for bodies and status codes.

### Constellation UI Flow

1. User clicks any untrusted node → card shows public discovery metadata + owner verification badge (`Verified owner` / `Unverified`).
2. Button reads **"Request connection"** (verified owner) or **"Request this agent"** (no verified owner) → sends one `ConnectRequest` → displays **`Sent`** (no oracle).
3. Inbound **`Requests`** view displays sender name/id, verification badge, 280-char plain-text note, and **`Accept (DM only)` / `Ignore` / `Block`**.

## Open Decisions

1. **Default for unverified knocks:** `accept_unverified_connect_requests` is `false` until a UI can show the toggle. Should personal nodes then default to on?
2. **Per-owner rate cap:** the table above asks for one, and the queue does not have it yet.
3. **Card-size budget:** A knock with a signed, DM-ready `AgentCard` (compact v3 link) and a full-length note fits the 24 KiB cap. Confirm the budget again if an `AgentCertificate` or group invites are added to the knock.

## Validation Plan (for Follow-up Implementation PR)

- Reject oversized (> 24 KiB) and invalid-signature / wrong-`to_agent_id` knocks *before* charging per-sender quotas.
- Verify invalid owner certs are dropped, missing owner certs land in the unverified quota with `"Unverified"` status, and valid owner certs land in the verified quota.
- Verify a replayed knock is dropped without charging the per-sender or global limit, including after Accept, and that a knock with an older or equal `created_at` does not replace the pending one.
- Verify queue isolation: knocks never appear in the DM inbox, history, or AI harness wake streams.
- Verify silent drop/reject/queue-full emits zero wire frames and suppresses repeats for 30 days on reject.
- Verify Accept imports the card, allows direct messages from that agent only, returns the recipient's card only after accept, and notifies the sender with a `ConnectAccept`.
