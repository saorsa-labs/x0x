# Test plan: #2470 live two-node `ci-full` cases

Deferred live two-daemon integration scenarios for the DM two-phase trust gate
(#2470 / PR #2496). The no-network unit and pipeline suite covers the gate,
rate limiters, `dm_requests.db`, `history.db`, raw-QUIC dispatch, and REST
surfaces in-process; the cases below verify end-to-end two-daemon wire
interoperability on the `ci-full` / W3-H train.

## Environment and isolation

Run every scenario inside the standard loopback-only network isolation
harness (`scripts/ci/isolated-runtime.py` or `scripts/dev/test-isolated.py`),
with two hermetic `x0xd` instances on a private `network_id` (for example
`x0x.testnet`), `--no-hard-coded-bootstrap`, `mdns_enabled = false`, and
`[update] enabled = false`.

## Case 1: `welcome -> commit -> catchup` for a non-`Trusted` co-member

**Setup**
- Two daemons, Alice (creator/admin) and Bob (joiner), connected over loopback.
- Neither daemon marks the other `Trusted` (both remain `Unknown` or `Known`).
- Alice creates a `private_secure` (TreeKEM) named group and mints an invite.

**Steps**
1. Bob joins via `POST /groups/join` using Alice's signed invite.
2. Wait for the multi-chunk TreeKEM welcome, state commit, and catchup frames
   to complete over the DM transport under the default pre-decrypt stranger
   rate limiter.
3. Verify Bob reaches `membership_state == "active"` and `keys_state == "ready"`
   on `GET /groups/:id/join-status` and can exchange encrypted group messages
   with Alice.
4. Send a plain-text DM from Bob to Alice via `POST /direct/send`.

**Expected**
- Group welcome, commit, and catchup succeed without hitting the pre-decrypt
  stranger rate limit.
- Zero internal plumbing frames appear in `GET /history` or
  `GET /direct/requests` on either daemon.
- Step 4 (plain-text DM from non-`Trusted` co-member Bob) is gated under #2470
  (`403 recipient_rejected`: `queued_pending_approval` if Bob has a verified
  owner cert, `reject_unverified_sender` if ownerless) and does not deliver to
  Alice's `/ws/direct`, `/direct/events`, or `history.db`.

## Case 2: `Known`-contact DM lifecycle (certified vs. ownerless, then `Trusted`)

**Setup**
- Two daemons, Alice (recipient) and Bob (sender).
- Alice adds Bob to contacts as `Known` (`POST /contacts` or
  `POST /agent/card/import` with `trust_level: "known"`).

### 2a. Ownerless `Known` sender (refused)
1. Bob runs without an owner key (`user.key` absent, no `AgentCertificate`).
2. Bob sends a durable DM to Alice (`POST /direct/send`).

**Expected**
- `POST /direct/send` returns `403` with `error: "recipient_rejected"` and
  `reason: "reject_unverified_sender"`.
- Alice's `GET /direct/requests` remains empty; nothing is written to
  `history.db` or emitted on `/ws/direct` / `/direct/events`.

### 2b. Owner-certified `Known` sender (queued)
1. Bob has an owner key (`user.key`) and announces a valid `AgentCertificate`
   (or Alice imports Bob's signed card carrying the certificate).
2. Bob remains `Known` on Alice (not `Trusted`, different owner from Alice).
3. Bob sends a durable DM to Alice (`POST /direct/send`).

**Expected**
- `POST /direct/send` returns `403` with `error: "recipient_rejected"` and
  `reason: "queued_pending_approval"`.
- Alice's `GET /direct/requests` (using durable or browser session owner token)
  lists the queued request with Bob's `sender_agent_id` and verified
  `sender_owner_user_id`.
- Nothing is committed to Alice's `history.db` or emitted on `/ws/direct` /
  `/direct/events` prior to approval.

### 2c. Promotion to `Trusted` and delivery
1. Alice accepts the queued request via
   `POST /direct/requests/:id/accept` (`{"trust_sender": true}`, durable owner
   token), or marks Bob `Trusted` via `POST /contacts/trust`
   (`{"agent_id": "<bob>", "level": "trusted"}`).
2. Bob sends a follow-up durable DM to Alice (`POST /direct/send`).

**Expected**
- The accepted request commits to Alice's `history.db` (and fans out once) and
  disappears from `GET /direct/requests`.
- The follow-up DM returns `200` (`ok: true`), commits to Alice's `history.db`,
  and arrives live on Alice's `/ws/direct` and `/direct/events`.

## Case 3: `Trusted`-contact DM delivered

**Setup**
- Two daemons, Alice and Bob (ownerless or different owners).
- Alice marks Bob `Trusted` (`POST /contacts/trust` with `level: "trusted"`).

**Steps**
1. Open Alice's `/ws/direct` subscription.
2. Bob sends a durable DM to Alice (`POST /direct/send`).

**Expected**
- `POST /direct/send` returns `200` (`ok: true`).
- The message arrives on Alice's `/ws/direct` stream with `verified: true` and
  `trust_decision: "accept"`, and is recorded in `GET /history?scope=dm:<bob>`.
- `GET /direct/requests` stays empty.

## Case 4: Same-owner DM delivered without manual `Trusted` contact

**Setup**
- Two daemons, Alice and Bob, sharing the same `user.key` (`UserId`), each with
  a valid `AgentCertificate` and enrolled in the owner device set
  (`OwnerSyncStore` / `POST /sync/devices/enroll`).
- Alice has **no** `Trusted` contact entry for Bob (absent or `Known`).

**Steps**
1. Confirm Alice has Bob's certificate and enrolled machine state synced.
2. Open Alice's `/ws/direct` subscription.
3. Bob sends a durable DM to Alice (`POST /direct/send`).

**Expected**
- `POST /direct/send` returns `200` (`ok: true`) without requiring manual
  `POST /contacts/trust`.
- The message arrives on Alice's `/ws/direct` stream with `verified: true` and
  `trust_decision: "accept"`, and commits to `GET /history?scope=dm:<bob>`.
- `GET /direct/requests` stays empty.
