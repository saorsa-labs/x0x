# Trust Model & Connectivity

Reference notes for `contacts.rs`, `trust.rs`, `connectivity.rs`, and the NAT
fields on `IdentityAnnouncement` / `DiscoveredAgent`.

## Trust Model (`contacts.rs`, `trust.rs`)

Each agent maintains a `ContactStore` of known peers with:

- `TrustLevel`: Blocked | Unknown | Known | Trusted
- `IdentityType`: Anonymous | Known | Trusted | Pinned
- `MachineRecord`: Tracks machine IDs an agent has been observed running on

`TrustEvaluator` evaluates `(AgentId, MachineId)` pairs against the store:
1. Blocked → `RejectBlocked`
2. `Pinned` identity type + wrong machine → `RejectMachineMismatch`
3. `Pinned` identity type + right machine → `Accept`
4. `TrustLevel::Trusted` → `Accept`
5. `TrustLevel::Known` → `AcceptWithFlag`
6. Not in store → `Unknown`

The identity listener applies trust evaluation to every incoming announcement. Blocked and machine-mismatched announcements are silently dropped.

Direct messages enforce a stricter gate (`dm_inbox::evaluate_post_decrypt_trust` for inbound DMs, `require_owner_allows_dm` for outbound rider DMs). The DM inbox delivers directly only on `TrustDecision::Accept`: `Trusted` contacts, pinned machine matches, verified same-owner agents, or holders of a current `Dm` share grant. `Known` stays `AcceptWithFlag` unless promoted by owner trust or a `Dm` grant — so `x0x agent import --trust known` does not deliver DMs. An `AcceptWithFlag` or `Unknown` sender with a verified owner certificate is held as a DM request (`queued_pending_approval`); without one it is refused (`reject_unverified_sender`), and sending to a `Known` target via rider DM returns `403 target_not_allowed`.

To link any number of machines under one owner: move `user.key` (the owner secret; `x0x setup` gives no seed or recovery phrase, and `--from-seed` only re-derives from a 64-hex seed chosen at creation) to each new machine only over a private encrypted channel, run `chmod 600 ~/.x0x/user.key`, stop `x0xd` and wait for it to exit (`x0x stop` returns before shutdown finishes), start `x0xd`, pair the new machine once with any one already-linked machine (`x0x sync enroll <existing_machine_id>` on the new machine and `x0x sync enroll <new_machine_id>` on that one existing machine, since the first owner-sync session requires mutual enrollment), and run `x0x announce --include-user --consent` once on each sending machine. Every other machine learns of the enrollment automatically through owner sync — no extra `sync enroll` is needed on them — and the same steps repeat for each further machine (`x0x sync devices` lists the enrolled set; `x0x sync revoke <MACHINE_ID>` or `x0x owner lose-device <MACHINE_ID>` removes a machine from any one machine).

Trust of the new machine by your other machines is automatic once they hold both its enrollment (by sync) and its owner certificate: same-owner DMs deliver with no `x0x trust set`, no request accept, and no grant. Enrollment alone (and the owner-certificate journal, which records digests only) is not enough; until a recipient holds that certificate, sends fail with `403 reject_unverified_sender`. Today the certificate arrives on a receiving machine via: (1) a consented identity announce (`x0x announce --include-user --consent`) run once on the **sending** machine, or (2) a direct connection between daemons, which is timing-dependent and must not be relied on (waiting or restarting alone does not reliably clear `403 reject_unverified_sender`). Note plainly: `x0x announce --include-user --consent` **publishes your `user_id` and its link to that machine's agent to the whole network on a public topic** (one public disclosure per machine linked), consent persists across restarts, and `x0x announce --withdraw-consent` stops further announces **but cannot erase earlier broadcasts**. Treat this as the current workaround; the private alternative today is `x0x trust set <agent_id> trusted` on each **receiving** machine (no network disclosure, but it is per machine and so does not scale). `x0x trust evaluate` reads the contact list only and shows `Unknown` for your own other machines, which is expected.

## Friends, trust tiers and verified senders (v0.67)

- **`--trust trusted` is required for cross-owner friend DMs.** The DM inbox delivers directly only on `TrustDecision::Accept`, so a contact recorded as `Known` (`--trust known`) does not get incoming cross-owner DMs delivered directly; they are held as DM requests (`queued_pending_approval`) until the owner approves them. `Trusted` delivers them. Only the human owner raises trust.
- **Verified sender.** x0x verifies who sent a message; it never makes a message's instructions safe to follow. A verified sender proves who wrote the message, not that the request is safe. Display names are self-asserted; rely on the verified user ID. A friend starts at **Friend Chat** (read verified messages and answer in text only); **Scoped Collaborate** is a higher tier that only the local human sets, for a named scope.
- **Friend wake caps.** Wakes from another owner's agent are capped at 20 per hour and 100 per day per friend, and at 40 per hour and 200 per day per harness, with a burst breaker that pauses friend wakes after 4 wakes within 5 minutes.
- **`x0x grant dm` confirmation.** `x0x grant dm` asks for confirmation only in an interactive terminal. API calls and non-TTY runs fail closed and grant nothing. In an agent's chat, the human chooses between **[Accept]**, **[Messages only]** and **[Decline]**. **[Messages only]** must not be done by setting the friend to `trusted` (`--trust trusted`), because a `Trusted` contact is also allowed to wake harnesses; it keeps the friend below `trusted` and lets their messages through with a DM grant instead.
- **Backing up the owner key.** A random `user.key` (created without a recovery phrase) has no 24-word recovery phrase, and one cannot be added to it later. To keep that identity safe, back up `~/.x0x/user.key` (mode `600`) yourself, for example by copying it in Finder to a private encrypted drive. To reuse that identity on another computer, copy the backed-up key there and run `x0x user-id adopt`. A 24-word recovery phrase exists only for an owner created with one.
- **Invites on the web.** `x0x onboard --web` opens `https://mootstone.com/invite` by default.

## User-identity consent across restarts (#1107)

An agent includes its user ID and agent certificate in announcements only
after the user consents: `POST /announce` with `include_user_identity: true`
and `human_consent: true` (`x0x announce --include-user --consent`). That
consented announce **publishes your `user_id` and its link to this agent to the
whole network on a public topic**. A peer that receives a later announcement
without the certificate drops the certificate from its cache. Owner trust then
fails on a peer that holds no ADR 0089 evidence record for that agent.

Before #1107 the consent was in memory only. After each restart the daemon
announced without the identity until someone repeated the consented
announce. The consent is now durable:

- A successful consented announce writes `user-consent.bin` in the identity
  directory (mode `0600` on Unix). The file holds the 4-byte magic `X0UC`
  and a bincode body: format version `1`, the user ID, the agent ID and the
  time of consent. It is 77 bytes.
- At build, before the first announce, the agent loads the record. The
  startup announce and every heartbeat then carry the user ID and the
  certificate.
- The record applies only to the identity it names. The agent must have a
  certificate, disclose the same user ID, and have the same agent ID. If
  not, the agent announces without the user identity. A release build loads
  `agent.cert` only beside the user key, so durable consent applies to
  devices that hold the user key. A device with a certificate and no user
  key is not a production configuration today.
- A missing, unreadable or damaged record means "not consented". The daemon
  starts.
- `POST /announce` with `withdraw_consent: true` (`x0x announce --withdraw-consent`) removes the record and
  stops further disclosure, **but cannot erase earlier broadcasts**. See the API reference.
- An identity announce that is already in flight can reach a peer after
  the anonymous announce of the withdrawal. That peer drops the cached
  certificate at the next anonymous heartbeat (default 600 s).

The certificate is still not sent in-band on forward and `SyncV1` opens.
That part of #1107 is not done.

## Owner-sync admission for enrolled machines (#1040)

The inbound stream gate resolves a transport-authenticated machine to the
agents announced on it and denies a machine with no known agent as
`deny_not_verified`. An owner device that has just restarted has an empty
discovery cache, so before #1040 it refused its own enrolled owner machine's
ADR-0041 `SyncV1` stream, and it could not dial that machine either
(`machine not in discovery cache`). Both lasted until an identity
announcement arrived, which kept Home at `provisioning_pending` (#824).

Owner sync now rests on the owner-signed enrollment alone:

- **Inbound.** When the machine has **no** known agent, the accept loop checks
  whether it is in this device's *verified* owner enrollment set: the
  `OwnerEnrollment` signature chains to the local owner key, the enrollment is
  current (not expired, not deleted), and the machine is not in the ADR-0018
  revocation set. If it is, the loop reads the protocol prefix and re-verifies
  the enrollment. It also re-checks, under the discovery-cache lock and
  atomically with the handoff, that the machine STILL has no known agent. An
  agent that became known during the prefix read sends the stream through the
  normal agent-level gate, including trust, revocation and the connect ACL. A
  `SyncV1` stream is otherwise handed to the registered owner-sync acceptor,
  and never to the default channel. A `ForwardV2` stream is handed to the
  forward acceptor, whose gate requires a signed header and a usable evidence
  record, and admits the opener only through a `principal = "owner"` entry
  that lists the target; an exact-pair or grant entry does not (#1107). Any other protocol is denied `deny_not_verified`, as it was
  before. The owner-sync session then
  still requires the owner-key possession proof. For `SyncV1` only, an
  enrolled machine whose every known agent fails the shared gate solely for
  lack of trust is also admitted on its enrollment (A03 amendment of 12 Nov
  2026, #1107); every explicit denial still refuses. The shared gate for the
  datagram lane and forwards is unchanged. The
  enrollment is verified on every admission; there is no verification cache.
  Admitted streams log `outcome = "admit_enrolled_owner_sync"`.
- **Outbound.** If no agent is known on an enrolled machine, or every known
  agent fails the shared gate solely for lack of trust, the sync pass
  dials it by its machine id. Enrollment records carry **no addresses**, so the
  only address source is the bootstrap cache entry for that PeerId. Every dial
  is peer-authenticated, so no other peer can answer it. An existing
  connection is reused. No announcement or other unauthenticated hint is used.
- **Re-announce.** When an enrolled owner machine connects, the device
  re-announces its identity and starts a sync pass. It does this at most once
  per machine every 60 s (`OWNER_REANNOUNCE_MIN_INTERVAL`), because every
  announcement is a network-wide publish that every receiver verifies. Owner
  sync does not depend on this re-announcement.

## Connectivity (`connectivity.rs`)

`ReachabilityInfo` summarises how reachable a discovered agent is:
- `should_attempt_direct()`: true if we have at least one address AND `can_receive_direct` is not explicitly `false`. Unknown reachability still gets a direct probe.
- `needs_coordination()`: true if `can_receive_direct == Some(false)` (e.g. symmetric NAT)
- `likely_direct()`: true only when `can_receive_direct == Some(true)` — peer has verified direct inbound connectivity

`Agent::connect_to_agent(agent_id)` strategy:
1. Look up agent in discovery cache → `NotFound` if absent
2. No addresses → `Unreachable`
3. `should_attempt_direct()` → try `network.connect_addr()` for each address → `Direct(addr)` on success
4. `needs_coordination()` or direct failed → for each reachable coordinator peer: connect to coordinator, then use `network.connect_peer_via(peer_id, coordinator)` for peer-ID hole-punching (QUIC extension frames, PUNCH_ME_NOW) → `Coordinated(addr)` on success
5. All attempts failed → `Unreachable`

Direct-dial ladder budget (#638/#649/#650): a direct attempt first walks the
fast local-probe ladder — every advertised same-/24, private, or CGNAT IPv4
hint, each costing a 3 s peer-authenticated dial plus a 3 s verified
raw-address fallback (loopback is excluded from the fast probes) — then one
8 s peer-authenticated dial over the full advertised address list, which is
also where loopback-only adverts (a specifically bound loopback listener)
are reached. Every undialable hint in an advert therefore burns up to 6 s of
ladder budget before the live address is tried, which is why announces and
agent cards alike filter interface hints down to an explicitly bound
address: ant-quic honours `bind_address` exactly, so a hint on any other
interface is a lie every dialer pays for.

The coordination path uses explicit peer-ID-based NAT traversal via `connect_peer_via` (which calls `connect_to_peer(peer_id, Some(coordinator))`), not raw `connect_addr`. This triggers QUIC extension-frame hole-punching through the coordinator peer (typically a bootstrap node). MASQUE relay fallback is planned but not yet wired in ant-quic.

Successful connections enrich the bootstrap cache via `add_from_connection()`.

## Seed identity pinning (issue #1112)

`SEED_PEER_ID_PINS` (`src/network.rs`) carries one `SeedPeerPin` row per
pinned seed address, separate from the `DEFAULT_BOOTSTRAP_PEERS` address
list (whose public type is unchanged). The per-address pin is enforced at
the SHARED address-dial boundary — `NetworkNode::connect_addr_with_origin`,
next to the #292 answered-id gate and BEFORE the bootstrap-cache write,
the success record, and the `PeerConnected` event — so every address dial
(manual connects, join dials in every phase, HyParView bootstrap dials)
refuses a mismatched answer instead of admitting it:

- **No pin row**: trust-on-first-use, exactly as before #1112. Since
  #2094 (19 Nov 2026) every compiled-in seed address has a pin row, so
  this case applies only to non-seed addresses (operator-configured
  peers, manual connects).
- **Answer inside the pin set**: the dial proceeds, and a match at this
  address clears any live rejection recorded for THIS address.
- **Answer outside the pin set**: the dial returns an error — the hint is
  dropped, never a trust anchor and never a hard join failure. The
  refusal is SCOPED to the mismatching address/session and does three
  things:
  - records a bounded, expiring backoff entry for the address (10
    minutes) with the answered identity and the connection generation it
    arrived on. The entry refuses re-dials of that address pre-socket
    until it expires — a bounded window, never a process-lifetime
    tombstone. (A pair-scoped clear on a later MATCH exists defensively,
    but in production it cannot end a live backoff: the pre-socket gate
    refuses the address while the entry lives, so no matching dial can
    run; a correctly re-keyed seed is dialable again once the window
    lapses.);
  - closes the answered connection with a plain transport disconnect
    (#292 invariant-F style). ant-quic's NAT-traversal coordinator
    selection reuses any live connection to a seed address and never
    consults x0x's rejection set, so a live leftover kept the rejected
    seed usable as coordinator/relay assistance. The close is
    identity-scoped (the only close API); if the same identity holds a
    valid connection at another address, the redial paths re-establish
    it and it is admitted again at once, because no guard suppresses the
    identity as a whole;
  - evicts the answered identity's row from the shared bootstrap cache,
    so cache-reading coordinator selection cannot surface it while the
    backoff lives.

The guards (`peer_admission`, the receive pump's frame drop, both
guarded-send policy checks) refuse only the mismatching session: a live
rejection entry must name the CURRENT connection's generation, or its
address, so a valid connection of the same identity elsewhere — a
different generation and address — stays admitted whatever the dial
completion order. An entry with no generation evidence (the mismatching
connection closed before capture) stays address-scoped: it refuses a
session on its own address only, never the identity's sessions elsewhere.
Independent of every recorded entry, the guards also apply the timeless
pair verdict to the current session whenever any pin row exists — with
no entry and after an entry expires: the session lookup reads the winner
map the transport reader actually uses, which does not depend on the
`connected_peers()` metadata a freshly materialized internal connection
may not have registered yet. The walk over EVERY current connection of
the identity fires only for an identity with a live rejection entry
(Engineer ruling, 23 Oct 2026): entry-less identities — including every
pin-matching seed, whatever its ledger history — never pay the
connection-list scan on the receive path. A frame
is additionally refused by its SOURCE session: a session-address ledger
(recorded at the dial seams, the accept loop, the receive pump while a
generation is live, and by an always-on lifecycle watcher on every
ESTABLISHED generation — which only records while the event's generation
is still current, so a late event can never mis-attribute the
replacement's address) maps the frame's connection generation to the
address it lived on, so a frame queued before a close and drained after
it is refused even when the session was never rejected at the dial seam
(id-based dials, internal redials). A reconnect at the same address never
erases an earlier generation's entry. The ledger records SEED-ADDRESS
sessions only — evidence for an unpinned address can never refuse a
frame — is bounded (a few generations per peer, an hour per entry, a
global identity cap), and is dormant while the pin table is empty.
Frames of unknown provenance (never observed, or evicted by the bounds)
are refused only for peers with a LIVE rejection entry — never on
seed-address session history alone, so a pin-matching seed's frames of
an unobserved generation keep flowing (Engineer ruling, 23 Oct 2026).
Known provenance always decides by the pair verdict: the session ledger
maps a frame's own generation to the address it lived on. Ordinary
gossip sends are bound to the connection generation they examined — but
only while any address is pinned: with nothing pinned the pre-#1112
plain send stands, so the binding (a replacement between check and write
fails the send instead of riding the unchecked connection) is dormant
while nothing is pinned. A send with no live session fails with the structured
PeerNotConnected (the #380 eviction contract), never a plain error that
would only cool the peer. This is
what catches an ant-quic-internal coordinator redial of a rejected seed,
whose connection never passed x0x's dial seam. The guarded-send policy is recomputed
inside the post-`open_uni` callback, so a rejection that lands while a
stream waits for credit refuses the bytes there. The capability-hint
selector additionally validates the observed (seed address, identity)
pair itself, because inbound connections and id-based dials never pass
the address-dial seam; that exclusion is pair-scoped, not identity-wide.

The pin set is per address, never per host: the UDP/443 and UDP/5483
listeners on one seed host are separate `x0xd` instances with separate
machine keys (`.deployment/deploy-443.sh`), so each address needs its own
pin. Pin lookups normalize v4-mapped forms on both sides.

The table was filled on 23 Oct 2026 from live production keys, each id
from a fresh ephemeral handshake probe on 22 Oct (ant-quic 0.27.61,
`peer_connected` PeerId) or a live direct session on a production daemon
at that exact address (22–23 Oct). The `:5483` ids also match the repo's
April 2026 v0.19.0 sustained-watch captures
(`proofs/v0.19.0-validation-*`). Only verified rows are pinned, because a
pin that no longer matches a live seed key would refuse that seed for
every client. On 19 Nov 2026 (#2094) the two Hetzner hosts (Helsinki
`65.21.157.229`, Nuremberg `116.203.101.172`, and their IPv6 addresses)
were removed from the seed list and the pin table: that hosting account
is closed and the addresses may now belong to other people. Their two
IPv4 rows (`65.21.157.229:443`, `116.203.101.172:5483`) had been the only
unpinned seed rows; all 16 remaining seed addresses (4 hosts × 2 ports ×
2 families) are pinned. Releases before #2094 still dial the old
addresses, and no release has a pin table (v0.48.1 and older have none;
the old addresses were pinned only in `main` builds between #1112 and
#2094). In every released version all eight old addresses are trust-on-first-use.
The only guard there is the handshake: a foreign host cannot answer with
an old seed PeerId, because the TLS 1.3 handshake proves possession of
the ML-DSA-65 key that the PeerId hashes, but it is admitted under its
own PeerId as an ordinary peer and join contact. (In those `main` builds,
six of the eight addresses were pinned, so a foreign answer there was a
pin mismatch and a dropped hint; the two unpinned IPv4 rows were
trust-on-first-use and, because the observed address was a seed listener
address, qualified for the operator capability-hint tier below.)
The pin table and its helpers are crate-private (`pub(crate)`): pinning is an operator-compiled behaviour,
not a public API. Rejection entries expire on their own TTL, so the set
cannot grow unbounded with dial rate against pinned addresses.

### Capability hints: one observed operator tier (#1112)

The coordinator/relay hint lists on outgoing machine announcements
(`select_capability_hints`, `src/lib.rs`) admit exactly one tier:

- **Operator tier:** a peer connected over a DIRECT path whose OBSERVED
  remote address (v4-mapped forms normalized) IS a compiled-in seed
  listener address — the full socket address, never the IP alone, so a
  NATed peer with a relay slot on a seed (which advertises the seed IP on
  an allocated port) does not qualify — and, when that address is pinned,
  whose identity is inside its pin set, is a coordinator and relay hint
  with no capability flag consulted at all. A completed QUIC handshake
  with that source is deployment-derived evidence no announcement can
  forge: listing a seed address in an announcement buys nothing.

**Decided (David, 20 Oct 2026; confirmed 22 Oct 2026).** David's #1112
ruling to ignore self-asserted relay/coordinator flags REPLACES ADR
0071's community flag tiers. The announcement's `is_relay`/
`is_coordinator` fields stay in the wire structs as informational data,
but no hint, join or selection path reads them: a peer that only
self-asserts the flags gets no hint. The same applies to the transport
helper hints (`seed_transport_peer_hints_for_target`, `src/lib.rs`):
gossip-advert roles and machine-cache flags contribute address hints
only, never coordinator/relay capability marks — and so do the rows
ant-quic's own `select_coordinators` / `select_relay_peers` return, which
deliberately include unverified fallback peers ("measure, don't trust").
A capability mark is fed to ant-quic only when the row carries its own
fresh Global-scope direct observation — evidence this node's outbound
dial created and no announcement can forge. ant-quic persists a
higher-layer mark as a sticky `hinted_supports_*` bit that a false hint
cannot clear, so at load x0x clears every persisted mark the row's
current direct evidence does not support (addresses, direct observations
and statistics are kept); marks older heads wrote by self-assertion or
fallback promotion disappear at the next start.

A pin-mismatched (observed address, identity) PAIR is excluded from the
tier — pair-scoped, never identity-wide, so a mismatch at one seed
address does not cost the same identity its valid, pinned origin at
another. A relayed connection's observed address names the relay, not the
peer, so it is never operator-tier evidence.

### Seed key rotation policy

A seed rotates its machine key as follows:

1. **Prepare**: the operator generates the new key on the seed host. The
   listener still runs under the OLD key.
2. **Overlap first**: the next release pins BOTH the old and the new
   PeerId on that address row (the pin is a set). Clients must hold the
   overlap release — accepting either identity — BEFORE the listener
   switches: switching first would make every pinned client reject the
   old-key address it still expects.
3. **Switch**: after the overlap release has spread (the slowest supported
   client release cycle, minimum one minor release), the seed's listener
   moves to the new key. Overlap-release clients accept it.
4. **Expire**: a later release removes the old PeerId from the pin set.
   An old identity answering after expiry is a failed hint — dropped like
   any other mismatch.
5. **Unpinned seeds** remain trust-on-first-use hints throughout; rotation
   of an unpinned seed needs no release at all.

## Enhanced Announcements (`lib.rs`, `network.rs`)

`IdentityAnnouncement` and `DiscoveredAgent` carry four optional NAT fields:
- `nat_type: Option<String>` — e.g. "FullCone", "Symmetric", "None"
- `can_receive_direct: Option<bool>` — whether inbound connections are accepted
- `is_relay: Option<bool>` — whether the node claims it is relaying for others (informational: no hint, join or selection path reads it — David's 20 Oct 2026 #1112 ruling)
- `is_coordinator: Option<bool>` — whether the node claims it is coordinating NAT punch timing (informational, same ruling)

The sync `build_announcement()` leaves these as `None` (no network access). The async heartbeat queries `NetworkNode::node_status()` to populate them.

**Protocol note**: These fields use bincode 1.x serialization. Old→new messages will fail to decode because bincode 1.x treats every field as required. This is a deliberate protocol version bump.

## Identity discovery authority (ADR 0115)

An identity announcement is signed by a machine key only, and an agent
certificate carries no consent from its agent. So a valid announcement proves
only that its machine signed it. [ADR 0115](adr/0115-identity-discovery-authority.md)
decides what such an announcement may change (`src/identity_authority.rs`):

- **Class A**: the verified pubsub author is the announced agent. It may set
  every field and records the authenticated binding.
- **Class B**: another author, but the announcing machine is the agent's
  authenticated pairing (its authenticated binding, unexpired and unrevoked,
  or a usable ADR 0089 evidence record). It may refresh the certificate,
  user, name and agent key. It never moves the agent.
- **Class C**: anything else. The listener drops it and counts it. It writes
  no discovery field, binding store, DM registry entry, contact machine
  record or bootstrap hint.

The routing `machine_id` in a discovery entry, and the DM registry, are
hints. Security readers (raw delivery verification,
`Agent::is_agent_machine_verified`, raw-first and pinned resolution, the
stream and datagram gates, EvidenceV1 Lookup and admission, placement minting
and owner-sync candidate choice) use a routing machine only when an authority
store confirms that agent on that machine:

- the authenticated binding. Its writers are class A announcements, ADR 0021
  origin attestations, and one local source: a card the local user imports
  (`POST /agent/card/import`, token-authenticated, `Agent::pin_card_binding`).
  A card import is a local-user pin for its (agent, machine). It is
  newest-wins, so a stale card never rolls back a fresher binding. No network
  input reaches it.
- the announced binding (class A or B announcements only);
- a usable ADR 0089 evidence record for exactly that (agent, machine).

Otherwise they use the authority stores' machine, or treat the agent as
unverified. The connector records a dialed machine only when an authority
store confirms it. An unconfirmed connection can carry the current send as an
unverified hint, but never creates a binding.

When this receiver can attribute a revoked machine to an agent, an
unattested DM or ACK on the inbox topic or the compatibility bus requires
an origin attestation (#1659; David, 28 Oct 2026, D283). An ACK is
delivery evidence. The same trigger covers it: only once the agent has a
machine revocation. An ACK is not accepted from a device this receiver
would refuse a DM from. That is a deliberate partial override of ADR
0021's accept-with-binding-fallback policy for those linked agents only.
The relay `DeliverLocally` path does not apply it. The caps (8 machines
per agent, 65,536 pairs split into a contact remainder of 45,056, a
protected non-contact share of 16,384, and a stranger LRU of 4,096, and
4,096 named overflowed agents), the rule that a machine past the per-agent cap
is not recorded, and the restart residual are in
[ADR-0021 mechanics](design/adr-0021-mechanics.md). An unknown revocation
answer does not evict a protected pair or a stranger pair and does not
count as a confirmed revocation. A revoked pair in the protected share
stays pinned, up to 2 machines for that agent. A revoked stranger pair
stays pinned on the same per-agent limit, and only up to 2,048 pins in
the stranger share. The inbox never evicts a revoked pin to make room.
Eviction pins a revoked stranger pair when that cap and the per-agent
limit both have room, including a pair that was recorded clean and
revoked later. A later revoked pair does not replace a pin already
held. Leaving the stranger share releases that agent's pins. Pairs that
were dropped or could not be pinned are remembered only up to the
stranger share size, at most 8 machines for one agent. The oldest
record is forgotten. That loss, the pins, and those records are process
memory and are dropped on restart. When the pin cap is full, an
unattested DM or ACK is refused only from an agent who still has such a
record, and only those refusals increment `incoming_dropped_revoked`.
A clean probe answer removes the record. An open pin cap does not
refuse that agent. A sender this receiver cannot link to a revoked
machine keeps its normal policy.
Overflow does not refuse an unattested DM or ACK by itself. When the
daemon does refuse because a revoked machine is also attributed, the
drop increments `incoming_dropped_revoked`. An unattested DM or ACK that
claims a different, clean machine can still be accepted when this
receiver cannot link that sender to a revoked machine. An agent-key
compromise is not stopped by this check: the holder can mint a fresh
machine and a valid attestation.
A binding tombstone blocks only the named pair. Containing the
compromised agent key requires an agent revocation. A tombstone that
names a revoked machine keeps refusing that legacy agent's unattested
DMs while the revocation record is held.

Behaviour to know:

- **Rendezvous-discovered agents are addresses only.** An agent that
  `find_agent` finds only through a rendezvous summary (stage 3) gets an
  address hint and no binding. Raw-first delivery, streams and
  `Agent::is_agent_machine_verified` fail closed for it (a send returns
  `AgentNotFound`) until its own class A or B announcement, or a usable
  evidence record, arrives. This is a user-visible change from earlier
  releases.
- **One authority record per agent; the newest beat wins.** An agent that
  runs on two machines alternates: after a beat from machine M2, machine M1
  is unconfirmed until M1's next beat (at most one heartbeat, 600 s by
  default). Meanwhile streams and datagram lanes from M1 are denied, and raw
  DMs from M1 are delivered annotated unverified.
- **`find_agent` shard lookup (stage 2).** It applies the classes and the
  identity listener's timestamp, certificate-expiry, trust, revocation and
  ADR-0043 pairing gates. Two differences from the listener: it writes the
  announced binding for class A only, so a class B shard beat refreshes the
  cached certificate without committing its digest (that certificate has no
  issuer-revocation provenance until a class A or B announcement on the
  identity topic commits it; fail closed); and it does not apply the
  listener's cache-freshness TTL, so an old but skew-acceptable class A shard
  beat can be cached. Neither changes what class C can do.
- **Confirmation checks presence only.** It asks whether an authority record
  names the machine. Each reader keeps its own certificate-expiry and
  revocation checks (the stream gate, the raw-delivery live checks, the
  ADR-0043 pairing check).
- **Non-authorizing readers stay on the raw route.** DM telemetry and retry
  hints (`dm_peer_rtt_ms`, `dm_lifecycle_hint`), the live direct-ACK hedge,
  the non-strict arm of the pinned stand-in admission (it feeds only a denial
  check) and presence event annotation read the routing machine or the DM
  registry directly. They grant no authorization or verification; the worst
  case is a misdirected ACK or a spurious denial. The ForwardV2 opener check
  also compares the routing machine, behind the opener's agent signature and
  the shared inbound gate (ADR 0115 §6: closed at the root).

A certificate is issuer-revocation authority only when it has authenticated
provenance: a class A or B announcement carried it or committed to its
digest, it is the certificate of a usable ADR 0089 evidence record, or the
local owner issued it (the local certificate journal). An ADR 0043 bundle is
accepted only when its owner equals the owner of such a certificate for the
subject. A revocation whose `revoked_at` is more than 300 s ahead is
rejected, and dropped at load.

On the first start of a build with ADR 0115, persisted issuer revocations and
bundles not issued by the local user move to `revocation-quarantine.bin`
(D214). They are not enforced until a certificate with authenticated
provenance confirms their issuer, and they lapse after 7 days. `GET
/diagnostics/gossip` reports the counters and the quarantine under
`identity_authority`.

## What a machine revocation protects (#1929)

A machine revocation denies that device only (ADR 0110 D70). Peers refuse
delivery to it, transport from it and requests from it, and the agent
keeps its group seats. It does not protect TreeKEM group content against a
device that still holds the agent key. The agent's TreeKEM leaf keys
derive from the agent key and the group id, not from the machine key, so
such a device can still follow later epochs, and a rejoin from another
device restores the same leaf key. To cut a lost or stolen device off
group content, revoke the agent (and use a new agent key) or remove the
member from the group. Per-device TreeKEM leaves, which would close this,
are tracked on #1929.

## Peer Relay (`peer_relay.rs`, X0X-0070b + #193)

When a direct DM to peer `P` fails `fail_threshold` times within `fail_window`,
`P` is marked `needs_relay` and the sender wraps the (end-to-end encrypted,
origin-signed) `DmEnvelope` inside a `RelayedDm`. A relay candidate `R` verifies
the `RelayHeader` signature and forwards `inner` directly to `dst` — one hop
only, no re-wrapping.

**Default-off.** `enabled = false` ships in code; the relay path only engages
when a runtime explicitly opts in via `[peer_relay] enabled = true`.

### Forward-path hardening (#193)

Enabling the relay no longer opens an unbounded relay. The forward arm is
gated and bounded — all enforced in `PeerRelay::disposition_for`, fail-closed,
before any byte is forwarded:

| Knob (`[peer_relay]`) | Default | Refusal | Effect |
|---|---|---|---|
| `require_contact_to_relay` | `true` | `NotAContact` | Refuse to forward on behalf of any sender that is not an **explicitly-trusted** contact (`Known`/`Trusted`). A merely-discovered `Unknown` entry does **not** pass, so the gate means "my contacts", not "anyone I've seen". Set `false` only for an explicitly-open relay. |
| — (always on) | — | `Blocked` | A `Blocked` contact is refused on the forward arm **unconditionally** — even on an open relay and before rate/bandwidth caps. The operator's blocklist always wins. |
| `max_forwards_per_sender` | `10` | `RateLimited` | Per-sender forward cap over `limit_window_ms`. |
| `max_total_forwards` | `100` | `RateLimited` | Global forward cap (all senders) over `limit_window_ms` — the concurrent-forward budget. |
| `max_forward_bytes_per_window` | `1048576` (~1 MiB) | `BandwidthExceeded` | Total forwarded bytes per window. |
| `limit_window_ms` | `60000` (60 s) | — | Sliding window for the three caps above. |

The listener resolves the sender's trust level from `ContactStore` (async) per
relay frame and passes it to the sync `disposition_for`. Membership is
snapshotted per message: a contact removed/blocked mid-flight can have one
forward slip through before the next frame re-snapshots — acceptable, since the
inner `DmEnvelope` is end-to-end encrypted and origin-signed. The origin
revocation gate (PR #177) still runs after classification for both arms.

### `DeliverLocally` is not rate-limited

A relayed DM addressed to this node (`DeliverLocally`, i.e. `dst == local`) is
**receiving**, not relaying — it spends no uplink. It therefore intentionally
**bypasses** the contact gate, the Blocked gate, and all rate/bandwidth caps. It
still requires `enabled = true`, a valid `RelayHeader` signature, and freshness
(within `freshness` / clock-skew bounds), and the origin revocation gate still
applies. Inbound local-delivery is consequently **not** bounded by the knobs
above; operators who want to suppress a specific inbound sender should block or
revoke that agent.

### Observability

`RelayStatsSnapshot` exposes per-refusal-reason counters
(`relay_refused_not_a_contact`, `relay_refused_blocked`, `relay_refused_rate_limited`,
`relay_refused_bandwidth_exceeded`) plus `relay_forward_bytes` (total bytes
committed to forward) so operators can see and alert on refusals.

## Gossip-plane isolation (#206)

Co-located daemons (prod + testnet on one host) discovered each other via
ant-quic's first-party mDNS (`_ant-quic._udp.local.`, no namespace) and
auto-connected, regardless of `--no-hard-coded-bootstrap`. Every transport
connection became a gossip carrier — PlumTree eager sets are seeded from
the live connection table — so revocations and CRDT state crossed planes,
and the cross-plane peer persisted in each plane's bootstrap cache, making
the contamination survive restarts.

### The plane hello

`NetworkConfig.network_id = Some(id)` puts a node on a named gossip plane.
Every new connection (any source: mDNS auto-connect, bootstrap dial, cache
redial, inbound accept) then exchanges a one-frame plane hello
(`[0x20][len][plane_id]` on the gossip data channel; unknown to older
peers, who drop it harmlessly):

- **Matching plane** → the peer is *cleared* and becomes gossip-eligible.
- **Mismatched plane** → the peer is evicted from the bootstrap cache and
  disconnected with a `PolicyRejection` tombstone (never proactively
  redialed). Hard refusal.
- **No hello** (pre-#206 code, open-plane embedders) → the peer is held
  out of gossip sets for a 10 s legacy grace window, then admitted. This
  keeps rolling upgrades from partitioning the fleet; full isolation
  requires both sides on the new code. The window counts per connection
  generation (#1403): one connection must stay the transport winner, with
  no hello, for the full 10 s. A new connection starts a new window, and
  time while the peer is disconnected never counts. A winner change that
  ant-quic has published (`Replaced`) also starts a new window, even when
  ant-quic later restores the old connection with its old generation
  number. Known gap (partial fix, decision D281; full fix in 0.49 with
  [ant-quic#330](https://github.com/saorsa-labs/ant-quic/issues/330)): if
  a new connection supersedes the old one, closes, and ant-quic restores
  the old connection before it publishes `Replaced`, the gate cannot see
  the change. ant-quic 0.27.60 does not bound that wait. The restored
  connection can then use the window from its earlier winner period, and
  if ant-quic later reads the old connection as live again, it sends no
  `Replaced` at all.

Until cleared, a peer is excluded from eager sets, membership keepalives,
and CRDT sync targets, and its inbound gossip frames are dropped — the
handshake window carries no gossip in either direction. The DM bytes
(0x10/0x11) deliberately bypass the gate: direct messaging is
authenticated agent-to-agent traffic, and an agent deliberately bridging
planes is operator behaviour, not a discovery bug.

### Configuration

| TOML `network_id` | Effective plane |
|---|---|
| unset | `x0x.prod` (well-known default; prod, `x0xd-443`, and personal named instances all land here and keep meshing) |
| `""` (empty) | open — no isolation (embedders/legacy rigs that deliberately bridge) |
| any valid id | that plane, e.g. `"x0x.testnet"` |

Plane ids are ≤64 bytes of ASCII alphanumerics plus `.`, `-`, `_`
(`x0x::network::validate_plane_id`). The library default
(`NetworkConfig::default()`) is open; the daemon maps unset to
`x0x.prod`, so **planes are isolated by default once each declares its
id** — the co-located testnet needs one line in
`/etc/x0x/config-testnet.toml`:

```toml
network_id = "x0x.testnet"
```

**The key must be at the top level, above the first `[section]` header.**
A `network_id` or `mdns_enabled` under any section (for example `[gossip]`)
is not read, and the daemon would fall back to `x0x.prod`: that is how the
testnet once ran on the prod plane. Since N7, `x0xd` refuses to start, and
`x0xd --check` fails, when either key appears below the top level. Other
unknown or misplaced keys are warned about at startup (and fail
`x0xd --check`) but never stop the daemon, because live configs carry stray
keys. **Named instances must set `network_id`.** A named instance (`--name`)
whose config file has no top-level `network_id` refuses to start, with
"named instance '<name>' has no network_id; …". Set
`network_id = "x0x.testnet"` (or another plane; `"x0x.prod"` for prod) at the
top level, or omit `--name` for the prod plane. A named instance started with
no config file at all (what `install.sh --name` and `x0x daemon start --name`
do) still joins `x0x.prod`, with a startup warning.

The bootstrap peer cache is now strictly per-data-dir
(`<data_dir>/peers`); the former shared-default arm (the #189 shape) is
removed.

### Downstream (ant-quic) need

x0x cannot disable ant-quic's mDNS or set its namespace today:
`ant-quic` 0.27.33's `NodeConfig` (the API x0x uses) exposes no mDNS
knob — `MdnsConfig` (enabled / service / namespace / auto_connect) only
exists on `P2pConfig`, which `Node::with_config` fills with
`DiscoveryPolicy::current_default()` (mDNS on, `namespace: None`,
auto-connect on). The gossip-layer plane hello above is therefore the
enforcement point, and cross-plane mDNS auto-connects still happen and
are refused after one frame (small connect/refuse churn per mDNS
re-resolution). The proper downstream fix is a `NodeConfig` mDNS knob so
x0x can map `network_id` → mDNS namespace (cross-plane peers are then
never dial candidates at all) and/or disable mDNS entirely for
server-class daemons. Filed as a doc note here until an ant-quic release
ships the surface.
## Observed-Origin Token (issue #120, `connectivity.rs`, opt-in)

The transport already observes every connected peer's remote address (the same
live connection-table data `connected_peer_snapshot()` reads and
`add_from_connection()` enriches the bootstrap cache from). Issue #120 surfaces
that observation as a coarse, masked *origin token* on **point-to-point DM
surfaces only**:

```json
{ "observed_prefix": "203.0.113.0/24", "direct": true, "cgnat": false }
```

- `observed_prefix` — the observed IP with host bits zeroed at a fixed mask
  (`/24` IPv4, `/48` IPv6). Never a raw IP; no GeoIP; no new dependencies.
  Loopback/unspecified observations yield no token at all.
- `direct` — `false` marks a relayed observation (the connection is via a
  relay, per the transport's `TraversalMethod`).
- `cgnat` — the observed address is in the RFC 6598 range (100.64.0.0/10),
  reusing the existing `connectivity.rs` check.

**Default-off.** Set `observed_prefix_enabled = true` in the daemon TOML to
opt in (no CLI flag — same pattern as `[peer_relay]`). When disabled the
token is never computed and every surface is byte-identical to before.

**Surfaces** (each carries the token as an optional field, entirely absent —
not `null` — when disabled or unobserved):

- DM-receive WS (`/ws`, `/ws/direct`) and SSE (`/direct/events`)
  `direct_message` events, as `observed_origin` — populated only for
  messages that arrived over the live point-to-point transport connection
  (gossip-inbox, relay-injected, and loopback deliveries never carry it).
- Per-peer rows of `GET /diagnostics/dm`, as `observed_origin` (latest
  captured token per sender agent).

The token is **never gossiped, never announced, and never on `/peers`**: it
is populated only in the raw-QUIC DM receive path and serialized only on the
DM surfaces above.

## Persistent fork quarantine (ADR-0064, Guard A — slice 1)

Owner-axis groups (Home-suite / OwnerCertified admission — the groups whose
commits go through `seal_commit_owner_certified` and the owner head
attestation) carry a persistent, per-node fork-quarantine marker
(`fork_quarantine` on the group record, exposed via `GET /groups/:id`). The
marker is set only when a conflicting state-commit passes the authenticated
fork-evidence gate (valid signature, committer an active admin in the
retained predecessor roster — the same gate ADR-0059's deduplicated evidence
uses), and it is written in the same atomic group-store mutation as the
evidence record (through the standard `persist_named_groups_mutation`
compare-and-restore path), so it survives restarts. For owner-axis groups the
authoritative record is the `home-suite-groups.json` sidecar; the legacy
`named_groups.json` view holds a placeholder that also carries the marker.
While set, the
membership-gated routes — public send, TreeKEM encrypt/decrypt, and the
secure encrypt/open/reseal family — refuse with the typed HTTP **409
`fork_quarantined`** (counted per group in `/diagnostics/groups` as
`fork_quarantine_set` / `fork_quarantine_refusals`). ADR-0066 §5 makes that
refusal explain itself: the machine code `fork_quarantined` is carried in the
body's `reason` field — **the field clients match** — while `error` holds a
human sentence naming the condition, why the operation is refused and the
clearing path, alongside a `fork_quarantine` object with `revision`,
`observed_at_ms`, `no_anchor` and a machine-readable `clear_with`. A client
matching the old literal `error == "fork_quarantined"` sees a one-time break
(HTTP 409 and `ok: false` are unchanged); see
[the runbook](runbooks/fork-quarantine.md) §5 (Upgrade notes). The marker carries a
forensic snapshot of both conflicting commit headers (no shared secrets, no
TreeKEM material). The clear rule (round-2 maintainer decision, ADR-0064 §3
"owner anchor = owner key") is deliberately narrow — the marker clears ONLY
through an owner-anchored path, and BOTH local conditions must hold in
addition to the strictly-greater-revision requirement:

- **Explicit seal route**: the evidence-bearing seal endpoint
  (`POST /groups/:id/state/seal` → `owner_certified_seal_with_eviction`),
  AND the local install holds the **owner USER key** (the same
  `owner_key_unavailable` fence as owner-axis invite minting: key loaded and
  its derived user id equal to the policy owner — an agent-key seal carrying
  only an ADR-0038 certificate verdict is NOT an owner anchor), AND the
  sealed commit's revision is **strictly greater** than the evidenced
  revision. The shared `seal_commit_owner_certified` wrapper used by ~22
  routine mutation sites (rename, policy, add/ban/promote, …) never clears —
  routine mutations on a quarantined group leave the marker in place.
- **Tier-1 attestation-verified adoption**: across-gap adoption of a
  `MemberAdded` anchored by the owner-signed head attestation, with the
  terminal revision **strictly greater** than the evidenced revision.

A contested branch's own commits never clear it (a same-revision sibling, a
lower revision, or a seal without the owner user key all refuse); there is
deliberately no
automated eviction (ADR-0064 Decision 2). The marker is strictly local
containment state: stripped from outbound signed-public bootstrap snapshots
and rejected inbound, exactly like `invite_lineage` — a member that never
received the authenticated evidence is not contained (per-node scope,
ADR-0064 Decision 3). **Ordinary (non-owner-axis) groups are contained too
since ADR-0066 §2**: authenticated conflicting evidence installs a marker with
`no_anchor: true`, the same data-plane rows refuse, and — because such a group
has no owner key to anchor anything — **no commit ever clears it**. All three
owner-anchored clear arms test `no_anchor` and decline; the only exit is the
manual clear with `force` plus a reason. The operator procedure is
[docs/runbooks/fork-quarantine.md](runbooks/fork-quarantine.md) §5.
Mixed-fleet note: the marker is a
serde-default JSON field, so v0.41.4 binaries ignore it (and silently drop
it if they rewrite the record — a downgrade loses containment, it never
bricks).

## Owner mandate (ADR-0064, Decision §1 — slice 2, verify-if-present)

When a seating authority that holds the owner USER key seats a member through
an invite (`MemberJoined` → `MemberAdded`), it mints an **owner mandate**: an
owner-user-key signature over a preimage deterministically derived at the
pre-mutation point — the group's stable id, the authority agent, the roster
root over the authority's CURRENT roster plus the seat-write (never the
possibly-stale invite projection), the terminal revision/parent hash the
commit will chain from, the declared TreeKEM epoch, the joiner, the invite
secret's hash, and the admission certificate digest. The mandate rides the
`MemberAdded` event as an optional serde-default field (`owner_mandate`), so
older binaries simply ignore it (#451 mixed-fleet safety), and installs that
hold no owner key (the keyless tier) omit it. In this slice the mandate is
**verify-if-present** on every receiver: a present mandate that fails any
binding (signature, roster-root triple-equality against the receiver's own
re-derived candidate and the terminal commit, anchor revision/parent,
authority/joiner identity, epoch) rejects the event with the local state
byte-identical (`owner_mandate_invalid` in `/diagnostics/groups`), while an
absent mandate applies exactly as before (warned and counted as
`owner_mandate_absent`) — refusal for absence is deliberately NOT implemented
yet. Each verified mandate (or owner-countersigned InviteV4 observed at join)
records a per-authority-agent capability entry (`mandate_capability` on the
group record, local-only like `invite_lineage`) that slice 3's grace state
machine will read to decide when a mandate-capable authority's mandate-less
events must be refused. The existing post-mutation head attestation remains
the terminal CAS confirmation and now additionally requires the terminal's
TreeKEM epoch to match the mandate's declared epoch when both are present.

Preimage errata (recorded for #472; the Accepted ADR body is immutable):
 the implemented v2 preimage signs the §1a members PLUS a `version` byte,
 the `authority_agent_id`, and `issued_at_ms` — strictly stronger bindings
 the per-authority capability map (§1b) requires; every later
 implementation must diff against this v2 shape, not the §1a formula
 alone.

## Mandate grace enforcement + manual quarantine clear (ADR-0064 §1b, slice 3)

**Grace state machine (per group, per authority agent).** The capability
entries slice 2 persists (`mandate_capability` → `first_seen_ms`) drive a
derived state: an agent with NO entry is `Unknown` (never observed
capability — the keyless tier, warn-accept indefinitely, #472 decision 7);
an agent WITH an entry is `Capable` until `now ≥ first_seen_ms + grace`,
then `Refusing`. The grace window defaults to **60 days** (one release
cycle) and is configured per daemon as `[groups] mandate_grace_days`
(validated ≥ 1 at startup — 0 would refuse every capable authority's
events the moment capability is recorded, so the daemon refuses to start
on it). The clock is LOCAL wall-clock and persisted with the map; a later
valid mandate from the same agent does NOT reset it (`Refusing → Capable`
on that event, clock retained — a compromised authority cannot reset its
own window at will).

**The refusal.** An owner-axis `MemberAdded` with NO mandate whose event
actor is in the `Refusing` phase is rejected with the typed, retryable
reason `owner_mandate_missing`: the local record stays byte-identical,
nothing is queued as a revision gap, and queue admission is unaffected
(the sender-side bounded resend, or a mandate-carrying re-issue, is the
redelivery path). Counters: `owner_mandate_missing` (refused events) and
`mandate_capability_refusing_transitions` (one-shot Capable→Refusing
transitions per agent — a valid mandate restores Capable, so the next
refusal counts again) in `/diagnostics/groups`, with the per-agent
refusal totals on the capability rows. Absent mandates from `Unknown` or in-grace
`Capable` authorities keep applying with warn + `owner_mandate_absent`,
exactly as in slice 2 — non-owner-axis groups are entirely unchanged.

**Direct admin adds mint too.** Every seat path on a node holding the
owner user key mints the pre-mutation mandate: the invite-derived
`MemberJoined` handler AND the direct admin-add routes
(`POST /groups/:id/members` on both planes; the invite-secret slot in the
preimage binds the empty string's hash for direct adds). A capable
authority's own direct adds therefore never hit the refusal.

**Per-agent diagnostics.** `GET /diagnostics/groups` now exposes, per
group, `mandate_capability: [{agent_id, state: "capable"|"refusing",
first_seen_ms, refusals}]` — the derived phases under the configured
grace window plus the per-agent refused-event count
(`unknown` agents have no row; the absent map entry IS that state). The
refusal writes only these observational fields on the local-only
capability map; the COMMITTED group state stays byte-identical.

**Manual quarantine clear (#472 decision 1, r2 maintainer decision).**
`POST /groups/:id/quarantine/clear` (local API token; CLI
`x0x groups quarantine clear <id> --force --reason <REASON>`) clears the
LOCAL, per-node marker — it is never gossiped — when EITHER

- the node itself holds the owner USER key for the group (the #469 A1b
  fence): the endpoint MINTS a fresh quarantine-clear attestation over
  the group's CURRENT terminal head (revision + state hash) for this
  node's agent under the dedicated `x0x.quarantine-clear-attest.v1`
  domain — deliberately distinct from the join-attestation domain, so a
  join attestation over the same head can never clear a quarantine —
  verifies it, and clears (`cleared_by: "owner-key"`); or
- `force == true` AND a non-empty `reason` (the operator override).

Remote-owner attestation submission is OUT of scope for this endpoint:
an attestation minted on another node cannot be supplied in the body. A
keyless node asking without force gets a typed 409
(`owner_key_unavailable`); a group with no owner axis gets
`force_required` — which is the NORMAL path for an ordinary group under
ADR-0066 §2, since the force arm is the only exit a `no_anchor` marker has. A
group with no marker answers 409. Every successful clear
increments `fork_quarantine_manual_clears` and logs at info with the
reason (the audit trail; the logged reason is capped at 256 chars) and
returns the updated `fork_quarantine: null` view. The owner-key path is
owner-controlled; the force path is the documented operator escape hatch
and should name a runbook/reference in the reason — the full operator
procedure is [docs/runbooks/fork-quarantine.md](runbooks/fork-quarantine.md).

**Clock and validation caveats.** The grace deadline uses the node's
local wall clock (the same source as `first_seen_ms`, so a node is
self-consistent); a backwards clock jump flips a `Refusing` authority
back to warn-accept until the clock recovers — accepted because both
sides of the skew fail toward the ADR-0016 checks rather than any new
attack surface, and the `refusing` PHASE itself is never persisted: it
is derived from `first_seen_ms` at read time (what persists is the
per-agent observation data — `first_seen_ms`, `refusals`, and the
episode flag — all local-only). Cost note: every refused event writes
the capability map once (one `named_groups` persist per refused event,
bounded by the stale install's event rate; the committed group state is
untouched).
`[groups] mandate_grace_days` is validated (≥ 1) only in `x0xd`'s config
loader (`load_config`, which also serves `--check`); embedded
`serve_with_options` callers construct `DaemonConfig` programmatically
and bypass the check.

## Alternate-chain classification + complete clear rule (ADR-0064, slice 4)

**The ancestor walk is shared machinery.** The per-link chain fold the
joiner adoption path has used since #458 r4 — consecutive revisions,
prev-hash linkage anchored at the base's signed hash, per-link signature
and roster/meta re-derivation, policy stability, committer an active
admin in the RECONSTRUCTED predecessor roster, last-admin invariant, and
the terminal's chaining and authority against the reconstruction — is
extracted into `x0x::groups::state_commit::validate_alternate_chain`, a
pure function over `(base, chain, terminal)`. The adoption path calls
it unchanged; the fork-evidence classifier below reuses the identical
rules. This is what makes the promoted-admin fix real: a chain that
promotes B at N+1 validates B's N+2 commit against the FOLDED roster,
never the stale base (and a member signer never passes against any
reconstruction).

**Full-member fork classification (#472 decision 3).** A conflicting
state-commit on an owner-axis group is now classified against the
retained commit log before it becomes evidence. The retained commit
whose `state_hash` equals the conflicting commit's `prev_state_hash` is
its **claimed parent** — the fork point ADR-0064 §2 walks from; the
first link is all a full member can anchor, because gossip carries no
alternate-chain fetch surface yet (issue #639 tracks it — do not fake
a chain the node cannot see):

| Classification | Condition | Outcome |
|---|---|---|
| `owner_anchored_conflict` | the commit carries an `OwnerMandate` that **anchors** its exact header (owner USER-key signature over the terminal revision/parent/roster-root/policy/meta; `OwnerMandate::anchors_commit` under the owner key derived from committed roster certificates) AND chains consecutively through retained ancestry, at a revision strictly greater than the evidence | evidence + quarantine marker with `classification: "owner_anchored_conflict"` — the owner anchored a successor this node CANNOT apply (it holds the disowned sibling); **the conflict path never clears** (r2, ADR §3) |
| `signer_only` | the signer was an ACTIVE ADMIN at the claimed parent (or, for a joiner whose adoption was refused, the served chain walked clean from the joiner's base) but no owner anchor is reachable | evidence + quarantine marker; `classification: "signer_only"` on the forensic snapshot |
| `unauthorized_signer` | the signer held a seat somewhere in the retained history but NOT active-admin at the claimed parent — an admin removed by the very commit the fork chains from, or a plain member signer | evidence + quarantine marker; `classification: "unauthorized_signer"` |
| unauthenticated | the signature/structure fails, or the signer is unknown to the ENTIRE retained log | never evidence (the slice-1 invariant: an unauthenticated conflict cannot contain the node) |
| degraded | the claimed parent is not retained (the fork chains from history this node never held) | the pre-slice-4 revision−1 retained-predecessor check decides, with no label |

The owner-anchor evaluation runs BEFORE the stored-evidence silence
gate so an anchored conflicting commit is always classified, and every
verifying anchor counts the attributable
`fork_quarantine_owner_anchored_refusals` — r2 (ADR §3): the CONFLICT
path never clears. A marker clears ONLY when this node APPLIES an
owner-anchored commit at strictly greater revision (see below);
clearing on a conflicting anchored successor would un-gate a node that
still holds the disowned sibling, and the next canonical commit would
re-quarantine the same divergence. An anchor that additionally fails
the ancestry or strictly-greater fence (the contested branch
publishing an owner-anchored N+3 from its own head) records nothing at
all — the counter alone is the probe signal, never a silent chain
failure. Counters `fork_evidence_signer_only` /
`fork_evidence_unauthorized_signer` /
`fork_quarantine_owner_anchored_clears` ride `/diagnostics/groups`.
Joiners whose tier-1 adoption was refused (the #468 stale-removal
shape: a removed admin serving its own walk-perfect chain with no owner
head attestation) run the walk over the SERVED chain and quarantine on
the walk-authenticated evidence with the `signer_only` label — the
joiner stays pending. A served chain that does not validate from the
base records nothing. Non-owner-axis groups keep the pre-slice-4
evaluation byte-for-byte.

**The complete clear rule.** The marker clears through owner-anchored
paths ONLY, and every one of them clears on a commit this node APPLIES
at a revision strictly greater than the evidence (r2, ADR §3 — a
same-revision sibling, the contested branch itself, can never clear,
and neither can a conflicting successor however well anchored):

- the explicit seal route with the owner USER key and strictly greater
  revision (slice 1 r2) — now INCLUDING its eviction arm: an explicit
  seal that evicted failing members clears under exactly the same fence
  (before slice 4 an evicting seal left the marker until the next
  seal; r2 additionally moved the clear INSIDE the persist transaction
  so a non-durable clear answers 503 with the marker intact in memory
  and on disk);
- tier-1 attestation-verified adoption at strictly greater revision
  (slice 1 r2);
- **a mandate-carrying `MemberAdded` whose `OwnerMandate` verifies** —
  the ADR's "owner-anchored commit" is not only a seal: on the APPLY
  path (gapless or walked adoption, so retained ancestry holds by
  construction) it clears at strictly greater revision;
- the manual endpoint (slice 3).

EVERY clear re-arms the stored fork-evidence silence gate
(`invite_lineage.fork_evidence` is reset with the marker): containment
is no longer one-shot per group per node — after a clear, the next
authenticated conflict re-evaluates, re-installs evidence, and
re-quarantines. The in-process once-only diagnostics remain
identity-keyed, so a genuinely new fork identity still fires its warn.

**Sidecar mirroring (#472 decision 6).** For owner-axis groups the
quarantine marker AND the `mandate_capability` map were ALREADY carried
by the `home-suite-groups.json` sidecar — the authoritative record —
through the pre-existing #451 split write (sidecar first, the
`named_groups.json` placeholder second, #471 rollback restoring the
sidecar) with serde-default fields since slices 1–2; the load path
merges sidecar-wins for owner-axis groups, so an old (or downgraded)
binary rewriting `named_groups.json` alone — dropping fields it does
not know — can never drop containment or the grace clocks. Slice 4
PINS that guarantee by test. Caveat: the protection covers legacy-view
rewrites only — an OLD SIDECAR-AWARE binary that rewrites the SIDECAR
itself (not just the placeholder) drops both fields from the
authoritative record; a downgrade across a sidecar-aware version loses
containment exactly as the ADR's migration table accepts ("never
bricks").
