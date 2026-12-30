# A05 Connectivity Discovery and Names

- **Status:** Accepted (David, course-correction directive, 7 Nov 2026, ruling 2)
- **Revision:** 1
- **Date:** 2026-10-05
- **Decision owner:** David Irvine
- **Direction:** Confirmed by David (D198) on 2026-10-05 for this team review.
- **Replacement activation:** Active since 7 November 2026. The 15 accepted slots are the live decision authority.
- **Supersedes:** The archived numbered records mapped to this slot in [TRANSFER.md](TRANSFER.md). The archive stays the historical record. Existing implementation gates remain in force.

David accepted the 15 slots at their current revisions on 7 November 2026 (course-correction directive, ruling 2). They are the live decision authority. The numbered records stay in [docs/adr-archive](../../adr-archive/ARCHIVE.md) as the historical record. [docs/adr-archive/move.json](../../adr-archive/move.json) records the archive transfer David accepted on 10 October 2026. Use the [index](README.md) for the current rules.

x0x connects verified peers and gives applications controlled byte streams and machine-service access. A working network path does not itself grant access to a service.

## Context

Devices can change address, sit behind NAT, sleep, or lose access to UDP. Users need clear connection results. Applications must not depend on one fixed bootstrap server or confuse a discovered name with verified identity.

## Decision

We will retain ant-quic as the transport boundary. It owns transport connection setup, NAT traversal and transport path management. x0x supplies identity evidence, application policy and the required application protocols.

Bootstrap nodes are seed hints. A peer with usable saved or discovered contacts must not require a global directory to communicate with those contacts.

Discovery uses authenticated information where authority is required. Unverified address hints can be tried under resource limits, but a successful connection must still prove the expected identity.

mDNS and local discovery belong in the transport layer. Avoid a second independent discovery system with conflicting peer state.

Receive-side transport hardening in ant-quic 0.27.61 is accepted (David, 2026-10-17; archived as [T-ant-quic-0-27-61-transport-hardening](../../adr-archive/transient/T-ant-quic-0-27-61-transport-hardening.md)): stream reassembly merges overlapping or adjacent chunks without re-copying buffered bytes, `read_to_end` enforces its size and entry-count bounds, the DATAGRAM receive limit applies to the whole encoded frame per RFC 9221 §3 and is capped at the advertised `u16` value, an advertised limit of 0 rejects every DATAGRAM frame, and the sender treats a peer limit of 0 or 1 as datagrams unsupported. The x0x API is unchanged.

Amendment of 15 Nov 2026 (Claude, under David's delegation of design decisions of 10 Nov 2026; [#1346](https://github.com/saorsa-labs/x0x/issues/1346), PR #1772). x0x pins ant-quic `=0.27.62`. Against 0.27.61 it only adds `SendStream::connection_generation()` and `RecvStream::connection_generation()`, which give the generation of the connection that carries the stream (`u64::MAX` when unknown) (ant-quic#327, David's go of 3 Nov 2026). The evidence Hello reply gate now charges the generation of the accepted stream. It no longer refuses after it sees a newer generation. Each connection generation gets one Hello attempt in each direction of winner movement, so a follower that adopts an older winner (ant-quic ADR-017) answers a Hello on that connection. The attempt record is bounded (4 generations). When a full record forgets its smallest generation, that generation stays consumed only if no never-tried generation lies between the eviction floor and it; with such a gap the floor does not rise, so the forgotten generation can try once more. The shared 60-second machine gate, which is unchanged, bounds that repeat Hello to one per window per peer. This is a known limit against the issue's "never re-arm" aim. An unstamped stream never spends or blocks an attempt. The Hello frames do not change; only the time when a reply may be sent changes.

### Alternate bearers

BLE, serial and radio are alternate bearers under ant-quic; their scaffolding is in the ant-quic crate and x0x does not call it (D275, 14 Oct 2026; archived as [T-alternate-bearers](../../adr-archive/transient/T-alternate-bearers.md)). When a bearer is in use:

1. The path must prove the expected peer identity. A radio neighbour gains no authority from the link.
2. Members who can reach each other keep the group state they already hold.
3. The bearer must carry membership actions, messages and small shared-data deltas. Files, media and full state images are bulk, and the group must be able to defer or refuse bulk. No byte budget is set.
4. Public-group discovery may stop. Members who already hold the group do not need the directory.
5. x0x must not add a BLE, serial or radio stack beside ant-quic.

Wiring these bearers into x0x stays a target until a test exchanges a group message and a small delta on one named bearer while the wide network is down, and defers or refuses bulk.

## Paths and status

Prefer a usable direct path. Use an allowed relay path when required and supported. Report which path is active, why a connection is waiting, and whether the wait can be retried.

UDP on port 443 remains UDP. It is not an HTTPS fallback and does not guarantee access through a network that blocks UDP.

A connection failure must have a bounded attempt and a queryable reason. Retry policy must avoid endless work on revoked or permanently denied peers.

A JOIN seed that answers a dial and then closes before admission waits a loss cooldown (D252, accepted D256, 2026-10-12; archived as [T-join-loss-pacing](../../adr-archive/transient/T-join-loss-pacing.md)). x0x reports the loss to saorsa-gossip, which starts a cooldown for that seed address: 100 ms, doubled after each loss, at most 30 s, plus the JOIN jitter. The cooldown belongs to the address for the whole join and does not reset. The next attempt starts at the later of the dial backoff and the loss cooldown, uses no attempt while it waits, and a ready admitted address goes first. The dial backoff, the at-once retry after a plain send failure, the suppressed-peer rule and the ten-attempt budget per address stay unchanged.

The connectivity target is reliable operation across the owner's devices. Claims of better reach or lower cost than another network require measured evidence.

## Streams and machine services

Use the existing stream boundary for application byte streams. Register each protocol and apply its required authority rule.

Forwarding reaches explicitly allowed services. It does not create a general IP VPN, subnet router or exit node. Loopback target limits remain in force unless a separate accepted revision changes them.

Persistent forwards must retain their target identity. If a name later resolves to a different identity, keep the forward down until the owner approves the new binding.

An optional SOCKS interface must apply the same target restrictions and authentication. It must not silently provide arbitrary internet or local-network access.

## Names

Use owner-approved local names as labels for cryptographic identities. A display name received from the network is not a global registration.

Name resolution must show the identity selected. Stored owner and device bindings prevent a name change from redirecting access to an unrelated peer.

## Consequences

Existing peers can continue without a global directory. Discovery can still fail when no useful contact is reachable. Applications must explain path failures and keep service permissions separate from connectivity.

## Alternatives

A central coordinator can simplify discovery, but it creates a service dependency for the relationships x0x is intended to preserve.

A full IP overlay can support more applications, but it expands routing, operating-system and permission scope. We retain controlled application streams and service access.

## Current implementation

QUIC transport, discovery, streams and loopback forwarding exist. Friendly names, persistent forwards and SOCKS are a separate Phase 2 design. They must not be described as a complete shipped tailnet.

The bearer scaffolding named under Alternate bearers above is in the ant-quic crate. x0x has no `src/transport` directory. `TransportAddr` in ant-quic `src/transport/addr.rs` names `Ble`, `LoRa` and `Serial`. `TransportCapabilities` in ant-quic `src/transport/capabilities.rs` names `ble`, `lora_long_range`, `lora_fast` and `serial_115200`. Feature `ble` builds `BleTransport` in ant-quic `src/transport/ble.rs`. x0x does not enable `ble` and does not call `BleTransport`.

[A06](A06-r01-gossip-relay-roles-and-resource-limits.md) owns relay duties and resource limits. [A03](A03-r01-trust-permissions-sharing-and-revocation.md) owns service authority.

## Validation

Test a cold start, saved-peer start, NAT changes, packet loss, a relay path and a network that blocks UDP. Report unsupported cases clearly.

Restart a persistent forward and verify the same target identity. Change the name binding and confirm that the forward refuses the new target.

User-identity consent is durable (amendment of 10 Nov 2026). A successful consented `POST /announce` writes the consent record `user-consent.bin` in the identity directory. At the next start the daemon loads the record before its first announce, so the startup announce and the heartbeats carry the user ID and the agent certificate. After an unattended restart, owner-principal forwards return with no operator step. The record applies only to the identity it names; if the certificate, the disclosed user ID or the agent ID is different, or the file is missing or cannot be read, the daemon announces without the user identity and continues to start. To withdraw consent, send `POST /announce` with `withdraw_consent: true` (CLI `x0x announce --withdraw-consent`); this removes the record and the daemon announces anonymously. For the `tailnet-r4-e2e` restart row, restart the opener, send no announce, and require the forward to be back within 30 s after `/health` answers. A receiver that has not yet seen the opener's announce admits the forward from evidence only when it holds a usable evidence record for that agent on that machine, the machine is enrolled for the same owner, and an owner-principal connect ACL entry covers the target ([A03](A03-r01-trust-permissions-sharing-and-revocation.md) amendment of 11 Nov 2026). Authority: David delegated the decision to Claude, chat 10 Nov 2026; Claude chose durable consent, in line with ruling A on #1107 (20 Oct). This paragraph supersedes the next paragraph and amends the restart row of archived ADR 0074.

Superseded on 10 Nov 2026 by the paragraph above; kept as the record of ruling (b): User-identity consent stays in memory only. After a restart, the opener presents its owner certificate again only after a consented `POST /announce`. For the `tailnet-r4-e2e` restart row, restart the opener, give consent again with that announce, and require the forward to be back within 30 s after `/health` answers. An unattended restart keeps owner-principal forwards denied until consent is given again. This is expected behavior, not a failure (David's ruling (b), 8 Nov 2026; it amends the restart row of archived ADR 0074).

Pure-PQC single-signature `MachineAnnouncementV4` (`X0XMA4`) (amendment of 29 Nov 2026, #2188 Slice 5; delegated design decision under David's 10 Nov 2026 delegation and A15). `MachineAnnouncementV4` carries every V3 machine endpoint, NAT/relay hint, ML-KEM-768 enrollment key, and per-agent placement digest under a single FIPS 204 ML-DSA-65 signature over domain `x0x.machine.announce.v4\0` + `postcard(unsigned)`, framed as `X0XMA4 || version=4 || encoding (0=raw, 1=deflate) || body` with ADR 0085 exact-body consumption and `16 KiB / 32 KiB` wire/decompressed caps, eliminating the redundant 3,309-byte V2 base signature embedded in `MachineAnnouncementV3`. The `x0x.machine.announce.v3` discovery listener transparently accepts `X0XMA4` alongside legacy bincode V3 (failing closed without bincode fallback once `X0XMA4` matches); the storm-control guard transparently verifies and deduplicates valid `X0XMA4` frames using the exact same BLAKE3 content digest as V3 (classifying malformed or future-version `X0XMA4` frames as `Undecodable` to preserve fail-open forward compatibility, while receivers reject them). Publishers continue emitting V3 until mixed-version peers upgrade.

Default-on `nat64_synthesis` and verified community coordinator/relay hints (amendment of 2 Dec 2026; David's explicit Phase 2 direction of 2 Dec 2026 and A15). Public configuration defaults `NetworkConfig::default().nat64_synthesis` and `DaemonNetworkConfig::default().nat64_synthesis` move from `false` to `true` (opt-out via `[network] nat64_synthesis = false`) so IPv6-only clients synthesize NAT64/PREF64 IPv4-to-IPv6 candidates automatically. Outgoing announcement hint selection (`select_capability_hints`) retains the `#1112` anti-spoofing invariant (self-asserted gossip `is_coordinator`/`is_relay` wire flags remain informational only and never qualify a peer) and adds a second locally verified tier strictly behind the operator seed tier up to `MAX_COORDINATOR_HINTS` (8): directly connected peers whose normalized observed remote address is globally routable (`is_publicly_advertisable`), not on a compiled-in bootstrap seed IP (excluding allocated relay ports), and not an IPv6 NAT64/transition address (`64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/32`), with no pair-scoped seed-pin mismatch, and backed by a fresh Global-scope outbound direct reachability observation matching that exact observed address in this node's own `BootstrapCache` (`reachable_addresses` + `has_global_direct_reachability()`). Tier 2 candidates are ordered by a per-announcer BLAKE3 hash (`x0x.tier2.hint.order.v1\0 || own_machine_id || candidate`) before capping so low-ID key grinding cannot capture community slots fleet-wide while announcement digests remain deterministic, and Tier 2 admissions record `SelectionChoice::NonBootstrap` in `SelectionSkew`. No wire format change.

Zero-peer bootstrap re-dial (amendment of 17 Dec 2026; delegated design decision under the 10 Nov 2026 delegation and A15; #2693). `join_network` previously dialed configured bootstrap nodes once, leaving a node stranded forever if all peers dropped past the 5-attempt bounded per-peer redial (the feeler skips zero peers, the online reconnector covers only contacts and recent DM peers, and `zero_peer_restart_secs` defaults to off). When configured bootstrap nodes are present, `join_network` spawns a background task at most once that re-dials only the configured bootstrap nodes while the node has zero connected peers and no bounded per-peer redial is active, then runs the same HyParView JOIN settle/overlay flow on any successful re-dial and exits on the agent shutdown token. Bounds: first wait ~60 s at zero peers, doubling backoff capped at 600 s with ±20% jitter, one staged round of Happy Eyeballs dials per tick (`:443` addresses first, falling back to non-`:443` addresses only when `:443` connects no peers, matching `join_phase2_bootstrap` and ADR-0011 while preserving seed pins and reconnect suppression), backoff reset on any connected peer or successful bootstrap dial, and a per-`Agent` single-flight guard with caller-scoped contention handling: `join_phase2_bootstrap` serializes behind any in-flight bootstrap dial (cancellable on shutdown) so startup retry and candidate accounting never mistake contention for zero failures; peerless loop ticks skip when another bootstrap dial is in flight; and external re-dial callers via `connect_bootstrap_happy_eyeballs` (such as a resume handler) skip duplicate dials while recording a coalesced pending re-dial and backoff reset so one immediate follow-up round runs (and backoff resets to 60 s) if the in-flight round connects zero peers, while any successful round clears the pending flag and resets the loop timer/backoff. Timing constants remain internal with no new config keys. Alternatives rejected: running the feeler at zero peers (closes probes on success and stays off under local-discovery configs); enabling `zero_peer_restart_secs` by default (exits unsupervised daemons); making per-peer redials unbounded (would dial every lost peer forever rather than only configured bootstrap seeds). No wire-format, public API, or config-schema change.

Seeds are a fallback, not permanent peers (amendment of 26 Dec 2026; David's direction in #2892, and A15). `join_network` Phases 0 and 1 skip cached rows that belong to a configured bootstrap seed. A row is a seed when its identity is pinned for a configured seed host, or when it holds a seed address that its #1112 pin does not contradict. A seed address is a configured address, or port 443 or 5483 on a configured seed IP; any other port on that IP is a relay allocation. Phase 2 dials seeds in random order, `:443` before other ports, in batches of at most two listeners (a dual-stack pair is one listener), and stops at `min_connected` usable peers. If the plane gate then refuses some of them, Phase 2 continues with the untried seeds. A node with at least 6 admitted non-seed peers for 60 s closes one unneeded seed link per 15 s check. It keeps a link that carries a MASQUE relay session, that may host its relay address, or whose peer is in `pinned_bootstrap_peers`. Compiled-in seeds, nodes that listen on a seed address and `ParticipationMode::Full` nodes shed nothing. Shedding writes no #292 tombstone: it stops only this node's background redials, and it ends when the node falls below 6 admitted non-seed peers, so the zero-peer re-dial and network resume can use every seed at once. A shed link that returns stays open for 30 minutes. A compiled-in seed does not redial a client that closed its link on purpose; the client's own zero-peer re-dial covers a real loss. Alternative rejected: a `PoolEviction` tombstone, because it refuses the fallback dial for 120 s and makes the seed reconnect in a loop.

A node always keeps at least one connected seed link (clarification of 27 Dec 2026, #2892): `seed_link_to_shed` closes nothing when one seed link or none is left, so shedding cannot isolate a group of nodes from the seeds.

Only seeds are exempt from shedding (amendment of 27 Dec 2026; David's direction in #2907, and A15). This replaces two rules of the 26 Dec 2026 amendment. First, `ParticipationMode::Full` no longer exempts a node: only a compiled-in seed identity or a listener on a seed address does, so a `Full` node that is not a seed also sheds to one seed link. Second, when no connected peer matches the node's relay address, the node no longer keeps every seed link. The link that carries the relay session stays open, because ant-quic pins that connection and shedding keeps pinned connections. Shedding also stops blocking background redials of shed seeds when no seed link is connected, even with 6 or more admitted non-seed peers. The node logs why it keeps its seed links.

A shed seed is also blocked as an ant-quic bootstrap node (amendment of 28 Dec 2026; delegated design decision under the 10 Nov 2026 delegation and A15; #2892). ant-quic takes hole-punch coordinators and relays from its known peers, which are the seeds, and dials one that is not connected. A live 0.72.0 node saw shed seed links come back within one 15 s check. Shedding now calls `block_bootstrap_node` with no expiry for each seed address of the shed listener: its pinned addresses and the address of the closed link. The block ends when shedding stops blocking background redials, and when the shed seed is connected again, so a link kept as `shed_recently` or `last_seed_link` can still serve as a Tier 1 coordinator (the lift is one-shot until the next shed). A second shed of the same seed adds to its blocked addresses. Direct dials to the seed, inbound sessions and the zero-peer re-dial are not affected, because ant-quic applies the block only to coordinator choice and known-peer dials. ant-quic's relay choice from its bootstrap cache ignores the block, so a relay fallback can still reopen a shed seed link; closing that needs an ant-quic change. `GET /network/status` reports each seed link and its `keep_reason` as `seed_links`.

Deduplicate `:443` and `:5483` seed entries and links per physical host (amendment of 30 Dec 2026; delegated design decision under the 10 Nov 2026 delegation and A15; PR #2982). Each production seed host runs separate `:443` and `:5483` listeners with distinct machine identities, so treating each listener as an independent seed allowed Phase 2 and JOIN accounting to open and count two links to the same physical host. This paragraph amends the Phase 2 batching and shedding rules of the 26 Dec and 28 Dec 2026 amendments as follows. First, Phase 2 groups configured bootstrap addresses on ports `443` and `5483` by physical host (same normalized IP, or dual-stack IPv4/IPv6 IPs linked by `#1112` pins) into one dial unit, while leaving custom ports and non-seed peers distinct. Each Phase 2 batch dials at most two physical host units concurrently; within each unit, Phase 2 dials `:443` dual-stack addresses first and dials `:5483` fallback addresses only if `:443` fails (never concurrently with `:443`). Hosts that already hold a live (`Admitted` or `PlanePending`) link are excluded from retries and subsequent Phase 2 passes; if `:443` connects and is later lost (`NotConnected`) or refused (`Suppressed`), that host's untried `:5483` fallback remains eligible on continuation passes. The fallback of a host that is still live never triggers a continuation pass, and a seed address that failed every retry round is not dialled again in the same join. Second, `JoinCandidates` keeps both listeners as candidates and deduplicates configured seed hosts only when counting usable or admitted hosts and planning JOIN seeds (preferring `:443` when both are admitted), so an unadmitted, lost or refused `:443` record never discards a working `:5483` fallback. Third, when a node holds more than one link to the same physical seed host, `SeedShedder` sheds redundant links immediately (one per 15 s check, even below 6 admitted non-seed peers or before the 60 s stability window), leaving one link per host. It prefers kept links (`operator_pinned`, `relay_session`, `relay_host`, suppressing `relay_host` on sibling ports when another port on that host carries an identified `relay_session`), admitted links, and `:443`; it waits at most 30 s for an unadmitted `:443` link to settle before dropping the unadmitted link, and avoids dropping `:443` while `:5483` is in its 30-minute `shed_recently` cooldown. Normal healthy shedding prefers dropping unadmitted seeds before admitted ones, and `:5483` before `:443`. Fourth, `SeedShedder` clears all shed blocks at zero connected seeds, clears only healthy-shed blocks (and disconnected hosts' duplicate-shed blocks) on a healthy-to-unhealthy transition while keeping duplicate-shed blocks on hosts that still hold a live seed link, and clears a host's duplicate-shed blocks at once if that host loses its surviving seed link. No wire-format or CLI change, and no change to the HTTP schema. `GET /network/status` keeps its `keep_reason` values and their precedence (`relay_host` before `relay_session`): the sibling suppression above applies only to the shedding decision, so a sibling link that is still open reports `relay_host`. What an API client can observe is that a duplicate link leaves `seed_links` below 6 non-seed peers, and that a duplicate-shed link that returns after its host lost every link does not report `shed_recently`.

## Matters to settle

Set the supported network matrix and connection-time budgets. Decide any new relay or blocked-UDP fallback through the transport design, not a workaround in each application.

## Existing decision records

Read the [design direction and rulings digest](../../design/x0x-direction.md)
and the [rulings transfer map](TRANSFER.md#rulings) with these records.

These records are the primary sources for this draft. This mapping does not complete the clause by clause transfer required by A15.

[ADR 0001 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0001-bootstrap-peers-are-seed-hints-only.md) · [ADR 0002 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0002-application-level-keepalive-for-direct-connections.md) · [ADR 0003 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0003-auto-connect-to-discovered-agents.md) · [ADR 0005 Superseded](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0005-mdns-local-network-discovery.md) · [ADR 0011 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0011-bootstrap-dual-listen-udp-443.md) · [ADR 0020 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0020-tailnet-phase-1-byte-streams-and-forwarding.md) · [ADR 0022 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0022-tailnet-stream-api.md) · [ADR 0032 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0032-x0xd-443-own-identity.md) · [ADR 0049 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0049-presence-foaf-discovery.md) · [ADR 0074 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0074-tailnet-phase-2-names-persistent-forwards-socks5.md) · [ADR 0086 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0086-gossip-send-targets-bounded-by-transport-connectivity.md)

Decision source snapshot: 5 October 2026, commit `eacf68591dffcb6f949e2a12bc6f05cfb6e8d481`. Implementation checked on 12 October 2026 at commit `8cb6488331e6c1226913104ddb99ca4ec18bec37`.

The bearer, JOIN-pacing and transport-hardening amendments above are folded into this slot as of 7 November 2026.

[All 15 ADRs](README.md)
