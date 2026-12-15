# NAT Traversal Strategy

x0x builds on `ant-quic`'s native QUIC NAT traversal. This document describes how x0x discovers, classifies, and connects to agents behind NATs.

## Transport Layer

All NAT traversal is performed by `ant-quic` at the QUIC protocol level using extension frames from `draft-seemann-quic-nat-traversal-02`. x0x does **not** use STUN, ICE, or TURN.

The key frames:
- `ADD_ADDRESS` — advertise candidate addresses
- `PUNCH_ME_NOW` — coordinate simultaneous hole-punching
- `OBSERVED_ADDRESS` — report a peer's observed external address

## NAT Classification

When a network node is running, `NetworkNode::node_status()` returns `ant_quic::NodeStatus` which includes the NAT type. x0x maps this to a string in identity announcements:

| NAT Type | `nat_type` string | `likely_direct()` | `needs_coordination()` |
|----------|-------------------|-------------------|------------------------|
| No NAT | `"None"` | true | false |
| Full Cone | `"FullCone"` | true | false |
| Address Restricted | `"AddressRestricted"` | true (optimistic) | false |
| Port Restricted | `"PortRestricted"` | true (optimistic) | false |
| Symmetric | `"Symmetric"` | false | true |
| Unknown | `"Unknown"` or `None` | true (optimistic) | false |

## Reachability Heuristics

`ReachabilityInfo::likely_direct()` decides whether to attempt a direct connection:

```
if no addresses                   → false
if can_receive_direct = Some(true)  → true
if can_receive_direct = Some(false) → false
// Fall back to NAT type:
if "None" or "FullCone"           → true
if "Symmetric"                    → false
else (unknown, restricted, etc.)  → true (optimistic)
```

`needs_coordination()` decides whether NAT traversal coordination may be required:

```
if can_receive_direct = Some(false) → true
if nat_type = "Symmetric"           → true
else                                → false
```

## Connection Strategy

`Agent::connect_to_agent(agent_id)` follows this strategy:

```
1. Look up agent_id in discovery cache
   → NotFound if absent

2. Build ReachabilityInfo from DiscoveredAgent

3. If no addresses → Unreachable

4. If network not started → Unreachable

5. If likely_direct():
   for each address:
     try network.connect_addr(addr)
     if OK → Direct(addr), enrich bootstrap cache, return

6. If needs_coordination() OR direct failed:
   for each address:
     try network.connect_addr(addr)  // ant-quic handles NAT traversal
     if OK → Coordinated(addr), enrich bootstrap cache, return

7. → Unreachable
```

The distinction between `Direct` and `Coordinated` outcomes is informational — both indicate a successful QUIC connection. `Coordinated` means NAT traversal assistance was involved.

## Bootstrap Cache Enrichment

Successful connections enrich the bootstrap cache through atomic non-destructive merges (`add_from_connection`), preserving existing addresses; peers proven by an outbound-verified direct dial (`observe_direct_reachability`) are promoted to `Tried`. Unverified gossip and presence hints use `add_unverified_hint`, which enforces per-netgroup caps (IPv4 `/16` and IPv6 `/32`) and never evicts a `Tried` peer in favour of an unverified hint.

```rust
bc.add_from_connection(peer_id, vec![addr], None).await;
```

This keeps well-connected addresses preferred across cold restarts even without reachable bootstrap seeds.

## Relay and Coordinator Roles

The `is_relay` and `is_coordinator` fields in announcements are informational only: no hint, join or selection path reads them (David's 20 Oct 2026 #1112 ruling, confirmed 22 Oct 2026, which replaces ADR 0071's community flag tiers). Coordinator and relay hints in outgoing announcements come from two locally verified tiers: (1) the operator tier — directly connected peers observed on a compiled-in seed listener address matching its pin set — followed by (2) the verified community tier — directly connected peers on globally routable non-seed, non-NAT64/transition addresses for which this node's own `BootstrapCache` holds a fresh Global-scope outbound direct reachability observation matching that exact observed address (`reachable_addresses` + `has_global_direct_reachability()`), ordered deterministically per announcer via salted BLAKE3 hashing. Self-asserted capability flags never qualify a peer.

These roles are set from `ant-quic`'s internal node status and local participation state. Outgoing `is_relay` and `is_coordinator` hints require `plausibly_public` — `direct_reachability_scope == Some(Global)` or explicit operator opt-in (`[network] force_advertise_public = true`, `--relay`, or `X0X_RELAY_OPT_IN=1`); `port_mapping_active` alone does not qualify because UPnP/PCP/NAT-PMP mappings succeed behind CGNAT. `is_relay` also requires `relay_service_enabled` (on for a `Full` daemon and off for a `Leaf` daemon unless the x0xd TOML key or auto-promotion enables it; #1642), and `is_coordinator` also requires `coordinator_service_enabled` plus `Full` participation, active auto-promotion, or explicit opt-in.

## Transport Tuning (`[network]`)

Operators can tune or opt out of `ant-quic` transport behaviour under `[network]` in the daemon TOML:

| Key | Type | Default | Behaviour |
|---|---|---|---|
| `max_upload_mbps` | float (`0.0` or `0.01..=100000.0`) | `3.0` on Leaf, unset (measure-only) on Full | Caps outbound daemon traffic across four priority classes; `0.0` disables enforcement. Unset `site_max_upload_mbps` never lowers an explicit value; an explicit positive `site_max_upload_mbps` overrides an explicit positive `max_upload_mbps` when `site_max / N_eff` is lower. |
| `site_max_upload_mbps` | float (`0.0` or `0.01..=100000.0`) | `8.0` on Leaf (Full untouched) | Shared per-site Leaf upload budget divided across `N_eff = max(N_site, site_min_peers)`. Unset uses `min(node_cap, max(site_max / N_eff, 1.0))` without touching explicit `max_upload_mbps` or default egress budgets; explicit positive drops the `1.0` floor, overrides explicit `max_upload_mbps`, and clamps active `shed_normal` Leaf egress. `0.0` disables per-site sharing. |
| `site_min_peers` | integer (`1..=64`) | `1` | Minimum site peer divisor `N_eff = max(site_peer_count, site_min_peers)` used by `site_max_upload_mbps`. Reported with `site_effective_peers` under `upload_cap`. |
| `site_observed_ip` | `"auto"` \| `"always"` \| `"off"` | `"auto"` | Controls secondary observed-public-IP corroboration for `N_site` (`N_obs = min(1 + distinct direct matching peers, 4)`, 2-tick / 60 s startup grace, never used alone or in promoter election). `"auto"` activates post-grace only when mDNS is not both browsing and advertising (`!browsing \|\| !advertising`); `"always"` ignores the mDNS flags post-grace (required on silent multicast blackholes such as AP isolation or split VLANs where both flags stay true); `"off"` disables observed-IP corroboration. Any other string fails daemon startup. |
| `relay_forward_mode` | `"hybrid"` \| `"stream"` | `"hybrid"` | Sets the MASQUE relay forwarding mode (`DatagramMuxV1` hybrid with automatic stream fallback; set `"stream"` to opt out). Any other string fails daemon startup. |
| `auto_migrate` | bool | `true` | Enables automatic in-connection migration (`AQPM` v1 coordinated punch + `0x50C6`) from a relayed path to a direct path (set `false` to opt out). |
| `standby_relay_failover` | bool | `true` | Retains a validated standby MASQUE relay path (`0x50C7`) after migrating to direct (set `false` to opt out). |
| `nat64_synthesis` | bool | `true` | Enables RFC 7050 / PREF64 NAT64 IPv4-to-IPv6 candidate synthesis on IPv6-only networks (set `false` to opt out). |
| `keep_alive_policy` | `"path_adaptive"` \| `"fixed"` | `"path_adaptive"` | Uses 22 s keep-alives on unverified/translated paths and promotes dial-back-verified global direct paths to 55 s; set `"fixed"` for flat 15 s. Any other string fails daemon startup. |
| `force_advertise_public` | bool | `false` | Explicitly treats the node as plausibly public for `is_relay`/`is_coordinator` advertising and auto-promotion eligibility without verified global reachability or `Full` gossip participation (e.g. manually port-forwarded hosts). |

All Phase 3 traversal defaults (`relay_forward_mode = "hybrid"`, `auto_migrate = true`, `standby_relay_failover = true`, `nat64_synthesis = true`, `keep_alive_policy = "path_adaptive"`) are enabled by default and can be individually opted out. `GET /diagnostics/connectivity` exposes the additive `migration` counter object (`attempts`, `successful`, `failed`, `paths_probed`, `avg_migration_time_ms`, `relay_punch_coordinated`, `relay_punch_fallbacks`).

## Public-Node Auto-Promotion

When `[network] auto_promote_public = true` (the default), a Leaf daemon that proves sustained global direct inbound reachability (`direct_reachability_scope == Some(Global)`, including via `ant-quic`'s automatic zero-STUN peer dial-back, or explicit `[network] force_advertise_public = true` — a router port mapping alone never qualifies without verified global reachability) and is elected as its site's sole promoter auto-promotes to bounded transport relay duty, including hosts with globally reachable IPv6 or verified port-mapped IPv4. Gossip participation stays Leaf: no pass-through of unsubscribed topics, and the upload cap stays in force (`3.0` Mbps default when `max_upload_mbps` is unset, live-adjusted on the 30 s tick to `min(3.0, max(site_max_upload_mbps / N_site, 1.0))` when co-located peers share a site; explicit `max_upload_mbps` is never lowered and `site_max_upload_mbps = 0.0` disables per-site sharing). Each Leaf computes `N_site` by deduplicating same-host flock lease files (`<x0x base dir>/site-leases/<machine_id>.lock`, released by the kernel on crash), `ant-quic` mDNS discoveries, and directly connected `LocalNetwork`-scope peers (excluding loopback and CGNAT) by `MachineId`, then taking `max(primary_union, N_obs)` (never summing) with secondary observed-public-IP corroboration `N_obs = min(1 + distinct direct (TraversalMethod::Direct) matching peers, 4)` (cap of 4 includes self; IPv4-mapped IPv6 canonicalised; CGNAT `100.64/10` and non-global ranges excluded on both sides; never used alone and never used in promoter election). Secondary observed-IP corroboration is re-evaluated on every 30 s tick (never latched) after a 2-tick (60 s) startup grace and controlled by `[network] site_observed_ip` (default `"auto"`): `"auto"` enables it only when `!browsing || !advertising`, `"always"` enables it post-grace regardless of mDNS flags (needed on silent multicast blackholes such as AP isolation or split VLANs where mDNS binds cleanly and leaves both flags true), and `"off"` disables it. At most one eligible Leaf per site auto-promotes (lowest eligible `MachineId` across same-host flock leases and authenticated, direct, `LocalNetwork`-scope connected peers; mDNS is unauthenticated, so mDNS-discovered peers count toward `N_site` only and never take part in the promoter election); higher-ID peers defer and report `participation.site_promoter_elected = false` and `participation.auto_promote_blocked_reason = "site_peer_lower_machine_id"`. Because promotion eligibility is only visible locally in same-host lease files, a lower-`MachineId` direct `LocalNetwork` peer that can never promote (`auto_promote_public = false`, `Full`, explicit `relay_service_enabled`, or not globally direct) suppresses promotion site-wide; this limitation is conservative (never two promoters) and unavoidable without a wire change. On promotion, default `observe_only` (or unmetered `leaf_egress_hard_bytes_per_sec = 0`) Leaves switch to a `256 KiB/s` soft / `512 KiB/s` hard `shed_normal` egress budget (`egress_budget.auto_promoted_budget = true`), which is restored to the baseline config on demotion; an explicit `byte_policy = "shed_normal"` budget with a non-zero hard limit stays in force (with a warning if below `256/512 KiB/s`). If the runtime egress budget cannot be installed (or community relay serving fails to start), auto-promotion fails closed: relay serving stays off, the node remains in its baseline `Leaf` state (`default_leaf`, `auto_promoted = false`), the tracker retries on a later tick rather than latching promoted, and `participation.auto_promote_blocked_reason` records the reason (`null` when not blocked). The hysteresis thresholds are 30 consecutive positive 30 s checks (15 min; a single negative check resets the count) to promote and 10 consecutive negative checks (5 min) to demote. Nodes configured as Full (seed, dual listen, managed binary, explicit gossip relay) are never auto-promoted or demoted and stay uncapped. When `relay_service_enabled` is unset, auto-promotion dynamically enables bounded community MASQUE relay serving at runtime (`8` sessions, `250_000 B/s` (2 Mbit/s) global or `30%` of explicit `max_upload_mbps` floored at `64 KiB/s` if smaller, at most `62_500 B/s` per session — withholding automatic relay serving entirely when an explicit upload cap is below `64 KiB/s` — and `120 s` idle timeout) and disables/drains it on demotion without restarting; an explicit `relay_service_enabled = true` or `false` always wins. The node counts as auto-promoted only while that relay serving runs: when relay serving is withheld or explicit, it stays plain Leaf (`default_leaf`). Relay bytes stay outside the upload cap, relying on single-promoter-per-site to bound site-wide MASQUE relay traffic to one quota. Operators opt out of auto-promotion with `[network] auto_promote_public = false`. `GET /diagnostics/gossip` exposes `participation.auto_promote_public`, `participation.auto_promoted`, `participation.auto_promote_blocked_reason`, `participation.site_promoter_elected` (with `participation.mode = "leaf"` and `participation.reason = "auto_promoted_relay"` while promoted), live `egress_budget` thresholds including `auto_promoted_budget`, `upload_cap.{site_max_upload_mbps, site_peer_count, site_cap_active}`, and `leaf_protocol`; `GET /diagnostics/connectivity` exposes `services.relay_enabled` and `port_mapping.ipv6_pinhole`.

When a symmetric-NAT daemon establishes a proactive MASQUE relay session (`ant-quic` `P2pEvent::RelayEstablished`), `NetworkNode` records its normalized relay public address and wakes the identity heartbeat (debounced to at most once every 5 s) so signed gossip announcements advertise it promptly; rendezvous summaries and presence beacons pick it up on their next refresh. `NetworkNode` retracts the cached relay address on relay-host disconnect and suppresses advertising it (without discarding the slot) while verified global direct reachability holds. Peers declaring `Symmetric` NAT or `can_receive_direct = false` remain excluded from Tier 2 verified community helper selection even when reached via a community-relay-allocated UDP port. That allows Hard ↔ Hard daemon pairs to establish authenticated QUIC sessions through an operator or auto-promoted community relay without manual port forwarding.

## Automated Linux Kernel NAT-Matrix Testing

Real Linux network-namespace (`ip netns` + `nftables` + `tc netem`) tests continuously verify the full daemon traversal stack in `.github/workflows/nat-matrix.yml` (`scripts/ci/nat-matrix-x0x.py`):

- **X1** — Cone ↔ Cone `x0xd` gossip discovery, `/diagnostics/connectivity` schema (including `migration` counters), and bidirectional direct QUIC DMs.
- **X2** — `PublicAutoPromoteTracker` community relay auto-promotion (Leaf gossip + bounded MASQUE relay) serving Hard ↔ Hard `x0xd` daemons over a `1,280 B` MTU WAN with `tc netem` delay/jitter/loss and zero MTU black holes.
- **X3** — Live MASQUE Hybrid Relay → Direct migration (`0x50C6`) with connection generation preserved, followed by a direct WAN blackhole proving zero-drop standby relay failover (`0x50C7`).
- **X4** — IPv4-only ↔ IPv6-only `x0xd` dual-stack MASQUE bridge with bidirectional `raw_quic_acked` DMs.

Lower-layer transport topologies (T1–T9, including Happy Eyeballs v6 blackhole fallback, `AQDB` Full-Cone dial-back, IPv6 stateful-firewall idle keep-alive survival, Easy ↔ Hard linear `+1` and random EDM port spray, and RFC 7050 DNS64 + `tayga` NAT64) are verified in `ant-quic`'s companion `.github/workflows/nat-matrix.yml`.

## NAT Type Population

NAT fields are populated asynchronously:

- **`build_announcement()` (sync)**: Always sets NAT fields to `None` — this function has no access to the async network layer.
- **`HeartbeatContext::announce()` (async)**: Calls `network.node_status()` and populates NAT fields from the current `NodeStatus`. Heartbeats fire every 300 seconds by default.

This means the first self-announcement after a cold start has no NAT information. Subsequent heartbeats carry the correct values once the network layer has had time to detect the NAT environment.

## Connectivity Matrix

| Local \ Remote | No NAT | Full Cone | Address Restricted | Port Restricted | Symmetric |
|----------------|--------|-----------|-------------------|-----------------|-----------|
| No NAT | Direct | Direct | Direct | Direct | Direct |
| Full Cone | Direct | Direct | Direct | Direct | Coordinated |
| Address Restricted | Direct | Direct | Direct | Coordinated | Coordinated |
| Port Restricted | Direct | Direct | Coordinated | Coordinated | Coordinated |
| Symmetric | Direct | Coordinated | Coordinated | Coordinated | Coordinated* |

*Symmetric-to-Symmetric may require relay in extreme cases. The `ant-quic` layer handles this at the QUIC frame level.
