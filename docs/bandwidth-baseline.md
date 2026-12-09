# Idle Bandwidth Baseline (Milestone A0)

This document describes the A0 idle-bandwidth harness, the snapshot analyser,
the live-capture baseline from `x0xd` 0.62.0, and two root-cause findings from
that capture: the unnamed topic `15b8f6cd6c416eb0` and the ~41 KB legacy DM-bus
messages.

## Live-capture baseline (`x0xd` 0.62.0)

Two minimised snapshots from an auto-promoted home `x0xd` (20 to 22 peers,
601 s window from uptime 1,896 s to 2,497 s) live in
`tests/fixtures/bandwidth-baseline/` (produced from raw `/diagnostics/gossip`
captures via `scripts/minimize_bandwidth_fixture.py`, which strips `peer_scores`
and per-peer tables while preserving all report counters):

- `diag-gossip-080857.json` (t0)
- `diag-gossip-081857.json` (t1)

Running `scripts/bandwidth_baseline_analyze.py` on these two files reproduces
the measured upload profile:

| Metric | Value | Share / Detail |
|---|---|---|
| Total `upload_cap.sent_bytes` | 316.15 KB/s | `upload_cap.enabled = false` |
| Forwarded gossip (`forwarded_gossip`) | 261.90 KB/s | 82.8% of upload |
| Local upload (`brief_wait` + `hold_back` + `never_wait`) | 54.24 KB/s | 17.2% of upload |
| `x0x/dm/v1/bus` (`a746d680e31732d1`) | 161.95 KB/s | 2,279 eager sends, 40.81 KB average |
| `15b8f6cd6c416eb0` (DM inbox) | 59.85 KB/s | 774 eager sends, 42.71 KB average |
| `x0x.discovery.groups` (`8404a8731fd56b98`) | 11.82 KB/s | 333 eager sends, 20.52 KB average |
| `x0x/caps/v1/request/targeted-v2` + `x0x/caps/v1` | 20.83 KB/s | 959 eager sends combined |
| Eager send causes | `iwant_reply` 2,437; `relay_forward` 1,886; `publish_fanout` 781; `anti_entropy_push` 731 | 5,907 eager sends total |
| Duplicates per unique message | 1.69 | 2,792 pre-verify + 53 payload replays over 1,686 accepted unique |

## Finding 1: Topic `15b8f6cd6c416eb0` is a per-agent DM inbox

Result: `15b8f6cd6c416eb0` is the per-agent DM inbox topic
(`dm_inbox_topic`, `src/dm.rs`) for a NATted Leaf agent behind a rotating cloud
NAT.

Derivation: `dm_inbox_topic` computes
`blake3(b"x0x/dm/v1/inbox/" || agent_id.as_bytes())`. `TopicId::Display` prints
the first 8 bytes (here, the topic prefix `15b8f6cd6c416eb0`).

Why diagnostics printed `unknown-hex`: `PubSubManager::egress_diagnostics`
checked only `topic_id_by_name`, which holds topics this node subscribes to.
Auto-promoted and Full nodes relay unsubscribed topics, including other agents'
DM inboxes and identity/machine discovery shards.

Diagnostics change: `GET /diagnostics/gossip` now enriches
`outbound_by_topic_named` with fallback names derived from fixed system topics,
discovered and capability-cached agents' DM inboxes and shards, discovered
machines and users, and cached group directory cards. Subscribed names keep
precedence, and networking behaviour does not change.

## Finding 2: The ~41 KB DM-bus and ~42.7 KB DM-inbox messages are `X0XFLT` Leaf pushes falling back to gossip DM

Result: The ~40.8 KB messages on `x0x/dm/v1/bus` and the ~42.7 KB messages on
`15b8f6cd6c416eb0` are `LeafFilterMessage::Push` (`X0XFLT`) frames sent by Full
nodes to NATted Leaf subscribers via `Agent::send_direct`. They are not 32 KiB
base64 file-transfer chunks.

Evidence from source and the live capture:

1. **Sender identities rule out user chat and file transfer.** In the full raw
   capture, the top outer signers on both `x0x/dm/v1/bus` and `15b8f6cd6c416eb0`
   are the unattended bootstrap VPS nodes: SFO (`dc090fd3...`, 293 bus / 216
   inbox), NYC (`0b7bb5a3...`, 220 bus / 143 inbox), and Singapore
   (`bcf43dc0...`, 73 bus / 81 inbox), alongside other Full relays
   (`23f46c41...`, `c1dfdbd9...`). Bootstrap VPS daemons do not run file
   transfers or human/harness chats.
2. **File chunks have a different wire size.** A 32 KiB `FileChunk`
   (`src/files/mod.rs`) base64-encodes to ~43.7 KB before framing. Adding
   gossip + DM crypto overhead (~18.6 KB) gives ~62 KB, not 40.8 to 42.7 KB.
3. **Exact mechanism in `x0xd`:**
   - Each Leaf node calls `plan_leaf_maintenance_ops` (`src/server/mod.rs`),
     subscribing to `TARGET_LEAF_FILTER_RELAYS` (2) Full relays for all of its
     `subscribed_topic_ids_snapshot()` (up to 64 topics), which includes
     `x0x/dm/v1/bus`, `x0x.discovery.groups`, `x0x.identity.announce.v2`,
     `x0x/caps/v1`, and its own DM inbox.
   - On every Full relay, `RelayFanout::verdict` (`src/gossip/relay_fanout.rs`)
     copies every verified V2/V3 gossip payload to `leaf_push_tap`.
   - The push worker (`src/server/mod.rs`) wraps that verbatim inner V2/V3
     gossip payload (~13 to 24 KB for identity announces, group cards, or
     DM-bus frames) inside `LeafFilterMessage::Push` (`X0XFLT\x01...`, capped
     at 49,152 B) and sends it with `send_agent.send_direct(&leaf, frame)`.
   - `Agent::send_direct` uses `DmSendConfig::default()`, which has
     `dial_for_raw_quic = false`, `stop_fallback_on_raw_error = false`, and
     `require_gossip_ack = true`. When the Full relay has no live direct QUIC
     connection to a NATted Leaf agent behind a rotating cloud NAT,
     `send_direct` falls back to gossip DM (`src/dm_send.rs`): it wraps the
     `X0XFLT` Push inside a `DmEnvelope` (+ ~18.6 KB of outer Ref signature,
     inner V2 envelope, ML-DSA-65 agent signature, `DmOriginAttestation`, and
     ML-KEM-768 ciphertext), yielding a **~35 to 43 KB** frame.
   - It publishes that frame to `dm_inbox_topic(&leaf)` (`15b8f6cd6c416eb0`,
     42.71 KB average). When no ACK arrives within `bus_fallback_delay`, it
     publishes the same frame to `x0x/dm/v1/bus` (`a746d680e31732d1`, 40.81 KB
     average).
   - Because `x0x/dm/v1/bus` and the Leaf's own DM inbox are not excluded from
     `leaf_push_tap`, an `X0XFLT` Push published to gossip can trigger another
     Full relay holding a lease for the same Leaf to wrap it again (up to the
     49,152 B cap).

### Diagnostics counter (`dm_bus_payload_kinds`)

On the wire, `DmEnvelope::body` exposes `DmBody::Payload` versus `DmBody::Ack`
without decryption, while `DmPayload::body_ciphertext` is AEAD-encrypted to the
recipient's ML-KEM-768 key. Application payload kinds are therefore visible
only at the sender (before encryption) and the recipient (after decryption).

`GET /diagnostics/dm` and `GET /diagnostics/gossip` now expose
`dm_bus_payload_kinds` with three maps of `{msgs, bytes}` counters:

- `wire_observed`: every frame seen on `x0x/dm/v1/bus` without decryption
  (`payload`, `ack`, `undecodable`).
- `local_sent`: outbound publishes from this node onto `x0x/dm/v1/bus`,
  classified before encryption (`text`, `ack`, `file_chunk`, `file_control`,
  `leaf_filter_push`, `leaf_filter_control`, `leaf_lightpush`, `group_control`,
  `kv_delta`, `other`).
- `local_received`: inbound `x0x/dm/v1/bus` messages addressed to this node,
  classified after decryption (same buckets).

## Running the analyser and harness

Compare two `/diagnostics/gossip` snapshots:

```bash
python3 scripts/bandwidth_baseline_analyze.py \
  tests/fixtures/bandwidth-baseline/diag-gossip-080857.json \
  tests/fixtures/bandwidth-baseline/diag-gossip-081857.json \
  --top-topics 10
```

Run the fixture tests:

```bash
python3 -m unittest discover -s tests -p test_bandwidth_baseline.py -v
```

Run the local A0 idle-bandwidth harness in CI smoke mode (4 nodes: 1 Full seed,
1 auto-promoting node, 2 Leaf nodes; ~45 s):

```bash
cargo build --bin x0xd
just a0-baseline-smoke
```

Run the full 20-node A0 baseline (2 Full seeds, 2 auto-promoting nodes, 16 Leaf
nodes; 10 min warm-up + 30 min window sampled every 5 min):

```bash
cargo build --release --bin x0xd
just a0-baseline
```

Auto-promotion on loopback (`127.0.0.1`) is enabled only when a daemon binds a
loopback address and `X0X_TEST_AUTO_PROMOTE_LOOPBACK=1` is set in the
environment; production runs are unaffected.
