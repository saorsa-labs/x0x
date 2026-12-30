# Idle Bandwidth Baseline (Milestone A0)

This document describes the A0 idle-bandwidth harness, the snapshot analyser,
the live-capture baseline from `x0xd` 0.62.0, the resolved identity of unnamed
topic `15b8f6cd6c416eb0`, and the working hypothesis for the ~41 KB legacy
DM-bus messages.

## Live-capture baseline (`x0xd` 0.62.0)

Two minimised snapshots from an auto-promoted home `x0xd` (20 to 22 peers,
601 s window from uptime 1,896 s to 2,497 s; in `0.62.0`, auto-promotion moved
the node to `mode = full` with `reason = auto_promoted_public`) live in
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

Per-cause byte rates reported by `scripts/bandwidth_baseline_analyze.py`
(`eager_send_causes.*.estimated_bytes` and `estimated_bytes_per_sec`) are
estimates obtained by apportioning total eager bytes by each cause's share of
eager message sends, because the daemon records per-cause message counts rather
than per-cause byte totals.

## Finding 1: Topic `15b8f6cd6c416eb0` is a per-agent DM inbox

Result: `15b8f6cd6c416eb0` is a per-agent DM inbox topic (`dm_inbox_topic`,
`src/dm.rs`).

Derivation: `dm_inbox_topic` computes
`blake3(b"x0x/dm/v1/inbox/" || agent_id.as_bytes())`. `TopicId::Display` prints
the first 8 bytes (here, the topic prefix `15b8f6cd6c416eb0`).

Why diagnostics printed `unknown-hex`: `PubSubManager::egress_diagnostics`
checked only `topic_id_by_name`, which holds topics this node subscribes to.
Full nodes (and auto-promoted nodes in `0.62.0`, before D5/#2310) relay
unsubscribed topics, including other agents' DM inboxes and identity/machine
discovery shards. Since D5 (#2310) and #2366, an auto-promoted node stays a Leaf
(`mode = leaf`, `reason = auto_promoted_relay`, `auto_promoted = true`), keeps
the default `3.0` Mbps upload cap (or the live per-site share
`min(3.0, max(site_max_upload_mbps / N_site, 1.0))` with default `8.0` Mbps
site budget when co-located peers share a site), enforces a `256/512 KiB/s`
`shed_normal` egress budget (unless an explicit `shed_normal` budget is
configured), and serves bounded relay only when elected as the site's single
promoter (lowest eligible `MachineId`) after 15 min (30 consecutive 30 s
checks) of global direct reachability.

Diagnostics change: `GET /diagnostics/gossip` now enriches
`outbound_by_topic_named` with fallback names derived from fixed system topics,
discovered and capability-cached agents' DM inboxes and shards, discovered
machines and users, and cached group directory cards (deriving `.card` and
`.meta` labels from `metadata_topic` / `mls_group_id` where available).
Subscribed names keep precedence, and networking behaviour does not change.

## Finding 2 (hypothesis): The ~41 KB DM-bus and ~42.7 KB DM-inbox messages are `X0XFLT` Leaf pushes falling back to gossip DM

Status: **Hypothesis**, supported by the code path in `x0xd` and the top-signer
pattern observed in the uncommitted raw 0.62.0 capture — **not** a directly
measured result from the committed fixtures (`dm_bus_payload_kinds` did not
exist in `x0xd` 0.62.0, and `top_signers` tables were stripped when producing
the minimised fixtures).

Confirming measurement: run a build with `dm_bus_payload_kinds` enabled and
inspect `dm_bus_payload_kinds`: `local_sent.leaf_filter_push` on a Full relay,
together with `wire_observed` (and `local_received.leaf_filter_push`) on the
Leaf.

Supporting code path and uncommitted raw-capture observations:

1. **Sender identities in the uncommitted raw capture rule out user chat and
   file transfer.** In the uncommitted full raw capture, the top outer signers
   on both `x0x/dm/v1/bus` and `15b8f6cd6c416eb0` were unattended bootstrap VPS
   nodes: SFO (`dc090fd3...`, 293 bus / 216 inbox), NYC (`0b7bb5a3...`,
   220 bus / 143 inbox), and Singapore (`bcf43dc0...`, 73 bus / 81 inbox),
   alongside other Full relays (`23f46c41...`, `c1dfdbd9...`). Bootstrap VPS
   daemons do not run file transfers or human/harness chats.
2. **File chunks have a different estimated wire size.** A 32 KiB `FileChunk`
   (`src/files/mod.rs`) base64-encodes to ~43.7 KB before framing. Adding
   gossip + DM crypto overhead (~18.6 KB, an unmeasured estimate) yields ~62 KB
   rather than 40.8 to 42.7 KB.
3. **Code path in `x0xd`:**
   - Each Leaf node calls `plan_leaf_maintenance_ops` (`src/server/mod.rs`),
     subscribing to `TARGET_LEAF_FILTER_RELAYS` (2) Full relays for all of its
     `subscribed_topic_ids_snapshot()` (up to 64 topics), which includes
     `x0x/dm/v1/bus`, `x0x.discovery.groups`, `x0x.identity.announce.v2`,
     `x0x/caps/v1`, and its own DM inbox.
   - On every Full relay, `RelayFanout::verdict` (`src/gossip/relay_fanout.rs`)
     copies every verified V2/V3 gossip payload to `leaf_push_tap`.
   - The push worker (`src/server/mod.rs`) wraps that verbatim inner V2/V3
     gossip payload (typically ~13 to 24 KB for identity announces, group cards,
     or DM-bus frames) inside `LeafFilterMessage::Push` (`X0XFLT\x01...`, capped
     at 49,152 B) and sends it with `send_agent.send_direct(&leaf, frame)`.
   - `Agent::send_direct` uses `DmSendConfig::default()`, which has
     `dial_for_raw_quic = false`, `stop_fallback_on_raw_error = false`, and
     `require_gossip_ack = true`. When the Full relay has no live direct QUIC
     connection to a Leaf subscriber, `send_direct` falls back to gossip DM
     (`src/dm_send.rs`): it wraps the `X0XFLT` Push inside a `DmEnvelope`
     (adding an unmeasured estimate of ~18.6 KB of outer Ref signature, inner
     V2 envelope, ML-DSA-65 agent signature, `DmOriginAttestation`, and
     ML-KEM-768 ciphertext), giving an estimated **~35 to 43 KB** frame.
   - It publishes that frame to `dm_inbox_topic(&leaf)` (`15b8f6cd6c416eb0`,
     42.71 KB average in the capture). When no ACK arrives within
     `bus_fallback_delay`, it publishes the same frame to `x0x/dm/v1/bus`
     (`a746d680e31732d1`, 40.81 KB average in the capture).
   - **Unmeasured re-wrap estimate:** because `x0x/dm/v1/bus` and the Leaf's own
     DM inbox are not excluded from `leaf_push_tap`, an `X0XFLT` Push published
     to gossip could trigger another Full relay holding a lease for the same
     Leaf to wrap it again (up to the 49,152 B cap). This amplification loop is
     inferred from the code path and has not yet been directly measured.
   - **Fixed in #2487:** a Full relay now sends `X0XFLT` Push over raw QUIC
     only (no inbox or bus fallback; a Leaf with no live connection is skipped
     and counted in `leaf_protocol.push_skipped_no_direct`), and
     `leaf_push_tap` never copies bus or DM inbox frames.

### Diagnostics counter (`dm_bus_payload_kinds`)

On the wire, `DmEnvelope::body` exposes `DmBody::Payload` versus `DmBody::Ack`
without decryption, while `DmPayload::body_ciphertext` is AEAD-encrypted to the
recipient's ML-KEM-768 key. Application payload kinds are therefore visible
only at the sender (before encryption) and the recipient (after decryption).

`GET /diagnostics/dm` and `GET /diagnostics/gossip` now expose
`dm_bus_payload_kinds` with three maps of `{msgs, bytes}` counters:

- `wire_observed`: every frame seen on `x0x/dm/v1/bus` without decryption
  (`payload`, `ack`, `undecodable`).
- `local_sent`: successful outbound publishes from this node onto
  `x0x/dm/v1/bus`, classified before encryption (`text`, `ack`, `file_chunk`,
  `file_control`, `leaf_filter_push`, `leaf_filter_control`, `leaf_lightpush`,
  `group_control`, `kv_delta`, `other`).
- `local_received`: inbound `x0x/dm/v1/bus` messages addressed to this node,
  classified after decryption and before duplicate/replay checks (same buckets;
  replayed bus frames may therefore be counted more than once).

## Running the analyser and harness

Compare two `/diagnostics/gossip` snapshots. Each must hold every topic, so
save all pages of the endpoint (`scripts/gossip_diagnostics_pages.py`). The
analyser refuses a single page:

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
environment; `X0X_TEST_AUTO_PROMOTE_INTERVAL_SECS` is honoured only under that
same loopback opt-in (harness runs with `warmup_secs < 960` set a 1 s loopback
tick), so non-loopback runs on production, testnet, ephemeral, and private
networks always enforce 30 consecutive 30 s checks (15 min). Under D5 (#2310)
and #2366, auto-promoted nodes stay in `mode = leaf` with
`reason = auto_promoted_relay` (`auto_promoted = true`), enforce a
`256/512 KiB/s` `shed_normal` egress budget by default, share the per-site
upload budget (`[network] site_max_upload_mbps = 8.0`, `1.0` Mbps floor), and
elect at most one promoter per site (lowest eligible `MachineId`) to serve
bounded MASQUE relay.
