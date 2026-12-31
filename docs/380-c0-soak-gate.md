# #380 Phase C0 soak gate — forwarded KB/s collapse

C0 is **blocking for #380**. It is **not sufficient alone to close durable**
DM (ACK hedge / Direct pre-warm / raw QUIC remain out of scope).

## What C0 changes

A Leaf desktop still skips pass-through `set_topic_peers` (#395). That is
not enough: inbound EAGER / IHAVE / IWANT create PlumTree topic state and
local GRAFT, then eager-forward. C0 refuses those frames for topic ids the
Leaf does not subscribe to. Full / backbone nodes are unchanged.

GRAFT is not a wire `MessageKind`. saorsa-gossip piggybacks tree repair on
EAGER / IHAVE / IWANT. Refusing those frames **is** refusing GRAFT.

Exception (#731): a Leaf lets inbound IWANT through on a topic it published
to in the last 60 s, so it can serve its own messages. Those IWANTs are not
counted in `unsubscribed_refused_*`. See "Leaf publishing, `observe_only`
metering and cooling" in `docs/504-slice1-experimental.md`.

## Meter: `relay_bytes` means non-subscribed forward

saorsa-gossip 0.5.74 `pubsub_stages.outbound_publish_origin.relay_bytes` is
an **origin** split: local publish vs everything else. That mis-labels
subscribed-topic epidemic as relay.

C0 soak **must not** use that field. Use `GET /diagnostics/gossip` →
`participation`:

| field | meaning |
|---|---|
| `relay_bytes` | outbound on topics this node does **not** subscribe to and did not publish to itself |
| `epidemic_forward_bytes` / `_msgs` | EAGER forwards of other nodes' messages, on topics this node subscribes to or published to |
| `own_publish_bytes` / `_msgs` | EAGER sends of this node's own messages, on subscribed and unsubscribed topics |
| `repair_bytes` / `_msgs` | IHAVE, IWANT, anti-entropy, GRAFT and PRUNE, and EAGER sent in reply to an IWANT or an anti-entropy digest |
| `relay_bytes_semantics` | always `"non_subscribed_forward_excluding_own_publish"` |
| `unsubscribed_refused_frames` | inbound GRAFT-equivalent / eager / IHAVE / IWANT / anti-entropy dropped |
| `unsubscribed_refused_graft_equiv` | EAGER / IHAVE / IWANT subset (the GRAFT path) |
| `passthrough_refresh_runs` | still `0` on Leaf |

The message fields split by the cause of each send. The byte fields use the
node-wide origin meters of saorsa-gossip, which put two kinds of repair with
the origin of the message: deferred IWANT replies and anti-entropy pushes. When
the node has sent no publish, or no forward, those bytes are in `repair_bytes`
with their messages. After that they stay in `own_publish_bytes` or
`epidemic_forward_bytes`, so `repair_bytes` can drop once, at the first publish
or forward. On two busy nodes these two kinds were less than 2% of the EAGER
sends. If `relay_bytes` is above zero, `epidemic_forward_bytes` also includes
the relayed forwards and is an upper bound.

Before XX-316, `epidemic_forward_bytes` was all outbound on subscribed topics,
with this node's own publishes and repair included, and `own_publish_bytes` was
all outbound on unsubscribed topics it published to. Do not compare these two
fields across that change. `relay_bytes` did not change, so this gate and its
baseline stay valid.

## Baseline

Exclusive Phase B idle Mac ↔ studio1: **~1500 KB/s** forwarded
(`relay_bytes` under the old origin meter). Almost all of that was
pass-through on ~150 unsubscribed topics.

## Pass (Leaf desktop, ≥5 min idle soak, same peers)

1. `participation.mode == "leaf"`
2. `participation.passthrough_refresh_runs == 0`
3. `participation.unsubscribed_refused_frames` increases (inbound refuse is live)
4. Corrected forwarded rate drops **≥90%** vs the 1500 KB/s baseline:

```text
rate_kB_s = (Δparticipation.relay_bytes / Δt_seconds) / 1024
pass      = rate_kB_s <= 150
```

Sample `/diagnostics/gossip` at t0 and t1 (≥300 s). Use only the
`participation.relay_bytes` delta, not `outbound_publish_origin.relay_bytes`.
The `participation` counters are totals for the node. The page limit of the
endpoint does not affect them.

Full / `--relay` / seed / `:443` / managed `/opt/x0x/x0xd*` nodes are not
gated; their `relay_bytes` may stay high.
