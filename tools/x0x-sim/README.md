# x0x-sim

A deterministic discrete-event simulator of the x0x overlay. It is the T0 tier of
the XX-317 scale plan: it tests the proposed rollout steps against the SIM-PLAN
gates before anyone writes product code.

It is a model. It shares no code with `x0x`, opens no sockets and is not in the root
workspace. It has no dependencies.

## Build and run

```sh
cd tools/x0x-sim
cargo build --release
cargo run --release -- run --scenario step2 --n 1000 --loss 2 --out out/step2
cargo run --release -- calibrate --out out/calibration          # T1 clean, T1 netem, live
cargo run --release -- calibrate --profile t1-netem45
cargo run --release -- sweep --n 100,1000 --loss 0,2,5 --seeds 3 --jobs 4 --out out/sweep
cargo run --release -- partitions --scenario step2 --n 100 --seeds 100 --jobs 4
cargo test --release
```

`x0x-studio-cargo` has no `run` subcommand. On studio1, pass the same arguments
through the `studio` test target:

```sh
x0x-studio-cargo --fetch x0x-sim test --release --test studio -- sweep --n 100 --seeds 3 --jobs 4
```

Without `--out`, output goes to `$CARGO_TARGET_DIR/x0x-sim`, or `target/x0x-sim`.
Run `x0x-sim` with no arguments for every option.

## Scenarios

Each scenario includes the ones above it.

| `--scenario` | Adds |
|---|---|
| `baseline` | Today: one pool of 50 links filled by announcement auto-connect, global floods, Leaves that forward, relay pushes on top, reconnect snapshot floods, broadcast capability requests, a flat 60 s redial. N <= 1,000 only. |
| `p0p1` | Snapshot floods stop at a receiver that holds the set, durable redial backoff, no signed IHAVE to upgraded peers, RTT-scaled graft timers, sticky refusals, capability negative cache. N <= 1,000 only. |
| `step1` | Plane D leases and Change 1a: Primary push and Backup digest for application topics. |
| `step2` | Change 2: Fulls keep 8 to 12 overlay links, Leaves keep 2 relays and 1 standby, `SGPX` hints in shuffles. |
| `step3` | Change 3A in `dual` mode, `REVOCATION_SYNC`, and Change 1b for discovery topics. |
| `step4` | Change 3B: global identity, capability and snapshot floods retire. |

- `--single-sig send` drops the 5,261 B outer signature towards capable peers.
  `accept` changes no bytes, so its trace equals `off`.
- `--legacy P` keeps P% of nodes on today's behaviour at every step: up to 50 overlay
  links, Leaves that forward, v1 pushes from two relays, no DHT, and no single-signature
  frames in either direction. A bounded Full gives them its spare slots, up to 12 links.
  `legacy_leaf.*` and `legacy_full.*` report them apart from upgraded nodes. A mixed
  fleet stays in `dual` mode at `step4`, as the version-floor rule requires.
- `--faults`: `clean` has no faults; `churn` has sleep, Wi-Fi stalls and link breaks;
  `shock` adds a crash of 30% of Fulls at 75% of the run. A sweep uses `clean` at 0%
  loss and `shock` otherwise.

`--dht-via-relay` and `--retire-cards` are what-ifs. Neither is in the approved design.
`--split-subjects` is a sensitivity run. Section 3.1 of the lookup design stores every
record kind of a subject under one `dht_key`, so a node's identity and machine records
share 20 holders. The option treats the agent and the machine as two subjects, which
means 40 holders. `--app-messages K` changes the application message rate. `--soak`
removes the workload that only the live network has (capability requests, space cards,
group sync, absent peers, refused traffic), which leaves what a fresh T1 fleet sends.

## Output

- `metrics.json`: configuration, trace hash, every metric, every gate.
- `gates.md`: the pass/fail table.
- `summary.md`, `summary.json` (sweep): means per scenario, N and loss, and failed gates.
- `calibration-<profile>.md` and `.json`, `partitions.md`.

A gate shows `n/a` before its rollout step or when the run does not exercise it, `not
run` when the run it compares with, or every sample it needs, is missing. A gate that
applies but has no value fails otherwise. Limits are those of SIM-PLAN section 4,
with no slack. "No regression" therefore fails on any increase, noise included.

Bandwidth gates use TX plus RX of Leaves and Fulls that stayed online for the whole
window; `leaf_churned.*` has the others. SIM-PLAN does not say whether its idle ceilings
mean egress or both directions. The design notes state egress, so `summary.md` lists TX
and RX separately too. `leaf.injected` is the part of the idle figure that comes from the
12 revocations the simulator issues.

`tx` and `rx` are UDP payload bytes: frames, 40 B per datagram, retransmissions and ACK
packets. `app_tx` and `app_rx` are the bytes that the application hands to the transport,
which is what a node's own meters count. Gates use UDP bytes. Calibration compares each
measured value with its own kind.

**Overload.** `peak.<role>.*_load` is the highest load of any node of that role over one
minute, for the uplink and the verify workers, and `*_backlog_ms` its longest queue. A
peak above 1.0 fails a gate at every step, and the run is marked as saturated. Its
delivery and latency still count.

**After the crash.** The healing window is fixed at 60 s, the SIM-PLAN heal limit, whatever
the overlay does. A message with a 30 s budget is `healing` when it is sent from 30 s
before the crash to 60 s after it. An instantaneous check (DHT probe, partition or orphan
count) is `healing` in the 60 s after the crash. Everything else enters the main gates,
the time after the window included. `*_healing` values report the window itself, and
`app` and `revocation` `delivery_after_healing` have their own gates. Those fail when the
overlay took more than 60 s to heal, and show `not run` without samples. The direct
message gate covers the whole run; `dm.delivery_before`, `_healing` and `_after_healing`
split it.

**Waking nodes.** The clock starts at the first attach. A node that sleeps again, or is
still stale at the end, after 60 s awake counts as unresolved, and the time it waited
enters the latency figures. `revocation.waking_ended_before_60s` counts shorter wakes.

`idle_plan` holds the SIM-PLAN control classes. `idle_all` adds group sync, space cards
and refused traffic, which SIM-PLAN has no gate for.

## Determinism

One simulation is single-threaded with a seeded generator, and equal timestamps pop in
insertion order. The trace hash covers every event. The same seed gives the same hash
on one platform and toolchain. `ln` and `exp` come from the system maths library, so
hashes can differ between macOS and Linux. `--jobs` runs separate simulations in
parallel and does not affect results.

## How it models the network

**Simulated event by event:** each payload, IHAVE, GRAFT, PRUNE, push, digest, pull and
DM with its own delay; eager and lazy sets per topic and link; graft timers; leases and
promotion; sleep, stalls, link breaks and crashes; the snapshot token bucket and
cooldown; the identity re-announce backoff.

**Approximated:**

- *Links.* RTT is a fixed value per pair. A lost datagram costs a retransmission and
  1.25 RTT plus 25 ms. Each node has a FIFO uplink of 20 Mbit/s. There is no congestion
  control and no traffic priority. A node above 100% load builds an endless queue, so its
  messages arrive late or never. A real node would shed background traffic instead.
- *Leaf upload cap.* A token bucket of 125 KB/s with a burst of one second of rate and at
  least 64 KiB, as `upload_cap.rs` computes it. Below 25% of the burst a Leaf announces
  forwarded messages instead of pushing them (`LazyForward`), until 50% is back. Revocation
  topics never degrade. An own publish waits at most 250 ms. Presence beacons wait for
  tokens. 125 KB/s is the floor of a shared site, which T1 ran at; a Leaf alone on its
  site gets 375 KB/s (`--leaf-cap 375000`). Fulls have no cap.
- *Eager sets.* x0x caps a Full at 3 eager peers and a Leaf at 2, and the refill target is
  the same. Plane D leaf links are outside those slots. Refills pick a random lazy peer;
  the real node ranks them by score.
- *Relayed links.* Bytes that a seed forwards for a pair behind NAT are counted at the
  seed (`relay_forward`) and in its load, but do not delay its other frames.
- *Steady flows.* Keepalives, SWIM, shuffles, presence beacons, anti-entropy digests, lease
  renewals and redials are charged as bytes per minute, not as events. They count toward
  the load. A topic whose 60 s cache is empty sends no digest.
- *Key cache control.* Each gossip payload that arrives costs 0.196 signed frames of 5,440 B
  in return, the ratio of the T1 soaks.
- *IHAVE batching.* Each IHAVE is its own event with a random flush delay. Batching
  across messages is not modelled. The flush takes up to 100 ms on Normal topics. The crate
  uses that value for sessions without Wave 2 control frames and 300 ms for the others;
  `--ihave-flush-ms 300` measures the difference. The model announces a revocation to six
  lazy peers, where the crate announces it to all of them.
- *IDONTWANT.* Bytes only. It suppressed 0.6% of live pushes.
- *DHT.* A lookup runs inside one event and reads node liveness when it starts. Routing
  tables are drawn from the id space, as a converged table would hold them. Holders do
  not store records individually. The two lookup paths are independent draws, not
  strictly disjoint. A lookup that only an anchor can answer counts as a success;
  `dht.anchor_fallback_*` gives the share. An unanswered lookup delays a direct message.
- *HyParView.* Fulls dial a random Full when they fall below 8 links. A dial to a dead
  Full costs a 5 s timeout. Dialers do know which Fulls have a free slot, so `Redirect`
  hops, passive views, shuffles as messages and prefix diversity are not modelled, and
  neither is the diallable fraction that gates Change 3B.
- *Leaf attachment.* A Leaf counts as suppressed from the start. The 5 s settle time,
  the 10 s Degraded window and `FallbackPlumTree` are not modelled, so Wi-Fi stalls delay
  frames but do not test that hysteresis. A Leaf finds a missed message from the digest,
  when it attaches to a relay, or at its 150 s lease renewal. Pushes on a live lease
  arrive in order on a reliable stream, so `push_seq` gaps do not occur in the model.
- *DM inbox.* A Leaf stays grafted to its inbox topic. That adds nothing at idle, because
  the gossip crate sends no anti-entropy digest for a topic with an empty cache.
- *Pool eviction.* The baseline does not evict relay leases from the 50-link pool.
- *CPU.* A verify costs 351 µs (measured on M5) on two workers.
- *NAT.* Traversal succeeds with a probability per NAT pair; failures use a seed as the
  relay. The per-pair values are assumptions, except symmetric-to-symmetric, which uses
  the measured 8.6%. Fulls take the reachable NAT classes first.
- *Application traffic.* One fleet-wide topic, which is the worst case for a Full.

**Flood sampling.** Simulating every background flood at N = 100,000 is not possible.
Above the event budget, the simulator runs a systematic sample per topic and weights
its bytes by the inverse of the sampling fraction. Application messages and every flood on
a revocation topic are never sampled, so what a waking node learns does not depend on the
budget. Topology, sleep and stalls have their own random stream, and revocation traffic
another, so the same seed gives the same wakes at every sampling fraction.

The uplink and verify work of skipped floods still enters the queues. It is spread evenly
over the smoothed time between two samples of the topic. A frame that finds the queue idle
draws a random wait behind the skipped bursts (Pollaczek-Khinchine), which then runs out in
real time (`src/queue.rs`). `gates.md` warns when the time between samples exceeds the
warmup.

Byte rates from few samples are noisy; `sampling.floods_simulated` shows the count.
The peak load of the busiest node is an upper estimate in a sampled run, because one
sample stands for many floods that take the same path. At N = 10,000, Step 4 peaks near 1.0
with the default budget and at 0.83 with `--budget 1e9`; the means agree. Repeat a
peak close to 1.0 with a larger budget before acting on it. In an overloaded run, lost
floods also cut the traffic, so its ratios to other steps mean little.

**Sybils.** 20% of Fulls withhold records. In the targeted test they also hold the ids
nearest to the subject, up to two per /24, with 16 Sybils assumed per /24.

## Workload inputs

`src/frames.rs` marks every constant as design, code, measured or assumed. Publish
rates come from four sources:

| Input | Source |
|---|---|
| Heartbeats every 600 s, re-announce 30 to 600 s, snapshot bucket of 2 that refills one per 300 s | x0x source |
| Full eager degree 3 (`FULL_EAGER_DEGREE_CEILING`), Leaf eager degree 2 | x0x source, measured |
| Frame size per topic, unnegotiated sessions, link breaks | XX-315 capture |
| Capability requests 17.7/h and extra machine announces 4.3/h per node | Fitted: M5 eager sends per topic divided by its 2.15 forwards per unique message |
| Group sync, space cards and DM bus rates | Measured workload, mean of M5 and Studio1 |

`calibration/` holds three sets of measured values. Each target is labelled `emergent`,
`partly fitted`, `structural`, `workload input` or `measured total`. Only an emergent match
is independent evidence for the model.

| Profile | Network |
|---|---|
| `t1-base45` | T1 soak on one host: 2 seed Fulls and 43 Leaves, about 0.1 ms, no loss, 300 to 1,213 s |
| `t1-netem45` | The same with 20 ms RTT and 2% loss, 300 to 1,408 s |
| `xx315` | Two Leaves of the live network, M5 and Studio1 |

The T1 nodes started together, so their 600 s heartbeats stay in step and each window holds
two rounds.

## Limits

- No constant is tuned to close a calibration miss. Read the calibration tables before
  trusting an absolute rate, and treat results at 10k to 100k as extrapolation from N = 45.
- The simulator cannot find implementation bugs, and it cannot replace the T2
  mixed-version testnet for `saorsa-gossip#165`.
- Heal time covers detection, dial timeouts and redial from a full list of Fulls. A real node
  with a stale passive view heals more slowly.
