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
cargo run --release -- calibrate --out out/calibration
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
- `--legacy P` keeps P% of nodes on today's behaviour. A mixed fleet stays in `dual`
  mode at `step4`, as the version-floor rule requires.
- `--faults`: `clean` has no faults; `churn` has sleep, Wi-Fi stalls and link breaks;
  `shock` adds a crash of 30% of Fulls at 75% of the run. A sweep uses `clean` at 0%
  loss and `shock` otherwise.

`--dht-via-relay` and `--retire-cards` are what-ifs. Neither is in the approved design.

## Output

- `metrics.json`: configuration, trace hash, every metric, every gate.
- `gates.md`: the pass/fail table.
- `summary.md`, `summary.json` (sweep): means per scenario, N and loss, and failed gates.
- `calibration.md`, `calibration.json`, `partitions.md`.

A gate shows `n/a` before its rollout step or when the run does not exercise it. A
gate that applies but has no value fails. Bandwidth gates use TX plus RX of Leaves and
Fulls that stayed online for the whole window; `leaf_churned.*` has the others.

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
  1.25 RTT plus 25 ms. There is no congestion control, and nothing enforces the live
  250 KB/s upload cap: rates are offered load, so the baseline at N = 1,000 reports
  traffic that a real node would shed.
- *Steady flows.* Keepalives, SWIM, shuffles, anti-entropy digests, lease renewals and
  redials are charged as bytes per minute, not as events.
- *IHAVE batching.* Each IHAVE is its own event with a random flush delay. Batching
  across messages is not modelled.
- *IDONTWANT.* Bytes only. It suppressed 0.6% of live pushes.
- *DHT.* A lookup runs inside one event and reads node liveness when it starts. Routing
  tables are drawn from the id space, as a converged table would hold them. Holders do
  not store records individually. The two lookup paths are independent draws, not
  strictly disjoint.
- *HyParView.* Fulls redial a random live Full when they fall below 8 links. Passive
  views, shuffles as messages and prefix diversity are not modelled.
- *CPU.* A verify costs 351 µs (measured on M5) on two workers.
- *NAT.* Traversal succeeds with a probability per NAT pair; failures use a seed as the
  relay. The per-pair values are assumptions, except symmetric-to-symmetric, which uses
  the measured 8.6%. Fulls take the reachable NAT classes first.
- *Application traffic.* One fleet-wide topic, which is the worst case for a Full.

**Flood sampling.** Simulating every background flood at N = 100,000 is not possible.
Above the event budget, the simulator runs a systematic sample per topic and weights
its bytes by the inverse of the sampling fraction. Probes for delivery, latency and
revocation are never sampled. Byte rates from few samples are noisy;
`sampling.floods_simulated` shows the count.

**Sybils.** 20% of Fulls withhold records. In the targeted test they also hold the ids
nearest to the subject, up to two per /24, with 16 Sybils assumed per /24.

## Workload inputs

`src/frames.rs` marks every constant as design, code, measured or assumed. Publish
rates come from four sources:

| Input | Source |
|---|---|
| Heartbeats every 600 s, re-announce 30 to 600 s, snapshot bucket 2 per 300 s | x0x source |
| Frame size per topic, unnegotiated sessions, link breaks | XX-315 capture |
| Capability requests 17.7/h and extra machine announces 4.3/h per node | Fitted: M5 eager sends per topic divided by its 2.15 forwards per unique message |
| Group sync, space cards and DM bus rates | Measured workload, mean of M5 and Studio1 |

`calibration/xx315.json` labels each target `emergent`, `partly fitted` or
`workload input`. Only an emergent match is independent evidence for the model.

## Limits

- Calibration is against two Leaves on one LAN at N = 45. SIM-PLAN asks for a T1 soak
  calibration at N = 45 to 100 before anyone trusts results at 10k to 100k. That has
  not run.
- The simulator cannot find implementation bugs, and it cannot replace the T2
  mixed-version testnet for `saorsa-gossip#165`.
- Heal time covers detection and redial with a full list of live Fulls. A real node
  with a stale passive view heals more slowly.
