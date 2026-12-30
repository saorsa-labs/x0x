# Full-API soak

This harness calls the x0xd HTTP, SSE and WebSocket routes on three named test daemons, cycle after cycle. It records each
result and samples memory after each cycle. It was written for the XX-311 soak. The XX-312 memory investigation corrected it.

**Never point it at a main daemon.** `soak.py` and `node.sh` refuse any instance whose name does not start with `soak-`.

## Files

| File | Purpose |
|---|---|
| `build.sh` | Builds `x0xd` and `x0x` for one arm: `jemalloc` (the Linux release features) or `glibc` (the control) |
| `node.sh` | Starts and stops one named instance |
| `soak.py` | The driver |
| `helpers.py` | Decisions without side effects: preflight, grant outcomes, bounded-RSS assertion |
| `ws.py` | Minimal WebSocket client |
| `conf-vm.json` | Configuration for the Lima VM `soak-xx311` on studio1 |
| `summarize.py` | Writes `SUMMARY.md` from a results directory |
| `routes_code2.tsv` | Route inventory of `cb9881de6`, the XX-311 commit. `summarize.py` measures coverage against it |
| `collect.sh` | Pulls results from the VM, summarises them, then removes the test instances |
| `test_full_api_soak.py` | Unit tests. They start no daemon and open no socket |

## How XX-311 was driven

The run was on 30 Dec 2026, in the Lima VM `soak-xx311` on studio1. It took 2 h and 41 cycles on `cb9881de6`.
It used only these secondary instances, on the private plane `x0x.soakxx311` with every address on `127.0.0.1`:

| Key | Instance | API | QUIC | Bootstrap | Role |
|---|---|---|---|---|---|
| `a` | `soak-a-studio1` | 18701 | 18801 | none | Primary: owns the groups, stores, lists and grants |
| `b` | `soak-b-studio1` | 18702 | 18802 | 18801 | Group member and grantee |
| `d` | `soak-d-studio1` | 18704 | 18804 | 18801 | Store replica. Restarted in cycle 1 and in every third cycle |

That binary used plain glibc, not the jemalloc that releases ship. Its memory figures therefore do not describe a release.

## Run it

In the VM, with the repository at `~/soak/src`:

```bash
cd ~/soak/src/tests/soak/full_api
./build.sh jemalloc
export SOAK_ROOT=$HOME/soak-xx311 SOAK_BIN=$HOME/soak/src/target/soak-jemalloc/release
./node.sh start soak-a-studio1 18701 18801
./node.sh start soak-b-studio1 18702 18802 18801
./node.sh start soak-d-studio1 18704 18804 18801
setsid nohup python3 soak.py --conf conf-vm.json > "$SOAK_ROOT/run.out" 2>&1 < /dev/null &
```

`soak.py` stops before cycle 1 if the preflight fails or if `results/` already holds a run. The reason goes to `run.out`.
`results/DONE` appears when the run ends. Then, on a machine that reaches studio1 over ssh, run `./collect.sh`.
By default `collect.sh` stops the three instances, copies each `x0xd.log` to `logs/` in the output folder, and deletes their
data. If it cannot copy the logs, it keeps the data and exits 1. Use `--no-teardown` to keep the instances running.

## Configuration

| Key | Meaning |
|---|---|
| `arm` | `jemalloc` (default) or `glibc`. Every node's `GET /status` `allocator.name` must match: `jemalloc` or `system`. A `profile-heap` binary is refused, because it also reports `system` |
| `bin` | Directory of the `x0xd` and `x0x` binaries. Give `node.sh` the same one in `SOAK_BIN` |
| `cycles` | Number of cycles. Without it, the run stops after `duration_s` seconds |
| `cycle_period_s` | Shortest time from one cycle start to the next. Default 180 |
| `object_mode` | `reuse` (default): one store and one task list for the whole run. `fresh`: new ones each cycle, as in XX-311 |

For an A/B comparison, change only `arm`, `bin` and `root` between arms. Use a fresh `root` for each arm, and keep
`object_mode` the same. `fresh` reproduces the XX-311 load; `reuse` offers less load, so its slopes do not compare with XX-311.

## Results of a check

- `pass` and `fail` are as expected.
- `soft` is a result to look at that does not count as a failure: a grant that is queued or refused by its recipient, or a
  store value that took more than 5 s to replicate.
- `skip` means the check did not run, for example because the build does not have the feature. The reason is recorded, and
  a skip does not count as coverage.

Each DM is looked up in the receiver's history by a nonce, for up to 30 s. A DM that never arrives is a `fail`.

These features are detected when the run starts or from the response, so the harness also works on builds without them:

| Feature | How it is detected |
|---|---|
| `DELETE /stores/:id`, `DELETE /task-lists/:id` | An unknown id gets a JSON error from the handler. An absent route has no JSON body |
| `wait_ms` on `POST /stores/:id/join` | The response has a `synced` field. This needs `DELETE /stores/:id`, because each cycle joins a new store and then deletes it |
| `supersedes` on a renewed grant | The renewed grant has the field |

The names `wait_ms`, `synced` and `supersedes` come from the approved plan. Check them against the PRs that add them. If a
name differs, the check is skipped, not failed.

## Memory samples

The driver samples once before cycle 1, then 60 s after the end of each cycle. It reads the memory of all nodes before it
sends any request. `resources.csv` has one row per node and sample. `samples.jsonl` adds the full `smaps_rollup`.
`diagnostics-dm.jsonl` has each `GET /diagnostics/dm` body in full.

`subscribed_topics` counts this node's subscriptions. `wire_topics` counts topics with outbound traffic, up to 1,024. x0xd does
not report the number of gossip `TopicState` tables, so neither column is that number.

## Bounded-RSS assertion

`summarize.py` applies section 4 of the XX-312 consensus. The metric is `RssAnon + VmSwap`.

| Check | `a` | `b` | `d` |
|---|---|---|---|
| Median slope over cycles 11–41, MB/cycle | 1.5 | 0.75 | 0.3 |
| Largest rise over cycle 10, MB | 60 | 40 | – |
| Subscribed topics per cycle | 7 | 2 | – |
| Held after an hourly card pass, MB | 10 | 10 | – |

- The slope is the Theil–Sen estimate: the median of the slopes between every pair of samples.
- Samples near an hourly group-card pass are left out of the slope. x0xd shortens each interval by up to a tenth, so the pass
  time is not known exactly. The harness leaves out the whole possible span plus 15 min.
- The card-pass check compares the samples on each side of that span, and subtracts growth at the median slope.
- `d` is judged only on samples taken just after its restarts, so its uptime is the same each time.
- Too little data gives `INCOMPLETE`, never `PASS`. A run shorter than 41 cycles is therefore `INCOMPLETE`.

The limits are provisional until one baseline run exists. They live in `RSS_LIMITS` in `helpers.py`. The assertion is reported
only. To make it decide the exit status, pass `--enforce-rss` to `summarize.py`, or set `ENFORCE_RSS=1` for `collect.sh`. The
status is then 3 unless every node passes. The `glibc` control arm must fail the assertion; if it passes, the A/B run is void.

## Tests

```bash
python3 -B tests/soak/full_api/test_full_api_soak.py
```
