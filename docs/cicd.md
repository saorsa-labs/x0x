# CI/CD

The main workflows in `.github/workflows/`:

- **ci.yml**: the slim hosted set on pushes to `main` and on PRs: fmt, clippy, the library unit tests
  (`Test Suite`), inert CI script controls, doc, API/GUI parity, deployment authority, skill token budget
- **ci-full.yml** (`CI (full)`): the heavy suites, nightly on `main` and on `workflow_dispatch`: the full
  workspace Test Suite, the W3-H shards and determinism gate, the released-binary rows, the Linux systemd and
  100k signing acceptances, Windows, and Clippy under `tokio_unstable`
- **security.yml**: `cargo audit` (daily schedule + PRs), the panic scanner, and the crate-direction check (`scripts/check-crate-direction.py`, the dependency direction for the planned crate split; A15, 9 Dec 2026)
- **release.yml**: Multi-platform builds (7 targets), macOS code signing, publishes to crates.io. Also generates `release-manifest.json` and signature for the self-update system (see [`upgrade-system.md`](upgrade-system.md)).
- **build.yml**: release-metadata checks and release-mode builds. PRs build `linux-x64-gnu` only; pushes to `main`
  and `workflow_dispatch` also build linux-x64-musl, linux-arm64-gnu, macos-x64, macos-arm64 and windows-x64
- **sign-skill.yml**: GPG-signs `SKILL.md` (manual dispatch)
- **integration.yml**: integration tests on pushes to `main` and on PRs to any base; the soak and timing suites run only on the weekly schedule
- **nat-matrix.yml**: real Linux `netns` + `nftables` + `tc netem` `x0xd` daemon NAT-matrix suite (`scripts/ci/nat-matrix-x0x.py`, scenarios `x1`–`x4`: Cone ↔ Cone punch, community relay auto-promotion + Hard ↔ Hard 1,280 B MTU, live Relay → Direct `0x50C6` → standby failover `0x50C7`, and IPv4-only ↔ IPv6-only MASQUE bridge) on networking PRs, nightly schedule, and `workflow_dispatch`
- **adr-governance.yml**: ADR checks on PRs touching `docs/adr/**` or `.adr-kit.yaml`
- **claude.yml**: Claude Code responses to issue/PR review comments

## PR CI and main protection (ADR 0087, charter D15)

Recorded in [ADR 0087](adr/0087-repository-and-release-governance.md) (Accepted);
the rulings D04, D05, D15 and D36 are summarised in
[`design/x0x-direction.md`](design/x0x-direction.md).

- `ci.yml`, `build.yml`, `integration.yml` and `security.yml` run on pull requests to **any** base branch,
  so a PR into an integration or stacked branch gets full CI. CI-only mirror PRs to `main` are no longer needed.
  Push-triggered runs are still `main` only.
- `main` is protected by a repository ruleset: changes land only through pull requests, force-push and deletion
  are blocked, and the required checks are `Format Check`, `Clippy Lint`, `Test Suite`, `Documentation` and
  `Build linux-x64-gnu`. The ruleset has one bypass actor:
  the repository admin role can bypass these rules on a pull request (`bypass_mode: pull_request`).
  It is never used.
- The Documentation job runs `python3 scripts/ci/check-skill-size.py` before rustdoc.
  `SKILL.md` must stay at or under 8,000 tokens. Each file in `docs/skill/` must stay at or under 4,000.
  One token is 4 UTF-8 bytes, rounded up. The same step runs `--self-test`, which fails the job
  if an over-budget fixture is accepted.
- `v*` tags can be created, moved or deleted only by repository admins (tag ruleset). Every agent currently acts
  as the `dirvine` admin account, so this and the `release` environment reviewer are procedural gates, not
  technical separation between agents and David (a separate bot identity was declined, D15).

## Hosted CI is the slim set

GitHub-hosted runners have 4 vCPUs and 16 GB of RAM. From 13 Nov 2026 the full set in `ci.yml` did not go
green there. The `Test Suite` job stopped with exit 143 ("The runner has received a shutdown signal") while
rustc built the workspace test graph, before any test ran (#1789, run 44976569803). The W3-H shards, the
H-S3-rm rows and the Coverage Gate lost their runners ("lost communication with the server"). The same tree
was green on studio1. The likely cause is memory exhaustion on the runner; the logs end without a
compiler or test error.

- `ci.yml` runs only what fits a hosted runner. The required check `Test Suite` covers the x0x library unit
  tests (`--all-features --lib`) in the isolated namespace, with `--no-fail-fast`. It is split into jobs:
  - `Test Suite build` builds the tests once with the `ci-hosted` Cargo profile (x0x at `opt-level = 0` with
    256 codegen units, `debug = 0`) and 12 GB of swap. It lists the full
    test set, then packs the binaries and custody files (`scripts/ci/nextest-shards.py`).
  - `Test Suite shard (1/3)` to `(3/3)` restore that build to the same absolute paths and run one
    `--partition slice:M/3` each. Tests embed `CARGO_MANIFEST_DIR`, so the paths must match.
  - `Installer script tests` runs the installer regression tests.
  - `Test Suite` always runs unless the PR is a skipped draft member. It fails unless the build, every shard
    and the installer tests succeeded, and the shard test counts add up to the full list.
- Each shard runs in a systemd user scope with `MemoryMax=12G`, so an OOM kill takes a test process and not
  the runner. If the scope is not available, the step prints a warning and runs without the limit. The build
  and the shards print memory, disk and kernel OOM lines to the live log every 30 s
  (`scripts/ci/run-with-resources.sh`), because a lost runner uploads no artifact.
- The hosted `Test Suite` skips two sets of lib tests:
  - the W3-H cases (`(^|::)w3h_`, the `w3h-gate` default filter). Other unit tests under `src/server/w3h/`
    still run;
  - the tests that took 60 s or more on a hosted runner, named in `X0X_HOSTED_SKIP` in `ci.yml`:
    `evidence_wire::lookup::tests::s4_machine_resolution_work_is_independent_of_registry_size` (459 s),
    `evidence_wire::admission_tests::issue1207_late_readiness_preserves_denials` (76 s) and
    `gossip::pubsub::tests::slice1_pinned_sg_concurrent_publishers_after_maintenance_timers` (62 s).
  Keep this list and `X0X_HOSTED_SKIP` in step.
- Measured before the split (job 160308423225): the cold build took 18m50s and 10,871 tests took 24m38s at 2
  threads. A shard is about a third of that test time; its test deadline is 1500 s.
- In `ci.yml` every job restores caches, and only runs on `main` save them.
- `Clippy Lint` runs the plain pass only. The second pass, under `--cfg tokio_unstable` (W3-H idle-step code),
  runs in `ci-full.yml` and in `scripts/train/ci-local.sh`, so a train still gates on it.
- The `Inert CI script controls` job runs the script self-tests behind the `ci-full.yml` jobs (W3-H shard
  plan and trace gate, systemd acceptance, M2 signing gate, the #703 proof validator,
  the Windows flush-owner acceptance controls) on every PR. They take seconds.
- The studio1 trains run the full suite and are the merge gate.
- `ci-full.yml` runs the heavy jobs nightly on `main` and on `workflow_dispatch` for any branch. They gate
  neither merges nor releases. That includes `Test Suite (Windows)`, which no
  longer runs on PRs.
- `Test Suite (Windows)` builds its debug steps with the memory limits of the `ci-hosted` profile (no
  debuginfo, no local LTO, 256 codegen units), set as `CARGO_PROFILE_DEV_*` in the job. With full debuginfo,
  rustc ran out of memory on the x0x lib test crate.
- `Test Suite (Windows)` ends with the Windows flush-owner acceptance (#1764),
  `scripts/ci/windows-flush-acceptance.ps1`. Before it, `scripts/ci/windows-cli-stack-check.ps1` runs
  `x0x --version`, `x0x --help` and `x0x autostart --help` on the debug and the release `x0x.exe` and
  fails on exit 0xC00000FD (`STATUS_STACK_OVERFLOW`); the first acceptance run found that overflow in
  the debug CLI (A11, 22 Nov 2026). The job builds `x0xd` and `x0x`; the acceptance script makes the wrapper with the real
  `x0x autostart --name accept1764` (then deletes the logon task it registers), and runs the real `x0xd`
  under that wrapper with an isolated loopback config: no seeds, no mDNS, no port mapping. Self-update
  stays on, because `x0xd` starts the flush owner only then (`[update] enabled = false` turned the owner
  off in run 45037951104). Both release sources are off (`gossip_updates = false`,
  `fallback_check_interval_minutes = 0`), and the startup check asks GitHub for a repository that does
  not exist, so it gets a 404 and cannot apply a real release. It checks that the flush owner starts and serves its named pipe at the derived name, that the
  pipe server is `x0xd`, that the API token is checked, that a second non-admin local user (made with
  `net user` for the run) is refused by the pipe DACL while it can open an Everyone pipe, that an ordinary
  stop ends `x0xd` and the wrapper with exit 0, that the wrapper restarts a stub child after exit 100 and
  75 and then propagates exit 3, and that the record directory barrier passes on NTFS. The evidence
  (`summary.json`, the wrapper, the config, the daemon log, the second-user result) is the
  `windows-flush-acceptance` artifact. It runs no supervised apply: there is no signed test release for
  it to download, so it does not prove a real exit-100 upgrade or an exit-75 restore. Its literal
  inputs (wrapper markers, daemon messages, pipe name rule, request fields) are checked on every PR by
  `scripts/ci/test_windows_flush_acceptance.py`.
- A `workflow_dispatch` of `ci-full.yml` takes an `only` input: `all` (the default) or `windows`. With
  `windows`, every job except `Test Suite (Windows)` is skipped, so one Windows run does not start the
  W3-H matrix and the full suite. The nightly schedule always runs every job. Example:
  `gh workflow run ci-full.yml -R saorsa-labs/x0x --ref <branch> -f only=windows`.
- The 20 W3-H reruns that D196 (A08) requires for a harness case are not automatic on a PR. Someone must
  dispatch `CI (full)` on the PR branch by hand.
- `integration.yml`, `build.yml` and `security.yml` still run on every PR (ADR 0087 rule 1).
- On a PR, `build.yml` builds only `Build linux-x64-gnu` (a required check) after `Validate release metadata`
  and `Prepare M2 signing controls`. The other five platform builds run on pushes to `main` and on
  `workflow_dispatch`. `Build linux-x64-gnu` is its own job, not a matrix entry, so it keeps its name when
  it is skipped.
- Release trains (`docs/release-train.md`, David's ruling of 10 Dec 2026): member PRs are checked locally
  (macOS on David's Mac, the full Linux suite on the studio1 VM) and the `train/<N>` bundle PR is the one that
  runs the hosted jobs. A job skips a PR only when all four hold: the PR is a draft, the head branch does not
  start with `train/`, the head repository is this repository (not a fork), and the PR author is in the
  bundle-author list (`["dirvine"]`). So a draft member PR starts no hosted jobs; a `train/*` PR, a non-draft
  PR and a fork PR run them all. GitHub refuses to merge a draft, and the seven workflows trigger on
  `pull_request` types `opened`, `synchronize`, `reopened` and `ready_for_review`, so marking a member ready
  starts its full run and a skipped run is never what a merge reads. Every job in `ci.yml`, `build.yml`,
  `integration.yml`, `security.yml`, `release-custody-check.yml`, `python-client-example.yml` and
  `adr-governance.yml` carries this condition. Each workflow defines it once as the YAML anchor
  `&run-unless-member-draft`, and its other jobs use `*run-unless-member-draft`; a workflow with one job writes
  the condition in place. `Test Suite` in `ci.yml` adds `always()` to it. Push, schedule and dispatch runs have no
  pull-request context, so every job runs.
  GitHub counts a job skipped by `if:` as passing a required check. The push of the merge commit to `main`
  still runs the full hosted set, and the release gate reads that push run.
  `scripts/ci/test_train_bundle_skip.py` (in `Inert CI script controls`) fails if a job lacks the condition,
  carries a different one, or a workflow drops `ready_for_review`. To change the author list, edit that test
  and the seven anchors together. This replaces the 22 Nov 2026 rule, under which `train/*` PRs skipped the
  hosted jobs instead.
- Every PR workflow cancels an older run for the same PR. Push runs on `main` are never cancelled, so each
  merge commit keeps a terminal `ci.yml` result for the release gate. `ci-full.yml` cancels only an older
  run of the same event on the same ref, so a dispatch never cancels a nightly run.

## Release CI Gate (#128)

`release.yml` will not build, sign, or publish any artifact unless the tagged
commit has a **green CI** run. The `require-green-ci` job (first gate, before
`build-release`) queries the CI workflow runs for the tagged SHA via the
GitHub Actions API and fails unless `ci.yml` concluded `success` for that
commit.

- A tag pushed on a commit whose CI failed (or is still running, or was never
  run) cannot ship: `build-release` depends on `require-green-ci`, and the
  entire `sign-release → create-release → publish-*` chain depends on
  `build-release`, so a red/unknown gate blocks every downstream job.
- The gate polls for up to 90 minutes so a CI run still in flight may finish
  before the release proceeds; after that it fails with a clear message.
- `ci.yml` is not triggered by the tag push itself (it gates on branch
  `main`), so the observed run is the one from when the commit was merged.
- The gate reads `ci.yml` runs only. A `ci-full.yml` (`CI (full)`) run does
  not gate a release.

To exercise it locally, push a scratch `vX.Y.Z` tag on a commit with
intentionally-red CI and confirm `require-green-ci` fails before any artifact
is built; delete the tag/release afterward. (A prerelease-shaped tag such as
`v0.46.0-rc.1` never reaches this gate; see below.)

## Release inputs (v0.46.0 gate row 6)

- **Tags**: only an exact `vMAJOR.MINOR.PATCH` tag can release.
  `validate_release_metadata.py --mode release_tag` refuses prerelease
  (`-rc.1`, `-alpha`) and build-metadata (`+build`) tags in the first job,
  even when Cargo.toml, SKILL.md, and agent.json carry the same suffix.
- **Dependency graph**: `Cargo.lock` is tracked. `resolve-release-lock` fails
  if the lock is missing, untracked, or stale (`cargo metadata --locked`), and
  otherwise captures the committed lock. The release never runs
  `cargo generate-lockfile`, so it ships the graph CI tested on the tagged
  commit.
- **Environment**: `build-release`, `sign-release`, and `create-release` in
  `release.yml`, and `publish-clawhub` and `publish-crates` in
  `publish-promoted-release.yml`, run in the `release` environment, which
  admits only `v*` tag refs. The promotion workflow runs on
  `release: published`, whose ref is `refs/tags/<tag>`.
  `announce-release` in the same workflow runs outside the `release`
  environment on purpose. It reads no secret and signs nothing: it runs the
  promoted x0xd, which relays the manifest that CI already signed, and peers
  accept it only on that signature. The job runs a downloaded binary, so it
  is kept away from the environment's secrets, and its checkout does not
  persist the token.
- **crates.io guard**: `publish-crates` runs only when the repository
  variable `PUBLISH_CRATES_IO` is `true`, as it is now. `.github/scripts/publish_crates.py`
  publishes the split crates before `x0x`, in the order it derives from
  `cargo metadata`. It skips versions already on crates.io, so a failed job
  can be rerun. `CARGO_REGISTRY_TOKEN` must have the `publish-new` and
  `publish-update` scopes; `publish-new` covers the first upload of each
  split crate.
  Set it as a repository variable, not an environment variable, because a
  job-level `if` is evaluated before the environment is applied. A skipped
  job does not ask for `release` approval and shows as skipped, not failed.
- `.github/scripts/test_release_metadata.py` asserts these rules statically,
  and runs the lock guard against a fixture repository.

## Convergence Release Gate (manual, pre-tag)

`just convergence-release` is the authoritative multi-daemon convergence gate
(10/10 clean runs of `tests/convergence/convergence_soak.py --expect-fixed`,
including the owner-offline checkpoint-recovery and mixed-version skew gates).
It is **not** wired into `release.yml`: it takes on the order of an hour and
requires an authenticated v0.30.1 legacy binary (`X0XD_LEGACY_BINARY`) that
cannot be built from this tree, so it runs manually on the release engineer's
machine **before tagging**. The v0.31.1 external retest flagged that this gate
had not been exercised for that release — treat it as a required pre-tag step
for any release touching the KV/store, CRDT, or gossip planes.

```bash
X0XD_LEGACY_BINARY=/path/to/authentic/x0xd-0.30.1 just convergence-release
```

## Local full-suite runs

`cargo nextest` is fail-fast by default: the first failure cancels everything
still queued. On this suite that hides up to ~800 unexecuted tests (observed
2503/3300 and 2885/3300 partial runs during v0.41.1 post-release verification),
which makes an ordinary local run unsuitable as release or flake-triage
evidence. Any run that must prove the whole suite uses:

```bash
just test-full   # cargo nextest run --all-features --workspace --no-fail-fast
```

Test processes run under the `.config/nextest.toml` wrapper, which pins
`X0X_HOME`/`HOME` to a scratch directory; plain `cargo test` bypasses it and
trips the #456 real-home guard, so always drive the suite through nextest.
