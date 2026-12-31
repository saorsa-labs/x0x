# x0x justfile — standard Saorsa Labs recipes plus x0x-specific tooling.
#
# Run `just --list` to see every recipe.

set shell := ["bash", "-uc"]
set dotenv-load := false

default:
    @just --list

# ── Core Rust checks ──────────────────────────────────────────────────────

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

lint:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

test:
    python3 scripts/dev/test-isolated.py nextest --all-features --workspace --

test-verbose:
    python3 scripts/dev/test-isolated.py nextest --all-features --workspace -- --no-capture

# ── W3-H deterministic simulation harness (#1164) ────────────────────────
# Build the Linux entropy/wall-clock shim the nextest `w3h` profile preloads.
w3h-shim:
    mkdir -p target/w3h
    cc -O2 -Wall -Wextra -Werror -shared -fPIC -o target/w3h/libw3h_shim.so scripts/w3h/w3h_shim.c -ldl

# Run every W3-H case once (isolated namespace; Linux only).
# `--run-ignored all` includes LD_PRELOAD-only unit tests declared `#[ignore]`
# (ADR 0025 §3–4; e.g. w3h_system_time_follows_pull_callback_via_shim).
test-w3h: w3h-shim
    RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg tokio_unstable" python3 scripts/dev/test-isolated.py nextest --all-features --lib -- --profile w3h --run-ignored all

# W3-H gate (D196): each case 20 times; the same verdict and complete receipts
# every time. Distinct traces are reported; add --strict-traces to require one.
test-w3h-gate: w3h-shim
    rm -rf target/w3h/traces
    RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg tokio_unstable" python3 scripts/dev/test-isolated.py nextest --all-features --lib -- --profile w3h --run-ignored all --stress-count 20
    python3 scripts/ci/w3h-trace-check.py target/w3h/traces --runs 20 --require w3h_s1_control_group_invite_join_over_public_api --require w3h_s1_negative_control_offline_joiner_is_not_admitted --require w3h_1143_positive_control_consented_owner_announce_admits --require w3h_red_1143_promoted_admin_admits_with_owner_offline --require w3h_s4_control_evidence_hello_over_sim_streams --require w3h_s4_control_owner_sync_over_sim_streams --expect w3h_1143_positive_control_consented_owner_announce_admits=GREEN --expect w3h_red_1143_promoted_admin_admits_with_owner_offline=GREEN --require w3h_1578_red_gss_survivor_without_a_roster_kem_key_installs_the_frame_keyless --expect w3h_1578_red_gss_survivor_without_a_roster_kem_key_installs_the_frame_keyless=GREEN

# Full-coverage suite run. nextest is fail-fast by default: the first failure
# cancels everything still queued, so a single flake can hide up to ~800
# unexecuted tests (observed 2503/3300 and 2885/3300 partial runs during
# v0.41.1 post-release verification). Use this whenever a run must prove the
# whole suite rather than everything-up-to-first-failure.
test-full:
    python3 scripts/dev/test-isolated.py nextest --all-features --workspace -- --no-fail-fast

# Run the F1 GSS-rotation ADR gate tests (gate 3 ordering + gate 7a
# producer). The filter `test(/(^|::)f1_/)` selects the five f1_
# tests added to `mod tests` in src/server/routes/named_groups.rs. The
# `(^|::)` form also discovers future top-level integration tests.
# `--no-fail-fast --test-threads=1` is required so the §7a mutation
# receipt's PASS/PASS/FAIL split by test name is unambiguous.
adr-gates-f1:
    python3 scripts/dev/test-isolated.py nextest -p x0x --all-features -- --no-fail-fast --test-threads=1 -E 'test(/(^|::)f1_/)'

# Live counterpart to `adr-gates-f1`: spawns three real x0xd daemons and proves
# the ADMIN REMOVE path rotates the GSS secret cross-daemon. Separate from
# `adr-gates-f1` because the test is `#[ignore]`d (real daemons, ~1 min) and so
# is not selected by that recipe's default run. Validated against a pre-F1
# build (e301371), where R1 and R3 fail — see the file header.
adr-gates-f1-live:
    python3 scripts/dev/test-isolated.py nextest -p x0x --all-features -- --no-fail-fast --test-threads=1 --run-ignored all -E 'test(/(^|::)f1_.*_live/)'

build:
    cargo build --features jemalloc,voice

build-release:
    cargo build --release --features jemalloc,voice

# dhat build, for allocation call sites only: never measure RSS with it.
build-profile-heap:
    cargo build --features profile-heap,voice

# As build-profile-heap, optimized, with the line tables that call sites need.
build-release-profile-heap:
    cargo build --profile release-profiling --features profile-heap,voice

doc:
    cargo doc --workspace --all-features --no-deps

clean:
    cargo clean

quick-check: fmt-check lint test

# ── Deployment authority (ADR 0026, design chapter §3) ────────────────────

# Reconcile .deployment/ against the authoritative instance inventory: fails
# on a competing/second production authority, a flag-less or disagreeing prod
# unit --config (§6 step 2), a missing declared artifact, an orphan unit or
# config, a duplicate root, or deploy-443.sh cloning a non-authoritative
# config. Pure bash — no fleet contact, no Rust. Reached by `just check` and
# by pull-request CI.
deploy-check:
    bash .deployment/scripts/check-authority.sh

# Exercise every disclosed control against temp copies (each must flip red).
deploy-check-selftest:
    bash .deployment/scripts/check-authority.sh --self-test

# Skill token budget (#1173). SKILL.md ≤8000 tokens; each docs/skill page
# ≤4000. One token is 4 UTF-8 bytes, rounded up. The self-test proves an
# over-budget file fails.
check-skill-size:
    python3 scripts/ci/check-skill-size.py

check-skill-size-selftest:
    python3 scripts/ci/check-skill-size.py --self-test

check: check-skill-size fmt-check deploy-check lint build test doc audit deny

# KV append-only REST/e2e suite (#[ignore] — boots real x0xd daemons, so it
# needs a built binary and cannot run hermetically under plain `just test`).
test-kv-e2e:
    python3 scripts/dev/test-isolated.py check
    cargo build --release --bin x0xd
    python3 scripts/dev/test-isolated.py nextest --all-features --test kv_append_only_rest -- -- --ignored

# CRDT-subscription restart-recovery suite (#[ignore] — boots real x0xd
# daemons; covers the issue #238 rehydration-wedge and zombie-subscription
# regressions plus the original restart-amnesia tests).
test-recovery-e2e:
    python3 scripts/dev/test-isolated.py check
    cargo build --bin x0xd
    python3 scripts/dev/test-isolated.py nextest --all-features --test crdt_subscription_persistence -- --run-ignored all

# Issue #277 datagram-lane acceptance (ADR-0042 (c)) — #[ignore]d because it
# binds real UDP sockets on loopback. Two independent halves in one suite:
# the deterministic jitter-counter phase oracles (exact reordered /
# late_dropped / duplicates_dropped deltas on a clean lane) and the
# loss/resilience/SNR/latency/path-custody posture behind a lossy proxy.
# Single-threaded: the phase oracles assert exact counters and must not
# contend for the runner.
#
# This developer entrypoint uses the same Linux isolation/custody wrappers as
# CI. Unsupported hosts fail closed; it does not grant final acceptance credit.
test-voice-datagram-e2e:
    python3 scripts/dev/test-isolated.py voice

# ── Test coverage (line/region) ───────────────────────────────────────────
#
# Uses cargo-llvm-cov + nextest. Install once with:
#   cargo install cargo-llvm-cov --locked
# Each invocation retains a fresh coverage target under its printed
# target/dev-isolation/run-*/ directory. Clean only an explicit completed run.

# Run the full nextest suite under llvm-cov and open an HTML report.
coverage:
    python3 scripts/dev/test-isolated.py coverage --all-features --workspace -- --package '*' --html

# Print a one-shot text summary (fast — useful before pushing).
coverage-summary:
    python3 scripts/dev/test-isolated.py coverage --all-features --workspace -- --package '*' --summary-only

# Retain a private LCOV report and atomically mirror lcov.info for editors.
coverage-lcov:
    python3 scripts/dev/test-isolated.py coverage-lcov

# Run the CI-style floor gate and advisory per-module threshold report.
coverage-check:
    python3 scripts/dev/test-isolated.py coverage-check

# Remove only a completed developer run's coverage target; preserve custody.
coverage-clean RUN:
    python3 scripts/dev/test-isolated.py coverage-clean {{quote(RUN)}}

# ── GUI coverage (API-surface, not line coverage) ─────────────────────────

# Build the coverage tool and run it against crates/x0x-gui/assets/x0x-gui.html.
gui-coverage:
    cargo build --release -p x0x-gui --bin gui-coverage
    ./target/release/gui-coverage

# Same but emit JSON for CI consumption.
gui-coverage-json:
    cargo build --release -p x0x-gui --bin gui-coverage
    ./target/release/gui-coverage --json

# ── Routes inspection ─────────────────────────────────────────────────────

# Print all API routes in human-readable table form.
routes:
    cargo run --release --bin x0x -- routes

# Emit all API routes as JSON (consumed by tooling and CI).
routes-json:
    cargo run --release --bin x0x -- routes --json

# ── Cross-compilation (VPS deploy) ────────────────────────────────────────

# AR and RANLIB: jemalloc's configure otherwise picks Apple's tools on macOS,
# which drop ELF objects and leave an empty libjemalloc.a.
# Cross-build x0xd with jemalloc for Linux x86_64 (glibc).
build-linux:
    AR="cargo-zigbuild zig ar" RANLIB="cargo-zigbuild zig ranlib" cargo zigbuild --release --target x86_64-unknown-linux-gnu --features jemalloc --bin x0xd

# ── Release ───────────────────────────────────────────────────────────────

# Bump the version everywhere the release `version_sync` gate checks
# (Cargo.toml + SKILL.md) in one shot, then verify they agree. Always use
# this instead of hand-editing a version — hand-editing one file and
# forgetting the other is what broke the 0.22.1 and 0.23.0 release tags.
# Usage: just bump-version 0.24.0
bump-version VERSION:
    bash scripts/bump-version.sh {{VERSION}}

release-dryrun:
    bash scripts/release-dryrun.sh

# ── Convergence soak (tests/convergence) ──────────────────────────────────

# Full soak: repeat the 3-node convergence scenario (cold-join, live
# propagation, restart recovery, concurrent claims, signed-store non-owner
# write, malformed/pre-restart fence, named new-port reconnect) with
# per-phase gossip-diagnostics deltas, EXACT-VALUE oracles, and
# binary/source provenance. Requires a release x0xd
# (`cargo build --release --bin x0xd`) or X0XD_TEST_BINARY. Forwards
# X0XD_LEGACY_BINARY to enable the mixed-version gate. This is a
# DEVELOPMENT soak — it is NOT release-authoritative; use
# `just convergence-release` for the gating recipe.
# Usage: just convergence-soak [RUNS]
convergence-soak RUNS="10":
    python3 tests/convergence/convergence_soak.py --runs {{RUNS}}

# Single-run smoke of the convergence harness (same phases, one pass).
convergence-soak-quick:
    python3 tests/convergence/convergence_soak.py --runs 1

# A0 idle-bandwidth baseline harness (full 20-node run, 10 min warm-up + 30 min window).
a0-baseline OUT="target/a0-baseline.json":
    python3 scripts/bandwidth_baseline_harness.py --out {{quote(OUT)}}

# A0 idle-bandwidth baseline smoke run (4 nodes, ~45 s, CI-safe).
a0-baseline-smoke OUT="target/a0-baseline-smoke.json":
    python3 scripts/bandwidth_baseline_harness.py --smoke --out {{quote(OUT)}}

# 40-round real-daemon soak test for bundled multi-harness comms, PoP refresh,
# peer vetoes, TreeKEM secure/send, and rider security gates.
harness-soak:
    NO_PROXY=127.0.0.1,localhost cargo test --all-features --test harness_native_soak -- --ignored --nocapture

# Signed rejoin mixed-version matrix (#2986): 24 three-daemon runs against a
# released x0xd (v0.73.0 by default) on 127.0.0.1. Linux only.
# Usage: just test-mixed-version-rejoin [WORK_DIR] [OLD_BIN_DIR]
test-mixed-version-rejoin WORK_DIR="" OLD_BIN_DIR="":
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --release --bin x0xd
    work="{{WORK_DIR}}"
    if [ -z "$work" ]; then
        work=$(mktemp -d -t x0x-mixed-rejoin.XXXXXX)
        rmdir "$work"
    fi
    if [ -n "{{OLD_BIN_DIR}}" ]; then
        exec bash tests/mixed_version/run.sh target/release "$work" "{{OLD_BIN_DIR}}"
    else
        exec bash tests/mixed_version/run.sh target/release "$work"
    fi

# Authoritative RELEASE convergence recipe. Self-contained: builds the daemon
# AND the in-repo hostile gossip injector (x0xd-forge-injector) so the
# forged-first-seen admission gate runs for real — no undocumented external
# binary required. Requires --expect-fixed (every known-gap becomes a hard
# gate), an AUTHENTICATED v0.30.1 legacy binary (X0XD_LEGACY_BINARY — the only
# artifact that cannot be built from this tree; the harness verifies
# --version == 0.30.1), and 10/10 clean runs. The harness refuses a binary
# older than the reviewed sources. Under --expect-fixed an UNSUPPORTED or
# unproven phase is a FAILURE, and provenance refusal fails fast. UNSUPPORTED
# is failure: this recipe gates a release. convergence-soak-quick stays
# available as a one-run smoke.
convergence-release:
    @test -n "${X0XD_LEGACY_BINARY:-}" || { echo "X0XD_LEGACY_BINARY must point at an authenticated v0.30.1 x0xd"; exit 2; }
    cargo build --release --features forge-injector --bin x0xd --bin x0xd-forge-injector
    python3 tests/convergence/convergence_soak.py --runs 10 --expect-fixed

# ADR-014 modern-only RELEASE convergence recipe (additive; stock
# `convergence-release` unchanged). Fail-closed if X0XD_LEGACY_BINARY is set
# (stock-in-modern-predicate refused). Builds x0xd + x0xd-forge-injector, then
# runs soak --runs 10 --expect-fixed --modern-only (mixed-version labeled
# not_in_modern_predicate; never PASS). modern_policy_admission fails closed
# until #546 diagnostics prove outer_signature_policy=reject_v1 and legacy
# grants disabled on the freeze tip (incomplete_policy/fail both block).
# Do not fake 10/10 here.
convergence-release-modern:
    @if [ -n "${X0XD_LEGACY_BINARY:-}" ]; then echo "REFUSING convergence-release-modern: X0XD_LEGACY_BINARY must be unset (ADR-014 fail-closed)"; exit 2; fi
    cargo build --release --features forge-injector --bin x0xd --bin x0xd-forge-injector
    python3 tests/convergence/convergence_soak.py --runs 10 --expect-fixed --modern-only

# Check dependencies against the RustSec advisory database (supply-chain guard)
audit:
    cargo audit

# Block banned/typosquat crates and unknown sources (supply-chain guard)
deny:
    cargo deny check bans sources

# W3-H S3: the #1143 red baseline with creator and admin identities permuted
# (5 reruns per order; see the `w3h-permuted-*` nextest profiles). Each order
# is gated on its own receipts. Update the --expect list with the base gate's
# when the #1143 cases change (ADR 0108 S2).
test-w3h-permuted: w3h-shim
    rm -rf target/w3h/traces-creator-low target/w3h/traces-admin-low
    RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg tokio_unstable" python3 scripts/dev/test-isolated.py nextest --all-features --lib -- --profile w3h-permuted-creator-low --stress-count 5
    RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg tokio_unstable" python3 scripts/dev/test-isolated.py nextest --all-features --lib -- --profile w3h-permuted-admin-low --stress-count 5
    python3 scripts/ci/w3h-trace-check.py target/w3h/traces-creator-low --runs 5 --require w3h_1143_red_baseline_reproduces_owner_cert_member_pending --expect w3h_1143_red_baseline_reproduces_owner_cert_member_pending=RED
    python3 scripts/ci/w3h-trace-check.py target/w3h/traces-admin-low --runs 5 --require w3h_1143_red_baseline_reproduces_owner_cert_member_pending --expect w3h_1143_red_baseline_reproduces_owner_cert_member_pending=RED

# ── Hostile-peer resilience soak (tests/hostile) ──────────────────────────
# Private, isolated local x0x network + fault-injecting peers; see
# tests/hostile/README.md and RUNBOOK-24h.md. Needs a release x0xd and the
# wire peer built first:
#   cargo build --release --features jemalloc --bin x0xd
#   cargo build --release --manifest-path tests/hostile/x0x-hostile-peer/Cargo.toml
# Usage: just hostile-soak 30m dev
hostile-soak DURATION="15m" PROFILE="dev":
    cd tests/hostile && python3 -m hsoak \
        --x0xd ../../target/release/x0xd \
        --hostile-peer x0x-hostile-peer/target/release/x0x-hostile-peer \
        --wire-hostile 2 \
        --out /var/tmp/x0x-hsoak/$(date +%Y%m%dT%H%M%S) \
        --duration {{DURATION}} --profile {{PROFILE}} --isolation netns
