#!/usr/bin/env bash
# ci-local.sh — run the five required CI checks for saorsa-labs/x0x, and the
# tokio_unstable Clippy pass that hosted CI runs only nightly, on studio1
# (see docs/release-train.md). The Lima VM is never started unless --start-vm
# is given: studio1 also hosts the local models, and starting x0x-ci3 needs the
# memory check in docs/release-train.md first.
# Usage: ci-local.sh [--start-vm] <git-ref-or-PR-number>
# Environment: X0X_CI_HOME (default ~/x0x-ci), X0X_CI_VM (default x0x-ci3).
# Examples:
#   ci-local.sh main
#   ci-local.sh 1234      (PR number; tested as merge with origin/main like GitHub CI)
#   ci-local.sh abc1234   (commit SHA)
#
# Checks:
#   1. Format Check        (cargo fmt --all -- --check)                  native macOS
#   2. Clippy Lint         (cargo clippy --all-targets --all-features)    native macOS
#   2b. Clippy Lint under --cfg tokio_unstable                         native macOS
#   3. Documentation       (RUSTDOCFLAGS="-D warnings" cargo doc)         native macOS
#   4. Build linux-x64-gnu (cargo zigbuild --release --locked ...)        native macOS
#   5. Test Suite          (nextest-isolated.sh inside the Lima VM)       Lima aarch64 Linux
#
# Logs: ~/x0x-ci/runs/<ref>-<sha>-<timestamp>/
set -euo pipefail

START_VM=false
if [[ "${1:-}" == "--start-vm" ]]; then START_VM=true; shift; fi
: "${1:?Usage: ci-local.sh [--start-vm] <git-ref-or-PR-number>}"
X0X_CI_HOME="${X0X_CI_HOME:-$HOME/x0x-ci}"
mkdir -p "$X0X_CI_HOME"
# One CI run at a time on this host.
LOCKDIR="$X0X_CI_HOME/.run.lock.d"; until mkdir "$LOCKDIR" 2>/dev/null; do sleep 20; done
trap 'rmdir "$LOCKDIR" 2>/dev/null || true' EXIT
trap 'exit 130' INT TERM

# Raise fd limit for linking many .rlib files (macOS soft default is 256)
ulimit -n 65536 2>/dev/null || true

REPO_DIR="$X0X_CI_HOME/x0x"
RUNS_BASE="$X0X_CI_HOME/runs"
VM_NAME="${X0X_CI_VM:-x0x-ci3}"
ARG="${1:?Usage: ci-local.sh [--start-vm] <git-ref-or-PR-number>}"

# ── Colour helpers ────────────────────────────────────────────────────────────
green() { printf '\033[32m%s\033[0m\n' "$*"; }
red()   { printf '\033[31m%s\033[0m\n' "$*"; }

# ── Summary tracking ─────────────────────────────────────────────────────────
RESULTS=()
record() { RESULTS+=("$(printf '%-40s %s (%ds)' "$1" "$2" "$3")"); }

# ── Ensure Lima VM is running ─────────────────────────────────────────────────
VM_STATUS=$(limactl list --format json 2>/dev/null | python3 -c "
import sys, json
for line in sys.stdin:
    try:
        d = json.loads(line)
        if d.get('name') == '${VM_NAME}':
            print(d.get('status', 'unknown'))
    except: pass
" 2>/dev/null || echo 'missing')

if [[ "$VM_STATUS" == 'missing' || "$VM_STATUS" == '' ]]; then
  echo "ERROR: Lima VM '${VM_NAME}' not found. Create it from scripts/train/x0x-ci.yaml: limactl create --name=${VM_NAME} scripts/train/x0x-ci.yaml" >&2
  exit 1
fi

if [[ "$VM_STATUS" != 'Running' ]]; then
  if [[ "$START_VM" != true ]]; then
    echo "ERROR: Lima VM '${VM_NAME}' is ${VM_STATUS}. Check studio1 memory (docs/release-train.md) and rerun with --start-vm." >&2
    exit 2
  fi
  # Models outrank the VM: start only with >= 200 GiB free (the VM's VZ RSS
  # has reached ~190 GiB). Free = free + inactive + speculative pages.
  FREE_GIB=$(vm_stat | python3 -c "
import re, sys
t = sys.stdin.read()
size = int(re.search(r'page size of (\d+)', t).group(1))
pages = sum(int(re.search(r'Pages ' + k + r':\s+(\d+)', t).group(1)) for k in ('free', 'inactive', 'speculative'))
print(pages * size // 2**30)
")
  if (( FREE_GIB < ${X0X_CI_MIN_FREE_GIB:-200} )); then
    echo "ERROR: only ${FREE_GIB} GiB free on this host; need ${X0X_CI_MIN_FREE_GIB:-200}. Unloading the local models is David's call (docs/release-train.md)." >&2
    exit 3
  fi
  echo "→ Starting Lima VM '${VM_NAME}'..."
  limactl start "$VM_NAME" 2>&1
fi

# ── Fetch and prepare working tree ───────────────────────────────────────────
cd "$REPO_DIR"

IS_PR=false
if [[ "$ARG" =~ ^[0-9]+$ ]]; then
  IS_PR=true
  PR="$ARG"
  echo "→ Fetching PR #${PR} and merging with origin/main (like GitHub CI)..."
  git fetch origin "refs/pull/${PR}/head:refs/ci/pr/${PR}" --no-tags 2>&1
  git fetch origin main --no-tags 2>&1
  git checkout -B ci-test-ref "refs/ci/pr/${PR}" 2>&1
  git merge --no-ff origin/main -m "CI: merge PR #${PR} with main" 2>&1
else
  echo "→ Fetching ref: ${ARG}..."
  git fetch origin --no-tags 2>&1 || true
  git checkout "${ARG}" 2>&1
  git pull --ff-only 2>&1 || true
fi

HEAD=$(git rev-parse --short HEAD)
RUN_DIR="${RUNS_BASE}/${ARG}-${HEAD}-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN_DIR"
echo "→ HEAD: $HEAD"
echo "→ Logs: $RUN_DIR"
echo ""

# ── Helper: run a check and record result ────────────────────────────────────
run_check() {
  local name="$1" label="${1// /_}"
  shift
  local start=$SECONDS
  printf '[%s] running...\n' "$name"
  if "$@" >"${RUN_DIR}/${label}.log" 2>&1; then
    local elapsed=$((SECONDS - start))
    record "$name" "PASS" "$elapsed"
    green "  PASS: $name (${elapsed}s)"
    return 0
  else
    local elapsed=$((SECONDS - start))
    record "$name" "FAIL" "$elapsed"
    red   "  FAIL: $name (${elapsed}s)  — tail ${RUN_DIR}/${label}.log"
    tail -5 "${RUN_DIR}/${label}.log" 2>/dev/null | sed 's/^/    /'
    return 1
  fi
}

# ── Check 1: Format ───────────────────────────────────────────────────────────
# rust-toolchain.toml pins 1.95.0; cargo auto-selects it.
run_check "Format Check" cargo fmt --all -- --check || true

# ── Check 2: Clippy ───────────────────────────────────────────────────────────
# Force a real re-check (17 Nov 2026): a 1-2 s clippy step was seen on a changed tree.
touch "$REPO_DIR/src/lib.rs"
run_check "Clippy Lint" cargo clippy --all-targets --all-features -- -D warnings || true

# ── Check 2b: Clippy under tokio_unstable ────────────────────────────────────
# The W3-H idle-step code is behind this cfg. ci.yml does not lint it; only
# ci-full.yml does, nightly, so this is the pass that gates a merge.
run_check "Clippy Lint tokio_unstable" \
  env RUSTFLAGS="--cfg tokio_unstable" \
  cargo clippy --workspace --all-targets --all-features -- -D warnings || true

# ── Check 3: Documentation ───────────────────────────────────────────────────
run_check "Documentation" \
  env RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps || true

# ── Check 4: Build linux-x64-gnu ─────────────────────────────────────────────
run_check "Build linux-x64-gnu" \
  cargo zigbuild --release --locked --target x86_64-unknown-linux-gnu --bin x0xd || true

# ── Check 5: Test Suite (inside Lima VM via isolated runner) ─────────────────
echo ""
echo "[Test Suite] syncing repo to Lima VM '${VM_NAME}'..."
TS_START=$SECONDS
TS_LOG="${RUN_DIR}/Test_Suite.log"

# Sync working tree + .git to VM (nextest-reuse.py needs git rev-parse)
# COPYFILE_DISABLE=1 tells macOS bsdtar not to create AppleDouble ._* entries
# in the archive from HFS+ xattrs (._pack-*.idx would otherwise corrupt git pack dir).
COPYFILE_DISABLE=1 tar -C "$REPO_DIR" --exclude='./target' -czf - . | \
  limactl shell "$VM_NAME" bash -c '
    set -euo pipefail
    rm -rf ~/x0x-build
    mkdir -p ~/x0x-build
    tar xzf - -C ~/x0x-build
  '

# Patch ci scripts for aarch64:
#   prepare-v047-pinned.sh, prepare-released-h-s3-home.sh: skip x86_64-binary
#     exec (QEMU 8.2.2 on Ubuntu 24.04 aarch64 SIGSEGVs on PIE x86_64 binaries)
#   nextest-reuse.py: delete AppleDouble ._* files from .git/objects/pack/
#     before git rev-parse; cargo build scripts create them during compilation.
limactl shell "$VM_NAME" bash -c 'python3 ~/x0x-build/scripts/train/patch-aarch64-prepare.py' || true

echo "[Test Suite] running nextest-isolated.sh in VM..."
# Full workspace suite; two binaries that exec x86_64-only code are excluded
# (QEMU on the aarch64 VM cannot run them).
if limactl shell "$VM_NAME" bash -c '
    set -euo pipefail
    export PATH="$HOME/.cargo/bin:$PATH"
    export RUNNER_TEMP=/var/tmp
    export CARGO_TERM_COLOR=always
    export RUST_BACKTRACE=1
    cd ~/x0x-build
    bash scripts/ci/nextest-isolated.sh \
      --all-features --workspace \
      -- --no-fail-fast \
      -E '"'"'!binary(x0x_0041_synthetic_kill_restart) and !binary(file_v047_interop)'"'"'
  ' >"$TS_LOG" 2>&1; then
  TS_ELAPSED=$((SECONDS - TS_START))
  record "Test Suite" "PASS" "$TS_ELAPSED"
  green "  PASS: Test Suite (${TS_ELAPSED}s)"
else
  TS_ELAPSED=$((SECONDS - TS_START))
  # Any non-zero nextest exit is a FAIL (16 Nov 2026): a run with tests
  # "not run" is not a pass, whatever the failed count says.
  record "Test Suite" "FAIL" "$TS_ELAPSED"
  red "  FAIL: Test Suite (${TS_ELAPSED}s)  — tail $TS_LOG"
  tail -10 "$TS_LOG" 2>/dev/null | sed "s/^/    /"
fi

# ── Final summary ─────────────────────────────────────────────────────────────
echo ""
echo "════════════════════════════════════════════════════════════"
printf '  ref=%-20s  HEAD=%s\n' "$ARG" "$HEAD"
echo "════════════════════════════════════════════════════════════"
for line in "${RESULTS[@]}"; do
  if [[ "$line" == *" PASS "* ]]; then
    green "  $line"
  else
    red   "  $line"
  fi
done
echo "════════════════════════════════════════════════════════════"
echo ""

# ── Sharding note (if Test Suite took >60 min) ───────────────────────────────
if [[ "${TS_ELAPSED:-0}" -gt 3600 ]]; then
  echo "NOTE: Test Suite exceeded 60 min."
  echo "  CI nextest profile is 'default' with no explicit sharding."
  echo "  To shard: add --test-threads=N (CI uses all cores)"
  echo "  or split with nextest -E 'test(prefix_)' per shard."
fi

# Exit non-zero if any check failed
for r in "${RESULTS[@]}"; do
  if [[ "$r" == *" FAIL "* ]]; then
    exit 1
  fi
done
