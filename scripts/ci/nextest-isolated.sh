#!/usr/bin/env bash
# Usage: build flags ... -- nextest runtime flags ... (the separator is required).
set -euo pipefail
build=()
metadata=(--format-version 1)
metadata_locked=false
if git ls-files --error-unmatch Cargo.lock >/dev/null 2>&1; then
  metadata+=(--locked)
  metadata_locked=true
fi
while [[ $# -gt 0 && $1 != -- ]]; do
  case "$1" in
    --locked)
      if [[ $metadata_locked == false ]]; then
        metadata+=("$1")
        metadata_locked=true
      fi
      shift
      continue ;;
    --all-features|--no-default-features|--offline|--frozen) metadata+=("$1") ;;
    --features|-F|--manifest-path|--config)
      [[ $# -gt 1 && $2 != -- ]] || { echo 'missing build option value' >&2; exit 2; }
      metadata+=("$1" "$2"); build+=("$1" "$2"); shift 2; continue ;;
  esac
  build+=("$1"); shift
done
[[ $# -gt 0 ]] || { echo 'missing build/runtime separator' >&2; exit 2; }
shift
scratch=$(mktemp -d "${RUNNER_TEMP:?}/x0x-metadata-XXXXXX")
# Resolve once. Both binary preparation and reuse consume this exact graph.
cargo metadata "${metadata[@]}" > "$scratch/cargo.json"
sha256sum Cargo.lock > "$scratch/lock.sha256"
# CI: shrink debuginfo so rustc of x0x-test-harness is not SIGTERM'd (#1789).
if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
  export CARGO_PROFILE_DEV_DEBUG=line-tables-only
  export CARGO_PROFILE_TEST_DEBUG=line-tables-only
fi
# binaries-only builds without executing discovery; no archive/extraction copy.
cargo nextest list "${build[@]}" --locked --cargo-metadata "$scratch/cargo.json" \
  --list-type binaries-only --message-format json > "$scratch/binaries.json"
sha256sum --check "$scratch/lock.sha256"
python3 scripts/ci/nextest-reuse.py record "$scratch"
# Build once, run elsewhere: scripts/ci/nextest-shards.py packs this scratch.
if [[ -n "${X0X_PREPARED_SCRATCH_FILE:-}" ]]; then
  [[ $# -eq 0 ]] || { echo 'prepare-only accepts no runtime options' >&2; exit 2; }
  printf '%s\n' "$scratch" > "$X0X_PREPARED_SCRATCH_FILE"
  exit 0
fi
# file_v047_interop speaks to the published v0.47.0 daemon. Fetch it here,
# while this process still has a network. The test namespace is loopback-only
# and a shallow checkout does not contain that commit.
case $(<"$scratch/binaries.json") in
  *file_v047_interop*) bash scripts/ci/prepare-v047-pinned.sh ;;
esac
# h_s3_home_released (ADR 0109 H-S3-home, #1571) runs the published
# v0.45.0 and v0.46.1 daemons. Fetch them here for the same reason.
case $(<"$scratch/binaries.json") in
  *h_s3_home_released*) bash scripts/ci/prepare-released-h-s3-home.sh ;;
esac
# group_roster_delivery_released (#2872) runs the published v0.73.0 daemon.
case $(<"$scratch/binaries.json") in
  *group_roster_delivery_released*) bash scripts/ci/prepare-v073-pinned.sh ;;
esac
X0X_CUSTODY_SCRATCH="$scratch" python3 scripts/ci/isolated-runtime.py python3 scripts/ci/nextest-reuse.py run "$scratch" "$@"
