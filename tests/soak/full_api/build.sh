#!/usr/bin/env bash
# Build x0xd and x0x for one soak arm. usage: build.sh [jemalloc|glibc]
# jemalloc uses the features of the Linux release (.github/workflows/release.yml); glibc is the A/B
# control. Each arm has its own target directory, so one build cannot replace the other's binary.
set -euo pipefail
arm="${1:-jemalloc}"
case $arm in
  jemalloc) features=jemalloc,voice ;;
  glibc) features=voice ;;
  *) echo "unknown arm: $arm (jemalloc or glibc)" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/../../.."
CARGO_TARGET_DIR="$PWD/target/soak-$arm" cargo build --release --locked --features "$features" --bin x0xd --bin x0x
echo "bin: $PWD/target/soak-$arm/release"
