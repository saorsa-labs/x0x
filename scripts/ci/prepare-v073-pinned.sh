#!/usr/bin/env bash
# Install the published v0.73.0 x0xd before the loopback-only test namespace,
# for tests/group_roster_delivery_released.rs (#2872).
# Commit 6cbbbfa15ff7ef095afc6df15629bac40cfaca4d is the v0.73.0 release. The
# tarball and binary checksums are pinned to the release assets.
#
# Set X0XD_V073_BIN to use another binary; this script then does nothing.
set -euo pipefail

if [[ -n "${X0XD_V073_BIN:-}" ]]; then
  exit 0
fi

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    asset=x0x-linux-x64-gnu
    tarball_sha256=f3ef807e70302213d06084f3c2856b9ff01e904707ac8208568de80d6a0423e5
    binary_sha256=fabdcb5e858dbe2341e339010dcf9b750140a6acb6dc68d4750ef58fd5313b34
    ;;
  Linux-aarch64)
    asset=x0x-linux-arm64-gnu
    tarball_sha256=f0760435b19dff15c193a0c676c2e0ac5d5c9710482def5d1720da9a41bac51a
    binary_sha256=4f2bcd9c2c6381ecb2566cdf0d1d83feded58511848d67eec846ae0295b35a6b
    ;;
  *)
    echo "no pinned v0.73.0 x0xd for $(uname -s) $(uname -m)" >&2
    exit 1
    ;;
esac

root=$(git rev-parse --show-toplevel)
bin="$root/target/v073-pinned/x0xd"
if [[ -f "$bin" ]] && echo "$binary_sha256  $bin" | sha256sum -c --status -; then
  exit 0
fi

workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
curl -fsSL --retry 3 -o "$workdir/$asset.tar.gz" \
  "https://github.com/saorsa-labs/x0x/releases/download/v0.73.0/$asset.tar.gz"
echo "$tarball_sha256  $workdir/$asset.tar.gz" | sha256sum -c -
tar -xzf "$workdir/$asset.tar.gz" -C "$workdir"
echo "$binary_sha256  $workdir/$asset/x0xd" | sha256sum -c -
mkdir -p "$(dirname "$bin")"
install -m 755 "$workdir/$asset/x0xd" "$bin"
[[ "$("$bin" --version)" == "x0xd 0.73.0" ]]
