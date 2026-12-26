# Release-train harness (studio1)

Mirror of the studio1 `~/x0x-ci` harness that the release trains use. The
process is in [`docs/release-train.md`](../../docs/release-train.md).

- `ci-local.sh [--start-vm] <ref|PR|sha>`: the five required checks, and
  Clippy again under `--cfg tokio_unstable`. Format, both Clippy passes,
  Documentation and the linux-x64-gnu zigbuild run natively on studio1;
  the full Test Suite runs in the Lima VM. It exits 2 if the VM is not running
  and `--start-vm` is not given.
- `train.sh <N> <approved-file> [--start-vm]`: merges each approved exact
  head (`<pr> <sha>` per line) onto `origin/main` with `--no-ff`, repins the ADR
  index, then runs `ci-local.sh` on the train head.
- `repin.py`: recomputes the sha256 pins in `docs/adr/consolidated/index.json`.
- `patch-aarch64-prepare.py`: aarch64 patches applied inside the VM after sync.
- `x0x-ci.yaml`: the Lima config for `x0x-ci3` (vz, aarch64 Ubuntu 24.04). The
  amd64 apt source lines were added when mirroring; recreating the VM from this
  file has not been tested yet.

`X0X_CI_HOME` (default `~/x0x-ci`) and `X0X_CI_VM` (default `x0x-ci3`) set the
paths. Never run these on the shared Grok box.
