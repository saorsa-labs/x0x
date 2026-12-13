# x0x-Fae Voice Companion ("the Fae")

> *Solo on one node, it is **your Fae** — a nimble local voice assistant bound to `x0xd`.*
> *Linked across the `x0x` gossip network, helpers cooperate as **the Fae** circle.*

`x0x-Fae` runs strictly out of process as a companion Python sidecar (`saorsa-labs/x0x-Fae`) so core `x0x` and `x0xd` binaries remain zero-bloat with no embedded ML or Python runtimes.

## Installing (ML-DSA-65 Signed Bundles & Weight Manifests)

```bash
x0x plugin install fae
```

Aliases `x0x-fae` and `personal-helper` are also accepted. Installation is fail-closed and uses the same embedded ML-DSA-65 release root key (`RELEASE_SIGNING_KEY`, context `x0x-release-v1`) as `x0x` self-updates:

1. Downloads or stages the `.tar.gz` release archive and detached `.sig` into a private staging directory under `~/.x0x/plugins/`.
2. Verifies the archive ML-DSA-65 signature **before** unpacking any file.
3. Extracts the verified archive safely (rejecting path traversal, symlinks, hardlinks, and special files).
4. Verifies the detached ML-DSA-65 signature on `weights.manifest.json`, validates its schema/paths/SHA-256 hex format, and streams SHA-256 + exact byte size for every weight file (rejecting missing files, bit-flips, and symlink escapes).
5. Atomically moves the verified bundle into `~/.x0x/plugins/fae`, creates an isolated `uv` Python environment under `~/.x0x/plugins/fae/.venv` (unless `--skip-venv`), writes `~/.x0x/plugins/fae.toml`, and records `verified_signature`, `manifest_sha256`, and `artifact_sha256` in `~/.x0x/plugins/plugins.lock`.

Local or custom signed bundles can be installed with:

```bash
x0x plugin install fae \
  --artifact /path/to/x0x-fae.tar.gz \
  --artifact-sig /path/to/x0x-fae.tar.gz.sig \
  --weights-manifest /path/to/weights.manifest.json \
  --weights-manifest-sig /path/to/weights.manifest.json.sig \
  --weights-dir /path/to/weights
```

Unsigned or tampered artifacts, unsigned or tampered weight manifests, and plaintext `http://` URLs are unconditionally rejected. No `--skip-verify` or runtime public-key override flag exists.

## Voice Control Commands

```bash
x0x voice start      # or: x0x fae start
x0x voice status     # or: x0x fae status
x0x voice stop       # or: x0x fae stop
```

## Daemon Configuration (`config.toml`)

```toml
[plugins.fae] # alias: [plugins.personal_helper]
enabled = true
trigger_mode = "push_to_talk" # push_to_talk | wake_word | always_listening
wake_word = "hey fae"
speaker = "Chelsie"           # Chelsie | Ethan | Aiden
```
