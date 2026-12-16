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
4. Verifies the detached ML-DSA-65 signature on `weights.manifest.json`, validates its schema/semver/paths/non-empty `files`/SHA-256 hex format, verifies `artifact_sha256` binds the manifest to the signed archive (for external manifests), enforces an anti-rollback semver floor against `plugins.lock`, pins `model` to `manifest.model_id`, and validates any `--adapter` relative path against the manifest.
5. Streams SHA-256 + exact byte size verification for every weight file (rejecting missing files, bit-flips, and symlink escapes); when `--weights-dir` is supplied, stages verified weights into `~/.x0x/plugins/fae` and re-verifies in place.
6. Atomically moves the verified bundle into `~/.x0x/plugins/fae`, creates an isolated `uv` Python environment under `~/.x0x/plugins/fae/.venv` (unless `--skip-venv`), writes `~/.x0x/plugins/fae.toml`, and records `verified_signature`, `plugin_version`, `manifest_sha256`, and `artifact_sha256` in `~/.x0x/plugins/plugins.lock`. On reinstall, existing user settings in `fae.toml` are preserved, including a verified `adapter_path` when `--adapter` is omitted. A relative `adapter_path` in `fae.toml` is read relative to the plugin `install_dir`. Remove `adapter_path` from `fae.toml` to clear it.

Local or custom signed bundles can be installed with:

```bash
x0x plugin install fae \
  --artifact /path/to/x0x-fae.tar.gz \
  --artifact-sig /path/to/x0x-fae.tar.gz.sig \
  --weights-manifest /path/to/weights.manifest.json \
  --weights-manifest-sig /path/to/weights.manifest.json.sig \
  --weights-dir /path/to/weights
```

Unsigned or tampered artifacts, unsigned or tampered weight manifests, downgrades below the installed `plugin_version` (including across `x0x plugin remove`), unverified `--model`/`--adapter` overrides, plaintext `http://` URLs, and non-HTTPS redirects are unconditionally rejected. No `--skip-verify` or runtime public-key override flag exists.

### Verification Scope Boundary

- **Verified by ML-DSA-65 + SHA-256 at install time:** the `x0x-Fae` plugin archive, `weights.manifest.json`, and every weight/adapter file declared in `weights.manifest.json` (either bundled in the archive or staged from `--weights-dir` into `~/.x0x/plugins/fae`).
- **Base model & Python dependencies:** when `manifest.model_id` references a remote Hugging Face repository (e.g. `Qwen/Qwen3-Omni-30B-A3B-Instruct`), `weights.manifest.json` may include a signed 40-character `model_revision` commit SHA (written into `fae.toml`) to pin the remote snapshot, while tensor-level SHA-256 verification of the base model itself applies only when the base model shards are declared in `weights.manifest.json` and staged locally. Python runtime dependencies inside the virtual environment are resolved from PyPI at install time (`uv pip install -e .`, or `pip install -e .` when `uv` is unavailable) and are not hash-verified by `x0x`.

## Voice Control Commands

```bash
x0x voice start      # or: x0x fae start
x0x voice status     # or: x0x fae status
x0x voice stop       # or: x0x fae stop
```

## Daemon Configuration (`config.toml`)

`x0xd` validates `[plugins.fae]` (alias `[plugins.personal_helper]`) in `config.toml` as a reserved schema section for daemon-side plugin settings; runtime voice sidecar options are read from `~/.x0x/plugins/fae.toml`.

```toml
[plugins.fae] # alias: [plugins.personal_helper]
enabled = true
trigger_mode = "push_to_talk" # push_to_talk | wake_word | always_listening
wake_word = "hey fae"
speaker = "Chelsie"           # Chelsie | Ethan | Aiden
```
