# Local installer testing before a release tag

Use `X0X_INSTALL_TEST_BASE_URL` to test [`scripts/install.sh`](../scripts/install.sh) against locally served release files before you push a release tag. Do not use these overrides for production installs.

When `X0X_INSTALL_TEST_BASE_URL` is unset, `scripts/install.sh` ignores `X0X_INSTALL_TEST_ALLOW_PRERELEASE` and runs unchanged against GitHub.

## Test-only environment variables

| Variable | Effect | Default |
|---|---|---|
| `X0X_INSTALL_TEST_BASE_URL` | Fetches release assets (and `latest.json` when unstamped) from a loopback URL instead of GitHub, and prints a warning to `stderr`. | Unset (off) |
| `X0X_INSTALL_TEST_ALLOW_PRERELEASE` | Set to `1` to allow `-rc` tags (`vX.Y.Z-rc.N`) and non-stable manifest channels (`prerelease`, `rc`, `beta`, `alpha`). Ignored unless `X0X_INSTALL_TEST_BASE_URL` is also set. | Unset (off) |

All integrity checks stay active when either variable is set:

- Archive SHA-256 against `<archive>.sha256`
- Manifest `version` matching the resolved tag (with the leading `v` stripped)
- Manifest `archive_sha256` matching the downloaded archive for the target triple
- ML-DSA-65 verification via `--verify-release-manifest`
- GPG verification against `CEB3506E7DCB8A2DD2D679E8EDDA4827D89C0F29` when `gpg` is on `PATH`
- Apple Developer ID `codesign` verification against team `2CXD4KLQZG` on macOS

If any required file is missing or fails verification, the installer stops and installs nothing. On a fresh Linux host without `gpg` (and no already-installed `x0x` from v0.46.5+), the ML-DSA-65 check runs the downloaded binary against its own manifest and is therefore self-attesting rather than an independent trust anchor.

## Why loopback-only and why a separate prerelease override

`X0X_INSTALL_TEST_BASE_URL` allows only `http://` or `https://` URLs on `127.0.0.1`, `localhost`, or `[::1]` (with optional port and path, and no `..` segments or query strings). Remote URLs and `file://` URLs are rejected before any download:

1. **No remote self-attestation:** On a fresh Linux host without `gpg`, `scripts/install.sh` verifies the manifest using the downloaded `x0x` binary. Allowing an arbitrary remote URL would let a remote server supply both a binary and a self-signed manifest.
2. **No remote plaintext HTTP:** Loopback HTTP avoids sending installer fetches over an unencrypted network.
3. **Both `curl` and `wget` work:** `wget` does not support `file://` URLs, whereas both `curl` and `wget` work over local `http://127.0.0.1`.

To test from a separate fresh VM or machine, serve on `127.0.0.1` on the build host and forward the port with `ssh -L 8000:127.0.0.1:8000 <build-host>`.

`X0X_INSTALL_TEST_ALLOW_PRERELEASE=1` is a separate variable so production tag validation (`^vX.Y.Z$`) and `channel=stable` enforcement stay unchanged by default. It is honoured only when `X0X_INSTALL_TEST_BASE_URL` is set, so it can never relax tag or channel checks on a GitHub install.

## Stage local rc.2 artefacts

Set `DIST` and `TAG` for the platform you are testing (for example Linux x64 glibc):

```bash
DIST="$(pwd)/dist-rc2"
TAG="v0.64.0-rc.2"        # or v0.64.0 if testing a plain-version rc build
VERSION="${TAG#v}"
PLATFORM="linux-x64-gnu"
TARGET="x86_64-unknown-linux-gnu"
mkdir -p "$DIST"
```

### 1. Build binaries and choose signing trust

`scripts/install.sh` checks trust anchors according to the host environment:

- **Existing `~/.local/bin/x0x`:** If present, the installed `x0x` (production key) verifies `release-manifest.json`. A self-signed test manifest is rejected unless you run on a fresh machine or with a fresh `HOME`.
- **Linux with `gpg` on `PATH`:** Requires `<archive>.asc` and `SAORSA_PUBLIC_KEY.asc` matching `CEB3506E7DCB8A2DD2D679E8EDDA4827D89C0F29`.
- **macOS (`Darwin`):** Requires binaries signed with an Apple Developer ID certificate for team `2CXD4KLQZG`.

For real release-signed artefacts (downloaded from a draft or pre-publish workflow run), copy the archive, `.sha256`, `.sig`, `.asc`, `SAORSA_PUBLIC_KEY.asc`, `release-manifest.json`, and `release-manifest.json.sig` directly into `$DIST`.

For a self-signed local Linux rehearsal on a fresh host without `gpg` (or an isolated container without `gpg`):

```bash
# Build x0x-keygen with the production workspace lock
cargo build --locked --release --bin x0x-keygen

# Generate a throwaway ML-DSA-65 rehearsal keypair (writes .secret and .pub)
./target/release/x0x-keygen generate --output "$DIST/rc2-test.secret"

# Build debug binaries embedding that public key via upgrade-test-signing
# (upgrade-test-signing requires a debug build, never --release)
X0X_UPGRADE_TEST_PUBLIC_KEY="$DIST/rc2-test.pub" \
  cargo build --locked --features upgrade-test-signing --bin x0xd --bin x0x
```

### 2. Package the archive and SHA-256

```bash
STAGE="$DIST/stage/x0x-${PLATFORM}"
mkdir -p "$STAGE"
cp target/debug/x0xd target/debug/x0x "$STAGE/"
COPYFILE_DISABLE=1 tar -C "$DIST/stage" -czf "$DIST/x0x-${PLATFORM}.tar.gz" "x0x-${PLATFORM}"

# Linux: sha256sum; macOS: shasum -a 256
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$DIST" && sha256sum "x0x-${PLATFORM}.tar.gz" > "x0x-${PLATFORM}.tar.gz.sha256")
else
  (cd "$DIST" && shasum -a 256 "x0x-${PLATFORM}.tar.gz" > "x0x-${PLATFORM}.tar.gz.sha256")
fi
```

### 3. Sign the archive and generate `release-manifest.json`

Sign the archive with `x0x-keygen`:

```bash
./target/release/x0x-keygen sign \
  --key "$DIST/rc2-test.secret" \
  --input "$DIST/x0x-${PLATFORM}.tar.gz" \
  --output "$DIST/x0x-${PLATFORM}.tar.gz.sig" \
  --context "x0x-release-v1"
```

If `VERSION` is a plain `X.Y.Z` string (for example `0.64.0`), generate and sign the manifest with `x0x-keygen manifest`:

```bash
./target/release/x0x-keygen manifest \
  --version "$VERSION" \
  --assets-dir "$DIST" \
  --skill-path SKILL.md \
  --key "$DIST/rc2-test.secret" \
  --output-dir "$DIST" \
  --base-url "http://127.0.0.1:8000"
```

`x0x-keygen manifest` refuses prerelease versions such as `0.64.0-rc.2` (ADR 0087, D186). When staging an explicit `-rc` tag such as `0.64.0-rc.2`, write `release-manifest.json` with the archive's real SHA-256 and sign it with `x0x-keygen sign`:

```bash
ARCHIVE_SHA="$(awk '{print $1}' "$DIST/x0x-${PLATFORM}.tar.gz.sha256")"
cat > "$DIST/release-manifest.json" <<EOF
{
  "schema_version": 1,
  "version": "${VERSION}",
  "channel": "prerelease",
  "timestamp": $(date +%s),
  "assets": [
    {
      "target": "${TARGET}",
      "archive_url": "http://127.0.0.1:8000/x0x-${PLATFORM}.tar.gz",
      "archive_sha256": "${ARCHIVE_SHA}",
      "signature_url": "http://127.0.0.1:8000/x0x-${PLATFORM}.tar.gz.sig"
    }
  ],
  "skill_url": "",
  "skill_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
}
EOF

./target/release/x0x-keygen sign \
  --key "$DIST/rc2-test.secret" \
  --input "$DIST/release-manifest.json" \
  --output "$DIST/release-manifest.json.sig" \
  --context "x0x-release-v1"
```

Remove `$DIST/rc2-test.secret` before serving `$DIST`, or keep keys outside `$DIST`.

### 4. Stamp `install.sh` and create `install.sh.sha256`

```bash
python3 - "$TAG" "$DIST" <<'PY'
import hashlib, sys
from pathlib import Path

tag, dist = sys.argv[1], Path(sys.argv[2])
text = Path("scripts/install.sh").read_text(encoding="utf-8")
assert text.count("@X0X_INSTALL_TAG@") == 1
out = dist / "install.sh"
out.write_text(text.replace("@X0X_INSTALL_TAG@", tag, 1), encoding="utf-8")
out.chmod(0o755)
digest = hashlib.sha256(out.read_bytes()).hexdigest()
(dist / "install.sh.sha256").write_text(f"{digest}  install.sh\n", encoding="utf-8")
PY
```

If you also want to test an unstamped `scripts/install.sh`, create `latest.json`:

```bash
printf '{"tag_name": "%s"}\n' "$TAG" > "$DIST/latest.json"
```

## Serve locally and run the installer

Start a local HTTP server bound to loopback:

```bash
python3 -m http.server 8000 --bind 127.0.0.1 --directory "$DIST"
```

On the test machine (or in a separate terminal, or over `ssh -L 8000:127.0.0.1:8000`):

```bash
curl -sfLO http://127.0.0.1:8000/install.sh
curl -sfLO http://127.0.0.1:8000/install.sh.sha256
sha256sum -c install.sh.sha256   # or: shasum -a 256 -c install.sh.sha256

# For a plain X.Y.Z tag:
X0X_INSTALL_TEST_BASE_URL=http://127.0.0.1:8000 sh install.sh --no-start

# For an -rc tag (for example v0.64.0-rc.2):
X0X_INSTALL_TEST_BASE_URL=http://127.0.0.1:8000 \
  X0X_INSTALL_TEST_ALLOW_PRERELEASE=1 \
  sh install.sh --no-start
```

## What this local test does not test

A local `X0X_INSTALL_TEST_BASE_URL` install verifies download mechanics, SHA-256 verification, manifest-to-tag binding, ML-DSA-65 manifest verification, binary placement, and daemon startup. It does **not** test:

- **GitHub `releases/latest` redirect and API resolution:** `api.github.com` response format, anonymous rate limits, and `GITHUB_TOKEN` auth headers.
- **Published release asset completeness and naming:** Whether `.github/workflows/release.yml` built and uploaded every expected platform archive, `.sha256`, `.asc`, `.sig`, `release-manifest.json`, and `SAORSA_PUBLIC_KEY.asc`.
- **GitHub CDN and TLS behaviour:** `github.com` -> `objects.githubusercontent.com` redirects, TLS certificates, and transient 504 retries.
- **Production release signatures (when self-signed):** A self-signed rehearsal key does not test the production ML-DSA-65 key, the pinned GPG key (`CEB3506E7DCB8A2DD2D679E8EDDA4827D89C0F29`), or Apple Developer ID `codesign` (`2CXD4KLQZG`) + notarization.

Run one real install from GitHub Releases after the release tag is published.
