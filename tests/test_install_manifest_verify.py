#!/usr/bin/env python3
"""Regression tests for the signed-manifest gate in scripts/install.sh (#1355).

The installers must verify the ML-DSA-65 release manifest exactly as the
updater does, and refuse to install on a bad or missing signature. The verify
path under test is the real one: the fake release's x0x delegates the
--verify-release-manifest probe to a fixture binary compiled from
src/upgrade/signature.rs itself (the pattern of tests/upgrade_test_signing.rs),
with a compile-time test key replacing the production key through the
debug-only upgrade-test-signing seam.

The gate also pins the release identity: the manifest must be a stable,
non-prerelease version equal to the tag GitHub resolves for "latest" with
its leading "v" stripped. The stable, non-prerelease shape is the updater's
rule (src/upgrade/monitor.rs validate_manifest_at); matching the tag is the
installer's own addition, which refuses a genuinely-signed manifest from
another release served for this tag before any archive byte executes. The
gate also proves the archive cannot replace the bound manifest files (it
unpacks into a separate subfolder only after the signature check) and
covers the gpg-present branch.

The fixture build is cached under the repo target directory, keyed by a hash
of its sources; each cache entry keeps its own copy of the binary next to its
throwaway signing key, so a shared cargo target directory cannot pair one
entry's key with another entry's binary. A fixture build failure fails the
suite; only a missing cargo skips it.
"""

from __future__ import annotations

import fcntl
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INSTALL_SH = ROOT / "scripts" / "install.sh"
SIGNATURE_RS = ROOT / "crates" / "x0x-release" / "src" / "signature.rs"
PLATFORM = "linux-x64-gnu"
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"

# The external commands scripts/install.sh resolves from PATH. The
# installer's PATH in these tests is a directory holding exactly these, as
# absolute symlinks — never /usr/bin or /bin wholesale — so a host gpg
# cannot be found wherever the host keeps it: found, the GPG branch of
# install.sh demands .asc files the fake release does not serve and the
# install dies before the manifest gate (Greptile P1 on #1753). `sh` is
# here too: the fake release's shebangs run `#!/usr/bin/env sh`, and env
# resolves sh through the child PATH. `gzip` is tar's, not install.sh's:
# GNU tar (the Linux runners) execs an external gzip for -z, while bsdtar
# (macOS) decompresses in-process and never uses the link.
INSTALLER_TOOLS = (
    "sh",
    "mktemp",
    "rm",
    "tr",
    "awk",
    "mkdir",
    "grep",
    "tar",
    "gzip",
    "sleep",
    "cat",
    "cp",
    "chmod",
    "mv",
    "nohup",
)
# install.sh accepts sha256sum (Linux) or shasum (macOS); at least one must
# resolve. A perl-script shasum still runs: its #! interpreter is absolute
# and needs no PATH entry.
CHECKSUM_TOOLS = ("sha256sum", "shasum")

# TRUSTED_FPR in scripts/install.sh: when gpg is on the installer's PATH,
# the gpg branch pins the Saorsa Labs release key by primary fingerprint
# and must refuse any other key or signer.
TRUSTED_FPR = "CEB3506E7DCB8A2DD2D679E8EDDA4827D89C0F29"


def build_installer_tools(
    dest: Path, source_path: str | None = None, extra: tuple[str, ...] = ()
) -> Path:
    """Symlink exactly the tools install.sh looks up on PATH into `dest`,
    resolving each against `source_path` (default: the ambient PATH); `extra`
    names further tools the caller's own fakes need. Because `dest` holds
    only these links, gpg — wherever the host keeps it — is never on the
    installer's PATH."""
    resolved: dict[str, str] = {}
    missing: list[str] = []
    for tool in (*INSTALLER_TOOLS, *extra, *CHECKSUM_TOOLS):
        if tool in resolved:
            continue
        found = shutil.which(tool, path=source_path)
        if found is None:
            if tool not in CHECKSUM_TOOLS:
                missing.append(tool)
        else:
            resolved[tool] = found
    if missing:
        raise RuntimeError(
            f"installer tests need these tools on PATH: {', '.join(missing)}"
        )
    if not set(CHECKSUM_TOOLS) & resolved.keys():
        raise RuntimeError("installer tests need sha256sum or shasum on PATH")
    dest.mkdir(parents=True, exist_ok=True)
    for tool, found in resolved.items():
        os.symlink(found, dest / tool)
    return dest


FIXTURE_MAIN_RS = """#[allow(dead_code)]
// Copied next to this file by the test harness: the real
// src/upgrade/signature.rs, so the fixture verifies with the production
// code. A relative path keeps the cache digest independent of the worktree
// the test runs from.
#[path = "signature.rs"]
mod signature;

use saorsa_pqc::api::sig::ml_dsa_65;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [cmd, a, b] if cmd == "keygen" => keygen(a, b),
        [cmd, a, b, c] if cmd == "sign" => sign(a, b, c),
        [cmd, a, b] if cmd == "verify" => verify(a, b),
        _ => Err("usage: keygen PUB SEC | sign MANIFEST SEC SIG | verify MANIFEST SIG".to_string()),
    };
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn keygen(public_path: &str, secret_path: &str) -> Result<(), String> {
    let dsa = ml_dsa_65();
    let (public, secret) = dsa.generate_keypair().map_err(|e| e.to_string())?;
    std::fs::write(public_path, public.to_bytes()).map_err(|e| e.to_string())?;
    std::fs::write(secret_path, secret.to_bytes()).map_err(|e| e.to_string())?;
    Ok(())
}

fn sign(manifest_path: &str, secret_path: &str, signature_path: &str) -> Result<(), String> {
    let secret = std::fs::read(secret_path).map_err(|e| e.to_string())?;
    let manifest = std::fs::read(manifest_path).map_err(|e| e.to_string())?;
    let signature = signature::sign_with_context(&secret, &manifest).map_err(|e| e.to_string())?;
    std::fs::write(signature_path, signature).map_err(|e| e.to_string())?;
    Ok(())
}

fn verify(manifest_path: &str, signature_path: &str) -> Result<(), String> {
    let manifest = std::fs::read(manifest_path).map_err(|e| e.to_string())?;
    let signature = std::fs::read(signature_path).map_err(|e| e.to_string())?;
    signature::verify_manifest_signature(&manifest, &signature).map_err(|e| e.to_string())
}
"""

FIXTURE_BUILD_RS = """fn main() {
    println!("cargo:rerun-if-changed=public-key.bin");
    // Only the upgrade-test-signing build embeds a key; the keygen stage
    // builds before public-key.bin exists.
    if std::env::var_os("CARGO_FEATURE_UPGRADE_TEST_SIGNING").is_some() {
        let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
        std::fs::copy("public-key.bin", output.join("upgrade-test-signing-public-key.bin")).unwrap();
    }
}
"""

FIXTURE_CARGO_TOML = """[package]
name = "install-manifest-fixture"
version = "0.0.0"
edition = "2021"
[workspace]
[features]
upgrade-test-signing = []
[dependencies]
saorsa-pqc = "0.5"
thiserror = "2.0"
tracing = "0.1"
"""


def target_root() -> Path:
    env_dir = os.environ.get("CARGO_TARGET_DIR")
    return Path(env_dir) if env_dir else ROOT / "target"


def cargo_output_dir(root: Path) -> Path:
    """Where cargo puts this fixture's binaries. A global ~/.cargo/config.toml
    build.target-dir (all agent worktrees share one dir) wins over the
    default <crate>/target, so resolve it instead of guessing."""
    env_dir = os.environ.get("CARGO_TARGET_DIR")
    if env_dir:
        return Path(env_dir) / "debug"
    config = Path.home() / ".cargo" / "config.toml"
    if config.exists():
        import tomllib

        with config.open("rb") as handle:
            configured = tomllib.load(handle).get("build", {}).get("target-dir")
        if configured:
            return Path(configured).expanduser() / "debug"
    return root / "target" / "debug"


def write_executable(path: Path, contents: str) -> None:
    path.write_text(contents, encoding="utf-8")
    path.chmod(0o755)


_fixture_lock_depth = 0


@contextmanager
def fixture_cache_lock():
    """Serialize fixture-cache builds and test mutations across
    worktrees (flock) and re-enters within one process (unittest is
    serial, but the cache test wraps a build_fixture call)."""
    global _fixture_lock_depth
    if _fixture_lock_depth:
        _fixture_lock_depth += 1
        try:
            yield
        finally:
            _fixture_lock_depth -= 1
        return
    root = target_root() / "install-test-fixture"
    root.mkdir(parents=True, exist_ok=True)
    with open(root / ".lock", "a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        _fixture_lock_depth = 1
        try:
            yield
        finally:
            _fixture_lock_depth = 0
            fcntl.flock(lock, fcntl.LOCK_UN)


def build_fixture() -> tuple[Path, Path]:
    """Compile the manifest signing/verification fixture and return
    (binary, secret-key) paths. Cached per source hash. The key pair is a
    throwaway fixture key, never a release key. The cache key contains no
    absolute paths, so every checkout of this repo shares one cache root.
    Each entry keeps its own copy of the finished binary next to its key:
    cargo writes every source hash to one output path in a shared target
    directory (CARGO_TARGET_DIR, or a global build.target-dir), so a cache
    that served that path could pair another entry's freshly keyed binary
    with this entry's secret key (Greptile P2 on #1753)."""
    sources = {
        "Cargo.toml": FIXTURE_CARGO_TOML,
        "build.rs": FIXTURE_BUILD_RS,
        "main.rs": FIXTURE_MAIN_RS,
        # Copied into the fixture, not #[path]-referenced: the bytes hash the
        # same either way, but a path reference would make the digest (and so
        # the cache root) differ per checkout.
        "signature.rs": SIGNATURE_RS.read_text(encoding="utf-8"),
    }
    digest = hashlib.sha256(
        b"\0".join(
            sources[name].encode() + SIGNATURE_RS.read_bytes() for name in sorted(sources)
        )
    ).hexdigest()[:16]
    root = target_root() / "install-test-fixture" / digest
    with fixture_cache_lock():
        build_output = cargo_output_dir(root) / "install-manifest-fixture"
        binary = root / "install-manifest-fixture"
        public = root / "public-key.bin"
        secret = root / "test-signing-secret.bin"
        # The stamp is written only after the entry's binary copy exists; without
        # it, a half-finished cache could serve the stage-1 binary, which embeds
        # the production key and would refuse every fixture signature.
        stamp = root / ".feature-build-done"
        if stamp.exists() and binary.exists() and public.exists() and secret.exists():
            return binary, secret

        root.mkdir(parents=True, exist_ok=True)
        for name, contents in sources.items():
            target = (
                root / "src" / name
                if name in ("main.rs", "signature.rs")
                else root / name
            )
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(contents, encoding="utf-8")
        # Reuse the reviewed dependency graph; resolution changes stay local.
        shutil.copy(ROOT / "Cargo.lock", root / "Cargo.lock")

        # cargo-llvm-cov and other wrappers must not leak into the nested build.
        scrub = [
            "RUSTFLAGS",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "CARGO_ENCODED_RUSTFLAGS",
            "LLVM_PROFILE_FILE",
            "CARGO_LLVM_COV",
            "CARGO_LLVM_COV_SHOW_ENV",
            "CARGO_LLVM_COV_TARGET_DIR",
            "CARGO_BUILD_TARGET",
        ]
        env = {k: v for k, v in os.environ.items() if k not in scrub}

        def cargo(*args: str) -> None:
            build = subprocess.run(
                ["cargo", "build", "--manifest-path", str(root / "Cargo.toml"), *args],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=600,
            )
            if build.returncode != 0:
                raise AssertionError(f"fixture build failed ({args}):\n{build.stderr}")

        # Stage 1: keygen needs no embedded key. Stage 2 embeds the generated
        # public key through the debug-only upgrade-test-signing seam, so verify
        # trusts exactly the fixture key pair.
        cargo("--offline")
        subprocess.run(
            [build_output, "keygen", str(public), str(secret)],
            check=True,
            cwd=root,
            timeout=60,
        )
        cargo("--offline", "--features", "upgrade-test-signing")
        # Pin this entry's binary/key pairing before the stamp: the cargo output
        # path may be shared across source hashes and worktrees, so the entry
        # must serve its own copy, not that path.
        shutil.copy2(build_output, binary)
        stamp.write_text("ok", encoding="utf-8")
        return binary, secret


def manifest_bytes(
    archive_sha256: str,
    target: str = TARGET_TRIPLE,
    compact: bool = False,
    version: str = "0.48.0",
    channel: str | None = "stable",
) -> bytes:
    """A release manifest in the published layout (pretty-printed, or
    compact-serialized to prove the parser does not depend on whitespace).
    `version`/`channel` drive the release-tag gate; `channel=None` omits the
    field entirely (the missing-channel refusal)."""
    fields: dict[str, object] = {
        "schema_version": 1,
        "version": version,
    }
    if channel is not None:
        fields["channel"] = channel
    fields["timestamp"] = 0
    fields["assets"] = [
        {
            "target": target,
            "archive_url": "http://fixtures/archive",
            "archive_sha256": archive_sha256,
            "signature_url": "http://fixtures/archive.sig",
        }
    ]
    fields["skill_url"] = ""
    fields["skill_sha256"] = "0" * 64
    return json.dumps(
        fields,
        indent=None if compact else 2,
        separators=(",", ":") if compact else None,
    ).encode()


class InstallManifestVerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("cargo") is None:
            raise unittest.SkipTest("cargo is required to build the manifest fixture")
        tools = tempfile.TemporaryDirectory(prefix="x0x-installer-tools-")
        cls.addClassCleanup(tools.cleanup)
        cls.tools_dir = build_installer_tools(Path(tools.name))
        # A failed fixture build must fail the suite, not skip it: the gate
        # these tests pin is only as good as its evidence.
        cls.verifier, cls.secret = build_fixture()

    def sign(self, manifest: bytes, tmp: Path, secret: Path | None = None) -> bytes:
        scratch = tmp / "signing"
        scratch.mkdir(exist_ok=True)
        manifest_path = scratch / "release-manifest.json"
        signature_path = scratch / "release-manifest.json.sig"
        manifest_path.write_bytes(manifest)
        subprocess.run(
            [
                str(self.verifier),
                "sign",
                str(manifest_path),
                str(secret or self.secret),
                str(signature_path),
            ],
            check=True,
            timeout=60,
        )
        return signature_path.read_bytes()

    def keygen(self, tmp: Path) -> Path:
        """A second throwaway key pair, for signatures the verifier must
        reject."""
        scratch = tmp / "keys"
        scratch.mkdir(exist_ok=True)
        secret = scratch / "other-secret.bin"
        subprocess.run(
            [str(self.verifier), "keygen", str(scratch / "other.pub"), str(secret)],
            check=True,
            timeout=60,
        )
        return secret

    def run_installer(
        self,
        tmp: Path,
        manifest: bytes | Callable[[str], bytes] | None,
        *,
        served_manifest: bytes | Callable[[str], bytes] | None = None,
        missing: frozenset[str] = frozenset(),
        secret: Path | None = None,
        archive_extras: dict[str, bytes] | None = None,
        served_extras: dict[str, bytes] | None = None,
        archive_probe_delegates: bool = True,
        tag: str | None = "v0.48.0",
        tools_dir: Path | None = None,
        extra_env: dict[str, str] | None = None,
        pinned_tag: str | None = None,
        urls_log: Path | None = None,
        bad_sha256: bool = False,
        fast_sleep: bool = False,
    ) -> tuple[int, str, Path, Path]:
        """Build a fake release, serve it through a fake curl, run install.sh
        in a scratch HOME, and return (rc, combined output, probe-calls log,
        install bin dir).

        `manifest` is either fixed bytes or a factory that receives the fake
        archive's real SHA-256 (the good path needs the manifest to name it).
        `served_manifest` overrides the bytes the server returns after
        `manifest` was signed (the tamper case). `missing` names release
        files the fake downloads fail on. `secret` signs with another
        throwaway key (the wrong-key case). `archive_extras` adds top-level
        members to the fake archive (e.g. a manifest pair a crafted archive
        tries to plant); `served_extras` adds further files the fake server
        holds, keyed by bare file name (the .asc files the gpg branch
        downloads). With
        `archive_probe_delegates=False` the release's x0x accepts any
        manifest, isolating the installed-verifier preference. `tag` is the
        tag_name the fake GitHub API serves for the "latest" release (None:
        the API answers nothing). `tools_dir` overrides the class's tool
        directory (the gpg guard resolves one from a simulated host). The
        manifest signature is real: signed by the fixture key the verifier
        binary embeds."""
        fake_bin = tmp / "fake-bin"
        archive_dir = tmp / "archive" / f"x0x-{PLATFORM}"
        home = tmp / "home"
        files_dir = tmp / "files"
        archive = tmp / f"x0x-{PLATFORM}.tar.gz"
        probe_calls = tmp / "probe-calls.log"
        fake_bin.mkdir(exist_ok=True)
        archive_dir.mkdir(parents=True, exist_ok=True)
        home.mkdir(exist_ok=True)
        files_dir.mkdir(exist_ok=True)

        write_executable(
            fake_bin / "uname",
            '#!/usr/bin/env sh\ncase "$1" in -s) echo Linux ;; -m) echo x86_64 ;; esac\n',
        )
        write_executable(
            fake_bin / "getconf",
            '#!/usr/bin/env sh\ncase "$1" in GNU_LIBC_VERSION) echo "glibc 2.39" ;; *) exit 1 ;; esac\n',
        )
        if fast_sleep:
            write_executable(fake_bin / "sleep", "#!/usr/bin/env sh\nexit 0\n")

        write_executable(
            archive_dir / "x0xd",
            '#!/usr/bin/env sh\n'
            'DIR="${XDG_DATA_HOME:-$HOME/.local/share}/x0x"\n'
            'mkdir -p "$DIR"\n'
            'printf \'%s\\n\' "127.0.0.1:65535" > "$DIR/api.port"\n',
        )
        # The release's x0x: the probe delegates to the real verifier binary
        # (or accepts anything, when the test isolates the installed one).
        probe_branch = (
            f'    exec "{self.verifier}" verify "$2" "$3"\n'
            if archive_probe_delegates
            else "    exit 0\n"
        )
        write_executable(
            archive_dir / "x0x",
            "#!/usr/bin/env sh\n"
            'if [ "$1" = "--verify-release-manifest" ]; then\n'
            '    printf \'%s\\n\' probe >> "$PROBE_CALLS"\n'
            f"{probe_branch}"
            "fi\n"
            "exit 0\n",
        )

        with tarfile.open(archive, "w:gz") as tar:
            tar.add(archive_dir / "x0xd", arcname=f"x0x-{PLATFORM}/x0xd")
            tar.add(archive_dir / "x0x", arcname=f"x0x-{PLATFORM}/x0x")
            for name, data in (archive_extras or {}).items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))

        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        served_digest = (
            ("f" if digest[0] != "f" else "0") + digest[1:] if bad_sha256 else digest
        )
        served = {
            archive.name: archive.read_bytes(),
            f"{archive.name}.sha256": f"{served_digest}  {archive.name}\n".encode(),
        }
        if manifest is not None:
            if callable(manifest):
                manifest = manifest(digest)
            if served_manifest is not None:
                if callable(served_manifest):
                    served_manifest = served_manifest(digest)
                served["release-manifest.json"] = served_manifest
            else:
                served["release-manifest.json"] = manifest
            served["release-manifest.json.sig"] = self.sign(manifest, tmp, secret)
        served.update(served_extras or {})
        for name, data in served.items():
            (files_dir / name).write_bytes(data)

        missing_patterns = "".join(
            f"        *{name}) echo 'download failed: {name}' >&2; exit 22 ;;\n"
            for name in sorted(missing)
        )
        serve = "".join(
            f"        *{name}) cat \"{files_dir / name}\" > \"$OUT\"; exit 0 ;;\n"
            for name in sorted(served)
        )
        # The GitHub "latest release" API call the tag gate resolves. Unlike
        # the served release files it is neither signed nor in `served`: the
        # gate must treat it only as a hint to check the manifest against.
        tag_serve = (
            "        *api.github.com/repos/*/releases/latest*|*latest.json) "
            f"printf '%s\\n' '{{\"tag_name\": \"{tag}\"}}' > \"$OUT\"; exit 0 ;;\n"
            if tag is not None
            else ""
        )
        log_line = f'printf \'%s\\n\' "$URL" >> "{urls_log}"\n' if urls_log else ""
        write_executable(
            fake_bin / "curl",
            f"""#!/usr/bin/env sh
OUT=""
HDR=""
URL=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) shift; OUT="$1" ;;
        -D) shift; HDR="$1" ;;
        http*) URL="$1" ;;
    esac
    shift
done
{log_line}if [ -n "$HDR" ]; then
    case "$URL" in
        *github.com/*/releases/latest)
            LATEST_TAG="{tag or ''}"
            if [ -n "$LATEST_TAG" ]; then
                printf "HTTP/2 302\r\nlocation: https://github.com/saorsa-labs/x0x/releases/tag/%s\r\n\r\n" "$LATEST_TAG" > "$HDR"
            else
                printf "HTTP/2 200\r\n\r\n" > "$HDR"
            fi
            exit 0
            ;;
    esac
fi
if [ -n "$OUT" ]; then
    case "$URL" in
{tag_serve}{missing_patterns}{serve}        *) exit 1 ;;
    esac
fi
case "$URL" in
    */health) printf '%s\\n' '{{"ok":true}}' ;;
    *) exit 1 ;;
esac
""",
        )

        env = os.environ.copy()
        env.update(
            {
                "HOME": str(home),
                "XDG_DATA_HOME": str(tmp / "data"),
                "PATH": f"{fake_bin}{os.pathsep}{tools_dir or self.tools_dir}",
                "TMPDIR": str(tmp),
                "PROBE_CALLS": str(probe_calls),
            }
        )
        env.update(extra_env or {})
        script = INSTALL_SH
        if pinned_tag is not None:
            script = tmp / "install.sh"
            script.write_text(
                INSTALL_SH.read_text(encoding="utf-8").replace(
                    "@X0X_INSTALL_TAG@", pinned_tag, 1
                ),
                encoding="utf-8",
            )
        result = subprocess.run(
            ["sh", str(script)],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60,
        )
        output = result.stdout + result.stderr
        return result.returncode, output, probe_calls, home / ".local" / "bin"

    def assert_refused(
        self,
        rc: int,
        output: str,
        bin_dir: Path,
        probe_calls: Path,
        *needles: str,
        probe_ran: bool = True,
        probe_log: list[str] | None = None,
    ) -> None:
        self.assertNotEqual(rc, 0, output)
        for needle in needles:
            self.assertIn(needle, output)
        self.assertNotIn("Installed:", output)
        self.assertNotIn("Starting:", output)
        self.assertFalse((bin_dir / "x0x").exists())
        self.assertFalse((bin_dir / "x0xd").exists())
        calls = probe_calls.read_text(encoding="utf-8").splitlines() if probe_calls.exists() else []
        expected = probe_log if probe_log is not None else (["probe"] if probe_ran else [])
        self.assertEqual(calls, expected)

    def test_good_signed_manifest_installs(self) -> None:
        for layout in ("pretty", "compact"):
            with self.subTest(layout=layout), tempfile.TemporaryDirectory() as tmpdir:
                rc, output, probe_calls, bin_dir = self.run_installer(
                    Path(tmpdir),
                    lambda digest, compact=layout == "compact": manifest_bytes(
                        digest, compact=compact
                    ),
                )
                self.assertEqual(rc, 0, output)
                self.assertIn("Archive hash matches the manifest entry", output)
                self.assertIn("ML-DSA-65 manifest signature verified", output)
                self.assertIn(
                    "Manifest version 0.48.0 (stable) matches v0.48.0", output
                )
                self.assertIn("Installed:", output)
                self.assertTrue((bin_dir / "x0x").exists())
                self.assertEqual(
                    probe_calls.read_text(encoding="utf-8").splitlines(), ["probe"]
                )

    def test_pre_channel_manifest_installs_as_stable(self) -> None:
        # Every release up to and including v0.48.1 was signed before the
        # channel field existed (#1558): its manifest has NO channel key.
        # The installer treats that legacy shape as stable (with a printed
        # note) instead of refusing the only releases that exist; an empty
        # or non-stable channel VALUE is still refused (REFUSAL_CASES).
        with tempfile.TemporaryDirectory() as tmpdir:
            rc, output, probe_calls, bin_dir = self.run_installer(
                Path(tmpdir),
                lambda digest: manifest_bytes(digest, channel=None),
            )
            self.assertEqual(rc, 0, output)
            self.assertIn("Manifest predates the channel field", output)
            self.assertIn("Manifest version 0.48.0 (stable) matches v0.48.0", output)
            self.assertIn("ML-DSA-65 manifest signature verified", output)
            self.assertIn("Installed:", output)
            self.assertTrue((bin_dir / "x0x").exists())
            self.assertEqual(
                probe_calls.read_text(encoding="utf-8").splitlines(), ["probe"]
            )

    def test_installer_path_excludes_host_gpg(self) -> None:
        # Greptile P1 on #1753: Linux commonly keeps gpg in /usr/bin, so a
        # PATH holding that directory verbatim finds the host gpg; the GPG
        # branch of install.sh then demands .asc files this fake release
        # does not serve and the install dies before the manifest gate.
        # Simulate exactly that host — every tool plus a gpg in one
        # directory — and prove the built tool set keeps gpg off the
        # installer's PATH while the good path still reaches the gate.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            simulated_usr_bin = tmp / "usr-bin"
            simulated_usr_bin.mkdir()
            for tool in (*INSTALLER_TOOLS, *CHECKSUM_TOOLS):
                found = shutil.which(tool)
                if found is not None:
                    os.symlink(found, simulated_usr_bin / tool)
            write_executable(
                simulated_usr_bin / "gpg", "#!/usr/bin/env sh\nexit 0\n"
            )
            host_path = (
                f"{simulated_usr_bin}{os.pathsep}{os.environ.get('PATH', os.defpath)}"
            )
            # The simulated host really exposes gpg on PATH — the failure
            # mode of putting whole system directories there.
            self.assertIsNotNone(shutil.which("gpg", path=host_path))
            tools_dir = build_installer_tools(tmp / "tools", source_path=host_path)
            self.assertIsNone(shutil.which("gpg", path=str(tools_dir)))
            rc, output, probe_calls, bin_dir = self.run_installer(
                tmp, manifest_bytes, tools_dir=tools_dir
            )
            self.assertEqual(rc, 0, output)
            self.assertIn("ML-DSA-65 manifest signature verified", output)

    def test_gpg_present_branch_checks_the_pinned_key(self) -> None:
        # Every other test keeps gpg off the installer's PATH, so the GPG
        # branch of install.sh never ran. Give it a fake gpg that prints
        # exactly the lines the installer parses — the show-keys line puts
        # the key fingerprint in colon-field 10, the VALIDSIG line makes
        # the signer the third whitespace field — and pin the three
        # outcomes: the pinned key with the pinned signer installs; either
        # one swapped for another fingerprint is refused before the probe.
        with tempfile.TemporaryDirectory() as tools_tmp:
            fake_gpg_dir = Path(tools_tmp) / "fake-gpg"
            fake_gpg_dir.mkdir()
            # A placeholder so build_installer_tools can resolve gpg at all;
            # each sub-test overwrites it with the fingerprints under test.
            write_executable(fake_gpg_dir / "gpg", "#!/usr/bin/env sh\nexit 0\n")
            tools_dir = build_installer_tools(
                Path(tools_tmp) / "tools",
                source_path=(
                    f"{fake_gpg_dir}{os.pathsep}{os.environ.get('PATH', os.defpath)}"
                ),
                extra=("gpg",),
            )
            other_fpr = "0123456789ABCDEF0123456789ABCDEF01234567"
            for key_fpr, sig_fpr, refusal in (
                (TRUSTED_FPR, TRUSTED_FPR, None),
                (other_fpr, TRUSTED_FPR, "SAORSA_PUBLIC_KEY.asc is not the pinned release key"),
                (TRUSTED_FPR, other_fpr, "GPG signature was not made by the pinned release key"),
            ):
                with tempfile.TemporaryDirectory() as tmpdir, self.subTest(
                    key=key_fpr[:8], sig=sig_fpr[:8]
                ):
                    write_executable(
                        fake_gpg_dir / "gpg",
                        "#!/usr/bin/env sh\n"
                        'case "$*" in\n'
                        f"    *--show-keys*) printf 'fpr:::::::::{key_fpr}:\\n' ;;\n"
                        f"    *--verify*) printf '[GNUPG:] VALIDSIG {sig_fpr}\\n' ;;\n"
                        "esac\n"
                        "exit 0\n",
                    )
                    rc, output, probe_calls, bin_dir = self.run_installer(
                        Path(tmpdir),
                        manifest_bytes,
                        tools_dir=tools_dir,
                        served_extras={
                            f"x0x-{PLATFORM}.tar.gz.asc": b"fake detached signature\n",
                            "SAORSA_PUBLIC_KEY.asc": b"fake public key\n",
                        },
                    )
                    if refusal is None:
                        self.assertEqual(rc, 0, output)
                        self.assertIn(f"GPG signature verified ({TRUSTED_FPR})", output)
                        self.assertIn("ML-DSA-65 manifest signature verified", output)
                        self.assertIn("Installed:", output)
                    else:
                        self.assert_refused(
                            rc, output, bin_dir, probe_calls, refusal, probe_ran=False
                        )

    def test_cached_verifier_is_entry_local_not_the_shared_cargo_output(self) -> None:
        # Greptile P2 on #1753: with CARGO_TARGET_DIR (or a global
        # build.target-dir) every source hash compiles to the same
        # debug/install-manifest-fixture, so another worktree's later build
        # can leave a differently keyed binary at that path while this
        # entry's stamp and secret survive. The cache must serve the entry's
        # own copy, so replacing whatever sits at the shared output path
        # changes nothing. The swap and the build run under the cache lock,
        # which serializes them against a concurrent worktree's build.
        shared = cargo_output_dir(self.verifier.parent) / "install-manifest-fixture"
        original = shared.read_bytes()
        with fixture_cache_lock():
            write_executable(shared, "#!/usr/bin/env sh\nexit 1\n")
            try:
                binary, secret = build_fixture()
                self.assertNotEqual(binary, shared)
                self.assertTrue(
                    binary.is_relative_to(target_root() / "install-test-fixture"),
                    binary,
                )
                # And the pair still works: a manifest signed by the returned
                # secret verifies under the returned binary.
                with tempfile.TemporaryDirectory() as tmpdir:
                    scratch = Path(tmpdir) / "signing"
                    scratch.mkdir()
                    manifest = scratch / "release-manifest.json"
                    signature = scratch / "release-manifest.json.sig"
                    manifest.write_bytes(manifest_bytes("0" * 64))
                    subprocess.run(
                        [str(binary), "sign", str(manifest), str(secret), str(signature)],
                        check=True,
                        timeout=60,
                    )
                    subprocess.run(
                        [str(binary), "verify", str(manifest), str(signature)],
                        check=True,
                        timeout=60,
                    )
            finally:
                shared.write_bytes(original)
                shared.chmod(0o755)

    # name, manifest (None/bytes/factory), served override, missing release
    # files, expected output needles, whether the probe gets to run at all,
    # and an alternate signing key (None = the fixture key). probe_ran=False
    # pins that the gate refused before any archive byte executed; True pins
    # that the probe itself rejected the manifest.
    REFUSAL_CASES = [
        # Signed over the real hash, but different bytes are served: the
        # tamper targets a field no installer check pre-reads (timestamp), so
        # only the signature can catch it, after the binding passes.
        (
            "tampered_manifest",
            manifest_bytes,
            lambda digest: manifest_bytes(digest).replace(
                b'"timestamp": 0', b'"timestamp": 1'
            ),
            (),
            ("failed ML-DSA signature verification",),
            True,
            None,
        ),
        # Genuinely signed by the fixture key, but not the release the API
        # resolved: a manifest from an older release served for this tag is
        # refused before any archive byte runs. The stable, non-prerelease
        # shape comes from the updater's validate_manifest_at; the
        # version-must-equal-the-tag binding is installer-only. None of
        # these use a wrong key — the signature is genuinely valid.
        (
            "manifest_version_differs_from_tag",
            lambda digest: manifest_bytes(digest, version="0.47.0"),
            None,
            (),
            ("does not match the resolved release tag",),
            False,
            None,
        ),
        (
            "manifest_is_prerelease",
            lambda digest: manifest_bytes(digest, version="0.48.0-rc1"),
            None,
            (),
            ("is a prerelease",),
            False,
            None,
        ),
        (
            "manifest_channel_not_stable",
            lambda digest: manifest_bytes(digest, channel="prerelease"),
            None,
            (),
            ("is not stable",),
            False,
            None,
        ),
        # A channel KEY that is present but empty is refused; a manifest with
        # no channel key at all is the pre-#1558 legacy stable shape and
        # installs (test_pre_channel_manifest_installs_as_stable below).
        (
            "manifest_empty_channel",
            lambda digest: manifest_bytes(digest, channel=""),
            None,
            (),
            ("missing its version or channel",),
            False,
            None,
        ),
        # Manifest bytes unchanged, but signed by an unrelated key: the
        # probe must reject the key, not just the bytes.
        (
            "signature_by_wrong_key",
            manifest_bytes,
            None,
            (),
            ("failed ML-DSA signature verification",),
            True,
            "wrong_key",
        ),
        # Valid signature naming another archive's hash: refused by the hash
        # binding, before extraction.
        (
            "manifest_names_another_archive",
            manifest_bytes("4" * 64),
            None,
            (),
            ("does not match the manifest entry",),
            False,
            None,
        ),
        (
            "missing_manifest",
            None,
            None,
            ("release-manifest.json",),
            ("download failed", "release-manifest.json"),
            False,
            None,
        ),
        (
            "missing_signature",
            manifest_bytes("0" * 64),
            None,
            ("release-manifest.json.sig",),
            ("download failed", "release-manifest.json.sig"),
            False,
            None,
        ),
        # Correctly signed manifest with no linux-x64-gnu asset: the hash
        # lookup fails closed, before extraction.
        (
            "manifest_without_platform_entry",
            manifest_bytes("0" * 64, target="aarch64-unknown-linux-gnu"),
            None,
            (),
            ("no archive_sha256 entry for x86_64-unknown-linux-gnu",),
            False,
            None,
        ),
    ]

    def test_bad_releases_are_refused(self) -> None:
        for name, manifest, served, missing, needles, probe_ran, key in self.REFUSAL_CASES:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                secret = self.keygen(tmp) if key == "wrong_key" else None
                rc, output, probe_calls, bin_dir = self.run_installer(
                    tmp,
                    manifest,
                    served_manifest=served,
                    missing=frozenset(missing),
                    secret=secret,
                )
                self.assert_refused(
                    rc, output, bin_dir, probe_calls, *needles, probe_ran=probe_ran
                )

    def test_unresolvable_latest_tag_stops_the_install(self) -> None:
        # The tag gate fails closed when the GitHub API cannot be reached
        # (offline, rate-limited) or answers without a tag_name: nothing is
        # installed and no release byte executes.
        for tag, needle in (
            (None, "could not find the latest x0x release"),
            ("", "could not find the latest x0x release"),
        ):
            with self.subTest(tag=tag or "empty"), tempfile.TemporaryDirectory() as tmpdir:
                rc, output, probe_calls, bin_dir = self.run_installer(
                    Path(tmpdir), manifest_bytes, tag=tag
                )
                self.assert_refused(rc, output, bin_dir, probe_calls, needle, probe_ran=False)

    def test_installed_verifier_is_preferred_and_its_refusal_blocks_install(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bin_dir = tmp / "home" / ".local" / "bin"
            bin_dir.mkdir(parents=True)
            # An installed x0x like a real v0.48 one: unknown arguments are
            # rejected, the probe really verifies. The release's own x0x is
            # lenient (accepts any manifest). The installer must use the
            # installed one, so a manifest signed by the wrong key is refused
            # even though the downloaded binary would have accepted it.
            write_executable(
                bin_dir / "x0x",
                "#!/usr/bin/env sh\n"
                'if [ "$1" = "--verify-release-manifest" ] && [ $# -eq 3 ]; then\n'
                '    printf \'%s\\n\' installed-probe >> "$PROBE_CALLS"\n'
                f'    exec "{self.verifier}" verify "$2" "$3"\n'
                "fi\n"
                'echo "error: unexpected argument" >&2\n'
                "exit 2\n",
            )
            installed_x0x = (bin_dir / "x0x").read_bytes()
            rc, output, probe_calls, bin_dir = self.run_installer(
                tmp,
                manifest_bytes,
                secret=self.keygen(tmp),
                archive_probe_delegates=False,
            )
            self.assertNotEqual(rc, 0, output)
            self.assertIn("failed ML-DSA signature verification", output)
            self.assertNotIn("Installed:", output)
            # Nothing was installed over the existing binary.
            self.assertEqual((bin_dir / "x0x").read_bytes(), installed_x0x)
            self.assertFalse((bin_dir / "x0xd").exists())
            self.assertEqual(
                probe_calls.read_text(encoding="utf-8").splitlines(),
                ["installed-probe"],
            )

    def test_archive_cannot_replace_the_bound_manifest(self) -> None:
        # Claude review blocker on #1753: pre-fix, the archive was unpacked
        # into $TMP itself — the folder holding the downloaded
        # release-manifest.json — after the hash binding but before the
        # signature check. A crafted archive carrying a genuinely-signed
        # manifest pair at its top level let tar overwrite the served
        # (tampered) manifest with that pair; the verifier then verified
        # the genuine manifest and the malicious binaries installed. The
        # check now runs on the downloaded manifest before any unpacking
        # (the archive unpacks into a separate subfolder), so the tampered
        # bytes are refused; pre-fix this test is red.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bin_dir = tmp / "home" / ".local" / "bin"
            bin_dir.mkdir(parents=True)
            # As in the installed-verifier-preference test: the installed
            # x0x really verifies, and its refusal must block the install.
            write_executable(
                bin_dir / "x0x",
                "#!/usr/bin/env sh\n"
                'if [ "$1" = "--verify-release-manifest" ] && [ $# -eq 3 ]; then\n'
                '    printf \'%s\\n\' installed-probe >> "$PROBE_CALLS"\n'
                f'    exec "{self.verifier}" verify "$2" "$3"\n'
                "fi\n"
                'echo "error: unexpected argument" >&2\n'
                "exit 2\n",
            )
            installed_x0x = (bin_dir / "x0x").read_bytes()
            # Signed before run_installer: its own signing reuses the same
            # scratch directory. The pair's content can be any release —
            # the probe checks only the signature.
            genuine = manifest_bytes("9" * 64, version="0.47.0")
            genuine_sig = self.sign(genuine, tmp)
            rc, output, probe_calls, bin_dir = self.run_installer(
                tmp,
                manifest_bytes,
                served_manifest=lambda digest: manifest_bytes(digest).replace(
                    b'"timestamp": 0', b'"timestamp": 1'
                ),
                archive_extras={
                    "release-manifest.json": genuine,
                    "release-manifest.json.sig": genuine_sig,
                },
            )
            self.assertNotEqual(rc, 0, output)
            self.assertIn("failed ML-DSA signature verification", output)
            self.assertNotIn("Installed:", output)
            # The planted pair bought nothing: nothing was installed over
            # the existing binary.
            self.assertEqual((bin_dir / "x0x").read_bytes(), installed_x0x)
            self.assertFalse((bin_dir / "x0xd").exists())
            self.assertEqual(
                probe_calls.read_text(encoding="utf-8").splitlines(),
                ["installed-probe"],
            )

    def test_installed_verifier_launch_failure_stops_install(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bin_dir = tmp / "home" / ".local" / "bin"
            bin_dir.mkdir(parents=True)
            # An installed x0x whose shebang names a nonexistent interpreter:
            # invoking it fails to launch (126 under /bin/sh on macOS, 127
            # under bash/dash), the same class of failure as the noexec
            # case. The installer must refuse instead of falling back to the
            # release's own binary — and the release's x0x must not run.
            write_executable(
                bin_dir / "x0x",
                "#!/nonexistent-x0x-interp\nexit 0\n",
            )
            installed_x0x = (bin_dir / "x0x").read_bytes()
            rc, output, probe_calls, bin_dir = self.run_installer(tmp, manifest_bytes)
            self.assertNotEqual(rc, 0, output)
            self.assertIn("cannot execute", output)
            self.assertNotIn("Installed:", output)
            # Nothing was installed over the broken-but-present binary.
            self.assertEqual((bin_dir / "x0x").read_bytes(), installed_x0x)
            self.assertFalse((bin_dir / "x0xd").exists())
            calls = (
                probe_calls.read_text(encoding="utf-8").splitlines()
                if probe_calls.exists()
                else []
            )
            self.assertEqual(calls, [])

    def test_pre_probe_installed_binary_falls_back_to_the_release_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bin_dir = tmp / "home" / ".local" / "bin"
            bin_dir.mkdir(parents=True)
            # An installed x0x from before v0.46.5: it rejects the unknown
            # argument with exit 2, as clap does. The installer must fall
            # back to the release's own binary and still complete a good
            # install (this mirrors the real receipt from a host with a
            # pre-probe ~/.local/bin/x0x).
            write_executable(
                bin_dir / "x0x",
                '#!/usr/bin/env sh\necho "error: unexpected argument" >&2\nexit 2\n',
            )
            installed_x0x = (bin_dir / "x0x").read_bytes()
            rc, output, probe_calls, bin_dir = self.run_installer(tmp, manifest_bytes)
            self.assertEqual(rc, 0, output)
            self.assertIn("ML-DSA-65 manifest signature verified", output)
            # The fallback names why: the installed binary predates the
            # probe release, so the downloaded binary self-attests.
            self.assertIn("predates v0.46.5", output)
            self.assertNotIn("by the installed x0x", output)
            self.assertIn("Installed:", output)
            # The good release replaces the pre-probe binary, as an upgrade
            # should, and the release's x0x did the verifying.
            self.assertNotEqual((bin_dir / "x0x").read_bytes(), installed_x0x)
            self.assertTrue((bin_dir / "x0xd").exists())
            self.assertEqual(
                probe_calls.read_text(encoding="utf-8").splitlines(), ["probe"]
            )

    def test_test_base_url_override_keeps_real_verification_enforced(self) -> None:
        base_url = "http://127.0.0.1:8123"
        override_env = {
            "X0X_INSTALL_TEST_BASE_URL": base_url,
            "X0X_INSTALL_TEST_ALLOW_PRERELEASE": "1",
        }

        # Valid signed rc.2 release served from the local override URL installs.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            urls_log = tmp / "urls.log"
            rc, output, probe_calls, bin_dir = self.run_installer(
                tmp,
                lambda digest: manifest_bytes(
                    digest, version="0.64.0-rc.2", channel="prerelease"
                ),
                pinned_tag="v0.64.0-rc.2",
                extra_env=override_env,
                urls_log=urls_log,
                fast_sleep=True,
            )
            self.assertEqual(rc, 0, output)
            self.assertIn("WARNING: TEST-ONLY OVERRIDE ACTIVE", output)
            self.assertIn(
                "Manifest version 0.64.0-rc.2 (prerelease) matches v0.64.0-rc.2",
                output,
            )
            self.assertIn("ML-DSA-65 manifest signature verified", output)
            self.assertTrue((bin_dir / "x0x").exists())
            self.assertEqual(
                probe_calls.read_text(encoding="utf-8").splitlines(), ["probe"]
            )
            urls = urls_log.read_text(encoding="utf-8").splitlines()
            download_urls = [u for u in urls if not u.startswith("http://127.0.0.1:65535/")]
            self.assertEqual(
                download_urls,
                [
                    f"{base_url}/x0x-{PLATFORM}.tar.gz",
                    f"{base_url}/x0x-{PLATFORM}.tar.gz.sha256",
                    f"{base_url}/release-manifest.json",
                    f"{base_url}/release-manifest.json.sig",
                ],
            )

        # Bad SHA-256 still fails before the probe runs.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            rc, output, probe_calls, bin_dir = self.run_installer(
                tmp,
                lambda digest: manifest_bytes(
                    digest, version="0.64.0-rc.2", channel="prerelease"
                ),
                pinned_tag="v0.64.0-rc.2",
                extra_env=override_env,
                bad_sha256=True,
                fast_sleep=True,
            )
            self.assert_refused(
                rc, output, bin_dir, probe_calls, "SHA-256 mismatch", probe_ran=False
            )

        # Missing signature still fails before the probe runs.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            rc, output, probe_calls, bin_dir = self.run_installer(
                tmp,
                lambda digest: manifest_bytes(
                    digest, version="0.64.0-rc.2", channel="prerelease"
                ),
                pinned_tag="v0.64.0-rc.2",
                missing=frozenset({"release-manifest.json.sig"}),
                extra_env=override_env,
                fast_sleep=True,
            )
            self.assert_refused(
                rc,
                output,
                bin_dir,
                probe_calls,
                "download failed",
                "release-manifest.json.sig",
                probe_ran=False,
            )

        # Tampered manifest and wrong signing key are rejected by the real ML-DSA verifier.
        for label, served_fn, use_wrong_key in (
            (
                "tampered",
                lambda digest: manifest_bytes(
                    digest, version="0.64.0-rc.2", channel="prerelease"
                ).replace(b'"timestamp": 0', b'"timestamp": 1'),
                False,
            ),
            ("wrong_key", None, True),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                secret = self.keygen(tmp) if use_wrong_key else None
                rc, output, probe_calls, bin_dir = self.run_installer(
                    tmp,
                    lambda digest: manifest_bytes(
                        digest, version="0.64.0-rc.2", channel="prerelease"
                    ),
                    served_manifest=served_fn,
                    secret=secret,
                    pinned_tag="v0.64.0-rc.2",
                    extra_env=override_env,
                    fast_sleep=True,
                )
                self.assert_refused(
                    rc,
                    output,
                    bin_dir,
                    probe_calls,
                    "failed ML-DSA signature verification",
                    probe_ran=True,
                )


if __name__ == "__main__":
    unittest.main()
