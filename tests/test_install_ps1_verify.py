#!/usr/bin/env python3
"""Regression tests for the signed-manifest gate in scripts/install.ps1 (#1355).

The Windows counterpart of tests/test_install_manifest_verify.py, run under
real PowerShell (pwsh) on the local machine. Two rules of the installer are
pinned:

  * the release-identity binding: the signed manifest's version and
    channel must name the resolved release tag — stable, non-prerelease,
    same version — or nothing is installed. The stable, non-prerelease
    shape is the updater's rule (src/upgrade/monitor.rs); matching the
    tag is the installer's own addition — the updater never compares the
    manifest version with the tag;
  * an installed x0x.exe that exists but cannot launch stops the install
    instead of falling back to the downloaded binary, which would let an
    unverified download decide its own install.

The script under test is the real one; only its download base URL is patched,
to a fake GitHub release served over local HTTP. The fake release's x0x.exe
delegates the --verify-release-manifest probe to the fixture binary compiled
from src/upgrade/signature.rs (imported from test_install_manifest_verify).

The suite skips itself when pwsh is absent. X0X_PS1_INSTALL_SCRIPT runs
against another copy of the script (used to reproduce the pre-fix red
state). X0X_PS1_TEST_SCRATCH overrides the scratch directory (default: the
issue evidence dir when present, else the system temp).
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from collections.abc import Callable, Iterator
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_install_manifest_verify import build_fixture, manifest_bytes, write_executable

ROOT = Path(__file__).resolve().parents[1]
# CSI sequences such as "\x1b[31;1m" from pwsh's coloured error display.
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
INSTALL_PS1 = ROOT / "scripts" / "install.ps1"
EVIDENCE_PWSH = Path.home() / "x0x-zcode" / "evidence" / "1355" / "tools" / "pwsh" / "pwsh"
EVIDENCE_SCRATCH = Path.home() / "x0x-zcode" / "evidence" / "1355" / "ps1scratch"

TAG = "v0.48.0"
ASSET = "x0x-windows-x64.zip"
WINDOWS_TARGET = "x86_64-pc-windows-msvc"
RELEASE_PATH = f"gh/saorsa-labs/x0x/releases/download/{TAG}"

X0XD_EXE = "#!/bin/sh\nexit 0\n"


def install_script() -> Path:
    override = os.environ.get("X0X_PS1_INSTALL_SCRIPT")
    return Path(override) if override else INSTALL_PS1


def find_pwsh() -> str | None:
    found = shutil.which("pwsh")
    if found:
        return found
    override = os.environ.get("X0X_TEST_PWSH")
    if override and Path(override).exists():
        return override
    # Developer machines without pwsh on PATH: the self-contained copy this
    # run downloaded under its evidence dir. CI runners have pwsh on PATH.
    return str(EVIDENCE_PWSH) if EVIDENCE_PWSH.exists() else None


@contextlib.contextmanager
def scratch_directory() -> Iterator[Path]:
    override = os.environ.get("X0X_PS1_TEST_SCRATCH")
    if override:
        root = Path(override)
        root.mkdir(parents=True, exist_ok=True)
    else:
        root = EVIDENCE_SCRATCH if EVIDENCE_SCRATCH.is_dir() else None
    with tempfile.TemporaryDirectory(dir=root) as tmpdir:
        yield Path(tmpdir)


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_HEAD(self) -> None:
        # github.com/<repo>/releases/latest redirects to the latest tag.
        if self.path == "/gh/saorsa-labs/x0x/releases/latest":
            api_file = Path(self.directory) / "api" / "repos" / "saorsa-labs" / "x0x" / "releases" / "latest"
            if api_file.exists():
                import json
                tag = json.loads(api_file.read_text(encoding="utf-8"))["tag_name"]
                self.send_response(302)
                self.send_header("Location", f"/gh/saorsa-labs/x0x/releases/tag/{tag}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
        super().do_HEAD()

    def guess_type(self, path: str) -> str:
        # The GitHub API reply has no extension; Invoke-RestMethod needs the
        # JSON content type to deserialize it.
        if path.endswith("/releases/latest"):
            return "application/json"
        return super().guess_type(path)


@contextlib.contextmanager
def serve_release_directory(root: Path) -> Iterator[int]:
    """Serve `root` over HTTP on 127.0.0.1, ephemeral port; yields the port."""
    handler = functools.partial(_QuietHandler, directory=str(root))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)


def write_release_zip(path: Path, entries: dict[str, str]) -> None:
    """A flat Windows release zip. The entries carry the exec bit (zip
    external_attr), which Expand-Archive honors, so #!/bin/sh scripts work
    as stand-in exes under pwsh on unix."""
    with zipfile.ZipFile(path, "w") as archive:
        for name, script in entries.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.create_system = 3  # Unix
            info.external_attr = 0o755 << 16
            archive.writestr(info, script)


def good_manifest(digest: str) -> bytes:
    return manifest_bytes(digest, target=WINDOWS_TARGET, version="0.48.0", channel="stable")


class InstallPs1VerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("cargo") is None:
            raise unittest.SkipTest("cargo is required to build the manifest fixture")
        cls.pwsh = find_pwsh()
        if cls.pwsh is None:
            if os.environ.get("CI"):
                # A silent skip here leaves CI green while the ps1 gate rots.
                raise AssertionError(
                    "pwsh is required on CI runners (ubuntu-latest ships it)"
                )
            raise unittest.SkipTest(
                "pwsh is required to exercise scripts/install.ps1 "
                "(not on PATH, no X0X_TEST_PWSH, no evidence-dir copy)"
            )
        # Like the sh suite: a failed fixture build fails the suite, it does
        # not skip it.
        cls.verifier, cls.secret = build_fixture()

    def sign(self, manifest: bytes, tmp: Path, secret: Path | None = None) -> bytes:
        """Sign through the fixture binary, as the release pipeline would."""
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
        """A second throwaway key pair, for signatures the verifier rejects."""
        scratch = tmp / "keys"
        scratch.mkdir(exist_ok=True)
        secret = scratch / "other-secret.bin"
        subprocess.run(
            [str(self.verifier), "keygen", str(scratch / "other.pub"), str(secret)],
            check=True,
            timeout=60,
        )
        return secret

    def release_x0x_exe(self, delegates: bool) -> str:
        """The release's x0x.exe: the probe logs itself, then either runs the
        real verifier, or accepts any manifest (lenient, to isolate which
        verifier the installer chose)."""
        branch = f'    exec "{self.verifier}" verify "$2" "$3"\n' if delegates else "    exit 0\n"
        return (
            "#!/bin/sh\n"
            'if [ "$1" = "--verify-release-manifest" ]; then\n'
            "    printf '%s\\n' probe >> \"$PROBE_CALLS\"\n"
            f"{branch}"
            "fi\n"
            "exit 0\n"
        )

    def installed_probe_exe(self) -> str:
        """An installed x0x.exe like a real v0.48 one: unknown arguments are
        rejected with exit 2, the probe really verifies."""
        return (
            "#!/bin/sh\n"
            'if [ "$1" = "--verify-release-manifest" ] && [ $# -eq 3 ]; then\n'
            "    printf '%s\\n' installed-probe >> \"$PROBE_CALLS\"\n"
            f'    exec "{self.verifier}" verify "$2" "$3"\n'
            "fi\n"
            'echo "error: unexpected argument" >&2\n'
            "exit 2\n"
        )

    def run_installer(
        self,
        tmp: Path,
        manifest: bytes | Callable[[str], bytes],
        *,
        secret: Path | None = None,
        archive_probe_delegates: bool = True,
        pre_install: Callable[[Path], None] | None = None,
        use_version_param: bool = True,
        served_manifest_override: bytes | Callable[[str], bytes] | None = None,
        missing: frozenset[str] = frozenset(),
        pinned_tag: str | None = None,
        version_arg: str | None = None,
        extra_args: tuple[str, ...] = ("-NoStart",),
    ) -> tuple[int, str, Path, Path]:
        """Build the fake Windows release, serve it over local HTTP, patch
        only the script's download base URLs, run it under pwsh, and return
        (exit code, combined output, install dir, probe-calls log).

        `manifest` is fixed bytes or a factory that receives the zip's real
        SHA-256 (the good path needs the manifest to name it, and the bad
        ones must fail on their version or channel, not on the hash).
        `secret` signs with another throwaway key (the wrong-key case).
        With `archive_probe_delegates=False` the release's x0x.exe accepts
        any manifest, isolating the installed-verifier behavior.
        `pre_install` populates the install dir before the run. With
        `use_version_param=False` no -Version is passed and the GitHub
        releases/latest API is served (and patched) instead, exercising the
        script's own tag resolution. `served_manifest_override` replaces the
        manifest bytes after they were signed (the tamper case); `missing`
        names release files the fake origin does not carry.
        `extra_args` is appended to the command line; it defaults to
        -NoStart because install.ps1 starts the daemon by default (#2431),
        and these manifest cases only check verification and install."""
        bindir = tmp / "bindir"
        release_dir = tmp / "web" / RELEASE_PATH
        release_dir.mkdir(parents=True, exist_ok=True)
        if pre_install is not None:
            pre_install(bindir)
        pwsh_tmp = tmp / "pwsh-tmp"
        pwsh_tmp.mkdir()
        empty_path = tmp / "empty-path"
        empty_path.mkdir()
        probe_calls = tmp / "probe-calls.log"

        archive = tmp / ASSET
        write_release_zip(
            archive,
            {
                "x0xd.exe": X0XD_EXE,
                "x0x.exe": self.release_x0x_exe(archive_probe_delegates),
            },
        )
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if callable(manifest):
            manifest = manifest(digest)
        signature = self.sign(manifest, tmp, secret)
        served_manifest = manifest
        if served_manifest_override is not None:
            if callable(served_manifest_override):
                served_manifest_override = served_manifest_override(digest)
            served_manifest = served_manifest_override
        (release_dir / ASSET).write_bytes(archive.read_bytes())
        (release_dir / f"{ASSET}.sha256").write_text(f"{digest}  {ASSET}\n", encoding="utf-8")
        if "release-manifest.json" not in missing:
            (release_dir / "release-manifest.json").write_bytes(served_manifest)
        if "release-manifest.json.sig" not in missing:
            (release_dir / "release-manifest.json.sig").write_bytes(signature)
        if not use_version_param and pinned_tag is None:
            api_file = tmp / "web" / "api" / "repos" / "saorsa-labs" / "x0x" / "releases" / "latest"
            api_file.parent.mkdir(parents=True, exist_ok=True)
            api_file.write_text(f'{{"tag_name": "{TAG}"}}\n', encoding="utf-8")

        with serve_release_directory(tmp / "web") as port:
            script = install_script().read_text(encoding="utf-8")
            patched = script.replace("https://github.com/", f"http://127.0.0.1:{port}/gh/")
            if not use_version_param:
                patched = patched.replace(
                    "https://api.github.com/", f"http://127.0.0.1:{port}/api/"
                )
            if pinned_tag is not None:
                patched = patched.replace("@X0X_INSTALL_TAG@", pinned_tag, 1)
            # $Repo stays a PowerShell variable in the patched text; only
            # check that the real download bases were swapped.
            if "https://github.com/" in patched or f"http://127.0.0.1:{port}/gh/" not in patched:
                raise AssertionError("failed to patch the install.ps1 download base URL")
            if not use_version_param and "https://api.github.com/" in patched:
                raise AssertionError("failed to patch the install.ps1 API base URL")
            script_path = tmp / "install.ps1"
            script_path.write_text(patched, encoding="utf-8")

            env = os.environ.copy()
            for name in ("TMP", "TEMP", "TMPDIR"):
                env[name] = str(pwsh_tmp)
            env.update(
                {
                    "PROBE_CALLS": str(probe_calls),
                    # pwsh on the GitHub runner renders errors with ANSI
                    # colour even when stderr is a pipe; the escapes land
                    # inside wrapped throw messages and split the needles.
                    # NO_COLOR sets $PSStyle.OutputRendering to PlainText.
                    "NO_COLOR": "1",
                    # An empty PATH keeps host gpg out of the script: the GPG
                    # branch downloads files this fake release does not
                    # carry. The probe exes run by absolute path.
                    "PATH": str(empty_path),
                    # Windows-only locations the script probes for Gpg4win;
                    # defined so Join-Path never sees a null under unix pwsh.
                    "LOCALAPPDATA": str(tmp / "localappdata"),
                    "ProgramFiles": str(tmp / "windows-dirs"),
                    "ProgramFiles(x86)": str(tmp / "windows-dirs"),
                }
            )
            for name in [n for n in env if n.lower() in ("http_proxy", "https_proxy", "all_proxy")]:
                del env[name]

            argv = [
                self.pwsh,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(script_path),
            ]
            if version_arg is not None:
                argv += ["-Version", version_arg]
            elif use_version_param:
                argv += ["-Version", TAG]
            argv += ["-InstallDir", str(bindir)]
            argv += list(extra_args)
            result = subprocess.run(
                argv,
                cwd=str(tmp),
                env=env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=120,
            )
        return result.returncode, result.stdout + result.stderr, bindir, probe_calls

    @staticmethod
    def flat(output: str) -> str:
        """Remove ANSI escapes, then collapse whitespace and the `|` gutters
        of pwsh's error display: long throw messages wrap across lines, so
        needles must not depend on where the wrap falls. No needle contains
        a pipe. The escape strip backs up NO_COLOR for pwsh builds that
        colour their output anyway."""
        return " ".join(ANSI_ESCAPE.sub("", output).replace("|", " ").split())

    def assert_refused(
        self,
        rc: int,
        output: str,
        bindir: Path,
        probe_calls: Path,
        *needles: str,
        probe_log: list[str] | None = None,
    ) -> None:
        """A refusal: nothing installed, and the probe-calls log equals
        `probe_log` (default: no probe call at all, as the shell suite)."""
        self.assertNotEqual(rc, 0, output)
        for needle in needles:
            self.assertIn(needle, self.flat(output))
        self.assertNotIn("Installed:", output)
        self.assertFalse((bindir / "x0x.exe").exists())
        self.assertFalse((bindir / "x0xd.exe").exists())
        calls = probe_calls.read_text(encoding="utf-8").splitlines() if probe_calls.exists() else []
        self.assertEqual(calls, probe_log if probe_log is not None else [])

    def test_good_signed_manifest_installs(self) -> None:
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(tmp, good_manifest)
            self.assertEqual(rc, 0, output)
            self.assertIn("Manifest version 0.48.0 (stable) matches v0.48.0", self.flat(output))
            self.assertIn("ML-DSA-65 manifest signature verified", output)
            self.assertNotIn("by the installed x0x.exe", output)
            self.assertIn("Installed:", output)
            self.assertTrue((bindir / "x0x.exe").exists())
            self.assertTrue((bindir / "x0xd.exe").exists())
            calls = probe_calls.read_text(encoding="utf-8").splitlines() if probe_calls.exists() else []
            self.assertEqual(calls, ["probe"])

    def test_manifest_version_differs_from_tag(self) -> None:
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                lambda digest: manifest_bytes(
                    digest, target=WINDOWS_TARGET, version="0.47.0", channel="stable"
                ),
            )
            self.assert_refused(rc, output, bindir, probe_calls, "but release v0.48.0 was requested")

    def test_pre_channel_manifest_installs_as_stable(self) -> None:
        # Mirrors the shell suite: a signed manifest with NO channel key is
        # the pre-#1558 legacy stable shape (every release up to v0.48.1)
        # and installs with a printed note; an empty or non-stable channel
        # VALUE is still refused (the two tests below).
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                lambda digest: manifest_bytes(
                    digest, target=WINDOWS_TARGET, version="0.48.0", channel=None
                ),
            )
            self.assertEqual(rc, 0, output)
            self.assertIn("Manifest predates the channel field", self.flat(output))
            self.assertIn("Manifest version 0.48.0 (stable) matches v0.48.0", self.flat(output))
            self.assertIn("Installed:", output)
            self.assertTrue((bindir / "x0x.exe").exists())

    def test_manifest_empty_channel_is_refused(self) -> None:
        # The channel KEY present with an empty value is not the legacy
        # shape; it stays a refusal.
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                lambda digest: manifest_bytes(
                    digest, target=WINDOWS_TARGET, version="0.48.0", channel=""
                ),
            )
            self.assert_refused(
                rc, output, bindir, probe_calls, "missing its version or channel"
            )

    def test_manifest_channel_not_stable(self) -> None:
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                lambda digest: manifest_bytes(
                    digest, target=WINDOWS_TARGET, version="0.48.0", channel="prerelease"
                ),
            )
            self.assert_refused(
                rc, output, bindir, probe_calls, "stable, non-prerelease releases only"
            )

    def test_manifest_is_prerelease(self) -> None:
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                lambda digest: manifest_bytes(
                    digest, target=WINDOWS_TARGET, version="0.48.0-rc1", channel="stable"
                ),
            )
            self.assert_refused(
                rc, output, bindir, probe_calls, "stable, non-prerelease releases only"
            )

    def test_manifest_channel_must_match_case_sensitively(self) -> None:
        # The updater and install.sh compare the channel byte-for-byte;
        # PowerShell's -eq is case-insensitive by default, so "Stable" must
        # still be refused.
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                lambda digest: manifest_bytes(
                    digest, target=WINDOWS_TARGET, version="0.48.0", channel="Stable"
                ),
            )
            self.assert_refused(
                rc, output, bindir, probe_calls, "stable, non-prerelease releases only"
            )

    def test_latest_resolution_installs(self) -> None:
        # No -Version: the script resolves the tag itself through the GitHub
        # releases/latest API (patched to the fake origin), and the good
        # manifest for that tag installs.
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp, good_manifest, use_version_param=False
            )
            self.assertEqual(rc, 0, output)
            self.assertIn("Release: v0.48.0", output)
            self.assertIn("Manifest version 0.48.0 (stable) matches v0.48.0", self.flat(output))
            self.assertIn("Installed:", output)
            self.assertTrue((bindir / "x0x.exe").exists())
            self.assertTrue((bindir / "x0xd.exe").exists())
            calls = probe_calls.read_text(encoding="utf-8").splitlines() if probe_calls.exists() else []
            self.assertEqual(calls, ["probe"])

    def test_tampered_manifest_refused(self) -> None:
        # The manifest is signed, then different bytes are served: only the
        # ML-DSA signature can catch the swap. The release's own x0x.exe
        # extracts and runs, then rejects the tampered bytes.
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                good_manifest,
                served_manifest_override=lambda digest: good_manifest(digest).replace(
                    b'"timestamp": 0', b'"timestamp": 1'
                ),
            )
            self.assert_refused(
                rc,
                output,
                bindir,
                probe_calls,
                "ML-DSA manifest signature FAILED",
                probe_log=["probe"],
            )

    def test_signature_by_wrong_key_refused(self) -> None:
        # The manifest bytes are unchanged but signed by an unrelated key:
        # the release's own x0x.exe runs the check and rejects the key.
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                good_manifest,
                secret=self.keygen(tmp),
            )
            self.assert_refused(
                rc,
                output,
                bindir,
                probe_calls,
                "ML-DSA manifest signature FAILED",
                probe_log=["probe"],
            )

    def test_manifest_hash_mismatch_refused(self) -> None:
        # A correctly signed manifest that names another archive's hash is
        # refused by the binding, before extraction.
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp, lambda digest: manifest_bytes("4" * 64, target=WINDOWS_TARGET)
            )
            self.assert_refused(rc, output, bindir, probe_calls, "SHA-256 mismatch")

    def test_manifest_without_windows_target_refused(self) -> None:
        # A correctly signed manifest with no windows asset: the hash lookup
        # fails closed, before extraction.
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                lambda digest: manifest_bytes(
                    digest, target="x86_64-unknown-linux-gnu", version="0.48.0", channel="stable"
                ),
            )
            self.assert_refused(
                rc,
                output,
                bindir,
                probe_calls,
                "no archive_sha256 entry for x86_64-pc-windows-msvc",
            )

    def test_manifest_target_case_must_match(self) -> None:
        # Pins the -ceq case-sensitive target comparison from commit e9fce0c9:
        # a regression to -eq, which folds case, must stay red.
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                lambda digest: manifest_bytes(
                    digest, target="X86_64-PC-WINDOWS-MSVC", version="0.48.0", channel="stable"
                ),
            )
            self.assert_refused(
                rc,
                output,
                bindir,
                probe_calls,
                "no archive_sha256 entry for x86_64-pc-windows-msvc",
            )

    def test_missing_manifest_refused(self) -> None:
        # pwsh's error display for the failed download shows the status
        # code, not the URL, so the 404 is the visible cause.
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                good_manifest,
                missing=frozenset({"release-manifest.json"}),
            )
            self.assert_refused(rc, output, bindir, probe_calls, "404")

    def test_missing_signature_refused(self) -> None:
        # The signature download fails like the manifest one: the 404 is the
        # visible cause, and no release byte runs.
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                good_manifest,
                missing=frozenset({"release-manifest.json.sig"}),
            )
            self.assert_refused(rc, output, bindir, probe_calls, "404")

    def test_installed_verifier_launch_failure_stops_install(self) -> None:
        with scratch_directory() as tmp:

            def pre_install(bindir: Path) -> None:
                bindir.mkdir(parents=True, exist_ok=True)
                installed = bindir / "x0x.exe"
                installed.write_bytes(b"corrupt, not an executable\n")
                # Not executable: pwsh prints an OS error, leaves
                # $LASTEXITCODE null, and does not terminate.
                installed.chmod(0o644)
                (bindir / "x0xd.exe").write_bytes(b"dummy daemon\n")

            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                good_manifest,
                archive_probe_delegates=False,
                pre_install=pre_install,
            )
            self.assertNotEqual(rc, 0, output)
            self.assertIn("could not be launched to verify the manifest", self.flat(output))
            self.assertNotIn("Installed:", output)
            # The pre-existing binary is untouched, bytes and mode.
            installed = bindir / "x0x.exe"
            self.assertEqual(installed.read_bytes(), b"corrupt, not an executable\n")
            self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o644)
            self.assertEqual((bindir / "x0xd.exe").read_bytes(), b"dummy daemon\n")
            # The downloaded verifier never ran.
            calls = probe_calls.read_text(encoding="utf-8").splitlines() if probe_calls.exists() else []
            self.assertEqual(calls, [])

    def test_installed_verifier_refusal_blocks_install(self) -> None:
        with scratch_directory() as tmp:
            installed_probe = self.installed_probe_exe()

            def pre_install(bindir: Path) -> None:
                bindir.mkdir(parents=True, exist_ok=True)
                write_executable(bindir / "x0x.exe", installed_probe)

            rc, output, bindir, probe_calls = self.run_installer(
                tmp,
                good_manifest,
                secret=self.keygen(tmp),
                archive_probe_delegates=False,
                pre_install=pre_install,
            )
            self.assertNotEqual(rc, 0, output)
            self.assertIn("ML-DSA manifest signature FAILED", self.flat(output))
            self.assertNotIn("Installed:", output)
            # Nothing was installed over the existing binary, and the
            # downloaded verifier (lenient here) never ran.
            self.assertEqual((bindir / "x0x.exe").read_text(encoding="utf-8"), installed_probe)
            self.assertFalse((bindir / "x0xd.exe").exists())
            calls = probe_calls.read_text(encoding="utf-8").splitlines() if probe_calls.exists() else []
            self.assertEqual(calls, ["installed-probe"])

    def test_pre_probe_installed_exe_falls_back_to_release_exe(self) -> None:
        # Mirrors the shell suite's pre-probe fallback test: an installed
        # x0x.exe from before v0.46.5 rejects the probe argument with exit 2
        # (and never logs), so the installer warns and falls back to the
        # release's own x0x.exe for the check, then completes the install.
        with scratch_directory() as tmp:
            pre_probe = (
                "#!/bin/sh\n"
                'if [ "$1" = "--verify-release-manifest" ]; then\n'
                '    echo "error: unexpected argument" >&2\n'
                "    exit 2\n"
                "fi\n"
                "exit 0\n"
            )

            def pre_install(bindir: Path) -> None:
                bindir.mkdir(parents=True, exist_ok=True)
                write_executable(bindir / "x0x.exe", pre_probe)

            rc, output, bindir, probe_calls = self.run_installer(
                tmp, good_manifest, pre_install=pre_install
            )
            self.assertEqual(rc, 0, output)
            self.assertIn("predates v0.46.5", self.flat(output))
            self.assertIn("ML-DSA-65 manifest signature verified", output)
            self.assertNotIn("by the installed x0x.exe", output)
            self.assertIn("Installed:", output)
            self.assertTrue((bindir / "x0xd.exe").exists())
            # The good release replaces the pre-probe binary, and the
            # release's own x0x.exe did the verifying.
            self.assertNotEqual((bindir / "x0x.exe").read_text(encoding="utf-8"), pre_probe)
            calls = probe_calls.read_text(encoding="utf-8").splitlines() if probe_calls.exists() else []
            self.assertEqual(calls, ["probe"])


    def test_source_install_ps1_has_no_raw_main_url_and_single_placeholder(self) -> None:
        text = INSTALL_PS1.read_text(encoding="utf-8")
        self.assertNotIn("raw.githubusercontent.com", text)
        self.assertNotIn("| iex", text)
        self.assertEqual(text.count("@X0X_INSTALL_TAG@"), 1)

    def test_stamped_installer_uses_pinned_tag_without_latest_api(self) -> None:
        # Stamped copy: $PinnedTag = "v0.48.0". The fake server has no
        # releases/latest endpoint, so any API call would 404.
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp, good_manifest, pinned_tag=TAG, use_version_param=False
            )
            self.assertEqual(rc, 0, output)
            self.assertIn(f"Using release-pinned tag {TAG}", output)
            self.assertIn("Installed:", output)
            self.assertTrue((bindir / "x0x.exe").exists())

    def test_stamped_installer_allows_explicit_version_override(self) -> None:
        # Stamped with v0.47.0, but -Version v0.48.0 overrides: installs v0.48.0.
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp, good_manifest, pinned_tag="v0.47.0", version_arg=TAG
            )
            self.assertEqual(rc, 0, output)
            self.assertIn(f"Release: {TAG}", output)
            self.assertIn("Installed:", output)

    def test_stamped_installer_rejects_invalid_pinned_tag(self) -> None:
        for bad_tag in ("v0.48.0-rc.1", "main"):
            with self.subTest(bad_tag=bad_tag):
                with scratch_directory() as tmp:
                    rc, output, bindir, probe_calls = self.run_installer(
                        tmp, good_manifest, pinned_tag=bad_tag, use_version_param=False
                    )
                    self.assert_refused(rc, output, bindir, probe_calls, "Invalid pinned release tag")

    def test_invalid_version_param_rejected_before_download(self) -> None:
        invalid_versions = [
            "v0.48.0-rc.1", "V0.48.0", "v01.2.3",
            "../evil", "v0.48.0?x=1", "main",
        ]
        for bad in invalid_versions:
            with self.subTest(version=bad):
                with scratch_directory() as tmp:
                    rc, output, bindir, probe_calls = self.run_installer(
                        tmp, good_manifest, version_arg=bad
                    )
                    self.assert_refused(rc, output, bindir, probe_calls, "Invalid -Version")
                    self.assertNotIn("Downloading ", output)
                    self.assertFalse((bindir / "x0x.exe").exists())

    def test_version_param_without_v_prefix_accepted(self) -> None:
        # -Version 0.48.0 (no leading "v") normalizes to v0.48.0.
        with scratch_directory() as tmp:
            rc, output, bindir, probe_calls = self.run_installer(
                tmp, good_manifest, version_arg=TAG.lstrip("v")
            )
            self.assertEqual(rc, 0, output)
            self.assertIn(f"Release: {TAG}", output)
            self.assertIn("Installed:", output)
            self.assertTrue((bindir / "x0x.exe").exists())


ROOT_DIR = Path(__file__).resolve().parents[1]


class InstallPs1StartDefaultStaticTests(unittest.TestCase):
    """#2431: install.ps1 starts the daemon by default, like install.sh.

    Static checks, so they run on every platform even without pwsh.
    """

    def test_install_ps1_starts_by_default_with_nostart_opt_out(self) -> None:
        text = INSTALL_PS1.read_text(encoding="utf-8")
        self.assertIn("[switch]$NoStart", text)
        self.assertIn("[switch]$Start", text, "-Start stays accepted for compatibility")
        self.assertIn("$ShouldStart = -not $NoStart", text)
        self.assertIn("if ($ShouldStart) {", text)
        self.assertNotIn("if ($Start) {", text)
        self.assertNotIn("-Start did not start another", text)

    def test_install_ps1_rejects_stray_arguments_and_conflicting_switches(self) -> None:
        text = INSTALL_PS1.read_text(encoding="utf-8")
        self.assertIn("if ($ExtraArgs -and $ExtraArgs.Count -gt 0) {", text)
        self.assertIn("[CmdletBinding(PositionalBinding = $false)]", text)
        self.assertIn("ValueFromRemainingArguments = $true", text)
        self.assertIn("if ($Start -and $NoStart) {", text)

    def test_windows_installer_smoke_passes_nostart(self) -> None:
        workflow = (ROOT_DIR / ".github" / "workflows" / "integration.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "powershell -ExecutionPolicy Bypass -File scripts/install.ps1 -NoStart",
            workflow,
            "installer-smoke must not start a daemon on the Windows runner",
        )


@unittest.skipUnless(find_pwsh() is not None, "pwsh is required to exercise scripts/install.ps1")
class InstallPs1StartDefaultPwshTests(unittest.TestCase):
    # Reuse the fixture helpers without inheriting (and re-running) the
    # manifest verification cases.
    setUpClass = InstallPs1VerifyTests.__dict__["setUpClass"]
    run_installer = InstallPs1VerifyTests.run_installer
    release_x0x_exe = InstallPs1VerifyTests.release_x0x_exe
    installed_probe_exe = InstallPs1VerifyTests.installed_probe_exe
    sign = InstallPs1VerifyTests.sign
    keygen = InstallPs1VerifyTests.keygen
    flat = staticmethod(InstallPs1VerifyTests.flat)
    """#2431: start-default behaviour of the real install.ps1 under pwsh."""

    @staticmethod
    def recording_x0xd() -> str:
        """An x0xd.exe stand-in that records that the installer launched it.

        It exits at once, so the installer's health wait fails fast instead
        of polling; the tests only check whether a launch was attempted."""
        return '#!/bin/sh\nprintf \'%s\\n\' started >> "$X0XD_STARTS"\nexit 0\n'

    def run_case(
        self, tmp: Path, extra_args: tuple[str, ...]
    ) -> tuple[int, str, Path]:
        starts = tmp / "x0xd-starts.log"
        original = globals()["X0XD_EXE"]
        globals()["X0XD_EXE"] = self.recording_x0xd()
        os.environ["X0XD_STARTS"] = str(starts)
        # The start path resolves the data dir from %APPDATA% (Windows).
        os.environ["APPDATA"] = str(tmp / "appdata")
        try:
            rc, output, _bindir, _calls = self.run_installer(
                tmp, good_manifest, extra_args=extra_args
            )
        finally:
            globals()["X0XD_EXE"] = original
            os.environ.pop("X0XD_STARTS", None)
            os.environ.pop("APPDATA", None)
        return rc, output, starts

    def assert_start_attempted(self, output: str, starts: Path) -> None:
        self.assertIn("Installed:", output)
        # On a host that already runs an x0xd (a developer machine), the
        # start path stops at its already-running check instead of launching.
        entered = (
            "Starting:" in output
            or starts.exists()
            or "x0xd is already running" in output
        )
        self.assertTrue(
            entered,
            f"the installer did not enter the daemon start path:\n{output}",
        )

    def assert_not_started(self, rc: int, output: str, starts: Path) -> None:
        self.assertEqual(rc, 0, output)
        self.assertIn("Installed:", output)
        self.assertNotIn("Starting:", output)
        self.assertFalse(starts.exists(), "x0xd was launched despite -NoStart")
        self.assertIn("Start:  x0xd", output)

    def test_default_starts_daemon_after_install(self) -> None:
        with scratch_directory() as tmp:
            _rc, output, starts = self.run_case(tmp, ())
            self.assert_start_attempted(output, starts)

    def test_nostart_installs_without_starting(self) -> None:
        # On the old script -NoStart was an ignored positional argument, so
        # also pin that -NoStart is a declared switch.
        self.assertIn("[switch]$NoStart", install_script().read_text(encoding="utf-8"))
        with scratch_directory() as tmp:
            rc, output, starts = self.run_case(tmp, ("-NoStart",))
            self.assert_not_started(rc, output, starts)

    def test_start_switch_still_starts_daemon(self) -> None:
        with scratch_directory() as tmp:
            _rc, output, starts = self.run_case(tmp, ("-Start",))
            self.assert_start_attempted(output, starts)

    def test_start_and_nostart_together_exit_2_before_download(self) -> None:
        with scratch_directory() as tmp:
            rc, output, starts = self.run_case(tmp, ("-Start", "-NoStart"))
            self.assertEqual(rc, 2, output)
            self.assertIn("-Start and -NoStart cannot be combined", output)
            self.assertNotIn("Installed:", output)
            self.assertFalse(starts.exists())

    def assert_stray_rejected(
        self, tmp: Path, extra_args: tuple[str, ...], *, pass_version: bool = True
    ) -> None:
        starts = tmp / "x0xd-starts.log"
        rc, output, bindir, _calls = self.run_installer(
            tmp,
            good_manifest,
            extra_args=extra_args,
            use_version_param=pass_version,
        )
        self.assertEqual(rc, 2, output)
        self.assertIn("unexpected argument: unexpected", output)
        self.assertNotIn("Installed:", output)
        self.assertFalse((bindir / "x0x.exe").exists(), output)
        self.assertFalse(starts.exists())

    def test_stray_positional_argument_exits_2_before_download(self) -> None:
        with scratch_directory() as tmp:
            self.assert_stray_rejected(tmp, ("-NoStart", "unexpected"))

    def test_bare_stray_positional_argument_exits_2_before_download(self) -> None:
        # Without PositionalBinding = $false a lone word binds to -Version.
        with scratch_directory() as tmp:
            self.assert_stray_rejected(tmp, ("unexpected",), pass_version=False)


class InstallPs1ReleaseRedirectTests(unittest.TestCase):
    """Extract and run only the release-tag parser; nothing is installed."""

    def setUp(self) -> None:
        self.pwsh = find_pwsh()
        if self.pwsh is None:
            if os.environ.get("CI"):
                raise AssertionError("pwsh is required on CI runners")
            self.skipTest("pwsh is required")

    def test_location_header_to_tag(self) -> None:
        source = install_script().read_text(encoding="utf-8")
        start = source.index("function Get-ReleaseTagFromLocation")
        end = source.index("function Get-LatestReleaseRedirectLocation")
        base = "https://github.com/saorsa-labs/x0x/releases/tag/"
        cases = [
            (base + "v0.73.0", "v0.73.0"),
            (base + "v0.73.0/", "v0.73.0"),
            ("/saorsa-labs/x0x/releases/tag/v0.73.0/", "v0.73.0"),
            (base + "v0.73.0?from=latest", "v0.73.0"),
            (None, None),
            ("", None),
            ("https://github.com/saorsa-labs/x0x/releases", None),
            (base, None),
        ]
        import json
        with scratch_directory() as tmp:
            data = tmp / "cases.json"
            data.write_text(json.dumps([c[0] for c in cases]), encoding="utf-8")
            script = tmp / "parse.ps1"
            script.write_text(
                "$ErrorActionPreference = 'Stop'\n"
                + source[start:end]
                + "$cases = Get-Content -LiteralPath $args[0] -Raw | ConvertFrom-Json\n"
                + "foreach ($case in $cases) {\n"
                + "  $tag = Get-ReleaseTagFromLocation $case\n"
                + "  if ($null -eq $tag) { [Console]::WriteLine('<none>') } else { [Console]::WriteLine($tag) }\n"
                + "}\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                [self.pwsh, "-NoProfile", "-File", str(script), str(data)],
                capture_output=True, text=True, timeout=60,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines(),
            [expected if expected is not None else "<none>" for _, expected in cases],
        )

    def test_lookup_and_download_failures_are_plain_for_saved_script(self) -> None:
        source = install_script().read_text(encoding="utf-8")
        start = source.index("$InstallerRunsAsFile =")
        end = source.index("function Find-Gpg")
        helper = source[start:end]
        with scratch_directory() as tmp:
            script = tmp / "fail.ps1"
            for mode, body in (
                ("lookup", "Stop-Installer 'Could not find the latest x0x release.'"),
                ("download", "Get-Download 'https://example.invalid/file' 'unused'"),
            ):
                script.write_text(
                    "$ErrorActionPreference = 'Stop'\n"
                    "function Start-Sleep { param($Seconds) }\n"
                    "function Invoke-WebRequest { throw 'The remote server returned an error: (404) Not Found.' }\n"
                    + helper
                    + "try { " + body + " } finally { [Console]::WriteLine('cleanup') }\n",
                    encoding="utf-8",
                )
                with self.subTest(mode=mode):
                    saved = subprocess.run(
                        [self.pwsh, "-NoProfile", "-File", str(script)],
                        capture_output=True, text=True, timeout=60,
                    )
                    self.assertEqual(saved.returncode, 1, saved.stdout + saved.stderr)
                    self.assertIn("cleanup", saved.stdout)
                    self.assertIn("Error:", saved.stderr)
                    self.assertNotIn("FullyQualifiedErrorId", saved.stderr)
                    if mode == "download":
                        self.assertIn("404", saved.stderr)

                    # irm | iex must keep throwing and leave the caller running.
                    command = (
                        "try { Invoke-Expression (Get-Content -LiteralPath $env:X0X_TEST_SCRIPT -Raw) } "
                        "catch { [Console]::WriteLine('caught') }; [Console]::WriteLine('still running')"
                    )
                    env = os.environ.copy()
                    env["X0X_TEST_SCRIPT"] = str(script)
                    invoked = subprocess.run(
                        [self.pwsh, "-NoProfile", "-Command", command],
                        capture_output=True, text=True, timeout=60, env=env,
                    )
                    self.assertIn("caught", invoked.stdout, invoked.stdout + invoked.stderr)
                    self.assertIn("still running", invoked.stdout)


if __name__ == "__main__":
    unittest.main()
