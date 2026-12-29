#!/usr/bin/env python3
"""Focused regression tests for scripts/install.sh."""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_install_manifest_verify import build_installer_tools

ROOT = Path(__file__).resolve().parents[1]
INSTALL_SH = ROOT / "scripts" / "install.sh"
PLATFORM = "linux-x64-gnu"
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"


def installer_tools(tmp: Path) -> Path:
    """The PATH half next to each test's fake binaries: exactly the tools
    scripts/install.sh resolves from PATH (see
    test_install_manifest_verify.build_installer_tools) plus python3, which
    the fake sleep delegates to. Never /usr/bin or /bin wholesale: on a host
    with gpg there, the GPG branch of install.sh would demand .asc files
    the fake release does not serve and the install would die before the
    checks these tests pin (Greptile P1 on #1753)."""
    return build_installer_tools(tmp / "installer-tools", extra=("python3",))


def unsupervised_env() -> dict[str, str]:
    """Environment for a mock daemon that install.sh must see as unsupervised.
    A CI runner that is itself a systemd service exports INVOCATION_ID, and
    install.sh reads the daemon's own environment from /proc on Linux."""
    markers = ("INVOCATION_ID", "X0X_SUPERVISED")
    return {k: v for k, v in os.environ.items() if k not in markers}


def write_executable(path: Path, contents: str) -> None:
    path.write_text(contents, encoding="utf-8")
    path.chmod(0o755)


def fake_getconf(path: Path, glibc_version: str) -> None:
    write_executable(
        path / "getconf",
        f"""#!/usr/bin/env sh
case "$1" in
    GNU_LIBC_VERSION) echo "glibc {glibc_version}" ;;
    *) exit 1 ;;
esac
""",
    )


def fake_ldd(
    path: Path, output: str, exit_code: int = 0, *, to_stderr: bool = False
) -> None:
    redir = " >&2" if to_stderr else ""
    escaped = output.replace("'", "'\"'\"'")
    write_executable(
        path / "ldd",
        f"""#!/usr/bin/env sh
printf '%s'{redir} '{escaped}'
exit {exit_code}
""",
    )


def fake_uname(
    path: Path,
    os_name: str = "Linux",
    arch: str = "x86_64",
    glibc: str | None = "2.39",
) -> None:
    write_executable(
        path / "uname",
        f"""#!/usr/bin/env sh
case "$1" in
    -s) echo {os_name} ;;
    -m) echo {arch} ;;
    *) exit 1 ;;
esac
""",
    )
    if os_name == "Linux" and glibc is not None:
        fake_getconf(path, glibc)


def fake_x0x(path: Path, extra_env: dict[str, str] | None = None) -> None:
    """The release's x0x. The --verify-release-manifest probe answers as a
    genuine release binary would (verification itself is covered by
    tests/test_install_manifest_verify.py); every other call logs its args."""
    env_lines = "".join(f'{k}="{v}"\n' for k, v in (extra_env or {}).items())
    write_executable(
        path,
        f"""#!/usr/bin/env sh
{env_lines}if [ "$1" = "--verify-release-manifest" ]; then
    exit 0
fi
printf '%s\\n' "$*" >> "$XOX_CALLS"
""",
    )


def signed_release_files(
    archive: Path, target_triple: str = TARGET_TRIPLE
) -> dict[str, bytes]:
    """Downloads a fake release serves per URL: the archive, its sidecar
    checksum, a manifest whose target entry carries the archive's
    real SHA-256 (the signature is inert here; see fake_x0x), and the
    GitHub API reply naming the tag the manifest's version and channel
    match (the installer refuses a manifest that names another release)."""
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = json.dumps(
        {
            "schema_version": 1,
            "version": "0.48.0",
            "channel": "stable",
            "timestamp": 0,
            "assets": [
                {
                    "target": target_triple,
                    "archive_url": f"http://fixtures/{archive.name}",
                    "archive_sha256": digest,
                    "signature_url": f"http://fixtures/{archive.name}.sig",
                }
            ],
            "skill_url": "",
            "skill_sha256": "0" * 64,
        },
        indent=2,
    ).encode()
    return {
        archive.name: archive.read_bytes(),
        f"{archive.name}.sha256": f"{digest}  {archive.name}\n".encode(),
        "release-manifest.json": manifest,
        "release-manifest.json.sig": b"inert signature bytes",
        "latest.json": b'{"tag_name": "v0.48.0"}\n',
    }


def fake_curl_script(files_dir: Path, archive: Path, health_result: str) -> str:
    """One fake curl serving every release URL with the right bytes: the
    archive, its sidecar checksum, the signed-manifest pair and the
    latest-release API reply from files_dir. `health_result` is the
    fallback for API GETs."""
    return f"""#!/usr/bin/env sh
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
if [ -n "$HDR" ]; then
    case "$URL" in
        *github.com/*/releases/latest)
            LATEST_TAG=""
            if [ -f "{files_dir / 'latest.json'}" ]; then
                LATEST_TAG=$(awk -F '"' '/"tag_name"/ {{ print $4; exit }}' "{files_dir / 'latest.json'}")
            fi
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
        *api.github.com/repos/*releases/latest) cat "{files_dir / 'latest.json'}" > "$OUT"; exit 0 ;;
        *release-manifest.json.sig) cat "{files_dir / 'release-manifest.json.sig'}" > "$OUT"; exit 0 ;;
        *release-manifest.json) cat "{files_dir / 'release-manifest.json'}" > "$OUT"; exit 0 ;;
        *.sha256) cat "{files_dir / (archive.name + '.sha256')}" > "$OUT"; exit 0 ;;
        *) cat "{archive}" > "$OUT"; exit 0 ;;
    esac
fi
{health_result}
"""


class InstallShellAutostartTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_named_autostart_forwards_name_to_x0x(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin = tmp / "fake-bin"
            archive_dir = tmp / "archive" / f"x0x-{PLATFORM}"
            home = tmp / "home"
            data_home = tmp / "data"
            calls = tmp / "x0x-calls.log"
            daemon_calls = tmp / "x0xd-calls.log"
            systemctl_calls = tmp / "systemctl-calls.log"
            nohup_calls = tmp / "nohup-calls.log"
            unit_args_file = tmp / "unit-name.txt"
            archive = tmp / f"x0x-{PLATFORM}.tar.gz"

            fake_bin.mkdir()
            archive_dir.mkdir(parents=True)
            home.mkdir()

            fake_uname(fake_bin)

            write_executable(
                fake_bin / "nohup",
                f"""#!/usr/bin/env sh
printf '%s\\n' "$*" >> "{nohup_calls}"
exit 99
""",
            )

            write_executable(
                fake_bin / "systemctl",
                f"""#!/usr/bin/env sh
printf '%s\\n' "$*" >> "{systemctl_calls}"
case "$*" in
    "--user start x0xd")
        UNIT_NAME=$(cat "{unit_args_file}" 2>/dev/null || true)
        if [ -n "$UNIT_NAME" ]; then
            "$HOME/.local/bin/x0xd" --name "$UNIT_NAME"
        else
            "$HOME/.local/bin/x0xd"
        fi
        exit 0
        ;;
esac
exit 1
""",
            )

            write_executable(
                archive_dir / "x0xd",
                """#!/usr/bin/env sh
{
    printf '%s\\n' "$0"
    printf '%s\\n' "$#"
    for arg do
        printf '%s\\n' "$arg"
    done
} >> "$XOXD_CALLS"
NAME=""
while [ $# -gt 0 ]; do
    case "$1" in
        --name) shift; NAME="$1" ;;
    esac
    shift
done
if [ -n "$NAME" ]; then
    DIR="${XDG_DATA_HOME:-$HOME/.local/share}/x0x-$NAME"
else
    DIR="${XDG_DATA_HOME:-$HOME/.local/share}/x0x"
fi
mkdir -p "$DIR"
printf '%s' "7331" > "$DIR/instance.lock"
printf '%s\\n' "127.0.0.1:65535" > "$DIR/api.port"
""",
            )

            write_executable(
                archive_dir / "x0x",
                f"""#!/usr/bin/env sh
if [ "$1" = "--verify-release-manifest" ]; then
    exit 0
fi
printf '%s\\n' "$*" >> "$XOX_CALLS"
if [ "$1" = "--name" ] && [ "$3" = "autostart" ]; then
    printf '%s' "$2" > "{unit_args_file}"
fi
exit 0
""",
            )

            with tarfile.open(archive, "w:gz") as tar:
                tar.add(archive_dir / "x0xd", arcname=f"x0x-{PLATFORM}/x0xd")
                tar.add(archive_dir / "x0x", arcname=f"x0x-{PLATFORM}/x0x")

            files_dir = tmp / "files"
            files_dir.mkdir()
            for name, data in signed_release_files(archive).items():
                (files_dir / name).write_bytes(data)

            write_executable(
                fake_bin / "curl",
                fake_curl_script(
                    files_dir,
                    archive,
                    """case "$URL" in
    */health) printf '%s\\n' '{"ok":true}' ;;
    */agent) printf '%s\\n' '{}' ;;
    *) exit 1 ;;
esac
""",
                ),
            )

            env = os.environ.copy()
            env.update(
                {
                    "HOME": str(home),
                    "XDG_DATA_HOME": str(data_home),
                    "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
                    "TMPDIR": str(tmp),
                    "XOX_CALLS": str(calls),
                    "XOXD_CALLS": str(daemon_calls),
                }
            )

            result = subprocess.run(
                ["sh", str(INSTALL_SH), "--name", "alice", "--autostart"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
                timeout=20,
            )

            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertFalse(nohup_calls.exists(), "nohup must not run when autostart succeeds")
            self.assertEqual(
                calls.read_text(encoding="utf-8").splitlines(),
                ["--name alice autostart"],
            )
            calls = systemctl_calls.read_text(encoding="utf-8").splitlines()
            query = "--user show x0xd -p MainPID"
            self.assertIn(query, calls, "the unit must be checked after it starts")
            self.assertEqual(
                [call for call in calls if call != query],
                ["--user start x0xd"],
            )
            self.assertEqual(
                daemon_calls.read_text(encoding="utf-8").splitlines(),
                [str(home / ".local" / "bin" / "x0xd"), "2", "--name", "alice"],
            )
            self.assertIn("  PID:      7331\n", result.stdout)

    def test_invalid_name_with_option_text_is_rejected_before_launch(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            home = tmp / "home"
            data_home = tmp / "data"
            home.mkdir()

            env = os.environ.copy()
            env.update(
                {
                    "HOME": str(home),
                    "XDG_DATA_HOME": str(data_home),
                    "PATH": str(installer_tools(tmp)),
                    "TMPDIR": str(tmp),
                }
            )

            result = subprocess.run(
                ["sh", str(INSTALL_SH), "--name", "alice --api-port 12345"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
                timeout=20,
            )

            output = result.stderr + result.stdout
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("instance name must start with alphanumeric", output)
            self.assertNotIn("Downloading", output)

    def _run_flags_only(self, args: list[str]) -> tuple[subprocess.CompletedProcess, Path, Path]:
        """Run install.sh with fake curl/wget that record any call, so a
        test can prove nothing was downloaded or installed."""
        tmp = Path(tempfile.mkdtemp(dir=self._tmp.name))
        fake_bin = tmp / "fake-bin"
        home = tmp / "home"
        fetched = tmp / "fetched.log"
        fake_bin.mkdir(exist_ok=True)
        home.mkdir(exist_ok=True)
        fake_uname(fake_bin)
        write_executable(fake_bin / "sleep", "#!/usr/bin/env sh\nexit 0\n")
        for tool in ("curl", "wget"):
            write_executable(
                fake_bin / tool,
                f"""#!/usr/bin/env sh
printf '%s %s\\n' "{tool}" "$*" >> "{fetched}"
exit 1
""",
            )
        env = os.environ.copy()
        env.update(
            {
                "HOME": str(home),
                "XDG_DATA_HOME": str(tmp / "data"),
                "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
                "TMPDIR": str(tmp),
            }
        )
        result = subprocess.run(
            ["sh", str(INSTALL_SH), *args],
            cwd=ROOT,
            env=env,
            text=True,
            capture_output=True,
            timeout=20,
        )
        return result, fetched, home

    def test_help_prints_usage_and_installs_nothing(self) -> None:
        """#2426: --help and -h print usage on stdout, exit 0, fetch nothing."""
        for flag in ("--help", "-h"):
            with self.subTest(flag=flag):
                result, fetched, home = self._run_flags_only([flag])
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertIn("Usage: install.sh [OPTIONS]", result.stdout)
                for option in ("--name NAME", "--no-start", "--verify-only", "--autostart"):
                    self.assertIn(option, result.stdout)
                self.assertNotIn("x0x.md", result.stdout)
                self.assertFalse(fetched.exists(), fetched.read_text() if fetched.exists() else "")
                self.assertFalse((home / ".local" / "bin").exists())

    def test_unknown_option_exits_2_before_download(self) -> None:
        """#2426: a typo or unsupported flag exits 2 with usage on stderr,
        before any download, install or daemon start, even after a valid flag."""
        cases = (
            ["--dry-run"],
            ["--unknown-flag"],
            ["--typo=1"],
            ["--autostrat"],
            ["--no-start", "--bogus"],
            ["--name", "alice", "-x"],
            ["stray-positional"],
        )
        for args in cases:
            with self.subTest(args=args):
                result, fetched, home = self._run_flags_only(args)
                self.assertEqual(result.returncode, 2, result.stderr + result.stdout)
                self.assertIn(f"Error: unknown option: {args[-1]}", result.stderr)
                self.assertIn("Usage: install.sh [OPTIONS]", result.stderr)
                self.assertNotIn("Downloading", result.stdout + result.stderr)
                self.assertFalse(fetched.exists(), fetched.read_text() if fetched.exists() else "")
                self.assertFalse((home / ".local" / "bin").exists())

    def test_valid_options_still_reach_the_download(self) -> None:
        """#2426: known flags keep parsing; the run gets past argument
        handling to the release download (which the fake curl refuses)."""
        for args in (["--verify-only"], ["--no-start"], ["--name=alice", "--no-start"], ["--autostart", "--no-start"]):
            with self.subTest(args=args):
                result, fetched, _home = self._run_flags_only(args)
                self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
                self.assertNotIn("unknown option", result.stderr)
                self.assertIn("Error: could not find the latest x0x release", result.stderr)
                self.assertTrue(fetched.exists(), result.stderr + result.stdout)

    def test_missing_daemon_binary_fails_before_starting_stale_daemon(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin = tmp / "fake-bin"
            archive_dir = tmp / "archive" / f"x0x-{PLATFORM}"
            home = tmp / "home"
            data_home = tmp / "data"
            install_bin = home / ".local" / "bin"
            archive = tmp / f"x0x-{PLATFORM}.tar.gz"
            nohup_calls = tmp / "nohup-calls.log"

            fake_bin.mkdir()
            archive_dir.mkdir(parents=True)
            install_bin.mkdir(parents=True)

            fake_uname(fake_bin)

            write_executable(
                fake_bin / "nohup",
                """#!/usr/bin/env sh
printf '%s\\n' "$*" >> "$NOHUP_CALLS"
exit 0
""",
            )

            write_executable(
                fake_bin / "sleep",
                """#!/usr/bin/env sh
:
""",
            )

            fake_x0x(archive_dir / "x0x")

            stale_cli = """#!/usr/bin/env sh
exit 0
"""
            stale_daemon = """#!/usr/bin/env sh
printf '%s\\n' stale-daemon
"""
            write_executable(install_bin / "x0x", stale_cli)
            write_executable(install_bin / "x0xd", stale_daemon)

            with tarfile.open(archive, "w:gz") as tar:
                tar.add(archive_dir / "x0x", arcname=f"x0x-{PLATFORM}/x0x")

            files_dir = tmp / "files"
            files_dir.mkdir()
            for name, data in signed_release_files(archive).items():
                (files_dir / name).write_bytes(data)

            write_executable(fake_bin / "curl", fake_curl_script(files_dir, archive, "exit 1"))

            env = os.environ.copy()
            env.update(
                {
                    "HOME": str(home),
                    "XDG_DATA_HOME": str(data_home),
                    "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
                    "TMPDIR": str(tmp),
                    "NOHUP_CALLS": str(nohup_calls),
                }
            )

            result = subprocess.run(
                ["sh", str(INSTALL_SH)],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
                timeout=20,
            )

            output = result.stderr + result.stdout
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("release archive missing executable x0xd", output)
            self.assertNotIn("Installed:", output)
            self.assertNotIn("Starting:", output)
            self.assertFalse(nohup_calls.exists())
            self.assertEqual(
                (install_bin / "x0x").read_text(encoding="utf-8"),
                stale_cli,
            )
            self.assertEqual(
                (install_bin / "x0xd").read_text(encoding="utf-8"),
                stale_daemon,
            )

    def test_unhealthy_daemon_fails_install(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin = tmp / "fake-bin"
            archive_dir = tmp / "archive" / f"x0x-{PLATFORM}"
            home = tmp / "home"
            data_home = tmp / "data"
            archive = tmp / f"x0x-{PLATFORM}.tar.gz"

            fake_bin.mkdir()
            archive_dir.mkdir(parents=True)
            home.mkdir()

            fake_uname(fake_bin)

            write_executable(
                fake_bin / "sleep",
                """#!/usr/bin/env sh
python3 -c 'import time; time.sleep(0.01)'
""",
            )

            write_executable(
                archive_dir / "x0xd",
                """#!/usr/bin/env sh
DIR="${XDG_DATA_HOME:-$HOME/.local/share}/x0x"
mkdir -p "$DIR"
printf '%s\\n' "127.0.0.1:65535" > "$DIR/api.port"
""",
            )

            fake_x0x(archive_dir / "x0x")

            with tarfile.open(archive, "w:gz") as tar:
                tar.add(archive_dir / "x0xd", arcname=f"x0x-{PLATFORM}/x0xd")
                tar.add(archive_dir / "x0x", arcname=f"x0x-{PLATFORM}/x0x")

            files_dir = tmp / "files"
            files_dir.mkdir()
            for name, data in signed_release_files(archive).items():
                (files_dir / name).write_bytes(data)

            write_executable(fake_bin / "curl", fake_curl_script(files_dir, archive, "exit 7"))

            env = os.environ.copy()
            env.update(
                {
                    "HOME": str(home),
                    "XDG_DATA_HOME": str(data_home),
                    "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
                    "TMPDIR": str(tmp),
                }
            )

            result = subprocess.run(
                ["sh", str(INSTALL_SH)],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
                timeout=20,
            )

            output = result.stderr + result.stdout
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("Timeout waiting for healthy daemon", output)
            self.assertNotIn("x0x is running", output)



HEALTH_JSON = (
    '{"ok":true,"status":"healthy","version":"0.48.0","peers":0,"send_ready_peers":0,'
    '"uptime_secs":0,"verdict":{"verdict":"healthy","reasons":[],"inputs":{"peers":{"state":"ok"}}},'
    '"identity":{"state":"ok","agent":true,"machine":true,"user_present":false}}'
)
INTRO_JSON = (
    '{"ok":true,"agent_id":"a0cea267dbf5520e35c7f3d6941f55fc881f0f3653c8a047ef2b5e930436d4a1",'
    '"display_name":null,"identity_words":"old tradition ground retain",'
    '"services":[{"name":"presence","description":"Online, offline","min_trust":"unknown"}]}'
)
AGENT_JSON = '{"ok":true,"agent_public_key":"' + "5f25f0f3" * 400 + '"}'


class InstallShellSummaryTests(unittest.TestCase):
    """S3 and S6 (fresh-install test, 10 Dec 2026): the end of a successful
    install printed the raw /health and /agent JSON (about 6 KB of keys),
    PATH advice in the middle, and `Try: x0x gui`, which fails until PATH is
    fixed. Every run here is a dry run: fake curl, fake daemon, temp HOME."""

    def run_install(
        self,
        tmp: Path,
        args: list[str],
        extra_env: dict[str, str] | None = None,
        answer: str | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], Path]:
        fake_bin = tmp / "fake-bin"
        archive_dir = tmp / "archive" / f"x0x-{PLATFORM}"
        home = tmp / "home"
        archive = tmp / f"x0x-{PLATFORM}.tar.gz"
        fake_bin.mkdir()
        archive_dir.mkdir(parents=True)
        home.mkdir()
        fake_uname(fake_bin)
        write_executable(
            archive_dir / "x0xd",
            """#!/usr/bin/env sh
NAME=""
while [ $# -gt 0 ]; do
    case "$1" in
        --name) shift; NAME="$1" ;;
    esac
    shift
done
DIR="${XDG_DATA_HOME:-$HOME/.local/share}/x0x${NAME:+-$NAME}"
mkdir -p "$DIR"
printf '%s\\n' "127.0.0.1:65535" > "$DIR/api.port"
printf '%s' "test-token" > "$DIR/api-token"
""",
        )
        fake_x0x(archive_dir / "x0x")
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(archive_dir / "x0xd", arcname=f"x0x-{PLATFORM}/x0xd")
            tar.add(archive_dir / "x0x", arcname=f"x0x-{PLATFORM}/x0x")
        files_dir = tmp / "files"
        files_dir.mkdir()
        for name, data in signed_release_files(archive).items():
            (files_dir / name).write_bytes(data)
        for name, body in (
            ("health.json", HEALTH_JSON),
            ("intro.json", INTRO_JSON),
            ("agent.json", AGENT_JSON),
        ):
            (files_dir / name).write_text(body + "\n", encoding="utf-8")
        write_executable(
            fake_bin / "curl",
            fake_curl_script(
                files_dir,
                archive,
                f"""case "$URL" in
    */health) cat "{files_dir / 'health.json'}" ;;
    */introduction) cat "{files_dir / 'intro.json'}" ;;
    */agent) cat "{files_dir / 'agent.json'}" ;;
    *) exit 1 ;;
esac
""",
            ),
        )
        env = os.environ.copy()
        env.update(
            {
                "HOME": str(home),
                "XDG_DATA_HOME": str(tmp / "data"),
                "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
                "TMPDIR": str(tmp),
                "XOX_CALLS": str(tmp / "x0x-calls.log"),
                "SHELL": "/bin/zsh",
            }
        )
        env.pop("ZDOTDIR", None)
        env.update(extra_env or {})
        if answer is not None:
            result = self.run_on_tty(args, env, answer)
            self.assertEqual(result.returncode, 0, result.stdout)
            return result, home
        result = subprocess.run(
            ["sh", str(INSTALL_SH), *args],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return result, home

    def run_on_tty(
        self, args: list[str], env: dict[str, str], answer: str
    ) -> subprocess.CompletedProcess[str]:
        """Run the installer with a pseudo-terminal as its controlling
        terminal, stdout and /dev/tty, and type `answer` at the PATH prompt."""
        import fcntl
        import pty
        import select
        import termios

        master, slave = pty.openpty()

        def take_tty() -> None:
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        proc = subprocess.Popen(
            ["sh", str(INSTALL_SH), *args],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=slave,
            stderr=slave,
            preexec_fn=take_tty,
        )
        os.close(slave)
        output = b""
        answered = False
        while True:
            ready, _, _ = select.select([master], [], [], 20)
            if not ready:
                proc.kill()
                self.fail(f"installer stalled: {output.decode(errors='replace')}")
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            output += chunk
            if not answered and b"[y/N] " in output:
                os.write(master, answer.encode() + b"\n")
                answered = True
        os.close(master)
        code = proc.wait(timeout=20)
        text = output.decode(errors="replace").replace("\r\n", "\n")
        self.assertTrue(answered, f"no PATH prompt on a terminal: {text}")
        return subprocess.CompletedProcess(args, code, text, "")

    def test_yes_at_the_prompt_appends_the_path_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            result, home = self.run_install(Path(tmpdir), [], answer="y")
            rc = home / ".zshrc"
            self.assertIn(f"Added to {rc}.", result.stdout)
            self.assertEqual(
                rc.read_text(encoding="utf-8"),
                '\n# Added by the x0x installer\nexport PATH="$HOME/.local/bin:$PATH"\n',
            )

    def test_unwritable_rc_file_warns_and_the_install_still_succeeds(self) -> None:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root can write a read-only file")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            zdot = tmp / "zdot"
            zdot.mkdir()
            rc = zdot / ".zshrc"
            rc.write_text("# user settings\n", encoding="utf-8")
            rc.chmod(0o444)
            try:
                result, _ = self.run_install(tmp, [], {"ZDOTDIR": str(zdot)}, answer="y")
            finally:
                rc.chmod(0o644)
            self.assertIn(f"Warning: could not write to {rc}", result.stdout)
            self.assertEqual(rc.read_text(encoding="utf-8"), "# user settings\n")

    def test_the_default_answer_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            result, home = self.run_install(Path(tmpdir), [], answer="")
            self.assertFalse((home / ".zshrc").exists())
            self.assertIn(f"To keep it, add that line to {home}/.zshrc.", result.stdout)

    def test_summary_replaces_the_json_dump(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            result, home = self.run_install(Path(tmpdir), ["--name", "fresh"])
            out = result.stdout
            self.assertIn(
                "  Agent:    a0cea267dbf5520e35c7f3d6941f55fc881f0f3653c8a047ef2b5e930436d4a1\n",
                out,
            )
            self.assertIn("  Identity: old tradition ground retain\n", out)
            self.assertIn("  Version:  0.48.0\n", out)
            self.assertIn("  Peers:    0 (still connecting", out)
            self.assertNotIn("5f25f0f3", out, "no key material")
            self.assertNotIn('{"ok"', out, "no raw JSON")
            self.assertNotIn("Health:", out)
            cli = f"{home}/.local/bin/x0x --name fresh"
            self.assertIn(f"  {cli} gui ", out, "Try hints use the full path and the name")
            self.assertIn(f"  Details:  {cli} health", out)

    def test_path_advice_comes_last_and_nothing_is_written_without_a_tty(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            result, home = self.run_install(Path(tmpdir), [])
            lines = result.stdout.rstrip("\n").splitlines()
            advice = lines.index(
                "x0x is not on your PATH yet. To use plain 'x0x' in this shell, run:"
            )
            self.assertGreater(advice, lines.index("Try:"), "PATH advice follows the hints")
            self.assertIn('    export PATH="$HOME/.local/bin:$PATH"', lines[advice:])
            self.assertEqual(lines[-1], f"To keep it, add that line to {home}/.zshrc.")
            self.assertFalse((home / ".zshrc").exists(), "no prompt, so no rc write")

    def test_no_path_advice_when_bin_is_on_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            home_bin = tmp / "home" / ".local" / "bin"
            path = f"{tmp / 'fake-bin'}{os.pathsep}{home_bin}{os.pathsep}{tmp / 'installer-tools'}"
            result, _ = self.run_install(tmp, [], {"PATH": path})
            self.assertNotIn("not on your PATH", result.stdout)
            self.assertTrue(result.stdout.rstrip().endswith("Docs: https://github.com/saorsa-labs/x0x"))

    def test_existing_rc_entry_is_recognised(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            zdot = tmp / "zdot"
            zdot.mkdir()
            rc = zdot / ".zshrc"
            rc.write_text('export PATH="$HOME/.local/bin:$PATH"\n', encoding="utf-8")
            result, _ = self.run_install(tmp, [], {"ZDOTDIR": str(zdot)})
            self.assertIn(f"{rc} already mentions ~/.local/bin", result.stdout)
            self.assertEqual(rc.read_text(encoding="utf-8").count(".local/bin"), 1)

    def test_no_start_hint_uses_the_full_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            result, home = self.run_install(Path(tmpdir), ["--no-start"])
            self.assertIn(f"Start it later with: {home}/.local/bin/x0x start", result.stdout)
            self.assertIn("not on your PATH", result.stdout)



def shell_rc_file(os_name: str, shell: str, home: Path) -> str:
    """Run install.sh's shell_rc_file() on its own, with OS and SHELL set,
    so the per-platform choice is tested without a whole fake install."""
    text = INSTALL_SH.read_text(encoding="utf-8")
    start = text.index("shell_rc_file() {")
    end = text.index("\n}\n", start) + 3
    script = f'{text[start:end]}\nOS="$1"\nshell_rc_file\n'
    result = subprocess.run(
        ["sh", "-c", script, "sh", os_name],
        env={"HOME": str(home), "SHELL": shell, "PATH": os.environ["PATH"]},
        text=True,
        capture_output=True,
        timeout=10,
        check=True,
    )
    return result.stdout.strip()


class InstallShellRcFileTests(unittest.TestCase):
    """Review on #2400: on macOS, bash login shells read only the first of
    ~/.bash_profile, ~/.bash_login and ~/.profile. Creating ~/.bash_profile
    when only ~/.profile exists would silently drop the user's ~/.profile."""

    def test_macos_bash_appends_to_an_existing_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home = Path(tmpdir)
            (home / ".profile").write_text("export A=1\n", encoding="utf-8")
            self.assertEqual(shell_rc_file("Darwin", "/bin/bash", home), f"{home}/.profile")

    def test_macos_bash_prefers_the_file_bash_reads_first(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home = Path(tmpdir)
            for name in (".profile", ".bash_login", ".bash_profile"):
                (home / name).write_text("", encoding="utf-8")
            self.assertEqual(
                shell_rc_file("Darwin", "/bin/bash", home), f"{home}/.bash_profile"
            )
            (home / ".bash_profile").unlink()
            self.assertEqual(shell_rc_file("Darwin", "/bin/bash", home), f"{home}/.bash_login")

    def test_macos_bash_with_no_startup_file_uses_bash_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home = Path(tmpdir)
            self.assertEqual(
                shell_rc_file("Darwin", "/bin/bash", home), f"{home}/.bash_profile"
            )

    def test_linux_bash_uses_bashrc(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home = Path(tmpdir)
            (home / ".profile").write_text("", encoding="utf-8")
            self.assertEqual(shell_rc_file("Linux", "/bin/bash", home), f"{home}/.bashrc")


def run_path_advice(os_name: str, shell: str, home: Path) -> str:
    """Run install.sh's path_advice() (with shell_rc_file() and the #2699
    helper) on its own, with OS, SHELL, HOME and BIN set and ~/.local/bin
    absent from PATH, so the advice text is tested without a fake install.
    Stdout is a pipe, so there is never a terminal prompt."""
    text = INSTALL_SH.read_text(encoding="utf-8")
    start = text.index("shell_rc_file() {")
    end = text.index("\n}\n", text.index("path_advice() {")) + 3
    script = f'{text[start:end]}\nOS="$1"\npath_advice\n'
    result = subprocess.run(
        ["sh", "-c", script, "sh", os_name],
        env={
            "HOME": str(home),
            "SHELL": shell,
            "PATH": os.environ["PATH"],
            "BIN": str(home / ".local" / "bin"),
        },
        text=True,
        capture_output=True,
        timeout=10,
        check=True,
    )
    return result.stdout


UBUNTU_PROFILE = (
    '# ~/.profile: executed by the command interpreter for login shells.\n'
    'if [ -d "$HOME/.local/bin" ] ; then\n'
    '    PATH="$HOME/.local/bin:$PATH"\n'
    "fi\n"
)
UBUNTU_BASHRC = "case $- in\n    *i*) ;;\n    *) return;;\nesac\n"


class InstallPathAdviceLinuxBashTests(unittest.TestCase):
    """#2699: on Linux bash, when the login startup file already adds
    ~/.local/bin, the installer must not advise appending the PATH line to
    ~/.bashrc, which non-interactive shells never read to the end."""

    EXPORT = '    export PATH="$HOME/.local/bin:$PATH"'

    def test_linux_bash_profile_with_local_bin_does_not_advise_bashrc(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home = Path(tmpdir)
            (home / ".profile").write_text(UBUNTU_PROFILE, encoding="utf-8")
            (home / ".bashrc").write_text(UBUNTU_BASHRC, encoding="utf-8")
            out = run_path_advice("Linux", "/bin/bash", home)
            self.assertIn(self.EXPORT, out)
            self.assertIn("A new login shell will find x0x", out)
            self.assertIn("This shell still needs the export above.", out)
            self.assertNotIn(".bashrc", out)
            self.assertNotIn("To keep it, add that line", out)
            self.assertEqual(
                (home / ".bashrc").read_text(encoding="utf-8"), UBUNTU_BASHRC
            )

    def test_linux_bash_without_profile_local_bin_still_names_bashrc(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home = Path(tmpdir)
            (home / ".profile").write_text("export A=1\n", encoding="utf-8")
            out = run_path_advice("Linux", "/bin/bash", home)
            self.assertIn(f"To keep it, add that line to {home}/.bashrc.", out)
            self.assertNotIn("new login shell", out)

    def test_linux_bash_with_no_profile_still_names_bashrc(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home = Path(tmpdir)
            out = run_path_advice("Linux", "/bin/bash", home)
            self.assertIn(f"To keep it, add that line to {home}/.bashrc.", out)

    def test_linux_bash_profile_shadowed_by_bash_profile_without_local_bin(self) -> None:
        # bash login shells read ~/.bash_profile instead of ~/.profile, so a
        # ~/.profile entry does not help when ~/.bash_profile lacks it.
        with tempfile.TemporaryDirectory() as tmpdir:
            home = Path(tmpdir)
            (home / ".profile").write_text(UBUNTU_PROFILE, encoding="utf-8")
            (home / ".bash_profile").write_text("export A=1\n", encoding="utf-8")
            out = run_path_advice("Linux", "/bin/bash", home)
            self.assertIn(f"To keep it, add that line to {home}/.bashrc.", out)
            self.assertNotIn("new login shell", out)

    def test_linux_zsh_path_advice_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home = Path(tmpdir)
            (home / ".profile").write_text(UBUNTU_PROFILE, encoding="utf-8")
            out = run_path_advice("Linux", "/usr/bin/zsh", home)
            self.assertIn(f"To keep it, add that line to {home}/.zshrc.", out)
            self.assertNotIn("new login shell", out)

    def test_macos_bash_path_advice_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home = Path(tmpdir)
            (home / ".profile").write_text(UBUNTU_PROFILE, encoding="utf-8")
            out = run_path_advice("Darwin", "/bin/bash", home)
            self.assertIn(f"{home}/.profile already mentions ~/.local/bin", out)
            self.assertNotIn("new login shell", out)

    def test_bin_already_on_path_prints_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home = Path(tmpdir)
            (home / ".profile").write_text(UBUNTU_PROFILE, encoding="utf-8")
            text = INSTALL_SH.read_text(encoding="utf-8")
            start = text.index("shell_rc_file() {")
            end = text.index("\n}\n", text.index("path_advice() {")) + 3
            script = f'{text[start:end]}\nOS=Linux\npath_advice\n'
            bin_dir = home / ".local" / "bin"
            result = subprocess.run(
                ["sh", "-c", script],
                env={
                    "HOME": str(home),
                    "SHELL": "/bin/bash",
                    "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                    "BIN": str(bin_dir),
                },
                text=True,
                capture_output=True,
                timeout=10,
                check=True,
            )
            self.assertEqual(result.stdout, "")


MACOS_PLATFORM = "macos-arm64"
MACOS_TARGET_TRIPLE = "aarch64-apple-darwin"
TRUSTED_APPLE_TEAM_ID = "2CXD4KLQZG"


class InstallShellMacosCodesignTests(unittest.TestCase):
    """#2426: on macOS (Darwin), verify Developer ID code signatures for
    Saorsa Labs' pinned Team ID before executing or installing binaries,
    giving fresh macOS installs an anchor that does not require gpg."""

    def _run_macos_install(
        self,
        tmp: Path,
        args: list[str],
        *,
        codesign_script: str | None,
        installed_x0x_script: str | None = None,
        installed_x0xd_script: str | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], Path, Path, Path]:
        fake_bin = tmp / "fake-bin"
        archive_dir = tmp / "archive" / f"x0x-{MACOS_PLATFORM}"
        home = tmp / "home"
        install_bin = home / ".local" / "bin"
        archive = tmp / f"x0x-{MACOS_PLATFORM}.tar.gz"
        order_log = tmp / "order.log"
        probe_calls = tmp / "probe-calls.log"

        fake_bin.mkdir(parents=True, exist_ok=True)
        archive_dir.mkdir(parents=True, exist_ok=True)
        install_bin.mkdir(parents=True, exist_ok=True)

        fake_uname(fake_bin, os_name="Darwin", arch="arm64")
        write_executable(fake_bin / "sleep", "#!/usr/bin/env sh\nexit 0\n")

        if codesign_script is not None:
            write_executable(fake_bin / "codesign", codesign_script)

        if installed_x0x_script is not None:
            write_executable(install_bin / "x0x", installed_x0x_script)
        if installed_x0xd_script is not None:
            write_executable(install_bin / "x0xd", installed_x0xd_script)

        write_executable(
            archive_dir / "x0x",
            f"""#!/usr/bin/env sh
if [ "$1" = "--verify-release-manifest" ]; then
    printf '%s\\n' "probe" >> "{probe_calls}"
    printf '%s\\n' "probe:x0x" >> "{order_log}"
    exit 0
fi
printf '%s\\n' "$*" >> "{tmp / 'x0x-calls.log'}"
""",
        )
        write_executable(
            archive_dir / "x0xd",
            "#!/usr/bin/env sh\nexit 0\n",
        )

        with tarfile.open(archive, "w:gz") as tar:
            tar.add(archive_dir / "x0xd", arcname=f"x0x-{MACOS_PLATFORM}/x0xd")
            tar.add(archive_dir / "x0x", arcname=f"x0x-{MACOS_PLATFORM}/x0x")

        files_dir = tmp / "files"
        files_dir.mkdir(parents=True, exist_ok=True)
        for name, data in signed_release_files(
            archive, target_triple=MACOS_TARGET_TRIPLE
        ).items():
            (files_dir / name).write_bytes(data)

        write_executable(
            fake_bin / "curl",
            fake_curl_script(files_dir, archive, "exit 1"),
        )

        env = os.environ.copy()
        env.update(
            {
                "HOME": str(home),
                "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
                "TMPDIR": str(tmp),
                "ORDER_LOG": str(order_log),
            }
        )

        result = subprocess.run(
            ["sh", str(INSTALL_SH), *args],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=True,
            timeout=20,
        )
        return result, install_bin, order_log, probe_calls

    def _stub_codesign(
        self,
        reject_targets: dict[str, tuple[int, str, str]] | None = None,
    ) -> str:
        """Stub macOS `codesign` enforcing --verify --deep --strict with a
        Developer ID requirement pinning TRUSTED_APPLE_TEAM_ID."""
        reject_cases = []
        for target_name, (code, dvv_out, err_msg) in (reject_targets or {}).items():
            dvv_lines = "\n".join(
                f'            printf "%s\\n" "{line}" >&2'
                for line in dvv_out.splitlines()
            )
            reject_cases.append(
                f'    "{target_name}")\n'
                f'        if [ "$MODE" = "dvv" ]; then\n'
                f"{dvv_lines}\n"
                f"        else\n"
                f'            printf "%s\\n" "{err_msg}" >&2\n'
                f"        fi\n"
                f"        exit {code}\n"
                f"        ;;\n"
            )
        reject_block = "".join(reject_cases)
        return f"""#!/usr/bin/env sh
MODE=""
VERIFY_DEEP=false
VERIFY_STRICT=false
REQ=""
TARGET=""
for arg in "$@"; do
    case "$arg" in
        --verify) MODE="verify" ;;
        --deep) VERIFY_DEEP=true ;;
        --strict) VERIFY_STRICT=true ;;
        -R=*) REQ="${{arg#-R=}}" ;;
        -dvv|-dv|-d) MODE="dvv" ;;
        -*) ;;
        *) TARGET="$arg" ;;
    esac
done
BASE="${{TARGET##*/}}"
if [ "$MODE" = "verify" ]; then
    [ "$VERIFY_DEEP" = true ] || {{ echo "missing --deep" >&2; exit 2; }}
    [ "$VERIFY_STRICT" = true ] || {{ echo "missing --strict" >&2; exit 2; }}
    case "$REQ" in
        *"anchor apple generic"*"certificate leaf[subject.OU] = \\"{TRUSTED_APPLE_TEAM_ID}\\""*) ;;
        *) echo "missing Developer ID team requirement: $REQ" >&2; exit 2 ;;
    esac
    printf '%s\\n' "codesign:$BASE" >> "$ORDER_LOG"
fi
case "$BASE" in
{reject_block}esac
if [ "$MODE" = "dvv" ]; then
    printf '%s\\n' "Authority=Developer ID Application: Saorsa Labs Ltd ({TRUSTED_APPLE_TEAM_ID})" >&2
    printf '%s\\n' "TeamIdentifier={TRUSTED_APPLE_TEAM_ID}" >&2
fi
exit 0
"""

    def test_macos_valid_developer_id_signature_installs_after_verifying_probe_first(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            result, install_bin, order_log, probe_calls = self._run_macos_install(
                Path(tmpdir),
                ["--no-start"],
                codesign_script=self._stub_codesign(),
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn(
                f"macOS Developer ID signature verified ({TRUSTED_APPLE_TEAM_ID})",
                output,
            )
            self.assertIn("Installed: x0xd x0x", output)
            self.assertTrue((install_bin / "x0x").is_file())
            self.assertTrue((install_bin / "x0xd").is_file())
            self.assertEqual(probe_calls.read_text(encoding="utf-8").splitlines(), ["probe"])
            order = order_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("codesign:x0x", order)
            self.assertIn("codesign:x0xd", order)
            self.assertLess(
                order.index("codesign:x0x"),
                order.index("probe:x0x"),
                f"codesign must check downloaded x0x before executing it: {order}",
            )

    def test_macos_rejects_unsigned_or_wrong_team_probe_before_executing_it(
        self,
    ) -> None:
        cases = (
            (
                "unsigned",
                1,
                "Signature=none",
                "x0x: code object is not signed at all",
                "code object is not signed at all",
            ),
            (
                "wrong_team",
                3,
                "Authority=Developer ID Application: Other Org (OTHERTEAM1)\nTeamIdentifier=OTHERTEAM1",
                "test-requirement: code failed to satisfy specified code requirement(s)",
                "TeamIdentifier=OTHERTEAM1",
            ),
            (
                "adhoc",
                3,
                "Signature=adhoc\nTeamIdentifier=not set",
                "test-requirement: code failed to satisfy specified code requirement(s)",
                "Signature=adhoc",
            ),
        )
        for name, code, dvv_out, err_msg, detail in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmpdir:
                result, install_bin, _order_log, probe_calls = self._run_macos_install(
                    Path(tmpdir),
                    ["--no-start"],
                    codesign_script=self._stub_codesign(
                        {"x0x": (code, dvv_out, err_msg)}
                    ),
                )
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertIn("VERIFICATION FAILED", output)
                self.assertIn(
                    f"x0x failed macOS Developer ID verification for team {TRUSTED_APPLE_TEAM_ID}",
                    output,
                )
                self.assertIn(detail, output)
                self.assertFalse(
                    probe_calls.exists(),
                    "downloaded x0x must never execute when codesign fails",
                )
                self.assertFalse((install_bin / "x0x").exists())
                self.assertFalse((install_bin / "x0xd").exists())

    def test_macos_rejects_bad_daemon_signature_without_overwriting_existing_install(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sentinel_x0x = "#!/usr/bin/env sh\nexit 2\n"
            sentinel_x0xd = "#!/usr/bin/env sh\necho sentinel\n"
            result, install_bin, _order_log, _probe_calls = self._run_macos_install(
                Path(tmpdir),
                ["--no-start"],
                codesign_script=self._stub_codesign(
                    {
                        "x0xd": (
                            3,
                            "Signature=adhoc\nTeamIdentifier=not set",
                            "test-requirement: code failed to satisfy specified code requirement(s)",
                        )
                    }
                ),
                installed_x0x_script=sentinel_x0x,
                installed_x0xd_script=sentinel_x0xd,
            )
            output = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("VERIFICATION FAILED", output)
            self.assertIn(
                f"x0xd failed macOS Developer ID verification for team {TRUSTED_APPLE_TEAM_ID}",
                output,
            )
            self.assertNotIn("Installed:", output)
            self.assertEqual((install_bin / "x0x").read_text(encoding="utf-8"), sentinel_x0x)
            self.assertEqual((install_bin / "x0xd").read_text(encoding="utf-8"), sentinel_x0xd)

    def test_macos_verify_only_checks_downloaded_binaries_even_with_installed_x0x(
        self,
    ) -> None:
        installed_verifier = (
            "#!/usr/bin/env sh\n"
            'if [ "$1" = "--verify-release-manifest" ]; then exit 0; fi\n'
            "exit 2\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            result, install_bin, order_log, probe_calls = self._run_macos_install(
                Path(tmpdir),
                ["--verify-only"],
                codesign_script=self._stub_codesign(),
                installed_x0x_script=installed_verifier,
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn(
                f"macOS Developer ID signature verified ({TRUSTED_APPLE_TEAM_ID})",
                output,
            )
            self.assertIn("Verify-only:", output)
            self.assertFalse(probe_calls.exists())
            self.assertFalse((install_bin / "x0xd").exists())
            order = order_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("codesign:x0xd", order)
            self.assertIn("codesign:x0x", order)

        with tempfile.TemporaryDirectory() as tmpdir:
            result, _install_bin, _order_log, _probe_calls = self._run_macos_install(
                Path(tmpdir),
                ["--verify-only"],
                codesign_script=self._stub_codesign(
                    {
                        "x0xd": (
                            1,
                            "Signature=none",
                            "x0xd: code object is not signed at all",
                        )
                    }
                ),
                installed_x0x_script=installed_verifier,
            )
            output = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("VERIFICATION FAILED", output)
            self.assertIn("x0xd failed macOS Developer ID verification", output)
            self.assertNotIn("Verify-only:", output)

    def test_macos_missing_codesign_fails_closed_before_executing_probe(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            result, install_bin, _order_log, probe_calls = self._run_macos_install(
                Path(tmpdir),
                ["--no-start"],
                codesign_script=None,
            )
            output = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("VERIFICATION FAILED", output)
            self.assertIn("codesign is required on macOS", output)
            self.assertFalse(probe_calls.exists())
            self.assertFalse((install_bin / "x0x").exists())
            self.assertFalse((install_bin / "x0xd").exists())


class InstallShellPinnedReleaseTests(unittest.TestCase):
    """#2427: release-attached install.sh pins its own tag and drops x0x.md / main raw URLs."""

    def _build_fake_release(
        self, tmp: Path, *, manifest_version: str
    ) -> tuple[Path, Path, Path, Path]:
        fake_bin = tmp / "fake-bin"
        archive_dir = tmp / "archive" / f"x0x-{PLATFORM}"
        home = tmp / "home"
        files_dir = tmp / "files"
        archive = tmp / f"x0x-{PLATFORM}.tar.gz"
        urls_log = tmp / "urls.log"

        fake_bin.mkdir(parents=True, exist_ok=True)
        archive_dir.mkdir(parents=True, exist_ok=True)
        home.mkdir(parents=True, exist_ok=True)
        files_dir.mkdir(parents=True, exist_ok=True)

        fake_uname(fake_bin)
        write_executable(fake_bin / "sleep", "#!/usr/bin/env sh\nexit 0\n")
        fake_x0x(archive_dir / "x0x")
        write_executable(archive_dir / "x0xd", "#!/usr/bin/env sh\nexit 0\n")

        with tarfile.open(archive, "w:gz") as tar:
            tar.add(archive_dir / "x0xd", arcname=f"x0x-{PLATFORM}/x0xd")
            tar.add(archive_dir / "x0x", arcname=f"x0x-{PLATFORM}/x0x")

        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        manifest = json.dumps(
            {
                "schema_version": 1,
                "version": manifest_version,
                "channel": "stable",
                "timestamp": 0,
                "assets": [
                    {
                        "target": TARGET_TRIPLE,
                        "archive_url": f"http://fixtures/{archive.name}",
                        "archive_sha256": digest,
                        "signature_url": f"http://fixtures/{archive.name}.sig",
                    }
                ],
                "skill_url": "",
                "skill_sha256": "0" * 64,
            },
            indent=2,
        ).encode()
        (files_dir / archive.name).write_bytes(archive.read_bytes())
        (files_dir / f"{archive.name}.sha256").write_bytes(
            f"{digest}  {archive.name}\n".encode()
        )
        (files_dir / "release-manifest.json").write_bytes(manifest)
        (files_dir / "release-manifest.json.sig").write_bytes(b"inert")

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
printf '%s\\n' "$URL" >> "{urls_log}"
if [ -n "$HDR" ]; then
    case "$URL" in
        *github.com/*/releases/latest)
            LATEST_TAG=""
            if [ -f "{files_dir / 'latest.json'}" ]; then
                LATEST_TAG=$(awk -F '"' '/"tag_name"/ {{ print $4; exit }}' "{files_dir / 'latest.json'}")
            fi
            if [ -n "$LATEST_TAG" ]; then
                printf "HTTP/2 302\r\nlocation: https://github.com/saorsa-labs/x0x/releases/tag/%s\r\n\r\n" "$LATEST_TAG" > "$HDR"
            else
                printf "HTTP/2 200\r\n\r\n" > "$HDR"
            fi
            exit 0
            ;;
    esac
fi
case "$URL" in
    *api.github.com*)
        echo "unexpected releases/latest API call: $URL" >&2
        exit 99
        ;;
esac
if [ -n "$OUT" ]; then
    case "$URL" in
        *release-manifest.json.sig) cat "{files_dir / 'release-manifest.json.sig'}" > "$OUT"; exit 0 ;;
        *release-manifest.json) cat "{files_dir / 'release-manifest.json'}" > "$OUT"; exit 0 ;;
        *.sha256) cat "{files_dir / (archive.name + '.sha256')}" > "$OUT"; exit 0 ;;
        *) cat "{archive}" > "$OUT"; exit 0 ;;
    esac
fi
exit 1
""",
        )
        return fake_bin, home, urls_log, archive

    def test_source_install_sh_has_no_legacy_urls_and_single_placeholder(self) -> None:
        text = INSTALL_SH.read_text(encoding="utf-8")
        self.assertNotIn("x0x.md", text)
        self.assertNotIn(
            "raw.githubusercontent.com/saorsa-labs/x0x/main/scripts/install.sh", text
        )
        self.assertEqual(text.count("@X0X_INSTALL_TAG@"), 1)

    def test_stamped_installer_uses_pinned_tag_without_latest_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin, home, urls_log, _archive = self._build_fake_release(
                tmp, manifest_version="0.64.0"
            )
            stamped = tmp / "install.sh"
            stamped.write_text(
                INSTALL_SH.read_text(encoding="utf-8").replace(
                    "@X0X_INSTALL_TAG@", "v0.64.0", 1
                ),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env.update(
                {
                    "HOME": str(home),
                    "XDG_DATA_HOME": str(tmp / "data"),
                    "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
                    "TMPDIR": str(tmp),
                    "XOX_CALLS": str(tmp / "x0x-calls.log"),
                }
            )
            result = subprocess.run(
                ["sh", str(stamped), "--no-start"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
                timeout=20,
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("Using release-pinned tag v0.64.0", output)
            self.assertIn("Manifest version 0.64.0 (stable) matches v0.64.0", output)
            urls = urls_log.read_text(encoding="utf-8").splitlines()
            self.assertTrue(urls)
            for url in urls:
                self.assertTrue(
                    url.startswith(
                        "https://github.com/saorsa-labs/x0x/releases/download/v0.64.0/"
                    ),
                    f"expected pinned v0.64.0 download URL, got {url}",
                )

    def test_stamped_installer_rejects_mismatched_manifest_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin, home, _urls_log, _archive = self._build_fake_release(
                tmp, manifest_version="0.65.0"
            )
            stamped = tmp / "install.sh"
            stamped.write_text(
                INSTALL_SH.read_text(encoding="utf-8").replace(
                    "@X0X_INSTALL_TAG@", "v0.64.0", 1
                ),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env.update(
                {
                    "HOME": str(home),
                    "XDG_DATA_HOME": str(tmp / "data"),
                    "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
                    "TMPDIR": str(tmp),
                }
            )
            result = subprocess.run(
                ["sh", str(stamped), "--no-start"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
                timeout=20,
            )
            output = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("does not match the resolved release tag v0.64.0", output)
            self.assertFalse((home / ".local" / "bin" / "x0x").exists())

    def test_stamped_installer_rejects_invalid_pinned_tag_before_download(self) -> None:
        for bad_tag in ("v0.64.0-rc.1", "main"):
            with self.subTest(bad_tag=bad_tag), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                fake_bin = tmp / "fake-bin"
                home = tmp / "home"
                fetched = tmp / "fetched.log"
                fake_bin.mkdir()
                home.mkdir()
                fake_uname(fake_bin)
                write_executable(fake_bin / "sleep", "#!/usr/bin/env sh\nexit 0\n")
                write_executable(
                    fake_bin / "curl",
                    f"#!/usr/bin/env sh\nprintf '%s\\n' \"$*\" >> \"{fetched}\"\nexit 1\n",
                )
                stamped = tmp / "install.sh"
                stamped.write_text(
                    INSTALL_SH.read_text(encoding="utf-8").replace(
                        "@X0X_INSTALL_TAG@", bad_tag, 1
                    ),
                    encoding="utf-8",
                )
                env = os.environ.copy()
                env.update(
                    {
                        "HOME": str(home),
                        "XDG_DATA_HOME": str(tmp / "data"),
                        "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
                        "TMPDIR": str(tmp),
                    }
                )
                result = subprocess.run(
                    ["sh", str(stamped), "--no-start"],
                    cwd=ROOT,
                    env=env,
                    text=True,
                    capture_output=True,
                    timeout=20,
                )
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertIn(f"invalid pinned release tag '{bad_tag}'", output)
                self.assertFalse(fetched.exists())


class InstallShellTestBaseUrlOverrideTests(unittest.TestCase):
    """Test-only X0X_INSTALL_TEST_BASE_URL and X0X_INSTALL_TEST_ALLOW_PRERELEASE."""

    def _setup_release(
        self,
        tmp: Path,
        *,
        manifest_version: str = "0.48.0",
        manifest_channel: str = "stable",
        latest_tag: str = "v0.48.0",
        bad_sha256: bool = False,
        missing: frozenset[str] = frozenset(),
        with_fake_gpg: bool = False,
    ) -> tuple[Path, Path, Path, Path]:
        fake_bin = tmp / "fake-bin"
        archive_dir = tmp / "archive" / f"x0x-{PLATFORM}"
        home = tmp / "home"
        files_dir = tmp / "files"
        archive = tmp / f"x0x-{PLATFORM}.tar.gz"
        urls_log = tmp / "urls.log"

        fake_bin.mkdir(parents=True, exist_ok=True)
        archive_dir.mkdir(parents=True, exist_ok=True)
        home.mkdir(parents=True, exist_ok=True)
        files_dir.mkdir(parents=True, exist_ok=True)

        fake_uname(fake_bin)
        write_executable(fake_bin / "sleep", "#!/usr/bin/env sh\nexit 0\n")
        fake_x0x(archive_dir / "x0x")
        write_executable(archive_dir / "x0xd", "#!/usr/bin/env sh\nexit 0\n")

        with tarfile.open(archive, "w:gz") as tar:
            tar.add(archive_dir / "x0xd", arcname=f"x0x-{PLATFORM}/x0xd")
            tar.add(archive_dir / "x0x", arcname=f"x0x-{PLATFORM}/x0x")

        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        served_sha = ("f" if digest[0] != "f" else "0") + digest[1:] if bad_sha256 else digest
        manifest = json.dumps(
            {
                "schema_version": 1,
                "version": manifest_version,
                "channel": manifest_channel,
                "timestamp": 0,
                "assets": [
                    {
                        "target": TARGET_TRIPLE,
                        "archive_url": f"http://fixtures/{archive.name}",
                        "archive_sha256": digest,
                        "signature_url": f"http://fixtures/{archive.name}.sig",
                    }
                ],
                "skill_url": "",
                "skill_sha256": "0" * 64,
            },
            indent=2,
        ).encode()
        (files_dir / archive.name).write_bytes(archive.read_bytes())
        (files_dir / f"{archive.name}.sha256").write_bytes(
            f"{served_sha}  {archive.name}\n".encode()
        )
        (files_dir / "release-manifest.json").write_bytes(manifest)
        (files_dir / "release-manifest.json.sig").write_bytes(b"inert")
        (files_dir / "latest.json").write_text(
            json.dumps({"tag_name": latest_tag}) + "\n", encoding="utf-8"
        )

        if with_fake_gpg:
            fpr = "CEB3506E7DCB8A2DD2D679E8EDDA4827D89C0F29"
            write_executable(
                fake_bin / "gpg",
                "#!/usr/bin/env sh\n"
                'case "$*" in\n'
                f"    *--show-keys*) printf 'fpr:::::::::{fpr}:\\n' ;;\n"
                f"    *--verify*) printf '[GNUPG:] VALIDSIG {fpr}\\n' ;;\n"
                "esac\n"
                "exit 0\n",
            )
            (files_dir / f"{archive.name}.asc").write_bytes(b"fake asc\n")
            (files_dir / "SAORSA_PUBLIC_KEY.asc").write_bytes(b"fake key\n")

        missing_cases = "".join(
            f"        *{name}) echo 'download failed: {name}' >&2; exit 22 ;;\n"
            for name in sorted(missing)
        )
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
        http*|https*|file*) URL="$1" ;;
    esac
    shift
done
printf '%s\\n' "$URL" >> "{urls_log}"
if [ -n "$HDR" ]; then
    case "$URL" in
        *github.com/*/releases/latest)
            LATEST_TAG=""
            if [ -f "{files_dir / 'latest.json'}" ]; then
                LATEST_TAG=$(awk -F '"' '/"tag_name"/ {{ print $4; exit }}' "{files_dir / 'latest.json'}")
            fi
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
{missing_cases}        *api.github.com/repos/*/releases/latest|*latest.json) cat "{files_dir / 'latest.json'}" > "$OUT"; exit 0 ;;
        *release-manifest.json.sig) cat "{files_dir / 'release-manifest.json.sig'}" > "$OUT"; exit 0 ;;
        *release-manifest.json) cat "{files_dir / 'release-manifest.json'}" > "$OUT"; exit 0 ;;
        *.sha256) cat "{files_dir / (archive.name + '.sha256')}" > "$OUT"; exit 0 ;;
        *.asc)
            if [ -f "{files_dir / (archive.name + '.asc')}" ]; then
                case "$URL" in
                    *SAORSA_PUBLIC_KEY.asc) cat "{files_dir / 'SAORSA_PUBLIC_KEY.asc'}" > "$OUT"; exit 0 ;;
                    *) cat "{files_dir / (archive.name + '.asc')}" > "$OUT"; exit 0 ;;
                esac
            fi
            exit 22
            ;;
        *{archive.name}) cat "{files_dir / archive.name}" > "$OUT"; exit 0 ;;
        *) exit 22 ;;
    esac
fi
exit 1
""",
        )
        return fake_bin, home, urls_log, archive

    def _run(
        self,
        tmp: Path,
        fake_bin: Path,
        home: Path,
        *,
        script: Path | None = None,
        extra_env: dict[str, str] | None = None,
        args: list[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "HOME": str(home),
            "XDG_DATA_HOME": str(tmp / "data"),
            "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
            "TMPDIR": str(tmp),
            "XOX_CALLS": str(tmp / "x0x-calls.log"),
        }
        env.update(extra_env or {})
        return subprocess.run(
            ["sh", str(script or INSTALL_SH), *(args or ["--no-start"])],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=True,
            timeout=20,
        )

    def test_override_unset_uses_unchanged_github_urls_without_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin, home, urls_log, archive = self._setup_release(tmp)
            result = self._run(tmp, fake_bin, home)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertNotIn("TEST-ONLY OVERRIDE", result.stderr)
            urls = urls_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                urls,
                [
                    "https://github.com/saorsa-labs/x0x/releases/latest",
                    f"https://github.com/saorsa-labs/x0x/releases/download/v0.48.0/{archive.name}",
                    f"https://github.com/saorsa-labs/x0x/releases/download/v0.48.0/{archive.name}.sha256",
                    "https://github.com/saorsa-labs/x0x/releases/download/v0.48.0/release-manifest.json",
                    "https://github.com/saorsa-labs/x0x/releases/download/v0.48.0/release-manifest.json.sig",
                ],
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin, home, urls_log, archive = self._setup_release(
                tmp, manifest_version="0.64.0"
            )
            stamped = tmp / "install.sh"
            stamped.write_text(
                INSTALL_SH.read_text(encoding="utf-8").replace(
                    "@X0X_INSTALL_TAG@", "v0.64.0", 1
                ),
                encoding="utf-8",
            )
            result = self._run(tmp, fake_bin, home, script=stamped)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertNotIn("TEST-ONLY OVERRIDE", result.stderr)
            urls = urls_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                urls,
                [
                    f"https://github.com/saorsa-labs/x0x/releases/download/v0.64.0/{archive.name}",
                    f"https://github.com/saorsa-labs/x0x/releases/download/v0.64.0/{archive.name}.sha256",
                    "https://github.com/saorsa-labs/x0x/releases/download/v0.64.0/release-manifest.json",
                    "https://github.com/saorsa-labs/x0x/releases/download/v0.64.0/release-manifest.json.sig",
                ],
            )

    def test_override_set_fetches_loopback_urls_and_warns_on_stderr(self) -> None:
        cases = (
            ("unstamped_localhost", "http://localhost:8123", None),
            ("stamped_ipv4_trailing_slash", "http://127.0.0.1:8123/", "v0.64.0"),
            ("stamped_ipv6_subpath", "http://[::1]:8123/rc2", "v0.64.0"),
            ("stamped_https_loopback", "https://127.0.0.1:8443/rc2/", "v0.64.0"),
        )
        for name, raw_base, pinned_tag in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                version = pinned_tag.lstrip("v") if pinned_tag else "0.48.0"
                fake_bin, home, urls_log, archive = self._setup_release(
                    tmp, manifest_version=version
                )
                script = INSTALL_SH
                if pinned_tag is not None:
                    script = tmp / "install.sh"
                    script.write_text(
                        INSTALL_SH.read_text(encoding="utf-8").replace(
                            "@X0X_INSTALL_TAG@", pinned_tag, 1
                        ),
                        encoding="utf-8",
                    )
                result = self._run(
                    tmp,
                    fake_bin,
                    home,
                    script=script,
                    extra_env={"X0X_INSTALL_TEST_BASE_URL": raw_base},
                )
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                expected_base = raw_base.rstrip("/")
                self.assertIn("WARNING: TEST-ONLY OVERRIDE ACTIVE", result.stderr)
                self.assertIn(expected_base, result.stderr)
                self.assertTrue((home / ".local" / "bin" / "x0x").is_file())
                urls = urls_log.read_text(encoding="utf-8").splitlines()
                expected_urls = []
                if pinned_tag is None:
                    expected_urls.append(f"{expected_base}/latest.json")
                expected_urls.extend(
                    [
                        f"{expected_base}/{archive.name}",
                        f"{expected_base}/{archive.name}.sha256",
                        f"{expected_base}/release-manifest.json",
                        f"{expected_base}/release-manifest.json.sig",
                    ]
                )
                self.assertEqual(urls, expected_urls)
                for url in urls:
                    self.assertNotIn("github.com", url)

    def test_override_rejects_non_loopback_and_unsafe_urls_before_download(self) -> None:
        bad_urls = (
            "http://example.com",
            "https://example.com/rc2",
            "file:///tmp/rc2",
            "http://localhost.evil.com",
            "http://127.0.0.1.evil.com",
            "http://localhost@evil.com",
            "http://127.0.0.1:8000/../etc",
            "http://127.0.0.1:8000?x=1",
            "http://127.0.0.1:8000\nhttp://evil.example",
        )
        for bad_url in bad_urls:
            with self.subTest(bad_url=bad_url), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                fake_bin, home, urls_log, _archive = self._setup_release(tmp)
                result = self._run(
                    tmp,
                    fake_bin,
                    home,
                    extra_env={"X0X_INSTALL_TEST_BASE_URL": bad_url},
                )
                self.assertNotEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertIn("X0X_INSTALL_TEST_BASE_URL", result.stderr)
                self.assertFalse(urls_log.exists())
                self.assertFalse((home / ".local" / "bin" / "x0x").exists())

    def test_override_set_with_bad_sha256_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin, home, _urls_log, _archive = self._setup_release(
                tmp, bad_sha256=True
            )
            result = self._run(
                tmp,
                fake_bin,
                home,
                extra_env={"X0X_INSTALL_TEST_BASE_URL": "http://127.0.0.1:8123"},
            )
            output = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("WARNING: TEST-ONLY OVERRIDE ACTIVE", result.stderr)
            self.assertIn("VERIFICATION FAILED", output)
            self.assertIn("SHA-256 mismatch", output)
            self.assertFalse((home / ".local" / "bin" / "x0x").exists())

    def test_override_set_with_missing_signature_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin, home, _urls_log, _archive = self._setup_release(
                tmp, missing=frozenset({"release-manifest.json.sig"})
            )
            result = self._run(
                tmp,
                fake_bin,
                home,
                extra_env={"X0X_INSTALL_TEST_BASE_URL": "http://127.0.0.1:8123"},
            )
            output = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("download failed", output)
            self.assertIn("release-manifest.json.sig", output)
            self.assertFalse((home / ".local" / "bin" / "x0x").exists())

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin, home, _urls_log, archive = self._setup_release(
                tmp,
                missing=frozenset({f"{archive_name}.asc" for archive_name in (f"x0x-{PLATFORM}.tar.gz",)}),
                with_fake_gpg=True,
            )
            result = self._run(
                tmp,
                fake_bin,
                home,
                extra_env={"X0X_INSTALL_TEST_BASE_URL": "http://127.0.0.1:8123"},
            )
            output = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("download failed", output)
            self.assertIn(f"{archive.name}.asc", output)
            self.assertFalse((home / ".local" / "bin" / "x0x").exists())

    def test_prerelease_override_requires_base_url_and_still_binds_tag(self) -> None:
        # 1. Ignored when X0X_INSTALL_TEST_BASE_URL is unset.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin, home, urls_log, _archive = self._setup_release(
                tmp,
                manifest_version="0.64.0-rc.2",
                manifest_channel="prerelease",
                latest_tag="v0.64.0-rc.2",
            )
            stamped = tmp / "install.sh"
            stamped.write_text(
                INSTALL_SH.read_text(encoding="utf-8").replace(
                    "@X0X_INSTALL_TAG@", "v0.64.0-rc.2", 1
                ),
                encoding="utf-8",
            )
            result = self._run(
                tmp,
                fake_bin,
                home,
                script=stamped,
                extra_env={"X0X_INSTALL_TEST_ALLOW_PRERELEASE": "1"},
            )
            output = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("ignoring X0X_INSTALL_TEST_ALLOW_PRERELEASE", result.stderr)
            self.assertIn("invalid pinned release tag 'v0.64.0-rc.2'", output)
            self.assertFalse(urls_log.exists())

        # 2. Base URL alone still rejects -rc tag and non-stable channel.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin, home, _urls_log, _archive = self._setup_release(
                tmp,
                manifest_version="0.64.0-rc.2",
                manifest_channel="prerelease",
            )
            stamped = tmp / "install.sh"
            stamped.write_text(
                INSTALL_SH.read_text(encoding="utf-8").replace(
                    "@X0X_INSTALL_TAG@", "v0.64.0-rc.2", 1
                ),
                encoding="utf-8",
            )
            result = self._run(
                tmp,
                fake_bin,
                home,
                script=stamped,
                extra_env={"X0X_INSTALL_TEST_BASE_URL": "http://127.0.0.1:8123"},
            )
            self.assertNotEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertIn(
                "invalid pinned release tag 'v0.64.0-rc.2'",
                result.stderr + result.stdout,
            )

        # 3. Both set: accepts matching -rc tag and allowed channel; prints warning.
        for channel in ("prerelease", "rc", "stable"):
            with self.subTest(channel=channel), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                fake_bin, home, _urls_log, _archive = self._setup_release(
                    tmp,
                    manifest_version="0.64.0-rc.2",
                    manifest_channel=channel,
                )
                stamped = tmp / "install.sh"
                stamped.write_text(
                    INSTALL_SH.read_text(encoding="utf-8").replace(
                        "@X0X_INSTALL_TAG@", "v0.64.0-rc.2", 1
                    ),
                    encoding="utf-8",
                )
                result = self._run(
                    tmp,
                    fake_bin,
                    home,
                    script=stamped,
                    extra_env={
                        "X0X_INSTALL_TEST_BASE_URL": "http://127.0.0.1:8123",
                        "X0X_INSTALL_TEST_ALLOW_PRERELEASE": "1",
                    },
                )
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertIn("X0X_INSTALL_TEST_ALLOW_PRERELEASE=1", result.stderr)
                self.assertIn(
                    f"Manifest version 0.64.0-rc.2 ({channel}) matches v0.64.0-rc.2",
                    result.stdout,
                )

        # 4. Mismatched tag/version, unknown channel, and bad env value still fail.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin, home, _urls_log, _archive = self._setup_release(
                tmp, manifest_version="0.64.0-rc.1", manifest_channel="prerelease"
            )
            stamped = tmp / "install.sh"
            stamped.write_text(
                INSTALL_SH.read_text(encoding="utf-8").replace(
                    "@X0X_INSTALL_TAG@", "v0.64.0-rc.2", 1
                ),
                encoding="utf-8",
            )
            result = self._run(
                tmp,
                fake_bin,
                home,
                script=stamped,
                extra_env={
                    "X0X_INSTALL_TEST_BASE_URL": "http://127.0.0.1:8123",
                    "X0X_INSTALL_TEST_ALLOW_PRERELEASE": "1",
                },
            )
            self.assertNotEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertIn(
                "does not match the resolved release tag v0.64.0-rc.2",
                result.stderr + result.stdout,
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin, home, _urls_log, _archive = self._setup_release(tmp)
            result = self._run(
                tmp,
                fake_bin,
                home,
                extra_env={
                    "X0X_INSTALL_TEST_BASE_URL": "http://127.0.0.1:8123",
                    "X0X_INSTALL_TEST_ALLOW_PRERELEASE": "yes",
                },
            )
            self.assertNotEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertIn("X0X_INSTALL_TEST_ALLOW_PRERELEASE must be 1, 0, or unset", result.stderr)

    def test_override_refuses_loopback_redirect_to_non_loopback_url(self) -> None:
        real_curl = shutil.which("curl")
        self.assertIsNotNone(real_curl, "curl is required on PATH for redirect test")
        assert real_curl is not None

        remote_hits: list[str] = []
        loopback_hits: list[str] = []

        class RemoteHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                remote_hits.append(self.path)
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        remote_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RemoteHandler)
        remote_server.daemon_threads = True
        remote_port = remote_server.server_address[1]

        class LoopbackHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                loopback_hits.append(self.path)
                if self.path == "/latest.json":
                    body = b'{"tag_name": "v0.48.0"}\n'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(302)
                self.send_header("Location", f"http://remote.invalid:{remote_port}{self.path}")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        loopback_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), LoopbackHandler)
        loopback_server.daemon_threads = True
        loopback_port = loopback_server.server_address[1]

        threading.Thread(target=remote_server.serve_forever, daemon=True).start()
        threading.Thread(target=loopback_server.serve_forever, daemon=True).start()

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                fake_bin = tmp / "fake-bin"
                home = tmp / "home"
                fake_bin.mkdir()
                home.mkdir()
                fake_uname(fake_bin)
                write_executable(fake_bin / "sleep", "#!/usr/bin/env sh\nexit 0\n")
                curl_args_log = tmp / "curl-args.log"
                curl_rc_log = tmp / "curl-rc.log"
                write_executable(
                    fake_bin / "curl",
                    f"""#!/usr/bin/env sh
printf '%s\\n' "$*" >> {shlex.quote(str(curl_args_log))}
{shlex.quote(real_curl)} --noproxy '*' --resolve {shlex.quote(f"remote.invalid:{remote_port}:127.0.0.1")} "$@"
rc=$?
printf '%s\\n' "$rc" >> {shlex.quote(str(curl_rc_log))}
exit "$rc"
""",
                )
                result = self._run(
                    tmp,
                    fake_bin,
                    home,
                    extra_env={"X0X_INSTALL_TEST_BASE_URL": f"http://127.0.0.1:{loopback_port}"},
                )
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertIn("download failed", output)
                self.assertFalse((home / ".local" / "bin" / "x0x").exists())
                self.assertIn("/latest.json", loopback_hits)
                self.assertIn(f"/x0x-{PLATFORM}.tar.gz", loopback_hits)
                self.assertEqual(remote_hits, [])
                curl_rcs = [
                    int(line)
                    for line in curl_rc_log.read_text(encoding="utf-8").splitlines()
                ]
                self.assertGreater(len(curl_rcs), 1)
                self.assertEqual(curl_rcs[0], 0)
                for rc in curl_rcs[1:]:
                    self.assertIn(rc, (1, 47))
        finally:
            loopback_server.shutdown()
            loopback_server.server_close()
            remote_server.shutdown()
            remote_server.server_close()

    def test_override_redirect_flags_and_default_fetch_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin = tmp / "fake-bin"
            home = tmp / "home"
            fake_bin.mkdir()
            home.mkdir()
            fake_uname(fake_bin)
            write_executable(fake_bin / "sleep", "#!/usr/bin/env sh\nexit 0\n")
            curl_log = tmp / "curl.log"
            write_executable(
                fake_bin / "curl",
                f'#!/usr/bin/env sh\nprintf "%s\\n" "$*" >> "{curl_log}"\nexit 1\n',
            )
            result = self._run(tmp, fake_bin, home)
            self.assertNotEqual(result.returncode, 0)
            curl_lines = curl_log.read_text(encoding="utf-8").splitlines()
            self.assertTrue(curl_lines)
            for line in curl_lines:
                if line.endswith("https://github.com/saorsa-labs/x0x/releases/latest"):
                    # The latest-tag lookup reads the redirect itself.
                    args = line.split()
                    self.assertIn("-sf", args)
                    self.assertNotIn("-sfL", args)
                else:
                    self.assertIn("-sfL", line)
                self.assertNotIn("--max-redirs", line)
                self.assertNotIn("--proto-redir", line)

        for use_override in (False, True):
            with self.subTest(use_override=use_override), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                fake_bin = tmp / "fake-bin"
                home = tmp / "home"
                fake_bin.mkdir()
                home.mkdir()
                fake_uname(fake_bin)
                write_executable(fake_bin / "sleep", "#!/usr/bin/env sh\nexit 0\n")
                wget_log = tmp / "wget.log"
                write_executable(
                    fake_bin / "wget",
                    f'#!/usr/bin/env sh\nprintf "%s\\n" "$*" >> "{wget_log}"\nexit 1\n',
                )
                extra_env = (
                    {"X0X_INSTALL_TEST_BASE_URL": "http://127.0.0.1:8123"}
                    if use_override
                    else None
                )
                result = self._run(tmp, fake_bin, home, extra_env=extra_env)
                self.assertNotEqual(result.returncode, 0)
                wget_lines = wget_log.read_text(encoding="utf-8").splitlines()
                self.assertTrue(wget_lines)
                for line in wget_lines:
                    if use_override:
                        self.assertIn("--max-redirect=0", line)
                    else:
                        self.assertNotIn("--max-redirect=0", line)


    def test_override_curl_uses_only_max_redirs_zero(self) -> None:
        """Under the override curl gets --max-redirs 0 and never --proto-redir
        (curl 8.18 rejects "--proto-redir -all", seen on Ubuntu 26.04)."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin = tmp / "fake-bin"
            home = tmp / "home"
            fake_bin.mkdir()
            home.mkdir()
            fake_uname(fake_bin)
            write_executable(fake_bin / "sleep", "#!/usr/bin/env sh\nexit 0\n")
            curl_log = tmp / "curl.log"
            write_executable(
                fake_bin / "curl",
                f'#!/usr/bin/env sh\nprintf "%s\\n" "$*" >> "{curl_log}"\nexit 1\n',
            )
            result = self._run(
                tmp,
                fake_bin,
                home,
                extra_env={"X0X_INSTALL_TEST_BASE_URL": "http://127.0.0.1:8123"},
            )
            self.assertNotEqual(result.returncode, 0)
            curl_lines = curl_log.read_text(encoding="utf-8").splitlines()
            self.assertTrue(curl_lines)
            for line in curl_lines:
                self.assertIn("--max-redirs 0", line)
                self.assertNotIn("--proto-redir", line)

class InstallShellLibcAndAutostartTests(unittest.TestCase):
    """Regression tests for Linux libc selection, loader-error probe handling,
    and non-fatal autostart fallback in scripts/install.sh."""

    def _run_install_with_env(
        self,
        tmp: Path,
        *,
        platform: str,
        target_triple: str,
        args: list[str] | None = None,
        os_name: str = "Linux",
        arch: str = "x86_64",
        glibc: str | None = "2.39",
        ldd_output: tuple[str, int, bool] | None = None,
        probe_script: str | None = None,
        installed_x0x_script: str | None = None,
        autostart_rc: int = 0,
        tar_script: str | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
        fake_bin = tmp / "fake-bin"
        archive_dir = tmp / "archive" / f"x0x-{platform}"
        home = tmp / "home"
        files_dir = tmp / "files"
        archive = tmp / f"x0x-{platform}.tar.gz"
        fetched = tmp / "fetched.log"

        fake_bin.mkdir(parents=True, exist_ok=True)
        archive_dir.mkdir(parents=True, exist_ok=True)
        home.mkdir(parents=True, exist_ok=True)
        files_dir.mkdir(parents=True, exist_ok=True)

        fake_uname(fake_bin, os_name=os_name, arch=arch, glibc=glibc)
        if ldd_output is not None:
            text, code, to_stderr = ldd_output
            fake_ldd(fake_bin, text, exit_code=code, to_stderr=to_stderr)
        write_executable(fake_bin / "sleep", "#!/usr/bin/env sh\nexit 0\n")
        if tar_script is not None:
            write_executable(fake_bin / "tar", tar_script)

        if installed_x0x_script is not None:
            install_bin = home / ".local" / "bin"
            install_bin.mkdir(parents=True, exist_ok=True)
            write_executable(install_bin / "x0x", installed_x0x_script)

        if probe_script is None:
            x0x_body = f"""#!/usr/bin/env sh
if [ "$1" = "--verify-release-manifest" ]; then
    exit 0
fi
for arg do
    if [ "$arg" = "autostart" ]; then
        if [ {autostart_rc} -ne 0 ]; then
            echo "Error: systemctl --user unavailable" >&2
        fi
        exit {autostart_rc}
    fi
done
exit 0
"""
        else:
            x0x_body = probe_script

        write_executable(archive_dir / "x0x", x0x_body)
        write_executable(
            archive_dir / "x0xd",
            """#!/usr/bin/env sh
NAME=""
while [ $# -gt 0 ]; do
    case "$1" in
        --name) shift; NAME="$1" ;;
    esac
    shift
done
DIR="${XDG_DATA_HOME:-$HOME/.local/share}/x0x${NAME:+-$NAME}"
mkdir -p "$DIR"
printf '%s\\n' "127.0.0.1:65535" > "$DIR/api.port"
printf '%s' "test-token" > "$DIR/api-token"
""",
        )

        with tarfile.open(archive, "w:gz") as tar:
            tar.add(archive_dir / "x0xd", arcname=f"x0x-{platform}/x0xd")
            tar.add(archive_dir / "x0x", arcname=f"x0x-{platform}/x0x")

        for name, data in signed_release_files(archive, target_triple=target_triple).items():
            (files_dir / name).write_bytes(data)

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
printf '%s\\n' "$URL" >> "{fetched}"
if [ -n "$HDR" ]; then
    case "$URL" in
        *github.com/*/releases/latest)
            LATEST_TAG=""
            if [ -f "{files_dir / 'latest.json'}" ]; then
                LATEST_TAG=$(awk -F '"' '/"tag_name"/ {{ print $4; exit }}' "{files_dir / 'latest.json'}")
            fi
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
        *api.github.com/repos/*releases/latest) cat "{files_dir / 'latest.json'}" > "$OUT"; exit 0 ;;
        *release-manifest.json.sig) cat "{files_dir / 'release-manifest.json.sig'}" > "$OUT"; exit 0 ;;
        *release-manifest.json) cat "{files_dir / 'release-manifest.json'}" > "$OUT"; exit 0 ;;
        *.sha256) cat "{files_dir / (archive.name + '.sha256')}" > "$OUT"; exit 0 ;;
        *x0x-{platform}.tar.gz) cat "{archive}" > "$OUT"; exit 0 ;;
        *) exit 22 ;;
    esac
fi
case "$URL" in
    */health) printf '%s\\n' '{{"ok":true,"version":"0.48.0","peers":0}}' ;;
    */introduction) printf '%s\\n' '{{"agent_id":"abc123","identity_words":"one two three four"}}' ;;
    *) exit 1 ;;
esac
""",
        )

        env = os.environ.copy()
        env.update(
            {
                "HOME": str(home),
                "XDG_DATA_HOME": str(tmp / "data"),
                "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
                "TMPDIR": str(tmp),
                "SHELL": "/bin/bash",
            }
        )
        result = subprocess.run(
            ["sh", str(INSTALL_SH), *(args or [])],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=True,
            timeout=20,
        )
        return result, home, fetched

    def test_x64_old_glibc_selects_musl_asset(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            result, home, fetched = self._run_install_with_env(
                Path(tmpdir),
                platform="linux-x64-musl",
                target_triple="x86_64-unknown-linux-musl",
                args=["--no-start"],
                glibc="2.36",
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("Platform: linux-x64-musl", result.stdout)
            self.assertIn("detected glibc 2.36 (< 2.39)", result.stderr)
            self.assertIn("x0x-linux-x64-musl.tar.gz", fetched.read_text(encoding="utf-8"))
            self.assertTrue((home / ".local" / "bin" / "x0x").is_file())

    def test_x64_glibc_239_selects_gnu_asset(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            result, home, fetched = self._run_install_with_env(
                Path(tmpdir),
                platform="linux-x64-gnu",
                target_triple="x86_64-unknown-linux-gnu",
                args=["--no-start"],
                glibc="2.39",
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("Platform: linux-x64-gnu", result.stdout)
            self.assertIn("x0x-linux-x64-gnu.tar.gz", fetched.read_text(encoding="utf-8"))
            self.assertTrue((home / ".local" / "bin" / "x0x").is_file())

    def test_x64_musl_ldd_selects_musl_asset(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            result, home, fetched = self._run_install_with_env(
                Path(tmpdir),
                platform="linux-x64-musl",
                target_triple="x86_64-unknown-linux-musl",
                args=["--no-start"],
                glibc=None,
                ldd_output=("musl libc (x86_64)\nVersion 1.2.5\n", 1, True),
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("Platform: linux-x64-musl", result.stdout)
            self.assertIn("detected musl libc", result.stderr)
            self.assertIn("x0x-linux-x64-musl.tar.gz", fetched.read_text(encoding="utf-8"))
            self.assertTrue((home / ".local" / "bin" / "x0x").is_file())

    def test_aarch64_non_glibc_or_old_glibc_refuses_without_download(self) -> None:
        cases = (
            ("musl", None, ("musl libc (aarch64)\nVersion 1.2.5\n", 1, True), "found: musl"),
            ("old_glibc", "2.17", None, "found: glibc 2.17"),
            ("unknown", None, None, "found: unknown C library"),
        )
        for name, glibc, ldd_out, detail in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmpdir:
                result, home, fetched = self._run_install_with_env(
                    Path(tmpdir),
                    platform="linux-arm64-gnu",
                    target_triple="aarch64-unknown-linux-gnu",
                    args=["--no-start"],
                    arch="aarch64",
                    glibc=glibc,
                    ldd_output=ldd_out,
                )
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertIn("requires glibc 2.18 or newer", result.stderr)
                self.assertIn(detail, result.stderr)
                self.assertIn("no aarch64 musl build", result.stderr)
                self.assertIn("Nothing was installed.", result.stderr)
                self.assertFalse(fetched.exists())
                self.assertFalse((home / ".local" / "bin").exists())

    def test_probe_loader_error_reports_libc_mismatch_not_tampering(self) -> None:
        def loader_probe(code: int) -> str:
            return (
                "#!/usr/bin/env sh\n"
                "cat >&2 <<'EOF'\n"
                "x0x: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.39' not found (required by x0x)\n"
                "EOF\n"
                f"exit {code}\n"
            )

        # The loader exits 127 on real hosts; 1 is covered too.
        for mode, code in (("fallback", 1), ("fallback", 127), ("installed", 1), ("installed", 127)):
            probe = loader_probe(code)
            with self.subTest(mode=mode, code=code), tempfile.TemporaryDirectory() as tmpdir:
                result, home, _fetched = self._run_install_with_env(
                    Path(tmpdir),
                    platform="linux-x64-gnu",
                    target_triple="x86_64-unknown-linux-gnu",
                    args=["--no-start"],
                    glibc="2.39",
                    probe_script=probe if mode == "fallback" else None,
                    installed_x0x_script=probe if mode == "installed" else None,
                )
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 1, output)
                self.assertIn("version `GLIBC_2.39' not found", result.stderr)
                self.assertRegex(
                    result.stderr,
                    r"Error: \S+/x0x cannot run on this system \(C library too old or missing\)\. This is not a signature failure\. Nothing was installed\.",
                )
                self.assertNotIn("noexec", output)
                self.assertNotIn("tampered", output)
                self.assertNotIn("failed ML-DSA", output)
                self.assertNotIn("ML-DSA-65", output)
                self.assertNotIn("VERIFICATION FAILED", output)
                if mode == "fallback":
                    self.assertFalse((home / ".local" / "bin" / "x0x").exists())
                else:
                    self.assertEqual(
                        (home / ".local" / "bin" / "x0x").read_text(encoding="utf-8"),
                        probe,
                    )

        with tempfile.TemporaryDirectory() as tmpdir:
            bad_sig_probe = (
                "#!/usr/bin/env sh\n"
                "echo 'signature is invalid for this binary' >&2\n"
                "exit 1\n"
            )
            result, _home, _fetched = self._run_install_with_env(
                Path(tmpdir),
                platform="linux-x64-gnu",
                target_triple="x86_64-unknown-linux-gnu",
                args=["--no-start"],
                glibc="2.39",
                probe_script=bad_sig_probe,
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 1, output)
            self.assertIn("VERIFICATION FAILED", result.stderr)
            self.assertIn("failed ML-DSA signature verification", result.stderr)
            self.assertIn("tampered", result.stderr)

    def test_autostart_failure_warns_and_exits_zero_with_summary(self) -> None:
        for extra_args in ([], ["--name", "alice"]):
            with self.subTest(args=extra_args), tempfile.TemporaryDirectory() as tmpdir:
                result, _home, _fetched = self._run_install_with_env(
                    Path(tmpdir),
                    platform="linux-x64-gnu",
                    target_triple="x86_64-unknown-linux-gnu",
                    args=[*extra_args, "--autostart"],
                    glibc="2.39",
                    autostart_rc=1,
                )
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                self.assertIn("Warning: could not configure autostart on boot (exit 1).", result.stderr)
                self.assertIn("will not start on boot", result.stderr)
                self.assertIn("Try:", result.stdout)
                self.assertIn("x0x is not on your PATH yet.", result.stdout)


    def test_unpack_failure_is_not_reported_as_tampering(self) -> None:
        tar_script = (
            "#!/usr/bin/env sh\n"
            "echo 'tar: x0x-linux-x64-gnu/x0x: Cannot change ownership to uid 1001, gid 1001: Invalid argument' >&2\n"
            "echo 'tar: Exiting with failure status due to previous errors' >&2\n"
            "exit 2\n"
        )
        installed_verifier = "#!/usr/bin/env sh\n# existing-x0x\nexit 0\n"
        for label, installed_script in (
            ("first_install", None),
            ("upgrade_after_probe", installed_verifier),
        ):
            with self.subTest(path=label), tempfile.TemporaryDirectory() as tmpdir:
                result, home, _fetched = self._run_install_with_env(
                    Path(tmpdir),
                    platform="linux-x64-gnu",
                    target_triple="x86_64-unknown-linux-gnu",
                    args=["--no-start"],
                    glibc="2.39",
                    installed_x0x_script=installed_script,
                    tar_script=tar_script,
                )
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 1, output)
                self.assertIn("Cannot change ownership", result.stderr)
                self.assertIn("could not unpack", result.stderr)
                self.assertIn("matched its published checksum", result.stderr)
                self.assertIn("unpacking failed locally", result.stderr)
                self.assertIn("Nothing was installed.", result.stderr)
                self.assertNotIn("signature checks", output)
                self.assertNotIn("tampered", output)
                self.assertNotIn("VERIFICATION FAILED", output)
                installed_bin = home / ".local" / "bin" / "x0x"
                if installed_script is None:
                    self.assertFalse(installed_bin.exists())
                else:
                    self.assertEqual(
                        installed_bin.read_text(encoding="utf-8"),
                        installed_script,
                    )


class InstallShellSupervisorHandoverTests(unittest.TestCase):
    """Regression tests ensuring --autostart never spawns a competing nohup
    x0xd when launchd/systemd succeeds, hands over cleanly from an existing
    unsupervised daemon, preserves an existing supervised daemon, falls back
    to nohup when autostart fails, and leaves plain install unchanged."""

    def _stub_macos_codesign(self, fake_bin: Path) -> None:
        write_executable(
            fake_bin / "codesign",
            f"""#!/usr/bin/env sh
for arg in "$@"; do
    case "$arg" in
        -dvv|-dv|-d)
            printf '%s\\n' "Authority=Developer ID Application: Saorsa Labs Ltd ({TRUSTED_APPLE_TEAM_ID})" >&2
            printf '%s\\n' "TeamIdentifier={TRUSTED_APPLE_TEAM_ID}" >&2
            ;;
    esac
done
exit 0
""",
        )

    def _prepare_fixture(
        self,
        tmp: Path,
        *,
        os_name: str,
        autostart_rc: int = 0,
        write_lock_pid: str | None = "4242",
        fail_first_systemctl_start: bool = False,
        supervised_pid: int | None = None,
        stop_kills_pid: int | None = None,
    ) -> dict[str, Path]:
        is_macos = os_name == "Darwin"
        platform = MACOS_PLATFORM if is_macos else PLATFORM
        target_triple = MACOS_TARGET_TRIPLE if is_macos else TARGET_TRIPLE
        arch = "arm64" if is_macos else "x86_64"

        fake_bin = tmp / "fake-bin"
        archive_dir = tmp / "archive" / f"x0x-{platform}"
        home = tmp / "home"
        data_home = tmp / "data"
        files_dir = tmp / "files"
        archive = tmp / f"x0x-{platform}.tar.gz"
        events = tmp / "events.log"
        nohup_calls = tmp / "nohup.log"

        fake_bin.mkdir(parents=True, exist_ok=True)
        archive_dir.mkdir(parents=True, exist_ok=True)
        home.mkdir(parents=True, exist_ok=True)
        files_dir.mkdir(parents=True, exist_ok=True)

        fake_uname(fake_bin, os_name=os_name, arch=arch)
        write_executable(fake_bin / "sleep", "#!/usr/bin/env sh\npython3 -c 'import time; time.sleep(0.02)'\n")
        write_executable(fake_bin / "id", "#!/usr/bin/env sh\necho 501\n")

        if is_macos:
            self._stub_macos_codesign(fake_bin)
            data_dir_expr = '$HOME/Library/Application Support/x0x${NAME:+-$NAME}'
        else:
            data_dir_expr = '${XDG_DATA_HOME:-$HOME/.local/share}/x0x${NAME:+-$NAME}'

        write_executable(
            fake_bin / "nohup",
            f"""#!/usr/bin/env sh
printf 'nohup:%s\\n' "$*" >> "{events}"
printf '%s\\n' "$*" >> "{nohup_calls}"
"$@"
""",
        )

        lock_write = (
            f'printf "%s" "{write_lock_pid}" > "$DIR/instance.lock"\n'
            if write_lock_pid is not None
            else ""
        )
        write_executable(
            archive_dir / "x0xd",
            f"""#!/usr/bin/env sh
printf 'x0xd:%s\\n' "$*" >> "{events}"
NAME=""
while [ $# -gt 0 ]; do
    case "$1" in
        --name) shift; NAME="$1" ;;
    esac
    shift
done
DIR="{data_dir_expr}"
mkdir -p "$DIR"
{lock_write}printf '%s\\n' "127.0.0.1:65535" > "$DIR/api.port"
printf '%s' "test-token" > "$DIR/api-token"
""",
        )

        stop_kill_cmd = f"kill {stop_kills_pid} 2>/dev/null || true" if stop_kills_pid else ":"
        write_executable(
            archive_dir / "x0x",
            f"""#!/usr/bin/env sh
if [ "$1" = "--verify-release-manifest" ]; then
    exit 0
fi
printf 'x0x:%s\\n' "$*" >> "{events}"
LAST=""
for arg do
    LAST="$arg"
done
case "$LAST" in
    stop)
        {stop_kill_cmd}
        exit 0
        ;;
    autostart)
        if [ {autostart_rc} -ne 0 ]; then
            echo "autostart failed" >&2
            exit {autostart_rc}
        fi
        exit 0
        ;;
esac
exit 0
""",
        )

        if is_macos:
            list_row = (
                f"{supervised_pid}\\t0\\tcom.saorsalabs.x0xd"
                if supervised_pid is not None
                else "-\\t0\\tcom.saorsalabs.x0xd"
            )
            write_executable(
                fake_bin / "launchctl",
                f"""#!/usr/bin/env sh
printf 'launchctl:%s\\n' "$*" >> "{events}"
case "$1" in
    list)
        printf 'PID\\tStatus\\tLabel\\n{list_row}\\n'
        exit 0
        ;;
    kickstart)
        "$HOME/.local/bin/x0xd"
        exit 0
        ;;
esac
exit 0
""",
            )
        else:
            active_state = "active" if supervised_pid is not None else "inactive"
            main_pid = tmp / "unit-main-pid"
            main_pid.write_text(str(supervised_pid or 0), encoding="utf-8")
            started_pid = write_lock_pid if write_lock_pid is not None else "0"
            fail_marker = tmp / "systemctl-failed-once"
            first_fail_block = (
                f"""if [ ! -f "{fail_marker}" ]; then
            : > "{fail_marker}"
            echo "Job for x0xd.service failed (start-limit-hit)" >&2
            exit 1
        fi"""
                if fail_first_systemctl_start
                else ""
            )
            write_executable(
                fake_bin / "systemctl",
                f"""#!/usr/bin/env sh
case "$*" in
    "--user show x0xd"*)
        printf 'ActiveState={active_state}\\nMainPID=%s\\n' "$(cat "{main_pid}")"
        exit 0
        ;;
esac
printf 'systemctl:%s\\n' "$*" >> "{events}"
case "$*" in
    "--user reset-failed x0xd")
        exit 0
        ;;
    "--user start x0xd"|"--user restart x0xd")
        {first_fail_block}
        printf '%s' "{started_pid}" > "{main_pid}"
        "$HOME/.local/bin/x0xd"
        exit 0
        ;;
esac
exit 1
""",
            )

        with tarfile.open(archive, "w:gz") as tar:
            tar.add(archive_dir / "x0xd", arcname=f"x0x-{platform}/x0xd")
            tar.add(archive_dir / "x0x", arcname=f"x0x-{platform}/x0x")

        for name, data in signed_release_files(archive, target_triple=target_triple).items():
            (files_dir / name).write_bytes(data)

        write_executable(
            fake_bin / "curl",
            fake_curl_script(
                files_dir,
                archive,
                f"""case "$URL" in
    */health) printf '%s\\n' '{HEALTH_JSON}' ;;
    */introduction) printf '%s\\n' '{INTRO_JSON}' ;;
    */agent) printf '%s\\n' '{AGENT_JSON}' ;;
    *) exit 1 ;;
esac
""",
            ),
        )

        return {
            "fake_bin": fake_bin,
            "home": home,
            "data_home": data_home,
            "events": events,
            "nohup_calls": nohup_calls,
        }

    def _run_installer(
        self,
        tmp: Path,
        paths: dict[str, Path],
        args: list[str],
        *,
        install_sh: Path = INSTALL_SH,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop("XDG_CONFIG_HOME", None)
        env.update(
            {
                "HOME": str(paths["home"]),
                "XDG_DATA_HOME": str(paths["data_home"]),
                "PATH": f"{paths['fake_bin']}{os.pathsep}{installer_tools(tmp)}",
                "TMPDIR": str(tmp),
                "SHELL": "/bin/zsh",
            }
        )
        return subprocess.run(
            ["sh", str(install_sh), *args],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=True,
            timeout=20,
        )

    def _install_over_holder_in_unrelated_service(
        self, tmp: Path, *, environ: bytes, holder_stops: bool
    ) -> tuple[subprocess.CompletedProcess[str], list[str], bool]:
        """Run `--autostart` on Linux while the lock holder looks supervised
        but is not the MainPID of the user unit x0xd. The installer reads a
        copy of /proc, so the test also runs on macOS."""
        holder = subprocess.Popen(["sleep", "60"])
        try:
            paths = self._prepare_fixture(
                tmp,
                os_name="Linux",
                # A new x0xd that finds the lock held exits without writing it.
                write_lock_pid="7373" if holder_stops else None,
                stop_kills_pid=holder.pid if holder_stops else None,
            )
            proc_dir = tmp / "proc" / str(holder.pid)
            proc_dir.mkdir(parents=True)
            (proc_dir / "environ").write_bytes(environ)
            (proc_dir / "cgroup").write_text(
                "0::/user.slice/user-501.slice/user@501.service/app.slice/terminal.service\n",
                encoding="utf-8",
            )
            install_sh = tmp / "install.sh"
            install_sh.write_text(
                INSTALL_SH.read_text(encoding="utf-8").replace("/proc/", f"{tmp}/proc/"),
                encoding="utf-8",
            )
            instance_dir = paths["data_home"] / "x0x"
            instance_dir.mkdir(parents=True)
            (instance_dir / "instance.lock").write_text(str(holder.pid), encoding="utf-8")

            result = self._run_installer(tmp, paths, ["--autostart"], install_sh=install_sh)
            if holder_stops:
                holder.wait(timeout=5)
            stopped = holder.poll() is not None
        finally:
            if holder.poll() is None:
                holder.kill()
                holder.wait(timeout=5)
        self.assertFalse(paths["nohup_calls"].exists())
        return result, paths["events"].read_text(encoding="utf-8").splitlines(), stopped

    def test_linux_autostart_stops_holder_supervised_by_an_unrelated_service(self) -> None:
        for environ in (b"INVOCATION_ID=0123456789abcdef\0", b"X0X_SUPERVISED=1\0"):
            with self.subTest(environ=environ), tempfile.TemporaryDirectory() as tmpdir:
                result, events, stopped = self._install_over_holder_in_unrelated_service(
                    Path(tmpdir), environ=environ, holder_stops=True
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(stopped, "the old lock holder must be stopped")
                self.assertEqual(
                    events,
                    ["x0x:autostart", "x0x:stop", "systemctl:--user restart x0xd", "x0xd:"],
                )
                self.assertIn("  PID:      7373\n", result.stdout)

    def test_linux_autostart_fails_when_the_old_holder_keeps_the_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            result, events, stopped = self._install_over_holder_in_unrelated_service(
                Path(tmpdir), environ=b"X0X_SUPERVISED=1\0", holder_stops=False
            )
            self.assertFalse(stopped)
            self.assertIn("x0x:stop", events)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("x0xd.service did not take over", result.stderr)
            self.assertNotIn("x0x is running", result.stdout)

    def test_macos_autostart_uses_launchd_without_nohup_and_reads_or_omits_pid(self) -> None:
        for lock_pid in ("4242", None):
            with self.subTest(lock_pid=lock_pid), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                paths = self._prepare_fixture(tmp, os_name="Darwin", write_lock_pid=lock_pid)
                result = self._run_installer(tmp, paths, ["--autostart"])
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                self.assertFalse(paths["nohup_calls"].exists(), "nohup must never run")
                events = paths["events"].read_text(encoding="utf-8").splitlines()
                self.assertEqual(
                    events,
                    [
                        "x0x:autostart",
                        "launchctl:kickstart gui/501/com.saorsalabs.x0xd",
                        "x0xd:",
                    ],
                )
                if lock_pid is not None:
                    self.assertIn(f"  PID:      {lock_pid}\n", result.stdout)
                else:
                    self.assertNotIn("  PID:", result.stdout)

    def test_linux_autostart_retries_with_reset_failed_after_lock_fight(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            paths = self._prepare_fixture(
                tmp,
                os_name="Linux",
                write_lock_pid="5150",
                fail_first_systemctl_start=True,
            )
            result = self._run_installer(tmp, paths, ["--autostart"])
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertFalse(paths["nohup_calls"].exists())
            events = paths["events"].read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                events,
                [
                    "x0x:autostart",
                    "systemctl:--user start x0xd",
                    "systemctl:--user reset-failed x0xd",
                    "systemctl:--user start x0xd",
                    "x0xd:",
                ],
            )
            self.assertIn("  PID:      5150\n", result.stdout)

    def test_autostart_hands_over_from_preexisting_unsupervised_daemon(self) -> None:
        for os_name in ("Darwin", "Linux"):
            with self.subTest(os_name=os_name), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                sleeper = subprocess.Popen(["sleep", "60"], env=unsupervised_env())
                try:
                    paths = self._prepare_fixture(
                        tmp,
                        os_name=os_name,
                        write_lock_pid="8181",
                        supervised_pid=None,
                        stop_kills_pid=sleeper.pid,
                    )
                    instance_dir = (
                        paths["home"] / "Library" / "Application Support" / "x0x"
                        if os_name == "Darwin"
                        else paths["data_home"] / "x0x"
                    )
                    instance_dir.mkdir(parents=True, exist_ok=True)
                    (instance_dir / "instance.lock").write_text(
                        str(sleeper.pid), encoding="utf-8"
                    )
                    result = self._run_installer(tmp, paths, ["--autostart"])
                    sleeper.wait(timeout=5)
                finally:
                    if sleeper.poll() is None:
                        sleeper.kill()
                        sleeper.wait(timeout=5)

                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                self.assertFalse(paths["nohup_calls"].exists())
                events = paths["events"].read_text(encoding="utf-8").splitlines()
                self.assertIn("x0x:stop", events)
                self.assertIn("x0x:autostart", events)
                self.assertLess(
                    events.index("x0x:stop"),
                    events.index("x0x:autostart"),
                    f"unsupervised daemon must be stopped before autostart: {events}",
                )
                self.assertIn("  PID:      8181\n", result.stdout)

    def test_autostart_does_not_stop_preexisting_supervised_daemon(self) -> None:
        for os_name in ("Darwin", "Linux"):
            with self.subTest(os_name=os_name), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                sleeper = subprocess.Popen(["sleep", "60"])
                try:
                    paths = self._prepare_fixture(
                        tmp,
                        os_name=os_name,
                        write_lock_pid="9191",
                        supervised_pid=sleeper.pid,
                    )
                    instance_dir = (
                        paths["home"] / "Library" / "Application Support" / "x0x"
                        if os_name == "Darwin"
                        else paths["data_home"] / "x0x"
                    )
                    instance_dir.mkdir(parents=True, exist_ok=True)
                    (instance_dir / "instance.lock").write_text(
                        str(sleeper.pid), encoding="utf-8"
                    )
                    result = self._run_installer(tmp, paths, ["--autostart"])
                    self.assertIsNone(
                        sleeper.poll(),
                        "installer must not kill a supervised daemon directly",
                    )
                finally:
                    sleeper.kill()
                    sleeper.wait(timeout=5)

                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                self.assertFalse(paths["nohup_calls"].exists())
                events = paths["events"].read_text(encoding="utf-8").splitlines()
                self.assertNotIn("x0x:stop", events)
                self.assertIn("x0x:autostart", events)
                if os_name == "Linux":
                    self.assertIn("systemctl:--user restart x0xd", events)

    def test_autostart_fallback_starts_nohup_when_autostart_fails(self) -> None:
        for os_name in ("Darwin", "Linux"):
            with self.subTest(os_name=os_name), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                paths = self._prepare_fixture(
                    tmp,
                    os_name=os_name,
                    autostart_rc=1,
                    write_lock_pid="6161",
                )
                result = self._run_installer(tmp, paths, ["--autostart"])
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                self.assertTrue(
                    paths["nohup_calls"].exists(),
                    "fallback must start x0xd via nohup when autostart fails",
                )
                self.assertIn(
                    "Warning: could not configure autostart on boot (exit 1).",
                    result.stderr,
                )
                self.assertIn("x0x is running", result.stdout)

    def test_plain_install_uses_nohup_and_never_calls_supervisor(self) -> None:
        for os_name in ("Darwin", "Linux"):
            with self.subTest(os_name=os_name), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                paths = self._prepare_fixture(tmp, os_name=os_name)
                result = self._run_installer(tmp, paths, [])
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                self.assertTrue(paths["nohup_calls"].exists())
                events = paths["events"].read_text(encoding="utf-8").splitlines()
                self.assertNotIn("x0x:autostart", events)
                for event in events:
                    self.assertFalse(event.startswith("launchctl:"), event)
                    self.assertFalse(event.startswith("systemctl:"), event)

    def _install_supervisor_file(
        self, paths: dict[str, Path], os_name: str, instance_name: str | None = None
    ) -> None:
        if os_name == "Darwin":
            launch_agents = paths["home"] / "Library" / "LaunchAgents"
            launch_agents.mkdir(parents=True, exist_ok=True)
            name_args = (
                f"<string>--name</string><string>{instance_name}</string>"
                if instance_name
                else ""
            )
            (launch_agents / "com.saorsalabs.x0xd.plist").write_text(
                f"""<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>com.saorsalabs.x0xd</string>
  <key>ProgramArguments</key><array>
    <string>{paths["home"]}/.local/bin/x0xd</string>{name_args}
  </array>
  <key>KeepAlive</key><true/>
</dict></plist>
""",
                encoding="utf-8",
            )
        else:
            unit_dir = paths["home"] / ".config" / "systemd" / "user"
            unit_dir.mkdir(parents=True, exist_ok=True)
            exec_args = f' "--name" "{instance_name}"' if instance_name else ""
            (unit_dir / "x0xd.service").write_text(
                f"[Service]\nExecStart={paths['home']}/.local/bin/x0xd{exec_args}\nRestart=always\n",
                encoding="utf-8",
            )

    def test_plain_install_over_installed_supervisor_calls_x0x_start_and_falls_back_on_error(
        self,
    ) -> None:
        for os_name in ("Darwin", "Linux"):
            for start_fails in (False, True):
                with self.subTest(
                    os_name=os_name, start_fails=start_fails
                ), tempfile.TemporaryDirectory() as tmpdir:
                    tmp = Path(tmpdir)
                    paths = self._prepare_fixture(
                        tmp, os_name=os_name, write_lock_pid="7272"
                    )
                    self._install_supervisor_file(paths, os_name)

                    platform = MACOS_PLATFORM if os_name == "Darwin" else PLATFORM
                    target_triple = (
                        MACOS_TARGET_TRIPLE if os_name == "Darwin" else TARGET_TRIPLE
                    )
                    archive_dir = tmp / "archive" / f"x0x-{platform}"
                    archive = tmp / f"x0x-{platform}.tar.gz"
                    start_body = (
                        'echo "start failed" >&2; exit 1'
                        if start_fails
                        else '"$HOME/.local/bin/x0xd"; exit 0'
                    )
                    write_executable(
                        archive_dir / "x0x",
                        f"""#!/usr/bin/env sh
if [ "$1" = "--verify-release-manifest" ]; then
    exit 0
fi
printf 'x0x:%s\\n' "$*" >> "{paths['events']}"
LAST=""
for arg do
    LAST="$arg"
done
case "$LAST" in
    start)
        {start_body}
        ;;
esac
exit 0
""",
                    )
                    with tarfile.open(archive, "w:gz") as tar:
                        tar.add(archive_dir / "x0xd", arcname=f"x0x-{platform}/x0xd")
                        tar.add(archive_dir / "x0x", arcname=f"x0x-{platform}/x0x")
                    for name, data in signed_release_files(
                        archive, target_triple=target_triple
                    ).items():
                        (tmp / "files" / name).write_bytes(data)

                    result = self._run_installer(tmp, paths, [])
                    output = result.stdout + result.stderr
                    self.assertEqual(result.returncode, 0, output)
                    events = paths["events"].read_text(encoding="utf-8").splitlines()
                    self.assertIn("x0x:start", events)
                    self.assertNotIn("x0x:autostart", events)
                    if start_fails:
                        self.assertTrue(
                            paths["nohup_calls"].exists(),
                            "must fall back to nohup when `x0x start` fails",
                        )
                    else:
                        self.assertFalse(
                            paths["nohup_calls"].exists(),
                            "must not run nohup when `x0x start` hands over to supervisor",
                        )
                        self.assertIn("  PID:      7272\n", result.stdout)

    def test_sigterm_fallback_stops_live_x0xd_when_x0x_stop_fails_and_spares_non_x0xd(
        self,
    ) -> None:
        for os_name in ("Darwin", "Linux"):
            with self.subTest(os_name=os_name, target="x0xd"), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                paths = self._prepare_fixture(tmp, os_name=os_name, write_lock_pid="8484")
                platform = MACOS_PLATFORM if os_name == "Darwin" else PLATFORM
                target_triple = (
                    MACOS_TARGET_TRIPLE if os_name == "Darwin" else TARGET_TRIPLE
                )
                archive_dir = tmp / "archive" / f"x0x-{platform}"
                archive = tmp / f"x0x-{platform}.tar.gz"

                # Make `x0x stop` fail (simulating missing/stale api.port).
                write_executable(
                    archive_dir / "x0x",
                    f"""#!/usr/bin/env sh
if [ "$1" = "--verify-release-manifest" ]; then
    exit 0
fi
printf 'x0x:%s\\n' "$*" >> "{paths['events']}"
LAST=""
for arg do
    LAST="$arg"
done
case "$LAST" in
    stop)
        echo "Default instance 'x0x' is not running (missing api.port)" >&2
        exit 2
        ;;
esac
exit 0
""",
                )
                with tarfile.open(archive, "w:gz") as tar:
                    tar.add(archive_dir / "x0xd", arcname=f"x0x-{platform}/x0xd")
                    tar.add(archive_dir / "x0x", arcname=f"x0x-{platform}/x0x")
                for name, data in signed_release_files(
                    archive, target_triple=target_triple
                ).items():
                    (tmp / "files" / name).write_bytes(data)

                term_marker = tmp / "sigterm-received"
                live_dir = tmp / "live-daemon"
                live_dir.mkdir()
                live_x0xd = live_dir / "x0xd"
                ready_marker = tmp / "daemon-ready"
                write_executable(
                    live_x0xd,
                    f"""#!/usr/bin/env sh
trap ': > "{term_marker}"; exit 0' TERM
: > "{ready_marker}"
while :; do
    sleep 1
done
""",
                )
                holder = subprocess.Popen(["sh", str(live_x0xd)], env=unsupervised_env())
                write_executable(
                    paths["fake_bin"] / "ps",
                    f"""#!/usr/bin/env sh
FMT=""
TPID=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) shift; FMT="$1" ;;
        -p) shift; TPID="$1" ;;
    esac
    shift
done
if [ "$TPID" != "{holder.pid}" ] || ! kill -0 "$TPID" 2>/dev/null; then
    exit 1
fi
case "$FMT" in
    state=) echo "S" ;;
    comm=) echo "x0xd" ;;
    command=|args=) echo "{live_x0xd}" ;;
esac
exit 0
""",
                )
                try:
                    for _ in range(50):
                        if ready_marker.exists():
                            break
                        subprocess.run(["python3", "-c", "import time; time.sleep(0.02)"], check=False)
                    instance_dir = (
                        paths["home"] / "Library" / "Application Support" / "x0x"
                        if os_name == "Darwin"
                        else paths["data_home"] / "x0x"
                    )
                    instance_dir.mkdir(parents=True, exist_ok=True)
                    (instance_dir / "instance.lock").write_text(
                        str(holder.pid), encoding="utf-8"
                    )

                    result = self._run_installer(tmp, paths, ["--autostart"])
                    holder.wait(timeout=5)
                finally:
                    if holder.poll() is None:
                        holder.kill()
                        holder.wait(timeout=5)

                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                self.assertTrue(
                    term_marker.exists(),
                    "installer must send SIGTERM to live x0xd lock-holder when x0x stop fails",
                )
                self.assertIn("  PID:      8484\n", result.stdout)

            with self.subTest(os_name=os_name, target="non-x0xd"), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                paths = self._prepare_fixture(tmp, os_name=os_name, write_lock_pid="8585")
                platform = MACOS_PLATFORM if os_name == "Darwin" else PLATFORM
                target_triple = (
                    MACOS_TARGET_TRIPLE if os_name == "Darwin" else TARGET_TRIPLE
                )
                archive_dir = tmp / "archive" / f"x0x-{platform}"
                archive = tmp / f"x0x-{platform}.tar.gz"
                write_executable(
                    archive_dir / "x0x",
                    f"""#!/usr/bin/env sh
if [ "$1" = "--verify-release-manifest" ]; then
    exit 0
fi
printf 'x0x:%s\\n' "$*" >> "{paths['events']}"
LAST=""
for arg do
    LAST="$arg"
done
if [ "$LAST" = "stop" ]; then
    exit 2
fi
exit 0
""",
                )
                with tarfile.open(archive, "w:gz") as tar:
                    tar.add(archive_dir / "x0xd", arcname=f"x0x-{platform}/x0xd")
                    tar.add(archive_dir / "x0x", arcname=f"x0x-{platform}/x0x")
                for name, data in signed_release_files(
                    archive, target_triple=target_triple
                ).items():
                    (tmp / "files" / name).write_bytes(data)

                unrelated = subprocess.Popen(["sleep", "60"], env=unsupervised_env())
                write_executable(
                    paths["fake_bin"] / "ps",
                    f"""#!/usr/bin/env sh
FMT=""
TPID=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) shift; FMT="$1" ;;
        -p) shift; TPID="$1" ;;
    esac
    shift
done
if [ "$TPID" != "{unrelated.pid}" ] || ! kill -0 "$TPID" 2>/dev/null; then
    exit 1
fi
case "$FMT" in
    state=) echo "S" ;;
    comm=) echo "sleep" ;;
    command=|args=) echo "sleep 60" ;;
esac
exit 0
""",
                )
                try:
                    instance_dir = (
                        paths["home"] / "Library" / "Application Support" / "x0x"
                        if os_name == "Darwin"
                        else paths["data_home"] / "x0x"
                    )
                    instance_dir.mkdir(parents=True, exist_ok=True)
                    (instance_dir / "instance.lock").write_text(
                        str(unrelated.pid), encoding="utf-8"
                    )
                    result = self._run_installer(tmp, paths, ["--autostart"])
                    self.assertIsNone(
                        unrelated.poll(),
                        "SIGTERM fallback must never signal an unrelated non-x0xd process",
                    )
                finally:
                    unrelated.kill()
                    unrelated.wait(timeout=5)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_custom_supervisor_rollover_stops_old_binary_for_respawn_and_fixes_warning(
        self,
    ) -> None:
        for os_name in ("Darwin", "Linux"):
            with self.subTest(os_name=os_name), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                old_supervised = subprocess.Popen(["sleep", "60"])
                try:
                    paths = self._prepare_fixture(
                        tmp,
                        os_name=os_name,
                        autostart_rc=1,
                        write_lock_pid="9393",
                        supervised_pid=old_supervised.pid,
                    )
                    platform = MACOS_PLATFORM if os_name == "Darwin" else PLATFORM
                    target_triple = (
                        MACOS_TARGET_TRIPLE if os_name == "Darwin" else TARGET_TRIPLE
                    )
                    archive_dir = tmp / "archive" / f"x0x-{platform}"
                    archive = tmp / f"x0x-{platform}.tar.gz"

                    # Simulate custom supervisor respawning the newly installed x0xd once
                    # the old supervised process is stopped via `x0x stop`.
                    write_executable(
                        archive_dir / "x0x",
                        f"""#!/usr/bin/env sh
if [ "$1" = "--verify-release-manifest" ]; then
    exit 0
fi
printf 'x0x:%s\\n' "$*" >> "{paths['events']}"
LAST=""
for arg do
    LAST="$arg"
done
case "$LAST" in
    autostart)
        echo "refused: conflicting launchd job com.saorsa.x0xd" >&2
        exit 1
        ;;
    stop)
        kill {old_supervised.pid} 2>/dev/null || true
        "$HOME/.local/bin/x0xd"
        exit 0
        ;;
esac
exit 0
""",
                    )
                    with tarfile.open(archive, "w:gz") as tar:
                        tar.add(archive_dir / "x0xd", arcname=f"x0x-{platform}/x0xd")
                        tar.add(archive_dir / "x0x", arcname=f"x0x-{platform}/x0x")
                    for name, data in signed_release_files(
                        archive, target_triple=target_triple
                    ).items():
                        (tmp / "files" / name).write_bytes(data)

                    instance_dir = (
                        paths["home"] / "Library" / "Application Support" / "x0x"
                        if os_name == "Darwin"
                        else paths["data_home"] / "x0x"
                    )
                    instance_dir.mkdir(parents=True, exist_ok=True)
                    (instance_dir / "instance.lock").write_text(
                        str(old_supervised.pid), encoding="utf-8"
                    )

                    result = self._run_installer(tmp, paths, ["--autostart"])
                    old_supervised.wait(timeout=5)
                finally:
                    if old_supervised.poll() is None:
                        old_supervised.kill()
                        old_supervised.wait(timeout=5)

                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                self.assertFalse(
                    paths["nohup_calls"].exists(),
                    "must not spawn nohup when existing custom supervisor respawns x0xd",
                )
                events = paths["events"].read_text(encoding="utf-8").splitlines()
                self.assertIn("x0x:autostart", events)
                self.assertIn("x0x:stop", events)
                self.assertLess(
                    events.index("x0x:autostart"),
                    events.index("x0x:stop"),
                    f"custom-supervised daemon must roll over after autostart refusal: {events}",
                )
                self.assertIn("  PID:      9393\n", result.stdout)
                self.assertIn("Note: kept existing service supervisor", result.stderr)
                self.assertNotIn("could not configure autostart on boot", result.stderr)
                self.assertNotIn("will not start on boot", result.stderr)


class InstallShellReleaseRedirectTests(unittest.TestCase):
    """Latest-release discovery through the github.com redirect."""

    def parse(self, headers: str) -> str:
        source = INSTALL_SH.read_text(encoding="utf-8")
        start = source.index("release_tag_from_location() {")
        end = source.index("\n}\n", start) + 3
        result = subprocess.run(
            ["sh", "-c", source[start:end] + "\nrelease_tag_from_location\n"],
            input=headers,
            text=True,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_location_header_to_tag(self) -> None:
        base = "https://github.com/saorsa-labs/x0x/releases/tag/"
        cases = (
            (f"HTTP/2 302\r\nlocation: {base}v0.73.0\r\n\r\n", "v0.73.0"),
            (f"Location: {base}v0.73.0/\r\n", "v0.73.0"),
            ("LOCATION:/saorsa-labs/x0x/releases/tag/v0.73.0/\n", "v0.73.0"),
            (f"Location: {base}v0.73.0?from=latest#notes\n", "v0.73.0"),
            ("HTTP/2 200\r\nserver: github.com\r\n\r\n", ""),
            ("", ""),
            ("Location: https://github.com/saorsa-labs/x0x/releases\r\n", ""),
            ("Location: https://github.com/saorsa-labs/x0x/releases/tag/\r\n", ""),
            (f"Location: {base}v0.73.0/extra\r\n", ""),
        )
        for headers, expected in cases:
            with self.subTest(headers=headers):
                self.assertEqual(self.parse(headers), expected)

    def run_lookup(self, *, redirect: str, api: str = "fail", token: dict | None = None,
                   args: list[str] | None = None, pinned: str | None = None):
        """Run the installer with a stub curl and stop at the first asset download."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin = tmp / "bin"
            fake_bin.mkdir()
            home = tmp / "home"
            home.mkdir()
            fake_uname(fake_bin)
            log = tmp / "calls.jsonl"
            stub = fake_bin / "curl"
            stub.write_text(
                f"#!{sys.executable}\n"
                + "import json, os, sys\n"
                + "args = sys.argv[1:]\n"
                + f"log = {str(log)!r}\n"
                + "with open(log, 'a') as f: f.write(json.dumps(args) + '\\n')\n"
                + "url = next((a for a in args if a.startswith('http')), '')\n"
                + "out = args[args.index('-o') + 1] if '-o' in args else None\n"
                + "if url == 'https://github.com/saorsa-labs/x0x/releases/latest':\n"
                + "    mode = os.environ['STUB_REDIRECT']\n"
                + "    if mode == 'fail': sys.exit(7)\n"
                + "    hdr = args[args.index('-D') + 1]\n"
                + "    with open(hdr, 'w', newline='') as f:\n"
                + "        if mode == 'missing': f.write('HTTP/2 200\\r\\n\\r\\n')\n"
                + "        else: f.write('HTTP/2 302\\r\\nlocation: https://github.com/saorsa-labs/x0x/releases/tag/' + mode + '\\r\\n\\r\\n')\n"
                + "    sys.exit(0)\n"
                + "if url == 'https://api.github.com/repos/saorsa-labs/x0x/releases/latest':\n"
                + "    if os.environ['STUB_API'] == 'fail': sys.exit(22)\n"
                + "    with open(out, 'w') as f: f.write(json.dumps({'tag_name': os.environ['STUB_API']}))\n"
                + "    sys.exit(0)\n"
                + "sys.exit(22)\n",
                encoding="utf-8",
            )
            stub.chmod(0o755)
            write_executable(fake_bin / "sleep", "#!/bin/sh\nexit 0\n")
            script = INSTALL_SH
            if pinned is not None:
                script = tmp / "install.sh"
                script.write_text(
                    INSTALL_SH.read_text(encoding="utf-8").replace("@X0X_INSTALL_TAG@", pinned, 1),
                    encoding="utf-8",
                )
            env = {
                "HOME": str(home),
                "X0X_HOME": str(home / ".x0x"),
                "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
                "TMPDIR": str(tmp),
                "STUB_REDIRECT": redirect,
                "STUB_API": api,
            }
            env.update(token or {})
            result = subprocess.run(
                ["sh", str(script), "--verify-only", *(args or [])],
                env=env, stdin=subprocess.DEVNULL, text=True,
                capture_output=True, timeout=30,
            )
            calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
            urls = [next((a for a in c if a.startswith("http")), "") for c in calls]
            return result, calls, urls

    def test_redirect_pins_downloads_without_api(self) -> None:
        for redirect in ("v0.73.0", "v0.73.0/"):
            with self.subTest(redirect=redirect):
                result, calls, urls = self.run_lookup(
                    redirect=redirect, token={"GITHUB_TOKEN": "test-token"}
                )
                self.assertEqual(urls[0], "https://github.com/saorsa-labs/x0x/releases/latest", result.stderr)
                self.assertIn("-D", calls[0])
                self.assertFalse(any("L" in a for a in calls[0] if a.startswith("-s")))
                self.assertFalse(any("api.github.com" in u for u in urls), urls)
                self.assertTrue(
                    urls[1].startswith("https://github.com/saorsa-labs/x0x/releases/download/v0.73.0/"),
                    urls,
                )
                self.assertFalse(any("test-token" in a for c in calls for a in c))

    def test_failed_redirect_falls_back_to_authenticated_api(self) -> None:
        for token, expected in (
            ({"GITHUB_TOKEN": "first", "GH_TOKEN": "second"}, "Authorization: Bearer first"),
            ({"GH_TOKEN": "second"}, "Authorization: Bearer second"),
            ({}, None),
        ):
            for redirect in ("fail", "missing"):
                with self.subTest(token=token, redirect=redirect):
                    result, calls, urls = self.run_lookup(redirect=redirect, api="v0.72.0", token=token)
                    self.assertEqual(
                        urls[:2],
                        [
                            "https://github.com/saorsa-labs/x0x/releases/latest",
                            "https://api.github.com/repos/saorsa-labs/x0x/releases/latest",
                        ],
                        result.stderr,
                    )
                    auth = [a for a in calls[1] if a.startswith("Authorization:")]
                    self.assertEqual(auth, [expected] if expected else [])
                    self.assertTrue(
                        urls[2].startswith("https://github.com/saorsa-labs/x0x/releases/download/v0.72.0/")
                    )
                    self.assertFalse(
                        any(a.startswith("Authorization:") for i, c in enumerate(calls) if i != 1 for a in c)
                    )

    def test_all_lookups_failing_prints_one_clear_error(self) -> None:
        result, _, urls = self.run_lookup(redirect="missing")
        self.assertNotEqual(result.returncode, 0)
        errors = [line for line in result.stderr.splitlines() if line.startswith("Error:")]
        self.assertEqual(len(errors), 1, result.stderr)
        for text in ("could not find the latest x0x release", "GitHub rate-limiting",
                     "network problem", "Try again in a few minutes", "--version v0.73.0"):
            self.assertIn(text, errors[0])
        self.assertFalse(any("/releases/download/" in u for u in urls))

    def test_pinned_and_explicit_versions_skip_lookup(self) -> None:
        for args, pinned in (
            ([], "v0.64.0"),
            (["--version", "v0.64.0"], None),
            (["--version=0.64.0"], None),
        ):
            with self.subTest(args=args, pinned=pinned):
                result, _, urls = self.run_lookup(redirect="fail", args=args, pinned=pinned)
                self.assertTrue(urls, result.stderr)
                self.assertTrue(
                    all(u.startswith("https://github.com/saorsa-labs/x0x/releases/download/v0.64.0/") for u in urls),
                    urls,
                )

    def test_invalid_explicit_version_downloads_nothing(self) -> None:
        for args in (["--version"], ["--version", "../main"], ["--version", "v1.2.3-rc.1"]):
            with self.subTest(args=args):
                result, _, urls = self.run_lookup(redirect="v0.73.0", args=args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(urls, [])

    def test_wget_reports_unreadable_redirect(self) -> None:
        # wget writes its own diagnostics to stderr, where the installer
        # records response headers. Those diagnostics are not a response.
        cases = (
            ("network error", "wget: unable to resolve host address 'github.com'\n", 4,
             "the releases/latest redirect could not be read"),
            ("nonzero with headers", "  HTTP/1.1 503 Service Unavailable\r\n", 8,
             "the releases/latest redirect could not be read"),
            ("success without headers", "Resolving github.com... done\n", 0,
             "the releases/latest redirect could not be read"),
            ("empty", "", 0,
             "the releases/latest redirect could not be read"),
            ("response without location", "  HTTP/1.1 200 OK\r\n", 0,
             "the releases/latest redirect had no release tag in its Location header"),
            ("location without tag", "  Location: https://github.com/saorsa-labs/x0x/releases\r\n", 0,
             "the releases/latest redirect had no release tag in its Location header"),
        )
        for name, output, code, expected in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                fake_bin = tmp / "bin"
                fake_bin.mkdir()
                home = tmp / "home"
                home.mkdir()
                fake_uname(fake_bin)
                response = tmp / "response"
                with response.open("w", encoding="utf-8", newline="") as f:
                    f.write(output)
                write_executable(
                    fake_bin / "wget",
                    "#!/bin/sh\n"
                    'case " $* " in\n'
                    f"  *' -S '*) cat {shlex.quote(str(response))} >&2; exit {code} ;;\n"
                    "esac\n"
                    "exit 1\n",
                )
                result = subprocess.run(
                    ["sh", str(INSTALL_SH), "--verify-only"],
                    env={
                        "HOME": str(home),
                        "X0X_HOME": str(home / ".x0x"),
                        "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
                        "TMPDIR": str(tmp),
                    },
                    stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=30,
                )
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(
                    f"could not find the latest x0x release ({expected}, and the GitHub API",
                    result.stderr,
                )

    def test_wget_reads_redirect_location(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_bin = tmp / "bin"
            fake_bin.mkdir()
            home = tmp / "home"
            home.mkdir()
            fake_uname(fake_bin)
            log = tmp / "wget.log"
            write_executable(
                fake_bin / "wget",
                "#!/bin/sh\n"
                f"printf '%s\\n' \"$*\" >> {shlex.quote(str(log))}\n"
                'case " $* " in\n'
                "  *' -S '*) printf '  HTTP/1.1 302 Found\\r\\n  Location: https://github.com/saorsa-labs/x0x/releases/tag/v0.73.0\\r\\n' >&2; exit 0 ;;\n"
                "esac\n"
                "exit 1\n",
            )
            write_executable(fake_bin / "sleep", "#!/bin/sh\nexit 0\n")
            result = subprocess.run(
                ["sh", str(INSTALL_SH), "--verify-only"],
                env={
                    "HOME": str(home),
                    "X0X_HOME": str(home / ".x0x"),
                    "PATH": f"{fake_bin}{os.pathsep}{installer_tools(tmp)}",
                    "TMPDIR": str(tmp),
                },
                stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=30,
            )
            calls = log.read_text(encoding="utf-8")
            self.assertIn("/releases/download/v0.73.0/", calls, result.stdout + result.stderr)
            self.assertNotIn("api.github.com", calls)


if __name__ == "__main__":
    unittest.main()
