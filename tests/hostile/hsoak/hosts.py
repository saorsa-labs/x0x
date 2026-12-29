"""Where lab processes run: this machine, or another lab machine over SSH.

A ``Host`` starts and stops processes, moves small files, samples process
resource use and gives the orchestrator a local URL for a node's REST API.
``LocalHost`` does it directly; ``SshHost`` does the same over one
non-interactive SSH identity, forwarding each API port to loopback so every
REST call still goes to ``127.0.0.1``.
"""

from __future__ import annotations

import base64
import json
import os
import shlex
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .common import log

# Sampler run on the node's own machine: one JSON object per pid.
# Works on Linux (/proc) and macOS (ps); fields that a platform cannot give
# cheaply are null.
_SAMPLER = r"""
import json, os, subprocess, sys, time
pids = [int(p) for p in sys.argv[1:]]
out = {"t": time.time(), "platform": sys.platform, "pids": {}}
def linux(pid):
    r = {"alive": True}
    try:
        st = open(f"/proc/{pid}/stat").read()
        f = st[st.rindex(")") + 2:].split()
        tck = os.sysconf("SC_CLK_TCK")
        r["cpu_s"] = (int(f[11]) + int(f[12])) / tck
        r["threads"] = int(f[17])
        for line in open(f"/proc/{pid}/status"):
            k, _, v = line.partition(":")
            if k in ("VmRSS", "RssAnon", "RssFile", "VmHWM", "VmSwap"):
                r[k] = int(v.split()[0]) / 1024.0
        try:
            r["fds"] = len(os.listdir(f"/proc/{pid}/fd"))
        except OSError:
            r["fds"] = None
        try:
            for line in open(f"/proc/{pid}/io"):
                k, _, v = line.partition(":")
                if k in ("read_bytes", "write_bytes"):
                    r[k] = int(v)
        except OSError:
            pass
    except (OSError, ValueError):
        return {"alive": False}
    return r
def darwin(pid):
    try:
        o = subprocess.run(["ps", "-o", "rss=,time=,state=", "-p", str(pid)],
                           capture_output=True, text=True, timeout=10).stdout.split()
        if len(o) < 2:
            return {"alive": False}
        parts = o[1].replace("-", ":").split(":")
        secs = 0.0
        for p in parts:
            secs = secs * 60 + float(p)
        r = {"alive": True, "VmRSS": int(o[0]) / 1024.0, "cpu_s": secs}
        try:
            t = subprocess.run(["ps", "-M", "-p", str(pid)], capture_output=True, text=True, timeout=10)
            r["threads"] = max(0, len(t.stdout.strip().splitlines()) - 1)
        except Exception:
            r["threads"] = None
        try:
            l = subprocess.run(["lsof", "-a", "-p", str(pid), "-Fn"], capture_output=True, text=True, timeout=10)
            r["fds"] = sum(1 for x in l.stdout.splitlines() if x.startswith("f"))
        except Exception:
            r["fds"] = None
        return r
    except Exception:
        return {"alive": False}
for pid in pids:
    out["pids"][str(pid)] = linux(pid) if sys.platform.startswith("linux") else darwin(pid)
try:
    out["load1"] = os.getloadavg()[0]
    out["ncpu"] = os.cpu_count()
except OSError:
    pass
print(json.dumps(out))
"""

_DU = r"""
import json, os, sys
out = {}
for root in sys.argv[1:]:
    total = 0
    for d, _, files in os.walk(root):
        for f in files:
            try:
                total += os.lstat(os.path.join(d, f)).st_size
            except OSError:
                pass
    out[root] = total
print(json.dumps(out))
"""


class Proc:
    """A process the harness started. Only these are ever signalled."""

    def __init__(self, host: "Host", pid: int, popen: subprocess.Popen | None, label: str):
        self.host = host
        self.pid = pid
        self.popen = popen
        self.label = label
        self.exit_code: int | None = None

    def alive(self) -> bool:
        if self.popen is not None:
            rc = self.popen.poll()
            if rc is not None:
                self.exit_code = rc
            return rc is None
        return self.host.pid_alive(self.pid)

    def signal(self, sig: int) -> None:
        if self.popen is not None:
            if self.popen.poll() is None:
                try:
                    self.popen.send_signal(sig)
                except ProcessLookupError:
                    pass
            return
        self.host.kill_pid(self.pid, sig)

    def wait(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        if self.popen is not None:
            try:
                self.exit_code = self.popen.wait(timeout=timeout)
                return True
            except subprocess.TimeoutExpired:
                return False
        while time.monotonic() < deadline:
            if not self.host.pid_alive(self.pid):
                return True
            time.sleep(0.3)
        return False

    def stop(self, grace: float = 10.0) -> str:
        """SIGTERM, then SIGKILL after ``grace``. Returns how it ended."""
        if not self.alive():
            return "already-exited"
        self.signal(signal.SIGTERM)
        if self.wait(grace):
            return "sigterm"
        self.signal(signal.SIGKILL)
        self.wait(5.0)
        return "sigkill"


class Host:
    name = "host"
    lab_ip = "127.0.0.1"
    is_local = True

    def run(self, argv: list[str], timeout: float = 60.0, input_text: str | None = None) -> tuple[int, str, str]:
        raise NotImplementedError

    def spawn(self, argv: list[str], log_path: str, env: dict[str, str], cwd: str, label: str) -> Proc:
        raise NotImplementedError

    def pid_alive(self, pid: int) -> bool:
        raise NotImplementedError

    def kill_pid(self, pid: int, sig: int) -> None:
        raise NotImplementedError

    def mkdirs(self, path: str) -> None:
        raise NotImplementedError

    def write_text(self, path: str, text: str) -> None:
        raise NotImplementedError

    def read_text(self, path: str) -> str | None:
        raise NotImplementedError

    def tail(self, path: str, max_bytes: int) -> str:
        raise NotImplementedError

    def read_from(self, path: str, offset: int, max_bytes: int) -> tuple[int, bytes] | None:
        """Up to ``max_bytes`` raw bytes of ``path`` starting at byte ``offset``.

        Returns ``(size, data)``, where ``size`` is the file's current size, or
        ``None`` when the file cannot be read. When ``offset`` is at or past the
        end, ``data`` is empty; a ``size`` below the caller's offset means the
        file shrank (rotated or truncated) and the caller resets.
        """
        raise NotImplementedError

    def put(self, local: Path, remote: str) -> None:
        raise NotImplementedError

    def fetch_dir(self, remote: str, local: Path) -> None:
        raise NotImplementedError

    def api_base(self, port: int) -> str:
        return f"http://127.0.0.1:{port}"

    def sample(self, pids: list[int]) -> dict[str, Any]:
        rc, out, err = self.python(_SAMPLER, [str(p) for p in pids], timeout=30)
        if rc != 0:
            return {"error": err.strip()[-300:], "pids": {}}
        try:
            return json.loads(out)
        except ValueError:
            return {"error": "bad sampler output", "pids": {}}

    def du(self, paths: list[str]) -> dict[str, int]:
        if not paths:
            return {}
        rc, out, _ = self.python(_DU, paths, timeout=120)
        if rc != 0:
            return {}
        try:
            return json.loads(out)
        except ValueError:
            return {}

    def python(self, script: str, args: list[str], timeout: float) -> tuple[int, str, str]:
        raise NotImplementedError

    def close(self) -> None:
        pass


class LocalHost(Host):
    is_local = True

    def __init__(self, name: str = "local", lab_ip: str = "127.0.0.1") -> None:
        self.name = name
        self.lab_ip = lab_ip

    def run(self, argv, timeout=60.0, input_text=None):
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, input=input_text)
            return p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            return 124, "", "timeout"
        except OSError as exc:
            return 127, "", str(exc)

    def python(self, script, args, timeout):
        return self.run([sys.executable, "-I", "-c", script, *args], timeout=timeout)

    def spawn(self, argv, log_path, env, cwd, label):
        full_env = dict(os.environ)
        full_env.update(env)
        out = open(log_path, "ab")
        try:
            popen = subprocess.Popen(
                argv,
                stdout=out,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                env=full_env,
                cwd=cwd,
                start_new_session=True,
            )
        finally:
            out.close()
        return Proc(self, popen.pid, popen, label)

    def pid_alive(self, pid):
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    def kill_pid(self, pid, sig):
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            pass

    def mkdirs(self, path):
        Path(path).mkdir(parents=True, exist_ok=True)

    def write_text(self, path, text):
        Path(path).write_text(text, encoding="utf-8")

    def read_text(self, path):
        try:
            return Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def tail(self, path, max_bytes):
        try:
            with open(path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - max_bytes))
                return fh.read().decode("utf-8", errors="replace")
        except OSError:
            return ""

    def read_from(self, path, offset, max_bytes):
        try:
            with open(path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                if offset >= size:
                    return size, b""
                fh.seek(offset)
                return size, fh.read(max_bytes)
        except OSError:
            return None

    def put(self, local, remote):
        if Path(local).resolve() != Path(remote).resolve():
            import shutil

            shutil.copy2(local, remote)

    def fetch_dir(self, remote, local):
        pass  # already on this machine


class SshHost(Host):
    """A second lab machine. ``target`` is what ``ssh`` accepts (``user@host``)."""

    is_local = False

    def __init__(self, name: str, target: str, lab_ip: str, ssh_bin: str = "ssh", ssh_opts: list[str] | None = None) -> None:
        self.name = name
        self.target = target
        self.lab_ip = lab_ip
        self.ssh_bin = ssh_bin
        self.ssh_opts = ssh_opts or [
            "-o", "BatchMode=yes",
            "-o", "ControlMaster=no",
            "-o", "ControlPath=none",
            "-o", "ConnectTimeout=15",
            "-o", "ServerAliveInterval=20",
            "-o", "ServerAliveCountMax=3",
        ]
        self._forwards: dict[int, tuple[int, subprocess.Popen]] = {}

    def _ssh(self, remote_cmd: str) -> list[str]:
        return [self.ssh_bin, *self.ssh_opts, self.target, remote_cmd]

    def run(self, argv, timeout=60.0, input_text=None):
        cmd = self._ssh(" ".join(shlex.quote(a) for a in argv))
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_text)
            return p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            return 124, "", "timeout"
        except OSError as exc:
            return 127, "", str(exc)

    def python(self, script, args, timeout):
        cmd = self._ssh("python3 -I - " + " ".join(shlex.quote(a) for a in args))
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=script)
            return p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            return 124, "", "timeout"
        except OSError as exc:
            return 127, "", str(exc)

    def spawn(self, argv, log_path, env, cwd, label):
        exports = " ".join(f"{k}={shlex.quote(v)}" for k, v in env.items())
        inner = (
            f"cd {shlex.quote(cwd)} && exec env {exports} "
            + " ".join(shlex.quote(a) for a in argv)
            + f" >> {shlex.quote(log_path)} 2>&1 < /dev/null"
        )
        # setsid + nohup: the process outlives this SSH session; the pid is
        # the only handle the harness keeps, and the only one it signals.
        remote = f"nohup setsid sh -c {shlex.quote(inner)} > /dev/null 2>&1 & echo $!"
        rc, out, err = self.run(["sh", "-c", remote], timeout=45)
        if rc != 0 or not out.strip().isdigit():
            raise RuntimeError(f"{self.name}: could not start {label}: rc={rc} {err.strip()[-200:]}")
        return Proc(self, int(out.strip()), None, label)

    def pid_alive(self, pid):
        rc, _, _ = self.run(["kill", "-0", str(pid)], timeout=20)
        return rc == 0

    def kill_pid(self, pid, sig):
        self.run(["kill", f"-{int(sig)}", str(pid)], timeout=20)

    def mkdirs(self, path):
        rc, _, err = self.run(["mkdir", "-p", path], timeout=30)
        if rc != 0:
            raise RuntimeError(f"{self.name}: mkdir {path}: {err.strip()}")

    def write_text(self, path, text):
        rc, _, err = self.run(["sh", "-c", f"cat > {shlex.quote(path)}"], timeout=30, input_text=text)
        if rc != 0:
            raise RuntimeError(f"{self.name}: write {path}: {err.strip()}")

    def read_text(self, path):
        rc, out, _ = self.run(["cat", path], timeout=30)
        return out if rc == 0 else None

    def tail(self, path, max_bytes):
        rc, out, _ = self.run(["tail", "-c", str(int(max_bytes)), path], timeout=30)
        return out if rc == 0 else ""

    def read_from(self, path, offset, max_bytes):
        # Size on the first line, then the byte range base64-encoded so byte
        # offsets stay exact through the text-mode ssh pipe.
        q = shlex.quote(path)
        script = (f"wc -c < {q} | tr -d ' ' && "
                  f"tail -c +{int(offset) + 1} {q} | head -c {int(max_bytes)} | base64")
        rc, out, _ = self.run(["sh", "-c", script], timeout=60)
        if rc != 0:
            return None
        first, _, rest = out.partition("\n")
        try:
            size = int(first.strip())
        except ValueError:
            return None
        if offset >= size:
            return size, b""
        try:
            return size, base64.b64decode(rest)
        except (ValueError, TypeError):
            return None

    def put(self, local, remote):
        with open(local, "rb") as fh:
            cmd = self._ssh(f"cat > {shlex.quote(remote)} && chmod 755 {shlex.quote(remote)}")
            p = subprocess.run(cmd, stdin=fh, capture_output=True, timeout=900)
        if p.returncode != 0:
            raise RuntimeError(f"{self.name}: upload {local}: {p.stderr.decode(errors='replace')[-200:]}")

    def fetch_dir(self, remote, local):
        local.mkdir(parents=True, exist_ok=True)
        cmd = self._ssh(f"tar -C {shlex.quote(remote)} -cf - .")
        with subprocess.Popen(cmd, stdout=subprocess.PIPE) as src:
            subprocess.run(["tar", "-C", str(local), "-xf", "-"], stdin=src.stdout, check=False)

    def api_base(self, port):
        if port not in self._forwards:
            local_port = _free_port()
            cmd = [
                self.ssh_bin, *self.ssh_opts, "-N",
                "-o", "ExitOnForwardFailure=yes",
                "-L", f"127.0.0.1:{local_port}:127.0.0.1:{port}",
                self.target,
            ]
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self._forwards[port] = (local_port, proc)
            _wait_listening(local_port, 20.0)
            log(f"{self.name}: API {port} forwarded to 127.0.0.1:{local_port}")
        return f"http://127.0.0.1:{self._forwards[port][0]}"

    def close(self):
        for _, proc in self._forwards.values():
            if proc.poll() is None:
                proc.terminate()
        self._forwards.clear()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_listening(port: int, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.0):
                return
        except OSError:
            time.sleep(0.2)
