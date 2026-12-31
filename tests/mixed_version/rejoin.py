#!/usr/bin/env python3
"""Signed rejoin with one v0.73.0 daemon among three real daemons.

run.sh runs every combination.

usage: [B_ROLE=member] rejoin.py <new-bin-dir> <old-bin-dir> <work-dir> <old-role> <plane> <race> <port-base>
  old-role  chosen | handling | member   (what the v0.73.0 daemon is)
  plane     public_open | public_request_secure
  race      1 (the leave was displaced) | 2 (the leave still fits the chain)

a commits what displaces the leave, so it is the admin chosen to act on it.
d is the admin that handles the rejoin. b leaves and rejoins and is always
new. With old-role member, a does both and the third daemon is a plain
member. Everything stays on 127.0.0.1 under a private network id. Only the
processes started here are ever signalled.

B_ROLE=member keeps b a plain member. When an admin leaves, another admin
renews the remaining admins at once, and an old handling admin can seal beside
that commit. old-role "all" runs v0.73.0 everywhere, as a control.
"""
from concurrent.futures import ThreadPoolExecutor
import base64, json, os, pathlib, signal, subprocess, sys, time, urllib.error, urllib.request

NEW, OLD, WORK, ROLE, PLANE, RACE, BASE = sys.argv[1:8]
BASE, RACE = int(BASE), int(RACE)
B_ROLE = os.environ.get("B_ROLE", "admin")
NAME = f"{ROLE}-{PLANE}-race{RACE}" + ("" if B_ROLE == "admin" else "-plain")
ROOT = pathlib.Path(WORK) / NAME
START = time.time()
ROOT.mkdir(parents=True)
LOG = open(ROOT / "scenario.log", "w")


def say(text):
    line = f"{time.time() - START:7.1f} {text}"
    print(line, file=LOG, flush=True)
    print(f"[{NAME}] {line}", flush=True)


class Node:
    def __init__(self, name, index, binary):
        self.name, self.binary = name, binary
        self.api, self.quic = BASE + index, BASE + 10 + index
        self.dir = ROOT / name
        (self.dir / "home").mkdir(parents=True)
        self.proc = None

    def start(self, peers):
        boot = ", ".join(f'"127.0.0.1:{p.quic}"' for p in peers)
        (self.dir / "config.toml").write_text(
            f'instance_name = "{NAME.replace('_', '-')}-{self.name}"\nnetwork_id = "x0x.rejoin.{NAME}"\n'
            f'data_dir = "{self.dir}/data"\nidentity_dir = "{self.dir}/identity"\n'
            f'api_address = "127.0.0.1:{self.api}"\nbind_address = "127.0.0.1:{self.quic}"\n'
            f"mdns_enabled = false\nport_mapping_enabled = false\nbootstrap_peers = [{boot}]\n"
            'log_level = "info"\n[update]\nenabled = false\n')
        env = {"HOME": str(self.dir / "home"), "X0X_HOME": str(self.dir / "home"),
               "PATH": "/usr/bin:/bin", "RUST_LOG": "info"}
        with open(self.dir / "x0xd.log", "ab") as out:
            self.proc = subprocess.Popen(
                [f"{self.binary}/x0xd", "--config", str(self.dir / "config.toml"),
                 "--no-hard-coded-bootstrap", "--no-port-mapping"],
                stdout=out, stderr=out, stdin=subprocess.DEVNULL, cwd=self.dir, env=env)
        until(f"{self.name} healthy", 60, lambda: self.call("GET", "/health")[0] == 200)
        self.id = self.call("GET", "/agent")[1]["agent_id"]

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGCONT)
            self.proc.terminate()
            try:
                self.proc.wait(30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

    def call(self, method, path, body=None, timeout=20):
        try:
            token = (self.dir / "data" / "api-token").read_text().strip()
        except OSError:
            return 0, {}
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.api}{path}", method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as reply:
                return reply.status, json.loads(reply.read() or b"{}")
        except urllib.error.HTTPError as error:
            raw = error.read()
            try:
                return error.code, json.loads(raw)
            except ValueError:
                return error.code, {"raw": raw.decode(errors="replace")}
        except (OSError, ValueError) as error:
            return 0, {"error": str(error)}

    def head(self):
        body = self.call("GET", f"/groups/{gid}/state")[1]
        return body.get("state_revision"), body.get("state_hash")

    def role_of(self, agent):
        members = self.call("GET", f"/groups/{gid}/members")[1].get("members", [])
        for member in members:
            if member.get("agent_id") == agent and str(member.get("state")).lower() == "active":
                return str(member.get("role")).lower()
        return None

    def quarantined(self):
        return self.call("GET", f"/groups/{gid}")[1].get("fork_quarantine") is not None

    def stored_groups(self):
        try:
            text = (self.dir / "data" / "named_groups.json").read_text()
        except OSError:
            return ""
        return text


def until(label, limit, test):
    deadline = time.time() + limit
    while time.time() < deadline:
        if test():
            return
        time.sleep(0.2)
    raise AssertionError(f"timed out after {limit} s: {label}")


def ok(reply, label):
    if reply[0] not in (200, 201, 202):
        raise AssertionError(f"{label}: {reply}")
    say(f"{label}: {reply[0]}")
    return reply[1]


def invite(by):
    body = ok(by.call("POST", f"/groups/{gid}/invite", {}), f"{by.name} creates an invite")
    return body.get("invite_link") or body["invite"]


def departure():
    try:
        saved = json.loads((b.dir / "data" / "group-departures.json").read_text())
    except (OSError, ValueError):
        return {}
    return saved["groups"][0] if saved["groups"] else {}


def view():
    rows = {n.name: {"head": n.head(), "b": n.role_of(b.id), "quarantined": n.quarantined()}
            for n in nodes}
    entry = departure()
    rows["departure"] = {k: entry.get(k) for k in ("phase", "acknowledged", "last_seq")}
    return rows


gid = None
nodes = []
result = {"scenario": NAME, "pass": False}
try:
    a = Node("a", 0, OLD if ROLE in ("chosen", "all") else NEW)
    b = Node("b", 1, OLD if ROLE == "all" else NEW)
    d = Node("d" if ROLE != "member" else "c", 2, NEW if ROLE == "chosen" else OLD)
    nodes = [a, b, d]
    handler = a if ROLE == "member" else d
    a.start([])
    b.start([a])
    d.start([a, b])
    result["versions"] = {n.name: n.call("GET", "/health")[1].get("version") for n in nodes}
    result["binaries"] = {n.name: "v0.73.0" if n.binary == OLD else "branch" for n in nodes}
    for n in nodes:
        until(f"{n.name} has two peers", 60,
              lambda: len(n.call("GET", "/peers")[1].get("peers", [])) >= 2)
        n.call("POST", "/announce", {})
    created = ok(a.call("POST", "/groups", {"name": "rejoin", "description": "", "preset": PLANE}), "a creates the group")
    gid = created["group_id"]
    for n in (d, b):
        ok(n.call("POST", "/groups/join", {"invite": invite(a)}, 60), f"{n.name} joins")
        until(f"{n.name} is seated", 90, lambda: a.role_of(n.id) and n.role_of(n.id))
    for n in [n for n in (d, b) if not (n is d and ROLE == "member") and not (n is b and B_ROLE == "member")]:
        ok(a.call("PATCH", f"/groups/{gid}/members/{n.id}/role", {"role": "admin"}), f"{n.name} is an admin")
    until("one head P", 90, lambda: a.head()[0] and a.head() == b.head() == d.head())
    p = a.head()
    say(f"P = {p}")
    link = invite(handler)

    # b must leave at P, so nothing may reach it before that.
    b.stop()
    if RACE == 1:
        ok(a.call("PATCH", f"/groups/{gid}", {"name": "renamed"}), "a commits X")
        until("the third daemon has X", 60, lambda: d.head() == a.head() != p)
    for n in (a, d):
        n.proc.send_signal(signal.SIGSTOP)
    try:
        b.start([a, d])
        assert b.head() == p, f"b is not at P: {b.head()}"
        ok(b.call("DELETE", f"/groups/{gid}"), "b leaves")
        leave = departure()["leaves"][-1]["event"] if b.binary == NEW else None
        (ROOT / "leave.json").write_text(json.dumps(leave))
        ok(b.call("POST", "/groups/join", {"invite": link}, 60), "b rejoins with the invite")
    finally:
        for n in (a, d):
            n.proc.send_signal(signal.SIGCONT)

    new_handler = handler.binary == NEW
    until("the rejoin reached its admin", 90, lambda: departure().get("acknowledged") if new_handler else b.role_of(b.id))
    if new_handler:
        # In race 2 the seat can come from a new add, which stores no statement.
        assert RACE == 2 or "member_rejoins" in handler.stored_groups(), "the statement is not stored"
    else:
        time.sleep(10)
        assert "member_rejoins" not in handler.stored_groups()
    result["before_leave"] = view()
    say(f"before the leave arrives: {json.dumps(result['before_leave'])}")

    payload = base64.b64encode(json.dumps(leave).encode()).decode()

    def deliver(n):
        status, body = b.call("POST", "/direct/send", {"agent_id": n.id, "payload": payload}, 60)
        say(f"late leave to {n.name}: {status} {json.dumps(body)[:160]}")
        # 504 means sent without an acknowledgement.
        return status in (200, 202, 504)

    with ThreadPoolExecutor() as pool:
        assert leave is None or all(pool.map(deliver, (a, d))), "the late leave was not sent"

    changes, deadline = [], time.time() + 45
    while time.time() < deadline:
        now = {n.name: n.role_of(b.id) for n in nodes}
        if not changes or changes[-1][1] != now:
            changes.append((round(time.time() - START, 1), now))
        time.sleep(0.5)
    if RACE == 2:
        def back():
            return b.role_of(b.id) == "member" and a.head() == b.head() == d.head()
        try:
            until("b is seated again on one head", 60, back)
            result["b_returned"] = "by itself"
        except AssertionError:
            result["stuck"] = view()
            say(f"stuck: {json.dumps(result['stuck'])}")
            # Only an admin on v0.73.0 may leave b needing the user (design
            # sections 6 and 10, limits 1 and 3): leave, then a fresh invite.
            if ROLE == "member":
                raise
            if a.quarantined() or d.quarantined():
                raise AssertionError("two admins sealed beside each other: fork")
            say(f"b leaves again: {b.call('DELETE', f'/groups/{gid}')[0]}")
            until("no admin lists b", 480, lambda: not a.role_of(b.id) and not d.role_of(b.id))
            ok(b.call("POST", "/groups/join", {"invite": invite(a if a.binary == NEW else d)}, 60), "b joins with a fresh invite")
            until("b is seated on one head after a fresh invite", 120, back)
            result["b_returned"] = "with a fresh invite"
        # An owed exclusion would remove b within its 18 s window.
        for _ in range(30):
            assert back(), f"b lost its seat again: {view()}"
            time.sleep(1)
    result["roles_of_b"] = changes
    result["quarantined_old_daemons"] = [n.name for n in nodes if n.binary == OLD and n.quarantined()]
    after = result["after_leave"] = view()
    say(f"after: {json.dumps(after)}")

    names = [n.name for n in nodes]
    new = [n.name for n in nodes if n.binary == NEW]
    checks = result["checks"] = {
        "b is listed by every daemon": all(after[n]["b"] for n in names),
        "no new daemon is quarantined": not any(after[n]["quarantined"] for n in new),
        "new daemons hold one head": len({tuple(after[n]["head"]) for n in new}) <= 1,
        "no daemon crashed": all(n.proc.poll() is None for n in nodes),
    }
    if RACE == 1:
        checks["b was never removed"] = all(all(roles.values()) for _, roles in changes)
        checks["b keeps its role"] = all(after[n]["b"] == B_ROLE for n in names)
    else:
        checks["b returns as a member"] = all(after[n]["b"] == "member" for n in names)
        checks["one head"] = len({tuple(after[n]["head"]) for n in names}) == 1
    if PLANE == "public_request_secure":
        sealed = b.call("POST", f"/groups/{gid}/secure/encrypt", {"payload_b64": base64.b64encode(b"back").decode()})
        # A quarantined v0.73.0 daemon refuses to decrypt (#2986), so then the
        # other admin reads the message.
        reader = next(n for n in (handler, a, d) if n is not b and not after[n.name]["quarantined"])
        opened = reader.call("POST", f"/groups/{gid}/secure/decrypt", {k: sealed[1].get(k) for k in ("ciphertext_b64", "nonce_b64", "secret_epoch")})
        result["message"] = {"encrypt": sealed[0], "decrypt": opened[0], "reader": reader.name}
        checks["an admin can read what b encrypts"] = base64.b64decode(opened[1].get("payload_b64", "")) == b"back"
    result["pass"] = all(checks.values())
except Exception as error:
    result["error"] = f"{type(error).__name__}: {error}"
    try:
        result["at_error"] = view()
    except Exception:
        pass
finally:
    for n in nodes:
        n.stop()
    for n in nodes:
        text = (n.dir / "x0xd.log").read_text(errors="replace")
        result.setdefault("panics", {})[n.name] = text.count("panicked at")
    result["pass"] = result["pass"] and not any(result.get("panics", {}).values())
    (ROOT / "result.json").write_text(json.dumps(result, indent=1))
    say("PASS" if result["pass"] else f"FAIL {result.get('error')} {result.get('checks')}")
sys.exit(0 if result["pass"] else 1)
