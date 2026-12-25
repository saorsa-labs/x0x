#!/usr/bin/env python3
"""x0x Phase-B VPS dogfood — groups + contacts on the live 6-node fleet.

Uses targeted direct discovery with PubSub fallback to learn every runner's
agent_id, then drives `e2e_dogfood_groups.py`-style
scenarios against the fleet:

    - Anchor node (default NYC) creates a public_open named group.
    - Anchor DMs each remote runner the invite link (Phase A control plane).
    - Each runner joins the group via local API; reports back via DM.
    - Anchor posts the kickoff group message; each runner posts a reply
      from its OWN daemon.
    - Anchor verifies (a) every member sees themselves in roster from
      their local view, (b) anchor roster converges to include every
      joined runner before replies are sent, and (c) every member's own
      and anchor-observed /groups/:id/messages caches contain the expected
      bodies.
    - Anchor exercises the contacts lifecycle: every remote runner
      add → trust=Trusted → trust=Blocked → remove a synthetic peer.

Default mode is strict: every expected runner must be discovered and join.
Use --allow-skips only for resilience drills where validating a reachable
subset is acceptable.

Use:

    bash tests/e2e_deploy.sh           # ensure runners are deployed
    python3 tests/e2e_vps_groups.py [--anchor nyc]

Exits 0 only if every blocking assertion passes.
"""
from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import queue
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from e2e_tunnel import start_ssh_tunnel, stop_ssh_tunnel
from result_framing import RESULT_PREFIX_V2, ResultReassembler
from x0x_network import refuse_removed_host_ips

DISCOVER_TOPIC = "x0x.test.discover.v1"
LEGACY_RESULTS_TOPIC = "x0x.test.results.v1"
COMMAND_HTTP_TIMEOUT_SECS = 15.0
DISCOVER_DIRECT_WORKERS = 8
COMMAND_RETRY_BACKOFF_SECS = sum(min(8, 2 * attempt) for attempt in range(1, 5))
COMMAND_DISPATCH_BUDGET_SECS = (
    (5 * COMMAND_HTTP_TIMEOUT_SECS) + COMMAND_RETRY_BACKOFF_SECS + 1.0
)
PREFIX_CMD = b"x0xtest|cmd|"
PREFIX_RES = b"x0xtest|res|"

NODES_DEFAULT: List[str] = [
    "nyc",
    "sfo",
    "helsinki",
    "nuremberg",
    "singapore",
    "sydney",
]


def now_ms() -> int:
    return int(time.time() * 1000)


def safe_error_outcome(exc: BaseException) -> Dict[str, Any]:
    """The shared e2e_vps_kv redaction (allow-listed class + HTTP status only).

    Imported at call time: e2e_vps_kv imports this module at load time.
    """
    from e2e_vps_kv import safe_error_outcome as shared
    return shared(exc)


# ─── token-file parsing ────────────────────────────────────────────────


def load_tokens(path: str, var_prefix: str = "") -> Dict[str, Tuple[str, str]]:
    """`var_prefix` ("PROD" or "TEST") narrows to one network's vars."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"token file not found: {path}")
    ips: Dict[str, str] = {}
    toks: Dict[str, str] = {}
    if var_prefix:
        pat = re.compile(r'^' + re.escape(var_prefix) + r'_([A-Z]+)_(IP|TK)="?([^"]+)"?\s*$')
    else:
        pat = re.compile(r'^([A-Z]+)_(IP|TK)="?([^"]+)"?\s*$')
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = pat.match(line)
            if not m:
                continue
            n = m.group(1).lower()
            kind = m.group(2)
            value = m.group(3)
            if kind == "IP":
                ips[n] = value
            else:
                toks[n] = value
    out = {n: (ips[n], toks[n]) for n in ips if n in toks}
    refuse_removed_host_ips(out, path)
    return out


# ─── HTTP / SSE plumbing ──────────────────────────────────────────────


class X0xClient:
    def __init__(self, base_url: str, token: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token

    def _req(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        timeout: float = 15.0,
    ) -> Dict[str, Any]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + path,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read() or b"{}")

    def health(self) -> Dict[str, Any]:
        return self._req("GET", "/health")

    def agent(self) -> Dict[str, Any]:
        return self._req("GET", "/agent")

    def subscribe(self, topic: str) -> Dict[str, Any]:
        # Fleet daemons are strangers: opt out of the trusted-only default (#2473).
        return self._req(
            "POST", "/subscribe", body={"topic": topic, "publishers": "anyone"},
        )

    def publish(self, topic: str, payload: bytes) -> Dict[str, Any]:
        return self._req(
            "POST", "/publish",
            body={"topic": topic,
                  "payload": base64.b64encode(payload).decode("ascii")},
        )

    def direct_send(
        self, agent_id: str, payload: bytes,
        require_ack_ms: Optional[int] = None,
        timeout: float = 15.0,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "agent_id": agent_id,
            "payload": base64.b64encode(payload).decode("ascii"),
        }
        if require_ack_ms is not None:
            body["require_ack_ms"] = require_ack_ms
        return self._req("POST", "/direct/send", body=body, timeout=timeout)

    def perform(self, action: str, params: Dict[str, Any]) -> Dict[str, Any]:
        if action == "contact_list":
            return self._req("GET", "/contacts")
        if action == "contact_add":
            body: Dict[str, Any] = {
                "agent_id": params["agent_id"],
                "trust_level": params.get("trust_level", "Unknown"),
            }
            if params.get("label") is not None:
                body["label"] = params["label"]
            return self._req("POST", "/contacts", body=body)
        if action == "contact_update":
            return self._req(
                "PATCH", f"/contacts/{params['agent_id']}",
                body={"trust_level": params["trust_level"]},
            )
        if action == "contact_remove":
            return self._req(
                "DELETE", f"/contacts/{params['agent_id']}",
            )
        if action == "group_create":
            body = {
                "name": params["name"],
                "description": params.get("description", ""),
            }
            if params.get("preset") is not None:
                body["preset"] = params["preset"]
            return self._req("POST", "/groups", body=body)
        if action == "group_invite":
            payload: Dict[str, Any] = {}
            if params.get("expiry_secs") is not None:
                payload["expiry_secs"] = params["expiry_secs"]
            return self._req(
                "POST", f"/groups/{params['group_id']}/invite", body=payload,
            )
        if action == "group_members":
            return self._req(
                "GET", f"/groups/{params['group_id']}/members",
            )
        if action == "group_send_message":
            return self._req(
                "POST", f"/groups/{params['group_id']}/send",
                body={
                    "body": params["body"],
                    "kind": params.get("kind", "chat"),
                },
            )
        if action == "group_messages":
            return self._req(
                "GET", f"/groups/{params['group_id']}/messages",
            )
        if action == "group_state_commits":
            path = (
                f"/groups/{params['group_id']}/state/commits"
                f"?from_revision={params.get('from_revision', 0)}"
            )
            if params.get("limit") is not None:
                path += f"&limit={params['limit']}"
            return self._req("GET", path)
        raise ValueError(f"unhandled action: {action}")

    def open_sse(self, path: str, timeout: float = 3600 * 6):
        req = urllib.request.Request(
            self.base_url + path,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "text/event-stream",
            },
        )
        return urllib.request.urlopen(req, timeout=timeout)


# ─── result-router ─────────────────────────────────────────────────────


@dataclass
class Runner:
    name: str
    agent_id: str
    machine_id: str = ""
    request_id: Optional[str] = None
    received_at_monotonic: Optional[float] = None


@dataclass
class CommandWaiter:
    request_id: str
    queue: "queue.Queue[Dict[str, Any]]" = field(default_factory=queue.Queue)


class ResultRouter:
    def __init__(self, log: logging.Logger) -> None:
        self.log = log
        self._lock = threading.Lock()
        self._waiters: Dict[str, CommandWaiter] = {}
        self._expected_senders: Dict[str, str] = {}
        self._discover_q: "queue.Queue[Runner]" = queue.Queue()
        self._stop = threading.Event()
        self._chunks = ResultReassembler()

    def register_pending(
        self, w: CommandWaiter, sender: str, dispatch_deadline: float,
    ) -> None:
        with self._lock:
            self._waiters[w.request_id] = w
            self._expected_senders[w.request_id] = sender
            if not self._chunks.register_pending(
                w.request_id, [sender], dispatch_deadline,
            ):
                self._waiters.pop(w.request_id, None)
                self._expected_senders.pop(w.request_id, None)
                raise ValueError("result request metadata exceeds framing bounds")

    def deregister(self, rid: str) -> None:
        with self._lock:
            self._waiters.pop(rid, None)
            self._expected_senders.pop(rid, None)
            self._chunks.deregister(rid)

    def arm(self, rid: str, deadline: float) -> bool:
        return self._chunks.arm(rid, deadline)

    def deliver_chunk(self, sender: str, wire: bytes) -> None:
        envelope = self._chunks.accept(sender, wire)
        if envelope is not None:
            self.deliver(envelope, sender)

    def stop(self) -> None:
        self._stop.set()

    def stopped(self) -> bool:
        return self._stop.is_set()

    def deliver(
        self, envelope: Dict[str, Any], sender: Optional[str] = None,
    ) -> None:
        kind = envelope.get("kind")
        if kind in ("discover_reply", "runner_ready"):
            request_id = envelope.get("request_id")
            self._discover_q.put(
                Runner(
                    name=envelope.get("node", "?"),
                    agent_id=envelope.get("agent_id", ""),
                    machine_id=envelope.get("machine_id", ""),
                    request_id=request_id if isinstance(request_id, str) else None,
                    received_at_monotonic=time.monotonic(),
                )
            )
            return
        rid = envelope.get("request_id")
        if not rid:
            return
        with self._lock:
            waiter = self._waiters.get(rid)
            expected_sender = self._expected_senders.get(rid)
        if waiter is None or sender != expected_sender:
            return
        waiter.queue.put(envelope)

    def discover_pop(self, timeout: float) -> Optional[Runner]:
        try:
            return self._discover_q.get(timeout=timeout)
        except queue.Empty:
            return None


def consume_sse(
    client: X0xClient,
    path: str,
    router: ResultRouter,
    log: logging.Logger,
    label: str,
) -> None:
    while not router.stopped():
        try:
            log.debug("opening %s SSE (%s)", path, label)
            resp = client.open_sse(path)
        except Exception as exc:
            log.warning("%s SSE open failed: %s", label, exc)
            time.sleep(2)
            continue
        try:
            event_type = "message"
            data_lines: List[str] = []
            for raw in resp:
                if router.stopped():
                    return
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if line == "":
                    if data_lines:
                        _route_event(
                            event_type, "\n".join(data_lines),
                            router, log, label,
                        )
                    event_type = "message"
                    data_lines = []
                    continue
                if line.startswith(":"):
                    continue
                if line.startswith("event:"):
                    event_type = line[6:].strip()
                elif line.startswith("data:"):
                    data_lines.append(line[5:].lstrip())
        except Exception as exc:
            log.warning("%s SSE read error: %s — reconnecting", label, exc)
        finally:
            try:
                resp.close()
            except Exception:
                pass
        time.sleep(2)


def _route_event(
    event_type: str, data: str,
    router: ResultRouter, log: logging.Logger, label: str,
) -> None:
    if event_type == "direct_message":
        try:
            msg = json.loads(data)
        except json.JSONDecodeError:
            return
        payload_b64 = msg.get("payload")
        if not payload_b64:
            return
        try:
            payload = base64.b64decode(payload_b64)
        except Exception:
            return
        sender = msg.get("sender")
        if not isinstance(sender, str):
            return
        if msg.get("verified") is not True:
            return
        if payload.startswith(RESULT_PREFIX_V2):
            router.deliver_chunk(sender, payload)
            return
        if not payload.startswith(PREFIX_RES):
            return
        try:
            envelope = json.loads(base64.b64decode(payload[len(PREFIX_RES):]))
        except Exception as exc:
            log.debug("res DM parse error: %s", exc)
            return
        router.deliver(envelope, sender)
        return
    if event_type != "message":
        return
    try:
        env = json.loads(data)
    except json.JSONDecodeError:
        return
    inner = env.get("data") if "data" in env else env
    if not isinstance(inner, dict):
        return
    if inner.get("topic") != LEGACY_RESULTS_TOPIC:
        return
    payload_b64 = inner.get("payload")
    if not payload_b64:
        return
    try:
        envelope = json.loads(base64.b64decode(payload_b64))
    except Exception as exc:
        log.debug("legacy results parse error: %s", exc)
        return
    sender = inner.get("sender")
    if inner.get("verified") is not True or not isinstance(sender, str):
        return
    router.deliver(envelope, sender)


# ─── Phase-B harness ───────────────────────────────────────────────────


class FleetHarness:
    def __init__(
        self,
        client: X0xClient,
        router: ResultRouter,
        anchor_aid: str,
        anchor_name: str,
        runners: Dict[str, Runner],
        log: logging.Logger,
        cmd_timeout_secs: int = 30,
        allow_skips: bool = False,
    ) -> None:
        self.client = client
        self.router = router
        self.anchor_aid = anchor_aid
        self.anchor_name = anchor_name
        self.runners = runners
        self.log = log
        self.cmd_timeout_secs = cmd_timeout_secs
        self.allow_skips = allow_skips
        self.passes: List[str] = []
        self.failures: List[str] = []

    def call(
        self,
        target: str,
        action: str,
        params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if target not in self.runners:
            raise KeyError(f"no runner for {target}")
        request_id = str(uuid.uuid4())
        params = dict(
            params or {}, request_id=request_id, anchor_aid=self.anchor_aid,
        )
        if self.runners[target].agent_id == self.anchor_aid:
            return self._invoke_local(action, params, request_id)
        waiter = CommandWaiter(request_id=request_id)
        self.router.register_pending(
            waiter,
            self.runners[target].agent_id,
            time.monotonic() + COMMAND_DISPATCH_BUDGET_SECS,
        )
        try:
            envelope = {
                "command_id": request_id,
                "target_node": target,
                "action": action,
                "anchor_aid": self.anchor_aid,
                "result_chunks_v2": True,
                "params": params,
            }
            wire = PREFIX_CMD + base64.b64encode(
                json.dumps(envelope).encode("utf-8")
            )
            expected_kind = f"{action}_result"
            response = self._send_command(
                target, wire, waiter, expected_kind,
            )
            if response is None:
                response_deadline = time.monotonic() + self.cmd_timeout_secs
                if not self.router.arm(request_id, response_deadline):
                    raise RuntimeError("result request expired before response wait")
                try:
                    response = waiter.queue.get(timeout=self.cmd_timeout_secs)
                except queue.Empty:
                    raise TimeoutError(
                        f"{action} on {target} timed out after "
                        f"{self.cmd_timeout_secs}s"
                    )
        finally:
            self.router.deregister(request_id)
        if response.get("kind") != f"{action}_result":
            raise RuntimeError(f"unexpected kind: {response.get('kind')}")
        return response

    @staticmethod
    def _take_expected_result(
        waiter: CommandWaiter, expected_kind: str,
    ) -> Optional[Dict[str, Any]]:
        try:
            response = waiter.queue.get_nowait()
        except queue.Empty:
            return None
        if response.get("kind") != expected_kind:
            raise RuntimeError(f"unexpected kind: {response.get('kind')}")
        return response

    def _send_command(
        self,
        target: str,
        wire: bytes,
        waiter: Optional[CommandWaiter] = None,
        expected_kind: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        target_aid = self.runners[target].agent_id
        last: Optional[Exception] = None
        # 5 attempts with progressive backoff covers a ~25 s reconnect
        # window, long enough to ride through one peer-supersede cycle
        # on the live fleet without giving up on otherwise-healthy
        # nodes.
        for attempt in range(1, 6):
            if waiter is not None and expected_kind is not None:
                response = self._take_expected_result(waiter, expected_kind)
                if response is not None:
                    return response
            try:
                self.client.direct_send(target_aid, wire)
                return None
            except Exception as exc:
                last = exc
                self.log.debug(
                    "cmd DM to %s attempt %d/5: %s", target, attempt, exc,
                )
            if waiter is not None and expected_kind is not None:
                response = self._take_expected_result(waiter, expected_kind)
                if response is not None:
                    return response
            if attempt < 5:
                time.sleep(min(8, 2 * attempt))
        if waiter is not None and expected_kind is not None:
            response = self._take_expected_result(waiter, expected_kind)
            if response is not None:
                return response
        raise RuntimeError(
            f"cmd DM to {target} failed after 5 attempts: {last}"
        )

    def _invoke_local(
        self, action: str, params: Dict[str, Any], request_id: str,
    ) -> Dict[str, Any]:
        try:
            details = self.client.perform(action, params)
            return {
                "kind": f"{action}_result", "request_id": request_id,
                "outcome": "ok", "details": details,
                "node": "anchor_local",
            }
        except Exception as exc:
            # Never the raw body or str(exc): either can echo a bearer token.
            return {
                "kind": f"{action}_result", "request_id": request_id,
                "outcome": safe_error_outcome(exc),
                "details": {}, "node": "anchor_local",
            }

    def assert_pass(
        self, label: str, condition: bool, detail: str = "",
    ) -> bool:
        if condition:
            self.passes.append(label)
            self.log.info("  PASS %s%s", label,
                          f" — {detail}" if detail else "")
            return True
        self.failures.append(label)
        self.log.error("  FAIL %s%s", label,
                       f" — {detail}" if detail else "")
        return False

    # ── scenarios ──────────────────────────────────────────────────────
    def run_contacts_lifecycle(self) -> None:
        # Synthetic contact: a deterministic 32-byte AgentId that won't
        # collide with any real fleet identity. Each runner adds + tracks
        # + removes it.
        synthetic_aid = (
            "ee" * 32  # 64 hex chars, all 0xee — pure marker
        )
        for name, runner in self.runners.items():
            self.log.info("[contacts] %s adds + removes synthetic peer", name)
            try:
                add = self.call(
                    name, "contact_add",
                    {"agent_id": synthetic_aid,
                     "trust_level": "Known",
                     "label": "phase-b-synthetic"},
                )
                self.assert_pass(
                    f"{name} adds synthetic contact",
                    add.get("outcome") == "ok",
                )
                upd = self.call(
                    name, "contact_update",
                    {"agent_id": synthetic_aid, "trust_level": "Trusted"},
                )
                self.assert_pass(
                    f"{name} sets synthetic = Trusted",
                    upd.get("outcome") == "ok",
                )
                blk = self.call(
                    name, "contact_update",
                    {"agent_id": synthetic_aid, "trust_level": "Blocked"},
                )
                self.assert_pass(
                    f"{name} sets synthetic = Blocked",
                    blk.get("outcome") == "ok",
                )
                rem = self.call(
                    name, "contact_remove",
                    {"agent_id": synthetic_aid},
                )
                self.assert_pass(
                    f"{name} removes synthetic contact",
                    rem.get("outcome") == "ok",
                )
            except Exception as exc:
                if self.allow_skips:
                    self.log.warning(
                        "  SKIP %s contacts lifecycle (unreachable): %s",
                        name, exc,
                    )
                else:
                    self.failures.append(
                        f"{name} contacts lifecycle unreachable: {type(exc).__name__}"
                    )

    def run_group_lifecycle(self) -> None:
        members = [n for n in self.runners if n != self.anchor_name]
        self.log.info(
            "[groups] anchor=%s invites %s to a public_open group",
            self.anchor_name, members,
        )
        # 1. Anchor creates
        create = self.call(
            self.anchor_name, "group_create",
            {"name": "Phase-B Fleet Dogfood",
             "description": "live-fleet group + group-message dogfood",
             "preset": "public_open"},
        )
        self.assert_pass(
            f"{self.anchor_name} creates group",
            create.get("outcome") == "ok",
        )
        details = create.get("details") or {}
        gid = (
            details.get("group_id")
            or (details.get("group") or {}).get("id")
        )
        if not gid:
            self.failures.append("anchor failed to extract group_id")
            return

        # 2/3. Generate one one-time invite per runner, then join.
        joined: Dict[str, str] = {}
        for member in members:
            inv = self.call(
                self.anchor_name, "group_invite", {"group_id": gid},
            )
            invite_ok = self.assert_pass(
                f"{self.anchor_name} generates invite for {member}",
                inv.get("outcome") == "ok",
            )
            invite = (inv.get("details") or {}).get("invite_link")
            if (
                not invite_ok
                or not invite
                or not invite.startswith("x0x://invite/")
            ):
                self.failures.append(
                    f"invite link for {member} missing or wrong format"
                )
                continue
            try:
                resp = self.call(
                    member, "group_join", {"invite": invite},
                )
            except Exception as exc:
                if self.allow_skips:
                    self.log.warning(
                        "  SKIP %s join unreachable: %s", member, exc,
                    )
                    continue
                self.failures.append(f"{member} join unreachable: {type(exc).__name__}")
                continue
            ok = resp.get("outcome") == "ok"
            self.assert_pass(f"{member} joins via invite", ok)
            if ok:
                joined[member] = (resp.get("details") or {}).get(
                    "group_id"
                ) or gid

        if not joined:
            self.failures.append("no members joined the group")
            return
        if not self.allow_skips and len(joined) != len(members):
            self.failures.append(
                f"not all members joined: expected={members} joined={list(joined)}"
            )
            return

        # 4. Each member queries their own roster — must contain self
        for m in [self.anchor_name, *joined]:
            mgid = gid if m == self.anchor_name else joined[m]
            aid = self.runners[m].agent_id
            try:
                r = self.call(m, "group_members", {"group_id": mgid})
            except Exception as exc:
                self.failures.append(f"{m} members query: {type(exc).__name__}")
                continue
            aids = self._member_aids(r.get("details"))
            self.assert_pass(
                f"{m} sees self in roster",
                aid in aids,
                f"got {len(aids)}: {[a[:8] for a in aids[:5]]}",
            )

        # 4b. Release-mode precondition: wait for the anchor's committed
        # roster to include every joined runner before they post. Without
        # owner-side backfill, replies sent before the authoritative
        # MemberAdded commit arrives can be permanently dropped by
        # MembersOnly write validation.
        expected_member_aids = {
            self.runners[m].agent_id for m in joined
        }
        deadline = time.time() + 30.0
        anchor_roster: set = set()
        while time.time() < deadline:
            try:
                r = self.call(
                    self.anchor_name, "group_members", {"group_id": gid},
                )
                anchor_roster = set(self._member_aids(r.get("details")))
            except Exception as exc:
                self.log.warning(
                    "anchor roster-convergence check exception: %s", exc,
                )
                anchor_roster = set()
            if expected_member_aids.issubset(anchor_roster):
                break
            time.sleep(1.0)
        self.assert_pass(
            f"{self.anchor_name} roster converges to include all joined runners",
            expected_member_aids.issubset(anchor_roster),
            f"missing={list(expected_member_aids - anchor_roster)}",
        )

        # 5. Each member posts a message
        anchor_post = self.call(
            self.anchor_name, "group_send_message",
            {"group_id": gid,
             "body": "phase-b: please reply"},
        )
        self.assert_pass(
            f"{self.anchor_name} posts kickoff message",
            anchor_post.get("outcome") == "ok",
        )
        for member in joined:
            try:
                resp = self.call(
                    member, "group_send_message",
                    {"group_id": joined[member],
                     "body": f"phase-b: ack from {member}"},
                )
            except Exception as exc:
                self.failures.append(f"{member} group send: {type(exc).__name__}")
                continue
            self.assert_pass(
                f"{member} posts reply in group",
                resp.get("outcome") == "ok",
            )

        # 6. Each member sees their own posted body in their cache
        for m in [self.anchor_name, *joined]:
            mgid = gid if m == self.anchor_name else joined[m]
            expected = (
                "phase-b: please reply" if m == self.anchor_name
                else f"phase-b: ack from {m}"
            )
            try:
                resp = self.call(m, "group_messages", {"group_id": mgid})
            except Exception as exc:
                self.failures.append(f"{m} messages query: {type(exc).__name__}")
                continue
            bodies = self._message_bodies(resp.get("details"))
            self.assert_pass(
                f"{m} sees own reply in local cache",
                expected in bodies,
                f"bodies={list(bodies)[:3]}",
            )

        # Hard PASS (groups-join-roster-propagation): the
        # anchor must accept each joiner's signed reply within the
        # cross-region window once their MemberJoined metadata event
        # converges.
        deadline = time.time() + 30.0
        anchor_bodies: set = set()
        expected_replies = {f"phase-b: ack from {m}" for m in joined}
        while time.time() < deadline:
            try:
                anchor_msgs = self.call(
                    self.anchor_name, "group_messages", {"group_id": gid},
                )
                anchor_bodies = set(
                    self._message_bodies(anchor_msgs.get("details"))
                )
            except Exception as exc:
                self.log.warning(
                    "anchor cross-member check exception: %s", exc,
                )
                anchor_bodies = set()
            if expected_replies.issubset(anchor_bodies):
                break
            time.sleep(1.0)
        for m in joined:
            expected_body = f"phase-b: ack from {m}"
            self.assert_pass(
                f"{self.anchor_name} sees {m}'s reply in /messages cache",
                expected_body in anchor_bodies,
                f"bodies={list(anchor_bodies)[:5]}",
            )

        # 7. Retained state-commit history (issue #111) — committer path.
        # The public_open creator is the deterministic committer (ADR-0014):
        # it authors GroupCreated + one MemberAdded per joiner via seal_commit
        # and retains each. Every retained commit must independently verify —
        # recomputing roster_root from the stored projection equals the signed
        # commit.roster_root (the ADR-0016 "who held which role at revision N"
        # audit property). public_open JOINERS are intentionally NOT checked
        # here: a GSS joiner bootstraps at state_revision=0 WITHOUT the
        # authority base-state (only TreeKEM invites seed it — see x0xd.rs
        # group-join handler), so it cannot replay the signed chain. The
        # applied-over-gossip retention path (finalize_applied_commit) is
        # exercised against a TreeKEM group in run_treekem_state_commit_audit().
        ok, details, commits = self._fetch_state_commits(self.anchor_name, gid)
        self.assert_pass(
            f"{self.anchor_name} reads retained state-commits (authored)",
            ok and len(commits) >= 1,
            f"ok={ok} state_revision={details.get('state_revision')} "
            f"total_retained={details.get('total_retained')}",
        )
        if commits:
            self._assert_chain_consistent(
                self.anchor_name, commits, "authored",
            )

    def run_treekem_state_commit_audit(self) -> None:
        """Issue #111 — applied-over-gossip retention on a TreeKEM group.

        Unlike public_open, a private_secure (TreeKEM) invite seeds the
        joiner's authority base-state, so joiners CAN apply later members'
        signed MemberAdded commits via finalize_applied_commit and retain
        them. This is the cross-region proof of the #111 *applied* path.

        A joiner's OWN join seeds base-state but does not retain a commit; a
        retained commit only appears once a LATER member's commit reaches and
        applies on it. So the first joiner accumulates commits and the last
        may have none — we assert correctness (ascending + every commit
        re-derives its signed roster_root) on whatever chain each joiner has,
        and liveness as ">=1 joiner retains a verified applied commit".
        """
        members = [n for n in self.runners if n != self.anchor_name]
        self.log.info(
            "[treekem #111] anchor=%s creates private_secure group",
            self.anchor_name,
        )
        create = self.call(
            self.anchor_name, "group_create",
            {"name": "Phase-B TreeKEM #111 Audit",
             "description": "applied-over-gossip state-commit retention",
             "preset": "private_secure"},
        )
        if create.get("outcome") != "ok":
            self.failures.append("anchor failed to create TreeKEM group")
            return
        details = create.get("details") or {}
        gid = (
            details.get("group_id")
            or (details.get("group") or {}).get("id")
        )
        if not gid:
            self.failures.append("anchor failed to extract TreeKEM group_id")
            return

        joined: List[str] = []
        for member in members:
            inv = self.call(
                self.anchor_name, "group_invite", {"group_id": gid},
            )
            invite = (inv.get("details") or {}).get("invite_link")
            if not invite or not invite.startswith("x0x://invite/"):
                self.failures.append(f"TreeKEM invite for {member} missing")
                continue
            try:
                resp = self.call(member, "group_join", {"invite": invite})
            except Exception as exc:
                if self.allow_skips:
                    self.log.warning("  SKIP %s TreeKEM join: %s", member, exc)
                    continue
                self.failures.append(
                    f"{member} TreeKEM join unreachable: {type(exc).__name__}"
                )
                continue
            if resp.get("outcome") == "ok":
                joined.append(member)
            else:
                self.assert_pass(
                    f"{member} joins TreeKEM group", False,
                    f"outcome={resp.get('outcome')}",
                )

        # Issue #205: the TreeKEM-join dogfood assertion is required again.
        # Invites no longer embed per-member TreeKEM KeyPackages, so every
        # joiner's cmd-DM fits the 49 152-byte gossip cap and all runners join
        # (previously only the first two could, then the roster crossed the cap
        # at the 3rd member — issue #188). allow_skips still tolerates an
        # unreachable subset for partial-fleet runs.
        if not self.allow_skips:
            self.assert_pass(
                "all runners joined the TreeKEM group (issue #205)",
                len(joined) == len(members),
                f"joined={joined} expected={members}",
            )
        self.assert_pass(
            "TreeKEM group has >=2 joiners (needed to exercise applied path)",
            len(joined) >= 2,
            f"joined={joined}",
        )
        if len(joined) < 2:
            return

        # Wait for the anchor (committer) to seal a commit per joiner.
        deadline = time.time() + 30.0
        anchor_commits: List[Dict[str, Any]] = []
        while time.time() < deadline:
            ok, _d, anchor_commits = self._fetch_state_commits(
                self.anchor_name, gid,
            )
            if ok and len(anchor_commits) >= len(joined):
                break
            time.sleep(1.0)
        self.assert_pass(
            f"{self.anchor_name} authored a TreeKEM commit per joiner",
            len(anchor_commits) >= len(joined),
            f"commits={len(anchor_commits)} joined={len(joined)}",
        )
        if anchor_commits:
            self._assert_chain_consistent(
                self.anchor_name, anchor_commits, "treekem-authored",
            )

        # Liveness: poll until >=1 joiner has applied + retained a verified
        # commit over gossip. A base-state seed alone does NOT count — a real
        # retained applied commit must be present. Correctness is asserted on
        # whatever each joiner already has, every poll (never flaky).
        deadline = time.time() + 90.0
        applied_joiner: Optional[str] = None
        while time.time() < deadline and applied_joiner is None:
            for m in joined:
                ok, _d, commits = self._fetch_state_commits(m, gid)
                if ok and commits:
                    self._assert_chain_consistent(m, commits, "treekem-applied")
                    applied_joiner = m
                    break
            if applied_joiner is None:
                time.sleep(3.0)
        self.assert_pass(
            "a TreeKEM joiner applied + retained a verified state-commit over "
            "gossip (issue #111 applied path)",
            applied_joiner is not None,
            f"checked joiners={joined}",
        )

    def _fetch_state_commits(
        self, node: str, gid: str,
    ) -> Tuple[bool, Dict[str, Any], List[Dict[str, Any]]]:
        """(ok, details, commits) — (False, {}, []) on error/unreachable."""
        try:
            resp = self.call(node, "group_state_commits", {"group_id": gid})
        except Exception as exc:
            self.log.warning("  %s state-commits call failed: %s", node, exc)
            return (False, {}, [])
        if resp.get("outcome") != "ok":
            return (False, {}, [])
        details = resp.get("details") or {}
        return (True, details, self._state_commits(details))

    def _assert_chain_consistent(
        self, node: str, commits: List[Dict[str, Any]], path_kind: str,
    ) -> None:
        """Correctness invariants for ANY non-empty chain (never flaky)."""
        revisions = [c.get("revision") for c in commits]
        ascending = all(
            isinstance(a, int) and isinstance(b, int) and a < b
            for a, b in zip(revisions, revisions[1:])
        )
        self.assert_pass(
            f"{node} commit revisions strictly ascending ({path_kind})",
            ascending,
            f"revisions={revisions[:8]}",
        )
        unverified = [
            c.get("revision")
            for c in commits
            if not c.get("roster_root_verified")
        ]
        self.assert_pass(
            f"{node} every retained commit re-derives its signed roster_root "
            f"({path_kind})",
            not unverified,
            f"unverified_revisions={unverified[:8]}",
        )

    @staticmethod
    def _state_commits(payload: Any) -> List[Dict[str, Any]]:
        if not isinstance(payload, dict):
            return []
        raw = payload.get("commits")
        if not isinstance(raw, list):
            return []
        out: List[Dict[str, Any]] = []
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            commit = entry.get("commit")
            revision = (
                commit.get("revision") if isinstance(commit, dict) else None
            )
            out.append(
                {
                    "revision": revision,
                    "roster_root_verified": bool(
                        entry.get("roster_root_verified")
                    ),
                }
            )
        return out

    @staticmethod
    def _member_aids(payload: Any) -> List[str]:
        if not isinstance(payload, dict):
            return []
        for key in ("members", "member_list", "participants"):
            members = payload.get(key)
            if isinstance(members, list):
                out = []
                for m in members:
                    if isinstance(m, dict):
                        a = m.get("agent_id") or m.get("agentId")
                        if a:
                            out.append(a)
                    elif isinstance(m, str):
                        out.append(m)
                return out
        return []

    @staticmethod
    def _message_bodies(payload: Any) -> List[str]:
        if not isinstance(payload, dict):
            return []
        msgs = payload.get("messages")
        if not isinstance(msgs, list):
            return []
        out = []
        for msg in msgs:
            if isinstance(msg, dict):
                body = msg.get("body")
                if body is not None:
                    out.append(body)
        return out


# ─── discover ──────────────────────────────────────────────────────────


def discover_command(anchor_aid: str, request_id: str, node: str) -> Dict[str, Any]:
    return {
        "command_id": request_id,
        "target_node": node,
        "action": "discover",
        "anchor_aid": anchor_aid,
        "params": {"request_id": request_id, "anchor_aid": anchor_aid},
    }


def lookup_runner_agents(
    expected: List[str],
    anchor_name: str,
    anchor_aid: str,
    tokens: Dict[str, Tuple[str, str]],
    remote_port: int,
    log: logging.Logger,
) -> Dict[str, str]:
    """Read selected runner IDs through owned, short-lived API tunnels."""
    ids: Dict[str, str] = {}
    for node in dict.fromkeys(expected):
        if node == anchor_name:
            ids[node] = anchor_aid
            continue
        if node not in tokens:
            log.warning("discover /agent lookup unavailable for %s: no token", node)
            continue
        ip, token = tokens[node]
        tunnel = None
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", 0))
                local_port = probe.getsockname()[1]
            tunnel = start_ssh_tunnel(ip, local_port, remote_port=remote_port)
            aid = X0xClient(f"http://127.0.0.1:{local_port}", token).agent().get("agent_id")
            if not isinstance(aid, str) or re.fullmatch(r"[0-9a-fA-F]{64}", aid) is None:
                log.warning("discover /agent lookup invalid for %s", node)
            elif aid == anchor_aid:
                log.warning("discover /agent lookup for %s returned anchor ID", node)
            else:
                ids[node] = aid
        except Exception as exc:
            log.warning("discover /agent lookup failed for %s: %s", node, exc)
        finally:
            if tunnel is not None:
                stop_ssh_tunnel(tunnel)
    return ids


def discover_runners(
    client: X0xClient,
    router: ResultRouter,
    anchor_aid: str,
    anchor_name: str,
    expected: List[str],
    timeout_secs: int,
    log: logging.Logger,
    runner_agent_ids: Optional[Dict[str, str]] = None,
    republish_every_secs: float = 12.0,
) -> Dict[str, Runner]:
    log.info("discover: expecting %d runners (anchor=%s…)",
             len(expected), anchor_aid[:16])
    found: Dict[str, Runner] = {}
    deadline = time.time() + timeout_secs
    next_publish = 0.0
    retry_interval = min(republish_every_secs, max(0.1, timeout_secs / 4))
    runner_agent_ids = runner_agent_ids or {}
    direct_attempted = set()
    announcements: Dict[str, Tuple[str, str, float]] = {}
    while time.time() < deadline and len(found) < len(expected):
        if time.time() >= next_publish:
            fallback_nodes = []
            direct_targets = []
            for node in dict.fromkeys(expected):
                if node in found:
                    continue
                aid = runner_agent_ids.get(node)
                if (not isinstance(aid, str)
                        or re.fullmatch(r"[0-9a-fA-F]{64}", aid) is None
                        or aid == anchor_aid or node in direct_attempted):
                    fallback_nodes.append(node)
                elif len(direct_targets) < DISCOVER_DIRECT_WORKERS:
                    direct_targets.append((node, aid))
                else:
                    fallback_nodes.append(node)
            if direct_targets:
                # Reserve part of the discovery window for PubSub fallback.
                direct_budget = min(
                    COMMAND_HTTP_TIMEOUT_SECS,
                    max(0.1, (deadline - time.time()) * 0.45),
                )
                executor = ThreadPoolExecutor(max_workers=len(direct_targets))
                try:
                    futures = {}
                    for node, aid in direct_targets:
                        request_id = str(uuid.uuid4())
                        announcements[request_id] = (node, "direct", time.monotonic())
                        command = discover_command(anchor_aid, request_id, node)
                        wire = PREFIX_CMD + base64.b64encode(json.dumps(command).encode())
                        futures[executor.submit(
                            client.direct_send, aid, wire, timeout=direct_budget,
                        )] = node
                    _, pending = wait(futures, timeout=direct_budget)
                    for future, node in futures.items():
                        if future in pending:
                            log.warning("discover DM to %s exceeded %.1fs", node, direct_budget)
                            fallback_nodes.append(node)
                            continue
                        try:
                            result = future.result()
                        except Exception as exc:
                            log.warning("discover DM to %s failed: %s", node, exc)
                            result = None
                        if not result or result.get("ok") is False:
                            fallback_nodes.append(node)
                        else:
                            direct_attempted.add(node)
                finally:
                    executor.shutdown(wait=True, cancel_futures=True)
            for node in fallback_nodes:
                request_id = str(uuid.uuid4())
                announcements[request_id] = (node, "pubsub", time.monotonic())
                try:
                    client.publish(
                        DISCOVER_TOPIC,
                        json.dumps(discover_command(anchor_aid, request_id, node)).encode(),
                    )
                except Exception as exc:
                    log.warning("discover publish to %s failed: %s", node, exc)
            next_publish = time.time() + retry_interval
        info = router.discover_pop(timeout=max(0.0, min(
            next_publish - time.time(), deadline - time.time(),
        )))
        if info is None:
            continue
        if info.name in expected and info.name not in found:
            found[info.name] = info
            announcement = announcements.get(info.request_id or "")
            channel = "unknown"
            latency = "unknown"
            if (announcement is not None and announcement[0] == info.name
                    and info.received_at_monotonic is not None):
                elapsed_ms = (info.received_at_monotonic - announcement[2]) * 1000
                if elapsed_ms >= 0:
                    channel = announcement[1]
                    latency = f"{elapsed_ms:.3f}"
            log.info(
                "  ✓ node=%s channel=%s announce_reply_latency_ms=%s "
                "agent=%s… machine=%s…",
                info.name, channel, latency,
                info.agent_id[:16], info.machine_id[:16],
            )
    missing = [n for n in expected if n not in found]
    if missing:
        log.warning("discover missing: %s", missing)
    return found


# ─── entry ─────────────────────────────────────────────────────────────


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Phase-B VPS dogfood (groups + contacts via x0x DMs)"
    )
    parser.add_argument(
        "--network", choices=["test", "prod"], default="test",
        help="Which fleet to dogfood. Default 'test' (testnet 6483/13600). "
             "'prod' targets production (REAL USERS, 5s Ctrl-C window).",
    )
    parser.add_argument("--anchor", default="nyc")
    parser.add_argument("--local-port", type=int, default=22600)
    parser.add_argument("--discover-secs", type=int, default=45)
    parser.add_argument(
        "--nodes", nargs="+", default=NODES_DEFAULT,
    )
    parser.add_argument("--tokens-file", default=None,
                        help="override tokens file (default: derived from --network)")
    parser.add_argument("--cmd-timeout", type=int, default=30)
    parser.add_argument("--report", default=None)
    parser.add_argument(
        "--allow-skips",
        action="store_true",
        help="permit unreachable runners and validate the reachable subset",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    log = logging.getLogger("e2e_vps_groups")

    script_dir = os.path.dirname(os.path.abspath(__file__))
    # Network selection via central contract — banner + 5s hold on prod.
    import sys as _sys
    _sys.path.insert(0, script_dir)
    from x0x_network import select_network as _x0x_select, banner as _x0x_banner
    _net = _x0x_select(args)
    _x0x_banner(_net)
    tokens_path = (
        args.tokens_file
        or os.environ.get("X0X_TOKENS_FILE")
        or str(_net.token_file)
    )
    tokens = load_tokens(tokens_path, var_prefix=_net.var_prefix)
    if args.anchor not in tokens:
        log.error("anchor %s missing from %s (network=%s, prefix=%s)",
                  args.anchor, tokens_path, _net.name, _net.var_prefix)
        return 2
    anchor_ip, anchor_token = tokens[args.anchor]
    log.info("anchor=%s ip=%s network=%s", args.anchor, anchor_ip, _net.name)
    log.info("opening SSH tunnel %d → %s:%d", args.local_port, anchor_ip, _net.api_port)
    tunnel = start_ssh_tunnel(anchor_ip, args.local_port, remote_port=_net.api_port)
    log.info("SSH tunnel ready: owned_pid=%d local_port=%d", tunnel.pid, tunnel.local_port)
    try:
        client = X0xClient(
            f"http://127.0.0.1:{args.local_port}", anchor_token,
        )
        health = client.health()
        if not health.get("ok"):
            log.error("anchor health failed: %s", health)
            return 3
        log.info(
            "anchor ok version=%s peers=%s",
            health.get("version"), health.get("peers"),
        )
        agent_info = client.agent()
        anchor_aid = agent_info.get("agent_id")
        if not isinstance(anchor_aid, str) or len(anchor_aid) != 64:
            log.error("anchor /agent missing agent_id: %s", agent_info)
            return 3
        log.info("anchor agent_id=%s…", anchor_aid[:16])

        try:
            client.subscribe(LEGACY_RESULTS_TOPIC)
        except Exception as exc:
            log.warning("legacy results subscribe failed: %s", exc)

        router = ResultRouter(log)
        threads = [
            threading.Thread(
                target=consume_sse,
                args=(client, "/direct/events", router, log, "direct"),
                daemon=True,
            ),
            threading.Thread(
                target=consume_sse,
                args=(client, "/events", router, log, "pubsub"),
                daemon=True,
            ),
        ]
        for t in threads:
            t.start()
        time.sleep(2)

        runner_agent_ids = lookup_runner_agents(
            args.nodes, args.anchor, anchor_aid, tokens, _net.api_port, log,
        )
        runners = discover_runners(
            client, router, anchor_aid, args.anchor,
            args.nodes, args.discover_secs, log,
            runner_agent_ids=runner_agent_ids,
        )
        missing = sorted(set(args.nodes) - set(runners))
        if missing and not args.allow_skips:
            log.error(
                "missing expected runners in strict mode: %s (use --allow-skips for subset resilience)",
                missing,
            )
            return 4
        if len(runners) < 2:
            log.error("need ≥2 runners, found %s", list(runners.keys()))
            return 4

        harness = FleetHarness(
            client=client, router=router,
            anchor_aid=anchor_aid, anchor_name=args.anchor,
            runners=runners, log=log,
            cmd_timeout_secs=args.cmd_timeout,
            allow_skips=args.allow_skips,
        )

        try:
            harness.run_contacts_lifecycle()
            harness.run_group_lifecycle()
            harness.run_treekem_state_commit_audit()
        except Exception as exc:
            log.exception("scenario crashed: %s", exc)
            harness.failures.append(f"scenario crash: {type(exc).__name__}")

        router.stop()

        log.info("=" * 60)
        log.info(
            "Phase-B fleet dogfood — pass=%d fail=%d (runners=%d)",
            len(harness.passes), len(harness.failures), len(runners),
        )
        for f in harness.failures:
            log.info("  FAIL: %s", f)
        log.info("=" * 60)

        if args.report:
            try:
                with open(args.report, "w", encoding="utf-8") as fh:
                    json.dump(
                        {
                            "anchor": args.anchor,
                            "runners": {
                                n: r.agent_id for n, r in runners.items()
                            },
                            "passes": harness.passes,
                            "failures": harness.failures,
                        },
                        fh, indent=2,
                    )
            except Exception as exc:
                log.warning("report write failed: %s", exc)

        return 0 if not harness.failures else 1
    finally:
        stop_ssh_tunnel(tunnel)


if __name__ == "__main__":
    sys.exit(main())
