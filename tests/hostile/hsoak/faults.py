"""Fault scenarios: misbehaviour the well-behaved nodes must tolerate.

Two families:

- **Rogue-daemon scenarios** drive a real, correct ``x0xd`` into hostile use
  over its own REST API — no wire cheating, just a participant that abuses the
  rules the protocol lets it reach: a stranger that floods DMs and file
  offers, a peer that publishes far too fast, a member that keeps sending
  after it was removed. These need no extra binary.
- **Wire-hostile scenarios** are driven by the ``x0x-hostile-peer`` process
  (``hostile.py``): invalid / expired / reused certificates, an agent that
  keeps changing its ID, malformed and oversized frames, slow / stalled
  peers, and forged gossip. Those break the wire itself, so they live in a
  Rust peer with raw transport access.

Each scenario records what it did and what the honest side reported; the
pass/fail judgement is in ``report.py`` against the workload and resource
series, never from the fault's own return value alone.
"""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from .common import dig, log, now_ms
from .nodes import Daemon, b64


@dataclass
class FaultEffect:
    name: str
    started_ms: int
    ended_ms: int | None = None
    attempts: int = 0
    observations: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


class FaultScenario:
    name = "fault"
    description = ""

    def applicable(self, cluster) -> bool:
        return True

    def run(self, cluster, rng, budget_s: float, stop: threading.Event) -> FaultEffect:
        raise NotImplementedError


class StrangerDmFlood(FaultScenario):
    name = "stranger_dm_flood"
    description = ("A rogue that no honest node trusts floods durable DMs at every honest "
                  "worker. The gate must refuse (reject_unverified_sender) or queue "
                  "(queued_pending_approval) every one; none may reach history, and the "
                  "queue/bindings must stay bounded.")

    def run(self, cluster, rng, budget_s, stop):
        eff = FaultEffect(self.name, now_ms())
        targets = [w for w in cluster.workers if w.agent_id]
        rogue = rng.choice([r for r in cluster.rogues if r.running()] or cluster.rogues)
        statuses: dict[str, int] = {}
        reasons: dict[str, int] = {}
        deadline = time.monotonic() + budget_s
        while time.monotonic() < deadline and not stop.is_set():
            for tgt in targets:
                if not rogue.running() or not tgt.agent_id:
                    continue
                payload = b64(f"stranger-flood|{rogue.name}->{tgt.name}|{uuid.uuid4().hex}")
                try:
                    # Durable default: the send actually leaves the rogue and
                    # the recipient's gate answers (reject_unverified_sender or
                    # queued_pending_approval) — that is what we are testing.
                    r = rogue.post("/direct/send",
                                   {"agent_id": tgt.agent_id, "payload": payload},
                                   timeout=20)
                    eff.attempts += 1
                    statuses[str(r["status"])] = statuses.get(str(r["status"]), 0) + 1
                    reason = dig(r["body"], "reason") or dig(r["body"], "error")
                    if reason:
                        reasons[str(reason)] = reasons.get(str(reason), 0) + 1
                except OSError as exc:
                    eff.notes.append(f"send error: {exc}")
            time.sleep(0.05)
        eff.observations = {"rogue": rogue.name, "targets": [t.name for t in targets],
                            "http_statuses": statuses, "reasons": reasons}
        # Record each target's request-queue depth and history dm-scope count now.
        queue_depths = {}
        for tgt in targets:
            body = tgt.try_get("/direct/requests?limit=512", timeout=15)
            rows = dig(body, "requests", default=None) or dig(body, "records", default=[])
            queue_depths[tgt.name] = len(rows) if isinstance(rows, list) else None
        eff.observations["target_request_queue_depth"] = queue_depths
        eff.ended_ms = now_ms()
        return eff


class FileOfferFlood(FaultScenario):
    name = "file_offer_flood"
    description = ("A rogue floods file offers at one honest worker. No bytes move until "
                  "the receiver accepts, but the pending-offer table and memory must stay "
                  "bounded, and offers from an untrusted stranger must not reach the "
                  "user-facing surface.")

    def run(self, cluster, rng, budget_s, stop):
        eff = FaultEffect(self.name, now_ms())
        rogue = rng.choice([r for r in cluster.rogues if r.running()] or cluster.rogues)
        targets = [w for w in cluster.workers if w.agent_id]
        if not targets:
            eff.notes.append("no worker targets")
            eff.ended_ms = now_ms()
            return eff
        tgt = targets[0]
        before = self._transfer_count(tgt)
        statuses: dict[str, int] = {}
        deadline = time.monotonic() + budget_s
        while time.monotonic() < deadline and not stop.is_set():
            if not rogue.running():
                break
            import hashlib
            data = f"hs-file-{uuid.uuid4().hex}".encode()
            body = {"agent_id": tgt.agent_id, "filename": f"f-{uuid.uuid4().hex[:8]}.bin",
                    "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                    "data_b64": b64(data)}
            try:
                r = rogue.post("/files/send", body, timeout=15)
                eff.attempts += 1
                statuses[str(r["status"])] = statuses.get(str(r["status"]), 0) + 1
            except OSError as exc:
                eff.notes.append(f"files/send error: {exc}")
            time.sleep(0.1)
        after = self._transfer_count(tgt)
        eff.observations = {"rogue": rogue.name, "target": tgt.name,
                            "send_statuses": statuses,
                            "target_transfer_count_before": before,
                            "target_transfer_count_after": after}
        eff.ended_ms = now_ms()
        return eff

    def _transfer_count(self, node: Daemon) -> int | None:
        body = node.try_get("/files/transfers?limit=1000", timeout=15)
        rows = dig(body, "transfers", default=None) or dig(body, "records", default=[])
        return len(rows) if isinstance(rows, list) else None


class PublishFlood(FaultScenario):
    name = "publish_flood"
    description = ("A rogue publishes far faster than any real agent on a topic the honest "
                  "workers subscribe to. Honest nodes must shed / pace rather than growing "
                  "memory, and their DM / group / KV work must keep flowing.")

    TOPIC = "hs.load.v1"

    def run(self, cluster, rng, budget_s, stop):
        eff = FaultEffect(self.name, now_ms())
        rogue = rng.choice([r for r in cluster.rogues if r.running()] or cluster.rogues)
        # Honest workers subscribe so the flood actually reaches them.
        for w in cluster.workers:
            if w.running():
                w.post("/subscribe", {"topic": self.TOPIC})
        statuses: dict[str, int] = {}
        deadline = time.monotonic() + budget_s
        n = 0
        while time.monotonic() < deadline and not stop.is_set():
            if not rogue.running():
                break
            n += 1
            payload = b64(f"load|{n}|{uuid.uuid4().hex}")
            try:
                r = rogue.post("/publish", {"topic": self.TOPIC, "payload": payload}, timeout=10)
                eff.attempts += 1
                statuses[str(r["status"])] = statuses.get(str(r["status"]), 0) + 1
            except OSError as exc:
                eff.notes.append(f"publish error: {exc}")
            # ~50/s burst from one sender — well above legitimate cadence.
            time.sleep(0.02)
        eff.observations = {"rogue": rogue.name, "topic": self.TOPIC,
                            "publish_statuses": statuses, "published": n}
        eff.ended_ms = now_ms()
        return eff


class ReconnectChurn(FaultScenario):
    name = "reconnect_churn"
    description = ("An honest worker is SIGKILLed and restarted on the same identity. It "
                  "must rejoin the mesh, reconnect to the backbone, and recover group / KV "
                  "state without manual rejoin, and DMs to it must resume.")

    def applicable(self, cluster) -> bool:
        return len(cluster.workers) >= 2

    def run(self, cluster, rng, budget_s, stop):
        eff = FaultEffect(self.name, now_ms())
        victim = rng.choice([w for w in cluster.workers if w.running()] or cluster.workers)
        eff.observations["victim"] = victim.name
        down_start = now_ms()
        victim.kill9()
        eff.notes.append(f"SIGKILLed {victim.name}")
        time.sleep(min(10.0, budget_s * 0.3))
        try:
            victim.start()
            victim.wait_ready(timeout=max(30.0, budget_s))
            eff.observations["restart_ms"] = now_ms() - down_start
            # Did it reconnect to the backbone?
            deadline = time.monotonic() + min(60.0, budget_s)
            reconnected = False
            while time.monotonic() < deadline and not stop.is_set():
                peers = dig(victim.try_get("/health", timeout=8), "peers")
                if isinstance(peers, int) and peers >= 1:
                    reconnected = True
                    break
                time.sleep(2.0)
            eff.observations["reconnected"] = reconnected
            eff.observations["peers_after"] = dig(victim.try_get("/health", timeout=8), "peers")
        except Exception as exc:
            eff.observations["restart_error"] = str(exc)
        eff.ended_ms = now_ms()
        return eff


class RemovedMemberChatter(FaultScenario):
    name = "removed_member_chatter"
    description = ("A rogue is admitted to the group, removed by an admin, then keeps "
                  "sending. Honest members must not receive anything it sends after the "
                  "removal commit (GSS/TreeKEM rekey on remove).")

    def __init__(self, group_workload):
        self.group = group_workload

    def applicable(self, cluster) -> bool:
        return self.group is not None and self.group.created

    def run(self, cluster, rng, budget_s, stop):
        eff = FaultEffect(self.name, now_ms())
        rogue = next((r for r in cluster.rogues if r.running() and r.agent_id), None)
        gid = self.group.group_id
        if rogue is None or gid is None:
            eff.notes.append("no rogue or group")
            eff.ended_ms = now_ms()
            return eff
        add = self.group.invite_and_join(rogue, display_name="rogue")
        eff.observations["add_result"] = add
        if not str(add).startswith("join:"):
            eff.notes.append(f"rogue could not join: {add}")
            eff.ended_ms = now_ms()
            return eff
        # Wait for the rogue's seat + keys to converge before removing it.
        deadline = time.monotonic() + min(30.0, budget_s * 0.4)
        while time.monotonic() < deadline and not stop.is_set():
            st = rogue.try_get(f"/groups/{gid}/join-status")
            if dig(st, "membership_state") == "active" and dig(st, "keys_state") in ("ready", "not_applicable"):
                break
            time.sleep(1.5)
        rm = self.group.creator.req("DELETE", f"/groups/{gid}/members/{rogue.agent_id}")
        eff.observations["remove_status"] = rm["status"]
        time.sleep(min(10.0, budget_s * 0.2))
        marker = f"post-removal-{uuid.uuid4().hex}"
        sends = []
        deadline = time.monotonic() + min(30.0, budget_s * 0.4)
        while time.monotonic() < deadline and not stop.is_set():
            r = rogue.post(f"/groups/{gid}/secure/send", {"body": marker})
            if r["status"] not in (200, 201):
                r = rogue.post(f"/groups/{gid}/send", {"body": marker, "kind": "chat"})
            sends.append(r["status"])
            time.sleep(2.0)
        eff.observations["post_removal_send_statuses"] = sends
        # Did any honest member see the post-removal marker? True = leaked,
        # False = checked and absent, None = could not check (member down or
        # its REST reads failed). None is inconclusive, never "no leak".
        leaked = {}
        for m in self.group.members:
            saw = None
            for attempt in range(3):
                if not m.running():
                    break
                saw = self.group._member_saw(m, marker)
                if saw is not None:
                    break
                time.sleep(2.0)
            leaked[m.name] = saw
        eff.observations["post_removal_marker"] = marker
        eff.observations["leaked_to"] = leaked
        eff.ended_ms = now_ms()
        return eff
