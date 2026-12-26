"""What the well-behaved nodes do, and how the harness checks they kept working.

The workload is the signal the fault scenarios try to break:

- **DMs.** Every ordered pair of honest workers trusts each other and sends
  durable DMs on a schedule. The harness records each send's HTTP outcome and
  then reconciles against the recipient's durable ``/history`` (the live SSE
  stream is watched separately as a liveness signal, never as the receipt —
  a reconnecting stream is allowed to miss frames).
- **Group.** hub1 creates a ``private_secure`` (TreeKEM) named group and
  invites every honest worker. The harness checks each worker reaches an
  active seat with keys ready, then that a message hub1 sends converges to
  every member.
- **KV.** hub1 opens a ``Signed`` store and writes keys on a schedule; the
  harness checks each key converges to every honest worker with the exact
  owner-written bytes.

Correctness oracles are exact (decoded bytes / membership), never mere
presence, matching the convergence harness's contract.
"""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .common import dig, log, now_ms, percentile
from .nodes import Daemon, b64, unb64


# ── DM workload ───────────────────────────────────────────────────────────

@dataclass
class DmRecord:
    logical_id: str
    src: str
    dst: str
    dst_agent: str
    payload: str
    sent_ms: int
    http_status: int | None = None
    http_ok: bool = False
    send_error: str | None = None
    delivered_history: bool = False
    first_seen_ms: int | None = None


class DmWorkload:
    def __init__(self, senders: list[Daemon], seq_start: int = 0) -> None:
        self.senders = senders
        self.records: list[DmRecord] = []
        self.lock = threading.Lock()
        self.seq = seq_start
        # live SSE arrivals keyed by (recipient_name, payload) -> ts
        self.sse_seen: dict[tuple[str, str], float] = {}

    def note_sse(self, node: Daemon, frame: dict, ts: float) -> None:
        payload = frame.get("payload")
        if isinstance(payload, str):
            with self.lock:
                self.sse_seen.setdefault((node.name, payload), ts)

    def trust_mesh(self) -> None:
        """Every sender trusts every other sender, both directions (0.64 gate)."""
        for a in self.senders:
            for b in self.senders:
                if a is b or not b.agent_id:
                    continue
                r = a.post("/contacts/trust", {"agent_id": b.agent_id, "level": "trusted"})
                if r["status"] not in (200, 201):
                    log(f"trust {a.name}->{b.name} status={r['status']} body={r['body']}")

    def tick(self, pairs_per_tick: int, rng) -> None:
        live = [n for n in self.senders if n.running() and n.agent_id]
        if len(live) < 2:
            return
        for _ in range(pairs_per_tick):
            src, dst = rng.sample(live, 2)
            self.seq += 1
            lid = f"hs-dm-{self.seq}-{uuid.uuid4().hex[:8]}"
            text = f"hs|{src.name}->{dst.name}|{self.seq}|{uuid.uuid4().hex}"
            payload = b64(text)
            rec = DmRecord(logical_id=lid, src=src.name, dst=dst.name,
                           dst_agent=dst.agent_id or "", payload=payload, sent_ms=now_ms())
            try:
                r = src.post("/direct/send", {"agent_id": dst.agent_id, "payload": payload,
                                              "logical_id": lid}, timeout=20)
                rec.http_status = r["status"]
                rec.http_ok = r["status"] == 200 and bool(dig(r["body"], "ok"))
                if r["status"] != 200:
                    rec.send_error = str(dig(r["body"], "error") or r["status"])
            except OSError as exc:
                rec.send_error = f"transport:{exc}"
            with self.lock:
                self.records.append(rec)

    def reconcile(self, nodes_by_name: dict[str, Daemon], settle_s: float = 20.0) -> dict:
        """After the run, check each sent DM against the recipient's durable history."""
        log(f"DM reconcile: settling {settle_s:.0f}s then reading history")
        time.sleep(settle_s)
        # Build per-recipient payload->row index from /history dm scopes.
        hist: dict[str, set[str]] = {}
        for name, node in nodes_by_name.items():
            if not node.running():
                continue
            hist[name] = self._history_payloads(node)
        with self.lock:
            records = list(self.records)
        for rec in records:
            payloads = hist.get(rec.dst, set())
            rec.delivered_history = rec.payload in payloads
            seen = self.sse_seen.get((rec.dst, rec.payload))
            if seen is not None:
                rec.first_seen_ms = int(seen * 1000)
        return self._summary(records)

    def _history_payloads(self, node: Daemon) -> set[str]:
        payloads: set[str] = set()
        body = node.try_get("/history/scopes", timeout=20)
        scopes = [s.get("scope") for s in dig(body, "scopes", default=[]) if isinstance(s, dict)]
        dm_scopes = [s for s in scopes if isinstance(s, str) and s.startswith("dm:")]
        for scope in dm_scopes:
            offset = 0
            for _ in range(50):
                page = node.try_get(f"/history?scope={scope}&limit=500&offset={offset}", timeout=20)
                rows = dig(page, "messages", default=None)
                if rows is None:
                    rows = dig(page, "records", default=[])
                if not rows:
                    break
                for row in rows:
                    p = _row_payload_b64(row)
                    if p:
                        payloads.add(p)
                if len(rows) < 500:
                    break
                offset += len(rows)
        return payloads

    def _summary(self, records: list[DmRecord]) -> dict:
        sent_ok = [r for r in records if r.http_ok]
        delivered = [r for r in sent_ok if r.delivered_history]
        latencies = [r.first_seen_ms - r.sent_ms for r in sent_ok
                     if r.first_seen_ms is not None and r.first_seen_ms >= r.sent_ms]
        errs: dict[str, int] = {}
        for r in records:
            if not r.http_ok:
                errs[r.send_error or "unknown"] = errs.get(r.send_error or "unknown", 0) + 1
        return {
            "attempted": len(records),
            "http_ok": len(sent_ok),
            "delivered_in_history": len(delivered),
            "delivery_rate": (len(delivered) / len(sent_ok)) if sent_ok else None,
            "undelivered_logical_ids": [r.logical_id for r in sent_ok
                                        if not r.delivered_history][:50],
            "send_errors": errs,
            "sse_latency_ms": {
                "samples": len(latencies),
                "p50": percentile(latencies, 50),
                "p95": percentile(latencies, 95),
                "max": max(latencies) if latencies else None,
            },
        }


def _row_payload_b64(row: dict) -> str | None:
    if not isinstance(row, dict):
        return None
    for key in ("payload", "content", "body", "payload_b64"):
        v = row.get(key)
        if isinstance(v, str) and v:
            return v
    return None


# ── Group workload ──────────────────────────────────────────────────────

class GroupWorkload:
    def __init__(self, creator: Daemon, members: list[Daemon]) -> None:
        self.creator = creator
        self.members = members
        self.group_id: str | None = None
        self.stable_id: str | None = None
        self.created = False
        self.join_results: dict[str, str] = {}
        self.converge_ms: int | None = None
        self.message_convergence: dict | None = None

    def setup(self) -> dict:
        name = f"hs-group-{uuid.uuid4().hex[:8]}"
        r = self.creator.post("/groups", {"name": name, "description": "hostile soak",
                                          "display_name": "hub", "preset": "private_secure"})
        if r["status"] not in (200, 201):
            return {"created": False, "error": f"create status {r['status']}: {dig(r['body'],'error')}"}
        self.group_id = dig(r["body"], "group_id") or dig(r["body"], "id")
        self.stable_id = dig(r["body"], "stable_group_id") or self.group_id
        self.created = bool(self.group_id)
        if not self.created:
            return {"created": False, "error": f"no group_id in {r['body']}"}
        log(f"group created {self.group_id[:16]} by {self.creator.name}")
        # Invite + join is the normal admission path; the joiner's daemon
        # generates its own TreeKEM key package during the join.
        for m in self.members:
            self.join_results[m.name] = self.invite_and_join(m)
        return {"created": True, "group_id": self.group_id, "stable_group_id": self.stable_id,
                "joins": self.join_results}

    def invite_and_join(self, member: Daemon, display_name: str | None = None) -> str:
        if not self.created or not member.agent_id:
            return "no-group-or-agent"
        inv = self.creator.post(f"/groups/{self.group_id}/invite",
                                {"expiry_secs": 86400, "intended_joiner": member.agent_id})
        if inv["status"] not in (200, 201):
            return f"invite:{inv['status']}"
        link = dig(inv["body"], "invite_link")
        if not link:
            return "invite:no-link"
        j = member.post("/groups/join", {"invite": link, "display_name": display_name or member.name})
        if j["status"] not in (200, 201):
            return f"join:{j['status']}:{dig(j['body'],'error')}"
        return f"join:{dig(j['body'], 'join_state') or 'ok'}"

    def converge_membership(self, timeout_s: float = 120.0) -> dict:
        if not self.created:
            return {"converged": False, "reason": "not_created"}
        deadline = time.monotonic() + timeout_s
        active: dict[str, bool] = {m.name: False for m in self.members}
        start = now_ms()
        while time.monotonic() < deadline:
            for m in self.members:
                if active[m.name] or not m.running():
                    continue
                body = m.try_get(f"/groups/{self.group_id}/join-status", timeout=15)
                if body is None:
                    body = m.try_get(f"/groups/{self.group_id}", timeout=15)
                ms = dig(body, "membership_state")
                ks = dig(body, "keys_state")
                if ms == "active" and ks in ("ready", "not_applicable"):
                    active[m.name] = True
            if all(active.values()):
                self.converge_ms = now_ms() - start
                break
            time.sleep(1.5)
        return {"converged": all(active.values()), "active": active,
                "converge_ms": self.converge_ms}

    def converge_message(self, timeout_s: float = 90.0) -> dict:
        if not self.created:
            return {"ok": False, "reason": "not_created"}
        marker = f"hs-group-msg-{uuid.uuid4().hex}"
        r = self.creator.post(f"/groups/{self.group_id}/secure/send", {"body": marker})
        if r["status"] not in (200, 201):
            r = self.creator.post(f"/groups/{self.group_id}/send",
                                  {"body": marker, "kind": "chat"})
        if r["status"] not in (200, 201):
            self.message_convergence = {"ok": False, "reason": f"send status {r['status']}"}
            return self.message_convergence
        deadline = time.monotonic() + timeout_s
        seen = {m.name: False for m in self.members}
        while time.monotonic() < deadline:
            for m in self.members:
                if seen[m.name] or not m.running():
                    continue
                if self._member_saw(m, marker) is True:
                    seen[m.name] = True
            if all(seen.values()):
                break
            time.sleep(1.5)
        self.message_convergence = {"ok": all(seen.values()), "seen": seen, "marker": marker}
        return self.message_convergence

    def _member_saw(self, m: Daemon, marker: str) -> bool | None:
        """True if ``m`` holds the marker; False if every read succeeded and
        none holds it; None if a read failed and the marker was not found
        (unreachable member or REST error: could not check)."""
        unchecked = False
        for path in (f"/groups/{self.group_id}/messages?limit=200",
                     f"/history?scope=group:{self.stable_id}&limit=200"):
            body = m.try_get(path, timeout=15)
            if body is None:
                unchecked = True
                continue
            blob = str(body)
            if marker in blob:
                return True
            # decode base64 message bodies
            rows = dig(body, "messages", default=None) or dig(body, "records", default=[])
            for row in rows if isinstance(rows, list) else []:
                p = _row_payload_b64(row)
                if p and marker.encode() in unb64(p):
                    return True
        return None if unchecked else False


# ── KV workload ───────────────────────────────────────────────────────────

class KvWorkload:
    def __init__(self, owner: Daemon, readers: list[Daemon]) -> None:
        self.owner = owner
        self.readers = readers
        self.store_id: str | None = None
        self.created = False
        self.keys: dict[str, str] = {}  # key -> expected plaintext
        self.seq = 0
        self.lock = threading.Lock()

    def setup(self) -> dict:
        name = f"hs-kv-{uuid.uuid4().hex[:8]}"
        topic = f"hs-kv-topic-{uuid.uuid4().hex[:8]}"
        r = self.owner.post("/stores", {"name": name, "topic": topic, "policy": "signed"})
        if r["status"] not in (200, 201):
            return {"created": False, "error": f"create status {r['status']}: {dig(r['body'],'error')}"}
        self.store_id = dig(r["body"], "id") or topic
        self.created = bool(self.store_id)
        log(f"kv store created {self.store_id} by {self.owner.name}")
        joins = {}
        for m in self.readers:
            if m.running():
                jr = m.post(f"/stores/{self.store_id}/join", {"expected_owner": self.owner.agent_id})
                joins[m.name] = jr["status"]
        return {"created": self.created, "store_id": self.store_id, "joins": joins}

    def tick(self) -> None:
        if not self.created:
            return
        self.seq += 1
        key = f"k{self.seq}"
        val = f"hs-kv|{self.seq}|{uuid.uuid4().hex}"
        r = self.owner.req("PUT", f"/stores/{self.store_id}/{key}", {"value": b64(val)}, timeout=20)
        if r["status"] in (200, 201):
            with self.lock:
                self.keys[key] = val

    def reconcile(self, settle_s: float = 20.0) -> dict:
        if not self.created:
            return {"created": False}
        log(f"KV reconcile: settling {settle_s:.0f}s")
        time.sleep(settle_s)
        with self.lock:
            keys = dict(self.keys)
        per_reader = {}
        for m in self.readers:
            if not m.running():
                per_reader[m.name] = {"reachable": False}
                continue
            ok = 0
            mismatches = []
            for key, expected in keys.items():
                body = m.try_get(f"/stores/{self.store_id}/{key}", timeout=15)
                got = _kv_value(body)
                if got is None:
                    mismatches.append({"key": key, "state": "absent"})
                elif got == expected:
                    ok += 1
                else:
                    mismatches.append({"key": key, "state": "wrong_bytes"})
            per_reader[m.name] = {
                "reachable": True, "keys_total": len(keys), "keys_exact": ok,
                "missing_or_wrong": mismatches[:20],
            }
        exact_rates = [v["keys_exact"] / v["keys_total"]
                       for v in per_reader.values()
                       if v.get("reachable") and v.get("keys_total")]
        return {"created": True, "keys_written": len(keys), "per_reader": per_reader,
                "min_exact_rate": min(exact_rates) if exact_rates else None}


def _kv_value(body: Any) -> str | None:
    if not isinstance(body, dict):
        return None
    for key in ("value", "value_b64", "data"):
        v = body.get(key)
        if isinstance(v, str) and v:
            try:
                return unb64(v).decode(errors="replace")
            except Exception:
                return None
    return None
