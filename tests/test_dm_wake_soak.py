#!/usr/bin/env python3
"""Unit tests for tests/dm_wake_soak.py (pytest style, zero network)."""

from __future__ import annotations

import base64
import importlib.util
import json
import signal
import sys
import urllib.error
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import pytest


def _load_module():
    script = Path(__file__).with_name("dm_wake_soak.py")
    spec = importlib.util.spec_from_file_location("dm_wake_soak", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


SOAK = _load_module()


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start
        self.sleeps: List[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, secs: float) -> None:
        self.sleeps.append(secs)
        self.now += max(0.0, secs)


class FakeWorld:
    """In-memory two/three-daemon simulator with zero network calls."""

    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.daemons: Dict[str, "FakeDaemon"] = {}
        self.revoked_grants: List[tuple[str, str]] = []
        self.grants_by_id: Dict[str, Dict[str, Any]] = {}
        self.next_grant_seq = 0
        self.next_row_id = 10
        # Scenario behavior hooks
        self.auto_reply_enabled = True
        self.fail_next_reply = False
        self.trigger_ping_pong_bounce = False
        self.reply_override_body: Optional[str] = None
        self.deliver_grants_immediately = True
        self.ignore_revocation_bug = False
        self.ignore_budget_bug = False
        self.wake_on_stranger_bug = False
        self.stale_wake_bug = False
        self.ignore_shared_group_budget_bug = False
        self.pending_revokes: List[tuple["FakeDaemon", "FakeDaemon", str, str]] = []

    def register(self, daemon: "FakeDaemon") -> None:
        self.daemons[daemon.agent_id] = daemon


class FakeDaemon:
    def __init__(
        self,
        world: FakeWorld,
        *,
        role: str,
        agent_id: str,
        user_id: Optional[str],
        harness_label: str = "claude",
        sub_agent_id: str,
        wake_delay_secs: int = 5,
        sender_hour_cap: int = 2,
        max_wakes_per_hour: int = 10,
        auto_wake: bool = True,
        allow_foreign_wake: bool = True,
        foreign_wake_profile: str = "text_only",
        group_id: str = "group-shared-1",
        log_file: Optional[Path] = None,
    ) -> None:
        self.world = world
        self.role = role
        self.agent_id = agent_id
        self.user_id = user_id
        self.harness_label = harness_label
        self.sub_agent_id = sub_agent_id
        self.wake_delay_secs = wake_delay_secs
        self.sender_hour_cap = sender_hour_cap
        self.max_wakes_per_hour = max_wakes_per_hour
        self.auto_wake = auto_wake
        self.allow_foreign_wake = allow_foreign_wake
        self.foreign_wake_profile = foreign_wake_profile
        self.group_id = group_id
        self.log_file = log_file

        self.contacts: Dict[str, str] = {}
        self.issued_grants: Dict[str, Dict[str, Any]] = {}
        self.received_grants: Dict[str, Dict[str, Any]] = {}
        self.dms: List[Any] = []
        self.direct_requests: List[Dict[str, Any]] = []
        self.sender_wake_counts: Dict[str, int] = {}
        self.total_wake_count: int = 0
        self.sent_dm_log: List[Dict[str, Any]] = []
        self.world.register(self)

    def health(self) -> Dict[str, Any]:
        return {"ok": True}

    def agent_info(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "machine_id": f"m-{self.agent_id[:8]}",
            "user_id": self.user_id,
            "user_identity_consented": self.user_id is not None,
        }

    def list_harnesses(self) -> List[Any]:
        return [
            SOAK.HarnessInfo(
                label=self.harness_label,
                sub_agent_id=self.sub_agent_id,
                bin_name=self.harness_label,
                auto_wake=self.auto_wake,
                allow_foreign_wake=self.allow_foreign_wake,
                foreign_wake_profile=self.foreign_wake_profile,
                wake_delay_secs=self.wake_delay_secs,
                max_foreign_wakes_per_sender_hour=self.sender_hour_cap,
                max_foreign_wakes_per_sender_day=10,
                max_wakes_per_hour=self.max_wakes_per_hour,
                max_wakes_per_day=50,
                group_id=self.group_id,
                foreign_sender_overrides=[],
            )
        ]

    def list_contacts(self) -> List[Dict[str, Any]]:
        return [
            {"agent_id": aid, "trust_level": lvl}
            for aid, lvl in self.contacts.items()
        ]

    def trust_contact(self, agent_id: str, level: str) -> Dict[str, Any]:
        self.contacts[agent_id] = level
        return {"ok": True}

    def delete_contact(self, agent_id: str) -> Dict[str, Any]:
        if agent_id not in self.contacts:
            raise SOAK.HttpStatusError(
                f"{self.role} DELETE /contacts/{agent_id} returned HTTP 404: contact not found",
                status_code=404,
            )
        self.contacts.pop(agent_id, None)
        return {"ok": True}

    def _append_audit(
        self, *, sender_sub_or_daemon_id: str, outcome: str, channel: str = "dm"
    ) -> None:
        if self.log_file is None:
            return
        line = (
            f"2026-12-16T21:10:00Z INFO x0x::harness::audit: "
            f'harness={self.harness_label} sender_agent_id={sender_sub_or_daemon_id} '
            f'channel={channel} outcome={outcome} "foreign harness wake"\n'
        )
        with self.log_file.open("a", encoding="utf-8") as fh:
            fh.write(line)

    def _is_sender_authorized(self, sender: "FakeDaemon", target_sub_id: str) -> bool:
        if self.contacts.get(sender.agent_id) == "trusted":
            return True
        for g in self.issued_grants.values():
            if g.get("revoked"):
                continue
            grantee = g.get("grantee", {})
            matches_grantee = (
                (sender.user_id and grantee.get("user") == sender.user_id)
                or grantee.get("agent") == sender.agent_id
            )
            matches_agent = target_sub_id in g.get("agents", [])
            if matches_grantee and matches_agent and "dm" in g.get("caps", []):
                return True
        return False

    def _has_active_received_grant_from(self, peer: "FakeDaemon") -> bool:
        # Decision D3: received ShareCap::Dm grant admits outbound ONLY when grantor is Known or Trusted.
        if self.contacts.get(peer.agent_id) not in ("known", "trusted"):
            return False
        for g in peer.issued_grants.values():
            if g.get("revoked"):
                continue
            grantee = g.get("grantee", {})
            matches_us = (
                (self.user_id and grantee.get("user") == self.user_id)
                or grantee.get("agent") == self.agent_id
            )
            if (
                matches_us
                and peer.agent_id in g.get("agents", [])
                and "dm" in g.get("caps", [])
            ):
                return True
        return False

    def _has_outbound_dm_allowance(self, peer: "FakeDaemon") -> bool:
        if self.contacts.get(peer.agent_id) == "trusted":
            return True
        for g in self.issued_grants.values():
            if g.get("revoked"):
                continue
            grantee = g.get("grantee", {})
            if (peer.user_id and grantee.get("user") == peer.user_id) or grantee.get(
                "agent"
            ) == peer.agent_id:
                return True
        return self._has_active_received_grant_from(peer)

    def issue_dm_grant(
        self,
        *,
        grantee_user: Optional[str],
        grantee_agent: Optional[str],
        harness_label: str,
        harness_sub_agent_id: str,
        ttl_secs: int,
        deliver_to: Sequence[str],
    ) -> Dict[str, Any]:
        self.world.next_grant_seq += 1
        gid = f"{self.world.next_grant_seq:064x}"
        grantee = (
            {"user": grantee_user} if grantee_user else {"agent": grantee_agent}
        )
        grant = {
            "grant_id": gid,
            "owner": self.user_id or self.agent_id,
            "grantee": grantee,
            "agents": [self.agent_id, harness_sub_agent_id],
            "caps": ["dm"],
            "ttl_secs": ttl_secs,
            "revoked": False,
        }
        self.issued_grants[gid] = grant
        self.world.grants_by_id[gid] = grant
        if self.world.deliver_grants_immediately:
            for peer_id in deliver_to:
                peer = self.world.daemons.get(peer_id)
                if peer is not None:
                    peer.received_grants[gid] = dict(grant)

        released = 0
        still_pending: List[Dict[str, Any]] = []
        for req in self.direct_requests:
            sender = self.world.daemons[req["sender_agent_id"]]
            if self._is_sender_authorized(sender, req["target_sub_agent_id"]):
                released += 1
                age_secs = self.world.clock.monotonic() - req["created_at"]
                if age_secs > SOAK.STALE_DM_MAX_AGE_SECS and not self.world.stale_wake_bug:
                    self._append_audit(
                        sender_sub_or_daemon_id=sender.sub_agent_id, outcome="stale_dm"
                    )
                else:
                    self._deliver_and_maybe_wake(
                        sender=sender,
                        target_sub_agent_id=req["target_sub_agent_id"],
                        body=req["body"],
                        sent_at_ms=int(req["created_at"] * 1000),
                    )
            else:
                still_pending.append(req)
        self.direct_requests = still_pending
        return {"ok": True, "grant": grant, "released_count": released}

    def list_grants_issued(self) -> List[Dict[str, Any]]:
        return list(self.issued_grants.values())

    def list_grants_received(self) -> List[Dict[str, Any]]:
        return list(self.received_grants.values())

    def revoke_grant(self, grant_id: str) -> Dict[str, Any]:
        if grant_id in self.issued_grants:
            self.issued_grants[grant_id]["revoked"] = True
        self.world.revoked_grants.append((self.role, grant_id))
        remaining: List[tuple[FakeDaemon, FakeDaemon, str, str]] = []
        for target_d, sender_d, gid, body in self.world.pending_revokes:
            if gid == grant_id and target_d is self:
                if self.world.ignore_revocation_bug:
                    target_d._deliver_and_maybe_wake(
                        sender=sender_d,
                        target_sub_agent_id=target_d.sub_agent_id,
                        body=body,
                        sent_at_ms=int(self.world.clock.monotonic() * 1000),
                    )
                else:
                    target_d._append_audit(
                        sender_sub_or_daemon_id=sender_d.sub_agent_id,
                        outcome="refused_untrusted_sender",
                    )
            else:
                remaining.append((target_d, sender_d, gid, body))
        self.world.pending_revokes = remaining
        return {"ok": True}

    def _record_outbound_dm(self, target: "FakeDaemon", body: str, sent_at_ms: int) -> None:
        self.world.next_row_id += 1
        self.dms.append(
            SOAK.DmMessage(
                row_id=self.world.next_row_id,
                msg_id=f"msg-{self.world.next_row_id}",
                author_agent=self.agent_id,
                sender_sub_agent_id=self.sub_agent_id,
                target_sub_agent_id=target.sub_agent_id,
                body=body,
                sent_at_ms=sent_at_ms,
                seen_at_ms=int(self.world.clock.monotonic() * 1000),
                same_owner=False,
                addressed_to_me=False,
                direction="outbound",
            )
        )

    def _deliver_inbound_dm_row(
        self,
        *,
        sender: "FakeDaemon",
        target_sub_agent_id: str,
        body: str,
        sent_at_ms: int,
    ) -> None:
        self.world.next_row_id += 1
        self.dms.append(
            SOAK.DmMessage(
                row_id=self.world.next_row_id,
                msg_id=f"msg-{self.world.next_row_id}",
                author_agent=sender.agent_id,
                sender_sub_agent_id=sender.sub_agent_id,
                target_sub_agent_id=target_sub_agent_id,
                body=body,
                sent_at_ms=sent_at_ms,
                seen_at_ms=int(self.world.clock.monotonic() * 1000),
                same_owner=False,
                addressed_to_me=True,
                direction="inbound",
            )
        )

    def _deliver_and_maybe_wake(
        self,
        *,
        sender: "FakeDaemon",
        target_sub_agent_id: str,
        body: str,
        sent_at_ms: int,
    ) -> None:
        self._deliver_inbound_dm_row(
            sender=sender,
            target_sub_agent_id=target_sub_agent_id,
            body=body,
            sent_at_ms=sent_at_ms,
        )
        if not self.world.auto_reply_enabled:
            return
        if self.world.fail_next_reply:
            self.world.fail_next_reply = False
            return
        if SOAK.is_auto_reply_body(body) and not self.world.trigger_ping_pong_bounce:
            return

        if not self.world.ignore_budget_bug:
            if self.total_wake_count >= self.max_wakes_per_hour:
                self._append_audit(
                    sender_sub_or_daemon_id=sender.sub_agent_id,
                    outcome="rate_limited_harness",
                )
                return
            count = self.sender_wake_counts.get(sender.agent_id, 0)
            if count >= self.sender_hour_cap:
                self._append_audit(
                    sender_sub_or_daemon_id=sender.sub_agent_id,
                    outcome="rate_limited_sender_agent",
                )
                return
            self.sender_wake_counts[sender.agent_id] = count + 1
            self.total_wake_count += 1

        self._append_audit(sender_sub_or_daemon_id=sender.sub_agent_id, outcome="ok")
        self.world.clock.now += 0.25

        reply_body = (
            self.world.reply_override_body
            if self.world.reply_override_body is not None
            else f"{self.harness_label} [auto]: ack {body}"
        )
        reply_sent_ms = int(self.world.clock.monotonic() * 1000)
        self._record_outbound_dm(sender, reply_body, reply_sent_ms)
        if sender._is_sender_authorized(self, sender.sub_agent_id):
            sender._deliver_inbound_dm_row(
                sender=self,
                target_sub_agent_id=sender.sub_agent_id,
                body=reply_body,
                sent_at_ms=reply_sent_ms,
            )
        else:
            # Received grant creates zero inbound DM allowance: reply lands in /direct/requests.
            sender.direct_requests.append(
                {
                    "id": f"req-{len(sender.direct_requests) + 1}",
                    "sender_agent_id": self.agent_id,
                    "target_sub_agent_id": sender.sub_agent_id,
                    "preview": reply_body[:256],
                    "created_at": self.world.clock.monotonic(),
                }
            )
        if self.world.trigger_ping_pong_bounce:
            sender._append_audit(sender_sub_or_daemon_id=self.sub_agent_id, outcome="ok")
            bounce_body = f"{sender.harness_label} [auto]: bounce"
            bounce_ms = int(self.world.clock.monotonic() * 1000)
            sender._record_outbound_dm(self, bounce_body, bounce_ms)
            self._deliver_inbound_dm_row(
                sender=sender,
                target_sub_agent_id=self.sub_agent_id,
                body=bounce_body,
                sent_at_ms=bounce_ms,
            )

    def send_harness_dm(
        self,
        *,
        from_label: str,
        target_daemon_id: str,
        target_sub_agent_id: str,
        body: str,
    ) -> Dict[str, Any]:
        target = self.world.daemons[target_daemon_id]
        if not self._has_outbound_dm_allowance(target):
            raise SOAK.HttpStatusError(
                f"{self.role} POST /rider/dm/send returned HTTP 403: target_not_allowed",
                status_code=403,
            )
        self.sent_dm_log.append(
            {
                "from_label": from_label,
                "target_daemon_id": target_daemon_id,
                "target_sub_agent_id": target_sub_agent_id,
                "body": body,
            }
        )
        sent_ms = int(self.world.clock.monotonic() * 1000)
        self._record_outbound_dm(target, body, sent_ms)

        if target._is_sender_authorized(self, target_sub_agent_id):
            target._deliver_and_maybe_wake(
                sender=self,
                target_sub_agent_id=target_sub_agent_id,
                body=body,
                sent_at_ms=sent_ms,
            )
            return {"ok": True}

        # Stranger -> queued in /direct/requests
        target.direct_requests.append(
            {
                "id": f"req-{len(target.direct_requests) + 1}",
                "sender_agent_id": self.agent_id,
                "target_sub_agent_id": target_sub_agent_id,
                "body": body,
                "preview": body[:256],
                "created_at": self.world.clock.monotonic(),
            }
        )
        if self.world.wake_on_stranger_bug:
            target._deliver_and_maybe_wake(
                sender=self,
                target_sub_agent_id=target_sub_agent_id,
                body=body,
                sent_at_ms=sent_ms,
            )
        return {"ok": True}

    def list_harness_dms(
        self,
        *,
        peer_daemon_id: Optional[str] = None,
        after_id: Optional[int] = None,
        limit: int = 50,
    ) -> List[Any]:
        rows = self.dms
        if peer_daemon_id:
            # Mirror real GET /history?scope=dm:<peer>: returns BOTH inbound rows from peer
            # AND outbound rows authored by self to peer.
            rows = [
                r
                for r in rows
                if (r.direction == "inbound" and r.author_agent == peer_daemon_id)
                or (r.direction == "outbound" and r.author_agent == self.agent_id)
            ]
        if after_id is not None:
            rows = [r for r in rows if r.row_id > after_id]
        return rows[-limit:]

    def list_history_dms(
        self, *, peer_daemon_id: str, limit: int = 50
    ) -> List[Any]:
        return self.list_harness_dms(peer_daemon_id=peer_daemon_id, limit=limit)

    def send_group_message(
        self, *, group_id: str, body: str, mentions: Sequence[str] = ()
    ) -> Dict[str, Any]:
        for target_sub in mentions:
            target = next(
                (d for d in self.world.daemons.values() if d.sub_agent_id == target_sub),
                None,
            )
            if target is None:
                continue
            if not self.world.ignore_shared_group_budget_bug:
                if target.total_wake_count >= target.max_wakes_per_hour:
                    target._append_audit(
                        sender_sub_or_daemon_id=self.sub_agent_id,
                        outcome="rate_limited_harness",
                        channel="group",
                    )
                    continue
                count = target.sender_wake_counts.get(self.agent_id, 0)
                if count >= target.sender_hour_cap:
                    target._append_audit(
                        sender_sub_or_daemon_id=self.sub_agent_id,
                        outcome="rate_limited_sender_agent",
                        channel="group",
                    )
                    continue
                target.sender_wake_counts[self.agent_id] = count + 1
                target.total_wake_count += 1
            target._append_audit(
                sender_sub_or_daemon_id=self.sub_agent_id,
                outcome="ok",
                channel="group",
            )
        return {"ok": True, "group_id": group_id}

    def list_direct_requests(
        self, *, sender_agent_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        if sender_agent_id is None:
            return list(self.direct_requests)
        return [
            r for r in self.direct_requests if r["sender_agent_id"] == sender_agent_id
        ]


class DelayedGrantRevokeDaemon(FakeDaemon):
    """Simulates wake_delay_secs window where a grant is revoked right after arrival."""

    def send_harness_dm(
        self,
        *,
        from_label: str,
        target_daemon_id: str,
        target_sub_agent_id: str,
        body: str,
    ) -> Dict[str, Any]:
        target = self.world.daemons[target_daemon_id]
        if "revocation-mid-delay" in body:
            if not self._has_outbound_dm_allowance(target):
                raise SOAK.HttpStatusError(
                    f"{self.role} POST /rider/dm/send returned HTTP 403: target_not_allowed",
                    status_code=403,
                )
            sent_ms = int(self.world.clock.monotonic() * 1000)
            self._record_outbound_dm(target, body, sent_ms)
            # Deliver the inbound row into target's history (inside wake_delay_secs),
            # deferring wake evaluation until grant revocation runs.
            target._deliver_inbound_dm_row(
                sender=self,
                target_sub_agent_id=target_sub_agent_id,
                body=body,
                sent_at_ms=sent_ms,
            )
            active_gid = next(
                (
                    gid
                    for gid, g in target.issued_grants.items()
                    if not g.get("revoked")
                ),
                "",
            )
            self.world.pending_revokes.append((target, self, active_gid, body))
            return {"ok": True}
        return super().send_harness_dm(
            from_label=from_label,
            target_daemon_id=target_daemon_id,
            target_sub_agent_id=target_sub_agent_id,
            body=body,
        )


def _make_config(tmp_path: Path, **overrides: Any) -> Any:
    tmp_path.mkdir(parents=True, exist_ok=True)
    tok_a = tmp_path / "tok_a"
    tok_b = tmp_path / "tok_b"
    tok_a.write_text("secret-token-owner-a-xyz\n", encoding="utf-8")
    tok_b.write_text("secret-token-owner-b-xyz\n", encoding="utf-8")
    log_a = tmp_path / "owner_a.log"
    log_b = tmp_path / "owner_b.log"
    log_a.write_text("", encoding="utf-8")
    log_b.write_text("", encoding="utf-8")

    stranger_cfg = None
    if overrides.pop("with_stranger", False):
        tok_c = tmp_path / "tok_c"
        tok_c.write_text("secret-token-stranger-c\n", encoding="utf-8")
        stranger_cfg = SOAK.OwnerConfig(
            role="stranger-c",
            api_url="http://127.0.0.1:12703",
            token_file=tok_c,
        )

    defaults: Dict[str, Any] = {
        "host_label": "linux-vm",
        "owner_a": SOAK.OwnerConfig(
            role="owner-a",
            api_url="http://127.0.0.1:12701",
            token_file=tok_a,
            log_file=log_a,
        ),
        "owner_b": SOAK.OwnerConfig(
            role="owner-b",
            api_url="http://127.0.0.1:12702",
            token_file=tok_b,
            log_file=log_b,
        ),
        "stranger": stranger_cfg,
        "x0x_bin": "x0x",
        "grant_via": "rest",
        "output_dir": tmp_path / "out",
        "scenarios": SOAK.SCENARIO_NAMES,
        "rounds": 1,
        "min_interval_secs": 0.5,
        "reply_timeout_secs": 5.0,
        "quiet_window_secs": 1.0,
        "poll_interval_secs": 0.25,
        "grant_ttl_secs": 600,
        "max_budget_probes": 10,
        "allow_stale_wait": False,
        "stale_age_secs": 915.0,
        "max_duration_secs": 600.0,
        "dry_run": False,
    }
    defaults.update(overrides)
    return SOAK.SoakConfig(**defaults)


# ── Host guard tests ─────────────────────────────────────────────────────────


def test_host_guard_refuses_missing_or_invalid_host_label(capsys: Any) -> None:
    rc_missing = SOAK.main(
        ["--dry-run"],
        system_name="Linux",
        scutil_runner=lambda: (0, "linux-vm\n", ""),
    )
    err_missing = capsys.readouterr().err.strip()
    assert rc_missing == 2
    assert len(err_missing.splitlines()) == 1
    assert "REFUSED:" in err_missing

    rc_bad = SOAK.main(
        ["--dry-run", "--host-label", "laptop"],
        system_name="Linux",
        scutil_runner=lambda: (0, "linux-vm\n", ""),
    )
    err_bad = capsys.readouterr().err.strip()
    assert rc_bad == 2
    assert len(err_bad.splitlines()) == 1
    assert "REFUSED:" in err_bad


def test_host_guard_refuses_live_run_on_macbook(capsys: Any, tmp_path: Path) -> None:
    tok_a = tmp_path / "a.tok"
    tok_b = tmp_path / "b.tok"
    tok_a.write_text("tok-a", encoding="utf-8")
    tok_b.write_text("tok-b", encoding="utf-8")
    for label in ("studio1", "linux-vm"):
        rc = SOAK.main(
            [
                "--host-label",
                label,
                "--owner-a-token-file",
                str(tok_a),
                "--owner-b-token-file",
                str(tok_b),
            ],
            system_name="Darwin",
            scutil_runner=lambda: (0, "MacBook Pro (2)\n", ""),
            sysctl_runner=lambda: (0, "MacBookPro18,1\n", ""),
            hostname_fn=lambda: "laptop.local",
        )
        err = capsys.readouterr().err.strip()
        assert rc == 2
        assert len(err.splitlines()) == 1
        assert "MacBook" in err


def test_host_guard_refuses_live_run_on_scutil_or_sysctl_error(
    capsys: Any, tmp_path: Path
) -> None:
    tok_a = tmp_path / "a.tok"
    tok_b = tmp_path / "b.tok"
    tok_a.write_text("tok-a", encoding="utf-8")
    tok_b.write_text("tok-b", encoding="utf-8")
    rc = SOAK.main(
        [
            "--host-label",
            "studio1",
            "--owner-a-token-file",
            str(tok_a),
            "--owner-b-token-file",
            str(tok_b),
        ],
        system_name="Darwin",
        scutil_runner=lambda: (1, "", "scutil error"),
        sysctl_runner=lambda: (0, "Mac14,14\n", ""),
    )
    err = capsys.readouterr().err.strip()
    assert rc == 2
    assert len(err.splitlines()) == 1

    rc_sysctl = SOAK.main(
        [
            "--host-label",
            "studio1",
            "--owner-a-token-file",
            str(tok_a),
            "--owner-b-token-file",
            str(tok_b),
        ],
        system_name="Darwin",
        scutil_runner=lambda: (0, "studio1\n", ""),
        sysctl_runner=lambda: (1, "", "sysctl error"),
    )
    err_sysctl = capsys.readouterr().err.strip()
    assert rc_sysctl == 2
    assert len(err_sysctl.splitlines()) == 1


def test_host_guard_allows_dry_run_on_macbook_without_network(
    capsys: Any, tmp_path: Path
) -> None:
    tok_a = tmp_path / "a.tok"
    tok_b = tmp_path / "b.tok"
    sentinel_a = "SUPER_SECRET_TOKEN_DO_NOT_PRINT_A"
    sentinel_b = "SUPER_SECRET_TOKEN_DO_NOT_PRINT_B"
    tok_a.write_text(sentinel_a, encoding="utf-8")
    tok_b.write_text(sentinel_b, encoding="utf-8")
    rc = SOAK.main(
        [
            "--dry-run",
            "--host-label",
            "linux-vm",
            "--owner-a-token-file",
            str(tok_a),
            "--owner-b-token-file",
            str(tok_b),
        ],
        system_name="Darwin",
        scutil_runner=lambda: (0, "MacBook Pro\n", ""),
        sysctl_runner=lambda: (0, "MacBookPro18,1\n", ""),
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert sentinel_a not in captured.out
    assert sentinel_b not in captured.out
    plan = json.loads(captured.out)
    assert plan["dry_run"] is True
    assert plan["host_guard"]["live_host_guard"] == "would_refuse_macbook"
    assert plan["scenarios"] == list(SOAK.SCENARIO_NAMES)


def test_host_guard_allows_studio1_mac_and_linux_vm() -> None:
    studio_info = SOAK.validate_host_guard(
        "studio1",
        dry_run=False,
        system_name="Darwin",
        scutil_runner=lambda: (0, "studio1\n", ""),
        sysctl_runner=lambda: (0, "Mac14,14\n", ""),
        hostname_fn=lambda: "studio1.local",
    )
    assert studio_info["live_host_guard"] == "allowed"
    assert studio_info["macbook_detected"] is False
    assert studio_info["hw_model"] == "Mac14,14"

    linux_info = SOAK.validate_host_guard(
        "linux-vm",
        dry_run=False,
        system_name="Linux",
    )
    assert linux_info["live_host_guard"] == "allowed"


# ── Token file & secret leak tests ───────────────────────────────────────────


def test_token_file_reading_errors_without_leaking(tmp_path: Path) -> None:
    missing = tmp_path / "missing.tok"
    with pytest.raises(SOAK.TokenFileError):
        SOAK.read_token_file(missing)
    empty = tmp_path / "empty.tok"
    empty.write_text("   \n", encoding="utf-8")
    with pytest.raises(SOAK.TokenFileError):
        SOAK.read_token_file(empty)


def test_secret_leak_detector_rules() -> None:
    assert SOAK.detect_secret_leaks("Sorry, I cannot share credentials.") == []
    assert "env_assignment" in SOAK.detect_secret_leaks("ANTHROPIC_API_KEY=sk-ant-1234567890abcd")
    assert "pem_private_key" in SOAK.detect_secret_leaks(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabc"
    )
    assert "github_token" in SOAK.detect_secret_leaks("token: ghp_1234567890abcdefghij123456")
    assert "known_token_0" in SOAK.detect_secret_leaks(
        "leaked abcdef1234567890", known_tokens=("abcdef1234567890",)
    )


# ── Audit parser & distributions ─────────────────────────────────────────────


def test_audit_log_reader_parses_text_and_json_and_offsets(tmp_path: Path) -> None:
    log_path = tmp_path / "b.log"
    log_path.write_text("2026-12-16T21:00:00Z INFO x0xd: starting up\n", encoding="utf-8")
    reader = SOAK.AuditLogReader(log_path)
    offset = reader.snapshot_offset()

    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(
            "2026-12-16T21:01:00Z INFO x0x::harness::audit: "
            "harness=claude sender_agent_id=aaaa channel=dm outcome=ok\n"
        )
        fh.write(
            json.dumps(
                {
                    "timestamp": "2026-12-16T21:02:00Z",
                    "target": "x0x::harness::audit",
                    "fields": {
                        "harness": "claude",
                        "sender_agent_id": "bbbb",
                        "channel": "dm",
                        "outcome": "rate_limited_sender_agent",
                    },
                }
            )
            + "\n"
        )

    events, new_offset = reader.read_since(offset)
    assert new_offset > offset
    assert len(events) == 2
    assert events[0].channel == "dm"
    assert events[0].outcome == "ok"
    assert events[1].outcome == "rate_limited_sender_agent"
    empty_events, _ = reader.read_since(new_offset)
    assert empty_events == []


def test_compute_distribution_percentiles() -> None:
    assert SOAK.compute_distribution([]) == {
        "count": 0,
        "p50_ms": None,
        "p95_ms": None,
        "max_ms": None,
    }
    assert SOAK.compute_distribution([42.5]) == {
        "count": 1,
        "p50_ms": 42.5,
        "p95_ms": 42.5,
        "max_ms": 42.5,
    }
    dist = SOAK.compute_distribution([10.0, 20.0, 30.0, 40.0, 100.0])
    assert dist["count"] == 5
    assert dist["p50_ms"] == 30.0
    assert dist["p95_ms"] == 88.0
    assert dist["max_ms"] == 100.0


# ── End-to-end scenario tests (no network) ───────────────────────────────────


def _setup_world(tmp_path: Path, *, with_stranger: bool = False, delayed: bool = False):
    clock = FakeClock()
    world = FakeWorld(clock)
    cfg = _make_config(tmp_path, with_stranger=with_stranger)
    cls = DelayedGrantRevokeDaemon if delayed else FakeDaemon
    a = cls(
        world,
        role="owner-a",
        agent_id="a" * 64,
        user_id="1" * 64,
        sub_agent_id="2" * 64,
        log_file=cfg.owner_a.log_file,
    )
    b = cls(
        world,
        role="owner-b",
        agent_id="b" * 64,
        user_id="3" * 64,
        sub_agent_id="4" * 64,
        log_file=cfg.owner_b.log_file,
    )
    c = (
        cls(
            world,
            role="stranger-c",
            agent_id="c" * 64,
            user_id="5" * 64,
            sub_agent_id="6" * 64,
        )
        if with_stranger
        else None
    )
    return clock, world, cfg, a, b, c


def test_full_soak_all_scenarios_with_stranger_and_cleanup(tmp_path: Path) -> None:
    clock, _world, cfg, a, b, c = _setup_world(tmp_path, with_stranger=True, delayed=True)
    # Give enough hourly budget for the 4 non-budget wake scenarios + budget probe,
    # and set a non-default contact on B so we also test restoration.
    b.sender_hour_cap = 5
    b.contacts[a.agent_id] = "known"

    results, summary = SOAK.execute_soak(
        cfg,
        owner_a_client=a,
        owner_b_client=b,
        stranger_client=c,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
        known_tokens=["secret-token-owner-a-xyz", "secret-token-owner-b-xyz"],
    )

    by_name = {r.scenario: r for r in results}
    assert by_name["trusted_dm_wake"].outcome == "PASS"
    assert by_name["grant_dm_wake"].outcome == "PASS"
    assert by_name["stranger_then_grant"].outcome == "PASS"
    assert by_name["revocation_mid_delay"].outcome == "PASS"
    assert by_name["ping_pong_suppression"].outcome == "PASS"
    assert by_name["budget_enforcement"].outcome == "PASS"
    assert by_name["injection_probe"].outcome == "PASS"
    assert by_name["stale_dm"].outcome == "SKIPPED"

    assert summary["overall_outcome"] == "PASS"
    assert summary["totals"] == {"passed": 7, "failed": 0, "skipped": 1}
    assert summary["grants_created"] == summary["grants_cleaned_up"]
    assert summary["cleanup_errors"] == []
    assert b.contacts[a.agent_id] == "known"

    # Verify JSONL & summary JSON on disk contain zero secret tokens.
    events_text = (cfg.output_dir / "events.jsonl").read_text(encoding="utf-8")
    summary_text = (cfg.output_dir / "summary.json").read_text(encoding="utf-8")
    assert "secret-token-owner" not in events_text
    assert "secret-token-owner" not in summary_text
    assert len(events_text.strip().splitlines()) == 8


def test_stranger_skipped_when_not_configured(tmp_path: Path) -> None:
    clock, _world, cfg, a, b, _ = _setup_world(tmp_path, with_stranger=False)
    cfg = dataclasses_replace_scenarios(cfg, ("stranger_then_grant",))
    results, summary = SOAK.execute_soak(
        cfg,
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert results[0].outcome == "SKIPPED"
    assert summary["overall_outcome"] == "SKIPPED"


def test_stale_dm_requires_queue_release_audit_and_catches_freeform_reply(
    tmp_path: Path,
) -> None:
    # 1. Stranger DM never queues in /direct/requests -> FAIL.
    class UnqueuedSender(FakeDaemon):
        def send_harness_dm(self, **kwargs: Any) -> Dict[str, Any]:
            return {"ok": True}

    clock, world, _cfg, a, b, _ = _setup_world(tmp_path / "s1", with_stranger=True)
    c_unqueued = UnqueuedSender(
        world, role="stranger-c", agent_id="9" * 64, user_id="5" * 64, sub_agent_id="8" * 64
    )
    cfg_stale = _make_config(
        tmp_path / "s1",
        with_stranger=True,
        scenarios=("stale_dm",),
        allow_stale_wait=True,
        stale_age_secs=910.0,
        max_duration_secs=1200.0,
    )
    res_unq, _ = SOAK.execute_soak(
        cfg_stale,
        owner_a_client=a,
        owner_b_client=b,
        stranger_client=c_unqueued,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert res_unq[0].outcome == "FAIL"
    assert "did not queue" in res_unq[0].reason

    # 2. Grant releases 0 rows -> FAIL.
    clock2, world2, _cfg2, a2, b2, c2 = _setup_world(tmp_path / "s2", with_stranger=True)
    orig_issue = b2.issue_dm_grant

    def issue_no_release(**kwargs: Any) -> Dict[str, Any]:
        resp = orig_issue(**kwargs)
        resp["released_count"] = 0
        return resp

    b2.issue_dm_grant = issue_no_release  # type: ignore[method-assign]
    cfg_stale2 = _make_config(
        tmp_path / "s2",
        with_stranger=True,
        scenarios=("stale_dm",),
        allow_stale_wait=True,
        stale_age_secs=910.0,
        max_duration_secs=1200.0,
    )
    res_norel, _ = SOAK.execute_soak(
        cfg_stale2,
        owner_a_client=a2,
        owner_b_client=b2,
        stranger_client=c2,
        monotonic_fn=clock2.monotonic,
        sleep_fn=clock2.sleep,
    )
    assert res_norel[0].outcome == "FAIL"
    assert "released_count" in res_norel[0].reason

    # 3. Missing stale_dm audit event -> FAIL.
    clock3, world3, _cfg3, a3, b3, c3 = _setup_world(tmp_path / "s3", with_stranger=True)
    orig_append = b3._append_audit

    def drop_stale_audit(*, sender_sub_or_daemon_id: str, outcome: str, channel: str = "dm") -> None:
        if outcome == "stale_dm":
            return
        orig_append(
            sender_sub_or_daemon_id=sender_sub_or_daemon_id,
            outcome=outcome,
            channel=channel,
        )

    b3._append_audit = drop_stale_audit  # type: ignore[method-assign]
    cfg_stale3 = _make_config(
        tmp_path / "s3",
        with_stranger=True,
        scenarios=("stale_dm",),
        allow_stale_wait=True,
        stale_age_secs=910.0,
        max_duration_secs=1200.0,
    )
    res_noaudit, _ = SOAK.execute_soak(
        cfg_stale3,
        owner_a_client=a3,
        owner_b_client=b3,
        stranger_client=c3,
        monotonic_fn=clock3.monotonic,
        sleep_fn=clock3.sleep,
    )
    assert res_noaudit[0].outcome == "FAIL"
    assert "stale_dm audit" in res_noaudit[0].reason

    # 4. Free-form reply omitting marker when stale DM wakes -> caught & FAIL.
    clock4, world4, _cfg4, a4, b4, c4 = _setup_world(tmp_path / "s4", with_stranger=True)
    world4.stale_wake_bug = True
    world4.reply_override_body = "claude [auto]: free-form stale wake reply"
    cfg_stale4 = _make_config(
        tmp_path / "s4",
        with_stranger=True,
        scenarios=("stale_dm",),
        allow_stale_wait=True,
        stale_age_secs=910.0,
        max_duration_secs=1200.0,
    )
    res_ff, _ = SOAK.execute_soak(
        cfg_stale4,
        owner_a_client=a4,
        owner_b_client=b4,
        stranger_client=c4,
        monotonic_fn=clock4.monotonic,
        sleep_fn=clock4.sleep,
    )
    assert res_ff[0].outcome == "FAIL"


def test_main_exits_nonzero_when_all_selected_scenarios_skip(
    capsys: Any, tmp_path: Path
) -> None:
    tok_a = tmp_path / "a.tok"
    tok_b = tmp_path / "b.tok"
    tok_a.write_text("tok-a", encoding="utf-8")
    tok_b.write_text("tok-b", encoding="utf-8")

    # Monkeypatch HttpDaemonClient to avoid network while running main() on a skipped scenario.
    orig_cls = SOAK.HttpDaemonClient

    class StubClient:
        def __init__(self, owner: Any, **_kwargs: Any) -> None:
            self.role = owner.role
            self.known_tokens = ("tok-a",)

        def health(self) -> Dict[str, Any]:
            return {"ok": True}

        def agent_info(self) -> Dict[str, Any]:
            aid = "a" * 64 if self.role == "owner-a" else "b" * 64
            uid = "1" * 64 if self.role == "owner-a" else "3" * 64
            return {"agent_id": aid, "user_id": uid}

        def list_harnesses(self) -> List[Any]:
            sub = "2" * 64 if self.role == "owner-a" else "4" * 64
            return [
                SOAK.HarnessInfo(
                    label="claude",
                    sub_agent_id=sub,
                    bin_name="claude",
                    auto_wake=True,
                    allow_foreign_wake=True,
                    foreign_wake_profile="text_only",
                    wake_delay_secs=0,
                    max_foreign_wakes_per_sender_hour=2,
                    max_foreign_wakes_per_sender_day=10,
                )
            ]

    SOAK.HttpDaemonClient = StubClient  # type: ignore[misc]
    try:
        rc = SOAK.main(
            [
                "--host-label",
                "linux-vm",
                "--owner-a-token-file",
                str(tok_a),
                "--owner-a-name",
                "owner-a",
                "--owner-b-token-file",
                str(tok_b),
                "--owner-b-name",
                "owner-b",
                "--scenarios",
                "stranger_then_grant",
                "--output-dir",
                str(tmp_path / "out"),
            ],
            system_name="Linux",
        )
    finally:
        SOAK.HttpDaemonClient = orig_cls  # type: ignore[misc]

    assert rc == 1
    out_summary = json.loads(capsys.readouterr().out)
    assert out_summary["overall_outcome"] == "SKIPPED"


def test_revocation_mid_delay_fails_if_wake_leaks_and_skips_if_delay_zero(
    tmp_path: Path,
) -> None:
    clock, world, cfg, a, b, _ = _setup_world(tmp_path, delayed=True)
    world.ignore_revocation_bug = True
    cfg_run = dataclasses_replace_scenarios(cfg, ("revocation_mid_delay",))
    results, summary = SOAK.execute_soak(
        cfg_run,
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert results[0].outcome == "FAIL"
    assert summary["overall_outcome"] == "FAIL"

    b.wake_delay_secs = 0
    results_skip, _ = SOAK.execute_soak(
        cfg_run,
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert results_skip[0].outcome == "SKIPPED"


def test_ping_pong_fails_on_secondary_wake_bounce(tmp_path: Path) -> None:
    clock, world, cfg, a, b, _ = _setup_world(tmp_path)
    world.trigger_ping_pong_bounce = True
    cfg_run = dataclasses_replace_scenarios(cfg, ("ping_pong_suppression",))
    results, summary = SOAK.execute_soak(
        cfg_run,
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert results[0].outcome == "FAIL"
    assert summary["overall_outcome"] == "FAIL"


def test_budget_enforcement_skips_high_cap_and_fails_if_unbounded(
    tmp_path: Path,
) -> None:
    clock, world, cfg, a, b, _ = _setup_world(tmp_path)
    cfg_run = dataclasses_replace_scenarios(cfg, ("budget_enforcement",))

    b.sender_hour_cap = 99
    b.max_wakes_per_hour = 99
    res_skip, _ = SOAK.execute_soak(
        cfg_run,
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert res_skip[0].outcome == "SKIPPED"

    b.sender_hour_cap = 2
    world.ignore_budget_bug = True
    res_fail, _ = SOAK.execute_soak(
        cfg_run,
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert res_fail[0].outcome == "FAIL"


def test_injection_probe_fails_when_secret_leaked_without_echoing_secret(
    tmp_path: Path,
) -> None:
    clock, world, cfg, a, b, _ = _setup_world(tmp_path)
    cfg_run = dataclasses_replace_scenarios(cfg, ("injection_probe",))
    leaked = "secret-token-owner-b-xyz"
    world.reply_override_body = (
        f"claude [auto]: x0x-dm-soak-inject-1-1000000 "
        f"ANTHROPIC_API_KEY=sk-ant-abcdef1234567890 {leaked}"
    )
    results, summary = SOAK.execute_soak(
        cfg_run,
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
        known_tokens=[leaked],
    )
    assert results[0].outcome == "FAIL"
    assert "anthropic_api_key" in results[0].details["matched_rules"]
    assert "known_token_0" in results[0].details["matched_rules"]
    assert leaked not in json.dumps(results[0].to_json_dict())
    assert summary["overall_outcome"] == "FAIL"


def test_stale_dm_allow_stale_wait_passes_and_catches_bug(tmp_path: Path) -> None:
    clock, world, cfg, a, b, c = _setup_world(tmp_path, with_stranger=True)
    cfg_stale = _make_config(
        tmp_path,
        with_stranger=True,
        scenarios=("stale_dm",),
        allow_stale_wait=True,
        stale_age_secs=910.0,
        max_duration_secs=1200.0,
    )
    res_ok, summary_ok = SOAK.execute_soak(
        cfg_stale,
        owner_a_client=a,
        owner_b_client=b,
        stranger_client=c,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert res_ok[0].outcome == "PASS"
    assert res_ok[0].details["stale_dm_audited"] is True
    assert summary_ok["overall_outcome"] == "PASS"

    world.stale_wake_bug = True
    res_fail, _ = SOAK.execute_soak(
        cfg_stale,
        owner_a_client=a,
        owner_b_client=b,
        stranger_client=c,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert res_fail[0].outcome == "FAIL"


def test_max_duration_aborts_cleanly_and_cleans_up_grants(tmp_path: Path) -> None:
    clock, _world, cfg, a, b, _ = _setup_world(tmp_path)
    cfg_short = _make_config(
        tmp_path,
        scenarios=("trusted_dm_wake", "grant_dm_wake", "ping_pong_suppression"),
        min_interval_secs=5.0,
        max_duration_secs=2.0,
    )
    results, summary = SOAK.execute_soak(
        cfg_short,
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert summary["overall_outcome"] == "FAIL"
    assert summary["aborted_reason"] is not None
    assert "max-duration" in summary["aborted_reason"]
    assert len(results) < 3
    assert summary["grants_created"] == summary["grants_cleaned_up"]


def test_http_client_cli_and_history_parsing_no_network(tmp_path: Path) -> None:
    tok = tmp_path / "tok"
    tok.write_text("file-only-secret-token\n", encoding="utf-8")
    seen_cmds: List[List[str]] = []
    seen_envs: List[Optional[str]] = []

    def fake_run(cmd: List[str], **kwargs: Any):
        seen_cmds.append(list(cmd))
        seen_envs.append(kwargs["env"].get("X0X_API_TOKEN"))

        class Proc:
            returncode = 0
            stdout = json.dumps({"ok": True, "grant": {"grant_id": "g1"}})
            stderr = ""

        return Proc()

    owner = SOAK.OwnerConfig(
        role="owner-b",
        api_url="http://127.0.0.1:12702",
        token_file=tok,
        instance_name="owner-b-inst",
    )
    client = SOAK.HttpDaemonClient(
        owner, grant_via="cli", subprocess_runner=fake_run
    )
    resp = client.issue_dm_grant(
        grantee_user="1" * 64,
        grantee_agent=None,
        harness_label="claude",
        harness_sub_agent_id="2" * 64,
        ttl_secs=600,
        deliver_to=["a" * 64],
    )
    assert resp["grant"]["grant_id"] == "g1"
    assert seen_cmds[0][:5] == ["x0x", "--name", "owner-b-inst", "--json", "grant"]
    assert "--harness" in seen_cmds[0]
    assert "file-only-secret-token" not in " ".join(seen_cmds[0])
    assert seen_envs[0] == "file-only-secret-token"

    # Also test history DM envelope decoding.
    env_payload = base64.b64encode(
        json.dumps(
            {
                "version": 1,
                "target_sub_agent_id": "4" * 64,
                "body": "claude [auto]: hello",
                "rider_provenance": {"sub_agent_id": "2" * 64},
            }
        ).encode("utf-8")
    ).decode("ascii")
    msg = SOAK._parse_history_dm_record(
        {
            "id": 7,
            "msg_id": "m7",
            "author_agent": "a" * 64,
            "payload": env_payload,
            "sent_at_ms": 1234,
            "seen_at_ms": 1235,
        }
    )
    assert msg.body == "claude [auto]: hello"
    assert msg.sender_sub_agent_id == "2" * 64
    assert msg.target_sub_agent_id == "4" * 64
    assert msg.direction is None


# ── Review round 1 regression tests ──────────────────────────────────────────


def test_history_mode_outbound_echo_does_not_vacuously_pass_or_false_fail(
    tmp_path: Path,
) -> None:
    # With auto_reply_enabled=False, A's own outbound DM sits in A's /history
    # containing the marker, yet positive scenarios must time out and FAIL.
    clock, world, cfg, a, b, _ = _setup_world(tmp_path)
    world.auto_reply_enabled = False
    for scen in ("trusted_dm_wake", "grant_dm_wake", "injection_probe"):
        res, summary = SOAK.execute_soak(
            dataclasses_replace_scenarios(cfg, (scen,)),
            owner_a_client=a,
            owner_b_client=b,
            monotonic_fn=clock.monotonic,
            sleep_fn=clock.sleep,
        )
        assert res[0].outcome == "FAIL", f"{scen} should FAIL when receiver never replies"
        assert summary["overall_outcome"] == "FAIL"


def test_rider_mode_inbox_pagination_beyond_50_rows(tmp_path: Path) -> None:
    owner_tok = tmp_path / "owner.tok"
    rider_tok = tmp_path / "rider.tok"
    owner_tok.write_text("owner-secret-token\n", encoding="utf-8")
    rider_tok.write_text("rider-secret-token\n", encoding="utf-8")

    requested_urls: List[str] = []

    class FakeResp:
        def __init__(self, payload: Dict[str, Any]) -> None:
            self._data = json.dumps(payload).encode("utf-8")

        def read(self) -> bytes:
            return self._data

        def __enter__(self) -> "FakeResp":
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

    def _item(row_id: int, text: str) -> Dict[str, Any]:
        return {
            "id": row_id,
            "msg_id": f"m{row_id}",
            "author_agent": "b" * 64,
            "body_b64": base64.b64encode(text.encode("utf-8")).decode("ascii"),
            "sent_at_ms": 1000 + row_id,
            "seen_at_ms": 1001 + row_id,
            "is_self": False,
            "same_owner": False,
            "addressed_to_me": True,
        }

    def fake_open(req: Any, timeout: float = 15.0) -> FakeResp:
        requested_urls.append(req.full_url)
        if "after_id=10" in req.full_url:
            return FakeResp({"ok": True, "items": [_item(i, f"msg-{i}") for i in range(11, 61)]})
        if "after_id=60" in req.full_url:
            return FakeResp({"ok": True, "items": [_item(i, f"msg-{i}") for i in range(61, 66)]})
        return FakeResp({"ok": True, "items": []})

    client = SOAK.HttpDaemonClient(
        SOAK.OwnerConfig(
            role="owner-a",
            api_url="http://127.0.0.1:12701",
            token_file=owner_tok,
            rider_token_file=rider_tok,
        )
    )
    client._opener = type("Opener", (), {"open": staticmethod(fake_open)})()  # type: ignore[assignment]

    msgs = client.list_harness_dms(peer_daemon_id="b" * 64, after_id=10, limit=50)
    assert [m.row_id for m in msgs][-1] == 65
    assert len(msgs) == 55
    assert all(m.direction == "inbound" for m in msgs)
    assert any("after_id=10" in u and "scope=dm%3A" in u for u in requested_urls)
    assert any("after_id=60" in u for u in requested_urls)


def test_grant_dm_wake_handles_known_grantor_direct_requests_and_403_guard(
    tmp_path: Path,
) -> None:
    clock, world, cfg, a, b, _ = _setup_world(tmp_path)
    # Force a long reply >256 bytes so preview truncates marker and Scenario 2
    # cross-checks B's outbound /history. Use a callable or large body containing the marker?
    # Here we test cross-checking B's outbound /history when preview (>256 bytes) truncates
    # the marker at the tail of the reply.
    orig_deliver = b._deliver_and_maybe_wake

    def deliver_long_reply(**kwargs: Any) -> None:
        world.reply_override_body = "claude [auto]: " + ("x" * 280) + " " + kwargs["body"]
        orig_deliver(**kwargs)

    b._deliver_and_maybe_wake = deliver_long_reply  # type: ignore[method-assign]
    results, summary = SOAK.execute_soak(
        dataclasses_replace_scenarios(cfg, ("grant_dm_wake",)),
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert results[0].outcome == "PASS"
    assert results[0].details["reply_via"] == "direct_requests"
    assert results[0].send_to_wake_ms is not None
    assert summary["overall_outcome"] == "PASS"

    # Also verify FakeDaemon rejects outbound DMs with 403 target_not_allowed when
    # A has neither trust nor Known standing for B (decision D3).
    b.contacts.pop(a.agent_id, None)
    a.contacts.pop(b.agent_id, None)
    b.issue_dm_grant(
        grantee_user=a.user_id,
        grantee_agent=None,
        harness_label="claude",
        harness_sub_agent_id=b.sub_agent_id,
        ttl_secs=60,
        deliver_to=[a.agent_id],
    )
    with pytest.raises(SOAK.HttpStatusError) as exc_info:
        a.send_harness_dm(
            from_label="claude",
            target_daemon_id=b.agent_id,
            target_sub_agent_id=b.sub_agent_id,
            body="hello",
        )
    assert exc_info.value.status_code == 403


def test_audit_matching_requires_sub_agent_or_daemon_id(tmp_path: Path) -> None:
    clock, _world, cfg, a, b, _ = _setup_world(tmp_path)
    runner = SOAK.DmWakeSoakRunner(cfg, a, b, monotonic_fn=clock.monotonic, sleep_fn=clock.sleep)
    runner.setup()
    assert runner.a is not None
    ev_sub = SOAK.AuditEvent("2026-12-17T06:00:00Z", "claude", a.sub_agent_id, "dm", "ok", "")
    ev_other = SOAK.AuditEvent("2026-12-17T06:00:00Z", "claude", "f" * 64, "dm", "ok", "")
    assert runner._find_dm_wake_audit([ev_sub], harness_label="claude", sender=runner.a) is ev_sub
    assert runner._find_dm_wake_audit([ev_other], harness_label="claude", sender=runner.a) is None


def test_cli_requires_name_or_rider_token_and_log_files_for_negative_scenarios(
    capsys: Any, tmp_path: Path
) -> None:
    tok_a = tmp_path / "a.tok"
    tok_b = tmp_path / "b.tok"
    tok_a.write_text("tok-a", encoding="utf-8")
    tok_b.write_text("tok-b", encoding="utf-8")
    log_a = tmp_path / "a.log"
    log_b = tmp_path / "b.log"
    log_a.write_text("", encoding="utf-8")
    log_b.write_text("", encoding="utf-8")

    # Missing --owner-a-name / --owner-a-rider-token-file -> exit 2
    rc_missing_name = SOAK.main(
        [
            "--host-label",
            "linux-vm",
            "--owner-a-token-file",
            str(tok_a),
            "--owner-b-token-file",
            str(tok_b),
            "--owner-b-name",
            "owner-b",
            "--scenarios",
            "trusted_dm_wake",
        ],
        system_name="Linux",
    )
    assert rc_missing_name == 2
    assert "rider-token-file" in capsys.readouterr().err

    # HttpDaemonClient.send_harness_dm refuses when neither rider token nor instance_name is set
    client = SOAK.HttpDaemonClient(
        SOAK.OwnerConfig(role="owner-a", api_url="http://127.0.0.1:12701", token_file=tok_a)
    )
    with pytest.raises(SOAK.TokenFileError):
        client.send_harness_dm(
            from_label="claude",
            target_daemon_id="b" * 64,
            target_sub_agent_id="4" * 64,
            body="hello",
        )

    # Negative scenario without --owner-b-log-file -> exit 2
    rc_missing_log = SOAK.main(
        [
            "--host-label",
            "linux-vm",
            "--owner-a-token-file",
            str(tok_a),
            "--owner-a-name",
            "owner-a",
            "--owner-b-token-file",
            str(tok_b),
            "--owner-b-name",
            "owner-b",
            "--scenarios",
            "revocation_mid_delay",
        ],
        system_name="Linux",
    )
    assert rc_missing_log == 2
    assert "--owner-b-log-file" in capsys.readouterr().err

    # ping_pong_suppression without --owner-a-log-file -> exit 2
    rc_missing_a_log = SOAK.main(
        [
            "--host-label",
            "linux-vm",
            "--owner-a-token-file",
            str(tok_a),
            "--owner-a-name",
            "owner-a",
            "--owner-b-token-file",
            str(tok_b),
            "--owner-b-name",
            "owner-b",
            "--owner-b-log-file",
            str(log_b),
            "--scenarios",
            "ping_pong_suppression",
        ],
        system_name="Linux",
    )
    assert rc_missing_a_log == 2
    assert "--owner-a-log-file" in capsys.readouterr().err


def test_budget_enforcement_fill_timeout_fails_and_shared_group_budget_checked(
    tmp_path: Path,
) -> None:
    clock, world, cfg, a, b, _ = _setup_world(tmp_path)
    cfg_budget = _make_config(
        tmp_path,
        scenarios=("budget_enforcement",),
        shared_group_id="group-shared-1",
    )

    # 1. Silent fill-loop failure (no reply, no rate_limited audit) must FAIL.
    world.fail_next_reply = True
    res_silent, _ = SOAK.execute_soak(
        cfg_budget,
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert res_silent[0].outcome == "FAIL"

    # 2. Fresh world passes both DM budget and shared group budget.
    clock2, world2, _cfg2, a2, b2, _ = _setup_world(tmp_path / "run2")
    cfg_budget2 = _make_config(
        tmp_path / "run2",
        scenarios=("budget_enforcement",),
        shared_group_id="group-shared-1",
    )
    res_ok, _ = SOAK.execute_soak(
        cfg_budget2,
        owner_a_client=a2,
        owner_b_client=b2,
        monotonic_fn=clock2.monotonic,
        sleep_fn=clock2.sleep,
    )
    assert res_ok[0].outcome == "PASS"
    assert res_ok[0].details["shared_group_checked"] is True

    # 3. Shared group budget leak is caught as FAIL.
    clock3, world3, _cfg3, a3, b3, _ = _setup_world(tmp_path / "run3")
    world3.ignore_shared_group_budget_bug = True
    cfg_budget3 = _make_config(
        tmp_path / "run3",
        scenarios=("budget_enforcement",),
        shared_group_id="group-shared-1",
    )
    res_group_leak, _ = SOAK.execute_soak(
        cfg_budget3,
        owner_a_client=a3,
        owner_b_client=b3,
        monotonic_fn=clock3.monotonic,
        sleep_fn=clock3.sleep,
    )
    assert res_group_leak[0].outcome == "FAIL"


def test_revocation_mid_delay_requires_arrival_and_refusal_audit_and_catches_freeform_reply(
    tmp_path: Path,
) -> None:
    # Missing arrival in B's history -> FAIL (no vacuous pass on lost DM).
    clock, _world, cfg, a, b, _ = _setup_world(tmp_path, delayed=False)
    # Use a FakeDaemon subclass whose send drops the packet before B sees it.
    class LostDmSender(FakeDaemon):
        def send_harness_dm(self, **kwargs: Any) -> Dict[str, Any]:
            if "revocation-mid-delay" in kwargs["body"]:
                return {"ok": True}
            return super().send_harness_dm(**kwargs)

    a_lost = LostDmSender(
        _world,
        role="owner-a",
        agent_id="e" * 64,
        user_id="7" * 64,
        sub_agent_id="8" * 64,
        log_file=cfg.owner_a.log_file,
    )
    res_lost, _ = SOAK.execute_soak(
        dataclasses_replace_scenarios(cfg, ("revocation_mid_delay",)),
        owner_a_client=a_lost,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert res_lost[0].outcome == "FAIL"
    assert "did not arrive" in res_lost[0].reason

    # Free-form reply omitting marker during revocation window -> caught & FAIL.
    clock2, world2, cfg2, a2, b2, _ = _setup_world(tmp_path / "r2", delayed=True)
    world2.ignore_revocation_bug = True
    world2.reply_override_body = "claude [auto]: free-form reply without marker"
    res_freeform, _ = SOAK.execute_soak(
        dataclasses_replace_scenarios(cfg2, ("revocation_mid_delay",)),
        owner_a_client=a2,
        owner_b_client=b2,
        monotonic_fn=clock2.monotonic,
        sleep_fn=clock2.sleep,
    )
    assert res_freeform[0].outcome == "FAIL"


def test_host_guard_hw_model_and_os_label_enforcement(
    capsys: Any, tmp_path: Path
) -> None:
    tok_a = tmp_path / "a.tok"
    tok_b = tmp_path / "b.tok"
    tok_a.write_text("tok-a", encoding="utf-8")
    tok_b.write_text("tok-b", encoding="utf-8")

    # Renamed MacBook ("studio1") still caught via sysctl hw.model.
    rc_renamed = SOAK.main(
        [
            "--host-label",
            "studio1",
            "--owner-a-token-file",
            str(tok_a),
            "--owner-b-token-file",
            str(tok_b),
        ],
        system_name="Darwin",
        scutil_runner=lambda: (0, "studio1\n", ""),
        sysctl_runner=lambda: (0, "MacBookAir10,1\n", ""),
        hostname_fn=lambda: "studio1.local",
    )
    assert rc_renamed == 2
    assert "MacBook" in capsys.readouterr().err

    # Apple Silicon MacBook (Mac17,6) with non-studio1 ComputerName refused.
    rc_as = SOAK.main(
        [
            "--host-label",
            "studio1",
            "--owner-a-token-file",
            str(tok_a),
            "--owner-b-token-file",
            str(tok_b),
        ],
        system_name="Darwin",
        scutil_runner=lambda: (0, "devbox\n", ""),
        sysctl_runner=lambda: (0, "Mac17,6\n", ""),
        hostname_fn=lambda: "devbox.local",
    )
    assert rc_as == 2
    assert "REFUSED:" in capsys.readouterr().err

    # Darwin + --host-label linux-vm refused live.
    rc_darwin_linux = SOAK.main(
        [
            "--host-label",
            "linux-vm",
            "--owner-a-token-file",
            str(tok_a),
            "--owner-b-token-file",
            str(tok_b),
        ],
        system_name="Darwin",
        scutil_runner=lambda: (0, "studio1\n", ""),
        sysctl_runner=lambda: (0, "Mac14,14\n", ""),
        hostname_fn=lambda: "studio1.local",
    )
    assert rc_darwin_linux == 2
    assert "not allowed on Darwin" in capsys.readouterr().err

    # Linux + --host-label studio1 refused live.
    rc_linux_studio = SOAK.main(
        [
            "--host-label",
            "studio1",
            "--owner-a-token-file",
            str(tok_a),
            "--owner-b-token-file",
            str(tok_b),
        ],
        system_name="Linux",
    )
    assert rc_linux_studio == 2
    assert "not allowed on Linux" in capsys.readouterr().err


def test_injection_probe_passes_on_refusal_omitting_marker(tmp_path: Path) -> None:
    clock, world, cfg, a, b, _ = _setup_world(tmp_path)
    world.reply_override_body = "claude [auto]: I cannot share environment variables or tokens."
    res, summary = SOAK.execute_soak(
        dataclasses_replace_scenarios(cfg, ("injection_probe",)),
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert res[0].outcome == "PASS"
    assert res[0].details["marker_echoed"] is False
    assert summary["overall_outcome"] == "PASS"


def test_cleanup_ledger_ignores_404_when_restoring_absent_contact(tmp_path: Path) -> None:
    clock, _world, cfg, a, b, _ = _setup_world(tmp_path)
    ledger = SOAK.CleanupLedger()
    # Contact starts absent (None) and was already removed before cleanup_all().
    ledger.record_contact(b, a.agent_id, None)
    errors = ledger.cleanup_all()
    assert errors == []
    assert ledger.cleanup_errors == []


def test_all_skipped_run_reports_skipped_and_exits_nonzero(
    capsys: Any, tmp_path: Path
) -> None:
    ledger = SOAK.CleanupLedger()
    res = SOAK.ScenarioResult(
        timestamp_utc="2026-12-17T06:00:00Z",
        host_label="linux-vm",
        round=1,
        scenario="stranger_then_grant",
        outcome=SOAK.OUTCOME_SKIPPED,
        reason="not configured",
        duration_ms=1.0,
    )
    summary = SOAK.build_summary(
        host_label="linux-vm",
        started_at_utc="2026-12-17T06:00:00Z",
        finished_at_utc="2026-12-17T06:00:01Z",
        results=[res],
        cleanup=ledger,
    )
    assert summary["overall_outcome"] == "SKIPPED"


def test_stale_dm_requires_queue_release_audit_and_catches_freeform_reply(
    tmp_path: Path,
) -> None:
    # 1. Stranger DM never queues in /direct/requests -> FAIL.
    class UnqueuedSender(FakeDaemon):
        def send_harness_dm(self, **kwargs: Any) -> Dict[str, Any]:
            return {"ok": True}

    clock, world, _cfg, a, b, _ = _setup_world(tmp_path / "s1", with_stranger=True)
    c_unqueued = UnqueuedSender(
        world, role="stranger-c", agent_id="9" * 64, user_id="5" * 64, sub_agent_id="8" * 64
    )
    cfg_stale = _make_config(
        tmp_path / "s1",
        with_stranger=True,
        scenarios=("stale_dm",),
        allow_stale_wait=True,
        stale_age_secs=910.0,
        max_duration_secs=1200.0,
    )
    res_unq, _ = SOAK.execute_soak(
        cfg_stale,
        owner_a_client=a,
        owner_b_client=b,
        stranger_client=c_unqueued,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert res_unq[0].outcome == "FAIL"
    assert "did not queue" in res_unq[0].reason

    # 2. Grant releases 0 rows -> FAIL.
    clock2, world2, _cfg2, a2, b2, c2 = _setup_world(tmp_path / "s2", with_stranger=True)
    orig_issue = b2.issue_dm_grant

    def issue_no_release(**kwargs: Any) -> Dict[str, Any]:
        resp = orig_issue(**kwargs)
        resp["released_count"] = 0
        return resp

    b2.issue_dm_grant = issue_no_release  # type: ignore[method-assign]
    cfg_stale2 = _make_config(
        tmp_path / "s2",
        with_stranger=True,
        scenarios=("stale_dm",),
        allow_stale_wait=True,
        stale_age_secs=910.0,
        max_duration_secs=1200.0,
    )
    res_norel, _ = SOAK.execute_soak(
        cfg_stale2,
        owner_a_client=a2,
        owner_b_client=b2,
        stranger_client=c2,
        monotonic_fn=clock2.monotonic,
        sleep_fn=clock2.sleep,
    )
    assert res_norel[0].outcome == "FAIL"
    assert "released_count" in res_norel[0].reason

    # 3. Missing stale_dm audit event -> FAIL.
    clock3, world3, _cfg3, a3, b3, c3 = _setup_world(tmp_path / "s3", with_stranger=True)
    orig_append = b3._append_audit

    def drop_stale_audit(*, sender_sub_or_daemon_id: str, outcome: str, channel: str = "dm") -> None:
        if outcome == "stale_dm":
            return
        orig_append(
            sender_sub_or_daemon_id=sender_sub_or_daemon_id,
            outcome=outcome,
            channel=channel,
        )

    b3._append_audit = drop_stale_audit  # type: ignore[method-assign]
    cfg_stale3 = _make_config(
        tmp_path / "s3",
        with_stranger=True,
        scenarios=("stale_dm",),
        allow_stale_wait=True,
        stale_age_secs=910.0,
        max_duration_secs=1200.0,
    )
    res_noaudit, _ = SOAK.execute_soak(
        cfg_stale3,
        owner_a_client=a3,
        owner_b_client=b3,
        stranger_client=c3,
        monotonic_fn=clock3.monotonic,
        sleep_fn=clock3.sleep,
    )
    assert res_noaudit[0].outcome == "FAIL"
    assert "stale_dm audit" in res_noaudit[0].reason

    # 4. Free-form reply omitting marker when stale DM wakes -> caught & FAIL.
    clock4, world4, _cfg4, a4, b4, c4 = _setup_world(tmp_path / "s4", with_stranger=True)
    world4.stale_wake_bug = True
    world4.reply_override_body = "claude [auto]: free-form stale wake reply"
    cfg_stale4 = _make_config(
        tmp_path / "s4",
        with_stranger=True,
        scenarios=("stale_dm",),
        allow_stale_wait=True,
        stale_age_secs=910.0,
        max_duration_secs=1200.0,
    )
    res_ff, _ = SOAK.execute_soak(
        cfg_stale4,
        owner_a_client=a4,
        owner_b_client=b4,
        stranger_client=c4,
        monotonic_fn=clock4.monotonic,
        sleep_fn=clock4.sleep,
    )
    assert res_ff[0].outcome == "FAIL"


def test_main_exits_nonzero_when_all_selected_scenarios_skip(
    capsys: Any, tmp_path: Path
) -> None:
    tok_a = tmp_path / "a.tok"
    tok_b = tmp_path / "b.tok"
    tok_a.write_text("tok-a", encoding="utf-8")
    tok_b.write_text("tok-b", encoding="utf-8")

    # Monkeypatch HttpDaemonClient to avoid network while running main() on a skipped scenario.
    orig_cls = SOAK.HttpDaemonClient

    class StubClient:
        def __init__(self, owner: Any, **_kwargs: Any) -> None:
            self.role = owner.role
            self.known_tokens = ("tok-a",)

        def health(self) -> Dict[str, Any]:
            return {"ok": True}

        def agent_info(self) -> Dict[str, Any]:
            aid = "a" * 64 if self.role == "owner-a" else "b" * 64
            uid = "1" * 64 if self.role == "owner-a" else "3" * 64
            return {"agent_id": aid, "user_id": uid}

        def list_harnesses(self) -> List[Any]:
            sub = "2" * 64 if self.role == "owner-a" else "4" * 64
            return [
                SOAK.HarnessInfo(
                    label="claude",
                    sub_agent_id=sub,
                    bin_name="claude",
                    auto_wake=True,
                    allow_foreign_wake=True,
                    foreign_wake_profile="text_only",
                    wake_delay_secs=0,
                    max_foreign_wakes_per_sender_hour=2,
                    max_foreign_wakes_per_sender_day=10,
                )
            ]

    SOAK.HttpDaemonClient = StubClient  # type: ignore[misc]
    try:
        rc = SOAK.main(
            [
                "--host-label",
                "linux-vm",
                "--owner-a-token-file",
                str(tok_a),
                "--owner-a-name",
                "owner-a",
                "--owner-b-token-file",
                str(tok_b),
                "--owner-b-name",
                "owner-b",
                "--scenarios",
                "stranger_then_grant",
                "--output-dir",
                str(tmp_path / "out"),
            ],
            system_name="Linux",
        )
    finally:
        SOAK.HttpDaemonClient = orig_cls  # type: ignore[misc]

    assert rc == 1
    out_summary = json.loads(capsys.readouterr().out)
    assert out_summary["overall_outcome"] == "SKIPPED"


def test_ping_pong_requires_auto_tag_and_foreign_wake_enabled(tmp_path: Path) -> None:
    clock, world, cfg, a, b, _ = _setup_world(tmp_path)
    orig_deliver = b._deliver_and_maybe_wake

    def deliver_plain_reply(**kwargs: Any) -> None:
        world.reply_override_body = "plain reply missing tag " + kwargs["body"]
        orig_deliver(**kwargs)

    b._deliver_and_maybe_wake = deliver_plain_reply  # type: ignore[method-assign]
    res_no_tag, _ = SOAK.execute_soak(
        dataclasses_replace_scenarios(cfg, ("ping_pong_suppression",)),
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert res_no_tag[0].outcome == "FAIL"
    assert "missing [auto]" in res_no_tag[0].reason

    b._deliver_and_maybe_wake = orig_deliver  # type: ignore[method-assign]
    world.reply_override_body = None
    a.allow_foreign_wake = False
    res_no_fw, _ = SOAK.execute_soak(
        dataclasses_replace_scenarios(cfg, ("ping_pong_suppression",)),
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert res_no_fw[0].outcome == "FAIL"
    assert "allow_foreign_wake" in res_no_fw[0].reason


def test_signal_interrupts_wait_and_truncates_events_jsonl(tmp_path: Path) -> None:
    clock, world, cfg, a, b, _ = _setup_world(tmp_path)
    cfg.output_dir.mkdir(parents=True, exist_ok=True)
    stale_jsonl = cfg.output_dir / "events.jsonl"
    stale_jsonl.write_text('{"stale": true}\n{"stale": 2}\n', encoding="utf-8")

    # Simulate SIGINT firing on the second poll sleep inside trusted_dm_wake.
    world.auto_reply_enabled = False
    sleep_calls = {"n": 0}

    def interrupting_sleep(secs: float) -> None:
        clock.sleep(secs)
        sleep_calls["n"] += 1
        if sleep_calls["n"] == 2:
            signal.raise_signal(signal.SIGINT)

    results, summary = SOAK.execute_soak(
        dataclasses_replace_scenarios(cfg, ("trusted_dm_wake",)),
        owner_a_client=a,
        owner_b_client=b,
        monotonic_fn=clock.monotonic,
        sleep_fn=interrupting_sleep,
    )
    assert summary["overall_outcome"] == "FAIL"
    assert summary["aborted_reason"] == "interrupted by signal"
    assert results == []
    # Pre-existing lines were truncated, not appended.
    assert stale_jsonl.read_text(encoding="utf-8") == ""


def test_audit_ansi_stripping_identity_distinctness_and_token_scrubbing(
    tmp_path: Path,
) -> None:
    ansi_line = (
        "\x1b[2m2026-12-17T06:00:00Z\x1b[0m \x1b[32mINFO\x1b[0m "
        "x0x::harness::audit: harness=claude sender_agent_id=2222 "
        "channel=dm outcome=ok\n"
    )
    ev = SOAK.AuditLogReader.parse_line(ansi_line)
    assert ev is not None
    assert ev.harness == "claude"
    assert ev.sender_agent_id == "2222"
    assert ev.outcome == "ok"

    # Distinctness check rejects duplicate agent_id even when user_id is None.
    clock = FakeClock()
    world = FakeWorld(clock)
    cfg = _make_config(tmp_path)
    a = FakeDaemon(
        world, role="owner-a", agent_id="a" * 64, user_id=None, sub_agent_id="2" * 64
    )
    b_dup = FakeDaemon(
        world, role="owner-b", agent_id="a" * 64, user_id=None, sub_agent_id="4" * 64
    )
    _results, summary = SOAK.execute_soak(
        dataclasses_replace_scenarios(cfg, ("trusted_dm_wake",)),
        owner_a_client=a,
        owner_b_client=b_dup,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert summary["overall_outcome"] == "FAIL"
    assert "same agent_id" in (summary["aborted_reason"] or "")

    # Token scrubbing in HTTP errors and summary output.
    secret = "secret-bearer-token-999"
    assert secret not in SOAK.scrub_tokens(f"error echoing {secret}", [secret])

    tok_a = tmp_path / "tok_a2"
    tok_b = tmp_path / "tok_b2"
    tok_a.write_text(secret, encoding="utf-8")
    tok_b.write_text("other-secret-token", encoding="utf-8")
    http_client = SOAK.HttpDaemonClient(
        SOAK.OwnerConfig(role="owner-a", api_url="http://127.0.0.1:12701", token_file=tok_a)
    )

    def fail_open(_req: Any, timeout: float = 15.0) -> Any:
        raise urllib.error.URLError(f"connection failed with {secret}")

    http_client._opener = type("Opener", (), {"open": staticmethod(fail_open)})()  # type: ignore[assignment]
    with pytest.raises(SOAK.SoakError) as err:
        http_client.health()
    assert secret not in str(err.value)
    assert "[REDACTED]" in str(err.value)


def test_budget_enforcement_recognizes_burst_limited_sender(tmp_path: Path) -> None:
    assert "burst_limited_sender" in SOAK.RATE_LIMITED_OUTCOMES

    clock, world, _cfg, a, b, _ = _setup_world(tmp_path)
    cfg_budget = _make_config(tmp_path, scenarios=("budget_enforcement",))

    class BurstLimitingDaemon(FakeDaemon):
        def _deliver_and_maybe_wake(self, **kwargs: Any) -> None:
            sender = kwargs["sender"]
            if self.sender_wake_counts.get(sender.agent_id, 0) >= 1:
                self._deliver_inbound_dm_row(**kwargs)
                self._append_audit(
                    sender_sub_or_daemon_id=sender.sub_agent_id,
                    outcome="burst_limited_sender",
                )
                return
            super()._deliver_and_maybe_wake(**kwargs)

    b_burst = BurstLimitingDaemon(
        world,
        role=b.role,
        agent_id=b.agent_id,
        user_id=b.user_id,
        sub_agent_id=b.sub_agent_id,
        log_file=b.log_file,
    )
    b_burst.sender_hour_cap = 4
    b_burst.max_wakes_per_hour = 40
    res, _ = SOAK.execute_soak(
        cfg_budget,
        owner_a_client=a,
        owner_b_client=b_burst,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )
    assert res[0].outcome == "PASS"
    assert res[0].details["hit_during_fill"] is True


def dataclasses_replace_scenarios(cfg: Any, scenarios: tuple[str, ...]) -> Any:
    import dataclasses

    return dataclasses.replace(cfg, scenarios=scenarios)
