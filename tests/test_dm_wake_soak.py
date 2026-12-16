#!/usr/bin/env python3
"""Unit tests for tests/dm_wake_soak.py (pytest style, zero network)."""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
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
        self.log_file = log_file

        self.contacts: Dict[str, str] = {}
        self.issued_grants: Dict[str, Dict[str, Any]] = {}
        self.received_grants: Dict[str, Dict[str, Any]] = {}
        self.dms: List[Any] = []
        self.direct_requests: List[Dict[str, Any]] = []
        self.sender_wake_counts: Dict[str, int] = {}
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
                auto_wake=True,
                allow_foreign_wake=True,
                foreign_wake_profile="text_only",
                wake_delay_secs=self.wake_delay_secs,
                max_foreign_wakes_per_sender_hour=self.sender_hour_cap,
                max_foreign_wakes_per_sender_day=10,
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
        self.contacts.pop(agent_id, None)
        return {"ok": True}

    def _append_audit(
        self, *, sender_agent_id: str, outcome: str, channel: str = "dm"
    ) -> None:
        if self.log_file is None:
            return
        line = (
            f"2026-12-16T21:10:00Z INFO x0x::harness::audit: "
            f'harness={self.harness_label} sender_agent_id={sender_agent_id} '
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

    def _has_any_grant_between(self, peer: "FakeDaemon") -> bool:
        # One-grant-covers-both-ways: peer issued grant to self OR self issued grant to peer.
        for g in peer.issued_grants.values():
            if g.get("revoked"):
                continue
            grantee = g.get("grantee", {})
            if (self.user_id and grantee.get("user") == self.user_id) or grantee.get(
                "agent"
            ) == self.agent_id:
                return True
        for g in self.issued_grants.values():
            if g.get("revoked"):
                continue
            grantee = g.get("grantee", {})
            if (peer.user_id and grantee.get("user") == peer.user_id) or grantee.get(
                "agent"
            ) == peer.agent_id:
                return True
        return False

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
                        sender_agent_id=sender.agent_id, outcome="stale_dm"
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
        return {"ok": True}

    def _deliver_and_maybe_wake(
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
            )
        )
        if not self.world.auto_reply_enabled:
            return
        if self.world.fail_next_reply:
            self.world.fail_next_reply = False
            return
        if "[auto]:" in body and not self.world.trigger_ping_pong_bounce:
            return

        if not self.world.ignore_budget_bug:
            count = self.sender_wake_counts.get(sender.agent_id, 0)
            if count >= self.sender_hour_cap:
                self._append_audit(
                    sender_agent_id=sender.agent_id,
                    outcome="rate_limited_sender_agent",
                )
                return
            self.sender_wake_counts[sender.agent_id] = count + 1

        self._append_audit(sender_agent_id=sender.agent_id, outcome="ok")
        self.world.clock.now += 0.25

        reply_body = (
            self.world.reply_override_body
            if self.world.reply_override_body is not None
            else f"{self.harness_label} [auto]: ack {body}"
        )
        self.world.next_row_id += 1
        sender.dms.append(
            SOAK.DmMessage(
                row_id=self.world.next_row_id,
                msg_id=f"msg-{self.world.next_row_id}",
                author_agent=self.agent_id,
                sender_sub_agent_id=self.sub_agent_id,
                target_sub_agent_id=sender.sub_agent_id,
                body=reply_body,
                sent_at_ms=int(self.world.clock.monotonic() * 1000),
                seen_at_ms=int(self.world.clock.monotonic() * 1000),
                same_owner=False,
                addressed_to_me=True,
            )
        )
        if self.world.trigger_ping_pong_bounce:
            sender._append_audit(sender_agent_id=self.agent_id, outcome="ok")
            self.world.next_row_id += 1
            self.dms.append(
                SOAK.DmMessage(
                    row_id=self.world.next_row_id,
                    msg_id=f"msg-{self.world.next_row_id}",
                    author_agent=sender.agent_id,
                    sender_sub_agent_id=sender.sub_agent_id,
                    target_sub_agent_id=self.sub_agent_id,
                    body=f"{sender.harness_label} [auto]: bounce",
                    sent_at_ms=int(self.world.clock.monotonic() * 1000),
                    seen_at_ms=int(self.world.clock.monotonic() * 1000),
                    same_owner=False,
                    addressed_to_me=True,
                )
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
        self.sent_dm_log.append(
            {
                "from_label": from_label,
                "target_daemon_id": target_daemon_id,
                "target_sub_agent_id": target_sub_agent_id,
                "body": body,
            }
        )
        if target.contacts.get(self.agent_id) == "trusted" or self._has_any_grant_between(
            target
        ):
            if target._is_sender_authorized(self, target_sub_agent_id):
                # If wake_delay_secs > 0 and grant gets revoked before wake, FakeWorld tests
                # can simulate deferred wake by checking revoke_grant calls. Here we wake only
                # when authorized; Scenario 4 sets a pre-revoke hook via ignore_revocation_bug or
                # uses a delayed queue if needed.
                target._deliver_and_maybe_wake(
                    sender=self,
                    target_sub_agent_id=target_sub_agent_id,
                    body=body,
                    sent_at_ms=int(self.world.clock.monotonic() * 1000),
                )
            return {"ok": True}

        # Stranger -> queued in /direct/requests
        target.direct_requests.append(
            {
                "id": f"req-{len(target.direct_requests) + 1}",
                "sender_agent_id": self.agent_id,
                "target_sub_agent_id": target_sub_agent_id,
                "body": body,
                "created_at": self.world.clock.monotonic(),
            }
        )
        if self.world.wake_on_stranger_bug:
            target._deliver_and_maybe_wake(
                sender=self,
                target_sub_agent_id=target_sub_agent_id,
                body=body,
                sent_at_ms=int(self.world.clock.monotonic() * 1000),
            )
        return {"ok": True}

    def list_harness_dms(
        self, *, peer_daemon_id: Optional[str] = None, limit: int = 50
    ) -> List[Any]:
        rows = self.dms
        if peer_daemon_id:
            rows = [r for r in rows if r.author_agent == peer_daemon_id]
        return rows[-limit:]

    def list_direct_requests(
        self, *, sender_agent_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        if sender_agent_id is None:
            return list(self.direct_requests)
        return [
            r for r in self.direct_requests if r["sender_agent_id"] == sender_agent_id
        ]


class DelayedGrantRevokeDaemon(FakeDaemon):
    """Simulates wake_delay_secs window where a grant is revoked right after send."""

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
            # Queue pending wake without waking immediately; revoke happens next.
            if self.world.ignore_revocation_bug:
                target._deliver_and_maybe_wake(
                    sender=self,
                    target_sub_agent_id=target_sub_agent_id,
                    body=body,
                    sent_at_ms=int(self.world.clock.monotonic() * 1000),
                )
            return {"ok": True}
        return super().send_harness_dm(
            from_label=from_label,
            target_daemon_id=target_daemon_id,
            target_sub_agent_id=target_sub_agent_id,
            body=body,
        )


def _make_config(tmp_path: Path, **overrides: Any) -> Any:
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
        )
        err = capsys.readouterr().err.strip()
        assert rc == 2
        assert len(err.splitlines()) == 1
        assert "MacBook" in err


def test_host_guard_refuses_live_run_on_scutil_error(capsys: Any, tmp_path: Path) -> None:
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
    )
    err = capsys.readouterr().err.strip()
    assert rc == 2
    assert len(err.splitlines()) == 1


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
    )
    assert studio_info["live_host_guard"] == "allowed"
    assert studio_info["macbook_detected"] is False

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
    assert summary["overall_outcome"] == "PASS"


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


def dataclasses_replace_scenarios(cfg: Any, scenarios: tuple[str, ...]) -> Any:
    import dataclasses

    return dataclasses.replace(cfg, scenarios=scenarios)
