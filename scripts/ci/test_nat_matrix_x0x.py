#!/usr/bin/env python3
"""Offline unit tests for scripts/ci/nat-matrix-x0x.py (runs on any OS)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

SCRIPT_PATH = Path(__file__).resolve().parent / "nat-matrix-x0x.py"
SPEC = importlib.util.spec_from_file_location("nat_matrix_x0x", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class TestNatMatrixX0x(unittest.TestCase):
    def test_render_config_preserves_phase3_defaults_when_unset(self) -> None:
        cfg = MOD.render_x0xd_config(
            data_dir=Path("/tmp/node-a"),
            identity_dir=Path("/tmp/node-a/id"),
            bind_address="[::]:5483",
            network_id="test-net",
            bootstrap_peers=["198.52.3.10:5483"],
            relay_service_enabled=None,
        )
        self.assertIn('identity_dir = "/tmp/node-a/id"', cfg)
        self.assertIn('mdns_enabled = false', cfg)
        self.assertNotIn("relay_service_enabled", cfg)
        self.assertNotIn("relay_forward_mode", cfg)
        self.assertNotIn("auto_migrate", cfg)
        self.assertNotIn("standby_relay_failover", cfg)
        self.assertNotIn("keep_alive_policy", cfg)

    def test_render_config_supports_explicit_relay_override(self) -> None:
        cfg_on = MOD.render_x0xd_config(
            data_dir=Path("/tmp/rel"),
            identity_dir=Path("/tmp/rel/id"),
            bind_address="[::]:5483",
            network_id="test-net",
            bootstrap_peers=[],
            relay_service_enabled=True,
        )
        self.assertIn("relay_service_enabled = true", cfg_on)
        cfg_off = MOD.render_x0xd_config(
            data_dir=Path("/tmp/coord"),
            identity_dir=Path("/tmp/coord/id"),
            bind_address="0.0.0.0:5483",
            network_id="test-net",
            bootstrap_peers=[],
            relay_service_enabled=False,
        )
        self.assertIn("relay_service_enabled = false", cfg_off)

    def test_parse_nft_counter(self) -> None:
        sample = 'ip saddr 198.52.4.10 counter packets 12 bytes 14400 accept comment "direct_allow_ab"\n'
        self.assertEqual(MOD.parse_nft_counter(sample, "direct_allow"), (12, 14400))

    def test_all_seven_scenarios_registered(self) -> None:
        self.assertEqual(list(MOD.SCENARIOS.keys()), ["x1", "x2", "x3", "x4", "x5", "x6", "x7"])

    def test_render_config_peer_relay_section_parses_as_valid_toml(self) -> None:
        cfg = MOD.render_x0xd_config(
            data_dir=Path("/tmp/peer-a"),
            identity_dir=Path("/tmp/peer-a/id"),
            bind_address="0.0.0.0:5483",
            network_id="test-net",
            bootstrap_peers=["198.52.3.10:5483"],
            relay_service_enabled=False,
            peer_relay={
                "enabled": True,
                "require_contact_to_relay": False,
                "fail_threshold": 3,
                "fail_window_ms": 120000,
                "candidates": ["aa" * 32],
            },
        )
        parsed = tomllib.loads(cfg)
        self.assertIs(parsed["relay_service_enabled"], False)
        self.assertEqual(
            parsed["peer_relay"],
            {
                "enabled": True,
                "require_contact_to_relay": False,
                "fail_threshold": 3,
                "fail_window_ms": 120000,
                "candidates": ["aa" * 32],
            },
        )

    def test_build_nat_router_ruleset_full_cone_and_multi_relay_dnat(self) -> None:
        fc = MOD.build_nat_router_ruleset("full_cone", "198.52.4.10", "10.10.1.2", 1)
        self.assertIn('comment "full_cone_dnat"', fc)
        self.assertIn('comment "full_cone_snat"', fc)
        self.assertIn('comment "full_cone_inbound"', fc)
        self.assertIn("dnat to 10.10.1.2:5483", fc)
        self.assertIn("snat to 198.52.4.10:5483", fc)

        dual_rel = MOD.build_nat_router_ruleset(
            "port_restricted",
            "198.52.4.10",
            "10.10.1.2",
            1,
            allow_relay_dnat=True,
            relay_ips=("198.52.3.10", "198.52.7.10"),
        )
        self.assertIn("ip saddr 198.52.3.10 ip daddr 198.52.4.10 udp dport 5483", dual_rel)
        self.assertIn("ip saddr 198.52.7.10 ip daddr 198.52.4.10 udp dport 5483", dual_rel)
        self.assertIn('ip saddr 198.52.7.10 counter accept comment "relay_forward"', dual_rel)

        sym = MOD.build_nat_router_ruleset("random_edm", "198.52.6.10", "10.10.3.2", 3)
        self.assertIn("masquerade fully-random", sym)
        self.assertNotIn("full_cone_dnat", sym)

        with self.assertRaises(ValueError):
            MOD.build_nat_router_ruleset("unknown_mode", "198.52.4.10", "10.10.1.2", 1)

    def test_plan_ci_shards_pull_request_schedule_and_workflow_dispatch(self) -> None:
        pr_expected = [
            {"name": "cone-migration-bridge-x1-x3-x4", "scenarios": "x1,x3,x4"},
            {"name": "autopromote-hard-1280-x2", "scenarios": "x2"},
        ]
        nightly_expected = pr_expected + [
            {"name": "full-cone-mixed-nat-x5", "scenarios": "x5"},
            {"name": "standby-relay-remigration-x6", "scenarios": "x6"},
            {"name": "peer-relay-0x11-x7", "scenarios": "x7"},
        ]

        self.assertEqual(MOD.plan_ci_shards("pull_request", ""), pr_expected)
        self.assertEqual(MOD.plan_ci_shards("pull_request", "nightly"), pr_expected)
        self.assertEqual(MOD.plan_ci_shards("schedule", ""), nightly_expected)
        self.assertEqual(MOD.plan_ci_shards("workflow_dispatch", ""), pr_expected)
        self.assertEqual(MOD.plan_ci_shards("workflow_dispatch", "all"), pr_expected)
        self.assertEqual(MOD.plan_ci_shards("workflow_dispatch", "ALL"), pr_expected)
        self.assertEqual(MOD.plan_ci_shards("workflow_dispatch", "nightly"), nightly_expected)
        self.assertEqual(MOD.plan_ci_shards("workflow_dispatch", " NIGHTLY "), nightly_expected)
        self.assertEqual(
            MOD.plan_ci_shards("workflow_dispatch", "x5"),
            [{"name": "custom", "scenarios": "x5"}],
        )
        self.assertEqual(
            MOD.plan_ci_shards("workflow_dispatch", "X1, x6, x7"),
            [{"name": "custom", "scenarios": "x1,x6,x7"}],
        )
        for bad in ("x0", "x8", "x1,x8", "x1,", ",x2", "foo", "x5;true"):
            with self.assertRaises(ValueError, msg=f"expected rejection for {bad!r}"):
                MOD.plan_ci_shards("workflow_dispatch", bad)

    def test_cli_plan_shards_writes_github_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gh_out = Path(tmp) / "github_output.txt"
            buf = io.StringIO()
            with mock.patch.dict(
                os.environ,
                {"GITHUB_OUTPUT": str(gh_out), "EVENT_NAME": "schedule", "INPUT_SCENARIOS": ""},
                clear=False,
            ):
                with redirect_stdout(buf):
                    rc = MOD.main(["--plan-shards"])
            self.assertEqual(rc, 0)
            line = gh_out.read_text(encoding="utf-8").strip()
            self.assertTrue(line.startswith("matrix="))
            payload = json.loads(line.removeprefix("matrix="))
            self.assertEqual(
                [s["scenarios"] for s in payload["shard"]],
                ["x1,x3,x4", "x2", "x5", "x6", "x7"],
            )

            err_buf = io.StringIO()
            with mock.patch.dict(
                os.environ,
                {"EVENT_NAME": "workflow_dispatch", "INPUT_SCENARIOS": "x9"},
                clear=False,
            ):
                with redirect_stderr(err_buf):
                    rc_bad = MOD.main(["--plan-shards"])
            self.assertEqual(rc_bad, 1)
            self.assertIn("invalid scenarios input", err_buf.getvalue())

    def test_parse_scenarios_arg(self) -> None:
        self.assertEqual(MOD.parse_scenarios_arg("all"), ["x1", "x2", "x3", "x4"])
        self.assertEqual(MOD.parse_scenarios_arg("nightly"), ["x1", "x2", "x3", "x4", "x5", "x6", "x7"])
        self.assertEqual(MOD.parse_scenarios_arg("x5, x6, x7"), ["x5", "x6", "x7"])
        with self.assertRaises(ValueError):
            MOD.parse_scenarios_arg("x1,x9")
        with self.assertRaises(ValueError):
            MOD.parse_scenarios_arg("")

    def test_ant_quic_version_resolution_and_x6_skip_gate(self) -> None:
        # Repo Cargo.lock must resolve x0x's direct ant-quic dependency rather than a transitive 0.28.0 entry.
        repo_lock = SCRIPT_PATH.parents[2] / "Cargo.lock"
        resolved = MOD.resolve_ant_quic_version(repo_lock)
        self.assertIsNotNone(resolved)
        self.assertNotEqual(resolved, "0.28.0")
        self.assertEqual(MOD.check_x6_ant_quic_version(repo_lock), resolved)

        with tempfile.TemporaryDirectory() as tmp:
            lock_old = Path(tmp) / "Cargo.old.lock"
            lock_old.write_text(
                '[[package]]\nname = "ant-quic"\nversion = "0.28.0"\n\n'
                '[[package]]\nname = "ant-quic"\nversion = "0.37.2"\n\n'
                '[[package]]\nname = "x0x"\nversion = "0.62.1"\ndependencies = [\n "ant-quic 0.37.2",\n]\n',
                encoding="utf-8",
            )
            self.assertEqual(MOD.resolve_ant_quic_version(lock_old), "0.37.2")
            with self.assertRaises(MOD.ScenarioSkipped) as ctx:
                MOD.check_x6_ant_quic_version(lock_old)
            self.assertIn("0.37.3", ctx.exception.reason)
            self.assertIn("0.37.2", ctx.exception.reason)
            self.assertEqual(ctx.exception.detail["resolved_ant_quic"], "0.37.2")

            # Calling run_x6 directly skips immediately before touching Linux netns.
            with self.assertRaises(MOD.ScenarioSkipped):
                MOD.run_x6_standby_relay_kill_and_remigration(
                    Path("/nonexistent/x0xd"), Path(tmp), cargo_lock=lock_old
                )

            lock_new = Path(tmp) / "Cargo.new.lock"
            lock_new.write_text(
                '[[package]]\nname = "ant-quic"\nversion = "0.28.0"\n\n'
                '[[package]]\nname = "ant-quic"\nversion = "0.37.3"\n\n'
                '[[package]]\nname = "x0x"\nversion = "0.63.1"\ndependencies = [\n "ant-quic 0.37.3 (git+https://github.com/saorsa-labs/ant-quic)",\n]\n',
                encoding="utf-8",
            )
            self.assertEqual(MOD.resolve_ant_quic_version(lock_new), "0.37.3")
            self.assertEqual(MOD.check_x6_ant_quic_version(lock_new), "0.37.3")

            lock_single = Path(tmp) / "Cargo.single.lock"
            lock_single.write_text(
                '[[package]]\nname = "ant-quic"\nversion = "0.38.0"\n\n'
                '[[package]]\nname = "x0x"\nversion = "0.64.0"\ndependencies = [\n "ant-quic",\n]\n',
                encoding="utf-8",
            )
            self.assertEqual(MOD.resolve_ant_quic_version(lock_single), "0.38.0")
            self.assertEqual(MOD.check_x6_ant_quic_version(lock_single), "0.38.0")

            self.assertFalse(MOD.x6_stage4_supported("0.37.2"))
            self.assertFalse(MOD.x6_stage4_supported("0.37.3"))
            self.assertTrue(MOD.x6_stage4_supported("0.37.4"))
            self.assertTrue(MOD.x6_stage4_supported("0.37.4-rc.1"))
            self.assertTrue(MOD.x6_stage4_supported("0.38.0"))
            self.assertFalse(MOD.x6_stage4_supported("not-a-semver"))

            self.assertIsNone(MOD.resolve_ant_quic_version(Path(tmp) / "missing.lock"))
            with self.assertRaises(MOD.InfraError):
                MOD.check_x6_ant_quic_version(Path(tmp) / "missing.lock")

            lock_no_ant_quic = Path(tmp) / "Cargo.empty.lock"
            lock_no_ant_quic.write_text('[[package]]\nname = "x0x"\nversion = "0.63.1"\n', encoding="utf-8")
            self.assertIsNone(MOD.resolve_ant_quic_version(lock_no_ant_quic))
            with self.assertRaises(MOD.InfraError):
                MOD.check_x6_ant_quic_version(lock_no_ant_quic)

            lock_bad_ver = Path(tmp) / "Cargo.badver.lock"
            lock_bad_ver.write_text(
                '[[package]]\nname = "ant-quic"\nversion = "not-a-semver"\n\n'
                '[[package]]\nname = "x0x"\nversion = "0.63.1"\ndependencies = ["ant-quic"]\n',
                encoding="utf-8",
            )
            self.assertEqual(MOD.resolve_ant_quic_version(lock_bad_ver), "not-a-semver")
            with self.assertRaises(MOD.InfraError):
                MOD.check_x6_ant_quic_version(lock_bad_ver)

            lock_bad_toml = Path(tmp) / "Cargo.corrupt.lock"
            lock_bad_toml.write_text("[[package\nname = broken\n", encoding="utf-8")
            with self.assertRaises(MOD.InfraError):
                MOD.check_x6_ant_quic_version(lock_bad_toml)

    def test_x6_and_x7_helpers(self) -> None:
        MOD.assert_dm_relayed({"ok": True, "path": "relayed"}, "ok-relayed")
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_dm_relayed({"ok": True, "path": "raw_quic_acked"}, "wrong-path")
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_dm_relayed({"ok": False, "path": "relayed"}, "not-ok")

        self.assertIsNone(
            MOD.migration_advanced_side(
                {"migration": {"successful": 1}},
                {"migration": {"successful": 0}},
                1,
                0,
            )
        )
        self.assertEqual(
            MOD.migration_advanced_side(
                {"migration": {"successful": 2}},
                {"migration": {"successful": 0}},
                1,
                0,
            ),
            "a",
        )
        self.assertEqual(
            MOD.migration_advanced_side(
                {"migration": {"successful": 1}},
                {"migration": {"successful": 1}},
                1,
                0,
            ),
            "b",
        )

        self.assertEqual(MOD.select_active_relay({"rel1": 4000, "rel2": 100}), ("rel1", "rel2"))
        self.assertEqual(MOD.select_active_relay({"rel1": 100, "rel2": 4000}), ("rel2", "rel1"))
        self.assertEqual(MOD.select_active_relay({"rel1": 0, "rel2": 0}), ("rel1", "rel2"))

        bob_id = "bb" * 32
        self.assertFalse(MOD.dm_capability_retained({"per_peer_digest": {"rows": []}}, bob_id))
        self.assertFalse(
            MOD.dm_capability_retained(
                {
                    "per_peer_digest": {
                        "rows": [
                            {"agent_id": bob_id, "capability_record_state": "absent_unknown_history", "base_advert": None}
                        ]
                    }
                },
                bob_id,
            )
        )
        self.assertTrue(
            MOD.dm_capability_retained(
                {
                    "per_peer_digest": {
                        "rows": [
                            {
                                "agent_id": bob_id,
                                "capability_record_state": "retained",
                                "base_advert": {"state": "fresh"},
                            }
                        ]
                    }
                },
                bob_id,
            )
        )

    def test_main_records_x6_skip_as_exit_zero_with_notice_and_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "x0xd"
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            lock_old = Path(tmp) / "Cargo.lock"
            lock_old.write_text(
                '[[package]]\nname = "ant-quic"\nversion = "0.37.2"\n\n'
                '[[package]]\nname = "x0x"\nversion = "0.62.1"\ndependencies = ["ant-quic"]\n',
                encoding="utf-8",
            )
            report_path = Path(tmp) / "report.json"
            out_buf = io.StringIO()
            fake_uname = mock.Mock(stdout="6.8.0-test\n")
            with (
                mock.patch.object(MOD.sys, "platform", "linux"),
                mock.patch.object(MOD, "run_cmd", return_value=fake_uname),
                mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}, clear=False),
                redirect_stdout(out_buf),
            ):
                rc = MOD.main(
                    [
                        "--binary",
                        str(fake_bin),
                        "--cargo-lock",
                        str(lock_old),
                        "--scenarios",
                        "x6",
                        "--artifacts-dir",
                        str(Path(tmp) / "artifacts"),
                        "--json-report",
                        str(report_path),
                    ]
                )
            self.assertEqual(rc, 0)
            stdout = out_buf.getvalue()
            self.assertIn("[X6] SKIP", stdout)
            self.assertIn("::notice title=x6 skipped::", stdout)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["passed"], 0)
            self.assertEqual(report["skipped"], 1)
            self.assertEqual(report["failed"], 0)
            self.assertEqual(report["total"], 1)
            self.assertEqual(report["results"][0]["status"], "SKIP")
            self.assertEqual(report["results"][0]["detail"]["resolved_ant_quic"], "0.37.2")

    def test_workflow_yml_delegates_to_plan_shards_and_allows_x1_x7(self) -> None:
        wf_path = SCRIPT_PATH.parents[2] / ".github" / "workflows" / "nat-matrix.yml"
        wf_text = wf_path.read_text(encoding="utf-8")
        self.assertIn("scripts/ci/nat-matrix-x0x.py --plan-shards", wf_text)
        self.assertIn("x1..x7", wf_text)
        self.assertIn("nightly", wf_text)
        self.assertIn("timeout-minutes: 30", wf_text)
        self.assertIn("--cargo-lock Cargo.lock", wf_text)

    def test_assert_dm_raw_quic_rejects_gossip_inbox_fallback(self) -> None:
        MOD.assert_dm_raw_quic({"ok": True, "path": "raw_quic_acked"}, "ok-case")
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_dm_raw_quic({"ok": True, "path": "gossip_inbox"}, "gossip-fallback")
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_dm_raw_quic({"ok": False, "path": "raw_quic_acked"}, "not-ok")

    def test_assert_peer_mtu_healthy_rejects_missing_or_blackholed_rows(self) -> None:
        good = {
            "per_peer_transport": [
                {"peer_id": "abc", "connected": True, "current_mtu": 1230, "black_holes_detected": 0}
            ]
        }
        row = MOD.assert_peer_mtu_healthy(good, "abc", max_mtu=1280, label="good")
        self.assertEqual(row["current_mtu"], 1230)
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_peer_mtu_healthy({"per_peer_transport": []}, "abc", max_mtu=1280, label="missing")
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_peer_mtu_healthy(
                {"per_peer_transport": [{"peer_id": "abc", "connected": True, "current_mtu": None, "black_holes_detected": 0}]},
                "abc",
                max_mtu=1280,
                label="none-mtu",
            )
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_peer_mtu_healthy(
                {"per_peer_transport": [{"peer_id": "abc", "connected": True, "current_mtu": 1230, "black_holes_detected": 1}]},
                "abc",
                max_mtu=1280,
                label="blackhole",
            )

    def test_assert_peer_mtu_healthy_allow_black_holes_and_min_mtu(self) -> None:
        clamped_zero = {
            "per_peer_transport": [
                {"peer_id": "abc", "connected": True, "current_mtu": 1190, "black_holes_detected": 0}
            ]
        }
        row_zero = MOD.assert_peer_mtu_healthy(
            clamped_zero, "abc", min_mtu=1190, max_mtu=1252, label="x2-zero", allow_black_holes=True
        )
        self.assertEqual(row_zero["current_mtu"], 1190)
        self.assertEqual(row_zero["black_holes_detected"], 0)

        fallback_bh = {
            "per_peer_transport": [
                {"peer_id": "abc", "connected": True, "current_mtu": 1200, "black_holes_detected": 1}
            ]
        }
        row_bh = MOD.assert_peer_mtu_healthy(
            fallback_bh, "abc", min_mtu=1190, max_mtu=1252, label="x2-bh", allow_black_holes=True
        )
        self.assertEqual(row_bh["current_mtu"], 1200)
        self.assertEqual(row_bh["black_holes_detected"], 1)

        upper_bh = {
            "per_peer_transport": [
                {"peer_id": "abc", "connected": True, "current_mtu": 1252, "black_holes_detected": 3}
            ]
        }
        row_upper = MOD.assert_peer_mtu_healthy(
            upper_bh, "abc", min_mtu=1190, max_mtu=1252, label="x2-upper", allow_black_holes=True
        )
        self.assertEqual(row_upper["current_mtu"], 1252)
        self.assertEqual(row_upper["black_holes_detected"], 3)

        for bad_row in (
            {"peer_id": "abc", "connected": True, "current_mtu": 1189, "black_holes_detected": 0},
            {"peer_id": "abc", "connected": True, "current_mtu": 1253, "black_holes_detected": 0},
            {"peer_id": "abc", "connected": True, "current_mtu": None, "black_holes_detected": 0},
            {"peer_id": "abc", "connected": False, "current_mtu": 1200, "black_holes_detected": 0},
            {"peer_id": "abc", "connected": True, "current_mtu": 1200, "black_holes_detected": None},
            {"peer_id": "abc", "connected": True, "current_mtu": 1200, "black_holes_detected": -1},
        ):
            with self.assertRaises(MOD.AssertionFailure, msg=f"expected rejection for {bad_row}"):
                MOD.assert_peer_mtu_healthy(
                    {"per_peer_transport": [bad_row]},
                    "abc",
                    min_mtu=1190,
                    max_mtu=1252,
                    label="x2-bad",
                    allow_black_holes=True,
                )

        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_peer_mtu_healthy(
                {"per_peer_transport": []},
                "abc",
                min_mtu=1190,
                max_mtu=1252,
                label="x2-missing",
                allow_black_holes=True,
            )

        strict_ok = {
            "per_peer_transport": [
                {"peer_id": "abc", "connected": True, "current_mtu": 1230, "black_holes_detected": 0}
            ]
        }
        self.assertEqual(
            MOD.assert_peer_mtu_healthy(strict_ok, "abc", min_mtu=1190, max_mtu=1252, label="strict-ok")[
                "current_mtu"
            ],
            1230,
        )
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_peer_mtu_healthy(
                fallback_bh, "abc", min_mtu=1190, max_mtu=1252, label="strict-rejects-bh"
            )

    def test_assert_generation_preserved_rejects_none_and_mismatch(self) -> None:
        MOD.assert_generation_preserved(2, 2, "same")
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_generation_preserved(None, None, "both-none")
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_generation_preserved(2, 3, "changed")

    def test_wait_until_retries_transient_infra_errors(self) -> None:
        calls = {"n": 0}

        def flaky() -> str | None:
            calls["n"] += 1
            if calls["n"] < 2:
                raise MOD.InfraError("transient curl timeout")
            return "recovered"

        self.assertEqual(MOD.wait_until(flaky, 2.0, interval_s=0.01, desc="flaky"), "recovered")
        self.assertEqual(calls["n"], 2)

    def test_peer_transport_generation_ignores_disconnected_rows(self) -> None:
        diag = {
            "per_peer_transport": [
                {"peer_id": "m1", "connected": False, "generation": 1},
                {"peer_id": "m2", "connected": True, "generation": 4},
                {"peer_id": "m3", "connected": True, "generation": None},
            ]
        }
        self.assertIsNone(MOD.peer_transport_generation(diag, "m1"))
        self.assertEqual(MOD.peer_transport_generation(diag, "m2"), 4)
        self.assertIsNone(MOD.peer_transport_generation(diag, "m3"))
        self.assertIsNone(MOD.peer_transport_generation(diag, "missing"))

    def test_migration_successful_side_and_stage3_failover_order(self) -> None:
        self.assertIsNone(
            MOD.migration_successful_side(
                {"migration": {"successful": 0}},
                {"migration": {"successful": 0}},
            )
        )
        self.assertEqual(
            MOD.migration_successful_side(
                {"migration": {"successful": 1}},
                {"migration": {"successful": 0}},
            ),
            "a",
        )
        self.assertEqual(
            MOD.migration_successful_side(
                {"migration": {"successful": 0}},
                {"migration": {"successful": 2}},
            ),
            "b",
        )
        self.assertEqual(MOD.stage3_failover_order("a"), ("a", "b"))
        self.assertEqual(MOD.stage3_failover_order("b"), ("b", "a"))

    def _make_x3_sample(
        self,
        gen_a: int | None,
        gen_b: int | None,
        rel_sessions: int,
        probed_a: int = 0,
        probed_b: int = 0,
    ) -> tuple[dict, dict, dict]:
        diag_a = {
            "per_peer_transport": (
                [{"peer_id": "mb", "connected": True, "generation": gen_a}] if gen_a is not None else []
            ),
            "migration": {"paths_probed": probed_a, "successful": 0},
        }
        diag_b = {
            "per_peer_transport": (
                [{"peer_id": "ma", "connected": True, "generation": gen_b}] if gen_b is not None else []
            ),
            "migration": {"paths_probed": probed_b, "successful": 0},
        }
        rel_diag = {"relay": {"sessions": rel_sessions}}
        return diag_a, diag_b, rel_diag

    def test_x3_stage1_settled_does_not_return_early_with_two_sessions(self) -> None:
        clock = {"t": 0.0}
        timeline = [
            self._make_x3_sample(None, None, 0),
            self._make_x3_sample(1, 1, 1, probed_a=0, probed_b=0),
            self._make_x3_sample(1, 1, 2, probed_a=0, probed_b=0),
            self._make_x3_sample(1, 1, 2, probed_a=1, probed_b=0),
        ]
        idx = {"i": 0}
        fallback_calls = {"n": 0}

        def sample() -> tuple[dict, dict, dict]:
            i = min(idx["i"], len(timeline) - 1)
            idx["i"] += 1
            return timeline[i]

        def sleep_fn(dt: float) -> None:
            clock["t"] += dt

        gens = MOD.wait_x3_stage1_settled(
            sample,
            "ma",
            "mb",
            lambda: fallback_calls.__setitem__("n", fallback_calls["n"] + 1),
            connect_timeout_s=22.0,
            settle_timeout_s=20.0,
            single_session_grace_s=4.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=sleep_fn,
        )
        self.assertEqual(gens, (1, 1))
        self.assertEqual(fallback_calls["n"], 0)
        self.assertGreaterEqual(clock["t"], 5.0)

    def test_x3_stage1_settled_resets_probe_baseline_on_tiebreaker_rollover(self) -> None:
        clock = {"t": 0.0}
        timeline = [
            self._make_x3_sample(1, 1, 1, probed_a=0, probed_b=0),
            self._make_x3_sample(1, 1, 1, probed_a=1, probed_b=0),
            self._make_x3_sample(2, 2, 2, probed_a=1, probed_b=0),
            self._make_x3_sample(2, 2, 2, probed_a=1, probed_b=0),
            self._make_x3_sample(2, 2, 2, probed_a=1, probed_b=1),
        ]
        idx = {"i": 0}
        fallback_calls = {"n": 0}

        def sample() -> tuple[dict, dict, dict]:
            i = min(idx["i"], len(timeline) - 1)
            idx["i"] += 1
            return timeline[i]

        gens = MOD.wait_x3_stage1_settled(
            sample,
            "ma",
            "mb",
            lambda: fallback_calls.__setitem__("n", fallback_calls["n"] + 1),
            connect_timeout_s=22.0,
            settle_timeout_s=20.0,
            single_session_grace_s=4.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
        )
        self.assertEqual(gens, (2, 2))
        self.assertEqual(fallback_calls["n"], 0)
        self.assertGreaterEqual(clock["t"], 5.5)

    def test_x3_stage1_settled_recovers_after_repromoted_generation_drop_with_new_probe(self) -> None:
        clock = {"t": 0.0}
        timeline = [
            self._make_x3_sample(3, 3, 2, probed_a=0, probed_b=0),
            self._make_x3_sample(3, 3, 2, probed_a=1, probed_b=0),
            self._make_x3_sample(2, 2, 2, probed_a=1, probed_b=0),
            self._make_x3_sample(2, 2, 2, probed_a=1, probed_b=0),
            self._make_x3_sample(2, 2, 2, probed_a=2, probed_b=0),
        ]
        idx = {"i": 0}
        fallback_calls = {"n": 0}

        def sample() -> tuple[dict, dict, dict]:
            i = min(idx["i"], len(timeline) - 1)
            idx["i"] += 1
            return timeline[i]

        gens = MOD.wait_x3_stage1_settled(
            sample,
            "ma",
            "mb",
            lambda: fallback_calls.__setitem__("n", fallback_calls["n"] + 1),
            connect_timeout_s=22.0,
            settle_timeout_s=20.0,
            single_session_grace_s=4.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
        )
        self.assertEqual(gens, (2, 2))
        self.assertEqual(fallback_calls["n"], 0)
        self.assertAlmostEqual(clock["t"], 5.5, places=6)

    def test_x3_stage1_settled_times_out_after_repromoted_generation_drop_without_new_probe(self) -> None:
        clock = {"t": 0.0}
        timeline = [
            self._make_x3_sample(3, 3, 2, probed_a=0, probed_b=0),
            self._make_x3_sample(3, 3, 2, probed_a=1, probed_b=0),
            self._make_x3_sample(2, 2, 2, probed_a=1, probed_b=0),
        ]
        idx = {"i": 0}
        fallback_calls = {"n": 0}

        def sample() -> tuple[dict, dict, dict]:
            i = min(idx["i"], len(timeline) - 1)
            idx["i"] += 1
            return timeline[i]

        with self.assertRaises(MOD.AssertionFailure) as ctx:
            MOD.wait_x3_stage1_settled(
                sample,
                "ma",
                "mb",
                lambda: fallback_calls.__setitem__("n", fallback_calls["n"] + 1),
                connect_timeout_s=22.0,
                settle_timeout_s=20.0,
                single_session_grace_s=4.0,
                interval_s=0.5,
                now_fn=lambda: clock["t"],
                sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
            )
        msg = str(ctx.exception)
        self.assertIn("ant-quic#437", msg)
        self.assertIn("FollowArbiter", msg)
        self.assertIn("WinnerUnavailableFallback", msg)
        self.assertIn("gen_history=[(3, 3), (2, 2)]", msg)
        self.assertEqual(fallback_calls["n"], 0)
        self.assertAlmostEqual(clock["t"], 20.0, places=6)

    def test_x3_stage1_settled_handles_one_sided_generation_drop_same_as_both_sides(self) -> None:
        for flipped_pair in ((2, 3), (3, 2)):
            with self.subTest(case="recovers", flipped_pair=flipped_pair):
                clock = {"t": 0.0}
                timeline = [
                    self._make_x3_sample(3, 3, 2, probed_a=0, probed_b=0),
                    self._make_x3_sample(3, 3, 2, probed_a=1, probed_b=0),
                    self._make_x3_sample(flipped_pair[0], flipped_pair[1], 2, probed_a=1, probed_b=0),
                    self._make_x3_sample(flipped_pair[0], flipped_pair[1], 2, probed_a=1, probed_b=0),
                    self._make_x3_sample(flipped_pair[0], flipped_pair[1], 2, probed_a=1, probed_b=1),
                ]
                idx = {"i": 0}
                fallback_calls = {"n": 0}

                def sample() -> tuple[dict, dict, dict]:
                    i = min(idx["i"], len(timeline) - 1)
                    idx["i"] += 1
                    return timeline[i]

                gens = MOD.wait_x3_stage1_settled(
                    sample,
                    "ma",
                    "mb",
                    lambda: fallback_calls.__setitem__("n", fallback_calls["n"] + 1),
                    connect_timeout_s=22.0,
                    settle_timeout_s=20.0,
                    single_session_grace_s=4.0,
                    interval_s=0.5,
                    now_fn=lambda: clock["t"],
                    sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
                )
                self.assertEqual(gens, flipped_pair)
                self.assertEqual(fallback_calls["n"], 0)
                self.assertAlmostEqual(clock["t"], 5.5, places=6)

            with self.subTest(case="times_out", flipped_pair=flipped_pair):
                clock = {"t": 0.0}
                timeline = [
                    self._make_x3_sample(3, 3, 2, probed_a=0, probed_b=0),
                    self._make_x3_sample(3, 3, 2, probed_a=1, probed_b=0),
                    self._make_x3_sample(flipped_pair[0], flipped_pair[1], 2, probed_a=1, probed_b=0),
                ]
                idx = {"i": 0}
                fallback_calls = {"n": 0}

                def sample() -> tuple[dict, dict, dict]:
                    i = min(idx["i"], len(timeline) - 1)
                    idx["i"] += 1
                    return timeline[i]

                with self.assertRaises(MOD.AssertionFailure) as ctx:
                    MOD.wait_x3_stage1_settled(
                        sample,
                        "ma",
                        "mb",
                        lambda: fallback_calls.__setitem__("n", fallback_calls["n"] + 1),
                        connect_timeout_s=22.0,
                        settle_timeout_s=20.0,
                        single_session_grace_s=4.0,
                        interval_s=0.5,
                        now_fn=lambda: clock["t"],
                        sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
                    )
                msg = str(ctx.exception)
                self.assertIn("ant-quic#437", msg)
                self.assertIn("FollowArbiter", msg)
                self.assertIn(f"gen_history=[(3, 3), {flipped_pair}]", msg)
                self.assertEqual(fallback_calls["n"], 0)
                self.assertAlmostEqual(clock["t"], 20.0, places=6)

    def test_x3_stage1_settled_timeout_includes_gen_history_and_stays_bounded(self) -> None:
        clock = {"t": 0.0}
        timeline = [
            self._make_x3_sample(1, 1, 1, probed_a=0, probed_b=0),
            self._make_x3_sample(1, 1, 1, probed_a=0, probed_b=0),
            self._make_x3_sample(2, 2, 2, probed_a=0, probed_b=0),
        ]
        idx = {"i": 0}

        def sample() -> tuple[dict, dict, dict]:
            i = min(idx["i"], len(timeline) - 1)
            idx["i"] += 1
            return timeline[i]

        with self.assertRaises(MOD.AssertionFailure) as ctx:
            MOD.wait_x3_stage1_settled(
                sample,
                "ma",
                "mb",
                lambda: None,
                connect_timeout_s=2.0,
                settle_timeout_s=3.2,
                single_session_grace_s=1.0,
                interval_s=0.5,
                now_fn=lambda: clock["t"],
                sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
            )
        self.assertIn("gen_history=[(1, 1), (2, 2)]", str(ctx.exception))
        self.assertAlmostEqual(clock["t"], 3.2, places=6)

    def test_x3_stale_handshake_hold_waits_until_last_trigger_plus_32s(self) -> None:
        self.assertEqual(MOD.X3_STALE_HANDSHAKE_HOLD_S, 32.0)
        clock = {"t": 22.0}
        waited, source = MOD.wait_x3_stale_handshakes_expired(
            10.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
        )
        self.assertAlmostEqual(clock["t"], 42.0, places=6)
        self.assertAlmostEqual(waited, 20.0, places=6)
        self.assertEqual(source, "trigger")

        waited_again, source_again = MOD.wait_x3_stale_handshakes_expired(
            10.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
        )
        self.assertEqual(waited_again, 0.0)
        self.assertEqual(source_again, "trigger")
        self.assertAlmostEqual(clock["t"], 42.0, places=6)

    def test_x3_stale_handshake_hold_extends_on_late_trigger(self) -> None:
        clock = {"t": 20.0}
        trigger = {"t": 10.0}

        def sleep_fn(dt: float) -> None:
            clock["t"] += dt
            if clock["t"] >= 25.0 and trigger["t"] < 25.0:
                trigger["t"] = 25.0

        waited, source = MOD.wait_x3_stale_handshakes_expired(
            lambda: trigger["t"],
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=sleep_fn,
        )
        self.assertAlmostEqual(clock["t"], 57.0, places=6)
        self.assertAlmostEqual(waited, 37.0, places=6)
        self.assertEqual(source, "trigger")

    def test_x3_stale_handshake_hold_uses_peer_log_wallclock_and_falls_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_a = Path(tmp) / "x3_peer_a.log"
            log_b = Path(tmp) / "x3_peer_b.log"
            log_a.write_text(
                "2026-12-10T18:55:22.466760Z  INFO ant_quic::nat_traversal_api: "
                "Establishing connection to validated candidate 198.52.5.10:5483 for peer PeerId([1])\n",
                encoding="utf-8",
            )
            log_b.write_text(
                "\x1b[2m2026-12-10T18:55:23.500000Z\x1b[0m  INFO ant_quic::nat_traversal_api: "
                "Establishing connection to validated candidate 198.52.4.10:5483 for peer PeerId([2])\n",
                encoding="utf-8",
            )
            ts_b = datetime.fromisoformat("2026-12-10T18:55:23.500000+00:00").timestamp()
            self.assertAlmostEqual(
                MOD.parse_last_direct_handshake_wallclock([log_a, log_b]),
                ts_b,
                places=6,
            )

            mono = {"t": 15.0}
            wall = {"t": ts_b + 14.0}
            appended = {"done": False}

            def sleep_fn(dt: float) -> None:
                mono["t"] += dt
                wall["t"] += dt
                if not appended["done"] and wall["t"] >= ts_b + 20.0:
                    appended["done"] = True
                    with open(log_a, "a", encoding="utf-8") as fp:
                        fp.write(
                            "2026-12-10T18:55:28.500000Z  INFO ant_quic::nat_traversal_api: "
                            "Establishing connection to validated candidate 198.52.5.10:5483 for peer PeerId([1])\n"
                        )

            stderr_log = io.StringIO()
            with contextlib.redirect_stderr(stderr_log):
                _, source_log = MOD.wait_x3_stale_handshakes_expired(
                    0.0,
                    log_paths=[log_a, log_b],
                    interval_s=0.5,
                    now_fn=lambda: mono["t"],
                    wall_now_fn=lambda: wall["t"],
                    sleep_fn=sleep_fn,
                )
            ts_late = datetime.fromisoformat("2026-12-10T18:55:28.500000+00:00").timestamp()
            self.assertAlmostEqual(wall["t"], ts_late + 32.0, places=6)
            self.assertEqual(source_log, "log")
            self.assertEqual(stderr_log.getvalue(), "")

            bad_log = Path(tmp) / "unparseable.log"
            bad_log.write_text("not-a-timestamp Establishing connection to validated candidate\n", encoding="utf-8")
            self.assertIsNone(MOD.parse_last_direct_handshake_wallclock([bad_log, Path(tmp) / "missing.log"]))
            fb_clock = {"t": 15.0}
            stderr_fb = io.StringIO()
            with contextlib.redirect_stderr(stderr_fb):
                _, source_fb = MOD.wait_x3_stale_handshakes_expired(
                    10.0,
                    log_paths=[bad_log, Path(tmp) / "missing.log"],
                    interval_s=0.5,
                    now_fn=lambda: fb_clock["t"],
                    wall_now_fn=lambda: ts_b + 100.0,
                    sleep_fn=lambda dt: fb_clock.__setitem__("t", fb_clock["t"] + dt),
                )
            self.assertAlmostEqual(fb_clock["t"], 42.0, places=6)
            self.assertEqual(source_fb, "trigger")
            warn_lines = [line for line in stderr_fb.getvalue().splitlines() if line]
            self.assertEqual(len(warn_lines), 1)
            self.assertIn("WARN:", warn_lines[0])
            self.assertIn("no_log_timestamp", warn_lines[0])

    def test_x3_stale_handshake_hold_raises_on_max_wait_cap(self) -> None:
        self.assertEqual(MOD.X3_STALE_HANDSHAKE_MAX_WAIT_S, 60.0)
        with tempfile.TemporaryDirectory() as tmp:
            log_a = Path(tmp) / "x3_peer_a.log"
            base_wall = datetime.fromisoformat("2026-12-10T19:00:00.000000+00:00").timestamp()
            mono = {"t": 100.0}
            wall = {"t": base_wall}
            last_written = {"ts": base_wall}

            def append_handshake(ts: float) -> None:
                stamp = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                with open(log_a, "a", encoding="utf-8") as fp:
                    fp.write(
                        f"{stamp}  INFO ant_quic::nat_traversal_api: "
                        "Establishing connection to validated candidate 198.52.5.10:5483 for peer PeerId([1])\n"
                    )
                last_written["ts"] = ts

            append_handshake(base_wall)

            def sleep_fn(dt: float) -> None:
                mono["t"] += dt
                wall["t"] += dt
                if wall["t"] - last_written["ts"] >= 10.0:
                    append_handshake(wall["t"])

            with self.assertRaises(MOD.AssertionFailure) as ctx:
                MOD.wait_x3_stale_handshakes_expired(
                    95.0,
                    log_paths=[log_a],
                    max_wait_s=60.0,
                    interval_s=0.5,
                    now_fn=lambda: mono["t"],
                    wall_now_fn=lambda: wall["t"],
                    sleep_fn=sleep_fn,
                )
            self.assertAlmostEqual(mono["t"], 160.0, places=6)
            expected_ts = datetime.fromtimestamp(last_written["ts"], tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ"
            )
            self.assertIn(expected_ts, str(ctx.exception))
            self.assertIn("last_trigger_mono=95.0", str(ctx.exception))
            self.assertIn("source=log", str(ctx.exception))

        trig_clock = {"t": 50.0}
        with self.assertRaises(MOD.AssertionFailure) as ctx_trig:
            MOD.wait_x3_stale_handshakes_expired(
                lambda: trig_clock["t"],
                max_wait_s=10.2,
                interval_s=0.5,
                now_fn=lambda: trig_clock["t"],
                sleep_fn=lambda dt: trig_clock.__setitem__("t", trig_clock["t"] + dt),
            )
        self.assertAlmostEqual(trig_clock["t"], 60.2, places=6)
        self.assertIn("last_log_ts=none", str(ctx_trig.exception))
        self.assertIn("last_trigger_mono=60.2", str(ctx_trig.exception))
        self.assertIn("source=trigger", str(ctx_trig.exception))

    def test_x3_stale_handshake_hold_ignores_future_skewed_log_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skewed_log = Path(tmp) / "skewed.log"
            wall_base = datetime.fromisoformat("2026-12-10T19:00:00.000000+00:00").timestamp()
            future_stamp = datetime.fromtimestamp(wall_base + 120.0, tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ"
            )
            skewed_log.write_text(
                f"{future_stamp}  INFO ant_quic::nat_traversal_api: "
                "Establishing connection to validated candidate 198.52.5.10:5483 for peer PeerId([1])\n",
                encoding="utf-8",
            )
            mono = {"t": 20.0}
            wall = {"t": wall_base}

            def advance(dt: float) -> None:
                mono["t"] += dt
                wall["t"] += dt

            stderr_skew = io.StringIO()
            with contextlib.redirect_stderr(stderr_skew):
                waited, source = MOD.wait_x3_stale_handshakes_expired(
                    10.0,
                    log_paths=[skewed_log],
                    interval_s=0.5,
                    now_fn=lambda: mono["t"],
                    wall_now_fn=lambda: wall["t"],
                    sleep_fn=advance,
                )
            self.assertAlmostEqual(mono["t"], 42.0, places=6)
            self.assertAlmostEqual(waited, 22.0, places=6)
            self.assertEqual(source, "trigger")
            warn_lines = [line for line in stderr_skew.getvalue().splitlines() if line]
            self.assertEqual(len(warn_lines), 1)
            self.assertIn("WARN:", warn_lines[0])
            self.assertIn("future_clock_skew", warn_lines[0])

            slight_future_log = Path(tmp) / "within_skew.log"
            slight_ts = wall_base + 3.0
            slight_stamp = datetime.fromtimestamp(slight_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            slight_future_log.write_text(
                f"{slight_stamp}  INFO ant_quic::nat_traversal_api: "
                "Establishing connection to validated candidate 198.52.5.10:5483 for peer PeerId([1])\n",
                encoding="utf-8",
            )
            mono2 = {"t": 50.0}
            wall2 = {"t": wall_base}

            def advance2(dt: float) -> None:
                mono2["t"] += dt
                wall2["t"] += dt

            stderr_ok = io.StringIO()
            with contextlib.redirect_stderr(stderr_ok):
                _, source2 = MOD.wait_x3_stale_handshakes_expired(
                    0.0,
                    log_paths=[slight_future_log],
                    interval_s=0.5,
                    now_fn=lambda: mono2["t"],
                    wall_now_fn=lambda: wall2["t"],
                    sleep_fn=advance2,
                )
            self.assertAlmostEqual(wall2["t"], slight_ts + 32.0, places=6)
            self.assertEqual(source2, "log")
            self.assertEqual(stderr_ok.getvalue(), "")

    def test_x3_standby_arm_wait_helper(self) -> None:
        self.assertEqual(MOD.X3_STANDBY_ARM_WAIT_S, 4.0)
        clock = {"t": 100.6}
        sleeps: list[float] = []

        def sleep_fn(dt: float) -> None:
            sleeps.append(dt)
            clock["t"] += dt

        waited = MOD.wait_x3_standby_armed(
            100.0,
            now_fn=lambda: clock["t"],
            sleep_fn=sleep_fn,
        )
        self.assertAlmostEqual(waited, 3.4, places=6)
        self.assertAlmostEqual(clock["t"], 104.0, places=6)
        self.assertEqual(len(sleeps), 1)
        self.assertAlmostEqual(sleeps[0], 3.4, places=6)

        sleeps.clear()
        waited_at_boundary = MOD.wait_x3_standby_armed(
            100.0,
            now_fn=lambda: clock["t"],
            sleep_fn=sleep_fn,
        )
        self.assertEqual(waited_at_boundary, 0.0)
        self.assertEqual(sleeps, [])

        clock["t"] = 106.5
        waited_past = MOD.wait_x3_standby_armed(
            100.0,
            now_fn=lambda: clock["t"],
            sleep_fn=sleep_fn,
        )
        self.assertEqual(waited_past, 0.0)
        self.assertEqual(sleeps, [])

    def test_x3_stage1_settled_waits_single_session_grace_when_one_side_dials(self) -> None:
        clock = {"t": 0.0}
        fallback_calls = {"n": 0}

        def sample() -> tuple[dict, dict, dict]:
            return self._make_x3_sample(1, 1, 1, probed_a=1, probed_b=0)

        gens = MOD.wait_x3_stage1_settled(
            sample,
            "ma",
            "mb",
            lambda: fallback_calls.__setitem__("n", fallback_calls["n"] + 1),
            connect_timeout_s=22.0,
            settle_timeout_s=20.0,
            single_session_grace_s=4.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
        )
        self.assertEqual(gens, (1, 1))
        self.assertEqual(fallback_calls["n"], 0)
        self.assertGreaterEqual(clock["t"], 4.0)

    def test_x3_stage1_settled_falls_back_after_autoconnect_timeout(self) -> None:
        clock = {"t": 0.0}
        state = {"connected": False, "polls_after_connect": 0}
        fallback_calls = {"n": 0}

        def fallback() -> None:
            fallback_calls["n"] += 1
            state["connected"] = True

        def sample() -> tuple[dict, dict, dict]:
            if not state["connected"]:
                return self._make_x3_sample(None, None, 0)
            state["polls_after_connect"] += 1
            probed = 1 if state["polls_after_connect"] >= 2 else 0
            return self._make_x3_sample(1, 1, 1, probed_a=probed, probed_b=0)

        gens = MOD.wait_x3_stage1_settled(
            sample,
            "ma",
            "mb",
            fallback,
            connect_timeout_s=2.0,
            fallback_wait_s=5.0,
            settle_timeout_s=10.0,
            single_session_grace_s=1.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
        )
        self.assertEqual(gens, (1, 1))
        self.assertEqual(fallback_calls["n"], 1)

    def test_x3_stage1_settled_fails_when_no_migration_probe_starts(self) -> None:
        clock = {"t": 0.0}

        with self.assertRaises(MOD.AssertionFailure):
            MOD.wait_x3_stage1_settled(
                lambda: self._make_x3_sample(1, 1, 2, probed_a=0, probed_b=0),
                "ma",
                "mb",
                lambda: None,
                connect_timeout_s=2.0,
                settle_timeout_s=3.0,
                single_session_grace_s=1.0,
                interval_s=0.5,
                now_fn=lambda: clock["t"],
                sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
            )

    def test_wait_external_addr_and_gossip_discover_require_wan_addr(self) -> None:
        class FakeNode:
            def __init__(self, name: str, agent_id: str) -> None:
                self.name = name
                self.agent_id = agent_id
                self.announces = 0
                self.diag_calls = 0
                self.disc_calls = 0

            def announce(self) -> None:
                self.announces += 1

            def diag(self) -> dict:
                self.diag_calls += 1
                if self.diag_calls < 2:
                    return {"external_addrs": []}
                return {"external_addrs": ["198.52.4.10:5483"]}

            def api_get(self, path: str) -> dict:
                self.disc_calls += 1
                if path != "/agents/discovered":
                    raise AssertionError(path)
                if self.disc_calls == 1:
                    return {"agents": [{"agent_id": "target-id", "addresses": []}]}
                return {"agents": [{"agent_id": "target-id", "addresses": ["198.52.5.10:5483"]}]}

        src = FakeNode("peer_a", "src-id")
        target = FakeNode("peer_b", "target-id")
        self.assertEqual(MOD._wait_external_addr(src, "198.52.4.10", timeout_s=2.0), "198.52.4.10:5483")
        self.assertEqual(src.diag_calls, 2)
        MOD._wait_gossip_discover(src, target, timeout_s=5.0, required_addr_prefix="198.52.5.10:")
        self.assertEqual(src.disc_calls, 2)

    def test_x7_send_dm_budget_and_fail_window_cover_raw_dial_budget(self) -> None:
        self.assertGreaterEqual(MOD.x7_send_dm_budget(3500), 65.0)
        self.assertGreater(MOD.x7_send_dm_budget(3500), MOD.X0XD_RAW_DIAL_BUDGET_S + 3.5)
        self.assertGreater(MOD.x7_send_dm_budget(15000), MOD.X0XD_RAW_DIAL_BUDGET_S + 15.0)
        self.assertGreaterEqual(MOD.X7_PEER_RELAY_FAIL_WINDOW_MS, 300_000)

    def test_api_post_raw_handles_bounded_timeouts_without_leaking_token(self) -> None:
        handle = object.__new__(MOD.X0xdHandle)
        handle.name = "peer_a"
        handle.ns = "x0m_test_pa"
        handle.token = "super-secret-bearer-token"

        timeout_proc = mock.Mock(returncode=28, stdout="000", stderr="curl: (28) Operation timed out")
        with mock.patch.object(MOD, "netns_exec", return_value=timeout_proc):
            status, body = handle.api_post_raw("/direct/send", {"agent_id": "aa" * 32}, timeout=65.0)
        self.assertEqual(status, 0)
        self.assertFalse(body["ok"])
        self.assertTrue(body["timeout"])
        self.assertEqual(body["curl_rc"], 28)
        self.assertNotIn("super-secret-bearer-token", json.dumps(body))

        with mock.patch.object(
            MOD, "netns_exec", side_effect=MOD.subprocess.TimeoutExpired(cmd=["curl"], timeout=70.0)
        ):
            status2, body2 = handle.api_post_raw("/direct/send", {"agent_id": "aa" * 32}, timeout=65.0)
        self.assertEqual(status2, 0)
        self.assertFalse(body2["ok"])
        self.assertTrue(body2["timeout"])
        self.assertNotIn("super-secret-bearer-token", json.dumps(body2))

        err_proc = mock.Mock(returncode=7, stdout="", stderr="curl: (7) Failed to connect")
        with mock.patch.object(MOD, "netns_exec", return_value=err_proc):
            with self.assertRaises(MOD.InfraError) as exc:
                handle.api_post_raw("/direct/send", {"agent_id": "aa" * 32}, timeout=10.0)
        self.assertIn("curl rc=7", str(exc.exception))
        self.assertNotIn("super-secret-bearer-token", str(exc.exception))

        ok_proc = mock.Mock(returncode=0, stdout='{"ok":true,"path":"relayed"}\n200', stderr="")
        with mock.patch.object(MOD, "netns_exec", return_value=ok_proc):
            status3, body3 = handle.api_post_raw("/direct/send", {"agent_id": "aa" * 32}, timeout=65.0)
        self.assertEqual(status3, 200)
        self.assertEqual(body3, {"ok": True, "path": "relayed"})

    def test_wait_dm_capability_retained_triggers_targeted_refresh(self) -> None:
        bob_id = "bb" * 32
        clock = {"t": 0.0}

        class FakeSender:
            name = "peer_a"

            def __init__(self) -> None:
                self.refreshes: list[str] = []
                self.retained = False

            def dm_diag(self, agent: str | None = None) -> dict:
                if self.retained:
                    return {
                        "per_peer_digest": {
                            "rows": [
                                {
                                    "agent_id": agent,
                                    "capability_record_state": "retained",
                                    "base_advert": {"state": "fresh"},
                                }
                            ]
                        }
                    }
                return {"per_peer_digest": {"rows": []}}

            def trigger_capability_refresh(self, to_agent: str, *, timeout: float = 20.0) -> tuple[int, dict]:
                self.refreshes.append(to_agent)
                self.retained = True
                return 409, {"ok": False, "error": "ack_semantics_unavailable"}

        class FakeTarget:
            name = "peer_b"
            agent_id = bob_id

        sender = FakeSender()
        MOD._wait_dm_capability_retained(
            sender,
            FakeTarget(),
            timeout_s=10.0,
            interval_s=0.5,
            sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
            now_fn=lambda: clock["t"],
        )
        self.assertEqual(sender.refreshes, [bob_id])

        # Verify trigger_capability_refresh sends durable=True, prefer_raw=False.
        real_handle = object.__new__(MOD.X0xdHandle)
        captured: dict = {}

        def fake_post_raw(path: str, body: dict, timeout: float = 25.0) -> tuple[int, dict]:
            captured["path"] = path
            captured["body"] = body
            captured["timeout"] = timeout
            return 200, {"ok": True}

        real_handle.api_post_raw = fake_post_raw  # type: ignore[method-assign]
        real_handle.trigger_capability_refresh(bob_id, timeout=18.0)
        self.assertEqual(captured["path"], "/direct/send")
        self.assertIs(captured["body"]["require_durable_app_ack"], True)
        self.assertIs(captured["body"]["prefer_raw_quic_if_connected"], False)
        self.assertEqual(captured["body"]["agent_id"], bob_id)
        self.assertEqual(captured["timeout"], 18.0)

    def test_x6_stage5_timeout_constants_aligned(self) -> None:
        self.assertAlmostEqual(
            MOD.X6_STAGE5_DM_TIMEOUT_S,
            (MOD.X6_STAGE5_DM_RAW_ACK_MS / 1000.0) + 15.0,
            places=6,
        )
        self.assertGreaterEqual(MOD.X6_STAGE5_CONNECT_TIMEOUT_S, 30.0)
        self.assertGreaterEqual(
            MOD.X6_STAGE5_RECOVERY_TIMEOUT_S,
            MOD.X6_STAGE5_DM_TIMEOUT_S + MOD.X6_STAGE5_CONNECT_TIMEOUT_S + 25.0,
        )

    def _run_mocked_x6(
        self,
        *,
        ant_quic_version: str = "0.37.3",
        active_relay: str = "rel1",
        drift_gen_during_hold: bool = False,
        fail_stage3_zero_relay: bool = False,
        fail_stage5_zero_survivor: bool = False,
        github_actions: bool = False,
        events_out: list[str] | None = None,
    ) -> tuple[dict, list[str], dict, str]:
        events: list[str] = events_out if events_out is not None else []
        survivor_relay = "rel2" if active_relay == "rel1" else "rel1"
        observed: dict = {
            "hold_log_paths": None,
            "standby_waits": 0,
            "stage4_polls": 0,
            "stage5_wait_timeout": None,
            "stage5_dm_calls": [],
            "stage5_connect_calls": [],
        }
        state = {
            "blocked": True,
            "stage": 1,
            "gen_a": 3,
            "mig_a": 0,
            "mig_b": 0,
            "direct_ab_pkts": 0,
            "direct_ba_pkts": 0,
            "direct_ab_bytes": 0,
            "direct_ba_bytes": 0,
            "block_pkts": 0,
            "rel1_bytes": 0,
            "rel2_bytes": 0,
            "rel1_alive": True,
            "rel2_alive": True,
            "stage5_recover_attempt": 0,
        }

        class FakeProc:
            def __init__(self, name: str) -> None:
                self._name = name

            def poll(self) -> int | None:
                if self._name in ("rel1", "rel2") and not state[f"{self._name}_alive"]:
                    return -9
                return None

        class FakeDaemon:
            def __init__(self, name: str, tmp_dir: Path) -> None:
                self.name = name
                self.agent_id = f"{name}-agent"
                self.machine_id = f"{name}-machine"
                self.log_path = tmp_dir / f"x6_{name}.log"
                self.log_path.write_text("", encoding="utf-8")
                self.proc = FakeProc(name)

            def wait_ready(self) -> None:
                return

            def kill(self) -> None:
                events.append(f"kill:{self.name}")
                if self.name in ("rel1", "rel2"):
                    state[f"{self.name}_alive"] = False

            def diag(self) -> dict:
                if self.name == "rel1":
                    return {
                        "relay": {"sessions": 2, "bytes_forwarded": state["rel1_bytes"]},
                        "per_peer_transport": [
                            {"peer_id": "peer_a-machine", "connected": True, "generation": 1},
                            {"peer_id": "peer_b-machine", "connected": True, "generation": 2},
                        ],
                    }
                if self.name == "rel2":
                    return {
                        "relay": {"sessions": 1, "bytes_forwarded": state["rel2_bytes"]},
                        "per_peer_transport": [
                            {"peer_id": "peer_a-machine", "connected": True, "generation": 1},
                            {"peer_id": "peer_b-machine", "connected": True, "generation": 2},
                        ],
                    }
                if self.name == "peer_a":
                    return {
                        "per_peer_transport": [
                            {
                                "peer_id": "peer_b-machine",
                                "connected": True,
                                "generation": state["gen_a"],
                                "current_mtu": 1230,
                                "black_holes_detected": 0,
                            }
                        ],
                        "migration": {"successful": state["mig_a"], "paths_probed": 1},
                        "connections": 3,
                    }
                return {
                    "per_peer_transport": [
                        {
                            "peer_id": "peer_a-machine",
                            "connected": True,
                            "generation": 3,
                            "current_mtu": 1230,
                            "black_holes_detected": 0,
                        }
                    ],
                    "migration": {"successful": state["mig_b"], "paths_probed": 1},
                    "connections": 3,
                }

            def api_post(self, path: str, body: dict, timeout: float = 15.0) -> dict:
                return {"ok": True, "outcome": "Relayed"}

            def api_post_raw(self, path: str, body: dict, timeout: float = 25.0) -> tuple[int, dict]:
                observed["stage5_connect_calls"].append((self.name, path, body, timeout))
                return 200, {"ok": True, "outcome": "Relayed"}

            def send_dm(self, to_agent: str, msg: str, *, raw_ack_ms: int = 5000) -> dict:
                if state["blocked"]:
                    state["block_pkts"] += 2
                    if fail_stage3_zero_relay and msg.startswith("x6-s3-"):
                        return {"ok": True, "path": "raw_quic_acked"}
                    if state[f"{active_relay}_alive"]:
                        state[f"{active_relay}_bytes"] += 1200
                    elif not fail_stage5_zero_survivor:
                        state[f"{survivor_relay}_bytes"] += 1200
                else:
                    state["direct_ab_pkts"] += 2
                    state["direct_ba_pkts"] += 2
                    state["direct_ab_bytes"] += 2000
                    state["direct_ba_bytes"] += 2000
                return {"ok": True, "path": "raw_quic_acked"}

            def send_dm_raw(
                self, to_agent: str, msg: str, *, raw_ack_ms: int = 4000, timeout: float = 65.0
            ) -> tuple[int, dict]:
                observed["stage5_dm_calls"].append((self.name, raw_ack_ms, timeout))
                state["stage5_recover_attempt"] += 1
                if state["stage5_recover_attempt"] == 1:
                    return 502, {"ok": False, "error": "relay_dead"}
                if not fail_stage5_zero_survivor:
                    state[f"{survivor_relay}_bytes"] += 1000
                return 200, {"ok": True, "path": "raw_quic_acked"}

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            lock_path = tmp_dir / "Cargo.lock"
            lock_path.write_text(
                f'[[package]]\nname = "ant-quic"\nversion = "{ant_quic_version}"\n\n'
                '[[package]]\nname = "x0x"\nversion = "0.63.1"\ndependencies = ["ant-quic"]\n',
                encoding="utf-8",
            )

            class FakeLab:
                def __init__(self, *_args: object, **_kwargs: object) -> None:
                    self._daemons: dict[str, FakeDaemon] = {}

                def __enter__(self) -> FakeLab:
                    return self

                def __exit__(self, *_args: object) -> None:
                    return None

                def build_wan(self, **_kwargs: object) -> dict[str, str]:
                    return {"wan": "wan", "rel": "rel", "rel2": "rel2"}

                def add_nat_peer(self, _wan: str, slot: str, *_args: object, **_kwargs: object) -> tuple[str, str, str, str]:
                    ip = "198.52.4.10" if slot == "a" else "198.52.5.10"
                    return (f"r{slot}", f"p{slot}", ip, f"10.10.{1 if slot == 'a' else 2}.2")

                def apply_nft(self, _ns: str, ruleset: str) -> None:
                    blocked = 'comment "direct_block_ab"' in ruleset
                    state["blocked"] = blocked
                    events.append(f"block:{blocked}")
                    if not blocked:
                        if state["stage"] == 1:
                            state["stage"] = 2
                            state["mig_a"] = 1
                            state["direct_ab_pkts"] += 2
                            state["direct_ba_pkts"] += 2
                        elif state["stage"] == 3:
                            state["stage"] = 4
                            state["direct_ab_pkts"] += 2
                            state["direct_ba_pkts"] += 2
                    elif state["stage"] == 2:
                        state["stage"] = 3
                    elif state["stage"] == 4:
                        state["stage"] = 5

                def dump_nft(self, _ns: str) -> str:
                    if state["blocked"]:
                        return (
                            f'ip saddr 198.52.4.10 ip daddr 198.52.5.10 counter packets {state["block_pkts"]} '
                            f'bytes {state["block_pkts"] * 500} drop comment "direct_block_ab"\n'
                        )
                    return (
                        f'ip saddr 198.52.4.10 ip daddr 198.52.5.10 counter packets {state["direct_ab_pkts"]} '
                        f'bytes {state["direct_ab_bytes"]} accept comment "direct_allow_ab"\n'
                        f'ip saddr 198.52.5.10 ip daddr 198.52.4.10 counter packets {state["direct_ba_pkts"]} '
                        f'bytes {state["direct_ba_bytes"]} accept comment "direct_allow_ba"\n'
                    )

                def start_daemon(self, name: str, *_args: object, **_kwargs: object) -> FakeDaemon:
                    d = FakeDaemon(name, tmp_dir)
                    self._daemons[name] = d
                    return d

            def fake_stale_hold(last_trigger: object, *, log_paths: list[Path] | None = None, **_kw: object) -> tuple[float, str]:
                events.append("stale_hold")
                observed["hold_log_paths"] = log_paths
                if drift_gen_during_hold:
                    state["gen_a"] = 4
                return 32.0, "log"

            def fake_standby_arm(_migrated_at: float, **_kw: object) -> float:
                observed["standby_waits"] += 1
                events.append(f"standby_arm:{observed['standby_waits']}")
                if observed["standby_waits"] == 1:
                    # Simulate peer_b finishing Stage 2 migration count during the arm wait.
                    state["mig_b"] = 1
                return 3.5

            real_wait_until = MOD.wait_until

            def spy_wait_until(predicate: object, timeout_s: float, *, interval_s: float = 0.5, desc: str = "condition") -> object:
                if "Stage 4 back-and-forth" in desc:
                    def stage4_pred() -> object:
                        observed["stage4_polls"] += 1
                        if observed["stage4_polls"] == 2:
                            state["mig_a"] = 2
                        return predicate()  # type: ignore[operator]
                    return real_wait_until(stage4_pred, timeout_s, interval_s=0.0, desc=desc)
                if "Stage 5 recovery via surviving relay" in desc:
                    observed["stage5_wait_timeout"] = timeout_s
                return real_wait_until(predicate, timeout_s, interval_s=0.0, desc=desc)

            env_patch = {"GITHUB_ACTIONS": "true"} if github_actions else {"GITHUB_ACTIONS": ""}
            out_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, env_patch, clear=False),
                mock.patch.object(MOD, "X0xNetnsLab", FakeLab),
                mock.patch.object(MOD, "_wait_external_addr", return_value="198.52.4.10:5483"),
                mock.patch.object(MOD, "_wait_gossip_discover", return_value=None),
                mock.patch.object(MOD, "wait_x3_stage1_settled", return_value=(3, 3)),
                mock.patch.object(MOD, "wait_x3_stale_handshakes_expired", side_effect=fake_stale_hold),
                mock.patch.object(MOD, "wait_x3_standby_armed", side_effect=fake_standby_arm),
                mock.patch.object(MOD, "wait_until", side_effect=spy_wait_until),
                redirect_stdout(out_buf),
            ):
                result = MOD.run_x6_standby_relay_kill_and_remigration(
                    tmp_dir / "x0xd", tmp_dir / "art", cargo_lock=lock_path
                )
            return result, events, observed, out_buf.getvalue()

    def test_x6_on_0373_skips_only_stage4_and_runs_stage5_after_stage3(self) -> None:
        result, events, observed, stdout = self._run_mocked_x6(
            ant_quic_version="0.37.3", active_relay="rel2", github_actions=True
        )
        self.assertEqual(
            events,
            [
                "block:True",
                "stale_hold",
                "block:False",
                "standby_arm:1",
                "block:True",
                "kill:rel2",
            ],
        )
        self.assertEqual(len(observed["hold_log_paths"]), 2)
        self.assertEqual(observed["standby_waits"], 1)
        self.assertEqual(observed["stage4_polls"], 0)
        self.assertEqual(observed["stage5_wait_timeout"], MOD.X6_STAGE5_RECOVERY_TIMEOUT_S)
        self.assertTrue(observed["stage5_dm_calls"])
        self.assertEqual(
            observed["stage5_dm_calls"][0][1:],
            (MOD.X6_STAGE5_DM_RAW_ACK_MS, MOD.X6_STAGE5_DM_TIMEOUT_S),
        )
        self.assertEqual(len(observed["stage5_connect_calls"]), 1)
        self.assertEqual(observed["stage5_connect_calls"][0][3], MOD.X6_STAGE5_CONNECT_TIMEOUT_S)
        self.assertEqual(result["ant_quic_version"], "0.37.3")
        self.assertEqual(result["stage4"], MOD.X6_STAGE4_SKIP_REASON)
        self.assertTrue(result["stage4"].startswith("SKIP: ant-quic < 0.37.4"))
        self.assertIsNone(result["gen_a_s4"])
        self.assertIsNone(result["remigration_generation_preserved"])
        self.assertIsNone(result["remigrated_side"])
        self.assertIsNone(result["stage4_direct_bytes_delta"])
        self.assertIsNone(result["stage4_relay_bytes_delta"])
        self.assertIsNone(result["stage5_standby_arm_wait_s"])
        self.assertEqual(result["stage1_stale_handshake_hold_s"], 32.0)
        self.assertEqual(result["stage1_hold_source"], "log")
        self.assertEqual(result["stage3_standby_arm_wait_s"], 3.5)
        self.assertEqual(result["stage3_per_relay_bytes_delta"], {"rel1": 0, "rel2": 7200})
        self.assertEqual(result["prekill_relay_bytes_delta"], {"rel1": 0, "rel2": 7200})
        self.assertEqual(result["killed_relay"], "rel2")
        self.assertEqual(result["survivor_relay"], "rel1")
        self.assertGreater(result["survivor_relay_bytes_delta"], 0)
        self.assertIn(f"::notice title=x6 stage4 skipped::{MOD.X6_STAGE4_SKIP_REASON}", stdout)

    def test_x6_on_0374_runs_full_stages_1_to_5_including_stage4_remigration(self) -> None:
        result, events, observed, stdout = self._run_mocked_x6(
            ant_quic_version="0.37.4", active_relay="rel1", github_actions=True
        )
        self.assertEqual(
            events,
            [
                "block:True",
                "stale_hold",
                "block:False",
                "standby_arm:1",
                "block:True",
                "block:False",
                "standby_arm:2",
                "block:True",
                "kill:rel1",
            ],
        )
        self.assertEqual(len(observed["hold_log_paths"]), 2)
        self.assertEqual(observed["standby_waits"], 2)
        self.assertEqual(observed["stage4_polls"], 2)
        self.assertEqual(observed["stage5_wait_timeout"], MOD.X6_STAGE5_RECOVERY_TIMEOUT_S)
        self.assertEqual(result["ant_quic_version"], "0.37.4")
        self.assertEqual(result["stage4"], "PASS")
        self.assertEqual(result["gen_a_s4"], 3)
        self.assertTrue(result["remigration_generation_preserved"])
        self.assertEqual(result["remigrated_side"], "a")
        self.assertGreater(result["stage4_direct_bytes_delta"], 0)
        self.assertEqual(result["stage5_standby_arm_wait_s"], 3.5)
        self.assertEqual(result["killed_relay"], "rel1")
        self.assertEqual(result["survivor_relay"], "rel2")
        self.assertNotIn("::notice title=x6 stage4 skipped::", stdout)

    def test_x6_on_0373_still_fails_on_stage3_or_stage5_failure(self) -> None:
        with self.assertRaises(MOD.AssertionFailure) as ctx_s3:
            self._run_mocked_x6(ant_quic_version="0.37.3", fail_stage3_zero_relay=True)
        self.assertIn("X6 Stage 3 failover failed accounting", str(ctx_s3.exception))

        with self.assertRaises(MOD.AssertionFailure) as ctx_s5:
            self._run_mocked_x6(ant_quic_version="0.37.3", fail_stage5_zero_survivor=True)
        self.assertIn("X6 Stage 5 surviving relay rel2 forwarded 0 bytes", str(ctx_s5.exception))

    def test_main_records_x6_stage4_skip_in_report_json_and_fails_on_stage5_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "x0xd"
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            lock_0373 = Path(tmp) / "Cargo.lock"
            lock_0373.write_text(
                '[[package]]\nname = "ant-quic"\nversion = "0.37.3"\n\n'
                '[[package]]\nname = "x0x"\nversion = "0.63.1"\ndependencies = ["ant-quic"]\n',
                encoding="utf-8",
            )
            report_path = Path(tmp) / "report.json"
            out_buf = io.StringIO()
            fake_uname = mock.Mock(stdout="6.8.0-test\n")

            def run_real_x6_via_mocks(
                _binary: Path, _artifacts: Path, *, cargo_lock: Path = MOD.DEFAULT_CARGO_LOCK
            ) -> dict:
                ver = MOD.check_x6_ant_quic_version(cargo_lock)
                result, _events, _observed, inner_out = self._run_mocked_x6(
                    ant_quic_version=ver, github_actions=bool(os.environ.get("GITHUB_ACTIONS"))
                )
                print(inner_out, end="", flush=True)
                return result

            with (
                mock.patch.object(MOD.sys, "platform", "linux"),
                mock.patch.object(MOD, "run_cmd", return_value=fake_uname),
                mock.patch.dict(MOD.SCENARIOS, {"x6": (MOD.SCENARIOS["x6"][0], run_real_x6_via_mocks)}),
                mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}, clear=False),
                redirect_stdout(out_buf),
            ):
                rc = MOD.main(
                    [
                        "--binary",
                        str(fake_bin),
                        "--cargo-lock",
                        str(lock_0373),
                        "--scenarios",
                        "x6",
                        "--artifacts-dir",
                        str(Path(tmp) / "artifacts"),
                        "--json-report",
                        str(report_path),
                    ]
                )
            self.assertEqual(rc, 0)
            stdout = out_buf.getvalue()
            self.assertIn(f"::notice title=x6 stage4 skipped::{MOD.X6_STAGE4_SKIP_REASON}", stdout)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["passed"], 1)
            self.assertEqual(report["skipped"], 0)
            self.assertEqual(report["failed"], 0)
            self.assertEqual(report["results"][0]["status"], "PASS")
            self.assertEqual(report["results"][0]["detail"]["stage4"], MOD.X6_STAGE4_SKIP_REASON)
            self.assertEqual(report["results"][0]["detail"]["killed_relay"], "rel1")
            self.assertEqual(report["results"][0]["detail"]["survivor_relay"], "rel2")

            fail_report_path = Path(tmp) / "report-fail.json"
            err_buf = io.StringIO()

            def run_real_x6_stage5_fail(
                _binary: Path, _artifacts: Path, *, cargo_lock: Path = MOD.DEFAULT_CARGO_LOCK
            ) -> dict:
                ver = MOD.check_x6_ant_quic_version(cargo_lock)
                result, _events, _observed, _inner_out = self._run_mocked_x6(
                    ant_quic_version=ver, fail_stage5_zero_survivor=True
                )
                return result

            with (
                mock.patch.object(MOD.sys, "platform", "linux"),
                mock.patch.object(MOD, "run_cmd", return_value=fake_uname),
                mock.patch.dict(MOD.SCENARIOS, {"x6": (MOD.SCENARIOS["x6"][0], run_real_x6_stage5_fail)}),
                redirect_stdout(io.StringIO()),
                redirect_stderr(err_buf),
            ):
                rc_fail = MOD.main(
                    [
                        "--binary",
                        str(fake_bin),
                        "--cargo-lock",
                        str(lock_0373),
                        "--scenarios",
                        "x6",
                        "--artifacts-dir",
                        str(Path(tmp) / "artifacts-fail"),
                        "--json-report",
                        str(fail_report_path),
                    ]
                )
            self.assertEqual(rc_fail, 1)
            fail_report = json.loads(fail_report_path.read_text(encoding="utf-8"))
            self.assertEqual(fail_report["passed"], 0)
            self.assertEqual(fail_report["failed"], 1)
            self.assertEqual(fail_report["results"][0]["status"], "FAIL")
            self.assertIn("Stage 5 surviving relay", fail_report["results"][0]["error"])

    def test_x6_fails_if_generation_changes_during_stale_handshake_hold(self) -> None:
        events: list[str] = []
        with self.assertRaises(MOD.AssertionFailure) as ctx:
            self._run_mocked_x6(drift_gen_during_hold=True, events_out=events)
        self.assertIn("changed during stale-handshake hold", str(ctx.exception))
        self.assertIn("before_hold=3", str(ctx.exception))
        self.assertIn("after_hold=4", str(ctx.exception))
        self.assertEqual(events, ["block:True", "stale_hold"])

    def test_x6_stale_handshake_hold_covers_art3_dual_round_pattern(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_a = Path(tmp) / "x6_peer_a.log"
            log_b = Path(tmp) / "x6_peer_b.log"
            log_a.write_text(
                "2026-12-12T16:46:51.945463Z  INFO ant_quic::nat_traversal_api: "
                "Establishing connection to validated candidate 198.52.5.10:5483 for peer PeerId([59])\n"
                "2026-12-12T16:46:53.003802Z  INFO ant_quic::nat_traversal_api: "
                "Establishing connection to validated candidate 198.52.5.10:5483 for peer PeerId([59])\n",
                encoding="utf-8",
            )
            log_b.write_text(
                "2026-12-12T16:46:51.946009Z  INFO ant_quic::nat_traversal_api: "
                "Establishing connection to validated candidate 198.52.4.10:5483 for peer PeerId([168])\n"
                "2026-12-12T16:46:53.004779Z  INFO ant_quic::nat_traversal_api: "
                "Establishing connection to validated candidate 198.52.4.10:5483 for peer PeerId([168])\n",
                encoding="utf-8",
            )
            ts_last = datetime.fromisoformat("2026-12-12T16:46:53.004779+00:00").timestamp()
            self.assertAlmostEqual(MOD.parse_last_direct_handshake_wallclock([log_a, log_b]), ts_last, places=6)
            # Run 48998832040 unblocked at ~16:47:07.6Z (14.6s after last handshake); hold must wait past +32s.
            unblock_attempt_wall = datetime.fromisoformat("2026-12-12T16:47:07.600000+00:00").timestamp()
            mono = {"t": 18.0}
            wall = {"t": unblock_attempt_wall}

            def advance(dt: float) -> None:
                mono["t"] += dt
                wall["t"] += dt

            waited, source = MOD.wait_x3_stale_handshakes_expired(
                1.4,
                log_paths=[log_a, log_b],
                interval_s=0.5,
                now_fn=lambda: mono["t"],
                wall_now_fn=lambda: wall["t"],
                sleep_fn=advance,
            )
            self.assertEqual(source, "log")
            self.assertAlmostEqual(wall["t"], ts_last + 32.0, places=6)
            self.assertGreater(waited, 17.0)

    def test_x7_boots_peers_concurrently_and_covers_storm_control_window(self) -> None:
        self.assertGreaterEqual(MOD.X7_RELAYED_DISCOVERY_TIMEOUT_S, 75.0)
        events: list[tuple[object, ...]] = []
        discover_calls: list[tuple[str, str, float]] = []

        class FakeX7Daemon:
            def __init__(self, name: str) -> None:
                self.name = name
                self.agent_id = f"{name}-agent"
                self.machine_id = f"{name}-machine"

            def wait_ready(self) -> None:
                events.append(("wait_ready", self.name))

            def diag(self) -> dict:
                if self.name == "charlie":
                    return {
                        "per_peer_transport": [
                            {"peer_id": "peer_a-machine", "connected": True, "generation": 1},
                            {"peer_id": "peer_b-machine", "connected": True, "generation": 2},
                        ],
                        "relay": {"bytes_forwarded": 0},
                    }
                return {"per_peer_transport": []}

        class FakeX7Lab:
            def __init__(self, *_args: object, **_kwargs: object) -> None:
                return None

            def __enter__(self) -> FakeX7Lab:
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def build_wan(self, **_kwargs: object) -> dict[str, str]:
                return {"wan": "wan", "rel": "rel"}

            def add_nat_peer(self, _wan: str, slot: str, *_args: object, **_kwargs: object) -> tuple[str, str, str, str]:
                ip = "198.52.4.10" if slot == "a" else "198.52.5.10"
                return (f"r{slot}", f"p{slot}", ip, f"10.10.{1 if slot == 'a' else 2}.2")

            def apply_nft(self, _ns: str, _ruleset: str) -> None:
                return None

            def start_daemon(self, name: str, *_args: object, wait_ready: bool = True, **_kwargs: object) -> FakeX7Daemon:
                events.append(("start", name, wait_ready))
                d = FakeX7Daemon(name)
                if wait_ready:
                    d.wait_ready()
                return d

        class StopAfterSetup(Exception):
            pass

        def spy_wait_until(predicate: object, timeout_s: float, *, interval_s: float = 0.5, desc: str = "condition") -> object:
            events.append(("wait_until", desc))
            res = predicate()  # type: ignore[operator]
            self.assertTrue(res, f"expected {desc} predicate to succeed")
            return res

        def spy_discover(src: FakeX7Daemon, target: FakeX7Daemon, timeout_s: float = 35.0, **_kw: object) -> None:
            events.append(("discover", src.name, target.name, timeout_s))
            discover_calls.append((src.name, target.name, timeout_s))

        def stop_at_cap(_src: object, _target: object, **_kw: object) -> None:
            raise StopAfterSetup()

        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.object(MOD, "X0xNetnsLab", FakeX7Lab),
                mock.patch.object(MOD, "wait_until", side_effect=spy_wait_until),
                mock.patch.object(MOD, "_wait_gossip_discover", side_effect=spy_discover),
                mock.patch.object(MOD, "_wait_dm_capability_retained", side_effect=stop_at_cap),
            ):
                with self.assertRaises(StopAfterSetup):
                    MOD.run_x7_peer_relay_path_and_recovery(Path(tmp) / "x0xd", Path(tmp) / "art")

        self.assertEqual(
            events[:7],
            [
                ("start", "charlie", True),
                ("wait_ready", "charlie"),
                ("start", "peer_a", False),
                ("start", "peer_b", False),
                ("wait_ready", "peer_a"),
                ("wait_ready", "peer_b"),
                ("wait_until", "x7 charlie connected to peer_a and peer_b"),
            ],
        )
        self.assertEqual(
            discover_calls[:2],
            [
                ("peer_a", "peer_b", MOD.X7_RELAYED_DISCOVERY_TIMEOUT_S),
                ("peer_b", "peer_a", MOD.X7_RELAYED_DISCOVERY_TIMEOUT_S),
            ],
        )

    def test_render_config_history_flag_defaults_false_and_supports_true(self) -> None:
        cfg_default = MOD.render_x0xd_config(
            data_dir=Path("/tmp/node-a"),
            identity_dir=Path("/tmp/node-a/id"),
            bind_address="0.0.0.0:5483",
            network_id="test-net",
            bootstrap_peers=[],
        )
        self.assertIs(tomllib.loads(cfg_default)["history"]["enabled"], False)
        cfg_enabled = MOD.render_x0xd_config(
            data_dir=Path("/tmp/node-a"),
            identity_dir=Path("/tmp/node-a/id"),
            bind_address="0.0.0.0:5483",
            network_id="test-net",
            bootstrap_peers=[],
            history_enabled=True,
        )
        self.assertIs(tomllib.loads(cfg_enabled)["history"]["enabled"], True)


if __name__ == "__main__":
    unittest.main()
