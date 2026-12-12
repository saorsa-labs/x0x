#!/usr/bin/env python3
"""Fixture and unit tests for scripts/bandwidth_baseline_analyze.py."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import bandwidth_baseline_analyze as analyzer  # noqa: E402
import bandwidth_baseline_harness as harness  # noqa: E402
import minimize_bandwidth_fixture as minimizer  # noqa: E402

FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "bandwidth-baseline"
BEFORE_FIXTURE = FIXTURES_DIR / "diag-gossip-080857.json"
AFTER_FIXTURE = FIXTURES_DIR / "diag-gossip-081857.json"


class BandwidthBaselineAnalyzerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.before = analyzer.load_json(BEFORE_FIXTURE)
        cls.after = analyzer.load_json(AFTER_FIXTURE)
        cls.report = analyzer.analyze_window(cls.before, cls.after)
        cls.by_topic = {row["topic_id_hex8"]: row for row in cls.report["per_topic"]}

    def test_window_duration_and_mode(self) -> None:
        self.assertAlmostEqual(self.report["window_secs"], 601.0, delta=2.0)
        part = self.report["participation"]
        self.assertEqual(part["mode_end"], "full")
        self.assertEqual(part["reason_end"], "auto_promoted_public")
        self.assertTrue(part["auto_promoted_end"])

    def test_reproduces_dm_bus_live_capture_numbers(self) -> None:
        bus = self.by_topic["a746d680e31732d1"]
        self.assertEqual(bus["name"], "x0x/dm/v1/bus")
        self.assertEqual(bus["eager_msgs"], 2279)
        self.assertAlmostEqual(bus["total_bytes_per_sec"] / 1000.0, 161.95, delta=0.05)
        self.assertAlmostEqual(bus["eager_avg_bytes"] / 1000.0, 40.81, delta=0.05)

    def test_reproduces_topic_15b8f6cd6c416eb0_live_capture_numbers(self) -> None:
        inbox = self.by_topic["15b8f6cd6c416eb0"]
        self.assertEqual(inbox["eager_msgs"], 774)
        self.assertAlmostEqual(inbox["total_bytes_per_sec"] / 1000.0, 59.85, delta=0.05)
        self.assertAlmostEqual(inbox["eager_avg_bytes"] / 1000.0, 42.71, delta=0.05)

    def test_reproduces_forwarded_vs_local_and_upload_cap(self) -> None:
        fvl = self.report["forwarded_vs_local"]
        self.assertAlmostEqual(
            fvl["upload_cap_forwarded_bytes_per_sec"] / 1000.0, 262.0, delta=2.0
        )
        self.assertAlmostEqual(fvl["upload_cap_forwarded_share"], 0.83, delta=0.02)
        self.assertGreater(fvl["upload_cap_local_bytes"], 0)
        self.assertFalse(self.report["upload_cap"]["enabled_at_end"])

    def test_reproduces_eager_send_causes_and_per_kind(self) -> None:
        causes = self.report["eager_send_causes"]
        self.assertEqual(causes["iwant_reply"]["msgs"], 2437)
        self.assertEqual(causes["relay_forward"]["msgs"], 1886)
        self.assertEqual(causes["publish_fanout"]["msgs"], 781)
        self.assertEqual(causes["anti_entropy_push"]["msgs"], 731)

        per_kind = self.report["per_kind"]
        for kind in ("eager", "ihave", "iwant", "anti_entropy"):
            self.assertIn(kind, per_kind)
            self.assertGreater(per_kind[kind]["bytes"], 0)
            self.assertGreater(per_kind[kind]["msgs"], 0)

    def test_reproduces_duplicates_per_unique_message(self) -> None:
        dups = self.report["duplicates"]
        self.assertGreater(dups["accepted_unique"], 0)
        self.assertGreater(dups["duplicates_per_unique_message"], 1.0)
        self.assertAlmostEqual(dups["duplicates_per_unique_message"], 1.69, delta=0.05)

    def test_dm_bus_payload_kinds_delta(self) -> None:
        b = {
            "uptime_secs": 100,
            "pubsub_stages": {},
            "participation": {},
            "upload_cap": {"sent_bytes": {"total": 0}},
            "dm_bus_payload_kinds": {
                "wire_observed": {"payload": {"msgs": 10, "bytes": 400_000}},
                "local_sent": {"leaf_filter_push": {"msgs": 2, "bytes": 84_000}},
                "local_received": {"text": {"msgs": 1, "bytes": 20_000}},
            },
        }
        a = {
            "uptime_secs": 200,
            "pubsub_stages": {},
            "participation": {},
            "upload_cap": {"sent_bytes": {"total": 0}},
            "dm_bus_payload_kinds": {
                "wire_observed": {"payload": {"msgs": 25, "bytes": 1_015_000}},
                "local_sent": {"leaf_filter_push": {"msgs": 12, "bytes": 504_000}},
                "local_received": {"text": {"msgs": 3, "bytes": 62_000}},
            },
        }
        rep = analyzer.analyze_window(b, a)
        kinds = rep["dm_bus_payload_kinds"]
        self.assertEqual(kinds["wire_observed"]["payload"]["msgs"], 15)
        self.assertEqual(kinds["wire_observed"]["payload"]["bytes"], 615_000)
        self.assertEqual(kinds["local_sent"]["leaf_filter_push"]["msgs"], 10)
        self.assertAlmostEqual(
            kinds["local_sent"]["leaf_filter_push"]["avg_bytes"], 42_000.0
        )
        self.assertEqual(kinds["local_received"]["text"]["msgs"], 2)

    def test_rejects_daemon_restart_and_counter_reset(self) -> None:
        restarted = copy.deepcopy(self.after)
        restarted["uptime_secs"] = 10
        with self.assertRaises(ValueError):
            analyzer.analyze_window(self.before, restarted)

        reset = copy.deepcopy(self.after)
        reset["upload_cap"]["sent_bytes"]["total"] = 0
        with self.assertRaises(ValueError):
            analyzer.analyze_window(self.before, reset)

    def test_cli_writes_valid_json_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "report.json"
            rc = analyzer.main(
                [
                    str(BEFORE_FIXTURE),
                    str(AFTER_FIXTURE),
                    "--top-topics",
                    "5",
                    "--out",
                    str(out_path),
                ]
            )
            self.assertEqual(rc, 0)
            written = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(len(written["per_topic"]), 5)
            self.assertEqual(written["per_topic"][0]["name"], "x0x/dm/v1/bus")
            self.assertEqual(written["per_topic"][1]["topic_id_hex8"], "15b8f6cd6c416eb0")

    def test_committed_fixtures_are_minimized_without_peer_tables(self) -> None:
        forbidden_top = {"egress_budget", "leaf_egress", "recv_pump", "relay_fanout"}
        forbidden_ps = {
            "peer_scores",
            "peer_scores_by_topic",
            "peer_scores_v2",
            "admission_state_by_peer",
            "topic_caches",
            "validator",
        }
        for snap in (self.before, self.after):
            self.assertIn("key_cache", snap)
            self.assertTrue(forbidden_top.isdisjoint(snap.keys()))
            ps = snap["pubsub_stages"]
            self.assertTrue(forbidden_ps.isdisjoint(ps.keys()))
            for row in ps["ingress_by_topic"].values():
                self.assertNotIn("top_signers", row)
                self.assertNotIn("distinct_signers_estimate", row)

        min_b, min_a = minimizer.minimize_snapshot_pair(self.before, self.after)
        self.assertEqual(
            minimizer.format_minimized_json(min_b),
            BEFORE_FIXTURE.read_text(encoding="utf-8"),
        )
        self.assertEqual(
            minimizer.format_minimized_json(min_a),
            AFTER_FIXTURE.read_text(encoding="utf-8"),
        )

    def test_minimizer_strips_peer_tables_and_preserves_report(self) -> None:
        raw_b = copy.deepcopy(self.before)
        raw_a = copy.deepcopy(self.after)
        for snap in (raw_b, raw_a):
            snap["egress_budget"] = {"bytes": 999}
            snap["pubsub_stages"]["peer_scores"] = [{"peer_id": "aa" * 32, "score": 1.0}]
            snap["pubsub_stages"]["peer_scores_by_topic"] = {"deadbeef": []}
            snap["pubsub_stages"]["peer_scores_v2"] = [{"peer_id": "bb" * 32}]
            snap["pubsub_stages"]["admission_state_by_peer"] = {"cc" * 32: {}}
            snap["pubsub_stages"]["outbound_by_topic"]["0000000000000000"] = {
                "eager": {"bytes": 100, "msgs": 1},
                "ihave": {"bytes": 0, "msgs": 0},
                "iwant": {"bytes": 0, "msgs": 0},
                "anti_entropy": {"bytes": 0, "msgs": 0},
            }
            snap["pubsub_stages"]["ingress_by_topic"]["a746d680e31732d1"]["top_signers"] = [
                {"signer": "dd" * 32, "msgs": 5}
            ]

        with tempfile.TemporaryDirectory() as tmp:
            in_b = Path(tmp) / "raw-before.json"
            in_a = Path(tmp) / "raw-after.json"
            out_b = Path(tmp) / "min-before.json"
            out_a = Path(tmp) / "min-after.json"
            in_b.write_text(json.dumps(raw_b), encoding="utf-8")
            in_a.write_text(json.dumps(raw_a), encoding="utf-8")

            rc = minimizer.main(
                [str(in_b), str(in_a), "--out-before", str(out_b), "--out-after", str(out_a)]
            )
            self.assertEqual(rc, 0)

            got_b = analyzer.load_json(out_b)
            got_a = analyzer.load_json(out_a)
            self.assertNotIn("egress_budget", got_b)
            self.assertNotIn("peer_scores", got_b["pubsub_stages"])
            self.assertNotIn("peer_scores_by_topic", got_b["pubsub_stages"])
            self.assertNotIn("peer_scores_v2", got_b["pubsub_stages"])
            self.assertNotIn("admission_state_by_peer", got_b["pubsub_stages"])
            self.assertNotIn("0000000000000000", got_b["pubsub_stages"]["outbound_by_topic"])
            self.assertNotIn(
                "top_signers",
                got_b["pubsub_stages"]["ingress_by_topic"]["a746d680e31732d1"],
            )
            self.assertEqual(analyzer.analyze_window(got_b, got_a), self.report)


def _canned_node_summary(
    *,
    mode: str,
    reason: str,
    auto_promoted: bool,
    uptime_start: int = 10,
    uptime_end: int = 30,
    upload_bytes: int = 4096,
    topic_msgs: int = 4,
    status_sent: int = 8192,
    status_recv: int = 8192,
) -> dict:
    per_topic = []
    if topic_msgs > 0:
        per_topic.append(
            {
                "topic_id_hex8": "a746d680e31732d1",
                "name": "x0x/dm/v1/bus",
                "total_bytes": upload_bytes,
                "total_msgs": topic_msgs,
            }
        )
    return {
        "uptime_start_secs": uptime_start,
        "uptime_end_secs": uptime_end,
        "participation": {
            "mode_start": mode,
            "mode_end": mode,
            "reason_start": reason,
            "reason_end": reason,
            "auto_promoted_start": auto_promoted,
            "auto_promoted_end": auto_promoted,
        },
        "upload_cap": {"total_bytes": upload_bytes},
        "per_topic": per_topic,
        "status_bandwidth": {
            "sent_bytes": {"total": status_sent},
            "received_bytes": {"total": status_recv},
        },
    }


def _canned_valid_report() -> dict:
    return {
        "schema_version": 1,
        "harness": "a0_idle_bandwidth_baseline",
        "nodes": {
            "seed-0": {
                "role": "seed_full",
                "summary": _canned_node_summary(
                    mode="full", reason="operator_relay", auto_promoted=False
                ),
            },
            "autopromote-0": {
                "role": "auto_promote",
                "summary": _canned_node_summary(
                    mode="leaf", reason="auto_promoted_relay", auto_promoted=True
                ),
            },
            "leaf-0": {
                "role": "leaf",
                "summary": _canned_node_summary(
                    mode="leaf", reason="default_leaf", auto_promoted=False
                ),
            },
            "leaf-1": {
                "role": "leaf",
                "summary": _canned_node_summary(
                    mode="leaf", reason="default_leaf", auto_promoted=False
                ),
            },
        },
    }


class BandwidthBaselineHarnessValidationTests(unittest.TestCase):
    def test_valid_canned_report_passes(self) -> None:
        self.assertEqual(harness.validate_harness_report(_canned_valid_report()), [])

    def test_fails_when_auto_promote_node_did_not_promote(self) -> None:
        report = _canned_valid_report()
        report["nodes"]["autopromote-0"]["summary"]["participation"]["reason_end"] = (
            "default_leaf"
        )
        report["nodes"]["autopromote-0"]["summary"]["participation"][
            "auto_promoted_end"
        ] = False
        errors = harness.validate_harness_report(report)
        self.assertTrue(any("autopromote-0" in err for err in errors), errors)

    def test_fails_when_auto_promote_node_is_full_mode(self) -> None:
        report = _canned_valid_report()
        report["nodes"]["autopromote-0"]["summary"]["participation"]["mode_end"] = "full"
        report["nodes"]["autopromote-0"]["summary"]["participation"]["reason_end"] = (
            "auto_promoted_public"
        )
        errors = harness.validate_harness_report(report)
        self.assertTrue(any("autopromote-0" in err for err in errors), errors)

    def test_fails_when_leaf_node_is_not_leaf(self) -> None:
        report = _canned_valid_report()
        report["nodes"]["leaf-1"]["summary"]["participation"]["mode_end"] = "full"
        errors = harness.validate_harness_report(report)
        self.assertTrue(any("leaf-1" in err for err in errors), errors)

    def test_fails_when_counters_did_not_move(self) -> None:
        report = _canned_valid_report()
        for entry in report["nodes"].values():
            entry["summary"]["upload_cap"]["total_bytes"] = 0
            entry["summary"]["per_topic"] = []
            entry["summary"]["status_bandwidth"] = {
                "sent_bytes": {"total": 0},
                "received_bytes": {"total": 0},
            }
        errors = harness.validate_harness_report(report)
        self.assertTrue(any("upload_cap.total_bytes" in err for err in errors), errors)
        self.assertTrue(any("per_topic" in err for err in errors), errors)
        self.assertTrue(any("status_bandwidth" in err for err in errors), errors)

    def test_wait_for_promotion_raises_on_timeout_and_passes_when_promoted(self) -> None:
        class _StubDaemon:
            def __init__(
                self,
                name: str,
                role: str,
                mode: str,
                reason: str,
                promoted: bool,
            ) -> None:
                self.name = name
                self.role = role
                self._mode = mode
                self._reason = reason
                self._promoted = promoted

            def sample(self) -> dict:
                return {
                    "gossip": {
                        "participation": {
                            "mode": self._mode,
                            "reason": self._reason,
                            "auto_promoted": self._promoted,
                        }
                    }
                }

        promoted = _StubDaemon(
            "autopromote-0", "auto_promote", "leaf", "auto_promoted_relay", True
        )
        harness.wait_for_mesh_and_promotion(
            [promoted],
            0.0,
            require_auto_promote=True,
            promote_timeout_secs=0.05,
            poll_interval_secs=0.01,
        )

        stuck = _StubDaemon(
            "autopromote-0", "auto_promote", "leaf", "default_leaf", False
        )
        with self.assertRaises(RuntimeError):
            harness.wait_for_mesh_and_promotion(
                [stuck],
                0.0,
                require_auto_promote=True,
                promote_timeout_secs=0.03,
                poll_interval_secs=0.01,
            )

        wrong_mode = _StubDaemon(
            "autopromote-0", "auto_promote", "full", "auto_promoted_public", True
        )
        with self.assertRaises(RuntimeError):
            harness.wait_for_mesh_and_promotion(
                [wrong_mode],
                0.0,
                require_auto_promote=True,
                promote_timeout_secs=0.03,
                poll_interval_secs=0.01,
            )

    def test_daemon_argv_passes_no_hard_coded_bootstrap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for role in ("seed_full", "auto_promote", "leaf"):
                daemon = harness.LocalDaemon(
                    name=f"n-{role}",
                    role=role,
                    api_port=12701,
                    quic_port=15483,
                    root_dir=Path(tmp),
                    binary=Path("/bin/true"),
                    log_level="warn",
                    auto_promote_interval_secs=2,
                )
                argv = daemon.start_argv()
                self.assertIn("--no-hard-coded-bootstrap", argv)
                self.assertIn("--skip-update-check", argv)
                self.assertIn("--no-port-mapping", argv)

    def test_build_cluster_accepts_zero_auto_promote_and_writes_isolated_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            daemons = harness.build_cluster(
                total_nodes=5,
                seed_count=2,
                auto_promote_count=0,
                root_dir=Path(tmp),
                binary=Path("/bin/true"),
                log_level="warn",
                auto_promote_interval_secs=30,
            )
            self.assertEqual(len(daemons), 5)
            roles = [d.role for d in daemons]
            self.assertEqual(roles.count("seed_full"), 2)
            self.assertEqual(roles.count("auto_promote"), 0)
            self.assertEqual(roles.count("leaf"), 3)
            for daemon in daemons:
                cfg = daemon.config_path.read_text(encoding="utf-8")
                self.assertIn("mdns_enabled = false\n", cfg)
                self.assertIn("port_mapping_enabled = false\n", cfg)
                self.assertIn("[update]\nenabled = false\n", cfg)
                self.assertLess(cfg.index("mdns_enabled = false"), cfg.index("[gossip]"))
                self.assertLess(
                    cfg.index("port_mapping_enabled = false"), cfg.index("[gossip]")
                )

            with self.assertRaises(ValueError):
                harness.build_cluster(
                    total_nodes=5,
                    seed_count=2,
                    auto_promote_count=-1,
                    root_dir=Path(tmp),
                    binary=Path("/bin/true"),
                    log_level="warn",
                    auto_promote_interval_secs=30,
                )

    def test_parse_args_r0a_cli_surface(self) -> None:
        args = harness.parse_args(
            [
                "--nodes",
                "20",
                "--seeds",
                "2",
                "--auto-promote",
                "0",
                "--warmup-secs",
                "600",
                "--window-secs",
                "1800",
                "--sample-interval-secs",
                "300",
                "--binary",
                "/tmp/x0xd",
                "--out",
                "/tmp/a0-baseline-0621.json",
            ]
        )
        self.assertEqual(args.nodes, 20)
        self.assertEqual(args.seeds, 2)
        self.assertEqual(args.auto_promote, 0)
        self.assertEqual(args.warmup_secs, 600.0)
        self.assertEqual(args.window_secs, 1800.0)
        self.assertEqual(args.sample_interval_secs, 300.0)
        self.assertEqual(args.binary, Path("/tmp/x0xd"))
        self.assertEqual(args.out, Path("/tmp/a0-baseline-0621.json"))

    def test_validate_auto_promote_zero_tolerates_missing_v062_d5_fields(self) -> None:
        leaf_summary_absent = _canned_node_summary(
            mode="leaf", reason="default_leaf", auto_promoted=False
        )
        leaf_summary_absent["participation"] = {
            "mode_start": "leaf",
            "mode_end": "leaf",
            "reason_start": None,
            "reason_end": None,
            "auto_promoted_start": None,
            "auto_promoted_end": None,
        }
        leaf_summary_omitted = _canned_node_summary(
            mode="leaf", reason="default_leaf", auto_promoted=False
        )
        leaf_summary_omitted["participation"] = {"mode_start": "leaf", "mode_end": "leaf"}
        seed_summary = _canned_node_summary(
            mode="full", reason="operator_relay", auto_promoted=False
        )
        seed_summary["participation"] = {"mode_start": "full", "mode_end": "full"}

        report = {
            "schema_version": 1,
            "harness": "a0_idle_bandwidth_baseline",
            "config": {"nodes": 3, "seeds": 1, "auto_promote": 0, "leaf": 2},
            "nodes": {
                "seed-0": {
                    "role": "seed_full",
                    "version": "0.62.1",
                    "summary": seed_summary,
                },
                "leaf-0": {
                    "role": "leaf",
                    "version": "0.62.1",
                    "summary": leaf_summary_absent,
                },
                "leaf-1": {
                    "role": "leaf",
                    "version": "0.62.1",
                    "summary": leaf_summary_omitted,
                },
            },
        }
        self.assertEqual(harness.validate_harness_report(report), [])

        bad_mode = copy.deepcopy(report)
        bad_mode["nodes"]["leaf-0"]["summary"]["participation"]["mode_end"] = "full"
        errors = harness.validate_harness_report(bad_mode)
        self.assertTrue(any("leaf-0" in err for err in errors), errors)

        bad_promoted = copy.deepcopy(report)
        bad_promoted["nodes"]["leaf-1"]["summary"]["participation"][
            "auto_promoted_end"
        ] = True
        errors = harness.validate_harness_report(bad_promoted)
        self.assertTrue(any("leaf-1" in err for err in errors), errors)

        bad_reason = copy.deepcopy(report)
        bad_reason["nodes"]["leaf-0"]["summary"]["participation"]["reason_end"] = (
            "auto_promoted_relay"
        )
        errors = harness.validate_harness_report(bad_reason)
        self.assertTrue(any("leaf-0" in err for err in errors), errors)

        strict_errors = harness.validate_harness_report(
            report, require_auto_promote=True
        )
        self.assertTrue(
            any("missing required role in report: auto_promote" in err for err in strict_errors),
            strict_errors,
        )

    def test_validate_strict_main_rejects_missing_leaf_d5_fields(self) -> None:
        report = _canned_valid_report()
        report["config"] = {"nodes": 4, "seeds": 1, "auto_promote": 1, "leaf": 2}
        report["nodes"]["leaf-0"]["version"] = "0.63.0"
        report["nodes"]["leaf-0"]["summary"]["participation"] = {
            "mode_start": "leaf",
            "mode_end": "leaf",
        }
        errors = harness.validate_harness_report(report)
        self.assertTrue(any("leaf-0" in err for err in errors), errors)

    def test_validate_auto_promote_zero_still_strict_for_063_leaf(self) -> None:
        report = _canned_valid_report()
        report["config"] = {"nodes": 3, "seeds": 1, "auto_promote": 0, "leaf": 2}
        report["nodes"].pop("autopromote-0")
        report["nodes"]["seed-0"]["version"] = "0.63.1"
        report["nodes"]["leaf-0"]["version"] = "0.63.1"
        report["nodes"]["leaf-1"]["version"] = "0.63.1"
        report["nodes"]["leaf-0"]["summary"]["participation"] = {
            "mode_start": "leaf",
            "mode_end": "leaf",
        }
        errors = harness.validate_harness_report(report, require_auto_promote=False)
        self.assertTrue(any("leaf-0" in err for err in errors), errors)

    def test_wait_for_promotion_skips_when_not_required(self) -> None:
        class _NeverPolledDaemon:
            name = "leaf-0"
            role = "leaf"

            def sample(self) -> dict:
                raise AssertionError("sample() should not be called when require_auto_promote=False")

        harness.wait_for_mesh_and_promotion(
            [_NeverPolledDaemon()],
            0.0,
            require_auto_promote=False,
        )


if __name__ == "__main__":
    unittest.main()
