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


if __name__ == "__main__":
    unittest.main()
