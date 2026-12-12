#!/usr/bin/env python3
"""Offline unit tests for scripts/ci/resilience-netns-soak.py (no root, no daemons)."""

from __future__ import annotations

import fcntl
import gzip
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import threading
import tomllib
import types
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_PATH = Path(__file__).resolve().parent / "resilience-netns-soak.py"
SPEC = importlib.util.spec_from_file_location("resilience_netns_soak", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)


class TestSchedules(unittest.TestCase):
    def test_r0b_schedule_and_duration_scale(self) -> None:
        full = MOD.build_schedule("r0b", duration_scale=1.0)
        self.assertEqual(full["total_duration_s"], 2700.0)
        self.assertEqual([w["kind"] for w in full["windows"]], ["r1_lite", "r4_partition", "r4_partition", "r5a_netem"])
        self.assertEqual(full["windows"][3]["params"]["delay_ms"], 80)
        self.assertEqual(full["windows"][3]["params"]["loss_pct"], 2.0)
        self.assertEqual(full["windows"][3]["params"]["reorder_pct"], 5.0)

        scaled = MOD.build_schedule("r0b", duration_scale=0.05)
        self.assertAlmostEqual(scaled["total_duration_s"], 135.0, places=3)
        self.assertAlmostEqual(scaled["windows"][0]["duration_s"], 45.0, places=3)
        self.assertAlmostEqual(scaled["windows"][1]["params"]["cut_s"], 15.0, places=3)

    def test_r2_schedule_counts_and_stage4_gating(self) -> None:
        sched = MOD.build_schedule("r2", duration_scale=1.0, ant_quic_version="0.37.3")
        self.assertEqual(sched["total_duration_s"], 7200.0)
        ca = [w for w in sched["windows"] if w["kind"] == "r2_cycle_a"]
        cb = [w for w in sched["windows"] if w["kind"] == "r2_cycle_b"]
        cc = [w for w in sched["windows"] if w["kind"] == "r2_cycle_c"]
        self.assertEqual(len(ca), 12)
        self.assertEqual(len(cb), 6)
        self.assertEqual(len(cc), 6)
        self.assertFalse(sched["stage4_remigration_supported"])
        self.assertIn("ant-quic < 0.37.4", sched["stage4_skip_reason"])
        self.assertTrue(all(w["params"]["stage4_enabled"] is False for w in ca))
        fault_modes = [w["params"]["fault_mode"] for w in cb]
        self.assertEqual(fault_modes.count("sigkill"), 3)
        self.assertEqual(fault_modes.count("nft_blackhole"), 3)

        sched_374 = MOD.build_schedule("r2", duration_scale=0.1, ant_quic_version="0.37.4")
        self.assertTrue(sched_374["stage4_remigration_supported"])
        self.assertIsNone(sched_374["stage4_skip_reason"])
        self.assertAlmostEqual(sched_374["total_duration_s"], 720.0, places=3)

    def test_r6_schedule_warmup_cycles_and_asymmetric_every_3rd(self) -> None:
        sched = MOD.build_schedule("r6", duration_scale=1.0, warmup_secs=3600, cycles=6, nodes=16, ant_quic_version="0.37.3")
        self.assertEqual(sched["warmup_secs"], 3600.0)
        self.assertEqual(sched["nodes"], 16)
        self.assertEqual(sched["total_duration_s"], 3600.0 + 6 * 7200.0)
        self.assertEqual(sched["windows"][0]["kind"], "r6_warmup")

        part_wins = [w for w in sched["windows"] if w["kind"] == "r6_partition"]
        self.assertEqual(len(part_wins), 6)
        modes = [(w["cycle"], w["params"]["cut_mode"]) for w in part_wins]
        self.assertEqual(
            modes,
            [
                (1, "symmetric"),
                (2, "symmetric"),
                (3, "asymmetric_w2e"),
                (4, "symmetric"),
                (5, "symmetric"),
                (6, "asymmetric_w2e"),
            ],
        )
        pmtu_wins = [w for w in sched["windows"] if w["kind"] == "r6_impaired_pmtu"]
        self.assertEqual(len(pmtu_wins), 6)
        self.assertTrue(all(w["params"]["bridge_mtu"] == 1280 and w["params"]["drop_pmtu_icmp"] for w in pmtu_wins))
        churn_wins = [w for w in sched["windows"] if w["kind"] == "r6_rolling_churn"]
        self.assertEqual(len(churn_wins), 6)
        self.assertTrue(all(w["params"]["leaf_churn_interval_s"] == 600.0 for w in churn_wins))

        # 9-cycle check + duration-scale compression
        sched9 = MOD.build_schedule("r6", duration_scale=0.05, warmup_secs=3600, cycles=9, nodes=10)
        self.assertEqual(sched9["nodes"], 10)
        asym_cycles = [w["cycle"] for w in sched9["windows"] if w["kind"] == "r6_partition" and w["params"]["cut_mode"] == "asymmetric_w2e"]
        self.assertEqual(asym_cycles, [3, 6, 9])
        self.assertAlmostEqual(sched9["warmup_secs"], 180.0, places=3)

    def test_plan_rolling_churn_spreads_one_leaf_every_10_min(self) -> None:
        plan_c1 = MOD.plan_rolling_churn_offsets(1500.0, 4, interval_s=600.0, start_leaf_idx=0)
        self.assertEqual(plan_c1, [(0.0, 0, "SIGKILL"), (600.0, 1, "SIGTERM"), (1200.0, 2, "SIGKILL")])
        plan_c2 = MOD.plan_rolling_churn_offsets(1500.0, 4, interval_s=600.0, start_leaf_idx=3)
        self.assertEqual(plan_c2, [(0.0, 3, "SIGTERM"), (600.0, 0, "SIGKILL"), (1200.0, 1, "SIGTERM")])


class TestAntQuicVersionGating(unittest.TestCase):
    def test_repo_cargo_lock_resolves_x0x_ant_quic_version(self) -> None:
        ver, src = MOD.detect_ant_quic_version(cargo_lock=MOD.DEFAULT_CARGO_LOCK)
        self.assertEqual(ver, "0.37.3")
        self.assertTrue(src.startswith("cargo_lock:"))
        ok, reason = MOD.stage4_remigration_supported(ver)
        self.assertFalse(ok)
        self.assertEqual(reason, MOD.STAGE4_SKIP_REASON)

    def test_stage4_gating_across_versions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "Cargo.lock"
            lock.write_text(
                textwrap.dedent(
                    """\
                    [[package]]
                    name = "ant-quic"
                    version = "0.28.0"

                    [[package]]
                    name = "ant-quic"
                    version = "0.37.4"

                    [[package]]
                    name = "x0x"
                    version = "0.63.1"
                    dependencies = [
                        "ant-quic 0.37.4",
                    ]
                    """
                ),
                encoding="utf-8",
            )
            ver, _ = MOD.detect_ant_quic_version(cargo_lock=lock)
            self.assertEqual(ver, "0.37.4")
            ok, _ = MOD.stage4_remigration_supported(ver)
            self.assertTrue(ok)

    def test_detect_fallback_to_diagnostics_and_binary_version(self) -> None:
        ver, src = MOD.detect_ant_quic_version(cargo_lock=Path("/nonexistent/Cargo.lock"), diag={"ant_quic_version": "0.37.5"})
        self.assertEqual(ver, "0.37.5")
        self.assertEqual(src, "diagnostics:ant_quic_version")

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "fake-x0xd"
            fake_bin.write_text("#!/bin/sh\necho 'x0xd 0.64.0 (ant-quic 0.37.4)'\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            ver2, src2 = MOD.detect_ant_quic_version(cargo_lock=Path("/nonexistent/Cargo.lock"), binary=fake_bin)
            self.assertEqual(ver2, "0.37.4")
            self.assertEqual(src2, "binary_version")

            # A --binary without ant-quic in --version must NOT inherit checkout Cargo.lock's 0.37.3.
            fake_v062 = Path(tmp) / "fake-v062-x0xd"
            fake_v062.write_text("#!/bin/sh\necho 'x0xd 0.62.1'\n", encoding="utf-8")
            fake_v062.chmod(0o755)
            ver3, src3 = MOD.detect_ant_quic_version(cargo_lock=None, binary=fake_v062)
            self.assertIsNone(ver3)
            self.assertIn("pass --cargo-lock", src3)

            # Passing explicit --cargo-lock for the binary under test resolves its exact version.
            v062_lock = Path(tmp) / "v062.Cargo.lock"
            v062_lock.write_text(
                '[[package]]\nname = "ant-quic"\nversion = "0.37.2"\n\n'
                '[[package]]\nname = "x0x"\nversion = "0.62.1"\ndependencies = ["ant-quic"]\n',
                encoding="utf-8",
            )
            ver4, src4 = MOD.detect_ant_quic_version(cargo_lock=v062_lock, binary=fake_v062)
            self.assertEqual(ver4, "0.37.2")
            self.assertTrue(src4.startswith("cargo_lock:"))


class TestMathAndTelemetry(unittest.TestCase):
    def test_ols_and_trailing_window_slope(self) -> None:
        # First 4 h: steep cache fill (+20 MB/h); trailing 4 h: flat (+0.5 MB/h).
        pts = [(t * 3600.0, 50.0 + 20.0 * t) for t in range(5)]
        base_4h = pts[-1][1]
        for h in (5, 6, 7, 8):
            pts.append((h * 3600.0, base_4h + 0.5 * (h - 4)))

        full_slope = MOD.ols_slope_per_hour(pts)
        assert full_slope is not None
        self.assertGreater(full_slope, 8.0)

        trailing = MOD.trailing_window_slope(pts, 4 * 3600.0)
        assert trailing is not None
        self.assertAlmostEqual(trailing, 0.5, places=6)

    def test_churn_gen_drift_ignores_cold_gen1(self) -> None:
        # Gen1 cold=60, Gen2=98, Gen3=102 (med=100), Gen4..6=104,105,106 (med=105) -> +5.0%
        drift = MOD.churn_gen_drift_pct([60.0, 98.0, 102.0, 104.0, 105.0, 106.0])
        assert drift is not None
        self.assertAlmostEqual(drift, 5.0, places=4)

    def test_parse_smaps_rollup_anon_mb(self) -> None:
        sample = textwrap.dedent(
            """\
            00400000-7fff0000 ---p 00000000 00:00 0 [rollup]
            Rss:               92160 kB
            Pss:               88000 kB
            Anonymous:         49152 kB
            """
        )
        self.assertAlmostEqual(MOD.parse_smaps_rollup_anon_mb(sample), 48.0, places=4)

    def test_log_rotator_gzips_truncates_and_enforces_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_file = root / "node1.log"
            log_file.write_bytes(b"A" * 10000)
            rot = MOD.LogRotator(root / "archives", interval_secs=3600.0, cap_bytes=200)
            # Before interval: no rotation
            self.assertEqual(rot.maybe_rotate([log_file], now_mono=rot._last_rotate_mono + 10.0), 0)
            self.assertEqual(log_file.stat().st_size, 10000)
            # After 1h: rotates and truncates
            self.assertEqual(rot.maybe_rotate([log_file], now_mono=rot._last_rotate_mono + 3601.0), 1)
            self.assertEqual(log_file.stat().st_size, 0)
            archives = list((root / "archives").glob("*.log.gz"))
            self.assertEqual(len(archives), 1)
            self.assertEqual(gzip.decompress(archives[0].read_bytes()), b"A" * 10000)
            # Repeated high-entropy writes trigger cap pruning
            for i in range(6):
                log_file.write_bytes(bytes((j * 37 + i) % 256 for j in range(120)))
                rot.maybe_rotate([log_file], now_mono=rot._last_rotate_mono + 3601.0 * (i + 2))
            total_sz = sum(p.stat().st_size for p in (root / "archives").glob("*.log.gz"))
            self.assertLessEqual(total_sz, 200)
            self.assertGreater(rot.pruned_files, 0)

    def test_log_rotator_enforces_cap_across_full_output_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            logs_dir = out_dir / "logs"
            logs_dir.mkdir()
            active_log = logs_dir / "node1.log"
            (out_dir / "samples.csv").write_bytes(b"X" * 150)
            active_log.write_bytes(b"B" * 400)
            rot = MOD.LogRotator(
                out_dir / "log_archives", monitor_dir=out_dir, interval_secs=3600.0, cap_bytes=200
            )
            rot.maybe_rotate([active_log], force=True)
            # Active log was rotated and truncated; archives must be pruned because samples.csv+archive > 200.
            self.assertLessEqual(MOD.LogRotator._dir_size_bytes(out_dir), 200)

            # Even if an active log itself exceeds cap with no archives, _enforce_cap truncates it.
            active_log.write_bytes(b"Z" * 500)
            rot._enforce_cap(active_logs=[active_log])
            self.assertEqual(active_log.stat().st_size, 0)
            self.assertGreaterEqual(rot.truncated_active_logs, 1)

    def test_resilience_daemon_opens_log_with_o_append_no_sparse_nuls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_path = root / "logs" / "n1.log"
            log_path.parent.mkdir()
            fake_proc = mock.MagicMock()
            fake_proc.poll.return_value = None
            with mock.patch.object(MOD.ResilienceDaemon, "_spawn_process", return_value=fake_proc):
                d = MOD.ResilienceDaemon(
                    "n1", "leaf_prc", "ns1", Path("/bin/true"), "network_id = 'x'\n", root / "work", log_path
                )
            try:
                flags = fcntl.fcntl(d._log_fp.fileno(), fcntl.F_GETFL)
                self.assertTrue(bool(flags & os.O_APPEND), "initial log FD must have O_APPEND")
                d._log_fp.write("line-before-rotate\n")
                d._log_fp.flush()
                rot = MOD.LogRotator(root / "archives", monitor_dir=root)
                self.assertEqual(rot.maybe_rotate([log_path], force=True), 1)
                self.assertEqual(log_path.stat().st_size, 0)
                d._log_fp.write("line-after-rotate\n")
                d._log_fp.flush()
                raw = log_path.read_bytes()
                self.assertNotIn(b"\x00", raw)
                self.assertEqual(raw, b"line-after-rotate\n")
                self.assertEqual(d.read_new_log_lines(), ["line-after-rotate"])
            finally:
                d._log_fp.close()

    def test_extract_status_bandwidth_and_per_window_generation_deltas(self) -> None:
        tx, rx = MOD.extract_status_bandwidth(
            {"bandwidth": {"sent_bytes": {"total": 1000}, "received_bytes": {"total": 2500}}}
        )
        self.assertEqual((tx, rx), (1000, 2500))
        self.assertEqual(MOD.extract_status_bandwidth({"bandwidth": None}), (None, None))
        self.assertEqual(MOD.extract_status_bandwidth({}), (None, None))

        mib = 1024 * 1024
        # Clean window 1 (0..3600s, gen 1): +2 MiB tx, +1 MiB rx -> 3 MiB/h.
        # Fault window (3600..7200s): huge +500 MiB spike (must NOT leak into _clean!).
        # Restart into gen 2 before clean window 2 (7200..10800s): counters reset to 0 -> +2 MiB tx, +1 MiB rx -> 3 MiB/h.
        samples = [
            MOD.SamplePoint(0.0, "c01_clean", "rel1", "relay", False, 1, 80.0, 40.0, 20, 10, 5, 10 * mib, 5 * mib),
            MOD.SamplePoint(3600.0, "c01_clean", "rel1", "relay", False, 1, 80.0, 40.0, 20, 10, 5, 12 * mib, 6 * mib),
            MOD.SamplePoint(5400.0, "c01_impaired", "rel1", "relay", False, 1, 80.0, 40.0, 20, 10, 5, 512 * mib, 506 * mib),
            MOD.SamplePoint(7200.0, "c02_clean", "rel1", "relay", False, 2, 80.0, 40.0, 20, 10, 5, 0, 0),
            MOD.SamplePoint(10800.0, "c02_clean", "rel1", "relay", False, 2, 80.0, 40.0, 20, 10, 5, 2 * mib, 1 * mib),
        ]
        by_role = MOD.compute_role_bandwidth_mib_per_h(samples, phase_suffix="_clean")
        self.assertAlmostEqual(by_role["relay"], 3.0, places=4)

    def test_gossip_subscriber_receipt_computation(self) -> None:
        diag_before = {
            "outbound_by_topic_named": [{"name": "x0x.resilience.r6.gossip", "topic_id_hex8": "deadbeef12345678"}],
            "pubsub_stages": {"ingress_by_topic": {"deadbeef12345678": {"accepted_unique": 10}}},
        }
        hex8 = MOD.extract_gossip_topic_hex8(diag_before, "x0x.resilience.r6.gossip")
        self.assertEqual(hex8, "deadbeef12345678")
        self.assertEqual(MOD.extract_gossip_topic_accepted_unique(diag_before, hex8), 10)
        pct, got, exp = MOD.compute_gossip_subscriber_receipt_pct(
            {"n1": 10, "n2": 20, "n3": 30},
            {"n1": 16, "n2": 27, "n3": 37},
            {"n1": 4, "n2": 3, "n3": 3},
        )
        # total_pub=10; n1 expects 6 (got 6), n2 expects 7 (got 7), n3 expects 7 (got 7) -> 20/20 = 100%
        self.assertEqual((pct, got, exp), (100.0, 20, 20))

    def test_detect_migration_advance_and_intra_segment_dm_pairs(self) -> None:
        # Cumulative successful == 1 from prior iteration must NOT short-circuit when mig_a0 == 1.
        self.assertIsNone(
            MOD.detect_migration_advance({"migration": {"successful": 1}}, {"migration": None}, 1, 0)
        )
        self.assertEqual(
            MOD.detect_migration_advance({"migration": {"successful": 2}}, {"migration": {"successful": 0}}, 1, 0),
            "a",
        )
        self.assertEqual(
            MOD.detect_migration_advance({"migration": {"successful": 1}}, {"migration": {"successful": 1}}, 1, 0),
            "b",
        )

        nodes = [
            types.SimpleNamespace(name="w1", segment="west"),
            types.SimpleNamespace(name="e1", segment="east"),
            types.SimpleNamespace(name="w2", segment="west"),
            types.SimpleNamespace(name="e2", segment="east"),
        ]
        for seq in range(12):
            pair = MOD.select_dm_pair(nodes, seq, intra_segment_only=True)
            assert pair is not None
            self.assertEqual(pair[0].segment, pair[1].segment)
            self.assertNotEqual(pair[0].name, pair[1].name)

    def test_classify_peer_relay_probe_and_default_allowlist(self) -> None:
        self.assertEqual(MOD.classify_peer_relay_probe(0, "Configuration is valid", "")[0], "SUPPORTED")
        self.assertEqual(
            MOD.classify_peer_relay_probe(
                1,
                "FINDING  config key `peer_relay` is not a recognised setting and is ignored",
                "Error: configuration has 1 finding(s)",
            )[0],
            "UNSUPPORTED",
        )
        self.assertEqual(
            MOD.classify_peer_relay_probe(1, "", "error: failed to load exec ACL: permission denied")[0],
            "ERROR",
        )
        self.assertEqual(MOD.classify_peer_relay_probe(-11, "", "")[0], "ERROR")

        default_al = MOD.load_error_allowlist(None, include_default=True)
        self.assertGreaterEqual(len(default_al), 3)
        teardown_line = "2026-12-12T00:00:00Z ERROR ant_quic::nat_traversal_api: endpoint closed during shutdown"
        real_err_line = "2026-12-12T00:00:00Z ERROR x0x::kv: failed to apply delta: corrupted state"
        self.assertTrue(any(p.search(teardown_line) for _, p in default_al))
        self.assertFalse(any(p.search(real_err_line) for _, p in default_al))
        self.assertEqual(MOD.load_error_allowlist(None, include_default=False), [])
        self.assertEqual(
            MOD.redact_bearer_tokens("curl -H 'Authorization: Bearer secret-tok-123' http://127.0.0.1"),
            "curl -H 'Authorization: Bearer <REDACTED>' http://127.0.0.1",
        )


class TestGateEvaluation(unittest.TestCase):
    def _r6_passing_metrics(self) -> dict[str, object]:
        return {
            "isolation_verified": True,
            "unexpected_exits": 0,
            "panic_lines": 0,
            "sqlite_errors": 0,
            "agent_id_drifts": 0,
            "unallowlisted_error_classes": 0,
            "max_fd_drift_pct": 8.0,
            "max_thread_drift_pct": 2.0,
            "sentinel_max_trailing4h_anon_slope_mb_per_h": 1.1,
            "sentinel_max_final_over_t60": 1.18,
            "churn_max_gen_drift_pct": 4.5,
            "clean_gossip_receipt_pct": 99.9,
            "clean_gossip_publish_acceptance_pct": 100.0,
            "clean_gossip_pct": 99.9,
            "clean_dm_pct": 99.6,
            "overall_gossip_publish_acceptance_pct": 99.1,
            "overall_gossip_pct": 99.1,
            "overall_dm_pct": 98.4,
            "outbox_settlement_pct": 100.0,
            "partition_converged": 6,
            "partition_total": 6,
            "partition_conv_p95_s": 12.5,
            "relay_migration_rate_pct": 100.0,
            "stage4_status": "SKIP",
            "rel1_kill_passed": 6,
            "rel1_kill_total": 6,
            "rel1_kill_max_s": 9.2,
            "rel1_kill_precondition_misses": 0,
            "pmtu_recovered": 6,
            "pmtu_total": 6,
            "pmtu_recovery_max_s": 14.0,
            "clean_bandwidth_by_role_mib_per_h": {"seed_full": 5.1, "leaf_prc": 3.3},
            "clean_bandwidth_mib_per_node_h": 4.2,
            "rejoin_attempts": 42,
            "rejoin_successes": 42,
            "rejoin_misses": 0,
            "rejoin_infra_misses": 0,
            "rejoin_product_misses": 0,
            "rejoin_p95_s": 8.4,
            "rejoin_max_s": 14.2,
            "unrestartable_nodes": [],
            "k6_ran": False,
            "k6_skip_reason": "k6 binary not passed (--k6)",
        }

    def test_r6_gates_pass_with_no_baseline(self) -> None:
        checks, overall = MOD.evaluate_gates("r6", self._r6_passing_metrics(), baseline=None)
        self.assertEqual(overall, "PASS")
        by_id = {c["id"]: c for c in checks}
        self.assertEqual(by_id["bandwidth_vs_baseline"]["status"], "REPORT-ONLY")
        self.assertEqual(by_id["convergence_vs_baseline"]["status"], "no-baseline")
        self.assertEqual(by_id["clean_window_gossip"]["status"], "PASS")
        self.assertEqual(by_id["chaos_gossip"]["status"], "REPORT-ONLY")
        self.assertEqual(by_id["k6_ws_hygiene"]["status"], "REPORT-ONLY")
        self.assertTrue(by_id["bandwidth_vs_baseline"]["passed"])
        self.assertTrue(by_id["convergence_vs_baseline"]["passed"])

    def test_r6_gossip_falls_back_to_report_only_without_subscriber_receipt(self) -> None:
        m = self._r6_passing_metrics()
        m.pop("clean_gossip_receipt_pct")
        checks, overall = MOD.evaluate_gates("r6", m, baseline=None)
        self.assertEqual(overall, "PASS")
        by_id = {c["id"]: c for c in checks}
        self.assertEqual(by_id["clean_window_gossip"]["status"], "REPORT-ONLY")
        self.assertIn("publish acceptance", by_id["clean_window_gossip"]["name"])

    def test_r6_gates_fail_on_anon_slope_ratio_and_baseline_regression(self) -> None:
        m = self._r6_passing_metrics()
        m["sentinel_max_trailing4h_anon_slope_mb_per_h"] = 2.4
        m["sentinel_max_final_over_t60"] = 1.45
        m["partition_conv_p95_s"] = 18.0
        baseline = {"bytes_per_node_per_hour": {"leaf": 5.0}, "convergence_s": {"p95": 8.0}}
        checks, overall = MOD.evaluate_gates("r6", m, baseline=baseline)
        self.assertEqual(overall, "FAIL")
        by_id = {c["id"]: c for c in checks}
        self.assertEqual(by_id["sentinel_trailing4h_anon_slope"]["status"], "FAIL")
        self.assertEqual(by_id["sentinel_rss_ratio_t60"]["status"], "FAIL")
        self.assertEqual(by_id["bandwidth_vs_baseline"]["status"], "REPORT-ONLY")
        self.assertEqual(by_id["convergence_vs_baseline"]["status"], "FAIL")  # 18.0 > max(10, 13)

    def test_r2_gates_allow_stage4_skip_and_one_infra_rerun(self) -> None:
        m = {
            "isolation_verified": True,
            "unexpected_exits": 0,
            "panic_lines": 0,
            "sqlite_errors": 0,
            "agent_id_drifts": 0,
            "unallowlisted_error_classes": 0,
            "max_fd_drift_pct": 5.0,
            "max_thread_drift_pct": 0.0,
            "max_rss_mb": 140.0,
            "rss_slope_mb_per_h": 14.0,  # report-only on 2h arm
            "cycle_a_passed": 12,
            "cycle_a_total": 12,
            "cycle_a_product_failures": 0,
            "cycle_a_infra_reruns": 1,
            "cycle_a_generation_preserved": True,
            "cycle_a_failover_p95_s": 1.35,
            "cycle_a_stage4_status": "SKIP",
            "cycle_a_stage4_detail": MOD.STAGE4_SKIP_REASON,
            "cycle_b_passed": 6,
            "cycle_b_total": 6,
            "cycle_b_failover_max_s": 11.4,
            "cycle_b_dm_pct": 98.5,
            "cycle_b_outbox_pct": 100.0,
            "cycle_b_precondition_misses": 1,
            "cycle_c_status": "SKIP",
            "cycle_c_detail": "binary lacks peer_relay support",
            "bandwidth_by_role_mib_per_h": {"relay": 4.0, "leaf_prc": 2.0},
            "bandwidth_mib_per_node_h": 3.0,
            "rejoin_attempts": 25,
            "rejoin_successes": 25,
            "rejoin_misses": 0,
            "rejoin_infra_misses": 0,
            "rejoin_product_misses": 0,
            "rejoin_p95_s": 7.2,
            "rejoin_max_s": 12.1,
            "unrestartable_nodes": [],
        }
        checks, overall = MOD.evaluate_gates("r2", m, baseline=None)
        self.assertEqual(overall, "PASS")
        by_id = {c["id"]: c for c in checks}
        self.assertEqual(by_id["r2_cycle_a"]["status"], "PASS")
        self.assertEqual(by_id["r2_cycle_a_stage4"]["status"], "SKIP")
        self.assertEqual(by_id["r2_cycle_c"]["status"], "SKIP")
        self.assertEqual(by_id["bandwidth_vs_baseline"]["status"], "REPORT-ONLY")
        self.assertIn("precond_misses=1", by_id["r2_cycle_b"]["observed"])

        # Outbox settlement < 100% must FAIL Cycle B
        m_bad_ob = dict(m, cycle_b_outbox_pct=83.3)
        checks_ob, overall_ob = MOD.evaluate_gates("r2", m_bad_ob, baseline=None)
        self.assertEqual(overall_ob, "FAIL")
        self.assertEqual({c["id"]: c for c in checks_ob}["r2_cycle_b"]["status"], "FAIL")

        # 2 infra reruns must FAIL Cycle A
        m["cycle_a_infra_reruns"] = 2
        checks2, overall2 = MOD.evaluate_gates("r2", m, baseline=None)
        self.assertEqual(overall2, "FAIL")
        self.assertEqual({c["id"]: c for c in checks2}["r2_cycle_a"]["status"], "FAIL")

    def _r2_passing_metrics(self) -> dict[str, object]:
        return {
            "isolation_verified": True,
            "unexpected_exits": 0,
            "panic_lines": 0,
            "sqlite_errors": 0,
            "agent_id_drifts": 0,
            "unallowlisted_error_classes": 0,
            "max_fd_drift_pct": 5.0,
            "max_thread_drift_pct": 0.0,
            "max_rss_mb": 140.0,
            "rss_slope_mb_per_h": 14.0,
            "cycle_a_passed": 12,
            "cycle_a_total": 12,
            "cycle_a_product_failures": 0,
            "cycle_a_infra_reruns": 0,
            "cycle_a_generation_preserved": True,
            "cycle_a_failover_p95_s": 1.35,
            "cycle_a_stage4_status": "SKIP",
            "cycle_a_stage4_detail": MOD.STAGE4_SKIP_REASON,
            "cycle_b_passed": 6,
            "cycle_b_total": 6,
            "cycle_b_failover_max_s": 11.4,
            "cycle_b_dm_pct": 98.5,
            "cycle_b_outbox_pct": 100.0,
            "cycle_b_precondition_misses": 0,
            "cycle_c_status": "SKIP",
            "cycle_c_detail": "binary lacks peer_relay support",
            "bandwidth_by_role_mib_per_h": {"relay": 4.0, "leaf_prc": 2.0},
            "bandwidth_mib_per_node_h": 3.0,
            "rejoin_attempts": 25,
            "rejoin_successes": 25,
            "rejoin_misses": 0,
            "rejoin_infra_misses": 0,
            "rejoin_product_misses": 0,
            "rejoin_p95_s": 7.2,
            "rejoin_max_s": 12.1,
            "unrestartable_nodes": [],
        }

    def test_rejoin_gate_r2_and_r6_thresholds_and_unrestartable_node(self) -> None:
        for scenario, base_fn in (("r2", self._r2_passing_metrics), ("r6", self._r6_passing_metrics)):
            # 1 infra miss that later recovered (0 unrestartable nodes) -> PASS
            m_infra_ok = dict(base_fn())
            m_infra_ok.update(
                {
                    "rejoin_attempts": 20,
                    "rejoin_successes": 19,
                    "rejoin_misses": 1,
                    "rejoin_infra_misses": 1,
                    "rejoin_product_misses": 0,
                    "unrestartable_nodes": [],
                    "rejoin_p95_s": 19.9,
                    "rejoin_max_s": 59.5,
                }
            )
            checks, overall = MOD.evaluate_gates(scenario, m_infra_ok, baseline=None)
            self.assertEqual(overall, "PASS", msg=f"{scenario} 1 recovered infra miss should pass")
            self.assertEqual({c["id"]: c for c in checks}["rejoin_resilience"]["status"], "PASS")

            # 1 infra miss where node stayed offline/unrestartable -> FAIL
            m_unrest = dict(m_infra_ok, unrestartable_nodes=["rel1"])
            checks, overall = MOD.evaluate_gates(scenario, m_unrest, baseline=None)
            self.assertEqual(overall, "FAIL", msg=f"{scenario} unrestartable node must fail")
            self.assertEqual({c["id"]: c for c in checks}["rejoin_resilience"]["status"], "FAIL")

            # 1 product miss (even with 0 unrestartable nodes) -> FAIL
            m_prod = dict(
                base_fn(),
                rejoin_attempts=20,
                rejoin_successes=19,
                rejoin_misses=1,
                rejoin_infra_misses=0,
                rejoin_product_misses=1,
                unrestartable_nodes=[],
            )
            checks, overall = MOD.evaluate_gates(scenario, m_prod, baseline=None)
            self.assertEqual(overall, "FAIL")
            self.assertEqual({c["id"]: c for c in checks}["rejoin_resilience"]["status"], "FAIL")

            # Unclassified miss (misses=1, infra=0, product=0) -> fail-closed FAIL
            m_unclass = dict(
                base_fn(),
                rejoin_attempts=20,
                rejoin_successes=19,
                rejoin_misses=1,
                rejoin_infra_misses=0,
                rejoin_product_misses=0,
                unrestartable_nodes=[],
            )
            checks, overall = MOD.evaluate_gates(scenario, m_unclass, baseline=None)
            self.assertEqual(overall, "FAIL")
            self.assertEqual({c["id"]: c for c in checks}["rejoin_resilience"]["status"], "FAIL")

            # 2 infra misses -> FAIL
            m_two_infra = dict(
                base_fn(),
                rejoin_attempts=20,
                rejoin_successes=18,
                rejoin_misses=2,
                rejoin_infra_misses=2,
                rejoin_product_misses=0,
                unrestartable_nodes=[],
            )
            checks, overall = MOD.evaluate_gates(scenario, m_two_infra, baseline=None)
            self.assertEqual(overall, "FAIL")
            self.assertEqual({c["id"]: c for c in checks}["rejoin_resilience"]["status"], "FAIL")

            # p95 > 20s -> FAIL
            m_p95 = dict(base_fn(), rejoin_p95_s=20.1, rejoin_max_s=30.0)
            checks, overall = MOD.evaluate_gates(scenario, m_p95, baseline=None)
            self.assertEqual(overall, "FAIL")
            self.assertEqual({c["id"]: c for c in checks}["rejoin_resilience"]["status"], "FAIL")

            # max > 60s -> FAIL
            m_max = dict(base_fn(), rejoin_p95_s=10.0, rejoin_max_s=60.5)
            checks, overall = MOD.evaluate_gates(scenario, m_max, baseline=None)
            self.assertEqual(overall, "FAIL")
            self.assertEqual({c["id"]: c for c in checks}["rejoin_resilience"]["status"], "FAIL")

            # 0 rejoin attempts -> FAIL
            m_zero = dict(base_fn(), rejoin_attempts=0, rejoin_successes=0)
            checks, overall = MOD.evaluate_gates(scenario, m_zero, baseline=None)
            self.assertEqual(overall, "FAIL")
            self.assertEqual({c["id"]: c for c in checks}["rejoin_resilience"]["status"], "FAIL")

            # Derived from rejoin_times_s when precomputed p95/max omitted
            m_raw_times = dict(base_fn())
            m_raw_times.pop("rejoin_p95_s")
            m_raw_times.pop("rejoin_max_s")
            m_raw_times["rejoin_times_s"] = [4.0, 5.0, 6.0, 12.0]
            checks, overall = MOD.evaluate_gates(scenario, m_raw_times, baseline=None)
            self.assertEqual(overall, "PASS")
            m_raw_slow = dict(m_raw_times, rejoin_times_s=[4.0, 5.0, 61.5])
            checks, overall = MOD.evaluate_gates(scenario, m_raw_slow, baseline=None)
            self.assertEqual(overall, "FAIL")

    def test_classify_restart_failure(self) -> None:
        self.assertEqual(
            MOD.classify_restart_failure(MOD.InfraError("x0xd rel1 exited early (rc=101)"), proc_rc=101),
            "product",
        )
        self.assertEqual(
            MOD.classify_restart_failure(OSError("pipe closed"), proc_rc=139),
            "product",
        )
        self.assertEqual(
            MOD.classify_restart_failure(MOD.InfraError("x0xd prc_1 failed health check within 45s")),
            "product",
        )
        self.assertEqual(
            MOD.classify_restart_failure(MOD.InfraError("x0xd prc_1 failed to regain >=1 peer within 60s")),
            "product",
        )
        self.assertEqual(
            MOD.classify_restart_failure(MOD.InfraError("prc_1: GET /agent failed (http=500, body={})")),
            "product",
        )
        self.assertEqual(
            MOD.classify_restart_failure(FileNotFoundError("[Errno 2] No such file: '/tmp/data/api-token'")),
            "product",
        )
        self.assertEqual(
            MOD.classify_restart_failure(MOD.InfraError("unrecognized error")),
            "product",
        )
        self.assertEqual(
            MOD.classify_restart_failure(MOD.InfraError("command failed (1): sudo -n ip netns exec ns1 curl")),
            "infra",
        )
        self.assertEqual(
            MOD.classify_restart_failure(OSError("Resource temporarily unavailable")),
            "infra",
        )
        self.assertEqual(
            MOD.classify_restart_failure(subprocess.TimeoutExpired(["ip", "netns", "exec", "ns1"], 10.0)),
            "infra",
        )


class TestConfigAndIsolation(unittest.TestCase):
    def test_config_rendering_and_cli_flags(self) -> None:
        cfg = MOD.render_daemon_config(
            scenario="r6",
            data_dir=Path("/var/tmp/x0x-resilience/run1/node/data"),
            identity_dir=Path("/var/tmp/x0x-resilience/run1/node/identity"),
            bind_address="0.0.0.0:5483",
            bootstrap_peers=["198.52.10.10:5483", "[3fff:100:884::10]:5483"],
            relay_service_enabled=False,
            peer_relay={"enabled": True, "fail_threshold": 3, "candidates": ["abcd"]},
        )
        self.assertIn('network_id = "x0x.resilience.r6"', cfg)
        self.assertIn("mdns_enabled = false", cfg)
        self.assertIn("port_mapping_enabled = false", cfg)
        self.assertIn("[update]\nenabled = false", cfg)
        self.assertIn("[peer_relay]", cfg)
        self.assertIn("fail_threshold = 3", cfg)

        argv = MOD.daemon_cli_args(Path("/usr/local/bin/x0xd"), Path("/var/tmp/c.toml"))
        self.assertIn("--no-hard-coded-bootstrap", argv)
        self.assertIn("--skip-update-check", argv)
        self.assertIn("--no-port-mapping", argv)

    def test_config_rejects_external_bootstrap_peers(self) -> None:
        for bad in ("65.21.157.229:5483", "116.203.101.172:5483", "155.4.82.77:5483", "1.1.1.1:5483"):
            with self.assertRaises(ValueError):
                MOD.render_daemon_config(
                    scenario="r2",
                    data_dir=Path("/var/tmp/x"),
                    identity_dir=Path("/var/tmp/y"),
                    bind_address="0.0.0.0:5483",
                    bootstrap_peers=[bad],
                )

    def test_isolation_audit_catches_foreign_route_and_host_veth(self) -> None:
        clean_v4 = [
            {"dst": "default", "gateway": "10.10.1.1", "dev": "eth0"},
            {"dst": "10.10.1.0/24", "dev": "eth0"},
        ]
        clean_links = [{"ifname": "lo"}, {"ifname": "eth0", "link_netnsid": 2, "link_index": 9}]
        self.assertEqual(
            MOD.audit_namespace_isolation("p_a", clean_v4, [], clean_links, is_wan_core=False, host_ifindices={1, 2}),
            [],
        )

        # WAN core must NOT have any default route
        v_wan = MOD.audit_namespace_isolation("wan_br", clean_v4, [], clean_links, is_wan_core=True)
        self.assertTrue(any("WAN core has default" in msg for msg in v_wan))

        # Foreign destination or gateway
        bad_v4 = [{"dst": "65.21.157.229/32", "gateway": "192.168.1.1", "dev": "eth0"}]
        v_bad = MOD.audit_namespace_isolation("p_a", bad_v4, [], clean_links)
        self.assertGreaterEqual(len(v_bad), 2)

        # Veth peered into host netns (link_netnsid == 0)
        host_veth = [{"ifname": "eth0", "link_netnsid": 0, "link_index": 2}]
        v_host = MOD.audit_namespace_isolation("p_a", [], [], host_veth, host_ifindices={1, 2})
        self.assertTrue(any("peers into host netns" in msg for msg in v_host))

        # Fail-closed check: veth with link_netns=None and link_netnsid=None (Linux default for host netns)
        host_veth_no_nsid = [{"ifname": "eth0", "linkinfo": {"info_kind": "veth"}, "link_index": 2}]
        v_fc = MOD.audit_namespace_isolation(
            "p_a", [], [], host_veth_no_nsid, lab_namespaces={"p_a", "r_a", "wan"}
        )
        self.assertTrue(any("fail-closed host-veth check" in msg for msg in v_fc))

        # Valid lab-peered veth passes fail-closed check
        lab_veth = [{"ifname": "lo"}, {"ifname": "eth0", "link_netns": "r_a", "link_index": 5}]
        self.assertEqual(
            MOD.audit_namespace_isolation("p_a", clean_v4, [], lab_veth, lab_namespaces={"p_a", "r_a", "wan"}),
            [],
        )

        # Host link peering into a lab namespace must fail
        host_links = [{"ifname": "veth_leak", "link_netns": "wan"}, {"ifname": "eth0"}]
        self.assertTrue(
            any("veth_leak" in msg for msg in MOD.audit_host_links(host_links, {"wan", "p_a"}))
        )

        # iproute2 JSON variants: link-netns (hyphen) and integer link_netnsid via ip netns list-id map
        self.assertEqual(
            MOD.parse_netns_list_id(
                "nsid 0 (iproute2 netns name: x0m1_r6_wan_br)\n"
                "nsid 1 (iproute2 netns name: x0m1_r6_r_a)\n"
                "nsid 2 \n"
            ),
            {0: "x0m1_r6_wan_br", 1: "x0m1_r6_r_a"},
        )
        self.assertEqual(
            MOD.parse_netns_list_id('[{"nsid": 0, "name": "wan_br"}, {"nsid": 2}]'),
            {0: "wan_br"},
        )
        # Integer link_netnsid == 0 (falsy int!) must resolve cleanly via nsid_map
        veth_nsid0 = [{"ifname": "lo"}, {"ifname": "eth0", "link_netnsid": 0, "link_index": 7}]
        self.assertEqual(
            MOD.audit_namespace_isolation(
                "p_a", clean_v4, [], veth_nsid0, lab_namespaces={"p_a", "r_a", "wan"}, nsid_map={0: "r_a"}
            ),
            [],
        )
        # Unmapped link_netnsid == 0 (host root netns) must FAIL CLOSED
        self.assertTrue(
            MOD.audit_namespace_isolation(
                "p_a", clean_v4, [], veth_nsid0, lab_namespaces={"p_a", "r_a", "wan"}, nsid_map={1: "r_a"}
            )
        )
        # Missing nsid_map with link_netnsid must FAIL CLOSED
        self.assertTrue(
            MOD.audit_namespace_isolation(
                "p_a", clean_v4, [], veth_nsid0, lab_namespaces={"p_a", "r_a", "wan"}, nsid_map=None
            )
        )
        # link_netnsid mapped to a non-lab namespace must FAIL CLOSED (lab set only)
        self.assertTrue(
            MOD.audit_namespace_isolation(
                "p_a", clean_v4, [], veth_nsid0, lab_namespaces={"p_a", "r_a", "wan"}, nsid_map={0: "docker_other"}
            )
        )
        # Newer iproute2 "link-netns" (hyphen): accepted only when in lab set
        veth_hyphen_ok = [{"ifname": "lo"}, {"ifname": "eth0", "link-netns": "r_a", "link_index": 5}]
        self.assertEqual(
            MOD.audit_namespace_isolation(
                "p_a", clean_v4, [], veth_hyphen_ok, lab_namespaces={"p_a", "r_a", "wan"}
            ),
            [],
        )
        veth_hyphen_bad = [{"ifname": "lo"}, {"ifname": "eth0", "link-netns": "outside_ns", "link_index": 5}]
        self.assertTrue(
            MOD.audit_namespace_isolation(
                "p_a", clean_v4, [], veth_hyphen_bad, lab_namespaces={"p_a", "r_a", "wan"}
            )
        )
        # Host links audited via link_netnsid + host nsid_map and via link-netns (hyphen)
        self.assertTrue(
            any(
                "veth_h2l" in msg
                for msg in MOD.audit_host_links(
                    [{"ifname": "veth_h2l", "link_netnsid": 0}, {"ifname": "veth_docker", "link_netnsid": 4}],
                    {"wan", "p_a"},
                    nsid_map={0: "wan", 4: "docker_other"},
                )
            )
        )
        self.assertTrue(
            any(
                "veth_hyphen" in msg
                for msg in MOD.audit_host_links(
                    [{"ifname": "veth_hyphen", "link-netns": "p_a"}],
                    {"wan", "p_a"},
                )
            )
        )
        self.assertEqual(
            MOD.audit_host_links(
                [{"ifname": "veth_docker", "link_netnsid": 4}, {"ifname": "eth0"}],
                {"wan", "p_a"},
                nsid_map={4: "docker_other"},
            ),
            [],
        )

        # Active `ip route get 65.21.157.229` probe audit
        self.assertEqual(
            MOD.audit_external_route_probe("wan_br", "65.21.157.229", 2, "", "RTNETLINK answers: Network is unreachable", is_wan_core=True),
            [],
        )
        self.assertTrue(
            MOD.audit_external_route_probe("wan_br", "65.21.157.229", 0, "65.21.157.229 via 192.168.1.1 dev eth0", "", is_wan_core=True)
        )
        self.assertEqual(
            MOD.audit_external_route_probe("p_a", "65.21.157.229", 0, "65.21.157.229 via 10.10.1.1 dev eth0 src 10.10.1.2", "", is_wan_core=False),
            [],
        )
        self.assertTrue(
            MOD.audit_external_route_probe("p_a", "65.21.157.229", 0, "65.21.157.229 via 172.16.0.1 dev eth0", "", is_wan_core=False)
        )

    def test_verify_lab_isolation_live_iproute2_link_netnsid_order_and_fail_closed(self) -> None:
        calls: list[tuple[str, list[str]]] = []

        def _cp(stdout: str = "", stderr: str = "", rc: int = 0) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args=[], returncode=rc, stdout=stdout, stderr=stderr)

        def fake_sudo(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            calls.append(("host", list(cmd)))
            if cmd == ["ip", "-j", "link", "show"]:
                return _cp(json.dumps([{"ifindex": 1, "ifname": "lo"}, {"ifindex": 2, "ifname": "eth0"}]))
            if cmd == ["ip", "netns", "list-id"]:
                return _cp("")
            raise AssertionError(f"unexpected host cmd: {cmd}")

        def fake_netns_exec(ns: str, cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            calls.append((ns, list(cmd)))
            if cmd[:3] == ["ip", "-4", "-j"]:
                if ns == "wan":
                    return _cp(json.dumps([{"dst": "198.52.10.0/24", "dev": "w_1"}]))
                return _cp(json.dumps([{"dst": "default", "gateway": "198.52.10.1", "dev": "eth0"}]))
            if cmd[:3] == ["ip", "-6", "-j"]:
                return _cp("[]")
            if cmd == ["ip", "-j", "link", "show"]:
                return _cp(json.dumps([{"ifname": "lo"}, {"ifname": "eth0", "link_netnsid": 0, "link_index": 5}]))
            if cmd == ["ip", "netns", "list-id"]:
                peer = "p_a" if ns == "wan" else "wan"
                return _cp(f"nsid 0 (iproute2 netns name: {peer})\n")
            if cmd[:3] == ["ip", "route", "get"]:
                if ns == "wan":
                    return _cp("", "RTNETLINK answers: Network is unreachable", rc=2)
                return _cp("65.21.157.229 via 198.52.10.1 dev eth0 src 198.52.10.10", "", rc=0)
            raise AssertionError(f"unexpected netns cmd ({ns}): {cmd}")

        with mock.patch.object(MOD.NAT, "sudo_cmd", side_effect=fake_sudo), mock.patch.object(
            MOD.NAT, "netns_exec", side_effect=fake_netns_exec
        ):
            MOD.verify_lab_isolation(["wan", "p_a"], wan_core_namespaces={"wan"})

        # Verify `ip netns list-id` ran AFTER `ip -j link show` on host and every audited namespace
        self.assertLess(
            calls.index(("host", ["ip", "-j", "link", "show"])),
            calls.index(("host", ["ip", "netns", "list-id"])),
        )
        for ns in ("wan", "p_a"):
            self.assertLess(
                calls.index((ns, ["ip", "-j", "link", "show"])),
                calls.index((ns, ["ip", "netns", "list-id"])),
            )

        # Host link peering into lab namespace via integer link_netnsid must raise InfraError
        def fake_sudo_leak(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            if cmd == ["ip", "-j", "link", "show"]:
                return _cp(json.dumps([{"ifindex": 9, "ifname": "veth_bad", "link_netnsid": 0}]))
            if cmd == ["ip", "netns", "list-id"]:
                return _cp("nsid 0 (iproute2 netns name: wan)\n")
            return _cp("")

        with mock.patch.object(MOD.NAT, "sudo_cmd", side_effect=fake_sudo_leak), mock.patch.object(
            MOD.NAT, "netns_exec", side_effect=fake_netns_exec
        ):
            with self.assertRaises(MOD.InfraError) as ctx:
                MOD.verify_lab_isolation(["wan", "p_a"], wan_core_namespaces={"wan"})
            self.assertIn("veth_bad", str(ctx.exception))

        # Lab namespace veth whose link_netnsid is unnamed (host root netns) must raise InfraError
        def fake_netns_host_peer(ns: str, cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            if ns == "p_a" and cmd == ["ip", "netns", "list-id"]:
                return _cp("nsid 0\n")  # unnamed host netns
            return fake_netns_exec(ns, cmd)

        with mock.patch.object(MOD.NAT, "sudo_cmd", side_effect=fake_sudo), mock.patch.object(
            MOD.NAT, "netns_exec", side_effect=fake_netns_host_peer
        ):
            with self.assertRaises(MOD.InfraError) as ctx2:
                MOD.verify_lab_isolation(["wan", "p_a"], wan_core_namespaces={"wan"})
            self.assertIn("fail-closed host-veth check", str(ctx2.exception))

    def test_ipv6_hemisphere_routing_prefixes_and_result_md(self) -> None:
        import ipaddress

        west_route = ipaddress.ip_network("3fff:100::/33")
        east_route = ipaddress.ip_network("3fff:100:8000::/33")
        self.assertIn(ipaddress.ip_address("3fff:100:100c::10"), west_route)
        self.assertIn(ipaddress.ip_address("3fff:100:8084::10"), east_route)
        self.assertNotIn(ipaddress.ip_address("3fff:100:8084::10"), west_route)
        self.assertTrue(MOD._ip_in_lab("3fff:100:8084::10"))

        md = MOD.render_result_md(
            {
                "scenario": "r6",
                "overall": "PASS",
                "start_utc": "2026-12-12T00:00:00Z",
                "end_utc": "2026-12-12T13:00:00Z",
                "wall_clock_s": 46800.0,
                "ant_quic_version": "0.37.3",
                "ant_quic_source": "cargo_lock",
                "duration_scale": 1.0,
                "baseline_path": None,
                "default_allowlist_enabled": True,
                "checks": [
                    {"name": "Bandwidth", "threshold": "REPORT-ONLY", "observed": "leaf=4.2", "status": "REPORT-ONLY"},
                ],
            }
        )
        self.assertIn("**PASS**", md)
        self.assertIn("**REPORT-ONLY**", md)
        self.assertIn("Report-Only Gates", md)
        self.assertIn("Shipped Default ERROR Allowlist", md)


class TestRunnerResilienceAndDefaults(unittest.TestCase):
    def test_cli_defaults_out_ext4_and_cargo_lock_none(self) -> None:
        args = MOD.build_arg_parser().parse_args(["r2"])
        self.assertEqual(args.out, Path("/var/tmp/x0x-resilience"))
        self.assertIsNone(args.cargo_lock)
        self.assertFalse(args.no_default_allowlist)

    def test_runner_writes_summary_on_unhandled_exception_and_system_exit(self) -> None:
        for exc_obj, expected_rc in ((RuntimeError("boom"), 2), (SystemExit(143), 143)):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                fake_bin = root / "x0xd"
                fake_bin.write_text("#!/bin/sh\necho 'x0xd 0.63.1'\n", encoding="utf-8")
                fake_bin.chmod(0o755)
                args = MOD.build_arg_parser().parse_args(
                    ["r2", "--binary", str(fake_bin), "--out", str(root / "out")]
                )
                args.scenario = "r2"
                runner = MOD.ResilienceSoakRunner(args)
                with mock.patch.object(runner, "_run_r2", side_effect=exc_obj):
                    rc = runner.run()
                self.assertEqual(rc, expected_rc)
                summary_path = root / "out" / "summary.json"
                result_md = root / "out" / "RESULT.md"
                self.assertTrue(summary_path.is_file())
                self.assertTrue(result_md.is_file())
                doc = json.loads(summary_path.read_text(encoding="utf-8"))
                self.assertTrue(doc["abort_reason"])

    def test_safe_restart_records_miss_without_aborting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "x0xd"
            fake_bin.write_text("#!/bin/sh\necho 'x0xd 0.63.1'\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            args = MOD.build_arg_parser().parse_args(
                ["r6", "--binary", str(fake_bin), "--out", str(root / "out")]
            )
            args.scenario = "r6"
            runner = MOD.ResilienceSoakRunner(args)
            node = mock.MagicMock()
            node.name = "prc_churn_1"
            node.offline = False
            node.initial_agent_id = "ag1"
            node.agent_id = "ag1"
            node.proc.poll.return_value = None
            node.restart.side_effect = MOD.InfraError("failed health check within 45s")
            ok, r_s = runner._safe_restart(node, "c01_rolling_churn", "leaf_churn", retries=1)
            self.assertFalse(ok)
            self.assertIsNone(r_s)
            self.assertEqual(runner.rejoin_attempts, 1)
            self.assertEqual(runner.rejoin_misses, 1)
            self.assertEqual(runner.rejoin_product_misses, 1)
            self.assertEqual(runner.rejoin_infra_misses, 0)
            self.assertIn("prc_churn_1", runner.unrestartable_nodes)
            self.assertTrue(node.offline)
            # Product failure must not be silently masked by retry
            self.assertEqual(node.restart.call_count, 1)

            # A successful subsequent restart records rejoin_times_s and clears unrestartable_nodes
            node2 = mock.MagicMock()
            node2.name = "rel1"
            node2.offline = True
            node2.initial_agent_id = "ag2"
            node2.agent_id = "ag2"
            node2.proc.poll.return_value = None
            node2.restart.side_effect = [OSError("netns busy"), 4.25]
            node2.api_req_raw.return_value = (200, {"peers": 2})
            with mock.patch.object(MOD.time, "sleep"):
                ok2, r_s2 = runner._safe_restart(node2, "c01_rel1_sigkill", "r6_rel1", wait_peers=True, retries=1)
            self.assertTrue(ok2)
            self.assertIsNotNone(r_s2)
            self.assertEqual(node2.restart.call_count, 2)
            self.assertEqual(runner.rejoin_successes, 1)
            self.assertEqual(len(runner.rejoin_times_s), 1)
            self.assertNotIn("rel1", runner.unrestartable_nodes)

            # Transient infra miss that fails all retries increments infra_misses and marks node unrestartable
            node3 = mock.MagicMock()
            node3.name = "comm1"
            node3.offline = False
            node3.proc.poll.return_value = None
            node3.restart.side_effect = OSError("sudo: temporary failure")
            with mock.patch.object(MOD.time, "sleep"):
                ok3, r_s3 = runner._safe_restart(node3, "c01_rolling_churn", "core_churn", retries=1)
            self.assertFalse(ok3)
            self.assertIsNone(r_s3)
            self.assertEqual(node3.restart.call_count, 2)
            self.assertEqual(runner.rejoin_infra_misses, 1)
            self.assertIn("comm1", runner.unrestartable_nodes)

            # Feeding runner metrics into evaluate_gates MUST FAIL the run
            r6_metrics = TestGateEvaluation()._r6_passing_metrics()
            r6_metrics.update(
                {
                    "rejoin_attempts": runner.rejoin_attempts,
                    "rejoin_successes": runner.rejoin_successes,
                    "rejoin_misses": runner.rejoin_misses,
                    "rejoin_infra_misses": runner.rejoin_infra_misses,
                    "rejoin_product_misses": runner.rejoin_product_misses,
                    "rejoin_times_s": list(runner.rejoin_times_s),
                    "rejoin_p95_s": MOD.percentile(runner.rejoin_times_s, 95.0),
                    "rejoin_max_s": max(runner.rejoin_times_s),
                    "unrestartable_nodes": sorted(runner.unrestartable_nodes),
                }
            )
            checks, overall = MOD.evaluate_gates("r6", r6_metrics, baseline=None)
            self.assertEqual(overall, "FAIL")
            self.assertEqual({c["id"]: c for c in checks}["rejoin_resilience"]["status"], "FAIL")


class TestKvStoreHardeningAndEvidence(unittest.TestCase):
    def _make_runner(self, tmp: Path, scenario: str = "r0b") -> object:
        fake_bin = tmp / "x0xd"
        fake_bin.write_text("#!/bin/sh\necho 'x0xd 0.63.1'\n", encoding="utf-8")
        fake_bin.chmod(0o755)
        args = MOD.build_arg_parser().parse_args(
            [scenario, "--binary", str(fake_bin), "--out", str(tmp / "out")]
        )
        args.scenario = scenario
        return MOD.ResilienceSoakRunner(args)

    @staticmethod
    def _make_node(name: str, agent_id: str, api_fn: object, *, offline: bool = False) -> object:
        node = mock.MagicMock()
        node.name = name
        node.agent_id = agent_id
        node.offline = offline
        node.api_req_raw.side_effect = api_fn
        return node

    @staticmethod
    def _make_sealed_group_cluster_api(
        *,
        group_id: str = "a1b2c3d4e5f60001",
        v0621_mode: bool = False,
        fail_rules: dict[tuple[str, str, str], tuple[int, dict[str, object]]] | None = None,
        transient_409_once: set[tuple[str, str]] | None = None,
        call_log: list[tuple[str, str, str, object]] | None = None,
    ) -> object:
        members_active: set[str] = set()
        state_rev = {"rev": 1}
        seen_transient: set[tuple[str, str]] = set()
        fail_map = fail_rules or {}
        t409 = transient_409_once or set()

        def make_node_api(node_name: str, agent_id: str) -> object:
            def _api(
                method: str, path: str, body: dict[str, object] | None = None, timeout: float = 15.0
            ) -> tuple[int, dict[str, object]]:
                if call_log is not None:
                    call_log.append((node_name, method, path, body))
                rule = fail_map.get((node_name, method, path)) or fail_map.get(("*", method, path))
                if rule is not None:
                    return rule
                if method == "POST" and path == "/groups":
                    members_active.add(agent_id)
                    return (
                        201,
                        {
                            "ok": True,
                            "group_id": group_id,
                            "name": (body or {}).get("name", ""),
                            "policy": {"confidentiality": "mls_encrypted"},
                        },
                    )
                if method == "POST" and path == f"/groups/{group_id}/invite":
                    return (
                        200,
                        {"ok": True, "invite_link": f"x0x://invite/{group_id}-{len(members_active)}"},
                    )
                if method == "POST" and path == "/groups/join":
                    members_active.add(agent_id)
                    state_rev["rev"] += 1
                    resp: dict[str, object] = {
                        "ok": True,
                        "group_id": group_id,
                        "join_state": "active",
                    }
                    if not v0621_mode:
                        resp["keys_state"] = "ready"
                    return (200, resp)
                if method == "GET" and path == f"/groups/{group_id}/members":
                    return (
                        200,
                        {
                            "ok": True,
                            "group_id": group_id,
                            "members": [
                                {"agent_id": aid, "state": "active", "role": "member"}
                                for aid in sorted(members_active)
                            ],
                        },
                    )
                if method == "GET" and path == f"/groups/{group_id}/join-status":
                    resp2: dict[str, object] = {"ok": True, "join_state": "idle"}
                    if not v0621_mode:
                        resp2["keys_state"] = "ready"
                    return (200, resp2)
                if method == "GET" and path == f"/groups/{group_id}/state":
                    return (
                        200,
                        {
                            "ok": True,
                            "group_id": group_id,
                            "state_revision": state_rev["rev"],
                            "security_binding": f"treekem:epoch={state_rev['rev']}:commit=deadbeef",
                        },
                    )
                if method == "POST" and path == f"/groups/{group_id}/stores":
                    app = str((body or {}).get("name", ""))
                    if (node_name, app) in t409 and (node_name, app) not in seen_transient:
                        seen_transient.add((node_name, app))
                        return (409, {"ok": False, "error": "TreeKEM ratchet unavailable"})
                    topic = f"x0x/group/{group_id}/kv/{app}"
                    return (
                        201,
                        {
                            "ok": True,
                            "id": topic,
                            "topic": topic,
                            "store_id": f"{app:0>64}"[:64],
                            "group_id": group_id,
                            "policy": "encrypted",
                            "epoch": state_rev["rev"],
                        },
                    )
                return (200, {"ok": True})

            return _api

        return make_node_api

    def test_setup_dual_kv_stores_issues_sealed_group_rest_sequence_and_asserts_2xx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = self._make_runner(Path(tmp), "r0b")
            gid = "a1b2c3d4e5f60001"
            calls: list[tuple[str, str, str, object]] = []
            mk = self._make_sealed_group_cluster_api(group_id=gid, call_log=calls)
            sw = self._make_node("seed_w", "ag_w", mk("seed_w", "ag_w"))
            se = self._make_node("seed_e", "ag_e", mk("seed_e", "ag_e"))
            pa = self._make_node("prc_a", "ag_a", mk("prc_a", "ag_a"))

            sids = runner._setup_dual_kv_stores(sw, se, [sw, se, pa])
            self.assertEqual(sids, [f"x0x/group/{gid}/kv/west", f"x0x/group/{gid}/kv/east"])
            self.assertEqual(runner._sealed_kv_group_id, gid)

            # Verify sealed group REST sequence and that NO plain POST /stores is issued for gating stores.
            self.assertFalse(
                any(m == "POST" and p == "/stores" for _, m, p, _ in calls),
                "gating _setup_dual_kv_stores must never create a plain signed store via POST /stores",
            )
            create_calls = [c for c in calls if c[1] == "POST" and c[2] == "/groups"]
            self.assertEqual(len(create_calls), 1)
            self.assertEqual(create_calls[0][0], "seed_w")
            self.assertEqual(create_calls[0][3]["preset"], "private_secure")
            invite_calls = [c for c in calls if c[1] == "POST" and c[2] == f"/groups/{gid}/invite"]
            self.assertEqual(len(invite_calls), 2)
            join_calls = [c for c in calls if c[1] == "POST" and c[2] == "/groups/join"]
            self.assertEqual([c[0] for c in join_calls], ["seed_e", "prc_a"])
            open_calls = [(c[0], c[3]["name"]) for c in calls if c[1] == "POST" and c[2] == f"/groups/{gid}/stores"]
            self.assertEqual(
                open_calls,
                [
                    ("seed_w", "west"),
                    ("seed_w", "east"),
                    ("seed_e", "west"),
                    ("seed_e", "east"),
                    ("prc_a", "west"),
                    ("prc_a", "east"),
                ],
            )

            # v0.62.1 compatibility: join-status omits keys_state and member store open retries transient 409 once.
            calls_0621: list[tuple[str, str, str, object]] = []
            mk_0621 = self._make_sealed_group_cluster_api(
                group_id=gid,
                v0621_mode=True,
                transient_409_once={("prc_a", "west")},
                call_log=calls_0621,
            )
            sw_62 = self._make_node("seed_w", "ag_w", mk_0621("seed_w", "ag_w"))
            se_62 = self._make_node("seed_e", "ag_e", mk_0621("seed_e", "ag_e"))
            pa_62 = self._make_node("prc_a", "ag_a", mk_0621("prc_a", "ag_a"))
            with mock.patch.object(MOD.time, "sleep"):
                sids_62 = runner._setup_dual_kv_stores(sw_62, se_62, [sw_62, se_62, pa_62], join_timeout_s=5.0)
            self.assertEqual(sids_62, [f"x0x/group/{gid}/kv/west", f"x0x/group/{gid}/kv/east"])
            pa_west_opens = [
                c for c in calls_0621
                if c[0] == "prc_a" and c[1] == "POST" and c[2] == f"/groups/{gid}/stores" and c[3]["name"] == "west"
            ]
            self.assertEqual(len(pa_west_opens), 2)

            # Non-2xx assertions on every setup step raise InfraError immediately.
            for label, fail_rules, needle in (
                ("create group 500", {("seed_w", "POST", "/groups"): (500, {"error": "grp_fail"})}, "http=500"),
                (
                    "invite 500",
                    {("seed_w", "POST", f"/groups/{gid}/invite"): (500, {"error": "inv_fail"})},
                    "create invite",
                ),
                ("join 503", {("prc_a", "POST", "/groups/join"): (503, {"error": "join_fail"})}, "http=503"),
                (
                    "join-status 404 refused",
                    {
                        ("prc_a", "GET", f"/groups/{gid}/join-status"): (
                            404,
                            {"last_join_outcome": {"refused": "invite_expired"}},
                        )
                    },
                    "refused/timed out",
                ),
                (
                    "owner open store 500",
                    {("seed_w", "POST", f"/groups/{gid}/stores"): (500, {"error": "store_fail"})},
                    "open sealed store",
                ),
                (
                    "member open store 503",
                    {("prc_a", "POST", f"/groups/{gid}/stores"): (503, {"error": "member_store_fail"})},
                    "http=503",
                ),
                (
                    "non-sealed policy rejected",
                    {
                        ("seed_w", "POST", f"/groups/{gid}/stores"): (
                            201,
                            {"ok": True, "id": f"x0x/group/{gid}/kv/west", "policy": "group_signed"},
                        )
                    },
                    "non-sealed policy",
                ),
            ):
                mk_fail = self._make_sealed_group_cluster_api(group_id=gid, fail_rules=fail_rules)
                n_w = self._make_node("seed_w", "ag_w", mk_fail("seed_w", "ag_w"))
                n_e = self._make_node("seed_e", "ag_e", mk_fail("seed_e", "ag_e"))
                n_a = self._make_node("prc_a", "ag_a", mk_fail("prc_a", "ag_a"))
                with self.assertRaises(MOD.InfraError, msg=label) as ctx:
                    runner._setup_dual_kv_stores(n_w, n_e, [n_w, n_e, n_a], join_timeout_s=0.1)
                self.assertIn(needle, str(ctx.exception), msg=label)

    def test_kv_state_hash_and_wait_convergence_use_sealed_group_store_routes_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = self._make_runner(Path(tmp), "r6")
            west_sid = "x0x/group/a1b2c3d4/kv/west"
            east_sid = "x0x/group/a1b2c3d4/kv/east"
            enc_w = MOD.urllib.parse.quote(west_sid, safe="")
            enc_e = MOD.urllib.parse.quote(east_sid, safe="")
            self.assertIn("%2F", enc_w)

            queried_paths: list[str] = []

            def make_node_api(keys_w: list[dict[str, str]], keys_e: list[dict[str, str]]) -> object:
                def _api(method: str, path: str, body: object = None, timeout: float = 15.0) -> tuple[int, dict[str, object]]:
                    queried_paths.append(path)
                    if path == f"/stores/{enc_w}/keys":
                        return (200, {"ok": True, "keys": keys_w})
                    if path == f"/stores/{enc_e}/keys":
                        return (200, {"ok": True, "keys": keys_e})
                    return (404, {"error": "store not found"})

                return _api

            kw = [{"key": "r6w_1", "content_hash": "hw1"}]
            ke = [{"key": "r6e_1", "content_hash": "he1"}]
            sw = self._make_node("seed_w", "ag_w", make_node_api(kw, ke))
            se = self._make_node("seed_e", "ag_e", make_node_api(kw, ke))

            h_w = runner._kv_state_hash(sw, [west_sid, east_sid])
            h_e = runner._kv_state_hash(se, [west_sid, east_sid])
            self.assertIsNotNone(h_w)
            self.assertEqual(h_w, h_e)

            ok, elapsed = runner._wait_kv_convergence([sw, se], [west_sid, east_sid], min_keys=2, timeout_s=90.0)
            self.assertTrue(ok)
            self.assertGreaterEqual(elapsed, 0.0)
            self.assertTrue(all("obs_plain" not in p and "kv.west" not in p for p in queried_paths))
            self.assertIn(f"/stores/{enc_w}/keys", queried_paths)
            self.assertIn(f"/stores/{enc_e}/keys", queried_paths)

            # Default convergence timeout covers >= 30s StateDigestBeacon interval.
            self.assertGreaterEqual(MOD.SEALED_KV_CONVERGENCE_MIN_TIMEOUT_S, 60.0)

    def test_non_gating_plain_signed_observation_does_not_affect_gate_verdict(self) -> None:
        # Sealed gating metrics PASS while plain signed observation fails 0/6 (#2502): overall MUST stay PASS.
        obs_diverged = {
            "gating": False,
            "policy": "signed",
            "note": MOD.PLAIN_SIGNED_KV_ANTI_ENTROPY_NOTE,
            "store_ids": ["x0x.resilience.r6.kv.obs_plain.west", "x0x.resilience.r6.kv.obs_plain.east"],
            "setup_error": None,
            "converged": 0,
            "total": 6,
            "cycles": [{"cycle": 1, "converged": False, "distinct_hashes": 2}],
        }
        m_r6 = TestGateEvaluation()._r6_passing_metrics()
        m_r6.update(
            {
                "kv_store_policy": "encrypted",
                "kv_store_preset": MOD.SEALED_KV_GROUP_PRESET,
                "partition_convergence_note": MOD.SEALED_KV_PARTITION_NOTE,
                "plain_signed_kv_observation": obs_diverged,
            }
        )
        checks, overall = MOD.evaluate_gates("r6", m_r6, baseline=None)
        self.assertEqual(overall, "PASS")
        by_id = {c["id"]: c for c in checks}
        self.assertEqual(by_id["partition_convergence"]["status"], "PASS")
        self.assertIsNone(by_id["partition_convergence"].get("note"))

        # Existing threshold (p95 <= 30.0s) remains strictly enforced for sealed stores.
        m_r6_slow = dict(m_r6, partition_conv_p95_s=30.1)
        checks_slow, overall_slow = MOD.evaluate_gates("r6", m_r6_slow, baseline=None)
        self.assertEqual(overall_slow, "FAIL")
        self.assertEqual({c["id"]: c for c in checks_slow}["partition_convergence"]["status"], "FAIL")

        # R0b PASS with sealed stores and diverged plain signed observation.
        m_r0b = {
            "isolation_verified": True,
            "unexpected_exits": 0,
            "panic_lines": 0,
            "sqlite_errors": 0,
            "agent_id_drifts": 0,
            "unallowlisted_error_classes": 0,
            "kv_store_policy": "encrypted",
            "plain_signed_kv_observation": obs_diverged,
            "r1_dm_pct": 100.0,
            "r4_conv_p95_s": 14.5,
            "r5a_dm_pct": 99.0,
        }
        r0b_checks, r0b_overall = MOD.evaluate_gates("r0b", m_r0b)
        self.assertEqual(r0b_overall, "PASS")
        self.assertIsNone({c["id"]: c for c in r0b_checks}["r0b_calibration_complete"].get("note"))

        # RESULT.md surfaces the non-gating plain signed observation section and #2502 note.
        md = MOD.render_result_md(
            {
                "scenario": "r6",
                "overall": overall,
                "start_utc": "2026-12-12T00:00:00Z",
                "end_utc": "2026-12-12T13:00:00Z",
                "wall_clock_s": 46800.0,
                "ant_quic_version": "0.37.3",
                "ant_quic_source": "cargo_lock",
                "duration_scale": 1.0,
                "baseline_path": None,
                "default_allowlist_enabled": True,
                "partition_convergence_note": MOD.SEALED_KV_PARTITION_NOTE,
                "plain_signed_kv_observation": obs_diverged,
                "checks": checks,
            }
        )
        self.assertIn("## Non-Gating Observation: Plain Signed KV (#2502)", md)
        self.assertIn("`0/6` cycles converged after heal", md)
        self.assertIn(MOD.PLAIN_SIGNED_KV_ANTI_ENTROPY_NOTE, md)

    def test_r4_and_r6_put_500_raises_infra_error_not_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = self._make_runner(Path(tmp), "r0b")
            store_ids = ["x0x.resilience.r0b.kv.west", "x0x.resilience.r0b.kv.east"]

            def west_api(method: str, path: str, body: object = None, timeout: float = 15.0) -> tuple[int, dict[str, object]]:
                if method == "PUT":
                    return (500, {"error": "put_boom"})
                return (200, {"keys": []})

            def east_api(method: str, path: str, body: object = None, timeout: float = 15.0) -> tuple[int, dict[str, object]]:
                return (200, {"ok": True})

            sw = self._make_node("seed_w", "ag_w", west_api)
            se = self._make_node("seed_e", "ag_e", east_api)
            lab = mock.MagicMock()

            with self.assertRaises(MOD.InfraError) as ctx:
                runner._run_r4_partition_cycle(
                    lab,
                    1,
                    cut_s=0.0,
                    heal_s=0.0,
                    seed_w=sw,
                    seed_e=se,
                    all_nodes=[sw, se],
                    store_ids=store_ids,
                    kv_seq=0,
                )
            self.assertIn("http=500", str(ctx.exception))
            self.assertIn("k_w_1", str(ctx.exception))

            events = [
                json.loads(line)
                for line in runner.events_jsonl.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertFalse(
                any(ev.get("event") == "partition_converge" for ev in events),
                "PUT 500 must raise InfraError instead of recording a partition_converge timeout",
            )

            # R6 batch write helper also raises InfraError on PUT 500.
            with self.assertRaises(MOD.InfraError) as ctx_r6:
                runner._write_partition_kv_batch(
                    sw,
                    se,
                    ["x0x.resilience.r6.kv.west", "x0x.resilience.r6.kv.east"],
                    count=5,
                    kv_seq=0,
                    west_prefix="r6w_",
                    east_prefix="r6e_",
                    value_prefix="c01_partition",
                )
            self.assertIn("http=500", str(ctx_r6.exception))
            self.assertIn("r6w_1", str(ctx_r6.exception))

    def test_partition_timeout_event_contains_per_node_counts_hashes_and_missing_prefixes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = self._make_runner(Path(tmp), "r0b")
            west_sid = "x0x.resilience.r0b.kv.west"
            east_sid = "x0x.resilience.r0b.kv.east"
            store_ids = [west_sid, east_sid]
            west_keys = [{"key": f"k_w_{i}", "content_hash": f"hw_{i}"} for i in range(1, 11)]
            east_keys = [{"key": f"k_e_{i}", "content_hash": f"he_{i}"} for i in range(1, 11)]

            def make_split_api(side: str) -> object:
                def _api(method: str, path: str, body: object = None, timeout: float = 15.0) -> tuple[int, dict[str, object]]:
                    if method == "PUT":
                        return (200, {"ok": True})
                    if method == "GET" and path.endswith("/keys"):
                        if "kv.west" in path:
                            return (200, {"keys": west_keys if side == "west" else []})
                        if "kv.east" in path:
                            return (200, {"keys": east_keys if side == "east" else []})
                    return (200, {"ok": True})

                return _api

            sw = self._make_node("seed_w", "ag_w", make_split_api("west"))
            pa = self._make_node("prc_a", "ag_a", make_split_api("west"))
            se = self._make_node("seed_e", "ag_e", make_split_api("east"))
            lab = mock.MagicMock()

            with mock.patch.object(runner, "_wait_kv_convergence", return_value=(False, 150.4)):
                conv_ok, conv_s, kv_seq = runner._run_r4_partition_cycle(
                    lab,
                    1,
                    cut_s=0.0,
                    heal_s=0.0,
                    seed_w=sw,
                    seed_e=se,
                    all_nodes=[sw, pa, se],
                    store_ids=store_ids,
                    kv_seq=0,
                )

            self.assertFalse(conv_ok)
            self.assertEqual(conv_s, 150.4)
            self.assertEqual(kv_seq, 10)

            events = [
                json.loads(line)
                for line in runner.events_jsonl.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            conv_events = [ev for ev in events if ev.get("event") == "partition_converge"]
            self.assertEqual(len(conv_events), 1)
            ev = conv_events[0]
            self.assertEqual(ev["outcome"], "timeout")
            detail = ev["detail"]
            self.assertEqual(detail["secs"], 150.4)
            self.assertEqual(detail["expected_keys"], 20)
            self.assertEqual(detail["expected_per_prefix"], {"k_w_": 10, "k_e_": 10})

            nodes = detail["nodes"]
            self.assertEqual(nodes["seed_w"]["stores"][west_sid]["key_count"], 10)
            self.assertEqual(nodes["seed_w"]["stores"][east_sid]["key_count"], 0)
            self.assertEqual(len(nodes["seed_w"]["stores"][west_sid]["hash"]), 64)
            self.assertEqual(nodes["seed_w"]["prefix_counts"], {"k_w_": 10, "k_e_": 0})
            self.assertEqual(nodes["seed_w"]["missing_prefixes"], {"k_w_": 0, "k_e_": 10})

            self.assertEqual(nodes["seed_e"]["stores"][west_sid]["key_count"], 0)
            self.assertEqual(nodes["seed_e"]["stores"][east_sid]["key_count"], 10)
            self.assertEqual(nodes["seed_e"]["prefix_counts"], {"k_w_": 0, "k_e_": 10})
            self.assertEqual(nodes["seed_e"]["missing_prefixes"], {"k_w_": 10, "k_e_": 0})

            self.assertEqual(
                nodes["seed_w"]["stores"][west_sid]["hash"],
                nodes["prc_a"]["stores"][west_sid]["hash"],
            )
            self.assertNotEqual(
                nodes["seed_w"]["stores"][west_sid]["hash"],
                nodes["seed_e"]["stores"][west_sid]["hash"],
            )

            # R6 evidence helper handles r6w_/r6e_, offline nodes, and non-200 GET /keys.
            r6_w = "x0x.resilience.r6.kv.west"
            r6_e = "x0x.resilience.r6.kv.east"
            n_err = self._make_node("comm1", "ag_c1", lambda *a, **kw: (503, {"error": "busy"}))
            n_off = self._make_node("prc_off", "ag_off", lambda *a, **kw: (200, {}), offline=True)
            n_r6 = self._make_node(
                "seed_w",
                "ag_w",
                lambda m, p, b=None, timeout=15.0: (
                    (200, {"keys": [{"key": "r6w_1", "content_hash": "h1"}]})
                    if "kv.west" in p
                    else (200, {"keys": []})
                ),
            )
            r6_detail = runner._collect_kv_timeout_detail(
                [n_r6, n_err, n_off],
                [r6_w, r6_e],
                expected_prefix_counts={"r6w_": 5, "r6e_": 5},
            )
            self.assertEqual(r6_detail["nodes"]["seed_w"]["prefix_counts"], {"r6w_": 1, "r6e_": 0})
            self.assertEqual(r6_detail["nodes"]["seed_w"]["missing_prefixes"], {"r6w_": 4, "r6e_": 5})
            self.assertEqual(r6_detail["nodes"]["comm1"]["stores"][r6_w]["http_code"], 503)
            self.assertIsNone(r6_detail["nodes"]["comm1"]["stores"][r6_w]["key_count"])
            self.assertEqual(r6_detail["nodes"]["prc_off"], {"offline": True})

    def test_plain_signed_store_note_in_summary_and_result_md_keeps_gate_status_unchanged(self) -> None:
        note = MOD.PLAIN_SIGNED_KV_ANTI_ENTROPY_NOTE
        self.assertEqual(
            note,
            "known gap: plain signed stores have no post-bootstrap anti-entropy (saorsa-labs/x0x#2502)",
        )

        # R0b failing R4 stays FAIL, with note present in check and RESULT.md.
        r0b_fail_metrics = {
            "isolation_verified": True,
            "unexpected_exits": 0,
            "panic_lines": 0,
            "sqlite_errors": 0,
            "agent_id_drifts": 0,
            "unallowlisted_error_classes": 0,
            "r1_dm_pct": 100.0,
            "r4_conv_p95_s": None,
            "r5a_dm_pct": 99.0,
        }
        r0b_checks, r0b_overall = MOD.evaluate_gates("r0b", r0b_fail_metrics)
        self.assertEqual(r0b_overall, "FAIL")
        r0b_cal = {c["id"]: c for c in r0b_checks}["r0b_calibration_complete"]
        self.assertEqual(r0b_cal["status"], "FAIL")
        self.assertEqual(r0b_cal["note"], note)
        self.assertIn(note, r0b_cal["observed"])

        # R6 failing partition convergence stays FAIL, with note present in check and RESULT.md.
        r6_fail_metrics = TestGateEvaluation()._r6_passing_metrics()
        r6_fail_metrics.update({"partition_converged": 0, "partition_total": 6, "partition_conv_p95_s": None})
        r6_checks, r6_overall = MOD.evaluate_gates("r6", r6_fail_metrics)
        self.assertEqual(r6_overall, "FAIL")
        r6_part = {c["id"]: c for c in r6_checks}["partition_convergence"]
        self.assertEqual(r6_part["status"], "FAIL")
        self.assertEqual(r6_part["note"], note)
        self.assertIn(note, r6_part["observed"])

        md = MOD.render_result_md(
            {
                "scenario": "r6",
                "overall": r6_overall,
                "start_utc": "2026-12-12T00:00:00Z",
                "end_utc": "2026-12-12T13:00:00Z",
                "wall_clock_s": 46800.0,
                "ant_quic_version": "0.37.3",
                "ant_quic_source": "cargo_lock",
                "duration_scale": 1.0,
                "baseline_path": None,
                "default_allowlist_enabled": True,
                "partition_convergence_note": note,
                "checks": r6_checks,
            }
        )
        self.assertIn("## Partition Convergence Note", md)
        self.assertIn(note, md)

        # R6 passing metrics still PASS with the note attached.
        r6_pass_checks, r6_pass_overall = MOD.evaluate_gates("r6", TestGateEvaluation()._r6_passing_metrics())
        self.assertEqual(r6_pass_overall, "PASS")
        self.assertEqual({c["id"]: c for c in r6_pass_checks}["partition_convergence"]["note"], note)

    def _run_r6_partition_fault_case(
        self,
        *,
        fail_side: str,
        fail_key: str,
        fail_resp: tuple[int, dict[str, object]],
        setup_create_500: bool = False,
    ) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "x0xd"
            fake_bin.write_text("#!/bin/sh\necho 'x0xd 0.63.1'\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            args = MOD.build_arg_parser().parse_args(
                ["r6", "--binary", str(fake_bin), "--out", str(root / "out"), "--nodes", "6", "--cycles", "2"]
            )
            args.scenario = "r6"
            runner = MOD.ResilienceSoakRunner(args)
            runner.schedule["windows"] = [
                {
                    "index": 0,
                    "name": "c01_partition",
                    "kind": "r6_partition",
                    "cycle": 1,
                    "start_s": 0.0,
                    "end_s": 0.0,
                    "duration_s": 0.0,
                    "params": {"cut_mode": "symmetric", "cut_s": 0.0, "heal_s": 0.0},
                },
                {
                    "index": 1,
                    "name": "c02_partition",
                    "kind": "r6_partition",
                    "cycle": 2,
                    "start_s": 0.0,
                    "end_s": 0.0,
                    "duration_s": 0.0,
                    "params": {"cut_mode": "symmetric", "cut_s": 0.0, "heal_s": 0.0},
                },
                {
                    "index": 2,
                    "name": "c02_quiet_tail",
                    "kind": "r6_quiet_tail",
                    "cycle": 2,
                    "start_s": 0.0,
                    "end_s": 0.0,
                    "duration_s": 0.0,
                    "params": {"clean_smaps_sampling": True},
                },
            ]

            gid = "r6sealed00000001"
            west_sid = f"x0x/group/{gid}/kv/west"
            east_sid = f"x0x/group/{gid}/kv/east"
            stores: dict[str, dict[str, str]] = {
                west_sid: {},
                east_sid: {},
                "x0x.resilience.r6.kv.obs_plain.west": {},
                "x0x.resilience.r6.kv.obs_plain.east": {},
            }
            group_members: set[str] = set()
            policy_calls: list[dict[str, object]] = []
            conv_calls: list[int] = []
            conv_store_ids_seen: list[list[str]] = []
            conv_timeouts_seen: list[float] = []
            fault_fired = {"done": False}

            class FakeLab:
                def __init__(self, *_a: object, **_kw: object) -> None:
                    self.namespaces: list[str] = []
                    self.wan_core_namespaces: set[str] = set()
                    self.daemons: dict[str, object] = {}

                def __enter__(self) -> "FakeLab":
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

                def build_two_segment_wan(self, mtu: int = 1500) -> dict[str, str]:
                    return {"wan_west": "wan_w", "wan_bridge": "wan_br", "wan_east": "wan_e"}

                def add_wan_host(
                    self, _w: str, name: str, octet: int, enable_v6: bool = False, **_kw: object
                ) -> tuple[str, str, str | None]:
                    ns = f"ns_{name}"
                    self.namespaces.append(ns)
                    return ns, f"198.52.10.{octet}", ("3fff:100::10" if enable_v6 else None)

                def set_netem_impaired(self, *_a: object, **_kw: object) -> None:
                    return None

                def set_bridge_mtu(self, *_a: object, **_kw: object) -> None:
                    return None

                def set_bridge_policy(self, **kw: object) -> None:
                    policy_calls.append(dict(kw))

                def start_resilience_daemon(
                    self, name: str, role: str, ns: str, *, segment: str = "west", sentinel: bool = False, **_kw: object
                ) -> object:
                    agent_id = f"ag_{name}"

                    def api_fn(
                        method: str, path: str, body: dict[str, object] | None = None, timeout: float = 15.0
                    ) -> tuple[int, dict[str, object]]:
                        if method == "POST" and path == "/groups":
                            if setup_create_500 and name == "seed_w":
                                return (500, {"error": "create_store_fail"})
                            group_members.add(agent_id)
                            return (201, {"ok": True, "group_id": gid})
                        if method == "POST" and path == f"/groups/{gid}/invite":
                            return (200, {"ok": True, "invite_link": f"x0x://invite/{gid}"})
                        if method == "POST" and path == "/groups/join":
                            group_members.add(agent_id)
                            return (200, {"ok": True, "group_id": gid, "join_state": "active", "keys_state": "ready"})
                        if method == "GET" and path == f"/groups/{gid}/members":
                            return (
                                200,
                                {
                                    "ok": True,
                                    "members": [{"agent_id": aid, "state": "active"} for aid in sorted(group_members)],
                                },
                            )
                        if method == "GET" and path == f"/groups/{gid}/join-status":
                            return (200, {"ok": True, "join_state": "idle", "keys_state": "ready"})
                        if method == "GET" and path == f"/groups/{gid}/state":
                            return (
                                200,
                                {
                                    "ok": True,
                                    "state_revision": len(group_members),
                                    "security_binding": f"treekem:epoch={len(group_members)}",
                                },
                            )
                        if method == "POST" and path == f"/groups/{gid}/stores":
                            app = str((body or {}).get("name", ""))
                            topic = f"x0x/group/{gid}/kv/{app}"
                            return (201, {"ok": True, "id": topic, "topic": topic, "policy": "encrypted"})
                        if method == "POST" and path == "/stores":
                            return (201, {"ok": True})
                        if method == "POST" and path.endswith("/join"):
                            return (200, {"ok": True})
                        if method == "PUT" and path.startswith("/stores/"):
                            parts = path.split("/")
                            sid = MOD.urllib.parse.unquote(parts[2])
                            key = parts[3]
                            if not fault_fired["done"] and name == fail_side and key == fail_key:
                                fault_fired["done"] = True
                                return fail_resp
                            val = str((body or {}).get("value", ""))
                            stores.setdefault(sid, {})[key] = val
                            return (200, {"ok": True})
                        if method == "GET" and path.startswith("/stores/") and path.endswith("/keys"):
                            parts = path.split("/")
                            sid = MOD.urllib.parse.unquote(parts[2])
                            # Simulate plain signed obs divergence (#2502): east only sees east obs keys.
                            if "obs_plain.west" in sid and segment == "east":
                                return (200, {"ok": True, "keys": []})
                            if "obs_plain.east" in sid and segment == "west":
                                return (200, {"ok": True, "keys": []})
                            return (
                                200,
                                {
                                    "ok": True,
                                    "keys": [{"key": k, "content_hash": v} for k, v in sorted(stores.get(sid, {}).items())],
                                },
                            )
                        if method == "GET" and path.startswith("/direct/receipts/"):
                            return (200, {"status": "delivered"})
                        return (200, {"ok": True})

                    node = TestKvStoreHardeningAndEvidence._make_node(name, agent_id, api_fn)
                    node.role = role
                    node.ns = ns
                    node.segment = segment
                    node.sentinel = sentinel
                    self.daemons[name] = node
                    return node

            def fake_wait_conv(
                nodes: list[object], store_ids: list[str], *, min_keys: int, timeout_s: float = 90.0
            ) -> tuple[bool, float]:
                conv_calls.append(min_keys)
                conv_store_ids_seen.append(list(store_ids))
                conv_timeouts_seen.append(timeout_s)
                total = sum(len(stores[sid]) for sid in store_ids)
                return (total >= min_keys), 1.25

            with (
                mock.patch.object(MOD, "ResilienceNetnsLab", FakeLab),
                mock.patch.object(MOD, "verify_lab_isolation"),
                mock.patch.object(runner, "sample_telemetry"),
                mock.patch.object(runner, "_wait_kv_convergence", side_effect=fake_wait_conv),
            ):
                if setup_create_500:
                    rc = runner.run()
                    summary = json.loads((root / "out" / "summary.json").read_text(encoding="utf-8"))
                else:
                    runner._run_r6()
                    rc = 0
                    summary = None

            events = [
                json.loads(line)
                for line in runner.events_jsonl.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            return {
                "rc": rc,
                "summary": summary,
                "metrics": dict(runner.metrics),
                "events": events,
                "policy_calls": policy_calls,
                "conv_calls": conv_calls,
                "conv_store_ids_seen": conv_store_ids_seen,
                "conv_timeouts_seen": conv_timeouts_seen,
                "west_keys": sorted(stores[west_sid].keys()),
                "east_keys": sorted(stores[east_sid].keys()),
                "sealed_store_ids": [west_sid, east_sid],
            }

    def test_r6_partition_put_500_records_infra_error_heals_and_continues(self) -> None:
        res = self._run_r6_partition_fault_case(
            fail_side="seed_w",
            fail_key="r6w_3",
            fail_resp=(500, {"error": "put_boom Authorization: Bearer super-secret-tok"}),
        )
        events = res["events"]
        assert isinstance(events, list)

        kv_err_events = [ev for ev in events if ev.get("event") == "partition_kv_write"]
        self.assertEqual(len(kv_err_events), 1)
        self.assertEqual(kv_err_events[0]["phase"], "c01_partition")
        self.assertEqual(kv_err_events[0]["outcome"], "INFRA_ERROR")
        detail = kv_err_events[0]["detail"]
        self.assertIn("http=500", detail["error"])
        self.assertIn("Authorization: Bearer <REDACTED>", detail["error"])
        self.assertNotIn("super-secret-tok", detail["error"])
        self.assertEqual(detail["written_pairs"], 2)
        self.assertEqual(detail["kv_seq"], 2)

        part_results = [ev for ev in events if ev.get("event") == "partition_result"]
        self.assertEqual([(ev["phase"], ev["outcome"]) for ev in part_results], [
            ("c01_partition", "INFRA_ERROR"),
            ("c02_partition", "ok"),
        ])

        self.assertEqual(
            res["policy_calls"],
            [
                {"partition": "symmetric"},
                {"partition": "none"},
                {"partition": "symmetric"},
                {"partition": "none"},
            ],
        )
        # Convergence wait skipped for c01_partition, called once for c02_partition with (2 + 5) * 2 = 14.
        self.assertEqual(res["conv_calls"], [14])
        self.assertEqual(res["conv_store_ids_seen"], [res["sealed_store_ids"]])
        self.assertTrue(all(t >= MOD.SEALED_KV_CONVERGENCE_MIN_TIMEOUT_S for t in res["conv_timeouts_seen"]))
        self.assertEqual(res["west_keys"], [f"r6w_{i}" for i in range(1, 8)])
        self.assertEqual(res["east_keys"], [f"r6e_{i}" for i in range(1, 8)])

        started = [ev["phase"] for ev in events if ev.get("event") == "window_start"]
        self.assertEqual(started, ["c01_partition", "c02_partition", "c02_quiet_tail"])
        metrics = res["metrics"]
        assert isinstance(metrics, dict)
        self.assertEqual(metrics["kv_store_policy"], "encrypted")
        self.assertEqual(metrics["kv_store_preset"], "private_secure")
        self.assertEqual(metrics["partition_total"], 2)
        self.assertEqual(metrics["partition_converged"], 1)
        plain_obs = metrics["plain_signed_kv_observation"]
        self.assertFalse(plain_obs["gating"])
        self.assertEqual(plain_obs["total"], 2)
        self.assertEqual(plain_obs["converged"], 0)

    def test_r6_partition_put_timeout_code_0_resyncs_kv_seq_heals_and_continues(self) -> None:
        # Pair 1 succeeds; pair 2 west succeeds then east times out (http=0).
        res = self._run_r6_partition_fault_case(
            fail_side="seed_e",
            fail_key="r6e_2",
            fail_resp=(0, {"ok": False, "timeout": True, "error": "subprocess_timeout"}),
        )
        events = res["events"]
        assert isinstance(events, list)

        kv_err_events = [ev for ev in events if ev.get("event") == "partition_kv_write"]
        self.assertEqual(len(kv_err_events), 1)
        self.assertEqual(kv_err_events[0]["phase"], "c01_partition")
        self.assertEqual(kv_err_events[0]["outcome"], "INFRA_ERROR")
        detail = kv_err_events[0]["detail"]
        self.assertIn("http=0", detail["error"])
        self.assertEqual(detail["written_pairs"], 1)
        self.assertEqual(detail["kv_seq"], 1)

        part_results = [ev for ev in events if ev.get("event") == "partition_result"]
        self.assertEqual([(ev["phase"], ev["outcome"]) for ev in part_results], [
            ("c01_partition", "INFRA_ERROR"),
            ("c02_partition", "ok"),
        ])

        self.assertEqual(
            res["policy_calls"],
            [
                {"partition": "symmetric"},
                {"partition": "none"},
                {"partition": "symmetric"},
                {"partition": "none"},
            ],
        )
        # c02_partition starts at seq 2 (overwriting r6w_2 and creating r6e_2) through 6 -> 12 total keys.
        self.assertEqual(res["conv_calls"], [12])
        self.assertEqual(res["west_keys"], [f"r6w_{i}" for i in range(1, 7)])
        self.assertEqual(res["east_keys"], [f"r6e_{i}" for i in range(1, 7)])

        started = [ev["phase"] for ev in events if ev.get("event") == "window_start"]
        self.assertEqual(started, ["c01_partition", "c02_partition", "c02_quiet_tail"])
        metrics = res["metrics"]
        assert isinstance(metrics, dict)
        self.assertEqual(metrics["partition_total"], 2)
        self.assertEqual(metrics["partition_converged"], 1)

    def test_r6_setup_dual_kv_stores_failure_still_aborts(self) -> None:
        res = self._run_r6_partition_fault_case(
            fail_side="seed_w",
            fail_key="r6w_1",
            fail_resp=(200, {"ok": True}),
            setup_create_500=True,
        )
        self.assertEqual(res["rc"], 2)
        summary = res["summary"]
        assert isinstance(summary, dict)
        self.assertEqual(summary["overall"], "INFRA_ERROR")
        events = res["events"]
        assert isinstance(events, list)
        self.assertEqual([ev for ev in events if ev.get("event") == "window_start"], [])


class TestDryRunEndToEnd(unittest.TestCase):
    def test_dry_run_subprocess_all_scenarios(self) -> None:
        for args, expected_scenario in (
            (["--scenario", "r0b", "--dry-run", "--duration-scale", "0.05"], "r0b"),
            (["r2", "--dry-run", "--duration-scale", "0.1"], "r2"),
            (["--scenario", "r6", "--dry-run", "--duration-scale", "0.05", "--cycles", "6", "--nodes", "16"], "r6"),
        ):
            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPT_PATH)] + args,
                text=True,
                capture_output=True,
                timeout=15.0,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
            doc = json.loads(proc.stdout)
            self.assertEqual(doc["scenario"], expected_scenario)
            self.assertEqual(doc["network_id"], f"x0x.resilience.{expected_scenario}")
            self.assertGreater(len(doc["windows"]), 0)
            if expected_scenario == "r2":
                self.assertEqual(doc["ant_quic_version"], "0.37.3")
                self.assertFalse(doc["stage4_remigration_supported"])
            if expected_scenario == "r6":
                self.assertAlmostEqual(doc["total_duration_s"], (3600.0 + 6 * 7200.0) * 0.05, places=2)


class TestR2HarnessFixes(unittest.TestCase):
    def _make_runner(self, tmp: str, scenario: str = "r2") -> MOD.ResilienceSoakRunner:
        out_dir = Path(tmp) / "out"
        fake_bin = Path(tmp) / "fake-x0xd"
        fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_bin.chmod(0o755)
        args = MOD.build_arg_parser().parse_args(
            [
                "--scenario",
                scenario,
                "--binary",
                str(fake_bin),
                "--out",
                str(out_dir),
                "--duration-scale",
                "0.001",
                "--sample-interval-secs",
                "60",
            ]
        )
        return MOD.ResilienceSoakRunner(args)

    def test_fail1_scenario_scoped_nat_hole_punch_allowlist(self) -> None:
        sample = (
            "2026-12-12T21:33:24.064890Z ERROR ant_quic::nat_traversal_api: "
            "NAT traversal failed for peer PeerId([208, 154, 100, 77, 27, 156, 97, 235, "
            "252, 24, 199, 186, 145, 171, 52, 231, 86, 108, 227, 84, 250, 3, 121, 151, "
            "46, 98, 91, 33, 26, 122, 229, 51]) after 3 attempts"
        )
        norm = MOD.normalize_error_class(sample)
        self.assertIn("PeerId([<N>,", norm)
        self.assertTrue(norm.endswith("after <N> attempts"), msg=f"normalized truncated: {norm!r}")

        al_r2 = MOD.load_error_allowlist(None, include_default=True, scenario="r2")
        al_r6 = MOD.load_error_allowlist(None, include_default=True, scenario="r6")
        al_r0b = MOD.load_error_allowlist(None, include_default=True, scenario="r0b")
        al_none = MOD.load_error_allowlist(None, include_default=True, scenario=None)
        al_disabled = MOD.load_error_allowlist(None, include_default=False, scenario="r2")

        for label, al in (("r2", al_r2), ("r6", al_r6)):
            self.assertTrue(any(p.search(sample) for _, p in al), msg=f"raw sample must match for {label}")
            self.assertTrue(any(p.search(norm) for _, p in al), msg=f"normalized sample must match for {label}")

        for label, al in (("r0b", al_r0b), ("none", al_none), ("disabled", al_disabled)):
            self.assertFalse(any(p.search(sample) for _, p in al), msg=f"raw sample must NOT match for {label}")
            self.assertFalse(any(p.search(norm) for _, p in al), msg=f"normalized sample must NOT match for {label}")

        other_nat_errors = (
            "2026-12-12T21:33:24Z ERROR ant_quic::nat_traversal_api: internal state machine panic",
            "2026-12-12T21:33:24Z ERROR ant_quic::nat_traversal_api: NAT traversal failed for peer PeerId([1, 2]) after 3 attempts: unexpected panic",
            "2026-12-12T21:33:24Z ERROR ant_quic::nat_traversal_api: NAT traversal failed for peer PeerId([bad]) after 3 attempts",
            "2026-12-12T21:33:24Z ERROR ant_quic::nat_traversal_api: failed to allocate relay socket",
        )
        for bad_line in other_nat_errors:
            bad_norm = MOD.normalize_error_class(bad_line)
            for label, al in (("r2", al_r2), ("r6", al_r6)):
                self.assertFalse(
                    any(p.search(bad_line) or p.search(bad_norm) for _, p in al),
                    msg=f"{label} allowlist must reject {bad_line!r}",
                )

        # Verify RESULT.md documents the scenario-scoped allowlist entry for r2/r6 only.
        base_summary = {
            "scenario": "r2",
            "overall": "PASS",
            "start_utc": "2026-12-12T00:00:00Z",
            "end_utc": "2026-12-12T01:00:00Z",
            "wall_clock_s": 3600.0,
            "default_allowlist_enabled": True,
            "checks": [],
        }
        self.assertIn("default:ant_quic_nat_hole_punch_exhausted", MOD.render_result_md(base_summary))
        self.assertNotIn(
            "default:ant_quic_nat_hole_punch_exhausted",
            MOD.render_result_md({**base_summary, "scenario": "r0b"}),
        )

    def test_fail2_render_daemon_config_enables_history_for_r2_and_r6_not_r0b(self) -> None:
        for sc, expected in (("r2", True), ("r2c", True), ("r6", True), ("r0b", False)):
            cfg = MOD.render_daemon_config(
                scenario=sc,
                data_dir=Path(f"/var/tmp/x0x/{sc}/data"),
                identity_dir=Path(f"/var/tmp/x0x/{sc}/id"),
                bind_address="0.0.0.0:5483",
                bootstrap_peers=["198.52.3.10:5483"],
            )
            parsed = tomllib.loads(cfg)
            self.assertIs(parsed["history"]["enabled"], expected, msg=f"scenario={sc}")

        # Explicit override still works.
        cfg_override = MOD.render_daemon_config(
            scenario="r0b",
            data_dir=Path("/var/tmp/x0x/r0b/data"),
            identity_dir=Path("/var/tmp/x0x/r0b/id"),
            bind_address="0.0.0.0:5483",
            bootstrap_peers=[],
            history_enabled=True,
        )
        self.assertIs(tomllib.loads(cfg_override)["history"]["enabled"], True)

    def test_fail2_wait_dm_v2_advert_checks_history_dm_diag_and_durable_probe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = self._make_runner(tmp, "r2")

            # Case 1: target reports [history] enabled=false -> fast fail.
            sender = mock.MagicMock(name="peer_a")
            sender.name = "peer_a"
            target = mock.MagicMock(name="peer_b")
            target.name = "peer_b"
            target.agent_id = "bb" * 32
            target.api_req_raw.return_value = (200, {"ok": True, "enabled": False})
            with self.assertRaises(MOD.AssertionFailure) as ctx:
                runner._wait_dm_v2_advert(sender, target, timeout_s=5.0, interval_s=0.01)
            self.assertIn("enabled=false", str(ctx.exception))

            # Case 2: /diagnostics/dm directly reports max_protocol_version >= 2.
            target.api_req_raw.return_value = (200, {"ok": True, "enabled": True})
            sender.dm_diag.return_value = {
                "per_peer_digest": {
                    "rows": [
                        {
                            "agent_id": target.agent_id,
                            "capability_record_state": "retained",
                            "base_advert": {"max_protocol_version": 2, "state": "fresh"},
                        }
                    ]
                }
            }
            info = runner._wait_dm_v2_advert(sender, target, timeout_s=5.0, interval_s=0.01)
            self.assertEqual(info["verified_via"], "dm_diag_max_protocol_version")

            # Case 3: /diagnostics/dm has retained advert without max_protocol_version ->
            # retries durable probe past 409 recipient_ack_semantics_unavailable until 200 ok.
            sender.dm_diag.return_value = {
                "per_peer_digest": {
                    "rows": [
                        {
                            "agent_id": target.agent_id,
                            "capability_record_state": "retained",
                            "base_advert": {"digest_support": True, "state": "fresh"},
                        }
                    ]
                }
            }
            probe_calls: list[dict[str, object]] = []

            def fake_sender_req(method: str, path: str, body: dict[str, object] | None = None, timeout: float = 15.0):
                if method == "POST" and path == "/direct/send":
                    assert body is not None
                    probe_calls.append(dict(body))
                    if len(probe_calls) == 1:
                        return 409, {"ok": False, "error": "recipient_ack_semantics_unavailable"}
                    return 200, {"ok": True, "path": "gossip_inbox"}
                return 200, {"ok": True}

            sender.api_req_raw.side_effect = fake_sender_req
            info2 = runner._wait_dm_v2_advert(sender, target, timeout_s=5.0, interval_s=0.01)
            self.assertEqual(info2["verified_via"], "durable_v2_probe")
            self.assertEqual(len(probe_calls), 2)
            self.assertTrue(probe_calls[0]["require_durable_app_ack"])
            self.assertFalse(probe_calls[0]["prefer_raw_quic_if_connected"])

    def test_fail2_cycle_b_window_outbox_enqueue_202_rel2_masque_and_receipt_recording(self) -> None:
        self.assertGreaterEqual(MOD.CYCLE_B_OUTBOX_POLL_TIMEOUT_S, 90.0)
        with tempfile.TemporaryDirectory() as tmp:
            runner = self._make_runner(tmp, "r2")
            lab = mock.MagicMock()
            da = mock.MagicMock()
            da.name = "peer_a"
            da.agent_id = "aa" * 32
            db = mock.MagicMock()
            db.name = "peer_b"
            db.agent_id = "bb" * 32
            rel1 = mock.MagicMock()
            rel1.name = "rel1"
            rel1.offline = False
            rel2 = mock.MagicMock()
            rel2.name = "rel2"

            # rel1 precondition sees bytes_forwarded jump from 100 -> 600.
            rel1_bytes = iter([100, 600])
            rel1.api_req_raw.side_effect = lambda *_a, **_k: (200, {"relay": {"bytes_forwarded": next(rel1_bytes)}})
            # rel2 sees bytes_forwarded jump from 200 -> 1200 after failover.
            rel2_bytes = iter([200, 1200])
            rel2.api_req_raw.side_effect = lambda *_a, **_k: (200, {"relay": {"bytes_forwarded": next(rel2_bytes)}})

            send_bodies: list[dict[str, object]] = []
            probe_replies = iter(
                [
                    (200, {"ok": True, "path": "gossip_inbox"}),  # must NOT pass rel2 MASQUE check
                    (200, {"ok": True, "path": "raw_quic_acked"}),
                ]
            )
            receipt_replies = iter(
                [
                    (200, {"status": "queued"}),
                    (200, {"status": "delivered"}),
                ]
            )

            def da_req(method: str, path: str, body: dict[str, object] | None = None, timeout: float = 15.0):
                if method == "POST" and path == "/direct/send":
                    assert body is not None
                    send_bodies.append(dict(body))
                    if "deliver_until_ms" in body:
                        return 202, {"ok": True, "outcome": "queued", "logical_id": body["logical_id"]}
                    payload = str(body.get("payload", ""))
                    # Precondition probe vs Cycle B failover probe:
                    if len(send_bodies) == 1:
                        return 200, {"ok": True, "path": "raw_quic_acked"}
                    return next(probe_replies)
                if method == "GET" and path.startswith("/direct/receipts/"):
                    return next(receipt_replies)
                return 200, {"ok": True}

            da.api_req_raw.side_effect = da_req
            bg_blackout = threading.Event()
            win = {"name": "cycle_b_01", "params": {"fault_mode": "nft_blackhole"}}
            res = runner._run_r2_cycle_b_window(
                lab,
                win,
                wan_a="198.52.4.10",
                wan_b="198.52.5.10",
                rel1_ip="198.52.3.10",
                da=da,
                db=db,
                rel1=rel1,
                rel2=rel2,
                bg_blackout=bg_blackout,
                failover_timeout_s=5.0,
                outbox_poll_timeout_s=5.0,
                outbox_poll_interval_s=0.01,
            )
            self.assertFalse(bg_blackout.is_set())
            self.assertTrue(res["failover_ok"])
            self.assertTrue(res["outbox_settled"])
            self.assertEqual(res["rel2_bytes_delta"], 1000)
            self.assertEqual(res["last_receipt_status"], "delivered")
            self.assertEqual(res["probe_paths"], ["gossip_inbox", "raw_quic_acked"])
            # Failover probes must send stop_fallback_on_raw_error=True.
            failover_sends = [b for b in send_bodies[2:] if "deliver_until_ms" not in b]
            self.assertEqual(len(failover_sends), 2)
            self.assertTrue(all(b.get("stop_fallback_on_raw_error") is True for b in failover_sends))

            events = [json.loads(ln) for ln in runner.events_jsonl.read_text(encoding="utf-8").splitlines() if ln]
            fo_ev = next(ev for ev in events if ev["event"] == "cycle_b_failover")
            self.assertEqual(fo_ev["outcome"], "PASS")
            self.assertEqual(fo_ev["detail"]["path"], "raw_quic_acked")
            self.assertEqual(fo_ev["detail"]["probe_paths"], ["gossip_inbox", "raw_quic_acked"])
            self.assertEqual(fo_ev["detail"]["rel2_bytes_delta"], 1000)
            self.assertEqual(fo_ev["detail"]["outbox_enqueue_http"], 202)
            self.assertEqual(fo_ev["detail"]["outbox_enqueue_outcome"], "queued")
            self.assertEqual(fo_ev["detail"]["last_receipt_status"], "delivered")

    def test_fail2_cycle_b_window_rejects_zero_rel2_bytes_and_bad_enqueue_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = self._make_runner(tmp, "r2")
            lab = mock.MagicMock()
            da = mock.MagicMock()
            da.name = "peer_a"
            da.agent_id = "aa" * 32
            db = mock.MagicMock()
            db.name = "peer_b"
            db.agent_id = "bb" * 32
            rel1 = mock.MagicMock()
            rel1.name = "rel1"
            rel1.offline = False
            rel2 = mock.MagicMock()
            rel2.name = "rel2"

            # Subcase A: probe succeeds raw_quic_acked, but rel2_bytes_delta == 0 -> FAIL.
            rel1_bytes = iter([100, 600])
            rel1.api_req_raw.side_effect = lambda *_a, **_k: (200, {"relay": {"bytes_forwarded": next(rel1_bytes)}})
            rel2.api_req_raw.side_effect = lambda *_a, **_k: (200, {"relay": {"bytes_forwarded": 500}})

            def da_req_zero(_method: str, path: str, body: dict[str, object] | None = None, timeout: float = 15.0):
                if path == "/direct/send" and body and "deliver_until_ms" in body:
                    return 202, {"ok": True, "outcome": "queued"}
                if path == "/direct/send":
                    return 200, {"ok": True, "path": "raw_quic_acked"}
                if path.startswith("/direct/receipts/"):
                    return 200, {"status": "queued"}
                return 200, {"ok": True}

            da.api_req_raw.side_effect = da_req_zero
            res_zero = runner._run_r2_cycle_b_window(
                lab,
                {"name": "cycle_b_02", "params": {"fault_mode": "nft_blackhole"}},
                wan_a="198.52.4.10",
                wan_b="198.52.5.10",
                rel1_ip="198.52.3.10",
                da=da,
                db=db,
                rel1=rel1,
                rel2=rel2,
                bg_blackout=threading.Event(),
                failover_timeout_s=2.0,
                outbox_poll_timeout_s=0.05,
                outbox_poll_interval_s=0.01,
            )
            self.assertFalse(res_zero["failover_ok"])
            self.assertEqual(res_zero["rel2_bytes_delta"], 0)
            self.assertEqual(res_zero["last_receipt_status"], "queued")
            self.assertFalse(res_zero["outbox_settled"])

            # Subcase B: enqueue returns 409 instead of 202 queued -> FAIL, rel1 still restarted.
            rel1_bytes2 = iter([100, 600])
            rel1.api_req_raw.side_effect = lambda *_a, **_k: (200, {"relay": {"bytes_forwarded": next(rel1_bytes2)}})
            da.api_req_raw.side_effect = lambda _m, p, b=None, **_k: (
                (409, {"ok": False, "error": "recipient_ack_semantics_unavailable"})
                if (p == "/direct/send" and b and "deliver_until_ms" in b)
                else (200, {"ok": True, "path": "raw_quic_acked"})
            )
            bg_blackout = threading.Event()
            with mock.patch.object(runner, "_safe_restart", return_value=(True, 1.2)) as mock_restart:
                res_enq = runner._run_r2_cycle_b_window(
                    lab,
                    {"name": "cycle_b_03", "params": {"fault_mode": "sigkill"}},
                    wan_a="198.52.4.10",
                    wan_b="198.52.5.10",
                    rel1_ip="198.52.3.10",
                    da=da,
                    db=db,
                    rel1=rel1,
                    rel2=rel2,
                    bg_blackout=bg_blackout,
                    failover_timeout_s=2.0,
                    outbox_poll_timeout_s=0.05,
                    outbox_poll_interval_s=0.01,
                )
            self.assertFalse(bg_blackout.is_set())
            self.assertTrue(mock_restart.called)
            self.assertFalse(res_enq["failover_ok"])
            self.assertEqual(res_enq["last_receipt_status"], "enqueue_failed_http_409")

    def test_fail3_send_dm_timed_options_and_dm_diag_agent_query(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = self._make_runner(tmp, "r2")
            calls: list[tuple[str, str, dict[str, object] | None, float]] = []
            sender = mock.MagicMock()
            target = mock.MagicMock()
            target.agent_id = "cc" * 32

            def fake_req(method: str, path: str, body: dict[str, object] | None = None, timeout: float = 15.0):
                calls.append((method, path, dict(body) if body else None, timeout))
                return 200, {"ok": True, "path": "relayed"}

            sender.api_req_raw.side_effect = fake_req
            ok1, _, p1 = runner._send_dm_timed(sender, target, "m1", ack_ms=4000)
            self.assertTrue(ok1)
            self.assertEqual(p1, "relayed")
            self.assertNotIn("stop_fallback_on_raw_error", calls[0][2] or {})
            self.assertEqual(calls[0][3], 12.0)

            x7_budget = MOD.NAT.x7_send_dm_budget(4000)
            self.assertGreaterEqual(x7_budget, 65.0)
            ok2, _, p2 = runner._send_dm_timed(
                sender,
                target,
                "m2",
                ack_ms=4000,
                stop_fallback_on_raw_error=True,
                timeout_s=x7_budget,
            )
            self.assertTrue(ok2)
            self.assertEqual(p2, "relayed")
            assert calls[1][2] is not None
            self.assertIs(calls[1][2]["stop_fallback_on_raw_error"], True)
            self.assertGreaterEqual(calls[1][3], 65.0)

            # Verify ResilienceDaemon.dm_diag passes ?agent=... for NAT._wait_dm_capability_retained.
            d = object.__new__(MOD.ResilienceDaemon)
            d.api_req_raw = mock.MagicMock(return_value=(200, {"ok": True}))  # type: ignore[method-assign]
            d.dm_diag("deadbeef")
            d.api_req_raw.assert_called_once_with("GET", "/diagnostics/dm?agent=deadbeef", timeout=10.0)

    def test_fail3_cycle_c_x7_setup_send_body_paths_and_log_archives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = self._make_runner(tmp, "r2")
            # Keep 2 Cycle C windows with 0s hold so the test runs instantaneously.
            runner.schedule["windows"] = [
                {"name": "cycle_c_01", "kind": "r2_cycle_c", "duration_s": 0.0, "params": {}},
                {"name": "cycle_c_02", "kind": "r2_cycle_c", "duration_s": 0.0, "params": {}},
            ]
            started_cfgs: dict[str, dict[str, object]] = {}
            send_calls: list[tuple[dict[str, object], float]] = []
            policy_calls: list[object] = []
            events_order: list[str] = []

            class FakeCycleCDaemon:
                def __init__(self, name: str, agent_id: str, machine_id: str, log_path: Path) -> None:
                    self.name = name
                    self.agent_id = agent_id
                    self.machine_id = machine_id
                    self.log_path = log_path
                    self.log_path.parent.mkdir(parents=True, exist_ok=True)
                    self.log_path.write_text(f"2026-12-12T22:00:00Z INFO {name}: cycle c evidence line\n", encoding="utf-8")

                def wait_ready(self) -> None:
                    events_order.append(f"wait_ready:{self.name}")

                def diag(self) -> dict[str, object]:
                    return {
                        "per_peer_transport": [
                            {"peer_id": "11" * 32, "connected": True, "generation": 1},
                            {"peer_id": "22" * 32, "connected": True, "generation": 1},
                        ]
                    }

                def read_new_log_lines(self) -> list[str]:
                    return []

                def api_req_raw(self, method: str, path: str, body: dict[str, object] | None = None, timeout: float = 15.0):
                    if method == "POST" and path == "/direct/send":
                        assert body is not None
                        send_calls.append((dict(body), timeout))
                        return next(reply_iter)
                    return 200, {"ok": True}

            # Window 1: 2 direct failures -> relayed; then direct recovers with raw_quic_acked -> PASS.
            # Window 2: 5x gossip_inbox (must NOT count as relayed) -> then direct returns gossip_inbox (must NOT count as direct) -> FAIL.
            reply_iter = iter(
                [
                    (504, {"ok": False, "error": "timeout"}),
                    (504, {"ok": False, "error": "timeout"}),
                    (200, {"ok": True, "path": "relayed"}),
                    (200, {"ok": True, "path": "raw_quic_acked"}),
                    (200, {"ok": True, "path": "gossip_inbox"}),
                    (200, {"ok": True, "path": "gossip_inbox"}),
                    (200, {"ok": True, "path": "gossip_inbox"}),
                    (200, {"ok": True, "path": "gossip_inbox"}),
                    (200, {"ok": True, "path": "gossip_inbox"}),
                    (200, {"ok": True, "path": "gossip_inbox"}),
                ]
            )

            created_daemons: list[FakeCycleCDaemon] = []

            class FakeCycleCLab:
                def __init__(self, scenario: str, binary: Path, out_dir: Path, **_kw: object) -> None:
                    self.scenario = scenario
                    self.out_dir = out_dir
                    self.namespaces: dict[str, object] = {}
                    self.wan_core_namespaces: set[str] = set()
                    self.daemons: list[FakeCycleCDaemon] = []

                def __enter__(self) -> FakeCycleCLab:
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

                def add_ns(self, name: str) -> str:
                    return f"ns_{name}"

                def enable_forwarding(self, *_a: object, **_k: object) -> None:
                    return None

                def add_wan_host(self, _wan: str, name: str, _oct: int) -> tuple[str, str, None]:
                    return f"ns_{name}", "198.52.8.10", None

                def add_nat_peer_slot(self, _wan: str, name: str, *_a: object, **_k: object) -> tuple[str, str, str, None]:
                    ip = "198.52.4.10" if name == "ca" else "198.52.5.10"
                    return f"r_{name}", f"ns_{name}", ip, None

                def set_bridge_policy(self, **kw: object) -> None:
                    policy_calls.append(kw)
                    events_order.append(f"policy:{'block' if kw.get('direct_block_pair') else 'clear'}")

                def start_resilience_daemon(self, name: str, _role: str, _ns: str, **kw: object) -> FakeCycleCDaemon:
                    started_cfgs[name] = dict(kw)
                    events_order.append(f"start:{name}:wait_ready={kw.get('wait_ready', True)}")
                    ids = {
                        "charlie": ("00" * 32, "00" * 32),
                        "pr_a": ("aa" * 32, "11" * 32),
                        "pr_b": ("bb" * 32, "22" * 32),
                    }
                    aid, mid = ids[name]
                    d = FakeCycleCDaemon(name, aid, mid, self.out_dir / "logs" / f"{name}.log")
                    self.daemons.append(d)
                    created_daemons.append(d)
                    return d

            cap_waits: list[tuple[str, str]] = []
            discover_waits: list[tuple[str, str]] = []

            with (
                mock.patch.object(MOD, "ResilienceNetnsLab", FakeCycleCLab),
                mock.patch.object(MOD, "verify_lab_isolation"),
                mock.patch.object(runner, "sample_telemetry"),
                mock.patch.object(
                    MOD.NAT,
                    "_wait_gossip_discover",
                    side_effect=lambda s, t, **_k: discover_waits.append((s.name, t.name)),
                ),
                mock.patch.object(
                    MOD.NAT,
                    "_wait_dm_capability_retained",
                    side_effect=lambda s, t, **_k: cap_waits.append((s.name, t.name)),
                ),
            ):
                status, detail = runner._run_r2_cycle_c()

            self.assertEqual(status, "FAIL")
            self.assertEqual(detail, "1/2 PeerRelay 0x11 cycles ok")

            # Verify fail_window_ms in charlie and pr_a/pr_b configs.
            for node_name in ("charlie", "pr_a", "pr_b"):
                pr_cfg = started_cfgs[node_name]["peer_relay"]
                assert isinstance(pr_cfg, dict)
                self.assertEqual(pr_cfg["fail_window_ms"], MOD.NAT.X7_PEER_RELAY_FAIL_WINDOW_MS)

            # Verify direct block precedes pr_a/pr_b boot and X7 readiness waits ran.
            self.assertLess(events_order.index("policy:block"), events_order.index("start:pr_a:wait_ready=False"))
            self.assertEqual(cap_waits, [("pr_a", "pr_b")])
            self.assertIn(("pr_a", "charlie"), discover_waits)
            self.assertIn(("charlie", "pr_b"), discover_waits)

            # Every Cycle C send must pass stop_fallback_on_raw_error=True and >= 65s HTTP budget.
            self.assertEqual(len(send_calls), 10)
            for body, timeout in send_calls:
                self.assertIs(body.get("stop_fallback_on_raw_error"), True)
                self.assertGreaterEqual(timeout, 65.0)

            # Verify event details record per-attempt paths and reject gossip_inbox for both relayed and direct.
            events = [json.loads(ln) for ln in runner.events_jsonl.read_text(encoding="utf-8").splitlines() if ln]
            cc_events = [ev for ev in events if ev["event"] == "cycle_c"]
            self.assertEqual(len(cc_events), 2)
            self.assertEqual(cc_events[0]["outcome"], "PASS")
            self.assertTrue(cc_events[0]["detail"]["relayed"])
            self.assertTrue(cc_events[0]["detail"]["direct"])
            self.assertEqual(cc_events[0]["detail"]["relayed_paths"], ["timeout", "timeout", "relayed"])
            self.assertEqual(cc_events[0]["detail"]["direct_path"], "raw_quic_acked")
            self.assertEqual(cc_events[1]["outcome"], "FAIL")
            self.assertFalse(cc_events[1]["detail"]["relayed"])
            self.assertFalse(cc_events[1]["detail"]["direct"])
            self.assertEqual(cc_events[1]["detail"]["relayed_paths"], ["gossip_inbox"] * 5)
            self.assertEqual(cc_events[1]["detail"]["direct_path"], "gossip_inbox")

            # Verify Cycle C logs were rotated into log_archives/ AND NOT truncated in logs/.
            archives = sorted((runner.out_dir / "log_archives").glob("*.log.gz"))
            self.assertEqual(len(archives), 3)
            for d in created_daemons:
                self.assertGreater(d.log_path.stat().st_size, 0, msg=f"{d.log_path} must not be truncated")
            md = MOD.render_result_md(
                {
                    "scenario": "r2",
                    "overall": "PASS",
                    "start_utc": "2026-12-12T00:00:00Z",
                    "end_utc": "2026-12-12T02:00:00Z",
                    "wall_clock_s": 7200.0,
                    "log_archives_dir": str(runner.rotator.archive_dir),
                    "log_archives_files": [p.name for p in archives],
                    "checks": [],
                }
            )
            self.assertIn("log_archives", md)
            self.assertIn(str(runner.rotator.archive_dir), md)

    def test_raw_only_failover_probes_pass_x6_stage5_dm_timeout(self) -> None:
        min_timeout = MOD.NAT.X6_STAGE5_DM_TIMEOUT_S
        self.assertGreaterEqual(min_timeout, 20.0)

        with tempfile.TemporaryDirectory() as tmp:
            # 1) _verify_rel1_relay_precondition + _run_r2_cycle_b_window.
            runner_r2 = self._make_runner(tmp, "r2")
            lab = mock.MagicMock()
            da = mock.MagicMock()
            da.name = "peer_a"
            da.agent_id = "aa" * 32
            db = mock.MagicMock()
            db.name = "peer_b"
            db.agent_id = "bb" * 32
            rel1 = mock.MagicMock()
            rel1.name = "rel1"
            rel1.offline = False
            rel2 = mock.MagicMock()
            rel2.name = "rel2"

            rel1_bytes = iter([100, 700])
            rel1.api_req_raw.side_effect = lambda *_a, **_k: (200, {"relay": {"bytes_forwarded": next(rel1_bytes)}})
            rel2_bytes = iter([200, 900])
            rel2.api_req_raw.side_effect = lambda *_a, **_k: (200, {"relay": {"bytes_forwarded": next(rel2_bytes)}})

            r2_raw_probe_timeouts: list[float] = []

            def da_req(method: str, path: str, body: dict[str, object] | None = None, timeout: float = 15.0):
                if method == "POST" and path == "/direct/send":
                    assert body is not None
                    if "deliver_until_ms" in body:
                        return 202, {"ok": True, "outcome": "queued", "logical_id": body["logical_id"]}
                    self.assertIs(body.get("stop_fallback_on_raw_error"), True)
                    r2_raw_probe_timeouts.append(timeout)
                    return 200, {"ok": True, "path": "raw_quic_acked"}
                if method == "GET" and path.startswith("/direct/receipts/"):
                    return 200, {"status": "delivered"}
                return 200, {"ok": True}

            da.api_req_raw.side_effect = da_req
            res = runner_r2._run_r2_cycle_b_window(
                lab,
                {"name": "cycle_b_01", "params": {"fault_mode": "nft_blackhole"}},
                wan_a="198.52.4.10",
                wan_b="198.52.5.10",
                rel1_ip="198.52.3.10",
                da=da,
                db=db,
                rel1=rel1,
                rel2=rel2,
                bg_blackout=threading.Event(),
                failover_timeout_s=5.0,
                outbox_poll_timeout_s=5.0,
                outbox_poll_interval_s=0.01,
            )
            self.assertTrue(res["failover_ok"])
            # 1 precondition probe + 1 failover probe.
            self.assertEqual(len(r2_raw_probe_timeouts), 2)
            for t in r2_raw_probe_timeouts:
                self.assertGreaterEqual(t, min_timeout)

        with tempfile.TemporaryDirectory() as tmp:
            # 2) R6 r6_rel1_sigkill precondition + failover probes.
            root = Path(tmp)
            fake_bin = root / "x0xd"
            fake_bin.write_text("#!/bin/sh\necho 'x0xd 0.63.1'\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            args = MOD.build_arg_parser().parse_args(
                ["r6", "--binary", str(fake_bin), "--out", str(root / "out"), "--nodes", "6", "--cycles", "1"]
            )
            args.scenario = "r6"
            runner_r6 = MOD.ResilienceSoakRunner(args)
            runner_r6.schedule["windows"] = [
                {
                    "index": 0,
                    "name": "c01_rel1_sigkill",
                    "kind": "r6_rel1_sigkill",
                    "cycle": 1,
                    "start_s": 0.0,
                    "end_s": 0.0,
                    "duration_s": 0.0,
                    "params": {"restart_after_s": 0.0},
                },
            ]

            r6_raw_probe_timeouts: list[float] = []
            rel1_bytes_r6 = iter([100, 600])

            class FakeR6Lab:
                def __init__(self, *_a: object, **_kw: object) -> None:
                    self.namespaces: list[str] = []
                    self.wan_core_namespaces: set[str] = set()
                    self.daemons: dict[str, object] = {}

                def __enter__(self) -> FakeR6Lab:
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

                def build_two_segment_wan(self, mtu: int = 1500) -> dict[str, str]:
                    return {"wan_west": "wan_w", "wan_bridge": "wan_br", "wan_east": "wan_e"}

                def add_wan_host(
                    self, _w: str, name: str, octet: int, enable_v6: bool = False, **_kw: object
                ) -> tuple[str, str, str | None]:
                    ns = f"ns_{name}"
                    self.namespaces.append(ns)
                    return ns, f"198.52.10.{octet}", ("3fff:100::10" if enable_v6 else None)

                def set_netem_impaired(self, *_a: object, **_kw: object) -> None:
                    return None

                def set_bridge_mtu(self, *_a: object, **_kw: object) -> None:
                    return None

                def set_bridge_policy(self, **_kw: object) -> None:
                    return None

                def start_resilience_daemon(
                    self, name: str, role: str, ns: str, *, segment: str = "west", sentinel: bool = False, **_kw: object
                ) -> object:
                    def api_fn(
                        method: str, path: str, body: dict[str, object] | None = None, timeout: float = 15.0
                    ) -> tuple[int, dict[str, object]]:
                        if name == "rel1" and method == "GET" and path == "/diagnostics/connectivity":
                            return 200, {"relay": {"bytes_forwarded": next(rel1_bytes_r6, 600)}}
                        if name == "seed_w" and method == "POST" and path == "/direct/send":
                            assert body is not None
                            if body.get("stop_fallback_on_raw_error") is True:
                                r6_raw_probe_timeouts.append(timeout)
                            return 200, {"ok": True, "path": "raw_quic_acked"}
                        return 200, {"ok": True}

                    node = TestKvStoreHardeningAndEvidence._make_node(name, f"ag_{name}", api_fn)
                    node.role = role
                    node.ns = ns
                    node.segment = segment
                    node.sentinel = sentinel
                    node.kill_sigkill = mock.MagicMock()
                    self.daemons[name] = node
                    return node

            with (
                mock.patch.object(MOD, "ResilienceNetnsLab", FakeR6Lab),
                mock.patch.object(MOD, "verify_lab_isolation"),
                mock.patch.object(runner_r6, "sample_telemetry"),
                mock.patch.object(runner_r6, "_setup_dual_kv_stores", return_value=["kv_w", "kv_e"]),
                mock.patch.object(runner_r6, "_setup_plain_signed_obs_stores", return_value=(["obs_w", "obs_e"], None)),
                mock.patch.object(runner_r6, "_safe_restart", return_value=(True, 1.0)),
                mock.patch.object(runner_r6, "_archive_lab_logs_preserve_active"),
            ):
                runner_r6._run_r6()

            self.assertEqual(len(r6_raw_probe_timeouts), 2)
            for t in r6_raw_probe_timeouts:
                self.assertGreaterEqual(t, min_timeout)
            self.assertEqual(runner_r6.metrics["rel1_kill_passed"], 1)
            self.assertEqual(runner_r6.metrics["rel1_kill_total"], 1)

    def test_cycle_c_setup_assertion_failure_returns_fail_archives_logs_and_preserves_r2_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = self._make_runner(tmp, "r2")
            runner.schedule["windows"] = [
                {"name": "cycle_c_01", "kind": "r2_cycle_c", "duration_s": 0.0, "params": {}},
            ]
            created_daemons: list[object] = []

            class FakeCycleCSetupFailDaemon:
                def __init__(self, name: str, agent_id: str, machine_id: str, log_path: Path) -> None:
                    self.name = name
                    self.agent_id = agent_id
                    self.machine_id = machine_id
                    self.log_path = log_path
                    self.log_path.parent.mkdir(parents=True, exist_ok=True)
                    self.log_path.write_text(f"2026-12-12T22:00:00Z INFO {name}: setup log line\n", encoding="utf-8")

                def wait_ready(self) -> None:
                    return None

                def diag(self) -> dict[str, object]:
                    return {
                        "per_peer_transport": [
                            {"peer_id": "11" * 32, "connected": True, "generation": 1},
                            {"peer_id": "22" * 32, "connected": True, "generation": 1},
                        ]
                    }

                def read_new_log_lines(self) -> list[str]:
                    return []

            class FakeCycleCSetupFailLab:
                def __init__(self, scenario: str, binary: Path, out_dir: Path, **_kw: object) -> None:
                    self.scenario = scenario
                    self.out_dir = out_dir
                    self.namespaces: dict[str, object] = {}
                    self.wan_core_namespaces: set[str] = set()
                    self.daemons: list[FakeCycleCSetupFailDaemon] = []

                def __enter__(self) -> FakeCycleCSetupFailLab:
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

                def add_ns(self, name: str) -> str:
                    return f"ns_{name}"

                def enable_forwarding(self, *_a: object, **_k: object) -> None:
                    return None

                def add_wan_host(self, _wan: str, name: str, _oct: int) -> tuple[str, str, None]:
                    return f"ns_{name}", "198.52.8.10", None

                def add_nat_peer_slot(self, _wan: str, name: str, *_a: object, **_k: object) -> tuple[str, str, str, None]:
                    ip = "198.52.4.10" if name == "ca" else "198.52.5.10"
                    return f"r_{name}", f"ns_{name}", ip, None

                def set_bridge_policy(self, **_kw: object) -> None:
                    return None

                def start_resilience_daemon(self, name: str, _role: str, _ns: str, **_kw: object) -> FakeCycleCSetupFailDaemon:
                    ids = {
                        "charlie": ("00" * 32, "00" * 32),
                        "pr_a": ("aa" * 32, "11" * 32),
                        "pr_b": ("bb" * 32, "22" * 32),
                    }
                    aid, mid = ids[name]
                    d = FakeCycleCSetupFailDaemon(name, aid, mid, self.out_dir / "logs" / f"{name}.log")
                    self.daemons.append(d)
                    created_daemons.append(d)
                    return d

            with (
                mock.patch.object(MOD, "ResilienceNetnsLab", FakeCycleCSetupFailLab),
                mock.patch.object(MOD, "verify_lab_isolation"),
                mock.patch.object(MOD.NAT, "_wait_gossip_discover"),
                mock.patch.object(
                    MOD.NAT,
                    "_wait_dm_capability_retained",
                    side_effect=MOD.AssertionFailure(
                        "dm capability advert timed out Authorization: Bearer secret-cycle-c-tok"
                    ),
                ),
            ):
                status, detail = runner._run_r2_cycle_c()

            self.assertEqual(status, "FAIL")
            self.assertEqual(
                detail,
                "setup failed: dm capability advert timed out Authorization: Bearer <REDACTED>",
            )
            self.assertNotIn("secret-cycle-c-tok", detail)

            events = [json.loads(ln) for ln in runner.events_jsonl.read_text(encoding="utf-8").splitlines() if ln]
            setup_evs = [ev for ev in events if ev["event"] == "cycle_c_setup"]
            self.assertEqual(len(setup_evs), 1)
            self.assertEqual(setup_evs[0]["phase"], "r2_cycle_c")
            self.assertEqual(setup_evs[0]["target"], "peer_relay")
            self.assertEqual(setup_evs[0]["outcome"], "FAIL")
            self.assertIn("Authorization: Bearer <REDACTED>", str(setup_evs[0]["detail"]))
            self.assertNotIn("secret-cycle-c-tok", str(setup_evs[0]["detail"]))

            # Logs are still archived without truncating active log files.
            archives = sorted((runner.out_dir / "log_archives").glob("*.log.gz"))
            self.assertEqual(len(archives), 3)
            for d in created_daemons:
                self.assertGreater(d.log_path.stat().st_size, 0)

            # Verify R2 gates preserve Cycle A/B PASS while failing only r2_cycle_c (not INFRA_ERROR).
            r2_metrics = {
                "isolation_verified": True,
                "unexpected_exits": 0,
                "panic_lines": 0,
                "sqlite_errors": 0,
                "agent_id_drifts": 0,
                "unallowlisted_error_classes": 0,
                "cycle_a_passed": 6,
                "cycle_a_total": 6,
                "cycle_a_product_failures": 0,
                "cycle_a_generation_preserved": True,
                "cycle_a_failover_p95_s": 1.2,
                "cycle_a_stage4_status": "SKIP",
                "cycle_a_stage4_detail": MOD.STAGE4_SKIP_REASON,
                "cycle_b_passed": 6,
                "cycle_b_total": 6,
                "cycle_b_failover_max_s": 12.0,
                "cycle_b_dm_pct": 100.0,
                "cycle_b_outbox_pct": 100.0,
                "cycle_c_status": status,
                "cycle_c_detail": detail,
                "max_rss_mb": 120.0,
                "rss_slope_mb_per_h": 0.5,
            }
            checks, overall = MOD.evaluate_gates("r2", r2_metrics)
            self.assertEqual(overall, "FAIL")
            by_id = {c["id"]: c for c in checks}
            self.assertEqual(by_id["r2_cycle_a"]["status"], "PASS")
            self.assertEqual(by_id["r2_cycle_b"]["status"], "PASS")
            self.assertEqual(by_id["r2_cycle_c"]["status"], "FAIL")
            self.assertEqual(by_id["r2_cycle_c"]["observed"], detail)

            # InfraError (e.g. isolation violation) in Cycle C setup must still propagate.
            with (
                mock.patch.object(MOD, "ResilienceNetnsLab", FakeCycleCSetupFailLab),
                mock.patch.object(MOD, "verify_lab_isolation", side_effect=MOD.InfraError("isolation leaked")),
            ):
                with self.assertRaises(MOD.InfraError):
                    runner._run_r2_cycle_c()


if __name__ == "__main__":
    unittest.main()
