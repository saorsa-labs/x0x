#!/usr/bin/env python3
"""Offline unit tests for scripts/ci/resilience-netns-soak.py (no root, no daemons)."""

from __future__ import annotations

import gzip
import importlib.util
import json
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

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

        # 9-cycle check + duration-scale compression
        sched9 = MOD.build_schedule("r6", duration_scale=0.05, warmup_secs=3600, cycles=9, nodes=10)
        self.assertEqual(sched9["nodes"], 10)
        asym_cycles = [w["cycle"] for w in sched9["windows"] if w["kind"] == "r6_partition" and w["params"]["cut_mode"] == "asymmetric_w2e"]
        self.assertEqual(asym_cycles, [3, 6, 9])
        self.assertAlmostEqual(sched9["warmup_secs"], 180.0, places=3)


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
            "clean_gossip_pct": 99.9,
            "clean_dm_pct": 99.6,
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
            "pmtu_recovered": 6,
            "pmtu_total": 6,
            "pmtu_recovery_max_s": 14.0,
            "clean_bandwidth_mib_per_node_h": 4.2,
        }

    def test_r6_gates_pass_with_no_baseline(self) -> None:
        checks, overall = MOD.evaluate_gates("r6", self._r6_passing_metrics(), baseline=None)
        self.assertEqual(overall, "PASS")
        by_id = {c["id"]: c for c in checks}
        self.assertEqual(by_id["bandwidth_vs_baseline"]["status"], "no-baseline")
        self.assertEqual(by_id["convergence_vs_baseline"]["status"], "no-baseline")
        self.assertTrue(by_id["bandwidth_vs_baseline"]["passed"])
        self.assertTrue(by_id["convergence_vs_baseline"]["passed"])

    def test_r6_gates_fail_on_anon_slope_ratio_and_baseline_regression(self) -> None:
        m = self._r6_passing_metrics()
        m["sentinel_max_trailing4h_anon_slope_mb_per_h"] = 2.4
        m["sentinel_max_final_over_t60"] = 1.45
        m["clean_bandwidth_mib_per_node_h"] = 12.0
        baseline = {"bytes_per_node_per_hour": {"leaf": 5.0}, "convergence_s": {"p95": 8.0}}
        checks, overall = MOD.evaluate_gates("r6", m, baseline=baseline)
        self.assertEqual(overall, "FAIL")
        by_id = {c["id"]: c for c in checks}
        self.assertEqual(by_id["sentinel_trailing4h_anon_slope"]["status"], "FAIL")
        self.assertEqual(by_id["sentinel_rss_ratio_t60"]["status"], "FAIL")
        self.assertEqual(by_id["bandwidth_vs_baseline"]["status"], "FAIL")
        self.assertEqual(by_id["convergence_vs_baseline"]["status"], "PASS")  # 12.5 <= max(10, 13)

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
            "cycle_c_status": "SKIP",
            "cycle_c_detail": "binary lacks peer_relay support",
            "bandwidth_mib_per_node_h": 3.0,
        }
        checks, overall = MOD.evaluate_gates("r2", m, baseline=None)
        self.assertEqual(overall, "PASS")
        by_id = {c["id"]: c for c in checks}
        self.assertEqual(by_id["r2_cycle_a"]["status"], "PASS")
        self.assertEqual(by_id["r2_cycle_a_stage4"]["status"], "SKIP")
        self.assertEqual(by_id["r2_cycle_c"]["status"], "SKIP")
        self.assertEqual(by_id["bandwidth_vs_baseline"]["status"], "no-baseline")

        # 2 infra reruns must FAIL Cycle A
        m["cycle_a_infra_reruns"] = 2
        checks2, overall2 = MOD.evaluate_gates("r2", m, baseline=None)
        self.assertEqual(overall2, "FAIL")
        self.assertEqual({c["id"]: c for c in checks2}["r2_cycle_a"]["status"], "FAIL")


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
                "checks": [
                    {"name": "Bandwidth", "threshold": "<= 1.15x", "observed": "4.2", "status": "no-baseline"},
                ],
            }
        )
        self.assertIn("**PASS**", md)
        self.assertIn("**no-baseline**", md)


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


if __name__ == "__main__":
    unittest.main()
