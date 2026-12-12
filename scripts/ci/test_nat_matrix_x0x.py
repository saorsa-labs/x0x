#!/usr/bin/env python3
"""Offline unit tests for scripts/ci/nat-matrix-x0x.py (runs on any OS)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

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

    def test_all_four_scenarios_registered(self) -> None:
        self.assertEqual(list(MOD.SCENARIOS.keys()), ["x1", "x2", "x3", "x4"])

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


if __name__ == "__main__":
    unittest.main()
