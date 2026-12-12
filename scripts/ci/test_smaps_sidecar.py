#!/usr/bin/env python3
"""Unit tests for scripts/ci/smaps-sidecar.py (no /proc dependency)."""

from __future__ import annotations

import csv
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SIDECAR_PATH = Path(__file__).resolve().parent / "smaps-sidecar.py"


def _load_sidecar():
    spec = importlib.util.spec_from_file_location("smaps_sidecar", SIDECAR_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sidecar = _load_sidecar()

FIXTURE_SMAPS_ROLLUP = """\
55a3b2c00000-7ffe12345000 ---p 00000000 00:00 0          [rollup]
Rss:               92416 kB
Pss:               81204 kB
Pss_Dirty:         54120 kB
Pss_Anon:          54120 kB
Pss_File:          27084 kB
Shared_Clean:      18432 kB
Shared_Dirty:          0 kB
Private_Clean:      8664 kB
Private_Dirty:     65320 kB
Referenced:        90000 kB
Anonymous:         65320 kB
Swap:                128 kB
Locked:                0 kB
"""

FIXTURE_STATUS = """\
Name:\tx0xd
Umask:\t0022
State:\tS (sleeping)
Tgid:\t4242
Pid:\t4242
VmPeak:\t  912340 kB
VmSize:\t  880120 kB
VmHWM:\t   98432 kB
VmRSS:\t   92416 kB
RssAnon:\t   65320 kB
RssFile:\t   27096 kB
RssShmem:\t       0 kB
Threads:\t18
EmptyField:
"""


class SmapsSidecarTests(unittest.TestCase):
    def test_parse_smaps_rollup_fixture(self) -> None:
        parsed = sidecar.parse_smaps_rollup(FIXTURE_SMAPS_ROLLUP)
        self.assertEqual(parsed["Rss"], 92416)
        self.assertEqual(parsed["Pss"], 81204)
        self.assertEqual(parsed["Anonymous"], 65320)
        self.assertEqual(parsed["Private_Dirty"], 65320)
        self.assertEqual(parsed["Shared_Clean"], 18432)
        self.assertEqual(parsed["Swap"], 128)

    def test_parse_status_fixture(self) -> None:
        parsed = sidecar.parse_status(FIXTURE_STATUS)
        self.assertEqual(parsed["VmHWM"], "98432")
        self.assertEqual(parsed["RssAnon"], "65320")
        self.assertEqual(parsed["RssFile"], "27096")
        self.assertEqual(parsed["Threads"], "18")
        self.assertEqual(parsed["EmptyField"], "")

    def test_build_row_matches_csv_columns(self) -> None:
        smaps = sidecar.parse_smaps_rollup(FIXTURE_SMAPS_ROLLUP)
        status = sidecar.parse_status(FIXTURE_STATUS)
        row = sidecar.build_row(
            "2026-12-12T18:00:00Z", "l1-mesh", "l1-leaf-00", "4242", smaps, status
        )
        self.assertEqual(len(row), len(sidecar.CSV_COLUMNS))
        self.assertEqual(
            dict(zip(sidecar.CSV_COLUMNS, row)),
            {
                "ts_utc": "2026-12-12T18:00:00Z",
                "arm_dir": "l1-mesh",
                "node": "l1-leaf-00",
                "pid": "4242",
                "rss_kb": 92416,
                "pss_kb": 81204,
                "anon_kb": 65320,
                "private_dirty_kb": 65320,
                "shared_clean_kb": 18432,
                "swap_kb": 128,
                "vmhwm_kb": "98432",
                "rssanon_kb": "65320",
                "rssfile_kb": "27096",
                "threads": "18",
            },
        )

    def test_match_cmdline_soak_and_netns_layouts(self) -> None:
        soak_cmd = sidecar.parse_cmdline(
            b"/x0x-ci/bins/x0xd\0--config\0/x0x-ci/soak-063/resoak-20261212/l1-mesh/work/l1-leaf-00/config.toml\0"
        )
        self.assertEqual(
            sidecar.match_cmdline(soak_cmd, "/x0x-ci/soak-063/resoak-20261212"),
            ("l1-mesh", "l1-leaf-00"),
        )
        self.assertEqual(
            sidecar.match_cmdline(soak_cmd, "/x0x-ci/soak-063/resoak-20261212/"),
            ("l1-mesh", "l1-leaf-00"),
        )

        netns_flat = [
            "/var/tmp/x0x/r2/bins/x0xd",
            "--config",
            "/var/tmp/x0x/r2/peer_a/config.toml",
            "--no-port-mapping",
        ]
        self.assertEqual(
            sidecar.match_cmdline(netns_flat, "/var/tmp/x0x/r2"),
            ("r2", "peer_a"),
        )

        netns_nested = [
            "/usr/local/bin/x0xd",
            "--config=/var/tmp/x0x/resilience/r4/west-leaf-0.62.1/config.toml",
        ]
        self.assertEqual(
            sidecar.match_cmdline(netns_nested, "/var/tmp/x0x/resilience"),
            ("r4", "west-leaf-0.62.1"),
        )

        # Prefix collision must not match a sibling directory.
        sibling = [
            "/usr/local/bin/x0xd",
            "--config",
            "/var/tmp/x0x/r2-other/peer_a/config.toml",
        ]
        self.assertIsNone(sidecar.match_cmdline(sibling, "/var/tmp/x0x/r2"))

    def test_sample_proc_on_fake_proc_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root = Path(tmp) / "proc"
            # Matching x0xd in soak layout
            p1 = proc_root / "1001"
            p1.mkdir(parents=True)
            (p1 / "comm").write_text("x0xd\n", encoding="utf-8")
            (p1 / "cmdline").write_bytes(
                b"/bin/x0xd\0--config\0/srv/soak/r3/work/leaf-01/config.toml\0"
            )
            (p1 / "smaps_rollup").write_text(FIXTURE_SMAPS_ROLLUP, encoding="utf-8")
            (p1 / "status").write_text(FIXTURE_STATUS, encoding="utf-8")

            # Matching x0xd in netns layout
            p2 = proc_root / "1002"
            p2.mkdir(parents=True)
            (p2 / "comm").write_text("x0xd\n", encoding="utf-8")
            (p2 / "cmdline").write_bytes(
                b"/bin/x0xd\0--config\0/srv/soak/peer_b/config.toml\0"
            )
            (p2 / "smaps_rollup").write_text(FIXTURE_SMAPS_ROLLUP, encoding="utf-8")
            (p2 / "status").write_text(FIXTURE_STATUS, encoding="utf-8")

            # Unrelated process (non-x0xd)
            p3 = proc_root / "1003"
            p3.mkdir(parents=True)
            (p3 / "comm").write_text("python3\n", encoding="utf-8")
            (p3 / "cmdline").write_bytes(b"python3\0/srv/soak/driver.py\0")

            # x0xd outside root (e.g. owner daemon)
            p4 = proc_root / "1004"
            p4.mkdir(parents=True)
            (p4 / "comm").write_text("x0xd\n", encoding="utf-8")
            (p4 / "cmdline").write_bytes(b"/usr/local/bin/x0xd\0--config\0/home/user/.x0x/config.toml\0")

            rows = sidecar.sample_proc(
                "/srv/soak", proc_root=proc_root, ts_utc="2026-12-12T18:05:00Z"
            )
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0][:4], ["2026-12-12T18:05:00Z", "r3", "leaf-01", "1001"])
            self.assertEqual(rows[1][:4], ["2026-12-12T18:05:00Z", "soak", "peer_b", "1002"])
            self.assertEqual(rows[0][4], 92416)
            self.assertEqual(rows[0][-1], "18")

    def test_cli_defaults_and_once_mode_appends_without_duplicate_header(self) -> None:
        args = sidecar.parse_args(["--root", "/var/tmp/x0x/r2"])
        self.assertEqual(args.root, "/var/tmp/x0x/r2")
        self.assertEqual(args.out, "/var/tmp/x0x/r2/smaps.csv")
        self.assertEqual(args.interval_secs, 60.0)
        self.assertFalse(args.once)

        with tempfile.TemporaryDirectory() as tmp:
            out_csv = Path(tmp) / "out.csv"
            fake_row = sidecar.build_row(
                "2026-12-12T18:10:00Z",
                "r2",
                "peer_a",
                "5555",
                sidecar.parse_smaps_rollup(FIXTURE_SMAPS_ROLLUP),
                sidecar.parse_status(FIXTURE_STATUS),
            )
            with mock.patch.object(sidecar, "sample_proc", return_value=[fake_row]):
                rc1 = sidecar.main(["--root", tmp, "--out", str(out_csv), "--once"])
                rc2 = sidecar.main(["--root", tmp, "--out", str(out_csv), "--once"])
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            with out_csv.open("r", newline="", encoding="utf-8") as fh:
                parsed_rows = list(csv.reader(fh))
            self.assertEqual(parsed_rows[0], list(sidecar.CSV_COLUMNS))
            self.assertEqual(len(parsed_rows), 3)
            self.assertEqual(parsed_rows[1][1:4], ["r2", "peer_a", "5555"])


if __name__ == "__main__":
    unittest.main()
