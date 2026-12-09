#!/usr/bin/env python3
"""Unit tests for scripts/ci/check-gui-asset-paths.py."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "check_gui_asset_paths",
    Path(__file__).with_name("check-gui-asset-paths.py"),
)
assert SPEC is not None and SPEC.loader is not None
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)


class CheckGuiAssetPathsTest(unittest.TestCase):
    def make_tree(self, root: Path) -> None:
        asset = root / "crates/x0x-gui/assets/x0x-gui.html"
        asset.parent.mkdir(parents=True, exist_ok=True)
        asset.write_text("<!doctype html>\n", encoding="utf-8")
        lib = root / "crates/x0x-gui/src/lib.rs"
        lib.parent.mkdir(parents=True, exist_ok=True)
        lib.write_text(
            'pub const INDEX_HTML: &str = include_str!("../assets/x0x-gui.html");\n',
            encoding="utf-8",
        )

    def test_clean_tree_and_historical_records_pass(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.make_tree(root)
            (root / "CHANGELOG.md").write_text(
                f"- Old note ({GATE.OLD_GUI_PATH})\n", encoding="utf-8"
            )
            adr = root / "docs/adr-archive/0052.md"
            adr.parent.mkdir(parents=True, exist_ok=True)
            adr.write_text(f"Recorded {GATE.OLD_GUI_PATH}\n", encoding="utf-8")
            self.assertEqual(GATE.check_repo(root), [])

    def test_include_str_outside_x0x_gui_fails(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.make_tree(root)
            offender = root / "src/server/ws.rs"
            offender.parent.mkdir(parents=True, exist_ok=True)
            offender.write_text(
                'const HTML: &str = include_str!("../../crates/x0x-gui/assets/x0x-gui.html");\n',
                encoding="utf-8",
            )
            errors = GATE.check_repo(root)
            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0][0], "src/server/ws.rs")
            self.assertIn("include_str!", errors[0][2])

    def test_old_path_in_live_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.make_tree(root)
            offender = root / "tests/gui_smoke.rs"
            offender.parent.mkdir(parents=True, exist_ok=True)
            offender.write_text(f'let p = "{GATE.OLD_GUI_PATH}";\n', encoding="utf-8")
            errors = GATE.check_repo(root)
            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0][0], "tests/gui_smoke.rs")
            self.assertIn("stale reference", errors[0][2])

    def test_repository_passes(self) -> None:
        self.assertEqual(GATE.check_repo(GATE.ROOT), [])


if __name__ == "__main__":
    unittest.main()
