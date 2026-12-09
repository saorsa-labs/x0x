#!/usr/bin/env python3
"""Fail if x0x-gui.html is embedded outside crates/x0x-gui or referenced at its old path."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
OLD_GUI_PATH = "src/gui/" + "x0x-gui.html"
INCLUDE_GUI_RE = re.compile(r"include_str!\s*\([^)]*x0x-gui\.html")
GUI_CRATE_PREFIX = "crates/x0x-gui/"
HISTORICAL_EXACT = frozenset({"CHANGELOG.md"})
HISTORICAL_PREFIXES = ("docs/adr-archive/",)
GATE_FILES = frozenset(
    {
        "scripts/ci/check-gui-asset-paths.py",
        "scripts/ci/test_check_gui_asset_paths.py",
    }
)


def is_historical(rel: str) -> bool:
    return rel in HISTORICAL_EXACT or any(rel.startswith(p) for p in HISTORICAL_PREFIXES)


def tracked_files(root: Path) -> List[str]:
    git_dir = root / ".git"
    if git_dir.exists():
        res = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=root,
            check=True,
            stdout=subprocess.PIPE,
        )
        return sorted(p for p in res.stdout.decode("utf-8").split("\0") if p)
    return sorted(
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file() and ".git" not in p.parts and "target" not in p.parts
    )


def scan_files(root: Path, rel_paths: Iterable[str]) -> List[Tuple[str, int, str]]:
    errors: List[Tuple[str, int, str]] = []
    for rel in rel_paths:
        if rel in GATE_FILES:
            continue
        full = root / rel
        if full.is_symlink() or not full.is_file():
            continue
        try:
            text = full.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        check_include = not rel.startswith(GUI_CRATE_PREFIX)
        check_old_path = not is_historical(rel)
        if not check_include and not check_old_path:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if check_include and INCLUDE_GUI_RE.search(line):
                errors.append((rel, lineno, "include_str! of x0x-gui.html outside crates/x0x-gui"))
            if check_old_path and OLD_GUI_PATH in line:
                errors.append((rel, lineno, f"stale reference to {OLD_GUI_PATH}"))
    return errors


def check_repo(root: Path) -> List[Tuple[str, int, str]]:
    errors: List[Tuple[str, int, str]] = []
    asset = root / "crates/x0x-gui/assets/x0x-gui.html"
    if not asset.is_file():
        errors.append(("crates/x0x-gui/assets/x0x-gui.html", 0, "missing moved GUI asset"))
    errors.extend(scan_files(root, tracked_files(root)))
    return errors


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    errors = check_repo(args.root.resolve())
    if errors:
        print("gui asset path gate: FAIL", file=sys.stderr)
        for rel, lineno, msg in errors:
            loc = f"{rel}:{lineno}" if lineno else rel
            print(f"  {loc}: {msg}", file=sys.stderr)
        return 1
    print("gui asset path gate: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
