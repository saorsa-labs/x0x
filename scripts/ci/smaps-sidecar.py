#!/usr/bin/env python3
"""Sample /proc/<pid>/{smaps_rollup,status} for x0xd processes under a root dir."""

from __future__ import annotations

import argparse
import csv
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

CSV_COLUMNS: tuple[str, ...] = (
    "ts_utc",
    "arm_dir",
    "node",
    "pid",
    "rss_kb",
    "pss_kb",
    "anon_kb",
    "private_dirty_kb",
    "shared_clean_kb",
    "swap_kb",
    "vmhwm_kb",
    "rssanon_kb",
    "rssfile_kb",
    "threads",
)


def parse_cmdline(raw: bytes) -> list[str]:
    return [
        chunk.decode("utf-8", errors="replace")
        for chunk in raw.split(b"\0")
        if chunk
    ]


def _extract_cli_name(cmdline_args: list[str]) -> str | None:
    for idx, arg in enumerate(cmdline_args):
        if arg == "--name" and idx + 1 < len(cmdline_args):
            return cmdline_args[idx + 1]
        if arg.startswith("--name=") and len(arg) > len("--name="):
            return arg.split("=", 1)[1]
    return None


def match_cmdline(cmdline_args: list[str], root: str) -> tuple[str, str] | None:
    norm_root = root.rstrip("/")
    if not norm_root:
        return None

    work_re = re.compile(rf"(?:^|[=:\s]){re.escape(norm_root)}/([^/]+)/work/([^/]+)(?:/|$)")
    for arg in cmdline_args:
        match = work_re.search(arg)
        if match:
            return match.group(1), match.group(2)

    # Netns runs may place node dirs directly under <root>/<node>/ or <root>/<arm>/<node>/.
    root_re = re.compile(rf"(?:^|[=:\s]){re.escape(norm_root)}(?:/(.*))?$")
    ordered_args = cmdline_args[1:] + cmdline_args[:1]
    root_name = Path(norm_root).name or norm_root
    cli_name = _extract_cli_name(cmdline_args)

    for arg in ordered_args:
        match = root_re.search(arg)
        if not match:
            continue
        rel = (match.group(1) or "").strip("/")
        parts = [part for part in rel.split("/") if part]
        if len(parts) >= 2 and (
            parts[-1] == "x0xd"
            or parts[-1].endswith((".toml", ".json", ".log", ".db", ".key", ".sock"))
        ):
            parts = parts[:-1]
        if len(parts) >= 2:
            return parts[0], parts[-1]
        if len(parts) == 1:
            return root_name, parts[0]
        return root_name, cli_name or root_name

    return None


def parse_smaps_rollup(text: str) -> dict[str, int]:
    sm: dict[str, int] = {}
    for line in text.splitlines():
        key, sep, val = line.partition(":")
        if not sep:
            continue
        parts = val.split()
        if len(parts) >= 2 and parts[-1] == "kB":
            try:
                sm[key.strip()] = int(parts[0])
            except ValueError:
                continue
    return sm


def parse_status(text: str) -> dict[str, str]:
    stt: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, val = line.partition(":")
        if not sep:
            continue
        parts = val.split()
        stt[key.strip()] = parts[0] if parts else ""
    return stt


def build_row(
    ts_utc: str,
    arm_dir: str,
    node: str,
    pid: str | int,
    smaps: dict[str, int],
    status: dict[str, str],
) -> list[Any]:
    return [
        ts_utc,
        arm_dir,
        node,
        str(pid),
        smaps.get("Rss"),
        smaps.get("Pss"),
        smaps.get("Anonymous"),
        smaps.get("Private_Dirty"),
        smaps.get("Shared_Clean"),
        smaps.get("Swap"),
        status.get("VmHWM"),
        status.get("RssAnon"),
        status.get("RssFile"),
        status.get("Threads"),
    ]


def sample_proc(
    root: str,
    *,
    proc_root: Path = Path("/proc"),
    ts_utc: str | None = None,
) -> list[list[Any]]:
    if ts_utc is None:
        ts_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    rows: list[list[Any]] = []
    try:
        entries = sorted(os.listdir(proc_root))
    except OSError:
        return rows

    for pid in entries:
        if not pid.isdigit():
            continue
        pid_dir = proc_root / pid
        try:
            comm = (pid_dir / "comm").read_text(encoding="utf-8", errors="replace").strip()
            if comm != "x0xd":
                continue
            cmdline_args = parse_cmdline((pid_dir / "cmdline").read_bytes())
            matched = match_cmdline(cmdline_args, root)
            if matched is None:
                continue
            arm_dir, node = matched
            smaps = parse_smaps_rollup(
                (pid_dir / "smaps_rollup").read_text(encoding="utf-8", errors="replace")
            )
            status = parse_status(
                (pid_dir / "status").read_text(encoding="utf-8", errors="replace")
            )
            rows.append(build_row(ts_utc, arm_dir, node, pid, smaps, status))
        except (OSError, ValueError):
            continue
    return rows


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        required=True,
        help="Root directory used to match x0xd process command lines",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Output CSV path (default: <root>/smaps.csv)",
    )
    parser.add_argument(
        "--interval-secs",
        type=float,
        default=60.0,
        help="Polling interval in seconds (default: 60)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Collect a single sample and exit",
    )
    args = parser.parse_args(argv)
    if args.interval_secs < 0:
        parser.error("--interval-secs must be >= 0")
    if args.out is None:
        args.out = str(Path(args.root) / "smaps.csv")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with out_path.open("a", newline="", encoding="utf-8") as out_fh:
            writer = csv.writer(out_fh)
            if out_fh.tell() == 0:
                writer.writerow(CSV_COLUMNS)
            while True:
                for row in sample_proc(args.root):
                    writer.writerow(row)
                out_fh.flush()
                if args.once:
                    break
                time.sleep(args.interval_secs)
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
