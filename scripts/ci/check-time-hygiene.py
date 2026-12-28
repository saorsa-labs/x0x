#!/usr/bin/env python3
"""Ratchet check for test-suite time hygiene (real vs. paused sleep, wall-clock now, #[ignore]).

Fails if test-code counts exceed `scripts/ci/time-hygiene-baseline.json`.
Prints a notice when counts drop so the baseline can be lowered.

Distinguishes `#[tokio::test(start_paused = true)]` virtual-time sleeps
(`test_sleep_paused`) from real-time sleeps (`test_sleep_real`). Only
`test_sleep_real`, `test_now`, `test_ignore`, and `test_ignore_no_reason`
are ratcheted; `test_sleep_paused` is reported for visibility.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

RE_CFG_TEST = re.compile(r"#\[\s*cfg\s*\([^]]*\btest\b[^]]*\)\s*\]")
RE_TEST_ATTR = re.compile(r"#\[\s*(?:tokio::|async_std::)?test\b([^]]*)\]")
RE_START_PAUSED = re.compile(r"\bstart_paused\s*=\s*true\b")
RE_SLEEP = re.compile(
    r"\b(?:tokio::time::sleep|std::thread::sleep|thread::sleep|time::sleep|sleep)\s*\("
)
RE_CLOCK = re.compile(r"\b(?:std::time::)?(?:Instant|SystemTime)::now\s*\(\s*\)")
RE_IGNORE = re.compile(r"#\[\s*ignore(?:\s*=\s*\"([^\"]*)\")?\s*\]")

DEFAULT_BASELINE = Path("scripts/ci/time-hygiene-baseline.json")
RATCHET_KEYS = ("test_sleep_real", "test_now", "test_ignore", "test_ignore_no_reason")


def strip_comments_and_strings(line: str) -> str:
    out = []
    i = 0
    in_str = False
    n = len(line)
    while i < n:
        ch = line[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch == '"':
            in_str = True
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def is_test_path(rel: str) -> bool:
    parts = rel.split("/")
    return (
        rel.startswith("tests/")
        or "/tests/" in rel
        or rel.startswith("test-support/")
        or "/test-support/" in rel
        or rel.startswith("benches/")
        or parts[-1].endswith("_tests.rs")
        or parts[-1] == "tests.rs"
    )


def scan_text(text: str, file_is_test: bool) -> Counter:
    counts: Counter = Counter()
    brace_depth = 0
    test_scope_depth: list[int] = []
    paused_scope_depth: list[int] = []
    pending_test_attr = False
    pending_paused_attr = False

    for raw in text.splitlines():
        code = strip_comments_and_strings(raw)

        if RE_CFG_TEST.search(code):
            pending_test_attr = True
        m_test = RE_TEST_ATTR.search(code)
        if m_test:
            pending_test_attr = True
            if RE_START_PAUSED.search(m_test.group(1) or ""):
                pending_paused_attr = True

        if (pending_test_attr or pending_paused_attr) and "{" in code:
            if pending_test_attr and not file_is_test:
                test_scope_depth.append(brace_depth)
            if pending_paused_attr:
                paused_scope_depth.append(brace_depth)
            pending_test_attr = False
            pending_paused_attr = False
        elif (pending_test_attr or pending_paused_attr) and code.strip().endswith(";"):
            pending_test_attr = False
            pending_paused_attr = False

        in_test = file_is_test or bool(test_scope_depth)
        in_paused = bool(paused_scope_depth)
        prefix = "test_" if in_test else "prod_"

        sleeps = len(RE_SLEEP.findall(code))
        if sleeps:
            if in_test:
                counts["test_sleep_paused" if in_paused else "test_sleep_real"] += sleeps
            else:
                counts["prod_sleep"] += sleeps
        clocks = len(RE_CLOCK.findall(code))
        if clocks:
            counts[f"{prefix}now"] += clocks
        for m in RE_IGNORE.finditer(raw):
            counts[f"{prefix}ignore"] += 1
            reason = (m.group(1) or "").strip()
            if not reason:
                counts[f"{prefix}ignore_no_reason"] += 1

        brace_depth += code.count("{") - code.count("}")
        while test_scope_depth and brace_depth <= test_scope_depth[-1]:
            test_scope_depth.pop()
        while paused_scope_depth and brace_depth <= paused_scope_depth[-1]:
            paused_scope_depth.pop()

    return counts


def scan_repo(root: Path) -> dict[str, int]:
    tracked = subprocess.check_output(
        ["git", "-C", str(root), "ls-files", "*.rs"], text=True
    ).splitlines()
    total: Counter = Counter()
    for rel in tracked:
        if rel.startswith(("target/", ".claude/", "wt-", "autoresearch")):
            continue
        p = root / rel
        if not p.is_file():
            continue
        total.update(
            scan_text(p.read_text(encoding="utf-8", errors="replace"), is_test_path(rel))
        )
    return {
        "test_sleep_real": int(total["test_sleep_real"]),
        "test_sleep_paused": int(total["test_sleep_paused"]),
        "test_now": int(total["test_now"]),
        "test_ignore": int(total["test_ignore"]),
        "test_ignore_no_reason": int(total["test_ignore_no_reason"]),
    }


def compare_against_baseline(
    current: dict[str, int], baseline: dict[str, int]
) -> tuple[list[str], list[str]]:
    errors = []
    drops = []
    for key in RATCHET_KEYS:
        cur = current[key]
        base = baseline[key]
        if cur > base:
            errors.append(f"{key}: {cur} > baseline {base} (+{cur - base})")
        elif cur < base:
            drops.append(f"{key}: {cur} < baseline {base} ({cur - base})")
    return errors, drops


def self_test() -> int:
    sample = """
fn prod() {
    let _ = std::time::Instant::now();
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    #[ignore]
    async fn real_sleep() {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        let _ = std::time::SystemTime::now();
    }

    #[tokio::test(start_paused = true)]
    async fn paused_sleep() {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }

    #[test]
    #[ignore = "reason"]
    fn ok_ignore() {}
}
"""
    got = scan_text(sample, file_is_test=False)
    assert got["prod_now"] == 1, got
    assert got["prod_sleep"] == 0, got
    assert got["test_sleep_real"] == 1, got
    assert got["test_sleep_paused"] == 1, got
    assert got["test_now"] == 1, got
    assert got["test_ignore"] == 2, got
    assert got["test_ignore_no_reason"] == 1, got

    # Ratchet ignores test_sleep_paused increases, fails on real increases, reports drops.
    errs, drops = compare_against_baseline(
        {
            "test_sleep_real": 2,
            "test_sleep_paused": 99,
            "test_now": 0,
            "test_ignore": 1,
            "test_ignore_no_reason": 0,
        },
        {
            "test_sleep_real": 1,
            "test_sleep_paused": 1,
            "test_now": 1,
            "test_ignore": 1,
            "test_ignore_no_reason": 0,
        },
    )
    assert len(errs) == 1 and "test_sleep_real" in errs[0], errs
    assert len(drops) == 1 and "test_now" in drops[0], drops

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "baseline.json"
        p.write_text(json.dumps({"test_sleep_real": 1}), encoding="utf-8")
        assert json.loads(p.read_text(encoding="utf-8"))["test_sleep_real"] == 1

    print("check-time-hygiene.py self-test: OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    ap.add_argument("--update-baseline", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    root = Path(
        subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()
    )
    baseline_path = args.baseline if args.baseline.is_absolute() else root / args.baseline
    current = scan_repo(root)

    if args.update_baseline:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote baseline to {baseline_path.relative_to(root)}: {current}")
        return 0

    if not baseline_path.is_file():
        print(f"ERROR: baseline file missing: {baseline_path}", file=sys.stderr)
        return 2

    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    errors, drops = compare_against_baseline(current, baseline)

    if drops:
        print("Time-hygiene improvements detected (consider --update-baseline):")
        for d in drops:
            print(f"  - {d}")

    if errors:
        print("ERROR: time-hygiene ratchet exceeded:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        print(
            "Prefer tokio::time::pause()/advance(), start_paused = true, injected clocks, or #[ignore = \"reason\"].",
            file=sys.stderr,
        )
        return 1

    print(f"Time-hygiene ratchet OK: {current}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
