"""Small shared helpers: time, statistics, parsing, logging."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any, Iterable

_LOG_LOCK = threading.Lock()
_LOG_FILE = None


def set_log_file(path: Path) -> None:
    """Mirror every harness log line into ``path`` (the run's harness.log)."""
    global _LOG_FILE
    _LOG_FILE = open(path, "a", buffering=1, encoding="utf-8")


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg: str) -> None:
    line = f"[{utc_now_iso()}] {msg}"
    with _LOG_LOCK:
        print(line, flush=True)
        if _LOG_FILE is not None:
            _LOG_FILE.write(line + "\n")


def now_ms() -> int:
    return int(time.time() * 1000)


_DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)?\s*$")
_DURATION_UNITS = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}


def parse_duration(text: str | int | float) -> float:
    """``90``, ``90s``, ``15m``, ``24h``, ``1.5h`` -> seconds."""
    if isinstance(text, (int, float)):
        return float(text)
    m = _DURATION_RE.match(text)
    if not m:
        raise ValueError(f"not a duration: {text!r} (use e.g. 90s, 15m, 24h)")
    return float(m.group(1)) * _DURATION_UNITS[m.group(2) or "s"]


def fmt_duration(seconds: float) -> str:
    seconds = float(seconds)
    if seconds >= 3600:
        return f"{seconds / 3600:.2f} h"
    if seconds >= 60:
        return f"{seconds / 60:.1f} min"
    return f"{seconds:.1f} s"


def percentile(values: Iterable[float], pct: float) -> float | None:
    """Nearest-rank percentile; ``None`` for an empty series."""
    data = sorted(values)
    if not data:
        return None
    if len(data) == 1:
        return data[0]
    rank = max(1, math.ceil(pct / 100.0 * len(data)))
    return data[min(rank, len(data)) - 1]


def ols_slope(points: list[tuple[float, float]]) -> float | None:
    """Least-squares slope of ``y`` over ``x``; ``None`` if under-determined."""
    n = len(points)
    if n < 3:
        return None
    mean_x = sum(p[0] for p in points) / n
    mean_y = sum(p[1] for p in points) / n
    den = sum((p[0] - mean_x) ** 2 for p in points)
    if den <= 0:
        return None
    num = sum((p[0] - mean_x) * (p[1] - mean_y) for p in points)
    return num / den


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def dig(obj: Any, *path: Any, default: Any = None) -> Any:
    """Nested lookup that never raises: ``dig(body, "a", 0, "b")``."""
    cur = obj
    for key in path:
        if isinstance(cur, dict):
            cur = cur.get(key)
        elif isinstance(cur, list) and isinstance(key, int) and -len(cur) <= key < len(cur):
            cur = cur[key]
        else:
            return default
        if cur is None:
            return default
    return cur


def write_json(path: Path, obj: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, sort_keys=False, default=str) + "\n", encoding="utf-8")
    tmp.replace(path)


def die(msg: str, code: int = 2) -> None:
    print(f"REFUSING: {msg}", file=sys.stderr, flush=True)
    sys.exit(code)
