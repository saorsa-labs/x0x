#!/usr/bin/env python3
"""Measure x0x wake timing from soak pings and local harness events.

Soak message format:
    ping   [x0x-soak] seq=<n> tx=<unix_ms>
    reply  pong seq=<n> rx=<unix_ms>

Run on the sending host. Both timestamps come from that host: `tx` in the
ping and `seen_at_ms` when the local daemon stored the reply.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as dt
import io
import json
import math
import re
import shlex
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

PING_RE = re.compile(r"\[x0x-soak\]\s+seq=(\d+)\s+tx=(\d+)")
PONG_RE = re.compile(r"\bpong\s+seq=(\d+)(?:\s+rx=(\d+))?", re.IGNORECASE)
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
FAILURE_RE = re.compile(r"wake failed|cannot take foreign wakes")
RATE_LIMIT_RE = re.compile(r"wake failed \(rate_limited[^)]*\):.*?retry in ((?:\d+[hms]\s*)+)")

SAME_OWNER = "same-owner"
CROSS_OWNER = "cross-owner"
UNKNOWN_OWNER = "unknown-owner"

DEFAULT_TIMEOUT_SECS = 900
DEFAULT_MIN_PINGS = 20
CLOCK_TOLERANCE_MS = 2_000
SEND_SLACK_MS = 15_000
# Matches rider_events_sse poll_tick (Duration::from_secs(2)) in src/server/routes/rider.rs.
RIDER_SSE_POLL_SECS = 2.0
IDLE_SECS = RIDER_SSE_POLL_SECS + 1.5
DEFAULT_FETCH_BUDGET_SECS = 120.0
NOTICE_JOIN_MS = 5_000
PING_INSTRUCTION = " Reply with one line and nothing else: pong seq={seq} rx=<unix time now, in ms>"


@dataclass
class EventItem:
    """One decoded rider inbox or SSE item from `x0x harness events`."""

    row_id: int
    body: str
    is_self: bool
    same_owner: bool
    sent_at_ms: int
    seen_at_ms: int
    author: str
    mentions: List[str]
    scope: str

    @property
    def is_auto(self) -> bool:
        first_line = self.body.splitlines()[0] if self.body else ""
        return "[auto]" in first_line


@dataclass
class PingRecord:
    seq: int
    tx_ms: int
    sent_at_ms: Optional[int] = None
    target: Optional[str] = None
    source: str = "events"


@dataclass
class Sample:
    ping: PingRecord
    owner_class: str = UNKNOWN_OWNER
    outcome: str = "unanswered"
    latency_ms: Optional[int] = None
    rx_ms: Optional[int] = None
    detail: str = ""


def _decode_item(raw: Any) -> Optional[EventItem]:
    if not isinstance(raw, dict) or "body_b64" not in raw:
        return None
    try:
        body = base64.b64decode(raw["body_b64"]).decode("utf-8", errors="replace")
    except (ValueError, TypeError):
        return None
    provenance = raw.get("rider_provenance")
    if not isinstance(provenance, dict):
        provenance = {}
    author = provenance.get("sub_agent_id") or raw.get("author_agent") or ""
    return EventItem(
        row_id=int(raw.get("id") or 0),
        body=body,
        is_self=bool(raw.get("is_self")),
        same_owner=bool(raw.get("same_owner")),
        sent_at_ms=int(raw.get("sent_at_ms") or 0),
        seen_at_ms=int(raw.get("seen_at_ms") or 0),
        author=str(author),
        mentions=[str(m) for m in (raw.get("mentions") or [])],
        scope=str(raw.get("scope") or ""),
    )


def dedupe_events(items: Iterable[EventItem]) -> List[EventItem]:
    """Deduplicate decoded events by non-zero row_id, keeping row_id order."""
    by_id: Dict[int, EventItem] = {}
    loose: List[EventItem] = []
    for item in items:
        if item.row_id:
            by_id[item.row_id] = item
        else:
            loose.append(item)
    return sorted(by_id.values(), key=lambda item: item.row_id) + loose


def parse_events(text: str) -> List[EventItem]:
    """Parse SSE output, JSON lines, or an `inbox --json` document."""
    raws: List[Any] = []
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("items"), list):
            raws = doc["items"]
    if not raws:
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("data:"):
                line = line[5:].strip()
            if not line.startswith("{"):
                continue
            try:
                raws.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    decoded: List[EventItem] = []
    for raw in raws:
        item = _decode_item(raw)
        if item is not None:
            decoded.append(item)
    return dedupe_events(decoded)


def parse_ping_log(text: str) -> List[PingRecord]:
    """Extract soak pings from a sender text log."""
    return [
        PingRecord(seq=int(match.group(1)), tx_ms=int(match.group(2)), source="log")
        for match in PING_RE.finditer(text)
    ]


def merge_notices(notices: List[EventItem]) -> List[EventItem]:
    """Collapse paired group and owner-DM notices from the same wake failure."""
    merged: List[EventItem] = []
    for notice in sorted(notices, key=lambda n: n.seen_at_ms):
        prev = merged[-1] if merged else None
        if (
            prev is not None
            and prev.author == notice.author
            and notice.seen_at_ms - prev.seen_at_ms <= NOTICE_JOIN_MS
        ):
            if "(" in notice.body and "(" not in prev.body:
                prev.body = notice.body
            continue
        merged.append(EventItem(**vars(notice)))
    return merged


def parse_retry_ms(body: str) -> Optional[int]:
    """Parse the retry duration from a rate-limit failure notice."""
    match = RATE_LIMIT_RE.search(body)
    if not match:
        return None
    unit_ms = {"h": 3_600_000, "m": 60_000, "s": 1_000}
    return sum(int(part[:-1]) * unit_ms[part[-1]] for part in match.group(1).split())


def _target_matches(author: str, ping_target: Optional[str]) -> bool:
    return not ping_target or author == ping_target


def build_samples(
    items: Iterable[EventItem],
    logged_pings: Iterable[PingRecord],
    now_ms: int,
    timeout_ms: int,
    target: Optional[str] = None,
    wake_delay_ms: Optional[int] = None,
) -> Tuple[List[Sample], List[str]]:
    """Match pings to replies and wake-failure notices."""
    warnings: List[str] = []
    all_items = list(items)

    pings: Dict[Tuple[int, int], PingRecord] = {}
    for item in all_items:
        if not item.is_self:
            continue
        match = PING_RE.search(item.body)
        if not match:
            continue
        ping = PingRecord(
            seq=int(match.group(1)),
            tx_ms=int(match.group(2)),
            sent_at_ms=item.sent_at_ms or None,
            target=item.mentions[0] if len(item.mentions) == 1 else None,
        )
        pings[(ping.seq, ping.tx_ms)] = ping
    for ping in logged_pings:
        pings.setdefault((ping.seq, ping.tx_ms), ping)

    foreign_pings = sum(1 for item in all_items if not item.is_self and PING_RE.search(item.body))
    if foreign_pings and not pings:
        warnings.append(
            f"{foreign_pings} pings in these events were sent by another agent. "
            "Capture events from the agent that sent the pings."
        )

    replies = [
        item
        for item in all_items
        if not item.is_self and not PING_RE.search(item.body) and PONG_RE.search(item.body)
    ]
    notices = [item for item in all_items if not item.is_self and item.is_auto and FAILURE_RE.search(item.body)]
    if target:
        replies = [item for item in replies if item.author.startswith(target)]
        notices = [item for item in notices if item.author.startswith(target)]
    notices = merge_notices(notices)

    owner_of: Dict[str, bool] = {
        item.author: item.same_owner for item in all_items if not item.is_self and item.author
    }

    samples: List[Sample] = []
    used: set[int] = set()
    ordered_pings = sorted(pings.values(), key=lambda p: (p.tx_ms, p.seq))

    for ping in ordered_pings:
        if target and ping.target and not ping.target.startswith(target):
            continue
        sample = Sample(ping=ping)
        if ping.target and ping.target in owner_of:
            sample.owner_class = SAME_OWNER if owner_of[ping.target] else CROSS_OWNER
        if ping.sent_at_ms is not None:
            lag = ping.sent_at_ms - ping.tx_ms
            if lag < -CLOCK_TOLERANCE_MS or lag > SEND_SLACK_MS:
                warnings.append(
                    f"seq={ping.seq}: tx and daemon send time differ by {lag} ms. "
                    "Stamp tx on the sending host just before sending."
                )

        win_start = ping.tx_ms - CLOCK_TOLERANCE_MS
        win_end = ping.tx_ms + timeout_ms
        reply: Optional[EventItem] = None
        for candidate in replies:
            if id(candidate) in used:
                continue
            match = PONG_RE.search(candidate.body)
            if not match or int(match.group(1)) != ping.seq:
                continue
            if not (win_start <= candidate.seen_at_ms <= win_end):
                continue
            if not _target_matches(candidate.author, ping.target):
                continue
            if reply is None or candidate.seen_at_ms < reply.seen_at_ms:
                reply = candidate

        if reply is not None:
            used.add(id(reply))
            match = PONG_RE.search(reply.body)
            sample.owner_class = SAME_OWNER if reply.same_owner else CROSS_OWNER
            sample.latency_ms = reply.seen_at_ms - ping.tx_ms
            if match and match.group(2):
                sample.rx_ms = int(match.group(2))
            if sample.latency_ms < 0:
                warnings.append(
                    f"seq={ping.seq}: reply stored {-sample.latency_ms} ms before tx. "
                    "Drop sample because clocks do not match."
                )
                sample.outcome = "invalid"
                sample.latency_ms = None
            else:
                sample.outcome = "wake" if reply.is_auto else "live"
        samples.append(sample)

    rate_notices: List[Tuple[int, int, EventItem]] = []
    other_notices: List[EventItem] = []
    for notice in notices:
        retry = parse_retry_ms(notice.body)
        if retry is not None:
            rate_notices.append((notice.seen_at_ms - NOTICE_JOIN_MS, notice.seen_at_ms + retry, notice))
        else:
            other_notices.append(notice)

    unmatched_indices = [idx for idx, s in enumerate(samples) if s.outcome == "unanswered"]

    # When wake_delay_ms is omitted, attribute each rate-limit notice to the latest
    # unmatched ping before it (plus any near-simultaneous burst pings) so earlier
    # unrelated timeouts stay unanswered.
    triggered_by_notice: Dict[int, EventItem] = {}
    if wake_delay_ms is None:
        for _, _, notice in rate_notices:
            candidates = [
                idx
                for idx in unmatched_indices
                if samples[idx].ping.tx_ms - CLOCK_TOLERANCE_MS <= notice.seen_at_ms
                <= samples[idx].ping.tx_ms + timeout_ms
                and _target_matches(notice.author, samples[idx].ping.target)
            ]
            if not candidates:
                continue
            trigger_idx = max(candidates, key=lambda idx: samples[idx].ping.tx_ms)
            trigger_tx = samples[trigger_idx].ping.tx_ms
            for idx in candidates:
                if trigger_tx - samples[idx].ping.tx_ms <= NOTICE_JOIN_MS:
                    triggered_by_notice.setdefault(idx, notice)

    for idx in unmatched_indices:
        sample = samples[idx]
        ping = sample.ping
        win_start = ping.tx_ms - CLOCK_TOLERANCE_MS
        win_end = ping.tx_ms + timeout_ms

        rate_notice: Optional[EventItem] = None
        if wake_delay_ms is not None:
            due_ms = ping.tx_ms + wake_delay_ms
            for start_ms, end_ms, notice in rate_notices:
                if start_ms <= due_ms <= end_ms and _target_matches(notice.author, ping.target):
                    rate_notice = notice
                    break
        else:
            for start_ms, end_ms, notice in rate_notices:
                if start_ms <= ping.tx_ms <= end_ms and _target_matches(notice.author, ping.target):
                    rate_notice = notice
                    break
            if rate_notice is None:
                rate_notice = triggered_by_notice.get(idx)

        if rate_notice is not None:
            sample.owner_class = SAME_OWNER if rate_notice.same_owner else CROSS_OWNER
            sample.outcome = "refused"
            sample.detail = rate_notice.body.splitlines()[0][:160]
            continue

        other_notice = next(
            (
                n
                for n in other_notices
                if id(n) not in used
                and win_start <= n.seen_at_ms <= win_end
                and _target_matches(n.author, ping.target)
            ),
            None,
        )
        if other_notice is not None:
            used.add(id(other_notice))
            sample.owner_class = SAME_OWNER if other_notice.same_owner else CROSS_OWNER
            sample.outcome = "failed"
            sample.detail = other_notice.body.splitlines()[0][:160]
        elif now_ms < win_end:
            sample.outcome = "pending"

    stray = [reply for reply in replies if id(reply) not in used]
    if stray:
        warnings.append(
            f"{len(stray)} pong replies match no ping. "
            "If pings were sent as direct messages, pass --ping-log."
        )
    return samples, warnings


def nearest_rank_percentile(values: List[float], percent: float) -> float:
    """Return nearest-rank percentile; `math.inf` represents no reply."""
    if not values:
        return math.nan
    ordered = sorted(values)
    rank = max(1, math.ceil(percent / 100.0 * len(ordered)))
    return ordered[rank - 1]


def _seconds(ms: float) -> Optional[float]:
    if ms is None or math.isnan(ms) or math.isinf(ms):
        return None
    return round(ms / 1000.0, 3)


def count_overlapped(samples: List[Sample], wake_outcomes: Tuple[str, ...]) -> int:
    """Count pings sent while an earlier ping to the same target was still awaiting a reply."""
    count = 0
    latest_reply_ms: Dict[Optional[str], int] = {}
    for sample in sorted(samples, key=lambda s: s.ping.tx_ms):
        key = sample.ping.target
        if latest_reply_ms.get(key, 0) > sample.ping.tx_ms:
            count += 1
        if sample.outcome in wake_outcomes and sample.latency_ms is not None:
            reply_ms = sample.ping.tx_ms + sample.latency_ms
            latest_reply_ms[key] = max(latest_reply_ms.get(key, 0), reply_ms)
    return count


def summarise_class(
    samples: List[Sample],
    min_pings: int,
    exclude_rate_limited: bool = False,
    no_open_session: bool = False,
) -> Dict[str, Any]:
    wake_outcomes = ("wake", "live") if no_open_session else ("wake",)
    wake = [s.latency_ms for s in samples if s.outcome in wake_outcomes and s.latency_ms is not None]
    refused = [s for s in samples if s.outcome == "refused"]
    lost = [s for s in samples if s.outcome in ("failed", "unanswered")]
    if not exclude_rate_limited:
        lost += refused
    wake_pings = len(wake) + len(lost)
    every = [float(v) for v in wake] + [math.inf] * len(lost)
    p95_all = nearest_rank_percentile(every, 95)
    median_all = statistics.median(every) if every else math.nan

    rx_seen = [s for s in samples if s.outcome in wake_outcomes and s.rx_ms is not None]
    rx_plausible = [
        s
        for s in rx_seen
        if s.rx_ms is not None
        and s.ping.tx_ms - CLOCK_TOLERANCE_MS
        <= s.rx_ms
        <= s.ping.tx_ms + (s.latency_ms or 0) + CLOCK_TOLERANCE_MS
    ]

    summary: Dict[str, Any] = {
        "pings": len(samples),
        "wake_pings": wake_pings,
        "wake_replies": len(wake),
        "wake_failed": sum(1 for s in samples if s.outcome == "failed"),
        "refused_by_wake_limit": len(refused),
        "refused_left_out": bool(exclude_rate_limited and refused),
        "unanswered": sum(1 for s in samples if s.outcome == "unanswered"),
        "no_reply": len(lost),
        "answered_by_open_session": 0 if no_open_session else sum(1 for s in samples if s.outcome == "live"),
        "replies_without_auto_mark_counted": (
            sum(1 for s in samples if s.outcome == "live") if no_open_session else 0
        ),
        "sent_before_the_earlier_reply": count_overlapped(samples, wake_outcomes),
        "pending": sum(1 for s in samples if s.outcome == "pending"),
        "invalid_clock": sum(1 for s in samples if s.outcome == "invalid"),
        "replies_only": {
            "median_s": _seconds(statistics.median(wake)) if wake else None,
            "p95_s": _seconds(nearest_rank_percentile([float(v) for v in wake], 95)) if wake else None,
            "min_s": _seconds(min(wake)) if wake else None,
            "max_s": _seconds(max(wake)) if wake else None,
        },
        "all_wake_pings": {
            "median_s": _seconds(median_all),
            "p95_s": _seconds(p95_all),
        },
        "rx_from_agent": {"present": len(rx_seen), "plausible": len(rx_plausible)},
    }

    reasons: List[str] = []
    if wake_pings < min_pings:
        reasons.append(f"only {wake_pings} wake pings; {min_pings} are needed")
    if wake_pings and math.isinf(p95_all):
        share = 100.0 * len(lost) / wake_pings
        reason = f"{len(lost)} of {wake_pings} wake pings ({share:.1f}%) got no reply, so no p95 exists"
        if refused and not exclude_rate_limited:
            reason += (
                f" ({len(refused)} refused by the wake limit; pass --exclude-rate-limited to omit them)"
            )
        reasons.append(reason)
    if summary["pending"]:
        reasons.append(f"{summary['pending']} pings are still pending inside the timeout")

    summary["failures"] = sorted(
        {s.detail for s in samples if s.outcome in ("failed", "refused") and s.detail}
    )
    summary["quotable"] = not reasons and wake_pings > 0
    summary["not_quotable_because"] = reasons
    summary["quote_seconds"] = math.ceil(p95_all / 1000.0) if summary["quotable"] else None
    return summary


def _iso_utc(ms: int) -> str:
    return dt.datetime.fromtimestamp(ms / 1000.0, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_report(
    samples: List[Sample],
    warnings: List[str],
    min_pings: int,
    wake_delay_secs: Optional[int],
    agent: str,
    exclude_rate_limited: bool = False,
    no_open_session: bool = False,
) -> Dict[str, Any]:
    classes: Dict[str, Any] = {}
    for owner_class in (SAME_OWNER, CROSS_OWNER, UNKNOWN_OWNER):
        chosen = [s for s in samples if s.owner_class == owner_class]
        if chosen or owner_class != UNKNOWN_OWNER:
            classes[owner_class] = summarise_class(
                chosen, min_pings, exclude_rate_limited, no_open_session
            )

    tx_values = [s.ping.tx_ms for s in samples]
    window = (
        {"first_ping": _iso_utc(min(tx_values)), "last_ping": _iso_utc(max(tx_values))}
        if tx_values
        else None
    )

    quotes: Dict[str, Any] = {}
    for owner_class in (SAME_OWNER, CROSS_OWNER):
        summary = classes[owner_class]
        if not summary["quotable"]:
            continue
        text = (
            f"x0x wake, {owner_class}: 95% of {summary['wake_pings']} wake pings received a "
            f"background-started reply within {summary['quote_seconds']} s of send "
            f"(median {summary['all_wake_pings']['median_s']} s; {summary['no_reply']} got no reply)."
        )
        if summary["refused_left_out"]:
            text += (
                f" {summary['refused_by_wake_limit']} additional pings were excluded: "
                "the target wake limit refused them."
            )
        if summary["replies_without_auto_mark_counted"]:
            text += (
                f" {summary['replies_without_auto_mark_counted']} replies had no [auto] mark and were "
                "counted because --no-open-session was set."
            )
        if wake_delay_secs is not None:
            text += f" Configured wake_delay_secs: {wake_delay_secs}."
        text += f" Agent: {agent or 'not stated'}."
        if window:
            text += f" Window: {window['first_ping']} to {window['last_ping']}."
        quotes[owner_class] = {"seconds": summary["quote_seconds"], "statement": text}

    extra_warnings = list(warnings)
    unknown = classes.get(UNKNOWN_OWNER)
    if unknown and unknown["pings"]:
        extra_warnings.append(
            f"{unknown['pings']} pings have no reply and unknown target owner. "
            "Include captured events with the ping mention and an event from that target agent to classify them."
        )
    queued = sum(classes[c]["sent_before_the_earlier_reply"] for c in classes)
    if queued:
        extra_warnings.append(
            f"{queued} pings were sent before the reply to the previous ping arrived. "
            "Their latencies include queueing behind the active wake."
        )

    covered = [c for c in (SAME_OWNER, CROSS_OWNER) if c in quotes]
    missing = [c for c in (SAME_OWNER, CROSS_OWNER) if c not in quotes]
    return {
        "definition": (
            "latency = seen_at_ms(reply) - tx(ping), both on the sending host; "
            "wake reply = reply marked [auto]; p95 = nearest rank across all wake pings "
            "with no-reply pings counted as longest; quote = p95 rounded up to whole seconds; "
            "headline = largest quote across qualifying classes"
        ),
        "wake_delay_secs": wake_delay_secs,
        "agent": agent,
        "window": window,
        "classes": classes,
        "quotes": quotes,
        "headline_seconds": max((q["seconds"] for q in quotes.values()), default=None),
        "headline_covers": covered,
        "headline_does_not_cover": missing,
        "warnings": extra_warnings,
        "samples": [
            {
                "seq": s.ping.seq,
                "tx_ms": s.ping.tx_ms,
                "class": s.owner_class,
                "outcome": s.outcome,
                "latency_ms": s.latency_ms,
                "detail": s.detail,
            }
            for s in samples
        ],
    }


def render_text(report: Dict[str, Any]) -> str:
    lines = ["x0x wake timing", ""]
    lines.append("Latency is seen_at_ms(reply) - tx(ping) on the sending host. Only [auto] replies count as wakes.")
    if report["wake_delay_secs"] is not None:
        lines.append(f"Configured wake_delay_secs: {report['wake_delay_secs']} s.")
    if report["window"]:
        lines.append(f"Window: {report['window']['first_ping']} to {report['window']['last_ping']}.")

    for owner_class, summary in report["classes"].items():
        if owner_class == UNKNOWN_OWNER and not summary["pings"]:
            continue
        lines.append("")
        lines.append(owner_class)
        lines.append(
            f"  pings {summary['pings']}: wake replies {summary['wake_replies']}, "
            f"wake failed {summary['wake_failed']}, "
            f"refused by wake limit {summary['refused_by_wake_limit']}, "
            f"unanswered {summary['unanswered']}, "
            f"open session {summary['answered_by_open_session']}, "
            f"pending {summary['pending']}, bad clock {summary['invalid_clock']}"
        )
        if summary["wake_replies"]:
            ro = summary["replies_only"]
            lines.append(
                f"  replies only     median {ro['median_s']} s   p95 {ro['p95_s']} s   "
                f"min {ro['min_s']} s   max {ro['max_s']} s"
            )
            all_wp = summary["all_wake_pings"]
            p95 = f"{all_wp['p95_s']} s" if all_wp["p95_s"] is not None else "none (too many pings got no reply)"
            median = f"{all_wp['median_s']} s" if all_wp["median_s"] is not None else "none"
            lines.append(f"  all wake pings   median {median}   p95 {p95}")
            rx = summary["rx_from_agent"]
            lines.append(
                f"  rx from agent    {rx['present']} present, {rx['plausible']} plausible (not used in latency)"
            )
        for failure in summary["failures"]:
            lines.append(f"  wake failure: {failure}")
        if summary["quotable"]:
            lines.append(f"  QUOTE: {report['quotes'][owner_class]['statement']}")
        else:
            reason = "; ".join(summary["not_quotable_because"]) or "no wake pings"
            lines.append(f"  NOT QUOTABLE: {reason}")

    lines.append("")
    if report["headline_seconds"] is not None:
        covers = " and ".join(report["headline_covers"])
        line = f"HEADLINE: {report['headline_seconds']} s, for {covers} wake."
        if report["headline_does_not_cover"]:
            line += f" No figure for {' or '.join(report['headline_does_not_cover'])} wake."
        lines.append(line)
        lines.append("Always quote the headline with its QUOTE line above.")
    else:
        lines.append("HEADLINE: none. Do not quote a wake time from this data.")

    for warning in report["warnings"]:
        lines.append(f"WARNING: {warning}")
    return "\n".join(lines) + "\n"


def default_x0x() -> str:
    local = Path.home() / ".local" / "bin" / "x0x"
    return str(local) if local.exists() else "x0x"


def x0x_json(x0x: List[str], *args: str) -> Any:
    done = subprocess.run([*x0x, *args, "--json"], capture_output=True, text=True, check=False)
    if done.returncode != 0:
        msg = done.stderr.strip() or done.stdout.strip()
        raise RuntimeError(f"`{' '.join([*x0x, *args])}` failed: {msg}")
    return json.loads(done.stdout)


def local_harness(x0x: List[str], label_or_id: str) -> Optional[Dict[str, Any]]:
    """Return local harness registration details for `label_or_id`, or None."""
    try:
        listed = x0x_json(x0x, "harness", "list")
    except (RuntimeError, json.JSONDecodeError, OSError):
        return None
    for entry in listed.get("harnesses", []):
        if label_or_id in (entry.get("label"), entry.get("sub_agent_id")):
            return entry
    return None


def fetch_events(
    x0x: List[str],
    label: str,
    after_id: int,
    seconds: float,
    idle_secs: float = IDLE_SECS,
    stop_when_empty: bool = False,
) -> str:
    """Capture stored events for `label` via `x0x harness events`."""
    poll_sleep = min(0.1, max(0.01, idle_secs / 4.0))
    for attempt in range(8):
        proc = subprocess.Popen(
            [*x0x, "harness", "events", "--as", label, "--after-id", str(after_id)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        chunks: List[bytes] = []
        last_output = [time.monotonic()]

        def pump(pipe: Any = proc.stdout) -> None:
            if pipe is None:
                return
            while True:
                data = pipe.read1(65536) if hasattr(pipe, "read1") else pipe.read(65536)
                if not data:
                    return
                chunks.append(data)
                last_output[0] = time.monotonic()

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        started = time.monotonic()
        while proc.poll() is None:
            now = time.monotonic()
            if now - started >= seconds or (
                (chunks or stop_when_empty) and now - last_output[0] >= idle_secs
            ):
                break
            time.sleep(poll_sleep)
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        reader.join(timeout=5)

        err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        out = b"".join(chunks).decode("utf-8", errors="replace")
        if out.strip():
            return out
        if "rider_sse_limit" in err or "429" in err:
            time.sleep(4 + attempt * 4)
            continue
        if "error" in err.lower() and "timed out" not in err.lower():
            raise RuntimeError(f"x0x harness events failed: {err.strip()[:300]}")
        return out
    raise RuntimeError(
        "x0x harness events hit 429 (rider_sse_limit) repeatedly; close other open event streams and retry."
    )


def fetch_all_events(
    x0x: List[str],
    label: str,
    after_id: int,
    seconds: float,
    *,
    budget_secs: Optional[float] = None,
    idle_secs: float = IDLE_SECS,
) -> Tuple[str, int]:
    """Read stored events in bounded passes until no new row id arrives."""
    text = ""
    last_id = after_id
    total_budget = max(seconds, DEFAULT_FETCH_BUDGET_SECS) if budget_secs is None else budget_secs
    deadline = time.monotonic() + total_budget
    passes = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        chunk = fetch_events(
            x0x,
            label,
            last_id,
            min(seconds, remaining),
            idle_secs=idle_secs,
            stop_when_empty=passes > 0,
        )
        passes += 1
        new_ids = [item.row_id for item in parse_events(chunk) if item.row_id > last_id]
        if not new_ids:
            break
        text += chunk if chunk.endswith("\n") else chunk + "\n"
        last_id = max(new_ids)
    return text, last_id


def emit(report: Dict[str, Any], args: argparse.Namespace) -> int:
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.write(render_text(report))
    return 0 if report["headline_seconds"] is not None else 3


def cmd_analyze(args: argparse.Namespace) -> int:
    items: List[EventItem] = []
    for path in args.events:
        items.extend(parse_events(Path(path).read_text(encoding="utf-8", errors="replace")))
    items = dedupe_events(items)
    logged: List[PingRecord] = []
    for path in args.ping_log or []:
        logged.extend(parse_ping_log(Path(path).read_text(encoding="utf-8", errors="replace")))
    now_ms = args.now_ms if args.now_ms is not None else int(time.time() * 1000)
    delay_ms = args.wake_delay_secs * 1000 if args.wake_delay_secs is not None else None
    samples, warnings = build_samples(items, logged, now_ms, args.timeout * 1000, args.target, delay_ms)
    report = build_report(
        samples,
        warnings,
        args.min_pings,
        args.wake_delay_secs,
        args.agent,
        args.exclude_rate_limited,
        args.no_open_session,
    )
    return emit(report, args)


def cmd_collect(args: argparse.Namespace) -> int:
    x0x = shlex.split(args.x0x)
    out = Path(args.out)
    text, _ = fetch_all_events(x0x, args.label, args.after_id, args.seconds)
    out.write_text(text, encoding="utf-8")
    count = len(parse_events(text))
    print(f"{count} items written to {out}")
    return 0 if count else 1


def cmd_run(args: argparse.Namespace) -> int:
    x0x = shlex.split(args.x0x)
    out_dir = Path(args.out_dir)
    target_entry = local_harness(x0x, args.to)
    wake_delay = args.wake_delay_secs

    dm_target = args.to
    if args.mode == "dm":
        if target_entry is not None and target_entry.get("sub_agent_id"):
            dm_target = str(target_entry["sub_agent_id"])
        if not HEX64_RE.match(dm_target):
            print(
                f"error: --mode dm requires a 64-hex sub_agent_id for --to (or a locally registered label): {args.to}",
                file=sys.stderr,
            )
            return 2

    if target_entry is not None:
        if wake_delay is None:
            wake_delay = target_entry.get("wake_delay_secs")
        per_hour = int(target_entry.get("max_wakes_per_hour") or 0)
        per_day = int(target_entry.get("max_wakes_per_day") or 0)
        if not target_entry.get("auto_wake", True):
            print(f"error: auto_wake is off for {args.to}.", file=sys.stderr)
            return 2
        problems: List[str] = []
        if per_hour and args.interval < 3600.0 / per_hour:
            problems.append(
                f"target allows {per_hour} wakes per hour: use --interval {math.ceil(3600 / per_hour)} or higher"
            )
        if per_day and args.count > per_day:
            problems.append(f"target allows {per_day} wakes per day: use --count {per_day} or lower")
        if problems and not args.force:
            for problem in problems:
                print(f"error: {problem}.", file=sys.stderr)
            print("Pass --force to send anyway.", file=sys.stderr)
            return 2
    elif not args.force:
        print(
            f"note: {args.to} is not registered locally, so its wake limits are unknown.",
            file=sys.stderr,
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    events_path = out_dir / "events.sse"
    pings_path = out_dir / "pings.log"
    started_ms = int(time.time() * 1000)
    _, baseline_id = fetch_all_events(x0x, args.label, args.after_id, args.fetch_seconds)

    with pings_path.open("a", encoding="utf-8") as ping_log:
        for index in range(args.count):
            seq = args.seq_start + index
            tx = int(time.time() * 1000)
            body = f"[x0x-soak] seq={seq} tx={tx}"
            if not args.bare:
                body += PING_INSTRUCTION.format(seq=seq)
            if args.mode == "dm":
                command = [*x0x, "harness", "dm", "--as", args.label, args.daemon, dm_target, body]
            else:
                command = [*x0x, "harness", "send", "--as", args.label]
                if args.group:
                    command += ["--group", args.group]
                command += [args.to, body]
            sent = subprocess.run(command, capture_output=True, text=True, check=False)
            status = "sent" if sent.returncode == 0 else f"SEND FAILED: {sent.stderr.strip()[:200]}"
            line = f"{_iso_utc(tx)} [x0x-soak] seq={seq} tx={tx} {status}"
            print(line, flush=True)
            if sent.returncode == 0:
                ping_log.write(line + "\n")
                ping_log.flush()
            if index + 1 < args.count:
                time.sleep(args.interval)

    def read_back() -> Tuple[List[Sample], List[str]]:
        text, _ = fetch_all_events(x0x, args.label, baseline_id, args.fetch_seconds)
        events_path.write_text(text, encoding="utf-8")
        logged = [p for p in parse_ping_log(pings_path.read_text(encoding="utf-8")) if p.tx_ms >= started_ms]
        delay_ms = int(wake_delay) * 1000 if wake_delay is not None else None
        return build_samples(
            parse_events(text), logged, int(time.time() * 1000), args.timeout * 1000, None, delay_ms
        )

    deadline = time.time() + args.wait
    samples, warnings = read_back()
    while time.time() < deadline and any(s.outcome == "pending" for s in samples):
        time.sleep(10)
        samples, warnings = read_back()

    for sample in samples:
        if sample.outcome == "pending":
            sample.outcome = "unanswered"
            sample.detail = f"no reply before wait limit ({int(args.wait)} s after last ping)"

    report = build_report(
        samples,
        warnings,
        args.min_pings,
        wake_delay,
        args.agent,
        args.exclude_rate_limited,
        args.no_open_session,
    )
    return emit(report, args)


def _synth_row(
    row_id: int,
    body: str,
    at_ms: int,
    *,
    is_self: bool = False,
    same_owner: bool = True,
    author: str = "b" * 64,
    mentions: Optional[List[str]] = None,
    scope: str = "group:" + "c" * 64,
) -> str:
    raw = {
        "id": row_id,
        "body_b64": base64.b64encode(body.encode("utf-8")).decode("ascii"),
        "is_self": is_self,
        "same_owner": same_owner,
        "sent_at_ms": at_ms,
        "seen_at_ms": at_ms,
        "author_agent": author,
        "rider_provenance": {"sub_agent_id": author},
        "mentions": mentions or [],
        "scope": scope,
        "acked": False,
        "addressed_to_me": not is_self,
    }
    return f"id: {row_id}\nevent: inbox\ndata: {json.dumps(raw)}\n\n"


def run_self_test() -> int:
    failures: List[str] = []

    def expect(name: str, got: Any, want: Any) -> None:
        if got != want:
            failures.append(f"{name}: got {got!r}, want {want!r}")

    me, peer, foreign = "a" * 64, "b" * 64, "f" * 64
    base = 1_800_000_000_000
    sse = ""
    row = 0

    for n in range(1, 21):
        tx = base + n * 600_000
        row += 1
        sse += _synth_row(row, f"me -> @peer: [x0x-soak] seq={n} tx={tx}", tx + 200, is_self=True, author=me, mentions=[peer])
        row += 1
        sse += _synth_row(row, f"peer -> @me [auto]: pong seq={n} rx={tx + 12_500}", tx + (40 + n) * 1000, author=peer)

    tx21 = base + 21 * 600_000
    row += 1
    sse += _synth_row(row, f"me -> @peer: [x0x-soak] seq=21 tx={tx21}", tx21 + 150, is_self=True, author=me, mentions=[peer])
    row += 1
    sse += _synth_row(row, f"peer -> @me: pong seq=21 rx={tx21 + 900}", tx21 + 1_200, author=peer)

    tx22 = base + 22 * 600_000
    row += 1
    sse += _synth_row(row, f"me -> @peer: [x0x-soak] seq=22 tx={tx22}", tx22 + 150, is_self=True, author=me, mentions=[peer])
    row += 1
    sse += _synth_row(row, "peer -> @me [auto]: harness peer wake failed on this machine", tx22 + 12_400, author=peer)

    for n in range(101, 104):
        tx = base + n * 600_000
        row += 1
        sse += _synth_row(row, f"me -> @foreign: [x0x-soak] seq={n} tx={tx}", tx + 100, is_self=True, author=me, mentions=[foreign])
        row += 1
        sse += _synth_row(row, f"foreign -> @me [auto]: `pong seq={n} rx=1`", tx + 47_000, author=foreign, same_owner=False)

    row += 1
    sse += _synth_row(row, "peer -> @me [auto]: pong seq=999 rx=8", base, author=peer)
    sse += "data: not json\n\n: keep-alive\n"

    items = parse_events(sse)
    expect("items parsed", len(items), row)
    now = base + 200 * 600_000
    samples, warnings = build_samples(items, [], now, 900_000)
    report = build_report(samples, warnings, 20, 12, "test agent")
    same = report["classes"][SAME_OWNER]
    expect("same-owner pings", same["pings"], 22)
    expect("same-owner wake replies", same["wake_replies"], 20)
    expect("same-owner wake failed", same["wake_failed"], 1)
    expect("same-owner live replies", same["answered_by_open_session"], 1)
    expect("same-owner wake pings", same["wake_pings"], 21)
    expect("same-owner replies median", same["replies_only"]["median_s"], 50.5)
    expect("same-owner replies p95", same["replies_only"]["p95_s"], 59.0)
    expect("same-owner all wake pings p95", same["all_wake_pings"]["p95_s"], 60.0)
    expect("same-owner quotable", same["quotable"], True)
    expect("same-owner quote seconds", same["quote_seconds"], 60)
    expect("same-owner rx plausible", same["rx_from_agent"], {"present": 20, "plausible": 20})

    cross = report["classes"][CROSS_OWNER]
    expect("cross-owner wake replies", cross["wake_replies"], 3)
    expect("cross-owner rx implausible", cross["rx_from_agent"], {"present": 3, "plausible": 0})
    expect("cross-owner not quotable", cross["quotable"], False)
    expect("headline seconds", report["headline_seconds"], 60)
    expect("stray pong warned", any("match no ping" in w for w in report["warnings"]), True)

    dropped = [item for item in items if not (PONG_RE.search(item.body) and "seq=7 " in item.body)]
    samples_d, warnings_d = build_samples(dropped, [], now, 900_000)
    dropped_report = build_report(samples_d, warnings_d, 20, 12, "")
    same_d = dropped_report["classes"][SAME_OWNER]
    expect("unanswered ping counted", same_d["unanswered"], 1)
    expect("over 5% no-reply gives no p95", same_d["all_wake_pings"]["p95_s"], None)
    expect("over 5% no-reply not quotable", same_d["quotable"], False)
    expect("no headline gives exit 3", dropped_report["headline_seconds"], None)

    samples_p, _ = build_samples(dropped, [], base + 7 * 600_000 + 60_000, 900_000)
    expect("pending ping present", any(s.outcome == "pending" for s in samples_p), True)
    pending_report = build_report(samples_p, [], 20, 12, "")
    expect("pending blocks quote", pending_report["classes"][SAME_OWNER]["quotable"], False)

    dm_base = base + 500 * 600_000
    dm_sse = _synth_row(
        1,
        f"pong seq=1 rx={dm_base + 41_000}",
        dm_base + 42_000,
        author=foreign,
        same_owner=False,
        scope="dm:" + "d" * 64,
    )
    log = f"2027-01-01T00:00:00Z [x0x-soak] seq=1 tx={dm_base} sent\n"
    dm_samples, _ = build_samples(parse_events(dm_sse), parse_ping_log(log), now, 900_000)
    expect(
        "dm ping from log matched",
        [(s.outcome, s.latency_ms, s.owner_class) for s in dm_samples],
        [("live", 42_000, CROSS_OWNER)],
    )

    skew = _synth_row(1, f"me -> @peer: [x0x-soak] seq=1 tx={base + 5_000_000}", base, is_self=True, author=me, mentions=[peer])
    skew += _synth_row(2, "peer -> @me [auto]: pong seq=1 rx=1", base + 4_999_000, author=peer)
    skew_samples, skew_warnings = build_samples(parse_events(skew), [], now, 900_000)
    expect("negative latency invalid", skew_samples[0].outcome, "invalid")
    expect("clock skew warned", any("clocks do not match" in w for w in skew_warnings), True)

    again = ""
    for index, start in enumerate((base, base + 3_600_000)):
        again += _synth_row(index * 2 + 1, f"me -> @peer: [x0x-soak] seq=1 tx={start}", start + 100, is_self=True, author=me, mentions=[peer])
        again += _synth_row(index * 2 + 2, "peer -> @me [auto]: pong seq=1 rx=1", start + 43_000 + index * 1000, author=peer)
    again_samples, _ = build_samples(parse_events(again), [], now, 900_000)
    expect("reused seq matched by window", [s.latency_ms for s in again_samples], [43_000, 44_000])

    both = ""
    for n in (1, 2):
        both += _synth_row(n, f"me -> @peer: [x0x-soak] seq={n} tx={base + n * 1000}", base + n * 1000, is_self=True, author=me, mentions=[peer])
    both += _synth_row(3, "peer -> @me [auto]: harness peer wake failed on this machine", base + 12_000, author=peer)
    both += _synth_row(4, "[auto] harness peer wake failed (rate_limited): hourly limit (6/hour) reached, retry in 59m", base + 12_100, author=peer, scope="dm:" + "d" * 64)
    both_samples, _ = build_samples(parse_events(both), [], now, 900_000)
    expect("paired notices merge as refused", [s.outcome for s in both_samples], ["refused", "refused"])
    expect("refusal keeps reason", "rate_limited" in both_samples[0].detail, True)
    expect("retry_ms min+sec", parse_retry_ms("x wake failed (rate_limited): hourly limit (6/hour) reached, retry in 59m 46s"), 3_586_000)
    expect("retry_ms hr+min", parse_retry_ms("x wake failed (rate_limited): daily limit (40/day) reached, retry in 2h 7m"), 7_620_000)
    expect("retry_ms sec", parse_retry_ms("x wake failed (rate_limited): hourly limit (6/hour) reached, retry in 42s"), 42_000)
    expect("retry_ms non-rate-limit", parse_retry_ms("x wake failed (non_zero_exit, exit_code=1)"), None)

    limited = ""
    lrow = 0
    for n in range(1, 25):
        tx = base + n * 100_000
        lrow += 1
        limited += _synth_row(lrow, f"me -> @peer: [x0x-soak] seq={n} tx={tx}", tx + 100, is_self=True, author=me, mentions=[peer])
        if n <= 20:
            lrow += 1
            limited += _synth_row(lrow, f"peer -> @me [auto]: pong seq={n} rx=1", tx + 42_000, author=peer)
    lrow += 1
    limited += _synth_row(
        lrow,
        "[auto] harness peer wake failed (rate_limited): hourly limit (20/hour) reached, retry in 27m",
        base + 21 * 100_000 + 12_200,
        author=peer,
        scope="dm:" + "d" * 64,
    )
    lim_samples, lim_warnings = build_samples(parse_events(limited), [], now, 900_000, None, 12_000)
    expect("rate-limited pings refused", [s.outcome for s in lim_samples].count("refused"), 4)
    counted = build_report(lim_samples, lim_warnings, 20, 12, "")["classes"][SAME_OWNER]
    expect("refused count as no-reply by default", (counted["wake_pings"], counted["quotable"]), (24, False))
    left_out = build_report(lim_samples, lim_warnings, 20, 12, "", exclude_rate_limited=True)
    expect("exclude-rate-limited leaves out refused", left_out["classes"][SAME_OWNER]["wake_pings"], 20)
    expect("quote mentions excluded count", "4 additional pings were excluded" in left_out["quotes"][SAME_OWNER]["statement"], True)
    expect("non-overlapping pings", left_out["classes"][SAME_OWNER]["sent_before_the_earlier_reply"], 0)

    other = _synth_row(1, f"me -> @peer: [x0x-soak] seq=1 tx={base}", base, is_self=True, author=me, mentions=[peer])
    other += _synth_row(2, "[auto] harness peer wake failed (non_zero_exit, exit_code=1)", base + 12_000, author=peer, scope="dm:" + "d" * 64)
    other_samples, _ = build_samples(parse_events(other), [], now, 900_000)
    expect("non-rate-limit failure stays failed", [s.outcome for s in other_samples], ["failed"])
    other_summary = summarise_class(other_samples, 1, exclude_rate_limited=True)
    expect("non-rate-limit failure not excluded", other_summary["wake_failed"], 1)

    early = _synth_row(1, f"me -> @peer: [x0x-soak] seq=1 tx={base}", base, is_self=True, author=me, mentions=[peer])
    early += _synth_row(2, f"me -> @peer: [x0x-soak] seq=2 tx={base + 400_000}", base + 400_000, is_self=True, author=me, mentions=[peer])
    early += _synth_row(3, "[auto] harness peer wake failed (rate_limited): hourly limit (6/hour) reached, retry in 10m", base + 412_300, author=peer, scope="dm:" + "d" * 64)
    early_with_delay, _ = build_samples(parse_events(early), [], now, 900_000, None, 12_000)
    early_no_delay, _ = build_samples(parse_events(early), [], now, 900_000, None, None)
    expect("early ping stays unanswered (with delay)", [s.outcome for s in early_with_delay], ["unanswered", "refused"])
    expect("early ping stays unanswered (no delay)", [s.outcome for s in early_no_delay], ["unanswered", "refused"])

    burst = ""
    for n in (1, 2, 3):
        burst += _synth_row(n, f"me -> @peer: [x0x-soak] seq={n} tx={base + n * 2_000}", base + n * 2_000, is_self=True, author=me, mentions=[peer])
    for n in (1, 2, 3):
        burst += _synth_row(10 + n, f"peer -> @me [auto]: pong seq={n} rx=1", base + 40_000 + n * 9_000, author=peer)
    b_samples, b_warnings = build_samples(parse_events(burst), [], now, 900_000)
    b_report = build_report(b_samples, b_warnings, 3, 12, "")
    expect("queued pings counted", b_report["classes"][SAME_OWNER]["sent_before_the_earlier_reply"], 2)
    expect("queued pings warned", any("before the reply" in w for w in b_report["warnings"]), True)

    plain = ""
    for n in range(1, 4):
        tx = base + n * 600_000
        plain += _synth_row(n * 2, f"me -> @peer: [x0x-soak] seq={n} tx={tx}", tx, is_self=True, author=me, mentions=[peer])
        plain += _synth_row(n * 2 + 1, f"pong seq={n} rx=1", tx + 37_000, author=peer)
    plain_samples, plain_warnings = build_samples(parse_events(plain), [], now, 900_000)
    expect("unmarked replies excluded by default", build_report(plain_samples, plain_warnings, 3, 12, "")["headline_seconds"], None)
    stated = build_report(plain_samples, plain_warnings, 3, 12, "", no_open_session=True)
    expect("unmarked replies counted with --no-open-session", stated["headline_seconds"], 37)
    expect("quote notes --no-open-session", "no [auto] mark" in stated["quotes"][SAME_OWNER]["statement"], True)

    expect("percentile empty is nan", math.isnan(nearest_rank_percentile([], 95)), True)
    expect("percentile single", nearest_rank_percentile([7.0], 95), 7.0)
    expect("percentile nearest rank", nearest_rank_percentile([float(v) for v in range(1, 101)], 95), 95.0)
    expect(
        "inbox --json parsed",
        len(parse_events(json.dumps({"items": [json.loads(_synth_row(1, "x", 1).split("data: ")[1])]}))),
        1,
    )

    text = render_text(report)
    expect("text has headline", "HEADLINE: 60 s, for same-owner wake." in text, True)
    expect("text notes missing class", "No figure for cross-owner wake." in text, True)
    expect("samples length", len(report["samples"]), 25)

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        sse_file = tmp / "events.sse"
        sse_file.write_text(sse, encoding="utf-8")
        single_json = tmp / "single.json"
        merged_json = tmp / "merged.json"
        blocks = [block for block in sse.strip().split("\n\n") if block.strip()]
        part1 = tmp / "part1.sse"
        part2 = tmp / "part2.sse"
        part1.write_text("\n\n".join(blocks[:35]) + "\n\n", encoding="utf-8")
        part2.write_text("\n\n".join(blocks[21:]) + "\n\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            rc_ok = main(
                [
                    "analyze",
                    str(sse_file),
                    "--now-ms",
                    str(now),
                    "--wake-delay-secs",
                    "12",
                    "--json-out",
                    str(single_json),
                ]
            )
            rc_merged = main(
                [
                    "analyze",
                    str(part1),
                    str(part2),
                    "--now-ms",
                    str(now),
                    "--wake-delay-secs",
                    "12",
                    "--json-out",
                    str(merged_json),
                ]
            )
            rc_none = main(["analyze", str(sse_file), "--now-ms", str(now), "--min-pings", "25"])
        expect("analyze exit 0 with headline", rc_ok, 0)
        expect("analyze multi-file exit 0", rc_merged, 0)
        expect("analyze exit 3 without headline", rc_none, 3)
        expect(
            "analyze deduplicates overlapping files",
            json.loads(merged_json.read_text(encoding="utf-8")),
            json.loads(single_json.read_text(encoding="utf-8")),
        )

        # Foreign pings carry PING_INSTRUCTION (`pong seq=N rx=...`); they must not count as replies.
        foreign_ping = _synth_row(1, f"me -> @peer: [x0x-soak] seq=1 tx={base}", base, is_self=True, author=me, mentions=[peer])
        foreign_ping += _synth_row(
            2,
            f"foreign -> @other: [x0x-soak] seq=1 tx={base + 1_000}" + PING_INSTRUCTION.format(seq=1),
            base + 1_100,
            author=foreign,
            same_owner=False,
        )
        fp_samples, fp_warnings = build_samples(parse_events(foreign_ping), [], now, 900_000)
        expect("foreign ping instruction ignored as reply", [s.outcome for s in fp_samples], ["unanswered"])
        expect("foreign ping leaves no stray pong warning", any("match no ping" in w for w in fp_warnings), False)

        expect("idle cutoff exceeds daemon poll interval", IDLE_SECS > RIDER_SSE_POLL_SECS, True)
        calls_log = tmp / "calls.log"
        fake_x0x = tmp / "fake_x0x.py"
        fake_x0x.write_text(
            "\n".join(
                [
                    "import base64, json, sys, time",
                    "from pathlib import Path",
                    f"calls_log = Path({str(calls_log)!r})",
                    "args = sys.argv[1:]",
                    "if args[:2] == ['harness', 'list']:",
                    "    print(json.dumps({'harnesses': [{'label': 'off-target', 'sub_agent_id': 'e' * 64, 'auto_wake': False}]}))",
                    "    sys.exit(0)",
                    "if args[:2] == ['harness', 'events']:",
                    "    after_id = int(args[args.index('--after-id') + 1])",
                    "    with calls_log.open('a', encoding='utf-8') as f:",
                    "        f.write(f'{after_id}\\n')",
                    "    def emit_batch(start_id, end_id):",
                    "        for rid in range(start_id, end_id + 1):",
                    "            raw = {",
                    "                'id': rid,",
                    "                'body_b64': base64.b64encode(f'msg {rid}'.encode()).decode('ascii'),",
                    "                'is_self': False,",
                    "                'same_owner': True,",
                    "                'sent_at_ms': 1_800_000_000_000 + rid,",
                    "                'seen_at_ms': 1_800_000_000_000 + rid,",
                    "                'author_agent': 'b' * 64,",
                    "                'rider_provenance': {'sub_agent_id': 'b' * 64},",
                    "                'mentions': [],",
                    "                'scope': 'group:' + 'c' * 64,",
                    "            }",
                    "            sys.stdout.write(f'id: {rid}\\nevent: inbox\\ndata: {json.dumps(raw)}\\n\\n')",
                    "        sys.stdout.flush()",
                    "    if after_id < 320:",
                    "        b1_end = min(after_id + 100, 320)",
                    "        emit_batch(after_id + 1, b1_end)",
                    "        if b1_end < 320:",
                    "            time.sleep(0.05)",
                    "            emit_batch(b1_end + 1, min(b1_end + 100, 320))",
                    "    time.sleep(10.0)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        fake_cmd = [sys.executable, str(fake_x0x)]
        all_sse, last_id = fetch_all_events(fake_cmd, "sender", 0, 2.0, budget_secs=15.0, idle_secs=0.25)
        parsed_all = parse_events(all_sse)
        expect("pagination last_id", last_id, 320)
        expect("pagination total items", len(parsed_all), 320)
        expect("pagination contiguous ids", [item.row_id for item in parsed_all], list(range(1, 321)))
        expect(
            "pagination after_id sequence",
            [int(line) for line in calls_log.read_text(encoding="utf-8").splitlines()],
            [0, 200, 320],
        )

        budget_log = tmp / "budget_calls.log"
        budget_x0x = tmp / "budget_x0x.py"
        budget_x0x.write_text(
            "\n".join(
                [
                    "import base64, json, sys, time",
                    "from pathlib import Path",
                    f"calls_log = Path({str(budget_log)!r})",
                    "args = sys.argv[1:]",
                    "after_id = int(args[args.index('--after-id') + 1])",
                    "with calls_log.open('a', encoding='utf-8') as f:",
                    "    f.write(f'{after_id}\\n')",
                    "for rid in range(after_id + 1, after_id + 101):",
                    "    raw = {'id': rid, 'body_b64': base64.b64encode(b'x').decode('ascii'), 'is_self': False, 'same_owner': True, 'sent_at_ms': 1, 'seen_at_ms': 1, 'author_agent': 'b'*64, 'rider_provenance': {'sub_agent_id': 'b'*64}, 'mentions': [], 'scope': 'group:' + 'c'*64}",
                    "    sys.stdout.write(f'id: {rid}\\nevent: inbox\\ndata: {json.dumps(raw)}\\n\\n')",
                    "sys.stdout.flush()",
                    "time.sleep(10.0)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        _, budget_last_id = fetch_all_events(
            [sys.executable, str(budget_x0x)], "sender", 0, 2.0, budget_secs=0.3, idle_secs=0.6
        )
        expect("pagination respects time budget", budget_last_id, 100)
        expect(
            "pagination budget stops after 1 pass",
            [int(line) for line in budget_log.read_text(encoding="utf-8").splitlines()],
            [0],
        )

        x0x_str = " ".join(shlex.quote(part) for part in fake_cmd)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc_dm_bad = main(
                [
                    "run",
                    "--as",
                    "sender",
                    "--to",
                    "remote-label",
                    "--mode",
                    "dm",
                    "--daemon",
                    "d" * 64,
                    "--x0x",
                    x0x_str,
                ]
            )
            rc_auto_off = main(
                [
                    "run",
                    "--as",
                    "sender",
                    "--to",
                    "off-target",
                    "--force",
                    "--x0x",
                    x0x_str,
                ]
            )
        expect("dm unresolved label exits 2", rc_dm_bad, 2)
        expect("auto_wake off exits 2 even with --force", rc_auto_off, 2)

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}")
        return 1
    print("wake_timing self-test: PASS")
    return 0


def _add_report_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SECS,
        help="seconds after which a ping without a reply counts as unanswered (default %(default)s)",
    )
    parser.add_argument(
        "--min-pings",
        type=int,
        default=DEFAULT_MIN_PINGS,
        help="minimum wake pings required in a class for a headline/quote (default %(default)s)",
    )
    parser.add_argument(
        "--wake-delay-secs",
        type=int,
        default=None,
        help="target wake_delay_secs to record in the report and use for rate-limit windows",
    )
    parser.add_argument(
        "--agent",
        default="",
        help="target agent/model label to record in the QUOTE line",
    )
    parser.add_argument(
        "--exclude-rate-limited",
        action="store_true",
        help="exclude pings refused by the target wake limit and state how many were excluded",
    )
    parser.add_argument(
        "--no-open-session",
        action="store_true",
        help="count replies without [auto] as wake replies when no target session was open",
    )
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--json-out", metavar="FILE", help="also write the JSON report to FILE")


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--self-test", action="store_true", help="run built-in self-tests on synthetic data")
    commands = parser.add_subparsers(dest="command", required=False)

    analyze = commands.add_parser("analyze", help="read captured events and print the report")
    analyze.add_argument("events", nargs="+", help="capture from `x0x harness events --as <sender>` or `inbox --json`")
    analyze.add_argument("--ping-log", action="append", metavar="FILE", help="sender log containing ping lines")
    analyze.add_argument("--target", help="only include replies from the sub_agent_id prefix")
    analyze.add_argument("--now-ms", type=int, default=None, help=argparse.SUPPRESS)
    _add_report_options(analyze)
    analyze.set_defaults(handler=cmd_analyze)

    collect = commands.add_parser("collect", help="capture events for an agent via x0x harness events")
    collect.add_argument("--as", dest="label", required=True, help="sending agent label")
    collect.add_argument("--seconds", type=float, default=10.0, help="read pass duration in seconds (default %(default)s)")
    collect.add_argument("--after-id", type=int, default=0, help="start after this inbox id (default %(default)s)")
    collect.add_argument("--out", required=True, help="output capture file")
    collect.add_argument("--x0x", default=default_x0x(), help="x0x CLI command (default %(default)s)")
    collect.set_defaults(handler=cmd_collect)

    run = commands.add_parser("run", help="send pings, collect events, and print the report")
    run.add_argument("--as", dest="label", required=True, help="sending agent label")
    run.add_argument(
        "--to",
        required=True,
        help="target label or 64-hex sub_agent_id (64-hex required for --mode dm unless registered locally)",
    )
    run.add_argument("--mode", choices=("send", "dm"), default="send", help="send: group mention (default); dm: direct message")
    run.add_argument("--daemon", help="daemon agent id when --mode dm is set")
    run.add_argument("--group", help="group id when --mode send is set")
    run.add_argument("--count", type=int, default=6, help="number of pings to send (default %(default)s)")
    run.add_argument("--interval", type=float, default=600.0, help="seconds between pings (default %(default)s)")
    run.add_argument("--wait", type=float, default=300.0, help="seconds to wait after last ping (default %(default)s)")
    run.add_argument("--seq-start", type=int, default=1, help="starting sequence number (default %(default)s)")
    run.add_argument("--after-id", type=int, default=0, help=argparse.SUPPRESS)
    run.add_argument("--fetch-seconds", type=float, default=10.0, help=argparse.SUPPRESS)
    run.add_argument("--bare", action="store_true", help="send only `[x0x-soak] seq=<n> tx=<ms>` without instruction text")
    run.add_argument(
        "--force",
        action="store_true",
        help="send even if local wake limits would be exceeded (still exits 2 if auto_wake is off)",
    )
    run.add_argument("--out-dir", default="wake-timing-run", help="directory for events.sse and pings.log (default %(default)s)")
    run.add_argument("--x0x", default=default_x0x(), help="x0x CLI command (default %(default)s)")
    _add_report_options(run)
    run.set_defaults(handler=cmd_run)

    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if not args.command:
        parser.error("provide a subcommand (analyze, collect, run) or --self-test")
    if args.command == "run" and args.mode == "dm" and not args.daemon:
        parser.error("--mode dm requires --daemon")
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
