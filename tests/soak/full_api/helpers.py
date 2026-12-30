"""Side-effect-free helpers for the full-API soak: importing this module opens no file and no socket."""
import base64
import sys
import time
from pathlib import Path
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))
import gossip_diagnostics_pages as pages

ARM_ALLOCATOR = {"jemalloc": "jemalloc", "glibc": "system"}

PASS, FAIL, SOFT, SKIP = "pass", "fail", "soft", "skip"


def outcome_of(event):
    """Outcome of an events.jsonl row; XX-311 rows carry only `ok`."""
    return event.get("outcome") or (PASS if event.get("ok") else FAIL)


def preflight_problem(arm, status, dhat_linked):
    """Why a daemon cannot serve as `arm`, or None. `status` is the GET /status body."""
    if arm not in ARM_ALLOCATOR:
        return "unknown arm %r: expected one of %s" % (arm, ", ".join(sorted(ARM_ALLOCATOR)))
    if dhat_linked:
        return "x0xd is a profile-heap (dhat) build; its RSS is not comparable with either arm"
    allocator = status.get("allocator") if isinstance(status, dict) else None
    name = allocator.get("name") if isinstance(allocator, dict) else None
    want = ARM_ALLOCATOR[arm]
    if name != want:
        return "GET /status allocator.name is %r, arm %r needs %r" % (name, arm, want)
    return None


def poll_until(fetch, done, timeout, interval=0.25, clock=time.monotonic, sleep=time.sleep):
    """Call `fetch` until `done(value)` or `timeout` seconds pass. Returns (value, ok, elapsed)."""
    start = clock()
    while True:
        value = fetch()
        elapsed = clock() - start
        if done(value):
            return value, True, elapsed
        if elapsed >= timeout:
            return value, False, elapsed
        sleep(min(interval, timeout - elapsed))


def grant_outcome(status, body):
    """(outcome, reason) for POST /grants and POST /grants/:id/renew."""
    body = body if isinstance(body, dict) else {}
    if status in (409, 507):
        return SOFT, "recipient refused: %s" % (body.get("code") or body.get("error"))
    if status not in (200, 201):
        return FAIL, "status %s" % status
    delivery = body.get("delivery")
    if not isinstance(delivery, list) or not delivery:
        return FAIL, "no delivery rows"
    pending = [d for d in delivery if not d.get("delivered")]
    if not pending:
        return PASS, "delivered"
    if all(d.get("queued") for d in pending):
        return SOFT, "queued: %s" % "; ".join(str(d.get("error")) for d in pending)
    return FAIL, "neither delivered nor queued: %s" % "; ".join(str(d.get("error")) for d in pending)


def route_present(status, body):
    """Whether a request for an unknown id reached a handler.

    An unrouted path or method answers 404 or 405 without a JSON `error`; a handler answers with one.
    """
    return status in (200, 204) or (status == 404 and isinstance(body, dict) and "error" in body)


def is_active_member(body, agent):
    members = body.get("members") if isinstance(body, dict) else None
    return any(m.get("agent_id") == agent and m.get("state") == "active" for m in members or [])


def history_has_dm(body, sender, text):
    """Whether a GET /history/search body holds the inbound DM `text` from agent `sender`."""
    payload = base64.b64encode(text.encode()).decode()
    records = body.get("records") if isinstance(body, dict) else None
    return any(r.get("payload") == payload and r.get("author_agent") == sender
               and str(r.get("direction")).lower() == "inbound" for r in records or [])


def file_contains(f, needle, chunk=1 << 20):
    """Whether binary file `f` holds `needle`, reading `chunk` bytes at a time."""
    tail = b""
    while block := f.read(chunk):
        if needle in tail + block:
            return True
        tail = (tail + block)[-(len(needle) - 1):]
    return False


def proc_kb(text):
    """`Name: N kB` fields of /proc/<pid>/status or smaps_rollup."""
    out = {}
    for line in text.splitlines():
        name, sep, rest = line.partition(":")
        parts = rest.split()
        if sep and len(parts) == 2 and parts[1] == "kB" and parts[0].isdigit():
            out[name.strip()] = int(parts[0])
    return out


def topic_counts(gossip):
    """(subscribed, wire) topic counts from GET /diagnostics/gossip; None where absent.

    The endpoint pages both collections, so the counts are its totals, not the rows returned.
    """
    gossip = gossip if isinstance(gossip, dict) else {}
    return (pages.collection_total(gossip, "subscribed_topics"),
            pages.collection_total(gossip, "pubsub_stages.outbound_by_topic"))


# CONSENSUS.md section 4 of the XX-312 investigation. Provisional until one baseline run.
RSS_LIMITS = {
    "a": {"slope_mb": 1.5, "excess_mb": 60.0, "topics": 7.0, "card_pass_mb": 10.0},
    "b": {"slope_mb": 0.75, "excess_mb": 40.0, "topics": 2.0, "card_pass_mb": 10.0},
    "d": {"slope_mb": 0.3, "after_restart_only": True},
}
FIRST_CYCLE, LAST_CYCLE, BASE_CYCLE = 11, 41, 10
MIN_POINTS = 5
CARD_SETTLE_S = 900


def card_pass_window(k):
    """Uptime span that holds hourly card pass `k` and its settle time.

    x0xd shortens each publish interval by up to a tenth (GroupCardSchedule), so pass k starts
    anywhere from 3240k to 3600k seconds after start.
    """
    return 3240 * k, 3600 * k + CARD_SETTLE_S


def in_card_window(uptime):
    k = 1
    while card_pass_window(k)[0] <= uptime:
        if uptime < card_pass_window(k)[1]:
            return True
        k += 1
    return False


def median_slope(points):
    """Theil-Sen slope: the median of the slopes between every pair of (x, y) points."""
    slopes = [(y2 - y1) / (x2 - x1)
              for i, (x1, y1) in enumerate(points) for x2, y2 in points[i + 1:] if x2 != x1]
    return median(slopes) if slopes else None


def held_mb(sample):
    """RssAnon + VmSwap in MB. Swap counts, so memory pressure cannot hide growth."""
    if sample.get("rss_anon_kb") is None or sample.get("vm_swap_kb") is None:
        return None
    return (sample["rss_anon_kb"] + sample["vm_swap_kb"]) / 1024.0


def evaluate_bounded_rss(samples, limits):
    """Bounded-RSS assertion for one node.

    Returns {"verdict": PASS|FAIL|INCOMPLETE, "checks": [...]}. A check whose data is missing has
    ok None, and the verdict is then INCOMPLETE unless another check failed.
    """
    checks = []

    def add(name, value, limit, note=""):
        ok = None if value is None else value <= limit
        checks.append({"check": name, "value": value, "limit": limit, "ok": ok, "note": note})

    rows = sorted((s for s in samples if s.get("cycle", 0) >= 1 and held_mb(s) is not None
                   and s.get("uptime_s") is not None), key=lambda s: s["cycle"])
    after_restart = limits.get("after_restart_only", False)
    window = [s for s in rows if FIRST_CYCLE <= s["cycle"] <= LAST_CYCLE]
    pids = {s.get("pid") for s in rows if BASE_CYCLE <= s["cycle"] <= LAST_CYCLE}
    if after_restart:
        window = [s for s in window if s.get("restarted")]
    else:
        window = [s for s in window if not in_card_window(s["uptime_s"])]
    comparable = after_restart or len(pids) <= 1
    enough = comparable and len(window) >= MIN_POINTS and max(
        (s["cycle"] for s in rows), default=0) >= LAST_CYCLE
    note = "%d points" % len(window)
    if not comparable:
        note += "; the daemon restarted between cycles %d and %d" % (BASE_CYCLE, LAST_CYCLE)
    elif not enough:
        note += "; needs %d points and a run to cycle %d" % (MIN_POINTS, LAST_CYCLE)

    slope = median_slope([(s["cycle"], held_mb(s)) for s in window])
    add("median slope, MB/cycle", slope if enough else None, limits["slope_mb"],
        note if enough or slope is None else "%s; so far %.2f" % (note, slope))

    if "excess_mb" in limits:
        base = next((held_mb(s) for s in rows if s["cycle"] == BASE_CYCLE), None)
        later = [held_mb(s) for s in rows if BASE_CYCLE < s["cycle"] <= LAST_CYCLE]
        excess = max(later) - base if base is not None and later and comparable else None
        add("largest rise over cycle %d, MB" % BASE_CYCLE, excess, limits["excess_mb"])

    if "topics" in limits:
        topics = median_slope([(s["cycle"], s["subscribed_topics"]) for s in window
                               if s.get("subscribed_topics") is not None])
        add("subscribed topics per cycle", topics if enough else None, limits["topics"])

    if "card_pass_mb" in limits:
        held = []
        k = 1
        while comparable and rows and card_pass_window(k)[1] <= max(s["uptime_s"] for s in rows):
            start, end = card_pass_window(k)
            before = [s for s in rows if s["uptime_s"] < start]
            after = [s for s in rows if s["uptime_s"] >= end]
            if before and after:
                cycles = after[0]["cycle"] - before[-1]["cycle"]
                held.append(held_mb(after[0]) - held_mb(before[-1]) - max(slope or 0.0, 0.0) * cycles)
            k += 1
        add("held after a card pass, MB", max(held) if held else None, limits["card_pass_mb"],
            "%d passes; growth at the median slope is subtracted" % len(held))

    results = [c["ok"] for c in checks]
    verdict = "FAIL" if False in results else "INCOMPLETE" if None in results else "PASS"
    return {"verdict": verdict, "checks": checks}
