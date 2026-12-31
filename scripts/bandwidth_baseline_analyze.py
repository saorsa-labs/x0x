#!/usr/bin/env python3
"""Analyse two x0xd /diagnostics/gossip snapshots into an A0 bandwidth report.

Computes per-topic, per-kind, per-cause, forwarded-vs-local, duplicate-ratio,
upload_cap, and dm_bus_payload_kinds deltas and rates from cumulative counters.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import gossip_diagnostics_pages as pages

TOPIC_COLLECTIONS = (
    "pubsub_stages.outbound_by_topic",
    "pubsub_stages.ingress_by_topic",
    "outbound_by_topic_named",
    "subscribed_topics",
    "inbound_by_topic",
)
TOPIC_KINDS = ("eager", "ihave", "iwant", "anti_entropy")
LOCAL_UPLOAD_CLASSES = ("never_wait", "brief_wait", "hold_back")


def checked_delta(before: int, after: int, label: str) -> int:
    if after < before:
        raise ValueError(f"counter reset for {label}: {before} -> {after}")
    return after - before


def unwrap_envelope(payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("ok") is False:
        raise ValueError(f"diagnostics snapshot reported error: {payload}")
    data = payload.get("data")
    if isinstance(data, dict) and "pubsub_stages" in data:
        return data
    return payload


def require_all_topics(*snapshots: dict[str, Any]) -> None:
    """Refuse one page of a paged response: its topic deltas would be wrong."""
    for snapshot in snapshots:
        missing = pages.incomplete(snapshot, TOPIC_COLLECTIONS)
        if missing:
            raise ValueError(
                f"snapshot holds only one page of {', '.join(missing)}; "
                "fetch all pages with scripts/gossip_diagnostics_pages.py"
            )


def extract_topic_names(snapshot: dict[str, Any]) -> dict[str, str]:
    names: dict[str, str] = {}
    for row in snapshot.get("subscribed_topics", []):
        tid = row.get("topic_id_hex8")
        name = row.get("name")
        if tid and name:
            names[tid] = name
    for row in snapshot.get("outbound_by_topic_named", []):
        tid = row.get("topic_id_hex8")
        name = row.get("name")
        if tid and name and name != "unknown-hex":
            names.setdefault(tid, name)
    return names


def diff_nested_kind_counts(
    before: dict[str, Any],
    after: dict[str, Any],
    dt: float,
    prefix: str,
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for key in sorted(set(before) | set(after)):
        b_row = before.get(key, {})
        a_row = after.get(key, {})
        d_msgs = checked_delta(
            int(b_row.get("msgs", 0)),
            int(a_row.get("msgs", 0)),
            f"{prefix}.{key}.msgs",
        )
        d_bytes = checked_delta(
            int(b_row.get("bytes", 0)),
            int(a_row.get("bytes", 0)),
            f"{prefix}.{key}.bytes",
        )
        result[key] = {
            "msgs": d_msgs,
            "bytes": d_bytes,
            "msgs_per_sec": d_msgs / dt,
            "bytes_per_sec": d_bytes / dt,
            "avg_bytes": (d_bytes / d_msgs) if d_msgs else 0.0,
        }
    return result


def analyze_window(
    before_raw: dict[str, Any],
    after_raw: dict[str, Any],
    *,
    dt_override: float | None = None,
    status_before: dict[str, Any] | None = None,
    status_after: dict[str, Any] | None = None,
    extra_topic_names: dict[str, str] | None = None,
) -> dict[str, Any]:
    before = unwrap_envelope(before_raw)
    after = unwrap_envelope(after_raw)
    require_all_topics(before, after)

    uptime0 = int(before.get("uptime_secs", 0))
    uptime1 = int(after.get("uptime_secs", 0))
    if uptime1 < uptime0:
        raise ValueError(
            f"daemon restart detected: uptime_secs went backwards ({uptime0} -> {uptime1})"
        )
    uptime_delta = uptime1 - uptime0
    dt = float(dt_override) if dt_override is not None else float(uptime_delta)
    if dt <= 0:
        raise ValueError(f"window duration must be positive, got {dt}")

    names = extract_topic_names(before)
    names.update(extract_topic_names(after))
    if extra_topic_names:
        for tid, name in extra_topic_names.items():
            names.setdefault(tid, name)

    ps0 = before.get("pubsub_stages", {})
    ps1 = after.get("pubsub_stages", {})

    per_kind = diff_nested_kind_counts(
        ps0.get("outbound_by_kind", {}),
        ps1.get("outbound_by_kind", {}),
        dt,
        "outbound_by_kind",
    )

    eager_total_msgs = per_kind.get("eager", {}).get("msgs", 0)
    eager_total_bytes = per_kind.get("eager", {}).get("bytes", 0)

    causes0 = ps0.get("eager_send_causes", {})
    causes1 = ps1.get("eager_send_causes", {})
    per_cause: dict[str, dict[str, Any]] = {}
    for cause in sorted(set(causes0) | set(causes1)):
        d_msgs = checked_delta(
            int(causes0.get(cause, 0)),
            int(causes1.get(cause, 0)),
            f"eager_send_causes.{cause}",
        )
        share = (d_msgs / eager_total_msgs) if eager_total_msgs else 0.0
        est_bytes = int(round(eager_total_bytes * share)) if eager_total_msgs else 0
        per_cause[cause] = {
            "msgs": d_msgs,
            "msgs_per_sec": d_msgs / dt,
            "share_of_eager_msgs": share,
            "estimated_bytes": est_bytes,
            "estimated_bytes_per_sec": (eager_total_bytes * share) / dt,
        }

    ing0 = ps0.get("ingress_by_topic", {})
    ing1 = ps1.get("ingress_by_topic", {})
    ob0 = ps0.get("outbound_by_topic", {})
    ob1 = ps1.get("outbound_by_topic", {})

    total_accepted_unique = 0
    total_topic_replays = 0
    per_topic: list[dict[str, Any]] = []
    for tid in sorted(set(ob0) | set(ob1)):
        t0 = ob0.get(tid, {})
        t1 = ob1.get(tid, {})
        if tid in ob0 and tid not in ob1:
            raise ValueError(f"topic disappeared between snapshots: {tid}")
        kinds: dict[str, dict[str, Any]] = {}
        topic_total_bytes = 0
        topic_total_msgs = 0
        for kind in sorted(set(TOPIC_KINDS) | set(t0) | set(t1)):
            d_bytes = checked_delta(
                int(t0.get(kind, {}).get("bytes", 0)),
                int(t1.get(kind, {}).get("bytes", 0)),
                f"outbound_by_topic.{tid}.{kind}.bytes",
            )
            d_msgs = checked_delta(
                int(t0.get(kind, {}).get("msgs", 0)),
                int(t1.get(kind, {}).get("msgs", 0)),
                f"outbound_by_topic.{tid}.{kind}.msgs",
            )
            topic_total_bytes += d_bytes
            topic_total_msgs += d_msgs
            kinds[kind] = {
                "bytes": d_bytes,
                "msgs": d_msgs,
                "bytes_per_sec": d_bytes / dt,
                "avg_bytes": (d_bytes / d_msgs) if d_msgs else 0.0,
            }

        i0 = ing0.get(tid, {})
        i1 = ing1.get(tid, {})
        d_unique = checked_delta(
            int(i0.get("accepted_unique", 0)),
            int(i1.get("accepted_unique", 0)),
            f"ingress_by_topic.{tid}.accepted_unique",
        )
        d_replay = checked_delta(
            int(i0.get("payload_replay_dropped", 0)),
            int(i1.get("payload_replay_dropped", 0)),
            f"ingress_by_topic.{tid}.payload_replay_dropped",
        )
        eager_bytes = kinds["eager"]["bytes"]
        eager_msgs = kinds["eager"]["msgs"]
        per_topic.append(
            {
                "topic_id_hex8": tid,
                "name": names.get(tid, "unknown-hex"),
                "total_bytes": topic_total_bytes,
                "total_bytes_per_sec": topic_total_bytes / dt,
                "total_msgs": topic_total_msgs,
                "eager_bytes": eager_bytes,
                "eager_bytes_per_sec": eager_bytes / dt,
                "eager_msgs": eager_msgs,
                "eager_avg_bytes": (eager_bytes / eager_msgs) if eager_msgs else 0.0,
                "accepted_unique": d_unique,
                "payload_replay_dropped": d_replay,
                "eager_sends_per_unique": (eager_msgs / d_unique) if d_unique else None,
                "kinds": kinds,
            }
        )

    for tid in sorted(set(ing0) | set(ing1)):
        i0 = ing0.get(tid, {})
        i1 = ing1.get(tid, {})
        total_accepted_unique += checked_delta(
            int(i0.get("accepted_unique", 0)),
            int(i1.get("accepted_unique", 0)),
            f"ingress_by_topic.{tid}.accepted_unique",
        )
        total_topic_replays += checked_delta(
            int(i0.get("payload_replay_dropped", 0)),
            int(i1.get("payload_replay_dropped", 0)),
            f"ingress_by_topic.{tid}.payload_replay_dropped",
        )

    per_topic.sort(key=lambda row: (-row["total_bytes"], row["topic_id_hex8"]))

    pre_verify_dups = checked_delta(
        int(ps0.get("eager_duplicate_dropped_pre_verify", 0)),
        int(ps1.get("eager_duplicate_dropped_pre_verify", 0)),
        "pubsub_stages.eager_duplicate_dropped_pre_verify",
    )
    global_payload_replays = checked_delta(
        int(ps0.get("payload_replay_dropped", 0)),
        int(ps1.get("payload_replay_dropped", 0)),
        "pubsub_stages.payload_replay_dropped",
    )
    total_dups = pre_verify_dups + global_payload_replays
    duplicates = {
        "accepted_unique": total_accepted_unique,
        "eager_duplicate_dropped_pre_verify": pre_verify_dups,
        "payload_replay_dropped": global_payload_replays,
        "topic_payload_replay_dropped": total_topic_replays,
        "total_duplicates": total_dups,
        "duplicates_per_unique_message": (
            total_dups / total_accepted_unique if total_accepted_unique else 0.0
        ),
        "pre_verify_duplicates_per_unique": (
            pre_verify_dups / total_accepted_unique if total_accepted_unique else 0.0
        ),
    }

    uc0 = before.get("upload_cap", {})
    uc1 = after.get("upload_cap", {})
    sb0 = uc0.get("sent_bytes", {})
    sb1 = uc1.get("sent_bytes", {})
    uc_total = checked_delta(
        int(sb0.get("total", 0)),
        int(sb1.get("total", 0)),
        "upload_cap.sent_bytes.total",
    )
    uc_classes: dict[str, dict[str, Any]] = {}
    for cls in sorted(set(sb0) | set(sb1)):
        if cls == "total":
            continue
        d_bytes = checked_delta(
            int(sb0.get(cls, 0)),
            int(sb1.get(cls, 0)),
            f"upload_cap.sent_bytes.{cls}",
        )
        uc_classes[cls] = {
            "bytes": d_bytes,
            "bytes_per_sec": d_bytes / dt,
            "share": (d_bytes / uc_total) if uc_total else 0.0,
        }
    upload_cap = {
        "enabled_at_start": bool(uc0.get("enabled", False)),
        "enabled_at_end": bool(uc1.get("enabled", False)),
        "cap_bytes_per_sec": int(uc1.get("cap_bytes_per_sec", 0)),
        "max_upload_mbps": uc1.get("max_upload_mbps"),
        "total_bytes": uc_total,
        "total_bytes_per_sec": uc_total / dt,
        "classes": uc_classes,
        "brief_wait_events": checked_delta(
            int(uc0.get("brief_wait_events", 0)),
            int(uc1.get("brief_wait_events", 0)),
            "upload_cap.brief_wait_events",
        ),
        "hold_back_events": checked_delta(
            int(uc0.get("hold_back_events", 0)),
            int(uc1.get("hold_back_events", 0)),
            "upload_cap.hold_back_events",
        ),
        "forwarded_gossip_degraded_msgs": checked_delta(
            int(uc0.get("forwarded_gossip_degraded_msgs", 0)),
            int(uc1.get("forwarded_gossip_degraded_msgs", 0)),
            "upload_cap.forwarded_gossip_degraded_msgs",
        ),
    }

    p0 = before.get("participation", {})
    p1 = after.get("participation", {})
    relay_bytes = checked_delta(
        int(p0.get("relay_bytes", 0)),
        int(p1.get("relay_bytes", 0)),
        "participation.relay_bytes",
    )
    relay_msgs = checked_delta(
        int(p0.get("relay_msgs", 0)),
        int(p1.get("relay_msgs", 0)),
        "participation.relay_msgs",
    )
    epidemic_bytes = checked_delta(
        int(p0.get("epidemic_forward_bytes", 0)),
        int(p1.get("epidemic_forward_bytes", 0)),
        "participation.epidemic_forward_bytes",
    )
    epidemic_msgs = checked_delta(
        int(p0.get("epidemic_forward_msgs", 0)),
        int(p1.get("epidemic_forward_msgs", 0)),
        "participation.epidemic_forward_msgs",
    )
    orig0 = ps0.get("outbound_publish_origin", {})
    orig1 = ps1.get("outbound_publish_origin", {})
    orig_local_bytes = checked_delta(
        int(orig0.get("local_bytes", 0)),
        int(orig1.get("local_bytes", 0)),
        "outbound_publish_origin.local_bytes",
    )
    orig_relay_bytes = checked_delta(
        int(orig0.get("relay_bytes", 0)),
        int(orig1.get("relay_bytes", 0)),
        "outbound_publish_origin.relay_bytes",
    )
    forwarded_cap_bytes = uc_classes.get("forwarded_gossip", {}).get("bytes", 0)
    local_cap_bytes = sum(
        uc_classes.get(cls, {}).get("bytes", 0) for cls in LOCAL_UPLOAD_CLASSES
    )

    forwarded_vs_local = {
        "upload_cap_forwarded_bytes": forwarded_cap_bytes,
        "upload_cap_forwarded_bytes_per_sec": forwarded_cap_bytes / dt,
        "upload_cap_forwarded_share": (
            forwarded_cap_bytes / uc_total if uc_total else 0.0
        ),
        "upload_cap_local_bytes": local_cap_bytes,
        "upload_cap_local_bytes_per_sec": local_cap_bytes / dt,
        "upload_cap_local_share": (local_cap_bytes / uc_total if uc_total else 0.0),
        "participation_unsubscribed_relay_bytes": relay_bytes,
        "participation_unsubscribed_relay_bytes_per_sec": relay_bytes / dt,
        "participation_unsubscribed_relay_msgs": relay_msgs,
        "participation_subscribed_epidemic_bytes": epidemic_bytes,
        "participation_subscribed_epidemic_bytes_per_sec": epidemic_bytes / dt,
        "participation_subscribed_epidemic_msgs": epidemic_msgs,
        "publish_origin_local_bytes": orig_local_bytes,
        "publish_origin_local_bytes_per_sec": orig_local_bytes / dt,
        "publish_origin_relay_bytes": orig_relay_bytes,
        "publish_origin_relay_bytes_per_sec": orig_relay_bytes / dt,
    }

    inbound_by_topic: dict[str, dict[str, Any]] = {}
    ib0 = before.get("inbound_by_topic", {})
    ib1 = after.get("inbound_by_topic", {})
    for bucket in sorted(set(ib0) | set(ib1)):
        b0 = ib0.get(bucket, {})
        b1 = ib1.get(bucket, {})
        bucket_total_bytes = 0
        bucket_kinds: dict[str, Any] = {}
        for kind in sorted(set(b0) | set(b1)):
            d_bytes = checked_delta(
                int(b0.get(kind, {}).get("bytes", 0)),
                int(b1.get(kind, {}).get("bytes", 0)),
                f"inbound_by_topic.{bucket}.{kind}.bytes",
            )
            d_frames = checked_delta(
                int(b0.get(kind, {}).get("frames", 0)),
                int(b1.get(kind, {}).get("frames", 0)),
                f"inbound_by_topic.{bucket}.{kind}.frames",
            )
            bucket_total_bytes += d_bytes
            bucket_kinds[kind] = {
                "bytes": d_bytes,
                "frames": d_frames,
                "bytes_per_sec": d_bytes / dt,
            }
        inbound_by_topic[bucket] = {
            "total_bytes": bucket_total_bytes,
            "total_bytes_per_sec": bucket_total_bytes / dt,
            "kinds": bucket_kinds,
        }

    dm_bus_payload_kinds: dict[str, Any] | None = None
    if "dm_bus_payload_kinds" in before or "dm_bus_payload_kinds" in after:
        dk0 = before.get("dm_bus_payload_kinds", {})
        dk1 = after.get("dm_bus_payload_kinds", {})
        dm_bus_payload_kinds = {
            section: diff_nested_kind_counts(
                dk0.get(section, {}),
                dk1.get(section, {}),
                dt,
                f"dm_bus_payload_kinds.{section}",
            )
            for section in ("wire_observed", "local_sent", "local_received")
        }

    report: dict[str, Any] = {
        "schema_version": 1,
        "window_secs": dt,
        "uptime_start_secs": uptime0,
        "uptime_end_secs": uptime1,
        "participation": {
            "mode_start": p0.get("mode"),
            "mode_end": p1.get("mode"),
            "reason_start": p0.get("reason"),
            "reason_end": p1.get("reason"),
            "auto_promote_public": p1.get("auto_promote_public"),
            "auto_promoted_start": p0.get("auto_promoted"),
            "auto_promoted_end": p1.get("auto_promoted"),
            "unsubscribed_refused_frames": checked_delta(
                int(p0.get("unsubscribed_refused_frames", 0)),
                int(p1.get("unsubscribed_refused_frames", 0)),
                "participation.unsubscribed_refused_frames",
            ),
            "unsubscribed_refused_bytes": checked_delta(
                int(p0.get("unsubscribed_refused_bytes", 0)),
                int(p1.get("unsubscribed_refused_bytes", 0)),
                "participation.unsubscribed_refused_bytes",
            ),
        },
        "forwarded_vs_local": forwarded_vs_local,
        "upload_cap": upload_cap,
        "per_kind": per_kind,
        "eager_send_causes": per_cause,
        "duplicates": duplicates,
        "inbound_by_topic": inbound_by_topic,
        "per_topic": per_topic,
    }

    if dm_bus_payload_kinds is not None:
        report["dm_bus_payload_kinds"] = dm_bus_payload_kinds

    if status_before is not None and status_after is not None:
        sb_bw = unwrap_envelope(status_before).get("bandwidth", {})
        sa_bw = unwrap_envelope(status_after).get("bandwidth", {})
        sent0 = sb_bw.get("sent_bytes", {})
        sent1 = sa_bw.get("sent_bytes", {})
        recv0 = sb_bw.get("received_bytes", {})
        recv1 = sa_bw.get("received_bytes", {})
        sent_deltas = {
            k: checked_delta(
                int(sent0.get(k, 0)),
                int(sent1.get(k, 0)),
                f"status.bandwidth.sent_bytes.{k}",
            )
            for k in sorted(set(sent0) | set(sent1))
        }
        recv_deltas = {
            k: checked_delta(
                int(recv0.get(k, 0)),
                int(recv1.get(k, 0)),
                f"status.bandwidth.received_bytes.{k}",
            )
            for k in sorted(set(recv0) | set(recv1))
        }
        report["status_bandwidth"] = {
            "peers_start": unwrap_envelope(status_before).get("peers"),
            "peers_end": unwrap_envelope(status_after).get("peers"),
            "sent_bytes": sent_deltas,
            "sent_bytes_per_sec": {k: v / dt for k, v in sent_deltas.items()},
            "received_bytes": recv_deltas,
            "received_bytes_per_sec": {k: v / dt for k, v in recv_deltas.items()},
        }

    return report


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path, help="t0 /diagnostics/gossip JSON")
    parser.add_argument("after", type=Path, help="t1 /diagnostics/gossip JSON")
    parser.add_argument(
        "--status-before", type=Path, default=None, help="optional t0 /status JSON"
    )
    parser.add_argument(
        "--status-after", type=Path, default=None, help="optional t1 /status JSON"
    )
    parser.add_argument(
        "--dt",
        type=float,
        default=None,
        help="override window duration in seconds (default: uptime_secs delta)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="write JSON report to file instead of stdout",
    )
    parser.add_argument(
        "--top-topics",
        type=int,
        default=None,
        help="truncate per_topic to top N topics by total bytes",
    )
    args = parser.parse_args(argv)

    status_before = load_json(args.status_before) if args.status_before else None
    status_after = load_json(args.status_after) if args.status_after else None
    report = analyze_window(
        load_json(args.before),
        load_json(args.after),
        dt_override=args.dt,
        status_before=status_before,
        status_after=status_after,
    )
    if args.top_topics is not None:
        report["per_topic"] = report["per_topic"][: args.top_topics]

    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(encoded, encoding="utf-8")
    else:
        sys.stdout.write(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
