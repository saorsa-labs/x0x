#!/usr/bin/env python3
"""Minimise a pair of x0xd /diagnostics/gossip snapshots for A0 baseline tests.

Drops peer_scores, per-peer tables, top_signers, inactive topics, and unrelated
diagnostic sections while preserving every counter read by
scripts/bandwidth_baseline_analyze.py and key_cache.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from bandwidth_baseline_analyze import require_all_topics

PARTICIPATION_KEYS = (
    "mode",
    "reason",
    "auto_promote_public",
    "auto_promoted",
    "relay_bytes",
    "relay_msgs",
    "epidemic_forward_bytes",
    "epidemic_forward_msgs",
    "own_publish_bytes",
    "own_publish_msgs",
    "unsubscribed_refused_frames",
    "unsubscribed_refused_bytes",
)

UPLOAD_CAP_KEYS = (
    "enabled",
    "cap_bytes_per_sec",
    "max_upload_mbps",
    "sent_bytes",
    "brief_wait_events",
    "hold_back_events",
    "forwarded_gossip_degraded_msgs",
)

PUBLISH_ORIGIN_KEYS = ("local_bytes", "relay_bytes")


def unwrap_snapshot(payload: dict[str, Any]) -> dict[str, Any]:
    data = payload.get("data")
    if isinstance(data, dict) and "pubsub_stages" in data:
        return data
    return payload


def _outbound_topic_changed(
    before: dict[str, Any], after: dict[str, Any]
) -> bool:
    for kind in set(before) | set(after):
        b_row = before.get(kind, {})
        a_row = after.get(kind, {})
        if int(b_row.get("bytes", 0)) != int(a_row.get("bytes", 0)):
            return True
        if int(b_row.get("msgs", 0)) != int(a_row.get("msgs", 0)):
            return True
    return False


def _ingress_topic_changed(
    before: dict[str, Any], after: dict[str, Any]
) -> bool:
    if int(before.get("accepted_unique", 0)) != int(
        after.get("accepted_unique", 0)
    ):
        return True
    if int(before.get("payload_replay_dropped", 0)) != int(
        after.get("payload_replay_dropped", 0)
    ):
        return True
    return False


def _trim_kind_counts(mapping: dict[str, Any]) -> dict[str, dict[str, int]]:
    return {
        kind: {
            "bytes": int(row.get("bytes", 0)),
            "msgs": int(row.get("msgs", 0)),
        }
        for kind, row in sorted(mapping.items())
    }


def _minimize_one(
    raw: dict[str, Any], keep_topics: set[str]
) -> dict[str, Any]:
    doc = unwrap_snapshot(raw)
    ps = doc.get("pubsub_stages", {})

    ob_raw = ps.get("outbound_by_topic", {})
    ob_trimmed = {
        tid: _trim_kind_counts(ob_raw[tid])
        for tid in sorted(keep_topics)
        if tid in ob_raw
    }

    ing_raw = ps.get("ingress_by_topic", {})
    ing_trimmed = {
        tid: {
            "accepted_unique": int(ing_raw[tid].get("accepted_unique", 0)),
            "payload_replay_dropped": int(
                ing_raw[tid].get("payload_replay_dropped", 0)
            ),
        }
        for tid in sorted(keep_topics)
        if tid in ing_raw
    }

    named_by_id: dict[str, str] = {}
    for row in doc.get("outbound_by_topic_named", []):
        tid = row.get("topic_id_hex8")
        name = row.get("name")
        if tid in keep_topics and name and name != "unknown-hex":
            named_by_id.setdefault(tid, name)

    sub_by_id: dict[str, str] = {}
    for row in doc.get("subscribed_topics", []):
        tid = row.get("topic_id_hex8")
        name = row.get("name")
        if tid in keep_topics and name and tid not in named_by_id:
            sub_by_id.setdefault(tid, name)

    part_raw = doc.get("participation", {})
    part_trimmed = {k: part_raw[k] for k in PARTICIPATION_KEYS if k in part_raw}

    uc_raw = doc.get("upload_cap", {})
    uc_trimmed = {k: uc_raw[k] for k in UPLOAD_CAP_KEYS if k in uc_raw}

    orig_raw = ps.get("outbound_publish_origin", {})
    orig_trimmed = {
        k: int(orig_raw[k]) for k in PUBLISH_ORIGIN_KEYS if k in orig_raw
    }

    out: dict[str, Any] = {
        "ok": bool(raw.get("ok", doc.get("ok", True))),
        "uptime_secs": int(doc.get("uptime_secs", 0)),
        "participation": part_trimmed,
        "upload_cap": uc_trimmed,
        "inbound_by_topic": doc.get("inbound_by_topic", {}),
        "outbound_by_topic_named": [
            {"topic_id_hex8": tid, "name": named_by_id[tid]}
            for tid in sorted(named_by_id)
        ],
        "pubsub_stages": {
            "outbound_by_kind": _trim_kind_counts(
                ps.get("outbound_by_kind", {})
            ),
            "eager_send_causes": dict(sorted(ps.get("eager_send_causes", {}).items())),
            "outbound_publish_origin": orig_trimmed,
            "eager_duplicate_dropped_pre_verify": int(
                ps.get("eager_duplicate_dropped_pre_verify", 0)
            ),
            "payload_replay_dropped": int(ps.get("payload_replay_dropped", 0)),
            "outbound_by_topic": ob_trimmed,
            "ingress_by_topic": ing_trimmed,
        },
    }

    if "key_cache" in doc:
        out["key_cache"] = doc["key_cache"]
    if sub_by_id:
        out["subscribed_topics"] = [
            {"topic_id_hex8": tid, "name": sub_by_id[tid]}
            for tid in sorted(sub_by_id)
        ]
    if "dm_bus_payload_kinds" in doc:
        out["dm_bus_payload_kinds"] = doc["dm_bus_payload_kinds"]

    return out


def minimize_snapshot_pair(
    before_raw: dict[str, Any], after_raw: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    before = unwrap_snapshot(before_raw)
    after = unwrap_snapshot(after_raw)
    require_all_topics(before, after)
    ps0 = before.get("pubsub_stages", {})
    ps1 = after.get("pubsub_stages", {})

    ob0 = ps0.get("outbound_by_topic", {})
    ob1 = ps1.get("outbound_by_topic", {})
    ing0 = ps0.get("ingress_by_topic", {})
    ing1 = ps1.get("ingress_by_topic", {})

    keep_topics: set[str] = set()
    for tid in set(ob0) | set(ob1):
        if _outbound_topic_changed(ob0.get(tid, {}), ob1.get(tid, {})):
            keep_topics.add(tid)
    for tid in set(ing0) | set(ing1):
        if _ingress_topic_changed(ing0.get(tid, {}), ing1.get(tid, {})):
            keep_topics.add(tid)

    return _minimize_one(before_raw, keep_topics), _minimize_one(
        after_raw, keep_topics
    )


def format_minimized_json(doc: dict[str, Any]) -> str:
    sep = (", ", ": ")
    lines = ["{"]
    top_keys = sorted(doc.keys())
    for idx, key in enumerate(top_keys):
        comma = "," if idx < len(top_keys) - 1 else ""
        value = doc[key]
        if key == "pubsub_stages":
            lines.append('  "pubsub_stages": {')
            ps_keys = sorted(value.keys())
            for pidx, pkey in enumerate(ps_keys):
                pcomma = "," if pidx < len(ps_keys) - 1 else ""
                pvalue = value[pkey]
                if pkey in ("outbound_by_topic", "ingress_by_topic"):
                    lines.append("    " + json.dumps(pkey) + ": {")
                    tkeys = sorted(pvalue.keys())
                    for tidx, tkey in enumerate(tkeys):
                        tcomma = "," if tidx < len(tkeys) - 1 else ""
                        encoded = json.dumps(
                            pvalue[tkey], sort_keys=True, separators=sep
                        )
                        lines.append(
                            "      " + json.dumps(tkey) + ": " + encoded + tcomma
                        )
                    lines.append("    }" + pcomma)
                else:
                    encoded = json.dumps(pvalue, indent=2, sort_keys=True)
                    indented = "\n".join(
                        "    " + ln if i > 0 else ln
                        for i, ln in enumerate(encoded.splitlines())
                    )
                    lines.append(
                        "    " + json.dumps(pkey) + ": " + indented + pcomma
                    )
            lines.append("  }" + comma)
        elif key in ("outbound_by_topic_named", "subscribed_topics"):
            if not value:
                lines.append("  " + json.dumps(key) + ": []" + comma)
            else:
                lines.append("  " + json.dumps(key) + ": [")
                for ridx, row in enumerate(value):
                    rcomma = "," if ridx < len(value) - 1 else ""
                    encoded = json.dumps(row, sort_keys=True, separators=sep)
                    lines.append("    " + encoded + rcomma)
                lines.append("  ]" + comma)
        else:
            encoded = json.dumps(value, indent=2, sort_keys=True)
            indented = "\n".join(
                "  " + ln if i > 0 else ln
                for i, ln in enumerate(encoded.splitlines())
            )
            lines.append("  " + json.dumps(key) + ": " + indented + comma)
    lines.append("}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path, help="t0 /diagnostics/gossip JSON")
    parser.add_argument("after", type=Path, help="t1 /diagnostics/gossip JSON")
    parser.add_argument(
        "--out-before",
        type=Path,
        default=None,
        help="output path for minimised t0 JSON (default: overwrite before with --in-place)",
    )
    parser.add_argument(
        "--out-after",
        type=Path,
        default=None,
        help="output path for minimised t1 JSON (default: overwrite after with --in-place)",
    )
    parser.add_argument(
        "--in-place",
        action="store_true",
        help="overwrite both input files in place",
    )
    args = parser.parse_args(argv)

    if args.in_place:
        out_before = args.before
        out_after = args.after
    else:
        if args.out_before is None or args.out_after is None:
            parser.error("pass either --in-place or both --out-before and --out-after")
        out_before = args.out_before
        out_after = args.out_after

    before_raw = json.loads(args.before.read_text(encoding="utf-8"))
    after_raw = json.loads(args.after.read_text(encoding="utf-8"))
    before_min, after_min = minimize_snapshot_pair(before_raw, after_raw)

    out_before.parent.mkdir(parents=True, exist_ok=True)
    out_after.parent.mkdir(parents=True, exist_ok=True)
    out_before.write_text(format_minimized_json(before_min), encoding="utf-8")
    out_after.write_text(format_minimized_json(after_min), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
