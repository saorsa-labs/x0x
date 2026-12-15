#!/usr/bin/env python3
"""Read nftables byte/packet counters and optional ip link stats as JSON."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable


def _load_json(raw: str | Any) -> Any:
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON payload: {exc}") from exc
    return raw


def _extract_rule_ifnames(exprs: list[dict[str, Any]]) -> dict[str, str]:
    ifnames: dict[str, str] = {}
    for expr in exprs:
        match = expr.get("match")
        if not isinstance(match, dict):
            continue
        meta = match.get("left", {}).get("meta") if isinstance(match.get("left"), dict) else None
        if not isinstance(meta, dict):
            continue
        key = meta.get("key")
        right = match.get("right")
        if key in ("iifname", "oifname") and isinstance(right, str):
            ifnames[key] = right
    return ifnames


def parse_nft_counters(raw: str | dict[str, Any]) -> list[dict[str, Any]]:
    """Parse `nft -j list counters` or `nft -j list ruleset` JSON output."""
    data = _load_json(raw)
    if not isinstance(data, dict) or not isinstance(data.get("nftables"), list):
        raise ValueError("expected top-level dict with 'nftables' list")

    counters: list[dict[str, Any]] = []
    for idx, entry in enumerate(data["nftables"]):
        if not isinstance(entry, dict):
            continue
        if isinstance(entry.get("counter"), dict):
            c = entry["counter"]
            item: dict[str, Any] = {
                "kind": "named",
                "family": str(c.get("family", "")),
                "table": str(c.get("table", "")),
                "name": str(c.get("name", "")),
                "packets": int(c.get("packets", 0)),
                "bytes": int(c.get("bytes", 0)),
            }
            if "handle" in c:
                item["handle"] = int(c["handle"])
            counters.append(item)
            continue

        if isinstance(entry.get("rule"), dict):
            r = entry["rule"]
            exprs = [e for e in (r.get("expr") or []) if isinstance(e, dict)]
            ifnames = _extract_rule_ifnames(exprs)
            handle = r.get("handle")
            comment = r.get("comment")
            name = (
                comment
                if isinstance(comment, str) and comment
                else (f"handle:{handle}" if handle is not None else f"rule:{idx}")
            )
            for expr in exprs:
                c = expr.get("counter")
                if not isinstance(c, dict):
                    continue
                item = {
                    "kind": "rule",
                    "family": str(r.get("family", "")),
                    "table": str(r.get("table", "")),
                    "chain": str(r.get("chain", "")),
                    "name": name,
                    "packets": int(c.get("packets", 0)),
                    "bytes": int(c.get("bytes", 0)),
                }
                if handle is not None:
                    item["handle"] = int(handle)
                item.update(ifnames)
                counters.append(item)

    return counters


def parse_ip_link_stats(
    raw: str | list[dict[str, Any]],
    interfaces: set[str] | None = None,
) -> dict[str, dict[str, int]]:
    """Parse `ip -s -j link` JSON output into per-interface byte/packet totals."""
    data = _load_json(raw)
    if not isinstance(data, list):
        raise ValueError("expected top-level list from `ip -s -j link`")

    selected = {iface for iface in (interfaces or set()) if iface}
    result: dict[str, dict[str, int]] = {}
    for entry in data:
        if not isinstance(entry, dict):
            continue
        ifname = entry.get("ifname")
        if not isinstance(ifname, str) or not ifname:
            continue
        if selected and ifname not in selected:
            continue
        stats = entry.get("stats64") or entry.get("stats") or {}
        if not isinstance(stats, dict):
            stats = {}
        rx = stats.get("rx") if isinstance(stats.get("rx"), dict) else {}
        tx = stats.get("tx") if isinstance(stats.get("tx"), dict) else {}
        rx_bytes = int(rx.get("bytes", 0))
        rx_packets = int(rx.get("packets", 0))
        tx_bytes = int(tx.get("bytes", 0))
        tx_packets = int(tx.get("packets", 0))
        result[ifname] = {
            "rx_bytes": rx_bytes,
            "rx_packets": rx_packets,
            "rx_dropped": int(rx.get("dropped", 0)),
            "rx_errors": int(rx.get("errors", 0)),
            "tx_bytes": tx_bytes,
            "tx_packets": tx_packets,
            "tx_dropped": int(tx.get("dropped", 0)),
            "tx_errors": int(tx.get("errors", 0)),
            "total_bytes": rx_bytes + tx_bytes,
            "total_packets": rx_packets + tx_packets,
        }
    return result


def build_command(
    cmd: list[str],
    *,
    netns: str | None = None,
    use_sudo: bool = False,
) -> list[str]:
    """Wrap a command with optional `ip netns exec` and `sudo` prefixes."""
    full = ["ip", "netns", "exec", netns, *cmd] if netns else list(cmd)
    return ["sudo", *full] if use_sudo else full


def run_command(cmd: list[str]) -> str:
    """Execute a command and return stdout."""
    proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
    return proc.stdout


def _counter_key(counter: dict[str, Any]) -> str:
    if counter.get("kind") == "rule":
        return f"{counter['family']}/{counter['table']}/{counter['chain']}/{counter['name']}"
    return f"{counter['family']}/{counter['table']}/{counter['name']}"


def read_snapshot(
    *,
    netns: str | None = None,
    include_links: bool = False,
    include_ruleset: bool = False,
    interfaces: list[str] | None = None,
    use_sudo: bool = False,
    runner: Callable[[list[str]], str] | None = None,
) -> dict[str, Any]:
    """Collect nftables counters (and optional ip link stats) for a netns or host."""
    exec_fn = runner or run_command
    nft_subcmd = ["nft", "-j", "list", "ruleset" if include_ruleset else "counters"]
    nft_raw = exec_fn(build_command(nft_subcmd, netns=netns, use_sudo=use_sudo))
    counters = parse_nft_counters(nft_raw)

    counters_by_name: dict[str, dict[str, int]] = {}
    for idx, counter in enumerate(counters):
        base_key = _counter_key(counter)
        key = base_key
        if key in counters_by_name:
            suffix = counter.get("handle", idx)
            key = f"{base_key}#{suffix}"
        counters_by_name[key] = {
            "packets": counter["packets"],
            "bytes": counter["bytes"],
        }

    snapshot: dict[str, Any] = {
        "netns": netns,
        "counters": counters,
        "counters_by_name": counters_by_name,
    }
    if include_links or interfaces:
        link_raw = exec_fn(
            build_command(["ip", "-s", "-j", "link"], netns=netns, use_sudo=use_sudo)
        )
        iface_filter = set(interfaces) if interfaces else None
        snapshot["interfaces"] = parse_ip_link_stats(link_raw, interfaces=iface_filter)

    return snapshot


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read nftables byte/packet counters and optional ip link stats as JSON."
    )
    parser.add_argument("--netns", help="Network namespace to inspect via `ip netns exec`")
    parser.add_argument(
        "--links",
        action="store_true",
        help="Also read interface byte/packet counters via `ip -s -j link`",
    )
    parser.add_argument(
        "--interface",
        action="append",
        dest="interfaces",
        default=[],
        help="Filter `ip -s -j link` output to this interface (repeatable; implies --links)",
    )
    parser.add_argument(
        "--ruleset",
        action="store_true",
        help="Read `nft -j list ruleset` (includes inline rule counters) instead of `nft -j list counters`",
    )
    parser.add_argument("--sudo", action="store_true", help="Prefix commands with sudo")
    parser.add_argument("--nft-json", type=Path, help="Read saved nft JSON from a file")
    parser.add_argument(
        "--link-json",
        type=Path,
        help="Read saved `ip -s -j link` JSON from a file (implies --links)",
    )
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    nft_file: Path | None = args.nft_json
    link_file: Path | None = args.link_json
    include_links = args.links or bool(args.interfaces) or link_file is not None

    if nft_file is not None or link_file is not None:
        def file_or_exec_runner(cmd: list[str]) -> str:
            if "nft" in cmd and nft_file is not None:
                return nft_file.read_text(encoding="utf-8")
            if "link" in cmd and link_file is not None:
                return link_file.read_text(encoding="utf-8")
            return run_command(cmd)

        runner: Callable[[list[str]], str] | None = file_or_exec_runner
    else:
        runner = None

    snapshot = read_snapshot(
        netns=args.netns,
        include_links=include_links,
        include_ruleset=args.ruleset,
        interfaces=args.interfaces or None,
        use_sudo=args.sudo,
        runner=runner,
    )
    indent = 2 if args.pretty else None
    sys.stdout.write(json.dumps(snapshot, indent=indent, sort_keys=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
