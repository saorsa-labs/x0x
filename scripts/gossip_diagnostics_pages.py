"""Read every page of `GET /diagnostics/gossip`.

x0xd caps each per-topic and per-peer collection at 20 rows by default and 500
rows at most. `pubsub_stages_paging.collections` gives the full size of each.
A gate that counts rows, or a tool that compares two snapshots, needs all rows.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from typing import Any

PATH = "/diagnostics/gossip"
PAGE_LIMIT = 500
ATTEMPTS = 3

# These map topic -> peers, and the daemon pages them by (topic, peer) pair.
PAIR_COLLECTIONS = frozenset(
    {"pubsub_stages.peer_scores_by_topic", "pubsub_stages.suppressed_peers_by_topic"}
)
ROW_ID_FIELDS = ("name", "topic", "topic_id", "topic_id_hex8", "peer_id", "purpose")

Fetch = Callable[[str], dict[str, Any]]


def _collections(body: dict[str, Any]) -> dict[str, dict[str, int]]:
    paging = body.get("pubsub_stages_paging")
    collections = paging.get("collections") if isinstance(paging, dict) else None
    return collections if isinstance(collections, dict) else {}


def _rows(body: Any, name: str) -> Any:
    for key in name.split("."):
        body = body.get(key) if isinstance(body, dict) else None
    return body


def _row_id(row: Any) -> str:
    ids = {k: row[k] for k in ROW_ID_FIELDS if k in row} if isinstance(row, dict) else None
    return json.dumps(ids or row, sort_keys=True)


def _merge(rows: Any, more: Any, *, nested: bool = False) -> None:
    """Add the rows of `more` that `rows` lacks. `nested` also joins the
    peers of a topic that both pages hold."""
    if isinstance(rows, list) and isinstance(more, list):
        seen = {_row_id(row) for row in rows}
        rows.extend(row for row in more if _row_id(row) not in seen)
    elif isinstance(rows, dict) and isinstance(more, dict):
        for key, value in more.items():
            if key not in rows:
                rows[key] = value
            elif nested:
                _merge(rows[key], value)


def _size(name: str, rows: Any) -> int:
    if name in PAIR_COLLECTIONS and isinstance(rows, dict):
        return sum(len(peers) for peers in rows.values())
    return len(rows) if isinstance(rows, (dict, list)) else 0


def collection_total(body: dict[str, Any], name: str) -> int | None:
    """Full size of a collection, or None when `body` does not have it.

    Correct for a single page, and for a daemon that does not page.
    """
    entry = _collections(body).get(name)
    if isinstance(entry, dict) and isinstance(entry.get("total"), int):
        return entry["total"]
    rows = _rows(body, name)
    return _size(name, rows) if isinstance(rows, (dict, list)) else None


def incomplete(body: dict[str, Any], names: Iterable[str]) -> list[str]:
    """The collections in `names` that `body` holds only a part of."""
    collections = _collections(body)
    return [
        name
        for name in names
        if name in collections and collections[name]["returned"] != collections[name]["total"]
    ]


def _walk(fetch: Fetch) -> dict[str, Any]:
    body = page = fetch(f"{PATH}?limit={PAGE_LIMIT}")
    if not _collections(body):
        return body  # an older daemon that does not page
    offset = body["pubsub_stages_paging"]["limit"]
    while offset < page["pubsub_stages_paging"]["total"]:
        page = fetch(f"{PATH}?limit={PAGE_LIMIT}&offset={offset}")
        for name in _collections(page):
            _merge(_rows(body, name), _rows(page, name), nested=name in PAIR_COLLECTIONS)
        offset += page["pubsub_stages_paging"]["limit"]
    if page is body:
        return body

    collections = {
        name: {"total": entry["total"], "returned": _size(name, _rows(body, name))}
        for name, entry in _collections(page).items()
    }
    body["pubsub_stages_paging"] = {
        "offset": 0,
        "limit": offset,
        "total": max(entry["total"] for entry in collections.values()),
        "truncated": any(e["returned"] != e["total"] for e in collections.values()),
        "collections": collections,
    }
    leaf_egress = _rows(body, "egress_budget.leaf_egress")
    if isinstance(body.get("leaf_egress"), dict) and leaf_egress is not None:
        body["leaf_egress"]["leaf_egress_snapshot"] = leaf_egress
    return body


def fetch_all(fetch: Fetch, require: Iterable[str] = ()) -> dict[str, Any]:
    """Walk all pages and return one body with the collections joined.

    `fetch` takes a path with its query and returns the JSON body, or raises.
    Counters outside the collections come from the first page. Each page is a
    new snapshot, so a row can move past the walk. The walk is repeated while
    a collection in `require` is short, then RuntimeError is raised.
    """
    require = tuple(require)
    missing: list[str] = []
    for _ in range(ATTEMPTS):
        body = _walk(fetch)
        missing = incomplete(body, require)
        if not missing:
            return body
    raise RuntimeError(f"{PATH} pages stayed incomplete: {', '.join(missing)}")
