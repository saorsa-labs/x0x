#!/usr/bin/env python3
"""x0x mesh-relay test runner — Phase A (direct-DM control plane).

One instance runs as a systemd service on every VPS bootstrap node. It
subscribes to ONE pubsub topic for discovery and the daemon's local
/direct/events SSE stream for everything else. The Mac harness drives
the 6-node fleet via a single SSH-tunneled connection to one anchor
node, fanning commands out as direct DMs from the anchor's agent.

Wire protocol — three DM payload prefixes:

    x0xtest|cmd|<base64-json>          orchestrator → runner
    x0xtest|res|<base64-json>          runner → orchestrator
    x0xtest|res2|<base64-json-frame>   negotiated chunked result
    x0xtest|hop|<rid>|<digest>|
        <anchor_aid_hex>|<payload>     runner → runner test traffic;
                                       receiver DMs `res` back to
                                       anchor_aid embedded in the hop

Pubsub is used exclusively for the one-shot anchor announcement (topic
`x0x.test.discover.v1`). After every runner replies via DM, all command/
result traffic stays on point-to-point DMs — no PlumTree dependence,
no anti-entropy lag, and no leaked subscriptions.

Stdlib only. Python 3.8+.

Environment / CLI:
    NODE_NAME         human-readable node label, e.g. "nyc"
    X0X_API_BASE      default http://127.0.0.1:12600
    X0X_API_TOKEN     path to token file or literal token; default
                      /var/lib/x0x/api-token (Linux service path)
    LOG_LEVEL         INFO|DEBUG; default INFO

Topics:
    DISCOVER = x0x.test.discover.v1   (one-shot pubsub bootstrap only)

Backward compatibility: the runner still recognises the legacy
`x0xtest|<rid>|<digest>|<extra>` prefix from older orchestrators and
echoes a result back via the **legacy** results topic when it cannot
infer an anchor agent_id.
"""
from __future__ import annotations

import argparse
import base64
import collections
import concurrent.futures
import hashlib
import json
import logging
import os
import queue
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

_SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
_LOCAL_TESTS_DIR = os.path.dirname(_SCRIPT_DIR)
_INSTALLED_LIB_DIR = os.path.join(
    os.path.dirname(_SCRIPT_DIR), "lib", "x0x-test-runner",
)
sys.path.insert(0, os.environ.get("X0X_RUNNER_LIB_DIR", _INSTALLED_LIB_DIR))
sys.path.insert(0, _LOCAL_TESTS_DIR)
sys.path.insert(0, _SCRIPT_DIR)
from result_framing import DM_MAX_BYTES, frame_result

DISCOVER_TOPIC = "x0x.test.discover.v1"
# Legacy topics retained so an older orchestrator that publishes on the
# v1 control topic can still drive a Phase-A runner (no protocol break).
LEGACY_CONTROL_TOPIC = "x0x.test.control.v1"
LEGACY_RESULTS_TOPIC = "x0x.test.results.v1"
SSE_RECONNECT_BACKOFF_SECS = 2
PUBLISH_RETRY_BACKOFF_SECS = 1
PUBLISH_RETRY_MAX = 3
TEST_DM_RETRY_BACKOFF_SECS = 1
TEST_DM_RETRY_MAX = 3
RESULT_DM_ACK_MS: Optional[int] = None


def _optional_int_env(name: str, default: Optional[int]) -> Optional[int]:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    lowered = raw.strip().lower()
    if lowered in {"none", "off", "false", "0"}:
        return None
    return int(raw)


# X0X-0060: result DMs share the same receive-pipeline ACK path as matrix
# command/hop DMs. The old 3s budget was below the cross-region tail observed
# in the 4h soak; make the default WAN-class and keep it tunable for bisects.
RESULT_RAW_QUIC_ACK_MS: Optional[int] = _optional_int_env(
    "X0X_RESULT_RAW_QUIC_ACK_MS",
    12_000,
)
RESULT_QUEUE_MAX = 1024
RESULT_QUEUE_MAX_AGE_SECS = 300
RESULT_TOTAL_BUDGET_SECS = 30.0
RESULT_RAW_BUDGET_SECS = 20.0
RESULT_HTTP_TIMEOUT_SECS = 15.0
RESULT_PUBLISHER_WORKERS = 4
RESULT_HTTP_WORKERS = 4
RESULT_HTTP_TASKS_MAX = 16
COMMAND_REPLAY_MAX_ENTRIES = 256
COMMAND_REPLAY_MAX_BYTES = 4 * 1024 * 1024
COMMAND_REPLAY_TTL_SECS = 300
# Bound on commands admitted-but-not-yet-executing. Enforced with a
# non-blocking enqueue: a full queue rejects the command explicitly
# instead of blocking an event reader or buffering without limit.
COMMAND_QUEUE_MAX = 64


def now_ms() -> int:
    return int(time.time() * 1000)


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(s: str) -> bytes:
    return base64.b64decode(s)


def load_token(token_spec: str) -> str:
    """Load a token, preserving the string-returning helper interface."""
    return load_token_with_source(token_spec)[0]


def load_token_with_source(token_spec: str) -> Tuple[str, Optional[str]]:
    """Load API token from a path or literal string.

    A token-file path is preferred (canonical Linux service location);
    fall back to treating the spec as the token itself if it does not
    point at a readable file.
    """
    if os.path.isfile(token_spec):
        with open(token_spec, "r", encoding="utf-8") as f:
            return f.read().strip(), token_spec
    return token_spec.strip(), None


class X0xClient:
    """Minimal stdlib-only x0xd REST client."""

    def __init__(
        self, base_url: str, token: str, token_file: Optional[str] = None
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self._token_file = token_file
        self._token_lock = threading.Lock()

    def _current_token(self) -> str:
        with self._token_lock:
            return self.token

    def _reload_token(self, rejected_token: str) -> bool:
        # REST and SSE readers share a client. A concurrent reader may have
        # already refreshed the credential that this request used.
        with self._token_lock:
            if self.token != rejected_token:
                return True
            if self._token_file is None:
                return False
            try:
                with open(self._token_file, "r", encoding="utf-8") as source:
                    replacement = source.read().strip()
            except (OSError, UnicodeError):
                return False
            if not replacement or replacement == self.token:
                return False
            # Reject whitespace, controls and non-ASCII before caching. Header
            # validation errors can include the credential in their message,
            # and happen before HTTP (so no later 401 could refresh the cache).
            if any(not 33 <= ord(char) <= 126 for char in replacement):
                return False
            self.token = replacement
            return True

    def _open(self, method, path, data, timeout, accept=None):
        deadline = time.monotonic() + timeout

        def send(token):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("HTTP request budget expired")
            headers = {"Authorization": f"Bearer {token}"}
            if accept is None:
                headers["Content-Type"] = "application/json"
            else:
                headers["Accept"] = accept
            req = urllib.request.Request(
                self.base_url + path, data=data, method=method, headers=headers
            )
            return urllib.request.urlopen(req, timeout=remaining)

        token = self._current_token()
        try:
            return send(token)
        except urllib.error.HTTPError as error:
            # Authentication rejection occurs before the API operation. Never
            # replay timeouts, connection errors, or non-authentication errors.
            if error.code != 401 or not self._reload_token(token):
                raise
            error.close()
        # Exactly one retry, including when another thread supplied the token.
        return send(self._current_token())

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        timeout: float = 15.0,
    ) -> Dict[str, Any]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        with self._open(method, path, data, timeout) as resp:
            raw = resp.read()
        if not raw:
            return {}
        return json.loads(raw)

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/health")

    def agent(self) -> Dict[str, Any]:
        return self._request("GET", "/agent")

    def publish(
        self, topic: str, payload: bytes, timeout: float = 15.0,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/publish",
            body={"topic": topic, "payload": b64encode(payload)},
            timeout=timeout,
        )

    def subscribe(self, topic: str) -> Dict[str, Any]:
        # Fleet daemons are strangers: opt out of the trusted-only default (#2473).
        return self._request(
            "POST", "/subscribe", body={"topic": topic, "publishers": "anyone"},
        )

    def unsubscribe(self, subscription_id: str) -> Dict[str, Any]:
        return self._request("DELETE", f"/subscribe/{subscription_id}")

    def direct_send(
        self,
        agent_id: str,
        payload: bytes,
        require_ack_ms: Optional[int] = None,
        prefer_raw_quic_if_connected: bool = False,
        raw_quic_receive_ack_ms: Optional[int] = None,
        stop_fallback_on_raw_error: bool = False,
        require_gossip: bool = False,
        timeout: float = 15.0,
        require_durable_app_ack: Optional[bool] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "agent_id": agent_id,
            "payload": b64encode(payload),
        }
        if require_ack_ms is not None:
            body["require_ack_ms"] = require_ack_ms
        if prefer_raw_quic_if_connected:
            body["prefer_raw_quic_if_connected"] = True
        if raw_quic_receive_ack_ms is not None:
            body["raw_quic_receive_ack_ms"] = raw_quic_receive_ack_ms
        if stop_fallback_on_raw_error:
            body["stop_fallback_on_raw_error"] = True
        if require_gossip:
            body["require_gossip"] = True
        if require_durable_app_ack is not None:
            body["require_durable_app_ack"] = require_durable_app_ack
        return self._request("POST", "/direct/send", body=body, timeout=timeout)

    # ─── contacts ──────────────────────────────────────────────────────
    def contacts_list(self) -> Dict[str, Any]:
        return self._request("GET", "/contacts")

    def contacts_add(
        self, agent_id: str, trust_level: str = "Unknown",
        label: Optional[str] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"agent_id": agent_id, "trust_level": trust_level}
        if label is not None:
            body["label"] = label
        return self._request("POST", "/contacts", body=body)

    def contacts_update(self, agent_id: str, trust_level: str) -> Dict[str, Any]:
        return self._request(
            "PATCH", f"/contacts/{agent_id}",
            body={"trust_level": trust_level},
        )

    def contacts_remove(self, agent_id: str) -> Dict[str, Any]:
        return self._request("DELETE", f"/contacts/{agent_id}")

    # ─── named groups ──────────────────────────────────────────────────
    def groups_create(
        self, name: str, description: str = "",
        preset: Optional[str] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"name": name, "description": description}
        if preset is not None:
            body["preset"] = preset
        return self._request("POST", "/groups", body=body)

    def groups_list(self) -> Dict[str, Any]:
        return self._request("GET", "/groups")

    def groups_info(self, gid: str) -> Dict[str, Any]:
        return self._request("GET", f"/groups/{gid}")

    def groups_invite(
        self, gid: str, expiry_secs: Optional[int] = None
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {}
        if expiry_secs is not None:
            body["expiry_secs"] = expiry_secs
        return self._request("POST", f"/groups/{gid}/invite", body=body)

    def groups_join(self, invite: str) -> Dict[str, Any]:
        return self._request("POST", "/groups/join", body={"invite": invite})

    def groups_members(self, gid: str) -> Dict[str, Any]:
        return self._request("GET", f"/groups/{gid}/members")

    def groups_send_message(
        self, gid: str, body: str, kind: str = "chat"
    ) -> Dict[str, Any]:
        return self._request(
            "POST", f"/groups/{gid}/send",
            body={"body": body, "kind": kind},
        )

    def groups_messages(self, gid: str) -> Dict[str, Any]:
        return self._request("GET", f"/groups/{gid}/messages")

    def groups_state_commits(
        self, gid: str, from_revision: int = 0, limit: Optional[int] = None
    ) -> Dict[str, Any]:
        path = f"/groups/{gid}/state/commits?from_revision={from_revision}"
        if limit is not None:
            path += f"&limit={limit}"
        return self._request("GET", path)

    def groups_set_display_name(self, gid: str, name: str) -> Dict[str, Any]:
        return self._request(
            "PUT", f"/groups/{gid}/display-name", body={"name": name},
        )

    def groups_leave(self, gid: str) -> Dict[str, Any]:
        return self._request("DELETE", f"/groups/{gid}")

    def open_sse(self, path: str, timeout: float = 60.0):
        return self._open("GET", path, None, timeout, accept="text/event-stream")


class TestRunner:
    """Single-node mesh test runner."""

    def __init__(
        self,
        node_name: str,
        client: X0xClient,
        no_pubsub_after_discover: bool = False,
    ) -> None:
        self.node_name = node_name
        self.client = client
        self.log = logging.getLogger(f"runner[{node_name}]")
        self._stop = threading.Event()
        self._no_pubsub_after_discover = no_pubsub_after_discover
        self._pubsub_disabled_after_discover = False
        # Outbound delivery records per-command chunk negotiation.
        # target_aid=None means publish on the legacy results topic
        # (last-resort fallback for orchestrators that don't include
        # an anchor address).
        self._send_q: "queue.Queue[Tuple[Dict[str, Any], Optional[str], bool, float, Optional[Tuple[str, str]]]]" = (
            queue.Queue(maxsize=RESULT_QUEUE_MAX)
        )
        self._agent_id: Optional[str] = None
        self._machine_id: Optional[str] = None
        # Cached anchor agent_id from the last discover round so a
        # `runner_ready` heartbeat can find the orchestrator after a
        # daemon restart, even before the orchestrator publishes a
        # fresh discover.
        self._last_known_anchor_aid: Optional[str] = None
        self._subscription_ids: Dict[str, str] = {}
        # Both control listeners admit commands concurrently; the single
        # command worker then executes them FIFO/serially (see
        # _start_command_worker). Entries remain in this table from
        # admission until execution finishes, so pressure never evicts an
        # in-flight mutation and permits a duplicate to run it again.
        self._replay_lock = threading.Lock()
        self._replay: "collections.OrderedDict[Tuple[str, str], Dict[str, Any]]" = (
            collections.OrderedDict()
        )
        self._replay_bytes = 0
        self._dispatch_context = threading.local()
        self._queued_result_keys: set = set()
        self._queued_result_lock = threading.Lock()
        self._http_slots = threading.BoundedSemaphore(RESULT_HTTP_TASKS_MAX)
        self._http_futures: set = set()
        self._http_futures_lock = threading.Lock()
        self._http_lifecycle_lock = threading.Lock()
        self._http_work_q: "queue.Queue[Tuple[concurrent.futures.Future, Callable[..., bool], Tuple[Any, ...]]]" = queue.Queue(
            maxsize=RESULT_HTTP_TASKS_MAX,
        )
        self._http_workers: List[threading.Thread] = []
        # Bounded FIFO of admitted-but-not-yet-executing commands,
        # drained by the single command worker. None until run() starts
        # the worker: without it, _dispatch_command keeps its original
        # synchronous execute-on-calling-thread contract (unit tests
        # and direct callers rely on it).
        self._command_q: Optional[
            "queue.Queue[Tuple[Dict[str, Any], Optional[str], Optional[Tuple[str, str]]]]"
        ] = None
        # Serializes worker-mode admission (the _stop check plus the
        # put in _enqueue_command) against the shutdown drain in
        # _stop_command_worker, so a reader still finishing an event
        # after the drain cannot enqueue a command that no one would
        # execute, roll back, or count.
        self._command_admission_lock = threading.Lock()

    # ─── lifecycle ─────────────────────────────────────────────────────
    def run(self) -> int:
        try:
            self._bootstrap()
        except Exception as exc:
            self.log.error("bootstrap failed: %s", exc)
            return 2

        # Command worker first: once the listeners are live they hand
        # commands to it, so it must exist before any event arrives.
        command_worker = self._start_command_worker()
        threads = [
            threading.Thread(target=self._control_listener_loop, daemon=True),
            threading.Thread(target=self._direct_listener_loop, daemon=True),
        ]
        for t in threads:
            t.start()
        publisher_threads = self._start_publisher_workers()

        self._announce_ready()

        try:
            while not self._stop.is_set():
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        self._stop.set()
        # Stop the command worker while publishers are still alive so a
        # command still executing inside the shutdown bound can enqueue
        # its result for the publisher drain that follows.
        self._stop_command_worker(command_worker)
        self._stop_publisher_workers(publisher_threads)
        return 0

    def _bootstrap(self) -> None:
        health = self.client.health()
        if not health.get("ok", False):
            raise RuntimeError(f"daemon not healthy: {health}")
        agent = self.client.agent()
        self._agent_id = agent.get("agent_id")
        self._machine_id = agent.get("machine_id")
        if not self._agent_id:
            raise RuntimeError(f"no agent_id in /agent response: {agent}")
        self.log.info(
            "bootstrap ok: node=%s agent=%s… machine=%s…",
            self.node_name,
            self._agent_id[:16],
            (self._machine_id or "")[:16],
        )

    def _subscribe_control_topics(self) -> None:
        """(Re)register both required control-topic subscriptions.

        Raises RuntimeError when either topic fails, answers without a
        usable subscription_id, or cannot cleanly retire its previous
        tracked subscription, so the control listener retries through
        its bounded backoff instead of sitting through a six-hour
        /events session with a missing subscription.
        """
        if self._pubsub_disabled_after_discover:
            self.log.info("pubsub control disabled after discover; not resubscribing")
            return
        failures: List[Tuple[str, str]] = []
        for topic in (DISCOVER_TOPIC, LEGACY_CONTROL_TOPIC):
            # Swap lifecycle: /subscribe offers no listing or swap API,
            # so a replacement is created only after the previous
            # tracked id is retired. The tracked id is RETAINED until
            # DELETE /subscribe/:id succeeds (2xx) or the daemon proves
            # it absent with 404 "subscription not found" (its
            # subscription map is in-process, so a daemon restart wipes
            # every id — 404 on a stale id is idempotent success). This
            # keeps at most one *tracked* subscription per topic and
            # never loses a live handle. Any other DELETE outcome (5xx,
            # timeout, auth failure) is ambiguous — the id may still be
            # live daemon-side — so the topic fails this iteration with
            # NO replacement created and the bounded retry re-attempts
            # the same delete; a replacement subscribe now would orphan
            # the old subscriber on every retry.
            old_id = self._subscription_ids.get(topic)
            if old_id is not None:
                try:
                    self.client.unsubscribe(old_id)
                    self.log.info("unsubscribed stale %s (%s)", topic, old_id)
                except urllib.error.HTTPError as exc:
                    if exc.code == 404:
                        self.log.info(
                            "stale %s subscription %s already absent (404)",
                            topic,
                            old_id,
                        )
                    else:
                        failures.append(
                            (topic, f"unsubscribe stale {old_id} failed: {exc}")
                        )
                        self.log.warning(
                            "unsubscribe stale %s (%s) failed: %s",
                            topic,
                            old_id,
                            exc,
                        )
                        continue
                except Exception as exc:
                    failures.append(
                        (topic, f"unsubscribe stale {old_id} failed: {exc}")
                    )
                    self.log.warning(
                        "unsubscribe stale %s (%s) failed: %s",
                        topic,
                        old_id,
                        exc,
                    )
                    continue
                # Delete succeeded (2xx) or was proven unnecessary
                # (404): safe to retire the tracked handle only now.
                self._subscription_ids.pop(topic, None)
            try:
                resp = self.client.subscribe(topic)
            except Exception as exc:
                failures.append((topic, f"request failed: {exc}"))
                self.log.warning("subscribe %s failed: %s", topic, exc)
                continue
            sub_id = (
                resp.get("subscription_id") if isinstance(resp, dict) else None
            )
            if isinstance(sub_id, str) and sub_id:
                self._subscription_ids[topic] = sub_id
                self.log.info("subscribed to %s", topic)
            else:
                # The daemon mints the id server-side and returns it
                # only in this body, so a 2xx without a usable id may
                # still have created a subscription this runner can
                # neither address nor delete — an untracked server-side
                # orphan outside the at-most-one-tracked guarantee,
                # bounded only by retry cadence. Treat the topic as
                # failed so /events never opens on it.
                failures.append((topic, f"missing subscription_id: {resp!r}"))
                self.log.warning(
                    "subscribe %s response unusable: %r", topic, resp
                )
        if failures:
            raise RuntimeError(
                "control-topic subscription incomplete: "
                + "; ".join(f"{topic} ({reason})" for topic, reason in failures)
            )

    def _announce_ready(self) -> None:
        # Best-effort: if we already know an anchor from a previous
        # discover round (cached across restarts via the daemon's gossip
        # state isn't possible, so this only fires after a re-discover),
        # DM it directly. Otherwise fall back to the legacy results
        # topic so an orchestrator that's already listening on pubsub
        # can still see us come up.
        self._enqueue_result(
            {
                "kind": "runner_ready",
                "command_id": None,
                "request_id": None,
                "outcome": "ok",
                "details": {"started_at_ms": now_ms()},
            },
            target_aid=self._last_known_anchor_aid,
        )

    # ─── outbound delivery (DM-first, pubsub fallback) ─────────────────
    def _start_publisher_workers(self) -> List[threading.Thread]:
        workers = [
            threading.Thread(
                target=self._publisher_loop,
                name=f"x0x-result-publisher-{index + 1}",
                daemon=True,
            )
            for index in range(RESULT_PUBLISHER_WORKERS)
        ]
        for worker in workers:
            worker.start()
        return workers

    def _stop_publisher_workers(
        self, workers: List[threading.Thread],
    ) -> None:
        self._stop.set()
        for worker in workers:
            worker.join(timeout=1.0)
        while True:
            try:
                item = self._send_q.get_nowait()
            except queue.Empty:
                break
            self._release_dropped_result(item)
        with self._http_lifecycle_lock:
            while True:
                try:
                    future, _job, _args = self._http_work_q.get_nowait()
                except queue.Empty:
                    break
                future.cancel()
            with self._http_futures_lock:
                outstanding = list(self._http_futures)
        surviving = sum(not future.done() for future in outstanding)
        if surviving:
            self.log.warning(
                "result HTTP shutdown left %d bounded running tasks to finish",
                surviving,
            )

    # ─── command execution worker ─────────────────────────────────────
    def _start_command_worker(self) -> threading.Thread:
        # One worker = strict FIFO, serial command execution across both
        # control inputs. Before this existed each reader thread executed
        # its own commands inline, so one slow send_dm (3x15s HTTP plus
        # backoff) blocked that reader's SSE stream for its whole retry
        # budget, stalling incoming receipts and later commands.
        self._command_q = queue.Queue(maxsize=COMMAND_QUEUE_MAX)
        worker = threading.Thread(
            target=self._command_worker_loop,
            name="x0x-command-worker",
            daemon=True,
        )
        worker.start()
        return worker

    def _stop_command_worker(self, worker: threading.Thread) -> None:
        # self._stop is already set. The worker finishes its active
        # command (blocking HTTP cannot be aborted mid-read) inside the
        # existing result budget, then exits at its next loop check. A
        # get() already waiting when _stop was set can still return one
        # last admitted item, which then executes — that item was
        # admitted, so running it is correct. Admission racing this
        # shutdown is serialized by _command_admission_lock (shared
        # with the drain below): an enqueue either lands in the queue
        # before the drain — the worker executes it, or it is rolled
        # back and counted below — or observes _stop in
        # _enqueue_command and is rejected explicitly there.
        worker.join(timeout=RESULT_TOTAL_BUDGET_SECS)
        if worker.is_alive():
            self.log.warning(
                "command shutdown left a bounded active command running; "
                "daemon worker dies with the process"
            )
        # Items still queued will never execute. Roll each replay entry
        # back so an orchestrator retransmit of the same request_id is
        # executed fresh instead of coalescing into a dead entry, and
        # report the count honestly rather than dropping silently. The
        # admission lock also guarantees nothing can be enqueued after
        # this drain: a late admission observes _stop and is rejected
        # in _enqueue_command instead of lingering unexecuted.
        aborted = 0
        with self._command_admission_lock:
            while True:
                try:
                    _cmd, _source_aid, replay_key = self._command_q.get_nowait()
                except queue.Empty:
                    break
                self._abort_replay(replay_key)
                aborted += 1
        if aborted:
            self.log.warning(
                "aborted %d queued commands at shutdown (never executed; "
                "retransmit re-executes them)",
                aborted,
            )

    def _command_worker_loop(self) -> None:
        while not self._stop.is_set():
            try:
                cmd, source_aid, replay_key = self._command_q.get(
                    timeout=0.5,
                )
            except queue.Empty:
                continue
            try:
                self._run_command(cmd, source_aid, replay_key)
            except Exception as exc:
                # _execute_command already converts action failures into
                # error results; this guard only stops one poisoned item
                # from killing serial execution for everything queued
                # behind it. _run_command's finally already finished the
                # replay entry; re-finishing only refreshes its stamp.
                self.log.error("command worker item failed: %s", exc)
                self._finish_replay(replay_key)

    def _publisher_loop(self) -> None:
        while not self._stop.is_set():
            try:
                (
                    envelope,
                    target_aid,
                    result_chunks_v2,
                    enqueued_at,
                    replay_key,
                ) = self._send_q.get(timeout=0.5)
            except queue.Empty:
                continue
            publish_started = time.monotonic()
            total_deadline = enqueued_at + RESULT_TOTAL_BUDGET_SECS
            raw_deadline = min(
                total_deadline, enqueued_at + RESULT_RAW_BUDGET_SECS,
            )
            self.log.info(
                "result stage=publish_start kind=%s request_id=%s command_id=%s "
                "queue_wait_ms=%.1f monotonic=%.6f",
                envelope.get("kind"), envelope.get("request_id"),
                envelope.get("command_id"),
                max(0.0, (publish_started - enqueued_at) * 1000), publish_started,
            )
            delivery_key = self._result_delivery_key(
                envelope, target_aid, result_chunks_v2, replay_key,
            )
            payload = json.dumps(envelope).encode("utf-8")
            submitted_http: List[concurrent.futures.Future] = []
            try:
                if target_aid:
                    v1_bytes = len(b"x0xtest|res|" + base64.b64encode(payload))
                    mode = (
                        "chunks_v2"
                        if result_chunks_v2 and v1_bytes > DM_MAX_BYTES
                        else "v1"
                    )
                    self.log.info(
                        "result delivery kind=%s request_id=%s command_id=%s "
                        "mode=%s json_bytes=%d dm_bytes=%d",
                        envelope.get("kind"), envelope.get("request_id"),
                        envelope.get("command_id"), mode, len(payload), v1_bytes,
                    )
                    if self._send_result_dm(
                        target_aid,
                        payload,
                        envelope,
                        result_chunks_v2,
                        raw_deadline,
                        submitted_http,
                    ):
                        self.log.info(
                            "result stage=publish_complete kind=%s request_id=%s "
                            "command_id=%s mode=%s duration_ms=%.1f",
                            envelope.get("kind"), envelope.get("request_id"),
                            envelope.get("command_id"), mode,
                            (time.monotonic() - publish_started) * 1000,
                        )
                        continue
                    # DM failed irretrievably — fall through to pubsub so the
                    # orchestrator can still receive it on the legacy topic.
                    self.log.warning(
                        "result fallback kind=%s request_id=%s command_id=%s "
                        "from_mode=%s json_bytes=%d",
                        envelope.get("kind"), envelope.get("request_id"),
                        envelope.get("command_id"), mode, len(payload),
                    )
                if not self._publish_result_legacy(
                    payload, envelope, total_deadline, submitted_http,
                ):
                    self.log.error(
                        "result delivery failed within budget: kind=%s "
                        "request_id=%s command_id=%s",
                        envelope.get("kind"), envelope.get("request_id"),
                        envelope.get("command_id"),
                    )
            finally:
                self._finish_result_after_http(
                    submitted_http, delivery_key, replay_key,
                )

    def _send_result_dm(
        self,
        target_aid: str,
        payload: bytes,
        envelope: Dict[str, Any],
        result_chunks_v2: bool = False,
        deadline: Optional[float] = None,
        submitted_http: Optional[List[concurrent.futures.Future]] = None,
    ) -> bool:
        # Phase-A result DMs use the raw-QUIC message ACK path so the control
        # plane stays independent of PlumTree. If raw delivery fails, the
        # runner still falls back to the legacy results topic so the
        # orchestrator can record the failure details.
        wire = b"x0xtest|res|" + base64.b64encode(payload)
        if len(wire) <= DM_MAX_BYTES:
            return self._run_http_job(
                lambda: self._send_result_wire(
                    target_aid, wire, envelope, 1, 1, deadline,
                ),
                deadline,
                submitted_http,
            )
        if result_chunks_v2:
            request_id = envelope.get("request_id")
            if not isinstance(request_id, str) or not request_id:
                return False
            transfer_id = f"{request_id}:{uuid.uuid4().hex}"
            try:
                frames = frame_result(payload, transfer_id, request_id)
            except ValueError as exc:
                self.log.warning("result cannot be chunked: %s", exc)
                return False
            futures = []
            for wire_index, frame in enumerate(frames, start=1):
                future = self._submit_http_job(
                    self._send_result_wire,
                    deadline,
                    target_aid, frame, envelope, wire_index, len(frames), deadline,
                )
                if future is None:
                    for pending in futures:
                        pending.cancel()
                    return False
                futures.append(future)
                if submitted_http is not None:
                    submitted_http.append(future)
            remaining = None if deadline is None else max(
                0.0, deadline - time.monotonic(),
            )
            done, pending = concurrent.futures.wait(
                futures,
                timeout=remaining,
                return_when=concurrent.futures.ALL_COMPLETED,
            )
            for future in pending:
                future.cancel()
            if pending:
                return False
            try:
                return all(future.result() for future in done)
            except (concurrent.futures.CancelledError, Exception):
                return False
        # Older orchestrators cannot reassemble chunks. Let the publisher
        # loop use the existing PubSub fallback without attempting an
        # over-limit direct message.
        return False

    def _run_http_job(
        self,
        job: Callable[[], bool],
        deadline: Optional[float],
        submitted_http: Optional[List[concurrent.futures.Future]] = None,
    ) -> bool:
        future = self._submit_http_job(job, deadline)
        if future is None:
            return False
        if submitted_http is not None:
            submitted_http.append(future)
        timeout = None if deadline is None else max(
            0.0, deadline - time.monotonic(),
        )
        try:
            return bool(future.result(timeout=timeout))
        except concurrent.futures.TimeoutError:
            future.cancel()
            return False
        except (concurrent.futures.CancelledError, Exception):
            return False

    def _submit_http_job(
        self,
        job: Callable[..., bool],
        deadline: Optional[float],
        *args: Any,
    ) -> Optional[concurrent.futures.Future]:
        if self._stop.is_set():
            return None
        timeout = None if deadline is None else max(
            0.0, deadline - time.monotonic(),
        )
        if timeout == 0.0 or not self._http_slots.acquire(timeout=timeout):
            return None
        with self._http_lifecycle_lock:
            if self._stop.is_set():
                self._http_slots.release()
                return None
            self._ensure_http_workers_locked()
            future: concurrent.futures.Future = concurrent.futures.Future()
            with self._http_futures_lock:
                self._http_futures.add(future)

            def terminal(done: concurrent.futures.Future) -> None:
                with self._http_futures_lock:
                    self._http_futures.discard(done)
                self._http_slots.release()

            future.add_done_callback(terminal)
            try:
                self._http_work_q.put_nowait((future, job, args))
            except queue.Full:
                future.cancel()
                return None
        return future

    def _ensure_http_workers_locked(self) -> None:
        if self._http_workers:
            return
        self._http_workers = [
            threading.Thread(
                target=self._http_worker_loop,
                name=f"x0x-result-http-{index + 1}",
                daemon=True,
            )
            for index in range(RESULT_HTTP_WORKERS)
        ]
        for worker in self._http_workers:
            worker.start()

    def _http_worker_loop(self) -> None:
        while not self._stop.is_set():
            try:
                future, job, args = self._http_work_q.get(timeout=0.5)
            except queue.Empty:
                continue
            if not future.set_running_or_notify_cancel():
                continue
            try:
                future.set_result(job(*args))
            except BaseException as exc:
                future.set_exception(exc)

    def _finish_result_after_http(
        self,
        futures: List[concurrent.futures.Future],
        delivery_key: Optional[Tuple[Any, ...]],
        replay_key: Optional[Tuple[str, str]],
    ) -> None:
        pending = [future for future in futures if not future.done()]

        def release() -> None:
            if delivery_key is not None:
                with self._queued_result_lock:
                    self._queued_result_keys.discard(delivery_key)
            self._mark_replay_delivery_finished(replay_key)

        if not pending:
            release()
            return
        lock = threading.Lock()
        remaining = [len(pending)]

        def completed(_future: concurrent.futures.Future) -> None:
            should_release = False
            with lock:
                remaining[0] -= 1
                should_release = remaining[0] == 0
            if should_release:
                release()

        for future in pending:
            future.add_done_callback(completed)

    def _send_result_wire(
        self,
        target_aid: str,
        wire: bytes,
        envelope: Dict[str, Any],
        wire_index: int,
        wire_count: int,
        deadline: Optional[float] = None,
    ) -> bool:
        for attempt in range(1, PUBLISH_RETRY_MAX + 1):
            if self._stop.is_set():
                return False
            attempt_started = time.monotonic()
            if deadline is not None:
                remaining = deadline - attempt_started
                if remaining <= 0:
                    return False
                request_timeout = min(RESULT_HTTP_TIMEOUT_SECS, remaining)
            else:
                request_timeout = RESULT_HTTP_TIMEOUT_SECS
            try:
                self.client.direct_send(
                    target_aid,
                    wire,
                    require_ack_ms=RESULT_DM_ACK_MS,
                    prefer_raw_quic_if_connected=True,
                    raw_quic_receive_ack_ms=RESULT_RAW_QUIC_ACK_MS,
                    stop_fallback_on_raw_error=True,
                    # This control/result plane intentionally tests the
                    # receive-ACKed raw path. REST is durable by default, which
                    # would otherwise make every raw option above inert.
                    require_durable_app_ack=(
                        False if RESULT_RAW_QUIC_ACK_MS is not None else None
                    ),
                    timeout=request_timeout,
                )
                self.log.info(
                    "result stage=wire_complete kind=%s request_id=%s command_id=%s "
                    "wire=%d/%d attempt=%d/%d duration_ms=%.1f outcome=ok",
                    envelope.get("kind"), envelope.get("request_id"),
                    envelope.get("command_id"), wire_index, wire_count, attempt,
                    PUBLISH_RETRY_MAX,
                    (time.monotonic() - attempt_started) * 1000,
                )
                return True
            except urllib.error.HTTPError as exc:
                duration_ms = (time.monotonic() - attempt_started) * 1000
                status = exc.code
                exc.close()
                # 404 = recipient_key_unavailable; not transient.
                if exc.code == 404:
                    self.log.info(
                        "result stage=wire_complete kind=%s request_id=%s "
                        "command_id=%s wire=%d/%d attempt=%d/%d "
                        "duration_ms=%.1f outcome=http_%d final=true",
                        envelope.get("kind"), envelope.get("request_id"),
                        envelope.get("command_id"), wire_index, wire_count,
                        attempt, PUBLISH_RETRY_MAX, duration_ms, status,
                    )
                    return False
                self.log.warning(
                    "result stage=wire_complete kind=%s request_id=%s "
                    "command_id=%s wire=%d/%d attempt=%d/%d "
                    "duration_ms=%.1f outcome=http_%d",
                    envelope.get("kind"), envelope.get("request_id"),
                    envelope.get("command_id"), wire_index, wire_count,
                    attempt, PUBLISH_RETRY_MAX, duration_ms, status,
                )
                if not self._sleep_within_deadline(
                    PUBLISH_RETRY_BACKOFF_SECS * attempt, deadline,
                ):
                    return False
            except Exception as exc:
                self.log.warning(
                    "result stage=wire_complete kind=%s request_id=%s "
                    "command_id=%s wire=%d/%d attempt=%d/%d "
                    "duration_ms=%.1f outcome=error error_type=%s",
                    envelope.get("kind"), envelope.get("request_id"),
                    envelope.get("command_id"), wire_index, wire_count,
                    attempt, PUBLISH_RETRY_MAX,
                    (time.monotonic() - attempt_started) * 1000,
                    type(exc).__name__,
                )
                if not self._sleep_within_deadline(
                    PUBLISH_RETRY_BACKOFF_SECS * attempt, deadline,
                ):
                    return False
        return False

    @staticmethod
    def _sleep_within_deadline(
        seconds: float, deadline: Optional[float],
    ) -> bool:
        if deadline is None:
            time.sleep(seconds)
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        sleep_for = min(seconds, remaining)
        time.sleep(sleep_for)
        return sleep_for >= seconds and time.monotonic() < deadline

    def _publish_result_legacy(
        self,
        payload: bytes,
        envelope: Dict[str, Any],
        deadline: Optional[float] = None,
        submitted_http: Optional[List[concurrent.futures.Future]] = None,
    ) -> bool:
        return self._run_http_job(
            lambda: self._publish_result_legacy_http(
                payload, envelope, deadline,
            ),
            deadline,
            submitted_http,
        )

    def _publish_result_legacy_http(
        self,
        payload: bytes,
        envelope: Dict[str, Any],
        deadline: Optional[float] = None,
    ) -> bool:
        if self._pubsub_disabled_after_discover:
            self.log.error(
                "dropping result after DM failure because pubsub fallback is "
                "disabled after discover: kind=%s request_id=%s command_id=%s",
                envelope.get("kind"), envelope.get("request_id"),
                envelope.get("command_id"),
            )
            return False
        for attempt in range(1, PUBLISH_RETRY_MAX + 1):
            if self._stop.is_set():
                return False
            attempt_started = time.monotonic()
            if deadline is not None:
                remaining = deadline - attempt_started
                if remaining <= 0:
                    return False
                request_timeout = min(RESULT_HTTP_TIMEOUT_SECS, remaining)
            else:
                request_timeout = RESULT_HTTP_TIMEOUT_SECS
            try:
                self.client.publish(
                    LEGACY_RESULTS_TOPIC, payload, timeout=request_timeout,
                )
                self.log.info(
                    "result stage=fallback_complete kind=%s request_id=%s "
                    "command_id=%s attempt=%d/%d duration_ms=%.1f outcome=ok",
                    envelope.get("kind"), envelope.get("request_id"),
                    envelope.get("command_id"), attempt, PUBLISH_RETRY_MAX,
                    (time.monotonic() - attempt_started) * 1000,
                )
                return True
            except Exception as exc:
                self.log.warning(
                    "result stage=fallback_complete kind=%s request_id=%s "
                    "command_id=%s attempt=%d/%d duration_ms=%.1f "
                    "outcome=error error_type=%s",
                    envelope.get("kind"), envelope.get("request_id"),
                    envelope.get("command_id"), attempt, PUBLISH_RETRY_MAX,
                    (time.monotonic() - attempt_started) * 1000,
                    type(exc).__name__,
                )
                if not self._sleep_within_deadline(
                    PUBLISH_RETRY_BACKOFF_SECS * attempt, deadline,
                ):
                    return False
        self.log.error(
            "dropping result after retries: kind=%s request_id=%s command_id=%s",
            envelope.get("kind"), envelope.get("request_id"),
            envelope.get("command_id"),
        )
        return False

    def _enqueue_result(
        self,
        body: Dict[str, Any],
        target_aid: Optional[str] = None,
        result_chunks_v2: bool = False,
        coalesce: bool = True,
        replay_key: Optional[Tuple[str, str]] = None,
    ) -> bool:
        body.setdefault("node", self.node_name)
        body.setdefault("agent_id", self._agent_id)
        body.setdefault("machine_id", self._machine_id)
        body.setdefault("ts_ms", now_ms())
        current_ms = body.get("ts_ms")
        if not isinstance(current_ms, int):
            current_ms = now_ms()
            body["ts_ms"] = current_ms
        context_key = replay_key or getattr(self._dispatch_context, "replay_key", None)
        if replay_key is not None:
            self._pin_replay_delivery(replay_key)
        elif context_key is not None:
            self._remember_replay_result(
                context_key, body, target_aid, result_chunks_v2,
            )
        delivery_key = self._result_delivery_key(
            body, target_aid, result_chunks_v2, context_key,
        )
        if delivery_key is not None and coalesce:
            with self._queued_result_lock:
                if delivery_key in self._queued_result_keys:
                    self.log.info(
                        "coalescing queued result kind=%s request_id=%s",
                        body.get("kind"), body.get("request_id"),
                    )
                    return False
                self._queued_result_keys.add(delivery_key)
        self._prune_stale_results(current_ms)
        enqueued_at = time.monotonic()
        item = (body, target_aid, result_chunks_v2, enqueued_at, context_key)
        try:
            self._send_q.put_nowait(item)
            self.log.info(
                "result stage=enqueued kind=%s request_id=%s command_id=%s "
                "monotonic=%.6f queue_depth=%d",
                body.get("kind"), body.get("request_id"), body.get("command_id"),
                enqueued_at, self._send_q.qsize(),
            )
            return True
        except queue.Full:
            pass
        try:
            dropped, dropped_target, dropped_chunks, _, dropped_replay = (
                self._send_q.get_nowait()
            )
            self._release_dropped_result(
                (dropped, dropped_target, dropped_chunks, 0.0, dropped_replay),
            )
            self.log.warning(
                "dropping oldest queued result after result buffer filled: "
                "kind=%s request_id=%s",
                dropped.get("kind"),
                dropped.get("request_id"),
            )
        except queue.Empty:
            pass
        try:
            self._send_q.put_nowait(item)
            self.log.info(
                "result stage=enqueued kind=%s request_id=%s command_id=%s "
                "monotonic=%.6f queue_depth=%d",
                body.get("kind"), body.get("request_id"), body.get("command_id"),
                enqueued_at, self._send_q.qsize(),
            )
            return True
        except queue.Full:
            self.log.error(
                "dropping current result because result buffer remained full: "
                "kind=%s request_id=%s",
                body.get("kind"),
                body.get("request_id"),
            )
            if delivery_key is not None and coalesce:
                with self._queued_result_lock:
                    self._queued_result_keys.discard(delivery_key)
            self._mark_replay_delivery_finished(context_key)
            return False

    @staticmethod
    def _result_delivery_key(
        body: Dict[str, Any],
        target_aid: Optional[str],
        result_chunks_v2: bool,
        replay_key: Optional[Tuple[str, str]],
    ) -> Optional[Tuple[str, str, str]]:
        request_id = body.get("request_id")
        if not target_aid or not isinstance(request_id, str) or not request_id:
            return None
        identity = (
            repr(replay_key)
            if replay_key is not None
            else hashlib.sha256(
                json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
        )
        negotiation = "chunks" if result_chunks_v2 else "legacy"
        return identity, target_aid, negotiation

    def _remember_replay_result(
        self,
        key: Tuple[str, str],
        body: Dict[str, Any],
        target_aid: Optional[str],
        result_chunks_v2: bool,
    ) -> None:
        encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        with self._replay_lock:
            entry = self._replay.get(key)
            if entry is None or entry["state"] != "in_flight":
                return
            prior_bytes = entry["result_bytes"]
            available = COMMAND_REPLAY_MAX_BYTES - (self._replay_bytes - prior_bytes)
            if len(encoded) <= available:
                entry["result"] = (dict(body), target_aid, result_chunks_v2)
                entry["result_bytes"] = len(encoded)
                self._replay_bytes += len(encoded) - prior_bytes
            else:
                entry["result"] = None
                entry["result_bytes"] = 0
                entry["result_unavailable"] = True
                self._replay_bytes -= prior_bytes
            entry["delivery_pending"] = True

    def _pin_replay_delivery(self, key: Tuple[str, str]) -> None:
        with self._replay_lock:
            entry = self._replay.get(key)
            if entry is not None and entry["state"] == "complete":
                entry["delivery_pending"] = True

    def _mark_replay_delivery_finished(
        self, replay_key: Optional[Tuple[str, str]],
    ) -> None:
        if replay_key is None:
            return
        with self._replay_lock:
            entry = self._replay.get(replay_key)
            if entry is not None:
                entry["delivery_pending"] = False
            self._prune_replay_locked(time.monotonic())

    def _release_dropped_result(
        self,
        item: Tuple[
            Dict[str, Any], Optional[str], bool, float, Optional[Tuple[str, str]]
        ],
    ) -> None:
        body, target, chunks, _, replay_key = item
        delivery_key = self._result_delivery_key(
            body, target, chunks, replay_key,
        )
        if delivery_key is not None:
            with self._queued_result_lock:
                self._queued_result_keys.discard(delivery_key)
        self._mark_replay_delivery_finished(replay_key)

    def _prune_replay_locked(self, now: float) -> None:
        expired = [
            key for key, entry in self._replay.items()
            if entry["state"] == "complete"
            and not entry["delivery_pending"]
            and now - entry["completed_at"] >= COMMAND_REPLAY_TTL_SECS
        ]
        for key in expired:
            entry = self._replay.pop(key)
            self._replay_bytes -= entry["result_bytes"]

    @staticmethod
    def _command_fingerprint(cmd: Dict[str, Any]) -> str:
        encoded = json.dumps(cmd, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(encoded).hexdigest()

    def _begin_replay(
        self,
        cmd: Dict[str, Any],
        source_aid: Optional[str],
        source_authenticated: bool,
    ) -> Tuple[str, Optional[Tuple[str, str]], Optional[Tuple[Dict[str, Any], Optional[str], bool]]]:
        request_id = (cmd.get("params") or {}).get("request_id")
        command_id = cmd.get("command_id")
        if not isinstance(source_aid, str) or len(source_aid) != 64:
            return "execute", None, None
        if not isinstance(request_id, str) or not request_id or command_id != request_id:
            return "execute", None, None
        namespace = "direct" if source_authenticated else "legacy-pubsub"
        key = f"{namespace}:{source_aid}", request_id
        fingerprint = self._command_fingerprint(cmd)
        now = time.monotonic()
        with self._replay_lock:
            self._prune_replay_locked(now)
            existing = self._replay.get(key)
            if existing is not None:
                if existing["fingerprint"] != fingerprint:
                    return "conflict", key, None
                self._replay.move_to_end(key)
                if existing["state"] == "complete":
                    if existing.get("result_unavailable"):
                        return "unavailable", key, None
                    return "replay", key, existing.get("result")
                return "coalesce", key, None
            if len(self._replay) >= COMMAND_REPLAY_MAX_ENTRIES:
                return "busy", key, None
            self._replay[key] = {
                "fingerprint": fingerprint,
                "state": "in_flight",
                "result": None,
                "result_bytes": 0,
                "result_unavailable": False,
                "delivery_pending": False,
            }
        return "execute", key, None

    def _finish_replay(self, key: Optional[Tuple[str, str]]) -> None:
        if key is None:
            return
        with self._replay_lock:
            entry = self._replay.get(key)
            if entry is None:
                return
            if entry.get("result") is None:
                entry["result_unavailable"] = True
            entry["state"] = "complete"
            entry["completed_at"] = time.monotonic()
            # Finish-time sweep: _begin_replay and
            # _mark_replay_delivery_finished prune only on their own
            # activity, so without this a completed, delivered entry
            # could linger through an idle period until the next
            # command arrives. Never touches in-flight entries.
            self._prune_replay_locked(entry["completed_at"])

    def _abort_replay(self, key: Optional[Tuple[str, str]]) -> None:
        """Roll back an admitted-but-never-executed command's replay entry.

        Only called for commands proven never to run (queue-full reject
        before enqueue, or still queued at shutdown): a retransmit of
        the same request_id must be admitted fresh rather than
        coalescing into an entry whose command will never execute.
        """
        if key is None:
            return
        with self._replay_lock:
            entry = self._replay.pop(key, None)
            if entry is not None:
                self._replay_bytes -= entry["result_bytes"]

    def _prune_stale_results(self, now_ms_value: int) -> None:
        cutoff_ms = now_ms_value - (RESULT_QUEUE_MAX_AGE_SECS * 1000)
        kept = []
        dropped = 0
        while True:
            try:
                item = self._send_q.get_nowait()
            except queue.Empty:
                break
            envelope, target, chunks, _, replay_key = item
            ts_ms = envelope.get("ts_ms")
            if isinstance(ts_ms, int) and ts_ms < cutoff_ms:
                self._release_dropped_result(item)
                dropped += 1
            else:
                kept.append(item)
        for item in kept:
            try:
                self._send_q.put_nowait(item)
            except queue.Full:
                self._release_dropped_result(item)
                dropped += 1
        if dropped:
            self.log.warning(
                "dropped %d stale queued results older than %ds",
                dropped,
                RESULT_QUEUE_MAX_AGE_SECS,
            )

    # ─── control-topic listener ────────────────────────────────────────
    def _control_listener_loop(self) -> None:
        while not self._stop.is_set():
            if self._pubsub_disabled_after_discover:
                self._stop.wait(SSE_RECONNECT_BACKOFF_SECS)
                continue
            try:
                # Daemon restarts drop in-process subscriptions while this
                # long-lived runner process stays up. Re-register before each
                # SSE session so Phase-A discovery survives x0xd restarts.
                self._subscribe_control_topics()
                self._consume_sse(
                    "/events",
                    handler=self._handle_pubsub_event,
                    label="pubsub-events",
                )
            except Exception as exc:
                self.log.warning(
                    "pubsub control session failed; retrying after backoff: %s", exc
                )
                time.sleep(SSE_RECONNECT_BACKOFF_SECS)

    def _direct_listener_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._consume_sse(
                    "/direct/events",
                    handler=self._handle_direct_event,
                    label="direct-events",
                )
            except Exception as exc:
                self.log.warning("direct SSE disconnected: %s", exc)
                time.sleep(SSE_RECONNECT_BACKOFF_SECS)

    def _consume_sse(self, path: str, handler, label: str) -> None:
        self.log.info("opening SSE %s", path)
        # Long-lived stream — set a generous timeout.
        resp = self.client.open_sse(path, timeout=3600 * 6)
        try:
            event_type = "message"
            data_lines = []
            for raw in resp:
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if line == "":
                    if data_lines:
                        data = "\n".join(data_lines)
                        try:
                            handler(event_type, data)
                        except Exception as exc:
                            self.log.warning(
                                "handler raised on %s: %s", label, exc
                            )
                    event_type = "message"
                    data_lines = []
                    continue
                if line.startswith(":"):
                    continue
                if line.startswith("event:"):
                    event_type = line[6:].strip()
                elif line.startswith("data:"):
                    data_lines.append(line[5:].lstrip())
        finally:
            try:
                resp.close()
            except Exception:
                pass

    # ─── event handlers ────────────────────────────────────────────────
    def _handle_pubsub_event(self, event_type: str, data: str) -> None:
        if self._pubsub_disabled_after_discover:
            return
        if event_type != "message":
            return
        try:
            envelope = json.loads(data)
        except json.JSONDecodeError:
            return
        outer = envelope.get("data") if "data" in envelope else envelope
        if not isinstance(outer, dict):
            return
        topic = outer.get("topic")
        if topic not in (DISCOVER_TOPIC, LEGACY_CONTROL_TOPIC):
            return
        payload_b64 = outer.get("payload")
        if not payload_b64:
            return
        try:
            cmd = json.loads(b64decode(payload_b64))
        except Exception as exc:
            self.log.debug("pubsub payload parse error: %s", exc)
            return
        # Cache the anchor so subsequent (out-of-band) results can
        # find it. The new protocol always sends commands as DMs, so
        # this is mostly relevant for the discover round.
        anchor = cmd.get("anchor_aid") or (
            cmd.get("params") or {}
        ).get("anchor_aid")
        if isinstance(anchor, str) and len(anchor) == 64:
            self._last_known_anchor_aid = anchor
        # PubSub authenticates neither the embedded anchor nor its command ID.
        # It gets a separate compatibility namespace from direct-message peers.
        self._dispatch_command(
            cmd, source_aid=anchor, source_authenticated=False,
        )

    def _handle_direct_event(self, event_type: str, data: str) -> None:
        if event_type != "direct_message":
            return
        try:
            msg = json.loads(data)
        except json.JSONDecodeError:
            return
        payload_b64 = msg.get("payload")
        if not payload_b64:
            return
        try:
            payload = b64decode(payload_b64)
        except Exception:
            return
        sender_aid = msg.get("sender")
        if not payload.startswith(b"x0xtest|"):
            return
        try:
            text = payload.decode("utf-8", errors="replace")
        except Exception:
            return
        # Phase A protocol: x0xtest|cmd|<b64-json> | x0xtest|res|<b64-json>
        # | x0xtest|hop|<rid>|<digest>|<anchor_aid>|<rest>
        # Legacy:        x0xtest|<rid>|<digest>|<extra>
        parts = text.split("|", 3)
        if len(parts) < 3:
            return
        marker = parts[1]

        if marker == "cmd":
            self._handle_command_dm(parts[2:], sender_aid)
            return
        if marker in ("res", "res2"):
            # Another runner is replying to the orchestrator. Never echo
            # either result protocol from a runner.
            # cares; ignore on a runner.
            return
        if marker == "hop":
            self._handle_hop_dm(text, payload, msg)
            return
        # Legacy v0 prefix: marker is actually the request_id; let the
        # heuristic in _handle_legacy_test_dm decide whether to echo.
        self._handle_legacy_test_dm(text, payload, msg)

    def _handle_command_dm(
        self,
        rest_parts: list,
        sender_aid: Optional[str],
    ) -> None:
        if not rest_parts:
            return
        try:
            envelope_b64 = rest_parts[0]
            envelope_bytes = b64decode(envelope_b64)
            cmd = json.loads(envelope_bytes)
        except Exception as exc:
            self.log.debug("command DM parse error: %s", exc)
            return
        if isinstance(sender_aid, str) and len(sender_aid) == 64:
            self._last_known_anchor_aid = sender_aid
        self._dispatch_command(cmd, source_aid=sender_aid)

    def _handle_hop_dm(
        self,
        text: str,
        payload: bytes,
        msg: Dict[str, Any],
    ) -> None:
        # Format: x0xtest|hop|<request_id>|<digest>|<anchor_aid>|<rest>
        parts = text.split("|", 5)
        if len(parts) < 5:
            return
        request_id = parts[2] or None
        digest = parts[3] or None
        anchor = parts[4] or None
        if anchor and len(anchor) == 64:
            self._last_known_anchor_aid = anchor
        self._enqueue_result(
            {
                "kind": "received_dm",
                "command_id": None,
                "request_id": request_id,
                "outcome": "ok",
                "digest_marker": digest,
                "details": {
                    "sender": msg.get("sender"),
                    "machine_id": msg.get("machine_id"),
                    "verified": msg.get("verified"),
                    "trust_decision": msg.get("trust_decision"),
                    "bytes": len(payload),
                    "via": "hop_dm",
                },
            },
            target_aid=anchor,
        )

    def _handle_legacy_test_dm(
        self,
        text: str,
        payload: bytes,
        msg: Dict[str, Any],
    ) -> None:
        # Legacy: x0xtest|<request_id>|<digest>|<extra>
        parts = text.split("|", 4)
        request_id = parts[1] if len(parts) > 1 else None
        digest = parts[2] if len(parts) > 2 else None
        # No embedded anchor address in legacy traffic — fall back to
        # last-known and (failing that) pubsub.
        self._enqueue_result(
            {
                "kind": "received_dm",
                "command_id": None,
                "request_id": request_id,
                "outcome": "ok",
                "digest_marker": digest,
                "details": {
                    "sender": msg.get("sender"),
                    "machine_id": msg.get("machine_id"),
                    "verified": msg.get("verified"),
                    "trust_decision": msg.get("trust_decision"),
                    "bytes": len(payload),
                    "via": "legacy_dm",
                },
            },
            target_aid=self._last_known_anchor_aid,
        )

    # ─── command dispatch ──────────────────────────────────────────────
    def _dispatch_command(
        self,
        cmd: Dict[str, Any],
        source_aid: Optional[str] = None,
        source_authenticated: bool = True,
    ) -> None:
        target = cmd.get("target_node", "*")
        if target not in (self.node_name, "*"):
            return
        disposition, replay_key, cached = self._begin_replay(
            cmd, source_aid, source_authenticated,
        )
        request_id = (cmd.get("params") or {}).get("request_id")
        if disposition == "coalesce":
            self.log.info("coalescing in-flight command request_id=%s", request_id)
            return
        if disposition == "replay" and cached is not None:
            body, target_aid, chunks = cached
            self._enqueue_result(
                dict(body), target_aid, chunks, replay_key=replay_key,
            )
            return
        if disposition in ("conflict", "busy", "unavailable"):
            errors = {
                "conflict": "request_id reused with different command",
                "busy": "runner replay cache is full with protected commands",
                "unavailable": "completed command result exceeds replay cache bound",
            }
            self._enqueue_result(
                {
                    "kind": "error",
                    "command_id": cmd.get("command_id"),
                    "request_id": request_id,
                    "outcome": {"error": errors[disposition]},
                },
                target_aid=source_aid,
                result_chunks_v2=cmd.get("result_chunks_v2") is True,
                coalesce=False,
            )
            return
        if self._command_q is not None:
            # Worker mode (run() lifecycle): admission stays on the
            # calling reader thread so dedup/conflict/replay decisions
            # are made promptly; execution hands off to the FIFO worker
            # so this reader keeps consuming events (received_dm,
            # discovery, further commands) while the command runs.
            self._enqueue_command(cmd, source_aid, replay_key)
            return
        self._run_command(cmd, source_aid, replay_key)

    def _run_command(
        self,
        cmd: Dict[str, Any],
        source_aid: Optional[str],
        replay_key: Optional[Tuple[str, str]],
    ) -> None:
        """Execute one admitted command on the calling thread.

        The replay entry stays in_flight for the whole execution so
        duplicates coalesce instead of re-running the mutation, and the
        dispatch-context key keeps every result this command enqueues
        causally pinned to it.
        """
        self._dispatch_context.replay_key = replay_key
        try:
            self._execute_command(cmd, source_aid)
        finally:
            self._dispatch_context.replay_key = None
            self._finish_replay(replay_key)

    def _enqueue_command(
        self,
        cmd: Dict[str, Any],
        source_aid: Optional[str],
        replay_key: Optional[Tuple[str, str]],
    ) -> None:
        """Hand an admitted command to the worker without blocking.

        put_nowait keeps the event reader responsive even under
        backlog. A full queue — or admission after the stop flag, when
        no worker will ever execute the command — rejects explicitly
        instead of blocking or dropping silently: the sender gets an
        error result, and the replay entry is rolled back so a
        retransmit of the same request_id executes fresh once the
        backlog drains (or the runner restarts). The _stop check and
        the put run under _command_admission_lock, which the shutdown
        drain in _stop_command_worker also holds, so admission racing
        shutdown either lands in the queue before the drain (executed,
        or aborted and counted there) or is rejected here — never
        enqueued past the drain to sit unexecuted and uncounted.
        """
        with self._command_admission_lock:
            shutting_down = self._stop.is_set()
            if not shutting_down:
                try:
                    self._command_q.put_nowait((cmd, source_aid, replay_key))
                    return
                except queue.Full:
                    pass
        reason = (
            "runner is shutting down"
            if shutting_down
            else "runner command queue is full"
        )
        self._abort_replay(replay_key)
        request_id = (cmd.get("params") or {}).get("request_id")
        self.log.warning(
            "rejecting command action=%s request_id=%s: %s",
            cmd.get("action"),
            request_id,
            reason,
        )
        self._enqueue_result(
            {
                "kind": "error",
                "command_id": cmd.get("command_id"),
                "request_id": request_id,
                "outcome": {"error": reason},
            },
            target_aid=source_aid,
            result_chunks_v2=cmd.get("result_chunks_v2") is True,
            coalesce=False,
        )

    def _execute_command(
        self,
        cmd: Dict[str, Any],
        source_aid: Optional[str] = None,
    ) -> None:
        target = cmd.get("target_node", "*")
        if target not in (self.node_name, "*"):
            return
        action = cmd.get("action")
        cmd_id = cmd.get("command_id")
        params = cmd.get("params", {}) or {}
        # Anchor address is taken from the explicit field on the command
        # envelope, falling back to the sender of the command DM (the
        # orchestrator's own agent on the anchor node) and finally to
        # the last-known anchor cached during a previous discover.
        anchor_aid = (
            cmd.get("anchor_aid")
            or params.get("anchor_aid")
            or source_aid
            or self._last_known_anchor_aid
        )
        if isinstance(anchor_aid, str) and len(anchor_aid) == 64:
            self._last_known_anchor_aid = anchor_aid
        else:
            anchor_aid = self._last_known_anchor_aid
        self.log.debug(
            "dispatch %s for cmd=%s (anchor=%s…)",
            action,
            cmd_id,
            (anchor_aid or "")[:16],
        )
        result_chunks_v2 = cmd.get("result_chunks_v2") is True
        request_id = params.get("request_id")
        command_started = time.monotonic()
        dispatch_status = "returned"
        self.log.info(
            "command stage=start action=%s request_id=%s command_id=%s "
            "monotonic=%.6f",
            action, request_id, cmd_id, command_started,
        )
        try:
            if action == "discover":
                self._enqueue_result(
                    {
                        "kind": "discover_reply",
                        "command_id": cmd_id,
                        "request_id": params.get("request_id"),
                        "outcome": "ok",
                        "details": {"node": self.node_name},
                    },
                    target_aid=anchor_aid,
                    result_chunks_v2=result_chunks_v2,
                )
                if self._should_disable_pubsub_after_discover(cmd, params):
                    self._disable_pubsub_after_discover()
            elif action == "noop_ack":
                self._enqueue_result(
                    {
                        "kind": "ack",
                        "command_id": cmd_id,
                        "request_id": params.get("request_id"),
                        "outcome": "ok",
                    },
                    target_aid=anchor_aid,
                    result_chunks_v2=result_chunks_v2,
                )
            elif action == "send_dm":
                self._do_send_dm(cmd_id, params, anchor_aid, result_chunks_v2)
            elif action in (
                "contact_add",
                "contact_update",
                "contact_remove",
                "contact_list",
                "group_create",
                "group_invite",
                "group_join",
                "group_list",
                "group_info",
                "group_members",
                "group_send_message",
                "group_messages",
                "group_state_commits",
                "group_set_display_name",
                "group_leave",
            ):
                self._do_simple_action(
                    action, cmd_id, params, anchor_aid, result_chunks_v2,
                )
            else:
                self._enqueue_result(
                    {
                        "kind": "error",
                        "command_id": cmd_id,
                        "request_id": params.get("request_id"),
                        "outcome": {"error": f"unknown action: {action}"},
                    },
                    target_aid=anchor_aid,
                    result_chunks_v2=result_chunks_v2,
                )
        except Exception as exc:
            dispatch_status = "raised"
            self.log.error(
                "command failed action=%s request_id=%s command_id=%s "
                "error_type=%s",
                action, request_id, cmd_id, type(exc).__name__,
            )
            self._enqueue_result(
                {
                    "kind": "error",
                    "command_id": cmd_id,
                    "request_id": params.get("request_id"),
                    "outcome": {"error": str(exc)},
                },
                target_aid=anchor_aid,
                result_chunks_v2=result_chunks_v2,
            )
        finally:
            command_ended = time.monotonic()
            self.log.info(
                "command stage=end action=%s request_id=%s command_id=%s "
                "monotonic=%.6f duration_ms=%.1f dispatch_status=%s",
                action, request_id, cmd_id, command_ended,
                (command_ended - command_started) * 1000,
                dispatch_status,
            )

    def _should_disable_pubsub_after_discover(
        self,
        cmd: Dict[str, Any],
        params: Dict[str, Any],
    ) -> bool:
        return bool(
            self._no_pubsub_after_discover
            or cmd.get("no_pubsub_after_discover")
            or params.get("no_pubsub_after_discover")
        )

    def _disable_pubsub_after_discover(self) -> None:
        if self._pubsub_disabled_after_discover:
            return
        self._pubsub_disabled_after_discover = True
        for topic, sub_id in list(self._subscription_ids.items()):
            try:
                self.client.unsubscribe(sub_id)
                self.log.info(
                    "disabled pubsub control after discover: %s (%s)",
                    topic,
                    sub_id,
                )
            except Exception as exc:
                self.log.debug(
                    "unsubscribe during pubsub-disable failed: %s (%s): %s",
                    topic,
                    sub_id,
                    exc,
                )
            finally:
                self._subscription_ids.pop(topic, None)

    def _do_send_dm(
        self,
        cmd_id: Optional[str],
        params: Dict[str, Any],
        anchor_aid: Optional[str],
        result_chunks_v2: bool,
    ) -> None:
        recipient = params.get("recipient_aid")
        payload_b64 = params.get("payload_b64", "")
        request_id = params.get("request_id") or str(uuid.uuid4())
        require_ack_ms = params.get("require_ack_ms")
        if not recipient:
            self._enqueue_result(
                {
                    "kind": "send_result",
                    "command_id": cmd_id,
                    "request_id": request_id,
                    "outcome": {"error": "missing recipient_aid"},
                },
                target_aid=anchor_aid,
                result_chunks_v2=result_chunks_v2,
            )
            return
        try:
            payload = b64decode(payload_b64) if payload_b64 else b""
        except Exception as exc:
            self._enqueue_result(
                {
                    "kind": "send_result",
                    "command_id": cmd_id,
                    "request_id": request_id,
                    "outcome": {"error": f"bad payload base64: {exc}"},
                },
                target_aid=anchor_aid,
                result_chunks_v2=result_chunks_v2,
            )
            return
        digest = params.get("digest_marker")
        # Build a Phase-A `hop` envelope so the recipient can DM the
        # `received_dm` receipt straight back to the orchestrator. The
        # anchor address is embedded inline; no extra runner state.
        if not payload.startswith(b"x0xtest|"):
            tag = digest or request_id
            anchor_inline = anchor_aid or ""
            payload = (
                f"x0xtest|hop|{request_id}|{tag}|{anchor_inline}|".encode(
                    "utf-8"
                )
                + payload
            )
        t0 = time.time()
        last_error: Dict[str, Any] = {}
        last_status: Optional[int] = None
        prefer_raw = bool(params.get("prefer_raw_quic_if_connected", False))
        raw_ack_ms = params.get("raw_quic_receive_ack_ms")
        if raw_ack_ms is not None:
            raw_ack_ms = int(raw_ack_ms)
        stop_fallback = bool(params.get("stop_fallback_on_raw_error", False))
        require_gossip = bool(params.get("require_gossip", False))
        raw_receive_acked = (
            prefer_raw
            and raw_ack_ms is not None
            and stop_fallback
            and not require_gossip
        )
        for attempt in range(1, TEST_DM_RETRY_MAX + 1):
            try:
                resp = self.client.direct_send(
                    recipient,
                    payload,
                    require_ack_ms=require_ack_ms,
                    prefer_raw_quic_if_connected=prefer_raw,
                    raw_quic_receive_ack_ms=raw_ack_ms,
                    stop_fallback_on_raw_error=stop_fallback,
                    require_gossip=require_gossip,
                    # Phase-A's exact raw test contract must opt out of the
                    # REST surface's durable default; otherwise the daemon
                    # correctly bypasses raw QUIC and waits on gossip ACKs.
                    require_durable_app_ack=False if raw_receive_acked else None,
                )
                elapsed_ms = int((time.time() - t0) * 1000)
                self._enqueue_result(
                    {
                        "kind": "send_result",
                        "command_id": cmd_id,
                        "request_id": request_id,
                        "outcome": "ok" if resp.get("ok") else {"error": resp},
                        "digest_marker": digest,
                        "details": {
                            "path": resp.get("path"),
                            "retries_used": resp.get("retries_used"),
                            "remote_request_id": resp.get("request_id"),
                            "wall_clock_ms": elapsed_ms,
                            "recipient_aid": recipient,
                            "runner_attempts": attempt,
                        },
                    },
                    target_aid=anchor_aid,
                    result_chunks_v2=result_chunks_v2,
                )
                return
            except urllib.error.HTTPError as exc:
                try:
                    last_error = json.loads(exc.read())
                except Exception:
                    last_error = {"status": exc.code, "reason": exc.reason}
                last_status = exc.code
                self.log.debug(
                    "test DM attempt %d/%d to %s… HTTP %d: %s",
                    attempt,
                    TEST_DM_RETRY_MAX,
                    recipient[:16],
                    exc.code,
                    last_error,
                )
                if exc.code == 404:
                    break
            except Exception as exc:
                last_error = {"error": str(exc)}
                last_status = None
                self.log.debug(
                    "test DM attempt %d/%d to %s… failed: %s",
                    attempt,
                    TEST_DM_RETRY_MAX,
                    recipient[:16],
                    exc,
                )

            if attempt < TEST_DM_RETRY_MAX:
                time.sleep(TEST_DM_RETRY_BACKOFF_SECS * attempt)

        elapsed_ms = int((time.time() - t0) * 1000)
        details: Dict[str, Any] = {
            "wall_clock_ms": elapsed_ms,
            "recipient_aid": recipient,
            "runner_attempts": attempt,
        }
        if last_status is not None:
            details["http_status"] = last_status
        self._enqueue_result(
            {
                "kind": "send_result",
                "command_id": cmd_id,
                "request_id": request_id,
                "outcome": {"error": last_error},
                "digest_marker": digest,
                "details": details,
            },
            target_aid=anchor_aid,
            result_chunks_v2=result_chunks_v2,
        )

    # ─── Phase B: groups + contacts dispatch ───────────────────────────
    #
    # Each action maps 1:1 to a daemon REST call on the runner's local
    # API. The result envelope kind is "<action>_result" and `details`
    # carries the unredacted JSON response so the orchestrator can
    # inspect it (member rosters, message lists, contact-list deltas,
    # …).
    def _do_simple_action(
        self,
        action: str,
        cmd_id: Optional[str],
        params: Dict[str, Any],
        anchor_aid: Optional[str],
        result_chunks_v2: bool,
    ) -> None:
        request_id = params.get("request_id") or str(uuid.uuid4())
        try:
            response = self._invoke_simple(action, params)
            self._enqueue_result(
                {
                    "kind": f"{action}_result",
                    "command_id": cmd_id,
                    "request_id": request_id,
                    "outcome": "ok",
                    "details": response,
                },
                target_aid=anchor_aid,
                result_chunks_v2=result_chunks_v2,
            )
        except urllib.error.HTTPError as exc:
            try:
                body = json.loads(exc.read())
            except Exception:
                body = {"status": exc.code, "reason": exc.reason}
            self._enqueue_result(
                {
                    "kind": f"{action}_result",
                    "command_id": cmd_id,
                    "request_id": request_id,
                    "outcome": {"error": body, "http_status": exc.code},
                },
                target_aid=anchor_aid,
                result_chunks_v2=result_chunks_v2,
            )
        except Exception as exc:
            self.log.exception("%s action failed: %s", action, exc)
            self._enqueue_result(
                {
                    "kind": f"{action}_result",
                    "command_id": cmd_id,
                    "request_id": request_id,
                    "outcome": {"error": str(exc)},
                },
                target_aid=anchor_aid,
                result_chunks_v2=result_chunks_v2,
            )

    def _invoke_simple(
        self, action: str, params: Dict[str, Any]
    ) -> Dict[str, Any]:
        if action == "contact_list":
            return self.client.contacts_list()
        if action == "contact_add":
            return self.client.contacts_add(
                agent_id=params["agent_id"],
                trust_level=params.get("trust_level", "Unknown"),
                label=params.get("label"),
            )
        if action == "contact_update":
            return self.client.contacts_update(
                agent_id=params["agent_id"],
                trust_level=params["trust_level"],
            )
        if action == "contact_remove":
            return self.client.contacts_remove(params["agent_id"])
        if action == "group_create":
            return self.client.groups_create(
                name=params["name"],
                description=params.get("description", ""),
                preset=params.get("preset"),
            )
        if action == "group_list":
            return self.client.groups_list()
        if action == "group_info":
            return self.client.groups_info(params["group_id"])
        if action == "group_invite":
            return self.client.groups_invite(
                params["group_id"],
                expiry_secs=params.get("expiry_secs"),
            )
        if action == "group_join":
            return self.client.groups_join(params["invite"])
        if action == "group_members":
            return self.client.groups_members(params["group_id"])
        if action == "group_send_message":
            return self.client.groups_send_message(
                params["group_id"],
                params["body"],
                kind=params.get("kind", "chat"),
            )
        if action == "group_messages":
            return self.client.groups_messages(params["group_id"])
        if action == "group_state_commits":
            return self.client.groups_state_commits(
                params["group_id"],
                params.get("from_revision", 0),
                params.get("limit"),
            )
        if action == "group_set_display_name":
            return self.client.groups_set_display_name(
                params["group_id"], params["name"]
            )
        if action == "group_leave":
            return self.client.groups_leave(params["group_id"])
        raise ValueError(f"unhandled action: {action}")


def _env_truthy(name: str) -> bool:
    raw = os.environ.get(name, "")
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--no-pubsub-after-discover",
        action="store_true",
        default=_env_truthy("X0X_NO_PUBSUB_AFTER_DISCOVER"),
        help=(
            "after the first discover command, unsubscribe from runner PubSub "
            "control topics and disable legacy PubSub result fallback"
        ),
    )
    args = parser.parse_args(argv)

    log_level = os.environ.get("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    node_name = os.environ.get("NODE_NAME") or os.uname().nodename
    base = os.environ.get("X0X_API_BASE", "http://127.0.0.1:12600")
    token_spec = os.environ.get("X0X_API_TOKEN", "/var/lib/x0x/api-token")
    token, token_file = load_token_with_source(token_spec)
    if not token:
        logging.error("X0X_API_TOKEN empty after loading from %s", token_spec)
        return 2

    client = X0xClient(base, token, token_file=token_file)
    runner = TestRunner(
        node_name=node_name,
        client=client,
        no_pubsub_after_discover=args.no_pubsub_after_discover,
    )
    return runner.run()


if __name__ == "__main__":
    sys.exit(main())
