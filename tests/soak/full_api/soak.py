#!/usr/bin/env python3
"""Full-API soak driver. Runs on one host against that host's named test instances.
Usage: soak.py --conf conf.json
README.md in this directory documents the conf keys and the output files.
"""
import json, os, sys, time, base64, hashlib, subprocess, threading, traceback, urllib.request, urllib.error, urllib.parse, re, signal, uuid
from collections import defaultdict
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ws import WS
from helpers import (PASS, FAIL, SOFT, SKIP, file_contains, grant_outcome, history_has_dm, is_active_member, poll_until,
                     preflight_problem, proc_kb, route_present, topic_counts)

ARGS = dict(zip(sys.argv[1::2], sys.argv[2::2]))
with open(ARGS["--conf"]) as _f: CONF = json.load(_f)
ROOT = CONF["root"]
OUT = os.path.join(ROOT, "results")
os.makedirs(OUT, exist_ok=True)
DURATION = float(CONF.get("duration_s", 7200))
MAX_CYCLES = CONF.get("cycles")
CYCLE_PERIOD_S = float(CONF.get("cycle_period_s", 180))
SAMPLE_DELAY_S = 60
ARM = CONF.get("arm", "jemalloc")
OBJECT_MODE = CONF.get("object_mode", "reuse")
if OBJECT_MODE not in ("reuse", "fresh"):
    sys.exit("object_mode must be reuse or fresh, got %r" % OBJECT_MODE)
HOST = CONF["host"]
REPLICATION_TIMEOUT_S = 30
REPLICATION_SLOW_S = 5
DM_DELIVERY_TIMEOUT_S = 30
JOIN_WAIT_MS = 30000
# Longer than the 30 s that x0xd itself may wait (GRANT_SEND_DEADLINE, join wait_ms).
DAEMON_WAIT_TIMEOUT_S = 45

def now(): return time.time()
def ts(): return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

class Node:
    def __init__(self, key, c):
        self.key = key; self.name = c["name"]; self.api = c["api"]; self.quic = c["quic"]; self.boot = c.get("boot", [])
        if not self.name.startswith("soak-"):
            sys.exit("refusing node %r: the soak only drives instances named soak-*" % self.name)
        self.dir = os.path.join(ROOT, self.name)
        self.agent = None; self.machine = None; self.user = None
    def token(self):
        try:
            return open(os.path.join(self.dir, "data", "api-token")).read().strip()
        except Exception:
            return None
    def pid(self):
        try:
            p = int(open(os.path.join(self.dir, "pid")).read().strip())
            cmd = open(f"/proc/{p}/cmdline", "rb").read().replace(b"\0", b" ").decode()
            if ("--name " + self.name) not in cmd: return None
            if "--config" not in cmd:
                import subprocess as sp
                kids = sp.run(["pgrep", "-f", "x0xd --config %s/config.toml --name %s" % (self.dir, self.name)], capture_output=True, text=True).stdout.split()
                if kids: return int(kids[0])
            return p
        except Exception:
            return None

NODES = {k: Node(k, c) for k, c in CONF["nodes"].items()}
PRIMARY = CONF["primary"]

EVENTS = open(os.path.join(OUT, "events.jsonl"), "a", buffering=1)
LOG = open(os.path.join(OUT, "soak.log"), "a", buffering=1)
def log(*a):
    LOG.write(ts() + " " + " ".join(str(x) for x in a) + "\n")

CYCLE = 0
STATS = defaultdict(lambda: {PASS: 0, FAIL: 0, SOFT: 0, SKIP: 0, "cycles_pass": set(), "cycles_fail": set(), "last": None, "node": None})

def record(route_key, ok, node, status, detail, test, outcome=None):
    outcome = outcome or (PASS if ok else FAIL)
    ok = outcome == PASS
    s = STATS[route_key]
    s[outcome] += 1
    if outcome in (PASS, FAIL):
        s["cycles_" + outcome].add(CYCLE)
    s["last"] = {"status": status, "detail": detail[:600] if isinstance(detail, str) else detail, "test": test, "cycle": CYCLE, "at": ts()}
    s["node"] = node
    EVENTS.write(json.dumps({"t": ts(), "cycle": CYCLE, "route": route_key, "test": test, "node": node, "ok": ok, "outcome": outcome, "status": status, "detail": (detail[:800] if isinstance(detail, str) else detail)}) + "\n")

def skip(route_key, node, reason):
    record(route_key, False, node, None, reason, "skipped", outcome=SKIP)

def req(node, method, path, body=None, token="durable", timeout=30, headers=None, raw=False):
    n = NODES[node] if isinstance(node, str) else node
    url = f"http://127.0.0.1:{n.api}{path}"
    h = dict(headers or {})
    if token == "durable":
        t = n.token()
        if t: h["Authorization"] = "Bearer " + t
    elif token:
        h["Authorization"] = "Bearer " + token
    data = None
    if body is not None:
        data = json.dumps(body).encode(); h.setdefault("Content-Type", "application/json")
    r = urllib.request.Request(url, data=data, method=method, headers=h)
    t0 = time.time()
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            st = resp.status; txt = resp.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        st = e.code; txt = e.read().decode(errors="replace")
    except Exception as e:
        return 0, {"_exc": repr(e)}, time.time() - t0
    try:
        js = json.loads(txt)
    except Exception:
        js = {"_text": txt[:2000]}
    return st, js, time.time() - t0

def short(js):
    try:
        return json.dumps(js)[:600]
    except Exception:
        return str(js)[:600]

def check(route_key, node, method, path, body=None, expect=(200, 201, 202, 204), token="durable", test="positive", pred=None, timeout=30):
    st, js, dt = req(node, method, path, body, token=token, timeout=timeout)
    ok = st in expect
    if ok and pred is not None:
        try:
            ok = bool(pred(js))
        except Exception as e:
            ok = False
    record(route_key, ok, node if isinstance(node, str) else node.key, st, short(js), test)
    return st, js

def b64(s):
    if isinstance(s, str): s = s.encode()
    return base64.b64encode(s).decode()

def find_key(js, *keys):
    """Depth-first search for first matching key."""
    if isinstance(js, dict):
        for k in keys:
            if k in js and js[k] not in (None, ""):
                return js[k]
        for v in js.values():
            r = find_key(v, *keys)
            if r is not None: return r
    elif isinstance(js, list):
        for v in js:
            r = find_key(v, *keys)
            if r is not None: return r
    return None

def cli(node, args, timeout=60, token=None):
    n = NODES[node]
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin") + ":/usr/local/bin", "HOME": os.path.expanduser("~"), "X0X_HOME": os.path.join(n.dir, "data"), "X0X_API_TOKEN": n.token() or ""}
    cmd = [os.path.join(CONF["bin"], "x0x"), "--api", "http://127.0.0.1:%d" % n.api]
    try:
        p = subprocess.run(cmd + args, capture_output=True, text=True, timeout=timeout, env=env, cwd=n.dir)
        return p.returncode, (p.stdout + p.stderr)[-1500:]
    except Exception as e:
        return -1, repr(e)

def node_sh(action, n):
    nd = NODES[n]
    env = dict(os.environ); env["SOAK_ROOT"] = ROOT; env["SOAK_BIN"] = CONF["bin"]
    args = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "node.sh"), action, nd.name, str(nd.api), str(nd.quic)] + [str(b) for b in nd.boot]
    # node.sh leaves a background subshell that keeps inherited pipes open, so capture_output
    # would block until the timeout. Send its output to a file and wait only for node.sh itself.
    outp = os.path.join(OUT, "node-sh.log")
    with open(outp, "a") as fo:
        fo.write(ts() + " --- node.sh %s %s\n" % (action, nd.name)); fo.flush()
        try:
            p = subprocess.run(args, stdout=fo, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env, timeout=120)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            rc = -9
    tail = ""
    try:
        tail = open(outp).read()[-400:]
    except Exception:
        pass
    log("node.sh", action, nd.name, rc, tail.strip()[-300:].replace("\n", " | "))
    return rc == 0

def wait_health(n, secs=60):
    end = time.time() + secs
    while time.time() < end:
        st, js, _ = req(n, "GET", "/health", token=None, timeout=3)
        if st == 200: return True
        time.sleep(1)
    return False

STATE = {"groups": {}, "store": None, "task_list": None, "mls_group": None, "restarted": set()}
CAPS = {}

def discover_capabilities():
    """Which XX-312 routes this build serves. An unknown id has no side effect."""
    for cap, path in (("delete_store", "/stores/soak-capability-probe"), ("delete_task_list", "/task-lists/soak-capability-probe")):
        st, js, _ = req(PRIMARY, "DELETE", path)
        CAPS[cap] = route_present(st, js)
    log("capabilities", json.dumps(CAPS))

def discover_ids():
    for k, n in NODES.items():
        st, js, _ = req(k, "GET", "/agent")
        n.agent = find_key(js, "agent_id")
        n.machine = find_key(js, "machine_id")
        n.user = find_key(js, "user_id")
        log("identity", k, n.name, n.agent, n.machine, n.user, short(js)[:300])

def peers_of(k):
    st, js, _ = req(k, "GET", "/peers")
    return st, js

def ensure_contacts():
    keys = list(NODES)
    for a in keys:
        for b in keys:
            if a == b: continue
            if not NODES[b].agent: continue
            req(a, "POST", "/contacts", {"agent_id": NODES[b].agent, "trust_level": "trusted", "label": NODES[b].name})
            req(a, "POST", f"/contacts/{NODES[b].agent}/dm-allow")

def connect_all():
    keys = list(NODES)
    for a in keys:
        for b in keys:
            if a == b or not NODES[b].agent: continue
            req(a, "POST", "/agents/connect", {"agent_id": NODES[b].agent}, timeout=40)

def sse_probe(node, path, token="durable", seconds=3, route_key=None, test="sse"):
    n = NODES[node]
    h = {"Accept": "text/event-stream"}
    if token == "durable":
        h["Authorization"] = "Bearer " + (n.token() or "")
    elif token:
        h["Authorization"] = "Bearer " + token
    r = urllib.request.Request(f"http://127.0.0.1:{n.api}{path}", headers=h)
    st = 0; data = b""; ctype = ""
    try:
        resp = urllib.request.urlopen(r, timeout=seconds)
        st = resp.status; ctype = resp.headers.get("content-type", "")
        end = time.time() + seconds
        try:
            resp.fp.raw._sock.settimeout(seconds)
        except Exception:
            pass
        while time.time() < end and len(data) < 65536:
            try:
                chunk = resp.read1(4096) if hasattr(resp, "read1") else resp.read(4096)
            except Exception:
                break
            if not chunk: break
            data += chunk
        resp.close()
    except urllib.error.HTTPError as e:
        st = e.code; data = e.read()
    except Exception as e:
        data = repr(e).encode()
    txt = data.decode(errors="replace")
    ok = st == 200 and "text/event-stream" in ctype
    record(route_key or f"GET {path}", ok, node, st, f"ctype={ctype} bytes={len(data)} " + txt[:400], test)
    return st, txt

def ws_probe(node, path, token="durable", route_key=None, send=None, seconds=3, test="ws", expect_status=101):
    n = NODES[node]
    tok = n.token() if token == "durable" else token
    try:
        w = WS("127.0.0.1", n.api, path, tok, timeout=5)
        st = w.status
        msgs = []
        if st == 101:
            if send is not None:
                w.send(json.dumps(send) if not isinstance(send, str) else send)
            msgs = w.drain(seconds)
        w.close()
    except Exception as e:
        st = 0; msgs = [repr(e)]
    ok = st == expect_status
    record(route_key or f"GET {path.split('?')[0]}", ok, node, st, json.dumps(msgs)[:600], test)
    return st, msgs

GETS = ["/status", "/agent", "/agent/user-id", "/agent/card", "/introduction", "/onboard", "/agent/moves",
 "/owner/placement", "/profile", "/home", "/owner/agents", "/owner/machines", "/owner/harnesses", "/owner/riders",
 "/sync/devices", "/peers", "/presence", "/presence/online", "/presence/foaf", "/network/status", "/network/bootstrap-cache",
 "/diagnostics/connectivity", "/diagnostics/ack", "/diagnostics/gossip", "/diagnostics/transport", "/diagnostics/upgrade",
 "/diagnostics/relay", "/diagnostics/dm", "/diagnostics/groups", "/diagnostics/history", "/diagnostics/state-sync",
 "/diagnostics/exec", "/diagnostics/connect", "/diagnostics/ws", "/diagnostics/sidecar-quarantine", "/diagnostics/webhooks",
 "/history/scopes", "/history/stats", "/history/policy", "/agents/discovered", "/machines/discovered", "/contacts",
 "/contact-requests", "/contact-requests/outbound", "/direct/connections", "/direct/requests", "/exec/sessions",
 "/calls", "/mls/groups", "/groups", "/groups/discover", "/groups/discover/nearby", "/groups/discover/subscriptions",
 "/task-lists", "/stores", "/files/transfers", "/files/requests", "/constitution", "/constitution/json", "/upgrade",
 "/gui", "/gui/", "/forwards", "/streams", "/acl/connect", "/acl/exec", "/grants", "/grants/received", "/names",
 "/identity/revocations", "/reports", "/.well-known/agent-card.json", "/ws/sessions",
 "/v1/models"]

def system_reads(k):
    check("GET /health", k, "GET", "/health", token=None, test="public health")
    st, js = check("GET /health (full detail)", k, "GET", "/health", token=None, test="loopback full detail",
                   pred=lambda j: "directory_card_refusals" in j and j["directory_card_refusals"] is not None)
    st, js = check("GET /health?detail=redacted", k, "GET", "/health?detail=redacted", token=None, test="redacted detail",
                   pred=lambda j: j.get("directory_card_refusals") is None)
    for p in GETS:
        if p == "/agent/moves":
            check("GET /agent/moves", k, "GET", p, expect=(200, 501), test="positive (501 = documented default, [key_move] ceremony_enabled = false)")
        elif p == "/v1/models":
            check("GET /v1/models", k, "GET", p, expect=(200, 503), test="positive (503 = local inference disabled, documented)")
        else:
            check(f"GET {p}", k, "GET", p, token=None if p.startswith("/constitution") else "durable")
    check("GET /history/search", k, "GET", "/history/search?q=soak")
    check("GET /history", k, "GET", "/history?scope=dm&limit=10", expect=(200, 400))

def auth_negatives(k):
    other = [x for x in NODES if x != k][0]
    check("NEG missing token GET /status", k, "GET", "/status", token=None, expect=(401,), test="missing token -> 401")
    check("NEG missing token POST /direct/send", k, "POST", "/direct/send", {"agent_id": NODES[other].agent, "payload": b64("x")}, token=None, expect=(401,), test="missing token -> 401")
    check("NEG bad token GET /status", k, "GET", "/status", token="not-a-real-token", expect=(401,), test="invalid token -> 401")
    st, js, _ = req(k, "POST", "/auth/session")
    sess = find_key(js, "token", "session_token")
    record("POST /auth/session", st in (200, 201) and bool(sess), k, st, short({kk: vv for kk, vv in js.items() if "token" not in kk} if isinstance(js, dict) else js), "positive")
    if sess:
        check("GET /status (session token)", k, "GET", "/status", token=sess, test="session token accepted")
        check("NEG session token POST /identity/revoke", k, "POST", "/identity/revoke", {"agent_id": NODES[k].agent}, token=sess, expect=(403,), test="session token -> 403 durable-owner gate")
        check("NEG session token POST /shutdown", k, "POST", "/shutdown", token=sess, expect=(403,), test="session token -> 403")
        check("NEG session token POST /exec/run", k, "POST", "/exec/run", {"agent_id": NODES[other].agent, "argv": ["true"]}, token=sess, expect=(403,), test="session token -> 403")
        st2, js2, _ = req(k, "POST", "/auth/session/refresh", {"idle_ms": 0}, token=sess)
        sess2 = find_key(js2, "token", "session_token")
        record("POST /auth/session/refresh", st2 in (200, 201), k, st2, short(js2).replace(sess2 or "@@", "<redacted>"), "positive")
        use = sess2 or sess
        st3, js3, _ = req(k, "POST", "/auth/session/revoke", token=use)
        record("POST /auth/session/revoke", st3 in (200, 204), k, st3, short(js3), "positive")
        st4, js4, _ = req(k, "GET", "/status", token=use)
        record("NEG revoked session token GET /status", st4 == 401, k, st4, short(js4), "revoked session -> 401")
    # pairing
    st, js, _ = req(k, "POST", "/auth/pair")
    record("POST /auth/pair", st in (200, 201), k, st, short(js)[:300], "positive")
    pid = find_key(js, "pairing_id", "id")
    code = find_key(js, "code")
    if pid:
        holder = {}
        def _claim():
            holder["r"] = req(k, "POST", "/auth/pair/claim", {"pairing_id": pid}, timeout=40)
        th = threading.Thread(target=_claim); th.start(); time.sleep(1.5)
        if code:
            check("POST /auth/pair/approve", k, "POST", "/auth/pair/approve", {"code": code}, expect=(200,), test="positive (approved while the claim is held)")
        th.join(45)
        st, js, _ = holder.get("r", (0, {"_exc": "claim thread no result"}, None))
        if isinstance(js, dict) and "session_token" in js:
            js = dict(js); js["session_token"] = "<redacted>"
        record("POST /auth/pair/claim", st in (200, 201, 202, 400, 403, 404, 409), k, st, short(js)[:300], "exercised")
    if code and not pid:
        check("POST /auth/pair/approve", k, "POST", "/auth/pair/approve", {"code": code}, expect=(200,), test="positive (no pairing id to claim with)")
    elif not code:
        st, js, _ = req(k, "POST", "/auth/pair/approve", {"code": "000000"})
        record("POST /auth/pair/approve", st in (400, 403, 404), k, st, short(js)[:300], "negative bad code")
    if not pid:
        st, js, _ = req(k, "POST", "/auth/pair/claim", {"pairing_id": "nope"})
        record("POST /auth/pair/claim", st in (400, 403, 404), k, st, short(js)[:300], "negative bad id")

def identity_and_contacts(k):
    others = [x for x in NODES if x != k]
    o = others[CYCLE % len(others)]
    A = NODES[k].agent; B = NODES[o].agent
    check("POST /announce", k, "POST", "/announce", {})
    check("PUT /profile", k, "PUT", "/profile", {"display_name": f"soak-{k}-{CYCLE}"})
    st, js = check("POST /agent/sign", k, "POST", "/agent/sign", {"context": "x0x.soak", "payload_b64": b64("soak")}, expect=(200, 201, 400))
    sig = find_key(js, "signature_b64", "signature")
    pk = find_key(js, "public_key_b64", "public_key")
    if sig and pk:
        check("POST /agent/verify", k, "POST", "/agent/verify", {"payload_b64": b64("soak"), "signature_b64": sig, "public_key_b64": pk, "context": "x0x.soak"})
    else:
        check("POST /agent/verify", k, "POST", "/agent/verify", {"payload_b64": b64("soak"), "signature_b64": b64("bad"), "public_key_b64": b64("bad"), "context": "x0x.soak"}, expect=(200, 400), test="exercised (sign unavailable)")
    st, js, _ = req(o, "GET", "/agent/card")
    card = find_key(js, "card") or (js if isinstance(js, dict) and "_text" in js and js["_text"] else None)
    if isinstance(card, dict):
        card = json.dumps(card)
    check("POST /agent/card/import", k, "POST", "/agent/card/import", {"card": card or ""}, expect=(200, 201, 400, 409))
    check("POST /agent/user-id", k, "POST", "/agent/user-id", {"human_name": f"soak-{k}"}, expect=(200, 201, 409))
    check("GET /agent/moves", k, "GET", "/agent/moves", expect=(200, 501), test="positive (501 = documented default, [key_move] ceremony_enabled = false)")
    # contacts
    check("POST /contacts", k, "POST", "/contacts", {"agent_id": B, "trust_level": "trusted", "label": NODES[o].name}, expect=(200, 201, 409))
    check("PATCH /contacts/:agent_id", k, "PATCH", f"/contacts/{B}", {"label": f"peer-{o}-{CYCLE}"})
    check("POST /contacts/trust", k, "POST", "/contacts/trust", {"agent_id": B, "level": "trusted"})
    check("POST /contacts/:agent_id/dm-allow", k, "POST", f"/contacts/{B}/dm-allow", expect=(200, 201, 409))
    check("DELETE /contacts/:agent_id/dm-allow", k, "DELETE", f"/contacts/{B}/dm-allow", expect=(200, 204, 404))
    req(k, "POST", f"/contacts/{B}/dm-allow")
    check("GET /contacts/:agent_id/revocations", k, "GET", f"/contacts/{B}/revocations")
    check("GET /contacts/:agent_id/machines", k, "GET", f"/contacts/{B}/machines")
    M = NODES[o].machine
    if M:
        check("POST /contacts/:agent_id/machines", k, "POST", f"/contacts/{B}/machines", {"machine_id": M, "label": "soak"}, expect=(200, 201, 409))
        check("POST /contacts/:agent_id/machines/:machine_id/pin", k, "POST", f"/contacts/{B}/machines/{M}/pin", expect=(200, 201, 409))
        check("DELETE /contacts/:agent_id/machines/:machine_id/pin", k, "DELETE", f"/contacts/{B}/machines/{M}/pin", expect=(200, 204, 404))
        check("DELETE /contacts/:agent_id/machines/:machine_id", k, "DELETE", f"/contacts/{B}/machines/{M}", expect=(200, 204, 404))
        check("POST /trust/evaluate", k, "POST", "/trust/evaluate", {"agent_id": B, "machine_id": M})
        check("GET /machines/discovered/:machine_id", k, "GET", f"/machines/discovered/{M}", expect=(200, 404))
        check("POST /machines/connect", k, "POST", "/machines/connect", {"machine_id": M}, expect=(200, 202, 404, 409, 503), timeout=40)
    check("POST /contacts/prune", k, "POST", "/contacts/prune", {"dry_run": True})
    # discovery
    check("GET /agents/discovered/:agent_id", k, "GET", f"/agents/discovered/{B}", expect=(200, 404))
    check("GET /agents/:agent_id/machine", k, "GET", f"/agents/{B}/machine", expect=(200, 404))
    check("POST /agents/find/:agent_id", k, "POST", f"/agents/find/{B}", expect=(200, 202, 404), timeout=40)
    check("GET /agents/reachability/:agent_id", k, "GET", f"/agents/reachability/{B}", expect=(200, 404))
    check("POST /agents/connect", k, "POST", "/agents/connect", {"agent_id": B}, expect=(200, 202), timeout=40)
    check("GET /presence/find/:id", k, "GET", f"/presence/find/{B}", expect=(200, 404), timeout=40)
    check("GET /presence/status/:id", k, "GET", f"/presence/status/{B}", expect=(200, 404))
    U = NODES[o].user or NODES[k].user
    if U:
        check("GET /users/:user_id/agents", k, "GET", f"/users/{U}/agents", expect=(200, 404))
        check("GET /users/:user_id/machines", k, "GET", f"/users/{U}/machines", expect=(200, 404))
    else:
        for p in ("/users/:user_id/agents", "/users/:user_id/machines"):
            st, js, _ = req(k, "GET", p.replace(":user_id", "0" * 64))
            record("GET " + p, st in (200, 404), k, st, short(js), "exercised (no user id)")
    # peers
    st, pj, _ = req(k, "GET", "/peers")
    pid = find_key(pj, "peer_id", "id")
    if pid:
        check("GET /peers/:peer_id/health", k, "GET", f"/peers/{pid}/health", expect=(200, 404))
        check("POST /peers/:peer_id/probe", k, "POST", f"/peers/{pid}/probe", expect=(200, 404, 504), timeout=40)
    else:
        record("GET /peers/:peer_id/health", False, k, st, "no peer id in /peers: " + short(pj), "setup")
        record("POST /peers/:peer_id/probe", False, k, st, "no peer id in /peers", "setup")

def await_dm(sender, receiver, msg, nonce):
    """Search by the nonce, so older rows cannot fill the result page."""
    (st, js), ok, dt = poll_until(lambda: req(receiver, "GET", "/history/search?q=" + nonce)[:2],
                                  lambda r: r[0] == 200 and history_has_dm(r[1], NODES[sender].agent, msg), DM_DELIVERY_TIMEOUT_S)
    record("E2E DM delivered to peer history", ok, receiver, st, "latency_s=%.1f sent=%r %s" % (dt, msg, short(js)[:300]), f"cross-instance DM check ({sender} -> {receiver})")

def dm_flow(k):
    others = [x for x in NODES if x != k]
    sent = []
    for o in others:
        B = NODES[o].agent
        lid = f"soak-{HOST}-{CYCLE}-{k}-{o}-{int(time.time())}"
        nonce = uuid.uuid4().hex
        msg = f"soak cycle {CYCLE} {NODES[k].name} -> {NODES[o].name} {nonce}"
        st, js = check(f"POST /direct/send", k, "POST", "/direct/send", {"agent_id": B, "payload": b64(msg), "logical_id": lid}, expect=(200, 202), timeout=60)
        if st in (200, 202):
            sent.append((o, msg, nonce))
        else:
            skip("E2E DM delivered to peer history", o, "the send was refused; see POST /direct/send")
        check("GET /direct/receipts/:logical_id", k, "GET", f"/direct/receipts/{lid}?agent_id={B}", expect=(200, 404))
    o = others[0]; B = NODES[o].agent
    lid2 = f"soak-cancel-{HOST}-{CYCLE}-{k}"
    req(k, "POST", "/direct/send", {"agent_id": B, "payload": b64("cancel me"), "logical_id": lid2, "deliver_until_ms": int((time.time() + 600) * 1000)}, timeout=60)
    check("DELETE /direct/receipts/:logical_id", k, "DELETE", f"/direct/receipts/{lid2}?agent_id={B}", expect=(200, 202, 404, 409))
    check("POST /direct/typing", k, "POST", "/direct/typing", {"agent_id": B, "active": True}, expect=(200, 202, 400, 403, 409))
    for receiver, msg, nonce in sent:
        await_dm(k, receiver, msg, nonce)
    # direct requests
    check("GET /direct/requests", k, "GET", "/direct/requests")
    st, js, _ = req(k, "GET", "/direct/requests")
    rid = find_key(js, "request_id", "id")
    if rid:
        check("POST /direct/requests/:id/accept", k, "POST", f"/direct/requests/{rid}/accept", {}, expect=(200, 404, 409))
    else:
        st, js, _ = req(k, "POST", "/direct/requests/deadbeef/accept", {})
        record("POST /direct/requests/:id/accept", st in (400, 404), k, st, short(js), "negative unknown id (no pending request)")
        st, js, _ = req(k, "DELETE", "/direct/requests/deadbeef", {})
        record("DELETE /direct/requests/:id", st in (400, 404), k, st, short(js), "negative unknown id (no pending request)")

def member_leaves(gid, member, owner, what):
    path, agent = f"/groups/{gid}", NODES[member].agent
    def members(node): return req(node, "GET", path + "/members")[:2]
    def seated(r): return r[0] == 200 and is_active_member(r[1], agent)
    if seated(members(owner)):
        # A durable DELETE before the member's own replica holds an active seat forgets the
        # local row (200 forgotten: true) without publishing a leave; wait for that seat first.
        (st, js), own_seated, seat_dt = poll_until(lambda: members(member), seated, REPLICATION_TIMEOUT_S)
        if not own_seated:
            record("DELETE /groups/:id (member leaves)", False, member, st, "own seat not active after %.1fs %s" % (seat_dt, short(js)), what)
            skip("E2E group leave reaches owner", owner, "member seat not active on own daemon; leave not sent")
            return
        st, js, dt = req(member, "DELETE", path)
        forgotten = isinstance(js, dict) and bool(js.get("forgotten"))
        left = st in (200, 204) and not forgotten
        record("DELETE /groups/:id (member leaves)", left, member, st, "seat_wait_s=%.1f latency_s=%.1f %s" % (seat_dt, dt, short(js)), what)
        if not left:
            skip("E2E group leave reaches owner", owner, "member leave failed (%s); see DELETE /groups/:id (member leaves)" % ("forgotten" if forgotten else st))
            return
        (st, js), gone, dt = poll_until(lambda: members(owner), lambda r: r[0] == 200 and not seated(r), REPLICATION_TIMEOUT_S)
        record("E2E group leave reaches owner", gone, owner, st, "latency_s=%.1f %s" % (dt, short(js)), what)

def leave_then_delete(gid, member, owner, what):
    """The owner's delete is refused with LastAdminBlocked while another member is seated."""
    member_leaves(gid, member, owner, what)
    check("DELETE /groups/:id (owner deletes)", owner, "DELETE", f"/groups/{gid}", expect=(200, 204), test=what)

def delete_after_withdraw(gid, owner, what):
    """A successful withdraw already deleted the group, and x0xd then answers 409 "group is withdrawn"."""
    st, js, _ = req(owner, "DELETE", f"/groups/{gid}")
    ok = st in (200, 204) or st == 409 and "withdrawn" in short(js)
    record("DELETE /groups/:id (owner deletes)", ok, owner, st, short(js), what)

def await_member(route_key, gid, member, owner, what):
    agent = NODES[member].agent
    (st, js), seated, dt = poll_until(lambda: req(owner, "GET", f"/groups/{gid}/members")[:2], lambda r: r[0] == 200 and is_active_member(r[1], agent), REPLICATION_TIMEOUT_S)
    record(route_key, seated, owner, st, "latency_s=%.1f %s" % (dt, short(js)), what)

def groups_flow():
    keys = list(NODES)
    a = PRIMARY
    b = [x for x in keys if x != a][0]
    c = [x for x in keys if x not in (a, b)][0] if len(keys) > 2 else b
    A, B, C = NODES[a].agent, NODES[b].agent, NODES[c].agent
    st, js = check("POST /groups", a, "POST", "/groups", {"name": f"soak-{HOST}-{CYCLE}", "description": "soak", "preset": "public_open"}, expect=(200, 201))
    gid = find_key(js, "group_id", "id")
    if not gid:
        log("group create failed", short(js)); return
    STATE["groups"][CYCLE] = gid
    g = f"/groups/{gid}"
    check("GET /groups/:id", a, "GET", g)
    check("GET /groups/:id/members", a, "GET", g + "/members")
    check("PATCH /groups/:id", a, "PATCH", g, {"description": f"soak cycle {CYCLE}"})
    check("PUT /groups/:id/display-name", a, "PUT", g + "/display-name", {"name": f"soak display {CYCLE}"})
    check("PATCH /groups/:id/policy", a, "PATCH", g + "/policy", {"discoverability": "public_directory"}, expect=(200, 400, 409))
    st, ij = check("POST /groups/:id/invite", a, "POST", g + "/invite", {}, expect=(200, 201))
    invite = find_key(ij, "invite", "invite_link", "link")
    if invite:
        check("POST /groups/join", b, "POST", "/groups/join", {"invite": invite, "display_name": NODES[b].name}, expect=(200, 201, 202), timeout=60)
    else:
        record("POST /groups/join", False, b, st, "no invite: " + short(ij), "setup")
    check("GET /groups/:id/join-status", b, "GET", g + "/join-status", expect=(200, 404))
    time.sleep(2)
    check("POST /groups/:id/members", a, "POST", g + "/members", {"agent_id": C}, expect=(200, 201, 202, 409), timeout=60)
    check("POST /groups/:id/send", a, "POST", g + "/send", {"body": f"soak group post {CYCLE} from {NODES[a].name}"}, expect=(200, 201, 202))
    check("POST /groups/:id/send", b, "POST", g + "/send", {"body": f"soak group post {CYCLE} from {NODES[b].name}"}, expect=(200, 201, 202))
    time.sleep(2)
    check("GET /groups/:id/messages", b, "GET", g + "/messages?limit=20")
    check("GET /groups/:id/messages", a, "GET", g + "/messages?limit=20")
    check("PATCH /groups/:id/members/:agent_id/role", a, "PATCH", f"{g}/members/{B}/role", {"role": "admin"}, expect=(200, 400, 409))
    check("POST /groups/:id/members/:agent_id/reseat", a, "POST", f"{g}/members/{B}/reseat", {"reason": "soak", "basis": "owner"}, expect=(200, 400, 403, 409))
    check("POST /groups/:id/members/:agent_id/certificate/rebind", a, "POST", f"{g}/members/{B}/certificate/rebind", {}, expect=(200, 400, 403, 409))
    st, dj = check("POST /groups/:id/delegate", a, "POST", g + "/delegate", {"to_agent": B, "scope": "send_as", "expiry_ms": int((time.time() + 3600) * 1000)}, expect=(200, 201, 400, 409))
    check("GET /groups/:id/delegations", a, "GET", g + "/delegations")
    check("POST /groups/:id/ban/:agent_id", a, "POST", f"{g}/ban/{C}", expect=(200, 400, 409))
    check("DELETE /groups/:id/ban/:agent_id", a, "DELETE", f"{g}/ban/{C}", expect=(200, 400, 404, 409))
    check("GET /groups/:id/requests", a, "GET", g + "/requests")
    check("POST /groups/:id/requests", c, "POST", g + "/requests", {"message": "soak"}, expect=(200, 201, 202, 400, 403, 409))
    st, rj = req(a, "GET", g + "/requests")[0:2]
    rid = find_key(rj, "request_id", "id")
    if rid:
        check("POST /groups/:id/requests/:request_id/approve", a, "POST", f"{g}/requests/{rid}/approve", expect=(200, 400, 404, 409))
    else:
        st, xj, _ = req(a, "POST", f"{g}/requests/none/approve")
        record("POST /groups/:id/requests/:request_id/approve", st in (400, 404), a, st, short(xj), "negative unknown request")
        st, xj, _ = req(a, "POST", f"{g}/requests/none/reject")
        record("POST /groups/:id/requests/:request_id/reject", st in (400, 404), a, st, short(xj), "negative unknown request")
        st, xj, _ = req(c, "DELETE", f"{g}/requests/none")
        record("DELETE /groups/:id/requests/:request_id", st in (400, 404), c, st, short(xj), "negative unknown request")
    check("GET /groups/:id/state", a, "GET", g + "/state")
    check("GET /groups/:id/state/commits", a, "GET", g + "/state/commits")
    check("GET /groups/:id/recovery", a, "GET", g + "/recovery", expect=(200, 404))
    check("POST /groups/:id/quarantine/clear", a, "POST", g + "/quarantine/clear", {}, expect=(200, 400, 404, 409))
    check("POST /owner/groups/:id/recovery-mandate", a, "POST", f"/owner/groups/{gid}/recovery-mandate", {"promoted_agent_id": B}, expect=(200, 201, 400, 403, 409))
    # secure: use an mls_encrypted group (preset private_secure) with b invited
    sgid = None
    secure_joined = False
    st, sj2, _ = req(a, "POST", "/groups", {"name": f"soak-secure-{HOST}-{CYCLE}", "preset": "private_secure"})
    sgid = find_key(sj2, "group_id", "id")
    gsec = g
    if sgid:
        st, ij2, _ = req(a, "POST", f"/groups/{sgid}/invite", {})
        inv2 = find_key(ij2, "invite", "invite_link", "link")
        if inv2:
            st, _js = check("POST /groups/join", b, "POST", "/groups/join", {"invite": inv2, "display_name": NODES[b].name}, expect=(200, 201, 202), test="soak-secure", timeout=60)
            secure_joined = st in (200, 201, 202)
        time.sleep(4)
        gsec = f"/groups/{sgid}"
    sg = gsec
    st, ej = check("POST /groups/:id/secure/encrypt", a, "POST", sg + "/secure/encrypt", {"payload_b64": b64("secret soak")}, expect=(200, 400, 409), test="positive on private_secure group" if sgid else "positive")
    ct = find_key(ej, "ciphertext_b64")
    if ct:
        body = {"ciphertext_b64": ct}
        for kk in ("nonce_b64", "secret_epoch"):
            v = find_key(ej, kk)
            if v is not None: body[kk] = v
        check("POST /groups/:id/secure/decrypt", a, "POST", sg + "/secure/decrypt", body, expect=(200, 400, 409))
    else:
        st, xj, _ = req(a, "POST", sg + "/secure/decrypt", {"ciphertext_b64": b64("x")})
        record("POST /groups/:id/secure/decrypt", st in (200, 400, 409), a, st, short(xj) + " | encrypt said: " + short(ej)[:200], "exercised on private_secure group")
    check("POST /groups/:id/secure/send", a, "POST", sg + "/secure/send", {"body": f"secure soak {CYCLE}"}, expect=(200, 201, 202, 400, 409))
    check("POST /groups/:id/secure/reseal", a, "POST", sg + "/secure/reseal", {"recipient": B}, expect=(200, 400, 404, 409, 424))
    st, xj, _ = req(b, "POST", "/groups/secure/open-envelope", {"group_id": sgid or gid, "recipient": B, "secret_epoch": 0, "kem_ciphertext_b64": b64("x"), "aead_nonce_b64": b64("x"), "aead_ciphertext_b64": b64("x")})
    record("POST /groups/secure/open-envelope", st in (200, 400, 404, 409, 422, 424), b, st, short(xj), "exercised")
    if sgid:
        if secure_joined:
            await_member("E2E invite join reaches owner", sgid, b, a, "soak-secure")
        leave_then_delete(sgid, b, a, "soak-secure")
    # discovery
    check("GET /groups/discover", a, "GET", "/groups/discover")
    check("GET /groups/discover (limit=1)", a, "GET", "/groups/discover?limit=1", test="paging")
    st, dj = req(a, "GET", "/groups/discover?limit=1")[0:2]
    na = find_key(dj, "next_after")
    if na:
        check("GET /groups/discover (after cursor)", a, "GET", f"/groups/discover?limit=1&after={urllib.parse.quote(str(na))}", test="paging cursor")
    st, sj, _ = req(a, "GET", "/groups/discover?after=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
    record("GET /groups/discover (stale cursor)", st == 409 and "stale_cursor" in json.dumps(sj) or st == 200, a, st, short(sj), "409 stale_cursor expected when cursor unknown")
    check("GET /groups/discover (bad limit)", a, "GET", "/groups/discover?limit=0", expect=(400,), test="negative invalid_limit")
    check("GET /groups/cards/:id", a, "GET", f"/groups/cards/{gid}", expect=(200, 404))
    st, cj, _ = req(a, "GET", f"/groups/cards/{gid}")
    card = cj.get("card", cj) if isinstance(cj, dict) else cj
    st, xj, _ = req(b, "POST", "/groups/cards/import", card if isinstance(card, dict) else {})
    record("POST /groups/cards/import", st in (200, 201, 400, 409), b, st, short(xj), "exercised")
    st, sj = check("POST /groups/discover/subscribe", a, "POST", "/groups/discover/subscribe", {"kind": "tag", "key": "soak"}, expect=(200, 201, 400, 409))
    check("GET /groups/discover/subscriptions", a, "GET", "/groups/discover/subscriptions")
    shard = find_key(sj, "shard")
    kind = find_key(sj, "kind") or "tag"
    check("DELETE /groups/discover/subscribe/:kind/:shard", a, "DELETE", f"/groups/discover/subscribe/{kind}/{shard if shard is not None else 'soak'}", expect=(200, 204, 400, 404))
    check("GET /groups/discover/nearby", a, "GET", "/groups/discover/nearby")
    # open join group
    st, oj = req(a, "POST", "/groups", {"name": f"soak-open-{HOST}-{CYCLE}", "preset": "public_open"})[0:2]
    ogid = find_key(oj, "group_id", "id")
    if ogid:
        st, cj, _ = req(a, "GET", f"/groups/cards/{ogid}")
        card = cj.get("card", cj) if isinstance(cj, dict) else cj
        req(b, "POST", "/groups/cards/import", card if isinstance(card, dict) else {})
        st, _js = check("POST /groups/:id/open-join", b, "POST", f"/groups/{ogid}/open-join", {"display_name": "soak"}, expect=(200, 202, 400, 403, 409), timeout=60)
        open_joined = st in (200, 202)
    else:
        st, xj, _ = req(b, "POST", f"/groups/{gid}/open-join", {})
        record("POST /groups/:id/open-join", st in (200, 202, 400, 403, 409), b, st, short(xj), "exercised")
    # group stores
    st, gsj = check("POST /groups/:id/stores", a, "POST", g + "/stores", {"name": "soak"}, expect=(200, 201, 409))
    sid = find_key(gsj, "id", "topic", "store_id")
    if sid:
        q = urllib.parse.quote(str(sid), safe="")
        check("GET /groups/:id/stores/:app/legacy-imports", a, "GET", f"{g}/stores/wiki/legacy-imports", expect=(200, 404))
        st, xj, _ = req(a, "GET", f"{g}/stores/wiki/legacy-imports/none")
        record("GET /groups/:id/stores/:app/legacy-imports/:source_id", st in (200, 400, 404, 409), a, st, short(xj), "exercised (unknown source id; 409 = no legacy manifest binding)")
        st, xj, _ = req(a, "POST", f"{g}/stores/wiki/legacy-imports/none", {"source_digest": "0" * 64, "idempotency_key": f"soak-{CYCLE}"})
        record("POST /groups/:id/stores/:app/legacy-imports/:source_id", st in (200, 201, 400, 404, 409), a, st, short(xj), "exercised")
        if CAPS.get("delete_store"):
            req(a, "DELETE", f"/stores/{q}")
    # leave / remove
    check("DELETE /groups/:id/members/:agent_id", a, "DELETE", f"{g}/members/{C}", expect=(200, 204, 400, 404, 409))
    member_leaves(gid, b, a, "soak-main")
    check("POST /groups/:id/state/seal", a, "POST", g + "/state/seal", expect=(200, 400, 409))
    check("POST /groups/:id/state/withdraw", a, "POST", g + "/state/withdraw", expect=(200, 400, 409))
    delete_after_withdraw(gid, a, "soak-main")
    if ogid:
        if open_joined:
            await_member("E2E open-join reaches owner", ogid, b, a, "soak-open")
        leave_then_delete(ogid, b, a, "soak-open")

def await_replicated_key(node, q, key, val, kind):
    (st, js), ok, dt = poll_until(lambda: req(node, "GET", f"/stores/{q}/{key}")[:2],
                                  lambda r: r[0] == 200 and find_key(r[1], "value") == val, REPLICATION_TIMEOUT_S)
    slow = ok and dt > REPLICATION_SLOW_S
    record("E2E store value replicated to peer", ok, node, st, "latency_s=%.2f %s%s" % (dt, "SLOW " if slow else "", short(js)),
           f"cross-instance store check ({kind} store)", outcome=SOFT if slow else None)
    LATENCY.write(json.dumps({"t": ts(), "cycle": CYCLE, "node": node, "store": kind, "ok": ok, "latency_s": round(dt, 3)}) + "\n")

def throwaway_store_flow(a, b):
    if not CAPS.get("delete_store"):
        skip("DELETE /stores/:id", a, "route absent on this build")
        skip("POST /stores/:id/join (wait_ms)", b, "needs DELETE /stores/:id: only a new store can be joined, and one per cycle would be retained")
        return
    topic = f"soak-throwaway-{HOST}-{CYCLE}-{int(time.time())}"
    st, sj, _ = req(a, "POST", "/stores", {"name": "soak-throwaway", "topic": topic})
    q = urllib.parse.quote(str(find_key(sj, "store_id", "id", "topic") or topic), safe="")
    val = b64(f"throwaway {CYCLE}")
    req(a, "PUT", f"/stores/{q}/k", {"value": val})
    st, jj, dt = req(b, "POST", f"/stores/{q}/join", {"expected_owner": NODES[a].agent, "wait_ms": JOIN_WAIT_MS}, timeout=DAEMON_WAIT_TIMEOUT_S)
    joined = st in (200, 201, 202)
    synced = jj.get("synced") if isinstance(jj, dict) else None
    if joined and synced is None:
        skip("POST /stores/:id/join (wait_ms)", b, "wait_ms not supported: the join response has no synced field")
    else:
        record("POST /stores/:id/join (wait_ms)", joined and synced is True, b, st, "join_s=%.2f %s" % (dt, short(jj)), "join waits for the initial sync")
    if joined:
        await_replicated_key(b, q, "k", val, "throwaway")
    else:
        # A join that timed out here may still have landed on b.
        req(b, "DELETE", f"/stores/{q}")
    for node in (b, a) if joined else (a,):
        check("DELETE /stores/:id", node, "DELETE", f"/stores/{q}", expect=(200, 204))
        check("NEG deleted store GET /stores/:id/keys", node, "GET", f"/stores/{q}/keys", expect=(404,), test="deleted store -> 404")

def stores_files_flow():
    keys = list(NODES)
    a = PRIMARY
    b = [x for x in keys if x != a][-1]
    q = STATE["store"] if OBJECT_MODE == "reuse" else None
    if not q:
        topic = f"soak-{HOST}-{CYCLE}-{int(time.time())}"
        st, sj = check("POST /stores", a, "POST", "/stores", {"name": f"soak{CYCLE}", "topic": topic}, expect=(200, 201))
        q = urllib.parse.quote(str(find_key(sj, "store_id", "id", "topic") or topic), safe="")
        if st in (200, 201):
            STATE["store"] = q
    val = b64(f"soak value {CYCLE}")
    check("PUT /stores/:id/:key", a, "PUT", f"/stores/{q}/k{CYCLE}", {"value": val})
    check("GET /stores/:id/keys", a, "GET", f"/stores/{q}/keys")
    check("GET /stores/:id/:key", a, "GET", f"/stores/{q}/k{CYCLE}")
    check("POST /stores/:id/join", b, "POST", f"/stores/{q}/join", {"expected_owner": NODES[a].agent}, expect=(200, 201, 202, 409), timeout=40)
    await_replicated_key(b, q, f"k{CYCLE}", val, OBJECT_MODE)
    check("DELETE /stores/:id/:key", a, "DELETE", f"/stores/{q}/k{CYCLE}", expect=(200, 204, 404))
    throwaway_store_flow(a, b)
    # files
    payload = os.urandom(64 * 1024)
    fp = os.path.join(ROOT, f"send-{CYCLE}.bin")
    with open(fp, "wb") as f: f.write(payload)
    sha = hashlib.sha256(payload).hexdigest()
    st, fj = check("POST /files/send", a, "POST", "/files/send", {"agent_id": NODES[b].agent, "filename": f"soak-{CYCLE}.bin", "size": len(payload), "sha256": sha, "path": fp}, expect=(200, 201, 202), timeout=90)
    tid = find_key(fj, "transfer_id", "id")
    time.sleep(3)
    check("GET /files/transfers", b, "GET", "/files/transfers")
    st, tj, _ = req(b, "GET", "/files/transfers")
    rtid = tid
    if not rtid:
        rtid = find_key(tj, "transfer_id", "id")
    if rtid:
        check("GET /files/transfers/:id", b, "GET", f"/files/transfers/{rtid}", expect=(200, 404))
        check("POST /files/accept/:id", b, "POST", f"/files/accept/{rtid}", expect=(200, 202, 404, 409), timeout=90)
    else:
        record("GET /files/transfers/:id", False, b, st, "no transfer id", "setup")
        record("POST /files/accept/:id", False, b, st, "no transfer id", "setup")
    # reject path
    st, fj2, _ = req(a, "POST", "/files/send", {"agent_id": NODES[b].agent, "filename": f"soak-rej-{CYCLE}.bin", "size": len(payload), "sha256": sha, "path": fp}, timeout=90)
    time.sleep(2)
    st, tj, _ = req(b, "GET", "/files/transfers")
    ids = []
    def collect(x):
        if isinstance(x, dict):
            for kk, vv in x.items():
                if kk in ("transfer_id", "id") and isinstance(vv, str): ids.append(vv)
                else: collect(vv)
        elif isinstance(x, list):
            for v in x: collect(v)
    collect(tj)
    sent2 = find_key(fj2, "transfer_id", "id")
    rej = [sent2] if sent2 and sent2 in ids else [i for i in ids if i != rtid]
    if rej:
        check("POST /files/reject/:id", b, "POST", f"/files/reject/{rej[-1]}", {"reason": "soak"}, expect=(200, 202, 404, 409), timeout=60)
    else:
        st, xj, _ = req(b, "POST", "/files/reject/none", {"reason": "soak"})
        record("POST /files/reject/:id", st in (400, 404), b, st, short(xj), "negative unknown transfer")
    check("GET /files/requests", b, "GET", "/files/requests")
    st, xj, _ = req(b, "POST", "/files/requests/none/accept")
    record("POST /files/requests/:id/accept", st in (400, 404), b, st, short(xj), "negative unknown request (no stranger queue since v0.68)")
    st, xj, _ = req(b, "DELETE", "/files/requests/none")
    record("DELETE /files/requests/:id", st in (400, 404), b, st, short(xj), "negative unknown request")
    try: os.remove(fp)
    except Exception: pass
    if OBJECT_MODE == "fresh" and CAPS.get("delete_store"):
        for node in (b, a):
            req(node, "DELETE", f"/stores/{q}")

def grant_check(route_key, node, path, body):
    st, js, dt = req(node, "POST", path, body, timeout=DAEMON_WAIT_TIMEOUT_S)
    outcome, reason = grant_outcome(st, js)
    record(route_key, None, node, st, "%s; took_s=%.1f %s" % (reason, dt, short(js)), "positive (queued or refused = soft failure)", outcome=outcome)
    return st, find_key(js, "grant_id"), js

def misc_flow():
    keys = list(NODES)
    a = PRIMARY
    b = [x for x in keys if x != a][0]
    A, B = NODES[a].agent, NODES[b].agent
    # pubsub
    topic = f"soak/topic/{HOST}"
    st, sj = check("POST /subscribe", a, "POST", "/subscribe", {"topic": topic}, expect=(200, 201))
    sub = find_key(sj, "subscription_id", "id")
    check("POST /publish", b, "POST", "/publish", {"topic": topic, "payload": b64(f"soak pub {CYCLE}")}, expect=(200, 202))
    sse_probe(a, "/events", seconds=2)
    if sub:
        check("DELETE /subscribe/:id", a, "DELETE", f"/subscribe/{sub}", expect=(200, 204, 404))
    else:
        st, xj, _ = req(a, "DELETE", "/subscribe/none")
        record("DELETE /subscribe/:id", st in (400, 404), a, st, short(xj), "negative unknown subscription")
    for p in ("/direct/events", "/presence/events", "/peers/events"):
        sse_probe(a, p + ("?backfill=5" if p == "/direct/events" else ""), seconds=2)
    # tasks
    tl = STATE["task_list"] if OBJECT_MODE == "reuse" else None
    if not tl:
        st, tj = check("POST /task-lists", a, "POST", "/task-lists", {"name": f"soak{CYCLE}", "topic": f"soak/tasks/{HOST}/{CYCLE}-{int(time.time())}"}, expect=(200, 201))
        tl = STATE["task_list"] = find_key(tj, "task_list_id", "id")
    tlq = urllib.parse.quote(str(tl), safe="") if tl else None
    if tl:
        check("GET /task-lists/:id/tasks", a, "GET", f"/task-lists/{tlq}/tasks")
        st, aj = check("POST /task-lists/:id/tasks", a, "POST", f"/task-lists/{tlq}/tasks", {"title": f"soak task {CYCLE}"}, expect=(200, 201))
        tid = find_key(aj, "task_id", "id")
        if tid:
            check("PATCH /task-lists/:id/tasks/:tid", a, "PATCH", f"/task-lists/{tlq}/tasks/{tid}", {"action": "claim"}, expect=(200, 400, 409))
        else:
            record("PATCH /task-lists/:id/tasks/:tid", False, a, st, "no task id: " + short(aj), "setup")
        if OBJECT_MODE == "fresh" and CAPS.get("delete_task_list"):
            req(a, "DELETE", f"/task-lists/{tlq}")
    else:
        record("GET /task-lists/:id/tasks", False, a, st, "no list id", "setup")
        record("POST /task-lists/:id/tasks", False, a, st, "no list id", "setup")
        record("PATCH /task-lists/:id/tasks/:tid", False, a, st, "no list id", "setup")
    if CAPS.get("delete_task_list"):
        st, tj, _ = req(a, "POST", "/task-lists", {"name": "soak-throwaway", "topic": f"soak/tasks-throwaway/{HOST}/{CYCLE}-{int(time.time())}"})
        ttl = find_key(tj, "task_list_id", "id")
        if ttl:
            ttq = urllib.parse.quote(str(ttl), safe="")
            check("DELETE /task-lists/:id", a, "DELETE", f"/task-lists/{ttq}", expect=(200, 204))
            check("NEG deleted task list GET /task-lists/:id/tasks", a, "GET", f"/task-lists/{ttq}/tasks", expect=(404,), test="deleted list -> 404")
        else:
            record("DELETE /task-lists/:id", False, a, st, "no list id: " + short(tj), "setup")
    else:
        skip("DELETE /task-lists/:id", a, "route absent on this build")
    # legacy MLS (no DELETE /mls/groups/:id route, so reuse the first created group)
    mid = STATE["mls_group"]
    if not mid:
        st, mj = check("POST /mls/groups", a, "POST", "/mls/groups", {}, expect=(200, 201))
        mid = find_key(mj, "group_id", "id")
        if st in (200, 201) and mid:
            STATE["mls_group"] = mid
    if mid:
        check("GET /mls/groups/:id", a, "GET", f"/mls/groups/{mid}")
        check("POST /mls/groups/:id/members", a, "POST", f"/mls/groups/{mid}/members", {"agent_id": B}, expect=(200, 201, 400, 409, 410))
        check("DELETE /mls/groups/:id/members/:agent_id", a, "DELETE", f"/mls/groups/{mid}/members/{B}", expect=(200, 204, 400, 404, 409, 410))
    else:
        for r_ in ("GET /mls/groups/:id", "POST /mls/groups/:id/members", "DELETE /mls/groups/:id/members/:agent_id"):
            record(r_, False, a, st, "no mls group: " + short(mj), "setup")
    for p, bd in (("encrypt", {"payload": b64("x")}), ("decrypt", {"ciphertext": b64("x"), "epoch": 0}), ("welcome", {"agent_id": B})):
        st, xj, _ = req(a, "POST", f"/mls/groups/{mid or 'none'}/{p}", bd)
        record(f"POST /mls/groups/:id/{p}", st == 410, a, st, short(xj), "retired route: expect 410 Gone")
    # history
    check("POST /history/retain", a, "POST", "/history/retain", {}, expect=(200, 202))
    st, hj, _ = req(a, "GET", "/history/search?q=soak")
    msg = find_key(hj, "msg_id", "message_id", "id")
    if msg:
        check("GET /history/message/:msg_id", a, "GET", f"/history/message/{msg}", expect=(200, 404))
    else:
        st, xj, _ = req(a, "GET", "/history/message/none")
        record("GET /history/message/:msg_id", st in (400, 404), a, st, short(xj), "negative unknown msg")
    st, xj, _ = req(a, "DELETE", "/history?scope=soak-nonexistent-scope")
    record("DELETE /history", st in (200, 400, 404), a, st, short(xj), "exercised on nonexistent scope (keeps soak history)")
    # exec
    st, ej = check("POST /exec/run", a, "POST", "/exec/run", {"agent_id": B, "argv": ["echo", "soak"], "timeout_ms": 10000, "async": True}, expect=(200, 201, 202, 403), timeout=40)
    rid = find_key(ej, "request_id", "id")
    if rid:
        check("GET /exec/run/:request_id", a, "GET", f"/exec/run/{rid}", expect=(200, 202, 404))
        check("POST /exec/cancel", a, "POST", "/exec/cancel", {"request_id": rid, "agent_id": B}, expect=(200, 202, 404, 409))
    else:
        st, xj, _ = req(a, "GET", "/exec/run/none")
        record("GET /exec/run/:request_id", st in (400, 403, 404), a, st, short(xj), "negative unknown id")
        st, xj, _ = req(a, "POST", "/exec/cancel", {"request_id": "none"})
        record("POST /exec/cancel", st in (400, 403, 404), a, st, short(xj), "negative unknown id")
    # calls
    st, cj = check("POST /calls", a, "POST", "/calls", {"agent_id": B, "video": False}, expect=(200, 201, 202, 400, 403, 404, 409, 501, 503), timeout=40)
    cid = find_key(cj, "call_id", "id")
    if cid:
        check("GET /calls/:id", b, "GET", f"/calls/{cid}", expect=(200, 404))
        check("POST /calls/:id/accept", b, "POST", f"/calls/{cid}/accept", {}, expect=(200, 400, 404, 409, 501))
        check("GET /calls/:id/media", a, "GET", f"/calls/{cid}/media", expect=(200, 400, 404, 409, 501))
        check("POST /calls/:id/hangup", a, "POST", f"/calls/{cid}/hangup", expect=(200, 400, 404, 409))
    else:
        for r_, m_, p_ in (("GET /calls/:id", "GET", "/calls/none"), ("POST /calls/:id/accept", "POST", "/calls/none/accept"), ("GET /calls/:id/media", "GET", "/calls/none/media"), ("POST /calls/:id/hangup", "POST", "/calls/none/hangup"), ("POST /calls/:id/reject", "POST", "/calls/none/reject")):
            st, xj, _ = req(b, m_, p_, {} if m_ == "POST" else None)
            record(r_, st in (400, 404, 501), b, st, short(xj), "negative unknown call id")
    st, cj2, _ = req(a, "POST", "/calls", {"agent_id": B, "video": False}, timeout=40)
    cid2 = find_key(cj2, "call_id", "id")
    if cid2:
        time.sleep(1)
        check("POST /calls/:id/reject", b, "POST", f"/calls/{cid2}/reject", {}, expect=(200, 202), test="positive (callee rejects a ringing call)")
        req(a, "POST", f"/calls/{cid2}/hangup", {})
    else:
        st, xj, _ = req(b, "POST", "/calls/none/reject", {})
        record("POST /calls/:id/reject", False, b, st, "second call not created: " + short(cj2) + " | unknown-id answer: " + short(xj), "setup")
    # forwards
    port = 18900 + (CYCLE % 50)
    st, fj = check("POST /forwards", a, "POST", "/forwards", {"local_addr": f"127.0.0.1:{port}", "peer_agent": B, "target_host": "127.0.0.1", "target_port": NODES[b].api}, expect=(200, 201, 400, 409))
    la = find_key(fj, "local_addr") or f"127.0.0.1:{port}"
    check("GET /forwards", a, "GET", "/forwards")
    check("DELETE /forwards/:local_addr", a, "DELETE", "/forwards/" + urllib.parse.quote(str(la), safe=""), expect=(200, 204, 404, 409))
    # acl
    for kind in ("connect", "exec"):
        st, aj, _ = req(a, "POST", f"/acl/{kind}", {"agent_id": B} if kind == "connect" else {"agent_id": B, "allow": [["echo"]]})
        record(f"POST /acl/{kind}", st in (200, 201, 400, 422), a, st, short(aj), "exercised")
        st, lj, _ = req(a, "GET", f"/acl/{kind}")
        aid = find_key(aj, "id") or find_key(lj, "id")
        st, xj, _ = req(a, "DELETE", f"/acl/{kind}/{aid or 'none'}")
        record(f"DELETE /acl/{kind}/:id", st in (200, 204, 400, 404), a, st, short(xj), "exercised")
    check("POST /acl/reload", a, "POST", "/acl/reload", expect=(200, 400))
    # grants
    _st, gid, made = grant_check("POST /grants", a, "/grants", {"grantee_agent": B, "agents": [A], "caps": ["dm"], "ttl_secs": 3600})
    if gid:
        st, _new, renewed = grant_check("POST /grants/:id/renew", a, f"/grants/{gid}/renew", {"ttl_secs": 3600})
        grant = renewed.get("grant") if isinstance(renewed, dict) else None
        if not isinstance(grant, dict) or not grant:
            record("POST /grants/:id/renew (supersedes)", False, a, st, "no grant in the renewal: " + short(renewed), "the renewal names the grant it renews", outcome=FAIL if st in (200, 201) else SKIP)
        elif "supersedes" in grant:
            record("POST /grants/:id/renew (supersedes)", grant["supersedes"] == gid, a, st, short(grant), "the renewal names the grant it renews")
        else:
            skip("POST /grants/:id/renew (supersedes)", a, "the renewed grant has no supersedes field")
        check("DELETE /grants/:id", a, "DELETE", f"/grants/{gid}", expect=(200, 204, 404))
    else:
        for r_ in ("POST /grants/:id/renew", "DELETE /grants/:id"):
            skip(r_, a, "no grant id from POST /grants: " + short(made))
    gp = f"/grants/data/{B}/g/s"
    st, xj, _ = req(b, "PUT", gp + "/k", {"value": b64("x")})
    record("PUT /grants/data/:agent/:group/:store/:key", st in (200, 201, 400, 403, 404, 424), b, st, short(xj), "exercised (424 = documented when the agent does not advertise data_write_v1)")
    st, xj, _ = req(b, "GET", f"/grants/data/{A}/g/s")
    record("GET /grants/data/:agent/:group/:store", st in (200, 400, 403, 404), b, st, short(xj), "exercised")
    st, xj, _ = req(b, "GET", f"/grants/data/{A}/g/s/k")
    record("GET /grants/data/:agent/:group/:store/:key", st in (200, 400, 403, 404), b, st, short(xj), "exercised")
    st, xj, _ = req(b, "DELETE", f"/grants/data/{A}/g/s/k")
    record("DELETE /grants/data/:agent/:group/:store/:key", st in (200, 204, 400, 403, 404), b, st, short(xj), "exercised")
    # names
    st, xj, _ = req(a, "POST", "/names/resolve", {"name": "agent:soak.soak"})
    record("POST /names/resolve", st in (200, 404), a, st, short(xj), "exercised")
    U = NODES[a].user or ("0" * 64)
    st, xj, _ = req(a, "POST", "/names/owners", {"label": f"soak{CYCLE}", "user_id": U})
    record("POST /names/owners", st in (200, 201, 400, 409), a, st, short(xj), "exercised")
    st, xj, _ = req(a, "DELETE", f"/names/owners/soak{CYCLE}")
    record("DELETE /names/owners/:label", st in (200, 204, 404), a, st, short(xj), "exercised")
    st, xj, _ = req(a, "POST", "/names/machines", {"name": "machine:soakm.me", "machine_id": NODES[b].machine or "0" * 64})
    record("POST /names/machines", st in (200, 201, 400, 404, 409), a, st, short(xj), "exercised")
    st, xj, _ = req(a, "DELETE", "/names/pins/machine:soakm.soak1")
    record("DELETE /names/pins/:name", st in (200, 204, 404), a, st, short(xj), "exercised")
    st, xj, _ = req(a, "POST", "/names/accept", {"label": "soak"})
    record("POST /names/accept", st in (200, 201, 400, 404, 409), a, st, short(xj), "exercised")
    st, xj, _ = req(a, "DELETE", "/names/suggestions/soak")
    record("DELETE /names/suggestions/:label", st in (200, 204, 404), a, st, short(xj), "exercised")
    # home
    check("POST /home/rename", a, "POST", "/home/rename", {"name": "soak-home"}, expect=(200, 400, 404, 409))
    check("POST /home/seat", a, "POST", "/home/seat", {"agent_id": B}, expect=(200, 201, 400, 404, 409))
    # owner / riders
    st, rj = check("POST /owner/riders", a, "POST", "/owner/riders", {"sub_agent_id": B, "delegation": {}}, expect=(200, 201, 400, 422))
    # contact requests
    st, xj, _ = req(a, "POST", "/contact-requests", {"agent_id": B, "note": "soak"})
    record("POST /contact-requests", st in (200, 201, 202, 400, 409), a, st, short(xj), "exercised")
    st, xj, _ = req(b, "GET", "/contact-requests")
    crid = find_key(xj, "request_id", "id")
    st, yj, _ = req(b, "POST", f"/contact-requests/{A}/accept", {"request_id": crid or "none"})
    record("POST /contact-requests/:agent_id/accept", st in (200, 201, 400, 404, 409), b, st, short(yj), "exercised")
    st, yj, _ = req(b, "DELETE", f"/contact-requests/{A}")
    record("DELETE /contact-requests/:agent_id", st in (200, 204, 404), b, st, short(yj), "exercised")
    # sync devices
    st, xj, _ = req(a, "POST", "/sync/devices/enroll", {"machine_id": NODES[b].machine, "ttl_secs": 600})
    record("POST /sync/devices/enroll", st in (200, 201, 400, 409), a, st, short(xj), "exercised")
    st, xj, _ = req(a, "DELETE", f"/sync/devices/{NODES[b].machine}")
    record("DELETE /sync/devices/:machine_id", st in (200, 204, 400, 404, 409), a, st, short(xj), "exercised")
    # upgrade (read-only / local)
    check("GET /upgrade", a, "GET", "/upgrade")
    st, xj, _ = req(a, "POST", "/upgrade/clear-hold?version=0.0.1")
    record("POST /upgrade/clear-hold", st in (200, 404), a, st, short(xj), "exercised (no hold -> 404)")
    st, xj, _ = req(a, "POST", "/upgrade/announce", {"manifest_b64": b64("{}"), "signature_b64": b64("x")})
    record("POST /upgrade/announce", st in (400,), a, st, short(xj), "negative invalid manifest (never publishes a real release)")
    st, xj, _ = req(a, "POST", "/upgrade/apply")
    record("POST /upgrade/apply", st in (200, 202, 400, 404, 409, 503), a, st, short(xj), "exercised")
    # reports
    st, xj, _ = req(a, "POST", "/report", {})
    record("POST /report", st in (200, 201, 429), a, st, short(xj), "positive (429 = 1/min limit)")
    st, lj, _ = req(a, "GET", "/reports")
    rid = find_key(lj, "id", "report_id") or ("0" * 32)
    st, yj, _ = req(a, "GET", f"/reports/{rid}")
    record("GET /reports/:id", st in (200, 404), a, st, short(yj)[:200], "exercised")
    # gui show
    st, xj, _ = req(a, "POST", "/gui/show", {"view": "home"})
    record("POST /gui/show", st in (200, 202, 400, 404, 409, 503), a, st, short(xj), "exercised")
    # AI
    for p, bd in (("/v1/chat/completions", {"model": "none", "messages": [{"role": "user", "content": "hi"}]}), ("/v1/messages", {"model": "none", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]}), ("/v1/embeddings", {"model": "none", "input": "hi"})):
        st, xj, _ = req(a, "POST", p, bd, timeout=20)
        record("POST " + p, st in (200, 400, 404, 500, 502, 503), a, st, short(xj), "exercised (no local AI backend expected)")
    # owner agents issue / revoke (durable)
    st, xj, _ = req(a, "POST", "/owner/agents/issue", {"agent_public_key": b64(os.urandom(1952)), "label": "soak"})
    record("POST /owner/agents/issue", st in (200, 201, 400, 409, 422), a, st, short(xj), "exercised")
    st, xj, _ = req(a, "DELETE", f"/owner/agents/{'0'*64}", {})
    record("DELETE /owner/agents/:id", st in (200, 400, 404, 409), a, st, short(xj), "negative unknown agent")
    st, xj, _ = req(a, "GET", f"/owner/agents/{A}/placement")
    record("GET /owner/agents/:id/placement", st in (200, 404), a, st, short(xj), "exercised")
    st, xj, _ = req(a, "POST", "/owner/harnesses", {"label": "soak-h", "sub_agent_id": B, "group_id": "none", "bin": "echo"})
    record("POST /owner/harnesses", st in (200, 201, 400, 404, 409, 422), a, st, short(xj), "exercised")
    st, xj, _ = req(a, "DELETE", "/owner/harnesses/soak-h")
    record("DELETE /owner/harnesses/:label", st in (200, 204, 404), a, st, short(xj), "exercised")
    # move ceremony: negative/exercised only (would move identities)
    for p, bd in (("/agent/move", {"agent_id": A, "to_machine": NODES[b].machine, "placement": "move"}), ("/agent/move/export", {}), ("/agent/move/import", {}), ("/agent/move/activate", {"agent_id": A, "move_epoch": 1}), ("/agent/move/abort", {"agent_id": A, "move_epoch": 1}), ("/agent/move/retire", {"agent_id": A, "move_epoch": 1})):
        st, xj, _ = req(a, "POST", p, bd)
        record("POST " + p, st in (200, 201, 400, 403, 404, 409, 422, 501), a, st, short(xj), "documented refusal (501 while [key_move] ceremony_enabled = false)" if st == 501 else ("exercised (ceremony refuses without setup)" if st >= 400 else "positive"))
    st, xj, _ = req(a, "POST", f"/owner/devices/{'0'*64}/lose", {"reason": "soak"})
    record("POST /owner/devices/:machine_id/lose", st in (200, 400, 404, 409), a, st, short(xj), "negative unknown device")
    st, xj, _ = req(a, "POST", "/identity/revoke", {"agent_id": B})
    record("POST /identity/revoke (durable, foreign id)", st == 403, a, st, short(xj), "durable token, foreign agent -> 403 (own-id revoke is irreversible; done once on a throwaway at end)")
    # contacts revoke / remove on a throwaway contact
    THROWAWAY = hashlib.sha256(("soak-throwaway-%d" % CYCLE).encode()).hexdigest()
    req(a, "POST", "/contacts", {"agent_id": THROWAWAY, "trust_level": "known", "label": "soak-throwaway"})
    st, xj, _ = req(a, "DELETE", "/contacts/" + THROWAWAY)
    record("DELETE /contacts/:agent_id", st in (200, 204), a, st, short(xj), "positive (throwaway contact added then removed)")
    st, xj, _ = req(a, "POST", "/contacts/" + "0" * 64 + "/revoke", {"reason": "soak"})
    record("POST /contacts/:agent_id/revoke", st in (200, 400, 403, 404, 409), a, st, short(xj), "exercised")
    # ws
    ws_probe(a, "/ws", seconds=2)
    ws_probe(a, "/ws/direct", seconds=2)
    ws_probe(a, "/ws", token=None, expect_status=401, test="missing token -> 401", route_key="NEG missing token GET /ws")



RIDER = {"token": None, "label": "pi", "tried": False}

def rider_token_file():
    path = os.path.join(NODES[PRIMARY].dir, "data", "harnesses", RIDER["label"], "rider.token")
    return [path] if os.path.exists(path) else []

def ensure_rider():
    if RIDER["token"] or RIDER["tried"]:
        return RIDER["token"]
    RIDER["tried"] = True
    a = PRIMARY
    rc, out = cli(a, ["harness", "enrol", RIDER["label"], "--allow-missing", "--no-auto-wake", "--json"], timeout=90)
    log("harness enrol rc", rc, out[-600:].replace(RIDER["token"] or "@@none@@", "<redacted>"))
    # find token in enrolment files
    for p in rider_token_file():
        try:
            txt = open(p).read()
            try:
                js = json.loads(txt)
                t = find_key(js, "token", "rider_token", "bearer")
            except Exception:
                t = txt.strip()
            if t and isinstance(t, str) and len(t) > 20:
                st, xj, _ = req(a, "GET", "/rider/node", token=t)
                if st == 200:
                    RIDER["token"] = t
                    log("rider token found in", p.replace(os.path.expanduser("~"), "~"))
                    break
        except Exception as e:
            log("rider file err", repr(e))
    if not RIDER["token"]:
        log("rider token not found; files:", [p for p in rider_token_file()])
    return RIDER["token"]

def rider_flow():
    a = PRIMARY
    b = [x for x in NODES if x != a][0]
    B = NODES[b].agent
    rtok = ensure_rider()
    use = rtok or "durable"
    how = "rider token from harness enrol" if rtok else "no rider token (enrol failed)"
    for p in ("/rider/directory", "/rider/inbox", "/rider/groups", "/rider/node"):
        st, xj, _ = req(a, "GET", p, token=use)
        record("GET " + p, st == 200, a, st, short(xj)[:300], how)
    sse_probe(a, "/rider/events", token=use, seconds=2)
    st, xj, _ = req(a, "POST", "/rider/inbox/ack", {}, token=use)
    record("POST /rider/inbox/ack", st in (200, 400), a, st, short(xj), how)
    st, xj, _ = req(a, "POST", "/rider/status", {"state": "idle"}, token=use)
    record("POST /rider/status", st in (200, 400), a, st, short(xj), how)
    st, xj, _ = req(a, "POST", "/rider/refresh", {"delegation": {}}, token=use)
    if isinstance(xj, dict):
        xj = {kk: ("<redacted>" if "token" in kk else vv) for kk, vv in xj.items()}
    record("POST /rider/refresh", st in (200, 400, 401, 422) and bool(rtok), a, st, short(xj), how + "; HTTP with rider token (a real refresh needs a fresh sub-agent-signed delegation, so a 4xx refusal of the empty delegation still proves the route and rider auth)")
    st, xj, _ = req(a, "POST", "/rider/dm/send", {"daemon_agent_id": B, "target_sub_agent_id": B, "body": "soak rider dm"}, token=use, timeout=40)
    record("POST /rider/dm/send", st in (200, 202, 400, 403, 404) and bool(rtok), a, st, short(xj), how + "; HTTP with rider token (target is a daemon id, so 400 target refusal is expected)")
    st, xj, _ = req(a, "POST", "/rider/veto", {"target_sub_agent_id": B, "family_id": 1, "reason": "soak"}, token=use)
    record("POST /rider/veto", st in (200, 400, 403, 404), a, st, short(xj), how)
    st, lj, _ = req(a, "GET", "/owner/riders")
    rid = None
    if isinstance(lj, dict):
        for r_ in lj.get("riders", []) or []:
            if isinstance(r_, dict) and RIDER["label"] in json.dumps(r_):
                rid = r_.get("id", r_.get("token_id"))
    if rid is not None:
        st, xj, _ = req(a, "DELETE", "/owner/riders/%s/vetoes" % rid)
        record("DELETE /owner/riders/:id/vetoes", st in (200, 204, 404), a, st, short(xj), "exercised")
    else:
        st, xj, _ = req(a, "DELETE", "/owner/riders/999999/vetoes")
        record("DELETE /owner/riders/:id/vetoes", st in (200, 204, 404), a, st, short(xj), "exercised (unknown rider id)")
    if CYCLE % 10 == 0 and rid is not None:
        st, xj, _ = req(a, "DELETE", "/owner/riders/%s" % rid)
        record("DELETE /owner/riders/:id", st in (200, 204, 404), a, st, short(xj), "exercised")
        RIDER["token"] = None; RIDER["tried"] = False
        cli(a, ["harness", "remove", RIDER["label"]], timeout=60)
    elif rid is None:
        st, xj, _ = req(a, "DELETE", "/owner/riders/999999")
        record("DELETE /owner/riders/:id", st in (200, 204, 404), a, st, short(xj), "exercised (unknown rider id)")
    else:
        skip("DELETE /owner/riders/:id", a, "sent only every 10th cycle, so that the rider survives")

CLI_CMDS = [["health"], ["status"], ["agent"], ["peers"], ["contacts", "list"], ["group", "list"], ["store", "list"], ["diagnostics", "gossip"], ["history", "stats"], ["--version"],
            ["profile"], ["constitution"], ["upgrade", "--check"], ["owner", "riders"], ["group", "discover"], ["tree"]]

def cli_flow():
    a = PRIMARY
    for c in CLI_CMDS:
        rc, out = cli(a, c)
        record("CLI x0x " + " ".join(c), rc == 0, a, rc, out[-400:], "cli")

def restart_check():
    victim = [x for x in NODES if x != PRIMARY][-1]
    old_pid = NODES[victim].pid()
    mode = "sigterm" if CYCLE % 2 == 0 else "shutdown-api"  # cycle 1 uses POST /shutdown so the route is covered from the first cycle
    t0 = time.time()
    if mode == "shutdown-api":
        st, xj, _ = req(victim, "POST", "/shutdown")
        record("POST /shutdown", st in (200, 202), victim, st, short(xj), "restart-mid-soak via POST /shutdown")
        end = time.time() + 40
        while time.time() < end and NODES[victim].pid():
            time.sleep(0.5)
    else:
        node_sh("stop", victim)
    down = NODES[victim].pid() is None
    healthy = node_sh("start", victim) and wait_health(victim, 60)
    new_pid = NODES[victim].pid()
    # A process that survived the stop still answers /health, and its samples are not "after restart".
    restarted = new_pid is not None and new_pid != old_pid
    if restarted:
        STATE["restarted"].add(victim)
    else:
        log("restart failed", NODES[victim].name, "pid before", old_pid, "after", new_pid)
    time.sleep(5)
    discover_ids()
    ensure_contacts()
    lid = "soak-restart-%s-%d" % (HOST, CYCLE)
    st, xj, _ = req(PRIMARY, "POST", "/direct/send", {"agent_id": NODES[victim].agent, "payload": b64("after restart"), "logical_id": lid}, timeout=60)
    record("E2E first DM after peer restart", st in (200, 202), PRIMARY, st, short(xj), "restart %s via %s; down=%s; restarted=%s; healthy=%s; restart_s=%.1f" % (NODES[victim].name, mode, down, restarted, healthy, time.time() - t0))
    st, xj, _ = req(victim, "POST", "/direct/send", {"agent_id": NODES[PRIMARY].agent, "payload": b64("from restarted"), "logical_id": lid + "-r"}, timeout=60)
    record("E2E first DM from restarted instance", st in (200, 202), victim, st, short(xj), "restart via " + mode)

CSV_COLUMNS = ["time_utc", "epoch", "cycle", "node", "pid", "rss_kb", "cpu_pct", "threads", "fds", "udp_tx_bytes", "udp_rx_bytes", "peers",
               "rss_anon_kb", "vm_swap_kb", "uptime_s", "restarted", "allocator", "subscribed_topics", "wire_topics", "named_groups_bytes", "sample_offset_s"]
SAMPLES = open(os.path.join(OUT, "resources.csv"), "a", buffering=1)
if SAMPLES.tell() == 0:
    SAMPLES.write(",".join(CSV_COLUMNS) + "\n")
SAMPLES_FULL = open(os.path.join(OUT, "samples.jsonl"), "a", buffering=1)
DM_DIAGNOSTICS = open(os.path.join(OUT, "diagnostics-dm.jsonl"), "a", buffering=1)
LATENCY = open(os.path.join(OUT, "store-latency.jsonl"), "a", buffering=1)
PREV = {}
CLK = os.sysconf("SC_CLK_TCK")

def _summ(x, key):
    tot = 0; found = False
    if isinstance(x, dict):
        for kk, vv in x.items():
            if kk == key and isinstance(vv, (int, float)):
                tot += vv; found = True
            else:
                v2, f2 = _summ(vv, key); tot += v2; found = found or f2
    elif isinstance(x, list):
        for v in x:
            v2, f2 = _summ(v, key); tot += v2; found = found or f2
    return tot, found

def read_proc(key, n):
    p = n.pid()
    if not p:
        return {}
    try:
        with open("/proc/%d/stat" % p) as f: stat = f.read().rsplit(") ", 1)[1].split()
        with open("/proc/%d/status" % p) as f: status = f.read()
        with open("/proc/%d/smaps_rollup" % p) as f: rollup = proc_kb(f.read())
        fds = len(os.listdir("/proc/%d/fd" % p))
    except OSError as e:
        log("sample error", n.name, repr(e))
        return {}
    kb = proc_kb(status)
    t, ticks = time.time(), int(stat[11]) + int(stat[12])
    cpu = None
    prev = PREV.get(key)
    if prev and prev[0] == p and t > prev[1]:
        cpu = round((ticks - prev[2]) / CLK / (t - prev[1]) * 100, 1)
    PREV[key] = (p, t, ticks)
    return {"pid": p, "rss_kb": kb.get("VmRSS"), "rss_anon_kb": kb.get("RssAnon"), "vm_swap_kb": kb.get("VmSwap"), "cpu_pct": cpu,
            "threads": int(status.split("Threads:")[1].split()[0]), "fds": fds, "smaps_rollup_kb": rollup}

def sample(cycle_end=None):
    """One sample per node. All memory is read before any HTTP request, so the diagnostics calls do not perturb it."""
    rows = {}
    for k, n in NODES.items():
        rows[k] = {"time_utc": ts(), "epoch": int(time.time()), "cycle": CYCLE, "key": k, "node": n.name, "restarted": int(k in STATE["restarted"]),
                   "sample_offset_s": None if cycle_end is None else round(time.time() - cycle_end, 1)}
        rows[k].update(read_proc(k, n))
        try:
            rows[k]["named_groups_bytes"] = os.path.getsize(os.path.join(n.dir, "data", "named_groups.json"))
        except OSError:
            rows[k]["named_groups_bytes"] = None
    for k, row in rows.items():
        s, js, _ = req(k, "GET", "/status", timeout=10)
        if s == 200:
            row["uptime_s"] = js.get("uptime_secs")
            row["allocator"] = (js.get("allocator") or {}).get("name")
        s, js, _ = req(k, "GET", "/diagnostics/gossip", timeout=10)
        if s == 200:
            row["subscribed_topics"], row["wire_topics"] = topic_counts(js)
        s, js, _ = req(k, "GET", "/diagnostics/transport", timeout=10)
        if s == 200:
            for name in ("udp_tx_bytes", "udp_rx_bytes"):
                total, found = _summ(js, name)
                row[name] = total if found else None
        s, js, _ = req(k, "GET", "/peers", timeout=10)
        peers = js.get("peers") if s == 200 else None
        row["peers"] = len(peers) if isinstance(peers, list) else peers
        s, js, _ = req(k, "GET", "/diagnostics/dm", timeout=10)
        DM_DIAGNOSTICS.write(json.dumps({"t": ts(), "cycle": CYCLE, "node": row["node"], "status": s, "body": js}) + "\n")
        SAMPLES_FULL.write(json.dumps(row) + "\n")
        SAMPLES.write(",".join("" if row.get(c) is None else str(row[c]) for c in CSV_COLUMNS) + "\n")

def dump_matrix():
    rows = []
    for key in sorted(STATS):
        s = STATS[key]
        rows.append({"route": key, "node": s["node"], "pass": s[PASS], "fail": s[FAIL], "soft": s[SOFT], "skip": s[SKIP], "cycles_pass": len(s["cycles_pass"]), "cycles_fail": len(s["cycles_fail"]), "last": s["last"]})
    json.dump({"updated": ts(), "cycle": CYCLE, "rows": rows}, open(os.path.join(OUT, "matrix.json"), "w"), indent=1)

def legacy_publish_check():
    """legacy_group_discovery_publish defaults to off: no test config sets it, and a public group created on the primary must not show up in a peer's discovery cache."""
    a = PRIMARY
    others = [x for x in NODES if x != a]
    cfgs = {}
    for k, n in NODES.items():
        try:
            cfgs[k] = "legacy_group_discovery_publish" in open(os.path.join(n.dir, "config.toml")).read()
        except Exception:
            cfgs[k] = None
    unset = all(v is False for v in cfgs.values())
    st, gj, _ = req(a, "POST", "/groups", {"name": f"soak-legacy-{HOST}-{CYCLE}", "preset": "public_announce"})
    gid = find_key(gj, "group_id", "id")
    time.sleep(8)
    seen = {}
    for o in others:
        st2, dj, _ = req(o, "GET", "/groups/discover")
        seen[o] = bool(gid) and gid in json.dumps(dj)
    ok = unset and bool(gid) and not any(seen.values())
    record("CONFIG legacy_group_discovery_publish default off", ok, a, st, "config sets key: %s; group %s; seen by peers: %s" % (cfgs, str(gid)[:12], seen), "default-off check")
    if gid:
        req(a, "DELETE", f"/groups/{gid}")

def run_cycle():
    discover_ids()
    for k in NODES:
        for fn in (system_reads, auth_negatives, identity_and_contacts, dm_flow):
            try: fn(k)
            except Exception: log("error", fn.__name__, k, traceback.format_exc())
    for fn in (groups_flow, stores_files_flow, misc_flow, rider_flow, cli_flow, legacy_publish_check):
        try: fn()
        except Exception: log("error", fn.__name__, traceback.format_exc())

def dhat_linked():
    with open(os.path.join(CONF["bin"], "x0xd"), "rb") as f:
        return file_contains(f, b"dhat-heap")

def preflight():
    if os.path.getsize(os.path.join(OUT, "samples.jsonl")):
        sys.exit("preflight: %s already holds a run; move it away first" % OUT)
    dhat = dhat_linked()
    report = {"at": ts(), "arm": ARM, "object_mode": OBJECT_MODE, "nodes": {}}
    problems = []
    for k, n in NODES.items():
        st, js, _ = req(k, "GET", "/status", timeout=10)
        problem = preflight_problem(ARM, js, dhat) if st == 200 else "GET /status answered %s: %s" % (st, short(js))
        report["nodes"][n.name] = {"allocator": js.get("allocator"), "version": js.get("version"), "problem": problem}
        if problem: problems.append("%s: %s" % (n.name, problem))
    with open(os.path.join(OUT, "preflight.json"), "w") as f:
        json.dump(report, f, indent=1)
    log("preflight", json.dumps(report))
    if problems:
        sys.exit("preflight failed\n" + "\n".join(problems))

def last_cycle(start):
    return CYCLE >= MAX_CYCLES if MAX_CYCLES else time.time() - start >= DURATION

def main():
    global CYCLE
    preflight()
    start = time.time()
    log("soak start", HOST, json.dumps({k: v.name for k, v in NODES.items()}))
    discover_ids()
    discover_capabilities()
    if CONF.get("setup_owner", True):
        for k in NODES:
            st, uj, _ = req(k, "GET", "/agent/user-id")
            if not find_key(uj, "user_id"):
                st, cj, _ = req(k, "POST", "/agent/user-id", {"human_name": "soak-" + k})
                log("user-id create", k, st, short(cj)[:200])
                node_sh("restart", k)
        time.sleep(5)
        discover_ids()
    ensure_contacts(); connect_all()
    sample()
    while True:
        CYCLE += 1
        STATE["restarted"].clear()
        c0 = time.time()
        run_cycle()
        if CYCLE == 1 or CYCLE % 3 == 0:
            try: restart_check()
            except Exception: log("restart error", traceback.format_exc())
        dump_matrix()
        cycle_end = time.time()
        log("cycle", CYCLE, "done in %.1fs" % (cycle_end - c0), "elapsed %.0fs" % (cycle_end - start))
        time.sleep(SAMPLE_DELAY_S)
        try: sample(cycle_end)
        except Exception: log("sample error", traceback.format_exc())
        if last_cycle(start):
            break
        time.sleep(max(5, CYCLE_PERIOD_S - (time.time() - c0)))
    dump_matrix()
    log("soak end", "cycles", CYCLE, "elapsed %.0fs" % (time.time() - start))
    open(os.path.join(OUT, "DONE"), "w").write(ts())

if __name__ == "__main__":
    main()
