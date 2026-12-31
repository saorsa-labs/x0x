# Building Local Apps on x0x

x0x is designed as an open platform. Any local application — native, web, or script — can use x0xd as a communication substrate via its REST API and WebSocket interface.

## Discovery

x0xd exposes its local API on both a per-instance local socket/pipe (used by `x0x`, `x0x mcp`, and `x0x-client`) and loopback TCP (used by browsers and scripts):

| File / Endpoint | Contents | Purpose |
|------|----------|---------|
| `<data_dir>/api.sock` | Unix domain socket (`0600`, macOS/Linux) | Primary local API transport for CLI and local clients |
| `\\.\pipe\x0x-api-<32 hex>` | Windows named pipe (owner-only DACL) | Primary local API transport on Windows |
| `<data_dir>/api.port` | `127.0.0.1:12700` | Loopback TCP API address (still supported for browsers and scripts) |
| `<data_dir>/api-token` | 64-char hex string (`0600`) | Bearer token (required on both the socket/pipe and TCP) |

**Data directory locations:**

| Platform | Default path |
|----------|-------------|
| macOS | `~/Library/Application Support/x0x/` |
| Linux | `~/.local/share/x0x/` |

For named instances (`x0xd --name alice`), the directory is `x0x-alice/` instead of `x0x/`.

## Authentication

All API endpoints (except `/health` and `/constitution*`) require a bearer token:

```
Authorization: Bearer <token>
```

The token is generated once on first daemon startup and persists across restarts. It's stored at `<data_dir>/api-token` with 0600 permissions (owner read/write only).

WebSocket connections pass a token as a query parameter since browsers cannot set custom headers on WebSocket upgrades — but the durable API token is **never** accepted in a URL. Exchange it for a short-lived session token (10 min TTL) via `POST /auth/session` and pass that instead:

```
POST /auth/session            (Authorization: Bearer <durable token>)
  → {"session_token": "...", "expires_in": 600}

ws://127.0.0.1:12700/ws?token=<session_token>
```

## Quick Start Examples

For a complete, CI-verified walkthrough — two local daemons, a direct
message over REST, delivery on the WebSocket event stream — see
[quickstart-two-agents.md](quickstart-two-agents.md).

### curl

```bash
# Read the connection details (macOS; use ~/.local/share/x0x on Linux)
DATA_DIR="$HOME/Library/Application Support/x0x"
API=$(cat "$DATA_DIR/api.port")
TOKEN=$(cat "$DATA_DIR/api-token")

# Preferred on Unix: talk over the 0600 Unix socket (token still required)
curl --unix-socket "$DATA_DIR/api.sock" -H "Authorization: Bearer $TOKEN" http://127.0.0.1/agent

# Loopback TCP remains supported for browsers and scripts
curl http://$API/health

# Get agent identity over TCP
curl -H "Authorization: Bearer $TOKEN" http://$API/agent

# List contacts
curl -H "Authorization: Bearer $TOKEN" http://$API/contacts

# Publish a message to a topic
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"topic":"my-app/events","payload":"eyJ0ZXh0IjoiaGVsbG8ifQ=="}' \
  http://$API/publish
```

### Python

```python
import json
from pathlib import Path
import requests

# Discover daemon
data_dir = Path.home() / "Library/Application Support/x0x"  # macOS
# data_dir = Path.home() / ".local/share/x0x"                # Linux

api_addr = (data_dir / "api.port").read_text().strip()
api_token = (data_dir / "api-token").read_text().strip()

base = f"http://{api_addr}"
headers = {"Authorization": f"Bearer {api_token}"}

# Get agent info
agent = requests.get(f"{base}/agent", headers=headers).json()
print(f"Agent ID: {agent['agent_id']}")

# List groups
groups = requests.get(f"{base}/groups", headers=headers).json()
for g in groups.get("groups", []):
    print(f"  {g['name']} ({g['group_id'][:12]}...)")
```

### Node.js

```javascript
import { readFileSync } from "fs";
import { join } from "path";
import { homedir } from "os";

// Discover daemon
const dataDir = join(homedir(), "Library/Application Support/x0x"); // macOS
// const dataDir = join(homedir(), ".local/share/x0x");              // Linux

const apiAddr = readFileSync(join(dataDir, "api.port"), "utf-8").trim();
const apiToken = readFileSync(join(dataDir, "api-token"), "utf-8").trim();

const base = `http://${apiAddr}`;
const headers = { Authorization: `Bearer ${apiToken}` };

// Get agent info
const agent = await fetch(`${base}/agent`, { headers }).then((r) => r.json());
console.log(`Agent ID: ${agent.agent_id}`);

// WebSocket: mint a short-lived session token — the durable token
// is rejected in query strings.
const { session_token } = await fetch(`${base}/auth/session`, {
  method: "POST",
  headers,
}).then((r) => r.json());
const ws = new WebSocket(`ws://${apiAddr}/ws?token=${session_token}`);
ws.onmessage = (e) => console.log(JSON.parse(e.data));
ws.onopen = () => {
  ws.send(JSON.stringify({ type: "subscribe", topics: ["my-app/events"] }));
};
```

### Rust

```rust
use std::path::PathBuf;

fn discover_x0x() -> (String, String) {
    let data_dir = dirs::data_dir()
        .expect("data dir")
        .join("x0x");
    let addr = std::fs::read_to_string(data_dir.join("api.port"))
        .expect("api.port")
        .trim()
        .to_string();
    let token = std::fs::read_to_string(data_dir.join("api-token"))
        .expect("api-token")
        .trim()
        .to_string();
    (format!("http://{addr}"), token)
}

#[tokio::main]
async fn main() {
    let (base, token) = discover_x0x();
    let client = reqwest::Client::new();

    let agent: serde_json::Value = client
        .get(format!("{base}/agent"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    println!("Agent: {}", agent["agent_id"]);
}
```

### ACP-attached harness agents (ADR-0039)

An agent harness (pi, omp, or similar) that runs its **own** x0x instance
gets a per-agent identity the owner has certified. The harness generates
and custodies the agent keypair — the daemon never sees the secret — and
submits only the public key:

```bash
# 1. The harness generates a fresh agent keypair (kept in the harness's
#    own key file, e.g. ~/.saorsa-keys/<agent>.key) and exports the
#    public half as hex.
PUB=$(x0x-keygen --public-key-hex ~/.saorsa-keys/ci-agent.key)

# 2. The OWNER's daemon certifies it (mode=acp — the harness runs its own
#    instance with this key) and returns the signed certificate.
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"agent_public_key\":\"$PUB\",\"mode\":\"acp\",\"label\":\"ci-agent\"}" \
  http://$API/owner/agents/issue
# → {"ok":true,"agent_id":"…","certificate":{"storage_b64":"…", …}}

# 3. Decode certificate.storage_b64 to agent.cert, place it beside the
#    harness-owned agent.key, and start the harness's instance pointing
#    at that identity directory:
x0xd --config harness.toml
# harness.toml:
#   identity_dir = "~/.saorsa-keys/ci-agent"
#   data_dir     = "~/.saorsa-local/ci-agent"

# 4. The attached instance is Home-eligible: its owner-signed
#    certificate passes the OwnerCertified admission rule (ADR-0038), so
#    joining Home via an ordinary invite admits it like any owned agent.
```

No new transport code is involved — the harness instance is an ordinary
x0x daemon whose identity was issued by the owner. `x0x owner agents`
lists every certified agent (`mode: acp|rider`, label, revocation state);
`DELETE /owner/agents/:id` (or `x0x owner agents revoke <id>`) revokes
one via the ADR-0018 owner revocation path.

Harnesses that prefer to ride the **owner's** daemon instead of running
their own instance use rider tokens (`POST /owner/riders`) — scoped,
expiring bearer tokens confined to `POST /groups/:id/send`,
`POST /groups/:id/secure/encrypt`, and a bounded `GET /history`. At
issuance the harness SIGNS a delegation capability with the sub-agent
key (`x0x::groups::sign_rider_delegation`) naming the daemon and the
granted groups; every rider message embeds that capability inside the
signed bytes, and receivers verify the full owner-cert → sub-agent-key
→ daemon chain before enforcing group policy against the sub-agent.
`/agent/sign` and every owner surface reject rider tokens outright.


## Available Endpoints

The endpoint registry in `crates/x0x-api/src/api/mod.rs` is the authoritative
list of the endpoints x0xd exposes. `x0x routes` prints the registry that is
compiled into the CLI. It does not send a request to a daemon. Key categories:

| Category | Endpoints | What you can do |
|----------|-----------|-----------------|
| Identity | `/agent`, `/agent/card`, `/onboard` | Read agent/machine/user IDs, export identity card, emit an install-and-join recipe for another agent (#894) |
| Owner | `/owner/agents`, `/owner/riders` | Certify harness sub-agents; rider-token lifecycle (ADR-0039) |
| Messaging | `/publish`, `/subscribe`, `/events` | Gossip pub/sub, SSE event stream |
| Direct | `/direct/send`, `/direct/events` | Point-to-point encrypted messages (events include `content_type`; protocol frames omitted unless `?include_protocol=true` with the durable owner token) |
| Groups | `/groups`, `/groups/:id/invite` | Named groups with invite links |
| KvStore | `/stores`, `/stores/:id/:key` | Replicated key-value storage |
| Contacts | `/contacts`, `/contacts/trust` | Contact management, trust levels |
| Discovery | `/agents/discovered`, `/agents/find/:id` | Find agents on the network |
| Files | `/files/send`, `/files/accept/:id` | File transfers between agents |
| WebSocket | `/ws`, `/ws/direct`, `/ws/webrtc` | Real-time events, direct messages, and owner-only raw binary `WebRtcV1` data lanes |

Full API reference: [api-reference.md](api-reference.md)

Use `x0x routes` (or `x0x routes --json`) to print all endpoints. The command
reads the registry in the CLI binary. It does not need a running daemon.

## Direct Event Backpressure

Each `/direct/events` client gets its own bounded event queue. If a client stops
reading or falls behind, x0xd keeps the stream alive but evicts the oldest
buffered direct-message events for that client. Newer events continue to arrive,
and `/diagnostics/dm` exposes `stats.subscriber_events_evicted` so local apps can
detect that they missed older events.

Applications that need durable processing should persist their own cursor or
acknowledgement state. The daemon's direct-event stream is a live delivery
surface, not an unbounded durable inbox.

## Named Instances

One daemon is the recommended setup. Named instances exist for development and advanced use cases (pseudonymous personas):

```bash
# Start a named instance
x0xd --name dev

# CLI commands target it
x0x --name dev health

# Separate data directory
# macOS: ~/Library/Application Support/x0x-dev/
# Linux: ~/.local/share/x0x-dev/

# List running instances
x0x instances
```

Each named instance has its own identity (machine key, agent key), contacts, groups, and API token. They appear as completely separate agents on the network.

## Security Model

The API token protects against:
- **Supply chain attacks**: A compromised npm/pip dependency cannot call `fetch('http://127.0.0.1:12700/contacts')` — it doesn't have the token
- **Rogue browser extensions**: Blocked by both CORS (localhost-only) and missing token
- **Cross-process snooping**: Random local processes cannot access the API without reading the token file

The token does **not** protect against malware running as your OS user with filesystem access — such malware can read `~/.x0x/agent.key` directly. The token is defense-in-depth, not a security boundary.

The token file has 0600 permissions (owner-only). On shared systems, this prevents other users from accessing your daemon.
