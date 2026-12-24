# x0x Example Apps

Single-file web applications that talk to x0xd's REST API. Open any `.html` file in your browser while x0xd is running.

## Quick Start

```bash
# 1. Start the daemon
x0x start

# 2. Open any app in your browser
open examples/apps/x0x-chat.html      # macOS
xdg-open examples/apps/x0x-chat.html  # Linux
```

The apps connect to `http://localhost:12700` by default. To target another daemon without editing files, pass `api` and `token` query parameters:

```text
x0x-chat.html?api=http://127.0.0.1:51555&token=<api-token>
```

The apps remember those values in `localStorage` as `x0x.apiBase` and `x0x.apiToken`. WebSocket apps exchange the durable token for a short-lived session token (`POST /auth/session`) on every connection attempt, then connect to `ws://.../ws?token=<session_token>` — the durable token never appears in a URL.

When using an authenticated daemon from a browser, serve these files from a loopback HTTP origin so the daemon CORS policy can allow the request:

```bash
cd examples/apps
python3 -m http.server 8080 --bind 127.0.0.1
```

Then open `http://127.0.0.1:8080/x0x-chat.html?api=http://127.0.0.1:12700&token=<api-token>`.

## Apps

| App | Description | x0x features used |
|-----|-------------|-------------------|
| **x0x-chat** | Group chat between agents | WebSocket pub/sub, identity, MLS encryption |
| **x0x-board** | Collaborative kanban board | CRDT task lists, `task:changed` push |
| **x0x-network** | Network topology dashboard | Discovery, peers, NAT status |
| **x0x-drop** | Secure file sharing | File transfer, trust, identity |
| **x0x-swarm** | AI agent task delegation | Pub/sub, CRDTs, direct messaging |

## How They Work

Each app is a self-contained HTML file with embedded CSS and JavaScript. No build step, no dependencies, no framework. They communicate with x0xd via:

- **REST API** (`http://localhost:12700/...`) for commands
- **WebSocket** (`ws://localhost:12700/ws`) for push events
- **SSE** (`http://localhost:12700/peers/events`) for peer connections, in x0x-network

The apps do not poll. Except for x0x-chat, each one reads the REST state when
its socket opens, and again when a push event says that the state changed. A
`resync` event means the daemon dropped events for this client, so the app reads
everything again. After a disconnect these apps reconnect with a delay that
grows from 1 s to 30 s; x0x-chat reconnects after 3 s.

CORS is enabled by default in x0xd, so browser-based apps can access the API directly.

## Building Your Own

Any web page can be an x0x app. The minimum viable app:

```html
<!DOCTYPE html>
<script>
  const ws = new WebSocket("ws://localhost:12700/ws");
  ws.onopen = () => {
    ws.send(JSON.stringify({ type: "subscribe", topics: ["my-topic"] }));
  };
  ws.onmessage = (e) => {
    const msg = JSON.parse(e.data);
    if (msg.type === "message") {
      const payload = atob(msg.payload);
      document.body.innerText += payload + "\n";
    }
  };
</script>
```

See the [API reference](../../docs/api-reference.md) for all available endpoints.
