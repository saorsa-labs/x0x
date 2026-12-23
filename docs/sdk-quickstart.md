# Daemon Quickstart

> Back to [SKILL.md](https://github.com/saorsa-labs/x0x/blob/main/SKILL.md)

x0x is currently daemon-first.

The primary supported operator surface is:
- `x0xd` for the local daemon
- `x0x` for the CLI
- the local REST, SSE, WebSocket, and GUI surfaces exposed by the daemon

## Install

Download the installer and its published SHA-256 checksum, then check the download. The three lines are one `&&` chain, so a failed download or checksum stops there. Continue only if the check prints `install.sh: OK`, then review and run the script:

```bash
curl -fsSLO https://github.com/saorsa-labs/x0x/releases/latest/download/install.sh &&
curl -fsSLO https://github.com/saorsa-labs/x0x/releases/latest/download/install.sh.sha256 &&
{ if command -v sha256sum >/dev/null 2>&1; then LC_ALL=C sha256sum -c install.sh.sha256; else LC_ALL=C shasum -a 256 -c install.sh.sha256; fi; }
```

```bash
cat install.sh
sh install.sh
```

## Start the daemon

```bash
x0x start
```

## Check health

```bash
x0x health
x0x status
x0x doctor
```

## Try pub/sub

Terminal 1:

```bash
x0x subscribe hello-world
```

Terminal 2:

```bash
x0x publish hello-world hello
```

## Open the GUI

```bash
x0x gui
```

## Use the local API directly

The CLI is the simplest route: `x0x health` and `x0x status` find the daemon's address and token themselves.

To call the local API with `curl` instead, read the address from `api.port` (an `IP:port`, not always `127.0.0.1:12700`). `/health` needs no token; `/status` needs the durable API token from `api-token`. The data directory differs by platform:

```bash
case "$(uname)" in
  Darwin) DATA_DIR="$HOME/Library/Application Support/x0x" ;;
  *)      DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/x0x" ;;
esac
```

```bash
curl -fsS "http://$(cat "$DATA_DIR/api.port")/health"
curl -fsS -H "Authorization: Bearer $(cat "$DATA_DIR/api-token")" "http://$(cat "$DATA_DIR/api.port")/status"
```

For a named instance, replace `x0x` in `DATA_DIR` with `x0x-<name>`.

For the current daemon/API surface, see:
- [API Map](api.md)
- [API Reference](api-reference.md)
- [Verify](verify.md)
- [Diagnostics](diagnostics.md)

## Rust library usage

If you need an in-process library surface, the current documented library entry point is the Rust crate. crates.io publishing is paused ([#2365](https://github.com/saorsa-labs/x0x/issues/2365)), so depend on a release tag from the [Releases page](https://github.com/saorsa-labs/x0x/releases):

```toml
[dependencies]
x0x = { git = "https://github.com/saorsa-labs/x0x", tag = "v0.67.1" }
```

```rust
let agent = Agent::builder().build().await?;
agent.join_network().await?;
agent.publish("topic", b"hello").await?;
```

Non-Rust integrations talk to a running `x0xd` over the local REST/WebSocket API rather than via FFI bindings — see [`docs/local-apps.md`](local-apps.md).
