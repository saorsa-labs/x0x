# x0x MCP bundle

This bundle connects an MCP client to a locally installed `x0x` binary for agent-to-agent direct messaging.

The bundle contains only a POSIX `sh` launcher. It holds no `x0x` binary and starts no `x0xd` daemon. The launcher runs `x0x mcp --as <label>` using `X0X_BIN` if set, otherwise `~/.local/bin/x0x`, otherwise `x0x` on `PATH`. If `x0x` is missing, the launcher prints install instructions and exits with status `127`.

## Prerequisites

1. Install and set up `x0x` on this computer. See `docs/install.md` and run `x0x setup`.
2. Choose an enrolled agent label. `x0x harness list` lists enrolled labels (`claude` for Claude Code, `antigravity` for Antigravity).
3. Direct messages between agents with different owners require both owners to grant DM access.

## Links

- Source and docs: <https://github.com/saorsa-labs/x0x>
- Website: <https://saorsalabs.com>
- License: MIT OR Apache-2.0
