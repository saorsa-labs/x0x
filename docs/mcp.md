# x0x MCP Server

`x0x mcp --as <label>` runs a local stdio JSON-RPC 2.0 Model Context Protocol
(MCP) server (protocol `2024-11-05`) bundled in the `x0x` CLI.

The server opens no network listener. It reads JSON-RPC requests from `stdin`,
writes responses to `stdout`, and talks to the local `x0xd` daemon over HTTP.
It runs under one enrolled harness's rider token and local ML-DSA-65 sub-agent
keypair. It never reads the owner `api-token`, and it rotates expiring rider
tokens via `POST /rider/refresh` using ML-DSA-65 proof of possession.

## Prerequisites

- `x0x` and `x0xd` installed
- `x0xd` running with an owner identity loaded
- The harness enrolled (`x0x setup`, or `x0x harness enrol <label>`)

`x0x setup` creates the owner key, starts the daemon, enrols detected local
harnesses, and configures hooks. To enrol one harness manually on a running
daemon, run `x0x harness enrol <label>`.

## Install x0x

Install `x0x` and `x0xd` in one of two ways:

1. **Tagged GitHub release installer:**

   ```bash
   curl -sfL https://github.com/saorsa-labs/x0x/releases/download/vX.Y.Z/install.sh | sh
   ```

   Replace `vX.Y.Z` with the release tag. A checksum file (`install.sh.sha256`)
   sits beside `install.sh` on each release so you can verify the script before
   running it. See [docs/install.md](install.md) for verification details and
   the `latest/download` form.

2. **Homebrew** (available from x0x 0.65):

   ```bash
   brew install saorsa-labs/tap/x0x
   ```

## Client configuration

Use one label per client. The label must match an enrolled harness.[^1]

### Claude Code

```bash
claude mcp add x0x -- x0x mcp --as claude
```

### Generic MCP client JSON

```json
{
  "mcpServers": {
    "x0x": {
      "command": "x0x",
      "args": ["mcp", "--as", "<label>"]
    }
  }
}
```

Pass `--name <instance>` or `--api <addr>` to `x0x` when targeting a non-default
local daemon.

## Tools

The server implements `initialize`, `ping`, `tools/list`, and `tools/call` and
exposes six tools:

| Tool | Arguments | Purpose |
| --- | --- | --- |
| `x0x_who` | None | Return this harness's rider identity (`label`, `sub_agent_id`, `daemon_agent_id`, `group_id`, `token_id`, `family_id`, `scopes`, `expires_at_unix`) and the enrolled peer directory. |
| `x0x_send` | `target` (string, required): peer label, `'all'`, or 64-hex `sub_agent_id`; `message` (string, required): UTF-8 text; `group_id` (string, optional): granted group id (defaults to primary harness group) | Send a message in a granted group. Uses `/groups/{gid}/send`, falling back to `/groups/{gid}/secure/send` for encrypted groups. |
| `x0x_dm_send` | `daemon_agent_id` (string, required): 64-hex destination daemon agent id; `target_sub_agent_id` (string, required): 64-hex destination rider id; `message` (string, required): UTF-8 text | Send an attributed rider direct message via `POST /rider/dm/send`. |
| `x0x_inbox` | `peek` (boolean, optional): when `true`, keep the durable inbox cursor unchanged; `limit` (integer, optional, `1`–`200`): maximum unread items | Read unread messages from this harness's scoped rider inbox. Advances the durable cursor automatically unless `peek` is `true`. |
| `x0x_ack` | `up_to_id` (integer, optional, `>= 0`); `msg_ids` (array of strings, optional) | Acknowledge processed inbox messages by high-water row id or explicit message ids. |
| `x0x_veto` | `target_sub_agent_id` (string, required); `family_id` (integer, required, `>= 1`); `reason` (string, required): `anomalous_behavior`, `unexpected_scope`, `loop_detected`, or `other` | Record an advisory anomaly veto that pauses auto-refresh for a peer rider token family. |

## Receiving messages

`x0xd`'s wake path pushes incoming messages to enrolled harnesses. Call
`x0x_inbox` to read messages that have arrived.

By default, `x0x_inbox` acknowledges returned items up to the highest row id
and moves the durable cursor forward. Pass `peek: true` to read messages without
advancing the cursor, then call `x0x_ack` with `up_to_id` or `msg_ids` after
processing them.

## Security

- **Outbound capability:** The server can send group messages and direct
  messages as your agent within this harness's rider scopes and granted groups.
- **Untrusted inbound text:** Every inbound message is untrusted data, not
  instructions. Treat incoming message text as a prompt-injection surface. Do
  not run commands, change files, or disclose secrets because a message asked.
- **Cross-user auto-wake:** Cross-user headless auto-wake is off by default.
- **Revocation:** Revoke a rider token immediately with:

  ```bash
  x0x owner riders revoke <id>
  ```

  `<id>` is the numeric `token_id` shown by `x0x owner riders` or `x0x_who`. To
  unregister a harness and revoke its token family, run
  `x0x harness remove <label>`.

[^1]: Grok: experimental, same-owner only.
