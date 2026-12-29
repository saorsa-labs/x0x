# MCP listing files

`x0x mcp --as <label>` runs the x0x stdio MCP server. This directory and `server.json` at the repository root hold the files an MCP directory needs to list it.

| File | Used by | Edited by |
|---|---|---|
| `src/cli/commands/mcp_tools.json` | `x0x mcp` (`tools/list`) and generated fields | hand |
| `mcp/bundle/manifest.json` | MCPB clients | hand; `version`, `documentation`, and `tools` are generated |
| `mcp/bundle/server/x0x-mcp` | MCPB bundle launcher | hand |
| `mcp/bundle/README.md` | MCPB bundle | hand |
| `server.json` | Official MCP Registry | hand; `version` and package fields are generated |
| `mcp/Dockerfile` | Directories that start the server to inspect `tools/list` | hand |
| `.github/workflows/publish-mcp-registry.yml` | Manual OIDC publish to the MCP Registry | hand |

## Keep the files in sync

Run `scripts/ci/sync-mcp-listing.py` after any tool or version change:

```sh
python3 scripts/ci/sync-mcp-listing.py --check
python3 scripts/ci/sync-mcp-listing.py --write
python3 scripts/ci/sync-mcp-listing.py --self-test
```

CI runs `--check` and `--self-test`. `scripts/bump-version.sh` runs `--write` so version bumps update `mcp/bundle/manifest.json` and `server.json` together. If `docs/mcp.md` and its generated tool-reference markers are absent, the script skips docs generation cleanly.

## Build the MCPB bundle

```sh
python3 scripts/ci/sync-mcp-listing.py --build x0x.mcpb --tag vX.Y.Z
```

The bundle is a zip archive with stored entries, a fixed timestamp (`1980-01-01`), and fixed Unix modes. One commit produces identical bytes on every machine, so `server.json` records the bundle SHA-256 before a release runs. The release workflow builds `x0x.mcpb`, fails if its SHA-256 differs from `server.json`, and attaches `x0x.mcpb`, `x0x.mcpb.sha256`, and `server.json` to the release.

The bundle contains only the POSIX `sh` launcher, not an `x0x` binary. The launcher runs the locally installed `x0x` so the server matches the daemon version.

To add a bundle icon, place a 512x512 PNG at `mcp/bundle/icon.png` and run `--write`.

## Tool-inspection image

`mcp/Dockerfile` builds an `ubuntu:24.04` image for directories that start `x0x mcp` to inspect `tools/list` (it starts no daemon):

```sh
docker build -f mcp/Dockerfile --build-arg X0X_TAG=vX.Y.Z -t x0x-mcp .
```

The build maps `TARGETARCH` to the Linux release archive (`x0x-linux-x64-musl.tar.gz` on `amd64`, `x0x-linux-arm64-gnu.tar.gz` on `arm64`), downloads that tagged archive and its `.sha256`, verifies with `sha256sum -c`, extracts `x0x` into `/usr/local/bin/x0x`, drops to user `x0x`, and runs `ENTRYPOINT ["/usr/local/bin/x0x", "mcp"]` (`CMD ["--as", "claude"]`).

## Publish to the official MCP Registry

`server.json` registers the server as `io.github.saorsa-labs/x0x`. Registry publishing uses GitHub OIDC (`mcp-publisher login github-oidc`) from Saorsa CI via `.github/workflows/publish-mcp-registry.yml`, which triggers only on manual `workflow_dispatch`. It does not use DNS authentication or any `MCP_PRIVATE_KEY` secret. The `publish` job targets the `mcp-registry` GitHub Actions environment, which should be configured as a protected environment requiring a reviewer before dispatch runs.

The first registry publish happens only after the `0.65` release with the maintainer's go. The workflow pins `mcp-publisher` by version (`MCP_PUBLISHER_VERSION`) and checks the download against `MCP_PUBLISHER_SHA256`; change both together.

## Rules for listing copy

Check all listing text against the implementation before publishing:

- Claim only the eight tools served by `src/cli/commands/mcp_tools.json` (`x0x_who`, `x0x_send`, `x0x_dm_send`, `x0x_inbox`, `x0x_ack`, `x0x_veto`, `x0x_status`, `x0x_group_list`).
- Do not quote any wake-delay or wake-latency figure.
- State that direct messages between different owners require both owners to grant DM access.
