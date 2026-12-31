# Security Policy

Report vulnerabilities by email to david@saorsalabs.com. Do not open a public issue.

Include the affected version, the impact and a minimal reproducer.

The security model and its known limits are in [docs/security.md](docs/security.md). Local CLI, MCP, and `x0x-client` traffic uses a per-instance `0600` Unix domain socket (`<data_dir>/api.sock`) or owner-DACL Windows named pipe (`\\.\pipe\x0x-api-<hash>`) with peer-identity verification and bearer-token authentication as defence in depth; loopback TCP remains for browsers and explicit `--api` clients.
