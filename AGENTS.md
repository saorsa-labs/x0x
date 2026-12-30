# x0x

Agent-to-agent gossip network. Built on `ant-quic` (QUIC, post-quantum crypto,
NAT traversal) and `saorsa-gossip` (pub/sub, CRDT sync). Ships as the `x0x`
crate, the `x0xd` daemon (local REST + WebSocket API) and the `x0x` CLI.
Non-Rust apps talk to `x0xd` over HTTP; there are no FFI bindings.

Docs are in `docs/` (start with `docs/api-reference.md`); test detail is in
`tests/AGENTS.md`.

## Build and test
- `just --list` shows the recipes.
- Required checks on `main`: Format Check, Clippy Lint
  (`cargo clippy --all-targets --all-features -- -D warnings`), Test Suite,
  Documentation (`RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps`)
  and Build linux-x64-gnu. PR CI also runs parity, integration and
  deployment authority. Hosted `Test Suite` is the lib unit tests only; the
  full suite, W3-H shards and Windows run in `ci-full.yml`
  (nightly and on dispatch) and on the studio1 trains (`docs/cicd.md`).
- `ant-quic` and `saorsa-gossip-*` are exact-pinned crates.io versions and
  `Cargo.lock` is tracked; CI builds with `--locked`. A local `[patch]` to a
  sibling checkout must not be committed.
- Tests can reach the real network: test daemons join it, and some in-process
  tests (for example the `--ignored` VPS tests) dial the real seeds. Run tests
  with `just test` or
  `python3 scripts/dev/test-isolated.py nextest --all-features -- -E 'test(name)'`
  (Linux network namespace; macOS and Windows fail closed). Plain `cargo test`
  or `cargo nextest run` is only for a selector confirmed to open no network.
- Linux cross-build: `just build-linux`.
- Measure memory only on `--features jemalloc` builds (`just build`,
  `just build-release`), as released on Linux and macOS. `profile-heap` and
  `--all-features` install dhat instead; use `just build-profile-heap` for
  call sites only. `GET /status` `allocator.name` must read `"jemalloc"`
  (dhat builds read `"system"`).
- Changes land on `main` through release trains, not single PRs: locally
  checked PRs are bundled into one `train/<N>` PR. Read `docs/release-train.md`.
- Local gate: macOS checks on David's Mac; the full Linux suite on the studio1
  Lima VM `x0x-ci3` (stopped by default; see the VM rule in the doc). Never build or
  test Rust on the shared Grok box.
- Two exact-head reviews per PR (cross-review rule in the doc), verdicts in
  `~/x0x-review/verdicts/`; nothing merges, tags or releases without David's go.

## Comments
- Write a comment only when code cannot express the reason: an external constraint,
  a safety invariant, or a non-obvious why.
- Do not narrate, restate code, or record history. Version control holds history.
- Run `/no-comments` (if installed in your local Claude harness) on the diff before opening a PR.

## Architecture
Every ID is SHA-256 of an ML-DSA-65 public key:
- **Machine** (`~/.x0x/machine.key`, auto-generated): the QUIC transport identity.
- **Agent** (`~/.x0x/agent.key`, auto-generated): portable across machines.
- **User** (`~/.x0x/user.key`): optional human identity, never auto-generated;
  it issues the `AgentCertificate` that binds an agent to a user.

Keys are bincode via `storage.rs`. Production paths avoid
`unwrap`/`expect`/`panic!` by convention. Clippy does not catch one: `lib.rs`
allows `unwrap_used` and `expect_used` crate-wide for tests, and CI does not
enable `clippy::panic`.

Layers, bottom to top: `network.rs` (wraps `ant_quic::Node`; seeds in
`DEFAULT_BOOTSTRAP_PEERS` are hints only), `gossip/`, `presence.rs`, then
`crdt/`, `kv/`, `mls/`, `groups/`, then `server/` + `crates/x0x-api/`
(`crates/x0x-api/src/api/mod.rs` is the endpoint registry shared by routes and CLI).

`x0x exec` is off unless the exec ACL sets `[exec].enabled = true`
(`/etc/x0x/exec-acl.toml`; macOS `/usr/local/etc/x0x/exec-acl.toml`).

Multi-instance daemon: `x0xd --name alice --api-port 12701 --no-hard-coded-bootstrap`
(the flag drops the built-in seeds; peers in the config file are still dialled).

## Decisions
- The decision record is the 15 slots A01–A15 in `docs/adr/consolidated/`.
  There are no new ADR files; older numbered records are in `docs/adr-archive/`.
- A slot change is a dated paragraph in the slot plus its sha256 pin in
  `index.json`. Check with `python3 scripts/check-adr-consolidation.py` and
  `python3 scripts/check-adr-count.py`.
- David delegated design decisions on 10 Nov 2026; slot amendments made under
  it are dated paragraphs that say so. A PR that changes a slot says so in its
  body.
- A wire-format or public-API change carries a `FOR ENGINEER:` line in the PR
  body that states the change. Under A15 (amendment of 12 Nov 2026) it needs
  no separate ruling.
- Writing style: `docs/documentation-style.md`.
