# Local Models Threat Model (Workstreams E and F)

- **Status:** Accepted target design (E0). None of Workstreams E (E1–E8) or F (F0–F9) is shipped yet.
- **Date:** 2026-12-09
- **Authority:** David Irvine, 9 Dec 2026 11:52 London: "Go on the local models decisions D1, D2, D7, D12, D13, D14, D16, D17 as recommended".
- **Governing ADRs:** [A01](../adr/consolidated/A01-r01-purpose-and-product-limits.md) (amendment of 9 Dec 2026) and [A04](../adr/consolidated/A04-r01-agent-attachment-and-inbound-events.md) (amendment of 9 Dec 2026). Archived ADR 0095 stands unchanged.
- **Prior work reused:** `saorsa-labs/fae` ADR-010 (`llama-server` sidecar, SHA pin, fail-closed `models.lock`, shared per-machine router, orphan reclaim, private inventory rule), `fae` ADR-003 and ADR-013 (`fluers` agent loop and policy hooks), `saorsa-labs/brain` `docs/E4B_SERVER_TUNING.md` (bounded client concurrency), and `saorsa-labs/x0x-compute` (capability record and `RuntimeAdapter`, folded under D17).

## 1. Scope and trust boundaries

Workstream E adds an off-by-default, out-of-process `llama-server` sidecar supervised by `x0xd`, authenticated loopback inference routes (`/v1/*`), and granted peer inference and model transfer. Workstream F embeds `fluers-core` and `fluers-mcp` in the `x0x` CLI (`x0x ai`) as the local-model agent runner.

Six trust boundaries govern this design:

1. **Daemon to sidecar.** `x0xd` supervises `llama-server` as an untrusted third-party C++ child process. A sidecar crash, OOM, or malformed GGUF fault must not crash `x0xd`.
2. **Local client to daemon.** Local clients and riders call `/v1/models`, `/v1/chat/completions`, `/v1/messages`, and `/v1/embeddings` on `x0xd`'s authenticated API. Riders need the `infer:use` scope (D12).
3. **Host to external download origins.** Sidecar binaries and model files come from external HTTPS origins (GitHub releases, Hugging Face). Transport alone is not trusted; every binary and model file is hash-verified against an ML-DSA-65 signed manifest.
4. **Owner machine to serving peer.** Prompts and outputs cross to the serving peer in plaintext on that machine. The serving machine's owner can inspect them.
5. **Untrusted peer text to model.** DMs, group messages, task items, and shared files from peers are adversarial input, never trusted instructions.
6. **Model output to host shell and secrets.** Tool calls from a local model are untrusted until enforced by the `x0x` CLI policy hook, OS sandbox, approval sentinel, and daemon-held credential injector (F3).

## 2. Threats and required controls

### 2.1 Sidecar binary provenance and isolation (D1, D2, D13)

- **Threat:** Upstream compromise, tag moving, or local tampering swaps `llama-server` for malicious code, or a C++ memory bug takes down `x0xd`.
- **Controls:**
  - `x0xd` fetches a pinned `llama-server` release archive over HTTPS-only transport (rejecting any non-HTTPS redirect hop), verifies exact byte length and archive SHA-256 against an ML-DSA-65 signed Saorsa manifest, extracts **only** the manifest-listed files (the single `llama-server` executable plus any pinned sibling shared libraries `lib*.dylib` / `lib*.so[.N]`) from the same open file handle, hashes every extracted file from its write handle against its signed SHA-256, and atomically installs each release into its own `0700` directory (`<dest_dir>/llama-<tag>/`) by staging into `.llama-<tag>.staging-<rand>` and renaming the directory. Unlisted files in the archive are ignored, and installing or failing on one tag never modifies another tag's directory.
  - Every installed file is verified before every run (initial start and each crash restart): the supervisor confirms the release directory contains no unlisted files, opens the executable and every listed sibling shared library with `O_NOFOLLOW`, re-hashes each file using constant-time comparison against the signed manifest's per-file SHA-256 list, and refuses to spawn on any mismatch. On Linux, the supervisor executes the verified executable handle directly via `/proc/self/fd/<fd>`; on macOS, which lacks `fexecve(2)`, a narrow residual TOCTOU window remains between open+hash and `execve(path)` / dynamic-loader library mapping, mitigated by keeping each release inside its daemon-owned `0700` directory.
  - **Opt-in real-binary smoke test:** `tests/sidecar_real_llama_server.rs` (`#[ignore]`, not run by CI) verifies `fetch_sidecar` (archive hash plus per-file hashes for `llama-server` and every required sibling shared library), `SIDECAR_ROUTER_ARGS` (`--models-dir`), unauthenticated `/health`, authenticated `/v1/models`, and clean shutdown against a pinned official `ggml-org/llama.cpp` release with an empty models directory (no model weights downloaded). Run with `X0X_REAL_LLAMA_SERVER=1 cargo test --test sidecar_real_llama_server -- --ignored --nocapture` (optionally set `X0X_REAL_LLAMA_SERVER_ARCHIVE=/path/to/archive.tar.gz` to test `fetch_sidecar` against a local release archive, or `X0X_REAL_LLAMA_SERVER_PATH=/path/to/llama-server` to reuse an already-extracted local binary, which hashes that binary directly and skips the pinned-hash check).
  - `x0xd` never auto-follows upstream tags. Sidecar versions upgrade separately from `x0xd`.
  - Any hash or signature mismatch fails closed and refuses to start or restart the binary.
  - `x0xd` never links `llama.cpp` or loads model weights in-process. A sidecar segfault or OOM kills only the child; `x0xd` reclaims orphans and reports a clean error (`fae` ADR-010).
  - The sidecar is off by default and runs only as a child process started and stopped by `x0xd` (never a separate service, listener daemon of ours, LaunchAgent, or autostart entry, D2). When `fae`'s shared per-machine router is already running, `x0xd` reuses it instead of spawning a second router.
  - Optional ML-DSA-87 or SLH-DSA co-signatures on release manifests are **pending decision D10**. Hybrid X25519MLKEM768 on external HTTPS downloads is **pending decision D11**; integrity still relies on ML-DSA-65 signed manifests regardless of D11.

### 2.2 Loopback binding and per-boot bearer key (D1, D2, D12)

- **Threat:** Another local process or a LAN host sends unauthenticated inference requests directly to `llama-server` or reads its state.
- **Controls:**
  - `llama-server` binds to `127.0.0.1` only on a random ephemeral port, never on a wildcard or routable interface.
  - `x0xd` generates a fresh high-entropy bearer key per boot, passes it to the sidecar without logging or exposing it on any API, and requires it on every daemon-to-sidecar call.
  - External callers never reach `llama-server` directly. All local requests enter through `x0xd`'s authenticated `/v1/*` API, with rider access gated by the `infer:use` scope (D12).

### 2.3 Disabled sidecar surfaces: `--tools`, MCP, and RPC backend (D7)

- **Threat:** Experimental server-side tool execution or distributed RPC turns `llama-server` into a remote code execution surface. Upstream documents the RPC backend as "fragile and insecure", and `rpc-server` had CVE-2026-34159 (unauthenticated RCE).
- **Controls:**
  - `x0xd` launches `llama-server` with experimental `--tools` and server-side MCP features disabled. Tool execution stays in `x0x ai` (`fluers`) under F3 governance.
  - The `llama.cpp` RPC backend is disabled and not shipped in this programme. No `StreamProtocol` byte is reserved for RPC (D7).

### 2.4 Model file integrity and peer distribution (D7, D16)

- **Threat:** A corrupted download, compromised mirror, or malicious peer seeder serves a tampered GGUF file (backdoored weights, poisoned chat template, or parser exploit).
- **Controls:**
  - Every managed model is pinned by exact SHA-256 in a signed `models.lock` (matching the signed default catalogue for curated picks). Verification fails closed before `llama-server` loads the file.
  - Peer-to-peer model transfer (E5, E8) uses a content-addressed blob `StreamProtocol` byte (D7) with BLAKE3 verified streaming, range requests, resume, and per-chunk bad-seeder detection and banning.
  - The choice of BLAKE3 verified-streaming crate (`bao-tree` or our own implementation) is **pending decision D15**.

### 2.5 Prompt and output privacy on a serving machine (D1, D7)

- **Threat:** A user sends sensitive prompts or code to a remote machine assuming end-to-end confidentiality, or trusts an unverified remote completion.
- **Controls:**
  - The serving machine's owner can read prompts and outputs in memory, and nothing cryptographically verifies model outputs. The CLI and UI must state this plainly whenever a request routes off-machine.
  - Remote inference defaults to the owner's own machines only (step 1 via `x0x forward` plus `ShareCap::Connect` in E4).
  - Trusted contacts require an explicit, expiring, revocable grant (`ShareCap::Infer{models, tokens_per_day, max_concurrency, expires_at}`, D7, E6). Unknown peers are never served.
  - Revoking a grant terminates active remote streams within 1 second (E6) or cuts the forwarded path within 5 seconds (E4). Quota exhaustion returns `429`. Usage receipts are signed for mutual visibility; there is no pricing, settlement, or marketplace (A01).

### 2.6 Model inventory privacy (D1)

- **Threat:** Broadcasting installed models, hardware tiers, or serving availability on public gossip topics leaks user hardware, installed tooling, and online patterns to strangers.
- **Controls:**
  - Model inventories never go on public topics, including `x0x/caps/v1` (reusing `fae`'s rule). Not even a public capability bit advertises local model inventory.
  - Inventory exchanges travel privately to the owner's own devices (owner sync) or explicitly granted peers (grant DM). Any new owner-sync wire kind beyond D7 is not covered and is **pending decision**.

### 2.7 Prompt injection from peer text (A04, F2)

- **Threat:** Text arriving over DMs, group messages, task lists, or shared files contains instructions that hijack a local agent into running tools or leaking secrets.
- **Controls:**
  - Peer text is presented strictly as received input, never as higher-priority system instructions (A04).
  - `x0x ai` copies `fae`'s typed envelope gate so sender identity, `same_owner`, trust standing, and message metadata stay structurally separate from untrusted content.
  - Authorization stays in `x0xd` and the `x0x ai` policy hook, never in the model prompt. A mention routes an event and never grants authority to run a command.

### 2.8 Agent shell sandbox, approval sentinel, credentials, and audit log (F3 gate)

- **Threat:** A local model with shell and network access overwrites host files, exfiltrates private keys or rider tokens, or runs unapproved commands while the user is away.
- **Controls:**
  - **Hard gate:** F3 must land and pass its tests before any always-on wake use (F8).
  - **OS sandbox:** Shell tool execution runs inside an OS sandbox on both macOS (hardened Seatbelt / `sandbox-exec` wrapper) and Linux (Landlock). Writes outside the workspace are denied, and network egress is denied unless explicitly allowed.
  - **Approval sentinel:** Actions outside the workspace or policy ceiling require explicit approval from the owner (locally, by DM, or from a second device).
  - **Credential custody:** Secrets are held by `x0xd` and injected at exec time so the model never reads raw credentials or daemon tokens.
  - **Audit log:** Every tool call and approval verdict writes to an append-only, hash-chained audit log.

### 2.9 Memory pressure and bounded concurrency (E2, E3, E7)

- **Threat:** Resident weights starve macOS/Linux unified memory on 16 GB hosts, remote inference degrades local interactive work or drains battery, or concurrent clients crash the server (`saorsa-labs/brain` `docs/E4B_SERVER_TUNING.md` found that failures came from unbounded client fan-out, not the server).
- **Controls:**
  - Idle models unload after 5 minutes by default.
  - `x0xd` bounds in-flight inference requests to the sidecar's configured server slots; `N+1` requests queue cleanly rather than fanning out or failing.
  - On shared serving machines (E7), local owner interactive requests pre-empt remote peer jobs, and remote serving defaults to AC power only (refusing peers on battery).

### 2.10 Licence gating for model sharing (D16, E1, E8)

- **Threat:** A peer inadvertently redistributes a model whose licence restricts redistribution (for example Gemma terms or LFM licences).
- **Controls:**
  - The signed catalogue and `models.lock` record each model's licence.
  - Apache-2.0 and MIT models are shareable with peers without an extra flag.
  - Models under any other licence are refused for peer sharing unless the operator sets an explicit opt-in flag (D16).

## 3. Decision coverage

- **Decided (9 Dec 2026 11:52 London):** D1 (scope amendment and ADR 0095 note), D2 (single-product bundling compatibility), D7 (two `StreamProtocol` bytes for blob and inference, `ShareCap::Infer`, no RPC byte), D12 (`/v1/*` routes, `infer:use` scope, `x0x ai` CLI family, MCP 2026-07-28 target), D13 (pinned ML-DSA-verified `llama-server` binary, reuse `fae` shared router), D14 (`fluers-core` and `fluers-mcp` in `x0x` CLI), D16 (signed default catalogue and licence gating), D17 (fold `x0x-compute` capability record and `RuntimeAdapter`, archive `x0x-compute`).
- **Not decided (pending decision):** D3, D4, D6, D8, D9, D10 co-signatures (ML-DSA-87/SLH-DSA on manifests), D11 (hybrid X25519MLKEM768 on external HTTPS), D15 (BLAKE3 verified-streaming crate choice for E5), D18 (non-`x0x` crate release authority), D19 (backbone fleet changes), and any new wire byte or owner-sync kind beyond D7.

## 4. Unit-by-unit target status

All units below are **Target** (none is shipped in `x0x` yet). Units that require an uncovered decision are marked `pending decision`.

### Workstream E: local models in `x0xd`

| Unit | Target scope | Status | Decisions / gate |
|---|---|---|---|
| E0 | Scope ADR amendments (A01, A04, ADR 0095 note) and this threat model | Target | Covered by D1, D2 |
| E1 | `x0x ai models pull/list/rm` from Hugging Face with signed catalogue and `models.lock` | Target | Covered by D1, D12, D16; external HTTPS hybrid PQ **pending decision D11**; manifest co-signatures **pending decision D10** |
| E2 | Sidecar supervisor: fetch/verify `llama-server`, router mode, health, restart, 5 min idle unload, reuse `fae` shared router | Target | Covered by D1, D2, D13, D17; external HTTPS hybrid PQ **pending decision D11**; manifest co-signatures **pending decision D10** |
| E3 | Loopback `/v1` gateway (`/v1/models`, `/v1/chat/completions`, `/v1/messages`, `/v1/embeddings`), streaming, `infer:use` scope, slot-bounded concurrency | Target | Covered by D1, D12 |
| E4 | Own-machine remote inference via `x0x forward` and `ShareCap::Connect` (no wire change) | Target | Covered by D1, D12 |
| E5 | Content-addressed blob service (`StreamProtocol` blob byte, BLAKE3 verified streaming, resume, bad-seeder ban) | Target (**pending decision D15**) | Wire byte covered by D7; BLAKE3 streaming crate choice **pending decision D15** |
| E6 | `ShareCap::Infer`, inference `StreamProtocol` byte, quotas, 1 s revoke cut, signed usage receipts | Target | Covered by D1, D7, D17; any new wire byte beyond D7 is not covered (**pending decision**) |
| E7 | Router: peer choice, session affinity, local pre-emption, AC-power rule, private inventory exchange | Target | Covered by D1, D7, D17; any new wire byte or owner-sync kind beyond D7 is not covered (**pending decision**) |
| E8 | Peer-to-peer model fetch with Apache-2.0/MIT default share and flag-gated non-permissive licences | Target (**pending decision D15** via E5) | Covered by D7, D16; depends on E5 (**pending decision D15**) |

### Workstream F: `x0x` CLI as an agent runner for local models

| Unit | Target scope | Status | Decisions / gate |
|---|---|---|---|
| F0 | `fluers` embedding audit; `x0x ai env <harness>` targeting E3 gateway | Target | Covered by D1, D12, D14 |
| F1 | `x0x ai chat` on `fluers-core` against the E3 gateway | Target | Covered by D1, D12, D14 |
| F2 | Guarded profile (4–6 typed tools, grammar-enforced calls, rescue parsing, retry nudges, step limit, output truncation, typed envelope gate) | Target | Covered by D1, D12, D14 |
| F3 | Shell sandbox (macOS Seatbelt, Linux Landlock), approval sentinel (DM / second device), daemon-held credentials, hash-chained audit log | Target | Covered by D1, D14; hard security gate before F8; any new wire byte beyond D7 is not covered (**pending decision**) |
| F4 | Freehand profile with context/tok/s/serving-machine meter and self-pruned history file | Target | Covered by D1, D12, D14 |
| F5 | `x0x mcp` server protocol `2026-07-28` with compatibility window, opt-in tool groups, MCP client via `fluers-mcp` | Target | Covered by D12, D14 |
| F6 | Advisor over the mesh (local executor escalates bounded question to a stronger model on a granted machine through E) | Target | Covered by D1, D7, D12, D14 |
| F7 | ACP agent mode (`x0x ai acp`) | Target | Covered by D1, D12, D14 |
| F8 | Always-on wake (`x0x ai run --as <label>` via existing harness supervisor) and session sync across own machines | Target | Covered by D1, D12, D14; blocked until F3 lands; any new wire byte or owner-sync kind beyond D7 is not covered (**pending decision**) |
| F9 | Bake-off (profile by model on local tool suite and Terminal-Bench 4.1) setting signed catalogue defaults | Target | Covered by D16; manifest co-signatures **pending decision D10** |
