# T-foreign-text-only-adapters: version-pinned cross-owner text-only adapters

- **Status:** Proposed
- **Target slot:** A03
- **Date:** 2026-12-21
- **Decision owners:** David Irvine
- **Reviewers:** Pending (two exact-head reviews)
- **Supersedes:** none
- **Superseded by:** none
- **Related:** Task 12b (v0.67 item 1.2b / push-wake audit §1.2 Gap B), `docs/harness-adapters.md`, `docs/harness-dm-wake.md`

## Context

In `BUILTIN_PROFILES` (`src/harness_adapter/builtin.rs`), only `claude` previously carried a `ForeignTextOnlySpec`. Cross-owner wakes to `gemini`, `grok`, `agy`, `pi`, `omp`, `codex`, `droid`, `amp`, and `legacy` all failed closed with `refused_unsupported_cli` / `foreign_wake_unsupported`, leaving cross-owner messages unread until polled.

## Decision Drivers

- Remove the `claude`-only bottleneck for cross-owner push/wake without weakening isolation.
- Fail closed on version drift, missing/broken isolation config, symlinked config paths, or unsupported CLIs.
- Keep `claude`'s existing cross-owner spec unchanged.
- Introduce zero wire-format, protocol-version, or capability-bit changes.

## Decision

1. Extend `ForeignTextOnlySpec` (local-only Rust struct) with `isolate_home`, `config_files`, `config_path_flags`, `config_file_env`, and `version_pin`.
2. Add a verified, version-pinned cross-owner text-only spec for `pi` (`0.80.3`): isolated `HOME`/`XDG_CONFIG_HOME`/`PI_CODING_AGENT_DIR`, generated empty `settings.json`, plus `--mode text --no-session --no-tools --no-extensions --no-skills --no-prompt-templates --no-themes --no-context-files --no-approve --offline`.
3. Leave the `claude` spec unchanged (no `HOME` override, no version pin, identical flags/auth env). Write every `@` in an untrusted body as `&#64;` for all adapters: a live probe of `claude` 2.1.354 with the shipped locked-down flags put the contents of an `@/abs/path` mention into the model request, although the tool list was empty. With the escape, neither `claude` nor `pi` sends the file contents.
4. Keep `grok` (`1.0.3`), `omp` (`19.6.1`), `gemini` (`0.46.0`), `agy` (verified version updated `1.5.32 -> 1.6.1`), `codex` (`0.159.2`), `droid` (`0.53.0`), `amp` (unverified), and `legacy` (`cursor`, frozen) at `foreign_text_only: None` because none provides a verified way to disable all tools/settings/sessions with allowed env-based auth:
   - `grok`: in a live probe of the locked-down invocation, `--tools ""` still offered the model 15 tools (`write`, `monitor`, `use_tool` and others), and an `@/abs/path` mention in the message put the file contents into the prompt.
   - `omp`: in a live probe, `--no-tools` offered no tools, but an `@/abs/path` mention still put the file contents into the prompt.
   - `gemini`: `Storage.getSystemPoliciesDir()` has no env override and loads at `ADMIN_POLICY_TIER` (`5.x`), overriding `--policy` (`USER_POLICY_TIER`, `4.999`) while causing `--admin-policy` to be ignored when system policies exist; headless `-p` executes `handleAtCommand` -> `ReadManyFilesTool` directly on mid-prompt `@<path>` tokens, bypassing both `ToolRegistry` (`tools.core: []`) and `PolicyEngine`; and `gemini 0.46.0` lacks `--no-tools` / `--disable-slash-commands` / `--no-session` CLI flags.
   - `agy`: no documented `--no-tools` or session-persistence disable flag; `--settings` schema undocumented; local account store auth.
   - `codex`: `codex exec` lacks `--no-tools` / empty tool allowlist; `--sandbox read-only` allows reading host files outside `temp_cwd`.
   - `droid`: model-specific denylist only (`--disabled-tools`), no flag to disable MCP/plugins/hooks/sessions, and `FACTORY_API_KEY` is in `NEVER_PASS_EXACT`.
5. Run a runtime `<bin> --version` probe inside a separate empty `0700` temp directory with a cleared environment before spawning any version-pinned cross-owner wake; fail closed with `foreign_wake_unsupported` and audit outcome `refused_version_mismatch`, or `refused_version_probe_failed` when two probes give no version. Each new cause pushes one `harness.foreign_wake_blocked` event on `GET /events` and sets `foreign_wake_blocked` in `GET /owner/harnesses` until a check passes or the owner registers or removes the harness; clearing it pushes `harness.foreign_wake_unblocked`. The refused messages stay unread, are kept in the local wake state, and wake the harness again on the same signals or a daemon restart if they are still unread and under 15 minutes old. There is no retry timer.
6. Update `x0x_api::harness::FOREIGN_TEXT_ONLY_ADAPTERS` and `FOREIGN_WAKE_SUPPORTED_BINS` to `["claude", "pi"]`. Existing persisted `harnesses.json` entries keep their stored `allow_foreign_wake` / `foreign_wake_profile` values.

## Wire Format & Compatibility Analysis

- **Wire change:** None (local-only daemon/CLI change).
- **Protocol version change:** None.
- **Capability bits used:** None (bit 30 remains reserved and untouched).
- **Backward compatibility (old <-> new peers):** Fully compatible in both directions because no wire envelope, DM payload, sync message, or capability advertisement changes.
- **Upgrade compatibility (local state):** Existing `harnesses.json` entries retain their stored `allow_foreign_wake` / `foreign_wake_profile` values. The default-ON `text_only` policy for `pi` applies to a new enrol, and to an existing entry that is enrolled or registered again without explicit cross-owner fields. A stored `pi` entry that already has `allow_foreign_wake: true` and `text_only` (accepted before 0.65, refused at wake) starts to accept cross-owner wakes on upgrade.

## Consequences

- Cross-owner push/wake works for newly enrolled `claude` harnesses, and for `pi` at the verified version when the daemon environment holds a provider API key. A stored `pi` login is not visible to the isolated child.
- Upgrading a pinned CLI version causes cross-owner wakes to fail closed until its flags and `--help` output are re-verified.

## Validation

- Unit tests: exact argv, environment and config golden vector for `pi`; `claude` golden vector unchanged; never-pass checks for `auth_env_vars`, `config_dir_env` and `config_file_env`; symlink and existing-file refusal in `prepare_config_dir`; version check mismatch, probe failure, retry, timeout and leftover background process.
- Supervisor tests: an end-to-end `pi` wake with daemon secrets set leaks none of them and passes an `@/abs/path` body as escaped text; repeated version refusals never spawn the CLI, push one event per cause, and clear when the version is right again.
- Live probes of `claude`, `pi`, `grok` and `omp` with the exact argv, including an `@/abs/path` canary, are recorded in the pull request.

## Amendment (24 Dec 2026): `omp` opt-in

By David's ruling on #2795, `omp` (`19.6.1`) gets a version-pinned text-only spec, but new `omp` enrols stay `allow_foreign_wake: false` / `off`. This replaces the `omp` entry in Decision 4 and the adapter list in Decision 6. The `@/abs/path` finding still holds: x0x escapes `@`, and other `omp` prompt syntax is unchecked, so the owner must opt in. `HOME` is not isolated for `omp`, because it reads its login from `HOME/.omp`. The defaults of `claude` and `pi` do not change.

## Amendment (1 Jan 2027): #2382 live re-audit of remaining CLIs

A live re-audit against locally installed versions confirmed that all remaining built-in adapters (`codex` `0.159.2`, `grok` `1.0.122`, `agy` `1.6.7`, `gemini` `0.46.0`, `droid` `0.53.0`, `cursor` `3.25.6`, and unverified `amp`) still lack verifiable tool-free cross-owner flags and remain fail-closed (`foreign_text_only: None`):

- `codex` (`0.159.2`): even with `--sandbox read-only --strict-config --ignore-user-config --ignore-rules --ephemeral`, `-c agents.enabled=false`, and `--disable` on all tool features, the default model (`gpt-6.1-sol`) still injects `additional_tools` inside `input` (`functions.{exec, wait, request_user_input_async}`; without `-c agents.enabled=false`, `collaboration.{spawn_agent, ...}` is also active), and `gpt-5.5` still offers top-level `apply_patch`. `apply_patch` oracle-probes host files outside `temp_cwd` before failing the read-only write check. Only uncatalogued fallback models (e.g. `gpt-5.4`, which falls back with `Model metadata for 'gpt-5.4' not found`) dropped tools. `--ignore-user-config` also does not override `/etc/codex/{config,managed_config,requirements}.toml` or macOS `com.openai.codex` managed preferences, and the default `openai` provider only honours `CODEX_API_KEY` (not `OPENAI_API_KEY`).
- `grok` (`1.0.122`): `--tools "" --disable-web-search --no-subagents --no-memory --no-plan --verbatim --permission-mode dontAsk --max-turns 1` still offered 24 tools (`run_terminal_command`, `read_file`, `search_replace`, `write`, etc.), expanded `@/abs/path` canary files into the prompt even with `--verbatim`, and leaked `~/.grok/AGENTS.md`.
- `agy` (`1.6.7`): `--help` flags unchanged from `1.6.5` (no `--no-tools` or no-session-persistence flag).
- `cursor` (`3.25.6`): `cursor` is the Electron IDE wrapper; `cursor agent -p` has full write/shell tools and `--mode ask|plan` has no `--no-tools` or `--no-session` flag.
- `gemini` (`0.46.0`), `droid` (`0.53.0`), and `amp` (not installed): unchanged from Decision 4.
