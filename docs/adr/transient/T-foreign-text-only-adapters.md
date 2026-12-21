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
2. Add verified, version-pinned cross-owner text-only specs for:
   - `grok` (`1.0.3`): isolated `HOME`/`XDG_CONFIG_HOME`/`GROK_HOME`, generated `config.toml` disabling auto-update, leader mode, telemetry, LSP, indexing, remote fetch, and `load_envrc`, plus `--permission-mode dontAsk --disable-web-search --no-subagents --no-memory --no-plan --output-format plain --max-turns 1 --verbatim --tools ""`, explicit `--disallowed-tools`, and `--deny` rules.
   - `pi` (`0.80.3`): isolated `HOME`/`XDG_CONFIG_HOME`/`PI_CODING_AGENT_DIR`, generated empty `settings.json`, plus `--mode text --no-session --no-tools --no-extensions --no-skills --no-prompt-templates --no-themes --no-context-files --no-approve --offline`.
   - `omp` (`19.6.1`): isolated `HOME`/`XDG_CONFIG_HOME`/`PI_CODING_AGENT_DIR`, generated minimal `config.yml`, plus `--mode=text --no-session --no-title --no-tools --no-lsp --no-pty --no-extensions --no-skills --no-rules --no-context-files --no-prewalk --no-judge --no-spotlight --offline`.
3. Leave `claude` unchanged (no `HOME` override, no version pin, identical flags/auth env).
4. Keep `gemini` (`0.46.0`), `agy` (verified version updated `1.5.32 -> 1.6.1`), `codex` (`0.159.2`), `droid` (`0.53.0`), `amp` (unverified), and `legacy` (`cursor`, frozen) at `foreign_text_only: None` because none provides a verified way to disable all tools/settings/sessions with allowed env-based auth:
   - `gemini`: `Storage.getSystemPoliciesDir()` has no env override and loads at `ADMIN_POLICY_TIER` (`5.x`), overriding `--policy` (`USER_POLICY_TIER`, `4.999`) while causing `--admin-policy` to be ignored when system policies exist; headless `-p` executes `handleAtCommand` -> `ReadManyFilesTool` directly on mid-prompt `@<path>` tokens, bypassing both `ToolRegistry` (`tools.core: []`) and `PolicyEngine`; and `gemini 0.46.0` lacks `--no-tools` / `--disable-slash-commands` / `--no-session` CLI flags.
   - `agy`: no documented `--no-tools` or session-persistence disable flag; `--settings` schema undocumented; local account store auth.
   - `codex`: `codex exec` lacks `--no-tools` / empty tool allowlist; `--sandbox read-only` allows reading host files outside `temp_cwd`.
   - `droid`: model-specific denylist only (`--disabled-tools`), no flag to disable MCP/plugins/hooks/sessions, and `FACTORY_API_KEY` is in `NEVER_PASS_EXACT`.
5. Run a runtime `<bin> --version` probe inside a separate empty `0700` temp directory with a cleared environment before spawning any version-pinned cross-owner wake; fail closed with audit outcome `refused_version_mismatch` and `foreign_wake_unsupported` on error, timeout, non-zero exit, or version mismatch.
6. Update `x0x_api::harness::FOREIGN_TEXT_ONLY_ADAPTERS` and `FOREIGN_WAKE_SUPPORTED_BINS` to `["claude", "grok", "pi", "omp"]`. Existing persisted `harnesses.json` entries keep their stored `allow_foreign_wake` / `foreign_wake_profile` values and are never widened on upgrade.

## Wire Format & Compatibility Analysis

- **Wire change:** None (local-only daemon/CLI change).
- **Protocol version change:** None.
- **Capability bits used:** None (bit 30 remains reserved and untouched).
- **Backward compatibility (old <-> new peers):** Fully compatible in both directions because no wire envelope, DM payload, sync message, or capability advertisement changes.
- **Upgrade compatibility (local state):** Existing `harnesses.json` entries retain their stored `allow_foreign_wake` / `foreign_wake_profile` values. Only new enrols apply the default-ON `text_only` policy for `grok`, `pi`, and `omp`.

## Consequences

- Cross-owner push/wake works out of the box for newly enrolled `claude`, `grok`, `pi`, and `omp` harnesses running the verified CLI versions.
- Upgrading a pinned CLI version causes cross-owner wakes to fail closed until its flags and `--help` output are re-verified.
- Users whose `omp` on `PATH` is a wrapper referencing `$HOME/.bun/bin/omp` must enrol with `--bin-path ~/.bun/bin/omp` so the isolated `HOME` does not break wrapper exec.

## Validation

- Unit tests: golden argv/env/config materialization vectors for `grok`, `pi`, `omp`; `claude` golden vector unchanged; `never_pass_list` checks `auth_env_vars`, `config_dir_env`, and `config_file_env`; symlink/existing-file refusal in `prepare_config_dir`; `version_output_matches` and `verify_foreign_cli_version` unit tests.
- Supervisor tests: matching version pin succeeds with isolated `HOME`/`XDG_CONFIG_HOME`/config dir and tools-off flags; mismatched version pin fails closed without spawning and emits `refused_version_mismatch`.
- Real `--help` / `--version` captures and unknown-flag fail-closed checks recorded in `~/x0x-review/v067-wire/12b-help/`.
