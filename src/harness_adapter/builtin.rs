//! Built-in CLI adapter profiles for x0x harness wakes.
//!
//! This module is the single static capability table for built-in CLI harnesses:
//! it encodes their verified same-owner flags, prompt transport, reply capture,
//! session marker env vars, and optional cross-owner text-only launch specs.

/// Verified cross-owner text-only launch specification for a built-in CLI.
///
/// Field-compatible with `ForeignTextOnlyCliSpec` in the harness supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ForeignTextOnlySpec {
    /// Flags passed to disable tools, MCP, slash commands, and persistent settings.
    pub tools_off_flags: &'static [&'static str],
    /// Auth / config environment variables forwarded from the daemon environment.
    pub auth_env_vars: &'static [&'static str],
    /// Optional environment variable pointing to an isolated `.cfg` directory in `temp_cwd`.
    pub config_dir_env: Option<&'static str>,
}

/// How a built-in profile passes the prompt to the child CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StaticPromptInput {
    /// Pass `<flag> <prompt>` as the final two argv elements.
    Argv {
        /// CLI flag preceding the prompt argument (e.g. `"-p"`).
        flag: &'static str,
    },
    /// Write prompt bytes to piped stdin, optionally appending a trailing argv token (e.g. `"-"`).
    Stdin {
        /// Optional trailing argv token indicating stdin input.
        trailing: Option<&'static str>,
    },
    /// Write prompt bytes to `<scratch>/prompt.txt` and pass `<flag> <path>`.
    File {
        /// CLI flag preceding the prompt file path (e.g. `"-f"`).
        flag: &'static str,
    },
}

/// How a built-in profile captures the child CLI's reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StaticReplySource {
    /// Capture trimmed UTF-8 stdout.
    Stdout,
    /// Capture from `<scratch>/reply.txt` passed via `<flag> <path>`.
    File {
        /// CLI flag specifying the output reply file path.
        flag: &'static str,
    },
}

/// Verification provenance for a harness profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verification {
    /// Flags were verified against the recorded CLI version and `--help` output.
    Verified {
        /// CLI version string verified against `help/*.version`.
        version: &'static str,
        /// Citation to the captured `--help` lines.
        help_citation: &'static str,
    },
    /// CLI was not installed locally; flags come from documentation only and require explicit opt-in.
    Unverified {
        /// Documentation URL describing the CLI flags.
        docs_url: &'static str,
    },
    /// Frozen legacy fallback profile (used for `cursor`).
    Legacy,
    /// Owner-written custom TOML profile.
    Custom,
}

/// Static definition of a built-in harness adapter profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BuiltinProfile {
    /// Canonical adapter name (e.g. `"claude"`, `"legacy"`).
    pub name: &'static str,
    /// Bare executable name (e.g. `"claude"`, `"cursor"`).
    pub bin: &'static str,
    /// Whether this profile may be inferred from `bin` when `adapter` is omitted.
    pub infer_from_bin: bool,
    /// Verification metadata for this profile.
    pub verification: Verification,
    /// Static subcommand tokens placed before mode flags (e.g. `["exec"]`).
    pub pre_args: &'static [&'static str],
    /// Static mode/lockdown flags used for same-owner wakes.
    pub same_owner_args: &'static [&'static str],
    /// Prompt transport configuration.
    pub prompt: StaticPromptInput,
    /// Reply capture configuration.
    pub reply: StaticReplySource,
    /// Session-marker environment variables stripped on same-owner wakes.
    pub session_marker_env: &'static [&'static str],
    /// Verified cross-owner text-only specification, if one exists.
    pub foreign_text_only: Option<ForeignTextOnlySpec>,
}

/// Closed table of all 10 built-in adapter profiles (`claude`, `gemini`, `grok`,
/// `agy`, `pi`, `omp`, `codex`, `droid`, `amp`, `legacy`).
pub(crate) static BUILTIN_PROFILES: &[BuiltinProfile] = &[
    // Lockdown: claude.help:151-154 (--permission-mode dontAsk), claude.help:81 (--disallowedTools),
    // claude.help:230 (--strict-mcp-config), claude.help:171 (-p); plus workdir .claude/settings.json.
    BuiltinProfile {
        name: "claude",
        bin: "claude",
        infer_from_bin: true,
        verification: Verification::Verified {
            version: "2.1.319",
            help_citation: "claude.help:1,7,80-81,143,151-154,171,213-223,226,230,255-258",
        },
        pre_args: &[],
        same_owner_args: &[
            "--permission-mode",
            "dontAsk",
            "--disallowedTools",
            "Bash,Edit,Write,NotebookEdit,WebFetch,WebSearch,Task,Agent",
            "--strict-mcp-config",
        ],
        prompt: StaticPromptInput::Argv { flag: "-p" },
        reply: StaticReplySource::Stdout,
        session_marker_env: &[
            "CLAUDECODE",
            "CLAUDE_CODE_ENTRYPOINT",
            "CLAUDE_CODE_SAFE_MODE",
            "CLAUDE_CODE_SIMPLE",
        ],
        foreign_text_only: Some(ForeignTextOnlySpec {
            tools_off_flags: &[
                "--safe-mode",
                "--setting-sources",
                "",
                "--tools",
                "",
                "--strict-mcp-config",
                "--disable-slash-commands",
                "--no-session-persistence",
                "--permission-mode",
                "plan",
            ],
            auth_env_vars: &[
                "ANTHROPIC_API_KEY",
                "CLAUDE_CODE_OAUTH_TOKEN",
                "ANTHROPIC_AUTH_TOKEN",
                "CLAUDE_CONFIG_DIR",
            ],
            config_dir_env: None,
        }),
    },
    // Lockdown: gemini.help:25 (--approval-mode default pins deny-on-ask in headless -p mode against
    // a user settings.json that sets yolo or auto_edit; --approval-mode plan is avoided because
    // plan mode can auto-exit to yolo in headless mode and is unverified headless), gemini.help:19 (-p).
    // No verified CLI flag safely disables web/MCP/extensions (--allowed-mcp-server-names and
    // --extensions at gemini.help:30,32 are yargs [array] flags without documented empty-list syntax).
    BuiltinProfile {
        name: "gemini",
        bin: "gemini",
        infer_from_bin: true,
        verification: Verification::Verified {
            version: "0.46.0",
            help_citation: "gemini.help:19,25",
        },
        pre_args: &[],
        same_owner_args: &["--approval-mode", "default"],
        prompt: StaticPromptInput::Argv { flag: "-p" },
        reply: StaticReplySource::Stdout,
        session_marker_env: &[],
        foreign_text_only: None,
    },
    // Lockdown: grok.help:102-105 (--permission-mode dontAsk), grok.help:37 (--disable-web-search),
    // grok.help:82 (--no-subagents), grok.help:40 (--disallowed-tools), grok.help:34 (--deny),
    // grok.help:67 (--max-turns), grok.help:99 (-p); plus workdir .grok/config.toml.
    BuiltinProfile {
        name: "grok",
        bin: "grok",
        infer_from_bin: true,
        verification: Verification::Verified {
            version: "1.0.3",
            help_citation: "grok.help:34,37,40,67,82,88-99,102-105",
        },
        pre_args: &[],
        same_owner_args: &[
            "--permission-mode",
            "dontAsk",
            "--disable-web-search",
            "--no-subagents",
            "--disallowed-tools",
            "run_terminal_command,search_replace,web_search,web_fetch,Agent",
            "--deny",
            "Bash",
            "--deny",
            "Edit",
            "--deny",
            "Write",
            "--deny",
            "WebFetch",
            "--deny",
            "WebSearch",
            "--deny",
            "MCPTool",
            "--max-turns",
            "8",
        ],
        prompt: StaticPromptInput::Argv { flag: "-p" },
        reply: StaticReplySource::Stdout,
        session_marker_env: &["GROK_HOOK_EVENT"],
        foreign_text_only: None,
    },
    // Lockdown: agy.help:8 (--disable-slash-commands), agy.help:19-21 (-p, default text output);
    // no verified lockdown flag for tools/shell/edit; mode plan unverified headless (and no verified
    // CLI flag disables web or MCP tools, agy.help:1-50).
    BuiltinProfile {
        name: "agy",
        bin: "agy",
        infer_from_bin: true,
        verification: Verification::Verified {
            version: "1.5.32",
            help_citation: "agy.help:8,19-21",
        },
        pre_args: &[],
        same_owner_args: &["--disable-slash-commands"],
        prompt: StaticPromptInput::Argv { flag: "-p" },
        reply: StaticReplySource::Stdout,
        session_marker_env: &[],
        foreign_text_only: None,
    },
    // Lockdown: pi.help:22 (--mode text), pi.help:30 (--no-session), pi.help:54 (--no-approve),
    // pi.help:55 (--offline), pi.help:36-37,109,164-171 (--tools read,grep,find,ls read-only allowlist),
    // pi.help:23 (-p).
    BuiltinProfile {
        name: "pi",
        bin: "pi",
        infer_from_bin: true,
        verification: Verification::Verified {
            version: "0.80.3",
            help_citation: "pi.help:5,22-23,30,36-37,54-55,109,164-171",
        },
        pre_args: &[],
        same_owner_args: &[
            "--mode",
            "text",
            "--no-session",
            "--no-approve",
            "--offline",
            "--tools",
            "read,grep,find,ls",
        ],
        prompt: StaticPromptInput::Argv { flag: "-p" },
        reply: StaticReplySource::Stdout,
        session_marker_env: &[],
        foreign_text_only: None,
    },
    // Lockdown: omp.help:31 (--mode=text), omp.help:43 (--no-session), omp.help:68 (--no-title),
    // omp.help:49 (--no-lsp), omp.help:45 (--no-tools -> only --tools, no MCP/LSP/extensions),
    // omp.help:51,250-256 (--tools=read,grep,glob read-only allowlist), omp.help:34 (-p).
    BuiltinProfile {
        name: "omp",
        bin: "omp",
        infer_from_bin: true,
        verification: Verification::Verified {
            version: "19.6.1",
            help_citation: "omp.help:7,31,34,43,45,49,51,68,250-256",
        },
        pre_args: &[],
        same_owner_args: &[
            "--mode=text",
            "--no-session",
            "--no-title",
            "--no-lsp",
            "--no-tools",
            "--tools=read,grep,glob",
        ],
        prompt: StaticPromptInput::Argv { flag: "-p" },
        reply: StaticReplySource::Stdout,
        session_marker_env: &[],
        // Cross-owner text-only (#2382), verified against omp 19.6.1 with a local
        // mock model endpoint: `--no-tools` alone offered the model no tools
        // (default: read, bash, edit, eval, glob, grep, task, wait, todo,
        // web_search, write), also with HOME/cwd extensions and a config
        // tools.enabled list. `--no-tools` still sent a planted
        // `~/.omp/agent/AGENTS.md` to the model, so `--no-context-files`,
        // `--no-skills` and `--no-rules` are added (omp.help:61,65,66).
        // Credentials are read from `HOME/.omp`; HOME is in the base env.
        foreign_text_only: Some(ForeignTextOnlySpec {
            tools_off_flags: &[
                "--mode=text",
                "--no-session",
                "--no-title",
                "--no-lsp",
                "--no-tools",
                "--no-skills",
                "--no-rules",
                "--no-context-files",
            ],
            auth_env_vars: &[],
            config_dir_env: None,
        }),
    },
    // Lockdown: codex.help:10 (exec), codex-exec.help:53-56 (--sandbox read-only),
    // codex-exec.help:81 (--skip-git-repo-check), codex-exec.help:84 (--ephemeral),
    // codex-exec.help:96-100 (--color never), codex-exec.help:105 (--output-last-message),
    // codex-exec.help:13-16 (stdin '-'). No verified CLI flag disables MCP while keeping user model config.
    BuiltinProfile {
        name: "codex",
        bin: "codex",
        infer_from_bin: true,
        verification: Verification::Verified {
            version: "0.159.2",
            help_citation: "codex.help:10; codex-exec.help:3,13-16,53-56,81,84,96-100,105",
        },
        pre_args: &["exec"],
        same_owner_args: &[
            "--sandbox",
            "read-only",
            "--skip-git-repo-check",
            "--ephemeral",
            "--color",
            "never",
        ],
        prompt: StaticPromptInput::Stdin {
            trailing: Some("-"),
        },
        reply: StaticReplySource::File {
            flag: "--output-last-message",
        },
        session_marker_env: &[],
        foreign_text_only: None,
    },
    // Lockdown: droid.help:11 (exec), droid-exec.help:24-35 (default is read-only mode),
    // droid-exec.help:9 (--output-format text), droid-exec.help:18,128 (--disabled-tools execute-cli),
    // droid-exec.help:11 (-f). No verified CLI flag disables web or MCP tools.
    BuiltinProfile {
        name: "droid",
        bin: "droid",
        infer_from_bin: true,
        verification: Verification::Verified {
            version: "0.53.0",
            help_citation: "droid.help:11; droid-exec.help:9,11,18,24-35,128",
        },
        pre_args: &["exec"],
        same_owner_args: &["--output-format", "text", "--disabled-tools", "execute-cli"],
        prompt: StaticPromptInput::File { flag: "-f" },
        reply: StaticReplySource::Stdout,
        session_marker_env: &[],
        foreign_text_only: None,
    },
    // Lockdown: no verified CLI lockdown flag — amp is not installed locally and docs state
    // "Amp does not ask for approval before running tools" (amp.docs.md:10-26,649,723-725);
    // never inferred from bin and requires explicit adapter = "amp".
    BuiltinProfile {
        name: "amp",
        bin: "amp",
        infer_from_bin: false,
        verification: Verification::Unverified {
            docs_url: "https://ampcode.com/docs/markdown/cli/execute-mode",
        },
        pre_args: &[],
        same_owner_args: &["-x"],
        prompt: StaticPromptInput::Stdin { trailing: None },
        reply: StaticReplySource::Stdout,
        session_marker_env: &[],
        foreign_text_only: None,
    },
    // Lockdown: no verified CLI lockdown flag (frozen legacy fallback for cursor; no cursor.help captured).
    BuiltinProfile {
        name: "legacy",
        bin: "cursor",
        infer_from_bin: true,
        verification: Verification::Legacy,
        pre_args: &[],
        same_owner_args: &[],
        prompt: StaticPromptInput::Argv { flag: "-p" },
        reply: StaticReplySource::Stdout,
        session_marker_env: &[],
        foreign_text_only: None,
    },
];

pub(crate) use x0x_api::harness::{builtin_bins_display, is_builtin_bin_exact};

/// Looks up a built-in profile by canonical adapter `name`.
pub(crate) fn find_builtin(name: &str) -> Option<&'static BuiltinProfile> {
    BUILTIN_PROFILES.iter().find(|p| p.name == name)
}

/// Infers the built-in profile for a bare `bin` name when `infer_from_bin` is true.
///
/// Unverified profiles (such as `amp`) have `infer_from_bin == false` and are never inferred.
pub(crate) fn infer_builtin_for_bin(bin: &str) -> Option<&'static BuiltinProfile> {
    let name = x0x_api::harness::infer_adapter_for_bin(bin)?;
    find_builtin(name).filter(|p| p.infer_from_bin && p.bin == bin)
}

/// Returns whether `name` matches any built-in adapter profile name.
pub(crate) fn is_builtin_name(name: &str) -> bool {
    BUILTIN_PROFILES.iter().any(|p| p.name == name)
}

/// Returns whether `bin` matches any built-in executable name (case-insensitive).
pub(crate) fn is_builtin_bin(bin: &str) -> bool {
    x0x_api::harness::ALLOWED_HARNESS_BINS
        .iter()
        .any(|b| b.eq_ignore_ascii_case(bin))
}

/// Returns the deduplicated union of `session_marker_env` across all built-in profiles.
pub(crate) fn all_builtin_session_markers() -> Vec<&'static str> {
    let mut markers = Vec::new();
    for profile in BUILTIN_PROFILES {
        for &marker in profile.session_marker_env {
            if !markers.contains(&marker) {
                markers.push(marker);
            }
        }
    }
    markers
}

/// Returns the deduplicated union of `auth_env_vars` across all built-in foreign specs.
pub(crate) fn all_builtin_auth_env_vars() -> Vec<&'static str> {
    let mut vars = Vec::new();
    for profile in BUILTIN_PROFILES {
        if let Some(spec) = profile.foreign_text_only {
            for &var in spec.auth_env_vars {
                if !vars.contains(&var) {
                    vars.push(var);
                }
            }
        }
    }
    vars
}

/// Looks up the cross-owner text-only spec for an inferred built-in `bin` name.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn foreign_text_only_spec_for_bin(bin: &str) -> Option<ForeignTextOnlySpec> {
    infer_builtin_for_bin(bin).and_then(|p| p.foreign_text_only)
}

#[cfg(test)]
mod integrations_profile_sync {
    use super::*;
    use crate::cli::commands::integrations::TOOLS;

    #[test]
    fn integrations_tools_map_to_existing_builtin_profiles() {
        let mut seen_profiles = Vec::new();
        for tool in TOOLS {
            let profile = find_builtin(tool.adapter_profile).unwrap_or_else(|| {
                panic!(
                    "missing builtin profile {:?} for tool {:?}",
                    tool.adapter_profile, tool.id
                )
            });
            assert_eq!(tool.bin, profile.bin, "bin mismatch for tool {:?}", tool.id);
            assert!(
                !seen_profiles.contains(&tool.adapter_profile),
                "duplicate adapter_profile {:?}",
                tool.adapter_profile
            );
            seen_profiles.push(tool.adapter_profile);
        }
    }
}
