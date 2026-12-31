#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

//! Shared REST API registry, constants, and pure validators for x0x.

/// Zero-config ACP Registry and `acp-stdio` protocol types.
pub mod acp;

/// Shared local-model catalogue and `models.lock` types and validators.
pub mod ai_catalogue;

/// Built-in local-model catalogue, `models.lock` IO, and streaming file verification.
pub mod ai_store;

/// OpenAI- and Anthropic-shaped `/v1` inference gateway types and validators.
pub mod ai_openai;

/// Shared API endpoint registry consumed by both x0xd and the x0x CLI.
pub mod api;

/// The x0x Constitution — The Four Laws of Intelligent Coexistence — embedded at compile time.
pub mod constitution;

/// Pure daemon data-dir and instance-name helpers shared by x0xd and the x0x CLI.
pub mod daemon_paths;

/// Pure exact-agent filter parser for DM digest diagnostics.
pub mod dm_digest_diagnostics;

/// Actionable hint strings for `POST /direct/send` `403 recipient_rejected` responses.
pub mod dm_hints;

/// Shared harness binary allowlist and path validation helpers.
pub mod harness;

/// Shared local harness wake notification formatting, gating, and JSONL wake log helpers.
pub mod harness_wakes;

/// Per-harness locked-down working directories for headless wakes.
pub mod harness_workdir;

/// Shared `/health` detail redaction rules.
pub mod health_verdict;

/// Local API socket/named-pipe endpoint derivation, directory policy, and peer checks.
pub mod local_endpoint;

/// Pure DNS-label and `[agent:|machine:]<label>.<owner>` name parser and error types.
pub mod names;

/// Pure onboarding card file-name validator.
pub mod onboard;

/// Shared foreign-owner quarantine report and hook boundary for CLI and core.
pub mod owner_quarantine;

/// Shared companion plugin configuration, registry lockfile, and path helpers.
pub mod plugins;

/// The `x0xd service --version` probe line shared by x0xd and the x0x CLI.
pub mod service_contract;

/// Shared UTC RFC 3339 millisecond timestamp formatting and parsing.
pub mod timestamp;
