//! Generic CLI harness adapter core (`x0x::harness_adapter`).
//!
//! Turns built-in or owner-configured custom CLI profiles plus wake context into
//! pure [`LaunchPlan`]s and extracts replies without spawning processes directly.

#[allow(unused_imports)]
pub(crate) use x0x_api::acp;
#[allow(dead_code)]
pub(crate) mod acp_runner;
pub(crate) mod builtin;
pub(crate) mod custom;
pub(crate) mod env;
pub(crate) mod plan;
pub(crate) mod reply;
#[cfg(test)]
mod tests;
pub(crate) mod version;
pub(crate) mod windows_shim;

use std::path::{Path, PathBuf};

use thiserror::Error;
use x0x_api::harness::ForeignWakeProfile;

pub(crate) use builtin::{
    find_builtin, infer_builtin_for_bin, BuiltinProfile, ForeignTextOnlySpec, StaticPromptInput,
    StaticReplySource, Verification,
};
#[allow(unused_imports)]
pub(crate) use builtin::{foreign_text_only_spec_for_bin, BUILTIN_PROFILES};
#[allow(unused_imports)]
pub(crate) use custom::{load_custom_profile, CustomProfile, CustomProfileError};
#[allow(unused_imports)]
pub(crate) use env::EnvPlan;
pub(crate) use plan::{plan_launch, LaunchPlan, PlanError, PromptInput, WakeInputs, WakeIsolation};
pub(crate) use reply::{extract_reply, read_reply_file, ReplyError, ReplySource};
pub(crate) use version::{verify_foreign_cli_version, VersionCheckError};

/// Borrowed view of a `LocalHarnessEntry`.
///
/// PR A adds `impl From<&LocalHarnessEntry>` in `harness_supervisor.rs` and
/// constructs this via `AdapterEntry::from(&entry)` (passing `adapter: None`
/// until H2 adds `adapter: Option<String>` to `LocalHarnessEntry`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct AdapterEntry<'a> {
    /// Harness label.
    #[allow(dead_code)]
    pub label: &'a str,
    /// Bare executable name.
    pub bin: &'a str,
    /// Explicit adapter name, or `None` to infer from `bin`.
    pub adapter: Option<&'a str>,
    /// Whether foreign wakes are enabled on this entry.
    pub allow_foreign_wake: bool,
    /// Cross-owner profile policy (`Off` | `TextOnly`).
    pub foreign_wake_profile: ForeignWakeProfile,
}

/// Refusal reason returned by [`cross_owner_gate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CrossOwnerRefusal {
    /// `allow_foreign_wake == false` or `foreign_wake_profile == ForeignWakeProfile::Off`.
    ProfileOff,
    /// No verified text-only spec: non-claude built-ins, `amp`, `custom`, `legacy`,
    /// unknown adapters/bins, or adapter/bin mismatch.
    UnsupportedCli,
}

impl CrossOwnerRefusal {
    /// Existing supervisor audit outcome string (`"refused_profile_off"` or `"refused_unsupported_cli"`).
    pub fn audit_outcome(self) -> &'static str {
        match self {
            Self::ProfileOff => "refused_profile_off",
            Self::UnsupportedCli => "refused_unsupported_cli",
        }
    }
}

/// Zero-sized capability witness proving the foreign sender has passed authorization.
///
/// Only `authorize_foreign_wake_in_state` (on its success path) may construct this
/// witness before calling [`cross_owner_gate`].
#[derive(Debug)]
pub(crate) struct AuthorizedForeignSender {
    _p: (),
}

impl AuthorizedForeignSender {
    /// Constructs the gate witness; only `authorize_foreign_wake_in_state` calls this.
    #[doc(hidden)]
    pub(crate) fn new_unchecked_for_supervisor() -> Self {
        Self { _p: () }
    }
}

/// THE single runtime cross-owner gate, shared by DM and group wakes.
///
/// Pure: performs no I/O and never reads custom profile files (custom profiles
/// always refuse cross-owner wakes). Call only after `authorize_foreign_wake_in_state()`
/// has allowed the sender and produced an [`AuthorizedForeignSender`] witness.
pub(crate) fn cross_owner_gate(
    entry: &AdapterEntry<'_>,
    _auth: &AuthorizedForeignSender,
) -> Result<ForeignTextOnlySpec, CrossOwnerRefusal> {
    if !entry.allow_foreign_wake {
        return Err(CrossOwnerRefusal::ProfileOff);
    }
    match entry.foreign_wake_profile {
        ForeignWakeProfile::TextOnly => {}
        ForeignWakeProfile::Off => return Err(CrossOwnerRefusal::ProfileOff),
    }

    match entry.adapter.filter(|name| !name.is_empty()) {
        Some(name) => {
            let Some(profile) = find_builtin(name) else {
                return Err(CrossOwnerRefusal::UnsupportedCli);
            };
            if profile.bin != entry.bin {
                return Err(CrossOwnerRefusal::UnsupportedCli);
            }
            profile
                .foreign_text_only
                .ok_or(CrossOwnerRefusal::UnsupportedCli)
        }
        None => infer_builtin_for_bin(entry.bin)
            .and_then(|profile| profile.foreign_text_only)
            .ok_or(CrossOwnerRefusal::UnsupportedCli),
    }
}

/// Adapter name for audit rows (`"claude"`, `"legacy"`, custom name, or `"unknown"`).
pub(crate) fn adapter_name<'a>(entry: &AdapterEntry<'a>) -> &'a str {
    if let Some(name) = entry.adapter.filter(|s| !s.is_empty()) {
        return name;
    }
    infer_builtin_for_bin(entry.bin).map_or("unknown", |profile| profile.name)
}

/// Enrol-time cross-owner default policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnrolDefault {
    /// Each adapter gets its [`x0x_api::harness::cross_owner_default`].
    PerAdapter,
    /// Only `"claude"` defaults to `(true, TextOnly)`.
    #[cfg_attr(not(test), allow(dead_code))]
    OnlyClaude,
}

/// Enrol default policy used by the daemon.
pub(crate) const CROSS_OWNER_ENROL_DEFAULT: EnrolDefault = EnrolDefault::PerAdapter;

/// Enrol-time cross-owner default `(allow_foreign_wake, foreign_wake_profile)` for `adapter`.
pub(crate) fn default_cross_owner(adapter: &str) -> (bool, ForeignWakeProfile) {
    default_cross_owner_with(adapter, CROSS_OWNER_ENROL_DEFAULT)
}

/// Computes the enrol-time cross-owner default under an explicit [`EnrolDefault`] policy.
pub(crate) fn default_cross_owner_with(
    adapter: &str,
    policy: EnrolDefault,
) -> (bool, ForeignWakeProfile) {
    let (default_on, profile) = x0x_api::harness::cross_owner_default(adapter);
    match policy {
        EnrolDefault::PerAdapter => (default_on, profile),
        EnrolDefault::OnlyClaude if adapter == "claude" && default_on => (true, profile),
        EnrolDefault::OnlyClaude => (false, ForeignWakeProfile::Off),
    }
}

/// Resolved built-in or custom adapter profile ready for [`plan_launch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedProfile {
    /// Canonical adapter name.
    pub name: String,
    /// Expected bare binary name.
    pub bin: String,
    /// Explicit validated executable path (only set for custom profiles).
    pub custom_bin_path: Option<PathBuf>,
    /// Verification provenance.
    pub verification: Verification,
    /// Static subcommand tokens prepended before mode flags.
    pub pre_args: Vec<String>,
    /// Static flags passed on same-owner wakes.
    pub same_owner_args: Vec<String>,
    /// Prompt transport configuration.
    pub prompt: PromptInput,
    /// Reply capture configuration.
    pub reply: ReplySource,
    /// Session-marker environment variables stripped on same-owner wakes.
    pub session_marker_env: Vec<String>,
    /// Verified cross-owner text-only spec (always `None` for custom/legacy/unverified).
    pub foreign_text_only: Option<ForeignTextOnlySpec>,
}

impl ResolvedProfile {
    /// Constructs a [`ResolvedProfile`] from a static [`BuiltinProfile`].
    pub(crate) fn from_builtin(profile: &BuiltinProfile) -> Self {
        let prompt = match profile.prompt {
            StaticPromptInput::Argv { flag } => PromptInput::Argv {
                flag: flag.to_string(),
            },
            StaticPromptInput::Stdin { trailing } => PromptInput::Stdin {
                trailing: trailing.map(str::to_string),
            },
            StaticPromptInput::File { flag } => PromptInput::File {
                flag: flag.to_string(),
            },
        };
        let reply = match profile.reply {
            StaticReplySource::Stdout => ReplySource::Stdout,
            StaticReplySource::File { flag } => ReplySource::File {
                flag: flag.to_string(),
            },
        };
        Self {
            name: profile.name.to_string(),
            bin: profile.bin.to_string(),
            custom_bin_path: None,
            verification: profile.verification,
            pre_args: profile.pre_args.iter().map(|s| (*s).to_string()).collect(),
            same_owner_args: profile
                .same_owner_args
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            prompt,
            reply,
            session_marker_env: profile
                .session_marker_env
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            foreign_text_only: profile.foreign_text_only,
        }
    }

    /// Constructs a [`ResolvedProfile`] from a validated [`CustomProfile`].
    pub(crate) fn from_custom(profile: CustomProfile) -> Self {
        Self {
            name: profile.name,
            bin: profile.bin,
            custom_bin_path: Some(profile.bin_path),
            verification: Verification::Custom,
            pre_args: profile.pre_args,
            same_owner_args: profile.same_owner_args,
            prompt: profile.prompt,
            reply: profile.reply,
            session_marker_env: profile.session_marker_env,
            foreign_text_only: None,
        }
    }

    /// Returns whether this profile requires a per-wake scratch directory.
    pub(crate) fn needs_scratch(&self) -> bool {
        matches!(self.prompt, PromptInput::File { .. })
            || matches!(self.reply, ReplySource::File { .. })
    }

    /// Returns whether this profile is verified against captured CLI help output.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_verified(&self) -> bool {
        matches!(self.verification, Verification::Verified { .. })
    }
}

/// Errors produced when resolving an [`AdapterEntry`] to a [`ResolvedProfile`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum AdapterError {
    /// Explicit adapter expects a different binary name than the entry specifies.
    #[error("adapter {adapter:?} expects bin {expected_bin:?}, got {actual_bin:?}")]
    AdapterBinMismatch {
        /// Adapter name.
        adapter: String,
        /// Binary required by the adapter.
        expected_bin: String,
        /// Binary configured on the entry.
        actual_bin: String,
    },
    /// Unverified built-in binary (such as `amp`) cannot be inferred without an explicit adapter.
    #[error("bin {bin:?} is unverified and requires an explicit adapter")]
    UnverifiedRequiresExplicitAdapter {
        /// Bare executable name.
        bin: String,
    },
    /// Binary name is not in the built-in adapter table.
    #[error("unsupported harness binary {0:?}")]
    UnsupportedBin(String),
    /// Explicit adapter name was not found in built-ins and no `data_dir` was provided for custom lookup.
    #[error("unknown harness adapter {0:?}")]
    UnknownAdapter(String),
    /// Custom profile failed loading or validation.
    #[error(transparent)]
    CustomProfile(#[from] CustomProfileError),
}

impl AdapterError {
    /// Audit outcome string recorded when profile resolution refuses a wake.
    pub fn audit_outcome(&self) -> &'static str {
        match self {
            Self::CustomProfile(CustomProfileError::NotFound(_))
            | Self::AdapterBinMismatch { .. }
            | Self::UnverifiedRequiresExplicitAdapter { .. }
            | Self::UnsupportedBin(_)
            | Self::UnknownAdapter(_) => "refused_unsupported_cli",
            Self::CustomProfile(_) => "refused_invalid_custom_profile",
        }
    }
}

/// Resolves an [`AdapterEntry`] to a [`ResolvedProfile`], re-reading and validating custom TOML
/// profiles on each call (never cached).
pub(crate) fn resolve_profile(
    entry: &AdapterEntry<'_>,
    data_dir: Option<&Path>,
) -> Result<ResolvedProfile, AdapterError> {
    if let Some(name) = entry.adapter.filter(|s| !s.is_empty()) {
        if let Some(builtin) = find_builtin(name) {
            if builtin.bin != entry.bin {
                return Err(AdapterError::AdapterBinMismatch {
                    adapter: name.to_string(),
                    expected_bin: builtin.bin.to_string(),
                    actual_bin: entry.bin.to_string(),
                });
            }
            return Ok(ResolvedProfile::from_builtin(builtin));
        }

        let Some(dir) = data_dir else {
            return Err(AdapterError::UnknownAdapter(name.to_string()));
        };
        let custom = load_custom_profile(dir, name)?;
        if custom.bin != entry.bin {
            return Err(AdapterError::AdapterBinMismatch {
                adapter: name.to_string(),
                expected_bin: custom.bin,
                actual_bin: entry.bin.to_string(),
            });
        }
        return Ok(ResolvedProfile::from_custom(custom));
    }

    if let Some(builtin) = infer_builtin_for_bin(entry.bin) {
        return Ok(ResolvedProfile::from_builtin(builtin));
    }
    if builtin::is_builtin_bin_exact(entry.bin) {
        return Err(AdapterError::UnverifiedRequiresExplicitAdapter {
            bin: entry.bin.to_string(),
        });
    }
    Err(AdapterError::UnsupportedBin(entry.bin.to_string()))
}
