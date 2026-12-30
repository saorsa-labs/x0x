use std::path::Path;

use serde::{Deserialize, Serialize};

/// Closed allowlist of bare harness executable names.
pub const ALLOWED_HARNESS_BINS: [&str; 10] = [
    "claude", "agy", "gemini", "grok", "codex", "cursor", "pi", "omp", "droid", "amp",
];

/// Directory name under `<data_dir>` holding custom TOML harness profiles.
pub const CUSTOM_PROFILES_DIR: &str = "harness-profiles";

/// Built-in adapters that have a verified, tested cross-owner text-only spec.
pub const FOREIGN_TEXT_ONLY_ADAPTERS: &[&str] = &["claude", "pi", "omp"];

/// Adapters whose new enrols get cross-owner text-only wake without asking.
///
/// `omp` has a verified spec but is not listed: its owner must opt in.
pub const FOREIGN_WAKE_DEFAULT_ON_ADAPTERS: &[&str] = &["claude", "pi"];

/// Default per-harness hourly wake cap.
pub const DEFAULT_MAX_WAKES_PER_HOUR: usize = 40;

/// Default per-harness daily wake cap.
pub const DEFAULT_MAX_WAKES_PER_DAY: usize = 200;

/// Default per-sender, per-harness hourly foreign wake cap.
pub const DEFAULT_MAX_FOREIGN_WAKES_PER_SENDER_HOUR: usize = 20;

/// Default per-sender, per-harness daily foreign wake cap.
pub const DEFAULT_MAX_FOREIGN_WAKES_PER_SENDER_DAY: usize = 100;

/// Default per-sender, per-target hourly same-owner pair wake cap.
pub const DEFAULT_MAX_SAME_OWNER_PAIR_WAKES_PER_HOUR: usize = 12;

/// Default per-sender, per-target daily same-owner pair wake cap.
pub const DEFAULT_MAX_SAME_OWNER_PAIR_WAKES_PER_DAY: usize = 60;

/// Maximum configurable hourly or daily wake cap accepted by CLI and REST.
pub const MAX_WAKE_BUDGET_CEILING: usize = 10_000;

/// Content type for #2469 owner-to-rider direct messages.
pub const OWNER_RIDER_DM_CONTENT_TYPE: &str = "application/x0x-owner-rider-dm+json";

/// Upper bound on granted named-group ids per rider token.
pub const RIDER_MAX_GROUPS: usize = 32;
/// Group-scoped file read.
pub const FILES_READ_SCOPE: &str = "files:read";
/// Group-scoped file write.
pub const FILES_WRITE_SCOPE: &str = "files:write";
/// Scoped rider contact list read.
pub const SCOPE_CONTACTS_READ: &str = "contacts:read";
/// Scoped rider contact block (lower-only, never raises trust).
pub const SCOPE_CONTACTS_BLOCK: &str = "contacts:block";
/// Complete allowlist of rider-token scopes the owner may mint.
pub const RIDER_SCOPES: &[&str] = &[
    "gui:show",
    "scratch:read",
    "scratch:read_write",
    "inbox:read",
    "dm:read",
    "dm:send",
    "tasks:read",
    "tasks:write",
    FILES_READ_SCOPE,
    FILES_WRITE_SCOPE,
    "infer:use",
    SCOPE_CONTACTS_READ,
    SCOPE_CONTACTS_BLOCK,
];

/// Upper bound on store grants per rider token.
pub const RIDER_MAX_STORES: usize = 32;
/// Upper bound on the byte length of a granted store name.
pub const RIDER_STORE_NAME_MAX_BYTES: usize = 128;
/// The group store that only the `scratch:*` scopes reach.
pub const SCRATCH_STORE_NAME: &str = "scratch";

/// Access level of one named store, shared by `ShareCap::Data` and
/// [`RiderStoreGrant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataAccess {
    /// Read-only.
    Ro,
    /// Read and write.
    Rw,
}

impl DataAccess {
    /// Whether a holder of `self` may exercise `wanted`.
    #[must_use]
    pub fn covers(self, wanted: Self) -> bool {
        self == Self::Rw || wanted == Self::Ro
    }
}

/// One existing group store a rider token may use, in the shape of
/// `ShareCap::Data`. It is local owner authority, not a signed grant.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RiderStoreGrant {
    /// Stable id of the group the store belongs to.
    pub group: String,
    /// Exact store name within the group.
    pub store: String,
    /// Granted access to the keys of the store.
    pub access: DataAccess,
}

impl RiderStoreGrant {
    /// Parse `<GROUP_ID>:<STORE>:<ro|rw>` CLI input. The store name may
    /// contain `:`.
    ///
    /// # Errors
    ///
    /// Returns the reason when a part is missing or the access is unknown.
    pub fn parse_cli(raw: &str) -> Result<Self, String> {
        let bad = || format!("invalid store grant {raw:?}: expected <GROUP_ID>:<STORE>:<ro|rw>");
        let (group, rest) = raw.split_once(':').ok_or_else(bad)?;
        let (store, access) = rest.rsplit_once(':').ok_or_else(bad)?;
        let access = match access {
            "ro" => DataAccess::Ro,
            "rw" => DataAccess::Rw,
            _ => return Err(bad()),
        };
        if group.is_empty() || store.is_empty() {
            return Err(bad());
        }
        Ok(Self {
            group: group.to_string(),
            store: store.to_string(),
            access,
        })
    }

    /// Whether this grant includes everything `other` asks for.
    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        self.group == other.group && self.store == other.store && self.access.covers(other.access)
    }
}

/// Validate the store grants of a rider token that is granted `groups`.
/// An empty list is the default and grants no store. Exact repeats collapse.
///
/// # Errors
///
/// Returns the reason when a grant names an ungranted group, the scratch
/// store or an unusable name, when one store is listed with two access
/// levels, or when there are more than [`RIDER_MAX_STORES`].
pub fn parse_rider_stores(
    stores: &[RiderStoreGrant],
    groups: &[String],
) -> Result<Vec<RiderStoreGrant>, String> {
    let mut parsed: Vec<RiderStoreGrant> = Vec::new();
    for grant in stores {
        let name = grant.store.as_str();
        if name.is_empty()
            || name.len() > RIDER_STORE_NAME_MAX_BYTES
            || name.trim() != name
            || name.chars().any(char::is_control)
        {
            return Err(format!("invalid store name in store grant: {name:?}"));
        }
        if name == SCRATCH_STORE_NAME {
            return Err(
                "the scratch store is granted by the scratch:read and scratch:read_write scopes"
                    .to_string(),
            );
        }
        if !groups.contains(&grant.group) {
            return Err(format!(
                "store grant names group {:?}, which is not in groups",
                grant.group
            ));
        }
        if parsed.contains(grant) {
            continue;
        }
        if parsed
            .iter()
            .any(|have| have.group == grant.group && have.store == grant.store)
        {
            return Err(format!("store {name:?} is listed with two access levels"));
        }
        if parsed.len() == RIDER_MAX_STORES {
            return Err(format!(
                "at most {RIDER_MAX_STORES} stores may be granted per rider token"
            ));
        }
        parsed.push(grant.clone());
    }
    Ok(parsed)
}

/// Maximum rows returned per `GET /rider/inbox` (and rider `GET /history`) request.
pub const RIDER_INBOX_MAX_LIMIT: usize = 100;
/// Default rows requested by CLI/MCP/SDK rider inbox reads when `--limit` is omitted.
pub const RIDER_INBOX_DEFAULT_LIMIT: usize = 50;

/// Bare harness executable names that currently support text-only foreign wake (#2382).
pub const FOREIGN_WAKE_SUPPORTED_BINS: [&str; 3] = ["claude", "pi", "omp"];

/// Returns whether `bin` currently supports text-only cross-user foreign wake (#2382).
pub fn foreign_wake_supported_for_bin(bin: &str) -> bool {
    FOREIGN_WAKE_SUPPORTED_BINS.contains(&bin)
}

/// Per-harness security profile governing cross-user headless wakes.
///
/// Policy decision Q1-A (decided 16 Dec 2026): cross-owner wakes
/// are always text-only with no full-tools opt-in (`Off | TextOnly` only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForeignWakeProfile {
    #[default]
    Off,
    TextOnly,
}

impl ForeignWakeProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::TextOnly => "text_only",
        }
    }

    pub fn parse_cli(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "text-only" | "text_only" => Some(Self::TextOnly),
            _ => None,
        }
    }
}

/// Per-sender, per-harness foreign wake-budget override (soak/test use).
///
/// Raises the per-sender limits for `sender_agent_id` on one enrolled harness
/// without changing the shipped defaults for other senders or bypassing the
/// grant/revocation gate; remains bounded by the harness's per-harness caps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignSenderWakeOverride {
    pub sender_agent_id: String,
    pub max_wakes_per_hour: usize,
    pub max_wakes_per_day: usize,
}

impl ForeignSenderWakeOverride {
    /// Parse `<AGENT_ID>:<PER_HOUR>/<PER_DAY>` CLI input.
    pub fn parse_cli(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let Some((agent_raw, limits_raw)) = trimmed.split_once(':') else {
            return Err(format!(
                "invalid --sender-wake-budget {raw:?}: expected <AGENT_ID>:<PER_HOUR>/<PER_DAY>"
            ));
        };
        if limits_raw.contains(':') {
            return Err(format!(
                "invalid --sender-wake-budget {raw:?}: expected a single ':' between agent id and limits"
            ));
        }
        let sender_agent_id = agent_raw.trim().to_ascii_lowercase();
        if sender_agent_id.len() != 64 || !sender_agent_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid --sender-wake-budget {raw:?}: agent id must be 64 hex characters"
            ));
        }
        let Some((hour_raw, day_raw)) = limits_raw.split_once('/') else {
            return Err(format!(
                "invalid --sender-wake-budget {raw:?}: expected <PER_HOUR>/<PER_DAY> after ':'"
            ));
        };
        if day_raw.contains('/') {
            return Err(format!(
                "invalid --sender-wake-budget {raw:?}: expected a single '/' between hourly and daily caps"
            ));
        }
        let max_wakes_per_hour = hour_raw.trim().parse::<usize>().map_err(|_| {
            format!("invalid --sender-wake-budget {raw:?}: invalid hourly wake cap {hour_raw:?}")
        })?;
        let max_wakes_per_day = day_raw.trim().parse::<usize>().map_err(|_| {
            format!("invalid --sender-wake-budget {raw:?}: invalid daily wake cap {day_raw:?}")
        })?;
        if max_wakes_per_hour == 0 || max_wakes_per_day == 0 {
            return Err(format!(
                "invalid --sender-wake-budget {raw:?}: hourly and daily caps must be >= 1"
            ));
        }
        if max_wakes_per_day < max_wakes_per_hour {
            return Err(format!(
                "invalid --sender-wake-budget {raw:?}: daily cap ({max_wakes_per_day}) must be >= hourly cap ({max_wakes_per_hour})"
            ));
        }
        if max_wakes_per_hour > MAX_WAKE_BUDGET_CEILING
            || max_wakes_per_day > MAX_WAKE_BUDGET_CEILING
        {
            return Err(format!(
                "invalid --sender-wake-budget {raw:?}: hourly and daily caps must be <= MAX_WAKE_BUDGET_CEILING ({MAX_WAKE_BUDGET_CEILING})"
            ));
        }
        Ok(Self {
            sender_agent_id,
            max_wakes_per_hour,
            max_wakes_per_day,
        })
    }
}

/// Default `(allow_foreign_wake, foreign_wake_profile)` for a harness executable.
///
/// See [`cross_owner_default`]; an unknown executable is
/// `(false, ForeignWakeProfile::Off)`.
pub fn default_foreign_wake_for_bin(bin: &str) -> (bool, ForeignWakeProfile) {
    match infer_adapter_for_bin(bin) {
        Some(adapter) => cross_owner_default(adapter),
        None => (false, ForeignWakeProfile::Off),
    }
}

/// Returns whether `bin` exactly matches any built-in executable name.
pub fn is_builtin_bin_exact(bin: &str) -> bool {
    ALLOWED_HARNESS_BINS.contains(&bin)
}

/// Returns all built-in executable names formatted as a comma-separated list.
pub fn builtin_bins_display() -> String {
    ALLOWED_HARNESS_BINS.join(", ")
}

/// Infers the canonical built-in adapter name for a bare executable `bin`.
///
/// Unverified built-ins (such as `amp`) are never inferred and return `None`.
pub fn infer_adapter_for_bin(bin: &str) -> Option<&'static str> {
    match bin {
        "claude" => Some("claude"),
        "gemini" => Some("gemini"),
        "grok" => Some("grok"),
        "agy" => Some("agy"),
        "pi" => Some("pi"),
        "omp" => Some("omp"),
        "codex" => Some("codex"),
        "droid" => Some("droid"),
        "cursor" => Some("legacy"),
        _ => None,
    }
}

/// Enrol-time cross-owner default `(allow_foreign_wake, foreign_wake_profile)` for `adapter`.
///
/// Any adapter in [`FOREIGN_WAKE_DEFAULT_ON_ADAPTERS`] defaults to
/// `(true, ForeignWakeProfile::TextOnly)`; all others, including `omp`, default
/// to `(false, ForeignWakeProfile::Off)`.
pub fn cross_owner_default(adapter: &str) -> (bool, ForeignWakeProfile) {
    if FOREIGN_WAKE_DEFAULT_ON_ADAPTERS.contains(&adapter) {
        (true, ForeignWakeProfile::TextOnly)
    } else {
        (false, ForeignWakeProfile::Off)
    }
}

/// Verification provenance for a built-in harness adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinAdapterVerification {
    /// Flags were verified against the recorded CLI version and `--help` output.
    Verified {
        /// CLI version string verified against `help/*.version`.
        version: &'static str,
    },
    /// CLI was not installed locally; flags come from documentation only and require explicit opt-in.
    Unverified {
        /// Documentation URL describing the CLI flags.
        docs_url: &'static str,
    },
    /// Frozen legacy fallback profile (used for `cursor`).
    Legacy,
}

/// Pure static metadata for a built-in harness adapter exposed to CLI/API callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinAdapterInfo {
    /// Canonical adapter name (e.g. `"claude"`, `"legacy"`).
    pub name: &'static str,
    /// Bare executable name (e.g. `"claude"`, `"cursor"`).
    pub bin: &'static str,
    /// Whether this adapter may be inferred from `bin` when `adapter` is omitted.
    pub infer_from_bin: bool,
    /// Verification metadata for this adapter.
    pub verification: BuiltinAdapterVerification,
    /// Whether this adapter has a verified cross-owner text-only launch spec.
    pub has_foreign_text_only: bool,
}

/// Closed table of all 10 built-in adapter metadata entries.
pub const BUILTIN_ADAPTERS: &[BuiltinAdapterInfo] = &[
    BuiltinAdapterInfo {
        name: "claude",
        bin: "claude",
        infer_from_bin: true,
        verification: BuiltinAdapterVerification::Verified { version: "2.1.319" },
        has_foreign_text_only: true,
    },
    BuiltinAdapterInfo {
        name: "gemini",
        bin: "gemini",
        infer_from_bin: true,
        verification: BuiltinAdapterVerification::Verified { version: "0.46.0" },
        has_foreign_text_only: false,
    },
    BuiltinAdapterInfo {
        name: "grok",
        bin: "grok",
        infer_from_bin: true,
        verification: BuiltinAdapterVerification::Verified { version: "1.0.3" },
        has_foreign_text_only: false,
    },
    BuiltinAdapterInfo {
        name: "agy",
        bin: "agy",
        infer_from_bin: true,
        verification: BuiltinAdapterVerification::Verified { version: "1.6.5" },
        has_foreign_text_only: false,
    },
    BuiltinAdapterInfo {
        name: "pi",
        bin: "pi",
        infer_from_bin: true,
        verification: BuiltinAdapterVerification::Verified { version: "0.80.3" },
        has_foreign_text_only: true,
    },
    BuiltinAdapterInfo {
        name: "omp",
        bin: "omp",
        infer_from_bin: true,
        verification: BuiltinAdapterVerification::Verified { version: "19.6.1" },
        has_foreign_text_only: true,
    },
    BuiltinAdapterInfo {
        name: "codex",
        bin: "codex",
        infer_from_bin: true,
        verification: BuiltinAdapterVerification::Verified { version: "0.159.2" },
        has_foreign_text_only: false,
    },
    BuiltinAdapterInfo {
        name: "droid",
        bin: "droid",
        infer_from_bin: true,
        verification: BuiltinAdapterVerification::Verified { version: "0.53.0" },
        has_foreign_text_only: false,
    },
    BuiltinAdapterInfo {
        name: "amp",
        bin: "amp",
        infer_from_bin: false,
        verification: BuiltinAdapterVerification::Unverified {
            docs_url: "https://ampcode.com/docs/markdown/cli/execute-mode",
        },
        has_foreign_text_only: false,
    },
    BuiltinAdapterInfo {
        name: "legacy",
        bin: "cursor",
        infer_from_bin: true,
        verification: BuiltinAdapterVerification::Legacy,
        has_foreign_text_only: false,
    },
];

/// Looks up a built-in adapter entry by canonical adapter `name`.
pub fn find_builtin_adapter(name: &str) -> Option<&'static BuiltinAdapterInfo> {
    BUILTIN_ADAPTERS.iter().find(|p| p.name == name)
}

/// Infers the built-in adapter entry for a bare `bin` name when `infer_from_bin` is true.
///
/// Unverified adapters (such as `amp`) have `infer_from_bin == false` and are never inferred.
pub fn infer_builtin_adapter_for_bin(bin: &str) -> Option<&'static BuiltinAdapterInfo> {
    BUILTIN_ADAPTERS
        .iter()
        .find(|p| p.infer_from_bin && p.bin == bin)
}

/// Returns whether `name` matches any built-in adapter name.
pub fn is_builtin_adapter_name(name: &str) -> bool {
    BUILTIN_ADAPTERS.iter().any(|p| p.name == name)
}

/// Returns whether `bin` matches any built-in executable name (case-insensitive).
pub fn is_builtin_bin(bin: &str) -> bool {
    BUILTIN_ADAPTERS
        .iter()
        .any(|p| p.bin.eq_ignore_ascii_case(bin))
}

/// Resolves the display adapter name for a harness entry from its `bin` and optional explicit `adapter`.
pub fn resolve_adapter_name<'a>(bin: &'a str, explicit_adapter: Option<&'a str>) -> &'a str {
    if let Some(name) = explicit_adapter.filter(|s| !s.is_empty()) {
        return name;
    }
    infer_adapter_for_bin(bin).unwrap_or("unknown")
}

/// Formats all built-in adapter names for CLI error and help output.
pub fn builtin_adapters_display() -> String {
    BUILTIN_ADAPTERS
        .iter()
        .map(|p| match p.verification {
            BuiltinAdapterVerification::Unverified { .. } => {
                format!("{} (requires --accept-unverified)", p.name)
            }
            BuiltinAdapterVerification::Legacy => {
                format!("{} (bin: {})", p.name, p.bin)
            }
            BuiltinAdapterVerification::Verified { .. } => p.name.to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Returns whether `bin` is in [`ALLOWED_HARNESS_BINS`].
pub fn validate_harness_bin(bin: &str) -> bool {
    is_builtin_bin_exact(bin)
}

/// Windows executable/shim extensions accepted for harness binaries (in preference order).
pub const WINDOWS_HARNESS_BIN_EXTS: &[&str] = &["exe", "cmd", "bat"];

/// Returns whether `ext` is an accepted Windows harness binary or shim extension.
pub fn is_windows_harness_bin_ext(ext: &str) -> bool {
    WINDOWS_HARNESS_BIN_EXTS
        .iter()
        .any(|allowed| ext.eq_ignore_ascii_case(allowed))
}

/// Returns whether `file_name` matches `expected_bin` under Unix or Windows naming rules.
pub fn harness_bin_name_matches_for_platform(
    file_name: &str,
    expected_bin: &str,
    windows: bool,
) -> bool {
    if !validate_harness_bin(expected_bin) {
        return false;
    }
    if file_name == expected_bin {
        return true;
    }
    if !windows {
        return false;
    }
    if file_name.eq_ignore_ascii_case(expected_bin) {
        return true;
    }
    let Some((stem, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    is_windows_harness_bin_ext(ext)
        && stem.eq_ignore_ascii_case(expected_bin)
        && validate_harness_bin(&stem.to_ascii_lowercase())
}

/// Returns whether `path`'s file name matches `expected_bin` for the current platform.
pub fn harness_bin_name_matches(path: &Path, expected_bin: &str) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    harness_bin_name_matches_for_platform(file_name, expected_bin, cfg!(windows))
}

/// Returns whether `path` is an existing executable regular file.
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn is_auto_header_token(tok: &str) -> bool {
    !tok.is_empty()
        && !tok.contains(':')
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

/// Returns whether `body`'s first line carries a harness `[auto]` reply prefix.
pub fn is_auto_reply_body(body: &str) -> bool {
    body.lines().next().is_some_and(|line| {
        let trimmed = line.trim_start();
        if trimmed == "[auto]"
            || trimmed.starts_with("[auto]:")
            || trimmed.starts_with("[auto] ")
            || trimmed.starts_with("[auto]\t")
        {
            return true;
        }
        let Some((prefix, _)) = trimmed.split_once(" [auto]:") else {
            return false;
        };
        let parts: Vec<&str> = prefix.split_whitespace().collect();
        match parts.as_slice() {
            [sender] => is_auto_header_token(sender),
            [sender, arrow, target] => {
                matches!(*arrow, "→" | "->")
                    && is_auto_header_token(sender)
                    && is_auto_header_token(target)
            }
            _ => false,
        }
    })
}

pub fn is_unsafe_note_char(c: char) -> bool {
    c.is_control()
        || ('\u{200b}'..='\u{200f}').contains(&c)
        || ('\u{2028}'..='\u{202e}').contains(&c)
        || ('\u{2066}'..='\u{2069}').contains(&c)
        || c == '\u{061c}'
        || c == '\u{feff}'
}

/// Replaces line breaks/tabs with spaces, drops control/BiDi/BOM characters, and trims.
#[must_use]
pub fn sanitize_note(raw: &str) -> String {
    raw.chars()
        .filter_map(|c| {
            if matches!(c, '\n' | '\r' | '\t') {
                Some(' ')
            } else if is_unsafe_note_char(c) {
                None
            } else {
                Some(c)
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(group: &str, store: &str, access: DataAccess) -> RiderStoreGrant {
        RiderStoreGrant {
            group: group.to_string(),
            store: store.to_string(),
            access,
        }
    }

    #[test]
    fn rider_store_grants_validate_group_name_access_and_count() {
        let groups = vec!["g".to_string()];
        let ro = grant("g", "canvas", DataAccess::Ro);
        assert_eq!(parse_rider_stores(&[], &groups), Ok(Vec::new()));
        assert_eq!(
            parse_rider_stores(&[ro.clone(), ro.clone()], &groups),
            Ok(vec![ro.clone()])
        );
        for bad in [
            vec![grant("other", "canvas", DataAccess::Ro)],
            vec![grant("g", SCRATCH_STORE_NAME, DataAccess::Ro)],
            vec![grant("g", "", DataAccess::Ro)],
            vec![grant("g", " canvas", DataAccess::Ro)],
            vec![grant("g", "can\nvas", DataAccess::Ro)],
            vec![grant("g", &"x".repeat(129), DataAccess::Ro)],
            vec![ro, grant("g", "canvas", DataAccess::Rw)],
            (0..=RIDER_MAX_STORES)
                .map(|n| grant("g", &format!("s{n}"), DataAccess::Ro))
                .collect(),
        ] {
            assert!(parse_rider_stores(&bad, &groups).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rider_store_grant_cli_and_wire_shape() {
        assert_eq!(
            RiderStoreGrant::parse_cli("g:tight:canvas:rw"),
            Ok(grant("g", "tight:canvas", DataAccess::Rw))
        );
        for bad in ["", "g", "g:s", "g:s:write", ":s:ro", "g::ro"] {
            assert!(RiderStoreGrant::parse_cli(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            serde_json::to_value(grant("g", "canvas", DataAccess::Ro)).unwrap(),
            serde_json::json!({ "group": "g", "store": "canvas", "access": "ro" })
        );
    }

    #[test]
    fn validate_harness_bin_matches_closed_allowlist() {
        for bin in ALLOWED_HARNESS_BINS {
            assert!(validate_harness_bin(bin));
        }
        assert!(!validate_harness_bin("sh"));
        assert!(!validate_harness_bin("claude.exe"));
        assert!(!validate_harness_bin(""));
    }

    #[test]
    fn foreign_wake_supported_for_bin_matches_allowlist() {
        for supported in ["claude", "pi", "omp"] {
            assert!(
                foreign_wake_supported_for_bin(supported),
                "{supported} should report foreign wake support"
            );
        }
        for unsupported in [
            "gemini", "grok", "agy", "codex", "droid", "amp", "cursor", "", "sh",
        ] {
            assert!(
                !foreign_wake_supported_for_bin(unsupported),
                "{unsupported} should not report foreign wake support"
            );
        }
    }

    #[test]
    fn harness_bin_name_matches_for_platform_covers_unix_and_windows_exe_rules() {
        assert!(harness_bin_name_matches_for_platform(
            "claude", "claude", false
        ));
        assert!(!harness_bin_name_matches_for_platform(
            "claude.exe",
            "claude",
            false
        ));
        assert!(!harness_bin_name_matches_for_platform(
            "CLAUDE", "claude", false
        ));
        assert!(!harness_bin_name_matches_for_platform("sh", "sh", false));

        assert!(harness_bin_name_matches_for_platform(
            "claude", "claude", true
        ));
        assert!(harness_bin_name_matches_for_platform(
            "claude.exe",
            "claude",
            true
        ));
        assert!(harness_bin_name_matches_for_platform(
            "Claude.EXE",
            "claude",
            true
        ));
        assert!(harness_bin_name_matches_for_platform(
            "claude.cmd",
            "claude",
            true
        ));
        assert!(harness_bin_name_matches_for_platform(
            "Claude.CMD",
            "claude",
            true
        ));
        assert!(harness_bin_name_matches_for_platform(
            "claude.bat",
            "claude",
            true
        ));
        assert!(harness_bin_name_matches_for_platform(
            "Claude.BAT",
            "claude",
            true
        ));
        assert!(!harness_bin_name_matches_for_platform(
            "claude.cmd",
            "claude",
            false
        ));
        assert!(!harness_bin_name_matches_for_platform(
            "claude.bat",
            "claude",
            false
        ));
        assert!(!harness_bin_name_matches_for_platform(
            "claude.ps1",
            "claude",
            true
        ));
        assert!(!harness_bin_name_matches_for_platform("sh.cmd", "sh", true));
        assert!(!harness_bin_name_matches_for_platform(
            "claude.exe.exe",
            "claude",
            true
        ));
        assert!(!harness_bin_name_matches_for_platform("sh.exe", "sh", true));
        assert!(!harness_bin_name_matches_for_platform(
            "sh.exe", "claude", true
        ));
    }

    #[test]
    fn harness_bin_name_matches_uses_file_name_component() {
        assert!(harness_bin_name_matches(
            Path::new("/usr/local/bin/claude"),
            "claude"
        ));
        assert!(!harness_bin_name_matches(Path::new("/bin/sh"), "claude"));
        assert!(!harness_bin_name_matches(Path::new("/"), "claude"));
    }

    #[test]
    fn is_executable_file_checks_regular_file_and_permissions() {
        let unique = format!(
            "x0x-api-harness-exec-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();

        let bin = dir.join("claude");
        std::fs::write(&bin, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(!is_executable_file(&bin));
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(is_executable_file(&bin));
        assert!(!is_executable_file(&dir));
        assert!(!is_executable_file(&dir.join("missing")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn foreign_wake_profile_defaults_to_off_and_roundtrips() {
        assert_eq!(ForeignWakeProfile::default(), ForeignWakeProfile::Off);
        assert_eq!(
            serde_json::to_string(&ForeignWakeProfile::Off).unwrap(),
            "\"off\""
        );
        assert_eq!(
            serde_json::to_string(&ForeignWakeProfile::TextOnly).unwrap(),
            "\"text_only\""
        );
        assert_eq!(
            serde_json::from_str::<ForeignWakeProfile>("\"off\"").unwrap(),
            ForeignWakeProfile::Off
        );
        assert_eq!(
            serde_json::from_str::<ForeignWakeProfile>("\"text_only\"").unwrap(),
            ForeignWakeProfile::TextOnly
        );
        assert!(serde_json::from_str::<ForeignWakeProfile>("\"full\"").is_err());
        assert_eq!(
            ForeignWakeProfile::parse_cli("off"),
            Some(ForeignWakeProfile::Off)
        );
        assert_eq!(
            ForeignWakeProfile::parse_cli("text-only"),
            Some(ForeignWakeProfile::TextOnly)
        );
        assert_eq!(
            ForeignWakeProfile::parse_cli("text_only"),
            Some(ForeignWakeProfile::TextOnly)
        );
        assert_eq!(ForeignWakeProfile::parse_cli("invalid"), None);
    }

    #[test]
    fn default_foreign_wake_for_bin_enables_claude_and_pi_only() {
        for bin in ["claude", "pi"] {
            assert_eq!(
                default_foreign_wake_for_bin(bin),
                (true, ForeignWakeProfile::TextOnly),
                "{bin} must default to foreign wake text_only"
            );
        }
        for bin in ALLOWED_HARNESS_BINS {
            if !["claude", "pi"].contains(&bin) {
                assert_eq!(
                    default_foreign_wake_for_bin(bin),
                    (false, ForeignWakeProfile::Off),
                    "{bin} must default to foreign wake off"
                );
            }
        }
        assert_eq!(
            default_foreign_wake_for_bin("unknown"),
            (false, ForeignWakeProfile::Off)
        );
    }

    #[test]
    fn custom_profiles_dir_and_builtin_bin_helpers_match_contract() {
        assert_eq!(CUSTOM_PROFILES_DIR, "harness-profiles");
        for bin in ALLOWED_HARNESS_BINS {
            assert!(is_builtin_bin_exact(bin));
        }
        assert!(!is_builtin_bin_exact("CLAUDE"));
        assert!(!is_builtin_bin_exact("claude.exe"));
        assert!(!is_builtin_bin_exact("sh"));
        assert!(!is_builtin_bin_exact(""));
        assert_eq!(builtin_bins_display(), ALLOWED_HARNESS_BINS.join(", "));
    }

    #[test]
    fn infer_adapter_for_bin_maps_known_bins_and_skips_amp() {
        for (bin, expected) in [
            ("claude", Some("claude")),
            ("gemini", Some("gemini")),
            ("grok", Some("grok")),
            ("agy", Some("agy")),
            ("pi", Some("pi")),
            ("omp", Some("omp")),
            ("codex", Some("codex")),
            ("droid", Some("droid")),
            ("cursor", Some("legacy")),
            ("amp", None),
            ("unknown", None),
            ("", None),
            ("CLAUDE", None),
        ] {
            assert_eq!(
                infer_adapter_for_bin(bin),
                expected,
                "unexpected inferred adapter for bin={bin:?}"
            );
        }
    }

    #[test]
    fn cross_owner_default_enables_claude_and_pi_only() {
        for adapter in ["claude", "pi"] {
            assert_eq!(
                cross_owner_default(adapter),
                (true, ForeignWakeProfile::TextOnly),
                "unexpected cross_owner_default for adapter={adapter:?}"
            );
        }
        for adapter in [
            "gemini", "grok", "omp", "agy", "codex", "droid", "amp", "legacy", "unknown", "custom",
            "",
        ] {
            assert_eq!(
                cross_owner_default(adapter),
                (false, ForeignWakeProfile::Off),
                "unexpected cross_owner_default for adapter={adapter:?}"
            );
        }
    }

    #[test]
    fn builtin_adapters_table_matches_allowed_bins_and_helpers() {
        assert_eq!(BUILTIN_ADAPTERS.len(), ALLOWED_HARNESS_BINS.len());
        for bin in ALLOWED_HARNESS_BINS {
            assert!(
                BUILTIN_ADAPTERS.iter().any(|p| p.bin == bin),
                "missing BUILTIN_ADAPTERS entry for {bin}"
            );
            assert!(is_builtin_bin(bin));
            assert!(is_builtin_bin(&bin.to_ascii_uppercase()));
        }
        for info in BUILTIN_ADAPTERS {
            assert!(ALLOWED_HARNESS_BINS.contains(&info.bin));
            assert!(is_builtin_adapter_name(info.name));
            assert_eq!(find_builtin_adapter(info.name), Some(info));
            let inferred = infer_adapter_for_bin(info.bin);
            if info.infer_from_bin {
                assert_eq!(inferred, Some(info.name));
                assert_eq!(infer_builtin_adapter_for_bin(info.bin), Some(info));
            } else {
                assert_eq!(inferred, None);
                assert_eq!(infer_builtin_adapter_for_bin(info.bin), None);
            }
            assert_eq!(
                info.has_foreign_text_only,
                FOREIGN_TEXT_ONLY_ADAPTERS.contains(&info.name)
            );
        }
        assert!(!is_builtin_adapter_name("custom"));
        assert!(!is_builtin_bin("mycli"));
        assert_eq!(resolve_adapter_name("claude", None), "claude");
        assert_eq!(resolve_adapter_name("cursor", None), "legacy");
        assert_eq!(resolve_adapter_name("amp", None), "unknown");
        assert_eq!(resolve_adapter_name("amp", Some("amp")), "amp");
        assert_eq!(resolve_adapter_name("mycli", Some("mycli")), "mycli");
        assert_eq!(resolve_adapter_name("claude", Some("")), "claude");

        let display = builtin_adapters_display();
        assert!(display.contains("amp (requires --accept-unverified)"));
        assert!(display.contains("legacy (bin: cursor)"));
        assert!(display.contains("claude"));
        assert!(display.contains("droid"));
    }

    #[test]
    fn foreign_sender_wake_override_parses_and_validates_cli_format() {
        let upper = "AB".repeat(32);
        let parsed = ForeignSenderWakeOverride::parse_cli(&format!(" {upper}:20/100 ")).unwrap();
        assert_eq!(
            parsed,
            ForeignSenderWakeOverride {
                sender_agent_id: "ab".repeat(32),
                max_wakes_per_hour: 20,
                max_wakes_per_day: 100,
            }
        );
        let equal_caps =
            ForeignSenderWakeOverride::parse_cli(&format!("{}:5/5", "11".repeat(32))).unwrap();
        assert_eq!(equal_caps.max_wakes_per_hour, 5);
        assert_eq!(equal_caps.max_wakes_per_day, 5);

        let ceiling_caps = ForeignSenderWakeOverride::parse_cli(&format!(
            "{}:{MAX_WAKE_BUDGET_CEILING}/{MAX_WAKE_BUDGET_CEILING}",
            "11".repeat(32)
        ))
        .unwrap();
        assert_eq!(ceiling_caps.max_wakes_per_hour, MAX_WAKE_BUDGET_CEILING);
        assert_eq!(ceiling_caps.max_wakes_per_day, MAX_WAKE_BUDGET_CEILING);

        let valid_hex = "aa".repeat(32);
        let over_ceiling = MAX_WAKE_BUDGET_CEILING + 1;
        for bad in [
            "no-colon".to_string(),
            format!("{valid_hex}:10:20/30"),
            format!("{valid_hex}:10"),
            format!("{valid_hex}:10/20/30"),
            "abcd:10/20".to_string(),
            format!("{}:10/20", "zz".repeat(32)),
            format!("{valid_hex}:0/10"),
            format!("{valid_hex}:10/0"),
            format!("{valid_hex}:10/5"),
            format!("{valid_hex}:{over_ceiling}/{over_ceiling}"),
            format!("{valid_hex}:10/{over_ceiling}"),
            format!("{valid_hex}:abc/10"),
            format!("{valid_hex}:10/def"),
        ] {
            assert!(
                ForeignSenderWakeOverride::parse_cli(&bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn default_wake_caps_match_v067_limits() {
        assert_eq!(DEFAULT_MAX_WAKES_PER_HOUR, 40);
        assert_eq!(DEFAULT_MAX_WAKES_PER_DAY, 200);
        assert_eq!(DEFAULT_MAX_FOREIGN_WAKES_PER_SENDER_HOUR, 20);
        assert_eq!(DEFAULT_MAX_FOREIGN_WAKES_PER_SENDER_DAY, 100);
    }

    #[test]
    fn rider_inbox_limit_constants_are_consistent() {
        assert_eq!(RIDER_INBOX_MAX_LIMIT, 100);
        const {
            assert!(RIDER_INBOX_DEFAULT_LIMIT >= 1);
            assert!(RIDER_INBOX_DEFAULT_LIMIT <= RIDER_INBOX_MAX_LIMIT);
        }
    }

    #[test]
    fn is_auto_reply_body_matches_direct_and_routed_headers() {
        for auto in [
            "[auto]",
            "[auto]: pong",
            "[auto] pong",
            "[auto]\tpong",
            "  [auto]: indented",
            "claude [auto]: pong",
            "gemini@remote [auto]: pong",
            "claude → @antigravity [auto]: pong",
            "claude -> @antigravity [auto]: pong",
            "claude [auto]: first line\nsecond line",
        ] {
            assert!(is_auto_reply_body(auto), "expected auto match for {auto:?}");
        }
        for plain in [
            "",
            "claude → @antigravity: ping",
            "hello [auto] middle",
            "first line\nclaude [auto]: second line",
            "bad:sender [auto]: pong",
            "claude => @antigravity [auto]: pong",
            "a b c d [auto]: pong",
        ] {
            assert!(
                !is_auto_reply_body(plain),
                "unexpected auto match for {plain:?}"
            );
        }
    }
}
