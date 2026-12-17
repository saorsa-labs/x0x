use std::path::Path;

use serde::{Deserialize, Serialize};

/// Closed allowlist of bare harness executable names.
pub const ALLOWED_HARNESS_BINS: [&str; 10] = [
    "claude", "agy", "gemini", "grok", "codex", "cursor", "pi", "omp", "droid", "amp",
];

/// Directory name under `<data_dir>` holding custom TOML harness profiles.
pub const CUSTOM_PROFILES_DIR: &str = "harness-profiles";

/// Built-in adapters that have a verified, tested cross-owner text-only spec.
pub const FOREIGN_TEXT_ONLY_ADAPTERS: &[&str] = &["claude"];

/// Default per-harness hourly wake cap.
pub const DEFAULT_MAX_WAKES_PER_HOUR: usize = 6;

/// Default per-harness daily wake cap.
pub const DEFAULT_MAX_WAKES_PER_DAY: usize = 40;

/// Default per-sender, per-harness hourly foreign wake cap.
pub const DEFAULT_MAX_FOREIGN_WAKES_PER_SENDER_HOUR: usize = 2;

/// Default per-sender, per-harness daily foreign wake cap.
pub const DEFAULT_MAX_FOREIGN_WAKES_PER_SENDER_DAY: usize = 10;

/// Maximum configurable hourly or daily wake cap accepted by CLI and REST.
pub const MAX_WAKE_BUDGET_CEILING: usize = 10_000;

/// Maximum rows returned per `GET /rider/inbox` (and rider `GET /history`) request.
pub const RIDER_INBOX_MAX_LIMIT: usize = 100;
/// Default rows requested by CLI/MCP/SDK rider inbox reads when `--limit` is omitted.
pub const RIDER_INBOX_DEFAULT_LIMIT: usize = 50;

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
/// Policy decision Q2-A (decided 16 Dec 2026): any profile with a
/// verified, tested text-only spec is open to cross-owner wake by default
/// (`(true, ForeignWakeProfile::TextOnly)`; only `claude` has a verified spec
/// today); profiles without a verified spec default to
/// `(false, ForeignWakeProfile::Off)` and fail closed.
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
/// Policy decision Q2-A (decided 16 Dec 2026): any adapter in
/// [`FOREIGN_TEXT_ONLY_ADAPTERS`] defaults to `(true, ForeignWakeProfile::TextOnly)`;
/// all others fail closed to `(false, ForeignWakeProfile::Off)`.
pub fn cross_owner_default(adapter: &str) -> (bool, ForeignWakeProfile) {
    if FOREIGN_TEXT_ONLY_ADAPTERS.contains(&adapter) {
        (true, ForeignWakeProfile::TextOnly)
    } else {
        (false, ForeignWakeProfile::Off)
    }
}

/// Returns whether `bin` is in [`ALLOWED_HARNESS_BINS`].
pub fn validate_harness_bin(bin: &str) -> bool {
    is_builtin_bin_exact(bin)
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
    ext.eq_ignore_ascii_case("exe")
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(!harness_bin_name_matches_for_platform(
            "claude.bat",
            "claude",
            true
        ));
        assert!(!harness_bin_name_matches_for_platform(
            "claude.cmd",
            "claude",
            true
        ));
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
    fn default_foreign_wake_for_bin_enables_claude_only() {
        assert_eq!(
            default_foreign_wake_for_bin("claude"),
            (true, ForeignWakeProfile::TextOnly)
        );
        for bin in ALLOWED_HARNESS_BINS {
            if bin != "claude" {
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
    fn cross_owner_default_enables_claude_only() {
        assert_eq!(
            cross_owner_default("claude"),
            (true, ForeignWakeProfile::TextOnly)
        );
        for adapter in [
            "gemini", "grok", "agy", "pi", "omp", "codex", "droid", "amp", "legacy", "unknown",
            "custom", "",
        ] {
            assert_eq!(
                cross_owner_default(adapter),
                (false, ForeignWakeProfile::Off),
                "unexpected cross_owner_default for adapter={adapter:?}"
            );
        }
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
    fn rider_inbox_limit_constants_are_consistent() {
        assert_eq!(RIDER_INBOX_MAX_LIMIT, 100);
        const {
            assert!(RIDER_INBOX_DEFAULT_LIMIT >= 1);
            assert!(RIDER_INBOX_DEFAULT_LIMIT <= RIDER_INBOX_MAX_LIMIT);
        }
    }
}
