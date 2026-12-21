//! Shared local harness wake notification formatting, gating, preview
//! sanitization, and non-destructive bounded JSONL wake log helpers.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// File name of the local non-destructive harness wake log inside `<data_dir>`.
pub const HARNESS_WAKES_FILE: &str = "harness-wakes.jsonl";

/// Maximum number of started wakes retained in [`HARNESS_WAKES_FILE`].
///
/// Attempts that never started a harness have their own quota of a quarter of
/// this, so refused peers cannot push real wakes out of the log.
pub const MAX_HARNESS_WAKE_LOG_ENTRIES: usize = 1_000;

/// [`HarnessWakeLogEntry::reason`] when the per-harness wake queue was full.
pub const WAKE_LOG_REASON_QUEUE_FULL: &str = "queue_full";

/// [`HarnessWakeLogEntry::reason`] when the harness stayed busy until the retry deadline.
pub const WAKE_LOG_REASON_BUSY_RETRY_DEADLINE: &str = "busy_retry_deadline";

/// Default `--limit` value for `x0x harness wakes`.
pub const DEFAULT_HARNESS_WAKES_CLI_LIMIT: usize = 50;

/// Maximum Unicode scalar characters in a sanitized wake preview.
pub const WAKE_PREVIEW_MAX_CHARS: usize = 80;

/// Maximum Unicode scalar characters in a sanitized display/human name label.
pub const WAKE_DISPLAY_NAME_MAX_CHARS: usize = 40;

/// Maximum Unicode scalar characters in a sanitized file transfer filename.
pub const WAKE_FILENAME_MAX_CHARS: usize = 64;

/// Marker file under `<data_dir>` persisted (mode `0600` on Unix) after showing the
/// one-time Claude Code hook restart reminder.
pub const WAKE_RESTART_REMINDER_MARKER_FILE: &str = "wake-notify-restart-reminder-shown";

/// One-time reminder appended to the first `"claude"` wake notification when
/// an `x0x` message hook is present in `<home>/.claude/settings.json`.
pub const CLAUDE_RESTART_REMINDER_TEXT: &str =
    "Restart Claude Code once so its x0x message hook loads.";

/// Title used for macOS desktop notifications on headless harness wakes.
pub const WAKE_NOTIFICATION_TITLE: &str = "x0x";

/// Environment variable controlling desktop wake notifications (`0`/`false`/`off`/`no` disables).
pub const WAKE_NOTIFICATIONS_ENV: &str = "X0X_WAKE_NOTIFICATIONS";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// High-level outcome recorded for one headless wake in [`HARNESS_WAKES_FILE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeLogOutcome {
    Dispatched,
    Failed,
    Refused,
}

impl WakeLogOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dispatched => "dispatched",
            Self::Failed => "failed",
            Self::Refused => "refused",
        }
    }
}

/// One JSONL record in `<data_dir>/harness-wakes.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessWakeLogEntry {
    pub timestamp_unix: u64,
    pub harness: String,
    pub sender_agent_id: String,
    pub sender_short_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_human_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    pub outcome: WakeLogOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    /// Attempts the rate limiter left out of the log since the previous entry it admitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<u64>,
}

impl HarnessWakeLogEntry {
    fn is_unstarted_attempt(&self) -> bool {
        self.outcome == WakeLogOutcome::Refused
            || matches!(
                self.reason.as_deref(),
                Some(WAKE_LOG_REASON_QUEUE_FULL | WAKE_LOG_REASON_BUSY_RETRY_DEADLINE)
            )
    }
}

/// Return `<data_dir>/harness-wakes.jsonl`.
#[must_use]
pub fn wake_log_path(data_dir: &Path) -> PathBuf {
    data_dir.join(HARNESS_WAKES_FILE)
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    if needle.is_empty() {
        return Some(from);
    }
    let hay = haystack.as_bytes();
    let ned = needle.as_bytes();
    if from >= hay.len() || hay.len() - from < ned.len() {
        return None;
    }
    for idx in from..=(hay.len() - ned.len()) {
        if hay[idx..idx + ned.len()].eq_ignore_ascii_case(ned) {
            return Some(idx);
        }
    }
    None
}

fn strip_pem_blocks(input: &str) -> String {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "-----END ";
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(start) = find_ascii_case_insensitive(input, BEGIN, cursor) {
        out.push_str(&input[cursor..start]);
        out.push_str("[redacted]");
        let search_after = start + BEGIN.len();
        if let Some(end_start) = find_ascii_case_insensitive(input, END, search_after) {
            let after_end = end_start + END.len();
            if let Some(rel_dashes) = input[after_end..].find("-----") {
                cursor = after_end + rel_dashes + 5;
            } else {
                cursor = input.len();
                break;
            }
        } else {
            cursor = input.len();
            break;
        }
    }
    if cursor < input.len() {
        out.push_str(&input[cursor..]);
    }
    out
}

fn is_secret_value_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

fn match_inline_key_prefix(rest: &str) -> Option<(usize, usize)> {
    const EXACT_PREFIXES: &[(&str, usize)] = &[
        ("sk-ant-", 4),
        ("github_pat_", 4),
        ("sk-", 4),
        ("xai-", 4),
        ("AIza", 8),
        ("ghp_", 4),
        ("gho_", 4),
        ("ghu_", 4),
        ("ghs_", 4),
    ];
    for &(prefix, min_tail) in EXACT_PREFIXES {
        if rest.starts_with(prefix) {
            let bytes = rest.as_bytes();
            let mut end = prefix.len();
            while end < bytes.len() && is_secret_value_char(bytes[end]) {
                end += 1;
            }
            if end >= prefix.len() + min_tail {
                return Some((0, end));
            }
        }
    }
    None
}

fn match_bearer_secret(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    if bytes.len() < 7 || !bytes[..6].eq_ignore_ascii_case(b"bearer") {
        return None;
    }
    if !bytes[6].is_ascii_whitespace() {
        return None;
    }
    let mut pos = 6;
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= bytes.len() {
        return None;
    }
    let val_start = pos;
    while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos > val_start {
        Some(pos)
    } else {
        None
    }
}

/// Redact inline bearer tokens and common API key prefixes on one line.
#[must_use]
pub fn redact_inline_secret_patterns(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let bytes = line.as_bytes();
    while i < line.len() {
        let prev_is_word = i > 0
            && (bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'_'
                || bytes[i - 1] == b'-');
        if !prev_is_word {
            if let Some((_, len)) = match_inline_key_prefix(&line[i..]) {
                out.push_str("[redacted]");
                i += len;
                continue;
            }
            if let Some(len) = match_bearer_secret(&line[i..]) {
                out.push_str("[redacted]");
                i += len;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_secret_assignment_key(ident: &str, delim: u8) -> bool {
    let normalized = ident.to_ascii_lowercase().replace('-', "_");
    const SECRET_KEYS: &[&str] = &[
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "api_token",
        "rider_token",
        "token",
        "secret",
        "password",
    ];
    if SECRET_KEYS
        .iter()
        .any(|k| normalized == *k || normalized.ends_with(&format!("_{k}")))
    {
        return true;
    }
    delim == b'=' && (normalized == "key" || normalized.ends_with("_key"))
}

fn redact_line_assignments(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if (b.is_ascii_alphabetic() || b == b'_') && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let mut end = i;
            while end < bytes.len() && is_ident_char(bytes[end]) {
                end += 1;
            }
            let mut sep = end;
            if i > 0
                && matches!(bytes[i - 1], b'"' | b'\'')
                && sep < bytes.len()
                && bytes[sep] == bytes[i - 1]
            {
                sep += 1;
            }
            while sep < bytes.len() && matches!(bytes[sep], b' ' | b'\t') {
                sep += 1;
            }
            if sep < bytes.len()
                && matches!(bytes[sep], b'=' | b':')
                && is_secret_assignment_key(&line[i..end], bytes[sep])
            {
                let mut val_start = sep + 1;
                while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                    val_start += 1;
                }
                if val_start < bytes.len()
                    && !matches!(bytes[val_start], b',' | b'}' | b']' | b')' | b';')
                {
                    if line[val_start..].starts_with("[redacted]") {
                        let keep_end = val_start + "[redacted]".len();
                        out.push_str(&line[i..keep_end]);
                        i = keep_end;
                        continue;
                    }
                    let val_end = if matches!(bytes[val_start], b'"' | b'\'') {
                        let quote = bytes[val_start];
                        let mut pos = val_start + 1;
                        let mut escaped = false;
                        while pos < bytes.len() {
                            let vb = bytes[pos];
                            if escaped {
                                escaped = false;
                                pos += 1;
                                continue;
                            }
                            if vb == b'\\' {
                                escaped = true;
                                pos += 1;
                                continue;
                            }
                            if vb == quote {
                                pos += 1;
                                break;
                            }
                            pos += 1;
                        }
                        pos
                    } else {
                        let mut pos = val_start;
                        while pos < bytes.len()
                            && !bytes[pos].is_ascii_whitespace()
                            && !matches!(
                                bytes[pos],
                                b',' | b'}' | b']' | b')' | b';' | b'"' | b'\''
                            )
                        {
                            pos += 1;
                        }
                        pos
                    };
                    if val_end > val_start {
                        out.push_str(&line[i..val_start]);
                        out.push_str("[redacted]");
                        i = val_end;
                        continue;
                    }
                }
            }
        }
        let ch = line[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Redact known credentials, PEM blocks, Bearer headers, and common API-key or
/// assignment patterns while preserving line structure.
#[must_use]
pub fn redact_secrets_in_text(text: &str, known_secrets: &[String]) -> String {
    let mut out = text.to_string();
    let mut secrets: Vec<&str> = known_secrets
        .iter()
        .map(String::as_str)
        .filter(|s| s.len() >= 4)
        .collect();
    secrets.sort_by_key(|b| std::cmp::Reverse(b.len()));
    secrets.dedup();
    for secret in secrets {
        if out.contains(secret) {
            out = out.replace(secret, "[redacted]");
        }
    }
    out = strip_pem_blocks(&out);
    out.split('\n')
        .map(|line| {
            let inline = redact_inline_secret_patterns(line);
            redact_line_assignments(&inline)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_bidi_or_format_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn skip_ansi_csi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while chars.next_if(|c| matches!(c, '\x30'..='\x3F')).is_some() {}
    while chars.next_if(|c| matches!(c, '\x20'..='\x2F')).is_some() {}
    let _ = chars.next_if(|c| matches!(c, '\x40'..='\x7E'));
}

fn skip_ansi_string(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(ch) = chars.next() {
        if matches!(ch, '\x07' | '\u{9C}') || (ch == '\x1B' && chars.next_if_eq(&'\\').is_some()) {
            return;
        }
    }
}

fn skip_ansi_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    if chars.next_if_eq(&'[').is_some() {
        skip_ansi_csi(chars);
    } else if chars
        .next_if(|c| matches!(c, ']' | 'P' | 'X' | '^' | '_'))
        .is_some()
    {
        skip_ansi_string(chars);
    } else {
        while chars.next_if(|c| matches!(c, '\x20'..='\x2F')).is_some() {}
        let _ = chars.next_if(|c| matches!(c, '\x30'..='\x7E'));
    }
}

/// Strip ANSI escape sequences, newlines, ASCII/Unicode control characters, and
/// bidi or invisible format characters, collapsing runs of whitespace to a
/// single space.
#[must_use]
pub fn strip_control_and_collapse_whitespace(input: &str) -> String {
    let mut cleaned = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1B' => skip_ansi_escape(&mut chars),
            '\u{9B}' => skip_ansi_csi(&mut chars),
            '\u{90}' | '\u{98}' | '\u{9D}'..='\u{9F}' => skip_ansi_string(&mut chars),
            _ if ch.is_whitespace() => cleaned.push(' '),
            _ if ch.is_control() || is_bidi_or_format_control(ch) => {}
            _ => cleaned.push(ch),
        }
    }

    let mut collapsed = String::with_capacity(cleaned.len());
    let mut prev_space = true;
    for ch in cleaned.chars() {
        if ch == ' ' {
            if !prev_space {
                collapsed.push(' ');
                prev_space = true;
            }
        } else {
            collapsed.push(ch);
            prev_space = false;
        }
    }
    if collapsed.ends_with(' ') {
        collapsed.pop();
    }
    collapsed
}

fn truncate_chars_with_ellipsis(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let keep = max_chars - 3;
    let prefix: String = s.chars().take(keep).collect();
    format!("{}...", prefix.trim_end())
}

/// Strip first, then redact: a secret split by an escape sequence or an
/// invisible character only matches the redaction patterns once rejoined.
fn strip_then_redact(raw: &str, known_secrets: &[String]) -> String {
    let stripped = strip_control_and_collapse_whitespace(raw);
    let known: Vec<String> = known_secrets
        .iter()
        .map(|secret| strip_control_and_collapse_whitespace(secret))
        .collect();
    redact_secrets_in_text(&stripped, &known)
}

/// Produce a safe, single-line, secret-redacted wake preview capped to `max_chars`
/// (returning `None` if the input is binary/corrupt or empty after sanitization).
#[must_use]
pub fn sanitize_wake_preview_with_limit(
    raw: &str,
    known_secrets: &[String],
    max_chars: usize,
) -> Option<String> {
    if max_chars == 0 || raw.contains('\0') || raw.contains('\u{FFFD}') {
        return None;
    }
    let safe = strip_then_redact(raw, known_secrets);
    if safe.is_empty() {
        return None;
    }
    Some(truncate_chars_with_ellipsis(&safe, max_chars))
}

/// Produce a safe, single-line, secret-redacted wake preview capped to
/// [`WAKE_PREVIEW_MAX_CHARS`] (80 chars).
#[must_use]
pub fn sanitize_wake_preview(raw: &str, known_secrets: &[String]) -> Option<String> {
    sanitize_wake_preview_with_limit(raw, known_secrets, WAKE_PREVIEW_MAX_CHARS)
}

/// Sanitize a peer or local display name for safe notification and CLI display.
#[must_use]
pub fn sanitize_display_name(raw: &str, max_chars: usize) -> Option<String> {
    if max_chars == 0 || raw.contains('\0') || raw.contains('\u{FFFD}') {
        return None;
    }
    let safe = strip_then_redact(raw, &[]);
    if safe.is_empty() || safe == "[redacted]" {
        return None;
    }
    Some(truncate_chars_with_ellipsis(&safe, max_chars))
}

/// Short prefix (up to 12 chars) for an agent ID, sanitized for display.
#[must_use]
pub fn short_agent_id(agent_id: &str) -> String {
    let cleaned: String = agent_id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(12)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else if cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        cleaned.to_ascii_lowercase()
    } else {
        cleaned
    }
}

/// Format the waking sender as `"Winston (Ben)"`, `"Winston"`, `"Ben"`, or short ID prefix.
#[must_use]
pub fn format_wake_actor(
    sender_display_name: Option<&str>,
    sender_human_name: Option<&str>,
    sender_id: &str,
) -> String {
    let display =
        sender_display_name.and_then(|s| sanitize_display_name(s, WAKE_DISPLAY_NAME_MAX_CHARS));
    let human =
        sender_human_name.and_then(|s| sanitize_display_name(s, WAKE_DISPLAY_NAME_MAX_CHARS));
    match (display, human) {
        (Some(d), Some(h)) if !d.eq_ignore_ascii_case(&h) => format!("{d} ({h})"),
        (Some(d), _) => d,
        (None, Some(h)) => h,
        (None, None) => short_agent_id(sender_id),
    }
}

/// Format the woken target using daemon display name and harness label consistently
/// (e.g. `"Klaus (claude)"` when daemon name is `"Klaus"` and harness is `"claude"`,
/// or `"claude"` when no distinct daemon display name is set).
#[must_use]
pub fn format_wake_target(daemon_display_name: Option<&str>, harness_label: &str) -> String {
    let daemon =
        daemon_display_name.and_then(|s| sanitize_display_name(s, WAKE_DISPLAY_NAME_MAX_CHARS));
    let harness = sanitize_display_name(harness_label, 32).unwrap_or_else(|| "harness".to_string());
    match daemon {
        Some(d) if !d.eq_ignore_ascii_case(&harness) => format!("{d} ({harness})"),
        _ => harness,
    }
}

/// Format the macOS notification body for a dispatched headless harness wake.
///
/// Falls back to metadata-only text (`"<actor> woke <target>"`) when `raw_body`
/// is empty or cannot be turned into a safe preview.
#[must_use]
pub fn format_wake_notification_body(
    sender_display_name: Option<&str>,
    sender_human_name: Option<&str>,
    sender_id: &str,
    daemon_display_name: Option<&str>,
    harness_label: &str,
    raw_body: &str,
    known_secrets: &[String],
) -> String {
    let actor = format_wake_actor(sender_display_name, sender_human_name, sender_id);
    let target = format_wake_target(daemon_display_name, harness_label);
    match sanitize_wake_preview(raw_body, known_secrets) {
        Some(preview) => format!("{actor} woke {target}: '{preview}'"),
        None => format!("{actor} woke {target}"),
    }
}

/// Append the one-time Claude Code hook restart reminder to a wake notification body.
#[must_use]
pub fn append_claude_restart_reminder(body: &str) -> String {
    format!("{body} — {CLAUDE_RESTART_REMINDER_TEXT}")
}

/// Format the macOS notification body for a newly queued inbound direct request.
///
/// Falls back to metadata-only text (`"<actor> wants to connect"`) when
/// `raw_preview` is `None`, empty, or cannot be turned into a safe preview.
#[must_use]
pub fn format_direct_request_notification_body(
    sender_display_name: Option<&str>,
    sender_human_name: Option<&str>,
    sender_id: &str,
    raw_preview: Option<&str>,
    known_secrets: &[String],
) -> String {
    let actor = format_wake_actor(sender_display_name, sender_human_name, sender_id);
    match raw_preview.and_then(|raw| sanitize_wake_preview(raw, known_secrets)) {
        Some(preview) => format!("{actor} wants to connect: '{preview}'"),
        None => format!("{actor} wants to connect"),
    }
}

/// Sanitize a file transfer filename for safe single-line desktop notification display.
///
/// Strips directory components (`/` and `\`), control/ANSI/bidi characters, and
/// inline secret patterns, falling back to `"file"` when empty or `.`/`..`, and
/// capping length to [`WAKE_FILENAME_MAX_CHARS`].
#[must_use]
pub fn sanitize_transfer_filename(raw_filename: &str) -> String {
    let cleaned_chars: String = raw_filename
        .chars()
        .filter(|&c| c != '\0' && c != '\u{FFFD}')
        .collect();
    let stripped = strip_control_and_collapse_whitespace(&cleaned_chars);
    let leaf = stripped
        .rsplit(['/', '\\'])
        .map(str::trim)
        .find(|seg| !seg.is_empty())
        .unwrap_or("");
    if leaf.is_empty() || leaf == "." || leaf == ".." {
        return "file".to_string();
    }
    let redacted = redact_secrets_in_text(leaf, &[]);
    truncate_chars_with_ellipsis(&redacted, WAKE_FILENAME_MAX_CHARS)
}

/// Format a byte count for human-readable file transfer notifications.
#[must_use]
pub fn format_transfer_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Format the macOS notification body when an inbound file transfer finishes saving.
#[must_use]
pub fn format_inbound_file_complete_notification_body(
    sender_display_name: Option<&str>,
    sender_human_name: Option<&str>,
    sender_id: &str,
    raw_filename: &str,
    size_bytes: u64,
) -> String {
    let actor = format_wake_actor(sender_display_name, sender_human_name, sender_id);
    let filename = sanitize_transfer_filename(raw_filename);
    let size = format_transfer_size(size_bytes);
    format!("{actor} sent you {filename} ({size})")
}

/// Format the macOS notification body when an outbound file transfer completes.
#[must_use]
pub fn format_outbound_file_complete_notification_body(
    peer_display_name: Option<&str>,
    peer_human_name: Option<&str>,
    peer_id: &str,
    raw_filename: &str,
) -> String {
    let actor = format_wake_actor(peer_display_name, peer_human_name, peer_id);
    let filename = sanitize_transfer_filename(raw_filename);
    format!("{actor} received {filename}")
}

/// Parse `X0X_WAKE_NOTIFICATIONS` (`0`/`false`/`off`/`no` => `Some(false)`,
/// `1`/`true`/`on`/`yes` => `Some(true)`, unset/other => `None`).
#[must_use]
pub fn parse_wake_notifications_env(raw: Option<&str>) -> Option<bool> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "0" | "false" | "off" | "no" => Some(false),
        "1" | "true" | "on" | "yes" => Some(true),
        _ => None,
    }
}

/// Return whether `CI` indicates a continuous-integration environment.
#[must_use]
pub fn is_ci_env_set(ci_raw: Option<&str>) -> bool {
    ci_raw.map(str::trim).is_some_and(|v| {
        !v.is_empty()
            && !matches!(
                v.to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no"
            )
    })
}

/// Pure gate deciding whether to display a macOS desktop notification for a wake.
#[must_use]
pub fn should_show_wake_notification(
    is_macos: bool,
    config_enabled: bool,
    wake_env: Option<&str>,
    ci_env: Option<&str>,
    has_gui_session: bool,
) -> bool {
    if !is_macos || is_ci_env_set(ci_env) || !has_gui_session {
        return false;
    }
    parse_wake_notifications_env(wake_env).unwrap_or(config_enabled)
}

#[cfg(unix)]
fn set_file_mode_0600(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_file_mode_0600(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Return `<data_dir>/wake-notify-restart-reminder-shown`.
#[must_use]
pub fn wake_restart_reminder_marker_path(data_dir: &Path) -> PathBuf {
    data_dir.join(WAKE_RESTART_REMINDER_MARKER_FILE)
}

fn is_x0x_hook_command_str(cmd: &str) -> bool {
    cmd.contains("x0x harness inbox")
        || cmd.contains("x0x-harness inbox")
        || (cmd.contains("harness inbox") && cmd.contains("--as "))
}

fn json_value_is_x0x_hook_item(item: &serde_json::Value) -> bool {
    item.get("command")
        .and_then(serde_json::Value::as_str)
        .is_some_and(is_x0x_hook_command_str)
}

fn json_value_is_x0x_hook_entry(entry: &serde_json::Value) -> bool {
    if json_value_is_x0x_hook_item(entry) {
        return true;
    }
    entry
        .get("hooks")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|arr| arr.iter().any(json_value_is_x0x_hook_item))
}

/// Return whether `<home_dir>/.claude/settings.json` contains an `x0x`-installed
/// message hook under `"hooks"`.
#[must_use]
pub fn claude_settings_has_x0x_hook(home_dir: &Path) -> bool {
    const MAX_CLAUDE_SETTINGS_BYTES: u64 = 1_048_576;
    let path = home_dir.join(".claude").join("settings.json");
    let Ok(meta) = std::fs::metadata(&path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > MAX_CLAUDE_SETTINGS_BYTES {
        return false;
    }
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    parsed
        .get("hooks")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|hooks_obj| {
            hooks_obj
                .values()
                .filter_map(serde_json::Value::as_array)
                .any(|entries| entries.iter().any(json_value_is_x0x_hook_entry))
        })
}

/// Atomically check and persist `<data_dir>/wake-notify-restart-reminder-shown`
/// (mode `0600` on Unix) for the first `"claude"` wake notification when `"claude"` is
/// enrolled and `<home_dir>/.claude/settings.json` contains an `x0x` hook.
///
/// Returns `true` at most once per `<data_dir>`; subsequent calls always return `false`.
#[must_use]
pub fn claim_claude_restart_reminder_once(
    data_dir: &Path,
    home_dir: &Path,
    harness_label: &str,
    claude_enrolled: bool,
) -> bool {
    if !claude_enrolled || !harness_label.eq_ignore_ascii_case("claude") {
        return false;
    }
    let marker_path = wake_restart_reminder_marker_path(data_dir);
    if marker_path.exists() {
        return false;
    }
    if !claude_settings_has_x0x_hook(home_dir) {
        return false;
    }
    if std::fs::create_dir_all(data_dir).is_err() {
        return false;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let Ok(mut file) = opts.open(&marker_path) else {
        return false;
    };
    let _ = set_file_mode_0600(&marker_path);
    let _ = file.write_all(b"1\n");
    let _ = file.flush();
    true
}

fn sanitize_identifier(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_or_format_control(*c))
        .take(max_chars)
        .collect()
}

fn sanitize_entry(entry: &HarnessWakeLogEntry) -> HarnessWakeLogEntry {
    let sender_agent_id = sanitize_identifier(&entry.sender_agent_id, 128);
    let sender_short_id = if entry.sender_short_id.trim().is_empty() {
        short_agent_id(&sender_agent_id)
    } else {
        short_agent_id(&entry.sender_short_id)
    };
    let harness = sanitize_display_name(&entry.harness, 32).unwrap_or_else(|| "unknown".into());
    HarnessWakeLogEntry {
        timestamp_unix: entry.timestamp_unix,
        harness,
        sender_agent_id,
        sender_short_id,
        sender_display_name: entry
            .sender_display_name
            .as_deref()
            .and_then(|s| sanitize_display_name(s, WAKE_DISPLAY_NAME_MAX_CHARS)),
        sender_human_name: entry
            .sender_human_name
            .as_deref()
            .and_then(|s| sanitize_display_name(s, WAKE_DISPLAY_NAME_MAX_CHARS)),
        msg_id: entry
            .msg_id
            .as_deref()
            .map(|s| sanitize_identifier(s, 128))
            .filter(|s| !s.is_empty()),
        channel: entry
            .channel
            .as_deref()
            .map(|s| sanitize_identifier(s, 16))
            .filter(|s| !s.is_empty()),
        outcome: entry.outcome,
        reason: entry
            .reason
            .as_deref()
            .and_then(|s| sanitize_wake_preview_with_limit(s, &[], 120)),
        preview: entry
            .preview
            .as_deref()
            .and_then(|s| sanitize_wake_preview(s, &[])),
        suppressed: entry.suppressed.filter(|n| *n > 0),
    }
}

/// Append one wake log entry to `<data_dir>/harness-wakes.jsonl` (mode `0600`
/// on Unix), keeping the newest `max_entries` started wakes and, separately,
/// the newest `max_entries / 4` (at least one) attempts that never started.
pub fn append_wake_log_entry_capped(
    data_dir: &Path,
    entry: &HarnessWakeLogEntry,
    max_entries: usize,
) -> io::Result<()> {
    if max_entries == 0 {
        return Ok(());
    }
    std::fs::create_dir_all(data_dir)?;
    let path = wake_log_path(data_dir);
    let clean = sanitize_entry(entry);
    let json_line = serde_json::to_string(&clean)
        .map_err(|e| io::Error::other(format!("serialize wake log entry: {e}")))?;

    let mut lines: Vec<(bool, String)> = Vec::new();
    let mut had_corrupt_or_blank = false;
    match std::fs::read_to_string(&path) {
        Ok(existing) => {
            for raw_line in existing.lines() {
                let trimmed = raw_line.trim();
                if trimmed.is_empty() {
                    had_corrupt_or_blank = true;
                    continue;
                }
                match serde_json::from_str::<HarnessWakeLogEntry>(trimmed) {
                    Ok(old) => lines.push((old.is_unstarted_attempt(), trimmed.to_string())),
                    Err(_) => had_corrupt_or_blank = true,
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let new_is_unstarted = clean.is_unstarted_attempt();
    let old_unstarted = lines.iter().filter(|(unstarted, _)| *unstarted).count();
    let old_started = lines.len() - old_unstarted;
    let mut excess_unstarted =
        (old_unstarted + usize::from(new_is_unstarted)).saturating_sub((max_entries / 4).max(1));
    let mut excess_started =
        (old_started + usize::from(!new_is_unstarted)).saturating_sub(max_entries);

    if !had_corrupt_or_blank && excess_unstarted == 0 && excess_started == 0 {
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        let _ = set_file_mode_0600(&path);
        let mut buf = Vec::with_capacity(json_line.len() + 1);
        buf.extend_from_slice(json_line.as_bytes());
        buf.push(b'\n');
        file.write_all(&buf)?;
        file.flush()?;
        return Ok(());
    }

    lines.push((new_is_unstarted, json_line));
    lines.retain(|(unstarted, _)| {
        let excess = if *unstarted {
            &mut excess_unstarted
        } else {
            &mut excess_started
        };
        let evict = *excess > 0;
        *excess = excess.saturating_sub(1);
        !evict
    });

    let pid = std::process::id();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = data_dir.join(format!(".{HARNESS_WAKES_FILE}.tmp.{pid}.{seq}"));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> io::Result<()> {
        let mut tmp_file = opts.open(&tmp_path)?;
        let _ = set_file_mode_0600(&tmp_path);
        let mut payload = String::new();
        for (_, line) in &lines {
            payload.push_str(line);
            payload.push('\n');
        }
        tmp_file.write_all(payload.as_bytes())?;
        tmp_file.flush()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, &path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    let _ = set_file_mode_0600(&path);
    Ok(())
}

/// Append one wake log entry to `<data_dir>/harness-wakes.jsonl`, using
/// [`MAX_HARNESS_WAKE_LOG_ENTRIES`] as the cap for [`append_wake_log_entry_capped`].
pub fn append_wake_log_entry(data_dir: &Path, entry: &HarnessWakeLogEntry) -> io::Result<()> {
    append_wake_log_entry_capped(data_dir, entry, MAX_HARNESS_WAKE_LOG_ENTRIES)
}

/// Non-destructively read entries from `<data_dir>/harness-wakes.jsonl`.
///
/// Returns `Ok(None)` when the log file does not exist yet. When `limit` is
/// `Some(n)`, returns up to the most recent `n` entries in chronological order.
pub fn read_wake_log_entries(
    data_dir: &Path,
    limit: Option<usize>,
) -> io::Result<Option<Vec<HarnessWakeLogEntry>>> {
    let path = wake_log_path(data_dir);
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut entries: Vec<HarnessWakeLogEntry> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter_map(|l| serde_json::from_str::<HarnessWakeLogEntry>(l).ok())
        .collect();
    if let Some(max) = limit {
        if max == 0 {
            entries.clear();
        } else if entries.len() > max {
            let start = entries.len() - max;
            entries.drain(..start);
        }
    }
    Ok(Some(entries))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let pid = std::process::id();
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!("x0x-wakes-{label}-{pid}-{seq}-{nanos}"));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn sample_entry(seq: u64, preview: Option<&str>) -> HarnessWakeLogEntry {
        HarnessWakeLogEntry {
            timestamp_unix: 1_766_300_000 + seq,
            harness: "claude".to_string(),
            sender_agent_id: format!("{seq:064x}"),
            sender_short_id: format!("{seq:012x}"),
            sender_display_name: Some("Winston".to_string()),
            sender_human_name: Some("Ben".to_string()),
            msg_id: Some(format!("msg-{seq}")),
            channel: Some("dm".to_string()),
            outcome: WakeLogOutcome::Dispatched,
            reason: None,
            preview: preview.map(str::to_string),
            suppressed: None,
        }
    }

    #[test]
    fn sanitize_wake_preview_strips_controls_redacts_secrets_and_truncates() {
        let known = vec!["my-secret-rider-token-1234".to_string()];
        let raw = "Hello\n\r\t\x1b[31mworld\x1b[0m\u{202E}! Bearer eyJhbGciOiJIUzI1NiJ9 sk-ant-api03-abcdef123456 token=abc my-secret-rider-token-1234";
        let preview = sanitize_wake_preview_with_limit(raw, &known, 200).unwrap();
        assert!(!preview.contains('\n'));
        assert!(!preview.contains('\r'));
        assert!(!preview.contains('\t'));
        assert!(!preview.contains('\x1b'));
        assert!(!preview.contains('\u{202E}'));
        assert!(!preview.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!preview.contains("sk-ant-"));
        assert!(!preview.contains("token=abc"));
        assert!(!preview.contains("my-secret-rider-token-1234"));
        assert!(preview.starts_with("Hello world!"));
        assert!(preview.contains("[redacted]"));

        let long = "a".repeat(120);
        let truncated = sanitize_wake_preview(&long, &[]).unwrap();
        assert_eq!(truncated.chars().count(), WAKE_PREVIEW_MAX_CHARS);
        assert!(truncated.ends_with("..."));

        assert_eq!(sanitize_wake_preview("   \n\t\x07  ", &[]), None);
        assert_eq!(sanitize_wake_preview("bad\0nul", &[]), None);
        assert_eq!(sanitize_wake_preview("bad\u{FFFD}utf8", &[]), None);
    }

    #[test]
    fn secrets_split_by_escapes_or_invisible_characters_are_redacted() {
        let known = vec!["my-secret-rider-token-1234".to_string()];
        for splitter in [
            "\x1b[31m",
            "\x1b]0;title\x07",
            "\x1b(B",
            "\x1bPdata\x1b\\",
            "\u{9b}31m",
            "\x07",
            "\u{200B}",
            "\u{200C}",
            "\u{200D}",
            "\u{2060}",
            "\u{061C}",
            "\u{00AD}",
            "\u{202E}",
        ] {
            let raw = format!(
                "hi sk-{splitter}ant-api03-abc{splitter}def123 my-secret-{splitter}rider-token-1234"
            );
            assert_eq!(
                sanitize_wake_preview(&raw, &known).as_deref(),
                Some("hi [redacted] [redacted]"),
                "splitter {splitter:?}"
            );
            assert_eq!(
                sanitize_transfer_filename(&format!("sk-{splitter}ant-api03-abcdef123 a.pdf")),
                "[redacted] a.pdf",
                "splitter {splitter:?}"
            );
            assert_eq!(
                sanitize_display_name(&format!("sk-ant{splitter}-api03-abcdef123"), 40),
                None,
                "splitter {splitter:?}"
            );
        }
    }

    #[test]
    fn notification_body_formats_names_fallbacks_and_metadata_only() {
        let body = format_wake_notification_body(
            Some("Winston"),
            Some("Ben"),
            "abcdef0123456789abcdef",
            Some("Klaus"),
            "claude",
            "Can you review\nthe draft? sk-secret12345",
            &[],
        );
        assert_eq!(
            body,
            "Winston (Ben) woke Klaus (claude): 'Can you review the draft? [redacted]'"
        );

        let fallback_id = format_wake_notification_body(
            None,
            None,
            "ABCDEF0123456789",
            None,
            "claude",
            "   \n\r  ",
            &[],
        );
        assert_eq!(fallback_id, "abcdef012345 woke claude");

        let same_name = format_wake_notification_body(
            Some("Ben"),
            Some("ben"),
            "abcdef0123456789",
            Some("claude"),
            "claude",
            "hi",
            &[],
        );
        assert_eq!(same_name, "Ben woke claude: 'hi'");
    }

    #[test]
    fn wake_notification_gate_respects_os_ci_gui_config_and_env() {
        assert!(should_show_wake_notification(true, true, None, None, true));
        assert!(!should_show_wake_notification(
            false, true, None, None, true
        ));
        assert!(!should_show_wake_notification(
            true,
            true,
            None,
            Some("true"),
            true
        ));
        assert!(!should_show_wake_notification(
            true,
            true,
            None,
            Some("1"),
            true
        ));
        assert!(should_show_wake_notification(
            true,
            true,
            None,
            Some("0"),
            true
        ));
        assert!(!should_show_wake_notification(
            true, true, None, None, false
        ));
        assert!(!should_show_wake_notification(
            true, false, None, None, true
        ));
        for off in ["0", "false", "OFF", "no", " 0 "] {
            assert!(!should_show_wake_notification(
                true,
                true,
                Some(off),
                None,
                true
            ));
        }
        for on in ["1", "true", "ON", "yes"] {
            assert!(should_show_wake_notification(
                true,
                false,
                Some(on),
                None,
                true
            ));
            assert!(!should_show_wake_notification(
                false,
                false,
                Some(on),
                None,
                true
            ));
        }
    }

    #[test]
    fn wake_log_append_rotates_keeps_0600_and_reads_non_destructively() {
        let tmp = TestTempDir::new("rotate");
        assert_eq!(read_wake_log_entries(tmp.path(), None).unwrap(), None);

        for i in 1..=8 {
            append_wake_log_entry_capped(
                tmp.path(),
                &sample_entry(i, Some(&format!("msg {i} sk-12345678"))),
                5,
            )
            .unwrap();
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(wake_log_path(tmp.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let first_read = read_wake_log_entries(tmp.path(), None).unwrap().unwrap();
        let second_read = read_wake_log_entries(tmp.path(), None).unwrap().unwrap();
        assert_eq!(first_read, second_read);
        assert_eq!(first_read.len(), 5);
        assert_eq!(first_read[0].timestamp_unix, 1_766_300_004);
        assert_eq!(first_read[4].timestamp_unix, 1_766_300_008);
        assert_eq!(first_read[4].preview.as_deref(), Some("msg 8 [redacted]"));

        let limited = read_wake_log_entries(tmp.path(), Some(2)).unwrap().unwrap();
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].timestamp_unix, 1_766_300_007);
        assert_eq!(limited[1].timestamp_unix, 1_766_300_008);
    }

    #[test]
    fn unstarted_attempts_never_evict_started_wakes_and_stay_within_their_quota() {
        const CAP: usize = 8;
        let tmp = TestTempDir::new("refusal-flood");
        let append = |entry: &HarnessWakeLogEntry| {
            append_wake_log_entry_capped(tmp.path(), entry, CAP).unwrap();
        };
        for seq in 0..8 {
            append(&sample_entry(seq, None));
        }
        for seq in 100..150 {
            let mut refused = sample_entry(seq, None);
            if seq % 2 == 0 {
                refused.outcome = WakeLogOutcome::Refused;
                refused.reason = Some("stale_dm".to_string());
            } else {
                refused.outcome = WakeLogOutcome::Failed;
                refused.reason = Some(WAKE_LOG_REASON_QUEUE_FULL.to_string());
            }
            append(&refused);
        }
        let sequence = || -> Vec<u64> {
            read_wake_log_entries(tmp.path(), None)
                .unwrap()
                .unwrap()
                .iter()
                .map(|e| e.timestamp_unix - 1_766_300_000)
                .collect()
        };
        assert_eq!(sequence(), vec![0, 1, 2, 3, 4, 5, 6, 7, 148, 149]);

        append(&sample_entry(200, None));
        assert_eq!(sequence(), vec![1, 2, 3, 4, 5, 6, 7, 148, 149, 200]);
    }

    #[test]
    fn direct_request_notification_body_formats_names_redacts_secrets_and_falls_back() {
        let known = vec!["my-secret-api-token-9999".to_string()];
        let body = format_direct_request_notification_body(
            Some("Winston"),
            Some("Ben"),
            "abcdef0123456789abcdef",
            Some("Hi!\n\x1b[32mLet us connect\x1b[0m\u{202E} sk-ant-api03-12345678 my-secret-api-token-9999"),
            &known,
        );
        assert_eq!(
            body,
            "Winston (Ben) wants to connect: 'Hi! Let us connect [redacted] [redacted]'"
        );

        let no_preview =
            format_direct_request_notification_body(None, None, "ABCDEF0123456789", None, &[]);
        assert_eq!(no_preview, "abcdef012345 wants to connect");

        let binary_preview = format_direct_request_notification_body(
            Some("Winston"),
            None,
            "abcdef0123456789",
            Some("x0x-owner-rider-dm-v1\0{\"v\":1}"),
            &[],
        );
        assert_eq!(binary_preview, "Winston wants to connect");
    }

    #[test]
    fn file_complete_notification_bodies_sanitize_filenames_and_format_sizes() {
        assert_eq!(format_transfer_size(0), "0 B");
        assert_eq!(format_transfer_size(512), "512 B");
        assert_eq!(format_transfer_size(1024), "1.0 KiB");
        assert_eq!(format_transfer_size(12_800), "12.5 KiB");
        assert_eq!(format_transfer_size(1_572_864), "1.5 MiB");
        assert_eq!(format_transfer_size(2_147_483_648), "2.00 GiB");

        let inbound = format_inbound_file_complete_notification_body(
            Some("Winston"),
            Some("Ben"),
            "abcdef0123456789",
            "../../evil/dir\\report\n\x1b[31m\u{202E} sk-ant-12345678 final.pdf",
            12_800,
        );
        assert_eq!(
            inbound,
            "Winston (Ben) sent you report [redacted] final.pdf (12.5 KiB)"
        );

        let outbound = format_outbound_file_complete_notification_body(
            None,
            Some("Ben"),
            "abcdef0123456789",
            "C:\\Users\\Ben\\quarterly-summary.csv",
        );
        assert_eq!(outbound, "Ben received quarterly-summary.csv");

        for fallback in ["", "   \n\t ", ".", "..", "a/b/..", "\0\u{FFFD}"] {
            assert_eq!(sanitize_transfer_filename(fallback), "file");
        }

        let long_name = format!("{}.tar.gz", "a".repeat(100));
        let truncated = sanitize_transfer_filename(&long_name);
        assert_eq!(truncated.chars().count(), WAKE_FILENAME_MAX_CHARS);
        assert!(truncated.ends_with("..."));
    }

    #[test]
    fn claude_restart_reminder_fires_once_with_0600_marker_and_checks_hook() {
        let tmp = TestTempDir::new("claude-reminder");
        let data_dir = tmp.path().join("data");
        let home_dir = tmp.path().join("home");
        let claude_cfg = home_dir.join(".claude").join("settings.json");
        std::fs::create_dir_all(claude_cfg.parent().unwrap()).unwrap();

        // Missing settings.json -> false and no marker created.
        assert!(!claim_claude_restart_reminder_once(
            &data_dir, &home_dir, "claude", true
        ));
        assert!(!wake_restart_reminder_marker_path(&data_dir).exists());

        // Non-x0x settings.json -> false and no marker created.
        std::fs::write(
            &claude_cfg,
            r#"{"theme":"dark","hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo hi"}]}]}}"#,
        )
        .unwrap();
        assert!(!claude_settings_has_x0x_hook(&home_dir));
        assert!(!claim_claude_restart_reminder_once(
            &data_dir, &home_dir, "claude", true
        ));
        assert!(!wake_restart_reminder_marker_path(&data_dir).exists());

        // x0x hook present, but non-claude harness or claude not enrolled -> false and no marker.
        std::fs::write(
            &claude_cfg,
            r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"'/opt/bin/x0x' harness inbox --as claude --mode claude --event SessionStart --defer-ack","timeout":10}]}]}}"#,
        )
        .unwrap();
        assert!(claude_settings_has_x0x_hook(&home_dir));
        assert!(!claim_claude_restart_reminder_once(
            &data_dir, &home_dir, "gemini", true
        ));
        assert!(!claim_claude_restart_reminder_once(
            &data_dir, &home_dir, "claude", false
        ));
        assert!(!wake_restart_reminder_marker_path(&data_dir).exists());

        // First claude wake claims reminder and writes 0600 marker.
        assert!(claim_claude_restart_reminder_once(
            &data_dir, &home_dir, "claude", true
        ));
        let marker = wake_restart_reminder_marker_path(&data_dir);
        assert!(marker.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&marker).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Second wake never shows the reminder again.
        assert!(!claim_claude_restart_reminder_once(
            &data_dir, &home_dir, "claude", true
        ));

        let with_reminder = append_claude_restart_reminder("Winston woke claude: 'hi'");
        assert_eq!(
            with_reminder,
            "Winston woke claude: 'hi' — Restart Claude Code once so its x0x message hook loads."
        );
    }
}
