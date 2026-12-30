//! `x0x feedback draft [--output PATH] [--json]` — local sanitized debrief generator.
//!
//! Generates a Markdown onboarding/feedback draft for a human to review and edit.
//! Never sends, uploads, or posts anything, never reads `*.key` files, and never
//! spawns `launchctl` or `systemctl`.

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use x0x_client::redact::{
    redact_inline_secret_patterns, redact_line_assignments, redact_quoted, strip_pem_blocks,
    Redactor,
};

use crate::cli::{DaemonClient, OutputFormat};

/// Notice placed at the top of every draft and printed by the CLI.
pub const NEVER_SENDS_NOTICE: &str = "LOCAL DRAFT ONLY: x0x never sends, uploads, or posts this file. Review and edit it before sharing it yourself.";

const MAX_LOG_WARNINGS: usize = 20;
const LOG_TAIL_READ_BYTES: u64 = 128 * 1024;
const MAX_LOG_LINE_CHARS: usize = 240;
const MAX_CONFIG_FILE_BYTES: u64 = 256 * 1024;
const API_TOKEN_READ_BYTES: u64 = 4096;
const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const SHORT_ID_CHARS: usize = 8;
const MIN_MNEMONIC_RUN: usize = 12;
const MIN_B64_BLOB_LEN: usize = 32;
const MAX_DEFAULT_COLLISIONS: u32 = 99;

/// Sanitizer combining the shared `x0x_client::redact` rules with extra rules
/// for recovery phrases, emails, JWTs, private-key assignments, and all-letter
/// base64 blobs.
#[derive(Debug, Clone)]
pub struct FeedbackSanitizer {
    redactor: Redactor,
}

impl FeedbackSanitizer {
    #[must_use]
    pub fn new(known_secrets: Vec<String>, home_dir: Option<&Path>) -> Self {
        Self {
            redactor: Redactor::new(known_secrets, None, home_dir, None),
        }
    }

    /// Sanitize arbitrary text for inclusion in the feedback draft.
    #[must_use]
    pub fn sanitize(&self, input: &str) -> String {
        let mut text = strip_ansi_and_control(input);
        text = strip_pem_blocks(&text);
        text = redact_recovery_phrases(&text);
        text = text
            .split('\n')
            .map(|line| {
                let line = redact_multi_word_secrets(line);
                let inline = redact_inline_secret_patterns(&line);
                let extra_inline = redact_extra_inline_tokens(&inline);
                let assigned = redact_line_assignments(&extra_inline);
                redact_extra_assignments(&assigned)
            })
            .collect::<Vec<_>>()
            .join("\n");
        text = redact_emails(&text);
        text = self.redactor.scrub(&text);
        redact_extra_base64_blobs(&text)
    }

    /// Sanitize and bound one daemon log line (reducing JSON log lines to summary
    /// fields). Quoted spans are redacted: they carry message, payload and name text.
    #[must_use]
    pub fn sanitize_log_line(&self, line: &str) -> String {
        let trimmed = line.trim();
        let reduced = if trimmed.starts_with('{') {
            match serde_json::from_str::<serde_json::Value>(trimmed) {
                Ok(value) => summarize_json_log(&value),
                Err(_) => redact_quoted(trimmed),
            }
        } else {
            redact_quoted(trimmed)
        };
        truncate_chars(&self.sanitize(&reduced), MAX_LOG_LINE_CHARS)
    }
}

fn summarize_json_log(value: &serde_json::Value) -> String {
    let field = |key: &str| value.get(key).and_then(|v| v.as_str()).unwrap_or("");
    let message = value
        .pointer("/fields/message")
        .and_then(|v| v.as_str())
        .or_else(|| value.get("message").and_then(|v| v.as_str()))
        .unwrap_or("");
    format!(
        "{} {} {}: {}",
        field("timestamp"),
        field("level"),
        field("target"),
        redact_quoted(message)
    )
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push_str(" [cut]");
    out
}

fn strip_ansi_and_control(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\n' || c == '\t' || !c.is_control() {
            out.push(c);
        }
    }
    out
}

fn redact_recovery_phrases(input: &str) -> String {
    input
        .split('\n')
        .map(redact_recovery_phrase_line)
        .collect::<Vec<_>>()
        .join("\n")
}

fn redact_recovery_phrase_line(line: &str) -> String {
    const LABELED_KEYS: &[&str] = &[
        "recovery_phrase",
        "recovery phrase",
        "seed_phrase",
        "seed phrase",
        "mnemonic",
    ];
    let lower = line.to_ascii_lowercase();
    let mut best: Option<usize> = None;
    for key in LABELED_KEYS {
        let mut search = 0;
        while let Some(rel) = lower[search..].find(key) {
            let idx = search + rel;
            let prev_word = idx > 0
                && (lower.as_bytes()[idx - 1].is_ascii_alphanumeric()
                    || lower.as_bytes()[idx - 1] == b'_');
            let mut sep = idx + key.len();
            if idx > 0
                && matches!(lower.as_bytes()[idx - 1], b'"' | b'\'')
                && sep < lower.len()
                && lower.as_bytes()[sep] == lower.as_bytes()[idx - 1]
            {
                sep += 1;
            }
            while sep < lower.len() && matches!(lower.as_bytes()[sep], b' ' | b'\t') {
                sep += 1;
            }
            if !prev_word && sep < lower.len() && matches!(lower.as_bytes()[sep], b'=' | b':') {
                let mut val_start = sep + 1;
                while val_start < lower.len() && matches!(lower.as_bytes()[val_start], b' ' | b'\t')
                {
                    val_start += 1;
                }
                best = Some(best.map_or(val_start, |prev| prev.min(val_start)));
                break;
            }
            search = idx + key.len();
        }
    }
    if let Some(val_start) = best {
        return format!("{}[redacted]", &line[..val_start]);
    }
    redact_bip39_runs(line)
}

fn is_bip39_token(raw: &str) -> bool {
    let trimmed = raw
        .trim_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_ascii_lowercase();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    x0x_identity::recovery::is_bip39_word(&trimmed)
}

fn is_word_index_prefix(raw: &str) -> bool {
    let stripped = raw.trim_end_matches(['.', ')', ':']);
    !stripped.is_empty()
        && stripped.len() <= 2
        && stripped.bytes().all(|b| b.is_ascii_digit())
        && stripped.len() < raw.len()
}

fn redact_bip39_runs(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut tokens: Vec<(usize, usize, bool, bool)> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b',' {
            i += 1;
        }
        let tok = &line[start..i];
        tokens.push((start, i, is_bip39_token(tok), is_word_index_prefix(tok)));
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut idx = 0;
    while idx < tokens.len() {
        if !tokens[idx].2 {
            idx += 1;
            continue;
        }
        let run_start = if idx > 0 && tokens[idx - 1].3 {
            tokens[idx - 1].0
        } else {
            tokens[idx].0
        };
        let mut word_count = 0usize;
        let mut run_end = tokens[idx].1;
        while idx < tokens.len() {
            if tokens[idx].2 {
                word_count += 1;
                run_end = tokens[idx].1;
                idx += 1;
            } else if tokens[idx].3 && idx + 1 < tokens.len() && tokens[idx + 1].2 {
                idx += 1;
            } else {
                break;
            }
        }
        if word_count >= MIN_MNEMONIC_RUN {
            ranges.push((run_start, run_end));
        }
    }

    if ranges.is_empty() {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0;
    for (start, end) in ranges {
        out.push_str(&line[cursor..start]);
        out.push_str("[redacted-recovery-phrase]");
        cursor = end;
    }
    out.push_str(&line[cursor..]);
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

fn match_extra_token_prefix(rest: &str) -> Option<usize> {
    const PREFIXES: &[(&str, usize)] = &[
        ("AKIA", 12),
        ("xoxb-", 4),
        ("xoxp-", 4),
        ("xoxa-", 4),
        ("xoxs-", 4),
        ("x0x_tok_", 4),
    ];
    for &(prefix, min_tail) in PREFIXES {
        if rest.starts_with(prefix) {
            let bytes = rest.as_bytes();
            let mut end = prefix.len();
            while end < bytes.len() && is_token_char(bytes[end]) {
                end += 1;
            }
            if end >= prefix.len() + min_tail {
                return Some(end);
            }
        }
    }
    if rest.starts_with("eyJ") {
        let bytes = rest.as_bytes();
        let mut end = 0;
        while end < bytes.len() && is_token_char(bytes[end]) {
            end += 1;
        }
        let candidate = &rest[..end];
        let mut parts = candidate.split('.');
        if let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            if h.len() >= 8 && p.len() >= 8 && s.len() >= 8 {
                return Some(end);
            }
        }
    }
    None
}

fn redact_extra_inline_tokens(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < line.len() {
        let prev_word = i > 0
            && (bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'_'
                || bytes[i - 1] == b'-');
        if !prev_word {
            if let Some(len) = match_extra_token_prefix(&line[i..]) {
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

fn is_extra_secret_key(ident: &str) -> bool {
    let norm = ident.to_ascii_lowercase().replace('-', "_");
    const KEYS: &[&str] = &[
        "private_key",
        "secret_key",
        "signing_key",
        "passphrase",
        "authorization",
        "cookie",
        "mnemonic",
        "recovery_phrase",
        "seed_phrase",
    ];
    KEYS.iter()
        .any(|k| norm == *k || norm.ends_with(&format!("_{k}")))
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Redact an unquoted `authorization`, `cookie` or `passphrase` value to the end
/// of the line, because these values can contain spaces.
fn redact_multi_word_secrets(line: &str) -> String {
    const KEYS: &[&str] = &["authorization", "cookie", "passphrase"];
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !is_ident_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_ident_byte(bytes[i]) {
            i += 1;
        }
        let ident = line[start..i].to_ascii_lowercase().replace('-', "_");
        if !KEYS
            .iter()
            .any(|k| ident == *k || ident.ends_with(&format!("_{k}")))
        {
            continue;
        }
        let mut sep = i;
        if start > 0
            && matches!(bytes[start - 1], b'"' | b'\'')
            && bytes.get(sep) == Some(&bytes[start - 1])
        {
            sep += 1;
        }
        while matches!(bytes.get(sep), Some(b' ' | b'\t')) {
            sep += 1;
        }
        let is_path_separator = line[sep..].starts_with("::");
        if is_path_separator || !matches!(bytes.get(sep), Some(b'=' | b':')) {
            continue;
        }
        let mut value = sep + 1;
        while matches!(bytes.get(value), Some(b' ' | b'\t')) {
            value += 1;
        }
        if value < bytes.len() && !matches!(bytes[value], b'"' | b'\'') {
            return format!("{}[redacted]", &line[..value]);
        }
    }
    line.to_string()
}

fn redact_extra_assignments(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if (b.is_ascii_alphabetic() || b == b'_') && (i == 0 || !is_ident_byte(bytes[i - 1])) {
            let mut end = i;
            while end < bytes.len() && is_ident_byte(bytes[end]) {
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
                && is_extra_secret_key(&line[i..end])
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

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn redact_emails(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if is_email_local_byte(bytes[i]) {
            let mut local_end = i;
            while local_end < bytes.len() && is_email_local_byte(bytes[local_end]) {
                local_end += 1;
            }
            if local_end < bytes.len() && bytes[local_end] == b'@' && local_end > i {
                let dom_start = local_end + 1;
                let mut dom_end = dom_start;
                while dom_end < bytes.len() && is_email_domain_byte(bytes[dom_end]) {
                    dom_end += 1;
                }
                while dom_end > dom_start && bytes[dom_end - 1] == b'.' {
                    dom_end -= 1;
                }
                let domain = &text[dom_start..dom_end];
                if let Some((_, tld)) = domain.rsplit_once('.') {
                    let has_label = !domain.starts_with('.') && !domain.contains("..");
                    if has_label && tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()) {
                        out.push_str("[redacted-email]");
                        i = dom_end;
                        continue;
                    }
                }
            }
            out.push_str(&text[i..local_end]);
            i = local_end;
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_extra_base64_blobs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.is_empty() {
            return;
        }
        let has_b64_marker = run.contains('+') || run.contains('/') || run.ends_with('=');
        let mostly_alpha = run.bytes().filter(|b| b.is_ascii_alphabetic()).count() >= 16;
        if run.len() >= MIN_B64_BLOB_LEN && has_b64_marker && mostly_alpha {
            out.push_str("[redacted]");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=') {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

fn short_prefix(id: &str) -> String {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let prefix: String = trimmed.chars().take(SHORT_ID_CHARS).collect();
    if trimmed.chars().count() > SHORT_ID_CHARS {
        format!("{prefix}…")
    } else {
        prefix
    }
}

fn open_regular_file(path: &Path) -> Result<std::fs::File> {
    let meta = std::fs::symlink_metadata(path).context("stat file")?;
    if !meta.file_type().is_file() {
        bail!("path is not a regular file");
    }
    let mut opts = std::fs::File::options();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).context("open file")?;
    if !file.metadata().context("stat opened file")?.is_file() {
        bail!("path is not a regular file");
    }
    Ok(file)
}

fn read_regular_text_bounded(path: &Path, limit: u64) -> Option<String> {
    if path.extension().and_then(|e| e.to_str()) == Some("key") {
        return None;
    }
    let file = open_regular_file(path).ok()?;
    let mut buf = String::new();
    file.take(limit).read_to_string(&mut buf).ok()?;
    Some(buf)
}

fn read_api_token_for_redaction(data_dir: &Path) -> Option<String> {
    let text = read_regular_text_bounded(&data_dir.join("api-token"), API_TOKEN_READ_BYTES)?;
    let token = text.trim().to_string();
    (!token.is_empty()).then_some(token)
}

/// Snapshot of local non-secret state rendered into the feedback draft.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FeedbackSnapshot {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub generated_unix: u64,
    pub daemon_reachable: bool,
    pub health_status: Option<String>,
    pub peers: Option<u64>,
    pub send_ready_peers: Option<u64>,
    pub uptime_secs: Option<u64>,
    pub daemon_version: Option<String>,
    pub human_name: Option<String>,
    pub display_name: Option<String>,
    pub machine_name: Option<String>,
    pub owner_id_prefix: Option<String>,
    pub key_source: Option<String>,
    pub harnesses: Vec<HarnessSummary>,
    pub autostart_summary: Vec<String>,
    /// `false` when no daemon log could be read, so an empty `warnings` means
    /// "not checked", not "none".
    pub log_file_found: bool,
    pub warnings: Vec<String>,
}

/// Sanitized summary of one enrolled local harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HarnessSummary {
    pub label: String,
    pub adapter: Option<String>,
    pub auto_wake: Option<bool>,
    pub allow_foreign_wake: Option<bool>,
    pub foreign_wake_profile: Option<String>,
    pub sub_agent_prefix: Option<String>,
}

fn is_warn_or_error_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(level) = val.get("level").and_then(|v| v.as_str()) {
                return matches!(
                    level.to_ascii_uppercase().as_str(),
                    "WARN" | "WARNING" | "ERROR"
                );
            }
        }
    }
    let upper = trimmed.to_ascii_uppercase();
    upper.contains(" ERROR ")
        || upper.contains(" WARN ")
        || upper.contains(" WARNING ")
        || upper.starts_with("ERROR:")
        || upper.starts_with("WARN:")
        || upper.starts_with("WARNING:")
        || upper.contains("[ERROR]")
        || upper.contains("[WARN]")
}

fn regular_file_mtime(path: &Path) -> Option<SystemTime> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    meta.file_type()
        .is_file()
        .then(|| meta.modified().unwrap_or(UNIX_EPOCH))
}

fn logs_in_dir(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            name.starts_with("x0xd") && name.ends_with(".log")
        })
        .map(|entry| entry.path())
        .collect()
}

fn read_log_tail(path: &Path) -> Option<String> {
    let mut file = open_regular_file(path).ok()?;
    let start = file
        .metadata()
        .ok()?
        .len()
        .saturating_sub(LOG_TAIL_READ_BYTES);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut bytes = Vec::new();
    file.take(LOG_TAIL_READ_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if start == 0 {
        return Some(text);
    }
    Some(
        text.split_once('\n')
            .map(|(_, rest)| rest.to_string())
            .unwrap_or_default(),
    )
}

/// Tail of the most recently written daemon log. Only one log is used: an older
/// one belongs to an earlier way of starting the daemon, and its warnings are
/// not recent.
fn newest_log_tail(data_dir: &Path, log_dir_override: Option<&Path>) -> Option<String> {
    let mut candidates = log_dir_override.map(logs_in_dir).unwrap_or_default();
    candidates.extend(logs_in_dir(&data_dir.join("logs")));
    candidates.push(data_dir.join("x0xd.log"));
    let mut dated: Vec<(SystemTime, PathBuf)> = candidates
        .into_iter()
        .filter_map(|path| Some((regular_file_mtime(&path)?, path)))
        .collect();
    dated.sort_by_key(|(mtime, _)| std::cmp::Reverse(*mtime));
    dated.iter().find_map(|(_, path)| read_log_tail(path))
}

fn without_leading_timestamp(line: &str) -> &str {
    let mut rest = line.trim_start();
    while let Some((token, tail)) = rest.split_once(' ') {
        let is_timestamp_part = token.starts_with(|c: char| c.is_ascii_digit())
            && token.contains([':', '-'])
            && token.bytes().all(|b| {
                b.is_ascii_digit() || matches!(b, b'-' | b':' | b'.' | b',' | b'+' | b'T' | b'Z')
            });
        if !is_timestamp_part {
            break;
        }
        rest = tail.trim_start();
    }
    rest
}

/// The last [`MAX_LOG_WARNINGS`] distinct warnings in chronological order, or
/// `None` when no log file could be read.
fn collect_recent_warnings(
    data_dir: &Path,
    log_dir_override: Option<&Path>,
    sanitizer: &FeedbackSanitizer,
) -> Option<Vec<String>> {
    let text = newest_log_tail(data_dir, log_dir_override)?;
    let mut seen = HashSet::new();
    let mut warnings = Vec::new();
    for line in text.lines().rev().filter(|l| is_warn_or_error_line(l)) {
        let line = sanitizer.sanitize_log_line(line);
        if seen.insert(without_leading_timestamp(&line).to_string()) {
            warnings.push(line);
            if warnings.len() >= MAX_LOG_WARNINGS {
                break;
            }
        }
    }
    warnings.reverse();
    Some(warnings)
}

fn collect_autostart_summary(
    data_dir: &Path,
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
) -> Vec<String> {
    let mut lines = Vec::new();
    let api_port = data_dir.join("api.port");
    lines.push(if api_port.exists() {
        "api.port file present".to_string()
    } else {
        "api.port file absent".to_string()
    });
    if let Some(home) = home_dir {
        let la = home.join("Library/LaunchAgents");
        for plist in ["com.saorsalabs.x0xd.plist", "com.saorsa.x0xd.plist"] {
            if la.join(plist).exists() {
                lines.push(format!(
                    "launchd LaunchAgent installed: ~/Library/LaunchAgents/{plist}"
                ));
            }
        }
    }
    if let Some(cfg) = config_dir {
        let unit = cfg.join("systemd/user/x0xd.service");
        if unit.exists() {
            lines.push("systemd user unit installed: x0xd.service".to_string());
        }
    }
    if data_dir.join("x0xd-autostart.ps1").exists() {
        lines.push("Windows autostart wrapper present: x0xd-autostart.ps1".to_string());
    }
    if lines.len() == 1 {
        lines.push(
            "no autostart unit/plist file detected (not checked via launchctl/systemctl)"
                .to_string(),
        );
    }
    lines
}

/// Accepts the array from `GET /owner/harnesses` and the label-keyed object the
/// daemon writes to `harnesses.json`.
fn parse_harnesses_from_value(val: &serde_json::Value) -> Vec<HarnessSummary> {
    let entries: Vec<&serde_json::Value> = match val.get("harnesses").unwrap_or(val) {
        serde_json::Value::Array(list) => list.iter().collect(),
        serde_json::Value::Object(by_label) => by_label.values().collect(),
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for entry in entries {
        let label = entry
            .get("label")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if label.is_empty() {
            continue;
        }
        let adapter = entry
            .get("adapter")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let auto_wake = entry.get("auto_wake").and_then(|v| v.as_bool());
        let allow_foreign_wake = entry.get("allow_foreign_wake").and_then(|v| v.as_bool());
        let foreign_wake_profile = entry
            .get("foreign_wake_profile")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let sub_agent_prefix = entry
            .get("sub_agent_id")
            .and_then(|v| v.as_str())
            .map(short_prefix)
            .filter(|s| !s.is_empty());
        out.push(HarnessSummary {
            label,
            adapter,
            auto_wake,
            allow_foreign_wake,
            foreign_wake_profile,
            sub_agent_prefix,
        });
    }
    out.sort_by(|a, b| a.label.cmp(&b.label));
    out
}

fn collect_offline_harnesses(data_dir: &Path) -> Vec<HarnessSummary> {
    if let Some(raw) =
        read_regular_text_bounded(&data_dir.join("harnesses.json"), MAX_CONFIG_FILE_BYTES)
    {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            let parsed = parse_harnesses_from_value(&val);
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    let harnesses_dir = data_dir.join("harnesses");
    let Ok(entries) = std::fs::read_dir(&harnesses_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let state_path = entry.path().join("state.json");
        let Some(raw) = read_regular_text_bounded(&state_path, MAX_CONFIG_FILE_BYTES) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        let label = val
            .get("label")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if label.is_empty() {
            continue;
        }
        out.push(HarnessSummary {
            label,
            adapter: val
                .get("adapter")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            auto_wake: val.get("auto_wake").and_then(|v| v.as_bool()),
            allow_foreign_wake: val.get("allow_foreign_wake").and_then(|v| v.as_bool()),
            foreign_wake_profile: val
                .get("foreign_wake_profile")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            sub_agent_prefix: val
                .get("sub_agent_id")
                .and_then(|v| v.as_str())
                .map(short_prefix)
                .filter(|s| !s.is_empty()),
        });
    }
    out.sort_by(|a, b| a.label.cmp(&b.label));
    out
}

async fn fetch_json_bounded(client: &DaemonClient, path: &str) -> Option<serde_json::Value> {
    tokio::time::timeout(HTTP_TIMEOUT, client.get(path))
        .await
        .ok()?
        .ok()
}

/// Collect a best-effort local snapshot without reading `*.key` files or spawning
/// `launchctl`/`systemctl`.
pub async fn collect_feedback_snapshot(
    data_dir: &Path,
    client: Option<&DaemonClient>,
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
    log_dir_override: Option<&Path>,
) -> (FeedbackSnapshot, FeedbackSanitizer) {
    let mut known_secrets = Vec::new();
    if let Some(tok) = read_api_token_for_redaction(data_dir) {
        known_secrets.push(tok);
    }
    let sanitizer = FeedbackSanitizer::new(known_secrets, home_dir);
    let generated_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut snap = FeedbackSnapshot {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        generated_unix,
        ..FeedbackSnapshot::default()
    };

    if let Some(client) = client {
        if let Some(health) = fetch_json_bounded(client, "/health").await {
            snap.daemon_reachable = true;
            snap.health_status = health
                .get("status")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            snap.peers = health.get("peers").and_then(|v| v.as_u64());
            snap.send_ready_peers = health.get("send_ready_peers").and_then(|v| v.as_u64());
            snap.uptime_secs = health.get("uptime_secs").and_then(|v| v.as_u64());
            snap.daemon_version = health
                .get("version")
                .and_then(|v| v.as_str())
                .map(str::to_string);
        }
    }

    if snap.daemon_reachable {
        if let Some(client) = client {
            if let Some(prof) = fetch_json_bounded(client, "/profile").await {
                let data = prof.get("data").unwrap_or(&prof);
                snap.human_name = data
                    .get("human_name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                snap.display_name = data
                    .get("display_name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                snap.machine_name = data
                    .get("machine_name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
            }
            if let Some(harnesses) = fetch_json_bounded(client, "/owner/harnesses").await {
                snap.harnesses = parse_harnesses_from_value(&harnesses);
            }
        }
    }

    if snap.human_name.is_none() && snap.display_name.is_none() && snap.machine_name.is_none() {
        if let Some(raw) =
            read_regular_text_bounded(&data_dir.join("profile.json"), MAX_CONFIG_FILE_BYTES)
        {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                snap.human_name = val
                    .get("human_name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                snap.display_name = val
                    .get("display_name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                snap.machine_name = val
                    .get("machine_name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
            }
        }
    }
    if let Some(raw) =
        read_regular_text_bounded(&data_dir.join("owner.json"), MAX_CONFIG_FILE_BYTES)
    {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if snap.human_name.is_none() {
                snap.human_name = val
                    .get("human_name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
            }
            snap.owner_id_prefix = val
                .get("user_id")
                .or_else(|| val.get("owner_id"))
                .and_then(|v| v.as_str())
                .map(short_prefix)
                .filter(|s| !s.is_empty());
            snap.key_source = val
                .get("key_source")
                .and_then(|v| v.as_str())
                .map(str::to_string);
        }
    }

    if snap.harnesses.is_empty() {
        snap.harnesses = collect_offline_harnesses(data_dir);
    }

    snap.autostart_summary = collect_autostart_summary(data_dir, home_dir, config_dir);
    if let Some(warnings) = collect_recent_warnings(data_dir, log_dir_override, &sanitizer) {
        snap.log_file_found = true;
        snap.warnings = warnings;
    }

    (snap, sanitizer)
}

/// Render a [`FeedbackSnapshot`] into sanitized Markdown with human-review sections.
#[must_use]
pub fn render_markdown(snap: &FeedbackSnapshot, sanitizer: &FeedbackSanitizer) -> String {
    let mut out = String::new();
    out.push_str("# x0x Feedback Draft\n\n");
    out.push_str(&format!("> **{NEVER_SENDS_NOTICE}**\n\n"));

    out.push_str("## Environment\n\n");
    out.push_str(&format!("- **x0x version:** {}\n", snap.version));
    out.push_str(&format!("- **OS / Arch:** {} / {}\n", snap.os, snap.arch));
    out.push_str(&format!(
        "- **Generated (unix secs):** {}\n",
        snap.generated_unix
    ));
    out.push('\n');

    out.push_str("## Daemon Health\n\n");
    if snap.daemon_reachable {
        out.push_str(&format!(
            "- **Reachable:** yes (status: {})\n",
            snap.health_status.as_deref().unwrap_or("unknown")
        ));
        if let Some(dv) = &snap.daemon_version {
            out.push_str(&format!("- **Daemon version:** {dv}\n"));
        }
        if let Some(peers) = snap.peers {
            out.push_str(&format!("- **Peers:** {peers}\n"));
        }
        if let Some(ready) = snap.send_ready_peers {
            out.push_str(&format!("- **Send-ready peers:** {ready}\n"));
        }
        if let Some(uptime) = snap.uptime_secs {
            out.push_str(&format!("- **Uptime (secs):** {uptime}\n"));
        }
    } else {
        out.push_str("- **Reachable:** no (collected offline)\n");
    }
    out.push('\n');

    out.push_str("## Profile & Setup\n\n");
    fn show(v: &Option<String>) -> &str {
        v.as_deref().unwrap_or("(not set)")
    }
    out.push_str(&format!("- **Human name:** {}\n", show(&snap.human_name)));
    out.push_str(&format!(
        "- **Display name:** {}\n",
        show(&snap.display_name)
    ));
    out.push_str(&format!(
        "- **Machine name:** {}\n",
        show(&snap.machine_name)
    ));
    out.push_str(&format!(
        "- **Owner ID (prefix):** {}\n",
        show(&snap.owner_id_prefix)
    ));
    if let Some(ks) = &snap.key_source {
        out.push_str(&format!("- **Key source:** {ks}\n"));
    }
    out.push('\n');

    out.push_str("## Enrolled Harnesses\n\n");
    if snap.harnesses.is_empty() {
        out.push_str("None found.\n\n");
    } else {
        for h in &snap.harnesses {
            let adapter = h.adapter.as_deref().unwrap_or("unknown");
            let auto_wake = h
                .auto_wake
                .map_or("unknown", |b| if b { "on" } else { "off" });
            let foreign = h
                .allow_foreign_wake
                .map_or("unknown", |b| if b { "on" } else { "off" });
            let profile = h.foreign_wake_profile.as_deref().unwrap_or("unset");
            let prefix = h.sub_agent_prefix.as_deref().unwrap_or("n/a");
            out.push_str(&format!(
                "- `{}` (adapter: {adapter}, auto_wake: {auto_wake}, allow_foreign_wake: {foreign}, foreign_wake_profile: {profile}, id: {prefix})\n",
                h.label
            ));
        }
        out.push('\n');
    }

    out.push_str("## Autostart / Supervisor\n\n");
    for line in &snap.autostart_summary {
        out.push_str(&format!("- {line}\n"));
    }
    out.push('\n');

    out.push_str(&format!(
        "## Recent Daemon Warnings / Errors (last {} distinct)\n\n",
        snap.warnings.len()
    ));
    if !snap.log_file_found {
        out.push_str("No log file was found, so warnings were not checked.\n\n");
    } else if snap.warnings.is_empty() {
        out.push_str("None found.\n\n");
    } else {
        out.push_str("```text\n");
        for line in &snap.warnings {
            out.push_str(line);
            out.push('\n');
        }
        out.push_str("```\n\n");
    }

    out.push_str("## What worked\n\n_Replace this line with your notes._\n\n");
    out.push_str("## What was confusing\n\n_Replace this line with your notes._\n\n");
    out.push_str("## Suggestions\n\n_Replace this line with your notes._\n");

    sanitizer.sanitize(&out)
}

fn write_file_create_new(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

/// Write `markdown` without overwriting any existing file.
///
/// When `explicit` is `Some`, fails if the file already exists. When `None`,
/// creates `<dir>/x0x-feedback-draft-<unix_secs>.md` (appending `-1`, `-2`, …
/// if that exact name already exists).
pub fn write_draft_no_overwrite(
    markdown: &str,
    explicit: Option<&Path>,
    default_dir: &Path,
    unix_secs: u64,
) -> Result<PathBuf> {
    if let Some(target) = explicit {
        if let Err(e) = write_file_create_new(target, markdown.as_bytes()) {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                bail!(
                    "refusing to overwrite existing file {}; pass a different --output path",
                    target.display()
                );
            }
            return Err(e).with_context(|| format!("write {}", target.display()));
        }
        return Ok(target.to_path_buf());
    }

    let primary = default_dir.join(format!("x0x-feedback-draft-{unix_secs}.md"));
    match write_file_create_new(&primary, markdown.as_bytes()) {
        Ok(()) => return Ok(primary),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| format!("write {}", primary.display())),
    }
    for n in 1..=MAX_DEFAULT_COLLISIONS {
        let candidate = default_dir.join(format!("x0x-feedback-draft-{unix_secs}-{n}.md"));
        match write_file_create_new(&candidate, markdown.as_bytes()) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("write {}", candidate.display())),
        }
    }
    bail!(
        "could not create a unique feedback draft file in {}",
        default_dir.display()
    );
}

/// `x0x feedback draft [--output PATH] [--json]`.
pub async fn draft(
    data_dir_override: Option<&Path>,
    instance: Option<&str>,
    api_override: Option<&str>,
    output: Option<&Path>,
    format: OutputFormat,
) -> Result<()> {
    let data_dir = x0x_client::rider::resolve_data_dir_with(data_dir_override, instance)?;
    let client =
        DaemonClient::new_with_data_dir(instance, api_override, data_dir_override, format).ok();
    let home_dir = dirs::home_dir();
    let config_dir = dirs::config_dir();
    let log_dir_override = std::env::var_os("X0X_LOG_DIR")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty());
    let (snap, sanitizer) = collect_feedback_snapshot(
        &data_dir,
        client.as_ref(),
        home_dir.as_deref(),
        config_dir.as_deref(),
        log_dir_override.as_deref(),
    )
    .await;
    let markdown = render_markdown(&snap, &sanitizer);

    if output == Some(Path::new("-")) {
        match format {
            OutputFormat::Json => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "sent": false,
                        "notice": NEVER_SENDS_NOTICE,
                        "path": serde_json::Value::Null,
                        "daemon_reachable": snap.daemon_reachable,
                        "markdown": markdown,
                    }))?
                );
            }
            OutputFormat::Text => {
                print!("{markdown}");
                eprintln!("{NEVER_SENDS_NOTICE}");
            }
        }
        return Ok(());
    }

    let cwd = std::env::current_dir().context("determine current directory")?;
    let path = write_draft_no_overwrite(&markdown, output, &cwd, snap.generated_unix)?;
    match format {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "sent": false,
                    "notice": NEVER_SENDS_NOTICE,
                    "path": path.display().to_string(),
                    "daemon_reachable": snap.daemon_reachable,
                    "markdown": markdown,
                }))?
            );
        }
        OutputFormat::Text => {
            println!("Wrote local feedback draft to {}", path.display());
            println!("{NEVER_SENDS_NOTICE}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_MNEMONIC_24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    const TEST_MNEMONIC_12: &str =
        "abandon ability able about above absent absorb abstract absurd abuse access accident";

    #[test]
    fn sanitizer_redacts_every_planted_secret_kind_and_preserves_safe_text() {
        let api_tok = "super_local_api_token_value_987654";
        let home = Path::new("/Users/alice");
        let sanitizer = FeedbackSanitizer::new(vec![api_tok.to_string()], Some(home));

        let long_hex_64 = "deadbeefcafebabe0123456789abcdef0123456789abcdefdeadbeefcafebabe";
        let long_hex_32 = "0123456789abcdef0123456789abcdef";
        let b64_mixed = "QWxhZGRpbjpvcGVuIHNlc2FtZTEyMzQ1Njc4OTAxMjM0NTY3ODk=";
        let b64_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz==";
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

        let planted = [
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----",
            r#"{"private_key": "secret-priv-key-val"}"#,
            &format!("api token leaked: {api_tok}"),
            "rider_token=r_secret_token_abc123",
            "token x0x_tok_deadsecret123456",
            &format!("jwt={jwt}"),
            "anthropic sk-ant-api03-abcdef1234567890",
            "openai sk-proj1234567890abcdef",
            "google AIzaSyD-1234567890abcdefghij",
            "github ghp_1234567890abcdef1234567890abcdef",
            "api_key=my_secret_api_key_value",
            "Authorization: Bearer supersecretbearer12345",
            &format!("phrase: {TEST_MNEMONIC_24}"),
            &format!("twelve: {TEST_MNEMONIC_12}"),
            "mnemonic: word1 word2 word3 word4 word5",
            &format!("id={long_hex_64} short={long_hex_32}"),
            &format!("blob1={b64_mixed} blob2={b64_alpha}"),
            "contact alice.smith@example.com or bob+tag@sub.domain.org",
            "path=/Users/alice/work/x0x other=/home/bob/secret",
            "alias=klaus@olga kept",
        ]
        .join("\n");

        let scrubbed = sanitizer.sanitize(&planted);

        for needle in [
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
            "b3BlbnNzaC1rZXktdjE=",
            "secret-priv-key-val",
            api_tok,
            "r_secret_token_abc123",
            "x0x_tok_deadsecret123456",
            jwt,
            "sk-ant-api03-abcdef1234567890",
            "sk-proj1234567890abcdef",
            "AIzaSyD-1234567890abcdefghij",
            "ghp_1234567890abcdef1234567890abcdef",
            "my_secret_api_key_value",
            "supersecretbearer12345",
            "abandon abandon abandon",
            "absorb abstract absurd",
            "word1 word2 word3",
            long_hex_64,
            long_hex_32,
            b64_mixed,
            b64_alpha,
            "alice.smith@example.com",
            "bob+tag@sub.domain.org",
            "/Users/alice/work/x0x",
            "/home/bob/secret",
        ] {
            assert!(
                !scrubbed.contains(needle),
                "secret leaked: {needle:?}\n---\n{scrubbed}"
            );
        }

        // Long hex is shortened to an 8-char prefix + ellipsis.
        assert!(scrubbed.contains("deadbeef…"), "{scrubbed}");
        assert!(scrubbed.contains("01234567…"), "{scrubbed}");
        // Home path shortened to `~`, other user path scrubbed.
        assert!(scrubbed.contains("~/work/x0x"), "{scrubbed}");
        assert!(scrubbed.contains("/home/<user>/secret"), "{scrubbed}");
        // Contact alias without a dotted domain stays intact.
        assert!(scrubbed.contains("klaus@olga"), "{scrubbed}");
    }

    #[tokio::test]
    async fn offline_draft_degrades_gracefully_never_reads_key_files_and_caps_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let home = data.join("home");
        let cfg = data.join("config");
        std::fs::create_dir_all(home.join("Library/LaunchAgents")).unwrap();
        std::fs::create_dir_all(cfg.join("systemd/user")).unwrap();

        // Plant *.key files with sentinel values that must NEVER be read or appear.
        for key_name in ["user.key", "agent.key", "machine.key"] {
            std::fs::write(data.join(key_name), format!("KEY_SENTINEL_{key_name}")).unwrap();
        }
        let harness_sub = data.join("harnesses/claude");
        std::fs::create_dir_all(&harness_sub).unwrap();
        std::fs::write(harness_sub.join("agent.key"), "KEY_SENTINEL_HARNESS").unwrap();
        std::fs::write(harness_sub.join("rider.token"), "RIDER_TOKEN_SENTINEL").unwrap();

        std::fs::write(data.join("api-token"), "API_TOKEN_SENTINEL_XYZ").unwrap();
        std::fs::write(
            data.join("profile.json"),
            r#"{"human_name":"Olga","display_name":"klaus-node","machine_name":"macbook"}"#,
        )
        .unwrap();
        std::fs::write(
            data.join("owner.json"),
            format!(
                r#"{{"user_id":"{}","key_source":"phrase-v1"}}"#,
                "ab".repeat(32)
            ),
        )
        .unwrap();
        std::fs::write(
            data.join("harnesses.json"),
            serde_json::json!({
                "schema_version": 3,
                "harnesses": {
                    "claude": {
                        "label": "claude",
                        "sub_agent_id": "cd".repeat(32),
                        "group_id": "room",
                        "bin": "claude",
                        "adapter": "claude",
                        "cwd": null,
                        "auto_wake": true,
                        "allow_foreign_wake": true,
                        "foreign_wake_profile": "text_only",
                        "wake_delay_secs": 5,
                        "max_wakes_per_hour": 30,
                        "max_wakes_per_day": 200,
                        "max_foreign_wakes_per_sender_hour": 20,
                        "max_foreign_wakes_per_sender_day": 100,
                        "foreign_sender_overrides": [{
                            "sender_agent_id": "ef".repeat(32),
                            "max_wakes_per_hour": 40,
                            "max_wakes_per_day": 300,
                        }],
                    },
                },
            })
            .to_string(),
        )
        .unwrap();

        // 25 distinct warnings + duplicates + info lines + planted secret in log.
        let mut log_body = String::new();
        log_body.push_str("2026-12-21T10:00:00Z INFO x0xd: normal info line\n");
        for i in 1..=25 {
            log_body.push_str(&format!(
                "2026-12-21T10:00:{i:02}Z WARN x0xd: warning number {i:02} token=API_TOKEN_SENTINEL_XYZ\n"
            ));
        }
        // Repeat the last warning at a later time.
        log_body.push_str(
            "2026-12-21T10:00:59Z WARN x0xd: warning number 25 token=API_TOKEN_SENTINEL_XYZ\n",
        );
        std::fs::write(data.join("x0xd.log"), log_body).unwrap();

        let (snap, sanitizer) =
            collect_feedback_snapshot(data, None, Some(&home), Some(&cfg), None).await;
        assert!(!snap.daemon_reachable);
        assert_eq!(snap.human_name.as_deref(), Some("Olga"));
        assert_eq!(snap.display_name.as_deref(), Some("klaus-node"));
        assert_eq!(snap.machine_name.as_deref(), Some("macbook"));
        assert_eq!(snap.harnesses.len(), 1);
        assert_eq!(snap.harnesses[0].label, "claude");
        assert_eq!(snap.harnesses[0].adapter.as_deref(), Some("claude"));
        assert_eq!(snap.harnesses[0].auto_wake, Some(true));
        assert_eq!(snap.harnesses[0].allow_foreign_wake, Some(true));
        assert_eq!(
            snap.harnesses[0].foreign_wake_profile.as_deref(),
            Some("text_only")
        );
        assert_eq!(snap.warnings.len(), MAX_LOG_WARNINGS);
        assert!(snap.warnings[0].contains("warning number 06"));
        assert!(snap.warnings[MAX_LOG_WARNINGS - 1].contains("warning number 25"));

        let md = render_markdown(&snap, &sanitizer);
        assert!(md.contains(NEVER_SENDS_NOTICE), "{md}");
        for heading in [
            "## Environment",
            "## Daemon Health",
            "## Profile & Setup",
            "## Enrolled Harnesses",
            "## Autostart / Supervisor",
            "## What worked",
            "## What was confusing",
            "## Suggestions",
        ] {
            assert!(md.contains(heading), "missing {heading} in:\n{md}");
        }
        for sentinel in [
            "KEY_SENTINEL_user.key",
            "KEY_SENTINEL_agent.key",
            "KEY_SENTINEL_machine.key",
            "KEY_SENTINEL_HARNESS",
            "RIDER_TOKEN_SENTINEL",
            "API_TOKEN_SENTINEL_XYZ",
            &"ab".repeat(32),
            &"cd".repeat(32),
        ] {
            assert!(!md.contains(sentinel), "leaked {sentinel} in:\n{md}");
        }
    }

    #[test]
    fn sanitizer_redacts_multi_word_values_to_end_of_line() {
        let sanitizer = FeedbackSanitizer::new(Vec::new(), None);
        for (input, expected) in [
            (
                "Authorization: Basic dXNlcjpwYXNz",
                "Authorization: [redacted]",
            ),
            (
                "passphrase: correct horse battery",
                "passphrase: [redacted]",
            ),
            ("Set-Cookie: a=1; b=two words", "Set-Cookie: [redacted]"),
            (
                "key_passphrase = correct horse",
                "key_passphrase = [redacted]",
            ),
        ] {
            let once = sanitizer.sanitize(input);
            assert_eq!(once, expected);
            assert_eq!(sanitizer.sanitize(&once), expected);
        }
        let rust_path = sanitizer.sanitize("cookie::parse failed on retry");
        assert!(rust_path.ends_with("failed on retry"), "{rust_path}");
        assert_eq!(
            sanitizer.sanitize("passphrase: one\nnext line stays"),
            "passphrase: [redacted]\nnext line stays"
        );
    }

    #[test]
    fn sanitizer_redacts_quoted_spans_in_log_lines() {
        let sanitizer = FeedbackSanitizer::new(Vec::new(), None);
        let text = sanitizer.sanitize_log_line(r#"WARN x0xd: dropped body="meet at noon" peers=3"#);
        assert_eq!(text, r#"WARN x0xd: dropped body="[redacted]" peers=3"#);
        let json = sanitizer.sanitize_log_line(
            r#"{"timestamp":"t","level":"WARN","target":"x0xd","fields":{"message":"dropped \"meet at noon\""}}"#,
        );
        assert!(json.contains("dropped"), "{json}");
        assert!(!json.contains("noon"), "{json}");
    }

    fn write_log(path: &Path, body: &str, mtime_unix: u64) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(mtime_unix))
            .unwrap();
    }

    #[test]
    fn warnings_come_from_the_newest_log_including_the_x0x_start_sink() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let sanitizer = FeedbackSanitizer::new(Vec::new(), None);
        let installer_log = data.join("x0xd.log");
        let start_log = data.join("logs/x0xd.log");
        write_log(
            &installer_log,
            "2026-12-21T10:00:00Z  WARN x0xd: from installer\n",
            1_000,
        );
        write_log(
            &start_log,
            "2026-12-21T10:00:00Z  WARN x0xd: from x0x start\n",
            2_000,
        );

        assert_eq!(
            collect_recent_warnings(data, None, &sanitizer).unwrap(),
            vec!["2026-12-21T10:00:00Z  WARN x0xd: from x0x start"]
        );

        write_log(
            &installer_log,
            "2026-12-21T10:00:00Z  WARN x0xd: from installer\n",
            3_000,
        );
        assert_eq!(
            collect_recent_warnings(data, None, &sanitizer).unwrap(),
            vec!["2026-12-21T10:00:00Z  WARN x0xd: from installer"]
        );

        let override_dir = data.join("custom");
        write_log(
            &override_dir.join("x0xd.log"),
            "2026-12-21T10:00:00Z  WARN x0xd: from override\n",
            4_000,
        );
        assert_eq!(
            collect_recent_warnings(data, Some(&override_dir), &sanitizer).unwrap(),
            vec!["2026-12-21T10:00:00Z  WARN x0xd: from override"]
        );
    }

    #[test]
    fn repeated_warnings_with_different_timestamps_are_one_entry() {
        let dir = tempfile::tempdir().unwrap();
        write_log(
            &dir.path().join("logs/x0xd.log"),
            "2026-12-21T10:00:01.000001Z  WARN x0xd: relay lost\n\
             2026-12-21T10:00:02.000002Z  WARN x0xd: relay lost\n\
             2026-12-21 10:00:03 WARN x0xd: relay lost\n\
             2026-12-21T10:00:04.000004Z ERROR x0xd: disk full\n",
            1_000,
        );
        let sanitizer = FeedbackSanitizer::new(Vec::new(), None);
        let warnings = collect_recent_warnings(dir.path(), None, &sanitizer).unwrap();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0].starts_with("2026-12-21 10:00:03"),
            "{warnings:?}"
        );
        assert!(warnings[1].contains("disk full"), "{warnings:?}");
    }

    #[tokio::test]
    async fn draft_separates_a_missing_log_from_a_log_without_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let (snap, sanitizer) = collect_feedback_snapshot(dir.path(), None, None, None, None).await;
        let md = render_markdown(&snap, &sanitizer);
        assert!(md.contains("No log file was found"), "{md}");

        write_log(
            &dir.path().join("logs/x0xd.log"),
            "INFO x0xd: started\n",
            1_000,
        );
        let (snap, sanitizer) = collect_feedback_snapshot(dir.path(), None, None, None, None).await;
        let md = render_markdown(&snap, &sanitizer);
        assert!(!md.contains("No log file was found"), "{md}");
        assert!(md.contains("(last 0 distinct)\n\nNone found."), "{md}");
    }

    #[tokio::test]
    async fn online_draft_reads_health_profile_and_harnesses_from_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let app = axum::Router::new()
            .route(
                "/health",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({
                        "status": "ok",
                        "peers": 7,
                        "send_ready_peers": 5,
                        "uptime_secs": 120,
                        "version": "0.67.0",
                    }))
                }),
            )
            .route(
                "/profile",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({
                        "ok": true,
                        "data": {
                            "human_name": "Ben",
                            "display_name": "ben-box",
                            "machine_name": "studio",
                        }
                    }))
                }),
            )
            .route(
                "/owner/harnesses",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({
                        "ok": true,
                        "harnesses": [{
                            "label": "claude",
                            "adapter": "claude",
                            "auto_wake": true,
                            "allow_foreign_wake": true,
                            "foreign_wake_profile": "text_only",
                            "sub_agent_id": "44".repeat(32),
                        }]
                    }))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();

        let (snap, sanitizer) =
            collect_feedback_snapshot(dir.path(), Some(&client), None, None, None).await;
        server.abort();

        assert!(snap.daemon_reachable);
        assert_eq!(snap.peers, Some(7));
        assert_eq!(snap.send_ready_peers, Some(5));
        assert_eq!(snap.human_name.as_deref(), Some("Ben"));
        assert_eq!(snap.harnesses.len(), 1);
        let md = render_markdown(&snap, &sanitizer);
        assert!(md.contains("Peers:** 7"), "{md}");
        assert!(md.contains("auto_wake: on"), "{md}");
        assert!(!md.contains(&"44".repeat(32)), "{md}");
    }

    #[test]
    fn write_draft_refuses_overwrite_and_picks_unique_default_filename() {
        let dir = tempfile::tempdir().unwrap();
        let explicit = dir.path().join("draft.md");
        std::fs::write(&explicit, "original").unwrap();

        let err = write_draft_no_overwrite("new", Some(&explicit), dir.path(), 1_700_000_000)
            .expect_err("explicit existing file must not be overwritten");
        assert!(err.to_string().contains("refusing to overwrite"), "{err}");
        assert_eq!(std::fs::read_to_string(&explicit).unwrap(), "original");

        let p1 = write_draft_no_overwrite("first", None, dir.path(), 1_700_000_000).unwrap();
        let p2 = write_draft_no_overwrite("second", None, dir.path(), 1_700_000_000).unwrap();
        assert_ne!(p1, p2);
        assert!(p1.ends_with("x0x-feedback-draft-1700000000.md"));
        assert!(p2.ends_with("x0x-feedback-draft-1700000000-1.md"));
        assert_eq!(std::fs::read_to_string(&p1).unwrap(), "first");
        assert_eq!(std::fs::read_to_string(&p2).unwrap(), "second");
    }
}
