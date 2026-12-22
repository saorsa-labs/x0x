//! Text redaction shared by the daemon and the CLI.
//!
//! This is the one copy of the secret-scrubbing rules. Problem reports,
//! foreign-triggered harness replies and `x0x feedback draft` all use it.

use std::path::Path;

/// Hex runs at least this long are cut to a prefix.
const HEX_RUN_MIN: usize = 16;
/// Characters of a long hex run that stay visible.
pub const HEX_PREFIX_CHARS: usize = 8;
/// Base64-like runs at least this long are removed.
const B64_RUN_MIN: usize = 32;
/// Known secrets shorter than this are not used as match strings: a very
/// short string would wreck unrelated text and protects nothing.
const MIN_SECRET_CHARS: usize = 3;

/// Scrubber for known secrets, local paths, the user name, and long hex and
/// base64-like runs.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    /// Exact strings to remove (API token, contact labels), longest first.
    secrets: Vec<String>,
    /// Path prefixes to replace, longest first, with their placeholder.
    paths: Vec<(String, &'static str)>,
    /// The local user name, removed wherever it appears.
    user_name: Option<String>,
}

impl Redactor {
    /// A scrubber for the given secrets, paths and user name.
    pub fn new(
        secrets: impl IntoIterator<Item = String>,
        data_dir: Option<&Path>,
        home_dir: Option<&Path>,
        user_name: Option<String>,
    ) -> Self {
        let mut secrets: Vec<String> = secrets
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| s.chars().count() >= MIN_SECRET_CHARS)
            .collect();
        // Longest first, so a secret that contains another is removed whole.
        secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        secrets.dedup();
        let mut paths = Vec::new();
        if let Some(dir) = data_dir {
            push_path_forms(&mut paths, dir, "<x0x-data>");
        }
        if let Some(dir) = home_dir {
            push_path_forms(&mut paths, dir, "~");
        }
        paths.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
        let user_name = user_name
            .map(|u| u.trim().to_string())
            .filter(|u| u.chars().count() >= MIN_SECRET_CHARS);
        Self {
            secrets,
            paths,
            user_name,
        }
    }

    /// Scrub one string: known secrets, paths, the user name, then long
    /// hex and base64-like runs.
    #[must_use]
    pub fn scrub(&self, text: &str) -> String {
        let mut out = text.to_string();
        for secret in &self.secrets {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), "[redacted]");
            }
        }
        for (path, placeholder) in &self.paths {
            if out.contains(path.as_str()) {
                out = out.replace(path.as_str(), placeholder);
            }
        }
        out = scrub_user_dirs(&out);
        if let Some(user) = &self.user_name {
            if out.contains(user.as_str()) {
                out = out.replace(user.as_str(), "<user>");
            }
        }
        scrub_runs(&out)
    }
}

/// Add a path and its canonical form (when different) with a placeholder.
fn push_path_forms(paths: &mut Vec<(String, &'static str)>, dir: &Path, placeholder: &'static str) {
    let mut forms = vec![dir.to_path_buf()];
    if let Ok(canonical) = dir.canonicalize() {
        forms.push(canonical);
    }
    for form in forms {
        let text = form
            .to_string_lossy()
            .trim_end_matches(['/', '\\'])
            .to_string();
        // A root or one-character path would replace every separator.
        if text.chars().count() >= MIN_SECRET_CHARS && !paths.iter().any(|(p, _)| *p == text) {
            paths.push((text, placeholder));
        }
    }
}

/// Replace the user segment of `/Users/<name>`, `/home/<name>` and
/// `\Users\<name>` with `<user>`, whatever the name is.
fn scrub_user_dirs(text: &str) -> String {
    const MARKERS: [&str; 3] = ["/Users/", "/home/", "\\Users\\"];
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let next = MARKERS
            .iter()
            .filter_map(|m| rest.find(m).map(|at| (at, *m)))
            .min_by_key(|(at, _)| *at);
        let Some((at, marker)) = next else {
            out.push_str(rest);
            return out;
        };
        let after = at + marker.len();
        out.push_str(&rest[..after]);
        let tail = &rest[after..];
        let end = tail
            .find(|c: char| {
                c == '/' || c == '\\' || c == '"' || c == '\'' || c.is_whitespace() || c == ','
            })
            .unwrap_or(tail.len());
        if end > 0 {
            out.push_str("<user>");
        }
        rest = &tail[end..];
    }
}

/// Characters that make up a hex or base64-like run.
fn is_run_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '_' || c == '-'
}

/// Cut long hex runs to a prefix and remove long base64-like runs.
fn scrub_runs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.is_empty() {
            return;
        }
        let len = run.chars().count();
        let all_hex = run.chars().all(|c| c.is_ascii_hexdigit());
        if all_hex && len >= HEX_RUN_MIN {
            out.extend(run.chars().take(HEX_PREFIX_CHARS));
            out.push('…');
        } else if len >= B64_RUN_MIN
            && run.chars().any(|c| c.is_ascii_digit())
            && run.chars().any(|c| c.is_ascii_alphabetic())
        {
            out.push_str("[redacted]");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in text.chars() {
        if is_run_char(c) {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// Replace the content of every double-quoted span with `[redacted]`.
/// An unclosed quote redacts to the end of the line.
#[must_use]
pub fn redact_quoted(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        out.push(c);
        if c != '"' {
            continue;
        }
        let mut escaped = false;
        let mut closed = false;
        for inner in chars.by_ref() {
            if escaped {
                escaped = false;
                continue;
            }
            if inner == '\\' {
                escaped = true;
                continue;
            }
            if inner == '"' {
                closed = true;
                break;
            }
        }
        out.push_str("[redacted]");
        if closed {
            out.push('"');
        }
    }
    out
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

/// Replace every PEM block with `[redacted]`. A block with no end marker is
/// redacted to the end of the input.
#[must_use]
pub fn strip_pem_blocks(input: &str) -> String {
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

/// Redact API keys with a known prefix and `Bearer` credentials in one line.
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

/// Redact the value of every `key = value` or `key: value` pair in one line
/// whose key names a secret.
#[must_use]
pub fn redact_line_assignments(line: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_removes_secrets_paths_user_and_long_runs() {
        let r = Redactor::new(
            vec![
                "tok3n".to_string(),
                "tok3n-long".to_string(),
                "ab".to_string(),
            ],
            Some(Path::new("/nonexistent/alice/x0x")),
            Some(Path::new("/nonexistent/alice")),
            Some("alice".to_string()),
        );
        assert_eq!(r.scrub("t=tok3n-long ab"), "t=[redacted] ab");
        assert_eq!(
            r.scrub("/nonexistent/alice/x0x/a /nonexistent/alice/b alice"),
            "<x0x-data>/a ~/b <user>"
        );
        assert_eq!(r.scrub("/home/bob/y"), "/home/<user>/y");
        assert_eq!(r.scrub("id 0123456789abcdef end"), "id 01234567… end");
        assert_eq!(
            r.scrub("k=c2VjcmV0LWdyb3VwLWtleS1tYXRlcmlhbC0xMjM0 ok"),
            "k=[redacted] ok"
        );
    }

    #[test]
    fn redact_quoted_handles_escapes_and_unclosed_quotes() {
        assert_eq!(
            redact_quoted(r#"body="hi \"there\"" to=x"#),
            r#"body="[redacted]" to=x"#
        );
        assert_eq!(redact_quoted(r#"open "tail"#), r#"open "[redacted]"#);
    }

    #[test]
    fn strip_pem_blocks_handles_closed_and_unclosed_blocks() {
        assert_eq!(
            strip_pem_blocks("a\n-----BEGIN KEY-----\nzz\n-----END KEY-----\nb"),
            "a\n[redacted]\nb"
        );
        assert_eq!(
            strip_pem_blocks("a -----begin KEY-----\nzz"),
            "a [redacted]"
        );
    }

    #[test]
    fn inline_patterns_and_assignments_are_redacted_but_prose_stays() {
        assert_eq!(
            redact_inline_secret_patterns("use sk-ant-abcd1234 or Bearer xyz now"),
            "use [redacted] or [redacted] now"
        );
        assert_eq!(
            redact_line_assignments(r#"api_key="s3 cret", port=9 key: C"#),
            "api_key=[redacted], port=9 key: C"
        );
    }
}
