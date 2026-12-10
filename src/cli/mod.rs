//! CLI infrastructure for the `x0x` command-line tool.
//!
//! Provides `DaemonClient` for communicating with a running `x0xd` daemon,
//! output formatting, and all command implementations.

pub mod commands;

pub(crate) use x0x_client::build_http_client;
pub use x0x_client::{print_value, DaemonClient, NewerOperation, OutputFormat};

/// Print an error message to stderr.
pub fn print_error(msg: &str) {
    eprintln!("error: {msg}");
}

/// Percent-encode `text` as one URL path segment: every byte but the RFC
/// 3986 unreserved set (`A-Z a-z 0-9 - . _ ~`) becomes `%XX`, so a `/`,
/// `?`, `#` or `%` in user text cannot end or change the segment.
///
/// # Errors
///
/// `text` is empty, `.` or `..` (review of #1966). A URL client resolves
/// a dot segment, encoded or not, so `rm X .. .. ID` would reach
/// `DELETE /grants/ID` and revoke that grant; an empty part would shift
/// the others.
pub(crate) fn encode_segment(text: &str) -> anyhow::Result<String> {
    if matches!(text, "" | "." | "..") {
        anyhow::bail!("a path part cannot be empty, `.` or `..` (got {text:?})");
    }
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    Ok(out)
}
