//! Platform-native OS keychain implementation of [`mcp_tasks::SecretStore`].
//!
//! Uses `security` on macOS and `secret-tool` on Linux, passing secret payloads
//! over stdin rather than process argv. Fails closed on unsupported platforms or
//! missing binaries and never falls back to plaintext files on disk.

use sha2::{Digest, Sha256};

use super::mcp_tasks::SecretStore;

pub(crate) const DEFAULT_KEYCHAIN_SERVICE: &str = "ai.saorsalabs.x0x.mcp";

pub(crate) struct OsKeychainStore {
    service: String,
}

impl Default for OsKeychainStore {
    fn default() -> Self {
        Self::new(DEFAULT_KEYCHAIN_SERVICE)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeychainDeleteStatus {
    Deleted,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    NotFound,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    NoUnlockedMatch,
    BackendUnavailable,
}

impl OsKeychainStore {
    pub(crate) fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    /// Delete the entry for `service_url` when a platform keychain backend is
    /// available, distinguishing a deleted entry, a missing entry, no unlocked
    /// match (on Linux where `secret-tool clear` skips locked items), and a
    /// missing/unsupported OS keychain backend so callers can still remove
    /// non-secret registry entries with accurate reporting.
    pub(crate) fn delete_if_backend_available(
        &self,
        service_url: &str,
    ) -> Result<KeychainDeleteStatus, String> {
        let account = account_key(service_url)?;
        platform::delete_if_available(&self.service, &account)
    }
}

impl SecretStore for OsKeychainStore {
    fn put(&self, service_url: &str, secret_json: &str) -> Result<(), String> {
        let account = account_key(service_url)?;
        platform::put(&self.service, &account, secret_json)
    }

    fn get(&self, service_url: &str) -> Result<Option<String>, String> {
        let account = account_key(service_url)?;
        platform::get(&self.service, &account)
    }

    fn delete(&self, service_url: &str) -> Result<(), String> {
        let account = account_key(service_url)?;
        platform::delete(&self.service, &account)
    }
}

fn validate_no_control_chars(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{label} must not contain control characters"));
    }
    Ok(())
}

fn account_key(service_url: &str) -> Result<String, String> {
    validate_no_control_chars("service_url", service_url)?;
    let normalized = reqwest::Url::parse(service_url)
        .map(|u| u.as_str().to_string())
        .unwrap_or_else(|_| service_url.to_string());
    let digest = Sha256::digest(normalized.as_bytes());
    Ok(format!("mcp-{}", hex::encode(digest)))
}

#[cfg(any(target_os = "macos", test))]
const MAX_SECURITY_LINE_BYTES: usize = 3_800;

#[cfg(any(target_os = "macos", test))]
fn escape_security_arg(value: &str) -> Result<String, String> {
    validate_no_control_chars("keychain argument", value)?;
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    Ok(out)
}

#[cfg(any(target_os = "macos", test))]
fn format_security_add_command(
    service: &str,
    account: &str,
    secret_json: &str,
) -> Result<String, String> {
    let svc = escape_security_arg(service)?;
    let acct = escape_security_arg(account)?;
    let secret_hex = hex::encode(secret_json.as_bytes());
    let line = format!("add-generic-password -U -s {svc} -a {acct} -w {secret_hex}\n");
    if line.len() > MAX_SECURITY_LINE_BYTES {
        return Err("secret exceeds macOS security -i line limit".to_string());
    }
    Ok(line)
}

#[cfg(any(target_os = "macos", test))]
fn decode_hex_secret(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    let bytes =
        hex::decode(trimmed).map_err(|e| format!("corrupt keychain payload (invalid hex): {e}"))?;
    String::from_utf8(bytes).map_err(|e| format!("corrupt keychain payload (invalid utf-8): {e}"))
}

#[cfg(any(target_os = "macos", test))]
fn is_macos_not_found(exit_code: Option<i32>, stderr: &str) -> bool {
    // errSecItemNotFound is reported by `security` as exit code 44.
    exit_code == Some(44)
        || stderr
            .to_ascii_lowercase()
            .contains("could not be found in the keychain")
}

#[cfg(any(target_os = "linux", test))]
fn trim_single_trailing_newline(raw: &str) -> String {
    let s = raw.strip_suffix('\n').unwrap_or(raw);
    s.strip_suffix('\r').unwrap_or(s).to_string()
}

#[cfg(any(target_os = "linux", test))]
fn classify_linux_lookup_failure(
    exit_code: Option<i32>,
    stdout_empty: bool,
    stderr: &str,
) -> Result<Option<String>, String> {
    let trimmed = stderr.trim();
    match exit_code {
        Some(1) if trimmed.is_empty() && stdout_empty => Ok(None),
        Some(code) => {
            if trimmed.is_empty() {
                Err(format!("Linux keyring lookup failed (exit {code})"))
            } else {
                Err(format!(
                    "Linux keyring lookup failed (exit {code}): {trimmed}"
                ))
            }
        }
        None => Err("Linux keyring lookup failed (terminated by signal)".to_string()),
    }
}

#[cfg(any(target_os = "linux", test))]
fn classify_linux_clear_result(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> Result<KeychainDeleteStatus, String> {
    let trimmed = stderr.trim();
    match exit_code {
        Some(0) => Ok(KeychainDeleteStatus::Deleted),
        // libsecret `secret-tool clear` passes NULL for locked items, so silent
        // exit 1 occurs both when no entry matches and when only locked entries
        // match.
        Some(1) if stdout.trim().is_empty() && trimmed.is_empty() => {
            Ok(KeychainDeleteStatus::NoUnlockedMatch)
        }
        Some(code) => {
            if trimmed.is_empty() {
                Err(format!("Linux keyring delete failed (exit {code})"))
            } else {
                Err(format!(
                    "Linux keyring delete failed (exit {code}): {trimmed}"
                ))
            }
        }
        None => Err("Linux keyring delete failed (terminated by signal)".to_string()),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn require_delete_backend(status: KeychainDeleteStatus) -> Result<(), String> {
    match status {
        KeychainDeleteStatus::Deleted
        | KeychainDeleteStatus::NotFound
        | KeychainDeleteStatus::NoUnlockedMatch => Ok(()),
        KeychainDeleteStatus::BackendUnavailable => {
            Err("OS keychain backend is unavailable; cannot delete secret".to_string())
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use super::{
        decode_hex_secret, format_security_add_command, is_macos_not_found,
        validate_no_control_chars,
    };

    const SECURITY_BIN: &str = "/usr/bin/security";

    pub(super) fn put(service: &str, account: &str, secret_json: &str) -> Result<(), String> {
        let cmd_line = format_security_add_command(service, account, secret_json)?;
        let mut child = Command::new(SECURITY_BIN)
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to launch macOS `{SECURITY_BIN}` binary: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            if let Err(e) = stdin.write_all(cmd_line.as_bytes()) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "failed to write to macOS `{SECURITY_BIN}` stdin: {e}"
                ));
            }
        } else {
            return Err(format!("failed to open macOS `{SECURITY_BIN}` stdin"));
        }

        let output = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting for macOS `{SECURITY_BIN}`: {e}"))?;
        if !output.status.success() {
            return Err(match output.status.code() {
                Some(code) => format!("macOS keychain store failed (exit {code})"),
                None => "macOS keychain store failed (terminated by signal)".to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn get(service: &str, account: &str) -> Result<Option<String>, String> {
        validate_no_control_chars("service", service)?;
        let output = Command::new(SECURITY_BIN)
            .args(["find-generic-password", "-s", service, "-a", account, "-w"])
            .output()
            .map_err(|e| format!("failed to launch macOS `{SECURITY_BIN}` binary: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if is_macos_not_found(output.status.code(), &stderr) {
                return Ok(None);
            }
            return Err(format!("macOS keychain lookup failed: {}", stderr.trim()));
        }
        let stdout = String::from_utf8(output.stdout)
            .map_err(|e| format!("macOS keychain returned non-UTF-8 output: {e}"))?;
        decode_hex_secret(&stdout).map(Some)
    }

    pub(super) fn delete(service: &str, account: &str) -> Result<(), String> {
        super::require_delete_backend(delete_if_available(service, account)?)
    }

    pub(super) fn delete_if_available(
        service: &str,
        account: &str,
    ) -> Result<super::KeychainDeleteStatus, String> {
        validate_no_control_chars("service", service)?;
        let output = match Command::new(SECURITY_BIN)
            .args(["delete-generic-password", "-s", service, "-a", account])
            .output()
        {
            Ok(out) => out,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(super::KeychainDeleteStatus::BackendUnavailable)
            }
            Err(e) => {
                return Err(format!(
                    "failed to launch macOS `{SECURITY_BIN}` binary: {e}"
                ))
            }
        };
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if is_macos_not_found(output.status.code(), &stderr) {
                return Ok(super::KeychainDeleteStatus::NotFound);
            }
            return Err(format!("macOS keychain delete failed: {}", stderr.trim()));
        }
        Ok(super::KeychainDeleteStatus::Deleted)
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use super::{trim_single_trailing_newline, validate_no_control_chars};

    const SECRET_TOOL_BIN: &str = "/usr/bin/secret-tool";

    pub(super) fn put(service: &str, account: &str, secret_json: &str) -> Result<(), String> {
        validate_no_control_chars("service", service)?;
        let mut child = Command::new(SECRET_TOOL_BIN)
            .args([
                "store",
                "--label",
                "x0x MCP token",
                "service",
                service,
                "account",
                account,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to launch Linux `{SECRET_TOOL_BIN}` binary: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            if let Err(e) = stdin.write_all(secret_json.as_bytes()) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed to write to `{SECRET_TOOL_BIN}` stdin: {e}"));
            }
        } else {
            return Err(format!("failed to open `{SECRET_TOOL_BIN}` stdin"));
        }

        let output = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting for `{SECRET_TOOL_BIN}`: {e}"))?;
        if !output.status.success() {
            return Err(match output.status.code() {
                Some(code) => format!("Linux keyring store failed (exit {code})"),
                None => "Linux keyring store failed (terminated by signal)".to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn get(service: &str, account: &str) -> Result<Option<String>, String> {
        validate_no_control_chars("service", service)?;
        let output = Command::new(SECRET_TOOL_BIN)
            .args(["lookup", "service", service, "account", account])
            .output()
            .map_err(|e| format!("failed to launch Linux `{SECRET_TOOL_BIN}` binary: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return super::classify_linux_lookup_failure(
                output.status.code(),
                output.stdout.is_empty(),
                &stderr,
            );
        }
        let stdout = String::from_utf8(output.stdout)
            .map_err(|e| format!("Linux keyring returned non-UTF-8 output: {e}"))?;
        Ok(Some(trim_single_trailing_newline(&stdout)))
    }

    pub(super) fn delete(service: &str, account: &str) -> Result<(), String> {
        super::require_delete_backend(delete_if_available(service, account)?)
    }

    pub(super) fn delete_if_available(
        service: &str,
        account: &str,
    ) -> Result<super::KeychainDeleteStatus, String> {
        validate_no_control_chars("service", service)?;
        let output = match Command::new(SECRET_TOOL_BIN)
            .args(["clear", "service", service, "account", account])
            .output()
        {
            Ok(out) => out,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(super::KeychainDeleteStatus::BackendUnavailable)
            }
            Err(e) => {
                return Err(format!(
                    "failed to launch Linux `{SECRET_TOOL_BIN}` binary: {e}"
                ))
            }
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        super::classify_linux_clear_result(output.status.code(), &stdout, &stderr)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod platform {
    pub(super) fn put(_service: &str, _account: &str, _secret_json: &str) -> Result<(), String> {
        Err(
            "OS keychain storage is unsupported on this platform; refusing plaintext fallback"
                .to_string(),
        )
    }

    pub(super) fn get(_service: &str, _account: &str) -> Result<Option<String>, String> {
        Err(
            "OS keychain storage is unsupported on this platform; refusing plaintext fallback"
                .to_string(),
        )
    }

    pub(super) fn delete(_service: &str, _account: &str) -> Result<(), String> {
        Err(
            "OS keychain storage is unsupported on this platform; refusing plaintext fallback"
                .to_string(),
        )
    }

    pub(super) fn delete_if_available(
        _service: &str,
        _account: &str,
    ) -> Result<super::KeychainDeleteStatus, String> {
        Ok(super::KeychainDeleteStatus::BackendUnavailable)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn account_key_is_deterministic_and_rejects_bad_input() {
        let a = account_key("https://mcp.example.com/v1").unwrap();
        let b = account_key("https://mcp.example.com/v1").unwrap();
        let c = account_key("https://mcp.example.com/v2").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("mcp-"));
        assert!(a.len() == 4 + 64);

        assert!(account_key("").is_err());
        assert!(account_key("https://mcp.example.com/\nv1").is_err());
        assert!(account_key("https://mcp.example.com/\0v1").is_err());
    }

    #[test]
    fn security_arg_escaping_handles_quotes_and_rejects_control_chars() {
        assert_eq!(
            escape_security_arg("ai.saorsalabs.x0x.mcp").unwrap(),
            "\"ai.saorsalabs.x0x.mcp\""
        );
        assert_eq!(
            escape_security_arg("a\"b\\c d").unwrap(),
            "\"a\\\"b\\\\c d\""
        );
        assert!(escape_security_arg("").is_err());
        assert!(escape_security_arg("bad\nline").is_err());
        assert!(escape_security_arg("bad\rline").is_err());
        assert!(escape_security_arg("bad\0nul").is_err());
    }

    #[test]
    fn security_add_command_hex_encodes_secret_payload() {
        let secret = "{\"access_token\":\"tok\\n\\\"secret\\\"\"}";
        let cmd = format_security_add_command("svc", "acct", secret).unwrap();
        assert!(cmd.starts_with("add-generic-password -U -s \"svc\" -a \"acct\" -w "));
        assert!(cmd.ends_with('\n'));
        assert!(!cmd.contains("tok"));

        let encoded = cmd.split_whitespace().last().unwrap();
        assert_eq!(decode_hex_secret(&format!("{encoded}\n")).unwrap(), secret);
        assert!(decode_hex_secret("not-hex!").is_err());
    }

    #[test]
    fn macos_not_found_detection_matches_exit_44_and_message() {
        assert!(is_macos_not_found(Some(44), ""));
        assert!(is_macos_not_found(
            Some(1),
            "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain."
        ));
        assert!(!is_macos_not_found(Some(36), "user canceled"));
    }

    #[test]
    fn account_key_normalizes_url_before_hashing() {
        let lower = account_key("https://mcp.example.com/v1").unwrap();
        let upper = account_key("https://MCP.EXAMPLE.COM/v1").unwrap();
        assert_eq!(lower, upper);
    }

    #[test]
    fn security_add_command_rejects_oversized_secret_without_leaking_bytes() {
        let secret_marker = "secret-tail-marker-";
        let payload = format!(
            "{{\"access_token\":\"{}{}\"}}",
            "a".repeat(4_500),
            secret_marker
        );
        assert!(payload.len() > 4_096);
        let err = format_security_add_command("svc", "acct", &payload).unwrap_err();
        assert_eq!(err, "secret exceeds macOS security -i line limit");
        assert!(!err.contains("aaaa"));
        assert!(!err.contains(secret_marker));
        assert!(!err.contains(&hex::encode(secret_marker)));
    }

    #[test]
    fn linux_newline_trim_only_strips_one_trailing_eol() {
        assert_eq!(trim_single_trailing_newline("abc\n"), "abc");
        assert_eq!(trim_single_trailing_newline("abc\r\n"), "abc");
        assert_eq!(trim_single_trailing_newline("abc\n\n"), "abc\n");
        assert_eq!(trim_single_trailing_newline("abc"), "abc");
    }

    #[test]
    fn linux_clear_distinguishes_deleted_no_unlocked_match_and_error() {
        assert_eq!(
            classify_linux_clear_result(Some(0), "", ""),
            Ok(KeychainDeleteStatus::Deleted)
        );
        assert_eq!(
            classify_linux_clear_result(Some(1), "", ""),
            Ok(KeychainDeleteStatus::NoUnlockedMatch)
        );
        assert_eq!(
            classify_linux_clear_result(Some(1), " \n", "  "),
            Ok(KeychainDeleteStatus::NoUnlockedMatch)
        );
        assert!(classify_linux_clear_result(Some(1), "unexpected", "").is_err());
        assert!(classify_linux_clear_result(Some(1), "", "secret service D-Bus error").is_err());
        assert!(classify_linux_clear_result(Some(2), "", "").is_err());
        assert!(classify_linux_clear_result(None, "", "").is_err());
    }

    #[test]
    fn delete_requires_available_backend() {
        assert!(require_delete_backend(KeychainDeleteStatus::BackendUnavailable).is_err());
        for status in [
            KeychainDeleteStatus::Deleted,
            KeychainDeleteStatus::NotFound,
            KeychainDeleteStatus::NoUnlockedMatch,
        ] {
            assert_eq!(require_delete_backend(status), Ok(()), "{status:?}");
        }
    }

    #[test]
    fn linux_lookup_failure_rejects_signal_and_non_one_exit() {
        assert_eq!(classify_linux_lookup_failure(Some(1), true, ""), Ok(None));
        assert!(classify_linux_lookup_failure(Some(1), false, "").is_err());
        assert!(classify_linux_lookup_failure(Some(1), true, "dbus error").is_err());
        assert!(classify_linux_lookup_failure(Some(2), true, "").is_err());
        assert!(classify_linux_lookup_failure(None, true, "").is_err());
    }
}
