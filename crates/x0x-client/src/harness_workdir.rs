//! Per-harness locked-down working directories for headless wakes.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Subdirectory under the daemon data directory holding locked-down harness working directories.
pub const HARNESS_WORKDIRS_DIR: &str = "harness-workdirs";

fn is_safe_leaf(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn workdir_leaf<'a>(label: &'a str, bin: &'a str) -> &'a str {
    if is_safe_leaf(label) {
        label
    } else if is_safe_leaf(bin) {
        bin
    } else {
        "default"
    }
}

/// Return `<data_dir>/harness-workdirs/<leaf>` for a harness label and binary name.
#[must_use]
pub fn harness_workdir_path(data_dir: &Path, label: &str, bin: &str) -> PathBuf {
    data_dir
        .join(HARNESS_WORKDIRS_DIR)
        .join(workdir_leaf(label, bin))
}

fn lockdown_file_spec(bin: &str) -> Option<(&'static str, &'static str)> {
    match bin {
        "grok" => Some((
            ".grok/config.toml",
            "[permission]\ndeny = [\n  \"Bash\",\n  \"Edit\",\n  \"Write\",\n  \"WebFetch\",\n  \"WebSearch\",\n  \"MCPTool\",\n]\n",
        )),
        "claude" => Some((
            ".claude/settings.json",
            "{\n  \"permissions\": {\n    \"defaultMode\": \"dontAsk\",\n    \"deny\": [\n      \"Bash\",\n      \"Edit\",\n      \"Write\",\n      \"NotebookEdit\",\n      \"WebFetch\",\n      \"WebSearch\",\n      \"Task\",\n      \"Agent\",\n      \"mcp__*\"\n    ]\n  }\n}\n",
        )),
        _ => None,
    }
}

#[cfg(unix)]
fn set_dir_mode_0700(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_dir_mode_0700(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Ensure `<data_dir>/harness-workdirs/<leaf>` exists with mode `0700` and
/// write any verified tools-denied project config only if absent.
///
/// Idempotent: never deletes user files and never overwrites an existing
/// lockdown config file that the user may have edited.
pub fn ensure_harness_workdir(data_dir: &Path, label: &str, bin: &str) -> io::Result<PathBuf> {
    let root = data_dir.join(HARNESS_WORKDIRS_DIR);
    let dir = harness_workdir_path(data_dir, label, bin);
    std::fs::create_dir_all(&dir)?;
    set_dir_mode_0700(&root)?;
    set_dir_mode_0700(&dir)?;

    if let Some((rel_path, content)) = lockdown_file_spec(bin) {
        let target = dir.join(rel_path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
            set_dir_mode_0700(parent)?;
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&target) {
            Ok(mut file) => file.write_all(content.as_bytes())?,
            // Atomic create_new avoids clobbering user edits to the lockdown file.
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }

    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!("x0x-api-{label}-{pid}-{nanos}"));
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

    #[test]
    fn workdir_creation_is_0700_idempotent_and_preserves_user_edits_and_files() {
        let tmp = TestTempDir::new("harness-workdir");
        let data_dir = tmp.path();

        let claude_dir = ensure_harness_workdir(data_dir, "claude", "claude").unwrap();
        let grok_dir = ensure_harness_workdir(data_dir, "grok", "grok").unwrap();
        let gemini_dir = ensure_harness_workdir(data_dir, "gemini", "gemini").unwrap();
        let agy_dir = ensure_harness_workdir(data_dir, "antigravity", "agy").unwrap();

        assert_eq!(
            claude_dir,
            data_dir.join(HARNESS_WORKDIRS_DIR).join("claude")
        );
        assert_eq!(grok_dir, data_dir.join(HARNESS_WORKDIRS_DIR).join("grok"));
        assert_eq!(
            gemini_dir,
            data_dir.join(HARNESS_WORKDIRS_DIR).join("gemini")
        );
        assert_eq!(
            agy_dir,
            data_dir.join(HARNESS_WORKDIRS_DIR).join("antigravity")
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [
                data_dir.join(HARNESS_WORKDIRS_DIR),
                claude_dir.clone(),
                grok_dir.clone(),
                gemini_dir.clone(),
                agy_dir.clone(),
            ] {
                let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700, "expected 0700 on {}", dir.display());
            }
        }

        let grok_cfg = std::fs::read_to_string(grok_dir.join(".grok/config.toml")).unwrap();
        assert!(grok_cfg.contains("[permission]"), "{grok_cfg}");
        for tool in ["Bash", "Edit", "Write", "WebFetch", "WebSearch", "MCPTool"] {
            assert!(grok_cfg.contains(tool), "missing {tool} in:\n{grok_cfg}");
        }

        let claude_raw = std::fs::read_to_string(claude_dir.join(".claude/settings.json")).unwrap();
        let claude_json: serde_json::Value = serde_json::from_str(&claude_raw).unwrap();
        assert_eq!(claude_json["permissions"]["defaultMode"], "dontAsk");
        let deny: Vec<&str> = claude_json["permissions"]["deny"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for tool in [
            "Bash",
            "Edit",
            "Write",
            "WebFetch",
            "WebSearch",
            "Task",
            "Agent",
            "mcp__*",
        ] {
            assert!(deny.contains(&tool), "missing {tool} in {deny:?}");
        }

        assert_eq!(std::fs::read_dir(&gemini_dir).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(&agy_dir).unwrap().count(), 0);

        let custom_grok = "# user edited\n[permission]\ndeny = [\"Bash\"]\n";
        let custom_claude = "{\n  \"permissions\": { \"defaultMode\": \"plan\" }\n}\n";
        std::fs::write(grok_dir.join(".grok/config.toml"), custom_grok).unwrap();
        std::fs::write(claude_dir.join(".claude/settings.json"), custom_claude).unwrap();
        std::fs::write(grok_dir.join("user-note.txt"), "keep me\n").unwrap();

        ensure_harness_workdir(data_dir, "grok", "grok").unwrap();
        ensure_harness_workdir(data_dir, "claude", "claude").unwrap();

        assert_eq!(
            std::fs::read_to_string(grok_dir.join(".grok/config.toml")).unwrap(),
            custom_grok
        );
        assert_eq!(
            std::fs::read_to_string(claude_dir.join(".claude/settings.json")).unwrap(),
            custom_claude
        );
        assert_eq!(
            std::fs::read_to_string(grok_dir.join("user-note.txt")).unwrap(),
            "keep me\n"
        );
    }
}
