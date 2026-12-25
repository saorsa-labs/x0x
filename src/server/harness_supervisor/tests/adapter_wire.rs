//! H2 adapter wiring and registration tests for `harness_supervisor`.

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing_subscriber::prelude::*;

fn same_owner_sender() -> WakeSender {
    WakeSender {
        label: "antigravity".to_string(),
        reply_target: "antigravity".to_string(),
        same_owner: true,
        daemon_agent_id: "11".repeat(32),
        sub_agent_id: Some("22".repeat(32)),
    }
}

#[cfg(unix)]
fn hermetic_path_with_bin(bin_dir: &Path) -> OsString {
    std::env::join_paths([bin_dir, Path::new("/bin"), Path::new("/usr/bin")])
        .unwrap_or_else(|_| bin_dir.as_os_str().to_os_string())
}

#[cfg(unix)]
fn write_exec_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
fn write_custom_profile_toml(
    data_dir: &Path,
    name: &str,
    bin_name: &str,
    bin_path: &Path,
    extra_toml: &str,
) {
    use std::os::unix::fs::PermissionsExt;

    let profiles_dir = data_dir.join(crate::harness_adapter::custom::CUSTOM_PROFILES_DIR);
    std::fs::create_dir_all(&profiles_dir).unwrap();
    std::fs::set_permissions(&profiles_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let rendered = format!(
        "schema_version = 1\nname = {name:?}\nbin = {bin_name:?}\nbin_path = {:?}\n{extra_toml}",
        bin_path.display().to_string()
    );
    let toml_path = profiles_dir.join(format!("{name}.toml"));
    std::fs::write(&toml_path, rendered).unwrap();
    std::fs::set_permissions(&toml_path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(unix)]
#[test]
fn adapter_wire_old_entry_without_adapter_wakes_with_inferred_profile() {
    let dir = tempfile::tempdir().unwrap();
    let harnesses_path = dir.path().join(HARNESSES_FILE);
    let bin_dir = tempfile::tempdir().unwrap();
    let argv_file = dir.path().join("claude-argv.txt");
    let fake_claude = bin_dir.path().join("claude");
    write_exec_script(
        &fake_claude,
        &format!(
            "#!/bin/sh\n: > '{argv}'\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '{argv}'; done\nprintf 'old-entry-ok\\n'\n",
            argv = argv_file.display()
        ),
    );

    let old_json = serde_json::json!({
        "harnesses": {
            "claude": {
                "label": "claude",
                "sub_agent_id": "aa".repeat(32),
                "group_id": "g1",
                "bin": "claude",
                "bin_path": fake_claude.display().to_string(),
                "auto_wake": true,
                "allow_foreign_wake": false,
                "wake_delay_secs": 0,
                "max_wakes_per_hour": 6,
                "max_wakes_per_day": 40
            },
            "grok": {
                "label": "grok",
                "sub_agent_id": "bb".repeat(32),
                "group_id": "g1",
                "bin": "grok"
            },
            "cursor": {
                "label": "cursor",
                "sub_agent_id": "cc".repeat(32),
                "group_id": "g1",
                "bin": "cursor"
            }
        }
    });
    std::fs::write(
        &harnesses_path,
        serde_json::to_vec_pretty(&old_json).unwrap(),
    )
    .unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (sent, replies, loaded_entries) = rt.block_on(async {
        let reg = Arc::new(Mutex::new(HarnessRegistry::load(harnesses_path).await));
        let entries = reg.lock().await.list();
        let claude_entry = reg.lock().await.get("claude").unwrap().clone();
        let replies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let replies_clone = Arc::clone(&replies);
        let (_tx, mut rx) = tokio::sync::watch::channel(false);
        let sent = execute_headless_wake_with(
            &reg,
            &claude_entry,
            &same_owner_sender(),
            1,
            1,
            "ping old harnesses.json",
            Some(bin_dir.path().as_os_str()),
            &[],
            1_000,
            &mut rx,
            |_| async { None },
            |notice| async move { panic!("unexpected notice: {notice:?}") },
            |_, _, text| async move {
                replies_clone.lock().await.push(text);
                true
            },
        )
        .await;
        let out = replies.lock().await.clone();
        (sent, out, entries)
    });

    assert_eq!(loaded_entries.len(), 3);
    for entry in loaded_entries {
        assert_eq!(entry.adapter, None);
    }
    assert!(sent);
    assert_eq!(replies, vec!["old-entry-ok"]);

    let argv_raw = std::fs::read_to_string(&argv_file).unwrap();
    let argv_lines: Vec<&str> = argv_raw.lines().collect();
    assert_eq!(
        &argv_lines[..6],
        &[
            "--permission-mode",
            "dontAsk",
            "--disallowedTools",
            "Bash,Edit,Write,NotebookEdit,WebFetch,WebSearch,Task,Agent",
            "--strict-mcp-config",
            "-p",
        ]
    );
}

#[cfg(unix)]
#[test]
fn adapter_wire_explicit_unknown_adapter_refuses_and_audits() {
    let dir = tempfile::tempdir().unwrap();
    let bin_dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("should-not-spawn");
    let fake_claude = bin_dir.path().join("claude");
    write_exec_script(
        &fake_claude,
        &format!("#!/bin/sh\ntouch '{}'\necho bad\n", marker.display()),
    );

    let capture = AuditEventCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let (sent, notices, last_err) = tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let reg = Arc::new(Mutex::new(
                HarnessRegistry::load(dir.path().join(HARNESSES_FILE)).await,
            ));
            let mut entry = test_entry("claude", &"aa".repeat(32), "g1", false);
            entry.adapter = Some("does-not-exist".to_string());
            entry.bin_path = Some(fake_claude.display().to_string());
            reg.lock().await.upsert(entry.clone()).await.unwrap();

            let notices: Arc<Mutex<Vec<WakeFailureNotice>>> = Arc::new(Mutex::new(Vec::new()));
            let notices_clone = Arc::clone(&notices);
            let (_tx, mut rx) = tokio::sync::watch::channel(false);
            let sent = execute_headless_wake_with(
                &reg,
                &entry,
                &same_owner_sender(),
                2,
                1,
                "hello",
                Some(bin_dir.path().as_os_str()),
                &[],
                2_000,
                &mut rx,
                |_| async { None },
                |n| async move {
                    notices_clone.lock().await.push(n);
                },
                |_, _, _| async { panic!("unknown adapter must not send reply") },
            )
            .await;
            let last_err = reg.lock().await.list_views()[0].last_wake_error.clone();
            let out = notices.lock().await.clone();
            (sent, out, last_err)
        })
    });

    assert!(!sent);
    assert!(!marker.exists());
    assert_eq!(notices.len(), 1);
    assert!(last_err.is_some());

    let events = capture.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].get("adapter").map(String::as_str),
        Some("does-not-exist")
    );
    assert_eq!(
        events[0].get("outcome").map(String::as_str),
        Some("refused_unsupported_cli")
    );
}

#[cfg(unix)]
#[test]
fn adapter_wire_same_owner_claude_grok_argv_cwd_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let bin_dir = tempfile::tempdir().unwrap();
    let owner_cwd = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    for (bin, expected_prefix) in [
        (
            "claude",
            vec![
                "--permission-mode",
                "dontAsk",
                "--disallowedTools",
                "Bash,Edit,Write,NotebookEdit,WebFetch,WebSearch,Task,Agent",
                "--strict-mcp-config",
            ],
        ),
        (
            "grok",
            vec![
                "--permission-mode",
                "dontAsk",
                "--disable-web-search",
                "--no-subagents",
                "--disallowed-tools",
                "run_terminal_command,search_replace,web_search,web_fetch,Agent",
                "--deny",
                "Bash",
                "--deny",
                "Edit",
                "--deny",
                "Write",
                "--deny",
                "WebFetch",
                "--deny",
                "WebSearch",
                "--deny",
                "MCPTool",
                "--max-turns",
                "8",
            ],
        ),
    ] {
        let argv_file = dir.path().join(format!("{bin}-argv.txt"));
        let pwd_file = dir.path().join(format!("{bin}-pwd.txt"));
        let wake_file = dir.path().join(format!("{bin}-wake.txt"));
        let fake_bin = bin_dir.path().join(bin);
        write_exec_script(
            &fake_bin,
            &format!(
                "#!/bin/sh\n: > '{argv}'\nfor a in \"$@\"; do printf '%s\\0' \"$a\" >> '{argv}'; done\nprintf '%s' \"$PWD\" > '{pwd}'\nprintf '%s' \"${{X0X_HARNESS_WAKE:-}}\" > '{wake}'\nprintf '{bin}-ok\\n'\n",
                argv = argv_file.display(),
                pwd = pwd_file.display(),
                wake = wake_file.display(),
                bin = bin,
            ),
        );

        let (sent, replies) = rt.block_on(async {
            let reg = Arc::new(Mutex::new(
                HarnessRegistry::load(dir.path().join(format!("{bin}.json"))).await,
            ));
            let mut entry = test_entry(bin, &"33".repeat(32), "g1", false);
            entry.bin = bin.to_string();
            entry.bin_path = Some(fake_bin.display().to_string());
            entry.cwd = Some(owner_cwd.path().display().to_string());
            reg.lock().await.upsert(entry.clone()).await.unwrap();

            let replies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let replies_clone = Arc::clone(&replies);
            let (_tx, mut rx) = tokio::sync::watch::channel(false);
            let sent = execute_headless_wake_with(
                &reg,
                &entry,
                &same_owner_sender(),
                3,
                1,
                "check golden",
                Some(bin_dir.path().as_os_str()),
                &[],
                3_000,
                &mut rx,
                |_| async { None },
                |n| async move { panic!("unexpected notice: {n:?}") },
                |_, _, text| async move {
                    replies_clone.lock().await.push(text);
                    true
                },
            )
            .await;
            let out = replies.lock().await.clone();
            (sent, out)
        });

        assert!(sent);
        assert_eq!(replies, vec![format!("{bin}-ok")]);
        let argv_raw = std::fs::read(&argv_file).unwrap();
        let argv_trimmed = argv_raw.strip_suffix(&[0]).unwrap_or(&argv_raw);
        let argv_lines: Vec<String> = argv_trimmed
            .split(|&b| b == 0)
            .map(|tok| String::from_utf8(tok.to_vec()).unwrap())
            .collect();
        let expected_prompt = build_wake_prompt_for_channel(
            bin,
            &same_owner_sender().label,
            "check golden",
            true,
            false,
        );
        assert_eq!(argv_lines.len(), expected_prefix.len() + 2);
        assert_eq!(
            &argv_lines[..expected_prefix.len()],
            expected_prefix.as_slice()
        );
        assert_eq!(argv_lines[expected_prefix.len()], "-p");
        assert_eq!(
            argv_lines.last().map(String::as_str),
            Some(expected_prompt.as_str())
        );
        assert_eq!(
            std::fs::canonicalize(std::fs::read_to_string(&pwd_file).unwrap()).unwrap(),
            std::fs::canonicalize(owner_cwd.path()).unwrap()
        );
        assert_eq!(std::fs::read_to_string(&wake_file).unwrap(), "1");
    }
}

#[cfg(unix)]
#[test]
fn adapter_wire_stdin_profile_child_receives_prompt_and_eof() {
    let dir = tempfile::tempdir().unwrap();
    let bin_dir = tempfile::tempdir().unwrap();
    let owner_cwd = tempfile::tempdir().unwrap();
    let captured_stdin = dir.path().join("amp-stdin.txt");
    let captured_argv = dir.path().join("amp-argv.txt");
    let fake_amp = bin_dir.path().join("amp");
    write_exec_script(
        &fake_amp,
        &format!(
            "#!/bin/sh\n: > '{argv}'\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '{argv}'; done\ncat > '{stdin_out}'\nprintf 'stdin-eof-ok\\n'\n",
            argv = captured_argv.display(),
            stdin_out = captured_stdin.display(),
        ),
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (sent, replies) = rt.block_on(async {
        let reg = Arc::new(Mutex::new(
            HarnessRegistry::load(dir.path().join(HARNESSES_FILE)).await,
        ));
        let mut entry = test_entry("amp", &"44".repeat(32), "g1", false);
        entry.bin = "amp".to_string();
        entry.adapter = Some("amp".to_string());
        entry.bin_path = Some(fake_amp.display().to_string());
        entry.cwd = Some(owner_cwd.path().display().to_string());
        reg.lock().await.upsert(entry.clone()).await.unwrap();

        let replies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let replies_clone = Arc::clone(&replies);
        let (_tx, mut rx) = tokio::sync::watch::channel(false);
        let path_env = hermetic_path_with_bin(bin_dir.path());
        let sent = execute_headless_wake_with(
            &reg,
            &entry,
            &same_owner_sender(),
            4,
            1,
            "deliver over stdin with EOF",
            Some(path_env.as_os_str()),
            &[],
            4_000,
            &mut rx,
            |_| async { None },
            |n| async move { panic!("unexpected notice: {n:?}") },
            |_, _, text| async move {
                replies_clone.lock().await.push(text);
                true
            },
        )
        .await;
        let out = replies.lock().await.clone();
        (sent, out)
    });

    assert!(sent);
    assert_eq!(replies, vec!["stdin-eof-ok"]);
    let argv_raw = std::fs::read_to_string(&captured_argv).unwrap();
    assert_eq!(argv_raw.lines().collect::<Vec<_>>(), ["-x"]);
    let stdin_received = std::fs::read_to_string(&captured_stdin).unwrap();
    assert!(stdin_received.contains("deliver over stdin with EOF"));
}

#[cfg(unix)]
#[test]
fn adapter_wire_output_file_reply_is_sent_and_scratch_removed() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let bin_dir = tempfile::tempdir().unwrap();
    let owner_cwd = tempfile::tempdir().unwrap();
    let meta_file = dir.path().join("codex-meta.txt");
    let stdin_file = dir.path().join("codex-stdin.txt");
    let fake_codex = bin_dir.path().join("codex");
    write_exec_script(
        &fake_codex,
        &format!(
            "#!/bin/sh\nout_file=''\nprev=''\nfor a in \"$@\"; do\n  if [ \"$prev\" = '--output-last-message' ]; then out_file=\"$a\"; fi\n  prev=\"$a\"\ndone\ncat > '{stdin_out}'\nscratch_dir=$(dirname \"$out_file\")\nprintf 'SCRATCH=%s\\nPWD=%s\\n' \"$scratch_dir\" \"$PWD\" > '{meta}'\nprintf '  codex-reply-from-file  \\n' > \"$out_file\"\nprintf 'ignored noisy stdout\\n'\n",
            stdin_out = stdin_file.display(),
            meta = meta_file.display(),
        ),
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (sent, replies) = rt.block_on(async {
        let reg = Arc::new(Mutex::new(
            HarnessRegistry::load(dir.path().join(HARNESSES_FILE)).await,
        ));
        let mut entry = test_entry("codex", &"55".repeat(32), "g1", false);
        entry.bin = "codex".to_string();
        entry.bin_path = Some(fake_codex.display().to_string());
        entry.cwd = Some(owner_cwd.path().display().to_string());
        reg.lock().await.upsert(entry.clone()).await.unwrap();

        let replies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let replies_clone = Arc::clone(&replies);
        let (_tx, mut rx) = tokio::sync::watch::channel(false);
        let path_env = hermetic_path_with_bin(bin_dir.path());
        let sent = execute_headless_wake_with(
            &reg,
            &entry,
            &same_owner_sender(),
            5,
            1,
            "codex file reply body",
            Some(path_env.as_os_str()),
            &[],
            5_000,
            &mut rx,
            |_| async { None },
            |n| async move { panic!("unexpected notice: {n:?}") },
            |_, _, text| async move {
                replies_clone.lock().await.push(text);
                true
            },
        )
        .await;
        let out = replies.lock().await.clone();
        (sent, out)
    });

    assert!(sent);
    assert_eq!(replies, vec!["codex-reply-from-file"]);
    assert!(std::fs::read_to_string(&stdin_file)
        .unwrap()
        .contains("codex file reply body"));
    let meta_raw = std::fs::read_to_string(&meta_file).unwrap();
    let meta: HashMap<&str, &str> = meta_raw.lines().filter_map(|l| l.split_once('=')).collect();
    let scratch_path = PathBuf::from(meta["SCRATCH"]);
    assert_ne!(
        scratch_path,
        std::fs::canonicalize(owner_cwd.path()).unwrap()
    );
    assert!(
        !scratch_path.exists(),
        "scratch dir {} must be removed after wake",
        scratch_path.display()
    );

    // Confirm WakeScratchDir creates 0700 dirs.
    let scratch = WakeScratchDir::create().unwrap();
    let mode = std::fs::metadata(scratch.path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
    let p = scratch.path().to_path_buf();
    drop(scratch);
    assert!(!p.exists());
}

#[cfg(unix)]
#[test]
fn adapter_wire_prompt_file_and_stdout_json_reply_spawn() {
    let dir = tempfile::tempdir().unwrap();
    let bin_dir = tempfile::tempdir().unwrap();
    let owner_cwd = tempfile::tempdir().unwrap();

    // 1. PromptInput::File (-f) + ReplySource::Stdout via droid.
    let droid_seen = dir.path().join("droid-seen.txt");
    let droid_scratch = dir.path().join("droid-scratch.txt");
    let fake_droid = bin_dir.path().join("droid");
    write_exec_script(
        &fake_droid,
        &format!(
            "#!/bin/sh\npfile=''\nprev=''\nfor a in \"$@\"; do\n  if [ \"$prev\" = '-f' ]; then pfile=\"$a\"; fi\n  prev=\"$a\"\ndone\ndirname \"$pfile\" > '{sdir}'\ncat \"$pfile\" > '{seen}'\nprintf 'droid-file-prompt-ok\\n'\n",
            sdir = droid_scratch.display(),
            seen = droid_seen.display(),
        ),
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (droid_sent, droid_replies) = rt.block_on(async {
        let reg = Arc::new(Mutex::new(
            HarnessRegistry::load(dir.path().join("droid.json")).await,
        ));
        let mut entry = test_entry("droid", &"66".repeat(32), "g1", false);
        entry.bin = "droid".to_string();
        entry.bin_path = Some(fake_droid.display().to_string());
        entry.cwd = Some(owner_cwd.path().display().to_string());
        reg.lock().await.upsert(entry.clone()).await.unwrap();

        let replies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let replies_clone = Arc::clone(&replies);
        let (_tx, mut rx) = tokio::sync::watch::channel(false);
        let path_env = hermetic_path_with_bin(bin_dir.path());
        let sent = execute_headless_wake_with(
            &reg,
            &entry,
            &same_owner_sender(),
            6,
            1,
            "droid file prompt body",
            Some(path_env.as_os_str()),
            &[],
            6_000,
            &mut rx,
            |_| async { None },
            |n| async move { panic!("unexpected notice: {n:?}") },
            |_, _, text| async move {
                replies_clone.lock().await.push(text);
                true
            },
        )
        .await;
        let out = replies.lock().await.clone();
        (sent, out)
    });

    assert!(droid_sent);
    assert_eq!(droid_replies, vec!["droid-file-prompt-ok"]);
    assert!(std::fs::read_to_string(&droid_seen)
        .unwrap()
        .contains("droid file prompt body"));
    let used_scratch = PathBuf::from(std::fs::read_to_string(&droid_scratch).unwrap().trim());
    assert!(!used_scratch.exists());

    // 2. PromptInput::Argv + ReplySource::StdoutJson via custom profile.
    let custom_dir = tempfile::tempdir().unwrap();
    let custom_bin_dir = custom_dir.path().join("bin");
    let custom_bin = custom_bin_dir.join("jsoncli");
    write_exec_script(
        &custom_bin,
        "#!/bin/sh\nprintf '{\"reply\":{\"text\":\"  json-spawn-ok  \"}}\n'\n",
    );
    write_custom_profile_toml(
        custom_dir.path(),
        "jsoncli",
        "jsoncli",
        &custom_bin,
        "[prompt]\nkind = \"argv\"\nflag = \"--prompt\"\n\n[reply]\nkind = \"stdout_json\"\npointer = \"/reply/text\"\n",
    );

    let (json_sent, json_replies) = rt.block_on(async {
        let reg = Arc::new(Mutex::new(
            HarnessRegistry::load(custom_dir.path().join(HARNESSES_FILE)).await,
        ));
        let mut entry = test_entry("jsoncli", &"77".repeat(32), "g1", false);
        entry.bin = "jsoncli".to_string();
        entry.adapter = Some("jsoncli".to_string());
        entry.cwd = Some(owner_cwd.path().display().to_string());
        reg.lock().await.upsert(entry.clone()).await.unwrap();

        let replies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let replies_clone = Arc::clone(&replies);
        let (_tx, mut rx) = tokio::sync::watch::channel(false);
        let sent = execute_headless_wake_with(
            &reg,
            &entry,
            &same_owner_sender(),
            7,
            1,
            "json prompt",
            None,
            &[],
            7_000,
            &mut rx,
            |_| async { None },
            |n| async move { panic!("unexpected notice: {n:?}") },
            |_, _, text| async move {
                replies_clone.lock().await.push(text);
                true
            },
        )
        .await;
        let out = replies.lock().await.clone();
        (sent, out)
    });

    assert!(json_sent);
    assert_eq!(json_replies, vec!["json-spawn-ok"]);
}

#[cfg(unix)]
async fn wait_for_ready_file(path: &Path) -> Vec<String> {
    for _ in 0..200 {
        if let Ok(contents) = std::fs::read_to_string(path) {
            if contents.ends_with('\n') {
                let lines: Vec<String> = contents.lines().map(ToString::to_string).collect();
                if lines.len() == 2 && lines.iter().all(|l| !l.is_empty()) {
                    return lines;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for ready_file at {}", path.display());
}

#[cfg(unix)]
#[tokio::test]
async fn adapter_wire_scratch_and_temp_cwd_are_0700_and_removed_on_timeout_and_shutdown() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("codex");
    let ready_file = dir.path().join("ready.txt");
    write_exec_script(
        &bin,
        &format!(
            "#!/bin/sh\nout_file=''\nprev=''\nfor a in \"$@\"; do\n  if [ \"$prev\" = '--output-last-message' ]; then out_file=\"$a\"; fi\n  prev=\"$a\"\ndone\nprintf '%s\\n%s\\n' \"$PWD\" \"$(dirname \"$out_file\")\" > '{ready}'\nsleep 30\n",
            ready = ready_file.display(),
        ),
    );

    let profile = crate::harness_adapter::resolve_profile(
        &crate::harness_adapter::AdapterEntry {
            label: "codex",
            bin: "codex",
            adapter: None,
            allow_foreign_wake: false,
            foreign_wake_profile: ForeignWakeProfile::Off,
        },
        None,
    )
    .unwrap();
    let spec = crate::harness_adapter::builtin::find_builtin("claude")
        .unwrap()
        .foreign_text_only
        .unwrap();

    // Timeout case: 0700 dirs exist while running, then are removed when guards drop.
    let temp_cwd = ForeignWakeTempDir::create().unwrap();
    let scratch = WakeScratchDir::create().unwrap();
    let temp_cwd_mode = std::fs::metadata(temp_cwd.path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let scratch_mode = std::fs::metadata(scratch.path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(temp_cwd_mode, 0o700);
    assert_eq!(scratch_mode, 0o700);

    let mut synth = profile.clone();
    synth.foreign_text_only = Some(spec);
    let plan = canonicalize_and_plan_launch(
        &synth,
        &bin,
        "sleep forever",
        None,
        Some(spec),
        temp_cwd.path(),
        Some(scratch.path()),
        &|_| None,
    )
    .unwrap();

    let (_tx, mut rx) = tokio::sync::watch::channel(false);
    let ready_for_timeout = ready_file.clone();
    let timeout_outcome = run_harness_child_with_shutdown(
        &plan,
        Duration::from_millis(200),
        &mut rx,
        || async move {
            let _ = wait_for_ready_file(&ready_for_timeout).await;
        },
    )
    .await;
    assert!(matches!(
        timeout_outcome,
        HarnessChildOutcome::Failed {
            kind: WakeFailureKind::Timeout,
            ..
        }
    ));
    let timeout_ready_raw = std::fs::read_to_string(&ready_file).unwrap();
    let timeout_ready_lines: Vec<&str> = timeout_ready_raw.lines().collect();
    assert_eq!(timeout_ready_lines.len(), 2);
    assert_eq!(
        std::fs::canonicalize(timeout_ready_lines[0]).unwrap(),
        std::fs::canonicalize(temp_cwd.path()).unwrap()
    );
    assert_eq!(
        std::fs::canonicalize(timeout_ready_lines[1]).unwrap(),
        std::fs::canonicalize(scratch.path()).unwrap()
    );
    let temp_cwd_path = temp_cwd.path().to_path_buf();
    let scratch_path = scratch.path().to_path_buf();
    drop(scratch);
    drop(temp_cwd);
    assert!(!temp_cwd_path.exists());
    assert!(!scratch_path.exists());

    // Shutdown case: ShutdownInterrupted and 0700 dirs removed after drop.
    let _ = std::fs::remove_file(&ready_file);
    let temp_cwd2 = ForeignWakeTempDir::create().unwrap();
    let scratch2 = WakeScratchDir::create().unwrap();
    let plan2 = canonicalize_and_plan_launch(
        &synth,
        &bin,
        "sleep until shutdown",
        None,
        Some(spec),
        temp_cwd2.path(),
        Some(scratch2.path()),
        &|_| None,
    )
    .unwrap();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let ready_for_shutdown = ready_file.clone();
    let shutdown_outcome = run_harness_child_with_shutdown(
        &plan2,
        Duration::from_secs(10),
        &mut shutdown_rx,
        || async move {
            let _ = wait_for_ready_file(&ready_for_shutdown).await;
            let _ = shutdown_tx.send(true);
        },
    )
    .await;
    assert_eq!(shutdown_outcome, HarnessChildOutcome::ShutdownInterrupted);
    let shutdown_ready_raw = std::fs::read_to_string(&ready_file).unwrap();
    let shutdown_ready_lines: Vec<&str> = shutdown_ready_raw.lines().collect();
    assert_eq!(shutdown_ready_lines.len(), 2);
    assert_eq!(
        std::fs::canonicalize(shutdown_ready_lines[0]).unwrap(),
        std::fs::canonicalize(temp_cwd2.path()).unwrap()
    );
    assert_eq!(
        std::fs::canonicalize(shutdown_ready_lines[1]).unwrap(),
        std::fs::canonicalize(scratch2.path()).unwrap()
    );
    let temp_cwd2_path = temp_cwd2.path().to_path_buf();
    let scratch2_path = scratch2.path().to_path_buf();
    drop(scratch2);
    drop(temp_cwd2);
    assert!(!temp_cwd2_path.exists());
    assert!(!scratch2_path.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn adapter_wire_custom_profile_uses_bin_path_never_probes_shell() {
    use std::os::unix::fs::PermissionsExt;

    let (state, _state_dir) =
        crate::server::routes::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");
    let data_dir = state.harness_registry.lock().await.data_dir().unwrap();
    let bin_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(bin_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let custom_bin = bin_dir.path().join("mycli");
    write_exec_script(&custom_bin, "#!/bin/sh\necho custom-bin-ok\n");
    write_custom_profile_toml(
        &data_dir,
        "mycli",
        "mycli",
        &custom_bin,
        "same_owner_args = [\"--read-only\"]\n\n[prompt]\nkind = \"argv\"\nflag = \"--prompt\"\n\n[reply]\nkind = \"stdout\"\n",
    );

    let req: RegisterHarnessRequest = serde_json::from_value(serde_json::json!({
        "label": "mycli",
        "sub_agent_id": "88".repeat(32),
        "group_id": "g1",
        "bin": "mycli",
        "adapter": "mycli"
    }))
    .unwrap();
    let (status, Json(body)) = owner_harnesses_register(
        State(Arc::clone(&state)),
        axum::extract::Extension(ActorContext::Owner { durable: true }),
        Json(req),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "unexpected response: {body}");
    assert_eq!(body["harness"]["adapter"], "mycli");
    assert_eq!(body["harness"]["allow_foreign_wake"], false);
    assert_eq!(body["harness"]["foreign_wake_profile"], "off");

    let entry = state
        .harness_registry
        .lock()
        .await
        .get("mycli")
        .unwrap()
        .clone();
    let probe_called = Arc::new(AtomicBool::new(false));
    let probe_flag = Arc::clone(&probe_called);
    let replies = Arc::new(Mutex::new(Vec::new()));
    let replies_clone = Arc::clone(&replies);
    let empty_path = tempfile::tempdir().unwrap();
    let (_tx, mut rx) = tokio::sync::watch::channel(false);

    let sent = execute_headless_wake_with(
        &state.harness_registry,
        &entry,
        &same_owner_sender(),
        8,
        1,
        "hello custom",
        Some(empty_path.path().as_os_str()),
        &[],
        8_000,
        &mut rx,
        move |_| {
            probe_flag.store(true, Ordering::SeqCst);
            async { panic!("custom profile must never call login-shell probe") }
        },
        |n| async move { panic!("unexpected notice: {n:?}") },
        |_, _, text| async move {
            replies_clone.lock().await.push(text);
            true
        },
    )
    .await;

    assert!(sent);
    assert!(!probe_called.load(Ordering::SeqCst));
    assert_eq!(*replies.lock().await, vec!["custom-bin-ok"]);
}

#[cfg(unix)]
#[test]
fn adapter_wire_login_shell_probe_passes_bin_positionally() {
    let args = build_login_shell_probe_args("claude").expect("claude probe args");
    let strings: Vec<String> = args
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert_eq!(strings, ["-lc", r#"command -v -- "$1""#, "x0x", "claude"]);

    for unsafe_or_non_builtin in ["claude;id", "$(whoami)", "mycli", "sh", "../claude"] {
        assert!(
            build_login_shell_probe_args(unsafe_or_non_builtin).is_none(),
            "expected None for {unsafe_or_non_builtin:?}"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("claude");
    write_exec_script(&bin, "#!/bin/sh\nexit 0\n");
    let mut non_login_args = args;
    non_login_args[0] = OsString::from("-c");
    let out = std::process::Command::new("/bin/sh")
        .args(&non_login_args)
        .env_clear()
        .env("PATH", dir.path())
        .output()
        .unwrap();
    assert!(out.status.success());
    let parsed = parse_login_shell_probe_output("claude", &out.stdout);
    assert_eq!(parsed, Some(bin));
}

/// WHY: omp has a cross-owner spec, but a new enrol must not open it. Only
/// the owner's explicit fields may, and going back to defaults closes it.
#[tokio::test]
async fn adapter_wire_omp_cross_owner_needs_explicit_opt_in() {
    let (state, _dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
        .await
        .expect("test state");
    let both = serde_json::json!({
        "allow_foreign_wake": true,
        "foreign_wake_profile": "text_only",
    });
    for (extra, allow, profile) in [
        (serde_json::json!({}), false, "off"),
        (
            serde_json::json!({ "allow_foreign_wake": true }),
            true,
            "off",
        ),
        (both, true, "text_only"),
        (serde_json::json!({}), false, "off"),
    ] {
        let mut req = serde_json::json!({
            "label": "omp",
            "sub_agent_id": "99".repeat(32),
            "group_id": "g1",
            "bin": "omp",
        });
        for (key, value) in extra.as_object().unwrap() {
            req[key] = value.clone();
        }
        let (status, Json(body)) = owner_harnesses_register(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            Json(serde_json::from_value(req).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{extra} body={body}");
        assert_eq!(body["harness"]["allow_foreign_wake"], allow, "{extra}");
        assert_eq!(body["harness"]["foreign_wake_profile"], profile, "{extra}");

        let entry: LocalHarnessEntry = serde_json::from_value(body["harness"].clone()).unwrap();
        let gate = crate::harness_adapter::cross_owner_gate(
            &crate::harness_adapter::AdapterEntry::from(&entry),
            &test_auth_witness(),
        );
        assert_eq!(gate.is_ok(), allow && profile == "text_only", "{extra}");
    }
}

#[tokio::test]
async fn adapter_wire_register_accepts_text_only_only_with_verified_spec() {
    let (state, _dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
        .await
        .expect("test state");
    let durable = ActorContext::Owner { durable: true };

    for bin in ["claude", "pi", "omp"] {
        let req: RegisterHarnessRequest = serde_json::from_value(serde_json::json!({
            "label": format!("ok-{bin}"),
            "sub_agent_id": "99".repeat(32),
            "group_id": "g1",
            "bin": bin,
            "allow_foreign_wake": true,
            "foreign_wake_profile": "text_only",
        }))
        .unwrap();
        let (status, Json(body)) = owner_harnesses_register(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable.clone()),
            Json(req),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "bin={bin} body={body}");
    }

    for (bin, adapter) in [
        ("gemini", None),
        ("grok", None),
        ("agy", None),
        ("codex", None),
        ("droid", None),
        ("cursor", None),
        ("amp", Some("amp")),
    ] {
        let req: RegisterHarnessRequest = serde_json::from_value(serde_json::json!({
            "label": format!("bad-{bin}"),
            "sub_agent_id": "99".repeat(32),
            "group_id": "g1",
            "bin": bin,
            "adapter": adapter,
            "allow_foreign_wake": true,
            "foreign_wake_profile": "text_only",
        }))
        .unwrap();
        let (status, Json(body)) = owner_harnesses_register(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable.clone()),
            Json(req),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "bin={bin} body={body}");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let data_dir = state.harness_registry.lock().await.data_dir().unwrap();
        let bin_dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(bin_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let custom_bin = bin_dir.path().join("mycli-no-foreign");
        write_exec_script(&custom_bin, "#!/bin/sh\necho ok\n");
        write_custom_profile_toml(
            &data_dir,
            "mycli-no-foreign",
            "mycli-no-foreign",
            &custom_bin,
            "same_owner_args = [\"--read-only\"]\n\n[prompt]\nkind = \"argv\"\nflag = \"--prompt\"\n\n[reply]\nkind = \"stdout\"\n",
        );

        let custom_req: RegisterHarnessRequest = serde_json::from_value(serde_json::json!({
            "label": "bad-custom",
            "sub_agent_id": "99".repeat(32),
            "group_id": "g1",
            "bin": "mycli-no-foreign",
            "adapter": "mycli-no-foreign",
            "allow_foreign_wake": true,
            "foreign_wake_profile": "text_only",
        }))
        .unwrap();
        let (custom_status, Json(custom_body)) = owner_harnesses_register(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable.clone()),
            Json(custom_req),
        )
        .await;
        assert_eq!(
            custom_status,
            StatusCode::BAD_REQUEST,
            "custom profile body={custom_body}"
        );
    }

    // Unsupported bin gets clear error naming built-ins and custom profile path.
    let bad_req: RegisterHarnessRequest = serde_json::from_value(serde_json::json!({
        "label": "bad-bin",
        "sub_agent_id": "99".repeat(32),
        "group_id": "g1",
        "bin": "totally-unsupported",
    }))
    .unwrap();
    let (bad_status, Json(bad_body)) = owner_harnesses_register(
        State(Arc::clone(&state)),
        axum::extract::Extension(durable),
        Json(bad_req),
    )
    .await;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST);
    let err_msg = bad_body["error"].as_str().unwrap_or("");
    assert!(err_msg.contains("claude"), "{err_msg}");
    assert!(err_msg.contains("harness-profiles"), "{err_msg}");
    assert!(!err_msg.contains("--bin-path file name must match harness bin"));
}

#[cfg(unix)]
#[tokio::test]
async fn register_amp_without_explicit_adapter_is_refused_at_wake() {
    let (state, _dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
        .await
        .expect("test state");
    let durable = ActorContext::Owner { durable: true };

    // 1. Registering bin="amp" without explicit adapter is rejected (400).
    let req_no_adapter: RegisterHarnessRequest = serde_json::from_value(serde_json::json!({
        "label": "amp-no-adapter",
        "sub_agent_id": "aa".repeat(32),
        "group_id": "g1",
        "bin": "amp"
    }))
    .unwrap();
    let (st_no, Json(body_no)) = owner_harnesses_register(
        State(Arc::clone(&state)),
        axum::extract::Extension(durable.clone()),
        Json(req_no_adapter),
    )
    .await;
    assert_eq!(st_no, StatusCode::BAD_REQUEST, "{body_no}");
    assert!(body_no["error"].as_str().unwrap_or("").contains("adapter"));

    // 2. Registering bin="amp" WITH explicit adapter="amp" succeeds and defaults foreign wake OFF.
    let req_ok: RegisterHarnessRequest = serde_json::from_value(serde_json::json!({
        "label": "amp-ok",
        "sub_agent_id": "aa".repeat(32),
        "group_id": "g1",
        "bin": "amp",
        "adapter": "amp"
    }))
    .unwrap();
    let (st_ok, Json(body_ok)) = owner_harnesses_register(
        State(Arc::clone(&state)),
        axum::extract::Extension(durable),
        Json(req_ok),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "{body_ok}");
    assert_eq!(body_ok["harness"]["adapter"], "amp");
    assert_eq!(body_ok["harness"]["allow_foreign_wake"], false);
    assert_eq!(body_ok["harness"]["foreign_wake_profile"], "off");

    // 3. A hand-written or un-migrated amp entry without adapter is refused at wake without spawning.
    let bin_dir = tempfile::tempdir().unwrap();
    let marker = bin_dir.path().join("amp-ran");
    let fake_amp = bin_dir.path().join("amp");
    write_exec_script(
        &fake_amp,
        &format!("#!/bin/sh\ntouch '{}'\necho bad\n", marker.display()),
    );
    let mut amp_entry = test_entry("amp-legacy", &"bb".repeat(32), "g1", false);
    amp_entry.bin = "amp".to_string();
    amp_entry.adapter = None;
    amp_entry.bin_path = Some(fake_amp.display().to_string());
    state
        .harness_registry
        .lock()
        .await
        .upsert(amp_entry.clone())
        .await
        .unwrap();

    let notices = Arc::new(Mutex::new(Vec::new()));
    let notices_clone = Arc::clone(&notices);
    let (_tx, mut rx) = tokio::sync::watch::channel(false);
    let sent = execute_headless_wake_with(
        &state.harness_registry,
        &amp_entry,
        &same_owner_sender(),
        9,
        1,
        "should refuse amp without adapter",
        Some(bin_dir.path().as_os_str()),
        &[],
        9_000,
        &mut rx,
        |_| async { None },
        |n| async move {
            notices_clone.lock().await.push(n);
        },
        |_, _, _| async { panic!("amp without adapter must not send reply") },
    )
    .await;
    assert!(!sent);
    assert!(!marker.exists());
    assert_eq!(notices.lock().await.len(), 1);
    let last_err = state
        .harness_registry
        .lock()
        .await
        .list_views()
        .into_iter()
        .find(|v| v.entry.label == "amp-legacy")
        .and_then(|v| v.last_wake_error);
    assert!(last_err.is_some());
}

#[cfg(unix)]
#[test]
fn adapter_wire_symlinked_cwd_and_scratch_overlap_refused() {
    let dir = tempfile::tempdir().unwrap();
    let real_scratch = dir.path().join("real-scratch");
    let real_cwd = dir.path().join("real-cwd");
    std::fs::create_dir_all(&real_scratch).unwrap();
    std::fs::create_dir_all(&real_cwd).unwrap();

    let cwd_symlink_to_scratch = dir.path().join("cwd-link");
    std::os::unix::fs::symlink(&real_scratch, &cwd_symlink_to_scratch).unwrap();

    let profile = crate::harness_adapter::resolve_profile(
        &crate::harness_adapter::AdapterEntry {
            label: "codex",
            bin: "codex",
            adapter: None,
            allow_foreign_wake: false,
            foreign_wake_profile: ForeignWakeProfile::Off,
        },
        None,
    )
    .unwrap();

    let err = canonicalize_and_plan_launch(
        &profile,
        Path::new("/usr/local/bin/codex"),
        "ping",
        None,
        None,
        &cwd_symlink_to_scratch,
        Some(&real_scratch),
        &|_| None,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        CanonicalPlanError::Plan(crate::harness_adapter::PlanError::InvalidScratchDir(_))
    ));

    let scratch_symlink_into_cwd = dir.path().join("scratch-link");
    let nested_in_cwd = real_cwd.join("nested");
    std::fs::create_dir_all(&nested_in_cwd).unwrap();
    std::os::unix::fs::symlink(&nested_in_cwd, &scratch_symlink_into_cwd).unwrap();

    let err2 = canonicalize_and_plan_launch(
        &profile,
        Path::new("/usr/local/bin/codex"),
        "ping",
        None,
        None,
        &real_cwd,
        Some(&scratch_symlink_into_cwd),
        &|_| None,
    )
    .unwrap_err();
    assert!(matches!(
        err2,
        CanonicalPlanError::Plan(crate::harness_adapter::PlanError::InvalidScratchDir(_))
    ));
}

#[test]
fn adapter_wire_canonicalize_cwd_audit_outcome_splits_same_owner_and_foreign() {
    let dir = tempfile::tempdir().unwrap();
    let missing_cwd = dir.path().join("missing-cwd");
    let profile = crate::harness_adapter::resolve_profile(
        &crate::harness_adapter::AdapterEntry {
            label: "claude",
            bin: "claude",
            adapter: None,
            allow_foreign_wake: false,
            foreign_wake_profile: ForeignWakeProfile::Off,
        },
        None,
    )
    .unwrap();
    let spec = crate::harness_adapter::builtin::find_builtin("claude")
        .unwrap()
        .foreign_text_only
        .unwrap();

    let same_owner_err = canonicalize_and_plan_launch(
        &profile,
        Path::new("/usr/local/bin/claude"),
        "ping",
        None,
        None,
        &missing_cwd,
        None,
        &|_| None,
    )
    .unwrap_err();
    assert_eq!(same_owner_err.audit_outcome(), "cwd_error");

    let foreign_err = canonicalize_and_plan_launch(
        &profile,
        Path::new("/usr/local/bin/claude"),
        "ping",
        None,
        Some(spec),
        &missing_cwd,
        None,
        &|_| None,
    )
    .unwrap_err();
    assert_eq!(foreign_err.audit_outcome(), "temp_dir_error");
}
