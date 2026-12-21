use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use x0x_api::harness::ForeignWakeProfile;

use super::builtin::{
    all_builtin_auth_env_vars, find_builtin, infer_builtin_for_bin, BUILTIN_PROFILES,
};
use super::custom::{
    load_custom_profile, CustomProfileError, CUSTOM_PROFILES_DIR, MAX_CUSTOM_ARGV_TOKENS,
    MAX_CUSTOM_PROFILE_BYTES,
};
use super::env::{
    cross_owner_env, is_never_pass_env, same_owner_env, EnvPlan, UNIX_BASE_ENV_VARS,
    WINDOWS_BASE_ENV_VARS,
};
use super::plan::{
    plan_launch, PlanError, WakeInputs, WakeIsolation, MAX_PROMPT_BYTES_ARGV,
    MAX_PROMPT_BYTES_TOTAL,
};
use super::reply::{
    extract_reply, read_reply_file, read_reply_file_with_limit, ReplyError, ReplySource,
};
use super::{
    adapter_name, cross_owner_gate, default_cross_owner, default_cross_owner_with, resolve_profile,
    AdapterEntry, AdapterError, AuthorizedForeignSender, CrossOwnerRefusal, EnrolDefault,
    ForeignTextOnlySpec, ResolvedProfile, CROSS_OWNER_ENROL_DEFAULT,
};

fn entry<'a>(
    label: &'a str,
    bin: &'a str,
    adapter: Option<&'a str>,
    allow_foreign_wake: bool,
    foreign_wake_profile: ForeignWakeProfile,
) -> AdapterEntry<'a> {
    AdapterEntry {
        label,
        bin,
        adapter,
        allow_foreign_wake,
        foreign_wake_profile,
    }
}

fn no_env(_key: &str) -> Option<OsString> {
    None
}

fn args_as_strings(args: &[OsString]) -> Vec<String> {
    args.iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect()
}

fn write_custom_env(root: &Path, profile_name: &str, bin_name: &str, toml_body: &str) -> PathBuf {
    let bin_dir = root.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let bin_path = bin_dir.join(bin_name);
    std::fs::write(&bin_path, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let profiles_dir = root.join(CUSTOM_PROFILES_DIR);
    std::fs::create_dir_all(&profiles_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&profiles_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let rendered = toml_body.replace("{BIN_PATH}", &bin_path.display().to_string());
    let file_path = profiles_dir.join(format!("{profile_name}.toml"));
    std::fs::write(&file_path, rendered).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    bin_path
}

#[test]
fn claude_same_owner_argv_matches_2644_byte_for_byte() {
    let resolved = resolve_profile(
        &entry("claude", "claude", None, false, ForeignWakeProfile::Off),
        None,
    )
    .unwrap();
    let cwd = Path::new("/tmp/workdir");
    let child_path = OsStr::new("/usr/local/bin:/opt/homebrew/bin");
    let prompt = "You are claude. Reply concisely.";
    let plan = plan_launch(
        &resolved,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/claude"),
            prompt,
            child_path: Some(child_path),
            isolation: WakeIsolation::SameOwner { cwd },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap();

    // Golden literal vector from pr/2644:src/server/harness_supervisor.rs `same_owner_lockdown_args("claude")` + `-p <prompt>`.
    let expected = [
        "--permission-mode",
        "dontAsk",
        "--disallowedTools",
        "Bash,Edit,Write,NotebookEdit,WebFetch,WebSearch,Task,Agent",
        "--strict-mcp-config",
        "-p",
        prompt,
    ];
    assert_eq!(args_as_strings(&plan.args), expected);
    assert_eq!(plan.cwd, cwd);
    assert!(plan.stdin.is_none());
    assert!(!plan.needs_scratch());
    assert_eq!(plan.reply_source, ReplySource::Stdout);

    let EnvPlan::Inherit { set, remove } = &plan.env else {
        panic!("same-owner wake must use EnvPlan::Inherit");
    };
    assert!(set.contains(&(OsString::from("X0X_HARNESS_WAKE"), OsString::from("1"))));
    assert!(set.contains(&(OsString::from("PATH"), child_path.to_os_string())));
    assert!(remove.iter().any(|k| k == "CLAUDECODE"));
    assert!(remove.iter().any(|k| k == "CLAUDE_CODE_ENTRYPOINT"));

    // Without child_path, PATH is not injected while X0X_HARNESS_WAKE=1 remains set.
    let no_path_plan = plan_launch(
        &resolved,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/claude"),
            prompt,
            child_path: None,
            isolation: WakeIsolation::SameOwner { cwd },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap();
    let EnvPlan::Inherit {
        set: no_path_set, ..
    } = &no_path_plan.env
    else {
        panic!("same-owner wake must use EnvPlan::Inherit");
    };
    assert!(no_path_set.contains(&(OsString::from("X0X_HARNESS_WAKE"), OsString::from("1"))));
    assert!(!no_path_set.iter().any(|(k, _)| k == "PATH"));
}

#[test]
fn grok_same_owner_argv_matches_2644_byte_for_byte() {
    let resolved = resolve_profile(
        &entry("grok", "grok", None, false, ForeignWakeProfile::Off),
        None,
    )
    .unwrap();
    let cwd = Path::new("/tmp/workdir");
    let child_path = OsStr::new("/usr/local/bin:/opt/homebrew/bin");
    let prompt = "You are grok. Reply concisely.";
    let plan = plan_launch(
        &resolved,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/grok"),
            prompt,
            child_path: Some(child_path),
            isolation: WakeIsolation::SameOwner { cwd },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap();

    // Golden literal vector from pr/2644:src/server/harness_supervisor.rs `same_owner_lockdown_args("grok")` + `-p <prompt>`.
    let expected = [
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
        "-p",
        prompt,
    ];
    assert_eq!(args_as_strings(&plan.args), expected);
    assert_eq!(plan.cwd, cwd);
    assert!(plan.stdin.is_none());
    assert!(!plan.needs_scratch());
    assert_eq!(plan.reply_source, ReplySource::Stdout);

    let EnvPlan::Inherit { set, remove } = &plan.env else {
        panic!("same-owner wake must use EnvPlan::Inherit");
    };
    assert!(set.contains(&(OsString::from("X0X_HARNESS_WAKE"), OsString::from("1"))));
    assert!(set.contains(&(OsString::from("PATH"), child_path.to_os_string())));
    assert!(remove.iter().any(|k| k == "CLAUDECODE"));
    assert!(remove.iter().any(|k| k == "CLAUDE_CODE_ENTRYPOINT"));
}

#[test]
fn gemini_agy_same_owner_argv_uses_verified_headless_flags() {
    let cases: &[(&str, &[&str])] = &[
        (
            "gemini",
            &["--approval-mode", "default", "-p", "You are ready."],
        ),
        ("agy", &["--disable-slash-commands", "-p", "You are ready."]),
    ];
    for &(bin, expected) in cases {
        let resolved =
            resolve_profile(&entry(bin, bin, None, false, ForeignWakeProfile::Off), None).unwrap();
        let plan = plan_launch(
            &resolved,
            &WakeInputs {
                resolved_bin: Path::new("/usr/local/bin").join(bin).as_path(),
                prompt: "You are ready.",
                child_path: None,
                isolation: WakeIsolation::SameOwner {
                    cwd: Path::new("/tmp/w"),
                },
                scratch_dir: None,
            },
            &no_env,
        )
        .unwrap();
        assert_eq!(args_as_strings(&plan.args), expected, "bin={bin}");
        assert!(plan.stdin.is_none());
        assert_eq!(plan.reply_source, ReplySource::Stdout);
    }
}

#[test]
fn legacy_profile_for_cursor_is_identical_to_today() {
    let e = entry("cursor", "cursor", None, false, ForeignWakeProfile::Off);
    assert_eq!(adapter_name(&e), "legacy");
    let resolved = resolve_profile(&e, None).unwrap();
    assert_eq!(resolved.name, "legacy");
    assert_eq!(resolved.bin, "cursor");
    assert!(resolved.foreign_text_only.is_none());
    let cwd = Path::new("/tmp/cursor-wd");
    let plan = plan_launch(
        &resolved,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/cursor"),
            prompt: "You are cursor.",
            child_path: None,
            isolation: WakeIsolation::SameOwner { cwd },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap();
    assert_eq!(args_as_strings(&plan.args), ["-p", "You are cursor."]);
    assert_eq!(plan.cwd, cwd);
    let EnvPlan::Inherit { set, remove } = &plan.env else {
        panic!("legacy wake must use EnvPlan::Inherit");
    };
    assert!(set.contains(&(OsString::from("X0X_HARNESS_WAKE"), OsString::from("1"))));
    assert!(remove.iter().any(|k| k == "CLAUDECODE"));
    assert!(remove.iter().any(|k| k == "CLAUDE_CODE_ENTRYPOINT"));
}

#[test]
fn claude_cross_owner_argv_and_env_match_2638_byte_for_byte() {
    let e = entry("claude", "claude", None, true, ForeignWakeProfile::TextOnly);
    let auth = AuthorizedForeignSender::new_unchecked_for_supervisor();
    let spec = cross_owner_gate(&e, &auth).unwrap();

    // Golden literal vector from pr/2638:src/server/harness_supervisor.rs `foreign_text_only_spec("claude")`.
    assert_eq!(
        spec.tools_off_flags,
        &[
            "--safe-mode",
            "--setting-sources",
            "",
            "--tools",
            "",
            "--strict-mcp-config",
            "--disable-slash-commands",
            "--no-session-persistence",
            "--permission-mode",
            "plan",
        ]
    );
    assert_eq!(
        spec.auth_env_vars,
        &[
            "ANTHROPIC_API_KEY",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "ANTHROPIC_AUTH_TOKEN",
            "CLAUDE_CONFIG_DIR",
        ]
    );
    assert_eq!(spec.config_dir_env, None);

    let resolved = resolve_profile(&e, None).unwrap();
    let fake_env: HashMap<&str, &str> = HashMap::from([
        ("HOME", "/tmp/fake-home"),
        ("USER", "alice"),
        ("XDG_CONFIG_HOME", "/tmp/fake-xdg"),
        ("ANTHROPIC_API_KEY", "test-anthropic-val"),
        ("CLAUDE_CODE_OAUTH_TOKEN", "test-oauth-val"),
        ("GITHUB_TOKEN", "should-be-stripped"),
        ("AWS_SECRET_ACCESS_KEY", "should-be-stripped"),
        ("X0X_API_TOKEN", "should-be-stripped"),
        ("SSH_AUTH_SOCK", "/tmp/ssh.sock"),
        ("CLAUDECODE", "1"),
    ]);

    let temp_cwd = Path::new("/tmp/x0x-foreign-wake-123");
    let child_path = OsStr::new("/usr/local/bin:/opt/homebrew/bin");
    let prompt = "You are claude answering a trusted peer.";
    let plan = plan_launch(
        &resolved,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/claude"),
            prompt,
            child_path: Some(child_path),
            isolation: WakeIsolation::CrossOwnerTextOnly { spec, temp_cwd },
            scratch_dir: None,
        },
        &|k| fake_env.get(k).map(OsString::from),
    )
    .unwrap();

    assert_eq!(
        args_as_strings(&plan.args),
        [
            "--safe-mode",
            "--setting-sources",
            "",
            "--tools",
            "",
            "--strict-mcp-config",
            "--disable-slash-commands",
            "--no-session-persistence",
            "--permission-mode",
            "plan",
            "-p",
            prompt,
        ]
    );
    assert_eq!(plan.cwd, temp_cwd);
    assert!(plan.config_dir.is_none());

    let EnvPlan::Cleared { set } = plan.env else {
        panic!("cross-owner wake must use EnvPlan::Cleared");
    };
    let mut expected_env = vec![
        (
            OsString::from("PATH"),
            OsString::from("/usr/local/bin:/opt/homebrew/bin"),
        ),
        (OsString::from("X0X_HARNESS_WAKE"), OsString::from("1")),
    ];
    #[cfg(unix)]
    {
        expected_env.push((OsString::from("HOME"), OsString::from("/tmp/fake-home")));
        expected_env.push((OsString::from("USER"), OsString::from("alice")));
        expected_env.push((
            OsString::from("XDG_CONFIG_HOME"),
            OsString::from("/tmp/fake-xdg"),
        ));
    }
    expected_env.push((
        OsString::from("ANTHROPIC_API_KEY"),
        OsString::from("test-anthropic-val"),
    ));
    expected_env.push((
        OsString::from("CLAUDE_CODE_OAUTH_TOKEN"),
        OsString::from("test-oauth-val"),
    ));
    assert_eq!(set, expected_env);
}

#[test]
fn codex_plan_is_exec_stdin_dash_with_output_last_message_never_dash_p() {
    let resolved = resolve_profile(
        &entry("codex", "codex", None, false, ForeignWakeProfile::Off),
        None,
    )
    .unwrap();
    let scratch = Path::new("/tmp/scratch-codex");
    let cwd = Path::new("/tmp/cwd-codex");
    let plan = plan_launch(
        &resolved,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/codex"),
            prompt: "You are codex.",
            child_path: None,
            isolation: WakeIsolation::SameOwner { cwd },
            scratch_dir: Some(scratch),
        },
        &no_env,
    )
    .unwrap();

    let args = args_as_strings(&plan.args);
    assert_eq!(
        args,
        [
            "exec",
            "--sandbox",
            "read-only",
            "--skip-git-repo-check",
            "--ephemeral",
            "--color",
            "never",
            "--output-last-message",
            &scratch.join("reply.txt").display().to_string(),
            "-",
        ]
    );
    assert!(!args.iter().any(|a| a == "-p" || a == "--profile"));
    assert_eq!(plan.stdin_bytes(), Some(b"You are codex.".as_slice()));
    assert_eq!(
        plan.reply_file.as_deref(),
        Some(scratch.join("reply.txt").as_path())
    );
    assert!(plan.needs_scratch());
}

#[test]
fn droid_plan_puts_prompt_file_in_scratch_not_cwd() {
    let resolved = resolve_profile(
        &entry("droid", "droid", None, false, ForeignWakeProfile::Off),
        None,
    )
    .unwrap();
    let scratch_dir = tempfile::tempdir().unwrap();
    let cwd_dir = tempfile::tempdir().unwrap();

    let err = plan_launch(
        &resolved,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/droid"),
            prompt: "You are droid.",
            child_path: None,
            isolation: WakeIsolation::SameOwner {
                cwd: cwd_dir.path(),
            },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap_err();
    assert_eq!(err, PlanError::MissingScratchDir);

    let overlap = plan_launch(
        &resolved,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/droid"),
            prompt: "You are droid.",
            child_path: None,
            isolation: WakeIsolation::SameOwner {
                cwd: cwd_dir.path(),
            },
            scratch_dir: Some(cwd_dir.path()),
        },
        &no_env,
    )
    .unwrap_err();
    assert!(matches!(overlap, PlanError::InvalidScratchDir(_)));

    // Scratch nested inside cwd must be refused.
    let nested_scratch = cwd_dir.path().join("nested-scratch");
    let scratch_in_cwd = plan_launch(
        &resolved,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/droid"),
            prompt: "You are droid.",
            child_path: None,
            isolation: WakeIsolation::SameOwner {
                cwd: cwd_dir.path(),
            },
            scratch_dir: Some(&nested_scratch),
        },
        &no_env,
    )
    .unwrap_err();
    assert!(matches!(scratch_in_cwd, PlanError::InvalidScratchDir(_)));

    // Cwd nested inside scratch must also be refused.
    let nested_cwd = scratch_dir.path().join("nested-cwd");
    let cwd_in_scratch = plan_launch(
        &resolved,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/droid"),
            prompt: "You are droid.",
            child_path: None,
            isolation: WakeIsolation::SameOwner { cwd: &nested_cwd },
            scratch_dir: Some(scratch_dir.path()),
        },
        &no_env,
    )
    .unwrap_err();
    assert!(matches!(cwd_in_scratch, PlanError::InvalidScratchDir(_)));

    // Cross-owner nesting (scratch inside temp_cwd and temp_cwd inside scratch) must also be refused.
    let synth_spec = ForeignTextOnlySpec {
        tools_off_flags: &["--no-tools"],
        auth_env_vars: &[],
        config_dir_env: None,
        isolate_home: false,
        config_files: &[],
        config_path_flags: &[],
        config_file_env: &[],
        version_pin: None,
    };
    let mut synth_droid = resolved.clone();
    synth_droid.foreign_text_only = Some(synth_spec);
    let temp_cwd_dir = tempfile::tempdir().unwrap();
    let scratch_in_temp_cwd = temp_cwd_dir.path().join("nested-scratch");
    let err_co_1 = plan_launch(
        &synth_droid,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/droid"),
            prompt: "You are droid.",
            child_path: None,
            isolation: WakeIsolation::CrossOwnerTextOnly {
                spec: synth_spec,
                temp_cwd: temp_cwd_dir.path(),
            },
            scratch_dir: Some(&scratch_in_temp_cwd),
        },
        &no_env,
    )
    .unwrap_err();
    assert!(matches!(err_co_1, PlanError::InvalidScratchDir(_)));

    let nested_temp_cwd = scratch_dir.path().join("nested-temp-cwd");
    let err_co_2 = plan_launch(
        &synth_droid,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/droid"),
            prompt: "You are droid.",
            child_path: None,
            isolation: WakeIsolation::CrossOwnerTextOnly {
                spec: synth_spec,
                temp_cwd: &nested_temp_cwd,
            },
            scratch_dir: Some(scratch_dir.path()),
        },
        &no_env,
    )
    .unwrap_err();
    assert!(matches!(err_co_2, PlanError::InvalidScratchDir(_)));

    let plan = plan_launch(
        &resolved,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/droid"),
            prompt: "You are droid.",
            child_path: None,
            isolation: WakeIsolation::SameOwner {
                cwd: cwd_dir.path(),
            },
            scratch_dir: Some(scratch_dir.path()),
        },
        &no_env,
    )
    .unwrap();

    let expected_prompt_path = scratch_dir.path().join("prompt.txt");
    assert_eq!(
        args_as_strings(&plan.args),
        [
            "exec",
            "--output-format",
            "text",
            "--disabled-tools",
            "execute-cli",
            "-f",
            &expected_prompt_path.display().to_string(),
        ]
    );
    assert_eq!(
        plan.prompt_file,
        Some((expected_prompt_path.clone(), b"You are droid.".to_vec()))
    );
    assert!(plan.stdin.is_none());
    assert!(plan.needs_scratch());

    let written = plan.write_prompt_file().unwrap().unwrap();
    assert_eq!(written, expected_prompt_path.as_path());
    assert_eq!(
        std::fs::read(&expected_prompt_path).unwrap(),
        b"You are droid."
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&expected_prompt_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert!(std::fs::read_dir(cwd_dir.path()).unwrap().next().is_none());
}

#[test]
fn pi_omp_same_owner_tools_are_read_only_allowlists() {
    let pi = resolve_profile(
        &entry("pi", "pi", None, false, ForeignWakeProfile::Off),
        None,
    )
    .unwrap();
    let pi_plan = plan_launch(
        &pi,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/pi"),
            prompt: "You are pi.",
            child_path: None,
            isolation: WakeIsolation::SameOwner {
                cwd: Path::new("/tmp/pi"),
            },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap();
    assert_eq!(
        args_as_strings(&pi_plan.args),
        [
            "--mode",
            "text",
            "--no-session",
            "--no-approve",
            "--offline",
            "--tools",
            "read,grep,find,ls",
            "-p",
            "You are pi.",
        ]
    );

    let omp = resolve_profile(
        &entry("omp", "omp", None, false, ForeignWakeProfile::Off),
        None,
    )
    .unwrap();
    let omp_plan = plan_launch(
        &omp,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/omp"),
            prompt: "You are omp.",
            child_path: None,
            isolation: WakeIsolation::SameOwner {
                cwd: Path::new("/tmp/omp"),
            },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap();
    assert_eq!(
        args_as_strings(&omp_plan.args),
        [
            "--mode=text",
            "--no-session",
            "--no-title",
            "--no-lsp",
            "--no-tools",
            "--tools=read,grep,glob",
            "-p",
            "You are omp.",
        ]
    );
}

#[test]
fn prompt_is_single_final_argv_element() {
    let prompt = "You are claude.\nLine two with spaces and --flags inside.";
    for bin in ["claude", "gemini", "grok", "agy", "pi", "omp", "cursor"] {
        let resolved =
            resolve_profile(&entry(bin, bin, None, false, ForeignWakeProfile::Off), None).unwrap();
        let plan = plan_launch(
            &resolved,
            &WakeInputs {
                resolved_bin: Path::new("/usr/local/bin").join(bin).as_path(),
                prompt,
                child_path: None,
                isolation: WakeIsolation::SameOwner {
                    cwd: Path::new("/tmp/w"),
                },
                scratch_dir: None,
            },
            &no_env,
        )
        .unwrap();
        let len = plan.args.len();
        assert!(len >= 2);
        assert_eq!(plan.args[len - 2], OsStr::new("-p"));
        assert_eq!(plan.args[len - 1], OsStr::new(prompt));
    }
}

#[test]
fn argv_prompt_starting_with_dash_or_at_is_refused() {
    for bin in ["claude", "pi", "omp"] {
        let resolved =
            resolve_profile(&entry(bin, bin, None, false, ForeignWakeProfile::Off), None).unwrap();
        for bad in ["-evil", "--dangerously-skip-permissions", "@secret.txt"] {
            let err = plan_launch(
                &resolved,
                &WakeInputs {
                    resolved_bin: Path::new("/usr/local/bin").join(bin).as_path(),
                    prompt: bad,
                    child_path: None,
                    isolation: WakeIsolation::SameOwner {
                        cwd: Path::new("/tmp/w"),
                    },
                    scratch_dir: None,
                },
                &no_env,
            )
            .unwrap_err();
            assert!(
                matches!(err, PlanError::InvalidPrompt(_)),
                "bin={bin} bad={bad}"
            );
            assert_eq!(err.audit_outcome(), "refused_invalid_prompt");
        }
    }

    // Stdin and File transports allow leading '-' or '@' safely because they never hit argv.
    let codex = resolve_profile(
        &entry("codex", "codex", None, false, ForeignWakeProfile::Off),
        None,
    )
    .unwrap();
    let codex_plan = plan_launch(
        &codex,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/codex"),
            prompt: "@leading-at-is-safe-on-stdin",
            child_path: None,
            isolation: WakeIsolation::SameOwner {
                cwd: Path::new("/tmp/w"),
            },
            scratch_dir: Some(Path::new("/tmp/s")),
        },
        &no_env,
    )
    .unwrap();
    assert_eq!(
        codex_plan.stdin_bytes(),
        Some(b"@leading-at-is-safe-on-stdin".as_slice())
    );
}

#[test]
fn prompt_with_nul_is_refused() {
    for bin in ["claude", "codex", "droid"] {
        let resolved =
            resolve_profile(&entry(bin, bin, None, false, ForeignWakeProfile::Off), None).unwrap();
        let err = plan_launch(
            &resolved,
            &WakeInputs {
                resolved_bin: Path::new("/usr/local/bin").join(bin).as_path(),
                prompt: "hello\0world",
                child_path: None,
                isolation: WakeIsolation::SameOwner {
                    cwd: Path::new("/tmp/w"),
                },
                scratch_dir: Some(Path::new("/tmp/s")),
            },
            &no_env,
        )
        .unwrap_err();
        assert!(matches!(err, PlanError::InvalidPrompt(_)));
        assert_eq!(err.audit_outcome(), "refused_invalid_prompt");
    }
}

#[test]
fn prompt_over_caps_is_refused_with_prompt_too_large() {
    let claude = resolve_profile(
        &entry("claude", "claude", None, false, ForeignWakeProfile::Off),
        None,
    )
    .unwrap();
    let at_argv_cap = "a".repeat(MAX_PROMPT_BYTES_ARGV);
    assert!(plan_launch(
        &claude,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/claude"),
            prompt: &at_argv_cap,
            child_path: None,
            isolation: WakeIsolation::SameOwner {
                cwd: Path::new("/tmp/w"),
            },
            scratch_dir: None,
        },
        &no_env,
    )
    .is_ok());

    let over_argv_cap = "a".repeat(MAX_PROMPT_BYTES_ARGV + 1);
    let err = plan_launch(
        &claude,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/claude"),
            prompt: &over_argv_cap,
            child_path: None,
            isolation: WakeIsolation::SameOwner {
                cwd: Path::new("/tmp/w"),
            },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap_err();
    assert_eq!(
        err,
        PlanError::PromptTooLarge {
            actual: MAX_PROMPT_BYTES_ARGV + 1,
            limit: MAX_PROMPT_BYTES_ARGV,
        }
    );
    assert_eq!(err.audit_outcome(), "refused_invalid_prompt");

    let codex = resolve_profile(
        &entry("codex", "codex", None, false, ForeignWakeProfile::Off),
        None,
    )
    .unwrap();
    let between_caps = "a".repeat(MAX_PROMPT_BYTES_ARGV + 1024);
    assert!(plan_launch(
        &codex,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/codex"),
            prompt: &between_caps,
            child_path: None,
            isolation: WakeIsolation::SameOwner {
                cwd: Path::new("/tmp/w"),
            },
            scratch_dir: Some(Path::new("/tmp/s")),
        },
        &no_env,
    )
    .is_ok());

    let over_total_cap = "a".repeat(MAX_PROMPT_BYTES_TOTAL + 1);
    let err = plan_launch(
        &codex,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/codex"),
            prompt: &over_total_cap,
            child_path: None,
            isolation: WakeIsolation::SameOwner {
                cwd: Path::new("/tmp/w"),
            },
            scratch_dir: Some(Path::new("/tmp/s")),
        },
        &no_env,
    )
    .unwrap_err();
    assert_eq!(
        err,
        PlanError::PromptTooLarge {
            actual: MAX_PROMPT_BYTES_TOTAL + 1,
            limit: MAX_PROMPT_BYTES_TOTAL,
        }
    );
}

#[test]
fn same_owner_env_removes_all_verified_markers_and_sets_wake_flag() {
    let plan = same_owner_env(
        Some(OsStr::new("/usr/local/bin")),
        &["MYCLI_SESSION".to_string(), "CLAUDECODE".to_string()],
    );
    let EnvPlan::Inherit { set, remove } = plan else {
        panic!("expected Inherit env plan");
    };
    assert_eq!(
        set,
        vec![
            (OsString::from("X0X_HARNESS_WAKE"), OsString::from("1")),
            (OsString::from("PATH"), OsString::from("/usr/local/bin")),
        ]
    );
    for expected in [
        "CLAUDECODE",
        "CLAUDE_CODE_ENTRYPOINT",
        "CLAUDE_CODE_SAFE_MODE",
        "CLAUDE_CODE_SIMPLE",
        "GROK_HOOK_EVENT",
        "MYCLI_SESSION",
    ] {
        assert!(
            remove.iter().any(|k| k == expected),
            "missing session marker {expected}"
        );
    }
    assert_eq!(
        remove.iter().filter(|k| k.as_str() == "CLAUDECODE").count(),
        1
    );
}

#[test]
fn cross_owner_env_is_exactly_base_allowlist_plus_spec_auth_vars() {
    let spec = find_builtin("claude").unwrap().foreign_text_only.unwrap();
    let fake_env: HashMap<&str, &str> = HashMap::from([
        ("HOME", "/home/alice"),
        ("USER", "alice"),
        ("XDG_CONFIG_HOME", "/home/alice/.config"),
        ("ANTHROPIC_API_KEY", "sk-ant-1"),
        ("ANTHROPIC_AUTH_TOKEN", "tok-2"),
        ("CLAUDE_CONFIG_DIR", "/home/alice/.claude"),
        ("X0X_API_TOKEN", "secret"),
        ("GITHUB_TOKEN", "ghp_secret"),
        ("GIT_ASKPASS", "/bin/true"),
        ("BUNDLE_GEMFILE", "/tmp/Gemfile"),
        ("TF_VAR_token", "secret"),
    ]);
    let EnvPlan::Cleared { set } = cross_owner_env(
        spec,
        Some(OsStr::new("/usr/bin")),
        Path::new("/tmp/foreign"),
        &|k| fake_env.get(k).map(OsString::from),
    )
    .unwrap() else {
        panic!("expected Cleared env plan");
    };

    let keys: Vec<String> = set
        .iter()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    #[cfg(unix)]
    assert_eq!(
        keys,
        [
            "PATH",
            "X0X_HARNESS_WAKE",
            "HOME",
            "USER",
            "XDG_CONFIG_HOME",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CLAUDE_CONFIG_DIR",
        ]
    );
}

#[test]
fn never_pass_list_rejects_every_builtin_spec_and_base_var_collision() {
    for var in UNIX_BASE_ENV_VARS
        .iter()
        .chain(WINDOWS_BASE_ENV_VARS.iter())
    {
        assert!(
            !is_never_pass_env(var),
            "base var {var} collided with never-pass list"
        );
    }
    for profile in BUILTIN_PROFILES {
        if let Some(spec) = profile.foreign_text_only {
            for var in spec.auth_env_vars {
                assert!(
                    !is_never_pass_env(var),
                    "builtin {} auth var {var} collided with never-pass list",
                    profile.name
                );
            }
            if let Some(cfg) = spec.config_dir_env {
                assert!(
                    !is_never_pass_env(cfg),
                    "builtin {} config_dir_env {cfg} collided with never-pass list",
                    profile.name
                );
            }
            for entry in spec.config_file_env {
                assert!(
                    !is_never_pass_env(entry.env_var),
                    "builtin {} config_file_env {} collided with never-pass list",
                    profile.name,
                    entry.env_var
                );
            }
        }
    }

    // Rider-token and daemon env vars fall under X0X_ (plus explicit RIDER_TOKEN),
    // while X0X_HARNESS_WAKE itself is exempt.
    assert!(!is_never_pass_env("X0X_HARNESS_WAKE"));
    for forbidden in [
        "X0X_API_TOKEN",
        "X0X_HOME",
        "X0X_RIDER_TOKEN",
        "RIDER_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "GIT_ASKPASS",
        "SUDO_ASKPASS",
        "BW_SESSION",
        "PYTHONHOME",
        "PERL5LIB",
        "GEM_HOME",
        "GEM_PATH",
        "BUNDLE_PATH",
        "HOMEBREW_GITHUB_API_TOKEN",
        "CURL_CA_BUNDLE",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "TF_VAR_secret",
        "ANSIBLE_VAULT_PASSWORD_FILE",
        "DENO_AUTH_TOKENS",
        "NUGET_API_KEY",
        "COMPOSER_AUTH",
        "FACTORY_API_KEY",
    ] {
        assert!(is_never_pass_env(forbidden), "{forbidden} must be denied");
    }

    // Plan-time hard fail if a synthetic spec ever references a denied env var.
    let bad_spec = ForeignTextOnlySpec {
        tools_off_flags: &["--safe-mode"],
        auth_env_vars: &["X0X_API_TOKEN"],
        config_dir_env: None,
        isolate_home: false,
        config_files: &[],
        config_path_flags: &[],
        config_file_env: &[],
        version_pin: None,
    };
    let err = cross_owner_env(bad_spec, None, Path::new("/tmp/t"), &no_env).unwrap_err();
    assert_eq!(err, PlanError::DeniedEnv("X0X_API_TOKEN".to_string()));
    assert_eq!(err.audit_outcome(), "refused_denied_env");

    let bad_cfg_spec = ForeignTextOnlySpec {
        tools_off_flags: &["--safe-mode"],
        auth_env_vars: &[],
        config_dir_env: Some("GIT_ASKPASS"),
        isolate_home: false,
        config_files: &[],
        config_path_flags: &[],
        config_file_env: &[],
        version_pin: None,
    };
    let err = cross_owner_env(bad_cfg_spec, None, Path::new("/tmp/t"), &no_env).unwrap_err();
    assert_eq!(err, PlanError::DeniedEnv("GIT_ASKPASS".to_string()));

    let bad_cfg_file_env_spec = ForeignTextOnlySpec {
        tools_off_flags: &["--safe-mode"],
        auth_env_vars: &[],
        config_dir_env: None,
        isolate_home: false,
        config_files: &[],
        config_path_flags: &[],
        config_file_env: &[super::builtin::StaticConfigFileEnv {
            env_var: "X0X_API_TOKEN",
            rel_path: "settings.json",
        }],
        version_pin: None,
    };
    let err =
        cross_owner_env(bad_cfg_file_env_spec, None, Path::new("/tmp/t"), &no_env).unwrap_err();
    assert_eq!(err, PlanError::DeniedEnv("X0X_API_TOKEN".to_string()));
}

#[test]
fn plan_launch_refuses_cross_owner_spec_mismatch() {
    let claude_spec = find_builtin("claude").unwrap().foreign_text_only.unwrap();
    let codex = resolve_profile(
        &entry("codex", "codex", None, false, ForeignWakeProfile::Off),
        None,
    )
    .unwrap();

    let err = plan_launch(
        &codex,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/codex"),
            prompt: "You are codex.",
            child_path: None,
            isolation: WakeIsolation::CrossOwnerTextOnly {
                spec: claude_spec,
                temp_cwd: Path::new("/tmp/x0x-foreign-codex"),
            },
            scratch_dir: Some(Path::new("/tmp/x0x-scratch-codex")),
        },
        &no_env,
    )
    .unwrap_err();
    assert_eq!(err, PlanError::UnsupportedCrossOwner);
    assert_eq!(err.audit_outcome(), "refused_unsupported_cli");

    let claude = resolve_profile(
        &entry("claude", "claude", None, true, ForeignWakeProfile::TextOnly),
        None,
    )
    .unwrap();
    let mismatched_spec = ForeignTextOnlySpec {
        tools_off_flags: &["--safe-mode"],
        auth_env_vars: &[],
        config_dir_env: None,
        isolate_home: false,
        config_files: &[],
        config_path_flags: &[],
        config_file_env: &[],
        version_pin: None,
    };
    let err2 = plan_launch(
        &claude,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/claude"),
            prompt: "You are claude.",
            child_path: None,
            isolation: WakeIsolation::CrossOwnerTextOnly {
                spec: mismatched_spec,
                temp_cwd: Path::new("/tmp/x0x-foreign-claude"),
            },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap_err();
    assert_eq!(err2, PlanError::UnsupportedCrossOwner);
}

#[test]
fn config_dir_env_points_into_temp_cwd_0700() {
    let temp_cwd_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp_cwd_dir.path(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }

    let synthetic_spec = ForeignTextOnlySpec {
        tools_off_flags: &["--no-tools"],
        auth_env_vars: &[],
        config_dir_env: Some("PI_CODING_AGENT_DIR"),
        isolate_home: false,
        config_files: &[],
        config_path_flags: &[],
        config_file_env: &[],
        version_pin: None,
    };
    let mut synthetic_profile = ResolvedProfile::from_builtin(find_builtin("pi").unwrap());
    synthetic_profile.foreign_text_only = Some(synthetic_spec);

    let plan = plan_launch(
        &synthetic_profile,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/pi"),
            prompt: "You are pi.",
            child_path: None,
            isolation: WakeIsolation::CrossOwnerTextOnly {
                spec: synthetic_spec,
                temp_cwd: temp_cwd_dir.path(),
            },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap();

    let expected_cfg = temp_cwd_dir.path().join(".cfg");
    assert_eq!(plan.config_dir.as_deref(), Some(expected_cfg.as_path()));
    let EnvPlan::Cleared { set } = &plan.env else {
        panic!("expected Cleared env");
    };
    assert!(set.contains(&(
        OsString::from("PI_CODING_AGENT_DIR"),
        expected_cfg.as_os_str().to_os_string()
    )));

    let created = plan.prepare_config_dir().unwrap().unwrap();
    assert_eq!(created, expected_cfg.as_path());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(created).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    // F8: .cfg is the ONLY entry inside temp_cwd.
    let entries: Vec<String> = std::fs::read_dir(temp_cwd_dir.path())
        .unwrap()
        .map(|res| res.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec![".cfg"]);
}

#[test]
fn gate_refuses_profile_off_before_spec_lookup() {
    let auth = AuthorizedForeignSender::new_unchecked_for_supervisor();

    let err1 = cross_owner_gate(
        &entry(
            "claude",
            "claude",
            None,
            false,
            ForeignWakeProfile::TextOnly,
        ),
        &auth,
    )
    .unwrap_err();
    assert_eq!(err1, CrossOwnerRefusal::ProfileOff);
    assert_eq!(err1.audit_outcome(), "refused_profile_off");

    let err2 = cross_owner_gate(
        &entry("claude", "claude", None, true, ForeignWakeProfile::Off),
        &auth,
    )
    .unwrap_err();
    assert_eq!(err2, CrossOwnerRefusal::ProfileOff);

    // Even an unsupported CLI fails with ProfileOff first if foreign wake is disabled.
    let err3 = cross_owner_gate(
        &entry("gemini", "gemini", None, false, ForeignWakeProfile::Off),
        &auth,
    )
    .unwrap_err();
    assert_eq!(err3, CrossOwnerRefusal::ProfileOff);
}

#[test]
fn gate_refuses_every_profile_without_spec() {
    let auth = AuthorizedForeignSender::new_unchecked_for_supervisor();
    let cases = [
        ("gemini", "gemini", None),
        ("agy", "agy", None),
        ("codex", "codex", None),
        ("droid", "droid", None),
        ("amp", "amp", Some("amp")),
        ("amp-inferred", "amp", None),
        ("cursor", "cursor", None),
        ("cursor-explicit", "cursor", Some("legacy")),
        ("custom", "mycli", Some("mycli")),
        ("unknown", "not-a-cli", None),
    ];
    for (label, bin, adapter) in cases {
        let err = cross_owner_gate(
            &entry(label, bin, adapter, true, ForeignWakeProfile::TextOnly),
            &auth,
        )
        .unwrap_err();
        assert_eq!(
            err,
            CrossOwnerRefusal::UnsupportedCli,
            "expected UnsupportedCli for {label}"
        );
        assert_eq!(err.audit_outcome(), "refused_unsupported_cli");
    }
}

#[test]
fn gate_refuses_adapter_bin_mismatch() {
    let auth = AuthorizedForeignSender::new_unchecked_for_supervisor();
    let err = cross_owner_gate(
        &entry(
            "claude",
            "gemini",
            Some("claude"),
            true,
            ForeignWakeProfile::TextOnly,
        ),
        &auth,
    )
    .unwrap_err();
    assert_eq!(err, CrossOwnerRefusal::UnsupportedCli);
    assert_eq!(err.audit_outcome(), "refused_unsupported_cli");
}

#[test]
fn gate_returns_claude_spec_for_dm_and_group_alike() {
    let auth = AuthorizedForeignSender::new_unchecked_for_supervisor();
    let expected = find_builtin("claude").unwrap().foreign_text_only.unwrap();

    let inferred = cross_owner_gate(
        &entry("claude", "claude", None, true, ForeignWakeProfile::TextOnly),
        &auth,
    )
    .unwrap();
    let explicit = cross_owner_gate(
        &entry(
            "claude-2",
            "claude",
            Some("claude"),
            true,
            ForeignWakeProfile::TextOnly,
        ),
        &auth,
    )
    .unwrap();
    assert_eq!(inferred, expected);
    assert_eq!(explicit, expected);
}

#[test]
fn default_cross_owner_follows_enrol_default_constant() {
    assert_eq!(CROSS_OWNER_ENROL_DEFAULT, EnrolDefault::OnWhenSpecPresent);
    for with_spec in ["claude", "grok", "pi", "omp"] {
        assert_eq!(
            default_cross_owner(with_spec),
            (true, ForeignWakeProfile::TextOnly),
            "adapter={with_spec}"
        );
    }
    for no_spec in ["gemini", "agy", "codex", "droid", "amp", "legacy", "mycli"] {
        assert_eq!(
            default_cross_owner(no_spec),
            (false, ForeignWakeProfile::Off),
            "adapter={no_spec}"
        );
    }

    assert_eq!(
        default_cross_owner_with("claude", EnrolDefault::OnlyClaude),
        (true, ForeignWakeProfile::TextOnly)
    );
    assert_eq!(
        default_cross_owner_with("pi", EnrolDefault::OnlyClaude),
        (false, ForeignWakeProfile::Off)
    );
}

#[test]
fn amp_is_never_inferred_from_bin() {
    assert!(infer_builtin_for_bin("amp").is_none());
    let inferred = entry("amp", "amp", None, false, ForeignWakeProfile::Off);
    assert_eq!(adapter_name(&inferred), "unknown");
    let err = resolve_profile(&inferred, None).unwrap_err();
    assert_eq!(
        err,
        AdapterError::UnverifiedRequiresExplicitAdapter {
            bin: "amp".to_string()
        }
    );

    let explicit = entry("amp", "amp", Some("amp"), false, ForeignWakeProfile::Off);
    assert_eq!(adapter_name(&explicit), "amp");
    let resolved = resolve_profile(&explicit, None).unwrap();
    assert_eq!(resolved.name, "amp");
    assert!(!resolved.is_verified());

    let plan = plan_launch(
        &resolved,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/amp"),
            prompt: "You are amp.",
            child_path: None,
            isolation: WakeIsolation::SameOwner {
                cwd: Path::new("/tmp/amp"),
            },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap();
    assert_eq!(args_as_strings(&plan.args), ["-x"]);
    assert_eq!(plan.stdin_bytes(), Some(b"You are amp.".as_slice()));
}

#[test]
fn resolve_profile_wrong_case_builtin_bin_returns_unsupported_bin() {
    for wrong_case in ["CLAUDE", "AMP"] {
        let err = resolve_profile(
            &entry("wrong", wrong_case, None, false, ForeignWakeProfile::Off),
            None,
        )
        .unwrap_err();
        assert_eq!(err, AdapterError::UnsupportedBin(wrong_case.to_string()));
    }

    let amp_err = resolve_profile(
        &entry("amp", "amp", None, false, ForeignWakeProfile::Off),
        None,
    )
    .unwrap_err();
    assert_eq!(
        amp_err,
        AdapterError::UnverifiedRequiresExplicitAdapter {
            bin: "amp".to_string()
        }
    );
}

#[test]
fn extract_reply_stdout_trims_and_empty_is_empty_output() {
    assert_eq!(
        extract_reply(&ReplySource::Stdout, b"  hello world \n\t ", None).unwrap(),
        "hello world"
    );
    assert_eq!(
        extract_reply(&ReplySource::Stdout, b"   \n\t ", None).unwrap_err(),
        ReplyError::EmptyOutput
    );
}

#[test]
fn extract_reply_file_is_capped_and_nofollow() {
    let dir = tempfile::tempdir().unwrap();
    let regular = dir.path().join("reply.txt");
    std::fs::write(&regular, b"  final answer  \n").unwrap();

    let raw = read_reply_file(&regular).unwrap();
    assert_eq!(
        extract_reply(
            &ReplySource::File {
                flag: "--output-last-message".to_string()
            },
            b"",
            Some(&raw)
        )
        .unwrap(),
        "final answer"
    );

    // Byte cap enforcement.
    let big = dir.path().join("big.txt");
    std::fs::write(&big, vec![b'x'; 200]).unwrap();
    let capped = read_reply_file_with_limit(&big, 64).unwrap();
    assert_eq!(capped.len(), 64);

    // Missing file bytes fails cleanly.
    assert!(matches!(
        extract_reply(
            &ReplySource::File {
                flag: "--output-last-message".to_string()
            },
            b"",
            None
        )
        .unwrap_err(),
        ReplyError::FileError(_)
    ));

    #[cfg(unix)]
    {
        // Symlink rejected (O_NOFOLLOW).
        let link = dir.path().join("reply-link.txt");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert!(matches!(
            read_reply_file(&link).unwrap_err(),
            ReplyError::FileError(_)
        ));

        // Hard link (nlink == 2) rejected (F5).
        let hard = dir.path().join("reply-hard.txt");
        std::fs::hard_link(&regular, &hard).unwrap();
        assert!(matches!(
            read_reply_file(&regular).unwrap_err(),
            ReplyError::FileError(_)
        ));
        assert!(matches!(
            read_reply_file(&hard).unwrap_err(),
            ReplyError::FileError(_)
        ));
        std::fs::remove_file(&hard).unwrap();

        // FIFO rejected without hanging (O_NONBLOCK + !is_file()).
        let fifo = dir.path().join("reply.fifo");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");
        assert!(matches!(
            read_reply_file(&fifo).unwrap_err(),
            ReplyError::FileError(_)
        ));

        // Wrong owner UID rejected (F5).
        // SAFETY: geteuid has no preconditions and cannot fail.
        let my_uid = unsafe { libc::geteuid() };
        if my_uid == 0 {
            return;
        }
        let other_uid = my_uid.wrapping_add(1);
        assert!(matches!(
            super::reply::read_reply_file_unix(&regular, 1024, other_uid).unwrap_err(),
            ReplyError::FileError(_)
        ));
    }
}

#[test]
fn extract_reply_json_pointer_requires_string() {
    let src = ReplySource::StdoutJson {
        pointer: "/result/text".to_string(),
    };
    let ok_json = br#"{"result":{"text":"  ok reply  "}}"#;
    assert_eq!(extract_reply(&src, ok_json, None).unwrap(), "ok reply");

    let num_json = br#"{"result":{"text":42}}"#;
    assert_eq!(
        extract_reply(&src, num_json, None).unwrap_err(),
        ReplyError::InvalidJsonPointerTarget {
            pointer: "/result/text".to_string()
        }
    );

    let missing_json = br#"{"result":{}}"#;
    assert_eq!(
        extract_reply(&src, missing_json, None).unwrap_err(),
        ReplyError::InvalidJsonPointerTarget {
            pointer: "/result/text".to_string()
        }
    );

    let empty_str_json = br#"{"result":{"text":"   "}}"#;
    assert_eq!(
        extract_reply(&src, empty_str_json, None).unwrap_err(),
        ReplyError::EmptyOutput
    );

    assert!(matches!(
        extract_reply(&src, b"not json", None).unwrap_err(),
        ReplyError::InvalidJson(_)
    ));
}

#[test]
fn custom_profile_dir_or_file_group_writable_or_symlink_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let base_toml = r#"
schema_version = 1
name = "mycli"
bin = "mycli"
bin_path = "{BIN_PATH}"
same_owner_args = ["--read-only"]

[prompt]
kind = "argv"
flag = "--prompt"

[reply]
kind = "stdout"
"#;
    write_custom_env(dir.path(), "mycli", "mycli", base_toml);

    // Valid 0700 dir + 0600 file loads.
    assert!(load_custom_profile(dir.path(), "mycli").is_ok());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let profiles_dir = dir.path().join(CUSTOM_PROFILES_DIR);
        let file_path = profiles_dir.join("mycli.toml");

        // 0644 file in 0700 dir is allowed (mode & 0o022 == 0).
        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_custom_profile(dir.path(), "mycli").is_ok());

        // Group-writable or world-writable file (0660, 0664, 0602) rejected.
        for bad_mode in [0o660, 0o664, 0o602] {
            std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(bad_mode))
                .unwrap();
            assert!(
                matches!(
                    load_custom_profile(dir.path(), "mycli").unwrap_err(),
                    CustomProfileError::UnsafePermissions { .. }
                ),
                "expected UnsafePermissions for file mode {:04o}",
                bad_mode
            );
        }
        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Group-readable/writable directory (0750, 0755) rejected.
        for bad_dir_mode in [0o750, 0o755] {
            std::fs::set_permissions(&profiles_dir, std::fs::Permissions::from_mode(bad_dir_mode))
                .unwrap();
            assert!(
                matches!(
                    load_custom_profile(dir.path(), "mycli").unwrap_err(),
                    CustomProfileError::UnsafePermissions { .. }
                ),
                "expected UnsafePermissions for dir mode {:04o}",
                bad_dir_mode
            );
        }
        std::fs::set_permissions(&profiles_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Oversized (> 16 KiB) file rejected.
        let big_path = profiles_dir.join("bigcli.toml");
        let mut big_content = base_toml.replace("mycli", "bigcli");
        big_content.push_str(&format!(
            "\n# {}\n",
            "x".repeat((MAX_CUSTOM_PROFILE_BYTES as usize) + 64)
        ));
        std::fs::write(&big_path, big_content).unwrap();
        std::fs::set_permissions(&big_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            load_custom_profile(dir.path(), "bigcli").unwrap_err(),
            CustomProfileError::TooLarge { .. }
        ));

        // Symlinked profile file rejected (O_NOFOLLOW).
        let sym_path = profiles_dir.join("symcli.toml");
        std::os::unix::fs::symlink(&file_path, &sym_path).unwrap();
        assert!(matches!(
            load_custom_profile(dir.path(), "symcli").unwrap_err(),
            CustomProfileError::UnsafePermissions { .. }
        ));

        // FIFO profile file rejected without hanging (O_NONBLOCK).
        let fifo_path = profiles_dir.join("fifocli.toml");
        let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(matches!(
            load_custom_profile(dir.path(), "fifocli").unwrap_err(),
            CustomProfileError::UnsafePermissions { .. }
        ));

        // Symlinked harness-profiles directory rejected (O_DIRECTORY | O_NOFOLLOW).
        let sym_root = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(&profiles_dir, sym_root.path().join(CUSTOM_PROFILES_DIR))
            .unwrap();
        assert!(matches!(
            load_custom_profile(sym_root.path(), "mycli").unwrap_err(),
            CustomProfileError::UnsafePermissions { .. }
        ));
    }
}

#[test]
fn custom_profile_wrong_owner_is_rejected() {
    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().unwrap();
        let toml_body = r#"
schema_version = 1
name = "ownercli"
bin = "ownercli"
bin_path = "{BIN_PATH}"

[prompt]
kind = "stdin"

[reply]
kind = "stdout"
"#;
        write_custom_env(dir.path(), "ownercli", "ownercli", toml_body);

        // SAFETY: geteuid has no preconditions and cannot fail.
        let my_uid = unsafe { libc::geteuid() };
        if my_uid == 0 {
            return;
        }
        let other_uid = my_uid.wrapping_add(1).max(1);
        let err = super::custom::load_custom_profile_with_uid(dir.path(), "ownercli", other_uid)
            .unwrap_err();
        assert!(matches!(err, CustomProfileError::UnsafePermissions { .. }));

        // Daemon UID matches -> succeeds.
        assert!(
            super::custom::load_custom_profile_with_uid(dir.path(), "ownercli", my_uid).is_ok()
        );
    }
}

#[test]
fn custom_profile_unknown_or_cross_owner_key_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let bad_keys = [
        "unknown_top_key = 1\n",
        "[foreign]\ntools_off_flags = []\n",
        "[cross_owner]\ndefault = \"off\"\n",
        "auth_env_vars = [\"MY_KEY\"]\n",
        "[env]\nFOO = \"bar\"\n",
        "[lockdown]\nfile = \"x\"\n",
    ];
    for (idx, extra) in bad_keys.iter().enumerate() {
        let name = format!("badkey{idx}");
        let body = format!(
            r#"
schema_version = 1
name = "{name}"
bin = "{name}"
bin_path = "{{BIN_PATH}}"
{extra}
[prompt]
kind = "argv"
flag = "-p"

[reply]
kind = "stdout"
"#
        );
        write_custom_env(dir.path(), &name, &name, &body);
        assert!(
            matches!(
                load_custom_profile(dir.path(), &name).unwrap_err(),
                CustomProfileError::ParseError { .. }
            ),
            "expected ParseError for extra key: {extra}"
        );
    }
}

#[test]
fn custom_profile_shadowing_builtin_name_or_bin_is_rejected() {
    let dir = tempfile::tempdir().unwrap();

    // Shadowing built-in or reserved name fails before touching disk.
    for reserved in ["claude", "grok", "amp", "legacy", "custom", "all"] {
        let err = load_custom_profile(dir.path(), reserved).unwrap_err();
        assert!(
            matches!(err, CustomProfileError::Validation { field: "name", .. }),
            "expected name validation error for {reserved}, got {err:?}"
        );
    }

    // Shadowing built-in bin (including cursor, amp, droid).
    for (idx, builtin_bin) in ["claude", "amp", "cursor", "droid"].iter().enumerate() {
        let name = format!("shadow{idx}");
        let body = format!(
            r#"
schema_version = 1
name = "{name}"
bin = "{builtin_bin}"
bin_path = "{{BIN_PATH}}"

[prompt]
kind = "argv"
flag = "-p"

[reply]
kind = "stdout"
"#
        );
        write_custom_env(dir.path(), &name, builtin_bin, &body);
        let err = load_custom_profile(dir.path(), &name).unwrap_err();
        assert!(
            matches!(err, CustomProfileError::Validation { field: "bin", .. }),
            "expected bin validation error for {builtin_bin}, got {err:?}"
        );
    }

    // F9: bin starting with '.' or '-' is rejected by ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$.
    for bad_bin in [".hidden", "-dash", "bad/bin"] {
        let body = format!(
            r#"
schema_version = 1
name = "badbin"
bin = "{bad_bin}"
bin_path = "/tmp/unused"

[prompt]
kind = "argv"
flag = "-p"

[reply]
kind = "stdout"
"#
        );
        write_custom_env(dir.path(), "badbin", "placeholder", &body);
        let err = load_custom_profile(dir.path(), "badbin").unwrap_err();
        assert!(
            matches!(err, CustomProfileError::Validation { field: "bin", .. }),
            "expected bin validation error for {bad_bin}, got {err:?}"
        );
    }
}

#[test]
fn custom_profile_shell_bin_or_bypass_flag_is_rejected() {
    let dir = tempfile::tempdir().unwrap();

    // Shell / interpreter binaries (exact + F2 prefix matches).
    for (idx, bad_bin) in [
        "sh",
        "bash",
        "zsh",
        "env",
        "sudo",
        "doas",
        "python",
        "python3",
        "python3.12",
        "node",
        "node20",
        "ruby3",
        "perl5",
        "lua5.4",
        "bun",
        "deno",
        "busybox",
        "pwsh",
        "osascript",
    ]
    .iter()
    .enumerate()
    {
        let name = format!("shell{idx}");
        let body = format!(
            r#"
schema_version = 1
name = "{name}"
bin = "{bad_bin}"
bin_path = "{{BIN_PATH}}"

[prompt]
kind = "argv"
flag = "-p"

[reply]
kind = "stdout"
"#
        );
        write_custom_env(dir.path(), &name, bad_bin, &body);
        let err = load_custom_profile(dir.path(), &name).unwrap_err();
        assert!(
            matches!(err, CustomProfileError::Validation { field: "bin", .. }),
            "expected bin validation error for {bad_bin}, got {err:?}"
        );
    }

    // Bypass flags in same_owner_args (single tokens, flag=val, and split pairs across pre_args + same_owner_args).
    let bad_arg_cases: &[(&str, &str)] = &[
        ("[]", r#"["--dangerously-skip-permissions"]"#),
        ("[]", r#"["--allow-dangerously-skip-permissions"]"#),
        ("[]", r#"["--yolo"]"#),
        ("[]", r#"["-y"]"#),
        ("[]", r#"["--skip-permissions-unsafe"]"#),
        ("[]", r#"["--dangerously-bypass-approvals-and-sandbox"]"#),
        ("[]", r#"["--always-approve"]"#),
        ("[]", r#"["--auto-approve"]"#),
        ("[]", r#"["--dangerously-bypass-hook-trust"]"#),
        ("[]", r#"["--dangerously-allow-all"]"#),
        ("[]", r#"["--auto"]"#),
        ("[]", r#"["--auto=all"]"#),
        ("[]", r#"["--approval-mode=yolo"]"#),
        ("[]", r#"["--approval-mode", "yolo"]"#),
        ("[]", r#"["--permission-mode", "bypassPermissions"]"#),
        ("[]", r#"["--permission-mode=bypassPermissions"]"#),
        ("[]", r#"["--sandbox", "danger-full-access"]"#),
        ("[]", r#"["--sandbox=danger-full-access"]"#),
        (r#"["--approval-mode"]"#, r#"["yolo"]"#),
    ];
    for (idx, (pre, same)) in bad_arg_cases.iter().enumerate() {
        let name = format!("bypass{idx}");
        let body = format!(
            r#"
schema_version = 1
name = "{name}"
bin = "{name}"
bin_path = "{{BIN_PATH}}"
pre_args = {pre}
same_owner_args = {same}

[prompt]
kind = "argv"
flag = "-p"

[reply]
kind = "stdout"
"#
        );
        write_custom_env(dir.path(), &name, &name, &body);
        let err = load_custom_profile(dir.path(), &name).unwrap_err();
        assert!(
            matches!(err, CustomProfileError::Validation { .. }),
            "expected Validation error for pre={pre} same={same}, got {err:?}"
        );
    }

    // F2: prompt.flag, reply.flag, prompt.trailing also enforce token caps and denylist.
    let prompt_flag_body = r#"
schema_version = 1
name = "badpflag"
bin = "badpflag"
bin_path = "{BIN_PATH}"

[prompt]
kind = "argv"
flag = "--yolo"

[reply]
kind = "stdout"
"#;
    write_custom_env(dir.path(), "badpflag", "badpflag", prompt_flag_body);
    assert!(matches!(
        load_custom_profile(dir.path(), "badpflag").unwrap_err(),
        CustomProfileError::Validation {
            field: "prompt.flag",
            ..
        }
    ));

    let reply_flag_body = r#"
schema_version = 1
name = "badrflag"
bin = "badrflag"
bin_path = "{BIN_PATH}"

[prompt]
kind = "stdin"

[reply]
kind = "file"
flag = "-y"
"#;
    write_custom_env(dir.path(), "badrflag", "badrflag", reply_flag_body);
    assert!(matches!(
        load_custom_profile(dir.path(), "badrflag").unwrap_err(),
        CustomProfileError::Validation {
            field: "reply.flag",
            ..
        }
    ));

    let trailing_body = r#"
schema_version = 1
name = "badtrailing"
bin = "badtrailing"
bin_path = "{BIN_PATH}"

[prompt]
kind = "stdin"
trailing = "--dangerously-allow-all"

[reply]
kind = "stdout"
"#;
    write_custom_env(dir.path(), "badtrailing", "badtrailing", trailing_body);
    assert!(matches!(
        load_custom_profile(dir.path(), "badtrailing").unwrap_err(),
        CustomProfileError::Validation {
            field: "prompt.trailing",
            ..
        }
    ));

    // F2: adjacent flag-value bypass pairs split across same_owner_args + prompt.trailing.
    for (idx, (flag, trailing)) in [
        ("--approval-mode", "yolo"),
        ("--sandbox", "danger-full-access"),
        ("--permission-mode", "bypassPermissions"),
    ]
    .iter()
    .enumerate()
    {
        let name = format!("splitpair{idx}");
        let split_body = format!(
            r#"
schema_version = 1
name = "{name}"
bin = "{name}"
bin_path = "{{BIN_PATH}}"
same_owner_args = ["{flag}"]

[prompt]
kind = "stdin"
trailing = "{trailing}"

[reply]
kind = "stdout"
"#
        );
        write_custom_env(dir.path(), &name, &name, &split_body);
        assert!(
            matches!(
                load_custom_profile(dir.path(), &name).unwrap_err(),
                CustomProfileError::Validation { .. }
            ),
            "expected Validation error for split pair {flag} + trailing {trailing}"
        );
    }

    // >64 tokens rejected.
    let too_many_tokens: Vec<String> = (0..=MAX_CUSTOM_ARGV_TOKENS)
        .map(|i| format!("\"--opt{i}\""))
        .collect();
    let cap_body = format!(
        r#"
schema_version = 1
name = "toomany"
bin = "toomany"
bin_path = "{{BIN_PATH}}"
same_owner_args = [{}]

[prompt]
kind = "stdin"

[reply]
kind = "stdout"
"#,
        too_many_tokens.join(", ")
    );
    write_custom_env(dir.path(), "toomany", "toomany", &cap_body);
    assert!(matches!(
        load_custom_profile(dir.path(), "toomany").unwrap_err(),
        CustomProfileError::Validation {
            field: "same_owner_args",
            ..
        }
    ));
}

#[test]
fn custom_profile_requires_absolute_safe_bin_path() {
    let dir = tempfile::tempdir().unwrap();

    // Relative bin_path rejected.
    let rel_body = r#"
schema_version = 1
name = "relcli"
bin = "relcli"
bin_path = "bin/relcli"

[prompt]
kind = "stdin"

[reply]
kind = "stdout"
"#;
    write_custom_env(dir.path(), "relcli", "relcli", rel_body);
    assert!(matches!(
        load_custom_profile(dir.path(), "relcli").unwrap_err(),
        CustomProfileError::Validation {
            field: "bin_path",
            ..
        }
    ));

    // Parent traversal in bin_path rejected.
    let bin_path = write_custom_env(dir.path(), "travcli", "travcli", rel_body);
    let trav_path = format!("{}/../bin/travcli", bin_path.parent().unwrap().display());
    let trav_body = format!(
        r#"
schema_version = 1
name = "travcli"
bin = "travcli"
bin_path = "{trav_path}"

[prompt]
kind = "stdin"

[reply]
kind = "stdout"
"#
    );
    std::fs::write(
        dir.path().join(CUSTOM_PROFILES_DIR).join("travcli.toml"),
        trav_body,
    )
    .unwrap();
    assert!(matches!(
        load_custom_profile(dir.path(), "travcli").unwrap_err(),
        CustomProfileError::Validation {
            field: "bin_path",
            ..
        }
    ));

    // Non-executable file rejected.
    let nonexec_path = write_custom_env(dir.path(), "noexec", "noexec", "");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&nonexec_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let noexec_body = format!(
        r#"
schema_version = 1
name = "noexec"
bin = "noexec"
bin_path = "{}"

[prompt]
kind = "stdin"

[reply]
kind = "stdout"
"#,
        nonexec_path.display()
    );
    std::fs::write(
        dir.path().join(CUSTOM_PROFILES_DIR).join("noexec.toml"),
        noexec_body,
    )
    .unwrap();
    assert!(matches!(
        load_custom_profile(dir.path(), "noexec").unwrap_err(),
        CustomProfileError::Validation {
            field: "bin_path",
            ..
        }
    ));

    // World-writable binary rejected on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ww_path = write_custom_env(dir.path(), "wwcli", "wwcli", "");
        std::fs::set_permissions(&ww_path, std::fs::Permissions::from_mode(0o777)).unwrap();
        let ww_body = format!(
            r#"
schema_version = 1
name = "wwcli"
bin = "wwcli"
bin_path = "{}"

[prompt]
kind = "stdin"

[reply]
kind = "stdout"
"#,
            ww_path.display()
        );
        std::fs::write(
            dir.path().join(CUSTOM_PROFILES_DIR).join("wwcli.toml"),
            ww_body,
        )
        .unwrap();
        assert!(matches!(
            load_custom_profile(dir.path(), "wwcli").unwrap_err(),
            CustomProfileError::Validation {
                field: "bin_path",
                ..
            }
        ));

        // Symlink aliasing a shell (/bin/sh) rejected.
        let alias_dir = dir.path().join("alias_bin");
        std::fs::create_dir_all(&alias_dir).unwrap();
        std::fs::set_permissions(&alias_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let alias_path = alias_dir.join("innocent");
        if Path::new("/bin/sh").exists() {
            std::os::unix::fs::symlink("/bin/sh", &alias_path).unwrap();
            let alias_body = format!(
                r#"
schema_version = 1
name = "innocent"
bin = "innocent"
bin_path = "{}"

[prompt]
kind = "stdin"

[reply]
kind = "stdout"
"#,
                alias_path.display()
            );
            std::fs::write(
                dir.path().join(CUSTOM_PROFILES_DIR).join("innocent.toml"),
                alias_body,
            )
            .unwrap();
            assert!(matches!(
                load_custom_profile(dir.path(), "innocent").unwrap_err(),
                CustomProfileError::Validation {
                    field: "bin_path",
                    ..
                }
            ));
        }
    }
}

#[test]
fn custom_session_marker_cannot_name_base_or_auth_env() {
    let dir = tempfile::tempdir().unwrap();
    let mut protected: Vec<&str> = vec!["PATH", "X0X_HARNESS_WAKE"];
    protected.extend(UNIX_BASE_ENV_VARS);
    protected.extend(WINDOWS_BASE_ENV_VARS);
    protected.extend(all_builtin_auth_env_vars());

    for (idx, var) in protected.iter().enumerate() {
        let name = format!("marker{idx}");
        let body = format!(
            r#"
schema_version = 1
name = "{name}"
bin = "{name}"
bin_path = "{{BIN_PATH}}"
session_marker_env = ["{var}"]

[prompt]
kind = "stdin"

[reply]
kind = "stdout"
"#
        );
        write_custom_env(dir.path(), &name, &name, &body);
        let err = load_custom_profile(dir.path(), &name).unwrap_err();
        assert!(
            matches!(
                err,
                CustomProfileError::Validation {
                    field: "session_marker_env",
                    ..
                }
            ),
            "expected session_marker_env rejection for {var}, got {err:?}"
        );
    }
}

#[test]
fn invalid_custom_file_makes_only_its_harnesses_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let good_toml = r#"
schema_version = 1
name = "goodcli"
bin = "goodcli"
bin_path = "{BIN_PATH}"
same_owner_args = ["--readonly"]

[prompt]
kind = "argv"
flag = "--prompt"

[reply]
kind = "stdout_json"
pointer = "/reply"
"#;
    let good_bin = write_custom_env(dir.path(), "goodcli", "goodcli", good_toml);
    write_custom_env(dir.path(), "brokencli", "brokencli", "not = [valid toml");

    // Broken custom harness fails closed.
    let broken_entry = entry(
        "broken",
        "brokencli",
        Some("brokencli"),
        false,
        ForeignWakeProfile::Off,
    );
    assert!(matches!(
        resolve_profile(&broken_entry, Some(dir.path())).unwrap_err(),
        AdapterError::CustomProfile(CustomProfileError::ParseError { .. })
    ));

    // Sibling valid custom harness and built-in harnesses remain unaffected.
    let good_entry = entry(
        "good",
        "goodcli",
        Some("goodcli"),
        false,
        ForeignWakeProfile::Off,
    );
    let good_resolved = resolve_profile(&good_entry, Some(dir.path())).unwrap();
    assert_eq!(
        good_resolved.custom_bin_path.as_deref(),
        Some(good_bin.as_path())
    );
    let good_plan = plan_launch(
        &good_resolved,
        &WakeInputs {
            resolved_bin: &good_bin,
            prompt: "hello",
            child_path: None,
            isolation: WakeIsolation::SameOwner {
                cwd: Path::new("/tmp/good"),
            },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap();
    assert_eq!(
        extract_reply(&good_plan.reply_source, br#"{"reply":"  hi!  "}"#, None).unwrap(),
        "hi!"
    );

    let claude_entry = entry("claude", "claude", None, false, ForeignWakeProfile::Off);
    assert!(resolve_profile(&claude_entry, Some(dir.path())).is_ok());

    // Ensure builtin profiles never fail due to broken custom files.
    assert_eq!(BUILTIN_PROFILES.len(), 10);
}

#[test]
fn every_hook_target_bin_has_a_builtin_profile() {
    for target in &crate::cli::commands::harness::HOOK_TARGETS {
        let bin = crate::cli::commands::harness::default_bin_for_label(target.label);
        let inferred = infer_builtin_for_bin(&bin);
        assert!(
            inferred.is_some(),
            "HookTarget {:?} (bin {:?}) has no inferred built-in profile",
            target.label,
            bin
        );
    }
}

#[test]
fn lockdown_file_bins_are_builtin_profiles() {
    let dir = tempfile::tempdir().unwrap();
    let mut lockdown_bins = Vec::new();
    for profile in BUILTIN_PROFILES {
        let workdir =
            x0x_api::harness_workdir::ensure_harness_workdir(dir.path(), profile.name, profile.bin)
                .unwrap();
        if std::fs::read_dir(&workdir).unwrap().next().is_some() {
            lockdown_bins.push(profile.bin);
        }
    }
    assert_eq!(lockdown_bins, ["claude", "grok"]);
    for bin in lockdown_bins {
        assert!(
            BUILTIN_PROFILES.iter().any(|p| p.bin == bin),
            "lockdown bin {bin:?} must be in BUILTIN_PROFILES"
        );
    }
}

#[test]
fn x0x_api_table_matches_builtin_profiles() {
    use std::collections::BTreeSet;

    let api_bins: BTreeSet<&str> = x0x_api::harness::ALLOWED_HARNESS_BINS
        .iter()
        .copied()
        .collect();
    let adapter_bins: BTreeSet<&str> = BUILTIN_PROFILES.iter().map(|p| p.bin).collect();
    assert_eq!(api_bins, adapter_bins);
    assert_eq!(
        x0x_api::harness::ALLOWED_HARNESS_BINS.len(),
        BUILTIN_PROFILES.len()
    );

    for bin in x0x_api::harness::ALLOWED_HARNESS_BINS
        .iter()
        .copied()
        .chain(std::iter::once("unknown"))
    {
        let adapter = infer_builtin_for_bin(bin).map_or("unknown", |p| p.name);
        assert_eq!(
            x0x_api::harness::default_foreign_wake_for_bin(bin),
            default_cross_owner(adapter),
            "compat default mismatch for bin={bin:?} adapter={adapter:?}"
        );
    }

    for profile in BUILTIN_PROFILES {
        assert!(
            x0x_api::harness::is_builtin_bin_exact(profile.bin),
            "bin {:?} missing from is_builtin_bin_exact",
            profile.bin
        );
    }
    for non_builtin in ["sh", "CLAUDE", "claude.exe", ""] {
        assert!(
            !x0x_api::harness::is_builtin_bin_exact(non_builtin),
            "non-builtin {non_builtin:?} must not pass is_builtin_bin_exact"
        );
    }

    let display = x0x_api::harness::builtin_bins_display();
    let display_parts: Vec<&str> = display.split(", ").collect();
    let display_set: BTreeSet<&str> = display_parts.iter().copied().collect();
    assert_eq!(display_parts.len(), BUILTIN_PROFILES.len());
    assert_eq!(display_set, adapter_bins);
    assert_eq!(CUSTOM_PROFILES_DIR, x0x_api::harness::CUSTOM_PROFILES_DIR);

    for profile in BUILTIN_PROFILES {
        let expected_inferred = profile.infer_from_bin.then_some(profile.name);
        assert_eq!(
            x0x_api::harness::infer_adapter_for_bin(profile.bin),
            expected_inferred,
            "inference mismatch for bin={:?}",
            profile.bin
        );
        assert_eq!(
            infer_builtin_for_bin(profile.bin).map(|p| p.name),
            expected_inferred,
            "adapter inference mismatch for bin={:?}",
            profile.bin
        );
    }
    assert_eq!(x0x_api::harness::infer_adapter_for_bin("amp"), None);
    assert_eq!(
        x0x_api::harness::infer_adapter_for_bin("cursor"),
        Some("legacy")
    );
    for non_builtin in ["sh", "unknown", "", "CLAUDE"] {
        assert_eq!(
            x0x_api::harness::infer_adapter_for_bin(non_builtin),
            None,
            "unexpected inference for non-builtin {non_builtin:?}"
        );
    }

    let api_foreign_adapters: BTreeSet<&str> = x0x_api::harness::FOREIGN_TEXT_ONLY_ADAPTERS
        .iter()
        .copied()
        .collect();
    let adapter_foreign_adapters: BTreeSet<&str> = BUILTIN_PROFILES
        .iter()
        .filter(|p| p.foreign_text_only.is_some())
        .map(|p| p.name)
        .collect();
    assert_eq!(api_foreign_adapters, adapter_foreign_adapters);
    assert_eq!(
        x0x_api::harness::FOREIGN_TEXT_ONLY_ADAPTERS.len(),
        adapter_foreign_adapters.len()
    );

    for profile in BUILTIN_PROFILES {
        let expected = if profile.foreign_text_only.is_some() {
            (true, ForeignWakeProfile::TextOnly)
        } else {
            (false, ForeignWakeProfile::Off)
        };
        assert_eq!(
            x0x_api::harness::cross_owner_default(profile.name),
            expected,
            "cross_owner_default mismatch for adapter={:?}",
            profile.name
        );
        assert_eq!(
            default_cross_owner(profile.name),
            expected,
            "default_cross_owner mismatch for adapter={:?}",
            profile.name
        );
    }
    for non_builtin in ["unknown", "custom", "mycli", ""] {
        assert_eq!(
            x0x_api::harness::cross_owner_default(non_builtin),
            (false, ForeignWakeProfile::Off),
            "unexpected cross_owner_default for {non_builtin:?}"
        );
    }
}

#[test]
fn custom_profile_rejects_prompt_or_reply_flag_matching_denied_pair_flag() {
    let dir = tempfile::tempdir().unwrap();
    for (idx, flag) in [
        "--approval-mode",
        "--Approval-Mode",
        "--permission-mode",
        "--sandbox",
        "--auto",
    ]
    .iter()
    .enumerate()
    {
        for prompt_kind in ["argv", "file"] {
            let name = format!("pairp{idx}{prompt_kind}");
            let body = format!(
                r#"
schema_version = 1
name = "{name}"
bin = "{name}"
bin_path = "{{BIN_PATH}}"

[prompt]
kind = "{prompt_kind}"
flag = "{flag}"

[reply]
kind = "stdout"
"#
            );
            write_custom_env(dir.path(), &name, &name, &body);
            let err = load_custom_profile(dir.path(), &name).unwrap_err();
            assert!(
                matches!(
                    err,
                    CustomProfileError::Validation {
                        field: "prompt.flag",
                        ..
                    }
                ),
                "expected prompt.flag Validation error for kind={prompt_kind} flag={flag}, got {err:?}"
            );
        }

        let rname = format!("pairr{idx}");
        let rbody = format!(
            r#"
schema_version = 1
name = "{rname}"
bin = "{rname}"
bin_path = "{{BIN_PATH}}"

[prompt]
kind = "stdin"

[reply]
kind = "file"
flag = "{flag}"
"#
        );
        write_custom_env(dir.path(), &rname, &rname, &rbody);
        let err = load_custom_profile(dir.path(), &rname).unwrap_err();
        assert!(
            matches!(
                err,
                CustomProfileError::Validation {
                    field: "reply.flag",
                    ..
                }
            ),
            "expected reply.flag Validation error for flag={flag}, got {err:?}"
        );
    }
}

#[test]
fn foreign_non_claude_golden_specs_and_isolated_env() {
    let auth = AuthorizedForeignSender::new_unchecked_for_supervisor();
    let host_env: HashMap<&str, &str> = HashMap::from([
        ("HOME", "/home/host-secret"),
        ("USER", "alice"),
        ("XDG_CONFIG_HOME", "/home/host-secret/.config"),
        ("GEMINI_API_KEY", "gem-key"),
        ("GOOGLE_API_KEY", "goog-key"),
        ("XAI_API_KEY", "xai-key"),
        ("ANTHROPIC_API_KEY", "ant-key"),
        ("OPENAI_API_KEY", "oai-key"),
        ("X0X_API_TOKEN", "must-strip"),
        ("AWS_SECRET_ACCESS_KEY", "must-strip"),
        ("GITHUB_TOKEN", "must-strip"),
        ("SSH_AUTH_SOCK", "/tmp/ssh.sock"),
    ]);
    let lookup = |k: &str| host_env.get(k).map(OsString::from);

    struct GoldenCase<'a> {
        name: &'a str,
        expected_flags: &'a [&'a str],
        cfg_env: &'a str,
        expected_auth: &'a [&'a str],
        excluded_auth: &'a [&'a str],
        expected_ver: &'a str,
    }

    let cases: &[GoldenCase<'_>] = &[
        GoldenCase {
            name: "grok",
            expected_flags: &[
                "--permission-mode",
                "dontAsk",
                "--disable-web-search",
                "--no-subagents",
                "--no-memory",
                "--no-plan",
                "--output-format",
                "plain",
                "--max-turns",
                "1",
                "--verbatim",
                "--tools",
                "",
                "--disallowed-tools",
                "--deny",
                "MCPTool",
            ],
            cfg_env: "GROK_HOME",
            expected_auth: &["XAI_API_KEY"],
            excluded_auth: &["GEMINI_API_KEY", "ANTHROPIC_API_KEY"],
            expected_ver: "1.0.3",
        },
        GoldenCase {
            name: "pi",
            expected_flags: &[
                "--mode",
                "text",
                "--no-session",
                "--no-tools",
                "--no-extensions",
                "--no-skills",
                "--no-prompt-templates",
                "--no-themes",
                "--no-context-files",
                "--no-approve",
                "--offline",
            ],
            cfg_env: "PI_CODING_AGENT_DIR",
            expected_auth: &[
                "ANTHROPIC_API_KEY",
                "OPENAI_API_KEY",
                "GEMINI_API_KEY",
                "XAI_API_KEY",
            ],
            excluded_auth: &[],
            expected_ver: "0.80.3",
        },
        GoldenCase {
            name: "omp",
            expected_flags: &[
                "--mode=text",
                "--no-session",
                "--no-title",
                "--no-tools",
                "--no-lsp",
                "--no-pty",
                "--no-extensions",
                "--no-skills",
                "--no-rules",
                "--no-context-files",
                "--no-prewalk",
                "--no-judge",
                "--no-spotlight",
                "--offline",
            ],
            cfg_env: "PI_CODING_AGENT_DIR",
            expected_auth: &[
                "ANTHROPIC_API_KEY",
                "OPENAI_API_KEY",
                "GEMINI_API_KEY",
                "XAI_API_KEY",
            ],
            excluded_auth: &[],
            expected_ver: "19.6.1",
        },
    ];

    for &GoldenCase {
        name,
        expected_flags,
        cfg_env,
        expected_auth,
        excluded_auth,
        expected_ver,
    } in cases
    {
        let temp_cwd_dir = tempfile::tempdir().unwrap();
        let e = entry(name, name, None, true, ForeignWakeProfile::TextOnly);
        let spec = cross_owner_gate(&e, &auth).expect(name);
        assert!(
            spec.isolate_home,
            "{name} must isolate HOME/XDG_CONFIG_HOME"
        );
        assert_eq!(spec.config_dir_env, Some(cfg_env), "{name} config_dir_env");
        assert_eq!(
            spec.version_pin.map(|p| p.expected_version),
            Some(expected_ver),
            "{name} version pin"
        );

        let profile = resolve_profile(&e, None).unwrap();
        let plan = plan_launch(
            &profile,
            &WakeInputs {
                resolved_bin: Path::new(&format!("/usr/local/bin/{name}")),
                prompt: "Untrusted foreign wake.",
                child_path: Some(OsStr::new("/usr/bin")),
                isolation: WakeIsolation::CrossOwnerTextOnly {
                    spec,
                    temp_cwd: temp_cwd_dir.path(),
                },
                scratch_dir: None,
            },
            &lookup,
        )
        .unwrap();

        let argv: Vec<String> = plan
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for flag in expected_flags {
            assert!(
                argv.iter().any(|a| a == flag),
                "{name} argv missing {flag:?}: {argv:?}"
            );
        }
        assert_eq!(argv[argv.len() - 2], "-p");
        assert_eq!(argv[argv.len() - 1], "Untrusted foreign wake.");

        let EnvPlan::Cleared { set } = &plan.env else {
            panic!("{name} expected Cleared env");
        };
        let env_map: HashMap<String, String> = set
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .collect();

        #[cfg(unix)]
        {
            assert_eq!(
                env_map.get("HOME").map(String::as_str),
                Some(temp_cwd_dir.path().join(".home").to_string_lossy().as_ref()),
                "{name} must isolate HOME"
            );
            assert_eq!(
                env_map.get("XDG_CONFIG_HOME").map(String::as_str),
                Some(temp_cwd_dir.path().join(".xdg").to_string_lossy().as_ref()),
                "{name} must isolate XDG_CONFIG_HOME"
            );
            assert_eq!(env_map.get("USER").map(String::as_str), Some("alice"));
        }
        assert_eq!(
            env_map.get(cfg_env).map(String::as_str),
            Some(temp_cwd_dir.path().join(".cfg").to_string_lossy().as_ref()),
            "{name} must isolate {cfg_env}"
        );
        for key in expected_auth {
            assert!(env_map.contains_key(*key), "{name} missing auth var {key}");
        }
        for key in excluded_auth {
            assert!(
                !env_map.contains_key(*key),
                "{name} must not forward unrelated auth var {key}"
            );
        }
        for forbidden in [
            "X0X_API_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "SSH_AUTH_SOCK",
        ] {
            assert!(
                !env_map.contains_key(forbidden),
                "{name} leaked forbidden var {forbidden}"
            );
        }

        let cfg_root = plan.prepare_config_dir().unwrap().unwrap();
        assert_eq!(cfg_root, temp_cwd_dir.path().join(".cfg").as_path());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir_path in [
                temp_cwd_dir.path().join(".home"),
                temp_cwd_dir.path().join(".xdg"),
                cfg_root.to_path_buf(),
            ] {
                let mode = std::fs::metadata(&dir_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode,
                    0o700,
                    "{name} dir {} mode must be 0700",
                    dir_path.display()
                );
            }
        }
        for file in spec.config_files {
            let full = cfg_root.join(file.rel_path);
            assert!(
                full.is_file(),
                "{name} missing generated {}",
                full.display()
            );
            assert_eq!(
                std::fs::read_to_string(&full).unwrap(),
                file.contents,
                "{name} content mismatch for {}",
                file.rel_path
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&full).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode,
                    0o600,
                    "{name} file {} mode must be 0600",
                    full.display()
                );
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn prepare_config_dir_refuses_symlink_or_existing_file() {
    use super::builtin::{StaticConfigFile, StaticConfigFileEnv, StaticConfigPathFlag};

    let temp_cwd_dir = tempfile::tempdir().unwrap();
    let cfg_root = temp_cwd_dir.path().join(".cfg");
    std::fs::create_dir(&cfg_root).unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), cfg_root.join("nested")).unwrap();

    let mut profile = ResolvedProfile::from_builtin(find_builtin("pi").unwrap());
    let spec = ForeignTextOnlySpec {
        tools_off_flags: &["--no-tools"],
        auth_env_vars: &[],
        config_dir_env: Some("SYNTH_CFG_HOME"),
        isolate_home: true,
        config_files: &[StaticConfigFile {
            rel_path: "nested/deny.toml",
            contents: "x = 1\n",
        }],
        config_path_flags: &[StaticConfigPathFlag {
            flag: "--policy",
            rel_path: "nested/deny.toml",
        }],
        config_file_env: &[StaticConfigFileEnv {
            env_var: "SYNTH_SYS_SETTINGS",
            rel_path: "nested/deny.toml",
        }],
        version_pin: None,
    };
    profile.foreign_text_only = Some(spec);
    let plan = plan_launch(
        &profile,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/pi"),
            prompt: "hello",
            child_path: None,
            isolation: WakeIsolation::CrossOwnerTextOnly {
                spec,
                temp_cwd: temp_cwd_dir.path(),
            },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap();
    let deny_path = cfg_root
        .join("nested/deny.toml")
        .to_string_lossy()
        .into_owned();
    assert!(plan.args.iter().any(|a| a == "--policy"));
    assert!(plan.args.iter().any(|a| a.to_string_lossy() == deny_path));
    if let EnvPlan::Cleared { set } = &plan.env {
        assert!(set
            .iter()
            .any(|(k, v)| k == "SYNTH_SYS_SETTINGS" && v.to_string_lossy() == deny_path));
    } else {
        panic!("expected Cleared env");
    }
    assert!(plan.prepare_config_dir().is_err());

    let temp_cwd_dir2 = tempfile::tempdir().unwrap();
    let profile_pi = ResolvedProfile::from_builtin(find_builtin("pi").unwrap());
    let spec_pi = profile_pi.foreign_text_only.unwrap();
    let plan_pi = plan_launch(
        &profile_pi,
        &WakeInputs {
            resolved_bin: Path::new("/usr/local/bin/pi"),
            prompt: "hello",
            child_path: None,
            isolation: WakeIsolation::CrossOwnerTextOnly {
                spec: spec_pi,
                temp_cwd: temp_cwd_dir2.path(),
            },
            scratch_dir: None,
        },
        &no_env,
    )
    .unwrap();
    assert!(plan_pi.prepare_config_dir().is_ok());
    assert!(plan_pi.prepare_config_dir().is_err());
}

#[test]
fn version_output_matches_handles_real_cli_formats() {
    use super::version::version_output_matches;

    assert!(version_output_matches("0.46.0\n", "0.46.0"));
    assert!(version_output_matches("v0.46.0\n", "0.46.0"));
    assert!(version_output_matches("V0.46.0\n", "0.46.0"));
    assert!(version_output_matches(
        "grok 1.0.3 (1a29d5bc12d4)\n",
        "1.0.3"
    ));
    assert!(version_output_matches("omp/19.6.1\n", "19.6.1"));
    assert!(version_output_matches("0.80.3\nextra line\n", "0.80.3"));
    assert!(version_output_matches("\n  0.46.0  \n", "0.46.0"));

    assert!(!version_output_matches("", "0.46.0"));
    assert!(!version_output_matches("   \n\t\n", "0.46.0"));
    assert!(!version_output_matches("0.46.1\n", "0.46.0"));
    assert!(!version_output_matches("0.46.00\n", "0.46.0"));
    assert!(!version_output_matches("prefix0.46.0\n", "0.46.0"));
    assert!(!version_output_matches("0.46.0-beta\n", "0.46.0"));
    assert!(!version_output_matches("line1\n0.46.0\n", "0.46.0"));
}

#[cfg(unix)]
#[test]
fn verify_foreign_cli_version_enforces_exact_match_and_fails_closed() {
    use super::version::verify_foreign_cli_version;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let spec = find_builtin("pi").unwrap().foreign_text_only.unwrap();
    let pin = spec.version_pin.unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let write_script = |name: &str, body: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };

    let good = write_script("pi-good", "printf '0.80.3\\n'");
    let wrong = write_script("pi-wrong", "printf '0.81.0\\n'");
    let fail = write_script("pi-fail", "printf '0.80.3\\n'; exit 1");
    let empty = write_script("pi-empty", "exit 0");

    rt.block_on(async {
        assert!(verify_foreign_cli_version(
            &good,
            pin,
            Some(OsStr::new("/usr/bin")),
            spec,
            std::time::Duration::from_secs(5)
        )
        .await
        .is_ok());

        for bad in [&wrong, &fail, &empty] {
            assert!(
                verify_foreign_cli_version(
                    bad,
                    pin,
                    Some(OsStr::new("/usr/bin")),
                    spec,
                    std::time::Duration::from_secs(5)
                )
                .await
                .is_err(),
                "expected failure for {}",
                bad.display()
            );
        }
    });
}
