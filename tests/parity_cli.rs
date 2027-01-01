//! CLI parity — every `ENDPOINTS` entry is reachable from the `x0x` binary.
//!
//! The REST/CLI contract is: for every endpoint registered in
//! `src/api/mod.rs::ENDPOINTS`, invoking `x0x <cli_name> --help` must
//! succeed. If a developer adds an endpoint without a matching CLI
//! subcommand, this test fails and names every missing command.
//!
//! Runs `cargo nextest run --test parity_cli` against the binary built by
//! cargo. No daemon is needed — we only exercise clap's argument parser.

use std::collections::BTreeSet;
use std::process::Command;

use x0x::api::ENDPOINTS;

/// Resolve an `EndpointDef::cli_name` into the list of argv invocations
/// we should prove clap accepts.
///
/// Handles the conventions used in `ENDPOINTS`:
/// - `"tasks claim / tasks complete"` → two separate invocations
/// - `"constitution --json"` → keep the flag; clap still parses it
///   against the `constitution` subcommand
fn tokenize_cli_name(cli: &str) -> Vec<Vec<&str>> {
    cli.split(" / ")
        .map(|variant| variant.split_whitespace().collect::<Vec<_>>())
        .filter(|v| !v.is_empty())
        .collect()
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_x0x")
}

/// Exercise `x0x <tokens> --help`. Returns `Ok(())` on clap exit 0, else
/// a diagnostic string capturing the failed invocation and stderr.
fn run_cli(args: &[&str]) -> Result<std::process::Output, String> {
    Command::new(bin_path())
        .args(args)
        .output()
        .map_err(|e| format!("failed to spawn {}: {e}", bin_path()))
}

/// Spawn the CLI with `--dump-request` and a fully scratch environment.
///
/// WHY: the three `exec` cases below invoke REAL verbs, not `--help`.
/// Without `--dump-request`, `DaemonClient::ensure_running` (src/cli/mod.rs)
/// short-circuits only in dump mode, so those verbs would perform a real
/// loopback `GET /health` and then their own request against whatever daemon
/// happens to be listening. With it, every verb returns `emit_dump` output
/// and no socket is opened.
///
/// `--dump-request` and `--api` are `global = true` in `src/bin/x0x.rs`, but
/// they are inserted BEFORE the subcommand deliberately: appending them after
/// `exec <agent> -- echo hi` would place them past the `--` boundary and turn
/// them into exec argv, silently disarming the isolation.
///
/// `--api` pins a dummy base URL so `discover_api` never reads a real
/// `api.port`. `X0X_API_TOKEN` is set to a dummy NON-SECRET value rather than
/// removed, because removing it alone still permits the token-file fallback.
/// HOME/X0X_HOME/XDG_DATA_HOME/TMPDIR point at a caller-supplied scratch dir
/// (each test owns one; a test may reuse it across its own invocations), and
/// proxy vars are cleared so nothing can be redirected outward.
fn run_cli_hermetic(scratch: &std::path::Path, tokens: &[&str]) -> std::process::Output {
    let mut args: Vec<&str> = vec!["--dump-request", "--api", "http://127.0.0.1:1"];
    args.extend_from_slice(tokens);
    let scratch_str = scratch.to_string_lossy().to_string();
    let mut cmd = Command::new(bin_path());
    cmd.args(&args)
        .env("HOME", &scratch_str)
        .env("X0X_HOME", &scratch_str)
        .env("XDG_DATA_HOME", &scratch_str)
        .env("TMPDIR", &scratch_str)
        .env("X0X_API_TOKEN", "dummy-not-a-secret")
        .stdin(std::process::Stdio::null());
    for proxy in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
    ] {
        cmd.env_remove(proxy);
    }
    cmd.output()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", bin_path()))
}

/// The single `{"method","path","body"}` line `emit_dump` prints.
fn dumped(out: &std::process::Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| l.starts_with('{') && l.contains("\"method\""))
        .unwrap_or_else(|| {
            panic!(
                "no request dump on stdout (status {:?})\nstderr: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            )
        });
    serde_json::from_str(line).expect("dump line is JSON")
}

fn probe_help(tokens: &[&str]) -> Result<(), String> {
    let mut args: Vec<&str> = tokens.to_vec();
    args.push("--help");

    let output = run_cli(&args)?;

    if output.status.success() {
        return Ok(());
    }

    Err(format!(
        "`x0x {}` failed (status {:?})\nstderr: {}",
        args.join(" "),
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).trim(),
    ))
}

#[test]
fn every_endpoint_is_reachable_from_cli() {
    let mut failures = Vec::new();
    let mut seen: BTreeSet<Vec<&str>> = BTreeSet::new();

    for ep in ENDPOINTS {
        for tokens in tokenize_cli_name(ep.cli_name) {
            if !seen.insert(tokens.clone()) {
                continue;
            }
            if let Err(msg) = probe_help(&tokens) {
                failures.push(format!(
                    "  {} {} (cli_name: \"{}\"): {}",
                    ep.method, ep.path, ep.cli_name, msg
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "\n\nCLI parity violations — endpoints in ENDPOINTS have no matching \
         `x0x` subcommand ({} failures):\n{}\n\n\
         Fix: add the subcommand to src/bin/x0x.rs or correct the cli_name \
         in src/api/mod.rs::ENDPOINTS.\n",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn group_update_rejects_empty_patch_before_daemon_check() {
    let output = run_cli(&["group", "update", "deadbeef"]).expect("spawn x0x group update");
    assert!(!output.status.success(), "empty group update should fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    // The flag is `--new-name` (wire field `name`); the message must name
    // the real flag, not the wire field.
    assert!(
        stderr.contains("group update requires at least one of: --new-name, --description"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn group_delete_primary_and_state_withdraw_alias_parse() {
    let delete_help =
        run_cli(&["group", "delete", "--help"]).expect("spawn x0x group delete --help");
    assert!(
        delete_help.status.success(),
        "group delete --help should parse"
    );

    let alias_help = run_cli(&["group", "state-withdraw", "--help"])
        .expect("spawn x0x group state-withdraw --help");
    assert!(
        alias_help.status.success(),
        "hidden state-withdraw alias should remain parseable"
    );
}

#[test]
fn group_set_role_help_lists_only_assignable_roles() {
    let help = run_cli(&["group", "set-role", "--help"]).expect("spawn x0x group set-role --help");
    assert!(help.status.success(), "group set-role --help should parse");
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(
        text.contains("admin   Full group control: membership, policy, rekey, and delete."),
        "set-role help must explain admin semantics:\n{text}"
    );
    assert!(
        text.contains("member  Group participant."),
        "set-role help must explain member semantics:\n{text}"
    );
    assert!(
        text.contains(
            "Legacy owner entries render/read as admin-equivalent but cannot be assigned."
        ),
        "set-role help must preserve legacy owner readability without assignability:\n{text}"
    );
    assert!(
        !text.contains("moderator") && !text.contains("guest"),
        "set-role help must not list reserved roles as assignable:\n{text}"
    );
}

/// `x0x exec` exposes `sessions` and `cancel` as real, discoverable
/// subcommands (not magic first-positional sentinels), while the
/// `x0x exec <agent> -- <argv>` run form still parses. These assert the
/// documented invocation shapes keep working after the clap restructure.
#[test]
fn exec_sub_actions_are_discoverable_subcommands() {
    let help = run_cli(&["exec", "--help"]).expect("spawn x0x exec --help");
    assert!(help.status.success(), "exec --help should succeed");
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(
        text.contains("sessions") && text.contains("cancel"),
        "exec --help must list the sessions/cancel subcommands:\n{text}"
    );

    // `sessions` and `cancel <id>` must parse AS SUBCOMMANDS and build the
    // documented request. Asserting the emitted method/path (not merely the
    // absence of a clap usage error) is what proves they dispatched to the
    // right verb rather than failing somewhere earlier for another reason.
    let scratch = tempfile::tempdir().expect("scratch home");
    let out = run_cli_hermetic(scratch.path(), &["exec", "sessions"]);
    let dump = dumped(&out);
    assert_eq!(dump["method"], "GET", "exec sessions: {dump}");
    assert_eq!(dump["path"], "/exec/sessions", "exec sessions: {dump}");

    let id = "ab".repeat(16);
    let out = run_cli_hermetic(scratch.path(), &["exec", "result", &id]);
    let dump = dumped(&out);
    assert_eq!(dump["method"], "GET", "exec result: {dump}");
    assert_eq!(dump["path"], format!("/exec/run/{id}"), "{dump}");

    let out = run_cli_hermetic(scratch.path(), &["exec", "cancel", "req-1"]);
    let dump = dumped(&out);
    assert_eq!(dump["method"], "POST", "exec cancel: {dump}");
    assert_eq!(dump["path"], "/exec/cancel", "exec cancel: {dump}");
    assert_eq!(
        dump["body"]["request_id"], "req-1",
        "the positional id must reach the body: {dump}"
    );
}

#[test]
fn exec_run_form_still_parses_with_flags() {
    let scratch = tempfile::tempdir().expect("scratch home");
    let agent = "a".repeat(64);
    // Run form with `--` argv and a typed `--timeout` flag. The global
    // isolation flags go BEFORE `exec`; after the `--` they would become argv.
    let out = run_cli_hermetic(
        scratch.path(),
        &["exec", &agent, "--timeout", "5", "--", "echo", "hi"],
    );
    let dump = dumped(&out);
    assert_eq!(dump["method"], "POST", "exec run: {dump}");
    assert_eq!(dump["path"], "/exec/run", "exec run: {dump}");
    assert_eq!(dump["body"]["agent_id"], agent.as_str(), "{dump}");
    assert_eq!(
        dump["body"]["argv"],
        serde_json::json!(["echo", "hi"]),
        "argv after `--` must survive verbatim: {dump}"
    );
    assert_eq!(
        dump["body"]["timeout_ms"], 5000,
        "the typed flag must reach the body as milliseconds (exec.rs converts \
         --timeout seconds via saturating_mul(1000)), not fall into argv: {dump}"
    );
    assert!(
        dump["body"].get("async").is_none(),
        "older daemons reject unknown fields, so the default must omit it: {dump}"
    );

    let out = run_cli_hermetic(scratch.path(), &["exec", &agent, "--async", "--", "id"]);
    assert_eq!(dumped(&out)["body"]["async"], true);
}

/// WHY: the isolation must not hide a real validation. `exec` with no argv
/// bails in the CLI (src/cli/commands/exec.rs `argv.is_empty()`) before any
/// request is built, so no dump is emitted even in dump mode — the control
/// that proves the dump above came from dispatch, not from a stub.
#[test]
fn exec_run_without_argv_bails_before_building_a_request() {
    let scratch = tempfile::tempdir().expect("scratch home");
    let agent = "a".repeat(64);
    let out = run_cli_hermetic(scratch.path(), &["exec", &agent]);
    assert!(!out.status.success(), "empty argv must fail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("\"path\""),
        "no request may be built when argv is empty: {stdout}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("usage: x0x exec <agent_id>"),
        "expected the CLI's own usage bail, got: {stderr}"
    );
}

#[test]
fn group_policy_rejects_empty_patch_before_daemon_check() {
    let output = run_cli(&["group", "policy", "deadbeef"]).expect("spawn x0x group policy");
    assert!(!output.status.success(), "empty group policy should fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(
            "group policy requires at least one of: --preset, --discoverability, --admission, --confidentiality, --read-access, --write-access"
        ),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn ai_models_subcommands_parse_and_operate_hermetically_offline() {
    for sub in [
        &["ai", "models", "--help"][..],
        &["ai", "models", "list", "--help"][..],
        &["ai", "models", "pull", "--help"][..],
        &["ai", "models", "rm", "--help"][..],
        &["ai", "models", "verify", "--help"][..],
    ] {
        let out = run_cli(sub).expect("spawn x0x ai models --help");
        assert!(
            out.status.success(),
            "`x0x {}` failed: {}",
            sub.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let scratch = tempfile::tempdir().expect("scratch home");
    let scratch_str = scratch.path().to_string_lossy().to_string();

    let run_ai = |args: &[&str]| {
        Command::new(bin_path())
            .args(args)
            .env("HOME", &scratch_str)
            .env("X0X_HOME", &scratch_str)
            .env("XDG_DATA_HOME", &scratch_str)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("spawn x0x ai models")
    };

    let list_out = run_ai(&["ai", "models", "list", "--json"]);
    assert!(
        list_out.status.success(),
        "list --json failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json: serde_json::Value =
        serde_json::from_slice(&list_out.stdout).expect("list stdout is valid JSON");
    let models = list_json["models"]
        .as_array()
        .expect("models array present");
    assert_eq!(models.len(), 4);
    assert!(models.iter().all(|m| m["installed"] == false));

    let empty_verify = run_ai(&["ai", "models", "verify", "--json"]);
    assert!(empty_verify.status.success());
    let empty_json: serde_json::Value =
        serde_json::from_slice(&empty_verify.stdout).expect("verify stdout is valid JSON");
    assert_eq!(empty_json["verified"], true);

    let models_dir = scratch.path().join("models");
    std::fs::create_dir_all(&models_dir).expect("create models dir");
    let bytes = b"fake-gguf-contents-for-cli-test";
    std::fs::write(models_dir.join("cli-test.gguf"), bytes).expect("write fake model");
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes));
    let lock = x0x::ai::ModelsLock {
        schema: x0x::ai::MODELS_LOCK_SCHEMA,
        models: vec![x0x::ai::LockedModel {
            id: "tiny-cli-test".to_string(),
            sha256: digest,
            size_bytes: bytes.len() as u64,
            file: "cli-test.gguf".to_string(),
            licence: "Apache-2.0".to_string(),
            repo: "saorsa-test/Cli-Test-GGUF".to_string(),
            revision: "3885219b6810b007914f3a7950a8d1b469d598a5".to_string(),
        }],
    };
    x0x::ai::write_models_lock(&x0x::ai::models_lock_path(&models_dir), &lock).expect("write lock");

    let verify_ok = run_ai(&["ai", "models", "verify", "tiny-cli-test", "--json"]);
    assert!(verify_ok.status.success());
    let verify_ok_json: serde_json::Value =
        serde_json::from_slice(&verify_ok.stdout).expect("verify ok json");
    assert_eq!(verify_ok_json["verified"], true);

    std::fs::write(
        models_dir.join("cli-test.gguf"),
        b"tampered-contents-for-cli-test!",
    )
    .expect("tamper model");
    let verify_bad = run_ai(&["ai", "models", "verify", "--json"]);
    assert!(
        !verify_bad.status.success(),
        "verify must fail on tampered model"
    );
    let verify_bad_json: serde_json::Value =
        serde_json::from_slice(&verify_bad.stdout).expect("verify bad json");
    assert_eq!(verify_bad_json["verified"], false);

    let rm_out = run_ai(&["ai", "models", "rm", "tiny-cli-test", "--json"]);
    assert!(
        rm_out.status.success(),
        "rm failed: {}",
        String::from_utf8_lossy(&rm_out.stderr)
    );
    assert!(!models_dir.join("cli-test.gguf").exists());
    let lock_after =
        x0x::ai::read_models_lock(&x0x::ai::models_lock_path(&models_dir)).expect("read lock");
    assert!(lock_after.models.is_empty());
}

#[test]
fn root_help_and_group_space_mls_doctor_aliases_work() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let root = run_cli_with_scratch_env(scratch.path(), &["--help"], &[]);
    assert!(root.status.success(), "x0x --help should succeed");
    let root_text = String::from_utf8_lossy(&root.stdout);
    for expected in [
        "Start here:",
        "Daemon & Diagnostics:",
        "Spaces & Groups:",
        "doctor",
        "group",
    ] {
        assert!(
            root_text.contains(expected),
            "x0x --help must contain {expected:?}:\n{root_text}"
        );
    }
    assert!(
        !root_text.contains("\n  mls "),
        "x0x --help must hide parked mls command:\n{root_text}"
    );
    let all = run_cli_with_scratch_env(scratch.path(), &["help", "--all"], &[]);
    assert!(all.status.success(), "x0x help --all should succeed");
    assert!(
        String::from_utf8_lossy(&all.stdout).contains("\n  mls "),
        "x0x help --all must contain parked mls command"
    );

    for sub in [
        &["doctor", "--help"][..],
        &["space", "--help"][..],
        &["space", "list", "--help"][..],
        &["mls", "--help"][..],
        &["mls", "list", "--help"][..],
        &["groups", "--help"][..],
        &["groups", "list", "--help"][..],
    ] {
        let out = run_cli(sub).expect("spawn x0x subcommand --help");
        assert!(
            out.status.success(),
            "`x0x {}` failed: {}",
            sub.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let space_list = run_cli(&["space", "list", "--help"]).expect("spawn x0x space list --help");
    let group_list = run_cli(&["group", "list", "--help"]).expect("spawn x0x group list --help");
    assert_eq!(
        space_list.stdout, group_list.stdout,
        "space list --help and group list --help should match"
    );

    let mls_list = run_cli(&["mls", "list", "--help"]).expect("spawn x0x mls list --help");
    let groups_list = run_cli(&["groups", "list", "--help"]).expect("spawn x0x groups list --help");
    assert_eq!(
        mls_list.stdout, groups_list.stdout,
        "mls list --help and legacy groups list --help should match"
    );
    assert_ne!(
        String::from_utf8_lossy(&mls_list.stdout),
        String::from_utf8_lossy(&group_list.stdout),
        "mls list and group list help must be distinct"
    );
}

#[test]
fn plugin_and_voice_subcommands_operate_hermetically_offline() {
    for sub in [
        &["plugin", "--help"][..],
        &["plugin", "install", "--help"][..],
        &["plugin", "list", "--help"][..],
        &["plugin", "status", "--help"][..],
        &["plugin", "remove", "--help"][..],
        &["voice", "--help"][..],
        &["voice", "start", "--help"][..],
        &["voice", "stop", "--help"][..],
        &["voice", "status", "--help"][..],
        &["fae", "status", "--help"][..],
    ] {
        let out = run_cli(sub).expect("spawn x0x plugin/voice --help");
        assert!(
            out.status.success(),
            "`x0x {}` failed: {}",
            sub.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let scratch = tempfile::tempdir().expect("scratch home");
    let scratch_str = scratch.path().to_string_lossy().to_string();
    let unsigned_archive = scratch.path().join("unsigned-fae.tar.gz");
    std::fs::write(&unsigned_archive, b"not-a-signed-archive").expect("write unsigned archive");
    let unsigned_archive_str = unsigned_archive.to_string_lossy().to_string();

    let run_hermetic = |args: &[&str]| {
        Command::new(bin_path())
            .args(args)
            .env("HOME", &scratch_str)
            .env("X0X_HOME", &scratch_str)
            .env("XDG_DATA_HOME", &scratch_str)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("spawn x0x")
    };

    // Unsigned plugin artifacts must be rejected by default without mutating state.
    let bad_inst = run_hermetic(&[
        "plugin",
        "install",
        "personal-helper",
        "--artifact",
        &unsigned_archive_str,
        "--skip-venv",
        "--json",
    ]);
    assert!(
        !bad_inst.status.success(),
        "unsigned plugin install must be rejected"
    );
    assert!(!x0x_api::plugins::fae_dir(scratch.path()).exists());
    assert!(!x0x_api::plugins::plugins_lock_path(scratch.path()).exists());

    // Seed a lockfile record directly (matching the ai_models pattern above) to
    // verify `plugin list`, `plugin status`, `voice status`, `fae status`, and `plugin remove`.
    let install_dir = x0x_api::plugins::fae_dir(scratch.path());
    std::fs::create_dir_all(&install_dir).expect("create seeded fae dir");
    std::fs::write(install_dir.join("README.md"), "# x0x-Fae\n").expect("write seeded readme");
    let cfg = x0x_api::plugins::FaePluginConfig {
        enabled: true,
        ..Default::default()
    };
    let cfg_path = x0x_api::plugins::fae_config_path(scratch.path());
    std::fs::write(
        &cfg_path,
        x0x_api::plugins::render_fae_toml(&cfg, scratch.path()),
    )
    .expect("write seeded fae.toml");
    let mut lock = x0x_api::plugins::PluginsLock {
        version: 1,
        plugins: std::collections::BTreeMap::new(),
        min_versions: std::collections::BTreeMap::new(),
    };
    lock.plugins.insert(
        "fae".to_string(),
        x0x_api::plugins::PluginInstallRecord {
            id: "fae".to_string(),
            source: unsigned_archive_str,
            install_dir,
            venv_dir: None,
            config_path: cfg_path,
            socket_path: x0x_api::plugins::fae_socket_path(scratch.path()),
            model: x0x_api::plugins::DEFAULT_FAE_MODEL.to_string(),
            plugin_version: Some("0.2.0".to_string()),
            adapter_path: None,
            verified_signature: true,
            manifest_sha256: Some("a".repeat(64)),
            artifact_sha256: Some("b".repeat(64)),
        },
    );
    x0x_api::plugins::write_plugins_lock(
        &x0x_api::plugins::plugins_lock_path(scratch.path()),
        &lock,
    )
    .expect("write seeded plugins.lock");

    let list = run_hermetic(&["plugin", "list", "--json"]);
    assert!(list.status.success());
    let list_json: serde_json::Value =
        serde_json::from_slice(&list.stdout).expect("list stdout json");
    assert_eq!(list_json["plugins"].as_array().map(Vec::len), Some(1));

    let st = run_hermetic(&["plugin", "status", "fae", "--json"]);
    assert!(st.status.success());
    let st_json: serde_json::Value = serde_json::from_slice(&st.stdout).expect("status json");
    assert_eq!(st_json["installed"], true);
    assert_eq!(st_json["config_exists"], true);

    let voice_st = run_hermetic(&["voice", "status", "--json"]);
    assert!(voice_st.status.success());
    let voice_json: serde_json::Value =
        serde_json::from_slice(&voice_st.stdout).expect("voice status json");
    assert_eq!(voice_json["running"], false);
    assert_eq!(voice_json["installed"], true);

    let fae_st = run_hermetic(&["fae", "status", "--json"]);
    assert!(fae_st.status.success());

    let rm = run_hermetic(&["plugin", "remove", "fae", "--json"]);
    assert!(rm.status.success());
    let rm_json: serde_json::Value = serde_json::from_slice(&rm.stdout).expect("remove json");
    assert_eq!(rm_json["removed"], true);
}

#[test]
fn agent_card_cli_flags_reveal_note_and_json_mode() {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    let seen_queries = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_clone = std::sync::Arc::clone(&seen_queries);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_clone = std::sync::Arc::clone(&stop);

    let server = std::thread::spawn(move || {
        let _ = listener.set_nonblocking(false);
        while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let req = String::from_utf8_lossy(&head);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            let body = if path == "/health" {
                serde_json::json!({ "ok": true }).to_string()
            } else {
                seen_clone.lock().unwrap().push(path.clone());
                let no_addr = path.contains("no_addresses=true");
                let with_stores = path.contains("include_stores=true");
                serde_json::json!({
                    "ok": true,
                    "link": "x0x://agent/eyJhZ2VudF9pZCI6ImFiMTIifQ",
                    "card": {
                        "display_name": "Alice",
                        "agent_id": "a0",
                        "machine_id": "m0",
                        "addresses": if no_addr { vec![] } else { vec!["198.51.100.1:5483"] },
                        "stores": if with_stores { serde_json::json!([{"name": "s", "topic": "t"}]) } else { serde_json::json!([]) },
                    }
                })
                .to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
        }
    });

    let scratch = tempfile::tempdir().expect("tempdir");
    let run_card = |extra: &[&str]| {
        let mut cmd = Command::new(bin_path());
        cmd.arg("--api")
            .arg(format!("127.0.0.1:{port}"))
            .arg("agent")
            .arg("card")
            .args(extra)
            .env("HOME", scratch.path())
            .env("X0X_HOME", scratch.path())
            .env("XDG_DATA_HOME", scratch.path())
            .env("X0X_API_TOKEN", "dummy-not-a-secret")
            .stdin(std::process::Stdio::null());
        cmd.output().expect("run x0x agent card")
    };

    // Text mode with --include-stores --no-addresses
    let text_out = run_card(&["--include-stores", "--no-addresses"]);
    assert!(
        text_out.status.success(),
        "x0x agent card --include-stores --no-addresses failed: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let text_stdout = String::from_utf8_lossy(&text_out.stdout);
    let text_stderr = String::from_utf8_lossy(&text_out.stderr);
    assert_eq!(text_stdout.trim(), "x0x://agent/eyJhZ2VudF9pZCI6ImFiMTIifQ");
    assert!(
        text_stderr.lines().any(|l| l.starts_with("Reveals:")),
        "expected one-line Reveals note on stderr, got:\n{text_stderr}"
    );

    // JSON mode keeps stdout valid JSON
    let json_out = run_card(&["--json"]);
    assert!(
        json_out.status.success(),
        "x0x agent card --json failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("stdout must be valid JSON");
    assert_eq!(parsed["ok"], true);
    assert!(
        String::from_utf8_lossy(&json_out.stderr).trim().is_empty(),
        "JSON mode should not emit human prose to stderr, got: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );

    let queries = seen_queries.lock().unwrap().clone();
    assert!(
        queries
            .iter()
            .any(|q| q.contains("include_stores=true") && q.contains("no_addresses=true")),
        "expected include_stores=true and no_addresses=true in queries: {queries:?}"
    );
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    let _ = server.join();
}

#[test]
fn onboard_cli_writes_invite_card_to_data_dir_by_default() {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    let agent_id = "ab".repeat(32);
    let kp = x0x::identity::AgentKeypair::generate().expect("kp");
    let mut card =
        x0x::groups::card::AgentCard::new("Inviter".to_string(), &kp.agent_id(), &"cc".repeat(32));
    card.addresses.push("198.51.100.2:5483".to_string());
    card.sign(&kp).expect("sign");
    let card_link = card.to_link();
    let card_link_clone = card_link.clone();
    let agent_id_clone = agent_id.clone();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_clone = std::sync::Arc::clone(&stop);

    let server = std::thread::spawn(move || {
        while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let req = String::from_utf8_lossy(&head);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("");
            let body = if path == "/health" {
                serde_json::json!({ "ok": true }).to_string()
            } else {
                serde_json::json!({
                    "ok": true,
                    "inviter_agent_id": agent_id_clone,
                    "card_delivery": "file",
                    "card_link": card_link_clone,
                    "recipe": format!("# Join x0x\nx0x direct send {agent_id_clone} hi\n"),
                    "steps": [],
                })
                .to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
        }
    });

    let cwd = tempfile::tempdir().expect("cwd tempdir");
    let home = tempfile::tempdir().expect("home tempdir");
    let out = Command::new(bin_path())
        .current_dir(cwd.path())
        .arg("--api")
        .arg(format!("127.0.0.1:{port}"))
        .arg("onboard")
        .env("HOME", home.path())
        .env("X0X_HOME", home.path())
        .env("XDG_DATA_HOME", home.path())
        .env("X0X_API_TOKEN", "dummy-not-a-secret")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run x0x onboard");

    assert!(
        out.status.success(),
        "x0x onboard failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !cwd.path().join("x0x-invite-card.txt").exists(),
        "x0x onboard must NOT write x0x-invite-card.txt into cwd"
    );

    let json_out = Command::new(bin_path())
        .current_dir(cwd.path())
        .arg("--api")
        .arg(format!("127.0.0.1:{port}"))
        .arg("onboard")
        .arg("--json")
        .env("HOME", home.path())
        .env("X0X_HOME", home.path())
        .env("XDG_DATA_HOME", home.path())
        .env("X0X_API_TOKEN", "dummy-not-a-secret")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run x0x onboard --json");
    assert!(
        json_out.status.success(),
        "x0x onboard --json failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    assert!(
        !cwd.path().join("x0x-invite-card.txt").exists(),
        "x0x onboard --json must NOT write x0x-invite-card.txt into cwd"
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("onboard --json stdout must be valid JSON");
    let card_file = parsed["card_file"].as_str().expect("card_file in json");
    let card_path = std::path::Path::new(card_file);
    assert!(card_path.is_file(), "card_file should exist at {card_file}");
    assert_eq!(
        card_path.file_name().and_then(|n| n.to_str()),
        Some("x0x-invite-card.txt")
    );
    assert_eq!(
        std::fs::read_to_string(card_path).unwrap().trim(),
        card_link
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.lines().any(|l| l.starts_with("Reveals:")),
        "expected one-line Reveals note on onboard stderr, got:\n{stderr}"
    );
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    let _ = server.join();
}

#[test]
fn onboard_cli_web_emits_fragment_link_env_fallback_json_and_validates_urls() {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    let kp = x0x::identity::AgentKeypair::generate().expect("kp");
    let agent_id = hex::encode(kp.agent_id().as_bytes());
    let mut card =
        x0x::groups::card::AgentCard::new("Inviter".to_string(), &kp.agent_id(), &"cc".repeat(32));
    card.addresses.push("198.51.100.2:5483".to_string());
    card.sign(&kp).expect("sign");
    let card_link = card.to_link();
    let recipe =
        x0x::onboard::recipe_text(&agent_id, &x0x::onboard::Card::File("x0x-invite-card.txt"));

    let card_link_clone = card_link.clone();
    let agent_id_clone = agent_id.clone();
    let recipe_clone = recipe.clone();
    let seen_paths = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_clone = std::sync::Arc::clone(&seen_paths);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_clone = std::sync::Arc::clone(&stop);

    let server = std::thread::spawn(move || {
        while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let req = String::from_utf8_lossy(&head);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            let body = if path == "/health" {
                serde_json::json!({ "ok": true }).to_string()
            } else {
                seen_clone.lock().unwrap().push(path);
                serde_json::json!({
                    "ok": true,
                    "inviter_agent_id": agent_id_clone,
                    "card_delivery": "file",
                    "card_link": card_link_clone,
                    "recipe": recipe_clone,
                    "steps": [],
                })
                .to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
        }
    });

    let cwd = tempfile::tempdir().expect("cwd tempdir");
    let home = tempfile::tempdir().expect("home tempdir");
    let api_addr = format!("127.0.0.1:{port}");

    let run_onboard = |args: &[&str], web_env: Option<&str>| {
        let mut cmd = Command::new(bin_path());
        cmd.current_dir(cwd.path())
            .arg("--api")
            .arg(&api_addr)
            .arg("onboard")
            .args(args)
            .env("HOME", home.path())
            .env("X0X_HOME", home.path())
            .env("XDG_DATA_HOME", home.path())
            .env("X0X_API_TOKEN", "dummy-not-a-secret")
            .stdin(std::process::Stdio::null());
        match web_env {
            Some(v) => {
                cmd.env("X0X_ONBOARD_WEB_URL", v);
            }
            None => {
                cmd.env_remove("X0X_ONBOARD_WEB_URL");
            }
        }
        cmd.output().expect("run x0x onboard")
    };

    let default_out = run_onboard(&["--web"], None);
    assert!(
        default_out.status.success(),
        "x0x onboard --web failed: {}",
        String::from_utf8_lossy(&default_out.stderr)
    );
    let stdout = String::from_utf8(default_out.stdout).expect("utf8 stdout");
    let first_line = stdout.lines().next().expect("web link line");
    let link = first_line
        .strip_prefix("Web link: ")
        .expect("Web link prefix");
    let (base, frag) = link.split_once('#').expect("web link must have #fragment");
    assert_eq!(base, x0x::cli::commands::onboard::DEFAULT_WEB_ONBOARD_URL);
    let decoded =
        x0x::cli::commands::onboard::decode_web_onboard_fragment(frag).expect("decode fragment");
    assert_eq!(decoded.agent_id, agent_id);
    assert_eq!(decoded.card, card_link);
    assert!(stdout.contains(&format!("Inviter agent ID: {agent_id}")));
    assert!(stdout.contains("--trust known"));
    assert!(!stdout.contains("--trust trusted"));
    assert!(stdout.contains(&format!("x0x direct send {agent_id}")));

    let env_out = run_onboard(&["--web"], Some("http://localhost:4321/join"));
    assert!(
        env_out.status.success(),
        "env fallback failed: {}",
        String::from_utf8_lossy(&env_out.stderr)
    );
    assert!(String::from_utf8_lossy(&env_out.stdout)
        .starts_with("Web link: http://localhost:4321/join#"));

    let flag_out = run_onboard(
        &["--web", "--web-url", "http://127.0.0.1:8088/onboard"],
        Some("http://localhost:4321/join"),
    );
    assert!(
        flag_out.status.success(),
        "flag override failed: {}",
        String::from_utf8_lossy(&flag_out.stderr)
    );
    assert!(String::from_utf8_lossy(&flag_out.stdout)
        .starts_with("Web link: http://127.0.0.1:8088/onboard#"));

    let json_out = run_onboard(
        &[
            "--web",
            "--json",
            "--web-url",
            "https://custom.example/join",
        ],
        None,
    );
    assert!(
        json_out.status.success(),
        "--web --json failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("valid onboard --web --json");
    let json_web_link = parsed["web_link"].as_str().expect("web_link in JSON");
    let (json_base, json_frag) = json_web_link.split_once('#').expect("#fragment in JSON");
    assert_eq!(json_base, "https://custom.example/join");
    let json_decoded = x0x::cli::commands::onboard::decode_web_onboard_fragment(json_frag)
        .expect("decode JSON web_link fragment");
    assert_eq!(json_decoded.agent_id, agent_id);
    assert_eq!(json_decoded.card, card_link);
    assert_eq!(parsed["inviter_agent_id"].as_str(), Some(agent_id.as_str()));
    assert!(parsed["recipe"]
        .as_str()
        .is_some_and(|r| r.contains("--trust known")));
    assert!(parsed["recipe"]
        .as_str()
        .is_some_and(|r| !r.contains("--trust trusted")));

    for bad in [
        "javascript:alert(1)",
        "data:text/html,hi",
        "file:///etc/passwd",
        "http://evil.example/onboard",
        "https://custom.example/join#existing",
    ] {
        let bad_out = run_onboard(&["--web", "--web-url", bad], None);
        assert!(!bad_out.status.success(), "bad --web-url {bad:?} must fail");
    }

    for path in seen_paths.lock().unwrap().iter() {
        assert_eq!(path, "/onboard?card=file&card_file=x0x-invite-card.txt");
        assert!(!path.contains('#'));
    }

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    let _ = server.join();
}

fn run_cli_with_scratch_env(
    scratch: &std::path::Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> std::process::Output {
    let scratch_str = scratch.to_string_lossy().to_string();
    let xdg_config = scratch.join(".config");
    let mut cmd = Command::new(bin_path());
    cmd.args(args)
        .env("HOME", &scratch_str)
        .env("X0X_HOME", &scratch_str)
        .env("XDG_DATA_HOME", &scratch_str)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("TMPDIR", &scratch_str)
        .env_remove("X0X_SHOW_PARKED")
        .stdin(std::process::Stdio::null());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", bin_path()))
}

fn scratch_named_config_path(scratch: &std::path::Path, dir_name: &str) -> std::path::PathBuf {
    #[cfg(target_os = "macos")]
    {
        scratch
            .join("Library")
            .join("Application Support")
            .join(dir_name)
            .join("config.toml")
    }
    #[cfg(not(target_os = "macos"))]
    {
        scratch.join(".config").join(dir_name).join("config.toml")
    }
}

fn scratch_config_path(scratch: &std::path::Path) -> std::path::PathBuf {
    scratch_named_config_path(scratch, "x0x")
}

#[test]
fn root_help_all_and_env_and_config_reveal_parked_commands() {
    let scratch = tempfile::tempdir().expect("tempdir");

    let default_out = run_cli_with_scratch_env(scratch.path(), &["--help"], &[]);
    assert!(default_out.status.success(), "x0x --help failed");
    let default_text = String::from_utf8_lossy(&default_out.stdout);
    assert!(
        default_text.contains("Parked features hidden — run 'x0x help --all'"),
        "default help missing footer:\n{default_text}"
    );
    assert!(default_text.contains("direct"), "missing launch command");
    assert!(default_text.contains("store"), "missing launch command");
    assert!(
        default_text.contains("\n  grant "),
        "grant must be on default launch help:\n{default_text}"
    );
    assert!(
        default_text.contains("\n  trust "),
        "trust must be on default launch help:\n{default_text}"
    );
    for parked in ["\n  call ", "\n  exec ", "\n  mls ", "\n  ai "] {
        assert!(
            !default_text.contains(parked),
            "parked command {parked:?} leaked into default help:\n{default_text}"
        );
    }

    let all_out = run_cli_with_scratch_env(scratch.path(), &["help", "--all"], &[]);
    assert!(
        all_out.status.success(),
        "x0x help --all failed: {}",
        String::from_utf8_lossy(&all_out.stderr)
    );
    let all_text = String::from_utf8_lossy(&all_out.stdout);
    assert!(!all_text.contains("Parked features hidden"));
    for parked in ["\n  call ", "\n  exec ", "\n  mls ", "\n  ai "] {
        assert!(
            all_text.contains(parked),
            "parked command {parked:?} missing from help --all:\n{all_text}"
        );
    }

    let env_out =
        run_cli_with_scratch_env(scratch.path(), &["--help"], &[("X0X_SHOW_PARKED", "1")]);
    assert!(env_out.status.success());
    let env_text = String::from_utf8_lossy(&env_out.stdout);
    assert!(env_text.contains("\n  call ") && env_text.contains("\n  exec "));

    let garbage_out = run_cli_with_scratch_env(
        scratch.path(),
        &["--help"],
        &[("X0X_SHOW_PARKED", "garbage")],
    );
    assert!(garbage_out.status.success());
    assert!(
        String::from_utf8_lossy(&garbage_out.stderr)
            .trim()
            .is_empty(),
        "garbage X0X_SHOW_PARKED must not emit stderr"
    );
    let garbage_text = String::from_utf8_lossy(&garbage_out.stdout);
    assert!(!garbage_text.contains("\n  call "));

    let cfg_path = scratch_config_path(scratch.path());
    std::fs::create_dir_all(cfg_path.parent().expect("parent")).expect("create config dir");
    std::fs::write(&cfg_path, "show_parked = true\n").expect("write config.toml");

    let cfg_out = run_cli_with_scratch_env(scratch.path(), &["--help"], &[]);
    assert!(cfg_out.status.success());
    let cfg_text = String::from_utf8_lossy(&cfg_out.stdout);
    assert!(
        cfg_text.contains("\n  call ") && cfg_text.contains("\n  mls "),
        "config.toml show_parked=true did not reveal parked commands:\n{cfg_text}"
    );

    let override_out =
        run_cli_with_scratch_env(scratch.path(), &["--help"], &[("X0X_SHOW_PARKED", "0")]);
    assert!(override_out.status.success());
    let override_text = String::from_utf8_lossy(&override_out.stdout);
    assert!(
        !override_text.contains("\n  call "),
        "X0X_SHOW_PARKED=0 must override config.toml:\n{override_text}"
    );

    std::fs::write(
        &cfg_path,
        "show_parked = false
",
    )
    .expect("rewrite config.toml");

    let alice_cfg = scratch_named_config_path(scratch.path(), "x0x-alice");
    std::fs::create_dir_all(alice_cfg.parent().expect("parent")).expect("create alice config dir");
    std::fs::write(&alice_cfg, "show_parked = true\n").expect("write alice config.toml");

    let alice_help = run_cli_with_scratch_env(scratch.path(), &["help", "--name", "alice"], &[]);
    assert!(
        alice_help.status.success(),
        "x0x help --name alice failed: {}",
        String::from_utf8_lossy(&alice_help.stderr)
    );
    let alice_text = String::from_utf8_lossy(&alice_help.stdout);
    assert!(
        alice_text.contains("\n  call "),
        "x0x help --name alice must read x0x-alice/config.toml:\n{alice_text}"
    );

    let bob_all_help =
        run_cli_with_scratch_env(scratch.path(), &["help", "--all", "--name", "bob"], &[]);
    assert!(
        bob_all_help.status.success(),
        "x0x help --all --name bob failed: {}",
        String::from_utf8_lossy(&bob_all_help.stderr)
    );
    let bob_text = String::from_utf8_lossy(&bob_all_help.stdout);
    assert!(
        bob_text.contains("\n  call "),
        "x0x help --all --name bob must reveal parked commands:\n{bob_text}"
    );

    let bad_name_help =
        run_cli_with_scratch_env(scratch.path(), &["--name", "../evil", "--help"], &[]);
    assert!(bad_name_help.status.success());
    let bad_name_text = String::from_utf8_lossy(&bad_name_help.stdout);
    assert!(
        !bad_name_text.contains("\n  call "),
        "invalid --name must fail closed to launch surface:\n{bad_name_text}"
    );
}

#[test]
fn tree_default_hides_parked_and_tree_all_shows_full_tree() {
    let scratch = tempfile::tempdir().expect("tempdir");

    let default_out = run_cli_with_scratch_env(scratch.path(), &["tree"], &[]);
    assert!(default_out.status.success(), "x0x tree failed");
    let default_text = String::from_utf8_lossy(&default_out.stdout);
    assert!(default_text.contains("direct send"));
    assert!(default_text.contains("group list"));
    assert!(default_text.contains("store list"));
    assert!(default_text.contains("+-- grant "));
    assert!(default_text.contains("trust set"));
    assert!(default_text.contains("user-id adopt"));
    assert!(default_text.contains("grant dm"));
    assert!(default_text.contains("harness status"));
    assert!(default_text.contains("Parked features hidden — run 'x0x tree --all'"));
    assert!(!default_text.contains("harness inbox"));
    for parked in ["mls list", "ai models list", "+-- exec ", "+-- call "] {
        assert!(
            !default_text.contains(parked),
            "parked item {parked:?} leaked into default tree:\n{default_text}"
        );
    }

    let all_out = run_cli_with_scratch_env(scratch.path(), &["tree", "--all"], &[]);
    assert!(all_out.status.success(), "x0x tree --all failed");
    let all_text = String::from_utf8_lossy(&all_out.stdout);
    assert!(!all_text.contains("Parked features hidden"));
    for parked in ["mls list", "ai models list", "+-- exec ", "+-- call "] {
        assert!(
            all_text.contains(parked),
            "parked item {parked:?} missing from tree --all:\n{all_text}"
        );
    }
}

#[test]
fn help_subcommand_preserves_nested_and_parked_help() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let nested_help = run_cli_with_scratch_env(scratch.path(), &["help", "direct", "send"], &[]);
    let flag_help = run_cli_with_scratch_env(scratch.path(), &["direct", "send", "--help"], &[]);
    assert!(nested_help.status.success());
    assert!(flag_help.status.success());
    assert_eq!(nested_help.stdout, flag_help.stdout);

    let nested_call = run_cli_with_scratch_env(scratch.path(), &["help", "call"], &[]);
    let flag_call = run_cli_with_scratch_env(scratch.path(), &["call", "--help"], &[]);
    assert!(nested_call.status.success(), "x0x help call failed");
    assert!(flag_call.status.success(), "x0x call --help failed");
    assert_eq!(nested_call.stdout, flag_call.stdout);
    assert!(
        String::from_utf8_lossy(&nested_call.stdout).contains("Audio/video call lifecycle"),
        "unexpected call help:\n{}",
        String::from_utf8_lossy(&nested_call.stdout)
    );
}

#[test]
fn parked_commands_still_execute_and_dispatch_wire_requests() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let cases: &[(&[&str], &str, &str)] = &[
        (&["call", "list"], "GET", "/calls"),
        (&["exec", "sessions"], "GET", "/exec/sessions"),
        (&["forward", "list"], "GET", "/forwards"),
        (&["tasks", "list"], "GET", "/task-lists"),
        (&["mls", "list"], "GET", "/mls/groups"),
        (&["streams"], "GET", "/streams"),
    ];
    for (tokens, expected_method, expected_path) in cases {
        let out = run_cli_hermetic(scratch.path(), tokens);
        assert!(
            out.status.success(),
            "parked command {tokens:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let req = dumped(&out);
        assert_eq!(req["method"], *expected_method, "{tokens:?}");
        assert_eq!(req["path"], *expected_path, "{tokens:?}");
    }
}

#[test]
fn parked_command_reports_daemon_unreachable_cleanly() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let call_out = run_cli_with_scratch_env(
        scratch.path(),
        &["--api", "http://127.0.0.1:1", "call", "list"],
        &[("X0X_API_TOKEN", "dummy-not-a-secret")],
    );
    assert_eq!(
        call_out.status.code(),
        Some(1),
        "unreachable daemon on direct-get parked command must exit 1, stderr: {}",
        String::from_utf8_lossy(&call_out.stderr)
    );
    let call_stderr = String::from_utf8_lossy(&call_out.stderr);
    assert!(
        call_stderr.contains("is x0xd running?"),
        "expected clean daemon-unreachable message, got:\n{call_stderr}"
    );

    let tasks_out = run_cli_with_scratch_env(
        scratch.path(),
        &["--api", "http://127.0.0.1:1", "tasks", "list"],
        &[("X0X_API_TOKEN", "dummy-not-a-secret")],
    );
    assert_eq!(
        tasks_out.status.code(),
        Some(2),
        "unreachable daemon on ensure_running parked command must exit 2, stderr: {}",
        String::from_utf8_lossy(&tasks_out.stderr)
    );
    let tasks_stderr = String::from_utf8_lossy(&tasks_out.stderr);
    assert!(
        tasks_stderr.contains("not running"),
        "expected clean daemon-not-running message, got:\n{tasks_stderr}"
    );
}

#[test]
fn diagnostics_routes_dispatches_get_routes_and_offline_routes_stays_local() {
    let scratch = tempfile::tempdir().expect("tempdir");

    let out = run_cli_hermetic(scratch.path(), &["diagnostics", "routes"]);
    assert!(
        out.status.success(),
        "x0x diagnostics routes --dump-request failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let req = dumped(&out);
    assert_eq!(req["method"], "GET");
    assert_eq!(req["path"], "/routes");

    let offline = run_cli_with_scratch_env(scratch.path(), &["routes", "--json"], &[]);
    assert!(
        offline.status.success(),
        "x0x routes --json must succeed without a running daemon: {}",
        String::from_utf8_lossy(&offline.stderr)
    );
    let arr: serde_json::Value =
        serde_json::from_slice(&offline.stdout).expect("x0x routes --json outputs JSON");
    assert_eq!(
        arr.as_array().map(Vec::len),
        Some(ENDPOINTS.len()),
        "offline x0x routes --json must emit the compiled ENDPOINTS registry"
    );
}
