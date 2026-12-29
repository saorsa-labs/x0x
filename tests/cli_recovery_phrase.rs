//! Offline CLI integration tests for owner recovery phrase flags, piped stdin
//! recovery/seed input, clap flag rejections, and `inspect --verify-phrase`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::Write;
use std::process::{Command, Stdio};

fn x0x_bin() -> &'static str {
    env!("CARGO_BIN_EXE_x0x")
}

fn run_x0x(
    home: &std::path::Path,
    args: &[&str],
    stdin_data: Option<&str>,
) -> std::process::Output {
    let mut cmd = Command::new(x0x_bin());
    cmd.args(args)
        .env("X0X_HOME", home.join(".x0x"))
        .env("HOME", home)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn x0x");
    if let Some(data) = stdin_data {
        child
            .stdin
            .as_mut()
            .expect("piped stdin")
            .write_all(data.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait x0x")
}

#[test]
fn cli_recovery_clap_rejects_phrase_and_recover_with_rotate_owner() {
    let dir = tempfile::tempdir().unwrap();

    for bad_args in [
        &["user-id", "create", "--phrase", "--rotate-owner"][..],
        &["user-id", "create", "--recover", "--rotate-owner"][..],
        &["user-id", "create", "--phrase", "--recover"][..],
        &["setup", "--new-owner", "--recover"][..],
        &["setup", "--no-recovery-phrase"][..],
        // No argv phrase flag exists.
        &["user-id", "create", "--recovery-phrase", "abandon"][..],
    ] {
        let out = run_x0x(dir.path(), bad_args, None);
        assert!(
            !out.status.success(),
            "expected clap to reject {bad_args:?}"
        );
    }
}

#[test]
fn cli_recovery_piped_stdin_recover_inspect_verify_and_from_seed_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("recovered/user.key");
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art\n";
    let expected_uid = "0deee5c515e8d6b885d6ca771ea602c86b5e4d75873bfedf25f071c1e2092c59";

    let out = run_x0x(
        dir.path(),
        &["user-id", "create", "--recover", key_path.to_str().unwrap()],
        Some(phrase),
    );
    assert!(
        out.status.success(),
        "piped stdin recover failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let expected_words = four_word_networking::IdentityEncoder::new()
        .encode_hex(expected_uid)
        .expect("four-word encoding")
        .to_string();
    assert!(stdout.contains("Derived owner:"), "{stdout}");
    assert!(stdout.contains(&expected_words), "{stdout}");
    assert!(stdout.contains("0deee5c515e8…"), "{stdout}");
    assert!(!stdout.contains("abandon"), "phrase leaked to stdout");
    assert!(!stderr.contains("abandon"), "phrase leaked to stderr");

    // Inspect JSON reports recoverable_from_phrase = "yes" and never includes any phrase field.
    let inspect_json = run_x0x(
        dir.path(),
        &["--json", "user-id", "inspect", key_path.to_str().unwrap()],
        None,
    );
    assert!(inspect_json.status.success());
    let parsed: serde_json::Value =
        serde_json::from_slice(&inspect_json.stdout).expect("valid inspect json");
    assert_eq!(parsed["user_id"], expected_uid);
    assert_eq!(parsed["recoverable_from_phrase"], "yes");
    assert!(parsed.get("phrase").is_none());

    // --verify-phrase via piped stdin (match + mismatch).
    let verify_ok = run_x0x(
        dir.path(),
        &[
            "--json",
            "user-id",
            "inspect",
            "--verify-phrase",
            key_path.to_str().unwrap(),
        ],
        Some(phrase),
    );
    assert!(verify_ok.status.success());
    let v_ok: serde_json::Value = serde_json::from_slice(&verify_ok.stdout).unwrap();
    assert_eq!(v_ok["phrase_matches"], true);

    let wrong_phrase = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title\n";
    let verify_no = run_x0x(
        dir.path(),
        &[
            "--json",
            "user-id",
            "inspect",
            "--verify-phrase",
            key_path.to_str().unwrap(),
        ],
        Some(wrong_phrase),
    );
    assert!(verify_no.status.success());
    let v_no: serde_json::Value = serde_json::from_slice(&verify_no.stdout).unwrap();
    assert_eq!(v_no["phrase_matches"], false);

    // --from-seed-stdin via piped stdin works and records recoverable_from_phrase = "no".
    let seed_key = dir.path().join("seed_stdin/user.key");
    let seed_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\n";
    let seed_out = run_x0x(
        dir.path(),
        &[
            "user-id",
            "create",
            "--from-seed-stdin",
            seed_key.to_str().unwrap(),
        ],
        Some(seed_hex),
    );
    assert!(
        seed_out.status.success(),
        "--from-seed-stdin failed: {}",
        String::from_utf8_lossy(&seed_out.stderr)
    );
    let seed_inspect = run_x0x(
        dir.path(),
        &["--json", "user-id", "inspect", seed_key.to_str().unwrap()],
        None,
    );
    let s_json: serde_json::Value = serde_json::from_slice(&seed_inspect.stdout).unwrap();
    assert_eq!(s_json["recoverable_from_phrase"], "no");

    // Bare `user-id create` emits the new-owner stderr warning.
    let bare_key = dir.path().join("bare/user.key");
    let bare_out = run_x0x(
        dir.path(),
        &["user-id", "create", bare_key.to_str().unwrap()],
        None,
    );
    assert!(bare_out.status.success());
    let bare_err = String::from_utf8_lossy(&bare_out.stderr);
    assert!(bare_err.contains("--recover"), "{bare_err}");

    // Hidden `--from-seed` argv emits deprecation warning on stderr.
    let argv_seed_key = dir.path().join("argv_seed/user.key");
    let argv_out = run_x0x(
        dir.path(),
        &[
            "user-id",
            "create",
            "--from-seed",
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            argv_seed_key.to_str().unwrap(),
        ],
        None,
    );
    assert!(argv_out.status.success());
    let argv_err = String::from_utf8_lossy(&argv_out.stderr);
    assert!(argv_err.contains("deprecated"), "{argv_err}");
}

#[test]
fn cli_user_id_inspect_verify_phrase_fails_when_key_missing() {
    let dir = tempfile::tempdir().unwrap();

    let plain = run_x0x(dir.path(), &["user-id", "inspect"], None);
    assert!(
        plain.status.success(),
        "plain inspect on fresh install must succeed: {}",
        String::from_utf8_lossy(&plain.stderr)
    );
    let plain_out = String::from_utf8_lossy(&plain.stdout);
    assert!(plain_out.contains("no owner key yet"), "{plain_out}");

    for args in [
        &["user-id", "inspect", "--verify-phrase"][..],
        &["--json", "user-id", "inspect", "--verify-phrase"][..],
    ] {
        let out = run_x0x(dir.path(), args, None);
        assert!(
            !out.status.success(),
            "expected {args:?} to fail when user.key is missing; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stderr.contains("no user identity file"), "{stderr}");
        assert!(!stdout.contains("no owner key yet"), "{stdout}");
    }
}

#[test]
fn cli_user_id_inspect_errors_when_owned_install_is_missing_user_key() {
    let dir = tempfile::tempdir().unwrap();
    let x0x_home = dir.path().join(".x0x");
    std::fs::create_dir_all(&x0x_home).unwrap();
    std::fs::write(
        x0x_home.join("owner.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "user_id": "0deee5c515e8d6b885d6ca771ea602c86b5e4d75873bfedf25f071c1e2092c59",
            "key_source": "phrase-v1"
        }))
        .unwrap(),
    )
    .unwrap();

    for args in [
        &["user-id", "inspect"][..],
        &["--json", "user-id", "inspect"][..],
        &["user-id", "inspect", "--verify-phrase"][..],
    ] {
        let out = run_x0x(dir.path(), args, None);
        assert!(
            !out.status.success(),
            "expected {args:?} to fail when owner.json exists without user.key; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stderr.contains("install is owned by 0deee5c515e8"),
            "{stderr}"
        );
        assert!(stderr.contains("user key is missing"), "{stderr}");
        assert!(!stdout.contains("no owner key yet"), "{stdout}");
    }
}
