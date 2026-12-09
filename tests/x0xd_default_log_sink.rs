use std::path::Path;
use std::process::{Command, Stdio};

fn base_check_command(home: &Path, config: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_x0xd"));
    cmd.arg("--check")
        .arg("--config")
        .arg(config)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("NO_COLOR", "1")
        .env_remove("RUST_LOG")
        .env_remove("X0X_LOG_DIR")
        .env_remove("JOURNAL_STREAM");
    cmd
}

fn write_test_config(dir: &Path, data_dir: &Path) -> std::path::PathBuf {
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!("log_level = 'info'\ndata_dir = '{}'\n", data_dir.display()),
    )
    .expect("write config");
    config
}

#[cfg(unix)]
#[test]
fn x0xd_check_with_dev_null_stdout_writes_and_appends_default_log_sink() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let config = write_test_config(dir.path(), &data_dir);

    for _ in 0..2 {
        let status = base_check_command(dir.path(), &config)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn x0xd --check");
        assert!(status.success(), "x0xd --check exited with {status}");
    }

    let logs_dir = data_dir.join("logs");
    let log_file = logs_dir.join("x0xd.log");

    let names: Vec<String> = std::fs::read_dir(&logs_dir)
        .expect("read logs dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["x0xd.log"]);

    let contents = std::fs::read_to_string(&log_file).expect("read default log");
    let startup_lines = contents
        .lines()
        .filter(|line| line.contains("tracing subscriber initialised (file sink active)"))
        .count();
    assert_eq!(startup_lines, 2, "{contents}");
    assert!(contents.contains("default"), "{contents}");

    assert_eq!(
        std::fs::metadata(&logs_dir)
            .expect("logs dir meta")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&log_file)
            .expect("log file meta")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[test]
fn x0xd_check_with_piped_stdout_or_journal_stream_skips_default_log_sink() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let config = write_test_config(dir.path(), &data_dir);

    let piped = base_check_command(dir.path(), &config)
        .output()
        .expect("spawn x0xd --check with piped stdout");
    assert!(piped.status.success());
    assert!(!data_dir.join("logs").exists());

    let journal = base_check_command(dir.path(), &config)
        .env("JOURNAL_STREAM", "8:12345")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("spawn x0xd --check with JOURNAL_STREAM");
    assert!(journal.success());
    assert!(!data_dir.join("logs").exists());
}

#[test]
fn x0xd_check_with_explicit_log_dir_writes_per_pid_log() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let explicit_dir = dir.path().join("explicit-logs");
    let config = write_test_config(dir.path(), &data_dir);

    let out = base_check_command(dir.path(), &config)
        .env("X0X_LOG_DIR", &explicit_dir)
        .output()
        .expect("spawn x0xd --check with X0X_LOG_DIR");
    assert!(out.status.success());
    assert!(!data_dir.join("logs").exists());

    let names: Vec<String> = std::fs::read_dir(&explicit_dir)
        .expect("read explicit log dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(
        names[0].starts_with("x0xd-") && names[0].ends_with(".log"),
        "{names:?}"
    );
    let contents = std::fs::read_to_string(explicit_dir.join(&names[0])).expect("read log");
    assert!(
        contents.contains("tracing subscriber initialised (file sink active)"),
        "{contents}"
    );
}
