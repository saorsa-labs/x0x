//! Voice assistant lifecycle commands (`x0x voice start|stop|status` / `x0x fae ...`).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Serialize;
use x0x_api::plugins::{
    fae_config_path, fae_dir, fae_pid_path, fae_socket_path, plugins_lock_path, read_plugins_lock,
    FAE_PLUGIN_ID,
};

use crate::cli::{print_value, OutputFormat};

/// Status payload returned by `x0x voice status` when the Fae sidecar is not running.
#[derive(Debug, Clone, Serialize)]
pub struct VoiceOfflineStatus {
    /// Whether the Fae voice sidecar is running.
    pub running: bool,
    /// Whether the Fae plugin is installed in `plugins.lock`.
    pub installed: bool,
    /// Expected Unix domain socket path.
    pub socket_path: String,
    /// Expected plugin config path.
    pub config_path: String,
}

fn resolve_daemon_binary(x0x_home: &Path) -> Result<(PathBuf, PathBuf)> {
    let expected_dir = fae_dir(x0x_home);
    let lock = read_plugins_lock(&plugins_lock_path(x0x_home)).map_err(|e| anyhow::anyhow!(e))?;
    let rec = lock.plugins.get(FAE_PLUGIN_ID).ok_or_else(|| {
        anyhow::anyhow!(
            "Fae plugin is not installed. Install a signed release first with: x0x plugin install fae"
        )
    })?;
    if !rec.verified_signature {
        anyhow::bail!(
            "refusing to start unverified Fae plugin install; reinstall with: x0x plugin install fae"
        );
    }
    if rec.install_dir != expected_dir {
        anyhow::bail!(
            "unexpected Fae install_dir in plugins.lock ({} != {}); reinstall with: x0x plugin install fae",
            rec.install_dir.display(),
            expected_dir.display()
        );
    }
    let venv_bin = expected_dir
        .join(".venv")
        .join("bin")
        .join("x0x-fae-daemon");
    if venv_bin.is_file() {
        return Ok((venv_bin, expected_dir));
    }
    anyhow::bail!(
        "x0x-fae-daemon not found in {}. Install the Fae plugin with Python venv enabled: x0x plugin install fae",
        expected_dir.display()
    )
}

/// Return `true` if the Fae voice sidecar is currently responding on its Unix socket.
pub(crate) async fn is_sidecar_running(x0x_home: &Path) -> bool {
    let sock_path = fae_socket_path(x0x_home);
    if !sock_path.exists() {
        return false;
    }
    matches!(
        send_unix_ipc(&sock_path, &serde_json::json!({ "cmd": "ping" })).await,
        Ok(resp) if resp.get("pong").and_then(serde_json::Value::as_bool) == Some(true)
    )
}

#[cfg(unix)]
async fn send_unix_ipc(
    socket_path: &Path,
    payload: &serde_json::Value,
) -> Result<serde_json::Value> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let stream = tokio::time::timeout(Duration::from_secs(3), UnixStream::connect(socket_path))
        .await
        .context("timed out connecting to Fae socket")?
        .with_context(|| format!("failed to connect to {}", socket_path.display()))?;

    let (reader, mut writer) = stream.into_split();
    let mut line = serde_json::to_string(payload)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;

    let mut buf = String::new();
    let mut br = BufReader::new(reader);
    tokio::time::timeout(Duration::from_secs(5), br.read_line(&mut buf))
        .await
        .context("timed out waiting for Fae response")??;
    let parsed: serde_json::Value =
        serde_json::from_str(buf.trim()).context("invalid JSON from Fae socket")?;
    Ok(parsed)
}

#[cfg(not(unix))]
async fn send_unix_ipc(
    _socket_path: &Path,
    _payload: &serde_json::Value,
) -> Result<serde_json::Value> {
    anyhow::bail!("Unix domain socket IPC for x0x voice is supported on Unix platforms only")
}

/// `x0x voice start` — launch the out-of-process `x0x-fae-daemon` voice sidecar.
pub async fn start(
    x0x_home: &Path,
    foreground: bool,
    trigger: Option<&str>,
    backend: Option<&str>,
    config: Option<&Path>,
    format: OutputFormat,
) -> Result<()> {
    let mut normalized_trigger = None;
    if let Some(t) = trigger {
        let normalized = t.replace('-', "_");
        if !matches!(
            normalized.as_str(),
            "push_to_talk" | "wake_word" | "always_listening"
        ) {
            anyhow::bail!(
                "unsupported --trigger `{t}`; expected push-to-talk, wake-word, or always-listening"
            );
        }
        normalized_trigger = Some(normalized);
    }
    if let Some(b) = backend {
        if !matches!(b, "transformers" | "vllm" | "mlx" | "mock") {
            anyhow::bail!("unsupported --backend `{b}`; expected transformers, vllm, mlx, or mock");
        }
    }

    let sock_path = fae_socket_path(x0x_home);
    if sock_path.exists() {
        if let Ok(resp) = send_unix_ipc(&sock_path, &serde_json::json!({ "cmd": "ping" })).await {
            if resp.get("pong").and_then(serde_json::Value::as_bool) == Some(true) {
                return status(x0x_home, format).await;
            }
        }
    }

    let (bin, workdir) = resolve_daemon_binary(x0x_home)?;
    let cfg_path = config
        .map(PathBuf::from)
        .unwrap_or_else(|| fae_config_path(x0x_home));

    let mut args = vec!["--config".to_string(), cfg_path.display().to_string()];
    if let Some(normalized) = normalized_trigger {
        args.push("--trigger".to_string());
        args.push(normalized);
    }
    if let Some(b) = backend {
        args.push("--backend".to_string());
        args.push(b.to_string());
    }

    if foreground {
        let mut cmd = Command::new(&bin);
        cmd.args(&args);
        if workdir.exists() {
            cmd.current_dir(&workdir);
        }
        let exit = cmd
            .status()
            .with_context(|| format!("failed to start {}", bin.display()))?;
        if !exit.success() {
            anyhow::bail!("x0x-fae-daemon exited with {exit}");
        }
        return Ok(());
    }

    let mut cmd = Command::new(&bin);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if workdir.exists() {
        cmd.current_dir(&workdir);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {}", bin.display()))?;

    let mut ready = false;
    for _ in 0..40 {
        if let Some(exit_status) = child
            .try_wait()
            .context("failed to poll x0x-fae-daemon child status")?
        {
            anyhow::bail!("x0x-fae-daemon exited prematurely with {exit_status}");
        }
        if sock_path.exists()
            && matches!(
                send_unix_ipc(&sock_path, &serde_json::json!({ "cmd": "ping" })).await,
                Ok(resp) if resp.get("pong").and_then(serde_json::Value::as_bool) == Some(true)
            )
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        anyhow::bail!(
            "x0x-fae-daemon did not become ready at {} within timeout",
            sock_path.display()
        );
    }

    if matches!(format, OutputFormat::Json) {
        let val = serde_json::json!({
            "started": true,
            "pid": child.id(),
            "socket_path": sock_path.display().to_string(),
            "config_path": cfg_path.display().to_string(),
        });
        print_value(format, &val);
    } else {
        println!(
            "Fae voice sidecar started (pid {}, socket {}).",
            child.id(),
            sock_path.display()
        );
    }
    Ok(())
}

/// `x0x voice stop` — stop the running `x0x-fae-daemon` over its Unix socket.
pub async fn stop(x0x_home: &Path, format: OutputFormat) -> Result<()> {
    let sock_path = fae_socket_path(x0x_home);
    if !sock_path.exists() {
        let out = serde_json::json!({
            "stopped": false,
            "reason": "Fae voice sidecar is not running",
        });
        if matches!(format, OutputFormat::Json) {
            print_value(format, &out);
        } else {
            println!("Fae voice sidecar is not running.");
        }
        return Ok(());
    }
    let resp = send_unix_ipc(&sock_path, &serde_json::json!({ "cmd": "stop" })).await?;
    let pid_path = fae_pid_path(x0x_home);
    if pid_path.exists() {
        let _ = std::fs::remove_file(&pid_path);
    }
    if matches!(format, OutputFormat::Json) {
        print_value(format, &resp);
    } else {
        println!("Stopped Fae voice sidecar.");
    }
    Ok(())
}

/// `x0x voice status` — query running `x0x-fae-daemon` status or report offline state.
pub async fn status(x0x_home: &Path, format: OutputFormat) -> Result<()> {
    let sock_path = fae_socket_path(x0x_home);
    let cfg_path = fae_config_path(x0x_home);
    let lock = read_plugins_lock(&plugins_lock_path(x0x_home)).map_err(|e| anyhow::anyhow!(e))?;
    let installed = lock.plugins.contains_key(FAE_PLUGIN_ID);

    if sock_path.exists() {
        if let Ok(resp) = send_unix_ipc(&sock_path, &serde_json::json!({ "cmd": "status" })).await {
            if matches!(format, OutputFormat::Json) {
                print_value(format, &resp);
            } else {
                let name = resp
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Fae");
                let backend = resp
                    .get("backend")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                let trigger = resp
                    .get("trigger_mode")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("push_to_talk");
                println!(
                    "{name} is running (backend={backend}, trigger={trigger}, socket={})",
                    sock_path.display()
                );
            }
            return Ok(());
        }
    }

    let offline = VoiceOfflineStatus {
        running: false,
        installed,
        socket_path: sock_path.display().to_string(),
        config_path: cfg_path.display().to_string(),
    };
    if matches!(format, OutputFormat::Json) {
        let val = serde_json::to_value(&offline)?;
        print_value(format, &val);
    } else {
        println!(
            "Fae voice sidecar is stopped (installed={}). Start with: x0x voice start",
            offline.installed
        );
    }
    Ok(())
}
