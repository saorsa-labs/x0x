//! `x0x onboard` — teach a non-x0x agent to install x0x and join (#894, R11).
//!
//! The daemon composes the recipe (`GET /onboard`, built by
//! [`crate::onboard`] — the module the handler shares with this command's
//! tests), so REST consumers and the CLI emit the same text. The CLI's own
//! work is presentation: pick the card-delivery query, print the recipe as
//! Markdown or JSON, and in file delivery write the signed card link to the
//! handed-over file instead of printing ~20 KB into the transcript.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};

use crate::cli::{DaemonClient, OutputFormat};

/// Default filename for the signed invite card written by `x0x onboard`.
const DEFAULT_CARD_FILE_NAME: &str = "x0x-invite-card.txt";

/// How the inviter's signed card reaches the new agent.
pub enum CardDelivery {
    /// Write the card link to this file (or `<data_dir>/x0x-invite-card.txt`
    /// when `None`); the recipe imports it by file name.
    File(Option<PathBuf>),
    /// Embed the card link in the recipe (`--inline-card`).
    Inline,
    /// No card: the new agent looks the inviter up by id (`--no-card`).
    Lookup,
}

/// Resolve the default card output path in the instance's data directory.
pub(crate) fn default_card_file_path(client: &DaemonClient) -> Result<PathBuf> {
    let dir = match client.instance_dir() {
        Some(dir) => dir.to_path_buf(),
        None => dirs::data_dir()
            .context("cannot determine data directory")?
            .join("x0x"),
    };
    Ok(dir.join(DEFAULT_CARD_FILE_NAME))
}

/// `x0x onboard` — GET /onboard, print the install-and-join recipe.
pub async fn run(
    client: &DaemonClient,
    json: bool,
    delivery: CardDelivery,
    compact: bool,
) -> Result<()> {
    client.ensure_running().await?;
    let (mode, file_path) = match &delivery {
        CardDelivery::File(Some(path)) => ("file", Some(path.clone())),
        CardDelivery::File(None) => ("file", Some(default_card_file_path(client)?)),
        CardDelivery::Inline => ("inline", None),
        CardDelivery::Lookup => ("lookup", None),
    };
    let mut path = format!("/onboard?card={mode}");
    if let Some(p) = &file_path {
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .context("--card-file must name a file")?;
        // Mirrors the daemon's own check so the refusal happens here,
        // with the flag named, instead of as a bare HTTP 400.
        if let Err(e) = x0x_api::onboard::validate_card_file_name(name) {
            bail!("--card-file: {e}");
        }
        path.push_str(&format!("&card_file={name}"));
    }
    if compact {
        path.push_str("&compact=true");
    }
    let mut resp = client.get(&path).await?;
    if resp["ok"].as_bool() != Some(true) {
        bail!("daemon refused /onboard: {resp}");
    }

    let json_mode = json || matches!(client.format(), OutputFormat::Json);
    let mut written_file = None;
    if let (Some(file_path), Some(link)) = (&file_path, resp["card_link"].as_str()) {
        if let Some(parent) = file_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
        std::fs::write(file_path, format!("{link}\n"))
            .with_context(|| format!("failed to write card to {}", file_path.display()))?;
        let shown = std::fs::canonicalize(file_path).unwrap_or_else(|_| file_path.clone());
        if !json_mode {
            eprintln!(
                "Wrote your signed card to {} — send this file to the new agent with the recipe.",
                shown.display()
            );
            eprintln!("{}", super::identity::card_link_reveal_note(link));
        }
        written_file = Some(shown.display().to_string());
    } else if mode == "file" {
        bail!("daemon /onboard response has no card_link");
    } else if mode == "inline" && !json_mode {
        if let Some(link) = resp["card_link"].as_str() {
            eprintln!("{}", super::identity::card_link_reveal_note(link));
        }
    }

    if json_mode {
        // The ~20 KB link lives in the written file; keep the JSON output
        // paste-sized, exactly like the Markdown recipe.
        if written_file.is_some() {
            if let Some(obj) = resp.as_object_mut() {
                obj.remove("card_link");
            }
        }
        if let (Some(obj), Some(written)) = (resp.as_object_mut(), written_file) {
            obj.insert("card_file".to_string(), serde_json::Value::String(written));
        }
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        let recipe = resp["recipe"]
            .as_str()
            .context("daemon /onboard response has no recipe")?;
        print!("{recipe}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_card_file_path_uses_instance_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let instance_dir = dir.path().join("x0x-alice");
        std::fs::create_dir_all(&instance_dir).unwrap();
        std::fs::write(instance_dir.join("api.port"), "127.0.0.1:12700").unwrap();
        let client = DaemonClient::new_in(
            Some("alice"),
            None,
            Some("tok"),
            dir.path(),
            OutputFormat::Text,
        )
        .unwrap();
        assert_eq!(
            default_card_file_path(&client).unwrap(),
            instance_dir.join(DEFAULT_CARD_FILE_NAME)
        );
    }

    #[tokio::test]
    async fn onboard_run_writes_card_into_instance_data_dir_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let instance_dir = dir.path().join("x0x");
        std::fs::create_dir_all(&instance_dir).unwrap();
        let captured = std::sync::Arc::new(tokio::sync::Mutex::new(None::<String>));
        let cap = std::sync::Arc::clone(&captured);
        let body = serde_json::json!({
            "ok": true,
            "card_link": "x0x://agent/eyJhZ2VudF9pZCI6ImFiMTIifQ",
            "recipe": "# Join\n",
        })
        .to_string();
        let app =
            axum::Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
                let cap = std::sync::Arc::clone(&cap);
                let body = body.clone();
                async move {
                    if req.uri().path() != "/health" {
                        *cap.lock().await = Some(req.uri().to_string());
                    }
                    axum::http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(body))
                        .unwrap()
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .with_graceful_shutdown(async {
                    rx.await.ok();
                })
                .await
                .ok();
        });
        std::fs::write(instance_dir.join("api.port"), addr.to_string()).unwrap();
        let client =
            DaemonClient::new_in(None, None, Some("tok"), dir.path(), OutputFormat::Text).unwrap();

        run(&client, false, CardDelivery::File(None), false)
            .await
            .expect("onboard run");

        let expected = instance_dir.join(DEFAULT_CARD_FILE_NAME);
        assert!(expected.is_file(), "card must be written to data dir");
        assert_eq!(
            std::fs::read_to_string(&expected).unwrap().trim(),
            "x0x://agent/eyJhZ2VudF9pZCI6ImFiMTIifQ"
        );
        let uri = captured.lock().await.clone().expect("request captured");
        assert_eq!(uri, "/onboard?card=file&card_file=x0x-invite-card.txt");
        drop(tx);
    }
}
