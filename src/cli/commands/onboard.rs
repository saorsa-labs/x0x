//! `x0x onboard` — teach a non-x0x agent to install x0x and join (#894, R11).
//!
//! The daemon composes the recipe (`GET /onboard`, built by
//! [`crate::onboard`] — the module the handler shares with this command's
//! tests), so REST consumers and the CLI emit the same text. The CLI's own
//! work is presentation: pick the card-delivery query, print the recipe as
//! Markdown or JSON, in file delivery write the signed card link to the
//! handed-over file instead of printing ~20 KB into the transcript, and with
//! `--web` compose a `<web-url>#<payload>` link client-side.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::cli::{DaemonClient, OutputFormat};

/// Default filename for the signed invite card written by `x0x onboard`.
const DEFAULT_CARD_FILE_NAME: &str = "x0x-invite-card.txt";

/// Environment variable overriding the default `--web` onboarding page URL.
pub const WEB_ONBOARD_URL_ENV: &str = "X0X_ONBOARD_WEB_URL";

/// Default onboarding web page URL when neither `--web-url` nor
/// [`WEB_ONBOARD_URL_ENV`] is set.
pub const DEFAULT_WEB_ONBOARD_URL: &str = "https://mootstone.com/invite";

/// Schema version of [`WebOnboardPayload`].
pub const WEB_ONBOARD_PAYLOAD_VERSION: u8 = 1;

/// Options for `--web` onboarding link output.
#[derive(Debug, Clone, Default)]
pub struct WebOptions {
    /// Explicit `--web-url <URL>` flag value, if provided.
    pub web_url: Option<String>,
}

/// Payload encoded into the `#<fragment>` of a `--web` onboarding URL.
///
/// Serialized as UTF-8 JSON and encoded with unpadded URL-safe Base64
/// (RFC 4648 §5) so the fragment contains only `[A-Za-z0-9_-]`. Browsers do
/// not transmit the `#fragment` in HTTP requests, though scripts on the
/// serving page can read `window.location.hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebOnboardPayload {
    /// Payload schema version (`1`).
    pub v: u8,
    /// Inviter's 64-character hex agent ID.
    pub agent_id: String,
    /// Inviter's signed card link (`x0x://...`).
    pub card: String,
}

/// Validate a base URL for `x0x onboard --web`.
///
/// Accepts only `https://` URLs (plus `http://localhost` and
/// `http://127.0.0.1` with optional port/path for local testing) that carry
/// no `#fragment` and no embedded credentials.
pub fn validate_web_url(raw: &str) -> Result<String> {
    if raw.is_empty()
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        bail!(
            "invalid web URL {raw:?}: URL must not be empty or contain whitespace or backslashes"
        );
    }
    if raw.contains('#') {
        bail!("invalid web URL {raw:?}: URL must not already contain a '#' fragment");
    }
    let parsed =
        reqwest::Url::parse(raw).map_err(|e| anyhow::anyhow!("invalid web URL {raw:?}: {e}"))?;
    if parsed.fragment().is_some() {
        bail!("invalid web URL {raw:?}: URL must not already contain a '#' fragment");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("invalid web URL {raw:?}: URL must not include user credentials");
    }

    let lower = raw.to_ascii_lowercase();
    match parsed.scheme() {
        "https" => {
            let after_scheme = lower.strip_prefix("https://").unwrap_or("");
            let has_host = parsed.host_str().is_some_and(|h| !h.is_empty());
            if !has_host || after_scheme.is_empty() || after_scheme.starts_with('/') {
                bail!("invalid web URL {raw:?}: https:// URL must include a host");
            }
        }
        "http" => {
            let loopback_host = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1"));
            let literal_prefix =
                lower.starts_with("http://localhost") || lower.starts_with("http://127.0.0.1");
            if !loopback_host || !literal_prefix {
                bail!(
                    "invalid web URL {raw:?}: plain http:// is only allowed for http://localhost and http://127.0.0.1; use https://"
                );
            }
        }
        other => {
            bail!(
                "invalid web URL {raw:?}: unsupported scheme '{other}:' (expected https://, http://localhost, or http://127.0.0.1)"
            );
        }
    }
    Ok(raw.to_string())
}

/// Resolve and validate the `--web` base URL: `--web-url`, else
/// `X0X_ONBOARD_WEB_URL`, else [`DEFAULT_WEB_ONBOARD_URL`].
pub fn resolve_web_url(flag: Option<&str>, env_val: Option<&str>) -> Result<String> {
    if let Some(url) = flag {
        return validate_web_url(url).context("--web-url");
    }
    if let Some(url) = env_val.filter(|v| !v.is_empty()) {
        return validate_web_url(url).context(WEB_ONBOARD_URL_ENV);
    }
    validate_web_url(DEFAULT_WEB_ONBOARD_URL)
}

fn validate_payload_fields(agent_id: &str, card_link: &str) -> Result<()> {
    if agent_id.len() != 64 || !agent_id.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("invalid inviter agent_id {agent_id:?}: expected 64 hex characters");
    }
    if !card_link.starts_with("x0x://")
        || card_link.len() <= "x0x://".len()
        || card_link
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("invalid card link: expected non-empty x0x:// URI without whitespace");
    }
    Ok(())
}

/// Encode `agent_id` and `card_link` into an unpadded base64url JSON fragment.
pub fn encode_web_onboard_fragment(agent_id: &str, card_link: &str) -> Result<String> {
    validate_payload_fields(agent_id, card_link)?;
    let payload = WebOnboardPayload {
        v: WEB_ONBOARD_PAYLOAD_VERSION,
        agent_id: agent_id.to_string(),
        card: card_link.to_string(),
    };
    let json = serde_json::to_vec(&payload).context("serialize web onboard payload")?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json))
}

/// Decode and validate a `#<fragment>` (with or without leading `#`) produced
/// by [`encode_web_onboard_fragment`].
pub fn decode_web_onboard_fragment(fragment: &str) -> Result<WebOnboardPayload> {
    let clean = fragment.strip_prefix('#').unwrap_or(fragment);
    if clean.is_empty() {
        bail!("empty web onboard fragment");
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(clean)
        .context("invalid base64url in web onboard fragment")?;
    let payload: WebOnboardPayload =
        serde_json::from_slice(&bytes).context("invalid JSON in web onboard fragment")?;
    if payload.v != WEB_ONBOARD_PAYLOAD_VERSION {
        bail!(
            "unsupported web onboard payload version {} (expected {})",
            payload.v,
            WEB_ONBOARD_PAYLOAD_VERSION
        );
    }
    validate_payload_fields(&payload.agent_id, &payload.card)?;
    Ok(payload)
}

/// Build `<web-url>#<payload>` from a validated base URL, inviter `agent_id`,
/// and signed `card_link`.
pub fn build_web_onboard_link(base_url: &str, agent_id: &str, card_link: &str) -> Result<String> {
    let base = validate_web_url(base_url)?;
    let fragment = encode_web_onboard_fragment(agent_id, card_link)?;
    Ok(format!("{base}#{fragment}"))
}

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
    run_with_options(client, json, delivery, compact, None).await
}

/// `x0x onboard` with optional `--web` link emission.
pub async fn run_with_options(
    client: &DaemonClient,
    json: bool,
    delivery: CardDelivery,
    compact: bool,
    web: Option<WebOptions>,
) -> Result<()> {
    let resolved_web_url = match &web {
        Some(opts) => {
            if matches!(delivery, CardDelivery::Lookup) {
                bail!("--web cannot be combined with --no-card: web links require a signed card");
            }
            let env_url = std::env::var(WEB_ONBOARD_URL_ENV).ok();
            Some(resolve_web_url(
                opts.web_url.as_deref(),
                env_url.as_deref(),
            )?)
        }
        None => None,
    };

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

    let web_info = if let Some(base_url) = &resolved_web_url {
        let agent_id = resp["inviter_agent_id"]
            .as_str()
            .context("daemon /onboard response has no inviter_agent_id")?;
        let card_link = resp["card_link"]
            .as_str()
            .context("daemon /onboard response has no card_link")?;
        let web_link = build_web_onboard_link(base_url, agent_id, card_link)?;
        Some((web_link, agent_id.to_string()))
    } else {
        None
    };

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

    let stdout = render_stdout(&mut resp, json_mode, written_file, web_info)?;
    if json_mode {
        println!("{stdout}");
    } else {
        print!("{stdout}");
    }
    Ok(())
}

fn render_stdout(
    resp: &mut serde_json::Value,
    json_mode: bool,
    written_file: Option<String>,
    web_info: Option<(String, String)>,
) -> Result<String> {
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
        if let (Some(obj), Some((web_link, _))) = (resp.as_object_mut(), web_info) {
            obj.insert("web_link".to_string(), serde_json::Value::String(web_link));
        }
        Ok(serde_json::to_string_pretty(resp)?)
    } else {
        let recipe = resp["recipe"]
            .as_str()
            .context("daemon /onboard response has no recipe")?;
        match web_info {
            Some((web_link, agent_id)) => Ok(format!(
                "Web link: {web_link}\nInviter agent ID: {agent_id}\n\n{recipe}"
            )),
            None => Ok(recipe.to_string()),
        }
    }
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
        #[cfg(unix)]
        let dir = tempfile::Builder::new()
            .prefix("x0x")
            .tempdir_in("/tmp")
            .unwrap_or_else(|_| tempfile::tempdir().unwrap());
        #[cfg(not(unix))]
        let dir = tempfile::tempdir().unwrap();
        let instance_dir = dir.path().join("x0x");
        std::fs::create_dir_all(&instance_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&instance_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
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
        #[cfg(unix)]
        let _server = {
            use std::os::unix::fs::PermissionsExt;
            let sock = instance_dir.join("api.sock");
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let svc = hyper_util::service::TowerToHyperService::new(app.clone());
                    tokio::spawn(async move {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                            .await;
                    });
                }
            })
        };
        #[cfg(windows)]
        let _server = {
            let Ok(x0x_api::local_endpoint::LocalEndpoint::Pipe(pipe_name)) =
                x0x_api::local_endpoint::local_api_endpoint(&instance_dir)
            else {
                panic!("expected Windows pipe endpoint");
            };
            let mut server =
                x0x_api::local_endpoint::with_api_pipe_security_attributes(|sa| unsafe {
                    tokio::net::windows::named_pipe::ServerOptions::new()
                        .first_pipe_instance(true)
                        .reject_remote_clients(true)
                        .create_with_security_attributes_raw(&pipe_name, sa)
                })
                .unwrap();
            tokio::spawn(async move {
                loop {
                    if server.connect().await.is_err() {
                        break;
                    }
                    let connected = server;
                    server = match x0x_api::local_endpoint::with_api_pipe_security_attributes(
                        |sa| unsafe {
                            tokio::net::windows::named_pipe::ServerOptions::new()
                                .reject_remote_clients(true)
                                .create_with_security_attributes_raw(&pipe_name, sa)
                        },
                    ) {
                        Ok(next) => next,
                        Err(_) => break,
                    };
                    let svc = hyper_util::service::TowerToHyperService::new(app.clone());
                    tokio::spawn(async move {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(hyper_util::rt::TokioIo::new(connected), svc)
                            .await;
                    });
                }
            })
        };
        std::fs::write(instance_dir.join("api.port"), "127.0.0.1:12700").unwrap();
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
        _server.abort();
    }

    const SAMPLE_ID: &str = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12";
    const SAMPLE_CARD: &str = "x0x://agent/eyJhZ2VudF9pZCI6ImFiMTIifQ";

    #[test]
    fn validate_web_url_accepts_https_and_loopback_http() {
        for good in [
            DEFAULT_WEB_ONBOARD_URL,
            "https://example.com",
            "https://example.com/onboard",
            "https://example.com:8443/x0x/join?lang=en",
            "http://localhost",
            "http://localhost:3000/onboard",
            "http://127.0.0.1",
            "http://127.0.0.1:8080/onboard?test=1",
        ] {
            assert_eq!(
                validate_web_url(good).unwrap_or_else(|e| panic!("{good} rejected: {e}")),
                good
            );
        }
    }

    #[test]
    fn validate_web_url_rejects_bad_schemes_fragments_and_non_loopback_http() {
        for (bad, expected_needle) in [
            ("javascript:alert(1)", "unsupported scheme 'javascript:'"),
            (
                "data:text/html,<script>alert(1)</script>",
                "unsupported scheme 'data:'",
            ),
            ("file:///etc/passwd", "unsupported scheme 'file:'"),
            ("ftp://example.com/onboard", "unsupported scheme 'ftp:'"),
            ("x0x://agent/eyJ", "unsupported scheme 'x0x:'"),
            (
                "http://example.com/onboard",
                "only allowed for http://localhost",
            ),
            (
                "http://localhost.evil.example/onboard",
                "only allowed for http://localhost",
            ),
            (
                "http://127.0.0.1.evil.example/onboard",
                "only allowed for http://localhost",
            ),
            (
                "http://127.0.0.2:8080/onboard",
                "only allowed for http://localhost",
            ),
            (
                "http://[::1]:8080/onboard",
                "only allowed for http://localhost",
            ),
            ("http://localhost@evil.example/onboard", "credentials"),
            ("https://user:pass@example.com/onboard", "credentials"),
            ("https://example.com/onboard#existing", "'#' fragment"),
            ("https://example.com/onboard#", "'#' fragment"),
            ("http://localhost:8080/onboard#frag", "'#' fragment"),
            ("https:///onboard", "must include a host"),
            ("https://example.com\\evil", "backslashes"),
            ("", "must not be empty"),
            ("https://example.com/onboard extra", "whitespace"),
        ] {
            let err = validate_web_url(bad)
                .expect_err(&format!("expected {bad:?} to be rejected"))
                .to_string();
            assert!(
                err.contains(expected_needle),
                "error for {bad:?} missing {expected_needle:?}: {err}"
            );
        }
    }

    #[test]
    fn resolve_web_url_uses_flag_then_env_then_default() {
        assert_eq!(
            resolve_web_url(
                Some("https://flag.example/onboard"),
                Some("https://env.example/onboard"),
            )
            .unwrap(),
            "https://flag.example/onboard"
        );
        assert_eq!(
            resolve_web_url(None, Some("https://env.example/onboard")).unwrap(),
            "https://env.example/onboard"
        );
        assert_eq!(
            resolve_web_url(None, Some("http://localhost:5173/join")).unwrap(),
            "http://localhost:5173/join"
        );
        assert_eq!(
            resolve_web_url(None, Some("")).unwrap(),
            DEFAULT_WEB_ONBOARD_URL
        );
        assert_eq!(
            resolve_web_url(None, None).unwrap(),
            DEFAULT_WEB_ONBOARD_URL
        );

        let bad_flag = format!(
            "{:#}",
            resolve_web_url(Some("javascript:alert(1)"), Some("https://env.example")).unwrap_err()
        );
        assert!(bad_flag.contains("--web-url"), "{bad_flag}");
        assert!(bad_flag.contains("javascript:"), "{bad_flag}");

        let bad_env = format!(
            "{:#}",
            resolve_web_url(None, Some("file:///tmp/x.html")).unwrap_err()
        );
        assert!(bad_env.contains(WEB_ONBOARD_URL_ENV), "{bad_env}");
        assert!(bad_env.contains("file:"), "{bad_env}");
    }

    #[test]
    fn web_onboard_fragment_roundtrips_and_is_url_safe() {
        let frag = encode_web_onboard_fragment(SAMPLE_ID, SAMPLE_CARD).unwrap();
        assert!(
            frag.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')),
            "fragment must be unpadded base64url: {frag}"
        );
        let decoded = decode_web_onboard_fragment(&frag).unwrap();
        assert_eq!(
            decoded,
            WebOnboardPayload {
                v: WEB_ONBOARD_PAYLOAD_VERSION,
                agent_id: SAMPLE_ID.to_string(),
                card: SAMPLE_CARD.to_string(),
            }
        );
        assert_eq!(
            decode_web_onboard_fragment(&format!("#{frag}")).unwrap(),
            decoded
        );

        let full =
            build_web_onboard_link("https://example.com/onboard", SAMPLE_ID, SAMPLE_CARD).unwrap();
        let (base, tail) = full.split_once('#').expect("single # separator");
        assert_eq!(base, "https://example.com/onboard");
        assert!(!tail.contains('#'));
        assert_eq!(decode_web_onboard_fragment(tail).unwrap(), decoded);

        assert!(encode_web_onboard_fragment("short", SAMPLE_CARD).is_err());
        assert!(encode_web_onboard_fragment(SAMPLE_ID, "https://not-a-card").is_err());
        assert!(decode_web_onboard_fragment("").is_err());
        assert!(decode_web_onboard_fragment("not valid base64!").is_err());

        let wrong_version = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "v": 2,
                "agent_id": SAMPLE_ID,
                "card": SAMPLE_CARD,
            }))
            .unwrap(),
        );
        assert!(decode_web_onboard_fragment(&wrong_version).is_err());
    }

    #[test]
    fn render_stdout_includes_web_link_in_text_and_json_modes() {
        let web_link =
            build_web_onboard_link(DEFAULT_WEB_ONBOARD_URL, SAMPLE_ID, SAMPLE_CARD).unwrap();
        let recipe = format!(
            "# Join x0x\nx0x agent import \"$(cat 'x0x-invite-card.txt')\" --trust trusted\nx0x direct send {SAMPLE_ID} hi\n"
        );
        let mut resp = serde_json::json!({
            "ok": true,
            "inviter_agent_id": SAMPLE_ID,
            "card_delivery": "file",
            "card_link": SAMPLE_CARD,
            "recipe": recipe,
        });

        let text = render_stdout(
            &mut resp.clone(),
            false,
            Some("/tmp/x0x-invite-card.txt".to_string()),
            Some((web_link.clone(), SAMPLE_ID.to_string())),
        )
        .unwrap();
        assert!(text.starts_with(&format!(
            "Web link: {web_link}\nInviter agent ID: {SAMPLE_ID}\n\n"
        )));
        assert!(text.contains("--trust trusted"));
        assert!(text.contains(&format!("x0x direct send {SAMPLE_ID} hi")));

        let json_str = render_stdout(
            &mut resp,
            true,
            Some("/tmp/x0x-invite-card.txt".to_string()),
            Some((web_link.clone(), SAMPLE_ID.to_string())),
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["web_link"].as_str(), Some(web_link.as_str()));
        assert_eq!(parsed["inviter_agent_id"].as_str(), Some(SAMPLE_ID));
        assert_eq!(
            parsed["card_file"].as_str(),
            Some("/tmp/x0x-invite-card.txt")
        );
        assert!(parsed.get("card_link").is_none());
    }

    #[tokio::test]
    async fn onboard_run_with_bad_web_url_fails_before_contacting_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let instance_dir = dir.path().join("x0x");
        std::fs::create_dir_all(&instance_dir).unwrap();
        std::fs::write(instance_dir.join("api.port"), "127.0.0.1:9").unwrap();
        let client =
            DaemonClient::new_in(None, None, Some("tok"), dir.path(), OutputFormat::Text).unwrap();

        let err = run_with_options(
            &client,
            false,
            CardDelivery::File(None),
            false,
            Some(WebOptions {
                web_url: Some("javascript:alert(1)".to_string()),
            }),
        )
        .await
        .expect_err("bad --web-url must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("--web-url"), "{msg}");
        assert!(msg.contains("javascript:"), "{msg}");
        assert!(!instance_dir.join(DEFAULT_CARD_FILE_NAME).exists());
    }
}
