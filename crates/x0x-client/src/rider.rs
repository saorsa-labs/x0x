use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use x0x_identity::identity::AgentKeypair;
use x0x_identity::rider::sign_rider_delegation_v2;

use crate::daemon::{build_http_client, DaemonClient};

const REFRESH_LEAD_SECS: u64 = 7 * 86_400;
const DEFAULT_TTL_DAYS: u64 = 30;
pub const STREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const STREAM_READ_TIMEOUT: Duration = Duration::from_secs(45);

/// Structured error returned when opening `GET /rider/events`.
#[derive(Debug)]
pub enum EventStreamError {
    HttpStatus { status: u16, body: String },
    Transport(anyhow::Error),
}

impl std::fmt::Display for EventStreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HttpStatus { status, body } => {
                write!(f, "GET /rider/events returned {status}: {body}")
            }
            Self::Transport(err) => std::fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for EventStreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::HttpStatus { .. } => None,
            Self::Transport(err) => Some(err.root_cause()),
        }
    }
}

/// Structured HTTP status error returned by [`RiderClient::get_json`] and
/// [`RiderClient::post_json`], preserving the existing Display wording while
/// letting callers inspect exact HTTP status codes (e.g. 401/403).
#[derive(Debug, Clone)]
pub struct RiderHttpStatusError {
    pub method: &'static str,
    pub path: String,
    pub status: u16,
    pub status_display: String,
    pub error: String,
}

impl std::fmt::Display for RiderHttpStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} returned {}: {}",
            self.method, self.path, self.status_display, self.error
        )
    }
}

impl std::error::Error for RiderHttpStatusError {}

/// Cloneable connector for `GET /rider/events` using a dedicated streaming
/// client without a total request timeout.
#[derive(Clone)]
pub struct RiderStreamConnector {
    stream_http: reqwest::Client,
    base_url: String,
    token: String,
}

impl std::fmt::Debug for RiderStreamConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RiderStreamConnector")
            .field("stream_http", &self.stream_http)
            .field("base_url", &self.base_url)
            .field("token", &"<hidden>")
            .finish()
    }
}

impl RiderStreamConnector {
    /// Open `GET /rider/events` optionally resuming from `after_id`.
    pub async fn connect(
        &self,
        after_id: Option<u64>,
    ) -> std::result::Result<reqwest::Response, EventStreamError> {
        let mut url = format!("{}/rider/events", self.base_url);
        if let Some(after) = after_id {
            url.push_str(&format!("?after_id={after}"));
        }
        let mut req = self
            .stream_http
            .get(url)
            .header("Accept", "text/event-stream")
            .bearer_auth(&self.token);
        if let Some(after) = after_id {
            req = req.header("Last-Event-ID", after.to_string());
        }
        let resp = req
            .send()
            .await
            .context("GET /rider/events failed")
            .map_err(EventStreamError::Transport)?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(EventStreamError::HttpStatus { status, body });
        }
        Ok(resp)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessLocalState {
    pub label: String,
    pub sub_agent_id: String,
    pub daemon_agent_id: String,
    pub group_id: String,
    pub token_id: u64,
    pub family_id: u64,
    pub refresh_seq: u64,
    pub expires_at_unix: u64,
    #[serde(default)]
    pub max_refresh_until: Option<u64>,
    pub groups: Vec<String>,
    pub scopes: Vec<String>,
    pub bin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin_path: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn validate_label(label: &str) -> Result<()> {
    if label.is_empty()
        || label.len() > 32
        || label == "all"
        || !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        bail!(
            "invalid harness label {label:?}: use 1..=32 lowercase ASCII alphanumeric, '-', or '_' chars (not 'all')"
        );
    }
    Ok(())
}

/// Resolve the local x0x data directory without reading `api-token`.
pub fn resolve_data_dir(instance: Option<&str>) -> Result<PathBuf> {
    if let Ok(home) = std::env::var("X0X_HOME") {
        if !home.is_empty() {
            return Ok(PathBuf::from(home));
        }
    }
    let base = dirs::data_dir().context("cannot determine x0x data directory")?;
    let dir_name = match instance {
        Some(n) => format!("x0x-{n}"),
        None => "x0x".to_string(),
    };
    Ok(base.join(dir_name))
}

/// Resolve daemon base URL for rider-only commands without reading `api-token`.
pub fn resolve_daemon_base_url(
    instance: Option<&str>,
    api_override: Option<&str>,
) -> Result<String> {
    let data_dir = dirs::data_dir().context("cannot determine data directory")?;
    DaemonClient::resolve_base_url(instance, api_override, &data_dir)
}

pub fn harness_dir(data_dir: &Path, label: &str) -> PathBuf {
    data_dir.join("harnesses").join(label)
}

pub fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn load_local_state(data_dir: &Path, label: &str) -> Result<HarnessLocalState> {
    let path = harness_dir(data_dir, label).join("state.json");
    let raw = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "harness {label:?} is not enrolled (missing {})",
            path.display()
        )
    })?;
    serde_json::from_str(&raw).context("failed to parse harness state.json")
}

pub fn save_local_state(data_dir: &Path, state: &HarnessLocalState) -> Result<()> {
    let path = harness_dir(data_dir, &state.label).join("state.json");
    let bytes = serde_json::to_vec_pretty(state)?;
    write_secret_file(&path, &bytes)
}

pub fn load_rider_token(data_dir: &Path, label: &str) -> Result<String> {
    let path = harness_dir(data_dir, label).join("rider.token");
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("missing rider token for {label:?} ({})", path.display()))?;
    let tok = raw.trim().to_string();
    if tok.is_empty() {
        bail!("rider token for {label:?} is empty");
    }
    Ok(tok)
}

pub fn save_rider_token(data_dir: &Path, label: &str, token: &str) -> Result<()> {
    let path = harness_dir(data_dir, label).join("rider.token");
    write_secret_file(&path, format!("{token}\n").as_bytes())
}

pub fn load_or_generate_keypair(data_dir: &Path, label: &str) -> Result<AgentKeypair> {
    let path = harness_dir(data_dir, label).join("agent.key");
    if path.exists() {
        let bytes = std::fs::read(&path)?;
        return x0x_identity::storage::deserialize_agent_keypair(&bytes)
            .context("failed to deserialize harness agent.key");
    }
    let kp = AgentKeypair::generate().context("failed to generate ML-DSA-65 harness keypair")?;
    let bytes = x0x_identity::storage::serialize_agent_keypair(&kp)
        .context("failed to serialize harness agent.key")?;
    write_secret_file(&path, &bytes)?;
    Ok(kp)
}

/// Opaque token/refresh generation snapshot used to coordinate single-flight
/// 401 recovery across concurrent tasks sharing a [`RiderClient`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiderAuthSnapshot {
    token_generation: u64,
    refresh_attempt_epoch: u64,
}

/// Outcome of recovering from an HTTP 401 for a request issued under a prior
/// [`RiderAuthSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRecoveryAction {
    /// A newer token is now loaded (rotated on disk, reloaded by a concurrent
    /// call, or already refreshed by a sibling task); retry without refreshing.
    Reloaded,
    /// This caller performed `refresh_now()` once and loaded a fresh token.
    Refreshed,
}

/// Rider-only HTTP client that holds ONLY the rider's own bearer token and
/// never touches the owner's `api-token`.
pub struct RiderClient {
    http: reqwest::Client,
    stream_http: reqwest::Client,
    base_url: String,
    data_dir: PathBuf,
    label: String,
    token: String,
    token_generation: u64,
    refresh_attempt_epoch: u64,
    last_refresh_error: Option<String>,
    pub state: HarnessLocalState,
}

impl std::fmt::Debug for RiderClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RiderClient")
            .field("http", &self.http)
            .field("stream_http", &self.stream_http)
            .field("base_url", &self.base_url)
            .field("data_dir", &self.data_dir)
            .field("label", &self.label)
            .field("token", &"<hidden>")
            .field("state", &self.state)
            .finish()
    }
}

impl RiderClient {
    pub fn open(instance: Option<&str>, api_override: Option<&str>, label: &str) -> Result<Self> {
        validate_label(label)?;
        let data_dir = resolve_data_dir(instance)?;
        let base_url = resolve_daemon_base_url(instance, api_override)?;
        Self::open_in(data_dir, base_url, label)
    }

    pub fn open_in(data_dir: PathBuf, base_url: String, label: &str) -> Result<Self> {
        validate_label(label)?;
        let state = load_local_state(&data_dir, label)?;
        let token = load_rider_token(&data_dir, label)?;
        let http = build_http_client(
            &base_url,
            reqwest::Client::builder().timeout(Duration::from_secs(30)),
        )?;
        let stream_http = build_http_client(
            &base_url,
            reqwest::Client::builder()
                .connect_timeout(STREAM_CONNECT_TIMEOUT)
                .read_timeout(STREAM_READ_TIMEOUT),
        )?;
        Ok(Self {
            http,
            stream_http,
            base_url,
            data_dir,
            label: label.to_string(),
            token,
            token_generation: 0,
            refresh_attempt_epoch: 0,
            last_refresh_error: None,
            state,
        })
    }

    /// Snapshot of the current in-memory token and refresh generations, used
    /// to coordinate single-flight 401 recovery across concurrent tasks.
    pub fn auth_snapshot(&self) -> RiderAuthSnapshot {
        RiderAuthSnapshot {
            token_generation: self.token_generation,
            refresh_attempt_epoch: self.refresh_attempt_epoch,
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    /// Reload the latest persisted rider token and state from disk so long-lived
    /// callers (like `x0x mcp`) never present a token rotated by another process.
    pub fn reload_from_disk(&mut self) -> Result<()> {
        let state = load_local_state(&self.data_dir, &self.label)?;
        let token = load_rider_token(&self.data_dir, &self.label)?;
        let changed = token != self.token;
        self.state = state;
        self.token = token;
        if changed {
            self.token_generation = self.token_generation.wrapping_add(1);
            self.last_refresh_error = None;
        }
        Ok(())
    }

    /// Reload persisted rider state and bearer token from disk, returning `true`
    /// if the bearer token value changed.
    pub fn reload_from_disk_if_changed(&mut self) -> Result<bool> {
        let prev_token = self.token.clone();
        self.reload_from_disk()?;
        Ok(self.token != prev_token)
    }

    /// Transparently rotate the rider token via PoP when within `REFRESH_LEAD_SECS`
    /// of expiry. Silent on success so healthy riders never interrupt the user.
    pub async fn maybe_auto_refresh(&mut self) -> Result<()> {
        let _ = self.reload_from_disk();
        let now = unix_now_secs();
        if now.saturating_add(REFRESH_LEAD_SECS) < self.state.expires_at_unix {
            return Ok(());
        }
        if let Err(e) = self.refresh_now().await {
            tracing::warn!(harness = %self.label, "proactive rider refresh skipped: {e}");
        }
        Ok(())
    }

    /// Perform an explicit ML-DSA-65 proof-of-possession token rotation,
    /// serialized across concurrent hook/MCP processes via an advisory file lock.
    pub async fn refresh_now(&mut self) -> Result<serde_json::Value> {
        let res = self.refresh_now_inner().await;
        self.refresh_attempt_epoch = self.refresh_attempt_epoch.wrapping_add(1);
        match &res {
            Ok(_) => self.last_refresh_error = None,
            Err(err) => self.last_refresh_error = Some(err.to_string()),
        }
        res
    }

    /// Recover from an HTTP 401 observed for a request issued under
    /// `failed_snapshot`, ensuring at most one `refresh_now()` runs per
    /// token-staleness episode across concurrent tasks sharing this client.
    pub async fn recover_from_401(
        &mut self,
        failed_snapshot: RiderAuthSnapshot,
    ) -> Result<AuthRecoveryAction> {
        self.reload_from_disk()
            .map_err(|e| anyhow::anyhow!("token reload failed: {e}"))?;
        if self.token_generation != failed_snapshot.token_generation {
            return Ok(AuthRecoveryAction::Reloaded);
        }
        if self.refresh_attempt_epoch != failed_snapshot.refresh_attempt_epoch {
            let reason = self
                .last_refresh_error
                .as_deref()
                .unwrap_or("concurrent token refresh failed");
            bail!("token refresh failed: {reason}");
        }
        self.refresh_now()
            .await
            .map_err(|e| anyhow::anyhow!("token refresh failed: {e}"))?;
        Ok(AuthRecoveryAction::Refreshed)
    }

    async fn refresh_now_inner(&mut self) -> Result<serde_json::Value> {
        let lock_path = harness_dir(&self.data_dir, &self.label).join("refresh.lock");
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .context("open refresh.lock")?;
        lock_file.lock().context("acquire exclusive refresh.lock")?;

        let prev_token_id = self.state.token_id;
        self.reload_from_disk()?;
        if self.state.token_id != prev_token_id
            && unix_now_secs().saturating_add(REFRESH_LEAD_SECS) < self.state.expires_at_unix
        {
            let _ = lock_file.unlock();
            return Ok(serde_json::json!({
                "ok": true,
                "token_id": self.state.token_id,
                "refresh_seq": self.state.refresh_seq,
                "already_rotated": true,
            }));
        }

        let kp = load_or_generate_keypair(&self.data_dir, &self.label)?;
        let now = unix_now_secs();
        let ttl_secs = DEFAULT_TTL_DAYS * 86_400;
        let next_seq = self.state.refresh_seq.saturating_add(1);
        let not_after = now.saturating_add(ttl_secs);
        let (payload_b64, signature) = sign_rider_delegation_v2(
            &kp,
            &self.state.daemon_agent_id,
            &self.state.groups,
            &self.state.scopes,
            self.state.family_id,
            self.state.token_id,
            next_seq,
            not_after,
        )
        .map_err(|e| anyhow::anyhow!("sign v2 delegation failed: {e}"))?;

        let body = serde_json::json!({
            "groups": self.state.groups,
            "scopes": self.state.scopes,
            "ttl_secs": ttl_secs,
            "delegation": {
                "payload_b64": payload_b64,
                "signature": signature,
            }
        });
        let resp = self
            .http
            .post(format!("{}/rider/refresh", self.base_url))
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .context("POST /rider/refresh failed");
        let resp = match resp {
            Ok(r) => r,
            Err(e) => {
                let _ = lock_file.unlock();
                return Err(e);
            }
        };
        let status = resp.status();
        let val: serde_json::Value = resp.json().await.unwrap_or_default();
        if !status.is_success() {
            let _ = lock_file.unlock();
            let reason = val["reason"].as_str().unwrap_or("");
            let err = val["error"].as_str().unwrap_or("refresh rejected");
            if reason == "refresh_vetoed" {
                bail!("auto-refresh paused by peer anomaly veto ({err}); owner can inspect or clear vetoes");
            }
            if reason == "refresh_envelope_exhausted" {
                bail!(
                    "refresh envelope exhausted ({err}); run `x0x harness renew {}`",
                    self.label
                );
            }
            if reason == "token_reuse_revoked" {
                bail!(
                    "rider token family revoked after superseded token reuse (for example, a dropped refresh response or stolen bearer) ({err}); run `x0x harness renew {}`",
                    self.label
                );
            }
            bail!("POST /rider/refresh returned {status}: {err}");
        }
        let new_token = val["token"]
            .as_str()
            .context("refresh response missing token")?
            .to_string();
        save_rider_token(&self.data_dir, &self.label, &new_token)?;
        self.token = new_token;
        self.token_generation = self.token_generation.wrapping_add(1);
        self.state.token_id = val["token_id"].as_u64().unwrap_or(self.state.token_id);
        self.state.family_id = val["family_id"].as_u64().unwrap_or(self.state.family_id);
        self.state.refresh_seq = val["refresh_seq"].as_u64().unwrap_or(next_seq);
        self.state.expires_at_unix = val["expires_at_unix"]
            .as_u64()
            .unwrap_or(self.state.expires_at_unix);
        if let Some(cap) = val["max_refresh_until"].as_u64() {
            self.state.max_refresh_until = Some(cap);
        }
        save_local_state(&self.data_dir, &self.state)?;
        let _ = lock_file.unlock();
        Ok(val)
    }

    pub async fn get_json(&mut self, path: &str) -> Result<serde_json::Value> {
        self.maybe_auto_refresh().await?;
        let resp = self
            .http
            .get(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await?;
        let status = resp.status();
        let val: serde_json::Value = resp.json().await.unwrap_or_default();
        if !status.is_success() {
            let err = val["error"]
                .as_str()
                .unwrap_or("request failed")
                .to_string();
            return Err(RiderHttpStatusError {
                method: "GET",
                path: path.to_string(),
                status: status.as_u16(),
                status_display: status.to_string(),
                error: err,
            }
            .into());
        }
        Ok(val)
    }

    pub async fn post_json(
        &mut self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.maybe_auto_refresh().await?;
        let resp = self
            .http
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let val: serde_json::Value = resp.json().await.unwrap_or_default();
        if !status.is_success() {
            let err = val["error"]
                .as_str()
                .unwrap_or("request failed")
                .to_string();
            return Err(RiderHttpStatusError {
                method: "POST",
                path: path.to_string(),
                status: status.as_u16(),
                status_display: status.to_string(),
                error: err,
            }
            .into());
        }
        Ok(val)
    }

    /// Build a lightweight cloneable connector for `GET /rider/events` using
    /// the current bearer token and the dedicated streaming HTTP client.
    pub fn stream_connector(&self) -> RiderStreamConnector {
        RiderStreamConnector {
            stream_http: self.stream_http.clone(),
            base_url: self.base_url.clone(),
            token: self.token.clone(),
        }
    }

    /// Open `GET /rider/events` after proactive token refresh, returning a
    /// structured [`EventStreamError`] on HTTP or transport failure.
    pub async fn open_event_stream(
        &mut self,
        after_id: Option<u64>,
    ) -> std::result::Result<reqwest::Response, EventStreamError> {
        self.maybe_auto_refresh()
            .await
            .map_err(EventStreamError::Transport)?;
        self.stream_connector().connect(after_id).await
    }

    pub async fn get_events_stream(&mut self, after_id: Option<u64>) -> Result<reqwest::Response> {
        self.open_event_stream(after_id).await.map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state(label: &str, token_id: u64, refresh_seq: u64) -> HarnessLocalState {
        HarnessLocalState {
            label: label.to_string(),
            sub_agent_id: "aa".repeat(32),
            daemon_agent_id: "bb".repeat(32),
            group_id: "cc".repeat(32),
            token_id,
            family_id: 1,
            refresh_seq,
            expires_at_unix: u64::MAX / 2,
            max_refresh_until: None,
            groups: vec!["cc".repeat(32)],
            scopes: vec!["inbox:read".to_string()],
            bin: label.to_string(),
            bin_path: None,
            cwd: None,
        }
    }

    #[test]
    fn rider_client_open_in_loads_state_and_token_from_temp_dir() {
        let dir = tempfile::tempdir().expect("temp dir");
        let state = sample_state("claude", 7, 2);
        save_local_state(dir.path(), &state).expect("save state");
        save_rider_token(dir.path(), "claude", "rider-secret-tok").expect("save token");

        let rc = RiderClient::open_in(
            dir.path().to_path_buf(),
            "http://127.0.0.1:19999".to_string(),
            "claude",
        )
        .expect("open rider client");
        assert_eq!(rc.data_dir(), dir.path());
        assert_eq!(rc.base_url(), "http://127.0.0.1:19999");
        assert_eq!(rc.label(), "claude");
        assert_eq!(rc.state.token_id, 7);
        assert_eq!(rc.state.refresh_seq, 2);
        assert_eq!(rc.token, "rider-secret-tok");
    }

    #[test]
    fn rider_client_open_in_rejects_invalid_label() {
        let dir = tempfile::tempdir().expect("temp dir");
        for bad in ["", "all", "UpperCase", "bad/label", &"a".repeat(33)] {
            assert!(
                RiderClient::open_in(
                    dir.path().to_path_buf(),
                    "http://127.0.0.1:19999".to_string(),
                    bad,
                )
                .is_err(),
                "expected invalid label {bad:?} to fail"
            );
        }
    }

    #[test]
    fn rider_client_open_in_errors_when_missing_state_or_token() {
        let dir = tempfile::tempdir().expect("temp dir");
        let missing_state = RiderClient::open_in(
            dir.path().to_path_buf(),
            "http://127.0.0.1:19999".to_string(),
            "gemini",
        );
        assert!(missing_state.is_err());

        save_local_state(dir.path(), &sample_state("gemini", 1, 0)).expect("save state");
        let missing_token = RiderClient::open_in(
            dir.path().to_path_buf(),
            "http://127.0.0.1:19999".to_string(),
            "gemini",
        );
        assert!(missing_token.is_err());

        save_rider_token(dir.path(), "gemini", "   ").expect("save blank token");
        let blank_token = RiderClient::open_in(
            dir.path().to_path_buf(),
            "http://127.0.0.1:19999".to_string(),
            "gemini",
        );
        assert!(blank_token.is_err());
    }

    #[test]
    fn rider_client_reload_from_disk_picks_up_rotated_state_and_token() {
        let dir = tempfile::tempdir().expect("temp dir");
        save_local_state(dir.path(), &sample_state("grok", 1, 0)).expect("save initial state");
        save_rider_token(dir.path(), "grok", "tok-v1").expect("save initial token");

        let mut rc = RiderClient::open_in(
            dir.path().to_path_buf(),
            "http://127.0.0.1:19999".to_string(),
            "grok",
        )
        .expect("open rider client");
        assert_eq!(rc.state.token_id, 1);
        assert_eq!(rc.token, "tok-v1");

        save_local_state(dir.path(), &sample_state("grok", 2, 1)).expect("save rotated state");
        save_rider_token(dir.path(), "grok", "tok-v2").expect("save rotated token");
        rc.reload_from_disk().expect("reload from disk");
        assert_eq!(rc.state.token_id, 2);
        assert_eq!(rc.state.refresh_seq, 1);
        assert_eq!(rc.token, "tok-v2");
    }

    #[test]
    fn load_or_generate_keypair_persists_and_reloads_in_temp_dir() {
        let dir = tempfile::tempdir().expect("temp dir");
        let kp1 = load_or_generate_keypair(dir.path(), "antigravity").expect("generate keypair");
        let kp2 = load_or_generate_keypair(dir.path(), "antigravity").expect("reload keypair");
        assert_eq!(kp1.agent_id(), kp2.agent_id());
    }

    #[test]
    fn rider_client_debug_redacts_token() {
        let dir = tempfile::tempdir().expect("temp dir");
        let secret = "rider-super-secret-token-xyz";
        save_local_state(dir.path(), &sample_state("claude", 7, 2)).expect("save state");
        save_rider_token(dir.path(), "claude", secret).expect("save token");

        let rc = RiderClient::open_in(
            dir.path().to_path_buf(),
            "http://127.0.0.1:19999".to_string(),
            "claude",
        )
        .expect("open rider client");
        let dbg = format!("{rc:?}");
        assert!(!dbg.contains(secret), "Debug output leaked token: {dbg}");
        assert!(
            dbg.contains("token: \"<hidden>\""),
            "Debug output must redact token as <hidden>: {dbg}"
        );
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).await.expect("read request");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    #[tokio::test]
    async fn stream_client_keeps_60s_sse_stream_alive() {
        use std::sync::Arc;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use tokio::sync::Notify;

        let dir = tempfile::tempdir().expect("temp dir");
        save_local_state(dir.path(), &sample_state("claude", 7, 2)).expect("save state");
        save_rider_token(dir.path(), "claude", "tok-stream-60s").expect("save token");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let tick_notify = Arc::new(Notify::new());
        let tick_server = Arc::clone(&tick_notify);
        let (req_tx, req_rx) = tokio::sync::oneshot::channel::<String>();

        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let req = read_http_request(&mut socket).await;
            let _ = req_tx.send(req);

            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n",
                )
                .await
                .expect("write headers");
            let initial = b": connected\n\n";
            let chunk_hdr = format!("{:x}\r\n", initial.len());
            socket.write_all(chunk_hdr.as_bytes()).await.unwrap();
            socket.write_all(initial).await.unwrap();
            socket.write_all(b"\r\n").await.unwrap();
            socket.flush().await.unwrap();

            for i in 0..4 {
                tick_server.notified().await;
                let payload: &[u8] = if i == 3 {
                    b"id: 11\nevent: inbox\ndata: {\"id\":11}\n\n"
                } else {
                    b": keep-alive\n\n"
                };
                let hdr = format!("{:x}\r\n", payload.len());
                socket.write_all(hdr.as_bytes()).await.unwrap();
                socket.write_all(payload).await.unwrap();
                socket.write_all(b"\r\n").await.unwrap();
                socket.flush().await.unwrap();
            }

            socket.write_all(b"0\r\n\r\n").await.unwrap();
            socket.flush().await.unwrap();
        });

        let mut rc =
            RiderClient::open_in(dir.path().to_path_buf(), format!("http://{addr}"), "claude")
                .expect("open rider client");

        let mut resp = rc
            .open_event_stream(Some(10))
            .await
            .expect("open event stream");

        let req = req_rx.await.expect("captured request");
        let req_lower = req.to_ascii_lowercase();
        assert!(
            req.starts_with("GET /rider/events?after_id=10 "),
            "unexpected request line: {req}"
        );
        assert!(
            req_lower.contains("last-event-id: 10"),
            "missing Last-Event-ID: {req}"
        );
        assert!(
            req_lower.contains("authorization: bearer tok-stream-60s"),
            "missing bearer auth: {req}"
        );

        let first = resp
            .chunk()
            .await
            .expect("initial chunk")
            .expect("non-empty initial chunk");
        assert!(String::from_utf8_lossy(&first).contains(": connected"));

        let start = tokio::time::Instant::now();
        let mut received = String::new();
        for _ in 0..4 {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(15)).await;
            tokio::time::resume();
            tick_notify.notify_one();
            let chunk = resp
                .chunk()
                .await
                .expect("stream must survive past 30s up to 60s")
                .expect("keep-alive or event chunk");
            received.push_str(&String::from_utf8_lossy(&chunk));
        }
        assert!(
            start.elapsed() >= Duration::from_secs(60),
            "expected >= 60s virtual elapsed, got {:?}",
            start.elapsed()
        );
        assert!(
            received.contains("event: inbox") && received.contains("\"id\":11"),
            "expected inbox event after 60s, got: {received}"
        );
        // Clean EOF after 0-chunk.
        assert!(resp.chunk().await.expect("eof check").is_none());
        server_task.await.expect("server join");
    }

    #[tokio::test]
    async fn stream_client_returns_structured_status_on_http_error() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().expect("temp dir");
        save_local_state(dir.path(), &sample_state("claude", 7, 2)).expect("save state");
        save_rider_token(dir.path(), "claude", "tok-err").expect("save token");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            for (status_line, body) in [
                ("401 Unauthorized", "{\"error\":\"expired\"}"),
                ("429 Too Many Requests", "{\"reason\":\"rider_sse_limit\"}"),
            ] {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let _ = read_http_request(&mut socket).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(resp.as_bytes()).await.unwrap();
                socket.flush().await.unwrap();
            }
        });

        let mut rc =
            RiderClient::open_in(dir.path().to_path_buf(), format!("http://{addr}"), "claude")
                .expect("open rider client");

        match rc.open_event_stream(None).await {
            Err(EventStreamError::HttpStatus { status, body }) => {
                assert_eq!(status, 401);
                assert!(body.contains("expired"), "{body}");
            }
            other => panic!("expected HttpStatus 401, got {other:?}"),
        }

        let err = rc.get_events_stream(None).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("429") && msg.contains("rider_sse_limit"),
            "{msg}"
        );

        server_task.await.expect("server join");
    }

    #[tokio::test]
    async fn stream_client_read_timeout_fires_on_silent_stream() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().expect("temp dir");
        save_local_state(dir.path(), &sample_state("claude", 7, 2)).expect("save state");
        save_rider_token(dir.path(), "claude", "tok-silent").expect("save token");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let hold = std::sync::Arc::new(tokio::sync::Notify::new());
        let hold_server = std::sync::Arc::clone(&hold);

        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let _ = read_http_request(&mut socket).await;
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n",
                )
                .await
                .unwrap();
            let initial = b": connected\n\n";
            let hdr = format!("{:x}\r\n", initial.len());
            socket.write_all(hdr.as_bytes()).await.unwrap();
            socket.write_all(initial).await.unwrap();
            socket.write_all(b"\r\n").await.unwrap();
            socket.flush().await.unwrap();
            hold_server.notified().await;
        });

        let mut rc =
            RiderClient::open_in(dir.path().to_path_buf(), format!("http://{addr}"), "claude")
                .expect("open rider client");

        let mut resp = rc.open_event_stream(None).await.expect("open event stream");
        let first = resp.chunk().await.expect("initial chunk").expect("bytes");
        assert!(String::from_utf8_lossy(&first).contains(": connected"));

        tokio::time::pause();
        let chunk_fut = resp.chunk();
        tokio::pin!(chunk_fut);
        let timed_out_res = tokio::select! {
            res = &mut chunk_fut => res,
            _ = tokio::time::sleep(Duration::from_secs(46)) => {
                // Keep polling briefly after advancing virtual clock so reqwest's
                // read timeout sleep fires.
                chunk_fut.await
            }
        };
        tokio::time::resume();

        assert!(
            timed_out_res.is_err(),
            "silent SSE stream must fail after 45s read timeout, got {timed_out_res:?}"
        );
        hold.notify_one();
        server_task.await.expect("server join");
    }

    #[test]
    fn reload_from_disk_if_changed_reports_false_then_true_on_rotation() {
        let dir = tempfile::tempdir().expect("temp dir");
        save_local_state(dir.path(), &sample_state("grok", 1, 0)).expect("save state");
        save_rider_token(dir.path(), "grok", "tok-v1").expect("save token");

        let mut rc = RiderClient::open_in(
            dir.path().to_path_buf(),
            "http://127.0.0.1:19999".to_string(),
            "grok",
        )
        .expect("open rider client");
        assert!(!rc.reload_from_disk_if_changed().expect("unchanged reload"));

        save_local_state(dir.path(), &sample_state("grok", 2, 1)).expect("save state v2");
        save_rider_token(dir.path(), "grok", "tok-v2").expect("save token v2");
        assert!(rc.reload_from_disk_if_changed().expect("changed reload"));
        assert_eq!(rc.token, "tok-v2");
        assert!(!rc
            .reload_from_disk_if_changed()
            .expect("second unchanged reload"));
    }

    #[tokio::test]
    async fn get_json_returns_downcastable_http_status_error_for_401_and_403() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().expect("temp dir");
        save_local_state(dir.path(), &sample_state("claude", 7, 2)).expect("save state");
        save_rider_token(dir.path(), "claude", "tok-err").expect("save token");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            for (status_line, body) in [
                ("401 Unauthorized", "{\"error\":\"expired\"}"),
                ("403 Forbidden", "{\"error\":\"missing inbox:read\"}"),
            ] {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let _ = read_http_request(&mut socket).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(resp.as_bytes()).await.unwrap();
                socket.flush().await.unwrap();
            }
        });

        let mut rc =
            RiderClient::open_in(dir.path().to_path_buf(), format!("http://{addr}"), "claude")
                .expect("open rider client");

        let err_401 = rc.get_json("/rider/inbox").await.unwrap_err();
        let typed_401 = err_401
            .downcast_ref::<RiderHttpStatusError>()
            .expect("must downcast to RiderHttpStatusError");
        assert_eq!(typed_401.method, "GET");
        assert_eq!(typed_401.status, 401);
        assert_eq!(typed_401.error, "expired");
        assert!(err_401.to_string().contains("401"));

        let err_403 = rc.get_json("/rider/inbox").await.unwrap_err();
        let typed_403 = err_403
            .downcast_ref::<RiderHttpStatusError>()
            .expect("must downcast to RiderHttpStatusError");
        assert_eq!(typed_403.status, 403);
        assert_eq!(typed_403.error, "missing inbox:read");

        server_task.await.expect("server join");
    }

    #[tokio::test]
    async fn recover_from_401_reloads_without_refresh_after_intervening_reload() {
        let dir = tempfile::tempdir().expect("temp dir");
        save_local_state(dir.path(), &sample_state("claude", 1, 0)).expect("save state");
        save_rider_token(dir.path(), "claude", "tok-stale").expect("save token");

        let mut rc = RiderClient::open_in(
            dir.path().to_path_buf(),
            "http://127.0.0.1:1".to_string(),
            "claude",
        )
        .expect("open rider client");

        let snap = rc.auth_snapshot();
        save_rider_token(dir.path(), "claude", "tok-disk-rotated").expect("save rotated token");
        rc.reload_from_disk().expect("intervening reload");

        let action = rc
            .recover_from_401(snap)
            .await
            .expect("should reload without hitting unroutable refresh endpoint");
        assert_eq!(action, AuthRecoveryAction::Reloaded);
        assert_eq!(rc.token, "tok-disk-rotated");
    }

    #[tokio::test]
    async fn recover_from_401_single_flight_does_not_double_refresh_on_shared_failure() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().expect("temp dir");
        save_local_state(dir.path(), &sample_state("claude", 1, 0)).expect("save state");
        save_rider_token(dir.path(), "claude", "tok-old").expect("save token");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            hits_srv.fetch_add(1, Ordering::AcqRel);
            let _ = read_http_request(&mut socket).await;
            let body = "{\"error\":\"refresh unauthorized\"}";
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
            socket.flush().await.unwrap();
        });

        let mut rc =
            RiderClient::open_in(dir.path().to_path_buf(), format!("http://{addr}"), "claude")
                .expect("open rider client");

        let snap = rc.auth_snapshot();
        let err1 = rc.recover_from_401(snap).await.unwrap_err();
        let err2 = rc.recover_from_401(snap).await.unwrap_err();
        assert!(err1.to_string().contains("token refresh failed"), "{err1}");
        assert!(err2.to_string().contains("token refresh failed"), "{err2}");
        assert_eq!(hits.load(Ordering::Acquire), 1);

        server_task.await.expect("server join");
    }
}
