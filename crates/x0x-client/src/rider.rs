use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use x0x_api::harness::{
    DataAccess, RiderStoreGrant, RIDER_INBOX_DEFAULT_LIMIT, RIDER_INBOX_MAX_LIMIT,
};
use x0x_identity::identity::AgentKeypair;
use x0x_identity::rider::{sign_rider_delegation_v2, sign_rider_delegation_v3, RiderStoreClaim};

use crate::http::{
    build_http_client, instance_dir_name, resolve_base_url, resolve_base_url_in_instance_dir,
    DIRECT_SEND_TIMEOUT,
};
use crate::local_transport::{Transport, TransportError};

const REFRESH_LEAD_SECS: u64 = 7 * 86_400;
const DEFAULT_TTL_DAYS: u64 = 30;
const RIDER_DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

fn rider_post_timeout(path: &str) -> Duration {
    let endpoint = path.split_once('?').map_or(path, |(ep, _)| ep);
    if endpoint == "/rider/dm/send" {
        DIRECT_SEND_TIMEOUT
    } else {
        RIDER_DEFAULT_TIMEOUT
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
    /// Store grants besides scratch. Absent in state written before 0.69.
    #[serde(default)]
    pub stores: Vec<RiderStoreGrant>,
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
///
/// Precedence: `X0X_HOME` (non-empty) > platform default (`<dirs::data_dir()>/x0x[-<instance>]`).
/// Prefer [`resolve_data_dir_with`] when an explicit `--data-dir` flag may be present.
pub fn resolve_data_dir(instance: Option<&str>) -> Result<PathBuf> {
    resolve_data_dir_with(None, instance)
}

/// Resolve the local x0x data directory without reading `api-token`.
///
/// Precedence: explicit `data_dir_override` (`--data-dir`) > `X0X_HOME` (non-empty)
/// > platform default (`<dirs::data_dir()>/x0x[-<instance>]`).
pub fn resolve_data_dir_with(
    data_dir_override: Option<&Path>,
    instance: Option<&str>,
) -> Result<PathBuf> {
    let x0x_home = std::env::var("X0X_HOME").ok();
    resolve_data_dir_from(data_dir_override, x0x_home.as_deref(), instance, || {
        dirs::data_dir().context("cannot determine x0x data directory")
    })
}

/// Pure data-directory precedence resolver:
/// `data_dir_override` > `x0x_home` > `<default_data_root()>/x0x[-<instance>]`.
pub fn resolve_data_dir_from<F>(
    data_dir_override: Option<&Path>,
    x0x_home: Option<&str>,
    instance: Option<&str>,
    default_data_root: F,
) -> Result<PathBuf>
where
    F: FnOnce() -> Result<PathBuf>,
{
    if let Some(dir) = data_dir_override.filter(|p| !p.as_os_str().is_empty()) {
        return Ok(dir.to_path_buf());
    }
    if let Some(home) = x0x_home.filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(home));
    }
    let base = default_data_root()?;
    let dir_name = match instance {
        Some(n) => format!("x0x-{n}"),
        None => "x0x".to_string(),
    };
    Ok(base.join(dir_name))
}

/// Resolve the daemon's own instance data directory (where `api.port` and
/// `api.sock` live), ignoring `X0X_HOME` which holds rider credentials.
///
/// Precedence: `data_dir_override` (`--data-dir`) > `<dirs::data_dir()>/x0x[-<instance>]`.
pub fn resolve_daemon_dir_with(
    data_dir_override: Option<&Path>,
    instance: Option<&str>,
) -> Result<PathBuf> {
    if let Some(dir) = data_dir_override.filter(|p| !p.as_os_str().is_empty()) {
        return Ok(dir.to_path_buf());
    }
    let base = dirs::data_dir().context("cannot determine data directory")?;
    Ok(base.join(instance_dir_name(instance)))
}

/// Resolve daemon base URL for rider-only commands without reading `api-token`.
pub fn resolve_daemon_base_url(
    instance: Option<&str>,
    api_override: Option<&str>,
) -> Result<String> {
    resolve_daemon_base_url_with(None, instance, api_override)
}

/// Resolve daemon base URL for rider-only commands, honoring an explicit
/// `--data-dir` override when present.
pub fn resolve_daemon_base_url_with(
    data_dir_override: Option<&Path>,
    instance: Option<&str>,
    api_override: Option<&str>,
) -> Result<String> {
    if let Some(dir) = data_dir_override.filter(|p| !p.as_os_str().is_empty()) {
        return resolve_base_url_in_instance_dir(instance, api_override, dir);
    }
    let data_dir = dirs::data_dir().context("cannot determine data directory")?;
    resolve_base_url(instance, api_override, &data_dir)
}

pub fn harness_dir(data_dir: &Path, label: &str) -> PathBuf {
    data_dir.join("harnesses").join(label)
}

pub fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    x0x_identity::secret_file::write_secret_file(path, bytes)
        .with_context(|| format!("write secret file {}", path.display()))?;
    #[cfg(unix)]
    tighten_existing_harness_dir(path);
    Ok(())
}

#[cfg(unix)]
fn tighten_existing_harness_dir(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if !path
        .components()
        .any(|component| component.as_os_str() == "harnesses")
    {
        return;
    }
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return;
    };
    let Ok(meta) = std::fs::symlink_metadata(parent) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    if meta.permissions().mode() & 0o077 != 0 {
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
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

/// Rider-only HTTP client that holds ONLY the rider's own bearer token and
/// never touches the owner's `api-token`.
pub struct RiderClient {
    transport: Transport,
    base_url: String,
    data_dir: PathBuf,
    daemon_dir: Option<PathBuf>,
    label: String,
    token: String,
    pub state: HarnessLocalState,
}

impl std::fmt::Debug for RiderClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RiderClient")
            .field("transport", &self.transport)
            .field("base_url", &self.base_url)
            .field("data_dir", &self.data_dir)
            .field("daemon_dir", &self.daemon_dir)
            .field("label", &self.label)
            .field("token", &"<hidden>")
            .field("state", &self.state)
            .finish()
    }
}

/// Non-2xx HTTP response returned by `GET /rider/events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiderEventsHttpError {
    status_code: u16,
    status_display: String,
    body: String,
}

impl RiderEventsHttpError {
    pub fn status_code(&self) -> u16 {
        self.status_code
    }

    pub fn is_too_many_requests(&self) -> bool {
        self.status_code == reqwest::StatusCode::TOO_MANY_REQUESTS.as_u16()
    }

    pub fn body(&self) -> &str {
        &self.body
    }
}

impl std::fmt::Display for RiderEventsHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "GET /rider/events returned {}: {}",
            self.status_display, self.body
        )
    }
}

impl std::error::Error for RiderEventsHttpError {}

impl RiderClient {
    pub fn open(instance: Option<&str>, api_override: Option<&str>, label: &str) -> Result<Self> {
        Self::open_with_data_dir(None, instance, api_override, label)
    }

    pub fn open_with_data_dir(
        data_dir_override: Option<&Path>,
        instance: Option<&str>,
        api_override: Option<&str>,
        label: &str,
    ) -> Result<Self> {
        validate_label(label)?;
        if api_override.is_some() {
            bail!(
                "`--api` cannot be used with a local rider token; omit `--api` (or use `--name <instance>`) so the local rider token is never sent to another host or port"
            );
        }
        let data_dir = resolve_data_dir_with(data_dir_override, instance)?;
        let daemon_dir = resolve_daemon_dir_with(data_dir_override, instance)?;
        let base_url = resolve_base_url_in_instance_dir(instance, None, &daemon_dir)?;
        Self::open_local(data_dir, daemon_dir, base_url, label)
    }

    /// Open a rider client whose credentials live in `data_dir` and whose requests
    /// travel over the daemon's local socket / named pipe in `daemon_dir`.
    pub fn open_local(
        data_dir: PathBuf,
        daemon_dir: PathBuf,
        base_url: String,
        label: &str,
    ) -> Result<Self> {
        validate_label(label)?;
        let state = load_local_state(&data_dir, label)?;
        let token = load_rider_token(&data_dir, label)?;
        let http = build_http_client(
            &base_url,
            reqwest::Client::builder().timeout(RIDER_DEFAULT_TIMEOUT),
        )?;
        let transport = Transport::local(
            http,
            daemon_dir.clone(),
            RIDER_DEFAULT_TIMEOUT,
            Some(RIDER_DEFAULT_TIMEOUT),
        );
        Ok(Self {
            transport,
            base_url,
            data_dir,
            daemon_dir: Some(daemon_dir),
            label: label.to_string(),
            token,
            state,
        })
    }

    /// Open a rider client targeting an explicit HTTP `base_url` over TCP.
    pub fn open_in(data_dir: PathBuf, base_url: String, label: &str) -> Result<Self> {
        validate_label(label)?;
        let state = load_local_state(&data_dir, label)?;
        let token = load_rider_token(&data_dir, label)?;
        let http = build_http_client(
            &base_url,
            reqwest::Client::builder().timeout(RIDER_DEFAULT_TIMEOUT),
        )?;
        let transport = Transport::tcp(http, Some(RIDER_DEFAULT_TIMEOUT));
        Ok(Self {
            transport,
            base_url,
            data_dir,
            daemon_dir: None,
            label: label.to_string(),
            token,
            state,
        })
    }

    /// Open a fresh client for the same rider, reloading state and token from
    /// disk while preserving the local-socket vs TCP transport selection.
    pub fn reopen(&self) -> Result<Self> {
        match &self.daemon_dir {
            Some(daemon_dir) => Self::open_local(
                self.data_dir.clone(),
                daemon_dir.clone(),
                self.base_url.clone(),
                &self.label,
            ),
            None => Self::open_in(self.data_dir.clone(), self.base_url.clone(), &self.label),
        }
    }

    /// Send a read-only `GET /rider/inbox?limit=1` probe with the persisted rider
    /// token as-is — no refresh and no disk write — using the local socket when
    /// `daemon_dir` is `Some` or TCP when `None`.
    pub async fn probe_token(
        data_dir: &Path,
        daemon_dir: Option<&Path>,
        base_url: &str,
        label: &str,
    ) -> Result<reqwest::StatusCode> {
        validate_label(label)?;
        let token = load_rider_token(data_dir, label)?;
        let timeout = Duration::from_secs(10);
        let http = build_http_client(base_url, reqwest::Client::builder().timeout(timeout))?;
        let transport = match daemon_dir {
            Some(dir) => Transport::local(http, dir.to_path_buf(), timeout, Some(timeout)),
            None => Transport::tcp(http, Some(timeout)),
        };
        let req_base = transport.request_base_url(base_url);
        let req = transport
            .http()
            .get(format!("{req_base}/rider/inbox?limit=1"))
            .bearer_auth(token)
            .timeout(timeout);
        let resp = transport
            .send(base_url, req)
            .await
            .map_err(|err| match err {
                TransportError::LocalSocket(lse) => anyhow::Error::new(lse),
                TransportError::Reqwest(re) => anyhow::Error::new(re),
                other => anyhow::Error::new(other),
            })?;
        Ok(resp.status())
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
        self.state = load_local_state(&self.data_dir, &self.label)?;
        self.token = load_rider_token(&self.data_dir, &self.label)?;
        Ok(())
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
        let mut stores = self.state.stores.clone();
        stores.retain(|grant| self.state.groups.contains(&grant.group));
        let claims: Vec<RiderStoreClaim> = stores
            .iter()
            .map(|grant| RiderStoreClaim {
                group: grant.group.clone(),
                store: grant.store.clone(),
                write: grant.access == DataAccess::Rw,
            })
            .collect();
        // Always sent: a daemon before 0.69 ignores the store fields.
        let (proof_b64, proof_signature) = sign_rider_delegation_v3(
            &kp,
            &self.state.daemon_agent_id,
            &self.state.groups,
            &self.state.scopes,
            &claims,
            self.state.family_id,
            self.state.token_id,
            next_seq,
            not_after,
        )
        .map_err(|e| anyhow::anyhow!("sign v3 store proof failed: {e}"))?;

        let body = serde_json::json!({
            "groups": self.state.groups,
            "scopes": self.state.scopes,
            "stores": stores,
            "ttl_secs": ttl_secs,
            "delegation": {
                "payload_b64": payload_b64,
                "signature": signature,
            },
            "store_proof": {
                "payload_b64": proof_b64,
                "signature": proof_signature,
            }
        });
        let req_base = self.transport.request_base_url(&self.base_url);
        let req = self
            .transport
            .http()
            .post(format!("{req_base}/rider/refresh"))
            .bearer_auth(&self.token)
            .json(&body);
        let resp = self
            .transport
            .send(&self.base_url, req)
            .await
            .map_err(|err| match err {
                TransportError::LocalSocket(lse) => anyhow::Error::new(lse),
                TransportError::Reqwest(re) => {
                    anyhow::Error::new(re).context("POST /rider/refresh failed")
                }
                other => anyhow::Error::new(other).context("POST /rider/refresh failed"),
            });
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
            if reason == "store_widening" {
                bail!(
                    "saved store grants exceed the token's ceiling ({err}); run `x0x harness renew {}`",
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
        let req_base = self.transport.request_base_url(&self.base_url);
        let req = self
            .transport
            .http()
            .get(format!("{req_base}{path}"))
            .bearer_auth(&self.token);
        let resp = self
            .transport
            .send(&self.base_url, req)
            .await
            .map_err(|err| match err {
                TransportError::LocalSocket(lse) => anyhow::Error::new(lse),
                TransportError::Reqwest(re) => anyhow::Error::new(re),
                other => anyhow::Error::new(other),
            })?;
        let status = resp.status();
        let val: serde_json::Value = resp.json().await.unwrap_or_default();
        if !status.is_success() {
            let err = val["error"].as_str().unwrap_or("request failed");
            bail!("GET {path} returned {status}: {err}");
        }
        Ok(val)
    }

    pub async fn post_json(
        &mut self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.maybe_auto_refresh().await?;
        let req_base = self.transport.request_base_url(&self.base_url);
        let req = self
            .transport
            .http()
            .post(format!("{req_base}{path}"))
            .bearer_auth(&self.token)
            .timeout(rider_post_timeout(path))
            .json(body);
        let resp = self
            .transport
            .send(&self.base_url, req)
            .await
            .map_err(|err| match err {
                TransportError::LocalSocket(lse) => anyhow::Error::new(lse),
                TransportError::Reqwest(re) => anyhow::Error::new(re),
                other => anyhow::Error::new(other),
            })?;
        let status = resp.status();
        let val: serde_json::Value = resp.json().await.unwrap_or_default();
        if !status.is_success() {
            let err = val["error"].as_str().unwrap_or("request failed");
            bail!("POST {path} returned {status}: {err}");
        }
        Ok(val)
    }

    pub async fn get_inbox(&mut self, limit: Option<usize>) -> Result<serde_json::Value> {
        let clamped = limit
            .unwrap_or(RIDER_INBOX_DEFAULT_LIMIT)
            .clamp(1, RIDER_INBOX_MAX_LIMIT);
        self.get_json(&format!("/rider/inbox?limit={clamped}"))
            .await
    }

    /// Subscribe to `/rider/events`. See [`crate::events`].
    ///
    /// `cursor` is the `id` of the last [`crate::StreamItem::Event`] handled,
    /// or a decimal inbox row id. The stream has its own copy of this client,
    /// so `self` stays free for [`Self::get_inbox`]. It resumes after the last
    /// frame it received. Read the inbox on [`crate::StreamItem::Resync`]: a row
    /// verified late can be behind that cursor. Each connection also repeats
    /// this rider's queued-send outcomes of the last 24 hours.
    pub async fn subscribe_events(&self, cursor: Option<&str>) -> Result<crate::EventStream> {
        let client = self.reopen()?;
        crate::EventStream::connect_rider(client, cursor.map(str::to_string)).await
    }

    /// Open the `/rider/events` SSE stream, optionally starting after `after_id`.
    ///
    /// Every frame on `/rider/events` carries an opaque monotonic cursor
    /// (`r1:<high_water>:<seq>`) in `id:` (resumable via `?cursor=`). Resuming
    /// across a disconnect still cannot prove completeness for deferred
    /// `Unverified` rows that verify after `high_water` advanced; reconcile via
    /// [`Self::get_inbox`].
    pub async fn get_events_stream(&mut self, after_id: Option<u64>) -> Result<reqwest::Response> {
        self.open_events_stream(after_id.map(|id| ("after_id", id.to_string())))
            .await
    }

    /// [`Self::get_events_stream`], resumed after an SSE `id:` of that stream.
    pub async fn get_events_stream_from(
        &mut self,
        cursor: Option<&str>,
    ) -> Result<reqwest::Response> {
        self.open_events_stream(cursor.map(|id| ("cursor", id.to_string())))
            .await
    }

    async fn open_events_stream(
        &mut self,
        resume: Option<(&str, String)>,
    ) -> Result<reqwest::Response> {
        self.maybe_auto_refresh().await?;
        let req_base = self.transport.request_base_url(&self.base_url);
        let req = self
            .transport
            .http()
            .get(format!("{req_base}/rider/events"))
            .query(resume.as_slice())
            .bearer_auth(&self.token)
            .timeout(Duration::from_secs(86_400));
        let resp = self
            .transport
            .send(&self.base_url, req)
            .await
            .map_err(|err| match err {
                TransportError::LocalSocket(lse) => anyhow::Error::new(lse),
                TransportError::Reqwest(re) => {
                    anyhow::Error::new(re).context("GET /rider/events failed")
                }
                other => anyhow::Error::new(other).context("GET /rider/events failed"),
            })?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(RiderEventsHttpError {
                status_code: status.as_u16(),
                status_display: status.to_string(),
                body: text,
            }
            .into());
        }
        Ok(resp)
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
            stores: Vec::new(),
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
    fn rider_client_open_rejects_api_override() {
        for url in [
            "http://example.com:12700",
            "http://127.0.0.1:19999",
            "http://localhost:12700",
        ] {
            let err = RiderClient::open(None, Some(url), "claude")
                .expect_err("expected --api to be rejected for local rider token");
            assert!(
                err.to_string().contains("`--api`"),
                "unexpected error for {url}: {err}"
            );
        }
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

    #[cfg(unix)]
    #[test]
    fn existing_harness_dir_is_tightened_to_0700_and_others_untouched() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("temp dir");

        let label_dir = harness_dir(dir.path(), "claude");
        std::fs::create_dir_all(&label_dir).expect("create harness dir");
        std::fs::set_permissions(&label_dir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755 harness dir");

        let outside = dir.path().join("other");
        std::fs::create_dir(&outside).expect("create outside dir");
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755 outside dir");

        let outside_file = outside.join("note.txt");
        write_secret_file(&outside_file, b"note").expect("write outside");
        assert_eq!(
            std::fs::metadata(&outside)
                .expect("outside meta")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::metadata(&outside_file)
                .expect("outside file meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        save_local_state(dir.path(), &sample_state("claude", 1, 0)).expect("save state");
        assert_eq!(
            std::fs::metadata(&label_dir)
                .expect("harness dir meta")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let state_path = label_dir.join("state.json");
        assert_eq!(
            std::fs::metadata(&state_path)
                .expect("state meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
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

    #[tokio::test]
    async fn rider_client_get_inbox_clamps_limit_to_server_cap() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded_srv = Arc::clone(&recorded);

        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                let path = first_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_string();
                recorded_srv.lock().unwrap().push(path);
                let body = r#"{"ok":true,"cursor":0,"count":0,"items":[]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let dir = tempfile::tempdir().expect("temp dir");
        save_local_state(dir.path(), &sample_state("claude", 7, 2)).expect("save state");
        save_rider_token(dir.path(), "claude", "tok").expect("save token");
        let mut rc =
            RiderClient::open_in(dir.path().to_path_buf(), format!("http://{addr}"), "claude")
                .expect("open rider client");

        rc.get_inbox(Some(200)).await.unwrap();
        rc.get_inbox(Some(0)).await.unwrap();
        rc.get_inbox(None).await.unwrap();
        srv.await.unwrap();

        let paths = recorded.lock().unwrap().clone();
        assert_eq!(
            paths,
            vec![
                format!("/rider/inbox?limit={RIDER_INBOX_MAX_LIMIT}"),
                "/rider/inbox?limit=1".to_string(),
                format!("/rider/inbox?limit={RIDER_INBOX_DEFAULT_LIMIT}"),
            ]
        );
    }

    #[tokio::test]
    async fn rider_client_inbox_and_ack_contract_and_network_failure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let mut captured = Vec::new();
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end;
                loop {
                    let n = sock.read(&mut tmp).await.expect("read");
                    assert!(n > 0, "unexpected EOF before headers");
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_len = head
                    .lines()
                    .find_map(|line| {
                        let lower = line.to_ascii_lowercase();
                        lower
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let n = sock.read(&mut tmp).await.expect("read body");
                    assert!(n > 0, "unexpected EOF in body");
                    buf.extend_from_slice(&tmp[..n]);
                }
                let req_line = head.lines().next().unwrap_or("").to_string();
                let auth_ok = head
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case("authorization: Bearer rider-tok-123"));
                assert!(auth_ok, "missing rider bearer auth in:\n{head}");
                let body =
                    String::from_utf8_lossy(&buf[header_end..header_end + content_len]).to_string();
                captured.push((req_line.clone(), body));

                let resp_json = if req_line.starts_with("GET /rider/inbox") {
                    r#"{"ok":true,"cursor":0,"count":1,"items":[{"id":9}]}"#
                } else if req_line.starts_with("POST /rider/inbox/ack ") {
                    r#"{"ok":true,"cursor":9,"acked_msg_ids":0}"#
                } else {
                    panic!("unexpected request line: {req_line}");
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_json.len(),
                    resp_json
                );
                sock.write_all(resp.as_bytes()).await.expect("write");
            }
            captured
        });

        let dir = tempfile::tempdir().expect("temp dir");
        save_local_state(dir.path(), &sample_state("claude", 7, 2)).expect("save state");
        save_rider_token(dir.path(), "claude", "rider-tok-123").expect("save token");

        let mut rc =
            RiderClient::open_in(dir.path().to_path_buf(), format!("http://{addr}"), "claude")
                .expect("open rider client");

        let inbox = rc
            .get_json("/rider/inbox?limit=10")
            .await
            .expect("get inbox");
        assert_eq!(inbox["items"][0]["id"], 9);

        let ack = rc
            .post_json("/rider/inbox/ack", &serde_json::json!({ "up_to_id": 9 }))
            .await
            .expect("post ack");
        assert_eq!(ack["cursor"], 9);

        let captured = server.await.expect("server join");
        assert!(captured[0].0.starts_with("GET /rider/inbox?limit=10 "));
        assert!(captured[1].0.starts_with("POST /rider/inbox/ack "));
        let ack_body: serde_json::Value = serde_json::from_str(&captured[1].1).expect("ack json");
        assert_eq!(ack_body["up_to_id"], 9);

        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let dead_addr = dead_listener.local_addr().expect("addr");
        drop(dead_listener);
        let mut dead_rc = RiderClient::open_in(
            dir.path().to_path_buf(),
            format!("http://{dead_addr}"),
            "claude",
        )
        .expect("open dead rider client");
        let err = dead_rc
            .post_json("/rider/inbox/ack", &serde_json::json!({ "up_to_id": 9 }))
            .await
            .expect_err("closed port must return error");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("request failed")
                || msg.contains("Connection refused")
                || msg.contains("connect"),
            "unexpected network failure error: {msg}"
        );
    }

    #[tokio::test]
    async fn rider_dm_send_uses_direct_send_timeout_and_accepts_202_queued() {
        assert_eq!(rider_post_timeout("/rider/dm/send"), DIRECT_SEND_TIMEOUT);
        assert_eq!(
            rider_post_timeout("/rider/dm/send?x=1"),
            DIRECT_SEND_TIMEOUT
        );
        assert_eq!(
            rider_post_timeout("/rider/inbox/ack"),
            RIDER_DEFAULT_TIMEOUT
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let state = sample_state("claude", 7, 2);
        save_local_state(dir.path(), &state).expect("save state");
        save_rider_token(dir.path(), "claude", "tok").expect("save token");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await.expect("read");
            let body = r#"{"ok":true,"outcome":"queued","logical_id":"lid-1","deliver_until_ms":1700000000000}"#;
            let resp = format!(
                "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.expect("write");
        });

        let mut rc =
            RiderClient::open_in(dir.path().to_path_buf(), format!("http://{addr}"), "claude")
                .expect("open rider client");
        let queued = rc
            .post_json(
                "/rider/dm/send",
                &serde_json::json!({
                    "daemon_agent_id": "aa".repeat(32),
                    "target_sub_agent_id": "bb".repeat(32),
                    "body": "hello offline",
                }),
            )
            .await
            .expect("202 queued must succeed");
        assert_eq!(queued["outcome"], "queued");
        assert_eq!(queued["logical_id"], "lid-1");
        server.await.expect("server join");
    }

    #[test]
    fn rider_events_http_error_preserves_display_and_detects_429() {
        let too_many = RiderEventsHttpError {
            status_code: 429,
            status_display: "429 Too Many Requests".to_string(),
            body: "{\"reason\":\"rider_sse_limit\"}".to_string(),
        };
        assert_eq!(too_many.status_code(), 429);
        assert!(too_many.is_too_many_requests());
        assert_eq!(too_many.body(), "{\"reason\":\"rider_sse_limit\"}");
        assert_eq!(
            too_many.to_string(),
            "GET /rider/events returned 429 Too Many Requests: {\"reason\":\"rider_sse_limit\"}"
        );

        let unavailable = RiderEventsHttpError {
            status_code: 503,
            status_display: "503 Service Unavailable".to_string(),
            body: "busy".to_string(),
        };
        assert!(!unavailable.is_too_many_requests());
    }

    #[test]
    fn resolve_data_dir_precedence_data_dir_over_x0x_home_over_default() {
        let default_root = || Ok(PathBuf::from("/default/share"));
        let explicit = PathBuf::from("/explicit/data");

        assert_eq!(
            resolve_data_dir_from(Some(&explicit), Some("/env/home"), None, default_root)
                .expect("resolve"),
            explicit
        );
        assert_eq!(
            resolve_data_dir_from(
                Some(&explicit),
                Some("/env/home"),
                Some("alice"),
                default_root
            )
            .expect("resolve"),
            explicit
        );

        assert_eq!(
            resolve_data_dir_from(Some(Path::new("")), Some("/env/home"), None, default_root)
                .expect("resolve"),
            PathBuf::from("/env/home")
        );

        assert_eq!(
            resolve_data_dir_from(None, Some("/env/home"), Some("alice"), default_root)
                .expect("resolve"),
            PathBuf::from("/env/home")
        );

        assert_eq!(
            resolve_data_dir_from(None, None, None, default_root).expect("resolve"),
            PathBuf::from("/default/share/x0x")
        );
        assert_eq!(
            resolve_data_dir_from(None, Some(""), Some("alice"), default_root).expect("resolve"),
            PathBuf::from("/default/share/x0x-alice")
        );
    }

    #[test]
    fn rider_open_with_data_dir_reads_port_and_credentials_from_explicit_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("api.port"), "127.0.0.1:19876\n").expect("write port");
        let state = sample_state("claude", 9, 1);
        save_local_state(dir.path(), &state).expect("save state");
        save_rider_token(dir.path(), "claude", "rider-tok-123").expect("save token");

        let url = resolve_daemon_base_url_with(Some(dir.path()), None, None).expect("base url");
        assert_eq!(url, "http://127.0.0.1:19876");

        let rc = RiderClient::open_with_data_dir(Some(dir.path()), None, None, "claude")
            .expect("open rider with explicit data dir");
        assert_eq!(rc.data_dir(), dir.path());
        assert_eq!(rc.base_url(), "http://127.0.0.1:19876");
        assert_eq!(rc.label(), "claude");
    }
}
