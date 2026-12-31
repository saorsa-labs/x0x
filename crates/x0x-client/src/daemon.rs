use crate::events::{events_path, DaemonSource, EventStream, EventStreamOptions};
pub use crate::events::{
    DirectSendDeliveredEvent, DirectSendExpiredEvent, SystemNetworkResumeEvent,
};
pub use crate::http::{build_http_client, is_loopback_url, read_api_token_in, DIRECT_SEND_TIMEOUT};
use crate::local_transport::{Transport, TransportError};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Maximum share-grant lifetime in seconds (90 days).
pub const MAX_SHARE_GRANT_LIFETIME_SECS: u64 = 90 * 24 * 60 * 60;

/// Target principal for [`DaemonClient::issue_dm_grant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DmGrantGrantee {
    /// Grant DM access to every agent certified by this 64-hex user id.
    User(String),
    /// Grant DM access to a single 64-hex agent id.
    Agent(String),
}

/// A local harness label resolved from `GET /owner/harnesses`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedHarness {
    pub label: String,
    pub sub_agent_id: String,
    #[serde(default)]
    pub allow_foreign_wake: Option<bool>,
    #[serde(default)]
    pub foreign_wake_profile: Option<String>,
}

impl ResolvedHarness {
    /// Whether this harness has both foreign-wake controls enabled
    /// (`allow_foreign_wake == true` and `foreign_wake_profile == "text_only"`).
    #[must_use]
    pub fn is_foreign_wake_enabled(&self) -> bool {
        self.allow_foreign_wake == Some(true)
            && self.foreign_wake_profile.as_deref() == Some("text_only")
    }
}

/// Options for [`DaemonClient::issue_dm_grant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmGrantOptions {
    /// Resolve this owner's certified, non-revoked daemons automatically
    /// (`all_own_agents: true`). When `false`, `agents` or `harnesses` must be
    /// non-empty and `all_own_agents` is omitted from the request for backward
    /// compatibility with older daemons. When `true` and `agents` or `harnesses`
    /// is non-empty, those explicit agent IDs are unioned with the resolved own
    /// daemons.
    pub all_own_agents: bool,
    /// Explicit 64-hex agent ids to share (required when `all_own_agents` is
    /// `false` and `harnesses` is empty; unioned with resolved own daemons when
    /// `all_own_agents` is `true`).
    pub agents: Vec<String>,
    /// Local harness labels to resolve via `GET /owner/harnesses` and include
    /// in `agents`.
    pub harnesses: Vec<String>,
    /// Grant lifetime in seconds (default and maximum: 90 days).
    pub ttl_secs: u64,
    /// Extra 64-hex agent ids to deliver the grant to.
    pub deliver_to: Vec<String>,
    /// ADR 0079: include owner and machine names (`false` sends `"include_names": false`).
    pub include_names: bool,
}

impl Default for DmGrantOptions {
    fn default() -> Self {
        Self {
            all_own_agents: true,
            agents: Vec::new(),
            harnesses: Vec::new(),
            ttl_secs: MAX_SHARE_GRANT_LIFETIME_SECS,
            deliver_to: Vec::new(),
            include_names: true,
        }
    }
}

/// An own agent skipped during `all_own_agents` grant resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedOwnAgent {
    pub agent_id: String,
    pub reason: String,
}

/// Typed `POST /grants` response returned by [`DaemonClient::issue_dm_grant`].
///
/// Additive fields (`user_identity_consented`, `warning`, `skipped_agents`,
/// `released_count`) default cleanly when talking to older `x0xd` releases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantIssueResponse {
    pub ok: bool,
    #[serde(default)]
    pub grant: serde_json::Value,
    #[serde(default)]
    pub delivery: Vec<serde_json::Value>,
    #[serde(default)]
    pub user_identity_consented: Option<bool>,
    #[serde(default)]
    pub warning: Option<String>,
    #[serde(default)]
    pub skipped_agents: Vec<SkippedOwnAgent>,
    #[serde(default)]
    pub released_count: Option<usize>,
}

/// Typed subset of the `GET /status` JSON response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct StatusResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub api_address: String,
    #[serde(default)]
    pub external_addrs: Vec<String>,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub peers: usize,
    #[serde(default)]
    pub send_ready_peers: usize,
    #[serde(default)]
    pub revocation_resync_required: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub gui_idle_timeout_secs: u64,
    #[serde(default)]
    pub show_parked: bool,
}

/// Output format for CLI responses.
#[derive(Debug, Clone, Copy)]
pub enum OutputFormat {
    /// Human-readable text output.
    Text,
    /// Raw JSON output.
    Json,
}

/// HTTP client for talking to a running x0xd daemon.
pub struct DaemonClient {
    transport: Transport,
    upgrade_transport: Transport,
    base_url: String,
    format: OutputFormat,
    /// API bearer token for authentication.
    api_token: Option<String>,
    /// `--dump-request` [dev]: print the wire request instead of sending it.
    dump: bool,
    /// The instance's local data directory, unless `--api` names the
    /// daemon (it may then be another host's).
    instance_dir: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for DaemonClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonClient")
            .field("transport", &self.transport)
            .field("base_url", &self.base_url)
            .field("format", &self.format)
            .field("api_token", &self.api_token.as_ref().map(|_| "<hidden>"))
            .field("dump", &self.dump)
            .field("instance_dir", &self.instance_dir)
            .finish()
    }
}

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Longer than the daemon's 30 s maximum `POST /stores/:id/join` `wait_ms`
/// budget so `x0x store join --wait-ms 30000` receives the daemon's timeout
/// response instead of racing the client's 30 s default timeout.
const STORE_JOIN_WAIT_TIMEOUT: Duration = Duration::from_secs(40);

/// Longer than the daemon's worst-case `ordinary_send_budget` (118.75 s at
/// `ack_timeout_ms = 20_000`), so `x0x direct send --ack-timeout-ms` still
/// receives the daemon's 504 body instead of timing out first.
pub const DIRECT_SEND_ACK_TIMEOUT_CLI_TIMEOUT: Duration = Duration::from_secs(125);

/// Request timeout for `POST /direct/send`: 90 s by default, or 125 s when
/// `ack_timeout_ms` is set.
#[must_use]
pub fn direct_send_timeout_for(ack_timeout_ms: Option<u64>) -> Duration {
    if ack_timeout_ms.is_some() {
        DIRECT_SEND_ACK_TIMEOUT_CLI_TIMEOUT
    } else {
        DIRECT_SEND_TIMEOUT
    }
}

fn is_single_path_segment(rest: &str) -> bool {
    !rest.is_empty() && !rest.contains('/')
}

fn post_timeout(path: &str) -> Duration {
    let endpoint = path.split_once('?').map_or(path, |(endpoint, _)| endpoint);
    if endpoint == "/direct/send"
        || endpoint == "/files/send"
        || endpoint
            .strip_prefix("/files/accept/")
            .is_some_and(is_single_path_segment)
        || endpoint
            .strip_prefix("/files/reject/")
            .is_some_and(is_single_path_segment)
        || endpoint
            .strip_prefix("/files/requests/")
            .and_then(|rest| rest.strip_suffix("/accept"))
            .is_some_and(is_single_path_segment)
    {
        DIRECT_SEND_TIMEOUT
    } else if endpoint
        .strip_prefix("/stores/")
        .and_then(|rest| rest.strip_suffix("/join"))
        .is_some_and(is_single_path_segment)
    {
        STORE_JOIN_WAIT_TIMEOUT
    } else {
        DEFAULT_REQUEST_TIMEOUT
    }
}

fn delete_timeout(path: &str) -> Duration {
    let endpoint = path.split_once('?').map_or(path, |(endpoint, _)| endpoint);
    if endpoint
        .strip_prefix("/files/requests/")
        .is_some_and(is_single_path_segment)
    {
        DIRECT_SEND_TIMEOUT
    } else {
        DEFAULT_REQUEST_TIMEOUT
    }
}

impl DaemonClient {
    /// Create a new client, discovering the daemon address and API token.
    ///
    /// Priority: `api_override` > port file for `name` > default `x0x` port file.
    /// A missing or empty port file returns an error rather than falling back to
    /// a hardcoded port.
    pub fn new(
        name: Option<&str>,
        api_override: Option<&str>,
        format: OutputFormat,
    ) -> Result<Self> {
        Self::new_with_data_dir(name, api_override, None, format)
    }

    /// Create a new client, optionally targeting an explicit daemon data
    /// directory (`--data-dir`).
    ///
    /// When `data_dir_override` is `Some(dir)` and non-empty, `api.port` and
    /// `api-token` are read directly from `dir` (unless `api_override` is
    /// `Some`, in which case local `api-token` is never read). Otherwise the
    /// platform data directory layout (`<data_dir>/x0x[-<name>]`) is used.
    pub fn new_with_data_dir(
        name: Option<&str>,
        api_override: Option<&str>,
        data_dir_override: Option<&std::path::Path>,
        format: OutputFormat,
    ) -> Result<Self> {
        let env_token = std::env::var("X0X_API_TOKEN").ok();
        if let Some(dir) = data_dir_override.filter(|p| !p.as_os_str().is_empty()) {
            return Self::new_in_instance_dir(
                name,
                api_override,
                env_token.as_deref(),
                dir,
                format,
            );
        }
        let data_dir = dirs::data_dir().context("cannot determine data directory")?;
        Self::new_in(name, api_override, env_token.as_deref(), &data_dir, format)
    }

    /// Create a new client against an explicit parent data directory and
    /// optional `X0X_API_TOKEN` value (`<data_dir>/x0x[-<name>]`).
    ///
    /// When `api_override` is `Some(_)`, the local `api-token` file is never
    /// read; only an explicit `env_token` is attached.
    pub fn new_in(
        name: Option<&str>,
        api_override: Option<&str>,
        env_token: Option<&str>,
        data_dir: &std::path::Path,
        format: OutputFormat,
    ) -> Result<Self> {
        let dir_name = match name {
            Some(n) => format!("x0x-{n}"),
            None => "x0x".to_string(),
        };
        let instance_path = data_dir.join(&dir_name);
        Self::new_in_instance_dir(name, api_override, env_token, &instance_path, format)
    }

    /// Create a new client directly against a daemon's own data directory
    /// (containing `api.port` and `api-token`).
    ///
    /// When `api_override` is `Some(_)`, the local `api-token` file is never
    /// read; only an explicit `env_token` is attached.
    pub fn new_in_instance_dir(
        name: Option<&str>,
        api_override: Option<&str>,
        env_token: Option<&str>,
        instance_dir: &std::path::Path,
        format: OutputFormat,
    ) -> Result<Self> {
        let base_url =
            crate::http::resolve_base_url_in_instance_dir(name, api_override, instance_dir)?;
        let api_token = Self::resolve_api_token_in(api_override, env_token, instance_dir);

        let client = build_http_client(
            &base_url,
            reqwest::Client::builder().timeout(DEFAULT_REQUEST_TIMEOUT),
        )
        .context("failed to create HTTP client")?;
        let upgrade_client = build_http_client(
            &base_url,
            reqwest::Client::builder().connect_timeout(Duration::from_secs(30)),
        )
        .context("failed to create upgrade HTTP client")?;

        let local_dir = api_override.is_none().then(|| instance_dir.to_path_buf());
        let (transport, upgrade_transport) = match local_dir.clone() {
            Some(dir) => (
                Transport::local(
                    client,
                    dir.clone(),
                    DEFAULT_REQUEST_TIMEOUT,
                    Some(DEFAULT_REQUEST_TIMEOUT),
                ),
                Transport::local(upgrade_client, dir, Duration::from_secs(30), None),
            ),
            None => (
                Transport::tcp(client, Some(DEFAULT_REQUEST_TIMEOUT)),
                Transport::tcp(upgrade_client, None),
            ),
        };

        Ok(Self {
            transport,
            upgrade_transport,
            base_url,
            format,
            api_token,
            dump: false,
            instance_dir: local_dir,
        })
    }

    /// Create a `--dump-request` client without discovering a running daemon or
    /// reading `api-token` from disk.
    pub fn new_dump(api_override: Option<&str>, format: OutputFormat) -> Result<Self> {
        let base_url = match api_override {
            Some(api) if api.starts_with("http://") || api.starts_with("https://") => {
                api.to_string()
            }
            Some(api) => format!("http://{api}"),
            None => "http://127.0.0.1:1".to_string(),
        };
        let client = build_http_client(
            &base_url,
            reqwest::Client::builder().timeout(Duration::from_secs(30)),
        )
        .context("failed to create HTTP client")?;
        let upgrade_client = build_http_client(
            &base_url,
            reqwest::Client::builder().connect_timeout(Duration::from_secs(30)),
        )
        .context("failed to create upgrade HTTP client")?;

        Ok(Self {
            transport: Transport::tcp(client, Some(DEFAULT_REQUEST_TIMEOUT)),
            upgrade_transport: Transport::tcp(upgrade_client, None),
            base_url,
            format,
            api_token: None,
            dump: true,
            instance_dir: None,
        })
    }

    /// Resolve the API bearer token from `env_token` (`X0X_API_TOKEN`) and,
    /// only when `api_override` is `None`, the instance's local `api-token` file.
    ///
    /// With `--api` (`api_override.is_some()`), the local `api-token` file is
    /// never read so a local daemon's secret is never attached to requests
    /// aimed at another host or port.
    pub fn resolve_api_token_in(
        api_override: Option<&str>,
        env_token: Option<&str>,
        instance_dir: &std::path::Path,
    ) -> Option<String> {
        let explicit = env_token
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string);
        if api_override.is_some() {
            return explicit;
        }
        explicit.or_else(|| read_api_token_in(instance_dir))
    }

    /// The instance's local data directory (`None` with `--api`).
    pub fn instance_dir(&self) -> Option<&std::path::Path> {
        self.instance_dir.as_deref()
    }

    /// Enable `--dump-request` mode: every verb prints
    /// `{"method","path","body"}` (body is the query pairs for GETs) and
    /// returns a synthetic `{"ok":true}` without contacting any daemon.
    /// The dispatch-to-wire parity tests drive this so request SHAPES are
    /// provable for every command, no daemon required.
    pub fn dump_requests(mut self, dump: bool) -> Self {
        self.dump = dump;
        self
    }

    /// Whether `--dump-request` mode is on: no daemon is contacted, so
    /// side-effectful outputs (like the #1354 doctor bundle) must not run.
    pub fn dumping_requests(&self) -> bool {
        self.dump
    }

    /// Emit one dumped request and return the synthetic response.
    fn emit_dump(
        &self,
        method: &str,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        println!(
            "{}",
            serde_json::json!({
                "method": method,
                "path": path,
                "body": body.unwrap_or(serde_json::Value::Null),
            })
        );
        Ok(serde_json::json!({ "ok": true }))
    }

    /// Base URL for `name` and `api_override`.
    ///
    /// Priority matches [`DaemonClient::new`]: `api_override`, then the port
    /// file for `name` (or the default `x0x` instance when `name` is `None`).
    /// A missing or empty port file is an error — it never falls back to a
    /// hardcoded port or another instance.
    pub fn resolve_base_url(
        name: Option<&str>,
        api_override: Option<&str>,
        data_dir: &std::path::Path,
    ) -> Result<String> {
        crate::http::resolve_base_url(name, api_override, data_dir)
    }

    /// Build a request with the API token attached.
    fn auth_headers(&self) -> reqwest::header::HeaderMap {
        let mut headers = reqwest::header::HeaderMap::new();
        if let Some(ref token) = self.api_token {
            if let Ok(val) = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")) {
                headers.insert(reqwest::header::AUTHORIZATION, val);
            }
        }
        headers
    }

    fn request_base_url(&self) -> &str {
        self.transport.request_base_url(&self.base_url)
    }

    async fn send_request(
        &self,
        req: reqwest::RequestBuilder,
        context_msg: &'static str,
    ) -> Result<reqwest::Response> {
        self.transport
            .send(&self.base_url, req)
            .await
            .map_err(|err| match err {
                TransportError::LocalSocket(lse) => anyhow::Error::new(lse),
                TransportError::Reqwest(re) => anyhow::Error::new(re).context(context_msg),
                other => anyhow::Error::new(other).context(context_msg),
            })
    }

    /// Check if daemon is reachable. Returns an error with a helpful message if not.
    pub async fn ensure_running(&self) -> Result<()> {
        if self.dump {
            return Ok(());
        }
        let req = self
            .transport
            .http()
            .get(format!("{}/health", self.request_base_url()))
            .timeout(Duration::from_secs(2));
        match self.transport.send(&self.base_url, req).await {
            Ok(r) if r.status().is_success() => Ok(()),
            Err(TransportError::LocalSocket(err)) => Err(anyhow::Error::new(err)),
            _ => anyhow::bail!("Daemon is not running. Start it with: x0x start"),
        }
    }

    /// Send a GET request.
    pub async fn get(&self, path: &str) -> Result<serde_json::Value> {
        if self.dump {
            return self.emit_dump("GET", path, None);
        }
        let resp = self
            .send_request(self.get_request(path), "request failed — is x0xd running?")
            .await?;
        self.handle_response(resp).await
    }

    fn get_request(&self, path: &str) -> reqwest::RequestBuilder {
        self.transport
            .http()
            .get(format!("{}{}", self.request_base_url(), path))
            .headers(self.auth_headers())
    }

    /// Send a GET with a per-request timeout (overrides the client default).
    ///
    /// Used by `doctor`'s first `/health` probe so a wedged daemon cannot
    /// hold the report for the full 30 s client timeout.
    pub async fn get_with_timeout(
        &self,
        path: &str,
        timeout: Duration,
    ) -> Result<serde_json::Value> {
        if self.dump {
            return self.emit_dump("GET", path, None);
        }
        let req = self
            .transport
            .http()
            .get(format!("{}{}", self.request_base_url(), path))
            .headers(self.auth_headers())
            .timeout(timeout);
        let resp = self
            .send_request(req, "request failed — is x0xd running?")
            .await?;
        self.handle_response(resp).await
    }

    /// Send a GET request with query parameters.
    pub async fn get_query(&self, path: &str, query: &[(&str, &str)]) -> Result<serde_json::Value> {
        if self.dump {
            let body = serde_json::Map::from_iter(
                query.iter().map(|(k, v)| ((*k).to_string(), json_str(v))),
            );
            return self.emit_dump("GET", path, Some(serde_json::Value::Object(body)));
        }
        let req = self
            .transport
            .http()
            .get(format!("{}{}", self.request_base_url(), path))
            .headers(self.auth_headers())
            .query(query);
        let resp = self.send_request(req, "request failed").await?;
        self.handle_response(resp).await
    }

    /// Send a GET request with query parameters and an explicit per-request timeout.
    pub async fn get_query_with_timeout(
        &self,
        path: &str,
        query: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<serde_json::Value> {
        if self.dump {
            let body = serde_json::Map::from_iter(
                query.iter().map(|(k, v)| ((*k).to_string(), json_str(v))),
            );
            return self.emit_dump("GET", path, Some(serde_json::Value::Object(body)));
        }
        let req = self
            .transport
            .http()
            .get(format!("{}{}", self.request_base_url(), path))
            .headers(self.auth_headers())
            .query(query)
            .timeout(timeout);
        let resp = self.send_request(req, "request failed").await?;
        self.handle_response(resp).await
    }

    /// Send a DELETE request with query parameters.
    pub async fn delete_query(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<serde_json::Value> {
        if self.dump {
            let body = serde_json::Map::from_iter(
                query.iter().map(|(k, v)| ((*k).to_string(), json_str(v))),
            );
            return self.emit_dump("DELETE", path, Some(serde_json::Value::Object(body)));
        }
        let req = self.delete_request(path).query(query);
        let resp = self.send_request(req, "request failed").await?;
        self.handle_response(resp).await
    }

    /// Send a POST request with a JSON body.
    pub async fn post<T: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<serde_json::Value> {
        if self.dump {
            let value = serde_json::to_value(body).context("dump: serialize body")?;
            return self.emit_dump("POST", path, Some(value));
        }
        let resp = self
            .send_request(self.post_request(path, body), "request failed")
            .await?;
        self.handle_response(resp).await
    }

    /// Send a POST with a JSON body and return the HTTP status together
    /// with the parsed body, without turning a non-2xx status into an
    /// error (#2416: the caller decides on a typed status, e.g. a 404/405
    /// from an older daemon).
    pub async fn post_with_status<T: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<(u16, serde_json::Value)> {
        if self.dump {
            let value = serde_json::to_value(body).context("dump: serialize body")?;
            return Ok((200, self.emit_dump("POST", path, Some(value))?));
        }
        let resp = self
            .send_request(self.post_request(path, body), "request failed")
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await.context("failed to read response body")?;
        let parsed = if text.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({ "error": text }))
        };
        Ok((status, parsed))
    }

    /// Send a POST with a JSON body and a per-request timeout (overrides the
    /// client default).
    pub async fn post_with_timeout<T: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &T,
        timeout: Duration,
    ) -> Result<serde_json::Value> {
        if self.dump {
            let value = serde_json::to_value(body).context("dump: serialize body")?;
            return self.emit_dump("POST", path, Some(value));
        }
        let resp = self
            .send_request(
                self.post_request_with_timeout(path, body, timeout),
                "request failed",
            )
            .await?;
        self.handle_response(resp).await
    }

    fn post_request<T: Serialize + ?Sized>(&self, path: &str, body: &T) -> reqwest::RequestBuilder {
        self.post_request_with_timeout(path, body, post_timeout(path))
    }

    fn post_request_with_timeout<T: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &T,
        timeout: Duration,
    ) -> reqwest::RequestBuilder {
        self.transport
            .http()
            .post(format!("{}{}", self.request_base_url(), path))
            .headers(self.auth_headers())
            .timeout(timeout)
            .json(body)
    }
    /// Send a POST request with no body.
    pub async fn post_empty(&self, path: &str) -> Result<serde_json::Value> {
        if self.dump {
            return self.emit_dump("POST", path, None);
        }
        let endpoint = path.split_once('?').map_or(path, |(endpoint, _)| endpoint);
        let req = self.post_empty_request(path)?;
        let resp = if endpoint == "/upgrade/apply" {
            self.upgrade_transport
                .send_without_total_timeout(&self.base_url, req)
                .await
                .map_err(|err| match err {
                    TransportError::LocalSocket(lse) => anyhow::Error::new(lse),
                    TransportError::Reqwest(re) => anyhow::Error::new(re).context("request failed"),
                    other => anyhow::Error::new(other).context("request failed"),
                })?
        } else {
            self.send_request(req, "request failed").await?
        };
        self.handle_response(resp).await
    }

    fn post_empty_request(&self, path: &str) -> Result<reqwest::RequestBuilder> {
        let endpoint = path.split_once('?').map_or(path, |(endpoint, _)| endpoint);
        let req_base = self.request_base_url();
        let request = if endpoint == "/upgrade/apply" {
            // Staging can exceed an hour. A separate client has no total
            // request timeout; clearing a Request timeout would still inherit
            // the normal client's 30-second default. Connection setup remains
            // bounded. The server owns eligibility, holds and cancellation.
            self.upgrade_transport
                .http()
                .post(format!("{req_base}{path}"))
        } else {
            self.transport
                .http()
                .post(format!("{req_base}{path}"))
                .timeout(post_timeout(path))
        };
        Ok(request.headers(self.auth_headers()))
    }

    /// Send a PATCH request with a JSON body.
    pub async fn patch<T: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<serde_json::Value> {
        if self.dump {
            let value = serde_json::to_value(body).context("dump: serialize body")?;
            return self.emit_dump("PATCH", path, Some(value));
        }
        let req = self
            .transport
            .http()
            .patch(format!("{}{}", self.request_base_url(), path))
            .headers(self.auth_headers())
            .json(body);
        let resp = self.send_request(req, "request failed").await?;
        self.handle_response(resp).await
    }

    /// Send a PUT request with a JSON body.
    pub async fn put<T: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<serde_json::Value> {
        if self.dump {
            let value = serde_json::to_value(body).context("dump: serialize body")?;
            return self.emit_dump("PUT", path, Some(value));
        }
        let req = self
            .transport
            .http()
            .put(format!("{}{}", self.request_base_url(), path))
            .headers(self.auth_headers())
            .json(body);
        let resp = self.send_request(req, "request failed").await?;
        self.handle_response(resp).await
    }
    /// Send a DELETE request with a JSON body.
    ///
    /// A handful of REST endpoints (e.g. `DELETE /owner/agents/:id`) accept
    /// an optional body alongside the path; axum's `Option<Json<T>>`
    /// extractor reads it only when a body is present.
    pub async fn delete_with_body<T: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<serde_json::Value> {
        if self.dump {
            let value = serde_json::to_value(body).context("dump: serialize body")?;
            return self.emit_dump("DELETE", path, Some(value));
        }
        let req = self.delete_request(path).json(body);
        let resp = self.send_request(req, "request failed").await?;
        self.handle_response(resp).await
    }

    /// Send a DELETE request.
    pub async fn delete(&self, path: &str) -> Result<serde_json::Value> {
        if self.dump {
            return self.emit_dump("DELETE", path, None);
        }
        let resp = self
            .send_request(self.delete_request(path), "request failed")
            .await?;
        self.handle_response(resp).await
    }

    fn delete_request(&self, path: &str) -> reqwest::RequestBuilder {
        self.transport
            .http()
            .delete(format!("{}{}", self.request_base_url(), path))
            .headers(self.auth_headers())
            .timeout(delete_timeout(path))
    }

    /// Get a streaming response (for SSE).
    pub async fn get_stream(&self, path: &str) -> Result<reqwest::Response> {
        if self.dump {
            // Emit the request shape, then stop: there is no daemon to
            // stream from and no Response to fabricate.
            let _ = self.emit_dump("GET", path, None)?;
            anyhow::bail!("--dump-request: streaming stopped after request dump");
        }
        let req = self
            .transport
            .http()
            .get(format!("{}{}", self.request_base_url(), path))
            .headers(self.auth_headers())
            .timeout(Duration::from_secs(86400)); // 24h for streaming
        let resp = self.send_request(req, "request failed").await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body: serde_json::Value = resp.json().await.unwrap_or_default();
            return Err(self.annotate_unauthorized(status, error_from_body(status, &body)));
        }
        Ok(resp)
    }

    /// Stream `GET /events` (gossip, DM requests, group join requests, and system events).
    ///
    /// The raw response. [`Self::subscribe_events`] decodes it and reconnects.
    pub async fn events_stream(&self, backfill: Option<usize>) -> Result<reqwest::Response> {
        self.get_stream(&events_path(backfill)).await
    }

    /// Stream `GET /direct/events` (incoming direct messages and pending DM requests).
    ///
    /// The raw response. [`Self::subscribe_direct_events`] decodes it and
    /// reconnects.
    pub async fn direct_events_stream(
        &self,
        backfill: Option<usize>,
        include_protocol: bool,
    ) -> Result<reqwest::Response> {
        self.get_stream(&direct_events_path(backfill, include_protocol))
            .await
    }

    /// Subscribe to `GET /events`. See [`crate::events`].
    pub async fn subscribe_events(&self, options: EventStreamOptions) -> Result<EventStream> {
        self.subscribe(events_path(options.backfill)).await
    }

    /// Subscribe to `GET /direct/events`. See [`crate::events`].
    pub async fn subscribe_direct_events(
        &self,
        options: EventStreamOptions,
    ) -> Result<EventStream> {
        let path = direct_events_path(options.backfill, options.include_protocol);
        self.subscribe(path).await
    }

    /// Subscribe to `GET /presence/events`. Each connection starts with the
    /// agents that are online now.
    pub async fn subscribe_presence_events(&self) -> Result<EventStream> {
        self.subscribe("/presence/events".to_string()).await
    }

    /// Subscribe to `GET /peers/events`.
    pub async fn subscribe_peer_events(&self) -> Result<EventStream> {
        self.subscribe("/peers/events".to_string()).await
    }

    async fn subscribe(&self, path: String) -> Result<EventStream> {
        if self.dump {
            let _ = self.emit_dump("GET", &path, None)?;
            anyhow::bail!("--dump-request: streaming stopped after request dump");
        }
        let source = DaemonSource::new(
            self.base_url.clone(),
            self.instance_dir.clone(),
            path,
            self.auth_headers(),
        )?;
        EventStream::connect(source).await
    }

    /// #477: GET that returns the parsed body even for non-2xx (the
    /// join-status 404 carries the terminal outcome).
    pub async fn get_with_error_body(&self, path: &str) -> Result<serde_json::Value> {
        if self.dump {
            return self.emit_dump("GET", path, None);
        }
        let req = self
            .transport
            .http()
            .get(format!("{}{}", self.request_base_url(), path))
            .headers(self.auth_headers());
        let resp = self
            .send_request(req, "request failed — is x0xd running?")
            .await?;
        let status = resp.status();
        let text = resp.text().await.context("failed to read response body")?;
        let body: serde_json::Value = if text.trim().is_empty() {
            serde_json::json!({ "status": status.as_u16() })
        } else {
            serde_json::from_str(&text).context("failed to parse response")?
        };
        // #477 (r3 item 5): ONLY 404 passes through with its body (the
        // join-status terminal shape); every other non-2xx is an error so
        // auth/server failures never print as terminal outcomes.
        if status.is_success() || status.as_u16() == 404 {
            let mut body = body;
            if let serde_json::Value::Object(map) = &mut body {
                map.entry("status".to_string())
                    .or_insert(serde_json::Value::from(status.as_u16()));
            }
            return Ok(body);
        }
        Err(self.annotate_unauthorized(status, error_from_body(status, &body)))
    }

    async fn handle_response(&self, resp: reqwest::Response) -> Result<serde_json::Value> {
        let status = resp.status();
        response_body(resp, None)
            .await
            .map_err(|err| self.annotate_unauthorized(status, err))
    }

    fn annotate_unauthorized(
        &self,
        status: reqwest::StatusCode,
        err: anyhow::Error,
    ) -> anyhow::Error {
        if status == reqwest::StatusCode::UNAUTHORIZED
            && self.instance_dir.is_none()
            && self.api_token.is_none()
        {
            anyhow::anyhow!(
                "{err}; `--api` never reads the local api-token file — set X0X_API_TOKEN"
            )
        } else {
            err
        }
    }

    /// Send the request of an operation that older daemons may lack
    /// (ADR 0116 §5), and return the response body.
    ///
    /// `body` is sent as JSON for every method except GET. Errors are those
    /// of [`Self::get`] and [`Self::post`], except that a 404 reports an
    /// unsupported operation: see [`NewerOperation`].
    pub async fn request_newer(
        &self,
        op: &NewerOperation,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let body = match op.method {
            x0x_api::api::Method::Get => None,
            _ => body,
        };
        if self.dump {
            return self.emit_dump(&op.method.to_string(), op.path, body.cloned());
        }
        let method = match op.method {
            x0x_api::api::Method::Get => reqwest::Method::GET,
            x0x_api::api::Method::Post => reqwest::Method::POST,
            x0x_api::api::Method::Put => reqwest::Method::PUT,
            x0x_api::api::Method::Patch => reqwest::Method::PATCH,
            x0x_api::api::Method::Delete => reqwest::Method::DELETE,
        };
        let mut request = self
            .transport
            .http()
            .request(method, format!("{}{}", self.request_base_url(), op.path))
            .headers(self.auth_headers());
        if let Some(body) = body {
            request = request.json(body);
        }
        let resp = self
            .send_request(request, "request failed — is x0xd running?")
            .await?;
        let status = resp.status();
        response_body(resp, Some(op))
            .await
            .map_err(|err| self.annotate_unauthorized(status, err))
    }

    /// Ensure the daemon is running, send the request of an operation that
    /// older daemons may lack, and print the response.
    pub async fn run_newer(
        &self,
        op: &NewerOperation,
        body: Option<&serde_json::Value>,
    ) -> Result<()> {
        self.ensure_running().await?;
        let resp = self.request_newer(op, body).await?;
        print_value(self.format, &resp);
        Ok(())
    }

    /// Ensure the daemon is running, send a GET, and print the response.
    ///
    /// Collapses the `ensure_running -> get -> print_value` shape shared by the
    /// trivial read-only commands into a single call.
    pub async fn run_get(&self, path: &str) -> Result<()> {
        self.ensure_running().await?;
        let resp = self.get(path).await?;
        print_value(self.format, &resp);
        Ok(())
    }

    /// Ensure the daemon is running, send a GET with query params, and print.
    pub async fn run_get_query(&self, path: &str, query: &[(&str, &str)]) -> Result<()> {
        self.ensure_running().await?;
        let resp = self.get_query(path, query).await?;
        print_value(self.format, &resp);
        Ok(())
    }

    /// Ensure the daemon is running, send a DELETE, and print the response.
    pub async fn run_delete(&self, path: &str) -> Result<()> {
        self.ensure_running().await?;
        let resp = self.delete(path).await?;
        print_value(self.format, &resp);
        Ok(())
    }

    /// Query `GET /status` and parse the typed status summary.
    pub async fn status(&self) -> Result<StatusResponse> {
        let value = self.get("/status").await?;
        serde_json::from_value(value).context("failed to parse /status response")
    }

    /// Fetch all locally enrolled harnesses via `GET /owner/harnesses`.
    pub async fn list_enrolled_harnesses(&self) -> Result<Vec<ResolvedHarness>> {
        let resp = self.get("/owner/harnesses").await?;
        let entries = resp
            .get("harnesses")
            .and_then(|v| v.as_array())
            .context("unexpected GET /owner/harnesses response: missing harnesses array")?;
        let mut available = Vec::with_capacity(entries.len());
        for entry in entries {
            let label = entry
                .get("label")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if label.is_empty() {
                continue;
            }
            let sub_agent_id = entry
                .get("sub_agent_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let allow_foreign_wake = entry.get("allow_foreign_wake").and_then(|v| v.as_bool());
            let foreign_wake_profile = entry
                .get("foreign_wake_profile")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            available.push(ResolvedHarness {
                label,
                sub_agent_id,
                allow_foreign_wake,
                foreign_wake_profile,
            });
        }
        Ok(available)
    }

    /// Resolve local harness labels (and optionally all currently enrolled
    /// local harnesses) to their `sub_agent_id` via `GET /owner/harnesses`.
    pub async fn resolve_harnesses_with_all(
        &self,
        labels: &[String],
        include_all: bool,
    ) -> Result<Vec<ResolvedHarness>> {
        if !include_all && labels.is_empty() {
            return Ok(Vec::new());
        }
        let mut requested = Vec::new();
        for raw in labels {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                anyhow::bail!("harness label cannot be empty");
            }
            if !requested
                .iter()
                .any(|existing: &String| existing == trimmed)
            {
                requested.push(trimmed.to_string());
            }
        }
        let available = self.list_enrolled_harnesses().await?;
        let available_labels: Vec<&str> = available.iter().map(|h| h.label.as_str()).collect();
        let mut resolved = Vec::with_capacity(if include_all {
            available.len()
        } else {
            requested.len()
        });
        for label in requested {
            let Some(found) = available.iter().find(|h| h.label == label) else {
                let registered = if available_labels.is_empty() {
                    "none".to_string()
                } else {
                    available_labels.join(", ")
                };
                anyhow::bail!(
                    "unknown local harness label '{label}' (registered: {registered}; run `x0x harness list` to inspect enrolled harnesses)"
                );
            };
            if found.sub_agent_id.trim().is_empty() {
                anyhow::bail!("local harness '{label}' has no sub_agent_id");
            }
            resolved.push(found.clone());
        }
        if include_all {
            for found in available {
                if found.sub_agent_id.trim().is_empty() {
                    anyhow::bail!("local harness '{}' has no sub_agent_id", found.label);
                }
                if !resolved
                    .iter()
                    .any(|existing| existing.sub_agent_id == found.sub_agent_id)
                {
                    resolved.push(found);
                }
            }
        }
        Ok(resolved)
    }

    /// Resolve local harness labels to their enrolled `sub_agent_id` via
    /// `GET /owner/harnesses`.
    pub async fn resolve_harnesses(&self, labels: &[String]) -> Result<Vec<ResolvedHarness>> {
        self.resolve_harnesses_with_all(labels, false).await
    }

    /// Issue a `dm` ShareGrant via `POST /grants`.
    ///
    /// When `options.all_own_agents` is `true`, `"all_own_agents": true` is sent
    /// and `"agents"` is included only if explicit `agents` or `harnesses` are
    /// provided. When `false`, `"agents"` is sent and `"all_own_agents"` is
    /// omitted so older daemons with `deny_unknown_fields` remain compatible.
    pub async fn issue_dm_grant(
        &self,
        grantee: DmGrantGrantee,
        options: DmGrantOptions,
    ) -> Result<GrantIssueResponse> {
        let resolved_harnesses = self.resolve_harnesses(&options.harnesses).await?;
        let mut agents = options.agents;
        for harness in resolved_harnesses {
            if !agents
                .iter()
                .any(|existing| existing == &harness.sub_agent_id)
            {
                agents.push(harness.sub_agent_id);
            }
        }
        if !options.all_own_agents && agents.is_empty() {
            anyhow::bail!("agents must be non-empty when all_own_agents is false");
        }
        let mut body = serde_json::Map::new();
        match grantee {
            DmGrantGrantee::User(user) => {
                body.insert("grantee_user".to_string(), serde_json::json!(user));
            }
            DmGrantGrantee::Agent(agent) => {
                body.insert("grantee_agent".to_string(), serde_json::json!(agent));
            }
        }
        if options.all_own_agents {
            body.insert("all_own_agents".to_string(), serde_json::json!(true));
            if !agents.is_empty() {
                body.insert("agents".to_string(), serde_json::json!(agents));
            }
        } else {
            body.insert("agents".to_string(), serde_json::json!(agents));
        }
        body.insert("caps".to_string(), serde_json::json!(["dm"]));
        body.insert("ttl_secs".to_string(), serde_json::json!(options.ttl_secs));
        if !options.deliver_to.is_empty() {
            body.insert(
                "deliver_to".to_string(),
                serde_json::json!(options.deliver_to),
            );
        }
        if !options.include_names {
            body.insert("include_names".to_string(), serde_json::json!(false));
        }
        let resp = self
            .post("/grants", &serde_json::Value::Object(body))
            .await?;
        serde_json::from_value(resp).context("decode POST /grants response")
    }

    /// Get the output format.
    pub fn format(&self) -> OutputFormat {
        self.format
    }

    /// Get the base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Get the API bearer token, when one was discovered.
    pub fn api_token(&self) -> Option<&str> {
        self.api_token.as_deref()
    }

    /// List local harnesses registered with the daemon supervisor (`GET /owner/harnesses`).
    pub async fn owner_harnesses(&self) -> Result<Vec<OwnerHarnessView>> {
        let value = self.get("/owner/harnesses").await?;
        let resp: OwnerHarnessesResponse =
            serde_json::from_value(value).context("invalid GET /owner/harnesses response")?;
        Ok(resp.harnesses)
    }
}

/// One registered local harness entry returned by `GET /owner/harnesses`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerHarnessView {
    pub label: String,
    pub sub_agent_id: String,
    pub group_id: String,
    pub bin: String,
    #[serde(default)]
    pub bin_path: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub auto_wake: bool,
    #[serde(default)]
    pub allow_foreign_wake: bool,
    #[serde(default)]
    pub foreign_wake_profile: x0x_api::harness::ForeignWakeProfile,
    #[serde(default)]
    pub wake_delay_secs: u64,
    #[serde(default)]
    pub max_wakes_per_hour: usize,
    #[serde(default)]
    pub max_wakes_per_day: usize,
    #[serde(default)]
    pub foreign_wake_supported: bool,
    #[serde(default)]
    pub last_wake_error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OwnerHarnessesResponse {
    #[serde(default)]
    harnesses: Vec<OwnerHarnessView>,
}

fn direct_events_path(backfill: Option<usize>, include_protocol: bool) -> String {
    let mut query = Vec::new();
    if let Some(n) = backfill {
        query.push(format!("backfill={n}"));
    }
    if include_protocol {
        query.push("include_protocol=true".to_string());
    }
    if query.is_empty() {
        "/direct/events".to_string()
    } else {
        format!("/direct/events?{}", query.join("&"))
    }
}

/// `serde_json::Value::String` helper for the dump-mode query map.
fn json_str(v: &str) -> serde_json::Value {
    serde_json::Value::String(v.to_string())
}

/// A daemon operation that older `x0xd` releases do not serve.
///
/// ADR 0116 §5: older local API servers do not offer the new history
/// endpoints, and a client must report an unsupported operation. It must
/// not fall back to SQL. An older daemon has no route for the operation,
/// so it answers 404, usually with an empty body.
/// [`DaemonClient::run_newer`] reports that 404 as an unsupported operation
/// that names the command and says the daemon predates it. Every other
/// status keeps its usual error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewerOperation {
    /// The CLI command, as typed (`x0x history policy`).
    pub command: &'static str,
    /// The route's method.
    pub method: x0x_api::api::Method,
    /// The route's path.
    pub path: &'static str,
}

impl NewerOperation {
    /// The error for a daemon that predates this operation. The daemon's
    /// own `error` sentence, when its 404 body has one, is kept.
    fn unsupported(&self, body: Option<&serde_json::Value>) -> anyhow::Error {
        let daemon = body
            .and_then(|b| b.get("error"))
            .and_then(|e| e.as_str())
            .map(|e| format!(": {e}"))
            .unwrap_or_default();
        anyhow::anyhow!(
            "unsupported operation: `{}` needs {} {}, and this x0xd predates it \
             (HTTP 404{daemon}). Upgrade x0xd to use this command.",
            self.command,
            self.method,
            self.path,
        )
    }
}

/// Read a daemon response: its JSON body on success, an error otherwise.
///
/// `newer` names an operation that older daemons may lack; see
/// [`NewerOperation`].
async fn response_body(
    resp: reqwest::Response,
    newer: Option<&NewerOperation>,
) -> Result<serde_json::Value> {
    let status = resp.status();
    let text = resp.text().await.context("failed to read response body")?;
    // ADR 0116 §5: an older daemon has no route for a newer operation. Its
    // 404 may be empty, JSON or neither, so map it before parsing.
    if let Some(op) = newer {
        if status == reqwest::StatusCode::NOT_FOUND {
            let parsed = serde_json::from_str::<serde_json::Value>(&text).ok();
            return Err(op.unsupported(parsed.as_ref()));
        }
    }
    let body = if text.trim().is_empty() {
        serde_json::json!({ "ok": status.is_success() })
    } else {
        serde_json::from_str(&text).context("failed to parse response")?
    };

    if !status.is_success() {
        return Err(error_from_body(status, &body));
    }

    Ok(body)
}

/// Build an `anyhow::Error` from a non-success HTTP status and its JSON body.
///
/// Reads the `error` field from the body when present, falling back to
/// `"unknown error"`, and appends the numeric status code.
///
/// ADR-0066 §5: when the body also carries a machine-readable `reason`
/// (e.g. the 409 `fork_quarantined` refusal), print it alongside the
/// human sentence. A CLI user needs the explanation and the remedy, and
/// an operator scripting against the CLI needs the stable code — showing
/// only one of the two loses information the response deliberately
/// separated.
///
/// #2376: a `detail` the daemon sent is printed on its own line. A durable
/// direct send that timed out answers `outcome: "ack_unknown"`; the CLI says
/// the message may have arrived and, when the body echoes a `logical_id`,
/// prints the `x0x direct receipt` command that checks it. Bodies without
/// these fields render unchanged.
fn error_from_body(status: reqwest::StatusCode, body: &serde_json::Value) -> anyhow::Error {
    let msg = body
        .get("error")
        .and_then(|e| e.as_str())
        .unwrap_or("unknown error");
    let reason = body.get("reason").and_then(|r| r.as_str());
    let mut rendered = match reason {
        Some(reason) => format!("{} (HTTP {}, reason: {})", msg, status.as_u16(), reason),
        None => format!("{} (HTTP {})", msg, status.as_u16()),
    };
    if let Some(detail) = body.get("detail").and_then(|d| d.as_str()) {
        if !detail.is_empty() && detail != msg {
            rendered.push_str(&format!("\n  detail: {detail}"));
        }
    }
    if body.get("outcome").and_then(|o| o.as_str()) == Some("ack_unknown") {
        rendered.push_str("\n  outcome: ack_unknown (the message may still have been delivered)");
        match body.get("logical_id").and_then(|l| l.as_str()) {
            Some(logical_id) => rendered.push_str(&format!(
                "\n  check with: x0x direct receipt {logical_id} <agent_id>\
                 \n  retry:      re-run with --logical-id {logical_id} to avoid a duplicate"
            )),
            None => rendered.push_str(
                "\n  no --logical-id was sent, so x0x direct receipt cannot check this send",
            ),
        }
    }
    if msg == "recipient_rejected" || msg == "owner_rider_requires_same_owner" {
        if let Some(hint) = body
            .get("hint")
            .and_then(|h| h.as_str())
            .map(str::trim)
            .filter(|h| !h.is_empty())
        {
            rendered.push_str(&format!("\n  hint: {hint}"));
        } else if msg == "recipient_rejected" {
            if let Some(hint) = reason.and_then(recipient_gate_hint) {
                rendered.push_str(hint);
            }
        }
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        if let Some(hint) = not_found_hint(msg, reason) {
            rendered.push_str(hint);
        }
    }
    anyhow::anyhow!(rendered)
}

/// What to do about a direct send that the recipient's DM gate did not
/// deliver (#2496). The gate runs on the recipient, so the sender's own
/// contact list does not change the result.
fn recipient_gate_hint(reason: &str) -> Option<&'static str> {
    match reason {
        "reject_unverified_sender" => Some(
            "\n  cause: the recipient has not accepted this agent (known does not deliver DMs) and holds no verified owner certificate for this agent\
             \n  fix:   on the recipient, run: x0x trust set <id of this agent> trusted   (private, no network disclosure, per-machine so it does not scale; x0x agent shows the id)\
             \n  or:    for a machine in your owner set (same user.key, paired once with any one existing machine via x0x sync enroll), workaround once on this sender: x0x announce --include-user --consent   (publishes user_id and this agent's link on a public topic; persists across restarts; --withdraw-consent stops future announces but cannot erase earlier broadcasts)\
             \n  or:    for another owner, that consented announce lets the recipient queue the send for approval (x0x direct requests accept <id>)",
        ),
        "queued_pending_approval" => Some(
            "\n  held:  the recipient has not set this sender to trusted (e.g. known or unknown), so it holds the message until its owner approves it; do not send it again, each send adds a copy\
             \n  next:  on the recipient, run: x0x direct requests list, then: x0x direct requests accept <id>   (delivers once; pass --trust-sender true to trust sender for future DMs)\
             \n  or:    on the recipient, run: x0x trust set <id of this agent> trusted   (also releases DMs already queued from that agent)",
        ),
        _ => None,
    }
}

fn not_found_hint(msg: &str, reason: Option<&str>) -> Option<&'static str> {
    if msg == "recipient_key_unavailable" {
        return Some(
            "\n  next: this is not a trust decision; the recipient's capability advert has not arrived yet — wait and send again (do not run 'x0x trust set')",
        );
    }
    if reason == Some("provisioning_pending") {
        return Some(
            "\n  next: Home provisioning is still waiting for owner sync; rename works once 'x0x home' shows state: local",
        );
    }
    None
}

/// Print a JSON value according to the output format.
pub fn print_value(format: OutputFormat, value: &serde_json::Value) {
    match format {
        OutputFormat::Json => {
            if let Ok(s) = serde_json::to_string_pretty(value) {
                println!("{s}");
            }
        }
        OutputFormat::Text => {
            print_value_text(value, 0);
        }
    }
}

fn print_value_text(value: &serde_json::Value, indent: usize) {
    let pad = " ".repeat(indent);
    match value {
        serde_json::Value::Object(map) => {
            for (key, val) in map {
                match val {
                    serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                        println!("{pad}{key}:");
                        print_value_text(val, indent + 2);
                    }
                    _ => {
                        println!("{pad}{key}: {}", format_scalar(val));
                    }
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                print_value_text(item, indent);
                if indent == 0 && !arr.is_empty() {
                    println!();
                }
            }
        }
        _ => println!("{pad}{}", format_scalar(value)),
    }
}

fn format_scalar(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Null => "null".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/upgrade_now_timeout.rs"
    ));
    upgrade_now_timeout_regression_tests!();
    use super::*;

    #[test]
    fn read_api_token_uses_daemon_filename() {
        let dir = tempfile::tempdir().expect("temp dir");
        let x0x_dir = dir.path().join("x0x");
        std::fs::create_dir_all(&x0x_dir).expect("create x0x dir");
        std::fs::write(x0x_dir.join("api-token"), "test-token\n").expect("write token");
        assert_eq!(
            read_api_token_in(&dir.path().join("x0x")).as_deref(),
            Some("test-token")
        );
    }

    #[test]
    fn read_api_token_returns_none_without_token_file() {
        // An isolated data dir with no token file means no configured token
        let dir = tempfile::tempdir().expect("temp dir");
        let result = read_api_token_in(&dir.path().join("x0x"));
        assert!(
            result.is_none(),
            "should return None without a configured token"
        );
    }

    #[test]
    fn read_api_token_ignores_empty_token_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let x0x_dir = dir.path().join("x0x");
        std::fs::create_dir_all(&x0x_dir).expect("create x0x dir");
        std::fs::write(x0x_dir.join("api-token"), "  \n").expect("write token file");

        let result = read_api_token_in(&dir.path().join("x0x"));
        assert!(result.is_none(), "whitespace-only token must be ignored");
    }

    #[test]
    fn resolve_base_url_reads_port_files_and_honors_override() {
        let dir = tempfile::tempdir().expect("temp dir");
        let default_dir = dir.path().join("x0x");
        let named_dir = dir.path().join("x0x-alice");
        std::fs::create_dir_all(&default_dir).expect("create default dir");
        std::fs::create_dir_all(&named_dir).expect("create named dir");
        std::fs::write(default_dir.join("api.port"), "127.0.0.1:18100\n").expect("write port");
        std::fs::write(named_dir.join("api.port"), "127.0.0.1:18101\n").expect("write port");

        assert_eq!(
            DaemonClient::resolve_base_url(None, None, dir.path()).unwrap(),
            "http://127.0.0.1:18100"
        );
        assert_eq!(
            DaemonClient::resolve_base_url(Some("alice"), None, dir.path()).unwrap(),
            "http://127.0.0.1:18101"
        );
        assert_eq!(
            DaemonClient::resolve_base_url(Some("alice"), Some("127.0.0.1:19000"), dir.path())
                .unwrap(),
            "http://127.0.0.1:19000"
        );
        assert_eq!(
            DaemonClient::resolve_base_url(None, Some("https://api.example:8443"), dir.path())
                .unwrap(),
            "https://api.example:8443"
        );
        assert!(DaemonClient::resolve_base_url(Some("bob"), None, dir.path()).is_err());

        let empty = tempfile::tempdir().expect("empty temp dir");
        let default_err = DaemonClient::resolve_base_url(None, None, empty.path())
            .expect_err("missing default api.port must fail");
        let default_msg = format!("{default_err:#}");
        assert!(
            default_msg.contains("x0x")
                && default_msg.contains("not running")
                && default_msg.contains("missing"),
            "unexpected error for missing default api.port: {default_msg}"
        );
    }

    #[test]
    fn resolve_base_url_rejects_empty_port_files() {
        let dir = tempfile::tempdir().expect("temp dir");
        let default_dir = dir.path().join("x0x");
        let named_dir = dir.path().join("x0x-bob");
        std::fs::create_dir_all(&default_dir).expect("create default dir");
        std::fs::create_dir_all(&named_dir).expect("create named dir");
        std::fs::write(default_dir.join("api.port"), "   \n").expect("write empty default port");
        std::fs::write(named_dir.join("api.port"), "").expect("write empty named port");

        let default_err = DaemonClient::resolve_base_url(None, None, dir.path())
            .expect_err("empty default api.port must fail");
        let default_msg = format!("{default_err:#}");
        assert!(
            default_msg.contains("x0x")
                && default_msg.contains("not running")
                && default_msg.contains("empty"),
            "unexpected error for empty default api.port: {default_msg}"
        );

        let named_err = DaemonClient::resolve_base_url(Some("bob"), None, dir.path())
            .expect_err("empty named api.port must fail");
        let named_msg = format!("{named_err:#}");
        assert!(
            named_msg.contains("bob")
                && named_msg.contains("not running")
                && named_msg.contains("empty"),
            "unexpected error for empty named api.port: {named_msg}"
        );
    }

    #[test]
    fn daemon_client_debug_redacts_api_token() {
        let secret = "super-secret-daemon-token-98765";
        let client_with_token = DaemonClient {
            transport: Transport::tcp(reqwest::Client::new(), Some(DEFAULT_REQUEST_TIMEOUT)),
            upgrade_transport: Transport::tcp(reqwest::Client::new(), None),
            base_url: "http://127.0.0.1:18100".to_string(),
            format: OutputFormat::Json,
            api_token: Some(secret.to_string()),
            dump: false,
            instance_dir: None,
        };
        let dbg = format!("{client_with_token:?}");
        assert!(
            !dbg.contains(secret),
            "Debug output must redact api_token: {dbg}"
        );
        assert!(
            dbg.contains("Some(\"<hidden>\")"),
            "Debug output must show redacted token placeholder: {dbg}"
        );

        let client_without_token = DaemonClient {
            transport: Transport::tcp(reqwest::Client::new(), Some(DEFAULT_REQUEST_TIMEOUT)),
            upgrade_transport: Transport::tcp(reqwest::Client::new(), None),
            base_url: "http://127.0.0.1:18100".to_string(),
            format: OutputFormat::Text,
            api_token: None,
            dump: false,
            instance_dir: None,
        };
        let dbg_none = format!("{client_without_token:?}");
        assert!(
            dbg_none.contains("api_token: None"),
            "Debug output should keep None visible: {dbg_none}"
        );
    }

    /// WHY (ADR-0066 §5, CLI surface): a CLI user's only view of a
    /// refusal is this line. R5 removed the warn-only window on the
    /// condition that the user learns why and what to do, so the printed
    /// text must carry the prose sentence and its remedy — a raw status
    /// code, or the bare machine code, leaves an operator with a
    /// permanent unexplained failure. The `reason` is printed alongside
    /// rather than instead: scripts match the code, humans read the
    /// sentence, and showing one without the other loses information the
    /// response body deliberately separated.
    #[test]
    fn fork_quarantine_refusal_prints_the_sentence_the_remedy_and_the_code() {
        let body = serde_json::json!({
            "ok": false,
            "reason": "fork_quarantined",
            "error": "group is fork-quarantined on this node: authenticated fork evidence at \
                      revision 7 means the roster is contested, so this operation is refused \
                      here. It clears when an owner-anchored commit advances past revision 7, \
                      or immediately with the manual clear POST /groups/:id/quarantine/clear \
                      (CLI: `x0x groups quarantine clear abcd`).",
            "fork_quarantine": { "clear_with": "POST /groups/:id/quarantine/clear" },
        });
        let rendered = error_from_body(reqwest::StatusCode::CONFLICT, &body).to_string();
        assert!(
            rendered.contains("fork-quarantined") && rendered.contains("contested"),
            "the human sentence reaches the terminal: {rendered}"
        );
        assert!(
            rendered.contains("x0x groups quarantine clear"),
            "the remedy reaches the terminal, not just a status code: {rendered}"
        );
        assert!(
            rendered.contains("reason: fork_quarantined"),
            "the stable machine code is still visible for scripted callers: {rendered}"
        );
    }

    /// A body without a `reason` keeps the pre-ADR-0066 single-clause
    /// rendering — the new clause is additive, so every other error the
    /// CLI prints is byte-identical.
    #[test]
    fn error_without_reason_renders_unchanged() {
        let body = serde_json::json!({ "ok": false, "error": "group not found" });
        assert_eq!(
            error_from_body(reqwest::StatusCode::NOT_FOUND, &body).to_string(),
            "group not found (HTTP 404)"
        );
    }

    #[test]
    fn direct_send_504_timeout_prints_reason_and_detail() {
        let body = serde_json::json!({
            "ok": false,
            "error": "timeout",
            "reason": "no_live_path",
            "detail": "timed out after 1 retries over 16s",
        });
        assert_eq!(
            error_from_body(reqwest::StatusCode::GATEWAY_TIMEOUT, &body).to_string(),
            "timeout (HTTP 504, reason: no_live_path)\n  detail: timed out after 1 retries over 16s"
        );
    }

    /// #2376: the durable-send 504 body as `x0xd` builds it
    /// (`dm_error_body` + `attach_ack_unknown`). The user must learn that the
    /// message may have arrived and how to check.
    #[test]
    fn durable_send_504_ack_unknown_prints_receipt_hint() {
        let body = serde_json::json!({
            "ok": false,
            "error": "timeout",
            "reason": "ack_timeout",
            "detail": "timed out after 1 retries over 24s",
            "publish_ms": 3014,
            "ack_wait_ms": 23991,
            "elapsed_ms": 27005,
            "last_ack_publish_ms": null,
            "ack_publish_route_failed": 0,
            "outcome": "ack_unknown",
            "logical_id": "order-42",
        });
        assert_eq!(
            error_from_body(reqwest::StatusCode::GATEWAY_TIMEOUT, &body).to_string(),
            "timeout (HTTP 504, reason: ack_timeout)\n  \
             detail: timed out after 1 retries over 24s\n  \
             outcome: ack_unknown (the message may still have been delivered)\n  \
             check with: x0x direct receipt order-42 <agent_id>\n  \
             retry:      re-run with --logical-id order-42 to avoid a duplicate"
        );
    }

    /// #2376: without `--logical-id` the daemon echoes `logical_id: null`.
    /// The outcome is still printed, with no receipt command to run.
    #[test]
    fn durable_send_504_ack_unknown_without_logical_id_says_so() {
        let body = serde_json::json!({
            "ok": false,
            "error": "timeout",
            "reason": "ack_timeout",
            "detail": "timed out after 1 retries over 24s",
            "outcome": "ack_unknown",
            "logical_id": null,
        });
        let rendered = error_from_body(reqwest::StatusCode::GATEWAY_TIMEOUT, &body).to_string();
        assert!(
            rendered.contains("outcome: ack_unknown"),
            "the unknown outcome reaches the terminal: {rendered}"
        );
        assert!(
            !rendered.contains("check with:"),
            "no receipt command without a logical id: {rendered}"
        );
        assert!(
            rendered.ends_with(
                "no --logical-id was sent, so x0x direct receipt cannot check this send"
            ),
            "{rendered}"
        );
    }

    /// #2376: a non-DM error's `detail` is printed too, and a `detail` that
    /// only repeats `error` is not.
    #[test]
    fn error_detail_is_printed_once() {
        let body = serde_json::json!({
            "ok": false,
            "error": "recipient_key_unavailable",
            "detail": "no capability advert cached for agent abcd",
        });
        assert_eq!(
            error_from_body(reqwest::StatusCode::NOT_FOUND, &body).to_string(),
            "recipient_key_unavailable (HTTP 404)\n  \
             detail: no capability advert cached for agent abcd\n  \
             next: this is not a trust decision; the recipient's capability advert has not arrived yet — wait and send again (do not run 'x0x trust set')"
        );
        let repeated = serde_json::json!({ "ok": false, "error": "bad", "detail": "bad" });
        assert_eq!(
            error_from_body(reqwest::StatusCode::BAD_REQUEST, &repeated).to_string(),
            "bad (HTTP 400)"
        );
    }

    /// #2376: the hint also reaches the user through the response path the
    /// CLI uses, not only the helper.
    #[tokio::test]
    async fn durable_send_504_ack_unknown_through_response_body() {
        let rendered = rendered_error(
            504,
            r#"{"ok":false,"error":"timeout","reason":"ack_timeout","detail":"timed out","outcome":"ack_unknown","logical_id":"order-42"}"#,
            None,
        )
        .await;
        assert!(
            rendered.contains("check with: x0x direct receipt order-42 <agent_id>"),
            "{rendered}"
        );
    }

    /// #2496: the 403 body as `x0xd` builds it (`dm_error_body`) for a sender
    /// the recipient does not trust and holds no owner certificate for. The
    /// user must learn that the fix is on the recipient.
    #[test]
    fn recipient_rejected_unverified_sender_prints_the_fix() {
        let body = serde_json::json!({
            "ok": false,
            "error": "recipient_rejected",
            "reason": "reject_unverified_sender",
            "detail": "recipient rejected: reject_unverified_sender",
        });
        assert_eq!(
            error_from_body(reqwest::StatusCode::FORBIDDEN, &body).to_string(),
            "recipient_rejected (HTTP 403, reason: reject_unverified_sender)\n  \
             detail: recipient rejected: reject_unverified_sender\n  \
             cause: the recipient has not accepted this agent (known does not deliver DMs) and holds no verified owner certificate for this agent\n  \
             fix:   on the recipient, run: x0x trust set <id of this agent> trusted   (private, no network disclosure, per-machine so it does not scale; x0x agent shows the id)\n  \
             or:    for a machine in your owner set (same user.key, paired once with any one existing machine via x0x sync enroll), workaround once on this sender: x0x announce --include-user --consent   (publishes user_id and this agent's link on a public topic; persists across restarts; --withdraw-consent stops future announces but cannot erase earlier broadcasts)\n  \
             or:    for another owner, that consented announce lets the recipient queue the send for approval (x0x direct requests accept <id>)"
        );
    }

    /// #2496: a queued send is held, not lost. The user must learn not to
    /// send it again and where it is approved.
    #[test]
    fn recipient_rejected_queued_says_held_and_where_to_approve() {
        let body = serde_json::json!({
            "ok": false,
            "error": "recipient_rejected",
            "reason": "queued_pending_approval",
            "detail": "recipient rejected: queued_pending_approval",
        });
        assert_eq!(
            error_from_body(reqwest::StatusCode::FORBIDDEN, &body).to_string(),
            "recipient_rejected (HTTP 403, reason: queued_pending_approval)\n  \
             detail: recipient rejected: queued_pending_approval\n  \
             held:  the recipient has not set this sender to trusted (e.g. known or unknown), so it holds the message until its owner approves it; do not send it again, each send adds a copy\n  \
             next:  on the recipient, run: x0x direct requests list, then: x0x direct requests accept <id>   (delivers once; pass --trust-sender true to trust sender for future DMs)\n  \
             or:    on the recipient, run: x0x trust set <id of this agent> trusted   (also releases DMs already queued from that agent)"
        );
    }

    /// A contact-policy denial gets no remedy, and a reason alone does not
    /// select one: the error must be `recipient_rejected`.
    #[test]
    fn recipient_gate_hint_is_only_for_the_two_gate_reasons() {
        for reason in ["reject_blocked", "reject_machine_mismatch"] {
            let body = serde_json::json!({
                "ok": false,
                "error": "recipient_rejected",
                "reason": reason,
                "detail": format!("recipient rejected: {reason}"),
            });
            assert_eq!(
                error_from_body(reqwest::StatusCode::FORBIDDEN, &body).to_string(),
                format!(
                    "recipient_rejected (HTTP 403, reason: {reason})\n  \
                     detail: recipient rejected: {reason}"
                )
            );
        }
        let other = serde_json::json!({
            "ok": false,
            "error": "forbidden",
            "reason": "reject_unverified_sender",
        });
        assert_eq!(
            error_from_body(reqwest::StatusCode::FORBIDDEN, &other).to_string(),
            "forbidden (HTTP 403, reason: reject_unverified_sender)"
        );
    }

    /// #2496: the hint also reaches the user through the response path the
    /// CLI uses.
    #[tokio::test]
    async fn recipient_rejected_hint_through_response_body() {
        let rendered = rendered_error(
            403,
            r#"{"ok":false,"error":"recipient_rejected","reason":"queued_pending_approval","detail":"recipient rejected: queued_pending_approval"}"#,
            None,
        )
        .await;
        assert!(
            rendered.contains("next:  on the recipient, run: x0x direct requests list"),
            "{rendered}"
        );
    }

    #[test]
    fn recipient_rejected_server_hint_is_printed_directly() {
        let queued_hint = "the recipient holds this message pending their approval; do not resend (a resend queues a second copy); on the recipient, run: x0x direct requests list, then: x0x direct requests accept <id>";
        let queued_body = serde_json::json!({
            "ok": false,
            "error": "recipient_rejected",
            "reason": "queued_pending_approval",
            "detail": "recipient rejected: queued_pending_approval",
            "hint": queued_hint,
        });
        let queued_rendered =
            error_from_body(reqwest::StatusCode::FORBIDDEN, &queued_body).to_string();
        assert_eq!(
            queued_rendered,
            format!(
                "recipient_rejected (HTTP 403, reason: queued_pending_approval)\n  \
                 detail: recipient rejected: queued_pending_approval\n  \
                 hint: {queued_hint}"
            )
        );
        for fragment in [
            "holds this message",
            "do not resend",
            "second copy",
            "x0x direct requests list",
            "x0x direct requests accept <id>",
        ] {
            assert!(
                queued_rendered.contains(fragment),
                "missing {fragment:?} in {queued_rendered}"
            );
        }

        let unverified_hint = "this message was NOT held; on the recipient, run: x0x trust set <id of this agent> trusted (x0x agent shows the id) or grant dm; or on this side, run: x0x announce --include-user --consent (needs a user key) so subsequent sends queue pending approval";
        let unverified_body = serde_json::json!({
            "ok": false,
            "error": "recipient_rejected",
            "reason": "reject_unverified_sender",
            "detail": "recipient rejected: reject_unverified_sender",
            "hint": unverified_hint,
        });
        let unverified_rendered =
            error_from_body(reqwest::StatusCode::FORBIDDEN, &unverified_body).to_string();
        assert_eq!(
            unverified_rendered,
            format!(
                "recipient_rejected (HTTP 403, reason: reject_unverified_sender)\n  \
                 detail: recipient rejected: reject_unverified_sender\n  \
                 hint: {unverified_hint}"
            )
        );
        for fragment in [
            "NOT held",
            "x0x announce --include-user --consent",
            "(needs a user key)",
            "x0x trust set <id of this agent> trusted",
            "(x0x agent shows the id)",
            "grant dm",
        ] {
            assert!(
                unverified_rendered.contains(fragment),
                "missing {fragment:?} in {unverified_rendered}"
            );
        }

        let whitespace_hint_body = serde_json::json!({
            "ok": false,
            "error": "recipient_rejected",
            "reason": "queued_pending_approval",
            "detail": "recipient rejected: queued_pending_approval",
            "hint": "   ",
        });
        let fallback_rendered =
            error_from_body(reqwest::StatusCode::FORBIDDEN, &whitespace_hint_body).to_string();
        assert!(
            fallback_rendered.contains("next:  on the recipient, run: x0x direct requests list"),
            "empty/whitespace hint must fall back to recipient_gate_hint: {fallback_rendered}"
        );
    }

    #[tokio::test]
    async fn recipient_rejected_server_hint_through_response_body() {
        let queued = rendered_error(
            403,
            r#"{"ok":false,"error":"recipient_rejected","reason":"queued_pending_approval","detail":"recipient rejected: queued_pending_approval","hint":"the recipient holds this message pending their approval; do not resend (a resend queues a second copy); on the recipient, run: x0x direct requests list, then: x0x direct requests accept <id>"}"#,
            None,
        )
        .await;
        for fragment in [
            "do not resend",
            "x0x direct requests list",
            "x0x direct requests accept <id>",
        ] {
            assert!(
                queued.contains(fragment),
                "missing {fragment:?} in {queued}"
            );
        }

        let unverified = rendered_error(
            403,
            r#"{"ok":false,"error":"recipient_rejected","reason":"reject_unverified_sender","detail":"recipient rejected: reject_unverified_sender","hint":"this message was NOT held; on the recipient, run: x0x trust set <id of this agent> trusted (x0x agent shows the id) or grant dm; or on this side, run: x0x announce --include-user --consent (needs a user key) so subsequent sends queue pending approval"}"#,
            None,
        )
        .await;
        for fragment in [
            "x0x announce --include-user --consent",
            "(needs a user key)",
            "x0x trust set <id of this agent> trusted",
            "(x0x agent shows the id)",
        ] {
            assert!(
                unverified.contains(fragment),
                "missing {fragment:?} in {unverified}"
            );
        }
    }

    #[test]
    fn recipient_key_unavailable_404_prints_next_hint() {
        let with_detail = serde_json::json!({
            "ok": false,
            "error": "recipient_key_unavailable",
            "detail": "no capability advert cached for agent abcd",
        });
        assert_eq!(
            error_from_body(reqwest::StatusCode::NOT_FOUND, &with_detail).to_string(),
            "recipient_key_unavailable (HTTP 404)\n  \
             detail: no capability advert cached for agent abcd\n  \
             next: this is not a trust decision; the recipient's capability advert has not arrived yet — wait and send again (do not run 'x0x trust set')"
        );

        let without_detail = serde_json::json!({
            "ok": false,
            "error": "recipient_key_unavailable",
        });
        assert_eq!(
            error_from_body(reqwest::StatusCode::NOT_FOUND, &without_detail).to_string(),
            "recipient_key_unavailable (HTTP 404)\n  \
             next: this is not a trust decision; the recipient's capability advert has not arrived yet — wait and send again (do not run 'x0x trust set')"
        );

        let non_404 = serde_json::json!({
            "ok": false,
            "error": "recipient_key_unavailable",
        });
        assert_eq!(
            error_from_body(reqwest::StatusCode::CONFLICT, &non_404).to_string(),
            "recipient_key_unavailable (HTTP 409)"
        );
    }

    #[tokio::test]
    async fn recipient_key_unavailable_404_hint_through_response_body() {
        let rendered = rendered_error(
            404,
            r#"{"ok":false,"error":"recipient_key_unavailable","detail":"no capability advert cached"}"#,
            None,
        )
        .await;
        assert!(
            rendered.contains("next: this is not a trust decision"),
            "{rendered}"
        );
        assert!(
            rendered.contains("do not run 'x0x trust set'"),
            "{rendered}"
        );
    }

    #[test]
    fn home_rename_404_provisioning_pending_prints_next_hint() {
        let with_pr2721_hint = serde_json::json!({
            "ok": false,
            "error": "no Home provisioned",
            "reason": "provisioning_pending",
            "hint": "Home provisioning is waiting for owner sync; retry once `x0x home` shows state: local",
        });
        assert_eq!(
            error_from_body(reqwest::StatusCode::NOT_FOUND, &with_pr2721_hint).to_string(),
            "no Home provisioned (HTTP 404, reason: provisioning_pending)\n  \
             next: Home provisioning is still waiting for owner sync; rename works once 'x0x home' shows state: local"
        );

        let reason_only = serde_json::json!({
            "ok": false,
            "error": "no Home provisioned",
            "reason": "provisioning_pending",
        });
        assert_eq!(
            error_from_body(reqwest::StatusCode::NOT_FOUND, &reason_only).to_string(),
            "no Home provisioned (HTTP 404, reason: provisioning_pending)\n  \
             next: Home provisioning is still waiting for owner sync; rename works once 'x0x home' shows state: local"
        );

        let plain_404 = serde_json::json!({
            "ok": false,
            "error": "no Home provisioned",
        });
        assert_eq!(
            error_from_body(reqwest::StatusCode::NOT_FOUND, &plain_404).to_string(),
            "no Home provisioned (HTTP 404)"
        );

        let other_reason = serde_json::json!({
            "ok": false,
            "error": "no Home provisioned",
            "reason": "other",
        });
        assert_eq!(
            error_from_body(reqwest::StatusCode::NOT_FOUND, &other_reason).to_string(),
            "no Home provisioned (HTTP 404, reason: other)"
        );

        assert_eq!(
            error_from_body(reqwest::StatusCode::CONFLICT, &reason_only).to_string(),
            "no Home provisioned (HTTP 409, reason: provisioning_pending)"
        );
    }

    #[tokio::test]
    async fn home_rename_404_provisioning_pending_hint_through_response_body() {
        let rendered = rendered_error(
            404,
            r#"{"ok":false,"error":"no Home provisioned","reason":"provisioning_pending"}"#,
            None,
        )
        .await;
        assert!(
            rendered.contains(
                "next: Home provisioning is still waiting for owner sync; rename works once 'x0x home' shows state: local"
            ),
            "{rendered}"
        );
    }

    #[test]
    fn owner_rider_requires_same_owner_prints_detail_and_hint() {
        let body = serde_json::json!({
            "ok": false,
            "error": "owner_rider_requires_same_owner",
            "detail": "owner-to-rider direct messages (--to-rider / target_sub_agent_id) require the same owner; the recipient daemon belongs to a different verified owner",
            "hint": "for a rider on another owner's daemon, use: x0x harness dm --as <label> <daemon_agent_id> <sub_agent_id> <message> (POST /rider/dm/send)",
        });
        let rendered = error_from_body(reqwest::StatusCode::FORBIDDEN, &body).to_string();
        assert!(
            rendered.starts_with("owner_rider_requires_same_owner (HTTP 403)"),
            "{rendered}"
        );
        assert!(rendered.contains("\n  detail: "), "{rendered}");
        assert!(
            rendered.contains("\n  hint: for a rider on another owner's daemon, use: x0x harness dm --as <label> <daemon_agent_id> <sub_agent_id> <message>"),
            "{rendered}"
        );
    }

    /// #2376: a durable send outlives the 30 s client default; only
    /// `POST /direct/send` gets the longer timeout.
    #[test]
    fn issue2376_direct_send_post_uses_its_own_timeout() {
        let http = reqwest::Client::builder()
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .build()
            .expect("client");
        let client = DaemonClient {
            transport: Transport::tcp(http.clone(), Some(DEFAULT_REQUEST_TIMEOUT)),
            upgrade_transport: Transport::tcp(http, None),
            base_url: "http://127.0.0.1:1".into(),
            format: OutputFormat::Json,
            api_token: None,
            dump: false,
            instance_dir: None,
        };
        for (path, expected) in [
            ("/direct/send", Duration::from_secs(90)),
            ("/direct/send?x=1", Duration::from_secs(90)),
            ("/direct/send/", Duration::from_secs(30)),
            ("/direct/sendx", Duration::from_secs(30)),
            ("/agents/connect", Duration::from_secs(30)),
            ("/groups", Duration::from_secs(30)),
        ] {
            let request = client
                .post_request(path, &serde_json::json!({}))
                .build()
                .expect("request");
            assert_eq!(request.method(), reqwest::Method::POST);
            assert_eq!(request.timeout().copied(), Some(expected), "{path}");
        }
        assert_eq!(direct_send_timeout_for(None), DIRECT_SEND_TIMEOUT);
        assert_eq!(
            direct_send_timeout_for(Some(20_000)),
            DIRECT_SEND_ACK_TIMEOUT_CLI_TIMEOUT
        );
        let override_req = client
            .post_request_with_timeout(
                "/direct/send",
                &serde_json::json!({}),
                direct_send_timeout_for(Some(20_000)),
            )
            .build()
            .expect("override request");
        assert_eq!(
            override_req.timeout().copied(),
            Some(Duration::from_secs(125))
        );
    }

    #[tokio::test]
    async fn direct_send_202_queued_is_returned_as_non_error() {
        let client = DaemonClient {
            transport: Transport::tcp(reqwest::Client::new(), Some(DEFAULT_REQUEST_TIMEOUT)),
            upgrade_transport: Transport::tcp(reqwest::Client::new(), None),
            base_url: "http://127.0.0.1:1".into(),
            format: OutputFormat::Json,
            api_token: None,
            dump: false,
            instance_dir: None,
        };
        let body = client
            .handle_response(canned(
                202,
                r#"{"ok":true,"outcome":"queued","queued_after":"ack_timeout","logical_id":"auto:11111111-1111-4111-8111-111111111111","deliver_until_ms":1800000900000}"#,
            ))
            .await
            .expect("202 queued must succeed as non-error");
        assert_eq!(body["ok"], true);
        assert_eq!(body["outcome"], "queued");
        assert_eq!(body["queued_after"], "ack_timeout");
        assert_eq!(
            body["logical_id"],
            "auto:11111111-1111-4111-8111-111111111111"
        );
    }

    #[test]
    fn file_control_posts_use_direct_send_timeout() {
        let http = reqwest::Client::builder()
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .build()
            .expect("client");
        let client = DaemonClient {
            transport: Transport::tcp(http.clone(), Some(DEFAULT_REQUEST_TIMEOUT)),
            upgrade_transport: Transport::tcp(http, None),
            base_url: "http://127.0.0.1:1".into(),
            format: OutputFormat::Json,
            api_token: None,
            dump: false,
            instance_dir: None,
        };
        for (path, expected) in [
            ("/files/send", DIRECT_SEND_TIMEOUT),
            ("/files/send?q=1", DIRECT_SEND_TIMEOUT),
            ("/files/accept/tx-1", DIRECT_SEND_TIMEOUT),
            ("/files/accept/tx-1?q=1", DIRECT_SEND_TIMEOUT),
            ("/files/reject/tx-1", DIRECT_SEND_TIMEOUT),
            ("/files/reject/tx-1?q=1", DIRECT_SEND_TIMEOUT),
            ("/files/requests/tx-1/accept", DIRECT_SEND_TIMEOUT),
            ("/files/requests/tx-1/accept?q=1", DIRECT_SEND_TIMEOUT),
            ("/files/send/", DEFAULT_REQUEST_TIMEOUT),
            ("/files/accept/", DEFAULT_REQUEST_TIMEOUT),
            ("/files/accept/a/b", DEFAULT_REQUEST_TIMEOUT),
            ("/files/reject/", DEFAULT_REQUEST_TIMEOUT),
            ("/files/requests//accept", DEFAULT_REQUEST_TIMEOUT),
            ("/files/requests/a/b/accept", DEFAULT_REQUEST_TIMEOUT),
            ("/files/requests/tx-1", DEFAULT_REQUEST_TIMEOUT),
            ("/files/transfers", DEFAULT_REQUEST_TIMEOUT),
        ] {
            let post_req = client
                .post_request(path, &serde_json::json!({}))
                .build()
                .expect("post request");
            assert_eq!(post_req.method(), reqwest::Method::POST);
            assert_eq!(post_req.timeout().copied(), Some(expected), "post {path}");

            let empty_req = client
                .post_empty_request(path)
                .expect("post_empty builder")
                .build()
                .expect("empty request");
            assert_eq!(empty_req.method(), reqwest::Method::POST);
            assert_eq!(
                empty_req.timeout().copied(),
                Some(expected),
                "post_empty {path}"
            );
        }

        // Stranger decline is DELETE /files/requests/:id.
        for (path, expected) in [
            ("/files/requests/tx-1", DIRECT_SEND_TIMEOUT),
            ("/files/requests/tx-1?q=1", DIRECT_SEND_TIMEOUT),
            ("/files/requests/", DEFAULT_REQUEST_TIMEOUT),
            ("/files/requests/a/b", DEFAULT_REQUEST_TIMEOUT),
            ("/files/requests/tx-1/accept", DEFAULT_REQUEST_TIMEOUT),
            ("/files/transfers/tx-1", DEFAULT_REQUEST_TIMEOUT),
            (
                "/files/transfers/tx-1?delete_file=true",
                DEFAULT_REQUEST_TIMEOUT,
            ),
        ] {
            let delete_req = client.delete_request(path).build().expect("delete request");
            assert_eq!(delete_req.method(), reqwest::Method::DELETE);
            assert_eq!(
                delete_req.timeout().copied(),
                Some(expected),
                "delete {path}"
            );
        }
    }

    /// An operation older daemons lack, for the ADR 0116 §5 tests below.
    const NEWER_PROBE: NewerOperation = NewerOperation {
        command: "x0x history policy",
        method: x0x_api::api::Method::Get,
        path: "/history/policy",
    };

    /// A canned daemon response: no socket, no process.
    fn canned(status: u16, body: &'static str) -> reqwest::Response {
        reqwest::Response::from(
            http::Response::builder()
                .status(status)
                .body(body)
                .expect("canned response"),
        )
    }

    async fn rendered_error(
        status: u16,
        body: &'static str,
        newer: Option<&NewerOperation>,
    ) -> String {
        response_body(canned(status, body), newer)
            .await
            .expect_err("a non-2xx status is an error")
            .to_string()
    }

    fn assert_unsupported(rendered: &str) {
        assert!(
            rendered.contains("unsupported operation")
                && rendered.contains("`x0x history policy`")
                && rendered.contains("GET /history/policy")
                && rendered.contains("predates"),
            "a 404 must name the operation and say the daemon predates it: {rendered}"
        );
        assert!(
            !rendered.contains("unknown error"),
            "a 404 must not print as an unknown error: {rendered}"
        );
    }

    /// WHY (ADR 0116 §5, Codex E r1 P2): an older daemon has no route for a
    /// new history operation, so axum answers an empty 404. The client must
    /// report an unsupported operation, not `unknown error (HTTP 404)`.
    #[tokio::test]
    async fn adr0116_unsupported_empty_404_names_the_operation() {
        assert_unsupported(&rendered_error(404, "", Some(&NEWER_PROBE)).await);
    }

    /// A JSON 404 (a daemon with a JSON fallback, or a proxy) maps the same
    /// way. The daemon's own sentence is kept, not dropped.
    #[tokio::test]
    async fn adr0116_unsupported_json_404_names_the_operation() {
        let rendered = rendered_error(
            404,
            r#"{"ok":false,"error":"no such route"}"#,
            Some(&NEWER_PROBE),
        )
        .await;
        assert_unsupported(&rendered);
        assert!(rendered.contains("no such route"), "{rendered}");
    }

    /// A non-JSON 404 body (an HTML or plain-text page from something in
    /// front of the daemon) is still an unsupported operation, not a parse
    /// failure.
    #[tokio::test]
    async fn adr0116_unsupported_non_json_404_names_the_operation() {
        assert_unsupported(&rendered_error(404, "Not Found", Some(&NEWER_PROBE)).await);
    }

    /// Control: every other status keeps exactly the error it had before,
    /// so auth, conflict and server failures are never reported as an old
    /// daemon.
    #[tokio::test]
    async fn adr0116_unsupported_leaves_other_statuses_unchanged() {
        let cases: [(u16, &'static str, &str); 5] = [
            (401, "", "unknown error (HTTP 401)"),
            (
                403,
                r#"{"ok":false,"error":"durable API token required"}"#,
                "durable API token required (HTTP 403)",
            ),
            (
                409,
                r#"{"ok":false,"error":"another history retention operation is running","reason":"history_retention_busy"}"#,
                "another history retention operation is running (HTTP 409, reason: history_retention_busy)",
            ),
            (
                500,
                r#"{"ok":false,"error":"history store failed"}"#,
                "history store failed (HTTP 500)",
            ),
            (400, r#"{"ok":false,"error":"bad body"}"#, "bad body (HTTP 400)"),
        ];
        for (status, body, expected) in cases {
            assert_eq!(
                rendered_error(status, body, Some(&NEWER_PROBE)).await,
                expected,
                "HTTP {status} with a newer operation"
            );
            assert_eq!(
                rendered_error(status, body, None).await,
                expected,
                "HTTP {status} without one"
            );
        }
    }

    /// Control: the mapping is opt-in per operation. A 404 for any other
    /// command keeps its existing rendering, and success bodies pass
    /// through unchanged.
    #[tokio::test]
    async fn adr0116_unsupported_mapping_is_opt_in_per_operation() {
        assert_eq!(
            rendered_error(404, "", None).await,
            "unknown error (HTTP 404)"
        );
        assert_eq!(
            rendered_error(404, r#"{"ok":false,"error":"group not found"}"#, None).await,
            "group not found (HTTP 404)"
        );
        let ok = response_body(canned(200, r#"{"ok":true,"n":1}"#), Some(&NEWER_PROBE))
            .await
            .expect("2xx is a body");
        assert_eq!(ok, serde_json::json!({ "ok": true, "n": 1 }));
    }

    #[test]
    fn format_scalar_string() {
        assert_eq!(
            format_scalar(&serde_json::Value::String("hello".into())),
            "hello"
        );
    }

    #[test]
    fn format_scalar_number() {
        assert_eq!(format_scalar(&serde_json::json!(42)), "42");
        assert_eq!(format_scalar(&serde_json::json!(2.71)), "2.71");
    }

    #[test]
    fn format_scalar_bool() {
        assert_eq!(format_scalar(&serde_json::Value::Bool(true)), "true");
        assert_eq!(format_scalar(&serde_json::Value::Bool(false)), "false");
    }

    #[test]
    fn format_scalar_null() {
        assert_eq!(format_scalar(&serde_json::Value::Null), "null");
    }

    #[test]
    fn format_scalar_object_falls_through() {
        let obj = serde_json::json!({"key": "val"});
        let s = format_scalar(&obj);
        assert!(!s.is_empty());
    }

    #[test]
    fn output_format_debug_clone_copy() {
        let fmt = OutputFormat::Text;
        let _fmt2 = fmt; // Copy
        let _fmt3 = fmt; // Copy again
        assert!(matches!(fmt, OutputFormat::Text));
        assert!(matches!(OutputFormat::Json, OutputFormat::Json));
    }

    #[test]
    fn daemon_client_new_discovers_port_file_or_errors_for_default_instance() {
        // Without a running daemon, this must fail with a message naming 'x0x'.
        let result = DaemonClient::new(None, None, OutputFormat::Text);
        match result {
            Ok(client) => {
                assert!(!client.base_url().is_empty());
            }
            Err(e) => {
                let msg = format!("{e}");
                assert!(
                    msg.contains("x0x") && msg.contains("not running"),
                    "unexpected error: {msg}"
                );
            }
        }
    }

    #[test]
    fn daemon_client_new_dump_succeeds_without_port_file() {
        let client = DaemonClient::new_dump(None, OutputFormat::Json).unwrap();
        assert!(client.dumping_requests());
        assert_eq!(client.base_url(), "http://127.0.0.1:1");
        assert!(client.api_token().is_none());
        assert!(client.instance_dir().is_none());

        let overridden =
            DaemonClient::new_dump(Some("127.0.0.1:19001"), OutputFormat::Text).unwrap();
        assert!(overridden.dumping_requests());
        assert_eq!(overridden.base_url(), "http://127.0.0.1:19001");
    }

    #[test]
    fn daemon_client_uses_api_override() {
        let client = DaemonClient::new(None, Some("192.168.1.1:9999"), OutputFormat::Json).unwrap();
        assert_eq!(client.base_url(), "http://192.168.1.1:9999");
        assert!(matches!(client.format(), OutputFormat::Json));
    }

    #[test]
    fn daemon_client_uses_http_api_override() {
        let client =
            DaemonClient::new(None, Some("http://10.0.0.1:8080"), OutputFormat::Text).unwrap();
        assert_eq!(client.base_url(), "http://10.0.0.1:8080");
    }

    #[test]
    fn resolve_api_token_ignores_local_file_when_api_override_is_set() {
        let dir = tempfile::tempdir().expect("temp dir");
        let x0x_dir = dir.path().join("x0x");
        std::fs::create_dir_all(&x0x_dir).expect("create x0x dir");
        std::fs::write(x0x_dir.join("api-token"), "local-secret-token\n").expect("write token");

        assert_eq!(
            DaemonClient::resolve_api_token_in(Some("10.0.0.5:12700"), None, &x0x_dir),
            None
        );
        assert_eq!(
            DaemonClient::resolve_api_token_in(Some("10.0.0.5:12700"), Some(""), &x0x_dir),
            None
        );
        assert_eq!(
            DaemonClient::resolve_api_token_in(Some("10.0.0.5:12700"), Some("   "), &x0x_dir),
            None
        );
        assert_eq!(
            DaemonClient::resolve_api_token_in(
                Some("10.0.0.5:12700"),
                Some("explicit-remote-token"),
                &x0x_dir
            )
            .as_deref(),
            Some("explicit-remote-token")
        );
        assert_eq!(
            DaemonClient::resolve_api_token_in(None, None, &x0x_dir).as_deref(),
            Some("local-secret-token")
        );
        assert_eq!(
            DaemonClient::resolve_api_token_in(None, Some("explicit-override"), &x0x_dir)
                .as_deref(),
            Some("explicit-override")
        );
        assert_eq!(
            DaemonClient::resolve_api_token_in(None, Some("   "), &x0x_dir).as_deref(),
            Some("local-secret-token")
        );
    }

    #[tokio::test]
    async fn daemon_client_new_in_api_override_never_attaches_local_token_to_requests() {
        let dir = tempfile::tempdir().expect("temp dir");
        let default_dir = dir.path().join("x0x");
        let named_dir = dir.path().join("x0x-alice");
        std::fs::create_dir_all(&default_dir).expect("create default dir");
        std::fs::create_dir_all(&named_dir).expect("create named dir");
        std::fs::write(default_dir.join("api.port"), "127.0.0.1:18100\n").expect("write port");
        std::fs::write(default_dir.join("api-token"), "local-secret-token\n")
            .expect("write default token");
        std::fs::write(named_dir.join("api-token"), "alice-secret-token\n")
            .expect("write named token");

        let base_url = "http://10.0.0.5:12700";

        // 1. --api with no X0X_API_TOKEN: never reads local api-token, attaches no Authorization header,
        // and annotates 401 responses with X0X_API_TOKEN guidance.
        let unauth =
            DaemonClient::new_in(None, Some(base_url), None, dir.path(), OutputFormat::Json)
                .expect("client");
        assert_eq!(unauth.api_token(), None);
        assert!(unauth.instance_dir().is_none());
        let (_c, req1) = unauth.get_request("/status").build_split();
        let req1 = req1.expect("build req1");
        assert!(
            req1.headers().get(reqwest::header::AUTHORIZATION).is_none(),
            "--api without X0X_API_TOKEN must not attach Authorization header"
        );
        let err = unauth
            .handle_response(canned(401, ""))
            .await
            .expect_err("401 must fail");
        let msg = err.to_string();
        assert!(msg.contains("HTTP 401"), "unexpected error: {msg}");
        assert!(msg.contains("X0X_API_TOKEN"), "unexpected error: {msg}");

        // 2. --api + --name with no X0X_API_TOKEN: never reads named instance's api-token either.
        let named_override = DaemonClient::new_in(
            Some("alice"),
            Some(base_url),
            None,
            dir.path(),
            OutputFormat::Json,
        )
        .expect("client");
        assert_eq!(named_override.api_token(), None);
        let (_c, req2) = named_override.get_request("/health").build_split();
        let req2 = req2.expect("build req2");
        assert!(req2.headers().get(reqwest::header::AUTHORIZATION).is_none());

        // 3. --api with explicit X0X_API_TOKEN: uses the explicit token, never local file.
        let explicit = DaemonClient::new_in(
            None,
            Some(base_url),
            Some("explicit-remote-token"),
            dir.path(),
            OutputFormat::Json,
        )
        .expect("client");
        assert_eq!(explicit.api_token(), Some("explicit-remote-token"));
        let (_c, req3) = explicit.get_request("/status").build_split();
        let req3 = req3.expect("build req3");
        assert_eq!(
            req3.headers()[reqwest::header::AUTHORIZATION],
            "Bearer explicit-remote-token"
        );

        // 4. Without --api: reads local api-token file and attaches it as before.
        let local =
            DaemonClient::new_in(None, None, None, dir.path(), OutputFormat::Json).expect("client");
        assert_eq!(local.base_url(), "http://127.0.0.1:18100");
        assert_eq!(local.api_token(), Some("local-secret-token"));
        assert_eq!(local.instance_dir(), Some(default_dir.as_path()));
        let (_c, req4) = local.get_request("/status").build_split();
        let req4 = req4.expect("build req4");
        assert_eq!(
            req4.headers()[reqwest::header::AUTHORIZATION],
            "Bearer local-secret-token"
        );
        let local_401 = local
            .handle_response(canned(401, ""))
            .await
            .expect_err("401 must fail")
            .to_string();
        assert_eq!(local_401, "unknown error (HTTP 401)");
    }

    #[test]
    fn daemon_client_named_instance_no_port_file() {
        // Named instance without a port file should fail with a helpful message
        let result = DaemonClient::new(Some("nonexistent-test-instance"), None, OutputFormat::Text);
        if let Err(e) = result {
            let msg = format!("{e}");
            assert!(msg.contains("nonexistent-test-instance"), "msg: {msg}");
        }
        // Ok path tolerated — port file may exist if a real daemon is running
    }

    #[test]
    fn print_value_json_output() {
        let val = serde_json::json!({"key": "value"});
        // Should not panic
        print_value(OutputFormat::Json, &val);
    }

    #[test]
    fn print_value_text_output() {
        let val = serde_json::json!({"key": "value"});
        print_value(OutputFormat::Text, &val);
    }

    #[test]
    fn print_value_text_nested() {
        let val = serde_json::json!({"outer": {"inner": "deep"}});
        print_value(OutputFormat::Text, &val);
    }

    #[test]
    fn print_value_text_array() {
        let val = serde_json::json!([{"a": 1}, {"b": 2}]);
        print_value(OutputFormat::Text, &val);
    }

    #[test]
    fn loopback_url_detection_handles_v4_v6_localhost_and_remote() {
        assert!(is_loopback_url("http://127.0.0.1:12700"));
        assert!(is_loopback_url("http://127.0.0.2:12700"));
        assert!(is_loopback_url("http://localhost:12700"));
        assert!(is_loopback_url("http://LOCALHOST:12700/health"));
        assert!(is_loopback_url("http://[::1]:12700"));
        assert!(!is_loopback_url("http://192.168.1.1:12700"));
        assert!(!is_loopback_url("https://example.com:12700"));
        assert!(!is_loopback_url("not-a-url"));
    }

    #[test]
    fn ensure_running_fails_without_daemon() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let client = DaemonClient::new(None, Some("127.0.0.1:1"), OutputFormat::Text).unwrap();
            let result = client.ensure_running().await;
            assert!(result.is_err());
            let msg = format!("{}", result.unwrap_err());
            assert!(
                msg.contains("Daemon is not running")
                    || msg.contains("Connection refused")
                    || msg.contains("request failed"),
                "msg: {msg}"
            );
        });
    }

    #[tokio::test]
    async fn daemon_client_harnesses_contract_and_network_failure() {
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
                    .any(|l| l.eq_ignore_ascii_case("authorization: Bearer owner-secret-tok"));
                assert!(auth_ok, "missing owner bearer auth in:\n{head}");
                let body =
                    String::from_utf8_lossy(&buf[header_end..header_end + content_len]).to_string();
                captured.push((req_line.clone(), body));

                let resp_json = if req_line.starts_with("POST /owner/harnesses ") {
                    r#"{"ok":true,"harness":{"label":"claude","wake_delay_secs":5,"max_wakes_per_hour":6,"max_wakes_per_day":40}}"#
                } else if req_line.starts_with("GET /owner/harnesses ") {
                    r#"{"ok":true,"harnesses":[{"label":"claude","wake_delay_secs":5,"max_wakes_per_hour":6,"max_wakes_per_day":40}]}"#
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

        let dir = tempfile::tempdir().expect("tempdir");
        let base_url = format!("http://{addr}");
        let client = DaemonClient::new_in(
            None,
            Some(&base_url),
            Some("owner-secret-tok"),
            dir.path(),
            OutputFormat::Json,
        )
        .expect("client");

        let post_resp = client
            .post(
                "/owner/harnesses",
                &serde_json::json!({
                    "label": "claude",
                    "sub_agent_id": "aa".repeat(32),
                    "group_id": "g1",
                    "bin": "claude",
                    "auto_wake": true
                }),
            )
            .await
            .expect("POST /owner/harnesses");
        assert_eq!(post_resp["harness"]["wake_delay_secs"], 5);

        let list_resp = client
            .get("/owner/harnesses")
            .await
            .expect("GET /owner/harnesses");
        assert_eq!(list_resp["harnesses"][0]["wake_delay_secs"], 5);
        assert_eq!(list_resp["harnesses"][0]["max_wakes_per_hour"], 6);
        assert_eq!(list_resp["harnesses"][0]["max_wakes_per_day"], 40);

        let captured = server.await.expect("server join");
        assert!(captured[0].0.starts_with("POST /owner/harnesses "));
        let posted: serde_json::Value = serde_json::from_str(&captured[0].1).expect("json body");
        assert_eq!(posted["label"], "claude");
        assert!(captured[1].0.starts_with("GET /owner/harnesses "));

        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let dead_addr = dead_listener.local_addr().expect("addr");
        drop(dead_listener);
        let dead_url = format!("http://{dead_addr}");
        let dead_client = DaemonClient::new_in(
            None,
            Some(&dead_url),
            Some("owner-secret-tok"),
            dir.path(),
            OutputFormat::Json,
        )
        .expect("dead client");
        let err = dead_client
            .post(
                "/owner/harnesses",
                &serde_json::json!({ "label": "claude" }),
            )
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
    async fn owner_harnesses_sdk_contract_and_network_failures() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for idx in 0..4 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let (status, body) = match idx {
                    0 => {
                        assert!(req.starts_with("POST /owner/harnesses "), "{req}");
                        assert!(
                            req.contains("authorization: Bearer sdk-test-token")
                                || req.contains("Authorization: Bearer sdk-test-token"),
                            "{req}"
                        );
                        assert!(req.contains("max_wakes_per_hour"), "{req}");
                        assert!(req.contains("max_wakes_per_day"), "{req}");
                        assert!(req.contains("max_foreign_wakes_per_sender_hour"), "{req}");
                        assert!(req.contains("max_foreign_wakes_per_sender_day"), "{req}");
                        assert!(req.contains("foreign_sender_overrides"), "{req}");
                        (
                            "200 OK",
                            r#"{"ok":true,"harness":{"label":"claude","allow_foreign_wake":true,"foreign_wake_profile":"text_only","max_wakes_per_hour":30,"max_wakes_per_day":200,"max_foreign_wakes_per_sender_hour":2,"max_foreign_wakes_per_sender_day":10,"foreign_sender_overrides":[{"sender_agent_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","max_wakes_per_hour":20,"max_wakes_per_day":100}]}}"#,
                        )
                    }
                    1 => {
                        assert!(req.starts_with("GET /owner/harnesses "), "{req}");
                        (
                            "200 OK",
                            r#"{"ok":true,"harnesses":[{"label":"claude","allow_foreign_wake":true,"foreign_wake_profile":"text_only","max_wakes_per_hour":30,"max_wakes_per_day":200,"max_foreign_wakes_per_sender_hour":2,"max_foreign_wakes_per_sender_day":10,"foreign_sender_overrides":[{"sender_agent_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","max_wakes_per_hour":20,"max_wakes_per_day":100}]}]}"#,
                        )
                    }
                    2 => {
                        assert!(req.starts_with("POST /owner/harnesses "), "{req}");
                        (
                            "403 Forbidden",
                            r#"{"ok":false,"error":"owner-admin endpoints require the durable API token"}"#,
                        )
                    }
                    _ => {
                        // Drop immediately without HTTP response to simulate network reset/drop.
                        drop(sock);
                        continue;
                    }
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                let _ = sock.shutdown().await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let client = DaemonClient::new_in(
            None,
            Some(&format!("http://{addr}")),
            Some("sdk-test-token"),
            dir.path(),
            OutputFormat::Json,
        )
        .unwrap();

        let post_resp = client
            .post(
                "/owner/harnesses",
                &serde_json::json!({
                    "label": "claude",
                    "sub_agent_id": "aa".repeat(32),
                    "group_id": "g1",
                    "bin": "claude",
                    "max_wakes_per_hour": 30,
                    "max_wakes_per_day": 200,
                    "max_foreign_wakes_per_sender_hour": 2,
                    "max_foreign_wakes_per_sender_day": 10,
                    "foreign_sender_overrides": [{
                        "sender_agent_id": "bb".repeat(32),
                        "max_wakes_per_hour": 20,
                        "max_wakes_per_day": 100,
                    }],
                }),
            )
            .await
            .expect("POST /owner/harnesses succeeds");
        assert_eq!(post_resp["ok"], true);
        assert_eq!(post_resp["harness"]["allow_foreign_wake"], true);
        assert_eq!(post_resp["harness"]["foreign_wake_profile"], "text_only");
        assert_eq!(post_resp["harness"]["max_wakes_per_hour"], 30);
        assert_eq!(post_resp["harness"]["max_wakes_per_day"], 200);
        assert_eq!(post_resp["harness"]["max_foreign_wakes_per_sender_hour"], 2);
        assert_eq!(post_resp["harness"]["max_foreign_wakes_per_sender_day"], 10);
        assert_eq!(
            post_resp["harness"]["foreign_sender_overrides"][0]["max_wakes_per_hour"],
            20
        );

        let list_resp = client
            .get("/owner/harnesses")
            .await
            .expect("GET /owner/harnesses succeeds");
        assert_eq!(list_resp["harnesses"][0]["label"], "claude");
        assert_eq!(
            list_resp["harnesses"][0]["max_foreign_wakes_per_sender_day"],
            10
        );
        assert_eq!(
            list_resp["harnesses"][0]["foreign_sender_overrides"][0]["max_wakes_per_day"],
            100
        );

        let err_403 = client
            .post("/owner/harnesses", &serde_json::json!({"label": "claude"}))
            .await
            .expect_err("403 must surface error");
        assert!(err_403.to_string().contains("403"), "{err_403}");

        let err_drop = client
            .get("/owner/harnesses")
            .await
            .expect_err("dropped connection must fail cleanly");
        assert!(!err_drop.to_string().is_empty());

        server.await.unwrap();

        // Closed loopback port fails cleanly.
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let closed_client = DaemonClient::new_in(
            None,
            Some(&format!("http://{closed_addr}")),
            Some("sdk-test-token"),
            dir.path(),
            OutputFormat::Json,
        )
        .unwrap();
        let err_closed = closed_client
            .get("/owner/harnesses")
            .await
            .expect_err("unreachable loopback port must fail cleanly");
        assert!(!err_closed.to_string().is_empty());
    }

    async fn read_http_request(socket: &mut tokio::net::TcpStream) -> (String, serde_json::Value) {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let n = socket.read(&mut chunk).await.expect("read");
            assert!(n > 0, "unexpected EOF before headers");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let request_line = headers.lines().next().unwrap_or_default().to_string();
        let content_len = headers
            .lines()
            .find_map(|line| {
                let (name, val) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| val.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = socket.read(&mut chunk).await.expect("read body");
            assert!(n > 0, "unexpected EOF in body");
            buf.extend_from_slice(&chunk[..n]);
        }
        let body_bytes = &buf[header_end..header_end + content_len];
        let body = if body_bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(body_bytes).expect("json body")
        };
        (request_line, body)
    }

    async fn spawn_mock_grant_server(
        status: u16,
        resp_body: serde_json::Value,
    ) -> (
        String,
        tokio::sync::oneshot::Receiver<(String, serde_json::Value)>,
    ) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let req = read_http_request(&mut socket).await;
            let _ = tx.send(req);
            let payload = serde_json::to_vec(&resp_body).expect("encode resp");
            let reason = match status {
                200 => "OK",
                400 => "Bad Request",
                403 => "Forbidden",
                409 => "Conflict",
                _ => "Error",
            };
            let head = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            socket.write_all(head.as_bytes()).await.expect("write head");
            socket.write_all(&payload).await.expect("write body");
            let _ = socket.shutdown().await;
        });
        (format!("http://{addr}"), rx)
    }

    #[tokio::test]
    async fn daemon_client_issue_dm_grant_roundtrips_additive_fields() {
        let user_id = "aa".repeat(32);
        let skipped_id = "dd".repeat(32);
        let resp_json = serde_json::json!({
            "ok": true,
            "grant": {"grant_id": "11".repeat(32)},
            "delivery": [{"agent": "22".repeat(32), "delivered": true, "queued": false, "envelope": "v1"}],
            "user_identity_consented": false,
            "warning": "user identity is not announced",
            "skipped_agents": [{"agent_id": skipped_id, "reason": "certificate_not_in_cache"}],
            "released_count": 3,
        });
        let (base_url, rx) = spawn_mock_grant_server(200, resp_json).await;
        let client = DaemonClient::new(None, Some(&base_url), OutputFormat::Json).expect("client");

        let resp = client
            .issue_dm_grant(
                DmGrantGrantee::User(user_id.clone()),
                DmGrantOptions::default(),
            )
            .await
            .expect("issue_dm_grant");

        let (req_line, sent_body) = rx.await.expect("req");
        assert!(req_line.starts_with("POST /grants "), "{req_line}");
        assert_eq!(sent_body["grantee_user"], user_id);
        assert_eq!(sent_body["all_own_agents"], true);
        assert!(sent_body.get("agents").is_none(), "{sent_body}");
        assert_eq!(sent_body["caps"], serde_json::json!(["dm"]));
        assert_eq!(sent_body["ttl_secs"], MAX_SHARE_GRANT_LIFETIME_SECS);
        assert!(sent_body.get("include_names").is_none(), "{sent_body}");

        assert!(resp.ok);
        assert_eq!(resp.user_identity_consented, Some(false));
        assert_eq!(
            resp.warning.as_deref(),
            Some("user identity is not announced")
        );
        assert_eq!(
            resp.skipped_agents,
            vec![SkippedOwnAgent {
                agent_id: skipped_id,
                reason: "certificate_not_in_cache".to_string(),
            }]
        );
        assert_eq!(resp.released_count, Some(3));
    }

    #[tokio::test]
    async fn daemon_client_issue_dm_grant_deserializes_legacy_daemon_response_without_additive_fields(
    ) {
        let agent_id = "bb".repeat(32);
        let own_agent = "ee".repeat(32);
        let legacy_resp = serde_json::json!({
            "ok": true,
            "grant": {"grant_id": "33".repeat(32)},
            "delivery": [],
        });
        let (base_url, rx) = spawn_mock_grant_server(200, legacy_resp).await;
        let client = DaemonClient::new(None, Some(&base_url), OutputFormat::Json).expect("client");

        let resp = client
            .issue_dm_grant(
                DmGrantGrantee::Agent(agent_id.clone()),
                DmGrantOptions {
                    all_own_agents: false,
                    agents: vec![own_agent.clone()],
                    harnesses: Vec::new(),
                    ttl_secs: 3600,
                    deliver_to: vec![],
                    include_names: false,
                },
            )
            .await
            .expect("legacy response");

        let (_req_line, sent_body) = rx.await.expect("req");
        assert_eq!(sent_body["grantee_agent"], agent_id);
        assert_eq!(sent_body["agents"], serde_json::json!([own_agent]));
        assert!(sent_body.get("all_own_agents").is_none(), "{sent_body}");
        assert_eq!(sent_body["include_names"], false);

        assert!(resp.ok);
        assert_eq!(resp.user_identity_consented, None);
        assert_eq!(resp.warning, None);
        assert!(resp.skipped_agents.is_empty());
        assert_eq!(resp.released_count, None);
    }

    #[tokio::test]
    async fn daemon_client_issue_dm_grant_with_harnesses_resolves_via_owner_harnesses_and_includes_in_agents(
    ) {
        use tokio::io::AsyncWriteExt;

        let user_id = "aa".repeat(32);
        let claude_sub = "44".repeat(32);
        let claude_sub_srv = claude_sub.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut recorded = Vec::new();
            for idx in 0..2 {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let req = read_http_request(&mut socket).await;
                recorded.push(req);
                let payload = if idx == 0 {
                    serde_json::to_vec(&serde_json::json!({
                        "ok": true,
                        "harnesses": [
                            {"label": "claude", "sub_agent_id": claude_sub_srv, "allow_foreign_wake": true, "foreign_wake_profile": "text_only"},
                            {"label": "other", "sub_agent_id": "55".repeat(32), "allow_foreign_wake": false, "foreign_wake_profile": "off"},
                        ]
                    }))
                    .expect("encode")
                } else {
                    serde_json::to_vec(&serde_json::json!({
                        "ok": true,
                        "grant": {"grant_id": "11".repeat(32)},
                        "delivery": [],
                        "released_count": 2,
                    }))
                    .expect("encode")
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                socket.write_all(head.as_bytes()).await.expect("write head");
                socket.write_all(&payload).await.expect("write body");
                let _ = socket.shutdown().await;
            }
            let _ = tx.send(recorded);
        });

        let client = DaemonClient::new(None, Some(&format!("http://{addr}")), OutputFormat::Json)
            .expect("client");
        let resp = client
            .issue_dm_grant(
                DmGrantGrantee::User(user_id.clone()),
                DmGrantOptions {
                    harnesses: vec!["claude".to_string()],
                    ..DmGrantOptions::default()
                },
            )
            .await
            .expect("issue_dm_grant with harness");

        let recorded = rx.await.expect("recorded");
        assert_eq!(recorded.len(), 2);
        assert!(
            recorded[0].0.starts_with("GET /owner/harnesses "),
            "{}",
            recorded[0].0
        );
        assert!(
            recorded[1].0.starts_with("POST /grants "),
            "{}",
            recorded[1].0
        );
        assert_eq!(recorded[1].1["grantee_user"], user_id);
        assert_eq!(recorded[1].1["all_own_agents"], true);
        assert_eq!(recorded[1].1["agents"], serde_json::json!([claude_sub]));
        assert_eq!(recorded[1].1["caps"], serde_json::json!(["dm"]));
        assert_eq!(resp.released_count, Some(2));
    }

    #[tokio::test]
    async fn daemon_client_issue_dm_grant_with_unknown_harness_label_errors_without_posting_grant()
    {
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let paths_srv = Arc::clone(&paths);
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let (req_line, _) = read_http_request(&mut socket).await;
            paths_srv.lock().expect("lock").push(req_line);
            let payload = serde_json::to_vec(&serde_json::json!({
                "ok": true,
                "harnesses": [
                    {"label": "claude", "sub_agent_id": "44".repeat(32), "allow_foreign_wake": true, "foreign_wake_profile": "text_only"},
                ]
            }))
            .expect("encode");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            socket.write_all(head.as_bytes()).await.expect("write head");
            socket.write_all(&payload).await.expect("write body");
            let _ = socket.shutdown().await;
        });

        let client = DaemonClient::new(None, Some(&format!("http://{addr}")), OutputFormat::Json)
            .expect("client");
        let err = client
            .issue_dm_grant(
                DmGrantGrantee::User("aa".repeat(32)),
                DmGrantOptions {
                    harnesses: vec!["missing-bot".to_string()],
                    ..DmGrantOptions::default()
                },
            )
            .await
            .expect_err("unknown harness label must fail");
        server.await.expect("server");
        let msg = err.to_string();
        assert!(msg.contains("missing-bot"), "{msg}");
        assert!(msg.contains("claude"), "{msg}");
        let seen = paths.lock().expect("lock").clone();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].starts_with("GET /owner/harnesses "), "{seen:?}");
    }

    #[tokio::test]
    async fn daemon_client_issue_dm_grant_surfaces_http_and_network_errors() {
        let user_id = "aa".repeat(32);
        for (status, msg) in [
            (400, "unknown field all_own_agents"),
            (403, "durable token required"),
            (409, "missing owner identity"),
        ] {
            let (base_url, _rx) =
                spawn_mock_grant_server(status, serde_json::json!({"ok": false, "error": msg}))
                    .await;
            let client =
                DaemonClient::new(None, Some(&base_url), OutputFormat::Json).expect("client");
            let err = client
                .issue_dm_grant(
                    DmGrantGrantee::User(user_id.clone()),
                    DmGrantOptions::default(),
                )
                .await
                .expect_err("HTTP error must fail");
            assert!(err.to_string().contains(msg), "status {status}: {err}");
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let dead_addr = listener.local_addr().expect("addr");
        drop(listener);
        let client = DaemonClient::new(
            None,
            Some(&format!("http://{dead_addr}")),
            OutputFormat::Json,
        )
        .expect("client");
        let err = client
            .issue_dm_grant(DmGrantGrantee::User(user_id), DmGrantOptions::default())
            .await
            .expect_err("unreachable daemon must fail");
        assert!(!err.to_string().is_empty());
    }

    #[tokio::test]
    async fn daemon_client_resolve_harnesses_parses_foreign_wake_profile_and_checks_enabled() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let (req_line, _) = read_http_request(&mut socket).await;
            assert!(req_line.starts_with("GET /owner/harnesses "), "{req_line}");
            let payload = serde_json::to_vec(&serde_json::json!({
                "ok": true,
                "harnesses": [
                    {
                        "label": "claude",
                        "sub_agent_id": "44".repeat(32),
                        "allow_foreign_wake": true,
                        "foreign_wake_profile": "text_only",
                    },
                    {
                        "label": "profile-off",
                        "sub_agent_id": "55".repeat(32),
                        "allow_foreign_wake": true,
                        "foreign_wake_profile": "off",
                    },
                    {
                        "label": "master-off",
                        "sub_agent_id": "66".repeat(32),
                        "allow_foreign_wake": false,
                        "foreign_wake_profile": "text_only",
                    },
                    {
                        "label": "legacy",
                        "sub_agent_id": "77".repeat(32),
                    },
                ]
            }))
            .expect("encode");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            socket.write_all(head.as_bytes()).await.expect("write head");
            socket.write_all(&payload).await.expect("write body");
            let _ = socket.shutdown().await;
        });

        let client = DaemonClient::new(None, Some(&format!("http://{addr}")), OutputFormat::Json)
            .expect("client");
        let resolved = client
            .resolve_harnesses(&[
                "claude".to_string(),
                "profile-off".to_string(),
                "master-off".to_string(),
                "legacy".to_string(),
            ])
            .await
            .expect("resolve_harnesses");
        server.await.expect("server");

        assert_eq!(resolved.len(), 4);
        assert!(resolved[0].is_foreign_wake_enabled());
        assert_eq!(
            resolved[0].foreign_wake_profile.as_deref(),
            Some("text_only")
        );
        assert!(!resolved[1].is_foreign_wake_enabled());
        assert_eq!(resolved[1].foreign_wake_profile.as_deref(), Some("off"));
        assert!(!resolved[2].is_foreign_wake_enabled());
        assert!(!resolved[3].is_foreign_wake_enabled());
        assert_eq!(resolved[3].foreign_wake_profile, None);
    }

    #[tokio::test]
    async fn daemon_client_resolve_harnesses_handles_http_and_network_failures() {
        use tokio::io::AsyncWriteExt;

        async fn serve_once(status: &'static str, body: Vec<u8>) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let (req_line, _) = read_http_request(&mut socket).await;
                assert!(req_line.starts_with("GET /owner/harnesses "), "{req_line}");
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(head.as_bytes()).await.expect("write head");
                socket.write_all(&body).await.expect("write body");
                let _ = socket.shutdown().await;
            });
            format!("http://{addr}")
        }

        // 403 Forbidden (both direct resolve_harnesses and verifying issue_dm_grant never calls POST /grants).
        let url_403 = serve_once(
            "403 Forbidden",
            serde_json::to_vec(&serde_json::json!({"ok": false, "error": "owner token required"}))
                .unwrap(),
        )
        .await;
        let client_403 = DaemonClient::new(None, Some(&url_403), OutputFormat::Json).unwrap();
        let err = client_403
            .issue_dm_grant(
                DmGrantGrantee::User("aa".repeat(32)),
                DmGrantOptions {
                    harnesses: vec!["claude".to_string()],
                    ..DmGrantOptions::default()
                },
            )
            .await
            .expect_err("403 from GET /owner/harnesses must abort before POST /grants");
        assert!(err.to_string().contains("owner token required"), "{err}");

        // 500 Internal Server Error.
        let url_500 = serve_once(
            "500 Internal Server Error",
            serde_json::to_vec(&serde_json::json!({"ok": false, "error": "registry read failed"}))
                .unwrap(),
        )
        .await;
        let client_500 = DaemonClient::new(None, Some(&url_500), OutputFormat::Json).unwrap();
        let err = client_500
            .resolve_harnesses(&["claude".to_string()])
            .await
            .expect_err("500 must fail");
        assert!(err.to_string().contains("registry read failed"), "{err}");

        // Malformed JSON body.
        let url_bad_json = serve_once("200 OK", b"{not valid json".to_vec()).await;
        let client_bad_json =
            DaemonClient::new(None, Some(&url_bad_json), OutputFormat::Json).unwrap();
        assert!(client_bad_json
            .resolve_harnesses(&["claude".to_string()])
            .await
            .is_err());

        // Valid JSON missing `harnesses` array.
        let url_missing_arr = serve_once(
            "200 OK",
            serde_json::to_vec(&serde_json::json!({"ok": true})).unwrap(),
        )
        .await;
        let client_missing_arr =
            DaemonClient::new(None, Some(&url_missing_arr), OutputFormat::Json).unwrap();
        let err = client_missing_arr
            .resolve_harnesses(&["claude".to_string()])
            .await
            .expect_err("missing harnesses array must fail");
        assert!(err.to_string().contains("missing harnesses array"), "{err}");

        // Connection refused / closed port.
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let dead_addr = dead_listener.local_addr().expect("addr");
        drop(dead_listener);
        let dead_client = DaemonClient::new(
            None,
            Some(&format!("http://{dead_addr}")),
            OutputFormat::Json,
        )
        .unwrap();
        assert!(dead_client
            .resolve_harnesses(&["claude".to_string()])
            .await
            .is_err());
    }

    #[tokio::test]
    async fn daemon_client_resolve_harnesses_with_all_handles_include_all_and_explicit_labels() {
        use tokio::io::AsyncWriteExt;

        async fn serve_harnesses(body: serde_json::Value) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let payload = serde_json::to_vec(&body).expect("encode");
            tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let (req_line, _) = read_http_request(&mut socket).await;
                assert!(req_line.starts_with("GET /owner/harnesses "), "{req_line}");
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                socket.write_all(head.as_bytes()).await.expect("write head");
                socket.write_all(&payload).await.expect("write body");
                let _ = socket.shutdown().await;
            });
            format!("http://{addr}")
        }

        let two_harnesses = serde_json::json!({
            "ok": true,
            "harnesses": [
                {
                    "label": "claude",
                    "sub_agent_id": "44".repeat(32),
                    "allow_foreign_wake": true,
                    "foreign_wake_profile": "text_only",
                },
                {
                    "label": "codex",
                    "sub_agent_id": "55".repeat(32),
                    "allow_foreign_wake": false,
                    "foreign_wake_profile": "off",
                },
            ]
        });

        let url = serve_harnesses(two_harnesses.clone()).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let all = client
            .resolve_harnesses_with_all(&[], true)
            .await
            .expect("include all");
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].label, "claude");
        assert_eq!(all[1].label, "codex");

        // Combining explicit label with include_all puts the explicit one first and deduplicates.
        let url_combo = serve_harnesses(two_harnesses.clone()).await;
        let client_combo = DaemonClient::new(None, Some(&url_combo), OutputFormat::Json).unwrap();
        let combo = client_combo
            .resolve_harnesses_with_all(&["codex".to_string()], true)
            .await
            .expect("combine explicit + include all");
        assert_eq!(combo.len(), 2);
        assert_eq!(combo[0].label, "codex");
        assert_eq!(combo[1].label, "claude");

        // Unknown explicit label still errors even with include_all = true.
        let url_bad = serve_harnesses(two_harnesses).await;
        let client_bad = DaemonClient::new(None, Some(&url_bad), OutputFormat::Json).unwrap();
        let err = client_bad
            .resolve_harnesses_with_all(&["ghost".to_string()], true)
            .await
            .expect_err("unknown label must fail");
        assert!(err.to_string().contains("ghost"), "{err}");

        // Empty enrolled list succeeds with empty vec.
        let url_empty = serve_harnesses(serde_json::json!({ "ok": true, "harnesses": [] })).await;
        let client_empty = DaemonClient::new(None, Some(&url_empty), OutputFormat::Json).unwrap();
        let empty = client_empty
            .resolve_harnesses_with_all(&[], true)
            .await
            .expect("empty enrolled list");
        assert!(empty.is_empty());
    }

    #[tokio::test]
    async fn events_stream_and_direct_events_stream_reconnect_with_backfill() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let paths_srv = Arc::clone(&recorded_paths);
        let attempt = Arc::new(AtomicUsize::new(0));
        let attempt_srv = Arc::clone(&attempt);

        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                paths_srv.lock().unwrap().push(path.clone());
                let idx = attempt_srv.fetch_add(1, Ordering::SeqCst);
                let sse_body = if idx == 0 {
                    // Simulate abrupt connection drop after live marker.
                    "event: live\ndata: {}\n\n"
                } else if path.starts_with("/direct/events") {
                    "event: direct.request\ndata: {\"id\":\"req-1\"}\n\nevent: live\ndata: {}\n\n"
                } else {
                    "event: group.join_request\ndata: {\"type\":\"group.join_request\",\"data\":{\"request_id\":\"jr-1\"}}\n\nevent: live\ndata: {\"type\":\"live\",\"data\":{}}\n\n"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    sse_body.len(),
                    sse_body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let url = format!("http://{addr}");
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();

        let first = client.direct_events_stream(Some(50), false).await.unwrap();
        let body1 = first.text().await.unwrap();
        assert!(body1.contains("event: live"));

        let reconnected_direct = client.direct_events_stream(Some(50), false).await.unwrap();
        let body2 = reconnected_direct.text().await.unwrap();
        assert!(body2.contains("event: direct.request"));
        assert!(body2.contains("req-1"));

        let reconnected_events = client.events_stream(Some(25)).await.unwrap();
        let body3 = reconnected_events.text().await.unwrap();
        assert!(body3.contains("event: group.join_request"));
        assert!(body3.contains("jr-1"));

        srv.await.unwrap();
        let paths = recorded_paths.lock().unwrap().clone();
        assert_eq!(
            paths,
            vec![
                "/direct/events?backfill=50".to_string(),
                "/direct/events?backfill=50".to_string(),
                "/events?backfill=25".to_string(),
            ]
        );
    }

    #[test]
    fn status_response_parses_show_parked_and_defaults_false_for_legacy_daemons() {
        let full: StatusResponse = serde_json::from_value(serde_json::json!({
            "ok": true,
            "status": "connected",
            "version": "0.64.0",
            "uptime_secs": 42,
            "api_address": "127.0.0.1:12700",
            "external_addrs": ["127.0.0.1:5483"],
            "agent_id": "aa".repeat(32),
            "peers": 3,
            "send_ready_peers": 2,
            "revocation_resync_required": false,
            "warnings": [],
            "gui_idle_timeout_secs": 3600,
            "show_parked": true,
            "bandwidth": {"sent_bytes": {"total": 10}},
            "upload_cap": {"enabled": false},
            "allocator": {"name": "system"}
        }))
        .expect("full /status payload parses");
        assert!(full.ok);
        assert!(full.show_parked);
        assert_eq!(full.gui_idle_timeout_secs, 3600);
        assert_eq!(full.peers, 3);

        let false_case: StatusResponse = serde_json::from_value(serde_json::json!({
            "ok": true,
            "status": "connecting",
            "show_parked": false
        }))
        .expect("show_parked=false parses");
        assert!(!false_case.show_parked);

        let legacy: StatusResponse = serde_json::from_value(serde_json::json!({
            "ok": true,
            "status": "isolated",
            "version": "0.63.0"
        }))
        .expect("legacy payload without show_parked parses");
        assert!(legacy.ok);
        assert!(!legacy.show_parked);
    }

    #[tokio::test]
    async fn daemon_client_status_reads_loopback_and_handles_unreachable_daemon() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn serve_once(listener: &tokio::net::TcpListener, show_parked: bool) -> String {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).await.expect("read") == 0 {
                    break;
                }
                buf.push(byte[0]);
            }
            let req = String::from_utf8_lossy(&buf).to_string();
            let body = serde_json::json!({
                "ok": true,
                "status": "connected",
                "version": "0.64.0",
                "uptime_secs": 10,
                "api_address": "127.0.0.1:12700",
                "external_addrs": [],
                "agent_id": "bb".repeat(32),
                "peers": 1,
                "send_ready_peers": 1,
                "revocation_resync_required": false,
                "warnings": [],
                "gui_idle_timeout_secs": 3600,
                "show_parked": show_parked
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).await.expect("write");
            stream.shutdown().await.expect("shutdown");
            req
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let dir = tempfile::tempdir().expect("tempdir");
        let client = DaemonClient::new_in(
            None,
            Some(&addr.to_string()),
            Some("test-status-token"),
            dir.path(),
            OutputFormat::Json,
        )
        .expect("client");

        let server = tokio::spawn(async move {
            let r1 = serve_once(&listener, true).await;
            let r2 = serve_once(&listener, false).await;
            (r1, r2)
        });

        let s1 = client.status().await.expect("first status call");
        assert!(s1.ok);
        assert!(s1.show_parked);
        assert_eq!(s1.peers, 1);

        let s2 = client.status().await.expect("second status call");
        assert!(s2.ok);
        assert!(!s2.show_parked);

        let (r1, r2) = server.await.expect("server join");
        for req in [r1, r2] {
            assert!(req.starts_with("GET /status HTTP/1.1\r\n"), "req: {req}");
            assert!(
                req.to_ascii_lowercase()
                    .contains("authorization: bearer test-status-token\r\n"),
                "missing bearer header in {req}"
            );
        }

        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind closed");
        let dead_addr = closed_listener.local_addr().expect("dead_addr");
        drop(closed_listener);
        let dead_client = DaemonClient::new_in(
            None,
            Some(&dead_addr.to_string()),
            Some("test-status-token"),
            dir.path(),
            OutputFormat::Json,
        )
        .expect("dead client");
        let err = dead_client
            .status()
            .await
            .expect_err("closed port must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("request failed"), "unexpected error: {msg}");
    }

    #[tokio::test]
    async fn owner_harnesses_sdk_contract_parses_foreign_wake_supported_and_legacy_response() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn serve_once(status_line: &'static str, body: String) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });
            format!("http://{addr}")
        }

        let payload = serde_json::json!({
            "ok": true,
            "harnesses": [
                {
                    "label": "claude",
                    "sub_agent_id": "aa".repeat(32),
                    "group_id": "g1",
                    "bin": "claude",
                    "auto_wake": true,
                    "allow_foreign_wake": true,
                    "foreign_wake_profile": "text_only",
                    "wake_delay_secs": 30,
                    "max_wakes_per_hour": 30,
                    "max_wakes_per_day": 100,
                    "foreign_wake_supported": true
                },
                {
                    "label": "agy",
                    "sub_agent_id": "bb".repeat(32),
                    "group_id": "g1",
                    "bin": "agy",
                    "auto_wake": true,
                    "allow_foreign_wake": false,
                    "foreign_wake_profile": "off",
                    "foreign_wake_supported": false,
                    "last_wake_error": "foreign_wake_unsupported"
                },
                {
                    "label": "legacy",
                    "sub_agent_id": "cc".repeat(32),
                    "group_id": "g1",
                    "bin": "gemini",
                    "auto_wake": true
                }
            ]
        });
        let url = serve_once("200 OK", payload.to_string()).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let views = client.owner_harnesses().await.unwrap();
        assert_eq!(views.len(), 3);
        assert!(views[0].foreign_wake_supported);
        assert_eq!(
            views[0].foreign_wake_profile,
            x0x_api::harness::ForeignWakeProfile::TextOnly
        );
        assert!(!views[1].foreign_wake_supported);
        assert_eq!(
            views[1].last_wake_error.as_deref(),
            Some("foreign_wake_unsupported")
        );
        assert!(!views[2].foreign_wake_supported);

        let err_url = serve_once(
            "403 Forbidden",
            r#"{"ok":false,"error":"owner-admin endpoints require the durable API token"}"#.into(),
        )
        .await;
        let err_client = DaemonClient::new(None, Some(&err_url), OutputFormat::Json).unwrap();
        let err = err_client.owner_harnesses().await.unwrap_err();
        assert!(
            err.to_string().contains("HTTP 403"),
            "expected HTTP 403 error, got: {err}"
        );
    }

    #[test]
    fn direct_send_expired_and_network_resume_event_deserialization_contract() {
        let expired: DirectSendExpiredEvent = serde_json::from_value(serde_json::json!({
            "logical_id": "order-42",
            "request_id": "0123456789abcdef0123456789abcdef",
            "agent_id": "aa".repeat(32),
            "retry_count": 4,
            "last_error": "peer_likely_offline",
            "expired_at_ms": 1_800_000_000_000u64,
        }))
        .unwrap();
        assert_eq!(expired.logical_id, "order-42");
        assert_eq!(expired.retry_count, 4);
        assert_eq!(expired.last_error.as_deref(), Some("peer_likely_offline"));
        assert_eq!(expired.reason, None);
        let lapsed: DirectSendExpiredEvent = serde_json::from_value(serde_json::json!({
            "logical_id": "order-43",
            "request_id": "0123456789abcdef0123456789abcdef",
            "agent_id": "aa".repeat(32),
            "retry_count": 0,
            "last_error": null,
            "reason": "approval_timeout",
            "expired_at_ms": 1_800_000_000_000u64,
        }))
        .unwrap();
        assert_eq!(lapsed.reason.as_deref(), Some("approval_timeout"));

        let sleep: SystemNetworkResumeEvent = serde_json::from_value(serde_json::json!({
            "reason": "sleep_wake",
            "jump_secs": 42,
            "at_unix": 1_800_000_042u64,
        }))
        .unwrap();
        assert_eq!(sleep.reason, "sleep_wake");
        assert_eq!(sleep.jump_secs, Some(42));
        assert_eq!(sleep.at_unix, 1_800_000_042);

        let iface: SystemNetworkResumeEvent = serde_json::from_value(serde_json::json!({
            "reason": "interface_change",
            "at_unix": 1_800_000_050u64,
        }))
        .unwrap();
        assert_eq!(iface.reason, "interface_change");
        assert_eq!(iface.jump_secs, None);

        let ext: SystemNetworkResumeEvent = serde_json::from_value(serde_json::json!({
            "reason": "external_addr_change",
            "at_unix": 1_800_000_060u64,
        }))
        .unwrap();
        assert_eq!(ext.reason, "external_addr_change");
        assert_eq!(ext.jump_secs, None);

        let delivered: DirectSendDeliveredEvent = serde_json::from_value(serde_json::json!({
            "logical_id": "order-42",
            "request_id": "0123456789abcdef0123456789abcdef",
            "agent_id": "bb".repeat(32),
            "status": "delivered_late",
            "late": true,
            "payload_digest": "cc".repeat(32),
            "delivered_at_ms": 1_800_000_005_000u64,
        }))
        .unwrap();
        assert_eq!(delivered.logical_id.as_deref(), Some("order-42"));
        assert_eq!(delivered.status, "delivered_late");
        assert!(delivered.late);
    }

    #[test]
    fn new_in_instance_dir_reads_port_and_token_directly_and_respects_api_override() {
        let dir = tempfile::tempdir().expect("tempdir");
        let custom = dir.path().join("custom-daemon-data");
        std::fs::create_dir_all(&custom).expect("mkdir custom");
        std::fs::write(custom.join("api.port"), "127.0.0.1:18234\n").expect("write port");
        std::fs::write(custom.join("api-token"), "custom-dir-token\n").expect("write token");

        let direct =
            DaemonClient::new_in_instance_dir(None, None, None, &custom, OutputFormat::Json)
                .expect("client from explicit data dir");
        assert_eq!(direct.base_url(), "http://127.0.0.1:18234");
        assert_eq!(direct.api_token(), Some("custom-dir-token"));
        assert_eq!(direct.instance_dir(), Some(custom.as_path()));

        // --api + --data-dir still never leaks local api-token (#2437).
        let with_api = DaemonClient::new_in_instance_dir(
            None,
            Some("http://10.0.0.9:12700"),
            None,
            &custom,
            OutputFormat::Json,
        )
        .expect("client with api override");
        assert_eq!(with_api.base_url(), "http://10.0.0.9:12700");
        assert_eq!(with_api.api_token(), None);
        assert!(with_api.instance_dir().is_none());
    }

    #[test]
    fn store_join_post_timeout_exceeds_max_server_wait() {
        assert_eq!(
            post_timeout("/stores/my-topic/join"),
            STORE_JOIN_WAIT_TIMEOUT
        );
        assert_eq!(
            post_timeout("/stores/x0x%2Fgroup%2Fabc%2Fkv%2Fwiki/join?wait_ms=30000"),
            STORE_JOIN_WAIT_TIMEOUT
        );
        assert!(STORE_JOIN_WAIT_TIMEOUT > Duration::from_secs(30));
        assert_eq!(post_timeout("/stores"), DEFAULT_REQUEST_TIMEOUT);
    }
}
