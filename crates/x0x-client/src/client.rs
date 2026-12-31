use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::Value;
use x0x_api::api::{find_endpoint, Method};

use crate::error::Error;
use crate::http::{
    build_reqwest_client, discover_instance_base_url, instance_dir_name, normalize_base_url,
    read_api_token_in,
};
use crate::local_transport::{Transport, TransportError};
use crate::path::ApiPath;
use crate::query::Query;
use crate::types::{
    HistoryPage, HistoryQuery, RawEventStream, RequestOptions, Response, SessionPass,
};

/// Heap-allocated `Send` future returned by [`X0xApi`] trait methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Target `x0xd` daemon selection for [`Client::for_instance`] and
/// [`Client::for_instance_in`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Instance<'a> {
    /// Default daemon instance (`<data_dir>/x0x`).
    ///
    /// If `X0X_API_TOKEN` is set and non-empty in the environment, it overrides
    /// the instance's `api-token` file (matching `DaemonClient`).
    Default,
    /// Named daemon instance (`<data_dir>/x0x-<name>`).
    ///
    /// If `X0X_API_TOKEN` is set and non-empty in the environment, it overrides
    /// this named instance's `api-token` file (matching `DaemonClient`). Callers
    /// targeting a different local instance in a shell where `X0X_API_TOKEN` is
    /// already exported should clear it or use [`Instance::Url`].
    Named(&'a str),
    /// Explicit base URL and optional bearer token.
    ///
    /// When `token` is `None`, the client does not read any local `api-token` file
    /// or `X0X_API_TOKEN`.
    Url {
        /// Daemon base URL (`http://...`, `https://...`, or `host:port`).
        base: &'a str,
        /// Optional bearer token.
        token: Option<&'a str>,
    },
}

impl fmt::Debug for Instance<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => f.write_str("Instance::Default"),
            Self::Named(name) => f.debug_tuple("Instance::Named").field(name).finish(),
            Self::Url { base, token } => f
                .debug_struct("Instance::Url")
                .field("base", base)
                .field("token", &token.as_ref().map(|_| "<hidden>"))
                .finish(),
        }
    }
}

/// Returns `true` when `method` and `route` identify an endpoint whose
/// semantics permit safe transport retries.
///
/// Backed by [`x0x_api::api::EndpointDef::retry_safe`]. The client never
/// retries requests automatically; callers can consult this helper when
/// deciding whether to retry after an ambiguous failure.
pub fn retry_safe(method: Method, route: &str) -> bool {
    find_endpoint(method, route).is_some_and(|ep| ep.retry_safe)
}

/// Dyn-compatible, mockable async daemon transport trait.
pub trait X0xApi: Send + Sync {
    /// Send an HTTP request and return the raw [`Response`] for every HTTP status.
    fn request<'a>(
        &'a self,
        m: Method,
        p: &'a ApiPath,
        q: Query<'a>,
        b: Option<&'a Value>,
        o: RequestOptions,
    ) -> BoxFuture<'a, Result<Response, Error>>;

    /// Open a raw Server-Sent Events stream against `/events`.
    ///
    /// Returns [`RawEventStream`] only on a 2xx HTTP status; non-2xx responses
    /// map to [`Error::Unauthorized`] (401) or [`Error::Http`].
    fn events<'a>(
        &'a self,
        q: Query<'a>,
        o: RequestOptions,
    ) -> BoxFuture<'a, Result<RawEventStream, Error>>;
}

impl<T: X0xApi + ?Sized> X0xApi for Arc<T> {
    fn request<'a>(
        &'a self,
        m: Method,
        p: &'a ApiPath,
        q: Query<'a>,
        b: Option<&'a Value>,
        o: RequestOptions,
    ) -> BoxFuture<'a, Result<Response, Error>> {
        (**self).request(m, p, q, b, o)
    }

    fn events<'a>(
        &'a self,
        q: Query<'a>,
        o: RequestOptions,
    ) -> BoxFuture<'a, Result<RawEventStream, Error>> {
        (**self).events(q, o)
    }
}

/// Typed, app-facing HTTP/SSE client for a local or remote `x0xd` daemon.
#[derive(Clone)]
pub struct Client {
    transport: Transport,
    base_url: String,
    token: Option<String>,
    instance: Option<String>,
    #[cfg_attr(not(any(feature = "cli", feature = "rider")), allow(dead_code))]
    instance_dir: Option<PathBuf>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.base_url)
            .field("token", &"<hidden>")
            .finish()
    }
}

impl Client {
    /// Connect to a daemon instance discovered under the platform data directory,
    /// or directly to an explicit [`Instance::Url`].
    ///
    /// [`Instance::Url`] does not touch the platform data directory or read
    /// `X0X_API_TOKEN`. For [`Instance::Default`] and [`Instance::Named`], a
    /// non-empty `X0X_API_TOKEN` environment variable overrides the instance's
    /// `api-token` file (consistent with `DaemonClient`).
    ///
    /// Never falls back silently to `127.0.0.1:12700` when `api.port` is missing.
    pub fn for_instance(instance: Instance<'_>) -> Result<Self, Error> {
        if let Instance::Url { base, token } = instance {
            return Self::from_url(base, token);
        }
        let data_dir = dirs::data_dir().ok_or_else(|| Error::NotRunning {
            instance: match instance {
                Instance::Named(n) => Some(n.to_string()),
                _ => None,
            },
            base_url: None,
            message: "cannot determine platform data directory".into(),
        })?;
        Self::for_instance_in(instance, &data_dir)
    }

    /// Connect to a daemon instance discovered under `data_dir`.
    ///
    /// - [`Instance::Default`] reads `<data_dir>/x0x/api.port` and `api-token`
    ///   (unless overridden by a non-empty `X0X_API_TOKEN`).
    /// - [`Instance::Named`] reads `<data_dir>/x0x-<name>/api.port` and `api-token`
    ///   (unless overridden by a non-empty `X0X_API_TOKEN`, consistent with
    ///   `DaemonClient`).
    /// - [`Instance::Url`] uses the supplied `base` and `token` directly and
    ///   never reads local `api-token` files or `X0X_API_TOKEN`.
    ///
    /// Never falls back silently to `127.0.0.1:12700`.
    pub fn for_instance_in(instance: Instance<'_>, data_dir: &Path) -> Result<Self, Error> {
        let (base_url, token, instance_name, instance_dir) = match instance {
            Instance::Default => {
                let base_url = discover_instance_base_url(None, data_dir)?;
                let dir = data_dir.join(instance_dir_name(None));
                let token = env_api_token().or_else(|| read_api_token_in(&dir));
                (base_url, token, None, Some(dir))
            }
            Instance::Named(name) => {
                let base_url = discover_instance_base_url(Some(name), data_dir)?;
                let dir = data_dir.join(instance_dir_name(Some(name)));
                let token = env_api_token().or_else(|| read_api_token_in(&dir));
                (base_url, token, Some(name.to_string()), Some(dir))
            }
            Instance::Url { base, token } => return Self::from_url(base, token),
        };

        Self::build(base_url, token, instance_name, instance_dir)
    }

    fn from_url(base: &str, token: Option<&str>) -> Result<Self, Error> {
        let base_url = normalize_base_url(base)?;
        Self::build(base_url, token.map(str::to_string), None, None)
    }

    fn build(
        base_url: String,
        token: Option<String>,
        instance: Option<String>,
        instance_dir: Option<PathBuf>,
    ) -> Result<Self, Error> {
        let connect_timeout = Duration::from_secs(5);
        let http = build_reqwest_client(
            &base_url,
            reqwest::Client::builder().connect_timeout(connect_timeout),
        )
        .map_err(|e| Error::Transport(format!("failed to build HTTP client: {e}")))?;

        let transport = match instance_dir.clone() {
            Some(dir) => Transport::local(http, dir, connect_timeout, None),
            None => Transport::tcp(http, None),
        };

        Ok(Self {
            transport,
            base_url,
            token,
            instance,
            instance_dir,
        })
    }

    /// Return the resolved daemon base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Send a raw HTTP request, returning [`Response`] for every HTTP status.
    pub async fn request(
        &self,
        method: Method,
        path: &ApiPath,
        query: Query<'_>,
        body: Option<&Value>,
        options: RequestOptions,
    ) -> Result<Response, Error> {
        self.request_with_token(method, path, query, body, options, self.token.as_deref())
            .await
    }

    async fn request_with_token(
        &self,
        method: Method,
        path: &ApiPath,
        query: Query<'_>,
        body: Option<&Value>,
        options: RequestOptions,
        token: Option<&str>,
    ) -> Result<Response, Error> {
        let req_base = self.transport.request_base_url(&self.base_url);
        let mut req = query.build_request(
            self.transport.http(),
            to_reqwest_method(method),
            req_base,
            path,
        )?;
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        if let Some(payload) = body {
            req = req.json(payload);
        }
        if let Some(timeout) = options.timeout {
            req = req.timeout(timeout);
        }
        let resp = self
            .transport
            .send(&self.base_url, req)
            .await
            .map_err(|e| self.map_transport_error(e))?;
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await.map_err(|e| self.map_reqwest_error(e))?;
        Ok(Response {
            status,
            body: bytes,
        })
    }

    /// Send a `GET` request and return an error on non-2xx status.
    pub async fn get(&self, path: &ApiPath) -> Result<Response, Error> {
        self.request(
            Method::Get,
            path,
            Query::None,
            None,
            RequestOptions::default(),
        )
        .await?
        .into_success()
    }

    /// Send a `GET` request with query parameters and return an error on non-2xx status.
    pub async fn get_query(&self, path: &ApiPath, query: Query<'_>) -> Result<Response, Error> {
        self.request(Method::Get, path, query, None, RequestOptions::default())
            .await?
            .into_success()
    }

    /// Send a `POST` request with an optional JSON body and return an error on non-2xx status.
    pub async fn post(&self, path: &ApiPath, body: Option<&Value>) -> Result<Response, Error> {
        self.request(
            Method::Post,
            path,
            Query::None,
            body,
            RequestOptions::default(),
        )
        .await?
        .into_success()
    }

    /// Send a `PUT` request with a JSON body and return an error on non-2xx status.
    pub async fn put(&self, path: &ApiPath, body: &Value) -> Result<Response, Error> {
        self.request(
            Method::Put,
            path,
            Query::None,
            Some(body),
            RequestOptions::default(),
        )
        .await?
        .into_success()
    }

    /// Send a `PATCH` request with a JSON body and return an error on non-2xx status.
    pub async fn patch(&self, path: &ApiPath, body: &Value) -> Result<Response, Error> {
        self.request(
            Method::Patch,
            path,
            Query::None,
            Some(body),
            RequestOptions::default(),
        )
        .await?
        .into_success()
    }

    /// Send a `DELETE` request and return an error on non-2xx status.
    pub async fn delete(&self, path: &ApiPath) -> Result<Response, Error> {
        self.request(
            Method::Delete,
            path,
            Query::None,
            None,
            RequestOptions::default(),
        )
        .await?
        .into_success()
    }

    /// Fetch and decode `GET /health`.
    pub async fn health(&self) -> Result<Value, Error> {
        self.get(&ApiPath::new("/health")).await?.value()
    }

    /// Open a raw Server-Sent Events stream on `GET /events`.
    ///
    /// `options.timeout`, when set, bounds connection setup and response headers
    /// only; the stream body itself is never capped by that timeout.
    pub async fn events(
        &self,
        query: Query<'_>,
        options: RequestOptions,
    ) -> Result<RawEventStream, Error> {
        let path = ApiPath::new("/events");
        let req_base = self.transport.request_base_url(&self.base_url);
        let mut req =
            query.build_request(self.transport.http(), reqwest::Method::GET, req_base, &path)?;
        if let Some(ref tok) = self.token {
            req = req.bearer_auth(tok);
        }
        let resp = self
            .transport
            .send_head_timeout(&self.base_url, req, options.timeout)
            .await
            .map_err(|e| self.map_transport_error(e))?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.bytes().await.unwrap_or_else(|_| Bytes::new());
            return Err(Response { status, body }.into_http_error());
        }
        RawEventStream::from_http(resp)
    }

    /// Subscribe to the typed, auto-reconnecting `GET /events` push stream.
    #[cfg(any(feature = "cli", feature = "rider"))]
    pub async fn subscribe_events(
        &self,
        options: crate::events::EventStreamOptions,
    ) -> anyhow::Result<crate::events::EventStream> {
        let mut headers = reqwest::header::HeaderMap::new();
        if let Some(ref token) = self.token {
            if let Ok(val) = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")) {
                headers.insert(reqwest::header::AUTHORIZATION, val);
            }
        }
        let source = crate::events::DaemonSource::new(
            self.base_url.clone(),
            self.instance_dir.clone(),
            crate::events::events_path(options.backfill),
            headers,
        )?;
        crate::events::EventStream::connect(source).await
    }

    /// Query `GET /history` and decode a typed [`HistoryPage`].
    pub async fn history(&self, query: &HistoryQuery<'_>) -> Result<HistoryPage, Error> {
        let raw = self.history_raw(query).await?;
        let value = raw.value()?;
        let records = value
            .get("records")
            .and_then(|v| v.as_array())
            .cloned()
            .ok_or_else(|| Error::Decode("history response missing 'records' array".into()))?;
        let count = value
            .get("count")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(records.len());
        let next_before_id = value.get("next_before_id").and_then(|v| v.as_i64());
        Ok(HistoryPage {
            records,
            count,
            next_before_id,
            raw,
        })
    }

    /// Query `GET /history` and return the raw 2xx [`Response`].
    pub async fn history_raw(&self, query: &HistoryQuery<'_>) -> Result<Response, Error> {
        let pairs_owned = (*query).to_pairs()?;
        let pairs: Vec<(&str, &str)> = pairs_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        self.get_query(&ApiPath::new("/history"), Query::Pairs(&pairs))
            .await
    }

    /// Exchange the durable API token for a short-lived [`SessionPass`] (`POST /auth/session`).
    pub async fn auth_session(&self) -> Result<SessionPass, Error> {
        let resp = self.post(&ApiPath::new("/auth/session"), None).await?;
        self.decode_session_pass(&resp)
    }

    /// Refresh an existing [`SessionPass`] (`POST /auth/session/refresh`).
    pub async fn auth_session_refresh(
        &self,
        session: &SessionPass,
        idle_ms: Option<u64>,
    ) -> Result<SessionPass, Error> {
        let body = idle_ms.map(|ms| serde_json::json!({ "idle_ms": ms }));
        let resp = self
            .request_with_token(
                Method::Post,
                &ApiPath::new("/auth/session/refresh"),
                Query::None,
                body.as_ref(),
                RequestOptions::default(),
                Some(session.expose()),
            )
            .await?
            .into_success()?;
        self.decode_session_pass(&resp)
    }

    /// Revoke a [`SessionPass`] (`POST /auth/session/revoke`).
    pub async fn auth_session_revoke(&self, session: &SessionPass) -> Result<bool, Error> {
        let resp = self
            .request_with_token(
                Method::Post,
                &ApiPath::new("/auth/session/revoke"),
                Query::None,
                None,
                RequestOptions::default(),
                Some(session.expose()),
            )
            .await?
            .into_success()?;
        let value = resp.value()?;
        value
            .get("revoked")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| {
                Error::Decode("session revoke response missing 'revoked' boolean".into())
            })
    }

    fn decode_session_pass(&self, resp: &Response) -> Result<SessionPass, Error> {
        let value = resp.value()?;
        let token = value
            .get("session_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Decode("session response missing 'session_token'".into()))?
            .to_string();
        let expires_in = value
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| Error::Decode("session response missing 'expires_in'".into()))?;
        let idle_timeout_secs = value
            .get("idle_timeout_secs")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| Error::Decode("session response missing 'idle_timeout_secs'".into()))?;
        Ok(SessionPass::new(
            token,
            self.base_url.clone(),
            expires_in,
            idle_timeout_secs,
        ))
    }

    fn map_transport_error(&self, err: TransportError) -> Error {
        match err {
            TransportError::LocalSocket(lse) => Error::LocalSocket(lse),
            TransportError::Timeout => Error::Timeout,
            TransportError::Connect(message) => Error::NotRunning {
                instance: self.instance.clone(),
                base_url: Some(self.base_url.clone()),
                message,
            },
            TransportError::Busy(msg) | TransportError::Http(msg) => Error::Transport(msg),
            TransportError::InvalidRequest(msg) => Error::InvalidInput(msg),
            TransportError::Reqwest(e) => self.map_reqwest_error(e),
        }
    }

    fn map_reqwest_error(&self, err: reqwest::Error) -> Error {
        if err.is_timeout() {
            Error::Timeout
        } else if err.is_connect() {
            Error::NotRunning {
                instance: self.instance.clone(),
                base_url: Some(self.base_url.clone()),
                message: format!("failed to connect to x0xd at {}: {err}", self.base_url),
            }
        } else {
            Error::Transport(err.to_string())
        }
    }
}

impl X0xApi for Client {
    fn request<'a>(
        &'a self,
        m: Method,
        p: &'a ApiPath,
        q: Query<'a>,
        b: Option<&'a Value>,
        o: RequestOptions,
    ) -> BoxFuture<'a, Result<Response, Error>> {
        Box::pin(self.request(m, p, q, b, o))
    }

    fn events<'a>(
        &'a self,
        q: Query<'a>,
        o: RequestOptions,
    ) -> BoxFuture<'a, Result<RawEventStream, Error>> {
        Box::pin(self.events(q, o))
    }
}

fn env_api_token() -> Option<String> {
    std::env::var("X0X_API_TOKEN")
        .ok()
        .filter(|t| !t.is_empty())
}

fn to_reqwest_method(method: Method) -> reqwest::Method {
    match method {
        Method::Get => reqwest::Method::GET,
        Method::Post => reqwest::Method::POST,
        Method::Put => reqwest::Method::PUT,
        Method::Patch => reqwest::Method::PATCH,
        Method::Delete => reqwest::Method::DELETE,
    }
}
