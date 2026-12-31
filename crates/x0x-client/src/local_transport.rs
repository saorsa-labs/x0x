//! Unified local-socket / Windows-named-pipe HTTP/1.1 client transport for `x0x-client`.
//!
//! All requests are still constructed via [`reqwest::RequestBuilder`] so existing
//! headers, query encoding, JSON serialization, and builder tests stay intact.
//! For local instances (`local: Some(_)`), request URLs are built against the
//! unroutable placeholder `http://127.0.0.1:0` so any missed call site that calls
//! `RequestBuilder::send()` directly fails closed instead of reaching loopback TCP.
//! Every local request opens a fresh connection, verifies the server's OS identity
//! (`peer_cred()` on Unix; pipe owner SID on Windows) before sending any byte,
//! sends HTTP/1.1 over `hyper` 1 with a loopback `Host` header derived from the
//! live `base_url`, and returns a [`reqwest::Response`].

use std::fmt;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use http_body_util::BodyDataStream;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use reqwest::ResponseBuilderExt;
use tokio::io::{AsyncRead, AsyncWrite};
use x0x_api::local_endpoint::{local_api_endpoint, LocalEndpoint, LocalSocketError};

#[cfg(unix)]
use x0x_api::local_endpoint::{current_euid, peer_is_trusted, verify_client_socket_dir};
#[cfg(windows)]
use x0x_api::local_endpoint::{current_user_sid, pipe_owner_is, WINDOWS_PIPE_SECURITY_ANONYMOUS};

#[cfg(all(test, unix))]
use std::path::Path;
#[cfg(test)]
use std::sync::Arc;

/// Unroutable placeholder base URL used when building `reqwest::RequestBuilder`s
/// for local-socket clients so a missed `.send()` fails closed on port 0.
pub(crate) const LOCAL_PLACEHOLDER_BASE_URL: &str = "http://127.0.0.1:0";

/// Internal transport error unifying local socket/pipe errors and `reqwest` errors.
#[derive(Debug)]
pub(crate) enum TransportError {
    LocalSocket(LocalSocketError),
    Connect(String),
    Timeout,
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    Busy(String),
    Reqwest(reqwest::Error),
    Http(String),
    InvalidRequest(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalSocket(err) => err.fmt(f),
            Self::Connect(msg) | Self::Busy(msg) | Self::Http(msg) | Self::InvalidRequest(msg) => {
                f.write_str(msg)
            }
            Self::Timeout => f.write_str("request timed out"),
            Self::Reqwest(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::LocalSocket(err) => Some(err),
            Self::Reqwest(err) => err.source(),
            _ => None,
        }
    }
}

/// Returns `true` when `err` represents a transport-level failure indicating the
/// daemon cannot currently be reached (connect failure, timeout, busy pipe, or
/// missing local socket).
///
/// Returns `false` for permanent [`LocalSocketError`] security or path refusals
/// (`PathTooLong`, `PermissionDenied`, `Refused`) and local request construction
/// errors so callers such as `x0x_status` surface those errors instead of
/// misreporting the daemon as stopped.
#[cfg(any(feature = "cli", feature = "rider"))]
pub fn is_transport_unreachable(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        if let Some(req_err) = cause.downcast_ref::<reqwest::Error>() {
            return req_err.is_connect() || req_err.is_timeout() || req_err.is_request();
        }
        if let Some(te) = cause.downcast_ref::<TransportError>() {
            return match te {
                TransportError::LocalSocket(lse) => lse.is_retryable(),
                TransportError::Connect(_)
                | TransportError::Timeout
                | TransportError::Busy(_)
                | TransportError::Http(_) => true,
                TransportError::InvalidRequest(_) => false,
                TransportError::Reqwest(re) => {
                    re.is_connect() || re.is_timeout() || re.is_request()
                }
            };
        }
        if let Some(lse) = cause.downcast_ref::<LocalSocketError>() {
            return lse.is_retryable();
        }
        false
    })
}

/// Extract a [`LocalSocketError`] from anywhere in an `anyhow::Error` chain.
#[cfg(any(feature = "cli", feature = "rider"))]
pub fn local_socket_error_in(err: &anyhow::Error) -> Option<&LocalSocketError> {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<LocalSocketError>())
}

/// Per-connection local socket / named pipe connector.
#[derive(Clone)]
pub(crate) struct LocalConnector {
    instance_dir: PathBuf,
    connect_timeout: Duration,
    #[cfg(test)]
    peer_check_hook: Option<Arc<dyn Fn() -> Result<(), LocalSocketError> + Send + Sync>>,
}

impl fmt::Debug for LocalConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalConnector")
            .field("instance_dir", &self.instance_dir)
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

impl LocalConnector {
    pub(crate) fn new(instance_dir: PathBuf, connect_timeout: Duration) -> Self {
        Self {
            instance_dir,
            connect_timeout,
            #[cfg(test)]
            peer_check_hook: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_peer_check_hook(
        mut self,
        hook: Arc<dyn Fn() -> Result<(), LocalSocketError> + Send + Sync>,
    ) -> Self {
        self.peer_check_hook = Some(hook);
        self
    }

    #[cfg(unix)]
    async fn connect_unix(
        &self,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<tokio::net::UnixStream, TransportError> {
        use std::os::unix::fs::FileTypeExt;

        let endpoint =
            local_api_endpoint(&self.instance_dir).map_err(TransportError::LocalSocket)?;
        let LocalEndpoint::Unix(socket_path) = endpoint else {
            return Err(TransportError::LocalSocket(LocalSocketError::Refused {
                path: self.instance_dir.clone(),
                reason: "unexpected non-Unix local endpoint".to_string(),
            }));
        };

        // Check parent directory owner and mode before inspecting `api.sock`, so an
        // unsafe directory where `x0xd` refused to bind surfaces as `Refused`, not `Missing`.
        let canonical_dir = socket_path.parent().ok_or_else(|| {
            TransportError::LocalSocket(LocalSocketError::Refused {
                path: socket_path.clone(),
                reason: "socket path has no parent directory".to_string(),
            })
        })?;
        let dir_uid =
            verify_client_socket_dir(canonical_dir).map_err(TransportError::LocalSocket)?;

        let meta = std::fs::symlink_metadata(&socket_path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                TransportError::LocalSocket(LocalSocketError::Missing {
                    endpoint: socket_path.display().to_string(),
                    data_dir: self.instance_dir.clone(),
                })
            } else if err.kind() == io::ErrorKind::PermissionDenied {
                TransportError::LocalSocket(LocalSocketError::PermissionDenied {
                    endpoint: socket_path.display().to_string(),
                })
            } else {
                TransportError::LocalSocket(LocalSocketError::Refused {
                    path: socket_path.clone(),
                    reason: format!("cannot inspect socket: {err}"),
                })
            }
        })?;
        if !meta.file_type().is_socket() {
            return Err(TransportError::LocalSocket(LocalSocketError::Refused {
                path: socket_path,
                reason: "not a socket".to_string(),
            }));
        }

        let budget = effective_budget(self.connect_timeout, deadline)?;
        let stream =
            match tokio::time::timeout(budget, tokio::net::UnixStream::connect(&socket_path)).await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    return Err(match err.kind() {
                        io::ErrorKind::NotFound => {
                            TransportError::LocalSocket(LocalSocketError::Missing {
                                endpoint: socket_path.display().to_string(),
                                data_dir: self.instance_dir.clone(),
                            })
                        }
                        io::ErrorKind::PermissionDenied => {
                            TransportError::LocalSocket(LocalSocketError::PermissionDenied {
                                endpoint: socket_path.display().to_string(),
                            })
                        }
                        _ => TransportError::Connect(format!(
                            "failed to connect to {}: {err}",
                            socket_path.display()
                        )),
                    });
                }
                Err(_) => return Err(TransportError::Timeout),
            };

        // 4. Verify peer credentials on the connected handle before sending any byte.
        #[cfg(test)]
        if let Some(ref hook) = self.peer_check_hook {
            if let Err(err) = hook() {
                drop(stream);
                return Err(TransportError::LocalSocket(err));
            }
        }

        let trusted = match stream.peer_cred() {
            Ok(cred) => peer_is_trusted(cred.uid(), current_euid(), dir_uid),
            Err(_) => false,
        };
        if !trusted {
            drop(stream);
            return Err(TransportError::LocalSocket(LocalSocketError::Refused {
                path: socket_path,
                reason: "it belongs to another user".to_string(),
            }));
        }

        Ok(stream)
    }

    #[cfg(windows)]
    async fn connect_windows(
        &self,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, TransportError> {
        use std::os::windows::io::AsHandle;
        use tokio::net::windows::named_pipe::ClientOptions;

        const ERROR_FILE_NOT_FOUND: i32 = 2;
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_PIPE_BUSY: i32 = 231;
        const PIPE_BUSY_MAX_WAIT: Duration = Duration::from_secs(2);

        let endpoint =
            local_api_endpoint(&self.instance_dir).map_err(TransportError::LocalSocket)?;
        let LocalEndpoint::Pipe(pipe_name) = endpoint else {
            return Err(TransportError::LocalSocket(LocalSocketError::Refused {
                path: self.instance_dir.clone(),
                reason: "unexpected non-pipe local endpoint".to_string(),
            }));
        };

        let expected_sid = current_user_sid().map_err(|err| {
            TransportError::LocalSocket(LocalSocketError::Refused {
                path: PathBuf::from(&pipe_name),
                reason: format!("cannot read TokenUser SID: {err}"),
            })
        })?;

        let busy_budget = effective_budget(self.connect_timeout.min(PIPE_BUSY_MAX_WAIT), deadline)?;
        let busy_deadline = tokio::time::Instant::now() + busy_budget;
        let mut backoff = Duration::from_millis(10);

        let client = loop {
            match ClientOptions::new()
                .read(true)
                .write(true)
                .security_qos_flags(WINDOWS_PIPE_SECURITY_ANONYMOUS)
                .open(&pipe_name)
            {
                Ok(client) => break client,
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    let now = tokio::time::Instant::now();
                    if now >= busy_deadline {
                        return Err(TransportError::Busy(format!(
                            "local API named pipe {pipe_name} remained busy"
                        )));
                    }
                    let wait = backoff.min(busy_deadline.saturating_duration_since(now));
                    tokio::time::sleep(wait).await;
                    backoff = backoff.saturating_mul(2).min(Duration::from_millis(100));
                }
                Err(err)
                    if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND)
                        || err.kind() == io::ErrorKind::NotFound =>
                {
                    return Err(TransportError::LocalSocket(LocalSocketError::Missing {
                        endpoint: pipe_name,
                        data_dir: self.instance_dir.clone(),
                    }));
                }
                Err(err)
                    if err.raw_os_error() == Some(ERROR_ACCESS_DENIED)
                        || err.kind() == io::ErrorKind::PermissionDenied =>
                {
                    return Err(TransportError::LocalSocket(
                        LocalSocketError::PermissionDenied {
                            endpoint: pipe_name,
                        },
                    ));
                }
                Err(err) => {
                    return Err(TransportError::Connect(format!(
                        "failed to open named pipe {pipe_name}: {err}"
                    )));
                }
            }
        };

        // Verify the pipe server's owner SID on the connected handle BEFORE sending any byte.
        #[cfg(test)]
        if let Some(ref hook) = self.peer_check_hook {
            if let Err(err) = hook() {
                drop(client);
                return Err(TransportError::LocalSocket(err));
            }
        }

        let owner_ok = pipe_owner_is(client.as_handle(), &expected_sid).unwrap_or(false);
        if !owner_ok {
            drop(client);
            return Err(TransportError::LocalSocket(LocalSocketError::Refused {
                path: PathBuf::from(pipe_name),
                reason: "it belongs to another user".to_string(),
            }));
        }

        Ok(client)
    }
}

/// Disables vectored writes on [`tokio::net::UnixStream`].
///
/// The CLI restores `SIGPIPE` to its default disposition (#478). On Linux,
/// `std::os::unix::net::UnixStream::write` uses `send(..., MSG_NOSIGNAL)`,
/// while `write_vectored` calls `writev(2)` without `MSG_NOSIGNAL` and can
/// terminate the process with `SIGPIPE` if the peer closes early.
#[cfg(unix)]
struct NoVectoredUnixStream(tokio::net::UnixStream);

#[cfg(unix)]
impl AsyncRead for NoVectoredUnixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

#[cfg(unix)]
impl AsyncWrite for NoVectoredUnixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        false
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

fn effective_budget(
    connect_timeout: Duration,
    deadline: Option<tokio::time::Instant>,
) -> Result<Duration, TransportError> {
    match deadline {
        Some(dl) => {
            let now = tokio::time::Instant::now();
            if now >= dl {
                return Err(TransportError::Timeout);
            }
            Ok(connect_timeout.min(dl.saturating_duration_since(now)))
        }
        None => Ok(connect_timeout),
    }
}

/// Aborts the background `hyper` connection driver when the response stream or
/// in-flight request is dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Streaming response body that owns the `hyper` sender and connection driver
/// and enforces an optional end-to-end deadline (mapping expiry to
/// `io::ErrorKind::TimedOut` so `reqwest::Error::is_timeout()` recognises it).
struct TimedResponseStream {
    body: BodyDataStream<hyper::body::Incoming>,
    _sender: http1::SendRequest<reqwest::Body>,
    _conn_guard: AbortOnDrop,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    timed_out: bool,
}

impl Stream for TimedResponseStream {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.timed_out {
            return Poll::Ready(None);
        }
        if let Some(ref mut sleep) = self.deadline {
            if sleep.as_mut().poll(cx).is_ready() {
                self.timed_out = true;
                self.deadline = None;
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "request timed out",
                ))));
            }
        }
        match Pin::new(&mut self.body).poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(chunk))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(io::Error::other(err)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Unified client transport: plain `reqwest` for TCP (`local: None`) or
/// per-request `hyper` 1 over Unix socket / Windows named pipe (`local: Some(_)`).
#[derive(Clone)]
pub(crate) struct Transport {
    http: reqwest::Client,
    local: Option<LocalConnector>,
    default_timeout: Option<Duration>,
}

impl fmt::Debug for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transport")
            .field("http", &self.http)
            .field("local", &self.local)
            .field("default_timeout", &self.default_timeout)
            .finish()
    }
}

impl Transport {
    pub(crate) fn tcp(http: reqwest::Client, default_timeout: Option<Duration>) -> Self {
        Self {
            http,
            local: None,
            default_timeout,
        }
    }

    pub(crate) fn local(
        http: reqwest::Client,
        instance_dir: PathBuf,
        connect_timeout: Duration,
        default_timeout: Option<Duration>,
    ) -> Self {
        Self {
            http,
            local: Some(LocalConnector::new(instance_dir, connect_timeout)),
            default_timeout,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_peer_check_hook(
        mut self,
        hook: Arc<dyn Fn() -> Result<(), LocalSocketError> + Send + Sync>,
    ) -> Self {
        if let Some(local) = self.local {
            self.local = Some(local.with_peer_check_hook(hook));
        }
        self
    }

    pub(crate) fn http(&self) -> &reqwest::Client {
        &self.http
    }

    /// Base URL for building `reqwest::RequestBuilder`s: unroutable
    /// `http://127.0.0.1:0` when using local transport so a missed `.send()`
    /// fails closed, or the real `base_url` when using TCP.
    pub(crate) fn request_base_url<'a>(&self, base_url: &'a str) -> &'a str {
        if self.local.is_some() {
            LOCAL_PLACEHOLDER_BASE_URL
        } else {
            base_url
        }
    }

    /// Send a request using its per-request timeout or `self.default_timeout`
    /// as the total deadline (connect + headers + body).
    pub(crate) async fn send(
        &self,
        base_url: &str,
        req: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, TransportError> {
        let Some(ref local) = self.local else {
            return req.send().await.map_err(TransportError::Reqwest);
        };
        let built = req.build().map_err(TransportError::Reqwest)?;
        let total_timeout = built.timeout().copied().or(self.default_timeout);
        let deadline = total_timeout.map(|d| tokio::time::Instant::now() + d);
        self.send_local(local, base_url, built, deadline, deadline)
            .await
    }

    /// Send a streaming request where `head_timeout` bounds connect + response
    /// headers only, and the stream body itself has no total timeout.
    pub(crate) async fn send_head_timeout(
        &self,
        base_url: &str,
        req: reqwest::RequestBuilder,
        head_timeout: Option<Duration>,
    ) -> Result<reqwest::Response, TransportError> {
        let Some(ref local) = self.local else {
            return match head_timeout {
                Some(dur) => match tokio::time::timeout(dur, req.send()).await {
                    Ok(res) => res.map_err(TransportError::Reqwest),
                    Err(_) => Err(TransportError::Timeout),
                },
                None => req.send().await.map_err(TransportError::Reqwest),
            };
        };
        let built = req.build().map_err(TransportError::Reqwest)?;
        let head_deadline = head_timeout.map(|d| tokio::time::Instant::now() + d);
        self.send_local(local, base_url, built, head_deadline, None)
            .await
    }

    /// Send a request with connect timeout only and NO total request timeout
    /// (used for `POST /upgrade/apply`).
    #[cfg(feature = "cli")]
    pub(crate) async fn send_without_total_timeout(
        &self,
        base_url: &str,
        req: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, TransportError> {
        let Some(ref local) = self.local else {
            return req.send().await.map_err(TransportError::Reqwest);
        };
        let built = req.build().map_err(TransportError::Reqwest)?;
        self.send_local(local, base_url, built, None, None).await
    }

    async fn send_local(
        &self,
        local: &LocalConnector,
        base_url: &str,
        req: reqwest::Request,
        head_deadline: Option<tokio::time::Instant>,
        body_deadline: Option<tokio::time::Instant>,
    ) -> Result<reqwest::Response, TransportError> {
        #[cfg(unix)]
        {
            let stream = local.connect_unix(head_deadline).await?;
            send_over_stream(
                NoVectoredUnixStream(stream),
                base_url,
                req,
                head_deadline,
                body_deadline,
            )
            .await
        }
        #[cfg(windows)]
        {
            let stream = local.connect_windows(head_deadline).await?;
            send_over_stream(stream, base_url, req, head_deadline, body_deadline).await
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (local, base_url, req, head_deadline, body_deadline);
            Err(TransportError::LocalSocket(LocalSocketError::Refused {
                path: local.instance_dir.clone(),
                reason: "local API transport unsupported on this platform".to_string(),
            }))
        }
    }
}

fn host_header_from_base_url(base_url: &str) -> Result<http::HeaderValue, TransportError> {
    let parsed = reqwest::Url::parse(base_url).map_err(|err| {
        TransportError::InvalidRequest(format!("invalid base URL {base_url:?}: {err}"))
    })?;
    let host = parsed.host_str().ok_or_else(|| {
        TransportError::InvalidRequest(format!("base URL missing host: {base_url:?}"))
    })?;
    let value = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    http::HeaderValue::from_str(&value).map_err(|err| {
        TransportError::InvalidRequest(format!("invalid Host header {value:?}: {err}"))
    })
}

async fn send_over_stream<S>(
    stream: S,
    base_url: &str,
    mut req: reqwest::Request,
    head_deadline: Option<tokio::time::Instant>,
    body_deadline: Option<tokio::time::Instant>,
) -> Result<reqwest::Response, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let host_header = host_header_from_base_url(base_url)?;
    let path_and_query = match req.url().query() {
        Some(q) => format!("{}?{q}", req.url().path()),
        None => req.url().path().to_string(),
    };
    let effective_url = reqwest::Url::parse(&format!(
        "{}{}",
        base_url.trim_end_matches('/'),
        path_and_query
    ))
    .unwrap_or_else(|_| req.url().clone());

    let mut builder = http::Request::builder()
        .method(req.method().clone())
        .uri(&path_and_query);
    if let Some(headers) = builder.headers_mut() {
        let mut has_upgrade = false;
        let mut has_connection = false;
        for (name, value) in req.headers() {
            if name == http::header::HOST {
                continue;
            }
            if name == http::header::UPGRADE {
                has_upgrade = true;
            } else if name == http::header::CONNECTION {
                has_connection = true;
            }
            headers.append(name, value.clone());
        }
        headers.insert(http::header::HOST, host_header);
        if !has_upgrade && !has_connection {
            headers.insert(
                http::header::CONNECTION,
                http::HeaderValue::from_static("close"),
            );
        }
    }
    let body = req.body_mut().take().unwrap_or_default();
    let hyper_req = builder.body(body).map_err(|err| {
        TransportError::InvalidRequest(format!("failed to build HTTP request: {err}"))
    })?;

    let handshake_fut = http1::handshake(TokioIo::new(stream));
    let (mut sender, conn) = match head_deadline {
        Some(dl) => match tokio::time::timeout_at(dl, handshake_fut).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                return Err(TransportError::Http(format!(
                    "HTTP/1.1 handshake failed: {err}"
                )))
            }
            Err(_) => return Err(TransportError::Timeout),
        },
        None => handshake_fut
            .await
            .map_err(|err| TransportError::Http(format!("HTTP/1.1 handshake failed: {err}")))?,
    };

    // Guard the connection driver BEFORE sending the request so a timeout or
    // cancelled future never leaks the task.
    let conn_guard = AbortOnDrop(tokio::spawn(async move {
        let _ = conn.await;
    }));

    let send_fut = sender.send_request(hyper_req);
    let hyper_resp = match head_deadline {
        Some(dl) => match tokio::time::timeout_at(dl, send_fut).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) => {
                return Err(TransportError::Http(format!("HTTP request failed: {err}")))
            }
            Err(_) => return Err(TransportError::Timeout),
        },
        None => send_fut
            .await
            .map_err(|err| TransportError::Http(format!("HTTP request failed: {err}")))?,
    };

    let (parts, incoming) = hyper_resp.into_parts();
    let timed_stream = TimedResponseStream {
        body: BodyDataStream::new(incoming),
        _sender: sender,
        _conn_guard: conn_guard,
        deadline: body_deadline.map(|dl| Box::pin(tokio::time::sleep_until(dl))),
        timed_out: false,
    };

    let mut resp_builder = http::Response::builder()
        .status(parts.status)
        .version(parts.version)
        .url(effective_url);
    if let Some(headers) = resp_builder.headers_mut() {
        *headers = parts.headers;
    }
    let http_resp = resp_builder
        .body(reqwest::Body::wrap_stream(timed_stream))
        .map_err(|err| {
            TransportError::InvalidRequest(format!("failed to build HTTP response: {err}"))
        })?;

    Ok(reqwest::Response::from(http_resp))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, UnixListener};

    fn short_tempdir() -> tempfile::TempDir {
        let dir = tempfile::Builder::new()
            .prefix("x0x")
            .tempdir_in("/tmp")
            .unwrap_or_else(|_| tempfile::tempdir().expect("tempdir"));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 tempdir");
        dir
    }

    struct Trap {
        addr: std::net::SocketAddr,
        hit: Arc<AtomicBool>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Trap {
        async fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind trap");
            let addr = listener.local_addr().expect("addr");
            let hit = Arc::new(AtomicBool::new(false));
            let hit_bg = Arc::clone(&hit);
            let task = tokio::spawn(async move {
                if listener.accept().await.is_ok() {
                    hit_bg.store(true, Ordering::SeqCst);
                }
            });
            Self { addr, hit, task }
        }

        fn url(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn assert_untouched(&self, ctx: &str) {
            assert!(
                !self.hit.load(Ordering::SeqCst),
                "{ctx}: TCP trap listener received a connection!"
            );
        }
    }

    impl Drop for Trap {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn spawn_unix_ok_server(
        sock: &Path,
        body: &'static str,
    ) -> (Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = UnixListener::bind(sock).expect("bind unix");
        std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let requests = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let c = Arc::clone(&count);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            c.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (requests, task)
    }

    #[tokio::test]
    async fn client_checks_every_connection_and_sends_no_bytes_on_refusal() {
        let dir = short_tempdir();
        let sock = dir.path().join("api.sock");
        let (received_requests, server) = spawn_unix_ok_server(&sock, r#"{"ok":true}"#).await;

        let calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = Arc::clone(&calls);
        let sock_clone = sock.clone();
        let http = reqwest::Client::builder().build().expect("http");
        let transport = Transport::local(
            http,
            dir.path().to_path_buf(),
            Duration::from_secs(5),
            Some(Duration::from_secs(5)),
        )
        .with_peer_check_hook(Arc::new(move || {
            let n = hook_calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(())
            } else {
                Err(LocalSocketError::Refused {
                    path: sock_clone.clone(),
                    reason: "it belongs to another user".to_string(),
                })
            }
        }));

        // First request succeeds.
        let req1 = transport
            .http()
            .get(format!("{}/health", LOCAL_PLACEHOLDER_BASE_URL));
        let resp1 = transport
            .send("http://127.0.0.1:12700", req1)
            .await
            .expect("first request");
        assert_eq!(resp1.status(), 200);
        assert_eq!(resp1.url().as_str(), "http://127.0.0.1:12700/health");
        assert_eq!(received_requests.load(Ordering::SeqCst), 1);

        // Second request is rejected by the per-connection peer check; zero bytes sent.
        let req2 = transport
            .http()
            .get(format!("{}/health", LOCAL_PLACEHOLDER_BASE_URL))
            .bearer_auth("secret-token");
        let err = transport
            .send("http://127.0.0.1:12700", req2)
            .await
            .expect_err("second request must be refused");
        assert!(matches!(
            err,
            TransportError::LocalSocket(LocalSocketError::Refused { .. })
        ));
        tokio::task::yield_now().await;
        assert_eq!(
            received_requests.load(Ordering::SeqCst),
            1,
            "second refused connection must send zero bytes"
        );
        server.abort();
    }

    #[tokio::test]
    async fn no_tcp_after_local_failure_against_trap() {
        let trap = Trap::start().await;
        let http = reqwest::Client::builder().no_proxy().build().expect("http");

        // 1. Absent socket
        let dir = short_tempdir();
        std::fs::write(dir.path().join("api.port"), trap.addr.to_string()).expect("port");
        let t = Transport::local(
            http.clone(),
            dir.path().to_path_buf(),
            Duration::from_secs(2),
            Some(Duration::from_secs(2)),
        );
        let req = t
            .http()
            .get(format!("{}/status", LOCAL_PLACEHOLDER_BASE_URL));
        let err = t.send(&trap.url(), req).await.expect_err("missing");
        assert!(matches!(
            err,
            TransportError::LocalSocket(LocalSocketError::Missing { .. })
        ));
        trap.assert_untouched("absent socket");

        // 2. Regular file at api.sock
        std::fs::write(dir.path().join("api.sock"), b"not-a-socket").expect("reg");
        let req = t
            .http()
            .get(format!("{}/status", LOCAL_PLACEHOLDER_BASE_URL));
        let err = t.send(&trap.url(), req).await.expect_err("regular file");
        assert!(matches!(
            err,
            TransportError::LocalSocket(LocalSocketError::Refused { .. })
        ));
        trap.assert_untouched("regular file");
        std::fs::remove_file(dir.path().join("api.sock")).expect("rm");

        // 3. Symlink at api.sock
        let target = dir.path().join("target");
        std::fs::write(&target, b"x").expect("target");
        std::os::unix::fs::symlink(&target, dir.path().join("api.sock")).expect("symlink");
        let req = t
            .http()
            .get(format!("{}/status", LOCAL_PLACEHOLDER_BASE_URL));
        let err = t.send(&trap.url(), req).await.expect_err("symlink");
        assert!(matches!(
            err,
            TransportError::LocalSocket(LocalSocketError::Refused { .. })
        ));
        trap.assert_untouched("symlink");
        std::fs::remove_file(dir.path().join("api.sock")).expect("rm");

        // 4. Stale socket (connection refused)
        {
            let _stale = std::os::unix::net::UnixListener::bind(dir.path().join("api.sock"))
                .expect("bind stale");
        }
        let req = t
            .http()
            .get(format!("{}/status", LOCAL_PLACEHOLDER_BASE_URL));
        let err = t.send(&trap.url(), req).await.expect_err("stale");
        assert!(matches!(err, TransportError::Connect(_)));
        trap.assert_untouched("stale socket");
        std::fs::remove_file(dir.path().join("api.sock")).expect("rm");

        // 5. Unsafe directory (0777) with a real socket inside
        let unsafe_dir = short_tempdir();
        let _listener =
            UnixListener::bind(unsafe_dir.path().join("api.sock")).expect("bind in unsafe");
        std::fs::set_permissions(unsafe_dir.path(), std::fs::Permissions::from_mode(0o777))
            .expect("chmod 0777");
        let t_unsafe = Transport::local(
            http.clone(),
            unsafe_dir.path().to_path_buf(),
            Duration::from_secs(2),
            Some(Duration::from_secs(2)),
        );
        let req = t_unsafe
            .http()
            .get(format!("{}/status", LOCAL_PLACEHOLDER_BASE_URL));
        let err = t_unsafe
            .send(&trap.url(), req)
            .await
            .expect_err("unsafe dir");
        assert!(matches!(
            err,
            TransportError::LocalSocket(LocalSocketError::Refused { .. })
        ));
        trap.assert_untouched("unsafe dir");

        // Unsafe directory (0777) WITHOUT a socket inside must still return Refused (not Missing).
        let unsafe_empty_dir = short_tempdir();
        std::fs::set_permissions(
            unsafe_empty_dir.path(),
            std::fs::Permissions::from_mode(0o777),
        )
        .expect("chmod 0777");
        let t_unsafe_empty = Transport::local(
            http.clone(),
            unsafe_empty_dir.path().to_path_buf(),
            Duration::from_secs(2),
            Some(Duration::from_secs(2)),
        );
        let req = t_unsafe_empty
            .http()
            .get(format!("{}/status", LOCAL_PLACEHOLDER_BASE_URL));
        let err = t_unsafe_empty
            .send(&trap.url(), req)
            .await
            .expect_err("unsafe empty dir");
        assert!(matches!(
            err,
            TransportError::LocalSocket(LocalSocketError::Refused { .. })
        ));
        trap.assert_untouched("unsafe empty dir");

        // Non-existent directory: canonicalize NotFound maps to retryable Missing, never TCP.
        let missing_dir = dir.path().join("does-not-exist");
        let t_missing = Transport::local(
            http.clone(),
            missing_dir,
            Duration::from_secs(2),
            Some(Duration::from_secs(2)),
        );
        let req = t_missing
            .http()
            .get(format!("{}/status", LOCAL_PLACEHOLDER_BASE_URL));
        let err = t_missing
            .send(&trap.url(), req)
            .await
            .expect_err("missing dir");
        assert!(matches!(
            err,
            TransportError::LocalSocket(LocalSocketError::Missing { .. })
        ));
        trap.assert_untouched("missing dir");
    }

    #[tokio::test]
    async fn missed_call_site_fails_closed_on_port_zero() {
        let trap = Trap::start().await;
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .expect("http");
        let err = http
            .get(format!("{LOCAL_PLACEHOLDER_BASE_URL}/status"))
            .bearer_auth("secret")
            .send()
            .await
            .expect_err("port 0 must fail");
        assert!(err.is_connect() || err.is_request(), "{err}");
        trap.assert_untouched("missed call site");
    }

    #[tokio::test(start_paused = true)]
    async fn response_conversion_timeouts_large_body_and_drop_closes() {
        let dir = short_tempdir();
        let sock = dir.path().join("api.sock");
        let listener = UnixListener::bind(&sock).expect("bind");
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let stream_closed = Arc::new(tokio::sync::Notify::new());
        let stream_closed_srv = Arc::clone(&stream_closed);

        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let closed_notify = Arc::clone(&stream_closed_srv);
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    // Consume remaining headers.
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                            break;
                        }
                    }
                    let path = line.split_whitespace().nth(1).unwrap_or("");
                    match path {
                        "/hang-head" => {
                            std::future::pending::<()>().await;
                        }
                        "/hang-body" => {
                            let _ = write_half
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc")
                                .await;
                            let _ = write_half.flush().await;
                            std::future::pending::<()>().await;
                        }
                        "/large" => {
                            let payload = vec![b'x'; 2 * 1024 * 1024];
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                                payload.len()
                            );
                            let _ = write_half.write_all(head.as_bytes()).await;
                            let _ = write_half.write_all(&payload).await;
                            let _ = write_half.shutdown().await;
                        }
                        "/stream-drop" => {
                            let _ = write_half
                                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
                                .await;
                            let _ = write_half.flush().await;
                            let mut buf = [0u8; 16];
                            let _ = reader.read(&mut buf).await;
                            closed_notify.notify_one();
                        }
                        _ => {
                            let _ = write_half
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                .await;
                        }
                    }
                });
            }
        });

        let http = reqwest::Client::builder().build().expect("http");
        let transport = Transport::local(
            http,
            dir.path().to_path_buf(),
            Duration::from_secs(5),
            Some(Duration::from_secs(2)),
        );

        // 1. Head timeout
        let req = transport
            .http()
            .get(format!("{LOCAL_PLACEHOLDER_BASE_URL}/hang-head"))
            .timeout(Duration::from_millis(50));
        let err = transport
            .send("http://127.0.0.1:12700", req)
            .await
            .expect_err("head timeout");
        assert!(matches!(err, TransportError::Timeout));

        // 2. Body timeout seen as reqwest::Error::is_timeout()
        let req = transport
            .http()
            .get(format!("{LOCAL_PLACEHOLDER_BASE_URL}/hang-body"))
            .timeout(Duration::from_millis(100));
        let resp = transport
            .send("http://127.0.0.1:12700", req)
            .await
            .expect("head arrived");
        let body_err = resp.text().await.expect_err("body must time out");
        assert!(
            body_err.is_timeout(),
            "body deadline expiry must report is_timeout(): {body_err}"
        );

        // 3. Large body (2 MiB) arrives intact
        let req = transport
            .http()
            .get(format!("{LOCAL_PLACEHOLDER_BASE_URL}/large"))
            .timeout(Duration::from_secs(10));
        let resp = transport
            .send("http://127.0.0.1:12700", req)
            .await
            .expect("large head");
        let bytes = resp.bytes().await.expect("large body");
        assert_eq!(bytes.len(), 2 * 1024 * 1024);

        // 4. Dropping a streaming response closes the underlying connection.
        let req = transport
            .http()
            .get(format!("{LOCAL_PLACEHOLDER_BASE_URL}/stream-drop"));
        let resp = transport
            .send_head_timeout("http://127.0.0.1:12700", req, Some(Duration::from_secs(2)))
            .await
            .expect("stream head");
        drop(resp);
        stream_closed.notified().await;

        server.abort();
    }

    #[cfg(any(feature = "cli", feature = "rider"))]
    #[test]
    fn transport_errors_classified_separates_unreachable_from_permanent_refusal() {
        let missing: anyhow::Error = LocalSocketError::Missing {
            endpoint: "/tmp/x/api.sock".to_string(),
            data_dir: PathBuf::from("/tmp/x"),
        }
        .into();
        assert!(is_transport_unreachable(&missing));

        let refused: anyhow::Error = LocalSocketError::Refused {
            path: PathBuf::from("/tmp/x/api.sock"),
            reason: "it belongs to another user".to_string(),
        }
        .into();
        assert!(!is_transport_unreachable(&refused));
        assert!(local_socket_error_in(&refused).is_some());

        let too_long: anyhow::Error = LocalSocketError::PathTooLong {
            path: PathBuf::from("/tmp/long/api.sock"),
        }
        .into();
        assert!(!is_transport_unreachable(&too_long));

        let denied: anyhow::Error = LocalSocketError::PermissionDenied {
            endpoint: "/tmp/x/api.sock".to_string(),
        }
        .into();
        assert!(!is_transport_unreachable(&denied));

        let timeout: anyhow::Error = TransportError::Timeout.into();
        assert!(is_transport_unreachable(&timeout));

        let busy: anyhow::Error = TransportError::Busy("pipe busy".to_string()).into();
        assert!(is_transport_unreachable(&busy));

        let connect: anyhow::Error = TransportError::Connect("refused".to_string()).into();
        assert!(is_transport_unreachable(&connect));

        let invalid_req: anyhow::Error =
            TransportError::InvalidRequest("invalid base URL".to_string()).into();
        assert!(!is_transport_unreachable(&invalid_req));
    }

    #[tokio::test]
    async fn no_vectored_unix_stream_disables_vectored_writes() {
        let (a, mut b) = tokio::net::UnixStream::pair().expect("unix pair");
        let mut wrapped = NoVectoredUnixStream(a);
        assert!(!AsyncWrite::is_write_vectored(&wrapped));

        let bufs = [
            io::IoSlice::new(b""),
            io::IoSlice::new(b"hello"),
            io::IoSlice::new(b" world"),
        ];
        let written =
            std::future::poll_fn(|cx| Pin::new(&mut wrapped).poll_write_vectored(cx, &bufs))
                .await
                .expect("write");
        assert_eq!(written, 5);

        let mut got = [0u8; 5];
        b.read_exact(&mut got).await.expect("read");
        assert_eq!(&got, b"hello");
    }

    #[cfg(target_os = "linux")]
    const CHILD_SIGPIPE_ENV: &str = "X0X_TEST_LOCAL_TRANSPORT_SIGPIPE_CHILD";

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_sigpipe_default_child_entry() {
        if std::env::var_os(CHILD_SIGPIPE_ENV).is_none() {
            return;
        }
        unsafe extern "C" {
            fn signal(sig: std::ffi::c_int, handler: usize) -> usize;
        }
        const SIGPIPE: std::ffi::c_int = 13;
        const SIG_DFL: usize = 0;
        // SAFETY: runs only in the dedicated child process spawned by
        // `linux_sigpipe_default_survives_early_reply_and_closed_socket`;
        // restores the kernel default SIGPIPE disposition just like `x0x`.
        let prev = unsafe { signal(SIGPIPE, SIG_DFL) };
        assert_ne!(prev, usize::MAX, "failed to restore SIGPIPE to SIG_DFL");

        let dir = short_tempdir();
        let sock = dir.path().join("api.sock");
        let listener = UnixListener::bind(&sock).expect("bind unix");
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).expect("chmod");

        let server = tokio::spawn(async move {
            let early_413 = concat!(
                "HTTP/1.1 413 Payload Too Large\r\n",
                "Content-Type: application/json\r\n",
                "Content-Length: 26\r\n",
                "Connection: close\r\n",
                "\r\n",
                r#"{"ok":false,"error":"big"}"#,
            );

            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept early reply");
                let mut head = [0u8; 64];
                let _ = stream.read(&mut head).await;
                let _ = stream.write_all(early_413.as_bytes()).await;
                drop(stream);
            }

            let (stream, _) = listener.accept().await.expect("accept immediate drop");
            drop(stream);
        });

        let http = reqwest::Client::builder().build().expect("http");
        let transport = Transport::local(
            http,
            dir.path().to_path_buf(),
            Duration::from_secs(5),
            Some(Duration::from_secs(5)),
        );

        let req1 = transport
            .http()
            .post(format!("{LOCAL_PLACEHOLDER_BASE_URL}/early-reply"))
            .body(vec![b'x'; 4 * 1024 * 1024]);
        match transport.send("http://127.0.0.1:12700", req1).await {
            Ok(resp) => {
                assert_eq!(resp.status(), 413);
                let _ = resp.bytes().await;
            }
            Err(TransportError::Http(_)) => {}
            Err(other) => panic!("unexpected error on early-reply large POST: {other:?}"),
        }

        struct ChunkedLargeBody {
            remaining: usize,
        }
        impl Stream for ChunkedLargeBody {
            type Item = Result<Bytes, io::Error>;

            fn poll_next(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Self::Item>> {
                if self.remaining == 0 {
                    return Poll::Ready(None);
                }
                self.remaining -= 1;
                Poll::Ready(Some(Ok(Bytes::from(vec![b'y'; 64 * 1024]))))
            }
        }
        let req2 = transport
            .http()
            .post(format!("{LOCAL_PLACEHOLDER_BASE_URL}/early-reply"))
            .body(reqwest::Body::wrap_stream(ChunkedLargeBody {
                remaining: 64,
            }));
        match transport.send("http://127.0.0.1:12700", req2).await {
            Ok(resp) => {
                assert_eq!(resp.status(), 413);
                let _ = resp.bytes().await;
            }
            Err(TransportError::Http(_)) => {}
            Err(other) => panic!("unexpected error on early-reply chunked POST: {other:?}"),
        }

        let req3 = transport
            .http()
            .post(format!("{LOCAL_PLACEHOLDER_BASE_URL}/drop-early"))
            .body(vec![b'z'; 4 * 1024 * 1024]);
        let err3 = transport
            .send("http://127.0.0.1:12700", req3)
            .await
            .expect_err("immediate close with no reply must fail");
        assert!(
            matches!(err3, TransportError::Http(_)),
            "expected HTTP error on immediate close, got {err3:?}"
        );

        server.await.expect("server");
        println!("X0X_SIGPIPE_CHILD_OK");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sigpipe_default_survives_early_reply_and_closed_socket() {
        use std::os::unix::process::ExitStatusExt;

        let exe = std::env::current_exe().expect("current test binary");
        let out = std::process::Command::new(exe)
            .args([
                "--exact",
                "local_transport::tests::linux_sigpipe_default_child_entry",
                "--nocapture",
            ])
            .env(CHILD_SIGPIPE_ENV, "1")
            .output()
            .expect("spawn child test binary");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "child died or failed under default SIGPIPE (signal={:?}):\nstdout: {stdout}\nstderr: {stderr}",
            out.status.signal()
        );
        assert!(
            stdout.contains("X0X_SIGPIPE_CHILD_OK"),
            "child entry did not execute:\nstdout: {stdout}\nstderr: {stderr}"
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ServerOptions;
    use x0x_api::local_endpoint::windows_api_pipe_name;

    #[tokio::test]
    async fn windows_missing_pipe_returns_missing_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let http = reqwest::Client::builder().build().expect("http");
        let t = Transport::local(
            http,
            dir.path().to_path_buf(),
            Duration::from_secs(2),
            Some(Duration::from_secs(2)),
        );
        let req = t.http().get(format!("{LOCAL_PLACEHOLDER_BASE_URL}/health"));
        let err = t
            .send("http://127.0.0.1:12700", req)
            .await
            .expect_err("missing pipe");
        assert!(matches!(
            err,
            TransportError::LocalSocket(LocalSocketError::Missing { .. })
        ));
    }

    #[tokio::test]
    async fn windows_wrong_owner_hook_sends_no_bytes_and_busy_retries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canonical = std::fs::canonicalize(dir.path()).expect("canon");
        let pipe_name = windows_api_pipe_name(&canonical);

        // Bind a single-instance pipe server that does not accept a second
        // client until the first disconnects, exercising busy retry + refusal.
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&pipe_name)
            .expect("create pipe");
        let received = Arc::new(AtomicUsize::new(0));
        let recv_bg = Arc::clone(&received);
        let server_task = tokio::spawn(async move {
            if server.connect().await.is_ok() {
                let mut buf = [0u8; 256];
                if let Ok(n) = server.read(&mut buf).await {
                    if n > 0 {
                        recv_bg.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });

        let pipe_clone = pipe_name.clone();
        let http = reqwest::Client::builder().build().expect("http");
        let t = Transport::local(
            http,
            dir.path().to_path_buf(),
            Duration::from_secs(2),
            Some(Duration::from_secs(2)),
        )
        .with_peer_check_hook(Arc::new(move || {
            Err(LocalSocketError::Refused {
                path: PathBuf::from(&pipe_clone),
                reason: "it belongs to another user".to_string(),
            })
        }));
        let req = t
            .http()
            .get(format!("{LOCAL_PLACEHOLDER_BASE_URL}/status"))
            .bearer_auth("secret");
        let err = t
            .send("http://127.0.0.1:12700", req)
            .await
            .expect_err("wrong owner refused");
        assert!(matches!(
            err,
            TransportError::LocalSocket(LocalSocketError::Refused { .. })
        ));
        let _ = server_task.await;
        assert_eq!(
            received.load(Ordering::SeqCst),
            0,
            "refused owner must send zero bytes"
        );

        // Hold a single connected instance with no second instance so a client gets ERROR_PIPE_BUSY.
        let busy_dir = tempfile::tempdir().expect("busy tempdir");
        let busy_canonical = std::fs::canonicalize(busy_dir.path()).expect("busy canon");
        let busy_pipe_name = windows_api_pipe_name(&busy_canonical);
        let busy_srv = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&busy_pipe_name)
            .expect("create busy pipe");
        let _holder = tokio::net::windows::named_pipe::ClientOptions::new()
            .read(true)
            .write(true)
            .open(&busy_pipe_name)
            .expect("occupy single instance");
        let http2 = reqwest::Client::builder().build().expect("http2");
        let t_busy = Transport::local(
            http2,
            busy_dir.path().to_path_buf(),
            Duration::from_millis(80),
            Some(Duration::from_millis(80)),
        );
        let req2 = t_busy
            .http()
            .get(format!("{LOCAL_PLACEHOLDER_BASE_URL}/health"));
        let err2 = t_busy
            .send("http://127.0.0.1:12700", req2)
            .await
            .expect_err("busy pipe must give up");
        assert!(matches!(err2, TransportError::Busy(_)), "{err2}");
        drop(busy_srv);
    }

    #[tokio::test]
    async fn windows_pipe_serves_large_body_and_sse() {
        use tokio::sync::Notify;

        let dir = tempfile::tempdir().expect("tempdir");
        let canonical = std::fs::canonicalize(dir.path()).expect("canon");
        let pipe_name = windows_api_pipe_name(&canonical);

        // 1. Large 128 KiB body.
        let server = x0x_api::local_endpoint::with_api_pipe_security_attributes(|sa| unsafe {
            ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(&pipe_name, sa)
        })
        .expect("create pipe");
        let server_task = tokio::spawn(async move {
            let mut s = server;
            if s.connect().await.is_ok() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let payload = vec![b'a'; 128 * 1024];
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&payload).await;
                let _ = s.flush().await;
            }
        });
        let http = reqwest::Client::builder().build().expect("http");
        let t = Transport::local(
            http,
            dir.path().to_path_buf(),
            Duration::from_secs(5),
            Some(Duration::from_secs(5)),
        );
        let req = t.http().get(format!("{LOCAL_PLACEHOLDER_BASE_URL}/large"));
        let resp = t.send("http://127.0.0.1:12700", req).await.expect("resp");
        assert_eq!(resp.bytes().await.expect("bytes").len(), 128 * 1024);
        let _ = server_task.await;

        // 2. SSE streaming and drop cancellation over a fresh named pipe so the
        // asynchronously-aborted hyper connection task from the large-body sub-test
        // cannot hold the previous pipe instance open.
        let sse_dir = tempfile::tempdir().expect("sse tempdir");
        let sse_canonical = std::fs::canonicalize(sse_dir.path()).expect("sse canon");
        let sse_pipe_name = windows_api_pipe_name(&sse_canonical);
        let sse_closed = Arc::new(Notify::new());
        let sse_closed_bg = Arc::clone(&sse_closed);
        let sse_server = x0x_api::local_endpoint::with_api_pipe_security_attributes(|sa| unsafe {
            ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(&sse_pipe_name, sa)
        })
        .expect("create sse pipe");
        let sse_task = tokio::spawn(async move {
            let mut s = sse_server;
            if s.connect().await.is_ok() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: kv:changed\ndata: {\"key\":\"win\"}\n\n",
                    )
                    .await;
                let _ = s.flush().await;
                let mut eof = [0u8; 16];
                let _ = s.read(&mut eof).await;
                sse_closed_bg.notify_one();
            }
        });
        let http_sse = reqwest::Client::builder().build().expect("sse http");
        let t_sse = Transport::local(
            http_sse,
            sse_dir.path().to_path_buf(),
            Duration::from_secs(5),
            Some(Duration::from_secs(5)),
        );
        let req = t_sse
            .http()
            .get(format!("{LOCAL_PLACEHOLDER_BASE_URL}/events"));
        let mut resp = t_sse
            .send_head_timeout("http://127.0.0.1:12700", req, Some(Duration::from_secs(5)))
            .await
            .expect("sse resp");
        let first = tokio::time::timeout(Duration::from_secs(5), resp.chunk())
            .await
            .expect("sse chunk timeout")
            .expect("sse ok")
            .expect("sse chunk");
        assert!(
            String::from_utf8_lossy(&first).contains("event: kv:changed"),
            "unexpected SSE chunk: {:?}",
            String::from_utf8_lossy(&first)
        );
        drop(resp);
        tokio::time::timeout(Duration::from_secs(5), sse_closed.notified())
            .await
            .expect("dropping SSE stream must close the pipe");
        let _ = sse_task.await;
    }
}
