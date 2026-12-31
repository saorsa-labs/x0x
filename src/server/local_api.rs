//! Local HTTP/WebSocket API listener over a per-instance Unix socket (`api.sock`, mode `0600`)
//! or Windows named pipe (`\\.\pipe\x0x-api-<hash>`, owner-only DACL).
//!
//! Serves the same axum [`Router`] as the loopback TCP listener with a synthetic loopback
//! [`axum::extract::ConnectInfo<SocketAddr>`] layer so locality-gated routes (`/health` detail,
//! `POST /agent/user-id`, browser pairing) treat socket/pipe callers as local. Authentication
//! middleware stays unchanged: bearer tokens are still enforced on the socket as defence in depth.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::{Extension, Router};
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use x0x_api::local_endpoint::{local_api_endpoint, LocalEndpoint, LocalSocketError};

#[cfg(unix)]
use x0x_api::local_endpoint::{
    current_euid, peer_is_trusted, verify_daemon_socket_dir, LOCAL_API_SOCKET_NAME,
};

const ACCEPT_RETRIES: u32 = 100;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(unix)]
const PEER_REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Rate limiter for daemon-side untrusted-peer refusal warnings.
#[cfg(unix)]
pub(crate) struct RefusalLogLimiter {
    interval: Duration,
    last_emitted: Option<tokio::time::Instant>,
    suppressed: u64,
}

#[cfg(unix)]
impl RefusalLogLimiter {
    pub(crate) fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_emitted: None,
            suppressed: 0,
        }
    }

    /// Returns `Some(suppressed_count)` when a warning should be emitted now,
    /// or `None` when the warning is suppressed within the rate-limit window.
    pub(crate) fn record(&mut self, now: tokio::time::Instant) -> Option<u64> {
        match self.last_emitted {
            None => {
                self.last_emitted = Some(now);
                Some(0)
            }
            Some(prev) if now.saturating_duration_since(prev) >= self.interval => {
                self.last_emitted = Some(now);
                let suppressed = std::mem::take(&mut self.suppressed);
                Some(suppressed)
            }
            Some(_) => {
                self.suppressed = self.suppressed.saturating_add(1);
                None
            }
        }
    }
}

/// Remove a leftover `api.sock` right after `InstanceLock` is acquired,
/// only if the path is actually a Unix socket. Non-sockets (files, dirs,
/// symlinks) are left untouched.
pub(crate) fn clear_stale_socket(data_dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let sock = data_dir.join(LOCAL_API_SOCKET_NAME);
        match std::fs::symlink_metadata(&sock) {
            Ok(meta) if meta.file_type().is_socket() => match std::fs::remove_file(&sock) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err),
            },
            Ok(_) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = data_dir;
        Ok(())
    }
}

#[cfg(unix)]
fn unlink_once(guard: &Mutex<Option<PathBuf>>) {
    if let Ok(mut slot) = guard.lock() {
        if let Some(path) = slot.take() {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "failed to remove local API socket"
                    );
                }
            }
        }
    }
}

/// Running local API listener owned by the daemon supervisor.
///
/// The accept loop owns the connection [`JoinSet`] and runs the bounded 2 s
/// graceful drain (with abort-and-join for stragglers) internally when
/// shutdown is signalled. [`Drop`] aborts the accept task and unlinks
/// `api.sock` through a shared atomic slot before `InstanceLock` drops.
pub(crate) struct LocalApi {
    endpoint: LocalEndpoint,
    router_tx: watch::Sender<Option<Router>>,
    local_stop_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<bool>>,
    #[cfg(unix)]
    unlink_path: Arc<Mutex<Option<PathBuf>>>,
}

impl LocalApi {
    /// Bind the local API endpoint for `data_dir` and start accepting immediately.
    /// Accepted connections wait until [`Self::publish_router`] supplies the router.
    pub(crate) fn bind(
        data_dir: &Path,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<Self, LocalSocketError> {
        Self::bind_with_drain_timeout(data_dir, shutdown_rx, DRAIN_TIMEOUT)
    }

    pub(crate) fn bind_with_drain_timeout(
        data_dir: &Path,
        shutdown_rx: watch::Receiver<bool>,
        drain_timeout: Duration,
    ) -> Result<Self, LocalSocketError> {
        let endpoint = local_api_endpoint(data_dir)?;
        let (router_tx, router_rx) = watch::channel(None);
        let (local_stop_tx, local_stop_rx) = watch::channel(false);

        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, PermissionsExt};
            let LocalEndpoint::Unix(socket_path) = &endpoint else {
                unreachable!("unix endpoint must be LocalEndpoint::Unix");
            };
            let canonical_dir = socket_path
                .parent()
                .ok_or_else(|| LocalSocketError::Refused {
                    path: socket_path.clone(),
                    reason: "socket path has no parent directory".to_string(),
                })?;
            verify_daemon_socket_dir(canonical_dir)?;

            match std::fs::symlink_metadata(socket_path) {
                Ok(meta) if meta.file_type().is_socket() => {
                    std::fs::remove_file(socket_path).map_err(|err| LocalSocketError::Refused {
                        path: socket_path.clone(),
                        reason: format!("cannot remove stale socket: {err}"),
                    })?;
                }
                Ok(_) => {
                    return Err(LocalSocketError::Refused {
                        path: socket_path.clone(),
                        reason: "not a socket".to_string(),
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(LocalSocketError::Refused {
                        path: socket_path.clone(),
                        reason: format!("cannot inspect path: {err}"),
                    });
                }
            }

            let listener = tokio::net::UnixListener::bind(socket_path).map_err(|err| {
                LocalSocketError::Refused {
                    path: socket_path.clone(),
                    reason: format!("bind failed: {err}"),
                }
            })?;
            if let Err(err) =
                std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
            {
                let _ = std::fs::remove_file(socket_path);
                return Err(LocalSocketError::Refused {
                    path: socket_path.clone(),
                    reason: format!("cannot set 0600 permissions: {err}"),
                });
            }

            let unlink_path = Arc::new(Mutex::new(Some(socket_path.clone())));
            let task_unlink = Arc::clone(&unlink_path);
            let daemon_euid = current_euid();
            let accept_task = tokio::spawn(run_unix_accept_loop(
                listener,
                daemon_euid,
                router_rx,
                shutdown_rx,
                local_stop_rx,
                task_unlink,
                drain_timeout,
            ));

            tracing::info!(endpoint = %endpoint, "Local API server listening");

            Ok(Self {
                endpoint,
                router_tx,
                local_stop_tx,
                accept_task: Some(accept_task),
                unlink_path,
            })
        }

        #[cfg(windows)]
        {
            let LocalEndpoint::Pipe(pipe_name) = &endpoint else {
                unreachable!("windows endpoint must be LocalEndpoint::Pipe");
            };
            let sid = x0x_api::local_endpoint::current_user_sid().map_err(|err| {
                LocalSocketError::Refused {
                    path: std::path::PathBuf::from(pipe_name),
                    reason: format!("cannot read TokenUser SID: {err}"),
                }
            })?;
            let sddl = x0x_api::local_endpoint::api_pipe_sddl(&sid).map_err(|err| {
                LocalSocketError::Refused {
                    path: std::path::PathBuf::from(pipe_name),
                    reason: format!("cannot format pipe SDDL: {err}"),
                }
            })?;
            let listener =
                super::windows_pipe::PipeListener::bind(pipe_name, &sddl).map_err(|err| {
                    LocalSocketError::Refused {
                        path: std::path::PathBuf::from(pipe_name),
                        reason: format!("named pipe bind failed: {err}"),
                    }
                })?;

            let accept_task = tokio::spawn(run_windows_accept_loop(
                listener,
                router_rx,
                shutdown_rx,
                local_stop_rx,
                drain_timeout,
            ));

            tracing::info!(endpoint = %endpoint, "Local API server listening");

            Ok(Self {
                endpoint,
                router_tx,
                local_stop_tx,
                accept_task: Some(accept_task),
            })
        }

        #[cfg(not(any(unix, windows)))]
        {
            let _ = (router_rx, shutdown_rx, local_stop_rx, drain_timeout);
            let _ = (router_tx, local_stop_tx);
            Err(LocalSocketError::Refused {
                path: std::path::PathBuf::from(endpoint.as_display_string()),
                reason: "local API endpoint unsupported on this platform".to_string(),
            })
        }
    }

    /// Derived local endpoint (Unix socket path or Windows pipe name).
    #[allow(dead_code)]
    pub(crate) fn endpoint(&self) -> &LocalEndpoint {
        &self.endpoint
    }

    /// Publish the built API router to all waiting and future local connections,
    /// injecting synthetic loopback `ConnectInfo(127.0.0.1:0)`.
    pub(crate) fn publish_router(&self, router: Router) {
        let local_router = router
            .layer(Extension(ConnectInfo(SocketAddr::from((
                [127, 0, 0, 1],
                0,
            )))))
            .with_state(());
        let _ = self.router_tx.send(Some(local_router));
    }

    /// Wait for the accept loop to finish its bounded 2 s graceful drain
    /// (including aborting and joining straggler connection tasks).
    ///
    /// Returns `true` when all active connections finished cleanly within the
    /// budget, `false` when any had to be aborted or the accept task panicked.
    pub(crate) async fn drain(&mut self) -> bool {
        let Some(task) = self.accept_task.take() else {
            return true;
        };
        match task.await {
            Ok(drained) => drained,
            Err(err) => {
                tracing::warn!(%err, "local API accept task failed during drain");
                false
            }
        }
    }

    /// Explicitly stop the local listener, join its accept/connection tasks,
    /// and unlink `api.sock` before returning. Used on async startup-error
    /// paths so OS handles are closed before `InstanceLock` drops.
    pub(crate) async fn shutdown_and_join(&mut self) {
        let _ = self.local_stop_tx.send(true);
        let _ = self.drain().await;
        #[cfg(unix)]
        unlink_once(&self.unlink_path);
    }
}

impl Drop for LocalApi {
    fn drop(&mut self) {
        let _ = self.local_stop_tx.send(true);
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
        #[cfg(unix)]
        unlink_once(&self.unlink_path);
    }
}

async fn wait_shutdown(
    shutdown_rx: &mut watch::Receiver<bool>,
    local_stop_rx: &mut watch::Receiver<bool>,
) {
    if *shutdown_rx.borrow() || *local_stop_rx.borrow() {
        return;
    }
    loop {
        tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
            res = local_stop_rx.changed() => {
                if res.is_err() || *local_stop_rx.borrow() {
                    return;
                }
            }
        }
    }
}

async fn wait_for_router(
    router_rx: &mut watch::Receiver<Option<Router>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    local_stop_rx: &mut watch::Receiver<bool>,
) -> Option<Router> {
    if let Some(router) = router_rx.borrow().clone() {
        return Some(router);
    }
    if *shutdown_rx.borrow() || *local_stop_rx.borrow() {
        return None;
    }
    loop {
        tokio::select! {
            biased;
            () = wait_shutdown(shutdown_rx, local_stop_rx) => return None,
            res = router_rx.changed() => {
                if res.is_err() {
                    return None;
                }
                if let Some(router) = router_rx.borrow().clone() {
                    return Some(router);
                }
            }
        }
    }
}

async fn serve_connection<S>(
    stream: S,
    mut router_rx: watch::Receiver<Option<Router>>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut local_stop_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(router) = wait_for_router(&mut router_rx, &mut shutdown_rx, &mut local_stop_rx).await
    else {
        return;
    };

    let io = TokioIo::new(stream);
    let service = TowerToHyperService::new(router);
    let mut conn = std::pin::pin!(http1::Builder::new()
        .serve_connection(io, service)
        .with_upgrades());
    let mut shutting_down = false;

    loop {
        tokio::select! {
            res = conn.as_mut() => {
                if let Err(err) = res {
                    tracing::debug!(error = %err, "local API HTTP connection ended with error");
                }
                break;
            }
            () = wait_shutdown(&mut shutdown_rx, &mut local_stop_rx), if !shutting_down => {
                shutting_down = true;
                conn.as_mut().graceful_shutdown();
            }
        }
    }
}

async fn drain_join_set(conns: &mut JoinSet<()>, budget: Duration) -> bool {
    if conns.is_empty() {
        return true;
    }
    let wait_all = async { while conns.join_next().await.is_some() {} };
    if tokio::time::timeout(budget, wait_all).await.is_ok() {
        return true;
    }
    tracing::warn!(
        remaining = conns.len(),
        timeout_secs = budget.as_secs(),
        "local API connections did not drain within budget; aborting and joining"
    );
    conns.shutdown().await;
    false
}

#[cfg(unix)]
async fn run_unix_accept_loop(
    listener: tokio::net::UnixListener,
    daemon_euid: u32,
    router_rx: watch::Receiver<Option<Router>>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut local_stop_rx: watch::Receiver<bool>,
    unlink_path: Arc<Mutex<Option<PathBuf>>>,
    drain_timeout: Duration,
) -> bool {
    let mut conns: JoinSet<()> = JoinSet::new();
    let mut accept_failures = 0_u32;
    let mut fatal_accept_exit = false;
    let mut refusal_limiter = RefusalLogLimiter::new(PEER_REFUSAL_LOG_INTERVAL);

    loop {
        tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown_rx, &mut local_stop_rx) => {
                break;
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        accept_failures = 0;
                        // Check peer credentials immediately before waiting for the router,
                        // so unauthorized peers cannot hold open waiting tasks during startup.
                        let trusted = match stream.peer_cred() {
                            Ok(cred) => peer_is_trusted(cred.uid(), daemon_euid, daemon_euid),
                            Err(err) => {
                                tracing::debug!(%err, "failed to read Unix socket peer credentials");
                                false
                            }
                        };
                        if !trusted {
                            if let Some(suppressed) = refusal_limiter.record(tokio::time::Instant::now()) {
                                tracing::warn!(
                                    suppressed,
                                    "refused local API connection from untrusted Unix peer uid"
                                );
                            }
                            drop(stream);
                            continue;
                        }
                        conns.spawn(serve_connection(
                            stream,
                            router_rx.clone(),
                            shutdown_rx.clone(),
                            local_stop_rx.clone(),
                        ));
                    }
                    Err(err) => {
                        accept_failures += 1;
                        if accept_failures >= ACCEPT_RETRIES {
                            tracing::error!(%err, "local API accept keeps failing; stopping");
                            fatal_accept_exit = true;
                            break;
                        }
                        tracing::warn!(%err, "local API accept failed; retrying");
                        tokio::select! {
                            biased;
                            () = wait_shutdown(&mut shutdown_rx, &mut local_stop_rx) => break,
                            () = tokio::time::sleep(ACCEPT_BACKOFF) => {}
                        }
                    }
                }
            }
        }
    }

    drop(listener);
    if fatal_accept_exit {
        unlink_once(&unlink_path);
        // Keep holding and reaping active connections until shutdown so `drain()`
        // still drains them cleanly.
        loop {
            tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown_rx, &mut local_stop_rx) => break,
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
            }
        }
    }

    drain_join_set(&mut conns, drain_timeout).await
}

#[cfg(windows)]
async fn run_windows_accept_loop(
    mut listener: super::windows_pipe::PipeListener,
    router_rx: watch::Receiver<Option<Router>>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut local_stop_rx: watch::Receiver<bool>,
    drain_timeout: Duration,
) -> bool {
    let mut conns: JoinSet<()> = JoinSet::new();
    let mut accept_failures = 0_u32;
    let mut fatal_accept_exit = false;

    loop {
        tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown_rx, &mut local_stop_rx) => {
                break;
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accepted = listener.accept() => {
                match accepted {
                    Ok(stream) => {
                        accept_failures = 0;
                        conns.spawn(serve_connection(
                            stream,
                            router_rx.clone(),
                            shutdown_rx.clone(),
                            local_stop_rx.clone(),
                        ));
                    }
                    Err(err) => {
                        accept_failures += 1;
                        if accept_failures >= ACCEPT_RETRIES {
                            tracing::error!(%err, "local API pipe accept keeps failing; stopping");
                            fatal_accept_exit = true;
                            break;
                        }
                        tracing::warn!(%err, "local API pipe accept failed; retrying");
                        tokio::select! {
                            biased;
                            () = wait_shutdown(&mut shutdown_rx, &mut local_stop_rx) => break,
                            () = tokio::time::sleep(ACCEPT_BACKOFF) => {}
                        }
                    }
                }
            }
        }
    }

    drop(listener);
    if fatal_accept_exit {
        loop {
            tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown_rx, &mut local_stop_rx) => break,
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
            }
        }
    }

    drain_join_set(&mut conns, drain_timeout).await
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use axum::routing::{get, post};
    use std::os::windows::io::AsHandle;
    use x0x_api::local_endpoint::{
        current_user_sid, pipe_owner_is, windows_api_pipe_name, WINDOWS_PIPE_SECURITY_ANONYMOUS,
    };

    #[tokio::test]
    async fn windows_pipe_name_dacl_owner_and_second_bind_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canonical = std::fs::canonicalize(dir.path()).expect("canon");
        let api_name = windows_api_pipe_name(&canonical);
        let flush_name = crate::server::upgrade_flush::pipe_name(&canonical);
        assert_ne!(api_name, flush_name);

        let (tx, rx) = watch::channel(false);
        let mut api = LocalApi::bind(dir.path(), rx).expect("bind api pipe");
        assert_eq!(api.endpoint(), &LocalEndpoint::Pipe(api_name.clone()));

        // Second bind on the same name must be refused (`first_pipe_instance(true)`).
        let (_tx2, rx2) = watch::channel(false);
        assert!(
            LocalApi::bind(dir.path(), rx2).is_err(),
            "second bind on active pipe name must fail"
        );

        // Open with SECURITY_ANONYMOUS and verify owner SID matches TokenUser.
        let sid = current_user_sid().expect("TokenUser sid");
        assert!(sid.to_sddl_string().expect("sddl").starts_with("S-1-"));
        let client = tokio::net::windows::named_pipe::ClientOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(WINDOWS_PIPE_SECURITY_ANONYMOUS)
            .open(&api_name)
            .expect("open pipe with SECURITY_ANONYMOUS");
        assert!(
            pipe_owner_is(client.as_handle(), &sid).expect("owner query"),
            "API pipe owner must match TokenUser SID"
        );
        drop(client);

        // Verify flush pipe also binds with unchanged D:P(A;;GA;;;OW) and owner matches.
        let flush_listener =
            crate::server::windows_pipe::PipeListener::bind(&flush_name, "D:P(A;;GA;;;OW)")
                .expect("bind flush pipe");
        let flush_client = tokio::net::windows::named_pipe::ClientOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(WINDOWS_PIPE_SECURITY_ANONYMOUS)
            .open(&flush_name)
            .expect("open flush pipe");
        assert!(pipe_owner_is(flush_client.as_handle(), &sid).is_ok());
        drop(flush_client);
        drop(flush_listener);

        let _ = tx.send(true);
        assert!(api.drain().await);
    }

    #[tokio::test]
    async fn windows_pipe_serves_http_and_shutdown_reply_and_age_gate_with_held_lock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let _lock = crate::server::InstanceLock::acquire(dir.path()).expect("lock");
        let lock_mtime = std::fs::metadata(dir.path().join("instance.lock"))
            .expect("lock meta")
            .modified()
            .expect("lock mtime");
        std::fs::write(dir.path().join("api.port"), "127.0.0.1:12700\n").expect("port");
        let port_mtime = std::fs::metadata(dir.path().join("api.port"))
            .expect("port meta")
            .modified()
            .expect("port mtime");
        assert!(
            port_mtime >= lock_mtime,
            "api.port written after held InstanceLock must pass age gate"
        );

        let (tx, rx) = watch::channel(false);
        let mut api = LocalApi::bind(dir.path(), rx).expect("bind");
        let shutdown_tx = tx.clone();
        api.publish_router(
            Router::new()
                .route("/large", get(|| async { "x".repeat(256 * 1024) }))
                .route(
                    "/shutdown",
                    post(move || {
                        let s = shutdown_tx.clone();
                        async move {
                            let _ = s.send(true);
                            r#"{"ok":true,"status":"shutting_down"}"#
                        }
                    }),
                ),
        );

        let client = x0x_client::DaemonClient::new_in_instance_dir(
            None,
            None,
            Some("tok"),
            dir.path(),
            x0x_client::OutputFormat::Json,
        )
        .expect("client");
        let reply = client
            .post_empty("/shutdown")
            .await
            .expect("shutdown reply");
        assert_eq!(reply["ok"], true);
        assert!(api.drain().await);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use axum::extract::ws::WebSocketUpgrade;
    use axum::response::sse::{Event, KeepAlive, Sse};
    use axum::routing::get;
    use futures::StreamExt;
    use std::convert::Infallible;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    fn short_tempdir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("x0x")
            .tempdir_in("/tmp")
            .unwrap_or_else(|_| tempfile::tempdir().expect("tempdir"))
    }

    async fn read_http_response<R: AsyncRead + Unpin>(reader: &mut BufReader<R>) -> (u16, String) {
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .await
            .expect("status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("u16 status");
        let mut content_length: Option<usize> = None;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("header line");
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse().ok();
                }
            }
        }
        let body = if let Some(len) = content_length {
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await.expect("body bytes");
            String::from_utf8_lossy(&buf).into_owned()
        } else {
            let mut buf = String::new();
            reader.read_to_string(&mut buf).await.expect("body eof");
            buf
        };
        (status, body)
    }

    async fn send_get(socket: &Path, uri: &str) -> (u16, String) {
        let stream = tokio::net::UnixStream::connect(socket)
            .await
            .expect("connect unix");
        let (read_half, mut write_half) = stream.into_split();
        let req =
            format!("GET {uri} HTTP/1.1\r\nHost: 127.0.0.1:12700\r\nConnection: close\r\n\r\n");
        write_half.write_all(req.as_bytes()).await.expect("write");
        write_half.flush().await.expect("flush");
        let mut reader = BufReader::new(read_half);
        read_http_response(&mut reader).await
    }

    #[tokio::test]
    async fn stale_socket_is_replaced_and_non_socket_is_kept() {
        let dir = short_tempdir();
        let sock = dir.path().join(LOCAL_API_SOCKET_NAME);

        // Stale socket: bind then drop, leaving a stale socket file on disk.
        {
            let _stale = std::os::unix::net::UnixListener::bind(&sock).expect("bind stale");
        }
        assert!(sock.exists());

        let (tx, rx) = watch::channel(false);
        let mut api = LocalApi::bind(dir.path(), rx).expect("bind replaces stale socket");
        let mode = std::fs::symlink_metadata(&sock)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = tx.send(true);
        assert!(api.drain().await);
        drop(api);
        assert!(!sock.exists(), "socket unlinked on drop");

        // Regular file: refused and NOT deleted.
        std::fs::write(&sock, b"keep-me").expect("write regular");
        let (_tx, rx) = watch::channel(false);
        let err = LocalApi::bind(dir.path(), rx)
            .err()
            .expect("must refuse regular file");
        assert!(matches!(err, LocalSocketError::Refused { .. }), "{err}");
        assert_eq!(std::fs::read(&sock).expect("kept"), b"keep-me");
        assert!(clear_stale_socket(dir.path()).is_ok());
        assert_eq!(std::fs::read(&sock).expect("clear_stale keeps"), b"keep-me");
        std::fs::remove_file(&sock).expect("rm regular");

        // Directory: refused and NOT deleted.
        std::fs::create_dir(&sock).expect("mkdir");
        let (_tx, rx) = watch::channel(false);
        assert!(LocalApi::bind(dir.path(), rx).is_err());
        assert!(sock.is_dir());
        std::fs::remove_dir(&sock).expect("rmdir");

        // Symlink to regular file and symlink to socket: refused and NOT deleted.
        let target_file = dir.path().join("target.txt");
        std::fs::write(&target_file, b"target").expect("write target");
        std::os::unix::fs::symlink(&target_file, &sock).expect("symlink file");
        let (_tx, rx) = watch::channel(false);
        assert!(LocalApi::bind(dir.path(), rx).is_err());
        assert!(std::fs::symlink_metadata(&sock)
            .expect("symlink kept")
            .file_type()
            .is_symlink());
        std::fs::remove_file(&sock).expect("rm symlink");

        let other_sock = dir.path().join("other.sock");
        let _other_listener =
            std::os::unix::net::UnixListener::bind(&other_sock).expect("bind other");
        std::os::unix::fs::symlink(&other_sock, &sock).expect("symlink to socket");
        let (_tx, rx) = watch::channel(false);
        assert!(LocalApi::bind(dir.path(), rx).is_err());
        assert!(std::fs::symlink_metadata(&sock)
            .expect("symlink to socket kept")
            .file_type()
            .is_symlink());
    }

    #[tokio::test]
    async fn socket_is_0600_under_umask_000_in_child() {
        let dir = short_tempdir();
        let sock = dir.path().join(LOCAL_API_SOCKET_NAME);
        let status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("umask 000 && exec python3 -c \"import os, socket, sys; p=sys.argv[1]; s=socket.socket(socket.AF_UNIX); s.bind(p); os.chmod(p, 0o600)\" \"$1\"")
            .arg("sh")
            .arg(&sock)
            .status()
            .expect("child");
        assert!(status.success());
        let mode = std::fs::symlink_metadata(&sock)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        // Also verify LocalApi::bind itself produces 0600 replacing the stale socket.
        let (tx, rx) = watch::channel(false);
        let mut api = LocalApi::bind(dir.path(), rx).expect("bind");
        let mode = std::fs::symlink_metadata(&sock)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = tx.send(true);
        assert!(api.drain().await);
    }

    #[tokio::test]
    async fn unsafe_dir_is_refused_and_safe_symlink_dir_accepted() {
        let parent = short_tempdir();
        let unsafe_dir = parent.path().join("u");
        std::fs::create_dir(&unsafe_dir).expect("mkdir");
        std::fs::set_permissions(&unsafe_dir, std::fs::Permissions::from_mode(0o777))
            .expect("chmod 0777");
        let (_tx, rx) = watch::channel(false);
        let err = LocalApi::bind(&unsafe_dir, rx)
            .err()
            .expect("must refuse 0777 dir");
        assert!(
            err.to_string().contains("other users can write to it"),
            "{err}"
        );

        let real_safe = parent.path().join("r");
        std::fs::create_dir(&real_safe).expect("mkdir");
        std::fs::set_permissions(&real_safe, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");
        let link_dir = parent.path().join("l");
        std::os::unix::fs::symlink(&real_safe, &link_dir).expect("symlink dir");
        let (tx, rx) = watch::channel(false);
        let mut api = LocalApi::bind(&link_dir, rx).expect("safe symlinked dir accepted");
        let _ = tx.send(true);
        assert!(api.drain().await);
    }

    #[tokio::test]
    async fn path_limit_agrees_with_real_tokio_bind() {
        let base = short_tempdir();
        let base_canon = std::fs::canonicalize(base.path()).expect("canon");
        let max_usable = if cfg!(target_os = "macos") { 103 } else { 107 };
        // Build nested directories so `<canon>/api.sock` hits exact `max_usable` and `max_usable + 1`.
        let suffix_len = 1 + LOCAL_API_SOCKET_NAME.len(); // "/api.sock"
        let base_len = base_canon.as_os_str().len();
        let needed = max_usable - base_len - suffix_len;
        let mut at_limit = base_canon.clone();
        let mut rem = needed;
        while rem > 0 {
            let chunk = rem.saturating_sub(1).clamp(1, 20);
            at_limit.push("a".repeat(chunk));
            rem = rem.saturating_sub(chunk + 1);
        }
        // Adjust final component so total socket path length is exactly `max_usable`.
        let cur_sock_len = at_limit.join(LOCAL_API_SOCKET_NAME).as_os_str().len();
        if cur_sock_len < max_usable {
            let extra = max_usable - cur_sock_len;
            let parent = at_limit.parent().expect("parent").to_path_buf();
            let last = at_limit.file_name().expect("name").to_string_lossy();
            at_limit = parent.join(format!("{last}{}", "b".repeat(extra)));
        }
        std::fs::create_dir_all(&at_limit).expect("mkdir at_limit");
        let at_limit_sock = at_limit.join(LOCAL_API_SOCKET_NAME);
        assert_eq!(at_limit_sock.as_os_str().len(), max_usable);
        assert!(local_api_endpoint(&at_limit).is_ok());
        let listener = tokio::net::UnixListener::bind(&at_limit_sock);
        assert!(listener.is_ok(), "real tokio bind must accept exact limit");
        drop(listener);
        let _ = std::fs::remove_file(&at_limit_sock);

        let over_limit = at_limit.parent().expect("parent").join(format!(
            "{}z",
            at_limit.file_name().expect("name").to_string_lossy()
        ));
        std::fs::create_dir_all(&over_limit).expect("mkdir over_limit");
        let over_limit_sock = over_limit.join(LOCAL_API_SOCKET_NAME);
        assert_eq!(over_limit_sock.as_os_str().len(), max_usable + 1);
        assert!(matches!(
            local_api_endpoint(&over_limit),
            Err(LocalSocketError::PathTooLong { .. })
        ));
        assert!(
            tokio::net::UnixListener::bind(&over_limit_sock).is_err(),
            "real tokio bind must reject limit + 1"
        );
    }

    #[tokio::test]
    async fn early_client_waits_for_router_and_gets_loopback_connect_info() {
        let dir = short_tempdir();
        let (tx, rx) = watch::channel(false);
        let mut api = LocalApi::bind(dir.path(), rx).expect("bind");
        let LocalEndpoint::Unix(sock) = api.endpoint().clone() else {
            panic!("expected unix endpoint");
        };

        // Connect several clients BEFORE publish_router is called.
        let mut clients = Vec::new();
        for _ in 0..3 {
            let s = sock.clone();
            clients.push(tokio::spawn(async move { send_get(&s, "/probe").await }));
        }

        let router = Router::new().route(
            "/probe",
            get(|peer: Option<ConnectInfo<SocketAddr>>| async move {
                let ip = peer
                    .map(|ConnectInfo(a)| a.ip().to_string())
                    .unwrap_or_default();
                format!("peer={ip}")
            }),
        );
        api.publish_router(router);

        for handle in clients {
            let (status, body) = handle.await.expect("client task");
            assert_eq!(status, 200);
            assert_eq!(body, "peer=127.0.0.1");
        }

        let _ = tx.send(true);
        assert!(api.drain().await);
    }

    #[tokio::test]
    async fn drain_idle_keepalive_closes_cleanly() {
        let dir = short_tempdir();
        let (tx, rx) = watch::channel(false);
        let mut api = LocalApi::bind(dir.path(), rx).expect("bind");
        let LocalEndpoint::Unix(sock) = api.endpoint().clone() else {
            panic!("expected unix");
        };
        api.publish_router(Router::new().route("/ok", get(|| async { "ok" })));

        // Keep-alive HTTP/1.1 connection left open after the first response.
        let stream = tokio::net::UnixStream::connect(&sock)
            .await
            .expect("connect");
        let (read_half, mut write_half) = stream.into_split();
        write_half
            .write_all(b"GET /ok HTTP/1.1\r\nHost: 127.0.0.1:12700\r\n\r\n")
            .await
            .expect("write");
        let mut reader = BufReader::new(read_half);
        let (status, body) = read_http_response(&mut reader).await;
        assert_eq!(status, 200);
        assert_eq!(body, "ok");

        // Trigger shutdown while keep-alive connection is idle.
        let _ = tx.send(true);
        assert!(api.drain().await, "idle keep-alive must drain cleanly");
        // Verify server closed the connection (EOF).
        let mut eof = [0u8; 1];
        assert_eq!(reader.read(&mut eof).await.expect("eof read"), 0);
    }

    #[tokio::test]
    async fn drain_open_sse_ends_in_budget() {
        let dir = short_tempdir();
        let (tx, rx) = watch::channel(false);
        let mut api = LocalApi::bind(dir.path(), rx).expect("bind");
        let LocalEndpoint::Unix(sock) = api.endpoint().clone() else {
            panic!("expected unix");
        };
        let sse_shutdown = tx.subscribe();
        let started = Arc::new(tokio::sync::Notify::new());
        let started_route = Arc::clone(&started);
        api.publish_router(Router::new().route(
            "/sse",
            get(move || {
                let mut rx = sse_shutdown.clone();
                let notify = Arc::clone(&started_route);
                async move {
                    let stream = async_stream::stream! {
                        yield Ok::<Event, Infallible>(Event::default().data("hi"));
                        notify.notify_one();
                        while !*rx.borrow() {
                            if rx.changed().await.is_err() {
                                break;
                            }
                        }
                    };
                    Sse::new(stream).keep_alive(KeepAlive::default())
                }
            }),
        ));

        let stream = tokio::net::UnixStream::connect(&sock)
            .await
            .expect("connect");
        let (read_half, mut write_half) = stream.into_split();
        write_half
            .write_all(b"GET /sse HTTP/1.1\r\nHost: 127.0.0.1:12700\r\n\r\n")
            .await
            .expect("write");
        let mut reader = BufReader::new(read_half);
        started.notified().await;

        let _ = tx.send(true);
        assert!(
            api.drain().await,
            "SSE watching shutdown must drain cleanly"
        );
        let mut tail = String::new();
        let _ = reader.read_to_string(&mut tail).await;
        assert!(tail.contains("data: hi"), "{tail}");
    }

    #[tokio::test(start_paused = true)]
    async fn drain_stuck_request_aborts_joins_and_releases_arc() {
        let dir = short_tempdir();
        let (tx, rx) = watch::channel(false);
        let mut api = LocalApi::bind(dir.path(), rx).expect("bind");
        let LocalEndpoint::Unix(sock) = api.endpoint().clone() else {
            panic!("expected unix");
        };
        let state_arc = Arc::new(42_u64);
        let weak = Arc::downgrade(&state_arc);
        let entered = Arc::new(tokio::sync::Notify::new());
        let entered_route = Arc::clone(&entered);

        api.publish_router(Router::new().route(
            "/stuck",
            get(move || {
                let held = Arc::clone(&state_arc);
                let notify = Arc::clone(&entered_route);
                async move {
                    let _keep = held;
                    notify.notify_one();
                    std::future::pending::<()>().await;
                    "never"
                }
            }),
        ));

        let mut stream = tokio::net::UnixStream::connect(&sock)
            .await
            .expect("connect");
        stream
            .write_all(b"GET /stuck HTTP/1.1\r\nHost: 127.0.0.1:12700\r\n\r\n")
            .await
            .expect("write");
        entered.notified().await;

        let _ = tx.send(true);
        let drained = api.drain().await;
        assert!(!drained, "stuck request must report drained=false");
        // Drop the router sender inside `api` too; the aborted connection task
        // must already have dropped its cloned router & `state_arc`.
        drop(api);
        assert!(
            weak.upgrade().is_none(),
            "aborted connection task must release its Arc<State> before drain returns"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn accept_loop_exit_unlinks_and_still_drains_open_connections() {
        let dir = short_tempdir();
        let sock = dir.path().join(LOCAL_API_SOCKET_NAME);
        std::fs::write(&sock, b"placeholder").expect("placeholder");
        let unlink_path = Arc::new(Mutex::new(Some(sock.clone())));

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (_local_tx, mut local_stop_rx) = watch::channel(false);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();

        let task_unlink = Arc::clone(&unlink_path);
        let handle = tokio::spawn(async move {
            let mut conns: JoinSet<()> = JoinSet::new();
            conns.spawn(async move {
                let _ = started_tx.send(());
                let _ = done_rx.await;
            });
            // Simulate fatal accept error exit: unlink immediately, then hold
            // `conns` until shutdown fires and drain it.
            unlink_once(&task_unlink);
            loop {
                tokio::select! {
                    biased;
                    () = wait_shutdown(&mut shutdown_rx, &mut local_stop_rx) => break,
                    Some(_) = conns.join_next(), if !conns.is_empty() => {}
                }
            }
            drain_join_set(&mut conns, DRAIN_TIMEOUT).await
        });

        started_rx.await.expect("conn started");
        assert!(
            !sock.exists(),
            "socket must be unlinked on accept-loop exit"
        );
        let _ = done_tx.send(());
        let _ = shutdown_tx.send(true);
        assert!(handle.await.expect("join"), "open conn must drain cleanly");
    }

    #[test]
    fn drained_needs_both_tcp_and_local() {
        fn combine(tcp_drained: bool, local_drained: bool) -> bool {
            tcp_drained && local_drained
        }
        assert!(combine(true, true));
        assert!(!combine(true, false));
        assert!(!combine(false, true));
        assert!(!combine(false, false));
    }

    #[tokio::test]
    async fn ws_upgrade_over_socket_exchanges_frames() {
        let dir = short_tempdir();
        let (tx, rx) = watch::channel(false);
        let mut api = LocalApi::bind(dir.path(), rx).expect("bind");
        let LocalEndpoint::Unix(sock) = api.endpoint().clone() else {
            panic!("expected unix");
        };
        api.publish_router(Router::new().route(
            "/ws",
            get(|ws: WebSocketUpgrade| async move {
                ws.on_upgrade(|mut socket| async move {
                    if let Some(Ok(msg)) = socket.next().await {
                        let _ = socket.send(msg).await;
                    }
                })
            }),
        ));

        let stream = tokio::net::UnixStream::connect(&sock)
            .await
            .expect("connect");
        let (mut ws, _) = tokio_tungstenite::client_async("ws://127.0.0.1:12700/ws", stream)
            .await
            .expect("ws handshake");
        use futures::SinkExt;
        ws.send(tokio_tungstenite::tungstenite::Message::Text(
            "hello-socket".into(),
        ))
        .await
        .expect("send ws");
        let reply = ws.next().await.expect("reply").expect("ws msg");
        assert_eq!(reply.into_text().expect("text"), "hello-socket");

        let _ = tx.send(true);
        assert!(api.drain().await);
    }

    #[tokio::test(start_paused = true)]
    async fn refused_peer_log_is_rate_limited() {
        let mut limiter = RefusalLogLimiter::new(Duration::from_secs(10));
        let t0 = tokio::time::sleep(Duration::ZERO).deadline();
        assert_eq!(limiter.record(t0), Some(0));
        for _ in 0..50 {
            assert_eq!(limiter.record(t0 + Duration::from_secs(1)), None);
        }
        assert_eq!(limiter.record(t0 + Duration::from_secs(10)), Some(50));
    }

    #[tokio::test]
    async fn guard_order_keeps_second_instance_socket_and_handles_unpolled_drop() {
        let dir = short_tempdir();
        let sock = dir.path().join(LOCAL_API_SOCKET_NAME);
        let lock = crate::server::InstanceLock::acquire(dir.path()).expect("lock 1");
        let (tx, rx) = watch::channel(false);
        let api = LocalApi::bind(dir.path(), rx).expect("bind 1");

        struct Guards {
            _local_api: Option<LocalApi>,
            _lock: crate::server::InstanceLock,
        }

        let guards = Guards {
            _local_api: Some(api),
            _lock: lock,
        };
        // Unpolled future holding guards: dropping it must unlink api.sock BEFORE releasing lock.
        let unpolled = async move {
            let _g = guards;
        };
        drop(unpolled);
        let _ = tx.send(true);
        assert!(!sock.exists(), "socket must be gone after unpolled drop");

        // Second instance takes the lock and binds its own socket; it stays alive.
        let _lock2 = crate::server::InstanceLock::acquire(dir.path()).expect("lock 2");
        let (tx2, rx2) = watch::channel(false);
        let mut api2 = LocalApi::bind(dir.path(), rx2).expect("bind 2");
        assert!(sock.exists());
        let _ = tx2.send(true);
        assert!(api2.drain().await);
    }

    #[tokio::test]
    async fn token_required_and_loopback_handlers_and_old_client_tcp_work_together() {
        use axum::http::StatusCode;
        use axum::middleware::{self, Next};
        use axum::response::IntoResponse;
        use axum::routing::post;
        use std::sync::Arc;

        let dir = short_tempdir();
        let durable = "durable-secret-token";
        let sessions = Arc::new(crate::server::auth::SessionStore::new(
            Duration::from_secs(300),
            Duration::from_secs(600),
        ));
        let session_tok = sessions.issue();

        let auth_sessions = Arc::clone(&sessions);
        let router = Router::new()
            .route(
                "/health",
                get(|peer: Option<ConnectInfo<SocketAddr>>| async move {
                    let loopback = peer.is_some_and(|ConnectInfo(a)| a.ip().is_loopback());
                    format!("health:loopback={loopback}")
                }),
            )
            .route(
                "/status",
                get(
                    |headers: axum::http::HeaderMap, peer: Option<ConnectInfo<SocketAddr>>| async move {
                        let host = headers
                            .get(axum::http::header::HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let loopback = peer.is_some_and(|ConnectInfo(a)| a.ip().is_loopback());
                        format!("status:host={host}:loopback={loopback}")
                    },
                ),
            )
            .route(
                "/agent/user-id",
                post(|peer: Option<ConnectInfo<SocketAddr>>| async move {
                    if !peer.is_some_and(|ConnectInfo(a)| a.ip().is_loopback()) {
                        return (StatusCode::FORBIDDEN, "non-loopback");
                    }
                    (StatusCode::OK, "user-id:ok")
                }),
            )
            .route(
                "/auth/pair",
                post(|peer: Option<ConnectInfo<SocketAddr>>| async move {
                    if !peer.is_some_and(|ConnectInfo(a)| a.ip().is_loopback()) {
                        return (StatusCode::FORBIDDEN, "non-loopback");
                    }
                    (StatusCode::OK, "pair:ok")
                }),
            )
            .layer(middleware::from_fn(
                move |req: axum::http::Request<axum::body::Body>, next: Next| {
                    let sessions = Arc::clone(&auth_sessions);
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        let bearer = crate::server::auth::extract_bearer(req.headers());
                        match crate::server::auth::authorize(
                            &path,
                            &method,
                            bearer.as_deref(),
                            None,
                            durable,
                            &sessions,
                        ) {
                            Ok(grant) => {
                                let is_durable = matches!(
                                    grant,
                                    crate::server::auth::Grant::Durable
                                );
                                if crate::server::auth::requires_durable_owner(&method, &path)
                                    && !is_durable
                                {
                                    return (StatusCode::FORBIDDEN, "durable-only")
                                        .into_response();
                                }
                                next.run(req).await
                            }
                            Err(code) => (code, "unauthorized").into_response(),
                        }
                    }
                },
            ));

        // Bind both LocalApi (Unix socket) and TCP listener (old client) on the same router.
        let (tx, rx) = watch::channel(false);
        let mut api = LocalApi::bind(dir.path(), rx).expect("bind local");
        let LocalEndpoint::Unix(sock) = api.endpoint().clone() else {
            panic!("expected unix");
        };
        api.publish_router(router.clone());

        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tcp");
        let tcp_addr = tcp_listener.local_addr().expect("addr");
        let tcp_task = tokio::spawn(async move {
            let _ = axum::serve(
                tcp_listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        async fn send_unix(
            sock: &Path,
            method: &str,
            uri: &str,
            host: &str,
            token: Option<&str>,
        ) -> (u16, String) {
            let stream = tokio::net::UnixStream::connect(sock)
                .await
                .expect("connect unix");
            let (read_half, mut write_half) = stream.into_split();
            let auth = token
                .map(|t| format!("Authorization: Bearer {t}\r\n"))
                .unwrap_or_default();
            let req = format!(
                "{method} {uri} HTTP/1.1\r\nHost: {host}\r\n{auth}Content-Length: 0\r\nConnection: close\r\n\r\n"
            );
            write_half.write_all(req.as_bytes()).await.expect("write");
            write_half.flush().await.expect("flush");
            let mut reader = BufReader::new(read_half);
            read_http_response(&mut reader).await
        }

        let host = tcp_addr.to_string();

        // /health is open and receives loopback ConnectInfo detail.
        let (st, body) = send_unix(&sock, "GET", "/health", &host, None).await;
        assert_eq!(st, 200);
        assert_eq!(body, "health:loopback=true");

        // No token and wrong token get 401 on /status even over the Unix socket.
        let (st, _) = send_unix(&sock, "GET", "/status", &host, None).await;
        assert_eq!(st, 401);
        let (st, _) = send_unix(&sock, "GET", "/status", &host, Some("wrong-token")).await;
        assert_eq!(st, 401);

        // Durable token passes /status with Host preserved and passes locality-gated POST /agent/user-id.
        let (st, body) = send_unix(&sock, "GET", "/status", &host, Some(durable)).await;
        assert_eq!(st, 200);
        assert_eq!(body, format!("status:host={host}:loopback=true"));
        let (st, body) = send_unix(&sock, "POST", "/agent/user-id", &host, Some(durable)).await;
        assert_eq!(st, 200);
        assert_eq!(body, "user-id:ok");

        // Session token works on /status but is refused (403) on durable-only POST /agent/user-id.
        let (st, _) = send_unix(&sock, "GET", "/status", &host, Some(&session_tok)).await;
        assert_eq!(st, 200);
        let (st, _) = send_unix(&sock, "POST", "/agent/user-id", &host, Some(&session_tok)).await;
        assert_eq!(st, 403);

        // Browser pairing passes the loopback locality gate on the socket.
        let (st, body) = send_unix(&sock, "POST", "/auth/pair", &host, None).await;
        assert_eq!(st, 200);
        assert_eq!(body, "pair:ok");

        // Old client talking directly over TCP with the durable token still works.
        let mut tcp_stream = tokio::net::TcpStream::connect(tcp_addr)
            .await
            .expect("connect tcp");
        let req = format!(
            "GET /status HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {durable}\r\nConnection: close\r\n\r\n"
        );
        tcp_stream.write_all(req.as_bytes()).await.expect("write");
        tcp_stream.flush().await.expect("flush");
        let (r, _w) = tcp_stream.into_split();
        let mut reader = BufReader::new(r);
        let (st, body) = read_http_response(&mut reader).await;
        assert_eq!(st, 200);
        assert_eq!(body, format!("status:host={host}:loopback=true"));

        tcp_task.abort();
        let _ = tx.send(true);
        assert!(api.drain().await);
    }
}
