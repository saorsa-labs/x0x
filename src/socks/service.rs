//! SOCKS5 listener and per-connection handler (ADR-0074 §3).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::identity::AgentId;

use super::auth::token_eq;
use super::config::SocksConfig;
use super::proto::{
    authenticate_userpass, negotiate_method, read_connect_request, resolve_x0x_host, write_reply,
    ProtoError, REP_HOST_UNREACHABLE, REP_NOT_ALLOWED, REP_SUCCEEDED,
};

/// Concurrent SOCKS sessions (handshake and bridge) admitted by one listener.
pub(crate) const MAX_SOCKS_SESSIONS: usize = 32;

/// Per-step cap for method negotiation, user/pass auth, and the CONNECT read.
/// Matches forward `HEADER_READ_TIMEOUT`.
const HANDSHAKE_STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// How long live sessions may finish on their own after cancel. Shorter than
/// [`ACCEPT_LOOP_STOP_TIMEOUT`] so the accept loop can also join the aborts.
const SESSION_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

const ACCEPT_LOOP_STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// Why a SOCKS CONNECT could not open a peer tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocksConnectError {
    /// Peer connect gate denied the target — map to SOCKS `0x02`.
    /// Zero bytes must have reached the target.
    NotAllowed,
    /// Peer unreachable / stream open failed — map to `0x04`.
    Unreachable,
}

/// A prepared peer tunnel ready to bridge after the SOCKS success reply.
#[async_trait]
pub trait SocksTunnel: Send {
    /// Bridge `client` to the peer stream until either side closes.
    async fn bridge(self: Box<Self>, client: TcpStream);
}

/// Opens a ForwardV2 tunnel for an authenticated SOCKS CONNECT.
///
/// [`SocksConnector::prepare`] must not deliver any bytes to the remote
/// loopback target until the peer's connect gate allows. A
/// [`SocksConnectError::NotAllowed`] means the target received zero bytes.
///
/// The SOCKS session races `prepare` against listener cancel, client
/// disconnect, and the 10 second handshake limit. Dropping the future must
/// release every peer stream and admission permit it opened.
#[async_trait]
pub trait SocksConnector: Send + Sync {
    async fn prepare(
        &self,
        peer: AgentId,
        target_port: u16,
    ) -> Result<Box<dyn SocksTunnel>, SocksConnectError>;
}

/// Running SOCKS5 listener handle.
pub struct SocksService {
    cancel: CancellationToken,
    /// CONNECTs refused by ruleset (`0x02`).
    denied: Arc<AtomicU64>,
    /// Sessions refused before CONNECT for lack of a valid login.
    auth_failures: Arc<AtomicU64>,
    /// Accept-loop task. It owns the session tasks. Taken by [`SocksService::shutdown_and_wait`].
    accept_loop: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl SocksService {
    /// Bind and spawn the accept loop.
    ///
    /// [`SocksConfig::validate`] runs before [`TcpListener::bind`]. A
    /// non-loopback `listen` returns [`std::io::ErrorKind::InvalidInput`] and
    /// does not bind. `listen == None` returns `InvalidInput` ("socks off").
    ///
    /// # Errors
    /// [`std::io::ErrorKind::InvalidInput`] when listen is unset or not
    /// loopback. Bind failure otherwise.
    pub async fn spawn(
        config: &SocksConfig,
        api_token: Arc<String>,
        connector: Arc<dyn SocksConnector>,
        parent_cancel: CancellationToken,
    ) -> std::io::Result<Self> {
        if let Err(err) = config.validate() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                err.to_string(),
            ));
        }
        let listen = config
            .listen
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "socks off"))?;
        let listener = TcpListener::bind(listen).await?;
        let cancel = parent_cancel.child_token();
        let denied = Arc::new(AtomicU64::new(0));
        let denied_task = Arc::clone(&denied);
        let auth_failures = Arc::new(AtomicU64::new(0));
        let auth_failures_task = Arc::clone(&auth_failures);
        let cancel_task = cancel.clone();
        let sessions = Arc::new(tokio::sync::Semaphore::new(MAX_SOCKS_SESSIONS));
        let accept_loop = tokio::spawn(async move {
            accept_loop(
                listener,
                api_token,
                connector,
                cancel_task,
                denied_task,
                auth_failures_task,
                sessions,
            )
            .await;
        });
        Ok(Self {
            cancel,
            denied,
            auth_failures,
            accept_loop: Mutex::new(Some(accept_loop)),
        })
    }

    /// Count of CONNECT denials (`0x02`) observed since start.
    #[must_use]
    pub fn denied_count(&self) -> u64 {
        self.denied.load(Ordering::Relaxed)
    }

    /// Count of failed logins since start: a wrong or malformed RFC 1929
    /// login, or an offer without USERNAME/PASSWORD (refused with `0xFF`).
    #[must_use]
    pub fn auth_failure_count(&self) -> u64 {
        self.auth_failures.load(Ordering::Relaxed)
    }

    /// Stop accepting. Idempotent. Handshakes end at once. Live tunnels get
    /// 1 second to finish, then they are aborted.
    pub fn shutdown(&self) {
        self.cancel.cancel();
    }

    /// Cancel the listener, then wait for the accept loop and every session
    /// to finish.
    ///
    /// After 2 seconds the accept-loop task is aborted and joined so the
    /// bound socket is released. That also aborts any session still running.
    /// Idempotent with [`Self::shutdown`].
    pub async fn shutdown_and_wait(&self) {
        self.shutdown();
        let handle = self
            .accept_loop
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let Some(mut handle) = handle else {
            return;
        };
        tokio::select! {
            _ = &mut handle => {}
            _ = tokio::time::sleep(ACCEPT_LOOP_STOP_TIMEOUT) => {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

impl Drop for SocksService {
    fn drop(&mut self) {
        // Aborting the accept loop releases the listen port and drops its
        // `JoinSet`, which aborts every session. Drop must not wait.
        self.shutdown();
        let slot = self
            .accept_loop
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(handle) = slot.take() {
            handle.abort();
        }
    }
}

async fn accept_loop(
    listener: TcpListener,
    api_token: Arc<String>,
    connector: Arc<dyn SocksConnector>,
    cancel: CancellationToken,
    denied: Arc<AtomicU64>,
    auth_failures: Arc<AtomicU64>,
    sessions: Arc<tokio::sync::Semaphore>,
) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            Some(_) = tasks.join_next() => {}
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let Some(permit) = sessions.clone().try_acquire_owned().ok() else {
                            drop(stream);
                            continue;
                        };
                        let token = Arc::clone(&api_token);
                        let conn = Arc::clone(&connector);
                        let denied = Arc::clone(&denied);
                        let auth_failures = Arc::clone(&auth_failures);
                        let child = cancel.child_token();
                        tasks.spawn(async move {
                            let permit = permit;
                            let _ = handle_session(
                                stream,
                                &token,
                                conn.as_ref(),
                                &denied,
                                &auth_failures,
                                None,
                                &child,
                            )
                            .await;
                            drop(permit);
                        });
                    }
                    Err(e) => {
                        tracing::warn!(target: "x0x::socks", error = %e, "socks accept failed");
                        // Stay up after a transient accept error. Back off so a
                        // persistent error (for example EMFILE) does not spin.
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                        }
                    }
                }
            }
        }
    }
    drop(listener);
    let drained = tokio::time::timeout(SESSION_DRAIN_TIMEOUT, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        tracing::debug!(
            target: "x0x::socks",
            sessions = tasks.len(),
            "aborting live socks sessions at shutdown"
        );
        tasks.shutdown().await;
    }
}

/// Full SOCKS5 session on a real `TcpStream` (production + integration tests).
///
/// Method negotiation, username/password auth, the CONNECT read, and
/// [`SocksConnector::prepare`] each race `cancel` and a 10 second limit.
/// Cancel or timeout before `prepare` returns an I/O error and does not open
/// a tunnel. A client hang-up during `prepare` drops that future so the
/// session permit is released without waiting out the deadline.
///
/// `cancel` does not end an established tunnel. [`SocksService`] stops those
/// when it shuts down.
pub async fn handle_tcp_client(
    client: TcpStream,
    api_token: &str,
    connector: &dyn SocksConnector,
    denied: &AtomicU64,
    connect_attempted: Option<&AtomicBool>,
    cancel: &CancellationToken,
) -> Result<(), ProtoError> {
    handle_session(
        client,
        api_token,
        connector,
        denied,
        &AtomicU64::new(0),
        connect_attempted,
        cancel,
    )
    .await
}

async fn handle_session(
    mut client: TcpStream,
    api_token: &str,
    connector: &dyn SocksConnector,
    denied: &AtomicU64,
    auth_failures: &AtomicU64,
    connect_attempted: Option<&AtomicBool>,
    cancel: &CancellationToken,
) -> Result<(), ProtoError> {
    let negotiated = handshake_step(cancel, negotiate_method(&mut client)).await?;
    if !negotiated {
        record_auth_failure(auth_failures, "username/password not offered");
        return Ok(());
    }
    let authed = handshake_step(
        cancel,
        authenticate_userpass(&mut client, |password| token_eq(password, api_token)),
    )
    .await;
    match authed {
        Ok(true) => {}
        Ok(false) => {
            record_auth_failure(auth_failures, "wrong password");
            return Ok(());
        }
        Err(err) => {
            if matches!(err, ProtoError::Protocol(_)) {
                record_auth_failure(auth_failures, "malformed login");
            }
            return Err(err);
        }
    }

    let request = match handshake_step(cancel, read_connect_request(&mut client)).await? {
        Ok(req) => req,
        Err(rep) => {
            ensure_running(cancel)?;
            write_reply(&mut client, rep).await?;
            return Ok(());
        }
    };

    let peer = match resolve_x0x_host(&request.host) {
        Ok(id) => id,
        Err(rep) => {
            ensure_running(cancel)?;
            write_reply(&mut client, rep).await?;
            return Ok(());
        }
    };

    // Cancel before prepare and before every reply. `SocksTunnel::bridge` does
    // not race `cancel`: the accept loop lets it drain, then aborts the task.
    ensure_running(cancel)?;
    if let Some(flag) = connect_attempted {
        flag.store(true, Ordering::SeqCst);
    }

    // Bound the peer's ForwardV2 reply. Dropping `prepare` is the cleanup
    // signal: the connector must reset any stream it opened. A client that
    // has already gone must not hold a session permit for the full deadline.
    let prepared = {
        let mut prepare = connector.prepare(peer, request.port);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => PrepareWait::Cancelled,
            _ = client_disconnected(&client) => PrepareWait::ClientGone,
            _ = tokio::time::sleep(HANDSHAKE_STEP_TIMEOUT) => PrepareWait::TimedOut,
            result = &mut prepare => PrepareWait::Ready(result),
        }
    };
    match prepared {
        PrepareWait::Ready(Ok(tunnel)) => {
            ensure_running(cancel)?;
            write_reply(&mut client, REP_SUCCEEDED).await?;
            tunnel.bridge(client).await;
            Ok(())
        }
        PrepareWait::Ready(Err(SocksConnectError::NotAllowed)) => {
            denied.fetch_add(1, Ordering::Relaxed);
            ensure_running(cancel)?;
            write_reply(&mut client, REP_NOT_ALLOWED).await?;
            Ok(())
        }
        PrepareWait::Ready(Err(SocksConnectError::Unreachable)) => {
            ensure_running(cancel)?;
            write_reply(&mut client, REP_HOST_UNREACHABLE).await?;
            Ok(())
        }
        PrepareWait::Cancelled => Err(cancelled_err()),
        PrepareWait::ClientGone => Ok(()),
        PrepareWait::TimedOut => {
            ensure_running(cancel)?;
            write_reply(&mut client, REP_HOST_UNREACHABLE).await?;
            Ok(())
        }
    }
}

enum PrepareWait {
    Ready(Result<Box<dyn SocksTunnel>, SocksConnectError>),
    Cancelled,
    ClientGone,
    TimedOut,
}

/// Completes when `client` is closed or reset.
///
/// A byte that arrives early is left in the socket and this wait parks.
/// SOCKS payload is not consumed before the success reply.
pub(super) async fn client_disconnected(client: &TcpStream) {
    // `peek` waits for readiness itself and never returns `WouldBlock`.
    if matches!(client.peek(&mut [0u8; 1]).await, Ok(n) if n > 0) {
        std::future::pending::<()>().await;
    }
}

fn record_auth_failure(auth_failures: &AtomicU64, reason: &'static str) {
    auth_failures.fetch_add(1, Ordering::Relaxed);
    tracing::warn!(target: "x0x::socks", reason, "socks authentication failed");
}

async fn handshake_step<T>(
    cancel: &CancellationToken,
    step: impl std::future::Future<Output = Result<T, ProtoError>>,
) -> Result<T, ProtoError> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(cancelled_err()),
        result = step => result,
        _ = tokio::time::sleep(HANDSHAKE_STEP_TIMEOUT) => Err(timed_out_err()),
    }
}

fn ensure_running(cancel: &CancellationToken) -> Result<(), ProtoError> {
    if cancel.is_cancelled() {
        Err(cancelled_err())
    } else {
        Ok(())
    }
}

fn cancelled_err() -> ProtoError {
    ProtoError::Io(std::io::Error::new(
        std::io::ErrorKind::Interrupted,
        "socks handshake cancelled",
    ))
}

fn timed_out_err() -> ProtoError {
    ProtoError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "socks handshake timed out",
    ))
}
