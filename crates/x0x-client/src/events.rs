//! Typed push streams over the daemon's SSE endpoints.
//!
//! ```no_run
//! # async fn run(client: x0x_client::DaemonClient) -> anyhow::Result<()> {
//! use x0x_client::{DaemonEvent, EventStreamOptions, StreamItem};
//!
//! let mut events = client.subscribe_events(EventStreamOptions::default()).await?;
//! // The stream is open: read the current state now, then follow the events.
//! while let Some(item) = events.next().await {
//!     match item? {
//!         StreamItem::Resync(_) => { /* events were lost: read the state again */ }
//!         StreamItem::Event { event: DaemonEvent::KvChanged(change), .. } => {
//!             println!("store changed: {:?}", change.store_id);
//!         }
//!         StreamItem::Event { .. } => {}
//!     }
//! }
//! # Ok(())
//! # }
//! ```

use crate::http::build_http_client;
use crate::local_transport::{local_socket_error_in, Transport, TransportError};
#[cfg(feature = "rider")]
use crate::rider::{RiderClient, RiderEventsHttpError};
use anyhow::{bail, Context as _, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;
use tokio::time::Instant;

const MAX_SSE_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const FIRST_RETRY: Duration = Duration::from_millis(500);
const MAX_RETRY: Duration = Duration::from_secs(30);
/// A connection that lasted this long starts the retry delay afresh.
const STABLE_CONNECTION: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Time for the daemon to answer with response headers.
const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_KEEPALIVE: Duration = Duration::from_secs(15);
const SEEN_DIRECT_MESSAGES: usize = 1024;

/// One raw SSE frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseFrame {
    /// The last `id:` seen on the stream, which may be from an earlier frame.
    pub id: Option<String>,
    pub event: String,
    pub data: String,
}

/// Incremental SSE decoder.
#[derive(Debug, Default)]
pub struct SseFrameParser {
    buf: Vec<u8>,
    last_id: Option<String>,
    event_name: Option<String>,
    data_lines: Vec<String>,
    total_data_bytes: usize,
}

impl SseFrameParser {
    /// Add bytes from the stream and return the frames they complete.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<SseFrame>> {
        self.buf.extend_from_slice(chunk);
        let mut frames = Vec::new();
        while let Some(nl_pos) = self.buf.iter().position(|&b| b == b'\n') {
            let mut raw_line: Vec<u8> = self.buf.drain(..=nl_pos).collect();
            if raw_line.last() == Some(&b'\n') {
                raw_line.pop();
            }
            if raw_line.last() == Some(&b'\r') {
                raw_line.pop();
            }
            let line = String::from_utf8_lossy(&raw_line);
            if line.is_empty() {
                let event = self
                    .event_name
                    .take()
                    .unwrap_or_else(|| "message".to_string());
                self.total_data_bytes = 0;
                if !self.data_lines.is_empty() {
                    let data = std::mem::take(&mut self.data_lines).join("\n");
                    frames.push(SseFrame {
                        id: self.last_id.clone(),
                        event,
                        data,
                    });
                }
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let (field, raw_val) = match line.split_once(':') {
                Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
                None => (line.as_ref(), ""),
            };
            match field {
                "event" => {
                    self.event_name = Some(raw_val.to_string());
                }
                "data" => {
                    self.total_data_bytes = self
                        .total_data_bytes
                        .saturating_add(raw_val.len().saturating_add(1));
                    if self.total_data_bytes > MAX_SSE_BUFFER_BYTES {
                        bail!("SSE event exceeded {MAX_SSE_BUFFER_BYTES} byte limit");
                    }
                    self.data_lines.push(raw_val.to_string());
                }
                "id" if !raw_val.contains('\0') => {
                    self.last_id = Some(raw_val.to_string());
                }
                _ => {}
            }
        }
        if self.buf.len() > MAX_SSE_BUFFER_BYTES {
            bail!("SSE line exceeded {MAX_SSE_BUFFER_BYTES} byte limit");
        }
        Ok(frames)
    }
}

/// Options for the `subscribe_*` methods.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EventStreamOptions {
    /// Ask the daemon to replay up to this many stored items before the live
    /// events, on the first connection and on every reconnection. The replay
    /// ends with [`DaemonEvent::Live`]. A direct message that this stream
    /// already returned is not returned again; other replayed items can repeat.
    pub backfill: Option<usize>,
    /// `/direct/events` only: also deliver daemon-internal `protocol/*` frames.
    pub include_protocol: bool,
}

impl EventStreamOptions {
    #[must_use]
    pub fn with_backfill(mut self, backfill: usize) -> Self {
        self.backfill = Some(backfill);
        self
    }

    #[must_use]
    pub fn with_protocol_frames(mut self) -> Self {
        self.include_protocol = true;
        self
    }
}

/// One item of an [`EventStream`].
#[derive(Debug, Clone, PartialEq)]
// The large variant is the common one, so boxing it would only add an allocation.
#[allow(clippy::large_enum_variant)]
pub enum StreamItem {
    Event {
        /// SSE `id:` of this event. Only `/rider/events` sends one: an opaque
        /// cursor for `RiderClient::subscribe_events`.
        id: Option<String>,
        event: DaemonEvent,
    },
    /// Events may have been lost. Read the state you show again; the events
    /// after this item apply on top of it.
    Resync(Resync),
}

/// Why, and for which part of the state, a [`StreamItem::Resync`] was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Resync {
    /// The connection was lost and is open again. Any state may have changed.
    Reconnected,
    /// The daemon dropped events for this stream name, for example
    /// `direct_send` or `exec`.
    Lagged { stream: String },
}

/// A daemon push event.
///
/// Events this version does not know, or whose payload it cannot decode, are
/// [`DaemonEvent::Other`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum DaemonEvent {
    /// The replay asked for with [`EventStreamOptions::backfill`] has ended.
    Live,
    /// A gossip message on a subscribed topic.
    Message(GossipMessageEvent),
    /// A direct message, live or replayed.
    DirectMessage(DirectMessageEvent),
    DirectSendDelivered(DirectSendDeliveredEvent),
    DirectSendFailed(DirectSendFailedEvent),
    DirectSendCancelled(DirectSendCancelledEvent),
    DirectSendExpired(DirectSendExpiredEvent),
    KvChanged(KvChangedEvent),
    TaskChanged(TaskChangedEvent),
    OwnerSynced(OwnerSyncedEvent),
    NetworkResume(SystemNetworkResumeEvent),
    ExecCompleted(ExecCompletedEvent),
    /// A `/rider/events` inbox row, in the shape of a `/rider/inbox` item.
    Inbox(Value),
    Other {
        event_type: String,
        data: Value,
    },
}

/// Payload of `message`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GossipMessageEvent {
    #[serde(default)]
    pub subscription_id: Option<String>,
    pub topic: String,
    /// Base64 payload bytes.
    pub payload: String,
    /// Agent id of the author, when known.
    #[serde(default)]
    pub sender: Option<String>,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub trust_level: Option<String>,
    /// Local daemon arrival time (Unix ms), when stamped by the daemon.
    #[serde(default)]
    pub received_at: Option<u64>,
    /// RFC 3339 UTC millisecond representation of `received_at`.
    #[serde(default)]
    pub received_at_utc: Option<String>,
}

/// Payload of `direct_message` and `history_direct_message`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DirectMessageEvent {
    pub sender: String,
    pub machine_id: String,
    /// Base64 payload bytes.
    pub payload: String,
    #[serde(default)]
    pub content_type: Option<String>,
    pub received_at: u64,
    /// RFC 3339 UTC millisecond representation of `received_at`.
    #[serde(default)]
    pub received_at_utc: Option<String>,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub trust_decision: Option<String>,
    #[serde(default)]
    pub msg_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    /// `inbound` or `outbound`. Set on replayed messages only.
    #[serde(default)]
    pub direction: Option<String>,
    /// The message is from the stored replay, not live.
    #[serde(skip)]
    pub replayed: bool,
}

/// Payload carried by `direct_send.expired` SSE/WS events (#2359).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectSendExpiredEvent {
    pub logical_id: String,
    pub request_id: String,
    pub agent_id: String,
    pub retry_count: u32,
    #[serde(default)]
    pub last_error: Option<String>,
    /// Set when the send ended while the recipient held it for approval:
    /// `approval_timeout` or `approval_evicted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub expired_at_ms: u64,
}

/// Payload carried by `direct_send.delivered` SSE/WS events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectSendDeliveredEvent {
    #[serde(default)]
    pub logical_id: Option<String>,
    pub request_id: String,
    pub agent_id: String,
    pub status: String,
    pub late: bool,
    pub payload_digest: String,
    pub delivered_at_ms: u64,
}

/// Payload carried by `system.network_resume` SSE/WS events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemNetworkResumeEvent {
    pub reason: String,
    #[serde(default)]
    pub jump_secs: Option<u64>,
    pub at_unix: u64,
}

pub(crate) fn events_path(backfill: Option<usize>) -> String {
    match backfill {
        Some(n) => format!("/events?backfill={n}"),
        None => "/events".to_string(),
    }
}

/// Payload of `direct_send.failed`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DirectSendFailedEvent {
    #[serde(default)]
    pub logical_id: Option<String>,
    pub request_id: String,
    pub agent_id: String,
    pub error: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub retry_count: u32,
    pub failed_at_ms: u64,
}

/// Payload of `direct_send.cancelled`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DirectSendCancelledEvent {
    #[serde(default)]
    pub logical_id: Option<String>,
    pub request_id: String,
    pub agent_id: String,
    pub cancelled_at_ms: u64,
}

/// Payload of `kv:changed`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct KvChangedEvent {
    /// `None` when `lagged`: any store may have changed.
    pub store_id: Option<String>,
    #[serde(default)]
    pub origins: Vec<String>,
    #[serde(default)]
    pub lagged: bool,
}

/// Payload of `task:changed`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TaskChangedEvent {
    /// `None` when `lagged`: any task list may have changed.
    pub list_id: Option<String>,
    #[serde(default)]
    pub origins: Vec<String>,
    #[serde(default)]
    pub lagged: bool,
}

/// Payload of `owner.synced`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OwnerSyncedEvent {
    pub generation: u64,
    pub registers: Vec<String>,
}

/// Payload of `exec.completed`. Read the output from
/// `GET /exec/run/<request_id>`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExecCompletedEvent {
    pub request_id: String,
    pub agent_id: String,
    /// `completed` or `failed`.
    pub state: String,
    #[serde(default)]
    pub code: Option<i32>,
    #[serde(default)]
    pub signal: Option<i32>,
    pub duration_ms: u64,
    #[serde(default)]
    pub truncated: bool,
    /// Set when the remote daemon refused the command.
    #[serde(default)]
    pub denial_reason: Option<String>,
    /// Set when `state` is `failed`.
    #[serde(default)]
    pub error_kind: Option<String>,
}

enum Decoded {
    Event(Box<DaemonEvent>),
    Lagged(String),
}

fn decode(event_type: String, data: &str) -> Decoded {
    let mut data = serde_json::from_str(data).unwrap_or_else(|_| Value::String(data.to_string()));
    if event_type == "resync" {
        let stream = data["stream"].as_str().unwrap_or_default().to_string();
        return Decoded::Lagged(stream);
    }
    // Broadcast events are wrapped as {"type","data"}; the others are flat.
    if data["type"] == event_type.as_str() {
        if let Some(inner) = data.get_mut("data") {
            data = inner.take();
        }
    }

    fn typed<T: DeserializeOwned>(
        data: &Value,
        wrap: impl FnOnce(T) -> DaemonEvent,
    ) -> Option<DaemonEvent> {
        T::deserialize(data).ok().map(wrap)
    }
    let known = match event_type.as_str() {
        "live" => Some(DaemonEvent::Live),
        "message" => typed(&data, DaemonEvent::Message),
        "direct_message" | "history_direct_message" => typed(&data, |message| {
            DaemonEvent::DirectMessage(DirectMessageEvent {
                replayed: event_type == "history_direct_message",
                ..message
            })
        }),
        "direct_send.delivered" => typed(&data, DaemonEvent::DirectSendDelivered),
        "direct_send.failed" => typed(&data, DaemonEvent::DirectSendFailed),
        "direct_send.cancelled" => typed(&data, DaemonEvent::DirectSendCancelled),
        "direct_send.expired" => typed(&data, DaemonEvent::DirectSendExpired),
        "kv:changed" => typed(&data, DaemonEvent::KvChanged),
        "task:changed" => typed(&data, DaemonEvent::TaskChanged),
        "owner.synced" => typed(&data, DaemonEvent::OwnerSynced),
        "system.network_resume" => typed(&data, DaemonEvent::NetworkResume),
        "exec.completed" => typed(&data, DaemonEvent::ExecCompleted),
        "inbox" => return Decoded::Event(Box::new(DaemonEvent::Inbox(data))),
        _ => None,
    };
    Decoded::Event(Box::new(
        known.unwrap_or(DaemonEvent::Other { event_type, data }),
    ))
}

/// A refusal that a retry cannot change.
#[derive(Debug)]
struct Refused(anyhow::Error);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for Refused {}

fn is_permanent(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 404)
}

pub(crate) struct DaemonSource {
    transport: Transport,
    base_url: String,
    /// The instance's data directory. A restarted daemon can update `api.port`
    /// (for the `Host` header) and rebind `api.sock`.
    instance_dir: Option<PathBuf>,
    path: String,
    headers: reqwest::header::HeaderMap,
}

impl DaemonSource {
    pub(crate) fn new(
        base_url: String,
        instance_dir: Option<PathBuf>,
        path: String,
        headers: reqwest::header::HeaderMap,
    ) -> Result<Self> {
        let http = build_http_client(
            &base_url,
            reqwest::Client::builder()
                .connect_timeout(CONNECT_TIMEOUT)
                .tcp_keepalive(TCP_KEEPALIVE),
        )
        .context("failed to create HTTP client")?;
        let transport = match instance_dir.clone() {
            Some(dir) => Transport::local(http, dir, CONNECT_TIMEOUT, None),
            None => Transport::tcp(http, None),
        };
        Ok(Self {
            transport,
            base_url,
            instance_dir,
            path,
            headers,
        })
    }

    async fn open(&mut self) -> Result<reqwest::Response> {
        if let Some(addr) = self
            .instance_dir
            .as_ref()
            .and_then(|dir| std::fs::read_to_string(dir.join("api.port")).ok())
        {
            let addr = addr.trim();
            if !addr.is_empty() {
                self.base_url = if addr.starts_with("http://") || addr.starts_with("https://") {
                    addr.to_string()
                } else {
                    format!("http://{addr}")
                };
            }
        }
        let req_base = self.transport.request_base_url(&self.base_url);
        let request = self
            .transport
            .http()
            .get(format!("{}{}", req_base, self.path))
            .headers(self.headers.clone());
        let resp = match self
            .transport
            .send_head_timeout(&self.base_url, request, Some(OPEN_TIMEOUT))
            .await
        {
            Ok(resp) => resp,
            Err(TransportError::LocalSocket(lse)) if !lse.is_retryable() => {
                return Err(Refused(anyhow::Error::new(lse)).into());
            }
            Err(TransportError::LocalSocket(lse)) => return Err(anyhow::Error::new(lse)),
            Err(TransportError::InvalidRequest(msg)) => {
                return Err(Refused(anyhow::anyhow!("{msg}")).into());
            }
            Err(TransportError::Timeout) => {
                return Err(anyhow::anyhow!(
                    "the daemon did not answer the stream request"
                ));
            }
            Err(TransportError::Reqwest(re)) => {
                return Err(anyhow::Error::new(re).context("request failed"));
            }
            Err(err) => return Err(anyhow::Error::new(err).context("request failed")),
        };
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let body: Value = resp.json().await.unwrap_or_default();
        let detail = body["error"].as_str().unwrap_or("request refused");
        let error = anyhow::anyhow!("GET {} returned {status}: {detail}", self.path);
        if is_permanent(status.as_u16()) {
            return Err(Refused(error).into());
        }
        Err(error)
    }
}

#[cfg(feature = "rider")]
struct RiderSource {
    client: RiderClient,
    /// SSE `id:` of the last frame received, sent back unchanged.
    cursor: Option<String>,
}

#[cfg(feature = "rider")]
impl RiderSource {
    async fn open(&mut self) -> Result<reqwest::Response> {
        let opened = tokio::time::timeout(
            OPEN_TIMEOUT,
            self.client.get_events_stream_from(self.cursor.as_deref()),
        )
        .await
        .context("the daemon did not answer the stream request")?;
        opened.map_err(|error| {
            let permanent_http = error
                .downcast_ref::<RiderEventsHttpError>()
                .is_some_and(|e| is_permanent(e.status_code()));
            let permanent_socket =
                local_socket_error_in(&error).is_some_and(|lse| !lse.is_retryable());
            if permanent_http || permanent_socket {
                Refused(error).into()
            } else {
                error
            }
        })
    }
}

enum Source {
    Daemon(Box<DaemonSource>),
    #[cfg(feature = "rider")]
    Rider(Box<RiderSource>),
}

impl Source {
    async fn open(&mut self) -> Result<reqwest::Response> {
        match self {
            Self::Daemon(source) => source.open().await,
            #[cfg(feature = "rider")]
            Self::Rider(source) => source.open().await,
        }
    }
}

type Reopening = Pin<Box<dyn Future<Output = (Source, Result<reqwest::Response>)> + Send>>;

enum State {
    Open(Box<Connection>),
    /// Kept here, not in [`EventStream::next`], so that a cancelled `next` does
    /// not restart the attempt.
    Reopening(Reopening),
    Ended,
}

struct Connection {
    source: Source,
    response: reqwest::Response,
    parser: SseFrameParser,
    opened_at: Instant,
}

impl Connection {
    fn new(source: Source, response: reqwest::Response) -> Self {
        Self {
            source,
            response,
            parser: SseFrameParser::default(),
            opened_at: Instant::now(),
        }
    }
}

/// A push stream that reconnects by itself.
///
/// After a lost connection it retries with a growing delay (0.5 s to 30 s)
/// until the daemon answers, then returns [`Resync::Reconnected`] before any
/// event of the new connection. Dropping the stream closes the connection.
pub struct EventStream {
    state: State,
    ready: VecDeque<StreamItem>,
    retry_delay: Duration,
    seen_direct: SeenIds,
}

impl std::fmt::Debug for EventStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventStream")
            .field("connected", &matches!(self.state, State::Open(_)))
            .field("ended", &matches!(self.state, State::Ended))
            .finish_non_exhaustive()
    }
}

impl EventStream {
    pub(crate) async fn connect(source: DaemonSource) -> Result<Self> {
        Self::open(Source::Daemon(Box::new(source))).await
    }

    #[cfg(feature = "rider")]
    pub(crate) async fn connect_rider(client: RiderClient, cursor: Option<String>) -> Result<Self> {
        Self::open(Source::Rider(Box::new(RiderSource { client, cursor }))).await
    }

    async fn open(mut source: Source) -> Result<Self> {
        match source.open().await {
            Ok(response) => Ok(Self {
                state: State::Open(Box::new(Connection::new(source, response))),
                ready: VecDeque::new(),
                retry_delay: FIRST_RETRY,
                seen_direct: SeenIds::default(),
            }),
            Err(error) => Err(error
                .downcast::<Refused>()
                .map_or_else(|error| error, |refused| refused.0)),
        }
    }

    /// The next item. It waits through lost connections.
    ///
    /// An error is final: the daemon refused the stream (for example the token
    /// is no longer valid), and every later call returns `None`.
    ///
    /// Cancel safe: dropping the future loses no item and does not restart a
    /// reconnection.
    pub async fn next(&mut self) -> Option<Result<StreamItem>> {
        loop {
            if let Some(item) = self.ready.pop_front() {
                return Some(Ok(item));
            }
            let received = match &mut self.state {
                State::Ended => return None,
                State::Reopening(reopening) => {
                    let (source, opened) = reopening.await;
                    match opened {
                        Ok(response) => {
                            self.state = State::Open(Box::new(Connection::new(source, response)));
                            return Some(Ok(StreamItem::Resync(Resync::Reconnected)));
                        }
                        Err(error) => match error.downcast::<Refused>() {
                            Ok(refused) => {
                                self.state = State::Ended;
                                return Some(Err(refused.0));
                            }
                            Err(error) => {
                                tracing::debug!("push stream reconnect failed: {error:#}");
                                self.reopen(source);
                            }
                        },
                    }
                    continue;
                }
                State::Open(connection) => match connection.response.chunk().await {
                    Ok(Some(chunk)) => connection.parser.push_chunk(&chunk),
                    Ok(None) => Err(anyhow::anyhow!("the daemon closed the stream")),
                    Err(error) => Err(error.into()),
                },
            };
            match received {
                Ok(frames) => {
                    for frame in frames {
                        self.accept(frame);
                    }
                }
                Err(error) => {
                    tracing::debug!("push stream lost: {error:#}");
                    if let State::Open(connection) =
                        std::mem::replace(&mut self.state, State::Ended)
                    {
                        if connection.opened_at.elapsed() >= STABLE_CONNECTION {
                            self.retry_delay = FIRST_RETRY;
                        }
                        self.reopen(connection.source);
                    }
                }
            }
        }
    }

    fn reopen(&mut self, mut source: Source) {
        let retry_at = Instant::now() + self.retry_delay;
        self.retry_delay = (self.retry_delay * 2).min(MAX_RETRY);
        self.state = State::Reopening(Box::pin(async move {
            tokio::time::sleep_until(retry_at).await;
            let opened = source.open().await;
            (source, opened)
        }));
    }

    fn accept(&mut self, frame: SseFrame) {
        #[cfg(feature = "rider")]
        if let State::Open(connection) = &mut self.state {
            if let (Source::Rider(source), Some(id)) = (&mut connection.source, &frame.id) {
                source.cursor = Some(id.clone());
            }
        }
        let event = match decode(frame.event, &frame.data) {
            Decoded::Lagged(stream) => {
                self.ready
                    .push_back(StreamItem::Resync(Resync::Lagged { stream }));
                return;
            }
            Decoded::Event(event) => *event,
        };
        if let DaemonEvent::DirectMessage(DirectMessageEvent {
            msg_id: Some(msg_id),
            ..
        }) = &event
        {
            if !self.seen_direct.insert(msg_id) {
                return;
            }
        }
        self.ready.push_back(StreamItem::Event {
            id: frame.id,
            event,
        });
    }
}

#[derive(Default)]
struct SeenIds {
    order: VecDeque<String>,
    ids: HashSet<String>,
}

impl SeenIds {
    fn insert(&mut self, id: &str) -> bool {
        if !self.ids.insert(id.to_string()) {
            return false;
        }
        self.order.push_back(id.to_string());
        if self.order.len() > SEEN_DIRECT_MESSAGES {
            if let Some(oldest) = self.order.pop_front() {
                self.ids.remove(&oldest);
            }
        }
        true
    }
}

#[cfg(test)]
mod xx318_tests {
    use super::*;

    #[test]
    fn event_structs_deserialize_with_and_without_utc_fields() {
        let dm_with = serde_json::from_value::<DirectMessageEvent>(serde_json::json!({
            "sender": "aa",
            "machine_id": "bb",
            "payload": "aGk=",
            "received_at": 1_798_645_440_123_u64,
            "received_at_utc": "2026-12-30T15:44:00.123Z",
            "verified": true,
        }))
        .expect("dm with utc");
        assert_eq!(dm_with.received_at, 1_798_645_440_123);
        assert_eq!(
            dm_with.received_at_utc.as_deref(),
            Some("2026-12-30T15:44:00.123Z")
        );

        let dm_legacy = serde_json::from_value::<DirectMessageEvent>(serde_json::json!({
            "sender": "aa",
            "machine_id": "bb",
            "payload": "aGk=",
            "received_at": 1_798_645_440_123_u64,
        }))
        .expect("legacy dm without utc");
        assert_eq!(dm_legacy.received_at_utc, None);

        let gossip_with = serde_json::from_value::<GossipMessageEvent>(serde_json::json!({
            "topic": "updates",
            "payload": "aGk=",
            "received_at": 1_798_645_440_123_u64,
            "received_at_utc": "2026-12-30T15:44:00.123Z",
        }))
        .expect("gossip with utc");
        assert_eq!(gossip_with.received_at, Some(1_798_645_440_123));
        assert_eq!(
            gossip_with.received_at_utc.as_deref(),
            Some("2026-12-30T15:44:00.123Z")
        );

        let gossip_legacy = serde_json::from_value::<GossipMessageEvent>(serde_json::json!({
            "topic": "updates",
            "payload": "aGk=",
        }))
        .expect("legacy gossip without utc");
        assert_eq!(gossip_legacy.received_at, None);
        assert_eq!(gossip_legacy.received_at_utc, None);
    }
}
