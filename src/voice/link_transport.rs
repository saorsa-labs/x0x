//! [`LinkTransport`] over ADR-0022 byte streams (saorsa-webrtc V1.2), plus
//! the ADR-0042 (c) unreliable datagram lane for audio.
//!
//! Wire shape per stream: the x0x protocol prefix
//! ([`StreamProtocol::WebRtcV1`], `0x04`) is written/consumed by the
//! existing open/accept machinery; the **first application byte** is the
//! saorsa-webrtc [`StreamType`] (0x20–0x24); every frame after that is
//! `u32-BE length ‖ payload`. One x0x stream per `(direction, StreamType)`
//! lane, opened lazily on first send.
//!
//! Datagram lane (ADR-0042 decision (c)): with
//! [`AudioLaneMode::Datagram`] pinned, encoded audio frames also ride the
//! peer connection as unreliable QUIC datagrams — one datagram per frame,
//! payload unchanged (`AudioDatagram`-encoded, the same payload contract
//! the reliable Audio lane carries, so the mandatory receive-side jitter
//! buffer consumes both lanes identically). The switch is gated on a
//! mutual capability advert exchanged over the voice signaling DM
//! channel (additive; see [`DATAGRAM_ADVERT_TYPE`]); until — and
//! unless — the peer advertises back, audio keeps the reliable stream
//! (old peers, peers pinned `Reliable`, or a lane that failed its gate).
//!
//! Addressing: x0x reaches peers by [`AgentId`], not socket address — the
//! target agent is fixed at construction and [`LinkTransport::connect`]'s
//! `SocketAddr` argument is recorded for display only. Every open and
//! accept passes the identity gate, trust evaluation, revocation checks,
//! and the connect-ACL pair gate exactly like `ForwardV1/V2` streams —
//! the datagram lane opens through [`Agent::open_peer_datagram_lane`],
//! which enforces the same gates in both directions. There is no voice
//! bypass.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use ant_quic::LinkConn as _;
use async_trait::async_trait;
use bytes::Bytes;
use futures::StreamExt as _;
use saorsa_webrtc_core::datagram_lane::{AudioDatagram, AudioLaneMode, MAX_DATAGRAM_PAYLOAD};
use saorsa_webrtc_core::link_transport::{
    LinkTransport, LinkTransportError, PeerConnection, StreamType,
};
use tokio::io::{AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{mpsc, Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::identity::AgentId;
use crate::streams::StreamProtocol;
use crate::Agent;

use super::mux::{MediaClaim, Route};
use super::video_frame::{is_keyframe, is_video_lane};
use super::VOICE_SIGNALING_DM_PREFIX;

/// Bound on the inbound frame queue. Media consumers drain continuously;
/// a full queue drops the oldest pressure onto QUIC flow control (the
/// per-stream reader simply awaits), so this bounds memory, not loss.
const INBOUND_QUEUE_DEPTH: usize = 1024;

/// Payload bytes the inbound queue may hold. The depth alone would admit
/// `INBOUND_QUEUE_DEPTH × MAX_FRAME_BYTES` (1 GiB) behind a slow consumer.
/// Like the depth, it applies backpressure rather than dropping: the
/// reliable Data lane shares this queue and must not lose frames.
///
/// Must be at least [`MAX_FRAME_BYTES`], or a maximum-size frame could
/// never be queued.
const INBOUND_QUEUE_BYTES: usize = 4 * 1024 * 1024;

/// Read step for a frame body. Memory grows with bytes received, so a
/// peer that only declares a length pins at most this much.
const FRAME_READ_CHUNK: usize = 16 * 1024;

/// Upper bound on a single framed payload (1 MiB). Voice frames are
/// ~200 bytes; anything near this bound is a protocol violation and the
/// lane is dropped.
const MAX_FRAME_BYTES: u32 = 1024 * 1024;

/// Upper bound on an RTCP feedback payload (64 KiB). The lane goes ahead of
/// other traffic on the connection, so bulk data must not use it.
const MAX_RTCP_FRAME_BYTES: u32 = 64 * 1024;

/// Largest payload `lane` carries in one frame, in either direction.
pub(crate) fn max_frame_bytes(lane: StreamType) -> u32 {
    match lane {
        StreamType::RtcpFeedback => MAX_RTCP_FRAME_BYTES,
        _ => MAX_FRAME_BYTES,
    }
}

/// JSON `type` tag of the additive datagram-capability advert that rides
/// the existing voice signaling DM channel (`x0x-voice-sig-v1\n` —
/// already classified Ephemeral on every deployed peer).
///
/// Additivity contract: older [`super::X0xSignaling`] readers fail
/// `SignalingMessage` decoding on the unknown tag and drop the frame —
/// they never advertise back, so a `Datagram`-pinned sender falls back to
/// the reliable lane with zero interop break. The `x0x_` namespace keeps
/// the tag disjoint from upstream's snake_case `SignalingMessage` tags.
/// The decode side reads fields from a JSON value with missing-field
/// defaults (serde-defaulted), so richer future adverts still parse here.
const DATAGRAM_ADVERT_TYPE: &str = "x0x_datagram_cap";

/// Every lane, in wire order.
const ALL_LANES: [StreamType; 5] = [
    StreamType::Audio,
    StreamType::Video,
    StreamType::Screen,
    StreamType::RtcpFeedback,
    StreamType::Data,
];

/// Typed lane-setup errors for [`X0xLinkTransport`]. The trait's
/// [`LinkTransportError`] is upstream's stringly enum; a lane conflict is an
/// x0x condition callers must be able to `match` on.
#[derive(Debug, thiserror::Error)]
pub enum VoiceLaneError {
    /// Another live session holds one of the requested lanes with this peer
    /// or its machine, or other code holds the `WebRtcV1` acceptor. The media
    /// wire names a lane but no call, so two such sessions could not be told
    /// apart. Sessions with other peers, or on other lanes, do not conflict.
    #[error("media lane already held by another session with this peer")]
    SessionConflict,
    /// Other setup failure (acceptor registration or transport error).
    #[error("lane setup failed: {0}")]
    Setup(String),
}

/// Per-connection inbound datagram byte ceiling — sustained bytes/sec
/// (ADR-0042 addendum: rate-limit per peer). Real audio is ~200 B ×
/// 50 fps = 10 KB/s; the ceiling allows an order of magnitude headroom
/// (codec bursts, higher sample rates) while making a datagram flood
/// cost the sender, not the lane: excess is dropped and counted, never
/// queued. Send-side traffic is self-limited by the local capture rate.
const DATAGRAM_BYTE_RATE: u64 = 100 * 1024;

/// Burst allowance for the byte ceiling (token-bucket capacity): ~50 KB
/// absorbs a keyframe-scale burst before the sustained rate binds.
const DATAGRAM_BYTE_BURST: u64 = 50 * 1024;

/// Advert initial re-send cadence (Codex r2 finding 1): DM subscribers
/// only receive future messages, so the peer may start after our first
/// challenge and never see it. The initial is re-sent on this cadence
/// until answered.
const ADVERT_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// Total initial-send attempts (20 s at [`ADVERT_RETRY_INTERVAL`]) before
/// settling on the reliable lane for this session.
const ADVERT_RETRY_ATTEMPTS: usize = 10;

/// Per-send bound for advert DMs: the DM layer can park a send on its
/// ack/backoff window for far longer than the retry cadence, and a
/// stalled send must never stall the listener loop consuming inbound
/// frames.
const ADVERT_SEND_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

/// Bytes of a frame that must be accepted within one
/// [`RELIABLE_WRITE_BOUND`], so a large keyframe on a slow uplink is not
/// taken for a dead lane.
const WRITE_CHUNK: usize = 16 * 1024;

/// Bound on a reliable-lane write that makes no progress: a stream whose connection died
/// mid-churn does not ERROR — its flow control simply stops progressing
/// and `write_all` awaits forever (observed as an 18-of-50 stall when
/// the advert DM churn replaced the connection underneath the lane). A
/// write exceeding this bound is treated as a dead lane: evicted and
/// reopened once.
pub(crate) const RELIABLE_WRITE_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

/// Crate-private write-progress signal for a reliable outbound lane.
///
/// Tracks the furthest byte offset accepted by the local QUIC stack across
/// all attempts for the current frame. The offset is the cumulative bytes
/// accepted in one `write_queued` call, replay prefix included. A retry with
/// a longer replay prefix can therefore advance the furthest offset while the
/// new frame itself has gone back; that advance is bounded by the replay
/// prefix plus the frame (about 2 MiB) and by the caller's per-frame ceiling.
///
/// `advance` never awaits and is safe to call while holding the `lanes` lock.
/// Callers that do not attach a progress handle (such as call media) incur no
/// watch traffic or behaviour change.
#[derive(Debug)]
pub(crate) struct WriteProgress {
    furthest: AtomicUsize,
    tx: tokio::sync::watch::Sender<usize>,
}

/// Per-frame watcher returned by [`WriteProgress::restart`].
#[derive(Debug)]
pub(crate) struct WriteProgressWatcher {
    rx: tokio::sync::watch::Receiver<usize>,
}

impl WriteProgress {
    pub(crate) fn new() -> Self {
        let (tx, _rx) = tokio::sync::watch::channel(0);
        Self {
            furthest: AtomicUsize::new(0),
            tx,
        }
    }

    /// Reset progress for a new frame and return a fresh watcher subscribed
    /// after the reset, so no stale notification from an earlier frame fires.
    pub(crate) fn restart(&self) -> WriteProgressWatcher {
        self.furthest.store(0, Ordering::Release);
        let _ = self.tx.send_replace(0);
        WriteProgressWatcher {
            rx: self.tx.subscribe(),
        }
    }

    /// Record cumulative bytes accepted in the current `write_queued` attempt.
    /// Notifies watchers only when `offset` strictly exceeds the furthest
    /// offset seen since the last [`Self::restart`].
    pub(crate) fn advance(&self, offset: usize) {
        let prev = self.furthest.fetch_max(offset, Ordering::AcqRel);
        if offset > prev {
            let _ = self.tx.send_replace(offset);
        }
    }

    #[cfg(test)]
    pub(crate) fn furthest(&self) -> usize {
        self.furthest.load(Ordering::Acquire)
    }
}

impl WriteProgressWatcher {
    /// Resolves when the furthest accepted byte offset advances.
    pub(crate) async fn wait_advance(&mut self) {
        if self.rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Replay window ceiling per lane: the most recent frames written to the
/// live stream are retained so an eviction can re-send them (#277).
///
/// The window is a fixed-size ring, and that IS the memory guarantee —
/// replay can never cost more than [`LANE_REPLAY_MAX_BYTES`] per lane.
/// 256 frames is ~5 s of 50 fps audio, far more than any plausible
/// in-flight set (roughly one RTT of frames), so in practice a frame
/// leaves the window long after the peer received it.
///
/// **When the bound is hit the OLDEST frame ages out of the window.** It
/// is not an error and it applies no backpressure. Ageing out is normal
/// steady-state behaviour on any call longer than the window and is NOT
/// loss: those frames went to a healthy stream and were delivered by
/// QUIC. The consequence is narrower — if the stream later dies, only
/// frames still inside the window can be replayed.
///
/// Retirement is deliberately NOT proof-based. `finish()` + `stopped()`
/// would prove delivery, but only by rolling the lane onto a fresh
/// stream: two concurrent inbound readers then interleave at the
/// receiver's queue, and the resulting reorder pushed
/// `voice_e2e::voice_pipeline_delivers_decodable_audio` below its ≥99 %
/// post-jitter gate (measured: 2/5 suite runs green with rolling, 6/6
/// without). A bounded window costs duplicates on a rare eviction; a
/// rolling checkpoint cost delivery on every healthy call.
const LANE_REPLAY_MAX_FRAMES: usize = 256;

/// Byte-side companion to [`LANE_REPLAY_MAX_FRAMES`] (256 KiB per lane)
/// — a Data lane carrying few but large frames must be bounded by
/// volume, not frame count.
const LANE_REPLAY_MAX_BYTES: usize = 256 * 1024;

/// A framed payload (`u32-BE length ‖ payload`) retained for replay.
/// Shared rather than copied — a replay re-writes the identical bytes.
type ReplayFrame = Arc<[u8]>;

/// Put frames salvaged from a dead stream back at the FRONT of the send
/// queue, preserving their relative order. Returns how many were
/// requeued.
///
/// Order matters twice over: salvaged frames were written before
/// anything already queued, and among themselves they must keep the
/// order the caller sent them in. Losing or reordering here would
/// reintroduce exactly the defect #277 fixes.
fn requeue_salvaged(
    frames: std::collections::VecDeque<ReplayFrame>,
    queue: &mut std::collections::VecDeque<ReplayFrame>,
) -> u64 {
    let resent = frames.len() as u64;
    for salvaged in frames.into_iter().rev() {
        queue.push_front(salvaged);
    }
    resent
}

/// First delay before a lane that keeps failing may open another stream.
const REOPEN_BACKOFF_MIN: std::time::Duration = std::time::Duration::from_millis(500);

/// Ceiling on the reopen delay, which doubles from [`REOPEN_BACKOFF_MIN`].
const REOPEN_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(2);

/// How long a stream must keep accepting writes to clear the backoff. One
/// good write proves nothing: a peer with no media session accepts the
/// stream and resets it a round trip later.
const LANE_STEADY_AFTER: std::time::Duration = std::time::Duration::from_secs(2);

/// Both halves of an opened `WebRtcV1` stream. The recv half is only parked,
/// so the peer's stream state stays open for the lane's lifetime.
type LaneStream = tokio::io::Join<crate::network::StreamRecv, crate::network::StreamSend>;

/// One opened stream of a reliable lane.
struct OutboundStream<S> {
    io: S,
    opened_at: Instant,
    last_write_at: Instant,
    /// The most recent frames written to THIS stream, bounded by
    /// [`LANE_REPLAY_MAX_FRAMES`] / [`LANE_REPLAY_MAX_BYTES`].
    ///
    /// On eviction these are replayed onto the replacement stream rather
    /// than destroyed by `HighLevelSendStream`'s `Drop` reset (#277).
    /// Oldest first, so ageing out is a `pop_front`.
    window: VecDeque<ReplayFrame>,
    /// Total bytes in `window`, so the bound check stays O(1).
    window_bytes: usize,
}

impl<S: AsyncWrite + Unpin> OutboundStream<S> {
    fn new(io: S) -> Self {
        let now = Instant::now();
        Self {
            io,
            opened_at: now,
            last_write_at: now,
            window: VecDeque::new(),
            window_bytes: 0,
        }
    }

    fn was_steady(&self) -> bool {
        self.last_write_at.duration_since(self.opened_at) >= LANE_STEADY_AFTER
    }

    /// Write queued frames in order. With `retain`, keep each in the replay
    /// window as it lands so an eviction mid-queue replays exactly the frames
    /// not known to have been delivered.
    ///
    /// A stream whose connection died mid-churn does not error — flow
    /// control simply stops progressing and `write_all` awaits forever —
    /// so each chunk is bounded and a stall is reported as a failure.
    async fn write_queued(
        &mut self,
        queue: &mut VecDeque<ReplayFrame>,
        retain: bool,
        progress: Option<&WriteProgress>,
    ) -> Result<(), String> {
        let mut offset = 0usize;
        while let Some(frame) = queue.front().cloned() {
            for chunk in frame.chunks(WRITE_CHUNK) {
                match tokio::time::timeout(RELIABLE_WRITE_BOUND, self.io.write_all(chunk)).await {
                    Ok(Ok(())) => {
                        offset = offset.saturating_add(chunk.len());
                        if let Some(progress) = progress {
                            progress.advance(offset);
                        }
                    }
                    Ok(Err(e)) => return Err(e.to_string()),
                    Err(_) => {
                        return Err("write exceeded bound — connection likely replaced".to_owned())
                    }
                }
            }
            queue.pop_front();
            if retain {
                push_bounded(&mut self.window, &mut self.window_bytes, frame);
            }
            self.last_write_at = Instant::now();
        }
        Ok(())
    }
}

/// How a lost frame affects the frames after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    /// Stands alone, so it may be replayed on a replacement stream.
    Independent,
    /// Video that decodes without any earlier frame.
    Keyframe,
    /// Video that needs every frame since the last keyframe.
    Delta,
}

impl FrameKind {
    fn of(lane: StreamType, frame: &[u8]) -> Self {
        if !is_video_lane(lane) {
            Self::Independent
        } else if is_keyframe(frame) {
            Self::Keyframe
        } else {
            Self::Delta
        }
    }
}

/// QUIC send priority of a lane. Audio and feedback go ahead of queued video
/// on the same connection; other streams keep QUIC's default of 0.
fn lane_priority(lane: StreamType) -> i32 {
    match lane {
        StreamType::Audio | StreamType::RtcpFeedback => 1,
        StreamType::Video | StreamType::Screen | StreamType::Data => 0,
    }
}

/// Outbound state for one [`StreamType`]. It outlives the streams it opens,
/// so the reopen backoff survives an eviction.
struct OutboundLane<S> {
    stream: Option<OutboundStream<S>>,
    /// Frames salvaged from a dead stream, waiting for its replacement.
    /// Bounded like a replay window.
    salvaged: VecDeque<ReplayFrame>,
    /// Failures since a stream was last steady.
    failures: u32,
    retry_at: Option<Instant>,
}

impl<S: AsyncWrite + Unpin> OutboundLane<S> {
    fn new() -> Self {
        Self {
            stream: None,
            salvaged: VecDeque::new(),
            failures: 0,
            retry_at: None,
        }
    }

    /// The first failure may reopen at once, so losing a healthy stream
    /// costs nothing; each one after it waits longer.
    fn note_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
        self.retry_at = self.failures.checked_sub(2).map(|doublings| {
            let delay = REOPEN_BACKOFF_MIN.saturating_mul(2u32.saturating_pow(doublings));
            Instant::now() + delay.min(REOPEN_BACKOFF_MAX)
        });
    }

    /// Drop the failed stream, keeping its retained frames and then the
    /// `unwritten` ones for replay.
    fn evict(&mut self, unwritten: VecDeque<ReplayFrame>) {
        if let Some(dead) = self.stream.take() {
            if dead.was_steady() {
                self.failures = 0;
            }
            let mut bytes = 0;
            for frame in dead.window.into_iter().chain(unwritten) {
                push_bounded(&mut self.salvaged, &mut bytes, frame);
            }
        }
        self.note_failure();
    }

    /// Send `frame`, opening a stream if there is none and replacing a
    /// failed one at most once. Frames replayed are added to `resent`.
    ///
    /// On `Err` the lane does not keep `frame`; the caller may retry it.
    ///
    /// Video is never replayed, because a replay can start between keyframes.
    /// A video stream starts at a keyframe: a delta frame with no open stream
    /// is an `Err`, and the caller must continue from its next keyframe.
    async fn send<F, Fut>(
        &mut self,
        frame: ReplayFrame,
        kind: FrameKind,
        resent: &AtomicU64,
        progress: Option<&WriteProgress>,
        mut open: F,
    ) -> Result<(), LinkTransportError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<Option<S>, LinkTransportError>>,
    {
        let mut cause = "backing off after repeated stream failures".to_owned();
        for _ in 0..2 {
            if self.stream.is_none() {
                if kind == FrameKind::Delta {
                    cause = "a video stream must start at a keyframe".to_owned();
                    break;
                }
                if self.retry_at.is_some_and(|at| Instant::now() < at) {
                    break;
                }
                match open().await {
                    Ok(Some(io)) => self.stream = Some(OutboundStream::new(io)),
                    Ok(None) => {
                        cause = "stream prefix write failed".to_owned();
                        self.note_failure();
                        continue;
                    }
                    Err(e) => {
                        if self.failures > 0 {
                            self.note_failure();
                        }
                        return Err(e);
                    }
                }
            }
            let Some(stream) = self.stream.as_mut() else {
                break;
            };
            let mut queue = VecDeque::from([Arc::clone(&frame)]);
            let replayed = requeue_salvaged(std::mem::take(&mut self.salvaged), &mut queue);
            resent.fetch_add(replayed, Ordering::Relaxed);
            let retain = kind == FrameKind::Independent;
            let Err(error) = stream.write_queued(&mut queue, retain, progress).await else {
                return Ok(());
            };
            // `frame` is last in the queue, so it is always still there.
            queue.pop_back();
            self.evict(queue);
            tracing::warn!(
                target: "voice",
                error = %error,
                salvaged = self.salvaged.len(),
                failures = self.failures,
                "reliable lane failed"
            );
            cause = error;
        }
        Err(LinkTransportError::SendError(format!(
            "reliable lane unavailable, retry later: {cause}"
        )))
    }
}

/// Push a frame into a replay window, ageing the OLDEST frames out until
/// the window is back inside [`LANE_REPLAY_MAX_FRAMES`] /
/// [`LANE_REPLAY_MAX_BYTES`].
///
/// Oldest-first is deliberate: the newest frames are the ones still worth
/// re-sending, and for audio a stale frame would be discarded by the
/// receiver's jitter buffer as late anyway. The bound is what makes the
/// replay window a fixed memory cost rather than a leak on a long call.
fn push_bounded(
    window: &mut std::collections::VecDeque<ReplayFrame>,
    window_bytes: &mut usize,
    frame: ReplayFrame,
) {
    *window_bytes += frame.len();
    window.push_back(frame);
    while window.len() > LANE_REPLAY_MAX_FRAMES || *window_bytes > LANE_REPLAY_MAX_BYTES {
        // Never age out the only frame: a lone frame larger than the byte
        // bound cannot be shrunk below it, and dropping it would discard
        // the very frame we were asked to retain.
        if window.len() <= 1 {
            break;
        }
        match window.pop_front() {
            Some(aged) => *window_bytes = window_bytes.saturating_sub(aged.len()),
            None => break,
        }
    }
}

/// Live unreliable datagram lane (ADR-0042 c). Present only when the
/// local mode is [`AudioLaneMode::Datagram`] and the gated lane opened
/// successfully in [`X0xLinkTransport::start`].
struct DatagramLane {
    /// Send seam for the peer connection (`ant_quic::LinkConn::send_datagram`;
    /// opened through [`Agent::open_peer_datagram_lane`], never raw).
    conn: Arc<ant_quic::P2pLinkConn>,
    /// Consumer of `ant_quic::LinkConn::recv_datagrams` on the connection: forwards
    /// `AudioDatagram`-encoded frames into the shared inbound queue.
    reader: tokio::task::JoinHandle<()>,
    /// Listens on the DM fan-out for the peer's capability advert; exits
    /// once seen (or when the agent's DM channel closes).
    advert_listener: tokio::task::JoinHandle<()>,
    /// Re-sends our session initial (challenge) every 2 s for up to 20 s
    /// until answered — DM subscribers only receive FUTURE messages
    /// (`direct.rs`), so a peer that starts later than our first send
    /// would otherwise never see the challenge and negotiation would
    /// time out into silent reliable fallback (Codex r2 finding 1).
    advert_retry: tokio::task::JoinHandle<()>,
}

/// Challenge-response state binding the datagram lane to THIS transport
/// instance (Codex review P1-1: adverts must be authenticated AND
/// session-bound so spoofed, stale, or cross-call frames cannot flip
/// the lane). `our_nonce` is freshly random per `start()`; a peer may
/// only flip the lane by echoing it — which a replayed or foreign
/// advert cannot do.
#[derive(Debug)]
struct DatagramSession {
    /// Machine the gate resolved for `remote` (QUIC-authenticated);
    /// inbound adverts must come from exactly this machine.
    machine: crate::identity::MachineId,
    /// Our per-start nonce (hex). The peer echoes it to prove liveness
    /// on this session.
    our_nonce: String,
}

/// One queued inbound frame, holding its share of the byte budget until
/// the consumer takes it.
pub(super) struct InboundFrame {
    pub(super) peer: PeerConnection,
    pub(super) stream_type: StreamType,
    pub(super) data: Vec<u8>,
    _budget: OwnedSemaphorePermit,
}

/// Producer side of the inbound queue, bounded by [`INBOUND_QUEUE_DEPTH`]
/// frames and [`INBOUND_QUEUE_BYTES`] payload bytes.
#[derive(Clone)]
pub(super) struct InboundQueue {
    tx: mpsc::Sender<InboundFrame>,
    budget: Arc<Semaphore>,
}

impl InboundQueue {
    pub(super) fn new() -> (Self, mpsc::Receiver<InboundFrame>) {
        let (tx, rx) = mpsc::channel(INBOUND_QUEUE_DEPTH);
        let budget = Arc::new(Semaphore::new(INBOUND_QUEUE_BYTES));
        (Self { tx, budget }, rx)
    }

    /// Resolves when the transport is dropped.
    pub(super) async fn closed(&self) {
        self.tx.closed().await;
    }

    /// Queue a frame, waiting for both bounds. `Err` means the transport
    /// was dropped.
    pub(super) async fn push(
        &self,
        peer: PeerConnection,
        stream_type: StreamType,
        data: Vec<u8>,
    ) -> Result<(), ()> {
        let bytes = u32::try_from(data.len()).map_err(|_| ())?;
        let permit = tokio::select! {
            biased;
            () = self.tx.closed() => return Err(()),
            permit = Arc::clone(&self.budget).acquire_many_owned(bytes) => permit.map_err(|_| ())?,
        };
        self.tx
            .send(InboundFrame {
                peer,
                stream_type,
                data,
                _budget: permit,
            })
            .await
            .map_err(|_| ())
    }
}

/// Read one `u32-BE length ‖ payload` frame. `None` ends the lane: EOF,
/// a read error, or a length outside 1 to [`max_frame_bytes`].
pub(super) async fn read_frame<R>(recv: &mut R, lane: StreamType) -> Option<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await.ok()?;
    let len = u32::from_be_bytes(len_buf);
    if len == 0 || len > max_frame_bytes(lane) {
        tracing::warn!(target: "voice", len, "invalid frame length; lane dropped");
        return None;
    }
    let len = usize::try_from(len).ok()?;
    let mut frame = Vec::new();
    while frame.len() < len {
        let start = frame.len();
        frame.resize(len.min(start + FRAME_READ_CHUNK), 0);
        recv.read_exact(&mut frame[start..]).await.ok()?;
    }
    Some(frame)
}

/// [`LinkTransport`] over x0x `WebRtcV1` peer streams.
pub struct X0xLinkTransport {
    agent: Arc<Agent>,
    remote: AgentId,
    remote_addr_hint: std::sync::Mutex<SocketAddr>,
    running: AtomicBool,
    lanes: Mutex<HashMap<u8, OutboundLane<LaneStream>>>,
    inbound_queue: InboundQueue,
    inbound: Mutex<mpsc::Receiver<InboundFrame>>,
    accepted_peers_tx: mpsc::Sender<PeerConnection>,
    accepted_peers: Mutex<mpsc::Receiver<PeerConnection>>,
    /// Lanes this transport carries; see [`Self::with_lane`].
    lane_types: Vec<StreamType>,
    /// Those lanes' share of the agent's acceptor, while running.
    claim: Mutex<Option<MediaClaim>>,
    /// Configured audio lane mode. Default [`AudioLaneMode::Reliable`]
    /// preserves the V1.2 wire behavior; see [`Self::with_audio_lane_mode`].
    audio_lane: AudioLaneMode,
    /// Peer advertised datagram-lane support (set by the advert listener).
    peer_datagram_capable: Arc<AtomicBool>,
    /// The live datagram lane, when enabled and opened.
    datagram: Mutex<Option<DatagramLane>>,
    /// Challenge-response state for the lane negotiation (P1-1).
    datagram_session: Arc<std::sync::Mutex<Option<DatagramSession>>>,
    /// Audio frames sent as datagrams (observability; proves which lane
    /// carried audio — the e2e gates assert on it).
    datagram_frames_sent: Arc<AtomicU64>,
    /// Datagrams decoded and queued inbound (see `datagram_frames_sent`).
    datagram_frames_received: Arc<AtomicU64>,
    /// Datagrams dropped by the per-connection byte ceiling (flood
    /// defense; see [`DATAGRAM_BYTE_RATE`]).
    datagram_rate_limited: Arc<AtomicU64>,
    /// Frames re-sent on a replacement stream after their carrying
    /// stream died (issue #277). Non-zero means the replay buffer
    /// prevented data loss that would previously have been silent.
    replay_frames_resent: Arc<AtomicU64>,
    /// Optional crate-private write-progress hook for `/ws/webrtc`.
    /// Call media leaves this `None`.
    write_progress: Option<Arc<WriteProgress>>,
}

impl X0xLinkTransport {
    /// Create a transport bound to one remote agent (1:1 call scope).
    #[must_use]
    pub fn new(agent: Arc<Agent>, remote: AgentId) -> Self {
        let (inbound_queue, inbound_rx) = InboundQueue::new();
        let (accepted_tx, accepted_rx) = mpsc::channel(16);
        Self {
            agent,
            remote,
            remote_addr_hint: std::sync::Mutex::new(placeholder_addr()),
            running: AtomicBool::new(false),
            lanes: Mutex::new(HashMap::new()),
            inbound_queue,
            inbound: Mutex::new(inbound_rx),
            accepted_peers_tx: accepted_tx,
            accepted_peers: Mutex::new(accepted_rx),
            lane_types: ALL_LANES.to_vec(),
            claim: Mutex::new(None),
            audio_lane: AudioLaneMode::default(),
            peer_datagram_capable: Arc::new(AtomicBool::new(false)),
            datagram: Mutex::new(None),
            datagram_session: Arc::new(std::sync::Mutex::new(None)),
            datagram_frames_sent: Arc::new(AtomicU64::new(0)),
            datagram_frames_received: Arc::new(AtomicU64::new(0)),
            datagram_rate_limited: Arc::new(AtomicU64::new(0)),
            replay_frames_resent: Arc::new(AtomicU64::new(0)),
            write_progress: None,
        }
    }

    /// Frames re-sent on a replacement stream after the stream carrying
    /// them died before the peer acknowledged them (issue #277).
    ///
    /// Each one is a frame that older builds reported `Ok` for and then
    /// silently destroyed, so a non-zero count is the replay buffer
    /// working — not a fault.
    #[must_use]
    pub fn replay_frames_resent(&self) -> u64 {
        self.replay_frames_resent.load(Ordering::Relaxed)
    }

    /// Pin which lane carries encoded audio (ADR-0042 c).
    ///
    /// Default [`AudioLaneMode::Reliable`] preserves the V1.2 wire
    /// behavior byte-for-byte. [`AudioLaneMode::Datagram`] advertises
    /// datagram capability to the peer (additive signaling frame) and
    /// routes `StreamType::Audio` over unreliable QUIC datagrams **once
    /// the peer advertises back**, falling back to the reliable stream
    /// lane otherwise — old peers, peers pinned `Reliable`, or a lane
    /// whose gate/open failed. Other lane types always keep their
    /// reliable streams.
    #[must_use]
    pub fn with_audio_lane_mode(mut self, mode: AudioLaneMode) -> Self {
        self.audio_lane = mode;
        self
    }

    /// Carry only `lane`, so that other transports can carry the remaining
    /// lanes with the same peer. By default a transport carries all five.
    ///
    /// The lanes of one transport share its inbound queue and send lock.
    /// Give a bulk lane its own transport to keep it from delaying the others.
    #[must_use]
    pub fn with_lane(mut self, lane: StreamType) -> Self {
        self.lane_types = vec![lane];
        self
    }

    /// Attach a crate-private write-progress hook for reliable lane writes.
    #[must_use]
    pub(crate) fn with_write_progress(mut self, progress: Arc<WriteProgress>) -> Self {
        self.write_progress = Some(progress);
        self
    }

    /// The configured audio lane mode.
    #[must_use]
    pub fn audio_lane_mode(&self) -> AudioLaneMode {
        self.audio_lane
    }

    /// Whether the peer has advertised datagram-lane support.
    #[must_use]
    pub fn peer_datagram_capable(&self) -> bool {
        self.peer_datagram_capable.load(Ordering::Relaxed)
    }

    /// Audio frames sent as unreliable datagrams (observability).
    #[must_use]
    pub fn datagram_frames_sent(&self) -> u64 {
        self.datagram_frames_sent.load(Ordering::Relaxed)
    }

    /// Datagrams decoded and queued inbound (observability).
    #[must_use]
    pub fn datagram_frames_received(&self) -> u64 {
        self.datagram_frames_received.load(Ordering::Relaxed)
    }

    /// Datagrams dropped by the per-connection byte ceiling (see the
    /// `DATAGRAM_BYTE_RATE` token bucket) — observability for the flood
    /// defense.
    #[must_use]
    pub fn datagram_rate_limited_dropped(&self) -> u64 {
        self.datagram_rate_limited.load(Ordering::Relaxed)
    }

    /// Typed lane setup (what [`LinkTransport::start`] does, with the
    /// x0x-typed error preserved for callers that must match on it).
    ///
    /// Claims this transport's lanes with its peer on the agent's shared
    /// `WebRtcV1` acceptor and — in [`AudioLaneMode::Datagram`] — brings up
    /// the gated datagram lane (non-fatal on failure: audio keeps the
    /// reliable stream). `stop()` releases the lanes so a later session can
    /// start.
    ///
    /// # Errors
    ///
    /// [`VoiceLaneError::SessionConflict`] when another live session holds
    /// one of the lanes; [`VoiceLaneError::Setup`] for other
    /// registration/transport failures.
    pub async fn start_lane(&mut self) -> Result<(), VoiceLaneError> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let setup = self.start_lane_inner().await;
        if setup.is_err() {
            // Registration failed — leave the transport restartable
            // (without this, a failed start would wedge `running`).
            self.running.store(false, Ordering::SeqCst);
        }
        setup
    }

    async fn start_lane_inner(&mut self) -> Result<(), VoiceLaneError> {
        let machine = self.remote_machine().await;
        let route = Route {
            remote: self.remote,
            machine,
            lanes: self.lane_types.clone(),
            queue: self.inbound_queue.clone(),
            accepted: self.accepted_peers_tx.clone(),
        };
        let claim = self.agent.media_mux.claim(&self.agent, route).await?;
        *self.claim.lock().await = Some(claim);

        // ADR-0042 (c): bring up the unreliable datagram lane when the
        // local mode asks for it. Failure is non-fatal — audio keeps the
        // reliable stream (the fallback) — but it is loud: a Datagram
        // pin that silently degrades is a latency bug.
        let carries_audio = self.lane_types.contains(&StreamType::Audio);
        if carries_audio && self.audio_lane == AudioLaneMode::Datagram {
            if let Err(e) = self.setup_datagram_lane(machine).await {
                tracing::warn!(
                    target: "voice",
                    error = %e,
                    "datagram audio lane unavailable; audio stays on the reliable stream"
                );
            }
        }
        Ok(())
    }

    /// The remote's machine, by the authority rule the stream gate uses
    /// (ADR 0115 §2).
    async fn remote_machine(&self) -> Option<crate::identity::MachineId> {
        let routing = {
            let cache = self.agent.identity_discovery_cache.read().await;
            cache.get(&self.remote).map(|entry| entry.machine_id)
        };
        self.agent
            .authorized_routing_machine(&self.remote, routing)
            .await
    }

    /// The fixed remote agent this transport talks to.
    #[must_use]
    pub fn remote_agent(&self) -> AgentId {
        self.remote
    }

    fn peer_connection(&self) -> PeerConnection {
        let addr = self
            .remote_addr_hint
            .lock()
            .map(|a| *a)
            .unwrap_or_else(|poisoned| *poisoned.into_inner());
        PeerConnection {
            peer_id: hex::encode(self.remote.0),
            remote_addr: addr,
        }
    }

    /// Bring up the unreliable datagram lane (ADR-0042 c): open the
    /// gated connection seam, start the inbound datagram reader, then
    /// advertise capability to the peer over the signaling DM channel.
    ///
    /// Ordering guarantee: the reader is consuming before our advert can
    /// reach the peer, and the peer only sends datagrams after proving
    /// the session (nonce echo) — so no audio datagram can arrive
    /// before a reader exists. Any failure here is non-fatal by design:
    /// audio keeps the reliable lane (the ADR-0042 fallback) and the
    /// caller logs.
    ///
    /// `claimed` is the machine this session claimed its lanes for.
    async fn setup_datagram_lane(
        &self,
        claimed: Option<crate::identity::MachineId>,
    ) -> Result<(), LinkTransportError> {
        let conn = self
            .agent
            .open_peer_datagram_lane_for_call(&self.remote)
            .await
            .map_err(|e| LinkTransportError::IoError(format!("datagram lane gate/open: {e}")))?;
        // The peer's transport parameters must actually enable datagram
        // frames; otherwise every send would fail (send-side gate).
        if conn.inner().max_datagram_size().is_none() {
            return Err(LinkTransportError::IoError(
                "peer did not enable QUIC datagrams".to_owned(),
            ));
        }

        let mut lane_guard = self.datagram.lock().await;
        if lane_guard.is_some() {
            return Ok(()); // already up (start is idempotent)
        }

        // Resolve the gate-cleared machine for the advert binding check. A
        // changed binding here can only fail-safe — adverts stop matching and
        // audio stays reliable. It must also be the claimed machine: only
        // that claim keeps a second session from reading the same datagrams.
        let machine = self
            .remote_machine()
            .await
            .filter(|machine| Some(*machine) == claimed)
            .ok_or_else(|| {
                LinkTransportError::IoError(
                    "remote binding changed during lane setup — datagram lane not started"
                        .to_owned(),
                )
            })?;
        let our_nonce = hex::encode(rand::random::<[u8; 16]>());
        *self
            .datagram_session
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(DatagramSession {
            machine,
            our_nonce: our_nonce.clone(),
        });

        // Inbound reader — consumes application datagrams via
        // `LinkConn::recv_datagrams` on this connection. Each datagram must
        // decode as one AudioDatagram frame (the lane's payload contract —
        // identical to the reliable Audio lane's, so the mandatory jitter
        // buffer consumes both); anything else is foreign traffic and is
        // dropped, never surfaced. Because ant-quic 0.31's `recv_datagrams`
        // subscription sender stays registered until dropped, the loop selects
        // against `conn.inner().closed()` so connection close exits promptly,
        // drops the subscription, and clears `capable_flag` — keeping the
        // Codex P1-3 reliable fallback live.
        //
        // Session binding (ADR-0042 addendum): datagrams are consumed
        // ONLY while this gate-cleared session is open — the reader is
        // spawned after `Agent::open_peer_datagram_lane` cleared the
        // identity + connect-ACL gates for this specific remote, and is
        // aborted by `stop()` (call teardown). QUIC authenticates the
        // machine, so datagrams are bound to the gate-resolved
        // (remote AgentId → MachineId) session; per-agent attribution
        // inside a multi-agent machine is impossible at this layer (the
        // wire format carries no sender field) — parity with the
        // reliable stream path, which also has no per-stream sender
        // discriminator. ACCEPTED v1 TRUST BOUNDARY (Codex r2): the
        // `SessionConflict` rule (one audio session per peer machine, so
        // per connection) bounds the datagram injection surface
        // to a co-located agent on the SAME machine under the SAME
        // daemon custody — i.e. an actor already inside the daemon's
        // process trust domain, identical to every other DM/stream
        // control path. A per-datagram wire discriminator and a
        // connection-level dispatcher are recorded follow-ups (upstream
        // saorsa-webrtc wire v2), deliberately not built in v1.
        // Revocation mid-call does NOT tear the reader down: no cheap
        // revocation hook exists, and accepted byte-streams
        // behave identically (gates run at open/accept time only).
        //
        // Replay stance (v1): in-call duplicates/replays are absorbed by
        // the mandatory jitter buffer's sequence dedupe (upstream
        // `duplicates_dropped` / `late_dropped`); a stopped session's
        // reader is aborted, so cross-call replay has no consumer on
        // this transport.
        //
        // Rate limit: a per-connection byte ceiling (see
        // [`DATAGRAM_BYTE_RATE`]) bounds a flood to burst + rate — the
        // excess is dropped and counted here, never queued. Invalid
        // (undecodable) datagrams are counted and their warns throttled
        // (first + every 100th) so garbage cannot also spam the log.
        let inbound_queue = self.inbound_queue.clone();
        let peer_conn = self.peer_connection();
        let frames_received = Arc::clone(&self.datagram_frames_received);
        let rate_dropped = Arc::clone(&self.datagram_rate_limited);
        let capable_flag = Arc::clone(&self.peer_datagram_capable);
        let conn = Arc::new(conn);
        let link_conn = Arc::clone(&conn);
        let reader = tokio::spawn(async move {
            drive_datagram_reader(
                link_conn.recv_datagrams(),
                link_conn.inner().closed(),
                inbound_queue,
                peer_conn,
                frames_received,
                rate_dropped,
                capable_flag,
            )
            .await;
        });

        // Advert listener — watches the DM fan-out for the peer's
        // capability advert. Codex review P1-1: `DirectMessage.sender`
        // is self-asserted, so an advert only counts when the
        // QUIC-authenticated `machine_id` matches the gate-resolved
        // machine of this session, the AgentId→MachineId binding is
        // verified, trust is `Accept` (mirroring the stream gates —
        // `AcceptWithFlag` denies), AND the frame carries this session's
        // challenge-response: the peer proves liveness on THIS call by
        // echoing our per-start nonce. A spoofed sender id, a stale
        // replay, or a cross-call advert cannot produce the echo.
        //
        // Wire shape (additive, serde-defaulted on the same signaling
        // prefix): initial `{"type","datagram","challenge"}`, ack
        // `{"type","datagram","response"}`. Old peers send neither and
        // never flip the lane.
        let mut direct = self.agent.subscribe_direct();
        let remote = self.remote;
        let capable = Arc::clone(&self.peer_datagram_capable);
        let session_state = Arc::clone(&self.datagram_session);
        let agent = Arc::clone(&self.agent);
        let advert_listener = tokio::spawn(async move {
            while let Some(msg) = direct.recv().await {
                if msg.sender != remote {
                    continue;
                }
                let Some(body) = msg.payload.strip_prefix(VOICE_SIGNALING_DM_PREFIX) else {
                    continue;
                };
                let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
                    continue;
                };
                if value.get("type").and_then(serde_json::Value::as_str)
                    != Some(DATAGRAM_ADVERT_TYPE)
                {
                    continue;
                }
                if value.get("datagram").and_then(serde_json::Value::as_bool) != Some(true) {
                    continue; // missing-field default: not a capability
                }
                // Copy the session facts out and release the guard — a
                // std MutexGuard must never live across the await below.
                let (session_machine, our_nonce) = {
                    let state = session_state.lock().unwrap_or_else(|p| p.into_inner());
                    let Some(session) = state.as_ref() else {
                        continue; // no live session — lane torn down
                    };
                    (session.machine, session.our_nonce.clone())
                };
                // Authenticated binding (P1-1): right machine, verified
                // binding, trust Accept.
                if msg.machine_id != session_machine
                    || !msg.verified
                    || !matches!(
                        msg.trust_decision,
                        Some(crate::trust::TrustDecision::Accept)
                    )
                {
                    tracing::warn!(
                        target: "voice",
                        machine = %hex::encode(msg.machine_id.as_bytes()),
                        "unauthenticated datagram advert rejected (machine/verified/trust mismatch)"
                    );
                    continue;
                }
                // Challenge-response (P1-1): only an echo of OUR fresh
                // nonce flips the lane.
                let response = value
                    .get("response")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                if response.as_deref() == Some(our_nonce.as_str()) {
                    if !capable.swap(true, Ordering::SeqCst) {
                        tracing::info!(
                            target: "voice",
                            "peer proved the datagram lane session (nonce echo); Audio sends switch to datagrams"
                        );
                    }
                    // Keep listening: exiting here would DROP this
                    // receiver from the DM registry, and the peer —
                    // which may still be re-sending its initial on the
                    // retry cadence — would never get its ack (the
                    // sequential-startup deadlock). stop()/Drop owns
                    // this task's lifetime. Repeat echoes are idempotent
                    // (swap logs once).
                    continue;
                }
                // A peer initial (challenge, no valid response): ack it
                // EVERY time. Acks are idempotent and never generate a
                // reply (no loop), and a peer whose earlier ack raced its
                // own subscription needs the re-send — deduping here
                // would recreate the one-shot startup regression. Never
                // flip our own lane on a peer initial.
                if let Some(challenge) = value.get("challenge").and_then(serde_json::Value::as_str)
                {
                    let _ = send_advert_frame(
                        &agent,
                        &remote,
                        serde_json::json!({
                            "type": DATAGRAM_ADVERT_TYPE,
                            "datagram": true,
                            "response": challenge,
                        }),
                    )
                    .await;
                }
            }
        });

        // Advertise our capability — the session initial with our fresh
        // challenge, re-sent every 2 s for up to 20 s until answered
        // (the peer's subscriber only sees future messages; one-shot
        // negotiation silently timed out under sequential startup).
        let agent_for_retry = Arc::clone(&self.agent);
        let remote_for_retry = self.remote;
        let capable_for_retry = Arc::clone(&self.peer_datagram_capable);
        let initial = serde_json::json!({
            "type": DATAGRAM_ADVERT_TYPE,
            "datagram": true,
            "challenge": our_nonce,
        });
        let advert_retry = tokio::spawn(async move {
            for _ in 0..ADVERT_RETRY_ATTEMPTS {
                if capable_for_retry.load(Ordering::SeqCst) {
                    return; // answered — stop sending
                }
                // Bound each send: a stalled DM backoff must not stall
                // the retry cadence (the attempt is abandoned, not
                // awaited).
                let _ = tokio::time::timeout(
                    ADVERT_RETRY_INTERVAL,
                    send_advert_frame(&agent_for_retry, &remote_for_retry, initial.clone()),
                )
                .await;
                tokio::time::sleep(ADVERT_RETRY_INTERVAL).await;
            }
        });

        *lane_guard = Some(DatagramLane {
            conn,
            reader,
            advert_listener,
            advert_retry,
        });
        Ok(())
    }

    /// Reliable path: one ordered `WebRtcV1` stream per
    /// `(direction, StreamType)` lane, `u32-BE length ‖ payload` frames.
    ///
    /// # Delivery contract: AT-LEAST-ONCE (issue #277)
    ///
    /// A frame this method reports `Ok` for is retained in a bounded
    /// per-lane window and REPLAYED on a fresh stream if the stream that
    /// carried it dies first. Two consequences callers must handle:
    ///
    /// - **Duplicates are possible.** Retirement is by window, not by
    ///   acknowledgement, so a replay re-sends frames the peer had
    ///   already received. Audio is safe:
    ///   `saorsa_webrtc_core::jitter::JitterBuffer::push` drops a repeat
    ///   of a buffered sequence (`duplicates_dropped`) and a repeat of an
    ///   already-played one (`late_dropped`), both keyed on
    ///   `AudioDatagram.seq`. **Data-lane payloads are opaque to x0x, so
    ///   Data callers own their own idempotency.**
    /// - **Order is not guaranteed across a stream boundary.** Replayed
    ///   frames ride a different QUIC stream from the frames queued after
    ///   them, and the two streams have no ordering relation. Order
    ///   within a single stream is unchanged (QUIC-ordered).
    ///
    /// This replaces silent loss: eviction used to `remove()` the lane,
    /// and dropping an unfinished `HighLevelSendStream` RESETS it,
    /// discarding bytes belonging to frames earlier calls had already
    /// been told were sent.
    ///
    /// Video and screen lanes are the exception: they are never replayed.
    /// After an `Err` there, continue from the next keyframe (see
    /// [`OutboundLane::send`]).
    ///
    /// Retention is bounded by [`LANE_REPLAY_MAX_FRAMES`] /
    /// [`LANE_REPLAY_MAX_BYTES`] per lane; past that the oldest frames
    /// age out of the window (see [`LANE_REPLAY_MAX_FRAMES`]).
    ///
    /// # Reopen backoff
    ///
    /// A peer with no media session resets every stream we open. After the
    /// first replacement fails too, the lane opens no stream for
    /// [`REOPEN_BACKOFF_MIN`], doubling to [`REOPEN_BACKOFF_MAX`], until a
    /// stream stays writable for [`LANE_STEADY_AFTER`]. Sends in that time
    /// return a retryable `Err` and their frame is not kept.
    async fn send_reliable(
        &self,
        stream_type: StreamType,
        data: &[u8],
    ) -> Result<(), LinkTransportError> {
        let len = u32::try_from(data.len())
            .ok()
            .filter(|l| *l > 0 && *l <= max_frame_bytes(stream_type))
            .ok_or_else(|| {
                LinkTransportError::SendError(format!("frame length {} out of range", data.len()))
            })?;
        // One buffer per frame: the exact bytes a replay re-writes.
        let mut framed = Vec::with_capacity(4 + data.len());
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(data);
        let frame: ReplayFrame = Arc::from(framed.into_boxed_slice());

        let mut lanes = self.lanes.lock().await;
        lanes
            .entry(stream_type.as_u8())
            .or_insert_with(OutboundLane::new)
            .send(
                frame,
                FrameKind::of(stream_type, data),
                &self.replay_frames_resent,
                self.write_progress.as_deref(),
                || self.open_lane_stream(stream_type),
            )
            .await
    }

    /// Open one `WebRtcV1` stream and write its [`StreamType`] prefix.
    ///
    /// `Ok(None)` means the stream opened but its prefix write failed or
    /// stalled — it is useless and must not be cached, and the caller
    /// decides whether to retry the open.
    async fn open_lane_stream(
        &self,
        stream_type: StreamType,
    ) -> Result<Option<LaneStream>, LinkTransportError> {
        let mut stream = self
            .agent
            .open_peer_stream(&self.remote, StreamProtocol::WebRtcV1)
            .await
            .map_err(|e| LinkTransportError::SendError(format!("open WebRtcV1 lane: {e}")))?;
        // Fails only on a closed stream, which the prefix write reports.
        let _ = stream.send_mut().set_priority(lane_priority(stream_type));
        match tokio::time::timeout(
            RELIABLE_WRITE_BOUND,
            stream.send_mut().write_all(&[stream_type.as_u8()]),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(
                    target: "voice",
                    error = %e,
                    "lane prefix write failed; reopening on the current connection"
                );
                return Ok(None);
            }
            Err(_) => {
                tracing::warn!(
                    target: "voice",
                    "lane prefix write exceeded bound; reopening on the current connection"
                );
                return Ok(None);
            }
        }
        let (send, recv) = stream.into_split();
        Ok(Some(tokio::io::join(recv, send)))
    }

    /// Datagram path (ADR-0042 c): one unreliable QUIC datagram per
    /// encoded audio frame — payload unchanged from the reliable lane's
    /// contract (`AudioDatagram`-encoded), so the receive-side jitter
    /// buffer consumes both lanes identically. Loss costs a frame, never
    /// head-of-line blocking.
    async fn send_audio_datagram(&self, data: &[u8]) -> Result<(), LinkTransportError> {
        if data.len() > MAX_DATAGRAM_PAYLOAD {
            return Err(LinkTransportError::SendError(format!(
                "audio datagram length {} exceeds {MAX_DATAGRAM_PAYLOAD}",
                data.len()
            )));
        }
        // Take the send result under the lock, then release the guard
        // before any fallback await (a held tokio guard across the
        // reliable path would serialize the two lanes needlessly).
        let guard = self.datagram.lock().await;
        let outcome = guard
            .as_ref()
            .map(|lane| lane.conn.send_datagram(Bytes::copy_from_slice(data)));
        drop(guard);
        match outcome {
            Some(Ok(())) => {
                self.datagram_frames_sent.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Some(Err(e)) => {
                // P1-3: the negotiated connection is dead (closed or
                // replaced). Clear capability so subsequent sends take
                // the reliable path immediately, and deliver THIS frame
                // reliably — connection churn must degrade the lane,
                // never kill the call.
                self.peer_datagram_capable.store(false, Ordering::SeqCst);
                tracing::warn!(
                    target: "voice",
                    error = %e,
                    "audio datagram send failed; lane falls back to the reliable stream"
                );
                self.send_reliable(StreamType::Audio, data).await
            }
            // Peer advertised but the local lane never opened (gate/open
            // failed at start): reliable fallback rather than a hard
            // error — the caller's audio must still flow.
            None => self.send_reliable(StreamType::Audio, data).await,
        }
    }
}

impl Drop for X0xLinkTransport {
    fn drop(&mut self) {
        // Best-effort leak guard (Codex review P2): `stop()` is the clean,
        // awaited teardown; `Drop` cannot await, so abort what is abortable
        // without blocking. A contended lock means a task is mid-operation —
        // the runtime finishes it and the channel-close then ends its loop.
        // Dropping `claim` frees this transport's lanes.
        if let Ok(mut guard) = self.datagram.try_lock() {
            if let Some(lane) = guard.take() {
                lane.reader.abort();
                lane.advert_listener.abort();
                lane.advert_retry.abort();
            }
        }
        *self
            .datagram_session
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
    }
}

pub(super) fn placeholder_addr() -> SocketAddr {
    // x0x addresses peers by identity; the socket address in
    // `PeerConnection` is informational only for this transport.
    SocketAddr::from(([127, 0, 0, 1], 0))
}

/// Send one x0x datagram-lane advert frame (`initial` or `ack`) on the
/// voice signaling DM channel. Pure transport — all session logic lives
/// in the listener.
async fn send_advert_frame(
    agent: &Arc<Agent>,
    remote: &AgentId,
    mut frame: serde_json::Value,
) -> Result<(), String> {
    // Unique per-send id (additive, serde-defaulted, ignored by
    // receivers): the DM layer dedupes identical payloads, so retrying
    // an unchanged frame is silently swallowed — the sequential-startup
    // regression traced to exactly this.
    frame["id"] = serde_json::Value::String(hex::encode(rand::random::<u32>().to_be_bytes()));
    let mut payload = VOICE_SIGNALING_DM_PREFIX.to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&frame).map_err(|e| e.to_string())?);
    // Bound the send: the DM machinery can park a send on its
    // ack/backoff window for a long time, and an unbounded await would
    // stall the CALLER — for the listener that means inbound advert
    // frames queue (and evict) behind a stuck ack, which is exactly the
    // sequential-startup deadlock this bounds away. A timed-out attempt
    // is abandoned; the peer's retry cadence re-covers it.
    // Gossip-first (#2187): ADVERT_SEND_BOUND (5 s) is shorter than the 8 s
    // raw receive-ACK wait of the default config, so raw-first could starve
    // the gossip fallback on a stuck direct connection. This keeps the
    // pre-#2187 path for this bounded control message.
    // The last-resort raw send to an inbox-less peer is also kept ACK-free:
    // waiting up to 8 s for a receive ACK would overrun the 5 s bound, and
    // pre-#2187 this send was fire-and-forget by design (the advert cadence
    // retries it).
    let config = crate::dm::DmSendConfig {
        prefer_raw_quic_if_connected: false,
        raw_quic_receive_ack_timeout: None,
        ..crate::dm::DmSendConfig::default()
    };
    match tokio::time::timeout(
        ADVERT_SEND_BOUND,
        agent.send_direct_with_config(remote, payload, config),
    )
    .await
    {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("advert send exceeded bound; abandoned".to_owned()),
    }
}

#[async_trait]
impl LinkTransport for X0xLinkTransport {
    async fn start(&mut self) -> Result<(), LinkTransportError> {
        self.start_lane().await.map_err(|error| match error {
            VoiceLaneError::SessionConflict => {
                LinkTransportError::SessionConflict(error.to_string())
            }
            setup @ VoiceLaneError::Setup(_) => LinkTransportError::IoError(setup.to_string()),
        })
    }

    async fn stop(&mut self) -> Result<(), LinkTransportError> {
        self.running.store(false, Ordering::SeqCst);
        if let Some(claim) = self.claim.lock().await.take() {
            claim.release().await;
        }
        if let Some(lane) = self.datagram.lock().await.take() {
            lane.reader.abort();
            lane.advert_listener.abort();
            lane.advert_retry.abort();
        }
        self.peer_datagram_capable.store(false, Ordering::SeqCst);
        // Finish each lane before dropping it. Dropping an unfinished
        // `HighLevelSendStream` RESETS it, which would discard the tail
        // of frames already reported `Ok` — the same silent loss #277
        // fixes on the eviction path. A finished stream keeps delivering
        // its buffered bytes.
        for (_, lane) in self.lanes.lock().await.drain() {
            if let Some(mut stream) = lane.stream {
                let _ = stream.io.writer_mut().finish();
            }
        }
        Ok(())
    }

    async fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    async fn local_addr(&self) -> Result<SocketAddr, LinkTransportError> {
        let network = self
            .agent
            .network()
            .ok_or(LinkTransportError::NotConnected)?;
        network
            .bound_addr()
            .await
            .ok_or(LinkTransportError::NotConnected)
    }

    async fn connect(&mut self, addr: SocketAddr) -> Result<PeerConnection, LinkTransportError> {
        if let Ok(mut hint) = self.remote_addr_hint.lock() {
            *hint = addr;
        }
        // Streams open lazily per lane in `send`; connection-level
        // reachability, identity, trust, and ACL are enforced there by
        // `Agent::open_peer_stream`.
        Ok(self.peer_connection())
    }

    async fn accept(&mut self) -> Result<Option<PeerConnection>, LinkTransportError> {
        Ok(self.accepted_peers.lock().await.recv().await)
    }

    async fn send(
        &self,
        _peer: &PeerConnection,
        stream_type: StreamType,
        data: &[u8],
    ) -> Result<(), LinkTransportError> {
        if !self.lane_types.contains(&stream_type) {
            return Err(LinkTransportError::InvalidStreamType(stream_type.as_u8()));
        }
        // ADR-0042 (c): encoded audio rides unreliable datagrams once
        // BOTH ends advertised the lane; everything else (and audio
        // before/without the advert exchange) keeps the reliable stream.
        if stream_type == StreamType::Audio
            && self.audio_lane == AudioLaneMode::Datagram
            && self.peer_datagram_capable()
        {
            return self.send_audio_datagram(data).await;
        }
        self.send_reliable(stream_type, data).await
    }

    async fn receive(&self) -> Result<(PeerConnection, StreamType, Vec<u8>), LinkTransportError> {
        let frame = self
            .inbound
            .lock()
            .await
            .recv()
            .await
            .ok_or(LinkTransportError::NotConnected)?;
        Ok((frame.peer, frame.stream_type, frame.data))
    }

    fn default_peer(&self) -> Result<PeerConnection, LinkTransportError> {
        Ok(self.peer_connection())
    }
}

/// Drain inbound application datagrams until the stream ends or `closed`
/// resolves, then drop the stream (deregistering the `DatagramMux` subscriber)
/// and clear `capable_flag` so audio falls back to the reliable lane.
async fn drive_datagram_reader<S, C>(
    mut datagrams: S,
    closed: C,
    inbound_queue: InboundQueue,
    peer_conn: PeerConnection,
    frames_received: Arc<AtomicU64>,
    rate_dropped: Arc<AtomicU64>,
    capable_flag: Arc<AtomicBool>,
) where
    S: futures::Stream<Item = Bytes> + Unpin,
    C: std::future::Future,
{
    let mut bucket = DATAGRAM_BYTE_BURST;
    let mut invalid = 0u64;
    let mut over_rate = 0u64;
    let mut last_refill = std::time::Instant::now();
    tokio::pin!(closed);
    loop {
        let bytes = tokio::select! {
            biased;
            _ = &mut closed => break,
            item = datagrams.next() => match item {
                Some(bytes) => bytes,
                None => break,
            },
        };
        let now = std::time::Instant::now();
        let elapsed_ms =
            u64::try_from(now.duration_since(last_refill).as_millis()).unwrap_or(u64::MAX);
        last_refill = now;
        bucket = (bucket + elapsed_ms * DATAGRAM_BYTE_RATE / 1000).min(DATAGRAM_BYTE_BURST);
        let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if len_u64 > bucket {
            rate_dropped.fetch_add(1, Ordering::Relaxed);
            over_rate += 1;
            if over_rate == 1 || over_rate.is_multiple_of(100) {
                tracing::warn!(
                    target: "voice",
                    len = bytes.len(),
                    total_over_rate = over_rate,
                    "datagram exceeded per-connection byte ceiling; dropped (log throttled)"
                );
            }
            continue;
        }
        bucket -= len_u64;
        if AudioDatagram::decode(bytes.clone()).is_err() {
            invalid += 1;
            if invalid == 1 || invalid.is_multiple_of(100) {
                tracing::warn!(
                    target: "voice",
                    len = bytes.len(),
                    total_invalid = invalid,
                    "non-AudioDatagram datagram dropped on voice lane (log throttled)"
                );
            }
            continue;
        }
        frames_received.fetch_add(1, Ordering::Relaxed);
        if inbound_queue
            .push(peer_conn.clone(), StreamType::Audio, bytes.to_vec())
            .await
            .is_err()
        {
            break;
        }
    }
    drop(datagrams);
    capable_flag.store(false, Ordering::SeqCst);
    tracing::info!(
        target: "voice",
        "datagram reader exited (connection closed); audio falls back to the reliable lane"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::voice::VideoFrameHeader;

    #[test]
    fn webrtc_protocol_byte_is_pinned() {
        // 0x04 is wire surface shared with saorsa-webrtc deployments.
        assert_eq!(StreamProtocol::WebRtcV1.as_u8(), 0x04);
        assert_eq!(
            StreamProtocol::from_u8(0x04),
            Some(StreamProtocol::WebRtcV1)
        );
    }

    #[test]
    fn media_stream_types_do_not_collide_with_x0x_protocol_bytes() {
        // Inner StreamType bytes (0x20-0x24) must stay disjoint from the
        // outer x0x StreamProtocol range so a truncated prefix can never
        // alias between the two layers.
        for ty in [
            StreamType::Audio,
            StreamType::Video,
            StreamType::Screen,
            StreamType::RtcpFeedback,
            StreamType::Data,
        ] {
            assert!(StreamProtocol::from_u8(ty.as_u8()).is_none());
        }
    }

    /// One parsed advert frame: (datagram flag, challenge, response).
    /// The listener's decode contract as a pure function — missing
    /// fields default (the additive/serde-defaulted contract).
    fn parse_advert(body: &[u8]) -> Option<(bool, Option<String>, Option<String>)> {
        let value = serde_json::from_slice::<serde_json::Value>(body).ok()?;
        if value.get("type").and_then(serde_json::Value::as_str) != Some(DATAGRAM_ADVERT_TYPE) {
            return None;
        }
        let flag = value.get("datagram").and_then(serde_json::Value::as_bool)?;
        let field = |name: &str| {
            value
                .get(name)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        Some((flag, field("challenge"), field("response")))
    }

    #[test]
    fn datagram_advert_round_trips_and_defaults_to_not_capable() {
        // Session initial: capability + challenge, no response.
        let initial = serde_json::to_vec(&serde_json::json!({
            "type": DATAGRAM_ADVERT_TYPE,
            "datagram": true,
            "challenge": "cafebabe",
        }))
        .expect("static JSON encodes");
        assert_eq!(
            parse_advert(&initial),
            Some((true, Some("cafebabe".to_owned()), None))
        );
        // Session ack: response echo, no challenge.
        let ack = serde_json::to_vec(&serde_json::json!({
            "type": DATAGRAM_ADVERT_TYPE,
            "datagram": true,
            "response": "deadbeef",
        }))
        .expect("static JSON encodes");
        assert_eq!(
            parse_advert(&ack),
            Some((true, None, Some("deadbeef".to_owned())))
        );
        // Explicit refusal.
        assert_eq!(
            parse_advert(br#"{"type":"x0x_datagram_cap","datagram":false}"#),
            Some((false, None, None))
        );
        // Additivity: a frame missing `datagram` entirely (a future or
        // older sender) is NOT an advert — missing fields default,
        // never over-advertise. Neither is an unknown tag.
        assert_eq!(parse_advert(br#"{"type":"x0x_datagram_cap"}"#), None);
        assert_eq!(parse_advert(br#"{"type":"capability_exchange"}"#), None);
    }

    /// Only an echo of OUR per-start nonce flips the lane — the pure
    /// core of the listener's challenge-response rule (P1-1): a frame
    /// with no response, a wrong response, or a replayed foreign
    /// response must all leave the lane capable = false.
    #[test]
    fn only_our_nonce_echo_flips_the_lane() {
        let our_nonce = "0123abcd";
        let flips = |challenge: Option<&str>, response: Option<&str>, our: &str| {
            response.is_some_and(|r| r == our) && challenge.is_none()
        };
        // Correct echo.
        assert!(flips(None, Some(our_nonce), our_nonce));
        // Wrong/replayed response.
        assert!(!flips(None, Some("stale-replay"), our_nonce));
        // Peer initial (challenge, no response) never flips our lane.
        assert!(!flips(Some("peer-challenge"), None, our_nonce));
    }

    #[test]
    fn datagram_advert_is_not_a_signaling_message() {
        // Old-peer interop: a pre-extension X0xSignaling fails
        // SignalingMessage decoding on the advert and DROPS it — the
        // advert must never decode as a real (e.g. legacy SDP) message
        // that could corrupt call state.
        let body = serde_json::to_vec(&serde_json::json!({
            "type": DATAGRAM_ADVERT_TYPE,
            "datagram": true,
            "challenge": "cafebabe",
        }))
        .expect("static JSON encodes");
        assert!(
            serde_json::from_slice::<saorsa_webrtc_core::signaling::SignalingMessage>(&body)
                .is_err()
        );
    }

    #[test]
    fn media_lane_bytes_are_pinned() {
        // `quic_bridge::stream_tags` numbers its lanes 0x21-0x25. Reading
        // that table here would send every lane to the wrong consumer.
        let pinned = [
            (0x20, StreamType::Audio),
            (0x21, StreamType::Video),
            (0x22, StreamType::Screen),
            (0x23, StreamType::RtcpFeedback),
            (0x24, StreamType::Data),
        ];
        assert_eq!(pinned.map(|(_, lane)| lane), ALL_LANES);
        for byte in 0..=u8::MAX {
            let lane = pinned.iter().find(|(b, _)| *b == byte).map(|(_, l)| *l);
            assert_eq!(StreamType::try_from_u8(byte), lane, "{byte:#04x}");
            if let Some(lane) = lane {
                assert_eq!(lane.as_u8(), byte);
            }
        }
    }

    #[test]
    fn audio_and_feedback_outrank_video() {
        for urgent in [StreamType::Audio, StreamType::RtcpFeedback] {
            for bulk in [StreamType::Video, StreamType::Screen] {
                assert!(lane_priority(urgent) > lane_priority(bulk));
            }
        }
    }

    // === Replay buffer (issue #277) ===

    // === Replay window (issue #277) ===

    fn rframe(tag: u8) -> ReplayFrame {
        Arc::from(vec![tag; 8].into_boxed_slice())
    }

    fn tags(queue: &std::collections::VecDeque<ReplayFrame>) -> Vec<u8> {
        queue.iter().map(|f| f[0]).collect()
    }

    fn window_of(n: usize) -> (std::collections::VecDeque<ReplayFrame>, usize) {
        let mut w = std::collections::VecDeque::new();
        let mut b = 0usize;
        for i in 0..n {
            push_bounded(&mut w, &mut b, rframe((i % 251) as u8));
        }
        (w, b)
    }

    #[test]
    fn salvaged_frames_are_replayed_ahead_of_the_queue_in_order() {
        // WHY: this is the #277 fix in one assertion. Frames a previous
        // call already reported `Ok` for are still buffered in the stream
        // being evicted; dropping that stream RESETS it and destroys
        // them. They must come back — ahead of whatever is queued (they
        // were written first) and in their original order.
        let salvaged: std::collections::VecDeque<ReplayFrame> =
            [rframe(1), rframe(2), rframe(3)].into_iter().collect();
        let mut queue: std::collections::VecDeque<ReplayFrame> =
            [rframe(10), rframe(11)].into_iter().collect();

        let resent = requeue_salvaged(salvaged, &mut queue);

        assert_eq!(resent, 3, "every salvaged frame must be counted");
        assert_eq!(
            tags(&queue),
            vec![1, 2, 3, 10, 11],
            "salvaged frames must precede queued ones and keep their order"
        );
    }

    #[test]
    fn salvage_of_an_empty_lane_is_a_no_op() {
        // WHY: a lane evicted before it ever wrote a frame has nothing at
        // risk; it must not perturb the queue or inflate the counter.
        let mut queue: std::collections::VecDeque<ReplayFrame> = [rframe(10)].into_iter().collect();

        let resent = requeue_salvaged(std::collections::VecDeque::new(), &mut queue);

        assert_eq!(resent, 0);
        assert_eq!(tags(&queue), vec![10]);
    }

    const FRAME_PERIOD: std::time::Duration = std::time::Duration::from_millis(20);

    /// Peer side of a lane. Dropping `streams` resets every open stream.
    #[derive(Default)]
    struct FakePeer {
        streams: std::sync::Mutex<Vec<tokio::io::DuplexStream>>,
        opened_at: std::sync::Mutex<Vec<Instant>>,
        resent: AtomicU64,
    }

    impl FakePeer {
        async fn send(
            &self,
            lane: &mut OutboundLane<tokio::io::DuplexStream>,
            tag: u8,
        ) -> Result<(), LinkTransportError> {
            self.send_kind(lane, tag, FrameKind::Independent).await
        }

        async fn send_kind(
            &self,
            lane: &mut OutboundLane<tokio::io::DuplexStream>,
            tag: u8,
            kind: FrameKind,
        ) -> Result<(), LinkTransportError> {
            lane.send(rframe(tag), kind, &self.resent, None, || async {
                let (ours, theirs) = tokio::io::duplex(64 * 1024);
                self.streams.lock().expect("streams").push(theirs);
                self.opened_at.lock().expect("opens").push(Instant::now());
                Ok(Some(ours))
            })
            .await
        }

        fn reset(&self) {
            self.streams.lock().expect("streams").clear();
        }

        fn opens(&self) -> usize {
            self.opened_at.lock().expect("opens").len()
        }

        async fn received(&self) -> Vec<u8> {
            let mut stream = self.streams.lock().expect("streams").pop().expect("open");
            let mut buf = vec![0u8; 64 * 1024];
            let n = stream.read(&mut buf).await.expect("read");
            self.streams.lock().expect("streams").push(stream);
            buf[..n].chunks(8).map(|frame| frame[0]).collect()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_resets_honor_the_reopen_backoff() {
        let peer = FakePeer::default();
        let mut lane = OutboundLane::new();
        let mut refused = 0;
        for _ in 0..500 {
            if peer.send(&mut lane, 1).await.is_err() {
                refused += 1;
            }
            peer.reset();
            tokio::time::advance(FRAME_PERIOD).await;
            assert!(lane.salvaged.len() <= LANE_REPLAY_MAX_FRAMES);
        }

        let opened_at = peer.opened_at.lock().expect("opens").clone();
        let gaps: Vec<_> = opened_at.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(
            gaps[1..].iter().all(|gap| *gap >= REOPEN_BACKOFF_MIN),
            "only the first replacement is immediate: {gaps:?}"
        );
        assert!(gaps[3..].iter().all(|gap| *gap >= REOPEN_BACKOFF_MAX));
        assert_eq!(opened_at.len(), 8, "10 s of audio: {gaps:?}");
        assert_eq!(refused, 500 - 8, "a frame with no stream is an error");
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_keeps_accepted_frames_and_clears_after_a_steady_stream() {
        let peer = FakePeer::default();
        let mut lane = OutboundLane::new();
        peer.send(&mut lane, 1).await.expect("first stream");
        peer.reset();
        peer.send(&mut lane, 2).await.expect("immediate reopen");
        peer.reset();
        peer.send(&mut lane, 3).await.expect_err("backing off");
        assert_eq!(peer.opens(), 2);

        tokio::time::advance(REOPEN_BACKOFF_MIN).await;
        peer.send(&mut lane, 4).await.expect("backoff elapsed");
        assert_eq!(
            peer.received().await,
            vec![1, 2, 4],
            "accepted frames replay in order; the refused one is the caller's"
        );

        tokio::time::advance(LANE_STEADY_AFTER).await;
        peer.send(&mut lane, 5).await.expect("steady stream");
        peer.reset();
        peer.send(&mut lane, 6)
            .await
            .expect("a steady stream clears the backoff");
        assert_eq!(peer.opens(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn a_video_stream_always_starts_at_a_keyframe() {
        let peer = FakePeer::default();
        let mut lane = OutboundLane::new();
        let (key, delta) = (FrameKind::Keyframe, FrameKind::Delta);
        peer.send_kind(&mut lane, 1, delta)
            .await
            .expect_err("no stream to continue");
        assert_eq!(peer.opens(), 0);
        peer.send_kind(&mut lane, 2, key).await.expect("keyframe");
        peer.send_kind(&mut lane, 3, delta).await.expect("delta");

        peer.reset();
        peer.send_kind(&mut lane, 4, delta)
            .await
            .expect_err("the stream it continued is gone");
        peer.send_kind(&mut lane, 5, delta)
            .await
            .expect_err("still between keyframes");
        peer.send_kind(&mut lane, 6, key).await.expect("keyframe");
        assert_eq!(peer.received().await, vec![6], "nothing is replayed");
        assert_eq!(peer.resent.load(Ordering::Relaxed), 0);

        let mut lane = OutboundLane::new();
        peer.send_kind(&mut lane, 7, key).await.expect("keyframe");
        peer.reset();
        peer.send_kind(&mut lane, 8, key)
            .await
            .expect("a keyframe replaces a failed stream at once");
        assert_eq!(peer.received().await, vec![8]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_large_frame_is_not_a_dead_lane() {
        let (ours, mut theirs) = tokio::io::duplex(WRITE_CHUNK);
        let mut stream = OutboundStream::new(ours);
        let frame: ReplayFrame = Arc::from(vec![7u8; 10 * WRITE_CHUNK]);
        let mut queue = VecDeque::from([frame]);
        let peer = async {
            let mut chunk = vec![0u8; WRITE_CHUNK];
            for _ in 0..10 {
                tokio::time::sleep(RELIABLE_WRITE_BOUND / 2).await;
                theirs.read_exact(&mut chunk).await.expect("chunk");
            }
        };
        let (sent, ()) = tokio::join!(stream.write_queued(&mut queue, false, None), peer);
        sent.expect("slow progress is still progress");
        assert!(stream.window.is_empty());

        queue.push_back(Arc::from(vec![7u8; 2 * WRITE_CHUNK]));
        let stalled = stream.write_queued(&mut queue, false, None).await;
        assert!(stalled.is_err(), "a stalled peer is a dead lane");
    }

    #[tokio::test(start_paused = true)]
    async fn write_queued_reports_rising_offsets_and_resets_on_retry() {
        let progress = WriteProgress::new();
        let mut watcher = progress.restart();

        // Attempt 1 writes 2 chunks then fails when the peer drops the stream.
        let (ours1, mut theirs1) = tokio::io::duplex(WRITE_CHUNK / 2);
        let mut stream1 = OutboundStream::new(ours1);
        let frame: ReplayFrame = Arc::from(vec![9u8; 4 * WRITE_CHUNK]);
        let mut queue1 = VecDeque::from([Arc::clone(&frame)]);
        let peer1 = async {
            let mut buf = vec![0u8; WRITE_CHUNK];
            for step in 1..=2 {
                theirs1.read_exact(&mut buf).await.expect("chunk");
                watcher.wait_advance().await;
                assert_eq!(progress.furthest(), step * WRITE_CHUNK);
            }
            drop(theirs1);
        };
        let (res1, ()) = tokio::join!(
            stream1.write_queued(&mut queue1, false, Some(&progress)),
            peer1
        );
        assert!(res1.is_err(), "dropped peer fails attempt 1");
        assert_eq!(progress.furthest(), 2 * WRITE_CHUNK);

        // Attempt 2 starts from offset 0: chunks 1..=2 do not exceed furthest
        // (2 * WRITE_CHUNK) and must not wake the watcher; chunks 3..=4 do.
        let (ours2, mut theirs2) = tokio::io::duplex(WRITE_CHUNK / 2);
        let mut stream2 = OutboundStream::new(ours2);
        let mut queue2 = VecDeque::from([frame]);
        let peer2 = async {
            let mut buf = vec![0u8; WRITE_CHUNK];
            for _ in 0..2 {
                theirs2.read_exact(&mut buf).await.expect("replayed chunk");
            }
            assert!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    watcher.wait_advance(),
                )
                .await
                .is_err(),
                "retry chunks at or below furthest offset must not count as progress"
            );
            assert_eq!(progress.furthest(), 2 * WRITE_CHUNK);

            for step in 3..=4 {
                theirs2.read_exact(&mut buf).await.expect("new chunk");
                watcher.wait_advance().await;
                assert_eq!(progress.furthest(), step * WRITE_CHUNK);
            }
        };
        let (res2, ()) = tokio::join!(
            stream2.write_queued(&mut queue2, false, Some(&progress)),
            peer2
        );
        res2.expect("attempt 2 completes");
        assert_eq!(progress.furthest(), 4 * WRITE_CHUNK);

        // Restart clears furthest and yields a fresh watcher with no stale wake.
        let mut next_watcher = progress.restart();
        assert_eq!(progress.furthest(), 0);
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                next_watcher.wait_advance(),
            )
            .await
            .is_err(),
            "restart must not leave a stale notification"
        );
    }

    #[test]
    fn frame_kind_follows_the_lane_and_the_header() {
        let frame = |keyframe| {
            VideoFrameHeader {
                keyframe,
                seq: 1,
                timestamp_ms: 0,
            }
            .encode(b"picture")
        };
        for lane in [StreamType::Video, StreamType::Screen] {
            assert_eq!(FrameKind::of(lane, &frame(true)), FrameKind::Keyframe);
            assert_eq!(FrameKind::of(lane, &frame(false)), FrameKind::Delta);
            assert_eq!(FrameKind::of(lane, b"no header"), FrameKind::Delta);
        }
        assert_eq!(
            FrameKind::of(StreamType::Data, &frame(true)),
            FrameKind::Independent
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failed_reopens_back_off() {
        let mut lane = OutboundLane::<tokio::io::DuplexStream>::new();
        let opens = AtomicU64::new(0);
        for _ in 0..25 {
            let sent = lane
                .send(
                    rframe(1),
                    FrameKind::Independent,
                    &AtomicU64::new(0),
                    None,
                    || async {
                        opens.fetch_add(1, Ordering::Relaxed);
                        Ok(None)
                    },
                )
                .await;
            assert!(sent.is_err());
            tokio::time::advance(FRAME_PERIOD).await;
        }
        assert_eq!(opens.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn replay_window_is_bounded_on_a_long_call() {
        // WHY: retaining every frame written would grow for the life of a
        // call — a memory leak on a lane that runs for hours. The window
        // is a fixed-size ring, and THAT is the memory guarantee.
        let (window, bytes) = window_of(LANE_REPLAY_MAX_FRAMES * 4);

        assert_eq!(
            window.len(),
            LANE_REPLAY_MAX_FRAMES,
            "the window must stop growing at its frame bound"
        );
        assert!(
            bytes <= LANE_REPLAY_MAX_BYTES,
            "retained bytes {bytes} exceeded the bound {LANE_REPLAY_MAX_BYTES}"
        );
        assert_eq!(
            bytes,
            window.iter().map(|f| f.len()).sum::<usize>(),
            "the byte tally must track the ring, or the bound drifts"
        );
    }

    #[test]
    fn replay_window_ages_out_the_oldest_frames_first() {
        // WHY: on a lane that has outrun its window the newest frames are
        // the ones still worth re-sending; an old audio frame would be
        // dropped by the receiver's jitter buffer as late anyway.
        let mut window = std::collections::VecDeque::new();
        let mut bytes = 0usize;
        for i in 0..=LANE_REPLAY_MAX_FRAMES {
            push_bounded(
                &mut window,
                &mut bytes,
                rframe(u8::try_from(i % 251).unwrap()),
            );
        }

        assert_eq!(window.len(), LANE_REPLAY_MAX_FRAMES);
        assert_eq!(
            window.front().map(|f| f[0]),
            Some(1),
            "frame 0 must be the one aged out, not a newer frame"
        );
    }

    #[test]
    fn replay_window_bounded_by_bytes_for_large_frames() {
        // WHY: the Data lane carries few but large frames, so a frame
        // count alone would not bound memory.
        let big: ReplayFrame = Arc::from(vec![0u8; LANE_REPLAY_MAX_BYTES / 4].into_boxed_slice());
        let mut window = std::collections::VecDeque::new();
        let mut bytes = 0usize;
        for _ in 0..32 {
            push_bounded(&mut window, &mut bytes, Arc::clone(&big));
        }

        assert!(
            window.len() < LANE_REPLAY_MAX_FRAMES,
            "the byte bound must bind before the frame bound for large frames"
        );
        assert!(
            bytes <= LANE_REPLAY_MAX_BYTES,
            "retained bytes {bytes} exceeded the bound {LANE_REPLAY_MAX_BYTES}"
        );
    }

    #[test]
    fn a_frame_larger_than_the_byte_bound_is_still_retained() {
        // WHY: ageing out the only frame in the window would discard the
        // very frame we were asked to retain, and an unguarded trim loop
        // on an over-sized frame would spin forever.
        let huge: ReplayFrame = Arc::from(vec![0u8; LANE_REPLAY_MAX_BYTES * 2].into_boxed_slice());
        let mut window = std::collections::VecDeque::new();
        let mut bytes = 0usize;

        push_bounded(&mut window, &mut bytes, huge);

        assert_eq!(window.len(), 1, "the lone frame must survive the trim");
    }

    #[test]
    fn audio_duplicates_from_replay_are_deduped_by_the_jitter_buffer() {
        // WHY: the reliable lane is at-least-once, so replay CAN deliver
        // an Audio frame twice. That is only safe because the receiver's
        // jitter buffer drops a repeated `AudioDatagram.seq`. If a
        // dependency bump ever removed that dedup, at-least-once would
        // become a correctness bug for audio — this test fails first.
        use saorsa_webrtc_core::jitter::{JitterBuffer, JitterConfig, JitterEvent};

        let frame = |seq: u32| AudioDatagram {
            seq,
            timestamp_ms: u64::from(seq) * 20,
            flags: 0,
            payload: Bytes::from(vec![7u8; 40]),
        };
        let mut jb = JitterBuffer::new(JitterConfig::default());

        jb.push(frame(0));
        jb.push(frame(1));
        jb.push(frame(1)); // the replayed duplicate
        jb.push(frame(2));

        let mut delivered: Vec<u32> = Vec::new();
        for _ in 0..16 {
            for ev in jb.poll_ready() {
                if let JitterEvent::Frame(f) = ev {
                    delivered.push(f.seq);
                }
            }
        }

        let ones = delivered.iter().filter(|s| **s == 1).count();
        assert_eq!(
            ones, 1,
            "a replayed audio frame must be delivered once, got {ones} copies of seq 1"
        );
        assert!(
            jb.counters().duplicates_dropped >= 1,
            "the duplicate must be dropped by the jitter buffer's seq dedup"
        );
    }

    #[tokio::test]
    async fn datagram_reader_exits_and_clears_capable_flag_when_connection_closes() {
        // ant-quic 0.31's `LinkConn::recv_datagrams` keeps its mux sender alive
        // on connection close until the stream is dropped; simulate that with a
        // pending stream whose Drop sets a flag, and verify `closed` exits the
        // loop, drops the stream, and clears `capable_flag`.
        struct DropTracker {
            dropped: Arc<AtomicBool>,
        }
        impl Drop for DropTracker {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
            }
        }
        impl futures::Stream for DropTracker {
            type Item = Bytes;
            fn poll_next(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Self::Item>> {
                std::task::Poll::Pending
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let stream = DropTracker {
            dropped: Arc::clone(&dropped),
        };
        let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();
        let (inbound_queue, _inbound_rx) = InboundQueue::new();
        let peer_conn = PeerConnection {
            peer_id: "11".repeat(32),
            remote_addr: "127.0.0.1:0".parse().unwrap(),
        };
        let frames_received = Arc::new(AtomicU64::new(0));
        let rate_dropped = Arc::new(AtomicU64::new(0));
        let capable_flag = Arc::new(AtomicBool::new(true));

        let handle = tokio::spawn(drive_datagram_reader(
            stream,
            async move {
                let _ = close_rx.await;
            },
            inbound_queue,
            peer_conn,
            frames_received,
            rate_dropped,
            Arc::clone(&capable_flag),
        ));

        tokio::task::yield_now().await;
        assert!(capable_flag.load(Ordering::SeqCst));
        assert!(!dropped.load(Ordering::SeqCst));

        let _ = close_tx.send(());
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("reader must exit promptly on connection close")
            .expect("reader task must not panic");

        assert!(
            !capable_flag.load(Ordering::SeqCst),
            "capable_flag must be cleared on connection close"
        );
        assert!(
            dropped.load(Ordering::SeqCst),
            "datagram stream must be dropped on exit to deregister mux subscriber"
        );
    }

    fn test_peer() -> PeerConnection {
        PeerConnection {
            peer_id: "11".repeat(32),
            remote_addr: placeholder_addr(),
        }
    }

    fn framed(payload: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(payload.len())
            .expect("test payload fits u32")
            .to_be_bytes()
            .to_vec();
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn a_maximum_size_frame_fits_the_queue_budget() {
        // WHY: acquiring more permits than the semaphore holds never
        // completes, which would wedge the lane on a legal frame.
        assert!(INBOUND_QUEUE_BYTES >= MAX_FRAME_BYTES as usize);
    }

    #[tokio::test]
    async fn queued_bytes_are_bounded_and_released_on_receive() {
        let (queue, mut rx) = InboundQueue::new();
        let frame = vec![7u8; MAX_FRAME_BYTES as usize];
        for _ in 0..INBOUND_QUEUE_BYTES / frame.len() {
            queue
                .push(test_peer(), StreamType::Data, frame.clone())
                .await
                .expect("within the budget");
        }
        let blocked = queue.push(test_peer(), StreamType::Data, vec![8]);
        tokio::pin!(blocked);
        assert!(
            futures::poll!(blocked.as_mut()).is_pending(),
            "a full byte budget must apply backpressure"
        );

        drop(rx.recv().await.expect("queued frame"));
        blocked.await.expect("freed budget admits the frame");
        let mut last = None;
        while let Ok(frame) = rx.try_recv() {
            last = Some(frame.data);
        }
        assert_eq!(last, Some(vec![8]), "the waiting frame is not lost");
        assert_eq!(queue.budget.available_permits(), INBOUND_QUEUE_BYTES);
    }

    #[tokio::test]
    async fn push_blocked_on_the_budget_ends_when_the_transport_drops() {
        let (queue, rx) = InboundQueue::new();
        let _held = Arc::clone(&queue.budget)
            .acquire_many_owned(u32::try_from(INBOUND_QUEUE_BYTES).expect("fits u32"))
            .await
            .expect("whole budget");
        let blocked = queue.push(test_peer(), StreamType::Data, vec![1]);
        tokio::pin!(blocked);
        assert!(futures::poll!(blocked.as_mut()).is_pending());
        drop(rx);
        assert!(blocked.await.is_err());
    }

    /// Serves `data`, then stalls, recording the largest buffer offered.
    struct StallingReader {
        data: std::collections::VecDeque<u8>,
        largest_request: usize,
    }

    impl tokio::io::AsyncRead for StallingReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.largest_request = self.largest_request.max(buf.remaining());
            if self.data.is_empty() {
                return std::task::Poll::Pending;
            }
            let n = buf.remaining().min(self.data.len());
            let bytes: Vec<u8> = self.data.drain(..n).collect();
            buf.put_slice(&bytes);
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_declared_length_does_not_allocate_the_frame() {
        let mut reader = StallingReader {
            data: MAX_FRAME_BYTES.to_be_bytes().into_iter().collect(),
            largest_request: 0,
        };
        {
            let read = read_frame(&mut reader, StreamType::Data);
            tokio::pin!(read);
            assert!(futures::poll!(read.as_mut()).is_pending());
        }
        assert_eq!(reader.largest_request, FRAME_READ_CHUNK);
    }

    #[tokio::test]
    async fn frames_round_trip_at_the_size_edges() {
        for len in [
            1,
            FRAME_READ_CHUNK - 1,
            FRAME_READ_CHUNK,
            FRAME_READ_CHUNK + 1,
            MAX_FRAME_BYTES as usize,
        ] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let wire = framed(&payload);
            let mut wire = wire.as_slice();
            assert!(
                read_frame(&mut wire, StreamType::Data).await.as_deref()
                    == Some(payload.as_slice()),
                "frame of {len} bytes must round-trip"
            );
            assert!(wire.is_empty(), "exactly one frame is consumed");
        }
    }

    #[tokio::test]
    async fn invalid_and_truncated_frames_end_the_lane() {
        for wire in [
            0u32.to_be_bytes().to_vec(),
            (MAX_FRAME_BYTES + 1).to_be_bytes().to_vec(),
            u32::MAX.to_be_bytes().to_vec(),
            vec![0, 0],
            framed(b"cut short")[..8].to_vec(),
        ] {
            let read = read_frame(&mut wire.as_slice(), StreamType::Data).await;
            assert_eq!(read, None, "{wire:?}");
        }
    }

    #[tokio::test]
    async fn only_the_rtcp_lane_has_the_small_frame_limit() {
        let largest = vec![7u8; 65_536];
        let over = vec![7u8; 65_537];
        for lane in ALL_LANES {
            let read = read_frame(&mut framed(&largest).as_slice(), lane).await;
            assert!(read.as_ref() == Some(&largest), "{lane:?}");
            let read = read_frame(&mut framed(&over).as_slice(), lane).await;
            assert_eq!(read.is_none(), lane == StreamType::RtcpFeedback, "{lane:?}");
        }
    }
}
