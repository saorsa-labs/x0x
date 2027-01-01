//! WebSocket handlers and per-session outbound-queue machinery for the x0x
//! daemon (WS1.1 / #122).
//!
//! Extracted from `server/mod.rs` (#125 / WS1.4) as a mechanical move: the
//! `/ws` and `/ws/direct` upgrade handlers, the `/ws/sessions` and
//! `/diagnostics/ws` endpoints, the bounded outbound queue with its
//! drop-vs-close feeder policies, the writer loop, the keepalive pinger, and
//! their deterministic unit tests. Handlers and the types named by
//! `state::AppState` are `pub(super)`; everything else is private.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc};

use crate::contacts::TrustLevel;

use super::routes::direct_message_send_config;
use super::state::AppState;
use super::{decode_base64_payload, parse_agent_id_hex};

/// Per-WebSocket-outbound-queue observability counters (WS1.1 / #122).
///
/// The per-session outbound queue is bounded (`WS_OUTBOUND_CAPACITY`). Two
/// feeder policies are distinguished and counted separately:
///
/// - topic/control/error/request/progress frames are dropped on a full queue
///   (`ws_outbound_dropped`); request and progress frames are dropped earlier,
///   at `WS_CRITICAL_FRAME_RESERVE`;
/// - DM/keepalive/passthrough frames close the slow-consumer session
///   (`ws_slow_consumer_closes`).
///
/// Surfaced via `GET /diagnostics/ws`.
#[derive(Debug, Default)]
pub(super) struct WsOutboundStats {
    /// Topic / control / error frames dropped because the per-session outbound
    /// queue was full. A topic drop also latches a `resync` for that topic.
    ws_outbound_dropped: AtomicU64,
    /// Sessions closed with WS code 1013 ("try again later") because a
    /// DM/keepalive feeder hit a full outbound queue — the session reader is
    /// stalled. Counted once per session.
    ws_slow_consumer_closes: AtomicU64,
    /// #1288: direct and topic history backfills. The `JoinHandle` lives here,
    /// not only in the session future, because aborting the session drops
    /// that future while `spawn_blocking` can still hold `history.db`.
    /// Each read task holds this `Arc`, so dropping `AppState` does not drop
    /// a handle that is still running. Shutdown closes `open`, reaps finished
    /// handles, and waits one grace period. A read still running then stays
    /// in `tasks` and shutdown reports that the owner was not released.
    backfill_reads: std::sync::Mutex<WsBackfillReads>,
    /// Set when the shutdown wait ended while a read was still running.
    backfill_release_incomplete: AtomicBool,
}

/// In-flight WebSocket history backfills. See [`WsOutboundStats::backfill_reads`].
#[derive(Debug)]
struct WsBackfillReads {
    open: bool,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Default for WsBackfillReads {
    fn default() -> Self {
        Self {
            open: true,
            tasks: Vec::new(),
        }
    }
}

/// State for a single WebSocket connection.
pub(super) struct WsSession {
    /// Unique session identifier (UUID v4).
    id: String,
    /// Topics this session subscribed to.
    subscribed_topics: HashSet<String>,
    /// Whether this session receives direct messages.
    receives_direct: bool,
    /// ADR 0083: this socket is a visible GUI tab. `gui=1` sets the initial
    /// value. `gui.visible` updates it when the tab is shown or hidden.
    visible_gui: Arc<AtomicBool>,
    /// Session token from the GUI URL, when this socket presented one.
    /// A hidden tab keeps it so `gui.visible` can deliver a pending banner.
    gui_session_token: Option<String>,
    /// Latest `gui.visible` request. A reveal that waits for a queue slot
    /// applies this value when the frame is queued. A later show or hide
    /// replaces it, so the drained queue converges to the latest request.
    /// The request and the visibility write share `visible_mu`.
    requested_visible: AtomicBool,
    /// Serialises a visibility request with the write that follows a queued show.
    visible_mu: Mutex<()>,
    /// Reveals whose opened view is still waiting for a queue slot.
    reveal_inflight: Arc<AtomicUsize>,
    /// Per-topic forwarder tasks for this session (aborted on unsubscribe/cleanup).
    /// The drain owns the `JoinHandle`; this is only the abort handle.
    topic_forwarders: HashMap<String, tokio::task::AbortHandle>,
    /// This socket's outbound queue.
    ///
    /// `POST /gui/show` confirms a slot here before it returns `navigated`.
    /// Placeholder sessions used by tests that never deliver a frame leave
    /// this empty.
    show_outbound: Option<mpsc::Sender<WsOutbound>>,
}

/// Build a placeholder agent WS session (not a visible GUI tab).
#[cfg(test)]
pub(super) fn test_ws_session(id: &str) -> WsSession {
    test_ws_session_kind(id, false)
}

/// Build a placeholder visible-GUI WS session for navigate-in-place tests.
#[cfg(test)]
pub(super) fn test_gui_ws_session(id: &str) -> WsSession {
    test_ws_session_kind(id, true)
}

/// Visible GUI socket whose session token the store can accept.
#[cfg(test)]
pub(super) fn test_live_gui_ws_session(id: &str, token: &str) -> WsSession {
    let mut session = test_gui_ws_session(id);
    session.gui_session_token = Some(token.to_string());
    session
}

#[cfg(test)]
fn test_ws_session_kind(id: &str, visible_gui: bool) -> WsSession {
    WsSession {
        id: id.to_string(),
        subscribed_topics: HashSet::new(),
        receives_direct: false,
        visible_gui: visible_gui_flag(visible_gui),
        gui_session_token: None,
        requested_visible: AtomicBool::new(visible_gui),
        visible_mu: Mutex::new(()),
        reveal_inflight: Arc::new(AtomicUsize::new(0)),
        topic_forwarders: HashMap::new(),
        show_outbound: None,
    }
}

fn visible_gui_flag(visible: bool) -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(visible))
}

impl WsSession {
    /// Live visible GUI tab. A hidden tab and an agent socket are not.
    pub(super) fn is_visible_gui(&self) -> bool {
        self.visible_gui.load(Ordering::Acquire)
    }

    /// Visible tab whose session token `session_live` still accepts.
    ///
    /// A visible flag with no token, or with an expired token, is not a
    /// live GUI. Activity selection uses this.
    pub(super) fn visible_with_live_session(&self, session_live: impl Fn(&str) -> bool) -> bool {
        self.is_visible_gui()
            && matches!(
                self.gui_session_token.as_deref(),
                Some(token) if !token.is_empty() && session_live(token)
            )
    }

    /// The GUI tab reports `document.visibilityState`.
    pub(super) fn set_visible_gui(&self, visible: bool) {
        self.visible_gui.store(visible, Ordering::Release);
    }

    fn gui_session_token(&self) -> Option<String> {
        self.gui_session_token.clone()
    }

    /// Queue one `gui.show` on this visible tab when its GUI session is live.
    ///
    /// Returns `true` only when `session_live` accepts this socket's session
    /// token and the outbound queue accepts the frame. A hidden tab, a tab
    /// with no token, an expired or revoked token, a session with no queue,
    /// and a full or closed queue return `false`. The token is checked
    /// before the frame is queued. This does not close the socket: a show
    /// that cannot be queued is not a navigation, and the caller opens a
    /// browser.
    pub(super) fn try_accept_gui_show(
        &self,
        show: &GuiShowFrame,
        session_live: impl Fn(&str) -> bool,
    ) -> bool {
        if !self.is_visible_gui() {
            return false;
        }
        let Some(token) = self.gui_session_token.as_deref() else {
            return false;
        };
        if token.is_empty() || !session_live(token) {
            return false;
        }
        let Some(tx) = &self.show_outbound else {
            return false;
        };
        tx.try_send(WsOutbound::GuiShow {
            view: show.view.clone(),
            banner: show.banner.clone(),
            agent_id: show.agent_id.clone(),
            machine_id: show.machine_id.clone(),
            rider: show.rider,
            request_id: show.request_id.clone(),
        })
        .is_ok()
    }
}

/// One `gui.show` frame offered to a live tab's outbound queue.
pub(super) struct GuiShowFrame {
    pub(super) view: String,
    pub(super) banner: String,
    pub(super) agent_id: String,
    pub(super) machine_id: String,
    pub(super) rider: bool,
    pub(super) request_id: String,
}

/// Receiver for a test tab's outbound queue.
#[cfg(test)]
pub(super) struct GuiShowQueueProbe {
    rx: Mutex<mpsc::Receiver<WsOutbound>>,
}

#[cfg(test)]
impl GuiShowQueueProbe {
    /// `gui.show` view and banner pairs buffered on this queue.
    ///
    /// Other frames, including the filler that saturates the queue, are
    /// discarded.
    pub(super) fn gui_shows(&self) -> Vec<(String, String)> {
        let mut rx = self
            .rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut shows = Vec::new();
        loop {
            match rx.try_recv() {
                Ok(WsOutbound::GuiShow { view, banner, .. }) => shows.push((view, banner)),
                Ok(_) => {}
                Err(_) => break,
            }
        }
        shows
    }
}

/// Insert a visible GUI tab whose outbound queue the route can fill.
///
/// `occupied` slots are already taken. `occupied == capacity` is a
/// saturated live tab: `try_accept_gui_show` must fail. `session_token`
/// is the GUI session this socket presented. The route accepts a show
/// only while that token is still live.
#[cfg(test)]
pub(super) fn insert_visible_gui_with_queue(
    sessions: &mut HashMap<String, WsSession>,
    id: &str,
    capacity: usize,
    occupied: usize,
    session_token: &str,
) -> GuiShowQueueProbe {
    assert!(capacity > 0, "outbound capacity must be positive");
    assert!(
        occupied <= capacity,
        "prefill cannot exceed the outbound capacity"
    );
    let (tx, rx) = mpsc::channel(capacity);
    for _ in 0..occupied {
        tx.try_send(WsOutbound::Pong)
            .expect("prefill fits in the outbound queue");
    }
    let mut session = test_gui_ws_session(id);
    session.gui_session_token = Some(session_token.to_string());
    session.show_outbound = Some(tx);
    sessions.insert(id.to_string(), session);
    GuiShowQueueProbe { rx: Mutex::new(rx) }
}

/// Shared state for a single gossip topic subscription shared across WS sessions.
pub(super) struct SharedTopicState {
    /// Broadcast channel that all WS sessions for this topic tap.
    channel: broadcast::Sender<WsOutbound>,
    /// Session IDs currently subscribed to this topic.
    subscribers: HashSet<String>,
    /// Gossip forwarder task handle (aborted when last subscriber leaves).
    /// The drain owns the `JoinHandle`; this is only the abort handle.
    forwarder: tokio::task::AbortHandle,
}

/// Server → Client WebSocket message.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type")]
enum WsOutbound {
    #[serde(rename = "connected")]
    Connected {
        session_id: String,
        agent_id: String,
    },
    #[serde(rename = "message")]
    Message {
        topic: String,
        payload: String,
        origin: Option<String>,
        received_at: u64,
        received_at_utc: Option<String>,
        /// Validated gossip `MessageHeader.msg_id`, 64 lowercase hex characters.
        ///
        /// Omitted when that metadata is absent. This is not `HistoryRecord.msg_id`
        /// and not the ADR 0029 application id (`msg_id` on `mention` frames).
        #[serde(skip_serializing_if = "Option::is_none")]
        transport_msg_id: Option<String>,
        /// ADR-0066 §3d: set on ADR-0023 BACKFILL frames replayed for a
        /// fork-quarantined group's topic. Live gossip frames leave it
        /// `None` — they are the raw topic plane the ADR's row-25 note
        /// puts outside this row (as it does the `Publish` verb), and
        /// keeping them untouched is what keeps the per-frame forwarder
        /// free of any marker lookup. See [`ForkQuarantineAnnotation`].
        #[serde(flatten)]
        quarantine: Option<ForkQuarantineAnnotation>,
    },
    #[serde(rename = "direct_message")]
    DirectMessage {
        sender: String,
        machine_id: String,
        payload: String,
        content_type: String,
        received_at: u64,
        received_at_utc: Option<String>,
        verified: bool,
        trust_decision: Option<String>,
        /// Issue #120: opt-in coarsened origin token. Entirely absent
        /// (never `null`) unless the daemon opted in via
        /// `observed_prefix_enabled` AND the message arrived over the live
        /// point-to-point transport connection with a maskable observed
        /// address. Never gossiped, never announced, never on `/peers`.
        #[serde(skip_serializing_if = "Option::is_none")]
        observed_origin: Option<crate::connectivity::ObservedOrigin>,
        #[serde(skip_serializing_if = "Option::is_none")]
        direction: Option<&'static str>,
        /// 32-lowercase-hex sender request id when carried by the inbox/history row.
        #[serde(skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        /// 64-lowercase-hex durable history msg_id when known.
        #[serde(skip_serializing_if = "Option::is_none")]
        msg_id: Option<String>,
    },
    #[serde(rename = "subscribed")]
    Subscribed { topics: Vec<String> },
    /// #2879: ephemeral typing indicator, only on `/ws/direct` connections
    /// opened with `include_typing=true`.
    #[serde(rename = "direct.typing")]
    DirectTyping {
        sender: String,
        machine_id: String,
        active: bool,
        received_at_ms: u64,
        received_at_utc: String,
    },
    #[serde(rename = "unsubscribed")]
    Unsubscribed { topics: Vec<String> },
    #[serde(rename = "pong")]
    Pong,
    /// ADR-0023 backfill-then-live marker: everything before this frame on
    /// `topic` came from the durable store; everything after is live.
    #[serde(rename = "live")]
    Live {
        topic: String,
        /// ADR-0066 §3d: set when `topic` is a fork-quarantined group's
        /// public topic, so the boundary frame of a backfill says the
        /// replayed rows span a contested chain. See
        /// [`ForkQuarantineAnnotation`].
        #[serde(flatten)]
        quarantine: Option<ForkQuarantineAnnotation>,
    },
    /// ADR-0040 daemon-side mention routing: a validated group message (or
    /// delegation grant) naming the LOCAL agent. Emitted on the group's
    /// shared topic channel so subscribed clients get a structured signal
    /// instead of re-deriving mentions by string matching.
    #[serde(rename = "mention")]
    Mention {
        topic: String,
        group_id: String,
        msg_id: String,
        author_agent_id: String,
        /// `"mention"` (structured mentions field) or `"delegation"` (a
        /// delegation grant whose delegate is the local agent).
        reason: String,
        /// Hex AgentIds from the message's mentions field.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        mentions: Vec<String>,
        timestamp: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        timestamp_utc: Option<String>,
        /// ADR-0066 §3d: set when `group_id` is fork-quarantined on this
        /// node. The annotation describes what was OBSERVED, not what was
        /// authorized — a `delegation` mention may be annotated here while
        /// §3b independently refuses the grant itself. See
        /// [`ForkQuarantineAnnotation`].
        #[serde(flatten)]
        quarantine: Option<ForkQuarantineAnnotation>,
    },
    #[serde(rename = "error")]
    Error { message: String },
    /// ADR-0073: an invite passed the call gate and is ringing.
    #[serde(rename = "call.incoming")]
    CallIncoming { call: serde_json::Value },
    /// ADR-0073: a call lifecycle transition.
    #[serde(rename = "call.state")]
    CallState { call: serde_json::Value },
    /// #1351: the M1 health verdict changed (`GET /events` carries the same
    /// `data`).
    #[serde(rename = "system.health_verdict")]
    SystemHealthVerdict { data: serde_json::Value },
    /// #1351: the M1 upgrade input changed.
    #[serde(rename = "system.upgrade_state")]
    SystemUpgradeState { data: serde_json::Value },
    /// #2157: a verified problem-report bundle arrived over direct messaging.
    #[serde(rename = "system.report_received")]
    SystemReportReceived { data: serde_json::Value },
    /// Verified A2A-over-x0x streamed task event.
    #[serde(rename = "a2a.stream")]
    A2aStream { data: serde_json::Value },
    /// Verified A2A-over-x0x stream-end marker.
    #[serde(rename = "a2a.stream_end")]
    A2aStreamEnd { data: serde_json::Value },
    /// Verified A2A-over-x0x signed push notification.
    #[serde(rename = "a2a.push")]
    A2aPush { data: serde_json::Value },
    /// #2359: a queued durable direct send expired past `deliver_until_ms`.
    #[serde(rename = "direct_send.expired")]
    DirectSendExpired { data: serde_json::Value },
    #[serde(rename = "direct_send.delivered")]
    DirectSendDelivered { data: serde_json::Value },
    #[serde(rename = "direct_send.failed")]
    DirectSendFailed { data: serde_json::Value },
    #[serde(rename = "direct_send.cancelled")]
    DirectSendCancelled { data: serde_json::Value },
    #[serde(rename = "direct.request.accepted")]
    DirectRequestAccepted { data: serde_json::Value },
    #[serde(rename = "direct.request.dropped")]
    DirectRequestDropped { data: serde_json::Value },
    /// Host sleep/wake or local/external address change triggered resume recovery.
    #[serde(rename = "system.network_resume")]
    SystemNetworkResume { data: serde_json::Value },
    /// Messages wait unread for a harness that has auto-wake off.
    #[serde(rename = "harness_unread_manual_wake")]
    HarnessUnreadManualWake { data: serde_json::Value },
    /// A local harness stopped accepting cross-owner wakes because its CLI version is not verified.
    #[serde(rename = "harness.foreign_wake_blocked")]
    HarnessForeignWakeBlocked { data: serde_json::Value },
    /// An earlier `harness.foreign_wake_blocked` no longer applies.
    #[serde(rename = "harness.foreign_wake_unblocked")]
    HarnessForeignWakeUnblocked { data: serde_json::Value },
    /// ADR 0083: navigate an open GUI tab to a validated view.
    #[serde(rename = "gui.show")]
    GuiShow {
        view: String,
        banner: String,
        agent_id: String,
        machine_id: String,
        rider: bool,
        request_id: String,
    },
    /// New pending DM request from a non-granted sender (`dm_requests.db`).
    #[serde(rename = "direct.request")]
    DirectRequest { data: serde_json::Value },
    /// New pending group join request for a group this daemon administers.
    #[serde(rename = "group.join_request")]
    GroupJoinRequest { data: serde_json::Value },
    /// Verified invalidation notice for a store shared via an active `ShareCap::Data` grant.
    #[serde(rename = "grant.data_changed")]
    GrantDataChanged {
        data: serde_json::Value,
        /// Held by a backfilled frame until the writer is done with it.
        #[serde(skip)]
        replay_slot: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
    },
    /// Lost-frame notification asking the client to reconcile via REST.
    #[serde(rename = "resync")]
    Resync {
        stream: String,
        /// Set only for [`TOPIC_RESYNC_STREAM`].
        #[serde(skip_serializing_if = "Option::is_none")]
        topic: Option<String>,
    },
    #[serde(untagged)]
    Broadcast(super::sse::SseEvent),
}

/// Client → Server WebSocket command.
#[derive(Debug, Deserialize)]
#[serde(tag = "type")]
enum WsInbound {
    #[serde(rename = "subscribe")]
    Subscribe {
        topics: Vec<String>,
        /// ADR-0023 §7: optional stored-history backfill before the live
        /// stream. Additive — absent means live-only (legacy behaviour).
        #[serde(default)]
        backfill: Option<WsBackfill>,
        /// #2473: which publishers these topic subscriptions accept, for
        /// this session only. Absent means `trusted_only`; `anyone` opts
        /// out. Applies to live frames and to history backfill.
        #[serde(default)]
        publishers: Option<super::publisher_policy::PublisherPolicy>,
    },
    #[serde(rename = "unsubscribe")]
    Unsubscribe { topics: Vec<String> },
    #[serde(rename = "publish")]
    Publish { topic: String, payload: String },
    #[serde(rename = "send_direct")]
    SendDirect { agent_id: String, payload: String },
    #[serde(rename = "ping")]
    Ping,
    /// ADR 0083: origin-banner "Stop local shows" (slice 1).
    #[serde(rename = "gui.block")]
    GuiBlock { agent_id: String },
    /// ADR 0083: the GUI tab reports whether it is actually visible.
    /// A hidden tab must stop counting as a live GUI.
    #[serde(rename = "gui.visible")]
    GuiVisible { visible: bool },
}

/// Backfill request carried on `Subscribe` (ADR-0023 §7).
#[derive(Debug, Clone, Copy, Deserialize)]
struct WsBackfill {
    /// Max stored rows to replay per topic (server clamps like `/history`).
    #[serde(default)]
    limit: usize,
}

// ---------------------------------------------------------------------------
// ADR-0066 §3d — fork-quarantine annotation on group-scoped frames (row 25)
// ---------------------------------------------------------------------------
//
// WHY annotate and never refuse: the WS plane is the live mirror of the
// annotated history reads (§3a). An operator watching a live incident must
// not lose the stream at the very moment it matters, so nothing here drops a
// frame, cuts a subscription or returns an error — the frames simply say
// that what they carry came from a contested roster. That is also why the
// machine code travels in the annotation rather than in `WsOutbound::Error`:
// that variant has only a `message` field (§5), so there is nowhere in it to
// put a code a client could match on.
//
// SHAPE: deliberately identical to the history envelope's annotation —
// `fork_quarantined: true` plus `fork_quarantine { clear_with, scopes: [{
// scope, revision, observed_at_ms, no_anchor }] }` — so a client parses one
// dialect for the REST reads and the WS mirror of them. A WS frame belongs
// to exactly one group, so `scopes` always holds a single entry; it stays an
// array rather than collapsing to a bare object precisely so the two planes
// can share a parser.
//
// The builder below is small and local on purpose. Slice 4 (#743) adds
// `history::annotate` over this same shape for the REST envelopes; once both
// have landed the two should be folded into one shared helper. That is a
// mechanical follow-up with no behaviour change, and neither slice needs the
// other's code to be correct on its own.

/// ADR-0066 §3d annotation, flattened onto the frame it describes.
///
/// Absent entirely — never `null`, never `false` — for a group that is not
/// fork-quarantined, so today's frames stay byte-identical.
#[derive(Debug, Clone, Serialize)]
struct ForkQuarantineAnnotation {
    /// Always `true` when the annotation is present. Present as its own
    /// flag (rather than inferred from `fork_quarantine`) because the ADR's
    /// Validation clause is written against it: "every frame carries
    /// `fork_quarantined: true`".
    fork_quarantined: bool,
    /// The marker detail, in the §5 refusal body's vocabulary.
    fork_quarantine: ForkQuarantineDetail,
}

/// Body of the §3d annotation.
#[derive(Debug, Clone, Serialize)]
struct ForkQuarantineDetail {
    /// The remedy, machine-readable (§5) — the only exit for a `no_anchor`
    /// marker, which never clears on its own.
    clear_with: &'static str,
    /// The quarantined scopes in view of this frame: exactly one.
    scopes: Vec<ForkQuarantineScope>,
}

/// One quarantined scope — the same four fields the §5 refusal body carries.
#[derive(Debug, Clone, Serialize)]
struct ForkQuarantineScope {
    /// Canonical history scope string (`group:<stable_id>`), so a client can
    /// join a WS frame to a `/history` row without a second dialect.
    scope: String,
    /// Revision the evidenced conflicting commit claims.
    revision: u64,
    /// When THIS node observed the fork (unix ms).
    observed_at_ms: u64,
    /// `true` for an ordinary group: nothing will clear this automatically.
    no_anchor: bool,
}

/// The group stable id a WS topic belongs to, or `None` for any topic that
/// is not a public-group feed.
///
/// A non-group topic resolving to `None` is what keeps ordinary pub/sub
/// subscriptions byte-identical to today.
fn group_id_for_topic(topic: &str) -> Option<&str> {
    let rest = topic.strip_prefix(crate::groups::PUBLIC_GROUP_TOPIC_PREFIX)?;
    let id = rest.strip_prefix('.')?;
    (!id.is_empty()).then_some(id)
}

/// Build the §3d annotation for `group_id`, or `None` when that group is not
/// fork-quarantined on this node.
///
/// HOT-PATH COST (§3d's constraint): one `named_groups` read-lock
/// acquisition at mention emit (once per ROUTED mention, downstream of
/// ML-DSA validation). Durable `Subscribe` backfill resolves once per topic;
/// session backfill resolves per replayed frame and the `live` boundary so
/// revocation during a slow query or replay cannot expose the marker. Shared
/// mentions check session membership on delivery. Raw high-volume live
/// gossip messages still take no roster lock.
///
/// Resolving at EMIT time rather than at subscribe time is also what makes
/// the marker transitions work for free: a session that subscribed before
/// the marker was installed starts annotating on the next frame after the
/// install, and stops on the next frame after a manual clear, with no
/// cached state anywhere to go stale.
///
/// BOTH SPELLINGS, and this is load-bearing rather than defensive. The WS
/// plane always names the group by its STABLE id — `MentionFrame.group_id`
/// and the public topic both come from the ingest path's stable resolution —
/// while `named_groups` is keyed by whichever alias this daemon happened to
/// learn the group under (`resolved_group_key` tries the direct key first and
/// then scans by `stable_group_id()`; pre-D.3 records fall back to
/// `mls_group_id`). A single-spelling `get()` would therefore leave an
/// alias-keyed group streaming UNANNOTATED through the whole incident —
/// silently, and only for that group — which is precisely the failure §3d
/// exists to prevent. The fallback scan is bounded by the group count and
/// runs only at the two lookup points below, never per frame.
///
/// #732: that resolution now lives in ONE place
/// ([`crate::server::resolve_group_entry_locked`]) rather than being spelled
/// out again here — slices 3, 4, 6 and 7 each grew their own copy and review
/// found the same single-spelling defect in three of them.
async fn fork_quarantine_annotation(
    state: &AppState,
    group_id: &str,
) -> Option<ForkQuarantineAnnotation> {
    let groups = state.named_groups.read().await;
    let (_, info) = crate::server::resolve_group_entry_locked(&groups, group_id)?;
    annotation_from_group_info(info, group_id)
}

fn annotation_from_group_info(
    info: &crate::groups::GroupInfo,
    group_id: &str,
) -> Option<ForkQuarantineAnnotation> {
    // Copy only wire fields; the marker's forensic snapshot stays private.
    let marker = info.fork_quarantine.as_ref()?;
    Some(ForkQuarantineAnnotation {
        fork_quarantined: true,
        fork_quarantine: ForkQuarantineDetail {
            clear_with: crate::server::routes::named_groups::FORK_QUARANTINE_CLEAR_ROUTE,
            scopes: vec![ForkQuarantineScope {
                scope: crate::history::Scope::Group(group_id.to_string()).to_string(),
                revision: marker.revision,
                observed_at_ms: marker.observed_at_ms,
                no_anchor: marker.no_anchor,
            }],
        },
    })
}

/// [`fork_quarantine_annotation`] for a TOPIC: `None` unless the topic is a
/// public-group feed whose group is quarantined.
async fn topic_fork_quarantine_annotation(
    state: &AppState,
    topic: &str,
) -> Option<ForkQuarantineAnnotation> {
    let group_id = group_id_for_topic(topic)?;
    fork_quarantine_annotation(state, group_id).await
}

/// Re-evaluate a session's marker at each backfill emission. Membership and
/// marker are read under the same roster lock, so a pending/revoked seat
/// cannot race between two separate lookups and expose the marker.
async fn session_topic_fork_quarantine_annotation(
    state: &AppState,
    topic: &str,
) -> Option<ForkQuarantineAnnotation> {
    let group_id = group_id_for_topic(topic)?;
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let groups = state.named_groups.read().await;
    let (_, info) = crate::server::resolve_group_entry_locked(&groups, group_id)?;
    if !info.has_active_member(&local_hex) {
        return None;
    }
    annotation_from_group_info(info, group_id)
}

/// The shared mention channel carries one marker for every subscriber; each
/// session applies its own live roster view before forwarding that frame.
/// Backfill uses the same predicate before constructing its frames.
async fn session_has_active_group_membership(state: &AppState, group_id: &str) -> bool {
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let groups = state.named_groups.read().await;
    crate::server::resolve_group_entry_locked(&groups, group_id)
        .is_some_and(|(_, info)| info.has_active_member(&local_hex))
}

// ---------------------------------------------------------------------------
// WS outbound queue capacity + slow-consumer policy (WS1.1 / #122)
// ---------------------------------------------------------------------------
//
// The per-session outbound queue (`mpsc::channel`) is the only thing between
// the daemon's remote-driven feeders and the local WS socket writer. It MUST
// be bounded: a stalled local reader plus a remote topic/DM flood would grow
// daemon memory without bound. Capacity 1024 is large enough that a healthy
// client never sees a drop, yet small enough that a stalled reader is detected
// promptly (the keepalive pinger tries every KEEPALIVE_INTERVAL_SECS to enqueue
// a Pong and closes the session on Full — so a stalled reader is closed within
// ~one keepalive interval regardless of topic/DM flow).
//
// Feeder policy on a Full queue, by frame class:
//   - topic / control / error frames  → drop + count `ws_outbound_dropped`
//     (topic drops latch `resync`; control frames are best-effort)
//   - request frames / file:progress  → drop + count once only
//     `WS_CRITICAL_FRAME_RESERVE` slots are free; request drops latch `resync`
//   - direct-message / keepalive /
//     other navigation and broadcast  → close the session with WS 1013
//     (DMs to WS are fire-and-forget — see `DirectSubscriberQueue` in
//     src/direct.rs, capacity 8192 drop-oldest; there is no retaining inbox
//     behind `subscribe_direct`, so fail-loud is the correct policy).

/// Bound on the per-WS-session outbound queue. See module notes above.
pub(super) const WS_OUTBOUND_CAPACITY: usize = 1024;

/// Outbound slots that request and `file:progress` frames must leave free, so
/// neither can push a critical frame into a WS 1013 close.
///
/// Topic frames may still use these slots: the keepalive detects a stalled
/// reader by finding the queue full, so a topic flood has to be able to fill it.
const WS_CRITICAL_FRAME_RESERVE: usize = 64;

/// Most `/ws?backfill=N` frames in the outbound queue at once. The replay
/// waits for the writer beyond that, so on its own it can neither overflow the
/// queue nor make a critical frame find it full.
const WS_REPLAY_WINDOW: usize = 256;

/// WS close code for a slow-consumer session close ("try again later").
const WS_SLOW_CONSUMER_CLOSE_CODE: u16 = 1013;
/// Reason string sent in the WS close frame for a slow-consumer close.
const WS_SLOW_CONSUMER_CLOSE_REASON: &str = "slow consumer";

/// Budget the WS writer gives its Close(1013) flush before exiting (#287).
///
/// This is only the FIRST stage of the close sequence: when it expires
/// against a stalled socket the writer exits, but cleanup takes the sink
/// back and keeps retrying the flush for
/// [`WS_SLOW_CLOSE_GRACE`](self) — see `handle_ws_connection`. Overridable
/// per-daemon via `[ws] slow_close_flush_ms` (regression-test knob).
pub(super) const WS_SLOW_CLOSE_FLUSH_BUDGET: Duration = Duration::from_secs(2);
/// Grace window the connection cleanup holds the WS sink open after the
/// writer exits, still retrying the Close(1013) flush (#287).
///
/// A reader that stalls, trips the slow-consumer close, and then RESUMES
/// draining inside this window must still receive the Close(1013) frame
/// after its kernel-buffered backlog — dropping the sink earlier turns the
/// documented close into an abrupt connection reset once the writer's own
/// flush budget has expired (the client-visible defect this window exists
/// to prevent).
const WS_SLOW_CLOSE_GRACE: Duration = Duration::from_secs(3);

/// How long the registered upgrade task waits for axum to hand over the
/// socket. The task already owns `AppState`; the bound is what drops that
/// owner if the upgrade never completes. Shutdown aborts the wait sooner.
pub(super) const WS_UPGRADE_HANDOFF: Duration = Duration::from_secs(30);

/// Register the session owner, then let axum's untracked upgrade callback
/// deliver only the socket.
///
/// `WebSocketUpgrade::on_upgrade` spawns a task that is not on the drain
/// and awaits the hyper upgrade before the callback runs. That callback
/// must not own `AppState`: a shutdown that lands in the wait would return
/// with the owner still alive. The detached task registered here owns the
/// state and waits, bounded, for the socket.
#[allow(clippy::too_many_arguments)]
fn detach_ws_session(
    state: Arc<AppState>,
    direct_mode: bool,
    backfill: Option<usize>,
    direct_include_protocol: bool,
    direct_include_typing: bool,
    durable_owner: bool,
    visible_gui: bool,
    session_token: Option<String>,
    session: Option<crate::server::auth::SessionLink>,
) -> tokio::sync::oneshot::Sender<axum::extract::ws::WebSocket> {
    let (socket_tx, socket_rx) = tokio::sync::oneshot::channel();
    let session_state = Arc::clone(&state);
    let _ = state.spawn_detached(async move {
        #[cfg(test)]
        super::issue1288_ws_shutdown::park_before_registration_if_armed(&session_state).await;
        let socket = match tokio::time::timeout(WS_UPGRADE_HANDOFF, socket_rx).await {
            Ok(Ok(socket)) => socket,
            _ => return,
        };
        handle_ws_connection(
            socket,
            session_state,
            direct_mode,
            backfill,
            direct_include_protocol,
            direct_include_typing,
            durable_owner,
            visible_gui,
            session_token,
            session,
        )
        .await;
    });
    socket_tx
}

fn parse_ws_backfill_query(raw: Option<&str>) -> Option<usize> {
    let raw = raw?;
    for pair in raw.split('&') {
        if let Some(val) = pair.strip_prefix("backfill=") {
            if let Ok(limit) = val.parse::<usize>() {
                return Some(limit);
            }
        }
    }
    None
}

fn rider_denied_response() -> axum::response::Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "rider tokens are denied on this route (ADR-0039 deny-by-default)"
        })),
    )
        .into_response()
}

/// GET /ws — upgrade to WebSocket (general purpose).
pub(super) async fn ws_handler(
    ws: axum::extract::WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    session: Option<axum::extract::Extension<crate::server::auth::SessionLink>>,
) -> impl IntoResponse {
    if matches!(actor, crate::server::rider_auth::ActorContext::Rider { .. }) {
        return rider_denied_response();
    }
    let (visible_gui, session_token) = crate::gui::parse_gui_ws_query(raw.as_deref());
    let ws_backfill = parse_ws_backfill_query(raw.as_deref());
    let socket_tx = detach_ws_session(
        state,
        false,
        ws_backfill,
        false,
        false,
        actor.is_durable_owner(),
        visible_gui,
        session_token,
        session.map(|axum::extract::Extension(link)| link),
    );
    ws.on_upgrade(move |socket| async move {
        let _ = socket_tx.send(socket);
    })
    .into_response()
}

/// Query parameters for `GET /ws/direct` (ADR-0023 §7 backfill).
#[derive(Debug, Deserialize)]
pub(super) struct DirectWsParams {
    /// Replay up to N stored DM rows (all `dm:` scopes, oldest→newest)
    /// before the `live` marker and the live stream.
    backfill: Option<usize>,
    /// Opt in to daemon-internal protocol frames (`"protocol/*"`).
    /// Defaults to `false`, and is ignored without the durable owner token.
    #[serde(default)]
    include_protocol: bool,
    /// Opt in to ephemeral `direct.typing` events (#2879). Defaults to `false`.
    #[serde(default)]
    include_typing: bool,
}

/// GET /ws/direct — upgrade to WebSocket (auto-subscribes to direct messages).
pub(super) async fn ws_direct_handler(
    ws: axum::extract::WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    axum::extract::Query(params): axum::extract::Query<DirectWsParams>,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    session: Option<axum::extract::Extension<crate::server::auth::SessionLink>>,
) -> impl IntoResponse {
    if matches!(actor, crate::server::rider_auth::ActorContext::Rider { .. }) {
        return rider_denied_response();
    }
    let durable_owner = actor.is_durable_owner();
    state.record_owner_history_read(&actor);
    let (visible_gui, session_token) = crate::gui::parse_gui_ws_query(raw.as_deref());
    let socket_tx = detach_ws_session(
        state,
        true,
        params.backfill,
        params.include_protocol && durable_owner,
        params.include_typing,
        durable_owner,
        visible_gui,
        session_token,
        session.map(|axum::extract::Extension(link)| link),
    );
    ws.on_upgrade(move |socket| async move {
        let _ = socket_tx.send(socket);
    })
    .into_response()
}

/// GET /ws/sessions — list active WebSocket sessions.
pub(super) async fn ws_sessions(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let sessions = state.ws_sessions.read().await;
    let entries: Vec<serde_json::Value> = sessions
        .values()
        .map(|s| {
            serde_json::json!({
                "session_id": s.id,
                "subscribed_topics": s.subscribed_topics.iter().collect::<Vec<_>>(),
                "receives_direct": s.receives_direct,
            })
        })
        .collect();

    // Shared subscription stats
    let topics = state.ws_topics.read().await;
    let shared: HashMap<&str, usize> = topics
        .iter()
        .map(|(topic, ts)| (topic.as_str(), ts.subscribers.len()))
        .collect();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "sessions": entries,
            "shared_subscriptions": shared
        })),
    )
}

/// Build the `/diagnostics/ws` JSON payload from the live counters. Pure over
/// the stats so the counter→payload mapping is unit-testable without an
/// `AppState` fixture.
fn ws_diagnostics_payload(stats: &WsOutboundStats) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "ws_outbound_capacity": WS_OUTBOUND_CAPACITY,
        "ws_outbound_dropped": stats.ws_outbound_dropped.load(Ordering::Relaxed),
        "ws_slow_consumer_closes": stats.ws_slow_consumer_closes.load(Ordering::Relaxed),
    })
}

/// GET /diagnostics/ws — WebSocket outbound-queue health (WS1.1 / #122).
///
/// Surfaces the bounded outbound queue capacity and the two feeder-policy
/// counters: `ws_outbound_dropped` (topic/control frames dropped on a full
/// queue) and `ws_slow_consumer_closes` (sessions closed with WS 1013 because a
/// DM/keepalive feeder hit a full queue — the reader was stalled).
pub(super) async fn ws_diagnostics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(ws_diagnostics_payload(&state.ws_outbound_stats)),
    )
}

// ---------------------------------------------------------------------------
// WS outbound feeder policies (WS1.1 / #122)
// ---------------------------------------------------------------------------
//
// The bounded outbound queue distinguishes two feeder policies by frame class.
// Both are pure over the channel + counters, so the drop-vs-close decision is
// unit-testable without a daemon.

/// A WS close frame for a slow-consumer session close (code 1013, "try again
/// later"). Extracted as a pure helper so the close payload is unit-testable.
fn slow_consumer_close_message() -> axum::extract::ws::Message {
    axum::extract::ws::Message::Close(Some(axum::extract::ws::CloseFrame {
        code: WS_SLOW_CONSUMER_CLOSE_CODE,
        reason: WS_SLOW_CONSUMER_CLOSE_REASON.into(),
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResyncStream {
    DirectRequest,
    GroupJoinRequest,
    GrantDataChanged,
    DirectSend,
    Broadcast,
}

impl ResyncStream {
    const fn as_str(self) -> &'static str {
        match self {
            Self::DirectRequest => super::sse::DIRECT_REQUEST_EVENT,
            Self::GroupJoinRequest => super::sse::GROUP_JOIN_REQUEST_EVENT,
            Self::GrantDataChanged => super::data_read::GRANT_DATA_CHANGED_EVENT,
            Self::DirectSend => "direct_send",
            Self::Broadcast => super::sse::BROADCAST_RESYNC_STREAM,
        }
    }
}

/// `stream` of a `resync` for one raw-topic subscription, named by `topic`.
const TOPIC_RESYNC_STREAM: &str = "topic";

/// Per-topic resync latches. Only a subscribed topic can be pending, so the
/// per-session topic cap bounds both collections.
#[derive(Default)]
struct TopicResyncs {
    subscribed: HashSet<String>,
    pending: VecDeque<String>,
}

#[derive(Default)]
struct WsPendingResync {
    direct_request_pending: AtomicBool,
    group_join_request_pending: AtomicBool,
    grant_data_changed_pending: AtomicBool,
    direct_send_pending: AtomicBool,
    broadcast_pending: AtomicBool,
    direct_request_drops: AtomicU64,
    group_join_request_drops: AtomicU64,
    grant_data_changed_drops: AtomicU64,
    direct_send_drops: AtomicU64,
    broadcast_drops: AtomicU64,
    topics: std::sync::Mutex<TopicResyncs>,
    notify: tokio::sync::Notify,
}

impl WsPendingResync {
    fn mark_dropped(&self, stream: ResyncStream) {
        match stream {
            ResyncStream::DirectRequest => {
                self.direct_request_drops.fetch_add(1, Ordering::Relaxed);
                self.direct_request_pending.store(true, Ordering::Release);
            }
            ResyncStream::GroupJoinRequest => {
                self.group_join_request_drops
                    .fetch_add(1, Ordering::Relaxed);
                self.group_join_request_pending
                    .store(true, Ordering::Release);
            }
            ResyncStream::GrantDataChanged => {
                self.grant_data_changed_drops
                    .fetch_add(1, Ordering::Relaxed);
                self.grant_data_changed_pending
                    .store(true, Ordering::Release);
            }
            ResyncStream::DirectSend => {
                self.direct_send_drops.fetch_add(1, Ordering::Relaxed);
                self.direct_send_pending.store(true, Ordering::Release);
            }
            ResyncStream::Broadcast => {
                self.broadcast_drops.fetch_add(1, Ordering::Relaxed);
                self.broadcast_pending.store(true, Ordering::Release);
            }
        }
        self.notify.notify_one();
    }

    fn mark_lagged(&self, stream: ResyncStream) {
        match stream {
            ResyncStream::DirectRequest => {
                self.direct_request_pending.store(true, Ordering::Release);
            }
            ResyncStream::GroupJoinRequest => {
                self.group_join_request_pending
                    .store(true, Ordering::Release);
            }
            ResyncStream::GrantDataChanged => {
                self.grant_data_changed_pending
                    .store(true, Ordering::Release);
            }
            ResyncStream::DirectSend => {
                self.direct_send_pending.store(true, Ordering::Release);
            }
            ResyncStream::Broadcast => {
                self.broadcast_pending.store(true, Ordering::Release);
            }
        }
        self.notify.notify_one();
    }

    fn mark_broadcast_lagged(&self) {
        self.direct_request_pending.store(true, Ordering::Release);
        self.group_join_request_pending
            .store(true, Ordering::Release);
        self.direct_send_pending.store(true, Ordering::Release);
        self.broadcast_pending.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    fn lock_topics(&self) -> std::sync::MutexGuard<'_, TopicResyncs> {
        self.topics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn track_topic(&self, topic: &str) {
        self.lock_topics().subscribed.insert(topic.to_string());
    }

    fn untrack_topic(&self, topic: &str) {
        let mut topics = self.lock_topics();
        topics.subscribed.remove(topic);
        topics.pending.retain(|pending| pending != topic);
    }

    fn mark_topic_lost(&self, topic: &str) {
        {
            let mut topics = self.lock_topics();
            if !topics.subscribed.contains(topic)
                || topics.pending.iter().any(|pending| pending == topic)
            {
                return;
            }
            topics.pending.push_back(topic.to_string());
        }
        self.notify.notify_one();
    }

    fn has_pending(&self) -> bool {
        self.direct_request_pending.load(Ordering::Acquire)
            || self.group_join_request_pending.load(Ordering::Acquire)
            || self.grant_data_changed_pending.load(Ordering::Acquire)
            || self.direct_send_pending.load(Ordering::Acquire)
            || self.broadcast_pending.load(Ordering::Acquire)
            || !self.lock_topics().pending.is_empty()
    }

    fn take_next(&self) -> Option<WsOutbound> {
        if let Some(stream) = self.take_next_stream() {
            return Some(WsOutbound::Resync {
                stream: stream.as_str().to_string(),
                topic: None,
            });
        }
        let topic = self.lock_topics().pending.pop_front()?;
        Some(WsOutbound::Resync {
            stream: TOPIC_RESYNC_STREAM.to_string(),
            topic: Some(topic),
        })
    }

    fn take_next_stream(&self) -> Option<ResyncStream> {
        if self.direct_request_pending.swap(false, Ordering::AcqRel) {
            Some(ResyncStream::DirectRequest)
        } else if self
            .group_join_request_pending
            .swap(false, Ordering::AcqRel)
        {
            Some(ResyncStream::GroupJoinRequest)
        } else if self
            .grant_data_changed_pending
            .swap(false, Ordering::AcqRel)
        {
            Some(ResyncStream::GrantDataChanged)
        } else if self.direct_send_pending.swap(false, Ordering::AcqRel) {
            Some(ResyncStream::DirectSend)
        } else if self.broadcast_pending.swap(false, Ordering::AcqRel) {
            Some(ResyncStream::Broadcast)
        } else {
            None
        }
    }

    fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    #[cfg(test)]
    fn is_pending(&self, stream: ResyncStream) -> bool {
        match stream {
            ResyncStream::DirectRequest => self.direct_request_pending.load(Ordering::Acquire),
            ResyncStream::GroupJoinRequest => {
                self.group_join_request_pending.load(Ordering::Acquire)
            }
            ResyncStream::GrantDataChanged => {
                self.grant_data_changed_pending.load(Ordering::Acquire)
            }
            ResyncStream::DirectSend => self.direct_send_pending.load(Ordering::Acquire),
            ResyncStream::Broadcast => self.broadcast_pending.load(Ordering::Acquire),
        }
    }

    #[cfg(test)]
    fn drops(&self, stream: ResyncStream) -> u64 {
        match stream {
            ResyncStream::DirectRequest => self.direct_request_drops.load(Ordering::Relaxed),
            ResyncStream::GroupJoinRequest => self.group_join_request_drops.load(Ordering::Relaxed),
            ResyncStream::GrantDataChanged => self.grant_data_changed_drops.load(Ordering::Relaxed),
            ResyncStream::DirectSend => self.direct_send_drops.load(Ordering::Relaxed),
            ResyncStream::Broadcast => self.broadcast_drops.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FeedOutcome {
    Sent,
    DroppedFull,
    Closed,
}

/// Feeder policy for frames that must not consume the slots reserved for
/// critical frames (`file:progress`): drops and counts once only
/// [`WS_CRITICAL_FRAME_RESERVE`] slots are free, and never closes the session.
/// A queue no larger than the reserve has no reserved slots.
fn feed_below_critical_reserve(
    tx: &mpsc::Sender<WsOutbound>,
    msg: WsOutbound,
    stats: &WsOutboundStats,
) -> FeedOutcome {
    if tx.is_closed() {
        return FeedOutcome::Closed;
    }
    let reserve_reached =
        tx.max_capacity() > WS_CRITICAL_FRAME_RESERVE && tx.capacity() <= WS_CRITICAL_FRAME_RESERVE;
    if !reserve_reached {
        match tx.try_send(msg) {
            Ok(()) => return FeedOutcome::Sent,
            Err(mpsc::error::TrySendError::Closed(_)) => return FeedOutcome::Closed,
            Err(mpsc::error::TrySendError::Full(_)) => {}
        }
    }
    stats.ws_outbound_dropped.fetch_add(1, Ordering::Relaxed);
    FeedOutcome::DroppedFull
}

/// Feeder policy for request notifications the client can re-read over REST
/// (`direct.request`, `group.join_request`, `grant.data_changed`,
/// `direct_send.delivered`, `file:request`): sheds like
/// [`feed_below_critical_reserve`], and latches a per-connection coalesced
/// resync flag so the writer emits one `resync` frame per stream once queue
/// space exists.
fn feed_request_droppable(
    tx: &mpsc::Sender<WsOutbound>,
    msg: WsOutbound,
    stats: &WsOutboundStats,
    pending_resync: &WsPendingResync,
    stream: ResyncStream,
) -> FeedOutcome {
    let outcome = feed_below_critical_reserve(tx, msg, stats);
    if outcome == FeedOutcome::DroppedFull {
        pending_resync.mark_dropped(stream);
    }
    outcome
}

/// Feeder policy for control / error frames: on a Full outbound queue, drop the
/// frame and increment `ws_outbound_dropped` (best-effort). Never closes the
/// session. Returns `true` while the channel is open (feeder should continue),
/// `false` once it has closed (feeder should stop).
fn feed_droppable(tx: &mpsc::Sender<WsOutbound>, msg: WsOutbound, stats: &WsOutboundStats) -> bool {
    match tx.try_send(msg) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(_)) => {
            stats.ws_outbound_dropped.fetch_add(1, Ordering::Relaxed);
            true
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

/// [`feed_droppable`] for topic data: a drop also latches the topic's `resync`.
fn feed_topic_droppable(
    tx: &mpsc::Sender<WsOutbound>,
    msg: WsOutbound,
    stats: &WsOutboundStats,
    pending_resync: Option<&WsPendingResync>,
    topic: &str,
) -> bool {
    match tx.try_send(msg) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(_)) => {
            stats.ws_outbound_dropped.fetch_add(1, Ordering::Relaxed);
            if let Some(resync) = pending_resync {
                resync.mark_topic_lost(topic);
            }
            true
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

/// Feeder policy for direct-message / keepalive frames: on a Full outbound
/// queue, the session reader is stalled — trigger a slow-consumer close (WS
/// 1013). The close is counted at most once per session via
/// `slow_close_counted` (DM and keepalive feeders may both observe Full in the
/// same window). Returns `true` while the channel is open and not full, `false`
/// once the feeder should stop (channel closed, OR slow-consumer close fired).
fn feed_critical(
    tx: &mpsc::Sender<WsOutbound>,
    msg: WsOutbound,
    stats: &WsOutboundStats,
    slow_close: &tokio_util::sync::CancellationToken,
    slow_close_counted: &AtomicBool,
) -> bool {
    match tx.try_send(msg) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(_)) => {
            // Count-once: only the first feeder to observe Full counts the
            // slow-consumer close and cancels the token.
            if slow_close_counted
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                stats
                    .ws_slow_consumer_closes
                    .fetch_add(1, Ordering::Relaxed);
            }
            slow_close.cancel();
            false
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}
/// The WS writer loop: drains `outbound_rx` and serializes each frame to the
/// socket via `ws_tx` (a [`futures::Sink`] over `Message`). Races BOTH frame
/// arrival and each socket send against the slow-consumer token (the writer may
/// be blocked in `send` flushing to a stalled socket when the queue fills
/// behind it). On slow-close it attempts a WS Close(1013) within
/// `close_flush_budget`, then returns even if it cannot flush — the CALLER
/// owns the rest of the close sequence (it keeps the sink and retries the
/// flush for its grace window; see `handle_ws_connection`), because this
/// task returning drops nothing: the sink is borrowed, not owned.
///
/// Generic over `Sink<Message>` (axum's split WS sender is a `SplitSink` that
/// implements `Sink<Message>`) so the slow-close behavior is unit-testable with
/// a fake sink — no real socket required.
async fn run_ws_writer<S, E>(
    outbound_rx: &mut mpsc::Receiver<WsOutbound>,
    ws_tx: &mut S,
    slow_close: &tokio_util::sync::CancellationToken,
    close_flush_budget: Duration,
    pending_resync: &WsPendingResync,
) where
    S: futures::Sink<axum::extract::ws::Message, Error = E> + Unpin,
{
    use futures::SinkExt;
    const WS_RESYNC_INTERLEAVE_INTERVAL: usize = 64;
    let mut need_close = false;
    let mut drained_since_resync: usize = 0;

    loop {
        if slow_close.is_cancelled() {
            need_close = true;
            break;
        }

        let msg = if drained_since_resync >= WS_RESYNC_INTERLEAVE_INTERVAL
            && pending_resync.has_pending()
        {
            if let Some(frame) = pending_resync.take_next() {
                drained_since_resync = 0;
                frame
            } else {
                continue;
            }
        } else {
            match outbound_rx.try_recv() {
                Ok(m) => {
                    drained_since_resync = drained_since_resync.saturating_add(1);
                    m
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    if let Some(frame) = pending_resync.take_next() {
                        drained_since_resync = 0;
                        frame
                    } else {
                        let notified = pending_resync.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if let Some(frame) = pending_resync.take_next() {
                            drained_since_resync = 0;
                            frame
                        } else {
                            let next = tokio::select! {
                                biased;
                                _ = slow_close.cancelled() => {
                                    need_close = true;
                                    break;
                                }
                                msg = outbound_rx.recv() => match msg {
                                    Some(m) => {
                                        drained_since_resync = drained_since_resync.saturating_add(1);
                                        Some(m)
                                    }
                                    None => {
                                        if let Some(frame) = pending_resync.take_next() {
                                            drained_since_resync = 0;
                                            Some(frame)
                                        } else {
                                            break;
                                        }
                                    }
                                },
                                _ = &mut notified => None,
                            };
                            match next {
                                Some(m) => m,
                                None => continue,
                            }
                        }
                    }
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    if let Some(frame) = pending_resync.take_next() {
                        drained_since_resync = 0;
                        frame
                    } else {
                        break;
                    }
                }
            }
        };

        let json = match serde_json::to_string(&msg) {
            Ok(j) => j,
            Err(_) => continue,
        };
        // Race the socket send against slow-close: the writer may be stuck
        // here when the queue fills behind it.
        tokio::select! {
            biased;
            _ = slow_close.cancelled() => {
                need_close = true;
                break;
            }
            res = ws_tx.send(axum::extract::ws::Message::Text(json)) => {
                if res.is_err() {
                    break;
                }
            }
        }
    }
    if need_close {
        let _ = tokio::time::timeout(
            close_flush_budget,
            ws_tx.send(slow_consumer_close_message()),
        )
        .await;
    }
}

/// #1288 row 4: register a session child on the shutdown drain.
///
/// `None` means shutdown has closed admission and `task` was not started.
fn spawn_ws_task(
    state: &AppState,
    task: impl std::future::Future<Output = ()> + Send + 'static,
) -> Option<tokio::task::AbortHandle> {
    state.spawn_detached_with_abort(task)
}

fn backfill_reads_mut(stats: &WsOutboundStats) -> std::sync::MutexGuard<'_, WsBackfillReads> {
    stats
        .backfill_reads
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Drop handles whose tasks have already finished. The caller holds the
/// registry lock. Unfinished handles stay, matching
/// [`AppState::spawn_detached_with_abort`](super::state::AppState::spawn_detached_with_abort).
fn reap_finished_backfill_tasks(
    tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let pending = std::mem::take(tasks);
    let (finished, pending): (Vec<_>, Vec<_>) = pending
        .into_iter()
        .partition(tokio::task::JoinHandle::is_finished);
    *tasks = pending;
    finished
}

/// Register one history-backfill owner. Completed handles already in the
/// registry are dropped under this lock. The spawned task holds `stats` until
/// `task` finishes, so a later `drop(AppState)` does not detach a read that
/// still owns the store.
///
/// `false` once shutdown has closed admission. `task` is not started.
pub(super) fn track_backfill_task(
    stats: &Arc<WsOutboundStats>,
    task: impl std::future::Future<Output = ()> + Send + 'static,
) -> bool {
    let mut guard = backfill_reads_mut(stats);
    if !guard.open {
        return false;
    }
    reap_finished_backfill_tasks(&mut guard.tasks);
    let kept = Arc::clone(stats);
    guard.tasks.push(tokio::spawn(async move {
        let _custody = kept;
        task.await;
    }));
    true
}

/// Record that the shutdown wait ended while a backfill read was still owned.
pub(super) fn note_backfill_release_incomplete(stats: &WsOutboundStats) {
    stats
        .backfill_release_incomplete
        .store(true, Ordering::SeqCst);
}

/// Whether shutdown's backfill wait ended with a read still owned.
pub(super) fn backfill_release_incomplete(stats: &WsOutboundStats) -> bool {
    stats.backfill_release_incomplete.load(Ordering::SeqCst)
}

/// How many registered backfill reads have not finished.
#[cfg(test)]
pub(super) fn unfinished_backfill_reads(stats: &WsOutboundStats) -> usize {
    backfill_reads_mut(stats)
        .tasks
        .iter()
        .filter(|task| !task.is_finished())
        .count()
}

/// How many backfill handles the registry currently owns, finished or not.
#[cfg(test)]
pub(super) fn backfill_read_registry_len(stats: &WsOutboundStats) -> usize {
    backfill_reads_mut(stats).tasks.len()
}

/// Run `job` on the blocking pool and keep its `JoinHandle` until the read
/// finishes, including when the calling session is aborted.
///
/// `None` when shutdown has already closed backfill admission: the read is
/// not started. The session await is abortable; the registered task is not
/// dropped by that abort. [`await_ws_backfill_reads`] waits for it up to one
/// grace period and leaves it owned if it is still running.
async fn ws_history_query<T, F>(
    state: &AppState,
    job: F,
) -> Option<Result<T, tokio::task::JoinError>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    if state.shutdown_started.is_cancelled() {
        return None;
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    if !track_backfill_task(&state.ws_outbound_stats, async move {
        let result = tokio::task::spawn_blocking(job).await;
        let _ = tx.send(result);
    }) {
        return None;
    }
    rx.await.ok()
}

/// #1288: wait for history backfills the sessions started. Call this only
/// after those sessions have been aborted and joined, so no new read can
/// still be registering.
///
/// A running `spawn_blocking` query cannot be cancelled from here. This wait
/// stops at `bound`. Finished handles are reaped. A read still running stays
/// in the registry, and the function returns `false` so shutdown does not
/// report owner release. The read task holds `WsOutboundStats`, so the
/// handle remains after `AppState` is dropped.
pub(super) async fn await_ws_backfill_reads(state: &AppState, bound: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + bound;
    let (finished, waiting) = {
        let mut guard = backfill_reads_mut(&state.ws_outbound_stats);
        guard.open = false;
        let finished = reap_finished_backfill_tasks(&mut guard.tasks);
        let waiting = !guard.tasks.is_empty();
        (finished, waiting)
    };
    log_finished_backfill_tasks(finished).await;
    #[cfg(test)]
    if waiting {
        super::issue1288_ws_shutdown::mark_backfill_drain_waiting(state);
    }
    if !waiting {
        return true;
    }
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            let (finished, released) = {
                let mut guard = backfill_reads_mut(&state.ws_outbound_stats);
                let finished = reap_finished_backfill_tasks(&mut guard.tasks);
                let released = guard.tasks.is_empty();
                (finished, released)
            };
            log_finished_backfill_tasks(finished).await;
            return released;
        }
        tokio::time::sleep_until((now + Duration::from_millis(20)).min(deadline)).await;
        let (finished, released) = {
            let mut guard = backfill_reads_mut(&state.ws_outbound_stats);
            let finished = reap_finished_backfill_tasks(&mut guard.tasks);
            let released = guard.tasks.is_empty();
            (finished, released)
        };
        log_finished_backfill_tasks(finished).await;
        if released {
            return true;
        }
    }
}

async fn log_finished_backfill_tasks(finished: Vec<tokio::task::JoinHandle<()>>) {
    for task in finished {
        if let Err(error) = task.await {
            tracing::warn!("WS history backfill did not finish cleanly: {error}");
        }
    }
}

/// Stop children already admitted and drop the session row. Used when a
/// later child cannot be admitted because shutdown closed the registry.
async fn abandon_ws_session(
    state: &AppState,
    session_id: &str,
    children: &[tokio::task::AbortHandle],
) {
    for child in children {
        child.abort();
    }
    let removed = state.ws_sessions.write().await.remove(session_id);
    if let Some(session) = removed {
        note_if_live_visible_ended(state, &session);
    }
}

/// #1229: a topic backfill row is refused when its author is revoked or
/// Blocked. A row with no author stays. That row has no sender to check.
async fn history_backfill_author_refused(state: &AppState, author: Option<&str>) -> bool {
    match author {
        Some(author) => super::delivery_gate::stored_sender_delivery_refused(state, author).await,
        None => false,
    }
}

/// Replay stored direct-message rows onto a session queue.
///
/// Refusal is decided on each row as it is fed. A refused row is not hashed,
/// so a later live frame is not dropped if the sender is allowed again.
/// The hash set contains only rows that were fed.
async fn feed_direct_backfill_rows(
    state: &AppState,
    rows: &[crate::history::store::StoredRecord],
    include_protocol: bool,
    outbound_tx: &mpsc::Sender<WsOutbound>,
    stats: &WsOutboundStats,
) -> HashSet<[u8; 32]> {
    let mut hashes = HashSet::new();
    for row in rows {
        let record = &row.record;
        let class = crate::history::classify::classify_dm_content(&record.payload);
        if class.is_protocol && !include_protocol {
            continue;
        }
        if super::delivery_gate::stored_dm_delivery_refused(
            state,
            record.author_agent.as_deref(),
            record.author_machine.as_deref(),
        )
        .await
        {
            continue;
        }
        hashes.insert(*blake3::hash(&record.payload).as_bytes());
        let received_at = u64::try_from(record.seen_at_ms).unwrap_or_default();
        let out = WsOutbound::DirectMessage {
            sender: record.author_agent.clone().unwrap_or_default(),
            machine_id: record.author_machine.clone().unwrap_or_default(),
            payload: BASE64.encode(&record.payload),
            content_type: class.content_type.to_string(),
            received_at,
            received_at_utc: x0x_api::timestamp::try_format_utc_rfc3339_i64_ms(record.seen_at_ms),
            verified: matches!(
                record.provenance,
                crate::history::Provenance::VerifiedEnvelope
            ),
            trust_decision: None,
            observed_origin: None,
            direction: Some(record.direction.as_str()),
            request_id: record.logical_request_id.map(hex::encode),
            msg_id: Some(hex::encode(record.msg_id)),
        };
        if !feed_droppable(outbound_tx, out, stats) {
            break;
        }
    }
    hashes
}

/// Subscribe to navigation broadcasts (`call.*`, `gui.show`, `system.*`).
///
/// `handle_ws_connection` calls this before it inserts the session.
/// Broadcast does not replay. A `gui.show` sent once the session is visible
/// stays queued on this receiver.
fn subscribe_navigation(state: &AppState) -> broadcast::Receiver<super::sse::SseEvent> {
    state.broadcast_tx.subscribe()
}

/// Deduplication set for `(group_id, request_id)` join requests across WS backfill and live broadcast.
type SeenJoinRequests = Arc<std::sync::Mutex<HashSet<(String, String)>>>;

/// Deduplication of `grant.data_changed` across WS backfill and live broadcast.
type GrantDataGate = Arc<std::sync::Mutex<super::data_read::GrantDataReplayGate>>;

fn lock_grant_data_gate(
    gate: &GrantDataGate,
) -> std::sync::MutexGuard<'_, super::data_read::GrantDataReplayGate> {
    gate.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Replay up to `limit` retained `grant.data_changed` events, then send the
/// `live` marker. Needs a running writer: it feeds no faster than frames leave.
async fn replay_grant_data_changes(
    state: &Arc<AppState>,
    limit: usize,
    outbound_tx: &mpsc::Sender<WsOutbound>,
    stats: &WsOutboundStats,
    gate: &GrantDataGate,
    pending_resync: &WsPendingResync,
) {
    let window = Arc::new(tokio::sync::Semaphore::new(WS_REPLAY_WINDOW));
    for event in super::data_read::active_grant_data_changes_for_backfill(state, limit).await {
        let Ok(slot) = Arc::clone(&window).acquire_owned().await else {
            return;
        };
        // Fed under the lock, so a newer live event for the same store cannot
        // get into the queue first.
        let mut gate = lock_grant_data_gate(gate);
        if !gate.admit(&event) {
            continue;
        }
        let out = WsOutbound::GrantDataChanged {
            data: serde_json::to_value(&event).unwrap_or_default(),
            replay_slot: Some(Arc::new(slot)),
        };
        if feed_request_droppable(
            outbound_tx,
            out,
            stats,
            pending_resync,
            ResyncStream::GrantDataChanged,
        ) == FeedOutcome::Closed
        {
            return;
        }
    }
    lock_grant_data_gate(gate).finish_replay();
    let _ = outbound_tx
        .send(WsOutbound::Live {
            topic: "events".to_string(),
            quarantine: None,
        })
        .await;
}

async fn recv_optional_dm_req(
    rx: &mut Option<broadcast::Receiver<crate::dm_requests::DmRequestSummary>>,
) -> Result<crate::dm_requests::DmRequestSummary, broadcast::error::RecvError> {
    match rx {
        Some(inner) => inner.recv().await,
        None => std::future::pending().await,
    }
}

/// Queue the retained A2A pushes this session has not been given, after a
/// `resync` frame when it `lagged`.
///
/// The `resync` goes through the queue, not [`WsPendingResync`], because the
/// client must read it before the pushes that follow it.
///
/// Waits for queue space instead of closing the session: a replay that closed
/// a slow session would run again on every reconnect. Returns `false` when the
/// session is gone or closing.
async fn feed_missed_a2a_pushes(
    state: &AppState,
    cursor: &mut super::a2a_events::A2aPushCursor,
    tx: &mpsc::Sender<WsOutbound>,
    slow_close: &tokio_util::sync::CancellationToken,
    lagged: bool,
) -> bool {
    let feed = async {
        if lagged {
            let resync = WsOutbound::Resync {
                stream: super::a2a_events::A2A_RESYNC_STREAM.to_string(),
                topic: None,
            };
            tx.send(resync).await.ok()?;
        }
        for event in cursor.catch_up(state, None).await {
            tx.send(WsOutbound::A2aPush { data: event.data })
                .await
                .ok()?;
        }
        Some(())
    };
    tokio::select! {
        biased;
        () = slow_close.cancelled() => false,
        fed = feed => fed.is_some(),
    }
}

const WS_PASSTHROUGH_EVENT_PREFIXES: &[&str] = &[
    "direct_send.",
    "direct.request.",
    "group.",
    "grant.",
    "file:",
    "rider:",
    "kv:",
    "task:",
    "owner.",
    "presence.",
    "identity.",
    "system.",
    "harness.",
    super::harness_supervisor::HARNESS_UNREAD_MANUAL_WAKE_EVENT,
    "names.",
    "key_move.",
    "exec.",
];

fn is_ws_passthrough_broadcast_type(event_type: &str) -> bool {
    if matches!(
        event_type,
        super::sse::GROUP_JOIN_REQUEST_EVENT
            | super::sse::DIRECT_REQUEST_EVENT
            | super::data_read::GRANT_DATA_CHANGED_EVENT
            | super::data_read::GRANT_DATA_RESYNC_EVENT
            | super::system_events::HEALTH_VERDICT_EVENT
            | super::system_events::UPGRADE_STATE_EVENT
            | super::report::REPORT_RECEIVED_EVENT
            | super::routes::direct_outbox::DIRECT_SEND_EXPIRED_EVENT
            | super::routes::direct_outbox::DIRECT_SEND_DELIVERED_EVENT
            | super::system_events::NETWORK_RESUME_EVENT
    ) {
        return false;
    }
    event_type == "status"
        || WS_PASSTHROUGH_EVENT_PREFIXES
            .iter()
            .any(|prefix| event_type.starts_with(prefix))
}

async fn kv_or_task_identifier_visible_to_session(state: &AppState, id: &str) -> bool {
    if id == "x0x/group" || id.starts_with("x0x/group/") {
        let Some(gid) = id
            .strip_prefix("x0x/group/")
            .and_then(|rest| rest.split('/').next())
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        return super::sse::group_join_request_visible_to_actor(state, gid, false).await;
    }
    if id == "x0x.group" || id.starts_with("x0x.group.") {
        if let Some(scoped) = super::routes::tasks::parse_group_scoped_task_list_id(id) {
            if scoped.is_malformed() {
                return false;
            }
            return super::sse::group_join_request_visible_to_actor(state, &scoped.group_id, false)
                .await;
        }
        let Some(seg) = id
            .strip_prefix("x0x.group.")
            .and_then(|rest| rest.split('.').next())
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        let groups = state.named_groups.read().await;
        if let Some((_, info)) = super::resolve_group_entry_locked(&groups, seg) {
            return !super::group_access::is_home_or_owner_certified(info);
        }
        let mut matched = false;
        for info in groups.values() {
            let topic_matches = info.metadata_topic == id
                || info.discovery_card_topic.as_deref() == Some(id)
                || info.chat_topic_prefix == id
                || id
                    .strip_prefix(&info.chat_topic_prefix)
                    .is_some_and(|rest| rest.starts_with('.') || rest.starts_with('/'));
            if topic_matches {
                matched = true;
                if super::group_access::is_home_or_owner_certified(info) {
                    return false;
                }
            }
        }
        return matched;
    }
    if id == crate::groups::PUBLIC_GROUP_TOPIC_PREFIX || id.starts_with("x0x.groups.public.") {
        let Some(gid) = group_id_for_topic(id) else {
            return false;
        };
        return super::sse::group_join_request_visible_to_actor(state, gid, false).await;
    }
    if let Some(prefix) = id.strip_prefix("x0x-board-") {
        if prefix.is_empty() {
            return false;
        }
        let groups = state.named_groups.read().await;
        let mut matched = false;
        for (key, info) in groups.iter() {
            if key.starts_with(prefix) || info.stable_group_id().starts_with(prefix) {
                matched = true;
                if super::group_access::is_home_or_owner_certified(info) {
                    return false;
                }
            }
        }
        return matched;
    }
    true
}

/// Every identifier present must be a visible, non-empty string. A `null`
/// `store_id`/`list_id` is accepted only on the `"lagged": true` notice, which
/// names no store or list; an event that names nothing is withheld.
async fn kv_or_task_event_visible_to_session(state: &AppState, data: &serde_json::Value) -> bool {
    let lagged = data.get("lagged").and_then(serde_json::Value::as_bool) == Some(true);
    let mut has_identifier = false;
    let mut has_lag_null = false;
    for field in ["group_id", "store_id", "list_id", "topic"] {
        let Some(val) = data.get(field) else {
            continue;
        };
        if val.is_null() {
            if !lagged || !matches!(field, "store_id" | "list_id") {
                return false;
            }
            has_lag_null = true;
            continue;
        }
        let Some(id) = val.as_str().filter(|s| !s.is_empty()) else {
            return false;
        };
        let visible = if field == "group_id" {
            super::sse::group_join_request_visible_to_actor(state, id, false).await
        } else {
            kv_or_task_identifier_visible_to_session(state, id).await
        };
        if !visible {
            return false;
        }
        has_identifier = true;
    }
    has_identifier != has_lag_null
}

/// Owner-sync registers whose content a browser session token can read
/// (`GET /home`, `GET /sync/devices`).
const SESSION_READABLE_OWNER_REGISTERS: &[&str] = &["devices", "home"];

fn is_session_readable_register(register: &serde_json::Value) -> bool {
    register
        .as_str()
        .is_some_and(|name| SESSION_READABLE_OWNER_REGISTERS.contains(&name))
}

/// Remove from an `owner.synced` event the register names that a session token
/// must not learn about. Other events pass through unchanged.
pub(in crate::server) fn redact_passthrough_for_actor(
    mut event: super::sse::SseEvent,
    durable_owner: bool,
) -> super::sse::SseEvent {
    if !durable_owner && event.event_type == super::push_bridges::OWNER_SYNCED_EVENT {
        if let Some(registers) = event
            .data
            .get_mut("registers")
            .and_then(|r| r.as_array_mut())
        {
            registers.retain(is_session_readable_register);
        }
    }
    event
}

/// An unjoined group has no local policy to check, and its card is public
/// directory data. A group this install holds keeps the Home / OwnerCertified
/// fence.
async fn discovered_group_visible_to_session(state: &AppState, group_id: &str) -> bool {
    let groups = state.named_groups.read().await;
    super::resolve_group_entry_locked(&groups, group_id)
        .is_none_or(|(_, info)| !super::group_access::is_home_or_owner_certified(info))
}

pub(in crate::server) async fn passthrough_broadcast_visible_to_actor(
    state: &AppState,
    event: &super::sse::SseEvent,
    durable_owner: bool,
) -> bool {
    if durable_owner {
        return true;
    }
    // Fail closed for non-durable browser session tokens: allow only
    // session-readable or public namespaces, and apply the Home /
    // OwnerCertified group fence to group-scoped events.
    match event.event_type.as_str() {
        "status" | super::push_bridges::IDENTITY_REVOKED_EVENT => true,
        super::push_bridges::OWNER_SYNCED_EVENT => event
            .data
            .get("registers")
            .and_then(|r| r.as_array())
            .is_some_and(|registers| registers.iter().any(is_session_readable_register)),
        t if t.starts_with("file:")
            || t.starts_with("presence.")
            || t.starts_with("direct_send.")
            || t.starts_with("direct.request.") =>
        {
            true
        }
        t if t.starts_with("group.") => {
            let Some(gid) = event
                .data
                .get("group_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            else {
                return false;
            };
            if t == super::push_bridges::GROUP_DISCOVERED_EVENT {
                return discovered_group_visible_to_session(state, gid).await;
            }
            super::sse::group_join_request_visible_to_actor(state, gid, false).await
        }
        t if t.starts_with("kv:") || t.starts_with("task:") => {
            kv_or_task_event_visible_to_session(state, &event.data).await
        }
        _ => false,
    }
}

/// Forward `call.*`, `gui.show`, `system.*`, pending request notifications
/// (`group.join_request`, and `direct.request` on `/ws`), and actor-filtered
/// broadcast passthrough events (`WsOutbound::Broadcast`) onto one session
/// queue.
///
/// A hidden tab skips `gui.show`. Call events still forward. `None` means
/// shutdown has closed admission and the task was not started.
#[allow(clippy::too_many_arguments)]
fn spawn_navigation_forwarder(
    state: &Arc<AppState>,
    mut call_rx: broadcast::Receiver<super::sse::SseEvent>,
    mut dm_req_rx: Option<broadcast::Receiver<crate::dm_requests::DmRequestSummary>>,
    call_tx: mpsc::Sender<WsOutbound>,
    call_stats: Arc<WsOutboundStats>,
    call_slow_close: tokio_util::sync::CancellationToken,
    call_counted: Arc<AtomicBool>,
    show_visible: Arc<AtomicBool>,
    durable_owner: bool,
    allow_a2a: bool,
    seen_join_requests: SeenJoinRequests,
    grant_data_gate: GrantDataGate,
    pending_resync: Arc<WsPendingResync>,
) -> Option<tokio::task::AbortHandle> {
    let fwd_state = Arc::clone(state);
    spawn_ws_task(state, async move {
        let mut dm_req_open = dm_req_rx.is_some();
        let mut a2a_pushes = super::a2a_events::A2aPushCursor::default();
        if allow_a2a
            && !feed_missed_a2a_pushes(
                &fwd_state,
                &mut a2a_pushes,
                &call_tx,
                &call_slow_close,
                false,
            )
            .await
        {
            return;
        }
        loop {
            tokio::select! {
                res = call_rx.recv() => {
                    let event = match res {
                        Ok(event) => event,
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(
                                skipped,
                                "[6/6 x0xd] WS navigation forwarder lagged behind broadcast stream"
                            );
                            if durable_owner {
                                pending_resync.mark_lagged(ResyncStream::GrantDataChanged);
                            }
                            pending_resync.mark_broadcast_lagged();
                            if allow_a2a
                                && !feed_missed_a2a_pushes(
                                    &fwd_state,
                                    &mut a2a_pushes,
                                    &call_tx,
                                    &call_slow_close,
                                    true,
                                )
                                .await
                            {
                                break;
                            }
                            continue;
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    };
                    if super::a2a_events::is_a2a_event(&event)
                        && (!super::a2a_events::live_a2a_event_allowed(
                            &fwd_state,
                            &event,
                            allow_a2a,
                        )
                        .await
                            || !a2a_pushes.admit_live(&event))
                    {
                        continue;
                    }
                    let out = match event.event_type.as_str() {
                        "call.incoming" => WsOutbound::CallIncoming { call: event.data },
                        "call.state" => WsOutbound::CallState { call: event.data },
                        super::system_events::HEALTH_VERDICT_EVENT => {
                            WsOutbound::SystemHealthVerdict { data: event.data }
                        }
                        super::system_events::UPGRADE_STATE_EVENT => {
                            WsOutbound::SystemUpgradeState { data: event.data }
                        }
                        super::report::REPORT_RECEIVED_EVENT => {
                            WsOutbound::SystemReportReceived { data: event.data }
                        }
                        super::a2a_events::A2A_STREAM_EVENT => {
                            WsOutbound::A2aStream { data: event.data }
                        }
                        super::a2a_events::A2A_STREAM_END_EVENT => {
                            WsOutbound::A2aStreamEnd { data: event.data }
                        }
                        super::a2a_events::A2A_PUSH_EVENT => {
                            WsOutbound::A2aPush { data: event.data }
                        }
                        super::routes::direct_outbox::DIRECT_SEND_EXPIRED_EVENT => {
                            WsOutbound::DirectSendExpired { data: event.data }
                        }
                        super::routes::direct_outbox::DIRECT_SEND_DELIVERED_EVENT => {
                            WsOutbound::DirectSendDelivered { data: event.data }
                        }
                        super::routes::direct_outbox::DIRECT_SEND_FAILED_EVENT => {
                            WsOutbound::DirectSendFailed { data: event.data }
                        }
                        super::routes::direct_outbox::DIRECT_SEND_CANCELLED_EVENT => {
                            WsOutbound::DirectSendCancelled { data: event.data }
                        }
                        super::routes::DIRECT_REQUEST_ACCEPTED_EVENT => {
                            WsOutbound::DirectRequestAccepted { data: event.data }
                        }
                        super::routes::DIRECT_REQUEST_DROPPED_EVENT => {
                            WsOutbound::DirectRequestDropped { data: event.data }
                        }
                        super::system_events::NETWORK_RESUME_EVENT => {
                            WsOutbound::SystemNetworkResume { data: event.data }
                        }
                        super::harness_supervisor::HARNESS_UNREAD_MANUAL_WAKE_EVENT => {
                            WsOutbound::HarnessUnreadManualWake { data: event.data }
                        }
                        super::harness_supervisor::FOREIGN_WAKE_BLOCKED_EVENT => {
                            WsOutbound::HarnessForeignWakeBlocked { data: event.data }
                        }
                        super::harness_supervisor::FOREIGN_WAKE_UNBLOCKED_EVENT => {
                            WsOutbound::HarnessForeignWakeUnblocked { data: event.data }
                        }
                        super::sse::GROUP_JOIN_REQUEST_EVENT => {
                            let gid = event
                                .data
                                .get("group_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let rid = event
                                .data
                                .get("request_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            if !super::sse::group_join_request_visible_to_actor(
                                &fwd_state,
                                gid,
                                durable_owner,
                            )
                            .await
                            {
                                continue;
                            }
                            if !gid.is_empty() && !rid.is_empty() {
                                if let Ok(mut guard) = seen_join_requests.lock() {
                                    if guard.remove(&(gid.to_string(), rid.to_string())) {
                                        continue;
                                    }
                                }
                            }
                            WsOutbound::GroupJoinRequest { data: event.data }
                        }
                        super::data_read::GRANT_DATA_CHANGED_EVENT => {
                            if !durable_owner
                                || !lock_grant_data_gate(&grant_data_gate).admit_live(&event.data)
                            {
                                continue;
                            }
                            WsOutbound::GrantDataChanged {
                                data: event.data,
                                replay_slot: None,
                            }
                        }
                        super::data_read::GRANT_DATA_RESYNC_EVENT => {
                            if durable_owner {
                                pending_resync.mark_lagged(ResyncStream::GrantDataChanged);
                            }
                            continue;
                        }
                        super::push_bridges::IDENTITY_REVOKED_RESYNC_EVENT => WsOutbound::Resync {
                            stream: super::push_bridges::IDENTITY_REVOKED_EVENT.to_string(),
                            topic: None,
                        },
                        "gui.show" => {
                            // `POST /gui/show` does not use this broadcast. It
                            // confirms a slot on the session queue first. A full
                            // queue here still drops the frame and closes the
                            // socket, and reconnect does not replay the broadcast.
                            if !show_visible.load(Ordering::Acquire) {
                                continue;
                            }
                            let view = event
                                .data
                                .get("view")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let banner = event
                                .data
                                .get("banner")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let agent_id = event
                                .data
                                .get("agent_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let machine_id = event
                                .data
                                .get("machine_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let rider = event
                                .data
                                .get("rider")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            let request_id = event
                                .data
                                .get("request_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            WsOutbound::GuiShow {
                                view,
                                banner,
                                agent_id,
                                machine_id,
                                rider,
                                request_id,
                            }
                        }
                        event_type if super::sse::is_group_lifecycle_event(event_type) => {
                            let Some(event) = super::sse::filter_group_lifecycle_event_for_actor(
                                &fwd_state,
                                event,
                                durable_owner,
                            )
                            .await
                            else {
                                continue;
                            };
                            WsOutbound::Broadcast(event)
                        }
                        event_type if is_ws_passthrough_broadcast_type(event_type) => {
                            if !passthrough_broadcast_visible_to_actor(
                                &fwd_state,
                                &event,
                                durable_owner,
                            )
                            .await
                            {
                                continue;
                            }
                            WsOutbound::Broadcast(redact_passthrough_for_actor(
                                event,
                                durable_owner,
                            ))
                        }
                        _ => continue,
                    };
                    let kept = match &out {
                        WsOutbound::GroupJoinRequest { .. } => {
                            feed_request_droppable(
                                &call_tx,
                                out,
                                &call_stats,
                                &pending_resync,
                                ResyncStream::GroupJoinRequest,
                            ) != FeedOutcome::Closed
                        }
                        WsOutbound::GrantDataChanged { .. } => {
                            feed_request_droppable(
                                &call_tx,
                                out,
                                &call_stats,
                                &pending_resync,
                                ResyncStream::GrantDataChanged,
                            ) != FeedOutcome::Closed
                        }
                        WsOutbound::DirectSendDelivered { .. } => {
                            feed_request_droppable(
                                &call_tx,
                                out,
                                &call_stats,
                                &pending_resync,
                                ResyncStream::DirectSend,
                            ) != FeedOutcome::Closed
                        }
                        WsOutbound::Broadcast(ev)
                            if ev.event_type.starts_with("group.join_request.") =>
                        {
                            feed_request_droppable(
                                &call_tx,
                                out,
                                &call_stats,
                                &pending_resync,
                                ResyncStream::GroupJoinRequest,
                            ) != FeedOutcome::Closed
                        }
                        WsOutbound::Broadcast(ev)
                            if ev.event_type == "file:request"
                                || ev.event_type == super::sse::GROUP_SECURE_MESSAGE_EVENT =>
                        {
                            feed_request_droppable(
                                &call_tx,
                                out,
                                &call_stats,
                                &pending_resync,
                                ResyncStream::Broadcast,
                            ) != FeedOutcome::Closed
                        }
                        WsOutbound::Broadcast(ev) if ev.event_type == "file:progress" => {
                            feed_below_critical_reserve(&call_tx, out, &call_stats)
                                != FeedOutcome::Closed
                        }
                        _ => feed_critical(
                            &call_tx,
                            out,
                            &call_stats,
                            &call_slow_close,
                            &call_counted,
                        ),
                    };
                    if !kept {
                        break;
                    }
                }
                res = recv_optional_dm_req(&mut dm_req_rx), if dm_req_open => {
                    match res {
                        Ok(summary) => {
                            let out = WsOutbound::DirectRequest {
                                data: serde_json::to_value(&summary).unwrap_or_default(),
                            };
                            if feed_request_droppable(
                                &call_tx,
                                out,
                                &call_stats,
                                &pending_resync,
                                ResyncStream::DirectRequest,
                            ) == FeedOutcome::Closed
                            {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(
                                skipped,
                                "[6/6 x0xd] WS navigation forwarder lagged behind dm_requests stream"
                            );
                            pending_resync.mark_lagged(ResyncStream::DirectRequest);
                            if call_tx.is_closed() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            dm_req_open = false;
                        }
                    }
                }
            }
        }
    })
}

/// Navigation arm plus the session row it protects.
struct ArmedNavigation {
    forwarder: tokio::task::AbortHandle,
    /// `broadcast_tx.receiver_count()` on the line before `ws_sessions.insert`.
    /// The navigation receiver is already included. Tests use this to fail the
    /// old insert-then-subscribe order.
    #[cfg(test)]
    receivers_at_insert: usize,
}

/// Subscribe, start the navigation forwarder, then insert `session`.
///
/// A spawn failure returns `None` before the insert. The caller must not
/// abandon a session in that case: nothing was advertised.
/// Resolve the token the upgrade captured, then queue its banner.
///
/// Refresh may already have moved the banner. The returned token is the
/// one the socket stores. Only a visible tab (`gui=1`) takes the banner
/// here. That tab is already visible, so a later `gui.visible` true does
/// not take it again.
fn open_gui_show_for_upgrade(
    state: &AppState,
    outbound_tx: &mpsc::Sender<WsOutbound>,
    visible: bool,
    captured: Option<&str>,
) -> (Option<String>, Option<crate::gui::PendingGuiShow>) {
    let token = captured.map(|token| state.gui_show.current_gui_session_token(token));
    let opened = queue_pending_gui_show(state, outbound_tx, visible, token.as_deref());
    (token, opened)
}

/// Queue the show this window was opened for, before the session is visible.
///
/// Only a visible GUI tab (`gui=1`) may take it. `session_token` is the
/// token the socket will store. A take still follows a refresh that lands
/// after that resolve. An agent socket leaves every pending show queued.
/// The returned value is what was queued, so the caller can put it back
/// when the session is not admitted.
fn queue_pending_gui_show(
    state: &AppState,
    outbound_tx: &mpsc::Sender<WsOutbound>,
    visible: bool,
    session_token: Option<&str>,
) -> Option<crate::gui::PendingGuiShow> {
    if !visible {
        return None;
    }
    let token = session_token?;
    let pending = state
        .gui_show
        .take_pending_for_session(token, std::time::Instant::now())?;
    match outbound_tx.try_send(outbound_gui_show(pending.clone())) {
        Ok(()) => Some(pending),
        Err(_) => {
            state.gui_show.enqueue_pending(pending);
            None
        }
    }
}

/// Point a GUI socket at the token from `POST /auth/session/refresh`.
///
/// The pending banner is rebound in that same refresh. A socket looks the
/// banner up by the token stored on it. A socket that is already registered
/// is updated here. An upgrade that authenticated with `from_token` but has
/// not registered yet still holds that token: the successor is recorded
/// first, and registration adopts it before the session is inserted.
pub(super) async fn rebind_gui_ws_tokens(state: &AppState, from_token: &str, to_token: &str) {
    if from_token.is_empty() || to_token.is_empty() || from_token == to_token {
        return;
    }
    state
        .gui_show
        .note_gui_session_successor(from_token, to_token);
    let mut sessions = state.ws_sessions.write().await;
    for session in sessions.values_mut() {
        adopt_refreshed_gui_token(session, state);
    }
}

/// Store the token the pending banner uses now.
///
/// Call this while holding `ws_sessions`'s write lock. Refresh records the
/// successor before it takes that lock, then updates sockets under it, so a
/// registration cannot keep a token the banner has already left.
fn adopt_refreshed_gui_token(session: &mut WsSession, state: &AppState) {
    let Some(token) = session.gui_session_token.clone() else {
        return;
    };
    let current = state.gui_show.current_gui_session_token(&token);
    if current != token {
        session.gui_session_token = Some(current);
    }
}

#[cfg(test)]
async fn arm_navigation_and_advertise_session(
    state: &Arc<AppState>,
    session: WsSession,
    outbound_tx: &mpsc::Sender<WsOutbound>,
    stats: &Arc<WsOutboundStats>,
    slow_close: &tokio_util::sync::CancellationToken,
    slow_close_counted: &Arc<AtomicBool>,
) -> Option<ArmedNavigation> {
    let seen_join_requests = Arc::new(std::sync::Mutex::new(HashSet::new()));
    let grant_data_gate = GrantDataGate::default();
    let pending_resync = Arc::new(WsPendingResync::default());
    arm_navigation_and_advertise_session_with_auth(
        state,
        session,
        outbound_tx,
        stats,
        slow_close,
        slow_close_counted,
        true,
        true,
        seen_join_requests,
        grant_data_gate,
        pending_resync,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn arm_navigation_and_advertise_session_with_auth(
    state: &Arc<AppState>,
    mut session: WsSession,
    outbound_tx: &mpsc::Sender<WsOutbound>,
    stats: &Arc<WsOutboundStats>,
    slow_close: &tokio_util::sync::CancellationToken,
    slow_close_counted: &Arc<AtomicBool>,
    durable_owner: bool,
    direct_include_protocol: bool,
    seen_join_requests: SeenJoinRequests,
    grant_data_gate: GrantDataGate,
    pending_resync: Arc<WsPendingResync>,
) -> Option<ArmedNavigation> {
    let call_rx = subscribe_navigation(state);
    // `/ws/direct` receives `direct.request` via `direct_handle` (with backfill
    // dedupe), so only non-direct `/ws` connections subscribe here.
    let dm_req_rx = (!session.receives_direct).then(|| state.dm_requests.subscribe());
    let allow_a2a = durable_owner && (!session.receives_direct || direct_include_protocol);
    let show_visible = Arc::clone(&session.visible_gui);
    let forwarder = spawn_navigation_forwarder(
        state,
        call_rx,
        dm_req_rx,
        outbound_tx.clone(),
        Arc::clone(stats),
        slow_close.clone(),
        Arc::clone(slow_close_counted),
        show_visible,
        durable_owner,
        allow_a2a,
        seen_join_requests,
        grant_data_gate,
        pending_resync,
    )?;
    // The route confirms this queue before it reports `navigated`. The
    // sender has to be on the session before insert: that insert is what
    // makes the tab visible to `POST /gui/show`.
    session.show_outbound = Some(outbound_tx.clone());
    // Sample immediately before insert. Subscribe and spawn are above this
    // line. Moving the insert above them drops `receivers_at_insert` back to
    // the pre-subscribe count and fails
    // `visible_gui_subscribes_before_it_is_advertised`.
    #[cfg(test)]
    let receivers_at_insert = state.broadcast_tx.receiver_count();
    let mut sessions = state.ws_sessions.write().await;
    adopt_refreshed_gui_token(&mut session, state);
    let session_id = session.id.clone();
    sessions.insert(session_id, session);
    Some(ArmedNavigation {
        forwarder,
        #[cfg(test)]
        receivers_at_insert,
    })
}

/// The next typing indicator. Never resolves without a subscription, so the
/// `select!` arm stays idle for a connection that did not opt in.
async fn recv_optional_typing(
    rx: &mut Option<broadcast::Receiver<crate::typing::TypingIndicator>>,
) -> crate::typing::TypingIndicator {
    if let Some(rx) = rx {
        loop {
            match rx.recv().await {
                Ok(typing) => return typing,
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }
    std::future::pending().await
}

/// Core WebSocket connection lifecycle.
#[allow(clippy::too_many_arguments)]
async fn handle_ws_connection(
    socket: axum::extract::ws::WebSocket,
    state: Arc<AppState>,
    direct_mode: bool,
    backfill: Option<usize>,
    direct_include_protocol: bool,
    direct_include_typing: bool,
    durable_owner: bool,
    visible_gui: bool,
    session_token: Option<String>,
    session_link: Option<crate::server::auth::SessionLink>,
) {
    use axum::extract::ws::Message;
    use futures::StreamExt as FutStreamExt;

    let visible_gui = visible_gui_flag(visible_gui);
    let session_id = uuid::Uuid::new_v4().to_string();
    let (mut ws_tx, mut ws_rx) = socket.split();
    // WS1.1: bounded outbound queue (was the only unbounded channel in
    // production). A stalled local reader plus a remote flood can no longer
    // grow daemon memory without bound.
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<WsOutbound>(WS_OUTBOUND_CAPACITY);
    // Per-session slow-consumer close token. A DM/keepalive feeder that hits a
    // Full outbound queue cancels this token; the writer then sends a WS
    // Close(1013) and the reader loop breaks so teardown runs.
    let slow_close = tokio_util::sync::CancellationToken::new();
    // Count-once guard: DM and keepalive feeders may both observe Full in the
    // same window; only the first should count a slow-consumer close.
    let slow_close_counted = Arc::new(AtomicBool::new(false));
    let stats = Arc::clone(&state.ws_outbound_stats);
    let pending_resync = Arc::new(WsPendingResync::default());

    // Queue this window's pending show before the session is visible.
    // A newer `gui.show` broadcast is delivered after that frame, so it
    // cannot be overwritten by the view this window was opened for.
    // If the forwarder is not admitted, put the pending show back.
    // Resolve the upgrade token first. Refresh may already have moved
    // the banner, and a `gui=1` tab will not take it on a later
    // `gui.visible` because it is already visible.
    let (session_token, opened_show) = open_gui_show_for_upgrade(
        &state,
        &outbound_tx,
        visible_gui.load(Ordering::Acquire),
        session_token.as_deref(),
    );

    // Control frame: drop-on-full, never close. Queued before the forwarder
    // starts, which replays retained A2A pushes at once.
    let agent_id = hex::encode(state.agent.agent_id().as_bytes());
    feed_droppable(
        &outbound_tx,
        WsOutbound::Connected {
            session_id: session_id.clone(),
            agent_id,
        },
        &stats,
    );

    // Subscribe and start the gui.show forwarder, then insert. A concurrent
    // show can observe the session as soon as the insert returns. Broadcast
    // does not replay, so the receiver must already exist. Do not insert the
    // session before this call.
    let session = WsSession {
        id: session_id.clone(),
        subscribed_topics: HashSet::new(),
        receives_direct: direct_mode,
        visible_gui: Arc::clone(&visible_gui),
        gui_session_token: session_token.clone(),
        requested_visible: AtomicBool::new(visible_gui.load(Ordering::Relaxed)),
        visible_mu: Mutex::new(()),
        reveal_inflight: Arc::new(AtomicUsize::new(0)),
        topic_forwarders: HashMap::new(),
        show_outbound: None,
    };
    let seen_join_requests = Arc::new(std::sync::Mutex::new(HashSet::new()));
    let grant_data_gate: GrantDataGate = Arc::new(std::sync::Mutex::new(
        super::data_read::GrantDataReplayGate::new(!direct_mode && backfill.is_some()),
    ));
    let Some(armed) = arm_navigation_and_advertise_session_with_auth(
        &state,
        session,
        &outbound_tx,
        &stats,
        &slow_close,
        &slow_close_counted,
        durable_owner,
        direct_include_protocol,
        Arc::clone(&seen_join_requests),
        Arc::clone(&grant_data_gate),
        Arc::clone(&pending_resync),
    )
    .await
    else {
        // The forwarder was not admitted. The session was not inserted.
        if let Some(pending) = opened_show {
            state.gui_show.enqueue_pending(pending);
        }
        return;
    };
    let call_forwarder = armed.forwarder;
    // `gui=1` means the tab wants to be visible at connect. Stamp that
    // only when this socket holds a live GUI session, the same gate as
    // reveal and hide. An agent socket with `gui=1` and no session does
    // not count. A later hide records that instant. It does not clear
    // `last_gui_visible_at`.
    if visible_gui.load(Ordering::Acquire) {
        note_connected_gui_visibility(&state, &session_id).await;
    }

    tracing::info!(session_id = %session_id, direct_mode, "WebSocket session opened");

    // Spawn writer task: outbound_rx → ws_tx. Races BOTH the frame arrival and
    // each socket send against the slow-consumer token — the writer may be
    // blocked in `ws_tx.send()` flushing to a stalled socket when the queue
    // fills behind it, so the token must interrupt the send too, not just the
    // recv. On slow-close it sends a WS Close(1013) within its flush budget
    // (`[ws] slow_close_flush_ms`, default 2s), then exits even if the close
    // frame cannot flush (the reader is stalled) — and RETURNS THE SINK so
    // cleanup below can keep the socket open for the grace window and retry
    // the flush (#287: dropping the sink here is what turned the documented
    // close into an abrupt reset on hosts whose buffers outlast the budget).
    let writer_session_id = session_id.clone();
    let writer_slow_close = slow_close.clone();
    let writer_flush_budget = state.ws_slow_close_flush;
    let writer_pending_resync = Arc::clone(&pending_resync);
    // The drain owns the writer. The oneshot still returns the sink so the
    // close sequence below can finish the #287 grace flush.
    let (sink_tx, sink_rx) = tokio::sync::oneshot::channel();
    let Some(writer_abort) = spawn_ws_task(&state, async move {
        run_ws_writer(
            &mut outbound_rx,
            &mut ws_tx,
            &writer_slow_close,
            writer_flush_budget,
            &writer_pending_resync,
        )
        .await;
        tracing::debug!(session_id = %writer_session_id, "WebSocket writer stopped");
        let _ = sink_tx.send(ws_tx);
    }) else {
        abandon_ws_session(&state, &session_id, &[call_forwarder]).await;
        return;
    };

    // If direct mode, spawn a forwarder for direct messages and DM requests
    let direct_handle = if direct_mode {
        let mut typing_rx =
            direct_include_typing.then(|| state.agent.direct_messaging().subscribe_typing());
        // Live taps FIRST (ADR-0023 seam rule), then the optional stored
        // backfill, then the `live` marker, then the live forwarder.
        let mut direct_rx = state.agent.subscribe_direct();
        let mut dm_req_rx = state.dm_requests.subscribe();
        let mut dm_backfill_hashes: Option<std::collections::HashSet<[u8; 32]>> = None;
        let mut seen_dm_request_ids: HashSet<String> = HashSet::new();
        if let Some(limit) = backfill {
            if let Some(history) = state.agent.history() {
                let store = Arc::clone(history.store());
                let q = crate::history::HistoryQuery {
                    scope_kind: Some(crate::history::Scope::Dm(String::new()).kind()),
                    limit,
                    ..Default::default()
                };
                match ws_history_query(&state, move || {
                    #[cfg(test)]
                    {
                        super::issue1288_ws_shutdown::park_backfill_hold(&store);
                        crate::history::store::prepare_query_lock_park();
                    }
                    store.query(&q)
                })
                .await
                {
                    Some(Ok(Ok(mut rows))) => {
                        rows.reverse(); // newest-first → oldest-first replay
                                        // #1229: refuse the agent, a revoked originating
                                        // machine, and a revoked agent–machine binding.
                                        // Only fed rows enter the dedupe set.
                        dm_backfill_hashes = Some(
                            feed_direct_backfill_rows(
                                &state,
                                &rows,
                                direct_include_protocol,
                                &outbound_tx,
                                &stats,
                            )
                            .await,
                        );
                    }
                    Some(Ok(Err(e))) => {
                        tracing::warn!(session_id = %session_id, "direct WS backfill query failed: {e}");
                    }
                    Some(Err(e)) => {
                        tracing::warn!(session_id = %session_id, "direct WS backfill join failed: {e}");
                    }
                    None => {
                        tracing::debug!(session_id = %session_id, "direct WS backfill skipped during shutdown");
                    }
                }
            }
            if limit > 0 {
                let dm_store = Arc::clone(&state.dm_requests);
                let now_ms = crate::dm::now_unix_ms();
                let capped = limit.clamp(1, crate::dm_requests::MAX_TOTAL_REQUESTS);
                match ws_history_query(&state, move || dm_store.list(None, None, capped, now_ms))
                    .await
                {
                    Some(Ok(Ok(mut entries))) => {
                        entries.reverse(); // oldest-first replay
                        for entry in entries {
                            let summary = entry.to_summary();
                            let out = WsOutbound::DirectRequest {
                                data: serde_json::to_value(&summary).unwrap_or_default(),
                            };
                            match feed_request_droppable(
                                &outbound_tx,
                                out,
                                &stats,
                                &pending_resync,
                                ResyncStream::DirectRequest,
                            ) {
                                FeedOutcome::Sent => {
                                    seen_dm_request_ids.insert(summary.id);
                                }
                                FeedOutcome::DroppedFull => {}
                                FeedOutcome::Closed => break,
                            }
                        }
                    }
                    Some(Ok(Err(e))) => {
                        tracing::warn!(session_id = %session_id, "direct WS dm_requests backfill failed: {e}");
                    }
                    Some(Err(e)) => {
                        tracing::warn!(session_id = %session_id, "direct WS dm_requests backfill join failed: {e}");
                    }
                    None => {
                        tracing::debug!(session_id = %session_id, "direct WS dm_requests backfill skipped during shutdown");
                    }
                }
            }
            // Marker is unconditional once backfill was requested.
            feed_droppable(
                &outbound_tx,
                WsOutbound::Live {
                    topic: "direct".to_string(),
                    // ADR-0066 §3d is group-scoped. This is the `/ws/direct`
                    // DM backfill (the ADR's `ws.rs:527` census anchor); it
                    // replays `dm:` scopes only, so there is no group whose
                    // marker could apply — exactly as slice 4 leaves `dm:`
                    // scopes unannotated on the REST side.
                    quarantine: None,
                },
                &stats,
            );
        }
        let tx = outbound_tx.clone();
        let sid = session_id.clone();
        let dm_stats = Arc::clone(&stats);
        let dm_slow_close = slow_close.clone();
        let dm_counted = Arc::clone(&slow_close_counted);
        let dm_pending_resync = Arc::clone(&pending_resync);
        let admitted = spawn_ws_task(&state, async move {
            let mut dedupe = dm_backfill_hashes;
            let mut seen_req_ids = seen_dm_request_ids;
            let mut dm_req_open = true;
            loop {
                tokio::select! {
                    maybe_msg = direct_rx.recv() => {
                        let Some(msg) = maybe_msg else {
                            break;
                        };
                        let evicted = direct_rx.take_evicted();
                        if evicted > 0 {
                            tracing::warn!(evicted, session_id = %sid, "[6/6 x0xd] direct WS session lost queued direct messages");
                            let resync = WsOutbound::Resync {
                                stream: super::sse::DIRECT_MESSAGE_RESYNC_STREAM.to_string(),
                                topic: None,
                            };
                            if !feed_critical(&tx, resync, &dm_stats, &dm_slow_close, &dm_counted) {
                                break;
                            }
                        }
                        if msg
                            .trust_decision
                            .is_some_and(|d| d != crate::trust::TrustDecision::Accept)
                        {
                            continue;
                        }
                        let Some(content_type) = super::sse::accept_live_direct_message(
                            &msg,
                            direct_include_protocol,
                            &mut dedupe,
                        ) else {
                            continue;
                        };
                        let out = WsOutbound::DirectMessage {
                            sender: hex::encode(msg.sender.as_bytes()),
                            machine_id: hex::encode(msg.machine_id.as_bytes()),
                            payload: BASE64.encode(&msg.payload),
                            content_type: content_type.to_string(),
                            received_at: msg.received_at,
                            received_at_utc: x0x_api::timestamp::try_format_utc_rfc3339_ms(
                                msg.received_at,
                            ),
                            verified: msg.verified,
                            trust_decision: msg.trust_decision.map(|d| d.to_string()),
                            observed_origin: msg.observed_origin.clone(),
                            direction: None,
                            request_id: msg.request_id().map(str::to_string),
                            msg_id: msg.msg_id().map(str::to_string),
                        };
                        // DMs are fire-and-forget (DirectSubscriberQueue, drop-oldest,
                        // 8192 deep — no retaining inbox behind subscribe_direct), so a
                        // full outbound queue means the reader is stalled: close 1013.
                        if !feed_critical(&tx, out, &dm_stats, &dm_slow_close, &dm_counted) {
                            break;
                        }
                    }
                    typing = recv_optional_typing(&mut typing_rx) => {
                        let out = WsOutbound::DirectTyping {
                            sender: hex::encode(typing.sender.as_bytes()),
                            machine_id: hex::encode(typing.machine_id.as_bytes()),
                            active: typing.active,
                            received_at_ms: typing.received_at_ms,
                            received_at_utc: x0x_api::timestamp::format_utc_rfc3339_ms(
                                typing.received_at_ms,
                            ),
                        };
                        if feed_below_critical_reserve(&tx, out, &dm_stats) == FeedOutcome::Closed {
                            break;
                        }
                    }
                    res = dm_req_rx.recv(), if dm_req_open => {
                        match res {
                            Ok(summary) => {
                                if seen_req_ids.remove(&summary.id) {
                                    continue;
                                }
                                let out = WsOutbound::DirectRequest {
                                    data: serde_json::to_value(&summary).unwrap_or_default(),
                                };
                                if feed_request_droppable(
                                    &tx,
                                    out,
                                    &dm_stats,
                                    &dm_pending_resync,
                                    ResyncStream::DirectRequest,
                                ) == FeedOutcome::Closed
                                {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                tracing::warn!(
                                    skipped,
                                    session_id = %sid,
                                    "[6/6 x0xd] direct WS forwarder lagged behind dm_requests stream"
                                );
                                dm_pending_resync.mark_lagged(ResyncStream::DirectRequest);
                                if tx.is_closed() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => {
                                dm_req_open = false;
                            }
                        }
                    }
                }
            }
            tracing::debug!(session_id = %sid, "Direct message forwarder stopped");
        });
        if admitted.is_none() {
            abandon_ws_session(&state, &session_id, &[writer_abort, call_forwarder]).await;
            return;
        }
        admitted
    } else {
        None
    };

    let mut feeders = vec![call_forwarder];
    feeders.extend(direct_handle);

    if let (false, Some(limit)) = (direct_mode, backfill) {
        let limit = if durable_owner { limit } else { 0 };
        let replay_state = Arc::clone(&state);
        let replay_tx = outbound_tx.clone();
        let replay_stats = Arc::clone(&stats);
        let replay_gate = Arc::clone(&grant_data_gate);
        let replay_resync = Arc::clone(&pending_resync);
        // A task of its own: a reader that stalls during the replay must not
        // keep this session from seeing a close or a shutdown.
        let Some(replay) = spawn_ws_task(&state, async move {
            replay_grant_data_changes(
                &replay_state,
                limit,
                &replay_tx,
                &replay_stats,
                &replay_gate,
                &replay_resync,
            )
            .await;
        }) else {
            feeders.push(writer_abort);
            abandon_ws_session(&state, &session_id, &feeders).await;
            return;
        };
        feeders.push(replay);
    }

    // Spawn keepalive pinger (30s interval). The keepalive is the reliable
    // slow-consumer detector: every interval it tries to enqueue a Pong and,
    // on a Full queue, closes the session — so a stalled reader is closed
    // within ~one interval regardless of topic/DM flow.
    let keepalive_tx = outbound_tx.clone();
    let ka_stats = Arc::clone(&stats);
    let ka_slow_close = slow_close.clone();
    let ka_counted = Arc::clone(&slow_close_counted);
    let Some(keepalive) = spawn_ws_task(&state, async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            if !feed_critical(
                &keepalive_tx,
                WsOutbound::Pong,
                &ka_stats,
                &ka_slow_close,
                &ka_counted,
            ) {
                break;
            }
        }
    }) else {
        feeders.push(writer_abort);
        abandon_ws_session(&state, &session_id, &feeders).await;
        return;
    };

    // Reader loop: ws_rx → dispatch commands
    let mut shutdown_rx = state.shutdown_notify.subscribe();
    let reader_slow_close = slow_close.clone();
    let session_ended = async {
        match &session_link {
            Some(link) => link.ended().await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(session_ended);
    let mut ended_by_session = false;
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                tracing::info!(session_id = %session_id, "Closing WebSocket session due to daemon shutdown");
                break;
            }
            () = &mut session_ended => {
                tracing::info!(session_id = %session_id, "Closing WebSocket session: its browser session ended");
                ended_by_session = true;
                break;
            }
            _ = reader_slow_close.cancelled() => {
                tracing::info!(
                    session_id = %session_id,
                    "Closing WebSocket session: slow consumer (outbound queue saturated)"
                );
                break;
            }
            maybe_msg = futures::StreamExt::next(&mut ws_rx) => {
                let Some(Ok(msg)) = maybe_msg else {
                    break;
                };
                match msg {
                    Message::Text(text) => {
                        handle_ws_command_with_dedupe(
                            &state,
                            &session_id,
                            &text,
                            &outbound_tx,
                            &stats,
                            durable_owner,
                            Some(&seen_join_requests),
                            Some(&pending_resync),
                        )
                        .await;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        }
    }

    // Cleanup: remove session, abort per-session forwarders.
    // A live visible tab records this instant before the row is dropped.
    let removed = state.ws_sessions.write().await.remove(&session_id);
    let subscribed_topics = if let Some(session) = removed {
        note_if_live_visible_ended(&state, &session);
        let mut subscribed_topics = session.subscribed_topics;
        for (topic, handle) in session.topic_forwarders {
            subscribed_topics.insert(topic);
            handle.abort();
        }
        subscribed_topics
    } else {
        HashSet::new()
    };

    // Clean up shared subscriptions for topics where this was the last WS subscriber
    for topic in &subscribed_topics {
        cleanup_ws_topic_if_empty(&state, topic, &session_id).await;
    }

    // Retire the feeders and drop the last outbound sender so the writer can
    // observe channel closure and exit on its own.
    keepalive.abort();
    for feeder in &feeders {
        feeder.abort();
    }
    drop(outbound_tx);

    // Close sequence (#287, one documented contract):
    //   slow_close fires → writer attempts Close(1013) within its flush
    //   budget → writer exits and RETURNS the sink → cleanup holds the sink
    //   open for the remainder of the grace window, retrying the flush →
    //   a client that resumes draining inside the grace receives Close(1013)
    //   → grace expires → sink drops, teardown proceeds.
    // The old shape only awaited the writer's own budget: once that expired
    // against a stalled socket the writer task ended, `ws_tx` dropped with
    // it, and the client saw a connection reset instead of the documented
    // close frame (the #149 grace comment described this exact failure but
    // the grace was inert once the writer had already exited). Holding the
    // sink does NOT unbound memory: the outbound queue and feeders are gone;
    // only the OS socket persists for the bounded grace.
    let grace_deadline = tokio::time::Instant::now() + WS_SLOW_CLOSE_GRACE;
    match tokio::time::timeout_at(grace_deadline, sink_rx).await {
        Ok(Ok(mut ws_tx_back)) => {
            if slow_close.is_cancelled() {
                // Slow-consumer close: the writer's flush budget may have
                // expired with Close(1013) queued but unwritten. Keep
                // retrying the flush of whatever the writer left queued
                // until the grace deadline — draining the kernel backlog
                // is exactly what lets the frame through.
                let _ = tokio::time::timeout_at(
                    grace_deadline,
                    futures::SinkExt::flush(&mut ws_tx_back),
                )
                .await;
            }
            if ended_by_session {
                let close = Message::Close(Some(axum::extract::ws::CloseFrame {
                    code: axum::extract::ws::close_code::POLICY,
                    reason: "session ended".into(),
                }));
                let _ = tokio::time::timeout_at(
                    grace_deadline,
                    futures::SinkExt::send(&mut ws_tx_back, close),
                )
                .await;
            }
            // Ordinary teardown (client Close / channel end / send error):
            // nothing is pending; drop the sink immediately at scope end.
        }
        Ok(Err(_closed)) => {
            // The writer ended without handing the sink back (it was aborted,
            // or the task failed). Nothing to hold open.
            tracing::debug!(
                session_id = %session_id,
                "WebSocket writer ended without returning the sink"
            );
        }
        Err(_) => {
            // Still inside its own flush budget at the grace deadline (e.g.
            // a flush budget configured past the grace): bounded teardown
            // wins, as before. The drain also joins this task.
            writer_abort.abort();
        }
    }

    tracing::info!(session_id = %session_id, "WebSocket session closed");
    // The close grace above is a few seconds. Agent teardown can outlast it,
    // so a session the drain never joins has already released `state` when
    // `shutdown_and_wait` returns. Tests park that last await; the drain
    // aborts it. Unarmed, this returns immediately.
    #[cfg(test)]
    super::issue1288_ws_shutdown::park_session_if_armed().await;
}

/// Remove a session from a shared topic subscription; clean up if last subscriber.
async fn cleanup_ws_topic_if_empty(state: &AppState, topic: &str, session_id: &str) {
    let mut ws_topics = state.ws_topics.write().await;
    let should_remove = if let Some(ts) = ws_topics.get_mut(topic) {
        ts.subscribers.remove(session_id);
        ts.subscribers.is_empty()
    } else {
        false
    };
    if should_remove {
        if let Some(ts) = ws_topics.remove(topic) {
            ts.forwarder.abort();
            tracing::debug!(
                topic,
                "Cleaned up shared WS subscription (last subscriber left)"
            );
        }
    }
}

/// Live gossip `message` frame.
///
/// `transport_msg_id` is copied from the notification. History backfill does
/// not use this helper: a stored row has no validated gossip header id.
fn live_topic_message(
    topic: String,
    note: &crate::gossip::pubsub::PubSubNotification,
) -> WsOutbound {
    let received_at = crate::dm::now_unix_ms();
    WsOutbound::Message {
        topic,
        payload: BASE64.encode(&note.message.payload),
        origin: note
            .message
            .sender
            .map(|sender| hex::encode(sender.as_bytes())),
        received_at,
        received_at_utc: x0x_api::timestamp::try_format_utc_rfc3339_ms(received_at),
        transport_msg_id: note.transport_msg_id.map(|id| id.to_hex()),
        // Raw live gossip plane: outside ADR-0066 row 25, and the one
        // per-frame path that takes no marker lock.
        quarantine: None,
    }
}

/// ADR 0083 origin banner for one GUI socket.
fn outbound_gui_show(pending: crate::gui::PendingGuiShow) -> WsOutbound {
    WsOutbound::GuiShow {
        view: pending.view,
        banner: pending.banner,
        agent_id: pending.agent_id,
        machine_id: pending.machine_id,
        rider: pending.rider,
        request_id: pending.request_id,
    }
}

async fn resolve_group_id_for_join_backfill(state: &AppState, topic: &str) -> Option<String> {
    if let Some(gid) = group_id_for_topic(topic) {
        return Some(gid.to_string());
    }
    let groups = state.named_groups.read().await;
    groups
        .values()
        .find(|info| info.metadata_topic == topic)
        .map(|info| info.stable_group_id().to_string())
}

/// Dispatch an inbound WebSocket JSON command.
#[cfg(test)]
async fn handle_ws_command(
    state: &Arc<AppState>,
    session_id: &str,
    text: &str,
    tx: &mpsc::Sender<WsOutbound>,
    stats: &WsOutboundStats,
    durable_owner: bool,
) {
    handle_ws_command_with_dedupe(
        state,
        session_id,
        text,
        tx,
        stats,
        durable_owner,
        None,
        None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_ws_command_with_dedupe(
    state: &Arc<AppState>,
    session_id: &str,
    text: &str,
    tx: &mpsc::Sender<WsOutbound>,
    stats: &WsOutboundStats,
    durable_owner: bool,
    seen_join_requests: Option<&SeenJoinRequests>,
    pending_resync: Option<&Arc<WsPendingResync>>,
) {
    let cmd: WsInbound = match serde_json::from_str(text) {
        Ok(c) => c,
        Err(e) => {
            feed_droppable(
                tx,
                WsOutbound::Error {
                    message: format!("invalid command: {e}"),
                },
                stats,
            );
            return;
        }
    };

    match cmd {
        WsInbound::Ping => {
            feed_droppable(tx, WsOutbound::Pong, stats);
        }

        WsInbound::Subscribe {
            topics,
            backfill,
            publishers,
        } => {
            if backfill.is_some() {
                state.record_owner_history_read(&crate::server::rider_auth::ActorContext::Owner {
                    durable: durable_owner,
                });
            }
            // #2473: per-session publisher policy. WS sessions share one
            // gossip subscription per topic, so the filter runs in this
            // session's own forwarder and backfill.
            let publisher_policy = publishers.unwrap_or_default();
            // Shared fan-out: one gossip subscription per topic, broadcast to all WS sessions
            let mut handles = Vec::new();
            let already_subscribed = {
                let sessions = state.ws_sessions.read().await;
                let Some(session) = sessions.get(session_id) else {
                    return;
                };
                session.subscribed_topics.clone()
            };
            let mut requested_topics = HashSet::new();
            const MAX_WS_TOPICS_PER_SESSION: usize = 64;
            for topic in &topics {
                // #195: per-session topic cap — an authenticated client could
                // otherwise spawn an unbounded number of per-topic forwarder
                // tasks (one gossip sub + broadcast + forward task each).
                if already_subscribed.len() + requested_topics.len() >= MAX_WS_TOPICS_PER_SESSION {
                    tracing::warn!(
                        target: "x0x::ws",
                        cap = MAX_WS_TOPICS_PER_SESSION,
                        "WS Subscribe per-session topic cap reached — ignoring further topics"
                    );
                    break;
                }
                if !requested_topics.insert(topic.clone()) || already_subscribed.contains(topic) {
                    continue;
                }

                let Some(broadcast_rx) = ({
                    let mut ws_topics = state.ws_topics.write().await;
                    if let Some(ts) = ws_topics.get_mut(topic) {
                        // Existing shared channel — just subscribe and track
                        ts.subscribers.insert(session_id.to_string());
                        Some(ts.channel.subscribe())
                    } else {
                        // First WS subscriber — create gossip sub + broadcast + forwarder
                        let (broadcast_tx, broadcast_rx) = broadcast::channel::<WsOutbound>(256);
                        let mut subscribers = HashSet::new();
                        subscribers.insert(session_id.to_string());

                        let forwarder =
                            if let Ok(mut gossip_sub) = state.agent.subscribe(topic).await {
                                let btx = broadcast_tx.clone();
                                let topic_clone = topic.clone();
                                spawn_ws_task(state, async move {
                                    while let Some(note) = gossip_sub.recv_notification().await {
                                        let out = live_topic_message(topic_clone.clone(), &note);
                                        let _ = btx.send(out);
                                    }
                                })
                            } else {
                                // No-op if subscribe failed. Still tracked so
                                // shutdown joins it with the other children.
                                spawn_ws_task(state, async {})
                            };
                        if let Some(forwarder) = forwarder {
                            ws_topics.insert(
                                topic.clone(),
                                SharedTopicState {
                                    channel: broadcast_tx,
                                    subscribers,
                                    forwarder,
                                },
                            );
                            Some(broadcast_rx)
                        } else {
                            // Shutdown closed admission before this topic's
                            // forwarder could start. Do not publish a shared
                            // subscription that nothing will drain.
                            None
                        }
                    }
                }) else {
                    break;
                };

                if let Some(resync) = pending_resync {
                    resync.track_topic(topic);
                }

                // ADR-0023 backfill-then-live: the live tap (broadcast_rx,
                // obtained ABOVE) is established before the store query runs
                // — the seam rule. Stored frames are fed first, then the
                // `live` marker; frames that raced into the broadcast buffer
                // during the query are deduped by payload hash below.
                let mut backfill_hashes: Option<std::collections::HashSet<[u8; 32]>> = None;
                if let Some(spec) = backfill.as_ref() {
                    // ADR-0066 §3d (row 25): durable operator markers are
                    // resolved once per subscribed topic. Session visibility
                    // is checked at each emission after the store query.
                    // Non-group topics remain byte-identical.
                    let durable_quarantine = if durable_owner {
                        topic_fork_quarantine_annotation(state, topic).await
                    } else {
                        None
                    };
                    if let Some(history) = state.agent.history() {
                        let store = Arc::clone(history.store());
                        let q = crate::history::HistoryQuery {
                            scope: Some(crate::history::Scope::Topic(topic.clone())),
                            limit: spec.limit,
                            ..Default::default()
                        };
                        match ws_history_query(state, move || {
                            #[cfg(test)]
                            {
                                super::issue1288_ws_shutdown::park_backfill_hold(&store);
                                crate::history::store::prepare_query_lock_park();
                            }
                            store.query(&q)
                        })
                        .await
                        {
                            Some(Ok(Ok(mut rows))) => {
                                // query returns newest-first; emit oldest-first.
                                rows.reverse();
                                let mut hashes = std::collections::HashSet::new();
                                let mut standing = super::standing_cache::StandingCache::default();
                                for row in &rows {
                                    let r = &row.record;
                                    // #1229: topic history is replayed without
                                    // the live revocation and Blocked checks.
                                    // Apply them here, before the frame leaves.
                                    if history_backfill_author_refused(
                                        state,
                                        r.author_agent.as_deref(),
                                    )
                                    .await
                                    {
                                        continue;
                                    }
                                    // #2473: a trusted-only session does not
                                    // replay rows from untrusted publishers.
                                    if !super::publisher_policy::page_publisher_allowed(
                                        state,
                                        publisher_policy,
                                        r.author_agent.as_deref(),
                                        &mut standing,
                                    )
                                    .await
                                    {
                                        continue;
                                    }
                                    hashes.insert(*blake3::hash(&r.payload).as_bytes());
                                    let received_at =
                                        u64::try_from(r.seen_at_ms).unwrap_or_default();
                                    let out = WsOutbound::Message {
                                        topic: topic.clone(),
                                        payload: BASE64.encode(&r.payload),
                                        origin: r.author_agent.clone(),
                                        received_at,
                                        received_at_utc:
                                            x0x_api::timestamp::try_format_utc_rfc3339_i64_ms(
                                                r.seen_at_ms,
                                            ),
                                        // History replay has no gossip header id.
                                        transport_msg_id: None,
                                        // Every replayed frame is annotated,
                                        // per the ADR's §3d fixture clause.
                                        // A session checks its CURRENT seat
                                        // before each frame, including after a
                                        // slow store query or mid-replay revoke.
                                        quarantine: if durable_owner {
                                            durable_quarantine.clone()
                                        } else {
                                            session_topic_fork_quarantine_annotation(state, topic)
                                                .await
                                        },
                                    };
                                    if !feed_topic_droppable(
                                        tx,
                                        out,
                                        stats,
                                        pending_resync.map(Arc::as_ref),
                                        topic,
                                    ) {
                                        break;
                                    }
                                }
                                backfill_hashes = Some(hashes);
                            }
                            Some(Ok(Err(e))) => {
                                tracing::warn!(topic = %topic, "WS backfill query failed: {e}");
                            }
                            Some(Err(e)) => {
                                tracing::warn!(topic = %topic, "WS backfill join failed: {e}");
                            }
                            None => {
                                tracing::debug!(topic = %topic, "WS backfill skipped during shutdown");
                            }
                        }
                    }
                    if spec.limit > 0 {
                        if let Some(group_id) =
                            resolve_group_id_for_join_backfill(state, topic).await
                        {
                            let pending = super::sse::pending_group_join_requests_for_actor(
                                state,
                                durable_owner,
                                Some(&group_id),
                                spec.limit,
                            )
                            .await;
                            for (gid, rid, data) in pending {
                                if let Some(seen) = seen_join_requests {
                                    if let Ok(mut guard) = seen.lock() {
                                        guard.insert((gid.clone(), rid.clone()));
                                    }
                                }
                                let out = WsOutbound::GroupJoinRequest { data };
                                let outcome = if let Some(resync) = pending_resync {
                                    feed_request_droppable(
                                        tx,
                                        out,
                                        stats,
                                        resync,
                                        ResyncStream::GroupJoinRequest,
                                    )
                                } else {
                                    match tx.try_send(out) {
                                        Ok(()) => FeedOutcome::Sent,
                                        Err(mpsc::error::TrySendError::Full(_)) => {
                                            stats
                                                .ws_outbound_dropped
                                                .fetch_add(1, Ordering::Relaxed);
                                            FeedOutcome::DroppedFull
                                        }
                                        Err(mpsc::error::TrySendError::Closed(_)) => {
                                            FeedOutcome::Closed
                                        }
                                    }
                                };
                                if outcome != FeedOutcome::Sent {
                                    if let Some(seen) = seen_join_requests {
                                        if let Ok(mut guard) = seen.lock() {
                                            guard.remove(&(gid, rid));
                                        }
                                    }
                                }
                                if outcome == FeedOutcome::Closed {
                                    break;
                                }
                            }
                        }
                    }
                    // The marker is emitted even when the store is disabled
                    // or empty so clients can rely on its presence whenever
                    // they requested backfill.
                    feed_droppable(
                        tx,
                        WsOutbound::Live {
                            topic: topic.clone(),
                            quarantine: if durable_owner {
                                durable_quarantine
                            } else {
                                session_topic_fork_quarantine_annotation(state, topic).await
                            },
                        },
                        stats,
                    );
                }

                // Per-session forwarder: broadcast channel → session outbound
                let tx_clone = tx.clone();
                let fwd_stats = Arc::clone(&state.ws_outbound_stats);
                let fwd_state = Arc::clone(state);
                let fwd_resync = pending_resync.cloned();
                let fwd_topic = topic.clone();
                let Some(handle) = spawn_ws_task(state, async move {
                    let mut rx = broadcast_rx;
                    // Dedupe frames already delivered by backfill: drop live
                    // frames whose payload hash matches a backfilled row,
                    // each at most once; stop checking on first miss (the
                    // stream has passed the backfill horizon).
                    let mut dedupe = backfill_hashes;
                    loop {
                        match rx.recv().await {
                            Ok(mut msg) => {
                                // #2473: a trusted-only session drops live
                                // topic messages from untrusted publishers.
                                // Other frames on this channel (mentions)
                                // keep their own gates.
                                if let WsOutbound::Message { origin, .. } = &msg {
                                    if !super::publisher_policy::stored_publisher_allowed(
                                        &fwd_state,
                                        publisher_policy,
                                        origin.as_deref(),
                                    )
                                    .await
                                    {
                                        continue;
                                    }
                                }
                                if let Some(set) = dedupe.as_mut() {
                                    if let WsOutbound::Message { payload, .. } = &msg {
                                        match BASE64.decode(payload) {
                                            Ok(bytes) => {
                                                let h = *blake3::hash(&bytes).as_bytes();
                                                if set.remove(&h) {
                                                    if set.is_empty() {
                                                        dedupe = None;
                                                    }
                                                    continue;
                                                }
                                                dedupe = None;
                                            }
                                            Err(_) => {
                                                dedupe = None;
                                            }
                                        }
                                    }
                                }
                                // Mention frames share a broadcast channel,
                                // so redact per subscriber at delivery time.
                                // Raw live gossip messages carry no marker and
                                // never take this roster lock.
                                if !durable_owner {
                                    if let WsOutbound::Mention {
                                        group_id,
                                        quarantine: Some(_),
                                        ..
                                    } = &msg
                                    {
                                        if !session_has_active_group_membership(
                                            &fwd_state, group_id,
                                        )
                                        .await
                                        {
                                            if let WsOutbound::Mention { quarantine, .. } = &mut msg
                                            {
                                                *quarantine = None;
                                            }
                                        }
                                    }
                                }
                                // Topic frames are droppable on a full queue;
                                // never close.
                                if !feed_topic_droppable(
                                    &tx_clone,
                                    msg,
                                    &fwd_stats,
                                    fwd_resync.as_deref(),
                                    &fwd_topic,
                                ) {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(n)) => {
                                tracing::warn!("WS session lagged, skipped {n} messages");
                                if let Some(resync) = &fwd_resync {
                                    resync.mark_topic_lost(&fwd_topic);
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }) else {
                    // The shared subscription was recorded above. Drop this
                    // session's seat so a forwarder that shutdown will not
                    // track is not left running for it.
                    if let Some(resync) = pending_resync {
                        resync.untrack_topic(topic);
                    }
                    cleanup_ws_topic_if_empty(state, topic, session_id).await;
                    break;
                };
                handles.push((topic.clone(), handle));
            }

            // Store handles in session for cleanup
            let mut orphaned_handles = Vec::new();
            {
                let mut sessions = state.ws_sessions.write().await;
                if let Some(session) = sessions.get_mut(session_id) {
                    for (topic, handle) in handles {
                        session.subscribed_topics.insert(topic.clone());
                        if let Some(previous) = session.topic_forwarders.insert(topic, handle) {
                            previous.abort();
                        }
                    }
                } else {
                    orphaned_handles = handles;
                }
            }
            for (topic, handle) in orphaned_handles {
                handle.abort();
                cleanup_ws_topic_if_empty(state, &topic, session_id).await;
            }

            feed_droppable(tx, WsOutbound::Subscribed { topics }, stats);
        }

        WsInbound::Unsubscribe { topics } => {
            let mut handles = Vec::new();
            let mut topics_to_cleanup = Vec::new();
            if let Some(session) = state.ws_sessions.write().await.get_mut(session_id) {
                let mut requested_topics = HashSet::new();
                for t in &topics {
                    if !requested_topics.insert(t.clone()) {
                        continue;
                    }
                    let removed_subscription = session.subscribed_topics.remove(t);
                    if let Some(handle) = session.topic_forwarders.remove(t) {
                        handles.push(handle);
                        topics_to_cleanup.push(t.clone());
                    } else if removed_subscription {
                        topics_to_cleanup.push(t.clone());
                    }
                }
            }
            for handle in handles {
                handle.abort();
            }
            for topic in &topics_to_cleanup {
                if let Some(resync) = pending_resync {
                    resync.untrack_topic(topic);
                }
                cleanup_ws_topic_if_empty(state, topic, session_id).await;
            }
            feed_droppable(tx, WsOutbound::Unsubscribed { topics }, stats);
        }

        WsInbound::Publish { topic, payload } => {
            let bytes = match decode_base64_payload(&payload) {
                Ok(b) => b,
                Err(_) => {
                    feed_droppable(
                        tx,
                        WsOutbound::Error {
                            message: "invalid base64 in payload".to_string(),
                        },
                        stats,
                    );
                    return;
                }
            };

            if let Err(e) = state.agent.publish(&topic, bytes).await {
                tracing::error!("ws publish failed: {e}");
                feed_droppable(
                    tx,
                    WsOutbound::Error {
                        message: "publish failed".to_string(),
                    },
                    stats,
                );
            }
        }

        WsInbound::SendDirect { agent_id, payload } => {
            let aid = match parse_agent_id_hex(&agent_id) {
                Ok(id) => id,
                Err(e) => {
                    feed_droppable(tx, WsOutbound::Error { message: e }, stats);
                    return;
                }
            };

            // Trust check — reject blocked agents (matches REST /direct/send behavior)
            {
                let contacts = state.contacts.read().await;
                if let Some(contact) = contacts.get(&aid) {
                    if contact.trust_level == TrustLevel::Blocked {
                        feed_droppable(
                            tx,
                            WsOutbound::Error {
                                message: "agent is blocked".to_string(),
                            },
                            stats,
                        );
                        return;
                    }
                }
            }

            let bytes = match decode_base64_payload(&payload) {
                Ok(b) => b,
                Err(_) => {
                    feed_droppable(
                        tx,
                        WsOutbound::Error {
                            message: "invalid base64 in payload".to_string(),
                        },
                        stats,
                    );
                    return;
                }
            };

            // Gui-show frames are signed by this daemon on `POST /gui/show`
            // only. A session connection and a durable-owner connection are
            // both refused, matching REST `/direct/send`.
            if crate::gui::remote::classify_prefix(&bytes).is_some() {
                feed_droppable(
                    tx,
                    WsOutbound::Error {
                        message: crate::gui::remote::GENERIC_SEND_REFUSAL.to_string(),
                    },
                    stats,
                );
                return;
            }

            if crate::typing::is_typing_payload(&bytes) {
                feed_droppable(
                    tx,
                    WsOutbound::Error {
                        message: crate::typing::GENERIC_SEND_REFUSAL.to_string(),
                    },
                    stats,
                );
                return;
            }

            if crate::dm::is_reserved_owner_rider_dm_payload(&bytes) {
                feed_droppable(
                    tx,
                    WsOutbound::Error {
                        message: crate::dm::OWNER_RIDER_DM_GENERIC_SEND_REFUSAL.to_string(),
                    },
                    stats,
                );
                return;
            }

            // #2477: raw certificate disclosure payloads cannot be sent over
            // generic WS send_direct by any caller, matching REST `/direct/send`.
            if bytes.starts_with(x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX) {
                feed_droppable(
                    tx,
                    WsOutbound::Error {
                        message: "cert_disclosure_generic_send_refused".to_string(),
                    },
                    stats,
                );
                return;
            }

            // Issue #446 (review round 2): reserved exec frames must not
            // be craftable over a session-authenticated WS connection —
            // same egress fence as REST /direct/send. The connection's
            // actor class was resolved once at upgrade.
            if bytes.starts_with(crate::exec::EXEC_DM_PREFIX) && !durable_owner {
                feed_droppable(
                    tx,
                    WsOutbound::Error {
                        message:
                            "reserved exec payloads via send_direct require the durable API token"
                                .to_string(),
                    },
                    stats,
                );
                return;
            }

            // #2384: a message makes its recipient a contact, as on REST
            // `/direct/send`. An exec frame is not a message.
            let makes_contact = !bytes.starts_with(crate::exec::EXEC_DM_PREFIX);
            let a2a_outbound = state.a2a_tracker.observe_outbound(&aid, &bytes);
            match state
                .agent
                .send_direct_with_config(&aid, bytes, direct_message_send_config())
                .await
            {
                Ok(_) => {
                    a2a_outbound.confirm(&state.broadcast_tx);
                    if makes_contact {
                        super::routes::contacts::note_dm_interaction(state, aid).await;
                    }
                }
                Err(e) => {
                    tracing::error!("ws send_direct failed: {e}");
                    feed_droppable(
                        tx,
                        WsOutbound::Error {
                            message: "send failed".to_string(),
                        },
                        stats,
                    );
                }
            }
        }

        WsInbound::GuiBlock { agent_id } => {
            let aid = match parse_agent_id_hex(&agent_id) {
                Ok(id) => id,
                Err(e) => {
                    feed_droppable(tx, WsOutbound::Error { message: e }, stats);
                    return;
                }
            };
            if let Err(message) = super::routes::gui_show::apply_gui_block(state, aid) {
                feed_droppable(tx, WsOutbound::Error { message }, stats);
            }
        }

        WsInbound::GuiVisible { visible } => {
            let (reveal, ended_visible) = {
                let sessions = state.ws_sessions.read().await;
                let Some(session) = sessions.get(session_id) else {
                    return;
                };
                // Stay hidden until the pending frame is queued. A show that
                // arrives after that frame must not be overwritten by the
                // view this tab was opened for. Store every request. The
                // reveal that is waiting for a slot applies the latest one
                // when the frame fits, so a later show or hide wins.
                let ended_visible = !visible
                    && session.visible_with_live_session(|token| state.sessions.is_valid(token));
                let reveal = begin_gui_visibility_request(session, visible);
                (reveal, ended_visible)
            };
            if ended_visible {
                record_live_visibility_end(state);
            }
            if let Some(token) = reveal {
                if let Some(pending) = state
                    .gui_show
                    .take_pending_for_session(&token, std::time::Instant::now())
                {
                    match tx.try_send(outbound_gui_show(pending.clone())) {
                        Ok(()) => {
                            apply_requested_gui_visibility(state, session_id).await;
                        }
                        Err(_) => {
                            // The queue is full or gone. Hold the show until
                            // a slot accepts it. Stay hidden while it waits.
                            let armed = {
                                let sessions = state.ws_sessions.read().await;
                                if let Some(session) = sessions.get(session_id) {
                                    begin_queued_reveal(session);
                                    true
                                } else {
                                    false
                                }
                            };
                            if !armed {
                                state.gui_show.enqueue_pending(pending);
                                return;
                            }
                            // The worker holds this AppState until a slot
                            // accepts the frame. The shutdown drain must own
                            // that task. A closed admission does not start it:
                            // the banner goes back and the waiting reveal ends.
                            let worker_state = Arc::clone(state);
                            let worker_tx = tx.clone();
                            let worker_session = session_id.to_string();
                            let queued = pending.clone();
                            if spawn_ws_task(state, async move {
                                let frame = outbound_gui_show(queued.clone());
                                let sent = worker_tx.send(frame).await.is_ok();
                                finish_queued_reveal(&worker_state, &worker_session, sent).await;
                                if !sent {
                                    worker_state.gui_show.enqueue_pending(queued);
                                }
                            })
                            .is_none()
                            {
                                finish_queued_reveal(state, session_id, false).await;
                                state.gui_show.enqueue_pending(pending);
                            }
                        }
                    }
                } else {
                    apply_requested_gui_visibility(state, session_id).await;
                }
            }
        }
    }
}

fn visibility_lock(session: &WsSession) -> std::sync::MutexGuard<'_, ()> {
    session
        .visible_mu
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Record `gui.visible`. Returns the session token when a hidden tab asks
/// to be shown and this socket has a token to match a pending banner.
fn begin_gui_visibility_request(session: &WsSession, visible: bool) -> Option<String> {
    let _guard = visibility_lock(session);
    session.requested_visible.store(visible, Ordering::Release);
    if !visible {
        session.set_visible_gui(false);
        return None;
    }
    if session.is_visible_gui() {
        return None;
    }
    session.gui_session_token()
}

fn begin_queued_reveal(session: &WsSession) {
    let _guard = visibility_lock(session);
    session.reveal_inflight.fetch_add(1, Ordering::AcqRel);
}

/// Mark the tab visible when the latest request is a show and no reveal
/// is still waiting for a queue slot.
fn restore_requested_visibility(session: &WsSession) {
    let _guard = visibility_lock(session);
    if session.reveal_inflight.load(Ordering::Acquire) == 0
        && session.requested_visible.load(Ordering::Acquire)
    {
        session.set_visible_gui(true);
    }
}

async fn apply_requested_gui_visibility(state: &AppState, session_id: &str) {
    let record = if let Some(session) = state.ws_sessions.read().await.get(session_id) {
        let was_visible = session.is_visible_gui();
        restore_requested_visibility(session);
        !was_visible && live_gui_session(state, session)
    } else {
        false
    };
    if record {
        note_gui_tab_visible(state);
    }
}

/// The queued frame has left the wait. Apply the latest visibility request
/// when the send was accepted and this was the last waiting reveal.
async fn finish_queued_reveal(state: &AppState, session_id: &str, sent: bool) {
    let became_visible = {
        let sessions = state.ws_sessions.read().await;
        let Some(session) = sessions.get(session_id) else {
            return;
        };
        let _guard = visibility_lock(session);
        let was_visible = session.is_visible_gui();
        session.reveal_inflight.fetch_sub(1, Ordering::AcqRel);
        if sent
            && session.reveal_inflight.load(Ordering::Acquire) == 0
            && session.requested_visible.load(Ordering::Acquire)
        {
            session.set_visible_gui(true);
        }
        !was_visible && live_gui_session(state, session)
    };
    if became_visible {
        note_gui_tab_visible(state);
    }
}

/// A tab that just became visible still holds a live session token.
fn live_gui_session(state: &AppState, session: &WsSession) -> bool {
    session.visible_with_live_session(|token| state.sessions.is_valid(token))
}

/// Stamp visibility for a `gui=1` connect when that socket is a live GUI.
///
/// [`handle_ws_connection`] calls this after the session is inserted.
/// The session must be visible and hold a token the store still accepts.
async fn note_connected_gui_visibility(state: &AppState, session_id: &str) {
    let live = state
        .ws_sessions
        .read()
        .await
        .get(session_id)
        .is_some_and(|session| live_gui_session(state, session));
    if live {
        note_gui_tab_visible(state);
    }
}

/// Record the last time a GUI tab became visible.
///
/// Hiding a live tab and disconnecting its socket store that later instant
/// through `record_live_visibility_end`. Neither path clears the stamp.
fn note_gui_tab_visible(state: &AppState) {
    state.gui_show.note_gui_visible(unix_secs_now());
}

/// A live visible tab hid or its socket disconnected.
///
/// The stamp becomes this instant when it is later than the stored
/// become-visible time. A hidden tab and an expired session do not move it.
fn note_if_live_visible_ended(state: &AppState, session: &WsSession) {
    if session.visible_with_live_session(|token| state.sessions.is_valid(token)) {
        record_live_visibility_end(state);
    }
}

/// Store the current unix time as the last moment a live tab was visible.
fn record_live_visibility_end(state: &AppState) {
    super::routes::gui_show::record_visibility_end(state, unix_secs_now());
}

fn unix_secs_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// A full outbound queue with one pending origin banner. The receiver stays
/// in this value so the reveal worker remains blocked on `send` until the
/// caller drops it or the shutdown drain aborts the worker.
#[cfg(test)]
pub(super) struct FullQueueBannerHold {
    _tx: mpsc::Sender<WsOutbound>,
    _rx: mpsc::Receiver<WsOutbound>,
    pub(super) reveal_inflight: usize,
    pub(super) visible: bool,
    pub(super) pending: bool,
}

/// Drive the real full-queue `gui.visible` path. The returned hold keeps the
/// only queue slot occupied, so the banner worker stays parked on send.
#[cfg(test)]
pub(super) async fn arm_full_queue_banner_reveal(state: &Arc<AppState>) -> FullQueueBannerHold {
    let token = "full-queue-shutdown";
    let session_id = "full-queue-shutdown";
    state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
        view: "network".to_string(),
        banner: "Opened by test on test".to_string(),
        agent_id: "aa".repeat(32),
        machine_id: "bb".repeat(32),
        rider: false,
        request_id: "req".to_string(),
        session_token: token.to_string(),
        created_at: std::time::Instant::now(),
    });
    state.ws_sessions.write().await.insert(
        session_id.to_string(),
        WsSession {
            id: session_id.to_string(),
            subscribed_topics: HashSet::new(),
            receives_direct: false,
            visible_gui: visible_gui_flag(false),
            gui_session_token: Some(token.to_string()),
            requested_visible: AtomicBool::new(false),
            visible_mu: Mutex::new(()),
            reveal_inflight: Arc::new(AtomicUsize::new(0)),
            topic_forwarders: HashMap::new(),
            show_outbound: None,
        },
    );
    let (tx, rx) = mpsc::channel::<WsOutbound>(1);
    let stats = WsOutboundStats::default();
    tx.try_send(WsOutbound::Pong)
        .expect("fill the only outbound slot");
    handle_ws_command(
        state,
        session_id,
        r#"{"type":"gui.visible","visible":true}"#,
        &tx,
        &stats,
        false,
    )
    .await;
    tokio::task::yield_now().await;
    let (reveal_inflight, visible) = {
        let sessions = state.ws_sessions.read().await;
        let session = sessions.get(session_id).expect("session");
        (
            session.reveal_inflight.load(Ordering::Acquire),
            session.is_visible_gui(),
        )
    };
    FullQueueBannerHold {
        _tx: tx,
        _rx: rx,
        reveal_inflight,
        visible,
        pending: state.gui_show.has_pending_session(token),
    }
}

// ---------------------------------------------------------------------------
// Embedded GUI
// ---------------------------------------------------------------------------

/// The embedded GUI HTML, compiled into the binary.
const GUI_HTML: &str = x0x_gui::INDEX_HTML;

/// GET /gui — serve the embedded GUI shell.
///
/// A11 amendment (26 Nov 2026): bare `GET /gui` serves the static HTML shell
/// with zero embedded credentials, plus anti-framing headers so other origins
/// cannot clickjack the local GUI.
pub(super) async fn serve_gui() -> impl IntoResponse {
    (
        [
            (
                axum::http::header::X_FRAME_OPTIONS,
                axum::http::HeaderValue::from_static("DENY"),
            ),
            (
                axum::http::header::CONTENT_SECURITY_POLICY,
                axum::http::HeaderValue::from_static("frame-ancestors 'none'"),
            ),
        ],
        axum::response::Html(render_gui_html()),
    )
}

fn render_gui_html() -> String {
    GUI_HTML.replace("<!-- X0X_TOKEN_INJECTION_POINT -->", "")
}

/// Broadcast a mention event on the group's shared topic channel (ADR-0040).
///
/// No-op when no WS session currently subscribes to the group's topic —
/// mention ROUTING still happened (the daemon decided the local agent is
/// named); only the push surface is absent. Frames are best-effort like
/// other topic frames: a lagging subscriber is dropped by the broadcast
/// channel, never blocks ingest.
pub(super) async fn emit_mention_event(state: &AppState, frame: MentionFrame) {
    if let Some(ref webhook) = state.webhook_service {
        webhook.try_send_mention(&frame);
    }
    // ADR-0066 §3d (row 25): the annotation is resolved HERE, at emit time,
    // and BEFORE the `ws_topics` read-lock — so the two locks are never
    // nested, and every subscriber of the group's channel receives the same
    // frame with the marker as it stands right now. The stream is never cut
    // and no frame is dropped: this is the annotate class.
    let quarantine = fork_quarantine_annotation(state, &frame.group_id).await;
    let topics = state.ws_topics.read().await;
    if let Some(shared) = topics.get(&frame.topic) {
        let _ = shared.channel.send(WsOutbound::Mention {
            topic: frame.topic,
            group_id: frame.group_id,
            msg_id: frame.msg_id,
            author_agent_id: frame.author_agent_id,
            reason: frame.reason,
            mentions: frame.mentions,
            timestamp: frame.timestamp,
            timestamp_utc: x0x_api::timestamp::try_format_sender_utc_rfc3339_ms(frame.timestamp),
            quarantine,
        });
    }
}

/// Arguments of [`emit_mention_event`].
pub(super) struct MentionFrame {
    pub(super) topic: String,
    pub(super) group_id: String,
    pub(super) msg_id: String,
    pub(super) author_agent_id: String,
    pub(super) reason: String,
    pub(super) mentions: Vec<String>,
    pub(super) timestamp: u64,
    pub(super) body: Option<String>,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ========================================================================
    // #122 / WS1.1 — WS outbound queue feeder-policy unit tests.
    //
    // The bounded-queue drop-vs-close decision is pure over the channel +
    // counters, so it is fully deterministic and daemon-free. These are the
    // CI-gating regression net for the slow-consumer policy.
    // ========================================================================

    #[tokio::test]
    async fn feed_droppable_sends_and_keeps_feeder_alive_when_room() {
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(4);
        let stats = WsOutboundStats::default();
        assert!(
            feed_droppable(&tx, WsOutbound::Pong, &stats),
            "feeder must continue when the queue has room"
        );
        assert!(rx.recv().await.is_some(), "frame must actually be enqueued");
        assert_eq!(
            stats.ws_outbound_dropped.load(Ordering::Relaxed),
            0,
            "nothing dropped when there is room"
        );
    }

    #[tokio::test]
    async fn feed_droppable_drops_and_counts_when_full() {
        // Capacity 1: fill it, then the next droppable frame must be dropped +
        // counted, and the feeder must stay alive (topic data is re-obtainable).
        let (tx, _rx) = mpsc::channel::<WsOutbound>(1);
        let stats = WsOutboundStats::default();
        assert!(feed_droppable(&tx, WsOutbound::Pong, &stats)); // fills the slot
        assert!(
            feed_droppable(&tx, WsOutbound::Pong, &stats),
            "droppable feeder must stay alive on a full queue (drop, don't close)"
        );
        assert_eq!(
            stats.ws_outbound_dropped.load(Ordering::Relaxed),
            1,
            "the dropped frame must be counted"
        );
    }

    #[tokio::test]
    async fn critical_reserve_sheds_requests_and_progress_but_not_topic_frames() {
        let (tx, rx) = mpsc::channel::<WsOutbound>(WS_CRITICAL_FRAME_RESERVE + 1);
        let stats = WsOutboundStats::default();
        let pending = WsPendingResync::default();
        let slow_close = tokio_util::sync::CancellationToken::new();
        let counted = AtomicBool::new(false);

        assert_eq!(
            feed_below_critical_reserve(&tx, WsOutbound::Pong, &stats),
            FeedOutcome::Sent
        );
        assert_eq!(
            feed_below_critical_reserve(&tx, WsOutbound::Pong, &stats),
            FeedOutcome::DroppedFull
        );
        assert!(!pending.has_pending());
        assert_eq!(
            feed_request_droppable(
                &tx,
                WsOutbound::Pong,
                &stats,
                &pending,
                ResyncStream::Broadcast
            ),
            FeedOutcome::DroppedFull
        );
        assert!(pending.is_pending(ResyncStream::Broadcast));
        assert_eq!(tx.capacity(), WS_CRITICAL_FRAME_RESERVE);

        for _ in 1..WS_CRITICAL_FRAME_RESERVE {
            assert!(feed_critical(
                &tx,
                WsOutbound::Pong,
                &stats,
                &slow_close,
                &counted
            ));
        }
        assert!(feed_droppable(&tx, WsOutbound::Pong, &stats));
        assert_eq!(tx.capacity(), 0, "topic frames may use the reserve");
        assert!(!slow_close.is_cancelled());
        assert_eq!(stats.ws_outbound_dropped.load(Ordering::Relaxed), 2);

        drop(rx);
        assert_eq!(
            feed_below_critical_reserve(&tx, WsOutbound::Pong, &stats),
            FeedOutcome::Closed,
            "a closed queue must stop the feeder even inside the reserve"
        );
        assert_eq!(stats.ws_outbound_dropped.load(Ordering::Relaxed), 2);
    }

    // ========================================================================
    // Issue #446 (review round 2) — reserved exec frames over WS send_direct.
    // ========================================================================

    #[tokio::test]
    async fn ws_send_direct_exec_prefix_requires_durable_owner() {
        use base64::Engine as _;
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let mut exec_payload = crate::exec::EXEC_DM_PREFIX.to_vec();
        exec_payload.extend_from_slice(b"bincode-frame");
        let cmd = serde_json::json!({
            "type": "send_direct",
            "agent_id": hex::encode([0xab; 32]),
            "payload": base64::engine::general_purpose::STANDARD.encode(exec_payload),
        })
        .to_string();

        // Session-authenticated connection (durable_owner = false): the
        // reserved exec payload is refused with the typed error.
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(8);
        let stats = WsOutboundStats::default();
        handle_ws_command(&state, "s1", &cmd, &tx, &stats, false).await;
        let refused = rx.recv().await.expect("error frame");
        match refused {
            WsOutbound::Error { message } => {
                assert!(
                    message.contains("durable API token"),
                    "typed refusal naming the durable requirement, got: {message}"
                );
            }
            other => panic!("expected error frame, got {other:?}"),
        }

        // Durable-owner connection: no refusal frame — the payload
        // proceeds to the (routeless) send, which fails with the generic
        // send error instead.
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(8);
        let stats = WsOutboundStats::default();
        handle_ws_command(&state, "s2", &cmd, &tx, &stats, true).await;
        let outcome = rx.recv().await.expect("outcome frame");
        match outcome {
            WsOutbound::Error { message } => {
                assert_eq!(
                    message, "send failed",
                    "past the gate, ordinary send failure"
                );
            }
            other => panic!("expected send-failure frame, got {other:?}"),
        }
    }

    /// Gui-show prefixes are refused on `send_direct` for a session
    /// connection and for a durable-owner connection.
    #[tokio::test]
    async fn ws_send_direct_refuses_gui_show_prefixes() {
        use base64::Engine as _;
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let prefixes = [
            crate::gui::remote::SHOW_REQUEST_PREFIX,
            crate::gui::remote::SHOW_RESULT_PREFIX,
            crate::gui::remote::ACTIVITY_PREFIX,
        ];
        for (durable, label) in [(false, "session"), (true, "durable")] {
            for prefix in prefixes {
                let mut payload = prefix.to_vec();
                payload.extend_from_slice(b"body");
                let cmd = serde_json::json!({
                    "type": "send_direct",
                    "agent_id": hex::encode([0xab; 32]),
                    "payload": base64::engine::general_purpose::STANDARD.encode(payload),
                })
                .to_string();
                let (tx, mut rx) = mpsc::channel::<WsOutbound>(8);
                let stats = WsOutboundStats::default();
                handle_ws_command(&state, label, &cmd, &tx, &stats, durable).await;
                let refused = rx.recv().await.expect("error frame");
                match refused {
                    WsOutbound::Error { message } => {
                        assert_eq!(
                            message,
                            crate::gui::remote::GENERIC_SEND_REFUSAL,
                            "{label} must not emit a gui-show frame"
                        );
                    }
                    other => panic!("expected error frame, got {other:?}"),
                }
            }
        }
        let plain = serde_json::json!({
            "type": "send_direct",
            "agent_id": hex::encode([0xab; 32]),
            "payload": base64::engine::general_purpose::STANDARD.encode(b"hello"),
        })
        .to_string();
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(8);
        let stats = WsOutboundStats::default();
        handle_ws_command(&state, "plain", &plain, &tx, &stats, false).await;
        match rx.recv().await.expect("outcome frame") {
            WsOutbound::Error { message } => {
                assert_eq!(
                    message, "send failed",
                    "an ordinary DM passes the prefix gate"
                );
            }
            other => panic!("expected send-failure frame, got {other:?}"),
        }
    }

    /// #2477: raw certificate disclosure prefix is refused on `send_direct`
    /// for both session and durable-owner WS connections.
    #[tokio::test]
    async fn ws_send_direct_refuses_cert_disclosure_prefix() {
        use base64::Engine as _;
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        for (durable, label) in [(false, "session"), (true, "durable")] {
            let mut payload = x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX.to_vec();
            payload.extend_from_slice(b"raw-body");
            let cmd = serde_json::json!({
                "type": "send_direct",
                "agent_id": hex::encode([0xab; 32]),
                "payload": base64::engine::general_purpose::STANDARD.encode(payload),
            })
            .to_string();
            let (tx, mut rx) = mpsc::channel::<WsOutbound>(8);
            let stats = WsOutboundStats::default();
            handle_ws_command(&state, label, &cmd, &tx, &stats, durable).await;
            let refused = rx.recv().await.expect("error frame");
            match refused {
                WsOutbound::Error { message } => {
                    assert_eq!(
                        message, "cert_disclosure_generic_send_refused",
                        "{label} must not emit a raw cert disclosure frame"
                    );
                }
                other => panic!("expected error frame, got {other:?}"),
            }
        }
    }

    /// Review round 3 (verdict item 4): WebSocket actor PROPAGATION
    /// through the real auth middleware. The probe mirrors exactly what
    /// `ws_handler`/`ws_direct_handler` extract at upgrade
    /// (`Extension<ActorContext>`); asserting its value per token class
    /// proves the flag `handle_ws_connection` receives — combined with
    /// `ws_send_direct_exec_prefix_requires_durable_owner` (the gate
    /// honoring that flag), a session-authenticated WS connection cannot
    /// craft reserved exec frames. A full socket-level handshake needs a
    /// live listener (hyper upgrade) and is covered by the daemon-level
    /// `tests/ws_integration.rs` suite.
    #[tokio::test]
    async fn ws_route_actor_propagation_through_real_middleware() -> anyhow::Result<()> {
        use axum::extract::Extension;
        use axum::response::IntoResponse;
        use tower::ServiceExt;

        async fn probe(
            Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
        ) -> impl IntoResponse {
            axum::Json(serde_json::json!({ "durable": actor.is_durable_owner() }))
        }

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let app = axum::Router::new()
            .route("/ws", axum::routing::get(probe))
            .layer(axum::middleware::from_fn_with_state(
                std::sync::Arc::clone(&state),
                crate::server::auth::auth_middleware,
            ))
            .with_state(std::sync::Arc::clone(&state));

        let read = |uri: String, auth: Option<String>| {
            let app = app.clone();
            async move {
                let mut builder = axum::http::Request::get(uri);
                if let Some(token) = auth {
                    builder = builder.header("authorization", format!("Bearer {token}"));
                }
                let resp = app
                    .oneshot(builder.body(axum::body::Body::empty())?)
                    .await?;
                let status = resp.status();
                let bytes = axum::body::to_bytes(resp.into_body(), 1 << 16).await?;
                Ok::<_, anyhow::Error>((
                    status,
                    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default(),
                ))
            }
        };

        // Browser path: session token via ?token= → durable=false.
        let session = state.sessions.issue();
        let (status, body) = read(format!("/ws?token={session}"), None).await?;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(
            body["durable"], false,
            "a session-authenticated WS connection must resolve durable=false"
        );

        // Durable header → durable=true.
        let (status, body) = read("/ws".to_string(), Some("test-token".to_string())).await?;
        assert_eq!(status, axum::http::StatusCode::OK, "{body}");
        assert_eq!(
            body["durable"], true,
            "durable bearer must resolve durable=true"
        );

        // Rider token → 403 at the middleware (GET /ws is not in the
        // ADR-0039 rider route set) — the third principal for the WS path.
        let mut store = state.rider_tokens.lock().await;
        let (rider, _record) = store
            .issue(
                "77".repeat(32),
                Vec::new(),
                None,
                60,
                String::new(),
                None,
                None,
                crate::server::rider_auth::unix_now_secs(),
                Vec::new(),
            )
            .await?;
        drop(store);
        let (status, _body) = read("/ws".to_string(), Some(rider)).await?;
        assert_eq!(
            status,
            axum::http::StatusCode::FORBIDDEN,
            "a rider token must be denied on /ws"
        );

        // No credential → 401 before the handler.
        let (status, _body) = read("/ws".to_string(), None).await?;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
        Ok(())
    }

    // ========================================================================
    // ADR-0066 §3d (row 25) — fork-quarantine annotation on the WS plane.
    //
    // WHY these tests exist, in the ADR's own terms: row 25 is the LIVE
    // MIRROR of the annotated history reads, and it is annotate-class
    // precisely because "an operator watching a live incident must not lose
    // the stream at the moment it matters". Two properties therefore have to
    // hold at once, and each is a different failure:
    //
    //   - containment must be VISIBLE — a client watching a contested group
    //     must be able to tell, from the frame alone and without a second
    //     round trip, that what it is reading came from a disputed roster;
    //   - containment must not become CENSORSHIP — no refusal, no dropped
    //     frame, no closed subscription on the WS plane.
    //
    // A test that only checked the flag would pass on an implementation that
    // annotated by cutting the stream, so the transition test asserts the
    // frames keep arriving as well as what they say.
    // ========================================================================

    /// A group id shaped like a real stable id.
    fn quarantine_test_group_id() -> String {
        "aa".repeat(32)
    }

    /// Insert a plain (unquarantined) group under `map_key`, and return the
    /// STABLE id the WS plane will name it by.
    ///
    /// The two can differ — that is the whole point of the alias fixture
    /// below — so every caller is explicit about which spelling it is using:
    /// the marker helpers take the MAP KEY (that is what `named_groups` is
    /// keyed by), while the frames take the stable id.
    async fn insert_test_group(state: &AppState, map_key: &str) -> String {
        let info = crate::groups::GroupInfo::new(
            "adr0066-ws".to_string(),
            String::new(),
            state.agent.agent_id(),
            "09".repeat(16),
        );
        let stable = info.stable_group_id().to_string();
        state
            .named_groups
            .write()
            .await
            .insert(map_key.to_string(), info);
        stable
    }

    /// Install a fork-quarantine marker on an existing group entry, as the
    /// evidence path does (ADR-0066 §2: `no_anchor` for an ordinary group,
    /// so nothing will clear it automatically).
    async fn set_test_marker(state: &AppState, group_id: &str) {
        let mut groups = state.named_groups.write().await;
        let info = groups.get_mut(group_id).expect("group present");
        let header = info.terminal_commit_header();
        let state_hash = info.state_hash.clone();
        info.fork_quarantine = Some(crate::groups::ForkQuarantine {
            revision: 9,
            state_hash,
            committed_by: "ff".repeat(32),
            observed_at_ms: 1_788_091_300_000,
            snapshot: crate::groups::ForkSnapshot {
                terminal_commit: header.clone(),
                conflicting_commit: header,
                classification: None,
            },
            no_anchor: true,
        });
    }

    /// The manual clear (`POST /groups/:id/quarantine/clear`) reduced to its
    /// effect on the marker — the only exit a `no_anchor` marker has.
    async fn clear_test_marker(state: &AppState, group_id: &str) {
        let mut groups = state.named_groups.write().await;
        groups
            .get_mut(group_id)
            .expect("group present")
            .fork_quarantine = None;
    }

    /// Register a bare WS session so `handle_ws_command` will serve it.
    async fn register_test_session(state: &AppState, session_id: &str) {
        state.ws_sessions.write().await.insert(
            session_id.to_string(),
            WsSession {
                id: session_id.to_string(),
                subscribed_topics: HashSet::new(),
                receives_direct: false,
                visible_gui: visible_gui_flag(false),
                gui_session_token: None,
                requested_visible: AtomicBool::new(false),
                visible_mu: Mutex::new(()),
                reveal_inflight: Arc::new(AtomicUsize::new(0)),
                topic_forwarders: HashMap::new(),
                show_outbound: None,
            },
        );
    }

    #[tokio::test]
    async fn stop_local_show_persists_disabled_and_reload_reenables() {
        let (state, dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "[gui_show]\nlocal_enabled = true\nremote_enabled = true\n",
        )
        .expect("config");
        state.gui_show.set_config_path(Some(path.clone()));
        let own = hex::encode(state.agent.agent_id().as_bytes());
        let cmd = serde_json::json!({
            "type": "gui.block",
            "agent_id": own,
        })
        .to_string();
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(4);
        let stats = WsOutboundStats::default();
        handle_ws_command(&state, "s-self", &cmd, &tx, &stats, false).await;
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "gui.block has no success frame"
        );
        assert!(
            !state.gui_show.config().local_enabled,
            "stop applies local_enabled = false"
        );
        assert!(
            !state.gui_show.is_blocked(&state.agent.agent_id()),
            "stop must not use the block list"
        );
        assert!(!dir.path().join("gui_show_blocked.json").exists());
        let original = "[gui_show]\nlocal_enabled = true\nremote_enabled = true\n";
        assert_eq!(
            std::fs::read_to_string(&path).expect("config"),
            original,
            "stop leaves the daemon config unchanged"
        );
        assert!(dir
            .path()
            .join(crate::gui::show::LOCAL_SHOW_STOP_FILE)
            .is_file());
        std::fs::write(&path, original).expect("human sets local_enabled = true");
        state
            .gui_show
            .reload_from_disk()
            .expect("reload of an unchanged config");
        assert!(
            !state.gui_show.config().local_enabled,
            "an unchanged local_enabled = true does not cancel Stop"
        );
        assert!(dir
            .path()
            .join(crate::gui::show::LOCAL_SHOW_STOP_FILE)
            .is_file());
        std::fs::remove_file(dir.path().join(crate::gui::show::LOCAL_SHOW_STOP_FILE))
            .expect("delete marker");
        assert!(
            state.gui_show.config().local_enabled,
            "deleting the marker turns local show back on"
        );
    }

    #[tokio::test]
    async fn stop_without_a_config_path_persists_and_has_no_success_frame() {
        let (state, dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");
        let own = hex::encode(state.agent.agent_id().as_bytes());
        let cmd = serde_json::json!({
            "type": "gui.block",
            "agent_id": own,
        })
        .to_string();
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(4);
        let stats = WsOutboundStats::default();
        handle_ws_command(&state, "s-embedded", &cmd, &tx, &stats, false).await;
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "gui.block has no success frame"
        );
        assert!(
            !state.gui_show.config().local_enabled,
            "stop applies without a daemon config path"
        );
        assert!(dir
            .path()
            .join(crate::gui::show::LOCAL_SHOW_STOP_FILE)
            .is_file());
        assert!(!dir.path().join("config.toml").exists());
        assert!(!state.gui_show.is_blocked(&state.agent.agent_id()));
    }

    #[tokio::test]
    async fn other_agent_block_persists_without_a_success_frame() {
        let (state, dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");
        let other = crate::identity::AgentId([9u8; 32]);
        let cmd = serde_json::json!({
            "type": "gui.block",
            "agent_id": hex::encode(other.as_bytes()),
        })
        .to_string();
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(4);
        let stats = WsOutboundStats::default();
        handle_ws_command(&state, "s-other", &cmd, &tx, &stats, false).await;
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "gui.block has no success frame on the existing socket"
        );
        assert!(state.gui_show.is_blocked(&other));
        assert!(dir.path().join("gui_show_blocked.json").exists());
    }

    #[tokio::test]
    async fn hidden_tab_receives_pending_banner_when_it_becomes_visible() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let token = "hidden-session-token";
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "people".to_string(),
            banner: "Opened by test on test".to_string(),
            agent_id: "aa".repeat(32),
            machine_id: "bb".repeat(32),
            rider: false,
            request_id: "req".to_string(),
            session_token: token.to_string(),
            created_at: std::time::Instant::now(),
        });
        register_test_session(&state, "hidden-gui").await;
        state
            .ws_sessions
            .write()
            .await
            .get_mut("hidden-gui")
            .expect("session")
            .gui_session_token = Some(token.to_string());
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(4);
        let stats = WsOutboundStats::default();
        handle_ws_command(
            &state,
            "hidden-gui",
            r#"{"type":"gui.visible","visible":false}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "a tab that stays hidden must not take the banner"
        );
        assert!(state.gui_show.has_pending_session(token));
        handle_ws_command(
            &state,
            "hidden-gui",
            r#"{"type":"gui.visible","visible":true}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        match rx.recv().await.expect("banner") {
            WsOutbound::GuiShow { view, .. } => assert_eq!(view, "people"),
            other => panic!("expected gui.show, got {other:?}"),
        }
        assert!(!state.gui_show.has_pending_session(token));
    }

    /// Hiding a live tab stores the hide instant. A second hide does not
    /// move that stamp, and neither does disconnecting a hidden tab.
    #[tokio::test]
    async fn hiding_a_live_tab_records_the_hide_instant() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        state.gui_show.note_gui_visible(0);
        let token = state.sessions.issue();
        state.ws_sessions.write().await.insert(
            "live-tab".to_string(),
            test_live_gui_ws_session("live-tab", &token),
        );
        let (tx, _rx) = mpsc::channel::<WsOutbound>(4);
        let stats = WsOutboundStats::default();
        let before = unix_secs_now();
        handle_ws_command(
            &state,
            "live-tab",
            r#"{"type":"gui.visible","visible":false}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        let stamp = state
            .gui_show
            .last_gui_visible_at()
            .expect("hide records a stamp");
        let after = unix_secs_now();
        assert!(
            (before..=after).contains(&stamp),
            "hiding a live tab must store the hide instant, got {stamp} (window {before}..={after})"
        );

        state.gui_show.note_gui_visible(0);
        handle_ws_command(
            &state,
            "live-tab",
            r#"{"type":"gui.visible","visible":false}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        assert_eq!(
            state.gui_show.last_gui_visible_at(),
            Some(0),
            "a tab that is already hidden must not refresh the stamp"
        );

        let hidden = test_live_gui_ws_session("hidden-tab", &token);
        hidden.set_visible_gui(false);
        note_if_live_visible_ended(&state, &hidden);
        assert_eq!(
            state.gui_show.last_gui_visible_at(),
            Some(0),
            "disconnecting a hidden tab must not refresh the stamp"
        );

        let live = test_live_gui_ws_session("closing-tab", &token);
        let disconnect_at = unix_secs_now();
        note_if_live_visible_ended(&state, &live);
        let closed = state
            .gui_show
            .last_gui_visible_at()
            .expect("disconnect records a stamp");
        let disconnect_end = unix_secs_now();
        assert!(
            (disconnect_at..=disconnect_end).contains(&closed),
            "disconnecting a live tab must store that instant, got {closed}"
        );
    }

    /// `/ws?gui=1` stamps visibility only for a live GUI session.
    ///
    /// An agent socket can connect with `gui=1` and no session token.
    /// That socket uses the same gate as reveal and hide.
    #[tokio::test]
    async fn gui_connect_without_a_live_session_does_not_stamp_visibility() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        assert!(state.gui_show.last_gui_visible_at().is_none());
        state
            .ws_sessions
            .write()
            .await
            .insert("agent-gui".to_string(), test_gui_ws_session("agent-gui"));
        note_connected_gui_visibility(&state, "agent-gui").await;
        assert!(
            state.gui_show.last_gui_visible_at().is_none(),
            "an agent socket with gui=1 and no session must not count as active"
        );

        let expired = state.sessions.issue();
        state.sessions.expire_for_test(&expired);
        state.ws_sessions.write().await.insert(
            "expired-gui".to_string(),
            test_live_gui_ws_session("expired-gui", &expired),
        );
        note_connected_gui_visibility(&state, "expired-gui").await;
        assert!(
            state.gui_show.last_gui_visible_at().is_none(),
            "an expired GUI session must not stamp visibility at connect"
        );

        let token = state.sessions.issue();
        state.ws_sessions.write().await.insert(
            "live-gui".to_string(),
            test_live_gui_ws_session("live-gui", &token),
        );
        let before = unix_secs_now();
        note_connected_gui_visibility(&state, "live-gui").await;
        let stamp = state
            .gui_show
            .last_gui_visible_at()
            .expect("a live GUI session stamps visibility at connect");
        let after = unix_secs_now();
        assert!(
            (before..=after).contains(&stamp),
            "connect stamp {stamp} outside {before}..={after}"
        );
    }

    /// An expired socket must not move `last_gui_visible_at`.
    ///
    /// A hide followed by a show, and a queued reveal, both stay on the
    /// old stamp. A later live token still records a new stamp.
    #[tokio::test]
    async fn expired_session_does_not_refresh_visibility_stamp() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        state.gui_show.note_gui_visible(0);
        let expired = state.sessions.issue();
        state.sessions.expire_for_test(&expired);
        state.ws_sessions.write().await.insert(
            "expired-tab".to_string(),
            test_live_gui_ws_session("expired-tab", &expired),
        );
        state
            .ws_sessions
            .read()
            .await
            .get("expired-tab")
            .expect("session")
            .set_visible_gui(false);
        let (tx, _rx) = mpsc::channel::<WsOutbound>(4);
        let stats = WsOutboundStats::default();
        handle_ws_command(
            &state,
            "expired-tab",
            r#"{"type":"gui.visible","visible":false}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        handle_ws_command(
            &state,
            "expired-tab",
            r#"{"type":"gui.visible","visible":true}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        assert_eq!(
            state.gui_show.last_gui_visible_at(),
            Some(0),
            "an expired reveal must not refresh the activity stamp"
        );
        {
            let sessions = state.ws_sessions.read().await;
            let session = sessions.get("expired-tab").expect("session");
            session.set_visible_gui(false);
            begin_queued_reveal(session);
        }
        finish_queued_reveal(&state, "expired-tab", true).await;
        assert_eq!(
            state.gui_show.last_gui_visible_at(),
            Some(0),
            "a queued reveal on an expired session must not refresh the stamp"
        );

        let live = state.sessions.issue();
        {
            let mut sessions = state.ws_sessions.write().await;
            let session = sessions.get_mut("expired-tab").expect("session");
            session.gui_session_token = Some(live);
            session.set_visible_gui(false);
        }
        let before = unix_secs_now();
        handle_ws_command(
            &state,
            "expired-tab",
            r#"{"type":"gui.visible","visible":true}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        let stamp = state
            .gui_show
            .last_gui_visible_at()
            .expect("a live reveal records a stamp");
        let after = unix_secs_now();
        assert!(
            (before..=after).contains(&stamp),
            "a live session must still refresh the stamp, got {stamp}"
        );
    }

    /// A hidden tab refreshes its session before the WebSocket reconnects.
    /// The banner was minted for the original token. The new connection
    /// must still receive it (ADR 0083 §5).
    #[tokio::test]
    async fn hidden_tab_refresh_before_reconnect_keeps_the_pending_banner() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let old = state.sessions.issue();
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "people".to_string(),
            banner: "Opened by test on test".to_string(),
            agent_id: "aa".repeat(32),
            machine_id: "bb".repeat(32),
            rider: false,
            request_id: "req-refresh".to_string(),
            session_token: old.clone(),
            created_at: std::time::Instant::now(),
        });
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "network".to_string(),
            banner: "Opened by other on other".to_string(),
            agent_id: "cc".repeat(32),
            machine_id: "dd".repeat(32),
            rider: false,
            request_id: "req-other".to_string(),
            session_token: "other-tab".to_string(),
            created_at: std::time::Instant::now(),
        });
        let response = super::super::auth::refresh_session(
            State(Arc::clone(&state)),
            axum::http::Request::builder()
                .method("POST")
                .uri("/auth/session/refresh")
                .header("authorization", format!("Bearer {old}"))
                .body(axum::body::Body::empty())
                .expect("refresh request"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            state.gui_show.last_gui_visible_at().is_none(),
            "a session refresh is not a visible GUI tab"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("refresh body");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("refresh json");
        let fresh = json["session_token"]
            .as_str()
            .expect("new session token")
            .to_string();
        assert_ne!(fresh, old);
        assert!(
            !state.gui_show.has_pending_session(&old),
            "the original token must not keep the banner after refresh"
        );
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(4);
        let opened = queue_pending_gui_show(&state, &tx, true, Some(&fresh));
        assert!(
            opened.is_some(),
            "the reconnect with the refreshed token must take the banner"
        );
        match rx.recv().await.expect("banner") {
            WsOutbound::GuiShow { view, banner, .. } => {
                assert_eq!(view, "people");
                assert!(
                    banner.contains("Opened by test on test"),
                    "the refreshed tab must still show the origin banner: {banner}"
                );
            }
            other => panic!("expected gui.show, got {other:?}"),
        }
        assert!(
            state.gui_show.has_pending_session("other-tab"),
            "another tab's banner must stay queued"
        );
    }

    /// The socket is already open and hidden when refresh runs. `gui.visible`
    /// then looks up the token stored on that socket.
    #[tokio::test]
    async fn open_hidden_socket_keeps_the_banner_across_refresh() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let old = state.sessions.issue();
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "people".to_string(),
            banner: "Opened by test on test".to_string(),
            agent_id: "aa".repeat(32),
            machine_id: "bb".repeat(32),
            rider: false,
            request_id: "req-open".to_string(),
            session_token: old.clone(),
            created_at: std::time::Instant::now(),
        });
        register_test_session(&state, "hidden-refresh").await;
        state
            .ws_sessions
            .write()
            .await
            .get_mut("hidden-refresh")
            .expect("session")
            .gui_session_token = Some(old.clone());
        let response = super::super::auth::refresh_session(
            State(Arc::clone(&state)),
            axum::http::Request::builder()
                .method("POST")
                .uri("/auth/session/refresh")
                .header("authorization", format!("Bearer {old}"))
                .body(axum::body::Body::empty())
                .expect("refresh request"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(4);
        let stats = WsOutboundStats::default();
        handle_ws_command(
            &state,
            "hidden-refresh",
            r#"{"type":"gui.visible","visible":true}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        match rx.recv().await.expect("banner") {
            WsOutbound::GuiShow { view, .. } => assert_eq!(view, "people"),
            other => panic!("expected gui.show, got {other:?}"),
        }
    }

    /// The upgrade authenticated with the old token, then refresh ran, then
    /// the socket registered. The banner has moved. `gui.visible` must still
    /// deliver it. Without the successor recorded for that late registration,
    /// the tab is marked visible and the banner stays queued.
    #[tokio::test]
    async fn refresh_before_registration_keeps_the_banner_on_the_socket() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let old = state.sessions.issue();
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "people".to_string(),
            banner: "Opened by test on test".to_string(),
            agent_id: "aa".repeat(32),
            machine_id: "bb".repeat(32),
            rider: false,
            request_id: "req-late".to_string(),
            session_token: old.clone(),
            created_at: std::time::Instant::now(),
        });
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "network".to_string(),
            banner: "Opened by other on other".to_string(),
            agent_id: "cc".repeat(32),
            machine_id: "dd".repeat(32),
            rider: false,
            request_id: "req-other".to_string(),
            session_token: "other-tab".to_string(),
            created_at: std::time::Instant::now(),
        });
        // Authenticated, not registered. This is the token the upgrade captured.
        let session = WsSession {
            id: "late-upgrade".to_string(),
            subscribed_topics: HashSet::new(),
            receives_direct: false,
            visible_gui: visible_gui_flag(false),
            gui_session_token: Some(old.clone()),
            requested_visible: AtomicBool::new(false),
            visible_mu: Mutex::new(()),
            reveal_inflight: Arc::new(AtomicUsize::new(0)),
            topic_forwarders: HashMap::new(),
            show_outbound: None,
        };
        let response = super::super::auth::refresh_session(
            State(Arc::clone(&state)),
            axum::http::Request::builder()
                .method("POST")
                .uri("/auth/session/refresh")
                .header("authorization", format!("Bearer {old}"))
                .body(axum::body::Body::empty())
                .expect("refresh request"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("refresh body");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("refresh json");
        let fresh = json["session_token"]
            .as_str()
            .expect("new session token")
            .to_string();
        assert_ne!(fresh, old);
        assert!(
            !state.gui_show.has_pending_session(&old),
            "refresh moves the banner off the token the upgrade captured"
        );
        assert!(state.gui_show.has_pending_session(&fresh));
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(4);
        let stats = Arc::new(WsOutboundStats::default());
        let slow_close = tokio_util::sync::CancellationToken::new();
        let slow_close_counted = Arc::new(AtomicBool::new(false));
        let armed = arm_navigation_and_advertise_session(
            &state,
            session,
            &tx,
            &stats,
            &slow_close,
            &slow_close_counted,
        )
        .await
        .expect("the upgrade registers after refresh");
        {
            let sessions = state.ws_sessions.read().await;
            let registered = sessions.get("late-upgrade").expect("session");
            assert!(
                !registered.is_visible_gui(),
                "registration leaves the hidden tab hidden"
            );
            assert_eq!(
                registered.gui_session_token(),
                Some(fresh.clone()),
                "the socket must follow the banner onto the refreshed token"
            );
        }
        handle_ws_command(
            &state,
            "late-upgrade",
            r#"{"type":"gui.visible","visible":true}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        match rx.try_recv() {
            Ok(WsOutbound::GuiShow { view, banner, .. }) => {
                assert_eq!(view, "people");
                assert!(
                    banner.contains("Opened by test on test"),
                    "gui.visible must deliver the origin banner: {banner}"
                );
            }
            other => panic!(
                "gui.visible missed the banner and would mark the tab visible without it: {other:?}"
            ),
        }
        assert!(
            state
                .ws_sessions
                .read()
                .await
                .get("late-upgrade")
                .expect("session")
                .is_visible_gui(),
            "the tab becomes visible once the banner is queued"
        );
        assert!(!state.gui_show.has_pending_session(&fresh));
        assert!(
            state.gui_show.has_pending_session("other-tab"),
            "another tab's banner must stay queued"
        );
        armed.forwarder.abort();
    }

    /// The tab connects with `gui=1`, so it is visible before any
    /// `gui.visible` frame. Refresh has already moved the banner off the
    /// token the upgrade captured. The open path must take that banner.
    /// A later `gui.visible` true does not: the tab is already visible.
    #[tokio::test]
    async fn visible_upgrade_keeps_the_banner_when_refresh_runs_first() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let old = state.sessions.issue();
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "people".to_string(),
            banner: "Opened by test on test".to_string(),
            agent_id: "aa".repeat(32),
            machine_id: "bb".repeat(32),
            rider: false,
            request_id: "req-visible".to_string(),
            session_token: old.clone(),
            created_at: std::time::Instant::now(),
        });
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "network".to_string(),
            banner: "Opened by other on other".to_string(),
            agent_id: "cc".repeat(32),
            machine_id: "dd".repeat(32),
            rider: false,
            request_id: "req-other".to_string(),
            session_token: "other-tab".to_string(),
            created_at: std::time::Instant::now(),
        });
        let response = super::super::auth::refresh_session(
            State(Arc::clone(&state)),
            axum::http::Request::builder()
                .method("POST")
                .uri("/auth/session/refresh")
                .header("authorization", format!("Bearer {old}"))
                .body(axum::body::Body::empty())
                .expect("refresh request"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("refresh body");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("refresh json");
        let fresh = json["session_token"]
            .as_str()
            .expect("new session token")
            .to_string();
        assert_ne!(fresh, old);
        assert!(
            !state.gui_show.has_pending_session(&old),
            "refresh moves the banner off the token the upgrade captured"
        );
        assert!(state.gui_show.has_pending_session(&fresh));
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(4);
        // Production still holds `old` from the upgrade. `gui=1` is visible.
        let (token, opened) = open_gui_show_for_upgrade(&state, &tx, true, Some(&old));
        assert!(
            opened.is_some(),
            "a visible upgrade must take the banner after refresh moved it"
        );
        assert_eq!(token.as_deref(), Some(fresh.as_str()));
        match rx.try_recv() {
            Ok(WsOutbound::GuiShow { view, banner, .. }) => {
                assert_eq!(view, "people");
                assert!(
                    banner.contains("Opened by test on test"),
                    "the open path must deliver the origin banner: {banner}"
                );
            }
            other => {
                panic!("gui=1 missed the banner; a later gui.visible would skip it: {other:?}")
            }
        }
        let mut session = test_gui_ws_session("visible-refresh");
        session.gui_session_token = token;
        let stats = Arc::new(WsOutboundStats::default());
        let slow_close = tokio_util::sync::CancellationToken::new();
        let slow_close_counted = Arc::new(AtomicBool::new(false));
        let armed = arm_navigation_and_advertise_session(
            &state,
            session,
            &tx,
            &stats,
            &slow_close,
            &slow_close_counted,
        )
        .await
        .expect("the visible upgrade registers after refresh");
        {
            let sessions = state.ws_sessions.read().await;
            let registered = sessions.get("visible-refresh").expect("session");
            assert!(
                registered.is_visible_gui(),
                "gui=1 stays visible, so gui.visible true will not deliver"
            );
            assert_eq!(registered.gui_session_token(), Some(fresh.clone()));
        }
        handle_ws_command(
            &state,
            "visible-refresh",
            r#"{"type":"gui.visible","visible":true}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        assert!(
            rx.try_recv().is_err(),
            "gui.visible must not be what delivers the banner on a gui=1 tab"
        );
        assert!(!state.gui_show.has_pending_session(&fresh));
        assert!(
            state.gui_show.has_pending_session("other-tab"),
            "another tab's banner must stay queued"
        );
        armed.forwarder.abort();
    }

    /// WHY: a full outbound queue used to drop the opened view after it had
    /// been taken. The tab was then marked visible, so the banner was gone.
    #[tokio::test]
    async fn saturated_queue_keeps_the_opened_show_until_it_fits() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let token = "saturated-session";
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "network".to_string(),
            banner: "Opened by test on test".to_string(),
            agent_id: "aa".repeat(32),
            machine_id: "bb".repeat(32),
            rider: false,
            request_id: "req".to_string(),
            session_token: token.to_string(),
            created_at: std::time::Instant::now(),
        });
        register_test_session(&state, "saturated-gui").await;
        state
            .ws_sessions
            .write()
            .await
            .get_mut("saturated-gui")
            .expect("session")
            .gui_session_token = Some(token.to_string());
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(1);
        let stats = WsOutboundStats::default();
        tx.try_send(WsOutbound::Pong).expect("fill the only slot");
        handle_ws_command(
            &state,
            "saturated-gui",
            r#"{"type":"gui.visible","visible":true}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        assert!(
            matches!(rx.try_recv(), Ok(WsOutbound::Pong)),
            "the filler stays; the opened show is not dropped to make room"
        );
        assert!(
            !state
                .ws_sessions
                .read()
                .await
                .get("saturated-gui")
                .expect("session")
                .is_visible_gui(),
            "the tab stays hidden until the opened show is queued"
        );
        match rx.recv().await.expect("opened show") {
            WsOutbound::GuiShow { view, .. } => assert_eq!(view, "network"),
            other => panic!("expected the preserved gui.show, got {other:?}"),
        }
        let visible = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if state
                    .ws_sessions
                    .read()
                    .await
                    .get("saturated-gui")
                    .expect("session")
                    .is_visible_gui()
                {
                    return true;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("visibility follows the queued show");
        assert!(visible);
        assert!(!state.gui_show.has_pending_session(token));
    }

    /// WHY: a reveal that waits for a full queue must not mark the tab
    /// visible after a newer hide. Otherwise later shows navigate a hidden tab.
    #[tokio::test]
    async fn delayed_reveal_does_not_undo_a_newer_hide() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let token = "hide-while-full";
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "network".to_string(),
            banner: "Opened by test on test".to_string(),
            agent_id: "aa".repeat(32),
            machine_id: "bb".repeat(32),
            rider: false,
            request_id: "req".to_string(),
            session_token: token.to_string(),
            created_at: std::time::Instant::now(),
        });
        register_test_session(&state, "hide-gui").await;
        state
            .ws_sessions
            .write()
            .await
            .get_mut("hide-gui")
            .expect("session")
            .gui_session_token = Some(token.to_string());
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(1);
        let stats = WsOutboundStats::default();
        tx.try_send(WsOutbound::Pong).expect("fill the only slot");
        handle_ws_command(
            &state,
            "hide-gui",
            r#"{"type":"gui.visible","visible":true}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        handle_ws_command(
            &state,
            "hide-gui",
            r#"{"type":"gui.visible","visible":false}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        assert!(matches!(rx.try_recv(), Ok(WsOutbound::Pong)));
        match rx.recv().await.expect("opened show still queued") {
            WsOutbound::GuiShow { view, .. } => assert_eq!(view, "network"),
            other => panic!("expected the preserved gui.show, got {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let sessions = state.ws_sessions.read().await;
        let session = sessions.get("hide-gui").expect("session");
        assert_eq!(session.reveal_inflight.load(Ordering::Acquire), 0);
        assert!(
            !session.is_visible_gui(),
            "a hide that arrived while the queue was full stays hidden"
        );
    }

    /// WHY: a full queue, then visible true, false, then true, used to drop
    /// the last show. The waiting reveal kept the first epoch. When the
    /// queue drained, that stale epoch left the tab hidden, so a later show
    /// opened another browser instead of navigating this tab.
    #[tokio::test]
    async fn full_queue_show_hide_show_restores_the_visible_tab() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let token = "show-hide-show";
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "network".to_string(),
            banner: "Opened by test on test".to_string(),
            agent_id: "aa".repeat(32),
            machine_id: "bb".repeat(32),
            rider: false,
            request_id: "req".to_string(),
            session_token: token.to_string(),
            created_at: std::time::Instant::now(),
        });
        register_test_session(&state, "show-hide-show").await;
        state
            .ws_sessions
            .write()
            .await
            .get_mut("show-hide-show")
            .expect("session")
            .gui_session_token = Some(token.to_string());
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(1);
        let stats = WsOutboundStats::default();
        tx.try_send(WsOutbound::Pong).expect("fill the only slot");
        for visible in [true, false, true] {
            let command = format!(r#"{{"type":"gui.visible","visible":{visible}}}"#);
            handle_ws_command(&state, "show-hide-show", &command, &tx, &stats, false).await;
        }
        {
            let sessions = state.ws_sessions.read().await;
            let session = sessions.get("show-hide-show").expect("session");
            assert_eq!(session.reveal_inflight.load(Ordering::Acquire), 1);
            assert!(
                !session.is_visible_gui(),
                "the tab stays hidden until the opened show is queued"
            );
        }
        assert!(matches!(rx.try_recv(), Ok(WsOutbound::Pong)));
        match rx.recv().await.expect("opened show still queued") {
            WsOutbound::GuiShow { view, .. } => assert_eq!(view, "network"),
            other => panic!("expected the preserved gui.show, got {other:?}"),
        }
        let visible = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let sessions = state.ws_sessions.read().await;
                let session = sessions.get("show-hide-show").expect("session");
                if session.reveal_inflight.load(Ordering::Acquire) == 0 && session.is_visible_gui()
                {
                    return true;
                }
                drop(sessions);
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the drained queue restores the latest show");
        assert!(visible);
        assert!(!state.gui_show.has_pending_session(token));
    }

    /// WHY: shutdown closes detached-task admission before this handler
    /// runs. The worker must not start. The banner returns to the queue and
    /// the tab stays hidden, with no task left holding `AppState`.
    #[tokio::test]
    async fn full_queue_banner_is_refused_when_admission_is_closed() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        {
            let mut admission = state
                .detached_tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let running = admission.take().expect("admission starts open");
            assert!(
                running.is_empty(),
                "closing admission must not detach a task the test state already owns"
            );
        }
        let token = "admission-closed";
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "network".to_string(),
            banner: "Opened by test on test".to_string(),
            agent_id: "aa".repeat(32),
            machine_id: "bb".repeat(32),
            rider: false,
            request_id: "req".to_string(),
            session_token: token.to_string(),
            created_at: std::time::Instant::now(),
        });
        register_test_session(&state, "admission-closed").await;
        state
            .ws_sessions
            .write()
            .await
            .get_mut("admission-closed")
            .expect("session")
            .gui_session_token = Some(token.to_string());
        let (tx, rx) = mpsc::channel::<WsOutbound>(1);
        let stats = WsOutboundStats::default();
        tx.try_send(WsOutbound::Pong).expect("fill the only slot");
        handle_ws_command(
            &state,
            "admission-closed",
            r#"{"type":"gui.visible","visible":true}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        tokio::task::yield_now().await;
        {
            let sessions = state.ws_sessions.read().await;
            let session = sessions.get("admission-closed").expect("session");
            assert_eq!(session.reveal_inflight.load(Ordering::Acquire), 0);
            assert!(
                !session.is_visible_gui(),
                "a refused reveal must leave the tab hidden"
            );
        }
        assert!(
            state.gui_show.has_pending_session(token),
            "a refused reveal must put the banner back"
        );
        let state_weak = Arc::downgrade(&state);
        drop(state);
        assert_eq!(
            state_weak.strong_count(),
            0,
            "a refused reveal must not leave a task holding AppState"
        );
        drop(rx);
        drop(tx);
    }

    #[tokio::test]
    async fn repeated_reveal_stays_hidden_until_the_banner_is_queued() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let token = "reveal-twice";
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "network".to_string(),
            banner: "Opened by test on test".to_string(),
            agent_id: "aa".repeat(32),
            machine_id: "bb".repeat(32),
            rider: false,
            request_id: "req".to_string(),
            session_token: token.to_string(),
            created_at: std::time::Instant::now(),
        });
        register_test_session(&state, "reveal-twice").await;
        state
            .ws_sessions
            .write()
            .await
            .get_mut("reveal-twice")
            .expect("session")
            .gui_session_token = Some(token.to_string());
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(1);
        let stats = WsOutboundStats::default();
        tx.try_send(WsOutbound::Pong).expect("fill the only slot");
        handle_ws_command(
            &state,
            "reveal-twice",
            r#"{"type":"gui.visible","visible":true}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        handle_ws_command(
            &state,
            "reveal-twice",
            r#"{"type":"gui.visible","visible":true}"#,
            &tx,
            &stats,
            false,
        )
        .await;
        assert!(
            !state
                .ws_sessions
                .read()
                .await
                .get("reveal-twice")
                .expect("session")
                .is_visible_gui(),
            "a second reveal must not mark the tab visible while the banner is still waiting"
        );
        assert!(matches!(rx.try_recv(), Ok(WsOutbound::Pong)));
        match rx.recv().await.expect("opened show still queued") {
            WsOutbound::GuiShow { view, .. } => assert_eq!(view, "network"),
            other => panic!("expected the preserved gui.show, got {other:?}"),
        }
        let mut visible = false;
        for _ in 0..50 {
            if state
                .ws_sessions
                .read()
                .await
                .get("reveal-twice")
                .expect("session")
                .is_visible_gui()
            {
                visible = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            visible,
            "the tab becomes visible once the opened view is queued"
        );
    }

    /// Next frame, with a deadline: a missing frame is a FAILURE here, never
    /// a hang — "the stream is not cut" is half of what §3d requires.
    async fn next_frame(rx: &mut mpsc::Receiver<WsOutbound>) -> WsOutbound {
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("a frame within the deadline — the WS stream must not be cut")
            .expect("the outbound channel must stay open")
    }

    /// Serialize a frame and return its top-level object.
    fn frame_json(frame: &WsOutbound) -> serde_json::Map<String, serde_json::Value> {
        match serde_json::to_value(frame).expect("frame serializes") {
            serde_json::Value::Object(map) => map,
            other => panic!("frame must serialize to an object, got {other}"),
        }
    }

    /// Assert the §3d annotation is ABSENT — not `null`, not `false`, but
    /// the keys missing entirely, which is what keeps an unquarantined
    /// group's frames byte-identical to the pre-ADR-0066 wire format.
    fn assert_not_annotated(frame: &WsOutbound) {
        let map = frame_json(frame);
        assert!(
            !map.contains_key("fork_quarantined") && !map.contains_key("fork_quarantine"),
            "an unquarantined group's frame must be byte-identical to today: {map:?}"
        );
    }

    /// Assert the §3d annotation is present and complete, in the same shape
    /// the history envelope uses.
    fn assert_annotated(frame: &WsOutbound, group_id: &str) {
        let map = frame_json(frame);
        assert_eq!(
            map.get("fork_quarantined"),
            Some(&serde_json::Value::Bool(true)),
            "§3d: every frame for a quarantined group carries the flag: {map:?}"
        );
        let detail = map
            .get("fork_quarantine")
            .expect("the flag never ships without its detail");
        assert_eq!(
            detail["clear_with"], "POST /groups/:id/quarantine/clear",
            "§5: the remedy must be machine-readable — a `no_anchor` marker has no other exit"
        );
        let scopes = detail["scopes"]
            .as_array()
            .expect("scopes is an array so WS and /history share one parser");
        assert_eq!(scopes.len(), 1, "a WS frame belongs to exactly one group");
        assert_eq!(scopes[0]["scope"], format!("group:{group_id}"));
        assert_eq!(scopes[0]["revision"], 9, "the evidenced fork revision");
        assert_eq!(scopes[0]["observed_at_ms"], 1_788_091_300_000u64);
        assert_eq!(
            scopes[0]["no_anchor"], true,
            "an ordinary group's marker must say plainly that nothing clears it automatically"
        );
    }

    /// Emit one ADR-0040 mention on the group's topic.
    async fn emit_test_mention(state: &AppState, group_id: &str, topic: &str) {
        emit_mention_event(
            state,
            MentionFrame {
                topic: topic.to_string(),
                group_id: group_id.to_string(),
                msg_id: "m1".to_string(),
                author_agent_id: "bb".repeat(32),
                reason: "mention".to_string(),
                mentions: vec!["cc".repeat(32)],
                timestamp: 1_788_091_400_000,
                body: None,
            },
        )
        .await;
    }

    /// WHY: §3d says the annotation must be ABSENT for an unquarantined
    /// group, and the Migration table promises such groups are
    /// "byte-for-byte unchanged". `#[serde(flatten)]` over an `Option` is
    /// what buys that, and it is a property of the wire format rather than
    /// of any handler — so it is asserted directly on the three frame
    /// variants row 25 touches, including the exact full JSON of a mention
    /// frame. A regression here is invisible to a client that ignores
    /// unknown keys and fatal to one that compares envelopes.
    #[test]
    fn adr0066_ws_frames_omit_the_annotation_entirely_when_not_quarantined() {
        let mention = WsOutbound::Mention {
            topic: "x0x.groups.public.g1".to_string(),
            group_id: "g1".to_string(),
            msg_id: "m1".to_string(),
            author_agent_id: "bb".repeat(32),
            reason: "mention".to_string(),
            mentions: vec!["cc".repeat(32)],
            timestamp: 7,
            timestamp_utc: x0x_api::timestamp::try_format_sender_utc_rfc3339_ms(7),
            quarantine: None,
        };
        assert_eq!(
            serde_json::to_value(&mention).expect("mention serializes"),
            serde_json::json!({
                "type": "mention",
                "topic": "x0x.groups.public.g1",
                "group_id": "g1",
                "msg_id": "m1",
                "author_agent_id": "bb".repeat(32),
                "reason": "mention",
                "mentions": ["cc".repeat(32)],
                "timestamp": 7,
                "timestamp_utc": "1970-01-01T00:00:00.007Z",
            }),
            "unquarantined mention envelope omits quarantine annotation"
        );
        assert_not_annotated(&mention);
        assert_not_annotated(&WsOutbound::Message {
            topic: "some.topic".to_string(),
            payload: String::new(),
            origin: None,
            received_at: 0,
            received_at_utc: x0x_api::timestamp::try_format_utc_rfc3339_ms(0),
            transport_msg_id: None,
            quarantine: None,
        });
        assert_not_annotated(&WsOutbound::Live {
            topic: "some.topic".to_string(),
            quarantine: None,
        });
    }

    /// The live frame copies a validated transport id and omits the key when
    /// that metadata is absent. The field name is not `msg_id`, which remains
    /// the ADR 0029 / mention id and is not `HistoryRecord.msg_id`.
    #[test]
    fn issue869_live_frame_carries_transport_id_or_omits_it() {
        let payload = b"same-bytes";
        let transport = crate::gossip::pubsub::TransportMsgId([0x11; 32]);
        let history = crate::history::HistoryRecord::compute_msg_id(None, payload);
        assert_ne!(
            transport.as_bytes(),
            history,
            "transport id and history id are different values"
        );
        let note = crate::gossip::pubsub::PubSubNotification::with_transport_id(
            crate::gossip::PubSubMessage {
                topic: "t".into(),
                payload: bytes::Bytes::copy_from_slice(payload),
                sender: None,
                sender_public_key: None,
                verified: true,
                trust_level: None,
                raw_envelope: None,
            },
            Some(transport),
        );
        let live = live_topic_message("t".into(), &note);
        let json = frame_json(&live);
        let transport_hex = transport.to_hex();
        let history_hex = hex::encode(history);
        assert_eq!(
            json["transport_msg_id"].as_str(),
            Some(transport_hex.as_str())
        );
        assert!(
            !json.contains_key("msg_id"),
            "live frame must not use the history or ADR 0029 field name: {json:?}"
        );
        assert_ne!(
            json["transport_msg_id"].as_str(),
            Some(history_hex.as_str()),
            "live frame id is not HistoryRecord.msg_id"
        );

        let absent = crate::gossip::pubsub::PubSubNotification::with_transport_id(
            note.message.clone(),
            None,
        );
        let omitted = frame_json(&live_topic_message("t".into(), &absent));
        assert!(
            !omitted.contains_key("transport_msg_id"),
            "absent metadata omits the key: {omitted:?}"
        );
        assert!(!omitted.contains_key("msg_id"));
    }

    /// WHY: the ADR's §3d fixture clause — "a WS subscriber receives
    /// `Mention` events and ADR-0023 backfill frames for a quarantined group
    /// — the stream is **not** cut — and every frame carries
    /// `fork_quarantined: true`" — plus the two TRANSITIONS that a
    /// subscribe-time lookup or any per-subscription cache would get wrong:
    ///
    ///   1. the session here subscribes BEFORE the marker exists, and must
    ///      start annotating once it is installed. An implementation that
    ///      resolved the marker when the subscription was created would
    ///      stream unlabelled frames through the whole incident — silently,
    ///      and only for the clients that were already watching, which is
    ///      the worst possible failure for an incident-time signal;
    ///   2. after the manual clear (the only exit a `no_anchor` marker has,
    ///      §2/R1) the annotation must STOP. A marker that outlived its
    ///      clear would leave every future frame labelled contested, which
    ///      trains operators to ignore the label.
    ///
    /// The frames are collected through the real `Subscribe` handler and the
    /// real per-session forwarder, so "the stream is not cut" is observed
    /// rather than assumed: every step below waits for an actual frame.
    #[tokio::test]
    async fn adr0066_ws_group_frames_annotate_across_marker_transitions() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = quarantine_test_group_id();
        let topic = crate::groups::public_topic_for(&group_id);
        insert_test_group(&state, &group_id).await;

        // Subscribe FIRST, while the group is clean — the transition-1 setup.
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(64);
        let stats = WsOutboundStats::default();
        register_test_session(&state, "s1").await;
        let subscribe = serde_json::json!({ "type": "subscribe", "topics": [&topic] }).to_string();
        handle_ws_command(&state, "s1", &subscribe, &tx, &stats, false).await;
        match next_frame(&mut rx).await {
            WsOutbound::Subscribed { topics } => assert_eq!(topics, vec![topic.clone()]),
            other => panic!("expected the subscribed ack, got {other:?}"),
        }

        // No marker → no annotation.
        emit_test_mention(&state, &group_id, &topic).await;
        let frame = next_frame(&mut rx).await;
        assert!(
            matches!(frame, WsOutbound::Mention { .. }),
            "expected a mention frame, got {frame:?}"
        );
        assert_not_annotated(&frame);

        // Transition 1: marker installed AFTER this session subscribed.
        set_test_marker(&state, &group_id).await;
        emit_test_mention(&state, &group_id, &topic).await;
        let frame = next_frame(&mut rx).await;
        assert!(
            matches!(frame, WsOutbound::Mention { .. }),
            "§3d is annotate-class: the mention must still ARRIVE, got {frame:?}"
        );
        assert_annotated(&frame, &group_id);

        // Transition 2: the manual clear stops the annotation.
        clear_test_marker(&state, &group_id).await;
        emit_test_mention(&state, &group_id, &topic).await;
        let frame = next_frame(&mut rx).await;
        assert!(
            matches!(frame, WsOutbound::Mention { .. }),
            "expected a mention frame, got {frame:?}"
        );
        assert_not_annotated(&frame);
        Ok(())
    }

    /// WHY: the second surface row 25 names — the ADR-0023 `Subscribe`
    /// backfill. The `live` boundary frame is emitted unconditionally once
    /// backfill is requested (even with the store disabled), so it is the
    /// one frame a subscriber is guaranteed to see and therefore the one
    /// that must carry the label; the replayed rows carry the same
    /// annotation from the same lookup.
    ///
    /// The second half is the containment-is-not-censorship half: a
    /// NON-group topic must be untouched, because a marker on some group
    /// must never change what an unrelated pub/sub subscriber sees.
    #[tokio::test]
    async fn adr0066_ws_backfill_boundary_frame_is_annotated_for_a_quarantined_group(
    ) -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = quarantine_test_group_id();
        let group_topic = crate::groups::public_topic_for(&group_id);
        insert_test_group(&state, &group_id).await;
        set_test_marker(&state, &group_id).await;

        let (tx, mut rx) = mpsc::channel::<WsOutbound>(64);
        let stats = WsOutboundStats::default();
        register_test_session(&state, "s1").await;
        let subscribe = serde_json::json!({
            "type": "subscribe",
            "topics": [&group_topic, "plain.topic"],
            "backfill": { "limit": 8 },
        })
        .to_string();
        handle_ws_command(&state, "s1", &subscribe, &tx, &stats, false).await;

        // Collect until both `live` boundary frames have arrived. Any
        // replayed row seen on the way is asserted too: every frame of a
        // quarantined group's backfill carries the label, and no frame of
        // the unrelated topic does.
        let mut group_live = None;
        let mut plain_live = None;
        while group_live.is_none() || plain_live.is_none() {
            let frame = next_frame(&mut rx).await;
            match &frame {
                WsOutbound::Live { topic, .. } if topic == &group_topic => {
                    assert_annotated(&frame, &group_id);
                    group_live = Some(());
                }
                WsOutbound::Live { topic, .. } if topic == "plain.topic" => {
                    assert_not_annotated(&frame);
                    plain_live = Some(());
                }
                WsOutbound::Message { topic, .. } if topic == &group_topic => {
                    assert_annotated(&frame, &group_id);
                }
                WsOutbound::Message { .. } => assert_not_annotated(&frame),
                WsOutbound::Subscribed { .. } => {}
                other => panic!("unexpected frame during backfill: {other:?}"),
            }
        }
        Ok(())
    }

    /// WHY (found by cross-model review of this slice; the same hole slice 3
    /// had): the WS plane and the roster map do not necessarily spell a group
    /// the same way. Frames always name the STABLE id —
    /// `MentionFrame.group_id` and the public topic both come from the ingest
    /// path's stable resolution — while `named_groups` is keyed by whichever
    /// alias this daemon learned the group under, which `resolved_group_key`
    /// exists precisely to paper over (and which a pre-D.3 record makes
    /// routine, since `stable_group_id()` then falls back to `mls_group_id`).
    ///
    /// A single-spelling `get()` therefore fails in the worst possible shape:
    /// it does not error, it does not annotate some frames and not others —
    /// it leaves ONE group streaming completely unlabelled through its entire
    /// incident while every other group looks correct, so the gap is
    /// invisible to any test that keys its fixture by the stable id. Both of
    /// the surfaces this slice touches are asserted here, because they
    /// resolve the marker through two different call sites.
    #[tokio::test]
    async fn adr0066_alias_keyed_group_is_annotated_on_both_surfaces() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        // Keyed by an ALIAS, not by the stable id the frames will carry.
        let map_key = "adr0066-ws-alias-key";
        let stable_id = insert_test_group(&state, map_key).await;
        // The fixture is worthless if the two spellings coincide — assert its
        // own premise rather than trusting it.
        assert_ne!(
            stable_id, map_key,
            "the fixture must store the group under a key that is NOT its stable id"
        );
        set_test_marker(&state, map_key).await;
        let topic = crate::groups::public_topic_for(&stable_id);

        // Surface 1 — the ADR-0040 mention frame.
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(64);
        let stats = WsOutboundStats::default();
        register_test_session(&state, "s1").await;
        let subscribe = serde_json::json!({ "type": "subscribe", "topics": [&topic] }).to_string();
        handle_ws_command(&state, "s1", &subscribe, &tx, &stats, false).await;
        match next_frame(&mut rx).await {
            WsOutbound::Subscribed { .. } => {}
            other => panic!("expected the subscribed ack, got {other:?}"),
        }
        emit_test_mention(&state, &stable_id, &topic).await;
        let frame = next_frame(&mut rx).await;
        assert!(
            matches!(frame, WsOutbound::Mention { .. }),
            "expected a mention frame, got {frame:?}"
        );
        assert_annotated(&frame, &stable_id);

        // Surface 2 — the ADR-0023 backfill boundary frame, which resolves
        // the marker from the TOPIC rather than from a frame's group_id.
        let (tx2, mut rx2) = mpsc::channel::<WsOutbound>(64);
        register_test_session(&state, "s2").await;
        let subscribe = serde_json::json!({
            "type": "subscribe",
            "topics": [&topic],
            "backfill": { "limit": 8 },
        })
        .to_string();
        handle_ws_command(&state, "s2", &subscribe, &tx2, &stats, false).await;
        loop {
            let frame = next_frame(&mut rx2).await;
            match &frame {
                WsOutbound::Live { .. } => {
                    assert_annotated(&frame, &stable_id);
                    break;
                }
                WsOutbound::Message { .. } => assert_annotated(&frame, &stable_id),
                WsOutbound::Subscribed { .. } => {}
                other => panic!("unexpected frame during backfill: {other:?}"),
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn issue870_ws_redacts_nonmember_session_markers_without_cutting_frames(
    ) -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let group_id = quarantine_test_group_id();
        let alias = "issue870-ws-alias";
        let foreign = crate::identity::AgentId([0x87; 32]);
        let info = crate::groups::GroupInfo::new(
            "issue870-ws".into(),
            String::new(),
            foreign,
            group_id.clone(),
        );
        state.named_groups.write().await.insert(alias.into(), info);
        set_test_marker(&state, alias).await;
        let topic = crate::groups::public_topic_for(&group_id);
        let content = b"retained WS content";
        state
            .agent
            .history()
            .expect("history")
            .store()
            .insert(&crate::history::HistoryRecord {
                msg_id: crate::history::HistoryRecord::compute_msg_id(None, content),
                scope: crate::history::Scope::Topic(topic.clone()),
                author_agent: Some(hex::encode(foreign.as_bytes())),
                author_machine: None,
                author_pubkey: None,
                sent_at_ms: 1_500,
                seen_at_ms: 1_500,
                direction: crate::history::Direction::Inbound,
                content_type: "text/plain".into(),
                payload: content.to_vec(),
                signed_artifact: None,
                signature: None,
                sig_context: None,
                provenance: crate::history::Provenance::LocalAppDecrypt,
                replace_key: None,
                thread_root: None,
                thread_parent: None,
                ingress_sender_agent: None,
                logical_request_id: None,
            })?;

        let stats = WsOutboundStats::default();
        // #2473: the retained row is from a foreign author; opt out of the
        // trusted-publisher default so this test still checks redaction.
        let subscribe = serde_json::json!({
            "type": "subscribe",
            "topics": [&topic],
            "backfill": { "limit": 8 },
            "publishers": "anyone",
        })
        .to_string();
        let (session_tx, mut session_rx) = mpsc::channel::<WsOutbound>(16);
        register_test_session(&state, "issue870-session").await;
        handle_ws_command(
            &state,
            "issue870-session",
            &subscribe,
            &session_tx,
            &stats,
            false,
        )
        .await;
        let mut session_replayed = false;
        loop {
            let frame = next_frame(&mut session_rx).await;
            match &frame {
                WsOutbound::Message { payload, .. } => {
                    assert_eq!(payload, &BASE64.encode(content));
                    assert_not_annotated(&frame);
                    session_replayed = true;
                }
                WsOutbound::Live { .. } => {
                    assert_not_annotated(&frame);
                    break;
                }
                other => panic!("unexpected session backfill frame: {other:?}"),
            }
        }
        assert!(session_replayed, "session must keep the retained content");
        assert!(matches!(
            next_frame(&mut session_rx).await,
            WsOutbound::Subscribed { .. }
        ));

        let (durable_tx, mut durable_rx) = mpsc::channel::<WsOutbound>(16);
        register_test_session(&state, "issue870-durable").await;
        handle_ws_command(
            &state,
            "issue870-durable",
            &subscribe,
            &durable_tx,
            &stats,
            true,
        )
        .await;
        let mut durable_replayed = false;
        loop {
            let frame = next_frame(&mut durable_rx).await;
            match &frame {
                WsOutbound::Message { payload, .. } => {
                    assert_eq!(payload, &BASE64.encode(content));
                    assert_annotated(&frame, &group_id);
                    durable_replayed = true;
                }
                WsOutbound::Live { .. } => {
                    assert_annotated(&frame, &group_id);
                    break;
                }
                other => panic!("unexpected durable backfill frame: {other:?}"),
            }
        }
        assert!(durable_replayed);
        assert!(matches!(
            next_frame(&mut durable_rx).await,
            WsOutbound::Subscribed { .. }
        ));

        emit_test_mention(&state, &group_id, &topic).await;
        let session_mention = next_frame(&mut session_rx).await;
        assert!(matches!(session_mention, WsOutbound::Mention { .. }));
        assert_eq!(frame_json(&session_mention)["msg_id"], "m1");
        assert_not_annotated(&session_mention);
        let durable_mention = next_frame(&mut durable_rx).await;
        assert_annotated(&durable_mention, &group_id);

        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        state
            .named_groups
            .write()
            .await
            .get_mut(alias)
            .expect("group")
            .add_member(local_hex, crate::groups::GroupRole::Member, None, None);
        emit_test_mention(&state, &group_id, &topic).await;
        assert_annotated(&next_frame(&mut session_rx).await, &group_id);
        state
            .named_groups
            .write()
            .await
            .get_mut(alias)
            .expect("group")
            .members_v2
            .get_mut(&hex::encode(state.agent.agent_id().as_bytes()))
            .expect("local seat")
            .state = crate::groups::GroupMemberState::Pending;
        emit_test_mention(&state, &group_id, &topic).await;
        assert_not_annotated(&next_frame(&mut session_rx).await);

        let (pending_tx, mut pending_rx) = mpsc::channel::<WsOutbound>(16);
        register_test_session(&state, "issue870-pending").await;
        handle_ws_command(
            &state,
            "issue870-pending",
            &subscribe,
            &pending_tx,
            &stats,
            false,
        )
        .await;
        assert_not_annotated(&next_frame(&mut pending_rx).await);
        assert_not_annotated(&next_frame(&mut pending_rx).await);
        Ok(())
    }

    /// WHY: the topic→group resolution is the only place the WS plane
    /// decides whether a frame is group-scoped at all. An over-eager prefix
    /// match would annotate unrelated topics (a false incident signal); an
    /// under-eager one would leave the group plane unlabelled.
    #[test]
    fn adr0066_group_topic_resolution_is_exact() {
        assert_eq!(group_id_for_topic("x0x.groups.public.g1"), Some("g1"));
        assert_eq!(group_id_for_topic("x0x.groups.public."), None);
        assert_eq!(group_id_for_topic("x0x.groups.public"), None);
        assert_eq!(group_id_for_topic("x0x.groups.publicX.g1"), None);
        assert_eq!(group_id_for_topic("chat"), None);
        // Round-trip against the canonical constructor, so a change to the
        // topic scheme cannot silently unhook the annotation.
        let id = quarantine_test_group_id();
        assert_eq!(
            group_id_for_topic(&crate::groups::public_topic_for(&id)),
            Some(id.as_str())
        );
    }

    // ========================================================================
    // Issue #120 — WS `direct_message` observed-origin serialization.
    // ========================================================================

    fn ws_dm_frame(observed_origin: Option<crate::connectivity::ObservedOrigin>) -> WsOutbound {
        WsOutbound::DirectMessage {
            sender: hex::encode([0x8a; 32]),
            machine_id: hex::encode([0xb2; 32]),
            payload: "aGVsbG8=".to_string(),
            content_type: "chat".to_string(),
            received_at: 1_774_860_000,
            received_at_utc: x0x_api::timestamp::try_format_utc_rfc3339_ms(1_774_860_000),
            verified: true,
            trust_decision: None,
            observed_origin,
            direction: None,
            request_id: None,
            msg_id: None,
        }
    }

    // ========================================================================
    // Issue #120 — WS `direct_message` observed-origin serialization.
    // ========================================================================

    #[test]
    fn ws_direct_message_frame_is_byte_identical_without_origin() {
        // Issue #120 acceptance: default-off (no token) omits `observed_origin`
        // completely, not even as null.
        let s = serde_json::to_string(&ws_dm_frame(None)).expect("serialize frame");
        assert!(
            !s.contains("observed_origin"),
            "absent token must not serialize: {s}"
        );
        assert_eq!(
            s,
            format!(
                "{{\"type\":\"direct_message\",\"sender\":\"{}\",\"machine_id\":\"{}\",\"payload\":\"aGVsbG8=\",\"content_type\":\"chat\",\"received_at\":1774860000,\"received_at_utc\":\"{}\",\"verified\":true,\"trust_decision\":null}}",
                hex::encode([0x8a; 32]),
                hex::encode([0xb2; 32]),
                x0x_api::timestamp::format_utc_rfc3339_ms(1_774_860_000),
            )
        );
    }

    #[test]
    fn ws_direct_message_frame_carries_masked_origin_when_present() {
        // Opted-in nodes emit the masked token; relayed => direct=false,
        // CGNAT => cgnat=true.
        let origin = crate::connectivity::ObservedOrigin {
            observed_prefix: "2001:db8::/48".to_string(),
            direct: false,
            cgnat: true,
        };
        let v = serde_json::to_value(ws_dm_frame(Some(origin))).expect("serialize frame");
        assert_eq!(
            v["observed_origin"],
            serde_json::json!({
                "observed_prefix": "2001:db8::/48",
                "direct": false,
                "cgnat": true
            })
        );
        assert_eq!(v["type"], "direct_message");
        assert_eq!(v["payload"], "aGVsbG8=");
    }

    #[test]
    fn ws_direct_message_frame_serializes_ids_when_present_and_omits_when_absent() {
        let bare = serde_json::to_value(ws_dm_frame(None)).expect("serialize bare frame");
        assert!(bare.get("request_id").is_none());
        assert!(bare.get("msg_id").is_none());

        let req_id = "ab".repeat(16);
        let msg_id = "cd".repeat(32);
        let with_ids = serde_json::to_value(WsOutbound::DirectMessage {
            sender: hex::encode([0x8a; 32]),
            machine_id: hex::encode([0xb2; 32]),
            payload: "aGVsbG8=".to_string(),
            content_type: "chat".to_string(),
            received_at: 1_774_860_000,
            received_at_utc: x0x_api::timestamp::try_format_utc_rfc3339_ms(1_774_860_000),
            verified: true,
            trust_decision: None,
            observed_origin: None,
            direction: None,
            request_id: Some(req_id.clone()),
            msg_id: Some(msg_id.clone()),
        })
        .expect("serialize frame with ids");
        assert_eq!(with_ids["request_id"], req_id);
        assert_eq!(with_ids["msg_id"], msg_id);
    }

    #[tokio::test]
    async fn feed_droppable_stops_without_counting_when_closed() {
        let (tx, rx) = mpsc::channel::<WsOutbound>(4);
        let stats = WsOutboundStats::default();
        drop(rx); // close the channel
        assert!(
            !feed_droppable(&tx, WsOutbound::Pong, &stats),
            "feeder must stop when the channel has closed"
        );
        assert_eq!(
            stats.ws_outbound_dropped.load(Ordering::Relaxed),
            0,
            "a closed channel is not a drop and must not be counted"
        );
    }

    #[tokio::test]
    async fn feed_critical_sends_and_keeps_feeder_alive_when_room() {
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(4);
        let stats = WsOutboundStats::default();
        let slow_close = tokio_util::sync::CancellationToken::new();
        let counted = Arc::new(AtomicBool::new(false));
        assert!(
            feed_critical(&tx, WsOutbound::Pong, &stats, &slow_close, &counted),
            "feeder must continue when the queue has room"
        );
        assert!(rx.recv().await.is_some());
        assert!(
            !slow_close.is_cancelled(),
            "must not close on a healthy queue"
        );
        assert_eq!(stats.ws_slow_consumer_closes.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn feed_critical_closes_slow_consumer_and_counts_once_on_full() {
        // A full queue on the critical (DM/keepalive) path means the reader is
        // stalled: cancel the slow-close token, count once, and stop the feeder.
        let (tx, _rx) = mpsc::channel::<WsOutbound>(1);
        let stats = WsOutboundStats::default();
        let slow_close = tokio_util::sync::CancellationToken::new();
        let counted = Arc::new(AtomicBool::new(false));
        assert!(feed_critical(
            &tx,
            WsOutbound::Pong,
            &stats,
            &slow_close,
            &counted
        ));
        assert!(
            !feed_critical(&tx, WsOutbound::Pong, &stats, &slow_close, &counted),
            "critical feeder must stop on a full queue (close the session)"
        );
        assert!(
            slow_close.is_cancelled(),
            "slow-close token must fire when the critical path hits a full queue"
        );
        assert_eq!(
            stats.ws_slow_consumer_closes.load(Ordering::Relaxed),
            1,
            "a slow-consumer close must be counted exactly once"
        );
        assert!(
            counted.load(Ordering::SeqCst),
            "the count-once guard must be set after the first full"
        );
    }

    #[tokio::test]
    async fn feed_critical_counts_at_most_once_across_racing_feeders() {
        // DM and keepalive feeders may both observe Full in the same window.
        // The second feeder to hit Full must NOT double-count the close.
        let (tx, _rx) = mpsc::channel::<WsOutbound>(1);
        let stats = WsOutboundStats::default();
        let slow_close = tokio_util::sync::CancellationToken::new();
        let counted = Arc::new(AtomicBool::new(false));
        // First critical fills the slot.
        assert!(feed_critical(
            &tx,
            WsOutbound::Pong,
            &stats,
            &slow_close,
            &counted
        ));
        // Second observes Full -> counts + cancels.
        assert!(!feed_critical(
            &tx,
            WsOutbound::Pong,
            &stats,
            &slow_close,
            &counted
        ));
        // Third (a racing feeder re-checking) must NOT increment again even
        // though the queue is still full — the guard already fired.
        assert!(!feed_critical(
            &tx,
            WsOutbound::Pong,
            &stats,
            &slow_close,
            &counted
        ));
        assert_eq!(
            stats.ws_slow_consumer_closes.load(Ordering::Relaxed),
            1,
            "concurrent DM+keepalive Full must count the close exactly once"
        );
    }

    #[tokio::test]
    async fn feed_critical_stops_without_counting_when_closed() {
        // A closed channel is a normal teardown (writer dropped the receiver),
        // NOT a slow consumer — must not count a slow-consumer close.
        let (tx, rx) = mpsc::channel::<WsOutbound>(4);
        let stats = WsOutboundStats::default();
        let slow_close = tokio_util::sync::CancellationToken::new();
        let counted = Arc::new(AtomicBool::new(false));
        drop(rx);
        assert!(
            !feed_critical(&tx, WsOutbound::Pong, &stats, &slow_close, &counted),
            "feeder must stop when the channel has closed"
        );
        assert!(
            !slow_close.is_cancelled(),
            "a closed channel must not trigger a slow-consumer close"
        );
        assert_eq!(
            stats.ws_slow_consumer_closes.load(Ordering::Relaxed),
            0,
            "a closed channel must not be counted as a slow-consumer close"
        );
    }

    #[test]
    fn slow_consumer_close_message_is_code_1013() {
        // The close payload is pure; pin that the writer sends 1013 ("try again
        // later") with the documented reason, not a generic 1011/1000.
        match slow_consumer_close_message() {
            axum::extract::ws::Message::Close(Some(frame)) => {
                assert_eq!(
                    frame.code, WS_SLOW_CONSUMER_CLOSE_CODE,
                    "close code must be 1013 (try again later)"
                );
                assert_eq!(
                    frame.reason.as_ref(),
                    WS_SLOW_CONSUMER_CLOSE_REASON,
                    "close reason must be the documented slow-consumer string"
                );
            }
            other => panic!("expected a Close(Some(..)) frame, got {other:?}"),
        }
    }

    #[test]
    fn ws_diagnostics_payload_exposes_capacity_and_counters() {
        // The /diagnostics/ws payload is built from the live atomics; pin the
        // counter field mapping so a drop and a close both surface correctly.
        let stats = WsOutboundStats::default();
        stats.ws_outbound_dropped.fetch_add(7, Ordering::Relaxed);
        stats
            .ws_slow_consumer_closes
            .fetch_add(3, Ordering::Relaxed);
        let payload = ws_diagnostics_payload(&stats);
        assert_eq!(payload["ok"], true);
        assert_eq!(
            payload["ws_outbound_capacity"],
            serde_json::json!(WS_OUTBOUND_CAPACITY)
        );
        assert_eq!(payload["ws_outbound_dropped"], 7);
        assert_eq!(payload["ws_slow_consumer_closes"], 3);
    }

    // ========================================================================
    // #122 / WS1.1 — writer-loop slow-close behavior (deterministic).
    //
    // The writer loop is extracted into `run_ws_writer`, generic over
    // `Sink<Message>`, so its slow-consumer close behavior is unit-testable
    // with a fake sink — no real socket or daemon required. The literal
    // OS/TCP stalled-reader integration was found not viable (the multi-layer
    // gossip->broadcast->outbound->TCP buffering prevents the mpsc queue from
    // filling via any external flood; see PR body), so these deterministic
    // tests are the CI-gating coverage for the writer.
    // ========================================================================

    /// A fake `Sink<Message>` for writer-loop tests: records every frame and
    /// can be made to stall (return `Pending`) on Text frames, simulating a
    /// stalled socket the writer is blocked flushing to.
    #[derive(Default)]
    struct TestSink {
        sent: Vec<axum::extract::ws::Message>,
        /// When true, flushing a Text frame never completes (simulates a
        /// stalled socket write). Close frames still flush.
        block_text: bool,
        /// When true, flushing a Close frame also never completes — the
        /// socket is stalled past the writer's whole close budget (#287:
        /// the case cleanup's grace-flush exists for).
        block_close: bool,
    }

    impl futures::Sink<axum::extract::ws::Message> for TestSink {
        type Error = std::convert::Infallible;
        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn start_send(
            self: std::pin::Pin<&mut Self>,
            msg: axum::extract::ws::Message,
        ) -> Result<(), Self::Error> {
            // TestSink is Unpin (all fields Unpin), so get_mut is sound.
            self.get_mut().sent.push(msg);
            Ok(())
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            let this = self.get_mut();
            let last = this.sent.last();
            let last_is_text =
                last.is_some_and(|m| matches!(m, axum::extract::ws::Message::Text(_)));
            let last_is_close =
                last.is_some_and(|m| matches!(m, axum::extract::ws::Message::Close(_)));
            if (this.block_text && last_is_text) || (this.block_close && last_is_close) {
                // Stalled: the frame cannot flush (client not reading).
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(Ok(()))
            }
        }
        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            self.poll_flush(cx)
        }
    }

    /// On slow-close during idle (nothing to flush), the writer must send a
    /// Close(1013) and exit promptly — never hang.
    #[tokio::test]
    async fn run_ws_writer_sends_close_1013_on_slow_close_during_idle() {
        let (_tx, mut rx) = mpsc::channel::<WsOutbound>(4);
        let mut sink = TestSink {
            block_text: false,
            ..Default::default()
        };
        let token = tokio_util::sync::CancellationToken::new();
        token.cancel();
        let exited = tokio::time::timeout(
            Duration::from_secs(2),
            run_ws_writer(
                &mut rx,
                &mut sink,
                &token,
                WS_SLOW_CLOSE_FLUSH_BUDGET,
                &WsPendingResync::default(),
            ),
        )
        .await
        .is_ok();
        assert!(exited, "writer must exit promptly on slow-close, not hang");
        assert!(
            sink.sent.iter().any(|m| matches!(
                m,
                axum::extract::ws::Message::Close(Some(f)) if f.code == WS_SLOW_CONSUMER_CLOSE_CODE
            )),
            "writer must send a Close(1013) on slow-close, got {:?}",
            sink.sent
        );
    }

    /// On slow-close while BLOCKED flushing a Text frame (stalled socket), the
    /// writer must abandon the in-flight send, attempt a Close(1013), and exit —
    /// proving the slow-close token interrupts an in-flight send, not just the
    /// recv. This is the case the literal integration test could not reproduce
    /// (the mpsc queue never fills via external flood).
    #[tokio::test]
    async fn run_ws_writer_abandons_blocked_send_and_closes_on_slow_close() {
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(4);
        tx.send(WsOutbound::Pong).await.expect("enqueue frame");
        drop(tx);
        let mut sink = TestSink {
            block_text: true,
            ..Default::default()
        };
        let token = tokio_util::sync::CancellationToken::new();

        // Run the writer concurrently with a delayed cancel. The writer pulls
        // the frame, serializes to Text, and stalls in poll_flush. After a beat
        // the token cancels; the writer abandons the send, sends Close(1013),
        // and exits. (tokio::join! polls both on one task — no 'static needed.)
        let cancel_after = async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            token.cancel();
        };
        let exited = tokio::join!(
            async {
                tokio::time::timeout(
                    Duration::from_secs(3),
                    run_ws_writer(
                        &mut rx,
                        &mut sink,
                        &token,
                        WS_SLOW_CLOSE_FLUSH_BUDGET,
                        &WsPendingResync::default(),
                    ),
                )
                .await
            },
            cancel_after
        )
        .0
        .is_ok();
        assert!(
            exited,
            "writer must exit after slow-close even with a blocked send"
        );
        assert!(
            sink.sent
                .iter()
                .any(|m| matches!(m, axum::extract::ws::Message::Text(_))),
            "writer should have attempted the Text send (then stalled)"
        );
        assert!(
            sink.sent.iter().any(|m| matches!(
                m,
                axum::extract::ws::Message::Close(Some(f)) if f.code == WS_SLOW_CONSUMER_CLOSE_CODE
            )),
            "writer must attempt a Close(1013) after abandoning the blocked send"
        );
    }

    /// #287 round 2: the writer gives its Close(1013) flush exactly the
    /// configured budget and then EXITS — bounded exit is the contract the
    /// connection cleanup relies on (it takes the returned sink and keeps
    /// retrying the flush for its own grace window). A writer that hung on
    /// an unflushable close would block session teardown forever.
    #[tokio::test]
    async fn run_ws_writer_exits_after_flush_budget_with_close_still_blocked() {
        let (_tx, mut rx) = mpsc::channel::<WsOutbound>(4);
        let mut sink = TestSink {
            block_close: true,
            ..Default::default()
        };
        let token = tokio_util::sync::CancellationToken::new();
        token.cancel();
        let budget = Duration::from_millis(120);
        let started = std::time::Instant::now();
        let exited = tokio::time::timeout(
            Duration::from_secs(2),
            run_ws_writer(
                &mut rx,
                &mut sink,
                &token,
                budget,
                &WsPendingResync::default(),
            ),
        )
        .await
        .is_ok();
        assert!(
            exited,
            "writer must exit after its close-flush budget, never hang on an unflushable close"
        );
        assert!(
            started.elapsed() >= budget,
            "writer must honour the flush budget before exiting (waited {:?})",
            started.elapsed()
        );
        assert!(
            sink.sent.iter().any(|m| matches!(
                m,
                axum::extract::ws::Message::Close(Some(f)) if f.code == WS_SLOW_CONSUMER_CLOSE_CODE
            )),
            "writer must have queued the Close(1013) even though it could not flush"
        );
    }

    #[test]
    fn rendered_gui_does_not_disclose_api_token() {
        let html = render_gui_html();

        assert!(!html.contains("super-secret-api-token"));
        assert!(!html.contains("X0X_TOKEN"));
    }

    // ========================================================================
    // #1114 (charter I3) — unsigned inner V1 never reaches SDK, SSE or WS.
    // ========================================================================

    /// The next app message for `topic` on the SSE broadcast, if any arrives
    /// within `wait`. Other event types (peer events) are skipped.
    async fn next_sse_message(
        sse: &mut broadcast::Receiver<crate::server::sse::SseEvent>,
        topic: &str,
        wait: Duration,
    ) -> Option<serde_json::Value> {
        tokio::time::timeout(wait, async {
            loop {
                match sse.recv().await {
                    Ok(event) if event.event_type == "message" && event.data["topic"] == topic => {
                        return Some(event.data);
                    }
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    /// The next live gossip frame for `topic` on a WS session, if any
    /// arrives within `wait`, as `(base64 payload, origin)`.
    async fn next_ws_message(
        rx: &mut mpsc::Receiver<WsOutbound>,
        topic: &str,
        wait: Duration,
    ) -> Option<(String, Option<String>)> {
        tokio::time::timeout(wait, async {
            while let Some(frame) = rx.recv().await {
                if let WsOutbound::Message {
                    topic: frame_topic,
                    payload,
                    origin,
                    ..
                } = frame
                {
                    if frame_topic == topic {
                        return Some((payload, origin));
                    }
                }
            }
            None
        })
        .await
        .ok()
        .flatten()
    }

    /// WHY (#1114): `POST /subscribe` (SSE) and the WS `subscribe` command
    /// forward whatever `Agent::subscribe` yields — an unsigned inner V1
    /// payload went out with `sender: null` / no origin, past the
    /// RevocationSet and Blocked checks. One valid outer V2 PlumTree frame
    /// carrying unsigned inner V1 is fed to the agent's real pub/sub manager;
    /// none of the three app-facing sinks may emit it. A signed V2 frame fed
    /// right after is the positive control: every sink delivers it, first and
    /// alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn issue1114_unsigned_inner_v1_never_reaches_sdk_sse_or_ws() {
        use crate::gossip::pubsub::test_support::{
            outer_v2_frame, signed_inner_v2, unsigned_inner_v1,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let agent = Arc::new(
            crate::Agent::builder()
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(crate::identity::AgentKeypair::generate().expect("agent key"))
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .with_network_config(crate::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..Default::default()
                })
                .build()
                .await
                .expect("networked agent"),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::clone(&agent),
        )
        .await
        .expect("state");
        let topic = "issue1114-app-sinks";

        // Sink 1: the SDK subscription.
        let mut sdk = agent.subscribe(topic).await.expect("sdk subscribe");
        // Sink 2: POST /subscribe, forwarded to the SSE broadcast.
        let mut sse = state.broadcast_tx.subscribe();
        let response = crate::server::routes::subscribe(
            State(Arc::clone(&state)),
            Json(
                serde_json::from_value(
                    serde_json::json!({ "topic": topic, "publishers": "anyone" }),
                )
                .expect("subscribe body"),
            ),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::OK);
        // Sink 3: a WS session subscribed to the topic.
        register_test_session(&state, "issue1114").await;
        let (ws_tx, mut ws_rx) = mpsc::channel::<WsOutbound>(16);
        let stats = WsOutboundStats::default();
        // #2473: the signed control comes from a stranger key; opt both
        // agent-facing sinks out of the trusted-publisher default so this
        // test still checks that unsigned V1 never reaches them.
        let subscribe =
            serde_json::json!({ "type": "subscribe", "topics": [topic], "publishers": "anyone" })
                .to_string();
        handle_ws_command(&state, "issue1114", &subscribe, &ws_tx, &stats, false).await;

        let topic_id = saorsa_gossip_types::TopicId::from_entity(topic.as_bytes());
        let from = saorsa_gossip_types::PeerId::new([0x14; 32]);
        let unsigned = unsigned_inner_v1(topic, &bytes::Bytes::from_static(b"unsigned-v1"));
        agent
            .handle_gossip_incoming_for_test(from, outer_v2_frame(topic_id, unsigned, [0x21; 32]))
            .await;
        let author = crate::gossip::SigningContext::from_keypair(
            &crate::identity::AgentKeypair::generate().expect("author key"),
        );
        let signed = signed_inner_v2(&author, topic, &bytes::Bytes::from_static(b"signed-v2"));
        agent
            .handle_gossip_incoming_for_test(from, outer_v2_frame(topic_id, signed, [0x22; 32]))
            .await;

        let author_hex = hex::encode(author.agent_id.as_bytes());
        let signed_b64 = BASE64.encode(b"signed-v2");
        let quiet = Duration::from_millis(300);

        // The first message on every sink must be the signed control.
        let sdk_first = tokio::time::timeout(Duration::from_secs(5), sdk.recv())
            .await
            .expect("SDK must deliver a message")
            .expect("SDK subscription open");
        let sse_first = next_sse_message(&mut sse, topic, Duration::from_secs(5))
            .await
            .expect("SSE must deliver a message");
        let (ws_payload, ws_origin) = next_ws_message(&mut ws_rx, topic, Duration::from_secs(5))
            .await
            .expect("WS must deliver a message");
        let mut leaked = Vec::new();
        if sdk_first.payload.as_ref() != b"signed-v2" {
            leaked.push("SDK");
        }
        if sse_first["payload"] != signed_b64 {
            leaked.push("SSE");
        }
        if ws_payload != signed_b64 {
            leaked.push("WS");
        }
        assert!(
            leaked.is_empty(),
            "#1114: unsigned inner V1 reached {leaked:?} ahead of the signed control"
        );
        assert!(sdk_first.verified);
        assert_eq!(sdk_first.sender, Some(author.agent_id));
        assert_eq!(sse_first["verified"], true);
        assert_eq!(sse_first["sender"], author_hex);
        assert_eq!(ws_origin.as_deref(), Some(author_hex.as_str()));

        // Nothing else may follow on any sink.
        assert!(
            tokio::time::timeout(quiet, sdk.recv())
                .await
                .ok()
                .flatten()
                .is_none(),
            "#1114: SDK delivered a second message"
        );
        assert!(
            next_sse_message(&mut sse, topic, quiet).await.is_none(),
            "#1114: SSE delivered a second message"
        );
        assert!(
            next_ws_message(&mut ws_rx, topic, quiet).await.is_none(),
            "#1114: WS delivered a second message"
        );

        agent.shutdown().await;
    }

    /// #1229: topic backfill must drop a sender who is Blocked after the
    /// row was stored. A clean author and a row with no author stay.
    #[tokio::test]
    async fn issue1229_topic_backfill_hides_a_blocked_author() -> anyhow::Result<()> {
        use anyhow::Context as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let topic = "issue1229.backfill";
        let blocked_kp = crate::identity::AgentKeypair::generate()?;
        let revoked_kp = crate::identity::AgentKeypair::generate()?;
        let contact_kp = crate::identity::AgentKeypair::generate()?;
        let kept_kp = crate::identity::AgentKeypair::generate()?;
        let store = state.agent.history().context("history")?.store();
        for (author, body, seen_at_ms) in [
            (
                Some(hex::encode(blocked_kp.agent_id().as_bytes())),
                "blocked-row",
                1,
            ),
            (
                Some(hex::encode(revoked_kp.agent_id().as_bytes())),
                "revoked-row",
                2,
            ),
            (
                Some(hex::encode(contact_kp.agent_id().as_bytes())),
                "contact-row",
                3,
            ),
            (
                Some(hex::encode(kept_kp.agent_id().as_bytes())),
                "kept-row",
                4,
            ),
            (None, "no-author-row", 5),
        ] {
            store.insert(&topic_history_row(topic, author, body, seen_at_ms))?;
        }

        let before = topic_backfill_bodies(&state, topic, "s-before").await;
        assert_eq!(
            before,
            std::collections::BTreeSet::from([
                "blocked-row".to_string(),
                "contact-row".to_string(),
                "kept-row".to_string(),
                "no-author-row".to_string(),
                "revoked-row".to_string(),
            ]),
            "topic backfill serves every stored row before a refusal"
        );

        let blocked_id = blocked_kp.agent_id();
        state
            .contacts
            .write()
            .await
            .set_trust(&blocked_id, TrustLevel::Blocked);
        let revocation = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(revoked_kp.agent_id()),
            revoked_kp.public_key(),
            revoked_kp.secret_key(),
            crate::groups::owner_cert::restore_clock_now(),
            Some("issue1229".to_string()),
        )?;
        state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(revocation, None)?;
        state
            .contacts
            .write()
            .await
            .revoke(&contact_kp.agent_id(), "issue1229");
        // Drop the contact so trust reads Unknown. Only `is_revoked` hides this row.
        let _ = state.contacts.write().await.remove(&contact_kp.agent_id());

        let after = topic_backfill_bodies(&state, topic, "s-after").await;
        assert_eq!(
            after,
            std::collections::BTreeSet::from(["kept-row".to_string(), "no-author-row".to_string()]),
            "topic backfill must omit Blocked, revoked, and contact-revoked authors"
        );

        state
            .contacts
            .write()
            .await
            .set_trust(&blocked_id, TrustLevel::Known);
        let restored = topic_backfill_bodies(&state, topic, "s-restored").await;
        assert_eq!(
            restored,
            std::collections::BTreeSet::from([
                "blocked-row".to_string(),
                "kept-row".to_string(),
                "no-author-row".to_string(),
            ]),
            "clearing Blocked restores that topic row; revocations stay hidden"
        );
        Ok(())
    }

    /// #1229: direct backfill refuses a revoked agent, a contact-revoked
    /// agent, a Blocked agent, a revoked machine, and a revoked binding.
    /// A clean author stays, and clearing Blocked restores only that row.
    #[tokio::test]
    async fn issue1229_direct_backfill_hides_refused_senders() -> anyhow::Result<()> {
        use anyhow::Context as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let blocked_kp = crate::identity::AgentKeypair::generate()?;
        let revoked_kp = crate::identity::AgentKeypair::generate()?;
        let contact_kp = crate::identity::AgentKeypair::generate()?;
        let machine_agent = crate::identity::AgentKeypair::generate()?;
        let binding_agent = crate::identity::AgentKeypair::generate()?;
        let kept_kp = crate::identity::AgentKeypair::generate()?;
        let revoked_machine = crate::identity::MachineKeypair::generate()?;
        let binding_machine = crate::identity::MachineKeypair::generate()?;
        let clean_machine = crate::identity::MachineKeypair::generate()?;
        let store = state.agent.history().context("history")?.store();
        let peer = hex::encode(kept_kp.agent_id().as_bytes());
        for (author, machine, body, seen_at_ms) in [
            (&blocked_kp, &clean_machine, "dm-blocked", 1),
            (&revoked_kp, &clean_machine, "dm-revoked", 2),
            (&contact_kp, &clean_machine, "dm-contact", 3),
            (&machine_agent, &revoked_machine, "dm-machine", 4),
            (&binding_agent, &binding_machine, "dm-binding", 5),
            (&kept_kp, &clean_machine, "dm-kept", 6),
        ] {
            store.insert(&dm_history_row(
                &peer,
                hex::encode(author.agent_id().as_bytes()),
                hex::encode(machine.machine_id().as_bytes()),
                body,
                seen_at_ms,
            ))?;
        }

        let before = direct_backfill_bodies(&state).await?;
        assert_eq!(
            before,
            std::collections::BTreeSet::from([
                "dm-binding".to_string(),
                "dm-blocked".to_string(),
                "dm-contact".to_string(),
                "dm-kept".to_string(),
                "dm-machine".to_string(),
                "dm-revoked".to_string(),
            ]),
            "direct backfill serves every stored row before a refusal"
        );

        state
            .contacts
            .write()
            .await
            .set_trust(&blocked_kp.agent_id(), TrustLevel::Blocked);
        let agent_revocation = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(revoked_kp.agent_id()),
            revoked_kp.public_key(),
            revoked_kp.secret_key(),
            crate::groups::owner_cert::restore_clock_now(),
            Some("issue1229".to_string()),
        )?;
        let machine_revocation = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Machine(revoked_machine.machine_id()),
            revoked_machine.public_key(),
            revoked_machine.secret_key(),
            crate::groups::owner_cert::restore_clock_now(),
            Some("issue1229-machine".to_string()),
        )?;
        {
            let set = state.agent.revocation_set();
            let mut set = set.write().await;
            set.verify_and_insert(agent_revocation, None)?;
            set.verify_and_insert(machine_revocation, None)?;
            set.union_bundle_retired(&[crate::revocation::AgentMachineBinding {
                agent: binding_agent.agent_id(),
                machine: binding_machine.machine_id(),
                move_epoch: 1,
            }]);
        }
        state
            .contacts
            .write()
            .await
            .revoke(&contact_kp.agent_id(), "issue1229");
        // Drop the contact so trust reads Unknown. Only `is_revoked` hides this row.
        let _ = state.contacts.write().await.remove(&contact_kp.agent_id());

        let after = direct_backfill_bodies(&state).await?;
        assert_eq!(
            after,
            std::collections::BTreeSet::from(["dm-kept".to_string()]),
            "direct backfill must omit revoked agents, Blocked agents, revoked machines, and revoked bindings"
        );

        state
            .contacts
            .write()
            .await
            .set_trust(&blocked_kp.agent_id(), TrustLevel::Known);
        let restored = direct_backfill_bodies(&state).await?;
        assert_eq!(
            restored,
            std::collections::BTreeSet::from(["dm-blocked".to_string(), "dm-kept".to_string()]),
            "clearing Blocked restores that direct row; machine and agent revocations stay hidden"
        );
        Ok(())
    }

    fn dm_history_row(
        peer: &str,
        author: String,
        machine: String,
        body: &str,
        seen_at_ms: i64,
    ) -> crate::history::HistoryRecord {
        let payload = body.as_bytes().to_vec();
        crate::history::HistoryRecord {
            msg_id: crate::history::HistoryRecord::compute_msg_id(None, &payload),
            scope: crate::history::Scope::Dm(peer.to_string()),
            author_agent: Some(author),
            author_machine: Some(machine),
            author_pubkey: None,
            sent_at_ms: seen_at_ms,
            seen_at_ms,
            direction: crate::history::Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload,
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        }
    }

    async fn direct_backfill_bodies(
        state: &Arc<AppState>,
    ) -> anyhow::Result<std::collections::BTreeSet<String>> {
        use anyhow::Context as _;

        let store = state.agent.history().context("history")?.store();
        let query = crate::history::HistoryQuery {
            scope_kind: Some(crate::history::Scope::Dm(String::new()).kind()),
            limit: 20,
            ..Default::default()
        };
        let mut rows = store.query(&query)?;
        rows.reverse();
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(16);
        let stats = WsOutboundStats::default();
        feed_direct_backfill_rows(state, &rows, false, &tx, &stats).await;
        drop(tx);
        let mut bodies = std::collections::BTreeSet::new();
        while let Some(frame) = rx.recv().await {
            match frame {
                WsOutbound::DirectMessage { payload, .. } => {
                    let bytes = BASE64
                        .decode(&payload)
                        .context("direct backfill payload is base64")?;
                    bodies.insert(
                        String::from_utf8(bytes).context("direct backfill payload is utf-8")?,
                    );
                }
                other => anyhow::bail!("unexpected direct backfill frame: {other:?}"),
            }
        }
        Ok(bodies)
    }

    fn topic_history_row(
        topic: &str,
        author: Option<String>,
        body: &str,
        seen_at_ms: i64,
    ) -> crate::history::HistoryRecord {
        let payload = body.as_bytes().to_vec();
        crate::history::HistoryRecord {
            msg_id: crate::history::HistoryRecord::compute_msg_id(None, &payload),
            scope: crate::history::Scope::Topic(topic.to_string()),
            author_agent: author,
            author_machine: None,
            author_pubkey: None,
            sent_at_ms: seen_at_ms,
            seen_at_ms,
            direction: crate::history::Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload,
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        }
    }

    async fn topic_backfill_bodies(
        state: &Arc<AppState>,
        topic: &str,
        session_id: &str,
    ) -> std::collections::BTreeSet<String> {
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(16);
        let stats = WsOutboundStats::default();
        register_test_session(state, session_id).await;
        // #2473: this helper checks the #1229 refusal rules, so it opts out
        // of the trusted-publisher default with `publishers: "anyone"`.
        let subscribe = serde_json::json!({
            "type": "subscribe",
            "topics": [topic],
            "backfill": { "limit": 8 },
            "publishers": "anyone",
        })
        .to_string();
        handle_ws_command(state, session_id, &subscribe, &tx, &stats, false).await;
        let mut bodies = std::collections::BTreeSet::new();
        loop {
            match next_frame(&mut rx).await {
                WsOutbound::Message { payload, .. } => {
                    let bytes = BASE64.decode(&payload).expect("backfill payload is base64");
                    bodies.insert(String::from_utf8(bytes).expect("backfill payload is utf-8"));
                }
                WsOutbound::Live { .. } => break,
                WsOutbound::Subscribed { .. } => {}
                other => panic!("unexpected backfill frame: {other:?}"),
            }
        }
        bodies
    }

    /// A visible GUI session subscribes to `gui.show` before it is advertised.
    ///
    /// `arm_navigation_and_advertise_session` is the order
    /// `handle_ws_connection` uses: subscribe, spawn the forwarder, sample
    /// `broadcast_tx.receiver_count()`, then `ws_sessions.insert`. The old
    /// order inserted first. `receivers_at_insert` then omitted this socket,
    /// so the assertion fails. Broadcast does not replay.
    ///
    /// A second task sends `gui.show` as soon as it sees a visible GUI
    /// session. The forwarder must place a `GuiShow` frame on that session's
    /// outbound queue before the deadline.
    #[tokio::test]
    async fn visible_gui_subscribes_before_it_is_advertised() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let before = state.broadcast_tx.receiver_count();
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<WsOutbound>(8);
        let stats = Arc::new(WsOutboundStats::default());
        let slow_close = tokio_util::sync::CancellationToken::new();
        let slow_close_counted = Arc::new(AtomicBool::new(false));

        let state_watch = Arc::clone(&state);
        let watcher = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                let visible = state_watch
                    .ws_sessions
                    .read()
                    .await
                    .values()
                    .any(WsSession::is_visible_gui);
                if visible {
                    let _ = state_watch.broadcast_tx.send(crate::server::sse::SseEvent {
                        event_type: "gui.show".to_string(),
                        data: serde_json::json!({
                            "view": "people",
                            "banner": "origin",
                            "agent_id": "aa",
                            "machine_id": "bb",
                            "rider": false,
                            "request_id": "cc",
                        }),
                    });
                    break;
                }
                tokio::task::yield_now().await;
            }
        });

        let armed = arm_navigation_and_advertise_session(
            &state,
            test_gui_ws_session("visible-gui"),
            &outbound_tx,
            &stats,
            &slow_close,
            &slow_close_counted,
        )
        .await
        .expect("navigation forwarder admitted");
        assert!(
            armed.receivers_at_insert > before,
            "navigation subscribe must raise receiver_count before the session is visible; old insert-then-subscribe order left the count at {before}, saw {}",
            armed.receivers_at_insert
        );
        assert!(
            state
                .ws_sessions
                .read()
                .await
                .values()
                .any(WsSession::is_visible_gui),
            "production advertise inserts a visible GUI session"
        );

        let view = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match outbound_rx.recv().await {
                    Some(WsOutbound::GuiShow { view, .. }) => return view,
                    Some(_) => continue,
                    None => panic!("outbound queue closed before gui.show"),
                }
            }
        })
        .await
        .expect("gui.show missed: visible session had no navigation receiver");
        assert_eq!(view, "people");
        armed.forwarder.abort();
        watcher.abort();
    }

    /// #1351: a `system.*` event on the daemon broadcast reaches every
    /// `/ws` session as a typed frame with the same `data`.
    #[tokio::test]
    async fn system_events_reach_ws_sessions() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<WsOutbound>(8);
        let stats = Arc::new(WsOutboundStats::default());
        let slow_close = tokio_util::sync::CancellationToken::new();
        let slow_close_counted = Arc::new(AtomicBool::new(false));
        let armed = arm_navigation_and_advertise_session(
            &state,
            test_gui_ws_session("system-events"),
            &outbound_tx,
            &stats,
            &slow_close,
            &slow_close_counted,
        )
        .await
        .expect("navigation forwarder admitted");

        for (event_type, data) in [
            (
                super::super::system_events::HEALTH_VERDICT_EVENT,
                serde_json::json!({ "verdict": "error", "previous": "ok" }),
            ),
            (
                super::super::system_events::UPGRADE_STATE_EVENT,
                serde_json::json!({ "state": "degraded", "previous_state": "ok" }),
            ),
        ] {
            state
                .broadcast_tx
                .send(crate::server::sse::SseEvent {
                    event_type: event_type.to_string(),
                    data,
                })
                .expect("a receiver is subscribed");
        }

        let mut frames = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while frames.len() < 2 {
                match outbound_rx.recv().await {
                    Some(frame @ WsOutbound::SystemHealthVerdict { .. })
                    | Some(frame @ WsOutbound::SystemUpgradeState { .. }) => {
                        frames.push(serde_json::to_value(&frame).expect("frame json"))
                    }
                    Some(_) => continue,
                    None => panic!("outbound queue closed before the system events"),
                }
            }
        })
        .await
        .expect("system events missed on /ws");
        assert_eq!(
            frames[0],
            serde_json::json!({
                "type": "system.health_verdict",
                "data": { "verdict": "error", "previous": "ok" },
            })
        );
        assert_eq!(frames[1]["type"], "system.upgrade_state");
        assert_eq!(frames[1]["data"]["state"], "degraded");
        armed.forwarder.abort();
    }

    #[tokio::test]
    async fn daemon_notice_events_reach_ws_sessions() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<WsOutbound>(8);
        let stats = Arc::new(WsOutboundStats::default());
        let slow_close = tokio_util::sync::CancellationToken::new();
        let slow_close_counted = Arc::new(AtomicBool::new(false));
        let armed = arm_navigation_and_advertise_session(
            &state,
            test_gui_ws_session("resume-and-expiry"),
            &outbound_tx,
            &stats,
            &slow_close,
            &slow_close_counted,
        )
        .await
        .expect("navigation forwarder admitted");

        let expired_data = serde_json::json!({
            "logical_id": "order-42",
            "request_id": "0123456789abcdef0123456789abcdef",
            "agent_id": "aa".repeat(32),
            "retry_count": 3,
            "last_error": "timeout",
            "expired_at_ms": 1_800_000_000_000u64,
        });
        let resume_data = serde_json::json!({
            "reason": "sleep_wake",
            "jump_secs": 25,
            "at_unix": 1_800_000_025u64,
        });
        let delivered_data = serde_json::json!({
            "logical_id": "stranger-22",
            "request_id": "11".repeat(16),
            "agent_id": "22".repeat(32),
            "status": "delivered_late",
            "late": true,
            "payload_digest": "33".repeat(32),
            "delivered_at_ms": 1_800_000_026_000u64,
        });

        state
            .broadcast_tx
            .send(crate::server::sse::SseEvent {
                event_type: super::super::routes::direct_outbox::DIRECT_SEND_EXPIRED_EVENT
                    .to_string(),
                data: expired_data.clone(),
            })
            .expect("receiver subscribed");
        state
            .broadcast_tx
            .send(crate::server::sse::SseEvent {
                event_type: super::super::system_events::NETWORK_RESUME_EVENT.to_string(),
                data: resume_data.clone(),
            })
            .expect("receiver subscribed");
        let unread_data = serde_json::json!({
            "label": "claude",
            "unread_count": 2,
            "sender_id": "bb".repeat(32),
            "same_owner": false,
        });
        state
            .broadcast_tx
            .send(crate::server::sse::SseEvent {
                event_type: super::super::harness_supervisor::HARNESS_UNREAD_MANUAL_WAKE_EVENT
                    .to_string(),
                data: unread_data.clone(),
            })
            .expect("receiver subscribed");
        state
            .broadcast_tx
            .send(crate::server::sse::SseEvent {
                event_type: super::super::routes::direct_outbox::DIRECT_SEND_DELIVERED_EVENT
                    .to_string(),
                data: delivered_data.clone(),
            })
            .expect("receiver subscribed");

        let mut frames = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while frames.len() < 4 {
                match outbound_rx.recv().await {
                    Some(frame @ WsOutbound::DirectSendExpired { .. })
                    | Some(frame @ WsOutbound::HarnessUnreadManualWake { .. })
                    | Some(frame @ WsOutbound::DirectSendDelivered { .. })
                    | Some(frame @ WsOutbound::SystemNetworkResume { .. }) => {
                        frames.push(serde_json::to_value(&frame).expect("frame json"))
                    }
                    Some(_) => continue,
                    None => panic!("outbound queue closed before events arrived"),
                }
            }
        })
        .await
        .expect("events missed on /ws");

        assert_eq!(
            frames[0],
            serde_json::json!({
                "type": "direct_send.expired",
                "data": expired_data,
            })
        );
        assert_eq!(
            frames[1],
            serde_json::json!({
                "type": "system.network_resume",
                "data": resume_data,
            })
        );
        assert_eq!(
            frames[2],
            serde_json::json!({
                "type": "harness_unread_manual_wake",
                "data": unread_data,
            })
        );
        assert_eq!(
            frames[3],
            serde_json::json!({
                "type": "direct_send.delivered",
                "data": delivered_data,
            })
        );
        armed.forwarder.abort();
    }

    #[tokio::test]
    async fn harness_foreign_wake_events_reach_ws_sessions() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<WsOutbound>(8);
        let armed = arm_navigation_and_advertise_session(
            &state,
            test_gui_ws_session("harness-blocked"),
            &outbound_tx,
            &Arc::new(WsOutboundStats::default()),
            &tokio_util::sync::CancellationToken::new(),
            &Arc::new(AtomicBool::new(false)),
        )
        .await
        .expect("navigation forwarder admitted");

        let data = serde_json::json!({
            "label": "pi",
            "bin": "pi",
            "reason": "version_mismatch",
            "expected_version": "0.80.3",
            "installed_version": "0.81.0",
            "at_unix": 1_800_000_000u64,
        });
        let cleared = serde_json::json!({
            "label": "pi",
            "reason": "version_verified",
            "at_unix": 1_800_000_060u64,
        });
        for (event_type, data) in [
            (
                crate::server::harness_supervisor::FOREIGN_WAKE_BLOCKED_EVENT,
                &data,
            ),
            (
                crate::server::harness_supervisor::FOREIGN_WAKE_UNBLOCKED_EVENT,
                &cleared,
            ),
        ] {
            state
                .broadcast_tx
                .send(crate::server::sse::SseEvent {
                    event_type: event_type.to_string(),
                    data: data.clone(),
                })
                .expect("receiver subscribed");
        }

        let frames = tokio::time::timeout(Duration::from_secs(2), async {
            let mut frames = Vec::new();
            while frames.len() < 2 {
                match outbound_rx.recv().await {
                    Some(
                        frame @ (WsOutbound::HarnessForeignWakeBlocked { .. }
                        | WsOutbound::HarnessForeignWakeUnblocked { .. }),
                    ) => frames.push(frame),
                    Some(_) => continue,
                    None => panic!("outbound queue closed before the events arrived"),
                }
            }
            frames
        })
        .await
        .expect("event missed on /ws");
        assert_eq!(
            serde_json::to_value(&frames).expect("frame json"),
            serde_json::json!([
                { "type": "harness.foreign_wake_blocked", "data": data },
                { "type": "harness.foreign_wake_unblocked", "data": cleared },
            ])
        );
        armed.forwarder.abort();
    }

    #[tokio::test]
    async fn pending_show_is_queued_before_a_newer_navigation() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let token = "opened-window";
        state.gui_show.enqueue_pending(crate::gui::PendingGuiShow {
            view: "network".to_string(),
            banner: "Opened by test on test".to_string(),
            agent_id: "aa".repeat(32),
            machine_id: "bb".repeat(32),
            rider: false,
            request_id: "req".to_string(),
            session_token: token.to_string(),
            created_at: std::time::Instant::now(),
        });
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<WsOutbound>(8);
        let stats = Arc::new(WsOutboundStats::default());
        let slow_close = tokio_util::sync::CancellationToken::new();
        let slow_close_counted = Arc::new(AtomicBool::new(false));

        assert!(
            queue_pending_gui_show(&state, &outbound_tx, true, Some(token)).is_some(),
            "the opened window's show is taken before the session is visible"
        );
        match outbound_rx.try_recv() {
            Ok(WsOutbound::GuiShow { view, .. }) => assert_eq!(view, "network"),
            other => panic!("pending show must already be queued, got {other:?}"),
        }
        assert!(
            !state
                .ws_sessions
                .read()
                .await
                .values()
                .any(WsSession::is_visible_gui),
            "the pending frame is queued before any GUI session is advertised"
        );

        let state_watch = Arc::clone(&state);
        let watcher = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                let visible = state_watch
                    .ws_sessions
                    .read()
                    .await
                    .values()
                    .any(WsSession::is_visible_gui);
                if visible {
                    let _ = state_watch.broadcast_tx.send(crate::server::sse::SseEvent {
                        event_type: "gui.show".to_string(),
                        data: serde_json::json!({
                            "view": "people",
                            "banner": "newer",
                            "agent_id": "aa",
                            "machine_id": "bb",
                            "rider": false,
                            "request_id": "newer",
                        }),
                    });
                    break;
                }
                tokio::task::yield_now().await;
            }
        });
        let armed = arm_navigation_and_advertise_session(
            &state,
            test_gui_ws_session("visible-gui"),
            &outbound_tx,
            &stats,
            &slow_close,
            &slow_close_counted,
        )
        .await
        .expect("navigation forwarder admitted");
        let newer = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match outbound_rx.recv().await {
                    Some(WsOutbound::GuiShow { view, .. }) => return view,
                    Some(_) => continue,
                    None => panic!("outbound queue closed"),
                }
            }
        })
        .await
        .expect("the newer navigation is delivered after the pending show");
        assert_eq!(newer, "people");
        armed.forwarder.abort();
        watcher.abort();
    }

    #[test]
    fn direct_ws_params_defaults_include_protocol_to_false() {
        let axum::extract::Query(default) = axum::extract::Query::<DirectWsParams>::try_from_uri(
            &axum::http::Uri::from_static("/ws/direct"),
        )
        .expect("deserialize empty query");
        assert_eq!(default.backfill, None);
        assert!(!default.include_protocol);
        assert!(!default.include_typing);

        let axum::extract::Query(opted_in) = axum::extract::Query::<DirectWsParams>::try_from_uri(
            &axum::http::Uri::from_static("/ws/direct?backfill=10&include_protocol=true"),
        )
        .expect("deserialize query with include_protocol");
        assert_eq!(opted_in.backfill, Some(10));
        assert!(opted_in.include_protocol);
    }

    /// #2879: `direct.typing` reaches only a `/ws/direct` connection that asked
    /// for it. The other connection sees the later control event first.
    #[tokio::test]
    async fn direct_ws_typing_events_need_the_subscriber_opt_in() -> anyhow::Result<()> {
        let (state, _dir) = isolated_ws_test_state().await;
        let (addr, stop) = spawn_test_ws_server(Arc::clone(&state), true).await;
        let (mut plain, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/ws/direct?backfill=0")).await?;
        let (mut opted_in, _) = tokio_tungstenite::connect_async(format!(
            "ws://{addr}/ws/direct?backfill=0&include_typing=true"
        ))
        .await?;
        // `live` follows the taps, so both forwarders are subscribed after it.
        for ws in [&mut plain, &mut opted_in] {
            while next_ws_json(ws).await["type"] != "live" {}
        }

        let sender = crate::identity::AgentId([0x51; 32]);
        let machine_id = crate::identity::MachineId([0x52; 32]);
        let dm = state.agent.direct_messaging();
        dm.publish_typing(crate::typing::TypingIndicator {
            sender,
            machine_id,
            active: true,
            received_at_ms: 1_234,
        });
        let event = next_ws_json(&mut opted_in).await;
        assert_eq!(
            event,
            serde_json::json!({
                "type": "direct.typing",
                "sender": hex::encode(sender.as_bytes()),
                "machine_id": hex::encode(machine_id.as_bytes()),
                "active": true,
                "received_at_ms": 1_234,
                "received_at_utc": "1970-01-01T00:00:01.234Z",
            })
        );

        dm.handle_incoming(
            machine_id,
            sender,
            b"control".to_vec(),
            true,
            Some(crate::trust::TrustDecision::Accept),
            None,
        )
        .await;
        assert_eq!(next_ws_json(&mut plain).await["type"], "direct_message");
        let _ = stop.send(());
        Ok(())
    }

    #[tokio::test]
    async fn direct_ws_backfill_filters_protocol_rows_unless_opted_in() -> anyhow::Result<()> {
        use anyhow::Context as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let sender = crate::identity::AgentKeypair::generate()?;
        let machine = crate::identity::MachineKeypair::generate()?;
        let sender_hex = hex::encode(sender.agent_id().as_bytes());
        let machine_hex = hex::encode(machine.machine_id().as_bytes());
        let store = state.agent.history().context("history")?.store();

        let chat_payload = b"hello world".to_vec();
        let file_payload = br#"{"type":"file-offer","transfer_id":"t1"}"#.to_vec();
        let binary_payload = vec![0xff, 0xfe, 0x00, 0x01];
        let protocol_payload =
            br#"{"type":"control_blob_ref","reference":{"kind":"named_group_event","group_id":"g","source":"s","recipient":"r","digest":"d","byte_len":1}}"#
                .to_vec();

        for (i, payload) in [
            chat_payload.clone(),
            file_payload.clone(),
            binary_payload.clone(),
            protocol_payload.clone(),
        ]
        .into_iter()
        .enumerate()
        {
            let mut row = dm_history_row(
                &sender_hex,
                sender_hex.clone(),
                machine_hex.clone(),
                "",
                1_000 + i as i64,
            );
            row.msg_id = crate::history::HistoryRecord::compute_msg_id(None, &payload);
            row.payload = payload;
            store.insert(&row)?;
        }

        let query = crate::history::HistoryQuery {
            scope_kind: Some(crate::history::Scope::Dm(String::new()).kind()),
            limit: 20,
            ..Default::default()
        };
        let mut rows = store.query(&query)?;
        rows.reverse();

        let (tx, mut rx) = mpsc::channel::<WsOutbound>(16);
        let stats = WsOutboundStats::default();
        let default_hashes = feed_direct_backfill_rows(&state, &rows, false, &tx, &stats).await;
        drop(tx);
        let mut default_types = Vec::new();
        while let Some(frame) = rx.recv().await {
            if let WsOutbound::DirectMessage { content_type, .. } = frame {
                default_types.push(content_type);
            }
        }
        assert_eq!(default_types, vec!["chat", "file_transfer", "binary"]);
        assert!(
            !default_hashes.contains(blake3::hash(&protocol_payload).as_bytes()),
            "filtered protocol row must not enter dedupe set"
        );

        let (tx, mut rx) = mpsc::channel::<WsOutbound>(16);
        let opt_in_hashes = feed_direct_backfill_rows(&state, &rows, true, &tx, &stats).await;
        drop(tx);
        let mut opt_in_types = Vec::new();
        while let Some(frame) = rx.recv().await {
            if let WsOutbound::DirectMessage { content_type, .. } = frame {
                opt_in_types.push(content_type);
            }
        }
        assert_eq!(
            opt_in_types,
            vec!["chat", "file_transfer", "binary", "protocol/control_blob"]
        );
        assert!(opt_in_hashes.contains(blake3::hash(&protocol_payload).as_bytes()));
        Ok(())
    }

    async fn spawn_test_ws_server(
        state: Arc<AppState>,
        durable_owner: bool,
    ) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
        use axum::routing::get;

        let app = axum::Router::new()
            .route("/ws", get(ws_handler))
            .route("/ws/direct", get(ws_direct_handler))
            .layer(axum::Extension(
                crate::server::rider_auth::ActorContext::Owner {
                    durable: durable_owner,
                },
            ))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });
        (addr, tx)
    }

    async fn next_ws_json<S>(ws: &mut S) -> serde_json::Value
    where
        S: futures_util::Stream<
                Item = Result<
                    tokio_tungstenite::tungstenite::Message,
                    tokio_tungstenite::tungstenite::Error,
                >,
            > + Unpin,
    {
        use futures_util::StreamExt as _;
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
                .await
                .expect("timed out waiting for WS frame")
                .expect("WS stream ended")
                .expect("WS message");
            if let tokio_tungstenite::tungstenite::Message::Text(text) = msg {
                let val: serde_json::Value =
                    serde_json::from_str(&text).expect("valid JSON WS frame");
                if val["type"] == "pong" {
                    continue;
                }
                return val;
            }
        }
    }

    fn ws_sample_dm_request(seed: u8, seq: u8, now_ms: u64) -> crate::dm_requests::NewDmRequest {
        let mut req_id = [0u8; 16];
        req_id[0] = seed;
        req_id[1] = seq;
        crate::dm_requests::NewDmRequest {
            request_id: req_id,
            sender_agent_id: hex::encode([seed; 32]),
            sender_machine_id: hex::encode([seed.wrapping_add(1); 32]),
            sender_user_id: hex::encode([seed.wrapping_add(2); 32]),
            origin_authenticated: true,
            sender_pubkey: vec![seed; 16],
            payload: format!("ws-req-{seed}-{seq}").into_bytes(),
            content_type: "text/plain".to_string(),
            received_at_ms: now_ms,
            protocol_version: 1,
        }
    }

    async fn isolated_ws_test_state() -> (Arc<AppState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path();
        let agent = Arc::new(
            crate::Agent::builder()
                .with_identity_dir(data_dir)
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key(crate::identity::AgentKeypair::generate().expect("agent key"))
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_user_key_path(data_dir.join("user.key"))
                .with_peer_cache_disabled()
                .with_contact_store_path(data_dir.join("contacts.json"))
                .with_history(crate::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(data_dir.join("history.db")),
                    ..crate::history::HistoryConfig::default()
                })
                .build()
                .await
                .expect("agent"),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            data_dir, agent,
        )
        .await
        .expect("test state");
        (state, dir)
    }

    #[tokio::test]
    async fn ws_direct_pushes_live_direct_request_and_group_join_request() -> anyhow::Result<()> {
        let (state, _dir) = isolated_ws_test_state().await;
        let (addr, shutdown) = spawn_test_ws_server(Arc::clone(&state), true).await;

        let (mut ws_direct, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/ws/direct")).await?;
        assert_eq!(next_ws_json(&mut ws_direct).await["type"], "connected");
        let (mut ws_general, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/ws")).await?;
        assert_eq!(next_ws_json(&mut ws_general).await["type"], "connected");

        let now_ms = crate::dm::now_unix_ms();
        let crate::dm_requests::EnqueueOutcome::Inserted(dm_id) = state
            .dm_requests
            .enqueue_async(ws_sample_dm_request(0x71, 1, now_ms), now_ms)
            .await
            .map_err(anyhow::Error::msg)?
        else {
            anyhow::bail!("expected Inserted");
        };

        let frame_direct = next_ws_json(&mut ws_direct).await;
        assert_eq!(frame_direct["type"], "direct.request");
        assert_eq!(frame_direct["data"]["id"], dm_id);

        let frame_general = next_ws_json(&mut ws_general).await;
        assert_eq!(frame_general["type"], "direct.request");
        assert_eq!(frame_general["data"]["id"], dm_id);

        // Ensure no duplicate direct.request frame arrives on /ws/direct.
        while let Ok(Some(Ok(msg))) = tokio::time::timeout(
            Duration::from_millis(150),
            futures_util::StreamExt::next(&mut ws_direct),
        )
        .await
        {
            if let tokio_tungstenite::tungstenite::Message::Text(text) = msg {
                let val: serde_json::Value = serde_json::from_str(&text)?;
                if val["type"] == "pong" {
                    continue;
                }
                anyhow::bail!("unexpected duplicate frame on /ws/direct: {val}");
            }
        }

        // Group join request event reaches both /ws and /ws/direct.
        state
            .broadcast_tx
            .send(super::super::sse::SseEvent {
                event_type: super::super::sse::GROUP_JOIN_REQUEST_EVENT.to_string(),
                data: serde_json::json!({
                    "request_id": "jr-ws-1",
                    "group_id": "gg".repeat(32),
                    "requester_agent_id": "aa".repeat(32),
                }),
            })
            .expect("broadcast");

        let join_direct = next_ws_json(&mut ws_direct).await;
        assert_eq!(join_direct["type"], "group.join_request");
        assert_eq!(join_direct["data"]["request_id"], "jr-ws-1");

        let join_general = next_ws_json(&mut ws_general).await;
        assert_eq!(join_general["type"], "group.join_request");
        assert_eq!(join_general["data"]["request_id"], "jr-ws-1");

        let _ = shutdown.send(());
        Ok(())
    }

    #[tokio::test]
    async fn outbox_receipts_and_request_outcomes_push_once_on_events_direct_events_ws_and_ws_direct(
    ) -> anyhow::Result<()> {
        use axum::response::IntoResponse as _;
        use futures_util::StreamExt as _;

        let (state, _dir) = isolated_ws_test_state().await;
        state
            .direct_send_outbox
            .emit_events_to(state.broadcast_tx.clone());
        state
            .direct_send_outbox
            .set_local_agent_id(hex::encode(state.agent.agent_id().as_bytes()));

        let (addr, shutdown) = spawn_test_ws_server(Arc::clone(&state), true).await;
        let (mut ws_general, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/ws")).await?;
        assert_eq!(next_ws_json(&mut ws_general).await["type"], "connected");
        let (mut ws_direct, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/ws/direct")).await?;
        assert_eq!(next_ws_json(&mut ws_direct).await["type"], "connected");

        let durable_owner = crate::server::rider_auth::ActorContext::Owner { durable: true };
        let events_resp = super::super::sse::events_sse(
            State(Arc::clone(&state)),
            Some(axum::extract::Extension(durable_owner.clone())),
            axum::extract::Query(super::super::sse::EventsParams::default()),
        )
        .await
        .into_response();
        let mut events_stream = events_resp.into_body().into_data_stream();

        let direct_params: super::super::sse::DirectEventsParams =
            serde_json::from_value(serde_json::json!({})).expect("default direct events params");
        let direct_events_resp = super::super::sse::direct_events_sse(
            State(Arc::clone(&state)),
            None,
            axum::extract::Query(direct_params),
        )
        .await
        .into_response();
        let mut direct_events_stream = direct_events_resp.into_body().into_data_stream();

        let peer = crate::identity::AgentId([0x5a; 32]);
        let peer_hex = hex::encode(peer.as_bytes());
        let peer_machine = crate::identity::MachineId([0x5b; 32]);
        let self_id = state.agent.agent_id();
        let now_ms = crate::dm::now_unix_ms();

        let mk_ob = |lid: &str, until_ms: u64| {
            let rid = crate::dm::DmLogicalId::parse(lid)
                .unwrap()
                .request_id(self_id, peer);
            crate::server::routes::direct_outbox::DirectSendObligation {
                recipient: peer_hex.clone(),
                logical_id: lid.to_string(),
                request_id: hex::encode(rid),
                payload: format!("msg-{lid}").into_bytes(),
                deliver_until_ms: until_ms,
                first_seen_ms: now_ms,
                retry_count: 0,
                next_retry_at_ms: 0,
                last_error: None,
                options: Default::default(),
            }
        };
        let empty_ledger = crate::server::routes::direct_outbox::LedgerReceipt {
            status: crate::dm::DmReceiptStatus::Unknown,
            digest: None,
            machine: None,
        };
        let pinned_ledger = |_: &[u8; 16]| crate::server::routes::direct_outbox::LedgerReceipt {
            status: crate::dm::DmReceiptStatus::Pending,
            digest: None,
            machine: Some(peer_machine),
        };

        struct FixedTransport(Result<(), crate::dm::DmError>);
        impl crate::server::routes::direct_outbox::DirectSendTransport for FixedTransport {
            fn recipient_blocked(
                &self,
                _recipient: crate::identity::AgentId,
            ) -> crate::server::routes::direct_outbox::TransportFuture<'_, bool> {
                Box::pin(async { false })
            }
            fn send(
                &self,
                _recipient: crate::identity::AgentId,
                _payload: Vec<u8>,
                _config: crate::dm::DmSendConfig,
                _budget: Duration,
            ) -> crate::server::routes::direct_outbox::TransportFuture<
                '_,
                Result<(), crate::dm::DmError>,
            > {
                let res = match &self.0 {
                    Ok(()) => Ok(()),
                    Err(_) => Err(crate::dm::DmError::Timeout {
                        retries: 0,
                        elapsed: Duration::from_secs(1),
                        reason: crate::dm::TimeoutReason::AckTimeout,
                        stages: None,
                    }),
                };
                Box::pin(async move { res })
            }
        }

        assert_eq!(
            state
                .direct_send_outbox
                .enqueue(mk_ob("surf-deliv", now_ms + 60_000), empty_ledger)
                .await,
            crate::server::routes::direct_outbox::EnqueueOutcome::Queued
        );
        state
            .direct_send_outbox
            .step(
                crate::server::routes::direct_outbox::DirectSendNow {
                    wall_ms: now_ms,
                    mono_ms: 0,
                },
                &|_| empty_ledger,
                &FixedTransport(Ok(())),
            )
            .await;

        let late_ob = mk_ob("surf-late", now_ms + 10_000);
        let late_rid = late_ob.request_id_bytes().unwrap();
        assert_eq!(
            state
                .direct_send_outbox
                .enqueue(late_ob, empty_ledger)
                .await,
            crate::server::routes::direct_outbox::EnqueueOutcome::Queued
        );
        state
            .direct_send_outbox
            .step(
                crate::server::routes::direct_outbox::DirectSendNow {
                    wall_ms: now_ms,
                    mono_ms: 0,
                },
                &pinned_ledger,
                &FixedTransport(Err(crate::dm::DmError::NoRelayCandidate)),
            )
            .await;
        state
            .direct_send_outbox
            .step(
                crate::server::routes::direct_outbox::DirectSendNow {
                    wall_ms: now_ms + 10_000,
                    mono_ms: 10_000,
                },
                &pinned_ledger,
                &FixedTransport(Err(crate::dm::DmError::NoRelayCandidate)),
            )
            .await;
        assert!(
            state
                .direct_send_outbox
                .settle_late_ack(&late_rid, &peer, &peer_machine)
                .await
        );

        assert_eq!(
            state
                .direct_send_outbox
                .enqueue(mk_ob("surf-fail", now_ms + 60_000), empty_ledger)
                .await,
            crate::server::routes::direct_outbox::EnqueueOutcome::Queued
        );
        assert_eq!(
            state
                .direct_send_outbox
                .drop_recipient(
                    &peer,
                    crate::server::routes::direct_outbox::RECIPIENT_BLOCKED
                )
                .await,
            1
        );

        let cancel_ob = mk_ob("surf-cancel", now_ms + 60_000);
        let cancel_rid = cancel_ob.request_id_bytes().unwrap();
        assert_eq!(
            state
                .direct_send_outbox
                .enqueue(cancel_ob, empty_ledger)
                .await,
            crate::server::routes::direct_outbox::EnqueueOutcome::Queued
        );
        assert_eq!(
            state.direct_send_outbox.cancel(&peer, &cancel_rid).await,
            crate::server::routes::direct_outbox::CancelOutcome::Cancelled
        );

        let sender_kp = crate::identity::AgentKeypair::generate()?;
        let machine_kp = crate::identity::MachineKeypair::generate()?;
        let mk_dm_req = |rid_byte: u8| crate::dm_requests::NewDmRequest {
            request_id: [rid_byte; 16],
            sender_agent_id: hex::encode(sender_kp.agent_id().as_bytes()),
            sender_machine_id: hex::encode(machine_kp.machine_id().as_bytes()),
            sender_user_id: hex::encode([0x93; 32]),
            origin_authenticated: true,
            sender_pubkey: sender_kp.public_key().0.to_vec(),
            payload: b"hello request".to_vec(),
            content_type: "text/plain".to_string(),
            received_at_ms: now_ms,
            protocol_version: 2,
        };
        let crate::dm_requests::EnqueueOutcome::Inserted(req_accept_id) = state
            .dm_requests
            .enqueue_async(mk_dm_req(0x91), now_ms)
            .await
            .map_err(anyhow::Error::msg)?
        else {
            anyhow::bail!("expected Inserted");
        };
        let crate::dm_requests::EnqueueOutcome::Inserted(req_drop_id) = state
            .dm_requests
            .enqueue_async(mk_dm_req(0x92), now_ms + 1)
            .await
            .map_err(anyhow::Error::msg)?
        else {
            anyhow::bail!("expected Inserted");
        };

        let accept_resp = crate::server::routes::direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable_owner.clone()),
            axum::extract::Path(req_accept_id.clone()),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(accept_resp.status(), axum::http::StatusCode::OK);

        let drop_resp = crate::server::routes::direct_requests_drop(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable_owner),
            axum::extract::Path(req_drop_id.clone()),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(drop_resp.status(), axum::http::StatusCode::OK);

        let expected: Vec<(&str, Option<bool>)> = vec![
            ("direct_send.delivered", Some(false)),
            ("direct_send.expired", None),
            ("direct_send.delivered", Some(true)),
            ("direct_send.failed", None),
            ("direct_send.cancelled", None),
            ("direct.request.accepted", None),
            ("direct.request.dropped", None),
        ];

        let mut ws_general_outcomes = Vec::new();
        while ws_general_outcomes.len() < expected.len() {
            let frame = next_ws_json(&mut ws_general).await;
            let ty = frame["type"].as_str().unwrap_or_default().to_string();
            if ty == "direct.request" || ty == "direct_message" {
                continue;
            }
            let late = frame["data"].get("late").and_then(|v| v.as_bool());
            ws_general_outcomes.push((ty, late, frame));
        }
        for (idx, (exp_ty, exp_late)) in expected.iter().enumerate() {
            assert_eq!(ws_general_outcomes[idx].0, *exp_ty, "plain /ws frame {idx}");
            assert_eq!(
                ws_general_outcomes[idx].1, *exp_late,
                "plain /ws late {idx}"
            );
        }
        assert_eq!(ws_general_outcomes[5].2["data"]["id"], req_accept_id);
        assert_eq!(ws_general_outcomes[6].2["data"]["dropped_id"], req_drop_id);

        let mut ws_outcomes = Vec::new();
        while ws_outcomes.len() < expected.len() {
            let frame = next_ws_json(&mut ws_direct).await;
            let ty = frame["type"].as_str().unwrap_or_default().to_string();
            if ty == "direct.request" || ty == "direct_message" {
                continue;
            }
            let late = frame["data"].get("late").and_then(|v| v.as_bool());
            ws_outcomes.push((ty, late, frame));
        }
        for (idx, (exp_ty, exp_late)) in expected.iter().enumerate() {
            assert_eq!(ws_outcomes[idx].0, *exp_ty, "ws/direct frame {idx}");
            assert_eq!(ws_outcomes[idx].1, *exp_late, "ws/direct late {idx}");
        }
        assert_eq!(ws_outcomes[5].2["data"]["id"], req_accept_id);
        assert_eq!(ws_outcomes[6].2["data"]["dropped_id"], req_drop_id);

        while let Ok(Some(Ok(msg))) =
            tokio::time::timeout(Duration::from_millis(120), ws_general.next()).await
        {
            if let tokio_tungstenite::tungstenite::Message::Text(text) = msg {
                let val: serde_json::Value = serde_json::from_str(&text)?;
                if matches!(val["type"].as_str(), Some("pong" | "direct_message")) {
                    continue;
                }
                anyhow::bail!("unexpected duplicate frame on plain /ws: {val}");
            }
        }

        while let Ok(Some(Ok(msg))) =
            tokio::time::timeout(Duration::from_millis(120), ws_direct.next()).await
        {
            if let tokio_tungstenite::tungstenite::Message::Text(text) = msg {
                let val: serde_json::Value = serde_json::from_str(&text)?;
                if matches!(val["type"].as_str(), Some("pong" | "direct_message")) {
                    continue;
                }
                anyhow::bail!("unexpected duplicate frame on /ws/direct: {val}");
            }
        }

        async fn collect_sse_outcomes<S, E>(
            stream: &mut S,
            want: usize,
        ) -> anyhow::Result<Vec<(String, Option<bool>, serde_json::Value)>>
        where
            S: futures_util::Stream<Item = Result<axum::body::Bytes, E>> + Unpin,
            E: std::fmt::Display,
        {
            let mut buf = String::new();
            let mut out = Vec::new();
            while out.len() < want {
                let chunk = tokio::time::timeout(Duration::from_secs(3), stream.next())
                    .await
                    .map_err(|_| anyhow::anyhow!("SSE stream timed out; got {out:?}"))?
                    .ok_or_else(|| anyhow::anyhow!("SSE stream closed early"))?
                    .map_err(|e| anyhow::anyhow!("SSE chunk error: {e}"))?;
                buf.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(pos) = buf.find("\n\n") {
                    let raw_frame = buf[..pos].to_string();
                    buf = buf[pos + 2..].to_string();
                    let mut ev_name: Option<String> = None;
                    let mut data_str: Option<String> = None;
                    for line in raw_frame.lines() {
                        if let Some(ev) = line.strip_prefix("event:") {
                            ev_name = Some(ev.trim().to_string());
                        } else if let Some(d) = line.strip_prefix("data:") {
                            data_str = Some(d.trim().to_string());
                        }
                    }
                    let Some(ev) = ev_name else { continue };
                    if matches!(ev.as_str(), "direct.request" | "direct_message") {
                        continue;
                    }
                    let val: serde_json::Value =
                        serde_json::from_str(data_str.as_deref().unwrap_or("{}"))?;
                    let late = val["data"].get("late").and_then(|v| v.as_bool());
                    out.push((ev, late, val));
                }
            }
            Ok(out)
        }

        let events_outcomes = collect_sse_outcomes(&mut events_stream, expected.len()).await?;
        let direct_sse_outcomes =
            collect_sse_outcomes(&mut direct_events_stream, expected.len()).await?;

        for (idx, (exp_ty, exp_late)) in expected.iter().enumerate() {
            assert_eq!(events_outcomes[idx].0, *exp_ty, "/events frame {idx}");
            assert_eq!(events_outcomes[idx].1, *exp_late, "/events late {idx}");
            assert_eq!(
                direct_sse_outcomes[idx].0, *exp_ty,
                "/direct/events frame {idx}"
            );
            assert_eq!(
                direct_sse_outcomes[idx].1, *exp_late,
                "/direct/events late {idx}"
            );
        }

        let _ = shutdown.send(());
        Ok(())
    }

    #[tokio::test]
    async fn ws_direct_reconnect_backfill_recovers_missed_direct_request() -> anyhow::Result<()> {
        let (state, _dir) = isolated_ws_test_state().await;
        let (addr, shutdown) = spawn_test_ws_server(Arc::clone(&state), true).await;

        // First socket connects, sees `connected` + `live`, and drops (simulated network failure).
        {
            let (mut ws, _) =
                tokio_tungstenite::connect_async(format!("ws://{addr}/ws/direct?backfill=50"))
                    .await?;
            assert_eq!(next_ws_json(&mut ws).await["type"], "connected");
            let live = next_ws_json(&mut ws).await;
            assert_eq!(live["type"], "live");
            assert_eq!(live["topic"], "direct");
        }

        // Enqueue a DM request while disconnected.
        let now_ms = crate::dm::now_unix_ms();
        let crate::dm_requests::EnqueueOutcome::Inserted(dm_id) = state
            .dm_requests
            .enqueue_async(ws_sample_dm_request(0x88, 1, now_ms), now_ms)
            .await
            .map_err(anyhow::Error::msg)?
        else {
            anyhow::bail!("expected Inserted");
        };

        // Reconnect with `?backfill=50` -> recovers missed request before `live`.
        let (mut ws, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/ws/direct?backfill=50")).await?;
        assert_eq!(next_ws_json(&mut ws).await["type"], "connected");
        let replayed = next_ws_json(&mut ws).await;
        assert_eq!(replayed["type"], "direct.request");
        assert_eq!(replayed["data"]["id"], dm_id);
        let live = next_ws_json(&mut ws).await;
        assert_eq!(live["type"], "live");
        assert_eq!(live["topic"], "direct");

        let _ = shutdown.send(());
        Ok(())
    }

    #[tokio::test]
    async fn live_a2a_events_on_ws_require_allow_a2a_and_pass_delivery_gate() {
        let (state, _dir) = isolated_ws_test_state().await;
        let allowed_peer = crate::identity::AgentKeypair::generate().expect("allowed");
        let blocked_peer = crate::identity::AgentKeypair::generate().expect("blocked");
        let allowed_hex = hex::encode(allowed_peer.agent_id().0);
        let blocked_hex = hex::encode(blocked_peer.agent_id().0);

        {
            let store = state.agent.contact_store();
            let mut contacts = store.write().await;
            contacts.set_trust(
                &blocked_peer.agent_id(),
                crate::contacts::TrustLevel::Blocked,
            );
        }

        // 1. Direct WS without include_protocol (allow_a2a = false): drops all a2a.* events.
        let (tx_denied, mut rx_denied) = mpsc::channel(16);
        let sc_denied = tokio_util::sync::CancellationToken::new();
        let fwd_denied = spawn_navigation_forwarder(
            &state,
            state.broadcast_tx.subscribe(),
            None,
            tx_denied,
            Arc::new(WsOutboundStats::default()),
            sc_denied.clone(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            true,
            false,
            Arc::new(std::sync::Mutex::new(HashSet::new())),
            GrantDataGate::default(),
            Arc::new(WsPendingResync::default()),
        )
        .expect("spawn denied");

        // 2. Allowed WS (durable_owner = true, allow_a2a = true): filters by delivery_gate.
        let (tx_allowed, mut rx_allowed) = mpsc::channel(16);
        let sc_allowed = tokio_util::sync::CancellationToken::new();
        let fwd_allowed = spawn_navigation_forwarder(
            &state,
            state.broadcast_tx.subscribe(),
            None,
            tx_allowed,
            Arc::new(WsOutboundStats::default()),
            sc_allowed.clone(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            true,
            true,
            Arc::new(std::sync::Mutex::new(HashSet::new())),
            GrantDataGate::default(),
            Arc::new(WsPendingResync::default()),
        )
        .expect("spawn allowed");

        let _ = state.broadcast_tx.send(crate::server::sse::SseEvent {
            event_type: crate::server::a2a_events::A2A_STREAM_EVENT.to_string(),
            data: serde_json::json!({
                "sender": blocked_hex,
                "corr_id": "c-blocked",
                "task_id": "t-blocked",
                "seq": 0,
                "jsonrpc": {},
            }),
        });
        let _ = state.broadcast_tx.send(crate::server::sse::SseEvent {
            event_type: crate::server::a2a_events::A2A_STREAM_EVENT.to_string(),
            data: serde_json::json!({
                "sender": allowed_hex,
                "corr_id": "c-allowed",
                "task_id": "t-allowed",
                "seq": 0,
                "jsonrpc": {},
            }),
        });
        let _ = state.broadcast_tx.send(crate::server::sse::SseEvent {
            event_type: "status".to_string(),
            data: serde_json::json!({ "marker": "ws-done" }),
        });

        let mut denied_seen = Vec::new();
        while let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_secs(2), rx_denied.recv()).await
        {
            let s = serde_json::to_string(&frame).unwrap_or_default();
            let done = s.contains("ws-done");
            denied_seen.push(s);
            if done {
                break;
            }
        }
        let denied_all = denied_seen.join("\n");
        assert!(
            !denied_all.contains("t-allowed") && !denied_all.contains("t-blocked"),
            "allow_a2a=false must drop all a2a.* events: {denied_all}"
        );

        let mut allowed_seen = Vec::new();
        while let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_secs(2), rx_allowed.recv()).await
        {
            let s = serde_json::to_string(&frame).unwrap_or_default();
            let done = s.contains("ws-done");
            allowed_seen.push(s);
            if done {
                break;
            }
        }
        let allowed_all = allowed_seen.join("\n");
        assert!(
            allowed_all.contains("t-allowed"),
            "allow_a2a=true must forward allowed peer's live a2a.stream: {allowed_all}"
        );
        assert!(
            !allowed_all.contains("t-blocked"),
            "delivery_gate must drop blocked peer's live a2a.stream: {allowed_all}"
        );

        fwd_denied.abort();
        fwd_allowed.abort();
    }

    #[tokio::test]
    async fn retained_a2a_pushes_reach_ws_on_attach_and_after_lag() {
        let (state, _dir) = isolated_ws_test_state().await;
        let peer = crate::identity::AgentKeypair::generate().expect("peer");
        let push = |task: &str| {
            crate::server::a2a_events::tests::push_from(
                &state.broadcast_tx,
                &state.a2a_tracker,
                &peer,
                task,
                0,
            );
        };
        push("detached");

        let gate = Arc::new(std::sync::Mutex::new(GateState {
            blocked: true,
            waker: None,
        }));
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut sink = GatedTestSink {
            gate: Arc::clone(&gate),
            sent: Arc::clone(&sent),
        };
        let set_blocked = |blocked: bool| {
            let mut gate = gate.lock().unwrap();
            gate.blocked = blocked;
            if let Some(waker) = gate.waker.take() {
                waker.wake();
            }
        };
        let frames = || -> Vec<String> {
            sent.lock()
                .unwrap()
                .iter()
                .filter_map(|frame| match frame {
                    axum::extract::ws::Message::Text(text) => {
                        serde_json::from_str::<serde_json::Value>(text).ok()
                    }
                    _ => None,
                })
                .filter_map(|frame| match frame["type"].as_str()? {
                    "a2a.push" => Some(frame["data"]["task_id"].as_str()?.to_string()),
                    "resync" if frame["stream"] == "a2a" => Some("resync".to_string()),
                    _ => None,
                })
                .collect()
        };
        let wait_for_frames = |count: usize| async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while frames().len() < count {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out; frames {:?}",
                    frames()
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            frames()
        };

        let (tx, mut rx) = mpsc::channel(8);
        let slow_close = tokio_util::sync::CancellationToken::new();
        let pending_resync = Arc::new(WsPendingResync::default());
        let writer_slow_close = slow_close.clone();
        let writer_pending_resync = Arc::clone(&pending_resync);
        let writer = tokio::spawn(async move {
            run_ws_writer(
                &mut rx,
                &mut sink,
                &writer_slow_close,
                WS_SLOW_CLOSE_FLUSH_BUDGET,
                &writer_pending_resync,
            )
            .await;
        });
        let forwarder = spawn_navigation_forwarder(
            &state,
            state.broadcast_tx.subscribe(),
            None,
            tx,
            Arc::new(WsOutboundStats::default()),
            slow_close.clone(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            true,
            true,
            Arc::new(std::sync::Mutex::new(HashSet::new())),
            GrantDataGate::default(),
            pending_resync,
        )
        .expect("spawn navigation forwarder");
        set_blocked(false);
        assert_eq!(wait_for_frames(1).await, ["detached"]);

        set_blocked(true);
        push("lagged-1");
        push("lagged-2");
        for i in 0..270u16 {
            let _ = state.broadcast_tx.send(super::super::sse::SseEvent {
                event_type: "test.noise".to_string(),
                data: serde_json::json!({ "seq": i }),
            });
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        set_blocked(false);
        wait_for_frames(4).await;
        push("live");
        assert_eq!(
            wait_for_frames(5).await,
            ["detached", "resync", "lagged-1", "lagged-2", "live"]
        );
        assert!(!slow_close.is_cancelled());
        forwarder.abort();
        writer.abort();
    }

    #[tokio::test]
    async fn a2a_push_backfill_limit_counts_only_deliverable_pushes() {
        let (state, _dir) = isolated_ws_test_state().await;
        let allowed = crate::identity::AgentKeypair::generate().expect("allowed");
        let blocked = crate::identity::AgentKeypair::generate().expect("blocked");
        let pushes = [
            (&allowed, "a1"),
            (&allowed, "a2"),
            (&allowed, "a3"),
            (&blocked, "b1"),
            (&blocked, "b2"),
        ];
        for (sender, task) in pushes {
            crate::server::a2a_events::tests::push_from(
                &state.broadcast_tx,
                &state.a2a_tracker,
                sender,
                task,
                0,
            );
        }
        state
            .contacts
            .write()
            .await
            .set_trust(&blocked.agent_id(), crate::contacts::TrustLevel::Blocked);
        let mut cursor = crate::server::a2a_events::A2aPushCursor::default();
        let tasks: Vec<_> = cursor
            .catch_up(&state, Some(2))
            .await
            .into_iter()
            .map(|event| event.data["task_id"].clone())
            .collect();
        assert_eq!(tasks, ["a2", "a3"]);
    }

    #[tokio::test]
    async fn slow_close_interrupts_a_blocked_a2a_push_replay() {
        let (state, _dir) = isolated_ws_test_state().await;
        let peer = crate::identity::AgentKeypair::generate().expect("peer");
        crate::server::a2a_events::tests::push_from(
            &state.broadcast_tx,
            &state.a2a_tracker,
            &peer,
            "t",
            0,
        );
        let (tx, _rx) = mpsc::channel(1);
        tx.try_send(WsOutbound::Pong).expect("fill the queue");
        let slow_close = tokio_util::sync::CancellationToken::new();
        let mut cursor = crate::server::a2a_events::A2aPushCursor::default();
        let replay = feed_missed_a2a_pushes(&state, &mut cursor, &tx, &slow_close, true);
        let close = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            slow_close.cancel();
        };
        let (fed, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(replay, close)
        })
        .await
        .expect("slow close must end the replay");
        assert!(!fed);
    }

    #[tokio::test]
    async fn stranger_direct_and_join_requests_do_not_close_ws_on_full_queue() -> anyhow::Result<()>
    {
        let (state, _dir) = isolated_ws_test_state().await;
        let (call_tx, mut call_rx) = mpsc::channel(1);
        call_tx.try_send(WsOutbound::Pong).unwrap();

        let stats = Arc::new(WsOutboundStats::default());
        let slow_close = tokio_util::sync::CancellationToken::new();
        let counted = Arc::new(AtomicBool::new(false));
        let show_visible = Arc::new(AtomicBool::new(false));
        let seen_join = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let grant_data_gate = GrantDataGate::default();
        let pending_resync = Arc::new(WsPendingResync::default());

        let forwarder = spawn_navigation_forwarder(
            &state,
            state.broadcast_tx.subscribe(),
            Some(state.dm_requests.subscribe()),
            call_tx,
            Arc::clone(&stats),
            slow_close.clone(),
            counted,
            show_visible,
            true,
            true,
            seen_join,
            grant_data_gate,
            Arc::clone(&pending_resync),
        )
        .expect("spawn navigation forwarder");

        let now_ms = crate::dm::now_unix_ms();
        let crate::dm_requests::EnqueueOutcome::Inserted(_) = state
            .dm_requests
            .enqueue_async(ws_sample_dm_request(0x91, 1, now_ms), now_ms)
            .await
            .map_err(anyhow::Error::msg)?
        else {
            anyhow::bail!("expected Inserted");
        };
        state
            .broadcast_tx
            .send(super::super::sse::SseEvent {
                event_type: super::super::sse::GROUP_JOIN_REQUEST_EVENT.to_string(),
                data: serde_json::json!({
                    "request_id": "jr-drop-1",
                    "group_id": "gg".repeat(32),
                    "requester_agent_id": "aa".repeat(32),
                }),
            })
            .expect("broadcast");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while stats.ws_outbound_dropped.load(Ordering::Relaxed) < 2 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for request drops on full queue"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert!(
            !slow_close.is_cancelled(),
            "stranger requests must not trigger WS 1013 slow-consumer close"
        );
        assert_eq!(stats.ws_slow_consumer_closes.load(Ordering::Relaxed), 0);
        assert!(pending_resync.is_pending(ResyncStream::DirectRequest));
        assert!(pending_resync.is_pending(ResyncStream::GroupJoinRequest));

        // Drain the full queue and verify the forwarder stayed alive for later frames.
        assert!(matches!(call_rx.recv().await, Some(WsOutbound::Pong)));
        let crate::dm_requests::EnqueueOutcome::Inserted(after_id) = state
            .dm_requests
            .enqueue_async(ws_sample_dm_request(0x92, 1, now_ms + 1), now_ms + 1)
            .await
            .map_err(anyhow::Error::msg)?
        else {
            anyhow::bail!("expected Inserted");
        };
        let frame = tokio::time::timeout(Duration::from_secs(2), call_rx.recv())
            .await?
            .expect("forwarder still alive");
        match frame {
            WsOutbound::DirectRequest { data } => assert_eq!(data["id"], after_id),
            other => anyhow::bail!("expected DirectRequest after draining, got {other:?}"),
        }

        forwarder.abort();
        Ok(())
    }

    #[tokio::test]
    async fn ws_lagged_dm_requests_emits_resync_frame() -> anyhow::Result<()> {
        let (state, _dir) = isolated_ws_test_state().await;
        let (addr, shutdown) = spawn_test_ws_server(Arc::clone(&state), true).await;

        let (mut ws_direct, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/ws/direct")).await?;
        assert_eq!(next_ws_json(&mut ws_direct).await["type"], "connected");
        let (mut ws_general, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/ws")).await?;
        assert_eq!(next_ws_json(&mut ws_general).await["type"], "connected");

        for i in 0..270u16 {
            state
                .dm_requests
                .notify_inserted_for_test(crate::dm_requests::DmRequestSummary {
                    id: format!("ws-lag-{i:04}"),
                    request_id: format!("{i:032x}"),
                    sender_agent_id: "aa".repeat(32),
                    sender_machine_id: "bb".repeat(32),
                    sender_user_id: "cc".repeat(32),
                    origin_authenticated: true,
                    content_type: "text/plain".to_string(),
                    payload_bytes: 4,
                    preview: Some("lag".to_string()),
                    received_at_ms: 1_700_000_000_000 + u64::from(i),
                    expires_at_ms: 1_700_604_800_000,
                    protocol_version: 1,
                });
        }

        let resync_direct = loop {
            let val = next_ws_json(&mut ws_direct).await;
            if val["type"] == "resync" {
                break val;
            }
        };
        assert_eq!(resync_direct["stream"], "direct.request");

        let resync_general = loop {
            let val = next_ws_json(&mut ws_general).await;
            if val["type"] == "resync" {
                break val;
            }
        };
        assert_eq!(resync_general["stream"], "direct.request");

        let _ = shutdown.send(());
        Ok(())
    }

    #[test]
    fn ws_session_token_hides_home_join_request_and_subscribe_backfill_replays_public_join_request(
    ) -> anyhow::Result<()> {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(16 * 1024 * 1024)
                    .enable_all()
                    .build()
                    .expect("build tokio runtime");
                rt.block_on(async {
                    use futures_util::SinkExt as _;
                    let (state, _dir) = isolated_ws_test_state().await;
                    let home_gid = super::super::sse::tests::install_request_access_group(
                        &state,
                        b"ws-home-join",
                        "home-grp",
                        true,
                    )
                    .await;
                    let pub_gid = super::super::sse::tests::install_request_access_group(
                        &state,
                        b"ws-pub-join",
                        "pub-grp",
                        false,
                    )
                    .await;

                    let home_req_id = super::super::sse::tests::apply_join_request(
                        &state,
                        &home_gid,
                        Some("home-secret"),
                    )
                    .await;
                    let pub_req_id = super::super::sse::tests::apply_join_request(
                        &state,
                        &pub_gid,
                        Some("pub-hello"),
                    )
                    .await;

                    let (addr, shutdown) = spawn_test_ws_server(Arc::clone(&state), false).await;
                    let (mut ws, _) =
                        tokio_tungstenite::connect_async(format!("ws://{addr}/ws")).await?;
                    assert_eq!(next_ws_json(&mut ws).await["type"], "connected");

                    let pub_topic = crate::groups::public_topic_for(&pub_gid);
                    let home_topic = crate::groups::public_topic_for(&home_gid);
                    ws.send(tokio_tungstenite::tungstenite::Message::Text(
                        serde_json::json!({
                            "type": "subscribe",
                            "topics": [pub_topic, home_topic],
                            "backfill": { "limit": 10 },
                        })
                        .to_string(),
                    ))
                    .await?;

                    let mut saw_pub_join = false;
                    let mut live_topics = Vec::new();
                    while live_topics.len() < 2 {
                        let frame = next_ws_json(&mut ws).await;
                        match frame["type"].as_str() {
                            Some("group.join_request") => {
                                assert_ne!(
                                    frame["data"]["request_id"], home_req_id,
                                    "session token must not backfill Home/OwnerCertified join request"
                                );
                                if frame["data"]["request_id"] == pub_req_id {
                                    assert!(!saw_pub_join, "duplicate public join request");
                                    saw_pub_join = true;
                                }
                            }
                            Some("live") => {
                                live_topics
                                    .push(frame["topic"].as_str().unwrap_or("").to_string());
                            }
                            _ => {}
                        }
                    }
                    assert!(
                        saw_pub_join,
                        "expected public group.join_request in subscribe backfill"
                    );

                    // Live Home join request is also hidden from the session-token WS, while
                    // a live public join request is delivered.
                    let home_live_id = super::super::sse::tests::apply_join_request(
                        &state,
                        &home_gid,
                        Some("home-live"),
                    )
                    .await;
                    let pub_live_id = super::super::sse::tests::apply_join_request(
                        &state,
                        &pub_gid,
                        Some("pub-live"),
                    )
                    .await;

                    let live_frame = loop {
                        let frame = next_ws_json(&mut ws).await;
                        if frame["type"] == "group.join_request" {
                            assert_ne!(
                                frame["data"]["request_id"], home_live_id,
                                "session token must not receive live Home join request"
                            );
                            if frame["data"]["request_id"] == pub_live_id {
                                break frame;
                            }
                        }
                    };
                    assert_eq!(live_frame["data"]["group_id"], pub_gid);

                    let _ = shutdown.send(());
                    Ok(())
                })
            })
            .expect("spawn test thread")
            .join()
            .expect("join test thread")
    }

    #[derive(Default)]
    struct GateState {
        blocked: bool,
        waker: Option<std::task::Waker>,
    }

    struct GatedTestSink {
        gate: Arc<std::sync::Mutex<GateState>>,
        sent: Arc<std::sync::Mutex<Vec<axum::extract::ws::Message>>>,
    }

    impl futures::Sink<axum::extract::ws::Message> for GatedTestSink {
        type Error = std::convert::Infallible;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn start_send(
            self: std::pin::Pin<&mut Self>,
            msg: axum::extract::ws::Message,
        ) -> Result<(), Self::Error> {
            self.sent.lock().unwrap().push(msg);
            Ok(())
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            let mut guard = self.gate.lock().unwrap();
            if guard.blocked {
                guard.waker = Some(cx.waker().clone());
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(Ok(()))
            }
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            self.poll_flush(cx)
        }
    }

    #[tokio::test]
    async fn ws_direct_request_flood_full_queue_emits_coalesced_resync_without_slow_close(
    ) -> anyhow::Result<()> {
        let (state, _dir) = isolated_ws_test_state().await;
        let (call_tx, mut call_rx) = mpsc::channel(2);
        let stats = Arc::new(WsOutboundStats::default());
        let slow_close = tokio_util::sync::CancellationToken::new();
        let counted = Arc::new(AtomicBool::new(false));
        let show_visible = Arc::new(AtomicBool::new(false));
        let seen_join = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let pending_resync = Arc::new(WsPendingResync::default());

        let gate = Arc::new(std::sync::Mutex::new(GateState {
            blocked: true,
            waker: None,
        }));
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut sink = GatedTestSink {
            gate: Arc::clone(&gate),
            sent: Arc::clone(&sent),
        };

        let writer_slow_close = slow_close.clone();
        let writer_pending_resync = Arc::clone(&pending_resync);
        let writer_handle = tokio::spawn(async move {
            run_ws_writer(
                &mut call_rx,
                &mut sink,
                &writer_slow_close,
                WS_SLOW_CLOSE_FLUSH_BUDGET,
                &writer_pending_resync,
            )
            .await;
        });

        let forwarder = spawn_navigation_forwarder(
            &state,
            state.broadcast_tx.subscribe(),
            Some(state.dm_requests.subscribe()),
            call_tx.clone(),
            Arc::clone(&stats),
            slow_close.clone(),
            counted,
            show_visible,
            true,
            true,
            seen_join,
            GrantDataGate::default(),
            Arc::clone(&pending_resync),
        )
        .expect("spawn navigation forwarder");

        // Occupy the writer's in-flight `poll_flush` so the 2-slot queue fills behind it.
        call_tx.send(WsOutbound::Pong).await?;
        let wait_waker = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if gate.lock().unwrap().waker.is_some() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < wait_waker,
                "timed out waiting for writer to stall in poll_flush"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Flood both direct.request and group.join_request beyond capacity 2.
        for i in 0..10u16 {
            state
                .dm_requests
                .notify_inserted_for_test(crate::dm_requests::DmRequestSummary {
                    id: format!("flood-dm-{i:04}"),
                    request_id: format!("{i:032x}"),
                    sender_agent_id: "aa".repeat(32),
                    sender_machine_id: "bb".repeat(32),
                    sender_user_id: "cc".repeat(32),
                    origin_authenticated: true,
                    content_type: "text/plain".to_string(),
                    payload_bytes: 5,
                    preview: Some(format!("flood-{i}")),
                    received_at_ms: 1_700_000_000_000 + u64::from(i),
                    expires_at_ms: 1_700_604_800_000,
                    protocol_version: 1,
                });
            state
                .broadcast_tx
                .send(super::super::sse::SseEvent {
                    event_type: super::super::sse::GROUP_JOIN_REQUEST_EVENT.to_string(),
                    data: serde_json::json!({
                        "request_id": format!("jr-flood-{i}"),
                        "group_id": "gg".repeat(32),
                        "requester_agent_id": "aa".repeat(32),
                    }),
                })
                .expect("broadcast");
        }

        let drop_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while pending_resync.drops(ResyncStream::DirectRequest) < 2
            || pending_resync.drops(ResyncStream::GroupJoinRequest) < 2
        {
            assert!(
                tokio::time::Instant::now() < drop_deadline,
                "timed out waiting for both streams to drop on full queue"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert!(
            !slow_close.is_cancelled(),
            "stranger request flood must never trigger WS 1013 slow-consumer close"
        );
        assert_eq!(stats.ws_slow_consumer_closes.load(Ordering::Relaxed), 0);
        assert!(stats.ws_outbound_dropped.load(Ordering::Relaxed) >= 4);

        // Unblock the sink so queued frames drain and coalesced resync frames emit.
        {
            let mut guard = gate.lock().unwrap();
            guard.blocked = false;
            if let Some(waker) = guard.waker.take() {
                waker.wake();
            }
        }

        let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let (dm_resync_count, join_resync_count) = loop {
            let frames = sent.lock().unwrap().clone();
            let mut dm_resync = 0usize;
            let mut join_resync = 0usize;
            let mut close_count = 0usize;
            for msg in &frames {
                match msg {
                    axum::extract::ws::Message::Text(txt) => {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(txt) {
                            if val["type"] == "resync" {
                                if val["stream"] == "direct.request" {
                                    dm_resync += 1;
                                } else if val["stream"] == "group.join_request" {
                                    join_resync += 1;
                                }
                            }
                        }
                    }
                    axum::extract::ws::Message::Close(_) => close_count += 1,
                    _ => {}
                }
            }
            assert_eq!(close_count, 0, "no Close frame may be sent during flood");
            if dm_resync >= 1 && join_resync >= 1 {
                break (dm_resync, join_resync);
            }
            assert!(
                tokio::time::Instant::now() < drain_deadline,
                "timed out waiting for coalesced resync frames; sent={frames:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };

        // Give the writer one beat to ensure no duplicate resync frames follow.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(dm_resync_count, 1, "direct.request resync must coalesce");
        assert_eq!(
            join_resync_count, 1,
            "group.join_request resync must coalesce"
        );

        // Session stays alive and delivers subsequent live requests.
        state
            .dm_requests
            .notify_inserted_for_test(crate::dm_requests::DmRequestSummary {
                id: "after-flood-dm".to_string(),
                request_id: "ff".repeat(16),
                sender_agent_id: "aa".repeat(32),
                sender_machine_id: "bb".repeat(32),
                sender_user_id: "cc".repeat(32),
                origin_authenticated: true,
                content_type: "text/plain".to_string(),
                payload_bytes: 4,
                preview: Some("live".to_string()),
                received_at_ms: 1_700_000_000_999,
                expires_at_ms: 1_700_604_800_000,
                protocol_version: 1,
            });
        let live_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let saw_after = sent.lock().unwrap().iter().any(|m| {
                matches!(
                    m,
                    axum::extract::ws::Message::Text(txt) if txt.contains("after-flood-dm")
                )
            });
            if saw_after {
                break;
            }
            assert!(
                tokio::time::Instant::now() < live_deadline,
                "timed out waiting for post-flood live direct.request"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        forwarder.abort();
        drop(call_tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), writer_handle).await;
        Ok(())
    }

    fn topic_test_frame(topic: &str, payload: &str) -> WsOutbound {
        WsOutbound::Message {
            topic: topic.to_string(),
            payload: BASE64.encode(payload),
            origin: None,
            received_at: 0,
            received_at_utc: x0x_api::timestamp::try_format_utc_rfc3339_ms(0),
            transport_msg_id: None,
            quarantine: None,
        }
    }

    async fn topic_test_channel(state: &AppState, topic: &str) -> broadcast::Sender<WsOutbound> {
        state.ws_topics.read().await[topic].channel.clone()
    }

    #[tokio::test]
    async fn ws_raw_topic_lag_emits_one_topic_resync_and_keeps_session() -> anyhow::Result<()> {
        use futures_util::SinkExt as _;

        let (state, _dir) = isolated_ws_test_state().await;
        let (addr, shutdown) = spawn_test_ws_server(Arc::clone(&state), false).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws")).await?;
        assert_eq!(next_ws_json(&mut ws).await["type"], "connected");
        ws.send(tokio_tungstenite::tungstenite::Message::Text(
            serde_json::json!({
                "type": "subscribe",
                "topics": ["lag-topic"],
                "publishers": "anyone",
            })
            .to_string(),
        ))
        .await?;
        assert_eq!(next_ws_json(&mut ws).await["type"], "subscribed");

        // No await inside the loop: on this single-threaded runtime the
        // forwarder cannot run until its 256-frame receiver has overflowed.
        let channel = topic_test_channel(&state, "lag-topic").await;
        for i in 0..300 {
            channel
                .send(topic_test_frame("lag-topic", &format!("m{i}")))
                .expect("forwarder is subscribed");
        }

        let mut resyncs = Vec::new();
        let mut delivered = 0;
        while resyncs.is_empty() || delivered < 256 {
            let frame = next_ws_json(&mut ws).await;
            match frame["type"].as_str() {
                Some("resync") => resyncs.push(frame),
                Some("message") => delivered += 1,
                _ => {}
            }
        }

        channel
            .send(topic_test_frame("lag-topic", "after"))
            .expect("forwarder survives the lag");
        loop {
            let frame = next_ws_json(&mut ws).await;
            match frame["type"].as_str() {
                Some("resync") => resyncs.push(frame),
                Some("message") => {
                    assert_eq!(frame["payload"], BASE64.encode("after"));
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(
            resyncs,
            [serde_json::json!({ "type": "resync", "stream": "topic", "topic": "lag-topic" })]
        );
        assert_eq!(
            state
                .ws_outbound_stats
                .ws_outbound_dropped
                .load(Ordering::Relaxed),
            0
        );
        let _ = shutdown.send(());
        Ok(())
    }

    #[tokio::test]
    async fn ws_raw_topic_full_queue_drops_emit_one_resync_per_topic() -> anyhow::Result<()> {
        let (state, _dir) = isolated_ws_test_state().await;
        register_test_session(&state, "topic-drop").await;
        let stats = Arc::clone(&state.ws_outbound_stats);
        let pending_resync = Arc::new(WsPendingResync::default());
        let slow_close = tokio_util::sync::CancellationToken::new();
        let (tx, mut rx) = mpsc::channel::<WsOutbound>(2);

        let subscribe = serde_json::json!({
            "type": "subscribe",
            "topics": ["drop-a", "drop-b"],
            "publishers": "anyone",
        })
        .to_string();
        handle_ws_command_with_dedupe(
            &state,
            "topic-drop",
            &subscribe,
            &tx,
            &stats,
            false,
            None,
            Some(&pending_resync),
        )
        .await;

        // Nothing drains `rx` yet: the ack holds one of the two slots, so 19
        // of these 20 frames are dropped.
        for topic in ["drop-a", "drop-b"] {
            let channel = topic_test_channel(&state, topic).await;
            for i in 0..10 {
                channel
                    .send(topic_test_frame(topic, &format!("m{i}")))
                    .expect("forwarder is subscribed");
            }
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while stats.ws_outbound_dropped.load(Ordering::Relaxed) < 19 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert!(!slow_close.is_cancelled());
        assert_eq!(stats.ws_slow_consumer_closes.load(Ordering::Relaxed), 0);

        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut sink = GatedTestSink {
            gate: Arc::new(std::sync::Mutex::new(GateState {
                blocked: false,
                waker: None,
            })),
            sent: Arc::clone(&sent),
        };
        let unsubscribe =
            serde_json::json!({ "type": "unsubscribe", "topics": ["drop-a", "drop-b"] })
                .to_string();
        let writer_resync = Arc::clone(&pending_resync);
        let writer = tokio::spawn(async move {
            run_ws_writer(
                &mut rx,
                &mut sink,
                &slow_close,
                WS_SLOW_CLOSE_FLUSH_BUDGET,
                &writer_resync,
            )
            .await;
        });
        let resyncs = || {
            let mut topics: Vec<String> = sent
                .lock()
                .unwrap()
                .iter()
                .filter_map(|msg| match msg {
                    axum::extract::ws::Message::Text(text) => {
                        serde_json::from_str::<serde_json::Value>(text).ok()
                    }
                    _ => None,
                })
                .filter(|frame| frame["type"] == "resync" && frame["stream"] == "topic")
                .map(|frame| frame["topic"].as_str().unwrap_or_default().to_string())
                .collect();
            topics.sort();
            topics
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            while resyncs().len() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await?;

        // Ending the subscriptions drops the forwarders' senders, so the
        // writer exits and `sent` is final.
        handle_ws_command_with_dedupe(
            &state,
            "topic-drop",
            &unsubscribe,
            &tx,
            &stats,
            false,
            None,
            Some(&pending_resync),
        )
        .await;
        drop(tx);
        tokio::time::timeout(Duration::from_secs(10), writer).await??;
        assert_eq!(resyncs(), ["drop-a", "drop-b"]);
        assert_eq!(stats.ws_outbound_dropped.load(Ordering::Relaxed), 19);
        Ok(())
    }

    #[tokio::test]
    async fn ws_topic_resync_ignores_control_drops_and_clears_on_unsubscribe() -> anyhow::Result<()>
    {
        let (state, _dir) = isolated_ws_test_state().await;
        register_test_session(&state, "topic-latch").await;
        state
            .agent
            .history()
            .expect("history enabled")
            .store()
            .insert(&crate::history::HistoryRecord {
                msg_id: crate::history::HistoryRecord::compute_msg_id(None, b"row"),
                scope: crate::history::Scope::Topic("latch-topic".into()),
                author_agent: Some("ab".repeat(32)),
                author_machine: None,
                author_pubkey: None,
                sent_at_ms: 1_500,
                seen_at_ms: 1_500,
                direction: crate::history::Direction::Inbound,
                content_type: "text/plain".into(),
                payload: b"row".to_vec(),
                signed_artifact: None,
                signature: None,
                sig_context: None,
                provenance: crate::history::Provenance::LocalAppDecrypt,
                replace_key: None,
                thread_root: None,
                thread_parent: None,
                ingress_sender_agent: None,
                logical_request_id: None,
            })?;
        let stats = Arc::clone(&state.ws_outbound_stats);
        let pending_resync = Arc::new(WsPendingResync::default());
        let (tx, _rx) = mpsc::channel::<WsOutbound>(1);
        tx.try_send(WsOutbound::Pong)?;

        let run = |command: serde_json::Value| {
            let (state, stats, tx, pending) = (&state, &stats, &tx, &pending_resync);
            async move {
                handle_ws_command_with_dedupe(
                    state,
                    "topic-latch",
                    &command.to_string(),
                    tx,
                    stats,
                    false,
                    None,
                    Some(pending),
                )
                .await;
            }
        };

        run(serde_json::json!({ "type": "subscribe", "topics": ["latch-topic"] })).await;
        assert_eq!(stats.ws_outbound_dropped.load(Ordering::Relaxed), 1);
        assert!(
            !pending_resync.has_pending(),
            "a lost ack is not topic loss"
        );
        run(serde_json::json!({ "type": "unsubscribe", "topics": ["latch-topic"] })).await;

        run(serde_json::json!({
            "type": "subscribe",
            "topics": ["latch-topic"],
            "backfill": { "limit": 10 },
            "publishers": "anyone",
        }))
        .await;
        assert!(
            pending_resync.has_pending(),
            "a lost backfill row is topic loss"
        );

        run(serde_json::json!({ "type": "unsubscribe", "topics": ["latch-topic"] })).await;
        assert!(!pending_resync.has_pending());
        pending_resync.mark_topic_lost("latch-topic");
        assert!(
            !pending_resync.has_pending(),
            "an unsubscribed topic cannot latch"
        );
        assert!(state.ws_topics.read().await.is_empty());
        Ok(())
    }

    #[test]
    fn ws_direct_backfill_drop_does_not_swallow_live_request_and_marks_resync() -> anyhow::Result<()>
    {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(16 * 1024 * 1024)
                    .enable_all()
                    .build()
                    .expect("build tokio runtime");
                rt.block_on(async {
                    let (state, _dir) = isolated_ws_test_state().await;
                    let pub_gid = super::super::sse::tests::install_request_access_group(
                        &state,
                        b"ws-bf-drop",
                        "bf-drop-grp",
                        false,
                    )
                    .await;
                    let req_id = super::super::sse::tests::apply_join_request(
                        &state,
                        &pub_gid,
                        Some("drop-backfill"),
                    )
                    .await;

                    let session_id = "bf-drop-sess".to_string();
                    state
                        .ws_sessions
                        .write()
                        .await
                        .insert(session_id.clone(), test_gui_ws_session(&session_id));

                    let (tx, _rx) = mpsc::channel::<WsOutbound>(1);
                    tx.try_send(WsOutbound::Pong).unwrap();
                    let stats = Arc::new(WsOutboundStats::default());
                    let seen_join = Arc::new(std::sync::Mutex::new(HashSet::new()));
                    let pending_resync = Arc::new(WsPendingResync::default());
                    let pub_topic = crate::groups::public_topic_for(&pub_gid);
                    let cmd = serde_json::json!({
                        "type": "subscribe",
                        "topics": [pub_topic],
                        "backfill": { "limit": 10 },
                    })
                    .to_string();

                    handle_ws_command_with_dedupe(
                        &state,
                        &session_id,
                        &cmd,
                        &tx,
                        &stats,
                        true,
                        Some(&seen_join),
                        Some(&pending_resync),
                    )
                    .await;

                    assert!(stats.ws_outbound_dropped.load(Ordering::Relaxed) >= 1);
                    assert!(
                        !seen_join.lock().unwrap().contains(&(pub_gid, req_id)),
                        "dropped backfill join request must not remain in seen_join_requests"
                    );
                    assert!(
                        pending_resync.is_pending(ResyncStream::GroupJoinRequest),
                        "dropped backfill join request must latch group.join_request resync"
                    );
                    Ok(())
                })
            })
            .expect("spawn test thread")
            .join()
            .expect("join test thread")
    }

    #[tokio::test]
    async fn ws_lagged_broadcast_emits_resync_for_every_broadcast_stream() -> anyhow::Result<()> {
        let (state, _dir) = isolated_ws_test_state().await;
        let (addr, shutdown) = spawn_test_ws_server(Arc::clone(&state), true).await;

        let (mut ws_direct, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/ws/direct")).await?;
        assert_eq!(next_ws_json(&mut ws_direct).await["type"], "connected");
        let (mut ws_general, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/ws")).await?;
        assert_eq!(next_ws_json(&mut ws_general).await["type"], "connected");

        for i in 0..270u16 {
            let _ = state.broadcast_tx.send(super::super::sse::SseEvent {
                event_type: "test.noise".to_string(),
                data: serde_json::json!({ "seq": i }),
            });
        }

        for ws in [&mut ws_direct, &mut ws_general] {
            for expected in [
                "direct.request",
                "group.join_request",
                "grant.data_changed",
                "direct_send",
                "broadcast",
            ] {
                let resync = loop {
                    let val = next_ws_json(ws).await;
                    if val["type"] == "resync" && val["stream"] != "a2a" {
                        break val;
                    }
                };
                assert_eq!(resync["stream"], expected);
            }
        }

        let _ = shutdown.send(());
        Ok(())
    }

    #[tokio::test]
    async fn direct_backfill_frames_include_direction_and_live_omits_it() -> anyhow::Result<()> {
        use anyhow::Context as _;

        let dir = tempfile::tempdir()?;
        let data_dir = dir.path();
        let agent = Arc::new(
            crate::Agent::builder()
                .with_identity_dir(data_dir)
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key(crate::identity::AgentKeypair::generate()?)
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_peer_cache_disabled()
                .with_contact_store_path(data_dir.join("contacts.json"))
                .with_history(crate::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(data_dir.join("history.db")),
                    ..crate::history::HistoryConfig::default()
                })
                .build()
                .await?,
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            data_dir, agent,
        )
        .await?;
        let store = state.agent.history().context("history")?.store();
        let peer = hex::encode([0x55; 32]);
        let machine = hex::encode([0x66; 32]);
        store.insert(&dm_history_row(
            &peer,
            peer.clone(),
            machine.clone(),
            "ws-in",
            1000,
        ))?;
        store.insert(&crate::history::HistoryRecord {
            msg_id: crate::history::HistoryRecord::compute_msg_id(None, b"ws-out"),
            scope: crate::history::Scope::Dm(peer.clone()),
            author_agent: Some(hex::encode(state.agent.agent_id().as_bytes())),
            author_machine: Some(machine),
            author_pubkey: None,
            sent_at_ms: 2000,
            seen_at_ms: 2000,
            direction: crate::history::Direction::Outbound,
            content_type: "text/plain".to_string(),
            payload: b"ws-out".to_vec(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::LocalSend,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        })?;

        let query = crate::history::HistoryQuery {
            scope_kind: Some(crate::history::Scope::Dm(String::new()).kind()),
            limit: 20,
            ..Default::default()
        };
        let mut rows = store.query(&query)?;
        rows.reverse();

        let (tx, mut rx) = mpsc::channel::<WsOutbound>(16);
        let stats = WsOutboundStats::default();
        feed_direct_backfill_rows(&state, &rows, false, &tx, &stats).await;
        drop(tx);

        let mut emitted = Vec::new();
        while let Some(frame) = rx.recv().await {
            emitted.push(serde_json::to_value(&frame)?);
        }
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[0]["type"], "direct_message");
        assert_eq!(emitted[0]["payload"], BASE64.encode(b"ws-in"));
        assert_eq!(emitted[0]["direction"], "inbound");
        assert_eq!(emitted[0]["verified"], true);
        assert_eq!(emitted[1]["type"], "direct_message");
        assert_eq!(emitted[1]["payload"], BASE64.encode(b"ws-out"));
        assert_eq!(emitted[1]["direction"], "outbound");
        assert_eq!(emitted[1]["verified"], false);

        let live_json = serde_json::to_value(ws_dm_frame(None))?;
        assert!(live_json.get("direction").is_none());
        Ok(())
    }

    #[tokio::test]
    async fn direct_ws_backfill_emits_msg_id_and_optional_request_id() -> anyhow::Result<()> {
        use anyhow::Context as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let sender = crate::identity::AgentKeypair::generate()?;
        let machine = crate::identity::MachineKeypair::generate()?;
        let sender_hex = hex::encode(sender.agent_id().as_bytes());
        let machine_hex = hex::encode(machine.machine_id().as_bytes());
        let store = state.agent.history().context("history")?.store();

        let mut without_req = dm_history_row(
            &sender_hex,
            sender_hex.clone(),
            machine_hex.clone(),
            "one",
            1_001,
        );
        without_req.msg_id =
            crate::history::HistoryRecord::compute_msg_id(None, &without_req.payload);
        store.insert(&without_req)?;

        let mut with_req =
            dm_history_row(&sender_hex, sender_hex.clone(), machine_hex, "two", 1_002);
        let req_bytes = [0x33; 16];
        with_req.ingress_sender_agent = Some(sender_hex);
        with_req.logical_request_id = Some(req_bytes);
        with_req.msg_id = crate::history::HistoryRecord::compute_msg_id(None, &with_req.payload);
        store.insert(&with_req)?;

        let query = crate::history::HistoryQuery {
            scope_kind: Some(crate::history::Scope::Dm(String::new()).kind()),
            limit: 20,
            ..Default::default()
        };
        let mut rows = store.query(&query)?;
        rows.reverse();

        let (tx, mut rx) = mpsc::channel::<WsOutbound>(16);
        let stats = WsOutboundStats::default();
        feed_direct_backfill_rows(&state, &rows, false, &tx, &stats).await;
        drop(tx);

        let mut ids = Vec::new();
        while let Some(frame) = rx.recv().await {
            if let WsOutbound::DirectMessage {
                request_id, msg_id, ..
            } = frame
            {
                ids.push((request_id, msg_id));
            }
        }
        assert_eq!(
            ids,
            vec![
                (None, Some(hex::encode(without_req.msg_id))),
                (
                    Some(hex::encode(req_bytes)),
                    Some(hex::encode(with_req.msg_id))
                ),
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn ws_forwards_broadcast_events_and_drops_message_and_unknown_types() -> anyhow::Result<()>
    {
        let (state, _dir) = isolated_ws_test_state().await;
        let (addr, shutdown) = spawn_test_ws_server(Arc::clone(&state), true).await;

        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws")).await?;
        assert_eq!(next_ws_json(&mut ws).await["type"], "connected");

        let expected: Vec<(&str, serde_json::Value)> = vec![
            (
                "kv:changed",
                serde_json::json!({
                    "store_id": "x0x/group/g1/kv/s1",
                    "origins": ["local"],
                }),
            ),
            (
                "task:changed",
                serde_json::json!({
                    "list_id": "list-alpha",
                    "origins": ["remote"],
                }),
            ),
            (
                "kv:evicted",
                serde_json::json!({
                    "store_id": "x0x/self/s1",
                    "key": "k-new",
                    "evicted_keys": ["k-old"],
                }),
            ),
            (
                "file:request",
                serde_json::json!({
                    "transfer_id": "00000000-0000-4000-8000-000000000001",
                    "filename": "stranger.txt",
                    "size": 512,
                    "sender": "11".repeat(32),
                }),
            ),
            (
                "file:offer",
                serde_json::json!({
                    "transfer_id": "00000000-0000-4000-8000-000000000002",
                    "filename": "trusted.tar",
                    "size": 4096,
                    "sender": "22".repeat(32),
                }),
            ),
            (
                "file:complete",
                serde_json::json!({
                    "transfer_id": "00000000-0000-4000-8000-000000000002",
                    "filename": "trusted.tar",
                    "sha256": "33".repeat(32),
                    "path": "/tmp/trusted.tar",
                }),
            ),
            (
                "rider:refreshed",
                serde_json::json!({
                    "sub_agent_id": "44".repeat(32),
                    "label": "claude",
                    "family_id": 9,
                    "prev_token_id": 1,
                    "token_id": 2,
                    "refresh_seq": 1,
                    "expires_at_unix": 1_900_000_000u64,
                    "one_click_revoke_path": "/owner/riders/2",
                }),
            ),
            (
                "status",
                serde_json::json!({
                    "revocation_resync_required": true,
                    "message": "revocation resync required",
                }),
            ),
            (
                "group.member_changed",
                serde_json::json!({
                    "group_id": "55".repeat(32),
                    "agent_id": "66".repeat(32),
                    "action": "added",
                }),
            ),
            (
                "direct_send.delivered",
                serde_json::json!({
                    "logical_id": "msg-7",
                    "late": false,
                }),
            ),
            (
                "direct.request.accepted",
                serde_json::json!({
                    "id": "dm-req-1",
                }),
            ),
            (
                "grant.received",
                serde_json::json!({
                    "grant_id": "77".repeat(32),
                }),
            ),
            (
                "file:progress",
                serde_json::json!({
                    "transfer_id": "00000000-0000-4000-8000-000000000002",
                    "bytes_transferred": 2048,
                    "total_size": 4096,
                }),
            ),
            (
                "rider:refresh_vetoed",
                serde_json::json!({
                    "target_sub_agent_id": "44".repeat(32),
                    "family_id": 9,
                    "reason": "loop_detected",
                }),
            ),
            (
                "rider:token_reuse_revoked",
                serde_json::json!({
                    "family_id": 9,
                    "sub_agent_id": "44".repeat(32),
                    "presented_token_id": 1,
                }),
            ),
            (
                "owner.synced",
                serde_json::json!({
                    "registers": ["devices", "names"],
                }),
            ),
            (
                "presence.online",
                serde_json::json!({
                    "agent_id": "88".repeat(32),
                }),
            ),
            (
                "identity.revoked",
                serde_json::json!({
                    "subject_kind": "agent",
                    "subject": "99".repeat(32),
                }),
            ),
            (
                "system.revocation_status",
                serde_json::json!({
                    "revocation_resync_required": false,
                }),
            ),
        ];

        let send_dropped = |state: &AppState, seq: u32| {
            state
                .broadcast_tx
                .send(super::super::sse::SseEvent {
                    event_type: "message".to_string(),
                    data: serde_json::json!({
                        "subscription_id": "sub-1",
                        "topic": "x0x/topic",
                        "payload": BASE64.encode(b"secret"),
                        "seq": seq,
                    }),
                })
                .expect("broadcast receiver");
            state
                .broadcast_tx
                .send(super::super::sse::SseEvent {
                    event_type: "test.noise".to_string(),
                    data: serde_json::json!({ "seq": seq }),
                })
                .expect("broadcast receiver");
        };

        send_dropped(&state, 0);
        for (idx, (event_type, data)) in expected.iter().enumerate() {
            state
                .broadcast_tx
                .send(super::super::sse::SseEvent {
                    event_type: (*event_type).to_string(),
                    data: data.clone(),
                })
                .expect("broadcast receiver");
            send_dropped(&state, (idx + 1) as u32);

            let frame = next_ws_json(&mut ws).await;
            assert_eq!(
                frame,
                serde_json::json!({
                    "type": event_type,
                    "data": data,
                }),
                "unexpected WS frame for {event_type}"
            );
        }

        assert_no_extra_ws_frames(&mut ws).await?;

        let _ = shutdown.send(());
        Ok(())
    }

    async fn assert_no_extra_ws_frames<S>(ws: &mut S) -> anyhow::Result<()>
    where
        S: futures_util::Stream<
                Item = Result<
                    tokio_tungstenite::tungstenite::Message,
                    tokio_tungstenite::tungstenite::Error,
                >,
            > + Unpin,
    {
        while let Ok(Some(Ok(msg))) = tokio::time::timeout(
            Duration::from_millis(100),
            futures_util::StreamExt::next(ws),
        )
        .await
        {
            if let tokio_tungstenite::tungstenite::Message::Text(text) = msg {
                let val: serde_json::Value = serde_json::from_str(&text)?;
                if val["type"] == "pong" {
                    continue;
                }
                anyhow::bail!("unexpected extra WS frame: {val}");
            }
        }
        Ok(())
    }

    #[test]
    fn owner_synced_names_only_session_readable_registers_to_a_session() {
        let event = || super::super::sse::SseEvent {
            event_type: "owner.synced".to_string(),
            data: serde_json::json!({ "registers": ["devices", "home", "names", "policies"] }),
        };
        assert_eq!(
            redact_passthrough_for_actor(event(), false).data["registers"],
            serde_json::json!(["devices", "home"])
        );
        assert_eq!(
            redact_passthrough_for_actor(event(), true).data,
            event().data
        );
    }

    #[test]
    fn harness_names_and_key_move_events_are_forwarded_on_ws() {
        for event_type in [
            "harness.any",
            "harness_unread_manual_wake",
            "names.suggestion_received",
            "names.changed",
            "key_move.activated",
            "grant.received",
            "group.secure_message",
            "file:progress",
        ] {
            assert!(is_ws_passthrough_broadcast_type(event_type), "{event_type}");
        }
    }

    #[test]
    fn ws_passthrough_predicate_excludes_dedicated_outbound_types() {
        assert!(!is_ws_passthrough_broadcast_type(
            super::super::sse::GROUP_JOIN_REQUEST_EVENT
        ));
        assert!(!is_ws_passthrough_broadcast_type(
            super::super::sse::DIRECT_REQUEST_EVENT
        ));
        assert!(!is_ws_passthrough_broadcast_type(
            super::super::data_read::GRANT_DATA_CHANGED_EVENT
        ));
        assert!(!is_ws_passthrough_broadcast_type(
            super::super::data_read::GRANT_DATA_RESYNC_EVENT
        ));
        assert!(!is_ws_passthrough_broadcast_type(
            super::super::system_events::HEALTH_VERDICT_EVENT
        ));
        assert!(!is_ws_passthrough_broadcast_type(
            super::super::system_events::UPGRADE_STATE_EVENT
        ));
        assert!(!is_ws_passthrough_broadcast_type(
            super::super::report::REPORT_RECEIVED_EVENT
        ));
        assert!(!is_ws_passthrough_broadcast_type(
            super::super::routes::direct_outbox::DIRECT_SEND_EXPIRED_EVENT
        ));
        assert!(!is_ws_passthrough_broadcast_type(
            super::super::routes::direct_outbox::DIRECT_SEND_DELIVERED_EVENT
        ));
        assert!(!is_ws_passthrough_broadcast_type(
            super::super::system_events::NETWORK_RESUME_EVENT
        ));
        assert!(is_ws_passthrough_broadcast_type(
            "group.join_request.resolved"
        ));
        assert!(is_ws_passthrough_broadcast_type("direct.request.accepted"));
    }

    #[test]
    fn ws_session_token_withholds_durable_owner_only_broadcast_events() -> anyhow::Result<()> {
        // Debug builds blow the default 2 MiB test-thread stack inside MLS group creation.
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(16 * 1024 * 1024)
                    .enable_all()
                    .build()
                    .expect("build tokio runtime");
                rt.block_on(async {
                    let (state, _dir) = isolated_ws_test_state().await;
                    let home_gid = super::super::sse::tests::install_request_access_group(
                        &state,
                        b"ws-home-passthrough",
                        "home-grp",
                        true,
                    )
                    .await;
                    let pub_gid = super::super::sse::tests::install_request_access_group(
                        &state,
                        b"ws-pub-passthrough",
                        "pub-grp",
                        false,
                    )
                    .await;

                    let (session_addr, session_shutdown) =
                        spawn_test_ws_server(Arc::clone(&state), false).await;
                    let (owner_addr, owner_shutdown) =
                        spawn_test_ws_server(Arc::clone(&state), true).await;

                    let (mut ws_session, _) =
                        tokio_tungstenite::connect_async(format!("ws://{session_addr}/ws")).await?;
                    assert_eq!(next_ws_json(&mut ws_session).await["type"], "connected");

                    let (mut ws_owner, _) =
                        tokio_tungstenite::connect_async(format!("ws://{owner_addr}/ws")).await?;
                    assert_eq!(next_ws_json(&mut ws_owner).await["type"], "connected");

                    let durable_only: Vec<(&str, serde_json::Value)> = vec![
                        (
                            "rider:refreshed",
                            serde_json::json!({ "token_id": 2, "family_id": 1 }),
                        ),
                        (
                            "rider:refresh_vetoed",
                            serde_json::json!({ "family_id": 1 }),
                        ),
                        (
                            "rider:token_reuse_revoked",
                            serde_json::json!({ "family_id": 1 }),
                        ),
                        (
                            "grant.received",
                            serde_json::json!({ "grant_id": "aa".repeat(32) }),
                        ),
                        (
                            "owner.synced",
                            serde_json::json!({ "registers": ["names", "policies"] }),
                        ),
                        ("owner.synced", serde_json::json!({})),
                        (
                            "grant.issued",
                            serde_json::json!({ "grant_id": "ab".repeat(32) }),
                        ),
                        ("names.changed", serde_json::json!({ "kinds": ["pins"] })),
                        (
                            "names.suggestion_received",
                            serde_json::json!({ "label": "bob" }),
                        ),
                        (
                            "key_move.activated",
                            serde_json::json!({ "agent_id": "66".repeat(32) }),
                        ),
                        ("harness.other", serde_json::json!({})),
                        (
                            "group.secure_message",
                            serde_json::json!({
                                "group_id": "ff".repeat(32),
                                "msg_id": "11".repeat(32),
                            }),
                        ),
                        (
                            "system.revocation_status",
                            serde_json::json!({ "revocation_resync_required": false }),
                        ),
                        (
                            "group.join_request.resolved",
                            serde_json::json!({
                                "group_id": home_gid,
                                "request_id": "home-jr-1",
                            }),
                        ),
                        (
                            "group.member_changed",
                            serde_json::json!({
                                "group_id": "ff".repeat(32),
                                "agent_id": "66".repeat(32),
                                "action": "added",
                            }),
                        ),
                        (
                            "group.member_changed",
                            serde_json::json!({
                                "agent_id": "66".repeat(32),
                                "action": "added",
                            }),
                        ),
                        (
                            "kv:changed",
                            serde_json::json!({
                                "store_id": format!("x0x/group/{home_gid}/kv/s1"),
                                "origins": ["local"],
                            }),
                        ),
                        (
                            "kv:changed",
                            serde_json::json!({
                                "store_id": "x0x/group/unknown-group/kv/s1",
                                "origins": ["remote"],
                            }),
                        ),
                        (
                            "task:changed",
                            serde_json::json!({
                                "list_id": format!("x0x.group.{home_gid}.symphony.t1"),
                                "origins": ["local"],
                            }),
                        ),
                        (
                            "task:changed",
                            serde_json::json!({
                                "list_id": format!("x0x/group/{home_gid}/tasks/t1"),
                                "origins": ["remote"],
                            }),
                        ),
                        ("kv:changed", serde_json::json!({})),
                        ("kv:changed", serde_json::json!({ "store_id": "" })),
                        ("task:changed", serde_json::json!({ "list_id": null })),
                    ];
                    for (event_type, data) in &durable_only {
                        state
                            .broadcast_tx
                            .send(super::super::sse::SseEvent {
                                event_type: (*event_type).to_string(),
                                data: data.clone(),
                            })
                            .expect("broadcast receiver");
                        let owner_frame = next_ws_json(&mut ws_owner).await;
                        assert_eq!(
                            owner_frame,
                            serde_json::json!({
                                "type": event_type,
                                "data": data,
                            }),
                            "durable owner missed {event_type}"
                        );
                    }

                    let malformed = [
                        serde_json::json!({}),
                        serde_json::json!(null),
                        serde_json::json!({ "origins": ["local"] }),
                        serde_json::json!({ "lagged": true }),
                        serde_json::json!({ "store_id": "" }),
                        serde_json::json!({ "list_id": "" }),
                        serde_json::json!({ "topic": "" }),
                        serde_json::json!({ "group_id": "" }),
                        serde_json::json!({ "store_id": "", "lagged": true }),
                        serde_json::json!({ "store_id": "s1", "topic": "" }),
                        serde_json::json!({ "store_id": null }),
                        serde_json::json!({ "list_id": null }),
                        serde_json::json!({ "store_id": null, "lagged": false }),
                        serde_json::json!({ "store_id": null, "lagged": "true" }),
                        serde_json::json!({ "topic": null, "lagged": true }),
                        serde_json::json!({ "group_id": null }),
                        serde_json::json!({ "group_id": null, "store_id": "s1" }),
                        serde_json::json!({ "group_id": null, "store_id": null, "lagged": true }),
                        serde_json::json!({ "group_id": pub_gid, "store_id": null, "lagged": true }),
                        serde_json::json!({ "store_id": null, "list_id": "l1", "lagged": true }),
                        serde_json::json!({ "store_id": 7 }),
                    ];
                    for data in malformed {
                        for event_type in ["kv:changed", "kv:evicted", "task:changed"] {
                            let event = super::super::sse::SseEvent {
                                event_type: event_type.to_string(),
                                data: data.clone(),
                            };
                            assert!(
                                !passthrough_broadcast_visible_to_actor(&state, &event, false)
                                    .await,
                                "session token must not see {event_type} {data}"
                            );
                            assert!(
                                passthrough_broadcast_visible_to_actor(&state, &event, true).await,
                                "durable owner must see {event_type} {data}"
                            );
                        }
                    }

                    let visible: Vec<(&str, serde_json::Value)> = vec![
                        (
                            "identity.revoked",
                            serde_json::json!({
                                "kind": "agent",
                                "agent_id": "99".repeat(32),
                            }),
                        ),
                        (
                            "owner.synced",
                            serde_json::json!({ "registers": ["devices", "home"] }),
                        ),
                        (
                            "group.discovered",
                            serde_json::json!({ "group_id": "ee".repeat(32) }),
                        ),
                        (
                            "group.secure_message",
                            serde_json::json!({
                                "group_id": pub_gid,
                                "msg_id": "12".repeat(32),
                            }),
                        ),
                        (
                            "kv:changed",
                            serde_json::json!({ "store_id": null, "lagged": true }),
                        ),
                        (
                            "task:changed",
                            serde_json::json!({ "list_id": null, "lagged": true }),
                        ),
                        (
                            "kv:evicted",
                            serde_json::json!({
                                "group_id": pub_gid,
                                "store_id": "s1",
                                "key": "k1",
                                "evicted_keys": ["k0"],
                            }),
                        ),
                        (
                            "group.member_changed",
                            serde_json::json!({
                                "group_id": home_gid,
                                "agent_id": "66".repeat(32),
                                "action": "added",
                            }),
                        ),
                        (
                            "group.join_request.resolved",
                            serde_json::json!({
                                "group_id": pub_gid,
                                "request_id": "pub-jr-1",
                            }),
                        ),
                        (
                            "group.member_changed",
                            serde_json::json!({
                                "group_id": pub_gid,
                                "agent_id": "66".repeat(32),
                                "action": "added",
                            }),
                        ),
                        (
                            "kv:changed",
                            serde_json::json!({
                                "store_id": format!("x0x/group/{pub_gid}/kv/s1"),
                                "origins": ["local"],
                            }),
                        ),
                        (
                            "kv:changed",
                            serde_json::json!({
                                "store_id": "s1",
                                "origins": ["local"],
                            }),
                        ),
                        (
                            "task:changed",
                            serde_json::json!({
                                "list_id": format!("x0x.group.{pub_gid}.symphony.t1"),
                                "origins": ["remote"],
                            }),
                        ),
                        (
                            "task:changed",
                            serde_json::json!({
                                "list_id": "list-1",
                                "origins": ["local"],
                            }),
                        ),
                        (
                            "file:offer",
                            serde_json::json!({
                                "transfer_id": "00000000-0000-4000-8000-000000000009",
                                "filename": "note.txt",
                                "size": 12,
                                "sender": "bb".repeat(32),
                            }),
                        ),
                        (
                            "presence.online",
                            serde_json::json!({ "agent_id": "88".repeat(32) }),
                        ),
                        (
                            "direct_send.delivered",
                            serde_json::json!({ "logical_id": "msg-9", "late": false }),
                        ),
                        (
                            "direct.request.accepted",
                            serde_json::json!({ "id": "dm-req-9" }),
                        ),
                        (
                            "status",
                            serde_json::json!({
                                "revocation_resync_required": true,
                                "message": "resync",
                            }),
                        ),
                    ];
                    for (event_type, data) in &visible {
                        state
                            .broadcast_tx
                            .send(super::super::sse::SseEvent {
                                event_type: (*event_type).to_string(),
                                data: data.clone(),
                            })
                            .expect("broadcast receiver");
                        let expected = serde_json::json!({
                            "type": event_type,
                            "data": data,
                        });
                        assert_eq!(
                            next_ws_json(&mut ws_owner).await,
                            expected,
                            "durable owner missed {event_type}"
                        );
                        assert_eq!(
                            next_ws_json(&mut ws_session).await,
                            expected,
                            "session socket mismatch on {event_type}"
                        );
                    }
                    assert_no_extra_ws_frames(&mut ws_owner).await?;
                    assert_no_extra_ws_frames(&mut ws_session).await?;

                    let _ = session_shutdown.send(());
                    let _ = owner_shutdown.send(());
                    Ok(())
                })
            })
            .expect("spawn test thread")
            .join()
            .expect("join test thread")
    }

    #[test]
    fn ws_direct_forwards_passthrough_withholds_durable_only_and_dedupes_direct_request(
    ) -> anyhow::Result<()> {
        // Debug builds blow the default 2 MiB test-thread stack inside MLS group creation.
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(16 * 1024 * 1024)
                    .enable_all()
                    .build()
                    .expect("build tokio runtime");
                rt.block_on(async {
                    let (state, _dir) = isolated_ws_test_state().await;
                    let home_gid = super::super::sse::tests::install_request_access_group(
                        &state,
                        b"ws-direct-home",
                        "direct-home-grp",
                        true,
                    )
                    .await;
                    let pub_gid = super::super::sse::tests::install_request_access_group(
                        &state,
                        b"ws-direct-pub",
                        "direct-pub-grp",
                        false,
                    )
                    .await;

                    let (owner_addr, owner_shutdown) =
                        spawn_test_ws_server(Arc::clone(&state), true).await;
                    let (session_addr, session_shutdown) =
                        spawn_test_ws_server(Arc::clone(&state), false).await;

                    let (mut ws_owner, _) =
                        tokio_tungstenite::connect_async(format!("ws://{owner_addr}/ws/direct"))
                            .await?;
                    assert_eq!(next_ws_json(&mut ws_owner).await["type"], "connected");

                    let (mut ws_session, _) =
                        tokio_tungstenite::connect_async(format!("ws://{session_addr}/ws/direct"))
                            .await?;
                    assert_eq!(next_ws_json(&mut ws_session).await["type"], "connected");

                    let now_ms = crate::dm::now_unix_ms();
                    let crate::dm_requests::EnqueueOutcome::Inserted(dm_id) = state
                        .dm_requests
                        .enqueue_async(ws_sample_dm_request(0x82, 1, now_ms), now_ms)
                        .await
                        .map_err(anyhow::Error::msg)?
                    else {
                        anyhow::bail!("expected Inserted");
                    };

                    for ws in [&mut ws_owner, &mut ws_session] {
                        let req_frame = next_ws_json(ws).await;
                        assert_eq!(req_frame["type"], "direct.request");
                        assert_eq!(req_frame["data"]["id"], dm_id);
                    }

                    state
                        .broadcast_tx
                        .send(super::super::sse::SseEvent {
                            event_type: "direct.request".to_string(),
                            data: serde_json::json!({ "id": dm_id, "duplicate": true }),
                        })
                        .expect("broadcast receiver");

                    let durable_only: Vec<(&str, serde_json::Value)> = vec![
                        (
                            "rider:refreshed",
                            serde_json::json!({ "token_id": 4, "family_id": 2 }),
                        ),
                        (
                            "owner.synced",
                            serde_json::json!({ "registers": ["names"] }),
                        ),
                        (
                            "kv:changed",
                            serde_json::json!({
                                "store_id": format!("x0x/group/{home_gid}/kv/s1"),
                                "origins": ["local"],
                            }),
                        ),
                    ];
                    for (event_type, data) in &durable_only {
                        state
                            .broadcast_tx
                            .send(super::super::sse::SseEvent {
                                event_type: (*event_type).to_string(),
                                data: data.clone(),
                            })
                            .expect("broadcast receiver");
                        assert_eq!(
                            next_ws_json(&mut ws_owner).await,
                            serde_json::json!({
                                "type": event_type,
                                "data": data,
                            }),
                            "/ws/direct durable owner missed {event_type}"
                        );
                    }

                    let visible: Vec<(&str, serde_json::Value)> = vec![
                        (
                            "identity.revoked",
                            serde_json::json!({ "kind": "agent", "agent_id": "aa".repeat(32) }),
                        ),
                        (
                            "direct.request.accepted",
                            serde_json::json!({ "id": dm_id }),
                        ),
                        (
                            "group.member_changed",
                            serde_json::json!({
                                "group_id": home_gid,
                                "agent_id": "bb".repeat(32),
                                "action": "added",
                            }),
                        ),
                        (
                            "group.member_changed",
                            serde_json::json!({
                                "group_id": pub_gid,
                                "agent_id": "cc".repeat(32),
                                "action": "added",
                            }),
                        ),
                        (
                            "kv:changed",
                            serde_json::json!({
                                "store_id": "s1",
                                "origins": ["remote"],
                            }),
                        ),
                        (
                            "file:complete",
                            serde_json::json!({
                                "transfer_id": "00000000-0000-4000-8000-000000000010",
                                "filename": "report.txt",
                                "sha256": "dd".repeat(32),
                                "path": "/tmp/report.txt",
                            }),
                        ),
                        (
                            "status",
                            serde_json::json!({
                                "revocation_resync_required": false,
                                "message": "ok",
                            }),
                        ),
                    ];
                    for (event_type, data) in &visible {
                        state
                            .broadcast_tx
                            .send(super::super::sse::SseEvent {
                                event_type: (*event_type).to_string(),
                                data: data.clone(),
                            })
                            .expect("broadcast receiver");
                        let expected = serde_json::json!({
                            "type": event_type,
                            "data": data,
                        });
                        assert_eq!(
                            next_ws_json(&mut ws_owner).await,
                            expected,
                            "/ws/direct durable owner missed {event_type}"
                        );
                        assert_eq!(
                            next_ws_json(&mut ws_session).await,
                            expected,
                            "/ws/direct session mismatch on {event_type}"
                        );
                    }
                    assert_no_extra_ws_frames(&mut ws_owner).await?;
                    assert_no_extra_ws_frames(&mut ws_session).await?;

                    let _ = owner_shutdown.send(());
                    let _ = session_shutdown.send(());
                    Ok(())
                })
            })
            .expect("spawn test thread")
            .join()
            .expect("join test thread")
    }

    #[tokio::test]
    async fn ws_session_token_group_lifecycle_visibility_matches_events() -> anyhow::Result<()> {
        use crate::groups::{GroupInfo, GroupMemberState, GroupRole};
        use crate::mls::SecureGroupPlane;
        use tower::ServiceExt as _;

        type Frames = Vec<serde_json::Value>;

        async fn ws_frames_until_status<S>(ws: &mut S) -> Frames
        where
            S: futures_util::Stream<
                    Item = Result<
                        tokio_tungstenite::tungstenite::Message,
                        tokio_tungstenite::tungstenite::Error,
                    >,
                > + Unpin,
        {
            let mut frames = Vec::new();
            loop {
                let frame = next_ws_json(ws).await;
                if frame["type"] == "status" {
                    return frames;
                }
                frames.push(frame);
            }
        }

        let (state, _dir) = isolated_ws_test_state().await;
        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        let other_hex = "66".repeat(32);

        let active_gid = "a1".repeat(32);
        let awaiting_gid = "a2".repeat(32);
        let pending_gid = "a3".repeat(32);
        let home_gid = "a4".repeat(32);
        let unknown_gid = "a5".repeat(32);
        {
            let mut groups = state.named_groups.write().await;
            for gid in [&active_gid, &awaiting_gid, &pending_gid, &home_gid] {
                let mut info = GroupInfo::new(
                    "lifecycle".to_string(),
                    String::new(),
                    crate::identity::AgentId([0x99; 32]),
                    gid.clone(),
                );
                info.add_member(local_hex.clone(), GroupRole::Member, None, None);
                if *gid == awaiting_gid {
                    info.secure_plane = SecureGroupPlane::TreeKem;
                }
                if *gid == pending_gid {
                    info.members_v2
                        .get_mut(&local_hex)
                        .expect("local seat")
                        .state = GroupMemberState::Pending;
                }
                if *gid == home_gid {
                    info.home = Some(crate::groups::HomeMetadata {
                        primary_agent: local_hex.clone(),
                        placements: std::collections::BTreeMap::new(),
                        provisioned_at_ms: 1,
                    });
                }
                groups.insert(gid.clone(), info);
            }
        }

        let member_changed = |gid: &str, agent: &str| {
            serde_json::json!({
                "type": "group.member_changed",
                "data": {
                    "group_id": gid,
                    "agent_id": agent,
                    "action": "added",
                    "origin": "invite",
                    "invite_id": "77".repeat(32),
                    "inviter": "88".repeat(32),
                },
            })
        };
        let home_member_changed = |agent: &str| {
            serde_json::json!({
                "type": "group.member_changed",
                "data": { "group_id": home_gid, "agent_id": agent, "action": "added" },
            })
        };
        let plain = |event_type: &str, gid: &str| {
            serde_json::json!({
                "type": event_type,
                "data": { "group_id": gid, "secure_plane": "gss" },
            })
        };

        let mut sent: Frames = Vec::new();
        for gid in [
            &active_gid,
            &awaiting_gid,
            &pending_gid,
            &home_gid,
            &unknown_gid,
        ] {
            for event_type in [
                "group.join_status",
                "group.keys_ready",
                "group.epoch_changed",
                "group.join_request_outcome",
                "group.updated",
            ] {
                sent.push(plain(event_type, gid));
            }
            sent.push(member_changed(gid, &other_hex));
            sent.push(member_changed(gid, &local_hex));
        }
        for event_type in ["group.keys_ready", "group.epoch_changed"] {
            sent.push(serde_json::json!({
                "type": event_type,
                "data": { "group_id": active_gid, "secure_plane": "mls" },
            }));
        }

        let session_visible: Frames = vec![
            plain("group.join_status", &active_gid),
            plain("group.keys_ready", &active_gid),
            plain("group.epoch_changed", &active_gid),
            plain("group.join_request_outcome", &active_gid),
            plain("group.updated", &active_gid),
            member_changed(&active_gid, &other_hex),
            member_changed(&active_gid, &local_hex),
            plain("group.join_status", &awaiting_gid),
            plain("group.keys_ready", &awaiting_gid),
            plain("group.join_request_outcome", &awaiting_gid),
            member_changed(&awaiting_gid, &local_hex),
            plain("group.join_status", &pending_gid),
            plain("group.join_request_outcome", &pending_gid),
            member_changed(&pending_gid, &local_hex),
            plain("group.join_status", &home_gid),
            plain("group.keys_ready", &home_gid),
            plain("group.epoch_changed", &home_gid),
            plain("group.updated", &home_gid),
            home_member_changed(&other_hex),
            home_member_changed(&local_hex),
            plain("group.join_status", &unknown_gid),
            plain("group.join_request_outcome", &unknown_gid),
            member_changed(&unknown_gid, &local_hex),
        ];

        for (durable, expected) in [(false, &session_visible), (true, &sent)] {
            let (addr, shutdown) = spawn_test_ws_server(Arc::clone(&state), durable).await;
            let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws")).await?;
            assert_eq!(next_ws_json(&mut ws).await["type"], "connected");
            let (mut ws_direct, _) =
                tokio_tungstenite::connect_async(format!("ws://{addr}/ws/direct")).await?;
            assert_eq!(next_ws_json(&mut ws_direct).await["type"], "connected");

            let events_app = axum::Router::new()
                .route("/events", axum::routing::get(super::super::sse::events_sse))
                .layer(axum::Extension(
                    crate::server::rider_auth::ActorContext::Owner { durable },
                ))
                .with_state(Arc::clone(&state));
            let response = events_app
                .oneshot(axum::http::Request::get("/events").body(axum::body::Body::empty())?)
                .await?;
            let mut sse = response.into_body().into_data_stream();

            let mut sse_frames: Frames = Vec::new();
            let mut ws_frames: Frames = Vec::new();
            let mut ws_direct_frames: Frames = Vec::new();
            // Small batches stay under the fixture's broadcast channel capacity.
            for batch in sent.chunks(7) {
                for event in batch {
                    state
                        .broadcast_tx
                        .send(super::super::sse::SseEvent {
                            event_type: event["type"].as_str().expect("type").to_string(),
                            data: event["data"].clone(),
                        })
                        .expect("broadcast receiver");
                }
                state
                    .broadcast_tx
                    .send(super::super::sse::SseEvent {
                        event_type: "status".to_string(),
                        data: serde_json::json!({}),
                    })
                    .expect("broadcast receiver");

                let sse_text =
                    super::super::sse::tests::read_sse_until(&mut sse, "event: status").await;
                for line in sse_text.lines() {
                    if let Some(data) = line.strip_prefix("data: ") {
                        let frame: serde_json::Value = serde_json::from_str(data)?;
                        if frame["type"] != "status" {
                            sse_frames.push(frame);
                        }
                    }
                }
                ws_frames.extend(ws_frames_until_status(&mut ws).await);
                ws_direct_frames.extend(ws_frames_until_status(&mut ws_direct).await);
            }

            assert_eq!(&sse_frames, expected, "/events, durable={durable}");
            assert_eq!(&ws_frames, expected, "/ws, durable={durable}");
            assert_eq!(&ws_direct_frames, expected, "/ws/direct, durable={durable}");
            let _ = shutdown.send(());
        }
        Ok(())
    }

    #[test]
    fn events_sse_session_token_broadcast_filter_matches_ws() -> anyhow::Result<()> {
        // Debug builds blow the default 2 MiB test-thread stack inside MLS group creation.
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(16 * 1024 * 1024)
                    .enable_all()
                    .build()
                    .expect("build tokio runtime")
                    .block_on(events_sse_session_token_broadcast_filter_matches_ws_inner())
            })
            .expect("spawn test thread")
            .join()
            .expect("join test thread")
    }

    async fn events_sse_session_token_broadcast_filter_matches_ws_inner() -> anyhow::Result<()> {
        use crate::server::rider_auth::ActorContext;

        async fn sse_frames_until(
            sse: &mut axum::body::BodyDataStream,
            needle: &str,
        ) -> Vec<serde_json::Value> {
            super::super::sse::tests::read_sse_until(sse, needle)
                .await
                .lines()
                .filter_map(|line| line.strip_prefix("data: "))
                .map(|data| serde_json::from_str(data).expect("SSE frame JSON"))
                .collect()
        }

        let (state, _dir) = isolated_ws_test_state().await;
        let home_gid = super::super::sse::tests::install_request_access_group(
            &state,
            b"events-parity-home",
            "home-grp",
            true,
        )
        .await;
        let pub_gid = super::super::sse::tests::install_request_access_group(
            &state,
            b"events-parity-pub",
            "pub-grp",
            false,
        )
        .await;

        let frame = |event_type: &str, data: serde_json::Value| serde_json::json!({ "type": event_type, "data": data });
        let withheld = [
            frame(
                "rider:token_reuse_revoked",
                serde_json::json!({ "family_id": 1 }),
            ),
            frame("rider:refreshed", serde_json::json!({ "family_id": 1 })),
            frame(
                "rider:refresh_vetoed",
                serde_json::json!({ "family_id": 1 }),
            ),
            frame(
                "owner.synced",
                serde_json::json!({ "registers": ["names"] }),
            ),
            frame("names.changed", serde_json::json!({ "kinds": ["pins"] })),
            frame("key_move.activated", serde_json::json!({})),
            frame("grant.received", serde_json::json!({ "grant_id": "g1" })),
            frame(
                "system.revocation_status",
                serde_json::json!({ "revocation_resync_required": true }),
            ),
            frame("system.unknown", serde_json::json!({})),
            frame(
                "group.discovered",
                serde_json::json!({ "group_id": home_gid }),
            ),
            frame("group.discovered", serde_json::json!({})),
            frame(
                "kv:changed",
                serde_json::json!({ "store_id": format!("x0x/group/{home_gid}/kv/s1") }),
            ),
            frame("kv:changed", serde_json::json!({})),
            frame(
                "task:changed",
                serde_json::json!({ "list_id": format!("x0x.group.{home_gid}.symphony.t1") }),
            ),
        ];
        let visible = [
            frame("identity.revoked", serde_json::json!({ "kind": "agent" })),
            frame(
                "owner.synced",
                serde_json::json!({ "registers": ["devices"] }),
            ),
            frame(
                "group.discovered",
                serde_json::json!({ "group_id": pub_gid }),
            ),
            frame(
                "group.discovered",
                serde_json::json!({ "group_id": "ee".repeat(32) }),
            ),
            frame(
                "kv:changed",
                serde_json::json!({ "store_id": format!("x0x/group/{pub_gid}/kv/s1") }),
            ),
            frame(
                "kv:changed",
                serde_json::json!({ "store_id": null, "lagged": true }),
            ),
            frame("task:changed", serde_json::json!({ "list_id": "list-1" })),
            frame("file:offer", serde_json::json!({ "transfer_id": "t1" })),
            frame("presence.online", serde_json::json!({ "agent_id": "a1" })),
            frame(
                "direct_send.delivered",
                serde_json::json!({ "logical_id": "m1" }),
            ),
            frame("direct.request.accepted", serde_json::json!({ "id": "r1" })),
            frame("call.state", serde_json::json!({ "call_id": "c1" })),
            frame(
                "system.health_verdict",
                serde_json::json!({ "verdict": "degraded" }),
            ),
            frame(
                "system.upgrade_state",
                serde_json::json!({ "state": "degraded" }),
            ),
            frame(
                "system.report_received",
                serde_json::json!({ "report_id": "r1" }),
            ),
            frame(
                "system.network_resume",
                serde_json::json!({ "reason": "sleep_wake" }),
            ),
        ];
        let sent: Vec<_> = withheld.iter().chain(&visible).cloned().collect();

        for (actor, ws_durable, expected) in [
            (Some(ActorContext::Owner { durable: true }), true, &sent[..]),
            (
                Some(ActorContext::Owner { durable: false }),
                false,
                &visible[..],
            ),
            (None, false, &visible[..]),
        ] {
            let (addr, shutdown) = spawn_test_ws_server(Arc::clone(&state), ws_durable).await;
            let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws")).await?;
            assert_eq!(next_ws_json(&mut ws).await["type"], "connected");

            let mut streams = Vec::new();
            for params in [serde_json::json!({}), serde_json::json!({ "backfill": 5 })] {
                let backfill = params.get("backfill").is_some();
                let mut sse = super::super::sse::events_sse(
                    State(Arc::clone(&state)),
                    actor.clone().map(axum::extract::Extension),
                    axum::extract::Query(serde_json::from_value(params)?),
                )
                .await
                .into_response()
                .into_body()
                .into_data_stream();
                if backfill {
                    assert_eq!(
                        sse_frames_until(&mut sse, "event: live").await,
                        [frame("live", serde_json::json!({}))]
                    );
                }
                streams.push((backfill, sse, Vec::new()));
            }

            let mut ws_frames = Vec::new();
            // Small batches stay under the fixture's broadcast channel capacity.
            for batch in sent.chunks(7) {
                let end = frame("status", serde_json::json!({}));
                for event in batch.iter().chain(std::iter::once(&end)) {
                    state
                        .broadcast_tx
                        .send(super::super::sse::SseEvent {
                            event_type: event["type"].as_str().expect("type").to_string(),
                            data: event["data"].clone(),
                        })
                        .expect("broadcast receiver");
                }
                loop {
                    let mut received = next_ws_json(&mut ws).await;
                    if received == end {
                        break;
                    }
                    if received["type"] == "call.state" {
                        received = frame("call.state", received["call"].take());
                    }
                    ws_frames.push(received);
                }
                for (_, sse, frames) in &mut streams {
                    let mut received = sse_frames_until(sse, "event: status").await;
                    assert_eq!(received.pop(), Some(end.clone()));
                    frames.extend(received);
                }
            }

            assert_eq!(ws_frames, expected, "/ws, actor={actor:?}");
            for (backfill, _, frames) in &streams {
                assert_eq!(
                    frames, expected,
                    "/events, actor={actor:?}, backfill={backfill}"
                );
            }
            let _ = shutdown.send(());
        }
        Ok(())
    }

    #[tokio::test]
    async fn ws_and_ws_direct_reject_rider_token_upgrade() -> anyhow::Result<()> {
        use axum::routing::get;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

        let (state, _dir) = isolated_ws_test_state().await;
        let all_scopes = crate::server::rider_auth::parse_rider_scopes(&[
            "gui:show".to_string(),
            "scratch:read".to_string(),
            "scratch:read_write".to_string(),
            "inbox:read".to_string(),
            "dm:read".to_string(),
            "dm:send".to_string(),
            "tasks:read".to_string(),
            "tasks:write".to_string(),
            "files:read".to_string(),
            "files:write".to_string(),
            "infer:use".to_string(),
        ])
        .map_err(anyhow::Error::msg)?;
        let (rider_token, _record) = state
            .rider_tokens
            .lock()
            .await
            .issue(
                "77".repeat(32),
                vec!["gg".repeat(32)],
                Some("rider-ws-probe".to_string()),
                300,
                "cert-digest".to_string(),
                None,
                None,
                crate::server::rider_auth::unix_now_secs(),
                all_scopes,
            )
            .await?;

        let app = axum::Router::new()
            .route("/ws", get(ws_handler))
            .route("/ws/direct", get(ws_direct_handler))
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&state),
                crate::server::auth::auth_middleware,
            ))
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        for path in ["/ws", "/ws/direct"] {
            let mut bearer_req = format!("ws://{addr}{path}").into_client_request()?;
            bearer_req.headers_mut().insert(
                axum::http::header::AUTHORIZATION,
                axum::http::HeaderValue::from_str(&format!("Bearer {rider_token}"))?,
            );
            match tokio_tungstenite::connect_async(bearer_req).await {
                Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                    assert_eq!(
                        resp.status(),
                        StatusCode::FORBIDDEN,
                        "rider bearer must be 403 on {path}"
                    );
                }
                other => anyhow::bail!("expected 403 HTTP error on {path}, got {other:?}"),
            }

            let query_url = format!("ws://{addr}{path}?token={rider_token}");
            match tokio_tungstenite::connect_async(query_url).await {
                Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                    assert_eq!(
                        resp.status(),
                        StatusCode::UNAUTHORIZED,
                        "rider query token must be 401 on {path}"
                    );
                }
                other => anyhow::bail!("expected 401 HTTP error on {path}, got {other:?}"),
            }
        }

        let unguarded_app = axum::Router::new()
            .route("/ws", get(ws_handler))
            .route("/ws/direct", get(ws_direct_handler))
            .layer(axum::Extension(
                crate::server::rider_auth::ActorContext::Rider {
                    sub_agent_id: "77".repeat(32),
                    token_id: 1,
                    token_hash: "88".repeat(32),
                    groups: vec!["gg".repeat(32)],
                    scopes: vec!["gui:show".to_string()],
                    stores: Vec::new(),
                },
            ))
            .with_state(Arc::clone(&state));
        let unguarded_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let unguarded_addr = unguarded_listener.local_addr()?;
        let (unguarded_shutdown_tx, unguarded_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(unguarded_listener, unguarded_app)
                .with_graceful_shutdown(async {
                    let _ = unguarded_shutdown_rx.await;
                })
                .await;
        });
        for path in ["/ws", "/ws/direct"] {
            match tokio_tungstenite::connect_async(format!("ws://{unguarded_addr}{path}")).await {
                Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                    assert_eq!(
                        resp.status(),
                        StatusCode::FORBIDDEN,
                        "handler-level Rider guard must reject {path}"
                    );
                }
                other => anyhow::bail!("expected handler-level 403 on {path}, got {other:?}"),
            }
        }
        let _ = unguarded_shutdown_tx.send(());

        let session = state.sessions.issue();
        for path in ["/ws", "/ws/direct"] {
            let (mut ws, _) =
                tokio_tungstenite::connect_async(format!("ws://{addr}{path}?token={session}"))
                    .await?;
            assert_eq!(next_ws_json(&mut ws).await["type"], "connected");
        }

        let _ = shutdown_tx.send(());
        Ok(())
    }

    #[tokio::test]
    async fn ws_a2a_wire_frames_and_events_require_the_durable_token() -> anyhow::Result<()> {
        use anyhow::Context as _;
        use axum::routing::get;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

        use super::super::sse::tests::{a2a_push_wire_frame, whitespace_led_a2a_push_wire_frame};

        let (state, _dir) = isolated_ws_test_state().await;
        let sender = crate::identity::AgentKeypair::generate()?.agent_id();
        let machine = crate::identity::MachineKeypair::generate()?.machine_id();
        let sender_hex = hex::encode(sender.as_bytes());
        let stored = [
            a2a_push_wire_frame("stored-token"),
            whitespace_led_a2a_push_wire_frame("stored-token"),
        ];
        let live = [
            a2a_push_wire_frame("live-token"),
            whitespace_led_a2a_push_wire_frame("live-token"),
        ];
        for (sent_at, payload) in (1_000..).zip(&stored) {
            let mut row = dm_history_row(
                &sender_hex,
                sender_hex.clone(),
                hex::encode(machine.as_bytes()),
                "",
                sent_at,
            );
            row.payload = payload.clone();
            row.msg_id = crate::history::HistoryRecord::compute_msg_id(None, &row.payload);
            state
                .agent
                .history()
                .context("history")?
                .store()
                .insert(&row)?;
        }

        let app = axum::Router::new()
            .route("/ws", get(ws_handler))
            .route("/ws/direct", get(ws_direct_handler))
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&state),
                crate::server::auth::auth_middleware,
            ))
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await });

        for durable in [false, true] {
            for (path, direct, a2a_allowed) in [
                ("/ws", false, durable),
                (
                    "/ws/direct?include_protocol=true&backfill=10",
                    true,
                    durable,
                ),
                ("/ws/direct?backfill=10", true, false),
            ] {
                let label = format!("{path}, durable={durable}");
                let request = if durable {
                    let mut request = format!("ws://{addr}{path}").into_client_request()?;
                    request.headers_mut().insert(
                        axum::http::header::AUTHORIZATION,
                        axum::http::HeaderValue::from_str(&format!("Bearer {}", state.api_token))?,
                    );
                    request
                } else {
                    let separator = if direct { '&' } else { '?' };
                    let session = state.sessions.issue();
                    format!("ws://{addr}{path}{separator}token={session}").into_client_request()?
                };
                let (mut ws, _) = tokio_tungstenite::connect_async(request).await?;
                assert_eq!(next_ws_json(&mut ws).await["type"], "connected", "{label}");

                let mut wire = Vec::new();
                if direct {
                    loop {
                        let frame = next_ws_json(&mut ws).await;
                        if frame["type"] == "live" {
                            break;
                        }
                        wire.push(frame);
                    }
                    for payload in live.iter().cloned().chain([b"chat".to_vec()]) {
                        state
                            .agent
                            .direct_messaging()
                            .handle_incoming(
                                machine,
                                sender,
                                payload,
                                true,
                                Some(crate::trust::TrustDecision::Accept),
                                None,
                            )
                            .await;
                    }
                    loop {
                        let frame = next_ws_json(&mut ws).await;
                        if frame["content_type"] == "chat" {
                            break;
                        }
                        wire.push(frame);
                    }
                }
                let wire: Vec<Vec<u8>> = wire
                    .iter()
                    .filter_map(|frame| frame["payload"].as_str())
                    .map(|payload| BASE64.decode(payload))
                    .collect::<Result<_, _>>()?;
                let expected_wire = if a2a_allowed && direct {
                    [stored.as_slice(), live.as_slice()].concat()
                } else {
                    Vec::new()
                };
                assert_eq!(wire, expected_wire, "{label}");

                for event_type in [
                    crate::server::a2a_events::A2A_STREAM_EVENT,
                    crate::server::a2a_events::A2A_STREAM_END_EVENT,
                    crate::server::a2a_events::A2A_PUSH_EVENT,
                    "status",
                ] {
                    let _ = state.broadcast_tx.send(super::super::sse::SseEvent {
                        event_type: event_type.to_string(),
                        data: serde_json::json!({ "sender": sender_hex }),
                    });
                }
                let mut events = Vec::new();
                loop {
                    let frame = next_ws_json(&mut ws).await;
                    let event_type = frame["type"].as_str().context("frame type")?.to_string();
                    if event_type == "status" {
                        break;
                    }
                    events.push(event_type);
                }
                let expected_events: &[&str] = if a2a_allowed {
                    &["a2a.stream", "a2a.stream_end", "a2a.push"]
                } else {
                    &[]
                };
                assert_eq!(events, expected_events, "{label}");
            }
        }
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn ws_lagged_broadcast_emits_broadcast_and_group_join_request_resync(
    ) -> anyhow::Result<()> {
        let (state, _dir) = isolated_ws_test_state().await;
        let (addr, shutdown) = spawn_test_ws_server(Arc::clone(&state), true).await;

        let (mut ws_general, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/ws")).await?;
        assert_eq!(next_ws_json(&mut ws_general).await["type"], "connected");
        let (mut ws_direct, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/ws/direct")).await?;
        assert_eq!(next_ws_json(&mut ws_direct).await["type"], "connected");
        let (mut ws_direct_protocol, _) = tokio_tungstenite::connect_async(format!(
            "ws://{addr}/ws/direct?include_protocol=true"
        ))
        .await?;
        assert_eq!(
            next_ws_json(&mut ws_direct_protocol).await["type"],
            "connected"
        );

        for i in 0..300u16 {
            let _ = state.broadcast_tx.send(super::super::sse::SseEvent {
                event_type: "message".to_string(),
                data: serde_json::json!({ "seq": i }),
            });
        }

        let without_a2a = HashSet::from(
            [
                "direct.request",
                "group.join_request",
                "grant.data_changed",
                "direct_send",
                "broadcast",
            ]
            .map(String::from),
        );
        let mut with_a2a = without_a2a.clone();
        with_a2a.insert("a2a".to_string());

        for (label, ws, expected) in [
            ("/ws", &mut ws_general, &with_a2a),
            ("/ws/direct", &mut ws_direct, &without_a2a),
            (
                "/ws/direct?include_protocol=true",
                &mut ws_direct_protocol,
                &with_a2a,
            ),
        ] {
            let mut streams = HashSet::new();
            while streams.len() < expected.len() {
                let val = next_ws_json(ws).await;
                if val["type"] == "resync" {
                    if let Some(s) = val["stream"].as_str() {
                        streams.insert(s.to_string());
                    }
                }
            }
            assert_eq!(&streams, expected, "{label} resync streams");
        }

        state
            .broadcast_tx
            .send(super::super::sse::SseEvent {
                event_type: "kv:changed".to_string(),
                data: serde_json::json!({
                    "store_id": "post-lag-store",
                    "origins": ["local"],
                }),
            })
            .expect("broadcast receiver");
        for ws in [&mut ws_general, &mut ws_direct_protocol] {
            let frame = next_ws_json(ws).await;
            assert_eq!(frame["type"], "kv:changed");
            assert_eq!(frame["data"]["store_id"], "post-lag-store");
        }
        // The forwarder queues the a2a resync before any later broadcast, so
        // reaching this event without one proves that it was withheld.
        loop {
            let frame = next_ws_json(&mut ws_direct).await;
            if frame["type"] == "kv:changed" {
                assert_eq!(frame["data"]["store_id"], "post-lag-store");
                break;
            }
            assert!(
                frame["type"] != "resync" || frame["stream"] != "a2a",
                "/ws/direct sent an a2a resync without include_protocol: {frame}"
            );
        }

        let _ = shutdown.send(());
        Ok(())
    }

    #[tokio::test]
    async fn ws_file_progress_and_join_request_lifecycle_burst_do_not_slow_close(
    ) -> anyhow::Result<()> {
        let (state, _dir) = isolated_ws_test_state().await;
        let (call_tx, mut call_rx) = mpsc::channel(WS_CRITICAL_FRAME_RESERVE + 2);
        let stats = Arc::new(WsOutboundStats::default());
        let slow_close = tokio_util::sync::CancellationToken::new();
        let counted = Arc::new(AtomicBool::new(false));
        let show_visible = Arc::new(AtomicBool::new(false));
        let seen_join = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let pending_resync = Arc::new(WsPendingResync::default());

        let gate = Arc::new(std::sync::Mutex::new(GateState {
            blocked: true,
            waker: None,
        }));
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut sink = GatedTestSink {
            gate: Arc::clone(&gate),
            sent: Arc::clone(&sent),
        };

        let writer_slow_close = slow_close.clone();
        let writer_pending_resync = Arc::clone(&pending_resync);
        let writer_handle = tokio::spawn(async move {
            run_ws_writer(
                &mut call_rx,
                &mut sink,
                &writer_slow_close,
                WS_SLOW_CLOSE_FLUSH_BUDGET,
                &writer_pending_resync,
            )
            .await;
        });

        let forwarder = spawn_navigation_forwarder(
            &state,
            state.broadcast_tx.subscribe(),
            None,
            call_tx.clone(),
            Arc::clone(&stats),
            slow_close.clone(),
            Arc::clone(&counted),
            show_visible,
            true,
            true,
            seen_join,
            GrantDataGate::default(),
            Arc::clone(&pending_resync),
        )
        .expect("spawn navigation forwarder");

        call_tx.send(WsOutbound::Pong).await?;
        let wait_waker = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if gate.lock().unwrap().waker.is_some() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < wait_waker,
                "timed out waiting for writer to stall in poll_flush"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // The test fixture's `broadcast_tx` holds 16 items; batch in groups of 8 so drops
        // occur in `call_tx` rather than `broadcast_tx` lag.
        for batch in 0..4u64 {
            for idx in 0..8u64 {
                let i = batch * 8 + idx;
                state
                    .broadcast_tx
                    .send(super::super::sse::SseEvent {
                        event_type: "file:progress".to_string(),
                        data: serde_json::json!({
                            "transfer_id": "00000000-0000-4000-8000-000000000077",
                            "bytes_transferred": i * 1024,
                            "total_size": 32 * 1024,
                        }),
                    })
                    .expect("broadcast receiver");
            }
            let expected_drops = (batch + 1) * 8 - 2;
            let progress_drop_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while stats.ws_outbound_dropped.load(Ordering::Relaxed) < expected_drops {
                assert!(
                    tokio::time::Instant::now() < progress_drop_deadline,
                    "timed out waiting for file:progress burst drops (batch {batch})"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        assert!(
            !slow_close.is_cancelled(),
            "file:progress burst must never trigger WS 1013 slow-consumer close"
        );
        assert_eq!(stats.ws_slow_consumer_closes.load(Ordering::Relaxed), 0);
        assert!(
            !pending_resync.has_pending(),
            "file:progress drops must not latch request/broadcast resync"
        );

        assert_eq!(call_tx.capacity(), WS_CRITICAL_FRAME_RESERVE);

        for i in 0..10u16 {
            state
                .broadcast_tx
                .send(super::super::sse::SseEvent {
                    event_type: "group.join_request.cancelled".to_string(),
                    data: serde_json::json!({
                        "group_id": "55".repeat(32),
                        "request_id": format!("jr-cancel-{i}"),
                    }),
                })
                .expect("broadcast receiver");
        }

        let join_drop_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while pending_resync.drops(ResyncStream::GroupJoinRequest) < 10 {
            assert!(
                tokio::time::Instant::now() < join_drop_deadline,
                "timed out waiting for group.join_request.* drops"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !slow_close.is_cancelled(),
            "group.join_request.* burst must never trigger WS 1013 slow-consumer close"
        );
        assert_eq!(stats.ws_slow_consumer_closes.load(Ordering::Relaxed), 0);

        for i in 0..10u16 {
            state
                .broadcast_tx
                .send(super::super::sse::SseEvent {
                    event_type: "file:request".to_string(),
                    data: serde_json::json!({
                        "transfer_id": format!("stranger-offer-{i}"),
                        "filename": "offer.bin",
                        "size": 12,
                        "sender": "bb".repeat(32),
                    }),
                })
                .expect("broadcast receiver");
        }
        let request_drop_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while pending_resync.drops(ResyncStream::Broadcast) < 10 {
            assert!(
                tokio::time::Instant::now() < request_drop_deadline,
                "timed out waiting for file:request drops"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(pending_resync.is_pending(ResyncStream::Broadcast));
        assert!(!slow_close.is_cancelled());

        for i in 0..10u16 {
            state
                .broadcast_tx
                .send(super::super::sse::SseEvent {
                    event_type: super::super::routes::direct_outbox::DIRECT_SEND_DELIVERED_EVENT
                        .to_string(),
                    data: serde_json::json!({ "logical_id": format!("late-{i}"), "late": true }),
                })
                .expect("broadcast receiver");
        }
        let delivered_drop_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while pending_resync.drops(ResyncStream::DirectSend) < 10 {
            assert!(
                tokio::time::Instant::now() < delivered_drop_deadline,
                "timed out waiting for direct_send.delivered drops"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!slow_close.is_cancelled());

        let critical = [
            (
                "file:complete",
                serde_json::json!({
                    "transfer_id": "00000000-0000-4000-8000-000000000077",
                    "filename": "done.bin",
                    "sha256": "ee".repeat(32),
                    "path": "/tmp/done.bin",
                }),
            ),
            (
                "kv:changed",
                serde_json::json!({ "store_id": "s1", "origins": ["local"] }),
            ),
        ];
        for (event_type, data) in &critical {
            state
                .broadcast_tx
                .send(super::super::sse::SseEvent {
                    event_type: (*event_type).to_string(),
                    data: data.clone(),
                })
                .expect("broadcast receiver");
        }
        let critical_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while call_tx.capacity() > WS_CRITICAL_FRAME_RESERVE - critical.len() {
            assert!(
                tokio::time::Instant::now() < critical_deadline,
                "timed out waiting for critical frames to use the reserve"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            feed_critical(&call_tx, WsOutbound::Pong, &stats, &slow_close, &counted),
            "keepalive must be queued while the sink is blocked"
        );
        assert!(
            gate.lock().unwrap().blocked,
            "critical frames must be queued before the sink drains"
        );
        assert!(!slow_close.is_cancelled());
        assert_eq!(stats.ws_slow_consumer_closes.load(Ordering::Relaxed), 0);

        {
            let mut guard = gate.lock().unwrap();
            guard.blocked = false;
            if let Some(waker) = guard.waker.take() {
                waker.wake();
            }
        }

        forwarder.abort();
        drop(call_tx);
        tokio::time::timeout(Duration::from_secs(2), writer_handle).await??;

        let frames: Vec<serde_json::Value> = sent
            .lock()
            .unwrap()
            .iter()
            .map(|msg| match msg {
                axum::extract::ws::Message::Text(txt) => {
                    serde_json::from_str(txt).expect("frame JSON")
                }
                other => panic!("unexpected non-text frame: {other:?}"),
            })
            .collect();
        let count = |expected: serde_json::Value| frames.iter().filter(|f| **f == expected).count();
        for (event_type, data) in &critical {
            assert_eq!(
                count(serde_json::json!({ "type": event_type, "data": data })),
                1,
                "{event_type} must survive the saturated queue"
            );
        }
        assert_eq!(count(serde_json::json!({ "type": "pong" })), 2);
        for stream in ["group.join_request", "direct_send", "broadcast"] {
            assert_eq!(
                count(serde_json::json!({ "type": "resync", "stream": stream })),
                1,
                "drops on {stream} must coalesce to one resync"
            );
        }
        assert_eq!(stats.ws_slow_consumer_closes.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[test]
    fn xx318_ws_outbound_frames_include_matching_rfc3339_utc_siblings() {
        const VECTOR_MS: u64 = 1_798_645_440_123;
        const VECTOR_UTC: &str = "2026-12-30T15:44:00.123Z";

        let dm = serde_json::to_value(WsOutbound::DirectMessage {
            sender: "aa".repeat(32),
            machine_id: "bb".repeat(32),
            payload: "aGVsbG8=".to_string(),
            content_type: "chat".to_string(),
            received_at: VECTOR_MS,
            received_at_utc: x0x_api::timestamp::try_format_utc_rfc3339_ms(VECTOR_MS),
            verified: true,
            trust_decision: Some("Accept".to_string()),
            observed_origin: None,
            direction: None,
            request_id: None,
            msg_id: None,
        })
        .expect("dm json");
        assert_eq!(dm["received_at"], VECTOR_MS);
        assert_eq!(dm["received_at_utc"], VECTOR_UTC);
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(dm["received_at_utc"].as_str().unwrap()),
            Some(VECTOR_MS)
        );

        let typing = serde_json::to_value(WsOutbound::DirectTyping {
            sender: "aa".repeat(32),
            machine_id: "bb".repeat(32),
            active: true,
            received_at_ms: VECTOR_MS,
            received_at_utc: x0x_api::timestamp::format_utc_rfc3339_ms(VECTOR_MS),
        })
        .expect("typing json");
        assert_eq!(typing["received_at_ms"], VECTOR_MS);
        assert_eq!(typing["received_at_utc"], VECTOR_UTC);
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(typing["received_at_utc"].as_str().unwrap()),
            Some(VECTOR_MS)
        );

        let topic_msg = serde_json::to_value(WsOutbound::Message {
            topic: "chat".to_string(),
            payload: "aGVsbG8=".to_string(),
            origin: Some("aa".repeat(32)),
            received_at: VECTOR_MS,
            received_at_utc: x0x_api::timestamp::try_format_utc_rfc3339_ms(VECTOR_MS),
            transport_msg_id: None,
            quarantine: None,
        })
        .expect("message json");
        assert_eq!(topic_msg["received_at"], VECTOR_MS);
        assert_eq!(topic_msg["received_at_utc"], VECTOR_UTC);
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(
                topic_msg["received_at_utc"].as_str().unwrap()
            ),
            Some(VECTOR_MS)
        );

        let mention = serde_json::to_value(WsOutbound::Mention {
            topic: "x0x.groups.public.g1".to_string(),
            group_id: "g1".to_string(),
            msg_id: "m1".to_string(),
            author_agent_id: "bb".repeat(32),
            reason: "mention".to_string(),
            mentions: vec!["cc".repeat(32)],
            timestamp: VECTOR_MS,
            timestamp_utc: x0x_api::timestamp::try_format_sender_utc_rfc3339_ms(VECTOR_MS),
            quarantine: None,
        })
        .expect("mention json");
        assert_eq!(mention["timestamp"], VECTOR_MS);
        assert_eq!(mention["timestamp_utc"], VECTOR_UTC);
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(mention["timestamp_utc"].as_str().unwrap()),
            Some(VECTOR_MS)
        );

        // Out-of-range sender timestamp (> year 9999) omits timestamp_utc.
        let future_mention = serde_json::to_value(WsOutbound::Mention {
            topic: "x0x.groups.public.g1".to_string(),
            group_id: "g1".to_string(),
            msg_id: "m2".to_string(),
            author_agent_id: "bb".repeat(32),
            reason: "mention".to_string(),
            mentions: vec!["cc".repeat(32)],
            timestamp: x0x_api::timestamp::MAX_RFC3339_UNIX_MS + 1,
            timestamp_utc: x0x_api::timestamp::try_format_sender_utc_rfc3339_ms(
                x0x_api::timestamp::MAX_RFC3339_UNIX_MS + 1,
            ),
            quarantine: None,
        })
        .expect("future mention json");
        assert!(future_mention.get("timestamp_utc").is_none());

        // Exercise the production live_topic_message constructor directly.
        let note = crate::gossip::pubsub::PubSubNotification {
            message: crate::gossip::pubsub::PubSubMessage {
                topic: "chat".to_string(),
                payload: bytes::Bytes::from_static(b"hello"),
                sender: Some(crate::identity::AgentId([0xaa; 32])),
                sender_public_key: None,
                verified: true,
                trust_level: None,
                raw_envelope: None,
            },
            transport_msg_id: None,
        };
        let live_frame = serde_json::to_value(live_topic_message("chat".to_string(), &note))
            .expect("live topic frame json");
        let live_ms = live_frame["received_at"]
            .as_u64()
            .expect("live received_at u64");
        let live_utc = live_frame["received_at_utc"]
            .as_str()
            .expect("live received_at_utc str");
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(live_utc),
            Some(live_ms),
            "live_topic_message received_at_utc must match received_at: {live_frame}"
        );
    }

    #[tokio::test]
    async fn xx318_backfill_paths_emit_checked_received_at_utc_and_null_when_out_of_range(
    ) -> anyhow::Result<()> {
        use anyhow::Context as _;

        const VALID_MS: i64 = 1_798_645_440_123;
        const VALID_UTC: &str = "2026-12-30T15:44:00.123Z";
        const NEGATIVE_MS: i64 = -5;
        const OVER_MAX_MS: i64 = (x0x_api::timestamp::MAX_RFC3339_UNIX_MS + 1) as i64;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let sender = crate::identity::AgentKeypair::generate()?;
        let machine = crate::identity::MachineKeypair::generate()?;
        let sender_hex = hex::encode(sender.agent_id().as_bytes());
        let machine_hex = hex::encode(machine.machine_id().as_bytes());
        let store = state.agent.history().context("history")?.store();

        // 1. Direct backfill: feed_direct_backfill_rows.
        for (body, seen_at_ms) in [
            ("dm-neg", NEGATIVE_MS),
            ("dm-valid", VALID_MS),
            ("dm-over", OVER_MAX_MS),
        ] {
            let row = dm_history_row(
                &sender_hex,
                sender_hex.clone(),
                machine_hex.clone(),
                body,
                seen_at_ms,
            );
            store.insert(&row)?;
        }

        let dm_query = crate::history::HistoryQuery {
            scope_kind: Some(crate::history::Scope::Dm(String::new()).kind()),
            limit: 10,
            ..Default::default()
        };
        let mut dm_rows = store.query(&dm_query)?;
        dm_rows.reverse();

        let (tx, mut rx) = mpsc::channel::<WsOutbound>(16);
        let stats = WsOutboundStats::default();
        feed_direct_backfill_rows(&state, &dm_rows, false, &tx, &stats).await;
        drop(tx);

        let mut dm_by_body = std::collections::HashMap::new();
        while let Some(frame) = rx.recv().await {
            let v = serde_json::to_value(&frame)?;
            if v["type"] == "direct_message" {
                let bytes = BASE64.decode(v["payload"].as_str().unwrap())?;
                dm_by_body.insert(String::from_utf8(bytes)?, v);
            }
        }
        assert_eq!(dm_by_body.len(), 3);
        assert_eq!(dm_by_body["dm-valid"]["received_at"], VALID_MS);
        assert_eq!(dm_by_body["dm-valid"]["received_at_utc"], VALID_UTC);
        assert_eq!(dm_by_body["dm-neg"]["received_at"], 0);
        assert!(
            dm_by_body["dm-neg"]["received_at_utc"].is_null(),
            "negative seen_at_ms must emit null, not 1970 epoch: {}",
            dm_by_body["dm-neg"]
        );
        assert_eq!(dm_by_body["dm-over"]["received_at"], OVER_MAX_MS);
        assert!(
            dm_by_body["dm-over"]["received_at_utc"].is_null(),
            "seen_at_ms > year 9999 must emit null: {}",
            dm_by_body["dm-over"]
        );

        // 2. Topic backfill: handle_ws_command_with_dedupe via subscribe backfill.
        let topic = "xx318.backfill.topic";
        for (body, seen_at_ms) in [
            ("topic-neg", NEGATIVE_MS),
            ("topic-valid", VALID_MS),
            ("topic-over", OVER_MAX_MS),
        ] {
            let mut row = dm_history_row(
                &sender_hex,
                sender_hex.clone(),
                machine_hex.clone(),
                body,
                seen_at_ms,
            );
            row.scope = crate::history::Scope::Topic(topic.to_string());
            store.insert(&row)?;
        }

        let (tx, mut rx) = mpsc::channel::<WsOutbound>(32);
        register_test_session(&state, "xx318-topic-backfill").await;
        let subscribe = serde_json::json!({
            "type": "subscribe",
            "topics": [topic],
            "backfill": { "limit": 10 },
            "publishers": "anyone",
        })
        .to_string();
        handle_ws_command(
            &state,
            "xx318-topic-backfill",
            &subscribe,
            &tx,
            &stats,
            false,
        )
        .await;

        let mut topic_by_body = std::collections::HashMap::new();
        loop {
            let frame = next_frame(&mut rx).await;
            let v = serde_json::to_value(&frame)?;
            match v["type"].as_str() {
                Some("message") => {
                    let bytes = BASE64.decode(v["payload"].as_str().unwrap())?;
                    topic_by_body.insert(String::from_utf8(bytes)?, v);
                }
                Some("live") => break,
                _ => {}
            }
        }
        assert_eq!(topic_by_body.len(), 3);
        assert_eq!(topic_by_body["topic-valid"]["received_at"], VALID_MS);
        assert_eq!(topic_by_body["topic-valid"]["received_at_utc"], VALID_UTC);
        assert_eq!(topic_by_body["topic-neg"]["received_at"], 0);
        assert!(
            topic_by_body["topic-neg"]["received_at_utc"].is_null(),
            "negative seen_at_ms must emit null, not 1970 epoch: {}",
            topic_by_body["topic-neg"]
        );
        assert_eq!(topic_by_body["topic-over"]["received_at"], OVER_MAX_MS);
        assert!(
            topic_by_body["topic-over"]["received_at_utc"].is_null(),
            "seen_at_ms > year 9999 must emit null: {}",
            topic_by_body["topic-over"]
        );

        Ok(())
    }
}
