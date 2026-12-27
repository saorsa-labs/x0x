//! Shares an agent's one `WebRtcV1` acceptor between media sessions.
//!
//! The media wire carries a lane type but no call id, so a session is found
//! by the peer that opened the stream and the lane the stream names.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use saorsa_webrtc_core::link_transport::{PeerConnection, StreamType};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinHandle;

use crate::identity::{AgentId, MachineId};
use crate::streams::{PeerStream, StreamAcceptor, StreamProtocol};
use crate::Agent;

use super::link_transport::{placeholder_addr, read_frame, InboundQueue, VoiceLaneError};

/// Concurrent inbound lane readers per peer. Each may hold one frame
/// outside its session's queue budget. A peer uses one lane per
/// [`StreamType`] (five); the rest covers lanes the peer has replaced whose
/// readers have not yet seen the reset.
const MAX_INBOUND_LANES: usize = 16;

/// How long a new stream may take to name its lane.
const LANE_TYPE_BOUND: Duration = Duration::from_secs(5);

/// What one session accepts, and where its frames go.
pub(super) struct Route {
    pub(super) remote: AgentId,
    /// The remote's machine, when known.
    pub(super) machine: Option<MachineId>,
    pub(super) lanes: Vec<StreamType>,
    pub(super) queue: InboundQueue,
    pub(super) accepted: mpsc::Sender<PeerConnection>,
}

impl Route {
    /// Whether both routes could claim the same stream or datagram. QUIC
    /// proves the machine, not the agent, so two agents on one machine
    /// cannot be told apart.
    fn clashes_with(&self, other: &Self) -> bool {
        let same_peer = self.remote == other.remote
            || (self.machine.is_some() && self.machine == other.machine);
        same_peer && self.lanes.iter().any(|lane| other.lanes.contains(lane))
    }
}

struct Entry {
    route: Route,
    /// Shared by every session with this remote.
    readers: Arc<Semaphore>,
}

#[derive(Default)]
struct Routes(Mutex<Vec<Arc<Entry>>>);

impl Routes {
    fn lock(&self) -> MutexGuard<'_, Vec<Arc<Entry>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn readers_for(&self, agents: &[AgentId]) -> Option<Arc<Semaphore>> {
        self.lock()
            .iter()
            .find(|entry| agents.contains(&entry.route.remote))
            .map(|entry| Arc::clone(&entry.readers))
    }

    /// The session for a stream, or `None` if no session or more than one
    /// matches: media must never reach a call it may not belong to.
    fn find(&self, agents: &[AgentId], lane: StreamType) -> Option<Arc<Entry>> {
        let entries = self.lock();
        let mut matching = entries.iter().filter(|entry| {
            agents.contains(&entry.route.remote) && entry.route.lanes.contains(&lane)
        });
        let found = matching.next()?;
        matching.next().is_none().then(|| Arc::clone(found))
    }
}

/// Media sessions of one agent, keyed by peer and lane.
#[derive(Default)]
pub(crate) struct MediaMux {
    routes: Arc<Routes>,
    /// Pump of the shared acceptor. Holding the lock across registration and
    /// release keeps a new session from racing the old acceptor's drop.
    pump: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl MediaMux {
    /// Claim `route`'s lanes, starting the acceptor for the first session.
    pub(super) async fn claim(
        self: &Arc<Self>,
        agent: &Agent,
        route: Route,
    ) -> Result<MediaClaim, VoiceLaneError> {
        let mut pump = self.pump.lock().await;
        let (idle, readers) = {
            let entries = self.routes.lock();
            if entries.iter().any(|e| e.route.clashes_with(&route)) {
                return Err(VoiceLaneError::SessionConflict);
            }
            let shared = entries.iter().find(|e| e.route.remote == route.remote);
            let readers = shared.map_or_else(
                || Arc::new(Semaphore::new(MAX_INBOUND_LANES)),
                |e| Arc::clone(&e.readers),
            );
            (entries.is_empty(), readers)
        };
        if idle {
            stop(&mut pump).await;
        }
        if pump.is_none() {
            let acceptor = agent
                .register_stream_acceptor(StreamProtocol::WebRtcV1)
                .map_err(|e| match e {
                    crate::error::NetworkError::StreamAcceptorConflict { .. } => {
                        VoiceLaneError::SessionConflict
                    }
                    other => VoiceLaneError::Setup(other.to_string()),
                })?;
            *pump = Some(tokio::spawn(run_pump(acceptor, Arc::clone(&self.routes))));
        }
        let entry = Arc::new(Entry { route, readers });
        self.routes.lock().push(Arc::clone(&entry));
        Ok(MediaClaim {
            mux: Arc::clone(self),
            entry,
        })
    }

    fn remove(&self, entry: &Arc<Entry>) {
        self.routes.lock().retain(|e| !Arc::ptr_eq(e, entry));
    }
}

/// Stop the pump and wait until its acceptor is deregistered.
async fn stop(pump: &mut Option<JoinHandle<()>>) {
    if let Some(task) = pump.take() {
        task.abort();
        let _ = task.await;
    }
}

/// One session's lanes. Dropping it frees them.
pub(super) struct MediaClaim {
    mux: Arc<MediaMux>,
    entry: Arc<Entry>,
}

impl MediaClaim {
    /// Free the lanes. When this was the last session, the acceptor is
    /// deregistered before this returns.
    pub(super) async fn release(self) {
        let mut pump = self.mux.pump.lock().await;
        self.mux.remove(&self.entry);
        if self.mux.routes.lock().is_empty() {
            stop(&mut pump).await;
        }
    }
}

impl Drop for MediaClaim {
    fn drop(&mut self) {
        self.mux.remove(&self.entry);
        // If the lock is held, an idle pump can stay up. The next claim
        // stops it before registering again.
        if let Ok(pump) = self.mux.pump.try_lock() {
            if self.mux.routes.lock().is_empty() {
                if let Some(task) = pump.as_ref() {
                    task.abort();
                }
            }
        }
    }
}

async fn run_pump(mut acceptor: StreamAcceptor, routes: Arc<Routes>) {
    while let Some(stream) = acceptor.next().await {
        tokio::spawn(deliver(stream, Arc::clone(&routes)));
    }
}

/// Read one inbound lane into the session it belongs to until the lane or
/// the session ends.
async fn deliver(mut stream: PeerStream, routes: Arc<Routes>) {
    // The identity gate admits any trusted peer, but only a call's own
    // remote may feed it. `agent()` is only the first agent on the machine
    // and could be a co-resident, so match against all of them. An agentless
    // stream matches nothing and fails closed.
    let Some(readers) = routes.readers_for(stream.peer_agents()) else {
        tracing::warn!(
            target: "voice",
            peer = %hex::encode(stream.peer().0),
            "media stream is not from the remote agent of any session; lane dropped"
        );
        return;
    };
    let Ok(_reader) = readers.try_acquire_owned() else {
        tracing::warn!(
            target: "voice",
            cap = MAX_INBOUND_LANES,
            "too many concurrent inbound media lanes; lane dropped"
        );
        return;
    };

    let mut ty = [0u8; 1];
    let named = tokio::time::timeout(LANE_TYPE_BOUND, stream.recv_mut().read_exact(&mut ty)).await;
    if !matches!(named, Ok(Ok(_))) {
        return;
    }
    let Some(lane) = StreamType::try_from_u8(ty[0]) else {
        tracing::warn!(target: "voice", byte = ty[0], "unknown media StreamType; lane dropped");
        return;
    };
    let Some(entry) = routes.find(stream.peer_agents(), lane) else {
        tracing::debug!(target: "voice", ?lane, "no single session for this media lane; dropped");
        return;
    };
    let route = &entry.route;
    let peer = PeerConnection {
        peer_id: hex::encode(route.remote.0),
        remote_addr: placeholder_addr(),
    };
    // Surface the accepted peer once per inbound lane (accept() feed).
    let _ = route.accepted.try_send(peer.clone());

    loop {
        let frame = tokio::select! {
            biased;
            () = route.queue.closed() => return,
            frame = read_frame(stream.recv_mut(), lane) => frame,
        };
        let Some(frame) = frame else { return };
        if route.queue.push(peer.clone(), lane, frame).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::link_transport::InboundFrame;
    use super::*;

    const A: AgentId = AgentId([0x22; 32]);
    const B: AgentId = AgentId([0x33; 32]);
    const ALL: [StreamType; 5] = [
        StreamType::Audio,
        StreamType::Video,
        StreamType::Screen,
        StreamType::RtcpFeedback,
        StreamType::Data,
    ];

    struct Session {
        entry: Arc<Entry>,
        frames: mpsc::Receiver<InboundFrame>,
        accepted: mpsc::Receiver<PeerConnection>,
    }

    impl Session {
        fn received(&mut self) -> Option<(String, StreamType, Vec<u8>)> {
            let frame = self.frames.try_recv().ok()?;
            Some((frame.peer.peer_id, frame.stream_type, frame.data))
        }
    }

    fn session(remote: AgentId, machine: Option<u8>, lanes: &[StreamType], cap: usize) -> Session {
        let (queue, frames) = InboundQueue::new();
        let (accepted_tx, accepted) = mpsc::channel(1);
        let route = Route {
            remote,
            machine: machine.map(|m| MachineId([m; 32])),
            lanes: lanes.to_vec(),
            queue,
            accepted: accepted_tx,
        };
        Session {
            entry: Arc::new(Entry {
                route,
                readers: Arc::new(Semaphore::new(cap)),
            }),
            frames,
            accepted,
        }
    }

    fn routes_of(sessions: &[&Session]) -> Arc<Routes> {
        let entries = sessions.iter().map(|s| Arc::clone(&s.entry)).collect();
        Arc::new(Routes(Mutex::new(entries)))
    }

    /// Deliver one stream from a machine hosting `agents`: `lane`, then one
    /// frame holding `payload`.
    async fn open_lane(routes: &Arc<Routes>, agents: &[AgentId], lane: u8, payload: &[u8]) {
        let ((mut peer_send, _peer_recv), (send, recv)) =
            crate::network::sim::connected_bi_halves().await;
        let mut wire = vec![lane];
        let len = u32::try_from(payload.len()).expect("small payload");
        wire.extend_from_slice(&len.to_be_bytes());
        wire.extend_from_slice(payload);
        peer_send.write_all(&wire).await.expect("peer writes");
        peer_send.finish().expect("peer finishes");
        let stream = PeerStream::new(
            agents.to_vec(),
            MachineId([0xB1; 32]),
            StreamProtocol::WebRtcV1,
            send,
            recv,
        );
        tokio::time::timeout(Duration::from_secs(5), deliver(stream, Arc::clone(routes)))
            .await
            .expect("lane ends");
    }

    #[tokio::test]
    async fn only_a_sessions_remote_can_feed_it() {
        let audio = StreamType::Audio.as_u8();
        let mut s = session(A, None, &ALL, MAX_INBOUND_LANES);
        let routes = routes_of(&[&s]);
        let expected = Some((hex::encode(A.0), StreamType::Audio, b"hi".to_vec()));

        open_lane(&routes, &[A], audio, b"hi").await;
        assert_eq!(s.received(), expected);
        assert!(s.accepted.try_recv().is_ok());
        // WHY: a machine may host several agents and the stream cannot say
        // which one opened it; the remote is not always listed first.
        open_lane(&routes, &[B, A], audio, b"hi").await;
        assert_eq!(s.received(), expected);
        assert!(s.accepted.try_recv().is_ok());

        open_lane(&routes, &[B], audio, b"hi").await;
        open_lane(&routes, &[], audio, b"hi").await;
        assert_eq!(s.received(), None);
        assert!(s.accepted.try_recv().is_err());
        assert_eq!(
            s.entry.readers.available_permits(),
            MAX_INBOUND_LANES,
            "ended lanes must return their slot"
        );
    }

    #[tokio::test]
    async fn streams_reach_the_session_for_their_peer_and_lane() {
        let mut a_audio = session(A, None, &[StreamType::Audio], 1);
        let mut a_video = session(A, None, &[StreamType::Video], 1);
        let mut b_audio = session(B, None, &[StreamType::Audio], 1);
        let routes = routes_of(&[&a_audio, &a_video, &b_audio]);

        open_lane(&routes, &[A], 0x21, b"av").await;
        open_lane(&routes, &[B], 0x20, b"ba").await;
        open_lane(&routes, &[A], 0x20, b"aa").await;
        // Nobody holds A's screen lane, B's video lane, or an unknown type.
        open_lane(&routes, &[A], 0x22, b"as").await;
        open_lane(&routes, &[B], 0x21, b"bv").await;
        open_lane(&routes, &[A], 0x25, b"a?").await;

        let frame =
            |remote: AgentId, lane, data: &[u8]| Some((hex::encode(remote.0), lane, data.to_vec()));
        assert_eq!(a_audio.received(), frame(A, StreamType::Audio, b"aa"));
        assert_eq!(a_video.received(), frame(A, StreamType::Video, b"av"));
        assert_eq!(b_audio.received(), frame(B, StreamType::Audio, b"ba"));
        for s in [&mut a_audio, &mut a_video, &mut b_audio] {
            assert_eq!(s.received(), None);
        }
    }

    #[tokio::test]
    async fn a_stream_two_sessions_could_claim_reaches_neither() {
        let mut a = session(A, None, &ALL, 1);
        let mut b = session(B, None, &ALL, 1);
        let routes = routes_of(&[&a, &b]);
        open_lane(&routes, &[A, B], 0x20, b"whose").await;
        assert_eq!(a.received(), None);
        assert_eq!(b.received(), None);
    }

    #[tokio::test]
    async fn lanes_over_the_cap_are_dropped() {
        let mut s = session(A, None, &ALL, 0);
        open_lane(&routes_of(&[&s]), &[A], 0x20, b"hi").await;
        assert_eq!(s.received(), None);
    }

    #[test]
    fn sessions_clash_on_a_shared_lane_with_one_peer_or_machine() {
        let audio = [StreamType::Audio];
        let video = [StreamType::Video];
        let clash = |x: &Session, y: &Session| x.entry.route.clashes_with(&y.entry.route);
        let base = session(A, Some(1), &audio, 1);
        assert!(clash(&base, &session(A, None, &ALL, 1)));
        assert!(clash(&base, &session(B, Some(1), &audio, 1)));
        assert!(!clash(&base, &session(A, Some(1), &video, 1)));
        assert!(!clash(&base, &session(B, Some(2), &audio, 1)));
        assert!(!clash(
            &session(A, None, &audio, 1),
            &session(B, None, &audio, 1)
        ));
    }
}
