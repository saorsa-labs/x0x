#![cfg(test)]

//! Reconnect snapshots on a line of real pubsub nodes, across an
//! anti-entropy tick. A verdict count on a guard alone cannot see what the
//! PlumTree cache serves to the next hop.

use super::*;
use crate::storm_control::{revocation_guard, BroadcastGuard, Verdict};
use saorsa_gossip_pubsub::{TopicValidator, ValidationAction};

const TOPIC: &str = crate::REVOCATION_TOPIC;
const START: u64 = 1_787_800_000;
const RECONNECTS: u64 = 6;

/// Longer than the initial jitter (at most 30 s) of the anti-entropy task
/// and shorter than the 60 s cache of a relayed message.
const ACROSS_ANTI_ENTROPY: Duration = Duration::from_secs(40);

#[derive(Clone, Copy, Debug)]
enum Policy {
    /// The guard before this change: whole-payload replay for 300 s.
    WholePayload,
    /// Known records are `DeliverOnly`, without a time limit.
    DeliverOnlyRepeats,
    Current,
}

type Clock = Arc<AtomicU64>;

fn policy_validator(policy: Policy, clock: &Clock) -> TopicValidator {
    let clock = Arc::clone(clock);
    match policy {
        Policy::Current => {
            revocation_guard::validator(TOPIC, Arc::new(|_carrier| false), move || {
                clock.load(Ordering::SeqCst)
            })
        }
        Policy::WholePayload => {
            let guard = std::sync::Mutex::new(BroadcastGuard::default());
            Arc::new(move |_topic, payload| {
                let message = decode_v2(payload).expect("signed envelope");
                let verdict = guard.lock().expect("guard").classify(
                    message.sender.map(|sender| sender.0),
                    *blake3::hash(&message.payload).as_bytes(),
                    clock.load(Ordering::SeqCst),
                );
                match verdict {
                    Verdict::Forward => ValidationAction::ForwardAndDeliver,
                    Verdict::DeliverOnly => ValidationAction::DeliverOnly,
                    Verdict::Drop => ValidationAction::Drop,
                }
            })
        }
        Policy::DeliverOnlyRepeats => {
            let seen = std::sync::Mutex::new(HashSet::new());
            Arc::new(move |_topic, payload| {
                let message = decode_v2(payload).expect("signed envelope");
                if seen
                    .lock()
                    .expect("seen")
                    .insert(*blake3::hash(&message.payload).as_bytes())
                {
                    ValidationAction::ForwardAndDeliver
                } else {
                    ValidationAction::DeliverOnly
                }
            })
        }
    }
}

struct Node {
    network: Arc<NetworkNode>,
    runtime: crate::gossip::GossipRuntime,
    received: Subscription,
    arrived_frames: Arc<AtomicU64>,
    arrived_bytes: Arc<AtomicU64>,
}

async fn node(policy: Policy, clock: &Clock) -> Node {
    let network = Arc::new(
        NetworkNode::new(
            crate::network::NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..crate::network::NetworkConfig::default()
            },
            None,
            None,
        )
        .await
        .expect("loopback node"),
    );
    let runtime = crate::gossip::GossipRuntime::new(
        GossipConfig::default(),
        Arc::clone(&network),
        test_support::signing_context(),
    )
    .await
    .expect("runtime");
    let arrived_frames = Arc::new(AtomicU64::new(0));
    let arrived_bytes = Arc::new(AtomicU64::new(0));
    let inner = policy_validator(policy, clock);
    let (frames, bytes) = (Arc::clone(&arrived_frames), Arc::clone(&arrived_bytes));
    runtime.pubsub().relay_fanout.register_base(
        TopicId::from_entity(TOPIC.as_bytes()),
        Arc::new(move |topic, payload| {
            frames.fetch_add(1, Ordering::SeqCst);
            bytes.fetch_add(payload.len() as u64, Ordering::SeqCst);
            inner(topic, payload)
        }),
    );
    runtime.start().await.expect("start");
    let received = runtime.pubsub().subscribe(TOPIC.to_string()).await;
    Node {
        network,
        runtime,
        received,
        arrived_frames,
        arrived_bytes,
    }
}

impl Node {
    fn arrived(&self) -> (u64, u64) {
        (
            self.arrived_frames.load(Ordering::SeqCst),
            self.arrived_bytes.load(Ordering::SeqCst),
        )
    }

    fn sent(&self) -> OutboundCount {
        self.runtime
            .pubsub()
            .plumtree
            .outbound_by_topic_stats()
            .get(&TopicId::from_entity(TOPIC.as_bytes()).to_string())
            .map(|meter| OutboundCount {
                eager_frames: meter.eager.msgs,
                eager_bytes: meter.eager.bytes,
                digests: meter.anti_entropy.msgs,
            })
            .unwrap_or_default()
    }

    async fn receive(&mut self, payload: &Bytes, what: &str) {
        let message = tokio::time::timeout(Duration::from_secs(20), self.received.recv())
            .await
            .unwrap_or_else(|_| panic!("{what}: not delivered"))
            .expect("subscription open");
        assert_eq!(&message.payload, payload, "{what}");
        assert!(message.verified, "{what}");
    }
}

#[derive(Default, Clone, Copy)]
struct OutboundCount {
    eager_frames: u64,
    eager_bytes: u64,
    digests: u64,
}

#[derive(Debug)]
struct StormCost {
    /// Snapshot frames and bytes that arrived two and two hops away.
    far_frames: u64,
    far_bytes: u64,
    /// EAGER wire frames and bytes sent by the relay.
    relay_frames: u64,
    relay_bytes: u64,
}

async fn settle(time: Duration) {
    tokio::time::sleep(time).await;
}

async fn reconnect_storm(policy: Policy) -> StormCost {
    let clock: Clock = Arc::new(AtomicU64::new(START));
    let mut line = Vec::new();
    for _ in 0..3 {
        line.push(node(policy, &clock).await);
    }
    for pair in line.windows(2) {
        let mut addr = pair[1].network.bound_addr().await.expect("bound");
        addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        pair[0].network.connect_addr(addr).await.expect("connect");
    }
    // saorsa-gossip refreshes its connected-peer snapshot at 1 Hz.
    settle(Duration::from_millis(2_500)).await;

    let agent = crate::identity::AgentKeypair::generate().expect("agent");
    let record = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Agent(agent.agent_id()),
        agent.public_key(),
        agent.secret_key(),
        START,
        None,
    )
    .expect("record");
    let snapshot =
        Bytes::from(crate::revocation::encode_revocation_batch(&[record]).expect("batch"));
    let neighbour = PeerId::new(line[1].network.peer_id().0);

    line[0]
        .runtime
        .pubsub()
        .publish(TOPIC.to_string(), snapshot.clone())
        .await
        .expect("novel publish");
    for (hop, node) in line.iter_mut().enumerate() {
        node.receive(&snapshot, &format!("{policy:?}: novel record, hop {hop}"))
            .await;
    }

    let far_before = line[2].arrived();
    let sent_before: Vec<_> = line.iter().map(Node::sent).collect();
    for _ in 0..RECONNECTS {
        clock.fetch_add(301, Ordering::SeqCst);
        line[0]
            .runtime
            .pubsub()
            .publish_with_target(
                TOPIC.to_string(),
                snapshot.clone(),
                neighbour,
                Duration::from_secs(4),
            )
            .await
            .expect("reconnect snapshot");
        // The guards read the shared clock when the frame arrives.
        settle(Duration::from_millis(500)).await;
    }
    settle(ACROSS_ANTI_ENTROPY).await;

    let sent_after: Vec<_> = line.iter().map(Node::sent).collect();
    for (before, after) in sent_before.iter().zip(&sent_after).skip(1) {
        assert!(
            after.digests > before.digests,
            "{policy:?}: relay and far node ran an anti-entropy tick"
        );
    }
    assert!(line[1].arrived().0 > RECONNECTS, "{policy:?}: hop 1 is hit");
    let far_after = line[2].arrived();
    let cost = StormCost {
        far_frames: far_after.0 - far_before.0,
        far_bytes: far_after.1 - far_before.1,
        relay_frames: sent_after[1].eager_frames - sent_before[1].eager_frames,
        relay_bytes: sent_after[1].eager_bytes - sent_before[1].eager_bytes,
    };

    if matches!(policy, Policy::Current) {
        clock.store(START + 7_200, Ordering::SeqCst);
        line[0]
            .runtime
            .pubsub()
            .publish(TOPIC.to_string(), snapshot.clone())
            .await
            .expect("heartbeat");
        line[2]
            .receive(&snapshot, "heartbeat of known records, two hops")
            .await;
    }

    assert!(
        !line[0]
            .network
            .is_connected(&line[2].network.peer_id())
            .await,
        "{policy:?}: the publisher reaches the far node only through the relay"
    );
    for node in &line {
        let _ = node.runtime.shutdown().await;
    }
    cost
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_snapshots_stay_at_one_hop_across_anti_entropy() {
    let (before, deliver_only, current) = tokio::join!(
        reconnect_storm(Policy::WholePayload),
        reconnect_storm(Policy::DeliverOnlyRepeats),
        reconnect_storm(Policy::Current),
    );
    println!("whole-payload guard: {before:?}");
    println!("deliver-only repeats: {deliver_only:?}");
    println!("current guard: {current:?}");

    assert!(
        before.far_frames >= RECONNECTS,
        "the old guard forwards each snapshot to the far node: {before:?}"
    );
    assert!(
        deliver_only.far_frames > 0,
        "anti-entropy serves DeliverOnly payloads to the next hop: {deliver_only:?}"
    );
    assert!(before.far_bytes > 0 && before.relay_bytes > 0, "{before:?}");
    assert_eq!((current.far_frames, current.far_bytes), (0, 0));
    assert_eq!((current.relay_frames, current.relay_bytes), (0, 0));
}
