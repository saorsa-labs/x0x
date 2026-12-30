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

/// Frames that a node's validator has finished with.
#[derive(Default)]
struct Arrivals {
    frames: AtomicU64,
    bytes: AtomicU64,
    notify: tokio::sync::Notify,
}

impl Arrivals {
    /// A visible count lets the test move the shared clock, so `inner` must
    /// have read the clock before its frame counts.
    fn counting(self: &Arc<Self>, inner: TopicValidator) -> TopicValidator {
        let arrivals = Arc::clone(self);
        Arc::new(move |topic, payload| {
            let action = inner(topic, payload);
            arrivals
                .bytes
                .fetch_add(payload.len() as u64, Ordering::SeqCst);
            arrivals.frames.fetch_add(1, Ordering::SeqCst);
            arrivals.notify.notify_waiters();
            action
        })
    }

    async fn wait_above(&self, previous: u64) {
        loop {
            let mut notified = std::pin::pin!(self.notify.notified());
            notified.as_mut().enable();
            if self.frames.load(Ordering::SeqCst) > previous {
                return;
            }
            notified.await;
        }
    }
}

struct Node {
    network: Arc<NetworkNode>,
    runtime: crate::gossip::GossipRuntime,
    received: Subscription,
    arrivals: Arc<Arrivals>,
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
    let arrivals = Arc::new(Arrivals::default());
    runtime.pubsub().relay_fanout.register_base(
        TopicId::from_entity(TOPIC.as_bytes()),
        arrivals.counting(policy_validator(policy, clock)),
    );
    runtime.start().await.expect("start");
    let received = runtime.pubsub().subscribe(TOPIC.to_string()).await;
    Node {
        network,
        runtime,
        received,
        arrivals,
    }
}

impl Node {
    fn arrived(&self) -> (u64, u64) {
        (
            self.arrivals.frames.load(Ordering::SeqCst),
            self.arrivals.bytes.load(Ordering::SeqCst),
        )
    }

    async fn wait_for_arrival_above(&self, previous: u64, what: &str) {
        tokio::time::timeout(Duration::from_secs(10), self.arrivals.wait_above(previous))
            .await
            .unwrap_or_else(|_| panic!("{what}: frame did not arrive at relay"));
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
    /// Snapshot frames and bytes that arrived two hops away.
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
    for step in 0..RECONNECTS {
        clock.fetch_add(301, Ordering::SeqCst);
        let hop1_before = line[1].arrived().0;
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
        // Wait for the relay validator to observe this frame before advancing
        // the shared clock.
        line[1]
            .wait_for_arrival_above(hop1_before, &format!("{policy:?}: reconnect {step}"))
            .await;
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

#[tokio::test]
async fn arrival_counts_after_the_validator_returns_and_wakes_the_waiter() {
    let arrivals = Arc::new(Arrivals::default());
    let seen_inside = Arc::new(AtomicU64::new(u64::MAX));
    let validator = arrivals.counting({
        let (arrivals, seen_inside) = (Arc::clone(&arrivals), Arc::clone(&seen_inside));
        Arc::new(move |_topic, _payload| {
            seen_inside.store(arrivals.frames.load(Ordering::SeqCst), Ordering::SeqCst);
            ValidationAction::Drop
        })
    });
    let topic = TopicId::from_entity(TOPIC.as_bytes());

    // `biased` polls the waiter first, so it is pending when the frame arrives.
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(biased; arrivals.wait_above(0), async {
            validator(&topic, b"frame");
        })
    })
    .await
    .expect("the arrival wakes the pending waiter");

    assert_eq!(
        seen_inside.load(Ordering::SeqCst),
        0,
        "a frame is not counted while its validator still runs"
    );
    assert_eq!(arrivals.frames.load(Ordering::SeqCst), 1);
    assert_eq!(arrivals.bytes.load(Ordering::SeqCst), 5);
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

#[tokio::test]
async fn pubsub_manager_resync_probe_delivers_repeats_only_while_carrier_closed() {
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

    let carrier = crate::revocation::REVOCATION_CARRIER_V1;
    let revoked = Arc::new(tokio::sync::RwLock::new(
        crate::revocation::RevocationSet::quarantined_carrier(carrier),
    ));
    let bindings = Arc::new(tokio::sync::RwLock::new(
        crate::dm_inbox::AuthenticatedMachineBindingCache::default(),
    ));
    let moves = Arc::new(tokio::sync::RwLock::new(
        crate::key_move::MoveState::default(),
    ));
    runtime
        .pubsub()
        .set_group_identity_context(bindings, Arc::clone(&revoked), moves);
    let _sub = runtime.pubsub().subscribe(TOPIC.to_string()).await;

    let topic_id = TopicId::from_entity(TOPIC.as_bytes());
    let sender = test_support::signing_context();
    let agent = crate::identity::AgentKeypair::generate().expect("agent");
    let genuine = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Agent(agent.agent_id()),
        agent.public_key(),
        agent.secret_key(),
        1_000,
        None,
    )
    .expect("record");
    let forged_agent = crate::identity::AgentKeypair::generate().expect("forged agent");
    let mut forged = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Agent(forged_agent.agent_id()),
        forged_agent.public_key(),
        forged_agent.secret_key(),
        1_000,
        None,
    )
    .expect("forged record");
    forged.signature[0] ^= 0xFF;

    let genuine_wire = test_support::signed_inner_v2(
        &sender,
        TOPIC,
        &Bytes::from(crate::revocation::encode_revocation_batch(&[genuine]).expect("batch")),
    );
    let forged_wire = test_support::signed_inner_v2(
        &sender,
        TOPIC,
        &Bytes::from(crate::revocation::encode_revocation_batch(&[forged]).expect("batch")),
    );

    let fanout = &runtime.pubsub().relay_fanout;
    assert_eq!(
        fanout.verdict_for_test(&topic_id, &genuine_wire),
        ValidationAction::ForwardAndDeliver
    );
    // Quarantined carrier (carrier_resync_pending): repeat delivers locally.
    assert_eq!(
        fanout.verdict_for_test(&topic_id, &genuine_wire),
        ValidationAction::DeliverOnly
    );
    // Replayed forged batch stays Drop even while the carrier is closed.
    assert_eq!(
        fanout.verdict_for_test(&topic_id, &forged_wire),
        ValidationAction::Drop
    );
    assert_eq!(
        fanout.verdict_for_test(&topic_id, &forged_wire),
        ValidationAction::Drop
    );

    // Clear resync_pending and hold only rebuild/reconcile_carriers: carrier
    // is still closed, so repeats still deliver locally.
    {
        let mut set = revoked.write().await;
        *set = crate::revocation::RevocationSet::new();
        set.hold_carrier_until_reconciled(carrier);
        assert!(!set.carrier_resync_pending(carrier));
        assert!(set.carrier_closed(carrier));
    }
    assert_eq!(
        fanout.verdict_for_test(&topic_id, &genuine_wire),
        ValidationAction::DeliverOnly
    );

    // Once the carrier opens, repeats drop.
    revoked.write().await.release_reconciled_carrier(carrier);
    assert_eq!(
        fanout.verdict_for_test(&topic_id, &genuine_wire),
        ValidationAction::Drop
    );

    let _ = runtime.shutdown().await;
}
