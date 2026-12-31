//! #2872 PR 3: roster-only delivery of group store topics, on real
//! `PubSubManager`s joined by an in-process mesh that records every frame.

#![cfg(test)]

use super::*;
use crate::gossip::group_delivery::GroupDelivery::{Observe, Open, Roster};
use crate::gossip::ParticipationMode::{Full, Leaf};

const STORE: &str = "01";
const STEP_LIMIT: Duration = Duration::from_secs(60);

type Bindings = crate::dm_inbox::AuthenticatedMachineBindings;

struct Node {
    manager: Arc<PubSubManager>,
    bindings: Bindings,
    revoked: Arc<RwLock<crate::revocation::RevocationSet>>,
    received: Arc<Mutex<Vec<(String, Bytes)>>>,
}

impl Node {
    async fn new(participation: ParticipationMode, delivery: GroupDelivery, pinned: &[u8]) -> Self {
        let mut config = crate::network::NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..crate::network::NetworkConfig::default()
        };
        config
            .pinned_bootstrap_peers
            .extend(pinned.iter().map(|n| [*n; 32]));
        let network = NetworkNode::new(config, None, None).await.expect("node");
        let mut manager = PubSubManager::new_with_participation(
            Arc::new(network),
            test_support::signing_context(),
            None,
            participation,
            "group_delivery_tests",
        )
        .expect("manager");
        manager
            .configure_egress(&GossipConfig {
                group_delivery: delivery,
                ..GossipConfig::default()
            })
            .await
            .expect("egress");
        *manager.transport.recorder.lock().expect("recorder") =
            Some(super::super::egress::Recorder::default());
        let bindings = Bindings::default();
        let revoked = Arc::new(RwLock::new(crate::revocation::RevocationSet::new()));
        manager.set_group_identity_context(
            Arc::clone(&bindings),
            Arc::clone(&revoked),
            Arc::new(RwLock::new(crate::key_move::MoveState::default())),
        );
        Self {
            manager: Arc::new(manager),
            bindings,
            revoked,
            received: Arc::default(),
        }
    }

    fn agent(&self) -> AgentId {
        self.manager.signing.agent_id
    }

    fn peer(&self) -> PeerId {
        self.manager.transport.local_peer_id()
    }

    fn set_peers(&self, peers: Vec<PeerId>) {
        let mut recorder = self.manager.transport.recorder.lock().expect("recorder");
        recorder.as_mut().expect("installed").peers = peers;
    }

    async fn bind(&self, agent: AgentId, machine: MachineId) {
        crate::dm_inbox::record_authenticated_machine_binding(&self.bindings, agent, machine, 1)
            .await;
    }

    async fn retire(&self, agent: AgentId, machine: MachineId) {
        self.revoked.write().await.union_bundle_retired(&[
            crate::revocation::AgentMachineBinding {
                agent,
                machine,
                move_epoch: 1,
            },
        ]);
    }

    async fn feed(&self, agents: &[AgentId], restricted: bool) {
        self.manager
            .replace_group_rosters_with_policy(vec![GroupGossipRoster {
                stable_group_id: group(),
                metadata_topic: String::new(),
                active_agents: agents.to_vec(),
                restricted,
            }])
            .await;
    }

    async fn subscribe(&self, topic: &str) {
        let mut subscription = self.manager.subscribe(topic.to_string()).await;
        let received = Arc::clone(&self.received);
        tokio::spawn(async move {
            while let Some(message) = subscription.recv().await {
                let mut received = received.lock().expect("received");
                received.push((message.topic, message.payload));
            }
        });
    }

    fn has(&self, topic: &str, payload: &'static [u8]) -> bool {
        let received = self.received.lock().expect("received");
        received.iter().any(|(t, p)| t == topic && p == payload)
    }

    async fn publish(&self, topic: &str, payload: &'static [u8]) {
        self.manager
            .publish(topic.to_string(), Bytes::from_static(payload))
            .await
            .expect("publish");
    }

    fn stats(&self) -> GroupDeliveryStats {
        self.manager.group_delivery_stats()
    }

    fn admits(&self, topic: &str, peer: PeerId) -> bool {
        self.manager.group_delivery.admits(&id(topic), &peer)
    }

    fn role(&self, topic: &str, peer: PeerId) -> Option<String> {
        self.manager
            .stage_stats()
            .peer_scores_by_topic
            .get(&id(topic).to_string())
            .and_then(|peers| peers.get(&peer.to_string()))
            .map(|row| row.role.clone())
            .filter(|role| role == "eager" || role == "lazy")
    }
}

struct Mesh {
    nodes: Vec<Node>,
    frames: Mutex<Vec<(usize, usize, TopicId)>>,
}

impl Mesh {
    /// Every node holds a verified binding for every other node.
    async fn new(specs: &[(ParticipationMode, GroupDelivery)], links: &[(usize, usize)]) -> Self {
        let mut nodes = Vec::new();
        for (participation, delivery) in specs {
            nodes.push(Node::new(*participation, *delivery, &[]).await);
        }
        for (i, node) in nodes.iter().enumerate() {
            let linked = links.iter().filter_map(|(a, b)| match i {
                _ if i == *a => Some(nodes[*b].peer()),
                _ if i == *b => Some(nodes[*a].peer()),
                _ => None,
            });
            node.set_peers(linked.collect());
            for other in &nodes {
                node.bind(other.agent(), MachineId(*other.peer().as_bytes()))
                    .await;
            }
        }
        Self {
            nodes,
            frames: Mutex::default(),
        }
    }

    fn agents(&self, members: &[usize]) -> Vec<AgentId> {
        members.iter().map(|n| self.nodes[*n].agent()).collect()
    }

    /// Give each of `members` the roster and subscribe it to `topics`.
    async fn seat(&self, members: &[usize], restricted: bool, topics: &[&str]) {
        for n in members {
            self.nodes[*n].feed(&self.agents(members), restricted).await;
            for topic in topics {
                self.nodes[*n].subscribe(topic).await;
            }
        }
    }

    async fn deliver_recorded(&self) {
        for (from, node) in self.nodes.iter().enumerate() {
            let sends = {
                let mut recorder = node.manager.transport.recorder.lock().expect("recorder");
                std::mem::take(&mut recorder.as_mut().expect("installed").sends)
            };
            for (peer, bytes) in sends {
                let Some(to) = self.nodes.iter().position(|node| node.peer() == peer) else {
                    continue;
                };
                if let Some(header) = saorsa_gossip_pubsub::inspect_message_header(&bytes) {
                    self.frames
                        .lock()
                        .expect("frames")
                        .push((from, to, header.topic));
                }
                self.nodes[to]
                    .manager
                    .handle_incoming(node.peer(), None, bytes)
                    .await;
            }
        }
    }

    async fn until(&self, what: &str, done: impl Fn() -> bool) {
        tokio::time::timeout(STEP_LIMIT, async {
            while !done() {
                self.deliver_recorded().await;
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("not reached: {what}"));
    }

    fn frames_between(&self, from: usize, to: usize, topic: &str) -> usize {
        let frames = self.frames.lock().expect("frames");
        frames
            .iter()
            .filter(|frame| **frame == (from, to, id(topic)))
            .count()
    }

    /// `from` publishes on an open topic until `to` holds each payload. Frames
    /// that were queued for `to` earlier have been recorded by then.
    async fn flush(&self, from: usize, to: usize) {
        const OPEN: &str = "group-delivery-tests/open";
        self.nodes[to].subscribe(OPEN).await;
        for payload in [b"flush-1", b"flush-2", b"flush-3"] {
            self.nodes[from].publish(OPEN, payload).await;
            self.until("flush", || self.nodes[to].has(OPEN, payload))
                .await;
        }
    }
}

fn group() -> String {
    "ab".repeat(32)
}

fn store() -> String {
    format!("x0x/group/{}/kv/{STORE}", group())
}

fn state_sync() -> String {
    format!("{}/state-sync", store())
}

fn id(name: &str) -> TopicId {
    TopicId::from_entity(name.as_bytes())
}

fn machine(n: u8) -> MachineId {
    MachineId([n; 32])
}

fn peer(n: u8) -> PeerId {
    PeerId::new([n; 32])
}

/// Frames the relay got when a member writes to a member that is linked to it.
/// The relay is a non-member that runs the behaviour of an older release.
async fn frames_to_relay(
    writer: ParticipationMode,
    delivery: GroupDelivery,
    restricted: bool,
) -> (usize, Mesh) {
    const W: usize = 0;
    const RELAY: usize = 1;
    const M: usize = 2;
    let mesh = Mesh::new(
        &[(writer, delivery), (Full, Open), (Leaf, delivery)],
        &[(W, RELAY), (W, M), (M, RELAY)],
    )
    .await;
    let (store, side) = (store(), state_sync());
    mesh.seat(&[W, M], restricted, &[&store, &side]).await;
    for (topic, payload) in [(&store, b"write"), (&side, b"beacn")] {
        mesh.nodes[W].publish(topic, payload).await;
        mesh.until("the member gets the frame", || {
            mesh.nodes[M].has(topic, payload)
        })
        .await;
    }
    mesh.flush(W, RELAY).await;
    mesh.flush(M, RELAY).await;
    let frames = [&store, &side]
        .into_iter()
        .map(|topic| mesh.frames_between(W, RELAY, topic) + mesh.frames_between(M, RELAY, topic))
        .sum();
    (frames, mesh)
}

#[tokio::test]
async fn a_relay_gets_group_frames_in_open_and_observe_and_none_in_roster() {
    for writer in [Leaf, Full] {
        for delivery in [Open, Observe] {
            let (frames, _) = frames_to_relay(writer, delivery, true).await;
            assert!(frames > 0, "{writer:?} {delivery:?}: positive control");
        }
        let (frames, mesh) = frames_to_relay(writer, Roster, true).await;
        assert_eq!(frames, 0, "{writer:?}");
        assert_eq!(mesh.nodes[0].stats().restricted_topics, 2);
    }
}

#[tokio::test]
async fn a_public_group_still_uses_the_relay_in_roster_mode() {
    let (frames, mesh) = frames_to_relay(Leaf, Roster, false).await;
    assert!(frames > 0);
    let delivery = mesh.nodes[0].manager.group_store_delivery(&store()).await;
    assert_eq!((delivery.state, delivery.path), ("open", "not_applicable"));
}

#[tokio::test]
async fn observe_counts_a_strangers_frames_and_roster_refuses_them() {
    for delivery in [Open, Observe, Roster] {
        let mesh = Mesh::new(&[(Leaf, delivery), (Full, Open)], &[(0, 1)]).await;
        let store = store();
        mesh.seat(&[0], true, &[&store]).await;
        mesh.nodes[1].publish(&store, b"probe").await;
        mesh.flush(1, 0).await;
        let stats = mesh.nodes[0].stats();
        assert!(mesh.frames_between(1, 0, &store) > 0, "the probe was sent");
        assert_eq!(
            (
                mesh.nodes[0].has(&store, b"probe"),
                stats.would_refuse_frames > 0,
                stats.refused_inbound > 0
            ),
            match delivery {
                Open => (true, false, false),
                Observe => (true, true, false),
                Roster => (false, false, true),
            },
            "{delivery:?}"
        );
    }
}

#[tokio::test]
async fn a_member_forwards_between_members_that_share_no_link() {
    const A: usize = 0;
    const C: usize = 1;
    const B: usize = 2;
    const STRANGER: usize = 3;
    for (participation, store_open) in [(Leaf, true), (Full, true), (Full, false)] {
        let mesh = Mesh::new(
            &[
                (Leaf, Roster),
                (participation, Roster),
                (Leaf, Roster),
                (Full, Open),
            ],
            &[(A, C), (C, B), (C, STRANGER)],
        )
        .await;
        let store = store();
        let members = mesh.agents(&[A, B, C]);
        for n in [A, B, C] {
            mesh.nodes[n].feed(&members, true).await;
            if n != C || store_open {
                mesh.nodes[n].subscribe(&store).await;
            }
        }
        let case = format!("{participation:?} store_open={store_open}");
        if !store_open {
            // C learns the topic from a frame and seats its peers on the next
            // periodic refresh.
            mesh.nodes[A].publish(&store, b"first").await;
            mesh.until("C gets the first frame", || {
                mesh.frames_between(A, C, &store) > 0
            })
            .await;
            mesh.nodes[C].manager.refresh_topic_peers().await;
        }
        mesh.nodes[A].publish(&store, b"via-c").await;
        mesh.until(&format!("B gets the frame through C, {case}"), || {
            mesh.nodes[B].has(&store, b"via-c")
        })
        .await;
        mesh.flush(C, STRANGER).await;
        assert_eq!(mesh.frames_between(C, STRANGER, &store), 0, "{case}");
        assert_eq!(mesh.nodes[C].stats().restricted_topics, 1);
    }
}

#[tokio::test]
async fn members_joined_only_by_a_relay_report_no_path() {
    let mesh = Mesh::new(
        &[(Leaf, Roster), (Full, Open), (Leaf, Roster)],
        &[(0, 1), (1, 2)],
    )
    .await;
    let store = store();
    mesh.seat(&[0, 2], true, &[&store]).await;
    mesh.nodes[0].publish(&store, b"stuck").await;
    mesh.flush(0, 1).await;
    mesh.flush(1, 2).await;
    assert!(!mesh.nodes[2].has(&store, b"stuck"));
    let delivery = mesh.nodes[0].manager.group_store_delivery(&store).await;
    assert_eq!((delivery.state, delivery.path), ("restricted", "no_path"));
    assert_eq!(
        (
            delivery.roster_members,
            delivery.admitted_connected,
            delivery.without_binding
        ),
        (1, 0, 0)
    );
}

#[tokio::test]
async fn an_updated_member_and_an_older_member_exchange_frames_both_ways() {
    for older in [Leaf, Full] {
        let mesh = Mesh::new(&[(Leaf, Roster), (older, Open)], &[(0, 1)]).await;
        let store = store();
        mesh.seat(&[0, 1], true, &[&store]).await;
        for (from, to, payload) in [(0, 1, b"new-to-old"), (1, 0, b"old-to-new")] {
            mesh.nodes[from].publish(&store, payload).await;
            mesh.until("the other member gets the frame", || {
                mesh.nodes[to].has(&store, payload)
            })
            .await;
        }
        let delivery = mesh.nodes[0].manager.group_store_delivery(&store).await;
        assert_eq!(delivery.path, "direct");
    }
}

#[tokio::test]
async fn a_store_opened_before_the_roster_arrives_reaches_nobody() {
    let node = Node::new(Leaf, Roster, &[]).await;
    let store = store();
    let (agent, member) = (AgentId([40; 32]), machine(70));
    node.bind(agent, member).await;
    node.set_peers(vec![peer(70), peer(71)]);
    node.subscribe(&store).await;
    assert!(!node.admits(&store, peer(70)) && !node.admits(&store, peer(71)));
    assert_eq!(node.stats().pending_topics, 1);
    assert!(node.manager.leaf_filter_topic_ids().is_empty());

    node.feed(&[node.agent(), agent], true).await;
    assert_eq!(
        (node.role(&store, peer(70)), node.role(&store, peer(71))),
        (Some("eager".to_string()), None)
    );
    node.feed(&[node.agent(), agent], false).await;
    node.manager.refresh_topic_peers().await;
    assert!(node.role(&store, peer(71)).is_some(), "now public");
    node.manager
        .replace_group_rosters_with_policy(Vec::new())
        .await;
    assert_eq!(
        (node.role(&store, peer(70)), node.role(&store, peer(71))),
        (None, None),
        "leaving the group does not reopen the topic"
    );
}

#[tokio::test]
async fn a_late_binding_admits_and_a_cache_eviction_does_not_cut_off() {
    let node = Node::new(Leaf, Roster, &[]).await;
    let store = store();
    let agent = AgentId([40; 32]);
    node.set_peers(vec![peer(70)]);
    node.subscribe(&store).await;
    node.feed(&[node.agent(), agent], true).await;
    assert_eq!(node.role(&store, peer(70)), None);
    assert_eq!(node.stats().members_without_binding, 1);

    node.bind(agent, machine(70)).await;
    node.manager.refresh_topic_peers().await;
    assert!(node.role(&store, peer(70)).is_some());
    assert_eq!(node.stats().members_without_binding, 0);

    node.bindings.write().await.clear_for_test();
    node.manager.refresh_topic_peers().await;
    assert!(node.role(&store, peer(70)).is_some(), "pinned");

    node.feed(&[node.agent()], true).await;
    assert_eq!(node.role(&store, peer(70)), None, "removed member");
    node.feed(&[node.agent(), agent], true).await;
    assert_eq!(node.role(&store, peer(70)), None, "removal drops the pin");
}

#[tokio::test]
async fn every_verified_machine_of_a_member_is_admitted_until_it_is_revoked() {
    let node = Node::new(Leaf, Roster, &[]).await;
    let store = store();
    let agent = AgentId([40; 32]);
    node.bind(agent, machine(70)).await;
    node.bind(agent, machine(71)).await;
    node.set_peers(vec![peer(70), peer(71), peer(72)]);
    node.subscribe(&store).await;
    node.feed(&[node.agent(), agent], true).await;
    let roles = || [70, 71, 72].map(|n| node.role(&store, peer(n)).is_some());
    assert_eq!(roles(), [true, true, false]);

    node.retire(agent, machine(70)).await;
    node.manager.refresh_topic_peers().await;
    assert_eq!(roles(), [false, true, false], "only the retired pairing");
}

/// Gives `node` an ADR 0089 record that places a new agent on a new machine.
/// The record is usable once `ready` is cancelled.
struct Evidence {
    agent: AgentId,
    peer: PeerId,
    ready: tokio_util::sync::CancellationToken,
    _runtime: Arc<crate::peer_evidence::EvidenceRuntime>,
    _dir: tempfile::TempDir,
}

fn install_evidence(node: &Node) -> Evidence {
    let dir = tempfile::tempdir().expect("dir");
    let member = crate::identity::AgentKeypair::generate().expect("agent");
    let member_machine = crate::identity::MachineKeypair::generate().expect("machine");
    let owner_trust = crate::owner_trust::OwnerTrust::new(None, Arc::clone(&node.bindings));
    let now = crate::dm_capability::now_unix_ms();
    let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
        node.agent(),
        owner_trust.clone(),
        Arc::clone(&node.revoked),
    ));
    policy.set_groups(Arc::new(|_| Some(true)));
    let evidence = Arc::new(
        crate::peer_evidence::PeerEvidenceStore::open(
            dir.path(),
            crate::peer_evidence::EvidenceConfig::default(),
            policy,
            now,
        )
        .expect("store"),
    );
    evidence
        .ingest(
            crate::peer_evidence::record_for_test(&member, &member_machine, now, now),
            crate::peer_evidence::IngestSource::Hello,
            now,
        )
        .expect("ingest");
    let (runtime, ready) = crate::peer_evidence::EvidenceRuntime::loading_store_for_test(evidence);
    owner_trust.install_evidence(&runtime);
    node.manager.set_group_authority(owner_trust);
    Evidence {
        agent: member.agent_id(),
        peer: PeerId::new(member_machine.machine_id().0),
        ready,
        _runtime: runtime,
        _dir: dir,
    }
}

#[tokio::test]
async fn evidence_admits_a_member_after_a_restart_once_the_store_has_loaded() {
    let node = Node::new(Leaf, Roster, &[]).await;
    let evidence = install_evidence(&node);
    let (agent, member_peer) = (evidence.agent, evidence.peer);

    let store = store();
    node.set_peers(vec![member_peer]);
    node.subscribe(&store).await;
    node.feed(&[node.agent(), agent], true).await;
    assert_eq!(node.role(&store, member_peer), None, "still loading");
    assert_eq!(node.stats().members_without_binding, 1);

    evidence.ready.cancel();
    node.manager.refresh_topic_peers().await;
    assert!(node.role(&store, member_peer).is_some());

    let moved = machine(71);
    node.bind(agent, moved).await;
    node.manager.refresh_topic_peers().await;
    assert!(
        !node.admits(&store, member_peer) && node.admits(&store, peer(71)),
        "a live binding replaces the evidence"
    );
}

#[tokio::test]
async fn a_retired_machine_does_not_hide_the_evidence_for_its_replacement() {
    for still_bound in [true, false] {
        let node = Node::new(Leaf, Roster, &[]).await;
        let evidence = install_evidence(&node);
        evidence.ready.cancel();
        let (agent, replacement) = (evidence.agent, evidence.peer);
        let store = store();
        node.bind(agent, machine(70)).await;
        node.set_peers(vec![peer(70), replacement]);
        node.subscribe(&store).await;
        node.feed(&[node.agent(), agent], true).await;
        let roles = || [peer(70), replacement].map(|p| node.role(&store, p).is_some());
        assert_eq!(roles(), [true, false], "the live binding decides");

        if !still_bound {
            node.bindings.write().await.clear_for_test();
        }
        node.retire(agent, machine(70)).await;
        node.manager.refresh_topic_peers().await;
        assert_eq!(roles(), [false, true], "still_bound={still_bound}");
        assert_eq!(node.stats().members_without_binding, 0);
    }
}

#[tokio::test]
async fn a_bootstrap_peer_outside_the_roster_gets_no_seat() {
    for (delivery, seated) in [(Observe, true), (Roster, false)] {
        let node = Node::new(Leaf, delivery, &[8]).await;
        let store = store();
        let agent = AgentId([40; 32]);
        node.bind(agent, machine(70)).await;
        node.set_peers(vec![peer(8), peer(70)]);
        node.subscribe(&store).await;
        node.feed(&[node.agent(), agent], true).await;
        node.manager
            .prefer_one_full_bootstrap_eager(&[id(&store)])
            .await;
        assert_eq!(node.role(&store, peer(8)).is_some(), seated, "{delivery:?}");
        assert!(node.role(&store, peer(70)).is_some());
    }
}

#[tokio::test]
async fn the_leaf_filter_paths_carry_a_group_topic_for_members_only() {
    let node = Node::new(Full, Roster, &[]).await;
    let (store, other) = (store(), "some/open/topic");
    let (member, stranger) = (AgentId([40; 32]), AgentId([41; 32]));
    node.subscribe(&store).await;
    node.subscribe(other).await;
    node.feed(&[node.agent(), member], true).await;

    assert_eq!(
        node.manager.leaf_filter_topic_ids(),
        vec![*id(other).as_bytes()]
    );
    let store_id = *id(&store).as_bytes();
    assert!(node.manager.admits_leaf_push(&store_id, &member));
    assert!(!node.manager.admits_leaf_push(&store_id, &stranger));
    assert!(node
        .manager
        .admits_leaf_push(id(other).as_bytes(), &stranger));
    let unopened = format!("x0x/group/{}/kv/02", group());
    for topic in [&store, &unopened] {
        assert!(node.manager.admits_lightpush(topic, &member));
        assert!(!node.manager.admits_lightpush(topic, &stranger));
    }
    let stats = node.stats();
    assert_eq!(
        (
            stats.leaf_ids_withheld,
            stats.leaf_push_refused,
            stats.lightpush_refused
        ),
        (1, 1, 2)
    );
    assert_eq!(stats.restricted_topics, 1, "the check records no topic");
}

#[tokio::test]
async fn the_push_tap_skips_group_topics_in_roster_mode() {
    for (delivery, tapped) in [(Observe, 2), (Roster, 1)] {
        let node = Node::new(Full, delivery, &[]).await;
        node.feed(&[node.agent()], true).await;
        let (tx, mut rx) = mpsc::channel(4);
        node.manager
            .install_leaf_push_tap(tx, Arc::default(), Arc::new(AtomicBool::new(true)));
        let author = test_support::signing_context();
        for topic in [store(), "some/open/topic".to_string()] {
            let inner = test_support::signed_inner_v2(&author, &topic, &Bytes::from_static(b"x"));
            node.manager
                .relay_fanout
                .verdict_for_test(&id(&topic), &inner);
        }
        let mut count = 0;
        while rx.try_recv().is_ok() {
            count += 1;
        }
        assert_eq!(count, tapped, "{delivery:?}");
    }
}

#[tokio::test]
async fn a_foreign_frame_never_reaches_the_push_tap_in_roster_mode() {
    for (delivery, tapped) in [(Observe, true), (Roster, false)] {
        let node = Node::new(Full, delivery, &[]).await;
        node.feed(&[node.agent()], true).await;
        let (tx, mut rx) = mpsc::channel(4);
        node.manager
            .install_leaf_push_tap(tx, Arc::default(), Arc::new(AtomicBool::new(true)));
        let store = store();
        let inner = test_support::signed_inner_v2(
            &test_support::signing_context(),
            &store,
            &Bytes::from_static(b"x"),
        );
        node.manager
            .group_delivery
            .as_foreign(id(&store), peer(9), async {
                node.manager
                    .relay_fanout
                    .verdict_for_test(&id(&store), &inner)
            })
            .await;
        assert_eq!(rx.try_recv().is_ok(), tapped, "{delivery:?}");
        assert_eq!(node.stats().restricted_topics, 0, "{delivery:?}");
    }
}

/// `frame` as a key-cache v3 frame that names its signer by reference.
fn as_v3(frame: &[u8]) -> Bytes {
    let message: saorsa_gossip_pubsub::GossipMessage =
        postcard::from_bytes(frame).expect("legacy frame");
    let mut bytes = crate::network::upload_cap::SG_KEY_CACHE_V3_MARKER.to_vec();
    let fields = (&message.header, &message.payload, &message.signature);
    bytes.extend(postcard::to_stdvec(&fields).expect("fields"));
    const KEY_REFERENCE: u8 = 1;
    bytes.push(KEY_REFERENCE);
    bytes.extend(PeerId::from_pubkey(&message.public_key).as_bytes());
    bytes.into()
}

#[tokio::test]
async fn a_strangers_frames_on_invented_stores_leave_nothing_behind() {
    let node = Node::new(Full, Roster, &[]).await;
    let agent = AgentId([40; 32]);
    node.bind(agent, machine(70)).await;
    node.feed(&[node.agent(), agent], true).await;
    let author = test_support::signing_context();
    let frame = |topic: &str, n: u8| {
        let inner = test_support::signed_inner_v2(&author, topic, &Bytes::from(vec![n]));
        test_support::outer_v2_frame(id(topic), inner, [n; 32])
    };
    let validators = node.manager.relay_fanout.registered_topics();
    let invented = |n: u8| format!("x0x/group/{}/kv/invented-{n}", group());
    for n in 0..4 {
        let legacy = frame(&invented(n), n);
        let bytes = if n % 2 == 0 { legacy } else { as_v3(&legacy) };
        let header = saorsa_gossip_pubsub::inspect_message_header(&bytes).expect("frame");
        assert_eq!(header.topic, id(&invented(n)));
        node.manager.handle_incoming(peer(9), None, bytes).await;
    }
    let stats = node.stats();
    assert_eq!((stats.refused_inbound, stats.restricted_topics), (4, 0));
    assert_eq!(node.manager.relay_fanout.registered_topics(), validators);
    let known = node.manager.plumtree.all_topic_ids().await;
    assert!((0..4).all(|n| !known.contains(&id(&invented(n)))));

    let unopened = invented(4);
    node.manager
        .handle_incoming(peer(70), None, frame(&unopened, 4))
        .await;
    assert_eq!(node.stats().restricted_topics, 1, "a member registers it");
    assert!(node.admits(&unopened, peer(70)) && !node.admits(&unopened, peer(9)));
}

#[tokio::test]
async fn observe_counts_a_strangers_frame_on_an_unopened_store_and_records_no_topic() {
    let node = Node::new(Full, Observe, &[]).await;
    node.feed(&[node.agent()], true).await;
    let author = test_support::signing_context();
    let store = store();
    let inner = test_support::signed_inner_v2(&author, &store, &Bytes::from_static(b"x"));
    let frame = test_support::outer_v2_frame(id(&store), inner, [7; 32]);
    node.manager.handle_incoming(peer(9), None, frame).await;
    let stats = node.stats();
    assert_eq!((stats.would_refuse_frames, stats.restricted_topics), (1, 0));
    let known = node.manager.plumtree.all_topic_ids().await;
    assert!(known.contains(&id(&store)), "observe relays the frame");
}

#[tokio::test]
async fn a_refused_frame_makes_no_mesh_neighbour() {
    let node = Node::new(Leaf, Roster, &[]).await;
    let store = store();
    node.subscribe(&store).await;
    node.feed(&[node.agent()], true).await;
    let author = test_support::signing_context();
    let inner = test_support::signed_inner_v2(&author, &store, &Bytes::from_static(b"x"));
    let frame = test_support::outer_v2_frame(id(&store), inner, [7; 32]);
    let before = node.stats().refused_inbound;
    node.manager.handle_incoming(peer(9), None, frame).await;
    assert_eq!(node.stats().refused_inbound, before + 1);
    assert!(!node
        .manager
        .plumtree_mesh_peers
        .lock()
        .expect("mesh peers")
        .contains(&peer(9)));
}

#[tokio::test]
async fn overlapping_roster_replacements_apply_one_after_the_other() {
    let node = Node::new(Leaf, Roster, &[]).await;
    let store = store();
    let (first, second) = (AgentId([40; 32]), AgentId([41; 32]));
    node.bind(first, machine(70)).await;
    node.bind(second, machine(71)).await;
    node.subscribe(&store).await;
    let admitted = || [70, 71].map(|n| node.admits(&store, peer(n)));

    let entered = Arc::new(tokio::sync::Barrier::new(2));
    let release = Arc::new(tokio::sync::Barrier::new(2));
    let set_pause = |pause| {
        *node.manager.roster_after_swap_pause.lock().expect("pause") = pause;
    };
    set_pause(Some((Arc::clone(&entered), Arc::clone(&release))));
    let (earlier, later) = ([node.agent(), first], [node.agent(), second]);
    let mut earlier = Box::pin(node.feed(&earlier, true));
    tokio::select! {
        () = &mut earlier => panic!("the first call pauses after its swap"),
        _ = entered.wait() => {}
    }
    set_pause(None);

    let mut later = Box::pin(node.feed(&later, true));
    assert!(futures::poll!(&mut later).is_pending());
    assert_eq!(admitted(), [true, false], "the second call waits");

    tokio::join!(earlier, later, release.wait());
    assert_eq!(admitted(), [false, true]);
    let rosters = node.manager.group_rosters.read().await;
    assert_eq!(rosters[&group()].active_agents, [node.agent(), second]);
}
