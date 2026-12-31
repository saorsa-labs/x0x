#![cfg(test)]
//! Rejoins between whole daemon states, through the HTTP handlers and the
//! message handlers. Time is paused, so waits take no real time.

use super::super::tests::secure_endpoint_test_state_at;
use super::super::*;
use super::departures::{DepartureEntry, Phase};
use super::driver;
use crate::groups::{GroupInfo, GroupMemberState, GroupPolicyPreset, GroupRole};
use crate::identity::AgentKeypair;
use serde_json::Value;

struct Node {
    state: Arc<AppState>,
    _dir: tempfile::TempDir,
}

impl Node {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = Self::open(dir.path(), AgentKeypair::generate().unwrap()).await;
        Self { state, _dir: dir }
    }

    async fn open(data_dir: &FsPath, key: AgentKeypair) -> Arc<AppState> {
        let agent = Agent::builder()
            .with_machine_key(data_dir.join("machine.key"))
            .with_agent_key(key)
            .with_agent_cert_path(data_dir.join("agent.cert"))
            .with_peer_cache_disabled()
            .with_contact_store_path(data_dir.join("contacts.json"))
            .build()
            .await
            .unwrap();
        secure_endpoint_test_state_at(data_dir, Arc::new(agent))
            .await
            .unwrap()
    }

    fn id(&self) -> AgentId {
        self.state.agent.agent_id()
    }

    fn hex(&self) -> String {
        hex::encode(self.id().as_bytes())
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Plane {
    Public,
    Gss,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Via {
    Open,
    Invite,
}

const PATHS: [(Plane, Via); 3] = [
    (Plane::Public, Via::Open),
    (Plane::Public, Via::Invite),
    (Plane::Gss, Via::Invite),
];

/// `a` created the group, `d` is another admin and `b` is the admin that
/// leaves and rejoins. All hold the same head.
struct World {
    plane: Plane,
    group: String,
    a: Node,
    b: Node,
    d: Node,
    m: Node,
}

fn is_leave_of(message: &Value, member: &str) -> bool {
    message["event"] == "member_removed"
        && message["actor"] == member
        && message["agent_id"] == member
}

fn answer(message: &Value) -> Option<&str> {
    message["rejoin_answer"]["answer"].as_str()
}

impl World {
    async fn new(plane: Plane) -> Self {
        let (a, b, d, m) = tokio::join!(Node::new(), Node::new(), Node::new(), Node::new());
        let preset = match plane {
            Plane::Public => GroupPolicyPreset::PublicOpen,
            Plane::Gss => GroupPolicyPreset::PrivateSecure,
        };
        let creator = a.state.agent.identity().agent_keypair();
        let mut info = GroupInfo::with_policy(
            "g".into(),
            String::new(),
            creator.agent_id(),
            hex::encode(blake3::hash(a.hex().as_bytes()).as_bytes()),
            preset.to_policy(),
        );
        info.roster_revision = 1;
        for (node, role) in [
            (&b, GroupRole::Admin),
            (&d, GroupRole::Admin),
            (&m, GroupRole::Member),
        ] {
            info.add_member(node.hex(), role, Some(a.hex()), None);
        }
        if plane == Plane::Gss {
            for node in [&a, &b, &d, &m] {
                info.set_member_kem_public_key(
                    &node.hex(),
                    BASE64.encode(&node.state.agent_kem_keypair.public_bytes),
                );
            }
        }
        info.seal_commit(creator, now_millis_u64() - 60_000)
            .unwrap();
        let world = Self {
            plane,
            group: info.stable_group_id().to_string(),
            a,
            b,
            d,
            m,
        };
        for node in world.nodes() {
            world.put(node, info.clone()).await;
            for peer in world.nodes() {
                if peer.id() != node.id() {
                    node.state.rejoin.link.connect(&peer.state);
                }
            }
        }
        world.lose_leaves();
        world
    }

    fn nodes(&self) -> [&Node; 4] {
        [&self.a, &self.b, &self.d, &self.m]
    }

    /// Only the test delivers a leave.
    fn lose_leaves(&self) {
        let member = self.b.hex();
        self.b
            .state
            .rejoin
            .link
            .deliver_only(move |_, message| !is_leave_of(message, &member));
    }

    fn cut(&self, x: &Node, y: &Node) {
        x.state.rejoin.link.disconnect(&y.id());
        y.state.rejoin.link.disconnect(&x.id());
    }

    fn join_up(&self, x: &Node, y: &Node) {
        x.state.rejoin.link.connect(&y.state);
        y.state.rejoin.link.connect(&x.state);
    }

    fn isolate(&self, node: &Node) {
        for peer in self.nodes() {
            if peer.id() != node.id() {
                self.cut(node, peer);
            }
        }
    }

    fn reconnect(&self, node: &Node) {
        for peer in self.nodes() {
            if peer.id() != node.id() {
                self.join_up(node, peer);
            }
        }
    }

    async fn put(&self, node: &Node, info: GroupInfo) {
        let group = info.mls_group_id.clone();
        persist_named_groups_mutation(&node.state, |groups| {
            groups.insert(group, info);
            true
        })
        .await
        .unwrap();
    }

    /// Bring `to` to `from`'s head, as gossip does while both are online.
    async fn sync(&self, from: &Node, to: &Node) {
        let mut info = self.info(from).await.unwrap();
        let mine = self.info(to).await.unwrap();
        info.member_rejoins = mine.member_rejoins;
        info.issued_invites = mine.issued_invites;
        info.issued_invite_secrets = mine.issued_invite_secrets;
        self.put(to, info).await;
    }

    async fn info(&self, node: &Node) -> Option<GroupInfo> {
        let groups = node.state.named_groups.read().await;
        crate::server::resolve_group_entry_locked(&groups, &self.group)
            .map(|(_, info)| info.clone())
    }

    async fn entry(&self) -> DepartureEntry {
        self.b.state.rejoin.entry(&self.group).await.unwrap()
    }

    async fn leave(&self) -> NamedGroupMetadataEvent {
        let status = leave_group(
            State(Arc::clone(&self.b.state)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Path(self.group.clone()),
        )
        .await
        .into_response()
        .status();
        assert_eq!(status, StatusCode::OK);
        self.entry().await.leaves.last().unwrap().event().clone()
    }

    /// Any commit that is not a leave.
    async fn rename(&self, by: &Node) {
        let status = update_named_group(
            State(Arc::clone(&by.state)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Path(self.group.clone()),
            Json(UpdateGroupRequest {
                name: Some(format!("renamed {}", now_millis_u64())),
                description: None,
            }),
        )
        .await
        .into_response()
        .status();
        assert_eq!(status, StatusCode::OK);
    }

    async fn invite(&self) -> String {
        let info = self.info(&self.a).await.unwrap();
        let (invite, link) = assemble_signed_v4_invite(&self.a.state, &info, 86_400, None).unwrap();
        let now = now_millis_u64() / 1_000;
        let mut info = info;
        info.record_issued_invite_v2(
            invite.invite_secret.clone(),
            now - 60,
            now + 86_400,
            GroupRole::Member,
            None,
            crate::groups::InviteOrigin::Explicit,
            Some(link.clone()),
        );
        self.put(&self.a, info).await;
        link
    }

    async fn use_invite(&self, link: String) -> (StatusCode, Value) {
        let response = join_group_via_invite(
            State(Arc::clone(&self.b.state)),
            Json(JoinGroupRequest {
                invite: link,
                display_name: None,
                mode: None,
                expected_owner_user_id: None,
            }),
        )
        .await
        .into_response();
        read(response).await
    }

    async fn open_join(&self, authority: &Node) -> (StatusCode, Value) {
        let info = self.info(authority).await.unwrap();
        refresh_group_card_cache_from_info(&authority.state, &self.group, &info).await;
        let card = authority
            .state
            .group_card_cache
            .read()
            .await
            .get(&self.group)
            .cloned()
            .unwrap();
        self.b
            .state
            .group_card_cache
            .write()
            .await
            .insert(self.group.clone(), card);
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        let response = open_join_named_group(
            State(Arc::clone(&self.b.state)),
            Path(self.group.clone()),
            headers,
            Bytes::from_static(br#"{"allow_unproven_legacy":true}"#),
        )
        .await
        .into_response();
        read(response).await
    }

    async fn join(&self, path: Via) {
        let (status, body) = match path {
            Via::Open => self.open_join(&self.a).await,
            Via::Invite => {
                let link = self.invite().await;
                self.use_invite(link).await
            }
        };
        assert!(status.is_success(), "{status} {body}");
    }

    async fn deliver(&self, event: &NamedGroupMetadataEvent, from: &Node, to: &Node) {
        Box::pin(apply_named_group_metadata_event(
            &to.state,
            event.clone(),
            from.id(),
            true,
            None,
        ))
        .await;
    }

    async fn lists_b(&self, node: &Node) -> bool {
        self.info(node)
            .await
            .is_some_and(|info| info.has_active_member(&self.b.hex()))
    }

    async fn role_of_b(&self, node: &Node) -> Option<GroupRole> {
        self.info(node)
            .await
            .and_then(|info| info.members_v2.get(&self.b.hex()).cloned())
            .filter(|member| member.state == GroupMemberState::Active)
            .map(|member| member.role)
    }

    /// `b` is seated by an admin, holds `node`'s head and can read messages.
    async fn assert_converged(&self, node: &Node, role: GroupRole) {
        let theirs = self.info(node).await.unwrap();
        let entry = self.entry().await;
        let mine = self
            .info(&self.b)
            .await
            .unwrap_or_else(|| panic!("b holds no record; {:?}", entry.phase));
        assert_eq!(
            (mine.state_revision, &mine.state_hash),
            (theirs.state_revision, &theirs.state_hash)
        );
        assert_eq!(self.role_of_b(node).await, Some(role));
        assert_eq!(self.role_of_b(&self.b).await, Some(role));
        assert!(!theirs.is_fork_quarantined() && !mine.is_fork_quarantined());
        assert_eq!((entry.phase, entry.acknowledged), (Phase::Seated, true));
        if self.plane == Plane::Gss {
            assert!(mine.shared_secret.is_some());
            assert_eq!(mine.shared_secret, theirs.shared_secret);
            assert_eq!(mine.secret_epoch, theirs.secret_epoch);
        }
    }

    /// The member is off every roster, on one head. An admin that applied the
    /// member's own leave cannot gossip it, so the others fetch it.
    async fn assert_unlisted_everywhere(&self) {
        for (from, to) in [(&self.a, &self.d), (&self.d, &self.a)] {
            request_treekem_catchup_page(&from.state, &self.group, &to.id()).await;
            wait(5).await;
        }
        let (a, d) = (
            self.info(&self.a).await.unwrap(),
            self.info(&self.d).await.unwrap(),
        );
        assert!(!a.has_active_member(&self.b.hex()));
        assert_eq!(
            (a.state_revision, &a.state_hash),
            (d.state_revision, &d.state_hash)
        );
        assert!(!a.is_fork_quarantined() && !d.is_fork_quarantined());
        assert!(self.info(&self.b).await.is_none());
    }

    /// How many invites were used.
    async fn invites_used(&self) -> usize {
        self.info(&self.a)
            .await
            .unwrap()
            .issued_invites
            .values()
            .filter(|record| record.consumed_by.is_some())
            .count()
    }
}

async fn read(response: axum::response::Response) -> (StatusCode, Value) {
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn wait(seconds: u64) {
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}

/// Row 1. A leave that lost its place, delivered after the rejoin.
#[tokio::test(start_paused = true)]
async fn a_displaced_leave_after_the_rejoin_does_not_remove_the_member() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        w.rename(&w.a).await;
        w.join(path).await;
        wait(60).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        let before = w.info(&w.a).await.unwrap();

        w.deliver(&leave, &w.b, &w.a).await;
        wait(120).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        let after = w.info(&w.a).await.unwrap();
        assert_eq!(after.state_hash, before.state_hash, "{plane:?} {path:?}");
        assert_eq!(after.secret_epoch, before.secret_epoch);
        assert_eq!(w.invites_used().await, 0);
    }
}

/// Row 2. The admin that gets the leave did not see the rejoin.
#[tokio::test(start_paused = true)]
async fn a_statement_at_another_admin_cancels_the_removal() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        let leave = w.leave().await;
        w.rename(&w.a).await;
        w.sync(&w.a, &w.d).await;
        w.join(path).await;
        wait(60).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;

        w.isolate(&w.b);
        w.deliver(&leave, &w.b, &w.d).await;
        wait(120).await;
        assert_eq!(w.role_of_b(&w.d).await, Some(GroupRole::Admin));
        let (a, d) = (w.info(&w.a).await.unwrap(), w.info(&w.d).await.unwrap());
        assert_eq!(a.state_hash, d.state_hash, "{plane:?} {path:?}");
        assert!(!a.is_fork_quarantined() && !d.is_fork_quarantined());
    }
}

/// Rows 4 and 5. The leave still fits the chain, so it ends the seat and the
/// running join gives a new one.
#[tokio::test(start_paused = true)]
async fn an_ordinary_leave_after_the_rejoin_is_applied_and_the_member_is_readmitted() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        w.deliver(&leave, &w.b, &w.m).await;
        assert!(!w.lists_b(&w.m).await);
        w.join(path).await;
        wait(60).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;

        w.deliver(&leave, &w.b, &w.a).await;
        wait(180).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
        w.assert_converged(&w.m, GroupRole::Member).await;
        let used = usize::from(path == Via::Invite);
        assert_eq!(w.invites_used().await, used, "{plane:?} {path:?}");
    }
}

/// Row 6. The inviter is offline while the leave lands elsewhere.
#[tokio::test(start_paused = true)]
async fn a_member_seated_by_its_invite_is_readmitted_when_the_inviter_returns() {
    for plane in [Plane::Public, Plane::Gss] {
        let w = World::new(plane).await;
        let leave = w.leave().await;
        let link = w.invite().await;
        w.isolate(&w.a);
        let (status, body) = w.use_invite(link).await;
        assert!(status.is_success(), "{status} {body}");
        w.deliver(&leave, &w.b, &w.d).await;
        assert!(!w.lists_b(&w.d).await);
        wait(120).await;
        assert!(w.lists_b(&w.b).await);
        assert!(!w.entry().await.acknowledged);

        w.reconnect(&w.a);
        w.deliver(&leave, &w.b, &w.a).await;
        wait(240).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
        assert_eq!(w.invites_used().await, 1);
    }
}

/// Row 7. The member never hears that the leave ended its seat.
#[tokio::test(start_paused = true)]
async fn a_check_recovers_a_seat_when_every_ended_message_is_lost() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        w.join(path).await;
        wait(60).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        wait(600).await;

        w.a.state
            .rejoin
            .link
            .deliver_only(|_, message| answer(message) != Some("ended"));
        w.deliver(&leave, &w.b, &w.a).await;
        wait(300).await;
        assert!(!w.lists_b(&w.a).await, "{plane:?} {path:?}");
        assert!(w.lists_b(&w.b).await);

        driver::maintain(&w.b.state).await;
        wait(180).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
    }
}

/// Row 8. The leave lands when the invite is no longer good.
#[tokio::test(start_paused = true)]
async fn an_expired_invite_ends_in_a_refusal_and_a_withdrawal() {
    for plane in [Plane::Public, Plane::Gss] {
        let w = World::new(plane).await;
        let leave = w.leave().await;
        w.join(Via::Invite).await;
        wait(660).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        let mut info = w.info(&w.a).await.unwrap();
        for record in info.issued_invites.values_mut() {
            record.expires_at_secs = 1;
        }
        w.put(&w.a, info).await;

        w.deliver(&leave, &w.b, &w.a).await;
        wait(1_200).await;
        assert!(!w.lists_b(&w.a).await);
        assert!(!w.lists_b(&w.b).await);
        let entry = w.entry().await;
        assert!(
            matches!(entry.phase, Phase::Left | Phase::Withdrawing),
            "{:?}",
            entry.phase
        );
        assert_eq!(w.invites_used().await, 0);
    }
}

/// Nobody can say that the member returned, so the leave takes effect.
#[tokio::test(start_paused = true)]
async fn an_unanswered_displaced_leave_removes_the_member_and_tells_it() {
    for plane in [Plane::Public, Plane::Gss] {
        let w = World::new(plane).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        w.rename(&w.a).await;
        w.isolate(&w.b);
        w.deliver(&leave, &w.b, &w.a).await;
        assert!(w.lists_b(&w.a).await);
        wait(120).await;
        assert!(!w.lists_b(&w.a).await);
        assert!(!w.info(&w.a).await.unwrap().is_fork_quarantined());
        let told = w.a.state.rejoin.link.sent().iter().any(|(to, message)| {
            *to == w.b.id()
                && message["event"] == "member_removed"
                && message["agent_id"] == w.b.hex()
        });
        assert!(told, "{plane:?}");

        w.reconnect(&w.b);
        w.join(if plane == Plane::Public {
            Via::Open
        } else {
            Via::Invite
        })
        .await;
        wait(180).await;
        w.assert_converged(&w.a, GroupRole::Member).await;
    }
}

/// `DELETE` while the attempt runs, and from both forms of a local seat.
#[tokio::test(start_paused = true)]
async fn a_delete_after_a_rejoin_leaves_the_member_unlisted() {
    for (plane, path) in PATHS {
        for joined_for in [0, 60] {
            let w = World::new(plane).await;
            let _first = w.leave().await;
            w.rename(&w.a).await;
            w.sync(&w.a, &w.d).await;
            w.join(path).await;
            wait(joined_for).await;
            assert_eq!(leave_status(&w).await, StatusCode::OK);
            assert!(w.info(&w.b).await.is_none());
            assert_eq!(leave_status(&w).await, StatusCode::NOT_FOUND);
            assert_eq!(w.entry().await.phase, Phase::Withdrawing);
            wait(1_200).await;
            assert_eq!(
                w.entry().await.phase,
                Phase::Left,
                "{plane:?} {path:?} {joined_for}"
            );
            w.assert_unlisted_everywhere().await;
        }
    }
}

async fn leave_status(w: &World) -> StatusCode {
    leave_group(
        State(Arc::clone(&w.b.state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(w.group.clone()),
    )
    .await
    .into_response()
    .status()
}

/// No admin is reachable for the whole attempt.
#[tokio::test(start_paused = true)]
async fn a_join_that_nobody_answers_becomes_a_withdrawal() {
    let w = World::new(Plane::Public).await;
    let _leave = w.leave().await;
    w.isolate(&w.b);
    let (status, body) = w.open_join(&w.a).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "requested");
    assert_eq!(w.entry().await.phase, Phase::Joining);
    wait(660).await;
    assert_eq!(w.entry().await.phase, Phase::Withdrawing);
    assert!(w.info(&w.b).await.is_none());

    w.reconnect(&w.b);
    wait(4_000).await;
    assert_eq!(w.entry().await.phase, Phase::Left);
    w.assert_unlisted_everywhere().await;
}

/// The daemon stops in each phase and starts again from its files.
#[tokio::test(start_paused = true)]
async fn a_restarted_member_finishes_what_it_started() {
    for delete in [false, true] {
        let w = World::new(Plane::Public).await;
        let _leave = w.leave().await;
        w.rename(&w.a).await;
        w.isolate(&w.b);
        let (status, _) = w.open_join(&w.a).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        if delete {
            assert_eq!(leave_status(&w).await, StatusCode::OK);
        }
        w.b.state.shutdown_started.cancel();
        wait(1).await;

        let key = w.b.state.agent.identity().agent_keypair();
        let (public, secret) = key.to_bytes();
        let key = AgentKeypair::from_bytes(&public, &secret).unwrap();
        let state = Node::open(w.b._dir.path(), key).await;
        let World {
            plane,
            group,
            a,
            b,
            d,
            m,
        } = w;
        let w = World {
            plane,
            group,
            a,
            b: Node {
                state,
                _dir: b._dir,
            },
            d,
            m,
        };
        w.reconnect(&w.b);
        super::runtime::resume_all(&w.b.state).await;
        wait(if delete { 1_200 } else { 120 }).await;
        if delete {
            assert!(!w.lists_b(&w.a).await);
            assert_eq!(w.entry().await.phase, Phase::Left);
        } else {
            w.assert_converged(&w.a, GroupRole::Admin).await;
        }
    }
}

/// An admin removed the member on purpose. A check must not undo it.
#[tokio::test(start_paused = true)]
async fn a_check_does_not_undo_a_deliberate_removal() {
    let w = World::new(Plane::Public).await;
    let _leave = w.leave().await;
    w.rename(&w.a).await;
    w.sync(&w.a, &w.d).await;
    w.join(Via::Open).await;
    wait(660).await;
    w.assert_converged(&w.a, GroupRole::Admin).await;

    w.isolate(&w.b);
    let status = remove_named_group_member(
        State(Arc::clone(&w.a.state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path((w.group.clone(), w.b.hex())),
    )
    .await
    .into_response()
    .status();
    assert_eq!(status, StatusCode::OK);
    wait(300).await;
    assert!(w.lists_b(&w.b).await);

    w.reconnect(&w.b);
    driver::maintain(&w.b.state).await;
    wait(180).await;
    assert!(!w.lists_b(&w.a).await);
    assert!(w.info(&w.b).await.is_none());
    assert_eq!(w.entry().await.phase, Phase::Left);

    w.join(Via::Open).await;
    wait(180).await;
    w.assert_converged(&w.a, GroupRole::Member).await;
}

/// Only the member itself may ask to be removed, and only it can confirm it.
#[tokio::test(start_paused = true)]
async fn a_withdrawal_for_a_seated_member_or_by_another_agent_does_nothing() {
    let w = World::new(Plane::Public).await;
    let _leave = w.leave().await;
    w.rename(&w.a).await;
    w.join(Via::Open).await;
    wait(60).await;
    w.assert_converged(&w.a, GroupRole::Admin).await;
    let head = w.info(&w.a).await.unwrap().state_hash;
    let withdraw = super::wire::RejoinQuery {
        query_id: driver::new_query_id(),
        member_agent_id: w.b.hex(),
        want: super::wire::RejoinWant::Withdraw {
            seq: w.entry().await.last_seq,
            min_revision: 1,
            leave: None,
        },
    };
    for sender in [&w.b, &w.m] {
        driver::send_query(&sender.state, &w.group, w.a.id(), withdraw.clone());
        wait(60).await;
        assert_eq!(w.info(&w.a).await.unwrap().state_hash, head);
    }
    let removed = w.a.state.rejoin.link.sent();
    assert!(!removed.iter().any(|(_, m)| answer(m) == Some("removed")));
    w.assert_converged(&w.a, GroupRole::Admin).await;
}

/// Without a `go` there is no seal, however often the join is sent again.
#[tokio::test(start_paused = true)]
async fn an_admin_does_not_admit_without_a_go() {
    for (plane, path) in PATHS {
        let w = World::new(plane).await;
        let leave = w.leave().await;
        w.deliver(&leave, &w.b, &w.a).await;
        w.deliver(&leave, &w.b, &w.d).await;
        w.b.state
            .rejoin
            .link
            .deliver_only(|_, message| answer(message) != Some("go"));
        w.join(path).await;
        wait(300).await;
        assert!(!w.lists_b(&w.a).await, "{plane:?} {path:?}");
        assert!(!w.lists_b(&w.d).await);
        assert_eq!(w.entry().await.phase, Phase::Joining);
        assert_eq!(w.invites_used().await, 0);

        w.b.state.rejoin.link.deliver_all();
        wait(240).await;
        assert_eq!(w.role_of_b(&w.b).await, Some(GroupRole::Member));
        assert!(w.entry().await.acknowledged);
    }
}

/// The join result is lost, and later the admin has none staged.
#[tokio::test(start_paused = true)]
async fn a_lost_join_result_is_served_again() {
    for plane in [Plane::Public, Plane::Gss] {
        for forget in [false, true] {
            let w = World::new(plane).await;
            w.isolate(&w.d);
            let leave = w.leave().await;
            w.deliver(&leave, &w.b, &w.a).await;
            w.a.state.rejoin.link.deliver_only(|_, message| {
                message["event"] != "member_added"
                    && message["event"] != "secure_share_delivered"
                    && message["type"] != "result"
            });
            w.join(Via::Invite).await;
            wait(45).await;
            assert!(w.lists_b(&w.a).await, "{plane:?}");
            assert_eq!(w.entry().await.phase, Phase::Joining);
            if forget {
                w.a.state.pending_join_results.write().await.clear();
                w.a.state.treekem_event_log.write().await.clear();
            }
            w.a.state.rejoin.link.deliver_all();
            wait(240).await;
            w.assert_converged(&w.a, GroupRole::Member).await;
            assert_eq!(w.invites_used().await, 1);
        }
    }
}

/// The attempt was saved and its stub was not, as after a crash.
#[tokio::test(start_paused = true)]
async fn using_an_invite_again_after_an_interrupted_install_starts_a_new_attempt() {
    let w = World::new(Plane::Public).await;
    let leave = w.leave().await;
    w.deliver(&leave, &w.b, &w.a).await;
    let link = w.invite().await;
    w.isolate(&w.b);
    let (status, body) = w.use_invite(link.clone()).await;
    assert!(status.is_success(), "{status} {body}");
    let first = w.entry().await.last_seq;
    persist_named_groups_mutation(&w.b.state, |groups| {
        groups.clear();
        true
    })
    .await
    .unwrap();
    w.b.state.pending_join_attempts.lock().unwrap().clear();
    w.reconnect(&w.b);

    let (status, body) = w.use_invite(link).await;
    assert!(status.is_success(), "{status} {body}");
    assert!(w.entry().await.last_seq > first);
    wait(180).await;
    w.assert_converged(&w.a, GroupRole::Member).await;
    assert_eq!(w.invites_used().await, 1);
}

async fn join_state(w: &World) -> (StatusCode, Value) {
    let response = get_group_join_status(
        State(Arc::clone(&w.b.state)),
        Path(w.group.clone()),
        axum::extract::Query(HashMap::new()),
    )
    .await
    .into_response();
    read(response).await
}

async fn listed_groups(w: &World) -> usize {
    let response = list_named_groups(State(Arc::clone(&w.b.state)))
        .await
        .into_response();
    let (_, body) = read(response).await;
    body["groups"].as_array().unwrap().len()
}

/// What the caller sees while the seat is lost and the attempt still runs.
#[tokio::test(start_paused = true)]
async fn the_api_reports_a_lost_seat_as_a_pending_join() {
    for path in [Via::Open, Via::Invite] {
        let w = World::new(Plane::Public).await;
        w.isolate(&w.d);
        let leave = w.leave().await;
        let link = w.invite().await;
        let (status, body) = match path {
            Via::Open => w.open_join(&w.a).await,
            Via::Invite => w.use_invite(link.clone()).await,
        };
        assert!(status.is_success(), "{status} {body}");
        wait(60).await;
        w.assert_converged(&w.a, GroupRole::Admin).await;
        w.b.state
            .rejoin
            .link
            .deliver_only(|_, message| answer(message) != Some("go"));
        w.deliver(&leave, &w.b, &w.a).await;
        wait(60).await;

        assert_eq!(w.entry().await.phase, Phase::Joining, "{path:?}");
        assert_eq!(listed_groups(&w).await, 1);
        let (status, body) = join_state(&w).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["join_state"], "pending_authority_commit", "{body}");

        let seq = w.entry().await.last_seq;
        let (status, body) = match path {
            Via::Open => w.open_join(&w.a).await,
            Via::Invite => w.use_invite(link).await,
        };
        assert!(status.is_success(), "{status} {body}");
        assert_eq!(w.entry().await.last_seq, seq, "the same join only resends");

        assert_eq!(leave_status(&w).await, StatusCode::OK);
        assert_eq!(listed_groups(&w).await, 0);
        assert_eq!(leave_status(&w).await, StatusCode::NOT_FOUND);
    }
}

/// A ban ends the attempt, and the member stays out.
#[tokio::test(start_paused = true)]
async fn a_banned_member_is_not_readmitted() {
    let w = World::new(Plane::Public).await;
    let _leave = w.leave().await;
    w.rename(&w.a).await;
    w.sync(&w.a, &w.d).await;
    w.join(Via::Open).await;
    wait(60).await;
    w.assert_converged(&w.a, GroupRole::Admin).await;
    let status = ban_group_member(
        State(Arc::clone(&w.a.state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path((w.group.clone(), w.b.hex())),
    )
    .await
    .into_response()
    .status();
    assert_eq!(status, StatusCode::OK);
    driver::maintain(&w.b.state).await;
    wait(1_200).await;
    assert!(!w.lists_b(&w.a).await);
    assert!(w.info(&w.a).await.unwrap().is_banned(&w.b.hex()));
}
