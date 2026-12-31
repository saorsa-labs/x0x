#![cfg(test)]
//! Four daemon states in one process, for the rejoin scenarios. Calls go
//! through the HTTP handlers and the message handlers. Time is paused, so
//! waits take no real time.

use super::super::tests::secure_endpoint_test_state_at;
use super::super::*;
use super::departures::{DepartureEntry, Phase};
use super::link::{receive, Sent};
use super::wire::{RejoinQuery, RejoinWant};
use super::{driver, runtime};
use crate::groups::{GroupInfo, GroupMemberState, GroupPolicyPreset, GroupRole};
use crate::identity::AgentKeypair;
use serde_json::Value;

pub(super) struct Node {
    pub(super) state: Arc<AppState>,
    pub(super) _dir: tempfile::TempDir,
}

impl Node {
    pub(super) async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = Self::open(dir.path(), AgentKeypair::generate().unwrap()).await;
        Self { state, _dir: dir }
    }

    pub(super) async fn open(data_dir: &FsPath, key: AgentKeypair) -> Arc<AppState> {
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

    pub(super) fn id(&self) -> AgentId {
        self.state.agent.agent_id()
    }

    pub(super) fn hex(&self) -> String {
        hex::encode(self.id().as_bytes())
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Plane {
    Public,
    Gss,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Via {
    Open,
    Invite,
}

pub(super) const PATHS: [(Plane, Via); 3] = [
    (Plane::Public, Via::Open),
    (Plane::Public, Via::Invite),
    (Plane::Gss, Via::Invite),
];

/// `a` created the group, `d` is another admin and `b` is the admin that
/// leaves and rejoins. All hold the same head.
pub(super) struct World {
    pub(super) plane: Plane,
    pub(super) group: String,
    pub(super) a: Node,
    pub(super) b: Node,
    pub(super) d: Node,
    pub(super) m: Node,
}

pub(super) fn is_leave_of(message: &Value, member: &str) -> bool {
    message["event"] == "member_removed"
        && message["actor"] == member
        && message["agent_id"] == member
}

pub(super) fn answer(message: &Value) -> Option<&str> {
    message["rejoin_answer"]["answer"].as_str()
}

impl World {
    pub(super) async fn new(plane: Plane) -> Self {
        Self::with_extra_members(plane, 0).await
    }

    /// The extra members are only names on the roster.
    pub(super) async fn with_extra_members(plane: Plane, extra: u8) -> Self {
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
        for n in 0..extra {
            let id = hex::encode([n + 1; 32]);
            info.add_member(id, GroupRole::Member, Some(a.hex()), None);
        }
        if plane == Plane::Gss {
            for node in [&a, &b, &d, &m] {
                info.set_member_kem_public_key(
                    &node.hex(),
                    BASE64.encode(&node.state.agent_kem_keypair.public_bytes),
                );
            }
            // A key rotation needs a key for every member.
            for n in 0..extra {
                info.set_member_kem_public_key(
                    &hex::encode([n + 1; 32]),
                    BASE64.encode(&m.state.agent_kem_keypair.public_bytes),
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

    pub(super) fn nodes(&self) -> [&Node; 4] {
        [&self.a, &self.b, &self.d, &self.m]
    }

    /// Only the test delivers a leave.
    pub(super) fn lose_leaves(&self) {
        let member = self.b.hex();
        self.b
            .state
            .rejoin
            .link
            .deliver_only(move |_, message| !is_leave_of(message, &member));
    }

    pub(super) fn cut(&self, x: &Node, y: &Node) {
        x.state.rejoin.link.disconnect(&y.id());
        y.state.rejoin.link.disconnect(&x.id());
    }

    pub(super) fn join_up(&self, x: &Node, y: &Node) {
        x.state.rejoin.link.connect(&y.state);
        y.state.rejoin.link.connect(&x.state);
    }

    pub(super) fn isolate(&self, node: &Node) {
        for peer in self.nodes() {
            if peer.id() != node.id() {
                self.cut(node, peer);
            }
        }
    }

    pub(super) fn reconnect(&self, node: &Node) {
        for peer in self.nodes() {
            if peer.id() != node.id() {
                self.join_up(node, peer);
            }
        }
    }

    pub(super) async fn put(&self, node: &Node, info: GroupInfo) {
        let group = info.mls_group_id.clone();
        persist_named_groups_mutation(&node.state, |groups| {
            groups.insert(group, info);
            true
        })
        .await
        .unwrap();
    }

    /// Bring `to` to `from`'s head, as gossip does while both are online.
    pub(super) async fn sync(&self, from: &Node, to: &Node) {
        let mut info = self.info(from).await.unwrap();
        let mine = self.info(to).await.unwrap();
        info.member_rejoins = mine.member_rejoins;
        info.issued_invites = mine.issued_invites;
        info.issued_invite_secrets = mine.issued_invite_secrets;
        self.put(to, info).await;
    }

    pub(super) async fn info(&self, node: &Node) -> Option<GroupInfo> {
        let groups = node.state.named_groups.read().await;
        crate::server::resolve_group_entry_locked(&groups, &self.group)
            .map(|(_, info)| info.clone())
    }

    pub(super) async fn entry(&self) -> DepartureEntry {
        self.b.state.rejoin.entry(&self.group).await.unwrap()
    }

    pub(super) async fn leave(&self) -> NamedGroupMetadataEvent {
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
    pub(super) async fn rename(&self, by: &Node) {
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

    /// `by` commits something that `other`, another admin, does not get.
    pub(super) async fn rename_apart(&self, by: &Node, other: &Node) {
        self.cut(by, other);
        self.rename(by).await;
        // A commit is sent to each member at once and again after 8 s.
        wait(10).await;
        self.join_up(by, other);
    }

    pub(super) async fn invite(&self) -> String {
        self.invite_by(&self.a).await
    }

    pub(super) async fn invite_by(&self, by: &Node) -> String {
        let info = self.info(by).await.unwrap();
        let (invite, link) = assemble_signed_v4_invite(&by.state, &info, 86_400, None).unwrap();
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
        let roster = crate::groups::state_commit::roster_projection_digest_only(&info.members_v2);
        info.bind_issued_invite_base_roster_root(
            &invite.invite_secret,
            Some(crate::groups::state_commit::roster_root_of_projection(
                &roster,
            )),
        );
        self.put(by, info).await;
        link
    }

    pub(super) async fn use_invite(&self, link: String) -> (StatusCode, Value) {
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

    pub(super) async fn open_join(&self, authority: &Node) -> (StatusCode, Value) {
        self.open_join_as(&self.b, authority).await
    }

    pub(super) async fn open_join_as(
        &self,
        joiner: &Node,
        authority: &Node,
    ) -> (StatusCode, Value) {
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
        joiner
            .state
            .group_card_cache
            .write()
            .await
            .insert(self.group.clone(), card);
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        let response = open_join_named_group(
            State(Arc::clone(&joiner.state)),
            Path(self.group.clone()),
            headers,
            Bytes::from_static(br#"{"allow_unproven_legacy":true}"#),
        )
        .await
        .into_response();
        read(response).await
    }

    pub(super) async fn join(&self, path: Via) {
        self.join_through(path, &self.a).await;
    }

    pub(super) async fn join_through(&self, path: Via, admin: &Node) {
        let (status, body) = match path {
            Via::Open => self.open_join(admin).await,
            Via::Invite => {
                let link = self.invite_by(admin).await;
                self.use_invite(link).await
            }
        };
        assert!(status.is_success(), "{status} {body}");
    }

    pub(super) async fn deliver(&self, event: &NamedGroupMetadataEvent, from: &Node, to: &Node) {
        Box::pin(apply_named_group_metadata_event(
            &to.state,
            event.clone(),
            from.id(),
            true,
            None,
        ))
        .await;
    }

    pub(super) async fn lists_b(&self, node: &Node) -> bool {
        self.info(node)
            .await
            .is_some_and(|info| info.has_active_member(&self.b.hex()))
    }

    pub(super) async fn role_of_b(&self, node: &Node) -> Option<GroupRole> {
        self.info(node)
            .await
            .and_then(|info| info.members_v2.get(&self.b.hex()).cloned())
            .filter(|member| member.state == GroupMemberState::Active)
            .map(|member| member.role)
    }

    /// `b` is seated by an admin, holds `node`'s head and can read messages.
    pub(super) async fn assert_converged(&self, node: &Node, role: GroupRole) {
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
    pub(super) async fn assert_unlisted_everywhere(&self) {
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
            (d.state_revision, &d.state_hash),
            "{:?}",
            self.plane
        );
        assert!(!a.is_fork_quarantined() && !d.is_fork_quarantined());
        assert!(self.info(&self.b).await.is_none());
    }

    /// How many invites were used.
    pub(super) async fn invites_used(&self) -> usize {
        self.info(&self.a)
            .await
            .unwrap()
            .issued_invites
            .values()
            .filter(|record| record.consumed_by.is_some())
            .count()
    }
}

pub(super) async fn read(response: axum::response::Response) -> (StatusCode, Value) {
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/// Let paused time pass.
pub(in crate::server) async fn wait(seconds: u64) {
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}

pub(super) async fn leave_status(w: &World) -> StatusCode {
    leave_group(
        State(Arc::clone(&w.b.state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(w.group.clone()),
    )
    .await
    .into_response()
    .status()
}

pub(super) fn owner() -> axum::extract::Extension<crate::server::rider_auth::ActorContext> {
    axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true })
}

/// The path a rejoin takes on a plane, when a test runs one path per plane.
pub(super) fn path_on(plane: Plane) -> Via {
    match plane {
        Plane::Public => Via::Open,
        Plane::Gss => Via::Invite,
    }
}

pub(super) const PLANES: [Plane; 2] = [Plane::Public, Plane::Gss];

pub(super) fn want(message: &Value) -> Option<&str> {
    message["rejoin_query"]["want"].as_str()
}

pub(super) fn is_join(message: &Value) -> bool {
    message["type"] == "open_join_request" || message["event"] == "member_joined"
}

pub(super) fn is_snapshot(message: &Value) -> bool {
    message["message_type"]
        == crate::server::routes::public_group_bootstrap_outbox::PUBLIC_GROUP_BOOTSTRAP_MESSAGE_TYPE
}

/// The events another admin did not serve while its log was hidden.
pub(super) struct HiddenLog(HashMap<String, VecDeque<NamedGroupMetadataEvent>>);

/// What identifies a head: its revision and hash.
pub(super) type Head = (u64, String);

impl World {
    fn node_mut(&mut self, id: AgentId) -> &mut Node {
        [&mut self.a, &mut self.b, &mut self.d, &mut self.m]
            .into_iter()
            .find(|node| node.id() == id)
            .unwrap()
    }

    /// Stop a daemon and start it again from its files, still cut off from
    /// the others. Nothing is resumed yet.
    pub(super) async fn stop_and_open(&mut self, id: AgentId) {
        let node = self.node_mut(id);
        node.state.shutdown_started.cancel();
        wait(1).await;
        let wall_ms = node.state.rejoin.clock().wall_ms;
        let (public, secret) = node.state.agent.identity().agent_keypair().to_bytes();
        let key = AgentKeypair::from_bytes(&public, &secret).unwrap();
        node.state = Node::open(node._dir.path(), key).await;
        // Only paused time passed, so the new process would start in the past.
        let behind_ms = wall_ms.saturating_sub(node.state.rejoin.clock().wall_ms);
        node.state
            .rejoin
            .skew_ms
            .store(behind_ms as i64, Ordering::Relaxed);
        restore_treekem_catchup_logs(&node.state).await;
        let node = self.nodes().into_iter().find(|node| node.id() == id);
        self.isolate(node.unwrap());
    }

    pub(super) async fn restart(&mut self, id: AgentId) {
        self.stop_and_open(id).await;
        let node = self.nodes().into_iter().find(|node| node.id() == id);
        let node = node.unwrap();
        self.reconnect(node);
        self.lose_leaves();
        runtime::resume_all(&node.state).await;
    }

    /// Move `node`'s wall clock, on top of any earlier move.
    pub(super) fn set_clock_ahead(&self, node: &Node, seconds: i64) {
        node.state
            .rejoin
            .skew_ms
            .fetch_add(seconds * 1_000, Ordering::Relaxed);
    }

    pub(super) async fn head(&self, node: &Node) -> Head {
        let info = self.info(node).await.unwrap();
        (info.state_revision, info.state_hash)
    }

    /// `node` still reports its head but cannot serve the commits behind it.
    pub(super) async fn hide_log(&self, node: &Node) -> HiddenLog {
        HiddenLog(std::mem::take(
            &mut *node.state.treekem_event_log.write().await,
        ))
    }

    pub(super) async fn show_log(&self, node: &Node, log: HiddenLog) {
        *node.state.treekem_event_log.write().await = log.0;
    }

    pub(super) async fn remove_through(&self, by: &Node, target: &Node) {
        let status = remove_named_group_member(
            State(Arc::clone(&by.state)),
            owner(),
            Path((self.group.clone(), target.hex())),
        )
        .await
        .into_response()
        .status();
        assert_eq!(status, StatusCode::OK);
    }

    /// Deliver one message now, past every filter and cut.
    pub(super) async fn inject(&self, from: &Node, to: &Node, message: Value) {
        receive(&to.state, from.id(), from.state.agent.machine_id(), message).await;
    }

    pub(super) fn ask(&self, from: &Node, to: &Node, about: &Node, want: RejoinWant) -> String {
        let query_id = driver::new_query_id();
        let query = RejoinQuery {
            query_id: query_id.clone(),
            member_agent_id: about.hex(),
            want,
        };
        driver::send_query(&from.state, &self.group, to.id(), query);
        query_id
    }

    /// What `node` sent, in order, as far as `select` accepts it.
    pub(super) fn sent(&self, node: &Node, select: impl Fn(&Value) -> bool) -> Vec<Sent> {
        let mut sent = node.state.rejoin.link.sent_log();
        sent.retain(|sent| select(&sent.message));
        sent
    }

    /// Wait until `node` has sent more than `seen` such messages.
    pub(super) async fn next_sent(
        &self,
        node: &Node,
        seen: usize,
        limit_s: u64,
        select: impl Fn(&Value) -> bool,
    ) -> Sent {
        for _ in 0..limit_s * 20 {
            if let Some(found) = self.sent(node, &select).into_iter().nth(seen) {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{} sent no such message in {limit_s} s", node.hex());
    }

    /// Every admin holds one head, without `b` and without a quarantine.
    pub(super) async fn assert_removed_once(&self, removals: u64, before: &Head) {
        self.assert_unlisted_everywhere().await;
        let after = self.head(&self.a).await;
        assert_eq!(after.0, before.0 + removals, "commits since {before:?}");
    }
}
