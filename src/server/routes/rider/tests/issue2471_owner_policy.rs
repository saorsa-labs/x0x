#![cfg(test)]
//! #2471: a rider acts only inside its owner's allow policy.
//!
//! Outbound, `POST /rider/dm/send` reaches only a daemon the DM gate would
//! deliver from: this daemon, a same-owner agent, a `Trusted` or pinned
//! contact, or a holder of a current `Dm` ShareGrant.
//!
//! Inbound, a rider sees a rider DM only when the DM gate delivered the outer
//! DM and the certificate of the sending rider comes from the verified owner
//! of the sending daemon. The second rule stops a rider that user A
//! certified from speaking through the allowed daemon of user B.
//!
//! Each test runs one real daemon state with an owner, no network and a
//! device set. A remote daemon exists only as its keys: what it announced is
//! put into the discovery cache, and its DM goes through the same allow
//! ladder and post-gate dispatch that the raw-QUIC listener runs.

use super::*;
use x0x::identity::{
    AgentCertificate, AgentId, AgentKeypair, MachineId, MachineKeypair, UserKeypair,
};

fn clone_user(user: &UserKeypair) -> UserKeypair {
    let (public, secret) = user.to_bytes();
    UserKeypair::from_bytes(&public, &secret).unwrap()
}

/// The daemon under test.
struct Local {
    state: Arc<AppState>,
    _dir: tempfile::TempDir,
    owner: UserKeypair,
    devices: Arc<x0x::owner_sync::OwnerSyncStore>,
}

/// A rider enrolled on the daemon under test.
struct LocalRider {
    sub_hex: String,
    actor: ActorContext,
    record: RiderTokenRecord,
}

/// Another daemon, as its keys.
struct Remote {
    daemon: AgentKeypair,
    machine_key: MachineKeypair,
    machine: MachineId,
}

impl Remote {
    fn new() -> Self {
        let machine_key = MachineKeypair::generate().unwrap();
        Self {
            daemon: AgentKeypair::generate().unwrap(),
            machine: machine_key.machine_id(),
            machine_key,
        }
    }

    fn id(&self) -> AgentId {
        self.daemon.agent_id()
    }

    fn hex(&self) -> String {
        hex::encode(self.id().as_bytes())
    }
}

impl Local {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let owner = UserKeypair::generate().unwrap();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(data_dir)
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key(AgentKeypair::generate().unwrap())
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_user_key(clone_user(&owner))
                .with_peer_cache_disabled()
                .with_contact_store_path(data_dir.join("contacts.json"))
                .with_history(x0x::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(data_dir.join("history.db")),
                    ..x0x::history::HistoryConfig::default()
                })
                .build()
                .await
                .unwrap(),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            data_dir, agent,
        )
        .await
        .unwrap();
        let devices = Arc::new(
            x0x::owner_sync::OwnerSyncStore::load(&data_dir.join("devices"))
                .await
                .unwrap(),
        );
        state.agent.install_owner_device_store(Arc::clone(&devices));
        Self {
            state,
            _dir: dir,
            owner,
            devices,
        }
    }

    fn hex(&self) -> String {
        hex::encode(self.state.agent.agent_id().as_bytes())
    }

    /// Enrol a rider with the inbox and DM scopes, certified by the owner.
    async fn rider(&self) -> LocalRider {
        let sub = AgentKeypair::generate().unwrap();
        let sub_hex = hex::encode(sub.agent_id().as_bytes());
        let scopes: Vec<String> = ["inbox:read", "dm:read", "dm:send"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let now = unix_now_secs();
        let delegation = delegation_for(&self.owner, &sub, &self.hex(), now);
        let (_token, record) = self
            .state
            .rider_tokens
            .lock()
            .await
            .issue(
                sub_hex.clone(),
                Vec::new(),
                None,
                600,
                "dd".repeat(32),
                None,
                Some(delegation),
                now,
                scopes.clone(),
            )
            .await
            .unwrap();
        LocalRider {
            sub_hex: sub_hex.clone(),
            actor: ActorContext::Rider {
                sub_agent_id: sub_hex,
                token_id: record.token_id,
                token_hash: record.token_hash.clone(),
                groups: Vec::new(),
                scopes,
            },
            record,
        }
    }

    /// What the daemon learns from `remote`'s identity announcement: the
    /// certificate from `cert_owner`, when it announces one.
    async fn announce(&self, remote: &Remote, cert_owner: Option<&UserKeypair>) {
        let cert = cert_owner.map(|user| AgentCertificate::issue(user, &remote.daemon).unwrap());
        let owner_id = cert_owner.map(UserKeypair::user_id);
        self.announce_cert(remote, owner_id, cert).await;
    }

    async fn announce_cert(
        &self,
        remote: &Remote,
        user_id: Option<x0x::identity::UserId>,
        cert: Option<AgentCertificate>,
    ) {
        let now = unix_now_secs();
        let mut seen = crate::discovered_agent_fixture(0, now, &[], user_id);
        seen.agent_id = remote.id();
        seen.machine_id = remote.machine;
        seen.agent_public_key = remote.daemon.public_key().as_bytes().to_vec();
        seen.agent_certificate = cert;
        self.state
            .agent
            .identity_discovery_cache()
            .write()
            .await
            .insert(remote.id(), seen);
    }

    /// Record the authenticated binding of `remote` to its machine.
    async fn bind(&self, remote: &Remote) {
        x0x::dm_inbox::record_authenticated_machine_binding(
            &self.state.agent.authenticated_machine_bindings(),
            remote.id(),
            remote.machine,
            unix_now_secs(),
        )
        .await;
    }

    /// Put the machine of `remote` into the owner's device set.
    async fn enroll(&self, remote: &Remote) {
        self.devices
            .enroll(
                x0x::owner_sync::OwnerEnrollment::sign(
                    remote.machine,
                    &self.owner,
                    unix_now_secs().saturating_mul(1_000),
                    None,
                )
                .unwrap(),
            )
            .await
            .unwrap();
    }

    /// A daemon of the local owner on another, enrolled machine.
    async fn same_owner_daemon(&self) -> Remote {
        let remote = Remote::new();
        self.announce(&remote, Some(&self.owner)).await;
        self.bind(&remote).await;
        self.enroll(&remote).await;
        remote
    }

    /// Start the evidence store, with every peer related, and wait for its
    /// load.
    async fn start_evidence(&self) -> Arc<x0x::peer_evidence::PeerEvidenceStore> {
        let evidence = self.state.agent.peer_evidence();
        self.state
            .agent
            .start_peer_evidence(
                self._dir.path().join("evidence"),
                x0x::peer_evidence::EvidenceConfig::default(),
                Arc::new(|_| Some(true)),
            )
            .unwrap();
        assert!(evidence.wait(0).await);
        evidence.store().unwrap()
    }

    /// Put `remote` into the evidence store with a certificate from
    /// `certifier`: what a restart keeps of a peer, with no authenticated
    /// binding and no discovery entry.
    fn retain(
        store: &x0x::peer_evidence::PeerEvidenceStore,
        remote: &Remote,
        certifier: &UserKeypair,
    ) {
        let cert = AgentCertificate::issue(certifier, &remote.daemon).unwrap();
        let now_ms = x0x::dm::now_unix_ms();
        store
            .ingest(
                x0x::peer_evidence::record_with_certificate_for_test(
                    &remote.daemon,
                    &remote.machine_key,
                    Some(&cert),
                    now_ms,
                    now_ms,
                ),
                x0x::peer_evidence::IngestSource::Hello,
                now_ms,
            )
            .unwrap();
    }

    /// The refusal of `require_owner_allows_dm` for `remote`: its status and
    /// reason. `None` when the policy admits the target.
    async fn refusal(&self, remote: &Remote) -> Option<(StatusCode, String)> {
        let resp = require_owner_allows_dm(&self.state, &remote.id())
            .await
            .err()?;
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        Some((status, body["reason"].as_str().unwrap().to_string()))
    }

    /// A daemon of `owner` that the local owner marked `Trusted`.
    async fn trusted_daemon(&self, owner: Option<&UserKeypair>) -> Remote {
        let remote = Remote::new();
        self.announce(&remote, owner).await;
        self.bind(&remote).await;
        self.set_trust(&remote, x0x::contacts::TrustLevel::Trusted)
            .await;
        remote
    }

    async fn set_trust(&self, remote: &Remote, level: x0x::contacts::TrustLevel) {
        self.state
            .contacts
            .write()
            .await
            .set_trust(&remote.id(), level);
    }

    /// Deliver `payload` from `remote` as a verified raw-QUIC DM. This is
    /// the allow ladder and the post-gate dispatch of the direct listener.
    async fn deliver(&self, remote: &Remote, payload: Vec<u8>) {
        let agent = &self.state.agent;
        let (decision, evidence_busy) = agent
            .dm_allow_decision(&remote.id(), &remote.machine, true)
            .await;
        if !evidence_busy
            && matches!(
                decision,
                x0x::trust::TrustDecision::RejectBlocked
                    | x0x::trust::TrustDecision::RejectMachineMismatch
            )
        {
            return;
        }
        let cache = agent.identity_discovery_cache();
        let revoked = agent.revocation_set();
        let requests = agent.dm_requests_store();
        let gate = crate::RawDirectPolicyGate {
            local_agent_id: agent.agent_id(),
            owner_trust: agent.owner_trust(),
            discovery_cache: cache.as_ref(),
            revocation_set: revoked.as_ref(),
            dm_requests: requests.as_ref(),
            plumbing_validator: None,
            evidence_busy,
        };
        crate::dispatch_raw_direct_after_gates_with_policy(
            agent.direct_messaging(),
            agent.history(),
            &[],
            crate::RawDirectDelivery {
                sender: remote.id(),
                machine_id: remote.machine,
                digest: x0x::direct::dm_payload_digest_hex(&payload),
                data: payload,
                verified: true,
                trust_decision: Some(decision),
                observed_origin: None,
            },
            Some(&gate),
        )
        .await;
        self.drain_history().await;
    }

    /// Wait until every history write queued so far is on disk.
    async fn drain_history(&self) {
        let now = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
        let tag = format!("drain-{}", uuid::Uuid::new_v4());
        self.state
            .agent
            .history()
            .unwrap()
            .record_committed(x0x::history::HistoryRecord {
                msg_id: x0x::history::HistoryRecord::compute_epoch_msg_id(&tag, 0, tag.as_bytes()),
                scope: Scope::Group(tag.clone()),
                author_agent: None,
                author_machine: None,
                author_pubkey: None,
                sent_at_ms: now,
                seen_at_ms: now,
                direction: x0x::history::Direction::Outbound,
                content_type: "text/plain".to_string(),
                payload: tag.into_bytes(),
                signed_artifact: None,
                signature: None,
                sig_context: None,
                provenance: x0x::history::Provenance::LocalAppDecrypt,
                replace_key: None,
                thread_root: None,
                thread_parent: None,
                ingress_sender_agent: None,
                logical_request_id: None,
            })
            .await
            .unwrap();
    }

    /// DM history rows that `remote` authored: what the owner's own DM
    /// surfaces hold, whatever a rider may see.
    fn dm_rows_from(&self, remote: &Remote) -> usize {
        self.state
            .agent
            .history()
            .unwrap()
            .store()
            .query(&HistoryQuery {
                scope: Some(Scope::Dm(remote.hex())),
                ..Default::default()
            })
            .unwrap()
            .len()
    }

    fn queued_requests(&self) -> usize {
        self.state
            .dm_requests
            .count(x0x::dm::now_unix_ms())
            .unwrap()
    }

    /// The rider's inbox, through the route handler.
    async fn inbox(&self, rider: &LocalRider) -> Vec<serde_json::Value> {
        let resp = rider_inbox(
            State(Arc::clone(&self.state)),
            axum::extract::Extension(rider.actor.clone()),
            Query(RiderInboxParams {
                after_id: None,
                limit: None,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        body["items"].as_array().cloned().unwrap()
    }

    /// `POST /rider/dm/send` as `rider`, to `target_sub` on `daemon_hex`.
    async fn send(
        &self,
        rider: &LocalRider,
        daemon_hex: &str,
        target_sub: &str,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let resp = rider_dm_send(
            State(Arc::clone(&self.state)),
            axum::extract::Extension(rider.actor.clone()),
            Json(RiderDmSendRequest {
                daemon_agent_id: daemon_hex.to_string(),
                target_sub_agent_id: target_sub.to_string(),
                body: body.to_string(),
            }),
        )
        .await;
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }
}

/// A v2 delegation from `sub`, certified by `certifier`, to `daemon_hex`
/// with the `dm:send` scope.
fn delegation_for(
    certifier: &UserKeypair,
    sub: &AgentKeypair,
    daemon_hex: &str,
    now: u64,
) -> x0x::groups::RiderDelegation {
    let cert = AgentCertificate::issue(certifier, sub).unwrap();
    let (payload_b64, signature) = x0x::groups::sign_rider_delegation_v2(
        sub,
        daemon_hex,
        &[],
        &["inbox:read".to_string(), "dm:send".to_string()],
        1,
        0,
        0,
        now + 3_600,
    )
    .unwrap();
    x0x::groups::RiderDelegation {
        cert_b64: BASE64.encode(cert.to_storage_bytes().unwrap()),
        payload_b64,
        signature,
    }
}

/// The DM payload `remote` sends for one of its riders, certified by
/// `certifier`, to the rider `target_sub`. Returns the payload and the hex
/// id of the sending rider.
fn rider_dm_from(
    remote: &Remote,
    certifier: &UserKeypair,
    target_sub: &str,
    body: &str,
) -> (Vec<u8>, String) {
    let sub = AgentKeypair::generate().unwrap();
    let sub_hex = hex::encode(sub.agent_id().as_bytes());
    let envelope = RiderDmEnvelope {
        version: RIDER_DM_ENVELOPE_VERSION,
        content_type: RIDER_DM_CONTENT_TYPE.to_string(),
        target_sub_agent_id: target_sub.to_string(),
        body: body.to_string(),
        rider_provenance: x0x::groups::RiderProvenance {
            sub_agent_id: sub_hex.clone(),
            rider_token_id: 4,
            rider_token_hash: "cc".repeat(32),
            scope: format!("dm:{target_sub}"),
            delegation: delegation_for(certifier, &sub, &remote.hex(), unix_now_secs()),
        },
    };
    (serde_json::to_vec(&envelope).unwrap(), sub_hex)
}

fn bodies(items: &[serde_json::Value]) -> Vec<String> {
    items
        .iter()
        .map(|item| {
            let raw = BASE64.decode(item["body_b64"].as_str().unwrap()).unwrap();
            String::from_utf8(raw).unwrap()
        })
        .collect()
}

#[tokio::test]
async fn stranger_rider_dm_never_reaches_the_rider() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let stranger_owner = UserKeypair::generate().unwrap();

    let ownerless = Remote::new();
    local.announce(&ownerless, None).await;
    let (payload, _) = rider_dm_from(&ownerless, &stranger_owner, &rider.sub_hex, "ownerless");
    local.deliver(&ownerless, payload).await;
    assert_eq!(local.dm_rows_from(&ownerless), 0, "refused, not stored");
    assert_eq!(local.queued_requests(), 0, "refused, not queued");

    let certified = Remote::new();
    local.announce(&certified, Some(&stranger_owner)).await;
    let (payload, _) = rider_dm_from(&certified, &stranger_owner, &rider.sub_hex, "certified");
    local.deliver(&certified, payload).await;
    assert_eq!(local.dm_rows_from(&certified), 0, "queued, not stored");
    assert_eq!(local.queued_requests(), 1);

    let known = Remote::new();
    local.announce(&known, Some(&stranger_owner)).await;
    local
        .set_trust(&known, x0x::contacts::TrustLevel::Known)
        .await;
    let (payload, _) = rider_dm_from(&known, &stranger_owner, &rider.sub_hex, "known");
    local.deliver(&known, payload).await;
    assert_eq!(local.dm_rows_from(&known), 0, "a Known contact is queued");
    assert_eq!(local.queued_requests(), 2);

    assert!(local.inbox(&rider).await.is_empty());
}

#[tokio::test]
async fn queued_rider_dm_reaches_the_rider_when_the_owner_accepts_it() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let stranger_owner = UserKeypair::generate().unwrap();
    let third_user = UserKeypair::generate().unwrap();
    let stranger = Remote::new();
    local.announce(&stranger, Some(&stranger_owner)).await;

    let (own_rider, _) = rider_dm_from(&stranger, &stranger_owner, &rider.sub_hex, "its own rider");
    let (carried, _) = rider_dm_from(&stranger, &third_user, &rider.sub_hex, "a carried rider");
    local.deliver(&stranger, own_rider).await;
    local.deliver(&stranger, carried).await;
    assert_eq!(local.queued_requests(), 2);
    assert!(local.inbox(&rider).await.is_empty());

    let queued = local
        .state
        .dm_requests
        .list(None, None, 10, x0x::dm::now_unix_ms())
        .unwrap();
    let resp = crate::server::routes::direct_requests_accept(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(ActorContext::Owner { durable: true }),
        axum::extract::Path(queued[0].id.clone()),
        axum::body::Bytes::from_static(br#"{"trust_sender":false,"accept_all_from_sender":true}"#),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    local.drain_history().await;
    assert_eq!(local.dm_rows_from(&stranger), 2);

    let items = local.inbox(&rider).await;
    assert_eq!(
        bodies(&items),
        vec!["its own rider".to_string()],
        "the owner's acceptance delivers the daemon's own rider only"
    );
}

#[tokio::test]
async fn same_owner_rider_on_another_daemon_gets_through() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let studio = local.same_owner_daemon().await;

    let (payload, sender_sub) = rider_dm_from(&studio, &local.owner, &rider.sub_hex, "from studio");
    local.deliver(&studio, payload).await;
    assert_eq!(local.dm_rows_from(&studio), 1);

    let items = local.inbox(&rider).await;
    assert_eq!(bodies(&items), vec!["from studio".to_string()]);
    let item = &items[0];
    assert_eq!(item["content_type"], RIDER_DM_CONTENT_TYPE);
    assert_eq!(item["author_agent"], studio.hex().as_str());
    assert_eq!(
        item["rider_provenance"]["sub_agent_id"],
        sender_sub.as_str()
    );
    assert_eq!(item["addressed_to_me"], true);
    assert_eq!(item["is_self"], false);

    let other_rider = local.rider().await;
    assert!(
        local.inbox(&other_rider).await.is_empty(),
        "another rider on this daemon does not see it"
    );
}

/// A restart empties the discovery cache and the authenticated bindings. The
/// evidence store keeps the certificate of a same-owner daemon, and its
/// rider DM still reaches the rider.
#[tokio::test]
async fn same_owner_rider_dm_is_verified_from_the_evidence_store() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let store = local.start_evidence().await;
    let studio = Remote::new();
    local.enroll(&studio).await;
    Local::retain(&store, &studio, &local.owner);

    let (payload, _) = rider_dm_from(&studio, &local.owner, &rider.sub_hex, "after a restart");
    local.deliver(&studio, payload).await;
    assert_eq!(local.dm_rows_from(&studio), 1);
    assert_eq!(
        bodies(&local.inbox(&rider).await),
        vec!["after a restart".to_string()]
    );
}

#[tokio::test]
async fn cross_user_rider_cert_through_an_allowed_daemon_is_refused() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let user_a = UserKeypair::generate().unwrap();
    let user_b = UserKeypair::generate().unwrap();

    let trusted = local.trusted_daemon(Some(&user_b)).await;
    let (carried, _) = rider_dm_from(&trusted, &user_a, &rider.sub_hex, "A through B");
    local.deliver(&trusted, carried).await;
    assert_eq!(
        local.dm_rows_from(&trusted),
        1,
        "the DM gate delivered the outer DM of a Trusted daemon"
    );
    assert!(
        local.inbox(&rider).await.is_empty(),
        "user A's rider does not speak through user B's daemon"
    );

    let (own, _) = rider_dm_from(&trusted, &user_b, &rider.sub_hex, "B through B");
    local.deliver(&trusted, own).await;
    assert_eq!(
        bodies(&local.inbox(&rider).await),
        vec!["B through B".to_string()]
    );

    let studio = local.same_owner_daemon().await;
    let (carried, _) = rider_dm_from(&studio, &user_a, &rider.sub_hex, "A through mine");
    local.deliver(&studio, carried).await;
    assert_eq!(local.dm_rows_from(&studio), 1);
    assert_eq!(
        bodies(&local.inbox(&rider).await),
        vec!["B through B".to_string()],
        "a same-owner daemon does not vouch for another user's rider either"
    );
}

#[tokio::test]
async fn rider_dm_waits_until_the_allowed_daemons_owner_is_verified() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let user_b = UserKeypair::generate().unwrap();

    let trusted = local.trusted_daemon(None).await;
    let (payload, _) = rider_dm_from(&trusted, &user_b, &rider.sub_hex, "owner not announced");
    local.deliver(&trusted, payload).await;
    assert_eq!(local.dm_rows_from(&trusted), 1);
    assert!(
        local.inbox(&rider).await.is_empty(),
        "no verified owner for the sending daemon"
    );

    local.announce(&trusted, Some(&user_b)).await;
    assert_eq!(
        bodies(&local.inbox(&rider).await),
        vec!["owner not announced".to_string()],
        "the inbox read after the certificate arrives shows the row"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn busy_evidence_holds_the_row_back_and_does_not_skip_it() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let user_b = UserKeypair::generate().unwrap();
    let store = local.start_evidence().await;

    let verified = local.trusted_daemon(Some(&user_b)).await;
    let unannounced = local.trusted_daemon(None).await;
    for (remote, body) in [
        (&verified, "first"),
        (&unannounced, "held back"),
        (&verified, "third"),
    ] {
        let (payload, _) = rider_dm_from(remote, &user_b, &rider.sub_hex, body);
        local.deliver(remote, payload).await;
    }
    let read = || visible_rows_for_rider(&local.state, &rider.record, 0, 100, None);

    let (all_rows, _, settled_max, _) = read().await.unwrap();
    assert_eq!(
        all_rows.len(),
        2,
        "the unannounced daemon has no verified owner"
    );
    let first_id = row_id_u64(all_rows[0].id);
    assert_eq!(settled_max, row_id_u64(all_rows[1].id));

    {
        let _held = store.hold_state_for_testing();
        let (rows, _, batch_max, _) = read().await.unwrap();
        assert_eq!(rows.len(), 1, "the batch stops at the row it cannot judge");
        assert_eq!(row_id_u64(rows[0].id), first_id);
        assert!(
            batch_max < row_id_u64(all_rows[1].id),
            "a stream cursor must stay before the held row: {batch_max}"
        );
        assert!(batch_max >= first_id);
    }

    local.announce(&unannounced, Some(&user_b)).await;
    let (rows, _, batch_max, _) = read().await.unwrap();
    assert_eq!(rows.len(), 3, "the held row is judged on the next read");
    assert_eq!(batch_max, row_id_u64(rows[2].id));
}

#[tokio::test]
async fn rider_dm_between_two_riders_on_one_daemon_is_delivered_once() {
    let local = Local::new().await;
    let sender = local.rider().await;
    let recipient = local.rider().await;

    let (status, body) = local
        .send(&sender, &local.hex(), &recipient.sub_hex, "hello neighbour")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    local.drain_history().await;

    let items = local.inbox(&recipient).await;
    assert_eq!(bodies(&items), vec!["hello neighbour".to_string()]);
    let item = &items[0];
    assert_eq!(
        item["rider_provenance"]["sub_agent_id"],
        sender.sub_hex.as_str()
    );
    assert_eq!(item["addressed_to_me"], true);
    assert_eq!(item["same_owner"], true);
    assert_eq!(item["is_self"], false);
    assert!(local.inbox(&sender).await.is_empty());
}

#[tokio::test]
async fn rider_dm_send_refuses_a_target_outside_the_owners_allow_policy() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let other_user = UserKeypair::generate().unwrap();
    let target_sub = "ab".repeat(32);

    let stranger = Remote::new();
    local.announce(&stranger, Some(&other_user)).await;
    local.bind(&stranger).await;

    let known = Remote::new();
    local.announce(&known, Some(&other_user)).await;
    local.bind(&known).await;
    local
        .set_trust(&known, x0x::contacts::TrustLevel::Known)
        .await;

    let blocked = Remote::new();
    local.bind(&blocked).await;
    local
        .set_trust(&blocked, x0x::contacts::TrustLevel::Blocked)
        .await;

    let pinned_elsewhere = Remote::new();
    local.bind(&pinned_elsewhere).await;
    {
        let mut contacts = local.state.contacts.write().await;
        contacts.add(x0x::contacts::Contact {
            agent_id: pinned_elsewhere.id(),
            trust_level: x0x::contacts::TrustLevel::Trusted,
            label: None,
            added_at: unix_now_secs(),
            last_seen: None,
            identity_type: x0x::contacts::IdentityType::Pinned,
            machines: vec![x0x::contacts::MachineRecord {
                machine_id: MachineId([0x77; 32]),
                label: None,
                first_seen: 0,
                last_seen: 0,
                pinned: true,
            }],
            dm_capabilities: None,
        });
    }

    for (remote, reason) in [
        (&stranger, "target_not_allowed"),
        (&known, "target_not_allowed"),
        (&blocked, "target_blocked"),
        (&pinned_elsewhere, "target_machine_mismatch"),
    ] {
        let (status, body) = local
            .send(&rider, &remote.hex(), &target_sub, "must not leave")
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{reason}: {body}");
        assert_eq!(body["ok"], false);
        assert_eq!(body["reason"], reason, "{body}");
        local.drain_history().await;
        assert_eq!(
            local.dm_rows_from(remote),
            0,
            "{reason}: a refused send leaves no outbound row"
        );
    }

    let never_seen = Remote::new();
    let (status, body) = local
        .send(&rider, &never_seen.hex(), &target_sub, "must not leave")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "target_not_allowed");
}

#[tokio::test]
async fn owner_allow_policy_admits_trusted_same_owner_and_dm_grant_targets() {
    let local = Local::new().await;
    let other_user = UserKeypair::generate().unwrap();
    let not_allowed = Some((StatusCode::FORBIDDEN, "target_not_allowed".to_string()));

    assert!(
        require_owner_allows_dm(&local.state, &local.state.agent.agent_id())
            .await
            .is_ok(),
        "riders on one daemon reach each other"
    );

    let trusted = local.trusted_daemon(Some(&other_user)).await;
    assert_eq!(local.refusal(&trusted).await, None);

    let trusted_not_bound = Remote::new();
    local
        .set_trust(&trusted_not_bound, x0x::contacts::TrustLevel::Trusted)
        .await;
    assert_eq!(
        local.refusal(&trusted_not_bound).await,
        None,
        "a Trusted contact needs no machine binding"
    );

    let studio = local.same_owner_daemon().await;
    assert_eq!(local.refusal(&studio).await, None);

    let same_owner_cert_unenrolled = Remote::new();
    local
        .announce(&same_owner_cert_unenrolled, Some(&local.owner))
        .await;
    local.bind(&same_owner_cert_unenrolled).await;
    assert_eq!(
        local.refusal(&same_owner_cert_unenrolled).await,
        None,
        "a valid same-owner certificate with an authenticated binding admits DMs without enrolment"
    );
    let unenrolled_owner_trusted = local
        .state
        .agent
        .is_owner_trusted_pair(
            &same_owner_cert_unenrolled.id(),
            &same_owner_cert_unenrolled.machine,
        )
        .await;
    assert!(
        !unenrolled_owner_trusted,
        "rule 5 owner trust still requires machine enrolment for exec, connect, sync and wake"
    );

    let owner_id = Some(local.owner.user_id());

    let foreign = Remote::new();
    local.announce(&foreign, Some(&other_user)).await;
    local.bind(&foreign).await;
    assert_eq!(
        local.refusal(&foreign).await,
        not_allowed,
        "a certificate signed by another owner is refused even with a binding"
    );

    let exp = Remote::new();
    let expired = AgentCertificate::issue_with_expiry(&local.owner, &exp.daemon, Some(1));
    let expired = expired.unwrap();
    local.announce_cert(&exp, owner_id, Some(expired)).await;
    local.bind(&exp).await;
    assert_eq!(
        local.refusal(&exp).await,
        not_allowed,
        "an expired same-owner certificate is refused even with a binding"
    );

    let forged = Remote::new();
    let good = AgentCertificate::issue(&local.owner, &forged.daemon);
    let mut cert_json = serde_json::to_value(good.unwrap()).unwrap();
    let first_byte = cert_json["signature"][0].as_u64().unwrap();
    cert_json["signature"][0] = serde_json::Value::from(first_byte ^ 0xff);
    let bad: AgentCertificate = serde_json::from_value(cert_json).unwrap();
    assert!(bad.verify().is_err());
    local.announce_cert(&forged, owner_id, Some(bad)).await;
    local.bind(&forged).await;
    assert_eq!(
        local.refusal(&forged).await,
        not_allowed,
        "an unverified same-owner certificate is refused even with a binding"
    );

    let revoked = Remote::new();
    local.announce(&revoked, Some(&local.owner)).await;
    local.bind(&revoked).await;
    let rev = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::Agent(revoked.id()),
        revoked.daemon.public_key(),
        revoked.daemon.secret_key(),
        unix_now_secs(),
        Some("test".to_string()),
    )
    .unwrap();
    assert!(local
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(rev, None)
        .unwrap());
    let blocked = Some((StatusCode::FORBIDDEN, "target_blocked".to_string()));
    assert_eq!(
        local.refusal(&revoked).await,
        blocked,
        "a revoked same-owner agent is refused even with a valid certificate"
    );

    let tomb = Remote::new();
    local.announce(&tomb, Some(&local.owner)).await;
    local.bind(&tomb).await;
    local.devices.unenroll(&tomb.machine).await.unwrap();
    assert_eq!(
        local.refusal(&tomb).await,
        not_allowed,
        "an explicitly unenrolled machine is refused even with a valid certificate"
    );

    let unbound = Remote::new();
    local.announce(&unbound, Some(&local.owner)).await;
    assert_eq!(
        local.refusal(&unbound).await,
        not_allowed,
        "a same-owner certificate without an authenticated binding is refused"
    );

    let now = unix_now_secs();
    let grant_holder = Remote::new();
    local.announce(&grant_holder, Some(&other_user)).await;
    local.bind(&grant_holder).await;
    let exec_only = Remote::new();
    local.announce(&exec_only, Some(&other_user)).await;
    local.bind(&exec_only).await;
    let grants = x0x::share_grant::ShareGrantStore::in_memory(
        local.state.agent.agent_id(),
        Some(local.owner.user_id()),
    );
    for (grant_id, grantee, caps) in [
        (
            [0x31; 32],
            &grant_holder,
            vec![x0x::share_grant::ShareCap::Dm],
        ),
        (
            [0x32; 32],
            &exec_only,
            vec![x0x::share_grant::ShareCap::Exec],
        ),
    ] {
        let grant = x0x::share_grant::ShareGrant::sign(
            &local.owner,
            grant_id,
            x0x::share_grant::Grantee::Agent(grantee.id()),
            vec![local.state.agent.agent_id()],
            caps,
            now.saturating_sub(10),
            now + 3_600,
        )
        .unwrap();
        grants.accept(grant, now).await.unwrap();
    }
    assert_eq!(
        local.refusal(&grant_holder).await,
        not_allowed,
        "no grant store is installed yet"
    );
    local
        .state
        .agent
        .owner_trust()
        .install_share_grant_store(Arc::new(grants));
    assert_eq!(local.refusal(&grant_holder).await, None);
    assert_eq!(
        local.refusal(&exec_only).await,
        not_allowed,
        "a grant without the Dm capability does not admit DMs"
    );
}

/// A restart empties the authenticated bindings. The evidence store keeps the
/// machine and the certificate of a same-owner daemon, and the policy reads
/// them. While the store cannot be read the answer is "retry", except where
/// the contact rules alone decide.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_allow_policy_reads_the_evidence_store_when_no_binding_exists() {
    let local = Local::new().await;
    let store = local.start_evidence().await;
    let busy = Some((
        StatusCode::SERVICE_UNAVAILABLE,
        "trust_evidence_busy".to_string(),
    ));
    let not_allowed = Some((StatusCode::FORBIDDEN, "target_not_allowed".to_string()));

    let retained = Remote::new();
    local.enroll(&retained).await;
    Local::retain(&store, &retained, &local.owner);
    let other_user = UserKeypair::generate().unwrap();
    let retained_foreign = Remote::new();
    local.enroll(&retained_foreign).await;
    Local::retain(&store, &retained_foreign, &other_user);
    let trusted = local.trusted_daemon(None).await;
    let blocked = Remote::new();
    local
        .set_trust(&blocked, x0x::contacts::TrustLevel::Blocked)
        .await;
    let stranger = Remote::new();

    assert_eq!(local.refusal(&retained).await, None);
    assert_eq!(
        local.refusal(&retained_foreign).await,
        not_allowed,
        "a retained record with another user's certificate is not owner trust"
    );
    assert_eq!(local.refusal(&stranger).await, not_allowed);

    {
        let _held = store.hold_state_for_testing();
        assert_eq!(local.refusal(&retained).await, busy);
        assert_eq!(
            local.refusal(&stranger).await,
            busy,
            "an unread store cannot say that a target is a stranger"
        );
        assert_eq!(
            local.refusal(&trusted).await,
            None,
            "a Trusted contact needs no evidence"
        );
        assert_eq!(
            local.refusal(&blocked).await,
            Some((StatusCode::FORBIDDEN, "target_blocked".to_string())),
            "Blocked needs no evidence"
        );
    }
    assert_eq!(local.refusal(&retained).await, None);
}

#[tokio::test]
async fn rider_without_dm_send_scope_learns_nothing_about_the_allow_policy() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let ActorContext::Rider {
        sub_agent_id,
        token_id,
        token_hash,
        groups,
        ..
    } = rider.actor.clone()
    else {
        unreachable!("rider actor")
    };
    let read_only = LocalRider {
        sub_hex: rider.sub_hex.clone(),
        actor: ActorContext::Rider {
            sub_agent_id,
            token_id,
            token_hash,
            groups,
            scopes: vec!["inbox:read".to_string(), "dm:read".to_string()],
        },
        record: rider.record.clone(),
    };
    let trusted = local.trusted_daemon(None).await;
    let stranger = Remote::new();

    for remote in [&trusted, &stranger] {
        let (status, body) = local
            .send(&read_only, &remote.hex(), &"ab".repeat(32), "x")
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "rider token is missing scope dm:send");
        assert!(body.get("reason").is_none(), "{body}");
    }
}

#[tokio::test]
async fn rider_with_expired_delegation_learns_nothing_about_the_allow_policy() {
    let local = Local::new().await;
    let sub = AgentKeypair::generate().unwrap();
    let sub_hex = hex::encode(sub.agent_id().as_bytes());
    let scopes: Vec<String> = ["inbox:read", "dm:read", "dm:send"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let now = unix_now_secs();
    let cert = AgentCertificate::issue(&local.owner, &sub).unwrap();
    let (payload_b64, signature) = x0x::groups::sign_rider_delegation_v2(
        &sub,
        &local.hex(),
        &[],
        &["inbox:read".to_string(), "dm:send".to_string()],
        1,
        0,
        0,
        now.saturating_sub(1),
    )
    .unwrap();
    let expired_delegation = x0x::groups::RiderDelegation {
        cert_b64: BASE64.encode(cert.to_storage_bytes().unwrap()),
        payload_b64,
        signature,
    };
    let (_token, record) = local
        .state
        .rider_tokens
        .lock()
        .await
        .issue(
            sub_hex.clone(),
            Vec::new(),
            None,
            600,
            "dd".repeat(32),
            None,
            Some(expired_delegation),
            now,
            scopes.clone(),
        )
        .await
        .unwrap();
    let expired_rider = LocalRider {
        sub_hex: sub_hex.clone(),
        actor: ActorContext::Rider {
            sub_agent_id: sub_hex,
            token_id: record.token_id,
            token_hash: record.token_hash.clone(),
            groups: Vec::new(),
            scopes,
        },
        record,
    };

    let trusted = local.trusted_daemon(None).await;
    let blocked = Remote::new();
    local
        .set_trust(&blocked, x0x::contacts::TrustLevel::Blocked)
        .await;
    let pinned_elsewhere = Remote::new();
    local.bind(&pinned_elsewhere).await;
    {
        let mut contacts = local.state.contacts.write().await;
        contacts.add(x0x::contacts::Contact {
            agent_id: pinned_elsewhere.id(),
            trust_level: x0x::contacts::TrustLevel::Trusted,
            label: None,
            added_at: now,
            last_seen: None,
            identity_type: x0x::contacts::IdentityType::Pinned,
            machines: vec![x0x::contacts::MachineRecord {
                machine_id: MachineId([0x77; 32]),
                label: None,
                first_seen: 0,
                last_seen: 0,
                pinned: true,
            }],
            dm_capabilities: None,
        });
    }
    let stranger = Remote::new();

    for remote in [&trusted, &blocked, &pinned_elsewhere, &stranger] {
        let (status, body) = local
            .send(&expired_rider, &remote.hex(), &"ab".repeat(32), "x")
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["reason"], "delegation_dm_denied", "{body}");
    }

    *local.state.agent.revocation_set().write().await =
        x0x::revocation::RevocationSet::quarantined_carrier(
            crate::revocation::REVOCATION_CARRIER_V1,
        );
    let (status, body) = local
        .send(&expired_rider, &trusted.hex(), &"ab".repeat(32), "x")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "delegation_dm_denied", "{body}");
}

#[tokio::test]
async fn stranger_target_with_active_share_grant_triggers_no_lookup_or_hint() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let local = Local::new().await;
    let _store = local.start_evidence().await;
    let lookup_calls = Arc::new(AtomicUsize::new(0));
    let calls = Arc::clone(&lookup_calls);
    assert!(local
        .state
        .agent
        .peer_evidence()
        .lookup_responder
        .set(Arc::new(move |_| {
            let calls = Arc::clone(&calls);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(10)).await;
            })
        }))
        .is_ok());

    let other_grantee = Remote::new();
    let now = unix_now_secs();
    let grants = x0x::share_grant::ShareGrantStore::in_memory(
        local.state.agent.agent_id(),
        Some(local.owner.user_id()),
    );
    let grant = x0x::share_grant::ShareGrant::sign(
        &local.owner,
        [0x51; 32],
        x0x::share_grant::Grantee::Agent(other_grantee.id()),
        vec![local.state.agent.agent_id()],
        vec![x0x::share_grant::ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();
    grants.accept(grant, now).await.unwrap();
    local
        .state
        .agent
        .owner_trust()
        .install_share_grant_store(Arc::new(grants));

    let stranger = Remote::new();
    let bound_stranger = Remote::new();
    local.bind(&bound_stranger).await;

    let not_allowed = Some((StatusCode::FORBIDDEN, "target_not_allowed".to_string()));
    for target in [&stranger, &bound_stranger] {
        let started = std::time::Instant::now();
        let outcome = local.refusal(target).await;
        let elapsed = started.elapsed();
        assert_eq!(outcome, not_allowed);
        assert!(
            elapsed < Duration::from_secs(1),
            "stranger evaluation waited {elapsed:?}"
        );
        assert_eq!(lookup_calls.load(Ordering::SeqCst), 0);
        assert!(local
            .state
            .agent
            .peer_evidence()
            .lookup_hints
            .machines_for_testing(target.id())
            .is_empty());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn contended_dm_grant_store_returns_503_trust_evidence_busy() {
    let local = Local::new().await;
    let other_user = UserKeypair::generate().unwrap();
    let grant_holder = Remote::new();
    local.announce(&grant_holder, Some(&other_user)).await;
    local.bind(&grant_holder).await;

    let now = unix_now_secs();
    let grants = Arc::new(x0x::share_grant::ShareGrantStore::in_memory(
        local.state.agent.agent_id(),
        Some(local.owner.user_id()),
    ));
    let grant = x0x::share_grant::ShareGrant::sign(
        &local.owner,
        [0x61; 32],
        x0x::share_grant::Grantee::Agent(grant_holder.id()),
        vec![local.state.agent.agent_id()],
        vec![x0x::share_grant::ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();
    grants.accept(grant, now).await.unwrap();
    local
        .state
        .agent
        .owner_trust()
        .install_share_grant_store(Arc::clone(&grants));
    assert_eq!(local.refusal(&grant_holder).await, None);

    let entered = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&entered);
    let (release, release_rx) = std::sync::mpsc::channel();
    let grants_for_thread = Arc::clone(&grants);
    let writer = std::thread::spawn(move || {
        let held = grants_for_thread.hold_state_for_testing();
        signal.notify_one();
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
        drop(held);
    });
    entered.notified().await;

    let outcome = local.refusal(&grant_holder).await;
    let _ = release.send(());
    writer.join().unwrap();

    assert_eq!(
        outcome,
        Some((
            StatusCode::SERVICE_UNAVAILABLE,
            "trust_evidence_busy".to_string()
        ))
    );
    assert_eq!(local.refusal(&grant_holder).await, None);
}

#[tokio::test]
async fn revoked_target_and_resync_hold_are_refused_outbound() {
    let local = Local::new().await;
    let blocked = Some((StatusCode::FORBIDDEN, "target_blocked".to_string()));
    let busy = Some((
        StatusCode::SERVICE_UNAVAILABLE,
        "trust_evidence_busy".to_string(),
    ));

    let agent_revoked = local.trusted_daemon(None).await;
    let record = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::Agent(agent_revoked.id()),
        agent_revoked.daemon.public_key(),
        agent_revoked.daemon.secret_key(),
        unix_now_secs(),
        Some("test".to_string()),
    )
    .unwrap();
    assert!(local
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(record, None)
        .unwrap());
    assert_eq!(local.refusal(&agent_revoked).await, blocked);

    let contact_revoked = Remote::new();
    {
        let mut contacts = local.state.contacts.write().await;
        contacts.revoke(&contact_revoked.id(), "test");
        contacts.set_trust(&contact_revoked.id(), x0x::contacts::TrustLevel::Trusted);
    }
    assert_eq!(local.refusal(&contact_revoked).await, blocked);

    let machine_revoked = local.trusted_daemon(None).await;
    let record = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::Machine(machine_revoked.machine),
        machine_revoked.machine_key.public_key(),
        machine_revoked.machine_key.secret_key(),
        unix_now_secs(),
        Some("test".to_string()),
    )
    .unwrap();
    assert!(local
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(record, None)
        .unwrap());
    assert_eq!(local.refusal(&machine_revoked).await, blocked);

    let binding_revoked = local.same_owner_daemon().await;
    let cert = AgentCertificate::issue(&local.owner, &binding_revoked.daemon).unwrap();
    let record = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::AgentMachineBinding(
            x0x::revocation::AgentMachineBinding {
                agent: binding_revoked.id(),
                machine: binding_revoked.machine,
                move_epoch: 1,
            },
        ),
        local.owner.public_key(),
        local.owner.secret_key(),
        unix_now_secs(),
        Some("test".to_string()),
    )
    .unwrap();
    assert!(local
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(record, Some(&cert))
        .unwrap());
    assert_eq!(local.refusal(&binding_revoked).await, blocked);

    let trusted = local.trusted_daemon(None).await;
    let same_owner = local.same_owner_daemon().await;
    *local.state.agent.revocation_set().write().await =
        x0x::revocation::RevocationSet::quarantined_carrier(
            crate::revocation::REVOCATION_CARRIER_V1,
        );
    assert_eq!(local.refusal(&trusted).await, busy);
    assert_eq!(local.refusal(&same_owner).await, busy);
    let self_err = require_owner_allows_dm(&local.state, &local.state.agent.agent_id())
        .await
        .expect_err("resync hold must refuse self send");
    assert_eq!(self_err.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = axum::body::to_bytes(self_err.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["reason"], "trust_evidence_busy");
}
