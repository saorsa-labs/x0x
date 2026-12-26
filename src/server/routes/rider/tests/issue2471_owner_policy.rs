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

mod rider_dm_outbox;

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
        self.rider_as(&AgentKeypair::generate().unwrap()).await
    }

    async fn rider_as(&self, sub: &AgentKeypair) -> LocalRider {
        let sub_hex = hex::encode(sub.agent_id().as_bytes());
        let scopes: Vec<String> = ["inbox:read", "dm:read", "dm:send"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let now = unix_now_secs();
        let delegation = delegation_for(&self.owner, sub, &self.hex(), now);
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
                stores: Vec::new(),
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
        self.refusal_with_policy(remote, None, RECEIVED_DM_GRANT_ALLOWS_OUTBOUND)
            .await
    }

    /// The refusal of `require_owner_allows_dm_with_policy` for `(remote, target_sub)`.
    async fn refusal_with_policy(
        &self,
        remote: &Remote,
        target_sub: Option<&AgentId>,
        allow_received_grant: bool,
    ) -> Option<(StatusCode, String)> {
        let resp = require_owner_allows_dm_with_policy(
            &self.state,
            &remote.id(),
            target_sub,
            allow_received_grant,
        )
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
            file_continuation: None,
            evidence_busy,
            typed_route_decision: None,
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
                ..Default::default()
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
        sent_at_ms: None,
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
    crate::cli::commands::mcp_events::assert_row_conforms(item, "x0x.rider_dm");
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
async fn rider_dm_identical_text_twice_on_loopback_produces_two_rows_and_two_wakes() {
    let local = Local::new().await;
    let sender = local.rider().await;
    let recipient = local.rider().await;
    let mut wake_rx = local.state.rider_wake_tx.subscribe();

    for attempt in 1..=2 {
        let (status, body) = local
            .send(&sender, &local.hex(), &recipient.sub_hex, "ok")
            .await;
        assert_eq!(status, StatusCode::OK, "send {attempt}: {body}");
        let woken = tokio::time::timeout(Duration::from_millis(200), wake_rx.recv()).await;
        assert!(woken.is_ok(), "send {attempt} must signal rider_wake_tx");
    }
    assert!(
        wake_rx.try_recv().is_err(),
        "two sends must produce exactly two wakes"
    );
    local.drain_history().await;

    let items = local.inbox(&recipient).await;
    assert_eq!(
        bodies(&items),
        vec!["ok".to_string(), "ok".to_string()],
        "identical rider DM text sent twice must produce two inbox rows: {items:?}"
    );
    assert_ne!(items[0]["id"], items[1]["id"]);
    assert_ne!(items[0]["msg_id"], items[1]["msg_id"]);
}

#[tokio::test]
async fn rider_dm_send_skips_raw_quic_for_connected_gossip_ready_peer() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let studio = local.same_owner_daemon().await;

    local
        .state
        .agent
        .set_pinned_standin_strict_resolution_for_testing(true);
    local
        .state
        .agent
        .script_pinned_standin_transport_for_testing(x0x::PinnedTransportScript::connected_only(
            &[studio.machine],
            false,
        ));
    local
        .state
        .agent
        .direct_messaging()
        .mark_connected(studio.id(), studio.machine)
        .await;
    let kem = x0x::groups::kem_envelope::AgentKemKeypair::generate().unwrap();
    assert!(local.state.agent.capability_store().insert(
        studio.id(),
        studio.machine,
        x0x::dm::DmCapabilities::v3_durable_gossip_ready(kem.public_bytes),
        x0x::dm::now_unix_ms(),
    ));

    let (status, body) = local
        .send(&rider, &studio.hex(), &"ab".repeat(32), "ok")
        .await;
    assert!(
        local
            .state
            .agent
            .general_raw_standin_deliveries_for_testing()
            .is_empty(),
        "rider_dm_send must skip raw QUIC when a gossip-ready advert is cached; response={status} {body}"
    );
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["outcome"], "queued", "{body}");
    assert_eq!(
        body["queued_after"], "local_gossip_unavailable",
        "expected rider_dm_send to enter the gossip-inbox branch and queue on retryable gossip unavailability: {body}"
    );

    let unqueued_resp = rider_dm_send(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(rider.actor.clone()),
        Json(RiderDmSendRequest {
            daemon_agent_id: studio.hex(),
            target_sub_agent_id: "ab".repeat(32),
            body: "ok-no-queue".to_string(),
            queue_on_ack_timeout_ms: Some(0),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(unqueued_resp.status(), StatusCode::BAD_GATEWAY);
    let unqueued_bytes = axum::body::to_bytes(unqueued_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let unqueued_body: serde_json::Value = serde_json::from_slice(&unqueued_bytes).unwrap();
    let err = unqueued_body["error"].as_str().unwrap_or("");
    assert!(
        err.contains("no gossip runtime configured"),
        "expected rider_dm_send opt-out to surface gossip-inbox branch error: {unqueued_body}"
    );

    let receipt = local
        .state
        .agent
        .send_direct_bound_to_machine(
            &studio.id(),
            studio.machine,
            b"shared".to_vec(),
            direct_message_send_config(),
        )
        .await
        .expect("shared direct_message_send_config must still prefer raw QUIC when connected");
    assert_eq!(receipt.path, x0x::dm::DmPath::RawQuic);
    assert_eq!(
        local
            .state
            .agent
            .general_raw_standin_deliveries_for_testing(),
        vec![(studio.id(), studio.machine, b"shared".to_vec())]
    );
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
        require_owner_allows_dm(&local.state, &local.state.agent.agent_id(), None)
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

    // #2877: a local DM-allow record admits inbound DMs only.
    for remote in [&grant_holder, &exec_only] {
        let mut contacts = local.state.contacts.write().await;
        contacts.allow_dm(&remote.id(), None).unwrap();
    }
    let inbound = local
        .state
        .agent
        .dm_allow_decision(&exec_only.id(), &exec_only.machine, true)
        .await;
    assert_eq!(inbound, (x0x::trust::TrustDecision::Accept, false));
    assert_eq!(
        local.refusal(&exec_only).await,
        not_allowed,
        "a DM-allowed sender is not a rider target"
    );
    assert_eq!(local.refusal(&grant_holder).await, None);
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
            stores: Vec::new(),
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
            stores: Vec::new(),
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
    let self_err = require_owner_allows_dm(&local.state, &local.state.agent.agent_id(), None)
        .await
        .expect_err("resync hold must refuse self send");
    assert_eq!(self_err.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = axum::body::to_bytes(self_err.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["reason"], "trust_evidence_busy");
}

#[test]
fn received_dm_grant_admits_target_pure_matrix() {
    let local_owner = UserKeypair::generate().unwrap();
    let local_agent = AgentKeypair::generate().unwrap().agent_id();
    let grantor = UserKeypair::generate().unwrap();
    let other_grantor = UserKeypair::generate().unwrap();
    let target_daemon = AgentKeypair::generate().unwrap().agent_id();
    let other_daemon = AgentKeypair::generate().unwrap().agent_id();
    let target_sub = AgentKeypair::generate().unwrap().agent_id();
    let other_sub = AgentKeypair::generate().unwrap().agent_id();
    let now = 1_770_000_000u64;

    let user_grant = x0x::share_grant::ShareGrant::sign(
        &grantor,
        [0x11; 32],
        x0x::share_grant::Grantee::User(local_owner.user_id()),
        vec![other_daemon, target_daemon, target_sub],
        vec![x0x::share_grant::ShareCap::Dm],
        now - 10,
        now + 3_600,
    )
    .unwrap();
    let agent_grant = x0x::share_grant::ShareGrant::sign(
        &grantor,
        [0x12; 32],
        x0x::share_grant::Grantee::Agent(local_agent),
        vec![target_daemon, target_sub],
        vec![x0x::share_grant::ShareCap::Dm],
        now - 10,
        now + 3_600,
    )
    .unwrap();
    let exec_grant = x0x::share_grant::ShareGrant::sign(
        &grantor,
        [0x13; 32],
        x0x::share_grant::Grantee::User(local_owner.user_id()),
        vec![target_daemon, target_sub],
        vec![x0x::share_grant::ShareCap::Exec],
        now - 10,
        now + 3_600,
    )
    .unwrap();
    let daemon_only_grant = x0x::share_grant::ShareGrant::sign(
        &grantor,
        [0x14; 32],
        x0x::share_grant::Grantee::User(local_owner.user_id()),
        vec![target_daemon],
        vec![x0x::share_grant::ShareCap::Dm],
        now - 10,
        now + 3_600,
    )
    .unwrap();
    let sub_only_grant = x0x::share_grant::ShareGrant::sign(
        &grantor,
        [0x15; 32],
        x0x::share_grant::Grantee::User(local_owner.user_id()),
        vec![target_sub],
        vec![x0x::share_grant::ShareCap::Dm],
        now - 10,
        now + 3_600,
    )
    .unwrap();

    let clean = x0x::revocation::RevocationSet::default();

    // Flag true admits both User and Agent grantee forms covering daemon + sub-agent.
    assert!(received_dm_grant_admits_target(
        true,
        std::slice::from_ref(&user_grant),
        Some(local_owner.user_id()),
        local_agent,
        grantor.user_id(),
        &target_daemon,
        Some(&target_sub),
        &clean,
        now,
    ));
    assert!(received_dm_grant_admits_target(
        true,
        std::slice::from_ref(&agent_grant),
        None,
        local_agent,
        grantor.user_id(),
        &target_daemon,
        Some(&target_sub),
        &clean,
        now,
    ));

    // Flag false restores issued-only behaviour.
    assert!(!received_dm_grant_admits_target(
        false,
        std::slice::from_ref(&user_grant),
        Some(local_owner.user_id()),
        local_agent,
        grantor.user_id(),
        &target_daemon,
        Some(&target_sub),
        &clean,
        now,
    ));

    // Window boundaries, clock zero, wrong grantor, wrong scope, non-Dm cap.
    assert!(!received_dm_grant_admits_target(
        true,
        std::slice::from_ref(&user_grant),
        Some(local_owner.user_id()),
        local_agent,
        grantor.user_id(),
        &target_daemon,
        Some(&target_sub),
        &clean,
        now + 3_600,
    ));
    assert!(!received_dm_grant_admits_target(
        true,
        std::slice::from_ref(&user_grant),
        Some(local_owner.user_id()),
        local_agent,
        grantor.user_id(),
        &target_daemon,
        Some(&target_sub),
        &clean,
        now - 11,
    ));
    assert!(!received_dm_grant_admits_target(
        true,
        std::slice::from_ref(&user_grant),
        Some(local_owner.user_id()),
        local_agent,
        grantor.user_id(),
        &target_daemon,
        Some(&target_sub),
        &clean,
        0,
    ));
    assert!(!received_dm_grant_admits_target(
        true,
        std::slice::from_ref(&user_grant),
        Some(local_owner.user_id()),
        local_agent,
        other_grantor.user_id(),
        &target_daemon,
        Some(&target_sub),
        &clean,
        now,
    ));
    // Daemon grant covers its riders even when the sub-agent is not listed.
    assert!(received_dm_grant_admits_target(
        true,
        std::slice::from_ref(&user_grant),
        Some(local_owner.user_id()),
        local_agent,
        grantor.user_id(),
        &target_daemon,
        Some(&other_sub),
        &clean,
        now,
    ));
    assert!(received_dm_grant_admits_target(
        true,
        std::slice::from_ref(&daemon_only_grant),
        Some(local_owner.user_id()),
        local_agent,
        grantor.user_id(),
        &target_daemon,
        Some(&target_sub),
        &clean,
        now,
    ));
    // Grant covering another daemon denies; sub-agent-only grant without target_daemon denies.
    assert!(!received_dm_grant_admits_target(
        true,
        std::slice::from_ref(&daemon_only_grant),
        Some(local_owner.user_id()),
        local_agent,
        grantor.user_id(),
        &other_daemon,
        Some(&target_sub),
        &clean,
        now,
    ));
    assert!(!received_dm_grant_admits_target(
        true,
        std::slice::from_ref(&sub_only_grant),
        Some(local_owner.user_id()),
        local_agent,
        grantor.user_id(),
        &target_daemon,
        Some(&target_sub),
        &clean,
        now,
    ));
    assert!(!received_dm_grant_admits_target(
        true,
        &[exec_grant],
        Some(local_owner.user_id()),
        local_agent,
        grantor.user_id(),
        &target_daemon,
        Some(&target_sub),
        &clean,
        now,
    ));

    // Revoked grant denies.
    let mut grant_revoked = x0x::revocation::RevocationSet::default();
    let rec = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::ShareGrant(x0x::revocation::ShareGrantRevocation {
            grant_id: user_grant.grant_id,
            owner: grantor.user_id(),
            grant_expiry: user_grant.expiry,
        }),
        grantor.public_key(),
        grantor.secret_key(),
        now,
        None,
    )
    .unwrap();
    assert!(grant_revoked.verify_and_insert(rec, None).unwrap());
    assert!(!received_dm_grant_admits_target(
        true,
        std::slice::from_ref(&user_grant),
        Some(local_owner.user_id()),
        local_agent,
        grantor.user_id(),
        &target_daemon,
        Some(&target_sub),
        &grant_revoked,
        now,
    ));

    // Revocation resync hold denies.
    let resync = x0x::revocation::RevocationSet::quarantined_carrier(
        crate::revocation::REVOCATION_CARRIER_V1,
    );
    assert!(!received_dm_grant_admits_target(
        true,
        &[user_grant],
        Some(local_owner.user_id()),
        local_agent,
        grantor.user_id(),
        &target_daemon,
        Some(&target_sub),
        &resync,
        now,
    ));
}

#[tokio::test]
async fn received_dm_grant_admits_outbound_rider_dm_and_leaves_inbound_unchanged() {
    let local = Local::new().await;
    let evidence_store = local.start_evidence().await;
    let grantor_user = UserKeypair::generate().unwrap();
    let grantor_agent_grantee_owner = UserKeypair::generate().unwrap();
    let not_allowed = Some((StatusCode::FORBIDDEN, "target_not_allowed".to_string()));

    let grantor_daemon = Remote::new();
    local.announce(&grantor_daemon, Some(&grantor_user)).await;
    local.bind(&grantor_daemon).await;
    let target_sub = AgentKeypair::generate().unwrap().agent_id();

    let agent_grantor_daemon = Remote::new();
    local
        .announce(&agent_grantor_daemon, Some(&grantor_agent_grantee_owner))
        .await;
    local.bind(&agent_grantor_daemon).await;

    let evidence_daemon = Remote::new();
    Local::retain(&evidence_store, &evidence_daemon, &grantor_user);

    let known_grantor = Remote::new();
    local.announce(&known_grantor, Some(&grantor_user)).await;
    local.bind(&known_grantor).await;
    local
        .set_trust(&known_grantor, x0x::contacts::TrustLevel::Known)
        .await;

    let issued_holder = Remote::new();
    local.announce(&issued_holder, Some(&grantor_user)).await;
    local.bind(&issued_holder).await;

    let uncovered_daemon = Remote::new();
    local.announce(&uncovered_daemon, Some(&grantor_user)).await;
    local.bind(&uncovered_daemon).await;

    let now = unix_now_secs();
    let grants = x0x::share_grant::ShareGrantStore::in_memory(
        local.state.agent.agent_id(),
        Some(local.owner.user_id()),
    );

    let user_received = x0x::share_grant::ShareGrant::sign(
        &grantor_user,
        [0x71; 32],
        x0x::share_grant::Grantee::User(local.owner.user_id()),
        vec![
            grantor_daemon.id(),
            evidence_daemon.id(),
            known_grantor.id(),
            target_sub,
        ],
        vec![x0x::share_grant::ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();
    let agent_received = x0x::share_grant::ShareGrant::sign(
        &grantor_agent_grantee_owner,
        [0x72; 32],
        x0x::share_grant::Grantee::Agent(local.state.agent.agent_id()),
        vec![agent_grantor_daemon.id(), target_sub],
        vec![x0x::share_grant::ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();
    let issued = x0x::share_grant::ShareGrant::sign(
        &local.owner,
        [0x73; 32],
        x0x::share_grant::Grantee::Agent(issued_holder.id()),
        vec![local.state.agent.agent_id()],
        vec![x0x::share_grant::ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();

    grants.accept(user_received, now).await.unwrap();
    grants.accept(agent_received, now).await.unwrap();
    grants.accept(issued, now).await.unwrap();
    local
        .state
        .agent
        .owner_trust()
        .install_share_grant_store(Arc::new(grants));

    // Received User and Agent grants admit outbound rider DM to the covered daemon + sub-agent
    // once the verified grantor has a Known or Trusted contact.
    assert_eq!(
        require_owner_allows_dm(&local.state, &grantor_daemon.id(), Some(&target_sub))
            .await
            .unwrap(),
        Some(grantor_daemon.machine)
    );
    assert_eq!(
        local
            .refusal_with_policy(&agent_grantor_daemon, Some(&target_sub), true)
            .await,
        not_allowed,
        "received Agent grant from an unknown grantor must deny until grantor is a Known/Trusted contact"
    );
    local
        .set_trust(&agent_grantor_daemon, x0x::contacts::TrustLevel::Known)
        .await;
    assert_eq!(
        local
            .refusal_with_policy(&agent_grantor_daemon, Some(&target_sub), true)
            .await,
        None
    );
    assert_eq!(
        local
            .refusal_with_policy(&evidence_daemon, Some(&target_sub), true)
            .await,
        None,
        "retained evidence certificate and machine admit on received grant after restart"
    );
    assert_eq!(
        local
            .refusal_with_policy(&known_grantor, Some(&target_sub), true)
            .await,
        None,
        "Known contact plus received grant admits outbound rider DM"
    );

    // Flag = false restores issued-only behaviour.
    assert_eq!(
        local
            .refusal_with_policy(&grantor_daemon, Some(&target_sub), false)
            .await,
        not_allowed
    );
    assert_eq!(
        local
            .refusal_with_policy(&agent_grantor_daemon, Some(&target_sub), false)
            .await,
        not_allowed
    );

    // Issued grant behaviour is unchanged for both flag values.
    assert_eq!(
        local.refusal_with_policy(&issued_holder, None, true).await,
        None
    );
    assert_eq!(
        local.refusal_with_policy(&issued_holder, None, false).await,
        None
    );

    // End-to-end POST /rider/dm/send forwards target_sub_agent_id into policy:
    // - covered daemon admits both listed and unlisted riders (clearing 403 -> 202 queued);
    // - blocked target_sub_agent_id on the covered daemon denies with 403 target_blocked;
    // - uncovered daemon on the same grantor denies with 403 target_not_allowed.
    let rider = local.rider().await;
    let unlisted_sub = AgentKeypair::generate().unwrap().agent_id();
    let blocked_sub = AgentKeypair::generate().unwrap().agent_id();
    local
        .state
        .contacts
        .write()
        .await
        .set_trust(&blocked_sub, x0x::contacts::TrustLevel::Blocked);

    let (status, body) = local
        .send(
            &rider,
            &grantor_daemon.hex(),
            &hex::encode(target_sub.as_bytes()),
            "hello grantor",
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["outcome"], "queued", "{body}");
    let (status, body) = local
        .send(
            &rider,
            &grantor_daemon.hex(),
            &hex::encode(unlisted_sub.as_bytes()),
            "hello unlisted rider",
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["outcome"], "queued", "{body}");
    let (status, body) = local
        .send(
            &rider,
            &grantor_daemon.hex(),
            &hex::encode(blocked_sub.as_bytes()),
            "blocked sub must fail",
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "target_blocked", "{body}");
    let (status, body) = local
        .send(
            &rider,
            &uncovered_daemon.hex(),
            &hex::encode(target_sub.as_bytes()),
            "must not leave",
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "target_not_allowed", "{body}");

    // Inbound DM acceptance is unchanged: received grants do not promote inbound DMs.
    let (inbound_decision, busy) = local
        .state
        .agent
        .dm_allow_decision(&grantor_daemon.id(), &grantor_daemon.machine, true)
        .await;
    assert!(!busy);
    assert_eq!(inbound_decision, x0x::trust::TrustDecision::Unknown);
}

#[tokio::test]
async fn received_dm_grant_denies_invalid_scoped_revoked_blocked_and_unverified_targets() {
    let local = Local::new().await;
    let grantor_user = UserKeypair::generate().unwrap();
    let other_user = UserKeypair::generate().unwrap();
    let not_allowed = Some((StatusCode::FORBIDDEN, "target_not_allowed".to_string()));
    let blocked = Some((StatusCode::FORBIDDEN, "target_blocked".to_string()));
    let busy = Some((
        StatusCode::SERVICE_UNAVAILABLE,
        "trust_evidence_busy".to_string(),
    ));
    let mismatch = Some((StatusCode::FORBIDDEN, "target_machine_mismatch".to_string()));

    let allowed_sub = AgentKeypair::generate().unwrap().agent_id();
    let other_sub = AgentKeypair::generate().unwrap().agent_id();

    let daemon_active = Remote::new();
    local.announce(&daemon_active, Some(&grantor_user)).await;
    local.bind(&daemon_active).await;

    let daemon_expired = Remote::new();
    local.announce(&daemon_expired, Some(&grantor_user)).await;
    local.bind(&daemon_expired).await;

    let daemon_future = Remote::new();
    local.announce(&daemon_future, Some(&grantor_user)).await;
    local.bind(&daemon_future).await;

    let daemon_revoked_grant = Remote::new();
    local
        .announce(&daemon_revoked_grant, Some(&grantor_user))
        .await;
    local.bind(&daemon_revoked_grant).await;

    let daemon_exec_only = Remote::new();
    local.announce(&daemon_exec_only, Some(&grantor_user)).await;
    local.bind(&daemon_exec_only).await;

    let daemon_only_scope = Remote::new();
    local
        .announce(&daemon_only_scope, Some(&grantor_user))
        .await;
    local.bind(&daemon_only_scope).await;

    let sub_only_daemon = Remote::new();
    local.announce(&sub_only_daemon, Some(&grantor_user)).await;
    local.bind(&sub_only_daemon).await;

    let wrong_grantor_daemon = Remote::new();
    local
        .announce(&wrong_grantor_daemon, Some(&other_user))
        .await;
    local.bind(&wrong_grantor_daemon).await;

    let unverified_claim_daemon = Remote::new();
    {
        let mut seen =
            crate::discovered_agent_fixture(0, unix_now_secs(), &[], Some(grantor_user.user_id()));
        seen.agent_id = unverified_claim_daemon.id();
        seen.machine_id = unverified_claim_daemon.machine;
        seen.agent_public_key = unverified_claim_daemon
            .daemon
            .public_key()
            .as_bytes()
            .to_vec();
        seen.agent_certificate = None;
        local
            .state
            .agent
            .identity_discovery_cache()
            .write()
            .await
            .insert(unverified_claim_daemon.id(), seen);
    }
    local.bind(&unverified_claim_daemon).await;

    let unbound_daemon = Remote::new();
    local.announce(&unbound_daemon, Some(&grantor_user)).await;

    let blocked_daemon = Remote::new();
    local.announce(&blocked_daemon, Some(&grantor_user)).await;
    local.bind(&blocked_daemon).await;
    local
        .set_trust(&blocked_daemon, x0x::contacts::TrustLevel::Blocked)
        .await;

    let blocked_sub_daemon = Remote::new();
    local
        .announce(&blocked_sub_daemon, Some(&grantor_user))
        .await;
    local.bind(&blocked_sub_daemon).await;
    let blocked_sub = AgentKeypair::generate().unwrap().agent_id();
    local
        .state
        .contacts
        .write()
        .await
        .set_trust(&blocked_sub, x0x::contacts::TrustLevel::Blocked);

    let pinned_mismatch_daemon = Remote::new();
    local
        .announce(&pinned_mismatch_daemon, Some(&grantor_user))
        .await;
    local.bind(&pinned_mismatch_daemon).await;
    {
        let mut contacts = local.state.contacts.write().await;
        contacts.add(x0x::contacts::Contact {
            agent_id: pinned_mismatch_daemon.id(),
            trust_level: x0x::contacts::TrustLevel::Trusted,
            label: None,
            added_at: unix_now_secs(),
            last_seen: None,
            identity_type: x0x::contacts::IdentityType::Pinned,
            machines: vec![x0x::contacts::MachineRecord {
                machine_id: MachineId([0x88; 32]),
                label: None,
                first_seen: 0,
                last_seen: 0,
                pinned: true,
            }],
            dm_capabilities: None,
        });
    }

    let revoked_sub = AgentKeypair::generate().unwrap();
    let binding_revoked_sub = AgentKeypair::generate().unwrap();
    let binding_revoked_sub_cert =
        AgentCertificate::issue(&grantor_user, &binding_revoked_sub).unwrap();
    let revoked_sub_daemon = Remote::new();
    local
        .announce(&revoked_sub_daemon, Some(&grantor_user))
        .await;
    local.bind(&revoked_sub_daemon).await;

    let known_grantor_contact = Remote::new();
    local
        .announce(&known_grantor_contact, Some(&grantor_user))
        .await;
    local.bind(&known_grantor_contact).await;
    local
        .set_trust(&known_grantor_contact, x0x::contacts::TrustLevel::Known)
        .await;

    let expired_cert_daemon = Remote::new();
    {
        let expired_cert = AgentCertificate::issue_with_expiry(
            &grantor_user,
            &expired_cert_daemon.daemon,
            Some(1),
        )
        .unwrap();
        let mut seen =
            crate::discovered_agent_fixture(0, unix_now_secs(), &[], Some(grantor_user.user_id()));
        seen.agent_id = expired_cert_daemon.id();
        seen.machine_id = expired_cert_daemon.machine;
        seen.agent_public_key = expired_cert_daemon.daemon.public_key().as_bytes().to_vec();
        seen.cert_not_after = expired_cert.not_after();
        seen.agent_certificate = Some(expired_cert);
        local
            .state
            .agent
            .identity_discovery_cache()
            .write()
            .await
            .insert(expired_cert_daemon.id(), seen);
    }
    local.bind(&expired_cert_daemon).await;

    let unrelated_daemon = Remote::new();
    local.announce(&unrelated_daemon, Some(&other_user)).await;
    local.bind(&unrelated_daemon).await;

    let now = unix_now_secs();
    let past = now.saturating_sub(1_000);
    let grants = x0x::share_grant::ShareGrantStore::in_memory(
        local.state.agent.agent_id(),
        Some(local.owner.user_id()),
    );

    let active_grant = x0x::share_grant::ShareGrant::sign(
        &grantor_user,
        [0x81; 32],
        x0x::share_grant::Grantee::User(local.owner.user_id()),
        vec![
            daemon_active.id(),
            unverified_claim_daemon.id(),
            unbound_daemon.id(),
            blocked_daemon.id(),
            blocked_sub_daemon.id(),
            pinned_mismatch_daemon.id(),
            revoked_sub_daemon.id(),
            expired_cert_daemon.id(),
            allowed_sub,
            blocked_sub,
            revoked_sub.agent_id(),
        ],
        vec![x0x::share_grant::ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();
    let expired_grant = x0x::share_grant::ShareGrant::sign(
        &grantor_user,
        [0x82; 32],
        x0x::share_grant::Grantee::User(local.owner.user_id()),
        vec![daemon_expired.id(), allowed_sub],
        vec![x0x::share_grant::ShareCap::Dm],
        past.saturating_sub(100),
        past + 10,
    )
    .unwrap();
    let future_grant = x0x::share_grant::ShareGrant::sign(
        &grantor_user,
        [0x83; 32],
        x0x::share_grant::Grantee::User(local.owner.user_id()),
        vec![daemon_future.id(), allowed_sub],
        vec![x0x::share_grant::ShareCap::Dm],
        now + 60,
        now + 3_600,
    )
    .unwrap();
    let revoked_grant = x0x::share_grant::ShareGrant::sign(
        &grantor_user,
        [0x84; 32],
        x0x::share_grant::Grantee::User(local.owner.user_id()),
        vec![daemon_revoked_grant.id(), allowed_sub],
        vec![x0x::share_grant::ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();
    let exec_only_grant = x0x::share_grant::ShareGrant::sign(
        &grantor_user,
        [0x85; 32],
        x0x::share_grant::Grantee::User(local.owner.user_id()),
        vec![daemon_exec_only.id(), allowed_sub],
        vec![x0x::share_grant::ShareCap::Exec],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();
    let daemon_only_grant = x0x::share_grant::ShareGrant::sign(
        &grantor_user,
        [0x86; 32],
        x0x::share_grant::Grantee::User(local.owner.user_id()),
        vec![daemon_only_scope.id()],
        vec![x0x::share_grant::ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();
    let sub_only_grant = x0x::share_grant::ShareGrant::sign(
        &grantor_user,
        [0x87; 32],
        x0x::share_grant::Grantee::User(local.owner.user_id()),
        vec![allowed_sub],
        vec![x0x::share_grant::ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();

    grants.accept(active_grant, now).await.unwrap();
    grants.accept(expired_grant, past).await.unwrap();
    grants.accept(future_grant, now).await.unwrap();
    grants.accept(revoked_grant.clone(), now).await.unwrap();
    grants.accept(exec_only_grant, now).await.unwrap();
    grants.accept(daemon_only_grant, now).await.unwrap();
    grants.accept(sub_only_grant, now).await.unwrap();
    let grants = Arc::new(grants);
    local
        .state
        .agent
        .owner_trust()
        .install_share_grant_store(Arc::clone(&grants));

    let grant_rev_rec = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::ShareGrant(x0x::revocation::ShareGrantRevocation {
            grant_id: revoked_grant.grant_id,
            owner: grantor_user.user_id(),
            grant_expiry: revoked_grant.expiry,
        }),
        grantor_user.public_key(),
        grantor_user.secret_key(),
        now,
        None,
    )
    .unwrap();
    assert!(local
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(grant_rev_rec, None)
        .unwrap());

    assert_eq!(
        local
            .refusal_with_policy(&daemon_active, Some(&allowed_sub), true)
            .await,
        None
    );
    assert_eq!(
        local
            .refusal_with_policy(&daemon_active, Some(&other_sub), true)
            .await,
        None,
        "grant listing target daemon covers its riders"
    );
    assert_eq!(
        local
            .refusal_with_policy(&daemon_expired, Some(&allowed_sub), true)
            .await,
        not_allowed
    );
    assert_eq!(
        local
            .refusal_with_policy(&daemon_future, Some(&allowed_sub), true)
            .await,
        not_allowed
    );
    assert_eq!(
        local
            .refusal_with_policy(&daemon_revoked_grant, Some(&allowed_sub), true)
            .await,
        not_allowed
    );
    assert_eq!(
        local
            .refusal_with_policy(&daemon_exec_only, Some(&allowed_sub), true)
            .await,
        not_allowed
    );
    assert_eq!(
        local
            .refusal_with_policy(&daemon_only_scope, Some(&allowed_sub), true)
            .await,
        None,
        "daemon-only grant covers riders of that daemon"
    );
    assert_eq!(
        local
            .refusal_with_policy(&sub_only_daemon, Some(&allowed_sub), true)
            .await,
        not_allowed
    );
    assert_eq!(
        local
            .refusal_with_policy(&expired_cert_daemon, Some(&allowed_sub), true)
            .await,
        not_allowed,
        "expired AgentCertificate on the grantor's target daemon must deny"
    );
    assert_eq!(
        local
            .refusal_with_policy(&unrelated_daemon, Some(&blocked_sub), true)
            .await,
        not_allowed,
        "uncovered target short-circuits before sub-agent blocked check"
    );
    assert_eq!(
        local
            .refusal_with_policy(&wrong_grantor_daemon, Some(&allowed_sub), true)
            .await,
        not_allowed
    );
    assert_eq!(
        local
            .refusal_with_policy(&unverified_claim_daemon, Some(&allowed_sub), true)
            .await,
        not_allowed,
        "unverified user_id claim without a valid certificate must deny"
    );
    assert_eq!(
        local
            .refusal_with_policy(&unbound_daemon, Some(&allowed_sub), true)
            .await,
        not_allowed,
        "announce-only target without authenticated binding or evidence must deny"
    );
    assert_eq!(
        local
            .refusal_with_policy(&blocked_daemon, Some(&allowed_sub), true)
            .await,
        blocked
    );
    assert_eq!(
        local
            .refusal_with_policy(&blocked_sub_daemon, Some(&blocked_sub), true)
            .await,
        blocked
    );
    assert_eq!(
        local
            .refusal_with_policy(&pinned_mismatch_daemon, Some(&allowed_sub), true)
            .await,
        mismatch
    );

    // Revoked sub-agent denies with target_blocked.
    let revoked_sub_rec = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::Agent(revoked_sub.agent_id()),
        revoked_sub.public_key(),
        revoked_sub.secret_key(),
        now,
        None,
    )
    .unwrap();
    assert!(local
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(revoked_sub_rec, None)
        .unwrap());
    assert_eq!(
        local
            .refusal_with_policy(&revoked_sub_daemon, Some(&revoked_sub.agent_id()), true)
            .await,
        blocked
    );

    // Sub-agent binding revocation denies with target_blocked.
    assert_eq!(
        local
            .refusal_with_policy(
                &revoked_sub_daemon,
                Some(&binding_revoked_sub.agent_id()),
                true
            )
            .await,
        None
    );
    let sub_binding_rev_rec = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::AgentMachineBinding(
            x0x::revocation::AgentMachineBinding {
                agent: binding_revoked_sub.agent_id(),
                machine: revoked_sub_daemon.machine,
                move_epoch: 1,
            },
        ),
        grantor_user.public_key(),
        grantor_user.secret_key(),
        now,
        Some("test".to_string()),
    )
    .unwrap();
    assert!(local
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(sub_binding_rev_rec, Some(&binding_revoked_sub_cert))
        .unwrap());
    assert_eq!(
        local
            .refusal_with_policy(
                &revoked_sub_daemon,
                Some(&binding_revoked_sub.agent_id()),
                true
            )
            .await,
        blocked
    );

    // Revoked target daemon denies with target_blocked even with active grant.
    let daemon_rev_rec = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::Agent(daemon_active.id()),
        daemon_active.daemon.public_key(),
        daemon_active.daemon.secret_key(),
        now,
        None,
    )
    .unwrap();
    assert!(local
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(daemon_rev_rec, None)
        .unwrap());
    assert_eq!(
        local
            .refusal_with_policy(&daemon_active, Some(&allowed_sub), true)
            .await,
        blocked
    );

    // Revocation resync hold denies with 503 trust_evidence_busy.
    *local.state.agent.revocation_set().write().await =
        x0x::revocation::RevocationSet::quarantined_carrier(
            crate::revocation::REVOCATION_CARRIER_V1,
        );
    assert_eq!(
        local
            .refusal_with_policy(&revoked_sub_daemon, Some(&allowed_sub), true)
            .await,
        busy
    );
}

#[tokio::test]
async fn received_dm_grant_store_contention_returns_busy_503() {
    let local = Local::new().await;
    let grantor_user = UserKeypair::generate().unwrap();
    let grantor_daemon = Remote::new();
    local.announce(&grantor_daemon, Some(&grantor_user)).await;
    local.bind(&grantor_daemon).await;
    local
        .set_trust(&grantor_daemon, x0x::contacts::TrustLevel::Known)
        .await;

    let now = unix_now_secs();
    // `local_owner = None` makes `candidates_in` short-circuit without taking
    // `store.state.read()`, isolating lock contention to `received_dm_candidates_before`.
    let grants = Arc::new(x0x::share_grant::ShareGrantStore::in_memory(
        local.state.agent.agent_id(),
        None,
    ));
    let agent_grant = x0x::share_grant::ShareGrant::sign(
        &grantor_user,
        [0x91; 32],
        x0x::share_grant::Grantee::Agent(local.state.agent.agent_id()),
        vec![grantor_daemon.id()],
        vec![x0x::share_grant::ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();
    grants.accept(agent_grant, now).await.unwrap();
    local
        .state
        .agent
        .owner_trust()
        .install_share_grant_store(Arc::clone(&grants));
    assert_eq!(
        local.refusal_with_policy(&grantor_daemon, None, true).await,
        None
    );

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

    assert_eq!(
        local
            .refusal_with_policy(&grantor_daemon, None, false)
            .await,
        Some((StatusCode::FORBIDDEN, "target_not_allowed".to_string())),
        "flag = false skips received_dm_candidates_before and must not hit contention"
    );
    let outcome = local.refusal_with_policy(&grantor_daemon, None, true).await;
    let _ = release.send(());
    writer.join().unwrap();

    assert_eq!(
        outcome,
        Some((
            StatusCode::SERVICE_UNAVAILABLE,
            "trust_evidence_busy".to_string()
        ))
    );
    assert_eq!(
        local.refusal_with_policy(&grantor_daemon, None, true).await,
        None
    );
}

async fn deliver_share_grant_via_wire_handler(
    store: &Arc<x0x::share_grant::ShareGrantStore>,
    revocations: &Arc<tokio::sync::RwLock<x0x::revocation::RevocationSet>>,
    sender: &Remote,
    grant: &x0x::share_grant::ShareGrant,
    decision: x0x::trust::TrustDecision,
    now: u64,
    request_id: [u8; 16],
) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let typed = x0x::dm_inbox::DmTypedPayload {
        sender: sender.id(),
        machine_id: sender.machine,
        payload: grant.to_dm_payload().unwrap(),
        verified: true,
        trust_decision: Some(decision),
        received_at_unix_ms: now.saturating_mul(1_000),
        request_id,
        completion: Some(tx),
    };
    let outcome = x0x::share_grant::handle_share_grant_dm_checked(
        Some(store.as_ref()),
        Some(revocations.as_ref()),
        typed,
    )
    .await;
    assert_eq!(
        outcome,
        Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Inserted)
    );
    assert_eq!(
        rx.await.unwrap(),
        Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Inserted)
    );
}

#[tokio::test]
async fn received_dm_grant_wire_ingestion_contact_gate_and_restart_persistence() {
    let local = Local::new().await;
    let evidence_store = local.start_evidence().await;
    let grant_path = local._dir.path().join("share-grants.bin");
    let grants = Arc::new(
        x0x::share_grant::ShareGrantStore::load(
            grant_path.clone(),
            local.state.agent.agent_id(),
            Some(local.owner.user_id()),
        )
        .await,
    );
    local
        .state
        .agent
        .owner_trust()
        .install_share_grant_store(Arc::clone(&grants));
    let revocations = local.state.agent.revocation_set();
    let now = unix_now_secs();
    let not_allowed = Some((StatusCode::FORBIDDEN, "target_not_allowed".to_string()));
    let blocked = Some((StatusCode::FORBIDDEN, "target_blocked".to_string()));

    // 1. Unknown grantor delivered with TrustDecision::Unknown.
    let unknown_owner = UserKeypair::generate().unwrap();
    let unknown_daemon = Remote::new();
    local.announce(&unknown_daemon, Some(&unknown_owner)).await;
    local.bind(&unknown_daemon).await;
    let unknown_grant = x0x::share_grant::ShareGrant::sign(
        &unknown_owner,
        [0xA1; 32],
        x0x::share_grant::Grantee::User(local.owner.user_id()),
        vec![unknown_daemon.id()],
        vec![x0x::share_grant::ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();
    deliver_share_grant_via_wire_handler(
        &grants,
        &revocations,
        &unknown_daemon,
        &unknown_grant,
        x0x::trust::TrustDecision::Unknown,
        now,
        [1; 16],
    )
    .await;

    assert_eq!(
        local.refusal(&unknown_daemon).await,
        not_allowed,
        "Unknown grantor with received Dm grant must deny outbound"
    );
    local
        .set_trust(&unknown_daemon, x0x::contacts::TrustLevel::Unknown)
        .await;
    assert_eq!(local.refusal(&unknown_daemon).await, not_allowed);
    local
        .set_trust(&unknown_daemon, x0x::contacts::TrustLevel::Blocked)
        .await;
    assert_eq!(local.refusal(&unknown_daemon).await, blocked);
    local
        .set_trust(&unknown_daemon, x0x::contacts::TrustLevel::Known)
        .await;
    assert_eq!(
        local.refusal(&unknown_daemon).await,
        None,
        "promoting unknown grantor to Known admits outbound via the already-stored grant"
    );
    local
        .set_trust(&unknown_daemon, x0x::contacts::TrustLevel::Unknown)
        .await;
    assert_eq!(local.refusal(&unknown_daemon).await, not_allowed);

    // 2. Known contact grantor delivered with TrustDecision::AcceptWithFlag.
    let known_owner = UserKeypair::generate().unwrap();
    let known_daemon = Remote::new();
    local.announce(&known_daemon, Some(&known_owner)).await;
    local.bind(&known_daemon).await;
    local
        .set_trust(&known_daemon, x0x::contacts::TrustLevel::Known)
        .await;
    Local::retain(&evidence_store, &known_daemon, &known_owner);

    let known_second_daemon = Remote::new();
    local
        .announce(&known_second_daemon, Some(&known_owner))
        .await;
    local.bind(&known_second_daemon).await;
    Local::retain(&evidence_store, &known_second_daemon, &known_owner);

    let known_grant = x0x::share_grant::ShareGrant::sign(
        &known_owner,
        [0xA2; 32],
        x0x::share_grant::Grantee::User(local.owner.user_id()),
        vec![known_daemon.id(), known_second_daemon.id()],
        vec![x0x::share_grant::ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();
    deliver_share_grant_via_wire_handler(
        &grants,
        &revocations,
        &known_daemon,
        &known_grant,
        x0x::trust::TrustDecision::AcceptWithFlag,
        now,
        [2; 16],
    )
    .await;

    assert_eq!(local.refusal(&known_daemon).await, None);
    assert_eq!(
        local.refusal(&known_second_daemon).await,
        None,
        "Known contact on one daemon of known_owner admits covered sibling daemon"
    );
    assert_eq!(
        local.refusal_with_policy(&known_daemon, None, false).await,
        not_allowed
    );
    assert_eq!(
        local
            .refusal_with_policy(&known_second_daemon, None, false)
            .await,
        not_allowed
    );

    // 3. Trusted contact grantor delivered with TrustDecision::Accept.
    let trusted_owner = UserKeypair::generate().unwrap();
    let trusted_contact_daemon = Remote::new();
    local
        .announce(&trusted_contact_daemon, Some(&trusted_owner))
        .await;
    local.bind(&trusted_contact_daemon).await;
    local
        .set_trust(&trusted_contact_daemon, x0x::contacts::TrustLevel::Trusted)
        .await;

    let trusted_other_daemon = Remote::new();
    local
        .announce(&trusted_other_daemon, Some(&trusted_owner))
        .await;
    local.bind(&trusted_other_daemon).await;

    let trusted_grant = x0x::share_grant::ShareGrant::sign(
        &trusted_owner,
        [0xA3; 32],
        x0x::share_grant::Grantee::User(local.owner.user_id()),
        vec![trusted_other_daemon.id()],
        vec![x0x::share_grant::ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .unwrap();
    deliver_share_grant_via_wire_handler(
        &grants,
        &revocations,
        &trusted_contact_daemon,
        &trusted_grant,
        x0x::trust::TrustDecision::Accept,
        now,
        [3; 16],
    )
    .await;

    assert_eq!(local.refusal(&trusted_other_daemon).await, None);
    assert_eq!(
        local
            .refusal_with_policy(&trusted_other_daemon, None, false)
            .await,
        not_allowed
    );

    let trusted_rev_rec = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::Agent(trusted_contact_daemon.id()),
        trusted_contact_daemon.daemon.public_key(),
        trusted_contact_daemon.daemon.secret_key(),
        now,
        None,
    )
    .unwrap();
    assert!(revocations
        .write()
        .await
        .verify_and_insert(trusted_rev_rec, None)
        .unwrap());
    assert_eq!(
        local.refusal(&trusted_other_daemon).await,
        not_allowed,
        "revoking the only Trusted contact of trusted_owner must revoke grantor contact standing"
    );

    // 4. Restart simulation: clear discovery cache and authenticated bindings, reload ShareGrantStore.
    local
        .state
        .agent
        .identity_discovery_cache()
        .write()
        .await
        .clear();
    local
        .state
        .agent
        .authenticated_machine_bindings()
        .write()
        .await
        .clear_for_test();
    let reloaded = Arc::new(
        x0x::share_grant::ShareGrantStore::load(
            grant_path,
            local.state.agent.agent_id(),
            Some(local.owner.user_id()),
        )
        .await,
    );
    local
        .state
        .agent
        .owner_trust()
        .install_share_grant_store(reloaded);

    assert_eq!(
        local.refusal(&known_daemon).await,
        None,
        "Known contact grantor survives ShareGrantStore::load restart via retained evidence"
    );
    assert_eq!(
        local.refusal(&known_second_daemon).await,
        None,
        "sibling daemon under Known grantor survives restart via retained evidence"
    );
    assert_eq!(local.refusal(&unknown_daemon).await, not_allowed);

    local
        .set_trust(&known_daemon, x0x::contacts::TrustLevel::Unknown)
        .await;
    assert_eq!(local.refusal(&known_daemon).await, not_allowed);
    assert_eq!(local.refusal(&known_second_daemon).await, not_allowed);
}

#[tokio::test]
async fn rider_dm_offline_queues_202_preserves_idempotency_original_sent_at_expiry_and_policy() {
    use crate::server::routes::direct::{direct_receipt, DirectReceiptGetQuery};
    use crate::server::routes::direct_outbox::{
        AgentDirectSendTransport, DirectSendNow, DirectSendTransport, LedgerReceipt,
        TransportFuture, DIRECT_SEND_EXPIRED_EVENT,
    };

    struct DelayedReceiverTransport {
        receiver: tokio::sync::Mutex<x0x::dm_inbox::tests::DurableReceiverFixture>,
        outer_created_at_ms: u64,
    }

    impl DirectSendTransport for DelayedReceiverTransport {
        fn recipient_blocked(&self, _recipient: AgentId) -> TransportFuture<'_, bool> {
            Box::pin(async { false })
        }

        fn send(
            &self,
            _recipient: AgentId,
            payload: Vec<u8>,
            config: x0x::dm::DmSendConfig,
            _budget: Duration,
        ) -> TransportFuture<'_, Result<(), x0x::dm::DmError>> {
            let outer_ms = self.outer_created_at_ms;
            Box::pin(async move {
                let request_id = config.logical_request_id.expect("logical_request_id");
                let acked = self
                    .receiver
                    .lock()
                    .await
                    .deliver_with_created_at(request_id, &payload, outer_ms)
                    .await;
                assert!(acked, "durable receiver must accept queued rider DM");
                Ok(())
            })
        }
    }

    let local = Local::new().await;
    let rider = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let target_sub = "cd".repeat(32);

    let local_daemon_hex = hex::encode(local.state.agent.agent_id().as_bytes());
    let sync_resp_1 = rider_dm_send(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(rider.actor.clone()),
        Json(RiderDmSendRequest {
            daemon_agent_id: local_daemon_hex.clone(),
            target_sub_agent_id: target_sub.clone(),
            body: "loopback sync idempotent".to_string(),
            logical_id: Some("rider-sync-1".to_string()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(sync_resp_1.status(), StatusCode::OK);
    let sync_resp_2 = rider_dm_send(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(rider.actor.clone()),
        Json(RiderDmSendRequest {
            daemon_agent_id: local_daemon_hex.clone(),
            target_sub_agent_id: target_sub.clone(),
            body: "loopback sync idempotent".to_string(),
            logical_id: Some("rider-sync-1".to_string()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(sync_resp_2.status(), StatusCode::OK);
    let sync_conflict = rider_dm_send(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(rider.actor.clone()),
        Json(RiderDmSendRequest {
            daemon_agent_id: local_daemon_hex,
            target_sub_agent_id: target_sub.clone(),
            body: "different loopback body".to_string(),
            logical_id: Some("rider-sync-1".to_string()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(sync_conflict.status(), StatusCode::CONFLICT);

    let before_ms = x0x::dm::now_unix_ms();
    let resp = rider_dm_send(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(rider.actor.clone()),
        Json(RiderDmSendRequest {
            daemon_agent_id: studio.hex(),
            target_sub_agent_id: target_sub.clone(),
            body: "hello offline rider".to_string(),
            logical_id: Some("rider-msg-1".to_string()),
            ..Default::default()
        }),
    )
    .await;
    let after_ms = x0x::dm::now_unix_ms();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["outcome"], "queued");
    assert_eq!(body["logical_id"], "rider-msg-1");
    assert_eq!(body["agent_id"], studio.hex());
    assert_eq!(body["daemon_agent_id"], studio.hex());
    assert_eq!(body["from_sub_agent_id"], rider.sub_hex);
    assert_eq!(body["target_sub_agent_id"], target_sub);
    let request_id_hex = body["request_id"].as_str().unwrap().to_string();
    assert_eq!(body["events_path"], "/rider/events");
    assert!(body.get("receipt_path").is_none(), "{body}");

    let held = local.state.direct_send_outbox.snapshot().await;
    assert_eq!(held.len(), 1);
    let sender = held[0].options.rider_dm.as_ref().expect("rider sender");
    assert_eq!(sender.sub_agent_id, rider.sub_hex);
    assert_eq!(sender.token_id, rider.record.token_id);
    assert_eq!(sender.target_sub_agent_id, target_sub);
    let queued_env: RiderDmEnvelope = serde_json::from_slice(&held[0].payload).unwrap();
    let original_sent_at_ms = queued_env.sent_at_ms.expect("sender stamps sent_at_ms");
    assert!(
        original_sent_at_ms >= before_ms && original_sent_at_ms <= after_ms,
        "sent_at_ms={original_sent_at_ms} not in [{before_ms}, {after_ms}]"
    );

    let receipt_resp = direct_receipt(
        State(Arc::clone(&local.state)),
        axum::extract::Path("rider-msg-1".to_string()),
        axum::extract::Query(DirectReceiptGetQuery {
            agent_id: studio.hex(),
            wait: None,
        }),
    )
    .await
    .into_response();
    assert_eq!(receipt_resp.status(), StatusCode::OK);
    let receipt_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(receipt_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        receipt_json["status"], "unknown",
        "the owner's receipt route reads the owner's logical_id namespace: {receipt_json}"
    );

    tokio::time::sleep(Duration::from_millis(5)).await;
    let retry_resp = rider_dm_send(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(rider.actor.clone()),
        Json(RiderDmSendRequest {
            daemon_agent_id: studio.hex(),
            target_sub_agent_id: target_sub.clone(),
            body: "hello offline rider".to_string(),
            logical_id: Some("rider-msg-1".to_string()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(retry_resp.status(), StatusCode::ACCEPTED);
    let retry_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(retry_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(retry_json["request_id"], request_id_hex);
    let held_after_retry = local.state.direct_send_outbox.snapshot().await;
    assert_eq!(held_after_retry.len(), 1);
    assert_eq!(held_after_retry[0].payload, held[0].payload);

    let conflict_resp = rider_dm_send(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(rider.actor.clone()),
        Json(RiderDmSendRequest {
            daemon_agent_id: studio.hex(),
            target_sub_agent_id: target_sub.clone(),
            body: "different message body".to_string(),
            logical_id: Some("rider-msg-1".to_string()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);

    let delayed_outer_ms = original_sent_at_ms + 20 * 60 * 1_000;
    let transport = DelayedReceiverTransport {
        receiver: tokio::sync::Mutex::new(
            x0x::dm_inbox::tests::DurableReceiverFixture::new().await,
        ),
        outer_created_at_ms: delayed_outer_ms,
    };
    let acks = local.state.agent.dm_inflight_acks();
    let ledger_fn = |id: &[u8; 16]| LedgerReceipt::of(&acks, id);
    local
        .state
        .direct_send_outbox
        .step(
            DirectSendNow {
                wall_ms: original_sent_at_ms + 5_000,
                mono_ms: 5_000,
            },
            &ledger_fn,
            &transport,
        )
        .await;
    assert!(local.state.direct_send_outbox.snapshot().await.is_empty());

    let request_id_bytes: [u8; 16] = hex::decode(&request_id_hex).unwrap().try_into().unwrap();
    let committed = transport
        .receiver
        .lock()
        .await
        .committed_records(request_id_bytes);
    assert_eq!(committed.len(), 1);
    assert_eq!(
        committed[0].record.sent_at_ms,
        i64::try_from(original_sent_at_ms).unwrap(),
        "recipient history row must preserve original inner sent_at_ms across delayed outbox retry"
    );
    let delivered_env: RiderDmEnvelope =
        serde_json::from_slice(&committed[0].record.payload).unwrap();
    assert_eq!(delivered_env.sent_at_ms, Some(original_sent_at_ms));

    let (ev_tx, mut ev_rx) = tokio::sync::broadcast::channel(16);
    local.state.direct_send_outbox.emit_events_to(ev_tx);
    let now_for_exp = x0x::dm::now_unix_ms();
    let exp_resp = rider_dm_send(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(rider.actor.clone()),
        Json(RiderDmSendRequest {
            daemon_agent_id: studio.hex(),
            target_sub_agent_id: target_sub.clone(),
            body: "will expire".to_string(),
            logical_id: Some("rider-exp-1".to_string()),
            deliver_until_ms: Some(now_for_exp + 10_000),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(exp_resp.status(), StatusCode::ACCEPTED);
    local
        .state
        .direct_send_outbox
        .step(
            DirectSendNow {
                wall_ms: now_for_exp + 15_000,
                mono_ms: 20_000,
            },
            &ledger_fn,
            &transport,
        )
        .await;
    let expired_event = ev_rx.try_recv().expect("direct_send.expired event");
    assert_eq!(expired_event.event_type, DIRECT_SEND_EXPIRED_EVENT);
    assert_eq!(expired_event.data["logical_id"], "rider-exp-1");

    let now_for_pol = x0x::dm::now_unix_ms();
    let blocked_sub_kp = AgentKeypair::generate().unwrap();
    let blocked_sub_hex = hex::encode(blocked_sub_kp.agent_id().as_bytes());
    let pol_resp = rider_dm_send(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(rider.actor.clone()),
        Json(RiderDmSendRequest {
            daemon_agent_id: studio.hex(),
            target_sub_agent_id: blocked_sub_hex,
            body: "policy revoked while queued".to_string(),
            logical_id: Some("rider-pol-1".to_string()),
            deliver_until_ms: Some(now_for_pol + 60_000),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(pol_resp.status(), StatusCode::ACCEPTED);
    let pol_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(pol_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let pol_req_id: [u8; 16] = hex::decode(pol_json["request_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    local
        .set_trust(&studio, x0x::contacts::TrustLevel::Blocked)
        .await;
    let real_transport = AgentDirectSendTransport(&local.state);
    local
        .state
        .direct_send_outbox
        .step(
            DirectSendNow {
                wall_ms: now_for_pol + 1_000,
                mono_ms: 30_000,
            },
            &ledger_fn,
            &real_transport,
        )
        .await;
    assert!(local.state.direct_send_outbox.snapshot().await.is_empty());
    let pol_receipt = local
        .state
        .direct_send_outbox
        .receipt(&studio.id(), &pol_req_id, ledger_fn(&pol_req_id))
        .await;
    assert_eq!(pol_receipt.status, "failed");
}
