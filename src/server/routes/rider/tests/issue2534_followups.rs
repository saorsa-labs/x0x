#![cfg(test)]
//! #2534: owner-bind group-path rider certificates, plus #2516 review follow-ups.

use super::*;
use x0x::identity::{
    AgentCertificate, AgentId, AgentKeypair, MachineId, MachineKeypair, UserKeypair,
};

fn clone_user(user: &UserKeypair) -> UserKeypair {
    let (public, secret) = user.to_bytes();
    UserKeypair::from_bytes(&public, &secret).unwrap()
}

struct Local {
    state: Arc<AppState>,
    _dir: Option<tempfile::TempDir>,
    data_dir: std::path::PathBuf,
    owner: UserKeypair,
    devices: Arc<x0x::owner_sync::OwnerSyncStore>,
}

struct LocalRider {
    sub_hex: String,
    actor: ActorContext,
    record: RiderTokenRecord,
}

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
        let data_dir = dir.path().to_path_buf();
        let owner = UserKeypair::generate().unwrap();
        let mut local = Self::at_dir(&data_dir, owner).await;
        local._dir = Some(dir);
        local
    }

    async fn at_dir_with_history(
        data_dir: &std::path::Path,
        owner: UserKeypair,
        history_enabled: bool,
    ) -> Self {
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(data_dir)
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key_path(data_dir.join("agent.key"))
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_user_key(clone_user(&owner))
                .with_peer_cache_disabled()
                .with_contact_store_path(data_dir.join("contacts.json"))
                .with_history(x0x::history::HistoryConfig {
                    enabled: history_enabled,
                    db_path: history_enabled.then(|| data_dir.join("history.db")),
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
            _dir: None,
            data_dir: data_dir.to_path_buf(),
            owner,
            devices,
        }
    }

    async fn at_dir(data_dir: &std::path::Path, owner: UserKeypair) -> Self {
        Self::at_dir_with_history(data_dir, owner, true).await
    }

    fn hex(&self) -> String {
        hex::encode(self.state.agent.agent_id().as_bytes())
    }

    async fn rider_with_groups(&self, groups: Vec<String>) -> LocalRider {
        let sub = AgentKeypair::generate().unwrap();
        let sub_hex = hex::encode(sub.agent_id().as_bytes());
        let scopes: Vec<String> = ["inbox:read", "dm:read", "dm:send"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let now = unix_now_secs();
        let delegation = delegation_for(&self.owner, &sub, &self.hex(), &groups, now);
        let (_token, record) = self
            .state
            .rider_tokens
            .lock()
            .await
            .issue(
                sub_hex.clone(),
                groups.clone(),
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
                groups,
                scopes,
            },
            record,
        }
    }

    async fn rider(&self) -> LocalRider {
        self.rider_with_groups(Vec::new()).await
    }

    async fn announce(&self, remote: &Remote, cert_owner: Option<&UserKeypair>) {
        let cert = cert_owner.map(|user| AgentCertificate::issue(user, &remote.daemon).unwrap());
        let mut seen = crate::discovered_agent_fixture(
            0,
            unix_now_secs(),
            &[],
            cert_owner.map(UserKeypair::user_id),
        );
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

    async fn bind(&self, remote: &Remote) {
        x0x::dm_inbox::record_authenticated_machine_binding(
            &self.state.agent.authenticated_machine_bindings(),
            remote.id(),
            remote.machine,
            unix_now_secs(),
        )
        .await;
    }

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

    async fn same_owner_daemon(&self) -> Remote {
        let remote = Remote::new();
        self.announce(&remote, Some(&self.owner)).await;
        self.bind(&remote).await;
        self.enroll(&remote).await;
        remote
    }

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

    async fn start_evidence(&self) -> Arc<x0x::peer_evidence::PeerEvidenceStore> {
        let evidence = self.state.agent.peer_evidence();
        self.state
            .agent
            .start_peer_evidence(
                self.data_dir.join("evidence"),
                x0x::peer_evidence::EvidenceConfig::default(),
                Arc::new(|_| Some(true)),
            )
            .unwrap();
        assert!(evidence.wait(0).await);
        evidence.store().unwrap()
    }

    fn retain(
        store: &x0x::peer_evidence::PeerEvidenceStore,
        remote: &Remote,
        certifier: Option<&UserKeypair>,
    ) {
        let cert = certifier.map(|u| AgentCertificate::issue(u, &remote.daemon).unwrap());
        let now_ms = x0x::dm::now_unix_ms();
        store
            .ingest(
                x0x::peer_evidence::record_with_certificate_for_test(
                    &remote.daemon,
                    &remote.machine_key,
                    cert.as_ref(),
                    now_ms,
                    now_ms,
                ),
                x0x::peer_evidence::IngestSource::Hello,
                now_ms,
            )
            .unwrap();
    }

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

    async fn inbox_page(
        &self,
        rider: &LocalRider,
        after_id: Option<u64>,
        limit: Option<usize>,
    ) -> serde_json::Value {
        let resp = rider_inbox(
            State(Arc::clone(&self.state)),
            axum::extract::Extension(rider.actor.clone()),
            Query(RiderInboxParams {
                after_id,
                limit,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn inbox(&self, rider: &LocalRider) -> Vec<serde_json::Value> {
        let body = self.inbox_page(rider, None, None).await;
        body["items"].as_array().cloned().unwrap()
    }

    async fn ack_up_to(&self, rider: &LocalRider, up_to_id: u64) -> u64 {
        let resp = rider_inbox_ack(
            State(Arc::clone(&self.state)),
            axum::extract::Extension(rider.actor.clone()),
            Json(RiderAckRequest {
                up_to_id: Some(up_to_id),
                msg_ids: Vec::new(),
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        body["cursor"].as_u64().unwrap()
    }
}

fn delegation_for(
    certifier: &UserKeypair,
    sub: &AgentKeypair,
    daemon_hex: &str,
    groups: &[String],
    now: u64,
) -> x0x::groups::RiderDelegation {
    let cert = AgentCertificate::issue(certifier, sub).unwrap();
    let (payload_b64, signature) = x0x::groups::sign_rider_delegation_v2(
        sub,
        daemon_hex,
        groups,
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

fn rider_provenance_for(
    certifier: &UserKeypair,
    sub: &AgentKeypair,
    daemon_hex: &str,
    scope: &str,
    groups: &[String],
) -> x0x::groups::RiderProvenance {
    let now = unix_now_secs();
    x0x::groups::RiderProvenance {
        sub_agent_id: hex::encode(sub.agent_id().as_bytes()),
        rider_token_id: 7,
        rider_token_hash: "cc".repeat(32),
        scope: scope.to_string(),
        delegation: delegation_for(certifier, sub, daemon_hex, groups, now),
    }
}

fn rider_dm_from(
    remote: &Remote,
    certifier: &UserKeypair,
    target_sub: &str,
    body: &str,
) -> (Vec<u8>, AgentKeypair) {
    let sub = AgentKeypair::generate().unwrap();
    let envelope = RiderDmEnvelope {
        version: RIDER_DM_ENVELOPE_VERSION,
        content_type: RIDER_DM_CONTENT_TYPE.to_string(),
        target_sub_agent_id: target_sub.to_string(),
        body: body.to_string(),
        rider_provenance: rider_provenance_for(
            certifier,
            &sub,
            &remote.hex(),
            &format!("dm:{target_sub}"),
            &[],
        ),
    };
    (serde_json::to_vec(&envelope).unwrap(), sub)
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

fn group_history_bodies(state: &AppState, stable_group_id: &str) -> Vec<String> {
    state
        .agent
        .history()
        .unwrap()
        .store()
        .query(&HistoryQuery {
            scope: Some(Scope::Group(stable_group_id.to_string())),
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .map(|row| String::from_utf8(row.record.payload).unwrap())
        .collect()
}

#[tokio::test]
async fn public_group_ingest_binds_rider_cert_to_sending_daemon_owner() {
    let local = Local::new().await;
    let user_a = UserKeypair::generate().unwrap();
    let user_b = UserKeypair::generate().unwrap();

    let stable = "g-pub-2534".to_string();
    let mut info = x0x::groups::GroupInfo::with_policy(
        "pub2534".to_string(),
        String::new(),
        local.state.agent.agent_id(),
        stable.clone(),
        x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
    );
    let daemon_b = Remote::new();
    let daemon_uncertified = Remote::new();
    let daemon_roster_only = Remote::new();

    // daemon_b has user_b's cert in discovery_cache; daemon_uncertified has none;
    // daemon_roster_only has user_b's cert committed in members_v2 only.
    local.announce(&daemon_b, Some(&user_b)).await;
    let mut roster_member = x0x::groups::GroupMember::new_member(
        daemon_roster_only.hex(),
        Some(hex::encode(user_b.user_id().as_bytes())),
        None,
        1,
    );
    roster_member.certificate =
        Some(AgentCertificate::issue(&user_b, &daemon_roster_only.daemon).unwrap());
    info.members_v2
        .insert(daemon_roster_only.hex(), roster_member);

    let sub_a = AgentKeypair::generate().unwrap();
    let sub_b = AgentKeypair::generate().unwrap();
    let sub_a_hex = hex::encode(sub_a.agent_id().as_bytes());
    let sub_b_hex = hex::encode(sub_b.agent_id().as_bytes());
    let groups = vec![stable.clone()];
    for d in [&daemon_b, &daemon_uncertified] {
        info.add_member(d.hex(), x0x::groups::GroupRole::Member, None, None);
    }
    info.add_member(sub_a_hex, x0x::groups::GroupRole::Member, None, None);
    info.add_member(sub_b_hex, x0x::groups::GroupRole::Member, None, None);

    local
        .state
        .named_groups
        .write()
        .await
        .insert(stable.clone(), info);

    // 1. User A's rider speaking through User B's daemon MUST be rejected.
    let cross_user_msg = x0x::groups::GroupPublicMessage::sign_with_attribution(
        stable.clone(),
        "state-1".to_string(),
        1,
        &daemon_b.daemon,
        None,
        x0x::groups::GroupPublicMessageKind::Chat,
        "A through B".to_string(),
        x0x::dm::now_unix_ms(),
        None,
        None,
        Vec::new(),
        None,
        Some(rider_provenance_for(
            &user_a,
            &sub_a,
            &daemon_b.hex(),
            &stable,
            &groups,
        )),
    )
    .unwrap();
    crate::server::routes::named_groups::ingest_public_message(
        &local.state,
        cross_user_msg,
        &stable,
    )
    .await;
    local.drain_history().await;
    assert!(
        group_history_bodies(&local.state, &stable).is_empty(),
        "cross-user rider cert on public group ingest must be refused"
    );

    // 2. Rider speaking through an uncertified daemon MUST be rejected.
    let uncertified_msg = x0x::groups::GroupPublicMessage::sign_with_attribution(
        stable.clone(),
        "state-1".to_string(),
        1,
        &daemon_uncertified.daemon,
        None,
        x0x::groups::GroupPublicMessageKind::Chat,
        "A through uncertified".to_string(),
        x0x::dm::now_unix_ms(),
        None,
        None,
        Vec::new(),
        None,
        Some(rider_provenance_for(
            &user_a,
            &sub_a,
            &daemon_uncertified.hex(),
            &stable,
            &groups,
        )),
    )
    .unwrap();
    crate::server::routes::named_groups::ingest_public_message(
        &local.state,
        uncertified_msg,
        &stable,
    )
    .await;
    local.drain_history().await;
    assert!(
        group_history_bodies(&local.state, &stable).is_empty(),
        "uncertified daemon carrying a rider cert must be refused"
    );

    // 3. Local daemon carrying a foreign user's rider cert MUST be rejected.
    let local_foreign_msg = x0x::groups::GroupPublicMessage::sign_with_attribution(
        stable.clone(),
        "state-1".to_string(),
        1,
        local.state.agent.identity().agent_keypair(),
        None,
        x0x::groups::GroupPublicMessageKind::Chat,
        "A through local".to_string(),
        x0x::dm::now_unix_ms(),
        None,
        None,
        Vec::new(),
        None,
        Some(rider_provenance_for(
            &user_a,
            &sub_a,
            &local.hex(),
            &stable,
            &groups,
        )),
    )
    .unwrap();
    crate::server::routes::named_groups::ingest_public_message(
        &local.state,
        local_foreign_msg,
        &stable,
    )
    .await;
    local.drain_history().await;
    assert!(
        group_history_bodies(&local.state, &stable).is_empty(),
        "local daemon carrying a foreign rider cert must be refused"
    );

    // 4. User B's rider speaking through User B's daemon MUST be accepted.
    let own_msg = x0x::groups::GroupPublicMessage::sign_with_attribution(
        stable.clone(),
        "state-1".to_string(),
        1,
        &daemon_b.daemon,
        None,
        x0x::groups::GroupPublicMessageKind::Chat,
        "B through B".to_string(),
        x0x::dm::now_unix_ms(),
        None,
        None,
        Vec::new(),
        None,
        Some(rider_provenance_for(
            &user_b,
            &sub_b,
            &daemon_b.hex(),
            &stable,
            &groups,
        )),
    )
    .unwrap();
    crate::server::routes::named_groups::ingest_public_message(&local.state, own_msg, &stable)
        .await;
    local.drain_history().await;
    assert_eq!(
        group_history_bodies(&local.state, &stable),
        vec!["B through B".to_string()]
    );

    // 5. Daemon certified via committed members_v2.certificate also succeeds for matching owner.
    let roster_msg = x0x::groups::GroupPublicMessage::sign_with_attribution(
        stable.clone(),
        "state-1".to_string(),
        1,
        &daemon_roster_only.daemon,
        None,
        x0x::groups::GroupPublicMessageKind::Chat,
        "B through roster".to_string(),
        x0x::dm::now_unix_ms(),
        None,
        None,
        Vec::new(),
        None,
        Some(rider_provenance_for(
            &user_b,
            &sub_b,
            &daemon_roster_only.hex(),
            &stable,
            &groups,
        )),
    )
    .unwrap();
    crate::server::routes::named_groups::ingest_public_message(&local.state, roster_msg, &stable)
        .await;
    local.drain_history().await;
    let mut got = group_history_bodies(&local.state, &stable);
    got.sort();
    assert_eq!(
        got,
        vec!["B through B".to_string(), "B through roster".to_string()]
    );
}

#[tokio::test]
async fn secure_group_ingest_binds_rider_cert_to_sending_daemon_owner() {
    use chacha20poly1305::aead::{Aead, KeyInit};

    let local = Local::new().await;
    let user_a = UserKeypair::generate().unwrap();
    let user_b = UserKeypair::generate().unwrap();

    let stable = "g-sec-2534";
    let group_id = "25".repeat(16);
    let mut info = x0x::groups::GroupInfo::with_policy(
        "sec2534".to_string(),
        String::new(),
        local.state.agent.agent_id(),
        stable.to_string(),
        x0x::groups::GroupPolicyPreset::PrivateSecure.to_policy(),
    );
    info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
    info.shared_secret = Some([0x25u8; 32].to_vec());
    info.secret_epoch = 1;
    let daemon_b = Remote::new();
    let daemon_uncertified = Remote::new();
    local.announce(&daemon_b, Some(&user_b)).await;
    for d in [&daemon_b, &daemon_uncertified] {
        info.add_member(d.hex(), x0x::groups::GroupRole::Member, None, None);
    }
    let sub_a = AgentKeypair::generate().unwrap();
    let sub_b = AgentKeypair::generate().unwrap();
    for s in [&sub_a, &sub_b] {
        info.add_member(
            hex::encode(s.agent_id().as_bytes()),
            x0x::groups::GroupRole::Member,
            None,
            None,
        );
    }
    let secret = info.shared_secret.clone().unwrap();
    let epoch = info.secret_epoch;
    local
        .state
        .named_groups
        .write()
        .await
        .insert(group_id.to_string(), info);

    let key = x0x::groups::GroupInfo::derive_message_key(&secret, epoch, stable);
    let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&key).unwrap();
    let aad = format!("x0x.group.secure|{stable}|{epoch}");

    let make_wire = |sender: &Remote,
                     sub: &AgentKeypair,
                     rider_certifier: &UserKeypair,
                     body: &str|
     -> Vec<u8> {
        let env = crate::server::routes::named_groups::SecureGroupMessageEnvelope {
            version: 1,
            content_type: crate::server::routes::named_groups::SECURE_GROUP_MSG_CONTENT_TYPE
                .to_string(),
            body: body.to_string(),
            mentions: Vec::new(),
            sender_daemon_id: sender.hex(),
            sent_at_ms: x0x::dm::now_unix_ms(),
            rider_provenance: Some(rider_provenance_for(
                rider_certifier,
                sub,
                &sender.hex(),
                stable,
                &[stable.to_string()],
            )),
        };
        let nonce = [0x42u8; 12];
        let ct = cipher
            .encrypt(
                chacha20poly1305::Nonce::from_slice(&nonce),
                chacha20poly1305::aead::Payload {
                    msg: &serde_json::to_vec(&env).unwrap(),
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();
        let ct_b64 = BASE64.encode(&ct);
        let nonce_b64 = BASE64.encode(nonce);
        let sign_bytes = crate::server::routes::named_groups::canonical_secure_wire_bytes(
            stable,
            epoch,
            &ct_b64,
            Some(&nonce_b64),
            &sender.hex(),
        );
        let sig = ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(
            sender.daemon.secret_key(),
            &sign_bytes,
        )
        .unwrap();
        serde_json::to_vec(&crate::server::routes::named_groups::SecureGroupWireFrame {
            version: 1,
            group_id: stable.to_string(),
            secret_epoch: epoch,
            ciphertext_b64: ct_b64,
            nonce_b64: Some(nonce_b64),
            secure_plane: Some("gss".to_string()),
            sender_daemon_id: sender.hex(),
            sender_pubkey_b64: BASE64.encode(sender.daemon.public_key().as_bytes()),
            daemon_signature_hex: hex::encode(sig.as_bytes()),
        })
        .unwrap()
    };

    // 1. User A's rider through User B's daemon MUST fail.
    let cross = make_wire(&daemon_b, &sub_a, &user_a, "A through B");
    assert!(
        crate::server::routes::named_groups::ingest_secure_group_wire_frame(
            &local.state,
            stable,
            &cross,
        )
        .await
        .is_err(),
        "cross-user rider cert on secure group ingest must fail"
    );

    // 2. Uncertified daemon carrying User A's rider MUST fail.
    let uncert = make_wire(
        &daemon_uncertified,
        &sub_a,
        &user_a,
        "A through uncertified",
    );
    assert!(
        crate::server::routes::named_groups::ingest_secure_group_wire_frame(
            &local.state,
            stable,
            &uncert,
        )
        .await
        .is_err(),
        "uncertified daemon carrying rider cert on secure group ingest must fail"
    );

    // 3. User B's rider through User B's daemon MUST succeed.
    let own = make_wire(&daemon_b, &sub_b, &user_b, "B through B");
    assert!(
        crate::server::routes::named_groups::ingest_secure_group_wire_frame(
            &local.state,
            stable,
            &own,
        )
        .await
        .unwrap()
    );

    // 4. Resync hold refuses even matching owner.
    *local.state.agent.revocation_set().write().await =
        x0x::revocation::RevocationSet::quarantined_carrier(
            crate::revocation::REVOCATION_CARRIER_V1,
        );
    let during_resync = make_wire(&daemon_b, &sub_b, &user_b, "during resync");
    assert!(
        crate::server::routes::named_groups::ingest_secure_group_wire_frame(
            &local.state,
            stable,
            &during_resync,
        )
        .await
        .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ack_clamp_uses_visibility_filter_and_stops_before_busy_row() {
    let local = Local::new().await;
    let group_id = "g-ack-2534".to_string();
    let rider = local.rider_with_groups(vec![group_id.clone()]).await;
    let user_a = UserKeypair::generate().unwrap();
    let user_b = UserKeypair::generate().unwrap();
    let store = local.start_evidence().await;

    let own = local.same_owner_daemon().await;
    let trusted_b = local.trusted_daemon(Some(&user_b)).await;
    let blocked = Remote::new();
    local
        .set_trust(&blocked, x0x::contacts::TrustLevel::Blocked)
        .await;

    // Row 1: visible same-owner rider DM.
    let (p1, _) = rider_dm_from(&own, &local.owner, &rider.sub_hex, "visible-1");
    local.deliver(&own, p1).await;

    // Row 2: hidden cross-user rider DM (user A through user B's daemon).
    let (p2, _) = rider_dm_from(&trusted_b, &user_a, &rider.sub_hex, "hidden-cross-user");
    local.deliver(&trusted_b, p2).await;

    // Row 3: hidden group row from Blocked sender.
    let blocked_msg = x0x::groups::GroupPublicMessage::sign(
        group_id.clone(),
        "state".to_string(),
        1,
        &blocked.daemon,
        None,
        x0x::groups::GroupPublicMessageKind::Chat,
        "hidden-blocked-group".to_string(),
        x0x::dm::now_unix_ms(),
        None,
        None,
        None,
    )
    .unwrap();
    local
        .state
        .agent
        .history()
        .unwrap()
        .record_committed(x0x::history::HistoryRecord {
            msg_id: x0x::history::HistoryRecord::compute_msg_id(
                Some(&serde_json::to_vec(&blocked_msg).unwrap()),
                blocked_msg.body.as_bytes(),
            ),
            scope: Scope::Group(group_id.clone()),
            author_agent: Some(blocked.hex()),
            author_machine: None,
            author_pubkey: None,
            sent_at_ms: i64::try_from(x0x::dm::now_unix_ms()).unwrap(),
            seen_at_ms: i64::try_from(x0x::dm::now_unix_ms()).unwrap(),
            direction: x0x::history::Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload: blocked_msg.body.as_bytes().to_vec(),
            signed_artifact: Some(serde_json::to_vec(&blocked_msg).unwrap()),
            signature: None,
            sig_context: None,
            provenance: x0x::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        })
        .await
        .unwrap();

    let visible = local.inbox(&rider).await;
    assert_eq!(bodies(&visible), vec!["visible-1".to_string()]);
    let visible_id = visible[0]["id"].as_u64().unwrap();

    // `up_to_id: u64::MAX` must clamp to `visible_id`, NOT row 2 or row 3.
    let clamped = local.ack_up_to(&rider, u64::MAX).await;
    assert_eq!(
        clamped, visible_id,
        "up_to_id: u64::MAX must not leak hidden row ids"
    );

    // Now add a row from an unannounced Trusted daemon (row 4) and another visible row (row 5).
    let unannounced = local.trusted_daemon(None).await;
    let (p4, _) = rider_dm_from(&unannounced, &user_b, &rider.sub_hex, "busy-row-4");
    local.deliver(&unannounced, p4).await;
    let (p5, _) = rider_dm_from(&own, &local.owner, &rider.sub_hex, "visible-5");
    local.deliver(&own, p5).await;

    {
        let _held = store.hold_state_for_testing();
        let latest = latest_visible_id_for_rider(&local.state, &rider.record, 0)
            .await
            .unwrap();
        assert_eq!(
            latest, visible_id,
            "latest_visible_id_for_rider must stop before the Busy row (not return busy-1 or row 5)"
        );
    }

    // Once evidence is free and unannounced becomes announced, latest advances to row 5.
    local.announce(&unannounced, Some(&user_b)).await;
    let latest_after = latest_visible_id_for_rider(&local.state, &rider.record, visible_id)
        .await
        .unwrap();
    assert!(latest_after > visible_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_high_water_advances_past_unverified_rows() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let user_b = UserKeypair::generate().unwrap();
    let own = local.same_owner_daemon().await;
    let unannounced = local.trusted_daemon(None).await;

    // Seed an initial verified row so we can drive the SSE stream's initial poll,
    // followed by an Unverified row whose daemon has no certificate yet.
    let (seed, _) = rider_dm_from(&own, &local.owner, &rider.sub_hex, "seed-row");
    local.deliver(&own, seed).await;
    let (payload, _) = rider_dm_from(&unannounced, &user_b, &rider.sub_hex, "arrived-before-cert");
    local.deliver(&unannounced, payload).await;

    // `visible_rows_for_rider` sees only the verified seed row, while `batch_max_id`
    // advances past the Unverified row.
    let (rows, _, batch_max_id, _) =
        visible_rows_for_rider(&local.state, &rider.record, 0, 100, None)
            .await
            .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(
        batch_max_id > row_id_u64(rows[0].id),
        "high_water / batch_max_id advances past Unverified rows"
    );

    // Open the live SSE stream and drain the initial replay (driving the stream past
    // `arrived-before-cert` so `high_water` advances to `batch_max_id`).
    let resp = rider_events_sse(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(rider.actor.clone()),
        Query(RiderEventsParams { after_id: None }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut stream = resp.into_body().into_data_stream();

    use futures::StreamExt as _;
    let first_chunk = tokio::time::timeout(Duration::from_secs(3), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let first_text = String::from_utf8_lossy(&first_chunk);
    assert!(
        first_text.contains(&BASE64.encode(b"seed-row")),
        "{first_text}"
    );

    // Now announce the certificate and wake SSE + send a later verified message.
    local.announce(&unannounced, Some(&user_b)).await;
    let (later, _) = rider_dm_from(&unannounced, &user_b, &rider.sub_hex, "after-cert");
    local.deliver(&unannounced, later).await;
    let _ = local.state.rider_wake_tx.send(());

    let chunk = tokio::time::timeout(Duration::from_secs(3), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&chunk);
    assert!(
        text.contains(&BASE64.encode(b"after-cert")),
        "live SSE delivers later verified row: {text}"
    );
    assert!(
        !text.contains(&BASE64.encode(b"arrived-before-cert")),
        "live SSE high_water advanced past Unverified row: {text}"
    );

    // `GET /rider/inbox` (cursor-based) still surfaces all three rows!
    assert_eq!(
        bodies(&local.inbox(&rider).await),
        vec![
            "seed-row".to_string(),
            "arrived-before-cert".to_string(),
            "after-cert".to_string()
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_high_water_holds_back_during_resync_hold() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let own = local.same_owner_daemon().await;
    // Mark `own` Trusted so `local.deliver` still writes the inbound row to
    // `history.db` while the resync hold is active (simulating a row stored
    // before or during a resync hold).
    local
        .set_trust(&own, x0x::contacts::TrustLevel::Trusted)
        .await;

    let (seed, _) = rider_dm_from(&own, &local.owner, &rider.sub_hex, "before-hold");
    local.deliver(&own, seed).await;

    let resp = rider_events_sse(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(rider.actor.clone()),
        Query(RiderEventsParams { after_id: None }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut stream = resp.into_body().into_data_stream();

    use futures::StreamExt as _;
    let first = tokio::time::timeout(Duration::from_secs(3), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&first).contains(&BASE64.encode(b"before-hold")));

    // Activate a revocation resync hold, store a new verified row, and wake SSE.
    let saved_set = local.state.agent.revocation_set().read().await.clone();
    *local.state.agent.revocation_set().write().await =
        x0x::revocation::RevocationSet::quarantined_carrier(
            crate::revocation::REVOCATION_CARRIER_V1,
        );
    let (during_hold, _) = rider_dm_from(&own, &local.owner, &rider.sub_hex, "during-hold");
    local.deliver(&own, during_hold).await;
    let _ = local.state.rider_wake_tx.send(());

    // Stream must withhold the row and keep `high_water` behind it while held.
    assert!(
        tokio::time::timeout(Duration::from_millis(300), stream.next())
            .await
            .is_err(),
        "SSE must not emit rows during a resync hold"
    );

    // Clear the resync hold and wake SSE; the held row must arrive on the open stream.
    *local.state.agent.revocation_set().write().await = saved_set;
    let _ = local.state.rider_wake_tx.send(());
    let resumed = tokio::time::timeout(Duration::from_secs(3), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let resumed_text = String::from_utf8_lossy(&resumed);
    assert!(
        resumed_text.contains(&BASE64.encode(b"during-hold")),
        "clearing resync hold must deliver held row on open live SSE stream: {resumed_text}"
    );
}

#[tokio::test]
async fn rider_dm_send_is_bound_to_admitted_machine() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let moved = MachineId([0x88; 32]);
    let stamp = x0x::dm::now_unix_ms();
    let caps = x0x::dm::DmCapabilities::v3_durable_gossip_ready(vec![1; 1184]);
    assert!(local.state.agent.capability_store().insert(
        studio.id(),
        studio.machine,
        caps.clone(),
        stamp
    ));

    // Move the capability binding to a different machine while authority binding
    // still names `studio.machine`. `rider_dm_send` must bind the send to the
    // admitted machine (`send_direct_bound_to_machine`) and fail closed with
    // the bound-machine mismatch reason instead of sending to `moved`.
    assert!(local.state.agent.capability_store().insert(
        studio.id(),
        moved,
        caps,
        stamp.saturating_add(1)
    ));
    let resp = rider_dm_send(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(rider.actor.clone()),
        Json(RiderDmSendRequest {
            daemon_agent_id: studio.hex(),
            target_sub_agent_id: "ab".repeat(32),
            body: "must-not-follow-moved-machine".to_string(),
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let err = body["error"].as_str().unwrap_or("");
    assert!(
        err.contains("selected machine changed"),
        "rider_dm_send must use send_direct_bound_to_machine and fail closed: {body}"
    );
}

#[tokio::test]
async fn inbound_revoked_target_and_sender_are_refused() {
    let local = Local::new().await;
    let rider = local.rider().await;

    // 1. Revoked sending sub-agent is hidden on inbound /rider/inbox.
    let studio = local.same_owner_daemon().await;
    let (payload, sender_sub) = rider_dm_from(&studio, &local.owner, &rider.sub_hex, "from-sub");
    local.deliver(&studio, payload).await;
    assert_eq!(
        bodies(&local.inbox(&rider).await),
        vec!["from-sub".to_string()]
    );

    let sub_rev = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::Agent(sender_sub.agent_id()),
        sender_sub.public_key(),
        sender_sub.secret_key(),
        unix_now_secs(),
        Some("sub-revoked".to_string()),
    )
    .unwrap();
    assert!(local
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(sub_rev, None)
        .unwrap());
    assert!(
        local.inbox(&rider).await.is_empty(),
        "revoked sending sub-agent must be hidden"
    );

    // 2. Revoked sending daemon (Agent) and machine and binding are refused inbound.
    let revoked_daemon = local.same_owner_daemon().await;
    let (p_agent, _) = rider_dm_from(&revoked_daemon, &local.owner, &rider.sub_hex, "pre-revoke");
    local.deliver(&revoked_daemon, p_agent).await;
    assert_eq!(
        bodies(&local.inbox(&rider).await),
        vec!["pre-revoke".to_string()]
    );

    let daemon_rev = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::Agent(revoked_daemon.id()),
        revoked_daemon.daemon.public_key(),
        revoked_daemon.daemon.secret_key(),
        unix_now_secs(),
        Some("daemon-revoked".to_string()),
    )
    .unwrap();
    assert!(local
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(daemon_rev, None)
        .unwrap());
    assert!(
        local.inbox(&rider).await.is_empty(),
        "revoked sending daemon must hide stored rows on inbound inbox"
    );

    // 3. Revocation resync hold refuses stored inbound rows too.
    let clean = local.same_owner_daemon().await;
    let (p_clean, _) = rider_dm_from(&clean, &local.owner, &rider.sub_hex, "clean-row");
    local.deliver(&clean, p_clean).await;
    assert_eq!(
        bodies(&local.inbox(&rider).await),
        vec!["clean-row".to_string()]
    );
    let saved_set = local.state.agent.revocation_set().read().await.clone();
    *local.state.agent.revocation_set().write().await =
        x0x::revocation::RevocationSet::quarantined_carrier(
            crate::revocation::REVOCATION_CARRIER_V1,
        );
    assert!(
        local.inbox(&rider).await.is_empty(),
        "revocation resync hold must hide inbound rows"
    );
    *local.state.agent.revocation_set().write().await = saved_set;

    // 4. Revoked target rider (local sub-agent revoked) refuses rider inbox access.
    let target_sub_id = parse_agent_id_hex(&rider.sub_hex).unwrap();
    let owner_rev = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::Agent(target_sub_id),
        local.owner.public_key(),
        local.owner.secret_key(),
        unix_now_secs(),
        Some("target-rider-revoked".to_string()),
    )
    .unwrap();
    let target_cert = AgentCertificate::from_storage_bytes(
        &BASE64
            .decode(&rider.record.delegation.as_ref().unwrap().cert_b64)
            .unwrap(),
    )
    .unwrap();
    assert!(local
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(owner_rev, Some(&target_cert))
        .unwrap());
    let resp = rider_inbox(
        State(Arc::clone(&local.state)),
        axum::extract::Extension(rider.actor.clone()),
        Query(RiderInboxParams {
            after_id: None,
            limit: None,
            scope: None,
            include_acked: None,
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pinned_contact_after_restart_uses_evidence_store() {
    let dir = tempfile::tempdir().unwrap();
    let owner = UserKeypair::generate().unwrap();
    let other_user = UserKeypair::generate().unwrap();
    let pinned_match = Remote::new();
    let pinned_mismatch = Remote::new();
    let pinned_missing = Remote::new();

    {
        let before_restart =
            Local::at_dir_with_history(dir.path(), clone_user(&owner), false).await;
        let store = before_restart.start_evidence().await;
        Local::retain(&store, &pinned_match, Some(&other_user));
        Local::retain(&store, &pinned_mismatch, Some(&other_user));
        {
            let mut contacts = before_restart.state.contacts.write().await;
            contacts.add(x0x::contacts::Contact {
                agent_id: pinned_match.id(),
                trust_level: x0x::contacts::TrustLevel::Trusted,
                label: None,
                added_at: unix_now_secs(),
                last_seen: None,
                identity_type: x0x::contacts::IdentityType::Pinned,
                machines: vec![x0x::contacts::MachineRecord {
                    machine_id: pinned_match.machine,
                    label: None,
                    first_seen: 0,
                    last_seen: 0,
                    pinned: true,
                }],
                dm_capabilities: None,
            });
            contacts.add(x0x::contacts::Contact {
                agent_id: pinned_mismatch.id(),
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
            contacts.add(x0x::contacts::Contact {
                agent_id: pinned_missing.id(),
                trust_level: x0x::contacts::TrustLevel::Trusted,
                label: None,
                added_at: unix_now_secs(),
                last_seen: None,
                identity_type: x0x::contacts::IdentityType::Pinned,
                machines: vec![x0x::contacts::MachineRecord {
                    machine_id: pinned_missing.machine,
                    label: None,
                    first_seen: 0,
                    last_seen: 0,
                    pinned: true,
                }],
                dm_capabilities: None,
            });
        }
        assert!(dir.path().join("contacts.json").exists());
        let _ = before_restart.state.shutdown_notify.send(true);
        before_restart.state.agent.shutdown().await;
    }

    // Fresh instance after restart: empty bindings & discovery_cache; contacts
    // and PeerEvidenceStore reloaded from `dir.path()`.
    let local = Local::at_dir_with_history(dir.path(), owner, false).await;
    let store = local.start_evidence().await;

    let admitted = require_owner_allows_dm(&local.state, &pinned_match.id())
        .await
        .expect("pinned contact matching retained evidence machine must be admitted after restart");
    assert_eq!(admitted, Some(pinned_match.machine));
    let (inbound_decision, busy) = local
        .state
        .agent
        .dm_allow_decision(&pinned_match.id(), &pinned_match.machine, true)
        .await;
    assert!(!busy);
    assert_eq!(inbound_decision, x0x::trust::TrustDecision::Accept);

    let err = require_owner_allows_dm(&local.state, &pinned_mismatch.id())
        .await
        .expect_err("pinned contact with mismatched evidence machine must refuse");
    assert_eq!(err.status(), StatusCode::FORBIDDEN);
    let bytes = axum::body::to_bytes(err.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["reason"], "target_machine_mismatch");

    let err = require_owner_allows_dm(&local.state, &pinned_missing.id())
        .await
        .expect_err("pinned contact with no evidence after restart must refuse");
    assert_eq!(err.status(), StatusCode::FORBIDDEN);
    let bytes = axum::body::to_bytes(err.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["reason"], "target_machine_mismatch");

    // Busy evidence store returns 503 trust_evidence_busy for the pinned contact.
    let _held = store.hold_state_for_testing();
    let err = require_owner_allows_dm(&local.state, &pinned_match.id())
        .await
        .expect_err("busy evidence store must return 503 for pinned contact");
    assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = axum::body::to_bytes(err.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["reason"], "trust_evidence_busy");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rider_inbox_pages_2500_group_rows_ascending_without_skip() {
    let local = Local::new().await;
    let group_id = "catchup-group-2500".to_string();
    let rider = local.rider_with_groups(vec![group_id.clone()]).await;
    let store = Arc::clone(local.state.agent.history().unwrap().store());
    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();

    let mut expected_ids = Vec::with_capacity(2_500);
    for i in 0..2_500_u64 {
        let body = format!("group-msg-{i:04}");
        let rec = x0x::history::HistoryRecord {
            msg_id: x0x::history::HistoryRecord::compute_epoch_msg_id(
                &group_id,
                i,
                body.as_bytes(),
            ),
            scope: Scope::Group(group_id.clone()),
            author_agent: None,
            author_machine: None,
            author_pubkey: None,
            sent_at_ms: now_ms,
            seen_at_ms: now_ms,
            direction: x0x::history::Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload: body.into_bytes(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: x0x::history::Provenance::LocalAppDecrypt,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };
        store.insert(&rec).unwrap();
        let inserted = store.get_by_msg_id(rec.msg_id).unwrap().unwrap();
        expected_ids.push(row_id_u64(inserted.id));
    }

    let mut received_ids = Vec::with_capacity(2_500);
    let mut received_bodies = Vec::with_capacity(2_500);
    let mut page_count = 0usize;
    loop {
        page_count += 1;
        assert!(page_count <= 30, "pagination did not terminate");
        let page = local.inbox_page(&rider, None, Some(100)).await;
        assert_eq!(page["resync_required"], false, "{page}");
        let items = page["items"].as_array().unwrap();
        for item in items {
            received_ids.push(item["id"].as_u64().unwrap());
            let raw = BASE64.decode(item["body_b64"].as_str().unwrap()).unwrap();
            received_bodies.push(String::from_utf8(raw).unwrap());
        }
        let ack_target = items
            .iter()
            .filter_map(|it| it["id"].as_u64())
            .max()
            .unwrap_or_else(|| page["next_after_id"].as_u64().unwrap());
        if ack_target > 0 {
            local.ack_up_to(&rider, ack_target).await;
        }
        if !page["has_more"].as_bool().unwrap() {
            break;
        }
    }

    assert_eq!(received_ids, expected_ids);
    let expected_bodies: Vec<String> = (0..2_500_u64)
        .map(|i| format!("group-msg-{i:04}"))
        .collect();
    assert_eq!(received_bodies, expected_bodies);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rider_inbox_dm_only_pages_past_2000_unrelated_dms_without_skip() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let own = local.same_owner_daemon().await;
    let store = Arc::clone(local.state.agent.history().unwrap().store());
    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let own_machine_hex = hex::encode(own.machine.as_bytes());
    let sender_sub = AgentKeypair::generate().unwrap();
    let provenance = rider_provenance_for(
        &local.owner,
        &sender_sub,
        &own.hex(),
        &format!("dm:{}", rider.sub_hex),
        &[],
    );

    let insert_matching_dm = |tag: &str| {
        let env = RiderDmEnvelope {
            version: RIDER_DM_ENVELOPE_VERSION,
            content_type: RIDER_DM_CONTENT_TYPE.to_string(),
            target_sub_agent_id: rider.sub_hex.clone(),
            body: tag.to_string(),
            rider_provenance: provenance.clone(),
        };
        let payload = serde_json::to_vec(&env).unwrap();
        let rec = x0x::history::HistoryRecord {
            msg_id: x0x::history::HistoryRecord::compute_msg_id(None, &payload),
            scope: Scope::Dm(own.hex()),
            author_agent: Some(own.hex()),
            author_machine: Some(own_machine_hex.clone()),
            author_pubkey: None,
            sent_at_ms: now_ms,
            seen_at_ms: now_ms,
            direction: x0x::history::Direction::Inbound,
            content_type: "application/octet-stream".to_string(),
            payload,
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: x0x::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };
        store.insert(&rec).unwrap();
    };

    let mut expected_bodies = Vec::new();
    for i in 0..5 {
        let tag = format!("dm-early-{i:02}");
        insert_matching_dm(&tag);
        expected_bodies.push(tag);
    }

    let other_peer = "ab".repeat(32);
    for i in 0..2_050 {
        let payload = format!("unrelated-dm-{i:04}").into_bytes();
        let rec = x0x::history::HistoryRecord {
            msg_id: x0x::history::HistoryRecord::compute_msg_id(None, &payload),
            scope: Scope::Dm(other_peer.clone()),
            author_agent: Some(other_peer.clone()),
            author_machine: None,
            author_pubkey: None,
            sent_at_ms: now_ms,
            seen_at_ms: now_ms,
            direction: x0x::history::Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload,
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: x0x::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };
        store.insert(&rec).unwrap();
    }

    for i in 0..10 {
        let tag = format!("dm-late-{i:02}");
        insert_matching_dm(&tag);
        expected_bodies.push(tag);
    }

    let mut received_bodies = Vec::new();
    let mut received_ids = Vec::new();
    let mut saw_empty_budget_page = false;
    let mut page_count = 0usize;
    loop {
        page_count += 1;
        assert!(page_count <= 20, "DM pagination did not terminate");
        let page = local.inbox_page(&rider, None, Some(10)).await;
        let cursor = page["cursor"].as_u64().unwrap();
        let has_more = page["has_more"].as_bool().unwrap();
        let next_after_id = page["next_after_id"].as_u64().unwrap();
        let items = page["items"].as_array().unwrap();
        if items.is_empty() && has_more {
            assert!(
                next_after_id > cursor,
                "empty budget page must advance next_after_id ({next_after_id} > {cursor})"
            );
            saw_empty_budget_page = true;
            local.ack_up_to(&rider, next_after_id).await;
        } else {
            let mut max_id = 0u64;
            for item in items {
                let id = item["id"].as_u64().unwrap();
                max_id = max_id.max(id);
                received_ids.push(id);
                let raw = BASE64.decode(item["body_b64"].as_str().unwrap()).unwrap();
                received_bodies.push(String::from_utf8(raw).unwrap());
            }
            if max_id > 0 {
                local.ack_up_to(&rider, max_id).await;
            }
        }
        if !has_more {
            break;
        }
    }

    assert!(saw_empty_budget_page);
    assert_eq!(received_bodies, expected_bodies);
    assert!(received_ids.windows(2).all(|w| w[0] < w[1]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rider_inbox_dm_only_sets_resync_required_when_oldest_evicted() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let own = local.same_owner_daemon().await;
    let store = Arc::clone(local.state.agent.history().unwrap().store());
    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let own_machine_hex = hex::encode(own.machine.as_bytes());
    let sender_sub = AgentKeypair::generate().unwrap();
    let provenance = rider_provenance_for(
        &local.owner,
        &sender_sub,
        &own.hex(),
        &format!("dm:{}", rider.sub_hex),
        &[],
    );

    let insert_dm = |peer_scope: &str, body: &str| -> u64 {
        let env = RiderDmEnvelope {
            version: RIDER_DM_ENVELOPE_VERSION,
            content_type: RIDER_DM_CONTENT_TYPE.to_string(),
            target_sub_agent_id: rider.sub_hex.clone(),
            body: body.to_string(),
            rider_provenance: provenance.clone(),
        };
        let payload = serde_json::to_vec(&env).unwrap();
        let rec = x0x::history::HistoryRecord {
            msg_id: x0x::history::HistoryRecord::compute_msg_id(None, &payload),
            scope: Scope::Dm(peer_scope.to_string()),
            author_agent: Some(own.hex()),
            author_machine: Some(own_machine_hex.clone()),
            author_pubkey: None,
            sent_at_ms: now_ms,
            seen_at_ms: now_ms,
            direction: x0x::history::Direction::Inbound,
            content_type: "application/octet-stream".to_string(),
            payload,
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: x0x::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };
        store.insert(&rec).unwrap();
        row_id_u64(store.get_by_msg_id(rec.msg_id).unwrap().unwrap().id)
    };

    let peer_evict = "11".repeat(32);
    let peer_keep = own.hex();
    let id1 = insert_dm(&peer_evict, "evict-1");
    let _id2 = insert_dm(&peer_evict, "evict-2");
    let id3 = insert_dm(&peer_keep, "keep-3");

    let before = local.inbox_page(&rider, None, Some(100)).await;
    assert_eq!(before["resync_required"], false, "{before}");
    local.ack_up_to(&rider, id1).await;

    // Purge peer_evict so oldest retained DM becomes id3 > cursor + 1.
    assert_eq!(store.purge(&Scope::Dm(peer_evict)).unwrap(), 2);
    let after = local.inbox_page(&rider, None, Some(100)).await;
    assert_eq!(
        after["resync_required"], true,
        "oldest={id3}, cursor={id1}: {after}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rider_inbox_delivers_new_row_after_max_row_deleted_by_replace_or_remove() {
    let local = Local::new().await;
    let group_id = "g-rowid-guard".to_string();
    let rider = local.rider_with_groups(vec![group_id.clone()]).await;
    let store = Arc::clone(local.state.agent.history().unwrap().store());
    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();

    let mut r1 = x0x::history::HistoryRecord {
        msg_id: x0x::history::HistoryRecord::compute_epoch_msg_id(&group_id, 1, b"slot-v1"),
        scope: Scope::Group(group_id.clone()),
        author_agent: None,
        author_machine: None,
        author_pubkey: None,
        sent_at_ms: now_ms,
        seen_at_ms: now_ms,
        direction: x0x::history::Direction::Inbound,
        content_type: "text/plain".to_string(),
        payload: b"slot-v1".to_vec(),
        signed_artifact: None,
        signature: None,
        sig_context: None,
        provenance: x0x::history::Provenance::LocalAppDecrypt,
        replace_key: Some("slot:rider-max".to_string()),
        thread_root: None,
        thread_parent: None,
        ingress_sender_agent: None,
        logical_request_id: None,
    };
    store.insert(&r1).unwrap();
    let page1 = local.inbox_page(&rider, None, Some(100)).await;
    assert_eq!(bodies(page1["items"].as_array().unwrap()), vec!["slot-v1"]);
    let id1 = page1["items"][0]["id"].as_u64().unwrap();
    local.ack_up_to(&rider, id1).await;

    // Replace max row: new row must get id > id1 and be delivered.
    r1.msg_id = x0x::history::HistoryRecord::compute_epoch_msg_id(&group_id, 2, b"slot-v2");
    r1.sent_at_ms = now_ms + 1_000;
    r1.seen_at_ms = now_ms + 1_000;
    r1.payload = b"slot-v2".to_vec();
    store.insert(&r1).unwrap();
    let page2 = local.inbox_page(&rider, None, Some(100)).await;
    assert_eq!(bodies(page2["items"].as_array().unwrap()), vec!["slot-v2"]);
    let id2 = page2["items"][0]["id"].as_u64().unwrap();
    assert!(id2 > id1);
    local.ack_up_to(&rider, id2).await;

    // Insert queued outbound DM at max id, remove it, then insert a new group row.
    let req_id = [0x42_u8; 16];
    let dm_payload = b"queued-dm-to-remove".to_vec();
    let dm_rec = x0x::history::HistoryRecord {
        msg_id: x0x::history::HistoryRecord::compute_local_send_msg_id(&req_id, &dm_payload),
        scope: Scope::Dm("22".repeat(32)),
        author_agent: Some(local.hex()),
        author_machine: None,
        author_pubkey: None,
        sent_at_ms: now_ms + 2_000,
        seen_at_ms: now_ms + 2_000,
        direction: x0x::history::Direction::Outbound,
        content_type: "text/plain".to_string(),
        payload: dm_payload,
        signed_artifact: None,
        signature: None,
        sig_context: None,
        provenance: x0x::history::Provenance::LocalSend,
        replace_key: None,
        thread_root: None,
        thread_parent: None,
        ingress_sender_agent: None,
        logical_request_id: None,
    };
    store
        .insert_outbound_dm(&dm_rec, req_id, x0x::history::OutboundDmWrite::Queue)
        .unwrap();
    let dm_id = row_id_u64(store.get_by_msg_id(dm_rec.msg_id).unwrap().unwrap().id);
    assert!(dm_id > id2);
    assert_eq!(store.remove_outbound_dm(dm_rec.msg_id).unwrap(), 1);

    let r3 = x0x::history::HistoryRecord {
        msg_id: x0x::history::HistoryRecord::compute_epoch_msg_id(
            &group_id,
            3,
            b"after-removed-dm",
        ),
        scope: Scope::Group(group_id),
        author_agent: None,
        author_machine: None,
        author_pubkey: None,
        sent_at_ms: now_ms + 3_000,
        seen_at_ms: now_ms + 3_000,
        direction: x0x::history::Direction::Inbound,
        content_type: "text/plain".to_string(),
        payload: b"after-removed-dm".to_vec(),
        signed_artifact: None,
        signature: None,
        sig_context: None,
        provenance: x0x::history::Provenance::LocalAppDecrypt,
        replace_key: None,
        thread_root: None,
        thread_parent: None,
        ingress_sender_agent: None,
        logical_request_id: None,
    };
    store.insert(&r3).unwrap();
    let page3 = local.inbox_page(&rider, None, Some(100)).await;
    assert_eq!(
        bodies(page3["items"].as_array().unwrap()),
        vec!["after-removed-dm"]
    );
    let id3 = page3["items"][0]["id"].as_u64().unwrap();
    assert!(id3 > dm_id);
}
