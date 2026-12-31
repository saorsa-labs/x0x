#![allow(clippy::unwrap_used, clippy::expect_used)]
//! #2384: an identity announcement does not create a contact, and the
//! contacts that older daemons kept for announce-only agents can be removed.
//!
//! These tests cover the daemon side: the prune route, the one-time prune at
//! start, and the acts that make an agent a contact. `src/contacts.rs`
//! covers the store, and `src/lib.rs` the announce handler.

use super::*;
use crate::contacts::{Contact, ContactStore, MachineRecord};
use crate::identity::{AgentId, AgentKeypair, MachineId, MachineKeypair};
use crate::server::rider_auth::ActorContext;
use axum::body::Bytes;
use axum::extract::Extension;

const OWNER: ActorContext = ActorContext::Owner { durable: true };

struct Daemon {
    state: Arc<AppState>,
    dir: tempfile::TempDir,
}

impl Daemon {
    async fn new() -> Self {
        Self::with_history(x0x::history::HistoryConfig {
            enabled: true,
            ..x0x::history::HistoryConfig::default()
        })
        .await
    }

    async fn with_history(history: x0x::history::HistoryConfig) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(data_dir)
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key(AgentKeypair::generate().unwrap())
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_peer_cache_disabled()
                .with_contact_store_path(data_dir.join("contacts.json"))
                .with_history(x0x::history::HistoryConfig {
                    db_path: Some(data_dir.join("history.db")),
                    ..history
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
        Self { state, dir }
    }

    /// The contact that a daemon older than #2384 kept for an agent it had
    /// only heard announce itself.
    async fn announce_only_contact(&self) -> AgentId {
        let agent = agent_id();
        self.state
            .contacts
            .write()
            .await
            .add_machine(&agent, MachineRecord::new(machine_id(), None));
        agent
    }

    /// A direct message to `peer` in history, as a daemon older than #2384
    /// left it: no interaction record in the contact store.
    async fn dm_history_row(&self, peer: &AgentId) {
        let payload = b"an old message".to_vec();
        let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
        self.state
            .agent
            .history()
            .unwrap()
            .record_committed(x0x::history::HistoryRecord {
                msg_id: x0x::history::HistoryRecord::compute_msg_id(None, &payload),
                scope: x0x::history::Scope::Dm(hex::encode(peer.0)),
                author_agent: Some(hex::encode(self.state.agent.agent_id().0)),
                author_machine: None,
                author_pubkey: None,
                sent_at_ms: now_ms,
                seen_at_ms: now_ms,
                direction: x0x::history::Direction::Outbound,
                content_type: "text/plain".to_string(),
                payload,
                signed_artifact: None,
                signature: None,
                sig_context: None,
                provenance: x0x::history::Provenance::LocalSend,
                replace_key: None,
                thread_root: None,
                thread_parent: None,
                ingress_sender_agent: None,
                logical_request_id: None,
            })
            .await
            .unwrap();
    }

    /// What the daemon learned from an authenticated identity announcement
    /// of `agent` on `machine`.
    async fn discover(&self, agent: AgentId, machine: MachineId) {
        let mut seen = crate::discovered_agent_fixture(0, unix_now(), &[], None);
        seen.agent_id = agent;
        seen.machine_id = machine;
        self.state
            .agent
            .identity_discovery_cache()
            .write()
            .await
            .insert(agent, seen);
    }

    async fn prune(
        &self,
        actor: ActorContext,
        body: &'static str,
    ) -> (StatusCode, serde_json::Value) {
        let resp = prune_contacts(
            State(Arc::clone(&self.state)),
            Extension(actor),
            Bytes::from_static(body.as_bytes()),
        )
        .await;
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    async fn contact(&self, agent: &AgentId) -> Option<Contact> {
        self.state.contacts.read().await.get(agent).cloned()
    }

    async fn contact_count(&self) -> usize {
        self.state.contacts.read().await.len()
    }
}

fn agent_id() -> AgentId {
    AgentKeypair::generate().unwrap().agent_id()
}

fn machine_id() -> MachineId {
    MachineKeypair::generate().unwrap().machine_id()
}

fn unix_now() -> u64 {
    x0x::dm::now_unix_ms() / 1_000
}

fn prune_body(
    candidates: usize,
    removed: usize,
    remaining: usize,
    dry_run: bool,
) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "candidates": candidates,
        "removed": removed,
        "remaining": remaining,
        "dry_run": dry_run,
    })
}

#[tokio::test]
async fn contacts_prune_lists_then_removes_announce_only_contacts() {
    let daemon = Daemon::new().await;
    let mut stale = Vec::new();
    for _ in 0..5 {
        stale.push(daemon.announce_only_contact().await);
    }
    let messaged_before_upgrade = daemon.announce_only_contact().await;
    daemon.dm_history_row(&messaged_before_upgrade).await;
    let messaged = daemon.announce_only_contact().await;
    note_dm_interaction(&daemon.state, messaged).await;
    let trusted = daemon.announce_only_contact().await;
    let labelled = agent_id();
    {
        let mut store = daemon.state.contacts.write().await;
        store.set_trust(&trusted, TrustLevel::Trusted);
        store.add(Contact {
            agent_id: labelled,
            trust_level: TrustLevel::Unknown,
            label: Some("Ben's studio".to_string()),
            added_at: unix_now(),
            last_seen: None,
            identity_type: IdentityType::default(),
            machines: Vec::new(),
            dm_capabilities: None,
        });
    }
    assert_eq!(daemon.contact_count().await, 9);

    for dry_run_body in ["", "{}", r#"{"dry_run":true}"#] {
        assert_eq!(
            daemon.prune(OWNER, dry_run_body).await,
            (StatusCode::OK, prune_body(5, 0, 9, true)),
            "body {dry_run_body:?} is a dry run"
        );
    }
    assert_eq!(daemon.contact_count().await, 9, "a dry run removes nothing");

    assert_eq!(
        daemon
            .prune(OWNER, r#"{"dry_run":false,"older_than_secs":3600}"#)
            .await,
        (StatusCode::OK, prune_body(0, 0, 9, false)),
        "every contact is younger than an hour"
    );

    assert_eq!(
        daemon.prune(OWNER, r#"{"dry_run":false}"#).await,
        (StatusCode::OK, prune_body(5, 5, 4, false))
    );
    for agent in &stale {
        assert!(daemon.contact(agent).await.is_none());
    }
    for agent in [messaged_before_upgrade, messaged, trusted, labelled] {
        assert!(daemon.contact(&agent).await.is_some());
    }
    assert_eq!(
        daemon.prune(OWNER, r#"{"dry_run":false}"#).await,
        (StatusCode::OK, prune_body(0, 0, 4, false)),
        "a second run finds nothing"
    );

    let reloaded = ContactStore::new(daemon.dir.path().join("contacts.json"));
    assert_eq!(reloaded.len(), 4, "the removal is on disk");
}

/// #1659: the DM inbox refuses an unattested message from an agent that it
/// can link to a revoked machine. After a restart the contact's machine
/// record can be the only link, so neither prune removes that contact.
#[tokio::test]
async fn a_contact_with_a_revoked_machine_is_not_pruned() {
    let daemon = Daemon::new().await;
    let stale = daemon.announce_only_contact().await;
    let revoked_machine = MachineKeypair::generate().unwrap();
    let linked = agent_id();
    {
        let mut store = daemon.state.contacts.write().await;
        store.add_machine(&linked, MachineRecord::new(machine_id(), None));
        store.add_machine(
            &linked,
            MachineRecord::new(revoked_machine.machine_id(), None),
        );
    }
    let revocation = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Machine(revoked_machine.machine_id()),
        revoked_machine.public_key(),
        revoked_machine.secret_key(),
        unix_now(),
        Some("lost device".to_string()),
    )
    .unwrap();
    daemon
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(revocation, None)
        .unwrap();

    assert_eq!(
        daemon.prune(OWNER, "").await,
        (StatusCode::OK, prune_body(1, 0, 2, true)),
        "only the contact with no revoked machine is a candidate"
    );
    prune_announce_contacts_once(&daemon.state).await;
    assert!(daemon.contact(&stale).await.is_none());
    assert_eq!(daemon.contact(&linked).await.unwrap().machines.len(), 2);
    assert_eq!(
        daemon.prune(OWNER, r#"{"dry_run":false}"#).await,
        (StatusCode::OK, prune_body(0, 0, 1, false))
    );
}

#[tokio::test]
async fn contacts_prune_is_for_the_durable_owner_and_checks_its_body() {
    let daemon = Daemon::new().await;
    daemon.announce_only_contact().await;

    let (status, body) = daemon
        .prune(
            ActorContext::Owner { durable: false },
            r#"{"dry_run":false}"#,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(crate::server::auth::requires_durable_owner(
        &axum::http::Method::POST,
        "/contacts/prune"
    ));
    assert!(!crate::server::rider_auth::rider_route_allowed(
        &axum::http::Method::POST,
        "/contacts/prune",
        &[
            "inbox:read".to_string(),
            "dm:send".to_string(),
            "tasks:write".to_string()
        ],
    ));

    for bad in [
        "{",
        r#"{"dry_run":"no"}"#,
        r#"{"apply":true}"#,
        r#"{"older_than_secs":-1}"#,
    ] {
        let (status, body) = daemon.prune(OWNER, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    assert_eq!(daemon.contact_count().await, 1);
}

#[tokio::test]
async fn first_start_removes_announce_only_contacts_once() {
    let daemon = Daemon::new().await;
    let mut stale = Vec::new();
    for _ in 0..4 {
        stale.push(daemon.announce_only_contact().await);
    }
    let messaged_before_upgrade = daemon.announce_only_contact().await;
    daemon.dm_history_row(&messaged_before_upgrade).await;
    let known = daemon.announce_only_contact().await;
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&known, TrustLevel::Known);

    prune_announce_contacts_once(&daemon.state).await;

    for agent in &stale {
        assert!(daemon.contact(agent).await.is_none());
    }
    assert!(daemon.contact(&messaged_before_upgrade).await.is_some());
    assert_eq!(
        daemon.contact(&known).await.unwrap().machines.len(),
        1,
        "a kept contact keeps its machine records"
    );
    assert!(daemon.state.contacts.read().await.announce_prune_done());

    let later = daemon.announce_only_contact().await;
    prune_announce_contacts_once(&daemon.state).await;
    assert!(
        daemon.contact(&later).await.is_some(),
        "the automatic removal runs once"
    );

    let reloaded = ContactStore::new(daemon.dir.path().join("contacts.json"));
    assert!(reloaded.announce_prune_done());
    assert_eq!(reloaded.len(), 3);
}

/// With no direct-message history the daemon cannot tell which `Unknown`
/// contacts it messaged. The automatic removal then leaves them all, and
/// stays due. The owner's own call still works.
#[tokio::test]
async fn first_start_removes_nothing_without_dm_history() {
    let no_history = Daemon::with_history(x0x::history::HistoryConfig::default()).await;
    assert!(no_history.state.agent.history().is_none());
    let no_dm_rows = Daemon::with_history(x0x::history::HistoryConfig {
        enabled: true,
        dm_recording: x0x::history::DmRecording::Ephemeral,
        ..x0x::history::HistoryConfig::default()
    })
    .await;
    assert!(no_dm_rows.state.agent.history().is_some());

    for daemon in [no_history, no_dm_rows] {
        let stale = daemon.announce_only_contact().await;

        prune_announce_contacts_once(&daemon.state).await;

        assert!(daemon.contact(&stale).await.is_some());
        assert!(!daemon.state.contacts.read().await.announce_prune_done());
        assert_eq!(
            daemon.prune(OWNER, r#"{"dry_run":false}"#).await,
            (StatusCode::OK, prune_body(1, 1, 0, false))
        );
    }
}

#[tokio::test]
async fn a_trust_change_makes_a_discovered_agent_a_contact_with_its_machine() {
    let daemon = Daemon::new().await;
    let cases: [(&str, TrustLevel); 4] = [
        ("add", TrustLevel::Known),
        ("trust", TrustLevel::Trusted),
        ("update", TrustLevel::Blocked),
        ("revoke", TrustLevel::Blocked),
    ];
    for (route, expected_trust) in cases {
        let (agent, machine) = (agent_id(), machine_id());
        daemon.discover(agent, machine).await;
        assert!(
            daemon.contact(&agent).await.is_none(),
            "{route}: discovery alone makes no contact"
        );
        let agent_hex = hex::encode(agent.0);
        let state = State(Arc::clone(&daemon.state));
        let response = match route {
            "add" => {
                let req = serde_json::from_value(serde_json::json!({ "agent_id": agent_hex }));
                add_contact(state, Some(Extension(OWNER)), Json(req.unwrap()))
                    .await
                    .into_response()
            }
            "trust" => {
                let req = serde_json::from_value(
                    serde_json::json!({ "agent_id": agent_hex, "level": "trusted" }),
                );
                quick_trust(state, Some(Extension(OWNER)), Json(req.unwrap()))
                    .await
                    .into_response()
            }
            "update" => {
                let req = serde_json::from_value(serde_json::json!({ "trust_level": "blocked" }));
                update_contact(
                    state,
                    Some(Extension(OWNER)),
                    Path(agent_hex),
                    Json(req.unwrap()),
                )
                .await
                .into_response()
            }
            _ => {
                let req = serde_json::from_value(serde_json::json!({ "reason": "lost device" }));
                revoke_contact(state, Path(agent_hex), Json(req.unwrap()))
                    .await
                    .into_response()
            }
        };
        assert!(response.status().is_success(), "{route}");

        let contact = daemon.contact(&agent).await.unwrap();
        assert_eq!(contact.trust_level, expected_trust, "{route}");
        let machines: Vec<MachineId> = contact.machines.iter().map(|m| m.machine_id).collect();
        assert_eq!(machines, vec![machine], "{route}: the discovered machine");
    }

    let undiscovered = agent_id();
    let req = serde_json::from_value(
        serde_json::json!({ "agent_id": hex::encode(undiscovered.0), "level": "known" }),
    );
    let response = quick_trust(
        State(Arc::clone(&daemon.state)),
        Some(Extension(OWNER)),
        Json(req.unwrap()),
    )
    .await
    .into_response();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(daemon
        .contact(&undiscovered)
        .await
        .unwrap()
        .machines
        .is_empty());
}

#[tokio::test]
async fn pinning_a_discovered_machine_makes_the_contact() {
    let daemon = Daemon::new().await;
    let (agent, machine, other_machine) = (agent_id(), machine_id(), machine_id());
    daemon.discover(agent, machine).await;
    let pin = |machine: MachineId| {
        let state = Arc::clone(&daemon.state);
        async move {
            let resp = super::super::machines::pin_machine(
                State(state),
                Path((hex::encode(agent.0), hex::encode(machine.0))),
            )
            .await
            .into_response();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["pinned"]
                .as_bool()
                .unwrap()
        }
    };

    assert!(
        !pin(other_machine).await,
        "the agent was not seen on that machine"
    );
    assert!(daemon.contact(&agent).await.is_none());

    assert!(pin(machine).await);
    let contact = daemon.contact(&agent).await.unwrap();
    assert_eq!(contact.identity_type, IdentityType::Pinned);
    assert_eq!(contact.trust_level, TrustLevel::Unknown);
    assert!(contact
        .machines
        .iter()
        .any(|m| m.machine_id == machine && m.pinned));
    assert!(daemon
        .state
        .contacts
        .read()
        .await
        .prune_candidates(None)
        .is_empty());
}

#[tokio::test]
async fn a_direct_message_makes_an_unknown_contact_that_the_prune_keeps() {
    let daemon = Daemon::new().await;
    let (peer, machine) = (agent_id(), machine_id());
    daemon.discover(peer, machine).await;

    note_dm_interaction(&daemon.state, peer).await;
    note_dm_interaction(&daemon.state, peer).await;

    let contact = daemon.contact(&peer).await.unwrap();
    assert_eq!(contact.trust_level, TrustLevel::Unknown);
    assert_eq!(contact.identity_type, IdentityType::Anonymous);
    assert_eq!(contact.machines.len(), 1);
    assert_eq!(
        daemon.prune(OWNER, r#"{"dry_run":false}"#).await,
        (StatusCode::OK, prune_body(0, 0, 1, false))
    );

    note_dm_interaction(&daemon.state, daemon.state.agent.agent_id()).await;
    assert_eq!(
        daemon.contact_count().await,
        1,
        "the daemon's own agent is never a contact"
    );
}

/// The owner accepts a queued direct message and does not trust its
/// sender. The sender becomes an `Unknown` contact that the prune keeps. The
/// queued request alone made no contact.
#[tokio::test]
async fn an_accepted_request_makes_the_sender_a_contact() {
    let daemon = Daemon::new().await;
    let sender = AgentKeypair::generate().unwrap();
    let now_ms = x0x::dm::now_unix_ms();
    let queued = daemon
        .state
        .dm_requests
        .enqueue(
            x0x::dm_requests::NewDmRequest {
                request_id: [0x84; 16],
                sender_agent_id: hex::encode(sender.agent_id().0),
                sender_machine_id: hex::encode(machine_id().0),
                sender_user_id: hex::encode([0x66; 32]),
                origin_authenticated: true,
                sender_pubkey: sender.public_key().as_bytes().to_vec(),
                payload: b"may I talk to you?".to_vec(),
                content_type: "text/plain".to_string(),
                received_at_ms: now_ms,
                protocol_version: 2,
            },
            now_ms,
        )
        .unwrap();
    let x0x::dm_requests::EnqueueOutcome::Inserted(request) = queued else {
        panic!("the request was not queued");
    };
    assert!(
        daemon.contact(&sender.agent_id()).await.is_none(),
        "a queued request makes no contact"
    );

    let response = super::super::direct::direct_requests_accept(
        State(Arc::clone(&daemon.state)),
        Extension(OWNER),
        Path(request),
        Bytes::from_static(br#"{"trust_sender":false}"#),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let contact = daemon.contact(&sender.agent_id()).await.unwrap();
    assert_eq!(contact.trust_level, TrustLevel::Unknown);
    assert!(daemon
        .state
        .contacts
        .read()
        .await
        .has_interaction(&sender.agent_id()));
    assert_eq!(
        daemon.prune(OWNER, r#"{"dry_run":false}"#).await,
        (StatusCode::OK, prune_body(0, 0, 1, false))
    );
}

#[tokio::test]
async fn a_queued_direct_send_makes_the_recipient_a_contact_and_a_refused_one_does_not() {
    let daemon = Daemon::new().await;
    let send = |agent: AgentId, extra: serde_json::Value| {
        let state = Arc::clone(&daemon.state);
        async move {
            let mut body = serde_json::json!({
                "agent_id": hex::encode(agent.0),
                "payload": "aGVsbG8=",
            });
            for (key, value) in extra.as_object().unwrap() {
                body[key] = value.clone();
            }
            super::super::direct::direct_send(
                State(state),
                Extension(OWNER),
                Json(serde_json::from_value(body).unwrap()),
            )
            .await
            .into_response()
            .status()
        }
    };

    let queued_peer = agent_id();
    let status = send(
        queued_peer,
        serde_json::json!({
            "logical_id": "order-2384",
            "deliver_until_ms": x0x::dm::now_unix_ms() + 60_000,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let contact = daemon.contact(&queued_peer).await.unwrap();
    assert_eq!(contact.trust_level, TrustLevel::Unknown);
    assert!(daemon
        .state
        .contacts
        .read()
        .await
        .has_interaction(&queued_peer));

    let refused_peer = agent_id();
    let status = send(
        refused_peer,
        serde_json::json!({ "deliver_until_ms": x0x::dm::now_unix_ms() + 60_000 }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "no logical_id");
    assert!(daemon.contact(&refused_peer).await.is_none());
}

fn enqueue_queued_dm(
    daemon: &Daemon,
    sender: &AgentKeypair,
    machine: MachineId,
    request_id: [u8; 16],
    payload: &[u8],
    received_at_ms: u64,
) -> String {
    let outcome = daemon
        .state
        .dm_requests
        .enqueue(
            x0x::dm_requests::NewDmRequest {
                request_id,
                sender_agent_id: hex::encode(sender.agent_id().0),
                sender_machine_id: hex::encode(machine.0),
                sender_user_id: hex::encode([0x66; 32]),
                origin_authenticated: true,
                sender_pubkey: sender.public_key().as_bytes().to_vec(),
                payload: payload.to_vec(),
                content_type: "text/plain".to_string(),
                received_at_ms,
                protocol_version: 2,
            },
            received_at_ms,
        )
        .expect("enqueue");
    let x0x::dm_requests::EnqueueOutcome::Inserted(id) = outcome else {
        panic!("expected Inserted, got {outcome:?}");
    };
    id
}

async fn api_json(
    router: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    let body = match body {
        Some(json) => {
            builder = builder.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&json).unwrap())
        }
        None => Body::empty(),
    };
    let resp = router
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn mint_session_token(router: &axum::Router) -> String {
    let (status, body) = api_json(router, "POST", "/auth/session", "test-token", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["session_token"].as_str().unwrap().to_string()
}

fn parse_sse_direct_messages(raw: &str) -> Vec<serde_json::Value> {
    raw.split("\n\n")
        .filter_map(|block| {
            let mut is_dm = false;
            let mut data = None;
            for line in block.lines() {
                if line == "event: direct_message" {
                    is_dm = true;
                } else if let Some(rest) = line.strip_prefix("data: ") {
                    data = Some(rest);
                }
            }
            if is_dm {
                data.map(|d| serde_json::from_str(d).unwrap())
            } else {
                None
            }
        })
        .collect()
}

#[tokio::test]
async fn quick_trust_owner_releases_queued_dms_to_direct_events_and_session_does_not() {
    use axum::body::Body;
    use axum::http::Request;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;
    use futures::StreamExt as _;
    use tower::ServiceExt as _;

    let daemon = Daemon::new().await;
    let router = crate::server::build_api_router(&daemon.state);
    let now_ms = x0x::dm::now_unix_ms();

    let sender_a = AgentKeypair::generate().unwrap();
    let sender_a_hex = hex::encode(sender_a.agent_id().0);
    let sender_other = AgentKeypair::generate().unwrap();
    let sender_other_hex = hex::encode(sender_other.agent_id().0);

    enqueue_queued_dm(
        &daemon,
        &sender_a,
        machine_id(),
        [0x01; 16],
        b"first queued dm",
        now_ms,
    );
    enqueue_queued_dm(
        &daemon,
        &sender_a,
        machine_id(),
        [0x02; 16],
        b"second queued dm",
        now_ms + 10,
    );
    enqueue_queued_dm(
        &daemon,
        &sender_other,
        machine_id(),
        [0x03; 16],
        b"other sender dm",
        now_ms + 20,
    );

    let sse_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/direct/events")
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_stream = sse_resp.into_body().into_data_stream();

    let (status, trust_body) = api_json(
        &router,
        "POST",
        "/contacts/trust",
        "test-token",
        Some(serde_json::json!({
            "agent_id": sender_a_hex,
            "level": "trusted",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{trust_body}");
    assert_eq!(
        trust_body,
        serde_json::json!({ "ok": true, "released_queued_dms": 2 })
    );

    let (req_status, req_body) = api_json(
        &router,
        "GET",
        &format!("/direct/requests?sender_agent_id={sender_a_hex}"),
        "test-token",
        None,
    )
    .await;
    assert_eq!(req_status, StatusCode::OK);
    assert_eq!(req_body["count"], 0);
    assert_eq!(req_body["requests"].as_array().unwrap().len(), 0);

    let (all_status, all_body) =
        api_json(&router, "GET", "/direct/requests", "test-token", None).await;
    assert_eq!(all_status, StatusCode::OK);
    assert_eq!(all_body["count"], 1);
    assert_eq!(all_body["requests"][0]["sender_agent_id"], sender_other_hex);

    let mut sse_raw = String::new();
    let mut events = Vec::new();
    while events.len() < 2 {
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), sse_stream.next())
            .await
            .expect("timed out waiting for released /direct/events")
            .expect("SSE stream ended")
            .expect("SSE chunk");
        sse_raw.push_str(&String::from_utf8_lossy(&chunk));
        events = parse_sse_direct_messages(&sse_raw);
    }
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["sender"], sender_a_hex);
    assert_eq!(events[0]["trust_decision"], "accept");
    assert_eq!(
        BASE64
            .decode(events[0]["payload"].as_str().unwrap())
            .unwrap(),
        b"first queued dm"
    );
    assert_eq!(events[1]["sender"], sender_a_hex);
    assert_eq!(events[1]["trust_decision"], "accept");
    assert_eq!(
        BASE64
            .decode(events[1]["payload"].as_str().unwrap())
            .unwrap(),
        b"second queued dm"
    );

    let history_rows = daemon
        .state
        .agent
        .history()
        .unwrap()
        .store()
        .query(&x0x::history::HistoryQuery {
            scope: Some(x0x::history::Scope::Dm(sender_a_hex.clone())),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(history_rows.len(), 2);

    // Session token updates trust but does NOT drain queued DMs.
    let session_token = mint_session_token(&router).await;
    let sender_b = AgentKeypair::generate().unwrap();
    let sender_b_hex = hex::encode(sender_b.agent_id().0);
    enqueue_queued_dm(
        &daemon,
        &sender_b,
        machine_id(),
        [0x04; 16],
        b"session first",
        now_ms + 30,
    );
    enqueue_queued_dm(
        &daemon,
        &sender_b,
        machine_id(),
        [0x05; 16],
        b"session second",
        now_ms + 40,
    );

    let mut live_rx = daemon.state.agent.subscribe_direct();
    let (s_status, s_body) = api_json(
        &router,
        "POST",
        "/contacts/trust",
        &session_token,
        Some(serde_json::json!({
            "agent_id": sender_b_hex,
            "level": "trusted",
        })),
    )
    .await;
    assert_eq!(s_status, StatusCode::OK, "{s_body}");
    assert_eq!(s_body, serde_json::json!({ "ok": true }));
    assert!(s_body.get("released_queued_dms").is_none());
    assert_eq!(
        daemon
            .contact(&sender_b.agent_id())
            .await
            .unwrap()
            .trust_level,
        TrustLevel::Trusted
    );
    assert!(live_rx.try_recv().is_none());

    let (b_list_status, b_list_body) = api_json(
        &router,
        "GET",
        &format!("/direct/requests?sender_agent_id={sender_b_hex}"),
        "test-token",
        None,
    )
    .await;
    assert_eq!(b_list_status, StatusCode::OK);
    assert_eq!(b_list_body["count"], 2);
    assert!(daemon
        .state
        .agent
        .history()
        .unwrap()
        .store()
        .query(&x0x::history::HistoryQuery {
            scope: Some(x0x::history::Scope::Dm(sender_b_hex.clone())),
            ..Default::default()
        })
        .unwrap()
        .is_empty());

    // Durable owner re-trusting sender_b now drains its 2 queued DMs.
    let (owner_b_status, owner_b_body) = api_json(
        &router,
        "POST",
        "/contacts/trust",
        "test-token",
        Some(serde_json::json!({
            "agent_id": sender_b_hex,
            "level": "trusted",
        })),
    )
    .await;
    assert_eq!(owner_b_status, StatusCode::OK, "{owner_b_body}");
    assert_eq!(
        owner_b_body,
        serde_json::json!({ "ok": true, "released_queued_dms": 2 })
    );
    let (_, b_after) = api_json(
        &router,
        "GET",
        &format!("/direct/requests?sender_agent_id={sender_b_hex}"),
        "test-token",
        None,
    )
    .await;
    assert_eq!(b_after["count"], 0);
    assert_eq!(live_rx.try_recv().unwrap().payload, b"session first");
    assert_eq!(live_rx.try_recv().unwrap().payload, b"session second");
    assert!(live_rx.try_recv().is_none());

    // Trusting a sender with 0 queued DMs omits released_queued_dms.
    let empty_sender = hex::encode(agent_id().0);
    let (empty_status, empty_body) = api_json(
        &router,
        "POST",
        "/contacts/trust",
        "test-token",
        Some(serde_json::json!({
            "agent_id": empty_sender,
            "level": "trusted",
        })),
    )
    .await;
    assert_eq!(empty_status, StatusCode::OK);
    assert_eq!(empty_body, serde_json::json!({ "ok": true }));
    assert!(empty_body.get("released_queued_dms").is_none());
}

#[tokio::test]
async fn add_contact_update_contact_and_card_import_release_queued_dms_for_owner_only() {
    let daemon = Daemon::new().await;
    let router = crate::server::build_api_router(&daemon.state);
    let session_token = mint_session_token(&router).await;
    let now_ms = x0x::dm::now_unix_ms();
    let mut live_rx = daemon.state.agent.subscribe_direct();

    // 1. POST /contacts with trust_level="trusted": session keeps queue, owner drains.
    let add_sender = AgentKeypair::generate().unwrap();
    let add_hex = hex::encode(add_sender.agent_id().0);
    enqueue_queued_dm(
        &daemon,
        &add_sender,
        machine_id(),
        [0x11; 16],
        b"add-1",
        now_ms,
    );
    enqueue_queued_dm(
        &daemon,
        &add_sender,
        machine_id(),
        [0x12; 16],
        b"add-2",
        now_ms + 1,
    );

    let (status, body) = api_json(
        &router,
        "POST",
        "/contacts",
        &session_token,
        Some(serde_json::json!({
            "agent_id": add_hex,
            "trust_level": "trusted",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body.get("released_queued_dms").is_none());
    assert!(live_rx.try_recv().is_none());

    let (status, body) = api_json(
        &router,
        "POST",
        "/contacts",
        "test-token",
        Some(serde_json::json!({
            "agent_id": add_hex,
            "trust_level": "trusted",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["released_queued_dms"], 2);
    assert_eq!(live_rx.try_recv().unwrap().payload, b"add-1");
    assert_eq!(live_rx.try_recv().unwrap().payload, b"add-2");
    assert!(live_rx.try_recv().is_none());

    // POST /contacts with trust_level="known" does not drain.
    let known_sender = AgentKeypair::generate().unwrap();
    let known_hex = hex::encode(known_sender.agent_id().0);
    enqueue_queued_dm(
        &daemon,
        &known_sender,
        machine_id(),
        [0x13; 16],
        b"stay-queued",
        now_ms + 2,
    );
    let (status, body) = api_json(
        &router,
        "POST",
        "/contacts",
        "test-token",
        Some(serde_json::json!({
            "agent_id": known_hex,
            "trust_level": "known",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body.get("released_queued_dms").is_none());
    assert!(live_rx.try_recv().is_none());

    // 2. PATCH /contacts/:agent_id: identity_type-only leaves queue, session leaves queue, owner drains.
    let patch_sender = AgentKeypair::generate().unwrap();
    let patch_hex = hex::encode(patch_sender.agent_id().0);
    enqueue_queued_dm(
        &daemon,
        &patch_sender,
        machine_id(),
        [0x21; 16],
        b"patch-1",
        now_ms + 3,
    );
    enqueue_queued_dm(
        &daemon,
        &patch_sender,
        machine_id(),
        [0x22; 16],
        b"patch-2",
        now_ms + 4,
    );

    let (status, body) = api_json(
        &router,
        "PATCH",
        &format!("/contacts/{patch_hex}"),
        "test-token",
        Some(serde_json::json!({ "identity_type": "pinned" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("released_queued_dms").is_none());

    let (status, body) = api_json(
        &router,
        "PATCH",
        &format!("/contacts/{patch_hex}"),
        &session_token,
        Some(serde_json::json!({ "trust_level": "trusted" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("released_queued_dms").is_none());
    assert!(live_rx.try_recv().is_none());

    let (status, body) = api_json(
        &router,
        "PATCH",
        &format!("/contacts/{patch_hex}"),
        "test-token",
        Some(serde_json::json!({ "trust_level": "trusted" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["released_queued_dms"], 2);
    assert_eq!(live_rx.try_recv().unwrap().payload, b"patch-1");
    assert_eq!(live_rx.try_recv().unwrap().payload, b"patch-2");
    assert!(live_rx.try_recv().is_none());

    // 3. POST /agent/card/import: session keeps queue, owner drains, blocked ignores trust and keeps queue.
    let card_sender = AgentKeypair::generate().unwrap();
    let card_machine = machine_id();
    let mut card = crate::groups::card::AgentCard::new(
        "CardSender".to_string(),
        &card_sender.agent_id(),
        &hex::encode(card_machine.0),
    );
    card.sign(&card_sender).unwrap();
    enqueue_queued_dm(
        &daemon,
        &card_sender,
        card_machine,
        [0x31; 16],
        b"card-1",
        now_ms + 5,
    );

    let (status, body) = api_json(
        &router,
        "POST",
        "/agent/card/import",
        &session_token,
        Some(serde_json::json!({
            "card": card.to_link(),
            "trust_level": "trusted",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("released_queued_dms").is_none());
    assert!(live_rx.try_recv().is_none());

    let (status, body) = api_json(
        &router,
        "POST",
        "/agent/card/import",
        "test-token",
        Some(serde_json::json!({
            "card": card.to_link(),
            "trust_level": "trusted",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["released_queued_dms"], 1);
    assert_eq!(live_rx.try_recv().unwrap().payload, b"card-1");
    assert!(live_rx.try_recv().is_none());

    let blocked_sender = AgentKeypair::generate().unwrap();
    let blocked_machine = machine_id();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&blocked_sender.agent_id(), TrustLevel::Blocked);
    let mut blocked_card = crate::groups::card::AgentCard::new(
        "Blocked".to_string(),
        &blocked_sender.agent_id(),
        &hex::encode(blocked_machine.0),
    );
    blocked_card.sign(&blocked_sender).unwrap();
    enqueue_queued_dm(
        &daemon,
        &blocked_sender,
        blocked_machine,
        [0x32; 16],
        b"blocked-card-dm",
        now_ms + 6,
    );
    let (status, body) = api_json(
        &router,
        "POST",
        "/agent/card/import",
        "test-token",
        Some(serde_json::json!({
            "card": blocked_card.to_link(),
            "trust_level": "trusted",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["trust_level"], "Blocked");
    assert_eq!(body["trust_change_ignored"], true);
    assert!(body.get("released_queued_dms").is_none());
    assert!(live_rx.try_recv().is_none());
}

#[tokio::test]
async fn revoked_sender_or_machine_does_not_release_on_trust() {
    let daemon = Daemon::new().await;
    let router = crate::server::build_api_router(&daemon.state);
    let now_ms = x0x::dm::now_unix_ms();
    let mut live_rx = daemon.state.agent.subscribe_direct();

    // 1. Revoked sender cannot be un-blocked or have queued DMs released.
    let revoked_sender = AgentKeypair::generate().unwrap();
    let revoked_hex = hex::encode(revoked_sender.agent_id().0);
    daemon
        .state
        .contacts
        .write()
        .await
        .revoke(&revoked_sender.agent_id(), "compromised");
    enqueue_queued_dm(
        &daemon,
        &revoked_sender,
        machine_id(),
        [0x41; 16],
        b"revoked-sender-dm",
        now_ms,
    );

    let (status, body) = api_json(
        &router,
        "POST",
        "/contacts/trust",
        "test-token",
        Some(serde_json::json!({
            "agent_id": revoked_hex,
            "level": "trusted",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("released_queued_dms").is_none());
    assert_eq!(
        daemon
            .contact(&revoked_sender.agent_id())
            .await
            .unwrap()
            .trust_level,
        TrustLevel::Blocked
    );
    assert!(live_rx.try_recv().is_none());

    let (_, list_body) = api_json(
        &router,
        "GET",
        &format!("/direct/requests?sender_agent_id={revoked_hex}"),
        "test-token",
        None,
    )
    .await;
    assert_eq!(list_body["count"], 1);

    // 2. Non-revoked sender with one DM from a revoked machine and one from a clean machine:
    //    only the clean DM is released; the revoked-machine DM stays queued.
    let mixed_sender = AgentKeypair::generate().unwrap();
    let mixed_hex = hex::encode(mixed_sender.agent_id().0);
    let revoked_machine_kp = MachineKeypair::generate().unwrap();
    let clean_machine = machine_id();

    let revocation = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Machine(revoked_machine_kp.machine_id()),
        revoked_machine_kp.public_key(),
        revoked_machine_kp.secret_key(),
        unix_now(),
        Some("lost laptop".to_string()),
    )
    .unwrap();
    daemon
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(revocation, None)
        .unwrap();

    enqueue_queued_dm(
        &daemon,
        &mixed_sender,
        revoked_machine_kp.machine_id(),
        [0x51; 16],
        b"from-revoked-machine",
        now_ms + 10,
    );
    enqueue_queued_dm(
        &daemon,
        &mixed_sender,
        clean_machine,
        [0x52; 16],
        b"from-clean-machine",
        now_ms + 20,
    );

    let (status, body) = api_json(
        &router,
        "POST",
        "/contacts/trust",
        "test-token",
        Some(serde_json::json!({
            "agent_id": mixed_hex,
            "level": "trusted",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["released_queued_dms"], 1);
    assert_eq!(live_rx.try_recv().unwrap().payload, b"from-clean-machine");
    assert!(live_rx.try_recv().is_none());

    let (_, remaining) = api_json(
        &router,
        "GET",
        &format!("/direct/requests?sender_agent_id={mixed_hex}"),
        "test-token",
        None,
    )
    .await;
    assert_eq!(remaining["count"], 1);
    assert_eq!(
        remaining["requests"][0]["sender_machine_id"],
        hex::encode(revoked_machine_kp.machine_id().0)
    );
}

/// #2877: neither daemon needs a `user.key`, and the peer need not have
/// written first.
#[tokio::test]
async fn dm_allow_routes_work_without_a_user_key() {
    let daemon = Daemon::new().await;
    assert!(daemon.state.agent.user_id().is_none());
    let router = crate::server::build_api_router(&daemon.state);
    let peer = AgentKeypair::generate().unwrap();
    let machine = machine_id();
    let uri = format!("/contacts/{}/dm-allow", hex::encode(peer.agent_id().0));

    let session = mint_session_token(&router).await;
    for method in ["POST", "DELETE"] {
        let (status, body) = api_json(&router, method, &uri, &session, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method}: {body}");
    }
    assert!(daemon.contact(&peer.agent_id()).await.is_none());

    let (status, body) = api_json(&router, "POST", &uri, "test-token", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["dm_allowed"], true);
    assert_eq!(body["dm_standing"], "dm_allow");
    assert!(body["owner_user_id"].is_null());

    let admitted = daemon
        .state
        .agent
        .dm_allow_decision(&peer.agent_id(), &machine, true)
        .await;
    assert_eq!(admitted, (TrustDecision::Accept, false));

    let (_, list) = api_json(&router, "GET", "/contacts", "test-token", None).await;
    let entry = &list["contacts"][0];
    assert_eq!(entry["trust_level"], "unknown");
    assert_eq!(entry["dm_allowed"], true);
    assert_eq!(entry["dm_standing"], "dm_allow");

    let (status, body) = api_json(&router, "DELETE", &uri, "test-token", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["removed"], true);
    assert_eq!(body["dm_standing"], "none");
    let refused = daemon
        .state
        .agent
        .dm_allow_decision(&peer.agent_id(), &machine, true)
        .await;
    assert_eq!(refused, (TrustDecision::Unknown, false));
}

#[tokio::test]
async fn dm_allow_is_refused_for_a_blocked_contact_and_cleared_by_block_and_revoke() {
    let daemon = Daemon::new().await;
    let router = crate::server::build_api_router(&daemon.state);
    let own = hex::encode(daemon.state.agent.agent_id().0);
    let (status, _) = api_json(
        &router,
        "POST",
        &format!("/contacts/{own}/dm-allow"),
        "test-token",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    for (clear, body, standing) in [
        (
            "PATCH",
            serde_json::json!({ "trust_level": "blocked" }),
            "blocked",
        ),
        ("POST", serde_json::json!({ "reason": "lost" }), "revoked"),
    ] {
        let peer = agent_id();
        let contact = format!("/contacts/{}", hex::encode(peer.0));
        let allow = format!("{contact}/dm-allow");
        let (status, reply) = api_json(&router, "POST", &allow, "test-token", None).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        let uri = if clear == "POST" {
            format!("{contact}/revoke")
        } else {
            contact
        };
        let (status, reply) = api_json(&router, clear, &uri, "test-token", Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(daemon.state.contacts.read().await.dm_allow(&peer), None);

        let (status, reply) = api_json(&router, "POST", &allow, "test-token", None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{reply}");
        let (_, list) = api_json(&router, "GET", "/contacts", "test-token", None).await;
        let peer_hex = hex::encode(peer.0);
        let entry = list["contacts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["agent_id"] == peer_hex.as_str())
            .unwrap();
        assert_eq!(entry["dm_allowed"], false);
        assert_eq!(entry["dm_standing"], standing);
    }
}

#[tokio::test]
async fn dm_allow_binds_the_verified_owner_and_reports_a_lapse() {
    let daemon = Daemon::new().await;
    let router = crate::server::build_api_router(&daemon.state);
    let peer = AgentKeypair::generate().unwrap();
    let machine = machine_id();
    let owner = crate::identity::UserKeypair::generate().unwrap();
    let certify = |user: &crate::identity::UserKeypair| {
        crate::identity::AgentCertificate::issue(user, &peer).unwrap()
    };
    daemon.discover(peer.agent_id(), machine).await;
    let cache = daemon.state.agent.identity_discovery_cache();
    cache
        .write()
        .await
        .get_mut(&peer.agent_id())
        .unwrap()
        .agent_certificate = Some(certify(&owner));

    let uri = format!("/contacts/{}/dm-allow", hex::encode(peer.agent_id().0));
    let (status, body) = api_json(&router, "POST", &uri, "test-token", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["owner_user_id"], hex::encode(owner.user_id().0));
    assert_eq!(body["dm_standing"], "dm_allow");

    let other = crate::identity::UserKeypair::generate().unwrap();
    cache
        .write()
        .await
        .get_mut(&peer.agent_id())
        .unwrap()
        .agent_certificate = Some(certify(&other));
    let (_, list) = api_json(&router, "GET", "/contacts", "test-token", None).await;
    assert_eq!(list["contacts"][0]["dm_allowed"], false);
    assert_eq!(list["contacts"][0]["dm_standing"], "dm_allow_inactive");
}

#[tokio::test]
async fn dm_allow_releases_the_queued_requests_of_the_sender() {
    let daemon = Daemon::new().await;
    let router = crate::server::build_api_router(&daemon.state);
    let mut live = daemon.state.agent.subscribe_direct();
    let sender = AgentKeypair::generate().unwrap();
    enqueue_queued_dm(
        &daemon,
        &sender,
        machine_id(),
        [0x71; 16],
        b"held",
        x0x::dm::now_unix_ms(),
    );
    let uri = format!("/contacts/{}/dm-allow", hex::encode(sender.agent_id().0));
    let (status, body) = api_json(&router, "POST", &uri, "test-token", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["released_queued_dms"], 1);
    assert_eq!(live.try_recv().unwrap().payload, b"held");
}

/// Losing access ends the contact requests to the agent too, so a late accept
/// cannot give the access back.
#[tokio::test]
async fn block_and_dm_revoke_purge_the_outbound_contact_requests() {
    use crate::connect_requests::{ConnectRequest, ConnectRequestQueue, ConnectRequests};
    let daemon = Daemon::new().await;
    let agent = &daemon.state.agent;
    let service = Arc::new(ConnectRequests::new(ConnectRequestQueue::new(true)));
    agent.set_connect_requests(Arc::clone(&service));
    let own = agent.identity().agent_keypair();
    let mut card = crate::groups::card::AgentCard::new(
        "Me".to_string(),
        &agent.agent_id(),
        &hex::encode([7; 32]),
    );
    card.sign(own).unwrap();
    let link = card.to_link_v3().unwrap();
    let now = unix_now();

    let (blocked, revoked) = (agent_id(), agent_id());
    for peer in [blocked, revoked] {
        let knock =
            ConnectRequest::sign_new(own, [1; 32], peer, None, link.clone(), None, now).unwrap();
        service
            .with_queue(move |queue| queue.record_outbound(&knock, now))
            .await
            .unwrap()
            .unwrap();
    }
    let outstanding = || async {
        let peers = service.with_queue(|queue| queue.peers()).await.unwrap();
        [blocked, revoked].map(|peer| peers.contains(&peer))
    };
    assert_eq!(outstanding().await, [true, true]);

    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&blocked, TrustLevel::Blocked);
    sync_contact_relationship(&daemon.state, blocked).await;
    assert_eq!(outstanding().await, [false, true]);

    let response = revoke_contact_dm(
        State(Arc::clone(&daemon.state)),
        Extension(OWNER),
        Path(hex::encode(revoked.0)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(outstanding().await, [false, false]);
}

#[tokio::test]
async fn delete_contact_purges_the_outbound_contact_requests() {
    use crate::connect_requests::{ConnectRequest, ConnectRequestQueue, ConnectRequests};
    let daemon = Daemon::new().await;
    let agent = &daemon.state.agent;
    let service = Arc::new(ConnectRequests::new(ConnectRequestQueue::new(true)));
    agent.set_connect_requests(Arc::clone(&service));
    let own = agent.identity().agent_keypair();
    let mut card = crate::groups::card::AgentCard::new(
        "Me".to_string(),
        &agent.agent_id(),
        &hex::encode([7; 32]),
    );
    card.sign(own).unwrap();
    let link = card.to_link_v3().unwrap();
    let now = unix_now();

    let peer = agent_id();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&peer, TrustLevel::Known);
    let knock = ConnectRequest::sign_new(own, [2; 32], peer, None, link, None, now).unwrap();
    service
        .with_queue(move |queue| queue.record_outbound(&knock, now))
        .await
        .unwrap()
        .unwrap();
    assert!(service
        .with_queue(|queue| queue.peers())
        .await
        .unwrap()
        .contains(&peer));

    let response = delete_contact(State(Arc::clone(&daemon.state)), Path(hex::encode(peer.0)))
        .await
        .into_response();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!service
        .with_queue(|queue| queue.peers())
        .await
        .unwrap()
        .contains(&peer));
}

#[path = "autoname_tests.rs"]
mod autoname_tests;
