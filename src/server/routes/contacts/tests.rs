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
                add_contact(state, Json(req.unwrap())).await.into_response()
            }
            "trust" => {
                let req = serde_json::from_value(
                    serde_json::json!({ "agent_id": agent_hex, "level": "trusted" }),
                );
                quick_trust(state, Json(req.unwrap())).await.into_response()
            }
            "update" => {
                let req = serde_json::from_value(serde_json::json!({ "trust_level": "blocked" }));
                update_contact(state, Path(agent_hex), Json(req.unwrap()))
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
    let response = quick_trust(State(Arc::clone(&daemon.state)), Json(req.unwrap()))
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
