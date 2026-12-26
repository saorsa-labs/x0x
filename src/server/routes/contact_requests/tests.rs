#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::connect_requests::{ConnectRequest, ConnectRequestQueue, ConnectRequests};
use crate::contacts::TrustLevel;
use crate::dm::{CapabilityRegistry, DmCapabilities};
use crate::dm_inbox::DmTypedPayload;
use crate::dm_requests::NewDmRequest;
use crate::groups::card::AgentCard;
use crate::identity::{AgentKeypair, MachineId};
use serde_json::{json, Value};

const DURABLE: &str = "test-token";

struct Daemon {
    state: Arc<AppState>,
    router: axum::Router,
    _dir: tempfile::TempDir,
}

impl Daemon {
    async fn without_service() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let agent = crate::Agent::builder()
            .with_identity_dir(dir.path())
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key(keypair())
            .with_agent_cert_path(dir.path().join("agent.cert"))
            .with_peer_cache_disabled()
            .with_contact_store_path(dir.path().join("contacts.json"))
            .with_history(crate::history::HistoryConfig {
                enabled: true,
                db_path: Some(dir.path().join("history.db")),
                ..crate::history::HistoryConfig::default()
            })
            .build()
            .await
            .unwrap();
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::new(agent),
        )
        .await
        .unwrap();
        let router = crate::server::build_api_router(&state);
        Self {
            state,
            router,
            _dir: dir,
        }
    }

    async fn new() -> Self {
        let daemon = Self::without_service().await;
        let service = ConnectRequests::new(ConnectRequestQueue::new(true));
        daemon.state.agent.set_connect_requests(Arc::new(service));
        daemon
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        token: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        use axum::body::Body;
        use tower::ServiceExt as _;
        let mut request = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"));
        let body = match body {
            Some(json) => {
                request = request.header("content-type", "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let response = self
            .router
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    /// Delivers a request from `sender` as the DM inbox would.
    async fn receive(&self, sender: &AgentKeypair, id: u8, note: Option<&str>) {
        let request = ConnectRequest::sign_new(
            sender,
            [id; 32],
            self.state.agent.agent_id(),
            None,
            card_link(sender),
            note,
            unix_now(),
        )
        .unwrap();
        self.state
            .agent
            .handle_connect_request_delivery(DmTypedPayload {
                sender: sender.agent_id(),
                machine_id: MachineId([7; 32]),
                payload: request.to_dm_payload().unwrap(),
                verified: true,
                trust_decision: None,
                received_at_unix_ms: 0,
                request_id: [0; 16],
                completion: None,
            })
            .await
            .unwrap();
    }

    async fn pending(&self) -> Vec<Value> {
        let (status, body) = self.call("GET", "/contact-requests", DURABLE, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let requests = body["requests"].as_array().unwrap().clone();
        assert_eq!(body["count"], json!(requests.len()));
        requests
    }

    async fn accept(&self, sender: &str, body: Value) -> (StatusCode, Value) {
        let uri = format!("/contact-requests/{sender}/accept");
        self.call("POST", &uri, DURABLE, Some(body)).await
    }
}

fn keypair() -> AgentKeypair {
    AgentKeypair::generate().unwrap()
}

fn hex_id(agent: &AgentKeypair) -> String {
    hex::encode(agent.agent_id().0)
}

fn card_link(agent: &AgentKeypair) -> String {
    let machine = hex::encode([7; 32]);
    let mut card = AgentCard::new("Al\u{202e}ice".to_string(), &agent.agent_id(), &machine);
    card.sign(agent).unwrap();
    card.to_link_v3().unwrap()
}

fn accept_body(id: u8) -> Value {
    json!({ "request_id": hex::encode([id; 32]) })
}

#[tokio::test]
async fn contact_requests_are_listed_accepted_and_dismissed_over_http() {
    let daemon = Daemon::new().await;
    let (friend, spammer) = (keypair(), keypair());
    daemon.receive(&friend, 1, Some("hello")).await;

    let listed = daemon.pending().await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["agent_id"], json!(hex_id(&friend)));
    assert_eq!(listed[0]["request_id"], json!(hex::encode([1; 32])));
    assert_eq!(listed[0]["note"], json!("hello"));
    assert_eq!(listed[0]["owner_verified"], json!(false));
    assert_eq!(listed[0]["display_name"], json!("Alice"));

    let (status, body) = daemon.accept(&hex_id(&friend), accept_body(1)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["agent_id"], json!(hex_id(&friend)));
    {
        let contacts = daemon.state.contacts.read().await;
        assert_eq!(contacts.trust_level(&friend.agent_id()), TrustLevel::Known);
        assert!(contacts.dm_allow(&friend.agent_id()).is_some());
    }
    assert!(daemon.state.agent.has_due_connect_replies().await.unwrap());
    let (status, _) = daemon.accept(&hex_id(&friend), accept_body(1)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "an accept works once");

    daemon.receive(&spammer, 2, None).await;
    assert_eq!(daemon.pending().await.len(), 1);
    let uri = format!("/contact-requests/{}", hex_id(&spammer));
    let (status, body) = daemon.call("DELETE", &uri, DURABLE, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let contacts = daemon.state.contacts.read().await;
    assert!(contacts.get(&spammer.agent_id()).is_none());
    drop(contacts);
    daemon.receive(&spammer, 3, None).await;
    assert!(daemon.pending().await.is_empty(), "repeats are suppressed");
}

/// The accept allows direct messages, so the ones already queued are released.
#[tokio::test]
async fn accept_releases_the_queued_direct_messages_of_the_sender() {
    let daemon = Daemon::new().await;
    let friend = keypair();
    daemon.receive(&friend, 1, None).await;
    let now_ms = crate::dm::now_unix_ms();
    let held = NewDmRequest {
        request_id: [1; 16],
        sender_agent_id: hex_id(&friend),
        sender_machine_id: hex::encode([7; 32]),
        sender_user_id: hex::encode([0x66; 32]),
        origin_authenticated: true,
        sender_pubkey: friend.public_key().as_bytes().to_vec(),
        payload: b"are you there?".to_vec(),
        content_type: "text/plain".to_string(),
        received_at_ms: now_ms,
        protocol_version: 2,
    };
    daemon.state.dm_requests.enqueue(held, now_ms).unwrap();

    let (status, body) = daemon.accept(&hex_id(&friend), accept_body(1)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["released_queued_dms"], json!(1), "{body}");
}

#[tokio::test]
async fn changes_need_the_durable_owner_token() {
    let daemon = Daemon::new().await;
    let sender = keypair();
    daemon.receive(&sender, 1, None).await;
    let session = daemon.state.sessions.issue();
    let item = format!("/contact-requests/{}", hex_id(&sender));
    let accept = format!("{item}/accept");

    for (method, uri, body) in [
        (
            "POST",
            "/contact-requests",
            json!({ "agent_id": hex_id(&sender) }),
        ),
        ("POST", accept.as_str(), accept_body(1)),
        ("DELETE", item.as_str(), json!({})),
    ] {
        let (status, body) = daemon.call(method, uri, &session, Some(body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {body}");
    }
    for uri in ["/contact-requests", "/contact-requests/outbound"] {
        let (status, body) = daemon.call("GET", uri, &session, None).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
    }

    let not_durable = Extension(ActorContext::Owner { durable: false });
    let response = contact_requests_dismiss(
        State(Arc::clone(&daemon.state)),
        not_durable,
        Path(hex_id(&sender)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(daemon.pending().await.len(), 1, "nothing changed");
}

#[tokio::test]
async fn accept_needs_the_id_of_the_pending_request() {
    let daemon = Daemon::new().await;
    let (sender, stranger) = (keypair(), keypair());
    daemon.receive(&sender, 1, None).await;
    let id = hex_id(&sender);

    for bad in [
        json!({}),
        json!({ "request_id": "abc" }),
        json!({ "request_id": hex::encode([1; 32]), "trust": true }),
    ] {
        let (status, body) = daemon.accept(&id, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["ok"], json!(false));
    }
    let (status, _) = daemon.accept("zz", accept_body(1)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) = daemon.accept(&id, accept_body(9)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["pending_request_id"], json!(hex::encode([1; 32])));

    let (status, _) = daemon.accept(&hex_id(&stranger), accept_body(1)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let uri = format!("/contact-requests/{}", hex_id(&stranger));
    let (status, _) = daemon.call("DELETE", &uri, DURABLE, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&sender.agent_id(), TrustLevel::Blocked);
    let (status, body) = daemon.accept(&id, accept_body(1)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(daemon.pending().await.len(), 1);
}

#[tokio::test]
async fn contact_request_to_a_peer_without_the_capability_is_409_and_not_recorded() {
    let daemon = Daemon::new().await;
    let peer = keypair();
    let body = json!({ "agent_id": hex_id(&peer) });
    let (status, answer) = daemon
        .call("POST", "/contact-requests", DURABLE, Some(body))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["error"], json!("unsupported_by_peer"));
    assert_eq!(answer["reason"], json!("recipient_capability_unavailable"));
    let (_, open) = daemon
        .call("GET", "/contact-requests/outbound", DURABLE, None)
        .await;
    assert_eq!(open["count"], json!(0));
}

#[tokio::test]
async fn send_refuses_bad_input() {
    let daemon = Daemon::new().await;
    let peer = keypair();
    let mut capabilities = DmCapabilities::v2_durable_gossip_ready(vec![42; 1184]);
    capabilities.application_registry = CapabilityRegistry {
        version: 1,
        bits: CapabilityRegistry::CONNECT_REQUEST_V1,
    };
    assert!(daemon.state.agent.capability_store().insert(
        peer.agent_id(),
        MachineId([7; 32]),
        capabilities,
        crate::dm::now_unix_ms(),
    ));
    let own = hex::encode(daemon.state.agent.agent_id().0);
    let id = hex_id(&peer);
    for bad in [
        json!({}),
        json!({ "agent_id": "abc" }),
        json!({ "agent_id": own }),
        json!({ "agent_id": id, "to_user_id": "abc" }),
        json!({ "agent_id": id, "note": "x".repeat(281) }),
        json!({ "agent_id": id, "card_link": "x0x://agent/abc" }),
        json!({ "agent_id": id, "card_link": card_link(&peer) }),
    ] {
        let (status, body) = daemon
            .call("POST", "/contact-requests", DURABLE, Some(bad.clone()))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
}

#[tokio::test]
async fn outbound_lists_only_requests_that_an_accept_can_still_answer() {
    let daemon = Daemon::new().await;
    let (open, answered) = (keypair().agent_id(), keypair().agent_id());
    let own = daemon.state.agent.identity().agent_keypair();
    let service = daemon.state.agent.connect_requests().unwrap();
    for to in [open, answered] {
        let request =
            ConnectRequest::sign_new(own, [1; 32], to, None, card_link(own), None, unix_now())
                .unwrap();
        service
            .with_queue(move |queue| queue.record_outbound(&request, unix_now()))
            .await
            .unwrap()
            .unwrap();
    }
    service
        .with_queue(move |queue| queue.consume_outbound(&answered, &[1; 32], unix_now()))
        .await
        .unwrap()
        .unwrap();

    let (status, body) = daemon
        .call("GET", "/contact-requests/outbound", DURABLE, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["count"], json!(1));
    assert_eq!(body["requests"][0]["agent_id"], json!(hex::encode(open.0)));
}

#[tokio::test]
async fn every_route_is_503_without_the_service() {
    let daemon = Daemon::without_service().await;
    let peer = hex_id(&keypair());
    let item = format!("/contact-requests/{peer}");
    let accept = format!("{item}/accept");
    for (method, uri, body) in [
        ("GET", "/contact-requests", None),
        ("GET", "/contact-requests/outbound", None),
        (
            "POST",
            "/contact-requests",
            Some(json!({ "agent_id": peer })),
        ),
        ("POST", accept.as_str(), Some(accept_body(1))),
        ("DELETE", item.as_str(), None),
    ] {
        let (status, answer) = daemon.call(method, uri, DURABLE, body).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {uri}: {answer}"
        );
    }
}
