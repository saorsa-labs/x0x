#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Issue #2430: shared agent card and public A2A card trimming tests.

use super::*;
use axum::body::to_bytes;
use axum::http::Request;
use axum::routing::get;
use tower::ServiceExt;

async fn card_test_state() -> (Arc<AppState>, tempfile::TempDir, String, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().to_path_buf();
    let agent = Arc::new(
        crate::Agent::builder()
            .with_identity_dir(&data_dir)
            .with_machine_key(data_dir.join("machine.key"))
            .with_agent_key(crate::identity::AgentKeypair::generate().expect("key"))
            .with_agent_cert_path(data_dir.join("agent.cert"))
            .with_peer_cache_disabled()
            .with_contact_store_path(data_dir.join("contacts.json"))
            .with_network_config(crate::network::NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..crate::network::NetworkConfig::default()
            })
            .build()
            .await
            .expect("agent"),
    );
    let state =
        crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(&data_dir, agent)
            .await
            .expect("state");

    let plain_topic = "app/public-notes".to_string();
    let plain_handle = state
        .agent
        .create_kv_store("public-notes", &plain_topic)
        .await
        .expect("plain store");
    state
        .kv_stores
        .write()
        .await
        .insert(plain_topic.clone(), plain_handle);

    let (_, group_topic) = x0x::kv::encrypted::group_store_identity(&"2b".repeat(16), "scratch");
    let group_handle = state
        .agent
        .create_kv_store("scratch", &group_topic)
        .await
        .expect("group store");
    state
        .kv_stores
        .write()
        .await
        .insert(group_topic.clone(), group_handle);

    (state, dir, plain_topic, group_topic)
}

fn card_router(state: Arc<AppState>) -> axum::Router {
    axum::Router::new()
        .route("/agent/card", get(get_agent_card))
        .route("/.well-known/agent-card.json", get(get_a2a_agent_card))
        .with_state(state)
}

async fn get_json(app: &axum::Router, uri: &str) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .body(axum::body::Body::empty())
        .expect("request");
    let resp = app.clone().oneshot(req).await.expect("response");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
    let json = serde_json::from_slice(&bytes).expect("json");
    (status, json)
}

#[tokio::test]
async fn shared_card_omits_stores_by_default_and_never_includes_group_stores() {
    let (state, _dir, plain_topic, group_topic) = card_test_state().await;
    let app = card_router(Arc::clone(&state));

    // Default shared card omits ALL store topics (plain and group).
    let (status, default_body) = get_json(&app, "/agent/card").await;
    assert_eq!(status, StatusCode::OK);
    let default_card: x0x::groups::card::AgentCard =
        serde_json::from_value(default_body["card"].clone()).expect("default card");
    assert!(
        default_card.stores.is_empty(),
        "default shared card must omit all store topics, got: {:?}",
        default_card.stores
    );
    let default_link = default_body["link"].as_str().expect("link");
    let decoded_default = x0x::groups::card::AgentCard::from_link(default_link).expect("from_link");
    decoded_default.verify_signature().expect("sig verifies");
    assert!(decoded_default.stores.is_empty());

    // Opt-in include_stores=true includes ONLY plain stores; group stores are NEVER included.
    let (status, optin_body) = get_json(&app, "/agent/card?include_stores=true").await;
    assert_eq!(status, StatusCode::OK);
    let optin_card: x0x::groups::card::AgentCard =
        serde_json::from_value(optin_body["card"].clone()).expect("opt-in card");
    let topics: Vec<&str> = optin_card.stores.iter().map(|s| s.topic.as_str()).collect();
    assert_eq!(
        topics,
        vec![plain_topic.as_str()],
        "include_stores=true must include only plain stores and never group store {group_topic}"
    );
    let optin_link = optin_body["link"].as_str().expect("link");
    let decoded_optin = x0x::groups::card::AgentCard::from_link(optin_link).expect("from_link");
    decoded_optin.verify_signature().expect("sig verifies");
    assert_eq!(
        decoded_optin
            .stores
            .iter()
            .map(|s| s.topic.as_str())
            .collect::<Vec<_>>(),
        vec![plain_topic.as_str()]
    );
}

#[tokio::test]
async fn public_a2a_card_omits_all_stores_including_plain_and_group_stores() {
    let (state, _dir, plain_topic, group_topic) = card_test_state().await;
    let app = card_router(Arc::clone(&state));

    let (status, body) = get_json(&app, "/.well-known/agent-card.json").await;
    assert_eq!(status, StatusCode::OK);
    let a2a: x0x::a2a::A2aAgentCard = serde_json::from_value(body).expect("A2aAgentCard");
    assert!(
        !a2a.skills.iter().any(|s| s.id.starts_with("kv:")),
        "public A2A card must omit all kv store skills (plain {plain_topic} and group {group_topic}), got: {:?}",
        a2a.skills
    );
    let embedded = x0x::groups::card::AgentCard::from_link(&a2a.url).expect("embedded card link");
    embedded.verify_signature().expect("embedded sig verifies");
    assert!(
        embedded.stores.is_empty(),
        "public A2A card embedded link must omit all stores, got: {:?}",
        embedded.stores
    );
}

#[tokio::test]
async fn public_a2a_card_advertises_streaming_and_push_capabilities() {
    let (state, _dir, _plain, _group) = card_test_state().await;
    let app = card_router(Arc::clone(&state));

    let (status, body) = get_json(&app, "/.well-known/agent-card.json").await;
    assert_eq!(status, StatusCode::OK);
    let a2a: x0x::a2a::A2aAgentCard = serde_json::from_value(body).expect("A2aAgentCard");
    assert!(a2a.capabilities.streaming);
    assert!(a2a.capabilities.push_notifications);
}

#[tokio::test]
async fn shared_card_no_addresses_omits_dial_addresses() {
    let (state, _dir, _plain, _group) = card_test_state().await;
    let app = card_router(Arc::clone(&state));

    let (status, with_addrs) = get_json(&app, "/agent/card?include_local_addresses=true").await;
    assert_eq!(status, StatusCode::OK);
    let with_card: x0x::groups::card::AgentCard =
        serde_json::from_value(with_addrs["card"].clone()).expect("card");
    assert!(
        !with_card.addresses.is_empty(),
        "test fixture with loopback listener should have dial addresses when include_local_addresses=true"
    );

    for uri in [
        "/agent/card?no_addresses=true",
        "/agent/card?include_local_addresses=true&no_addresses=true",
    ] {
        let (status, no_addrs) = get_json(&app, uri).await;
        assert_eq!(status, StatusCode::OK);
        let card: x0x::groups::card::AgentCard =
            serde_json::from_value(no_addrs["card"].clone()).expect("card");
        assert!(
            card.addresses.is_empty(),
            "{uri} must omit all dial addresses, got: {:?}",
            card.addresses
        );
        let link = no_addrs["link"].as_str().expect("link");
        let decoded = x0x::groups::card::AgentCard::from_link(link).expect("from_link");
        decoded.verify_signature().expect("sig verifies");
        assert!(decoded.addresses.is_empty());
    }
}
