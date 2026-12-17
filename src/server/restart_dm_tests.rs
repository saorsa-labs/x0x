//! Durable DM immediately after a daemon restart, using two real loopback
//! daemons on a private plane with no bootstrap peers.

#![cfg(test)]

use super::issue1102::{authed_client, daemon_config, receiver_card, serve_options, token_for};
use super::state::AppState;
use super::{serve_with_options, stored_adverts};
use crate::contacts::TrustLevel;
use crate::dm_capability::CapabilityBinding;
use crate::identity::AgentId;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

async fn udp_addr(state: &AppState) -> SocketAddr {
    let addr = state
        .agent
        .network()
        .expect("network")
        .bound_addr()
        .await
        .expect("udp address");
    assert!(addr.ip().is_loopback());
    addr
}

async fn connect(from: &AppState, to: &AppState) {
    let addr = udp_addr(to).await;
    from.agent
        .insert_discovered_agent_for_testing(receiver_card(
            to.agent.agent_id(),
            to.agent.machine_id(),
            addr,
        ))
        .await;
    from.agent
        .network()
        .expect("network")
        .connect_addr(addr)
        .await
        .expect("dial");
}

async fn trust(state: &AppState, peer: &AgentId) {
    state
        .agent
        .contacts()
        .write()
        .await
        .set_trust(peer, TrustLevel::Trusted);
}

fn durable_binding(state: &AppState, peer: &AgentId) -> Option<CapabilityBinding> {
    state
        .agent
        .capability_store()
        .lookup_binding(peer)
        .filter(|binding| binding.capabilities.supports_durable_app_ack())
}

async fn send(api: SocketAddr, token: String, to: AgentId, text: &'static str) -> (u16, String) {
    use base64::Engine;
    let response = authed_client(&token)
        .post(format!("http://{api}/direct/send"))
        .timeout(Duration::from_secs(80))
        .json(&serde_json::json!({
            "agent_id": hex::encode(to.as_bytes()),
            "payload": base64::engine::general_purpose::STANDARD.encode(text),
            "queue_on_ack_timeout_ms": 0,
        }))
        .send()
        .await
        .expect("POST /direct/send");
    let status = response.status().as_u16();
    (status, response.text().await.unwrap_or_default())
}

/// The send starts while the restarted daemon has no connection at all, and
/// the peer becomes reachable only after the single targeted capability refresh
/// (3 s) has elapsed. Without persisted adverts this returns 409
/// `recipient_ack_semantics_unavailable`; with persisted adverts it delivers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn durable_dm_immediately_after_restart_is_delivered() {
    let root = tempfile::tempdir().expect("tempdir");
    let plane = format!("x0x.test.restart-dm.{:032x}", rand::random::<u128>());
    let sender_cfg = || daemon_config(root.path(), "sender", &plane);
    let sender_data = sender_cfg().data_dir;

    let recipient = serve_with_options(
        daemon_config(root.path(), "recipient", &plane),
        serve_options(),
    )
    .await
    .expect("recipient serve");
    let recipient_state: Arc<AppState> = recipient.test_state.upgrade().expect("recipient state");
    let peer = recipient_state.agent.agent_id();

    let sender = serve_with_options(sender_cfg(), serve_options())
        .await
        .expect("sender serve");
    {
        let sender_state = sender.test_state.upgrade().expect("sender state");
        trust(&sender_state, &peer).await;
        trust(&recipient_state, &sender_state.agent.agent_id()).await;
        connect(&sender_state, &recipient_state).await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let (status, body) =
                send(sender.local_addr(), token_for(&sender_data), peer, "before").await;
            if status == 200 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no durable DM before the restart: {status} {body}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert!(durable_binding(&sender_state, &peer).is_some());
    }
    tokio::time::timeout(Duration::from_secs(60), sender.shutdown_and_wait())
        .await
        .expect("sender stops")
        .expect("clean stop");
    assert!(stored_adverts::path_in(&sender_data).is_file());

    let sender = serve_with_options(sender_cfg(), serve_options())
        .await
        .expect("sender restarts");
    let sender_state = sender.test_state.upgrade().expect("restarted state");
    assert!(
        durable_binding(&sender_state, &peer).is_some(),
        "restarted daemon should immediately hold persisted durable capability"
    );

    let first_send = tokio::spawn(send(
        sender.local_addr(),
        token_for(&sender_data),
        peer,
        "after",
    ));
    tokio::time::sleep(Duration::from_secs(4)).await;
    connect(&sender_state, &recipient_state).await;
    let (status, body) = first_send.await.expect("send task");

    drop((sender_state, recipient_state));
    let _ = tokio::time::timeout(Duration::from_secs(30), sender.shutdown_and_wait()).await;
    let _ = tokio::time::timeout(Duration::from_secs(30), recipient.shutdown_and_wait()).await;
    assert_eq!(status, 200, "first durable DM after restart: {body}");
}
