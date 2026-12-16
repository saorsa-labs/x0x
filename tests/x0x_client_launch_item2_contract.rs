//! SDK contract tests (`x0x_client::DaemonClient` and `x0x_client::RiderClient`)
//! for Launch Item 2:
//! - `GET /agent/user-id` surfaces `user_identity_consented` before/after
//!   `POST /announce` consent and withdrawal.
//! - `POST /rider/dm/send` loopback between two enrolled riders on one daemon
//!   commits before waking `/rider/events` immediately (< 1s, well before the
//!   2s poll tick).
//! - Network-failure paths: unreachable remote daemon returns 502 without
//!   waking `/rider/events`, and calling a closed loopback API port surfaces a
//!   clear transport error.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde_json::json;
use x0x_client::{
    load_or_generate_keypair, save_local_state, save_rider_token, DaemonClient, HarnessLocalState,
    OutputFormat, RiderClient,
};
use x0x_identity::rider::sign_rider_delegation_v2;

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn enrol_test_rider(
    daemon: &DaemonClient,
    data_dir: &Path,
    base_url: &str,
    daemon_agent_id: &str,
    label: &str,
) -> anyhow::Result<RiderClient> {
    let kp = load_or_generate_keypair(data_dir, label)?;
    let sub_agent_id = hex::encode(kp.agent_id().as_bytes());
    let pub_hex = hex::encode(kp.public_key().as_bytes());

    let issued_cert = daemon
        .post(
            "/owner/agents/issue",
            &json!({
                "agent_public_key": pub_hex,
                "mode": "rider",
                "label": format!("contract:{label}"),
            }),
        )
        .await?;
    anyhow::ensure!(issued_cert["ok"] == true, "issue cert: {issued_cert}");

    let groups: Vec<String> = Vec::new();
    let scopes = vec![
        "inbox:read".to_string(),
        "dm:read".to_string(),
        "dm:send".to_string(),
    ];
    let ttl_secs = 3_600_u64;
    let now = unix_now_secs();
    let (payload_b64, signature) = sign_rider_delegation_v2(
        &kp,
        daemon_agent_id,
        &groups,
        &scopes,
        0,
        0,
        0,
        now.saturating_add(ttl_secs),
    )
    .map_err(|e| anyhow::anyhow!("sign delegation v2: {e}"))?;

    let issued = daemon
        .post(
            "/owner/riders",
            &json!({
                "sub_agent_id": sub_agent_id,
                "groups": groups,
                "scopes": scopes,
                "label": label,
                "ttl_secs": ttl_secs,
                "delegation": {
                    "payload_b64": payload_b64,
                    "signature": signature,
                },
            }),
        )
        .await?;

    let token = issued["token"]
        .as_str()
        .expect("POST /owner/riders returns token");
    let state = HarnessLocalState {
        label: label.to_string(),
        sub_agent_id,
        daemon_agent_id: daemon_agent_id.to_string(),
        group_id: String::new(),
        token_id: issued["token_id"].as_u64().unwrap_or(0),
        family_id: issued["family_id"].as_u64().unwrap_or(0),
        refresh_seq: 0,
        expires_at_unix: issued["expires_at_unix"]
            .as_u64()
            .unwrap_or_else(|| now.saturating_add(ttl_secs)),
        max_refresh_until: issued["max_refresh_until"].as_u64(),
        groups,
        scopes,
        bin: label.to_string(),
        bin_path: None,
        cwd: None,
    };
    save_local_state(data_dir, &state)?;
    save_rider_token(data_dir, label, token)?;
    RiderClient::open_in(data_dir.to_path_buf(), base_url.to_string(), label)
}

#[tokio::test]
async fn x0x_client_consent_and_rider_dm_instant_wake_contract() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let data_dir = temp.path().join("data");
    let identity_dir = temp.path().join("identity");
    std::fs::create_dir_all(&data_dir)?;
    std::fs::create_dir_all(&identity_dir)?;

    let user_kp = x0x::identity::UserKeypair::generate()?;
    let expected_user_id = hex::encode(user_kp.user_id().as_bytes());
    x0x::storage::save_user_keypair_to(&user_kp, identity_dir.join("user.key")).await?;

    let config: x0x::server::DaemonConfig = serde_json::from_value(json!({
        "bind_address": "127.0.0.1:0",
        "api_address": "127.0.0.1:0",
        "data_dir": data_dir,
        "identity_dir": identity_dir,
        "bootstrap_peers": [],
        "mdns_enabled": false,
        "port_mapping_enabled": false,
        "network_id": format!("launch-item2-sdk-{}", rand::random::<u32>()),
        "log_level": "warn",
        "update": { "enabled": false },
    }))?;
    let options = x0x::server::ServeOptions {
        skip_update_check: true,
        cli_no_port_mapping: true,
        cli_disable_peer_cache: true,
        self_update_enabled: false,
        ..x0x::server::ServeOptions::default()
    };
    let handle = x0x::server::serve_with_options(config, options).await?;
    let base_url = format!("http://{}", handle.local_addr());
    let token = std::fs::read_to_string(data_dir.join("api-token"))?
        .trim()
        .to_string();

    let daemon = DaemonClient::new_in(
        None,
        Some(&base_url),
        Some(&token),
        &data_dir,
        OutputFormat::Json,
    )?;

    // 1. Consent lifecycle over DaemonClient: GET /agent/user-id + POST /announce.
    let before = daemon.get("/agent/user-id").await?;
    assert_eq!(before["ok"], true, "{before}");
    assert_eq!(before["user_id"], expected_user_id, "{before}");
    assert_eq!(before["user_identity_consented"], false, "{before}");

    let announced = daemon
        .post(
            "/announce",
            &json!({
                "include_user_identity": true,
                "human_consent": true,
            }),
        )
        .await?;
    assert_eq!(announced["ok"], true, "{announced}");
    assert_eq!(announced["include_user_identity"], true, "{announced}");

    let after_consent = daemon.get("/agent/user-id").await?;
    assert_eq!(
        after_consent["user_identity_consented"], true,
        "{after_consent}"
    );

    let withdrawn = daemon
        .post("/announce", &json!({ "withdraw_consent": true }))
        .await?;
    assert_eq!(withdrawn["ok"], true, "{withdrawn}");
    assert_eq!(withdrawn["consent_withdrawn"], true, "{withdrawn}");

    let after_withdraw = daemon.get("/agent/user-id").await?;
    assert_eq!(
        after_withdraw["user_identity_consented"], false,
        "{after_withdraw}"
    );

    // 2. RiderClient loopback DM commits before waking `/rider/events` instantly.
    let agent_info = daemon.get("/agent").await?;
    let daemon_agent_id = agent_info["agent_id"]
        .as_str()
        .expect("agent_id string")
        .to_string();

    let mut alice =
        enrol_test_rider(&daemon, &data_dir, &base_url, &daemon_agent_id, "alice").await?;
    let mut bob = enrol_test_rider(&daemon, &data_dir, &base_url, &daemon_agent_id, "bob").await?;

    let mut bob_events = bob.get_events_stream(None).await?;
    // Give the SSE stream a brief moment to register its `rider_wake_tx` subscription.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let send_started = tokio::time::Instant::now();
    let send_resp = alice
        .post_json(
            "/rider/dm/send",
            &json!({
                "daemon_agent_id": daemon_agent_id,
                "target_sub_agent_id": bob.state.sub_agent_id,
                "body": "instant sdk rider dm",
            }),
        )
        .await?;
    assert_eq!(send_resp["ok"], true, "{send_resp}");
    assert_eq!(send_resp["from_sub_agent_id"], alice.state.sub_agent_id);

    // Must arrive well ahead of the 2s poll tick.
    let expected_b64 = BASE64.encode(b"instant sdk rider dm");
    let mut sse_buf = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1_000);
    loop {
        let chunk = tokio::time::timeout_at(deadline, bob_events.chunk())
            .await
            .expect("SSE event must arrive promptly via rider_wake_tx")?
            .expect("SSE stream must remain open");
        sse_buf.push_str(&String::from_utf8_lossy(&chunk));
        if sse_buf.contains("event: inbox") && sse_buf.contains(&expected_b64) {
            break;
        }
    }
    assert!(
        send_started.elapsed() < Duration::from_millis(1_200),
        "wake took {:?}, expected instant delivery before 2s poll",
        send_started.elapsed()
    );

    let inbox = bob.get_json("/rider/inbox").await?;
    let items = inbox["items"].as_array().expect("inbox items");
    assert_eq!(items.len(), 1, "{inbox}");
    assert_eq!(items[0]["body_b64"], expected_b64, "{inbox}");
    assert_eq!(items[0]["addressed_to_me"], true, "{inbox}");

    // 3. Network failure: unreachable remote target returns 502 without waking SSE.
    let remote_hex = hex::encode(
        x0x::identity::AgentKeypair::generate()?
            .agent_id()
            .as_bytes(),
    );
    daemon
        .post(
            "/contacts/trust",
            &json!({ "agent_id": remote_hex, "level": "trusted" }),
        )
        .await?;
    let remote_err = alice
        .post_json(
            "/rider/dm/send",
            &json!({
                "daemon_agent_id": remote_hex,
                "target_sub_agent_id": bob.state.sub_agent_id,
                "body": "should fail 502",
            }),
        )
        .await
        .expect_err("unreachable remote daemon must return 502");
    assert!(
        remote_err.to_string().contains("502"),
        "expected 502 error, got: {remote_err}"
    );
    let spurious = tokio::time::timeout(Duration::from_millis(200), bob_events.chunk()).await;
    assert!(
        spurious.is_err(),
        "failed remote send must not emit an SSE event"
    );

    drop(bob_events);
    handle.shutdown_and_wait().await?;

    // 4. Transport failure against closed loopback port.
    let closed_err = daemon
        .post(
            "/announce",
            &json!({
                "include_user_identity": true,
                "human_consent": true,
            }),
        )
        .await
        .expect_err("closed daemon port must return a transport error");
    assert!(
        closed_err.to_string().contains("request failed"),
        "unexpected closed-port error: {closed_err}"
    );

    Ok(())
}
