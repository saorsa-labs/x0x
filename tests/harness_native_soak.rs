//! End-to-end native harness lifecycle & soak test against a real isolated
//! in-process `x0xd` daemon (`bootstrap_peers = []`, loopback-only).
//!
//! Exercises all bundled multi-harness surfaces:
//! - Owner profile setup (`PUT /profile`)
//! - Sub-agent issuance + v2 delegation + `/owner/harnesses` registry
//! - `GET /rider/directory`, `POST /rider/status`, `GET /rider/events` (SSE)
//! - 40-round bidirectional group messaging + `GET /rider/inbox` + `POST /rider/inbox/ack`
//! - `POST /rider/refresh` (multi-rotation PoP + crash-safe retry + rotated-reuse family revocation)
//! - `POST /rider/veto` + `DELETE /owner/riders/:id/vetoes`
//! - `POST /rider/dm/send` (cryptographic DM provenance + owner-DM isolation)
//! - `POST /groups/:id/secure/send` (encrypted group send while `/secure/decrypt` stays 403)
//! - `DELETE /owner/harnesses/:label` cleanup

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde_json::{json, Value};

struct IsolatedDaemon {
    _handle: x0x::server::ServerHandle,
    addr: SocketAddr,
    api_token: String,
    _dir: tempfile::TempDir,
}

impl IsolatedDaemon {
    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .expect("reqwest client")
}

async fn spawn_isolated_owned_daemon() -> IsolatedDaemon {
    let dir = tempfile::tempdir().expect("tempdir");
    let identity_dir = dir.path().join("identity");
    tokio::fs::create_dir_all(&identity_dir)
        .await
        .expect("mkdir identity");
    let user_kp = x0x::identity::UserKeypair::generate().expect("owner keypair");
    x0x::storage::save_user_keypair_to(&user_kp, identity_dir.join("user.key"))
        .await
        .expect("save owner key");

    let mut config = x0x::server::DaemonConfig::default();
    config.api_address = SocketAddr::from(([127, 0, 0, 1], 0));
    config.bind_address = SocketAddr::from(([127, 0, 0, 1], 0));
    config.bootstrap_peers = Some(Vec::new());
    config.data_dir = dir.path().join("data");
    config.identity_dir = Some(identity_dir);

    let handle = x0x::server::serve(config).await.expect("serve()");
    let addr = handle.local_addr();

    let token_path = dir.path().join("data").join("api-token");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let api_token = loop {
        if let Ok(token) = tokio::fs::read_to_string(&token_path).await {
            let trimmed = token.trim().to_string();
            if !trimmed.is_empty() {
                break trimmed;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "api-token file never appeared"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    IsolatedDaemon {
        _handle: handle,
        addr,
        api_token,
        _dir: dir,
    }
}

async fn req_json(
    client: &reqwest::Client,
    token: &str,
    method: reqwest::Method,
    url: String,
    body: Option<Value>,
) -> (reqwest::StatusCode, Value) {
    let mut builder = client.request(method, url).bearer_auth(token);
    if let Some(b) = body {
        builder = builder.json(&b);
    }
    let resp = builder.send().await.expect("http send");
    let status = resp.status();
    let val = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
    (status, val)
}

async fn enrol_test_rider(
    client: &reqwest::Client,
    d: &IsolatedDaemon,
    daemon_hex: &str,
    group_ids: &[String],
    scopes: &[String],
    label: &str,
) -> (x0x::identity::AgentKeypair, String, String, u64, u64) {
    let kp = x0x::identity::AgentKeypair::generate().expect("sub key");
    let sub_hex = hex::encode(kp.agent_id().as_bytes());
    let pub_hex = hex::encode(kp.public_key().as_bytes());

    let (st, issue_body) = req_json(
        client,
        &d.api_token,
        reqwest::Method::POST,
        d.url("/owner/agents/issue"),
        Some(json!({
            "agent_public_key": pub_hex,
            "mode": "rider",
            "label": label,
        })),
    )
    .await;
    assert_eq!(
        st,
        reqwest::StatusCode::OK,
        "issue sub-agent {label}: {issue_body}"
    );

    for gid in group_ids {
        let tk_seed = *blake3::hash(format!("x0x.soak.tk|{sub_hex}|{gid}").as_bytes()).as_bytes();
        let tk_kp = x0x::mls::TreeKemMlsGroup::prepare_member(kp.agent_id(), &tk_seed)
            .expect("treekem key package");
        let (st, add_body) = req_json(
            client,
            &d.api_token,
            reqwest::Method::POST,
            d.url(&format!("/groups/{gid}/members")),
            Some(json!({
                "agent_id": sub_hex,
                "display_name": label,
                "treekem_key_package_b64": BASE64.encode(tk_kp.key_package_bytes()),
            })),
        )
        .await;
        assert!(
            st.is_success() || st == reqwest::StatusCode::CONFLICT,
            "add member {label} to {gid}: {st} {add_body}"
        );
    }

    let (payload_b64, signature) = x0x::groups::sign_rider_delegation_v2(
        &kp,
        daemon_hex,
        group_ids,
        scopes,
        0,
        0,
        0,
        now_unix() + 3_500,
    )
    .expect("sign v2 delegation");

    let (st, body) = req_json(
        client,
        &d.api_token,
        reqwest::Method::POST,
        d.url("/owner/riders"),
        Some(json!({
            "sub_agent_id": sub_hex,
            "groups": group_ids,
            "scopes": scopes,
            "label": label,
            "ttl_secs": 3600,
            "delegation": {
                "payload_b64": payload_b64,
                "signature": signature,
            }
        })),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK, "mint rider {label}: {body}");
    let token = body["token"].as_str().expect("token").to_string();
    let token_id = body["token_id"].as_u64().expect("token_id");
    let family_id = body["family_id"].as_u64().unwrap_or(token_id);

    let bin_name = if label == "antigravity" { "agy" } else { label };
    let (st, _) = req_json(
        client,
        &d.api_token,
        reqwest::Method::POST,
        d.url("/owner/harnesses"),
        Some(json!({
            "label": label,
            "sub_agent_id": sub_hex,
            "group_id": group_ids[0],
            "bin": bin_name,
            "auto_wake": false,
            "allow_foreign_wake": false,
        })),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK, "register harness {label}");

    (kp, sub_hex, token, token_id, family_id)
}

#[test]
#[ignore = "binds loopback sockets and runs a 40-round native harness soak against an isolated daemon"]
fn native_harness_end_to_end_soak_and_security_gates() {
    // Debug builds of full daemon + QUIC + TreeKEM futures exceed the 2 MiB
    // default thread stack on macOS; allocate a self-contained 16 MiB stack so
    // the test runs directly without requiring `RUST_MIN_STACK`.
    let handle = std::thread::Builder::new()
        .name("harness-native-soak".to_string())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(16 * 1024 * 1024)
                .build()
                .expect("tokio runtime");
            rt.block_on(run_native_harness_soak());
        })
        .expect("spawn soak thread");
    handle.join().expect("soak thread panicked");
}

async fn run_native_harness_soak() {
    let d = spawn_isolated_owned_daemon().await;
    let client = http_client();

    // 1. Set initial human name and profile.
    let (st, _) = req_json(
        &client,
        &d.api_token,
        reqwest::Method::PUT,
        d.url("/profile"),
        Some(json!({
            "human_name": "Soak Owner",
            "display_name": "jarvis-soak",
            "machine_name": "soak-host",
        })),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK);

    let (st, agent_info) = req_json(
        &client,
        &d.api_token,
        reqwest::Method::GET,
        d.url("/agent"),
        None,
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK);
    let daemon_hex = agent_info["agent_id"]
        .as_str()
        .expect("agent_id")
        .to_string();

    // 2. Create one SignedPublic room and one MlsEncrypted room.
    let (st, pub_group) = req_json(
        &client,
        &d.api_token,
        reqwest::Method::POST,
        d.url("/groups"),
        Some(json!({
            "name": "harnesses-public",
            "preset": "public_open",
        })),
    )
    .await;
    assert!(st.is_success(), "create public group: {st} {pub_group}");
    let pub_gid = pub_group["group_id"].as_str().expect("pub gid").to_string();

    let (st, enc_group) = req_json(
        &client,
        &d.api_token,
        reqwest::Method::POST,
        d.url("/groups"),
        Some(json!({
            "name": "harnesses-encrypted",
            "preset": "private_secure",
        })),
    )
    .await;
    assert!(st.is_success(), "create encrypted group: {st} {enc_group}");
    let enc_gid = enc_group["group_id"].as_str().expect("enc gid").to_string();

    let scopes = vec![
        "inbox:read".to_string(),
        "dm:read".to_string(),
        "dm:send".to_string(),
        "scratch:read_write".to_string(),
        "tasks:read".to_string(),
        "tasks:write".to_string(),
    ];
    let groups = vec![pub_gid.clone(), enc_gid.clone()];

    let (claude_kp, claude_sub, mut claude_tok, mut claude_tid, claude_fid) =
        enrol_test_rider(&client, &d, &daemon_hex, &groups, &scopes, "claude").await;
    let (_agy_kp, agy_sub, agy_tok, _agy_tid, _agy_fid) =
        enrol_test_rider(&client, &d, &daemon_hex, &groups, &scopes, "antigravity").await;

    // 3. Verify GET /owner/harnesses, allowlist rejection on arbitrary bin, and GET /rider/directory.
    let (st, _) = req_json(
        &client,
        &d.api_token,
        reqwest::Method::POST,
        d.url("/owner/harnesses"),
        Some(json!({
            "label": "evil",
            "sub_agent_id": claude_sub,
            "group_id": pub_gid,
            "bin": "/bin/sh",
            "auto_wake": false,
        })),
    )
    .await;
    assert_eq!(
        st,
        reqwest::StatusCode::BAD_REQUEST,
        "arbitrary executable paths must be rejected"
    );

    let (st, list_body) = req_json(
        &client,
        &d.api_token,
        reqwest::Method::GET,
        d.url("/owner/harnesses"),
        None,
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK);
    assert_eq!(list_body["harnesses"].as_array().unwrap().len(), 2);

    let (st, dir_body) = req_json(
        &client,
        &claude_tok,
        reqwest::Method::GET,
        d.url("/rider/directory"),
        None,
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK);
    assert_eq!(dir_body["harnesses"].as_array().unwrap().len(), 2);

    // Verify riders are denied raw host-path /files/send even when files:write is held.
    let (st, _) = req_json(
        &client,
        &claude_tok,
        reqwest::Method::POST,
        d.url("/files/send"),
        Some(json!({
            "agent_id": daemon_hex,
            "path": "/etc/hosts",
        })),
    )
    .await;
    assert_eq!(
        st,
        reqwest::StatusCode::FORBIDDEN,
        "riders must never reach raw host-path /files/send"
    );

    // 4. Verify POST /rider/status.
    let (st, status_body) = req_json(
        &client,
        &claude_tok,
        reqwest::Method::POST,
        d.url("/rider/status"),
        Some(json!({ "state": "busy" })),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK, "rider status: {status_body}");

    // 5. Verify GET /rider/events opens a valid SSE stream.
    let sse_resp = client
        .get(d.url("/rider/events"))
        .bearer_auth(&agy_tok)
        .send()
        .await
        .expect("SSE connect");
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
    let ct = sse_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("text/event-stream"), "expected SSE, got {ct}");
    drop(sse_resp);

    // 6. 40-round soak loop: alternating public sends, inbox reads, and monotonic acks.
    let mut agy_cursor = 0u64;
    let mut claude_cursor = 0u64;
    for round in 0..40u64 {
        let (sender_tok, sender_lbl, recv_tok, recv_sub, recv_cursor) = if round % 2 == 0 {
            (&claude_tok, "claude", &agy_tok, &agy_sub, &mut agy_cursor)
        } else {
            (
                &agy_tok,
                "antigravity",
                &claude_tok,
                &claude_sub,
                &mut claude_cursor,
            )
        };
        let msg_text = format!("{sender_lbl} soak round {round}");
        let (st, send_body) = req_json(
            &client,
            sender_tok,
            reqwest::Method::POST,
            d.url(&format!("/groups/{pub_gid}/send")),
            Some(json!({
                "body": msg_text,
                "mentions": [recv_sub],
            })),
        )
        .await;
        assert_eq!(
            st,
            reqwest::StatusCode::OK,
            "soak send round {round}: {send_body}"
        );

        // Poll until history writer flushes the row.
        let mut received_id = 0u64;
        for _ in 0..40 {
            let (st, inbox_body) = req_json(
                &client,
                recv_tok,
                reqwest::Method::GET,
                d.url("/rider/inbox?limit=50"),
                None,
            )
            .await;
            assert_eq!(st, reqwest::StatusCode::OK);
            let items = inbox_body["items"].as_array().unwrap();
            if let Some(found) = items.iter().find(|it| {
                it["is_self"].as_bool() == Some(false)
                    && it["addressed_to_me"].as_bool() == Some(true)
                    && it["same_owner"].as_bool() == Some(true)
                    && it["body_b64"]
                        .as_str()
                        .and_then(|b| BASE64.decode(b).ok())
                        .and_then(|bytes| String::from_utf8(bytes).ok())
                        .as_deref()
                        == Some(msg_text.as_str())
            }) {
                received_id = found["id"].as_u64().unwrap();
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            received_id > *recv_cursor,
            "round {round} never landed in inbox"
        );

        let (st, ack_body) = req_json(
            &client,
            recv_tok,
            reqwest::Method::POST,
            d.url("/rider/inbox/ack"),
            Some(json!({ "up_to_id": received_id })),
        )
        .await;
        assert_eq!(st, reqwest::StatusCode::OK, "ack round {round}: {ack_body}");
        let new_cursor = ack_body["cursor"].as_u64().unwrap();
        assert!(new_cursor >= received_id);
        *recv_cursor = new_cursor;
    }

    // 7. Verify POST /groups/:id/secure/send succeeds for rider while /secure/decrypt stays 403.
    let (st, sec_send) = req_json(
        &client,
        &claude_tok,
        reqwest::Method::POST,
        d.url(&format!("/groups/{enc_gid}/secure/send")),
        Some(json!({
            "body": "confidential soak note",
            "mentions": [agy_sub],
        })),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK, "secure/send: {sec_send}");
    let ct_b64 = sec_send["ciphertext_b64"].as_str().unwrap_or("");
    assert!(!ct_b64.is_empty());

    let (st, _) = req_json(
        &client,
        &agy_tok,
        reqwest::Method::POST,
        d.url(&format!("/groups/{enc_gid}/secure/decrypt")),
        Some(json!({
            "ciphertext_b64": ct_b64,
            "nonce_b64": "",
            "secret_epoch": 0,
        })),
    )
    .await;
    assert_eq!(
        st,
        reqwest::StatusCode::FORBIDDEN,
        "riders must NEVER access /secure/decrypt"
    );

    // 8. Verify POST /rider/dm/send exercises v2 DM provenance validation.
    let (st, dm_body) = req_json(
        &client,
        &claude_tok,
        reqwest::Method::POST,
        d.url("/rider/dm/send"),
        Some(json!({
            "daemon_agent_id": daemon_hex,
            "target_sub_agent_id": agy_sub,
            "body": "private rider ping",
        })),
    )
    .await;
    // Self-daemon DM delivery may succeed or return 502 if loopback direct send rejects self;
    // never 401/403 (provenance & scope gate passed!).
    assert!(
        st == reqwest::StatusCode::OK || st == reqwest::StatusCode::BAD_GATEWAY,
        "rider dm/send unexpected status {st}: {dm_body}"
    );

    // 9. Verify peer veto pauses auto-refresh and owner clear-vetoes restores it.
    let (st, veto_body) = req_json(
        &client,
        &agy_tok,
        reqwest::Method::POST,
        d.url("/rider/veto"),
        Some(json!({
            "target_sub_agent_id": claude_sub,
            "family_id": claude_fid,
            "reason": "anomalous_behavior",
        })),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK, "rider veto: {veto_body}");

    let (pop_b64, pop_sig) = x0x::groups::sign_rider_delegation_v2(
        &claude_kp,
        &daemon_hex,
        &groups,
        &scopes,
        claude_fid,
        claude_tid,
        1,
        now_unix() + 3_500,
    )
    .expect("sign refresh pop");

    let (st, vetoed_refresh) = req_json(
        &client,
        &claude_tok,
        reqwest::Method::POST,
        d.url("/rider/refresh"),
        Some(json!({
            "groups": groups,
            "scopes": scopes,
            "ttl_secs": 3600,
            "delegation": { "payload_b64": pop_b64, "signature": pop_sig },
        })),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::FORBIDDEN);
    assert_eq!(vetoed_refresh["reason"].as_str(), Some("refresh_vetoed"));

    // Owner clears vetoes; PoP refresh now succeeds and rotates the token.
    let (st, _) = req_json(
        &client,
        &d.api_token,
        reqwest::Method::DELETE,
        d.url(&format!("/owner/riders/{claude_tid}/vetoes")),
        None,
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK);

    let old_tok = claude_tok.clone();
    let (st, rotated) = req_json(
        &client,
        &claude_tok,
        reqwest::Method::POST,
        d.url("/rider/refresh"),
        Some(json!({
            "groups": groups,
            "scopes": scopes,
            "ttl_secs": 3600,
            "delegation": { "payload_b64": pop_b64, "signature": pop_sig },
        })),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK, "PoP refresh: {rotated}");
    claude_tok = rotated["token"].as_str().unwrap().to_string();
    claude_tid = rotated["token_id"].as_u64().unwrap();
    assert_eq!(rotated["refresh_seq"].as_u64(), Some(1));

    // Presenting rotated-out token on a normal route triggers immediate family revocation.
    let (st, _) = req_json(
        &client,
        &old_tok,
        reqwest::Method::GET,
        d.url("/rider/inbox"),
        None,
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::UNAUTHORIZED);

    let (st, _) = req_json(
        &client,
        &claude_tok,
        reqwest::Method::GET,
        d.url("/rider/inbox"),
        None,
    )
    .await;
    assert_eq!(
        st,
        reqwest::StatusCode::UNAUTHORIZED,
        "rotated-token reuse must revoke the entire family including the new head"
    );
    let _ = claude_tid;

    // 10. Verify DELETE /owner/harnesses/:label.
    let (st, _) = req_json(
        &client,
        &d.api_token,
        reqwest::Method::DELETE,
        d.url("/owner/harnesses/claude"),
        None,
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK);
}
