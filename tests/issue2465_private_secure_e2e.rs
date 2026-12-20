//! #2465: multi-daemon e2e for `private_secure` join, `secure/send` and
//! history ingest.
//!
//! Three in-process daemons (`x0x::server::serve`) on a loopback mesh, each in its
//! own temp dir on ephemeral ports, driven through the public API only:
//!
//! 1. A creates a `private_secure` group; B and C join by invite over direct QUIC.
//! 2. A posts with `POST /groups/:id/secure/send` using the owner token; B and C must
//!    hold the decrypted `body` in `GET /history?scope=group:<id>` with
//!    `author_agent` = A's daemon id.
//! 3. B announces its owner identity (`POST /announce` with
//!    `include_user_identity`), then a rider enrolled on B posts with its rider token; A and C must hold the
//!    decrypted `body` with `author_agent` = B's daemon id (the wire frame is signed
//!    by the sending daemon; the rider sub-agent id travels in the envelope's
//!    `rider_provenance`).
//! 4. A bans C. The ban rotates the group secret. A posts again: B still reads
//!    it, C's history gains no new row, and C cannot decrypt the new
//!    ciphertext.
//!
//! Boundary: the join here is the direct-QUIC path, because loopback daemons
//! always have a direct path to each other. The #2370 gossip-inbox fallback
//! join (no direct path, as across two symmetric NATs) has no test knob in
//! `src/` that forces the direct-QUIC join to fail; it is covered by the W3-H
//! simulated-network case `src/server/w3h/case_join_no_direct_path.rs`
//! (`w3h_join_no_direct_path_completes_over_the_inbox`, Linux isolated namespace
//! only). This test does not claim coverage of that fallback.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde_json::{json, Value};
use x0x::server::{serve, DaemonConfig, ServerHandle};

const BASE64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

struct Daemon {
    handle: ServerHandle,
    api: SocketAddr,
    token: String,
    agent_id: String,
    identity_dir: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

fn free_udp_port() -> u16 {
    let sock = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("bind probe udp socket");
    sock.local_addr().expect("probe local_addr").port()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs()
}

async fn call_as(
    client: &reqwest::Client,
    daemon: &Daemon,
    token: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut request = client
        .request(method, format!("http://{}{path}", daemon.api))
        .bearer_auth(token);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.expect("request");
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn call(
    client: &reqwest::Client,
    daemon: &Daemon,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let token = daemon.token.clone();
    call_as(client, daemon, &token, method, path, body).await
}

/// Start one daemon. With `owned`, an owner `user.key` is written first so the
/// daemon can issue riders.
async fn start(
    client: &reqwest::Client,
    quic_port: u16,
    bootstrap: Vec<SocketAddr>,
    owned: bool,
) -> Daemon {
    let dir = tempfile::tempdir().expect("tempdir");
    let identity_dir = dir.path().join("identity");
    tokio::fs::create_dir_all(&identity_dir)
        .await
        .expect("mkdir identity");
    if owned {
        let user_kp = x0x::identity::UserKeypair::generate().expect("owner keypair");
        x0x::storage::save_user_keypair_to(&user_kp, identity_dir.join("user.key"))
            .await
            .expect("save owner key");
    }
    let config: DaemonConfig = serde_json::from_value(json!({
        "api_address": "127.0.0.1:0",
        "bind_address": format!("127.0.0.1:{quic_port}"),
        "bootstrap_peers": bootstrap,
        "mdns_enabled": false,
        "port_mapping_enabled": false,
        "update": {"enabled": false},
        "data_dir": dir.path().join("data"),
        "identity_dir": identity_dir,
    }))
    .expect("daemon config");
    let handle = serve(config.clone()).await.expect("serve() starts");
    let token_path = config.data_dir.join("api-token");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let token = loop {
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
    let mut daemon = Daemon {
        api: handle.local_addr(),
        handle,
        token,
        agent_id: String::new(),
        identity_dir,
        _dir: dir,
    };
    let (status, agent) = call(client, &daemon, reqwest::Method::GET, "/agent", None).await;
    assert_eq!(status, 200, "GET /agent: {agent}");
    daemon.agent_id = agent["agent_id"].as_str().expect("agent_id").to_string();
    daemon
}

async fn members(client: &reqwest::Client, daemon: &Daemon, group: &str) -> Value {
    let (_, info) = call(
        client,
        daemon,
        reqwest::Method::GET,
        &format!("/groups/{group}/members"),
        None,
    )
    .await;
    info
}

fn member_ids(info: &Value) -> Vec<String> {
    info["members"]
        .as_array()
        .map(|members| {
            members
                .iter()
                .filter_map(|member| member["agent_id"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn member_state(info: &Value, agent_id: &str) -> Option<String> {
    info["members"].as_array().and_then(|members| {
        members
            .iter()
            .find(|member| member["agent_id"] == agent_id)
            .and_then(|member| member["state"].as_str().map(str::to_string))
    })
}

async fn join_by_invite(client: &reqwest::Client, owner: &Daemon, joiner: &Daemon, group: &str) {
    let (status, invite) = call(
        client,
        owner,
        reqwest::Method::POST,
        &format!("/groups/{group}/invite"),
        Some(json!({})),
    )
    .await;
    assert!(status < 300, "invite: {status} {invite}");
    let (status, joined) = call(
        client,
        joiner,
        reqwest::Method::POST,
        "/groups/join",
        Some(json!({"invite": invite["invite_link"], "display_name": "member"})),
    )
    .await;
    assert!(status < 300, "join: {status} {joined}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let on_owner = member_ids(&members(client, owner, group).await);
        let on_joiner = member_ids(&members(client, joiner, group).await);
        if on_owner.contains(&joiner.agent_id) && on_joiner.contains(&joiner.agent_id) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the joiner is not seated on the owner and on itself within 60 s: owner {on_owner:?}, joiner {on_joiner:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Enrol a rider on `daemon` (same flow as `tests/harness_native_soak.rs`):
/// issue a sub-agent, seat it in the group, and mint a delegated rider token.
/// Returns (rider token, rider sub-agent id).
async fn enrol_rider(
    client: &reqwest::Client,
    daemon: &Daemon,
    admin: &Daemon,
    group: &str,
    label: &str,
) -> (String, String) {
    assert!(daemon.identity_dir.join("user.key").exists(), "owner key");
    let kp = x0x::identity::AgentKeypair::generate().expect("sub key");
    let sub_hex = hex::encode(kp.agent_id().as_bytes());
    let pub_hex = hex::encode(kp.public_key().as_bytes());
    let (status, issued) = call(
        client,
        daemon,
        reqwest::Method::POST,
        "/owner/agents/issue",
        Some(json!({"agent_public_key": pub_hex, "mode": "rider", "label": label})),
    )
    .await;
    assert_eq!(status, 200, "issue rider sub-agent: {issued}");

    let tk_seed = *blake3::hash(format!("x0x.2465.tk|{sub_hex}|{group}").as_bytes()).as_bytes();
    let tk_kp =
        x0x::mls::TreeKemMlsGroup::prepare_member(kp.agent_id(), &tk_seed).expect("key package");
    // Seating a member needs the admin role, so the group owner adds the rider.
    let (status, added) = call(
        client,
        admin,
        reqwest::Method::POST,
        &format!("/groups/{group}/members"),
        Some(json!({
            "agent_id": sub_hex,
            "display_name": label,
            "treekem_key_package_b64": BASE64.encode(tk_kp.key_package_bytes()),
        })),
    )
    .await;
    assert!(
        status < 300 || status == 409,
        "seat rider in group: {status} {added}"
    );
    tokio::time::sleep(Duration::from_secs(3)).await;

    let groups = vec![group.to_string()];
    let scopes = vec!["inbox:read".to_string()];
    let (payload_b64, signature) = x0x::groups::sign_rider_delegation_v2(
        &kp,
        &daemon.agent_id,
        &groups,
        &scopes,
        0,
        0,
        0,
        now_unix() + 3_500,
    )
    .expect("sign v2 delegation");
    let (status, minted) = call(
        client,
        daemon,
        reqwest::Method::POST,
        "/owner/riders",
        Some(json!({
            "sub_agent_id": sub_hex,
            "groups": groups,
            "scopes": scopes,
            "label": label,
            "ttl_secs": 3600,
            "delegation": {"payload_b64": payload_b64, "signature": signature},
        })),
    )
    .await;
    assert_eq!(status, 200, "mint rider token: {minted}");
    let token = minted["token"].as_str().expect("rider token").to_string();
    (token, sub_hex)
}

async fn secure_send(
    client: &reqwest::Client,
    daemon: &Daemon,
    token: &str,
    group: &str,
    body: &str,
) -> Value {
    let (status, sent) = call_as(
        client,
        daemon,
        token,
        reqwest::Method::POST,
        &format!("/groups/{group}/secure/send"),
        Some(json!({"body": body})),
    )
    .await;
    assert_eq!(status, 200, "secure/send {body:?}: {sent}");
    assert!(
        !sent["ciphertext_b64"].as_str().unwrap_or("").is_empty(),
        "secure/send returned no ciphertext: {sent}"
    );
    sent
}

/// Rows of `GET /history?scope=group:<id>` as (row, decoded envelope).
async fn history(client: &reqwest::Client, daemon: &Daemon, group: &str) -> Vec<(Value, Value)> {
    let (status, body) = call(
        client,
        daemon,
        reqwest::Method::GET,
        &format!("/history?scope=group:{group}&limit=100"),
        None,
    )
    .await;
    assert_eq!(status, 200, "GET /history: {body}");
    body["records"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|row| {
            let decoded = row["payload"]
                .as_str()
                .and_then(|payload| BASE64.decode(payload).ok())
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .unwrap_or(Value::Null);
            (row, decoded)
        })
        .collect()
}

fn rows_with_body(rows: &[(Value, Value)], body: &str) -> Vec<Value> {
    rows.iter()
        .filter(|(_, envelope)| envelope["body"] == body)
        .map(|(row, _)| row.clone())
        .collect()
}

/// Wait until `daemon`'s group history holds a decrypted row for `body`, and
/// assert its `author_agent` is `sender`.
async fn wait_for_history_row(
    client: &reqwest::Client,
    name: &str,
    daemon: &Daemon,
    group: &str,
    body: &str,
    sender: &str,
) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let rows = history(client, daemon, group).await;
        let matching = rows_with_body(&rows, body);
        if let Some(row) = matching.first() {
            assert_eq!(
                row["author_agent"].as_str(),
                Some(sender),
                "{name}: history row for {body:?} has the wrong author: {row}"
            );
            assert_eq!(
                row["direction"], "Inbound",
                "{name}: received secure/send row should be inbound: {row}"
            );
            return row.clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{name}: no history row with decrypted body {body:?} within 60 s; rows: {:?}",
            rows.iter()
                .map(|(row, env)| json!({"author_agent": row["author_agent"], "direction": row["direction"], "body": env["body"]}))
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// The group's current secret epoch, read with `POST /groups/:id/secure/encrypt`
/// (which encrypts locally and publishes nothing).
async fn current_epoch(client: &reqwest::Client, daemon: &Daemon, group: &str) -> u64 {
    let (status, enc) = call(
        client,
        daemon,
        reqwest::Method::POST,
        &format!("/groups/{group}/secure/encrypt"),
        Some(json!({"payload_b64": "eA=="})),
    )
    .await;
    assert_eq!(status, 200, "secure/encrypt to read the epoch: {enc}");
    enc["secret_epoch"].as_u64().expect("secret_epoch")
}

async fn decrypt_status(
    client: &reqwest::Client,
    daemon: &Daemon,
    group: &str,
    sent: &Value,
) -> (u16, Value) {
    // TreeKEM sends return no `nonce_b64`; sending `null` would be rejected
    // as malformed JSON (422) before any decryption is attempted.
    let mut body = json!({"ciphertext_b64": sent["ciphertext_b64"]});
    if sent["nonce_b64"].is_string() {
        body["nonce_b64"] = sent["nonce_b64"].clone();
        body["secret_epoch"] = sent["secret_epoch"].clone();
    }
    call(
        client,
        daemon,
        reqwest::Method::POST,
        &format!("/groups/{group}/secure/decrypt"),
        Some(body),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_secure_join_secure_send_and_history_ingest_across_three_daemons() {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("client");
    let seed = SocketAddr::from(([127, 0, 0, 1], free_udp_port()));
    let a = start(&client, seed.port(), Vec::new(), false).await;
    let b = start(&client, free_udp_port(), vec![seed], true).await;
    let c = start(&client, free_udp_port(), vec![seed], false).await;

    // 1. private_secure group on A; B and C join by invite (direct QUIC).
    let (status, created) = call(
        &client,
        &a,
        reqwest::Method::POST,
        "/groups",
        Some(json!({"name": "issue 2465", "display_name": "a", "preset": "private_secure"})),
    )
    .await;
    assert!(status < 300, "create: {status} {created}");
    let group = created["group_id"].as_str().expect("group_id").to_string();
    join_by_invite(&client, &a, &b, &group).await;
    join_by_invite(&client, &a, &c, &group).await;
    // B learns of C's join asynchronously, so poll every roster until all
    // three daemons list A, B and C instead of asserting once.
    let roster_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let mut missing = Vec::new();
        for (name, daemon) in [("A", &a), ("B", &b), ("C", &c)] {
            let listed = member_ids(&members(&client, daemon, &group).await);
            for member in [&a, &b, &c] {
                if !listed.contains(&member.agent_id) {
                    missing.push(format!(
                        "{name} does not list {}: {listed:?}",
                        member.agent_id
                    ));
                }
            }
        }
        if missing.is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < roster_deadline,
            "rosters did not converge within 60 s: {missing:?}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // 2. Owner-token secure/send from A reaches B and C's history.
    let owner_body = "owner post from A #2465";
    secure_send(&client, &a, &a.token, &group, owner_body).await;
    wait_for_history_row(&client, "B", &b, &group, owner_body, &a.agent_id).await;
    wait_for_history_row(&client, "C", &c, &group, owner_body, &a.agent_id).await;

    // 3. Rider-token secure/send from B reaches A and C's history.
    //    #2534: a receiver only accepts a rider-provenance frame once it can
    //    verify the sending daemon's owner, so B (which holds an owner key)
    //    publishes its owner->agent certificate first. A bodyless announce
    //    publishes only the anonymous digest.
    let (status, announced) = call(
        &client,
        &b,
        reqwest::Method::POST,
        "/announce",
        Some(json!({"include_user_identity": true, "human_consent": true})),
    )
    .await;
    assert_eq!(status, 200, "B announces its owner identity: {announced}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let mut seen = true;
        for peer in [&a, &c] {
            let (_, disc) = call(
                &client,
                peer,
                reqwest::Method::GET,
                &format!("/agents/discovered/{}", b.agent_id),
                None,
            )
            .await;
            if disc["agent"]["user_id"].as_str().is_none() {
                seen = false;
            }
        }
        if seen {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "A and C did not learn B's owner identity from B's announce within 60 s"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let (rider_token, rider_sub) = enrol_rider(&client, &b, &a, &group, "rider-2465").await;
    let rider_body = "rider post from B #2465";
    secure_send(&client, &b, &rider_token, &group, rider_body).await;
    for (name, daemon) in [("A", &a), ("C", &c)] {
        let row =
            wait_for_history_row(&client, name, daemon, &group, rider_body, &b.agent_id).await;
        let rows = history(&client, daemon, &group).await;
        let envelope = rows
            .iter()
            .find(|(r, _)| r["msg_id"] == row["msg_id"])
            .map(|(_, env)| env.clone())
            .unwrap_or(Value::Null);
        assert_eq!(
            envelope["rider_provenance"]["sub_agent_id"].as_str(),
            Some(rider_sub.as_str()),
            "{name}: rider post envelope does not name the rider sub-agent: {envelope}"
        );
    }

    // 4. Ban C: epoch change, C reads nothing new, B still reads.
    //    Seating the rider also advances the epoch, so take the epoch right
    //    before the ban as the baseline for the rotation check.
    let epoch_before_ban = current_epoch(&client, &a, &group).await;
    let (status, banned) = call(
        &client,
        &a,
        reqwest::Method::POST,
        &format!("/groups/{group}/ban/{}", c.agent_id),
        Some(json!({})),
    )
    .await;
    assert!(status < 300, "ban: {status} {banned}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        if member_state(&members(&client, &c, &group).await, &c.agent_id).as_deref()
            == Some("banned")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "C did not apply its own ban within 60 s: {}",
            members(&client, &c, &group).await
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // Wait until A's epoch has rotated past the pre-ban epoch, then post once
    // with a body unique to the rotated epoch, so no earlier attempt can
    // satisfy B's history check.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let epoch = current_epoch(&client, &a, &group).await;
        if epoch > epoch_before_ban {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "A's epoch did not rotate after banning C (still {epoch_before_ban})"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    // Snapshot C's history row count before A posts in the rotated epoch so an
    // undecodable (Value::Null) row stored on C upon broadcast is caught too.
    let c_rows_before_post_ban = history(&client, &c, &group).await.len();
    let post_ban_body = "post-ban owner post from A #2465";
    let post_ban_sent = secure_send(&client, &a, &a.token, &group, post_ban_body).await;
    let post_ban_epoch = post_ban_sent["secret_epoch"].as_u64().unwrap_or(0);
    assert!(
        post_ban_epoch > epoch_before_ban,
        "A's post-ban send used epoch {post_ban_epoch}, not past the pre-ban epoch {epoch_before_ban}: {post_ban_sent}"
    );
    wait_for_history_row(&client, "B", &b, &group, post_ban_body, &a.agent_id).await;

    // Watch C for a full 60 s after B's row appears; it must gain no row.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let c_rows = history(&client, &c, &group).await;
        assert!(
            rows_with_body(&c_rows, post_ban_body).is_empty(),
            "banned C ingested the post-ban message: {c_rows:?}"
        );
        assert_eq!(
            c_rows.len(),
            c_rows_before_post_ban,
            "banned C gained history rows after the ban: {c_rows:?}"
        );
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let (status, opened) = decrypt_status(&client, &c, &group, &post_ban_sent).await;
    assert!(
        (400..500).contains(&status) && status != 422 && opened["ok"] == false,
        "banned C's decrypt of the post-ban ciphertext was not a clean refusal: {status} {opened}"
    );
    // B's read of the post-ban message is proven by its decrypted history row
    // above. A later `/secure/decrypt` of the same TreeKEM ciphertext is
    // refused as a replayed message generation, because ingesting it into
    // history already advanced B's ratchet, so it cannot serve as the proof.

    for daemon in [c, b, a] {
        let _ = daemon.handle.shutdown_and_wait().await;
    }
}
