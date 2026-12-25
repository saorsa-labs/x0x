//! Integration tests for Named Groups (invite/join lifecycle).
//!
//! All tests are `#[ignore]` — they require a running x0xd daemon.
//! Run with: cargo nextest run -E 'test(named_group)' -- --ignored
//!
//! Before running: cargo build --release --bin x0xd

use reqwest::StatusCode;
use serde_json::Value;
use std::time::Duration;
use x0x::groups::GroupCard;
use x0x::identity::AgentKeypair;

#[path = "harness/src/cluster.rs"]
mod cluster;
#[path = "harness/src/daemon.rs"]
mod daemon;

use cluster::{pair, pair_with_alice_env, pair_with_bob_env, AgentInstance};
use daemon::DaemonFixture;

async fn daemon() -> DaemonFixture {
    DaemonFixture::start("ng-test").await
}

/// Authenticated client with Bearer token in default headers.
fn authed_client(d: &DaemonFixture) -> reqwest::Client {
    d.authed_client(Duration::from_secs(10))
}

// ===========================================================================
// Helper: create a named group and return (group_id, response_json)
// ===========================================================================

async fn create_group(
    d: &DaemonFixture,
    name: &str,
    description: &str,
    display_name: Option<&str>,
) -> (String, Value) {
    let mut body = serde_json::json!({
        "name": name,
        "description": description,
    });
    if let Some(dn) = display_name {
        body["display_name"] = serde_json::json!(dn);
    }

    let r: Value = authed_client(d)
        .post(d.url("/groups"))
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let group_id = r["group_id"].as_str().unwrap_or_default().to_string();

    (group_id, r)
}

fn fake_agent_id(fill: u8) -> String {
    hex::encode([fill; 32])
}

fn agent_hex(kp: &AgentKeypair) -> String {
    hex::encode(kp.agent_id().as_bytes())
}

fn withdrawn_card_from(card: Value, signer: &AgentKeypair) -> Value {
    let mut card: GroupCard = serde_json::from_value(card).expect("group card json");
    card.withdrawn = true;
    card.revision = card.revision.saturating_add(10);
    card.prev_state_hash = Some(card.state_hash.clone());
    card.state_hash = format!("withdrawn-test-{}", card.revision);
    card.issued_at = card.issued_at.saturating_add(10_000);
    card.updated_at = card.issued_at;
    card.expires_at = card.issued_at.saturating_add(60_000);
    card.sign(signer).expect("sign withdrawn test card");
    serde_json::to_value(card).expect("withdrawn card json")
}

fn signed_test_card(
    group_id: &str,
    owner: &AgentKeypair,
    signer: &AgentKeypair,
    revision: u64,
    withdrawn: bool,
) -> Value {
    let now = 10_000 + revision;
    let owner_hex = agent_hex(owner);
    let policy = x0x::groups::GroupPolicyPreset::PublicRequestSecure.to_policy();
    let mut card = GroupCard {
        group_id: group_id.to_string(),
        name: format!("Stub {group_id}"),
        description: "test stub".to_string(),
        avatar_url: None,
        banner_url: None,
        tags: vec!["withdraw-test".to_string()],
        policy_summary: (&policy).into(),
        owner_agent_id: owner_hex,
        admin_count: 1,
        member_count: 1,
        created_at: now,
        updated_at: now,
        request_access_enabled: true,
        metadata_topic: Some(format!(
            "x0x.group.{}.meta",
            &group_id[..16.min(group_id.len())]
        )),
        revision,
        state_hash: format!("stub-state-{revision}"),
        prev_state_hash: (revision > 1).then(|| format!("stub-state-{}", revision - 1)),
        issued_at: now,
        expires_at: now + 60_000,
        authority_agent_id: String::new(),
        authority_public_key: String::new(),
        withdrawn,
        signature: String::new(),
        delegation: None,
        delegation_floor: None,
    };
    card.sign(signer).expect("sign test card");
    serde_json::to_value(card).expect("test card json")
}

async fn wait_until<F, Fut>(timeout: Duration, mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if check().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn group_state_hash(d: &AgentInstance, group_id: &str) -> Option<String> {
    let body = group_state(d, group_id).await?;
    body["state_hash"].as_str().map(ToString::to_string)
}

async fn group_state(d: &AgentInstance, group_id: &str) -> Option<Value> {
    let resp = d.get(&format!("/groups/{group_id}/state")).await;
    if !resp.status().is_success() {
        return None;
    }
    Some(resp.json().await.unwrap_or_default())
}

/// Wait (bounded) for a path to be removed. The withdrawn/banned state flag
/// can become observable through the API before the TreeKEM snapshot file
/// delete completes, so an immediate `try_exists` assert races on slower CI
/// disks — a flake class seen twice on CI (2026-08-19, two different tests,
/// same assertion shape). Bounded: a file that genuinely survives fails with
/// the caller's message after the timeout.
async fn wait_until_gone(path: &std::path::Path, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(false) = tokio::fs::try_exists(path).await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

// ===========================================================================
// 1. Create Named Group
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_create() {
    let d = daemon().await;
    let (group_id, r) = create_group(&d, "Alpha Team", "Our first group", Some("Alice")).await;

    assert_eq!(r["ok"], true, "create response: {r:?}");
    assert!(!group_id.is_empty(), "group_id should be non-empty");
    assert_eq!(r["name"], "Alpha Team");
    assert!(r["chat_topic"].is_string(), "chat_topic should be returned");

    // Cleanup
    authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
}

// ===========================================================================
// 2. List Groups
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_list() {
    let d = daemon().await;
    let (g1, _) = create_group(&d, "List-Group-A", "", None).await;
    let (g2, _) = create_group(&d, "List-Group-B", "", None).await;

    let r: Value = authed_client(&d)
        .get(d.url("/groups"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(r["ok"], true);
    let groups = r["groups"].as_array().unwrap();
    assert!(
        groups.len() >= 2,
        "expected at least 2 groups, got {}",
        groups.len()
    );

    let names: Vec<&str> = groups.iter().filter_map(|g| g["name"].as_str()).collect();
    assert!(
        names.contains(&"List-Group-A"),
        "List-Group-A not found in {names:?}"
    );
    assert!(
        names.contains(&"List-Group-B"),
        "List-Group-B not found in {names:?}"
    );

    // Cleanup
    for gid in [&g1, &g2] {
        authed_client(&d)
            .delete(d.url(&format!("/groups/{gid}")))
            .send()
            .await
            .unwrap();
    }
}

// ===========================================================================
// 3. Group Info
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_info() {
    let d = daemon().await;
    let (group_id, _) = create_group(&d, "Info Group", "detailed info", Some("Creator")).await;

    let r: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(r["ok"], true, "get group info: {r:?}");
    assert_eq!(r["name"], "Info Group");
    assert_eq!(r["description"], "detailed info");
    assert!(r["creator"].is_string(), "creator should be present");
    assert!(r["created_at"].is_u64(), "created_at should be a timestamp");
    assert!(r["chat_topic"].is_string(), "chat_topic should be present");
    assert!(
        r["metadata_topic"].is_string(),
        "metadata_topic should be present"
    );
    assert!(r["members"].is_array(), "members should be an array");

    // The creator should appear in members with their display name
    let members = r["members"].as_array().unwrap();
    let creator_member = members.iter().find(|m| m["display_name"] == "Creator");
    assert!(
        creator_member.is_some(),
        "creator 'Creator' not found in members: {members:?}"
    );

    // Cleanup
    authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
}

// ===========================================================================
// 4. Named-group members endpoint
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_members_endpoint() {
    let d = daemon().await;
    let (group_id, _) = create_group(&d, "Members Group", "", Some("Creator")).await;

    let r: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}/members")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(r["ok"], true, "members response: {r:?}");
    assert!(r["member_count"].as_u64().unwrap_or(0) >= 1);
    let members = r["members"].as_array().unwrap();
    assert!(members.iter().any(|m| m["display_name"] == "Creator"));

    authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
}

// ===========================================================================
// 5. Add/remove named-group member (local roster semantics)
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_add_remove_member_local() {
    let d = daemon().await;
    // Direct roster add-by-agent_id is a non-secure-plane operation. Since
    // ADR-0012 made `private_secure` (the default preset) secure-by-default
    // TreeKEM — where a direct add correctly requires the target's KeyPackage —
    // this local-roster-semantics test uses a `public_open` (GSS) group, where
    // adding a member by agent_id alone is the valid operation under test.
    let create_r: Value = authed_client(&d)
        .post(d.url("/groups"))
        .json(&serde_json::json!({
            "name": "Roster Group",
            "description": "",
            "display_name": "Owner",
            "preset": "public_open"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let group_id = create_r["group_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        !group_id.is_empty(),
        "create public_open group: {create_r:?}"
    );
    let fake_member = fake_agent_id(0x42);

    let add_r: Value = authed_client(&d)
        .post(d.url(&format!("/groups/{group_id}/members")))
        .json(&serde_json::json!({
            "agent_id": fake_member,
            "display_name": "Remote Bob"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(add_r["ok"], true, "add member response: {add_r:?}");

    let members_r: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}/members")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let members = members_r["members"].as_array().unwrap();
    assert!(members.iter().any(|m| m["agent_id"] == fake_member));
    assert!(members.iter().any(|m| m["display_name"] == "Remote Bob"));

    let del_r: Value = authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}/members/{fake_member}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_r["ok"], true, "remove member response: {del_r:?}");

    let members_after: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}/members")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let after = members_after["members"].as_array().unwrap();
    assert!(!after.iter().any(|m| m["agent_id"] == fake_member));

    authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
}

// ===========================================================================
// 6. Generate Invite
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_generate_invite() {
    let d = daemon().await;
    let (group_id, _) = create_group(&d, "Invite Group", "", None).await;

    let r: Value = authed_client(&d)
        .post(d.url(&format!("/groups/{group_id}/invite")))
        .json(&serde_json::json!({"expiry_secs": 3600}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(r["ok"], true, "create invite: {r:?}");
    let invite_link = r["invite_link"].as_str().unwrap();
    assert!(
        invite_link.starts_with("x0x://invite/"),
        "invite_link should start with x0x://invite/, got: {invite_link}"
    );
    assert_eq!(r["group_id"], group_id);
    assert_eq!(r["group_name"], "Invite Group");
    assert!(r["expires_at"].is_u64(), "expires_at should be present");

    // Cleanup
    authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
}

// ===========================================================================
// 5. Join via Invite
// ===========================================================================

/// Since both alice and bob share a single daemon in this test suite,
/// we test the join flow by: (a) creating a group, (b) installing a backup
/// admin, (c) generating an invite, (d) leaving as a non-sole-member, and
/// (e) joining back via the invite. This exercises the full invite/join
/// codepath on a single daemon.
#[tokio::test]
#[ignore]
async fn named_group_join_via_invite() {
    let d = daemon().await;
    // This single-daemon rejoin path needs a local roster backup admin. Use a
    // public_open (GSS) group because direct add-by-agent_id is valid there;
    // private_secure TreeKEM groups require the target's KeyPackage instead.
    let create_r: Value = authed_client(&d)
        .post(d.url("/groups"))
        .json(&serde_json::json!({
            "name": "Join Test Group",
            "description": "",
            "display_name": "Alice",
            "preset": "public_open"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let group_id = create_r["group_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        !group_id.is_empty(),
        "create public_open group: {create_r:?}"
    );

    let backup_admin = fake_agent_id(0x44);
    let add_admin_r: Value = authed_client(&d)
        .post(d.url(&format!("/groups/{group_id}/members")))
        .json(&serde_json::json!({
            "agent_id": backup_admin,
            "display_name": "Backup Admin"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        add_admin_r["ok"], true,
        "add admin response: {add_admin_r:?}"
    );

    let promote_admin: Value = authed_client(&d)
        .patch(d.url(&format!("/groups/{group_id}/members/{backup_admin}/role")))
        .json(&serde_json::json!({ "role": "admin" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        promote_admin["ok"], true,
        "promote admin response: {promote_admin:?}"
    );

    // Generate invite before the successful non-sole-admin self-leave.
    let invite_resp: Value = authed_client(&d)
        .post(d.url(&format!("/groups/{group_id}/invite")))
        .json(&serde_json::json!({"expiry_secs": 3600}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        invite_resp["ok"], true,
        "create invite response: {invite_resp:?}"
    );
    let invite_link = invite_resp["invite_link"].as_str().unwrap().to_string();

    // Alice can leave once another active admin remains in the roster.
    let leave_resp = authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
    assert_eq!(leave_resp.status(), StatusCode::OK);
    let leave_r: Value = leave_resp.json().await.unwrap();
    assert_eq!(leave_r["ok"], true, "leave response: {leave_r:?}");

    // Join via invite
    let join_r: Value = authed_client(&d)
        .post(d.url("/groups/join"))
        .json(&serde_json::json!({
            "invite": invite_link,
            "display_name": "Bob"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(join_r["ok"], true, "join response: {join_r:?}");
    assert_eq!(join_r["group_name"], "Join Test Group");
    assert!(join_r["chat_topic"].is_string());

    // Verify group exists after join
    let info_r: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_r["ok"], true);

    // Cleanup
    authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
}

// ===========================================================================
// 6. Display Name
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_display_name() {
    let d = daemon().await;
    let (group_id, _) = create_group(&d, "Display Name Group", "", None).await;

    // Set display name
    let r: Value = authed_client(&d)
        .put(d.url(&format!("/groups/{group_id}/display-name")))
        .json(&serde_json::json!({"name": "Fancy Alice"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(r["ok"], true, "set display name: {r:?}");
    assert_eq!(r["display_name"], "Fancy Alice");

    // Verify via group info
    let info: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let members = info["members"].as_array().unwrap();
    let found = members.iter().any(|m| m["display_name"] == "Fancy Alice");
    assert!(
        found,
        "display name 'Fancy Alice' not found in members: {members:?}"
    );

    // Cleanup
    authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
}

// ===========================================================================
// 7. Leave Group
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_leave() {
    let d = daemon().await;
    let (group_id, _) = create_group(&d, "Leave Group", "", None).await;

    // #369: a sole-member self-leave IS a group deletion — the last-admin
    // precheck's empty remainder must not strand an undisposable group.
    let leave_resp = authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
    assert_eq!(leave_resp.status(), StatusCode::OK);
    let r: Value = leave_resp.json().await.unwrap();
    assert_eq!(r["ok"], true, "sole-member delete response: {r:?}");
    assert_eq!(r["deleted"].as_str(), Some("Leave Group"));
    assert!(
        r.get("left").is_none(),
        "delete must not answer as a plain leave: {r:?}"
    );

    // The sole-member delete retains a withdrawn tombstone, exactly like the
    // explicit withdraw endpoint.
    let state_r: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}/state")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state_r["withdrawn"], true, "withdrawn state: {state_r:?}");

    // The explicit delete/withdraw endpoint keeps its own contract on a live
    // sole-member group.
    let (second_id, _) = create_group(&d, "Withdraw Group", "", None).await;
    let delete_r: Value = authed_client(&d)
        .post(d.url(&format!("/groups/{second_id}/state/withdraw")))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(delete_r["ok"], true, "delete response: {delete_r:?}");

    let second_state_r: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{second_id}/state")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let list_r: Value = authed_client(&d)
        .get(d.url("/groups"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let names: Vec<&str> = list_r["groups"]
        .as_array()
        .expect("groups array")
        .iter()
        .filter_map(|g| g["name"].as_str())
        .collect();
    assert!(
        !names.contains(&"Leave Group"),
        "withdrawn tombstone must not appear in GET /groups: {names:?}"
    );

    let detail_r: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        detail_r["withdrawn"], true,
        "tombstone detail must carry withdrawn:true: {detail_r:?}"
    );
    assert_eq!(
        second_state_r["withdrawn"], true,
        "withdrawn state: {second_state_r:?}"
    );
}

// ===========================================================================
// 8. Rejoin After Leave
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_rejoin_after_leave() {
    let d = daemon().await;
    // Uses a public_open (GSS) group: on a non-secure group, rejoin-via-invite
    // restores the joiner into the local roster synchronously. The default
    // private_secure preset is now secure-by-default TreeKEM (ADR-0012), where
    // the join awaits the anchor's authoritative MemberAdded — a different flow
    // than this single-daemon roster-restore test exercises.
    let create_r: Value = authed_client(&d)
        .post(d.url("/groups"))
        .json(&serde_json::json!({
            "name": "Rejoin Group",
            "description": "",
            "display_name": "Alice",
            "preset": "public_open"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let group_id = create_r["group_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        !group_id.is_empty(),
        "create public_open group: {create_r:?}"
    );

    let backup_admin = fake_agent_id(0x43);
    let add_admin_r: Value = authed_client(&d)
        .post(d.url(&format!("/groups/{group_id}/members")))
        .json(&serde_json::json!({
            "agent_id": backup_admin,
            "display_name": "Backup Admin"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        add_admin_r["ok"], true,
        "add admin response: {add_admin_r:?}"
    );

    let promote_admin: Value = authed_client(&d)
        .patch(d.url(&format!("/groups/{group_id}/members/{backup_admin}/role")))
        .json(&serde_json::json!({ "role": "admin" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        promote_admin["ok"], true,
        "promote admin response: {promote_admin:?}"
    );

    // Generate invite before the successful non-sole-admin leave.
    let invite_resp: Value = authed_client(&d)
        .post(d.url(&format!("/groups/{group_id}/invite")))
        .json(&serde_json::json!({"expiry_secs": 3600}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let invite_link = invite_resp["invite_link"].as_str().unwrap().to_string();

    // Leave now succeeds because another active admin remains in the roster.
    let leave_r: Value = authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(leave_r["ok"], true);

    // Verify gone
    let gone_r = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
    assert_eq!(gone_r.status(), StatusCode::NOT_FOUND);

    // Rejoin via invite
    let join_r: Value = authed_client(&d)
        .post(d.url("/groups/join"))
        .json(&serde_json::json!({
            "invite": invite_link,
            "display_name": "Alice Returned"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(join_r["ok"], true, "rejoin response: {join_r:?}");
    assert_eq!(join_r["group_name"], "Rejoin Group");

    // Verify group info is restored
    let info: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["ok"], true);
    assert_eq!(info["name"], "Rejoin Group");

    let members = info["members"].as_array().unwrap();
    let found = members
        .iter()
        .any(|m| m["display_name"] == "Alice Returned");
    assert!(
        found,
        "'Alice Returned' not in members after rejoin: {members:?}"
    );

    // Cleanup
    authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
}

// ===========================================================================
// 9. Multiple Members with display names
// ===========================================================================

/// Exercise member tracking with two real daemon identities and verify group
/// info retains distinct display names for both members after an invite join.
#[tokio::test]
#[ignore]
async fn named_group_multiple_display_names() {
    let pair = pair().await;
    let alice = &pair.alice;
    let bob = &pair.bob;

    let alice_agent_id = alice.agent_id().await;
    let bob_agent_id = bob.agent_id().await;

    let create: Value = alice
        .post(
            "/groups",
            // Hidden and MlsEncrypted groups, including the default preset,
            // keep display names off the wire (#2499).
            serde_json::json!({
                "name": "Multi-Name Group",
                "display_name": "Alice",
                "preset": "public_open"
            }),
        )
        .await
        .json()
        .await
        .unwrap_or_default();
    assert_eq!(create["ok"], true, "create response: {create:?}");
    let group_id = create["group_id"].as_str().unwrap_or_default().to_string();
    assert!(
        !group_id.is_empty(),
        "group_id should be present: {create:?}"
    );

    let invite: Value = alice
        .post(&format!("/groups/{group_id}/invite"), serde_json::json!({}))
        .await
        .json()
        .await
        .unwrap_or_default();
    let invite_link = invite["invite_link"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        !invite_link.is_empty(),
        "invite link should be present: {invite:?}"
    );

    let bob_join: Value = bob
        .post(
            "/groups/join",
            serde_json::json!({"invite": invite_link, "display_name": "Bob"}),
        )
        .await
        .json()
        .await
        .unwrap_or_default();
    assert_eq!(bob_join["ok"], true, "join response: {bob_join:?}");
    let bob_group_id = bob_join["group_id"]
        .as_str()
        .unwrap_or(&group_id)
        .to_string();

    let alice_sees_both_names = wait_until(Duration::from_secs(30), || async {
        let info: Value = alice
            .get(&format!("/groups/{group_id}"))
            .await
            .json()
            .await
            .unwrap_or_default();
        info["members"]
            .as_array()
            .map(|members| {
                let has_alice = members
                    .iter()
                    .any(|m| m["agent_id"] == alice_agent_id && m["display_name"] == "Alice");
                let has_bob = members
                    .iter()
                    .any(|m| m["agent_id"] == bob_agent_id && m["display_name"] == "Bob");
                members.len() >= 2 && has_alice && has_bob
            })
            .unwrap_or(false)
    })
    .await;
    assert!(
        alice_sees_both_names,
        "alice never observed distinct Alice and Bob display names"
    );

    let _ = alice.delete(&format!("/groups/{group_id}")).await;
    let _ = bob.delete(&format!("/groups/{bob_group_id}")).await;
}

// ===========================================================================
// 10. Invalid Invite
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_join_invalid_invite() {
    let d = daemon().await;

    // Garbage string
    let r = authed_client(&d)
        .post(d.url("/groups/join"))
        .json(&serde_json::json!({"invite": "this-is-not-a-valid-invite!!!"}))
        .send()
        .await
        .unwrap();

    assert_eq!(
        r.status(),
        StatusCode::BAD_REQUEST,
        "garbage invite should return 400"
    );

    let body: Value = r.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert!(
        body["error"].as_str().unwrap().contains("invalid"),
        "error should mention 'invalid': {:?}",
        body["error"]
    );
}

// ===========================================================================
// 11. Invite for non-existent group returns 404
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_invite_nonexistent() {
    let d = daemon().await;

    let r = authed_client(&d)
        .post(d.url("/groups/nonexistent-group-id/invite"))
        .json(&serde_json::json!({"expiry_secs": 3600}))
        .send()
        .await
        .unwrap();

    assert_eq!(
        r.status(),
        StatusCode::NOT_FOUND,
        "invite for missing group should return 404"
    );
}

// ===========================================================================
// 12. Get info for non-existent group returns 404
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_info_nonexistent() {
    let d = daemon().await;

    let r = authed_client(&d)
        .get(d.url("/groups/does-not-exist"))
        .send()
        .await
        .unwrap();

    assert_eq!(
        r.status(),
        StatusCode::NOT_FOUND,
        "info for missing group should return 404"
    );
}

// ===========================================================================
// 13. Leave non-existent group returns 404
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_leave_nonexistent() {
    let d = daemon().await;

    let r = authed_client(&d)
        .delete(d.url("/groups/does-not-exist"))
        .send()
        .await
        .unwrap();

    assert_eq!(
        r.status(),
        StatusCode::NOT_FOUND,
        "leave for missing group should return 404"
    );
}

// ===========================================================================
// 14. Set display name on non-existent group returns 404
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_display_name_nonexistent() {
    let d = daemon().await;

    let r = authed_client(&d)
        .put(d.url("/groups/does-not-exist/display-name"))
        .json(&serde_json::json!({"name": "Nobody"}))
        .send()
        .await
        .unwrap();

    assert_eq!(
        r.status(),
        StatusCode::NOT_FOUND,
        "set display name for missing group should return 404"
    );
}

// ===========================================================================
// 15. Create group with default (no) expiry invite
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_invite_no_expiry() {
    let d = daemon().await;
    let (group_id, _) = create_group(&d, "No-Expiry Group", "", None).await;

    // Generate invite with expiry_secs = 0 (never expires)
    let r: Value = authed_client(&d)
        .post(d.url(&format!("/groups/{group_id}/invite")))
        .json(&serde_json::json!({"expiry_secs": 0}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(r["ok"], true, "no-expiry invite: {r:?}");
    assert_eq!(
        r["expires_at"], 0,
        "expires_at should be 0 for never-expiring invite"
    );

    // Cleanup
    authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
}

// ===========================================================================
// 16. Create group without optional fields
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_create_minimal() {
    let d = daemon().await;

    // Minimal: only name required
    let r: Value = authed_client(&d)
        .post(d.url("/groups"))
        .json(&serde_json::json!({"name": "Minimal Group"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(r["ok"], true, "minimal create: {r:?}");
    let group_id = r["group_id"].as_str().unwrap();
    assert!(!group_id.is_empty());

    // Cleanup
    authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
}

// ===========================================================================
// 17. Full lifecycle: create -> invite/list -> display-name -> leave rejection -> delete
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_full_lifecycle() {
    let d = daemon().await;

    // Step 1: Create
    let (group_id, create_r) =
        create_group(&d, "Lifecycle Group", "full test", Some("Creator")).await;
    assert_eq!(create_r["ok"], true);

    // Step 2: Get info
    let info: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["ok"], true);
    assert_eq!(info["name"], "Lifecycle Group");

    // Step 3: Generate invite
    let invite_r: Value = authed_client(&d)
        .post(d.url(&format!("/groups/{group_id}/invite")))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(invite_r["ok"], true);
    let invite_link = invite_r["invite_link"].as_str().unwrap().to_string();
    assert!(!invite_link.is_empty(), "invite link should be returned");

    // Step 4: Appears in list
    let list_r: Value = authed_client(&d)
        .get(d.url("/groups"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let groups = list_r["groups"].as_array().unwrap();
    let found = groups.iter().any(|g| g["group_id"] == group_id);
    assert!(found, "group should appear in list");

    // Step 5: Update display name
    let dn_r: Value = authed_client(&d)
        .put(d.url(&format!("/groups/{group_id}/display-name")))
        .json(&serde_json::json!({"name": "Final Name"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dn_r["ok"], true);

    // Step 6: Verify display name via group info
    let updated_info: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated_info["ok"], true);
    let members = updated_info["members"].as_array().unwrap();
    let has_final = members.iter().any(|m| m["display_name"] == "Final Name");
    assert!(has_final, "'Final Name' not in members: {members:?}");

    // Step 7: sole-member DELETE is a deletion (#369) — the creator is the
    // only member, so the self-leave routes to the terminal withdrawal flow
    // instead of 409ing on the empty post-removal remainder.
    let leave_resp = authed_client(&d)
        .delete(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
    assert_eq!(leave_resp.status(), StatusCode::OK);
    let leave_r: Value = leave_resp.json().await.unwrap();
    assert_eq!(
        leave_r["ok"], true,
        "sole-member delete response: {leave_r:?}"
    );
    assert_eq!(leave_r["deleted"].as_str(), Some("Lifecycle Group"));
    assert!(
        leave_r.get("left").is_none(),
        "delete must not answer as a plain leave: {leave_r:?}"
    );

    // Step 8: the deletion retains a withdrawn terminality marker.
    let marker_resp = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}")))
        .send()
        .await
        .unwrap();
    assert_eq!(marker_resp.status(), StatusCode::OK);
    let marker_info: Value = marker_resp.json().await.unwrap();
    assert_eq!(
        marker_info["ok"], true,
        "withdrawn tombstone: {marker_info:?}"
    );
    assert_eq!(marker_info["group_id"], group_id);

    let state_r: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}/state")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state_r["ok"], true, "withdrawn state: {state_r:?}");
    assert_eq!(state_r["withdrawn"], true, "withdrawn state: {state_r:?}");
}

// ===========================================================================
// 20. Creator removal propagates to removed peer
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_creator_removal_propagates_to_removed_peer() {
    let pair = pair().await;
    let alice = &pair.alice;
    let bob = &pair.bob;

    let alice_create: Value = alice
        .post(
            "/groups",
            serde_json::json!({"name":"Authoritative Removal","display_name":"Alice"}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(alice_create["ok"], true);
    let group_id = alice_create["group_id"].as_str().unwrap().to_string();

    let invite: Value = alice
        .post(&format!("/groups/{group_id}/invite"), serde_json::json!({}))
        .await
        .json()
        .await
        .unwrap();
    let invite_link = invite["invite_link"].as_str().unwrap().to_string();

    let bob_join: Value = bob
        .post(
            "/groups/join",
            serde_json::json!({"invite": invite_link, "display_name": "Bob Local"}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(bob_join["ok"], true);
    let bob_group_id = bob_join["group_id"]
        .as_str()
        .unwrap_or(&group_id)
        .to_string();

    let bob_agent_id = bob.agent_id().await;

    let alice_sees_bob = wait_until(Duration::from_secs(30), || async {
        let info: Value = alice
            .get(&format!("/groups/{group_id}/members"))
            .await
            .json()
            .await
            .unwrap_or_default();
        info["members"]
            .as_array()
            .map(|members| members.iter().any(|m| m["agent_id"] == bob_agent_id))
            .unwrap_or(false)
    })
    .await;
    assert!(
        alice_sees_bob,
        "alice never observed bob's invite join before removal"
    );
    let alice_hash = group_state_hash(alice, &group_id)
        .await
        .expect("alice state hash after bob join");
    let bob_caught_up = wait_until(Duration::from_secs(30), || async {
        group_state_hash(bob, &bob_group_id).await.as_deref() == Some(alice_hash.as_str())
    })
    .await;
    assert!(
        bob_caught_up,
        "bob never applied alice's authoritative member add before removal"
    );

    let remove_resp: Value = alice
        .delete(&format!("/groups/{group_id}/members/{bob_agent_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(remove_resp["ok"], true, "remove response: {remove_resp:?}");

    let removed_seen = wait_until(Duration::from_secs(30), || async {
        let resp = bob.get(&format!("/groups/{bob_group_id}")).await;
        resp.status() == StatusCode::NOT_FOUND
    })
    .await;
    assert!(
        removed_seen,
        "bob never observed creator removal of the space"
    );

    let _ = alice.delete(&format!("/groups/{group_id}")).await;
}

// ===========================================================================
// 22. Invite join preserves genesis creation nonce
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_invite_join_preserves_genesis_creation_nonce() {
    let pair = pair().await;
    let alice = &pair.alice;
    let bob = &pair.bob;

    let create: Value = alice
        .post(
            "/groups",
            serde_json::json!({
                "name": "Invite Genesis Parity",
                "description": "invite should preserve genesis creation nonce",
                "display_name": "Alice"
            }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(create["ok"], true, "create response: {create:?}");
    let group_id = create["group_id"].as_str().unwrap().to_string();

    let alice_state: Value = alice
        .get(&format!("/groups/{group_id}/state"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(alice_state["ok"], true, "alice state: {alice_state:?}");
    let alice_nonce = alice_state["genesis"]["creation_nonce"]
        .as_str()
        .unwrap()
        .to_string();
    let alice_stable = alice_state["genesis"]["group_id"]
        .as_str()
        .unwrap()
        .to_string();

    let invite: Value = alice
        .post(&format!("/groups/{group_id}/invite"), serde_json::json!({}))
        .await
        .json()
        .await
        .unwrap();
    let invite_link = invite["invite_link"].as_str().unwrap().to_string();

    let bob_join: Value = bob
        .post(
            "/groups/join",
            serde_json::json!({"invite": invite_link, "display_name": "Bob"}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(bob_join["ok"], true, "bob join: {bob_join:?}");
    let bob_group_id = bob_join["group_id"].as_str().unwrap().to_string();

    let bob_state: Value = bob
        .get(&format!("/groups/{bob_group_id}/state"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(bob_state["ok"], true, "bob state: {bob_state:?}");
    let bob_nonce = bob_state["genesis"]["creation_nonce"]
        .as_str()
        .unwrap()
        .to_string();
    let bob_stable = bob_state["genesis"]["group_id"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        bob_nonce, alice_nonce,
        "invite join must preserve genesis nonce"
    );
    assert_eq!(
        bob_stable, alice_stable,
        "invite join must preserve stable group id"
    );

    let _ = alice.delete(&format!("/groups/{group_id}")).await;
}

// ===========================================================================
// 23. Imported card bootstrap hint is signature-bound
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_import_rejects_tampered_metadata_topic() {
    let pair = pair().await;
    let alice = &pair.alice;
    let bob = &pair.bob;

    let create: Value = alice
        .post(
            "/groups",
            serde_json::json!({
                "name": "Tamper-Proof Import",
                "description": "bootstrap hint must be signed",
                "preset": "public_request_secure"
            }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(create["ok"], true, "create response: {create:?}");
    let group_id = create["group_id"].as_str().unwrap().to_string();

    let card: Value = alice
        .get(&format!("/groups/cards/{group_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert!(card["signature"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(card["metadata_topic"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));

    let mut tampered = card.clone();
    tampered["metadata_topic"] = serde_json::json!("x0x.group.evil.meta");

    let resp = bob.post("/groups/cards/import", tampered).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false, "import body: {body:?}");
    assert!(body["error"]
        .as_str()
        .unwrap_or_default()
        .contains("invalid signed card"));

    let _ = alice.delete(&format!("/groups/{group_id}")).await;
}

#[tokio::test]
#[ignore]
async fn withdrawn_card_from_non_admin_does_not_terminate_live_keyed_group() {
    let d = daemon().await;
    let create: Value = authed_client(&d)
        .post(d.url("/groups"))
        .json(&serde_json::json!({
            "name": "Non-admin withdrawn card guard",
            "description": "live keyed group must survive",
            "preset": "public_request_secure"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(create["ok"], true, "create response: {create:?}");
    let group_id = create["group_id"].as_str().unwrap().to_string();
    let card: Value = authed_client(&d)
        .get(d.url(&format!("/groups/cards/{group_id}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let outsider = AgentKeypair::generate().unwrap();
    let withdrawn = withdrawn_card_from(card, &outsider);

    let import = authed_client(&d)
        .post(d.url("/groups/cards/import"))
        .json(&withdrawn)
        .send()
        .await
        .unwrap();
    assert_eq!(import.status(), StatusCode::CONFLICT);

    let state: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}/state")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state["withdrawn"], false, "state after import: {state:?}");

    let named_groups: Value = serde_json::from_str(
        &tokio::fs::read_to_string(d.data_dir().join("named_groups.json"))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        named_groups[group_id.as_str()]["shared_secret"].is_array(),
        "non-admin withdrawn card must not wipe GSS secret: {named_groups:?}"
    );
}

#[tokio::test]
#[ignore]
async fn withdrawn_card_from_roster_admin_does_not_terminate_live_keyed_group() {
    let d = daemon().await;
    let admin = AgentKeypair::generate().unwrap();
    let admin_hex = agent_hex(&admin);
    let create: Value = authed_client(&d)
        .post(d.url("/groups"))
        .json(&serde_json::json!({
            "name": "Admin withdrawn card guard",
            "description": "live keyed group must require signed terminal commit",
            "preset": "public_request_secure"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(create["ok"], true, "create response: {create:?}");
    let group_id = create["group_id"].as_str().unwrap().to_string();

    let add: Value = authed_client(&d)
        .post(d.url(&format!("/groups/{group_id}/members")))
        .json(&serde_json::json!({ "agent_id": admin_hex, "display_name": "Card Admin" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(add["ok"], true, "add response: {add:?}");
    let promote = authed_client(&d)
        .patch(d.url(&format!("/groups/{group_id}/members/{admin_hex}/role")))
        .json(&serde_json::json!({ "role": "admin" }))
        .send()
        .await
        .unwrap();
    assert_eq!(promote.status(), StatusCode::OK);

    let card: Value = authed_client(&d)
        .get(d.url(&format!("/groups/cards/{group_id}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let withdrawn = withdrawn_card_from(card, &admin);
    let import = authed_client(&d)
        .post(d.url("/groups/cards/import"))
        .json(&withdrawn)
        .send()
        .await
        .unwrap();
    assert_eq!(import.status(), StatusCode::OK);

    let state: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}/state")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state["withdrawn"], false, "state after import: {state:?}");
    let named_groups: Value = serde_json::from_str(
        &tokio::fs::read_to_string(d.data_dir().join("named_groups.json"))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        named_groups[group_id.as_str()]["shared_secret"].is_array(),
        "admin-signed withdrawn card alone must not wipe live GSS secret; signed terminal GroupStateCommit is required: {named_groups:?}"
    );
}

#[tokio::test]
#[ignore]
async fn withdrawn_card_supersedes_keyless_discovery_stub() {
    let d = daemon().await;
    let owner = AgentKeypair::generate().unwrap();
    let outsider = AgentKeypair::generate().unwrap();
    let group_id = "cafe".repeat(16);
    let live_card = signed_test_card(&group_id, &owner, &owner, 1, false);
    let import_live = authed_client(&d)
        .post(d.url("/groups/cards/import"))
        .json(&live_card)
        .send()
        .await
        .unwrap();
    assert_eq!(import_live.status(), StatusCode::OK);

    let outsider_withdrawn = signed_test_card(&group_id, &owner, &outsider, 2, true);
    let import_outsider = authed_client(&d)
        .post(d.url("/groups/cards/import"))
        .json(&outsider_withdrawn)
        .send()
        .await
        .unwrap();
    // 200 holds only because signed_test_card uses 1970 timestamps, so the
    // cached live card has already expired before the withdrawal verdict.
    assert_eq!(import_outsider.status(), StatusCode::OK);

    let state_after_outsider: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}/state")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        state_after_outsider["withdrawn"], false,
        "outsider-signed withdrawn card must not withdraw stub: {state_after_outsider:?}"
    );

    let withdrawn_card = signed_test_card(&group_id, &owner, &owner, 3, true);
    let import_withdrawn = authed_client(&d)
        .post(d.url("/groups/cards/import"))
        .json(&withdrawn_card)
        .send()
        .await
        .unwrap();
    assert_eq!(import_withdrawn.status(), StatusCode::OK);

    let state: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}/state")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state["withdrawn"], true, "stub state: {state:?}");
}

// ===========================================================================
// 21. Admin delete propagates to peers after creator DELETE stays self-leave
// ===========================================================================

#[tokio::test]
#[ignore]
async fn named_group_admin_delete_propagates_to_peer_after_creator_delete_409() {
    let pair = pair().await;
    let alice = &pair.alice;
    let bob = &pair.bob;

    let alice_create: Value = alice
        .post(
            "/groups",
            serde_json::json!({"name":"Authoritative Delete","display_name":"Alice"}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(alice_create["ok"], true);
    let group_id = alice_create["group_id"].as_str().unwrap().to_string();
    let alice_state = group_state(alice, &group_id).await;
    assert!(
        alice_state.is_some(),
        "alice state missing after default private_secure create"
    );
    let Some(alice_state) = alice_state else {
        return;
    };
    assert!(
        alice_state["security_binding"]
            .as_str()
            .is_some_and(|binding| binding.starts_with("treekem:")),
        "delete propagation regression must exercise a private_secure TreeKEM group: {alice_state:?}"
    );

    let invite: Value = alice
        .post(&format!("/groups/{group_id}/invite"), serde_json::json!({}))
        .await
        .json()
        .await
        .unwrap();
    let invite_link = invite["invite_link"].as_str().unwrap().to_string();

    let bob_join: Value = bob
        .post(
            "/groups/join",
            serde_json::json!({"invite": invite_link, "display_name": "Bob Local"}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(bob_join["ok"], true);
    let bob_group_id = bob_join["group_id"]
        .as_str()
        .unwrap_or(&group_id)
        .to_string();

    let bob_agent_id = bob.agent_id().await;

    let alice_sees_bob = wait_until(Duration::from_secs(30), || async {
        let info: Value = alice
            .get(&format!("/groups/{group_id}/members"))
            .await
            .json()
            .await
            .unwrap_or_default();
        info["members"]
            .as_array()
            .map(|members| members.iter().any(|m| m["agent_id"] == bob_agent_id))
            .unwrap_or(false)
    })
    .await;
    assert!(
        alice_sees_bob,
        "alice never observed bob's invite join before delete checks"
    );
    let alice_hash = group_state_hash(alice, &group_id)
        .await
        .expect("alice state hash after bob join");
    let bob_caught_up = wait_until(Duration::from_secs(30), || async {
        group_state_hash(bob, &bob_group_id).await.as_deref() == Some(alice_hash.as_str())
    })
    .await;
    assert!(
        bob_caught_up,
        "bob never applied alice's authoritative member add before delete checks"
    );

    let delete_resp = alice.delete(&format!("/groups/{group_id}")).await;
    assert_eq!(delete_resp.status(), StatusCode::CONFLICT);
    let delete_body: Value = delete_resp.json().await.unwrap();
    assert_eq!(
        delete_body["error"].as_str(),
        Some("a group must always have at least one admin; make another member an admin before leaving"),
        "creator DELETE must remain pure self-leave: {delete_body:?}"
    );
    assert!(
        group_state(alice, &group_id).await.is_some(),
        "rejected creator DELETE must not remove alice's local group"
    );
    assert!(
        group_state(bob, &bob_group_id).await.is_some(),
        "rejected creator DELETE must not delete bob's group"
    );

    let promote: Value = alice
        .patch(
            &format!("/groups/{group_id}/members/{bob_agent_id}/role"),
            serde_json::json!({ "role": "admin" }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(promote["ok"], true, "promote response: {promote:?}");

    let promoted_hash = group_state_hash(alice, &group_id)
        .await
        .expect("alice state hash after bob promotion");
    let bob_promoted = wait_until(Duration::from_secs(30), || async {
        let caught_up =
            group_state_hash(bob, &bob_group_id).await.as_deref() == Some(promoted_hash.as_str());
        let members: Value = bob
            .get(&format!("/groups/{bob_group_id}/members"))
            .await
            .json()
            .await
            .unwrap_or_default();
        let has_admin_role = members["members"]
            .as_array()
            .map(|members| {
                members
                    .iter()
                    .any(|m| m["agent_id"] == bob_agent_id && m["role"] == "admin")
            })
            .unwrap_or(false);
        caught_up && has_admin_role
    })
    .await;
    assert!(bob_promoted, "bob never observed his admin promotion");

    let delete: Value = bob
        .post(
            &format!("/groups/{bob_group_id}/state/withdraw"),
            serde_json::json!({}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(delete["ok"], true, "delete response: {delete:?}");

    let bob_withdrawn = group_state(bob, &bob_group_id)
        .await
        .expect("deleting admin should retain terminal state");
    assert_eq!(
        bob_withdrawn["withdrawn"], true,
        "bob state: {bob_withdrawn:?}"
    );
    let bob_encrypt = bob
        .post(
            &format!("/groups/{bob_group_id}/secure/encrypt"),
            serde_json::json!({ "payload_b64": "aGk=" }),
        )
        .await;
    assert_eq!(
        bob_encrypt.status(),
        StatusCode::CONFLICT,
        "deleter authoring must be rejected after withdrawal"
    );
    assert!(
        wait_until_gone(
            &bob.data_dir()
                .join("treekem")
                .join(format!("{bob_group_id}.snap")),
            Duration::from_secs(10)
        )
        .await,
        "deleting admin TreeKEM snapshot should be wiped"
    );

    let withdrawn_seen = wait_until(Duration::from_secs(30), || async {
        group_state(alice, &group_id)
            .await
            .is_some_and(|state| state["withdrawn"] == true)
    })
    .await;
    assert!(
        withdrawn_seen,
        "alice never observed non-creator admin delete as retained withdrawn tombstone"
    );
    let alice_encrypt = alice
        .post(
            &format!("/groups/{group_id}/secure/encrypt"),
            serde_json::json!({ "payload_b64": "aGk=" }),
        )
        .await;
    assert_eq!(
        alice_encrypt.status(),
        StatusCode::CONFLICT,
        "recipient authoring must be rejected after withdrawal"
    );
    assert!(
        wait_until_gone(
            &alice
                .data_dir()
                .join("treekem")
                .join(format!("{group_id}.snap")),
            Duration::from_secs(10)
        )
        .await,
        "recipient TreeKEM snapshot should be wiped after GroupDeleted"
    );
}

/// Why (#369): once the second member has left, the creator is the sole
/// member and `DELETE /groups/:id` must dispose of the group — it used to
/// 409 on the last-admin precheck's empty remainder, stranding an empty,
/// undisposable group. The delete is the terminal `GroupDeleted` withdrawal:
/// the creator keeps only a withdrawn tombstone with TreeKEM key material
/// wiped. The ex-member already tore down all local state at their own leave
/// (roster record, snapshot, card cache), so the property that matters on
/// their daemon is negative: nothing may resurrect the group afterwards —
/// not the delete's gossip volley, stale discovery cards, nor directory
/// gossip. Their own snapshot must stay wiped.
#[tokio::test]
#[ignore]
async fn sole_member_delete_after_ex_member_leave_disposes_group() {
    let pair = pair().await;
    let alice = &pair.alice;
    let bob = &pair.bob;
    let (group_id, bob_group_id, bob_agent_id) =
        converged_pair_group(alice, bob, "Sole Member Delete").await;

    // The second member leaves first — a plain self-leave answered `left`
    // (two active members, so this is NOT the sole-member delete path).
    let bob_leave_resp = bob.delete(&format!("/groups/{bob_group_id}")).await;
    assert_eq!(bob_leave_resp.status(), StatusCode::OK);
    let bob_leave: Value = bob_leave_resp.json().await.unwrap();
    assert_eq!(bob_leave["ok"], true, "ex-member leave: {bob_leave:?}");
    assert_eq!(bob_leave["left"].as_str(), Some("Sole Member Delete"));
    assert!(
        bob_leave.get("deleted").is_none(),
        "two-member leave must not answer as a delete: {bob_leave:?}"
    );

    // Alice must apply the self-leave before DELETE, or her roster would not
    // be sole-member yet and DELETE would 409 as a plain last-admin leave.
    let bob_gone = wait_until(Duration::from_secs(30), || async {
        let info: Value = alice
            .get(&format!("/groups/{group_id}/members"))
            .await
            .json()
            .await
            .unwrap_or_default();
        info["members"]
            .as_array()
            .map(|members| !members.iter().any(|m| m["agent_id"] == bob_agent_id))
            .unwrap_or(false)
    })
    .await;
    assert!(
        bob_gone,
        "alice never applied bob's self-leave before the delete"
    );

    // Sole-member DELETE disposes of the group instead of 409ing.
    let delete_resp = alice.delete(&format!("/groups/{group_id}")).await;
    assert_eq!(delete_resp.status(), StatusCode::OK);
    let delete_body: Value = delete_resp.json().await.unwrap();
    assert_eq!(delete_body["ok"], true, "creator delete: {delete_body:?}");
    assert_eq!(delete_body["deleted"].as_str(), Some("Sole Member Delete"));

    // Creator keeps only a withdrawn tombstone; key material is wiped.
    let alice_state = group_state(alice, &group_id)
        .await
        .expect("deleting creator should retain terminal state");
    assert_eq!(
        alice_state["withdrawn"], true,
        "alice state: {alice_state:?}"
    );
    assert!(
        wait_until_gone(
            &alice
                .data_dir()
                .join("treekem")
                .join(format!("{group_id}.snap")),
            Duration::from_secs(10)
        )
        .await,
        "creator TreeKEM snapshot should be wiped by sole-member delete"
    );

    // Ex-member: poll for the BAD outcome (resurrection) across a full
    // settle window; it must never happen, and their snapshot stays wiped.
    let bob_resurrected = wait_until(Duration::from_secs(10), || async {
        bob.get(&format!("/groups/{bob_group_id}")).await.status() == StatusCode::OK
    })
    .await;
    assert!(
        !bob_resurrected,
        "ex-member resurrected the deleted group from cache or discovery"
    );
    let bob_still_gone = bob.get(&format!("/groups/{bob_group_id}")).await;
    assert_eq!(bob_still_gone.status(), StatusCode::NOT_FOUND);
    assert!(
        wait_until_gone(
            &bob.data_dir()
                .join("treekem")
                .join(format!("{bob_group_id}.snap")),
            Duration::from_secs(10)
        )
        .await,
        "ex-member TreeKEM snapshot must stay wiped after the delete"
    );
}

// ===========================================================================
// ADR-0016 R2 — last-admin invariant REST pre-check (exact §3 contract)
// ===========================================================================

/// Why: ADR-0016 fixes this REST contract verbatim — demoting the sole
/// admin-or-higher member (here: the creator/admin demoting itself) must
/// return 409 with exactly the §3 error string, and the roster must be
/// left untouched.
#[tokio::test]
#[ignore]
async fn last_admin_rest_self_demote_returns_409_exact_string() {
    let d = daemon().await;
    let (group_id, _) = create_group(&d, "last-admin-409", "sole admin demote", None).await;
    assert!(!group_id.is_empty());

    let agent: Value = authed_client(&d)
        .get(d.url("/agent"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let self_hex = agent["agent_id"].as_str().expect("agent_id").to_string();

    let resp = authed_client(&d)
        .patch(d.url(&format!("/groups/{group_id}/members/{self_hex}/role")))
        .json(&serde_json::json!({ "role": "member" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["error"].as_str(),
        Some("a group must always have at least one admin; make another member an admin first")
    );

    // The roster must be unchanged: the creator still holds admin rank.
    let members: Value = authed_client(&d)
        .get(d.url(&format!("/groups/{group_id}/members")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let still_admin = members["members"]
        .as_array()
        .map(|ms| {
            ms.iter()
                .any(|m| m["agent_id"] == self_hex.as_str() && m["role"] == "admin")
        })
        .unwrap_or(false);
    assert!(
        still_admin,
        "roster mutated by a rejected demote: {members}"
    );

    // Re-asserting admin keeps the admin count at 1 and passes.
    let resp = authed_client(&d)
        .patch(d.url(&format!("/groups/{group_id}/members/{self_hex}/role")))
        .json(&serde_json::json!({ "role": "admin" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// ===========================================================================
// #333 — MemberJoined delivery is at-least-once, not at-most-once
// ===========================================================================

/// Why: the joiner's signed `MemberJoined` is what authorizes the group
/// authority to publish the `MemberAdded` commit. It used to be sent exactly
/// once (a gossip publish plus a handful of best-effort DMs, all warn-and-drop)
/// with no repair path, so losing that volley meant the join silently never
/// completed — the authority had nothing to stage, and the joiner's 2s
/// result-poll could only ever fetch a result that was never going to exist.
///
/// `X0X_TEST_DROP_INITIAL_MEMBER_JOINED` drops bob's entire initial volley, so
/// the only way alice can ever learn of the join is the poll loop's resend arm.
/// If that arm regresses, this test fails; a wider timeout cannot rescue it.
#[tokio::test]
#[ignore]
async fn member_joined_lost_initial_volley_recovers_via_poll_resend() {
    // Bob is the joiner, so only bob's daemon drops the volley — alice must
    // stay a normal authority for this to prove recovery rather than
    // symmetric breakage.
    let pair = pair_with_bob_env(&[("X0X_TEST_DROP_INITIAL_MEMBER_JOINED", "1")]).await;
    let alice = &pair.alice;
    let bob = &pair.bob;

    let alice_create: Value = alice
        .post(
            "/groups",
            serde_json::json!({"name":"Lost MemberJoined","display_name":"Alice"}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        alice_create["ok"], true,
        "create response: {alice_create:?}"
    );
    let group_id = alice_create["group_id"].as_str().unwrap().to_string();

    // The gap is worst on the secure default preset, where the authority's
    // commit also carries TreeKEM key material; pin that we exercise it.
    let alice_state = group_state(alice, &group_id).await;
    assert!(
        alice_state.is_some(),
        "alice state missing after default private_secure create"
    );
    let Some(alice_state) = alice_state else {
        return;
    };
    assert!(
        alice_state["security_binding"]
            .as_str()
            .is_some_and(|binding| binding.starts_with("treekem:")),
        "resend regression must exercise a private_secure TreeKEM group: {alice_state:?}"
    );

    let invite: Value = alice
        .post(&format!("/groups/{group_id}/invite"), serde_json::json!({}))
        .await
        .json()
        .await
        .unwrap();
    let invite_link = invite["invite_link"].as_str().unwrap().to_string();

    let bob_join: Value = bob
        .post(
            "/groups/join",
            serde_json::json!({"invite": invite_link, "display_name": "Bob Local"}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(bob_join["ok"], true, "join response: {bob_join:?}");

    let bob_agent_id = bob.agent_id().await;
    let alice_sees_bob = wait_until(Duration::from_secs(30), || async {
        let info: Value = alice
            .get(&format!("/groups/{group_id}/members"))
            .await
            .json()
            .await
            .unwrap_or_default();
        info["members"]
            .as_array()
            .map(|members| members.iter().any(|m| m["agent_id"] == bob_agent_id))
            .unwrap_or(false)
    })
    .await;
    assert!(
        alice_sees_bob,
        "alice never observed bob's join after the initial MemberJoined volley was dropped; \
         the join-result poll's resend arm did not repair the outbound leg (#333)"
    );

    let _ = alice.delete(&format!("/groups/{group_id}")).await;
}

// ===========================================================================
// #333 C/D — terminal group-control events survive a lost initial volley
// ===========================================================================

/// Compressed stand-in for the production 6/15/30/60s resend schedule, so a
/// regression test observes the repair in seconds rather than a minute. Four
/// attempts, same shape.
// #531: controls cannot be driven by top-level env. pair_with_alice_env
// (tests/harness/src/cluster.rs:527) layers its slice ON TOP of the inherited
// process environment and the isolation namespace filters env besides, so each
// control needs its own fixture and its own compiled selector.
const NO_REDELIVERY_SCHEDULE_MS: &str = "";

const FAST_REDELIVERY_SCHEDULE_MS: &str = "500,1500,4000,8000";

/// Drive alice and bob to a converged two-member private_secure group and
/// return `(alice_group_id, bob_group_id, bob_agent_id)`.
///
/// The #333 C/D tests all start here: the removal and delete hops can only be
/// tested once the peer genuinely holds the group at alice's revision — a
/// `MemberRemoved` commit applied against a stale local revision is rejected on
/// `prev_state_hash`, so parity is load-bearing, not decorative. A join that
/// silently failed must therefore surface as a setup failure, never as a false
/// pass on the hop under test.
///
/// Setup waits use [`SETUP_CONVERGENCE_TIMEOUT`] rather than the suite's
/// standard 30s. This is scaffolding, not the observation: the measured hop
/// keeps the 30s bound, and giving the join room to converge stops the
/// known-flaky invite-join wait (#333 datapoint 2 / #337) from being reported
/// as a failure of the removal or delete path.
const SETUP_CONVERGENCE_TIMEOUT: Duration = Duration::from_secs(60);

async fn converged_pair_group(
    alice: &AgentInstance,
    bob: &AgentInstance,
    name: &str,
) -> (String, String, String) {
    let create: Value = alice
        .post(
            "/groups",
            serde_json::json!({"name": name, "display_name": "Alice"}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(create["ok"], true, "create response: {create:?}");
    let group_id = create["group_id"].as_str().unwrap().to_string();

    let invite: Value = alice
        .post(&format!("/groups/{group_id}/invite"), serde_json::json!({}))
        .await
        .json()
        .await
        .unwrap();
    let invite_link = invite["invite_link"].as_str().unwrap().to_string();

    let bob_join: Value = bob
        .post(
            "/groups/join",
            serde_json::json!({"invite": invite_link, "display_name": "Bob Local"}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(bob_join["ok"], true, "join response: {bob_join:?}");
    let bob_group_id = bob_join["group_id"]
        .as_str()
        .unwrap_or(&group_id)
        .to_string();
    let bob_agent_id = bob.agent_id().await;

    let alice_sees_bob = wait_until(SETUP_CONVERGENCE_TIMEOUT, || async {
        let info: Value = alice
            .get(&format!("/groups/{group_id}/members"))
            .await
            .json()
            .await
            .unwrap_or_default();
        info["members"]
            .as_array()
            .map(|members| members.iter().any(|m| m["agent_id"] == bob_agent_id))
            .unwrap_or(false)
    })
    .await;
    assert!(
        alice_sees_bob,
        "setup precondition failed: alice never observed bob's join, so the \
         terminal-event hop under test was never reachable"
    );

    let alice_hash = group_state_hash(alice, &group_id)
        .await
        .expect("alice state hash after bob join");
    let bob_caught_up = wait_until(SETUP_CONVERGENCE_TIMEOUT, || async {
        group_state_hash(bob, &bob_group_id).await.as_deref() == Some(alice_hash.as_str())
    })
    .await;
    assert!(
        bob_caught_up,
        "setup precondition failed: bob never applied alice's authoritative add"
    );

    (group_id, bob_group_id, bob_agent_id)
}

/// Why: a lost `MemberRemoved` is security-adjacent, not cosmetic — the removed
/// peer keeps its roster entry AND its TreeKEM key material until some later
/// event happens to trigger reactive catch-up, and nothing guarantees one ever
/// does. The hop was one gossip publish plus two best-effort DMs, all
/// warn-and-drop, with no recovery: unlike the join hop there is nothing the
/// removed peer would poll, because not participating is the whole point of
/// being removed.
///
/// `X0X_TEST_DROP_INITIAL_MEMBER_REMOVED` drops alice's entire initial volley,
/// so the bounded resend schedule is the only thing that can deliver the
/// removal. If that schedule regresses, this test fails; a wider timeout cannot
/// rescue it.
#[tokio::test]
#[ignore]
async fn member_removed_lost_initial_volley_recovers_via_bounded_resend() {
    // Alice is the authority, so only her daemon drops the volley and only her
    // schedule is compressed — bob must stay an ordinary recipient for this to
    // prove delivery rather than symmetric breakage.
    let pair = pair_with_alice_env(&[
        ("X0X_TEST_DROP_INITIAL_MEMBER_REMOVED", "1"),
        (
            "X0X_TEST_GROUP_REDELIVERY_SCHEDULE_MS",
            FAST_REDELIVERY_SCHEDULE_MS,
        ),
    ])
    .await;
    let alice = &pair.alice;
    let bob = &pair.bob;

    let (group_id, bob_group_id, bob_agent_id) =
        converged_pair_group(alice, bob, "Lost MemberRemoved").await;

    let remove: Value = alice
        .delete(&format!("/groups/{group_id}/members/{bob_agent_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(remove["ok"], true, "remove response: {remove:?}");

    let removed_seen = wait_until(Duration::from_secs(30), || async {
        bob.get(&format!("/groups/{bob_group_id}")).await.status() == StatusCode::NOT_FOUND
    })
    .await;
    assert!(
        removed_seen,
        "bob never applied his own removal after alice's initial MemberRemoved \
         volley was dropped; the bounded resend schedule did not repair the hop \
         (#333 C). A removed member that never learns it was removed keeps its \
         roster and TreeKEM key material indefinitely."
    );

    let _ = alice.delete(&format!("/groups/{group_id}")).await;
}

/// Why: a lost `GroupDeleted` leaves the recipient holding a live group and its
/// TreeKEM snapshot forever. The withdrawn discovery card cannot wipe keyed
/// local state, and the periodic card republish (600s default) filters Hidden groups out, so the
/// signed event is the only thing that terminalizes the peer's copy.
///
/// `X0X_TEST_DROP_INITIAL_GROUP_DELETED` drops alice's initial volley, leaving
/// the bounded resend schedule as the sole delivery path. This also exercises
/// the ordering hazard in `withdraw_group_state`: it stops its own metadata
/// listener BEFORE publishing, so a repair that depended on that listener would
/// fail here.
#[tokio::test]
#[ignore]
async fn group_deleted_lost_initial_volley_recovers_via_bounded_resend() {
    let pair = pair_with_alice_env(&[
        ("X0X_TEST_DROP_INITIAL_GROUP_DELETED", "1"),
        (
            "X0X_TEST_GROUP_REDELIVERY_SCHEDULE_MS",
            FAST_REDELIVERY_SCHEDULE_MS,
        ),
    ])
    .await;
    let alice = &pair.alice;
    let bob = &pair.bob;

    let (group_id, bob_group_id, _bob_agent_id) =
        converged_pair_group(alice, bob, "Lost GroupDeleted").await;

    let withdraw: Value = alice
        .post(
            &format!("/groups/{group_id}/state/withdraw"),
            serde_json::json!({}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(withdraw["ok"], true, "withdraw response: {withdraw:?}");

    let withdrawn_seen = wait_until(Duration::from_secs(30), || async {
        group_state(bob, &bob_group_id)
            .await
            .is_some_and(|state| state["withdrawn"] == true)
    })
    .await;
    assert!(
        withdrawn_seen,
        "bob never observed the group delete after alice's initial GroupDeleted \
         volley was dropped; the bounded resend schedule did not repair the hop \
         (#333 D)"
    );

    // Terminalization must be real, not just a flag: authoring is refused and
    // the key material is gone. Without this a 'withdrawn' marker that left the
    // snapshot on disk would pass.
    let bob_encrypt = bob
        .post(
            &format!("/groups/{bob_group_id}/secure/encrypt"),
            serde_json::json!({ "payload_b64": "aGk=" }),
        )
        .await;
    assert_eq!(
        bob_encrypt.status(),
        StatusCode::CONFLICT,
        "recipient authoring must be rejected after a resent GroupDeleted"
    );
    assert!(
        wait_until_gone(
            &bob.data_dir()
                .join("treekem")
                .join(format!("{bob_group_id}.snap")),
            Duration::from_secs(10)
        )
        .await,
        "recipient TreeKEM snapshot must be wiped by a resent GroupDeleted"
    );
}

/// #531 NEGATIVE CONTROL, DIAGNOSTIC. Initial volley dropped and the resend
/// schedule empty. This does NOT assert that nothing can propagate the ban:
/// `remember_treekem_membership_event` is deliberately outside both drop gates,
/// so an alternate legitimate delivery path is not excluded by source. A ban
/// observed here is a finding to classify, not a broken control. The value is
/// the validity checks below: absence of a ban is only meaningful when the
/// roster probe itself succeeded and still lists bob as active.
#[tokio::test]
#[ignore]
async fn member_banned_control_no_resend_never_recovers() {
    let pair = pair_with_alice_env(&[
        ("X0X_TEST_DROP_INITIAL_MEMBER_BANNED", "1"),
        (
            "X0X_TEST_GROUP_REDELIVERY_SCHEDULE_MS",
            NO_REDELIVERY_SCHEDULE_MS,
        ),
    ])
    .await;
    let alice = &pair.alice;
    let bob = &pair.bob;

    let (group_id, bob_group_id, bob_agent_id) =
        converged_pair_group(alice, bob, "Lost MemberBanned").await;

    let ban: Value = alice
        .post(
            &format!("/groups/{group_id}/ban/{bob_agent_id}"),
            serde_json::json!({}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ban["ok"], true, "ban response: {ban:?}");

    // Delivery proof: bob's own roster can only show him banned if the event
    // reached and was applied by bob — alice's local state says nothing about
    // bob's copy.
    let ban_seen = wait_until(Duration::from_secs(30), || async {
        // #531 I5: record status and body every poll so "applied but not
        // projected" is separable from "never applied".
        let resp = bob.get(&format!("/groups/{bob_group_id}/members")).await;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        eprintln!("#531 poll members status={status} body={body}");
        let members: Value = serde_json::from_str(&body).unwrap_or_default();
        members["members"]
            .as_array()
            .map(|ms| {
                ms.iter()
                    .any(|m| m["agent_id"] == bob_agent_id && m["state"] == "banned")
            })
            .unwrap_or(false)
    })
    .await;
    // Oracle validity: "not banned" must be a successful, parseable roster that
    // still lists bob as active — never an HTTP error, timeout or malformed body.
    let resp = bob.get(&format!("/groups/{bob_group_id}/members")).await;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(
        status,
        StatusCode::OK,
        "negative control oracle invalid: roster probe returned {status}, body={body}"
    );
    let members: Value = serde_json::from_str(&body).unwrap_or_else(|e| {
        panic!("negative control oracle invalid: roster body did not parse ({e}): {body}")
    });
    let entry = members["members"]
        .as_array()
        .and_then(|ms| ms.iter().find(|m| m["agent_id"] == bob_agent_id))
        .cloned()
        .unwrap_or_else(|| {
            panic!("negative control oracle invalid: bob absent from his own roster: {body}")
        });
    // CLASSIFY, never assert absence. The whole ignored suite runs in CI, so a
    // control that fails on legitimate alternate propagation would break CI for
    // correct behaviour. Only an invalid observation is a failure here.
    let state = entry["state"].as_str().unwrap_or_default().to_string();
    match state.as_str() {
        "active" => eprintln!(
            "#531 DIAGNOSTIC: volley dropped, resends disabled, ban NOT observed \
             (ban_seen={ban_seen}). No alternate delivery path exercised."
        ),
        "banned" => eprintln!(
            "#531 DIAGNOSTIC: volley dropped and resends disabled, yet bob is \
             BANNED (ban_seen={ban_seen}). An alternate path delivered it — \
             remembered TreeKEM metadata is outside both drop gates. This is a \
             finding to classify, NOT a failure of this control."
        ),
        other => panic!(
            "negative control oracle invalid: bob's state is {other:?}, neither \
             active nor banned: {body}"
        ),
    }
    let _ = alice.delete(&format!("/groups/{group_id}")).await;
}

/// #531 POSITIVE CONTROL. Initial volley delivered normally, with the bounded
/// resend schedule DISABLED so a later repair cannot masquerade as first-volley
/// success. A pass therefore means the ban path succeeds with bounded resends
/// disabled. It does NOT establish that the first volley was the delivering
/// path: this fixture does not exclude other propagation, and no causal claim
/// about which path delivered is made here.
#[tokio::test]
#[ignore]
async fn member_banned_control_initial_volley_delivers() {
    let pair = pair_with_alice_env(&[(
        "X0X_TEST_GROUP_REDELIVERY_SCHEDULE_MS",
        NO_REDELIVERY_SCHEDULE_MS,
    )])
    .await;
    let alice = &pair.alice;
    let bob = &pair.bob;

    let (group_id, bob_group_id, bob_agent_id) =
        converged_pair_group(alice, bob, "Lost MemberBanned").await;

    let ban: Value = alice
        .post(
            &format!("/groups/{group_id}/ban/{bob_agent_id}"),
            serde_json::json!({}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ban["ok"], true, "ban response: {ban:?}");

    // Delivery proof: bob's own roster can only show him banned if the event
    // reached and was applied by bob — alice's local state says nothing about
    // bob's copy.
    let ban_seen = wait_until(Duration::from_secs(30), || async {
        // #531 I5: record status and body every poll so "applied but not
        // projected" is separable from "never applied".
        let resp = bob.get(&format!("/groups/{bob_group_id}/members")).await;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        eprintln!("#531 poll members status={status} body={body}");
        let members: Value = serde_json::from_str(&body).unwrap_or_default();
        members["members"]
            .as_array()
            .map(|ms| {
                ms.iter()
                    .any(|m| m["agent_id"] == bob_agent_id && m["state"] == "banned")
            })
            .unwrap_or(false)
    })
    .await;
    assert!(
        ban_seen,
        "positive control: with the initial volley delivered, bob must observe \
         his ban. Failing here means the ban path itself is broken, not the \
         bounded resend repair."
    );
    let _ = alice.delete(&format!("/groups/{group_id}")).await;
}

/// Why: a lost `MemberBanned` is the same security-adjacent gap as a lost
/// removal (#344) — the banned peer keeps its roster entry and its TreeKEM
/// key material, and unlike the removed member it was never sent a share of
/// the post-ban epoch, so silence leaves it holding stale key material it
/// should have been forced to surrender. The hop was a single best-effort
/// volley (a gossip publish, plus DMs only on the TreeKEM path) with no
/// recovery, and the banned member has nothing to poll.
///
/// `X0X_TEST_DROP_INITIAL_MEMBER_BANNED` drops alice's entire initial volley,
/// so the bounded resend schedule is the only thing that can deliver the ban.
/// If that schedule regresses, this test fails; a wider timeout cannot rescue
/// it.
#[tokio::test]
#[ignore]
async fn member_banned_lost_initial_volley_recovers_via_bounded_resend() {
    // Alice is the authority, so only her daemon drops the volley and only her
    // schedule is compressed — bob must stay an ordinary recipient for this to
    // prove delivery rather than symmetric breakage.
    let pair = pair_with_alice_env(&[
        ("X0X_TEST_DROP_INITIAL_MEMBER_BANNED", "1"),
        (
            "X0X_TEST_GROUP_REDELIVERY_SCHEDULE_MS",
            FAST_REDELIVERY_SCHEDULE_MS,
        ),
    ])
    .await;
    let alice = &pair.alice;
    let bob = &pair.bob;

    let (group_id, bob_group_id, bob_agent_id) =
        converged_pair_group(alice, bob, "Lost MemberBanned").await;

    let ban: Value = alice
        .post(
            &format!("/groups/{group_id}/ban/{bob_agent_id}"),
            serde_json::json!({}),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ban["ok"], true, "ban response: {ban:?}");

    // Delivery proof: bob's own roster can only show him banned if the event
    // reached and was applied by bob — alice's local state says nothing about
    // bob's copy.
    let ban_seen = wait_until(Duration::from_secs(30), || async {
        // #531 I5: record status and body every poll so "applied but not
        // projected" is separable from "never applied".
        let resp = bob.get(&format!("/groups/{bob_group_id}/members")).await;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        eprintln!("#531 poll members status={status} body={body}");
        let members: Value = serde_json::from_str(&body).unwrap_or_default();
        members["members"]
            .as_array()
            .map(|ms| {
                ms.iter()
                    .any(|m| m["agent_id"] == bob_agent_id && m["state"] == "banned")
            })
            .unwrap_or(false)
    })
    .await;
    assert!(
        ban_seen,
        "bob never applied his own ban after alice's initial MemberBanned \
         volley was dropped; the bounded resend schedule did not repair the hop \
         (#344). A banned member that never learns it was banned keeps its \
         roster entry and stale TreeKEM key material indefinitely."
    );

    // Terminalization must be real, not just a roster flag: applying your own
    // ban tears down the local TreeKEM group and wipes its persistence.
    assert!(
        wait_until_gone(
            &bob.data_dir()
                .join("treekem")
                .join(format!("{bob_group_id}.snap")),
            Duration::from_secs(10)
        )
        .await,
        "banned member's TreeKEM snapshot must be wiped by a resent MemberBanned"
    );

    let _ = alice.delete(&format!("/groups/{group_id}")).await;
}

// ===========================================================================
// WP-C #491: production-path leave behaviors (self-leave convergence,
// already-gone refusal on both leave arms, restart hydration).
// ===========================================================================

/// Shared prefix for the #491 daemon tests: alice creates a group, invites
/// bob, bob joins, and both sides converge on one state hash before the
/// test-specific leave action. Returns (group_id, bob_group_id, bob_agent_id).
async fn wp_c_491_seated_pair(
    alice: &AgentInstance,
    bob: &AgentInstance,
    group_name: &str,
) -> (String, String, String) {
    let create: Value = alice
        .post(
            "/groups",
            serde_json::json!({ "name": group_name, "display_name": "Alice" }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(create["ok"], true, "group create failed: {create:?}");
    let group_id = create["group_id"].as_str().unwrap().to_string();

    let invite: Value = alice
        .post(&format!("/groups/{group_id}/invite"), serde_json::json!({}))
        .await
        .json()
        .await
        .unwrap();
    let invite_link = invite["invite_link"].as_str().unwrap().to_string();
    let bob_join: Value = bob
        .post(
            "/groups/join",
            serde_json::json!({ "invite": invite_link, "display_name": "Bob Local" }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(bob_join["ok"], true, "bob join failed: {bob_join:?}");
    let bob_group_id = bob_join["group_id"]
        .as_str()
        .unwrap_or(&group_id)
        .to_string();
    let bob_agent_id = bob.agent_id().await;

    // Alice must observe the join before any leave is attempted.
    assert!(
        wait_until(Duration::from_secs(30), || async {
            let info: Value = alice
                .get(&format!("/groups/{group_id}/members"))
                .await
                .json()
                .await
                .unwrap_or_default();
            info["members"]
                .as_array()
                .map(|members| members.iter().any(|m| m["agent_id"] == bob_agent_id))
                .unwrap_or(false)
        })
        .await,
        "alice never observed bob's join"
    );
    // And bob must have applied alice's authoritative roster before leaving,
    // so the self-leave chains onto the converged state hash.
    let alice_hash = group_state_hash(alice, &group_id)
        .await
        .expect("alice state hash after join");
    assert!(
        wait_until(Duration::from_secs(30), || async {
            group_state_hash(bob, &bob_group_id).await.as_deref() == Some(alice_hash.as_str())
        })
        .await,
        "bob never converged on alice's state hash before leaving"
    );
    (group_id, bob_group_id, bob_agent_id)
}

/// Roster projection of `GET /groups/:id/members` no longer seats `agent_id`.
async fn roster_dropped_bob(node: &AgentInstance, group_id: &str, agent_id: &str) -> bool {
    let info: Value = node
        .get(&format!("/groups/{group_id}/members"))
        .await
        .json()
        .await
        .unwrap_or_default();
    info["members"]
        .as_array()
        .map(|members| !members.iter().any(|m| m["agent_id"] == agent_id))
        .unwrap_or(false)
}

/// #491 (from #482): self-leave convergence through the production apply
/// path, across two daemons. WHY: pre-fix, the leaver's roster clock ran
/// ahead of the authority's (InviteV4 stubs seed both clocks from
/// base_state_revision), so the authority classified the verified
/// self-leave as `revision_gap` and queued it FOREVER — alice's roster
/// kept a ghost member and her state revision never advanced, silently
/// (one WARN line). Here bob self-leaves and alice MUST apply the
/// member_removed: her roster drops bob and her state revision advances.
#[tokio::test]
#[ignore]
async fn wp_c_491_self_leave_converges_across_daemons() {
    let pair = pair().await;
    let alice = &pair.alice;
    let bob = &pair.bob;
    let (group_id, bob_group_id, bob_agent_id) =
        wp_c_491_seated_pair(alice, bob, "wp-c-491-self-leave").await;

    let pre_revision = group_state(alice, &group_id)
        .await
        .expect("alice group state before leave")["state_revision"]
        .as_u64()
        .expect("revision");

    let leave: Value = bob
        .delete(&format!("/groups/{bob_group_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(leave["ok"], true, "bob self-leave failed: {leave:?}");

    // The convergence assertion: alice applies the self-leave — the roster
    // drops bob AND the state chain advances past the removal commit.
    let converged = wait_until(Duration::from_secs(30), || async {
        let revision_advanced = group_state(alice, &group_id)
            .await
            .and_then(|s| s["state_revision"].as_u64())
            .is_some_and(|r| r > pre_revision);
        revision_advanced && roster_dropped_bob(alice, &group_id, &bob_agent_id).await
    })
    .await;
    assert!(
        converged,
        "alice never applied bob's self-leave (roster/revision did not advance \
         past revision {pre_revision}) — the #482 revision_gap wedge"
    );

    // The leaver's own view is gone (self-removal drops the local record).
    assert!(
        wait_until(Duration::from_secs(30), || async {
            bob.get(&format!("/groups/{bob_group_id}")).await.status() == StatusCode::NOT_FOUND
        })
        .await,
        "bob's own group record survived his self-leave"
    );

    let _ = alice.delete(&format!("/groups/{group_id}")).await;
}

/// #491: once the roster clock already records the member as gone, BOTH
/// leave arms refuse instead of minting a duplicate removal — the admin
/// remove arm 404s (member not found: the roster no longer seats them)
/// and the removed member's self-leave 404s (their record was dropped at
/// removal-apply). WHY: a second MemberRemoved would advance the state
/// chain and epochs with no membership change, handing mixed-version
/// peers a divergent clock for nothing; the refusal must be idempotent.
/// (The 409 arm of this family — OwnerCertMemberPending on both planes
/// of a live leave — is covered in-crate by the wp_c_491_leave_* tests.)
#[tokio::test]
#[ignore]
async fn wp_c_491_leave_arms_refuse_when_member_already_gone() {
    let pair = pair().await;
    let alice = &pair.alice;
    let bob = &pair.bob;
    let (group_id, bob_group_id, bob_agent_id) =
        wp_c_491_seated_pair(alice, bob, "wp-c-491-already-gone").await;

    let pre_remove_revision = group_state(alice, &group_id)
        .await
        .expect("alice state before remove")["state_revision"]
        .as_u64()
        .expect("revision");
    let remove: Value = alice
        .delete(&format!("/groups/{group_id}/members/{bob_agent_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(remove["ok"], true, "admin remove failed: {remove:?}");

    // Wait until the roster clock has fully recorded the removal on both
    // sides: alice's state advances and bob's record is dropped.
    assert!(
        wait_until(Duration::from_secs(30), || async {
            group_state(alice, &group_id)
                .await
                .and_then(|s| s["state_revision"].as_u64())
                .is_some_and(|r| r > pre_remove_revision)
                && bob.get(&format!("/groups/{bob_group_id}")).await.status()
                    == StatusCode::NOT_FOUND
        })
        .await,
        "removal never fully propagated before the already-gone probes"
    );
    let settled_revision = group_state(alice, &group_id)
        .await
        .expect("alice state after remove")["state_revision"]
        .as_u64()
        .expect("revision");

    // Admin arm: re-remove the already-gone member.
    let re_remove = alice
        .delete(&format!("/groups/{group_id}/members/{bob_agent_id}"))
        .await;
    assert_eq!(
        re_remove.status(),
        StatusCode::NOT_FOUND,
        "admin re-remove of an already-gone member must refuse, got {} body {:?}",
        re_remove.status(),
        re_remove.json::<Value>().await
    );

    // Self-leave arm: the removed member tries to leave the group that
    // already dropped them.
    let re_leave = bob.delete(&format!("/groups/{bob_group_id}")).await;
    assert_eq!(
        re_leave.status(),
        StatusCode::NOT_FOUND,
        "self-leave on an already-dropped record must refuse, got {} body {:?}",
        re_leave.status(),
        re_leave.json::<Value>().await
    );

    // Neither refusal may mint a new roster state.
    let after_probes = group_state(alice, &group_id)
        .await
        .expect("alice state after probes")["state_revision"]
        .as_u64()
        .expect("revision");
    assert_eq!(
        after_probes, settled_revision,
        "refused leave arms must not advance the roster clock"
    );

    let _ = alice.delete(&format!("/groups/{group_id}")).await;
}

/// #491 (from #483): restart hydration — after a leave, the authority's
/// roster/clock state must be rehydrated from disk on restart, not reset.
/// WHY: pre-fix, restart rebuilt the identity-discovery map empty and the
/// durable state was effectively orphaned (certificate resolution lost,
/// roster clocks re-derived) — a restarted owner looked like a fresh
/// joiner to its own group. Here alice restarts (same data dir, same
/// identity, no embedded bootstrap peers) and MUST serve the SAME state
/// hash, a state revision at least as high as pre-restart, the SAME
/// roster_revision (the unauthenticated clock the #482/#492 work is
/// about — exposed on GET /groups/:id), and a roster that still
/// excludes the departed member.
#[tokio::test]
#[ignore]
async fn wp_c_491_restart_rehydrates_roster_clock_after_leave() {
    let mut pair = pair().await;
    let alice = &mut pair.alice;
    let bob = &pair.bob;
    let (group_id, bob_group_id, bob_agent_id) =
        wp_c_491_seated_pair(alice, bob, "wp-c-491-restart").await;

    let leave: Value = bob
        .delete(&format!("/groups/{bob_group_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(leave["ok"], true, "bob self-leave failed: {leave:?}");
    assert!(
        wait_until(Duration::from_secs(30), || async {
            roster_dropped_bob(alice, &group_id, &bob_agent_id).await
        })
        .await,
        "alice never applied bob's self-leave before the restart"
    );
    // Alice's deferred TreeKEM rekey is a second commit after the leave. A snapshot
    // taken between the two would differ from the state after the restart.
    assert!(
        wait_until(Duration::from_secs(60), || async {
            group_state(alice, &group_id).await.is_some_and(|state| {
                state["security_binding"]
                    .as_str()
                    .is_some_and(|binding| binding.starts_with("treekem:epoch=2"))
            })
        })
        .await,
        "alice never committed the rekey that follows bob's self-leave"
    );
    let pre_restart = group_state(alice, &group_id)
        .await
        .expect("alice state before restart");
    let pre_revision = pre_restart["state_revision"].as_u64().expect("revision");
    let pre_hash = pre_restart["state_hash"]
        .as_str()
        .expect("hash")
        .to_string();
    let pre_roster_revision = alice
        .get(&format!("/groups/{group_id}"))
        .await
        .json::<Value>()
        .await
        .expect("alice group view before restart")["roster_revision"]
        .as_u64()
        .expect("roster_revision on GET /groups/:id");

    alice.restart().await;

    let post_restart = group_state(alice, &group_id)
        .await
        .expect("alice group state after restart");
    assert_eq!(
        post_restart["state_hash"].as_str(),
        Some(pre_hash.as_str()),
        "restart must rehydrate the exact durable state hash, not reset it"
    );
    assert!(
        post_restart["state_revision"]
            .as_u64()
            .is_some_and(|r| r >= pre_revision),
        "restart must not rewind the state clock: pre {pre_revision}, post {:?}",
        post_restart["state_revision"].as_u64()
    );
    let post_roster_revision = alice
        .get(&format!("/groups/{group_id}"))
        .await
        .json::<Value>()
        .await
        .expect("alice group view after restart")["roster_revision"]
        .as_u64()
        .expect("roster_revision on GET /groups/:id");
    assert_eq!(
        post_roster_revision, pre_roster_revision,
        "restart must rehydrate the roster clock exactly (the #482/#492 clock), \
         not reset or re-derive it"
    );
    assert!(
        roster_dropped_bob(alice, &group_id, &bob_agent_id).await,
        "the departed member must still be gone from the rehydrated roster"
    );

    let _ = alice.delete(&format!("/groups/{group_id}")).await;
}
