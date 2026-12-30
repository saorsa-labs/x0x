#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Option C regression tests for PR #2954: canonicalise agent IDs at the four
//! admin HTTP route boundaries (`ban`, `unban`, `role`, `remove`) while keeping
//! roster lookups, mutators, commit apply, and load exact as on `main`.

use super::*;
use std::sync::{Arc, Mutex};
use x0x::identity::AgentKeypair;

const GROUP: &str = "c2954c2954c2954c2954c2954c2954c2";

async fn body_of(response: axum::response::Response) -> (StatusCode, serde_json::Value) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

fn owner() -> axum::extract::Extension<crate::server::rider_auth::ActorContext> {
    axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true })
}

async fn seed_gss_group_with_member(
    member_key: &str,
    member_agent_id_field: &str,
    role: x0x::groups::GroupRole,
    state_kind: x0x::groups::GroupMemberState,
) -> Result<(Arc<AppState>, tempfile::TempDir, String)> {
    let (state, dir) = secure_endpoint_test_state().await?;
    let admin_id = state.agent.agent_id();
    let admin_hex = hex::encode(admin_id.as_bytes());
    let mut info =
        x0x::groups::GroupInfo::new("pr2954".to_string(), String::new(), admin_id, GROUP.into());
    info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
    info.policy.confidentiality = x0x::groups::GroupConfidentiality::SignedPublic;
    info.add_member(member_key.to_string(), role, Some(admin_hex.clone()), None);
    if let Some(member) = info.members_v2.get_mut(member_key) {
        member.agent_id = member_agent_id_field.to_string();
        member.state = state_kind;
    }
    info.recompute_state_hash();
    state
        .named_groups
        .write()
        .await
        .insert(GROUP.to_string(), info);
    Ok((state, dir, admin_hex))
}

async fn latest_logged_agent_id(state: &AppState) -> Option<String> {
    let logs = state.treekem_event_log.read().await;
    logs.get(GROUP)
        .and_then(|entries| entries.back())
        .and_then(|event| match event {
            NamedGroupMetadataEvent::MemberBanned { agent_id, .. }
            | NamedGroupMetadataEvent::MemberUnbanned { agent_id, .. }
            | NamedGroupMetadataEvent::MemberRoleUpdated { agent_id, .. }
            | NamedGroupMetadataEvent::MemberRemoved { agent_id, .. } => Some(agent_id.clone()),
            _ => None,
        })
}

async fn capture_warnings<F, T>(f: F) -> (T, String)
where
    F: std::future::Future<Output = T>,
{
    #[derive(Clone)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
        type Writer = Sink;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    let sink = Sink(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let out = f.await;
    drop(guard);
    let bytes = std::mem::take(&mut *sink.0.lock().expect("sink"));
    (out, String::from_utf8_lossy(&bytes).into_owned())
}

/// Criterion 2: GSS ban with uppercase id on a canonical roster bans the
/// lowercase row, leaves member count unchanged, and emits lowercase agent_id.
#[tokio::test]
async fn gss_ban_uppercase_canonical_roster_bans_lower_row() -> Result<()> {
    let target = AgentKeypair::generate()?.agent_id();
    let lower = hex::encode(target.as_bytes());
    let upper = lower.to_ascii_uppercase();
    let (state, _dir, _admin_hex) = seed_gss_group_with_member(
        &lower,
        &lower,
        x0x::groups::GroupRole::Member,
        x0x::groups::GroupMemberState::Active,
    )
    .await?;
    let initial_count = state.named_groups.read().await[GROUP].members_v2.len();

    let (status, _) = body_of(
        ban_group_member(
            State(Arc::clone(&state)),
            owner(),
            Path((GROUP.into(), upper.clone())),
        )
        .await
        .into_response(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let info = state.named_groups.read().await[GROUP].clone();
    assert_eq!(info.members_v2.len(), initial_count);
    assert!(!info.members_v2.contains_key(&upper));
    assert!(info.is_banned(&lower));
    assert_eq!(
        info.members_v2.get(&lower).map(|m| m.state),
        Some(x0x::groups::GroupMemberState::Banned)
    );
    assert_eq!(
        latest_logged_agent_id(&state).await.as_deref(),
        Some(lower.as_str())
    );
    Ok(())
}

/// Criterion 3: TreeKEM ban with uppercase id on a canonical roster bans the
/// lowercase row and removes the leaf from the TreeKEM tree.
#[tokio::test]
async fn treekem_ban_uppercase_canonical_roster_bans_and_removes_leaf() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let admin_id = state.agent.agent_id();
    let admin_hex = hex::encode(admin_id.as_bytes());
    let group_id_bytes = hex::decode(GROUP)?;
    let seed = super::super::agent_treekem_seed(state.agent.as_ref(), &group_id_bytes);
    let mut tree = x0x::mls::TreeKemMlsGroup::create(group_id_bytes, admin_id, &seed)?;
    let target = AgentKeypair::generate()?.agent_id();
    let lower = hex::encode(target.as_bytes());
    let upper = lower.to_ascii_uppercase();
    let target_kp = x0x::mls::TreeKemMlsGroup::prepare_member(target, &[9u8; 32])?
        .key_package_bytes()
        .to_vec();
    tree.add_member(target, &target_kp)?;
    let initial_epoch = tree.epoch();

    let mut info = x0x::groups::GroupInfo::new(
        "pr2954-tk".to_string(),
        String::new(),
        admin_id,
        GROUP.into(),
    );
    info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    info.add_member(
        lower.clone(),
        x0x::groups::GroupRole::Member,
        Some(admin_hex),
        None,
    );
    info.set_member_treekem_key_package(&lower, BASE64.encode(&target_kp));
    info.secret_epoch = initial_epoch;
    info.security_binding = Some(format!("treekem:epoch={initial_epoch}"));
    info.recompute_state_hash();
    let initial_count = info.members_v2.len();

    state
        .named_groups
        .write()
        .await
        .insert(GROUP.to_string(), info);
    state
        .treekem_groups
        .write()
        .await
        .insert(GROUP.to_string(), Arc::new(tokio::sync::Mutex::new(tree)));

    let (status, _) = body_of(
        ban_group_member(
            State(Arc::clone(&state)),
            owner(),
            Path((GROUP.into(), upper.clone())),
        )
        .await
        .into_response(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let info = state.named_groups.read().await[GROUP].clone();
    assert_eq!(info.members_v2.len(), initial_count);
    assert!(!info.members_v2.contains_key(&upper));
    assert!(info.is_banned(&lower));
    assert_eq!(
        latest_logged_agent_id(&state).await.as_deref(),
        Some(lower.as_str())
    );

    let tree_arc = state.treekem_groups.read().await[GROUP].clone();
    let tree = tree_arc.lock().await;
    assert!(
        tree.epoch() > initial_epoch,
        "TreeKEM leaf removal advances epoch"
    );
    Ok(())
}

/// Criterion 4: Ban with a malformed id returns 400 and leaves revision,
/// state_hash, and secret_epoch unchanged.
#[tokio::test]
async fn ban_malformed_id_returns_400_without_mutation() -> Result<()> {
    let target = AgentKeypair::generate()?.agent_id();
    let lower = hex::encode(target.as_bytes());
    let (state, _dir, _admin_hex) = seed_gss_group_with_member(
        &lower,
        &lower,
        x0x::groups::GroupRole::Member,
        x0x::groups::GroupMemberState::Active,
    )
    .await?;
    let before = state.named_groups.read().await[GROUP].clone();

    for bad_id in ["not-hex", "abcd"] {
        let (status, _) = body_of(
            ban_group_member(
                State(Arc::clone(&state)),
                owner(),
                Path((GROUP.into(), bad_id.to_string())),
            )
            .await
            .into_response(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "expected 400 for {bad_id}");
    }

    let after = state.named_groups.read().await[GROUP].clone();
    assert_eq!(after.roster_revision, before.roster_revision);
    assert_eq!(after.state_hash, before.state_hash);
    assert_eq!(after.secret_epoch, before.secret_epoch);
    assert_eq!(after.members_v2.len(), before.members_v2.len());
    Ok(())
}

/// Criterion 5: Role, unban, and remove with uppercase id on a canonical
/// roster act on the lowercase row and emit lowercase agent_id.
#[tokio::test]
async fn role_unban_remove_uppercase_act_on_canonical_lower_row() -> Result<()> {
    let target = AgentKeypair::generate()?.agent_id();
    let lower = hex::encode(target.as_bytes());
    let upper = lower.to_ascii_uppercase();
    let (state, _dir, _admin_hex) = seed_gss_group_with_member(
        &lower,
        &lower,
        x0x::groups::GroupRole::Member,
        x0x::groups::GroupMemberState::Active,
    )
    .await?;

    let (status, _) = body_of(
        update_member_role(
            State(Arc::clone(&state)),
            owner(),
            Path((GROUP.into(), upper.clone())),
            Json(UpdateMemberRoleRequest {
                role: "admin".to_string(),
            }),
        )
        .await
        .into_response(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state.named_groups.read().await[GROUP]
            .members_v2
            .get(&lower)
            .map(|m| m.role),
        Some(x0x::groups::GroupRole::Admin)
    );
    assert!(!state.named_groups.read().await[GROUP]
        .members_v2
        .contains_key(&upper));
    assert_eq!(
        latest_logged_agent_id(&state).await.as_deref(),
        Some(lower.as_str())
    );

    let (status, _) = body_of(
        ban_group_member(
            State(Arc::clone(&state)),
            owner(),
            Path((GROUP.into(), upper.clone())),
        )
        .await
        .into_response(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = body_of(
        unban_group_member(
            State(Arc::clone(&state)),
            owner(),
            Path((GROUP.into(), upper.clone())),
        )
        .await
        .into_response(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state.named_groups.read().await[GROUP]
            .members_v2
            .get(&lower)
            .map(|m| m.state),
        Some(x0x::groups::GroupMemberState::Active)
    );
    assert!(!state.named_groups.read().await[GROUP]
        .members_v2
        .contains_key(&upper));
    assert_eq!(
        latest_logged_agent_id(&state).await.as_deref(),
        Some(lower.as_str())
    );

    let (status, _) = body_of(
        remove_named_group_member(
            State(Arc::clone(&state)),
            owner(),
            Path((GROUP.into(), upper.clone())),
        )
        .await
        .into_response(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state.named_groups.read().await[GROUP]
            .members_v2
            .get(&lower)
            .map(|m| m.state),
        Some(x0x::groups::GroupMemberState::Removed)
    );
    assert!(!state.named_groups.read().await[GROUP]
        .members_v2
        .contains_key(&upper));
    assert_eq!(
        latest_logged_agent_id(&state).await.as_deref(),
        Some(lower.as_str())
    );
    Ok(())
}

/// Criterion 6: When only an uppercase row is stored, the raw uppercase id
/// still reaches it for role, unban, and remove.
#[tokio::test]
async fn raw_uppercase_only_row_reachable_for_role_unban_remove() -> Result<()> {
    let target = AgentKeypair::generate()?.agent_id();
    let lower = hex::encode(target.as_bytes());
    let upper = lower.to_ascii_uppercase();
    let (state, _dir, admin_hex) = seed_gss_group_with_member(
        &upper,
        &upper,
        x0x::groups::GroupRole::Member,
        x0x::groups::GroupMemberState::Active,
    )
    .await?;

    let (status, _) = body_of(
        update_member_role(
            State(Arc::clone(&state)),
            owner(),
            Path((GROUP.into(), upper.clone())),
            Json(UpdateMemberRoleRequest {
                role: "admin".to_string(),
            }),
        )
        .await
        .into_response(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state.named_groups.read().await[GROUP]
            .members_v2
            .get(&upper)
            .map(|m| m.role),
        Some(x0x::groups::GroupRole::Admin)
    );
    assert!(!state.named_groups.read().await[GROUP]
        .members_v2
        .contains_key(&lower));

    {
        let mut groups = state.named_groups.write().await;
        groups
            .get_mut(GROUP)
            .expect("group")
            .ban_member(&upper, Some(admin_hex));
    }

    let (status, _) = body_of(
        unban_group_member(
            State(Arc::clone(&state)),
            owner(),
            Path((GROUP.into(), upper.clone())),
        )
        .await
        .into_response(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state.named_groups.read().await[GROUP]
            .members_v2
            .get(&upper)
            .map(|m| m.state),
        Some(x0x::groups::GroupMemberState::Active)
    );

    let (status, _) = body_of(
        remove_named_group_member(
            State(Arc::clone(&state)),
            owner(),
            Path((GROUP.into(), upper.clone())),
        )
        .await
        .into_response(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state.named_groups.read().await[GROUP]
            .members_v2
            .get(&upper)
            .map(|m| m.state),
        Some(x0x::groups::GroupMemberState::Removed)
    );
    assert!(!state.named_groups.read().await[GROUP]
        .members_v2
        .contains_key(&lower));
    Ok(())
}

/// Criterion 7: Uppercase self-remove returns 400 and changes nothing.
#[tokio::test]
async fn uppercase_self_remove_returns_400() -> Result<()> {
    let target = AgentKeypair::generate()?.agent_id();
    let lower = hex::encode(target.as_bytes());
    let (state, _dir, admin_hex) = seed_gss_group_with_member(
        &lower,
        &lower,
        x0x::groups::GroupRole::Member,
        x0x::groups::GroupMemberState::Active,
    )
    .await?;
    let before = state.named_groups.read().await[GROUP].clone();

    let (status, body) = body_of(
        remove_named_group_member(
            State(Arc::clone(&state)),
            owner(),
            Path((GROUP.into(), admin_hex.to_ascii_uppercase())),
        )
        .await
        .into_response(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("self-removal is a leave")),
        "unexpected error body: {body}"
    );

    let after = state.named_groups.read().await[GROUP].clone();
    assert_eq!(after.roster_revision, before.roster_revision);
    assert_eq!(after.state_hash, before.state_hash);
    Ok(())
}

/// Criterion 8: Uppercase ban of the last admin returns 409 Conflict.
#[tokio::test]
async fn uppercase_ban_last_admin_returns_409() -> Result<()> {
    let target = AgentKeypair::generate()?.agent_id();
    let lower = hex::encode(target.as_bytes());
    let (state, _dir, admin_hex) = seed_gss_group_with_member(
        &lower,
        &lower,
        x0x::groups::GroupRole::Member,
        x0x::groups::GroupMemberState::Active,
    )
    .await?;

    let (status, _) = body_of(
        ban_group_member(
            State(Arc::clone(&state)),
            owner(),
            Path((GROUP.into(), admin_hex.to_ascii_uppercase())),
        )
        .await
        .into_response(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    Ok(())
}

/// Criterion 9: A commit built with main's exact behavior for an uppercase ban
/// on a canonical roster yields the exact same roster_root and state_hash.
#[test]
fn commit_with_main_uppercase_ban_matches_exact_roster_root() -> Result<()> {
    let admin_kp = AgentKeypair::generate()?;
    let admin_id = admin_kp.agent_id();
    let admin_hex = hex::encode(admin_id.as_bytes());
    let target = AgentKeypair::generate()?.agent_id();
    let lower = hex::encode(target.as_bytes());
    let upper = lower.to_ascii_uppercase();

    let mut base = x0x::groups::GroupInfo::new(
        "pr2954-c9".to_string(),
        String::new(),
        admin_id,
        GROUP.into(),
    );
    base.add_member(
        lower.clone(),
        x0x::groups::GroupRole::Member,
        Some(admin_hex.clone()),
        None,
    );
    base.recompute_state_hash();

    let mut expected = base.clone();
    expected.ban_member(&upper, Some(admin_hex.clone()));
    expected.roster_revision = expected.roster_revision.saturating_add(1);
    let commit = expected.seal_commit(&admin_kp, 10)?;

    let mut applied = base.clone();
    applied.ban_member(&upper, Some(admin_hex));
    applied.roster_revision = applied.roster_revision.saturating_add(1);
    applied.apply_commit(&commit, x0x::groups::ActionKind::AdminOrHigher)?;

    assert_eq!(
        x0x::groups::compute_roster_root(&applied.members_v2),
        x0x::groups::compute_roster_root(&expected.members_v2)
    );
    assert_eq!(
        x0x::groups::compute_roster_root(&applied.members_v2),
        commit.roster_root
    );
    assert_eq!(applied.state_hash, expected.state_hash);
    assert_eq!(applied.state_hash, commit.state_hash);
    assert!(applied.members_v2.contains_key(&lower));
    assert!(applied.members_v2.contains_key(&upper));
    Ok(())
}

/// Criterion 10: For a stored `{lower: Active, UPPER: Banned}` roster, unban
/// with the exact `UPPER` string gives the same `roster_root` as `main`.
#[tokio::test]
async fn duplicate_lower_active_upper_banned_unban_upper_matches_main() -> Result<()> {
    let target = AgentKeypair::generate()?.agent_id();
    let lower = hex::encode(target.as_bytes());
    let upper = lower.to_ascii_uppercase();
    let (state, _dir, admin_hex) = seed_gss_group_with_member(
        &lower,
        &lower,
        x0x::groups::GroupRole::Member,
        x0x::groups::GroupMemberState::Active,
    )
    .await?;

    let mut expected = {
        let mut groups = state.named_groups.write().await;
        let info = groups.get_mut(GROUP).expect("group");
        info.ban_member(&upper, Some(admin_hex));
        info.recompute_state_hash();
        info.clone()
    };
    expected.unban_member(&upper);

    let (status, _) = body_of(
        unban_group_member(
            State(Arc::clone(&state)),
            owner(),
            Path((GROUP.into(), upper.clone())),
        )
        .await
        .into_response(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let actual = state.named_groups.read().await[GROUP].clone();
    assert_eq!(
        x0x::groups::compute_roster_root(&actual.members_v2),
        x0x::groups::compute_roster_root(&expected.members_v2)
    );
    Ok(())
}

/// Criterion 11: A snapshot with uppercase or duplicate keys loads with keys
/// and state_hash unchanged, and emits one warning.
#[tokio::test]
async fn load_snapshot_with_uppercase_or_duplicate_keys_preserves_and_warns_once() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let named_path = dir.path().join("named_groups.json");
    let sidecar_path = dir.path().join("home_suite_groups.json");

    let admin_id = AgentKeypair::generate()?.agent_id();
    let target = AgentKeypair::generate()?.agent_id();
    let lower = hex::encode(target.as_bytes());
    let upper = lower.to_ascii_uppercase();

    let mut info = x0x::groups::GroupInfo::new(
        "pr2954-c11".to_string(),
        String::new(),
        admin_id,
        GROUP.into(),
    );
    info.add_member(lower.clone(), x0x::groups::GroupRole::Member, None, None);
    info.ban_member(&upper, None);
    info.recompute_state_hash();
    let saved_hash = info.state_hash.clone();
    let saved_keys: std::collections::BTreeSet<String> = info.members_v2.keys().cloned().collect();

    let mut map = HashMap::new();
    map.insert(GROUP.to_string(), info);
    std::fs::write(&named_path, serde_json::to_vec(&map)?)?;

    let (loaded, logs) =
        capture_warnings(load_named_groups_merged(&named_path, &sidecar_path)).await;
    let loaded = loaded?;
    let loaded_info = loaded.get(GROUP).expect("loaded group");
    let loaded_keys: std::collections::BTreeSet<String> =
        loaded_info.members_v2.keys().cloned().collect();
    assert_eq!(loaded_keys, saved_keys);
    assert_eq!(loaded_info.state_hash, saved_hash);

    let warning_count = logs
        .lines()
        .filter(|line| line.contains("non-canonical or mismatched members_v2 keys"))
        .count();
    assert_eq!(warning_count, 1, "expected exactly 1 warning, got:\n{logs}");
    Ok(())
}
