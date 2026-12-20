#![cfg(test)]
//! #2464: a policy PATCH that would flip a group to mls_encrypted after creation is
//! rejected with 422 confidentiality_upgrade_unsupported before any mutation,
//! seal, or publish.

use super::*;

async fn patch_policy(
    state: &Arc<AppState>,
    group_id: &str,
    body: serde_json::Value,
) -> anyhow::Result<(StatusCode, serde_json::Value)> {
    let req: UpdateGroupPolicyRequest = serde_json::from_value(body)?;
    let response = update_group_policy(
        State(Arc::clone(state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(group_id.to_string()),
        Json(req),
    )
    .await
    .into_response();
    response_json(response).await
}

struct Snapshot {
    policy: x0x::groups::GroupPolicy,
    policy_revision: u64,
    state_revision: u64,
    state_hash: String,
    prev_state_hash: Option<String>,
    commit_log_len: usize,
}

impl PartialEq for Snapshot {
    fn eq(&self, other: &Self) -> bool {
        self.policy == other.policy
            && self.policy_revision == other.policy_revision
            && self.state_revision == other.state_revision
            && self.state_hash == other.state_hash
            && self.prev_state_hash == other.prev_state_hash
            && self.commit_log_len == other.commit_log_len
    }
}

async fn snapshot(state: &AppState, group_id: &str) -> Snapshot {
    let groups = state.named_groups.read().await;
    let info = groups.get(group_id).expect("group must exist");
    Snapshot {
        policy: info.policy.clone(),
        policy_revision: info.policy_revision,
        state_revision: info.state_revision,
        state_hash: info.state_hash.clone(),
        prev_state_hash: info.prev_state_hash.clone(),
        commit_log_len: info.commit_log.len(),
    }
}

async fn insert_signed_public_group(state: &AppState, group_id: &str) {
    let mut info = x0x::groups::GroupInfo::with_policy(
        "test".to_string(),
        String::new(),
        state.agent.agent_id(),
        group_id.to_string(),
        x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
    );
    info.recompute_state_hash();
    state
        .named_groups
        .write()
        .await
        .insert(group_id.to_string(), info);
}

fn publish_attempts_count(state: &AppState) -> usize {
    state
        .named_group_test_recorders
        .publish_attempts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .len()
}

#[tokio::test]
async fn signed_public_to_mls_encrypted_direct_rejected_422_and_untouched() -> anyhow::Result<()> {
    let (state, dir) = secure_endpoint_test_state().await?;
    let group_id = "24".repeat(32);
    insert_signed_public_group(&state, &group_id).await;
    let before = snapshot(&state, &group_id).await;

    let (status, body) = patch_policy(
        &state,
        &group_id,
        serde_json::json!({"confidentiality": "mls_encrypted"}),
    )
    .await?;

    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "must be 422: {body}"
    );
    assert_eq!(body["ok"], false, "ok must be false: {body}");
    assert_eq!(
        body["reason"].as_str(),
        Some("confidentiality_upgrade_unsupported"),
        "wrong reason: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("private_secure")),
        "error must mention private_secure: {body}"
    );
    let after = snapshot(&state, &group_id).await;
    assert!(
        before == after,
        "group state must be unchanged after 422 rejection"
    );
    assert_eq!(
        publish_attempts_count(&state),
        0,
        "must have no publish attempts"
    );
    assert!(
        !dir.path().join("named_groups.json").exists(),
        "named_groups.json must not be created on 422"
    );
    Ok(())
}

#[tokio::test]
async fn signed_public_preset_upgrades_rejected_422() -> anyhow::Result<()> {
    let (state, dir) = secure_endpoint_test_state().await?;
    let group_id = "25".repeat(32);
    insert_signed_public_group(&state, &group_id).await;
    let before = snapshot(&state, &group_id).await;

    let (status, body) = patch_policy(
        &state,
        &group_id,
        serde_json::json!({"preset": "private_secure"}),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "private_secure preset must be 422: {body}"
    );
    assert_eq!(
        body["reason"].as_str(),
        Some("confidentiality_upgrade_unsupported"),
        "{body}"
    );
    assert_eq!(
        publish_attempts_count(&state),
        0,
        "no publish after private_secure 422"
    );
    assert!(
        before == snapshot(&state, &group_id).await,
        "group state must be unchanged after private_secure 422"
    );

    let (status, body) = patch_policy(
        &state,
        &group_id,
        serde_json::json!({"preset": "public_request_secure"}),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "public_request_secure preset must be 422: {body}"
    );
    assert_eq!(
        body["reason"].as_str(),
        Some("confidentiality_upgrade_unsupported"),
        "{body}"
    );
    assert_eq!(
        publish_attempts_count(&state),
        0,
        "no publish after public_request_secure 422"
    );
    assert!(
        before == snapshot(&state, &group_id).await,
        "group state must be unchanged after public_request_secure 422"
    );

    assert!(
        !dir.path().join("named_groups.json").exists(),
        "named_groups.json must not be created after the two 422s"
    );

    // Explicit signed_public axis overrides the preset's mls_encrypted -> 200.
    let (status, body) = patch_policy(
        &state,
        &group_id,
        serde_json::json!({"preset": "private_secure", "confidentiality": "signed_public"}),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "explicit signed_public override must succeed: {body}"
    );
    Ok(())
}

#[tokio::test]
async fn unknown_confidentiality_and_keyless_treekem_rejected_422() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;

    // (a) Group with policy.confidentiality == Unknown, shared_secret == None.
    let group_a = "2a".repeat(32);
    {
        let mut info = x0x::groups::GroupInfo::with_policy(
            "test-a".to_string(),
            String::new(),
            state.agent.agent_id(),
            group_a.clone(),
            x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
        );
        info.policy.confidentiality = x0x::groups::GroupConfidentiality::Unknown;
        info.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_a.clone(), info);
    }
    let before_a = snapshot(&state, &group_a).await;
    let (status, body) = patch_policy(
        &state,
        &group_a,
        serde_json::json!({"confidentiality": "mls_encrypted"}),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "Unknown -> mls_encrypted must be 422: {body}"
    );
    assert_eq!(
        body["reason"].as_str(),
        Some("confidentiality_upgrade_unsupported"),
        "{body}"
    );
    assert_eq!(publish_attempts_count(&state), 0, "no publish for (a)");
    assert!(
        before_a == snapshot(&state, &group_a).await,
        "group_a state must be unchanged after 422"
    );

    // (b) Group with secure_plane == TreeKem, policy.confidentiality == SignedPublic,
    // no entry in state.treekem_groups.
    let group_b = "2b".repeat(32);
    {
        let mut info = x0x::groups::GroupInfo::with_policy(
            "test-b".to_string(),
            String::new(),
            state.agent.agent_id(),
            group_b.clone(),
            x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
        );
        info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
        info.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_b.clone(), info);
    }
    let before_b = snapshot(&state, &group_b).await;
    let (status, body) = patch_policy(
        &state,
        &group_b,
        serde_json::json!({"confidentiality": "mls_encrypted"}),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "keyless TreeKem -> mls_encrypted must be 422: {body}"
    );
    assert_eq!(
        body["reason"].as_str(),
        Some("confidentiality_upgrade_unsupported"),
        "{body}"
    );
    assert_eq!(publish_attempts_count(&state), 0, "no publish for (b)");
    assert!(
        before_b == snapshot(&state, &group_b).await,
        "group_b state must be unchanged after 422"
    );

    // (c) Group with secure_plane == Gss, policy.confidentiality == SignedPublic,
    // shared_secret == None (simulates a downgraded group whose secret is gone).
    let group_c = "2c".repeat(32);
    {
        let mut info = x0x::groups::GroupInfo::with_policy(
            "test-c".to_string(),
            String::new(),
            state.agent.agent_id(),
            group_c.clone(),
            x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
        );
        // shared_secret is already None from PublicOpen; make explicit.
        info.shared_secret = None;
        info.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_c.clone(), info);
    }
    let before_c = snapshot(&state, &group_c).await;
    let (status, body) = patch_policy(
        &state,
        &group_c,
        serde_json::json!({"confidentiality": "mls_encrypted"}),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "keyless GSS -> mls_encrypted must be 422: {body}"
    );
    assert_eq!(
        body["reason"].as_str(),
        Some("confidentiality_upgrade_unsupported"),
        "{body}"
    );
    assert_eq!(publish_attempts_count(&state), 0, "no publish for (c)");
    assert!(
        before_c == snapshot(&state, &group_c).await,
        "group_c state must be unchanged after 422"
    );
    Ok(())
}

#[tokio::test]
async fn valid_policy_updates_and_keyed_roundtrip_return_200() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;

    // SignedPublic staying SignedPublic: policy_revision increments.
    let group_sp = "40".repeat(32);
    insert_signed_public_group(&state, &group_sp).await;
    let rev_before = snapshot(&state, &group_sp).await.policy_revision;
    let (status, body) = patch_policy(
        &state,
        &group_sp,
        serde_json::json!({"write_access": "admin_only"}),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "signed_public -> signed_public must be 200: {body}"
    );
    assert!(
        snapshot(&state, &group_sp).await.policy_revision > rev_before,
        "policy_revision must increment on 200"
    );

    // MlsEncrypted (GSS with shared_secret) staying MlsEncrypted while changing another axis.
    let group_mls = "41".repeat(32);
    {
        let (mut info, _, _) = metadata_terminality_test_group(&state, &group_mls);
        info.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_mls.clone(), info);
    }
    let (status, body) = patch_policy(
        &state,
        &group_mls,
        serde_json::json!({"discoverability": "listed_to_contacts"}),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "mls_encrypted -> mls_encrypted (axis change) must be 200: {body}"
    );

    // MlsEncrypted (keyless: shared_secret = None) staying MlsEncrypted.
    let group_keyless = "42".repeat(32);
    {
        let mut info = x0x::groups::GroupInfo::with_policy(
            "keyless-mls".to_string(),
            String::new(),
            state.agent.agent_id(),
            group_keyless.clone(),
            x0x::groups::GroupPolicyPreset::PublicRequestSecure.to_policy(),
        );
        info.shared_secret = None;
        info.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_keyless.clone(), info);
    }
    let (status, body) = patch_policy(
        &state,
        &group_keyless,
        serde_json::json!({"write_access": "admin_only"}),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "keyless mls_encrypted -> mls_encrypted (axis change) must be 200: {body}"
    );

    // MlsEncrypted -> SignedPublic (downgrade always allowed).
    let group_down = "43".repeat(32);
    {
        let (mut info, _, _) = metadata_terminality_test_group(&state, &group_down);
        info.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_down.clone(), info);
    }
    let (status, body) = patch_policy(
        &state,
        &group_down,
        serde_json::json!({"confidentiality": "signed_public"}),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "mls_encrypted -> signed_public must be 200: {body}"
    );

    // SignedPublic -> MlsEncrypted on that same GSS group: rejected 422 regardless of retained keys.
    let before_down = snapshot(&state, &group_down).await;
    let publishes_before_down = publish_attempts_count(&state);
    let (status, body) = patch_policy(
        &state,
        &group_down,
        serde_json::json!({"confidentiality": "mls_encrypted"}),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "signed_public -> mls_encrypted on keyed GSS group must be 422: {body}"
    );
    assert_eq!(
        body["reason"].as_str(),
        Some("confidentiality_upgrade_unsupported"),
        "{body}"
    );
    assert!(
        before_down == snapshot(&state, &group_down).await,
        "group state must be unchanged after 422 rejection"
    );
    assert_eq!(
        publish_attempts_count(&state),
        publishes_before_down,
        "no publish attempts on 422"
    );

    // SignedPublic -> MlsEncrypted on a TreeKem group: rejected 422 regardless of retained keys.
    let group_tk = "44".repeat(32);
    {
        let mut info = x0x::groups::GroupInfo::with_policy(
            "treekem-keyed".to_string(),
            String::new(),
            state.agent.agent_id(),
            group_tk.clone(),
            x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
        );
        info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
        info.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_tk.clone(), info);
        let seed = [0x44u8; 32];
        let live = x0x::mls::TreeKemMlsGroup::create(
            group_tk.as_bytes().to_vec(),
            state.agent.agent_id(),
            &seed,
        )?;
        state
            .treekem_groups
            .write()
            .await
            .insert(group_tk.clone(), Arc::new(tokio::sync::Mutex::new(live)));
    }
    let before_tk = snapshot(&state, &group_tk).await;
    let publishes_before_tk = publish_attempts_count(&state);
    let (status, body) = patch_policy(
        &state,
        &group_tk,
        serde_json::json!({"confidentiality": "mls_encrypted"}),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "signed_public -> mls_encrypted on keyed TreeKem group must be 422: {body}"
    );
    assert_eq!(
        body["reason"].as_str(),
        Some("confidentiality_upgrade_unsupported"),
        "{body}"
    );
    assert!(
        before_tk == snapshot(&state, &group_tk).await,
        "group state must be unchanged after 422 rejection"
    );
    assert_eq!(
        publish_attempts_count(&state),
        publishes_before_tk,
        "no publish attempts on 422"
    );
    Ok(())
}
