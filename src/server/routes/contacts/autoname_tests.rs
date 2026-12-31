#![cfg(test)]
//! End-to-end daemon/API tests for automatic contact display naming (x0x #2977).

use super::*;
use crate::contacts::{Contact, IdentityType, TrustLevel};
use crate::groups::{GroupInfo, GroupMember, GroupMemberState, GroupRole};
use crate::identity::{
    AgentCertificate, AgentId, AgentKeypair, MachineId, MachineKeypair, UserKeypair,
};
use crate::owner_sync::{OwnerEnrollment, SyncKind, SyncValue};
use crate::revocation::{RevocationRecord, RevokedSubject};

async fn owned_daemon() -> (Daemon, UserKeypair) {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path();
    let owner = UserKeypair::generate().unwrap();
    let user_key_path = data_dir.join("user.key");
    crate::storage::save_user_keypair_to(&owner, &user_key_path)
        .await
        .unwrap();
    let agent_kp = AgentKeypair::generate().unwrap();
    let agent_key_path = data_dir.join("agent.key");
    crate::storage::save_agent_keypair_to(&agent_kp, &agent_key_path)
        .await
        .unwrap();
    let cert = AgentCertificate::issue(&owner, &agent_kp).unwrap();
    let cert_path = data_dir.join("agent.cert");
    crate::storage::save_agent_certificate_to(&cert, &cert_path)
        .await
        .unwrap();
    let agent = Arc::new(
        x0x::Agent::builder()
            .with_identity_dir(data_dir)
            .with_machine_key(data_dir.join("machine.key"))
            .with_agent_key_path(&agent_key_path)
            .with_user_key_path(&user_key_path)
            .with_agent_cert_path(&cert_path)
            .with_peer_cache_disabled()
            .with_contact_store_path(data_dir.join("contacts.json"))
            .build()
            .await
            .unwrap(),
    );
    let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
        data_dir,
        Arc::clone(&agent),
    )
    .await
    .unwrap();
    if let Some(sync) = state.owner_sync.as_ref() {
        state
            .agent
            .install_owner_device_store(Arc::clone(sync.store()));
    }
    (Daemon { state, dir }, owner)
}

async fn restart_owned_daemon(dir: tempfile::TempDir) -> Daemon {
    let data_dir = dir.path();
    let user_key_path = data_dir.join("user.key");
    let cert_path = data_dir.join("agent.cert");
    let agent = Arc::new(
        x0x::Agent::builder()
            .with_identity_dir(data_dir)
            .with_machine_key(data_dir.join("machine.key"))
            .with_agent_key_path(data_dir.join("agent.key"))
            .with_user_key_path(&user_key_path)
            .with_agent_cert_path(&cert_path)
            .with_peer_cache_disabled()
            .with_contact_store_path(data_dir.join("contacts.json"))
            .build()
            .await
            .unwrap(),
    );
    let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
        data_dir,
        Arc::clone(&agent),
    )
    .await
    .unwrap();
    if let Some(sync) = state.owner_sync.as_ref() {
        state
            .agent
            .install_owner_device_store(Arc::clone(sync.store()));
    }
    Daemon { state, dir }
}

async fn get_contacts(daemon: &Daemon) -> Vec<serde_json::Value> {
    let router = crate::server::build_api_router(&daemon.state);
    let (status, body) = api_json(&router, "GET", "/contacts", "test-token", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["contacts"].as_array().cloned().unwrap()
}

fn find_contact<'a>(contacts: &'a [serde_json::Value], agent: &AgentId) -> &'a serde_json::Value {
    let hex_id = hex::encode(agent.0);
    contacts
        .iter()
        .find(|c| c["agent_id"] == hex_id.as_str())
        .unwrap_or_else(|| panic!("contact {hex_id} missing from {contacts:?}"))
}

async fn announce_verified(
    daemon: &Daemon,
    agent: AgentId,
    machine: MachineId,
    self_name: Option<&str>,
    announced_at: u64,
    cert: Option<AgentCertificate>,
) {
    let mut seen = crate::discovered_agent_fixture(0, announced_at, &[], None);
    seen.agent_id = agent;
    seen.machine_id = machine;
    seen.self_name = self_name.map(str::to_string);
    seen.announced_at = announced_at;
    seen.last_seen = announced_at;
    seen.user_id = cert.as_ref().and_then(|c| c.user_id().ok());
    seen.cert_not_after = cert.as_ref().and_then(AgentCertificate::not_after);
    seen.agent_certificate = cert;
    daemon
        .state
        .agent
        .insert_discovered_agent_for_testing(seen)
        .await;
}

async fn insert_group_member(
    daemon: &Daemon,
    group_id: &str,
    member: AgentId,
    display_name: Option<&str>,
    member_state: GroupMemberState,
    local_state: GroupMemberState,
    withdrawn: bool,
) {
    let local_hex = hex::encode(daemon.state.agent.agent_id().0);
    let member_hex = hex::encode(member.0);
    let mut groups = daemon.state.named_groups.write().await;
    let info = groups.entry(group_id.to_string()).or_insert_with(|| {
        let mut info = GroupInfo::new(
            group_id.to_string(),
            String::new(),
            daemon.state.agent.agent_id(),
            group_id.to_string(),
        );
        // Use `group_id` directly as `stable_group_id()` so tests control tie-break ordering.
        info.genesis = None;
        info
    });
    info.withdrawn = withdrawn;
    if let Some(local_member) = info.members_v2.get_mut(&local_hex) {
        local_member.state = local_state;
    }
    info.members_v2.insert(
        member_hex.clone(),
        GroupMember {
            agent_id: member_hex,
            user_id: None,
            role: GroupRole::Member,
            state: member_state,
            display_name: display_name.map(str::to_string),
            joined_at: 100,
            updated_at: 100,
            added_by: None,
            removed_by: None,
            kem_public_key_b64: None,
            kem_key_sequence: None,
            kem_key_revision: None,
            treekem_key_package_b64: None,
            treekem_key_package_hash: None,
            certificate_missing_since_ms: None,
            certificate: None,
            certificate_digest: None,
        },
    );
}

async fn enroll_own_machine(
    daemon: &Daemon,
    owner: &UserKeypair,
    machine: MachineId,
    machine_name: Option<&str>,
    display_name: Option<&str>,
) {
    let sync = daemon.state.owner_sync.as_ref().expect("owner_sync");
    let now_ms = unix_now().saturating_mul(1_000);
    let enrollment = OwnerEnrollment::sign(machine, owner, now_ms, None).unwrap();
    sync.store().enroll(enrollment).await.unwrap();
    sync.store()
        .mint(
            SyncKind::MachineNames,
            &hex::encode(machine.0),
            &SyncValue::MachineNames {
                display_name: display_name.map(str::to_string),
                machine_name: machine_name.map(str::to_string),
            },
            owner,
            daemon.state.agent.machine_id(),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn precedence_steps_in_isolation_and_user_label_override_and_clear() {
    let (daemon, owner) = owned_daemon().await;
    let router = crate::server::build_api_router(&daemon.state);
    let now = unix_now();

    // 4. hex in isolation
    let hex_only = agent_id();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&hex_only, TrustLevel::Known);

    // 3b. group in isolation (lowest group id breaks ties)
    let group_only = agent_id();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&group_only, TrustLevel::Known);
    insert_group_member(
        &daemon,
        "group-z",
        group_only,
        Some("From Z"),
        GroupMemberState::Active,
        GroupMemberState::Active,
        false,
    )
    .await;
    insert_group_member(
        &daemon,
        "group-a",
        group_only,
        Some("From A"),
        GroupMemberState::Active,
        GroupMemberState::Active,
        false,
    )
    .await;

    // 3a. card in isolation (beats group)
    let card_only = AgentKeypair::generate().unwrap();
    let mut card = crate::groups::card::AgentCard::new(
        "Card Alice".to_string(),
        &card_only.agent_id(),
        &hex::encode(machine_id().0),
    );
    card.sign(&card_only).unwrap();
    let (status, _) = api_json(
        &router,
        "POST",
        "/agent/card/import",
        "test-token",
        Some(serde_json::json!({ "card": card.to_link() })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    insert_group_member(
        &daemon,
        "group-a",
        card_only.agent_id(),
        Some("Group Alice"),
        GroupMemberState::Active,
        GroupMemberState::Active,
        false,
    )
    .await;

    // 2. own_machine in isolation (beats card)
    let own_kp = AgentKeypair::generate().unwrap();
    let own_machine = machine_id();
    let own_cert = AgentCertificate::issue(&owner, &own_kp).unwrap();
    enroll_own_machine(&daemon, &owner, own_machine, Some("studio1"), None).await;
    daemon
        .state
        .contacts
        .write()
        .await
        .add_with_card_label(Contact {
            agent_id: own_kp.agent_id(),
            trust_level: TrustLevel::Known,
            label: Some("Card Studio".to_string()),
            added_at: now,
            last_seen: None,
            identity_type: IdentityType::Known,
            machines: Vec::new(),
            dm_capabilities: None,
        });
    announce_verified(
        &daemon,
        own_kp.agent_id(),
        own_machine,
        None,
        now,
        Some(own_cert),
    )
    .await;

    // 1. advertised in isolation (beats own_machine and card)
    let adv_kp = AgentKeypair::generate().unwrap();
    let adv_machine = machine_id();
    let adv_cert = AgentCertificate::issue(&owner, &adv_kp).unwrap();
    enroll_own_machine(&daemon, &owner, adv_machine, Some("labbox"), None).await;
    daemon
        .state
        .contacts
        .write()
        .await
        .add_with_card_label(Contact {
            agent_id: adv_kp.agent_id(),
            trust_level: TrustLevel::Known,
            label: Some("Card Lab".to_string()),
            added_at: now,
            last_seen: None,
            identity_type: IdentityType::Known,
            machines: Vec::new(),
            dm_capabilities: None,
        });
    announce_verified(
        &daemon,
        adv_kp.agent_id(),
        adv_machine,
        Some("Advertised Lab"),
        now,
        Some(adv_cert),
    )
    .await;

    // 0b. legacy_label in isolation (beats advertised)
    let legacy_agent = agent_id();
    let legacy_machine = machine_id();
    daemon.state.contacts.write().await.add(Contact {
        agent_id: legacy_agent,
        trust_level: TrustLevel::Known,
        label: Some("Legacy Ben".to_string()),
        added_at: now,
        last_seen: None,
        identity_type: IdentityType::Known,
        machines: Vec::new(),
        dm_capabilities: None,
    });
    announce_verified(
        &daemon,
        legacy_agent,
        legacy_machine,
        Some("Advertised Ben"),
        now,
        None,
    )
    .await;

    // 0a. user_label overrides every other source
    let user_kp = AgentKeypair::generate().unwrap();
    let user_machine = machine_id();
    let user_cert = AgentCertificate::issue(&owner, &user_kp).unwrap();
    enroll_own_machine(&daemon, &owner, user_machine, Some("macmini"), None).await;
    let (status, _) = api_json(
        &router,
        "POST",
        "/contacts",
        "test-token",
        Some(serde_json::json!({
            "agent_id": hex::encode(user_kp.agent_id().0),
            "label": "My Custom Name"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    announce_verified(
        &daemon,
        user_kp.agent_id(),
        user_machine,
        Some("Advertised Mini"),
        now,
        Some(user_cert),
    )
    .await;
    insert_group_member(
        &daemon,
        "group-a",
        user_kp.agent_id(),
        Some("Group Mini"),
        GroupMemberState::Active,
        GroupMemberState::Active,
        false,
    )
    .await;

    let contacts = get_contacts(&daemon).await;

    let row_hex = find_contact(&contacts, &hex_only);
    assert_eq!(row_hex["display_name"], &hex::encode(hex_only.0)[..8]);
    assert_eq!(row_hex["name_source"], "hex");
    assert_eq!(row_hex["name_conflict"], false);
    assert!(row_hex.get("name_qualifier").is_none());

    let row_group = find_contact(&contacts, &group_only);
    assert_eq!(row_group["display_name"], "From A");
    assert_eq!(row_group["name_source"], "group");

    let row_card = find_contact(&contacts, &card_only.agent_id());
    assert_eq!(row_card["display_name"], "Card Alice");
    assert_eq!(row_card["name_source"], "card");

    let row_own = find_contact(&contacts, &own_kp.agent_id());
    assert_eq!(row_own["display_name"], "studio1");
    assert_eq!(row_own["name_source"], "own_machine");

    let row_adv = find_contact(&contacts, &adv_kp.agent_id());
    assert_eq!(row_adv["display_name"], "Advertised Lab");
    assert_eq!(row_adv["name_source"], "advertised");

    let row_legacy = find_contact(&contacts, &legacy_agent);
    assert_eq!(row_legacy["display_name"], "Legacy Ben");
    assert_eq!(row_legacy["name_source"], "legacy_label");

    let row_user = find_contact(&contacts, &user_kp.agent_id());
    assert_eq!(row_user["display_name"], "My Custom Name");
    assert_eq!(row_user["name_source"], "user_label");

    // Never write derived names into Contact.label.
    assert_eq!(daemon.contact(&hex_only).await.unwrap().label, None);
    assert_eq!(daemon.contact(&group_only).await.unwrap().label, None);

    // Clearing a user label via PATCH falls back to the next source (advertised).
    let (status, _) = api_json(
        &router,
        "PATCH",
        &format!("/contacts/{}", hex::encode(user_kp.agent_id().0)),
        "test-token",
        Some(serde_json::json!({ "label": "" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let contacts = get_contacts(&daemon).await;
    let row_after_clear = find_contact(&contacts, &user_kp.agent_id());
    assert_eq!(row_after_clear["display_name"], "Advertised Mini");
    assert_eq!(row_after_clear["name_source"], "advertised");
}

#[tokio::test]
async fn card_provenance_empty_card_preserves_user_label_and_connect_accept_marks_card() {
    let daemon = Daemon::new().await;
    let router = crate::server::build_api_router(&daemon.state);

    // 1. Existing user_label stays user_label when a card with empty name is imported.
    let peer = AgentKeypair::generate().unwrap();
    let (status, _) = api_json(
        &router,
        "POST",
        "/contacts",
        "test-token",
        Some(serde_json::json!({
            "agent_id": hex::encode(peer.agent_id().0),
            "label": "Typed By User"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let mut empty_card = crate::groups::card::AgentCard::new(
        String::new(),
        &peer.agent_id(),
        &hex::encode(machine_id().0),
    );
    empty_card.sign(&peer).unwrap();
    let (status, _) = api_json(
        &router,
        "POST",
        "/agent/card/import",
        "test-token",
        Some(serde_json::json!({ "card": empty_card.to_link() })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let contacts = get_contacts(&daemon).await;
    let row = find_contact(&contacts, &peer.agent_id());
    assert_eq!(row["display_name"], "Typed By User");
    assert_eq!(row["name_source"], "user_label");

    // 2. Existing unlabelled contact that admits from a card gets name_source == "card".
    let existing = AgentKeypair::generate().unwrap();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&existing.agent_id(), TrustLevel::Known);
    let mut peer_card = crate::groups::card::AgentCard::new(
        "Connect Peer".to_string(),
        &existing.agent_id(),
        &hex::encode(machine_id().0),
    );
    peer_card.sign(&existing).unwrap();
    daemon
        .state
        .contacts
        .write()
        .await
        .admit_from_card(&existing.agent_id(), &peer_card, None)
        .unwrap();

    let contacts = get_contacts(&daemon).await;
    let row = find_contact(&contacts, &existing.agent_id());
    assert_eq!(row["display_name"], "Connect Peer");
    assert_eq!(row["name_source"], "card");
}

#[tokio::test]
async fn advertised_name_survives_expiry_eviction_restart_and_announce_flood() {
    let (daemon, _owner) = owned_daemon().await;
    let now = unix_now();
    let peer = agent_id();
    let peer_machine = machine_id();

    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&peer, TrustLevel::Known);
    announce_verified(&daemon, peer, peer_machine, Some("Quiet Bob"), now, None).await;
    daemon.state.agent.contact_name_cache().flush().await;

    // Simulate 900 s TTL expiry / removal from the in-memory discovery cache.
    daemon
        .state
        .agent
        .identity_discovery_cache()
        .write()
        .await
        .remove(&peer);
    let contacts = get_contacts(&daemon).await;
    let row = find_contact(&contacts, &peer);
    assert_eq!(row["display_name"], "Quiet Bob");
    assert_eq!(row["name_source"], "advertised");
    assert!(row.get("self_name").is_none());

    // Simulate an announce flood of >1024 strangers that evicts everything in discovery cache.
    for i in 1..=1_100u64 {
        let mut s_id = [0u8; 32];
        s_id[..8].copy_from_slice(&i.to_le_bytes());
        let stranger = AgentId(s_id);
        let mut seen = crate::discovered_agent_fixture(0, now + i, &[], None);
        seen.agent_id = stranger;
        seen.machine_id = MachineId(s_id);
        seen.self_name = Some(format!("Stranger-{i}"));
        seen.announced_at = now + i;
        seen.last_seen = now + i;
        daemon
            .state
            .agent
            .upsert_discovered_agent_for_test(seen)
            .await;
    }
    assert_eq!(
        daemon.state.agent.contact_name_cache().len().await,
        1,
        "strangers must never enter the contact name cache"
    );
    let contacts = get_contacts(&daemon).await;
    let row = find_contact(&contacts, &peer);
    assert_eq!(row["display_name"], "Quiet Bob");
    assert_eq!(row["name_source"], "advertised");

    // Simulate restart on the same data dir (discovery cache starts empty).
    daemon.state.agent.contact_name_cache().flush().await;
    let dir = daemon.dir;
    drop(daemon.state);
    let restarted = restart_owned_daemon(dir).await;
    let contacts = get_contacts(&restarted).await;
    let row = find_contact(&contacts, &peer);
    assert_eq!(row["display_name"], "Quiet Bob");
    assert_eq!(row["name_source"], "advertised");
}

#[tokio::test]
async fn explicit_clear_removes_cached_name_while_legacy_none_keeps_it_even_after_expiry() {
    let daemon = Daemon::new().await;
    let now = unix_now();
    let peer = agent_id();
    let peer_machine = machine_id();
    let foreign_machine = machine_id();

    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&peer, TrustLevel::Known);
    announce_verified(&daemon, peer, peer_machine, Some("Alice"), now, None).await;

    // 1. Legacy announce (self_name: None) keeps cached name while entry exists.
    let mut legacy = crate::discovered_agent_fixture(0, now + 1, &[], None);
    legacy.agent_id = peer;
    legacy.machine_id = peer_machine;
    legacy.self_name = None;
    legacy.announced_at = now + 1;
    legacy.last_seen = now + 1;
    daemon
        .state
        .agent
        .upsert_discovered_agent_for_test(legacy.clone())
        .await;
    let contacts = get_contacts(&daemon).await;
    assert_eq!(find_contact(&contacts, &peer)["display_name"], "Alice");

    // 2. Discovery entry expires, then a legacy announce (None) recreates it -> STILL keeps Alice!
    daemon
        .state
        .agent
        .identity_discovery_cache()
        .write()
        .await
        .remove(&peer);
    legacy.announced_at = now + 2;
    legacy.last_seen = now + 2;
    daemon
        .state
        .agent
        .upsert_discovered_agent_for_test(legacy)
        .await;
    let contacts = get_contacts(&daemon).await;
    assert_eq!(find_contact(&contacts, &peer)["display_name"], "Alice");
    assert_eq!(find_contact(&contacts, &peer)["name_source"], "advertised");

    // 3. Foreign/unverified machine sending Some("") cannot clear the cached name.
    let mut spoof_clear = crate::discovered_agent_fixture(0, now + 3, &[], None);
    spoof_clear.agent_id = peer;
    spoof_clear.machine_id = foreign_machine;
    spoof_clear.self_name = Some(String::new());
    spoof_clear.announced_at = now + 3;
    spoof_clear.last_seen = now + 3;
    daemon
        .state
        .agent
        .upsert_discovered_agent_for_test(spoof_clear)
        .await;
    let contacts = get_contacts(&daemon).await;
    assert_eq!(find_contact(&contacts, &peer)["display_name"], "Alice");

    // 4. Explicit clear (Some("")) from the authority machine removes the cached name.
    let mut real_clear = crate::discovered_agent_fixture(0, now + 4, &[], None);
    real_clear.agent_id = peer;
    real_clear.machine_id = peer_machine;
    real_clear.self_name = Some(String::new());
    real_clear.announced_at = now + 4;
    real_clear.last_seen = now + 4;
    daemon
        .state
        .agent
        .upsert_discovered_agent_for_test(real_clear)
        .await;
    let contacts = get_contacts(&daemon).await;
    assert_eq!(find_contact(&contacts, &peer)["name_source"], "hex");
}

#[tokio::test]
async fn unverified_machine_supplies_no_name_and_removal_or_revocation_purges_cache() {
    let daemon = Daemon::new().await;
    let router = crate::server::build_api_router(&daemon.state);
    let now = unix_now();

    // Unverified announcing machine (no authority binding) supplies no name.
    let unverified_peer = agent_id();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&unverified_peer, TrustLevel::Known);
    let mut spoof = crate::discovered_agent_fixture(0, now, &[], None);
    spoof.agent_id = unverified_peer;
    spoof.machine_id = machine_id();
    spoof.self_name = Some("Spoofed".to_string());
    spoof.announced_at = now;
    spoof.last_seen = now;
    daemon
        .state
        .agent
        .upsert_discovered_agent_for_test(spoof)
        .await;
    let contacts = get_contacts(&daemon).await;
    let row = find_contact(&contacts, &unverified_peer);
    assert_eq!(row["name_source"], "hex");
    assert_eq!(row["self_name"], "Spoofed");

    // Contact removal purges cached name.
    let removable = agent_id();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&removable, TrustLevel::Known);
    announce_verified(
        &daemon,
        removable,
        machine_id(),
        Some("WillRemove"),
        now,
        None,
    )
    .await;
    assert!(daemon
        .state
        .agent
        .contact_name_cache()
        .get(&removable)
        .await
        .is_some());
    let (status, _) = api_json(
        &router,
        "DELETE",
        &format!("/contacts/{}", hex::encode(removable.0)),
        "test-token",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(daemon
        .state
        .agent
        .contact_name_cache()
        .get(&removable)
        .await
        .is_none());

    // Contact revocation purges cached name.
    let revocable = agent_id();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&revocable, TrustLevel::Known);
    announce_verified(
        &daemon,
        revocable,
        machine_id(),
        Some("WillRevoke"),
        now,
        None,
    )
    .await;
    let (status, _) = api_json(
        &router,
        "POST",
        &format!("/contacts/{}/revoke", hex::encode(revocable.0)),
        "test-token",
        Some(serde_json::json!({ "reason": "lost" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(daemon
        .state
        .agent
        .contact_name_cache()
        .get(&revocable)
        .await
        .is_none());
    let contacts = get_contacts(&daemon).await;
    assert_eq!(find_contact(&contacts, &revocable)["name_source"], "hex");

    // Revoking the announcing machine in RevocationSet drops the cached advertised name on read.
    let machine_rev_peer = agent_id();
    let rev_machine_kp = MachineKeypair::generate().unwrap();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&machine_rev_peer, TrustLevel::Known);
    announce_verified(
        &daemon,
        machine_rev_peer,
        rev_machine_kp.machine_id(),
        Some("OnRevokedBox"),
        now,
        None,
    )
    .await;
    let rec = RevocationRecord::sign(
        RevokedSubject::Machine(rev_machine_kp.machine_id()),
        rev_machine_kp.public_key(),
        rev_machine_kp.secret_key(),
        now,
        Some("compromised".to_string()),
    )
    .unwrap();
    daemon
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(rec, None)
        .unwrap();
    let contacts = get_contacts(&daemon).await;
    assert_eq!(
        find_contact(&contacts, &machine_rev_peer)["name_source"],
        "hex"
    );
}

#[tokio::test]
async fn own_machine_rules_restart_hint_definite_negative_busy_and_foreign_user_id() {
    let (daemon, owner) = owned_daemon().await;
    let now = unix_now();
    let now_ms = now.saturating_mul(1_000);

    // 1. Certified, enrolled own daemon agent prefers MachineNames.display_name
    //    when HarnessDirectory identifies it as the daemon agent.
    let own_kp = AgentKeypair::generate().unwrap();
    let own_machine = machine_id();
    let own_cert = AgentCertificate::issue_with_expiry(&owner, &own_kp, Some(now + 3600)).unwrap();
    enroll_own_machine(
        &daemon,
        &owner,
        own_machine,
        Some("studio-box"),
        Some("Studio Daemon"),
    )
    .await;
    daemon
        .state
        .owner_sync
        .as_ref()
        .unwrap()
        .store()
        .mint(
            SyncKind::HarnessDirectory,
            &hex::encode(own_machine.0),
            &SyncValue::HarnessDirectory {
                machine_id: hex::encode(own_machine.0),
                daemon_agent_id: hex::encode(own_kp.agent_id().0),
                group_id: "harness-suite".to_string(),
                entries: Vec::new(),
            },
            &owner,
            daemon.state.agent.machine_id(),
        )
        .await
        .unwrap();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&own_kp.agent_id(), TrustLevel::Known);
    announce_verified(
        &daemon,
        own_kp.agent_id(),
        own_machine,
        None,
        now,
        Some(own_cert),
    )
    .await;

    // 1b. Without HarnessDirectory, a lone own agent uses machine_name (not display_name).
    let unknown_role_kp = AgentKeypair::generate().unwrap();
    let unknown_role_machine = machine_id();
    let unknown_role_cert =
        AgentCertificate::issue_with_expiry(&owner, &unknown_role_kp, Some(now + 3600)).unwrap();
    enroll_own_machine(
        &daemon,
        &owner,
        unknown_role_machine,
        Some("worker-box"),
        Some("Worker Daemon"),
    )
    .await;
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&unknown_role_kp.agent_id(), TrustLevel::Known);
    announce_verified(
        &daemon,
        unknown_role_kp.agent_id(),
        unknown_role_machine,
        None,
        now,
        Some(unknown_role_cert),
    )
    .await;

    // 2. Foreign contact announcing local user_id without a valid owner cert gets no own_machine.
    let fake_own = AgentKeypair::generate().unwrap();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&fake_own.agent_id(), TrustLevel::Known);
    let mut fake_seen = crate::discovered_agent_fixture(0, now, &[], None);
    fake_seen.agent_id = fake_own.agent_id();
    fake_seen.machine_id = own_machine;
    fake_seen.user_id = Some(owner.user_id());
    fake_seen.agent_certificate = None;
    daemon
        .state
        .agent
        .insert_discovered_agent_for_testing(fake_seen)
        .await;

    // 3. Unenrolled (tombstoned) machine gets no own_machine even with a valid
    //    owner cert and MachineNames record (and auto-enroll refuses tombstoned machines).
    let unenrolled_kp = AgentKeypair::generate().unwrap();
    let unenrolled_machine = machine_id();
    let unenrolled_cert = AgentCertificate::issue(&owner, &unenrolled_kp).unwrap();
    let sync_store = daemon.state.owner_sync.as_ref().unwrap().store();
    let past_enrollment = OwnerEnrollment::sign(unenrolled_machine, &owner, 1_000, None).unwrap();
    sync_store.enroll(past_enrollment).await.unwrap();
    assert!(sync_store.unenroll(&unenrolled_machine).await.unwrap());
    sync_store
        .mint(
            SyncKind::MachineNames,
            &hex::encode(unenrolled_machine.0),
            &SyncValue::MachineNames {
                display_name: None,
                machine_name: Some("unlinked-box".to_string()),
            },
            &owner,
            daemon.state.agent.machine_id(),
        )
        .await
        .unwrap();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&unenrolled_kp.agent_id(), TrustLevel::Known);
    announce_verified(
        &daemon,
        unenrolled_kp.agent_id(),
        unenrolled_machine,
        None,
        now,
        Some(unenrolled_cert),
    )
    .await;

    let contacts = get_contacts(&daemon).await;
    let own_row = find_contact(&contacts, &own_kp.agent_id());
    assert_eq!(own_row["display_name"], "Studio Daemon");
    assert_eq!(own_row["name_source"], "own_machine");
    let unknown_role_row = find_contact(&contacts, &unknown_role_kp.agent_id());
    assert_eq!(unknown_role_row["display_name"], "worker-box");
    assert_eq!(unknown_role_row["name_source"], "own_machine");
    assert_eq!(
        find_contact(&contacts, &fake_own.agent_id())["name_source"],
        "hex"
    );
    assert_eq!(
        find_contact(&contacts, &unenrolled_kp.agent_id())["name_source"],
        "hex"
    );

    // Hint was persisted for own_kp.
    daemon.state.agent.contact_name_cache().flush().await;
    let dir = daemon.dir;
    drop(daemon.state);

    // 4. Restart with evidence LOADED (ready_now == true) and NO usable record -> Absent -> hint works!
    let restarted = restart_owned_daemon(dir).await;
    let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
        restarted.state.agent.agent_id(),
        restarted.state.agent.owner_trust().clone(),
        restarted.state.agent.revocation_set(),
    ));
    policy.set_groups(Arc::new(|_| Some(true)));
    let evidence_store = Arc::new(
        crate::peer_evidence::PeerEvidenceStore::open(
            restarted.dir.path(),
            crate::peer_evidence::EvidenceConfig::default(),
            policy,
            now_ms,
        )
        .unwrap(),
    );
    let (runtime, ready) =
        crate::peer_evidence::EvidenceRuntime::loading_store_for_test(Arc::clone(&evidence_store));
    restarted
        .state
        .agent
        .owner_trust()
        .install_evidence(&runtime);

    // 4a. While Busy (!ready), hint keeps own_machine without flickering.
    let contacts_busy = get_contacts(&restarted).await;
    let row_busy = find_contact(&contacts_busy, &own_kp.agent_id());
    assert_eq!(row_busy["display_name"], "Studio Daemon");
    assert_eq!(row_busy["name_source"], "own_machine");

    // 4b. Once evidence is loaded (Absent: no record for own_kp), hint still works.
    ready.cancel();
    let contacts_absent = get_contacts(&restarted).await;
    let row_absent = find_contact(&contacts_absent, &own_kp.agent_id());
    assert_eq!(row_absent["display_name"], "Studio Daemon");
    assert_eq!(row_absent["name_source"], "own_machine");

    // 5. Paired DefiniteNegative: agent moved to another machine in loaded evidence ->
    //    hint REJECTED and dropped from cache without touching any cached advertised name.
    restarted
        .state
        .agent
        .contact_name_cache()
        .record_advertised_name(own_kp.agent_id(), "KeepMyAdv", own_machine, now, now)
        .await;
    let other_machine_kp = MachineKeypair::generate().unwrap();
    let moved_cert = AgentCertificate::issue(&owner, &own_kp).unwrap();
    let mut moved_rec =
        crate::peer_evidence::record_for_test(&own_kp, &other_machine_kp, now_ms, now_ms);
    moved_rec.certificate = Some(moved_cert.to_storage_bytes().unwrap());
    evidence_store
        .ingest(moved_rec, crate::peer_evidence::IngestSource::Hello, now_ms)
        .unwrap();
    let contacts_moved = get_contacts(&restarted).await;
    let moved_row = find_contact(&contacts_moved, &own_kp.agent_id());
    assert_eq!(moved_row["display_name"], "KeepMyAdv");
    assert_eq!(moved_row["name_source"], "advertised");
    let cached_after_defneg = restarted
        .state
        .agent
        .contact_name_cache()
        .get(&own_kp.agent_id())
        .await
        .expect("advertised entry must remain after hint drop");
    assert!(
        cached_after_defneg.own_machine.is_none(),
        "DefiniteNegative must drop the own_machine hint"
    );
    assert_eq!(
        cached_after_defneg.advertised.unwrap().name,
        "KeepMyAdv",
        "dropping the own_machine hint must not touch the advertised name"
    );
    let on_disk_after_defneg = crate::contact_names::ContactNameCache::load(
        restarted
            .state
            .agent
            .contact_name_cache()
            .path()
            .to_path_buf(),
    )
    .get(&own_kp.agent_id())
    .await
    .expect("advertised entry must remain on disk after hint drop");
    assert!(
        on_disk_after_defneg.own_machine.is_none(),
        "DefiniteNegative must persist the hint drop to disk"
    );
    assert_eq!(on_disk_after_defneg.advertised.unwrap().name, "KeepMyAdv");

    // 6. Expired hint cert -> rejected and dropped without touching advertised name.
    let expired_hint_peer = agent_id();
    restarted
        .state
        .contacts
        .write()
        .await
        .set_trust(&expired_hint_peer, TrustLevel::Known);
    restarted
        .state
        .agent
        .contact_name_cache()
        .record_advertised_name(expired_hint_peer, "ExpAdv", own_machine, now, now)
        .await;
    restarted
        .state
        .agent
        .contact_name_cache()
        .record_own_machine_hint(expired_hint_peer, own_machine, Some(1), now)
        .await;
    let contacts_exp = get_contacts(&restarted).await;
    assert_eq!(
        find_contact(&contacts_exp, &expired_hint_peer)["name_source"],
        "advertised"
    );
    let cached_after_exp = restarted
        .state
        .agent
        .contact_name_cache()
        .get(&expired_hint_peer)
        .await
        .expect("advertised entry must survive expired hint drop");
    assert!(
        cached_after_exp.own_machine.is_none(),
        "expired own_machine hint must be dropped"
    );
    assert_eq!(cached_after_exp.advertised.unwrap().name, "ExpAdv");

    // 7. Revoked binding rejects hint.
    let rev_bind_kp = AgentKeypair::generate().unwrap();
    let rev_bind_peer = rev_bind_kp.agent_id();
    let rev_bind_cert = AgentCertificate::issue(&owner, &rev_bind_kp).unwrap();
    restarted
        .state
        .contacts
        .write()
        .await
        .set_trust(&rev_bind_peer, TrustLevel::Known);
    restarted
        .state
        .agent
        .contact_name_cache()
        .record_own_machine_hint(rev_bind_peer, own_machine, Some(now + 3600), now)
        .await;
    assert_eq!(
        find_contact(&get_contacts(&restarted).await, &rev_bind_peer)["name_source"],
        "own_machine"
    );
    let binding_rev = RevocationRecord::sign(
        RevokedSubject::AgentMachineBinding(crate::revocation::AgentMachineBinding {
            agent: rev_bind_peer,
            machine: own_machine,
            move_epoch: 1,
        }),
        owner.public_key(),
        owner.secret_key(),
        now,
        Some("binding revoked".to_string()),
    )
    .unwrap();
    restarted
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(binding_rev, Some(&rev_bind_cert))
        .unwrap();
    assert_eq!(
        find_contact(&get_contacts(&restarted).await, &rev_bind_peer)["name_source"],
        "hex"
    );
}

#[tokio::test]
async fn group_roster_skips_unnamed_removed_banned_and_withdrawn() {
    let daemon = Daemon::new().await;
    let unnamed = agent_id();
    let removed = agent_id();
    let banned = agent_id();
    let withdrawn_peer = agent_id();
    let local_removed_peer = agent_id();
    for id in [unnamed, removed, banned, withdrawn_peer, local_removed_peer] {
        daemon
            .state
            .contacts
            .write()
            .await
            .set_trust(&id, TrustLevel::Known);
    }

    insert_group_member(
        &daemon,
        "g-unnamed",
        unnamed,
        None,
        GroupMemberState::Active,
        GroupMemberState::Active,
        false,
    )
    .await;
    insert_group_member(
        &daemon,
        "g-removed",
        removed,
        Some("Removed Member"),
        GroupMemberState::Removed,
        GroupMemberState::Active,
        false,
    )
    .await;
    insert_group_member(
        &daemon,
        "g-banned",
        banned,
        Some("Banned Member"),
        GroupMemberState::Banned,
        GroupMemberState::Active,
        false,
    )
    .await;
    insert_group_member(
        &daemon,
        "g-withdrawn",
        withdrawn_peer,
        Some("Withdrawn Group"),
        GroupMemberState::Active,
        GroupMemberState::Active,
        true,
    )
    .await;
    insert_group_member(
        &daemon,
        "g-local-out",
        local_removed_peer,
        Some("Local Left"),
        GroupMemberState::Active,
        GroupMemberState::Removed,
        false,
    )
    .await;

    let contacts = get_contacts(&daemon).await;
    for id in [unnamed, removed, banned, withdrawn_peer, local_removed_peer] {
        let row = find_contact(&contacts, &id);
        assert_eq!(row["name_source"], "hex", "agent {id} should yield hex");
        assert_eq!(row["display_name"], &hex::encode(id.0)[..8]);
    }
}

#[tokio::test]
async fn conflicts_own_machine_multi_agent_blocked_and_qualifier() {
    let (daemon, owner) = owned_daemon().await;
    let now = unix_now();

    // Set local display name and machine name.
    {
        let mut profile = daemon.state.profile.write().await;
        profile.display_name = Some("LocalMe".to_string());
        profile.machine_name = Some("local-mac".to_string());
    }

    // 1. Two strangers claiming NFKC-equivalent names both get name_conflict: true.
    let c1 = agent_id();
    let c2 = agent_id();
    for id in [c1, c2] {
        daemon
            .state
            .contacts
            .write()
            .await
            .set_trust(&id, TrustLevel::Unknown);
    }
    announce_verified(&daemon, c1, machine_id(), Some("Alice"), now, None).await;
    announce_verified(
        &daemon,
        c2,
        machine_id(),
        Some("Ａ\u{200B}ｌｉｃｅ"),
        now,
        None,
    )
    .await;

    // 2. Peer copying local display_name -> flagged.
    let copy_me = agent_id();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&copy_me, TrustLevel::Known);
    announce_verified(&daemon, copy_me, machine_id(), Some("localme"), now, None).await;

    // 3. Peer copying a user_label -> peer is flagged, user_label is NOT flagged.
    let trusted_bob = agent_id();
    let spoof_bob = agent_id();
    daemon
        .state
        .contacts
        .write()
        .await
        .add_with_local_label(Contact {
            agent_id: trusted_bob,
            trust_level: TrustLevel::Trusted,
            label: Some("Real Bob".to_string()),
            added_at: now,
            last_seen: None,
            identity_type: IdentityType::Known,
            machines: Vec::new(),
            dm_capabilities: None,
        });
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&spoof_bob, TrustLevel::Unknown);
    announce_verified(
        &daemon,
        spoof_bob,
        machine_id(),
        Some("real bob"),
        now,
        None,
    )
    .await;

    // 4. Two own agents on one own machine: no conflict, both show "studio · <short8>".
    let own_a = AgentKeypair::generate().unwrap();
    let own_b = AgentKeypair::generate().unwrap();
    let shared_machine = machine_id();
    enroll_own_machine(&daemon, &owner, shared_machine, Some("studio"), None).await;
    for kp in [&own_a, &own_b] {
        let cert = AgentCertificate::issue(&owner, kp).unwrap();
        daemon
            .state
            .contacts
            .write()
            .await
            .set_trust(&kp.agent_id(), TrustLevel::Known);
        announce_verified(
            &daemon,
            kp.agent_id(),
            shared_machine,
            None,
            now,
            Some(cert),
        )
        .await;
    }

    // 5. Foreign peer copying own machine name "studio" -> flagged, own agents NOT flagged.
    let spoof_studio = agent_id();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&spoof_studio, TrustLevel::Unknown);
    announce_verified(
        &daemon,
        spoof_studio,
        machine_id(),
        Some("STUDIO"),
        now,
        None,
    )
    .await;

    // 6. Blocked contact never marks a non-blocked contact.
    let clean_carol = agent_id();
    let blocked_carol = agent_id();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&clean_carol, TrustLevel::Known);
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&blocked_carol, TrustLevel::Blocked);
    announce_verified(&daemon, clean_carol, machine_id(), Some("Carol"), now, None).await;
    announce_verified(
        &daemon,
        blocked_carol,
        machine_id(),
        Some("Carol"),
        now,
        None,
    )
    .await;

    // 7. Two agents sharing a verified owner do not conflict, and get name_qualifier from owner petname.
    let friend_owner = UserKeypair::generate().unwrap();
    daemon
        .state
        .names
        .bind_owner(
            "ben",
            friend_owner.user_id(),
            crate::names::BindSource::Manual,
            now,
        )
        .await
        .unwrap();
    let ben_a = AgentKeypair::generate().unwrap();
    let ben_b = AgentKeypair::generate().unwrap();
    for kp in [&ben_a, &ben_b] {
        let cert = AgentCertificate::issue(&friend_owner, kp).unwrap();
        daemon
            .state
            .contacts
            .write()
            .await
            .set_trust(&kp.agent_id(), TrustLevel::Known);
        announce_verified(
            &daemon,
            kp.agent_id(),
            machine_id(),
            Some("Ben Agent"),
            now,
            Some(cert),
        )
        .await;
    }

    let contacts = get_contacts(&daemon).await;

    assert_eq!(find_contact(&contacts, &c1)["name_conflict"], true);
    assert_eq!(find_contact(&contacts, &c2)["name_conflict"], true);
    assert_eq!(find_contact(&contacts, &copy_me)["name_conflict"], true);

    assert_eq!(
        find_contact(&contacts, &trusted_bob)["name_conflict"],
        false
    );
    assert_eq!(find_contact(&contacts, &spoof_bob)["name_conflict"], true);

    let row_own_a = find_contact(&contacts, &own_a.agent_id());
    let row_own_b = find_contact(&contacts, &own_b.agent_id());
    assert_eq!(row_own_a["name_conflict"], false);
    assert_eq!(row_own_b["name_conflict"], false);
    assert_eq!(
        row_own_a["display_name"],
        format!("studio \u{00B7} {}", &hex::encode(own_a.agent_id().0)[..8])
    );
    assert_eq!(
        row_own_b["display_name"],
        format!("studio \u{00B7} {}", &hex::encode(own_b.agent_id().0)[..8])
    );
    assert_eq!(
        find_contact(&contacts, &spoof_studio)["name_conflict"],
        true
    );

    assert_eq!(
        find_contact(&contacts, &clean_carol)["name_conflict"],
        false
    );
    assert_eq!(
        find_contact(&contacts, &blocked_carol)["display_name"],
        "Carol"
    );

    let row_ben_a = find_contact(&contacts, &ben_a.agent_id());
    let row_ben_b = find_contact(&contacts, &ben_b.agent_id());
    assert_eq!(row_ben_a["name_conflict"], false);
    assert_eq!(row_ben_b["name_conflict"], false);
    assert_eq!(row_ben_a["name_qualifier"], "ben");
    assert_eq!(row_ben_b["name_qualifier"], "ben");
}

#[tokio::test]
async fn sanitises_user_labels_and_falls_through_when_empty_without_rewriting_stored_label() {
    let daemon = Daemon::new().await;
    let router = crate::server::build_api_router(&daemon.state);
    let now = unix_now();

    // 1. Dirty user label via POST /contacts (stored raw, sanitised in display_name).
    let dirty = agent_id();
    let raw_label = format!("\x1b[31m\u{202E}<b>{}</b>\u{200B}\n\t", "x".repeat(200));
    let (status, _) = api_json(
        &router,
        "POST",
        "/contacts",
        "test-token",
        Some(serde_json::json!({
            "agent_id": hex::encode(dirty.0),
            "label": raw_label,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 2. Invisible-only user label falls through to advertised name.
    let empty_after_clean = agent_id();
    let (status, _) = api_json(
        &router,
        "POST",
        "/contacts",
        "test-token",
        Some(serde_json::json!({
            "agent_id": hex::encode(empty_after_clean.0),
            "label": "\u{200B}\u{202E}\u{FEFF}",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    announce_verified(
        &daemon,
        empty_after_clean,
        machine_id(),
        Some("Fallback Adv"),
        now,
        None,
    )
    .await;

    let contacts = get_contacts(&daemon).await;
    let dirty_row = find_contact(&contacts, &dirty);
    assert_eq!(dirty_row["name_source"], "user_label");
    let display = dirty_row["display_name"].as_str().unwrap();
    assert!(display.len() <= crate::contacts::MAX_CONTACT_LABEL_BYTES);
    assert!(!display.contains('\x1b'));
    assert!(!display.contains('\u{202E}'));
    assert!(!display.contains('\u{200B}'));
    assert!(display.starts_with("<b>xxx"));
    // Stored label is untouched.
    assert_eq!(dirty_row["label"].as_str().unwrap(), raw_label);

    let fallback_row = find_contact(&contacts, &empty_after_clean);
    assert_eq!(fallback_row["display_name"], "Fallback Adv");
    assert_eq!(fallback_row["name_source"], "advertised");
}

#[tokio::test]
async fn naming_evidence_busy_does_not_alter_dm_standing_or_dm_allowed() {
    let (daemon, _owner) = owned_daemon().await;
    let now = unix_now();
    let now_ms = now.saturating_mul(1_000);

    // Install a loading (Busy) evidence runtime so naming probes hit Busy.
    let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
        daemon.state.agent.agent_id(),
        daemon.state.agent.owner_trust().clone(),
        daemon.state.agent.revocation_set(),
    ));
    policy.set_groups(Arc::new(|_| Some(true)));
    let evidence_store = Arc::new(
        crate::peer_evidence::PeerEvidenceStore::open(
            daemon.dir.path(),
            crate::peer_evidence::EvidenceConfig::default(),
            policy,
            now_ms,
        )
        .unwrap(),
    );
    let (runtime, _keep_loading) =
        crate::peer_evidence::EvidenceRuntime::loading_store_for_test(evidence_store);
    daemon.state.agent.owner_trust().install_evidence(&runtime);

    // Add multiple Blocked contacts with no live binding (dm_standing returns
    // Blocked without reading evidence, then naming probes evidence -> Busy)
    // and multiple Trusted contacts with live bindings (dm_standing returns
    // Trusted without reading evidence). Regardless of HashMap iteration order,
    // Blocked contacts precede Trusted contacts and must never poison their
    // dm_standing or dm_allowed.
    let mut blocked_ids = Vec::new();
    for _ in 0..8 {
        let id = agent_id();
        daemon
            .state
            .contacts
            .write()
            .await
            .set_trust(&id, TrustLevel::Blocked);
        blocked_ids.push(id);
    }

    let mut trusted_ids = Vec::new();
    for _ in 0..8 {
        let id = agent_id();
        let m = machine_id();
        daemon
            .state
            .contacts
            .write()
            .await
            .set_trust(&id, TrustLevel::Trusted);
        announce_verified(&daemon, id, m, Some("TrustedPeer"), now, None).await;
        trusted_ids.push(id);
    }

    let contacts = get_contacts(&daemon).await;
    for id in &blocked_ids {
        let row = find_contact(&contacts, id);
        assert_eq!(row["dm_standing"], "blocked");
        assert_eq!(row["dm_allowed"], false);
    }
    for id in &trusted_ids {
        let row = find_contact(&contacts, id);
        assert_eq!(
            row["dm_standing"], "trusted",
            "naming Busy on a blocked contact must not flip later Trusted contact to evidence_busy"
        );
        assert_eq!(row["dm_allowed"], true);
    }
}

#[tokio::test]
async fn definite_negative_dropped_hint_does_not_revive_after_restart() {
    let (daemon, owner) = owned_daemon().await;
    let now = unix_now();

    let own_kp = AgentKeypair::generate().unwrap();
    let own_machine = machine_id();
    let own_cert = AgentCertificate::issue_with_expiry(&owner, &own_kp, Some(now + 3600)).unwrap();
    enroll_own_machine(&daemon, &owner, own_machine, Some("studio-box"), None).await;
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&own_kp.agent_id(), TrustLevel::Known);
    announce_verified(
        &daemon,
        own_kp.agent_id(),
        own_machine,
        None,
        now,
        Some(own_cert),
    )
    .await;
    assert_eq!(
        find_contact(&get_contacts(&daemon).await, &own_kp.agent_id())["name_source"],
        "own_machine"
    );

    // Move own_kp onto an unenrolled machine -> live DefiniteNegative drops the hint immediately.
    let other_machine_kp = MachineKeypair::generate().unwrap();
    let moved_cert = AgentCertificate::issue(&owner, &own_kp).unwrap();
    announce_verified(
        &daemon,
        own_kp.agent_id(),
        other_machine_kp.machine_id(),
        None,
        now + 1,
        Some(moved_cert),
    )
    .await;

    // GET /contacts drops the persisted hint immediately.
    assert_eq!(
        find_contact(&get_contacts(&daemon).await, &own_kp.agent_id())["name_source"],
        "hex"
    );
    assert!(
        daemon
            .state
            .agent
            .contact_name_cache()
            .get(&own_kp.agent_id())
            .await
            .is_none(),
        "DefiniteNegative must drop the own_machine hint from cache"
    );

    // Restart with empty discovery and no evidence (Absent): the dropped hint must NOT revive.
    let dir = daemon.dir;
    drop(daemon.state);
    let restarted = restart_owned_daemon(dir).await;
    assert_eq!(
        find_contact(&get_contacts(&restarted).await, &own_kp.agent_id())["name_source"],
        "hex"
    );
}

#[tokio::test]
async fn resync_required_keeps_hint_moved_authority_absent_clears_hint_and_hint_write_checks_revocation(
) {
    let (daemon, owner) = owned_daemon().await;
    let now = unix_now();

    let own_kp = AgentKeypair::generate().unwrap();
    let machine_a = machine_id();
    let machine_b = machine_id();
    let own_cert = AgentCertificate::issue_with_expiry(&owner, &own_kp, Some(now + 3600)).unwrap();
    enroll_own_machine(&daemon, &owner, machine_a, Some("box-a"), None).await;
    enroll_own_machine(&daemon, &owner, machine_b, Some("box-b"), None).await;
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&own_kp.agent_id(), TrustLevel::Known);
    announce_verified(
        &daemon,
        own_kp.agent_id(),
        machine_a,
        None,
        now,
        Some(own_cert),
    )
    .await;
    let initial = find_contact(&get_contacts(&daemon).await, &own_kp.agent_id()).clone();
    assert_eq!(initial["name_source"], "own_machine");
    assert_eq!(initial["display_name"], "box-a");
    daemon.state.agent.contact_name_cache().flush().await;

    // 1. Temporary revocation_resync_required hides the name without deleting the hint.
    *daemon.state.agent.revocation_set().write().await =
        crate::revocation::RevocationSet::quarantined_carrier(
            crate::revocation::REVOCATION_CARRIER_V1,
        );
    let during_resync = find_contact(&get_contacts(&daemon).await, &own_kp.agent_id()).clone();
    assert_eq!(during_resync["name_source"], "hex");
    assert_eq!(
        daemon
            .state
            .agent
            .contact_name_cache()
            .get(&own_kp.agent_id())
            .await
            .and_then(|e| e.own_machine)
            .map(|h| h.machine_id),
        Some(machine_a),
        "temporary revocation_resync_required must not delete the own-machine hint"
    );

    // Clearing resync restores own_machine from the preserved hint even with empty discovery.
    *daemon.state.agent.revocation_set().write().await = crate::revocation::RevocationSet::new();
    daemon
        .state
        .agent
        .identity_discovery_cache()
        .write()
        .await
        .clear();
    let after_resync = find_contact(&get_contacts(&daemon).await, &own_kp.agent_id()).clone();
    assert_eq!(after_resync["name_source"], "own_machine");
    assert_eq!(after_resync["display_name"], "box-a");

    // 2. Authority machine moves to another enrolled own machine (machine_b) without a
    //    certificate yet -> own_machine_trust_eval returns Absent, and the stale hint for
    //    machine_a must be cleared immediately so it cannot revive after restart.
    daemon
        .state
        .agent
        .identity_discovery_cache()
        .write()
        .await
        .clear();
    announce_verified(&daemon, own_kp.agent_id(), machine_b, None, now + 1, None).await;
    assert_eq!(
        daemon
            .state
            .agent
            .owner_trust()
            .own_machine_trust_eval(
                daemon.state.agent.identity_discovery_cache().as_ref(),
                daemon.state.agent.revocation_set().as_ref(),
                &own_kp.agent_id(),
                &machine_b,
            )
            .await,
        crate::owner_trust::OwnMachineOutcome::Absent,
        "setup check: moved authority machine without cert must evaluate to Absent"
    );
    let after_move = find_contact(&get_contacts(&daemon).await, &own_kp.agent_id()).clone();
    assert_eq!(after_move["name_source"], "hex");
    assert!(
        daemon
            .state
            .agent
            .contact_name_cache()
            .get(&own_kp.agent_id())
            .await
            .is_none(),
        "stale hint for old machine must be cleared when authority machine moved and eval is Absent"
    );

    // 3. record_own_machine_hint_checked re-checks revocation_set and drops revoked subjects.
    let revoked_kp = AgentKeypair::generate().unwrap();
    daemon
        .state
        .contacts
        .write()
        .await
        .set_trust(&revoked_kp.agent_id(), TrustLevel::Known);
    let rev = RevocationRecord::sign(
        RevokedSubject::Agent(revoked_kp.agent_id()),
        revoked_kp.public_key(),
        revoked_kp.secret_key(),
        now,
        Some("revoked".to_string()),
    )
    .unwrap();
    daemon
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(rev, None)
        .unwrap();
    super::record_own_machine_hint_checked(
        &daemon.state,
        revoked_kp.agent_id(),
        machine_a,
        Some(now + 3600),
        now,
    )
    .await;
    assert!(
        daemon
            .state
            .agent
            .contact_name_cache()
            .get(&revoked_kp.agent_id())
            .await
            .is_none(),
        "record_own_machine_hint_checked must purge when subject is revoked"
    );

    // Restart: stale hint for own_kp must remain cleared.
    let dir = daemon.dir;
    drop(daemon.state);
    let restarted = restart_owned_daemon(dir).await;
    assert_eq!(
        find_contact(&get_contacts(&restarted).await, &own_kp.agent_id())["name_source"],
        "hex"
    );
}
