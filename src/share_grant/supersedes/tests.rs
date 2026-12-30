use super::*;
use crate::dm::CapabilityRegistry;
use crate::dm_inbox::{DmTypedPayload, DmTypedPayloadCompletion};
use crate::identity::{AgentId, MachineId, UserId};
use crate::share_grant::names::{handle_share_grant_v2_dm, GrantNames};
use crate::share_grant::{
    unix_now_secs, GrantRole, Grantee, ShareCap, ShareGrantStore, SHARE_GRANT_STORE_FILE,
};
use crate::trust::TrustDecision;

const LOCAL: AgentId = AgentId([0x11; 32]);

fn grant(owner: &UserKeypair, id: u8, grantee: Grantee, expiry_in: u64) -> ShareGrant {
    let now = unix_now_secs();
    ShareGrant::sign(
        owner,
        [id; 32],
        grantee,
        vec![AgentId([0x22; 32])],
        vec![ShareCap::Dm],
        now - 5,
        now + expiry_in,
    )
    .unwrap()
}

fn v3(owner: &UserKeypair, grant: ShareGrant, old: [u8; 32]) -> ShareGrantV3 {
    ShareGrantV3 {
        supersedes: SignedSupersedes::sign(owner, &grant, old).unwrap(),
        names: None,
        grant,
    }
}

async fn receive(
    store: &ShareGrantStore,
    payload: Vec<u8>,
) -> crate::dm_inbox::DmTypedPayloadCompletionResult {
    handle_share_grant_v2_dm(
        Some(store),
        None,
        &crate::names::NameStore::in_memory(),
        None,
        |_: UserId| async { false },
        |_| async { std::collections::BTreeSet::new() },
        DmTypedPayload {
            sender: AgentId([0xEE; 32]),
            machine_id: MachineId([0xEF; 32]),
            payload,
            verified: true,
            trust_decision: Some(TrustDecision::Accept),
            received_at_unix_ms: 0,
            request_id: [0; 16],
            completion: None,
        },
    )
    .await
}

/// XX-312 G3: a received renewal carries its link, the link survives a
/// restart, and the old grant is still held and valid to its own expiry.
#[tokio::test]
async fn a_received_renewal_keeps_its_link_and_the_old_grant_stays_valid() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(SHARE_GRANT_STORE_FILE);
    let owner = UserKeypair::generate().unwrap();
    let old = grant(&owner, 1, Grantee::Agent(LOCAL), 600);
    let new = grant(&owner, 2, Grantee::Agent(LOCAL), 3_600);
    let store = ShareGrantStore::load(path.clone(), LOCAL, None).await;
    store.accept(old.clone(), unix_now_secs()).await.unwrap();

    let envelope = v3(&owner, new.clone(), old.grant_id);
    let payload = envelope.to_dm_payload().unwrap();
    assert_eq!(ShareGrantV3::from_dm_payload(&payload).unwrap(), envelope);
    assert_eq!(
        receive(&store, payload.clone()).await,
        Ok(DmTypedPayloadCompletion::Inserted)
    );
    assert_eq!(
        receive(&store, payload).await,
        Ok(DmTypedPayloadCompletion::Duplicate)
    );

    let reloaded = ShareGrantStore::load(path, LOCAL, None).await;
    for held in [&store, &reloaded] {
        assert_eq!(held.supersedes(&new.grant_id), Some(old.grant_id));
        assert_eq!(held.supersedes(&old.grant_id), None);
        let grants = held.grants(GrantRole::Received);
        assert!(grants.contains(&old) && grants.contains(&new));
        assert!(old.is_active_at(old.expiry - 1) && !old.is_active_at(old.expiry));
        let now = unix_now_secs();
        assert_eq!(
            held.grant_view(&new, now, false)["supersedes"],
            hex::encode(old.grant_id)
        );
        let old_view = held.grant_view(&old, now, false);
        assert!(old_view.get("supersedes").is_none(), "{old_view}");
        assert_eq!(old_view, old.to_view(now, false));
    }
}

/// The owner signs the link over this grant: another key, another grant, a
/// changed id and a self link are all refused.
#[test]
fn a_link_is_bound_to_its_grant_and_owner() {
    let owner = UserKeypair::generate().unwrap();
    let new = grant(&owner, 2, Grantee::Agent(LOCAL), 3_600);
    let good = v3(&owner, new.clone(), [1; 32]);
    good.verify().unwrap();

    let mut changed = good.clone();
    changed.supersedes.grant_id = [3; 32];
    assert!(changed.verify().is_err());
    let mut moved = good.clone();
    moved.grant = grant(&owner, 4, Grantee::Agent(LOCAL), 3_600);
    assert!(moved.verify().is_err());
    let mut to_itself = good;
    to_itself.supersedes.grant_id = new.grant_id;
    assert!(to_itself.verify().is_err());

    assert!(SignedSupersedes::sign(&owner, &new, new.grant_id).is_err());
    let other = UserKeypair::generate().unwrap();
    assert!(SignedSupersedes::sign(&other, &new, [1; 32]).is_err());
}

/// A link to a held grant of another issuer or grantee is refused for good,
/// and the renewal is not stored. A link to a grant this install never got is
/// accepted: the owner signed it, and there is nothing to compare.
#[tokio::test]
async fn a_link_to_another_issuer_or_grantee_is_refused() {
    let owner = UserKeypair::generate().unwrap();
    let other = UserKeypair::generate().unwrap();
    let store = ShareGrantStore::in_memory(LOCAL, Some(owner.user_id()));
    let foreign = grant(&other, 1, Grantee::Agent(LOCAL), 3_600);
    let elsewhere = grant(&owner, 2, Grantee::Agent(AgentId([0x33; 32])), 3_600);
    for held in [&foreign, &elsewhere] {
        store.accept(held.clone(), unix_now_secs()).await.unwrap();
        let new = grant(&owner, 0x40, Grantee::Agent(LOCAL), 3_600);
        let payload = v3(&owner, new.clone(), held.grant_id)
            .to_dm_payload()
            .unwrap();
        assert_eq!(
            receive(&store, payload).await,
            Ok(DmTypedPayloadCompletion::Refused("supersedes_invalid"))
        );
        assert!(!store.grants(GrantRole::Issued).contains(&new));
    }
    let new = grant(&owner, 0x41, Grantee::Agent(LOCAL), 3_600);
    let payload = v3(&owner, new, [0x99; 32]).to_dm_payload().unwrap();
    assert_eq!(
        receive(&store, payload).await,
        Ok(DmTypedPayloadCompletion::Inserted)
    );
}

/// The old formats do not change: a v1 and a v2 delivery without a link still
/// decode, and an older peer's strict decoder refuses only the v3 prefix, which
/// it is never sent.
#[tokio::test]
async fn grants_without_a_link_still_decode_and_are_stored() {
    let owner = UserKeypair::generate().unwrap();
    let store = ShareGrantStore::in_memory(LOCAL, None);
    let plain = grant(&owner, 1, Grantee::Agent(LOCAL), 3_600);
    let payload = plain.to_dm_payload().unwrap();
    assert_eq!(ShareGrant::from_dm_payload(&payload).unwrap(), plain);
    store.accept(plain.clone(), unix_now_secs()).await.unwrap();

    let named = ShareGrantV2::sign(
        &owner,
        grant(&owner, 2, Grantee::Agent(LOCAL), 3_600),
        GrantNames {
            owner_name: Some("Alice".into()),
            machines: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(
        receive(&store, named.to_dm_payload().unwrap()).await,
        Ok(DmTypedPayloadCompletion::Inserted)
    );
    assert_eq!(store.supersedes(&plain.grant_id), None);
    assert_eq!(store.supersedes(&named.grant.grant_id), None);

    let linked = v3(&owner, plain, [9; 32]).to_dm_payload().unwrap();
    assert!(ShareGrant::from_dm_payload(&linked).is_err());
    assert!(ShareGrantV2::from_dm_payload(&linked).is_err());
}

#[test]
fn share_grant_supersedes_v1_is_route_gated_bit_33() {
    let bit = CapabilityRegistry::SHARE_GRANT_SUPERSEDES_V1;
    assert_eq!(bit, 1 << 33);
    let payload = [SHARE_GRANT_V3_DM_PREFIX, b"body"].concat();
    assert_eq!(
        CapabilityRegistry::required_for_payload(&payload),
        Some((bit, "share_grant_supersedes_v1"))
    );
    assert!(CapabilityRegistry::advertised([SHARE_GRANT_V3_DM_PREFIX]).supports(bit));
    assert!(!CapabilityRegistry::advertised([super::super::SHARE_GRANT_DM_PREFIX]).supports(bit));
}
