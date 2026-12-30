use super::*;
use crate::dm_inbox::DmTypedPayload;
use crate::identity::{MachineId, UserKeypair};
use crate::revocation::RevocationSet;
use crate::share_grant::{
    handle_share_grant_dm, handle_share_grant_dm_checked, unix_now_secs, Grantee, ShareCap,
    ShareGrant, ShareGrantStore, MAX_RECEIVED_GRANTS_PER_OWNER,
};

const LOCAL: AgentId = AgentId([0x11; 32]);

fn grant(owner: &UserKeypair, id: u8, expiry_in: u64) -> ShareGrant {
    let now = unix_now_secs();
    ShareGrant::sign(
        owner,
        [id; 32],
        Grantee::Agent(LOCAL),
        vec![AgentId([0x22; 32])],
        vec![ShareCap::Dm],
        now - 5,
        now + expiry_in,
    )
    .unwrap()
}

fn typed(payload: Vec<u8>, trust: Option<TrustDecision>) -> DmTypedPayload {
    DmTypedPayload {
        sender: AgentId([0xEE; 32]),
        machine_id: MachineId([0xEF; 32]),
        payload,
        verified: true,
        trust_decision: trust,
        received_at_unix_ms: 0,
        request_id: [0; 16],
        completion: None,
    }
}

async fn full_store(owner: &UserKeypair) -> ShareGrantStore {
    let store = ShareGrantStore::in_memory(LOCAL, None);
    for id in 0..MAX_RECEIVED_GRANTS_PER_OWNER {
        store
            .accept(grant(owner, id as u8, 3_600), unix_now_secs())
            .await
            .unwrap();
    }
    store
}

/// XX-312 G4: an accepted sender is told that the store is full. A stranger
/// or a sender with no decision gets the plain withhold.
#[tokio::test]
async fn only_an_accepted_sender_is_told_that_the_store_is_full() {
    let owner = UserKeypair::generate().unwrap();
    let store = full_store(&owner).await;
    let payload = grant(&owner, 0xF0, 3_600).to_dm_payload().unwrap();
    assert_eq!(
        handle_share_grant_dm(
            Some(&store),
            typed(payload.clone(), Some(TrustDecision::Accept))
        )
        .await,
        Ok(DmTypedPayloadCompletion::Refused("recipient_store_full"))
    );
    for trust in [
        None,
        Some(TrustDecision::Unknown),
        Some(TrustDecision::AcceptWithFlag),
    ] {
        assert!(
            handle_share_grant_dm(Some(&store), typed(payload.clone(), trust))
                .await
                .is_err(),
            "{trust:?}"
        );
    }
}

/// Each final refusal has its own code. A failure that a later delivery can
/// survive is not final, or the sender would drop a grant it could deliver.
#[tokio::test]
async fn final_refusals_have_codes_and_passing_failures_do_not() {
    let owner = UserKeypair::generate().unwrap();
    let store = ShareGrantStore::in_memory(LOCAL, None);
    let held = grant(&owner, 1, 3_600);
    store.accept(held.clone(), unix_now_secs()).await.unwrap();
    let accept = Some(TrustDecision::Accept);

    let conflict = grant(&owner, 1, 7_200).to_dm_payload().unwrap();
    assert_eq!(
        handle_share_grant_dm(Some(&store), typed(conflict, accept)).await,
        Ok(DmTypedPayloadCompletion::Refused("grant_conflict"))
    );
    let mut forged = grant(&owner, 2, 3_600);
    forged.expiry += 1;
    assert_eq!(
        handle_share_grant_dm(Some(&store), typed(forged.to_dm_payload().unwrap(), accept)).await,
        Ok(DmTypedPayloadCompletion::Refused("grant_invalid"))
    );
    let revoked = grant(&owner, 3, 3_600);
    let mut set = RevocationSet::new();
    set.verify_and_insert(
        crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::ShareGrant(
                crate::revocation::ShareGrantRevocation {
                    grant_id: revoked.grant_id,
                    owner: owner.user_id(),
                    grant_expiry: revoked.expiry,
                },
            ),
            owner.public_key(),
            owner.secret_key(),
            unix_now_secs(),
            None,
        )
        .unwrap(),
        None,
    )
    .unwrap();
    let set = tokio::sync::RwLock::new(set);
    // The store's own check, for a revocation that lands after the handler's.
    let refused = store
        .accept_reporting_with_revocations(revoked.clone(), unix_now_secs(), false, Some(&set))
        .await
        .unwrap_err();
    assert_eq!(
        refused.into_receive_error(true).refusal,
        Some(GrantRefusal::Revoked)
    );
    assert_eq!(
        handle_share_grant_dm_checked(
            Some(&store),
            Some(&set),
            typed(revoked.to_dm_payload().unwrap(), accept),
        )
        .await,
        Ok(DmTypedPayloadCompletion::Refused("grant_revoked"))
    );

    let foreign = ShareGrantStore::in_memory(AgentId([0x77; 32]), None);
    let not_for_us = grant(&owner, 4, 3_600).to_dm_payload().unwrap();
    assert!(
        handle_share_grant_dm(Some(&foreign), typed(not_for_us, accept))
            .await
            .is_err()
    );
    assert!(handle_share_grant_dm(
        Some(&store),
        typed(
            [crate::share_grant::SHARE_GRANT_DM_PREFIX, b"newer format"].concat(),
            accept
        )
    )
    .await
    .is_err());
    assert_eq!(
        store.grants(crate::share_grant::GrantRole::Received),
        [held]
    );
}

#[test]
fn peer_codes_round_trip_and_untrusted_text_is_not_repeated() {
    for refusal in [
        GrantRefusal::RecipientStoreFull,
        GrantRefusal::Revoked,
        GrantRefusal::Conflict,
        GrantRefusal::Invalid,
        GrantRefusal::SupersedesInvalid,
        GrantRefusal::Other("newer_code_2".into()),
    ] {
        assert_eq!(GrantRefusal::from_code(refusal.code()), refusal);
    }
    let long = "a".repeat(MAX_CODE_BYTES + 1);
    for hostile in ["", "Has Spaces", "x\n", long.as_str()] {
        assert_eq!(GrantRefusal::from_code(hostile).code(), "grant_refused");
    }
}
