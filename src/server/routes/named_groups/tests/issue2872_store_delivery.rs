//! #2872: which groups `[gossip] group_delivery = "roster"` restricts.

use super::*;

use x0x::groups::{GroupConfidentiality, GroupDiscoverability, GroupPolicyPreset};

#[test]
fn only_a_group_outside_public_discovery_and_public_stores_is_restricted() {
    for (preset, restricted) in [
        (GroupPolicyPreset::PrivateSecure, true),
        (GroupPolicyPreset::PublicRequestSecure, false),
        (GroupPolicyPreset::PublicOpen, false),
        (GroupPolicyPreset::PublicAnnounce, false),
    ] {
        assert_eq!(
            restricts_store_delivery(&preset.to_policy()),
            restricted,
            "{preset:?}"
        );
    }
    let mut policy = GroupPolicyPreset::PrivateSecure.to_policy();
    policy.discoverability = GroupDiscoverability::ListedToContacts;
    assert!(restricts_store_delivery(&policy));
    policy.confidentiality = GroupConfidentiality::SignedPublic;
    assert!(!restricts_store_delivery(&policy));
}
