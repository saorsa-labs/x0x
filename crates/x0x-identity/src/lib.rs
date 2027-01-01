#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]
#![allow(missing_docs)]

pub mod agent_key_link;
pub mod card_wire;
pub mod cert_disclosure;
pub mod error;
pub mod identity;
pub mod mls_member;
pub mod profile;
pub mod recovery;
pub mod rider;
pub mod secret_file;
pub mod storage;
pub mod user_key_link;

pub use error::{KeyError, Result};
pub use identity::{
    is_expired, AgentCertificate, AgentId, AgentKeypair, CertificateRenewalRefusal, Identity,
    IntroductionCard, LiveOwnerBindRefusal, MachineId, MachineKeypair, PeerId, ServiceEntry,
    UserId, UserKeypair, EXPIRY_CLOCK_SKEW_SECS, PEER_ID_LENGTH,
};
pub use mls_member::{
    has_public_input_key, identity_from_seed, member_id_from_seed, prepare_member, suite,
    MlsMemberError, PreparedMember,
};
pub use profile::{
    KeySource, OwnerProfile, KEY_SOURCE_PHRASE_V1, KEY_SOURCE_RANDOM, KEY_SOURCE_SEED,
    OWNER_PROFILE_FILE,
};
pub use rider::{
    push_len_prefixed_str, rider_delegation_v2_bytes, rider_delegation_v3_bytes,
    sign_rider_delegation_v2, sign_rider_delegation_v3, RiderSignError, RiderStoreClaim,
    RIDER_DELEGATION_V2_DOMAIN, RIDER_DELEGATION_V3_DOMAIN,
};
