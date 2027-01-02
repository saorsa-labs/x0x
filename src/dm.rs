//! Direct messaging over gossip — envelope types, crypto, dedupe, and ACK
//! protocol. Implements the C design at `docs/design/dm-over-gossip.md`.
//!
//! Raw-QUIC direct-message path (in `src/direct.rs` + `src/network.rs`) is
//! preserved unchanged as the legacy/fallback path during the 0.18 overlap
//! release. This module adds the gossip-based path on top.

use crate::error::{IdentityError, Result};
use crate::groups::kem_envelope::{AgentKemKeypair, KEM_VARIANT};
use crate::identity::{AgentId, MachineId};
use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaSignature,
};
use ant_quic::MlDsaPublicKey;
use saorsa_gossip_types::TopicId;
use saorsa_pqc::api::kdf::KdfAlgorithm;
use saorsa_pqc::api::kem::{MlKem, MlKemPublicKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};

/// Legacy DM semantics: `Accepted` means verified and locally enqueued.
pub const DM_PROTOCOL_V1: u16 = 1;

/// Durable application-ACK semantics (ADR 0030): `Accepted` is emitted only
/// after a verified payload commits to ADR-0023 history and local dispatch
/// completes. The envelope layout is identical to v1; only ACK semantics
/// differ.
pub const DM_PROTOCOL_DURABLE_ACK: u16 = 2;

/// Durable application-ACK semantics with HKDF-SHA3-256 payload key schedule
/// binding sender, recipient, request ID, KEM ciphertext, and protocol version.
pub const DM_PROTOCOL_V3_KDF: u16 = 3;

/// Highest DM protocol version this build understands on the receive path.
/// Envelopes above this ceiling are dropped without ACK (ADR 0030 §2).
pub const DM_PROTOCOL_VERSION: u16 = DM_PROTOCOL_V3_KDF;

/// Normalize a DM protocol version to its receipt semantics class.
///
/// Protocol v2 and v3 share durable application-ACK semantics while v1
/// remains distinct.
#[must_use]
pub const fn ack_semantics(protocol_version: u16) -> u16 {
    if protocol_version < DM_PROTOCOL_DURABLE_ACK {
        protocol_version
    } else {
        DM_PROTOCOL_DURABLE_ACK
    }
}

/// Maximum user-supplied payload bytes inside a gossip-relayed DM (256 KiB).
///
/// This is the local ceiling. A sender may use it only for a recipient whose
/// verified advert carries a matching `max_envelope_bytes`; see
/// [`check_gossip_payload`].
pub const MAX_PAYLOAD_BYTES: usize = 262_144;

/// Envelope bytes reserved above the payload for the KEM ciphertext, the
/// ML-DSA-65 agent signature, the origin attestation and metadata.
pub const ENVELOPE_OVERHEAD_BYTES: usize = 16_384;

/// Maximum envelope bytes (postcard-serialised). Soft cap: receivers drop
/// envelopes over this size without processing or ACKing.
pub const MAX_ENVELOPE_BYTES: usize = MAX_PAYLOAD_BYTES + ENVELOPE_OVERHEAD_BYTES;

/// Payload bytes every released peer accepts (the v0.68.0 cap). Used for a
/// recipient that does not advertise more, and as the fixed bound of the
/// typed protocol carriers.
pub const BASELINE_MAX_PAYLOAD_BYTES: usize = 49_152;

/// Envelope cap that matches [`BASELINE_MAX_PAYLOAD_BYTES`].
pub const BASELINE_MAX_ENVELOPE_BYTES: usize = BASELINE_MAX_PAYLOAD_BYTES + ENVELOPE_OVERHEAD_BYTES;

/// Which limit refused a [`DmError::PayloadTooLarge`] send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmPayloadLimit {
    /// This build's gossip DM cap, [`MAX_PAYLOAD_BYTES`].
    LocalGossip,
    /// This build's direct QUIC cap,
    /// [`MAX_DIRECT_QUIC_PAYLOAD_BYTES`](crate::direct::MAX_DIRECT_QUIC_PAYLOAD_BYTES).
    LocalDirect,
    /// The fixed [`BASELINE_MAX_PAYLOAD_BYTES`] bound of a typed protocol
    /// carrier.
    TypedCarrier,
    /// The recipient's verified advert accepts smaller envelopes.
    PeerAdvert {
        /// The advertised `max_envelope_bytes`.
        max_envelope_bytes: usize,
    },
    /// The recipient has no current verified advert, so
    /// [`BASELINE_MAX_PAYLOAD_BYTES`] applies.
    PeerAdvertMissing,
}

impl DmPayloadLimit {
    /// Stable token for API responses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalGossip => "local_gossip_cap",
            Self::LocalDirect => "local_direct_cap",
            Self::TypedCarrier => "typed_carrier_cap",
            Self::PeerAdvert { .. } => "peer_max_envelope_bytes",
            Self::PeerAdvertMissing => "peer_advert_missing",
        }
    }
}

impl std::fmt::Display for DmPayloadLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocalGossip => f.write_str("local gossip DM cap"),
            Self::LocalDirect => f.write_str("local direct QUIC DM cap"),
            Self::TypedCarrier => f.write_str("typed protocol carrier cap"),
            Self::PeerAdvert { max_envelope_bytes } => write!(
                f,
                "recipient advertises max_envelope_bytes {max_envelope_bytes}"
            ),
            Self::PeerAdvertMissing => f.write_str(
                "default cap: recipient has no current verified max_envelope_bytes advert",
            ),
        }
    }
}

/// Check a gossip DM payload against the cap that applies to the recipient.
///
/// `peer_max_envelope_bytes` is the value from the recipient's current
/// verified advert, or `None` when there is none. A payload up to
/// [`BASELINE_MAX_PAYLOAD_BYTES`] always passes. Typed protocol frames keep
/// that bound for every recipient, except the predecessor relay, whose
/// receive path accepts a larger envelope.
///
/// # Errors
///
/// [`DmError::PayloadTooLarge`] with the effective cap and its source.
pub fn check_gossip_payload(
    payload: &[u8],
    peer_max_envelope_bytes: Option<usize>,
) -> std::result::Result<(), DmError> {
    let typed = crate::dm_inbox::recognized_production_typed_prefix(payload)
        && !payload.starts_with(crate::dm_inbox::GROUP_PREDECESSOR_RELAY_DM_PREFIX);
    let (max, limit) = if typed {
        (BASELINE_MAX_PAYLOAD_BYTES, DmPayloadLimit::TypedCarrier)
    } else if payload.len() > MAX_PAYLOAD_BYTES {
        (MAX_PAYLOAD_BYTES, DmPayloadLimit::LocalGossip)
    } else if let Some(max_envelope_bytes) = peer_max_envelope_bytes {
        (
            max_envelope_bytes
                .saturating_sub(ENVELOPE_OVERHEAD_BYTES)
                .clamp(BASELINE_MAX_PAYLOAD_BYTES, MAX_PAYLOAD_BYTES),
            DmPayloadLimit::PeerAdvert { max_envelope_bytes },
        )
    } else {
        (
            BASELINE_MAX_PAYLOAD_BYTES,
            DmPayloadLimit::PeerAdvertMissing,
        )
    };
    if payload.len() > max {
        return Err(DmError::PayloadTooLarge {
            len: payload.len(),
            max,
            limit,
        });
    }
    Ok(())
}

/// Hard cap on an envelope's lifetime. Senders set
/// `expires_at_unix_ms <= created_at_unix_ms + MAX_ENVELOPE_LIFETIME_MS`;
/// receivers enforce the same.
pub const MAX_ENVELOPE_LIFETIME_MS: u64 = 600_000;

/// Tolerance for sender-local clock being ahead of receiver-local clock.
pub const CLOCK_SKEW_TOLERANCE_MS: u64 = 30_000;

/// Domain-separation prefix for the signed envelope bytes.
const DM_SIGN_DOMAIN: &[u8] = b"x0x-dm-v1";

/// Domain-separation prefix for AEAD AD on `DmPayload`.
const DM_AEAD_DOMAIN: &[u8] = b"x0x-dm-payload-v1";

const DM_AEAD_DOMAIN_V3: &[u8] = b"x0x-dm-payload-v3";

const DM_V3_KDF_SALT: &[u8] = b"x0x-dm-v3-kdf-salt";

const DM_V3_KDF_INFO_PREFIX: &[u8] = b"x0x-dm-v3-aead-key\0";

/// Topic-derivation prefix for per-agent inbox.
const DM_INBOX_TOPIC_PREFIX: &[u8] = b"x0x/dm/v1/inbox/";

// ─── Wire format types ─────────────────────────────────────────────────────

/// The rule for a typed send whose recipient has no current verified advert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WithoutAdvert {
    /// Send it, as an ordinary DM is sent (ADR 0093).
    Send,
    /// #1158: hold it with `RecipientCapabilityPending`, then
    /// `RecipientCapabilityUnavailable` after one advert period. An older
    /// peer can record the bytes as an ordinary DM and release an ACK, and
    /// the sender would then drop an obligation that was never met.
    HeldObligation,
    /// Refuse with the retryable `RecipientCapabilityPending`.
    Pending,
    /// Refuse with the terminal `RecipientCapabilityUnavailable`.
    Unavailable,
}

/// Versioned application compatibility registry (ADR 0093). Bits grant no authority.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityRegistry {
    /// Registry interpretation; unknown versions fail closed.
    pub version: u16,
    /// Named application support bits; unknown bits are ignored.
    pub bits: u64,
}

impl CapabilityRegistry {
    /// Understands the ShareGrant v1 typed route.
    pub const SHARE_GRANT_V1: u64 = 1;
    /// Understands predecessor relays and requester offers.
    pub const PREDECESSOR_OFFER_V1: u64 = 1 << 1;
    /// Accepts `EvidenceV1` (stream protocol 0x06) evidence
    /// Hello/Lookup streams (ADR 0089, canonical bit 2 in the ADR 0093
    /// registry table in `docs/adr/README.md`).
    pub const PEER_EVIDENCE_V1: u64 = 1 << 2;
    /// Sends and expects `file-control-ack` for file offer, accept, and
    /// reject. Bit 3. Recorded in the accepted transient A10 decision.
    /// ADR 0093's bytes stay unchanged.
    pub const FILE_CONTROL_ACK_V1: u64 = 1 << 3;
    /// ADR 0110 §4: understands typed `EvictionHandoffV1` (`X0XEVH1`) on
    /// the direct-message carrier. Bit 4.
    pub const EVICTION_HANDOFF_V1: u64 = 1 << 4;
    /// ADR 0110 §4: understands signed `CryptoExclusionV1` (`X0XCE1`).
    /// Bit 5.
    pub const CRYPTO_EXCLUSION_V1: u64 = 1 << 5;
    /// ADR 0110 §4a: understands signed `CertificateRebindV1` (`X0XCRB1`).
    /// Bit 6.
    pub const CERTIFICATE_REBIND_V1: u64 = 1 << 6;
    /// ADR 0110 §4b(1): understands `OwnerRecoveryMandateV1` and
    /// `OwnerRecoveryV1` (`X0XORC1`). Bit 7.
    pub const OWNER_RECOVERY_V1: u64 = 1 << 7;
    /// ADR 0109 §5: issues and verifies admin terminal attestations,
    /// answers `group_attest_request` (`X0XGRC1`) and consumes re-seat
    /// authorisations. Bit 8. Advertised: the S3 receivers are in place.
    pub const GROUP_TERMINAL_ATTEST_V1: u64 = 1 << 8;
    /// ADR 0109 §3a: verifies and applies promoted-admin
    /// `ReseatMandateV1` commits. Bit 9. Advertised: the receiver rule is
    /// in place.
    pub const GROUP_RESEAT_MANDATE_V1: u64 = 1 << 9;
    /// Understands remote GUI show typed DMs (ADR 0083 slice 3).
    ///
    /// Bit 10. The canonical registry in `docs/adr/README.md` already
    /// gives bits 4–9 to ADR 0110 and ADR 0109. Bit 4 is
    /// `eviction_handoff_v1`.
    pub const GUI_SHOW_V1: u64 = 1 << 10;
    /// ADR 0108 §8: serves and understands `JoinPendingNotice` on the
    /// join-result poll (David's 25 Oct 2026 05:14 GMT ruling). Bit 11,
    /// the next free bit at acceptance order.
    pub const JOIN_PENDING_NOTICE_V1: u64 = 1 << 11;
    /// #1663: verifies and seats signed `MemberKeyRepublishV1` (`X0XKR1`)
    /// — a member's republication of a fresh KEM key on its own
    /// already-Active seat. Bit 12.
    pub const KEY_REPUBLISH_V1: u64 = 1 << 12;
    /// #1657 (ADR 0110 §3; David's approval, 28 Oct 2026 02:08 GMT):
    /// sends and understands the typed `treekem_catchup_refusal` that
    /// answers a TreeKEM catch-up request from a machine-revoked or
    /// binding-revoked device. Bit 13, the next free bit after #1663's
    /// `key_republish_v1` (bit 12, PR #1716). Every refusal send is
    /// gated on the requester machine's verified advert carrying this
    /// bit (Engineer rulings, 29 Oct 2026 22:14 and 22:52 GMT): a peer
    /// without the bit, and a peer with no verified advert, keep
    /// main's silent drop, so an older peer never records the refusal
    /// as a durable DM-history row.
    pub const TREEKEM_CATCHUP_REFUSAL_V1: u64 = 1 << 13;
    /// #1003 (ADR 0080, archived; slot A03): accepts the single-record
    /// grant revocation push (`x0x-grant-revocation-push-v1\0`) and
    /// ingests it through the shared v3 revocation path. Bit 15: bit 14
    /// was taken first by PR #1826's `share_grant_names_v1` (ADR 0079 v2
    /// envelope), so this allocation was deconflicted to the next free
    /// bit on 8 Nov 2026. The push sender needs POSITIVE
    /// evidence: it pushes only to a peer whose current verified advert
    /// HAS this bit (unknown or expired state means "no push"), because an
    /// old receiver would show the payload as an ordinary DM. The bit is
    /// ROUTE-GATED (ADR 0080 §1): [`Self::current`] leaves it out, and a
    /// receiver advertises it only when its typed route for the push
    /// prefix is registered and ready ([`Self::advertised`]).
    pub const GRANT_REVOCATION_PUSH_V1: u64 = 1 << 15;

    /// ADR 0079: understands the `x0x-sharegrant-v2\0` typed route (the v1
    /// grant plus an owner-signed names section). Bit 14, the next free bit
    /// after #1657's `treekem_catchup_refusal_v1` (bit 13). Senders send
    /// the v2 envelope only to a grantee whose verified advert carries this
    /// bit; every other grantee gets the unchanged v1 payload, so old peers
    /// never see the new prefix (their generic inbox would record it as a
    /// junk DM and release a durable ACK).
    pub const SHARE_GRANT_NAMES_V1: u64 = 1 << 14;

    /// Issue #1840 (David's ruling, 10 Nov 2026 08:10 GMT: "typed DM"):
    /// accepts the join-request outcome (`x0x-group-join-outcome-v1\0`)
    /// that an authority sends when its validation refuses a
    /// `JoinRequestCreated` offer. Bit 16, the next free bit. The sender
    /// needs POSITIVE evidence: an authority sends the outcome only to a
    /// requester whose current verified advert has this bit, because an
    /// old receiver would show the payload as an ordinary DM. ROUTE-GATED
    /// like `grant_revocation_push_v1`: [`Self::current`] leaves it out
    /// and [`Self::advertised`] adds it when the typed route is registered.
    pub const JOIN_REQUEST_OUTCOME_V1: u64 = 1 << 16;

    /// #1540 (ADR 0110 S4; David's design approval of 21 Oct 2026 on
    /// #1508, item c): accepts the roster-only `MemberBanned` of a TreeKEM
    /// group, the ban of a member that holds no ratchet leaf, which carries
    /// no TreeKEM commit and changes no epoch. Bit 17, the next free bit
    /// after `join_request_outcome_v1` (bit 16, #1840). An admin publishes a
    /// roster-only ban only while every other Active member's current
    /// verified advert carries this bit; a released receiver refuses the
    /// event (`treekem_commit_b64_absent`).
    pub const ROSTER_ONLY_BAN_V1: u64 = 1 << 17;

    /// Issue #504 (A06, 14 Nov 2026): takes a targeted capability answer as
    /// one direct frame (`x0x/caps/v1/unicast-response\0`) to the machine a
    /// targeted request names; the response topic stays the fallback. Bit 18
    /// (bit 17 is `roster_only_ban_v1`, #1540).
    pub const CAPS_UNICAST_RESPONSE_V1: u64 = 1 << 18;

    /// Issue #1840 routes 1–3 (A08 amendment of 15 Nov 2026): reads the
    /// optional `head` of a `stale` join-request outcome and signs the same
    /// request again over it. Bit 19, the next free bit. An authority puts
    /// a head on an outcome only for a requester whose current verified
    /// advert has this bit: a requester without it cannot read a headed
    /// outcome (it is over the first release's bound). ROUTE-GATED with
    /// `join_request_outcome_v1`: advertised only when the outcome route is
    /// registered, because the head is handled on that route.
    pub const JOIN_REQUEST_HEAD_V1: u64 = 1 << 19;

    /// Issue #1094 slice D1 (A03 amendment of 15 Nov 2026): answers a
    /// grantee's read of a store it holds a `ShareCap::Data` grant for
    /// (`x0x-data-read-v1`) and takes the reply (`x0x-data-reply-v1`).
    /// Bit 20, the next free bit. A grantee sends a read only to an agent
    /// whose current verified advert has this bit. ROUTE-GATED: advertised
    /// only when the data-read route is registered.
    pub const DATA_READ_V1: u64 = 1 << 20;

    /// Issue #1094 slice D2 (A03 amendment of 16 Nov 2026): applies an `rw`
    /// grantee's write to a store it holds a `ShareCap::Data` grant for
    /// (`x0x-data-write-v1`); the reply uses `x0x-data-reply-v1`. Bit 21,
    /// the next free bit. A grantee sends a write only to an agent whose
    /// current verified advert has this bit. ROUTE-GATED: advertised only
    /// when the data-write route is registered.
    pub const DATA_WRITE_V1: u64 = 1 << 21;

    /// Issue #2135 (David's ruling, 22 Nov 2026: bind the commit identity
    /// into the state hash): verifies the commit-bound binding
    /// `treekem:epoch=<n>:commit=<blake3>` on an admin's TreeKEM
    /// `MemberRemoved` and `MemberBanned`. Bit 22, the next free bit. An
    /// admin seals that binding only while the target and every other
    /// Active or Pending member is ready: its current verified advert
    /// carries this bit, or a verified advert showed it while it was a
    /// member of one of the admin's groups and no newer advert dropped it
    /// ([`crate::dm_capability::CapabilityStore::registry_bit_ready`]).
    /// Otherwise it seals the legacy `treekem:epoch=<n>`. A released
    /// receiver recomputes the legacy binding for a ban and refuses it.
    pub const REMOVAL_COMMIT_BINDING_V1: u64 = 1 << 22;

    /// #2139 (David's decision of 22 Nov 2026: fix it with a saorsa-mls
    /// multi-remove and a new body version): verifies and applies the
    /// `OwnerRecoveryV2` commit (`X0XORC2`), whose one TreeKEM commit removes
    /// every revoked admin's leaf and the held expired creator's leaf
    /// together, and (#2197) accepts the roster-only removal or ban of a
    /// seat that provably holds no leaf. Bit 23, the next free bit. The
    /// promoted member follows the D76 rule of ADR 0110 for it: a survivor
    /// whose current verified advert lacks the bit holds the commit; one with
    /// no current advert is stranded until it upgrades. It never sends V1 in
    /// place of a needed V2.
    pub const OWNER_RECOVERY_V2: u64 = 1 << 23;

    /// #2196 (ADR 0110 §2/§5, David's approval of 29 Nov 2026): verifies and
    /// applies the multi-target `CryptoExclusionV2` frame (`X0XCE2`), whose
    /// single TreeKEM `remove_members` commit removes 2..=16 already-Removed
    /// leaves together so no removed leaf receives intermediate epoch keys.
    /// Bit 24, the next free bit. Follows ADR 0110 D76 rollout: a survivor
    /// whose current verified advert lacks bit 24 holds a V2 batch; single-
    /// target exclusions stay on `CRYPTO_EXCLUSION_V1` (bit 5).
    pub const CRYPTO_EXCLUSION_V2: u64 = 1 << 24;

    /// #2188 (Wave 4 ADR 2): decodes and verifies Pure-PQC V4 single-origin
    /// envelopes (`X0XV4E`) and self-contained terminal Merkle-batched
    /// envelopes (`X0XV4B`). Bit 25, the next free bit.
    pub const WIRE_V4_ENVELOPE: u64 = 1 << 25;

    /// #2188 (Wave 4 Slice 6): handles multiplexed Negentropy `O(d log N)`
    /// range reconciliation sessions (`X0XNS1`). Bit 26, route-gated.
    pub const NEGENTROPY_SYNC_V1: u64 = 1 << 26;

    /// #2188 (Wave 4 Slice 6): handles Waku-style Leaf Filter (`X0XFLT`) and
    /// LightPush (`X0XLTP`) protocols. Bit 27, route-gated.
    pub const LEAF_FILTER_LIGHTPUSH_V1: u64 = 1 << 27;

    /// #2469: understands `application/x0x-owner-rider-dm+json` v1 envelopes
    /// (`x0x-owner-rider-dm-v1\0`) addressed to a local rider sub-agent.
    /// Bit 28, the next free bit.
    pub const OWNER_RIDER_DM_V1: u64 = 1 << 28;

    /// #2477 (David's ruling of 21 Dec 2026: capability bit 29): understands
    /// the private per-peer certificate disclosure
    /// (`x0x-cert-disclosure-v1\0`,
    /// [`x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX`]). An old
    /// receiver would show the payload as an ordinary DM, so a sender must
    /// see this bit before sending. Bit 29, the next free bit. ROUTE-GATED:
    /// [`Self::current`] leaves it out, and [`Self::advertised`] adds it
    /// only when the disclosure route is registered, so a daemon that does
    /// not yet consume disclosures never invites one.
    pub const CERT_DISCLOSURE_V1: u64 = 1 << 29;
    /// Takes a contact request and the accept of one
    /// ([`crate::connect_requests`]). One bit for both directions, because a
    /// peer that can knock must also understand the answer. ROUTE-GATED on
    /// both routes, and never sent without a current verified advert.
    pub const CONNECT_REQUEST_V1: u64 = 1 << 31;

    /// #2879: takes ephemeral typing indicators
    /// ([`crate::typing::TYPING_DM_PREFIX`]) on a live direct connection. The
    /// raw direct listener consumes them, so every receiver advertises the bit
    /// whether or not a client subscribes.
    pub const TYPING_INDICATORS_V1: u64 = 1 << 32;

    /// XX-312 G3: understands the `x0x-sharegrant-v3\0` typed route (the v1
    /// grant, the optional ADR 0079 names section, and an owner-signed
    /// `supersedes` link to the grant it renews). Route-gated. Senders use
    /// v3 only toward a recipient whose current verified advert sets this
    /// bit; any other recipient gets the grant as v1 or v2, without the link.
    pub const SHARE_GRANT_SUPERSEDES_V1: u64 = 1 << 33;

    /// Takes a durable `DmEnvelope` as one direct frame
    /// (`x0x-direct-durable-dm-v1\0`) and answers it with the same
    /// post-commit v2 ACK as the gossip inbox. An older receiver would show
    /// the frame as an opaque DM, so a sender needs this bit in the current
    /// verified advert; the gossip inbox stays the fallback. Advertised only
    /// by a daemon whose DM inbox runs with durable history.
    pub const DIRECT_DURABLE_DM_V1: u64 = 1 << 34;

    /// Holds an exec session for 30 s after a lease renewal. An older server
    /// ends it after 4 s, so a client slows its renewals only for a server
    /// whose current verified advert has this bit.
    pub const EXEC_LONG_LEASE_V1: u64 = 1 << 35;

    /// The routes supported by every receiver of this release.
    /// Route-gated bits (`grant_revocation_push_v1`,
    /// `join_request_outcome_v1`, `join_request_head_v1`, `data_read_v1`,
    /// `data_write_v1`, `wire_v4_envelope`, `negentropy_sync_v1`,
    /// `leaf_filter_lightpush_v1`, `share_grant_supersedes_v1`) are NOT here:
    /// they are added per daemon by [`Self::advertised`] from the typed routes the DM inbox
    /// actually registered, so a library embedder that never wires the route
    /// never advertises the bit.
    pub const fn current() -> Self {
        Self {
            version: 1,
            bits: Self::SHARE_GRANT_V1
                | Self::PREDECESSOR_OFFER_V1
                | Self::PEER_EVIDENCE_V1
                | Self::FILE_CONTROL_ACK_V1
                | Self::EVICTION_HANDOFF_V1
                | Self::CRYPTO_EXCLUSION_V1
                | Self::GROUP_TERMINAL_ATTEST_V1
                | Self::GROUP_RESEAT_MANDATE_V1
                | Self::CERTIFICATE_REBIND_V1
                | Self::OWNER_RECOVERY_V1
                | Self::GUI_SHOW_V1
                | Self::JOIN_PENDING_NOTICE_V1
                | Self::KEY_REPUBLISH_V1
                | Self::TREEKEM_CATCHUP_REFUSAL_V1
                | Self::SHARE_GRANT_NAMES_V1
                | Self::ROSTER_ONLY_BAN_V1
                | Self::REMOVAL_COMMIT_BINDING_V1
                | Self::OWNER_RECOVERY_V2
                | Self::CRYPTO_EXCLUSION_V2
                | Self::OWNER_RIDER_DM_V1
                | Self::TYPING_INDICATORS_V1
                | Self::EXEC_LONG_LEASE_V1,
        }
    }

    /// The registry a READY receiver advertises, given the prefixes of the
    /// typed routes its DM inbox registered. ADR 0080 §1:
    /// `grant_revocation_push_v1` is route-gated — the bit is advertised
    /// only when the push route is registered and ready. #1840:
    /// `join_request_outcome_v1` is route-gated in the same way. #2188:
    /// `wire_v4_envelope` (bit 25) is advertised only when both `X0XV4E` and
    /// `X0XV4B` routes are registered. Everything in [`Self::current`] is
    /// unconditional.
    #[must_use]
    pub fn advertised<P: AsRef<[u8]>>(route_prefixes: impl IntoIterator<Item = P>) -> Self {
        let mut registry = Self::current();
        let mut has_v4_envelope = false;
        let mut has_v4_batch = false;
        let mut has_leaf_filter = false;
        let mut has_leaf_lightpush = false;
        let mut has_connect_request = false;
        let mut has_connect_accept = false;
        for prefix in route_prefixes {
            let prefix = prefix.as_ref();
            if prefix == crate::revocation_push::GRANT_REVOCATION_PUSH_PREFIX {
                registry.bits |= Self::GRANT_REVOCATION_PUSH_V1;
            } else if prefix == crate::share_grant::supersedes::SHARE_GRANT_V3_DM_PREFIX {
                registry.bits |= Self::SHARE_GRANT_SUPERSEDES_V1;
            } else if prefix == crate::groups::join_outcome::JOIN_REQUEST_OUTCOME_DM_PREFIX {
                registry.bits |= Self::JOIN_REQUEST_OUTCOME_V1 | Self::JOIN_REQUEST_HEAD_V1;
            } else if prefix == crate::share_grant::data_read::DATA_READ_REQUEST_DM_PREFIX {
                registry.bits |= Self::DATA_READ_V1;
            } else if prefix == crate::share_grant::data_read::DATA_WRITE_REQUEST_DM_PREFIX {
                registry.bits |= Self::DATA_WRITE_V1;
            } else if prefix == crate::wire_v4::WIRE_V4_ENVELOPE_PREFIX {
                has_v4_envelope = true;
            } else if prefix == crate::wire_v4::WIRE_V4_BATCH_PREFIX {
                has_v4_batch = true;
            } else if prefix == crate::negentropy_carrier::NEGENTROPY_SYNC_PREFIX {
                registry.bits |= Self::NEGENTROPY_SYNC_V1;
            } else if prefix == crate::leaf_protocol::LEAF_FILTER_PREFIX {
                has_leaf_filter = true;
            } else if prefix == crate::leaf_protocol::LEAF_LIGHTPUSH_PREFIX {
                has_leaf_lightpush = true;
            } else if prefix == x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX {
                registry.bits |= Self::CERT_DISCLOSURE_V1;
            } else if prefix == crate::connect_requests::CONNECT_REQUEST_DM_PREFIX {
                has_connect_request = true;
            } else if prefix == crate::connect_requests::CONNECT_ACCEPT_DM_PREFIX {
                has_connect_accept = true;
            }
        }
        if has_v4_envelope && has_v4_batch {
            registry.bits |= Self::WIRE_V4_ENVELOPE;
        }
        if has_leaf_filter && has_leaf_lightpush {
            registry.bits |= Self::LEAF_FILTER_LIGHTPUSH_V1;
        }
        if has_connect_request && has_connect_accept {
            registry.bits |= Self::CONNECT_REQUEST_V1;
        }
        registry
    }

    /// Require the bit for a typed product payload. Ordinary DMs are unchanged.
    pub fn require_payload(self, payload: &[u8]) -> std::result::Result<(), DmError> {
        match Self::required_for_payload(payload) {
            Some(required) => self.require(required),
            None => Ok(()),
        }
    }

    pub(crate) fn require(
        self,
        (bit, capability): (u64, &'static str),
    ) -> std::result::Result<(), DmError> {
        if self.supports(bit) {
            Ok(())
        } else {
            Err(DmError::RecipientUpgradeRequired { capability })
        }
    }

    pub(crate) fn required_for_payload(payload: &[u8]) -> Option<(u64, &'static str)> {
        if payload.starts_with(crate::share_grant::SHARE_GRANT_DM_PREFIX) {
            Some((Self::SHARE_GRANT_V1, "share_grant_v1"))
        } else if payload.starts_with(crate::share_grant::names::SHARE_GRANT_V2_DM_PREFIX) {
            Some((Self::SHARE_GRANT_NAMES_V1, "share_grant_names_v1"))
        } else if payload.starts_with(crate::share_grant::supersedes::SHARE_GRANT_V3_DM_PREFIX) {
            Some((Self::SHARE_GRANT_SUPERSEDES_V1, "share_grant_supersedes_v1"))
        } else if payload.starts_with(b"X0X-GROUP-PREDECESSOR-RELAY-V1\n") {
            Some((Self::PREDECESSOR_OFFER_V1, "predecessor_offer_v1"))
        } else if payload.starts_with(crate::groups::eviction::EVICTION_HANDOFF_PREFIX) {
            Some((Self::EVICTION_HANDOFF_V1, "eviction_handoff_v1"))
        } else if payload.starts_with(crate::groups::crypto_exclusion::CRYPTO_EXCLUSION_PREFIX) {
            Some((Self::CRYPTO_EXCLUSION_V1, "crypto_exclusion_v1"))
        } else if payload.starts_with(crate::groups::crypto_exclusion::CRYPTO_EXCLUSION_V2_PREFIX) {
            Some((Self::CRYPTO_EXCLUSION_V2, "crypto_exclusion_v2"))
        } else if payload.starts_with(crate::wire_v4::WIRE_V4_ENVELOPE_PREFIX)
            || payload.starts_with(crate::wire_v4::WIRE_V4_BATCH_PREFIX)
        {
            Some((Self::WIRE_V4_ENVELOPE, "wire_v4_envelope"))
        } else if payload.starts_with(crate::negentropy_carrier::NEGENTROPY_SYNC_PREFIX) {
            Some((Self::NEGENTROPY_SYNC_V1, "negentropy_sync_v1"))
        } else if payload.starts_with(crate::leaf_protocol::LEAF_FILTER_PREFIX)
            || payload.starts_with(crate::leaf_protocol::LEAF_LIGHTPUSH_PREFIX)
        {
            Some((Self::LEAF_FILTER_LIGHTPUSH_V1, "leaf_filter_lightpush_v1"))
        } else if payload.starts_with(crate::groups::recovery::GROUP_RECOVERY_PREFIX) {
            Some((Self::GROUP_TERMINAL_ATTEST_V1, "group_terminal_attest_v1"))
        } else if payload.starts_with(crate::groups::cert_rebind::CERTIFICATE_REBIND_PREFIX) {
            Some((Self::CERTIFICATE_REBIND_V1, "certificate_rebind_v1"))
        } else if payload.starts_with(crate::groups::owner_recovery::OWNER_RECOVERY_PREFIX) {
            Some((Self::OWNER_RECOVERY_V1, "owner_recovery_v1"))
        } else if payload.starts_with(crate::groups::owner_recovery::OWNER_RECOVERY_V2_PREFIX) {
            Some((Self::OWNER_RECOVERY_V2, "owner_recovery_v2"))
        } else if payload.starts_with(crate::gui::remote::SHOW_REQUEST_PREFIX)
            || payload.starts_with(crate::gui::remote::SHOW_RESULT_PREFIX)
            || payload.starts_with(crate::gui::remote::ACTIVITY_PREFIX)
        {
            Some((Self::GUI_SHOW_V1, "gui_show_v1"))
        } else if payload.starts_with(crate::groups::key_republish::KEY_REPUBLISH_PREFIX) {
            Some((Self::KEY_REPUBLISH_V1, "key_republish_v1"))
        } else if payload.starts_with(crate::revocation_push::GRANT_REVOCATION_PUSH_PREFIX) {
            Some((Self::GRANT_REVOCATION_PUSH_V1, "grant_revocation_push_v1"))
        } else if payload.starts_with(crate::groups::join_outcome::JOIN_REQUEST_OUTCOME_DM_PREFIX) {
            Some((Self::JOIN_REQUEST_OUTCOME_V1, "join_request_outcome_v1"))
        } else if payload.starts_with(crate::share_grant::data_read::DATA_READ_REQUEST_DM_PREFIX)
            || payload.starts_with(crate::share_grant::data_read::DATA_READ_REPLY_DM_PREFIX)
        {
            Some((Self::DATA_READ_V1, "data_read_v1"))
        } else if payload.starts_with(crate::share_grant::data_read::DATA_WRITE_REQUEST_DM_PREFIX) {
            Some((Self::DATA_WRITE_V1, "data_write_v1"))
        } else if payload.starts_with(OWNER_RIDER_DM_PREFIX) {
            Some((Self::OWNER_RIDER_DM_V1, OWNER_RIDER_DM_CAPABILITY_NAME))
        } else if payload.starts_with(x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX) {
            Some((Self::CERT_DISCLOSURE_V1, "cert_disclosure_v1"))
        } else if crate::connect_requests::is_connect_dm_payload(payload) {
            Some((Self::CONNECT_REQUEST_V1, "connect_request_v1"))
        } else if crate::typing::is_typing_payload(payload) {
            Some((
                Self::TYPING_INDICATORS_V1,
                crate::typing::TYPING_CAPABILITY_NAME,
            ))
        } else {
            None
        }
    }

    /// Bits below this keep the no-advert rule they shipped with; this bit and
    /// above never send without an advert.
    pub(crate) const FIRST_FAIL_CLOSED_BIT: u64 = 1 << 30;

    /// What a send that needs `bit` does while the recipient has no current
    /// verified advert.
    ///
    /// Bits 0-29 keep the rules they shipped with. Every higher bit fails
    /// closed unless it is listed here: a peer that predates the bit would
    /// take the typed payload as an ordinary DM.
    pub(crate) const fn without_advert(bit: u64) -> WithoutAdvert {
        match bit {
            Self::OWNER_RIDER_DM_V1 | Self::CERT_DISCLOSURE_V1 => WithoutAdvert::Pending,
            Self::WIRE_V4_ENVELOPE | Self::NEGENTROPY_SYNC_V1 | Self::LEAF_FILTER_LIGHTPUSH_V1 => {
                WithoutAdvert::Unavailable
            }
            Self::SHARE_GRANT_V1
            | Self::SHARE_GRANT_NAMES_V1
            | Self::SHARE_GRANT_SUPERSEDES_V1
            | Self::PREDECESSOR_OFFER_V1 => WithoutAdvert::HeldObligation,
            _ if bit < Self::FIRST_FAIL_CLOSED_BIT => WithoutAdvert::Send,
            _ => WithoutAdvert::Unavailable,
        }
    }

    /// Unknown registry versions never imply support.
    pub fn supports(self, bit: u64) -> bool {
        self.version == 1 && self.bits & bit == bit
    }
}

/// Advertisement of the DM transport capabilities this agent supports.
///
/// Carried on `AgentCard.dm_capabilities` (additive, optional field — cards
/// predating 0.18 have `None` which senders interpret as "legacy-only").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmCapabilities {
    /// Highest DM protocol version this agent understands on the receive
    /// path. Senders addressing this agent MUST NOT use versions above this.
    pub max_protocol_version: u16,

    /// True if this agent is subscribed to its gossip DM inbox topic AND
    /// has published a KEM public key. False means pre-0.18 / legacy-only
    /// or a daemon that has not yet wired its KEM keypair — sender should
    /// fall back to the raw-QUIC path.
    pub gossip_inbox: bool,

    /// KEM algorithm identifier for payload encryption. For v1 always
    /// `"ML-KEM-768"`.
    pub kem_algorithm: String,

    /// Maximum envelope size (in bytes) this agent will accept.
    pub max_envelope_bytes: usize,
    /// ML-KEM-768 public key bytes. Senders encapsulate the per-message
    /// content key to this key. Empty means "not yet available" — senders
    /// MUST fall back to the raw-QUIC path (or return
    /// `DmError::RecipientKeyUnavailable` when `require_gossip` is set).
    #[serde(default)]
    pub kem_public_key: Vec<u8>,

    /// #437: this daemon verifies and enforces `RelayHeader.inner_digest`
    /// (the v2 relay frame shape). Relay senders consult the candidate's
    /// advertised capability and emit the digest-bound v2 frame only to
    /// such peers, falling back to the byte-identical v1 frame otherwise
    /// (see `peer_relay::peer_advertises_inner_digest`). On the receive
    /// side this bit does NOT itself trigger rejection — receivers
    /// reject a digest-less header only after observing a gate-passed v2
    /// baseline from that same sender (observed-downgrade detection;
    /// TTL-expiring, hard-capped baseline — see
    /// `peer_relay::PeerRelay::disposition_for`).
    ///
    /// Wire: `false` is the pre-#437 value and is **omitted** from the
    /// serialization when false, so a false bit encodes byte-identically
    /// to the old struct. A true bit never enters any bytes an old peer
    /// re-serializes: #448/#450 freeze every signed caps encoding to the
    /// [`DmCapabilitiesV1Wire`] projection (card signable bytes and the
    /// published advert), and the true bit reaches new peers only via the
    /// signed digest extension on
    /// [`DM_CAPABILITY_DIGEST_TOPIC`](crate::dm_capability::DM_CAPABILITY_DIGEST_TOPIC).
    /// New peers still decode a pre-fix true-valued advert on the steady
    /// topic (two-stage, see
    /// `dm_capability::CapabilityAdvert::from_postcard`); card-imported
    /// caps have the bit clamped untrusted at
    /// `CapabilityStore::insert_from_card` because the frozen card bytes
    /// cannot cover it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub digest_support: bool,

    /// Verified application registry from the signed announcement trailer.
    /// Never serialized inside the frozen positional capabilities or cards.
    #[serde(skip)]
    pub application_registry: CapabilityRegistry,
}

/// Frozen pre-#437 wire shape of [`DmCapabilities`] — the exact five-field
/// sequence every peer since 0.18 decodes (no `digest_support`).
///
/// Shared frozen base of the #448/#450 mixed-fleet fix: this projection is
/// the ONLY caps encoding that enters bytes a peer re-serializes during
/// signature verification —
/// [`AgentCard::signable_bytes`](crate::groups::card::AgentCard::signable_bytes)
/// bincode-encodes it (#450: an old JSON reader drops `digest_support` and
/// rebuilds exactly these bytes), and the published capability advert is
/// built from it (#448: postcard is positional and the caps sit before
/// `signature`, so a true bit would make the whole advert undecodable by
/// v0.40.4 peers). The true `digest_support` bit travels only via the
/// separately-signed extension on
/// [`DM_CAPABILITY_DIGEST_TOPIC`](crate::dm_capability::DM_CAPABILITY_DIGEST_TOPIC).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmCapabilitiesV1Wire {
    /// Highest DM protocol version (frozen v1 shape).
    pub max_protocol_version: u16,
    /// Gossip-inbox subscription + KEM publication state.
    pub gossip_inbox: bool,
    /// KEM algorithm identifier (`"ML-KEM-768"`).
    pub kem_algorithm: String,
    /// Maximum accepted envelope size.
    pub max_envelope_bytes: usize,
    /// ML-KEM-768 public key bytes (empty = not yet available).
    #[serde(default)]
    pub kem_public_key: Vec<u8>,
}

/// Serde helper: omit `digest_support` when false so the encoding stays
/// byte-identical to the pre-#437 `DmCapabilities`.
fn is_false(value: &bool) -> bool {
    !*value
}

impl DmCapabilities {
    /// Whether this live advert can satisfy a strict (`require_durable_app_ack`)
    /// product send. Requires a usable gossip inbox *and* a v2+ receive path,
    /// because durable ACK semantics are only produced by the gossip inbox.
    #[must_use]
    pub fn supports_durable_app_ack(&self) -> bool {
        self.gossip_inbox
            && !self.kem_public_key.is_empty()
            && self.max_protocol_version >= DM_PROTOCOL_DURABLE_ACK
    }

    /// Placeholder capability advert for agents that have not yet wired
    /// their KEM keypair. `gossip_inbox` is `false` and `kem_public_key`
    /// is empty — senders will fall back to the raw-QUIC path.
    #[must_use]
    pub fn pending() -> Self {
        Self {
            max_protocol_version: DM_PROTOCOL_V1,
            gossip_inbox: false,
            kem_algorithm: "ML-KEM-768".to_string(),
            max_envelope_bytes: MAX_ENVELOPE_BYTES,
            kem_public_key: Vec::new(),
            // Placeholder material is never published and never
            // represents a wired v2 relay peer.
            digest_support: false,
            application_registry: CapabilityRegistry::default(),
        }
    }

    /// Fully-wired capability advert for a v1 / 0.18+ gossip-DM-capable
    /// agent. `kem_public_key` is the agent's ML-KEM-768 public key bytes.
    #[must_use]
    pub fn v1_gossip_ready(kem_public_key: Vec<u8>) -> Self {
        Self {
            max_protocol_version: DM_PROTOCOL_V1,
            gossip_inbox: true,
            kem_algorithm: "ML-KEM-768".to_string(),
            max_envelope_bytes: MAX_ENVELOPE_BYTES,
            kem_public_key,
            // #437: this build verifies and enforces inner_digest.
            digest_support: true,
            application_registry: CapabilityRegistry::current(),
        }
    }

    /// Fully-wired gossip DM advert whose v2 ACKs certify a committed local
    /// history row plus completed local application dispatch.
    ///
    /// Published only when durable history is enabled (ADR 0030 §3): a daemon
    /// with history off cannot honour the receipt and must advertise v1.
    #[must_use]
    pub fn v2_durable_gossip_ready(kem_public_key: Vec<u8>) -> Self {
        Self {
            max_protocol_version: DM_PROTOCOL_DURABLE_ACK,
            gossip_inbox: true,
            kem_algorithm: "ML-KEM-768".to_string(),
            max_envelope_bytes: MAX_ENVELOPE_BYTES,
            kem_public_key,
            // #437: this build verifies and enforces inner_digest.
            digest_support: true,
            application_registry: CapabilityRegistry::current(),
        }
    }

    /// Fully-wired gossip DM advert for durable application-ACK semantics with
    /// the v3 HKDF-SHA3-256 payload key schedule.
    #[must_use]
    pub fn v3_durable_gossip_ready(kem_public_key: Vec<u8>) -> Self {
        Self {
            max_protocol_version: DM_PROTOCOL_V3_KDF,
            gossip_inbox: true,
            kem_algorithm: "ML-KEM-768".to_string(),
            max_envelope_bytes: MAX_ENVELOPE_BYTES,
            kem_public_key,
            digest_support: true,
            application_registry: CapabilityRegistry::current(),
        }
    }

    /// Return a clone with the given KEM public key and `gossip_inbox=true`.
    #[must_use]
    pub fn with_kem_public_key(mut self, kem_public_key: Vec<u8>) -> Self {
        self.kem_public_key = kem_public_key;
        self.gossip_inbox = true;
        self
    }

    /// Project onto the frozen pre-#437 wire shape: no digest or application
    /// registry extensions, in the original field order. The shared frozen
    /// base of the #448/#450 mixed-fleet fix — see
    /// [`DmCapabilitiesV1Wire`] for why no post-v1 field may ever enter
    /// a signed caps encoding.
    #[must_use]
    pub fn to_v1_wire(&self) -> DmCapabilitiesV1Wire {
        DmCapabilitiesV1Wire {
            max_protocol_version: self.max_protocol_version,
            gossip_inbox: self.gossip_inbox,
            kem_algorithm: self.kem_algorithm.clone(),
            max_envelope_bytes: self.max_envelope_bytes,
            kem_public_key: self.kem_public_key.clone(),
        }
    }
}

/// A direct-message envelope, signed by the sender's ML-DSA-65 agent key
/// and (for `Payload` variants) encrypted to the recipient's ML-KEM-768
/// public key.
///
/// See `docs/design/dm-over-gossip.md` for the full spec.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmEnvelope {
    /// Wire-format protocol version. Receivers reject envelopes whose
    /// `protocol_version > self.max_protocol_version`.
    pub protocol_version: u16,

    /// 128-bit per-message id. Random on first send; **reused on retries
    /// of the same logical message** to enable recipient dedupe.
    pub request_id: [u8; 16],

    /// Sender's AgentId (32 bytes, SHA-256 of ML-DSA-65 pubkey).
    pub sender_agent_id: [u8; 32],

    /// Sender's MachineId. Populates trust-policy evaluation.
    pub sender_machine_id: [u8; 32],

    /// Recipient's AgentId. Receivers drop envelopes addressed to a
    /// different agent_id (defence-in-depth; topic filtering normally
    /// prevents this).
    pub recipient_agent_id: [u8; 32],

    /// Sender-local unix-ms timestamp at envelope creation.
    pub created_at_unix_ms: u64,

    /// Envelope expiry. Receivers drop envelopes past this time.
    pub expires_at_unix_ms: u64,

    /// Kind — Payload or Ack.
    pub body: DmBody,

    /// ML-DSA-65 signature over the domain-separated envelope bytes
    /// computed via `build_signed_bytes()`.
    pub signature: Vec<u8>,

    /// Fresh origin-machine attestation (issue #213). Signed by the
    /// sender's **machine** ML-DSA-65 key; proves the claimed
    /// `sender_machine_id` authorized THIS DM. Additive trailing field:
    /// old receivers skip it (postcard ignores trailing bytes), new
    /// receivers decode `None` for pre-#213 peers and fall back to the
    /// retained-binding check. See `docs/adr/0021-dm-origin-machine-attestation.md`.
    ///
    /// Deliberately OUTSIDE the agent signature scope (`signed_bytes` is
    /// unchanged) so mixed-version interop keeps verifying both ways.
    #[serde(default, deserialize_with = "deserialize_origin_attestation")]
    pub origin_attestation: Option<DmOriginAttestation>,
}

/// Envelope body — either a payload DM or an acknowledgement of a prior one.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DmBody {
    /// Encrypted user payload.
    Payload(DmPayload),
    /// Recipient-side acknowledgement of a prior `Payload`.
    Ack(DmAckBody),
}

/// Ciphertext portion of a DM payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmPayload {
    /// ML-KEM-768 encapsulation of the content key. Opaque to observers
    /// without the recipient's ML-KEM secret key.
    pub kem_ciphertext: Vec<u8>,

    /// Per-message content-cipher nonce.
    pub body_nonce: [u8; 12],

    /// ChaCha20-Poly1305 AEAD of the inner `DmPlaintext`. AAD is the
    /// domain-separated envelope-metadata hash; see `build_aead_aad`.
    pub body_ciphertext: Vec<u8>,
}

/// Plaintext inside `DmPayload::body_ciphertext`. Binds the envelope
/// metadata (request_id) so the AEAD cannot be replayed with swapped
/// metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmPlaintext {
    /// Repeated here (also in envelope) to bind inner payload to outer
    /// metadata.
    pub request_id: [u8; 16],

    /// The user's payload bytes.
    pub payload: Vec<u8>,

    /// Optional content-type hint. Free-form, e.g. `"application/json"`.
    pub content_type: Option<String>,
}

/// Body of an Ack envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmAckBody {
    /// `request_id` of the `DmPayload` envelope being ACKed.
    pub acks_request_id: [u8; 16],

    /// Outcome as observed by the recipient's DM pipeline.
    pub outcome: DmAckOutcome,
}

/// Per-design-doc ACK semantics — "recipient agent accepted" or policy
/// rejection. Never implies durable storage or user read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DmAckOutcome {
    /// Envelope decrypted, signature verified, trust-policy passed, and
    /// enqueued to the recipient's DM handler / inbox.
    Accepted,
    /// Envelope was valid but the recipient's trust policy rejected it.
    /// The sender learns *why* they were rejected via `reason`. Deployments
    /// that prefer silent rejection can set `trust.silent_reject = true`
    /// and skip emitting this ACK entirely.
    RejectedByPolicy { reason: String },
    /// The recipient cannot issue the durable receipt this request asked for:
    /// the logical request already completed under weaker semantics (ADR 0030
    /// §2). Distinct from [`Self::RejectedByPolicy`] — nothing about the trust
    /// relationship failed, so the caller should surface "retry / peer needs
    /// upgrade" rather than "peer rejected you".
    ///
    /// Since ADR 0030 slice 4 this variant carries *only* the
    /// semantics-unavailable meaning. The "same logical id, different bytes"
    /// case moved to [`Self::IdempotencyConflict`], which is a caller bug
    /// rather than a peer-capability gap.
    ///
    /// **Wire compatibility:** appended last, so postcard's variant indices
    /// for `Accepted` (0) and `RejectedByPolicy` (1) are unchanged and an
    /// 0.37 peer still decodes those. A 0.37 peer can never *receive* this
    /// variant: it is only produced when the request being answered asked for
    /// semantics above what completed, and a v1-only sender never asks for
    /// more than v1 (see `cached_ack_for_protocol`).
    AckSemanticsUnavailable { reason: String },
    /// The logical request id in this envelope is already bound — in the
    /// replay cache or in committed durable history — to *different* content.
    /// At-least-once retry identity requires a logical id to name exactly one
    /// payload; reusing it for new bytes would either resurrect the old bytes
    /// or silently overwrite the binding, so the recipient refuses both
    /// (ADR 0030 §1 / Validation "reused `logical_id` with different bytes").
    ///
    /// Terminal for these bytes: retrying is futile until the caller picks a
    /// fresh logical id. That is why it is not `AckSemanticsUnavailable`,
    /// whose actionable advice ("retry, or tell the user to upgrade the peer")
    /// is wrong here.
    ///
    /// **Wire compatibility:** appended after `AckSemanticsUnavailable`
    /// (variant 3), so every previously assigned index is unchanged. It is
    /// only ever produced on the v2 durable receiver path answering a v2
    /// envelope, so a v1-only peer — which never sends one — can never receive
    /// a variant it cannot decode.
    IdempotencyConflict { reason: String },
    /// The recipient's typed-payload handler read the payload and refused it
    /// for good; sending the same bytes again gets the same answer. Not
    /// [`Self::RejectedByPolicy`]: the sender is accepted, this payload is
    /// not. `code` is a machine-readable reason owned by the payload's
    /// protocol (for a share grant,
    /// [`crate::share_grant::GrantRefusal`]).
    ///
    /// Sent only to a sender the recipient accepts
    /// ([`crate::trust::TrustDecision::Accept`]) and never under
    /// `silent_reject`. Anyone else gets no ACK.
    ///
    /// **Wire compatibility:** appended last (variant 4), so every earlier
    /// index is unchanged. A peer that does not know it cannot decode this
    /// one ACK envelope: it counts and drops it and waits out its ACK
    /// timeout, exactly as when the ACK was withheld. Every message is its
    /// own envelope, so nothing else is affected.
    PayloadRefused { code: String },
}

// ─── Origin-machine attestation (issue #213) ──────────────────────────────

/// Domain separator for DM origin-machine attestation signatures.
///
/// Mirrors `FORWARD_V2_ATTESTATION_DOMAIN` (#204): a distinct, versioned
/// prefix so an attestation can never be reinterpreted as any other signed
/// object in the crate, and a future layout change bumps the suffix so old
/// attestations fail verification rather than silently re-binding.
const DM_ORIGIN_ATTESTATION_DOMAIN: &[u8] = b"x0x-dm-origin-attestation.v1";

/// Current [`DmOriginAttestation`] format version.
pub const DM_ORIGIN_ATTESTATION_VERSION: u16 = 1;

/// Fresh, per-DM proof that the claimed origin machine authorized this
/// envelope (issue #213).
///
/// The sender's **machine** ML-DSA-65 key signs a struct mirroring the
/// envelope's security-relevant fields. The machine public key travels
/// with the attestation and is self-certifying —
/// `MachineId::from_public_key(key)` MUST equal `sender_machine_id` — so
/// verification needs ZERO prior discovery-cache state: no retained
/// binding, no announcement, no reachability data.
///
/// See `docs/adr/0021-dm-origin-machine-attestation.md` for the full
/// design, including the portable-move, replay, and downgrade policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmOriginAttestation {
    /// Attestation format version. Receivers fail closed on unknown
    /// versions (a present-but-unverifiable attestation is never skipped).
    pub attestation_version: u16,
    /// DM protocol version this attestation was minted for — mirrors the
    /// envelope field and binds the attestation to the protocol generation.
    pub protocol_version: u16,
    /// Sender's AgentId — MUST equal the envelope's.
    pub sender_agent_id: [u8; 32],
    /// Claimed origin machine — MUST equal the envelope's
    /// `sender_machine_id` AND `MachineId::from_public_key(machine_public_key)`.
    pub sender_machine_id: [u8; 32],
    /// Sender machine's ML-DSA-65 public key. Self-certifying via the hash
    /// binding to `sender_machine_id`; carried so verification is
    /// cache-independent (offline / cold-restart receivers).
    pub machine_public_key: Vec<u8>,
    /// Recipient's AgentId — replay scope: an attestation captured from a
    /// DM to Alice cannot be retargeted to Bob.
    pub recipient_agent_id: [u8; 32],
    /// The DM's request id — binds the attestation to exactly one logical
    /// DM (retries of the same DM reuse `request_id`, so one attestation
    /// covers all retry attempts).
    pub request_id: [u8; 16],
    /// Freshness window start — mirrors `DmEnvelope::created_at_unix_ms`.
    pub created_at_unix_ms: u64,
    /// Freshness window end — mirrors `DmEnvelope::expires_at_unix_ms`.
    /// The receiver's timestamp-window check on the envelope covers this
    /// attestation because the fields MUST match exactly.
    pub expires_at_unix_ms: u64,
    /// ML-DSA-65 signature over [`DmOriginAttestation::signed_bytes`],
    /// produced by the machine secret key.
    pub signature: Vec<u8>,
}

/// Why an origin-machine attestation failed verification.
///
/// Every variant is a **hard drop** at the receiver (no fallback to the
/// claimed machine or the retained binding): a present-but-invalid
/// attestation is an attack or corruption signal, never a legacy peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OriginAttestationError {
    /// `attestation_version` is not one this build understands.
    #[error("unsupported attestation version {0}")]
    UnsupportedVersion(u16),
    /// A mirrored field differs from the envelope (agent, machine,
    /// recipient, request id, timestamps, or protocol version).
    #[error("attestation fields do not match the envelope")]
    EnvelopeMismatch,
    /// `machine_public_key` does not parse as ML-DSA-65.
    #[error("malformed machine public key")]
    MalformedPublicKey,
    /// `machine_public_key` does not hash to `sender_machine_id`.
    #[error("machine public key does not hash to sender_machine_id")]
    KeyBindingMismatch,
    /// The signature is empty or fails ML-DSA-65 verification.
    #[error("machine attestation signature invalid")]
    SignatureInvalid,
}

impl DmOriginAttestation {
    /// Build an unsigned attestation mirroring `envelope`'s fields, with
    /// the given machine public key. Call [`Self::sign`] next.
    #[must_use]
    pub fn for_envelope(envelope: &DmEnvelope, machine_public_key: Vec<u8>) -> Self {
        Self {
            attestation_version: DM_ORIGIN_ATTESTATION_VERSION,
            protocol_version: envelope.protocol_version,
            sender_agent_id: envelope.sender_agent_id,
            sender_machine_id: envelope.sender_machine_id,
            machine_public_key,
            recipient_agent_id: envelope.recipient_agent_id,
            request_id: envelope.request_id,
            created_at_unix_ms: envelope.created_at_unix_ms,
            expires_at_unix_ms: envelope.expires_at_unix_ms,
            signature: Vec::new(),
        }
    }

    /// Canonical signed bytes: domain-separated, fixed-layout encoding of
    /// every field except `signature`. Both ends MUST agree byte-for-byte.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            DM_ORIGIN_ATTESTATION_DOMAIN.len()
                + 2
                + 2
                + 16
                + 32 * 3
                + 4
                + self.machine_public_key.len()
                + 8 * 2,
        );
        out.extend_from_slice(DM_ORIGIN_ATTESTATION_DOMAIN);
        out.extend_from_slice(&self.attestation_version.to_be_bytes());
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.sender_agent_id);
        out.extend_from_slice(&self.sender_machine_id);
        out.extend_from_slice(&(self.machine_public_key.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.machine_public_key);
        out.extend_from_slice(&self.recipient_agent_id);
        out.extend_from_slice(&self.created_at_unix_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix_ms.to_be_bytes());
        out
    }

    /// Sign with the sender's machine keypair. The keypair MUST own
    /// `sender_machine_id`; a mismatch produces an attestation receivers
    /// reject with [`OriginAttestationError::KeyBindingMismatch`].
    ///
    /// # Errors
    /// Returns [`DmError::EnvelopeConstruction`] if ML-DSA-65 signing fails.
    pub fn sign(
        &mut self,
        machine_keypair: &crate::identity::MachineKeypair,
    ) -> std::result::Result<(), DmError> {
        let sig =
            sign_with_ml_dsa(machine_keypair.secret_key(), &self.signed_bytes()).map_err(|e| {
                DmError::EnvelopeConstruction(format!("origin attestation sign: {e:?}"))
            })?;
        self.signature = sig.as_bytes().to_vec();
        Ok(())
    }

    /// Verify the attestation against the envelope it rides in.
    ///
    /// Self-contained: parses the carried machine key, checks the hash
    /// binding to `sender_machine_id`, checks every mirrored field against
    /// `envelope`, then verifies the ML-DSA-65 signature. Returns the
    /// attested [`MachineId`] on success.
    ///
    /// # Errors
    /// One of [`OriginAttestationError`]; every failure is a hard drop at
    /// the receiver.
    pub fn verify(
        &self,
        envelope: &DmEnvelope,
    ) -> std::result::Result<MachineId, OriginAttestationError> {
        if self.attestation_version != DM_ORIGIN_ATTESTATION_VERSION {
            return Err(OriginAttestationError::UnsupportedVersion(
                self.attestation_version,
            ));
        }
        if !self.matches_envelope(envelope) {
            return Err(OriginAttestationError::EnvelopeMismatch);
        }
        let pubkey = MlDsaPublicKey::from_bytes(&self.machine_public_key)
            .map_err(|_| OriginAttestationError::MalformedPublicKey)?;
        // Hash binding: the carried key MUST own the claimed machine id —
        // the same `from_public_key == claimed` binding used by ForwardV2
        // (#204) and CRDT provenance.
        let derived = MachineId::from_public_key(&pubkey);
        if derived.as_bytes() != &self.sender_machine_id {
            return Err(OriginAttestationError::KeyBindingMismatch);
        }
        if self.signature.is_empty() {
            return Err(OriginAttestationError::SignatureInvalid);
        }
        let sig = MlDsaSignature::from_bytes(&self.signature)
            .map_err(|_| OriginAttestationError::SignatureInvalid)?;
        verify_with_ml_dsa(&pubkey, &self.signed_bytes(), &sig)
            .map_err(|_| OriginAttestationError::SignatureInvalid)?;
        Ok(derived)
    }

    /// True when every mirrored field equals the envelope's.
    #[must_use]
    pub fn matches_envelope(&self, envelope: &DmEnvelope) -> bool {
        self.protocol_version == envelope.protocol_version
            && self.sender_agent_id == envelope.sender_agent_id
            && self.sender_machine_id == envelope.sender_machine_id
            && self.recipient_agent_id == envelope.recipient_agent_id
            && self.request_id == envelope.request_id
            && self.created_at_unix_ms == envelope.created_at_unix_ms
            && self.expires_at_unix_ms == envelope.expires_at_unix_ms
    }
}

/// Tolerant deserializer for the trailing attestation field. Old envelopes
/// end after `signature`; postcard then hits EOF reading the option tag,
/// which we recover as `None` (legacy peer → retained-binding fallback).
/// Mirrors the `deserialize_attestations` pattern in `crdt/task_item.rs`.
fn deserialize_origin_attestation<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<DmOriginAttestation>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<DmOriginAttestation>::deserialize(deserializer).unwrap_or(None))
}

// ─── Error model ───────────────────────────────────────────────────────────

/// Issue #336 phase 1: named stages of a durable gossip-inbox send.
///
/// These three timers are a partition of daemon-side wall time for one
/// durable send. A slow first send must name which stage consumed the
/// budget (`budget_stage`); warming or cutting a stage is a later phase.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableSendStages {
    /// Advert lookup + optional forced targeted capability refresh
    /// (ADR 0030 §2 strict gate).
    pub strict_gate_ms: u64,
    /// Inbox / topic fan-out (`publish_topic_id` + optional legacy-bus hedge)
    /// plus the short setup that prepares that publish.
    pub publish_ms: u64,
    /// Sender ACK waiter after publish-complete, including inter-attempt
    /// backoff that is still waiting for the receiver's ACK.
    pub ack_wait_ms: u64,
    /// Independent daemon-side wall from send start to return. The three
    /// named stages must sum to this (millisecond truncation slack).
    pub elapsed_ms: u64,
}

impl DurableSendStages {
    /// Sum of the three named stages.
    #[must_use]
    pub fn sum_ms(&self) -> u64 {
        self.strict_gate_ms
            .saturating_add(self.publish_ms)
            .saturating_add(self.ack_wait_ms)
    }

    /// Which of the three stages consumed the most time.
    ///
    /// Ties break in declaration order so a 17s send still names exactly
    /// one stage. This is a diagnostic label, not an SLA.
    #[must_use]
    pub fn budget_stage(&self) -> &'static str {
        let max = self
            .strict_gate_ms
            .max(self.publish_ms)
            .max(self.ack_wait_ms);
        if self.strict_gate_ms >= max {
            "strict_gate_ms"
        } else if self.publish_ms >= max {
            "publish_ms"
        } else {
            "ack_wait_ms"
        }
    }

    /// JSON object exported on a send-timeout 504 and on `/diagnostics/dm`.
    #[must_use]
    pub fn to_export_json(&self) -> serde_json::Value {
        serde_json::json!({
            "strict_gate_ms": self.strict_gate_ms,
            "publish_ms": self.publish_ms,
            "ack_wait_ms": self.ack_wait_ms,
            "elapsed_ms": self.elapsed_ms,
            "budget_stage": self.budget_stage(),
        })
    }
}

/// Elapsed milliseconds since `start`, saturating at `u64::MAX`.
#[must_use]
pub(crate) fn millis_since(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The message prefix of the [`DmError::EnvelopeConstruction`] that
/// `send_direct` returns when this node's ADR-0043 B/P pairing policy
/// refuses the recipient's machine. A caller that must tell this
/// definitive policy refusal from other envelope failures (the ADR 0110
/// S4 designated hand-off outcome) matches on it, so every producer
/// builds its message from this constant.
pub(crate) const RECIPIENT_PAIRING_DENIED: &str = "recipient pairing denied";

/// Classification of why a direct-message send timed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeoutReason {
    NoLivePath,
    AdvertExpired,
    AckTimeout,
    Deadline,
}

impl TimeoutReason {
    /// Stable wire/diagnostic string for this timeout reason.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoLivePath => "no_live_path",
            Self::AdvertExpired => "advert_expired",
            Self::AckTimeout => "ack_timeout",
            Self::Deadline => "deadline",
        }
    }

    /// #2378: the reason for an inner attempt timeout. An expired or
    /// retained-only advert wins. Otherwise, once the envelope was published
    /// and the ACK wait ran (`ack_wait_ms > 0`), the send reached the inbox
    /// path and the missing ACK is the reason, live direct path or not.
    /// `has_live_direct` is asked only when nothing was published.
    pub(crate) async fn for_inner_timeout<F>(
        advert_expired: bool,
        ack_wait_ms: u64,
        has_live_direct: F,
    ) -> Self
    where
        F: std::future::Future<Output = bool>,
    {
        if advert_expired {
            Self::AdvertExpired
        } else if ack_wait_ms > 0 || has_live_direct.await {
            Self::AckTimeout
        } else {
            Self::NoLivePath
        }
    }
}

/// Errors surfaced by the gossip DM path. See design doc §"Error model".
#[derive(Debug, thiserror::Error)]
pub enum DmError {
    /// No fresh verified advert supports this route. Retain the obligation
    /// and retry after the recipient upgrades or advertises again.
    #[error("recipient_upgrade_required: {capability}")]
    RecipientUpgradeRequired {
        /// Required named registry bit (ADR 0093).
        capability: &'static str,
    },

    /// #1158: an obligation-carrying typed send (share grant, predecessor
    /// relay, requester offer) or an owner-to-rider DM (`owner_rider_dm_v1`)
    /// has no current verified capability advert for the recipient (for
    /// obligation payloads, while the wait of one advert period
    /// [`crate::dm_capability::OBLIGATION_CAPABILITY_WAIT_SECS`] is still
    /// running). Nothing was sent. A targeted advert refresh was requested;
    /// keep the obligation and retry.
    #[error("recipient_capability_pending: {capability}")]
    RecipientCapabilityPending {
        /// Required named registry bit (ADR 0093).
        capability: &'static str,
    },

    /// #1158: no current verified capability advert is available for a
    /// required payload capability — either an obligation-carrying typed send
    /// waited one advert period
    /// ([`crate::dm_capability::OBLIGATION_CAPABILITY_WAIT_SECS`]) without an
    /// advert, or a strict capability-gated payload had no verified advert.
    /// Nothing was sent. A protocol-level obligation may still be released by
    /// a later advert, but a direct-send outbox entry that hits this error is
    /// terminal (it is not retried); [`Self::RecipientCapabilityPending`] is
    /// the retryable case.
    #[error("recipient_capability_unavailable: {capability}")]
    RecipientCapabilityUnavailable {
        /// Required named registry bit (ADR 0093).
        capability: &'static str,
    },

    /// The recipient's agent is not yet DISCOVERED locally (no discovery
    /// cache entry and no binding evidence — the post-restart send-first
    /// shape of #1091). Distinct from key-material absence: retry as soon
    /// as identity discovery repopulates (the peer's re-announce), which
    /// the reconnect-triggered re-announce bounds to seconds.
    #[error("recipient_undiscovered: {0} — awaiting the peer's identity announcement; retry")]
    RecipientUndiscovered(String),

    /// The send was bound to one admitted machine, and the recipient's
    /// capability binding now names another. Nothing was sent.
    #[error("recipient_machine_changed: selected machine changed before the send")]
    RecipientMachineChanged {
        /// The machine the send was admitted for.
        bound: MachineId,
    },

    /// Recipient's AgentCard / capability advert is not known locally, or
    /// their KEM public key is missing. Caller should retry after a
    /// capability-cache refresh.
    #[error("recipient key material unavailable: {0}")]
    RecipientKeyUnavailable(String),

    /// The locally cached capability advert / contact card carries a KEM
    /// public key that does not decode under the active KEM variant — the
    /// sender's view of the recipient has not converged (or is corrupt).
    /// Transient: a fresh advert/contact sync replaces the entry, so callers
    /// should retry rather than treat this as a malformed request (issue
    /// #188 — this used to surface as an opaque `envelope_construction` 400).
    #[error("recipient key material invalid: {0}")]
    RecipientKeyInvalid(String),

    /// The caller required durable application-ACK semantics but the recipient
    /// has no current, signed, machine-bound v2 capability advert (ADR 0030
    /// §2). Terminal for this attempt: the daemon refuses rather than silently
    /// downgrading to v1 receipt semantics. The caller decides whether to
    /// retry, surface "peer needs upgrade", or resend with
    /// `require_durable_app_ack = false`.
    #[error("recipient does not advertise durable application ACK support: {0}")]
    AckSemanticsUnavailable(String),

    /// The recipient already holds this logical request id bound to different
    /// bytes (ADR 0030 §1). Retrying cannot succeed — the caller must either
    /// resend the *original* bytes under this id or choose a new logical id.
    ///
    /// Kept separate from [`Self::AckSemanticsUnavailable`]: both used to
    /// arrive as that variant, which told a product "the peer needs
    /// upgrading" when the truth was "your client reused an idempotency key".
    #[error("logical request already bound to different content: {0}")]
    IdempotencyConflict(String),

    /// The recipient accepts this sender but refused this typed payload for
    /// good ([`DmAckOutcome::PayloadRefused`]). Do not retry the same bytes.
    #[error("recipient refused the payload: {code}")]
    RecipientRefusedPayload {
        /// Machine-readable reason, owned by the payload's protocol.
        code: String,
    },

    /// No application-layer ACK received within the retry budget. The DM
    /// MAY or may not have been delivered; the sender cannot distinguish.
    /// Safe to retry (recipient dedupes on `request_id`).
    #[error("timed out after {retries} retries over {elapsed:?}")]
    Timeout {
        retries: u8,
        elapsed: Duration,
        reason: TimeoutReason,
        stages: Option<DurableSendStages>,
    },

    /// Presence/identity data says the peer is probably offline before we
    /// start a transport attempt.
    #[error("peer likely offline: phi={phi}, last_seen_ms_ago={last_seen_ms_ago:?}")]
    PeerLikelyOffline {
        /// Phi-accrual suspicion score.
        phi: f64,
        /// Time since the last positive signal, when known.
        last_seen_ms_ago: Option<u64>,
    },

    /// The transport lifecycle bus says the peer's active connection is
    /// closing/closed/superseded, so waiting for the full timeout would be a
    /// false hang.
    #[error("peer disconnected: {reason}")]
    PeerDisconnected {
        /// Lifecycle or health reason.
        reason: String,
    },

    /// The recipient's receive pipeline is live but congested. Safe to retry
    /// with backoff or use a store-and-forward fallback; do not reconnect.
    #[error("receiver backpressured: {reason}")]
    ReceiverBackpressured {
        /// Transport-provided backpressure detail.
        reason: String,
    },

    /// Recipient's agent accepted the envelope but their trust policy
    /// rejected the sender.
    #[error("recipient rejected: {reason}")]
    RecipientRejected { reason: String },

    /// The local ADR-0043 §9 B/P gate denied the `(agent, machine)` pairing
    /// that the send resolved, so nothing was sent. Check B: a tombstone
    /// retired the binding. Check P: a current placement record pins the
    /// agent to another machine. This is a local policy refusal, not a
    /// transient fault: a retry fails the same way until the recipient's
    /// binding or placement changes.
    #[error("recipient pairing denied (ADR-0043 B/P): {denial:?}")]
    RecipientPairingDenied {
        /// Which check denied the pairing.
        denial: crate::key_move::PairingDenial,
    },

    /// ADR 0110 §3 (D70; #1597 item 4): the machine the send resolved for
    /// the recipient is revoked, so nothing was sent. A machine revocation
    /// denies that device only; the recipient agent keeps its seat until
    /// the agent itself is revoked. A retry fails the same way until the
    /// recipient announces from another machine.
    #[error("recipient machine revoked: {machine:?}")]
    RecipientMachineRevoked {
        /// The revoked machine the send resolved.
        machine: crate::identity::MachineId,
    },

    /// Local gossip publish failed — typically because the mesh is not
    /// joined yet or the inbox topic has no active peers. Distinct from
    /// `Timeout`, which is "remote didn't respond".
    #[error("local gossip publish failed: {0}")]
    LocalGossipUnavailable(String),

    /// Sender-side failure constructing the envelope (signing, KEM
    /// encapsulation, or AEAD encryption).
    #[error("envelope construction failed: {0}")]
    EnvelopeConstruction(String),

    /// User payload exceeds the limit that applies to this send. Nothing was
    /// sent, and the transport does not fall back to a file transfer.
    #[error(
        "payload too large: {len} bytes exceeds max {max} ({limit}); send larger content \
         as a file with POST /files/send or `x0x send-file` (32 KiB chunks, up to 1 GB)"
    )]
    PayloadTooLarge {
        /// Actual supplied payload length.
        len: usize,
        /// Maximum payload length for this send.
        max: usize,
        /// Which limit `max` comes from.
        limit: DmPayloadLimit,
    },

    /// The local network stack is not running or has no usable connectivity.
    #[error("no usable connectivity: {0}")]
    NoConnectivity(String),

    /// Catch-all for gossip transport errors not classified above.
    #[error("gossip transport error: {0}")]
    PublishFailed(String),

    /// X0X-0070b: the direct path failed and `PeerRelay::needs_relay`
    /// returned true, but `PeerRelay::select_relay` had no candidate
    /// to pick (empty or only self / dst). The caller surfaces the
    /// original direct error; this variant is for internal
    /// `try_relay_fallback` bookkeeping.
    #[error("no relay candidate available")]
    NoRelayCandidate,

    /// X0X-0070b: `PeerRelay::build_relayed_dm` failed, typically a
    /// signing or domain-separated serialization error. The caller
    /// surfaces the original direct error; this variant is for
    /// internal `try_relay_fallback` bookkeeping.
    #[error("relay envelope build failed: {0}")]
    RelayBuildFailed(String),
}

impl From<IdentityError> for DmError {
    fn from(value: IdentityError) -> Self {
        Self::EnvelopeConstruction(value.to_string())
    }
}

// ─── Caller-supplied logical request identity ──────────────────────────────

/// Canonical caller-supplied idempotency key for one logical DM send
/// (ADR 0030 §4).
///
/// A product that retries a send — across a network blip, a process restart,
/// or a user mashing the button — passes the same token each time. The daemon
/// derives a stable [`DmSendConfig::logical_request_id`] from it, so the
/// recipient recognises the retry as *the same request* and re-ACKs instead of
/// delivering a second copy. This is the same mechanism the durable bootstrap
/// outbox uses internally (ADR 0030 §5); the only difference is who chooses
/// the identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmLogicalId(String);

/// Domain separator for the logical-request-id derivation. A version suffix,
/// so changing the derivation later breaks matching loudly rather than
/// silently re-binding old ids to new bytes.
const DM_LOGICAL_REQUEST_ID_CONTEXT: &str = "x0x dm logical request id v1";

const RIDER_DM_LOGICAL_REQUEST_ID_CONTEXT: &str = "x0x rider dm logical request id v1";

impl DmLogicalId {
    /// Accept a compact lowercase token suitable for UUIDs and namespaced
    /// client ids: 1–128 bytes of `[a-z0-9]`, `-`, `_`, `.`, or `:`.
    ///
    /// Whitespace, uppercase, control bytes, and non-ASCII are rejected rather
    /// than normalized. Normalizing would let `Order-1` and `order-1` collapse
    /// into one identity, which turns two distinct product requests into an
    /// idempotency conflict the caller never asked for.
    ///
    /// # Errors
    ///
    /// Returns a human-readable reason when the token is empty, longer than
    /// 128 bytes, or contains a byte outside the accepted set.
    pub fn parse(value: &str) -> std::result::Result<Self, String> {
        if value.is_empty() || value.len() > 128 {
            return Err("logical_id must contain 1 to 128 ASCII chars".to_string());
        }
        if !value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'-' | b'_' | b'.' | b':')
        }) {
            return Err(
                "logical_id must use lowercase ASCII letters, digits, '-', '_', '.', or ':'"
                    .to_string(),
            );
        }
        Ok(Self(value.to_string()))
    }

    /// Canonical bytes used by the domain-separated request-id derivation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Derive the 128-bit wire request id for this token on one directed pair.
    ///
    /// `blake3::derive_key(DM_LOGICAL_REQUEST_ID_CONTEXT, sender ‖ recipient ‖
    /// token)`, truncated to the leading 16 bytes.
    ///
    /// Both agent ids are bound, not just the token. The recipient dedupes on
    /// `(sender, request_id)` so binding the sender is belt-and-braces, but
    /// binding the *recipient* is load-bearing: the sender's in-flight ACK
    /// waiter is keyed by `request_id` alone, so one token fanned out to two
    /// peers must not produce one id that two waiters fight over.
    #[must_use]
    pub fn request_id(&self, sender: AgentId, recipient: AgentId) -> [u8; 16] {
        let mut hasher = blake3::Hasher::new_derive_key(DM_LOGICAL_REQUEST_ID_CONTEXT);
        hasher.update(sender.as_bytes());
        hasher.update(recipient.as_bytes());
        hasher.update(self.0.as_bytes());
        let digest = hasher.finalize();
        let mut request_id = [0_u8; 16];
        request_id.copy_from_slice(&digest.as_bytes()[..16]);
        request_id
    }

    /// [`Self::request_id`] for a rider's own send. Riders share the daemon's
    /// `sender` id, so without `rider` one rider could probe or claim a token
    /// that the owner or another rider uses.
    pub(crate) fn rider_request_id(
        &self,
        sender: AgentId,
        rider: AgentId,
        recipient: AgentId,
    ) -> [u8; 16] {
        let mut hasher = blake3::Hasher::new_derive_key(RIDER_DM_LOGICAL_REQUEST_ID_CONTEXT);
        hasher.update(sender.as_bytes());
        hasher.update(rider.as_bytes());
        hasher.update(recipient.as_bytes());
        hasher.update(self.0.as_bytes());
        let digest = hasher.finalize();
        let mut request_id = [0_u8; 16];
        request_id.copy_from_slice(&digest.as_bytes()[..16]);
        request_id
    }
}

// ─── Receipt and caller-configurable send behaviour ────────────────────────

/// Result of a successful `send_direct`. `path` is the SEND STRATEGY the
/// sender chose (loopback / gossip inbox / raw-QUIC lane), NOT proof of the
/// transport that actually delivered a durable ACK — for the observed ACK
/// ingress of durable sends, see the #461 provenance exposed by the
/// direct-send route (absent when unknown).
#[derive(Debug, Clone)]
pub struct DmReceipt {
    pub request_id: [u8; 16],
    pub accepted_at: Instant,
    pub retries_used: u8,
    pub path: DmPath,
}

/// The send strategy the sender chose for the DM (not delivery proof).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmPath {
    /// Local loopback path for messages addressed to this same agent.
    Loopback,
    /// New gossip-inbox path (C).
    GossipInbox,
    /// Legacy raw-QUIC direct-stream path. Still functional during the
    /// 0.18 overlap release.
    RawQuic,
    /// Raw-QUIC path with ant-quic receive-pipeline ACK confirmation.
    RawQuicAcked,
    /// X0X-0070b: delivered via the application-level peer relay
    /// (`PeerRelay`) after the direct paths failed `fail_threshold`
    /// times within `fail_window`. `via` is the relay candidate that
    /// forwarded the inner `DmEnvelope`.
    Relayed {
        /// The relay candidate that forwarded the inner envelope.
        via: AgentId,
    },
}

/// Fallback RTT used when no per-peer RTT sample has reached the local cache.
pub const DM_TIMEOUT_FALLBACK_RTT_MS: u32 = 250;

/// Minimum per-attempt DM timeout.
pub const DM_TIMEOUT_MIN_MS: u64 = 500;

/// Maximum per-attempt DM timeout.
pub const DM_TIMEOUT_MAX_MS: u64 = 30_000;

/// RTT multiplier used for adaptive per-attempt DM timeouts.
pub const DM_TIMEOUT_RTT_MULTIPLIER: u64 = 16;

/// Compute an adaptive per-attempt DM timeout from a smoothed peer RTT.
///
/// Unknown or zero RTT falls back to a conservative network-wide P95 estimate.
/// The result is clamped so fast peers fail quickly while slow or unhealthy
/// peers cannot pin an API request forever.
#[must_use]
pub fn dm_attempt_timeout(peer_rtt_ms: Option<u32>) -> Duration {
    let base_ms = peer_rtt_ms
        .filter(|rtt| *rtt > 0)
        .unwrap_or(DM_TIMEOUT_FALLBACK_RTT_MS) as u64;
    let timeout_ms = base_ms
        .saturating_mul(DM_TIMEOUT_RTT_MULTIPLIER)
        .clamp(DM_TIMEOUT_MIN_MS, DM_TIMEOUT_MAX_MS);
    Duration::from_millis(timeout_ms)
}

/// #2378: lower bound of the per-request `ack_timeout_ms` on
/// `POST /direct/send`. A shorter attempt cannot cover the ~3 s publish stage.
pub const DIRECT_SEND_ACK_TIMEOUT_MIN_MS: u64 = 2_000;

/// #2378: upper bound of the per-request `ack_timeout_ms` on
/// `POST /direct/send`.
pub const DIRECT_SEND_ACK_TIMEOUT_MAX_MS: u64 = 20_000;

/// #2378: the per-attempt ACK timeout that a `POST /direct/send`
/// `ack_timeout_ms` selects. A value out of range is clamped, not refused.
#[must_use]
pub fn direct_send_ack_timeout(ack_timeout_ms: u64) -> Duration {
    Duration::from_millis(ack_timeout_ms.clamp(
        DIRECT_SEND_ACK_TIMEOUT_MIN_MS,
        DIRECT_SEND_ACK_TIMEOUT_MAX_MS,
    ))
}

/// Per-call configuration for `send_direct_with_config`.
#[derive(Debug, Clone)]
pub struct DmSendConfig {
    /// Timeout for each individual attempt.
    pub timeout_per_attempt: Duration,
    /// Retries after the first attempt. Total attempts = 1 + max_retries.
    pub max_retries: u8,
    /// Backoff schedule between attempts.
    pub backoff: BackoffPolicy,
    /// If true, never fall back to the raw-QUIC path even when the
    /// recipient's capability advert is missing. Used to enforce the
    /// gossip path in test harnesses.
    pub require_gossip: bool,
    /// If true and `require_gossip` is false, first try the legacy/raw
    /// QUIC direct-stream path when a live direct connection already exists.
    /// The check never dials (#2187); with no live connection the send goes
    /// straight to the normal capability-aware send logic, unless
    /// `dial_for_raw_quic` or `stop_fallback_on_raw_error` is set, in which
    /// case the raw attempt still dials. If the fast path fails, fall back to
    /// the normal
    /// capability-aware send logic. A strict send
    /// (`require_durable_app_ack`) never takes this path.
    ///
    /// Defaults to `true` (#2187), matching the `POST /direct/send` daemon
    /// default: a connected peer is reached in one direct stream instead of
    /// a gossip-inbox publish that the mesh relays. Callers that need the
    /// gossip-inbox application ACK must set this to `false` (or set
    /// `require_gossip`). The default pairs this with
    /// `raw_quic_receive_ack_timeout =`
    /// [`DEFAULT_RAW_QUIC_RECEIVE_ACK_TIMEOUT`], so a raw-QUIC success still
    /// means the recipient's reader drained the bytes.
    pub prefer_raw_quic_if_connected: bool,
    /// If true, the preferred raw-QUIC attempt (`prefer_raw_quic_if_connected`)
    /// runs even when the recipient has no live direct connection, so it
    /// dials (repair, discovery redial) before any gossip fallback. This is
    /// the pre-#2187 behaviour of the preferred attempt.
    ///
    /// Defaults to `false` (#2187): a plain DM to a peer with no live
    /// connection goes straight to the gossip-inbox path with no dial wait.
    /// Set it for high-volume or product paths that must reach a reachable
    /// peer over raw QUIC rather than relay through the gossip mesh (file
    /// transfer, `POST /direct/send`, A2A); keep a bounded
    /// `raw_quic_receive_ack_timeout` with it.
    pub dial_for_raw_quic: bool,
    /// When set, raw-QUIC sends use ant-quic's receive-pipeline ACK surface
    /// and only return success after the remote reader task has drained the
    /// bytes. `None` keeps the old fire-and-forget raw path.
    ///
    /// Defaults to `Some(`[`DEFAULT_RAW_QUIC_RECEIVE_ACK_TIMEOUT`]`)` (#2187),
    /// the value the `POST /direct/send` product path uses. The library
    /// default must equal the product-path default on both halves: raw-QUIC
    /// preferred AND the receive-pipeline ACK. Preferring raw QUIC without
    /// the ACK would silently weaken delivery to fire-and-forget, which A07
    /// forbids. Set `None` explicitly to opt into fire-and-forget.
    pub raw_quic_receive_ack_timeout: Option<Duration>,
    /// If true, a preferred raw-QUIC failure is terminal and the sender will
    /// not silently fall back to gossip-inbox even when a capability advert is
    /// present. Use this for higher-volume protocols (for example file
    /// transfer) whose own back-pressure/ACK logic is tuned for raw QUIC.
    pub stop_fallback_on_raw_error: bool,
    /// If true, gossip-inbox sends wait for the recipient's application-layer
    /// ACK before returning success. If false, a successful gossip publish is
    /// reported as accepted-for-delivery and any later ACK is ignored.
    pub require_gossip_ack: bool,
    /// Require ADR 0030 v2 semantics: the send negotiates DM protocol v2 and
    /// only succeeds on a v2 ACK, which certifies a committed recipient
    /// history row plus completed local dispatch. A recipient without a
    /// current signed v2 capability advert yields
    /// [`DmError::AckSemanticsUnavailable`] rather than a silent v1 downgrade.
    /// Defaults to `false`; product surfaces opt in (ADR 0030 §4).
    pub require_durable_app_ack: bool,
    /// Caller-supplied stable request id. When set, this send *is* that
    /// logical request: a retry — including one issued after a daemon restart
    /// — reuses the id, so the recipient's replay cache recognises it and
    /// re-ACKs instead of re-delivering. `None` draws a fresh random id, which
    /// is correct for every fire-and-forget caller.
    ///
    /// Used by the durable bootstrap outbox (ADR 0030 §5), whose obligation
    /// key and this id are deliberately the same identity: an ACK can then be
    /// matched back to the exact obligation that has to be cleared.
    pub logical_request_id: Option<[u8; 16]>,
    /// X0X-0041: bounded grace window (ms) the DM path holds when ant-quic has
    /// just observed a `Replaced` event but the new `Established` has not yet
    /// fired. Mirrors iroh-gossip #43 "always prefer newest connection" — when
    /// a supersede is in flight we wait briefly for the new generation rather
    /// than declaring the peer disconnected. Default 250ms. Setting to 0
    /// disables the grace and reverts to legacy behaviour.
    pub prefer_newest_grace_ms: u64,
    /// Outbound upload-cap traffic class for this send (`[network] max_upload_mbps`).
    pub upload_class: crate::network::upload_cap::UploadClass,
}

impl Default for DmSendConfig {
    fn default() -> Self {
        // Adaptive default: unknown peers fall back to 250 ms × 16 = 4 s.
        // `Agent::send_direct_with_config` replaces this fallback with the
        // peer-specific bootstrap-cache EWMA RTT when available. Since #2187
        // the default equals the `POST /direct/send` product path: a
        // connected peer is tried over raw QUIC first, WITH the ant-quic
        // receive-pipeline ACK, so the raw path is never fire-and-forget by
        // default. Callers that need the gossip-inbox path's
        // application-level ACK set `prefer_raw_quic_if_connected` to false.
        Self {
            timeout_per_attempt: dm_attempt_timeout(None),
            max_retries: 1,
            backoff: BackoffPolicy::ExponentialFromTimeout { factor: 2 },
            require_gossip: false,
            // #2187: match the HTTP API default (src/api/mod.rs
            // `body_bool_default_true("prefer_raw_quic_if_connected")`).
            prefer_raw_quic_if_connected: true,
            dial_for_raw_quic: false,
            raw_quic_receive_ack_timeout: Some(DEFAULT_RAW_QUIC_RECEIVE_ACK_TIMEOUT),
            stop_fallback_on_raw_error: false,
            require_gossip_ack: true,
            require_durable_app_ack: false,
            logical_request_id: None,
            // X0X-0041: 250ms is the soak-tested grace from iroh-gossip #43.
            prefer_newest_grace_ms: DEFAULT_PREFER_NEWEST_GRACE_MS,
            upload_class: crate::network::upload_cap::UploadClass::BriefWait,
        }
    }
}

impl DmSendConfig {
    /// #2378: the ACK window this config gives the gossip-inbox path: every
    /// attempt's timeout plus the backoff between attempts.
    #[must_use]
    pub fn ack_window(&self) -> Duration {
        let attempts = u32::from(self.max_retries) + 1;
        let backoff = (0..self.max_retries)
            .map(|attempt| self.backoff.delay(self.timeout_per_attempt, attempt))
            .fold(Duration::ZERO, Duration::saturating_add);
        self.timeout_per_attempt
            .saturating_mul(attempts)
            .saturating_add(backoff)
    }
}

/// X0X-0041: default prefer-newest-connection grace window.
pub const DEFAULT_PREFER_NEWEST_GRACE_MS: u64 = 250;

/// #2187: default raw-QUIC receive-pipeline ACK timeout. It is shared by
/// [`DmSendConfig::default`] and the daemon's `POST /direct/send` product
/// path, so the library default and the product-path default cannot drift.
pub const DEFAULT_RAW_QUIC_RECEIVE_ACK_TIMEOUT: Duration = Duration::from_secs(8);

/// x0x #1150 (ADR 0107; lifecycle note section 2.7): the synchronous,
/// authoritative half of a recovery-response admission. It runs once, at
/// the stream seam (after `open_uni`, immediately before `write_all`), so
/// it must never block: locks are taken with `try_*`, and contention
/// refuses (a retryable withhold, never a purge). `true` admits the write.
pub(crate) type SeamAdmission = Box<dyn FnOnce() -> bool + Send>;

/// x0x #1150: a recovery-response admission. Its async pre-phase runs
/// before stream allocation, is advisory, and returns the [`SeamAdmission`]
/// bound to its snapshot (`None` refuses). Called once per physical
/// exchange, so every resend is admitted afresh.
pub(crate) type ArtifactAdmission = std::sync::Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<SeamAdmission>> + Send>>
        + Send
        + Sync,
>;

/// x0x #1150: the error text of a pinned send that its admission refused.
pub(crate) const PINNED_ADMISSION_REFUSED: &str = "recovery-response admission refused";

/// A08 (amendment of 10 Dec 2026): the error text of an admitted inbox
/// send refused because the recipient's verified capability advert names a
/// different machine than the one the frame is pinned to (#1664).
pub(crate) const INBOX_FALLBACK_PIN_MISMATCH: &str =
    "admitted inbox send refused: the recipient's advert names a different machine than the pin";

/// x0x #1150 (g10-1190a): the longest a pinned send waits for a verified
/// source to learn its recipient's machine. A daemon that has just
/// restarted has a cold discovery cache, DM registry and peer evidence.
/// Callers also cap the wait to their exchange budget.
pub(crate) const PINNED_RESOLUTION_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// x0x #1150 (g10-1190a): the error-text prefix of
/// [`DmError::RecipientUndiscovered`], the typed, retryable outcome of a
/// pinned send whose recipient no verified source resolved in time.
pub(crate) const RECIPIENT_UNDISCOVERED: &str = "recipient_undiscovered";

/// x0x #1150: the error text the in-process stand-in returns for an
/// exchange its admission passed (test builds only).
#[cfg(test)]
pub(crate) const PINNED_STANDIN_ADMITTED: &str =
    "in-process stand-in: admitted; no network to write to";

pub use x0x_api::harness::OWNER_RIDER_DM_CONTENT_TYPE;
/// Fixed wire prefix for #2469 owner-to-rider direct message envelopes.
pub const OWNER_RIDER_DM_PREFIX: &[u8] = b"x0x-owner-rider-dm-v1\0";
/// Wire version for #2469 owner-to-rider direct message envelopes.
pub const OWNER_RIDER_DM_VERSION: u8 = 1;
/// Capability name for [`CapabilityRegistry::OWNER_RIDER_DM_V1`].
pub const OWNER_RIDER_DM_CAPABILITY_NAME: &str = "owner_rider_dm_v1";
/// Refusal message when a plain `/direct/send` or WS `send_direct` crafts an owner->rider payload.
pub const OWNER_RIDER_DM_GENERIC_SEND_REFUSAL: &str =
    "reserved owner-rider DM payloads require target_sub_agent_id on POST /direct/send";

/// Provenance block embedded in an [`OwnerRiderDmEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerRiderDmProvenance {
    pub cert_b64: String,
    pub owner_user_id: String,
    pub daemon_agent_id: String,
}

/// Wire JSON body (following [`OWNER_RIDER_DM_PREFIX`]) for #2469 owner->rider DMs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerRiderDmEnvelope {
    pub v: u8,
    pub target_sub_agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub owner_provenance: OwnerRiderDmProvenance,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_sent_at_ms"
    )]
    pub sent_at_ms: Option<u64>,
}

/// Verified #2469 owner->rider DM summary after certificate and binding checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOwnerRiderDm {
    pub target_sub_agent_id: String,
    pub body_b64: String,
    pub owner_user_id: String,
    pub daemon_agent_id: String,
    pub same_owner: bool,
    pub sent_at_ms: Option<u64>,
}

pub(crate) fn deserialize_optional_sent_at_ms<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct SentAtVisitor;

    impl<'de> serde::de::Visitor<'de> for SentAtVisitor {
        type Value = Option<u64>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an optional unix millisecond timestamp")
        }

        fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, d: D2) -> std::result::Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            d.deserialize_any(SentAtVisitor)
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
            Ok(u64::try_from(v).ok())
        }

        fn visit_f64<E: serde::de::Error>(self, _v: f64) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_bool<E: serde::de::Error>(self, _v: bool) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_str<E: serde::de::Error>(self, _v: &str) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok(None)
        }

        fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            while map
                .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                .is_some()
            {}
            Ok(None)
        }
    }

    deserializer.deserialize_any(SentAtVisitor)
}

/// The fields of a rider DM envelope (`src/server/routes/rider.rs`) that
/// [`is_rider_or_owner_rider_dm_payload`] checks. `server::routes` is private
/// to `server`, so this crate-level module reads the envelope through this view.
#[derive(serde::Deserialize)]
struct RiderDmEnvelopeHead {
    version: u8,
    content_type: String,
    target_sub_agent_id: String,
    body: String,
    rider_provenance: crate::groups::RiderProvenance,
    #[serde(default, deserialize_with = "deserialize_optional_sent_at_ms")]
    sent_at_ms: Option<u64>,
}

const RIDER_DM_ENVELOPE_VERSION_HEAD: u8 = 1;
const RIDER_DM_CONTENT_TYPE_HEAD: &str = "application/x0x-rider-dm+json";

pub(crate) fn is_rider_or_owner_rider_dm_payload(payload: &[u8]) -> bool {
    if payload.starts_with(OWNER_RIDER_DM_PREFIX) {
        return decode_owner_rider_dm_envelope(payload).is_ok();
    }
    if !crate::history::classify::starts_json_object(payload) {
        return false;
    }
    serde_json::from_slice::<RiderDmEnvelopeHead>(payload)
        .ok()
        .is_some_and(|env| {
            env.version == RIDER_DM_ENVELOPE_VERSION_HEAD
                && env.content_type == RIDER_DM_CONTENT_TYPE_HEAD
        })
}

/// Whether two rider or owner-rider DM payloads are one logical message: same
/// sender, target and body. `sent_at_ms` and the credentials may differ.
pub(crate) fn is_same_rider_dm(a: &[u8], b: &[u8]) -> bool {
    if a.starts_with(OWNER_RIDER_DM_PREFIX) || b.starts_with(OWNER_RIDER_DM_PREFIX) {
        let (Ok((a, a_body)), Ok((b, b_body))) = (
            decode_owner_rider_dm_envelope(a),
            decode_owner_rider_dm_envelope(b),
        ) else {
            return false;
        };
        return a.target_sub_agent_id == b.target_sub_agent_id
            && a_body == b_body
            && a.owner_provenance.owner_user_id == b.owner_provenance.owner_user_id
            && a.owner_provenance.daemon_agent_id == b.owner_provenance.daemon_agent_id;
    }
    if !is_rider_or_owner_rider_dm_payload(a) || !is_rider_or_owner_rider_dm_payload(b) {
        return false;
    }
    let (Ok(a), Ok(b)) = (
        serde_json::from_slice::<RiderDmEnvelopeHead>(a),
        serde_json::from_slice::<RiderDmEnvelopeHead>(b),
    ) else {
        return false;
    };
    a.target_sub_agent_id == b.target_sub_agent_id
        && a.body == b.body
        && a.rider_provenance.sub_agent_id == b.rider_provenance.sub_agent_id
}

/// Extract a valid positive sender-authored `sent_at_ms` (`1..=i64::MAX as u64`)
/// from a `RiderDmEnvelope` or `OwnerRiderDmEnvelope` payload.
pub(crate) fn extract_rider_dm_sent_at_ms(payload: &[u8]) -> Option<i64> {
    let raw = if payload.starts_with(OWNER_RIDER_DM_PREFIX) {
        decode_owner_rider_dm_envelope(payload)
            .ok()
            .and_then(|(env, _)| env.sent_at_ms)?
    } else {
        if !crate::history::classify::starts_json_object(payload) {
            return None;
        }
        let env: RiderDmEnvelopeHead = serde_json::from_slice(payload).ok()?;
        if env.version != RIDER_DM_ENVELOPE_VERSION_HEAD
            || env.content_type != RIDER_DM_CONTENT_TYPE_HEAD
        {
            return None;
        }
        env.sent_at_ms?
    };
    if raw == 0 {
        return None;
    }
    i64::try_from(raw).ok().filter(|&ms| ms > 0)
}

/// Effective history `sent_at_ms`: clamps a valid inner rider/owner-rider
/// `sent_at_ms` to `clamp_ceiling_ms` so future-skewed sender clocks cannot
/// extend `DM_WAKE_MAX_AGE_MS` beyond local ingest time.
pub(crate) fn effective_dm_history_sent_at_ms(
    payload: &[u8],
    rejected_typed_prefix: bool,
    fallback_sent_at_ms: i64,
    clamp_ceiling_ms: i64,
) -> i64 {
    if rejected_typed_prefix {
        return fallback_sent_at_ms;
    }
    match extract_rider_dm_sent_at_ms(payload) {
        Some(inner_ms) if clamp_ceiling_ms > 0 => inner_ms.min(clamp_ceiling_ms),
        Some(inner_ms) => inner_ms,
        None => fallback_sent_at_ms,
    }
}

/// Encode an [`OwnerRiderDmEnvelope`] with the fixed [`OWNER_RIDER_DM_PREFIX`].
pub fn encode_owner_rider_dm_envelope(
    envelope: &OwnerRiderDmEnvelope,
) -> std::result::Result<Vec<u8>, serde_json::Error> {
    let mut out = Vec::with_capacity(OWNER_RIDER_DM_PREFIX.len() + 256);
    out.extend_from_slice(OWNER_RIDER_DM_PREFIX);
    serde_json::to_writer(&mut out, envelope)?;
    Ok(out)
}

/// Decode an [`OwnerRiderDmEnvelope`] and return the envelope alongside its normalized `body_b64`.
pub fn decode_owner_rider_dm_envelope(
    payload: &[u8],
) -> std::result::Result<(OwnerRiderDmEnvelope, String), String> {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;

    let rest = payload
        .strip_prefix(OWNER_RIDER_DM_PREFIX)
        .ok_or_else(|| "missing owner-rider DM prefix".to_string())?;
    let env: OwnerRiderDmEnvelope =
        serde_json::from_slice(rest).map_err(|e| format!("invalid owner-rider DM JSON: {e}"))?;
    if env.v != OWNER_RIDER_DM_VERSION {
        return Err(format!("unsupported owner-rider DM version {}", env.v));
    }
    let sub_bytes = hex::decode(&env.target_sub_agent_id)
        .map_err(|_| "invalid target_sub_agent_id hex".to_string())?;
    if sub_bytes.len() != 32 {
        return Err("target_sub_agent_id must be 32 bytes".to_string());
    }
    let body_b64 = if let Some(b64) = env.body_b64.as_deref() {
        BASE64
            .decode(b64)
            .map_err(|_| "invalid body_b64 in owner-rider DM".to_string())?;
        b64.to_string()
    } else if let Some(body) = env.body.as_deref() {
        BASE64.encode(body.as_bytes())
    } else {
        return Err("owner-rider DM missing body_b64".to_string());
    };
    Ok((env, body_b64))
}

/// True when a plain send payload attempts to smuggle the reserved owner->rider prefix or content type.
#[must_use]
pub fn is_reserved_owner_rider_dm_payload(payload: &[u8]) -> bool {
    if payload.starts_with(OWNER_RIDER_DM_PREFIX) {
        return true;
    }
    serde_json::from_slice::<serde_json::Value>(payload)
        .ok()
        .and_then(|v| {
            v.get("content_type")
                .and_then(|ct| ct.as_str())
                .map(|ct| ct == OWNER_RIDER_DM_CONTENT_TYPE)
        })
        .unwrap_or(false)
}

/// Reason an owner-to-rider DM envelope failed verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerRiderDmVerifyError {
    /// Envelope provenance is valid for `author_agent_hex`, but its verified
    /// owner does not match the receiving daemon's owner.
    OwnerMismatch,
    /// Envelope is malformed, targets a different sub-agent, has an invalid
    /// or expired certificate, or fails author/provenance binding.
    Invalid(String),
}

impl std::fmt::Display for OwnerRiderDmVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OwnerMismatch => {
                f.write_str("owner_provenance user_id does not match receiving daemon owner")
            }
            Self::Invalid(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for OwnerRiderDmVerifyError {}

/// Verify an owner->rider DM envelope against the authenticated DM `author_agent`,
/// the receiving daemon's `local_owner_user_hex`, `expected_target_sub_agent_id`, and `seen_at_secs`,
/// distinguishing owner mismatch from structural or cryptographic errors.
pub fn verify_owner_rider_dm_envelope_classified(
    payload: &[u8],
    expected_target_sub_agent_id: &str,
    author_agent_hex: &str,
    local_owner_user_hex: &str,
    seen_at_secs: u64,
) -> std::result::Result<VerifiedOwnerRiderDm, OwnerRiderDmVerifyError> {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;

    let (env, body_b64) =
        decode_owner_rider_dm_envelope(payload).map_err(OwnerRiderDmVerifyError::Invalid)?;
    if !env
        .target_sub_agent_id
        .eq_ignore_ascii_case(expected_target_sub_agent_id)
    {
        return Err(OwnerRiderDmVerifyError::Invalid(
            "owner-rider DM target_sub_agent_id mismatch".to_string(),
        ));
    }
    let cert_bytes = BASE64.decode(&env.owner_provenance.cert_b64).map_err(|_| {
        OwnerRiderDmVerifyError::Invalid("owner_provenance cert_b64 is invalid base64".to_string())
    })?;
    let cert = crate::identity::AgentCertificate::from_storage_bytes(&cert_bytes).map_err(|e| {
        OwnerRiderDmVerifyError::Invalid(format!("owner_provenance cert decode failed: {e}"))
    })?;
    cert.verify().map_err(|e| {
        OwnerRiderDmVerifyError::Invalid(format!("owner_provenance cert verification failed: {e}"))
    })?;
    // `AgentCertificate::verify()` is signature-only; enforce expiry against ingest wall clock.
    if cert.is_expired(seen_at_secs) {
        return Err(OwnerRiderDmVerifyError::Invalid(
            "owner_provenance cert is expired".to_string(),
        ));
    }
    let cert_agent_hex = cert
        .agent_id()
        .map(|id| hex::encode(id.as_bytes()))
        .map_err(|e| {
            OwnerRiderDmVerifyError::Invalid(format!("owner_provenance cert agent_id failed: {e}"))
        })?;
    if !cert_agent_hex.eq_ignore_ascii_case(author_agent_hex) {
        return Err(OwnerRiderDmVerifyError::Invalid(
            "owner_provenance cert agent does not match DM author_agent".to_string(),
        ));
    }
    if !env
        .owner_provenance
        .daemon_agent_id
        .eq_ignore_ascii_case(author_agent_hex)
    {
        return Err(OwnerRiderDmVerifyError::Invalid(
            "owner_provenance daemon_agent_id does not match DM author_agent".to_string(),
        ));
    }
    let cert_user_hex = cert
        .user_id()
        .map(|id| hex::encode(id.as_bytes()))
        .map_err(|e| {
            OwnerRiderDmVerifyError::Invalid(format!("owner_provenance cert user_id failed: {e}"))
        })?;
    if !cert_user_hex.eq_ignore_ascii_case(&env.owner_provenance.owner_user_id) {
        return Err(OwnerRiderDmVerifyError::Invalid(
            "owner_provenance owner_user_id does not match cert user_id".to_string(),
        ));
    }
    if !cert_user_hex.eq_ignore_ascii_case(local_owner_user_hex) {
        return Err(OwnerRiderDmVerifyError::OwnerMismatch);
    }
    Ok(VerifiedOwnerRiderDm {
        target_sub_agent_id: env.target_sub_agent_id,
        body_b64,
        owner_user_id: cert_user_hex,
        daemon_agent_id: cert_agent_hex,
        same_owner: true,
        sent_at_ms: env.sent_at_ms,
    })
}

/// Verify an owner->rider DM envelope against the authenticated DM `author_agent`,
/// the receiving daemon's `local_owner_user_hex`, `expected_target_sub_agent_id`, and `seen_at_secs`.
pub fn verify_owner_rider_dm_envelope(
    payload: &[u8],
    expected_target_sub_agent_id: &str,
    author_agent_hex: &str,
    local_owner_user_hex: &str,
    seen_at_secs: u64,
) -> std::result::Result<VerifiedOwnerRiderDm, String> {
    verify_owner_rider_dm_envelope_classified(
        payload,
        expected_target_sub_agent_id,
        author_agent_hex,
        local_owner_user_hex,
        seen_at_secs,
    )
    .map_err(|e| e.to_string())
}

/// Backoff schedule between send attempts.
#[derive(Debug, Clone, Copy)]
pub enum BackoffPolicy {
    /// Constant delay between retries (diagnostic use).
    Fixed(Duration),
    /// Double the per-attempt timeout each retry: 10 s, 20 s, 40 s, ...
    /// `factor` controls the multiplier.
    ExponentialFromTimeout { factor: u32 },
}

impl BackoffPolicy {
    /// Compute the delay before the `attempt_idx`-th retry (0-indexed —
    /// attempt_idx=0 is the first retry, attempt_idx=1 is the second).
    #[must_use]
    pub fn delay(&self, base_timeout: Duration, attempt_idx: u8) -> Duration {
        match self {
            Self::Fixed(d) => *d,
            Self::ExponentialFromTimeout { factor } => {
                let mut delay = base_timeout;
                for _ in 0..attempt_idx {
                    delay = delay.saturating_mul(*factor);
                }
                delay
            }
        }
    }
}

// ─── Topic derivation ─────────────────────────────────────────────────────

/// The gossip topic on which `agent_id` receives DM envelopes + ACKs.
///
/// Derivation is a domain-separated BLAKE3 hash of the agent id:
/// `blake3(b"x0x/dm/v1/inbox/" || agent_id.as_bytes())`.
#[must_use]
pub fn dm_inbox_topic(agent_id: &AgentId) -> TopicId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DM_INBOX_TOPIC_PREFIX);
    hasher.update(agent_id.as_bytes());
    TopicId::new(hasher.finalize().into())
}

// ─── Dedupe key and recent-delivery cache ──────────────────────────────────

/// Dedupe key: uniquely identifies a logical DM across retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DedupeKey {
    pub sender_agent_id: [u8; 32],
    pub request_id: [u8; 16],
}

impl DedupeKey {
    #[must_use]
    pub fn new(sender_agent_id: [u8; 32], request_id: [u8; 16]) -> Self {
        Self {
            sender_agent_id,
            request_id,
        }
    }
}

/// Bounded, TTL-aware dedupe cache.
///
/// Receivers consult this on every inbound envelope. A cache hit short-
/// circuits all expensive work (signature, decrypt, policy, handler);
/// the sender is re-ACKed with the cached outcome so retries terminate.
pub struct RecentDeliveryCache {
    inner: Mutex<RecentDeliveryCacheInner>,
}

struct RecentDeliveryCacheInner {
    /// Insertion-ordered LRU (VecDeque + HashMap combo — good enough at
    /// this size; no external crate needed).
    order: VecDeque<DedupeKey>,
    entries: HashMap<DedupeKey, CachedOutcome>,
    ttl: Duration,
    max_size: usize,
    /// Per-logical-message serialization used by v2 so concurrent primary
    /// inbox and legacy-bus copies cannot observe a provisional success.
    delivery_locks: HashMap<DedupeKey, Arc<tokio::sync::Mutex<()>>>,
    delivery_lock_order: VecDeque<DedupeKey>,
}

/// Exact authenticated application binding for one completed durable request.
///
/// Sender and request id are carried by [`DedupeKey`]; the recipient is scoped
/// by the per-inbox cache. This digest binds every remaining application-level
/// input which must be identical before a durable completion may be replayed,
/// so a replay carrying the same `(sender, request_id)` but different accepted
/// bytes is detected instead of being re-ACKed as the original.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmDurableBindingDigest([u8; 32]);

impl DmDurableBindingDigest {
    /// Bind the negotiated protocol and the exact decrypted application bytes
    /// into one domain-separated digest.
    #[must_use]
    pub fn accepted(protocol_version: u16, application_payload: &[u8]) -> Self {
        let semantics_version = if protocol_version >= DM_PROTOCOL_V3_KDF {
            ack_semantics(protocol_version)
        } else {
            protocol_version
        };
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"x0x-dm-durable-accepted-binding-v1");
        hasher.update(&semantics_version.to_be_bytes());
        let payload_len = u64::try_from(application_payload.len()).unwrap_or(u64::MAX);
        hasher.update(&payload_len.to_be_bytes());
        hasher.update(application_payload);
        Self(*hasher.finalize().as_bytes())
    }

    pub(crate) const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A cached per-DM outcome.
#[derive(Debug, Clone)]
pub struct CachedOutcome {
    pub outcome: DmAckOutcome,
    /// Semantics under which the outcome completed. This is metadata, not
    /// part of the logical dedupe key: changing protocol versions must never
    /// make one request dispatch twice.
    pub protocol_version: u16,
    /// Exact accepted application binding for durable completions. Legacy and
    /// policy-rejection entries do not have one.
    pub durable_binding: Option<DmDurableBindingDigest>,
    pub first_seen: Instant,
    /// The sender has no use for an ACK of this delivery, so a replay is
    /// dropped without one.
    pub ack_unused: bool,
}

/// Failure to durably publish a completed v2 outcome into the replay cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurableCacheError {
    /// The cache mutex was poisoned; callers must withhold the ACK.
    Poisoned,
    /// A completion already exists for this logical request.
    AlreadyCompleted,
}

impl RecentDeliveryCache {
    /// Construct with the recommended defaults (630 s TTL, 10 000 entries).
    ///
    /// The TTL MUST cover the full exact-replay window: an envelope stays
    /// valid for `MAX_ENVELOPE_LIFETIME_MS` (600 s) plus up to
    /// `CLOCK_SKEW_TOLERANCE_MS` (30 s) of accepted sender-ahead skew, and
    /// the dedupe entry is the ONLY thing absorbing an identical
    /// re-delivery while the timestamp window still passes (a shorter TTL
    /// re-opens a replay hole in the 300–600 s band, issue #213 review F1).
    ///
    /// Capacity implication: entries now live ~2.1× longer, so the 10 000-
    /// entry cap holds proportionally more live traffic — bounded at roughly
    /// a few MiB even with worst-case `RejectedByPolicy` reason strings,
    /// which is acceptable for the replay-safety invariant.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(
            Duration::from_millis(MAX_ENVELOPE_LIFETIME_MS + CLOCK_SKEW_TOLERANCE_MS),
            10_000,
        )
    }

    /// Custom cache bounds.
    #[must_use]
    pub fn new(ttl: Duration, max_size: usize) -> Self {
        Self {
            inner: Mutex::new(RecentDeliveryCacheInner {
                order: VecDeque::new(),
                entries: HashMap::new(),
                ttl,
                max_size,
                delivery_locks: HashMap::new(),
                delivery_lock_order: VecDeque::new(),
            }),
        }
    }

    /// Look up a key. Returns `Some(CachedOutcome)` on a non-expired hit,
    /// `None` on miss or expired entry.
    pub fn lookup(&self, key: &DedupeKey) -> Option<CachedOutcome> {
        let Ok(mut inner) = self.inner.lock() else {
            return None;
        };
        let now = Instant::now();
        let entry = inner.entries.get(key)?.clone();
        if now.duration_since(entry.first_seen) > inner.ttl {
            // Expired — evict.
            inner.entries.remove(key);
            if let Some(pos) = inner.order.iter().position(|k| k == key) {
                inner.order.remove(pos);
            }
            return None;
        }
        Some(entry)
    }

    /// Insert an outcome, returning `true` iff this call was the one that
    /// inserted the key (i.e. it *claimed* the dedupe slot). If the key is
    /// already present, the existing `first_seen` is preserved (so TTL doesn't
    /// restart on re-delivery) and `false` is returned.
    ///
    /// The boolean makes this usable as an atomic claim: a caller can insert a
    /// placeholder outcome and only proceed with delivery when it observes the
    /// `true` return, so two tasks racing the same envelope (e.g. the primary
    /// per-recipient inbox and the legacy bus delivering the same DM) cannot
    /// both deliver it to the application. On lock poisoning we return `true`
    /// (proceed) so a poisoned cache degrades to possible double-delivery
    /// rather than silent message loss.
    pub fn insert(&self, key: DedupeKey, outcome: DmAckOutcome) -> bool {
        self.insert_for_protocol(key, outcome, DM_PROTOCOL_V1)
    }

    /// Insert an outcome and record which protocol semantics produced it.
    pub fn insert_for_protocol(
        &self,
        key: DedupeKey,
        outcome: DmAckOutcome,
        protocol_version: u16,
    ) -> bool {
        self.insert_entry(key, outcome, protocol_version, false)
    }

    /// [`Self::insert_for_protocol`] that also records whether a replay may
    /// go unanswered ([`CachedOutcome::ack_unused`]).
    pub(crate) fn insert_entry(
        &self,
        key: DedupeKey,
        outcome: DmAckOutcome,
        protocol_version: u16,
        ack_unused: bool,
    ) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return true;
        };
        if inner.entries.contains_key(&key) {
            return false;
        }
        inner.entries.insert(
            key,
            CachedOutcome {
                outcome,
                protocol_version,
                durable_binding: None,
                first_seen: Instant::now(),
                ack_unused,
            },
        );
        inner.order.push_back(key);

        // LRU trim.
        while inner.entries.len() > inner.max_size {
            let Some(oldest) = inner.order.pop_front() else {
                break;
            };
            inner.entries.remove(&oldest);
        }
        true
    }

    /// Publish a completed durable delivery into the replay cache.
    ///
    /// Unlike the legacy insertion path, mutex poisoning and a competing
    /// completion are explicit failures. The receiver must withhold its ACK
    /// unless this succeeds, so it can never acknowledge a completion that
    /// was not made replay-safe.
    pub fn complete_durable(
        &self,
        key: DedupeKey,
        outcome: DmAckOutcome,
        protocol_version: u16,
        durable_binding: DmDurableBindingDigest,
    ) -> std::result::Result<(), DurableCacheError> {
        let mut inner = self.inner.lock().map_err(|_| DurableCacheError::Poisoned)?;
        if inner.entries.contains_key(&key) {
            return Err(DurableCacheError::AlreadyCompleted);
        }
        inner.entries.insert(
            key,
            CachedOutcome {
                outcome,
                protocol_version,
                durable_binding: Some(durable_binding),
                first_seen: Instant::now(),
                ack_unused: false,
            },
        );
        inner.order.push_back(key);
        while inner.entries.len() > inner.max_size {
            let Some(oldest) = inner.order.pop_front() else {
                break;
            };
            inner.entries.remove(&oldest);
        }
        Ok(())
    }

    /// Upgrade a `queued_pending_approval` (or absent) replay-cache slot to a
    /// completed durable `Accepted` binding after the queued request commits.
    pub fn promote_queued_durable_accepted(
        &self,
        key: DedupeKey,
        protocol_version: u16,
        durable_binding: DmDurableBindingDigest,
    ) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if let Some(existing) = inner.entries.get_mut(&key) {
            if matches!(
                &existing.outcome,
                DmAckOutcome::RejectedByPolicy { reason }
                    if reason == crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL
            ) {
                existing.outcome = DmAckOutcome::Accepted;
                existing.protocol_version = protocol_version;
                existing.durable_binding = Some(durable_binding);
            }
            return;
        }
        inner.entries.insert(
            key,
            CachedOutcome {
                outcome: DmAckOutcome::Accepted,
                protocol_version,
                durable_binding: Some(durable_binding),
                first_seen: Instant::now(),
                ack_unused: false,
            },
        );
        inner.order.push_back(key);
        while inner.entries.len() > inner.max_size {
            let Some(oldest) = inner.order.pop_front() else {
                break;
            };
            inner.entries.remove(&oldest);
        }
    }

    /// Return the shared per-logical-request lock used by the durable v2
    /// pipeline (ADR 0030 §1, first ordering step). Locks are bounded by the
    /// same capacity as cached outcomes.
    ///
    /// Returns `None` when every slot has a live owner or waiter: the caller
    /// must then withhold its ACK rather than proceed unserialized, because
    /// evicting an in-flight lock would permit duplicate durable dispatch.
    pub fn delivery_lock(&self, key: DedupeKey) -> Option<Arc<tokio::sync::Mutex<()>>> {
        let Ok(mut inner) = self.inner.lock() else {
            return None;
        };
        if let Some(lock) = inner.delivery_locks.get(&key) {
            return Some(Arc::clone(lock));
        }
        while inner.delivery_locks.len() >= inner.max_size {
            let removable = inner.delivery_lock_order.iter().position(|candidate| {
                inner
                    .delivery_locks
                    .get(candidate)
                    .is_some_and(|lock| Arc::strong_count(lock) == 1)
            });
            // `None` here means every slot has a live owner or waiter. Fail
            // closed: evicting an in-flight lock would let a second copy of
            // the same envelope dispatch concurrently.
            let position = removable?;
            if let Some(oldest_idle) = inner.delivery_lock_order.remove(position) {
                inner.delivery_locks.remove(&oldest_idle);
            }
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        inner.delivery_locks.insert(key, Arc::clone(&lock));
        inner.delivery_lock_order.push_back(key);
        Some(lock)
    }

    /// Current cache size (diagnostic).
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .map(|g| g.entries.len())
            .unwrap_or_default()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ─── Timestamp window validation ───────────────────────────────────────────

/// Validate an envelope's timestamp fields against `now_unix_ms`.
///
/// Per design doc:
/// 1. `created_at_unix_ms <= now + CLOCK_SKEW_TOLERANCE_MS` (reject
///    far-future envelopes beyond 30s skew)
/// 2. `now < expires_at_unix_ms`
/// 3. `expires_at_unix_ms <= created_at_unix_ms + MAX_ENVELOPE_LIFETIME_MS`
pub fn validate_timestamp_window(
    created_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    now_unix_ms: u64,
) -> std::result::Result<(), TimestampValidationError> {
    if created_at_unix_ms > now_unix_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS) {
        return Err(TimestampValidationError::FromFuture);
    }
    if now_unix_ms >= expires_at_unix_ms {
        return Err(TimestampValidationError::Expired);
    }
    if expires_at_unix_ms > created_at_unix_ms.saturating_add(MAX_ENVELOPE_LIFETIME_MS) {
        return Err(TimestampValidationError::LifetimeExceedsMax);
    }
    Ok(())
}

/// Non-panicking variants of timestamp-window failures (for logging).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampValidationError {
    /// `created_at` is beyond the allowed skew tolerance ahead of now.
    FromFuture,
    /// `now >= expires_at`.
    Expired,
    /// `expires_at - created_at` exceeds the protocol cap.
    LifetimeExceedsMax,
}

impl std::fmt::Display for TimestampValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FromFuture => write!(f, "envelope created_at is too far in the future"),
            Self::Expired => write!(f, "envelope has expired"),
            Self::LifetimeExceedsMax => write!(
                f,
                "envelope lifetime exceeds protocol max ({} ms)",
                MAX_ENVELOPE_LIFETIME_MS
            ),
        }
    }
}

// ─── Crypto helpers ────────────────────────────────────────────────────────

/// Build the domain-separated bytes that the sender signs.
///
/// Format: `DM_SIGN_DOMAIN || protocol_version.to_be_bytes() || request_id
/// || sender_agent_id || sender_machine_id || recipient_agent_id
/// || created_at_unix_ms.to_be_bytes() || expires_at_unix_ms.to_be_bytes()
/// || postcard(body)`.
#[allow(clippy::too_many_arguments)]
fn build_signed_bytes(
    protocol_version: u16,
    request_id: &[u8; 16],
    sender_agent_id: &[u8; 32],
    sender_machine_id: &[u8; 32],
    recipient_agent_id: &[u8; 32],
    created_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    body: &DmBody,
) -> Result<Vec<u8>> {
    let body_bytes = postcard::to_stdvec(body)
        .map_err(|e| IdentityError::Serialization(format!("DM body postcard: {e}")))?;
    let mut out =
        Vec::with_capacity(DM_SIGN_DOMAIN.len() + 2 + 16 + 32 * 3 + 8 * 2 + body_bytes.len());
    out.extend_from_slice(DM_SIGN_DOMAIN);
    out.extend_from_slice(&protocol_version.to_be_bytes());
    out.extend_from_slice(request_id);
    out.extend_from_slice(sender_agent_id);
    out.extend_from_slice(sender_machine_id);
    out.extend_from_slice(recipient_agent_id);
    out.extend_from_slice(&created_at_unix_ms.to_be_bytes());
    out.extend_from_slice(&expires_at_unix_ms.to_be_bytes());
    out.extend_from_slice(&body_bytes);
    Ok(out)
}

/// Build the AEAD associated-data for a `DmPayload`. Binds ciphertext to
/// envelope metadata.
fn build_aead_aad(
    request_id: &[u8; 16],
    sender_agent_id: &[u8; 32],
    recipient_agent_id: &[u8; 32],
    created_at_unix_ms: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DM_AEAD_DOMAIN.len() + 16 + 32 * 2 + 8);
    aad.extend_from_slice(DM_AEAD_DOMAIN);
    aad.extend_from_slice(request_id);
    aad.extend_from_slice(sender_agent_id);
    aad.extend_from_slice(recipient_agent_id);
    aad.extend_from_slice(&created_at_unix_ms.to_be_bytes());
    aad
}

fn build_aead_aad_v3(
    protocol_version: u16,
    request_id: &[u8; 16],
    sender_agent_id: &[u8; 32],
    sender_machine_id: &[u8; 32],
    recipient_agent_id: &[u8; 32],
    created_at_unix_ms: u64,
    expires_at_unix_ms: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DM_AEAD_DOMAIN_V3.len() + 2 + 16 + 32 * 3 + 8 * 2);
    aad.extend_from_slice(DM_AEAD_DOMAIN_V3);
    aad.extend_from_slice(&protocol_version.to_be_bytes());
    aad.extend_from_slice(request_id);
    aad.extend_from_slice(sender_agent_id);
    aad.extend_from_slice(sender_machine_id);
    aad.extend_from_slice(recipient_agent_id);
    aad.extend_from_slice(&created_at_unix_ms.to_be_bytes());
    aad.extend_from_slice(&expires_at_unix_ms.to_be_bytes());
    aad
}

/// Envelope context bound into the DM v3 HKDF-SHA3-256 AEAD key schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmKeyContext {
    /// Wire DM protocol version.
    pub protocol_version: u16,
    /// Sender agent identifier.
    pub sender_agent_id: [u8; 32],
    /// Sender machine identifier.
    pub sender_machine_id: [u8; 32],
    /// Recipient agent identifier.
    pub recipient_agent_id: [u8; 32],
    /// Logical request identifier.
    pub request_id: [u8; 16],
}

impl DmKeyContext {
    /// Extract key-derivation context from a DM envelope header.
    #[must_use]
    pub fn from_envelope(envelope: &DmEnvelope) -> Self {
        Self {
            protocol_version: envelope.protocol_version,
            sender_agent_id: envelope.sender_agent_id,
            sender_machine_id: envelope.sender_machine_id,
            recipient_agent_id: envelope.recipient_agent_id,
            request_id: envelope.request_id,
        }
    }
}

pub(crate) fn derive_dm_v3_aead_key(
    ctx: &DmKeyContext,
    kem_shared_secret: &[u8],
    kem_ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let ct_len = u32::try_from(kem_ciphertext.len()).map_err(|_| {
        IdentityError::Serialization(format!(
            "DM v3 KEM ciphertext length exceeds u32: {}",
            kem_ciphertext.len()
        ))
    })?;
    let mut transcript = Vec::with_capacity(
        DM_V3_KDF_INFO_PREFIX.len() + 2 + 32 * 3 + 16 + 4 + kem_ciphertext.len(),
    );
    transcript.extend_from_slice(DM_V3_KDF_INFO_PREFIX);
    transcript.extend_from_slice(&ctx.protocol_version.to_be_bytes());
    transcript.extend_from_slice(&ctx.sender_agent_id);
    transcript.extend_from_slice(&ctx.sender_machine_id);
    transcript.extend_from_slice(&ctx.recipient_agent_id);
    transcript.extend_from_slice(&ctx.request_id);
    transcript.extend_from_slice(&ct_len.to_be_bytes());
    transcript.extend_from_slice(kem_ciphertext);

    let derived = Zeroizing::new(
        KdfAlgorithm::HkdfSha3_256
            .derive(kem_shared_secret, Some(DM_V3_KDF_SALT), &transcript, 32)
            .map_err(|e| IdentityError::Serialization(format!("DM v3 KDF derive: {e}")))?,
    );
    if derived.len() != 32 {
        return Err(IdentityError::Serialization(format!(
            "DM v3 KDF returned {} bytes, expected 32",
            derived.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(derived.as_slice());
    Ok(key)
}

/// Validate that cached recipient KEM public-key bytes decode under the
/// active [`KEM_VARIANT`].
///
/// Senders call this before committing to the gossip-inbox path so a
/// stale/corrupt capability entry surfaces as the retryable
/// [`DmError::RecipientKeyInvalid`] instead of an opaque
/// [`DmError::EnvelopeConstruction`] deep inside envelope building (issue
/// #188). Cheap: a length/format check only, no crypto.
pub fn validate_recipient_kem_key(
    recipient_kem_pubkey_bytes: &[u8],
) -> std::result::Result<(), String> {
    MlKemPublicKey::from_bytes(KEM_VARIANT, recipient_kem_pubkey_bytes)
        .map(|_| ())
        .map_err(|e| format!("recipient KEM pubkey decode: {e}"))
}

/// Encrypt an inner `DmPlaintext` into a `DmPayload` using the recipient's
/// ML-KEM-768 public key.
#[derive(Serialize)]
struct DmPlaintextRef<'a> {
    request_id: [u8; 16],
    payload: &'a [u8],
    content_type: Option<&'a str>,
}

fn encrypt_payload_bytes(
    recipient_kem_pubkey_bytes: &[u8],
    plaintext_bytes: &[u8],
    aad: &[u8],
) -> Result<DmPayload> {
    let pk = MlKemPublicKey::from_bytes(KEM_VARIANT, recipient_kem_pubkey_bytes)
        .map_err(|e| IdentityError::Serialization(format!("recipient KEM pubkey decode: {e}")))?;
    let kem = MlKem::new(KEM_VARIANT);
    let (shared, kem_ct) = kem
        .encapsulate(&pk)
        .map_err(|e| IdentityError::Serialization(format!("KEM encap: {e}")))?;

    use rand::RngCore;
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);

    let cipher = ChaCha20Poly1305::new_from_slice(shared.as_bytes())
        .map_err(|e| IdentityError::Serialization(format!("AEAD init (encrypt): {e}")))?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext_bytes,
                aad,
            },
        )
        .map_err(|e| IdentityError::Serialization(format!("AEAD encrypt: {e}")))?;

    Ok(DmPayload {
        kem_ciphertext: kem_ct.to_bytes(),
        body_nonce: nonce,
        body_ciphertext: ct,
    })
}

fn encrypt_payload_bytes_v(
    ctx: &DmKeyContext,
    recipient_kem_pubkey_bytes: &[u8],
    plaintext_bytes: &[u8],
    aad: &[u8],
) -> Result<DmPayload> {
    match ctx.protocol_version {
        DM_PROTOCOL_V1 | DM_PROTOCOL_DURABLE_ACK => {
            encrypt_payload_bytes(recipient_kem_pubkey_bytes, plaintext_bytes, aad)
        }
        DM_PROTOCOL_V3_KDF => {
            let pk = MlKemPublicKey::from_bytes(KEM_VARIANT, recipient_kem_pubkey_bytes).map_err(
                |e| IdentityError::Serialization(format!("recipient KEM pubkey decode: {e}")),
            )?;
            let kem = MlKem::new(KEM_VARIANT);
            let (shared, kem_ct) = kem
                .encapsulate(&pk)
                .map_err(|e| IdentityError::Serialization(format!("KEM encap: {e}")))?;
            let kem_ct_bytes = kem_ct.to_bytes();
            let aead_key = derive_dm_v3_aead_key(ctx, shared.as_bytes(), &kem_ct_bytes)?;

            use rand::RngCore;
            let mut nonce = [0u8; 12];
            rand::thread_rng().fill_bytes(&mut nonce);

            let cipher = ChaCha20Poly1305::new_from_slice(aead_key.as_ref())
                .map_err(|e| IdentityError::Serialization(format!("AEAD init (encrypt): {e}")))?;
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: plaintext_bytes,
                        aad,
                    },
                )
                .map_err(|e| IdentityError::Serialization(format!("AEAD encrypt: {e}")))?;

            Ok(DmPayload {
                kem_ciphertext: kem_ct_bytes,
                body_nonce: nonce,
                body_ciphertext: ct,
            })
        }
        other => Err(IdentityError::Serialization(format!(
            "unsupported DM protocol version {other}"
        ))),
    }
}

pub fn encrypt_payload(
    recipient_kem_pubkey_bytes: &[u8],
    plaintext: &DmPlaintext,
    aad: &[u8],
) -> Result<DmPayload> {
    let plaintext_bytes = postcard::to_stdvec(plaintext)
        .map_err(|e| IdentityError::Serialization(format!("DM plaintext postcard: {e}")))?;
    encrypt_payload_bytes(recipient_kem_pubkey_bytes, &plaintext_bytes, aad)
}

/// Encrypt a `DmPlaintext` using the key schedule for `ctx.protocol_version`.
pub fn encrypt_payload_v(
    ctx: &DmKeyContext,
    recipient_kem_pubkey_bytes: &[u8],
    plaintext: &DmPlaintext,
    aad: &[u8],
) -> Result<DmPayload> {
    let plaintext_bytes = postcard::to_stdvec(plaintext)
        .map_err(|e| IdentityError::Serialization(format!("DM plaintext postcard: {e}")))?;
    encrypt_payload_bytes_v(ctx, recipient_kem_pubkey_bytes, &plaintext_bytes, aad)
}

/// Decrypt a `DmPayload` using the receiver's ML-KEM-768 secret key.
pub fn decrypt_payload(
    receiver_kem_keypair: &AgentKemKeypair,
    payload: &DmPayload,
    aad: &[u8],
) -> Result<DmPlaintext> {
    let shared = receiver_kem_keypair.decapsulate(&payload.kem_ciphertext)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&shared)
        .map_err(|e| IdentityError::Serialization(format!("AEAD init (decrypt): {e}")))?;
    let plaintext_bytes = cipher
        .decrypt(
            Nonce::from_slice(&payload.body_nonce),
            Payload {
                msg: &payload.body_ciphertext,
                aad,
            },
        )
        .map_err(|e| IdentityError::Serialization(format!("AEAD decrypt: {e}")))?;

    let plaintext: DmPlaintext = postcard::from_bytes(&plaintext_bytes)
        .map_err(|e| IdentityError::Serialization(format!("DM plaintext postcard decode: {e}")))?;
    Ok(plaintext)
}

/// Decrypt a `DmEnvelope`'s payload using the key schedule and AAD for its
/// `protocol_version`.
pub fn decrypt_envelope_payload(
    receiver_kem_keypair: &AgentKemKeypair,
    envelope: &DmEnvelope,
) -> Result<DmPlaintext> {
    let DmBody::Payload(payload) = &envelope.body else {
        return Err(IdentityError::Serialization(
            "DM envelope body is not a payload".to_string(),
        ));
    };
    let aad = envelope.aead_aad();
    match envelope.protocol_version {
        DM_PROTOCOL_V1 | DM_PROTOCOL_DURABLE_ACK => {
            decrypt_payload(receiver_kem_keypair, payload, &aad)
        }
        DM_PROTOCOL_V3_KDF => {
            let shared = Zeroizing::new(receiver_kem_keypair.decapsulate(&payload.kem_ciphertext)?);
            let ctx = DmKeyContext::from_envelope(envelope);
            let aead_key = derive_dm_v3_aead_key(&ctx, shared.as_ref(), &payload.kem_ciphertext)?;
            let cipher = ChaCha20Poly1305::new_from_slice(aead_key.as_ref())
                .map_err(|e| IdentityError::Serialization(format!("AEAD init (decrypt): {e}")))?;
            let plaintext_bytes = cipher
                .decrypt(
                    Nonce::from_slice(&payload.body_nonce),
                    Payload {
                        msg: &payload.body_ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|e| IdentityError::Serialization(format!("AEAD decrypt: {e}")))?;
            let plaintext: DmPlaintext = postcard::from_bytes(&plaintext_bytes).map_err(|e| {
                IdentityError::Serialization(format!("DM plaintext postcard decode: {e}"))
            })?;
            Ok(plaintext)
        }
        other => Err(IdentityError::Serialization(format!(
            "unsupported DM protocol version {other}"
        ))),
    }
}

// ─── Envelope helpers ──────────────────────────────────────────────────────

impl DmEnvelope {
    /// Domain-separated bytes to sign. Only depends on the fields covered
    /// by the signature — `signature` itself is excluded.
    pub fn signed_bytes(&self) -> Result<Vec<u8>> {
        build_signed_bytes(
            self.protocol_version,
            &self.request_id,
            &self.sender_agent_id,
            &self.sender_machine_id,
            &self.recipient_agent_id,
            self.created_at_unix_ms,
            self.expires_at_unix_ms,
            &self.body,
        )
    }

    /// AAD used for the inner-payload AEAD. Only meaningful for
    /// `DmBody::Payload`; callers may still build it ahead of time for
    /// general use.
    #[must_use]
    pub fn aead_aad(&self) -> Vec<u8> {
        if self.protocol_version >= DM_PROTOCOL_V3_KDF {
            build_aead_aad_v3(
                self.protocol_version,
                &self.request_id,
                &self.sender_agent_id,
                &self.sender_machine_id,
                &self.recipient_agent_id,
                self.created_at_unix_ms,
                self.expires_at_unix_ms,
            )
        } else {
            build_aead_aad(
                &self.request_id,
                &self.sender_agent_id,
                &self.recipient_agent_id,
                self.created_at_unix_ms,
            )
        }
    }

    /// Serialize envelope with postcard for over-the-wire transport.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>> {
        postcard::to_stdvec(self)
            .map_err(|e| IdentityError::Serialization(format!("DM envelope postcard: {e}")))
    }

    /// Deserialize envelope from the wire. Enforces the envelope-size cap.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(IdentityError::Serialization(format!(
                "DM envelope exceeds MAX_ENVELOPE_BYTES ({} > {})",
                bytes.len(),
                MAX_ENVELOPE_BYTES
            )));
        }
        postcard::from_bytes(bytes).map_err(|e| {
            // #1604: an unknown body or ACK-outcome variant is counted and
            // logged, not dropped silently.
            match crate::wire_compat::dm_envelope_unknown_variant(bytes) {
                Some(unknown) => IdentityError::Serialization(format!("DM envelope: {unknown}")),
                None => IdentityError::Serialization(format!("DM envelope decode: {e}")),
            }
        })
    }

    /// Speculatively decode a wire `DmEnvelope` without logging or counting
    /// unknown variants in `wire_compat`.
    ///
    /// Use when probing raw-QUIC or unframed payloads that may legitimately be
    /// non-envelope traffic (e.g. group/Leaf/exec/plain frames) so ordinary
    /// traffic never emits spurious `wire_compat` upgrade warnings.
    pub fn from_wire_bytes_quiet(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(IdentityError::Serialization(format!(
                "DM envelope exceeds MAX_ENVELOPE_BYTES ({} > {})",
                bytes.len(),
                MAX_ENVELOPE_BYTES
            )));
        }
        postcard::from_bytes(bytes)
            .map_err(|e| IdentityError::Serialization(format!("DM envelope decode: {e}")))
    }

    /// Dedupe key for this envelope.
    #[must_use]
    pub fn dedupe_key(&self) -> DedupeKey {
        DedupeKey::new(self.sender_agent_id, self.request_id)
    }

    /// Verify the origin-machine attestation (issue #213).
    ///
    /// - `Ok(None)` — no attestation (legacy pre-#213 peer): the caller
    ///   falls back to the #184 retained-binding check.
    /// - `Ok(Some(machine))` — fresh machine-key proof for this DM;
    ///   supersedes any retained binding.
    /// - `Err(_)` — present but invalid: hard drop, never fall back.
    ///
    /// Freshness is inherited from the envelope's timestamp-window check
    /// (the attestation mirrors `created_at`/`expires_at` exactly), so the
    /// caller MUST run `validate_timestamp_window` first — the inbox
    /// pipeline already does.
    pub fn verify_origin_attestation(
        &self,
    ) -> std::result::Result<Option<MachineId>, OriginAttestationError> {
        self.origin_attestation
            .as_ref()
            .map(|attestation| attestation.verify(self))
            .transpose()
    }
}

// ─── Envelope builder ──────────────────────────────────────────────────────

/// Sender-side helper that bundles the sequence of crypto operations for
/// constructing a fresh `DmEnvelope::Payload` — KEM encapsulation, AEAD
/// encryption, domain-separated signing.
///
/// Typed helpers that accept the required-at-call-site bytes. Integration
/// with `Agent` identity types is done by callers.
pub struct EnvelopeBuilder;

impl EnvelopeBuilder {
    /// Build an unsigned `DmBody::Payload` variant given the recipient's
    /// KEM public key and the user's plaintext payload.
    ///
    /// `created_at_unix_ms` binds the AEAD AD; the caller must pass the
    /// same value into the envelope's metadata.
    pub fn build_payload_body(
        request_id: &[u8; 16],
        sender_agent_id: &[u8; 32],
        recipient_agent_id: &[u8; 32],
        created_at_unix_ms: u64,
        payload: Vec<u8>,
        content_type: Option<String>,
        recipient_kem_pubkey_bytes: &[u8],
    ) -> Result<DmBody> {
        Self::build_payload_body_ref(
            request_id,
            sender_agent_id,
            recipient_agent_id,
            created_at_unix_ms,
            &payload,
            content_type.as_deref(),
            recipient_kem_pubkey_bytes,
        )
    }

    pub(crate) fn build_payload_body_ref(
        request_id: &[u8; 16],
        sender_agent_id: &[u8; 32],
        recipient_agent_id: &[u8; 32],
        created_at_unix_ms: u64,
        payload: &[u8],
        content_type: Option<&str>,
        recipient_kem_pubkey_bytes: &[u8],
    ) -> Result<DmBody> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(IdentityError::Serialization(format!(
                "DM payload exceeds MAX_PAYLOAD_BYTES ({} > {})",
                payload.len(),
                MAX_PAYLOAD_BYTES
            )));
        }
        let plaintext = DmPlaintextRef {
            request_id: *request_id,
            payload,
            content_type,
        };
        let plaintext_bytes = postcard::to_stdvec(&plaintext)
            .map_err(|e| IdentityError::Serialization(format!("DM plaintext postcard: {e}")))?;
        let aad = build_aead_aad(
            request_id,
            sender_agent_id,
            recipient_agent_id,
            created_at_unix_ms,
        );
        let ciphertext = encrypt_payload_bytes(recipient_kem_pubkey_bytes, &plaintext_bytes, &aad)?;
        Ok(DmBody::Payload(ciphertext))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_payload_body_versioned_ref(
        protocol_version: u16,
        request_id: &[u8; 16],
        sender_agent_id: &[u8; 32],
        sender_machine_id: &[u8; 32],
        recipient_agent_id: &[u8; 32],
        created_at_unix_ms: u64,
        expires_at_unix_ms: u64,
        payload: &[u8],
        content_type: Option<&str>,
        recipient_kem_pubkey_bytes: &[u8],
    ) -> Result<DmBody> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(IdentityError::Serialization(format!(
                "DM payload exceeds MAX_PAYLOAD_BYTES ({} > {})",
                payload.len(),
                MAX_PAYLOAD_BYTES
            )));
        }
        let plaintext = DmPlaintextRef {
            request_id: *request_id,
            payload,
            content_type,
        };
        let plaintext_bytes = postcard::to_stdvec(&plaintext)
            .map_err(|e| IdentityError::Serialization(format!("DM plaintext postcard: {e}")))?;
        let aad = if protocol_version >= DM_PROTOCOL_V3_KDF {
            build_aead_aad_v3(
                protocol_version,
                request_id,
                sender_agent_id,
                sender_machine_id,
                recipient_agent_id,
                created_at_unix_ms,
                expires_at_unix_ms,
            )
        } else {
            build_aead_aad(
                request_id,
                sender_agent_id,
                recipient_agent_id,
                created_at_unix_ms,
            )
        };
        let ctx = DmKeyContext {
            protocol_version,
            sender_agent_id: *sender_agent_id,
            sender_machine_id: *sender_machine_id,
            recipient_agent_id: *recipient_agent_id,
            request_id: *request_id,
        };
        let ciphertext =
            encrypt_payload_bytes_v(&ctx, recipient_kem_pubkey_bytes, &plaintext_bytes, &aad)?;
        Ok(DmBody::Payload(ciphertext))
    }

    /// Build an `DmBody::Ack` variant.
    #[must_use]
    pub fn build_ack_body(acks_request_id: [u8; 16], outcome: DmAckOutcome) -> DmBody {
        DmBody::Ack(DmAckBody {
            acks_request_id,
            outcome,
        })
    }

    /// Build a fully-signed [`DmEnvelope`] from the raw send-site inputs.
    ///
    /// Wraps the five crypto ops every direct-DM send needs - KEM
    /// encapsulation, AEAD encryption, domain-separated signing-bytes
    /// build, ML-DSA-65 agent signature, and the #213 origin-machine
    /// attestation - behind one entry point. The `sign`
    /// closure receives the signing bytes and returns the agent signature; in
    /// production both `dm_send::send_via_gossip` and X0X-0070b's
    /// `try_relay_fallback` pass a closure backed by
    /// `gossip::SigningContext::sign`.
    ///
    /// `machine_keypair` MUST own `self_machine_id` — it signs the
    /// origin-machine attestation that lets zero-state receivers
    /// authenticate this DM's physical origin (issue #213).
    ///
    /// # Errors
    ///
    /// Returns [`DmError::PayloadTooLarge`] if `payload` exceeds
    /// [`MAX_PAYLOAD_BYTES`], or [`DmError::EnvelopeConstruction`] if KEM
    /// encapsulation, AEAD encryption, signing-bytes serialisation, the
    /// `sign` closure, or the attestation signature fail — or if
    /// `machine_keypair` does not own `self_machine_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_payload_envelope<F>(
        request_id: [u8; 16],
        self_agent_id: &AgentId,
        self_machine_id: &MachineId,
        machine_keypair: &crate::identity::MachineKeypair,
        recipient_agent_id: &AgentId,
        recipient_kem_public_key: &[u8],
        created_at_unix_ms: u64,
        expires_at_unix_ms: u64,
        payload: Vec<u8>,
        sign: F,
    ) -> std::result::Result<DmEnvelope, DmError>
    where
        F: FnOnce(&[u8]) -> std::result::Result<Vec<u8>, String>,
    {
        Self::build_payload_envelope_with_version(
            DM_PROTOCOL_V1,
            request_id,
            self_agent_id,
            self_machine_id,
            machine_keypair,
            recipient_agent_id,
            recipient_kem_public_key,
            created_at_unix_ms,
            expires_at_unix_ms,
            payload,
            sign,
        )
    }

    /// Build a payload envelope stamped with an explicitly negotiated protocol
    /// version.
    ///
    /// The layout is identical across v1 and v2 (ADR 0030); only ACK semantics
    /// differ, so the version is a promise about the *receipt* the sender will
    /// accept. Senders must not stamp a version above what the recipient's
    /// capability advert claims — the recipient drops it without ACKing.
    ///
    /// # Errors
    ///
    /// As [`Self::build_payload_envelope`], plus
    /// [`DmError::EnvelopeConstruction`] when `protocol_version` is outside
    /// `DM_PROTOCOL_V1..=DM_PROTOCOL_VERSION`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_payload_envelope_with_version<F>(
        protocol_version: u16,
        request_id: [u8; 16],
        self_agent_id: &AgentId,
        self_machine_id: &MachineId,
        machine_keypair: &crate::identity::MachineKeypair,
        recipient_agent_id: &AgentId,
        recipient_kem_public_key: &[u8],
        created_at_unix_ms: u64,
        expires_at_unix_ms: u64,
        payload: Vec<u8>,
        sign: F,
    ) -> std::result::Result<DmEnvelope, DmError>
    where
        F: FnOnce(&[u8]) -> std::result::Result<Vec<u8>, String>,
    {
        Self::build_payload_envelope_with_version_ref(
            protocol_version,
            request_id,
            self_agent_id,
            self_machine_id,
            machine_keypair,
            recipient_agent_id,
            recipient_kem_public_key,
            created_at_unix_ms,
            expires_at_unix_ms,
            &payload,
            sign,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_payload_envelope_with_version_ref<F>(
        protocol_version: u16,
        request_id: [u8; 16],
        self_agent_id: &AgentId,
        self_machine_id: &MachineId,
        machine_keypair: &crate::identity::MachineKeypair,
        recipient_agent_id: &AgentId,
        recipient_kem_public_key: &[u8],
        created_at_unix_ms: u64,
        expires_at_unix_ms: u64,
        payload: &[u8],
        sign: F,
    ) -> std::result::Result<DmEnvelope, DmError>
    where
        F: FnOnce(&[u8]) -> std::result::Result<Vec<u8>, String>,
    {
        if !(DM_PROTOCOL_V1..=DM_PROTOCOL_VERSION).contains(&protocol_version) {
            return Err(DmError::EnvelopeConstruction(format!(
                "unsupported DM protocol version {protocol_version}"
            )));
        }
        // Classify the size cap with its dedicated variant so API layers can
        // answer 413 instead of the opaque `envelope_construction` 400
        // (issue #188). Covers the relay-fallback path, which has no earlier
        // size gate.
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(DmError::PayloadTooLarge {
                len: payload.len(),
                max: MAX_PAYLOAD_BYTES,
                limit: DmPayloadLimit::LocalGossip,
            });
        }
        if machine_keypair.machine_id() != *self_machine_id {
            return Err(DmError::EnvelopeConstruction(
                "machine keypair does not own self_machine_id".to_string(),
            ));
        }
        let body = Self::build_payload_body_versioned_ref(
            protocol_version,
            &request_id,
            self_agent_id.as_bytes(),
            self_machine_id.as_bytes(),
            recipient_agent_id.as_bytes(),
            created_at_unix_ms,
            expires_at_unix_ms,
            payload,
            None,
            recipient_kem_public_key,
        )
        .map_err(|e| DmError::EnvelopeConstruction(e.to_string()))?;
        let mut envelope = DmEnvelope {
            protocol_version,
            request_id,
            sender_agent_id: *self_agent_id.as_bytes(),
            sender_machine_id: *self_machine_id.as_bytes(),
            recipient_agent_id: *recipient_agent_id.as_bytes(),
            created_at_unix_ms,
            expires_at_unix_ms,
            body,
            signature: Vec::new(),
            origin_attestation: None,
        };
        let signed = envelope
            .signed_bytes()
            .map_err(|e| DmError::EnvelopeConstruction(e.to_string()))?;
        envelope.signature =
            sign(&signed).map_err(|e| DmError::EnvelopeConstruction(format!("sign: {e}")))?;
        // #213: fresh per-DM origin-machine proof. Placed after the agent
        // signature for clarity only — the attestation is independent of it.
        let mut attestation = DmOriginAttestation::for_envelope(
            &envelope,
            machine_keypair.public_key().as_bytes().to_vec(),
        );
        attestation.sign(machine_keypair)?;
        envelope.origin_attestation = Some(attestation);
        Ok(envelope)
    }
}

// ─── In-flight ACK tracking ────────────────────────────────────────────────

/// Map of request_id → the pending waiter that the inbox handler wakes when an
/// ACK arrives.
pub struct InFlightAcks {
    inner: Arc<dashmap::DashMap<[u8; 16], InFlightAck>>,
    /// #1109: what became of durable (v2) requests after their waiter
    /// resolved or was abandoned. Bounded by [`RECEIPT_LEDGER_CAP`] and
    /// [`RECEIPT_LEDGER_TTL`].
    receipts: Arc<std::sync::Mutex<ReceiptLedger>>,
    /// #1109 S2: accepted v2 ACKs that matched no waiter, unless the request
    /// already reads `delivered`: no tombstone (for example after a restart),
    /// or a pending or `delivered_late` one. A durable outbox that holds the
    /// request, or has it recorded as pending approval, can settle it. See
    /// [`Self::subscribe_orphan_acks`].
    orphan_acks: tokio::sync::broadcast::Sender<OrphanDurableAck>,
    late_acks: tokio::sync::broadcast::Sender<OrphanDurableAck>,
    delivered_acks: tokio::sync::broadcast::Sender<OrphanDurableAck>,
    /// #2454: told the request id when a late ACK turns a tombstone into
    /// `delivered_late`. Set once by the agent; it must not block.
    late_delivery: Arc<std::sync::OnceLock<LateDeliveryHook>>,
    /// Authenticated recipient machines that returned `queued_pending_approval`
    /// for durable sends. Kept separate from `receipts` so a later v2
    /// `Accepted` ACK still travels `orphan_acks` into `DirectSendOutbox`.
    queued_approval_machines: Arc<std::sync::Mutex<QueuedApprovalMachines>>,
}

/// #2454: the observer [`InFlightAcks`] calls on a late delivery.
pub(crate) type LateDeliveryHook = Box<dyn Fn([u8; 16]) + Send + Sync>;

/// #1109 S2: an authenticated, accepted v2 ACK that matched no waiter and
/// no tombstone on this daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrphanDurableAck {
    /// The request id the ACK acknowledges.
    pub request_id: [u8; 16],
    /// The authenticated agent that sent the ACK.
    pub sender: AgentId,
    /// The machine that sent the ACK: the attested or retained-binding
    /// machine, else the sender's unattested claim.
    pub machine: MachineId,
}

/// #1109 S2: how many orphan ACKs a slow subscriber may lag behind.
const ORPHAN_ACK_SIGNAL_CAPACITY: usize = 256;

impl Default for InFlightAcks {
    fn default() -> Self {
        Self {
            inner: Arc::default(),
            receipts: Arc::default(),
            orphan_acks: tokio::sync::broadcast::channel(ORPHAN_ACK_SIGNAL_CAPACITY).0,
            late_acks: tokio::sync::broadcast::channel(ORPHAN_ACK_SIGNAL_CAPACITY).0,
            delivered_acks: tokio::sync::broadcast::channel(ORPHAN_ACK_SIGNAL_CAPACITY).0,
            late_delivery: Arc::default(),
            queued_approval_machines: Arc::default(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct QueuedApprovalMachineEntry {
    agent: AgentId,
    machine: MachineId,
    /// The late `Accepted` ACK already arrived from this agent and machine.
    accepted: bool,
    expires: Instant,
    seq: u64,
}

#[derive(Debug, Default)]
struct QueuedApprovalMachines {
    entries: std::collections::HashMap<[u8; 16], QueuedApprovalMachineEntry>,
    order: std::collections::VecDeque<([u8; 16], u64)>,
    next_seq: u64,
}

impl QueuedApprovalMachines {
    fn prune(&mut self, now: Instant) {
        while let Some(&(id, seq)) = self.order.front() {
            let current = self.entries.get(&id).filter(|entry| entry.seq == seq);
            if let Some(entry) = current {
                if entry.expires > now {
                    break;
                }
                self.entries.remove(&id);
            }
            self.order.pop_front();
        }
    }

    fn record(&mut self, request_id: [u8; 16], agent: AgentId, machine: MachineId, now: Instant) {
        self.prune(now);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.insert(
            request_id,
            QueuedApprovalMachineEntry {
                agent,
                machine,
                accepted: false,
                expires: now + RECEIPT_LEDGER_TTL,
                seq,
            },
        );
        self.order.push_back((request_id, seq));
        while self.entries.len() > RECEIPT_LEDGER_CAP {
            let Some((id, old_seq)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&id)
                .is_some_and(|entry| entry.seq == old_seq)
            {
                self.entries.remove(&id);
            }
        }
    }

    fn get(
        &mut self,
        request_id: &[u8; 16],
        now: Instant,
    ) -> Option<&mut QueuedApprovalMachineEntry> {
        self.prune(now);
        self.entries
            .get_mut(request_id)
            .filter(|entry| entry.expires > now)
    }
}

/// #1109: how long the sender remembers a durable request's outcome after
/// its waiter resolved or gave up.
pub const RECEIPT_LEDGER_TTL: Duration = Duration::from_secs(10 * 60);

/// #1109: the most durable request outcomes the sender remembers. The
/// oldest entry is dropped first.
pub const RECEIPT_LEDGER_CAP: usize = 4_096;

/// #1109: the sender-side state of one durable request, as
/// `GET /direct/receipts/{logical_id}` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmReceiptStatus {
    /// The recipient's v2 ACK resolved the waiter inside the send budget.
    Delivered,
    /// The recipient's v2 ACK arrived after the send returned (for example
    /// after a 504). The recipient holds the message; do not resend.
    DeliveredLate,
    /// A send is waiting for the ACK, or gave up and the ACK has not
    /// arrived yet. The outcome is unknown.
    Pending,
    /// This daemon holds no record: no durable send with this id, or the
    /// record expired or was evicted.
    Unknown,
}

impl DmReceiptStatus {
    /// Stable wire name for the REST API and CLI.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::DeliveredLate => "delivered_late",
            Self::Pending => "pending",
            Self::Unknown => "unknown",
        }
    }
}

/// The ACK binding a tombstone keeps, so only the exact recipient, machine
/// and protocol can turn it into `delivered_late`.
#[derive(Debug, Clone, Copy)]
struct ReceiptBinding {
    expected_recipient: AgentId,
    expected_machine: Option<MachineId>,
    protocol_version: u16,
    /// #1109: BLAKE3 of the payload the send carried, when the sender
    /// recorded it. A receipt proves delivery of these bytes only.
    payload_digest: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Copy)]
struct ReceiptEntry {
    status: DmReceiptStatus,
    binding: ReceiptBinding,
    expires: Instant,
    seq: u64,
}

#[derive(Debug, Default)]
struct ReceiptLedger {
    entries: std::collections::HashMap<[u8; 16], ReceiptEntry>,
    /// Insertion order as `(request_id, seq)`; a stale pair (the entry was
    /// rewritten since) is skipped on eviction.
    order: std::collections::VecDeque<([u8; 16], u64)>,
    next_seq: u64,
}

impl ReceiptLedger {
    fn prune(&mut self, now: Instant) {
        // `order` is in seq order and every entry has the same TTL, so the
        // first current pair that has not expired ends the sweep.
        while let Some(&(id, seq)) = self.order.front() {
            // A pair whose entry was rewritten since, or is gone, is stale.
            let current = self.entries.get(&id).filter(|entry| entry.seq == seq);
            if let Some(entry) = current {
                if entry.expires > now {
                    break;
                }
                self.entries.remove(&id);
            }
            self.order.pop_front();
        }
    }

    fn record(
        &mut self,
        request_id: [u8; 16],
        status: DmReceiptStatus,
        binding: ReceiptBinding,
        now: Instant,
    ) {
        self.prune(now);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.insert(
            request_id,
            ReceiptEntry {
                status,
                binding,
                expires: now + RECEIPT_LEDGER_TTL,
                seq,
            },
        );
        self.order.push_back((request_id, seq));
        while self.entries.len() > RECEIPT_LEDGER_CAP {
            let Some((id, old_seq)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&id)
                .is_some_and(|entry| entry.seq == old_seq)
            {
                self.entries.remove(&id);
            }
        }
    }

    fn status(&mut self, request_id: &[u8; 16], now: Instant) -> Option<DmReceiptStatus> {
        self.prune(now);
        self.entries
            .get(request_id)
            .filter(|entry| entry.expires > now)
            .map(|entry| entry.status)
    }
}

/// A registered waiter plus the binding an ACK must satisfy to resolve it.
///
/// ADR 0030 pins `(protocol_version, recipient, machine)` on the sender's
/// waiter so a v1 ACK — or an ACK from a different machine of the same agent —
/// can never be mistaken for the durable v2 receipt the caller asked for.
struct InFlightAck {
    expected_recipient: AgentId,
    /// `None` for legacy v1 sends, which have no signed machine binding to
    /// pin against. Strict v2 sends always supply the advert's machine.
    expected_machine: Option<MachineId>,
    protocol_version: u16,
    /// #1109: BLAKE3 of the payload (see [`InFlightAcks::set_payload_digest`]).
    payload_digest: Option<[u8; 32]>,
    reply: tokio::sync::oneshot::Sender<DmAckOutcome>,
    /// #461: locally stamped ingress of the transport that actually carried
    /// the winning ACK. Written immediately before `reply.send`, read after
    /// `recv` (send/recv happens-before makes the plain Mutex safe). `None`
    /// until a winning authenticated ACK completes — unknown stays `None`,
    /// never fabricated.
    ingress_cell: ProvenanceCell,
}

impl InFlightAck {
    fn binding(&self) -> ReceiptBinding {
        ReceiptBinding {
            expected_recipient: self.expected_recipient,
            expected_machine: self.expected_machine,
            protocol_version: self.protocol_version,
            payload_digest: self.payload_digest,
        }
    }
}

/// The one ACK binding rule, shared by live waiters and #1109 tombstones:
/// exact protocol, exact sender agent, and the pinned machine when one was
/// supplied.
fn binding_matches(
    binding: &ReceiptBinding,
    protocol_version: u16,
    ack_sender: AgentId,
    ack_machine: MachineId,
) -> bool {
    ack_semantics(binding.protocol_version) == ack_semantics(protocol_version)
        && binding.expected_recipient == ack_sender
        && binding
            .expected_machine
            .is_none_or(|expected| expected == ack_machine)
}

/// Shared ingress-stamp cell handed back alongside the waiter receiver
/// (`register_for_protocol_with_provenance`).
pub type ProvenanceCell = std::sync::Arc<std::sync::Mutex<Option<DmAckIngress>>>;

/// #461: the ingress class of the transport that actually delivered an
/// authenticated durable ACK to this daemon — distinct from the send
/// *strategy* (`DmReceipt::path`), which names how the payload was published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmAckIngress {
    /// Arrived over the direct typed/raw-QUIC hedge path
    /// (`try_ingest_direct_ack` -> synthetic message -> shared handler).
    DirectTyped,
    /// Arrived over the gossip subscription the inbox maintains.
    Subscription,
}

impl Clone for InFlightAcks {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            receipts: Arc::clone(&self.receipts),
            orphan_acks: self.orphan_acks.clone(),
            late_acks: self.late_acks.clone(),
            delivered_acks: self.delivered_acks.clone(),
            late_delivery: Arc::clone(&self.late_delivery),
            queued_approval_machines: Arc::clone(&self.queued_approval_machines),
        }
    }
}

impl InFlightAcks {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a v1-semantics waiter for `request_id`. Returns the receiver
    /// side of the oneshot; caller awaits it with their timeout.
    ///
    /// If a prior waiter exists for the same id (e.g. from an earlier
    /// retry that was already resolved), the existing waiter is silently
    /// replaced. This matches sender-retry semantics where only the most
    /// recent attempt's waiter is of interest.
    pub fn register(
        &self,
        request_id: [u8; 16],
        expected_recipient: AgentId,
        expected_machine: Option<MachineId>,
    ) -> tokio::sync::oneshot::Receiver<DmAckOutcome> {
        self.register_for_protocol(
            request_id,
            DM_PROTOCOL_V1,
            expected_recipient,
            expected_machine,
        )
    }

    /// Register a waiter that only an ACK from `expected_recipient` — on
    /// `expected_machine` when supplied — carrying exactly `protocol_version`
    /// may resolve.
    pub fn register_for_protocol(
        &self,
        request_id: [u8; 16],
        protocol_version: u16,
        expected_recipient: AgentId,
        expected_machine: Option<MachineId>,
    ) -> tokio::sync::oneshot::Receiver<DmAckOutcome> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.inner.insert(
            request_id,
            InFlightAck {
                expected_recipient,
                expected_machine,
                protocol_version,
                payload_digest: None,
                reply: tx,
                ingress_cell: std::sync::Arc::new(std::sync::Mutex::new(None)),
            },
        );
        rx
    }

    /// #461: register a waiter and also return its ingress-provenance cell.
    /// Additive internal API; the public `register_for_protocol` signature is
    /// unchanged. After the receiver completes, the cell holds the ingress of
    /// the winning authenticated ACK, or `None` if none was stamped (unknown).
    pub fn register_for_protocol_with_provenance(
        &self,
        request_id: [u8; 16],
        protocol_version: u16,
        expected_recipient: AgentId,
        expected_machine: Option<MachineId>,
    ) -> (tokio::sync::oneshot::Receiver<DmAckOutcome>, ProvenanceCell) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let ingress_cell: ProvenanceCell = std::sync::Arc::new(std::sync::Mutex::new(None));
        self.inner.insert(
            request_id,
            InFlightAck {
                expected_recipient,
                expected_machine,
                protocol_version,
                payload_digest: None,
                reply: tx,
                ingress_cell: std::sync::Arc::clone(&ingress_cell),
            },
        );
        (rx, ingress_cell)
    }

    /// Resolve a v1-semantics waiter for `request_id`.
    pub fn resolve(
        &self,
        request_id: &[u8; 16],
        ack_sender: AgentId,
        ack_machine: MachineId,
        outcome: DmAckOutcome,
    ) -> bool {
        self.resolve_for_protocol(request_id, DM_PROTOCOL_V1, ack_sender, ack_machine, outcome)
    }

    /// Resolve a waiter only when the authenticated ACK sender agent, its
    /// machine, and the ACK's protocol version all match the registered
    /// binding. Returns true if a waiter was resolved, false otherwise (a late
    /// ACK after the sender gave up, or a receipt weaker than the one the
    /// caller is waiting for). A late v2 `Accepted` ACK that matches an
    /// abandoned waiter's tombstone still returns false, but is recorded as
    /// `delivered_late` (#1109; see [`Self::receipt_status`]).
    ///
    /// The match on `protocol_version` is exact, not `>=`: a v1 ACK asserts
    /// level-2 enqueue and must never satisfy a waiter that was promised the
    /// v2 durable receipt (ADR 0030 §2).
    pub fn resolve_for_protocol(
        &self,
        request_id: &[u8; 16],
        protocol_version: u16,
        ack_sender: AgentId,
        ack_machine: MachineId,
        outcome: DmAckOutcome,
    ) -> bool {
        self.resolve_inner(
            request_id,
            protocol_version,
            ack_sender,
            ack_machine,
            outcome,
            None,
        )
    }

    /// #461: like [`Self::resolve_for_protocol`], stamping the ingress of the
    /// transport that carried this authenticated ACK so the receipt layer can
    /// report observed provenance separately from the send strategy. The
    /// stamp is written only when the binding matches AND the waiter is
    /// resolved (first-valid-matching-ACK wins); failed attempts stamp
    /// nothing.
    pub fn resolve_for_ingress(
        &self,
        request_id: &[u8; 16],
        protocol_version: u16,
        ack_sender: AgentId,
        ack_machine: MachineId,
        outcome: DmAckOutcome,
        ingress: DmAckIngress,
    ) -> bool {
        self.resolve_inner(
            request_id,
            protocol_version,
            ack_sender,
            ack_machine,
            outcome,
            Some(ingress),
        )
    }

    fn resolve_inner(
        &self,
        request_id: &[u8; 16],
        protocol_version: u16,
        ack_sender: AgentId,
        ack_machine: MachineId,
        outcome: DmAckOutcome,
        ingress: Option<DmAckIngress>,
    ) -> bool {
        use dashmap::mapref::entry::Entry;

        match self.inner.entry(*request_id) {
            Entry::Occupied(entry)
                if Self::ack_binding_matches(
                    entry.get(),
                    protocol_version,
                    ack_sender,
                    ack_machine,
                ) =>
            {
                let waiter = entry.remove();
                // #563 P2: provenance describes the transport that carried the
                // DURABLE ACK. A v1 waiter resolves normally (no v1 failure,
                // no negotiation change) but its receipt must not claim
                // durable-ACK ingress — stamp only when the resolved
                // waiter negotiated at least DM_PROTOCOL_DURABLE_ACK.
                if let Some(ingress) =
                    ingress.filter(|_| waiter.protocol_version >= DM_PROTOCOL_DURABLE_ACK)
                {
                    if let Ok(mut cell) = waiter.ingress_cell.lock() {
                        *cell = Some(ingress);
                    }
                }
                if waiter.protocol_version >= DM_PROTOCOL_DURABLE_ACK {
                    match &outcome {
                        DmAckOutcome::Accepted => {
                            self.record_receipt(
                                *request_id,
                                DmReceiptStatus::Delivered,
                                waiter.binding(),
                                Instant::now(),
                            );
                            let _ = self.delivered_acks.send(OrphanDurableAck {
                                request_id: *request_id,
                                sender: ack_sender,
                                machine: ack_machine,
                            });
                        }
                        DmAckOutcome::RejectedByPolicy { reason }
                            if reason == crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL =>
                        {
                            if let Ok(mut ledger) = self.receipts.lock() {
                                if ledger
                                    .entries
                                    .get(request_id)
                                    .is_some_and(|e| e.status == DmReceiptStatus::Pending)
                                {
                                    ledger.entries.remove(request_id);
                                }
                            }
                            if let Ok(mut guard) = self.queued_approval_machines.lock() {
                                guard.record(*request_id, ack_sender, ack_machine, Instant::now());
                            }
                        }
                        _ => {}
                    }
                }
                // Stamp BEFORE send so the receiver observes it after recv.
                let _ = waiter.reply.send(outcome);
                true
            }
            Entry::Occupied(_) => false,
            Entry::Vacant(vacant) => {
                // Release the map shard before taking the ledger lock.
                drop(vacant);
                // #1109: no waiter. A late v2 ACK for a request whose send
                // gave up is still proof of delivery; record it. The return
                // stays `false`: no waiter was resolved, and callers key
                // origin attribution on a resolved waiter.
                let offer_to_outbox = self.resolve_late(
                    request_id,
                    protocol_version,
                    ack_sender,
                    ack_machine,
                    &outcome,
                    Instant::now(),
                );
                // #1109 S2: the outbox may still hold this request, or have
                // it recorded as pending approval. It applies its own
                // recipient, machine and digest checks.
                if offer_to_outbox
                    && protocol_version >= DM_PROTOCOL_DURABLE_ACK
                    && matches!(outcome, DmAckOutcome::Accepted)
                {
                    if let Ok(mut guard) = self.queued_approval_machines.lock() {
                        if let Some(entry) = guard.get(request_id, Instant::now()) {
                            entry.accepted |=
                                entry.agent == ack_sender && entry.machine == ack_machine;
                        }
                    }
                    let _ = self.orphan_acks.send(OrphanDurableAck {
                        request_id: *request_id,
                        sender: ack_sender,
                        machine: ack_machine,
                    });
                }
                false
            }
        }
    }

    /// #1109: turn a pending tombstone into `delivered_late` when a late ACK
    /// carries the exact binding the abandoned waiter held. Anything else
    /// (no tombstone, a mismatched sender, machine or protocol, a refusal
    /// outcome) changes nothing.
    /// Returns whether the outbox must also see this ACK. Only a request
    /// already `delivered` inside its budget needs no outbox settle: a
    /// pending tombstone from a resend can sit in front of an outbox record
    /// made by an earlier attempt.
    fn resolve_late(
        &self,
        request_id: &[u8; 16],
        protocol_version: u16,
        ack_sender: AgentId,
        ack_machine: MachineId,
        outcome: &DmAckOutcome,
        now: Instant,
    ) -> bool {
        if !matches!(outcome, DmAckOutcome::Accepted) {
            return false;
        }
        let Ok(mut ledger) = self.receipts.lock() else {
            return true;
        };
        ledger.prune(now);
        let binding = match ledger.entries.get(request_id) {
            None => return true,
            Some(entry)
                if entry.status == DmReceiptStatus::Pending
                    && entry.expires > now
                    && binding_matches(
                        &entry.binding,
                        protocol_version,
                        ack_sender,
                        ack_machine,
                    ) =>
            {
                entry.binding
            }
            Some(entry) => return entry.status != DmReceiptStatus::Delivered,
        };
        ledger.record(*request_id, DmReceiptStatus::DeliveredLate, binding, now);
        drop(ledger);
        if let Some(hook) = self.late_delivery.get() {
            hook(*request_id);
        }
        let _ = self.late_acks.send(OrphanDurableAck {
            request_id: *request_id,
            sender: ack_sender,
            machine: ack_machine,
        });
        true
    }

    /// #2454: install the late-delivery observer. Only the first call takes
    /// effect; returns whether this one did.
    pub(crate) fn set_late_delivery_hook(&self, hook: LateDeliveryHook) -> bool {
        self.late_delivery.set(hook).is_ok()
    }

    fn record_receipt(
        &self,
        request_id: [u8; 16],
        status: DmReceiptStatus,
        binding: ReceiptBinding,
        now: Instant,
    ) {
        if let Ok(mut ledger) = self.receipts.lock() {
            ledger.record(request_id, status, binding, now);
        }
    }

    /// #1109: the sender gave up on `request_id` (budget spent, or the send
    /// future was dropped). The waiter is removed as [`Self::cancel`] does;
    /// a durable (v2) waiter also leaves a `pending` tombstone so a late ACK
    /// with the same binding is recorded as `delivered_late`.
    pub fn abandon(&self, request_id: &[u8; 16]) {
        self.abandon_at(request_id, Instant::now());
    }

    fn abandon_at(&self, request_id: &[u8; 16], now: Instant) {
        let Some((_, waiter)) = self.inner.remove(request_id) else {
            return;
        };
        if waiter.protocol_version < DM_PROTOCOL_DURABLE_ACK {
            return;
        }
        let Ok(mut ledger) = self.receipts.lock() else {
            return;
        };
        // A retry under the same logical id must not hide an earlier
        // proof of delivery behind a fresh `pending`.
        if ledger.status(request_id, now).is_some_and(|status| {
            matches!(
                status,
                DmReceiptStatus::Delivered | DmReceiptStatus::DeliveredLate
            )
        }) {
            return;
        }
        ledger.record(*request_id, DmReceiptStatus::Pending, waiter.binding(), now);
    }

    /// #1109: what this daemon knows about the durable request `request_id`.
    /// A recorded delivery wins over a waiter that is still open (a resend
    /// under the same logical id), then an open waiter or tombstone reads
    /// `pending`, and no record reads `unknown`.
    #[must_use]
    pub fn receipt_status(&self, request_id: &[u8; 16]) -> DmReceiptStatus {
        self.receipt_status_at(request_id, Instant::now())
    }

    fn receipt_status_at(&self, request_id: &[u8; 16], now: Instant) -> DmReceiptStatus {
        let recorded = self
            .receipts
            .lock()
            .ok()
            .and_then(|mut ledger| ledger.status(request_id, now));
        match recorded {
            Some(status @ (DmReceiptStatus::Delivered | DmReceiptStatus::DeliveredLate)) => status,
            _ if self
                .inner
                .get(request_id)
                .is_some_and(|waiter| waiter.protocol_version >= DM_PROTOCOL_DURABLE_ACK) =>
            {
                DmReceiptStatus::Pending
            }
            Some(status) => status,
            None => DmReceiptStatus::Unknown,
        }
    }

    /// #1109: record the BLAKE3 digest of the payload the open waiter for
    /// `request_id` is sending. Its receipt then names these bytes.
    pub fn set_payload_digest(&self, request_id: &[u8; 16], digest: [u8; 32]) {
        if let Some(mut waiter) = self.inner.get_mut(request_id) {
            waiter.payload_digest = Some(digest);
        }
    }

    /// #1109: the payload digest bound to what [`Self::receipt_status`]
    /// reports for `request_id`: the recorded entry's when it reads
    /// delivered, else the open waiter's, else the recorded entry's. `None`
    /// when no digest was recorded.
    #[must_use]
    pub fn receipt_digest(&self, request_id: &[u8; 16]) -> Option<[u8; 32]> {
        let now = Instant::now();
        let recorded = self.receipts.lock().ok().and_then(|mut ledger| {
            ledger.prune(now);
            ledger
                .entries
                .get(request_id)
                .filter(|entry| entry.expires > now)
                .map(|entry| (entry.status, entry.binding.payload_digest))
        });
        match recorded {
            Some((DmReceiptStatus::Delivered | DmReceiptStatus::DeliveredLate, digest)) => digest,
            _ => match self.inner.get(request_id) {
                Some(waiter) => waiter.payload_digest,
                None => recorded.and_then(|(_, digest)| digest),
            },
        }
    }

    /// #2007: the recipient machine a durable send of `request_id` was
    /// pinned to: the recorded entry's when one is held, else the open
    /// waiter's. `None` when neither names a machine (no record, or a v1
    /// send).
    #[must_use]
    pub fn receipt_machine(&self, request_id: &[u8; 16]) -> Option<MachineId> {
        let now = Instant::now();
        let recorded = self.receipts.lock().ok().and_then(|mut ledger| {
            ledger.prune(now);
            ledger
                .entries
                .get(request_id)
                .filter(|entry| entry.expires > now)
                .and_then(|entry| entry.binding.expected_machine)
        });
        recorded.or_else(|| {
            self.inner
                .get(request_id)
                .and_then(|waiter| waiter.expected_machine)
        })
    }

    /// Recipient machine that returned a `queued_pending_approval` durable ACK
    /// for `request_id`, if still within [`RECEIPT_LEDGER_TTL`].
    #[must_use]
    pub fn queued_approval_machine(&self, request_id: &[u8; 16]) -> Option<MachineId> {
        let now = Instant::now();
        self.queued_approval_machines
            .lock()
            .ok()
            .and_then(|mut map| map.get(request_id, now).map(|entry| entry.machine))
    }

    /// Whether the late `Accepted` ACK for a request held for approval has
    /// already arrived from the agent and machine that queued it. A caller
    /// that records the pending approval checks this afterwards, because an
    /// ACK that arrived first found no record to settle.
    pub(crate) fn queued_approval_accepted(&self, request_id: &[u8; 16]) -> bool {
        let now = Instant::now();
        self.queued_approval_machines
            .lock()
            .ok()
            .and_then(|mut map| map.get(request_id, now).map(|entry| entry.accepted))
            .unwrap_or(false)
    }

    /// #1109 S2: subscribe to accepted v2 ACKs that matched no waiter, unless
    /// the request already reads `delivered`. A lagged receiver loses only the prompt settle; the
    /// outbox still sends again and the recipient re-ACKs.
    #[must_use]
    pub fn subscribe_orphan_acks(&self) -> tokio::sync::broadcast::Receiver<OrphanDurableAck> {
        self.orphan_acks.subscribe()
    }

    pub fn subscribe_late_acks(&self) -> tokio::sync::broadcast::Receiver<OrphanDurableAck> {
        self.late_acks.subscribe()
    }

    pub fn subscribe_delivered_acks(&self) -> tokio::sync::broadcast::Receiver<OrphanDurableAck> {
        self.delivered_acks.subscribe()
    }

    /// Diagnostic count of remembered durable request outcomes.
    pub fn receipts_remembered(&self) -> usize {
        self.receipts
            .lock()
            .map(|ledger| ledger.entries.len())
            .unwrap_or_default()
    }

    fn ack_binding_matches(
        pending: &InFlightAck,
        protocol_version: u16,
        ack_sender: AgentId,
        ack_machine: MachineId,
    ) -> bool {
        binding_matches(
            &pending.binding(),
            protocol_version,
            ack_sender,
            ack_machine,
        )
    }

    /// Cancel a waiter (sender gave up / retry-attempt abandoned).
    pub fn cancel(&self, request_id: &[u8; 16]) {
        self.inner.remove(request_id);
    }

    /// Diagnostic count of outstanding waiters.
    pub fn outstanding(&self) -> usize {
        self.inner.len()
    }
}

// ─── Convenience: unix-ms clock ────────────────────────────────────────────

/// Current unix-ms timestamp. Small convenience so callers don't repeat
/// the `SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64`
/// dance.
#[must_use]
pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

// Keep a lint-safe reference to `AgentId` / `MachineId` types in case
// callers use the re-export pattern with `use crate::dm::*`.
#[allow(dead_code)]
fn _type_witness(_: AgentId, _: MachineId) {}

#[cfg(test)]
mod tests {

    /// x0x #1150 (g10-1190a): callers classify an unresolved pinned
    /// recipient by this prefix, so it must lead the error text.
    #[test]
    fn recipient_undiscovered_text_leads_with_its_marker() {
        let error = super::DmError::RecipientUndiscovered("x".to_string());
        assert!(error.to_string().starts_with(super::RECIPIENT_UNDISCOVERED));
    }

    /// #979 r2 (B1 hazard pin): the in-flight ACK registry is keyed by
    /// request id ALONE — registering the SAME id twice replaces (and
    /// closes) the first waiter. This is why the relay fan-out MUST derive
    /// PER-TARGET request ids: one shared id would make concurrent
    /// witnesses cancel each other (0 successes).
    #[tokio::test]
    async fn shared_request_id_closes_the_first_waiter() {
        let registry = super::InFlightAcks::new();
        let id = [0x42u8; 16];
        let (rx1, _cell1) = registry.register_for_protocol_with_provenance(
            id,
            2,
            crate::identity::AgentId([1; 32]),
            Some(crate::identity::MachineId([1; 32])),
        );
        let (_rx2, _cell2) = registry.register_for_protocol_with_provenance(
            id,
            2,
            crate::identity::AgentId([2; 32]),
            Some(crate::identity::MachineId([2; 32])),
        );
        // The first waiter was replaced: its channel closed.
        assert!(
            rx1.await.is_err(),
            "a shared request id closes the first waiter (the B1 hazard)"
        );
        // DISTINCT ids coexist.
        let (rx3, _cell3) = registry.register_for_protocol_with_provenance(
            [0x43u8; 16],
            2,
            crate::identity::AgentId([3; 32]),
            Some(crate::identity::MachineId([3; 32])),
        );
        let (_rx4, _cell4) = registry.register_for_protocol_with_provenance(
            [0x44u8; 16],
            2,
            crate::identity::AgentId([4; 32]),
            Some(crate::identity::MachineId([4; 32])),
        );
        // rx3 is STILL OPEN: a recv with a short timeout times out rather
        // than returning closed.
        let still_open = tokio::time::timeout(std::time::Duration::from_millis(10), rx3)
            .await
            .is_err();
        assert!(still_open, "a distinct id keeps its waiter registered");
    }

    use super::*;

    fn dummy_agent_id(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    #[test]
    fn timestamp_window_accepts_valid() {
        let now = now_unix_ms();
        let created = now - 1000;
        let expires = now + 30_000;
        assert!(validate_timestamp_window(created, expires, now).is_ok());
    }

    #[test]
    fn timestamp_window_rejects_future_created_beyond_skew() {
        let now = now_unix_ms();
        let created = now + CLOCK_SKEW_TOLERANCE_MS + 1000;
        let expires = created + 30_000;
        assert_eq!(
            validate_timestamp_window(created, expires, now),
            Err(TimestampValidationError::FromFuture)
        );
    }

    #[test]
    fn timestamp_window_accepts_within_skew() {
        let now = now_unix_ms();
        let created = now + CLOCK_SKEW_TOLERANCE_MS - 100;
        let expires = created + 30_000;
        assert!(validate_timestamp_window(created, expires, now).is_ok());
    }

    #[test]
    fn timestamp_window_rejects_expired() {
        let now = now_unix_ms();
        let created = now - 60_000;
        let expires = now - 1000;
        assert_eq!(
            validate_timestamp_window(created, expires, now),
            Err(TimestampValidationError::Expired)
        );
    }

    #[test]
    fn timestamp_window_rejects_lifetime_over_max() {
        let now = now_unix_ms();
        let created = now;
        let expires = created + MAX_ENVELOPE_LIFETIME_MS + 1000;
        assert_eq!(
            validate_timestamp_window(created, expires, now),
            Err(TimestampValidationError::LifetimeExceedsMax)
        );
    }

    #[test]
    fn dedupe_cache_insert_and_lookup() {
        let cache = RecentDeliveryCache::with_defaults();
        let k = DedupeKey::new(dummy_agent_id(1), [9; 16]);
        assert!(cache.lookup(&k).is_none());
        cache.insert(k, DmAckOutcome::Accepted);
        let hit = cache.lookup(&k).expect("cache hit");
        assert_eq!(hit.outcome, DmAckOutcome::Accepted);
    }

    #[test]
    fn dedupe_cache_insert_claims_slot_exactly_once() {
        // The atomic-claim contract that prevents dual-path (primary inbox +
        // legacy bus) double-delivery: the first insert claims the slot
        // (returns true); any later insert of the same key returns false so the
        // racing task skips delivery and only re-ACKs.
        let cache = RecentDeliveryCache::with_defaults();
        let k = DedupeKey::new(dummy_agent_id(1), [9; 16]);
        assert!(
            cache.insert(k, DmAckOutcome::Accepted),
            "first insert must claim the slot"
        );
        assert!(
            !cache.insert(k, DmAckOutcome::Accepted),
            "second insert of the same key must not re-claim"
        );
        // A different key is independently claimable.
        let k2 = DedupeKey::new(dummy_agent_id(2), [9; 16]);
        assert!(cache.insert(k2, DmAckOutcome::Accepted));
    }

    #[test]
    fn dedupe_cache_ttl_expiry() {
        let cache = RecentDeliveryCache::new(Duration::from_millis(50), 100);
        let k = DedupeKey::new(dummy_agent_id(1), [9; 16]);
        cache.insert(k, DmAckOutcome::Accepted);
        std::thread::sleep(Duration::from_millis(100));
        assert!(cache.lookup(&k).is_none());
    }

    #[test]
    fn build_payload_envelope_oversized_payload_is_payload_too_large() {
        // Issue #188: the size cap must be classified with its dedicated
        // variant (API answers 413), never `EnvelopeConstruction` (400).
        // Covers the relay-fallback path, which has no earlier size gate.
        let machine_kp = crate::identity::MachineKeypair::generate().expect("machine keypair");
        let machine_id = machine_kp.machine_id();
        let result = EnvelopeBuilder::build_payload_envelope(
            [1u8; 16],
            &AgentId([1u8; 32]),
            &machine_id,
            &machine_kp,
            &AgentId([3u8; 32]),
            // KEM key deliberately empty — the size check must fire first.
            &[],
            0,
            0,
            vec![0u8; MAX_PAYLOAD_BYTES + 1],
            |bytes| Ok(bytes.to_vec()),
        );
        assert!(
            matches!(
                result,
                Err(DmError::PayloadTooLarge { len, max, limit: DmPayloadLimit::LocalGossip })
                    if len == MAX_PAYLOAD_BYTES + 1 && max == MAX_PAYLOAD_BYTES
            ),
            "oversized payload must be PayloadTooLarge, got {result:?}"
        );
    }

    #[test]
    fn dm_caps_are_the_approved_values() {
        assert_eq!(MAX_PAYLOAD_BYTES, 256 * 1024);
        assert_eq!(MAX_ENVELOPE_BYTES, 272 * 1024);
        assert_eq!(BASELINE_MAX_PAYLOAD_BYTES, 48 * 1024);
        assert_eq!(BASELINE_MAX_ENVELOPE_BYTES, 64 * 1024);
        assert_eq!(
            DmCapabilities::v3_durable_gossip_ready(vec![1]).max_envelope_bytes,
            MAX_ENVELOPE_BYTES
        );
    }

    fn refused(len: usize, peer: Option<usize>) -> Option<(usize, DmPayloadLimit)> {
        match check_gossip_payload(&vec![b'a'; len], peer) {
            Ok(()) => None,
            Err(DmError::PayloadTooLarge {
                len: got,
                max,
                limit,
            }) => {
                assert_eq!(got, len);
                Some((max, limit))
            }
            Err(other) => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn gossip_payload_without_an_advert_is_capped_at_48_kib() {
        assert_eq!(refused(BASELINE_MAX_PAYLOAD_BYTES, None), None);
        assert_eq!(
            refused(BASELINE_MAX_PAYLOAD_BYTES + 1, None),
            Some((
                BASELINE_MAX_PAYLOAD_BYTES,
                DmPayloadLimit::PeerAdvertMissing
            ))
        );
    }

    #[test]
    fn gossip_payload_for_a_v068_peer_is_capped_at_48_kib() {
        let v068 = Some(65_536);
        assert_eq!(refused(BASELINE_MAX_PAYLOAD_BYTES, v068), None);
        assert_eq!(
            refused(BASELINE_MAX_PAYLOAD_BYTES + 1, v068),
            Some((
                BASELINE_MAX_PAYLOAD_BYTES,
                DmPayloadLimit::PeerAdvert {
                    max_envelope_bytes: 65_536
                }
            ))
        );
    }

    #[test]
    fn gossip_payload_follows_the_advert_up_to_the_local_cap() {
        assert_eq!(refused(MAX_PAYLOAD_BYTES, Some(MAX_ENVELOPE_BYTES)), None);
        assert_eq!(
            refused(100_000, Some(100_000 + ENVELOPE_OVERHEAD_BYTES)),
            None
        );
        assert_eq!(
            refused(100_001, Some(100_000 + ENVELOPE_OVERHEAD_BYTES)).map(|(max, _)| max),
            Some(100_000)
        );
        for peer in [
            None,
            Some(65_536),
            Some(MAX_ENVELOPE_BYTES),
            Some(usize::MAX),
        ] {
            assert_eq!(
                refused(MAX_PAYLOAD_BYTES + 1, peer),
                Some((MAX_PAYLOAD_BYTES, DmPayloadLimit::LocalGossip))
            );
        }
    }

    #[test]
    fn typed_carriers_keep_48_kib_but_the_predecessor_relay_does_not() {
        let frame = |prefix: &[u8]| {
            let mut payload = prefix.to_vec();
            payload.resize(BASELINE_MAX_PAYLOAD_BYTES + 1, b'a');
            payload
        };
        for prefix in [
            crate::negentropy_carrier::NEGENTROPY_SYNC_PREFIX,
            crate::leaf_protocol::LEAF_FILTER_PREFIX,
            crate::leaf_protocol::LEAF_LIGHTPUSH_PREFIX,
            crate::share_grant::SHARE_GRANT_DM_PREFIX,
        ] {
            assert!(matches!(
                check_gossip_payload(&frame(prefix), Some(MAX_ENVELOPE_BYTES)),
                Err(DmError::PayloadTooLarge {
                    max: BASELINE_MAX_PAYLOAD_BYTES,
                    limit: DmPayloadLimit::TypedCarrier,
                    ..
                })
            ));
        }
        let relay = frame(crate::dm_inbox::GROUP_PREDECESSOR_RELAY_DM_PREFIX);
        assert!(check_gossip_payload(&relay, Some(MAX_ENVELOPE_BYTES)).is_ok());
        assert!(check_gossip_payload(&relay, Some(65_536)).is_err());
    }

    #[test]
    fn payload_too_large_message_names_the_limit_and_the_file_transfer() {
        let message = |len, peer| {
            check_gossip_payload(&vec![b'a'; len], peer)
                .expect_err("over the cap")
                .to_string()
        };
        let local = message(MAX_PAYLOAD_BYTES + 1, Some(MAX_ENVELOPE_BYTES));
        assert!(local.contains("262144 (local gossip DM cap)"), "{local}");
        let peer = message(BASELINE_MAX_PAYLOAD_BYTES + 1, Some(65_536));
        assert!(
            peer.contains("49152 (recipient advertises max_envelope_bytes 65536)"),
            "{peer}"
        );
        let missing = message(BASELINE_MAX_PAYLOAD_BYTES + 1, None);
        assert!(missing.contains("no current verified"), "{missing}");
        for text in [local, peer, missing] {
            assert!(text.contains("POST /files/send"), "{text}");
            assert!(text.contains("x0x send-file"), "{text}");
        }
        assert_eq!(crate::files::DEFAULT_CHUNK_SIZE, 32 * 1024);
        assert_eq!(crate::files::MAX_TRANSFER_SIZE, 1 << 30);
    }

    #[test]
    fn validate_recipient_kem_key_rejects_garbage_accepts_real_key() {
        // Issue #188: empty / wrong-length cached keys are the transient
        // not-converged case the sender must classify as retryable
        // `RecipientKeyInvalid`, not `EnvelopeConstruction`.
        assert!(validate_recipient_kem_key(&[]).is_err());
        assert!(validate_recipient_kem_key(&[0xAAu8; 32]).is_err());
        let keypair = AgentKemKeypair::generate().expect("kem keypair");
        assert!(validate_recipient_kem_key(&keypair.public_bytes).is_ok());
    }

    #[test]
    fn dedupe_cache_lru_eviction() {
        let cache = RecentDeliveryCache::new(Duration::from_secs(600), 3);
        for i in 0..5u8 {
            cache.insert(
                DedupeKey::new(dummy_agent_id(i), [i; 16]),
                DmAckOutcome::Accepted,
            );
        }
        assert_eq!(cache.len(), 3);
        // Oldest two should be evicted.
        assert!(cache
            .lookup(&DedupeKey::new(dummy_agent_id(0), [0; 16]))
            .is_none());
        assert!(cache
            .lookup(&DedupeKey::new(dummy_agent_id(1), [1; 16]))
            .is_none());
        // Newest three should be present.
        for i in 2..5u8 {
            assert!(cache
                .lookup(&DedupeKey::new(dummy_agent_id(i), [i; 16]))
                .is_some());
        }
    }

    #[test]
    fn kem_payload_round_trip() {
        let kp = AgentKemKeypair::generate().expect("keygen");
        let rid = [7u8; 16];
        let sender = dummy_agent_id(1);
        let recipient = dummy_agent_id(2);
        let now = now_unix_ms();
        let plaintext = DmPlaintext {
            request_id: rid,
            payload: b"hello direct".to_vec(),
            content_type: Some("text/plain".to_string()),
        };
        let aad = build_aead_aad(&rid, &sender, &recipient, now);
        let ct = encrypt_payload(&kp.public_bytes, &plaintext, &aad).expect("encrypt");
        let decrypted = decrypt_payload(&kp, &ct, &aad).expect("decrypt");
        assert_eq!(decrypted.request_id, rid);
        assert_eq!(decrypted.payload, b"hello direct");
        assert_eq!(decrypted.content_type.as_deref(), Some("text/plain"));
    }

    #[test]
    fn kem_payload_aad_tamper_fails() {
        let kp = AgentKemKeypair::generate().expect("keygen");
        let rid = [7u8; 16];
        let sender = dummy_agent_id(1);
        let recipient = dummy_agent_id(2);
        let now = now_unix_ms();
        let plaintext = DmPlaintext {
            request_id: rid,
            payload: b"hi".to_vec(),
            content_type: None,
        };
        let aad = build_aead_aad(&rid, &sender, &recipient, now);
        let ct = encrypt_payload(&kp.public_bytes, &plaintext, &aad).expect("encrypt");
        // Flip one byte of AAD — decryption must fail.
        let mut bad_aad = aad.clone();
        bad_aad[0] ^= 1;
        assert!(decrypt_payload(&kp, &ct, &bad_aad).is_err());
    }

    #[test]
    fn inbox_topic_is_deterministic_and_unique() {
        let a = AgentId([1u8; 32]);
        let b = AgentId([2u8; 32]);
        let ta1 = dm_inbox_topic(&a);
        let ta2 = dm_inbox_topic(&a);
        let tb = dm_inbox_topic(&b);
        assert_eq!(ta1, ta2);
        assert_ne!(ta1, tb);
    }

    #[tokio::test]
    async fn build_payload_envelope_produces_verifiable_envelope() {
        // Why: X0X-0070b's `try_relay_fallback` and
        // `dm_send::send_via_gossip` both rely on this helper to produce
        // a fully signed envelope from raw inputs. The whole DM trust
        // model collapses if the returned envelope does not verify
        // against the sender's own ML-DSA-65 public key - pin it.
        use crate::gossip::SigningContext;
        use crate::groups::kem_envelope::AgentKemKeypair;
        use crate::identity::{AgentKeypair, MachineKeypair};

        let agent_kp = AgentKeypair::generate().expect("agent keypair");
        let machine_kp = MachineKeypair::generate().expect("machine keypair");
        let recipient_kem = AgentKemKeypair::generate().expect("recipient KEM keypair");
        let signing = SigningContext::from_keypair(&agent_kp);

        let sender = agent_kp.agent_id();
        let machine = machine_kp.machine_id();
        let recipient = AgentKeypair::generate()
            .expect("recipient agent keypair")
            .agent_id();
        let now = now_unix_ms();
        let request_id = [9u8; 16];

        let envelope = EnvelopeBuilder::build_payload_envelope(
            request_id,
            &sender,
            &machine,
            &machine_kp,
            &recipient,
            &recipient_kem.public_bytes,
            now,
            now + 60_000,
            b"hello-x0x-0070b".to_vec(),
            |bytes| signing.sign(bytes).map_err(|e| e.to_string()),
        )
        .expect("envelope build");

        assert_eq!(envelope.request_id, request_id);
        assert_eq!(envelope.sender_agent_id, *sender.as_bytes());
        assert_eq!(envelope.recipient_agent_id, *recipient.as_bytes());
        assert!(
            !envelope.signature.is_empty(),
            "build_payload_envelope must produce a non-empty signature"
        );
        // #213: the builder MUST attach a valid origin-machine attestation.
        let attested = envelope
            .verify_origin_attestation()
            .expect("attestation verifies")
            .expect("attestation present");
        assert_eq!(attested, machine);
        let signed_bytes = envelope.signed_bytes().expect("signed bytes");
        let sender_pub_bytes = agent_kp.to_bytes().0;
        let pubkey =
            ant_quic::MlDsaPublicKey::from_bytes(&sender_pub_bytes).expect("agent pubkey parse");
        let signature =
            ant_quic::crypto::raw_public_keys::pqc::MlDsaSignature::from_bytes(&envelope.signature)
                .expect("signature parse");
        ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(
            &pubkey,
            &signed_bytes,
            &signature,
        )
        .expect("envelope signature must verify against the sender's public key");
    }

    #[test]
    fn envelope_wire_round_trip() {
        let ack_body = EnvelopeBuilder::build_ack_body([3u8; 16], DmAckOutcome::Accepted);
        let env = DmEnvelope {
            protocol_version: DM_PROTOCOL_VERSION,
            request_id: [5u8; 16],
            sender_agent_id: dummy_agent_id(1),
            sender_machine_id: dummy_agent_id(11),
            recipient_agent_id: dummy_agent_id(2),
            created_at_unix_ms: now_unix_ms(),
            expires_at_unix_ms: now_unix_ms() + 120_000,
            body: ack_body,
            signature: vec![0u8; 64],
            origin_attestation: None,
        };
        let bytes = env.to_wire_bytes().expect("encode");
        let back = DmEnvelope::from_wire_bytes(&bytes).expect("decode");
        assert_eq!(back.request_id, env.request_id);
        assert_eq!(back.sender_agent_id, env.sender_agent_id);
        match back.body {
            DmBody::Ack(a) => {
                assert_eq!(a.acks_request_id, [3u8; 16]);
                assert_eq!(a.outcome, DmAckOutcome::Accepted);
            }
            DmBody::Payload(_) => panic!("expected Ack body"),
        }
    }

    #[test]
    fn envelope_oversized_rejected() {
        let bytes = vec![0u8; MAX_ENVELOPE_BYTES + 1];
        assert!(DmEnvelope::from_wire_bytes(&bytes).is_err());
    }

    #[test]
    fn backoff_exponential_schedule() {
        let base = Duration::from_secs(10);
        let b = BackoffPolicy::ExponentialFromTimeout { factor: 2 };
        assert_eq!(b.delay(base, 0), Duration::from_secs(10));
        assert_eq!(b.delay(base, 1), Duration::from_secs(20));
        assert_eq!(b.delay(base, 2), Duration::from_secs(40));
    }

    #[test]
    fn adaptive_dm_attempt_timeout_uses_rtt_with_floor_and_ceiling() {
        assert_eq!(dm_attempt_timeout(Some(10)), Duration::from_millis(500));
        assert_eq!(dm_attempt_timeout(Some(50)), Duration::from_millis(800));
        assert_eq!(dm_attempt_timeout(None), Duration::from_secs(4));
        assert_eq!(dm_attempt_timeout(Some(0)), Duration::from_secs(4));
        assert_eq!(dm_attempt_timeout(Some(10_000)), Duration::from_secs(30));
    }

    #[test]
    fn default_dm_send_config_is_adaptive() {
        let cfg = DmSendConfig::default();
        assert_eq!(cfg.timeout_per_attempt, dm_attempt_timeout(None));
        assert!(matches!(
            cfg.backoff,
            BackoffPolicy::ExponentialFromTimeout { factor: 2 }
        ));
        assert!(!cfg.stop_fallback_on_raw_error);
    }

    #[test]
    fn default_dm_send_config_prefers_raw_quic_like_the_http_api() {
        // Why (#2187): the library default must match the `POST /direct/send`
        // product path on BOTH halves: raw QUIC preferred
        // (`body_bool_default_true`) AND the receive-pipeline ACK. Raw QUIC
        // without the ACK would silently weaken delivery to fire-and-forget.
        let cfg = DmSendConfig::default();
        assert!(cfg.prefer_raw_quic_if_connected);
        // #2187: the plain default never dials for the preferred raw attempt.
        assert!(!cfg.dial_for_raw_quic);
        assert_eq!(
            cfg.raw_quic_receive_ack_timeout,
            Some(DEFAULT_RAW_QUIC_RECEIVE_ACK_TIMEOUT)
        );
        assert_eq!(DEFAULT_RAW_QUIC_RECEIVE_ACK_TIMEOUT, Duration::from_secs(8));
        assert!(!cfg.require_gossip);
        assert!(!cfg.require_durable_app_ack);
    }

    /// #461 phase 1: the winning authenticated ACK's ingress is stamped;
    /// first-valid-matching-ACK wins in BOTH arrival orders, and a losing
    /// second attempt stamps nothing.
    #[test]
    fn in_flight_acks_stamp_winning_ingress_both_orders() {
        let acks = InFlightAcks::new();
        let recipient = AgentId([9u8; 32]);
        let machine = MachineId([8u8; 32]);
        let rid = [3u8; 16];

        // Direct first, subscription second.
        let (rx, cell) =
            acks.register_for_protocol_with_provenance(rid, 2, recipient, Some(machine));
        assert!(acks.resolve_for_ingress(
            &rid,
            2,
            recipient,
            machine,
            DmAckOutcome::Accepted,
            DmAckIngress::DirectTyped
        ));
        assert!(!acks.resolve_for_ingress(
            &rid,
            2,
            recipient,
            machine,
            DmAckOutcome::Accepted,
            DmAckIngress::Subscription
        ));
        let outcome = tokio::runtime::Runtime::new().expect("rt").block_on(rx);
        assert_eq!(outcome.expect("ok"), DmAckOutcome::Accepted);
        assert_eq!(*cell.lock().expect("cell"), Some(DmAckIngress::DirectTyped));

        // Subscription first, direct second.
        let (rx, cell) =
            acks.register_for_protocol_with_provenance(rid, 2, recipient, Some(machine));
        assert!(acks.resolve_for_ingress(
            &rid,
            2,
            recipient,
            machine,
            DmAckOutcome::Accepted,
            DmAckIngress::Subscription
        ));
        assert!(!acks.resolve_for_ingress(
            &rid,
            2,
            recipient,
            machine,
            DmAckOutcome::Accepted,
            DmAckIngress::DirectTyped
        ));
        let outcome = tokio::runtime::Runtime::new().expect("rt").block_on(rx);
        assert_eq!(outcome.expect("ok"), DmAckOutcome::Accepted);
        assert_eq!(
            *cell.lock().expect("cell"),
            Some(DmAckIngress::Subscription)
        );
    }

    /// #461 phase 1: an invalid (wrong-binding) ACK attempt resolves nothing
    /// and stamps nothing; the subsequent VALID ACK wins and its ingress is
    /// reported. A resolution without an ingress stamp leaves unknown as
    /// `None` — never fabricated.
    #[test]
    fn in_flight_acks_invalid_first_then_valid_and_unknown_stays_none() {
        let acks = InFlightAcks::new();
        let recipient = AgentId([9u8; 32]);
        let machine = MachineId([8u8; 32]);
        let wrong_machine = MachineId([7u8; 32]);
        let rid = [4u8; 16];

        let (rx, cell) =
            acks.register_for_protocol_with_provenance(rid, 2, recipient, Some(machine));
        // Wrong machine: binding fails, no stamp, waiter still pending.
        assert!(!acks.resolve_for_ingress(
            &rid,
            2,
            recipient,
            wrong_machine,
            DmAckOutcome::Accepted,
            DmAckIngress::DirectTyped
        ));
        assert_eq!(*cell.lock().expect("cell"), None);
        // Valid ACK over the subscription transport wins.
        assert!(acks.resolve_for_ingress(
            &rid,
            2,
            recipient,
            machine,
            DmAckOutcome::Accepted,
            DmAckIngress::Subscription
        ));
        let outcome = tokio::runtime::Runtime::new().expect("rt").block_on(rx);
        assert_eq!(outcome.expect("ok"), DmAckOutcome::Accepted);
        assert_eq!(
            *cell.lock().expect("cell"),
            Some(DmAckIngress::Subscription)
        );

        // Unstamped resolution (legacy/public API path): unknown stays None.
        let (rx, cell) =
            acks.register_for_protocol_with_provenance(rid, 2, recipient, Some(machine));
        assert!(acks.resolve_for_protocol(&rid, 2, recipient, machine, DmAckOutcome::Accepted));
        let outcome = tokio::runtime::Runtime::new().expect("rt").block_on(rx);
        assert_eq!(outcome.expect("ok"), DmAckOutcome::Accepted);
        assert_eq!(*cell.lock().expect("cell"), None);
    }

    #[test]
    fn in_flight_acks_resolve_and_cancel() {
        let acks = InFlightAcks::new();
        let recipient = AgentId([9u8; 32]);
        let machine = MachineId([8u8; 32]);
        let rid = [1u8; 16];
        let rx = acks.register(rid, recipient, Some(machine));
        assert!(acks.resolve(&rid, recipient, machine, DmAckOutcome::Accepted));
        let received = tokio::runtime::Runtime::new().expect("rt").block_on(rx);
        assert_eq!(received.expect("ok"), DmAckOutcome::Accepted);
        // Second resolve → no-op.
        assert!(!acks.resolve(&rid, recipient, machine, DmAckOutcome::Accepted));

        // Cancellation path.
        let rid2 = [2u8; 16];
        let _rx2 = acks.register(rid2, recipient, Some(machine));
        acks.cancel(&rid2);
        assert_eq!(acks.outstanding(), 0);
    }

    /// ADR 0030 §2: a v1 ACK asserts level-2 enqueue. If it could satisfy a
    /// waiter registered for v2 the sender would report a durable receipt the
    /// recipient never made — the exact silent-degradation class the protocol
    /// exists to remove. The version match is therefore exact, not `>=`.
    #[test]
    fn v1_ack_cannot_resolve_a_v2_waiter() {
        let acks = InFlightAcks::new();
        let recipient = AgentId([0x21; 32]);
        let machine = MachineId([0x22; 32]);
        let rid = [0x23; 16];
        let mut rx =
            acks.register_for_protocol(rid, DM_PROTOCOL_DURABLE_ACK, recipient, Some(machine));

        assert!(
            !acks.resolve_for_protocol(
                &rid,
                DM_PROTOCOL_V1,
                recipient,
                machine,
                DmAckOutcome::Accepted,
            ),
            "a v1 ACK must not satisfy a durable v2 waiter"
        );
        assert!(rx.try_recv().is_err(), "the waiter must still be pending");
        assert_eq!(acks.outstanding(), 1);

        assert!(acks.resolve_for_protocol(
            &rid,
            DM_PROTOCOL_DURABLE_ACK,
            recipient,
            machine,
            DmAckOutcome::Accepted,
        ));
        assert_eq!(rx.try_recv().expect("resolved"), DmAckOutcome::Accepted);
    }

    /// The waiter is bound to the exact signed-advert machine, so a second
    /// daemon running the same agent identity cannot answer for it.
    #[test]
    fn ack_from_a_different_machine_cannot_resolve_a_bound_waiter() {
        let acks = InFlightAcks::new();
        let recipient = AgentId([0x31; 32]);
        let bound_machine = MachineId([0x32; 32]);
        let other_machine = MachineId([0x33; 32]);
        let rid = [0x34; 16];
        let mut rx = acks.register_for_protocol(
            rid,
            DM_PROTOCOL_DURABLE_ACK,
            recipient,
            Some(bound_machine),
        );

        assert!(!acks.resolve_for_protocol(
            &rid,
            DM_PROTOCOL_DURABLE_ACK,
            recipient,
            other_machine,
            DmAckOutcome::Accepted,
        ));
        assert!(!acks.resolve_for_protocol(
            &rid,
            DM_PROTOCOL_DURABLE_ACK,
            AgentId([0x35; 32]),
            bound_machine,
            DmAckOutcome::Accepted,
        ));
        assert!(rx.try_recv().is_err());
        assert_eq!(acks.outstanding(), 1);
    }

    /// Legacy v1 sends have no signed machine binding to pin, so they accept
    /// any machine of the expected recipient agent — unchanged from pre-0030
    /// behaviour.
    #[test]
    fn unbound_v1_waiter_accepts_any_machine_of_the_expected_agent() {
        let acks = InFlightAcks::new();
        let recipient = AgentId([0x41; 32]);
        let rid = [0x42; 16];
        let mut rx = acks.register(rid, recipient, None);

        assert!(acks.resolve(
            &rid,
            recipient,
            MachineId([0x43; 32]),
            DmAckOutcome::Accepted,
        ));
        assert_eq!(rx.try_recv().expect("resolved"), DmAckOutcome::Accepted);
    }

    /// A strict send must be able to negotiate v2 on the wire while the
    /// default builder keeps stamping v1 for every existing caller — a v1/0.37
    /// receiver's ceiling would otherwise drop all traffic from this build.
    #[test]
    fn payload_envelope_defaults_to_v1_and_rejects_versions_above_the_ceiling() {
        use crate::gossip::SigningContext;
        use crate::identity::{AgentKeypair, MachineKeypair};

        let agent = AgentKeypair::generate().expect("agent keygen");
        let machine = MachineKeypair::generate().expect("machine keygen");
        let recipient_kem = AgentKemKeypair::generate().expect("kem keygen");
        let signing = SigningContext::from_keypair(&agent);
        let recipient = AgentId([0x51; 32]);
        let now = now_unix_ms();

        let build = |version: Option<u16>| {
            let sign = |bytes: &[u8]| signing.sign(bytes).map_err(|e| e.to_string());
            match version {
                None => EnvelopeBuilder::build_payload_envelope(
                    [0x52; 16],
                    &agent.agent_id(),
                    &machine.machine_id(),
                    &machine,
                    &recipient,
                    &recipient_kem.public_bytes,
                    now,
                    now + 60_000,
                    b"hello".to_vec(),
                    sign,
                ),
                Some(version) => EnvelopeBuilder::build_payload_envelope_with_version(
                    version,
                    [0x52; 16],
                    &agent.agent_id(),
                    &machine.machine_id(),
                    &machine,
                    &recipient,
                    &recipient_kem.public_bytes,
                    now,
                    now + 60_000,
                    b"hello".to_vec(),
                    sign,
                ),
            }
        };

        assert_eq!(
            build(None).expect("default build").protocol_version,
            DM_PROTOCOL_V1,
            "existing callers must keep emitting v1 envelopes"
        );
        assert_eq!(
            build(Some(DM_PROTOCOL_DURABLE_ACK))
                .expect("v2 build")
                .protocol_version,
            DM_PROTOCOL_DURABLE_ACK
        );
        assert!(matches!(
            build(Some(DM_PROTOCOL_VERSION + 1)),
            Err(DmError::EnvelopeConstruction(_))
        ));
        assert!(matches!(
            build(Some(0)),
            Err(DmError::EnvelopeConstruction(_))
        ));
    }

    // ── Issue #213: origin-machine attestation ────────────────────────

    /// The pre-#213 envelope shape. Old receivers decode new wire bytes
    /// with THIS struct: postcard stops after `signature` and ignores the
    /// trailing attestation. Kept in sync with the historical shape — if
    /// `DmEnvelope` fields change, update this mirror.
    #[derive(Debug, Serialize, Deserialize)]
    struct DmEnvelopeLegacy {
        protocol_version: u16,
        request_id: [u8; 16],
        sender_agent_id: [u8; 32],
        sender_machine_id: [u8; 32],
        recipient_agent_id: [u8; 32],
        created_at_unix_ms: u64,
        expires_at_unix_ms: u64,
        body: DmBody,
        signature: Vec<u8>,
    }

    /// Build a fully-signed, attested payload envelope + the owning keys.
    fn attested_fixture() -> (
        DmEnvelope,
        crate::identity::AgentKeypair,
        crate::identity::MachineKeypair,
    ) {
        use crate::gossip::SigningContext;
        use crate::groups::kem_envelope::AgentKemKeypair;
        use crate::identity::{AgentKeypair, MachineKeypair};

        let agent_kp = AgentKeypair::generate().expect("agent keypair");
        let machine_kp = MachineKeypair::generate().expect("machine keypair");
        let recipient_kem = AgentKemKeypair::generate().expect("recipient KEM");
        let recipient = AgentKeypair::generate().expect("recipient").agent_id();
        let signing = SigningContext::from_keypair(&agent_kp);
        let now = now_unix_ms();
        let envelope = EnvelopeBuilder::build_payload_envelope(
            [7u8; 16],
            &agent_kp.agent_id(),
            &machine_kp.machine_id(),
            &machine_kp,
            &recipient,
            &recipient_kem.public_bytes,
            now,
            now + 60_000,
            b"attested".to_vec(),
            |bytes| signing.sign(bytes).map_err(|e| e.to_string()),
        )
        .expect("envelope build");
        (envelope, agent_kp, machine_kp)
    }

    #[test]
    fn attestation_verifies_and_returns_attested_machine() {
        let (envelope, _agent, machine) = attested_fixture();
        let attested = envelope
            .verify_origin_attestation()
            .expect("verify")
            .expect("present");
        assert_eq!(attested, machine.machine_id());
    }

    #[test]
    fn attestation_absent_decodes_as_none() {
        let env = DmEnvelope {
            protocol_version: DM_PROTOCOL_VERSION,
            request_id: [5u8; 16],
            sender_agent_id: dummy_agent_id(1),
            sender_machine_id: dummy_agent_id(11),
            recipient_agent_id: dummy_agent_id(2),
            created_at_unix_ms: now_unix_ms(),
            expires_at_unix_ms: now_unix_ms() + 120_000,
            body: EnvelopeBuilder::build_ack_body([3u8; 16], DmAckOutcome::Accepted),
            signature: vec![0u8; 64],
            origin_attestation: None,
        };
        assert_eq!(env.verify_origin_attestation(), Ok(None));
    }

    #[test]
    fn attestation_rejects_unsupported_version() {
        let (mut envelope, _agent, _machine) = attested_fixture();
        let attestation = envelope.origin_attestation.as_mut().expect("attested");
        attestation.attestation_version = DM_ORIGIN_ATTESTATION_VERSION + 1;
        assert_eq!(
            envelope.verify_origin_attestation(),
            Err(OriginAttestationError::UnsupportedVersion(
                DM_ORIGIN_ATTESTATION_VERSION + 1
            ))
        );
    }

    #[test]
    fn attestation_rejects_field_mismatch() {
        let (mut envelope, _agent, _machine) = attested_fixture();
        envelope.request_id = [8u8; 16]; // attestation still names [7; 16]
        assert_eq!(
            envelope.verify_origin_attestation(),
            Err(OriginAttestationError::EnvelopeMismatch)
        );
    }

    #[test]
    fn attestation_rejects_malformed_machine_key() {
        let (mut envelope, _agent, _machine) = attested_fixture();
        let attestation = envelope.origin_attestation.as_mut().expect("attested");
        attestation.machine_public_key = vec![0u8; 7];
        assert_eq!(
            envelope.verify_origin_attestation(),
            Err(OriginAttestationError::MalformedPublicKey)
        );
    }

    #[test]
    fn attestation_rejects_key_binding_mismatch() {
        use crate::identity::MachineKeypair;
        let (mut envelope, _agent, _machine) = attested_fixture();
        let other = MachineKeypair::generate().expect("other machine");
        let attestation = envelope.origin_attestation.as_mut().expect("attested");
        attestation.machine_public_key = other.public_key().as_bytes().to_vec();
        assert_eq!(
            envelope.verify_origin_attestation(),
            Err(OriginAttestationError::KeyBindingMismatch)
        );
    }

    #[test]
    fn attestation_rejects_bad_signature() {
        let (mut envelope, _agent, _machine) = attested_fixture();
        let attestation = envelope.origin_attestation.as_mut().expect("attested");
        // Valid-length, wrong-content signature.
        attestation.signature = vec![0u8; 3293];
        assert_eq!(
            envelope.verify_origin_attestation(),
            Err(OriginAttestationError::SignatureInvalid)
        );
        // Empty signature is also invalid.
        let attestation = envelope.origin_attestation.as_mut().expect("attested");
        attestation.signature = Vec::new();
        assert_eq!(
            envelope.verify_origin_attestation(),
            Err(OriginAttestationError::SignatureInvalid)
        );
    }

    /// Mixed-version: a NEW (attested) envelope MUST decode under the OLD
    /// struct shape — the old receiver skips the trailing attestation and
    /// the agent signature still verifies. This is the wire-level proof
    /// that the additive field does not break pre-#213 receivers.
    #[test]
    fn old_receiver_skips_attestation_field() {
        let (envelope, agent_kp, _machine) = attested_fixture();
        assert!(envelope.origin_attestation.is_some());
        let wire = envelope.to_wire_bytes().expect("encode");

        let legacy: DmEnvelopeLegacy =
            postcard::from_bytes(&wire).expect("old receivers must decode new envelopes");
        assert_eq!(legacy.request_id, envelope.request_id);
        assert_eq!(legacy.sender_machine_id, envelope.sender_machine_id);
        assert_eq!(legacy.signature, envelope.signature);

        // The agent signature scope is unchanged: verifying the legacy
        // decode against the legacy signed-bytes layout MUST succeed.
        let legacy_signed = {
            let body_bytes = postcard::to_stdvec(&legacy.body).expect("body");
            let mut out = Vec::new();
            out.extend_from_slice(b"x0x-dm-v1");
            out.extend_from_slice(&legacy.protocol_version.to_be_bytes());
            out.extend_from_slice(&legacy.request_id);
            out.extend_from_slice(&legacy.sender_agent_id);
            out.extend_from_slice(&legacy.sender_machine_id);
            out.extend_from_slice(&legacy.recipient_agent_id);
            out.extend_from_slice(&legacy.created_at_unix_ms.to_be_bytes());
            out.extend_from_slice(&legacy.expires_at_unix_ms.to_be_bytes());
            out.extend_from_slice(&body_bytes);
            out
        };
        let pubkey =
            ant_quic::MlDsaPublicKey::from_bytes(agent_kp.public_key().as_bytes()).expect("pubkey");
        let sig =
            ant_quic::crypto::raw_public_keys::pqc::MlDsaSignature::from_bytes(&legacy.signature)
                .expect("sig");
        ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(&pubkey, &legacy_signed, &sig)
            .expect("old-shape signed bytes must verify against the agent key");
    }

    /// Mixed-version reverse: OLD wire bytes (no trailing attestation) MUST
    /// decode under the NEW struct with `origin_attestation == None`.
    #[test]
    fn new_receiver_tolerates_missing_attestation() {
        let legacy = DmEnvelopeLegacy {
            protocol_version: DM_PROTOCOL_VERSION,
            request_id: [9u8; 16],
            sender_agent_id: dummy_agent_id(3),
            sender_machine_id: dummy_agent_id(13),
            recipient_agent_id: dummy_agent_id(4),
            created_at_unix_ms: now_unix_ms(),
            expires_at_unix_ms: now_unix_ms() + 60_000,
            body: EnvelopeBuilder::build_ack_body([1u8; 16], DmAckOutcome::Accepted),
            signature: vec![0u8; 32],
        };
        let wire = postcard::to_stdvec(&legacy).expect("encode legacy");
        let decoded =
            DmEnvelope::from_wire_bytes(&wire).expect("new receivers must decode old envelopes");
        assert_eq!(decoded.origin_attestation, None);
        assert_eq!(decoded.request_id, [9u8; 16]);
    }

    /// #336 phase 1: a 17s send must name which of the three stages ate the
    /// budget. The numbers here are a fixture, not an SLA.
    #[test]
    fn a_seventeen_second_send_names_which_stage_ate_the_budget() {
        let stages = DurableSendStages {
            strict_gate_ms: 12_400,
            publish_ms: 800,
            ack_wait_ms: 3_800,
            elapsed_ms: 17_000,
        };
        assert_eq!(stages.sum_ms(), 17_000);
        assert_eq!(stages.budget_stage(), "strict_gate_ms");
        assert_eq!(stages.sum_ms(), stages.elapsed_ms);

        let publish_bound = DurableSendStages {
            strict_gate_ms: 200,
            publish_ms: 16_000,
            ack_wait_ms: 800,
            elapsed_ms: 17_000,
        };
        assert_eq!(publish_bound.budget_stage(), "publish_ms");

        let ack_bound = DurableSendStages {
            strict_gate_ms: 200,
            publish_ms: 300,
            ack_wait_ms: 16_500,
            elapsed_ms: 17_000,
        };
        assert_eq!(ack_bound.budget_stage(), "ack_wait_ms");
    }

    #[tokio::test]
    async fn inner_timeout_reason_published_and_waited_is_ack_timeout() {
        use super::TimeoutReason;
        use std::sync::atomic::{AtomicBool, Ordering};
        let probed = AtomicBool::new(false);
        let probe = async {
            probed.store(true, Ordering::SeqCst);
            false
        };
        assert_eq!(
            TimeoutReason::for_inner_timeout(false, 24_000, probe).await,
            TimeoutReason::AckTimeout
        );
        assert!(!probed.load(Ordering::SeqCst));
        assert_eq!(
            TimeoutReason::for_inner_timeout(false, 1, async { true }).await,
            TimeoutReason::AckTimeout
        );
    }

    #[tokio::test]
    async fn inner_timeout_reason_without_ack_wait_keeps_live_path_rule() {
        use super::TimeoutReason;
        assert_eq!(
            TimeoutReason::for_inner_timeout(false, 0, async { false }).await,
            TimeoutReason::NoLivePath
        );
        assert_eq!(
            TimeoutReason::for_inner_timeout(false, 0, async { true }).await,
            TimeoutReason::AckTimeout
        );
    }

    #[tokio::test]
    async fn inner_timeout_reason_advert_expired_wins() {
        use super::TimeoutReason;
        for (ack_wait_ms, live) in [(0, false), (0, true), (24_000, false), (24_000, true)] {
            assert_eq!(
                TimeoutReason::for_inner_timeout(true, ack_wait_ms, async move { live }).await,
                TimeoutReason::AdvertExpired
            );
        }
    }

    /// #336 phase 1: attaching stage timers must not change the Timeout
    /// Display string that clients already parse from `detail`.
    #[test]
    fn timeout_display_omits_stage_timers() {
        let err = DmError::Timeout {
            retries: 1,
            elapsed: Duration::from_secs(16),
            reason: TimeoutReason::AckTimeout,
            stages: None,
        };
        assert_eq!(err.to_string(), "timed out after 1 retries over 16s");
    }

    /// #1109 ledger fixture: a durable (v2) waiter bound to one agent and
    /// machine.
    fn issue1109_v2_waiter(
        acks: &super::InFlightAcks,
        rid: [u8; 16],
    ) -> tokio::sync::oneshot::Receiver<DmAckOutcome> {
        acks.register_for_protocol(
            rid,
            DM_PROTOCOL_DURABLE_ACK,
            AgentId([0x31; 32]),
            Some(MachineId([0x32; 32])),
        )
    }

    /// #1109: a v2 ACK that arrives after the send gave up (the 504 case)
    /// is recorded as `delivered_late` instead of being discarded. The
    /// resolve call still returns false: no waiter was resolved.
    #[test]
    fn issue1109_late_v2_ack_after_give_up_reads_delivered_late() {
        let acks = super::InFlightAcks::new();
        let rid = [0x11; 16];
        let _rx = issue1109_v2_waiter(&acks, rid);
        assert_eq!(acks.receipt_status(&rid), super::DmReceiptStatus::Pending);
        acks.abandon(&rid);
        assert_eq!(acks.outstanding(), 0, "the waiter itself is gone");
        assert_eq!(acks.receipt_status(&rid), super::DmReceiptStatus::Pending);
        assert!(!acks.resolve_for_ingress(
            &rid,
            DM_PROTOCOL_DURABLE_ACK,
            AgentId([0x31; 32]),
            MachineId([0x32; 32]),
            DmAckOutcome::Accepted,
            super::DmAckIngress::Subscription,
        ));
        assert_eq!(
            acks.receipt_status(&rid),
            super::DmReceiptStatus::DeliveredLate
        );
    }

    /// WHY: #1109 a receipt names the bytes it proves delivered, so a later
    /// send of other bytes under the same logical id cannot claim it.
    #[test]
    fn issue1109_late_receipt_keeps_the_payload_digest() {
        let acks = super::InFlightAcks::new();
        let rid = [0x1a; 16];
        let _rx = issue1109_v2_waiter(&acks, rid);
        assert_eq!(acks.receipt_digest(&rid), None);
        acks.set_payload_digest(&rid, [0xd1; 32]);
        assert_eq!(acks.receipt_digest(&rid), Some([0xd1; 32]));
        acks.abandon(&rid);
        assert!(!acks.resolve_for_ingress(
            &rid,
            DM_PROTOCOL_DURABLE_ACK,
            AgentId([0x31; 32]),
            MachineId([0x32; 32]),
            DmAckOutcome::Accepted,
            super::DmAckIngress::Subscription,
        ));
        assert_eq!(
            acks.receipt_status(&rid),
            super::DmReceiptStatus::DeliveredLate
        );
        assert_eq!(acks.receipt_digest(&rid), Some([0xd1; 32]));
        assert_eq!(acks.receipt_digest(&[0x1b; 16]), None);
    }

    /// WHY: #2007 the outbox persists the machine a durable send was pinned
    /// to, so the ledger must name it while the waiter is open and after the
    /// sender gave up.
    #[test]
    fn issue2007_receipt_names_the_pinned_machine() {
        let acks = super::InFlightAcks::new();
        let rid = [0x1c; 16];
        assert_eq!(acks.receipt_machine(&rid), None);
        let _rx = issue1109_v2_waiter(&acks, rid);
        assert_eq!(acks.receipt_machine(&rid), Some(MachineId([0x32; 32])));
        acks.abandon(&rid);
        assert_eq!(acks.receipt_machine(&rid), Some(MachineId([0x32; 32])));
        assert_eq!(acks.receipt_machine(&[0x1d; 16]), None);
    }

    /// WHY: #1109 S2 an accepted v2 ACK with no waiter is offered to the
    /// outbox, also when a resend left a pending tombstone; a v1 ACK, a
    /// refusal, or a repeat for a request already `delivered` is not.
    #[test]
    fn issue1109_orphan_v2_ack_is_signalled_unless_already_delivered() {
        let acks = super::InFlightAcks::new();
        let mut rx = acks.subscribe_orphan_acks();
        let (agent, machine) = (AgentId([0x41; 32]), MachineId([0x42; 32]));
        let resolve = |rid: [u8; 16], version: u16, outcome: DmAckOutcome| {
            acks.resolve_for_ingress(
                &rid,
                version,
                agent,
                machine,
                outcome,
                super::DmAckIngress::Subscription,
            )
        };
        assert!(!resolve(
            [0x21; 16],
            DM_PROTOCOL_DURABLE_ACK,
            DmAckOutcome::Accepted
        ));
        assert_eq!(
            rx.try_recv().expect("signalled"),
            super::OrphanDurableAck {
                request_id: [0x21; 16],
                sender: agent,
                machine,
            }
        );
        assert!(!resolve(
            [0x22; 16],
            super::DM_PROTOCOL_V1,
            DmAckOutcome::Accepted
        ));
        assert!(!resolve(
            [0x23; 16],
            DM_PROTOCOL_DURABLE_ACK,
            DmAckOutcome::RejectedByPolicy {
                reason: "no".to_string()
            }
        ));
        let _rx = issue1109_v2_waiter(&acks, [0x24; 16]);
        acks.abandon(&[0x24; 16]);
        assert!(!resolve(
            [0x24; 16],
            DM_PROTOCOL_DURABLE_ACK,
            DmAckOutcome::Accepted
        ));
        assert_eq!(
            rx.try_recv()
                .expect("pending tombstone is offered")
                .request_id,
            [0x24; 16]
        );
        let _delivered =
            acks.register_for_protocol([0x25; 16], DM_PROTOCOL_DURABLE_ACK, agent, Some(machine));
        assert!(resolve(
            [0x25; 16],
            DM_PROTOCOL_DURABLE_ACK,
            DmAckOutcome::Accepted
        ));
        assert!(!resolve(
            [0x25; 16],
            DM_PROTOCOL_DURABLE_ACK,
            DmAckOutcome::Accepted
        ));
        assert!(rx.try_recv().is_err(), "nothing else was signalled");
    }

    #[test]
    fn late_ack_after_resend_timeout_reaches_orphan_stream_and_receipt_ledger() {
        let acks = super::InFlightAcks::new();
        let mut orphan_rx = acks.subscribe_orphan_acks();
        let rid = [0x95; 16];
        let (peer, machine) = (AgentId([0x41; 32]), MachineId([0x42; 32]));
        let resolve = |sender: AgentId, outcome: DmAckOutcome| {
            acks.resolve_for_ingress(
                &rid,
                DM_PROTOCOL_DURABLE_ACK,
                sender,
                machine,
                outcome,
                super::DmAckIngress::Subscription,
            )
        };
        let _first = acks.register_for_protocol(rid, DM_PROTOCOL_DURABLE_ACK, peer, Some(machine));
        assert!(resolve(
            peer,
            DmAckOutcome::RejectedByPolicy {
                reason: crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
            }
        ));
        let _resend = acks.register_for_protocol(rid, DM_PROTOCOL_DURABLE_ACK, peer, Some(machine));
        acks.abandon(&rid);
        assert_eq!(acks.receipt_status(&rid), super::DmReceiptStatus::Pending);

        assert!(!resolve(AgentId([0x99; 32]), DmAckOutcome::Accepted));
        assert!(
            !acks.queued_approval_accepted(&rid),
            "another agent on the same machine cannot mark the approval"
        );
        assert_eq!(orphan_rx.try_recv().expect("offered").sender.0, [0x99; 32]);

        assert!(!resolve(peer, DmAckOutcome::Accepted));
        assert_eq!(
            acks.receipt_status(&rid),
            super::DmReceiptStatus::DeliveredLate
        );
        assert!(acks.queued_approval_accepted(&rid));
        assert_eq!(
            orphan_rx.try_recv().expect("late ACK offered to outbox"),
            super::OrphanDurableAck {
                request_id: rid,
                sender: peer,
                machine,
            }
        );
    }

    /// #1109 risk: a tombstone keeps the exact ACK binding. A late ACK from
    /// another agent, another machine, or under v1 semantics never turns it
    /// into a delivery; nor does a late refusal.
    #[test]
    fn issue1109_tombstone_refuses_a_mismatched_late_ack() {
        let acks = super::InFlightAcks::new();
        let rid = [0x12; 16];
        let _rx = issue1109_v2_waiter(&acks, rid);
        acks.abandon(&rid);
        for (protocol, sender, machine, outcome) in [
            (
                DM_PROTOCOL_DURABLE_ACK,
                AgentId([0x99; 32]),
                MachineId([0x32; 32]),
                DmAckOutcome::Accepted,
            ),
            (
                DM_PROTOCOL_DURABLE_ACK,
                AgentId([0x31; 32]),
                MachineId([0x99; 32]),
                DmAckOutcome::Accepted,
            ),
            (
                DM_PROTOCOL_V1,
                AgentId([0x31; 32]),
                MachineId([0x32; 32]),
                DmAckOutcome::Accepted,
            ),
            (
                DM_PROTOCOL_DURABLE_ACK,
                AgentId([0x31; 32]),
                MachineId([0x32; 32]),
                DmAckOutcome::RejectedByPolicy {
                    reason: "late refusal".to_string(),
                },
            ),
        ] {
            assert!(!acks.resolve_for_protocol(&rid, protocol, sender, machine, outcome));
            assert_eq!(acks.receipt_status(&rid), super::DmReceiptStatus::Pending);
        }
    }

    /// #1109: an ACK inside the budget reads `delivered`; a later resend under
    /// the same logical id that gives up does not hide that proof behind a
    /// fresh `pending`.
    #[test]
    fn issue1109_in_budget_delivery_survives_a_resend_give_up() {
        let acks = super::InFlightAcks::new();
        let rid = [0x13; 16];
        let _rx = issue1109_v2_waiter(&acks, rid);
        assert!(acks.resolve_for_protocol(
            &rid,
            DM_PROTOCOL_DURABLE_ACK,
            AgentId([0x31; 32]),
            MachineId([0x32; 32]),
            DmAckOutcome::Accepted,
        ));
        assert_eq!(acks.receipt_status(&rid), super::DmReceiptStatus::Delivered);
        let _rx2 = issue1109_v2_waiter(&acks, rid);
        assert_eq!(
            acks.receipt_status(&rid),
            super::DmReceiptStatus::Delivered,
            "a recorded delivery wins over an open resend waiter"
        );
        acks.abandon(&rid);
        assert_eq!(acks.receipt_status(&rid), super::DmReceiptStatus::Delivered);
    }

    /// #1109: v1 sends carry no durable receipt, so giving up leaves no
    /// record and a late v1 ACK records nothing.
    #[test]
    fn issue1109_v1_give_up_leaves_no_record() {
        let acks = super::InFlightAcks::new();
        let rid = [0x14; 16];
        let _rx = acks.register(rid, AgentId([0x31; 32]), None);
        acks.abandon(&rid);
        assert!(!acks.resolve(
            &rid,
            AgentId([0x31; 32]),
            MachineId([0x32; 32]),
            DmAckOutcome::Accepted
        ));
        assert_eq!(acks.receipt_status(&rid), super::DmReceiptStatus::Unknown);
        assert_eq!(acks.receipts_remembered(), 0);
    }

    /// #1109: a tombstone expires after the TTL; a late ACK after that is
    /// not recorded and the request reads `unknown`.
    #[test]
    fn issue1109_tombstone_expires_after_the_ttl() {
        let acks = super::InFlightAcks::new();
        let rid = [0x15; 16];
        let start = Instant::now();
        let _rx = issue1109_v2_waiter(&acks, rid);
        acks.abandon_at(&rid, start);
        let just_before = start + super::RECEIPT_LEDGER_TTL - Duration::from_secs(1);
        assert_eq!(
            acks.receipt_status_at(&rid, just_before),
            super::DmReceiptStatus::Pending
        );
        let after = start + super::RECEIPT_LEDGER_TTL + Duration::from_secs(1);
        acks.resolve_late(
            &rid,
            DM_PROTOCOL_DURABLE_ACK,
            AgentId([0x31; 32]),
            MachineId([0x32; 32]),
            &DmAckOutcome::Accepted,
            after,
        );
        assert_eq!(
            acks.receipt_status_at(&rid, after),
            super::DmReceiptStatus::Unknown
        );
        assert_eq!(acks.receipts_remembered(), 0, "expired entries are pruned");
    }

    /// #1109: the ledger is bounded; past the cap the oldest record goes
    /// first.
    #[test]
    fn issue1109_ledger_is_capped_oldest_first() {
        let acks = super::InFlightAcks::new();
        let now = Instant::now();
        let total = super::RECEIPT_LEDGER_CAP + 3;
        for n in 0..total {
            let mut rid = [0_u8; 16];
            rid[..8].copy_from_slice(&(n as u64).to_be_bytes());
            let _rx = issue1109_v2_waiter(&acks, rid);
            acks.abandon_at(&rid, now);
        }
        assert_eq!(acks.receipts_remembered(), super::RECEIPT_LEDGER_CAP);
        let id = |n: u64| {
            let mut rid = [0_u8; 16];
            rid[..8].copy_from_slice(&n.to_be_bytes());
            rid
        };
        for evicted in 0..3 {
            assert_eq!(
                acks.receipt_status_at(&id(evicted), now),
                super::DmReceiptStatus::Unknown
            );
        }
        assert_eq!(
            acks.receipt_status_at(&id(3), now),
            super::DmReceiptStatus::Pending
        );
        assert_eq!(
            acks.receipt_status_at(&id(total as u64 - 1), now),
            super::DmReceiptStatus::Pending
        );
    }

    #[test]
    fn d6_hkdf_sha3_256_primitive_kat() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00u8..=0x0cu8).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9u8).collect();
        let okm = KdfAlgorithm::HkdfSha3_256
            .derive(&ikm, Some(&salt), &info, 42)
            .expect("HKDF-SHA3-256 derive");
        assert_eq!(
            hex::encode(&okm),
            "0c5160501d65021deaf2c14f5abce04c5bd2635abceeba61c2edb6e8ed72674900557728f2c9f2c4c179"
        );
    }

    #[test]
    fn d6_dm_v3_kdf_kat() {
        let ctx = DmKeyContext {
            protocol_version: DM_PROTOCOL_V3_KDF,
            sender_agent_id: [0x11; 32],
            sender_machine_id: [0x22; 32],
            recipient_agent_id: [0x33; 32],
            request_id: [0x44; 16],
        };
        let kem_shared_secret = [0x55u8; 32];
        let kem_ciphertext: Vec<u8> = (0u16..1088).map(|i| (i & 0xff) as u8).collect();
        let key = derive_dm_v3_aead_key(&ctx, &kem_shared_secret, &kem_ciphertext)
            .expect("derive v3 key");
        assert_eq!(
            hex::encode(key.as_ref()),
            "cb2f5dd859af5f5d6ea91d819d891ace3ce17bf6db55baff478254be700d0a98"
        );
    }

    #[test]
    fn d6_dm_v3_kdf_sensitivity_each_bound_field() {
        let base_ctx = DmKeyContext {
            protocol_version: DM_PROTOCOL_V3_KDF,
            sender_agent_id: [0x11; 32],
            sender_machine_id: [0x22; 32],
            recipient_agent_id: [0x33; 32],
            request_id: [0x44; 16],
        };
        let ss = [0x55u8; 32];
        let ct = vec![0x66u8; 1088];
        let base_key = derive_dm_v3_aead_key(&base_ctx, &ss, &ct).expect("base key");

        let mut c = base_ctx;
        c.protocol_version = DM_PROTOCOL_DURABLE_ACK;
        assert_ne!(
            derive_dm_v3_aead_key(&c, &ss, &ct).expect("version"),
            base_key
        );

        let mut c = base_ctx;
        c.sender_agent_id[0] ^= 1;
        assert_ne!(
            derive_dm_v3_aead_key(&c, &ss, &ct).expect("sender"),
            base_key
        );

        let mut c = base_ctx;
        c.sender_machine_id[0] ^= 1;
        assert_ne!(
            derive_dm_v3_aead_key(&c, &ss, &ct).expect("machine"),
            base_key
        );

        let mut c = base_ctx;
        c.recipient_agent_id[0] ^= 1;
        assert_ne!(
            derive_dm_v3_aead_key(&c, &ss, &ct).expect("recipient"),
            base_key
        );

        let mut c = base_ctx;
        c.request_id[0] ^= 1;
        assert_ne!(
            derive_dm_v3_aead_key(&c, &ss, &ct).expect("request_id"),
            base_key
        );

        let mut ct2 = ct.clone();
        ct2[0] ^= 1;
        assert_ne!(
            derive_dm_v3_aead_key(&base_ctx, &ss, &ct2).expect("kem_ct"),
            base_key
        );

        let mut ss2 = ss;
        ss2[0] ^= 1;
        assert_ne!(
            derive_dm_v3_aead_key(&base_ctx, &ss2, &ct).expect("shared_secret"),
            base_key
        );
    }

    #[test]
    fn d6_v3_envelope_round_trip_and_aad_compatibility() {
        use crate::dm_inbox::verify_envelope_signature;
        use crate::gossip::SigningContext;
        use crate::identity::{AgentKeypair, MachineKeypair};

        let sender = AgentKeypair::generate().expect("sender");
        let machine = MachineKeypair::generate().expect("machine");
        let recipient = AgentKeypair::generate().expect("recipient").agent_id();
        let recipient_kem = AgentKemKeypair::generate().expect("recipient kem");
        let signing = SigningContext::from_keypair(&sender);
        let now = now_unix_ms();
        let expires = now + 60_000;
        let rid = [0xA3; 16];

        let env_v3 = EnvelopeBuilder::build_payload_envelope_with_version(
            DM_PROTOCOL_V3_KDF,
            rid,
            &sender.agent_id(),
            &machine.machine_id(),
            &machine,
            &recipient,
            &recipient_kem.public_bytes,
            now,
            expires,
            b"hello v3 hkdf".to_vec(),
            |bytes| signing.sign(bytes).map_err(|e| e.to_string()),
        )
        .expect("build v3 envelope");

        assert_eq!(env_v3.protocol_version, DM_PROTOCOL_V3_KDF);
        assert!(verify_envelope_signature(
            &env_v3,
            sender.public_key().as_bytes()
        ));
        assert_eq!(
            env_v3.verify_origin_attestation(),
            Ok(Some(machine.machine_id()))
        );
        assert!(env_v3.aead_aad().starts_with(b"x0x-dm-payload-v3"));
        assert_eq!(env_v3.aead_aad().len(), 147);

        let pt_v3 = decrypt_envelope_payload(&recipient_kem, &env_v3).expect("decrypt v3");
        assert_eq!(pt_v3.request_id, rid);
        assert_eq!(pt_v3.payload, b"hello v3 hkdf");

        for legacy_version in [DM_PROTOCOL_V1, DM_PROTOCOL_DURABLE_ACK] {
            let env_legacy = EnvelopeBuilder::build_payload_envelope_with_version(
                legacy_version,
                rid,
                &sender.agent_id(),
                &machine.machine_id(),
                &machine,
                &recipient,
                &recipient_kem.public_bytes,
                now,
                expires,
                b"hello legacy".to_vec(),
                |bytes| signing.sign(bytes).map_err(|e| e.to_string()),
            )
            .expect("build legacy envelope");

            let expected_legacy_aad = build_aead_aad(
                &rid,
                sender.agent_id().as_bytes(),
                recipient.as_bytes(),
                now,
            );
            assert_eq!(env_legacy.aead_aad(), expected_legacy_aad);
            assert!(env_legacy.aead_aad().starts_with(b"x0x-dm-payload-v1"));

            let pt = decrypt_envelope_payload(&recipient_kem, &env_legacy).expect("decrypt legacy");
            assert_eq!(pt.payload, b"hello legacy");
        }
    }

    #[test]
    fn d6_v3_tamper_each_bound_field_rejected_after_resign() {
        use crate::dm_inbox::verify_envelope_signature;
        use crate::gossip::SigningContext;
        use crate::identity::{AgentKeypair, MachineKeypair};

        let sender = AgentKeypair::generate().expect("sender");
        let other_sender = AgentKeypair::generate().expect("other sender");
        let machine = MachineKeypair::generate().expect("machine");
        let other_machine = MachineKeypair::generate().expect("other machine");
        let recipient = AgentKeypair::generate().expect("recipient").agent_id();
        let recipient_kem = AgentKemKeypair::generate().expect("recipient kem");
        let signing = SigningContext::from_keypair(&sender);
        let now = now_unix_ms();
        let expires = now + 60_000;

        let base = EnvelopeBuilder::build_payload_envelope_with_version(
            DM_PROTOCOL_V3_KDF,
            [0x61; 16],
            &sender.agent_id(),
            &machine.machine_id(),
            &machine,
            &recipient,
            &recipient_kem.public_bytes,
            now,
            expires,
            b"bound payload".to_vec(),
            |bytes| signing.sign(bytes).map_err(|e| e.to_string()),
        )
        .expect("build v3");

        let resign = |env: &mut DmEnvelope, agent_kp: &AgentKeypair, mach_kp: &MachineKeypair| {
            let ctx = SigningContext::from_keypair(agent_kp);
            let signed = env.signed_bytes().expect("signed bytes");
            env.signature = ctx.sign(&signed).expect("sign");
            let mut att =
                DmOriginAttestation::for_envelope(env, mach_kp.public_key().as_bytes().to_vec());
            att.sign(mach_kp).expect("attest");
            env.origin_attestation = Some(att);
            assert!(verify_envelope_signature(
                env,
                agent_kp.public_key().as_bytes()
            ));
            assert_eq!(
                env.verify_origin_attestation(),
                Ok(Some(mach_kp.machine_id()))
            );
        };

        let mut tampered_sender = base.clone();
        tampered_sender.sender_agent_id = *other_sender.agent_id().as_bytes();
        resign(&mut tampered_sender, &other_sender, &machine);
        assert!(
            decrypt_envelope_payload(&recipient_kem, &tampered_sender).is_err(),
            "tampered sender_agent_id must fail decrypt"
        );

        let mut tampered_machine = base.clone();
        tampered_machine.sender_machine_id = *other_machine.machine_id().as_bytes();
        resign(&mut tampered_machine, &sender, &other_machine);
        assert!(
            decrypt_envelope_payload(&recipient_kem, &tampered_machine).is_err(),
            "tampered sender_machine_id must fail decrypt"
        );

        let mut tampered_recipient = base.clone();
        tampered_recipient.recipient_agent_id[0] ^= 0x01;
        resign(&mut tampered_recipient, &sender, &machine);
        assert!(
            decrypt_envelope_payload(&recipient_kem, &tampered_recipient).is_err(),
            "tampered recipient_agent_id must fail decrypt"
        );

        let mut tampered_req_id = base.clone();
        tampered_req_id.request_id[0] ^= 0x01;
        resign(&mut tampered_req_id, &sender, &machine);
        assert!(
            decrypt_envelope_payload(&recipient_kem, &tampered_req_id).is_err(),
            "tampered request_id must fail decrypt"
        );

        let mut tampered_kem_ct = base.clone();
        if let DmBody::Payload(ref mut p) = tampered_kem_ct.body {
            p.kem_ciphertext[0] ^= 0x01;
        }
        resign(&mut tampered_kem_ct, &sender, &machine);
        assert!(
            decrypt_envelope_payload(&recipient_kem, &tampered_kem_ct).is_err(),
            "tampered kem_ciphertext must fail decrypt"
        );

        for alt_version in [
            DM_PROTOCOL_DURABLE_ACK,
            DM_PROTOCOL_V1,
            DM_PROTOCOL_V3_KDF + 1,
        ] {
            let mut tampered_version = base.clone();
            tampered_version.protocol_version = alt_version;
            resign(&mut tampered_version, &sender, &machine);
            assert!(
                decrypt_envelope_payload(&recipient_kem, &tampered_version).is_err(),
                "tampered protocol_version={alt_version} must fail decrypt"
            );
        }

        let mut tampered_created = base.clone();
        tampered_created.created_at_unix_ms += 1;
        resign(&mut tampered_created, &sender, &machine);
        assert!(
            decrypt_envelope_payload(&recipient_kem, &tampered_created).is_err(),
            "tampered created_at_unix_ms must fail decrypt"
        );

        let mut tampered_expires = base.clone();
        tampered_expires.expires_at_unix_ms += 1;
        resign(&mut tampered_expires, &sender, &machine);
        assert!(
            decrypt_envelope_payload(&recipient_kem, &tampered_expires).is_err(),
            "tampered expires_at_unix_ms must fail decrypt"
        );
    }

    #[test]
    fn d6_v3_cross_key_no_fallback() {
        use crate::gossip::SigningContext;
        use crate::identity::{AgentKeypair, MachineKeypair};

        let sender = AgentKeypair::generate().expect("sender");
        let machine = MachineKeypair::generate().expect("machine");
        let recipient = AgentKeypair::generate().expect("recipient").agent_id();
        let recipient_kem = AgentKemKeypair::generate().expect("recipient kem");
        let signing = SigningContext::from_keypair(&sender);
        let now = now_unix_ms();
        let expires = now + 60_000;
        let rid = [0x77; 16];

        let env_v3 = EnvelopeBuilder::build_payload_envelope_with_version(
            DM_PROTOCOL_V3_KDF,
            rid,
            &sender.agent_id(),
            &machine.machine_id(),
            &machine,
            &recipient,
            &recipient_kem.public_bytes,
            now,
            expires,
            b"v3 secret".to_vec(),
            |bytes| signing.sign(bytes).map_err(|e| e.to_string()),
        )
        .expect("build v3");
        let DmBody::Payload(ref v3_payload) = env_v3.body else {
            panic!("expected payload");
        };
        let v1_aad = build_aead_aad(
            &rid,
            sender.agent_id().as_bytes(),
            recipient.as_bytes(),
            now,
        );
        assert!(
            decrypt_payload(&recipient_kem, v3_payload, &v1_aad).is_err(),
            "v3 payload must not decrypt with raw shared secret + v1 AAD"
        );
        assert!(
            decrypt_payload(&recipient_kem, v3_payload, &env_v3.aead_aad()).is_err(),
            "v3 payload must not decrypt with raw shared secret even with v3 AAD"
        );

        let plaintext = DmPlaintext {
            request_id: rid,
            payload: b"legacy secret".to_vec(),
            content_type: None,
        };
        let v3_aad = build_aead_aad_v3(
            DM_PROTOCOL_V3_KDF,
            &rid,
            sender.agent_id().as_bytes(),
            machine.machine_id().as_bytes(),
            recipient.as_bytes(),
            now,
            expires,
        );
        let legacy_sealed_with_v3_aad =
            encrypt_payload(&recipient_kem.public_bytes, &plaintext, &v3_aad)
                .expect("legacy encrypt");
        let spoofed_v3 = DmEnvelope {
            protocol_version: DM_PROTOCOL_V3_KDF,
            request_id: rid,
            sender_agent_id: *sender.agent_id().as_bytes(),
            sender_machine_id: *machine.machine_id().as_bytes(),
            recipient_agent_id: *recipient.as_bytes(),
            created_at_unix_ms: now,
            expires_at_unix_ms: expires,
            body: DmBody::Payload(legacy_sealed_with_v3_aad),
            signature: Vec::new(),
            origin_attestation: None,
        };
        assert!(
            decrypt_envelope_payload(&recipient_kem, &spoofed_v3).is_err(),
            "v3 decrypt must not fall back to raw shared secret"
        );
    }

    #[test]
    fn d6_ack_semantics_binding_digest_and_capabilities() {
        assert_eq!(ack_semantics(DM_PROTOCOL_V1), DM_PROTOCOL_V1);
        assert_eq!(
            ack_semantics(DM_PROTOCOL_DURABLE_ACK),
            DM_PROTOCOL_DURABLE_ACK
        );
        assert_eq!(ack_semantics(DM_PROTOCOL_V3_KDF), DM_PROTOCOL_DURABLE_ACK);

        let payload = b"durable obligation bytes";
        let d1 = DmDurableBindingDigest::accepted(DM_PROTOCOL_V1, payload);
        let d2 = DmDurableBindingDigest::accepted(DM_PROTOCOL_DURABLE_ACK, payload);
        let d3 = DmDurableBindingDigest::accepted(DM_PROTOCOL_V3_KDF, payload);
        assert_eq!(d2, d3, "v2 and v3 durable bindings must match");
        assert_ne!(d1, d2, "v1 and v2 bindings must remain distinct");

        let mut expected_v2 = blake3::Hasher::new();
        expected_v2.update(b"x0x-dm-durable-accepted-binding-v1");
        expected_v2.update(&DM_PROTOCOL_DURABLE_ACK.to_be_bytes());
        expected_v2.update(&(payload.len() as u64).to_be_bytes());
        expected_v2.update(payload);
        assert_eq!(d2.0, *expected_v2.finalize().as_bytes());

        let acks = InFlightAcks::new();
        let peer = AgentId([0x41; 32]);
        let mach = MachineId([0x42; 32]);

        let rid_v3 = [0x81; 16];
        let mut rx_v3 = acks.register_for_protocol(rid_v3, DM_PROTOCOL_V3_KDF, peer, Some(mach));
        assert!(
            !acks.resolve_for_protocol(&rid_v3, DM_PROTOCOL_V1, peer, mach, DmAckOutcome::Accepted),
            "v1 ACK must not resolve v3 waiter"
        );
        assert!(
            acks.resolve_for_protocol(
                &rid_v3,
                DM_PROTOCOL_DURABLE_ACK,
                peer,
                mach,
                DmAckOutcome::Accepted
            ),
            "v2 replay ACK must resolve v3 waiter"
        );
        assert!(matches!(rx_v3.try_recv(), Ok(DmAckOutcome::Accepted)));

        let rid_v2 = [0x82; 16];
        let mut rx_v2 =
            acks.register_for_protocol(rid_v2, DM_PROTOCOL_DURABLE_ACK, peer, Some(mach));
        assert!(
            acks.resolve_for_protocol(
                &rid_v2,
                DM_PROTOCOL_V3_KDF,
                peer,
                mach,
                DmAckOutcome::Accepted
            ),
            "v3 ACK must resolve v2 waiter"
        );
        assert!(matches!(rx_v2.try_recv(), Ok(DmAckOutcome::Accepted)));

        let rid_v1 = [0x83; 16];
        let _rx_v1 = acks.register_for_protocol(rid_v1, DM_PROTOCOL_V1, peer, Some(mach));
        assert!(
            !acks.resolve_for_protocol(
                &rid_v1,
                DM_PROTOCOL_V3_KDF,
                peer,
                mach,
                DmAckOutcome::Accepted
            ),
            "v3 ACK must not resolve v1 waiter"
        );

        let v3_caps = DmCapabilities::v3_durable_gossip_ready(vec![1; 1184]);
        assert_eq!(v3_caps.max_protocol_version, DM_PROTOCOL_V3_KDF);
        assert!(v3_caps.supports_durable_app_ack());
        let v2_caps = DmCapabilities::v2_durable_gossip_ready(vec![1; 1184]);
        assert_eq!(v2_caps.max_protocol_version, DM_PROTOCOL_DURABLE_ACK);
        assert!(v2_caps.supports_durable_app_ack());
        let v1_caps = DmCapabilities::v1_gossip_ready(vec![1; 1184]);
        assert_eq!(v1_caps.max_protocol_version, DM_PROTOCOL_V1);
        assert!(!v1_caps.supports_durable_app_ack());
    }

    #[test]
    fn queued_pending_approval_after_abandoned_attempt_forwards_late_ack_to_orphan_stream() {
        let acks = InFlightAcks::new();
        let mut orphan_rx = acks.subscribe_orphan_acks();
        let rid = [0x94; 16];
        let peer = AgentId([0x41; 32]);
        let mach = MachineId([0x42; 32]);

        let _attempt1 = acks.register_for_protocol(rid, DM_PROTOCOL_DURABLE_ACK, peer, Some(mach));
        acks.abandon(&rid);
        assert_eq!(acks.receipt_status(&rid), DmReceiptStatus::Pending);

        let mut attempt2 =
            acks.register_for_protocol(rid, DM_PROTOCOL_DURABLE_ACK, peer, Some(mach));
        assert!(acks.resolve_for_ingress(
            &rid,
            DM_PROTOCOL_DURABLE_ACK,
            peer,
            mach,
            DmAckOutcome::RejectedByPolicy {
                reason: crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
            },
            DmAckIngress::Subscription,
        ));
        assert!(matches!(
            attempt2.try_recv(),
            Ok(DmAckOutcome::RejectedByPolicy { .. })
        ));
        assert_eq!(acks.queued_approval_machine(&rid), Some(mach));

        assert!(!acks.resolve_for_ingress(
            &rid,
            DM_PROTOCOL_DURABLE_ACK,
            peer,
            mach,
            DmAckOutcome::Accepted,
            DmAckIngress::Subscription,
        ));
        assert_eq!(
            orphan_rx.try_recv().expect("late ACK forwarded to outbox"),
            OrphanDurableAck {
                request_id: rid,
                sender: peer,
                machine: mach,
            }
        );
    }
}

#[cfg(test)]
mod cert_disclosure_capability_tests {
    use super::*;
    use x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX;

    /// #2477: bit 29 is route-gated. It is not in `current()`, and
    /// `advertised()` sets it only when the disclosure route is registered.
    #[test]
    fn cert_disclosure_bit_29_is_route_gated() {
        assert_eq!(CapabilityRegistry::CERT_DISCLOSURE_V1, 1 << 29);
        assert!(!CapabilityRegistry::current().supports(CapabilityRegistry::CERT_DISCLOSURE_V1));
        let no_routes: [&[u8]; 0] = [];
        assert!(!CapabilityRegistry::advertised(no_routes)
            .supports(CapabilityRegistry::CERT_DISCLOSURE_V1));
        assert!(!CapabilityRegistry::advertised([OWNER_RIDER_DM_PREFIX])
            .supports(CapabilityRegistry::CERT_DISCLOSURE_V1));
        let with_route = CapabilityRegistry::advertised([CERT_DISCLOSURE_V1_PREFIX]);
        assert!(with_route.supports(CapabilityRegistry::CERT_DISCLOSURE_V1));
        // The route gate adds only bit 29 on top of `current()`.
        assert_eq!(
            with_route.bits,
            CapabilityRegistry::current().bits | CapabilityRegistry::CERT_DISCLOSURE_V1
        );
        // Other route-gated bits do not turn bit 29 on.
        assert!(!CapabilityRegistry::advertised([
            crate::revocation_push::GRANT_REVOCATION_PUSH_PREFIX
        ])
        .supports(CapabilityRegistry::CERT_DISCLOSURE_V1));
    }

    /// #2477: a disclosure payload requires `cert_disclosure_v1`.
    #[test]
    fn cert_disclosure_payload_requires_bit_29() {
        let payload = [CERT_DISCLOSURE_V1_PREFIX, &[0u8; 8]].concat();
        assert_eq!(
            CapabilityRegistry::required_for_payload(&payload),
            Some((CapabilityRegistry::CERT_DISCLOSURE_V1, "cert_disclosure_v1"))
        );
        assert!(matches!(
            CapabilityRegistry::current().require_payload(&payload),
            Err(DmError::RecipientUpgradeRequired {
                capability: "cert_disclosure_v1"
            })
        ));
        CapabilityRegistry::advertised([CERT_DISCLOSURE_V1_PREFIX])
            .require_payload(&payload)
            .expect("a receiver with the disclosure route accepts the payload");
        // An ordinary DM is unaffected.
        assert_eq!(CapabilityRegistry::required_for_payload(b"hello"), None);
    }
}
