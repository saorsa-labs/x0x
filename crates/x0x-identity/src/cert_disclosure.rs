//! Private per-peer certificate disclosure core (#2477), candidate module.
//!
//! This module implements the deterministic codec, signing preimage and
//! verification order of the #2477 design ("private per-peer certificate
//! disclosure, prompt on first contact"). It is **not wired** into the
//! daemon: no typed-DM route is registered, the prefix is not added to the
//! production typed-DM prefix table, no capability bit is defined, and no
//! policy, prompt, route or persisted file exists yet. Those steps change
//! the wire or need decisions that stay with David (see the delivery
//! handover).
//!
//! Design points implemented here:
//!
//! * payload = `b"x0x-cert-disclosure-v1\0"` (23 bytes) followed by
//!   `bincode(CertDisclosureV1)`, a flat struct decoded with trailing bytes
//!   rejected;
//! * bounds: `certificate` is 1..=16 384 bytes, `agent_signature` is exactly
//!   3 309 bytes (ML-DSA-65);
//! * the agent key signs `b"x0x-cert-disclosure-sig-v1\0" || user_id ||
//!   audience || disclosed_at_ms (u64 LE) || blake3(certificate)`;
//! * cheap checks run before any ML-DSA verification: prefix, strict
//!   decode, length bounds, `audience == local agent`, `disclosed_at_ms`
//!   within +/-48 h, certificate decode, `cert.agent_id() == attested
//!   sender`, `cert.user_id() == user_id`, expiry and revocation; then
//!   `cert.verify()`, then the countersignature under the certificate's
//!   agent key.
//!
//! Capability bit: the design assigns `CERT_DISCLOSURE_V1 = 1 << 28`, but on
//! current `main` bit 28 is `CapabilityRegistry::OWNER_RIDER_DM_V1` (#2469,
//! landed 15 Dec 2026). No bit constant is defined here; the assignment is a
//! wire decision for David.

use std::collections::HashMap;

use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaSignature,
};
use ant_quic::MlDsaPublicKey;
use serde::{Deserialize, Serialize};

use crate::identity::{AgentCertificate, AgentId, AgentKeypair, UserId};

/// Typed-DM prefix of a v1 certificate disclosure (23 bytes, trailing NUL).
pub const CERT_DISCLOSURE_V1_PREFIX: &[u8] = b"x0x-cert-disclosure-v1\0";

/// Domain-separation prefix of the countersignature preimage.
pub const CERT_DISCLOSURE_SIG_DOMAIN: &[u8] = b"x0x-cert-disclosure-sig-v1\0";

/// Largest certificate a disclosure may carry, in bytes.
pub const CERT_DISCLOSURE_MAX_CERT_BYTES: usize = 16_384;

/// Exact ML-DSA-65 signature length, in bytes.
pub const CERT_DISCLOSURE_SIG_BYTES: usize = 3_309;

/// Accepted clock difference between `disclosed_at_ms` and the receiver's
/// clock: 48 hours, in milliseconds.
pub const CERT_DISCLOSURE_MAX_SKEW_MS: u64 = 48 * 60 * 60 * 1_000;

/// Largest number of senders kept in a [`DisclosedCertStore`].
pub const DISCLOSED_CERT_STORE_CAP: usize = 1_024;

/// The body of a v1 certificate disclosure (the bytes after the prefix).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertDisclosureV1 {
    /// The human the disclosing agent claims to belong to.
    pub user_id: [u8; 32],
    /// The disclosing agent's `AgentCertificate` in its storage encoding.
    pub certificate: Vec<u8>,
    /// The recipient's `AgentId`; binds the disclosure to one peer.
    pub audience: [u8; 32],
    /// When the disclosure was signed, Unix milliseconds.
    pub disclosed_at_ms: u64,
    /// ML-DSA-65 countersignature by the disclosing agent's key.
    pub agent_signature: Vec<u8>,
}

/// Why a disclosure was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisclosureError {
    /// The payload does not start with [`CERT_DISCLOSURE_V1_PREFIX`].
    BadPrefix,
    /// The body is not a strict bincode `CertDisclosureV1`, or has trailing bytes.
    Malformed,
    /// `certificate` is empty or longer than [`CERT_DISCLOSURE_MAX_CERT_BYTES`].
    CertificateLength,
    /// `agent_signature` is not [`CERT_DISCLOSURE_SIG_BYTES`] bytes.
    SignatureLength,
    /// `audience` is not the local agent.
    WrongAudience,
    /// `disclosed_at_ms` is more than 48 h from the receiver's clock.
    OutsideWindow,
    /// The certificate bytes are not a canonical certificate encoding.
    CertificateDecode,
    /// The certificate binds another agent than the attested sender.
    WrongAgent,
    /// The certificate's user differs from `user_id`.
    UserMismatch,
    /// The certificate is expired.
    Expired,
    /// The attested sender is revoked.
    Revoked,
    /// The certificate's own signature does not verify.
    BadCertificate,
    /// The countersignature does not verify under the certificate's agent key.
    BadCountersignature,
    /// Signing failed.
    Signing,
}

impl std::fmt::Display for DisclosureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::BadPrefix => "not a certificate disclosure",
            Self::Malformed => "malformed certificate disclosure",
            Self::CertificateLength => "certificate length out of bounds",
            Self::SignatureLength => "countersignature length is not 3309",
            Self::WrongAudience => "disclosure is addressed to another agent",
            Self::OutsideWindow => "disclosure timestamp outside the 48 h window",
            Self::CertificateDecode => "certificate does not decode canonically",
            Self::WrongAgent => "certificate belongs to another agent",
            Self::UserMismatch => "certificate belongs to another user",
            Self::Expired => "certificate expired",
            Self::Revoked => "sender revoked",
            Self::BadCertificate => "certificate signature invalid",
            Self::BadCountersignature => "disclosure countersignature invalid",
            Self::Signing => "signing failed",
        };
        f.write_str(text)
    }
}

impl std::error::Error for DisclosureError {}

/// What the receiver knows when a disclosure arrives.
#[derive(Debug, Clone, Copy)]
pub struct DisclosureContext {
    /// The local agent's id (the expected audience).
    pub local_agent_id: [u8; 32],
    /// The ADR-0021-attested sender of the DM.
    pub attested_sender: [u8; 32],
    /// Receiver clock, Unix milliseconds.
    pub now_ms: u64,
    /// Whether the attested sender is revoked (revocation.v1).
    pub sender_revoked: bool,
}

/// A disclosure that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDisclosure {
    /// The attested sender the certificate binds.
    pub sender: [u8; 32],
    /// The verified human.
    pub user_id: [u8; 32],
    /// The verified certificate bytes, as disclosed.
    pub certificate: Vec<u8>,
    /// The disclosure timestamp.
    pub disclosed_at_ms: u64,
}

/// The two ML-DSA verifications a disclosure needs. Production uses
/// [`MlDsaDisclosureCrypto`]; tests can count calls to prove that cheap
/// checks reject before any ML-DSA work.
pub trait DisclosureCrypto {
    /// Verify the certificate's own signature chain.
    ///
    /// # Errors
    ///
    /// Returns [`DisclosureError::BadCertificate`] if the chain fails.
    fn verify_cert(&mut self, cert: &AgentCertificate) -> Result<(), DisclosureError>;
    /// Verify the countersignature under the certificate's agent key.
    ///
    /// # Errors
    ///
    /// Returns [`DisclosureError::BadCountersignature`] if it fails.
    fn verify_countersignature(
        &mut self,
        agent_public_key: &[u8],
        preimage: &[u8],
        signature: &[u8],
    ) -> Result<(), DisclosureError>;
}

/// Real ML-DSA-65 verification.
#[derive(Debug, Default, Clone, Copy)]
pub struct MlDsaDisclosureCrypto;

impl DisclosureCrypto for MlDsaDisclosureCrypto {
    fn verify_cert(&mut self, cert: &AgentCertificate) -> Result<(), DisclosureError> {
        cert.verify().map_err(|_| DisclosureError::BadCertificate)
    }

    fn verify_countersignature(
        &mut self,
        agent_public_key: &[u8],
        preimage: &[u8],
        signature: &[u8],
    ) -> Result<(), DisclosureError> {
        let key = MlDsaPublicKey::from_bytes(agent_public_key)
            .map_err(|_| DisclosureError::BadCountersignature)?;
        let sig = MlDsaSignature::from_bytes(signature)
            .map_err(|_| DisclosureError::BadCountersignature)?;
        verify_with_ml_dsa(&key, preimage, &sig).map_err(|_| DisclosureError::BadCountersignature)
    }
}

/// The countersignature preimage:
/// `domain || user_id || audience || disclosed_at_ms (LE) || blake3(certificate)`.
#[must_use]
pub fn disclosure_preimage(
    user_id: &[u8; 32],
    audience: &[u8; 32],
    disclosed_at_ms: u64,
    certificate: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(CERT_DISCLOSURE_SIG_DOMAIN.len() + 32 + 32 + 8 + 32);
    out.extend_from_slice(CERT_DISCLOSURE_SIG_DOMAIN);
    out.extend_from_slice(user_id);
    out.extend_from_slice(audience);
    out.extend_from_slice(&disclosed_at_ms.to_le_bytes());
    out.extend_from_slice(blake3::hash(certificate).as_bytes());
    out
}

/// Largest legal body: user_id + cert len + cert + audience + disclosed_at_ms +
/// signature len + signature.
const MAX_DISCLOSURE_BODY_BYTES: usize =
    32 + 8 + CERT_DISCLOSURE_MAX_CERT_BYTES + 32 + 8 + 8 + CERT_DISCLOSURE_SIG_BYTES;

fn bincode_options() -> impl bincode::Options {
    use bincode::Options as _;
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
}

fn bounded_bincode_options() -> impl bincode::Options {
    use bincode::Options as _;
    // The byte limit stops bincode from honouring an attacker-chosen Vec
    // length prefix (and allocating for it) before the field bounds run.
    bincode_options().with_limit(MAX_DISCLOSURE_BODY_BYTES as u64)
}

/// Encode `prefix || bincode(body)`.
///
/// # Errors
///
/// Returns [`DisclosureError::Malformed`] if encoding fails.
pub fn encode_disclosure(body: &CertDisclosureV1) -> Result<Vec<u8>, DisclosureError> {
    use bincode::Options as _;
    let encoded = bincode_options()
        .serialize(body)
        .map_err(|_| DisclosureError::Malformed)?;
    let mut out = Vec::with_capacity(CERT_DISCLOSURE_V1_PREFIX.len() + encoded.len());
    out.extend_from_slice(CERT_DISCLOSURE_V1_PREFIX);
    out.extend_from_slice(&encoded);
    Ok(out)
}

/// Build and sign a disclosure payload (`prefix || bincode(body)`).
///
/// # Errors
///
/// Returns [`DisclosureError::CertificateLength`] if the certificate is out
/// of bounds, [`DisclosureError::Signing`] if ML-DSA signing fails, and
/// [`DisclosureError::Malformed`] if encoding fails.
pub fn sign_disclosure(
    agent: &AgentKeypair,
    user_id: [u8; 32],
    certificate: Vec<u8>,
    audience: [u8; 32],
    disclosed_at_ms: u64,
) -> Result<Vec<u8>, DisclosureError> {
    if certificate.is_empty() || certificate.len() > CERT_DISCLOSURE_MAX_CERT_BYTES {
        return Err(DisclosureError::CertificateLength);
    }
    let preimage = disclosure_preimage(&user_id, &audience, disclosed_at_ms, &certificate);
    let signature =
        sign_with_ml_dsa(agent.secret_key(), &preimage).map_err(|_| DisclosureError::Signing)?;
    let body = CertDisclosureV1 {
        user_id,
        certificate,
        audience,
        disclosed_at_ms,
        agent_signature: signature.as_bytes().to_vec(),
    };
    encode_disclosure(&body)
}

/// Decode a disclosure payload strictly: prefix required, trailing bytes
/// rejected, length bounds enforced. Performs no signature checks.
///
/// # Errors
///
/// Returns the matching [`DisclosureError`] for a bad prefix, malformed or
/// trailing bytes, or out-of-bounds lengths.
pub fn decode_disclosure(payload: &[u8]) -> Result<CertDisclosureV1, DisclosureError> {
    use bincode::Options as _;
    let body = payload
        .strip_prefix(CERT_DISCLOSURE_V1_PREFIX)
        .ok_or(DisclosureError::BadPrefix)?;
    // Upper bound before decoding: fixed fields plus the two bounded vectors.
    if body.len() > MAX_DISCLOSURE_BODY_BYTES {
        return Err(DisclosureError::Malformed);
    }
    let mut cursor = std::io::Cursor::new(body);
    let decoded: CertDisclosureV1 = bounded_bincode_options()
        .deserialize_from(&mut cursor)
        .map_err(|_| DisclosureError::Malformed)?;
    if cursor.position() != body.len() as u64 {
        return Err(DisclosureError::Malformed);
    }
    if decoded.certificate.is_empty() || decoded.certificate.len() > CERT_DISCLOSURE_MAX_CERT_BYTES
    {
        return Err(DisclosureError::CertificateLength);
    }
    if decoded.agent_signature.len() != CERT_DISCLOSURE_SIG_BYTES {
        return Err(DisclosureError::SignatureLength);
    }
    Ok(decoded)
}

/// Decode disclosed certificate bytes, requiring the canonical storage
/// encoding (re-encoding must reproduce the input, so trailing bytes or a
/// non-canonical form are refused).
///
/// Both storage forms are accepted: the legacy no-expiry form and the
/// `X0C2` expiry form. A certificate whose expiry was stripped decodes (if
/// at all) as a legacy certificate, but its signature covers the `v2`
/// message including `not_after`, so [`AgentCertificate::verify`] fails.
///
/// # Errors
///
/// Returns [`DisclosureError::CertificateLength`] if the bytes are empty or
/// too long, and [`DisclosureError::CertificateDecode`] if they are not a
/// canonical certificate encoding.
pub fn decode_certificate(bytes: &[u8]) -> Result<AgentCertificate, DisclosureError> {
    if bytes.is_empty() || bytes.len() > CERT_DISCLOSURE_MAX_CERT_BYTES {
        return Err(DisclosureError::CertificateLength);
    }
    let cert = AgentCertificate::from_storage_bytes(bytes)
        .map_err(|_| DisclosureError::CertificateDecode)?;
    let reencoded = cert
        .to_storage_bytes()
        .map_err(|_| DisclosureError::CertificateDecode)?;
    if reencoded != bytes {
        return Err(DisclosureError::CertificateDecode);
    }
    Ok(cert)
}

/// Verify a received disclosure payload with real ML-DSA-65.
///
/// # Errors
///
/// Returns the first failing check as a [`DisclosureError`].
pub fn verify_disclosure(
    payload: &[u8],
    ctx: &DisclosureContext,
) -> Result<VerifiedDisclosure, DisclosureError> {
    verify_disclosure_with(payload, ctx, &mut MlDsaDisclosureCrypto)
}

/// [`verify_disclosure`] with an injectable [`DisclosureCrypto`].
///
/// # Errors
///
/// Returns the first failing check as a [`DisclosureError`].
pub fn verify_disclosure_with<C: DisclosureCrypto + ?Sized>(
    payload: &[u8],
    ctx: &DisclosureContext,
    crypto: &mut C,
) -> Result<VerifiedDisclosure, DisclosureError> {
    // Cheap checks first; none of these calls ML-DSA.
    let body = decode_disclosure(payload)?;
    if body.audience != ctx.local_agent_id {
        return Err(DisclosureError::WrongAudience);
    }
    if body.disclosed_at_ms.abs_diff(ctx.now_ms) > CERT_DISCLOSURE_MAX_SKEW_MS {
        return Err(DisclosureError::OutsideWindow);
    }
    let cert = decode_certificate(&body.certificate)?;
    let cert_agent = cert
        .agent_id()
        .map_err(|_| DisclosureError::CertificateDecode)?;
    if cert_agent.0 != ctx.attested_sender {
        return Err(DisclosureError::WrongAgent);
    }
    let cert_user = cert
        .user_id()
        .map_err(|_| DisclosureError::CertificateDecode)?;
    if cert_user.0 != body.user_id {
        return Err(DisclosureError::UserMismatch);
    }
    if cert.is_expired(ctx.now_ms / 1_000) {
        return Err(DisclosureError::Expired);
    }
    if ctx.sender_revoked {
        return Err(DisclosureError::Revoked);
    }

    // Expensive checks.
    crypto.verify_cert(&cert)?;
    let preimage = disclosure_preimage(
        &body.user_id,
        &body.audience,
        body.disclosed_at_ms,
        &body.certificate,
    );
    crypto.verify_countersignature(cert.agent_public_key(), &preimage, &body.agent_signature)?;

    Ok(VerifiedDisclosure {
        sender: ctx.attested_sender,
        user_id: body.user_id,
        certificate: body.certificate,
        disclosed_at_ms: body.disclosed_at_ms,
    })
}

#[derive(Debug, Clone)]
struct StoreEntry {
    disclosure: VerifiedDisclosure,
    last_used: u64,
}

/// In-memory store of the latest verified disclosure per sender.
///
/// Latest-wins by `disclosed_at_ms`; an older or equal disclosure does not
/// replace the stored one. At most [`DISCLOSED_CERT_STORE_CAP`] senders are
/// kept; inserting a new sender when full evicts the least recently used.
#[derive(Debug, Default, Clone)]
pub struct DisclosedCertStore {
    entries: HashMap<[u8; 32], StoreEntry>,
    tick: u64,
}

impl DisclosedCertStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of stored senders.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record a verified disclosure. Returns `true` if it was stored (new
    /// sender, or newer than the stored disclosure).
    pub fn insert(&mut self, disclosure: VerifiedDisclosure) -> bool {
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;
        if let Some(existing) = self.entries.get_mut(&disclosure.sender) {
            existing.last_used = tick;
            if disclosure.disclosed_at_ms > existing.disclosure.disclosed_at_ms {
                existing.disclosure = disclosure;
                return true;
            }
            return false;
        }
        if self.entries.len() >= DISCLOSED_CERT_STORE_CAP {
            let victim = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| *k);
            if let Some(k) = victim {
                self.entries.remove(&k);
            }
        }
        self.entries.insert(
            disclosure.sender,
            StoreEntry {
                disclosure,
                last_used: tick,
            },
        );
        true
    }

    /// The stored disclosure for `sender`, if any. Marks it recently used.
    pub fn get(&mut self, sender: &[u8; 32]) -> Option<&VerifiedDisclosure> {
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;
        let entry = self.entries.get_mut(sender)?;
        entry.last_used = tick;
        Some(&entry.disclosure)
    }

    /// Remove and return the stored disclosure for `sender`, if any.
    pub fn remove(&mut self, sender: &[u8; 32]) -> Option<VerifiedDisclosure> {
        self.entries.remove(sender).map(|e| e.disclosure)
    }
}

/// The [`UserId`] of a verified disclosure.
#[must_use]
pub fn verified_user_id(disclosure: &VerifiedDisclosure) -> UserId {
    UserId(disclosure.user_id)
}

/// The sender [`AgentId`] of a verified disclosure.
#[must_use]
pub fn verified_sender(disclosure: &VerifiedDisclosure) -> AgentId {
    AgentId(disclosure.sender)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::UserKeypair;

    #[derive(Default)]
    struct CountingCrypto {
        cert_calls: u32,
        sig_calls: u32,
    }

    impl DisclosureCrypto for CountingCrypto {
        fn verify_cert(&mut self, cert: &AgentCertificate) -> Result<(), DisclosureError> {
            self.cert_calls += 1;
            MlDsaDisclosureCrypto.verify_cert(cert)
        }
        fn verify_countersignature(
            &mut self,
            agent_public_key: &[u8],
            preimage: &[u8],
            signature: &[u8],
        ) -> Result<(), DisclosureError> {
            self.sig_calls += 1;
            MlDsaDisclosureCrypto.verify_countersignature(agent_public_key, preimage, signature)
        }
    }

    struct Party {
        user: UserKeypair,
        agent: AgentKeypair,
    }

    fn party() -> Party {
        Party {
            user: UserKeypair::generate().unwrap(),
            agent: AgentKeypair::generate().unwrap(),
        }
    }

    const NOW_MS: u64 = 1_800_000_000_000;

    fn expiring_cert(p: &Party, not_after: u64) -> Vec<u8> {
        AgentCertificate::issue_with_expiry(&p.user, &p.agent, Some(not_after))
            .unwrap()
            .to_storage_bytes()
            .unwrap()
    }

    fn legacy_cert(p: &Party) -> Vec<u8> {
        AgentCertificate::issue(&p.user, &p.agent)
            .unwrap()
            .to_storage_bytes()
            .unwrap()
    }

    fn ctx_for(recipient: &AgentKeypair, sender: &AgentKeypair) -> DisclosureContext {
        DisclosureContext {
            local_agent_id: recipient.agent_id().0,
            attested_sender: sender.agent_id().0,
            now_ms: NOW_MS,
            sender_revoked: false,
        }
    }

    fn disclosure(p: &Party, cert: Vec<u8>, recipient: &AgentKeypair, at: u64) -> Vec<u8> {
        sign_disclosure(
            &p.agent,
            p.user.user_id().0,
            cert,
            recipient.agent_id().0,
            at,
        )
        .unwrap()
    }

    #[test]
    fn prefix_is_23_bytes_with_nul() {
        assert_eq!(CERT_DISCLOSURE_V1_PREFIX.len(), 23);
        assert_eq!(CERT_DISCLOSURE_V1_PREFIX.last(), Some(&0));
        assert_eq!(CERT_DISCLOSURE_SIG_DOMAIN.last(), Some(&0));
    }

    #[test]
    fn happy_path_expiring_and_legacy_certs() {
        let ben = party();
        let david = party();
        for cert in [
            expiring_cert(&ben, NOW_MS / 1_000 + 86_400),
            legacy_cert(&ben),
        ] {
            let payload = disclosure(&ben, cert.clone(), &david.agent, NOW_MS);
            assert!(payload.starts_with(CERT_DISCLOSURE_V1_PREFIX));
            let v = verify_disclosure(&payload, &ctx_for(&david.agent, &ben.agent)).unwrap();
            assert_eq!(v.sender, ben.agent.agent_id().0);
            assert_eq!(v.user_id, ben.user.user_id().0);
            assert_eq!(v.certificate, cert);
            assert_eq!(verified_user_id(&v).0, ben.user.user_id().0);
            assert_eq!(verified_sender(&v).0, ben.agent.agent_id().0);
        }
    }

    #[test]
    fn oversized_length_prefix_rejected_without_allocation() {
        let ben = party();
        let david = party();
        let payload = disclosure(&ben, legacy_cert(&ben), &david.agent, NOW_MS);
        let body = &payload[CERT_DISCLOSURE_V1_PREFIX.len()..];
        let ctx = ctx_for(&david.agent, &ben.agent);
        // The certificate length prefix sits right after the 32-byte user_id.
        for claimed in [
            u64::MAX,
            1u64 << 40,
            (CERT_DISCLOSURE_MAX_CERT_BYTES as u64) + 1,
        ] {
            let mut evil = body.to_vec();
            evil[32..40].copy_from_slice(&claimed.to_le_bytes());
            let mut p = CERT_DISCLOSURE_V1_PREFIX.to_vec();
            p.extend_from_slice(&evil);
            assert!(p.len() - CERT_DISCLOSURE_V1_PREFIX.len() <= MAX_DISCLOSURE_BODY_BYTES);
            assert_cheap_failure(&p, &ctx, DisclosureError::Malformed);
        }
        // The signature length prefix follows user_id, cert, audience, disclosed_at_ms.
        let sig_len_at = 32 + 8 + legacy_cert(&ben).len() + 32 + 8;
        let mut evil = body.to_vec();
        evil[sig_len_at..sig_len_at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        let mut p = CERT_DISCLOSURE_V1_PREFIX.to_vec();
        p.extend_from_slice(&evil);
        assert_cheap_failure(&p, &ctx, DisclosureError::Malformed);
    }

    #[test]
    fn roundtrip_and_trailing_bytes_rejected() {
        let ben = party();
        let david = party();
        let payload = disclosure(&ben, legacy_cert(&ben), &david.agent, NOW_MS);
        let body = decode_disclosure(&payload).unwrap();
        assert_eq!(body.agent_signature.len(), CERT_DISCLOSURE_SIG_BYTES);
        assert_eq!(encode_disclosure(&body).unwrap(), payload);
        let mut trailing = payload.clone();
        trailing.push(0);
        assert_eq!(
            decode_disclosure(&trailing),
            Err(DisclosureError::Malformed)
        );
        assert_eq!(decode_disclosure(b"hello"), Err(DisclosureError::BadPrefix));
        assert_eq!(
            decode_disclosure(CERT_DISCLOSURE_V1_PREFIX),
            Err(DisclosureError::Malformed)
        );
    }

    #[test]
    fn preimage_layout_is_pinned() {
        let pre = disclosure_preimage(&[1u8; 32], &[2u8; 32], 0x0102_0304_0506_0708, b"cert");
        let mut want = Vec::new();
        want.extend_from_slice(b"x0x-cert-disclosure-sig-v1\0");
        want.extend_from_slice(&[1u8; 32]);
        want.extend_from_slice(&[2u8; 32]);
        want.extend_from_slice(&[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
        want.extend_from_slice(blake3::hash(b"cert").as_bytes());
        assert_eq!(pre, want);
    }

    fn assert_cheap_failure(payload: &[u8], ctx: &DisclosureContext, want: DisclosureError) {
        let mut c = CountingCrypto::default();
        assert_eq!(verify_disclosure_with(payload, ctx, &mut c), Err(want));
        assert_eq!(c.cert_calls, 0, "cert ML-DSA ran on a cheap failure");
        assert_eq!(
            c.sig_calls, 0,
            "countersignature ML-DSA ran on a cheap failure"
        );
    }

    #[test]
    fn wrong_audience_fails_before_mldsa() {
        let ben = party();
        let david = party();
        let other = party();
        let payload = disclosure(&ben, legacy_cert(&ben), &other.agent, NOW_MS);
        assert_cheap_failure(
            &payload,
            &ctx_for(&david.agent, &ben.agent),
            DisclosureError::WrongAudience,
        );
    }

    #[test]
    fn window_edges() {
        let ben = party();
        let david = party();
        let ctx = ctx_for(&david.agent, &ben.agent);
        let cert = legacy_cert(&ben);
        for at in [
            NOW_MS - CERT_DISCLOSURE_MAX_SKEW_MS,
            NOW_MS + CERT_DISCLOSURE_MAX_SKEW_MS,
        ] {
            let payload = disclosure(&ben, cert.clone(), &david.agent, at);
            assert!(verify_disclosure(&payload, &ctx).is_ok());
        }
        for at in [
            NOW_MS - CERT_DISCLOSURE_MAX_SKEW_MS - 1,
            NOW_MS + CERT_DISCLOSURE_MAX_SKEW_MS + 1,
            0,
            u64::MAX,
        ] {
            let payload = disclosure(&ben, cert.clone(), &david.agent, at);
            assert_cheap_failure(&payload, &ctx, DisclosureError::OutsideWindow);
        }
    }

    #[test]
    fn wrong_signature_length_and_cert_bounds_fail_before_mldsa() {
        let ben = party();
        let david = party();
        let ctx = ctx_for(&david.agent, &ben.agent);
        let payload = disclosure(&ben, legacy_cert(&ben), &david.agent, NOW_MS);
        let mut body = decode_disclosure(&payload).unwrap();
        body.agent_signature.pop();
        assert_cheap_failure(
            &encode_disclosure(&body).unwrap(),
            &ctx,
            DisclosureError::SignatureLength,
        );
        let mut body = decode_disclosure(&payload).unwrap();
        body.certificate = vec![0u8; CERT_DISCLOSURE_MAX_CERT_BYTES + 1];
        assert_cheap_failure(
            &encode_disclosure(&body).unwrap(),
            &ctx,
            DisclosureError::Malformed,
        );
        let mut body = decode_disclosure(&payload).unwrap();
        body.certificate.clear();
        assert_cheap_failure(
            &encode_disclosure(&body).unwrap(),
            &ctx,
            DisclosureError::CertificateLength,
        );
        let mut trailing = payload.clone();
        trailing.push(0);
        assert_cheap_failure(&trailing, &ctx, DisclosureError::Malformed);
    }

    #[test]
    fn cert_bombing_wrong_agent_fails_before_mldsa() {
        // Ben discloses Carol's certificate: the cert binds Carol, the
        // attested sender is Ben.
        let ben = party();
        let carol = party();
        let david = party();
        let payload = sign_disclosure(
            &ben.agent,
            carol.user.user_id().0,
            legacy_cert(&carol),
            david.agent.agent_id().0,
            NOW_MS,
        )
        .unwrap();
        assert_cheap_failure(
            &payload,
            &ctx_for(&david.agent, &ben.agent),
            DisclosureError::WrongAgent,
        );
    }

    #[test]
    fn user_mismatch_expired_and_revoked_fail_before_mldsa() {
        let ben = party();
        let david = party();
        let other_user = UserKeypair::generate().unwrap();
        let payload = sign_disclosure(
            &ben.agent,
            other_user.user_id().0,
            legacy_cert(&ben),
            david.agent.agent_id().0,
            NOW_MS,
        )
        .unwrap();
        assert_cheap_failure(
            &payload,
            &ctx_for(&david.agent, &ben.agent),
            DisclosureError::UserMismatch,
        );

        let expired = disclosure(
            &ben,
            expiring_cert(&ben, NOW_MS / 1_000 - 3_600),
            &david.agent,
            NOW_MS,
        );
        assert_cheap_failure(
            &expired,
            &ctx_for(&david.agent, &ben.agent),
            DisclosureError::Expired,
        );

        let mut ctx = ctx_for(&david.agent, &ben.agent);
        ctx.sender_revoked = true;
        let ok = disclosure(&ben, legacy_cert(&ben), &david.agent, NOW_MS);
        assert_cheap_failure(&ok, &ctx, DisclosureError::Revoked);
    }

    #[test]
    fn stripped_not_after_fails_closed() {
        // Take an expiry cert (X0C2 || bincode with trailing Some(not_after))
        // and strip the magic and the Option tag + expiry, leaving the legacy
        // v1 shape. The signature covers the v2 message, so verify fails.
        let ben = party();
        let david = party();
        let v2 = expiring_cert(&ben, NOW_MS / 1_000 + 86_400);
        assert!(v2.starts_with(b"X0C2"));
        let inner = &v2[4..];
        // Option<u64> in bincode fixint: 1 byte tag + 8 bytes value.
        let stripped = inner[..inner.len() - 9].to_vec();
        let decoded = decode_certificate(&stripped).expect("legacy shape decodes");
        assert_eq!(decoded.not_after(), None);
        let payload = disclosure(&ben, stripped, &david.agent, NOW_MS);
        let mut c = CountingCrypto::default();
        assert_eq!(
            verify_disclosure_with(&payload, &ctx_for(&david.agent, &ben.agent), &mut c),
            Err(DisclosureError::BadCertificate)
        );
        assert_eq!(c.cert_calls, 1);
        assert_eq!(c.sig_calls, 0);
    }

    #[test]
    fn certificate_trailing_bytes_rejected() {
        let ben = party();
        let mut cert = legacy_cert(&ben);
        cert.push(0);
        assert_eq!(
            decode_certificate(&cert),
            Err(DisclosureError::CertificateDecode)
        );
        assert_eq!(
            decode_certificate(b"garbage"),
            Err(DisclosureError::CertificateDecode)
        );
    }

    #[test]
    fn bad_countersignature_fails_after_cert_verify() {
        let ben = party();
        let mallory = party();
        let david = party();
        // Signed by the wrong agent key, but the cert is Ben's.
        let payload = sign_disclosure(
            &mallory.agent,
            ben.user.user_id().0,
            legacy_cert(&ben),
            david.agent.agent_id().0,
            NOW_MS,
        )
        .unwrap();
        let mut c = CountingCrypto::default();
        assert_eq!(
            verify_disclosure_with(&payload, &ctx_for(&david.agent, &ben.agent), &mut c),
            Err(DisclosureError::BadCountersignature)
        );
        assert_eq!(c.cert_calls, 1);
        assert_eq!(c.sig_calls, 1);

        // Tampered disclosed_at_ms inside the window breaks the signature.
        let mut body =
            decode_disclosure(&disclosure(&ben, legacy_cert(&ben), &david.agent, NOW_MS)).unwrap();
        body.disclosed_at_ms += 1;
        assert_eq!(
            verify_disclosure(
                &encode_disclosure(&body).unwrap(),
                &ctx_for(&david.agent, &ben.agent)
            ),
            Err(DisclosureError::BadCountersignature)
        );
    }

    #[test]
    fn success_runs_each_mldsa_once() {
        let ben = party();
        let david = party();
        let payload = disclosure(&ben, legacy_cert(&ben), &david.agent, NOW_MS);
        let mut c = CountingCrypto::default();
        verify_disclosure_with(&payload, &ctx_for(&david.agent, &ben.agent), &mut c).unwrap();
        assert_eq!((c.cert_calls, c.sig_calls), (1, 1));
    }

    fn verified(sender_byte: u8, at: u64) -> VerifiedDisclosure {
        VerifiedDisclosure {
            sender: [sender_byte; 32],
            user_id: [9u8; 32],
            certificate: vec![1, 2, 3],
            disclosed_at_ms: at,
        }
    }

    fn sender_n(i: u64) -> [u8; 32] {
        let mut s = [0u8; 32];
        for chunk in s.chunks_mut(8) {
            chunk.copy_from_slice(&i.to_le_bytes());
        }
        s
    }

    #[test]
    fn store_latest_wins() {
        let mut store = DisclosedCertStore::new();
        assert!(store.insert(verified(1, 100)));
        assert!(!store.insert(verified(1, 100)));
        assert!(!store.insert(verified(1, 50)));
        assert_eq!(store.get(&[1u8; 32]).unwrap().disclosed_at_ms, 100);
        assert!(store.insert(verified(1, 101)));
        assert_eq!(store.get(&[1u8; 32]).unwrap().disclosed_at_ms, 101);
        assert_eq!(store.len(), 1);
        assert!(store.remove(&[1u8; 32]).is_some());
        assert!(store.is_empty());
    }

    #[test]
    fn store_evicts_least_recently_used() {
        let mut store = DisclosedCertStore::new();
        for i in 0..DISCLOSED_CERT_STORE_CAP as u64 {
            let mut v = verified(0, 1);
            v.sender = sender_n(i);
            assert!(store.insert(v));
        }
        assert_eq!(store.len(), DISCLOSED_CERT_STORE_CAP);
        // Touch sender 0 so sender 1 becomes the LRU.
        assert!(store.get(&sender_n(0)).is_some());
        let mut newcomer = verified(0, 1);
        newcomer.sender = [0xff; 32];
        assert!(store.insert(newcomer));
        assert_eq!(store.len(), DISCLOSED_CERT_STORE_CAP);
        assert!(store.get(&sender_n(0)).is_some());
        assert!(store.get(&sender_n(1)).is_none());
        assert!(store.get(&[0xff; 32]).is_some());
    }
}
