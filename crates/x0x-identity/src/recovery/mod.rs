//! BIP-39 24-word owner recovery phrase encoding, validation, and key derivation.
//!
//! Format: 256-bit entropy + 8-bit SHA-256 checksum encoded across the official
//! 2048-word English BIP-39 wordlist (24 words, 11 bits per word).
//!
//! Derivation (v1 — FROZEN 17 Dec 2026; no passphrase, ever, for v1; KAT vectors are permanent):
//! `xi = blake3::derive_key("x0x owner key v1 2026-12-17 ML-DSA-65 xi", entropy)`
//! followed by `UserKeypair::from_seed(&xi)` (FIPS 204 ML-DSA-65).

use std::fmt;
use std::sync::OnceLock;

use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::KeyError;
use crate::identity::UserKeypair;

const RAW_WORDLIST: &str = include_str!("english.txt");

/// Number of words in a v1 x0x owner recovery phrase.
pub const WORD_COUNT: usize = 24;

/// Number of entropy bytes encoded by a 24-word recovery phrase.
pub const ENTROPY_BYTES: usize = 32;

/// Domain separation context for v1 owner recovery phrase derivation (FROZEN 17 Dec 2026; no passphrase in v1).
pub const DERIVATION_CONTEXT_V1: &str = "x0x owner key v1 2026-12-17 ML-DSA-65 xi";

/// Pinned SHA-256 digest of the official BIP-39 English wordlist.
pub const OFFICIAL_WORDLIST_SHA256: &str =
    "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";

const fn count_non_empty_lines(raw: &str) -> usize {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut count = 0;
    let mut line_has_non_ws = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            if line_has_non_ws {
                count += 1;
                line_has_non_ws = false;
            }
        } else if !b.is_ascii_whitespace() {
            line_has_non_ws = true;
        }
        i += 1;
    }
    if line_has_non_ws {
        count += 1;
    }
    count
}

const WORDLIST_LEN: usize = count_non_empty_lines(RAW_WORDLIST);
const _: [(); 2048] = [(); WORDLIST_LEN];

fn wordlist() -> &'static [&'static str; WORDLIST_LEN] {
    static WORDS: OnceLock<[&'static str; WORDLIST_LEN]> = OnceLock::new();
    WORDS.get_or_init(|| {
        let mut arr = [""; WORDLIST_LEN];
        for (slot, word) in arr.iter_mut().zip(
            RAW_WORDLIST
                .lines()
                .map(str::trim)
                .filter(|w| !w.is_empty()),
        ) {
            *slot = word;
        }
        arr
    })
}

/// 256-bit owner recovery entropy.
///
/// Zeroized on drop, redacted in `Debug`, and intentionally does not implement
/// `Display`, `Serialize`, `Deserialize`, or `Clone`.
pub struct Entropy(Zeroizing<[u8; ENTROPY_BYTES]>);

impl Entropy {
    /// Wrap raw 32-byte entropy.
    #[must_use]
    pub fn from_bytes(bytes: [u8; ENTROPY_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrow the raw 32-byte entropy.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ENTROPY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for Entropy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Entropy([REDACTED])")
    }
}

/// 24-word English BIP-39 recovery phrase.
///
/// Zeroized on drop, redacted in `Debug`, and intentionally does not implement
/// `Display`, `Serialize`, `Deserialize`, or `Clone`.
pub struct RecoveryPhrase(Zeroizing<String>);

impl RecoveryPhrase {
    /// Expose the phrase string strictly for writing to a secret terminal sink.
    ///
    /// Never pass this to stdout, stderr, JSON reports, tracing events, or errors.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Iterate over the 24 canonical words in order.
    pub fn words(&self) -> impl Iterator<Item = &str> {
        self.0.split_ascii_whitespace()
    }

    /// Return the 1-based word at `position` (`1..=24`).
    #[must_use]
    pub fn word_at(&self, position_1_based: usize) -> Option<&str> {
        if position_1_based == 0 || position_1_based > WORD_COUNT {
            return None;
        }
        self.words().nth(position_1_based - 1)
    }
}

impl fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryPhrase([REDACTED])")
    }
}

/// Errors returned when parsing a recovery phrase or deriving an owner key.
///
/// Error messages never include any word text from the caller's input.
#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    /// Input did not contain 24 whitespace-separated words.
    #[error("recovery phrase must contain {expected} words (got {got})")]
    WrongWordCount { expected: usize, got: usize },
    /// Word at 1-based `position` is not in the wordlist and is not a valid unique 4-char prefix.
    #[error("invalid word at position {position}")]
    UnknownWord { position: usize },
    /// 4-character prefix at 1-based `position` matched multiple words.
    #[error("ambiguous word prefix at position {position}")]
    AmbiguousPrefix { position: usize },
    /// 8-bit SHA-256 checksum encoded in the 24th word did not match the entropy.
    #[error("recovery phrase checksum mismatch")]
    ChecksumMismatch,
    /// ML-DSA-65 keypair derivation failed.
    #[error("failed to derive owner keypair: {0}")]
    KeyDerivation(#[from] KeyError),
}

/// Generate fresh 256-bit entropy from `OsRng` and its 24-word recovery phrase.
#[must_use]
pub fn generate() -> (RecoveryPhrase, Entropy) {
    let mut raw = Zeroizing::new([0u8; ENTROPY_BYTES]);
    OsRng.fill_bytes(&mut *raw);
    let entropy = Entropy(raw);
    let phrase = encode_entropy(&entropy);
    (phrase, entropy)
}

/// Encode 256-bit entropy into its canonical 24-word English BIP-39 phrase.
#[must_use]
pub fn encode_entropy(entropy: &Entropy) -> RecoveryPhrase {
    let digest_bytes: [u8; 32] = Sha256::digest(entropy.as_bytes()).into();
    let digest = Zeroizing::new(digest_bytes);
    let mut packed = Zeroizing::new([0u8; ENTROPY_BYTES + 1]);
    packed[..ENTROPY_BYTES].copy_from_slice(entropy.as_bytes());
    packed[ENTROPY_BYTES] = digest[0];

    let words = wordlist();
    let mut out = Zeroizing::new(String::with_capacity(24 * 9));
    for word_idx in 0..WORD_COUNT {
        if word_idx > 0 {
            out.push(' ');
        }
        let bit_start = word_idx * 11;
        let mut index = 0usize;
        for bit_off in 0..11 {
            let bit_pos = bit_start + bit_off;
            let byte = packed[bit_pos / 8];
            let bit = (byte >> (7 - (bit_pos % 8))) & 1;
            index = (index << 1) | (bit as usize);
        }
        out.push_str(words[index]);
    }
    RecoveryPhrase(out)
}

fn resolve_word(raw: &str, position: usize) -> Result<u16, RecoveryError> {
    let norm = Zeroizing::new(raw.trim().to_ascii_lowercase());
    if norm.is_empty() || !norm.is_ascii() {
        return Err(RecoveryError::UnknownWord { position });
    }
    let words = wordlist();
    if let Ok(idx) = words.binary_search(&norm.as_str()) {
        return Ok(idx as u16);
    }
    // Exact word wins above; otherwise accept ONLY an exact 4-char unique prefix.
    // 3-char non-words (e.g. "aba") and 5+ char typos/prefixes (e.g. "aband") are rejected.
    if norm.len() == 4 {
        let start = words.partition_point(|w| *w < norm.as_str());
        let mut match_idx = None;
        let mut match_count = 0usize;
        for (offset, candidate) in words[start..].iter().enumerate() {
            if candidate.starts_with(norm.as_str()) {
                match_idx = Some(start + offset);
                match_count += 1;
                if match_count > 1 {
                    return Err(RecoveryError::AmbiguousPrefix { position });
                }
            } else {
                break;
            }
        }
        if let Some(idx) = match_idx {
            return Ok(idx as u16);
        }
    }
    Err(RecoveryError::UnknownWord { position })
}

/// Parse and checksum-verify a 24-word recovery phrase into 256-bit [`Entropy`].
///
/// Normalises case and whitespace; exact words match first, otherwise unique
/// 4-character prefixes are accepted. Errors name only the 1-based word position.
///
/// # Errors
/// Returns [`RecoveryError`] on wrong word count, unknown/ambiguous words, or checksum mismatch.
pub fn parse(input: &str) -> Result<Entropy, RecoveryError> {
    let raw_words: Vec<&str> = input.split_whitespace().collect();
    if raw_words.len() != WORD_COUNT {
        return Err(RecoveryError::WrongWordCount {
            expected: WORD_COUNT,
            got: raw_words.len(),
        });
    }

    let mut indices = Zeroizing::new([0u16; WORD_COUNT]);
    for (idx, word) in raw_words.iter().enumerate() {
        indices[idx] = resolve_word(word, idx + 1)?;
    }

    let mut packed = Zeroizing::new([0u8; ENTROPY_BYTES + 1]);
    for (word_idx, &code) in indices.iter().enumerate() {
        let bit_start = word_idx * 11;
        for bit_off in 0..11 {
            let bit = ((code >> (10 - bit_off)) & 1) as u8;
            if bit != 0 {
                let bit_pos = bit_start + bit_off;
                packed[bit_pos / 8] |= 1u8 << (7 - (bit_pos % 8));
            }
        }
    }

    let expected_cs_bytes: [u8; 32] = Sha256::digest(&packed[..ENTROPY_BYTES]).into();
    let expected_cs = Zeroizing::new(expected_cs_bytes);
    if packed[ENTROPY_BYTES] != expected_cs[0] {
        return Err(RecoveryError::ChecksumMismatch);
    }

    let mut entropy = Zeroizing::new([0u8; ENTROPY_BYTES]);
    entropy.copy_from_slice(&packed[..ENTROPY_BYTES]);
    Ok(Entropy(entropy))
}

/// Check whether a user-entered confirmation word resolves to `expected_canonical`.
#[must_use]
pub fn matches_word(entered: &str, expected_canonical: &str) -> bool {
    let Ok(idx) = resolve_word(entered, 1) else {
        return false;
    };
    wordlist()[idx as usize] == expected_canonical
}

/// Return `true` if `word` (ASCII case-insensitive) is in the official English BIP-39 wordlist.
#[must_use]
pub fn is_bip39_word(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    wordlist().binary_search(&lower.as_str()).is_ok()
}

/// Derive the 32-byte FIPS 204 `xi` seed from 256-bit recovery [`Entropy`].
#[must_use]
pub fn derive_xi(entropy: &Entropy) -> Zeroizing<[u8; ENTROPY_BYTES]> {
    Zeroizing::new(blake3::derive_key(
        DERIVATION_CONTEXT_V1,
        entropy.as_bytes(),
    ))
}

/// Derive the deterministic ML-DSA-65 [`UserKeypair`] from 256-bit recovery [`Entropy`].
///
/// The v1 derivation is **FROZEN** (frozen 17 Dec 2026): no passphrase, ever, for v1,
/// and the v1 KAT vectors are permanent and must never change. Any future passphrase
/// or KDF change requires a separate v2 context string.
///
/// # Errors
/// Returns [`RecoveryError::KeyDerivation`] if seeded ML-DSA-65 key generation fails.
pub fn derive_owner(entropy: &Entropy) -> Result<UserKeypair, RecoveryError> {
    let xi = derive_xi(entropy);
    UserKeypair::from_seed(&xi).map_err(RecoveryError::KeyDerivation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_wordlist_sha256_and_invariants() {
        let digest = hex::encode(Sha256::digest(RAW_WORDLIST.as_bytes()));
        assert_eq!(digest, OFFICIAL_WORDLIST_SHA256);

        let words = wordlist();
        assert_eq!(words.len(), 2048);
        for pair in words.windows(2) {
            assert!(
                pair[0] < pair[1],
                "wordlist not strictly sorted: {:?}",
                pair
            );
        }

        let mut prefixes = std::collections::HashSet::with_capacity(2048);
        for w in words {
            let prefix: String = w.chars().take(4).collect();
            assert!(
                prefixes.insert(prefix.clone()),
                "duplicate 4-char prefix {prefix:?} on {w:?}"
            );
        }
    }

    #[test]
    fn recovery_kat_v1_frozen_zero_entropy_vector() {
        let entropy = Entropy::from_bytes([0x00; 32]);
        let phrase = encode_entropy(&entropy);
        let expected_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        assert_eq!(phrase.as_str(), expected_phrase);

        let decoded = parse(expected_phrase).expect("zero vector parses");
        assert_eq!(decoded.as_bytes(), &[0x00; 32]);

        let xi = derive_xi(&decoded);
        let kp = derive_owner(&decoded).expect("derive owner");
        // FROZEN 17 Dec 2026 (v1, no passphrase): permanent KAT vectors, must never change.
        assert_eq!(
            hex::encode(xi.as_slice()),
            "95be5d7b3d516cb27d5b9887261e69ff88fed146b43d9ea6eb0b14b85d84899b"
        );
        assert_eq!(
            hex::encode(kp.user_id().as_bytes()),
            "0deee5c515e8d6b885d6ca771ea602c86b5e4d75873bfedf25f071c1e2092c59"
        );
    }

    #[test]
    fn recovery_kat_v1_frozen_7f_entropy_vector() {
        let entropy = Entropy::from_bytes([0x7f; 32]);
        let phrase = encode_entropy(&entropy);
        let expected_phrase = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";
        assert_eq!(phrase.as_str(), expected_phrase);

        let decoded = parse(expected_phrase).expect("7f vector parses");
        assert_eq!(decoded.as_bytes(), &[0x7f; 32]);

        let xi = derive_xi(&decoded);
        let kp = derive_owner(&decoded).expect("derive owner");
        // FROZEN 17 Dec 2026 (v1, no passphrase): permanent KAT vectors, must never change.
        assert_eq!(
            hex::encode(xi.as_slice()),
            "88dee203bf57c8d148dd9159a7523aa3b175830fadc188a25601cfd9f3fac77a"
        );
        assert_eq!(
            hex::encode(kp.user_id().as_bytes()),
            "3e6da5e4b9825dcb501e776794c00b1ab4b511efcd9bfc2bf68c9d5595c5f7bd"
        );
    }

    #[test]
    fn recovery_checksum_mismatch_rejected() {
        let bad = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        let err = parse(bad).expect_err("bad checksum must fail");
        assert!(matches!(err, RecoveryError::ChecksumMismatch), "{err:?}");
    }

    #[test]
    fn recovery_random_round_trip() {
        let (phrase, entropy) = generate();
        let words: Vec<&str> = phrase.words().collect();
        assert_eq!(words.len(), 24);
        let parsed = parse(phrase.as_str()).expect("generated phrase must parse");
        assert_eq!(parsed.as_bytes(), entropy.as_bytes());
        let kp1 = derive_owner(&entropy).expect("derive 1");
        let kp2 = derive_owner(&parsed).expect("derive 2");
        assert_eq!(kp1.user_id(), kp2.user_id());
    }

    #[test]
    fn recovery_parse_normalisation_and_prefix_rules() {
        // Exact 3-char words ("art", "act") must match as exact words.
        assert!(matches_word("art", "art"));
        assert!(matches_word("ART", "art"));
        assert!(matches_word("act", "act"));
        // Exact 4-char unique prefix accepted; 5+ char prefix rejected; 3-char non-word rejected.
        assert!(matches_word("aban", "abandon"));
        assert!(matches_word("  ABAN  ", "abandon"));
        assert!(!matches_word("aband", "abandon"));
        assert!(!matches_word("aba", "abandon"));
        assert!(!matches_word("zzzz", "abandon"));

        // Full 24-word normalisation with mixed case, newlines, tabs, and 4-char prefixes.
        let messy = "  ABAN\taban\nABANDON aban aban aban aban aban aban aban aban aban\n\
                     aban aban aban aban aban aban aban aban aban aban aban  ART  ";
        let entropy = parse(messy).expect("normalised phrase parses");
        assert_eq!(entropy.as_bytes(), &[0x00; 32]);

        // 5-char truncated typo rejected with position only (no word leaked).
        let typo_5 = "aband abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let err = parse(typo_5).expect_err("5-char prefix must fail");
        assert!(
            matches!(err, RecoveryError::UnknownWord { position: 1 }),
            "{err:?}"
        );
        assert!(!err.to_string().contains("aband"), "{err}");

        // 3-char non-word rejected with position only.
        let typo_3 = "abandon aba abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let err = parse(typo_3).expect_err("3-char non-word must fail");
        assert!(
            matches!(err, RecoveryError::UnknownWord { position: 2 }),
            "{err:?}"
        );
        assert!(!err.to_string().contains("aba"), "{err}");

        // Unknown word never leaks input text.
        let secret_garbage = "abandon abandon xylophone123 abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let err = parse(secret_garbage).expect_err("unknown word must fail");
        assert!(
            matches!(err, RecoveryError::UnknownWord { position: 3 }),
            "{err:?}"
        );
        assert!(!err.to_string().contains("xylophone123"), "{err}");

        // Wrong word count (23 and 25).
        let words_23 = vec!["abandon"; 23].join(" ");
        let err23 = parse(&words_23).expect_err("23 words must fail");
        assert!(matches!(
            err23,
            RecoveryError::WrongWordCount {
                expected: 24,
                got: 23
            }
        ));

        let words_25 = vec!["abandon"; 25].join(" ");
        let err25 = parse(&words_25).expect_err("25 words must fail");
        assert!(matches!(
            err25,
            RecoveryError::WrongWordCount {
                expected: 24,
                got: 25
            }
        ));
    }

    #[test]
    fn recovery_phrase_and_entropy_debug_is_redacted() {
        let (phrase, entropy) = generate();
        let dbg_p = format!("{phrase:?}");
        let dbg_e = format!("{entropy:?}");
        assert_eq!(dbg_p, "RecoveryPhrase([REDACTED])");
        assert_eq!(dbg_e, "Entropy([REDACTED])");
        // The type name itself contains BIP-39 words ("cover", "over", "very").
        let unredacted = dbg_p
            .replace("RecoveryPhrase", "")
            .replace("[REDACTED]", "");
        for word in phrase.words() {
            assert!(!unredacted.contains(word));
        }
    }
}
