//! Distributed discovery index (Phase C.2).
//!
//! Partition-tolerant, DHT-free group discovery using sharded gossip
//! topics. Design source of truth:
//! `docs/design/named-groups-full-model.md` §"Distributed Discovery Index".
//!
//! Three shard kinds:
//!
//! - **Tag shards** — `x0x.directory.tag.{N}` where
//!   `N = BLAKE3("x0x-group-tag" || lowercase(tag)) % 65536`.
//! - **Name shards** — `x0x.directory.name.{N}` where
//!   `N = BLAKE3("x0x-group-name" || lowercase(word)) % 65536`, one
//!   shard per whitespace-delimited word in the group name.
//! - **Exact-ID shards** — `x0x.directory.id.{N}` where
//!   `N = BLAKE3("x0x-group-id" || group_id) % 65536`. Used only for
//!   `PublicDirectory` groups (never for `Hidden` or
//!   `ListedToContacts`, per privacy rules).
//!
//! Messages on every shard topic are [`DirectoryMessage`] variants:
//! - `Card` — signed `GroupCard` data-plane payload.
//! - `Digest` — anti-entropy summary of known entries.
//! - `Pull` — request missing/stale cards from peers.
//!
//! Receivers de-duplicate by `group_id`, keeping the highest valid
//! signed revision. TTL is only cache cleanup, not the primary
//! validity mechanism — D.3 signed `GroupCard::supersedes` drives
//! immediate replacement.

use crate::groups::directory::{
    cached_delegation_is_live, CachedCardTrust, CardRefusal, CardReplacement, CardVerdict,
    DelegationFloorRegister, GroupCard,
};
use crate::groups::policy::GroupDiscoverability;
use crate::revocation::RevocationSet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Number of shards per shard kind. 65,536 = 16-bit space, plenty of room
/// to amortise popular tags/names across many peers.
pub const SHARD_COUNT: u32 = 65_536;

/// Domain-separation tag for tag-shard computation.
pub const TAG_DOMAIN: &[u8] = b"x0x-group-tag";

/// Domain-separation tag for name-shard computation.
pub const NAME_DOMAIN: &[u8] = b"x0x-group-name";

/// Domain-separation tag for exact-id-shard computation.
pub const ID_DOMAIN: &[u8] = b"x0x-group-id";

/// Topic prefix for directory shards.
pub const DIRECTORY_TOPIC_PREFIX: &str = "x0x.directory";

/// Maximum number of shards a single daemon subscribes to by default.
/// Bounds memory and anti-entropy load. Users can raise via config if
/// they intentionally want to index more of the public directory.
pub const DEFAULT_MAX_SUBSCRIPTIONS: usize = 512;

/// Maximum entries kept in a single shard cache. Bounded LRU.
pub const DEFAULT_MAX_ENTRIES_PER_SHARD: usize = 4_096;

/// Maximum number of entries accepted in a single `Digest` message.
pub const MAX_DIGEST_ENTRIES: usize = 256;

/// Maximum number of group IDs accepted in a single `Pull` message.
pub const MAX_PULL_GROUP_IDS: usize = 32;

/// Maximum number of distinct `group_id`s a single signer may hold in one shard.
pub const DEFAULT_MAX_CARDS_PER_SIGNER_PER_SHARD: usize = 16;

/// Maximum number of tags a group may publish on (hot-tag mitigation).
pub const MAX_TAGS_PER_GROUP: usize = 16;

/// Maximum number of name words a group may fan out on.
pub const MAX_NAME_WORDS: usize = 8;

/// Internal refusal distinguishing per-signer quota refusals from card
/// authority refusals without altering the public `CardRefusal` enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InsertRefusal {
    Card(CardRefusal),
    QuotaRefused,
}

impl InsertRefusal {
    fn into_card_refusal(self) -> CardRefusal {
        match self {
            Self::Card(refusal) => refusal,
            Self::QuotaRefused => CardRefusal::Authority,
        }
    }
}

/// Kind of directory shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ShardKind {
    Tag,
    Name,
    Id,
    /// A variant this node does not know, sent by a newer peer (#1604).
    /// Decoding never fails on it; every consumer treats it fail-closed,
    /// and it is never encoded (so never signed, re-gossiped or stored).
    #[serde(other, skip_serializing)]
    Unknown,
}

impl ShardKind {
    /// Domain-separation bytes for this kind.
    #[must_use]
    pub fn domain(self) -> &'static [u8] {
        match self {
            Self::Tag => TAG_DOMAIN,
            Self::Name => NAME_DOMAIN,
            Self::Id => ID_DOMAIN,
            Self::Unknown => b"x0x-group-unknown",
        }
    }

    /// Human-readable name used in topic strings.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tag => "tag",
            Self::Name => "name",
            Self::Id => "id",
            Self::Unknown => "unknown",
        }
    }

    /// Parse from a string slice. Case-insensitive.
    #[must_use]
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "tag" => Some(Self::Tag),
            "name" => Some(Self::Name),
            "id" => Some(Self::Id),
            _ => None,
        }
    }
}

/// Compute the shard index for a given `(kind, key)` pair. The `key` is
/// the **already-normalised** input (lowercased tag/name-word, or
/// raw `group_id` for the id shard).
#[must_use]
pub fn shard_of(kind: ShardKind, key: &str) -> u32 {
    let mut buf = Vec::with_capacity(kind.domain().len() + key.len() + 1);
    buf.extend_from_slice(kind.domain());
    buf.push(b'|');
    buf.extend_from_slice(key.as_bytes());
    let hash = blake3::hash(&buf);
    let bytes = hash.as_bytes();
    let n = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    n % SHARD_COUNT
}

/// Topic string for a shard.
#[must_use]
pub fn topic_for(kind: ShardKind, shard: u32) -> String {
    format!("{}.{}.{}", DIRECTORY_TOPIC_PREFIX, kind.as_str(), shard)
}

/// Normalise a tag: lowercase, trimmed.
#[must_use]
pub fn normalize_tag(tag: &str) -> String {
    tag.trim().to_lowercase()
}

/// Normalise the group name into searchable words. Whitespace-split,
/// lowercased, short-word (< 2 chars) filtered.
#[must_use]
pub fn name_words(name: &str) -> Vec<String> {
    let mut words: Vec<String> = name
        .split_whitespace()
        .filter_map(|w| {
            let w = w
                .trim_matches(|c: char| !c.is_alphanumeric())
                .to_lowercase();
            if w.len() >= 2 {
                Some(w)
            } else {
                None
            }
        })
        .collect();
    words.sort();
    words.dedup();
    words.truncate(MAX_NAME_WORDS);
    words
}

/// Compute the full set of shards a `PublicDirectory` group publishes to,
/// given its (already-normalised) tags, name, and stable `group_id`.
///
/// Returns a deterministic, deduplicated list of `(kind, shard, key)`
/// triples. The `key` is the normalised token; callers may use it for
/// debugging/logging.
#[must_use]
pub fn shards_for_public(
    tags: &[String],
    name: &str,
    group_id: &str,
) -> Vec<(ShardKind, u32, String)> {
    let mut out: Vec<(ShardKind, u32, String)> = Vec::new();

    let mut tag_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for raw in tags.iter().take(MAX_TAGS_PER_GROUP) {
        let t = normalize_tag(raw);
        if t.is_empty() || !tag_seen.insert(t.clone()) {
            continue;
        }
        out.push((ShardKind::Tag, shard_of(ShardKind::Tag, &t), t));
    }

    for word in name_words(name) {
        out.push((ShardKind::Name, shard_of(ShardKind::Name, &word), word));
    }

    out.push((
        ShardKind::Id,
        shard_of(ShardKind::Id, group_id),
        group_id.to_string(),
    ));

    out
}

/// Whether `card` legitimately maps to `(kind, shard)` under
/// [`shards_for_public`].
#[must_use]
pub fn card_matches_shard(card: &GroupCard, kind: ShardKind, shard: u32) -> bool {
    shards_for_public(&card.tags, &card.name, &card.group_id)
        .iter()
        .any(|(k, s, _)| *k == kind && *s == shard)
}

/// Decide whether a group may publish to **public** shards at all.
///
/// Privacy contract from the design doc:
/// - `Hidden` — must never leak to any public discovery surface.
/// - `ListedToContacts` — must never publish to public tag/name/id
///   shards. Uses contact-scoped pairwise sync instead (see
///   [`ListedToContactsDigest`]).
/// - `PublicDirectory` — may publish to all three shard kinds.
#[must_use]
pub fn may_publish_to_public_shards(discoverability: GroupDiscoverability) -> bool {
    matches!(discoverability, GroupDiscoverability::PublicDirectory)
}

/// Anti-entropy digest for a single cached group entry. Minimum set of
/// fields per design: `group_id`, `revision`, `state_hash`, `expires_at`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DigestEntry {
    pub group_id: String,
    pub revision: u64,
    pub state_hash: String,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub proven: bool,
}

impl DigestEntry {
    /// Whether the advertised card has expired (see
    /// [`GroupCard::is_expired_at`]). `0` is treated as expired so fake
    /// digest entries cannot bypass expiry.
    #[must_use]
    pub(crate) fn is_expired_at(&self, now_ms: u64) -> bool {
        self.expires_at == 0
            || self
                .expires_at
                .saturating_add(super::directory::MAX_CLOCK_SKEW_MS)
                < now_ms
    }

    /// Build a digest entry from a card without recorded trust provenance.
    #[must_use]
    pub fn from_card(card: &GroupCard) -> Self {
        Self::from_card_with_trust(card, None)
    }

    /// Build a digest entry from a cached card and its verified trust provenance.
    #[must_use]
    pub fn from_card_with_trust(card: &GroupCard, trust: Option<&CachedCardTrust>) -> Self {
        let trusted = matches!(
            trust,
            Some(CachedCardTrust::OwnerSigned | CachedCardTrust::Delegated { .. })
        );
        Self {
            group_id: card.group_id.clone(),
            revision: card.revision,
            state_hash: card.state_hash.clone(),
            expires_at: card.expires_at,
            proven: trusted && card.is_genesis_proven() && card.is_signed(),
        }
    }
}

/// Messages carried on `x0x.directory.{kind}.{shard}` topics.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "m", rename_all = "snake_case")]
#[non_exhaustive]
pub enum DirectoryMessage {
    /// Signed card — data plane.
    Card {
        /// The signed card. Receiver must verify the authority signature
        /// before caching.
        card: Box<GroupCard>,
    },
    /// Advertise known entries on this shard — AE summary.
    Digest {
        shard: u32,
        kind: ShardKind,
        entries: Vec<DigestEntry>,
    },
    /// Request the holder to (re)publish specific group_ids this peer
    /// observed in a digest but does not hold, or holds at a stale
    /// revision.
    Pull {
        shard: u32,
        kind: ShardKind,
        group_ids: Vec<String>,
    },
}

impl DirectoryMessage {
    /// Serialize for gossip.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Parse an incoming payload.
    ///
    /// #1604: a message with a variant this node does not know (top level
    /// or nested, such as a card's policy) is an error, counted and logged
    /// by `wire_compat`, before any signature check.
    pub fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        crate::wire_compat::decode_json("DirectoryMessage", "", bytes)
            .map_err(<serde_json::Error as serde::de::Error>::custom)
    }
}

fn signer_key(card: &GroupCard) -> String {
    card.authority_agent_id.to_ascii_lowercase()
}

/// Bounded in-memory cache of signed cards keyed by `group_id`, keeping
/// only the highest-revision valid card per id. Used by subscribed
/// shards.
///
/// Capacity is enforced per-shard via heaviest-signer-first LRU eviction on
/// insert. New `group_id`s are capped per signer per shard; updates to an
/// already-cached `group_id` bypass the quota. Pinned group IDs are never
/// evicted for capacity. Withdrawal cards cause immediate eviction regardless
/// of revision ordering.
#[derive(Debug)]
pub struct DirectoryShardCache {
    capacity: usize,
    per_signer_cap: usize,
    shards: BTreeMap<(ShardKind, u32), BTreeMap<String, GroupCard>>,
    trust: BTreeMap<(ShardKind, u32), BTreeMap<String, CachedCardTrust>>,
    recency: BTreeMap<(ShardKind, u32), Vec<String>>,
    signer_counts: BTreeMap<(ShardKind, u32), BTreeMap<String, usize>>,
    pinned: BTreeSet<String>,
}

impl Default for DirectoryShardCache {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ENTRIES_PER_SHARD)
    }
}

impl DirectoryShardCache {
    /// Create an empty cache with the given per-shard capacity and default
    /// per-signer quota.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self::with_per_signer_cap(capacity, DEFAULT_MAX_CARDS_PER_SIGNER_PER_SHARD)
    }

    /// Create an empty cache with explicit per-shard capacity and per-signer
    /// quota.
    #[must_use]
    pub fn with_per_signer_cap(capacity: usize, per_signer_cap: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            per_signer_cap: per_signer_cap.max(1),
            shards: BTreeMap::new(),
            trust: BTreeMap::new(),
            recency: BTreeMap::new(),
            signer_counts: BTreeMap::new(),
            pinned: BTreeSet::new(),
        }
    }

    /// Protect `group_id` from capacity eviction across all shards.
    pub fn pin_group_id(&mut self, group_id: impl Into<String>) {
        self.pinned.insert(group_id.into());
    }

    /// Remove capacity-eviction protection for `group_id`.
    pub fn unpin_group_id(&mut self, group_id: &str) {
        self.pinned.remove(group_id);
    }

    /// Whether `group_id` is protected from capacity eviction.
    #[must_use]
    pub fn is_pinned(&self, group_id: &str) -> bool {
        self.pinned.contains(group_id)
    }

    fn dec_signer_count(&mut self, key: &(ShardKind, u32), signer: &str) {
        if let Some(counts) = self.signer_counts.get_mut(key) {
            if let Some(c) = counts.get_mut(signer) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    counts.remove(signer);
                }
            }
        }
    }

    fn signer_count(&self, key: &(ShardKind, u32), signer: &str) -> usize {
        self.signer_counts
            .get(key)
            .and_then(|m| m.get(signer))
            .copied()
            .unwrap_or(0)
    }

    fn pick_eviction_victim(&self, key: &(ShardKind, u32)) -> Option<String> {
        let slot = self.shards.get(key)?;
        let recency = self.recency.get(key)?;
        let mut evictable_counts: BTreeMap<String, usize> = BTreeMap::new();
        for gid in recency {
            if self.pinned.contains(gid) {
                continue;
            }
            if let Some(card) = slot.get(gid) {
                *evictable_counts.entry(signer_key(card)).or_insert(0) += 1;
            }
        }
        let max_count = evictable_counts.values().copied().max()?;
        recency
            .iter()
            .find(|gid| {
                if self.pinned.contains(*gid) {
                    return false;
                }
                slot.get(*gid)
                    .and_then(|c| evictable_counts.get(&signer_key(c)))
                    .is_some_and(|&count| count == max_count)
            })
            .cloned()
    }

    /// Number of shards this cache currently tracks.
    #[must_use]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Insert a signed card into a shard. Returns `true` if the card was
    /// accepted (higher-or-equal revision vs any existing entry).
    ///
    /// The caller is responsible for verifying the authority signature
    /// **before** calling this — `insert` does not re-verify.
    pub fn insert(&mut self, kind: ShardKind, shard: u32, card: GroupCard) -> bool {
        let inferred = CachedCardTrust::inferred_without_delegation(&card);
        self.insert_with_trust(kind, shard, card, Some(inferred))
    }

    /// Insert a locally-signed or pre-verified card into a shard with explicit
    /// trust provenance (e.g. [`CachedCardTrust::Delegated`]).
    pub fn insert_with_verified_trust(
        &mut self,
        kind: ShardKind,
        shard: u32,
        card: GroupCard,
        trust: CachedCardTrust,
    ) -> bool {
        self.insert_with_trust(kind, shard, card, Some(trust))
    }

    fn insert_with_trust(
        &mut self,
        kind: ShardKind,
        shard: u32,
        card: GroupCard,
        card_trust: Option<CachedCardTrust>,
    ) -> bool {
        self.insert_with_trust_inner(kind, shard, card, card_trust, false)
    }

    fn insert_with_trust_inner(
        &mut self,
        kind: ShardKind,
        shard: u32,
        card: GroupCard,
        card_trust: Option<CachedCardTrust>,
        force_replace: bool,
    ) -> bool {
        let key = (kind, shard);

        if card.withdrawn {
            self.remove(kind, shard, &card.group_id);
            return true;
        }

        let new_signer = signer_key(&card);
        let existing_signer = self
            .shards
            .get(&key)
            .and_then(|slot| slot.get(&card.group_id))
            .map(|existing| {
                (
                    signer_key(existing),
                    card.supersedes(existing) || card.revision > existing.revision,
                )
            });
        match existing_signer {
            Some((prev_signer, monotonic)) => {
                if !force_replace && !monotonic {
                    return false;
                }
                if prev_signer != new_signer
                    && self.signer_count(&key, &new_signer) >= self.per_signer_cap
                {
                    return false;
                }
            }
            None => {
                if self.signer_count(&key, &new_signer) >= self.per_signer_cap {
                    return false;
                }
            }
        }

        let trust =
            card_trust.unwrap_or_else(|| CachedCardTrust::inferred_without_delegation(&card));
        let group_id = card.group_id.clone();

        let prev_signer = self
            .shards
            .entry(key)
            .or_default()
            .insert(group_id.clone(), card)
            .map(|prev| signer_key(&prev));
        if let Some(prev_signer) = prev_signer {
            self.dec_signer_count(&key, &prev_signer);
        }
        *self
            .signer_counts
            .entry(key)
            .or_default()
            .entry(new_signer)
            .or_insert(0) += 1;

        self.trust
            .entry(key)
            .or_default()
            .insert(group_id.clone(), trust);
        let recency = self.recency.entry(key).or_default();
        recency.retain(|g| g != &group_id);
        recency.push(group_id);

        while self.recency.get(&key).map_or(0, Vec::len) > self.capacity {
            let Some(victim) = self.pick_eviction_victim(&key) else {
                break;
            };
            self.remove(kind, shard, &victim);
        }
        true
    }

    /// Insert a card received from another node (legacy wrapper without
    /// delegation/floor state).
    pub fn insert_checked(
        &mut self,
        kind: ShardKind,
        shard: u32,
        card: GroupCard,
        roster_admins: &BTreeSet<String>,
        now_ms: u64,
    ) -> Result<bool, CardRefusal> {
        let roster_opt = (!roster_admins.is_empty()).then_some(roster_admins);
        let empty_revocations = RevocationSet::default();
        let empty_floors = DelegationFloorRegister::default();
        self.insert_checked_with_delegation(
            kind,
            shard,
            card,
            roster_opt,
            now_ms,
            &empty_revocations,
            &empty_floors,
        )
        .map(|verdict| verdict.replacement == CardReplacement::Replace)
    }

    /// Delegation- and floor-aware shard insertion. Returns `Ok(CardVerdict)`
    /// (`Replace` or `Stale`) or `Err(CardRefusal)`.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_checked_with_delegation(
        &mut self,
        kind: ShardKind,
        shard: u32,
        card: GroupCard,
        roster_admins: Option<&BTreeSet<String>>,
        now_ms: u64,
        revocations: &RevocationSet,
        floors: &DelegationFloorRegister,
    ) -> Result<CardVerdict, CardRefusal> {
        self.insert_checked_with_stub_owner(
            kind,
            shard,
            card,
            None,
            roster_admins,
            now_ms,
            revocations,
            floors,
        )
    }

    /// Delegation- and floor-aware shard insertion with optional
    /// `stub_genesis_owner` binding for defence in depth (§4.6).
    #[allow(clippy::too_many_arguments)]
    pub fn insert_checked_with_stub_owner(
        &mut self,
        kind: ShardKind,
        shard: u32,
        card: GroupCard,
        stub_genesis_owner: Option<&str>,
        roster_admins: Option<&BTreeSet<String>>,
        now_ms: u64,
        revocations: &RevocationSet,
        floors: &DelegationFloorRegister,
    ) -> Result<CardVerdict, CardRefusal> {
        self.insert_checked_with_stub_owner_detailed(
            kind,
            shard,
            card,
            stub_genesis_owner,
            roster_admins,
            now_ms,
            revocations,
            floors,
        )
        .map_err(InsertRefusal::into_card_refusal)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_checked_with_stub_owner_detailed(
        &mut self,
        kind: ShardKind,
        shard: u32,
        card: GroupCard,
        stub_genesis_owner: Option<&str>,
        roster_admins: Option<&BTreeSet<String>>,
        now_ms: u64,
        revocations: &RevocationSet,
        floors: &DelegationFloorRegister,
    ) -> Result<CardVerdict, InsertRefusal> {
        // An expired withdrawal still removes a listing and stores nothing.
        if !card.withdrawn && card.is_expired_at(now_ms) {
            return Err(InsertRefusal::Card(CardRefusal::Expired));
        }
        let verdict_for = |cached: Option<&GroupCard>, cached_trust: Option<&CachedCardTrust>| {
            if card.withdrawn {
                card.withdrawal_verdict_with_delegation(
                    cached,
                    cached_trust,
                    roster_admins,
                    now_ms,
                    revocations,
                    floors,
                )
            } else {
                let ctx = crate::groups::directory::DelegationContext {
                    cached_card: cached,
                    cached_trust,
                    stub_genesis_owner,
                };
                card.replacement_verdict_with_context(
                    &ctx,
                    roster_admins,
                    now_ms,
                    revocations,
                    floors,
                )
            }
        };

        let key = (kind, shard);
        let is_owner_self = card.is_signed()
            && !card.owner_agent_id.is_empty()
            && card
                .authority_agent_id
                .eq_ignore_ascii_case(&card.owner_agent_id);
        let incoming_owner_floor = if is_owner_self {
            card.delegation_floor
                .filter(|&f| f > 0 && f <= card.revision)
        } else {
            None
        };

        let mut any_live = false;
        let mut admitted_trust: Option<CachedCardTrust> = None;
        let mut evict_other_shards: Vec<(ShardKind, u32)> = Vec::new();
        for (shard_key, slot) in &self.shards {
            if let Some(cached) = slot.get(&card.group_id) {
                if cached.expiry_millis() < now_ms {
                    if *shard_key != key {
                        evict_other_shards.push(*shard_key);
                    }
                    continue;
                }
                any_live = true;
                let trust = self
                    .trust
                    .get(shard_key)
                    .and_then(|t| t.get(&card.group_id));
                let verdict = verdict_for(Some(cached), trust);
                if let CardReplacement::Refused(refusal) = verdict.replacement {
                    return Err(InsertRefusal::Card(refusal));
                }
                if verdict.admitted_trust.is_some() {
                    admitted_trust = verdict.admitted_trust;
                }
                if *shard_key != key {
                    let cached_delegation_invalid = matches!(
                        trust,
                        Some(CachedCardTrust::Delegated {
                            delegate,
                            granted_at_revision,
                            expires_at,
                        }) if !cached_delegation_is_live(
                            cached,
                            delegate,
                            *granted_at_revision,
                            *expires_at,
                            incoming_owner_floor,
                            now_ms,
                            revocations,
                            floors,
                        )
                    );
                    let is_non_monotonic_reclaim = verdict.replacement == CardReplacement::Replace
                        && !card.supersedes(cached)
                        && card.revision <= cached.revision;
                    if card.withdrawn || cached_delegation_invalid || is_non_monotonic_reclaim {
                        evict_other_shards.push(*shard_key);
                    }
                }
            }
        }
        if !any_live {
            let verdict = verdict_for(None, None);
            if let CardReplacement::Refused(refusal) = verdict.replacement {
                return Err(InsertRefusal::Card(refusal));
            }
            admitted_trust = verdict.admitted_trust;
        }

        let incoming_signer = signer_key(&card);
        let same_shard_signer = self
            .shards
            .get(&key)
            .and_then(|slot| slot.get(&card.group_id))
            .map(signer_key);
        let replaces_same_signer = same_shard_signer
            .as_deref()
            .is_some_and(|s| s == incoming_signer);
        if !card.withdrawn
            && !replaces_same_signer
            && self.signer_count(&key, &incoming_signer) >= self.per_signer_cap
        {
            return Err(InsertRefusal::QuotaRefused);
        }

        let mut force_replace = false;
        if let Some(cached) = self
            .shards
            .get(&key)
            .and_then(|slot| slot.get(&card.group_id))
        {
            let expired = cached.expiry_millis() < now_ms;
            let same_trust = self.trust.get(&key).and_then(|t| t.get(&card.group_id));
            let verdict = verdict_for(Some(cached), same_trust);
            match verdict.replacement {
                _ if expired => {
                    force_replace = true;
                }
                CardReplacement::Replace => {
                    admitted_trust = verdict.admitted_trust.or(admitted_trust);
                    force_replace = true;
                }
                CardReplacement::Stale => {
                    for (other_kind, other_shard) in evict_other_shards {
                        self.remove(other_kind, other_shard, &card.group_id);
                    }
                    return Ok(verdict);
                }
                CardReplacement::Refused(refusal) => return Err(InsertRefusal::Card(refusal)),
            }
        }

        for (other_kind, other_shard) in evict_other_shards {
            self.remove(other_kind, other_shard, &card.group_id);
        }
        if admitted_trust.is_none() && !card.withdrawn && card.delegation.is_some() {
            // When another shard already holds the same or newer revision,
            // cross-shard checks return `Stale` (`admitted_trust: None`).
            // Evaluate against an empty slot so this shard records verified
            // `Delegated` trust rather than degrading to `Unproven`.
            let fresh = verdict_for(None, None);
            if fresh.replacement == CardReplacement::Replace {
                admitted_trust = fresh.admitted_trust;
            }
        }
        let inserted =
            self.insert_with_trust_inner(kind, shard, card, admitted_trust.clone(), force_replace);
        Ok(CardVerdict {
            replacement: if inserted {
                CardReplacement::Replace
            } else {
                CardReplacement::Stale
            },
            admitted_trust: inserted.then_some(admitted_trust).flatten(),
            delegation_failure: None,
        })
    }

    /// Evict any cached `Delegated` cards for `(group_id, owner_agent_id)`
    /// across all shards whose `granted_at_revision < floor`.
    pub fn evict_floored_delegations_for_group(
        &mut self,
        group_id: &str,
        owner_agent_id: &str,
        floor: u64,
    ) -> usize {
        if floor == 0 || group_id.is_empty() || owner_agent_id.is_empty() {
            return 0;
        }
        let to_evict: Vec<(ShardKind, u32, String)> = self
            .shards
            .iter()
            .filter_map(|(shard_key, slot)| {
                let (gid, cached) = slot
                    .iter()
                    .find(|(gid, _)| gid.eq_ignore_ascii_case(group_id))?;
                if !cached.owner_agent_id.eq_ignore_ascii_case(owner_agent_id) {
                    return None;
                }
                let trust = self.trust.get(shard_key).and_then(|t| t.get(gid));
                match trust {
                    Some(CachedCardTrust::Delegated {
                        granted_at_revision,
                        ..
                    }) if *granted_at_revision < floor => {
                        Some((shard_key.0, shard_key.1, gid.clone()))
                    }
                    _ => None,
                }
            })
            .collect();
        let evicted = to_evict.len();
        for (kind, shard, gid) in to_evict {
            self.remove(kind, shard, &gid);
        }
        evicted
    }

    /// Look up a card by `group_id` across all subscribed shards, preferring
    /// the highest `(revision, issued_at)` when multiple shards cache the group.
    #[must_use]
    pub fn get(&self, group_id: &str) -> Option<&GroupCard> {
        self.shards
            .values()
            .filter_map(|slot| slot.get(group_id))
            .max_by_key(|card| (card.revision, card.issued_at))
    }

    /// Look up a card and its recorded trust provenance across all subscribed
    /// shards, preferring the highest `(revision, issued_at)` and proven trust.
    #[must_use]
    pub fn get_with_trust(&self, group_id: &str) -> Option<(&GroupCard, Option<&CachedCardTrust>)> {
        self.shards
            .iter()
            .filter_map(|(key, slot)| {
                slot.get(group_id)
                    .map(|card| (card, self.trust.get(key).and_then(|t| t.get(group_id))))
            })
            .max_by_key(|(card, trust)| {
                let trusted = matches!(
                    trust,
                    Some(CachedCardTrust::OwnerSigned | CachedCardTrust::Delegated { .. })
                );
                (card.revision, card.issued_at, trusted)
            })
    }

    /// Look up the cached card for `group_id` inside one specific `(kind, shard)`.
    #[must_use]
    pub fn get_in_shard(&self, kind: ShardKind, shard: u32, group_id: &str) -> Option<&GroupCard> {
        self.shards
            .get(&(kind, shard))
            .and_then(|slot| slot.get(group_id))
    }

    /// Remove a group from a specific shard. Idempotent.
    pub fn remove(&mut self, kind: ShardKind, shard: u32, group_id: &str) {
        let key = (kind, shard);
        let (removed_signer, shard_empty) = match self.shards.get_mut(&key) {
            Some(slot) => {
                let signer = slot.remove(group_id).map(|card| signer_key(&card));
                (signer, slot.is_empty())
            }
            None => (None, false),
        };
        if shard_empty {
            self.shards.remove(&key);
            self.trust.remove(&key);
            self.recency.remove(&key);
            self.signer_counts.remove(&key);
            return;
        }
        if let Some(signer) = removed_signer {
            self.dec_signer_count(&key, &signer);
        }
        if let Some(trust_slot) = self.trust.get_mut(&key) {
            trust_slot.remove(group_id);
        }
        if let Some(recency) = self.recency.get_mut(&key) {
            recency.retain(|g| g != group_id);
        }
    }

    /// Drop every expired card.
    pub(crate) fn prune_expired(&mut self, now_ms: u64) {
        let expired: Vec<(ShardKind, u32, String)> = self
            .shards
            .iter()
            .flat_map(|(&(kind, shard), slot)| {
                slot.values()
                    .filter(|card| card.is_expired_at(now_ms))
                    .map(move |card| (kind, shard, card.group_id.clone()))
            })
            .collect();
        for (kind, shard, group_id) in &expired {
            self.remove(*kind, *shard, group_id);
        }
    }

    /// Get all cards in a specific shard.
    #[must_use]
    pub fn shard_cards(&self, kind: ShardKind, shard: u32) -> Vec<GroupCard> {
        self.shards
            .get(&(kind, shard))
            .map(|s| s.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Build a digest of a shard's current state.
    #[must_use]
    pub fn shard_digest(&self, kind: ShardKind, shard: u32) -> Vec<DigestEntry> {
        let key = (kind, shard);
        let trust_slot = self.trust.get(&key);
        self.shards
            .get(&key)
            .map(|s| {
                s.values()
                    .map(|card| {
                        DigestEntry::from_card_with_trust(
                            card,
                            trust_slot.and_then(|t| t.get(&card.group_id)),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Given a peer's digest, return the `group_id`s we should pull
    /// (peer has newer revision than us, peer advertises a proven card while
    /// our cached copy is unproven, or we don't have it at all).
    #[must_use]
    pub fn pull_targets(
        &self,
        kind: ShardKind,
        shard: u32,
        peer_digest: &[DigestEntry],
    ) -> Vec<String> {
        let key = (kind, shard);
        let slot = self.shards.get(&key);
        let trust_slot = self.trust.get(&key);
        peer_digest
            .iter()
            .filter(|entry| match slot.and_then(|s| s.get(&entry.group_id)) {
                Some(local) => {
                    let local_trusted = matches!(
                        trust_slot.and_then(|t| t.get(&entry.group_id)),
                        Some(CachedCardTrust::OwnerSigned | CachedCardTrust::Delegated { .. })
                    );
                    let local_proven = local_trusted && local.is_genesis_proven();
                    entry.revision > local.revision || (entry.proven && !local_proven)
                }
                None => true,
            })
            .map(|e| e.group_id.clone())
            .collect()
    }

    /// Total number of cached cards across all shards (deduped by
    /// group_id across shards).
    #[must_use]
    pub fn total_unique_groups(&self) -> usize {
        let mut seen = std::collections::HashSet::new();
        for slot in self.shards.values() {
            for id in slot.keys() {
                seen.insert(id.clone());
            }
        }
        seen.len()
    }

    /// Iterate over all cached cards across all shards. Duplicates may
    /// be emitted if the same group lives in multiple shards (tag +
    /// name + id all hit).
    pub fn iter_all(&self) -> impl Iterator<Item = &GroupCard> {
        self.shards.values().flat_map(|s| s.values())
    }

    /// Full-text-ish search by tag or name substring across ALL cached
    /// shards. Case-insensitive. Returns a deduplicated (by group_id)
    /// list of cards.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<GroupCard> {
        let q = query.to_lowercase();
        let mut seen = std::collections::HashSet::<String>::new();
        let mut out = Vec::new();
        for card in self.iter_all() {
            if seen.contains(&card.group_id) {
                continue;
            }
            let name_match = card.name.to_lowercase().contains(&q);
            let tag_match = card.tags.iter().any(|t| normalize_tag(t).contains(&q));
            let id_match = card.group_id == q;
            if name_match || tag_match || id_match {
                seen.insert(card.group_id.clone());
                out.push(card.clone());
            }
        }
        out
    }
}

/// Contact-scoped digest carried over the existing direct-message
/// channel. Never published to public topics.
///
/// The sender enumerates their `ListedToContacts` groups (digest
/// entries only — no full cards in the digest itself) so the recipient
/// can pull specific groups they're missing via a second direct
/// message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListedToContactsDigest {
    pub sender_agent_id: String,
    pub issued_at: u64,
    pub entries: Vec<DigestEntry>,
}

/// Pull request — recipient asks the sender for specific group_ids
/// they saw in a prior [`ListedToContactsDigest`] but don't yet hold.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListedToContactsPull {
    pub requester_agent_id: String,
    pub issued_at: u64,
    pub group_ids: Vec<String>,
}

/// A pulled card envelope — response to a [`ListedToContactsPull`].
/// Carries a full signed [`GroupCard`] over the direct channel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListedToContactsCard {
    pub sender_agent_id: String,
    pub issued_at: u64,
    pub card: Box<GroupCard>,
}

/// One subscribed shard. Persisted to disk so the daemon re-subscribes
/// across restarts with staggered jitter (see
/// `DEFAULT_RESUBSCRIBE_JITTER_SECS` in the daemon).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SubscriptionRecord {
    pub kind: ShardKind,
    pub shard: u32,
    /// Optional human-readable key (tag / word / group_id) that produced
    /// this subscription. Debug aid only — not authoritative.
    #[serde(default)]
    pub key: Option<String>,
    /// Unix milliseconds the subscription was added.
    pub subscribed_at: u64,
}

/// Serialisable subscription set. Persisted as
/// `~/.x0x/directory-subscriptions.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubscriptionSet {
    pub subscriptions: Vec<SubscriptionRecord>,
}

impl SubscriptionSet {
    /// Insert or refresh a subscription record. Returns `true` if it was
    /// newly added, `false` if it already existed (subscribed_at kept
    /// at the earlier value).
    pub fn add(&mut self, rec: SubscriptionRecord) -> bool {
        for existing in &self.subscriptions {
            if existing.kind == rec.kind && existing.shard == rec.shard {
                return false;
            }
        }
        self.subscriptions.push(rec);
        true
    }

    /// Remove a subscription. Returns `true` if it existed.
    pub fn remove(&mut self, kind: ShardKind, shard: u32) -> bool {
        let before = self.subscriptions.len();
        self.subscriptions
            .retain(|s| !(s.kind == kind && s.shard == shard));
        self.subscriptions.len() != before
    }

    /// Check containment.
    #[must_use]
    pub fn contains(&self, kind: ShardKind, shard: u32) -> bool {
        self.subscriptions
            .iter()
            .any(|s| s.kind == kind && s.shard == shard)
    }

    /// Count of subscriptions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.subscriptions.len()
    }

    /// Is the set empty?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.subscriptions.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::policy::{
        GroupAdmission, GroupConfidentiality, GroupDiscoverability, GroupPolicySummary,
        GroupReadAccess, GroupWriteAccess,
    };

    fn make_card(group_id: &str, revision: u64, withdrawn: bool) -> GroupCard {
        GroupCard {
            group_id: group_id.to_string(),
            name: "Test".into(),
            description: "".into(),
            avatar_url: None,
            banner_url: None,
            tags: vec!["rust".into()],
            policy_summary: GroupPolicySummary {
                discoverability: GroupDiscoverability::PublicDirectory,
                admission: GroupAdmission::RequestAccess,
                confidentiality: GroupConfidentiality::MlsEncrypted,
                read_access: GroupReadAccess::MembersOnly,
                write_access: GroupWriteAccess::MembersOnly,
            },
            owner_agent_id: "ff".repeat(32),
            admin_count: 1,
            member_count: 2,
            created_at: 0,
            updated_at: 0,
            request_access_enabled: true,
            metadata_topic: None,
            revision,
            state_hash: format!("h{revision}"),
            prev_state_hash: None,
            issued_at: 1_000 + revision,
            expires_at: 100_000,
            authority_agent_id: String::new(),
            authority_public_key: String::new(),
            withdrawn,
            signature: String::new(),
            delegation: None,
            delegation_floor: None,
            creation_nonce: None,
        }
    }

    #[test]
    fn shard_of_is_deterministic() {
        let a = shard_of(ShardKind::Tag, "ai");
        let b = shard_of(ShardKind::Tag, "ai");
        assert_eq!(a, b);
        assert!(a < SHARD_COUNT);
    }

    #[test]
    fn shard_of_differs_per_kind() {
        let t = shard_of(ShardKind::Tag, "ai");
        let n = shard_of(ShardKind::Name, "ai");
        let i = shard_of(ShardKind::Id, "ai");
        assert!(t != n || n != i);
    }

    #[test]
    fn topic_format() {
        assert_eq!(topic_for(ShardKind::Tag, 42), "x0x.directory.tag.42");
        assert_eq!(topic_for(ShardKind::Name, 0), "x0x.directory.name.0");
        assert_eq!(topic_for(ShardKind::Id, 65_535), "x0x.directory.id.65535");
    }

    #[test]
    fn normalize_tag_strips_case_and_whitespace() {
        assert_eq!(normalize_tag("  AI  "), "ai");
        assert_eq!(normalize_tag("Rust"), "rust");
    }

    #[test]
    fn name_words_splits_lowers_dedupes_filters() {
        let w = name_words("Rust Async Runtime RUST");
        assert_eq!(w, vec!["async", "runtime", "rust"]);
    }

    #[test]
    fn name_words_caps_at_limit() {
        let long = "a1 b2 c3 d4 e5 f6 g7 h8 i9 j10";
        let w = name_words(long);
        assert!(w.len() <= MAX_NAME_WORDS);
    }

    #[test]
    fn shards_for_public_includes_all_kinds() {
        let shards = shards_for_public(&["ai".into(), "rust".into()], "Async Runtime", "abc123");
        let kinds: std::collections::HashSet<_> = shards.iter().map(|(k, _, _)| *k).collect();
        assert!(kinds.contains(&ShardKind::Tag));
        assert!(kinds.contains(&ShardKind::Name));
        assert!(kinds.contains(&ShardKind::Id));
    }

    #[test]
    fn shards_for_public_caps_tags() {
        let many_tags: Vec<String> = (0..100).map(|i| format!("tag{i}")).collect();
        let shards = shards_for_public(&many_tags, "Test", "g1");
        let tag_count = shards
            .iter()
            .filter(|(k, _, _)| *k == ShardKind::Tag)
            .count();
        assert!(tag_count <= MAX_TAGS_PER_GROUP);
    }

    #[test]
    fn shards_for_public_dedups_tags() {
        let shards = shards_for_public(&["ai".into(), "AI".into(), "ai".into()], "t", "g1");
        let tag_count = shards
            .iter()
            .filter(|(k, _, _)| *k == ShardKind::Tag)
            .count();
        assert_eq!(tag_count, 1);
    }

    #[test]
    fn shards_for_public_includes_exactly_one_id() {
        let shards = shards_for_public(&["ai".into()], "t", "g1");
        let id_count = shards
            .iter()
            .filter(|(k, _, _)| *k == ShardKind::Id)
            .count();
        assert_eq!(id_count, 1);
    }

    #[test]
    fn privacy_rules_gate_public_shards() {
        assert!(may_publish_to_public_shards(
            GroupDiscoverability::PublicDirectory
        ));
        assert!(!may_publish_to_public_shards(
            GroupDiscoverability::ListedToContacts
        ));
        assert!(!may_publish_to_public_shards(GroupDiscoverability::Hidden));
    }

    #[test]
    fn cache_keeps_highest_revision() {
        let mut cache = DirectoryShardCache::default();
        assert!(cache.insert(ShardKind::Tag, 1, make_card("g1", 1, false)));
        assert!(cache.insert(ShardKind::Tag, 1, make_card("g1", 2, false)));
        assert!(!cache.insert(ShardKind::Tag, 1, make_card("g1", 1, false)));
        let got = cache.get("g1").unwrap();
        assert_eq!(got.revision, 2);
    }

    #[test]
    fn cache_evicts_on_withdrawal() {
        let mut cache = DirectoryShardCache::default();
        cache.insert(ShardKind::Tag, 1, make_card("g1", 5, false));
        assert!(cache.get("g1").is_some());
        cache.insert(ShardKind::Tag, 1, make_card("g1", 6, true));
        assert!(cache.get("g1").is_none());
    }

    #[test]
    fn cache_lru_evicts_oldest() {
        let mut cache = DirectoryShardCache::new(3);
        for i in 0..5 {
            cache.insert(ShardKind::Tag, 1, make_card(&format!("g{i}"), 1, false));
        }
        assert!(cache.get("g0").is_none());
        assert!(cache.get("g1").is_none());
        assert!(cache.get("g2").is_some());
        assert!(cache.get("g3").is_some());
        assert!(cache.get("g4").is_some());
    }

    #[test]
    fn cache_search_by_tag_and_name() {
        let mut cache = DirectoryShardCache::default();
        let mut c1 = make_card("g1", 1, false);
        c1.name = "Rust Async".into();
        c1.tags = vec!["rust".into(), "async".into()];
        let mut c2 = make_card("g2", 1, false);
        c2.name = "Python ML".into();
        c2.tags = vec!["python".into(), "ml".into()];
        cache.insert(ShardKind::Tag, 1, c1);
        cache.insert(ShardKind::Tag, 2, c2);

        assert_eq!(cache.search("rust").len(), 1);
        assert_eq!(cache.search("ml").len(), 1);
        assert_eq!(cache.search("python").len(), 1);
        assert_eq!(cache.search("async").len(), 1);
        assert_eq!(cache.search("nomatch").len(), 0);
    }

    #[test]
    fn shard_digest_is_deterministic_and_sorted() {
        let mut cache = DirectoryShardCache::default();
        for id in ["gC", "gA", "gB"] {
            cache.insert(ShardKind::Tag, 7, make_card(id, 1, false));
        }
        let d = cache.shard_digest(ShardKind::Tag, 7);
        let ids: Vec<&str> = d.iter().map(|e| e.group_id.as_str()).collect();
        assert_eq!(ids, vec!["gA", "gB", "gC"]);
    }

    #[test]
    fn pruning_removes_expired_live_and_withdrawn_cards_from_the_digest() {
        let now = 100 * 60 * 60 * 1_000;
        let allowance = crate::groups::MAX_CLOCK_SKEW_MS;
        let mut cache = DirectoryShardCache::default();
        for (id, withdrawn, expires_at) in [
            ("live", false, now),
            ("inside", false, now - allowance),
            ("expired", false, now - allowance - 1),
            ("deleted", true, now - allowance - 1),
        ] {
            let mut card = make_card(id, 1, withdrawn);
            card.expires_at = expires_at;
            cache.insert(ShardKind::Tag, 7, card);
        }
        cache.prune_expired(now);
        let ids: Vec<String> = cache
            .shard_digest(ShardKind::Tag, 7)
            .into_iter()
            .map(|entry| entry.group_id)
            .collect();
        assert_eq!(ids, ["inside", "live"]);
    }

    #[test]
    fn pull_targets_identifies_missing_and_stale() {
        let mut cache = DirectoryShardCache::default();
        cache.insert(ShardKind::Tag, 1, make_card("g1", 5, false));
        cache.insert(ShardKind::Tag, 1, make_card("g2", 3, false));

        let peer = vec![
            DigestEntry {
                group_id: "g1".into(),
                revision: 5,
                state_hash: "h5".into(),
                expires_at: 100_000,
                proven: false,
            },
            DigestEntry {
                group_id: "g2".into(),
                revision: 7,
                state_hash: "h7".into(),
                expires_at: 100_000,
                proven: false,
            },
            DigestEntry {
                group_id: "g3".into(),
                revision: 1,
                state_hash: "h1".into(),
                expires_at: 100_000,
                proven: false,
            },
        ];
        let pulls = cache.pull_targets(ShardKind::Tag, 1, &peer);
        assert_eq!(pulls.len(), 2);
        assert!(pulls.contains(&"g2".to_string()));
        assert!(pulls.contains(&"g3".to_string()));
    }

    #[test]
    fn directory_message_roundtrip() {
        let card = Box::new(make_card("g1", 1, false));
        let msg = DirectoryMessage::Card { card };
        let bytes = msg.encode();
        let parsed = DirectoryMessage::decode(&bytes).unwrap();
        matches!(parsed, DirectoryMessage::Card { .. });
    }

    #[test]
    fn subscription_set_add_remove_contains() {
        let mut s = SubscriptionSet::default();
        let rec = SubscriptionRecord {
            kind: ShardKind::Tag,
            shard: 42,
            key: Some("ai".into()),
            subscribed_at: 1_000,
        };
        assert!(s.add(rec.clone()));
        assert!(!s.add(rec.clone()));
        assert!(s.contains(ShardKind::Tag, 42));
        assert_eq!(s.len(), 1);
        assert!(s.remove(ShardKind::Tag, 42));
        assert!(!s.contains(ShardKind::Tag, 42));
        assert!(s.is_empty());
    }

    #[test]
    fn digest_entry_from_card() {
        let c = make_card("g1", 3, false);
        let e = DigestEntry::from_card(&c);
        assert_eq!(e.group_id, "g1");
        assert_eq!(e.revision, 3);
        assert_eq!(e.state_hash, "h3");
    }

    #[test]
    fn owner_offline_delegation_cross_shard_reclaim_and_floor_invalidation() {
        use crate::groups::directory::{CardDelegation, DEFAULT_DELEGATION_VALIDITY_MS};
        use crate::identity::AgentKeypair;

        let owner = AgentKeypair::generate().unwrap();
        let rogue_admin = AgentKeypair::generate().unwrap();
        let surviving_admin = AgentKeypair::generate().unwrap();
        let owner_hex = hex::encode(owner.agent_id().as_bytes());
        let rogue_hex = hex::encode(rogue_admin.agent_id().as_bytes());
        let survivor_hex = hex::encode(surviving_admin.agent_id().as_bytes());
        let gid = "42".repeat(32);
        let now_ms: u64 = 1_700_000_000_000;
        let revocations = RevocationSet::new();
        let mut floors = DelegationFloorRegister::default();

        let sign_card = |rev: u64,
                         issued: u64,
                         signer: &AgentKeypair,
                         del: Option<CardDelegation>,
                         floor: Option<u64>,
                         name: &str| {
            let mut card = make_card(&gid, rev, false);
            card.name = name.to_string();
            card.owner_agent_id = owner_hex.clone();
            card.issued_at = issued;
            card.expires_at = now_ms + 86_400_000;
            card.delegation = del;
            card.delegation_floor = floor;
            card.sign(signer).unwrap();
            card
        };

        let rogue_del = CardDelegation::mint(
            &owner,
            &gid,
            &rogue_hex,
            2,
            now_ms,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let rogue_card = sign_card(
            1_000,
            now_ms + 5,
            &rogue_admin,
            Some(rogue_del),
            None,
            "Rogue Inflated",
        );

        let mut cache = DirectoryShardCache::default();
        // Cache the rogue delegated card across Tag, Name, and Id shards.
        for (kind, shard) in [
            (ShardKind::Tag, 1),
            (ShardKind::Name, 2),
            (ShardKind::Id, 3),
        ] {
            let v = cache
                .insert_checked_with_delegation(
                    kind,
                    shard,
                    rogue_card.clone(),
                    None,
                    now_ms + 10,
                    &revocations,
                    &floors,
                )
                .unwrap();
            assert_eq!(v.replacement, CardReplacement::Replace);
        }
        assert_eq!(cache.get(&gid).unwrap().name, "Rogue Inflated");

        // Owner reclaims on ONLY the Id shard at lower revision (5 < 1000) with floor 5.
        let owner_reclaim = sign_card(5, now_ms + 20, &owner, None, Some(5), "Owner Reclaimed");
        let reclaim_v = cache
            .insert_checked_with_delegation(
                ShardKind::Id,
                3,
                owner_reclaim.clone(),
                None,
                now_ms + 25,
                &revocations,
                &floors,
            )
            .unwrap();
        assert_eq!(reclaim_v.replacement, CardReplacement::Replace);

        // Rogue card must be evicted from Tag and Name shards too so get() and
        // shard pull responses cannot serve it.
        assert!(cache.shard_cards(ShardKind::Tag, 1).is_empty());
        assert!(cache.shard_cards(ShardKind::Name, 2).is_empty());
        assert_eq!(cache.shard_cards(ShardKind::Id, 3).len(), 1);
        let got = cache.get(&gid).unwrap();
        assert_eq!(got.name, "Owner Reclaimed");
        assert_eq!(got.revision, 5);

        // Also test when rogue card lives on Tag & Name shards and a surviving
        // admin's post-floor delegated card arrives on Id shard after floor is recorded.
        let mut cache2 = DirectoryShardCache::default();
        for (kind, shard) in [(ShardKind::Tag, 10), (ShardKind::Name, 20)] {
            cache2
                .insert_checked_with_delegation(
                    kind,
                    shard,
                    rogue_card.clone(),
                    None,
                    now_ms + 10,
                    &revocations,
                    &floors,
                )
                .unwrap();
        }
        floors.record(&gid, &owner_hex, 5, now_ms + 30, |_, _| true);
        let survivor_del = CardDelegation::mint(
            &owner,
            &gid,
            &survivor_hex,
            5,
            now_ms + 30,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let survivor_card = sign_card(
            1_001,
            now_ms + 35,
            &surviving_admin,
            Some(survivor_del),
            None,
            "Survivor Admin",
        );
        let surv_v = cache2
            .insert_checked_with_delegation(
                ShardKind::Id,
                30,
                survivor_card,
                None,
                now_ms + 40,
                &revocations,
                &floors,
            )
            .unwrap();
        assert_eq!(surv_v.replacement, CardReplacement::Replace);
        assert!(cache2.shard_cards(ShardKind::Tag, 10).is_empty());
        assert!(cache2.shard_cards(ShardKind::Name, 20).is_empty());
        assert_eq!(cache2.get(&gid).unwrap().name, "Survivor Admin");

        // Direct cross-shard floor eviction helper (used when floor arrives off-shard).
        let mut cache3 = DirectoryShardCache::default();
        let empty_floors = DelegationFloorRegister::default();
        for (kind, shard) in [(ShardKind::Tag, 40), (ShardKind::Name, 50)] {
            cache3
                .insert_checked_with_delegation(
                    kind,
                    shard,
                    rogue_card.clone(),
                    None,
                    now_ms + 10,
                    &revocations,
                    &empty_floors,
                )
                .unwrap();
        }
        assert_eq!(
            cache3.evict_floored_delegations_for_group(&gid, &owner_hex, 5),
            2
        );
        assert!(cache3.get(&gid).is_none());
    }

    #[test]
    fn single_signer_cannot_exceed_quota_or_evict_other_signers() {
        let mut cache = DirectoryShardCache::default();
        let legit_owner = "aa".repeat(32);
        let spam_owner = "bb".repeat(32);

        let mut legit = make_card("legit-group", 1, false);
        legit.owner_agent_id = legit_owner.clone();
        legit.authority_agent_id = legit_owner;
        assert!(cache.insert(ShardKind::Tag, 1, legit));

        for i in 0..DEFAULT_MAX_CARDS_PER_SIGNER_PER_SHARD {
            let mut spam = make_card(&format!("spam-{i}"), 1, false);
            spam.owner_agent_id = spam_owner.clone();
            spam.authority_agent_id = spam_owner.clone();
            assert!(cache.insert(ShardKind::Tag, 1, spam));
        }

        let mut overflow = make_card("spam-overflow", 1, false);
        overflow.owner_agent_id = spam_owner.clone();
        overflow.authority_agent_id = spam_owner.clone();
        assert!(!cache.insert(ShardKind::Tag, 1, overflow));
        assert!(cache.get("spam-overflow").is_none());
        assert!(cache.get("legit-group").is_some());

        let mut checked_overflow = make_card("spam-checked-overflow", 1, false);
        checked_overflow.owner_agent_id = spam_owner.clone();
        checked_overflow.authority_agent_id = spam_owner;
        checked_overflow.expires_at = 500_000;
        let err = cache
            .insert_checked_with_delegation(
                ShardKind::Tag,
                1,
                checked_overflow,
                None,
                100_000,
                &RevocationSet::default(),
                &DelegationFloorRegister::default(),
            )
            .unwrap_err();
        assert_eq!(err, CardRefusal::Authority);
        assert!(cache.get("legit-group").is_some());
    }

    #[test]
    fn heaviest_signer_evicted_before_older_light_signer_and_pinned_kept() {
        let mut cache = DirectoryShardCache::with_per_signer_cap(3, 16);
        let mut legit = make_card("legit", 1, false);
        legit.authority_agent_id = "aa".repeat(32);
        assert!(cache.insert(ShardKind::Tag, 1, legit));

        let mut s1 = make_card("spam1", 1, false);
        s1.authority_agent_id = "bb".repeat(32);
        let mut s2 = make_card("spam2", 1, false);
        s2.authority_agent_id = "bb".repeat(32);
        assert!(cache.insert(ShardKind::Tag, 1, s1));
        assert!(cache.insert(ShardKind::Tag, 1, s2));

        let mut other = make_card("other", 1, false);
        other.authority_agent_id = "cc".repeat(32);
        assert!(cache.insert(ShardKind::Tag, 1, other));

        assert!(cache.get("legit").is_some());
        assert!(cache.get("spam1").is_none());
        assert!(cache.get("spam2").is_some());
        assert!(cache.get("other").is_some());

        cache.pin_group_id("spam2");
        assert!(cache.is_pinned("spam2"));
        let mut another = make_card("another", 1, false);
        another.authority_agent_id = "dd".repeat(32);
        assert!(cache.insert(ShardKind::Tag, 1, another));
        assert!(cache.get("spam2").is_some());
    }

    #[test]
    fn signer_at_quota_can_update_existing_group_in_place() {
        let mut cache = DirectoryShardCache::with_per_signer_cap(16, 2);
        let owner = "ab".repeat(32);
        let mut c1 = make_card("g1", 1, false);
        c1.owner_agent_id = owner.clone();
        c1.authority_agent_id = owner.clone();
        let mut c2 = make_card("g2", 1, false);
        c2.owner_agent_id = owner.clone();
        c2.authority_agent_id = owner.clone();
        assert!(cache.insert(ShardKind::Tag, 1, c1));
        assert!(cache.insert(ShardKind::Tag, 1, c2));

        let mut c3 = make_card("g3", 1, false);
        c3.owner_agent_id = owner.clone();
        c3.authority_agent_id = owner.clone();
        assert!(!cache.insert(ShardKind::Tag, 1, c3));

        let mut c1_v2 = make_card("g1", 2, false);
        c1_v2.owner_agent_id = owner.clone();
        c1_v2.authority_agent_id = owner;
        assert!(cache.insert(ShardKind::Tag, 1, c1_v2));
        assert_eq!(cache.get("g1").unwrap().revision, 2);
    }

    #[test]
    fn quota_keys_on_authority_agent_id_and_cross_signer_displacement_preserves_slot() {
        use crate::identity::AgentKeypair;

        let owner = AgentKeypair::generate().unwrap();
        let squatter = AgentKeypair::generate().unwrap();
        let owner_hex = hex::encode(owner.agent_id().as_bytes());
        let squatter_hex = hex::encode(squatter.agent_id().as_bytes());
        let now_ms = 200_000u64;
        let revocations = RevocationSet::default();
        let floors = DelegationFloorRegister::default();

        // Spoofing owner_agent_id does not escape the signer's authority_agent_id quota.
        let mut cache = DirectoryShardCache::with_per_signer_cap(16, 1);
        let mut spam1 = make_card("s1", 1, false);
        spam1.owner_agent_id = "11".repeat(32);
        spam1.authority_agent_id = squatter_hex.clone();
        assert!(cache.insert(ShardKind::Tag, 1, spam1));
        let mut spam2 = make_card("s2", 1, false);
        spam2.owner_agent_id = "22".repeat(32);
        spam2.authority_agent_id = squatter_hex.clone();
        assert!(!cache.insert(ShardKind::Tag, 1, spam2));

        // Cross-signer displacement at quota must refuse without dropping the existing slot.
        let created_at = now_ms - 10_000;
        let nonce = "aa".repeat(32);
        let gid = crate::groups::state_commit::GroupGenesis::derive_group_id(
            &owner_hex, created_at, &nonce,
        );
        let mut owned_other = make_card("owned-other", 1, false);
        owned_other.owner_agent_id = owner_hex.clone();
        owned_other.issued_at = now_ms - 100;
        owned_other.expires_at = now_ms + 100_000;
        owned_other.sign(&owner).unwrap();
        cache
            .insert_checked_with_delegation(
                ShardKind::Id,
                7,
                owned_other,
                None,
                now_ms,
                &revocations,
                &floors,
            )
            .unwrap();

        let mut squatter_card = make_card(&gid, 10, false);
        squatter_card.owner_agent_id = squatter_hex.clone();
        squatter_card.created_at = created_at;
        squatter_card.issued_at = now_ms - 50;
        squatter_card.expires_at = now_ms + 100_000;
        squatter_card.sign(&squatter).unwrap();
        cache
            .insert_checked_with_delegation(
                ShardKind::Id,
                7,
                squatter_card,
                None,
                now_ms,
                &revocations,
                &floors,
            )
            .unwrap();

        let mut proven_owner = make_card(&gid, 1, false);
        proven_owner.owner_agent_id = owner_hex;
        proven_owner.created_at = created_at;
        proven_owner.creation_nonce = Some(nonce);
        proven_owner.issued_at = now_ms;
        proven_owner.expires_at = now_ms + 100_000;
        proven_owner.sign(&owner).unwrap();
        let err = cache
            .insert_checked_with_delegation(
                ShardKind::Id,
                7,
                proven_owner,
                None,
                now_ms,
                &revocations,
                &floors,
            )
            .unwrap_err();
        assert_eq!(err, CardRefusal::Authority);
        assert!(cache.get_in_shard(ShardKind::Id, 7, &gid).is_some());
    }

    #[test]
    fn copied_nonce_unproven_card_is_not_treated_as_proven_in_digest_or_pull() {
        use crate::identity::AgentKeypair;

        let owner = AgentKeypair::generate().unwrap();
        let other = AgentKeypair::generate().unwrap();
        let owner_hex = hex::encode(owner.agent_id().as_bytes());
        let created_at = 1_000u64;
        let nonce = "bb".repeat(32);
        let gid = crate::groups::state_commit::GroupGenesis::derive_group_id(
            &owner_hex, created_at, &nonce,
        );
        let mut card = make_card(&gid, 3, false);
        card.owner_agent_id = owner_hex;
        card.created_at = created_at;
        card.creation_nonce = Some(nonce);
        card.sign(&other).unwrap();
        assert!(card.is_genesis_proven());
        assert!(card.is_signed());

        assert!(!DigestEntry::from_card(&card).proven);
        assert!(!DigestEntry::from_card_with_trust(&card, Some(&CachedCardTrust::Unproven)).proven);
        assert!(
            DigestEntry::from_card_with_trust(&card, Some(&CachedCardTrust::OwnerSigned)).proven
        );

        let mut cache = DirectoryShardCache::default();
        assert!(cache.insert_with_verified_trust(
            ShardKind::Id,
            5,
            card.clone(),
            CachedCardTrust::Unproven,
        ));
        let digest = cache.shard_digest(ShardKind::Id, 5);
        assert_eq!(digest.len(), 1);
        assert!(!digest[0].proven);

        let peer = vec![DigestEntry {
            group_id: gid.clone(),
            revision: 3,
            state_hash: card.state_hash,
            expires_at: card.expires_at,
            proven: true,
        }];
        assert_eq!(cache.pull_targets(ShardKind::Id, 5, &peer), vec![gid]);
    }

    #[test]
    fn digest_entry_zero_expiry_is_expired() {
        let entry = DigestEntry {
            group_id: "g1".into(),
            revision: 1,
            state_hash: "h1".into(),
            expires_at: 0,
            proven: false,
        };
        assert!(entry.is_expired_at(1));
        assert!(entry.is_expired_at(0));

        let live = DigestEntry {
            expires_at: 100_000,
            ..entry
        };
        assert!(!live.is_expired_at(100_000));
    }

    #[test]
    fn card_matches_shard_checks_derived_shards() {
        let mut card = make_card("group-abc", 1, false);
        card.name = "Async Runtime".into();
        card.tags = vec!["Rust".into(), "networking".into()];

        let tag_shard = shard_of(ShardKind::Tag, "rust");
        let name_shard = shard_of(ShardKind::Name, "async");
        let id_shard = shard_of(ShardKind::Id, "group-abc");

        assert!(card_matches_shard(&card, ShardKind::Tag, tag_shard));
        assert!(card_matches_shard(&card, ShardKind::Name, name_shard));
        assert!(card_matches_shard(&card, ShardKind::Id, id_shard));

        let wrong_tag = (tag_shard + 1) % SHARD_COUNT;
        assert!(!card_matches_shard(&card, ShardKind::Tag, wrong_tag));
        assert!(!card_matches_shard(&card, ShardKind::Unknown, id_shard));
    }

    #[test]
    fn member_does_not_repull_valid_delegated_card_on_digest() {
        use crate::identity::AgentKeypair;

        let owner = AgentKeypair::generate().unwrap();
        let delegate = AgentKeypair::generate().unwrap();
        let owner_hex = hex::encode(owner.agent_id().as_bytes());
        let delegate_hex = hex::encode(delegate.agent_id().as_bytes());
        let created_at = 1_000u64;
        let now_ms = 2_000u64;
        let nonce = "cc".repeat(32);
        let gid = crate::groups::state_commit::GroupGenesis::derive_group_id(
            &owner_hex, created_at, &nonce,
        );
        let del = crate::groups::directory::CardDelegation::mint(
            &owner,
            &gid,
            &delegate_hex,
            1,
            now_ms,
            crate::groups::directory::DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();

        let mut card = make_card(&gid, 2, false);
        card.owner_agent_id = owner_hex.clone();
        card.created_at = created_at;
        card.creation_nonce = Some(nonce);
        card.issued_at = now_ms;
        card.expires_at = now_ms + 86_400_000;
        card.delegation = Some(del);
        card.sign(&delegate).unwrap();

        let mut admins = BTreeSet::new();
        admins.insert(owner_hex);
        admins.insert(delegate_hex);

        let revocations = RevocationSet::default();
        let floors = DelegationFloorRegister::default();
        let mut cache = DirectoryShardCache::default();
        let verdict = cache
            .insert_checked_with_delegation(
                ShardKind::Id,
                9,
                card.clone(),
                Some(&admins),
                now_ms,
                &revocations,
                &floors,
            )
            .unwrap();
        assert_eq!(verdict.replacement, CardReplacement::Replace);
        assert!(matches!(
            verdict.admitted_trust,
            Some(CachedCardTrust::Delegated { .. })
        ));

        let digest = cache.shard_digest(ShardKind::Id, 9);
        assert_eq!(digest.len(), 1);
        assert!(digest[0].proven);

        let peer = vec![DigestEntry {
            group_id: gid,
            revision: 2,
            state_hash: card.state_hash,
            expires_at: card.expires_at,
            proven: true,
        }];
        assert!(cache.pull_targets(ShardKind::Id, 9, &peer).is_empty());
    }

    #[test]
    fn member_two_shard_delegated_card_records_trust_on_both_shards() {
        use crate::identity::AgentKeypair;
        use std::collections::BTreeSet;

        let owner = AgentKeypair::generate().unwrap();
        let delegate = AgentKeypair::generate().unwrap();
        let owner_hex = hex::encode(owner.agent_id().as_bytes());
        let delegate_hex = hex::encode(delegate.agent_id().as_bytes());
        let created_at = 1_000u64;
        let now_ms = 2_000u64;
        let nonce = "dd".repeat(32);
        let gid = crate::groups::state_commit::GroupGenesis::derive_group_id(
            &owner_hex, created_at, &nonce,
        );
        let del = crate::groups::directory::CardDelegation::mint(
            &owner,
            &gid,
            &delegate_hex,
            1,
            now_ms,
            crate::groups::directory::DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();

        let mut card = make_card(&gid, 2, false);
        card.owner_agent_id = owner_hex.clone();
        card.created_at = created_at;
        card.creation_nonce = Some(nonce);
        card.issued_at = now_ms;
        card.expires_at = now_ms + 86_400_000;
        card.delegation = Some(del);
        card.sign(&delegate).unwrap();

        let mut admins = BTreeSet::new();
        admins.insert(owner_hex);
        admins.insert(delegate_hex);

        let revocations = RevocationSet::default();
        let floors = DelegationFloorRegister::default();
        let mut cache = DirectoryShardCache::default();

        let peer = vec![DigestEntry {
            group_id: gid.clone(),
            revision: 2,
            state_hash: card.state_hash.clone(),
            expires_at: card.expires_at,
            proven: true,
        }];

        for (kind, shard) in [(ShardKind::Id, 9), (ShardKind::Tag, 3)] {
            let verdict = cache
                .insert_checked_with_delegation(
                    kind,
                    shard,
                    card.clone(),
                    Some(&admins),
                    now_ms,
                    &revocations,
                    &floors,
                )
                .unwrap();
            assert_eq!(verdict.replacement, CardReplacement::Replace);
            assert!(matches!(
                verdict.admitted_trust,
                Some(CachedCardTrust::Delegated { .. })
            ));
            assert!(matches!(
                cache.trust.get(&(kind, shard)).and_then(|m| m.get(&gid)),
                Some(CachedCardTrust::Delegated { .. })
            ));
            assert!(cache.pull_targets(kind, shard, &peer).is_empty());
        }
    }

    #[test]
    fn digest_entry_json_roundtrip_with_and_without_proven() {
        let legacy_json = r#"{"group_id":"g1","revision":2,"state_hash":"h2","expires_at":500}"#;
        let legacy: DigestEntry = serde_json::from_str(legacy_json).unwrap();
        assert!(!legacy.proven);

        let proven = DigestEntry {
            proven: true,
            ..legacy
        };
        let encoded = serde_json::to_string(&proven).unwrap();
        let decoded: DigestEntry = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, proven);
        assert!(decoded.proven);
    }

    #[test]
    fn remove_last_card_drops_empty_shard_from_all_maps() {
        let mut cache = DirectoryShardCache::default();
        let key = (ShardKind::Tag, 7);
        assert!(cache.insert(ShardKind::Tag, 7, make_card("g1", 1, false)));
        cache.pin_group_id("g1");

        assert_eq!(cache.shard_count(), 1);
        assert!(cache.shards.contains_key(&key));
        assert!(cache.trust.contains_key(&key));
        assert!(cache.recency.contains_key(&key));
        assert!(cache.signer_counts.contains_key(&key));

        cache.remove(ShardKind::Tag, 7, "g1");

        assert_eq!(cache.shard_count(), 0);
        assert!(!cache.shards.contains_key(&key));
        assert!(!cache.trust.contains_key(&key));
        assert!(!cache.recency.contains_key(&key));
        assert!(!cache.signer_counts.contains_key(&key));
        assert!(cache.is_pinned("g1"));
        assert!(cache.shard_cards(ShardKind::Tag, 7).is_empty());
        assert!(cache.shard_digest(ShardKind::Tag, 7).is_empty());
        assert!(cache.get_in_shard(ShardKind::Tag, 7, "g1").is_none());
        assert!(cache.get("g1").is_none());
        assert_eq!(cache.total_unique_groups(), 0);

        let now = 100 * 60 * 60 * 1_000;
        let pruned_key = (ShardKind::Name, 3);
        let mut expiring = make_card("g-exp", 1, false);
        expiring.expires_at = now - crate::groups::MAX_CLOCK_SKEW_MS - 1;
        assert!(cache.insert(ShardKind::Name, 3, expiring));
        assert_eq!(cache.shard_count(), 1);
        cache.prune_expired(now);
        assert_eq!(cache.shard_count(), 0);
        assert!(!cache.shards.contains_key(&pruned_key));
        assert!(!cache.trust.contains_key(&pruned_key));
        assert!(!cache.recency.contains_key(&pruned_key));
        assert!(!cache.signer_counts.contains_key(&pruned_key));
    }

    #[test]
    fn remove_keeps_shard_when_other_group_remains() {
        let mut cache = DirectoryShardCache::default();
        let key = (ShardKind::Tag, 7);
        assert!(cache.insert(ShardKind::Tag, 7, make_card("g1", 1, false)));
        assert!(cache.insert(ShardKind::Tag, 7, make_card("g2", 1, false)));

        cache.remove(ShardKind::Tag, 7, "g1");

        assert_eq!(cache.shard_count(), 1);
        assert!(cache.shards.contains_key(&key));
        assert!(cache.trust.contains_key(&key));
        assert!(cache.recency.contains_key(&key));
        assert!(cache.signer_counts.contains_key(&key));
        assert!(cache.get_in_shard(ShardKind::Tag, 7, "g1").is_none());
        assert!(cache.get_in_shard(ShardKind::Tag, 7, "g2").is_some());

        cache.remove(ShardKind::Tag, 7, "g2");

        assert_eq!(cache.shard_count(), 0);
        assert!(!cache.shards.contains_key(&key));
        assert!(!cache.trust.contains_key(&key));
        assert!(!cache.recency.contains_key(&key));
        assert!(!cache.signer_counts.contains_key(&key));
    }

    #[test]
    fn reinsert_into_emptied_shard_works() {
        let mut cache = DirectoryShardCache::default();
        let key = (ShardKind::Tag, 7);
        assert!(cache.insert(ShardKind::Tag, 7, make_card("g1", 1, false)));
        cache.remove(ShardKind::Tag, 7, "g1");
        assert_eq!(cache.shard_count(), 0);

        assert!(cache.insert(ShardKind::Tag, 7, make_card("g1", 1, false)));
        assert!(cache.insert(ShardKind::Tag, 7, make_card("g2", 1, false)));
        assert_eq!(cache.shard_count(), 1);
        assert!(cache.shards.contains_key(&key));
        assert!(cache.trust.contains_key(&key));
        assert!(cache.recency.contains_key(&key));
        assert!(cache.signer_counts.contains_key(&key));
        assert!(cache.get_in_shard(ShardKind::Tag, 7, "g1").is_some());
        assert!(cache.get_in_shard(ShardKind::Tag, 7, "g2").is_some());
        let digest_ids: Vec<String> = cache
            .shard_digest(ShardKind::Tag, 7)
            .into_iter()
            .map(|e| e.group_id)
            .collect();
        assert_eq!(digest_ids, vec!["g1", "g2"]);
    }

    #[test]
    fn per_signer_cap_enforced_after_shard_emptied_and_recreated() {
        let mut cache = DirectoryShardCache::with_per_signer_cap(16, 2);
        let key = (ShardKind::Tag, 7);
        let signer_a = "aa".repeat(32);
        let signer_b = "bb".repeat(32);
        let card_for = |gid: &str, signer: &str| {
            let mut card = make_card(gid, 1, false);
            card.owner_agent_id = signer.to_string();
            card.authority_agent_id = signer.to_string();
            card
        };

        assert!(cache.insert(ShardKind::Tag, 7, card_for("g1", &signer_a)));
        assert!(cache.insert(ShardKind::Tag, 7, card_for("g2", &signer_a)));
        assert!(!cache.insert(ShardKind::Tag, 7, card_for("g3", &signer_a)));

        cache.remove(ShardKind::Tag, 7, "g1");
        cache.remove(ShardKind::Tag, 7, "g2");
        assert_eq!(cache.shard_count(), 0);
        assert!(!cache.signer_counts.contains_key(&key));

        assert!(cache.insert(ShardKind::Tag, 7, card_for("g4", &signer_a)));
        assert!(cache.insert(ShardKind::Tag, 7, card_for("g5", &signer_a)));
        assert!(!cache.insert(ShardKind::Tag, 7, card_for("g6", &signer_a)));
        assert!(cache.insert(ShardKind::Tag, 7, card_for("g7", &signer_b)));
    }
}
