//! Storm control — announce-topic forward suppression (2026-08-27).
//!
//! Live forensics (`.scratch/cadence-measurement.md`) showed 92% of announce
//! traffic coming from a handful of old, never-updating daemons that replay
//! hours of cached announcements with fresh gossip message-ids every ~2
//! seconds, defeating PlumTree dedupe forever. Their traffic transits every
//! relaying node, so the whole network pays for eight broken machines.
//!
//! This module classifies announce payloads BEFORE they are forwarded (via
//! saorsa-gossip's per-topic validation hook, sg ≥ 0.5.75):
//!
//! - **Stale replay or bad signature** — the payload's *signed*
//!   `announced_at` is older than the freshness TTL (or unreasonably far in
//!   the future), or the announcement signature fails verification before a
//!   forward slot is granted. → `Verdict::Drop`: neither delivered nor
//!   forwarded, and no slot is recorded.
//! - **Bad inner envelope** — a signed V2/V3 envelope that does not verify
//!   or was signed for another topic, or malformed V2 envelope bytes on the
//!   identity topic. → `Verdict::Drop`, no state change.
//! - **Author flood or replay** — more than one announce per author inside
//!   the per-author window, or an announce not strictly newer than the last
//!   forwarded one. → `Verdict::DeliverOnly`: local subscribers still see
//!   it (the app dedupes), but it is not forwarded, so the flood dies one
//!   hop from its source. Identity announces are limited per author and
//!   announce kind.
//! - **Identity announce not sent by its agent** — a fresh identity announce
//!   in the envelope of another agent, or in no envelope. →
//!   `Verdict::DeliverOnly`, and the announced agent's slot is neither read
//!   nor charged.
//! - **Anything else** — fresh, in-rate, or an *unknown inner format*. →
//!   `Verdict::Forward`. Fail-open on decode: a future announce format
//!   must not be censored by old relays; garbage without a valid gossip
//!   signature already dies in saorsa-gossip's verify stage.
//!
//! `x0x.machine.announce.v3` (#1964) has its own guard, the
//! `MachineAnnounceV3Guard`. A stale or far-future announce is
//! delivered but not forwarded, and in one window a machine gets one
//! forward plus one forward of changed content. See the guard docs.
//!
//! The classifier is pure and deterministic (caller supplies `now`), so the
//! whole policy is unit-testable without a network.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

/// What to do with an inbound announce payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Deliver locally and forward to eager peers (default behavior).
    Forward,
    /// Deliver locally, do NOT forward (valid but rate-limited).
    DeliverOnly,
    /// Neither deliver nor forward (stale replay).
    Drop,
}

/// Maximum accepted announce age before a payload is classified as a stale
/// replay. Matches the discovery-cache freshness horizon: an announcement
/// this old is already rejected by every receiver's cache gate, so
/// forwarding it can only waste bandwidth.
pub const STALE_ANNOUNCE_TTL_SECS: u64 = 900;

/// Maximum tolerated future skew, mirroring the identity-announcement
/// clock-skew policy. Beyond this the timestamp is not credible and the
/// payload is treated as a replay/forgery artifact.
pub const MAX_FUTURE_SKEW_SECS: u64 = 300;

/// Per-author minimum spacing between *forwarded* announces. The legitimate
/// cadence is one announce per [`crate::IDENTITY_HEARTBEAT_INTERVAL_SECS`]
/// (600 s); 60 s leaves a wide margin for join-time announces, consent
/// changes, and multi-address refreshes while capping a flooding author at
/// 1/60th of the storm rate.
pub const PER_AUTHOR_FORWARD_WINDOW: Duration = Duration::from_secs(60);

/// Bound on the per-author rate table. At one entry per distinct announcing
/// author this is far above any realistic network size; the cap only guards
/// against an adversary minting authors to grow the map.
const MAX_TRACKED_AUTHORS: usize = 8192;

/// The author identity and signed timestamp extracted from an announce
/// payload, independent of wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnnounceFacts {
    /// 32-byte author id (agent id for identity announces, machine id for
    /// machine announces).
    pub author: [u8; 32],
    /// The signed `announced_at` (unix seconds).
    pub announced_at: u64,
}

enum DecodedIdentityAnnounce {
    V3(Box<crate::announce_v3::IdentityAnnouncementV3>),
    V2(Box<crate::IdentityAnnouncement>),
}

impl DecodedIdentityAnnounce {
    fn facts(&self) -> AnnounceFacts {
        match self {
            Self::V3(v3) => AnnounceFacts {
                author: v3.agent_id.0,
                announced_at: v3.announced_at,
            },
            Self::V2(v2) => AnnounceFacts {
                author: v2.agent_id.0,
                announced_at: v2.announced_at,
            },
        }
    }

    fn verify(&self) -> bool {
        match self {
            Self::V3(v3) => v3.verify().is_ok(),
            Self::V2(v2) => v2.verify().is_ok(),
        }
    }

    fn kind(&self) -> IdentityAnnounceKind {
        match self {
            Self::V3(v3) if v3.v31_signed => IdentityAnnounceKind::X0a4,
            Self::V3(_) => IdentityAnnounceKind::X0a3,
            Self::V2(_) => IdentityAnnounceKind::V2,
        }
    }
}

/// Wire kinds of one identity announce that one agent publishes together.
#[derive(Debug, Clone, Copy)]
enum IdentityAnnounceKind {
    /// Pre-`X0A2` legacy and `X0A2`.
    V2 = 0,
    X0a3 = 1,
    X0a4 = 2,
}

/// Domain tag for the per-kind forward slot of an identity announce.
const IDENTITY_SLOT_KEY_TAG: &[u8] = b"x0x-storm-identity-announce-slot-v1";

/// [`AuthorRate`] key of one agent's announces of one kind.
///
/// A named agent publishes `X0A3` and `X0A4` with the same `announced_at`.
/// With one slot for both, the second to arrive would never be strictly
/// newer, and would not spread past the first relay.
fn identity_slot_key(agent: &[u8; 32], kind: IdentityAnnounceKind) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(IDENTITY_SLOT_KEY_TAG);
    hasher.update(&[kind as u8]);
    hasher.update(agent);
    *hasher.finalize().as_bytes()
}

fn decode_identity_announce_bare(payload: &[u8]) -> Option<DecodedIdentityAnnounce> {
    if crate::announce_v3::is_v3_payload(payload) {
        let v3 = crate::announce_v3::deserialize_v3(payload).ok()?;
        return Some(DecodedIdentityAnnounce::V3(Box::new(v3)));
    }
    let v2 = crate::deserialize_identity_announcement(payload).ok()?;
    Some(DecodedIdentityAnnounce::V2(Box::new(v2)))
}

/// Extract [`AnnounceFacts`] from an identity-announce payload (legacy,
/// `X0A2`, `X0A3`, or `X0A4`). `None` when the payload does not decode —
/// callers MUST fail open on `None`.
pub fn identity_announce_facts(payload: &[u8]) -> Option<AnnounceFacts> {
    // Extraction only: neither signature is enforced, so these facts do not
    // authenticate the agent. `classify_identity_announce` does not use this.
    if let Ok(msg) = crate::gossip::pubsub::decode_v2(payload) {
        return decode_identity_announce_bare(&msg.payload).map(|a| a.facts());
    }
    decode_identity_announce_bare(payload).map(|a| a.facts())
}

/// Extract [`AnnounceFacts`] from a machine-announce payload.
pub fn machine_announce_facts(payload: &[u8]) -> Option<AnnounceFacts> {
    if let Ok(msg) = crate::gossip::pubsub::decode_v2(payload) {
        return machine_announce_facts_bare(&msg.payload);
    }
    machine_announce_facts_bare(payload)
}

fn machine_announce_facts_bare(payload: &[u8]) -> Option<AnnounceFacts> {
    let ann = crate::deserialize_machine_announcement(payload).ok()?;
    Some(AnnounceFacts {
        author: ann.machine_id.0,
        announced_at: ann.announced_at,
    })
}

/// The last forward granted to one author.
#[derive(Debug, Clone, Copy)]
struct ForwardSlot {
    /// When the forward was granted (unix seconds).
    forwarded_at: u64,
    /// Signed `announced_at` of the forwarded announce; 0 on topics with no
    /// signed timestamp.
    announced_at: u64,
}

impl ForwardSlot {
    fn in_window(&self, now_secs: u64, window: Duration) -> bool {
        now_secs.saturating_sub(self.forwarded_at) < window.as_secs()
    }

    /// True while an announce that is not newer than this one can still pass
    /// the stale check.
    fn replay_is_fresh(&self, now_secs: u64) -> bool {
        self.announced_at.saturating_add(STALE_ANNOUNCE_TTL_SECS) >= now_secs
    }
}

/// Per-author forward rate limiter. Time is injected (`now` as a monotonic
/// tick in seconds) so the policy is deterministic under test.
#[derive(Debug, Default)]
pub struct AuthorRate {
    last_forward: HashMap<[u8; 32], ForwardSlot>,
}

impl AuthorRate {
    /// True when a forward would be allowed for this author at `now_secs`
    /// without recording a slot.
    #[must_use]
    pub fn would_allow(&self, author: [u8; 32], now_secs: u64, window: Duration) -> bool {
        !self
            .last_forward
            .get(&author)
            .is_some_and(|slot| slot.in_window(now_secs, window))
    }

    /// True when `announced_at` is strictly newer than the last forwarded
    /// announce of `author`, or none is remembered.
    fn is_newer(&self, author: [u8; 32], announced_at: u64) -> bool {
        self.last_forward
            .get(&author)
            .is_none_or(|slot| announced_at > slot.announced_at)
    }

    /// Record a granted forward slot for `author` at `now_secs`, evicting
    /// expired entries when the table reaches its cap.
    pub fn record(&mut self, author: [u8; 32], now_secs: u64, window: Duration) {
        self.record_announce(author, 0, now_secs, window);
    }

    /// [`Self::record`] that also remembers the signed `announced_at`.
    ///
    /// Replay memory outlives the window, but it must not make a full table
    /// larger or swept more often than the window alone does. If the sweep
    /// of expired entries leaves the table more than three quarters full,
    /// entries kept only as replay memory go too.
    fn record_announce(
        &mut self,
        author: [u8; 32],
        announced_at: u64,
        now_secs: u64,
        window: Duration,
    ) {
        if self.last_forward.len() >= MAX_TRACKED_AUTHORS {
            self.last_forward.retain(|_, slot| {
                slot.in_window(now_secs, window) || slot.replay_is_fresh(now_secs)
            });
            if self.last_forward.len() > MAX_TRACKED_AUTHORS / 4 * 3 {
                self.last_forward
                    .retain(|_, slot| slot.in_window(now_secs, window));
            }
        }
        self.last_forward.insert(
            author,
            ForwardSlot {
                forwarded_at: now_secs,
                announced_at,
            },
        );
    }

    /// True when a forward is allowed for this author at `now_secs`;
    /// records the forward when allowed.
    pub fn allow(&mut self, author: [u8; 32], now_secs: u64, window: Duration) -> bool {
        if !self.would_allow(author, now_secs, window) {
            return false;
        }
        self.record(author, now_secs, window);
        true
    }
}

/// True when the signed time is older than the freshness TTL or beyond the
/// tolerated future skew.
fn outside_freshness(announced_at: u64, now_unix: u64) -> bool {
    announced_at.saturating_add(STALE_ANNOUNCE_TTL_SECS) < now_unix
        || announced_at > now_unix.saturating_add(MAX_FUTURE_SKEW_SECS)
}

/// Classify one announce payload.
///
/// `facts` comes from [`identity_announce_facts`] /
/// [`machine_announce_facts`]; pass `None` for an undecodable payload to
/// fail open. Only an announce strictly newer than the last forwarded one of
/// its author, outside the author's window, can take a forward slot.
/// `verify` runs only when a forward slot would be granted; a failed check
/// drops the payload without recording the slot.
pub fn classify_announce(
    facts: Option<AnnounceFacts>,
    rate: &mut AuthorRate,
    now_unix: u64,
    verify: impl FnOnce() -> bool,
) -> Verdict {
    let Some(facts) = facts else {
        // Unknown format: fail open. Future announce versions must traverse
        // old relays; unsigned garbage already died in sg's verify stage.
        return Verdict::Forward;
    };
    if outside_freshness(facts.announced_at, now_unix) {
        return Verdict::Drop;
    }
    if !rate.is_newer(facts.author, facts.announced_at)
        || !rate.would_allow(facts.author, now_unix, PER_AUTHOR_FORWARD_WINDOW)
    {
        return Verdict::DeliverOnly;
    }
    if !verify() {
        return Verdict::Drop;
    }
    rate.record_announce(
        facts.author,
        facts.announced_at,
        now_unix,
        PER_AUTHOR_FORWARD_WINDOW,
    );
    Verdict::Forward
}

/// First byte of a signed V2 inner gossip envelope.
const SIGNED_ENVELOPE_V2: u8 = 0x02;

/// First byte of a signed V3 inner gossip envelope.
const SIGNED_ENVELOPE_V3: u8 = 0x03;

/// What an announce topic carries inside the PlumTree frame.
enum AnnounceEnvelope {
    /// A verified V2 or V3 envelope signed for the guarded topic.
    Signed(crate::gossip::pubsub::PubSubMessage),
    /// Does not parse as a signed envelope. The bytes can be a bare
    /// announcement, which names no authenticated sender, or a malformed V2
    /// envelope: a bare legacy body can also start with `0x02`.
    Bare,
    /// Unverified, or signed for another topic.
    Rejected,
}

fn open_announce_envelope(payload: &[u8], topic: &str) -> AnnounceEnvelope {
    // The V3 decoder reports a bad signature as an error, so an error on
    // V3 bytes must not fall back to the fail-open bare path. No receiver
    // accepts such bytes either: `decode_auto` never retries V3.
    let decoded = if payload.first() == Some(&SIGNED_ENVELOPE_V3) {
        match crate::gossip::pubsub::decode_signed_kv_v3(payload) {
            Ok(msg) => msg,
            Err(_) => return AnnounceEnvelope::Rejected,
        }
    } else {
        match crate::gossip::pubsub::decode_v2(payload) {
            Ok(msg) => msg,
            Err(_) => return AnnounceEnvelope::Bare,
        }
    };
    if !decoded.verified || decoded.topic != topic {
        return AnnounceEnvelope::Rejected;
    }
    AnnounceEnvelope::Signed(decoded)
}

/// Classify one wire or bare payload on [`crate::IDENTITY_ANNOUNCE_TOPIC`].
///
/// Only a verified envelope from the announced agent authenticates that
/// agent. The signature inside the announce is made by a machine key, and any
/// machine key can sign an announce that names any agent. So an announce in
/// the envelope of another agent, or in no envelope, must not touch the slot
/// of the agent it names, or a third party could spend that agent's forwards.
///
/// A fresh announce of that sort gets `DeliverOnly`. Older builds
/// re-published every received body under their own envelope, and the local
/// listener has its own rules for unauthenticated copies (ADR 0115). The
/// delivery decoder rejects bare bytes, so a bare announce goes nowhere.
///
/// Each announce kind of an agent has its own slot, see `identity_slot_key`.
pub fn classify_identity_announce(payload: &[u8], rate: &mut AuthorRate, now_unix: u64) -> Verdict {
    let envelope = open_announce_envelope(payload, crate::IDENTITY_ANNOUNCE_TOPIC);
    let (bare, sender) = match &envelope {
        AnnounceEnvelope::Rejected => return Verdict::Drop,
        AnnounceEnvelope::Bare => (payload, None),
        AnnounceEnvelope::Signed(msg) => (msg.payload.as_ref(), msg.sender),
    };
    let Some(decoded) = decode_identity_announce_bare(bare) else {
        // Bytes that start as a V2 envelope but parse as neither an envelope
        // nor a bare legacy announce are malformed, not a future format.
        let malformed_envelope = matches!(envelope, AnnounceEnvelope::Bare)
            && payload.first() == Some(&SIGNED_ENVELOPE_V2);
        return if malformed_envelope {
            Verdict::Drop
        } else {
            Verdict::Forward
        };
    };
    let facts = decoded.facts();
    if outside_freshness(facts.announced_at, now_unix) {
        return Verdict::Drop;
    }
    if sender.is_none_or(|sender| sender.0 != facts.author) {
        return Verdict::DeliverOnly;
    }
    let slot = AnnounceFacts {
        author: identity_slot_key(&facts.author, decoded.kind()),
        ..facts
    };
    classify_announce(Some(slot), rate, now_unix, || decoded.verify())
}

/// Classify one wire or bare payload on [`crate::MACHINE_ANNOUNCE_TOPIC`].
///
/// The announced author is a machine id and the envelope names an agent, so
/// there is no sender rule here.
pub fn classify_machine_announce(payload: &[u8], rate: &mut AuthorRate, now_unix: u64) -> Verdict {
    let envelope = open_announce_envelope(payload, crate::MACHINE_ANNOUNCE_TOPIC);
    let bare = match &envelope {
        AnnounceEnvelope::Rejected => return Verdict::Drop,
        AnnounceEnvelope::Bare => payload,
        AnnounceEnvelope::Signed(msg) => msg.payload.as_ref(),
    };
    let Ok(ann) = crate::deserialize_machine_announcement(bare) else {
        return Verdict::Forward;
    };
    let facts = AnnounceFacts {
        author: ann.machine_id.0,
        announced_at: ann.announced_at,
    };
    classify_announce(Some(facts), rate, now_unix, || ann.verify().is_ok())
}

/// Window for the inner-payload dedupe on broadcast topics: an identical
/// inner payload (envelope stripped) re-published inside this window is a
/// replay — sg's own payload-replay cache cannot catch it because each
/// re-publish carries a fresh envelope signature, making the wire bytes
/// unique every time (the same envelope-blindness that hid the announce
/// storm from the validators until #423).
///
/// One payload is keyed per author (#1867): the empty-set statement (about
/// 250 bytes) has the same bytes for every sender, but a waiting daemon
/// opens its carrier only on the statement of ITS trusted authority. See
/// `broadcast_replay_key`.
pub const INNER_REPLAY_WINDOW: Duration = Duration::from_secs(300);

/// Domain tag for the per-author replay key of the empty-set statement.
const EMPTY_SET_STATEMENT_KEY_TAG: &[u8] = b"x0x-storm-empty-set-statement-v1";

/// Replay-dedupe key for one inner payload on a broadcast topic.
///
/// When `inner` is the empty-set `statement` and the envelope names an
/// author, the key covers the author too, so each author's statement
/// passes once per window (#1867). Every other payload keeps the plain
/// `blake3(inner)` key: identical record sets from many senders still
/// dedupe network-wide.
fn broadcast_replay_key(
    author: Option<[u8; 32]>,
    inner: &[u8],
    statement: Option<&[u8]>,
) -> [u8; 32] {
    match (author, statement) {
        (Some(author), Some(statement)) if inner == statement => {
            let mut hasher = blake3::Hasher::new();
            hasher.update(EMPTY_SET_STATEMENT_KEY_TAG);
            hasher.update(&author);
            hasher.update(inner);
            *hasher.finalize().as_bytes()
        }
        _ => *blake3::hash(inner).as_bytes(),
    }
}

/// Per-author + inner-payload state for a generic broadcast-topic validator.
#[derive(Debug, Default)]
pub struct BroadcastGuard {
    rate: AuthorRate,
    seen_inner: HashMap<[u8; 32], u64>,
}

impl BroadcastGuard {
    /// Classify a wire payload on a broadcast topic with no per-format
    /// timestamp semantics (revocation sets, group cards):
    ///
    /// - identical INNER payload (envelope stripped) seen inside
    ///   `INNER_REPLAY_WINDOW` → `Drop` (pure replay; receivers already
    ///   have it);
    /// - envelope author exceeding the per-author forward window →
    ///   `DeliverOnly`;
    /// - unwrappable payloads (no envelope) → fail open per the same
    ///   contract as the announce validators.
    pub fn classify(
        &mut self,
        author: Option<[u8; 32]>,
        inner_hash: [u8; 32],
        now_unix: u64,
    ) -> Verdict {
        // Bound + expire the inner-seen table.
        if self.seen_inner.len() >= MAX_TRACKED_AUTHORS {
            let cutoff = now_unix.saturating_sub(INNER_REPLAY_WINDOW.as_secs());
            self.seen_inner.retain(|_, t| *t >= cutoff);
        }
        match self.seen_inner.get(&inner_hash) {
            Some(t) if now_unix.saturating_sub(*t) < INNER_REPLAY_WINDOW.as_secs() => {
                return Verdict::Drop;
            }
            _ => {
                self.seen_inner.insert(inner_hash, now_unix);
            }
        }
        let Some(author) = author else {
            return Verdict::Forward; // fail open: no envelope, unknown sender
        };
        if self.rate.allow(author, now_unix, PER_AUTHOR_FORWARD_WINDOW) {
            Verdict::Forward
        } else {
            Verdict::DeliverOnly
        }
    }
}

/// Classify one wire payload of a guarded broadcast topic.
///
/// `topic` is the name of the guarded topic. `statement` is the empty-set
/// statement of the topic, if the topic has one (see
/// `broadcast_replay_key`).
///
/// Only an envelope that its author signed for this topic can change a
/// table (PR #1877 review). Two envelopes get `Drop` and change nothing:
///
/// - The inner signature is wrong. `decode_v2` returns `Ok` for such an
///   envelope, with the `sender` that the bytes claim, and any peer can
///   make these bytes for any author. No subscriber receives an unverified
///   payload (#1114), so `Drop` loses nothing.
/// - The signed topic is not `topic`. The heartbeat sends the same
///   statement bytes on the v2, v3 and v1 topics, so a peer could copy the
///   v2 statement of an authority to the v1 topic. A publisher on a
///   guarded topic always signs the name of that topic.
///
/// If one of these filled the replay or rate entry of the author it names,
/// the genuine statement of a trusted authority would get `Drop` or
/// `DeliverOnly` for the whole window, and a waiting daemon would stay
/// closed. Bytes that are not a V2 envelope still fail open.
fn classify_broadcast_wire(
    guard: &mut BroadcastGuard,
    topic: &str,
    payload: &[u8],
    statement: Option<&[u8]>,
    now_unix: u64,
) -> Verdict {
    let (author, inner_hash) = match crate::gossip::pubsub::decode_v2(payload) {
        Ok(msg) if !msg.verified || msg.topic != topic => return Verdict::Drop,
        Ok(msg) => {
            let author = msg.sender.map(|a| a.0);
            (
                author,
                broadcast_replay_key(author, msg.payload.as_ref(), statement),
            )
        }
        Err(_) => (None, *blake3::hash(payload).as_bytes()),
    };
    guard.classify(author, inner_hash, now_unix)
}

/// Minimum spacing before the same author's empty-set statement is forwarded
/// across the mesh again. Matches the 2 h heartbeat fallback so
/// reconnect-triggered empty-set snapshots stay 1-hop (`DeliverOnly`).
pub const EMPTY_SET_STATEMENT_FORWARD_WINDOW: Duration = Duration::from_secs(7_200);

/// Maximum number of revocation record hashes / pairs remembered per topic.
const MAX_TRACKED_REVOCATIONS: usize = 65_536;

/// Maximum novel revocation batches forwarded per authenticated author per
/// [`PER_AUTHOR_FORWARD_WINDOW`], leaving headroom for multi-batch rounds and
/// rapid local revocations while bounding throwaway-key spam.
const MAX_NOVEL_BATCHES_PER_AUTHOR_WINDOW: u32 = 16;

/// Stop verifying unseen records in one batch after this many invalid
/// signatures to bound CPU cost on crafted spam batches.
const MAX_INVALID_SIGS_PER_BATCH: usize = 4;

#[derive(Debug, Clone, Copy)]
struct StatementSeen {
    last_seen: u64,
    last_forwarded: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct AuthorNovelWindow {
    window_started: u64,
    count: u32,
}

/// Content-aware forward guard for `x0x.revocation.{v1,v2,v3}`.
///
/// Decodes inbound revocation batches and checks record-level novelty against
/// the records already held/seen on this carrier. Snapshots containing no
/// novel valid records return `Verdict::DeliverOnly` so they stop after 1 hop
/// instead of re-flooding the mesh on peer reconnects.
#[derive(Debug, Default)]
pub struct RevocationGuard {
    known_hashes: HashSet<[u8; 32]>,
    known_hash_order: VecDeque<[u8; 32]>,
    known_pairs: HashMap<[u8; 32], crate::revocation::RecordRank>,
    known_pair_order: VecDeque<[u8; 32]>,
    statement_seen: HashMap<[u8; 32], StatementSeen>,
    novel_author_windows: HashMap<[u8; 32], AuthorNovelWindow>,
    fallback: BroadcastGuard,
}

impl RevocationGuard {
    /// Pre-populate known records from an already-verified list.
    pub fn seed_known_records(
        &mut self,
        records: &[crate::revocation::RevocationRecord],
        now_unix: u64,
    ) {
        for record in records {
            self.remember_record(record, now_unix);
        }
    }

    /// Pre-populate known records for `topic` from an existing [`crate::revocation::RevocationSet`].
    pub fn seed_from_revocation_set(
        &mut self,
        set: &crate::revocation::RevocationSet,
        topic: &str,
        now_unix: u64,
    ) {
        let records = match topic {
            crate::REVOCATION_TOPIC => set.all_records(),
            crate::REVOCATION_V2_TOPIC => set.binding_records(),
            crate::REVOCATION_V3_TOPIC => set.share_grant_records(),
            _ => return,
        };
        self.seed_known_records(&records, now_unix);
    }

    fn covers_record(&self, record: &crate::revocation::RevocationRecord, now_unix: u64) -> bool {
        let hash = record.record_hash();
        if self.known_hashes.contains(&hash) {
            return true;
        }
        record
            .pair_key()
            .and_then(|pair| self.known_pairs.get(&pair))
            .is_some_and(|held| *held <= record.rank_at(now_unix))
    }

    fn remember_record(&mut self, record: &crate::revocation::RevocationRecord, now_unix: u64) {
        let hash = record.record_hash();
        if self.known_hashes.insert(hash) {
            self.known_hash_order.push_back(hash);
            while self.known_hashes.len() > MAX_TRACKED_REVOCATIONS {
                let Some(oldest) = self.known_hash_order.pop_front() else {
                    break;
                };
                self.known_hashes.remove(&oldest);
            }
        }
        if let Some(pair) = record.pair_key() {
            let rank = record.rank_at(now_unix);
            match self.known_pairs.entry(pair) {
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    if rank < *slot.get() {
                        *slot.get_mut() = rank;
                    }
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(rank);
                    self.known_pair_order.push_back(pair);
                    while self.known_pairs.len() > MAX_TRACKED_REVOCATIONS {
                        let Some(oldest) = self.known_pair_order.pop_front() else {
                            break;
                        };
                        self.known_pairs.remove(&oldest);
                    }
                }
            }
        }
    }

    fn author_novel_budget_allows(&self, author: [u8; 32], now_unix: u64) -> bool {
        match self.novel_author_windows.get(&author) {
            Some(w)
                if now_unix.saturating_sub(w.window_started)
                    < PER_AUTHOR_FORWARD_WINDOW.as_secs() =>
            {
                w.count < MAX_NOVEL_BATCHES_PER_AUTHOR_WINDOW
            }
            _ => true,
        }
    }

    fn charge_author_novel_budget(&mut self, author: [u8; 32], now_unix: u64) {
        let window_secs = PER_AUTHOR_FORWARD_WINDOW.as_secs();
        if self.novel_author_windows.len() >= MAX_TRACKED_AUTHORS
            && !self.novel_author_windows.contains_key(&author)
        {
            self.novel_author_windows
                .retain(|_, w| now_unix.saturating_sub(w.window_started) < window_secs);
        }
        if let Some(w) = self.novel_author_windows.get_mut(&author) {
            if now_unix.saturating_sub(w.window_started) < window_secs {
                w.count = w.count.saturating_add(1);
            } else {
                w.window_started = now_unix;
                w.count = 1;
            }
            return;
        }
        if self.novel_author_windows.len() < MAX_TRACKED_AUTHORS {
            self.novel_author_windows.insert(
                author,
                AuthorNovelWindow {
                    window_started: now_unix,
                    count: 1,
                },
            );
        }
    }

    fn classify_empty_set_statement(
        &mut self,
        author: Option<[u8; 32]>,
        inner: &[u8],
        now_unix: u64,
    ) -> Verdict {
        let Some(author) = author else {
            return self
                .fallback
                .classify(None, *blake3::hash(inner).as_bytes(), now_unix);
        };
        let replay_secs = INNER_REPLAY_WINDOW.as_secs();
        let forward_secs = EMPTY_SET_STATEMENT_FORWARD_WINDOW.as_secs();
        if let Some(entry) = self.statement_seen.get_mut(&author) {
            if now_unix.saturating_sub(entry.last_seen) < replay_secs {
                return Verdict::Drop;
            }
            if entry
                .last_forwarded
                .is_some_and(|t| now_unix.saturating_sub(t) < forward_secs)
            {
                entry.last_seen = now_unix;
                return Verdict::DeliverOnly;
            }
            if !self
                .fallback
                .rate
                .allow(author, now_unix, PER_AUTHOR_FORWARD_WINDOW)
            {
                entry.last_seen = now_unix;
                return Verdict::DeliverOnly;
            }
            entry.last_seen = now_unix;
            entry.last_forwarded = Some(now_unix);
            return Verdict::Forward;
        }
        if self.statement_seen.len() >= MAX_TRACKED_AUTHORS {
            self.statement_seen.retain(|_, entry| {
                entry
                    .last_forwarded
                    .is_some_and(|t| now_unix.saturating_sub(t) < forward_secs)
                    || now_unix.saturating_sub(entry.last_seen) < replay_secs
            });
            if self.statement_seen.len() >= MAX_TRACKED_AUTHORS {
                self.statement_seen
                    .retain(|_, entry| now_unix.saturating_sub(entry.last_seen) < replay_secs);
            }
        }
        if !self
            .fallback
            .rate
            .allow(author, now_unix, PER_AUTHOR_FORWARD_WINDOW)
        {
            if self.statement_seen.len() < MAX_TRACKED_AUTHORS {
                self.statement_seen.insert(
                    author,
                    StatementSeen {
                        last_seen: now_unix,
                        last_forwarded: None,
                    },
                );
            }
            return Verdict::DeliverOnly;
        }
        if self.statement_seen.len() < MAX_TRACKED_AUTHORS {
            self.statement_seen.insert(
                author,
                StatementSeen {
                    last_seen: now_unix,
                    last_forwarded: Some(now_unix),
                },
            );
        }
        Verdict::Forward
    }

    /// Classify one wire payload on a revocation carrier topic.
    pub fn classify_wire(&mut self, topic: &str, payload: &[u8], now_unix: u64) -> Verdict {
        let decoded_env = crate::gossip::pubsub::decode_v2(payload);
        let (author, inner): (Option<[u8; 32]>, &[u8]) = match &decoded_env {
            Ok(msg) if !msg.verified || msg.topic != topic => return Verdict::Drop,
            Ok(msg) => (msg.sender.map(|a| a.0), msg.payload.as_ref()),
            Err(_) => (None, payload),
        };

        let Some(expected_carrier) = crate::revocation::carrier_for_topic(topic) else {
            return self
                .fallback
                .classify(author, *blake3::hash(inner).as_bytes(), now_unix);
        };

        if inner.len() > crate::revocation::MAX_REVOCATION_PAYLOAD_BYTES {
            return Verdict::DeliverOnly;
        }

        let Ok(batch) = crate::revocation::decode_revocation_batch_for_relay(inner) else {
            return self
                .fallback
                .classify(author, *blake3::hash(inner).as_bytes(), now_unix);
        };

        if batch.has_unknown_variant {
            return self
                .fallback
                .classify(author, *blake3::hash(inner).as_bytes(), now_unix);
        }

        if batch.records.is_empty() {
            if batch.round
                == crate::revocation::BatchRound::Part(
                    crate::revocation::empty_set_statement_marker(),
                )
            {
                return self.classify_empty_set_statement(author, inner, now_unix);
            }
            return Verdict::DeliverOnly;
        }

        let mut known_count = 0usize;
        let mut candidate_indices = Vec::new();
        for (idx, record) in batch.records.iter().enumerate() {
            if self.covers_record(record, now_unix) {
                known_count += 1;
                continue;
            }
            if crate::revocation::subject_carrier(&record.subject) != Some(expected_carrier)
                || !record.revoked_at_is_credible(now_unix)
            {
                continue;
            }
            if let crate::revocation::RevokedSubject::ShareGrant(grant) = &record.subject {
                if grant.gc_eligible_at(now_unix) {
                    continue;
                }
            }
            candidate_indices.push(idx);
        }

        if candidate_indices.is_empty() {
            return Verdict::DeliverOnly;
        }

        if let Some(author) = author {
            if !self.author_novel_budget_allows(author, now_unix) {
                return Verdict::DeliverOnly;
            }
        }

        let mut newly_verified = Vec::new();
        let mut invalid_sigs = 0usize;
        for idx in candidate_indices {
            if batch.records[idx].verify_signature_for_relay() {
                newly_verified.push(idx);
            } else {
                invalid_sigs += 1;
                if invalid_sigs >= MAX_INVALID_SIGS_PER_BATCH {
                    break;
                }
            }
        }

        if newly_verified.is_empty() {
            if invalid_sigs > 0 {
                if let Some(author) = author {
                    self.charge_author_novel_budget(author, now_unix);
                }
                if known_count == 0 {
                    return Verdict::Drop;
                }
            }
            return Verdict::DeliverOnly;
        }

        for idx in newly_verified {
            self.remember_record(&batch.records[idx], now_unix);
        }
        if let Some(author) = author {
            self.charge_author_novel_budget(author, now_unix);
        }
        Verdict::Forward
    }
}

/// Domain tag for the content digest of a V3 machine announce (#1964).
const MACHINE_V3_CONTENT_TAG: &[u8] = b"x0x-storm-machine-announce-v3-content-v1";

/// Hard cap on the machine table of the V3 guard (#1964 review of #2101).
///
/// An entry must live as long as an announce that is not newer than its
/// `last_announced_at` can still be fresh: up to
/// [`STALE_ANNOUNCE_TTL_SECS`] (900 s) after that time. Each machine
/// announces every 600 s, so the live table is about the number of
/// announcing machines. 32,768 entries is about 6 MB allocated at the cap
/// (65,536 hash buckets) and covers the
/// 10,000-node planning target with a wide margin. When the table is full
/// after expiry, a new machine's announce is forwarded without an entry
/// (fail open, counted as `table_full`), so a full table never blocks a
/// real announce.
const MAX_TRACKED_V3_MACHINES: usize = 32_768;

/// Forward state of one machine on `x0x.machine.announce.v3` (#1964).
#[derive(Debug, Clone, Copy)]
struct MachineV3Window {
    /// When the forward window of this machine opened (unix seconds).
    opened_at: u64,
    /// Content digest of the last forwarded announce.
    content: [u8; 32],
    /// True when the one content change of this window was forwarded.
    change_used: bool,
    /// Signed `announced_at` of the last forwarded announce. Kept across
    /// windows: only a strictly newer announce can use a forward slot.
    last_announced_at: u64,
}

impl MachineV3Window {
    /// True when the entry can be removed: its window is over, and every
    /// announce that is not newer than the last forwarded one is stale.
    fn expired(&self, now_unix: u64) -> bool {
        let window_over =
            now_unix.saturating_sub(self.opened_at) >= PER_AUTHOR_FORWARD_WINDOW.as_secs();
        let replays_stale = self
            .last_announced_at
            .saturating_add(STALE_ANNOUNCE_TTL_SECS)
            < now_unix;
        window_over && replays_stale
    }
}

/// Per-machine forward state for `x0x.machine.announce.v3` (#1964).
///
/// Every V3 publish has a fresh `announced_at` and fresh signatures, so
/// the bytes never repeat. The guard keys on the signed machine id and on
/// a digest of the decoded content without the timestamp and signatures.
/// Only an announce whose signed `announced_at` is strictly newer than
/// the last forwarded one of the machine can use a forward slot, so a
/// replay of older valid announces cannot open a window or take the
/// change slot. In one [`PER_AUTHOR_FORWARD_WINDOW`] a machine gets one
/// forward, plus one more forward when the content changes (a real
/// address change is not delayed). Every other announce is delivered
/// locally but not forwarded.
#[derive(Debug, Default)]
pub struct MachineAnnounceV3Guard {
    machines: HashMap<[u8; 32], MachineV3Window>,
    /// The second of the last expiry sweep of a full table; the sweep
    /// runs at most once per second.
    last_sweep: Option<u64>,
}

/// What the V3 machine-announce guard decided, for the counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MachineV3Outcome {
    /// First announce of the window: forwarded.
    Forwarded,
    /// The one content change of the window: forwarded.
    ForwardedContentChange,
    /// Same content, or a second change, inside the window: deliver only.
    RateLimited,
    /// Not newer than the last forwarded announce of the machine (a
    /// replay or an out-of-order copy): deliver only.
    NotNewer,
    /// Signed timestamp too old or too far in the future: deliver only.
    Stale,
    /// Bad inner envelope, wrong signed topic, or bad machine signature
    /// on an announce that would use a forward slot: drop.
    Forged,
    /// Not a decodable V3 announce: forward (fail open).
    Undecodable,
    /// New machine while the table is full: forward (fail open).
    TableFull,
}

impl MachineV3Outcome {
    fn verdict(self) -> Verdict {
        match self {
            Self::Forwarded
            | Self::ForwardedContentChange
            | Self::Undecodable
            | Self::TableFull => Verdict::Forward,
            Self::RateLimited | Self::NotNewer | Self::Stale => Verdict::DeliverOnly,
            Self::Forged => Verdict::Drop,
        }
    }
}

/// Counters of the V3 machine-announce guard (#1964).
#[derive(Debug, Default)]
pub struct MachineAnnounceV3Stats {
    forwarded: std::sync::atomic::AtomicU64,
    forwarded_content_change: std::sync::atomic::AtomicU64,
    deliver_only_rate_limited: std::sync::atomic::AtomicU64,
    deliver_only_not_newer: std::sync::atomic::AtomicU64,
    deliver_only_stale: std::sync::atomic::AtomicU64,
    dropped_forged: std::sync::atomic::AtomicU64,
    forwarded_undecodable: std::sync::atomic::AtomicU64,
    table_full: std::sync::atomic::AtomicU64,
}

/// Snapshot of [`MachineAnnounceV3Stats`], served on
/// `GET /diagnostics/gossip` as `storm_control.machine_announce_v3`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct MachineAnnounceV3StatsSnapshot {
    /// Announces forwarded as the first announce of a machine's window.
    pub forwarded: u64,
    /// Announces forwarded as the one content change of a window.
    pub forwarded_content_change: u64,
    /// Announces delivered locally but not forwarded (rate limit).
    pub deliver_only_rate_limited: u64,
    /// Announces delivered locally but not forwarded because they were not
    /// newer than the last forwarded announce of the machine.
    pub deliver_only_not_newer: u64,
    /// Announces delivered locally but not forwarded (stale or far-future
    /// signed timestamp).
    pub deliver_only_stale: u64,
    /// Announces dropped: bad inner envelope, wrong signed topic, or a bad
    /// machine signature.
    pub dropped_forged: u64,
    /// Payloads that did not decode as a V3 announce and were forwarded
    /// (fail open).
    pub forwarded_undecodable: u64,
    /// Announces of a new machine forwarded without an entry because the
    /// machine table was full (fail open).
    pub table_full: u64,
}

impl MachineAnnounceV3Stats {
    const fn new() -> Self {
        use std::sync::atomic::AtomicU64;
        Self {
            forwarded: AtomicU64::new(0),
            forwarded_content_change: AtomicU64::new(0),
            deliver_only_rate_limited: AtomicU64::new(0),
            deliver_only_not_newer: AtomicU64::new(0),
            deliver_only_stale: AtomicU64::new(0),
            dropped_forged: AtomicU64::new(0),
            forwarded_undecodable: AtomicU64::new(0),
            table_full: AtomicU64::new(0),
        }
    }

    fn record(&self, outcome: MachineV3Outcome) {
        let counter = match outcome {
            MachineV3Outcome::Forwarded => &self.forwarded,
            MachineV3Outcome::ForwardedContentChange => &self.forwarded_content_change,
            MachineV3Outcome::RateLimited => &self.deliver_only_rate_limited,
            MachineV3Outcome::NotNewer => &self.deliver_only_not_newer,
            MachineV3Outcome::Stale => &self.deliver_only_stale,
            MachineV3Outcome::Forged => &self.dropped_forged,
            MachineV3Outcome::Undecodable => &self.forwarded_undecodable,
            MachineV3Outcome::TableFull => &self.table_full,
        };
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Snapshot the counters.
    #[must_use]
    pub fn snapshot(&self) -> MachineAnnounceV3StatsSnapshot {
        use std::sync::atomic::Ordering::Relaxed;
        MachineAnnounceV3StatsSnapshot {
            forwarded: self.forwarded.load(Relaxed),
            forwarded_content_change: self.forwarded_content_change.load(Relaxed),
            deliver_only_rate_limited: self.deliver_only_rate_limited.load(Relaxed),
            deliver_only_not_newer: self.deliver_only_not_newer.load(Relaxed),
            deliver_only_stale: self.deliver_only_stale.load(Relaxed),
            dropped_forged: self.dropped_forged.load(Relaxed),
            forwarded_undecodable: self.forwarded_undecodable.load(Relaxed),
            table_full: self.table_full.load(Relaxed),
        }
    }
}

static MACHINE_ANNOUNCE_V3_STATS: MachineAnnounceV3Stats = MachineAnnounceV3Stats::new();

/// Process-wide counters of the `x0x.machine.announce.v3` guard (#1964).
#[must_use]
pub fn machine_announce_v3_stats() -> MachineAnnounceV3StatsSnapshot {
    MACHINE_ANNOUNCE_V3_STATS.snapshot()
}

/// Decode a bare V3 machine announce as the receiver does
/// (`bincode::deserialize` in the discovery listener): fixint encoding,
/// trailing bytes accepted. If the guard refused bytes that receivers
/// accept, an appended byte would make a genuine announce "undecodable"
/// and forwarded without limit (review of #2101). The guard adds a 4 MiB
/// limit that the receiver does not have; a payload over it fails open
/// (forwarded as undecodable). Gossip frames are far below it.
fn decode_machine_announce_v3(bare: &[u8]) -> Option<crate::MachineAnnouncementV3> {
    use bincode::Options;
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(crate::network::MAX_MESSAGE_DESERIALIZE_SIZE)
        .allow_trailing_bytes()
        .deserialize(bare)
        .ok()
}

fn machine_v3_unsigned_digest(
    mut unsigned: crate::MachineAnnouncementV3Unsigned,
) -> Option<[u8; 32]> {
    unsigned.base.announced_at = 0;
    let body = bincode::serialize(&unsigned).ok()?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(MACHINE_V3_CONTENT_TAG);
    hasher.update(&body);
    Some(*hasher.finalize().as_bytes())
}

/// Digest of the signed content of a V3 machine announce without
/// `announced_at` and the signatures: two publishes of the same machine
/// state have the same digest.
fn machine_v3_content_digest(announcement: &crate::MachineAnnouncementV3) -> Option<[u8; 32]> {
    machine_v3_unsigned_digest(announcement.to_unsigned())
}

/// Classify one wire payload of `x0x.machine.announce.v3` (#1964) and
/// count the outcome in `stats`.
///
/// The inner envelope rules are those of `classify_broadcast_wire`: an
/// unverified envelope, or one signed for another topic, gets `Drop` and
/// changes no state. Bytes that are not a V2 envelope are read as a bare
/// announce, as on the v2 topics.
fn classify_machine_announce_v3_wire(
    guard: &mut MachineAnnounceV3Guard,
    payload: &[u8],
    now_unix: u64,
    stats: &MachineAnnounceV3Stats,
) -> Verdict {
    let outcome = machine_announce_v3_outcome(guard, payload, now_unix);
    stats.record(outcome);
    outcome.verdict()
}

fn machine_announce_v3_outcome(
    guard: &mut MachineAnnounceV3Guard,
    payload: &[u8],
    now_unix: u64,
) -> MachineV3Outcome {
    let decoded = crate::gossip::pubsub::decode_v2(payload);
    let bare: &[u8] = match &decoded {
        Ok(msg) if !msg.verified || msg.topic != crate::MACHINE_ANNOUNCE_V3_TOPIC => {
            return MachineV3Outcome::Forged;
        }
        Ok(msg) => msg.payload.as_ref(),
        Err(_) => payload,
    };
    if bare.starts_with(crate::MACHINE_ANNOUNCEMENT_V4_PREFIX) {
        let Ok(announcement) = crate::MachineAnnouncementV4::decode_v4(bare) else {
            return MachineV3Outcome::Undecodable;
        };
        let Some(content) = machine_v3_unsigned_digest(announcement.to_v3_unsigned()) else {
            return MachineV3Outcome::Undecodable;
        };
        return guard.classify(
            announcement.machine_id.0,
            announcement.announced_at,
            content,
            now_unix,
            || announcement.verify().is_ok(),
        );
    }
    let Some(announcement) = decode_machine_announce_v3(bare) else {
        return MachineV3Outcome::Undecodable;
    };
    let Some(content) = machine_v3_content_digest(&announcement) else {
        return MachineV3Outcome::Undecodable;
    };
    guard.classify(
        announcement.base.machine_id.0,
        announcement.base.announced_at,
        content,
        now_unix,
        || announcement.verify().is_ok(),
    )
}

/// Which forward slot of the window an announce would use.
enum MachineV3Slot {
    /// A new window opens.
    Open,
    /// The one content change of the current window.
    Change,
}

impl MachineAnnounceV3Guard {
    /// Decide one announce of `machine`. `verify` runs only when the
    /// announce would use a forward slot, so a flood of copies costs no
    /// extra signature checks, and a forgery cannot take the slot.
    fn classify(
        &mut self,
        machine: [u8; 32],
        announced_at: u64,
        content: [u8; 32],
        now_unix: u64,
        verify: impl FnOnce() -> bool,
    ) -> MachineV3Outcome {
        let stale = announced_at.saturating_add(STALE_ANNOUNCE_TTL_SECS) < now_unix;
        let far_future = announced_at > now_unix.saturating_add(MAX_FUTURE_SKEW_SECS);
        if stale || far_future {
            return MachineV3Outcome::Stale;
        }
        let window = PER_AUTHOR_FORWARD_WINDOW.as_secs();
        let slot = match self.machines.get(&machine) {
            // Only a strictly newer announce can use a slot. The entry
            // keeps `last_announced_at` until every not-newer announce is
            // stale, so a replay after the window still fails here.
            Some(w) if announced_at <= w.last_announced_at => {
                return MachineV3Outcome::NotNewer;
            }
            Some(w) if now_unix.saturating_sub(w.opened_at) < window => {
                if w.content == content || w.change_used {
                    return MachineV3Outcome::RateLimited;
                }
                MachineV3Slot::Change
            }
            Some(_) => MachineV3Slot::Open,
            None => {
                if !self.has_room(now_unix) {
                    return MachineV3Outcome::TableFull;
                }
                MachineV3Slot::Open
            }
        };
        if !verify() {
            return MachineV3Outcome::Forged;
        }
        match slot {
            MachineV3Slot::Open => {
                self.machines.insert(
                    machine,
                    MachineV3Window {
                        opened_at: now_unix,
                        content,
                        change_used: false,
                        last_announced_at: announced_at,
                    },
                );
                MachineV3Outcome::Forwarded
            }
            MachineV3Slot::Change => {
                if let Some(w) = self.machines.get_mut(&machine) {
                    w.content = content;
                    w.change_used = true;
                    w.last_announced_at = announced_at;
                }
                MachineV3Outcome::ForwardedContentChange
            }
        }
    }

    /// True when a new machine can get an entry. A full table is swept
    /// for expired entries at most once per second, so a full table of
    /// live machines does not cost a full scan on every message.
    fn has_room(&mut self, now_unix: u64) -> bool {
        if self.machines.len() < MAX_TRACKED_V3_MACHINES {
            return true;
        }
        if self.last_sweep != Some(now_unix) {
            self.last_sweep = Some(now_unix);
            self.machines.retain(|_, w| !w.expired(now_unix));
        }
        self.machines.len() < MAX_TRACKED_V3_MACHINES
    }
}

/// Register announce-topic validators as the BASE (content) layer of the
/// #674 relay fan-out composite.
///
/// Called once at `PubSubManager` construction. Identity announces (legacy /
/// `X0A2` / `X0A3` / `X0A4`) are limited per agent and announce kind, and only
/// the agent's own signed envelope can use its slots. Machine announces are
/// limited per signed machine id. Both share the stale-TTL policy. Shard
/// topics carry the same payload formats, but shard ids are per-entity and
/// unbounded — the global broadcast topics are where the measured storm
/// lives, so those are the enforcement points.
///
/// The validators are registered on the [`RelayFanout`] handle, NOT directly
/// on sg: sg's `set_topic_validator` replaces any prior validator for a
/// topic, so a direct registration here would be clobbered by the composite
/// (or vice versa). The composite consults this base layer live on every
/// admitted message and never widens a `Drop`/`DeliverOnly` verdict, so
/// storm-control semantics are unchanged; only the fan-out of a verdict
/// storm control lets through can become lazy (#674 C2/C3).
pub(crate) fn register_announce_validators<T>(
    plumtree: &saorsa_gossip_pubsub::PlumtreePubSub<T>,
    fanout: &std::sync::Arc<crate::gossip::relay_fanout::RelayFanout>,
) where
    T: saorsa_gossip_transport::GossipTransport + Send + Sync + 'static,
{
    register_announce_validators_with(plumtree, fanout);
}

fn register_announce_validators_with<R>(
    registry: &R,
    fanout: &std::sync::Arc<crate::gossip::relay_fanout::RelayFanout>,
) where
    R: crate::gossip::relay_fanout::ValidatorRegistry + ?Sized,
{
    use saorsa_gossip_pubsub::ValidationAction;
    use saorsa_gossip_types::TopicId;

    fn now_unix() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
    fn to_action(v: Verdict) -> ValidationAction {
        match v {
            Verdict::Forward => ValidationAction::ForwardAndDeliver,
            Verdict::DeliverOnly => ValidationAction::DeliverOnly,
            Verdict::Drop => ValidationAction::Drop,
        }
    }

    let identity_rate = std::sync::Arc::new(std::sync::Mutex::new(AuthorRate::default()));
    let identity_validator: saorsa_gossip_pubsub::TopicValidator = {
        let rate = std::sync::Arc::clone(&identity_rate);
        std::sync::Arc::new(move |_topic, payload| {
            // A poisoned lock means a panic elsewhere; fail open rather than
            // let the validator become a network-wide censor.
            let Ok(mut rate) = rate.lock() else {
                return ValidationAction::ForwardAndDeliver;
            };
            to_action(classify_identity_announce(payload, &mut rate, now_unix()))
        })
    };
    let identity_topic = TopicId::from_entity(crate::IDENTITY_ANNOUNCE_TOPIC.as_bytes());
    fanout.register_base(identity_topic, identity_validator);
    fanout.ensure_registered(registry, identity_topic);

    let machine_rate = std::sync::Arc::new(std::sync::Mutex::new(AuthorRate::default()));
    let machine_validator: saorsa_gossip_pubsub::TopicValidator = {
        let rate = std::sync::Arc::clone(&machine_rate);
        std::sync::Arc::new(move |_topic, payload| {
            let Ok(mut rate) = rate.lock() else {
                return ValidationAction::ForwardAndDeliver;
            };
            to_action(classify_machine_announce(payload, &mut rate, now_unix()))
        })
    };
    let machine_topic = TopicId::from_entity(crate::MACHINE_ANNOUNCE_TOPIC.as_bytes());
    fanout.register_base(machine_topic, machine_validator);
    fanout.ensure_registered(registry, machine_topic);

    // #1964: machine announce v3 — stale age, one forward per machine per
    // window plus one content change, deliver-only otherwise.
    let machine_v3_guard =
        std::sync::Arc::new(std::sync::Mutex::new(MachineAnnounceV3Guard::default()));
    let machine_v3_validator: saorsa_gossip_pubsub::TopicValidator = {
        let guard = std::sync::Arc::clone(&machine_v3_guard);
        std::sync::Arc::new(move |_topic, payload| {
            let Ok(mut guard) = guard.lock() else {
                return ValidationAction::ForwardAndDeliver;
            };
            to_action(classify_machine_announce_v3_wire(
                &mut guard,
                payload,
                now_unix(),
                &MACHINE_ANNOUNCE_V3_STATS,
            ))
        })
    };
    let machine_v3_topic = TopicId::from_entity(crate::MACHINE_ANNOUNCE_V3_TOPIC.as_bytes());
    fanout.register_base(machine_v3_topic, machine_v3_validator);
    fanout.ensure_registered(registry, machine_v3_topic);

    // Revocation topics use the record-aware guard so repeat snapshots whose
    // records are already held stop after 1 hop (DeliverOnly) instead of
    // re-flooding the mesh on peer reconnects.
    for topic in [
        crate::REVOCATION_TOPIC,
        crate::REVOCATION_V2_TOPIC,
        crate::REVOCATION_V3_TOPIC,
    ] {
        let guard = std::sync::Arc::new(std::sync::Mutex::new(RevocationGuard::default()));
        let validator: saorsa_gossip_pubsub::TopicValidator = {
            let guard = std::sync::Arc::clone(&guard);
            std::sync::Arc::new(move |_topic, payload| {
                let Ok(mut guard) = guard.lock() else {
                    return ValidationAction::ForwardAndDeliver;
                };
                to_action(guard.classify_wire(topic, payload, now_unix()))
            })
        };
        let topic_id = TopicId::from_entity(topic.as_bytes());
        fanout.register_base(topic_id, validator);
        fanout.ensure_registered(registry, topic_id);
    }

    // Generic broadcast guard for group discovery cards.
    {
        let topic = "x0x.discovery.groups";
        let guard = std::sync::Arc::new(std::sync::Mutex::new(BroadcastGuard::default()));
        let validator: saorsa_gossip_pubsub::TopicValidator = {
            let guard = std::sync::Arc::clone(&guard);
            std::sync::Arc::new(move |_topic, payload| {
                let Ok(mut guard) = guard.lock() else {
                    return ValidationAction::ForwardAndDeliver;
                };
                to_action(classify_broadcast_wire(
                    &mut guard,
                    topic,
                    payload,
                    None,
                    now_unix(),
                ))
            })
        };
        let topic_id = TopicId::from_entity(topic.as_bytes());
        fanout.register_base(topic_id, validator);
        fanout.ensure_registered(registry, topic_id);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const NOW: u64 = 1_787_800_000;

    fn facts(author: u8, announced_at: u64) -> Option<AnnounceFacts> {
        Some(AnnounceFacts {
            author: [author; 32],
            announced_at,
        })
    }

    /// The storm signature: a payload whose signed timestamp is hours old
    /// must never be forwarded OR delivered — replays waste every hop they
    /// touch and receivers' cache gates reject them anyway.
    #[test]
    fn stale_replays_are_dropped() {
        let mut rate = AuthorRate::default();
        let hours_old = NOW - 6 * 3600;
        assert_eq!(
            classify_announce(facts(1, hours_old), &mut rate, NOW, || true),
            Verdict::Drop
        );
        // Just past the TTL boundary also drops…
        assert_eq!(
            classify_announce(
                facts(2, NOW - STALE_ANNOUNCE_TTL_SECS - 1),
                &mut rate,
                NOW,
                || true
            ),
            Verdict::Drop
        );
        // …and exactly at the boundary still forwards.
        assert_eq!(
            classify_announce(
                facts(3, NOW - STALE_ANNOUNCE_TTL_SECS),
                &mut rate,
                NOW,
                || true
            ),
            Verdict::Forward
        );
    }

    /// A credible-but-flooding author (fresh timestamps every ~2 s, the
    /// other half of the observed storm) gets one forward per window; the
    /// rest deliver locally only, so the flood dies one hop from its source
    /// without hiding a genuinely fresh announce from the local node.
    #[test]
    fn author_floods_are_forward_limited_not_hidden() {
        let mut rate = AuthorRate::default();
        assert_eq!(
            classify_announce(facts(7, NOW), &mut rate, NOW, || true),
            Verdict::Forward
        );
        for dt in [2, 4, 30, 59] {
            assert_eq!(
                classify_announce(facts(7, NOW + dt), &mut rate, NOW + dt, || true),
                Verdict::DeliverOnly,
                "flood at +{dt}s must not be forwarded"
            );
        }
        assert_eq!(
            classify_announce(facts(7, NOW + 60), &mut rate, NOW + 60, || true),
            Verdict::Forward,
            "window expiry restores forwarding"
        );
    }

    /// Different authors never rate-limit each other: the limiter keys on
    /// the SIGNED author id, not the gossip sender, so one flooding node
    /// cannot starve announcements from healthy agents it relays.
    #[test]
    fn rate_limit_is_per_author() {
        let mut rate = AuthorRate::default();
        for a in 0..20u8 {
            assert_eq!(
                classify_announce(facts(a, NOW), &mut rate, NOW, || true),
                Verdict::Forward
            );
        }
    }

    /// Fail-open contract: undecodable payloads (future formats) forward.
    /// If this regresses, shipping V4 announces would be censored by every
    /// deployed relay running this code.
    #[test]
    fn unknown_formats_fail_open() {
        let mut rate = AuthorRate::default();
        assert_eq!(
            classify_announce(None, &mut rate, NOW, || true),
            Verdict::Forward
        );
    }

    /// Far-future timestamps are as suspect as stale ones (mirrors the
    /// identity clock-skew policy): a forged timestamp cannot buy immunity
    /// from the stale check.
    #[test]
    fn far_future_is_dropped() {
        let mut rate = AuthorRate::default();
        assert_eq!(
            classify_announce(
                facts(9, NOW + MAX_FUTURE_SKEW_SECS + 1),
                &mut rate,
                NOW,
                || { true }
            ),
            Verdict::Drop
        );
        assert_eq!(
            classify_announce(
                facts(10, NOW + MAX_FUTURE_SKEW_SECS),
                &mut rate,
                NOW,
                || { true }
            ),
            Verdict::Forward
        );
    }

    /// Broadcast-guard semantics: identical inner payloads inside the
    /// replay window are DROPPED even from a compliant author (that is the
    /// revocation-storm signature — same 2-record set re-published forever
    /// under fresh envelope signatures), while distinct payloads from a
    /// flooding author fall back to the per-author DeliverOnly limit, and
    /// envelope-less payloads fail open on authorship.
    #[test]
    fn broadcast_guard_drops_inner_replays_and_limits_authors() {
        let mut g = BroadcastGuard::default();
        let author = Some([1u8; 32]);
        let set_hash = [7u8; 32];
        assert_eq!(g.classify(author, set_hash, NOW), Verdict::Forward);
        // Same inner payload 2s later (fresh envelope in reality) — replay.
        assert_eq!(g.classify(author, set_hash, NOW + 2), Verdict::Drop);
        assert_eq!(g.classify(author, set_hash, NOW + 200), Verdict::Drop);
        // Distinct payload, same author, inside the author window — limited.
        assert_eq!(g.classify(author, [8u8; 32], NOW + 3), Verdict::DeliverOnly);
        // Distinct payload from another author — forwards.
        assert_eq!(
            g.classify(Some([2u8; 32]), [9u8; 32], NOW + 4),
            Verdict::Forward
        );
        // No envelope: dedupe still applies, authorship fails open.
        assert_eq!(g.classify(None, [10u8; 32], NOW + 5), Verdict::Forward);
        assert_eq!(g.classify(None, [10u8; 32], NOW + 6), Verdict::Drop);
        // Window expiry readmits the original set (fallback anti-entropy).
        assert_eq!(
            g.classify(author, set_hash, NOW + INNER_REPLAY_WINDOW.as_secs() + 200),
            Verdict::Forward
        );
    }

    fn statement_1867() -> Vec<u8> {
        crate::revocation::encode_empty_set_statement().unwrap()
    }

    /// Two authors send the same statement bytes inside the window: both
    /// pass, because a waiter needs the statement of ITS authority. An
    /// author that published other bytes inside its forward window gets
    /// `DeliverOnly` for its statement (rate limit, not replay).
    #[test]
    fn statement_from_two_authors_both_pass_1867() {
        let statement = statement_1867();
        let mut g = BroadcastGuard::default();
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let key =
            |author: [u8; 32]| broadcast_replay_key(Some(author), &statement, Some(&statement));
        assert_ne!(key(a), key(b));
        assert_eq!(g.classify(Some(a), key(a), NOW), Verdict::Forward);
        assert_eq!(g.classify(Some(b), key(b), NOW + 1), Verdict::Forward);
        // Author c published a record set first, then its statement.
        let other = broadcast_replay_key(Some(c), b"record set", Some(&statement));
        assert_eq!(g.classify(Some(c), other, NOW + 2), Verdict::Forward);
        assert_eq!(g.classify(Some(c), key(c), NOW + 3), Verdict::DeliverOnly);
    }

    /// The same author's statement repeated inside the window is a replay.
    #[test]
    fn statement_repeat_from_one_author_drops_1867() {
        let statement = statement_1867();
        let mut g = BroadcastGuard::default();
        let a = [1u8; 32];
        let key = broadcast_replay_key(Some(a), &statement, Some(&statement));
        assert_eq!(g.classify(Some(a), key, NOW), Verdict::Forward);
        assert_eq!(g.classify(Some(a), key, NOW + 120), Verdict::Drop);
    }

    /// Any other payload keeps the network-wide key: the same bytes from a
    /// second author are still a replay (the storm fix is unchanged).
    #[test]
    fn same_record_set_from_two_authors_drops_1867() {
        let statement = statement_1867();
        let mut g = BroadcastGuard::default();
        let set = b"identical record set".as_slice();
        let ka = broadcast_replay_key(Some([1u8; 32]), set, Some(&statement));
        let kb = broadcast_replay_key(Some([2u8; 32]), set, Some(&statement));
        assert_eq!(ka, *blake3::hash(set).as_bytes());
        assert_eq!(ka, kb);
        assert_eq!(g.classify(Some([1u8; 32]), ka, NOW), Verdict::Forward);
        assert_eq!(g.classify(Some([2u8; 32]), kb, NOW + 1), Verdict::Drop);
        // A topic with no statement (group cards) uses the plain key too.
        let plain = broadcast_replay_key(Some([1u8; 32]), &statement, None);
        assert_eq!(plain, *blake3::hash(&statement).as_bytes());
    }

    /// A statement with no envelope author falls back to the plain key.
    #[test]
    fn statement_without_author_uses_plain_key_1867() {
        let statement = statement_1867();
        let key = broadcast_replay_key(None, &statement, Some(&statement));
        assert_eq!(key, *blake3::hash(&statement).as_bytes());
        let mut g = BroadcastGuard::default();
        assert_eq!(g.classify(None, key, NOW), Verdict::Forward);
        assert_eq!(g.classify(None, key, NOW + 1), Verdict::Drop);
    }

    /// A copy of `genuine` with one signature byte changed: the envelope
    /// still names the same author, but the inner signature is wrong. A
    /// peer that cannot sign for the author can make these bytes.
    fn forged_copy_1877(genuine: &[u8]) -> Vec<u8> {
        let decoded = crate::gossip::pubsub::decode_v2(genuine).unwrap();
        assert!(decoded.verified);
        let key_len = decoded.sender_public_key.unwrap().len();
        // version (1) + agent id (32) + key length (2) + key + sig length (2)
        let first_signature_byte = 1 + 32 + 2 + key_len + 2;
        let mut forged = genuine.to_vec();
        forged[first_signature_byte] ^= 0x01;
        let decoded = crate::gossip::pubsub::decode_v2(&forged).unwrap();
        assert!(!decoded.verified, "the forged envelope decodes unverified");
        forged
    }

    /// PR #1877 review: an envelope whose inner signature is wrong names an
    /// author that did not sign it. It must not fill that author's replay
    /// entry: the author's genuine statement still passes afterwards.
    #[test]
    fn forged_statement_does_not_block_the_genuine_statement_1877() {
        use crate::gossip::pubsub::test_support::{signed_inner_v2, signing_context};
        let statement = statement_1867();
        let authority = signing_context();
        let genuine = signed_inner_v2(
            &authority,
            crate::REVOCATION_TOPIC,
            &bytes::Bytes::from(statement.clone()),
        );
        let forged = forged_copy_1877(&genuine);
        let mut g = BroadcastGuard::default();
        let forged_verdict = classify_broadcast_wire(
            &mut g,
            crate::REVOCATION_TOPIC,
            &forged,
            Some(&statement),
            NOW,
        );
        let tables_empty = g.seen_inner.is_empty() && g.rate.last_forward.is_empty();
        assert_eq!(
            classify_broadcast_wire(
                &mut g,
                crate::REVOCATION_TOPIC,
                &genuine,
                Some(&statement),
                NOW + 1
            ),
            Verdict::Forward,
            "the genuine statement passes after the forgery"
        );
        assert!(tables_empty, "no replay or rate entry from a forgery");
        assert_eq!(
            forged_verdict,
            Verdict::Drop,
            "a forged envelope is not forwarded or delivered"
        );
        // The genuine statement is still a replay on its second arrival, and
        // a later forgery does not change that.
        assert_eq!(
            classify_broadcast_wire(
                &mut g,
                crate::REVOCATION_TOPIC,
                &genuine,
                Some(&statement),
                NOW + 2
            ),
            Verdict::Drop
        );
        assert_eq!(
            classify_broadcast_wire(
                &mut g,
                crate::REVOCATION_TOPIC,
                &forged,
                Some(&statement),
                NOW + 3
            ),
            Verdict::Drop
        );
    }

    /// A forged envelope with other bytes must not use the forward window
    /// of the author it names: the statement of that author would become
    /// `DeliverOnly` and stop at this relay. It must not fill the
    /// network-wide replay key of a record set either.
    #[test]
    fn forged_payload_does_not_rate_limit_or_dedupe_the_named_author_1877() {
        use crate::gossip::pubsub::test_support::{signed_inner_v2, signing_context};
        let statement = statement_1867();
        let authority = signing_context();
        let set = bytes::Bytes::from_static(b"record set");
        let genuine_set = signed_inner_v2(&authority, crate::REVOCATION_TOPIC, &set);
        let forged_set = forged_copy_1877(&genuine_set);
        let mut g = BroadcastGuard::default();
        let forged_verdict = classify_broadcast_wire(
            &mut g,
            crate::REVOCATION_TOPIC,
            &forged_set,
            Some(&statement),
            NOW,
        );
        assert_eq!(
            classify_broadcast_wire(
                &mut g,
                crate::REVOCATION_TOPIC,
                &genuine_set,
                Some(&statement),
                NOW + 1
            ),
            Verdict::Forward,
            "the genuine record set is not a replay of the forgery"
        );
        assert_eq!(forged_verdict, Verdict::Drop);
        let mut g = BroadcastGuard::default();
        classify_broadcast_wire(
            &mut g,
            crate::REVOCATION_TOPIC,
            &forged_set,
            Some(&statement),
            NOW,
        );
        let genuine_statement = signed_inner_v2(
            &authority,
            crate::REVOCATION_TOPIC,
            &bytes::Bytes::from(statement.clone()),
        );
        assert_eq!(
            classify_broadcast_wire(
                &mut g,
                crate::REVOCATION_TOPIC,
                &genuine_statement,
                Some(&statement),
                NOW + 1
            ),
            Verdict::Forward,
            "the forgery did not use the forward window of the author"
        );
    }

    /// A statement that the authority signed for another topic (the
    /// heartbeat sends the same statement bytes on v2, v3 and v1) is not a
    /// statement on this topic. A peer can copy it here. It must not fill
    /// the replay entry that the genuine statement on this topic uses.
    #[test]
    fn statement_copied_from_another_topic_does_not_block_the_genuine_statement_1877() {
        use crate::gossip::pubsub::test_support::{signed_inner_v2, signing_context};
        let statement = statement_1867();
        let authority = signing_context();
        let inner = bytes::Bytes::from(statement.clone());
        let genuine = signed_inner_v2(&authority, crate::REVOCATION_TOPIC, &inner);
        let mut g = BroadcastGuard::default();
        let mut copied_verdicts = Vec::new();
        for other in [crate::REVOCATION_V2_TOPIC, crate::REVOCATION_V3_TOPIC] {
            let copied = signed_inner_v2(&authority, other, &inner);
            assert!(crate::gossip::pubsub::decode_v2(&copied).unwrap().verified);
            copied_verdicts.push(classify_broadcast_wire(
                &mut g,
                crate::REVOCATION_TOPIC,
                &copied,
                Some(&statement),
                NOW,
            ));
        }
        let tables_empty = g.seen_inner.is_empty() && g.rate.last_forward.is_empty();
        assert_eq!(
            classify_broadcast_wire(
                &mut g,
                crate::REVOCATION_TOPIC,
                &genuine,
                Some(&statement),
                NOW + 1
            ),
            Verdict::Forward,
            "the genuine v1 statement passes after the copies"
        );
        assert!(tables_empty, "no replay or rate entry from a copy");
        assert_eq!(copied_verdicts, [Verdict::Drop, Verdict::Drop]);
    }

    /// The fail-open contract is unchanged: bytes that are not a V2
    /// envelope keep the whole-payload replay key and forward once.
    #[test]
    fn undecodable_broadcast_payload_still_fails_open_1877() {
        let statement = statement_1867();
        let mut g = BroadcastGuard::default();
        let unknown = b"\xF7 future format".as_slice();
        assert_eq!(
            classify_broadcast_wire(
                &mut g,
                crate::REVOCATION_TOPIC,
                unknown,
                Some(&statement),
                NOW
            ),
            Verdict::Forward
        );
        assert_eq!(
            classify_broadcast_wire(
                &mut g,
                crate::REVOCATION_TOPIC,
                unknown,
                Some(&statement),
                NOW + 1
            ),
            Verdict::Drop
        );
    }

    /// A signed V3 machine announce for `machine`, wrapped in an inner V2
    /// envelope that `signer` signed for `topic` — the wire shape of
    /// `x0x.machine.announce.v3`.
    fn machine_v3_wire_1964(
        machine: &crate::identity::MachineKeypair,
        signer: &crate::gossip::pubsub::SigningContext,
        topic: &str,
        port: u16,
        announced_at: u64,
    ) -> Vec<u8> {
        let bare = bytes::Bytes::from(machine_v3_bare_1964(machine, port, announced_at, |_| {}));
        crate::gossip::pubsub::test_support::signed_inner_v2(signer, topic, &bare).to_vec()
    }

    /// The bare bincode bytes of a signed V3 machine announce. `v3_fields`
    /// sets the V3-only fields (KEM key, placement digests) before signing.
    pub(super) fn machine_v3_bare_1964(
        machine: &crate::identity::MachineKeypair,
        port: u16,
        announced_at: u64,
        v3_fields: impl FnOnce(&mut crate::MachineAnnouncementV3),
    ) -> Vec<u8> {
        use ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa;
        let mut base = crate::MachineAnnouncement {
            machine_id: machine.machine_id(),
            machine_public_key: machine.public_key().as_bytes().to_vec(),
            machine_signature: Vec::new(),
            addresses: vec![std::net::SocketAddr::from(([192, 0, 2, 1], port))],
            announced_at,
            nat_type: None,
            can_receive_direct: Some(true),
            is_relay: None,
            is_coordinator: None,
            reachable_via: vec![],
            relay_candidates: vec![],
        };
        let base_body = bincode::serialize(&base.to_unsigned()).unwrap();
        base.machine_signature = sign_with_ml_dsa(machine.secret_key(), &base_body)
            .unwrap()
            .as_bytes()
            .to_vec();
        let mut v3 = crate::MachineAnnouncementV3 {
            base,
            machine_kem_public_key: Vec::new(),
            placement_digests: Vec::new(),
            move_protocol: 1,
            machine_signature_v3: Vec::new(),
        };
        v3_fields(&mut v3);
        let v3_body = bincode::serialize(&v3.to_unsigned()).unwrap();
        v3.machine_signature_v3 = sign_with_ml_dsa(machine.secret_key(), &v3_body)
            .unwrap()
            .as_bytes()
            .to_vec();
        assert!(v3.verify().is_ok(), "fixture announce verifies");
        bincode::serialize(&v3).unwrap()
    }

    struct V3Fixture1964 {
        machine: crate::identity::MachineKeypair,
        signer: std::sync::Arc<crate::gossip::pubsub::SigningContext>,
    }

    impl V3Fixture1964 {
        fn new() -> Self {
            Self {
                machine: crate::identity::MachineKeypair::generate().unwrap(),
                signer: crate::gossip::pubsub::test_support::signing_context(),
            }
        }

        fn wire(&self, port: u16, announced_at: u64) -> Vec<u8> {
            machine_v3_wire_1964(
                &self.machine,
                &self.signer,
                crate::MACHINE_ANNOUNCE_V3_TOPIC,
                port,
                announced_at,
            )
        }
    }

    fn v3_verdict_1964(
        guard: &mut MachineAnnounceV3Guard,
        stats: &MachineAnnounceV3Stats,
        wire: &[u8],
        now: u64,
    ) -> Verdict {
        classify_machine_announce_v3_wire(guard, wire, now, stats)
    }

    /// A stale V3 announce (or one far in the future) is delivered locally
    /// but not forwarded, and it does not use the machine's forward slot.
    #[test]
    fn v3_stale_announce_is_delivered_not_forwarded_1964() {
        let m = V3Fixture1964::new();
        let mut g = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();
        let stale = m.wire(5483, NOW - STALE_ANNOUNCE_TTL_SECS - 1);
        let future = m.wire(5483, NOW + MAX_FUTURE_SKEW_SECS + 1);
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &stale, NOW),
            Verdict::DeliverOnly
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &future, NOW),
            Verdict::DeliverOnly
        );
        assert!(g.machines.is_empty(), "stale copies use no forward slot");
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(5483, NOW), NOW),
            Verdict::Forward,
            "a fresh announce after the stale copies forwards"
        );
        let snap = stats.snapshot();
        assert_eq!(snap.deliver_only_stale, 2);
        assert_eq!(snap.forwarded, 1);
    }

    /// A second announce with the same content inside the window is
    /// delivered but not forwarded; window expiry restores forwarding.
    #[test]
    fn v3_second_announce_in_window_is_not_forwarded_1964() {
        let m = V3Fixture1964::new();
        let mut g = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(5483, NOW), NOW),
            Verdict::Forward
        );
        for dt in [1, 30, 59] {
            assert_eq!(
                v3_verdict_1964(&mut g, &stats, &m.wire(5483, NOW + dt), NOW + dt),
                Verdict::DeliverOnly,
                "re-publish at +{dt}s must not be forwarded"
            );
        }
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(5483, NOW + 60), NOW + 60),
            Verdict::Forward,
            "window expiry restores forwarding"
        );
        let snap = stats.snapshot();
        assert_eq!(snap.forwarded, 2);
        assert_eq!(snap.deliver_only_rate_limited, 3);
    }

    /// One content change inside the window forwards (a real address
    /// change is not delayed); a second change in the same window does
    /// not, and neither does a repeat of the changed content.
    #[test]
    fn v3_one_content_change_forwards_second_does_not_1964() {
        let m = V3Fixture1964::new();
        let mut g = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(5483, NOW), NOW),
            Verdict::Forward
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(6000, NOW + 5), NOW + 5),
            Verdict::Forward,
            "the first content change of the window forwards"
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(6000, NOW + 6), NOW + 6),
            Verdict::DeliverOnly,
            "the changed content repeated is rate limited"
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(7000, NOW + 10), NOW + 10),
            Verdict::DeliverOnly,
            "a second change in the window is not forwarded"
        );
        // The change does not extend the window.
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(7000, NOW + 60), NOW + 60),
            Verdict::Forward
        );
        let snap = stats.snapshot();
        assert_eq!(snap.forwarded, 2);
        assert_eq!(snap.forwarded_content_change, 1);
        assert_eq!(snap.deliver_only_rate_limited, 2);
    }

    /// Different machines never rate-limit each other, even when one
    /// relaying agent wraps all of them.
    #[test]
    fn v3_machines_are_independent_1964() {
        let relay_signer = crate::gossip::pubsub::test_support::signing_context();
        let mut g = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();
        for i in 0..3u64 {
            let machine = crate::identity::MachineKeypair::generate().unwrap();
            let wire = machine_v3_wire_1964(
                &machine,
                &relay_signer,
                crate::MACHINE_ANNOUNCE_V3_TOPIC,
                5483,
                NOW,
            );
            assert_eq!(
                v3_verdict_1964(&mut g, &stats, &wire, NOW + i),
                Verdict::Forward
            );
        }
        assert_eq!(stats.snapshot().forwarded, 3);
    }

    /// An announce whose machine signature is wrong names a machine that
    /// did not sign it (the #1877 trap). It is dropped and does not use
    /// that machine's forward slot. A V3 announce signed for another topic
    /// is dropped too.
    #[test]
    fn v3_forged_announce_does_not_take_the_forward_slot_1964() {
        let m = V3Fixture1964::new();
        let attacker = crate::identity::MachineKeypair::generate().unwrap();
        // The victim's machine id and key, signed with another key.
        let genuine_bare = {
            let decoded = crate::gossip::pubsub::decode_v2(&m.wire(5483, NOW)).unwrap();
            decoded.payload.to_vec()
        };
        let mut forged: crate::MachineAnnouncementV3 = bincode::deserialize(&genuine_bare).unwrap();
        forged.base.addresses = vec![std::net::SocketAddr::from(([198, 51, 100, 9], 1))];
        let body = bincode::serialize(&forged.to_unsigned()).unwrap();
        forged.machine_signature_v3 =
            ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(attacker.secret_key(), &body)
                .unwrap()
                .as_bytes()
                .to_vec();
        assert!(forged.verify().is_err());
        let forged_wire = crate::gossip::pubsub::test_support::signed_inner_v2(
            &m.signer,
            crate::MACHINE_ANNOUNCE_V3_TOPIC,
            &bytes::Bytes::from(bincode::serialize(&forged).unwrap()),
        );
        let other_topic = machine_v3_wire_1964(
            &m.machine,
            &m.signer,
            crate::MACHINE_ANNOUNCE_TOPIC,
            5483,
            NOW,
        );
        let mut g = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &forged_wire, NOW),
            Verdict::Drop
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &other_topic, NOW),
            Verdict::Drop
        );
        assert!(g.machines.is_empty(), "no forward slot from a forgery");
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(5483, NOW + 1), NOW + 1),
            Verdict::Forward,
            "the genuine announce forwards after the forgeries"
        );
        assert_eq!(stats.snapshot().dropped_forged, 2);
    }

    /// Bytes that are not a V3 announce forward (fail open), so a future
    /// format is not censored by this relay.
    #[test]
    fn v3_undecodable_payload_fails_open_1964() {
        let signer = crate::gossip::pubsub::test_support::signing_context();
        let wire = crate::gossip::pubsub::test_support::signed_inner_v2(
            &signer,
            crate::MACHINE_ANNOUNCE_V3_TOPIC,
            &bytes::Bytes::from_static(b"\xF7 future format"),
        );
        let mut g = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();
        for dt in 0..3 {
            assert_eq!(
                v3_verdict_1964(&mut g, &stats, &wire, NOW + dt),
                Verdict::Forward
            );
        }
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, b"not an envelope", NOW),
            Verdict::Forward
        );
        assert_eq!(stats.snapshot().forwarded_undecodable, 4);
    }

    /// The v2 machine-announce policy is unchanged by #1964: a stale v2
    /// announce is still dropped (not delivered), a re-publish inside the
    /// window is deliver-only with no content-change exception, and a v3
    /// payload on the v2 classifier fails open as before.
    #[test]
    fn v2_machine_policy_unchanged_1964() {
        let mut rate = AuthorRate::default();
        assert_eq!(
            classify_announce(
                facts(4, NOW - STALE_ANNOUNCE_TTL_SECS - 1),
                &mut rate,
                NOW,
                || true
            ),
            Verdict::Drop
        );
        assert_eq!(
            classify_announce(facts(5, NOW), &mut rate, NOW, || true),
            Verdict::Forward
        );
        assert_eq!(
            classify_announce(facts(5, NOW + 1), &mut rate, NOW + 1, || true),
            Verdict::DeliverOnly
        );
        let m = V3Fixture1964::new();
        assert!(machine_announce_facts(&m.wire(5483, NOW)).is_none());
    }

    /// Review of #2101: a peer holding two older valid announces of a
    /// machine (still inside the 900 s stale window) replays them after
    /// the window of the current announce expired. Neither is newer than
    /// the last forwarded announce, so neither opens a window or takes the
    /// change slot, and the machine's next real announce forwards.
    #[test]
    fn v3_replayed_older_announces_do_not_take_slots_1964() {
        let m = V3Fixture1964::new();
        let mut g = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();
        let older_a = m.wire(1000, NOW - 200);
        let older_b = m.wire(2000, NOW - 100);
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(3000, NOW), NOW),
            Verdict::Forward
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &older_a, NOW + 61),
            Verdict::DeliverOnly,
            "an older replay does not open a new window"
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &older_b, NOW + 62),
            Verdict::DeliverOnly,
            "an older replay does not take the change slot"
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(4000, NOW + 63), NOW + 63),
            Verdict::Forward,
            "the real current announce forwards"
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(5000, NOW + 64), NOW + 64),
            Verdict::Forward,
            "and its change slot is still free"
        );
    }

    /// Machine clock stepped back: after a forwarded announce dated T, an
    /// announce dated T-100 is `NotNewer` (delivered, not forwarded); an
    /// announce dated T+1 in a later window forwards. The delay is
    /// bounded: a forwarded announce is at most 300 s
    /// (`MAX_FUTURE_SKEW_SECS`) ahead of the relay clock, so a machine
    /// whose clock was stepped back to the correct time is newer again
    /// after at most 300 s.
    #[test]
    fn v3_clock_stepped_back_is_not_newer_until_past_t_1964() {
        let m = V3Fixture1964::new();
        let mut g = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();
        let t = NOW;
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(5483, t), NOW),
            Verdict::Forward
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(5483, t - 100), NOW + 61),
            Verdict::DeliverOnly,
            "an announce dated T-100 is not newer"
        );
        assert_eq!(stats.snapshot().deliver_only_not_newer, 1);
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(5483, t + 1), NOW + 62),
            Verdict::Forward,
            "an announce dated T+1 in a later window forwards"
        );
    }

    /// An inner envelope on the right topic whose signature does not
    /// verify (`verified == false`) is dropped and uses no slot; the
    /// genuine announce forwards afterwards.
    #[test]
    fn v3_unverified_envelope_is_dropped_without_slot_1964() {
        let m = V3Fixture1964::new();
        let genuine = m.wire(5483, NOW);
        let unverified = forged_copy_1877(&genuine);
        let decoded = crate::gossip::pubsub::decode_v2(&unverified).unwrap();
        assert_eq!(decoded.topic, crate::MACHINE_ANNOUNCE_V3_TOPIC);
        let mut g = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &unverified, NOW),
            Verdict::Drop
        );
        assert!(g.machines.is_empty(), "no slot from an unverified envelope");
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &genuine, NOW + 1),
            Verdict::Forward
        );
        assert_eq!(stats.snapshot().dropped_forged, 1);
    }

    /// A content change in a V3-only field (KEM key, placement digests)
    /// is a content change too: it takes the one change slot.
    #[test]
    fn v3_change_in_v3_only_fields_is_a_content_change_1964() {
        let m = V3Fixture1964::new();
        let wrap = |bare: Vec<u8>| {
            crate::gossip::pubsub::test_support::signed_inner_v2(
                &m.signer,
                crate::MACHINE_ANNOUNCE_V3_TOPIC,
                &bytes::Bytes::from(bare),
            )
            .to_vec()
        };
        let kem_len = crate::groups::kem_envelope::KEM_VARIANT.public_key_size();
        let with_kem = wrap(machine_v3_bare_1964(&m.machine, 5483, NOW + 1, |v3| {
            v3.machine_kem_public_key = vec![7u8; kem_len];
        }));
        let with_digest = wrap(machine_v3_bare_1964(&m.machine, 5483, NOW + 2, |v3| {
            v3.machine_kem_public_key = vec![7u8; kem_len];
            v3.placement_digests = vec![(crate::identity::AgentId([1u8; 32]), [2u8; 32])];
        }));
        let mut g = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(5483, NOW), NOW),
            Verdict::Forward
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &with_kem, NOW + 1),
            Verdict::Forward,
            "a new KEM key is the one content change of the window"
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &with_digest, NOW + 2),
            Verdict::DeliverOnly,
            "a second change (placement digests) in the window is not forwarded"
        );
        let snap = stats.snapshot();
        assert_eq!(snap.forwarded_content_change, 1);
        assert_eq!(snap.deliver_only_rate_limited, 1);
        // In a fresh guard the digest change alone is also detected.
        let mut g = MachineAnnounceV3Guard::default();
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &with_kem, NOW + 1),
            Verdict::Forward
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &with_digest, NOW + 2),
            Verdict::Forward,
            "placement digests alone change the content"
        );
    }

    /// Honest out-of-order arrival: an older copy that arrives after a
    /// newer announce is delivered only and does not take the change slot.
    #[test]
    fn v3_older_copy_after_newer_does_not_take_change_slot_1964() {
        let m = V3Fixture1964::new();
        let mut g = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(2000, NOW), NOW),
            Verdict::Forward
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(1000, NOW - 5), NOW + 1),
            Verdict::DeliverOnly,
            "the older copy is not forwarded"
        );
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &m.wire(3000, NOW + 2), NOW + 2),
            Verdict::Forward,
            "a real change after it still uses the free change slot"
        );
    }

    /// Review of #2101: receivers decode with plain `bincode::deserialize`,
    /// which accepts trailing bytes. A genuine announce with a byte
    /// appended must be classified as the same announce, not forwarded as
    /// undecodable and not counted as a content change.
    #[test]
    fn v3_trailing_bytes_do_not_bypass_the_limit_1964() {
        let m = V3Fixture1964::new();
        let with_trailing = |port: u16, at: u64| {
            let wire = m.wire(port, at);
            let mut bare = crate::gossip::pubsub::decode_v2(&wire)
                .unwrap()
                .payload
                .to_vec();
            bare.push(0);
            assert!(bincode::deserialize::<crate::MachineAnnouncementV3>(&bare).is_ok());
            crate::gossip::pubsub::test_support::signed_inner_v2(
                &m.signer,
                crate::MACHINE_ANNOUNCE_V3_TOPIC,
                &bytes::Bytes::from(bare),
            )
            .to_vec()
        };
        let mut g = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();
        assert_eq!(
            v3_verdict_1964(&mut g, &stats, &with_trailing(5483, NOW), NOW),
            Verdict::Forward
        );
        for dt in [1, 2, 3] {
            assert_eq!(
                v3_verdict_1964(&mut g, &stats, &with_trailing(5483, NOW + dt), NOW + dt),
                Verdict::DeliverOnly,
                "a trailing byte is neither undecodable nor a content change"
            );
        }
        let snap = stats.snapshot();
        assert_eq!(snap.forwarded, 1);
        assert_eq!(snap.forwarded_undecodable, 0);
        assert_eq!(snap.forwarded_content_change, 0);
    }

    fn machine_key_1964(i: usize) -> [u8; 32] {
        let mut a = [0u8; 32];
        a[..8].copy_from_slice(&(i as u64).to_le_bytes());
        a[31] = 0xA5;
        a
    }

    /// Review of #2101: the machine table has a hard cap. With more live
    /// machines than the cap in one window, a new machine is forwarded
    /// without an entry (fail open, `table_full`), the table does not
    /// grow, and the expiry sweep runs at most once per second.
    #[test]
    fn v3_machine_table_has_a_hard_cap_1964() {
        let cap = super::MAX_TRACKED_V3_MACHINES;
        let mut g = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();
        for i in 0..cap {
            let outcome = g.classify(machine_key_1964(i), NOW, [0u8; 32], NOW, || true);
            assert_eq!(outcome, MachineV3Outcome::Forwarded);
        }
        assert_eq!(g.machines.len(), cap);
        for i in cap..cap + 100 {
            let outcome = g.classify(machine_key_1964(i), NOW + 1, [0u8; 32], NOW + 1, || true);
            stats.record(outcome);
            assert_eq!(
                outcome.verdict(),
                Verdict::Forward,
                "a full table fails open"
            );
        }
        assert_eq!(g.machines.len(), cap, "the table does not grow");
        assert_eq!(stats.snapshot().table_full, 100);
        assert_eq!(g.last_sweep, Some(NOW + 1), "one sweep in that second");
        // A known machine is still limited while the table is full.
        assert_eq!(
            g.classify(machine_key_1964(0), NOW + 2, [0u8; 32], NOW + 2, || true),
            MachineV3Outcome::RateLimited
        );
        // Entries are kept until a replay of their last announce is stale
        // (900 s), not only for the 60 s window.
        let after_window = NOW + 120;
        assert_eq!(
            g.classify(
                machine_key_1964(cap + 1),
                after_window,
                [0u8; 32],
                after_window,
                || true
            ),
            MachineV3Outcome::TableFull
        );
        // Once the stale window has passed, the sweep frees entries.
        let later = NOW + STALE_ANNOUNCE_TTL_SECS + 1;
        assert_eq!(
            g.classify(machine_key_1964(cap + 1), later, [0u8; 32], later, || true),
            MachineV3Outcome::Forwarded
        );
        assert!(g.machines.len() <= cap);
    }

    /// An entry outlives the 60 s window: a replay of an older announce
    /// that is still fresh finds the entry and gets `NotNewer`.
    #[test]
    fn v3_entry_outlives_the_window_for_replays_1964() {
        let mut g = MachineAnnounceV3Guard::default();
        let m = [7u8; 32];
        assert_eq!(
            g.classify(m, NOW, [1u8; 32], NOW, || true),
            MachineV3Outcome::Forwarded
        );
        let w = g.machines.get(&m).copied().unwrap();
        assert!(!w.expired(NOW + 61));
        assert!(!w.expired(NOW + STALE_ANNOUNCE_TTL_SECS));
        assert!(w.expired(NOW + STALE_ANNOUNCE_TTL_SECS + 1));
        assert_eq!(
            g.classify(m, NOW - 1, [2u8; 32], NOW + 800, || true),
            MachineV3Outcome::NotNewer
        );
    }

    /// The author table stays bounded under an author-minting adversary.
    #[test]
    fn author_table_is_bounded() {
        let mut rate = AuthorRate::default();
        for i in 0..(super::MAX_TRACKED_AUTHORS + 100) {
            let mut a = [0u8; 32];
            a[..8].copy_from_slice(&(i as u64).to_le_bytes());
            // Old entries: all at NOW - 120 (outside window) so eviction fires.
            rate.allow(a, NOW - 120, PER_AUTHOR_FORWARD_WINDOW);
        }
        // Trigger eviction with a fresh insert.
        rate.allow([0xFF; 32], NOW, PER_AUTHOR_FORWARD_WINDOW);
        assert!(rate.last_forward.len() <= super::MAX_TRACKED_AUTHORS);
    }

    /// End-to-end facts extraction: a real V3 payload yields its signed
    /// author + timestamp, and truncated bytes yield None (fail-open path).
    #[test]
    fn facts_extraction_from_real_v3() {
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        let v2 = crate::IdentityAnnouncement {
            self_name: None,
            agent_id: agent.agent_id(),
            machine_id: machine.machine_id(),
            user_id: None,
            agent_certificate: None,
            machine_public_key: machine.public_key().as_bytes().to_vec(),
            machine_signature: Vec::new(),
            addresses: vec![],
            announced_at: NOW,
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: vec![],
            relay_candidates: vec![],
            agent_public_key: agent.public_key().as_bytes().to_vec(),
        };
        let v3 =
            crate::announce_v3::IdentityAnnouncementV3::build_from_v2(&v2, machine.secret_key(), 0)
                .unwrap();
        let bytes = crate::announce_v3::serialize_v3(&v3).unwrap();
        let f = identity_announce_facts(&bytes).expect("decodes");
        assert_eq!(f.author, agent.agent_id().0);
        assert_eq!(f.announced_at, NOW);
        assert!(identity_announce_facts(&bytes[..10]).is_none());
    }

    #[test]
    fn v4_machine_announce_shares_v3_dedup_window_and_drops_forged_without_taking_slot() {
        let fx = V3Fixture1964::new();
        let mut guard = MachineAnnounceV3Guard::default();
        let stats = MachineAnnounceV3Stats::default();

        let mut v4 = crate::MachineAnnouncementV4 {
            machine_id: fx.machine.machine_id(),
            machine_public_key: Vec::new(),
            addresses: vec![std::net::SocketAddr::from(([192, 0, 2, 1], 4433))],
            announced_at: NOW,
            nat_type: None,
            can_receive_direct: Some(true),
            is_relay: None,
            is_coordinator: None,
            reachable_via: vec![],
            relay_candidates: vec![],
            machine_kem_public_key: Vec::new(),
            placement_digests: Vec::new(),
            move_protocol: 1,
            machine_signature: Vec::new(),
        };
        v4.sign(&fx.machine).expect("sign v4");

        let mut forged = v4.clone();
        forged.machine_signature[0] ^= 0xFF;
        let forged_wire = crate::gossip::pubsub::test_support::signed_inner_v2(
            &fx.signer,
            crate::MACHINE_ANNOUNCE_V3_TOPIC,
            &bytes::Bytes::from(forged.encode_v4().expect("encode forged")),
        )
        .to_vec();
        assert_eq!(
            v3_verdict_1964(&mut guard, &stats, &forged_wire, NOW),
            Verdict::Drop
        );

        let v4_wire = crate::gossip::pubsub::test_support::signed_inner_v2(
            &fx.signer,
            crate::MACHINE_ANNOUNCE_V3_TOPIC,
            &bytes::Bytes::from(v4.encode_v4().expect("encode v4")),
        )
        .to_vec();
        assert_eq!(
            v3_verdict_1964(&mut guard, &stats, &v4_wire, NOW),
            Verdict::Forward
        );

        let v3_same_state = fx.wire(4433, NOW + 5);
        assert_eq!(
            v3_verdict_1964(&mut guard, &stats, &v3_same_state, NOW + 5),
            Verdict::DeliverOnly
        );

        let mut future = v4.encode_v4().expect("encode v4");
        future[crate::MACHINE_ANNOUNCEMENT_V4_PREFIX.len()] = 9;
        assert!(matches!(
            crate::wire_compat::decode_machine_announcement_v4_wire(&future),
            Err(crate::wire_compat::WireDecodeError::UnknownVariant { .. })
        ));
    }

    #[derive(Default)]
    struct RecordingValidatorRegistry {
        installed: std::sync::Mutex<std::collections::HashSet<saorsa_gossip_types::TopicId>>,
    }

    impl crate::gossip::relay_fanout::ValidatorRegistry for RecordingValidatorRegistry {
        fn install_topic_validator(
            &self,
            topic: saorsa_gossip_types::TopicId,
            _validator: saorsa_gossip_pubsub::TopicValidator,
        ) {
            self.installed.lock().unwrap().insert(topic);
        }

        fn clear_topic_validator(&self, topic: saorsa_gossip_types::TopicId) {
            self.installed.lock().unwrap().remove(&topic);
        }
    }

    #[test]
    fn revocation_v2_guard_row_is_registered_and_matches_v1_v3() {
        use crate::gossip::pubsub::test_support::{signed_inner_v2, signing_context};
        use saorsa_gossip_pubsub::ValidationAction;
        use saorsa_gossip_types::TopicId;

        let v1_id = TopicId::from_entity(crate::REVOCATION_TOPIC.as_bytes());
        let v2_id = TopicId::from_entity(crate::REVOCATION_V2_TOPIC.as_bytes());
        let v3_id = TopicId::from_entity(crate::REVOCATION_V3_TOPIC.as_bytes());
        let subscribed =
            std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashSet::from([
                v1_id, v2_id, v3_id,
            ])));
        let fanout = crate::gossip::relay_fanout::RelayFanout::new(subscribed);
        let registry = RecordingValidatorRegistry::default();
        register_announce_validators_with(&registry, &fanout);

        let installed = registry.installed.lock().unwrap();
        assert!(installed.contains(&v1_id), "v1 guard row must exist");
        assert!(installed.contains(&v2_id), "v2 guard row must exist");
        assert!(installed.contains(&v3_id), "v3 guard row must exist");
        drop(installed);

        let statement = bytes::Bytes::from(statement_1867());
        let untrusted = signing_context();
        let trusted = signing_context();

        for (topic_name, topic_id) in [
            (crate::REVOCATION_TOPIC, v1_id),
            (crate::REVOCATION_V2_TOPIC, v2_id),
            (crate::REVOCATION_V3_TOPIC, v3_id),
        ] {
            let untrusted_stmt = signed_inner_v2(&untrusted, topic_name, &statement);
            let trusted_stmt = signed_inner_v2(&trusted, topic_name, &statement);
            assert_eq!(
                fanout.verdict_for_test(&topic_id, &untrusted_stmt),
                ValidationAction::ForwardAndDeliver,
                "{topic_name}: first empty-set statement passes"
            );
            assert_eq!(
                fanout.verdict_for_test(&topic_id, &untrusted_stmt),
                ValidationAction::Drop,
                "{topic_name}: same author's repeat empty-set statement drops"
            );
            assert_eq!(
                fanout.verdict_for_test(&topic_id, &trusted_stmt),
                ValidationAction::ForwardAndDeliver,
                "{topic_name}: untrusted author's empty-set statement must not suppress trusted authority"
            );

            let distinct_a =
                signed_inner_v2(&trusted, topic_name, &bytes::Bytes::from_static(b"set-a"));
            let distinct_b =
                signed_inner_v2(&trusted, topic_name, &bytes::Bytes::from_static(b"set-b"));
            assert_eq!(
                fanout.verdict_for_test(&topic_id, &distinct_a),
                ValidationAction::DeliverOnly,
                "{topic_name}: second payload from same author inside window is DeliverOnly"
            );
            assert_eq!(
                fanout.verdict_for_test(&topic_id, &distinct_a),
                ValidationAction::Drop,
                "{topic_name}: identical inner payload replay drops"
            );
            assert_eq!(
                fanout.verdict_for_test(&topic_id, &distinct_b),
                ValidationAction::DeliverOnly,
                "{topic_name}: further distinct payload inside window stays DeliverOnly"
            );
        }
    }

    #[test]
    fn revocation_v2_forged_and_cross_topic_statements_drop_1877() {
        use crate::gossip::pubsub::test_support::{signed_inner_v2, signing_context};
        use saorsa_gossip_pubsub::ValidationAction;
        use saorsa_gossip_types::TopicId;

        let v2_id = TopicId::from_entity(crate::REVOCATION_V2_TOPIC.as_bytes());
        let subscribed =
            std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashSet::from([
                v2_id,
            ])));
        let fanout = crate::gossip::relay_fanout::RelayFanout::new(subscribed);
        let registry = RecordingValidatorRegistry::default();
        register_announce_validators_with(&registry, &fanout);

        let statement = bytes::Bytes::from(statement_1867());
        let authority = signing_context();
        let genuine_v2 = signed_inner_v2(&authority, crate::REVOCATION_V2_TOPIC, &statement);
        let forged_v2 = forged_copy_1877(&genuine_v2);

        assert_eq!(
            fanout.verdict_for_test(&v2_id, &forged_v2),
            ValidationAction::Drop,
            "forged v2 statement must Drop"
        );
        for other_topic in [crate::REVOCATION_TOPIC, crate::REVOCATION_V3_TOPIC] {
            let copied = signed_inner_v2(&authority, other_topic, &statement);
            assert_eq!(
                fanout.verdict_for_test(&v2_id, &copied),
                ValidationAction::Drop,
                "statement signed for {other_topic} must Drop on v2"
            );
        }
        assert_eq!(
            fanout.verdict_for_test(&v2_id, &genuine_v2),
            ValidationAction::ForwardAndDeliver,
            "genuine v2 statement must still forward after forged and cross-topic drops"
        );
        assert_eq!(
            fanout.verdict_for_test(&v2_id, &genuine_v2),
            ValidationAction::Drop,
            "replay of genuine v2 statement must Drop"
        );
    }

    fn signed_identity_v2_fixture(
        agent: &crate::identity::AgentKeypair,
        machine: &crate::identity::MachineKeypair,
        announced_at: u64,
        self_name: Option<&str>,
    ) -> crate::IdentityAnnouncement {
        use ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa;
        let mut ann = crate::IdentityAnnouncement {
            agent_id: agent.agent_id(),
            machine_id: machine.machine_id(),
            user_id: None,
            agent_certificate: None,
            machine_public_key: machine.public_key().as_bytes().to_vec(),
            machine_signature: Vec::new(),
            addresses: vec![std::net::SocketAddr::from(([192, 0, 2, 10], 5483))],
            announced_at,
            nat_type: None,
            can_receive_direct: Some(true),
            is_relay: None,
            is_coordinator: None,
            reachable_via: vec![],
            relay_candidates: vec![],
            agent_public_key: agent.public_key().as_bytes().to_vec(),
            self_name: self_name.map(str::to_owned),
        };
        let unsigned = bincode::serialize(&ann.to_unsigned()).unwrap();
        ann.machine_signature = sign_with_ml_dsa(machine.secret_key(), &unsigned)
            .unwrap()
            .as_bytes()
            .to_vec();
        assert!(ann.verify().is_ok());
        ann
    }

    fn signed_machine_v2_fixture(
        machine: &crate::identity::MachineKeypair,
        port: u16,
        announced_at: u64,
    ) -> crate::MachineAnnouncement {
        use ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa;
        let mut ann = crate::MachineAnnouncement {
            machine_id: machine.machine_id(),
            machine_public_key: machine.public_key().as_bytes().to_vec(),
            machine_signature: Vec::new(),
            addresses: vec![std::net::SocketAddr::from(([192, 0, 2, 20], port))],
            announced_at,
            nat_type: None,
            can_receive_direct: Some(true),
            is_relay: None,
            is_coordinator: None,
            reachable_via: vec![],
            relay_candidates: vec![],
        };
        let unsigned = bincode::serialize(&ann.to_unsigned()).unwrap();
        ann.machine_signature = sign_with_ml_dsa(machine.secret_key(), &unsigned)
            .unwrap()
            .as_bytes()
            .to_vec();
        assert!(ann.verify().is_ok());
        ann
    }

    #[test]
    fn classify_announce_u64_max_timestamps_do_not_overflow() {
        let mut rate = AuthorRate::default();
        assert_eq!(
            classify_announce(facts(1, u64::MAX), &mut rate, NOW, || {
                panic!("far-future u64::MAX must not run verify")
            }),
            Verdict::Drop
        );
        assert!(rate.last_forward.is_empty());

        let near_max = u64::MAX - 10;
        assert_eq!(
            classify_announce(facts(2, u64::MAX), &mut rate, near_max, || true),
            Verdict::Forward
        );
        assert_eq!(
            classify_announce(facts(3, u64::MAX), &mut rate, u64::MAX, || true),
            Verdict::Forward
        );
        assert_eq!(
            classify_announce(
                facts(4, u64::MAX - STALE_ANNOUNCE_TTL_SECS - 1),
                &mut rate,
                u64::MAX,
                || panic!("stale near u64::MAX must not run verify")
            ),
            Verdict::Drop
        );
    }

    #[test]
    fn classify_announce_verifies_lazily_only_when_slot_would_be_granted() {
        let mut rate = AuthorRate::default();
        assert_eq!(
            classify_announce(None, &mut rate, NOW, || {
                panic!("undecodable payload must not run verify")
            }),
            Verdict::Forward
        );
        assert_eq!(
            classify_announce(
                facts(1, NOW - STALE_ANNOUNCE_TTL_SECS - 1),
                &mut rate,
                NOW,
                || panic!("stale payload must not run verify")
            ),
            Verdict::Drop
        );
        assert_eq!(
            classify_announce(
                facts(1, NOW + MAX_FUTURE_SKEW_SECS + 1),
                &mut rate,
                NOW,
                || panic!("far-future payload must not run verify")
            ),
            Verdict::Drop
        );

        assert_eq!(
            classify_announce(facts(1, NOW), &mut rate, NOW, || false),
            Verdict::Drop
        );
        assert!(
            rate.would_allow([1u8; 32], NOW, PER_AUTHOR_FORWARD_WINDOW),
            "failed verification must not record the author's forward slot"
        );

        assert_eq!(
            classify_announce(facts(1, NOW), &mut rate, NOW, || true),
            Verdict::Forward
        );
        assert!(!rate.would_allow([1u8; 32], NOW + 1, PER_AUTHOR_FORWARD_WINDOW));

        assert_eq!(
            classify_announce(facts(1, NOW + 1), &mut rate, NOW + 1, || {
                panic!("rate-limited payload must return DeliverOnly without verify")
            }),
            Verdict::DeliverOnly
        );
    }

    /// Pre-`X0A2` legacy wire shape: bare bincode with no magic prefix.
    fn legacy_identity_bytes(ann: &crate::IdentityAnnouncement) -> Vec<u8> {
        use bincode::Options;
        let legacy = crate::IdentityAnnouncementLegacy {
            agent_id: ann.agent_id,
            machine_id: ann.machine_id,
            user_id: ann.user_id,
            agent_certificate: ann.agent_certificate.clone(),
            machine_public_key: ann.machine_public_key.clone(),
            machine_signature: ann.machine_signature.clone(),
            addresses: ann.addresses.clone(),
            announced_at: ann.announced_at,
            nat_type: ann.nat_type.clone(),
            can_receive_direct: ann.can_receive_direct,
            is_relay: ann.is_relay,
            is_coordinator: ann.is_coordinator,
            reachable_via: ann.reachable_via.clone(),
            relay_candidates: ann.relay_candidates.clone(),
        };
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize(&legacy)
            .unwrap()
    }

    /// Every wire kind of one identity announce that names `agent` and is
    /// correctly signed by `machine`.
    fn self_consistent_identity_bodies(
        agent: &crate::identity::AgentKeypair,
        machine: &crate::identity::MachineKeypair,
        announced_at: u64,
    ) -> [(&'static str, bytes::Bytes); 4] {
        use crate::announce_v3::{serialize_v3, serialize_v3_1, IdentityAnnouncementV3};

        let v2 = signed_identity_v2_fixture(agent, machine, announced_at, Some("alice"));
        let mut v3 = IdentityAnnouncementV3::build_from_v2(&v2, machine.secret_key(), 0).unwrap();
        let x0a3 = serialize_v3(&v3).unwrap();
        v3.sign_v3_1(machine.secret_key()).unwrap();
        let bodies = [
            ("legacy", legacy_identity_bytes(&v2)),
            ("X0A2", crate::serialize_identity_announcement(&v2).unwrap()),
            ("X0A3", x0a3),
            ("X0A4", serialize_v3_1(&v3).unwrap()),
        ];
        bodies.map(|(kind, body)| {
            let decoded = decode_identity_announce_bare(&body).unwrap();
            assert!(decoded.verify(), "{kind} must pass its own signature check");
            assert_eq!(decoded.facts().author, agent.agent_id().0);
            (kind, body.into())
        })
    }

    fn assert_bare_identity_never_forwards(bodies: &[&[u8]]) {
        let mut rate = AuthorRate::default();
        for body in bodies {
            assert_eq!(
                classify_identity_announce(body, &mut rate, NOW),
                Verdict::DeliverOnly
            );
        }
        assert!(rate.last_forward.is_empty());
    }

    /// The attacker signs with their own machine key an announce that names
    /// the victim agent. The announce verifies, so only the envelope sender
    /// tells it from a genuine one.
    #[test]
    fn self_consistent_forgery_never_touches_the_victims_slot() {
        let victim = agent_keypair_for_bare();
        let victim_machine = crate::identity::MachineKeypair::generate().unwrap();
        let attacker_machine = crate::identity::MachineKeypair::generate().unwrap();
        let victim_signer = crate::gossip::pubsub::SigningContext::from_keypair(&victim);
        let attacker_signer = crate::gossip::pubsub::test_support::signing_context();
        let topic = crate::IDENTITY_ANNOUNCE_TOPIC;

        let forged =
            self_consistent_identity_bodies(&victim, &attacker_machine, NOW + MAX_FUTURE_SKEW_SECS);
        let genuine = self_consistent_identity_bodies(&victim, &victim_machine, NOW);
        let next = self_consistent_identity_bodies(&victim, &victim_machine, NOW + 60);

        for (((kind, forged), (_, genuine)), (_, next)) in forged.into_iter().zip(genuine).zip(next)
        {
            let shapes = [
                ("bare", forged.clone()),
                ("V2 envelope", SEALS[0](&attacker_signer, topic, &forged)),
                ("V3 envelope", SEALS[1](&attacker_signer, topic, &forged)),
            ];
            for (shape, forged) in shapes {
                for seal in SEALS {
                    let mut rate = AuthorRate::default();
                    let mut classify =
                        |wire: &[u8], now| classify_identity_announce(wire, &mut rate, now);
                    let label = format!("{kind}, forgery in {shape}");
                    assert_eq!(classify(&forged, NOW), Verdict::DeliverOnly, "{label}");
                    assert_eq!(
                        classify(&seal(&victim_signer, topic, &genuine), NOW),
                        Verdict::Forward,
                        "{label}: genuine beat after the forgery"
                    );
                    assert_eq!(classify(&forged, NOW + 60), Verdict::DeliverOnly, "{label}");
                    assert_eq!(
                        classify(&seal(&victim_signer, topic, &next), NOW + 60),
                        Verdict::Forward,
                        "{label}: next genuine beat"
                    );
                    assert_eq!(rate.last_forward.len(), 1, "{label}");
                }

                let mut rate = AuthorRate::default();
                classify_identity_announce(&forged, &mut rate, NOW);
                assert!(rate.last_forward.is_empty(), "{kind}, forgery in {shape}");
            }
        }
    }

    /// A truncated V2 envelope is not a future format. A bare legacy announce
    /// whose agent id starts with the V2 envelope byte is not malformed, and
    /// the machine topic keeps its fail-open rule.
    #[test]
    fn malformed_v2_envelope_drops_on_the_identity_topic_only() {
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        let signer = crate::gossip::pubsub::SigningContext::from_keypair(&agent);
        let wire = SEALS[0](
            &signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &x0a3_bytes(&agent, &machine, &machine, NOW),
        );
        let mut rate = AuthorRate::default();
        for malformed in [&wire[..1], &wire[..60]] {
            assert_eq!(
                classify_identity_announce(malformed, &mut rate, NOW),
                Verdict::Drop
            );
            assert_eq!(
                classify_machine_announce(malformed, &mut rate, NOW),
                Verdict::Forward
            );
        }

        let mut ann = signed_identity_v2_fixture(&agent, &machine, NOW, None);
        ann.agent_id = crate::identity::AgentId([SIGNED_ENVELOPE_V2; 32]);
        // Read as an envelope, these bytes are a key length past the end.
        ann.machine_id = crate::identity::MachineId([0xFF; 32]);
        let legacy = legacy_identity_bytes(&ann);
        assert_eq!(legacy[0], SIGNED_ENVELOPE_V2);
        assert_eq!(
            classify_identity_announce(&legacy, &mut rate, NOW),
            Verdict::DeliverOnly
        );
        assert!(rate.last_forward.is_empty());
    }

    #[test]
    fn forged_x0a3_and_foreign_envelopes_never_take_the_victims_slot() {
        use crate::gossip::pubsub::test_support::{signed_inner_v2, signing_context};
        use crate::gossip::pubsub::SigningContext;

        let victim_agent = crate::identity::AgentKeypair::generate().unwrap();
        let victim_machine = crate::identity::MachineKeypair::generate().unwrap();
        let attacker_machine = crate::identity::MachineKeypair::generate().unwrap();
        let v2 = signed_identity_v2_fixture(&victim_agent, &victim_machine, NOW, None);
        let genuine_v3 = crate::announce_v3::IdentityAnnouncementV3::build_from_v2(
            &v2,
            victim_machine.secret_key(),
            0,
        )
        .unwrap();
        let genuine_bare = crate::announce_v3::serialize_v3(&genuine_v3).unwrap();

        let mut garbage_sig_v3 = genuine_v3.clone();
        garbage_sig_v3.machine_signature[0] ^= 0xFF;
        assert!(garbage_sig_v3.verify().is_err());
        let garbage_sig_bare = crate::announce_v3::serialize_v3(&garbage_sig_v3).unwrap();

        let wrong_key_v3 = crate::announce_v3::IdentityAnnouncementV3::build_from_v2(
            &v2,
            attacker_machine.secret_key(),
            0,
        )
        .unwrap();
        assert!(wrong_key_v3.verify().is_err());
        let wrong_key_bare = crate::announce_v3::serialize_v3(&wrong_key_v3).unwrap();

        assert_bare_identity_never_forwards(&[&garbage_sig_bare, &wrong_key_bare, &genuine_bare]);

        // V2-envelope-wrapped payloads: anything in a foreign envelope is
        // DeliverOnly without a slot; a bad inner signature in the agent's own
        // envelope drops; the agent's own genuine envelope forwards.
        let victim_signer = SigningContext::from_keypair(&victim_agent);
        let attacker_signer = signing_context();
        let courier_signer = signing_context();
        let forged_wire_a = signed_inner_v2(
            &attacker_signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(garbage_sig_bare),
        );
        let forged_wire_b = signed_inner_v2(
            &victim_signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(wrong_key_bare),
        );
        let genuine_foreign_wire = signed_inner_v2(
            &courier_signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(genuine_bare.clone()),
        );
        let genuine_own_wire = signed_inner_v2(
            &victim_signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(genuine_bare),
        );
        assert_ne!(
            crate::gossip::pubsub::decode_v2(&genuine_foreign_wire)
                .unwrap()
                .sender,
            Some(victim_agent.agent_id()),
            "courier envelope sender must differ from announced victim agent"
        );
        let unverified_outer = forged_copy_1877(&genuine_foreign_wire);

        let mut rate = AuthorRate::default();
        assert_eq!(
            classify_identity_announce(&forged_wire_a, &mut rate, NOW),
            Verdict::DeliverOnly
        );
        assert_eq!(
            classify_identity_announce(&forged_wire_b, &mut rate, NOW),
            Verdict::Drop
        );
        assert_eq!(
            classify_identity_announce(&unverified_outer, &mut rate, NOW),
            Verdict::Drop
        );
        assert_eq!(
            classify_identity_announce(&genuine_foreign_wire, &mut rate, NOW),
            Verdict::DeliverOnly
        );
        assert!(rate.last_forward.is_empty());
        assert_eq!(
            classify_identity_announce(&genuine_own_wire, &mut rate, NOW),
            Verdict::Forward
        );
    }

    #[test]
    fn forged_x0a4_and_foreign_envelopes_never_take_the_victims_slot() {
        use crate::gossip::pubsub::test_support::{signed_inner_v2, signing_context};
        use crate::gossip::pubsub::SigningContext;

        let victim_agent = crate::identity::AgentKeypair::generate().unwrap();
        let victim_machine = crate::identity::MachineKeypair::generate().unwrap();
        let attacker_machine = crate::identity::MachineKeypair::generate().unwrap();
        let v2 = signed_identity_v2_fixture(&victim_agent, &victim_machine, NOW, Some("alice"));
        let mut genuine_v31 = crate::announce_v3::IdentityAnnouncementV3::build_from_v2(
            &v2,
            victim_machine.secret_key(),
            0,
        )
        .unwrap();
        genuine_v31.sign_v3_1(victim_machine.secret_key()).unwrap();
        let genuine_bare = crate::announce_v3::serialize_v3_1(&genuine_v31).unwrap();
        assert!(crate::announce_v3::deserialize_v3(&genuine_bare)
            .unwrap()
            .verify()
            .is_ok());

        let mut garbage_sig_v31 = genuine_v31.clone();
        garbage_sig_v31.machine_signature[0] ^= 0xFF;
        let garbage_sig_bare = crate::announce_v3::serialize_v3_1(&garbage_sig_v31).unwrap();
        assert!(crate::announce_v3::deserialize_v3(&garbage_sig_bare)
            .unwrap()
            .verify()
            .is_err());

        let mut wrong_key_v31 = genuine_v31.clone();
        wrong_key_v31
            .sign_v3_1(attacker_machine.secret_key())
            .unwrap();
        let wrong_key_bare = crate::announce_v3::serialize_v3_1(&wrong_key_v31).unwrap();
        assert!(crate::announce_v3::deserialize_v3(&wrong_key_bare)
            .unwrap()
            .verify()
            .is_err());

        assert_bare_identity_never_forwards(&[&garbage_sig_bare, &wrong_key_bare, &genuine_bare]);

        // V2-envelope-wrapped X0A4 payloads.
        let victim_signer = SigningContext::from_keypair(&victim_agent);
        let courier_signer = signing_context();
        let forged_wire = signed_inner_v2(
            &victim_signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(wrong_key_bare),
        );
        let genuine_foreign_wire = signed_inner_v2(
            &courier_signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(genuine_bare.clone()),
        );
        let genuine_own_wire = signed_inner_v2(
            &victim_signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(genuine_bare),
        );
        assert_ne!(
            crate::gossip::pubsub::decode_v2(&genuine_foreign_wire)
                .unwrap()
                .sender,
            Some(victim_agent.agent_id())
        );

        let mut rate = AuthorRate::default();
        assert_eq!(
            classify_identity_announce(&forged_wire, &mut rate, NOW),
            Verdict::Drop
        );
        assert_eq!(
            classify_identity_announce(&genuine_foreign_wire, &mut rate, NOW),
            Verdict::DeliverOnly
        );
        assert!(rate.last_forward.is_empty());
        assert_eq!(
            classify_identity_announce(&genuine_own_wire, &mut rate, NOW),
            Verdict::Forward
        );
    }

    #[test]
    fn forged_identity_v2_and_legacy_drop_without_taking_slot() {
        use crate::gossip::pubsub::test_support::signed_inner_v2;
        use crate::gossip::pubsub::SigningContext;
        use ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa;

        let victim_agent = agent_keypair_for_bare();
        let victim_machine = crate::identity::MachineKeypair::generate().unwrap();
        let attacker_machine = crate::identity::MachineKeypair::generate().unwrap();
        let genuine_v2 = signed_identity_v2_fixture(&victim_agent, &victim_machine, NOW, None);
        let genuine_v2_bare = crate::serialize_identity_announcement(&genuine_v2).unwrap();

        let mut forged_v2 = genuine_v2.clone();
        let unsigned = bincode::serialize(&forged_v2.to_unsigned()).unwrap();
        forged_v2.machine_signature = sign_with_ml_dsa(attacker_machine.secret_key(), &unsigned)
            .unwrap()
            .as_bytes()
            .to_vec();
        assert!(forged_v2.verify().is_err());
        let forged_v2_bare = crate::serialize_identity_announcement(&forged_v2).unwrap();

        // X0A2, bare and in the agent's own envelope.
        assert_bare_identity_never_forwards(&[&forged_v2_bare, &genuine_v2_bare]);

        let victim_signer = SigningContext::from_keypair(&victim_agent);
        let forged_v2_wire = signed_inner_v2(
            &victim_signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(forged_v2_bare),
        );
        let genuine_v2_wire = signed_inner_v2(
            &victim_signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(genuine_v2_bare),
        );
        let mut rate = AuthorRate::default();
        assert_eq!(
            classify_identity_announce(&forged_v2_wire, &mut rate, NOW),
            Verdict::Drop
        );
        assert!(rate.last_forward.is_empty());
        assert_eq!(
            classify_identity_announce(&genuine_v2_wire, &mut rate, NOW),
            Verdict::Forward
        );

        // Pre-X0A2 legacy wire shape (bare bincode without X0A2 magic).
        let genuine_legacy_bare = legacy_identity_bytes(&genuine_v2);
        let forged_legacy_bare = legacy_identity_bytes(&forged_v2);

        assert_bare_identity_never_forwards(&[&forged_legacy_bare, &genuine_legacy_bare]);

        let forged_legacy_wire = signed_inner_v2(
            &victim_signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(forged_legacy_bare),
        );
        let genuine_legacy_wire = signed_inner_v2(
            &victim_signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(genuine_legacy_bare),
        );
        let mut rate = AuthorRate::default();
        assert_eq!(
            classify_identity_announce(&forged_legacy_wire, &mut rate, NOW),
            Verdict::Drop
        );
        assert!(rate.last_forward.is_empty());
        assert_eq!(
            classify_identity_announce(&genuine_legacy_wire, &mut rate, NOW),
            Verdict::Forward
        );
    }

    #[test]
    fn forged_machine_v2_drops_without_taking_slot() {
        use crate::gossip::pubsub::test_support::{signed_inner_v2, signing_context};
        use ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa;

        let victim_machine = machine_keypair_for_bare();
        let attacker_machine = crate::identity::MachineKeypair::generate().unwrap();
        let genuine = signed_machine_v2_fixture(&victim_machine, 5483, NOW);
        let genuine_bare = bincode::serialize(&genuine).unwrap();

        let mut garbage_sig = genuine.clone();
        garbage_sig.machine_signature[0] ^= 0xFF;
        assert!(garbage_sig.verify().is_err());
        let garbage_sig_bare = bincode::serialize(&garbage_sig).unwrap();

        let mut wrong_key = genuine.clone();
        let unsigned = bincode::serialize(&wrong_key.to_unsigned()).unwrap();
        wrong_key.machine_signature = sign_with_ml_dsa(attacker_machine.secret_key(), &unsigned)
            .unwrap()
            .as_bytes()
            .to_vec();
        assert!(wrong_key.verify().is_err());
        let wrong_key_bare = bincode::serialize(&wrong_key).unwrap();

        // Bare machine v2 payloads.
        let mut rate = AuthorRate::default();
        assert_eq!(
            classify_machine_announce(&garbage_sig_bare, &mut rate, NOW),
            Verdict::Drop
        );
        assert_eq!(
            classify_machine_announce(&wrong_key_bare, &mut rate, NOW),
            Verdict::Drop
        );
        assert!(rate.last_forward.is_empty());
        assert_eq!(
            classify_machine_announce(&genuine_bare, &mut rate, NOW),
            Verdict::Forward
        );

        // V2-envelope-wrapped machine v2 payloads (foreign envelope signer).
        let attacker_signer = signing_context();
        let courier_signer = signing_context();
        let forged_wire = signed_inner_v2(
            &attacker_signer,
            crate::MACHINE_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(wrong_key_bare),
        );
        let genuine_wire = signed_inner_v2(
            &courier_signer,
            crate::MACHINE_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(genuine_bare),
        );
        let unverified_outer = forged_copy_1877(&genuine_wire);

        let mut rate = AuthorRate::default();
        assert_eq!(
            classify_machine_announce(&forged_wire, &mut rate, NOW),
            Verdict::Drop
        );
        assert_eq!(
            classify_machine_announce(&unverified_outer, &mut rate, NOW),
            Verdict::Drop
        );
        assert!(rate.last_forward.is_empty());
        assert_eq!(
            classify_machine_announce(&genuine_wire, &mut rate, NOW),
            Verdict::Forward
        );
    }

    #[test]
    fn registered_identity_and_machine_v2_validators_drop_forgeries_without_taking_slot() {
        use crate::gossip::pubsub::test_support::{signed_inner_v2, signing_context};
        use crate::gossip::pubsub::SigningContext;
        use saorsa_gossip_pubsub::ValidationAction;
        use saorsa_gossip_types::TopicId;

        let id_topic = TopicId::from_entity(crate::IDENTITY_ANNOUNCE_TOPIC.as_bytes());
        let mach_topic = TopicId::from_entity(crate::MACHINE_ANNOUNCE_TOPIC.as_bytes());
        let subscribed =
            std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashSet::from([
                id_topic, mach_topic,
            ])));
        let fanout = crate::gossip::relay_fanout::RelayFanout::new(subscribed);
        let registry = RecordingValidatorRegistry::default();
        register_announce_validators_with(&registry, &fanout);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        let attacker_machine = crate::identity::MachineKeypair::generate().unwrap();
        let courier = signing_context();
        let own_signer = SigningContext::from_keypair(&agent);

        let v2 = signed_identity_v2_fixture(&agent, &machine, now, None);
        let genuine_v3 =
            crate::announce_v3::IdentityAnnouncementV3::build_from_v2(&v2, machine.secret_key(), 0)
                .unwrap();
        let forged_v3 = crate::announce_v3::IdentityAnnouncementV3::build_from_v2(
            &v2,
            attacker_machine.secret_key(),
            0,
        )
        .unwrap();
        let forged_id_wire = signed_inner_v2(
            &own_signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(crate::announce_v3::serialize_v3(&forged_v3).unwrap()),
        );
        let courier_id_wire = signed_inner_v2(
            &courier,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(crate::announce_v3::serialize_v3(&genuine_v3).unwrap()),
        );
        let genuine_id_wire = signed_inner_v2(
            &own_signer,
            crate::IDENTITY_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(crate::announce_v3::serialize_v3(&genuine_v3).unwrap()),
        );
        let self_consistent_bare =
            x0a3_bytes(&agent, &attacker_machine, &attacker_machine, now + 200);
        assert_eq!(
            fanout.verdict_for_test(&id_topic, &self_consistent_bare),
            ValidationAction::DeliverOnly
        );
        assert_eq!(
            fanout.verdict_for_test(&id_topic, &forged_id_wire),
            ValidationAction::Drop
        );
        assert_eq!(
            fanout.verdict_for_test(&id_topic, &courier_id_wire),
            ValidationAction::DeliverOnly
        );
        assert_eq!(
            fanout.verdict_for_test(&id_topic, &genuine_id_wire),
            ValidationAction::ForwardAndDeliver
        );

        let genuine_mach = signed_machine_v2_fixture(&machine, 5483, now);
        let mut forged_mach = genuine_mach.clone();
        forged_mach.machine_signature[0] ^= 0xFF;
        let forged_mach_wire = signed_inner_v2(
            &courier,
            crate::MACHINE_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(bincode::serialize(&forged_mach).unwrap()),
        );
        let genuine_mach_wire = signed_inner_v2(
            &courier,
            crate::MACHINE_ANNOUNCE_TOPIC,
            &bytes::Bytes::from(bincode::serialize(&genuine_mach).unwrap()),
        );
        assert_eq!(
            fanout.verdict_for_test(&mach_topic, &forged_mach_wire),
            ValidationAction::Drop
        );
        assert_eq!(
            fanout.verdict_for_test(&mach_topic, &genuine_mach_wire),
            ValidationAction::ForwardAndDeliver
        );
    }

    /// One agent's `X0A3` and `X0A4` beats of the same second, each in the
    /// agent's own envelope. The forged beats name the agent but are signed by
    /// another machine key.
    struct DualPublish {
        x0a3: bytes::Bytes,
        x0a4: bytes::Bytes,
        forged_x0a3: bytes::Bytes,
        forged_x0a4: bytes::Bytes,
    }

    fn dual_publish_fixture() -> DualPublish {
        use crate::announce_v3::{serialize_v3, serialize_v3_1, IdentityAnnouncementV3};

        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        let attacker = crate::identity::MachineKeypair::generate().unwrap();
        let signer = crate::gossip::pubsub::SigningContext::from_keypair(&agent);
        let v2 = signed_identity_v2_fixture(&agent, &machine, NOW, Some("named-node"));
        let beats = |key: &crate::identity::MachineKeypair| {
            let mut v3 = IdentityAnnouncementV3::build_from_v2(&v2, key.secret_key(), 0).unwrap();
            let x0a3 = serialize_v3(&v3).unwrap();
            v3.sign_v3_1(key.secret_key()).unwrap();
            let x0a4 = serialize_v3_1(&v3).unwrap();
            [x0a3, x0a4].map(|bare| {
                crate::gossip::pubsub::test_support::signed_inner_v2(
                    &signer,
                    crate::IDENTITY_ANNOUNCE_TOPIC,
                    &bytes::Bytes::from(bare),
                )
            })
        };
        let [x0a3, x0a4] = beats(&machine);
        let [forged_x0a3, forged_x0a4] = beats(&attacker);
        DualPublish {
            x0a3,
            x0a4,
            forged_x0a3,
            forged_x0a4,
        }
    }

    /// Named installs publish `X0A3` and `X0A4` back-to-back with the same
    /// `agent_id` and `announced_at`. Both must spread, in either arrival
    /// order, while a replay of either kind stays limited until it is stale.
    #[test]
    fn named_dual_publish_x0a3_and_x0a4_both_forward_in_both_orders() {
        let beats = dual_publish_fixture();
        for order in [[&beats.x0a3, &beats.x0a4], [&beats.x0a4, &beats.x0a3]] {
            let mut rate = AuthorRate::default();
            for wire in order {
                assert_eq!(
                    classify_identity_announce(wire, &mut rate, NOW),
                    Verdict::Forward
                );
            }
            for dt in [0, 1, 61, 899] {
                for wire in order {
                    assert_eq!(
                        classify_identity_announce(wire, &mut rate, NOW + dt),
                        Verdict::DeliverOnly,
                        "replay at +{dt}s"
                    );
                }
            }
            assert_eq!(rate.last_forward.len(), 2);
        }
    }

    /// A forged beat of either kind that names the victim takes no slot of
    /// its own kind or of the other kind, before or after the genuine beat.
    #[test]
    fn forged_beat_of_one_kind_does_not_affect_either_kinds_slot() {
        let beats = dual_publish_fixture();
        let x0a3 = (&beats.x0a3, &beats.forged_x0a3);
        let x0a4 = (&beats.x0a4, &beats.forged_x0a4);
        for ((first, forged_first), (second, forged_second)) in [(x0a3, x0a4), (x0a4, x0a3)] {
            let mut rate = AuthorRate::default();
            let mut classify = |wire: &[u8]| classify_identity_announce(wire, &mut rate, NOW);
            assert_eq!(classify(forged_first), Verdict::Drop);
            assert_eq!(classify(forged_second), Verdict::Drop);
            assert_eq!(classify(first), Verdict::Forward);
            assert_eq!(classify(forged_second), Verdict::Drop);
            assert_eq!(classify(first), Verdict::DeliverOnly);
            assert_eq!(classify(second), Verdict::Forward);
            assert_eq!(classify(second), Verdict::DeliverOnly);
            assert_eq!(rate.last_forward.len(), 2);
        }
    }

    #[test]
    fn identity_slot_keys_are_distinct_per_kind_and_agent() {
        use IdentityAnnounceKind::{X0a3, X0a4, V2};
        let keys: std::collections::HashSet<_> = [[1u8; 32], [2u8; 32]]
            .iter()
            .flat_map(|agent| [V2, X0a3, X0a4].map(|kind| identity_slot_key(agent, kind)))
            .collect();
        assert_eq!(keys.len(), 6);
    }

    /// The bare legacy identity and machine formats start with the author id.
    /// An id that starts with an envelope version byte would be read as an
    /// envelope, so tests of bare payloads must not draw one.
    fn agent_keypair_for_bare() -> crate::identity::AgentKeypair {
        loop {
            let kp = crate::identity::AgentKeypair::generate().unwrap();
            if !matches!(kp.agent_id().0[0], 0x02 | 0x03) {
                return kp;
            }
        }
    }

    fn machine_keypair_for_bare() -> crate::identity::MachineKeypair {
        loop {
            let kp = crate::identity::MachineKeypair::generate().unwrap();
            if !matches!(kp.machine_id().0[0], 0x02 | 0x03) {
                return kp;
            }
        }
    }

    /// Encoder for one inner envelope version.
    type Seal = fn(&crate::gossip::pubsub::SigningContext, &str, &bytes::Bytes) -> bytes::Bytes;

    const SEALS: [Seal; 2] = [
        crate::gossip::pubsub::test_support::signed_inner_v2,
        signed_inner_v3,
    ];

    fn signed_inner_v3(
        ctx: &crate::gossip::pubsub::SigningContext,
        topic: &str,
        payload: &bytes::Bytes,
    ) -> bytes::Bytes {
        let topic_len = u16::try_from(topic.len()).unwrap().to_be_bytes();
        let mut signed = b"x0x-msg-v3".to_vec();
        signed.extend_from_slice(ctx.agent_id.as_bytes());
        signed.extend_from_slice(&topic_len);
        signed.extend_from_slice(topic.as_bytes());
        signed.extend_from_slice(payload);
        let signature = ctx.sign(&signed).unwrap();

        let mut wire = vec![SIGNED_ENVELOPE_V3];
        wire.extend_from_slice(ctx.agent_id.as_bytes());
        for field in [&ctx.public_key_bytes, &signature] {
            wire.extend_from_slice(&u16::try_from(field.len()).unwrap().to_be_bytes());
            wire.extend_from_slice(field);
        }
        wire.extend_from_slice(&topic_len);
        wire.extend_from_slice(topic.as_bytes());
        wire.extend_from_slice(payload);
        let decoded = crate::gossip::pubsub::decode_signed_kv_v3(&wire).unwrap();
        assert!(decoded.verified);
        assert_eq!(decoded.topic, topic);
        wire.into()
    }

    /// `wire` with its last payload byte changed, so the envelope signature
    /// no longer verifies.
    fn unverified_copy(wire: &[u8]) -> Vec<u8> {
        let mut copy = wire.to_vec();
        *copy.last_mut().unwrap() ^= 0x01;
        copy
    }

    fn x0a3_bytes(
        agent: &crate::identity::AgentKeypair,
        machine: &crate::identity::MachineKeypair,
        signer: &crate::identity::MachineKeypair,
        announced_at: u64,
    ) -> bytes::Bytes {
        let v2 = signed_identity_v2_fixture(agent, machine, announced_at, None);
        let v3 =
            crate::announce_v3::IdentityAnnouncementV3::build_from_v2(&v2, signer.secret_key(), 0)
                .unwrap();
        crate::announce_v3::serialize_v3(&v3).unwrap().into()
    }

    fn machine_v2_bytes(
        machine: &crate::identity::MachineKeypair,
        announced_at: u64,
    ) -> bytes::Bytes {
        let ann = signed_machine_v2_fixture(machine, 5483, announced_at);
        bincode::serialize(&ann).unwrap().into()
    }

    /// Both signed envelope versions get the same verdicts on the identity
    /// topic. An unverified or truncated V3 envelope drops; it must not reach
    /// the fail-open path for unknown formats.
    #[test]
    fn identity_v3_envelope_classifies_like_v2() {
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        let attacker_machine = crate::identity::MachineKeypair::generate().unwrap();
        let signer = crate::gossip::pubsub::SigningContext::from_keypair(&agent);
        let topic = crate::IDENTITY_ANNOUNCE_TOPIC;
        for seal in SEALS {
            let genuine = seal(&signer, topic, &x0a3_bytes(&agent, &machine, &machine, NOW));
            let forged = seal(
                &signer,
                topic,
                &x0a3_bytes(&agent, &machine, &attacker_machine, NOW),
            );
            let unknown = seal(&signer, topic, &bytes::Bytes::from_static(b"X0A9 future"));

            let mut rate = AuthorRate::default();
            for dropped in [unverified_copy(&genuine), forged.to_vec()] {
                assert_eq!(
                    classify_identity_announce(&dropped, &mut rate, NOW),
                    Verdict::Drop
                );
            }
            assert_eq!(
                classify_identity_announce(&unknown, &mut rate, NOW),
                Verdict::Forward
            );
            assert!(rate.last_forward.is_empty());
            assert_eq!(
                classify_identity_announce(&genuine, &mut rate, NOW),
                Verdict::Forward
            );
        }
        let v3 = signed_inner_v3(&signer, topic, &x0a3_bytes(&agent, &machine, &machine, NOW));
        assert_eq!(
            classify_identity_announce(&v3[..60], &mut AuthorRate::default(), NOW),
            Verdict::Drop
        );
    }

    #[test]
    fn machine_v3_envelope_classifies_like_v2() {
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        let signer = crate::gossip::pubsub::test_support::signing_context();
        let topic = crate::MACHINE_ANNOUNCE_TOPIC;
        let mut forged_ann = signed_machine_v2_fixture(&machine, 5483, NOW);
        forged_ann.machine_signature[0] ^= 0xFF;
        let forged_bytes = bytes::Bytes::from(bincode::serialize(&forged_ann).unwrap());
        for seal in SEALS {
            let genuine = seal(&signer, topic, &machine_v2_bytes(&machine, NOW));
            let forged = seal(&signer, topic, &forged_bytes);
            let unknown = seal(&signer, topic, &bytes::Bytes::from_static(b"X0A9 future"));

            let mut rate = AuthorRate::default();
            for dropped in [unverified_copy(&genuine), forged.to_vec()] {
                assert_eq!(
                    classify_machine_announce(&dropped, &mut rate, NOW),
                    Verdict::Drop
                );
            }
            assert_eq!(
                classify_machine_announce(&unknown, &mut rate, NOW),
                Verdict::Forward
            );
            assert!(rate.last_forward.is_empty());
            assert_eq!(
                classify_machine_announce(&genuine, &mut rate, NOW),
                Verdict::Forward
            );
        }
        let v3 = signed_inner_v3(&signer, topic, &machine_v2_bytes(&machine, NOW));
        assert_eq!(
            classify_machine_announce(&v3[..60], &mut AuthorRate::default(), NOW),
            Verdict::Drop
        );
    }

    /// A genuine envelope copied from another topic drops, even when its
    /// inner format is unknown.
    #[test]
    fn wrong_topic_envelope_drops_on_both_topics() {
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        let signer = crate::gossip::pubsub::SigningContext::from_keypair(&agent);
        let identity = x0a3_bytes(&agent, &machine, &machine, NOW);
        let machine_ann = machine_v2_bytes(&machine, NOW);
        let unknown = bytes::Bytes::from_static(b"X0A9 future");
        let mut rate = AuthorRate::default();
        for seal in SEALS {
            for body in [&identity, &unknown] {
                assert_eq!(
                    classify_identity_announce(
                        &seal(&signer, crate::MACHINE_ANNOUNCE_TOPIC, body),
                        &mut rate,
                        NOW
                    ),
                    Verdict::Drop
                );
            }
            for body in [&machine_ann, &unknown] {
                assert_eq!(
                    classify_machine_announce(
                        &seal(&signer, crate::IDENTITY_ANNOUNCE_TOPIC, body),
                        &mut rate,
                        NOW
                    ),
                    Verdict::Drop
                );
            }
        }
        assert!(rate.last_forward.is_empty());
    }

    /// The original storm: another agent re-publishes a stale genuine
    /// announce in its own valid envelope. The stale rule must run before the
    /// sender rule, or the identity copy would be delivered.
    #[test]
    fn stale_third_party_republish_drops_on_both_topics() {
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        let courier = crate::gossip::pubsub::test_support::signing_context();
        let mut rate = AuthorRate::default();
        for announced_at in [
            NOW - STALE_ANNOUNCE_TTL_SECS - 1,
            NOW + MAX_FUTURE_SKEW_SECS + 1,
        ] {
            let bare = x0a3_bytes(&agent, &machine, &machine, announced_at);
            assert_eq!(
                classify_identity_announce(&bare, &mut rate, NOW),
                Verdict::Drop
            );
            for seal in SEALS {
                let identity = seal(&courier, crate::IDENTITY_ANNOUNCE_TOPIC, &bare);
                assert_eq!(
                    classify_identity_announce(&identity, &mut rate, NOW),
                    Verdict::Drop
                );
                let machine_ann = seal(
                    &courier,
                    crate::MACHINE_ANNOUNCE_TOPIC,
                    &machine_v2_bytes(&machine, announced_at),
                );
                assert_eq!(
                    classify_machine_announce(&machine_ann, &mut rate, NOW),
                    Verdict::Drop
                );
            }
        }
        assert!(rate.last_forward.is_empty());
    }

    #[test]
    fn fresh_third_party_identity_republish_does_not_charge_the_agent() {
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        let signer = crate::gossip::pubsub::SigningContext::from_keypair(&agent);
        let courier = crate::gossip::pubsub::test_support::signing_context();
        let topic = crate::IDENTITY_ANNOUNCE_TOPIC;
        let body = x0a3_bytes(&agent, &machine, &machine, NOW);
        for seal in SEALS {
            let mut rate = AuthorRate::default();
            assert_eq!(
                classify_identity_announce(&seal(&courier, topic, &body), &mut rate, NOW),
                Verdict::DeliverOnly
            );
            assert!(rate.last_forward.is_empty());
            assert_eq!(
                classify_identity_announce(&seal(&signer, topic, &body), &mut rate, NOW),
                Verdict::Forward
            );
        }
    }

    /// A captured genuine envelope replayed after the 60 s window, while still
    /// fresh, cannot open a new window ahead of the next heartbeat.
    #[test]
    fn replay_after_the_window_does_not_block_the_next_heartbeat() {
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        let signer = crate::gossip::pubsub::SigningContext::from_keypair(&agent);
        let seal = crate::gossip::pubsub::test_support::signed_inner_v2;
        type Classify = fn(&[u8], &mut AuthorRate, u64) -> Verdict;
        let identity = |at| {
            seal(
                &signer,
                crate::IDENTITY_ANNOUNCE_TOPIC,
                &x0a3_bytes(&agent, &machine, &machine, at),
            )
        };
        let machine_ann = |at| {
            seal(
                &signer,
                crate::MACHINE_ANNOUNCE_TOPIC,
                &machine_v2_bytes(&machine, at),
            )
        };
        let cases: [(Classify, bytes::Bytes, bytes::Bytes, bytes::Bytes); 2] = [
            (
                classify_identity_announce,
                identity(NOW - 30),
                identity(NOW),
                identity(NOW + 600),
            ),
            (
                classify_machine_announce,
                machine_ann(NOW - 30),
                machine_ann(NOW),
                machine_ann(NOW + 600),
            ),
        ];
        for (classify, older, first, next) in cases {
            let mut rate = AuthorRate::default();
            assert_eq!(classify(&first, &mut rate, NOW), Verdict::Forward);
            for dt in [61, 599] {
                for replay in [&older, &first] {
                    assert_eq!(
                        classify(replay, &mut rate, NOW + dt),
                        Verdict::DeliverOnly,
                        "replay at +{dt}s"
                    );
                }
            }
            assert_eq!(classify(&next, &mut rate, NOW + 600), Verdict::Forward);
            assert_eq!(
                classify(&first, &mut rate, NOW + STALE_ANNOUNCE_TTL_SECS),
                Verdict::DeliverOnly
            );
            assert_eq!(
                classify(&first, &mut rate, NOW + STALE_ANNOUNCE_TTL_SECS + 1),
                Verdict::Drop
            );
        }
    }

    /// Entries kept only as replay memory give way when the table is full,
    /// so they cannot make it grow past the cap.
    #[test]
    fn replay_memory_does_not_grow_the_author_table() {
        let author = |i: usize| {
            let mut a = [0u8; 32];
            a[..8].copy_from_slice(&(i as u64).to_le_bytes());
            a
        };
        let fill = |live: usize| {
            let mut rate = AuthorRate::default();
            for i in 0..MAX_TRACKED_AUTHORS {
                let announced_at = if i < live { NOW } else { NOW - 890 };
                rate.record_announce(author(i), announced_at, NOW, PER_AUTHOR_FORWARD_WINDOW);
            }
            rate.record_announce([0xFF; 32], NOW + 61, NOW + 61, PER_AUTHOR_FORWARD_WINDOW);
            rate
        };

        // Few live entries: only the stale ones go.
        let rate = fill(10);
        assert_eq!(rate.last_forward.len(), 11);
        assert!(!rate.is_newer(author(0), NOW));

        // Every entry is live replay memory: all of it goes.
        assert_eq!(fill(MAX_TRACKED_AUTHORS).last_forward.len(), 1);
    }

    fn sign_agent_self_revocation(revoked_at: u64) -> crate::revocation::RevocationRecord {
        let kp = crate::identity::AgentKeypair::generate().unwrap();
        crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(kp.agent_id()),
            kp.public_key(),
            kp.secret_key(),
            revoked_at,
            None,
        )
        .unwrap()
    }

    fn sign_machine_self_revocation(revoked_at: u64) -> crate::revocation::RevocationRecord {
        let kp = crate::identity::MachineKeypair::generate().unwrap();
        crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Machine(kp.machine_id()),
            kp.public_key(),
            kp.secret_key(),
            revoked_at,
            None,
        )
        .unwrap()
    }

    fn sign_binding_revocation(revoked_at: u64) -> crate::revocation::RevocationRecord {
        let owner = crate::identity::UserKeypair::generate().unwrap();
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::AgentMachineBinding(
                crate::revocation::AgentMachineBinding {
                    agent: agent.agent_id(),
                    machine: machine.machine_id(),
                    move_epoch: 1,
                },
            ),
            owner.public_key(),
            owner.secret_key(),
            revoked_at,
            None,
        )
        .unwrap()
    }

    fn sign_share_grant_revocation(
        revoked_at: u64,
        grant_expiry: u64,
    ) -> crate::revocation::RevocationRecord {
        let owner = crate::identity::UserKeypair::generate().unwrap();
        crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::ShareGrant(
                crate::revocation::ShareGrantRevocation {
                    grant_id: [0xA7; 32],
                    owner: owner.user_id(),
                    grant_expiry,
                },
            ),
            owner.public_key(),
            owner.secret_key(),
            revoked_at,
            None,
        )
        .unwrap()
    }

    fn wrap_revocation_batch(
        signer: &crate::gossip::pubsub::SigningContext,
        topic: &str,
        records: &[crate::revocation::RevocationRecord],
    ) -> bytes::Bytes {
        let inner = crate::revocation::encode_revocation_batch(records).unwrap();
        crate::gossip::pubsub::test_support::signed_inner_v2(
            signer,
            topic,
            &bytes::Bytes::from(inner),
        )
    }

    #[test]
    fn revocation_novel_records_propagate_globally_across_all_carriers() {
        use crate::gossip::pubsub::test_support::signing_context;

        let sender_a = signing_context();
        let sender_b = signing_context();
        let owner = crate::identity::UserKeypair::generate().unwrap();
        let agent = crate::identity::AgentKeypair::generate().unwrap();

        let issuer_agent = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(agent.agent_id()),
            owner.public_key(),
            owner.secret_key(),
            NOW,
            None,
        )
        .unwrap();

        let cases = [
            (crate::REVOCATION_TOPIC, sign_agent_self_revocation(NOW)),
            (crate::REVOCATION_TOPIC, issuer_agent),
            (crate::REVOCATION_TOPIC, sign_machine_self_revocation(NOW)),
            (crate::REVOCATION_V2_TOPIC, sign_binding_revocation(NOW)),
            (
                crate::REVOCATION_V3_TOPIC,
                sign_share_grant_revocation(NOW, NOW + 86_400),
            ),
        ];

        for (topic, record) in cases {
            // 3-hop chain A -> B -> C: novel revocation propagates through every relay.
            let mut relay_b = RevocationGuard::default();
            let mut relay_c = RevocationGuard::default();
            let wire_a = wrap_revocation_batch(&sender_a, topic, std::slice::from_ref(&record));
            assert_eq!(
                relay_b.classify_wire(topic, &wire_a, NOW),
                Verdict::Forward,
                "{topic}: relay B must forward novel revocation"
            );
            assert_eq!(
                relay_c.classify_wire(topic, &wire_a, NOW),
                Verdict::Forward,
                "{topic}: relay C must forward novel revocation"
            );

            // Repeat snapshot from A or B after reconnect stops at relay B (DeliverOnly).
            let wire_b = wrap_revocation_batch(&sender_b, topic, std::slice::from_ref(&record));
            for dt in [1, 301, 601, 7_201, 86_400] {
                assert_eq!(
                    relay_b.classify_wire(topic, &wire_a, NOW + dt),
                    Verdict::DeliverOnly,
                    "{topic}: repeat snapshot from sender A at +{dt}s must stop at 1 hop"
                );
                assert_eq!(
                    relay_b.classify_wire(topic, &wire_b, NOW + dt),
                    Verdict::DeliverOnly,
                    "{topic}: repeat snapshot from sender B at +{dt}s must stop at 1 hop"
                );
            }
        }
    }

    #[test]
    fn revocation_repeat_snapshot_stops_after_one_hop_and_mixed_novel_forwards() {
        use crate::gossip::pubsub::test_support::signing_context;

        let peer_a = signing_context();
        let peer_b = signing_context();
        let peer_c = signing_context();
        let r1 = sign_agent_self_revocation(NOW - 100);
        let r2 = sign_agent_self_revocation(NOW - 50);
        let s_a = sign_agent_self_revocation(NOW - 30);
        let s_b = sign_agent_self_revocation(NOW - 20);
        let r_new = sign_agent_self_revocation(NOW);

        // Receiver already holds r1, r2, s_a, s_b in its local RevocationSet.
        let mut set = crate::revocation::RevocationSet::new();
        for rec in [&r1, &r2, &s_a, &s_b] {
            assert!(set.verify_and_insert(rec.clone(), None).unwrap());
        }
        let mut relay_b = RevocationGuard::default();
        relay_b.seed_from_revocation_set(&set, crate::REVOCATION_TOPIC, NOW);

        // Even distinct #1863 subsets of already-held records return DeliverOnly.
        let subset_a = wrap_revocation_batch(
            &peer_a,
            crate::REVOCATION_TOPIC,
            &[r1.clone(), r2.clone(), s_a.clone()],
        );
        let subset_b = wrap_revocation_batch(
            &peer_b,
            crate::REVOCATION_TOPIC,
            &[r1.clone(), r2.clone(), s_b.clone()],
        );
        let subset_c =
            wrap_revocation_batch(&peer_c, crate::REVOCATION_TOPIC, &[r1.clone(), r2.clone()]);

        let mut relay_c = RevocationGuard::default();
        let mut forwarded_to_c = 0usize;
        for (dt, wire) in [(0, &subset_a), (305, &subset_b), (610, &subset_c)] {
            let verdict = relay_b.classify_wire(crate::REVOCATION_TOPIC, wire, NOW + dt);
            assert_eq!(verdict, Verdict::DeliverOnly);
            if verdict == Verdict::Forward {
                forwarded_to_c += 1;
                let _ = relay_c.classify_wire(crate::REVOCATION_TOPIC, wire, NOW + dt);
            }
        }
        assert_eq!(
            forwarded_to_c, 0,
            "repeat snapshots must stop at relay B and never reach relay C"
        );

        // Adding one novel record to the snapshot causes it to forward to relay C.
        let with_novel = wrap_revocation_batch(
            &peer_a,
            crate::REVOCATION_TOPIC,
            &[r1.clone(), r2.clone(), r_new.clone()],
        );
        assert_eq!(
            relay_b.classify_wire(crate::REVOCATION_TOPIC, &with_novel, NOW + 700),
            Verdict::Forward
        );
        assert_eq!(
            relay_c.classify_wire(crate::REVOCATION_TOPIC, &with_novel, NOW + 700),
            Verdict::Forward
        );
        // Once learned, repeats of the updated snapshot stop at 1 hop too.
        assert_eq!(
            relay_b.classify_wire(crate::REVOCATION_TOPIC, &with_novel, NOW + 1_500),
            Verdict::DeliverOnly
        );
    }

    #[test]
    fn revocation_reconnect_storm_does_not_flood_snapshots_or_empty_statements() {
        use crate::gossip::pubsub::test_support::signing_context;

        let peers: Vec<_> = (0..20).map(|_| signing_context()).collect();
        let records = vec![
            sign_agent_self_revocation(NOW - 300),
            sign_machine_self_revocation(NOW - 200),
        ];

        // 1. Non-empty v1 revocation set under a 24h reconnect storm (every 300s across 20 peers).
        let mut v1_guard = RevocationGuard::default();
        let mut v1_forwards = 0usize;
        let mut v1_deliver_only = 0usize;
        for step in 0..288u64 {
            let t = NOW + step * 300;
            let sender = &peers[(step as usize) % peers.len()];
            let wire = wrap_revocation_batch(sender, crate::REVOCATION_TOPIC, &records);
            match v1_guard.classify_wire(crate::REVOCATION_TOPIC, &wire, t) {
                Verdict::Forward => v1_forwards += 1,
                Verdict::DeliverOnly => v1_deliver_only += 1,
                Verdict::Drop => panic!("valid repeat snapshot must DeliverOnly, not Drop"),
            }
        }
        assert_eq!(
            v1_forwards, 1,
            "unchanged v1 snapshot must forward only once across a 24h reconnect storm"
        );
        assert_eq!(v1_deliver_only, 287);

        // 2. Empty-set statements on v2 under reconnect storms: at most 1 forward per author
        // per 2h window, never re-flooded every 5-10 min.
        let statement = bytes::Bytes::from(statement_1867());
        let mut v2_guard = RevocationGuard::default();
        let peer_0 = &peers[0];
        let peer_1 = &peers[1];
        let stmt_0 = crate::gossip::pubsub::test_support::signed_inner_v2(
            peer_0,
            crate::REVOCATION_V2_TOPIC,
            &statement,
        );
        let stmt_1 = crate::gossip::pubsub::test_support::signed_inner_v2(
            peer_1,
            crate::REVOCATION_V2_TOPIC,
            &statement,
        );

        assert_eq!(
            v2_guard.classify_wire(crate::REVOCATION_V2_TOPIC, &stmt_0, NOW),
            Verdict::Forward
        );
        assert_eq!(
            v2_guard.classify_wire(crate::REVOCATION_V2_TOPIC, &stmt_1, NOW + 1),
            Verdict::Forward,
            "second author's empty-set statement must not be suppressed"
        );
        // Immediate repeat inside INNER_REPLAY_WINDOW drops.
        assert_eq!(
            v2_guard.classify_wire(crate::REVOCATION_V2_TOPIC, &stmt_0, NOW + 30),
            Verdict::Drop
        );
        // Reconnect storm every 10 min for nearly 2 hours stays DeliverOnly (no mesh flood).
        for mins in (10..120u64).step_by(10) {
            assert_eq!(
                v2_guard.classify_wire(crate::REVOCATION_V2_TOPIC, &stmt_0, NOW + mins * 60),
                Verdict::DeliverOnly,
                "reconnect empty-set statement at +{mins}m must stay DeliverOnly"
            );
        }
        // After the 2h heartbeat fallback window (and outside 300s replay), one forward is allowed.
        assert_eq!(
            v2_guard.classify_wire(
                crate::REVOCATION_V2_TOPIC,
                &stmt_0,
                NOW + EMPTY_SET_STATEMENT_FORWARD_WINDOW.as_secs() + 600
            ),
            Verdict::Forward
        );
    }

    #[test]
    fn revocation_guard_pair_rank_multi_batch_and_forgery_resistance() {
        use crate::gossip::pubsub::test_support::signing_context;

        let sender = signing_context();
        let owner = crate::identity::UserKeypair::generate().unwrap();
        let victim = crate::identity::AgentKeypair::generate().unwrap();

        let earlier = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(victim.agent_id()),
            owner.public_key(),
            owner.secret_key(),
            NOW - 100,
            None,
        )
        .unwrap();
        let later = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(victim.agent_id()),
            owner.public_key(),
            owner.secret_key(),
            NOW - 10,
            None,
        )
        .unwrap();

        // 1. Forged record must Drop and MUST NOT poison known_hashes for the genuine record.
        let mut forged = earlier.clone();
        forged.signature[0] ^= 0xFF;
        assert_eq!(forged.record_hash(), earlier.record_hash());

        let mut guard = RevocationGuard::default();
        let forged_wire = wrap_revocation_batch(&sender, crate::REVOCATION_TOPIC, &[forged]);
        assert_eq!(
            guard.classify_wire(crate::REVOCATION_TOPIC, &forged_wire, NOW),
            Verdict::Drop
        );

        let earlier_wire = wrap_revocation_batch(
            &sender,
            crate::REVOCATION_TOPIC,
            std::slice::from_ref(&earlier),
        );
        assert_eq!(
            guard.classify_wire(crate::REVOCATION_TOPIC, &earlier_wire, NOW + 1),
            Verdict::Forward,
            "forged record must not poison the genuine record's hash"
        );

        // 2. #1857 pair rule: a worse-ranked record for the same (subject, issuer) is covered.
        let later_wire = wrap_revocation_batch(&sender, crate::REVOCATION_TOPIC, &[later]);
        assert_eq!(
            guard.classify_wire(crate::REVOCATION_TOPIC, &later_wire, NOW + 2),
            Verdict::DeliverOnly
        );

        // 3. Multi-batch round from the same author: consecutive novel batches both forward.
        let novel_a = sign_agent_self_revocation(NOW);
        let novel_b = sign_agent_self_revocation(NOW);
        let wire_a = wrap_revocation_batch(&sender, crate::REVOCATION_TOPIC, &[novel_a]);
        let wire_b = wrap_revocation_batch(&sender, crate::REVOCATION_TOPIC, &[novel_b]);
        assert_eq!(
            guard.classify_wire(crate::REVOCATION_TOPIC, &wire_a, NOW + 3),
            Verdict::Forward
        );
        assert_eq!(
            guard.classify_wire(crate::REVOCATION_TOPIC, &wire_b, NOW + 3),
            Verdict::Forward
        );
        assert_eq!(
            guard.classify_wire(crate::REVOCATION_TOPIC, &wire_a, NOW + 500),
            Verdict::DeliverOnly
        );
        assert_eq!(
            guard.classify_wire(crate::REVOCATION_TOPIC, &wire_b, NOW + 500),
            Verdict::DeliverOnly
        );

        // 4. Wrong carrier, far-future timestamp, and expired share grant never forward.
        let wrong_carrier = wrap_revocation_batch(
            &sender,
            crate::REVOCATION_TOPIC,
            &[sign_binding_revocation(NOW)],
        );
        assert_eq!(
            guard.classify_wire(crate::REVOCATION_TOPIC, &wrong_carrier, NOW + 4),
            Verdict::DeliverOnly
        );
        let far_future = wrap_revocation_batch(
            &sender,
            crate::REVOCATION_TOPIC,
            &[sign_agent_self_revocation(
                NOW + crate::revocation::REVOCATION_MAX_FUTURE_SKEW_SECS + 100,
            )],
        );
        assert_eq!(
            guard.classify_wire(crate::REVOCATION_TOPIC, &far_future, NOW + 4),
            Verdict::DeliverOnly
        );
        let mut v3_guard = RevocationGuard::default();
        let expired_grant = wrap_revocation_batch(
            &sender,
            crate::REVOCATION_V3_TOPIC,
            &[sign_share_grant_revocation(
                NOW - 10_000,
                NOW - crate::revocation::SHARE_GRANT_REVOCATION_GC_SLACK_SECS - 1,
            )],
        );
        assert_eq!(
            v3_guard.classify_wire(crate::REVOCATION_V3_TOPIC, &expired_grant, NOW),
            Verdict::DeliverOnly
        );
    }

    #[test]
    fn revocation_guard_registered_validators_forward_novel_and_deliver_only_repeats() {
        use crate::gossip::pubsub::test_support::signing_context;
        use saorsa_gossip_pubsub::ValidationAction;
        use saorsa_gossip_types::TopicId;

        let v1_id = TopicId::from_entity(crate::REVOCATION_TOPIC.as_bytes());
        let v2_id = TopicId::from_entity(crate::REVOCATION_V2_TOPIC.as_bytes());
        let v3_id = TopicId::from_entity(crate::REVOCATION_V3_TOPIC.as_bytes());
        let subscribed =
            std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashSet::from([
                v1_id, v2_id, v3_id,
            ])));
        let fanout = crate::gossip::relay_fanout::RelayFanout::new(subscribed);
        let registry = RecordingValidatorRegistry::default();
        register_announce_validators_with(&registry, &fanout);

        let peer_a = signing_context();
        let peer_b = signing_context();
        let v1_rec = sign_agent_self_revocation(1_000);
        let v2_rec = sign_binding_revocation(1_000);
        let v3_rec = sign_share_grant_revocation(
            1_000,
            u64::MAX - crate::revocation::SHARE_GRANT_REVOCATION_GC_SLACK_SECS - 1,
        );

        for (topic_name, topic_id, record) in [
            (crate::REVOCATION_TOPIC, v1_id, v1_rec),
            (crate::REVOCATION_V2_TOPIC, v2_id, v2_rec),
            (crate::REVOCATION_V3_TOPIC, v3_id, v3_rec),
        ] {
            let first = wrap_revocation_batch(&peer_a, topic_name, std::slice::from_ref(&record));
            let repeat = wrap_revocation_batch(&peer_b, topic_name, std::slice::from_ref(&record));
            assert_eq!(
                fanout.verdict_for_test(&topic_id, &first),
                ValidationAction::ForwardAndDeliver,
                "{topic_name}: novel revocation must forward through registered validator"
            );
            assert_eq!(
                fanout.verdict_for_test(&topic_id, &repeat),
                ValidationAction::DeliverOnly,
                "{topic_name}: repeat revocation snapshot must DeliverOnly through registered validator"
            );
        }
    }
}

#[cfg(test)]
mod wiring_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    /// End-to-end wiring proof: a STALE identity announce published by one
    /// agent is DROPPED by the receiving agent's registered validator — the
    /// validator counter increments and the payload is never delivered to
    /// subscribers. If this regresses (topic-id mismatch, registration not
    /// running, sg hook moved), storm control silently stops protecting the
    /// network while everything else stays green.
    #[tokio::test]
    async fn stale_announce_is_dropped_by_receiving_validator() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mk = |n: &str| {
            crate::Agent::builder()
                .with_machine_key(dir.path().join(format!("{n}-machine.key")))
                .with_agent_key_path(dir.path().join(format!("{n}-agent.key")))
                .with_contact_store_path(dir.path().join(format!("{n}-contacts.json")))
                .with_peer_cache_dir(dir.path().join(format!("{n}-peers")))
                .with_network_config(crate::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    ..crate::network::NetworkConfig::default()
                })
        };
        let alice = mk("alice").build().await.expect("alice");
        let bob = mk("bob").build().await.expect("bob");

        // Connect transport + gossip (join_network wires the gossip runtime
        // onto the transport; without it publishes go nowhere).
        alice.join_network().await.expect("alice join");
        bob.join_network().await.expect("bob join");
        let alice_net = alice.network().expect("alice net");
        let bob_net = bob.network().expect("bob net");
        let mut bob_addr = bob_net.bound_addr().await.expect("bob bound");
        if bob_addr.ip().is_unspecified() {
            bob_addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        }
        alice_net.connect_addr(bob_addr).await.expect("connect");
        let bob_peer = ant_quic::PeerId(bob.machine_id().0);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            if alice_net.is_connected(&bob_peer).await {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(alice_net.is_connected(&bob_peer).await, "transport connect");

        // Both subscribe the identity topic so the eager mesh carries it.
        let _sub_a = alice
            .subscribe(crate::IDENTITY_ANNOUNCE_TOPIC)
            .await
            .unwrap();
        let mut sub_b = bob.subscribe(crate::IDENTITY_ANNOUNCE_TOPIC).await.unwrap();
        // Allow PlumTree to exchange subscription announcements (same wait
        // as tests/group_bidirectional_delivery.rs).
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;

        // Craft a STALE but well-formed V3 announce (signed 2h ago).
        let stale_at = now_unix_test() - 7200;
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        let agent_kp = crate::identity::AgentKeypair::generate().unwrap();
        let v2 = crate::IdentityAnnouncement {
            self_name: None,
            agent_id: agent_kp.agent_id(),
            machine_id: machine.machine_id(),
            user_id: None,
            agent_certificate: None,
            machine_public_key: machine.public_key().as_bytes().to_vec(),
            machine_signature: Vec::new(),
            addresses: vec![],
            announced_at: stale_at,
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: vec![],
            relay_candidates: vec![],
            agent_public_key: agent_kp.public_key().as_bytes().to_vec(),
        };
        let v3 =
            crate::announce_v3::IdentityAnnouncementV3::build_from_v2(&v2, machine.secret_key(), 0)
                .unwrap();
        let stale_bytes = crate::announce_v3::serialize_v3(&v3).unwrap();

        // Mesh-proving control: an undecodable payload FORWARDS (fail-open),
        // so its delivery proves the A->B eager path works before we assert
        // on the stale drop (otherwise a dead mesh would greenwash the test).
        alice
            .publish(crate::IDENTITY_ANNOUNCE_TOPIC, b"not-an-announce".to_vec())
            .await
            .expect("control publish");
        let control_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match tokio::time::timeout_at(control_deadline, sub_b.recv()).await {
                Ok(Some(m)) if m.payload.as_ref() == b"not-an-announce" => break,
                Ok(Some(_)) => continue,
                _ => panic!("control payload never delivered — mesh not formed"),
            }
        }

        // Alice publishes the stale payload; Bob's handle_eager must DROP it.
        alice
            .publish(crate::IDENTITY_ANNOUNCE_TOPIC, stale_bytes.clone())
            .await
            .expect("publish");

        let bob_pubsub = bob.gossip_runtime.as_ref().expect("bob runtime").pubsub();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(8);
        let mut dropped = 0u64;
        while tokio::time::Instant::now() < deadline {
            dropped = bob_pubsub.stage_stats().validator.dropped;
            if dropped > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        if dropped == 0 {
            // Diagnose: was it delivered instead (validator not registered /
            // topic mismatch) or lost elsewhere?
            let delivered =
                tokio::time::timeout(std::time::Duration::from_secs(2), sub_b.recv()).await;
            panic!(
                "validator counter stayed 0 — wiring broken; stale delivered to subscriber: {:?}",
                delivered.map(|o| o.map(|m| m.payload.len()))
            );
        }
        // And the STALE payload itself must never reach Bob's subscribers.
        // Other traffic on the topic (the agents' own fresh announces) is
        // legitimate and may arrive in this window — only the crafted stale
        // bytes are forbidden.
        let drain_deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(400);
        while let Ok(Some(m)) = tokio::time::timeout_at(drain_deadline, sub_b.recv()).await {
            assert_ne!(
                m.payload.as_ref(),
                stale_bytes.as_slice(),
                "stale announce must not be delivered"
            );
        }
    }

    /// Two loopback agents (no seeds, no mDNS), Alice connected to Bob.
    async fn connected_pair_1964(dir: &std::path::Path) -> (crate::Agent, crate::Agent) {
        let mk = |n: &str| {
            crate::Agent::builder()
                .with_machine_key(dir.join(format!("{n}-machine.key")))
                .with_agent_key_path(dir.join(format!("{n}-agent.key")))
                .with_contact_store_path(dir.join(format!("{n}-contacts.json")))
                .with_peer_cache_dir(dir.join(format!("{n}-peers")))
                .with_network_config(crate::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    ..crate::network::NetworkConfig::default()
                })
        };
        let alice = mk("alice").build().await.expect("alice");
        let bob = mk("bob").build().await.expect("bob");
        alice.join_network().await.expect("alice join");
        bob.join_network().await.expect("bob join");
        let alice_net = alice.network().expect("alice net");
        let bob_net = bob.network().expect("bob net");
        let mut bob_addr = bob_net.bound_addr().await.expect("bob bound");
        if bob_addr.ip().is_unspecified() {
            bob_addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        }
        alice_net.connect_addr(bob_addr).await.expect("connect");
        let bob_peer = ant_quic::PeerId(bob.machine_id().0);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            if alice_net.is_connected(&bob_peer).await {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(alice_net.is_connected(&bob_peer).await, "transport connect");
        (alice, bob)
    }

    /// #1964 wiring proof for `x0x.machine.announce.v3`: the guard is
    /// registered on the receiver and active. A V3 announce with a bad
    /// machine signature is dropped (never delivered; sg validator drop
    /// counter and `dropped_forged` move), and a stale but valid V3
    /// announce is delivered locally (deliver-only; `deliver_only_stale`
    /// moves). If registration regresses, the forged bytes are delivered
    /// and the counters stay still.
    #[tokio::test]
    async fn machine_announce_v3_guard_is_registered_and_active_1964() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let (alice, bob) = connected_pair_1964(dir.path()).await;
        let topic = crate::MACHINE_ANNOUNCE_V3_TOPIC;
        let _sub_a = alice.subscribe(topic).await.unwrap();
        let mut sub_b = bob.subscribe(topic).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;

        // Mesh-proving control: undecodable bytes fail open and arrive.
        alice
            .publish(topic, b"not-a-v3-announce".to_vec())
            .await
            .expect("control publish");
        let control_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match tokio::time::timeout_at(control_deadline, sub_b.recv()).await {
                Ok(Some(m)) if m.payload.as_ref() == b"not-a-v3-announce" => break,
                Ok(Some(_)) => continue,
                _ => panic!("control payload never delivered — mesh not formed"),
            }
        }

        let now = now_unix_test();
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        let forged = {
            let bare = super::tests::machine_v3_bare_1964(&machine, 5483, now, |_| {});
            let mut v3: crate::MachineAnnouncementV3 = bincode::deserialize(&bare).unwrap();
            v3.machine_signature_v3[0] ^= 0x01;
            assert!(v3.verify().is_err());
            bincode::serialize(&v3).unwrap()
        };
        let stale_machine = crate::identity::MachineKeypair::generate().unwrap();
        let stale = super::tests::machine_v3_bare_1964(
            &stale_machine,
            5483,
            now - super::STALE_ANNOUNCE_TTL_SECS - 600,
            |_| {},
        );

        let bob_pubsub = bob.gossip_runtime.as_ref().expect("bob runtime").pubsub();
        let sg_dropped_before = bob_pubsub.stage_stats().validator.dropped;
        let before = super::machine_announce_v3_stats();

        alice.publish(topic, forged.clone()).await.expect("forged");
        alice.publish(topic, stale.clone()).await.expect("stale");

        // The stale announce is delivered (deliver-only, not dropped).
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match tokio::time::timeout_at(deadline, sub_b.recv()).await {
                Ok(Some(m)) if m.payload.as_ref() == stale.as_slice() => break,
                Ok(Some(m)) => assert_ne!(
                    m.payload.as_ref(),
                    forged.as_slice(),
                    "a forged V3 announce must not be delivered"
                ),
                _ => panic!("stale V3 announce was not delivered locally"),
            }
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(8);
        loop {
            let after = super::machine_announce_v3_stats();
            let sg_dropped = bob_pubsub.stage_stats().validator.dropped;
            if after.dropped_forged > before.dropped_forged
                && after.deliver_only_stale > before.deliver_only_stale
                && sg_dropped > sg_dropped_before
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "v3 guard counters did not move: before {before:?}, after {after:?}, \
                 sg dropped {sg_dropped_before} -> {sg_dropped}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        // The forged bytes never reach Bob's subscribers.
        let drain_deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(400);
        while let Ok(Some(m)) = tokio::time::timeout_at(drain_deadline, sub_b.recv()).await {
            assert_ne!(
                m.payload.as_ref(),
                forged.as_slice(),
                "a forged V3 announce must not be delivered"
            );
        }
    }

    fn now_unix_test() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}
