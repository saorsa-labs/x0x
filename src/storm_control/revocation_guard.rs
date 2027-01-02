//! Forward guard for the `x0x.revocation.{v1,v2,v3}` carriers.
//!
//! The wire does not tell a reconnect snapshot from the 2 h heartbeat, and a
//! daemon that waits for a resync (#1116) opens a carrier only on a snapshot
//! signed by its own authority. So a relay cannot stop known records for
//! good: it spaces them for each author instead.

use super::{
    broadcast_replay_key, open_announce_envelope, AnnounceEnvelope, Verdict, INNER_REPLAY_WINDOW,
    PER_AUTHOR_FORWARD_WINDOW,
};
use crate::revocation::{BatchRound, RecordRank, RevocationRecord, RevokedSubject};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Spacing between forwards of the same content from the same author.
///
/// It must stay well below `HEARTBEAT_FALLBACK_INTERVAL` (7,200 s) less the
/// 300 s by which a heartbeat can be early. A heartbeat is held back only if
/// the same content crossed this relay less than one window before it, so the
/// gap between two crossings is at most the heartbeat interval plus this.
const RESEND_WINDOW: Duration = Duration::from_secs(3_600);

/// Grace period after the first part of a multi-batch round crosses so the
/// remaining parts of that publish cross together, well below
/// `OPEN_ROUND_TIMEOUT` (600 s).
const ROUND_GRACE_WINDOW: Duration = INNER_REPLAY_WINDOW;

/// Batches of known records forwarded per author in one [`RESEND_WINDOW`].
const MAX_RESENT_BATCHES_PER_AUTHOR: u32 = 64;

/// Batches with unseen records verified per author in one
/// [`PER_AUTHOR_FORWARD_WINDOW`].
const MAX_NOVEL_BATCHES_PER_AUTHOR: u32 = 16;

/// Payloads forwarded in one [`PER_AUTHOR_FORWARD_WINDOW`] for all senders
/// without a signed envelope together. No receiver delivers such a payload;
/// the allowance is for envelope versions newer than this relay.
const MAX_UNSIGNED_PER_WINDOW: u32 = 16;

/// Signature checks per batch. One valid unseen record is enough to forward
/// a batch; the records that are not checked stay unseen.
const MAX_SIGNATURE_CHECKS_PER_BATCH: usize = 32;

const MAX_INVALID_SIGNATURES_PER_BATCH: usize = 4;

const MAX_TRACKED_RECORDS: usize = 65_536;
const MAX_TRACKED_CONTENTS: usize = 16_384;
const MAX_TRACKED_AUTHORS: usize = 8_192;
const MAX_TRACKED_HELD: usize = 4_096;
const MAX_TRACKED_FORGED: usize = 4_096;
const MAX_TRACKED_UNSIGNED: usize = 1_024;

const AUTHOR_CONTENT_KEY_TAG: &[u8] = b"x0x-storm-revocation-author-content-v1";
const AUTHOR_ROUND_KEY_TAG: &[u8] = b"x0x-storm-revocation-author-round-v1";
const UNSIGNED_CONTENT_KEY_TAG: &[u8] = b"x0x-storm-revocation-unsigned-content-v1";

/// Whether this daemon waits for a resync of a revocation carrier.
pub(crate) type ResyncProbe = Arc<dyn Fn(u8) -> bool + Send + Sync>;

/// A map that evicts its oldest key at the cap, so a full table still
/// tracks each new key and no sender becomes unlimited.
#[derive(Debug)]
struct FifoMap<K, V> {
    cap: usize,
    map: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K: Copy + Eq + Hash, V> FifoMap<K, V> {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    fn reserve(&mut self, key: K) {
        if self.map.contains_key(&key) {
            return;
        }
        while self.map.len() >= self.cap {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.map.remove(&oldest);
        }
        self.order.push_back(key);
    }

    fn insert(&mut self, key: K, value: V) {
        self.reserve(key);
        self.map.insert(key, value);
    }

    fn get_or_default(&mut self, key: K) -> &mut V
    where
        V: Default,
    {
        self.reserve(key);
        self.map.entry(key).or_default()
    }
}

/// A fixed-window counter.
#[derive(Debug, Default, Clone, Copy)]
struct Allowance {
    window_started: u64,
    used: u32,
}

impl Allowance {
    fn take(&mut self, now_unix: u64, window: Duration, limit: u32) -> bool {
        if self.used == 0 || !within(self.window_started, now_unix, window) {
            *self = Self {
                window_started: now_unix,
                used: 0,
            };
        }
        if self.used >= limit {
            return false;
        }
        self.used += 1;
        true
    }
}

fn within(since: u64, now_unix: u64, window: Duration) -> bool {
    now_unix.saturating_sub(since) < window.as_secs()
}

#[derive(Debug, Default)]
struct AuthorBudget {
    novel: Allowance,
    resent: Allowance,
    last_forward: Option<u64>,
}

/// Active hourly crossing window for one author's multi-batch round.
#[derive(Debug, Clone, Copy)]
struct RoundWindow {
    started_at: u64,
    seq: u64,
}

/// The last time one author's exact content was forwarded by this relay.
#[derive(Debug, Clone, Copy)]
struct ForwardedPart {
    at: u64,
    round_seq: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
enum Lane {
    Novel,
    Resend,
    /// Content that this relay cannot decode as a batch.
    Opaque,
}

/// What this relay needs from one record, computed outside the lock.
struct RecordFacts {
    hash: [u8; 32],
    pair: Option<[u8; 32]>,
    rank: RecordRank,
    /// The record's subject belongs to this carrier topic.
    same_carrier: bool,
    /// A receiver on this carrier could apply the record now.
    applicable: bool,
}

enum Body {
    Opaque,
    /// A batch that changes no receiver: oversized, or with no records and
    /// no empty-set statement.
    Inert,
    EmptySetStatement,
    Records {
        records: Vec<RevocationRecord>,
        facts: Vec<RecordFacts>,
    },
}

struct RevocationWire {
    author: Option<[u8; 32]>,
    /// Replay key of the content from any signed author, or a domain-separated
    /// key for unsigned payloads.
    content: [u8; 32],
    /// Replay key of the content from this author.
    author_content: [u8; 32],
    /// Per-author key of a multi-batch round (`batches > 1`), when signed.
    author_round: Option<[u8; 32]>,
    body: Body,
}

enum Outcome {
    Forward,
    /// Signed author over a budget: deliver locally, do not forward.
    Hold,
    /// Signed right-carrier batch with only clock-skew or GC-expired records:
    /// deliver locally only while this daemon waits for a resync.
    HoldIfWaiting,
    /// This node already handled the content.
    Repeat,
    /// Every checked unseen record has a bad signature.
    Forged,
    /// Inert, wrong-carrier, or over-limit unsigned payload: drop without
    /// changing forwarding tables.
    Drop,
}

enum Plan {
    Done(Outcome),
    /// Check the signatures of the records at these indices.
    Verify(Vec<usize>),
}

#[derive(Debug)]
struct RevocationGuard {
    known_records: FifoMap<[u8; 32], ()>,
    known_pairs: FifoMap<[u8; 32], RecordRank>,
    forwarded_contents: FifoMap<[u8; 32], u64>,
    author_forwarded: FifoMap<[u8; 32], ForwardedPart>,
    author_rounds: FifoMap<[u8; 32], RoundWindow>,
    author_held: FifoMap<[u8; 32], u64>,
    forged_contents: FifoMap<[u8; 32], u64>,
    unsigned_contents: FifoMap<[u8; 32], u64>,
    authors: FifoMap<[u8; 32], AuthorBudget>,
    unsigned: Allowance,
    next_round_seq: u64,
}

impl Default for RevocationGuard {
    fn default() -> Self {
        Self {
            known_records: FifoMap::new(MAX_TRACKED_RECORDS),
            known_pairs: FifoMap::new(MAX_TRACKED_RECORDS),
            forwarded_contents: FifoMap::new(MAX_TRACKED_CONTENTS),
            author_forwarded: FifoMap::new(MAX_TRACKED_CONTENTS),
            author_rounds: FifoMap::new(MAX_TRACKED_CONTENTS),
            author_held: FifoMap::new(MAX_TRACKED_HELD),
            forged_contents: FifoMap::new(MAX_TRACKED_FORGED),
            unsigned_contents: FifoMap::new(MAX_TRACKED_UNSIGNED),
            authors: FifoMap::new(MAX_TRACKED_AUTHORS),
            unsigned: Allowance::default(),
            next_round_seq: 0,
        }
    }
}

impl RevocationGuard {
    fn is_forged(&self, wire: &RevocationWire, now_unix: u64) -> bool {
        self.forged_contents
            .get(&wire.content)
            .is_some_and(|at| within(*at, now_unix, INNER_REPLAY_WINDOW))
    }

    fn is_repeat(&self, wire: &RevocationWire, now_unix: u64) -> bool {
        if wire.author.is_none() {
            return self
                .unsigned_contents
                .get(&wire.content)
                .is_some_and(|at| within(*at, now_unix, INNER_REPLAY_WINDOW));
        }
        if self
            .forwarded_contents
            .get(&wire.content)
            .is_some_and(|at| within(*at, now_unix, INNER_REPLAY_WINDOW))
        {
            return true;
        }
        if self
            .author_held
            .get(&wire.author_content)
            .is_some_and(|at| within(*at, now_unix, INNER_REPLAY_WINDOW))
        {
            return true;
        }
        let part = self.author_forwarded.get(&wire.author_content).copied();
        if let Some(round_key) = wire.author_round {
            if let Some(round) = self.author_rounds.get(&round_key).copied() {
                if !within(round.started_at, now_unix, RESEND_WINDOW) {
                    return false;
                }
                if within(round.started_at, now_unix, ROUND_GRACE_WINDOW) {
                    return part.is_some_and(|p| p.round_seq == Some(round.seq));
                }
                return part.is_some_and(|p| {
                    p.round_seq == Some(round.seq) || within(p.at, now_unix, RESEND_WINDOW)
                });
            }
        }
        part.is_some_and(|p| within(p.at, now_unix, RESEND_WINDOW))
    }

    fn round_in_cooldown(&self, wire: &RevocationWire, now_unix: u64) -> bool {
        let Some(round_key) = wire.author_round else {
            return false;
        };
        self.author_rounds.get(&round_key).is_some_and(|round| {
            within(round.started_at, now_unix, RESEND_WINDOW)
                && !within(round.started_at, now_unix, ROUND_GRACE_WINDOW)
        })
    }

    fn take(&mut self, author: Option<[u8; 32]>, lane: Lane, now_unix: u64) -> bool {
        let Some(author) = author else {
            return self.unsigned.take(
                now_unix,
                PER_AUTHOR_FORWARD_WINDOW,
                MAX_UNSIGNED_PER_WINDOW,
            );
        };
        let budget = self.authors.get_or_default(author);
        match lane {
            Lane::Novel => budget.novel.take(
                now_unix,
                PER_AUTHOR_FORWARD_WINDOW,
                MAX_NOVEL_BATCHES_PER_AUTHOR,
            ),
            Lane::Resend => {
                budget
                    .resent
                    .take(now_unix, RESEND_WINDOW, MAX_RESENT_BATCHES_PER_AUTHOR)
            }
            // Spends nothing: `settle` records a forward in any lane.
            Lane::Opaque => budget
                .last_forward
                .is_none_or(|at| !within(at, now_unix, PER_AUTHOR_FORWARD_WINDOW)),
        }
    }

    fn covers(&self, facts: &RecordFacts) -> bool {
        self.known_records.get(&facts.hash).is_some()
            || facts
                .pair
                .and_then(|pair| self.known_pairs.get(&pair))
                .is_some_and(|held| *held <= facts.rank)
    }

    fn remember(&mut self, facts: &RecordFacts) {
        self.known_records.insert(facts.hash, ());
        if let Some(pair) = facts.pair {
            if self
                .known_pairs
                .get(&pair)
                .is_none_or(|held| facts.rank < *held)
            {
                self.known_pairs.insert(pair, facts.rank);
            }
        }
    }

    fn settle(&mut self, wire: &RevocationWire, outcome: Outcome, now_unix: u64) -> Outcome {
        match outcome {
            Outcome::Forward => {
                if let Some(author) = wire.author {
                    self.forwarded_contents.insert(wire.content, now_unix);
                    self.authors.get_or_default(author).last_forward = Some(now_unix);
                    let round_seq = wire.author_round.map(|round_key| {
                        if let Some(existing) = self.author_rounds.get(&round_key).copied() {
                            if within(existing.started_at, now_unix, RESEND_WINDOW) {
                                return existing.seq;
                            }
                        }
                        self.next_round_seq = self.next_round_seq.wrapping_add(1);
                        let seq = self.next_round_seq;
                        self.author_rounds.insert(
                            round_key,
                            RoundWindow {
                                started_at: now_unix,
                                seq,
                            },
                        );
                        seq
                    });
                    self.author_forwarded.insert(
                        wire.author_content,
                        ForwardedPart {
                            at: now_unix,
                            round_seq,
                        },
                    );
                } else {
                    self.unsigned_contents.insert(wire.content, now_unix);
                }
            }
            Outcome::Hold => {
                if wire.author.is_some() {
                    self.author_held.insert(wire.author_content, now_unix);
                }
            }
            Outcome::Forged => {
                self.forged_contents.insert(wire.content, now_unix);
            }
            Outcome::HoldIfWaiting | Outcome::Repeat | Outcome::Drop => {}
        }
        outcome
    }

    fn plan(&mut self, wire: &RevocationWire, now_unix: u64) -> Plan {
        if matches!(wire.body, Body::Inert) {
            return Plan::Done(Outcome::Drop);
        }
        if self.is_forged(wire, now_unix) {
            return Plan::Done(Outcome::Forged);
        }
        if self.is_repeat(wire, now_unix) {
            return Plan::Done(Outcome::Repeat);
        }
        let lane = match &wire.body {
            Body::Opaque => Some(Lane::Opaque),
            Body::Inert => return Plan::Done(Outcome::Drop),
            Body::EmptySetStatement => Some(Lane::Resend),
            Body::Records { facts, .. } => {
                if !facts.iter().any(|facts| facts.same_carrier) {
                    return Plan::Done(Outcome::Drop);
                }
                let unseen: Vec<usize> = facts
                    .iter()
                    .enumerate()
                    .filter(|(_, facts)| facts.applicable && !self.covers(facts))
                    .map(|(index, _)| index)
                    .collect();
                if unseen.is_empty() {
                    if !facts.iter().any(|facts| self.covers(facts)) {
                        return Plan::Done(Outcome::HoldIfWaiting);
                    }
                    if self.round_in_cooldown(wire, now_unix) {
                        return Plan::Done(Outcome::Repeat);
                    }
                    Some(Lane::Resend)
                } else if self.take(wire.author, Lane::Novel, now_unix) {
                    return Plan::Verify(unseen);
                } else {
                    None
                }
            }
        };
        let outcome = if lane.is_some_and(|lane| self.take(wire.author, lane, now_unix)) {
            Outcome::Forward
        } else if wire.author.is_some() {
            Outcome::Hold
        } else {
            Outcome::Drop
        };
        Plan::Done(self.settle(wire, outcome, now_unix))
    }

    fn commit(
        &mut self,
        wire: &RevocationWire,
        facts: &[RecordFacts],
        verified: &[usize],
        now_unix: u64,
    ) -> Outcome {
        if wire.author.is_some() {
            for facts in verified.iter().filter_map(|index| facts.get(*index)) {
                self.remember(facts);
            }
        }
        // Another thread can have forwarded or rejected the content during checks.
        if self.is_forged(wire, now_unix) {
            return Outcome::Forged;
        }
        if self.is_repeat(wire, now_unix) {
            return Outcome::Repeat;
        }
        let outcome = if !verified.is_empty() {
            Outcome::Forward
        } else {
            Outcome::Forged
        };
        self.settle(wire, outcome, now_unix)
    }
}

/// `None` for an envelope that is unverified or signed for another topic
/// (#1877). It must change no table.
fn read_wire(topic: &str, payload: &[u8], now_unix: u64) -> Option<RevocationWire> {
    let envelope = open_announce_envelope(payload, topic);
    let (author, inner) = match &envelope {
        AnnounceEnvelope::Rejected => return None,
        AnnounceEnvelope::Bare => (None, payload),
        AnnounceEnvelope::Signed(msg) => (msg.sender.map(|agent| agent.0), msg.payload.as_ref()),
    };
    let (body, round_set) = read_body(topic, inner, now_unix);
    let (content, author_content) = match author {
        Some(author) => {
            let statement = matches!(body, Body::EmptySetStatement).then_some(inner);
            let content = broadcast_replay_key(Some(author), inner, statement);
            let mut hasher = blake3::Hasher::new();
            hasher.update(AUTHOR_CONTENT_KEY_TAG);
            hasher.update(&author);
            hasher.update(&content);
            (content, *hasher.finalize().as_bytes())
        }
        None => {
            let mut hasher = blake3::Hasher::new();
            hasher.update(UNSIGNED_CONTENT_KEY_TAG);
            hasher.update(inner);
            let unsigned = *hasher.finalize().as_bytes();
            (unsigned, unsigned)
        }
    };
    let author_round = author.zip(round_set).map(|(author, set)| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(AUTHOR_ROUND_KEY_TAG);
        hasher.update(&author);
        hasher.update(&set);
        *hasher.finalize().as_bytes()
    });
    Some(RevocationWire {
        author,
        content,
        author_content,
        author_round,
        body,
    })
}

fn read_body(topic: &str, inner: &[u8], now_unix: u64) -> (Body, Option<[u8; 32]>) {
    if inner.len() > crate::revocation::MAX_REVOCATION_PAYLOAD_BYTES {
        return (Body::Inert, None);
    }
    let Ok(batch) = crate::revocation::decode_revocation_batch_for_relay(inner) else {
        return (Body::Opaque, None);
    };
    if batch.has_unknown_variant {
        return (Body::Opaque, None);
    }
    if batch.records.is_empty() {
        let statement = BatchRound::Part(crate::revocation::empty_set_statement_marker());
        let body = if batch.round == statement {
            Body::EmptySetStatement
        } else {
            Body::Inert
        };
        return (body, None);
    }
    let round_set = match batch.round {
        BatchRound::Part(marker) if marker.batches > 1 => Some(marker.set),
        _ => None,
    };
    let carrier = crate::revocation::carrier_for_topic(topic);
    let facts = batch
        .records
        .iter()
        .map(|record| {
            let same_carrier = crate::revocation::subject_carrier(&record.subject) == carrier;
            RecordFacts {
                hash: record.record_hash(),
                pair: record.pair_key(),
                rank: record.rank_at(now_unix),
                same_carrier,
                applicable: same_carrier
                    && record.revoked_at_is_credible(now_unix)
                    && !matches!(
                        &record.subject,
                        RevokedSubject::ShareGrant(grant) if grant.gc_eligible_at(now_unix)
                    ),
            }
        })
        .collect();
    (
        Body::Records {
            records: batch.records,
            facts,
        },
        round_set,
    )
}

/// The indices of `unseen` whose signature is valid, within the limits.
fn check_signatures(
    records: &[RevocationRecord],
    facts: &[RecordFacts],
    unseen: &[usize],
) -> Vec<usize> {
    let mut verified = Vec::new();
    let mut verified_hashes = HashSet::new();
    let mut checks = 0;
    let mut invalid = 0;
    for &index in unseen {
        let (Some(record), Some(facts)) = (records.get(index), facts.get(index)) else {
            continue;
        };
        if verified_hashes.contains(&facts.hash) {
            continue;
        }
        if checks == MAX_SIGNATURE_CHECKS_PER_BATCH || invalid == MAX_INVALID_SIGNATURES_PER_BATCH {
            break;
        }
        checks += 1;
        if record.verify_signature_for_relay() {
            verified_hashes.insert(facts.hash);
            verified.push(index);
        } else {
            invalid += 1;
        }
    }
    verified
}

/// Classify one wire payload on a revocation carrier topic.
///
/// - New content with a validly signed unseen record: `Forward`.
/// - New content with only known records, or an empty-set statement (#1867):
///   `Forward`, once per author and [`RESEND_WINDOW`]. Parts of a multi-batch
///   round share one per-author round window with a [`ROUND_GRACE_WINDOW`]
///   grace period so they stay in phase across a waiter's open-round timeout.
/// - Content that this node already let through: `Drop`. `DeliverOnly` would
///   leave it in the PlumTree cache, and anti-entropy and IWANT serve that
///   cache to the next hop. Only a daemon whose carrier is closed still gets
///   a repeat locally, because it can need a second copy from its authority.
/// - Inert (oversized or empty non-statement), wrong-carrier, and forged
///   batches: `Drop`, even while waiting for a resync, without touching
///   active resend tracking.
/// - Over a signed budget: `DeliverOnly`. No signed envelope: `Drop` past
///   [`MAX_UNSIGNED_PER_WINDOW`], because no receiver delivers it (#1114).
///
/// Decoding and signature checks run without the lock.
fn classify(
    guard: &Mutex<RevocationGuard>,
    topic: &str,
    payload: &[u8],
    now_unix: u64,
    waits_for_resync: impl FnOnce() -> bool,
) -> Verdict {
    let Some(wire) = read_wire(topic, payload, now_unix) else {
        return Verdict::Drop;
    };
    let plan = {
        let Ok(mut guard) = guard.lock() else {
            return Verdict::Forward;
        };
        guard.plan(&wire, now_unix)
    };
    let outcome = match (plan, &wire.body) {
        (Plan::Done(outcome), _) => outcome,
        (Plan::Verify(unseen), Body::Records { records, facts }) => {
            let verified = check_signatures(records, facts, &unseen);
            let Ok(mut guard) = guard.lock() else {
                return Verdict::Forward;
            };
            guard.commit(&wire, facts, &verified, now_unix)
        }
        (Plan::Verify(_), _) => Outcome::Hold,
    };
    match outcome {
        Outcome::Forward => Verdict::Forward,
        Outcome::Hold if wire.author.is_some() => Verdict::DeliverOnly,
        Outcome::HoldIfWaiting | Outcome::Repeat => {
            if wire.author.is_some() && waits_for_resync() {
                Verdict::DeliverOnly
            } else {
                Verdict::Drop
            }
        }
        Outcome::Hold | Outcome::Forged | Outcome::Drop => Verdict::Drop,
    }
}

/// The content validator of one revocation carrier topic.
pub(crate) fn validator(
    topic: &'static str,
    waits_for_resync: ResyncProbe,
    now_unix: impl Fn() -> u64 + Send + Sync + 'static,
) -> saorsa_gossip_pubsub::TopicValidator {
    let guard = Mutex::new(RevocationGuard::default());
    let carrier = crate::revocation::carrier_for_topic(topic);
    Arc::new(move |_topic, payload| {
        super::to_action(classify(&guard, topic, payload, now_unix(), || {
            carrier.is_some_and(|carrier| waits_for_resync(carrier))
        }))
    })
}

/// Per-author verified `x0x.revocation.v4` records forwarded in one
/// [`PER_AUTHOR_FORWARD_WINDOW`].
const MAX_V4_RECORDS_PER_AUTHOR: u32 = 16;

#[derive(Debug)]
struct RevocationV4Guard {
    forwarded_contents: FifoMap<[u8; 32], u64>,
    forged_contents: FifoMap<[u8; 32], u64>,
    authors: FifoMap<[u8; 32], Allowance>,
}

impl Default for RevocationV4Guard {
    fn default() -> Self {
        Self {
            forwarded_contents: FifoMap::new(MAX_TRACKED_CONTENTS),
            forged_contents: FifoMap::new(MAX_TRACKED_FORGED),
            authors: FifoMap::new(MAX_TRACKED_AUTHORS),
        }
    }
}

enum V4Plan {
    Drop,
    DeliverOnly,
    Verify,
}

impl RevocationV4Guard {
    fn is_forged(&self, content: &[u8; 32], now_unix: u64) -> bool {
        self.forged_contents
            .get(content)
            .is_some_and(|at| within(*at, now_unix, INNER_REPLAY_WINDOW))
    }

    fn is_repeat(&self, content: &[u8; 32], now_unix: u64) -> bool {
        self.forwarded_contents
            .get(content)
            .is_some_and(|at| within(*at, now_unix, INNER_REPLAY_WINDOW))
    }

    fn plan(&mut self, author: [u8; 32], content: [u8; 32], now_unix: u64) -> V4Plan {
        if self.is_forged(&content, now_unix) || self.is_repeat(&content, now_unix) {
            return V4Plan::Drop;
        }
        if self.authors.get_or_default(author).take(
            now_unix,
            PER_AUTHOR_FORWARD_WINDOW,
            MAX_V4_RECORDS_PER_AUTHOR,
        ) {
            V4Plan::Verify
        } else {
            V4Plan::DeliverOnly
        }
    }

    fn commit(&mut self, content: [u8; 32], valid: bool, now_unix: u64) -> Verdict {
        if !valid {
            self.forged_contents.insert(content, now_unix);
            return Verdict::Drop;
        }
        if self.is_repeat(&content, now_unix) {
            return Verdict::Drop;
        }
        self.forwarded_contents.insert(content, now_unix);
        Verdict::Forward
    }
}

/// Fail-closed storm-control classifier for `x0x.revocation.v4` (#2478).
///
/// Requires a verified inner envelope signed for `x0x.revocation.v4`, a
/// strictly bounded `SuccessionWireRecord`, and passing stateless signature
/// and structural verification. Signature verification runs outside the lock.
fn classify_v4(guard: &Mutex<RevocationV4Guard>, payload: &[u8], now_unix: u64) -> Verdict {
    let AnnounceEnvelope::Signed(msg) = open_announce_envelope(payload, crate::REVOCATION_V4_TOPIC)
    else {
        return Verdict::Drop;
    };
    let Some(sender) = msg.sender else {
        return Verdict::Drop;
    };
    let inner = msg.payload.as_ref();
    if inner.len() > crate::succession::MAX_REVOCATION_V4_PAYLOAD_BYTES {
        return Verdict::Drop;
    }
    let Ok(record) = crate::succession::SuccessionWireRecord::decode(inner) else {
        return Verdict::Drop;
    };
    let content = *blake3::hash(inner).as_bytes();
    let plan = match guard.lock() {
        Ok(mut g) => g.plan(sender.0, content, now_unix),
        Err(_) => V4Plan::Verify,
    };
    match plan {
        V4Plan::Drop => Verdict::Drop,
        V4Plan::DeliverOnly => Verdict::DeliverOnly,
        V4Plan::Verify => {
            let valid = record.verify_stateless(now_unix).is_ok();
            match guard.lock() {
                Ok(mut g) => g.commit(content, valid, now_unix),
                Err(_) => {
                    if valid {
                        Verdict::Forward
                    } else {
                        Verdict::Drop
                    }
                }
            }
        }
    }
}

/// The content validator for `x0x.revocation.v4`.
pub(crate) fn validator_v4(
    now_unix: impl Fn() -> u64 + Send + Sync + 'static,
) -> saorsa_gossip_pubsub::TopicValidator {
    let guard = Mutex::new(RevocationV4Guard::default());
    Arc::new(move |_topic, payload| super::to_action(classify_v4(&guard, payload, now_unix())))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::gossip::pubsub::test_support::{signed_inner_v2, signing_context};
    use crate::gossip::pubsub::SigningContext;
    use crate::storm_control::tests::{
        forged_copy_1877, no_resync, statement_1867, RecordingValidatorRegistry,
    };
    use crate::storm_control::BroadcastGuard;
    use crate::{REVOCATION_TOPIC, REVOCATION_V2_TOPIC, REVOCATION_V3_TOPIC};
    use bytes::Bytes;

    const NOW: u64 = 1_787_800_000;
    const HEARTBEAT: u64 = 7_200;
    const HEARTBEAT_SLACK: u64 = 300;

    fn sign_agent_self_revocation(revoked_at: u64) -> RevocationRecord {
        let kp = crate::identity::AgentKeypair::generate().unwrap();
        RevocationRecord::sign(
            RevokedSubject::Agent(kp.agent_id()),
            kp.public_key(),
            kp.secret_key(),
            revoked_at,
            None,
        )
        .unwrap()
    }

    fn sign_machine_self_revocation(revoked_at: u64) -> RevocationRecord {
        let kp = crate::identity::MachineKeypair::generate().unwrap();
        RevocationRecord::sign(
            RevokedSubject::Machine(kp.machine_id()),
            kp.public_key(),
            kp.secret_key(),
            revoked_at,
            None,
        )
        .unwrap()
    }

    fn sign_binding_revocation(revoked_at: u64) -> RevocationRecord {
        let owner = crate::identity::UserKeypair::generate().unwrap();
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let machine = crate::identity::MachineKeypair::generate().unwrap();
        RevocationRecord::sign(
            RevokedSubject::AgentMachineBinding(crate::revocation::AgentMachineBinding {
                agent: agent.agent_id(),
                machine: machine.machine_id(),
                move_epoch: 1,
            }),
            owner.public_key(),
            owner.secret_key(),
            revoked_at,
            None,
        )
        .unwrap()
    }

    fn sign_share_grant_revocation(revoked_at: u64, grant_expiry: u64) -> RevocationRecord {
        let owner = crate::identity::UserKeypair::generate().unwrap();
        RevocationRecord::sign(
            RevokedSubject::ShareGrant(crate::revocation::ShareGrantRevocation {
                grant_id: [0xA7; 32],
                owner: owner.user_id(),
                grant_expiry,
            }),
            owner.public_key(),
            owner.secret_key(),
            revoked_at,
            None,
        )
        .unwrap()
    }

    fn wrap_revocation_batch(
        signer: &SigningContext,
        topic: &str,
        records: &[RevocationRecord],
    ) -> Bytes {
        let inner = crate::revocation::encode_revocation_batch(records).unwrap();
        signed_inner_v2(signer, topic, &Bytes::from(inner))
    }

    fn wrap_statement(signer: &SigningContext, topic: &str) -> Bytes {
        signed_inner_v2(signer, topic, &Bytes::from(statement_1867()))
    }

    struct Relay {
        topic: &'static str,
        guard: Mutex<RevocationGuard>,
        waits_for_resync: bool,
    }

    impl Relay {
        fn new(topic: &'static str) -> Self {
            Self {
                topic,
                guard: Mutex::default(),
                waits_for_resync: false,
            }
        }

        fn classify(&self, wire: &[u8], at: u64) -> Verdict {
            classify(&self.guard, self.topic, wire, at, || self.waits_for_resync)
        }
    }

    #[test]
    fn unseen_records_cross_every_relay_on_all_carriers() {
        let sender = signing_context();
        let owner = crate::identity::UserKeypair::generate().unwrap();
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let by_owner = RevocationRecord::sign(
            RevokedSubject::Agent(agent.agent_id()),
            owner.public_key(),
            owner.secret_key(),
            NOW,
            None,
        )
        .unwrap();
        for (topic, record) in [
            (REVOCATION_TOPIC, sign_agent_self_revocation(NOW)),
            (REVOCATION_TOPIC, by_owner),
            (REVOCATION_TOPIC, sign_machine_self_revocation(NOW)),
            (REVOCATION_V2_TOPIC, sign_binding_revocation(NOW)),
            (
                REVOCATION_V3_TOPIC,
                sign_share_grant_revocation(NOW, NOW + 86_400),
            ),
        ] {
            let wire = wrap_revocation_batch(&sender, topic, &[record]);
            for hop in 1..=3 {
                assert_eq!(
                    Relay::new(topic).classify(&wire, NOW),
                    Verdict::Forward,
                    "{topic}: hop {hop}"
                );
            }
        }
    }

    #[test]
    fn repeat_of_one_author_drops_until_the_resend_window_ends() {
        let (author, other) = (signing_context(), signing_context());
        let records = [sign_agent_self_revocation(NOW)];
        let relay = Relay::new(REVOCATION_TOPIC);
        let wire = || wrap_revocation_batch(&author, REVOCATION_TOPIC, &records);
        let other_wire = wrap_revocation_batch(&other, REVOCATION_TOPIC, &records);
        assert_eq!(relay.classify(&wire(), NOW), Verdict::Forward);
        assert_eq!(relay.classify(&other_wire, NOW + 299), Verdict::Drop);
        for dt in [1, 299, 301, 1_800, 3_599] {
            assert_eq!(relay.classify(&wire(), NOW + dt), Verdict::Drop, "+{dt}s");
        }
        assert_eq!(
            relay.classify(&other_wire, NOW + 600),
            Verdict::Forward,
            "a waiter can depend on the copy of this author"
        );
        assert_eq!(relay.classify(&wire(), NOW + 3_600), Verdict::Forward);
    }

    #[test]
    fn heartbeat_of_known_records_or_empty_set_crosses_every_time() {
        let authority = signing_context();
        let records = [sign_agent_self_revocation(NOW)];
        for wire in [
            wrap_revocation_batch(&authority, REVOCATION_TOPIC, &records),
            wrap_statement(&authority, REVOCATION_TOPIC),
        ] {
            let relay = Relay::new(REVOCATION_TOPIC);
            let mut at = NOW;
            for beat in 0..12 {
                assert_eq!(relay.classify(&wire, at), Verdict::Forward, "beat {beat}");
                // A reconnect between two beats does not hold the next one back.
                assert_eq!(relay.classify(&wire, at + 1_800), Verdict::Drop);
                at += HEARTBEAT - HEARTBEAT_SLACK;
            }
        }
    }

    /// The longest time without a crossing, for a reconnect at any point
    /// between two heartbeats.
    #[test]
    fn gap_between_crossings_is_at_most_heartbeat_plus_resend_window() {
        let authority = signing_context();
        let wire = wrap_statement(&authority, REVOCATION_V2_TOPIC);
        for reconnect in (300..HEARTBEAT).step_by(300) {
            let relay = Relay::new(REVOCATION_V2_TOPIC);
            let mut last = NOW;
            for at in [0, reconnect, HEARTBEAT, 2 * HEARTBEAT, 3 * HEARTBEAT] {
                if relay.classify(&wire, NOW + at) == Verdict::Forward {
                    assert!(
                        NOW + at - last <= HEARTBEAT + RESEND_WINDOW.as_secs(),
                        "reconnect at +{reconnect}s"
                    );
                    last = NOW + at;
                }
            }
            assert_eq!(last, NOW + 3 * HEARTBEAT, "reconnect at +{reconnect}s");
        }
    }

    /// Before and after, for 8 peers that each publish on a reconnect every
    /// 300 s for 24 h. The peers hold different subsets of known records
    /// (#1863), or state an empty set.
    #[test]
    fn reconnect_storm_forwards_at_most_once_per_author_and_window() {
        const PEERS: usize = 8;
        const STEPS: u64 = 288;
        let shared = sign_agent_self_revocation(NOW - 300);
        for empty in [false, true] {
            let peers: Vec<_> = (0..PEERS)
                .map(|_| {
                    let peer = signing_context();
                    let wire = if empty {
                        wrap_statement(&peer, REVOCATION_TOPIC)
                    } else {
                        let own = sign_agent_self_revocation(NOW - 200);
                        wrap_revocation_batch(&peer, REVOCATION_TOPIC, &[shared.clone(), own])
                    };
                    let decoded = crate::gossip::pubsub::decode_v2(&wire).unwrap();
                    let author = decoded.sender.map(|agent| agent.0);
                    let statement = empty.then_some(decoded.payload.as_ref());
                    let key = broadcast_replay_key(author, &decoded.payload, statement);
                    (wire, author, key)
                })
                .collect();
            let relay = Relay::new(REVOCATION_TOPIC);
            let mut old = BroadcastGuard::default();
            let (mut before, mut after) = (0, 0);
            for step in 0..STEPS {
                for (wire, author, key) in &peers {
                    let at = NOW + step * 300;
                    before += usize::from(old.classify(*author, *key, at) == Verdict::Forward);
                    match relay.classify(wire, at) {
                        Verdict::Forward => after += 1,
                        Verdict::Drop => {}
                        Verdict::DeliverOnly => panic!("a repeat stays in the PlumTree cache"),
                    }
                }
            }
            println!("24 h reconnect storm, empty={empty}: {before} -> {after} forwards");
            assert_eq!(before, PEERS * 288);
            assert_eq!(after, PEERS * 24);
        }
    }

    /// #1116 over a relay that already knows every record.
    #[tokio::test]
    async fn waiter_two_hops_from_its_authority_reopens() {
        let (authority, neighbour) = (signing_context(), signing_context());
        let records = [sign_agent_self_revocation(NOW - 1_000)];
        let relay = Relay::new(REVOCATION_TOPIC);
        let other = wrap_revocation_batch(&neighbour, REVOCATION_TOPIC, &records);
        assert_eq!(relay.classify(&other, NOW - 600), Verdict::Forward);

        let snapshot = wrap_revocation_batch(&authority, REVOCATION_TOPIC, &records);
        assert_eq!(relay.classify(&snapshot, NOW), Verdict::Forward);

        let carrier = crate::revocation::REVOCATION_CARRIER_V1;
        let mut set = crate::revocation::RevocationSet::quarantined_carrier(carrier);
        let trusted = authority.agent_id;
        set.set_snapshot_authority(crate::revocation::SnapshotAuthority::new(
            move |sender, _revoked| *sender == trusted,
        ));
        let set = Arc::new(tokio::sync::RwLock::new(set));
        let mut waiter = Relay::new(REVOCATION_TOPIC);
        waiter.waits_for_resync = true;
        // The copy of another author, just before, does not hide this one.
        assert_eq!(waiter.classify(&other, NOW), Verdict::Forward);
        assert_eq!(waiter.classify(&snapshot, NOW + 1), Verdict::DeliverOnly);
        let message = crate::gossip::pubsub::decode_v2(&snapshot).unwrap();
        crate::revocation::arm_incoming_revocation_snapshot(
            &set,
            REVOCATION_TOPIC,
            &message.payload,
            message.sender.as_ref(),
            None,
        )
        .await;
        for record in records {
            set.write().await.verify_and_insert(record, None).unwrap();
        }
        assert!(!set.read().await.carrier_resync_pending(carrier));
    }

    #[test]
    fn known_subset_with_one_unseen_record_forwards() {
        let (a, b) = (signing_context(), signing_context());
        let known = [
            sign_agent_self_revocation(NOW - 100),
            sign_agent_self_revocation(NOW - 50),
        ];
        let first = wrap_revocation_batch(&a, REVOCATION_TOPIC, &known);
        let mut grown = known.to_vec();
        grown.push(sign_agent_self_revocation(NOW));
        for author in [&a, &b] {
            let relay = Relay::new(REVOCATION_TOPIC);
            let wire = wrap_revocation_batch(author, REVOCATION_TOPIC, &grown);
            assert_eq!(relay.classify(&first, NOW), Verdict::Forward);
            assert_eq!(relay.classify(&wire, NOW + 1), Verdict::Forward);
            assert_eq!(relay.classify(&wire, NOW + 302), Verdict::Drop);
        }
    }

    #[test]
    fn every_batch_of_a_known_round_crosses_again() {
        let author = signing_context();
        let relay = Relay::new(REVOCATION_TOPIC);
        let round: Vec<_> = (0..5)
            .map(|_| {
                wrap_revocation_batch(
                    &author,
                    REVOCATION_TOPIC,
                    &[sign_agent_self_revocation(NOW)],
                )
            })
            .collect();
        for at in [NOW, NOW + HEARTBEAT] {
            for part in &round {
                assert_eq!(relay.classify(part, at), Verdict::Forward);
            }
        }
    }

    #[test]
    fn forged_record_drops_and_does_not_hide_the_genuine_one() {
        let sender = signing_context();
        let genuine = sign_agent_self_revocation(NOW);
        let mut forged = genuine.clone();
        forged.signature[0] ^= 0xFF;
        assert_eq!(forged.record_hash(), genuine.record_hash());
        let relay = Relay::new(REVOCATION_TOPIC);
        let forged = wrap_revocation_batch(&sender, REVOCATION_TOPIC, &[forged]);
        let genuine = wrap_revocation_batch(&sender, REVOCATION_TOPIC, &[genuine]);
        assert_eq!(relay.classify(&forged, NOW), Verdict::Drop);
        assert_eq!(relay.classify(&genuine, NOW + 1), Verdict::Forward);
    }

    #[test]
    fn worse_record_of_a_known_pair_is_not_unseen() {
        let owner = crate::identity::UserKeypair::generate().unwrap();
        let victim = crate::identity::AgentKeypair::generate().unwrap();
        let sign = |at| {
            RevocationRecord::sign(
                RevokedSubject::Agent(victim.agent_id()),
                owner.public_key(),
                owner.secret_key(),
                at,
                None,
            )
            .unwrap()
        };
        let sender = signing_context();
        let relay = Relay::new(REVOCATION_TOPIC);
        let earlier = wrap_revocation_batch(&sender, REVOCATION_TOPIC, &[sign(NOW - 100)]);
        assert_eq!(relay.classify(&earlier, NOW), Verdict::Forward);
        let facts = |record: RevocationRecord| RecordFacts {
            hash: record.record_hash(),
            pair: record.pair_key(),
            rank: record.rank_at(NOW),
            same_carrier: true,
            applicable: true,
        };
        let guard = relay.guard.lock().unwrap();
        assert!(guard.covers(&facts(sign(NOW - 10))));
        assert!(!guard.covers(&facts(sign(NOW - 200))));
    }

    #[test]
    fn records_that_no_receiver_can_apply_stop_here() {
        let sender = signing_context();
        let far_future = NOW + crate::revocation::REVOCATION_MAX_FUTURE_SKEW_SECS + 100;
        let expired = NOW - crate::revocation::SHARE_GRANT_REVOCATION_GC_SLACK_SECS - 1;
        // Wrong-carrier records always drop, even while waiting for a resync.
        let wrong_carrier =
            wrap_revocation_batch(&sender, REVOCATION_TOPIC, &[sign_binding_revocation(NOW)]);
        let mut relay = Relay::new(REVOCATION_TOPIC);
        assert_eq!(relay.classify(&wrong_carrier, NOW), Verdict::Drop);
        relay.waits_for_resync = true;
        assert_eq!(relay.classify(&wrong_carrier, NOW + 1), Verdict::Drop);
        // Clock-skew and GC-expired records on the right carrier drop on a
        // normal relay (keeping them out of the PlumTree cache) and still
        // deliver locally on a waiting daemon.
        for (topic, record) in [
            (REVOCATION_TOPIC, sign_agent_self_revocation(far_future)),
            (
                REVOCATION_V3_TOPIC,
                sign_share_grant_revocation(NOW - 10_000, expired),
            ),
        ] {
            let mut relay = Relay::new(topic);
            let wire = wrap_revocation_batch(&sender, topic, &[record]);
            assert_eq!(relay.classify(&wire, NOW), Verdict::Drop, "{topic}");
            relay.waits_for_resync = true;
            assert_eq!(
                relay.classify(&wire, NOW + 1),
                Verdict::DeliverOnly,
                "{topic}: waiter"
            );
        }
    }

    #[test]
    fn forged_and_cross_topic_envelopes_change_no_table_1877() {
        let author = signing_context();
        let relay = Relay::new(REVOCATION_TOPIC);
        let genuine = wrap_statement(&author, REVOCATION_TOPIC);
        let copied = wrap_statement(&author, REVOCATION_V2_TOPIC);
        assert_eq!(
            relay.classify(&forged_copy_1877(&genuine), NOW),
            Verdict::Drop
        );
        assert_eq!(relay.classify(&copied, NOW), Verdict::Drop);
        {
            let guard = relay.guard.lock().unwrap();
            assert!(guard.author_forwarded.map.is_empty());
            assert!(guard.author_rounds.map.is_empty());
            assert!(guard.author_held.map.is_empty());
            assert!(guard.forwarded_contents.map.is_empty());
            assert!(guard.forged_contents.map.is_empty());
            assert!(guard.authors.map.is_empty());
        }
        assert_eq!(relay.classify(&genuine, NOW), Verdict::Forward);
    }

    #[test]
    fn unsigned_payloads_share_one_limit() {
        let relay = Relay::new(REVOCATION_TOPIC);
        let raw = || {
            crate::revocation::encode_revocation_batch(&[sign_agent_self_revocation(NOW)]).unwrap()
        };
        let forwards = (0..2 * MAX_UNSIGNED_PER_WINDOW)
            .filter(|_| relay.classify(&raw(), NOW) == Verdict::Forward)
            .count();
        assert_eq!(forwards, MAX_UNSIGNED_PER_WINDOW as usize);
        assert_eq!(relay.classify(b"\xF7 future format", NOW), Verdict::Drop);
        {
            let guard = relay.guard.lock().unwrap();
            assert_eq!(
                guard.known_records.map.len(),
                0,
                "raw unsigned payloads must not pollute the record table"
            );
            assert!(
                guard.author_forwarded.map.is_empty(),
                "raw unsigned payloads must not write to signed resend tracking"
            );
        }
        let signed = wrap_revocation_batch(
            &signing_context(),
            REVOCATION_TOPIC,
            &[sign_agent_self_revocation(NOW)],
        );
        assert_eq!(relay.classify(&signed, NOW), Verdict::Forward);
        assert_eq!(relay.classify(&raw(), NOW + 60), Verdict::Forward);
    }

    #[test]
    fn unsigned_copy_does_not_suppress_genuine_signed_batch() {
        let relay = Relay::new(REVOCATION_TOPIC);
        let records = [sign_agent_self_revocation(NOW)];
        let bare = crate::revocation::encode_revocation_batch(&records).unwrap();
        let author = signing_context();
        let signed = wrap_revocation_batch(&author, REVOCATION_TOPIC, &records);

        assert_eq!(relay.classify(&bare, NOW), Verdict::Forward);
        assert_eq!(relay.classify(&bare, NOW + 1), Verdict::Drop);
        assert_eq!(
            relay.classify(&signed, NOW + 2),
            Verdict::Forward,
            "an unsigned copy must not suppress the genuine signed batch"
        );
    }

    #[test]
    fn unforwarded_and_unsigned_floods_cannot_evict_resend_entries() {
        let honest = signing_context();
        let attacker = signing_context();
        let relay = Relay::new(REVOCATION_TOPIC);
        let honest_wire = wrap_revocation_batch(
            &honest,
            REVOCATION_TOPIC,
            &[sign_agent_self_revocation(NOW)],
        );
        assert_eq!(relay.classify(&honest_wire, NOW), Verdict::Forward);

        // Flood with more than MAX_TRACKED_CONTENTS distinct unsigned payloads
        // past the unsigned allowance (all dropped).
        let unsigned_flood = MAX_TRACKED_CONTENTS + 64;
        let mut unsigned_dropped = 0usize;
        for i in 0..unsigned_flood {
            let mut raw = b"\xF7flood-".to_vec();
            raw.extend_from_slice(&(i as u64).to_le_bytes());
            if relay.classify(&raw, NOW + 1) == Verdict::Drop {
                unsigned_dropped += 1;
            }
        }
        assert!(unsigned_dropped >= MAX_TRACKED_CONTENTS);

        // Also flood with signed inert payloads (empty non-statement and
        // oversized), forged payloads, and over-budget held payloads.
        let empty_batch = Bytes::from(crate::revocation::encode_revocation_batch(&[]).unwrap());
        let empty_wire = signed_inner_v2(&attacker, REVOCATION_TOPIC, &empty_batch);
        assert_eq!(relay.classify(&empty_wire, NOW + 2), Verdict::Drop);

        let oversized = Bytes::from(vec![
            0xAA;
            crate::revocation::MAX_REVOCATION_PAYLOAD_BYTES + 1
        ]);
        let oversized_wire = signed_inner_v2(&attacker, REVOCATION_TOPIC, &oversized);
        assert_eq!(relay.classify(&oversized_wire, NOW + 2), Verdict::Drop);

        // Over-budget opaque payloads from attacker enter `author_held` only.
        let first_opaque =
            signed_inner_v2(&attacker, REVOCATION_TOPIC, &Bytes::from_static(b"op0"));
        assert_eq!(relay.classify(&first_opaque, NOW + 2), Verdict::Forward);
        for i in 1..=64u64 {
            let mut body = b"held-".to_vec();
            body.extend_from_slice(&i.to_le_bytes());
            let held_wire = signed_inner_v2(&attacker, REVOCATION_TOPIC, &Bytes::from(body));
            assert_eq!(relay.classify(&held_wire, NOW + 2), Verdict::DeliverOnly);
        }

        // Honest author's 1 h resend entry is intact: reconnects every 300 s
        // stay dropped across the full hour, then the 3,600 s crossing passes.
        let leaked_forwards = (1..12u64)
            .filter(|step| relay.classify(&honest_wire, NOW + step * 301) == Verdict::Forward)
            .count();
        assert_eq!(
            leaked_forwards, 0,
            "unforwarded/unsigned flood must not evict honest 1 h resend tracking"
        );
        assert_eq!(
            relay.classify(&honest_wire, NOW + RESEND_WINDOW.as_secs()),
            Verdict::Forward
        );
        let guard = relay.guard.lock().unwrap();
        assert_eq!(
            guard.author_forwarded.map.len(),
            2,
            "only honest_wire and attacker's single forwarded opaque payload"
        );
    }

    #[test]
    fn replayed_forged_batch_drops_even_while_waiting_for_resync() {
        let sender = signing_context();
        let known = sign_agent_self_revocation(NOW - 10);
        let genuine = sign_agent_self_revocation(NOW);
        let mut forged = genuine.clone();
        forged.signature[0] ^= 0xFF;

        let mut relay = Relay::new(REVOCATION_TOPIC);
        relay.waits_for_resync = true;

        // Seed `known` so we also test a mixed batch (known + forged unseen).
        let known_wire =
            wrap_revocation_batch(&sender, REVOCATION_TOPIC, std::slice::from_ref(&known));
        assert_eq!(relay.classify(&known_wire, NOW), Verdict::Forward);

        let forged_only =
            wrap_revocation_batch(&sender, REVOCATION_TOPIC, std::slice::from_ref(&forged));
        assert_eq!(relay.classify(&forged_only, NOW + 1), Verdict::Drop);
        assert_eq!(
            relay.classify(&forged_only, NOW + 2),
            Verdict::Drop,
            "replayed forged batch must not be promoted to DeliverOnly on a waiter"
        );

        let mixed_forged = wrap_revocation_batch(&sender, REVOCATION_TOPIC, &[known, forged]);
        assert_eq!(relay.classify(&mixed_forged, NOW + 3), Verdict::Drop);
        assert_eq!(
            relay.classify(&mixed_forged, NOW + 4),
            Verdict::Drop,
            "mixed known+forged batch must drop on first arrival and replay"
        );

        let genuine_wire = wrap_revocation_batch(&sender, REVOCATION_TOPIC, &[genuine]);
        assert_eq!(
            relay.classify(&genuine_wire, NOW + 5),
            Verdict::Forward,
            "genuine batch with same record_hash still forwards"
        );
    }

    #[test]
    fn inert_batches_drop_even_while_waiting_and_change_no_tables() {
        let sender = signing_context();
        let empty = Bytes::from(crate::revocation::encode_revocation_batch(&[]).unwrap());
        let oversized = Bytes::from(vec![
            0x55;
            crate::revocation::MAX_REVOCATION_PAYLOAD_BYTES + 1
        ]);
        let wrong_carrier = Bytes::from(
            crate::revocation::encode_revocation_batch(&[sign_binding_revocation(NOW)]).unwrap(),
        );

        let mut relay = Relay::new(REVOCATION_TOPIC);
        for waits in [false, true] {
            relay.waits_for_resync = waits;
            for inner in [&empty, &oversized, &wrong_carrier] {
                let wire = signed_inner_v2(&sender, REVOCATION_TOPIC, inner);
                assert_eq!(relay.classify(&wire, NOW), Verdict::Drop, "waits={waits}");
            }
        }
        let guard = relay.guard.lock().unwrap();
        assert!(guard.author_forwarded.map.is_empty());
        assert!(guard.author_held.map.is_empty());
        assert!(guard.forwarded_contents.map.is_empty());
        assert!(guard.forged_contents.map.is_empty());
    }

    #[tokio::test]
    async fn partially_forwarded_multi_batch_round_realigns_and_opens_waiter() {
        let (authority, other) = (signing_context(), signing_context());
        let records: Vec<_> = (0..4)
            .map(|i| sign_agent_self_revocation(NOW - 20_000 + i))
            .collect();
        // Small target forces a real 2-part marked round with matching marker.set.
        let batches =
            crate::revocation::encode_revocation_batches_with_target(&records, 12 * 1024).unwrap();
        assert!(
            batches.len() >= 2,
            "expected multi-batch round, got {}",
            batches.len()
        );
        let parts: Vec<Bytes> = batches
            .iter()
            .map(|raw| signed_inner_v2(&authority, REVOCATION_TOPIC, &Bytes::from(raw.clone())))
            .collect();
        let other_parts: Vec<Bytes> = batches
            .iter()
            .map(|raw| signed_inner_v2(&other, REVOCATION_TOPIC, &Bytes::from(raw.clone())))
            .collect();

        let relay = Relay::new(REVOCATION_TOPIC);
        // Relay already knows every record from another peer long before NOW.
        for part in &other_parts {
            assert_eq!(relay.classify(part, NOW - 10_000), Verdict::Forward);
        }

        // Fable's phase-lock trace: authority republishes every 20 min (1,200 s),
        // and at t0 only the last part reaches the relay.
        assert_eq!(relay.classify(parts.last().unwrap(), NOW), Verdict::Forward);

        // At +1200 s and +2400 s, the round is in cooldown, so every part drops
        // instead of forwarding part 0 alone and permanently staggering parts.
        for step in [1_200u64, 2_400] {
            for (idx, part) in parts.iter().enumerate() {
                assert_eq!(
                    relay.classify(part, NOW + step),
                    Verdict::Drop,
                    "+{step}s part {idx}"
                );
            }
        }

        // At +3600 s, the round window expires and EVERY part crosses together,
        // even when arriving a few seconds apart (and even out of order on the
        // next window).
        let mut forwarded_at_hour = Vec::new();
        for (idx, part) in parts.iter().enumerate() {
            assert_eq!(
                relay.classify(part, NOW + 3_600 + idx as u64),
                Verdict::Forward,
                "+3600s part {idx}"
            );
            forwarded_at_hour.push(part);
        }
        // Re-sending any part inside the grace window still drops.
        assert_eq!(relay.classify(&parts[0], NOW + 3_610), Verdict::Drop);

        // Feed the realigned crossing into a quarantined waiter trusting only
        // `authority`: it completes the round and opens.
        let carrier = crate::revocation::REVOCATION_CARRIER_V1;
        let mut set = crate::revocation::RevocationSet::quarantined_carrier(carrier);
        let trusted = authority.agent_id;
        set.set_snapshot_authority(crate::revocation::SnapshotAuthority::new(
            move |sender, _revoked| *sender == trusted,
        ));
        let set = Arc::new(tokio::sync::RwLock::new(set));
        for part in forwarded_at_hour {
            let msg = crate::gossip::pubsub::decode_v2(part).unwrap();
            crate::revocation::arm_incoming_revocation_snapshot(
                &set,
                REVOCATION_TOPIC,
                &msg.payload,
                msg.sender.as_ref(),
                None,
            )
            .await;
            let (decoded, _) =
                crate::revocation::decode_revocation_batch_with_round(&msg.payload).unwrap();
            for record in decoded {
                set.write().await.verify_and_insert(record, None).unwrap();
            }
        }
        assert!(
            !set.read().await.carrier_resync_pending(carrier),
            "waiter must open once all parts cross together"
        );

        // Next crossing (+7200 s) with parts arriving in reverse order: even
        // though the last part was forwarded at NOW + 3600 + (len-1), every
        // part still crosses together in the new round window.
        for (idx, part) in parts.iter().enumerate().rev() {
            assert_eq!(
                relay.classify(part, NOW + 7_200),
                Verdict::Forward,
                "+7200s reverse part {idx}"
            );
        }
    }

    #[test]
    fn author_over_its_budget_is_delivered_but_not_forwarded() {
        let author = signing_context();
        let relay = Relay::new(REVOCATION_TOPIC);
        let novel = || {
            wrap_revocation_batch(
                &author,
                REVOCATION_TOPIC,
                &[sign_agent_self_revocation(NOW)],
            )
        };
        for _ in 0..MAX_NOVEL_BATCHES_PER_AUTHOR {
            assert_eq!(relay.classify(&novel(), NOW), Verdict::Forward);
        }
        let over = novel();
        assert_eq!(relay.classify(&over, NOW), Verdict::DeliverOnly);
        assert_eq!(
            relay.classify(&over, NOW + INNER_REPLAY_WINDOW.as_secs()),
            Verdict::Forward,
            "a held batch passes when its author publishes it again"
        );
    }

    #[test]
    fn full_tables_stay_bounded_and_still_limit_new_authors() {
        let mut guard = RevocationGuard::default();
        let key = |n: usize| *blake3::hash(&n.to_le_bytes()).as_bytes();
        for n in 0..MAX_TRACKED_AUTHORS {
            assert!(guard.take(Some(key(n)), Lane::Novel, NOW));
        }
        for n in 0..MAX_TRACKED_CONTENTS {
            guard.author_forwarded.insert(
                key(n),
                ForwardedPart {
                    at: NOW,
                    round_seq: None,
                },
            );
        }
        let relay = Relay {
            guard: Mutex::new(guard),
            ..Relay::new(REVOCATION_TOPIC)
        };
        let author = signing_context();
        let statement = wrap_statement(&author, REVOCATION_TOPIC);
        assert_eq!(relay.classify(&statement, NOW), Verdict::Forward);
        assert_eq!(relay.classify(&statement, NOW + 301), Verdict::Drop);

        let mut guard = relay.guard.lock().unwrap();
        let late = Some(key(usize::MAX));
        let allowed = (0..100)
            .filter(|_| guard.take(late, Lane::Novel, NOW))
            .count();
        assert_eq!(allowed, MAX_NOVEL_BATCHES_PER_AUTHOR as usize);
        assert_eq!(guard.authors.map.len(), MAX_TRACKED_AUTHORS);
        assert_eq!(guard.authors.order.len(), MAX_TRACKED_AUTHORS);
        assert_eq!(guard.author_forwarded.map.len(), MAX_TRACKED_CONTENTS);
        assert_eq!(guard.author_forwarded.order.len(), MAX_TRACKED_CONTENTS);
    }

    #[test]
    fn signature_checks_per_batch_are_bounded() {
        let checked = |records: &[RevocationRecord]| {
            let (Body::Records { records, facts }, _) = read_body(
                REVOCATION_TOPIC,
                &crate::revocation::encode_revocation_batch(records).unwrap(),
                NOW,
            ) else {
                panic!("records");
            };
            let unseen: Vec<usize> = (0..records.len()).collect();
            check_signatures(&records, &facts, &unseen)
        };
        let valid: Vec<_> = (0..MAX_SIGNATURE_CHECKS_PER_BATCH + 8)
            .map(|_| sign_agent_self_revocation(NOW))
            .collect();
        assert_eq!(checked(&valid).len(), MAX_SIGNATURE_CHECKS_PER_BATCH);

        let mut copies = vec![valid[0].clone(); 100];
        copies.push(valid[1].clone());
        assert_eq!(checked(&copies), [0, 100], "a copy costs no check");

        let mut forged = valid[0].clone();
        forged.signature[0] ^= 0xFF;
        let mut mixed = vec![forged; MAX_INVALID_SIGNATURES_PER_BATCH];
        mixed.push(valid[1].clone());
        assert!(checked(&mixed).is_empty(), "stops at the invalid limit");
    }

    #[test]
    fn registered_validators_forward_unseen_and_drop_repeats() {
        use saorsa_gossip_pubsub::ValidationAction;
        use saorsa_gossip_types::TopicId;
        let topics = [
            (REVOCATION_TOPIC, sign_agent_self_revocation(1_000)),
            (REVOCATION_V2_TOPIC, sign_binding_revocation(1_000)),
            (
                REVOCATION_V3_TOPIC,
                sign_share_grant_revocation(
                    1_000,
                    u64::MAX - crate::revocation::SHARE_GRANT_REVOCATION_GC_SLACK_SECS - 1,
                ),
            ),
        ];
        let subscribed = topics
            .iter()
            .map(|(topic, _)| TopicId::from_entity(topic.as_bytes()))
            .collect();
        let fanout = crate::gossip::relay_fanout::RelayFanout::new(Arc::new(
            std::sync::RwLock::new(subscribed),
        ));
        crate::storm_control::register_announce_validators_with(
            &RecordingValidatorRegistry::default(),
            &fanout,
            no_resync(),
        );
        let (a, b) = (signing_context(), signing_context());
        for (topic, record) in topics {
            let id = TopicId::from_entity(topic.as_bytes());
            let records = [record];
            let first = wrap_revocation_batch(&a, topic, &records);
            let copy = wrap_revocation_batch(&b, topic, &records);
            assert_eq!(
                fanout.verdict_for_test(&id, &first),
                ValidationAction::ForwardAndDeliver
            );
            assert_eq!(fanout.verdict_for_test(&id, &copy), ValidationAction::Drop);
        }
    }

    #[test]
    fn revocation_v4_validator_forwards_valid_and_dedupes_replays() {
        use crate::succession::SuccessionWireRecord;
        use saorsa_gossip_pubsub::ValidationAction;
        use saorsa_gossip_types::TopicId;
        use x0x_identity::agent_key_link::AgentKeySuccession;
        use x0x_identity::identity::{AgentCertificate, AgentKeypair, UserKeypair};
        use x0x_identity::user_key_link::{
            NextKeyCommitment, UserKeyLink, UserKeyRecovery, UserKeyRevocation,
        };

        let v4_id = TopicId::from_entity(crate::REVOCATION_V4_TOPIC.as_bytes());
        let subscribed = Arc::new(std::sync::RwLock::new(HashSet::from([v4_id])));
        let fanout = crate::gossip::relay_fanout::RelayFanout::new(subscribed);
        let registry = RecordingValidatorRegistry::default();
        crate::storm_control::register_announce_validators_with(&registry, &fanout, no_resync());
        assert!(
            registry.installed.lock().unwrap().contains(&v4_id),
            "v4 validator must be registered"
        );

        let (o1, o2, o3) = (
            UserKeypair::generate().unwrap(),
            UserKeypair::generate().unwrap(),
            UserKeypair::generate().unwrap(),
        );
        let (a1, a2) = (
            AgentKeypair::generate().unwrap(),
            AgentKeypair::generate().unwrap(),
        );
        let commitment = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        let link = UserKeyLink::issue(&o1, &o2, 2, 200).unwrap();
        let recovery =
            UserKeyRecovery::issue(o1.public_key().as_bytes(), &o2, &commitment, 3, 300).unwrap();
        let rev_self = UserKeyRevocation::issue_self(&o1, 4, 400).unwrap();
        let rev_next =
            UserKeyRevocation::issue_by_committed_next(&o2, &commitment, 5, 500).unwrap();
        let cert = AgentCertificate::issue(&o3, &a1).unwrap();
        let succ =
            AgentKeySuccession::issue(&o3, a1.agent_id(), &a2, 1, 100, "rotate".into()).unwrap();

        let records = [
            SuccessionWireRecord::NextKeyCommitment(commitment),
            SuccessionWireRecord::UserKeyLink(link),
            SuccessionWireRecord::UserKeyRecovery(recovery),
            SuccessionWireRecord::UserKeyRevocation(rev_self),
            SuccessionWireRecord::UserKeyRevocation(rev_next),
            SuccessionWireRecord::AgentSuccession {
                succession: succ,
                owner_cert: cert,
            },
        ];

        let (sender_a, sender_b) = (signing_context(), signing_context());
        for record in records {
            let inner = Bytes::from(record.encode().unwrap());
            let first = signed_inner_v2(&sender_a, crate::REVOCATION_V4_TOPIC, &inner);
            let same_author_replay = signed_inner_v2(&sender_a, crate::REVOCATION_V4_TOPIC, &inner);
            let other_author_replay =
                signed_inner_v2(&sender_b, crate::REVOCATION_V4_TOPIC, &inner);

            assert_eq!(
                fanout.verdict_for_test(&v4_id, &first),
                ValidationAction::ForwardAndDeliver
            );
            assert_eq!(
                fanout.verdict_for_test(&v4_id, &same_author_replay),
                ValidationAction::Drop
            );
            assert_eq!(
                fanout.verdict_for_test(&v4_id, &other_author_replay),
                ValidationAction::Drop
            );
        }
    }

    #[test]
    fn revocation_v4_validator_drops_forged_malformed_oversized_and_rate_limits() {
        use crate::succession::{SuccessionWireRecord, MAX_REVOCATION_V4_PAYLOAD_BYTES};
        use x0x_identity::agent_key_link::AgentKeySuccession;
        use x0x_identity::identity::{AgentCertificate, AgentKeypair, UserKeypair};
        use x0x_identity::user_key_link::NextKeyCommitment;

        let guard = Mutex::new(RevocationV4Guard::default());
        let sender = signing_context();
        let (o1, o2) = (
            UserKeypair::generate().unwrap(),
            UserKeypair::generate().unwrap(),
        );
        let commitment = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        let valid_inner = Bytes::from(
            SuccessionWireRecord::NextKeyCommitment(commitment.clone())
                .encode()
                .unwrap(),
        );

        // Bare unsigned payload is rejected fail-closed.
        assert_eq!(classify_v4(&guard, &valid_inner, NOW), Verdict::Drop);

        // Wrong-topic envelope is dropped without consuming budget.
        let wrong_topic = signed_inner_v2(&sender, REVOCATION_V3_TOPIC, &valid_inner);
        assert_eq!(classify_v4(&guard, &wrong_topic, NOW), Verdict::Drop);

        // Forged inner envelope is dropped.
        let valid_wire = signed_inner_v2(&sender, crate::REVOCATION_V4_TOPIC, &valid_inner);
        let forged_env = forged_copy_1877(&valid_wire);
        assert_eq!(classify_v4(&guard, &forged_env, NOW), Verdict::Drop);

        // Oversized and malformed inner payloads are dropped.
        let oversized = signed_inner_v2(
            &sender,
            crate::REVOCATION_V4_TOPIC,
            &Bytes::from(vec![0u8; MAX_REVOCATION_V4_PAYLOAD_BYTES + 1]),
        );
        assert_eq!(classify_v4(&guard, &oversized, NOW), Verdict::Drop);

        let mut trailing = valid_inner.to_vec();
        trailing.push(0xAA);
        let trailing_wire =
            signed_inner_v2(&sender, crate::REVOCATION_V4_TOPIC, &Bytes::from(trailing));
        assert_eq!(classify_v4(&guard, &trailing_wire, NOW), Verdict::Drop);

        // Bad inner signature is dropped and cached as forged.
        let mut tampered = commitment;
        tampered.signature[0] ^= 0xFF;
        let tampered_inner = Bytes::from(
            SuccessionWireRecord::NextKeyCommitment(tampered)
                .encode()
                .unwrap(),
        );
        let tampered_wire = signed_inner_v2(&sender, crate::REVOCATION_V4_TOPIC, &tampered_inner);
        assert_eq!(classify_v4(&guard, &tampered_wire, NOW), Verdict::Drop);
        assert_eq!(classify_v4(&guard, &tampered_wire, NOW), Verdict::Drop);

        // Expired agent cert is dropped.
        let (a1, a2) = (
            AgentKeypair::generate().unwrap(),
            AgentKeypair::generate().unwrap(),
        );
        let expired_cert =
            AgentCertificate::issue_with_expiry(&o1, &a1, Some(NOW - 10_000)).unwrap();
        let succ =
            AgentKeySuccession::issue(&o1, a1.agent_id(), &a2, 1, 100, "rotate".into()).unwrap();
        let expired_inner = Bytes::from(
            SuccessionWireRecord::AgentSuccession {
                succession: succ,
                owner_cert: expired_cert,
            }
            .encode()
            .unwrap(),
        );
        let expired_wire = signed_inner_v2(&sender, crate::REVOCATION_V4_TOPIC, &expired_inner);
        assert_eq!(classify_v4(&guard, &expired_wire, NOW), Verdict::Drop);

        // Genuine record still forwards; replay drops.
        assert_eq!(classify_v4(&guard, &valid_wire, NOW), Verdict::Forward);
        assert_eq!(classify_v4(&guard, &valid_wire, NOW), Verdict::Drop);

        // Flooding distinct valid records from one author past the window cap
        // becomes DeliverOnly.
        let flooder = signing_context();
        for i in 0..MAX_V4_RECORDS_PER_AUTHOR {
            let c =
                NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), u64::from(i) + 10, 100)
                    .unwrap();
            let inner = Bytes::from(SuccessionWireRecord::NextKeyCommitment(c).encode().unwrap());
            let wire = signed_inner_v2(&flooder, crate::REVOCATION_V4_TOPIC, &inner);
            assert_eq!(classify_v4(&guard, &wire, NOW), Verdict::Forward);
        }
        let extra_c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 999, 100).unwrap();
        let extra_inner = Bytes::from(
            SuccessionWireRecord::NextKeyCommitment(extra_c)
                .encode()
                .unwrap(),
        );
        let extra_wire = signed_inner_v2(&flooder, crate::REVOCATION_V4_TOPIC, &extra_inner);
        assert_eq!(classify_v4(&guard, &extra_wire, NOW), Verdict::DeliverOnly);
    }
}
