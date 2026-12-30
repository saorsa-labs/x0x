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

const AUTHOR_CONTENT_KEY_TAG: &[u8] = b"x0x-storm-revocation-author-content-v1";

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

/// The last time one author's exact content was let through to this node.
#[derive(Debug, Clone, Copy)]
struct Passed {
    at: u64,
    forwarded: bool,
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
    /// Replay key of the content from any author.
    content: [u8; 32],
    /// Replay key of the content from this author.
    author_content: [u8; 32],
    body: Body,
}

enum Outcome {
    Forward,
    /// Over a limit, or of no use to other nodes.
    Hold,
    /// This node already handled the content.
    Repeat,
    /// Every checked record has a bad signature.
    Forged,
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
    author_contents: FifoMap<[u8; 32], Passed>,
    authors: FifoMap<[u8; 32], AuthorBudget>,
    unsigned: Allowance,
}

impl Default for RevocationGuard {
    fn default() -> Self {
        Self {
            known_records: FifoMap::new(MAX_TRACKED_RECORDS),
            known_pairs: FifoMap::new(MAX_TRACKED_RECORDS),
            forwarded_contents: FifoMap::new(MAX_TRACKED_CONTENTS),
            author_contents: FifoMap::new(MAX_TRACKED_CONTENTS),
            authors: FifoMap::new(MAX_TRACKED_AUTHORS),
            unsigned: Allowance::default(),
        }
    }
}

impl RevocationGuard {
    fn is_repeat(&self, wire: &RevocationWire, now_unix: u64) -> bool {
        self.forwarded_contents
            .get(&wire.content)
            .is_some_and(|at| within(*at, now_unix, INNER_REPLAY_WINDOW))
            || self
                .author_contents
                .get(&wire.author_content)
                .is_some_and(|passed| {
                    let window = if passed.forwarded {
                        RESEND_WINDOW
                    } else {
                        INNER_REPLAY_WINDOW
                    };
                    within(passed.at, now_unix, window)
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
        let forwarded = matches!(outcome, Outcome::Forward);
        if forwarded {
            self.forwarded_contents.insert(wire.content, now_unix);
            if let Some(author) = wire.author {
                self.authors.get_or_default(author).last_forward = Some(now_unix);
            }
        }
        self.author_contents.insert(
            wire.author_content,
            Passed {
                at: now_unix,
                forwarded,
            },
        );
        outcome
    }

    fn plan(&mut self, wire: &RevocationWire, now_unix: u64) -> Plan {
        if self.is_repeat(wire, now_unix) {
            return Plan::Done(Outcome::Repeat);
        }
        let lane = match &wire.body {
            Body::Opaque => Some(Lane::Opaque),
            Body::Inert => None,
            Body::EmptySetStatement => Some(Lane::Resend),
            Body::Records { facts, .. } => {
                let unseen: Vec<usize> = facts
                    .iter()
                    .enumerate()
                    .filter(|(_, facts)| facts.applicable && !self.covers(facts))
                    .map(|(index, _)| index)
                    .collect();
                if unseen.is_empty() {
                    facts
                        .iter()
                        .any(|facts| self.covers(facts))
                        .then_some(Lane::Resend)
                } else if self.take(wire.author, Lane::Novel, now_unix) {
                    return Plan::Verify(unseen);
                } else {
                    None
                }
            }
        };
        let outcome = if lane.is_some_and(|lane| self.take(wire.author, lane, now_unix)) {
            Outcome::Forward
        } else {
            Outcome::Hold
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
        for facts in verified.iter().filter_map(|index| facts.get(*index)) {
            self.remember(facts);
        }
        // Another thread can have forwarded the content during the checks.
        if self.is_repeat(wire, now_unix) {
            return Outcome::Repeat;
        }
        let outcome = if !verified.is_empty() {
            Outcome::Forward
        } else if facts.iter().any(|facts| self.covers(facts)) {
            Outcome::Hold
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
    let body = read_body(topic, inner, now_unix);
    let statement = matches!(body, Body::EmptySetStatement).then_some(inner);
    let content = broadcast_replay_key(author, inner, statement);
    let author_content = author.map_or(content, |author| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(AUTHOR_CONTENT_KEY_TAG);
        hasher.update(&author);
        hasher.update(&content);
        *hasher.finalize().as_bytes()
    });
    Some(RevocationWire {
        author,
        content,
        author_content,
        body,
    })
}

fn read_body(topic: &str, inner: &[u8], now_unix: u64) -> Body {
    if inner.len() > crate::revocation::MAX_REVOCATION_PAYLOAD_BYTES {
        return Body::Inert;
    }
    let Ok(batch) = crate::revocation::decode_revocation_batch_for_relay(inner) else {
        return Body::Opaque;
    };
    if batch.has_unknown_variant {
        return Body::Opaque;
    }
    if batch.records.is_empty() {
        let statement = BatchRound::Part(crate::revocation::empty_set_statement_marker());
        return if batch.round == statement {
            Body::EmptySetStatement
        } else {
            Body::Inert
        };
    }
    let carrier = crate::revocation::carrier_for_topic(topic);
    let facts = batch
        .records
        .iter()
        .map(|record| RecordFacts {
            hash: record.record_hash(),
            pair: record.pair_key(),
            rank: record.rank_at(now_unix),
            applicable: crate::revocation::subject_carrier(&record.subject) == carrier
                && record.revoked_at_is_credible(now_unix)
                && !matches!(
                    &record.subject,
                    RevokedSubject::ShareGrant(grant) if grant.gc_eligible_at(now_unix)
                ),
        })
        .collect();
    Body::Records {
        records: batch.records,
        facts,
    }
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
///   `Forward`, once per author and [`RESEND_WINDOW`].
/// - Content that this node already let through: `Drop`. `DeliverOnly` would
///   leave it in the PlumTree cache, and anti-entropy and IWANT serve that
///   cache to the next hop. Only a daemon that waits for a resync still gets
///   the copy, because it can need a second one from its authority.
/// - Over a budget: `DeliverOnly`. No signed envelope: `Drop`, because no
///   receiver delivers it (#1114).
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
        Outcome::Repeat if wire.author.is_some() && waits_for_resync() => Verdict::DeliverOnly,
        Outcome::Hold | Outcome::Repeat | Outcome::Forged => Verdict::Drop,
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
        for (topic, record) in [
            (REVOCATION_TOPIC, sign_binding_revocation(NOW)),
            (REVOCATION_TOPIC, sign_agent_self_revocation(far_future)),
            (
                REVOCATION_V3_TOPIC,
                sign_share_grant_revocation(NOW - 10_000, expired),
            ),
        ] {
            let relay = Relay::new(topic);
            let wire = wrap_revocation_batch(&sender, topic, &[record]);
            assert_eq!(relay.classify(&wire, NOW), Verdict::DeliverOnly, "{topic}");
            assert_eq!(relay.classify(&wire, NOW + 1), Verdict::Drop, "{topic}");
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
            assert!(guard.author_contents.map.is_empty());
            assert!(guard.forwarded_contents.map.is_empty());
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
        assert_eq!(
            relay.guard.lock().unwrap().known_records.map.len(),
            MAX_UNSIGNED_PER_WINDOW as usize,
            "a raw flood cannot turn over the record table"
        );
        let signed = wrap_revocation_batch(
            &signing_context(),
            REVOCATION_TOPIC,
            &[sign_agent_self_revocation(NOW)],
        );
        assert_eq!(relay.classify(&signed, NOW), Verdict::Forward);
        assert_eq!(relay.classify(&raw(), NOW + 60), Verdict::Forward);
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
            guard.author_contents.insert(
                key(n),
                Passed {
                    at: NOW,
                    forwarded: true,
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
        assert_eq!(guard.author_contents.map.len(), MAX_TRACKED_CONTENTS);
        assert_eq!(guard.author_contents.order.len(), MAX_TRACKED_CONTENTS);
    }

    #[test]
    fn signature_checks_per_batch_are_bounded() {
        let checked = |records: &[RevocationRecord]| {
            let Body::Records { records, facts } = read_body(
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
}
