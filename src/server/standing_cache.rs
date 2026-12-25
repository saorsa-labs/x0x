//! #2870: trust decisions reused while the daemon builds one page.
//!
//! A [`StandingCache`] lives for one request, page or replay and is never
//! shared. Each trust question is a [`StandingDomain`] with its own key and
//! answer types and its own map, so an answer to one question cannot be read
//! as the answer to another. Live delivery must not use this cache: a
//! revocation has to take effect on the next live frame.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::time::Duration;

use tokio::time::Instant;

use super::publisher_policy::{evaluate_publisher_trust, EVIDENCE_POLL, EVIDENCE_WAIT};
use super::sender_standing::{evaluate_sender_standing, GroupRowSender, SenderStanding};
use super::state::AppState;
use crate::identity::AgentId;

/// Longest age of a reused decision, measured from the start of its
/// evaluation. It bounds how long a slow page can miss a trust change, and it
/// exceeds [`EVIDENCE_WAIT`] so a decision that had to wait is still reusable.
const STANDING_TTL: Duration = Duration::from_secs(2);

/// Result of one trust evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::server) enum Evaluated<T> {
    /// Every authority the decision needs was read.
    Definitive(T),
    /// Fail-closed answer: evidence was busy, or revocation state is waiting
    /// for a resync. The next evaluation may differ, so it is never cached.
    Transient(T),
}

impl<T> Evaluated<T> {
    pub(in crate::server) fn new(value: T, transient: bool) -> Self {
        if transient {
            Self::Transient(value)
        } else {
            Self::Definitive(value)
        }
    }

    pub(in crate::server) fn into_inner(self) -> T {
        match self {
            Self::Definitive(value) | Self::Transient(value) => value,
        }
    }
}

/// One trust question.
trait StandingDomain {
    /// Everything about the caller and the sender that the answer depends on.
    type Key: Eq + Hash;
    type Standing: Copy;
}

/// Standing of a group row's sender for one reader. It counts DM grants, so
/// it says nothing about trust as a topic publisher.
enum DmAdmission {}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DmAdmissionKey {
    sender: GroupRowSender,
    target: Option<AgentId>,
}

impl StandingDomain for DmAdmission {
    type Key = DmAdmissionKey;
    type Standing = SenderStanding;
}

/// Whether an agent is a trusted topic publisher.
enum TrustedPublisher {}

impl StandingDomain for TrustedPublisher {
    type Key = AgentId;
    type Standing = bool;
}

struct DomainCache<D: StandingDomain> {
    entries: HashMap<D::Key, (D::Standing, Instant)>,
}

impl<D: StandingDomain> Default for DomainCache<D> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }
}

impl<D: StandingDomain> DomainCache<D> {
    async fn get_or_evaluate<F, Fut>(&mut self, key: D::Key, evaluate: F) -> Evaluated<D::Standing>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Evaluated<D::Standing>>,
    {
        let started = Instant::now();
        if let Some((standing, evaluated_at)) = self.entries.get(&key) {
            if started.duration_since(*evaluated_at) < STANDING_TTL {
                return Evaluated::Definitive(*standing);
            }
        }
        let evaluated = evaluate().await;
        if let Evaluated::Definitive(standing) = evaluated {
            self.entries.insert(key, (standing, started));
        }
        evaluated
    }
}

/// Trust decisions of one page, by domain.
pub(in crate::server) struct StandingCache {
    dm_admission: DomainCache<DmAdmission>,
    trusted_publisher: DomainCache<TrustedPublisher>,
    /// What is left of the time this page may wait for busy evidence while
    /// tagging rows. Busy results are not cached, so without this a page of
    /// rows from one busy sender would wait once per row.
    tag_wait: Duration,
}

impl Default for StandingCache {
    fn default() -> Self {
        Self {
            dm_admission: DomainCache::default(),
            trusted_publisher: DomainCache::default(),
            tag_wait: EVIDENCE_WAIT,
        }
    }
}

impl StandingCache {
    /// [`evaluate_sender_standing`], reused within this page.
    ///
    /// Once the page has used up its wait for busy evidence, each further
    /// sender still gets one short attempt, so tags recover as soon as the
    /// evidence does.
    pub(in crate::server) async fn sender_standing(
        &mut self,
        state: &AppState,
        sender: &GroupRowSender,
        target: Option<&AgentId>,
    ) -> SenderStanding {
        let key = DmAdmissionKey {
            sender: sender.clone(),
            target: target.copied(),
        };
        let wait = self.tag_wait;
        let started = Instant::now();
        let evaluated = self
            .dm_admission
            .get_or_evaluate(key, || async move {
                let evaluation = evaluate_sender_standing(state, sender, target, wait);
                if wait.is_zero() {
                    tokio::time::timeout(EVIDENCE_POLL, evaluation)
                        .await
                        .unwrap_or(Evaluated::Transient(SenderStanding::Stranger))
                } else {
                    evaluation.await
                }
            })
            .await;
        if matches!(evaluated, Evaluated::Transient(_)) {
            self.tag_wait = wait.saturating_sub(started.elapsed());
        }
        evaluated.into_inner()
    }

    /// [`evaluate_publisher_trust`], reused within this page. Unlike a tag, a
    /// refusal here drops the row, so every busy sender gets the full wait.
    pub(in crate::server) async fn publisher_is_trusted(
        &mut self,
        state: &AppState,
        sender: &AgentId,
    ) -> bool {
        self.trusted_publisher
            .get_or_evaluate(*sender, || evaluate_publisher_trust(state, sender))
            .await
            .into_inner()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const ALICE: AgentId = AgentId([0xA1; 32]);
    const BOB: AgentId = AgentId([0xB0; 32]);

    async fn lookup(
        cache: &mut DomainCache<TrustedPublisher>,
        sender: AgentId,
        calls: &Cell<u32>,
        answer: Evaluated<bool>,
    ) -> bool {
        cache
            .get_or_evaluate(sender, || async {
                calls.set(calls.get() + 1);
                answer
            })
            .await
            .into_inner()
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_sender_on_one_page_is_evaluated_once() {
        let mut cache = DomainCache::default();
        let calls = Cell::new(0);
        for _ in 0..5 {
            assert!(lookup(&mut cache, ALICE, &calls, Evaluated::Definitive(true)).await);
        }
        assert_eq!(calls.get(), 1);
        for _ in 0..5 {
            assert!(!lookup(&mut cache, BOB, &calls, Evaluated::Definitive(false)).await);
        }
        assert_eq!(calls.get(), 2, "a definitive refusal is reused too");
    }

    #[tokio::test(start_paused = true)]
    async fn transient_result_is_not_cached() {
        let mut cache = DomainCache::default();
        let calls = Cell::new(0);
        assert!(!lookup(&mut cache, ALICE, &calls, Evaluated::Transient(false)).await);
        assert!(!lookup(&mut cache, ALICE, &calls, Evaluated::Transient(false)).await);
        assert_eq!(calls.get(), 2);
        assert!(lookup(&mut cache, ALICE, &calls, Evaluated::Definitive(true)).await);
        assert_eq!(calls.get(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_entry_is_evaluated_again() {
        let mut cache = DomainCache::default();
        let calls = Cell::new(0);
        assert!(lookup(&mut cache, ALICE, &calls, Evaluated::Definitive(true)).await);
        tokio::time::advance(STANDING_TTL - Duration::from_millis(1)).await;
        assert!(lookup(&mut cache, ALICE, &calls, Evaluated::Definitive(false)).await);
        assert_eq!(calls.get(), 1);
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(!lookup(&mut cache, ALICE, &calls, Evaluated::Definitive(false)).await);
        assert_eq!(calls.get(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn age_counts_from_the_start_of_the_evaluation() {
        let mut cache = DomainCache::<TrustedPublisher>::default();
        let calls = Cell::new(0);
        cache
            .get_or_evaluate(ALICE, || async {
                tokio::time::sleep(STANDING_TTL).await;
                Evaluated::Definitive(true)
            })
            .await;
        assert!(!lookup(&mut cache, ALICE, &calls, Evaluated::Definitive(false)).await);
        assert_eq!(calls.get(), 1);
    }
}
