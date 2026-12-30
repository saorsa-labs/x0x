use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use saorsa_gossip_membership::{
    HyParViewMessage, Membership, MembershipConfig, MembershipProtocolMessage, JOIN_MAX_ATTEMPTS,
};
use saorsa_gossip_transport::GossipStreamType;
use saorsa_gossip_types::PeerId as GossipPeerId;

use super::*;

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn peer(byte: u8) -> ant_quic::PeerId {
    ant_quic::PeerId([byte; 32])
}

fn plan(admitted: usize, pending: usize, lost: usize) -> JoinSeedPlan {
    JoinSeedPlan {
        seeds: Vec::new(),
        admitted_peers: admitted,
        suppressed: 0,
        plane_unresolved: pending,
        not_connected: lost,
    }
}

#[derive(Debug, Clone, Copy)]
enum FakeDial {
    Fail(Duration),
    Answer(Duration, ant_quic::PeerId, Option<PeerAdmission>),
}

#[derive(Debug, Clone, Copy)]
enum FakeSend {
    Sent,
    Fail,
    Lost,
    Slow(Duration),
}

#[derive(Default)]
struct FakeState {
    verdicts: HashMap<ant_quic::PeerId, PeerAdmission>,
    dial_plan: HashMap<SocketAddr, Vec<FakeDial>>,
    send_plan: HashMap<ant_quic::PeerId, Vec<FakeSend>>,
    dials: Vec<(SocketAddr, Instant)>,
    join_sends: Vec<(ant_quic::PeerId, Instant)>,
    reads: usize,
    slow_reads_after: Option<(usize, Duration)>,
    recover_after_loss: Vec<ant_quic::PeerId>,
}

#[derive(Default)]
struct Fake {
    state: Mutex<FakeState>,
}

impl Fake {
    fn set(&self, peer: ant_quic::PeerId, verdict: PeerAdmission) {
        self.state.lock().unwrap().verdicts.insert(peer, verdict);
    }

    fn plan_dials(&self, addr: SocketAddr, dials: Vec<FakeDial>) {
        self.state.lock().unwrap().dial_plan.insert(addr, dials);
    }

    fn plan_sends(&self, peer: ant_quic::PeerId, sends: Vec<FakeSend>) {
        self.state.lock().unwrap().send_plan.insert(peer, sends);
    }

    fn slow_reads_after(&self, reads: usize, took: Duration) {
        self.state.lock().unwrap().slow_reads_after = Some((reads, took));
    }

    fn recover_after_loss(&self, peer: ant_quic::PeerId) {
        self.state.lock().unwrap().recover_after_loss.push(peer);
    }

    fn dials_to(&self, target: SocketAddr) -> Vec<Instant> {
        let state = self.state.lock().unwrap();
        state
            .dials
            .iter()
            .filter(|(addr, _)| *addr == target)
            .map(|(_, at)| *at)
            .collect()
    }

    fn sends_to(&self, target: ant_quic::PeerId) -> usize {
        let state = self.state.lock().unwrap();
        state
            .join_sends
            .iter()
            .filter(|(peer, _)| *peer == target)
            .count()
    }
}

fn next<T: Copy>(plan: Option<&Vec<T>>, earlier: usize) -> Option<T> {
    let plan = plan?;
    plan.get(earlier.min(plan.len().saturating_sub(1))).copied()
}

fn is_join_frame(data: &[u8]) -> bool {
    matches!(
        postcard::from_bytes::<MembershipProtocolMessage>(data),
        Ok(MembershipProtocolMessage::HyParView(
            HyParViewMessage::Join { .. }
        ))
    )
}

#[async_trait::async_trait]
impl SeedAdmission for Fake {
    async fn admission(&self, peer: &ant_quic::PeerId) -> PeerAdmission {
        let slow = {
            let mut state = self.state.lock().unwrap();
            state.reads += 1;
            state
                .slow_reads_after
                .filter(|(fast, _)| state.reads > *fast)
                .map(|(_, took)| took)
        };
        if let Some(took) = slow {
            tokio::time::sleep(took).await;
        }
        let mut state = self.state.lock().unwrap();
        let verdict = state
            .verdicts
            .get(peer)
            .copied()
            .unwrap_or(PeerAdmission::NotConnected);
        if verdict == PeerAdmission::NotConnected {
            if let Some(at) = state.recover_after_loss.iter().position(|p| p == peer) {
                state.recover_after_loss.remove(at);
                state.verdicts.insert(*peer, PeerAdmission::Admitted);
            }
        }
        verdict
    }
}

#[async_trait::async_trait]
impl GossipTransport for Fake {
    async fn dial(&self, _peer: GossipPeerId, _addr: SocketAddr) -> anyhow::Result<()> {
        Ok(())
    }

    async fn dial_bootstrap(&self, addr: SocketAddr) -> anyhow::Result<GossipPeerId> {
        let outcome = {
            let mut state = self.state.lock().unwrap();
            let earlier = state.dials.iter().filter(|(a, _)| *a == addr).count();
            state.dials.push((addr, Instant::now()));
            next(state.dial_plan.get(&addr), earlier)
        };
        match outcome {
            None => Err(anyhow::anyhow!("no route")),
            Some(FakeDial::Fail(took)) => {
                tokio::time::sleep(took).await;
                Err(anyhow::anyhow!("dial failed"))
            }
            Some(FakeDial::Answer(took, answered, verdict)) => {
                tokio::time::sleep(took).await;
                if let Some(verdict) = verdict {
                    self.set(answered, verdict);
                }
                Ok(GossipPeerId::new(answered.0))
            }
        }
    }

    async fn listen(&self, _bind: SocketAddr) -> anyhow::Result<()> {
        Ok(())
    }

    async fn close(&self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn send_to_peer(
        &self,
        peer: GossipPeerId,
        _stream_type: GossipStreamType,
        data: Bytes,
    ) -> anyhow::Result<()> {
        if !is_join_frame(&data) {
            return Ok(());
        }
        let seed = ant_quic::PeerId(peer.to_bytes());
        let outcome = {
            let mut state = self.state.lock().unwrap();
            let earlier = state.join_sends.iter().filter(|(p, _)| *p == seed).count();
            state.join_sends.push((seed, Instant::now()));
            next(state.send_plan.get(&seed), earlier).unwrap_or(FakeSend::Sent)
        };
        match outcome {
            FakeSend::Sent => Ok(()),
            FakeSend::Fail => Err(anyhow::anyhow!("send failed")),
            FakeSend::Lost => {
                self.set(seed, PeerAdmission::NotConnected);
                Err(anyhow::anyhow!("peer not connected"))
            }
            FakeSend::Slow(took) => {
                tokio::time::sleep(took).await;
                Ok(())
            }
        }
    }

    async fn receive_message(&self) -> anyhow::Result<(GossipPeerId, GossipStreamType, Bytes)> {
        Err(anyhow::anyhow!("fake transport has no receive queue"))
    }

    fn local_peer_id(&self) -> GossipPeerId {
        GossipPeerId::new([0xEE; 32])
    }
}

fn fake() -> Arc<Fake> {
    Arc::new(Fake::default())
}

fn membership(fake: &Arc<Fake>) -> HyParViewMembership<Fake> {
    HyParViewMembership::new(
        GossipPeerId::new([0xEE; 32]),
        MembershipConfig::default(),
        Arc::clone(fake),
    )
}

fn active(membership: &HyParViewMembership<Fake>) -> Vec<ant_quic::PeerId> {
    membership
        .active_view()
        .into_iter()
        .map(|peer| ant_quic::PeerId(peer.to_bytes()))
        .collect()
}

fn candidates(records: &[(SocketAddr, ant_quic::PeerId)]) -> JoinCandidates {
    let mut candidates = JoinCandidates::default();
    candidates.extend(records.iter().copied());
    candidates
}

fn candidates_for_seeds(
    bootstrap: &[SocketAddr],
    pins: &'static [crate::network::SeedPeerPin],
    records: &[(SocketAddr, ant_quic::PeerId)],
) -> JoinCandidates {
    let mut candidates = JoinCandidates::with_seed_index(SeedIndex::new(bootstrap, pins));
    candidates.extend(records.iter().copied());
    candidates
}

async fn join(
    candidates: &mut JoinCandidates,
    fake: &Arc<Fake>,
    membership: &HyParViewMembership<Fake>,
    shutdown: &CancellationToken,
) -> JoinOutcome {
    candidates
        .join_overlay(membership, fake.as_ref(), shutdown)
        .await
}

fn backoff_ms(attempts: usize) -> u64 {
    let mut delay = 100_u64;
    let mut total = 0;
    for _ in 0..attempts {
        total += delay;
        delay = (delay * 2).min(30_000);
    }
    total
}

#[test]
fn plan_keeps_only_admitted_candidates_in_dial_order() {
    let candidates = [
        (addr(6483), peer(1)),
        (addr(5483), peer(2)),
        (addr(443), peer(3)),
        (addr(5484), peer(4)),
        (addr(5485), peer(5)),
    ];
    let verdicts = [
        PeerAdmission::Suppressed,
        PeerAdmission::Admitted,
        PeerAdmission::PlanePending,
        PeerAdmission::NotConnected,
        PeerAdmission::Admitted,
    ];
    let plan = plan_join_seeds(&candidates, &verdicts, &SeedIndex::default());
    assert_eq!(plan.seeds, vec![addr(5483), addr(5485)]);
    assert_eq!(plan.admitted_peers, 2);
    assert_eq!(plan.suppressed, 1);
    assert_eq!(plan.plane_unresolved, 1);
    assert_eq!(plan.not_connected, 1);
}

#[test]
fn plan_lists_each_admitted_address_once() {
    let candidates = [(addr(5483), peer(2)), (addr(5483), peer(2))];
    let verdicts = [PeerAdmission::Admitted, PeerAdmission::Admitted];
    assert_eq!(
        plan_join_seeds(&candidates, &verdicts, &SeedIndex::default()).seeds,
        vec![addr(5483)]
    );
}

fn ip_addr(last_octet: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([198, 51, 100, last_octet], port))
}

#[test]
fn plan_counts_a_peer_dialled_at_two_addresses_once() {
    let a = ip_addr(1, 5483);
    let b = ip_addr(2, 443);
    let candidates = [(a, peer(2)), (b, peer(2))];
    let verdicts = [PeerAdmission::Admitted, PeerAdmission::Admitted];
    let plan = plan_join_seeds(&candidates, &verdicts, &SeedIndex::default());
    assert_eq!(plan.seeds, vec![a, b]);
    assert_eq!(plan.admitted_peers, 1);
}

#[test]
fn plan_deduplicates_443_and_5483_on_same_ip_preferring_443() {
    let p443 = ip_addr(10, 443);
    let p5483 = ip_addr(10, 5483);
    let other = ip_addr(20, 5483);
    let seeds = SeedIndex::new(&[p443, p5483, other], &[]);

    // :443 first, :5483 second -> keeps :443 and counts 1 host.
    let plan = plan_join_seeds(
        &[(p443, peer(1)), (p5483, peer(2)), (other, peer(3))],
        &[
            PeerAdmission::Admitted,
            PeerAdmission::Admitted,
            PeerAdmission::Admitted,
        ],
        &seeds,
    );
    assert_eq!(plan.seeds, vec![p443, other]);
    assert_eq!(plan.admitted_peers, 2);

    // :5483 first, :443 second -> upgrades to :443 and still counts 1 host.
    let plan = plan_join_seeds(
        &[(p5483, peer(2)), (p443, peer(1))],
        &[PeerAdmission::Admitted, PeerAdmission::Admitted],
        &seeds,
    );
    assert_eq!(plan.seeds, vec![p443]);
    assert_eq!(plan.admitted_peers, 1);

    // Fallback: when :443 is not connected, :5483 on the same IP is kept.
    let plan = plan_join_seeds(
        &[(p443, peer(1)), (p5483, peer(2))],
        &[PeerAdmission::NotConnected, PeerAdmission::Admitted],
        &seeds,
    );
    assert_eq!(plan.seeds, vec![p5483]);
    assert_eq!(plan.admitted_peers, 1);
    assert_eq!(plan.not_connected, 1);

    // Dual-stack pinned seed: IPv4 :443 and IPv6 :5483 of the same host dedupe to 1.
    let nyc_v4_443: SocketAddr = "142.93.199.50:443".parse().unwrap();
    let nyc_v6_5483: SocketAddr = "[2604:a880:400:d1:0:3:7db3:f001]:5483".parse().unwrap();
    let pinned_seeds = SeedIndex::new(
        &[nyc_v4_443, nyc_v6_5483],
        crate::network::SEED_PEER_ID_PINS,
    );
    let plan = plan_join_seeds(
        &[(nyc_v6_5483, peer(10)), (nyc_v4_443, peer(11))],
        &[PeerAdmission::Admitted, PeerAdmission::Admitted],
        &pinned_seeds,
    );
    assert_eq!(plan.seeds, vec![nyc_v4_443]);
    assert_eq!(plan.admitted_peers, 1);

    // Unrelated non-seed peers sharing an IP on ports 443 and 5483 must NOT collapse.
    let nat_443 = ip_addr(99, 443);
    let nat_5483 = ip_addr(99, 5483);
    let plan = plan_join_seeds(
        &[(nat_443, peer(20)), (nat_5483, peer(21))],
        &[PeerAdmission::Admitted, PeerAdmission::Admitted],
        &seeds,
    );
    assert_eq!(plan.seeds, vec![nat_443, nat_5483]);
    assert_eq!(plan.admitted_peers, 2);
}

#[test]
fn plan_with_only_a_refused_cross_plane_peer_has_no_seed() {
    let plan = plan_join_seeds(
        &[(addr(6483), peer(1))],
        &[PeerAdmission::Suppressed],
        &SeedIndex::default(),
    );
    assert!(plan.seeds.is_empty());
    assert_eq!(plan.suppressed, 1);
}

#[test]
fn a_new_answer_at_a_known_address_replaces_the_peer() {
    let first = ip_addr(1, 5483);
    let second = ip_addr(2, 443);
    let mut candidates = candidates(&[(first, peer(1))]);
    candidates.extend([(first, peer(2)), (second, peer(3))]);
    let records: Vec<(SocketAddr, ant_quic::PeerId)> = candidates
        .connected
        .iter()
        .map(|c| (c.addr, c.peer))
        .collect();
    assert_eq!(records, vec![(first, peer(2)), (second, peer(3))]);
}

#[tokio::test(start_paused = true)]
async fn extend_preserves_admitted_5483_when_unadmitted_or_refused_443_arrives() {
    let p443 = ip_addr(10, 443);
    let p5483 = ip_addr(10, 5483);
    let bootstrap = [p443, p5483];

    let fake = fake();
    fake.set(peer(2), PeerAdmission::Admitted);
    fake.set(peer(1), PeerAdmission::Suppressed);
    fake.plan_dials(
        p5483,
        vec![FakeDial::Answer(
            Duration::ZERO,
            peer(2),
            Some(PeerAdmission::Admitted),
        )],
    );
    let membership = membership(&fake);
    let shutdown = CancellationToken::new();

    // :5483 is already connected and admitted; a later refused :443 arrives.
    let mut cands = candidates_for_seeds(&bootstrap, &[], &[(p5483, peer(2))]);
    cands.extend([(p443, peer(1))]);

    // Usable count keeps the live :5483 host and drops the suppressed :443.
    assert_eq!(cands.usable(fake.as_ref(), &shutdown).await, Some(1));
    let plan = cands.settle(fake.as_ref(), 1, &shutdown).await;
    assert_eq!(plan.seeds, vec![p5483]);
    assert_eq!(plan.admitted_peers, 1);

    // A stale re-arrival of the already-refused :443 is ignored and never
    // displaces :5483.
    cands.extend([(p443, peer(1))]);
    assert_eq!(
        join(&mut cands, &fake, &membership, &shutdown).await,
        JoinOutcome::Joined(p5483)
    );
}

#[tokio::test(start_paused = true)]
async fn untried_seed_addrs_skips_live_hosts_but_exposes_5483_when_443_is_lost_or_refused() {
    let nyc_v4_443: SocketAddr = "142.93.199.50:443".parse().unwrap();
    let nyc_v6_443: SocketAddr = "[2604:a880:400:d1:0:3:7db3:f001]:443".parse().unwrap();
    let nyc_v4_5483: SocketAddr = "142.93.199.50:5483".parse().unwrap();
    let nyc_v6_5483: SocketAddr = "[2604:a880:400:d1:0:3:7db3:f001]:5483".parse().unwrap();
    let sfo_v4_443: SocketAddr = "147.182.234.192:443".parse().unwrap();
    let sfo_v4_5483: SocketAddr = "147.182.234.192:5483".parse().unwrap();
    let bootstrap = [
        nyc_v4_443,
        nyc_v6_443,
        nyc_v4_5483,
        nyc_v6_5483,
        sfo_v4_443,
        sfo_v4_5483,
    ];
    let shutdown = CancellationToken::new();

    // Live :443 on SFO excludes both SFO :443 and SFO :5483; lost :443 on NYC
    // excludes NYC's :443 listener (v4 & v6) while exposing NYC's :5483 fallback.
    let fake_lost = fake();
    fake_lost.set(peer(1), PeerAdmission::NotConnected);
    fake_lost.set(peer(2), PeerAdmission::Admitted);
    let mut cands = candidates_for_seeds(
        &bootstrap,
        crate::network::SEED_PEER_ID_PINS,
        &[(nyc_v4_443, peer(1)), (sfo_v4_443, peer(2))],
    );
    let remaining = cands
        .untried_seed_addrs(fake_lost.as_ref(), &bootstrap, &shutdown)
        .await
        .unwrap();
    assert_eq!(remaining, vec![nyc_v4_5483, nyc_v6_5483]);

    // Refused (Suppressed) :443 on NYC also exposes NYC :5483 fallback.
    let fake_refused = fake();
    fake_refused.set(peer(1), PeerAdmission::Suppressed);
    fake_refused.set(peer(2), PeerAdmission::Admitted);
    let mut cands_refused = candidates_for_seeds(
        &bootstrap,
        crate::network::SEED_PEER_ID_PINS,
        &[(nyc_v4_443, peer(1)), (sfo_v4_443, peer(2))],
    );
    let remaining_refused = cands_refused
        .untried_seed_addrs(fake_refused.as_ref(), &bootstrap, &shutdown)
        .await
        .unwrap();
    assert_eq!(remaining_refused, vec![nyc_v4_5483, nyc_v6_5483]);
}

#[test]
fn settle_waits_for_open_verdicts_below_the_target() {
    let zero = Duration::ZERO;
    assert!(!settled(&plan(0, 3, 0), 3, zero));
    assert!(!settled(&plan(2, 1, 0), 3, zero));
    assert!(settled(&plan(0, 0, 0), 3, zero));
    assert!(settled(&plan(3, 2, 0), 3, zero));
    assert!(settled(&plan(0, 0, 2), 3, zero));
    assert!(settled(&plan(0, 3, 0), 3, JOIN_SEED_VERDICT_WAIT));
}

#[test]
fn verdict_wait_covers_the_plane_legacy_grace() {
    assert!(JOIN_SEED_VERDICT_WAIT > PLANE_LEGACY_GRACE);
}

#[tokio::test(start_paused = true)]
async fn settle_ends_at_once_on_shutdown() {
    let fake = fake();
    fake.set(peer(1), PeerAdmission::PlanePending);
    let candidates = candidates(&[(addr(1), peer(1))]);
    let shutdown = CancellationToken::new();
    shutdown.cancel();
    let started = Instant::now();
    let plan = candidates.settle(fake.as_ref(), 3, &shutdown).await;
    assert_eq!(plan, JoinSeedPlan::default());
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn an_admitted_seed_joins_in_one_attempt() {
    let fake = fake();
    fake.set(peer(1), PeerAdmission::Admitted);
    fake.plan_dials(
        addr(1),
        vec![FakeDial::Answer(Duration::ZERO, peer(1), None)],
    );
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;

    assert_eq!(outcome, JoinOutcome::Joined(addr(1)));
    assert_eq!(fake.dials_to(addr(1)).len(), 1);
    assert_eq!(fake.sends_to(peer(1)), 1);
    assert_eq!(active(&membership), vec![peer(1)]);
    assert_eq!(
        membership
            .get_peer_addr(&GossipPeerId::new(peer(1).0))
            .await,
        Some(addr(1))
    );
}

#[tokio::test(start_paused = true)]
async fn no_candidate_means_no_join_attempt() {
    let fake = fake();
    let membership = membership(&fake);
    let mut candidates = JoinCandidates::default();
    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(outcome, JoinOutcome::NoSeed { attempts: 0 });
}

#[tokio::test(start_paused = true)]
async fn a_suppressed_candidate_gets_no_attempt() {
    let fake = fake();
    fake.set(peer(1), PeerAdmission::Suppressed);
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);
    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(outcome, JoinOutcome::NoSeed { attempts: 0 });
    assert!(fake.dials_to(addr(1)).is_empty());
    assert!(candidates.refused.contains(&addr(1)));
}

#[tokio::test(start_paused = true)]
async fn slow_dials_keep_the_old_attempt_budget() {
    let fake = fake();
    let mut dials = vec![FakeDial::Fail(Duration::from_secs(5)); JOIN_MAX_ATTEMPTS - 1];
    dials.push(FakeDial::Answer(
        Duration::from_secs(5),
        peer(1),
        Some(PeerAdmission::Admitted),
    ));
    fake.plan_dials(addr(1), dials);
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);
    let started = Instant::now();

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;

    assert_eq!(outcome, JoinOutcome::Joined(addr(1)));
    let dials = fake.dials_to(addr(1));
    assert_eq!(dials.len(), JOIN_MAX_ATTEMPTS);
    let tenth = dials[JOIN_MAX_ATTEMPTS - 1].duration_since(started);
    let floor = Duration::from_millis(45_000 + backoff_ms(JOIN_MAX_ATTEMPTS - 1));
    assert!(tenth >= floor, "{tenth:?}");
}

#[tokio::test(start_paused = true)]
async fn the_join_gives_up_after_the_old_budget() {
    let fake = fake();
    fake.plan_dials(addr(1), vec![FakeDial::Fail(Duration::ZERO)]);
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);
    let started = Instant::now();

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;

    assert_eq!(
        outcome,
        JoinOutcome::NoSeed {
            attempts: JOIN_MAX_ATTEMPTS
        }
    );
    assert_eq!(fake.dials_to(addr(1)).len(), JOIN_MAX_ATTEMPTS);
    let elapsed = started.elapsed();
    let base = backoff_ms(JOIN_MAX_ATTEMPTS);
    assert!(elapsed >= Duration::from_millis(base), "{elapsed:?}");
    assert!(
        elapsed <= Duration::from_millis(base + 10_128 + 100),
        "{elapsed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn failed_sends_do_not_grow_the_backoff() {
    let fake = fake();
    fake.set(peer(1), PeerAdmission::Admitted);
    let mut a = vec![FakeDial::Answer(Duration::ZERO, peer(1), None); JOIN_MAX_ATTEMPTS - 1];
    a.push(FakeDial::Fail(Duration::ZERO));
    fake.plan_dials(addr(1), a);
    fake.plan_sends(peer(1), vec![FakeSend::Fail]);
    fake.plan_dials(
        addr(2),
        vec![FakeDial::Answer(
            Duration::ZERO,
            peer(2),
            Some(PeerAdmission::Admitted),
        )],
    );
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1)), (addr(2), peer(2))]);

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;

    assert_eq!(outcome, JoinOutcome::Joined(addr(2)));
    let first = fake.dials_to(addr(1));
    assert_eq!(first.len(), JOIN_MAX_ATTEMPTS);
    assert_eq!(fake.sends_to(peer(1)), JOIN_MAX_ATTEMPTS - 1);
    let second = fake.dials_to(addr(2));
    assert_eq!(second.len(), 1);
    let waited = second[0].duration_since(first[JOIN_MAX_ATTEMPTS - 1]);
    assert!(
        waited >= Duration::from_millis(100) && waited <= Duration::from_millis(112),
        "{waited:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn an_exhausted_budget_is_not_renewed_after_a_failed_join() {
    let fake = fake();
    fake.plan_dials(addr(1), vec![FakeDial::Fail(Duration::ZERO)]);
    fake.plan_dials(
        addr(2),
        vec![FakeDial::Answer(
            Duration::ZERO,
            peer(2),
            Some(PeerAdmission::Admitted),
        )],
    );
    fake.plan_sends(peer(2), vec![FakeSend::Fail]);
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1)), (addr(2), peer(2))]);

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;

    assert_eq!(
        outcome,
        JoinOutcome::NoSeed {
            attempts: 2 * JOIN_MAX_ATTEMPTS
        }
    );
    assert_eq!(fake.dials_to(addr(1)).len(), JOIN_MAX_ATTEMPTS);
    assert_eq!(fake.dials_to(addr(2)).len(), JOIN_MAX_ATTEMPTS);
    assert_eq!(fake.sends_to(peer(2)), JOIN_MAX_ATTEMPTS);
}

#[tokio::test(start_paused = true)]
async fn an_interrupted_budget_continues_where_it_stopped() {
    let fake = fake();
    fake.plan_dials(addr(1), vec![FakeDial::Fail(Duration::ZERO)]);
    fake.plan_dials(
        addr(2),
        vec![FakeDial::Answer(Duration::ZERO, peer(2), None)],
    );
    fake.plan_sends(peer(2), vec![FakeSend::Fail]);
    let reconnect = {
        let fake = Arc::clone(&fake);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            fake.set(peer(2), PeerAdmission::Admitted);
        })
    };
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1)), (addr(2), peer(2))]);
    let started = Instant::now();

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;
    reconnect.await.unwrap();

    assert!(matches!(outcome, JoinOutcome::NoSeed { .. }), "{outcome:?}");
    let first = fake.dials_to(addr(1));
    assert_eq!(first.len(), JOIN_MAX_ATTEMPTS);
    let second = fake.dials_to(addr(2));
    assert_eq!(second.len(), JOIN_MAX_ATTEMPTS);
    let interrupted_at = started + Duration::from_secs(2);
    assert!(first.iter().any(|at| *at < interrupted_at));
    assert!(first.iter().any(|at| *at > second[0]));
}

#[tokio::test(start_paused = true)]
async fn a_seed_lost_at_the_join_handoff_keeps_one_budget() {
    let fake = fake();
    let mut dials = vec![FakeDial::Fail(Duration::ZERO); JOIN_MAX_ATTEMPTS - 1];
    dials.push(FakeDial::Answer(
        Duration::ZERO,
        peer(1),
        Some(PeerAdmission::Admitted),
    ));
    fake.plan_dials(addr(1), dials);
    fake.plan_sends(peer(1), vec![FakeSend::Lost]);
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;

    assert_eq!(
        outcome,
        JoinOutcome::NoSeed {
            attempts: JOIN_MAX_ATTEMPTS
        }
    );
    assert_eq!(fake.dials_to(addr(1)).len(), JOIN_MAX_ATTEMPTS);
    assert_eq!(fake.sends_to(peer(1)), 1);
    assert!(active(&membership).is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_early_handoff_loss_keeps_one_budget() {
    let fake = fake();
    fake.plan_dials(
        addr(1),
        vec![
            FakeDial::Answer(Duration::ZERO, peer(1), Some(PeerAdmission::Admitted)),
            FakeDial::Fail(Duration::ZERO),
        ],
    );
    fake.plan_sends(peer(1), vec![FakeSend::Lost]);
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;

    assert!(matches!(outcome, JoinOutcome::NoSeed { .. }), "{outcome:?}");
    assert_eq!(fake.dials_to(addr(1)).len(), JOIN_MAX_ATTEMPTS);
    assert_eq!(fake.sends_to(peer(1)), 1);
}

#[tokio::test(start_paused = true)]
async fn a_failed_send_is_retried_at_once() {
    let fake = fake();
    fake.set(peer(1), PeerAdmission::Admitted);
    fake.plan_dials(
        addr(1),
        vec![FakeDial::Answer(Duration::ZERO, peer(1), None)],
    );
    fake.plan_sends(peer(1), vec![FakeSend::Fail, FakeSend::Sent]);
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);
    let started = Instant::now();

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;

    assert_eq!(outcome, JoinOutcome::Joined(addr(1)));
    assert_eq!(fake.dials_to(addr(1)).len(), 2);
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn a_candidate_is_dropped_as_soon_as_it_is_suppressed() {
    let fake = fake();
    fake.plan_dials(addr(1), vec![FakeDial::Fail(Duration::ZERO)]);
    fake.plan_dials(
        addr(2),
        vec![FakeDial::Answer(
            Duration::ZERO,
            peer(2),
            Some(PeerAdmission::Admitted),
        )],
    );
    let refusal = {
        let fake = Arc::clone(&fake);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            fake.set(peer(1), PeerAdmission::Suppressed);
        })
    };
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1)), (addr(2), peer(2))]);
    let started = Instant::now();

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;
    refusal.await.unwrap();

    assert_eq!(outcome, JoinOutcome::Joined(addr(2)));
    let suppressed_at = started + Duration::from_secs(2);
    assert!(fake.dials_to(addr(1)).iter().all(|at| *at < suppressed_at));
    let second = fake.dials_to(addr(2));
    assert_eq!(second.len(), 1);
    assert!(second[0] <= suppressed_at + JOIN_SEED_VERDICT_POLL);
    assert!(candidates.refused.contains(&addr(1)));
}

#[tokio::test(start_paused = true)]
async fn an_open_verdict_gets_the_join_only_when_admitted() {
    let fake = fake();
    fake.set(peer(1), PeerAdmission::PlanePending);
    fake.plan_dials(
        addr(1),
        vec![FakeDial::Answer(Duration::ZERO, peer(1), None)],
    );
    let grace = {
        let fake = Arc::clone(&fake);
        tokio::spawn(async move {
            tokio::time::sleep(PLANE_LEGACY_GRACE).await;
            fake.set(peer(1), PeerAdmission::Admitted);
        })
    };
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);
    let started = Instant::now();

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;
    grace.await.unwrap();

    assert_eq!(outcome, JoinOutcome::Joined(addr(1)));
    assert!(started.elapsed() >= PLANE_LEGACY_GRACE);
    assert_eq!(fake.dials_to(addr(1)).len(), 1);
    assert_eq!(fake.sends_to(peer(1)), 1);
}

#[tokio::test(start_paused = true)]
async fn a_peer_refused_after_the_dial_gets_no_join_frame() {
    let fake = fake();
    fake.plan_dials(
        addr(1),
        vec![FakeDial::Answer(
            Duration::ZERO,
            peer(1),
            Some(PeerAdmission::Suppressed),
        )],
    );
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;

    assert_eq!(outcome, JoinOutcome::NoSeed { attempts: 1 });
    assert_eq!(fake.sends_to(peer(1)), 0);
    assert!(active(&membership).is_empty());
    assert_eq!(
        membership
            .get_peer_addr(&GossipPeerId::new(peer(1).0))
            .await,
        None
    );
    assert!(candidates.refused.contains(&addr(1)));
}

#[tokio::test(start_paused = true)]
async fn a_candidate_that_another_path_reconnected_goes_first() {
    let fake = fake();
    fake.plan_dials(addr(1), vec![FakeDial::Fail(Duration::ZERO)]);
    fake.plan_dials(
        addr(2),
        vec![FakeDial::Answer(Duration::ZERO, peer(2), None)],
    );
    let reconnect = {
        let fake = Arc::clone(&fake);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            fake.set(peer(2), PeerAdmission::Admitted);
        })
    };
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1)), (addr(2), peer(2))]);
    let started = Instant::now();

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;
    reconnect.await.unwrap();

    assert_eq!(outcome, JoinOutcome::Joined(addr(2)));
    assert!(started.elapsed() < Duration::from_secs(3) + JOIN_SEED_VERDICT_POLL * 2);
    assert_eq!(fake.dials_to(addr(2)).len(), 1);
    assert!(fake.dials_to(addr(1)).len() < JOIN_MAX_ATTEMPTS);
}

#[tokio::test(start_paused = true)]
async fn the_join_stops_on_shutdown_during_a_backoff() {
    let fake = fake();
    fake.plan_dials(addr(1), vec![FakeDial::Fail(Duration::ZERO)]);
    let shutdown = CancellationToken::new();
    let canceller = {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            shutdown.cancel();
        })
    };
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);
    let started = Instant::now();

    let outcome = join(&mut candidates, &fake, &membership, &shutdown).await;
    canceller.await.unwrap();

    assert_eq!(outcome, JoinOutcome::Cancelled);
    assert!(started.elapsed() <= Duration::from_secs(5) + JOIN_SEED_VERDICT_POLL);
    let cancelled_at = started + Duration::from_secs(5);
    assert!(fake.dials_to(addr(1)).iter().all(|at| *at <= cancelled_at));
}

#[tokio::test(start_paused = true)]
async fn the_join_stops_a_dial_in_flight_on_shutdown() {
    let fake = fake();
    fake.plan_dials(addr(1), vec![FakeDial::Fail(Duration::from_secs(60))]);
    let shutdown = CancellationToken::new();
    let canceller = {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            shutdown.cancel();
        })
    };
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);
    let started = Instant::now();

    let outcome = join(&mut candidates, &fake, &membership, &shutdown).await;
    canceller.await.unwrap();

    assert_eq!(outcome, JoinOutcome::Cancelled);
    assert_eq!(started.elapsed(), Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn the_join_stops_a_send_in_flight_on_shutdown() {
    let fake = fake();
    fake.set(peer(1), PeerAdmission::Admitted);
    fake.plan_dials(
        addr(1),
        vec![FakeDial::Answer(Duration::ZERO, peer(1), None)],
    );
    fake.plan_sends(peer(1), vec![FakeSend::Slow(Duration::from_secs(60))]);
    let shutdown = CancellationToken::new();
    let canceller = {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            shutdown.cancel();
        })
    };
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);
    let started = Instant::now();

    let outcome = join(&mut candidates, &fake, &membership, &shutdown).await;
    canceller.await.unwrap();

    assert_eq!(outcome, JoinOutcome::Cancelled);
    assert_eq!(started.elapsed(), Duration::from_secs(1));
    assert!(active(&membership).is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_answers_and_closes_is_paced_by_the_loss_cooldown() {
    let fake = fake();
    fake.plan_dials(
        addr(1),
        vec![FakeDial::Answer(
            Duration::ZERO,
            peer(1),
            Some(PeerAdmission::NotConnected),
        )],
    );
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;

    assert_eq!(
        outcome,
        JoinOutcome::NoSeed {
            attempts: JOIN_MAX_ATTEMPTS
        }
    );
    assert_eq!(fake.sends_to(peer(1)), 0);
    let dials = fake.dials_to(addr(1));
    assert_eq!(dials.len(), JOIN_MAX_ATTEMPTS);
    let mut cooldown = 100_u64;
    for (i, pair) in dials.windows(2).enumerate() {
        let gap = pair[1].duration_since(pair[0]);
        assert!(
            gap >= Duration::from_millis(cooldown)
                && gap <= Duration::from_millis(cooldown + cooldown / 8),
            "gap {i} is {gap:?}, expected the {cooldown} ms loss cooldown plus at most 1/8 jitter"
        );
        cooldown = (cooldown * 2).min(30_000);
    }
}

#[tokio::test(start_paused = true)]
async fn another_admitted_address_goes_first_while_a_lost_one_waits() {
    let fake = fake();
    fake.plan_dials(
        addr(1),
        vec![FakeDial::Answer(
            Duration::ZERO,
            peer(1),
            Some(PeerAdmission::NotConnected),
        )],
    );
    fake.plan_dials(
        addr(2),
        vec![FakeDial::Answer(Duration::ZERO, peer(2), None)],
    );
    let reconnect = {
        let fake = Arc::clone(&fake);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            fake.set(peer(2), PeerAdmission::Admitted);
        })
    };
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1)), (addr(2), peer(2))]);

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;
    reconnect.await.unwrap();

    assert_eq!(outcome, JoinOutcome::Joined(addr(2)));
    assert_eq!(
        fake.dials_to(addr(1)).len(),
        1,
        "the lost address waits for its cooldown while the admitted one joins"
    );
}

#[tokio::test(start_paused = true)]
async fn the_join_stops_on_shutdown_during_a_slow_admission_read() {
    let fake = fake();
    fake.set(peer(1), PeerAdmission::Admitted);
    fake.plan_dials(
        addr(1),
        vec![FakeDial::Answer(Duration::ZERO, peer(1), None)],
    );
    fake.slow_reads_after(0, Duration::from_secs(60));
    let shutdown = CancellationToken::new();
    let canceller = {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            shutdown.cancel();
        })
    };
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);
    let started = Instant::now();

    let outcome = join(&mut candidates, &fake, &membership, &shutdown).await;
    canceller.await.unwrap();

    assert_eq!(outcome, JoinOutcome::Cancelled);
    assert_eq!(started.elapsed(), Duration::from_secs(1));
    assert!(fake.dials_to(addr(1)).is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_join_stops_on_shutdown_during_the_gate_read() {
    let fake = fake();
    fake.set(peer(1), PeerAdmission::Admitted);
    fake.plan_dials(
        addr(1),
        vec![FakeDial::Answer(Duration::ZERO, peer(1), None)],
    );
    fake.slow_reads_after(1, Duration::from_secs(60));
    let shutdown = CancellationToken::new();
    let canceller = {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            shutdown.cancel();
        })
    };
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1))]);
    let started = Instant::now();

    let outcome = join(&mut candidates, &fake, &membership, &shutdown).await;
    canceller.await.unwrap();

    assert_eq!(outcome, JoinOutcome::Cancelled);
    assert_eq!(started.elapsed(), Duration::from_secs(1));
    assert_eq!(fake.dials_to(addr(1)).len(), 1);
    assert_eq!(fake.sends_to(peer(1)), 0);
}

#[tokio::test(start_paused = true)]
async fn settle_stops_on_shutdown_during_a_slow_admission_read() {
    let fake = fake();
    fake.set(peer(1), PeerAdmission::PlanePending);
    fake.slow_reads_after(0, Duration::from_secs(60));
    let shutdown = CancellationToken::new();
    let canceller = {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            shutdown.cancel();
        })
    };
    let candidates = candidates(&[(addr(1), peer(1))]);
    let started = Instant::now();

    let _plan = candidates.settle(fake.as_ref(), 3, &shutdown).await;
    canceller.await.unwrap();

    assert_eq!(started.elapsed(), Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn a_ready_admitted_address_goes_before_a_cooling_one() {
    let fake = fake();
    fake.set(peer(1), PeerAdmission::Admitted);
    fake.set(peer(2), PeerAdmission::Admitted);
    fake.plan_dials(
        addr(1),
        vec![
            FakeDial::Answer(Duration::ZERO, peer(1), Some(PeerAdmission::NotConnected)),
            FakeDial::Answer(Duration::ZERO, peer(1), None),
        ],
    );
    fake.recover_after_loss(peer(1));
    fake.plan_dials(
        addr(2),
        vec![FakeDial::Answer(Duration::ZERO, peer(2), None)],
    );
    let membership = membership(&fake);
    let mut candidates = candidates(&[(addr(1), peer(1)), (addr(2), peer(2))]);
    let started = Instant::now();

    let outcome = join(
        &mut candidates,
        &fake,
        &membership,
        &CancellationToken::new(),
    )
    .await;

    assert_eq!(outcome, JoinOutcome::Joined(addr(2)));
    assert_eq!(
        fake.dials_to(addr(1)).len(),
        1,
        "A waits for its loss cooldown"
    );
    assert_eq!(fake.dials_to(addr(2)), vec![started], "B goes at once");
    assert_eq!(fake.sends_to(peer(1)), 0);
    assert_eq!(candidates.ledger.attempts(addr(1)), 1, "A keeps its budget");
    assert!(
        candidates
            .ledger
            .ready_at(addr(1))
            .is_some_and(|at| at > Instant::now()),
        "A keeps its cooldown"
    );
}

#[tokio::test(start_paused = true)]
async fn the_phase_count_is_none_after_shutdown_with_no_candidates() {
    let fake = fake();
    let shutdown = CancellationToken::new();
    shutdown.cancel();
    let mut candidates = JoinCandidates::default();

    assert_eq!(candidates.usable(fake.as_ref(), &shutdown).await, None);
}

#[tokio::test(start_paused = true)]
async fn usable_counts_same_ip_seed_ports_as_one_host_and_distinct_ips_separately() {
    let fake = fake();
    fake.set(peer(1), PeerAdmission::Admitted);
    fake.set(peer(2), PeerAdmission::Admitted);
    fake.set(peer(3), PeerAdmission::Admitted);
    fake.set(peer(4), PeerAdmission::Admitted);
    fake.set(peer(5), PeerAdmission::Admitted);
    let bootstrap = [ip_addr(10, 443), ip_addr(10, 5483), ip_addr(20, 5483)];
    let mut candidates = candidates_for_seeds(
        &bootstrap,
        &[],
        &[
            (ip_addr(10, 443), peer(1)),
            (ip_addr(10, 5483), peer(2)),
            (ip_addr(20, 5483), peer(3)),
            // Unrelated non-seed peers on the same IP on ports 443 and 5483 stay distinct.
            (ip_addr(99, 443), peer(4)),
            (ip_addr(99, 5483), peer(5)),
        ],
    );

    assert_eq!(
        candidates
            .usable(fake.as_ref(), &CancellationToken::new())
            .await,
        Some(4)
    );
}

#[tokio::test(start_paused = true)]
async fn join_overlay_automatically_falls_back_to_5483_when_443_is_refused() {
    let p443 = ip_addr(10, 443);
    let p5483 = ip_addr(10, 5483);
    let fake = fake();
    fake.set(peer(1), PeerAdmission::PlanePending);
    fake.set(peer(2), PeerAdmission::Admitted);
    // When join_overlay dials :443, the plane gate refuses it (Suppressed);
    // :5483 stays in candidates and succeeds without manual drop_candidate.
    fake.plan_dials(
        p443,
        vec![FakeDial::Answer(
            Duration::ZERO,
            peer(1),
            Some(PeerAdmission::Suppressed),
        )],
    );
    fake.plan_dials(
        p5483,
        vec![FakeDial::Answer(
            Duration::ZERO,
            peer(2),
            Some(PeerAdmission::Admitted),
        )],
    );
    let membership = membership(&fake);
    let shutdown = CancellationToken::new();

    let mut cands = candidates_for_seeds(&[p443, p5483], &[], &[(p443, peer(1)), (p5483, peer(2))]);
    assert_eq!(
        join(&mut cands, &fake, &membership, &shutdown).await,
        JoinOutcome::Joined(p5483)
    );
}

#[tokio::test(start_paused = true)]
async fn can_continue_phase2_checks_untried_fallback_after_zero_dial_zero_untried_pass() {
    let p443 = ip_addr(10, 443);
    let p5483 = ip_addr(10, 5483);
    let bootstrap = [p443, p5483];
    let shutdown = CancellationToken::new();

    // When Phase 1 connected every configured host on :443, the pre-settle
    // Phase 2 pass gets remaining = [] and returns dialled == 0, untried == 0.
    let zero_empty = SeedDialReport {
        dialled: 0,
        untried: 0,
        failed: Vec::new(),
    };
    // When :443 settles as Admitted (or stays PlanePending), the host is live
    // and its :5483 fallback must NOT trigger another pass.
    for live_verdict in [PeerAdmission::Admitted, PeerAdmission::PlanePending] {
        let fake = fake();
        fake.set(peer(1), live_verdict);
        let mut cands = candidates_for_seeds(&bootstrap, &[], &[(p443, peer(1))]);
        assert!(
            !cands
                .can_continue_phase2(fake.as_ref(), Some(&zero_empty), &bootstrap, &shutdown)
                .await,
            "live host ({live_verdict:?}) must not repeat Phase 2 for its :5483 fallback"
        );
    }

    // When settle fails that :443 link (Suppressed or NotConnected), the
    // never-dialled :5483 fallback MUST still be eligible for continuation.
    for failed_verdict in [PeerAdmission::Suppressed, PeerAdmission::NotConnected] {
        let fake = fake();
        fake.set(peer(1), failed_verdict);
        let mut cands = candidates_for_seeds(&bootstrap, &[], &[(p443, peer(1))]);
        assert!(
            cands
                .can_continue_phase2(fake.as_ref(), Some(&zero_empty), &bootstrap, &shutdown)
                .await,
            "failed :443 ({failed_verdict:?}) must allow continuation to never-dialled :5483"
        );
    }

    // By contrast, dialled == 0 with untried > 0 means units were available
    // but skipped because usable >= min_connected; stop to avoid a spin loop.
    let skipped_because_full = SeedDialReport {
        dialled: 0,
        untried: 1,
        failed: Vec::new(),
    };
    let fake = fake();
    fake.set(peer(1), PeerAdmission::NotConnected);
    let mut cands = candidates_for_seeds(&bootstrap, &[], &[(p443, peer(1))]);
    assert!(
        !cands
            .can_continue_phase2(
                fake.as_ref(),
                Some(&skipped_because_full),
                &bootstrap,
                &shutdown
            )
            .await,
        "dialled == 0 with untried > 0 must stop to prevent a spin loop"
    );
}
