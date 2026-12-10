//! W3-H case for the mootstone report (10 Dec 2026): an admin and a joiner
//! with no direct QUIC path between them, as across two symmetric NATs.
//!
//! Nodes O (every node's bootstrap peer, a Full gossip participant like the
//! deployment's relay seeds), A (the owner) and B (the joiner).
//! The fabric partitions A from B, so neither can open a connection to the
//! other, and drops every Direct and RelayedDm frame between them. PubSub
//! through O stays open, so gossip-inbox DMs still flow both ways.
//!
//! 1. A creates a `private_secure` group and invites B.
//! 2. B redeems the invite. Its join volley reaches A over the topic mesh
//!    and A seats B.
//! 3. A sends the join result and the TreeKEM Welcome to B. The pinned
//!    raw-QUIC exchange has no connection to write on.
//! 4. B must report `active` and open the group store, which needs the
//!    group key the Welcome carries.
//!
//! Baseline on main (7d3b34ef2): every admin-to-joiner join artifact is
//! pinned-only, so B never receives the result or the Welcome, never turns
//! `active`, and the case is RED. Fixed: after the transport failure, each
//! frame takes one admitted gossip-inbox publish and B installs the group.

use super::control::try_open_store;
use super::control::{create_group, invite, join, local_membership, members, mesh, open_store};
use super::receipt::{Receipt, Verdict};
use super::*;
use crate::network::sim::{Fault, LaneClass, Write};
use anyhow::{ensure, Context as _};

const CASE: &str = "w3h_2366_no_direct_path_join_completes_over_the_inbox";
const SEED: u64 = 0x2366_0001;

/// Virtual-time budget for B to report active membership after the join.
const B_ACTIVE_BUDGET: Duration = secs(180);

fn is_point_to_point(write: &Write) -> bool {
    matches!(write.lane.class, LaneClass::Direct | LaneClass::RelayedDm)
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "W3-H daemon cases run in the Linux isolated namespace only"
)]
fn w3h_2366_no_direct_path_join_completes_over_the_inbox() -> Result<()> {
    super::block_on_paused(async move {
        let receipt = run(CASE, SEED).await;
        ensure!(
            receipt.verdict() == Some(Verdict::Green),
            "{CASE} verdict {:?}, expected GREEN",
            receipt.verdict()
        );
        Ok(())
    })
}

async fn run(case: &str, seed: u64) -> Receipt {
    let mut receipt = Receipt::new(case, seed);
    receipt.note(
        "A and B are partitioned and every Direct or RelayedDm frame between \
         them is dropped; PubSub through O is open. Welcome delivery is \
         observed on B: active membership plus opening the group store.",
    );
    match Sim::empty(case, seed, &["O", "A", "B"]) {
        Ok(mut sim) => {
            if let Err(error) = scenario(&mut sim, &mut receipt).await {
                receipt.infra(format!("{error:#}"), sim.fabric().now().as_micros());
            }
            if let Err(error) = sim.finish().await {
                receipt.infra(format!("finish: {error:#}"), 0);
            }
        }
        Err(error) => receipt.infra(format!("sim: {error:#}"), 0),
    }
    if receipt.verdict().is_none() || receipt.has_infra() {
        receipt.reclassify(CASE);
    }
    receipt.emit();
    receipt
}

async fn scenario(sim: &mut Sim, receipt: &mut Receipt) -> Result<()> {
    let at = |sim: &Sim| sim.fabric().now().as_micros();
    let a = sim.ids("A")?.1 .0;
    let b = sim.ids("B")?.1 .0;
    sim.fabric()
        .set_partitioned(&ant_quic::PeerId(a), &ant_quic::PeerId(b), true);
    sim.fabric().add_rule(move |write: &Write| {
        let between = (write.lane.src == a && write.lane.dst == b)
            || (write.lane.src == b && write.lane.dst == a);
        let relayed = write.lane.class == LaneClass::RelayedDm
            && (write.lane.src == a || write.lane.src == b);
        if is_point_to_point(write) && (between || relayed) {
            Fault::Drop
        } else {
            Fault::Pass
        }
    });

    sim.start_node_with("O", Provision::default()).await?;
    // O stands for the deployment's seed, a relay node: Full gossip
    // participation forwards the inbox topics it does not subscribe to.
    sim.state("O")?
        .agent
        .pubsub()
        .context("O has no pubsub")?
        .set_participation(
            crate::gossip::ParticipationMode::Full,
            "w3h: O is the relay seed",
        )
        .await;
    sim.start_node_with("A", Provision::default()).await?;
    mesh(sim, &["O", "A"]).await?;
    sim.start_node_with("B", Provision::default()).await?;
    mesh(sim, &["O", "B"]).await?;
    let group = create_group(sim, "A").await?;
    let link = invite(sim, "A", &group).await?;
    receipt.setup_done(at(sim));

    join(sim, "B", &link).await?;

    let b_hex = sim.agent_hex("B")?;
    sim.until("A seats B", secs(180), async |s: &Sim| {
        members(s, "A", &group)
            .await
            .is_ok_and(|listed| listed.contains(&b_hex))
    })
    .await?;
    receipt.evidence(
        "a_seats_b_over_the_topic_mesh",
        true,
        b_hex.clone(),
        at(sim),
    );
    receipt.request_delivered(
        "b_join_volley_reaches_a_without_a_direct_path",
        true,
        "A seated B although A and B share no connection",
        at(sim),
    );
    sim.fabric().mark("checkpoint: A seated B");

    let b_active = sim
        .until(
            "B reports active membership",
            B_ACTIVE_BUDGET,
            async |s: &Sim| local_membership(s, "B", &group).await.as_deref() == Some("active"),
        )
        .await
        .is_ok();
    if !b_active {
        let a_counters = sim
            .state("A")?
            .groups_diagnostics
            .counters_for_testing(&group);
        receipt.cause(
            "join_artifacts_undeliverable_without_a_direct_path",
            Some(format!(
                "B never reported active membership inside the {} s budget; \
                 the admin-to-joiner join artifacts had no path to B \
                 (A: inbox_fallbacks={} sends_failed={})",
                B_ACTIVE_BUDGET.as_secs(),
                a_counters.join_artifact_inbox_fallbacks,
                a_counters.join_artifact_sends_failed,
            )),
            true,
            at(sim),
        );
        receipt.finish(CASE, false, at(sim));
        return Ok(());
    }
    receipt.evidence(
        "b_installs_the_group_without_a_direct_path",
        true,
        "membership_state=active",
        at(sim),
    );
    sim.fabric().mark("checkpoint: B is active");

    let store = open_store(sim, "A", &group).await?;
    let mut opened = None;
    let mut last = String::new();
    sim.until(
        "B opens the group store",
        secs(60),
        async |s: &Sim| match try_open_store(s, "B", &group).await {
            Ok(id) => {
                opened = Some(id);
                true
            }
            Err(error) => {
                last = format!("{error:#}");
                false
            }
        },
    )
    .await
    .with_context(|| format!("B last store-open error: {last}"))?;
    ensure!(
        opened.as_deref() == Some(store.as_str()),
        "B opened a different store id: {opened:?}"
    );
    receipt.evidence(
        "b_opens_the_group_store_with_the_welcome_key",
        true,
        store,
        at(sim),
    );
    sim.fabric().mark("checkpoint: B holds the group key");
    receipt.finish(CASE, true, at(sim));
    Ok(())
}
