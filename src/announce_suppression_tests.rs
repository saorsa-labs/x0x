#![cfg(test)]

//! Connect-triggered announces must not re-flood content the mesh already
//! holds. One loopback agent, no peers: the fan-out override stands in for
//! the eager peers, and a local subscriber sees every published frame.

use super::*;
use std::time::Duration;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const QUIET: Duration = Duration::from_millis(500);

struct Wire {
    identity: gossip::pubsub::Subscription,
    machine: gossip::pubsub::Subscription,
}

impl Wire {
    /// Frames published until both topics stay silent for [`QUIET`].
    async fn drain(&mut self) -> usize {
        let mut frames = 0;
        loop {
            tokio::select! {
                Some(_) = self.identity.recv() => frames += 1,
                Some(_) = self.machine.recv() => frames += 1,
                () = tokio::time::sleep(QUIET) => return frames,
            }
        }
    }
}

async fn agent_with_wire(
    dir: &std::path::Path,
    heartbeat_secs: u64,
    succeeded: usize,
) -> Result<(Agent, Wire), Box<dyn std::error::Error>> {
    agent_with_fanout_counts(dir, heartbeat_secs, succeeded, succeeded).await
}

async fn agent_with_fanout_counts(
    dir: &std::path::Path,
    heartbeat_secs: u64,
    attempted: usize,
    succeeded: usize,
) -> Result<(Agent, Wire), Box<dyn std::error::Error>> {
    let agent = Agent::builder()
        .with_identity_dir(dir)
        .with_machine_key(dir.join("machine.key"))
        .with_agent_key_path(dir.join("agent.key"))
        .with_agent_cert_path(dir.join("agent.cert"))
        .with_user_key_path(dir.join("absent-user.key"))
        .with_contact_store_path(dir.join("contacts.json"))
        .with_peer_cache_disabled()
        .with_heartbeat_interval(heartbeat_secs)
        .with_network_config(network::NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse()?),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..network::NetworkConfig::default()
        })
        .build()
        .await?;
    let pubsub = agent
        .gossip_runtime
        .as_ref()
        .ok_or("no gossip runtime")?
        .pubsub();
    pubsub.set_fanout_counts_override(Some(saorsa_gossip_pubsub::FanoutCounts {
        candidates: attempted,
        attempted,
        succeeded,
        ..Default::default()
    }));
    let wire = Wire {
        identity: pubsub.subscribe(IDENTITY_ANNOUNCE_TOPIC.to_string()).await,
        machine: pubsub
            .subscribe(MACHINE_ANNOUNCE_V3_TOPIC.to_string())
            .await,
    };
    Ok((agent, wire))
}

fn notify_neighbour(agent: &Agent) -> TestResult {
    agent
        .gossip_runtime
        .as_ref()
        .ok_or("no gossip runtime")?
        .pubsub()
        .gossip_neighbour_notifier()
        .notify_one();
    Ok(())
}

#[tokio::test]
async fn unchanged_connects_do_not_reflood_and_a_change_announces_at_once() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (agent, mut wire) = agent_with_wire(dir.path(), 600, 1).await?;

    agent.reannounce_identity().await?;
    assert!(wire.drain().await > 0, "the first announce must publish");
    for _ in 0..3 {
        agent.reannounce_identity().await?;
    }
    assert_eq!(wire.drain().await, 0, "unchanged connects must be silent");

    agent.set_self_name(Some("renamed".to_string()));
    agent.reannounce_identity().await?;
    assert!(wire.drain().await > 0, "changed content must publish");
    agent.reannounce_identity().await?;
    assert_eq!(wire.drain().await, 0, "the new content is now known");

    agent.reannounce_identity_lightweight().await?;
    assert!(wire.drain().await > 0, "a change trigger always publishes");
    agent.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn announce_that_reached_no_peer_does_not_suppress_the_next() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (agent, mut wire) = agent_with_wire(dir.path(), 600, 0).await?;
    for _ in 0..2 {
        agent.reannounce_identity().await?;
        assert!(wire.drain().await > 0, "no peer holds this content yet");
    }
    agent.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn failed_eager_send_does_not_suppress_the_next_connect_announce() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (agent, mut wire) = agent_with_fanout_counts(dir.path(), 600, 1, 0).await?;
    let pubsub = agent
        .gossip_runtime
        .as_ref()
        .ok_or("no gossip runtime")?
        .pubsub();
    assert_eq!(
        pubsub
            .publish_with_fanout(
                "x0x/test/fanout".to_string(),
                bytes::Bytes::from_static(b"p")
            )
            .await?,
        1,
        "publish_with_fanout still reports attempted dispatches for other callers"
    );
    assert_eq!(
        pubsub
            .publish_with_succeeded_fanout(
                "x0x/test/fanout".to_string(),
                bytes::Bytes::from_static(b"p"),
            )
            .await?,
        0
    );

    for _ in 0..2 {
        agent.reannounce_identity().await?;
        assert!(
            wire.drain().await > 0,
            "attempted = 1, succeeded = 0 must not record delivery or suppress the next connect"
        );
    }

    pubsub.set_fanout_counts_override(Some(saorsa_gossip_pubsub::FanoutCounts {
        candidates: 1,
        attempted: 1,
        succeeded: 1,
        ..Default::default()
    }));
    agent.reannounce_identity().await?;
    assert!(wire.drain().await > 0);
    agent.reannounce_identity().await?;
    assert_eq!(
        wire.drain().await,
        0,
        "confirmed send records last_broadcast"
    );
    agent.shutdown().await;
    Ok(())
}

/// A manual announce can disclose other content than a beat, so the connect
/// that follows it must restore the beat's view.
#[tokio::test]
async fn manual_announce_reopens_the_next_connect_announce() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (agent, mut wire) = agent_with_wire(dir.path(), 600, 1).await?;
    agent.reannounce_identity().await?;
    agent.announce_identity(false, false).await?;
    wire.drain().await;
    agent.reannounce_identity().await?;
    assert!(wire.drain().await > 0);
    agent.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn neighbour_connect_is_silent_when_unchanged() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (agent, mut wire) = agent_with_wire(dir.path(), 600, 1).await?;
    agent.reannounce_identity().await?;
    wire.drain().await;
    agent.start_identity_heartbeat().await?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    notify_neighbour(&agent)?;
    assert_eq!(wire.drain().await, 0);
    agent.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn deferred_neighbour_connect_preserves_backoff_when_suppressed_and_publishes_changes(
) -> TestResult {
    let plane = "announce-suppression-deferred-gate";
    let fabric = network::sim::SimFabric::new(1040);
    network::sim::register(plane, &fabric);

    let dir = tempfile::tempdir()?;
    let agent = Agent::builder()
        .with_identity_dir(dir.path())
        .with_machine_key(dir.path().join("machine.key"))
        .with_agent_key_path(dir.path().join("agent.key"))
        .with_agent_cert_path(dir.path().join("agent.cert"))
        .with_user_key_path(dir.path().join("absent-user.key"))
        .with_contact_store_path(dir.path().join("contacts.json"))
        .with_peer_cache_disabled()
        .with_heartbeat_interval(600)
        .with_network_config(network::NetworkConfig {
            bind_addr: Some("198.18.24.1:5483".parse()?),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..network::NetworkConfig::default()
        })
        .build()
        .await?;
    let pubsub = agent
        .gossip_runtime
        .as_ref()
        .ok_or("no gossip runtime")?
        .pubsub();
    pubsub.set_fanout_counts_override(Some(saorsa_gossip_pubsub::FanoutCounts {
        candidates: 1,
        attempted: 1,
        succeeded: 1,
        ..Default::default()
    }));
    let mut wire = Wire {
        identity: pubsub.subscribe(IDENTITY_ANNOUNCE_TOPIC.to_string()).await,
        machine: pubsub
            .subscribe(MACHINE_ANNOUNCE_V3_TOPIC.to_string())
            .await,
    };

    agent.reannounce_identity().await?;
    assert!(wire.drain().await > 0);

    let t_start = tokio::time::Instant::now();
    agent.start_identity_heartbeat().await?;
    tokio::time::sleep(Duration::from_millis(50)).await;

    notify_neighbour(&agent)?;
    assert_eq!(wire.drain().await, 0);

    tokio::time::sleep(Duration::from_secs(5)).await;
    notify_neighbour(&agent)?;
    assert_eq!(wire.drain().await, 0);
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert_eq!(
        wire.drain().await,
        0,
        "deferred connect with unchanged content must stay silent"
    );

    // Without `Suppressed => peer_gate.note_suppressed()`, the deferred check
    // above would leave the interval at 60 s and miss the 70 s budget below.
    tokio::time::sleep(Duration::from_secs(5)).await;
    agent.set_self_name(Some("deferred-rename".to_string()));
    notify_neighbour(&agent)?;
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert_eq!(
        wire.drain().await,
        0,
        "changed connect inside the 30 s window stays deferred until the deadline"
    );
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(
        wire.drain().await > 0,
        "on_deferred_deadline must fire at 30 s and publish changed content"
    );
    assert!(t_start.elapsed() < Duration::from_secs(70));

    tokio::time::sleep(Duration::from_secs(5)).await;
    agent.set_self_name(Some("after-real-flood".to_string()));
    notify_neighbour(&agent)?;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        wire.drain().await,
        0,
        "a published deferred announce advances the connect back-off to 60 s"
    );
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert!(wire.drain().await > 0);

    agent.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn periodic_heartbeat_publishes_unchanged_content_on_schedule() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (agent, mut wire) = agent_with_wire(dir.path(), 2, 1).await?;
    agent.reannounce_identity().await?;
    wire.drain().await;
    agent.start_identity_heartbeat().await?;
    for beat in 1..=2 {
        tokio::time::timeout(Duration::from_secs(4), wire.identity.recv())
            .await
            .map_err(|_| format!("heartbeat {beat} did not publish"))?
            .ok_or("wire closed")?;
        wire.drain().await;
    }
    agent.shutdown().await;
    Ok(())
}

#[test]
fn own_announce_content_digest_covers_all_material_fields_and_ignores_timestamp_and_order() {
    let owner = identity::UserKeypair::from_seed(&[0x31; 32]).expect("owner key");
    let other_owner = identity::UserKeypair::from_seed(&[0x32; 32]).expect("other owner key");
    let subject = identity::AgentKeypair::generate().expect("agent key");
    let cert_a = identity::AgentCertificate::issue(&owner, &subject).expect("cert a");
    let cert_b = identity::AgentCertificate::issue_with_expiry(
        &owner,
        &subject,
        Some(cert_a.issued_at() + 86_400),
    )
    .expect("cert b");

    let addr_1: std::net::SocketAddr = "203.0.113.10:5483".parse().expect("addr 1");
    let addr_2: std::net::SocketAddr = "203.0.113.11:5483".parse().expect("addr 2");
    let addr_3: std::net::SocketAddr = "[2001:db8::1]:5483".parse().expect("addr 3");
    let via_1 = identity::MachineId([0x41; 32]);
    let via_2 = identity::MachineId([0x42; 32]);
    let relay_1 = identity::MachineId([0x51; 32]);
    let relay_2 = identity::MachineId([0x52; 32]);
    let base_unsigned = IdentityAnnouncementUnsigned {
        agent_id: subject.agent_id(),
        machine_id: identity::MachineId([0x11; 32]),
        user_id: Some(owner.user_id()),
        agent_certificate: Some(cert_a),
        machine_public_key: vec![0xAA, 0xBB, 0xCC],
        addresses: vec![addr_1, addr_2, addr_3],
        announced_at: 1_700_000_123,
        nat_type: Some("FullCone".to_string()),
        can_receive_direct: Some(true),
        is_relay: Some(false),
        is_coordinator: Some(true),
        reachable_via: vec![via_1, via_2],
        relay_candidates: vec![relay_1, relay_2],
    };
    let base_name = Some("alice");
    let base_kem: &[u8] = &[0x90, 0x91, 0x92];
    let base_placements = vec![
        (identity::AgentId([0x61; 32]), [0x71; 32]),
        (identity::AgentId([0x62; 32]), [0x72; 32]),
    ];

    let base =
        own_announce_content_digest(&base_unsigned, base_name, Some(base_kem), &base_placements)
            .expect("base digest");

    let invariant_cases: [(&str, Option<[u8; 32]>); 5] = [
        ("announced_at = 0", {
            let mut u = base_unsigned.clone();
            u.announced_at = 0;
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("announced_at = u64::MAX", {
            let mut u = base_unsigned.clone();
            u.announced_at = u64::MAX;
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("addresses reordered", {
            let mut u = base_unsigned.clone();
            u.addresses = vec![addr_3, addr_1, addr_2];
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("reachable_via and relay_candidates reordered", {
            let mut u = base_unsigned.clone();
            u.reachable_via = vec![via_2, via_1];
            u.relay_candidates = vec![relay_2, relay_1];
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("placement_digests reordered", {
            let mut reordered = base_placements.clone();
            reordered.reverse();
            own_announce_content_digest(&base_unsigned, base_name, Some(base_kem), &reordered)
        }),
    ];
    for (label, digest) in invariant_cases {
        assert_eq!(digest, Some(base), "{label} must not alter the digest");
    }

    let changed_cases: Vec<(&str, Option<[u8; 32]>)> = vec![
        ("agent_id", {
            let mut u = base_unsigned.clone();
            u.agent_id = identity::AgentId([0x99; 32]);
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("machine_id", {
            let mut u = base_unsigned.clone();
            u.machine_id = identity::MachineId([0x98; 32]);
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("user_id changed", {
            let mut u = base_unsigned.clone();
            u.user_id = Some(other_owner.user_id());
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("user_id withdrawn", {
            let mut u = base_unsigned.clone();
            u.user_id = None;
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("agent_certificate renewed", {
            let mut u = base_unsigned.clone();
            u.agent_certificate = Some(cert_b);
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("agent_certificate withdrawn", {
            let mut u = base_unsigned.clone();
            u.agent_certificate = None;
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("machine_public_key", {
            let mut u = base_unsigned.clone();
            u.machine_public_key.push(0xDD);
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("addresses changed", {
            let mut u = base_unsigned.clone();
            u.addresses = vec![addr_1, addr_2];
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("nat_type changed", {
            let mut u = base_unsigned.clone();
            u.nat_type = Some("Symmetric".to_string());
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("nat_type cleared", {
            let mut u = base_unsigned.clone();
            u.nat_type = None;
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("can_receive_direct flipped", {
            let mut u = base_unsigned.clone();
            u.can_receive_direct = Some(false);
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("can_receive_direct cleared", {
            let mut u = base_unsigned.clone();
            u.can_receive_direct = None;
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("is_relay flipped", {
            let mut u = base_unsigned.clone();
            u.is_relay = Some(true);
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("is_coordinator flipped", {
            let mut u = base_unsigned.clone();
            u.is_coordinator = Some(false);
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("reachable_via changed", {
            let mut u = base_unsigned.clone();
            u.reachable_via = vec![via_1];
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        ("relay_candidates changed", {
            let mut u = base_unsigned.clone();
            u.relay_candidates = vec![relay_1, identity::MachineId([0x53; 32])];
            own_announce_content_digest(&u, base_name, Some(base_kem), &base_placements)
        }),
        (
            "self_name changed",
            own_announce_content_digest(
                &base_unsigned,
                Some("bob"),
                Some(base_kem),
                &base_placements,
            ),
        ),
        (
            "self_name cleared",
            own_announce_content_digest(&base_unsigned, None, Some(base_kem), &base_placements),
        ),
        (
            "machine_kem_public changed",
            own_announce_content_digest(
                &base_unsigned,
                base_name,
                Some(&[0x90, 0x91, 0x93]),
                &base_placements,
            ),
        ),
        (
            "machine_kem_public cleared",
            own_announce_content_digest(&base_unsigned, base_name, None, &base_placements),
        ),
        (
            "placement digest changed",
            own_announce_content_digest(
                &base_unsigned,
                base_name,
                Some(base_kem),
                &[
                    (identity::AgentId([0x61; 32]), [0x71; 32]),
                    (identity::AgentId([0x62; 32]), [0x73; 32]),
                ],
            ),
        ),
        (
            "placement cleared",
            own_announce_content_digest(&base_unsigned, base_name, Some(base_kem), &[]),
        ),
    ];
    for (label, digest) in changed_cases {
        let digest = digest.unwrap_or_else(|| panic!("{label} failed to serialize"));
        assert_ne!(digest, base, "{label} must alter the digest");
    }
}

#[test]
fn broadcast_record_expires_after_one_heartbeat_interval() {
    let at = tokio::time::Instant::now();
    let max_age = Duration::from_secs(IDENTITY_HEARTBEAT_INTERVAL_SECS);
    let state = OwnAnnounceState {
        last_broadcast: Some(OwnBroadcast {
            content: [1; 32],
            at,
        }),
    };
    assert!(state.is_current([1; 32], at + max_age - Duration::from_secs(1), max_age));
    assert!(!state.is_current([1; 32], at + max_age, max_age));
    assert!(!state.is_current([2; 32], at, max_age));
    assert!(!OwnAnnounceState::default().is_current([1; 32], at, max_age));
}

#[test]
fn suppressed_announces_do_not_grow_the_connect_backoff() {
    let t0 = std::time::Instant::now();
    let min = Duration::from_secs(PEER_REANNOUNCE_MIN_INTERVAL_SECS);
    let mut gate = PeerReannounceGate::default_interval();
    for step in 0..5 {
        assert_eq!(
            gate.on_peer_appeared(t0 + min * step),
            PeerReannounceDecision::AnnounceNow
        );
        gate.note_suppressed();
        assert_eq!(gate.current_interval(), min);
    }
    assert_eq!(
        gate.on_peer_appeared(t0 + min * 5),
        PeerReannounceDecision::AnnounceNow
    );
    assert_eq!(gate.current_interval(), min * 2, "a real flood backs off");
}
