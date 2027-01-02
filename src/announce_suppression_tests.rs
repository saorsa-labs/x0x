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
    fan_out: u32,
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
    pubsub.set_fanout_report_override(Some(fan_out));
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
