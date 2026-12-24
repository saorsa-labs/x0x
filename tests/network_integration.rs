#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Integration tests for x0x agent network lifecycle.
//!
//! These tests verify the complete workflow of creating agents,
//! configuring network settings, and participating in the gossip network.

use tempfile::TempDir;
use x0x::{network, Agent};

/// Explicit test-only network config (#417/#337): loopback bind, no
/// seeds, discovery/port-mapping off. Still a real socket constructor.
fn test_network_config() -> network::NetworkConfig {
    network::NetworkConfig {
        bind_addr: Some("127.0.0.1:0".parse().expect("loopback addr literal")),
        bootstrap_nodes: Vec::new(),
        mdns_enabled: false,
        port_mapping_enabled: false,
        ..network::NetworkConfig::default()
    }
}

/// Test agent creation with default network configuration.
#[tokio::test]
async fn test_agent_creation() {
    let agent = Agent::new().await;
    assert!(agent.is_ok());

    let agent = agent.unwrap();
    assert!(agent.identity().machine_id().as_bytes() != &[0u8; 32]);
    assert!(agent.identity().agent_id().as_bytes() != &[0u8; 32]);
}

/// Test agent creation with custom network configuration.
#[tokio::test]
async fn test_agent_with_network_config() {
    let temp_dir = TempDir::new().expect("Failed to create temp dir");

    let builder = Agent::builder();
    let builder = builder.with_machine_key(temp_dir.path().join("machine.key"));
    let builder = builder.with_network_config(network::NetworkConfig {
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        bootstrap_nodes: vec!["127.0.0.1:54839".parse().unwrap()],
        mdns_enabled: false,
        ..Default::default()
    });

    let agent = builder.build().await.expect("Failed to build agent");
    assert!(agent.network().is_some());
}

/// Test agent joining network with configuration.
#[tokio::test]
async fn test_agent_join_network() {
    let agent = Agent::new().await.expect("Failed to create agent");

    let result = agent.join_network().await;
    assert!(result.is_ok());
}

/// Test agent subscribe functionality.
#[tokio::test]
async fn test_agent_subscribe() {
    let agent = Agent::new().await.expect("Failed to create agent");

    // Currently subscribe() returns an error (not yet implemented)
    // Will be implemented in Task 3
    let result = agent.subscribe("test-topic").await;
    assert!(result.is_err());
}

/// Test agent publish functionality.
#[tokio::test]
async fn test_agent_publish() {
    // Agent needs network to use pub/sub
    let agent = Agent::builder()
        .with_network_config(test_network_config())
        .build()
        .await
        .expect("Failed to create agent");

    let result = agent.publish("test-topic", b"hello world".to_vec()).await;
    assert!(result.is_ok());
}

/// Test agent identity stability across operations.
///
/// Verifies that machine_id and agent_id remain constant after performing
/// various operations on the agent. Uses a no-network agent to avoid
/// bootstrap connection delays.
#[tokio::test]
async fn test_identity_stability() {
    let temp_dir = TempDir::new().expect("Failed to create temp dir");

    let agent = Agent::builder()
        .with_machine_key(temp_dir.path().join("machine.key"))
        .with_agent_key_path(temp_dir.path().join("agent.key"))
        .build()
        .await
        .expect("Failed to create agent");

    let machine_id = agent.machine_id();
    let agent_id = agent.agent_id();

    // Build announcement (exercises key material without network)
    let _announcement = agent.build_announcement(false, false);

    // Verify IDs are stable after operations
    assert_eq!(agent.machine_id(), machine_id, "machine_id changed");
    assert_eq!(agent.agent_id(), agent_id, "agent_id changed");

    // Create a second agent with the same keys — IDs must match
    let agent2 = Agent::builder()
        .with_machine_key(temp_dir.path().join("machine.key"))
        .with_agent_key_path(temp_dir.path().join("agent.key"))
        .build()
        .await
        .expect("Failed to create agent2");

    assert_eq!(
        agent2.machine_id(),
        machine_id,
        "machine_id not stable across restarts"
    );
    assert_eq!(
        agent2.agent_id(),
        agent_id,
        "agent_id not stable across restarts"
    );
}

/// Test agent builder with custom machine key path.
#[tokio::test]
async fn test_builder_custom_machine_key() {
    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let key_path = temp_dir.path().join("custom_machine.key");

    // Create first agent with custom machine key and agent key
    let agent1 = Agent::builder()
        .with_machine_key(&key_path)
        .with_agent_key_path(temp_dir.path().join("agent1.key"))
        .build()
        .await
        .expect("Failed to create agent1");

    let machine_id1 = agent1.machine_id();

    // Create second agent with same machine key but different agent key
    let agent2 = Agent::builder()
        .with_machine_key(&key_path)
        .with_agent_key_path(temp_dir.path().join("agent2.key"))
        .build()
        .await
        .expect("Failed to create agent2");

    let machine_id2 = agent2.machine_id();

    // Machine IDs should be the same (same machine key)
    assert_eq!(machine_id1, machine_id2);

    // Agent IDs should be different (different agent keys)
    assert_ne!(agent1.agent_id(), agent2.agent_id());
}

/// Test message format and structure.
#[tokio::test]
async fn test_message_format() {
    use x0x::Message;

    let msg = Message {
        origin: "test-agent".to_string(),
        payload: b"test payload".to_vec(),
        topic: "test-topic".to_string(),
    };

    assert_eq!(msg.origin, "test-agent");
    assert_eq!(msg.payload, b"test payload");
    assert_eq!(msg.topic, "test-topic");
}
