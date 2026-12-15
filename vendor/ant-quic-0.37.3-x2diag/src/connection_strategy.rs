// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! Connection strategy state machine for progressive NAT traversal fallback.
//!
//! This module implements a state machine that attempts connections using
//! progressively more aggressive NAT traversal techniques:
//!
//! 1. **Direct IPv4** - Simple direct connection (fastest when both peers have public IPv4)
//! 2. **Direct IPv6** - Many ISPs have native IPv6 even behind CGNAT
//! 3. **Hole-Punch** - Coordinated NAT traversal via a common peer
//! 4. **Relay** - MASQUE CONNECT-UDP relay (guaranteed connectivity)
//!
//! # Example
//!
//! ```rust,ignore
//! let config = StrategyConfig::default();
//! let mut strategy = ConnectionStrategy::new(config);
//!
//! loop {
//!     match strategy.current_stage() {
//!         ConnectionStage::DirectIPv4 { .. } => {
//!             // Try direct IPv4 connection
//!         }
//!         ConnectionStage::DirectIPv6 { .. } => {
//!             // Try direct IPv6 connection
//!         }
//!         ConnectionStage::HolePunching { .. } => {
//!             // Coordinate hole-punching via common peer
//!         }
//!         ConnectionStage::Relay { .. } => {
//!             // Connect via MASQUE relay
//!         }
//!         ConnectionStage::Connected { via } => {
//!             println!("Connected via {:?}", via);
//!             break;
//!         }
//!         ConnectionStage::Failed { errors } => {
//!             eprintln!("All strategies failed: {:?}", errors);
//!             break;
//!         }
//!     }
//! }
//! ```

use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// How a connection was established
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionMethod {
    /// Direct IPv4 connection succeeded
    DirectIPv4,
    /// Direct IPv6 connection succeeded (NAT bypassed)
    DirectIPv6,
    /// Connection established via coordinated hole-punching
    HolePunched {
        /// The coordinator peer that helped with hole-punching
        coordinator: SocketAddr,
    },
    /// Connection established via relay
    Relayed {
        /// The relay server address
        relay: SocketAddr,
    },
}

impl std::fmt::Display for ConnectionMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectionMethod::DirectIPv4 => write!(f, "Direct IPv4"),
            ConnectionMethod::DirectIPv6 => write!(f, "Direct IPv6"),
            ConnectionMethod::HolePunched { coordinator } => {
                write!(f, "Hole-punched via {}", coordinator)
            }
            ConnectionMethod::Relayed { relay } => write!(f, "Relayed via {}", relay),
        }
    }
}

/// Error that occurred during a connection attempt
#[derive(Debug, Clone)]
pub struct ConnectionAttemptError {
    /// The method that was attempted
    pub method: AttemptedMethod,
    /// Description of the error
    pub error: String,
    /// When the attempt was made
    pub timestamp: Instant,
}

/// Which method was attempted
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptedMethod {
    /// Direct IPv4 connection
    DirectIPv4,
    /// Direct IPv6 connection
    DirectIPv6,
    /// Hole-punching with specified round
    HolePunch {
        /// The round number
        round: u32,
    },
    /// Relay connection
    Relay,
}

/// Current stage of the connection strategy
#[derive(Debug, Clone)]
pub enum ConnectionStage {
    /// Attempting direct IPv4 connection
    DirectIPv4 {
        /// When this stage started
        started: Instant,
    },
    /// Attempting direct IPv6 connection
    DirectIPv6 {
        /// When this stage started
        started: Instant,
    },
    /// Attempting hole-punching via a coordinator
    HolePunching {
        /// The coordinator peer address
        coordinator: SocketAddr,
        /// Current hole-punch round (starts at 1)
        round: u32,
        /// When this stage started
        started: Instant,
    },
    /// Attempting relay connection
    Relay {
        /// The relay server address being tried
        relay_addr: SocketAddr,
        /// Index into relay_addrs being tried
        relay_index: usize,
        /// When this stage started
        started: Instant,
    },
    /// Successfully connected
    Connected {
        /// How the connection was established
        via: ConnectionMethod,
    },
    /// All methods failed
    Failed {
        /// Errors from all attempted methods
        errors: Vec<ConnectionAttemptError>,
    },
}

/// Configuration for connection-strategy stage budgets and behavior.
#[derive(Debug, Clone)]
pub struct StrategyConfig {
    /// Budget for the direct Happy-Eyeballs stage.
    pub ipv4_timeout: Duration,
    /// Budget for the direct Happy-Eyeballs stage.
    pub ipv6_timeout: Duration,
    /// Budget for each hole-punch round.
    pub holepunch_timeout: Duration,
    /// Budget for relay connection attempts.
    pub relay_timeout: Duration,
    /// Maximum number of hole-punch rounds before falling back to relay
    pub max_holepunch_rounds: u32,
    /// Whether to attempt IPv6 connections
    pub ipv6_enabled: bool,
    /// Whether to attempt relay connections as final fallback
    pub relay_enabled: bool,
    /// Optional coordinator address for hole-punching
    pub coordinator: Option<SocketAddr>,
    /// Relay server addresses for fallback (tried in order)
    pub relay_addrs: Vec<SocketAddr>,
}

impl Default for StrategyConfig {
    fn default() -> Self {
        let timeouts = crate::config::nat_timeouts::TimeoutConfig::default();
        let mut config = Self {
            ipv4_timeout: Duration::ZERO,
            ipv6_timeout: Duration::ZERO,
            holepunch_timeout: Duration::ZERO,
            relay_timeout: Duration::ZERO,
            max_holepunch_rounds: 3,
            ipv6_enabled: true,
            relay_enabled: true,
            coordinator: None,
            relay_addrs: Vec::new(),
        };
        config.apply_adaptive_timeouts(
            timeouts.nat_traversal.connection_establishment_timeout,
            timeouts.nat_traversal.coordination_timeout,
            Some(default_expected_rtt()),
        );
        config
    }
}

impl StrategyConfig {
    /// Create a new strategy config with adaptive default stage budgets.
    pub fn new() -> Self {
        Self::default()
    }

    /// Derive stage budgets from authoritative timeout owners plus an optional RTT hint.
    pub fn with_adaptive_timeouts(
        mut self,
        connection_establishment_timeout: Duration,
        coordination_timeout: Duration,
        observed_rtt: Option<Duration>,
    ) -> Self {
        self.apply_adaptive_timeouts(
            connection_establishment_timeout,
            coordination_timeout,
            observed_rtt,
        );
        self
    }

    /// Mutate the strategy budgets using authoritative timeout owners plus an optional RTT hint.
    pub fn apply_adaptive_timeouts(
        &mut self,
        connection_establishment_timeout: Duration,
        coordination_timeout: Duration,
        observed_rtt: Option<Duration>,
    ) {
        let rtt = observed_rtt.unwrap_or_else(default_expected_rtt);
        let direct_ceiling = connection_establishment_timeout.max(Duration::from_millis(1));
        let direct_floor = Duration::from_secs(1).min(direct_ceiling);
        let multi_hop_ceiling = connection_establishment_timeout.max(coordination_timeout);
        let multi_hop_floor = coordination_timeout.min(multi_hop_ceiling);

        self.ipv4_timeout = clamp_duration(
            scale_duration(rtt, 4).saturating_add(Duration::from_millis(750)),
            direct_floor,
            direct_ceiling,
        );
        self.ipv6_timeout = self.ipv4_timeout;
        self.holepunch_timeout = clamp_duration(
            scale_duration(rtt, 6).saturating_add(Duration::from_millis(1500)),
            multi_hop_floor,
            multi_hop_ceiling,
        );
        self.relay_timeout = clamp_duration(
            scale_duration(rtt, 10).saturating_add(Duration::from_secs(2)),
            multi_hop_floor,
            multi_hop_ceiling,
        );
    }

    /// Set the IPv4 timeout
    pub fn with_ipv4_timeout(mut self, timeout: Duration) -> Self {
        self.ipv4_timeout = timeout;
        self
    }

    /// Set the IPv6 timeout
    pub fn with_ipv6_timeout(mut self, timeout: Duration) -> Self {
        self.ipv6_timeout = timeout;
        self
    }

    /// Set the hole-punch timeout
    pub fn with_holepunch_timeout(mut self, timeout: Duration) -> Self {
        self.holepunch_timeout = timeout;
        self
    }

    /// Set the relay timeout
    pub fn with_relay_timeout(mut self, timeout: Duration) -> Self {
        self.relay_timeout = timeout;
        self
    }

    /// Set the maximum number of hole-punch rounds
    pub fn with_max_holepunch_rounds(mut self, rounds: u32) -> Self {
        self.max_holepunch_rounds = rounds;
        self
    }

    /// Enable or disable IPv6 attempts
    pub fn with_ipv6_enabled(mut self, enabled: bool) -> Self {
        self.ipv6_enabled = enabled;
        self
    }

    /// Enable or disable relay fallback
    pub fn with_relay_enabled(mut self, enabled: bool) -> Self {
        self.relay_enabled = enabled;
        self
    }

    /// Set the coordinator address for hole-punching
    pub fn with_coordinator(mut self, addr: SocketAddr) -> Self {
        self.coordinator = Some(addr);
        self
    }

    /// Add a relay server address to the fallback list
    pub fn with_relay(mut self, addr: SocketAddr) -> Self {
        self.relay_addrs.push(addr);
        self
    }

    /// Set multiple relay server addresses for fallback
    pub fn with_relays(mut self, addrs: Vec<SocketAddr>) -> Self {
        self.relay_addrs = addrs;
        self
    }
}

fn default_expected_rtt() -> Duration {
    crate::TransportConfig::default().initial_rtt
}

fn scale_duration(duration: Duration, multiplier: u32) -> Duration {
    duration.checked_mul(multiplier).unwrap_or(Duration::MAX)
}

fn clamp_duration(value: Duration, floor: Duration, ceiling: Duration) -> Duration {
    let ceiling = ceiling.max(floor);
    value.max(floor).min(ceiling)
}

/// Connection strategy state machine
///
/// Manages the progression through connection methods from fastest (direct)
/// to most reliable (relay).
#[derive(Debug)]
pub struct ConnectionStrategy {
    stage: ConnectionStage,
    config: StrategyConfig,
    errors: Vec<ConnectionAttemptError>,
    /// ADR-019: every default relay candidate was skipped because it is in
    /// the relay refusal cache.
    all_relays_refused: bool,
}

impl ConnectionStrategy {
    /// Create a new connection strategy with the given configuration
    pub fn new(config: StrategyConfig) -> Self {
        Self {
            stage: ConnectionStage::DirectIPv4 {
                started: Instant::now(),
            },
            config,
            errors: Vec::new(),
            all_relays_refused: false,
        }
    }

    /// ADR-019: mark that every default relay candidate was skipped because
    /// it refused relaying, so a ladder that fails reports
    /// `NatTraversalError::AllRelaysRefused`.
    pub(crate) fn set_all_relays_refused(&mut self, refused: bool) {
        self.all_relays_refused = refused;
    }

    /// Whether every default relay candidate refused relaying (ADR-019).
    pub(crate) fn all_relays_refused(&self) -> bool {
        self.all_relays_refused
    }

    /// Get the current stage
    pub fn current_stage(&self) -> &ConnectionStage {
        &self.stage
    }

    /// Get the configuration
    pub fn config(&self) -> &StrategyConfig {
        &self.config
    }

    /// Get the IPv4 timeout
    pub fn ipv4_timeout(&self) -> Duration {
        self.config.ipv4_timeout
    }

    /// Get the IPv6 timeout
    pub fn ipv6_timeout(&self) -> Duration {
        self.config.ipv6_timeout
    }

    /// Get the hole-punch timeout
    pub fn holepunch_timeout(&self) -> Duration {
        self.config.holepunch_timeout
    }

    /// Get the relay timeout
    pub fn relay_timeout(&self) -> Duration {
        self.config.relay_timeout
    }

    /// Record an error and transition to IPv6 stage
    pub fn transition_to_ipv6(&mut self, error: impl Into<String>) {
        self.errors.push(ConnectionAttemptError {
            method: AttemptedMethod::DirectIPv4,
            error: error.into(),
            timestamp: Instant::now(),
        });

        if self.config.ipv6_enabled {
            self.stage = ConnectionStage::DirectIPv6 {
                started: Instant::now(),
            };
        } else {
            self.transition_to_holepunch_internal();
        }
    }

    /// Record one direct-stage error and go straight to hole punching,
    /// skipping the IPv6 stage (the direct stages have no time budget).
    pub(crate) fn skip_direct_stages(&mut self, error: impl Into<String>) {
        self.errors.push(ConnectionAttemptError {
            method: AttemptedMethod::DirectIPv4,
            error: error.into(),
            timestamp: Instant::now(),
        });
        self.transition_to_holepunch_internal();
    }

    /// Record an error and transition to hole-punching stage
    pub fn transition_to_holepunch(&mut self, error: impl Into<String>) {
        self.errors.push(ConnectionAttemptError {
            method: AttemptedMethod::DirectIPv6,
            error: error.into(),
            timestamp: Instant::now(),
        });
        self.transition_to_holepunch_internal();
    }

    fn transition_to_holepunch_internal(&mut self) {
        if let Some(coordinator) = self.config.coordinator {
            self.stage = ConnectionStage::HolePunching {
                coordinator,
                round: 1,
                started: Instant::now(),
            };
        } else {
            // No coordinator available, skip to relay
            self.transition_to_relay_internal();
        }
    }

    /// Record a hole-punch error and either retry or transition to relay
    pub fn record_holepunch_error(&mut self, round: u32, error: impl Into<String>) {
        self.errors.push(ConnectionAttemptError {
            method: AttemptedMethod::HolePunch { round },
            error: error.into(),
            timestamp: Instant::now(),
        });
    }

    /// Check if we should retry hole-punching
    pub fn should_retry_holepunch(&self) -> bool {
        if let ConnectionStage::HolePunching { round, .. } = &self.stage {
            *round < self.config.max_holepunch_rounds
        } else {
            false
        }
    }

    /// Change the coordinator for the next hole-punch round.
    pub fn set_coordinator(&mut self, coordinator: SocketAddr) {
        if let ConnectionStage::HolePunching { coordinator: c, .. } = &mut self.stage {
            *c = coordinator;
        }
        self.config.coordinator = Some(coordinator);
    }

    /// Increment the hole-punch round
    pub fn increment_round(&mut self) {
        if let ConnectionStage::HolePunching {
            coordinator, round, ..
        } = &self.stage
        {
            self.stage = ConnectionStage::HolePunching {
                coordinator: *coordinator,
                round: round + 1,
                started: Instant::now(),
            };
        }
    }

    /// Transition to relay stage
    pub fn transition_to_relay(&mut self, error: impl Into<String>) {
        if let ConnectionStage::HolePunching { round, .. } = &self.stage {
            self.errors.push(ConnectionAttemptError {
                method: AttemptedMethod::HolePunch { round: *round },
                error: error.into(),
                timestamp: Instant::now(),
            });
        }
        self.transition_to_relay_internal();
    }

    /// Record a relay error and try the next relay, or fail if all exhausted
    pub fn transition_to_next_relay(&mut self, error: impl Into<String>) {
        if let ConnectionStage::Relay { relay_index, .. } = &self.stage {
            self.errors.push(ConnectionAttemptError {
                method: AttemptedMethod::Relay,
                error: error.into(),
                timestamp: Instant::now(),
            });

            let next_index = relay_index + 1;
            if next_index < self.config.relay_addrs.len() {
                self.stage = ConnectionStage::Relay {
                    relay_addr: self.config.relay_addrs[next_index],
                    relay_index: next_index,
                    started: Instant::now(),
                };
            } else {
                // All relays exhausted
                self.stage = ConnectionStage::Failed {
                    errors: std::mem::take(&mut self.errors),
                };
            }
        }
    }

    fn transition_to_relay_internal(&mut self) {
        if self.config.relay_enabled && !self.config.relay_addrs.is_empty() {
            self.stage = ConnectionStage::Relay {
                relay_addr: self.config.relay_addrs[0],
                relay_index: 0,
                started: Instant::now(),
            };
        } else if !self.config.relay_enabled {
            self.transition_to_failed("Relay disabled and all other methods failed");
        } else {
            self.transition_to_failed("No relay servers configured");
        }
    }

    /// Transition to failed state
    pub fn transition_to_failed(&mut self, error: impl Into<String>) {
        // Record the final error if we came from relay stage
        if let ConnectionStage::Relay { .. } = &self.stage {
            self.errors.push(ConnectionAttemptError {
                method: AttemptedMethod::Relay,
                error: error.into(),
                timestamp: Instant::now(),
            });
        }

        self.stage = ConnectionStage::Failed {
            errors: std::mem::take(&mut self.errors),
        };
    }

    /// Mark connection as successful via the specified method
    pub fn mark_connected(&mut self, method: ConnectionMethod) {
        self.stage = ConnectionStage::Connected { via: method };
    }

    /// Check if the strategy has reached a terminal state
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.stage,
            ConnectionStage::Connected { .. } | ConnectionStage::Failed { .. }
        )
    }

    /// Get all recorded errors
    pub fn errors(&self) -> &[ConnectionAttemptError] {
        &self.errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config_uses_adaptive_stage_budgets() {
        let config = StrategyConfig::default();
        let timeouts = crate::config::nat_timeouts::TimeoutConfig::default();

        assert!(config.ipv4_timeout > Duration::ZERO);
        assert_eq!(config.ipv4_timeout, config.ipv6_timeout);
        assert!(
            config.ipv4_timeout <= timeouts.nat_traversal.connection_establishment_timeout,
            "direct stage must stay within the handshake budget"
        );
        assert_eq!(
            config.holepunch_timeout, timeouts.nat_traversal.coordination_timeout,
            "default hole-punch budget should align with authoritative coordination timeout"
        );
        assert_eq!(
            config.relay_timeout, timeouts.nat_traversal.coordination_timeout,
            "default relay budget should align with authoritative coordination timeout"
        );
        assert_eq!(config.max_holepunch_rounds, 3);
        assert!(config.ipv6_enabled);
        assert!(config.relay_enabled);
    }

    #[test]
    fn test_adaptive_timeouts_expand_for_high_rtt_and_respect_caps() {
        let config = StrategyConfig::default().with_adaptive_timeouts(
            Duration::from_secs(30),
            Duration::from_secs(10),
            Some(Duration::from_secs(3)),
        );

        assert!(config.ipv4_timeout > Duration::from_secs(10));
        assert_eq!(config.ipv4_timeout, config.ipv6_timeout);
        assert!(config.holepunch_timeout >= Duration::from_secs(19));
        assert_eq!(
            config.relay_timeout,
            Duration::from_secs(30),
            "relay budget must cap at the authoritative handshake timeout"
        );
    }

    #[test]
    fn test_config_builder() {
        let config = StrategyConfig::new()
            .with_ipv4_timeout(Duration::from_secs(3))
            .with_ipv6_timeout(Duration::from_secs(3))
            .with_max_holepunch_rounds(5)
            .with_ipv6_enabled(false);

        assert_eq!(config.ipv4_timeout, Duration::from_secs(3));
        assert_eq!(config.max_holepunch_rounds, 5);
        assert!(!config.ipv6_enabled);
    }

    /// Low #2: a zero direct budget makes one clean transition, with one
    /// error and no spurious `DirectIPv6` entry, whether IPv6 is on or off.
    #[test]
    fn skip_direct_stages_makes_one_transition() {
        let coordinator: SocketAddr = "203.0.113.1:9000".parse().expect("addr");
        for ipv6 in [true, false] {
            let mut strategy = ConnectionStrategy::new(
                StrategyConfig::default()
                    .with_ipv6_enabled(ipv6)
                    .with_coordinator(coordinator),
            );
            strategy.skip_direct_stages("No direct budget");
            assert!(
                matches!(
                    strategy.current_stage(),
                    ConnectionStage::HolePunching { round: 1, .. }
                ),
                "ipv6={ipv6}"
            );
            assert_eq!(strategy.errors().len(), 1);
            assert!(matches!(
                strategy.errors()[0].method,
                AttemptedMethod::DirectIPv4
            ));
        }
    }

    #[test]
    fn test_initial_stage() {
        let strategy = ConnectionStrategy::new(StrategyConfig::default());
        assert!(matches!(
            strategy.current_stage(),
            ConnectionStage::DirectIPv4 { .. }
        ));
    }

    #[test]
    fn test_transition_ipv4_to_ipv6() {
        let mut strategy = ConnectionStrategy::new(StrategyConfig::default());

        strategy.transition_to_ipv6("Connection refused");

        assert!(matches!(
            strategy.current_stage(),
            ConnectionStage::DirectIPv6 { .. }
        ));
        assert_eq!(strategy.errors().len(), 1);
        assert!(matches!(
            strategy.errors()[0].method,
            AttemptedMethod::DirectIPv4
        ));
    }

    #[test]
    fn test_skip_ipv6_when_disabled() {
        let config = StrategyConfig::new()
            .with_ipv6_enabled(false)
            .with_coordinator("127.0.0.1:9000".parse().unwrap());
        let mut strategy = ConnectionStrategy::new(config);

        strategy.transition_to_ipv6("Connection refused");

        // Should skip directly to hole-punching
        assert!(matches!(
            strategy.current_stage(),
            ConnectionStage::HolePunching { round: 1, .. }
        ));
    }

    #[test]
    fn test_transition_to_holepunch() {
        let config = StrategyConfig::new().with_coordinator("127.0.0.1:9000".parse().unwrap());
        let mut strategy = ConnectionStrategy::new(config);

        strategy.transition_to_ipv6("IPv4 failed");
        strategy.transition_to_holepunch("IPv6 failed");

        assert!(matches!(
            strategy.current_stage(),
            ConnectionStage::HolePunching {
                round: 1,
                coordinator,
                ..
            } if coordinator.port() == 9000
        ));
    }

    #[test]
    fn test_holepunch_rounds() {
        let config = StrategyConfig::new()
            .with_coordinator("127.0.0.1:9000".parse().unwrap())
            .with_max_holepunch_rounds(3);
        let mut strategy = ConnectionStrategy::new(config);

        // Get to holepunch stage
        strategy.transition_to_ipv6("IPv4 failed");
        strategy.transition_to_holepunch("IPv6 failed");

        // Round 1
        assert!(strategy.should_retry_holepunch());
        strategy.record_holepunch_error(1, "Round 1 failed");
        strategy.increment_round();

        // Round 2
        if let ConnectionStage::HolePunching { round, .. } = strategy.current_stage() {
            assert_eq!(*round, 2);
        } else {
            panic!("Expected HolePunching stage");
        }
        assert!(strategy.should_retry_holepunch());
        strategy.record_holepunch_error(2, "Round 2 failed");
        strategy.increment_round();

        // Round 3 - last round
        if let ConnectionStage::HolePunching { round, .. } = strategy.current_stage() {
            assert_eq!(*round, 3);
        } else {
            panic!("Expected HolePunching stage");
        }
        assert!(!strategy.should_retry_holepunch());
    }

    #[test]
    fn test_transition_to_relay() {
        let config = StrategyConfig::new()
            .with_coordinator("127.0.0.1:9000".parse().unwrap())
            .with_relay("127.0.0.1:9001".parse().unwrap());
        let mut strategy = ConnectionStrategy::new(config);

        strategy.transition_to_ipv6("IPv4 failed");
        strategy.transition_to_holepunch("IPv6 failed");
        strategy.transition_to_relay("Holepunch failed");

        if let ConnectionStage::Relay {
            relay_addr,
            relay_index,
            ..
        } = strategy.current_stage()
        {
            assert_eq!(relay_addr.port(), 9001);
            assert_eq!(*relay_index, 0);
        } else {
            panic!("Expected Relay stage");
        }
    }

    #[test]
    fn test_transition_to_failed() {
        let config = StrategyConfig::new()
            .with_coordinator("127.0.0.1:9000".parse().unwrap())
            .with_relay("127.0.0.1:9001".parse().unwrap());
        let mut strategy = ConnectionStrategy::new(config);

        strategy.transition_to_ipv6("IPv4 failed");
        strategy.transition_to_holepunch("IPv6 failed");
        strategy.transition_to_relay("Holepunch failed");
        strategy.transition_to_failed("Relay failed");

        if let ConnectionStage::Failed { errors } = strategy.current_stage() {
            assert_eq!(errors.len(), 4);
        } else {
            panic!("Expected Failed stage");
        }
    }

    #[test]
    fn test_mark_connected() {
        let mut strategy = ConnectionStrategy::new(StrategyConfig::default());

        strategy.mark_connected(ConnectionMethod::DirectIPv4);

        if let ConnectionStage::Connected { via } = strategy.current_stage() {
            assert_eq!(*via, ConnectionMethod::DirectIPv4);
        } else {
            panic!("Expected Connected stage");
        }
        assert!(strategy.is_terminal());
    }

    #[test]
    fn test_connection_method_display() {
        assert_eq!(format!("{}", ConnectionMethod::DirectIPv4), "Direct IPv4");
        assert_eq!(format!("{}", ConnectionMethod::DirectIPv6), "Direct IPv6");
        assert_eq!(
            format!(
                "{}",
                ConnectionMethod::HolePunched {
                    coordinator: "1.2.3.4:9000".parse().unwrap()
                }
            ),
            "Hole-punched via 1.2.3.4:9000"
        );
        assert_eq!(
            format!(
                "{}",
                ConnectionMethod::Relayed {
                    relay: "5.6.7.8:9001".parse().unwrap()
                }
            ),
            "Relayed via 5.6.7.8:9001"
        );
    }

    #[test]
    fn test_no_coordinator_skips_to_relay() {
        let config = StrategyConfig::new().with_relay("127.0.0.1:9001".parse().unwrap());
        // No coordinator set
        let mut strategy = ConnectionStrategy::new(config);

        strategy.transition_to_ipv6("IPv4 failed");
        strategy.transition_to_holepunch("IPv6 failed");

        // Should skip hole-punching and go to relay
        assert!(matches!(
            strategy.current_stage(),
            ConnectionStage::Relay { .. }
        ));
    }

    #[test]
    fn test_no_relay_fails() {
        let config = StrategyConfig::new()
            .with_coordinator("127.0.0.1:9000".parse().unwrap())
            .with_relay_enabled(false);
        let mut strategy = ConnectionStrategy::new(config);

        strategy.transition_to_ipv6("IPv4 failed");
        strategy.transition_to_holepunch("IPv6 failed");
        strategy.transition_to_relay("Holepunch failed");

        // Should fail since relay is disabled
        assert!(matches!(
            strategy.current_stage(),
            ConnectionStage::Failed { .. }
        ));
    }

    #[test]
    fn test_multi_relay_fallback() {
        let config = StrategyConfig::new()
            .with_coordinator("127.0.0.1:9000".parse().unwrap())
            .with_relay("127.0.0.1:9001".parse().unwrap())
            .with_relay("127.0.0.1:9002".parse().unwrap())
            .with_relay("127.0.0.1:9003".parse().unwrap());
        let mut strategy = ConnectionStrategy::new(config);

        strategy.transition_to_ipv6("IPv4 failed");
        strategy.transition_to_holepunch("IPv6 failed");
        strategy.transition_to_relay("Holepunch failed");

        // Should start at first relay
        if let ConnectionStage::Relay {
            relay_addr,
            relay_index,
            ..
        } = strategy.current_stage()
        {
            assert_eq!(relay_addr.port(), 9001);
            assert_eq!(*relay_index, 0);
        } else {
            panic!("Expected Relay stage");
        }

        // Fail first relay, try second
        strategy.transition_to_next_relay("Relay 1 failed");
        if let ConnectionStage::Relay {
            relay_addr,
            relay_index,
            ..
        } = strategy.current_stage()
        {
            assert_eq!(relay_addr.port(), 9002);
            assert_eq!(*relay_index, 1);
        } else {
            panic!("Expected Relay stage");
        }

        // Fail second relay, try third
        strategy.transition_to_next_relay("Relay 2 failed");
        if let ConnectionStage::Relay {
            relay_addr,
            relay_index,
            ..
        } = strategy.current_stage()
        {
            assert_eq!(relay_addr.port(), 9003);
            assert_eq!(*relay_index, 2);
        } else {
            panic!("Expected Relay stage");
        }

        // Fail third relay - all exhausted
        strategy.transition_to_next_relay("Relay 3 failed");
        if let ConnectionStage::Failed { errors } = strategy.current_stage() {
            // Should have errors from: IPv4, IPv6, holepunch, relay1, relay2, relay3
            assert_eq!(errors.len(), 6);
        } else {
            panic!("Expected Failed stage");
        }
    }

    #[test]
    fn test_with_relays_vec() {
        let relays: Vec<SocketAddr> = vec![
            "127.0.0.1:9001".parse().unwrap(),
            "127.0.0.1:9002".parse().unwrap(),
        ];
        let config = StrategyConfig::new().with_relays(relays);
        assert_eq!(config.relay_addrs.len(), 2);
    }

    #[test]
    fn test_single_relay_still_works() {
        // Verify backward compatibility - single with_relay() still works
        let config = StrategyConfig::new().with_relay("127.0.0.1:9001".parse().unwrap());
        let mut strategy = ConnectionStrategy::new(config);

        strategy.transition_to_ipv6("IPv4 failed");
        strategy.transition_to_holepunch("IPv6 failed");
        strategy.transition_to_relay("Holepunch failed");

        if let ConnectionStage::Relay { relay_addr, .. } = strategy.current_stage() {
            assert_eq!(relay_addr.port(), 9001);
        } else {
            panic!("Expected Relay stage");
        }

        strategy.transition_to_next_relay("Relay failed");
        assert!(matches!(
            strategy.current_stage(),
            ConnectionStage::Failed { .. }
        ));
    }
}
