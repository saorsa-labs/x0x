// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! MASQUE Relay Session Management
//!
//! Manages individual relay sessions for MASQUE CONNECT-UDP Bind connections.
//! Each session tracks context registrations, handles capsule exchange, and
//! forwards datagrams between the client and its targets.
//!
//! # Session Lifecycle
//!
//! ```text
//! New ──► Pending ──► Active ──► Closing ──► Closed
//!              │          │
//!              └──────────┴─► Error
//! ```
//!
//! # Example
//!
//! ```rust,ignore
//! use ant_quic::masque::relay_session::{RelaySession, RelaySessionConfig};
//! use std::net::SocketAddr;
//!
//! let config = RelaySessionConfig::default();
//! let public_addr = "203.0.113.50:9000".parse().unwrap();
//! let session = RelaySession::new(config, public_addr);
//! ```

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

use crate::VarInt;
use crate::masque::{
    Capsule, CompressionAck, CompressionAssign, CompressionClose, ContextError, ContextManager,
    Datagram,
};
use crate::relay::error::{RelayError, RelayResult, SessionErrorKind};

/// Configuration for relay sessions
#[derive(Debug, Clone)]
pub struct RelaySessionConfig {
    /// Maximum bandwidth per session in bytes per second
    pub bandwidth_limit: u64,
    /// Session timeout duration
    pub session_timeout: Duration,
    /// Maximum concurrent context registrations
    pub max_contexts: usize,
    /// Buffer size for datagrams
    pub datagram_buffer_size: usize,
}

impl Default for RelaySessionConfig {
    fn default() -> Self {
        Self {
            bandwidth_limit: 1_048_576,                // 1 MB/s
            session_timeout: Duration::from_secs(300), // 5 minutes
            max_contexts: 100,
            datagram_buffer_size: 65536,
        }
    }
}

/// State of a relay session
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelaySessionState {
    /// Session created but not yet active
    Pending,
    /// Session is active and can forward datagrams
    Active,
    /// Session is closing gracefully
    Closing,
    /// Session has terminated
    Closed,
    /// Session encountered an error
    Error,
}

/// Statistics for a relay session
#[derive(Debug, Default)]
pub struct RelaySessionStats {
    /// Bytes sent through this session
    pub bytes_sent: AtomicU64,
    /// Bytes received through this session
    pub bytes_received: AtomicU64,
    /// Datagrams forwarded
    pub datagrams_forwarded: AtomicU64,
    /// Capsules processed
    pub capsules_processed: AtomicU64,
    /// Contexts registered
    pub contexts_registered: AtomicU64,
}

impl RelaySessionStats {
    /// Create new session statistics
    pub fn new() -> Self {
        Self::default()
    }

    /// Record bytes sent
    pub fn record_bytes_sent(&self, bytes: u64) {
        self.bytes_sent.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Record bytes received
    pub fn record_bytes_received(&self, bytes: u64) {
        self.bytes_received.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Record a forwarded datagram
    pub fn record_datagram(&self) {
        self.datagrams_forwarded.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a processed capsule
    pub fn record_capsule(&self) {
        self.capsules_processed.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total bytes sent
    pub fn total_bytes_sent(&self) -> u64 {
        self.bytes_sent.load(Ordering::Relaxed)
    }

    /// Get total bytes received
    pub fn total_bytes_received(&self) -> u64 {
        self.bytes_received.load(Ordering::Relaxed)
    }
}

/// A MASQUE relay session
///
/// Manages the lifecycle of a single relay connection, including context
/// registration, datagram forwarding, and session cleanup.
#[derive(Debug)]
pub struct RelaySession {
    /// Unique session identifier
    session_id: u64,
    /// Session configuration
    config: RelaySessionConfig,
    /// Current session state
    state: RelaySessionState,
    /// Public address advertised to the client
    public_address: SocketAddr,
    /// Client's address
    client_address: Option<SocketAddr>,
    /// Context manager for this session (server role - odd context IDs)
    context_manager: ContextManager,
    /// Reverse mapping: target address → context ID
    target_to_context: HashMap<SocketAddr, VarInt>,
    /// Session creation time
    created_at: Instant,
    /// Lock-free forwarding handle shared with live server forwarding loops (#381).
    /// Tracks monotonic activity (so active sessions are not reaped by idle timeout)
    /// and enforces per-session `bandwidth_limit`.
    forwarding: SessionForwardingHandle,
    /// Session statistics
    stats: Arc<RelaySessionStats>,
    /// Whether this session is bridging between IPv4 and IPv6
    is_bridging: bool,
    /// Bound UDP socket for this session (relay data plane)
    udp_socket: Option<Arc<UdpSocket>>,
    /// Opposite-family UDP socket used to bridge IPv4 <-> IPv6 targets
    secondary_udp_socket: Option<Arc<UdpSocket>>,
}

/// Lock-free per-direction 1-second fixed-window byte limiter.
///
/// Under concurrent callers straddling a 1-second boundary, one racing caller may observe
/// a stale counter before the CAS winner stores the new window count; the discrepancy is
/// bounded to at most one packet per racing task at window rollover.
#[derive(Debug)]
struct DirectionRateLimiter {
    /// Atomic so the server-wide limiter can be retuned while sessions forward.
    limit_bytes_per_sec: AtomicU64,
    bytes_in_window: AtomicU64,
    window_start_ms: AtomicU64,
}

impl DirectionRateLimiter {
    fn new(limit_bytes_per_sec: u64) -> Self {
        Self {
            limit_bytes_per_sec: AtomicU64::new(limit_bytes_per_sec),
            bytes_in_window: AtomicU64::new(0),
            window_start_ms: AtomicU64::new(0),
        }
    }

    fn check(&self, now_ms: u64, bytes: usize) -> bool {
        let limit = self.limit_bytes_per_sec.load(Ordering::Relaxed);
        if limit == 0 {
            return true;
        }
        let bytes_u64 = bytes as u64;
        if bytes_u64 > limit {
            return false;
        }

        let window_start = self.window_start_ms.load(Ordering::Acquire);
        if now_ms.saturating_sub(window_start) >= 1000
            && self
                .window_start_ms
                .compare_exchange(window_start, now_ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.bytes_in_window.store(bytes_u64, Ordering::Release);
            return true;
        }

        loop {
            let current = self.bytes_in_window.load(Ordering::Acquire);
            let Some(next) = current.checked_add(bytes_u64) else {
                return false;
            };
            if next > limit {
                return false;
            }
            if self
                .bytes_in_window
                .compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }
}

/// Lock-free 1-second fixed-window byte limiter shared by every session on one
/// relay server, so a node relaying for others cannot saturate its own uplink.
///
/// Both forwarding directions draw from the same budget. A limit of `0` means
/// unlimited; the limit can be changed at runtime with [`Self::set_limit`].
#[derive(Debug)]
pub struct GlobalRelayRateLimiter {
    epoch: Instant,
    limiter: DirectionRateLimiter,
}

impl GlobalRelayRateLimiter {
    /// Create a limiter allowing `limit_bytes_per_sec` bytes per second (`0` = unlimited).
    pub fn new(limit_bytes_per_sec: u64) -> Self {
        Self {
            epoch: Instant::now(),
            limiter: DirectionRateLimiter::new(limit_bytes_per_sec),
        }
    }

    /// Current limit in bytes per second (`0` = unlimited).
    pub fn limit(&self) -> u64 {
        self.limiter.limit_bytes_per_sec.load(Ordering::Relaxed)
    }

    /// Change the limit; takes effect on the next check.
    pub fn set_limit(&self, limit_bytes_per_sec: u64) {
        self.limiter
            .limit_bytes_per_sec
            .store(limit_bytes_per_sec, Ordering::Relaxed);
    }

    /// Account `bytes` against the shared budget, returning `false` when it is exhausted.
    pub fn check(&self, bytes: usize) -> bool {
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.limiter.check(now_ms, bytes)
    }

    /// Return `bytes` taken by [`Self::check`] for a packet that was then
    /// dropped. Always `false`, so it can end an admission expression.
    fn refund(&self, bytes: usize) -> bool {
        if self.limit() == 0 {
            return false;
        }
        let window = &self.limiter.bytes_in_window;
        let mut current = window.load(Ordering::Acquire);
        loop {
            let next = current.saturating_sub(bytes as u64);
            match window.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return false,
                Err(actual) => current = actual,
            }
        }
    }
}

/// Lock-free handle shared between a [`RelaySession`] and its live forwarding tasks (#381).
///
/// Tracks monotonic activity (via `fetch_max`) and enforces independent per-direction
/// `bandwidth_limit` budgets (client→target vs target→client) so unsolicited inbound
/// UDP traffic cannot starve client outbound forwarding.
#[derive(Debug, Clone)]
pub struct SessionForwardingHandle {
    created_at: Instant,
    /// Milliseconds elapsed since `created_at` at the last forwarded packet or capsule.
    last_activity_ms: Arc<AtomicU64>,
    /// Client → target bandwidth limiter.
    outbound_limiter: Arc<DirectionRateLimiter>,
    /// Target → client bandwidth limiter.
    inbound_limiter: Arc<DirectionRateLimiter>,
    /// Cancelled when the relay drains its sessions, ending live forwarding loops.
    drain: tokio_util::sync::CancellationToken,
}

impl SessionForwardingHandle {
    fn new(created_at: Instant, bandwidth_limit: u64) -> Self {
        Self {
            created_at,
            last_activity_ms: Arc::new(AtomicU64::new(0)),
            outbound_limiter: Arc::new(DirectionRateLimiter::new(bandwidth_limit)),
            inbound_limiter: Arc::new(DirectionRateLimiter::new(bandwidth_limit)),
            drain: tokio_util::sync::CancellationToken::new(),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.created_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Record forwarded activity on this session so idle expiry resets monotonically.
    pub fn touch_activity(&self) {
        self.last_activity_ms
            .fetch_max(self.elapsed_ms(), Ordering::Relaxed);
    }

    /// Elapsed time since the last recorded activity on this session.
    pub fn idle_duration(&self) -> Duration {
        let now = self.elapsed_ms();
        let last = self.last_activity_ms.load(Ordering::Relaxed);
        Duration::from_millis(now.saturating_sub(last))
    }

    /// Check the client → target per-session 1-second bandwidth limit and account `bytes` if allowed.
    pub fn check_outbound_rate_limit(&self, bytes: usize) -> bool {
        self.outbound_limiter.check(self.elapsed_ms(), bytes)
    }

    /// Check the target → client per-session 1-second bandwidth limit and account `bytes` if allowed.
    pub fn check_inbound_rate_limit(&self, bytes: usize) -> bool {
        self.inbound_limiter.check(self.elapsed_ms(), bytes)
    }

    /// Admit `bytes` client → target against `global` first, then this
    /// session's budget. Neither budget is charged for a packet the other
    /// refuses.
    pub fn admit_outbound(&self, global: &GlobalRelayRateLimiter, bytes: usize) -> bool {
        global.check(bytes) && (self.check_outbound_rate_limit(bytes) || global.refund(bytes))
    }

    /// Admit `bytes` target → client against `global` first, then this
    /// session's budget. Neither budget is charged for a packet the other
    /// refuses.
    pub fn admit_inbound(&self, global: &GlobalRelayRateLimiter, bytes: usize) -> bool {
        global.check(bytes) && (self.check_inbound_rate_limit(bytes) || global.refund(bytes))
    }

    /// Backwards-compatible alias checking the client → target rate limit.
    pub fn check_rate_limit(&self, bytes: usize) -> bool {
        self.check_outbound_rate_limit(bytes)
    }

    /// Signal live forwarding loops for this session to stop.
    pub fn cancel_forwarding(&self) {
        self.drain.cancel();
    }

    /// Resolves once [`Self::cancel_forwarding`] has been called.
    pub async fn forwarding_cancelled(&self) {
        self.drain.cancelled().await;
    }
}

impl RelaySession {
    /// Create a new relay session
    pub fn new(session_id: u64, config: RelaySessionConfig, public_address: SocketAddr) -> Self {
        let now = Instant::now();
        let forwarding = SessionForwardingHandle::new(now, config.bandwidth_limit);
        Self {
            session_id,
            config,
            state: RelaySessionState::Pending,
            public_address,
            client_address: None,
            context_manager: ContextManager::new(false), // Server role (odd IDs)
            target_to_context: HashMap::new(),
            created_at: now,
            forwarding,
            stats: Arc::new(RelaySessionStats::new()),
            is_bridging: false,
            udp_socket: None,
            secondary_udp_socket: None,
        }
    }

    /// Clone a lock-free handle for updating activity and checking per-session rate limits (#381).
    pub fn forwarding_handle(&self) -> SessionForwardingHandle {
        self.forwarding.clone()
    }

    /// Get session ID
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Get current session state
    pub fn state(&self) -> RelaySessionState {
        self.state
    }

    /// Get public address for this session
    pub fn public_address(&self) -> SocketAddr {
        self.public_address
    }

    /// Set client address
    pub fn set_client_address(&mut self, addr: SocketAddr) {
        self.client_address = Some(addr);
    }

    /// Get client address if known
    pub fn client_address(&self) -> Option<SocketAddr> {
        self.client_address
    }

    /// Get session statistics
    pub fn stats(&self) -> Arc<RelaySessionStats> {
        Arc::clone(&self.stats)
    }

    /// Get session duration
    pub fn duration(&self) -> Duration {
        self.created_at.elapsed()
    }

    /// Check if session has timed out (idle duration exceeds `session_timeout`).
    pub fn is_timed_out(&self) -> bool {
        self.forwarding.idle_duration() > self.config.session_timeout
    }

    /// Whether the session has been idle for longer than `timeout`.
    pub fn is_idle_longer_than(&self, timeout: Duration) -> bool {
        self.forwarding.idle_duration() > timeout
    }

    /// Check if session is active
    pub fn is_active(&self) -> bool {
        self.state == RelaySessionState::Active
    }

    /// Get session configuration
    pub fn config(&self) -> &RelaySessionConfig {
        &self.config
    }

    /// Set the bound UDP socket for this session's data plane
    pub fn set_udp_socket(&mut self, socket: Arc<UdpSocket>) {
        self.udp_socket = Some(socket);
    }

    /// Get the bound UDP socket if available
    pub fn udp_socket(&self) -> Option<&Arc<UdpSocket>> {
        self.udp_socket.as_ref()
    }

    /// Set the opposite-family UDP socket used for IPv4/IPv6 bridging
    pub fn set_secondary_udp_socket(&mut self, socket: Arc<UdpSocket>) {
        self.secondary_udp_socket = Some(socket);
    }

    /// Get the opposite-family bridging UDP socket if available
    pub fn secondary_udp_socket(&self) -> Option<&Arc<UdpSocket>> {
        self.secondary_udp_socket.as_ref()
    }

    /// Get both data-plane sockets as `(primary, secondary)`
    pub fn udp_sockets(&self) -> (Option<Arc<UdpSocket>>, Option<Arc<UdpSocket>>) {
        (self.udp_socket.clone(), self.secondary_udp_socket.clone())
    }

    /// Update the public address (e.g., after binding a UDP socket)
    pub fn set_public_address(&mut self, addr: SocketAddr) {
        self.public_address = addr;
    }

    /// Set bridging flag for IPv4↔IPv6 sessions
    pub fn set_bridging(&mut self, bridging: bool) {
        self.is_bridging = bridging;
    }

    /// Check if this session is bridging between IPv4 and IPv6
    pub fn is_bridging(&self) -> bool {
        self.is_bridging
    }

    /// Check rate limit and update counters
    ///
    /// Returns `true` if the transfer is within limits, `false` if rate limited.
    /// Uses atomic operations for lock-free rate limiting.
    pub fn check_rate_limit(&self, bytes: usize) -> bool {
        self.forwarding.check_rate_limit(bytes)
    }

    /// Activate the session
    pub fn activate(&mut self) -> RelayResult<()> {
        match self.state {
            RelaySessionState::Pending => {
                self.state = RelaySessionState::Active;
                self.forwarding.touch_activity();
                Ok(())
            }
            _ => Err(RelayError::SessionError {
                session_id: Some(self.session_id as u32),
                kind: SessionErrorKind::InvalidState {
                    current_state: format!("{:?}", self.state),
                    expected_state: "Pending".into(),
                },
            }),
        }
    }

    /// Process an incoming capsule
    ///
    /// Returns an optional response capsule to send back to the client.
    pub fn handle_capsule(&mut self, capsule: Capsule) -> RelayResult<Option<Capsule>> {
        if !self.is_active() {
            return Err(RelayError::SessionError {
                session_id: Some(self.session_id as u32),
                kind: SessionErrorKind::InvalidState {
                    current_state: format!("{:?}", self.state),
                    expected_state: "Active".into(),
                },
            });
        }

        self.forwarding.touch_activity();
        self.stats.record_capsule();

        match capsule {
            Capsule::CompressionAssign(assign) | Capsule::EcnCompressionAssign(assign) => {
                self.handle_compression_assign(assign)
            }
            Capsule::CompressionAck(ack) => self.handle_compression_ack(ack),
            Capsule::CompressionClose(close) => self.handle_compression_close(close),
            Capsule::Unknown { capsule_type, .. } => {
                // Unknown capsules should be ignored per spec
                tracing::debug!(
                    session_id = self.session_id,
                    capsule_type = capsule_type.into_inner(),
                    "Ignoring unknown capsule type"
                );
                Ok(None)
            }
        }
    }

    /// Handle COMPRESSION_ASSIGN capsule from client
    fn handle_compression_assign(
        &mut self,
        assign: CompressionAssign,
    ) -> RelayResult<Option<Capsule>> {
        // Check context limit
        if self.context_manager.active_count() >= self.config.max_contexts {
            return Ok(Some(Capsule::CompressionClose(CompressionClose::new(
                assign.context_id,
            ))));
        }

        // Register the context
        let target = assign.target();

        // Check for duplicate target registration
        if let Some(t) = target {
            if self.target_to_context.contains_key(&t) {
                return Ok(Some(Capsule::CompressionClose(CompressionClose::new(
                    assign.context_id,
                ))));
            }
        }

        let result = self
            .context_manager
            .register_remote(assign.context_id, target)
            .map(|_| {
                if let Some(t) = target {
                    self.target_to_context.insert(t, assign.context_id);
                }
            });

        match result {
            Ok(_) => {
                self.stats
                    .contexts_registered
                    .fetch_add(1, Ordering::Relaxed);
                // Send ACK
                Ok(Some(Capsule::CompressionAck(CompressionAck::new(
                    assign.context_id,
                ))))
            }
            Err(e) => {
                tracing::warn!(
                    session_id = self.session_id,
                    context_id = assign.context_id.into_inner(),
                    error = %e,
                    "Failed to register context"
                );
                // Send CLOSE on error
                Ok(Some(Capsule::CompressionClose(CompressionClose::new(
                    assign.context_id,
                ))))
            }
        }
    }

    /// Handle COMPRESSION_ACK capsule (for our own context registrations)
    fn handle_compression_ack(&mut self, ack: CompressionAck) -> RelayResult<Option<Capsule>> {
        match self.context_manager.handle_ack(ack.context_id) {
            Ok(_) => Ok(None),
            Err(e) => {
                tracing::warn!(
                    session_id = self.session_id,
                    context_id = ack.context_id.into_inner(),
                    error = %e,
                    "Unexpected ACK for unknown context"
                );
                Ok(None)
            }
        }
    }

    /// Handle COMPRESSION_CLOSE capsule
    fn handle_compression_close(
        &mut self,
        close: CompressionClose,
    ) -> RelayResult<Option<Capsule>> {
        // Remove target mapping if this was a compressed context
        if let Some(target) = self.context_manager.get_target(close.context_id) {
            self.target_to_context.remove(&target);
        }

        // Close the context
        match self.context_manager.close(close.context_id) {
            Ok(_) | Err(ContextError::UnknownContext) => Ok(None),
            Err(e) => {
                tracing::warn!(
                    session_id = self.session_id,
                    context_id = close.context_id.into_inner(),
                    error = %e,
                    "Error closing context"
                );
                Ok(None)
            }
        }
    }

    /// Get the target address for a datagram based on context ID
    ///
    /// For compressed contexts, returns the registered target.
    /// For uncompressed contexts, the target is in the datagram itself.
    pub fn resolve_target(&self, datagram: &Datagram) -> Option<SocketAddr> {
        match datagram {
            Datagram::Compressed(d) => self.context_manager.get_target(d.context_id),
            Datagram::Uncompressed(d) => Some(d.target),
        }
    }

    /// Get or allocate a context ID for a target address
    ///
    /// Used when sending datagrams to a client - looks up existing context
    /// or allocates a new one if needed.
    pub fn context_for_target(&mut self, target: SocketAddr) -> RelayResult<VarInt> {
        // Check if we already have a context for this target
        if let Some(&ctx_id) = self.target_to_context.get(&target) {
            return Ok(ctx_id);
        }

        // Allocate a new context (server allocates odd IDs)
        let ctx_id =
            self.context_manager
                .allocate_local()
                .map_err(|_| RelayError::ResourceExhausted {
                    resource_type: "contexts".into(),
                    current_usage: self.context_manager.active_count() as u64,
                    limit: self.config.max_contexts as u64,
                })?;

        // Register the compressed context
        self.context_manager
            .register_compressed(ctx_id, target)
            .map_err(|_| RelayError::SessionError {
                session_id: Some(self.session_id as u32),
                kind: SessionErrorKind::InvalidState {
                    current_state: "context registration failed".into(),
                    expected_state: "registered".into(),
                },
            })?;

        self.target_to_context.insert(target, ctx_id);
        Ok(ctx_id)
    }

    /// Create a COMPRESSION_ASSIGN capsule for a new target
    pub fn create_assign_capsule(&self, ctx_id: VarInt, target: SocketAddr) -> Capsule {
        let assign = match target {
            SocketAddr::V4(v4) => CompressionAssign::compressed_v4(ctx_id, *v4.ip(), v4.port()),
            SocketAddr::V6(v6) => CompressionAssign::compressed_v6(ctx_id, *v6.ip(), v6.port()),
        };
        Capsule::CompressionAssign(assign)
    }

    /// Record bandwidth usage and check limits
    pub fn record_bandwidth(&self, bytes: u64) -> RelayResult<()> {
        let total = self.stats.total_bytes_sent() + self.stats.total_bytes_received();
        let duration = self.duration().as_secs_f64();

        if duration > 0.0 {
            let rate = total as f64 / duration;
            if rate > self.config.bandwidth_limit as f64 {
                return Err(RelayError::SessionError {
                    session_id: Some(self.session_id as u32),
                    kind: SessionErrorKind::BandwidthExceeded {
                        used: rate as u64,
                        limit: self.config.bandwidth_limit,
                    },
                });
            }
        }

        self.stats.record_bytes_sent(bytes);
        self.stats.record_datagram();
        Ok(())
    }

    /// Close the session gracefully
    pub fn close(&mut self) {
        match self.state {
            RelaySessionState::Closed | RelaySessionState::Error => {}
            _ => {
                self.state = RelaySessionState::Closing;
                // Clear all contexts
                self.target_to_context.clear();
                self.state = RelaySessionState::Closed;
            }
        }
    }

    /// Mark session as errored
    pub fn set_error(&mut self) {
        self.state = RelaySessionState::Error;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn test_addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), port)
    }

    #[test]
    fn test_session_creation() {
        let config = RelaySessionConfig::default();
        let public_addr = test_addr(9000);
        let session = RelaySession::new(1, config, public_addr);

        assert_eq!(session.session_id(), 1);
        assert_eq!(session.state(), RelaySessionState::Pending);
        assert_eq!(session.public_address(), public_addr);
        assert!(!session.is_active());
    }

    #[test]
    fn test_session_activation() {
        let config = RelaySessionConfig::default();
        let session_id = 1;
        let mut session = RelaySession::new(session_id, config, test_addr(9000));

        assert!(session.activate().is_ok());
        assert!(session.is_active());
        assert_eq!(session.state(), RelaySessionState::Active);
    }

    #[test]
    fn test_session_activation_from_wrong_state() {
        let config = RelaySessionConfig::default();
        let mut session = RelaySession::new(1, config, test_addr(9000));

        session.activate().unwrap();
        // Try to activate again - should fail
        assert!(session.activate().is_err());
    }

    #[test]
    fn test_handle_compression_assign() {
        let config = RelaySessionConfig::default();
        let mut session = RelaySession::new(1, config, test_addr(9000));
        session.activate().unwrap();

        let assign = CompressionAssign::compressed_v4(
            VarInt::from_u32(2), // Client uses even IDs
            Ipv4Addr::new(192, 168, 1, 100),
            8080,
        );

        let capsule = Capsule::CompressionAssign(assign);
        let response = session.handle_capsule(capsule).unwrap();

        // Should receive ACK
        match response {
            Some(Capsule::CompressionAck(ack)) => {
                assert_eq!(ack.context_id, VarInt::from_u32(2));
            }
            _ => panic!("Expected CompressionAck"),
        }
    }

    #[test]
    fn test_context_limit() {
        let config = RelaySessionConfig {
            max_contexts: 2,
            ..Default::default()
        };
        let mut session = RelaySession::new(1, config, test_addr(9000));
        session.activate().unwrap();

        // Register 2 contexts
        for i in 0..2 {
            let assign = CompressionAssign::compressed_v4(
                VarInt::from_u32((i + 1) * 2), // Even IDs
                Ipv4Addr::new(192, 168, 1, i as u8),
                8080 + i as u16,
            );
            let capsule = Capsule::CompressionAssign(assign);
            let response = session.handle_capsule(capsule).unwrap();
            assert!(matches!(response, Some(Capsule::CompressionAck(_))));
        }

        // Third registration should be rejected (CLOSE)
        let assign = CompressionAssign::compressed_v4(
            VarInt::from_u32(6),
            Ipv4Addr::new(192, 168, 1, 3),
            8083,
        );
        let capsule = Capsule::CompressionAssign(assign);
        let response = session.handle_capsule(capsule).unwrap();
        assert!(matches!(response, Some(Capsule::CompressionClose(_))));
    }

    #[test]
    fn test_session_close() {
        let config = RelaySessionConfig::default();
        let mut session = RelaySession::new(1, config, test_addr(9000));
        session.activate().unwrap();

        session.close();
        assert_eq!(session.state(), RelaySessionState::Closed);
        assert!(!session.is_active());
    }

    #[test]
    fn test_session_stats() {
        let config = RelaySessionConfig::default();
        let session = RelaySession::new(1, config, test_addr(9000));

        session.stats.record_bytes_sent(100);
        session.stats.record_bytes_received(50);
        session.stats.record_datagram();

        assert_eq!(session.stats.total_bytes_sent(), 100);
        assert_eq!(session.stats.total_bytes_received(), 50);
        assert_eq!(session.stats.datagrams_forwarded.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn test_duplicate_target_rejected() {
        let config = RelaySessionConfig::default();
        let mut session = RelaySession::new(1, config, test_addr(9000));
        session.activate().unwrap();

        let target = Ipv4Addr::new(192, 168, 1, 100);
        let port = 8080u16;

        // First registration should succeed
        let assign1 = CompressionAssign::compressed_v4(VarInt::from_u32(2), target, port);
        let response1 = session
            .handle_capsule(Capsule::CompressionAssign(assign1))
            .unwrap();
        assert!(matches!(response1, Some(Capsule::CompressionAck(_))));

        // Second registration for same target should be rejected
        let assign2 = CompressionAssign::compressed_v4(VarInt::from_u32(4), target, port);
        let response2 = session
            .handle_capsule(Capsule::CompressionAssign(assign2))
            .unwrap();
        assert!(matches!(response2, Some(Capsule::CompressionClose(_))));
    }

    #[test]
    fn test_rate_limit_allows_within_limit() {
        let config = RelaySessionConfig {
            bandwidth_limit: 1000,
            ..Default::default()
        };
        let session = RelaySession::new(1, config, test_addr(9000));

        // Should allow up to 1000 bytes
        assert!(session.check_rate_limit(500));
        assert!(session.check_rate_limit(400));
        assert!(session.check_rate_limit(100));
    }

    #[test]
    fn test_rate_limit_rejects_over_limit() {
        let config = RelaySessionConfig {
            bandwidth_limit: 1000,
            ..Default::default()
        };
        let session = RelaySession::new(1, config, test_addr(9000));

        assert!(session.check_rate_limit(900));
        // 900 + 200 = 1100 > 1000, should reject
        assert!(!session.check_rate_limit(200));
    }

    #[test]
    fn test_rate_limit_zero_means_unlimited() {
        let config = RelaySessionConfig {
            bandwidth_limit: 0,
            ..Default::default()
        };
        let session = RelaySession::new(1, config, test_addr(9000));

        assert!(session.check_rate_limit(999_999_999));
    }

    #[test]
    fn test_forwarding_handle_per_direction_isolation_oversize_and_rollover() {
        let config = RelaySessionConfig {
            bandwidth_limit: 500,
            ..Default::default()
        };
        let session = RelaySession::new(7, config, test_addr(9000));
        let handle = session.forwarding_handle();

        // Single packet larger than limit is always rejected.
        assert!(!handle.check_outbound_rate_limit(501));
        assert!(!handle.check_inbound_rate_limit(501));

        // Exhausting inbound budget must NOT starve outbound budget.
        assert!(handle.check_inbound_rate_limit(500));
        assert!(!handle.check_inbound_rate_limit(1));
        assert!(handle.check_outbound_rate_limit(500));
        assert!(!handle.check_outbound_rate_limit(1));

        // Window rollover after >=1000ms resets budget cleanly.
        let limiter = DirectionRateLimiter::new(500);
        assert!(limiter.check(0, 500));
        assert!(!limiter.check(500, 1));
        assert!(limiter.check(1000, 400));
        assert!(!limiter.check(1500, 200));
        assert!(limiter.check(2000, 500));
    }

    #[test]
    fn test_forwarding_handle_concurrent_rate_limit_never_exceeds_budget() {
        let config = RelaySessionConfig {
            bandwidth_limit: 1000,
            ..Default::default()
        };
        let session = RelaySession::new(8, config, test_addr(9000));
        let handle = session.forwarding_handle();

        let accepted: usize = std::thread::scope(|s| {
            let mut threads = Vec::new();
            for _ in 0..8 {
                let h = handle.clone();
                threads.push(s.spawn(move || {
                    let mut ok = 0usize;
                    for _ in 0..50 {
                        if h.check_outbound_rate_limit(100) {
                            ok += 1;
                        }
                    }
                    ok
                }));
            }
            threads.into_iter().map(|t| t.join().unwrap()).sum()
        });
        assert_eq!(accepted, 10, "10 * 100B = 1000B budget within one window");
    }

    /// The global limiter is one budget for every session: sessions whose own
    /// per-session budgets are still open are refused once it is spent.
    #[test]
    fn global_relay_rate_limiter_caps_bytes_across_sessions() {
        let global = Arc::new(GlobalRelayRateLimiter::new(1000));
        let sessions: Vec<SessionForwardingHandle> = (0..3)
            .map(|id| {
                let config = RelaySessionConfig {
                    bandwidth_limit: 1000,
                    ..Default::default()
                };
                RelaySession::new(id, config, test_addr(9000)).forwarding_handle()
            })
            .collect();

        // Deterministic clock: each session forwards 400B in the same window.
        let admitted: Vec<bool> = sessions
            .iter()
            .enumerate()
            .map(|(i, session)| {
                session.check_outbound_rate_limit(400) && global.limiter.check(i as u64, 400)
            })
            .collect();
        assert_eq!(
            admitted,
            vec![true, true, false],
            "800B fits, 1200B does not"
        );
        // Remaining 200B of global budget is still usable by any session.
        assert!(global.limiter.check(5, 200));
        assert!(!global.limiter.check(6, 1));
        // The next window restores the whole budget.
        assert!(global.limiter.check(1000, 1000));

        // Concurrent sessions never exceed the shared budget in one window.
        let fresh = Arc::new(GlobalRelayRateLimiter::new(1000));
        let accepted: usize = std::thread::scope(|s| {
            let threads: Vec<_> = (0..6)
                .map(|_| {
                    let g = Arc::clone(&fresh);
                    s.spawn(move || (0..50).filter(|_| g.limiter.check(0, 100)).count())
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).sum()
        });
        assert_eq!(accepted, 10, "10 * 100B = 1000B shared budget");
    }

    /// A global-limiter rejection leaves the session's own budget untouched,
    /// and a per-session rejection hands the global bytes back.
    #[test]
    fn global_rejection_does_not_drain_session_budget() {
        let config = RelaySessionConfig {
            bandwidth_limit: 1000,
            ..Default::default()
        };
        let session = RelaySession::new(1, config, test_addr(9000)).forwarding_handle();
        let global = GlobalRelayRateLimiter::new(100);

        assert!(session.admit_outbound(&global, 100));
        for _ in 0..20 {
            assert!(!session.admit_outbound(&global, 100), "global budget spent");
            assert!(!session.admit_inbound(&global, 100), "global budget spent");
        }
        global.set_limit(0);
        assert!(
            session.check_outbound_rate_limit(900),
            "session still has 900B after global refusals"
        );
        assert!(session.check_inbound_rate_limit(1000));

        let global = GlobalRelayRateLimiter::new(500);
        assert!(
            !session.admit_outbound(&global, 200),
            "session budget spent"
        );
        assert!(global.check(500), "refused packet was refunded globally");
    }

    #[test]
    fn global_relay_rate_limiter_limit_is_runtime_adjustable() {
        let global = GlobalRelayRateLimiter::new(0);
        assert_eq!(global.limit(), 0);
        assert!(global.check(usize::MAX / 2), "0 means unlimited");

        global.set_limit(100);
        assert_eq!(global.limit(), 100);
        assert!(!global.check(101), "single oversize payload is refused");

        global.set_limit(0);
        assert!(global.check(1_000_000));
    }
}
