//! Error types for x0x identity operations.
//!
//! All identity operations use a Result type based on the [`crate::error::IdentityError`] enum,
//! providing comprehensive error handling without panics or unwraps in production code.

use thiserror::Error;
pub use x0x_identity::KeyError;

/// Comprehensive error type for all x0x identity operations.
///
/// This enum covers all possible failure modes in identity management:
/// - Cryptographic key generation failures
/// - Invalid key material
/// - PeerId verification mismatches
/// - Persistent storage I/O errors
/// - Serialization/deserialization failures
///
/// # Examples
///
/// ```ignore
/// use x0x::error::{IdentityError, Result};
///
/// fn example() -> Result<()> {
///     // Operations return Result<T>
///     Err(IdentityError::KeyGeneration("RNG failed".to_string()))
/// }
/// ```
#[derive(Error, Debug)]
pub enum IdentityError {
    /// Key generation failed (e.g., RNG failure, hardware error).
    #[error("failed to generate keypair: {0}")]
    KeyGeneration(String),

    /// Public key validation failed.
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),

    /// Secret key validation failed.
    #[error("invalid secret key: {0}")]
    InvalidSecretKey(String),

    /// PeerId verification failed - public key doesn't match the stored PeerId.
    /// This indicates a key substitution attack or corruption.
    #[error("PeerId verification failed")]
    PeerIdMismatch,

    /// Persistent storage I/O error.
    /// Wraps std::io::Error for file operations on keypairs.
    #[error("key storage error: {0}")]
    Storage(#[from] std::io::Error),

    /// ADR-0023 history store failed to initialize (e.g. the database is
    /// exclusively locked by another process).
    #[error("history initialization failed: {0}")]
    HistoryInit(String),

    /// Serialization or deserialization of keypairs failed.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Agent certificate verification failed.
    /// This indicates the certificate signature is invalid, the keys don't match,
    /// or the certificate data has been tampered with.
    #[error("certificate verification failed: {0}")]
    CertificateVerification(String),

    /// Revocation record signature or authority check failed.
    ///
    /// The record's signature is invalid, or the issuer is neither the subject
    /// (self-revocation) nor the user who certified the subject agent
    /// (issuer-revocation). Third-party revocation is never accepted.
    #[error("revocation rejected: {0}")]
    Revocation(String),

    /// A local write was rejected by a replicated store's access policy.
    ///
    /// Raised when this agent attempts to mutate a `Signed`/`Allowlisted`
    /// KV store it is not authorized to write to, or a joined replica whose
    /// authoritative owner is not yet known (fail closed). The API layer
    /// maps this to HTTP 403.
    #[error("not authorized: {0}")]
    Unauthorized(String),

    /// A local write was rejected because the store's `AppendOnly` policy
    /// makes existing keys immutable (no update to different content, no
    /// delete), even for the owner. The API layer maps this to HTTP 409
    /// Conflict.
    #[error("immutable key: {0} — append-only store; existing keys cannot be updated or deleted")]
    ImmutableKey(String),

    /// The key is not held by this replica. The API layer maps this to
    /// HTTP 404.
    #[error("key not found: {0}")]
    KeyNotFound(String),
}

impl From<KeyError> for IdentityError {
    fn from(err: KeyError) -> Self {
        match err {
            KeyError::KeyGeneration(msg) => Self::KeyGeneration(msg),
            KeyError::InvalidPublicKey(msg) => Self::InvalidPublicKey(msg),
            KeyError::InvalidSecretKey(msg) => Self::InvalidSecretKey(msg),
            KeyError::PeerIdMismatch => Self::PeerIdMismatch,
            KeyError::Storage(err) => Self::Storage(err),
            KeyError::Serialization(msg) => Self::Serialization(msg),
            KeyError::CertificateVerification(msg) => Self::CertificateVerification(msg),
        }
    }
}

/// Standard Result type for x0x identity operations.
///
/// All async and sync identity functions return `Result<T>` which is an alias for
/// `std::result::Result<T, IdentityError>`.
///
/// # Examples
///
/// ```ignore
/// use x0x::identity::MachineKeypair;
/// use x0x::error::Result;
///
/// fn create_identity() -> Result<MachineKeypair> {
///     MachineKeypair::generate()
/// }
/// ```
pub type Result<T> = std::result::Result<T, IdentityError>;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::expect_used)]
    use super::*;

    #[test]
    fn test_key_generation_error_display() {
        let err = IdentityError::KeyGeneration("RNG failed".to_string());
        assert_eq!(err.to_string(), "failed to generate keypair: RNG failed");
    }

    #[test]
    fn test_invalid_public_key_error_display() {
        let err = IdentityError::InvalidPublicKey("size mismatch".to_string());
        assert_eq!(err.to_string(), "invalid public key: size mismatch");
    }

    #[test]
    fn test_invalid_secret_key_error_display() {
        let err = IdentityError::InvalidSecretKey("corrupted".to_string());
        assert_eq!(err.to_string(), "invalid secret key: corrupted");
    }

    #[test]
    fn test_peer_id_mismatch_error_display() {
        let err = IdentityError::PeerIdMismatch;
        assert_eq!(err.to_string(), "PeerId verification failed");
    }

    #[test]
    fn test_serialization_error_display() {
        let err = IdentityError::Serialization("invalid bincode".to_string());
        assert_eq!(err.to_string(), "serialization error: invalid bincode");
    }

    #[test]
    fn test_result_type_ok() {
        let result: Result<i32> = Ok(42);
        match result {
            Ok(val) => assert_eq!(val, 42),
            Err(_) => panic!("expected Ok variant"),
        }
    }

    #[test]
    fn test_result_type_err() {
        let result: Result<i32> = Err(IdentityError::KeyGeneration("test".to_string()));
        assert!(result.is_err());
    }

    #[test]
    fn test_storage_error_conversion() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let id_err: IdentityError = io_err.into();
        assert!(matches!(id_err, IdentityError::Storage(_)));
    }

    #[test]
    fn test_error_debug() {
        let err = IdentityError::KeyGeneration("test failure".to_string());
        let debug_str = format!("{:?}", err);
        assert!(debug_str.contains("KeyGeneration"));
    }

    #[test]
    fn test_key_error_from_preserves_variants_and_display() {
        let cases: Vec<(KeyError, &str)> = vec![
            (
                KeyError::KeyGeneration("rng".into()),
                "failed to generate keypair: rng",
            ),
            (
                KeyError::InvalidPublicKey("len".into()),
                "invalid public key: len",
            ),
            (
                KeyError::InvalidSecretKey("bad".into()),
                "invalid secret key: bad",
            ),
            (KeyError::PeerIdMismatch, "PeerId verification failed"),
            (
                KeyError::Storage(std::io::Error::new(std::io::ErrorKind::NotFound, "missing")),
                "key storage error: missing",
            ),
            (
                KeyError::Serialization("bincode".into()),
                "serialization error: bincode",
            ),
            (
                KeyError::CertificateVerification("tampered".into()),
                "certificate verification failed: tampered",
            ),
        ];
        for (key_err, expected_display) in cases {
            assert_eq!(key_err.to_string(), expected_display);
            let id_err: IdentityError = key_err.into();
            assert_eq!(id_err.to_string(), expected_display);
        }
    }
}

/// Network-specific error types.
///
/// This enum covers all possible failure modes in network operations:
/// - Node creation and configuration failures
/// - Connection establishment and lifecycle management
/// - Peer discovery and cache operations
/// - NAT traversal and address discovery
/// - Stream multiplexing and data transfer
/// - Security and validation failures
/// - Resource exhaustion and limits
///
/// # Examples
///
/// ```ignore
/// use x0x::error::{NetworkError, NetworkResult};
///
/// async fn connect_to_network() -> NetworkResult<()> {
///     Err(NetworkError::ConnectionTimeout {
///         peer_id: [0u8; 32],
///         timeout: std::time::Duration::from_secs(30),
///     })
/// }
/// ```
#[derive(Error, Debug)]
pub enum NetworkError {
    /// Network node creation failed.
    #[error("failed to create network node: {0}")]
    NodeCreation(String),

    /// Connection to a peer failed with specific reason.
    #[error("connection failed: {0}")]
    ConnectionFailed(String),

    /// Remote receive pipeline is alive but currently unable to admit payloads.
    #[error("remote receive pipeline backpressured: {0}")]
    RemoteReceiveBackpressured(String),

    /// Connection attempt timed out.
    #[error("connection timeout to peer {peer_id:?} after {timeout:?}")]
    ConnectionTimeout {
        /// The peer ID we were trying to connect to.
        peer_id: [u8; 32],
        /// How long we waited before giving up.
        timeout: std::time::Duration,
    },

    /// Already connected to this peer.
    #[error("already connected to peer {0:?}")]
    AlreadyConnected([u8; 32]),

    /// Not connected to this peer.
    #[error("not connected to peer {0:?}")]
    NotConnected([u8; 32]),

    /// Connection was closed.
    #[error("connection closed to peer {0:?}")]
    ConnectionClosed([u8; 32]),

    /// Connection was reset by peer.
    #[error("connection reset by peer {0:?}")]
    ConnectionReset([u8; 32]),

    /// Peer not found in cache or network.
    #[error("peer not found: {0}")]
    PeerNotFound(String),

    /// Peer cache I/O error.
    #[error("cache error: {0}")]
    CacheError(String),

    /// NAT traversal operation failed.
    #[error("NAT traversal failed: {0}")]
    NatTraversalFailed(String),

    /// Address discovery operation failed.
    #[error("address discovery failed: {0}")]
    AddressDiscoveryFailed(String),

    /// Stream operation failed.
    #[error("stream error: {0}")]
    StreamError(String),
    /// Tailnet byte-stream: the requested stream protocol prefix is unknown.
    /// Returned by the accept path when the opener's first byte is not a
    /// recognised [`crate::streams::StreamProtocol`]; the stream is reset.
    #[error("unknown stream protocol byte: 0x{protocol_byte:02x}")]
    StreamProtocolUnknown {
        /// The rejected protocol prefix byte.
        protocol_byte: u8,
    },
    /// Tailnet byte-stream identity gate: the peer's AgentId→MachineId binding
    /// is not verified (absent from the discovery cache, or a mismatch). The
    /// stream is refused before any application byte is sent or read.
    #[error("stream peer not verified: agent {agent_id:?}")]
    PeerNotVerified {
        /// The agent id that failed verification.
        agent_id: [u8; 32],
    },
    /// Tailnet byte-stream identity gate: the peer's trust decision was not
    /// [`crate::trust::TrustDecision::Accept`] (mirrors exec + the connect
    /// gate: absence of an accept decision denies). Stream refused.
    #[error("stream peer trust rejected: agent {agent_id:?}")]
    PeerTrustRejected {
        /// The agent id whose trust decision was not Accept.
        agent_id: [u8; 32],
    },
    /// Tailnet byte-stream identity gate: the peer's agent or machine is in
    /// the local revocation set (positive knowledge of compromise → fail
    /// closed, mirroring EP3/EP4 and the relay/direct-DM gates). Refused.
    #[error("stream peer revoked: agent {agent_id:?}")]
    PeerRevoked {
        /// The revoked agent id.
        agent_id: [u8; 32],
    },
    /// Tailnet byte-stream connect-ACL gate (#131/#132): the peer's
    /// `(AgentId, MachineId)` pair is not listed in the local connect ACL
    /// while a [`crate::connect::ConnectPolicy::Enabled`] policy is active
    /// (default-closed inbound reachability). The stream is refused/reset
    /// with zero application bytes exchanged.
    #[error("stream peer not listed in connect ACL: agent {agent_id:?}")]
    PeerNotInConnectAcl {
        /// The unlisted agent id.
        agent_id: [u8; 32],
    },
    /// Tailnet byte-stream acceptor registration: an acceptor is already
    /// registered for the requested [`crate::streams::StreamProtocol`].
    /// Exactly one consumer may own a protocol's inbound streams.
    #[error("stream acceptor already registered for protocol byte 0x{protocol_byte:02x}")]
    StreamAcceptorConflict {
        /// The protocol prefix byte with a live acceptor.
        protocol_byte: u8,
    },

    /// Event broadcasting failed.
    #[error("event broadcast error: {0}")]
    BroadcastError(String),

    /// Authentication failed for a peer.
    #[error("authentication failed for peer {peer_id:?}: {reason}")]
    AuthenticationFailed {
        /// The peer ID that failed authentication.
        peer_id: [u8; 32],
        /// Why authentication failed.
        reason: String,
    },

    /// Protocol violation detected.
    #[error("protocol violation from peer {peer_id:?}: {violation}")]
    ProtocolViolation {
        /// The peer that violated the protocol.
        peer_id: [u8; 32],
        /// What was violated.
        violation: String,
    },

    /// Invalid peer ID format.
    #[error("invalid peer ID: {0}")]
    InvalidPeerId(String),

    /// Maximum connections reached.
    #[error("maximum connections reached: {current} >= {limit}")]
    MaxConnectionsReached {
        /// Current number of connections.
        current: u32,
        /// Configured maximum.
        limit: u32,
    },

    /// Message too large.
    #[error("message too large: {size} bytes exceeds limit of {limit}")]
    MessageTooLarge {
        /// Actual message size.
        size: usize,
        /// Maximum allowed size.
        limit: usize,
    },

    /// Payload too large for direct send.
    #[error("payload too large: {size} bytes exceeds limit of {max}")]
    PayloadTooLarge {
        /// Actual payload size.
        size: usize,
        /// Maximum allowed size.
        max: usize,
    },

    /// Invalid message format.
    #[error("invalid message: {0}")]
    InvalidMessage(String),

    /// Agent not connected for direct send.
    #[error("agent not connected: {0:?}")]
    AgentNotConnected([u8; 32]),

    /// Agent not found in discovery cache.
    #[error("agent not found: {0:?}")]
    AgentNotFound([u8; 32]),

    /// Channel closed unexpectedly.
    #[error("channel closed: {0}")]
    ChannelClosed(String),

    /// Invalid bootstrap node address.
    #[error("invalid bootstrap node address: {0}")]
    InvalidBootstrapNode(String),

    /// Configuration error.
    #[error("configuration error: {0}")]
    ConfigError(String),

    /// Node error from underlying ant-quic.
    #[error("node error: {0}")]
    NodeError(String),

    /// Connection error from underlying ant-quic.
    #[error("connection error: {0}")]
    ConnectionError(String),

    /// Serialization/deserialization error.
    #[error("serialization error: {0}")]
    SerializationError(String),

    /// Timestamp generation error.
    #[error("timestamp error: {0}")]
    TimestampError(String),
}

/// Standard Result type for x0x network operations.
///
/// All async and sync network functions return `NetworkResult<T>` which is an alias for
/// `std::result::Result<T, NetworkError>`.
///
/// # Examples
///
/// ```ignore
/// use x0x::error::NetworkResult;
/// use x0x::network::NetworkNode;
///
/// async fn create_node() -> NetworkResult<NetworkNode> {
///     NetworkNode::new(config, None, None).await
/// }
/// ```
pub type NetworkResult<T> = std::result::Result<T, NetworkError>;

/// Errors that can occur during presence operations.
///
/// Covers beacon broadcasting, FOAF discovery queries, event subscriptions,
/// and general presence system failures.
#[derive(Error, Debug)]
pub enum PresenceError {
    /// The presence manager has not been initialized.
    #[error("presence manager not initialized")]
    NotInitialized,

    /// Beacon broadcast failed.
    #[error("beacon broadcast failed: {0}")]
    BeaconFailed(String),

    /// Friend-of-a-friend discovery query failed.
    #[error("FOAF query failed: {0}")]
    FoafQueryFailed(String),

    /// Presence event subscription failed.
    #[error("presence subscription failed: {0}")]
    SubscriptionFailed(String),

    /// Internal presence system error.
    #[error("presence internal error: {0}")]
    Internal(String),
}

/// Converts a [`PresenceError`] into a [`NetworkError`] for integration
/// with existing error propagation chains.
impl From<PresenceError> for NetworkError {
    fn from(e: PresenceError) -> Self {
        NetworkError::NodeError(e.to_string())
    }
}

/// Standard Result type for x0x presence operations.
pub type PresenceResult<T> = std::result::Result<T, PresenceError>;

/// Errors from the durable local history store (ADR-0023).
#[derive(Error, Debug)]
pub enum HistoryError {
    /// SQLite-level failure (open, migrate, statement, transaction).
    #[error("history database error: {0}")]
    Database(String),

    /// The history database is already exclusively held by another process.
    #[error("history database is locked by another process: {0}")]
    Locked(String),

    /// A scope string could not be parsed (`dm:<agent>`, `group:<id>`, `topic:<name>`).
    #[error("invalid history scope: {0}")]
    InvalidScope(String),

    /// A record failed validation before write.
    #[error("invalid history record: {0}")]
    InvalidRecord(String),

    /// The writer channel is closed (service shut down).
    #[error("history writer is shut down")]
    WriterClosed,

    /// The bounded history writer queue is full. Callers that require a
    /// commit receipt must retry instead of silently shedding the record.
    #[error("history writer is backpressured")]
    WriterBackpressured,

    /// Filesystem error touching the database path.
    #[error("history io error: {0}")]
    Io(#[from] std::io::Error),

    /// A `[history]` rule failed validation (ADR 0116 §1), or this build
    /// cannot enforce it yet. History refuses to open; the daemon refuses
    /// to start. The message names the rule.
    #[error("{0}")]
    InvalidConfig(String),

    /// ADR 0116 §3: the local history policy keeps this record out of
    /// history (`dm_recording` or a topic rule set to `ephemeral`). Nothing
    /// was written; a caller that needs a committed row must not treat this
    /// as success.
    #[error("history record not written: the local history policy suppresses it (ADR 0116)")]
    PolicySuppressed,
}

impl From<rusqlite::Error> for HistoryError {
    fn from(e: rusqlite::Error) -> Self {
        HistoryError::Database(e.to_string())
    }
}

/// Standard Result type for x0x history operations.
pub type HistoryResult<T> = std::result::Result<T, HistoryError>;

/// Errors from the voice adapters (`voice` feature — saorsa-webrtc
/// signaling over DMs and media over `StreamProtocol::WebRtcV1`).
#[derive(Debug, thiserror::Error)]
pub enum VoiceError {
    /// A signaling message failed JSON (de)serialization.
    #[error("voice signaling serialization: {0}")]
    Serialization(#[from] serde_json::Error),

    /// The DM path refused or failed to deliver a signaling message.
    #[error("voice signaling send failed: {0}")]
    SignalingSend(String),

    /// The inbound signaling channel closed (agent shut down).
    #[error("voice signaling channel closed")]
    ChannelClosed,

    /// A voice peer id string was not 32 bytes of hex.
    #[error("invalid voice peer id: {0}")]
    InvalidPeerId(String),
}

/// Standard Result type for x0x voice operations.
pub type VoiceResult<T> = std::result::Result<T, VoiceError>;

#[cfg(test)]
mod network_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_node_creation_error_display() {
        let err = NetworkError::NodeCreation("binding failed".to_string());
        assert_eq!(
            err.to_string(),
            "failed to create network node: binding failed"
        );
    }

    #[test]
    fn test_connection_failed_error_display() {
        let err = NetworkError::ConnectionFailed("timeout".to_string());
        assert_eq!(err.to_string(), "connection failed: timeout");
    }

    #[test]
    fn test_connection_timeout_error_display() {
        let err = NetworkError::ConnectionTimeout {
            peer_id: [1u8; 32],
            timeout: Duration::from_secs(30),
        };
        assert!(err.to_string().contains("connection timeout"));
        assert!(err.to_string().contains("30s"));
    }

    #[test]
    fn test_already_connected_error_display() {
        let err = NetworkError::AlreadyConnected([2u8; 32]);
        assert!(err.to_string().contains("already connected"));
    }

    #[test]
    fn test_not_connected_error_display() {
        let err = NetworkError::NotConnected([3u8; 32]);
        assert!(err.to_string().contains("not connected"));
    }

    #[test]
    fn test_connection_closed_error_display() {
        let err = NetworkError::ConnectionClosed([4u8; 32]);
        assert!(err.to_string().contains("connection closed"));
    }

    #[test]
    fn test_connection_reset_error_display() {
        let err = NetworkError::ConnectionReset([5u8; 32]);
        assert!(err.to_string().contains("connection reset"));
    }

    #[test]
    fn test_peer_not_found_error_display() {
        let err = NetworkError::PeerNotFound("unknown peer".to_string());
        assert_eq!(err.to_string(), "peer not found: unknown peer");
    }

    #[test]
    fn test_cache_error_display() {
        let err = NetworkError::CacheError("serialization failed".to_string());
        assert_eq!(err.to_string(), "cache error: serialization failed");
    }

    #[test]
    fn test_nat_traversal_failed_error_display() {
        let err = NetworkError::NatTraversalFailed("hole punching failed".to_string());
        assert_eq!(
            err.to_string(),
            "NAT traversal failed: hole punching failed"
        );
    }

    #[test]
    fn test_address_discovery_failed_error_display() {
        let err = NetworkError::AddressDiscoveryFailed("no interfaces found".to_string());
        assert_eq!(
            err.to_string(),
            "address discovery failed: no interfaces found"
        );
    }

    #[test]
    fn test_stream_error_display() {
        let err = NetworkError::StreamError("stream closed".to_string());
        assert_eq!(err.to_string(), "stream error: stream closed");
    }

    #[test]
    fn test_broadcast_error_display() {
        let err = NetworkError::BroadcastError("receiver dropped".to_string());
        assert_eq!(err.to_string(), "event broadcast error: receiver dropped");
    }

    #[test]
    fn test_authentication_failed_error_display() {
        let err = NetworkError::AuthenticationFailed {
            peer_id: [6u8; 32],
            reason: "invalid signature".to_string(),
        };
        assert!(err.to_string().contains("authentication failed"));
        assert!(err.to_string().contains("invalid signature"));
    }

    #[test]
    fn test_protocol_violation_error_display() {
        let err = NetworkError::ProtocolViolation {
            peer_id: [7u8; 32],
            violation: "invalid message format".to_string(),
        };
        assert!(err.to_string().contains("protocol violation"));
        assert!(err.to_string().contains("invalid message format"));
    }

    #[test]
    fn test_invalid_peer_id_error_display() {
        let err = NetworkError::InvalidPeerId("wrong length".to_string());
        assert_eq!(err.to_string(), "invalid peer ID: wrong length");
    }

    #[test]
    fn test_max_connections_reached_error_display() {
        let err = NetworkError::MaxConnectionsReached {
            current: 100,
            limit: 100,
        };
        assert!(err.to_string().contains("maximum connections reached"));
        assert!(err.to_string().contains("100"));
    }

    #[test]
    fn test_message_too_large_error_display() {
        let err = NetworkError::MessageTooLarge {
            size: 1024 * 1024,
            limit: 1024,
        };
        assert!(err.to_string().contains("message too large"));
        assert!(err.to_string().contains("1048576"));
        assert!(err.to_string().contains("1024"));
    }

    #[test]
    fn test_channel_closed_error_display() {
        let err = NetworkError::ChannelClosed("sender dropped".to_string());
        assert_eq!(err.to_string(), "channel closed: sender dropped");
    }

    #[test]
    fn test_network_result_type_ok() {
        let result: NetworkResult<i32> = Ok(42);
        match result {
            Ok(val) => assert_eq!(val, 42),
            Err(_) => panic!("expected Ok variant"),
        }
    }

    #[test]
    fn test_network_result_type_err() {
        let result: NetworkResult<i32> = Err(NetworkError::NodeCreation("test".to_string()));
        assert!(result.is_err());
    }
}
