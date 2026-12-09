//! Narrow error type for x0x key, certificate, and key-storage operations.

use thiserror::Error;

/// Error type for x0x key, certificate, and key-storage operations.
#[derive(Error, Debug)]
pub enum KeyError {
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

    /// Serialization or deserialization of keypairs failed.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Agent certificate verification failed.
    /// This indicates the certificate signature is invalid, the keys don't match,
    /// or the certificate data has been tampered with.
    #[error("certificate verification failed: {0}")]
    CertificateVerification(String),
}

/// Standard Result type for x0x key and storage operations.
pub type Result<T> = std::result::Result<T, KeyError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_error_display_matches_identity_error() {
        assert_eq!(
            KeyError::KeyGeneration("RNG failed".to_string()).to_string(),
            "failed to generate keypair: RNG failed"
        );
        assert_eq!(
            KeyError::InvalidPublicKey("size mismatch".to_string()).to_string(),
            "invalid public key: size mismatch"
        );
        assert_eq!(
            KeyError::InvalidSecretKey("corrupted".to_string()).to_string(),
            "invalid secret key: corrupted"
        );
        assert_eq!(
            KeyError::PeerIdMismatch.to_string(),
            "PeerId verification failed"
        );
        assert_eq!(
            KeyError::Serialization("invalid bincode".to_string()).to_string(),
            "serialization error: invalid bincode"
        );
        assert_eq!(
            KeyError::CertificateVerification("bad sig".to_string()).to_string(),
            "certificate verification failed: bad sig"
        );
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let key_err: KeyError = io_err.into();
        assert!(matches!(key_err, KeyError::Storage(_)));
        assert_eq!(key_err.to_string(), "key storage error: file not found");
    }
}
