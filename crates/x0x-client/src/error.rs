use std::fmt;

use bytes::Bytes;
use x0x_api::local_endpoint::LocalSocketError;

/// Typed error returned by [`crate::Client`] and [`crate::X0xApi`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The target `x0xd` daemon is not running or cannot be reached.
    NotRunning {
        /// Named daemon instance, or `None` for the default instance or an explicit URL.
        instance: Option<String>,
        /// Resolved daemon base URL, when known.
        base_url: Option<String>,
        /// Human-readable explanation.
        message: String,
    },
    /// The daemon rejected the request with HTTP 401 Unauthorized.
    Unauthorized {
        /// Raw response body bytes.
        body: Bytes,
        /// Parsed `"error"` field from the JSON response body, if present.
        error: Option<String>,
        /// Parsed `"reason"` field from the JSON response body, if present.
        reason: Option<String>,
    },
    /// The request or connection/header wait exceeded its timeout.
    Timeout,
    /// Non-2xx HTTP status other than 401 (including 403 Forbidden).
    Http {
        /// HTTP status code.
        status: u16,
        /// Raw response body bytes.
        body: Bytes,
        /// Parsed `"error"` field from the JSON response body, if present.
        error: Option<String>,
        /// Parsed `"reason"` field from the JSON response body, if present.
        reason: Option<String>,
    },
    /// Transport, connection, or I/O failure while talking to the daemon.
    Transport(String),
    /// Local Unix-socket or Windows-named-pipe endpoint check or security refusal.
    LocalSocket(LocalSocketError),
    /// Response body could not be decoded into the expected representation.
    Decode(String),
    /// Caller-supplied path, query, URL, or instance name failed validation.
    InvalidInput(String),
}

impl Error {
    /// Returns `true` if the error represents a timeout.
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout)
    }

    /// Returns `true` if the daemon is not running or refused the connection.
    pub fn is_not_running(&self) -> bool {
        matches!(self, Self::NotRunning { .. })
    }

    /// Returns the underlying [`LocalSocketError`] if this failure came from the
    /// local Unix-socket / Windows-named-pipe transport.
    pub fn local_socket_error(&self) -> Option<&LocalSocketError> {
        match self {
            Self::LocalSocket(err) => Some(err),
            _ => None,
        }
    }

    /// Returns `true` if the daemon returned HTTP 401 Unauthorized.
    pub fn is_unauthorized(&self) -> bool {
        matches!(self, Self::Unauthorized { .. })
    }

    /// Returns `true` if the daemon returned HTTP 403 Forbidden.
    pub fn is_forbidden(&self) -> bool {
        matches!(self, Self::Http { status: 403, .. })
    }

    /// Returns `true` if the daemon returned a 5xx server error.
    pub fn is_server_error(&self) -> bool {
        matches!(self, Self::Http { status, .. } if (500..600).contains(status))
    }

    /// Returns the HTTP status code when the error came from an HTTP response.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Unauthorized { .. } => Some(401),
            Self::Http { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// Returns the parsed JSON `"error"` message, if this error came from an HTTP response.
    pub fn error_message(&self) -> Option<&str> {
        match self {
            Self::Unauthorized { error, .. } | Self::Http { error, .. } => error.as_deref(),
            _ => None,
        }
    }

    /// Returns the parsed JSON `"reason"` code, if this error came from an HTTP response.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Unauthorized { reason, .. } | Self::Http { reason, .. } => reason.as_deref(),
            _ => None,
        }
    }

    /// Returns the raw response body bytes, if this error came from an HTTP response.
    pub fn body_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Unauthorized { body, .. } | Self::Http { body, .. } => Some(body.as_ref()),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunning { message, .. } => f.write_str(message),
            Self::Unauthorized { error, reason, .. } => {
                format_http_error(f, 401, error.as_deref(), reason.as_deref())
            }
            Self::Timeout => f.write_str("request timed out"),
            Self::Http {
                status,
                error,
                reason,
                ..
            } => format_http_error(f, *status, error.as_deref(), reason.as_deref()),
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
            Self::LocalSocket(err) => err.fmt(f),
            Self::Decode(msg) => write!(f, "decode error: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
        }
    }
}

fn format_http_error(
    f: &mut fmt::Formatter<'_>,
    status: u16,
    error: Option<&str>,
    reason: Option<&str>,
) -> fmt::Result {
    let label = error.unwrap_or("request failed");
    match reason {
        Some(r) => write!(f, "{label} (HTTP {status}, reason: {r})"),
        None => write!(f, "{label} (HTTP {status})"),
    }
}

impl std::error::Error for Error {}
