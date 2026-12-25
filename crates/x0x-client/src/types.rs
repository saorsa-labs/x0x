use std::collections::VecDeque;
use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::Error;

/// Per-request options for [`crate::Client`] and [`crate::X0xApi`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestOptions {
    /// Optional per-call timeout.
    ///
    /// For [`crate::X0xApi::request`], bounds the entire request (connect,
    /// headers, and response body). For [`crate::X0xApi::events`], bounds
    /// connect and response headers only; once the stream opens it stays
    /// unbounded.
    pub timeout: Option<Duration>,
}

impl RequestOptions {
    /// Construct [`RequestOptions`] with a per-call timeout.
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            timeout: Some(timeout),
        }
    }
}

/// Raw HTTP response returned by [`crate::X0xApi::request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// Raw response body bytes.
    pub body: Bytes,
}

impl Response {
    /// Returns `true` when `status` is in `200..300`.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Deserialize the response body as JSON into `T`.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, Error> {
        serde_json::from_slice(&self.body).map_err(|e| Error::Decode(e.to_string()))
    }

    /// Deserialize the response body as a [`serde_json::Value`].
    pub fn value(&self) -> Result<Value, Error> {
        self.json()
    }

    /// Borrow the response body as UTF-8 text.
    pub fn text(&self) -> Result<&str, Error> {
        std::str::from_utf8(&self.body).map_err(|e| Error::Decode(e.to_string()))
    }

    /// Extract the JSON `"error"` string from the body, if present.
    pub fn error_message(&self) -> Option<String> {
        self.json_string_field("error")
    }

    /// Extract the JSON `"reason"` string from the body, if present.
    pub fn reason(&self) -> Option<String> {
        self.json_string_field("reason")
    }

    /// Convert a non-2xx response to a typed [`Error`].
    ///
    /// HTTP 401 maps to [`Error::Unauthorized`]; all other non-2xx statuses
    /// (including 403 Forbidden) map to [`Error::Http`].
    pub(crate) fn into_http_error(self) -> Error {
        let error = self.error_message();
        let reason = self.reason();
        if self.status == 401 {
            Error::Unauthorized {
                body: self.body,
                error,
                reason,
            }
        } else {
            Error::Http {
                status: self.status,
                body: self.body,
                error,
                reason,
            }
        }
    }

    /// Convert a 2xx response to `Ok(self)`, or a non-2xx response to a typed [`Error`].
    ///
    /// HTTP 401 maps to [`Error::Unauthorized`]; all other non-2xx statuses
    /// (including 403 Forbidden) map to [`Error::Http`].
    pub fn into_success(self) -> Result<Self, Error> {
        if self.is_success() {
            return Ok(self);
        }
        Err(self.into_http_error())
    }

    fn json_string_field(&self, key: &str) -> Option<String> {
        let value: Value = serde_json::from_slice(&self.body).ok()?;
        value.get(key).and_then(|v| v.as_str()).map(str::to_string)
    }
}

enum RawEventStreamInner {
    Http(reqwest::Response),
    Chunks(VecDeque<Result<Bytes, Error>>),
}

/// Active raw byte-chunk Server-Sent Events stream opened only on a 2xx response.
///
/// For decoded, auto-reconnecting daemon events with explicit resync markers,
/// use `EventStream` (available with feature `cli` or `rider`).
pub struct RawEventStream {
    status: u16,
    inner: RawEventStreamInner,
}

impl fmt::Debug for RawEventStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match &self.inner {
            RawEventStreamInner::Http(_) => "Http",
            RawEventStreamInner::Chunks(_) => "Chunks",
        };
        f.debug_struct("RawEventStream")
            .field("status", &self.status)
            .field("kind", &kind)
            .finish()
    }
}

impl RawEventStream {
    pub(crate) fn from_http(resp: reqwest::Response) -> Result<Self, Error> {
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(Error::InvalidInput(format!(
                "RawEventStream requires a 2xx status, got {status}"
            )));
        }
        Ok(Self {
            status,
            inner: RawEventStreamInner::Http(resp),
        })
    }

    /// Construct an in-memory [`RawEventStream`] from pre-canned chunks for testing or mocks.
    ///
    /// Rejects non-2xx statuses with [`Error::InvalidInput`].
    pub fn from_chunks<I>(status: u16, chunks: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = Result<Bytes, Error>>,
    {
        if !(200..300).contains(&status) {
            return Err(Error::InvalidInput(format!(
                "RawEventStream requires a 2xx status, got {status}"
            )));
        }
        Ok(Self {
            status,
            inner: RawEventStreamInner::Chunks(chunks.into_iter().collect()),
        })
    }

    /// HTTP status code that opened this stream (always 2xx).
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Read the next raw byte chunk from the stream, returning `Ok(None)` at EOF.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, Error> {
        match &mut self.inner {
            RawEventStreamInner::Http(resp) => resp.chunk().await.map_err(|e| {
                if e.is_timeout() {
                    Error::Timeout
                } else {
                    Error::Transport(e.to_string())
                }
            }),
            RawEventStreamInner::Chunks(queue) => match queue.pop_front() {
                Some(Ok(chunk)) => Ok(Some(chunk)),
                Some(Err(err)) => Err(err),
                None => Ok(None),
            },
        }
    }
}

/// Query parameters for `GET /history`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryQuery<'a> {
    /// Required canonical scope (`dm:<agent_hex>`, `group:<stable_id>`, or `topic:<name>`).
    pub scope: &'a str,
    /// Maximum number of rows to return.
    pub limit: Option<usize>,
    /// Keyset pagination cursor: return rows strictly older than this row id.
    pub before_id: Option<i64>,
    /// Inclusive lower bound on `seen_at_ms`.
    pub since_ms: Option<i64>,
    /// Inclusive upper bound on `seen_at_ms`.
    pub until_ms: Option<i64>,
}

impl<'a> HistoryQuery<'a> {
    /// Construct a [`HistoryQuery`] for `scope` with all optional bounds unset.
    pub fn new(scope: &'a str) -> Self {
        Self {
            scope,
            limit: None,
            before_id: None,
            since_ms: None,
            until_ms: None,
        }
    }

    /// Set the maximum row limit.
    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Set the `before_id` keyset cursor.
    pub fn before_id(mut self, before_id: i64) -> Self {
        self.before_id = Some(before_id);
        self
    }

    /// Set the inclusive `since_ms` timestamp bound.
    pub fn since_ms(mut self, since_ms: i64) -> Self {
        self.since_ms = Some(since_ms);
        self
    }

    /// Set the inclusive `until_ms` timestamp bound.
    pub fn until_ms(mut self, until_ms: i64) -> Self {
        self.until_ms = Some(until_ms);
        self
    }

    pub(crate) fn to_pairs(self) -> Result<Vec<(&'static str, String)>, Error> {
        if self.scope.trim().is_empty() {
            return Err(Error::InvalidInput("history scope cannot be empty".into()));
        }
        let mut pairs = Vec::with_capacity(5);
        pairs.push(("scope", self.scope.to_string()));
        if let Some(limit) = self.limit {
            pairs.push(("limit", limit.to_string()));
        }
        if let Some(before_id) = self.before_id {
            pairs.push(("before_id", before_id.to_string()));
        }
        if let Some(since_ms) = self.since_ms {
            pairs.push(("since_ms", since_ms.to_string()));
        }
        if let Some(until_ms) = self.until_ms {
            pairs.push(("until_ms", until_ms.to_string()));
        }
        Ok(pairs)
    }
}

/// Typed page decoded from `GET /history`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryPage {
    /// History record JSON objects returned for this page.
    pub records: Vec<Value>,
    /// Number of visible records reported for this page.
    pub count: usize,
    /// Keyset cursor to pass as `before_id` for the next older page, if any.
    pub next_before_id: Option<i64>,
    /// Underlying raw HTTP response.
    pub raw: Response,
}

/// Short-lived browser/SSE session token returned by `POST /auth/session` or
/// `POST /auth/session/refresh`.
///
/// The token is redacted in [`fmt::Debug`] output (`"<hidden>"`). Call
/// [`SessionPass::expose`] or [`SessionPass::gui_url`] when handing it to a
/// WebSocket/SSE query string or browser URL.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionPass {
    token: String,
    base_url: String,
    /// Token lifetime in seconds from issuance.
    pub expires_in: u64,
    /// Session inactivity timeout in seconds.
    pub idle_timeout_secs: u64,
}

impl SessionPass {
    pub(crate) fn new(
        token: String,
        base_url: String,
        expires_in: u64,
        idle_timeout_secs: u64,
    ) -> Self {
        Self {
            token,
            base_url,
            expires_in,
            idle_timeout_secs,
        }
    }

    /// Expose the raw session token string for `Authorization: Bearer` or `?token=` use.
    pub fn expose(&self) -> &str {
        &self.token
    }

    /// Build the authenticated embedded GUI URL (`<base_url>/gui?token=<session_token>`).
    pub fn gui_url(&self) -> String {
        format!(
            "{}/gui?token={}",
            self.base_url.trim_end_matches('/'),
            self.token
        )
    }
}

impl fmt::Debug for SessionPass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionPass")
            .field("token", &"<hidden>")
            .field("expires_in", &self.expires_in)
            .field("idle_timeout_secs", &self.idle_timeout_secs)
            .finish()
    }
}
