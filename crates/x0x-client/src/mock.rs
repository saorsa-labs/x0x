use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use bytes::Bytes;
use serde::Serialize;
use serde_json::Value;
use x0x_api::api::Method;

use crate::client::{BoxFuture, X0xApi};
use crate::error::Error;
use crate::path::ApiPath;
use crate::query::Query;
use crate::types::{RawEventStream, RequestOptions, Response};

/// Owned representation of a [`Query`] captured by [`MockClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockQuery {
    /// [`Query::None`].
    None,
    /// [`Query::Pairs`] captured as owned `(key, value)` strings.
    Pairs(Vec<(String, String)>),
    /// [`Query::Verbatim`] captured as an owned string.
    Verbatim(String),
}

impl MockQuery {
    fn from_query(q: Query<'_>) -> Self {
        match q {
            Query::None => Self::None,
            Query::Pairs(pairs) => Self::Pairs(
                pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                    .collect(),
            ),
            Query::Verbatim(raw) => Self::Verbatim(raw.to_string()),
        }
    }
}

/// Record of one [`X0xApi`] call received by [`MockClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCall {
    /// HTTP method requested.
    pub method: Method,
    /// Validated path string.
    pub path: String,
    /// Query attached to the call.
    pub query: MockQuery,
    /// Optional JSON request body.
    pub body: Option<Value>,
    /// Per-call timeout from [`RequestOptions`].
    pub timeout: Option<Duration>,
}

/// Deterministic in-memory mock implementing [`X0xApi`].
///
/// Replies are returned in FIFO order. Calls without a queued reply record
/// the invocation and fail with [`Error::Transport`].
#[derive(Debug, Default)]
pub struct MockClient {
    replies: Mutex<VecDeque<Result<Response, Error>>>,
    event_replies: Mutex<VecDeque<Result<RawEventStream, Error>>>,
    calls: Mutex<Vec<RecordedCall>>,
}

impl MockClient {
    /// Create an empty [`MockClient`] with no queued replies.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue a reply for the next [`X0xApi::request`] call.
    pub fn push_reply(&self, reply: Result<Response, Error>) {
        if let Ok(mut queue) = self.replies.lock() {
            queue.push_back(reply);
        }
    }

    /// Queue a JSON response with `status` for the next [`X0xApi::request`] call.
    pub fn push_json<T: Serialize>(&self, status: u16, body: &T) {
        let reply = serde_json::to_vec(body)
            .map(|bytes| Response {
                status,
                body: Bytes::from(bytes),
            })
            .map_err(|e| Error::Decode(e.to_string()));
        self.push_reply(reply);
    }

    /// Queue a reply for the next [`X0xApi::events`] call.
    pub fn push_events(&self, reply: Result<RawEventStream, Error>) {
        if let Ok(mut queue) = self.event_replies.lock() {
            queue.push_back(reply);
        }
    }

    /// Queue a 200 OK [`RawEventStream`] built from `chunks` for the next [`X0xApi::events`] call.
    pub fn push_event_chunks<I>(&self, chunks: I)
    where
        I: IntoIterator<Item = Result<Bytes, Error>>,
    {
        self.push_events(RawEventStream::from_chunks(200, chunks));
    }

    /// Return a snapshot of all recorded calls so far.
    pub fn calls(&self) -> Vec<RecordedCall> {
        self.calls
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Drain and return all recorded calls so far.
    pub fn take_calls(&self) -> Vec<RecordedCall> {
        self.calls
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default()
    }

    /// Number of queued `request` replies not yet consumed.
    pub fn remaining_replies(&self) -> usize {
        self.replies.lock().map(|guard| guard.len()).unwrap_or(0)
    }

    fn record_call(
        &self,
        method: Method,
        path: &ApiPath,
        query: Query<'_>,
        body: Option<&Value>,
        options: RequestOptions,
    ) {
        if let Ok(mut calls) = self.calls.lock() {
            calls.push(RecordedCall {
                method,
                path: path.as_str().to_string(),
                query: MockQuery::from_query(query),
                body: body.cloned(),
                timeout: options.timeout,
            });
        }
    }
}

impl X0xApi for MockClient {
    fn request<'a>(
        &'a self,
        m: Method,
        p: &'a ApiPath,
        q: Query<'a>,
        b: Option<&'a Value>,
        o: RequestOptions,
    ) -> BoxFuture<'a, Result<Response, Error>> {
        let res = (|| {
            p.validate()?;
            q.validate()?;
            self.record_call(m, p, q, b, o);
            let mut queue = self
                .replies
                .lock()
                .map_err(|_| Error::Transport("mock replies mutex poisoned".into()))?;
            queue.pop_front().unwrap_or_else(|| {
                Err(Error::Transport(format!(
                    "mock client has no queued reply for {m} {}",
                    p.as_str()
                )))
            })
        })();
        Box::pin(std::future::ready(res))
    }

    fn events<'a>(
        &'a self,
        q: Query<'a>,
        o: RequestOptions,
    ) -> BoxFuture<'a, Result<RawEventStream, Error>> {
        let path = ApiPath::new("/events");
        let res = (|| {
            q.validate()?;
            self.record_call(Method::Get, &path, q, None, o);
            let mut queue = self
                .event_replies
                .lock()
                .map_err(|_| Error::Transport("mock event_replies mutex poisoned".into()))?;
            queue.pop_front().unwrap_or_else(|| {
                Err(Error::Transport(
                    "mock client has no queued reply for GET /events".into(),
                ))
            })
        })();
        Box::pin(std::future::ready(res))
    }
}
