#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![allow(missing_docs)]

//! Typed HTTP and SSE client SDK for the `x0xd` daemon.
//!
//! The default build provides [`Client`], [`X0xApi`], [`ApiPath`], [`Query`],
//! [`RequestOptions`], [`Response`], [`RawEventStream`], [`HistoryQuery`],
//! [`HistoryPage`], [`SessionPass`], [`Error`], [`retry_safe`], and [`redact`]
//! with typed errors and zero `anyhow` dependency.
//!
//! Optional features:
//! - `cli`: exposes `DaemonClient`, `NewerOperation`, `OutputFormat`, `print_value`, and `EventStream`.
//! - `rider`: exposes `RiderClient`, harness credential helpers, and `EventStream`.
//! - `mock`: exposes `MockClient` for deterministic in-memory tests.

mod client;
mod error;
mod http;
mod local_transport;
mod path;
mod query;
pub mod redact;
mod types;

#[cfg(feature = "cli")]
pub mod daemon;
#[cfg(any(feature = "cli", feature = "rider"))]
pub mod events;
#[cfg(feature = "mock")]
pub mod mock;
#[cfg(feature = "rider")]
pub mod rider;

pub use client::{retry_safe, BoxFuture, Client, Instance, X0xApi};
pub use error::Error;
pub use http::{is_loopback_url, read_api_token_in};
pub use path::{encode_path_segment, ApiPath};
pub use query::Query;
pub use types::{HistoryPage, HistoryQuery, RawEventStream, RequestOptions, Response, SessionPass};
pub use x0x_api::api::Method;
pub use x0x_api::harness::{RIDER_INBOX_DEFAULT_LIMIT, RIDER_INBOX_MAX_LIMIT};
pub use x0x_api::local_endpoint::{LocalEndpoint, LocalSocketError};

#[cfg(any(feature = "cli", feature = "rider"))]
pub use local_transport::is_transport_unreachable;
#[cfg(any(feature = "cli", feature = "rider"))]
#[doc(hidden)]
pub use local_transport::local_socket_error_in;

#[cfg(any(feature = "cli", feature = "rider"))]
pub use events::{
    DaemonEvent, DirectMessageEvent, DirectSendCancelledEvent, DirectSendDeliveredEvent,
    DirectSendExpiredEvent, DirectSendFailedEvent, EventStream, EventStreamOptions,
    ExecCompletedEvent, GossipMessageEvent, KvChangedEvent, OwnerSyncedEvent, Resync, StreamItem,
    SystemNetworkResumeEvent, TaskChangedEvent,
};
#[cfg(any(feature = "cli", feature = "rider"))]
pub use http::{build_http_client, DIRECT_SEND_TIMEOUT};

#[cfg(feature = "cli")]
pub use daemon::{
    direct_send_timeout_for, print_value, DaemonClient, DmGrantGrantee, DmGrantOptions,
    GrantIssueResponse, NewerOperation, OutputFormat, OwnerHarnessView, ResolvedHarness,
    SkippedOwnAgent, StatusResponse, DIRECT_SEND_ACK_TIMEOUT_CLI_TIMEOUT,
    MAX_SHARE_GRANT_LIFETIME_SECS,
};

#[cfg(feature = "mock")]
pub use mock::{MockClient, MockQuery, RecordedCall};

#[cfg(feature = "rider")]
pub use rider::{
    harness_dir, load_local_state, load_or_generate_keypair, load_rider_token,
    resolve_daemon_base_url, resolve_daemon_base_url_with, resolve_daemon_dir_with,
    resolve_data_dir, resolve_data_dir_from, resolve_data_dir_with, save_local_state,
    save_rider_token, validate_label, write_secret_file, HarnessLocalState, RiderClient,
};
