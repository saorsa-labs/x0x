#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![allow(missing_docs)]

//! Typed HTTP and SSE client SDK for the `x0xd` daemon.
//!
//! The default build provides [`Client`], [`X0xApi`], [`ApiPath`], [`Query`],
//! [`RequestOptions`], [`Response`], [`EventStream`], [`HistoryQuery`],
//! [`HistoryPage`], [`SessionPass`], [`Error`], and [`retry_safe`] with typed
//! errors and zero `anyhow` dependency.
//!
//! Optional features:
//! - `cli`: exposes [`DaemonClient`], [`NewerOperation`], [`OutputFormat`], and [`print_value`].
//! - `rider`: exposes [`RiderClient`] and harness credential helpers.
//! - `mock`: exposes [`MockClient`] for deterministic in-memory tests.

mod client;
mod error;
mod http;
mod path;
mod query;
mod types;

#[cfg(feature = "cli")]
pub mod daemon;
#[cfg(feature = "mock")]
pub mod mock;
#[cfg(feature = "rider")]
pub mod rider;

pub use client::{retry_safe, BoxFuture, Client, Instance, X0xApi};
pub use error::Error;
pub use http::{is_loopback_url, read_api_token_in};
pub use path::{encode_path_segment, ApiPath};
pub use query::Query;
pub use types::{EventStream, HistoryPage, HistoryQuery, RequestOptions, Response, SessionPass};
pub use x0x_api::api::Method;

#[cfg(any(feature = "cli", feature = "rider"))]
pub use http::build_http_client;

#[cfg(feature = "cli")]
pub use daemon::{
    direct_send_timeout_for, print_value, DaemonClient, NewerOperation, OutputFormat,
    DIRECT_SEND_ACK_TIMEOUT_CLI_TIMEOUT, DIRECT_SEND_TIMEOUT,
};

#[cfg(feature = "mock")]
pub use mock::{MockClient, MockQuery, RecordedCall};

#[cfg(feature = "rider")]
pub use rider::{
    harness_dir, load_local_state, load_or_generate_keypair, load_rider_token,
    resolve_daemon_base_url, resolve_data_dir, save_local_state, save_rider_token, validate_label,
    write_secret_file, HarnessLocalState, RiderClient,
};
