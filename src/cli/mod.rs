//! CLI infrastructure for the `x0x` command-line tool.
//!
//! Provides `DaemonClient` for communicating with a running `x0xd` daemon,
//! output formatting, and all command implementations.

pub mod commands;

pub(crate) use x0x_client::build_http_client;
pub use x0x_client::{print_value, DaemonClient, NewerOperation, OutputFormat};

/// Print an error message to stderr.
pub fn print_error(msg: &str) {
    eprintln!("error: {msg}");
}
