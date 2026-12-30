//! The lib test binary never installs jemalloc, so only a spawned `x0xd`
//! covers its `#[global_allocator]` selection.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

#[path = "harness/src/daemon.rs"]
mod daemon;

use daemon::DaemonFixture;

#[tokio::test]
#[cfg_attr(
    feature = "profile-heap",
    ignore = "x0xd under dhat takes about 30 s to start, the fixture's limit"
)]
async fn status_names_the_allocator_x0xd_was_built_with() {
    let d = DaemonFixture::start("status-allocator").await;
    let status: serde_json::Value = d
        .authed_client(Duration::from_secs(20))
        .get(d.url("/status"))
        .send()
        .await
        .expect("GET /status")
        .json()
        .await
        .expect("status json");

    let allocator = &status["allocator"];
    if cfg!(all(feature = "jemalloc", not(feature = "profile-heap"))) {
        assert_eq!(allocator["name"], "jemalloc", "{status}");
        assert_eq!(allocator["jemalloc"]["dirty_decay_ms"], 1000, "{status}");
    } else {
        assert_eq!(allocator["name"], "system", "{status}");
        assert!(allocator["jemalloc"].is_null(), "{status}");
    }
}
