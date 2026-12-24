//! Shared test helpers for command modules.
//!
//! Hoists the previously copy-pasted `start_mock_server` helper into one place
//! so every command test module shares a single implementation.

#![cfg(test)]
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use x0x_identity::profile::OwnerProfile;

use super::user_id::{adopt_with, create, AdoptBlocker, AdoptReport};

/// An install owned by one key and a second key to adopt.
pub(crate) struct AdoptFixture {
    dir: tempfile::TempDir,
    pub(crate) key: PathBuf,
    pub(crate) source: PathBuf,
}

impl AdoptFixture {
    pub(crate) async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("user.key");
        let source = dir.path().join("other/user.key");
        create(Some(key.clone()), None, false).await.unwrap();
        create(Some(source.clone()), None, false).await.unwrap();
        std::fs::create_dir_all(dir.path().join("data")).unwrap();
        Self { dir, key, source }
    }

    pub(crate) fn data_dir(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    pub(crate) fn owner_bytes(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        (
            std::fs::read(&self.key).unwrap(),
            std::fs::read(OwnerProfile::path_for_key(&self.key)).ok(),
        )
    }

    pub(crate) async fn adopt(
        &self,
        instance: Option<&str>,
        find_blocker: impl Fn(Option<&str>) -> Option<AdoptBlocker>,
    ) -> anyhow::Result<AdoptReport> {
        adopt_with(
            self.key.clone(),
            self.data_dir(),
            Some(&self.source),
            instance,
            true,
            find_blocker,
            |_, _| Ok(true),
        )
        .await
    }
}

/// Start a mock axum server that returns the given JSON for any request.
///
/// Returns the base URL and a oneshot sender that shuts the server down when
/// dropped or signalled.
pub async fn start_mock_server(
    response_json: serde_json::Value,
) -> (String, tokio::sync::oneshot::Sender<()>) {
    start_mock_server_with_status(200, response_json).await
}

/// Like [`start_mock_server`], but every response except `GET /health`
/// carries `status`, so tests can drive a command's error path with a daemon
/// refusal body. `/health` answers 200 so `ensure_running` passes.
pub async fn start_mock_server_with_status(
    status: u16,
    response_json: serde_json::Value,
) -> (String, tokio::sync::oneshot::Sender<()>) {
    use std::sync::Arc;

    let json = Arc::new(response_json);
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let json = Arc::clone(&json);
        let status = if req.uri().path() == "/health" {
            200
        } else {
            status
        };
        async move {
            let body = serde_json::to_vec(&*json).unwrap();
            axum::response::Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body))
                .unwrap()
        }
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .with_graceful_shutdown(async {
                rx.await.ok();
            })
            .await
            .ok();
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    (format!("http://{addr}"), tx)
}

/// Like [`start_mock_server`], but records every `(path, JSON body)` the
/// client sends, so tests can assert the request actually hit the expected
/// endpoint with the expected fields.
pub async fn start_capturing_mock_server(
    response_json: serde_json::Value,
) -> (
    String,
    tokio::sync::oneshot::Sender<()>,
    std::sync::Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>,
) {
    use std::sync::{Arc, Mutex};

    let json = Arc::new(response_json);
    let captured: Arc<Mutex<Vec<(String, serde_json::Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&captured);
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let json = Arc::clone(&json);
        let cap = Arc::clone(&cap);
        async move {
            let path = req.uri().path().to_string();
            let bytes = axum::body::to_bytes(req.into_body(), usize::MAX)
                .await
                .unwrap_or_default();
            let body: serde_json::Value =
                serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
            cap.lock().unwrap().push((path, body));
            let resp = serde_json::to_vec(&*json).unwrap();
            axum::response::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(resp))
                .unwrap()
        }
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .with_graceful_shutdown(async {
                rx.await.ok();
            })
            .await
            .ok();
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    (format!("http://{addr}"), tx, captured)
}
