//! Opt-in integration test verifying `fetch_sidecar` and `SidecarSupervisor` against an
//! official `ggml-org/llama.cpp` release binary in `--models-dir` router mode.
//!
//! Ignored by default so normal CI never touches the network. To run locally:
//!
//! ```sh
//! X0X_REAL_LLAMA_SERVER=1 cargo test --test sidecar_real_llama_server -- --ignored --nocapture
//! ```
//!
//! To reuse an already-downloaded official release archive without hitting the network
//! (still exercising the full `fetch_sidecar` hash-verification and extraction pipeline):
//!
//! ```sh
//! X0X_REAL_LLAMA_SERVER=1 X0X_REAL_LLAMA_SERVER_ARCHIVE=/path/to/llama-b13132-bin-macos-arm64.tar.gz \
//!   cargo test --test sidecar_real_llama_server -- --ignored --nocapture
//! ```
//!
//! To reuse an already-extracted local `llama-server` binary (and its sibling shared
//! libraries in the same directory) without downloading:
//!
//! ```sh
//! X0X_REAL_LLAMA_SERVER=1 X0X_REAL_LLAMA_SERVER_PATH=/path/to/llama-server \
//!   cargo test --test sidecar_real_llama_server -- --ignored --nocapture
//! ```
//!
//! No model weights are downloaded; the server is started against an empty temporary
//! `--models-dir`.

use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tempfile::TempDir;
use x0x::ai::sidecar::{
    fetch_sidecar, sha256_file_hex, ByteStream, ReqwestSidecarFetcher, SidecarArtifact,
    SidecarConfig, SidecarError, SidecarFetcher, SidecarManifest, SidecarMode, SidecarSupervisor,
    SIDECAR_MANIFEST_SCHEMA, SIDECAR_ROUTER_ARGS,
};

const REAL_LLAMA_GATE_ENV: &str = "X0X_REAL_LLAMA_SERVER";
const REAL_LLAMA_PATH_ENV: &str = "X0X_REAL_LLAMA_SERVER_PATH";
const REAL_LLAMA_ARCHIVE_ENV: &str = "X0X_REAL_LLAMA_SERVER_ARCHIVE";

const PINNED_TAG: &str = "b13132";
const PINNED_ISSUED_AT: u64 = 1_796_856_000;
const PINNED_BINARY_PATH_IN_ARCHIVE: &str = "llama-b13132/llama-server";

// Verified against official https://github.com/ggml-org/llama.cpp/releases/tag/b13132
// via GitHub Releases API digest and local `shasum -a 256` on the downloaded archive
// and extracted `llama-b13132/llama-server` binary.
const MACOS_ARM64_URL: &str = "https://github.com/ggml-org/llama.cpp/releases/download/b13132/llama-b13132-bin-macos-arm64.tar.gz";
const MACOS_ARM64_ARCHIVE_SHA256: &str =
    "32af61fb235f2cced4a291977c425926884e6f2dc59bdd72017fa8285cabe7db";
const MACOS_ARM64_SIZE_BYTES: u64 = 17_266_103;
const MACOS_ARM64_BINARY_SHA256: &str =
    "4f93ed7028b726f0df2db407d81621d939c7afff92625abd48ae1bba8f74bed6";

const LINUX_X64_URL: &str = "https://github.com/ggml-org/llama.cpp/releases/download/b13132/llama-b13132-bin-ubuntu-x64.tar.gz";
const LINUX_X64_ARCHIVE_SHA256: &str =
    "881768c96a88784bfd9e90e68855612ab3929a03c2e58c80b5492fa396588529";
const LINUX_X64_SIZE_BYTES: u64 = 23_861_853;
const LINUX_X64_BINARY_SHA256: &str =
    "01a846f3c478d48f3254abb754b9c88fc808991b0b195f476dc193fbac9f3f64";

fn host_target_triple() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64")
    )))]
    {
        panic!("unsupported host target for pinned llama.cpp release; set {REAL_LLAMA_PATH_ENV}");
    }
}

fn pinned_manifest() -> SidecarManifest {
    SidecarManifest {
        schema: SIDECAR_MANIFEST_SCHEMA,
        llama_cpp_tag: PINNED_TAG.to_string(),
        issued_at: PINNED_ISSUED_AT,
        artifacts: vec![
            SidecarArtifact {
                target: "aarch64-apple-darwin".to_string(),
                url: MACOS_ARM64_URL.to_string(),
                sha256: MACOS_ARM64_ARCHIVE_SHA256.to_string(),
                size_bytes: MACOS_ARM64_SIZE_BYTES,
                binary_path_in_archive: PINNED_BINARY_PATH_IN_ARCHIVE.to_string(),
                binary_sha256: MACOS_ARM64_BINARY_SHA256.to_string(),
            },
            SidecarArtifact {
                target: "x86_64-unknown-linux-gnu".to_string(),
                url: LINUX_X64_URL.to_string(),
                sha256: LINUX_X64_ARCHIVE_SHA256.to_string(),
                size_bytes: LINUX_X64_SIZE_BYTES,
                binary_path_in_archive: PINNED_BINARY_PATH_IN_ARCHIVE.to_string(),
                binary_sha256: LINUX_X64_BINARY_SHA256.to_string(),
            },
        ],
    }
}

struct LocalArchiveFetcher {
    archive_path: PathBuf,
}

#[async_trait]
impl SidecarFetcher for LocalArchiveFetcher {
    async fn fetch(&self, _url: &str) -> Result<ByteStream, SidecarError> {
        let bytes = tokio::fs::read(&self.archive_path)
            .await
            .map_err(|source| SidecarError::Io {
                path: self.archive_path.clone(),
                source,
            })?;
        let chunks: Vec<Result<Bytes, SidecarError>> = bytes
            .chunks(64 * 1024)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        Ok(Box::pin(futures::stream::iter(chunks)))
    }
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if raw_pid <= 0 {
        return false;
    }
    unsafe { libc::kill(raw_pid, 0) == 0 }
}

#[tokio::test]
#[ignore = "opt-in real llama-server test; run with X0X_REAL_LLAMA_SERVER=1 -- --ignored"]
async fn real_llama_server_accepts_models_dir_and_enforces_bearer_auth() {
    if std::env::var(REAL_LLAMA_GATE_ENV).as_deref() != Ok("1") {
        eprintln!(
            "skipping real llama-server test: set {REAL_LLAMA_GATE_ENV}=1 to enable network/binary test"
        );
        return;
    }

    assert!(
        SIDECAR_ROUTER_ARGS.contains(&"--models-dir"),
        "const router arg table must include --models-dir"
    );

    let workspace = TempDir::new().expect("create temp workspace");
    let install_dir = workspace.path().join("bin");
    let empty_models_dir = workspace.path().join("models");
    std::fs::create_dir_all(&empty_models_dir).expect("create empty models dir");
    let pidfile = workspace.path().join("sidecar.pid");

    let mut cfg = if let Ok(existing_path) = std::env::var(REAL_LLAMA_PATH_ENV) {
        let exe = PathBuf::from(existing_path);
        let hash = sha256_file_hex(&exe).expect("hash X0X_REAL_LLAMA_SERVER_PATH");
        SidecarConfig::new(exe, hash, empty_models_dir.clone(), pidfile.clone())
    } else if let Ok(archive_path) = std::env::var(REAL_LLAMA_ARCHIVE_ENV) {
        let manifest = pinned_manifest();
        manifest.validate().expect("pinned manifest must validate");
        let fetcher = LocalArchiveFetcher {
            archive_path: PathBuf::from(archive_path),
        };
        let installed = fetch_sidecar(&manifest, host_target_triple(), &fetcher, &install_dir)
            .await
            .expect("verify and extract official llama-server release archive");
        SidecarConfig::from_installed(&installed, empty_models_dir.clone(), pidfile.clone())
    } else {
        let manifest = pinned_manifest();
        manifest.validate().expect("pinned manifest must validate");
        let fetcher = ReqwestSidecarFetcher::new().expect("build HTTPS sidecar fetcher");
        let installed = fetch_sidecar(&manifest, host_target_triple(), &fetcher, &install_dir)
            .await
            .expect("fetch and verify official llama-server release");
        SidecarConfig::from_installed(&installed, empty_models_dir.clone(), pidfile.clone())
    };

    cfg.shared_router_override = Some(None);
    cfg.startup_health_timeout = Duration::from_secs(30);
    cfg.health_probe_timeout = Duration::from_secs(5);
    cfg.shutdown_grace_period = Duration::from_secs(5);
    cfg.idle_unload_timeout = None;

    let mut supervisor = SidecarSupervisor::new(cfg).expect("create supervisor");
    let (base_url, pid) = match supervisor
        .start()
        .await
        .expect("real llama-server must start cleanly with SIDECAR_ROUTER_ARGS")
    {
        SidecarMode::Managed {
            base_url,
            pid,
            restart_count,
        } => {
            assert_eq!(restart_count, 0);
            (base_url, pid)
        }
        other => panic!("expected Managed mode, got {other:?}"),
    };

    supervisor
        .probe_health()
        .await
        .expect("unauthenticated /health probe must succeed");

    // Confirm the process remains healthy and did not exit with an unknown-argument/usage error.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        supervisor.mode(),
        SidecarMode::Managed {
            base_url: base_url.clone(),
            pid,
            restart_count: 0,
        },
        "real llama-server must stay up after accepting --models-dir"
    );

    let bearer_key = supervisor
        .bearer_key()
        .expect("managed supervisor must hold bearer key")
        .expose()
        .to_string();
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .expect("build loopback HTTP client");

    let models_url = format!("{base_url}/v1/models");
    let unauth_resp = client
        .get(&models_url)
        .send()
        .await
        .expect("GET /v1/models without bearer key");
    assert_eq!(
        unauth_resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "/v1/models without bearer key must be rejected with 401"
    );

    let auth_resp = client
        .get(&models_url)
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {bearer_key}"),
        )
        .send()
        .await
        .expect("GET /v1/models with bearer key");
    assert_eq!(
        auth_resp.status(),
        reqwest::StatusCode::OK,
        "/v1/models with bearer key must succeed"
    );
    let body: serde_json::Value = auth_resp
        .json()
        .await
        .expect("/v1/models body must be valid JSON");
    assert_eq!(body["object"], "list");
    assert!(
        body["data"].is_array(),
        "expected /v1/models data array, got {body}"
    );

    supervisor
        .shutdown()
        .await
        .expect("supervisor shutdown must succeed");
    assert_eq!(supervisor.mode(), SidecarMode::Stopped { reason: None });
    assert!(!pidfile.exists(), "pidfile must be removed on shutdown");

    #[cfg(unix)]
    {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while is_pid_alive(pid) && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !is_pid_alive(pid),
            "real llama-server child pid {pid} survived shutdown"
        );
    }
}
