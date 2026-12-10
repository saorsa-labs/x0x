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
//! (still exercising the full `fetch_sidecar` archive-hash, per-file hash verification,
//! and atomic per-release directory install pipeline):
//!
//! ```sh
//! X0X_REAL_LLAMA_SERVER=1 X0X_REAL_LLAMA_SERVER_ARCHIVE=/path/to/llama-b13132-bin-macos-arm64.tar.gz \
//!   cargo test --test sidecar_real_llama_server -- --ignored --nocapture
//! ```
//!
//! To reuse an already-extracted local `llama-server` binary (and its sibling shared
//! libraries in the same directory) without downloading — note that this mode hashes the
//! caller-supplied binary directly and skips the pinned-hash check:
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
    SidecarConfig, SidecarError, SidecarFetcher, SidecarFile, SidecarFileKind, SidecarManifest,
    SidecarMode, SidecarSupervisor, SIDECAR_MANIFEST_SCHEMA, SIDECAR_ROUTER_ARGS,
};

const REAL_LLAMA_GATE_ENV: &str = "X0X_REAL_LLAMA_SERVER";
const REAL_LLAMA_PATH_ENV: &str = "X0X_REAL_LLAMA_SERVER_PATH";
const REAL_LLAMA_ARCHIVE_ENV: &str = "X0X_REAL_LLAMA_SERVER_ARCHIVE";

const PINNED_TAG: &str = "b13132";
const PINNED_ISSUED_AT: u64 = 1_796_856_000;

// Verified against official https://github.com/ggml-org/llama.cpp/releases/tag/b13132
// via GitHub Releases API digest and local SHA-256 over the downloaded archives and
// every extracted file required by `llama-server`.
const MACOS_ARM64_URL: &str = "https://github.com/ggml-org/llama.cpp/releases/download/b13132/llama-b13132-bin-macos-arm64.tar.gz";
const MACOS_ARM64_ARCHIVE_SHA256: &str =
    "32af61fb235f2cced4a291977c425926884e6f2dc59bdd72017fa8285cabe7db";
const MACOS_ARM64_SIZE_BYTES: u64 = 17_266_103;
const MACOS_ARM64_FILES: &[(&str, &str, SidecarFileKind)] = &[
    (
        "llama-b13132/llama-server",
        "4f93ed7028b726f0df2db407d81621d939c7afff92625abd48ae1bba8f74bed6",
        SidecarFileKind::Executable,
    ),
    (
        "llama-b13132/libllama-server-impl.dylib",
        "75bd9a4c664d7ecb306208f0e636348e112ede0c017f0cee4cb0b9b5bf8d8cb4",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libllama-common.1.dylib",
        "e4b27a48ea88d49f0592e6f7af4def282d4b8064388f12effb32dd5d952207c3",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libmtmd.1.dylib",
        "99df10f0fffa87847733b8e594421ee77a53ffabb6590ea57e3f3e20918c9152",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libllama.1.dylib",
        "ca301df96e9b6cada791fff202deb429e0125852f758df120c041dd11c1b6c5b",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml.1.dylib",
        "584c41dd68ce78b360f4e979217b1510b4b95624de2374fbec8e8db97d46980d",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu.1.dylib",
        "313316a1cfd36b07a09c638b2f1e83eb7c67e003a98f7a0e2896093a67af9cf7",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-blas.1.dylib",
        "4b9151acb5060111cb53a78b0e05ae12f713fb2aeb8f7932072ba4818d1e26bc",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-metal.1.dylib",
        "4dda4d66400ff9be129a7ef096b04a1fa5ffd8c6aded2140b47774a1fd885f3c",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-rpc.1.dylib",
        "bdc48989f0dd47a13a94722bbf39cff5955d1e3b472006d6707270983ae8a9dd",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-base.1.dylib",
        "64faf20ecc29c0f7f46f0caadcc4b7f47ea6f63aca6f060cc7c1cebf729a8dd9",
        SidecarFileKind::SharedLibrary,
    ),
];

const LINUX_X64_URL: &str = "https://github.com/ggml-org/llama.cpp/releases/download/b13132/llama-b13132-bin-ubuntu-x64.tar.gz";
const LINUX_X64_ARCHIVE_SHA256: &str =
    "881768c96a88784bfd9e90e68855612ab3929a03c2e58c80b5492fa396588529";
const LINUX_X64_SIZE_BYTES: u64 = 23_861_853;
const LINUX_X64_FILES: &[(&str, &str, SidecarFileKind)] = &[
    (
        "llama-b13132/llama-server",
        "01a846f3c478d48f3254abb754b9c88fc808991b0b195f476dc193fbac9f3f64",
        SidecarFileKind::Executable,
    ),
    (
        "llama-b13132/libllama-server-impl.so",
        "b5015bd1d252c8818dc507d5baa6644c6ea3425dcc5500c7c7433f51e6c08965",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libllama-common.so.1",
        "a58e98e9bc750753fb07014b32e118b842064ba3ad7d84e5483bb996544ed953",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libmtmd.so.1",
        "f01b9aab8501902f027cebb6cc910c9f081910f831095f3d16c128d58f358034",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libllama.so.1",
        "5604fe0b67bfa881024a88a9436993e613ef74155c85ca8b8ac1dafc51db2a5a",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml.so.1",
        "cfe565e41d23150d9ca766e40f915d1d6e0d8c45bce154ca53a2028dd39c8583",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-base.so.1",
        "a2b8ea898f05ed6e28e75ddc541cdb208b6002d4b9c8b80b794669e798e352ac",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-alderlake.so",
        "9573a025b9a1b383003ee677cca75fcbeb20c1b6fee441ff450c78178de4f88e",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-cannonlake.so",
        "4bc60b6b4a3165120957fc82fd58098617906470823cba649420b72b470860b1",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-cascadelake.so",
        "82195ae2167159e0864ed366aa27ae15b16ab51a214eb109a65d21bb27344a7c",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-cooperlake.so",
        "ae27284f1a9bd572f6371015e472aee2e5220a069c803e99f0a829d968d22bff",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-haswell.so",
        "9e9c98c55f574a82130244dbf0a39477d7d98b1f031e2c720404b26153bf09d8",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-icelake.so",
        "4005432acc0e9ac6e0dcdbf0ded13cb0197c359801704e7515d8bf0367df9085",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-ivybridge.so",
        "57f9b4b0d222c6d6fdff80c7489a6ad52b6ce98d3bb4d81f908a654002359c74",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-piledriver.so",
        "23801427a9c6a1a4466c054b57b856ee0ff46e37b1ccb76fcfb01f15646be348",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-sandybridge.so",
        "71e9166846b8a91bf09e41679d35590f9dd86b3fa4402d34909671b3522ec005",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-sapphirerapids.so",
        "ff2f0ac6edae539960117069b8bafae57258baf5158c55811550f1ff4ac4406e",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-skylakex.so",
        "da88e15b7499d067800d522645539c7411039cc2776def859a63bce066765762",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-sse42.so",
        "571022b6bc0eb7e2f97ce48f0578e3e1a3d70a1bd227766ff0ada7e46d28704e",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-x64.so",
        "fa14b18933520e6e296c98ca29e7d51ea52aa1a10767c70f11eb745fb00161e1",
        SidecarFileKind::SharedLibrary,
    ),
    (
        "llama-b13132/libggml-cpu-zen4.so",
        "14daaadb6689f99c4b9d83e74002c36c79d4cd095319ada7a5b8a3ad756e4a55",
        SidecarFileKind::SharedLibrary,
    ),
];

fn build_sidecar_files(entries: &[(&str, &str, SidecarFileKind)]) -> Vec<SidecarFile> {
    entries
        .iter()
        .map(|(path_in_archive, sha256, kind)| SidecarFile {
            path_in_archive: (*path_in_archive).to_string(),
            sha256: (*sha256).to_string(),
            kind: *kind,
        })
        .collect()
}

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
                files: build_sidecar_files(MACOS_ARM64_FILES),
            },
            SidecarArtifact {
                target: "x86_64-unknown-linux-gnu".to_string(),
                url: LINUX_X64_URL.to_string(),
                sha256: LINUX_X64_ARCHIVE_SHA256.to_string(),
                size_bytes: LINUX_X64_SIZE_BYTES,
                files: build_sidecar_files(LINUX_X64_FILES),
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
