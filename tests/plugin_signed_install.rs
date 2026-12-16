#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Integration tests for signed plugin installation and SHA-256 weight manifest verification.
//!
//! Covers valid ML-DSA-65 signed archive + weight manifest installs as well as
//! 100% rejection of unsigned, tampered, wrong-key, malformed, path-traversal,
//! missing-weight, and symlink-escape artifacts.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::write::GzEncoder;
use flate2::Compression;
use saorsa_pqc::api::sig::ml_dsa_65;
use tar::{Builder, EntryType, Header};
use tempfile::TempDir;
use x0x::cli::commands::plugin::{install_with_key, remove, PluginInstallOpts};
use x0x::cli::OutputFormat;
use x0x_api::plugins::{
    fae_config_path, fae_dir, plugins_dir, plugins_lock_path, read_plugins_lock, render_fae_toml,
    sha256_hex_bytes, verify_weight_manifest_files, FaePluginConfig, FaeTriggerMode,
    PluginWeightManifest, WeightFileEntry, WeightManifestError, DEFAULT_FAE_MODEL,
    PLUGIN_WEIGHT_MANIFEST_SCHEMA,
};
use x0x_release::signature::{sign_with_context, PUBLIC_KEY_SIZE, SIGNATURE_SIZE};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_x0x")
}

fn generate_keypair() -> ([u8; PUBLIC_KEY_SIZE], Vec<u8>) {
    let dsa = ml_dsa_65();
    let (pk, sk) = dsa.generate_keypair().expect("generate ML-DSA-65 keypair");
    let pk_arr: [u8; PUBLIC_KEY_SIZE] = pk
        .to_bytes()
        .try_into()
        .expect("ML-DSA-65 public key length");
    (pk_arr, sk.to_bytes())
}

fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let enc = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = Builder::new(enc);
    for (path, data) in entries {
        let mut header = Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, path, *data)
            .expect("append tar entry");
    }
    let enc = builder.into_inner().expect("finish tar");
    enc.finish().expect("finish gzip")
}

struct SignedBundleFixture {
    _dir: TempDir,
    archive_path: PathBuf,
    archive_sig_path: PathBuf,
    manifest_path: PathBuf,
    manifest_sig_path: PathBuf,
    archive_bytes: Vec<u8>,
    manifest_json: Vec<u8>,
    weight_bytes: Vec<u8>,
}

impl SignedBundleFixture {
    fn create(sk: &[u8]) -> Self {
        Self::create_with_version(sk, "0.2.0")
    }

    fn create_with_version(sk: &[u8], version: &str) -> Self {
        Self::create_with_version_and_weight(sk, version, "weights/adapter_model.safetensors")
    }

    fn create_with_version_and_weight(sk: &[u8], version: &str, weight_rel_path: &str) -> Self {
        let dir = tempfile::tempdir().expect("fixture dir");
        let weight_bytes = b"fae-lora-weights-binary-payload-v1".to_vec();
        let archive_bytes = build_tar_gz(&[
            ("README.md", b"# x0x-Fae signed release\n"),
            ("pyproject.toml", b"[project]\nname = \"x0x-fae\"\n"),
            (weight_rel_path, &weight_bytes),
        ]);
        let archive_sig = sign_with_context(sk, &archive_bytes).expect("sign archive");

        let manifest = PluginWeightManifest {
            schema_version: PLUGIN_WEIGHT_MANIFEST_SCHEMA,
            plugin_id: "fae".to_string(),
            plugin_version: version.to_string(),
            model_id: DEFAULT_FAE_MODEL.to_string(),
            model_revision: Some("a".repeat(40)),
            artifact_sha256: Some(sha256_hex_bytes(&archive_bytes)),
            files: vec![WeightFileEntry {
                path: weight_rel_path.to_string(),
                sha256: sha256_hex_bytes(&weight_bytes),
                size_bytes: weight_bytes.len() as u64,
            }],
        };
        let manifest_json = serde_json::to_vec_pretty(&manifest).expect("serialize manifest");
        let manifest_sig = sign_with_context(sk, &manifest_json).expect("sign manifest");

        let archive_path = dir.path().join("x0x-fae.tar.gz");
        let archive_sig_path = dir.path().join("x0x-fae.tar.gz.sig");
        let manifest_path = dir.path().join("weights.manifest.json");
        let manifest_sig_path = dir.path().join("weights.manifest.json.sig");

        fs::write(&archive_path, &archive_bytes).expect("write archive");
        fs::write(&archive_sig_path, &archive_sig).expect("write archive sig");
        fs::write(&manifest_path, &manifest_json).expect("write manifest");
        fs::write(&manifest_sig_path, &manifest_sig).expect("write manifest sig");

        Self {
            _dir: dir,
            archive_path,
            archive_sig_path,
            manifest_path,
            manifest_sig_path,
            archive_bytes,
            manifest_json,
            weight_bytes,
        }
    }
}

fn make_opts<'a>(
    archive: &'a Path,
    archive_sig: Option<&'a Path>,
    manifest: Option<&'a Path>,
    manifest_sig: Option<&'a Path>,
    weights_dir: Option<&'a Path>,
) -> PluginInstallOpts<'a> {
    PluginInstallOpts {
        name: "fae",
        artifact: Some(archive.to_str().unwrap()),
        artifact_sig: archive_sig.map(|p| p.to_str().unwrap()),
        weights_manifest: manifest.map(|p| p.to_str().unwrap()),
        weights_manifest_sig: manifest_sig.map(|p| p.to_str().unwrap()),
        weights_dir,
        skip_venv: true,
        model: None,
        adapter: None,
    }
}

#[tokio::test]
async fn valid_signed_archive_and_weight_manifest_installs_and_records_hashes() {
    let (pk, sk) = generate_keypair();
    let fixture = SignedBundleFixture::create(&sk);
    let home = tempfile::tempdir().expect("x0x home");

    let opts = make_opts(&fixture.archive_path, None, None, None, None);
    install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
        .await
        .expect("signed install must succeed");

    let installed_weight = fae_dir(home.path()).join("weights/adapter_model.safetensors");
    assert_eq!(fs::read(&installed_weight).unwrap(), fixture.weight_bytes);

    let lock = read_plugins_lock(&plugins_lock_path(home.path())).expect("read plugins.lock");
    let rec = lock.plugins.get("fae").expect("fae lock record");
    assert!(rec.verified_signature);
    assert_eq!(
        rec.manifest_sha256.as_deref(),
        Some(sha256_hex_bytes(&fixture.manifest_json).as_str())
    );
    assert_eq!(
        rec.artifact_sha256.as_deref(),
        Some(sha256_hex_bytes(&fixture.archive_bytes).as_str())
    );
}

#[tokio::test]
async fn unsigned_archive_missing_sig_rejected_without_lock_or_file_mutation() {
    let (pk, sk) = generate_keypair();
    let fixture = SignedBundleFixture::create(&sk);
    fs::remove_file(&fixture.archive_sig_path).expect("remove archive sig");

    let home = tempfile::tempdir().expect("x0x home");
    let opts = make_opts(&fixture.archive_path, None, None, None, None);
    let err = install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("signature"),
        "unexpected error: {err}"
    );
    assert!(!fae_dir(home.path()).exists());
    assert!(!plugins_lock_path(home.path()).exists());
}

#[tokio::test]
async fn tampered_archive_one_bit_flip_rejected_and_preserves_prior_install() {
    let (pk, sk) = generate_keypair();
    let fixture = SignedBundleFixture::create(&sk);
    let home = tempfile::tempdir().expect("x0x home");

    // Seed a valid install first to prove failed re-install leaves existing install intact.
    let opts = make_opts(&fixture.archive_path, None, None, None, None);
    install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
        .await
        .expect("initial install succeeds");
    let lock_before = fs::read(plugins_lock_path(home.path())).expect("read lock before");

    // Flip 1 bit in the archive.
    let mut tampered = fixture.archive_bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    fs::write(&fixture.archive_path, &tampered).expect("write tampered archive");

    let err = install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("verification failed"),
        "unexpected error: {err}"
    );
    assert_eq!(
        fs::read(plugins_lock_path(home.path())).expect("read lock after"),
        lock_before
    );
    assert!(fae_dir(home.path()).join("README.md").exists());
}

#[tokio::test]
async fn wrong_signing_key_and_malformed_truncated_sig_rejected() {
    let (pk1, sk1) = generate_keypair();
    let (pk2, _sk2) = generate_keypair();
    let fixture = SignedBundleFixture::create(&sk1);
    let home = tempfile::tempdir().expect("x0x home");

    let opts = make_opts(&fixture.archive_path, None, None, None, None);
    assert!(
        install_with_key(home.path(), &opts, OutputFormat::Text, &pk2)
            .await
            .is_err()
    );
    assert!(!fae_dir(home.path()).exists());
    assert!(!plugins_lock_path(home.path()).exists());

    // Truncated signature against the matching key `pk1` is also rejected.
    let truncated_sig = fixture._dir.path().join("truncated.sig");
    let orig_sig = fs::read(&fixture.archive_sig_path).unwrap();
    assert_eq!(orig_sig.len(), SIGNATURE_SIZE);
    fs::write(&truncated_sig, &orig_sig[..128]).unwrap();

    let opts_trunc = make_opts(
        &fixture.archive_path,
        Some(&truncated_sig),
        None,
        None,
        None,
    );
    assert!(
        install_with_key(home.path(), &opts_trunc, OutputFormat::Text, &pk1)
            .await
            .is_err()
    );
    assert!(!fae_dir(home.path()).exists());
}

#[tokio::test]
async fn unsigned_and_tampered_weight_manifest_rejected() {
    let (pk, sk) = generate_keypair();
    let fixture = SignedBundleFixture::create(&sk);
    let home = tempfile::tempdir().expect("x0x home");

    // Remove weights.manifest.json.sig -> unsigned manifest rejected.
    fs::remove_file(&fixture.manifest_sig_path).expect("remove manifest sig");
    let opts = make_opts(&fixture.archive_path, None, None, None, None);
    assert!(
        install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
            .await
            .is_err()
    );
    assert!(!fae_dir(home.path()).exists());
    assert!(!plugins_lock_path(home.path()).exists());

    // Restore valid sig, then flip 1 bit in weights.manifest.json -> rejected.
    let valid_sig = sign_with_context(&sk, &fixture.manifest_json).unwrap();
    fs::write(&fixture.manifest_sig_path, valid_sig).unwrap();
    let mut tampered_json = fixture.manifest_json.clone();
    tampered_json[2] ^= 0x01;
    fs::write(&fixture.manifest_path, tampered_json).unwrap();

    assert!(
        install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
            .await
            .is_err()
    );
    assert!(!fae_dir(home.path()).exists());
    assert!(!plugins_lock_path(home.path()).exists());
}

#[tokio::test]
async fn tampered_and_missing_weight_files_rejected() {
    let (pk, sk) = generate_keypair();
    let fixture = SignedBundleFixture::create(&sk);
    let home = tempfile::tempdir().expect("x0x home");

    // External weights_dir with tampered weight file (1-bit flip).
    let weights_dir = tempfile::tempdir().expect("weights dir");
    fs::create_dir_all(weights_dir.path().join("weights")).unwrap();
    let mut bad_weights = fixture.weight_bytes.clone();
    bad_weights[0] ^= 0x01;
    fs::write(
        weights_dir.path().join("weights/adapter_model.safetensors"),
        bad_weights,
    )
    .unwrap();

    let opts = make_opts(
        &fixture.archive_path,
        None,
        Some(&fixture.manifest_path),
        Some(&fixture.manifest_sig_path),
        Some(weights_dir.path()),
    );
    let err = install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("SHA-256 mismatch"),
        "unexpected error: {err}"
    );
    assert!(!fae_dir(home.path()).exists());
    assert!(!plugins_lock_path(home.path()).exists());

    // Remove the weight file -> missing weight file rejected.
    fs::remove_file(weights_dir.path().join("weights/adapter_model.safetensors")).unwrap();
    let err = install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("missing weight file"),
        "unexpected error: {err}"
    );
    assert!(!fae_dir(home.path()).exists());
}

#[tokio::test]
async fn path_traversal_in_manifest_and_archive_rejected() {
    let (pk, sk) = generate_keypair();

    // 1. Signed manifest containing ../evil path traversal is rejected by manifest validation.
    let dir = tempfile::tempdir().expect("dir");
    let evil_bytes = b"evil";
    let archive_bytes = build_tar_gz(&[("README.md", b"# Fae\n")]);
    let archive_sig = sign_with_context(&sk, &archive_bytes).unwrap();
    let bad_manifest = PluginWeightManifest {
        schema_version: PLUGIN_WEIGHT_MANIFEST_SCHEMA,
        plugin_id: "fae".to_string(),
        plugin_version: "0.2.0".to_string(),
        model_id: DEFAULT_FAE_MODEL.to_string(),
        model_revision: None,
        artifact_sha256: Some(sha256_hex_bytes(&archive_bytes)),
        files: vec![WeightFileEntry {
            path: "../evil.bin".to_string(),
            sha256: sha256_hex_bytes(evil_bytes),
            size_bytes: evil_bytes.len() as u64,
        }],
    };
    let manifest_json = serde_json::to_vec(&bad_manifest).unwrap();
    let manifest_sig = sign_with_context(&sk, &manifest_json).unwrap();

    let archive_path = dir.path().join("fae.tar.gz");
    let archive_sig_path = dir.path().join("fae.tar.gz.sig");
    let manifest_path = dir.path().join("weights.manifest.json");
    let manifest_sig_path = dir.path().join("weights.manifest.json.sig");
    fs::write(&archive_path, &archive_bytes).unwrap();
    fs::write(&archive_sig_path, &archive_sig).unwrap();
    fs::write(&manifest_path, &manifest_json).unwrap();
    fs::write(&manifest_sig_path, &manifest_sig).unwrap();

    let home = tempfile::tempdir().expect("home");
    let opts = make_opts(&archive_path, None, None, None, None);
    let err = install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("invalid weight file path"),
        "unexpected error: {err}"
    );
    assert!(!fae_dir(home.path()).exists());

    // 2. Absolute path in manifest is also rejected.
    let abs_manifest = PluginWeightManifest {
        files: vec![WeightFileEntry {
            path: "/etc/passwd".to_string(),
            sha256: sha256_hex_bytes(evil_bytes),
            size_bytes: evil_bytes.len() as u64,
        }],
        ..bad_manifest
    };
    assert!(matches!(
        abs_manifest.validate(),
        Err(WeightManifestError::InvalidPath { .. })
    ));

    // 3. Signed tar.gz containing a symlink entry is rejected during extraction.
    let enc = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = Builder::new(enc);
    let mut hdr = Header::new_gnu();
    hdr.set_entry_type(EntryType::Symlink);
    hdr.set_size(0);
    hdr.set_mode(0o777);
    hdr.set_link_name("/etc/passwd").unwrap();
    hdr.set_cksum();
    builder
        .append_data(&mut hdr, "weights/escape", std::io::empty())
        .unwrap();
    let symlink_tar = builder.into_inner().unwrap().finish().unwrap();
    let symlink_sig = sign_with_context(&sk, &symlink_tar).unwrap();
    fs::write(&archive_path, &symlink_tar).unwrap();
    fs::write(&archive_sig_path, &symlink_sig).unwrap();
    // Restore valid manifest so archive extraction is what rejects.
    let valid_manifest = PluginWeightManifest {
        schema_version: PLUGIN_WEIGHT_MANIFEST_SCHEMA,
        plugin_id: "fae".to_string(),
        plugin_version: "0.2.0".to_string(),
        model_id: DEFAULT_FAE_MODEL.to_string(),
        model_revision: None,
        artifact_sha256: Some(sha256_hex_bytes(&symlink_tar)),
        files: vec![WeightFileEntry {
            path: "weights/dummy.bin".to_string(),
            sha256: sha256_hex_bytes(b"dummy"),
            size_bytes: 5,
        }],
    };
    let valid_json = serde_json::to_vec(&valid_manifest).unwrap();
    let valid_sig = sign_with_context(&sk, &valid_json).unwrap();
    fs::write(&manifest_path, valid_json).unwrap();
    fs::write(&manifest_sig_path, valid_sig).unwrap();

    let err = install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("symlinks"),
        "unexpected error: {err}"
    );
    assert!(!fae_dir(home.path()).exists());
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_escape_outside_weights_dir_rejected() {
    let (pk, sk) = generate_keypair();
    let fixture = SignedBundleFixture::create(&sk);
    let home = tempfile::tempdir().expect("home");
    let outside = tempfile::tempdir().expect("outside");
    let outside_secret = outside.path().join("secret.safetensors");
    fs::write(&outside_secret, &fixture.weight_bytes).unwrap();

    let weights_dir = tempfile::tempdir().expect("weights dir");
    fs::create_dir_all(weights_dir.path().join("weights")).unwrap();
    std::os::unix::fs::symlink(
        &outside_secret,
        weights_dir.path().join("weights/adapter_model.safetensors"),
    )
    .unwrap();

    // Direct API check.
    let parsed: PluginWeightManifest = serde_json::from_slice(&fixture.manifest_json).unwrap();
    assert!(matches!(
        verify_weight_manifest_files(weights_dir.path(), &parsed),
        Err(WeightManifestError::UnsafeSymlinkOrEscape { .. })
    ));

    // Full install pipeline check.
    let opts = make_opts(
        &fixture.archive_path,
        None,
        Some(&fixture.manifest_path),
        Some(&fixture.manifest_sig_path),
        Some(weights_dir.path()),
    );
    let err = install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("symlink"),
        "unexpected error: {err}"
    );
    assert!(!fae_dir(home.path()).exists());
    assert!(!plugins_lock_path(home.path()).exists());
}

#[test]
fn cli_binary_rejects_unsigned_and_untrusted_artifacts_by_default() {
    let (_pk, sk) = generate_keypair();
    let fixture = SignedBundleFixture::create(&sk);
    let home = tempfile::tempdir().expect("home");
    let home_str = home.path().to_string_lossy().to_string();

    // Signed with an ephemeral test key (NOT embedded RELEASE_SIGNING_KEY) -> must be rejected by x0x CLI.
    let out = Command::new(bin_path())
        .args([
            "plugin",
            "install",
            "fae",
            "--artifact",
            fixture.archive_path.to_str().unwrap(),
            "--skip-venv",
        ])
        .env("HOME", &home_str)
        .env("X0X_HOME", &home_str)
        .env("XDG_DATA_HOME", &home_str)
        .output()
        .expect("spawn x0x plugin install");
    assert!(
        !out.status.success(),
        "x0x binary must reject non-release-key signature"
    );
    assert!(!fae_dir(home.path()).exists());
    assert!(!plugins_lock_path(home.path()).exists());

    // Verify no --skip-verify or --public-key escape hatch flag exists in CLI help.
    let help = Command::new(bin_path())
        .args(["plugin", "install", "--help"])
        .output()
        .expect("spawn x0x plugin install --help");
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(!help_text.contains("--skip-verify"));
    assert!(!help_text.contains("--public-key"));
}

#[tokio::test]
async fn archive_embedded_signed_weight_manifest_verified_when_no_sibling_manifest() {
    let (pk, sk) = generate_keypair();
    let dir = tempfile::tempdir().expect("dir");
    let weight_bytes = b"embedded-manifest-weights-v1";
    let manifest = PluginWeightManifest {
        schema_version: PLUGIN_WEIGHT_MANIFEST_SCHEMA,
        plugin_id: "fae".to_string(),
        plugin_version: "0.3.0".to_string(),
        model_id: DEFAULT_FAE_MODEL.to_string(),
        model_revision: None,
        artifact_sha256: None,
        files: vec![WeightFileEntry {
            path: "weights/model.bin".to_string(),
            sha256: sha256_hex_bytes(weight_bytes),
            size_bytes: weight_bytes.len() as u64,
        }],
    };
    let manifest_json = serde_json::to_vec_pretty(&manifest).unwrap();
    let manifest_sig = sign_with_context(&sk, &manifest_json).unwrap();

    let archive_bytes = build_tar_gz(&[
        ("README.md", b"# x0x-Fae embedded manifest\n"),
        ("weights.manifest.json", &manifest_json),
        ("weights.manifest.json.sig", &manifest_sig),
        ("weights/model.bin", weight_bytes),
    ]);
    let archive_sig = sign_with_context(&sk, &archive_bytes).unwrap();

    let archive_path = dir.path().join("x0x-fae-bundled.tar.gz");
    let archive_sig_path = dir.path().join("x0x-fae-bundled.tar.gz.sig");
    fs::write(&archive_path, &archive_bytes).unwrap();
    fs::write(&archive_sig_path, &archive_sig).unwrap();

    let home = tempfile::tempdir().expect("home");
    let opts = make_opts(&archive_path, None, None, None, None);
    install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
        .await
        .expect("bundled manifest install must succeed");

    let lock = read_plugins_lock(&plugins_lock_path(home.path())).unwrap();
    let rec = lock.plugins.get("fae").unwrap();
    assert!(rec.verified_signature);
    assert_eq!(rec.plugin_version.as_deref(), Some("0.3.0"));
    assert_eq!(
        rec.manifest_sha256.as_deref(),
        Some(sha256_hex_bytes(&manifest_json).as_str())
    );
}

#[tokio::test]
async fn manifest_artifact_sha256_mismatch_and_missing_external_binding_rejected() {
    let (pk, sk) = generate_keypair();
    let fixture_a = SignedBundleFixture::create_with_version(&sk, "0.2.0");
    // Build a second distinct signed archive with different contents.
    let other_archive = build_tar_gz(&[
        ("README.md", b"# other archive\n"),
        ("weights/adapter_model.safetensors", &fixture_a.weight_bytes),
    ]);
    let other_sig = sign_with_context(&sk, &other_archive).unwrap();
    let other_dir = tempfile::tempdir().expect("other dir");
    let other_archive_path = other_dir.path().join("other.tar.gz");
    let other_archive_sig_path = other_dir.path().join("other.tar.gz.sig");
    fs::write(&other_archive_path, &other_archive).unwrap();
    fs::write(&other_archive_sig_path, &other_sig).unwrap();

    let home = tempfile::tempdir().expect("home");
    // Pair `other_archive` with `fixture_a`'s signed manifest -> must fail due to artifact_sha256 mismatch.
    let opts = make_opts(
        &other_archive_path,
        Some(&other_archive_sig_path),
        Some(&fixture_a.manifest_path),
        Some(&fixture_a.manifest_sig_path),
        None,
    );
    let err = install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("artifact_sha256 mismatch"),
        "unexpected error: {err}"
    );
    assert!(!fae_dir(home.path()).exists());

    // External manifest with `artifact_sha256: None` must also be rejected.
    let unbound_manifest = PluginWeightManifest {
        schema_version: PLUGIN_WEIGHT_MANIFEST_SCHEMA,
        plugin_id: "fae".to_string(),
        plugin_version: "0.2.0".to_string(),
        model_id: DEFAULT_FAE_MODEL.to_string(),
        model_revision: None,
        artifact_sha256: None,
        files: vec![WeightFileEntry {
            path: "weights/adapter_model.safetensors".to_string(),
            sha256: sha256_hex_bytes(&fixture_a.weight_bytes),
            size_bytes: fixture_a.weight_bytes.len() as u64,
        }],
    };
    let unbound_json = serde_json::to_vec(&unbound_manifest).unwrap();
    let unbound_sig = sign_with_context(&sk, &unbound_json).unwrap();
    let unbound_path = other_dir.path().join("unbound.manifest.json");
    let unbound_sig_path = other_dir.path().join("unbound.manifest.json.sig");
    fs::write(&unbound_path, unbound_json).unwrap();
    fs::write(&unbound_sig_path, unbound_sig).unwrap();

    let opts_unbound = make_opts(
        &other_archive_path,
        Some(&other_archive_sig_path),
        Some(&unbound_path),
        Some(&unbound_sig_path),
        None,
    );
    let err = install_with_key(home.path(), &opts_unbound, OutputFormat::Text, &pk)
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("missing required `artifact_sha256`"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn anti_rollback_rejects_downgrade_and_persists_across_remove() {
    let (pk, sk) = generate_keypair();
    let v030_rc10 = SignedBundleFixture::create_with_version(&sk, "0.3.0-rc.10");
    let v030_rc2 = SignedBundleFixture::create_with_version(&sk, "0.3.0-rc.2");
    let v030 = SignedBundleFixture::create_with_version(&sk, "0.3.0");
    let home = tempfile::tempdir().expect("home");

    install_with_key(
        home.path(),
        &make_opts(&v030_rc10.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .expect("0.3.0-rc.10 install succeeds");

    // Pre-release downgrade (0.3.0-rc.2 < 0.3.0-rc.10 per SemVer §11) must be rejected.
    let err = install_with_key(
        home.path(),
        &make_opts(&v030_rc2.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("downgrade"),
        "unexpected error: {err}"
    );
    let lock = read_plugins_lock(&plugins_lock_path(home.path())).unwrap();
    assert_eq!(
        lock.plugins["fae"].plugin_version.as_deref(),
        Some("0.3.0-rc.10")
    );

    // Upgrade to final 0.3.0 succeeds.
    install_with_key(
        home.path(),
        &make_opts(&v030.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .expect("0.3.0 upgrade succeeds");
    let lock = read_plugins_lock(&plugins_lock_path(home.path())).unwrap();
    assert_eq!(lock.plugins["fae"].plugin_version.as_deref(), Some("0.3.0"));

    // Removing the plugin must retain the `min_versions` floor so reinstalling rc.10 fails.
    remove(home.path(), "fae", OutputFormat::Text)
        .await
        .expect("remove succeeds");
    let err = install_with_key(
        home.path(),
        &make_opts(&v030_rc10.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("downgrade"),
        "downgrade after remove must still be rejected: {err}"
    );
}

#[tokio::test]
async fn model_pinning_and_adapter_verification_enforced() {
    let (pk, sk) = generate_keypair();
    let fixture = SignedBundleFixture::create(&sk);
    let home = tempfile::tempdir().expect("home");

    // Conflicting --model override rejected.
    let mut bad_model = make_opts(&fixture.archive_path, None, None, None, None);
    bad_model.model = Some("evil/unverified-model");
    let err = install_with_key(home.path(), &bad_model, OutputFormat::Text, &pk)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("does not match signed manifest"),
        "unexpected error: {err}"
    );
    assert!(!fae_dir(home.path()).exists());

    // Unverified --adapter path rejected.
    let mut bad_adapter = make_opts(&fixture.archive_path, None, None, None, None);
    bad_adapter.adapter = Some(Path::new("weights/not-in-manifest.safetensors"));
    let err = install_with_key(home.path(), &bad_adapter, OutputFormat::Text, &pk)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("not covered by any entry"),
        "unexpected error: {err}"
    );
    assert!(!fae_dir(home.path()).exists());

    // Absolute --adapter path rejected.
    let mut abs_adapter = make_opts(&fixture.archive_path, None, None, None, None);
    abs_adapter.adapter = Some(Path::new("/tmp/evil-adapter.safetensors"));
    let err = install_with_key(home.path(), &abs_adapter, OutputFormat::Text, &pk)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("invalid --adapter path") && msg.contains("must be relative"),
        "unexpected error: {msg}"
    );
    assert!(!msg.contains("not covered"), "unexpected error: {msg}");

    // Relative --adapter inside signed manifest succeeds and resolves under install_dir.
    let mut good_adapter = make_opts(&fixture.archive_path, None, None, None, None);
    good_adapter.adapter = Some(Path::new("weights/adapter_model.safetensors"));
    install_with_key(home.path(), &good_adapter, OutputFormat::Text, &pk)
        .await
        .expect("verified adapter install succeeds");

    let expected_adapter = fae_dir(home.path()).join("weights/adapter_model.safetensors");
    let lock = read_plugins_lock(&plugins_lock_path(home.path())).unwrap();
    assert_eq!(
        lock.plugins["fae"].adapter_path.as_ref(),
        Some(&expected_adapter)
    );
    let fae_toml = fs::read_to_string(x0x_api::plugins::fae_config_path(home.path())).unwrap();
    assert!(fae_toml.contains(&expected_adapter.display().to_string()));
    assert!(fae_toml.contains(&format!("model_revision = \"{}\"", "a".repeat(40))));
}

#[tokio::test]
async fn external_weights_dir_staged_into_install_dir_and_isolated_from_later_mutation() {
    let (pk, sk) = generate_keypair();
    let dir = tempfile::tempdir().expect("dir");
    let weight_bytes = b"external-huge-weight-shard-v1";
    // Archive itself does NOT contain the weight file (simulates side-loaded weights_dir).
    let archive_bytes = build_tar_gz(&[("README.md", b"# x0x-Fae\n")]);
    let archive_sig = sign_with_context(&sk, &archive_bytes).unwrap();
    let manifest = PluginWeightManifest {
        schema_version: PLUGIN_WEIGHT_MANIFEST_SCHEMA,
        plugin_id: "fae".to_string(),
        plugin_version: "0.2.0".to_string(),
        model_id: DEFAULT_FAE_MODEL.to_string(),
        model_revision: None,
        artifact_sha256: Some(sha256_hex_bytes(&archive_bytes)),
        files: vec![WeightFileEntry {
            path: "weights/shard-0001.safetensors".to_string(),
            sha256: sha256_hex_bytes(weight_bytes),
            size_bytes: weight_bytes.len() as u64,
        }],
    };
    let manifest_json = serde_json::to_vec(&manifest).unwrap();
    let manifest_sig = sign_with_context(&sk, &manifest_json).unwrap();

    let archive_path = dir.path().join("x0x-fae.tar.gz");
    let archive_sig_path = dir.path().join("x0x-fae.tar.gz.sig");
    let manifest_path = dir.path().join("weights.manifest.json");
    let manifest_sig_path = dir.path().join("weights.manifest.json.sig");
    fs::write(&archive_path, &archive_bytes).unwrap();
    fs::write(&archive_sig_path, &archive_sig).unwrap();
    fs::write(&manifest_path, &manifest_json).unwrap();
    fs::write(&manifest_sig_path, &manifest_sig).unwrap();

    let ext_weights = tempfile::tempdir().expect("ext weights");
    fs::create_dir_all(ext_weights.path().join("weights")).unwrap();
    let ext_file = ext_weights.path().join("weights/shard-0001.safetensors");
    fs::write(&ext_file, weight_bytes).unwrap();

    let home = tempfile::tempdir().expect("home");
    let mut opts = make_opts(
        &archive_path,
        Some(&archive_sig_path),
        Some(&manifest_path),
        Some(&manifest_sig_path),
        Some(ext_weights.path()),
    );
    opts.adapter = Some(Path::new("weights/shard-0001.safetensors"));

    install_with_key(home.path(), &opts, OutputFormat::Text, &pk)
        .await
        .expect("external weights_dir install succeeds");

    // Mutating or deleting the external weights dir after install must NOT affect installed weights.
    fs::write(&ext_file, b"post-install-tamper").unwrap();
    let installed_weight = fae_dir(home.path()).join("weights/shard-0001.safetensors");
    assert_eq!(fs::read(&installed_weight).unwrap(), weight_bytes);
}

#[tokio::test]
async fn reinstall_preserves_custom_fae_toml_fields() {
    let (pk, sk) = generate_keypair();
    let v020 = SignedBundleFixture::create_with_version(&sk, "0.2.0");
    let v030 = SignedBundleFixture::create_with_version(&sk, "0.3.0");
    let home = tempfile::tempdir().expect("home");

    install_with_key(
        home.path(),
        &make_opts(&v020.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .expect("initial install succeeds");

    let custom_cfg = FaePluginConfig {
        enabled: false,
        trigger_mode: FaeTriggerMode::WakeWord,
        wake_word: "hey cosmos".to_string(),
        backend: "mlx".to_string(),
        speaker: "Ethan".to_string(),
        diary_store_name: "custom.diary".to_string(),
        input_device: Some("Studio Mic".to_string()),
        output_device: Some("Studio Out".to_string()),
        circle_group_id: Some("circle-123".to_string()),
        ..FaePluginConfig::default()
    };
    let cfg_path = fae_config_path(home.path());
    fs::write(&cfg_path, render_fae_toml(&custom_cfg, home.path())).expect("write custom fae.toml");

    install_with_key(
        home.path(),
        &make_opts(&v030.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .expect("reinstall succeeds");

    let raw = fs::read_to_string(&cfg_path).expect("read fae.toml");
    let parsed: FaePluginConfig = toml::from_str(&raw).expect("parse fae.toml");
    assert!(parsed.enabled);
    assert_eq!(parsed.model, DEFAULT_FAE_MODEL);
    assert_eq!(parsed.model_revision, Some("a".repeat(40)));
    assert_eq!(parsed.trigger_mode, FaeTriggerMode::WakeWord);
    assert_eq!(parsed.wake_word, "hey cosmos");
    assert_eq!(parsed.backend, "mlx");
    assert_eq!(parsed.speaker, "Ethan");
    assert_eq!(parsed.diary_store_name, "custom.diary");
    assert_eq!(parsed.input_device.as_deref(), Some("Studio Mic"));
    assert_eq!(parsed.output_device.as_deref(), Some("Studio Out"));
    assert_eq!(parsed.circle_group_id.as_deref(), Some("circle-123"));
}

#[tokio::test]
async fn corrupt_plugins_lock_rejected_before_swap_leaves_previous_install_intact() {
    let (pk, sk) = generate_keypair();
    let v020 = SignedBundleFixture::create_with_version(&sk, "0.2.0");
    let v030 = SignedBundleFixture::create_with_version(&sk, "0.3.0");
    let home = tempfile::tempdir().expect("home");

    install_with_key(
        home.path(),
        &make_opts(&v020.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .expect("initial install succeeds");

    let marker = fae_dir(home.path()).join("prior.marker");
    fs::write(&marker, b"v020-prior").expect("write marker");

    let custom_cfg = FaePluginConfig {
        enabled: false,
        trigger_mode: FaeTriggerMode::WakeWord,
        wake_word: "hey prior".to_string(),
        backend: "mlx".to_string(),
        ..FaePluginConfig::default()
    };
    let cfg_path = fae_config_path(home.path());
    fs::write(&cfg_path, render_fae_toml(&custom_cfg, home.path())).expect("write custom fae.toml");
    let cfg_before = fs::read(&cfg_path).expect("read fae.toml before");

    fs::write(plugins_lock_path(home.path()), b"{corrupt").expect("corrupt plugins.lock");

    let err = install_with_key(
        home.path(),
        &make_opts(&v030.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .unwrap_err();
    assert!(!err.to_string().is_empty());
    assert_eq!(fs::read(&marker).expect("marker intact"), b"v020-prior");
    assert_eq!(fs::read(&cfg_path).expect("fae.toml intact"), cfg_before);
}

#[tokio::test]
async fn post_swap_lock_write_failure_restores_previous_install_and_fae_toml() {
    let (pk, sk) = generate_keypair();
    let v020 = SignedBundleFixture::create_with_version(&sk, "0.2.0");
    let v030 = SignedBundleFixture::create_with_version(&sk, "0.3.0");
    let home = tempfile::tempdir().expect("home");

    install_with_key(
        home.path(),
        &make_opts(&v020.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .expect("initial install succeeds");

    let marker = fae_dir(home.path()).join("prior.marker");
    fs::write(&marker, b"v020-prior").expect("write marker");

    let custom_cfg = FaePluginConfig {
        enabled: false,
        trigger_mode: FaeTriggerMode::WakeWord,
        wake_word: "hey prior".to_string(),
        backend: "mlx".to_string(),
        ..FaePluginConfig::default()
    };
    let cfg_path = fae_config_path(home.path());
    fs::write(&cfg_path, render_fae_toml(&custom_cfg, home.path())).expect("write custom fae.toml");
    let cfg_before = fs::read(&cfg_path).expect("read fae.toml before");
    let lock_before = fs::read(plugins_lock_path(home.path())).expect("read plugins.lock before");

    let blocking_lock_tmp =
        plugins_dir(home.path()).join(format!(".plugins.lock.{}.tmp", std::process::id()));
    fs::create_dir_all(&blocking_lock_tmp).expect("create blocking lock tmp dir");

    let err = install_with_key(
        home.path(),
        &make_opts(&v030.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .unwrap_err();
    assert!(!err.to_string().is_empty());
    assert_eq!(fs::read(&marker).expect("marker restored"), b"v020-prior");
    assert_eq!(fs::read(&cfg_path).expect("fae.toml restored"), cfg_before);
    assert_eq!(
        fs::read(plugins_lock_path(home.path())).expect("plugins.lock intact"),
        lock_before
    );
}

#[tokio::test]
async fn post_swap_lock_write_failure_on_fresh_install_removes_install_dir_and_fae_toml() {
    let (pk, sk) = generate_keypair();
    let v020 = SignedBundleFixture::create_with_version(&sk, "0.2.0");
    let home = tempfile::tempdir().expect("home");

    fs::create_dir_all(plugins_dir(home.path())).expect("create plugins dir");
    let blocking_lock_tmp =
        plugins_dir(home.path()).join(format!(".plugins.lock.{}.tmp", std::process::id()));
    fs::create_dir_all(&blocking_lock_tmp).expect("create blocking lock tmp dir");

    let err = install_with_key(
        home.path(),
        &make_opts(&v020.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("failed to create") && msg.contains(&blocking_lock_tmp.display().to_string()),
        "unexpected error: {msg}"
    );
    assert!(!fae_dir(home.path()).exists());
    assert!(!fae_config_path(home.path()).exists());
    assert!(!plugins_lock_path(home.path()).exists());
}

#[tokio::test]
async fn reinstall_without_adapter_preserves_verified_adapter_and_rejects_unverified_or_missing() {
    let (pk, sk) = generate_keypair();
    let v020 = SignedBundleFixture::create_with_version(&sk, "0.2.0");
    let v030 = SignedBundleFixture::create_with_version(&sk, "0.3.0");
    let v040 = SignedBundleFixture::create_with_version_and_weight(
        &sk,
        "0.4.0",
        "weights/v040_adapter.safetensors",
    );
    let home = tempfile::tempdir().expect("home");
    let cfg_path = fae_config_path(home.path());
    let expected_v020_adapter = fae_dir(home.path()).join("weights/adapter_model.safetensors");

    let mut initial_opts = make_opts(&v020.archive_path, None, None, None, None);
    initial_opts.adapter = Some(Path::new("weights/adapter_model.safetensors"));
    install_with_key(home.path(), &initial_opts, OutputFormat::Text, &pk)
        .await
        .expect("initial adapter install succeeds");

    let cfg_v020: FaePluginConfig =
        toml::from_str(&fs::read_to_string(&cfg_path).expect("read v020 fae.toml"))
            .expect("parse v020 fae.toml");
    assert_eq!(cfg_v020.adapter_path.as_ref(), Some(&expected_v020_adapter));
    let lock_v020 = read_plugins_lock(&plugins_lock_path(home.path())).expect("read v020 lock");
    assert_eq!(
        lock_v020.plugins["fae"].adapter_path.as_ref(),
        Some(&expected_v020_adapter)
    );

    install_with_key(
        home.path(),
        &make_opts(&v030.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .expect("reinstall without --adapter preserves existing verified adapter");

    let cfg_v030: FaePluginConfig =
        toml::from_str(&fs::read_to_string(&cfg_path).expect("read v030 fae.toml"))
            .expect("parse v030 fae.toml");
    assert_eq!(cfg_v030.adapter_path.as_ref(), Some(&expected_v020_adapter));
    let lock_v030 = read_plugins_lock(&plugins_lock_path(home.path())).expect("read v030 lock");
    assert_eq!(
        lock_v030.plugins["fae"].plugin_version.as_deref(),
        Some("0.3.0")
    );
    assert_eq!(
        lock_v030.plugins["fae"].adapter_path.as_ref(),
        Some(&expected_v020_adapter)
    );

    let err = install_with_key(
        home.path(),
        &make_opts(&v040.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .unwrap_err();
    let uncovered_msg = err.to_string();
    assert!(
        uncovered_msg.contains("not covered by the signed weights.manifest.json"),
        "unexpected error: {uncovered_msg}"
    );
    assert!(
        !uncovered_msg.contains("is invalid"),
        "unexpected error: {uncovered_msg}"
    );
    let lock_after_reject =
        read_plugins_lock(&plugins_lock_path(home.path())).expect("read lock after reject");
    assert_eq!(
        lock_after_reject.plugins["fae"].plugin_version.as_deref(),
        Some("0.3.0")
    );
    let cfg_after_reject: FaePluginConfig =
        toml::from_str(&fs::read_to_string(&cfg_path).expect("read fae.toml after reject"))
            .expect("parse fae.toml after reject");
    assert_eq!(
        cfg_after_reject.adapter_path.as_ref(),
        Some(&expected_v020_adapter)
    );

    let mut v040_opts = make_opts(&v040.archive_path, None, None, None, None);
    v040_opts.adapter = Some(Path::new("weights/v040_adapter.safetensors"));
    install_with_key(home.path(), &v040_opts, OutputFormat::Text, &pk)
        .await
        .expect("explicit --adapter switches to v040 adapter");

    let expected_v040_adapter = fae_dir(home.path()).join("weights/v040_adapter.safetensors");
    let cfg_v040: FaePluginConfig =
        toml::from_str(&fs::read_to_string(&cfg_path).expect("read v040 fae.toml"))
            .expect("parse v040 fae.toml");
    assert_eq!(cfg_v040.adapter_path.as_ref(), Some(&expected_v040_adapter));
    let lock_v040 = read_plugins_lock(&plugins_lock_path(home.path())).expect("read v040 lock");
    assert_eq!(
        lock_v040.plugins["fae"].adapter_path.as_ref(),
        Some(&expected_v040_adapter)
    );

    let mut outside_cfg = cfg_v040.clone();
    outside_cfg.adapter_path = Some(PathBuf::from("/tmp/outside-adapter.safetensors"));
    fs::write(&cfg_path, render_fae_toml(&outside_cfg, home.path()))
        .expect("write outside adapter fae.toml");
    let err = install_with_key(
        home.path(),
        &make_opts(&v040.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .unwrap_err();
    let outside_msg = err.to_string();
    assert!(
        outside_msg.contains("is outside"),
        "unexpected error: {outside_msg}"
    );
    assert!(
        !outside_msg.contains("not covered"),
        "unexpected error: {outside_msg}"
    );
    let lock_after_outside =
        read_plugins_lock(&plugins_lock_path(home.path())).expect("read lock after outside");
    assert_eq!(
        lock_after_outside.plugins["fae"].adapter_path.as_ref(),
        Some(&expected_v040_adapter)
    );

    let mut invalid_cfg = cfg_v040.clone();
    invalid_cfg.adapter_path = Some(PathBuf::from("../outside-adapter.safetensors"));
    fs::write(&cfg_path, render_fae_toml(&invalid_cfg, home.path()))
        .expect("write invalid adapter fae.toml");
    let err = install_with_key(
        home.path(),
        &make_opts(&v040.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .unwrap_err();
    let invalid_msg = err.to_string();
    assert!(
        invalid_msg.contains("is invalid"),
        "unexpected error: {invalid_msg}"
    );
    assert!(
        !invalid_msg.contains("not covered"),
        "unexpected error: {invalid_msg}"
    );
    let lock_after_invalid =
        read_plugins_lock(&plugins_lock_path(home.path())).expect("read lock after invalid");
    assert_eq!(
        lock_after_invalid.plugins["fae"].adapter_path.as_ref(),
        Some(&expected_v040_adapter)
    );

    let mut cleared_cfg = cfg_v040;
    cleared_cfg.adapter_path = None;
    fs::write(&cfg_path, render_fae_toml(&cleared_cfg, home.path()))
        .expect("write cleared adapter fae.toml");
    install_with_key(
        home.path(),
        &make_opts(&v040.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .expect("reinstall succeeds after clearing adapter_path from fae.toml");

    let cfg_cleared: FaePluginConfig =
        toml::from_str(&fs::read_to_string(&cfg_path).expect("read cleared fae.toml"))
            .expect("parse cleared fae.toml");
    assert_eq!(cfg_cleared.adapter_path, None);
    let lock_cleared =
        read_plugins_lock(&plugins_lock_path(home.path())).expect("read cleared lock");
    assert_eq!(lock_cleared.plugins["fae"].adapter_path, None);
}

#[cfg(unix)]
#[tokio::test]
async fn reinstall_accepts_symlinked_home_adapter_path_and_rejects_outside_path() {
    let (pk, sk) = generate_keypair();
    let v020 = SignedBundleFixture::create_with_version(&sk, "0.2.0");
    let v030 = SignedBundleFixture::create_with_version(&sk, "0.3.0");
    let scratch = tempfile::tempdir().expect("scratch");
    let real_home = scratch.path().join("real_home");
    let link_home = scratch.path().join("link_home");
    fs::create_dir_all(&real_home).expect("create real home");
    std::os::unix::fs::symlink(&real_home, &link_home).expect("symlink home");

    let mut initial_opts = make_opts(&v020.archive_path, None, None, None, None);
    initial_opts.adapter = Some(Path::new("weights/adapter_model.safetensors"));
    install_with_key(&real_home, &initial_opts, OutputFormat::Text, &pk)
        .await
        .expect("initial install via real_home succeeds");

    install_with_key(
        &link_home,
        &make_opts(&v030.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .expect("reinstall via symlinked home preserves verified adapter");

    let expected_link_adapter = fae_dir(&link_home).join("weights/adapter_model.safetensors");
    let cfg_v030: FaePluginConfig = toml::from_str(
        &fs::read_to_string(fae_config_path(&link_home)).expect("read v030 fae.toml"),
    )
    .expect("parse v030 fae.toml");
    assert_eq!(cfg_v030.adapter_path.as_ref(), Some(&expected_link_adapter));

    let mut outside_cfg = cfg_v030;
    outside_cfg.adapter_path = Some(PathBuf::from("/tmp/outside-adapter.safetensors"));
    fs::write(
        fae_config_path(&link_home),
        render_fae_toml(&outside_cfg, &link_home),
    )
    .expect("write outside adapter fae.toml");

    let err = install_with_key(
        &link_home,
        &make_opts(&v030.archive_path, None, None, None, None),
        OutputFormat::Text,
        &pk,
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("is outside"), "unexpected error: {msg}");
    assert!(!msg.contains("not covered"), "unexpected error: {msg}");
}
