use serde_json::{json, Value};

use super::apply::AutoApplyUpgrader;
use super::manifest::{ReleaseManifest, SCHEMA_VERSION};
use super::monitor::MAX_MANIFEST_AGE_SECS;
use super::UpgradeError;

#[tokio::test]
async fn signed_manifest_eligibility_on_apply_path() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let base = json!({"schema_version": 1, "version": "99.99.99", "channel": "stable",
        "timestamp": now, "assets": [], "skill_url": "", "skill_sha256": "00".repeat(32)});
    for (field, value, prerelease_version, eligible) in [
        ("channel", Some(json!("stable")), false, true),
        ("channel", None, false, false),
        ("channel", Some(Value::Null), false, false),
        ("channel", Some(json!(0)), false, false),
        ("channel", Some(json!("")), false, false),
        ("channel", Some(json!("unknown")), false, false),
        ("channel", Some(json!("stable")), true, false),
        ("channel", Some(json!("prerelease")), false, false),
        ("channel", Some(json!("prerelease")), true, false),
        ("timestamp", None, false, false),
        ("timestamp", Some(json!(0)), false, false),
        ("timestamp", Some(json!(now + 3600)), false, false),
        ("timestamp", Some(json!(u64::MAX)), false, false),
        (
            "timestamp",
            Some(json!(now - MAX_MANIFEST_AGE_SECS - 60)),
            false,
            false,
        ),
    ] {
        let mut wire = base.clone();
        if let Some(value) = value {
            wire[field] = value;
        } else {
            wire.as_object_mut().unwrap().remove(field);
        }
        if prerelease_version {
            wire["version"] = json!("99.99.99-rc.1");
        }
        let bytes = serde_json::to_vec(&wire).unwrap();
        if let Ok(manifest) = serde_json::from_slice::<ReleaseManifest>(&bytes) {
            let result = AutoApplyUpgrader::new("x0xd")
                .apply_upgrade_from_manifest(&manifest)
                .await;
            assert_eq!(
                matches!(result, Err(UpgradeError::NoPlatformAsset)),
                eligible,
                "apply: {wire}"
            );
        }
    }
    for schema_version in [0, SCHEMA_VERSION + 1, u32::MAX] {
        let mut wire = base.clone();
        wire["schema_version"] = json!(schema_version);
        let manifest: ReleaseManifest = serde_json::from_value(wire).unwrap();
        let expected = format!("unsupported manifest schema_version {schema_version} ");
        let result = AutoApplyUpgrader::new("x0xd")
            .apply_upgrade_from_manifest(&manifest)
            .await;
        assert!(
            matches!(&result, Err(UpgradeError::InvalidManifest(reason)) if reason.starts_with(&expected)),
            "schema {schema_version}: {result:?}"
        );
    }
}

#[test]
fn release_error_converts_to_the_same_upgrade_error() {
    use x0x_release::ReleaseError;
    let cases = [
        ReleaseError::InvalidManifest("payload too short".into()),
        ReleaseError::ManifestTimestampInFuture {
            timestamp: 10,
            now: 1,
            max_future_skew_secs: 300,
        },
        ReleaseError::ManifestSignatureInvalid,
        ReleaseError::ManifestFetchFailed("GitHub API error: 500".into()),
    ];
    for release in cases {
        let text = release.to_string();
        let upgrade = UpgradeError::from(release);
        assert_eq!(upgrade.to_string(), text);
        assert!(matches!(
            upgrade,
            UpgradeError::InvalidManifest(_)
                | UpgradeError::ManifestTimestampInFuture { .. }
                | UpgradeError::ManifestSignatureInvalid
                | UpgradeError::ManifestFetchFailed(_)
        ));
    }
    assert!(matches!(
        UpgradeError::from(ReleaseError::InvalidManifest("x".into())),
        UpgradeError::InvalidManifest(reason) if reason == "x"
    ));
    assert!(matches!(
        UpgradeError::from(ReleaseError::ManifestTimestampInFuture {
            timestamp: 10,
            now: 1,
            max_future_skew_secs: 300,
        }),
        UpgradeError::ManifestTimestampInFuture {
            timestamp: 10,
            now: 1,
            max_future_skew_secs: 300,
        }
    ));
    assert!(matches!(
        UpgradeError::from(ReleaseError::ManifestSignatureInvalid),
        UpgradeError::ManifestSignatureInvalid
    ));
    assert!(matches!(
        UpgradeError::from(ReleaseError::ManifestFetchFailed("y".into())),
        UpgradeError::ManifestFetchFailed(reason) if reason == "y"
    ));
}
