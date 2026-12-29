//! GitHub release monitor: polls for new versions, downloads and verifies
//! manifests, and returns `VerifiedRelease` with pre-encoded gossip payloads.

use std::time::Duration;

use reqwest::Client;
use semver::Version;
use serde::Deserialize;
use tracing::{debug, info, warn};

use super::manifest::{
    encode_signed_manifest, verify_eligible_manifest, ReleaseManifest, SCHEMA_VERSION,
};
use super::signature::RELEASE_SIGNING_KEY;
use super::ReleaseError;

/// Default GitHub API base URL. Used only as a last-resort fallback: the
/// unauthenticated API allows 60 requests an hour per IP.
const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";

/// Default github.com base URL. Release pages and downloads there are not
/// subject to the API rate limit.
const DEFAULT_GITHUB_WEB_BASE: &str = "https://github.com";

/// Test-only override of [`DEFAULT_GITHUB_API_BASE`] (issue #1086): lets the
/// server readiness test point every update fetch at a loopback black hole.
/// This seam does not exist in release builds — no environment variable can
/// redirect the update source of a shipped `x0xd`.
#[cfg(any(test, feature = "test-api-base-override"))]
#[doc(hidden)]
pub static TEST_API_BASE_OVERRIDE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Resolve the GitHub API base URL: the test-only override when set, else
/// the real GitHub API.
#[cfg(not(any(test, feature = "test-api-base-override")))]
fn github_api_base() -> String {
    DEFAULT_GITHUB_API_BASE.to_string()
}

/// Resolve the github.com base URL for release redirects, the releases feed
/// and tag-pinned downloads. The same test-only override replaces it, so a
/// test never reaches github.com.
#[cfg(not(any(test, feature = "test-api-base-override")))]
fn github_web_base() -> String {
    DEFAULT_GITHUB_WEB_BASE.to_string()
}

#[cfg(any(test, feature = "test-api-base-override"))]
fn github_web_base() -> String {
    TEST_API_BASE_OVERRIDE
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .unwrap_or_else(|| DEFAULT_GITHUB_WEB_BASE.to_string())
}

#[cfg(any(test, feature = "test-api-base-override"))]
fn github_api_base() -> String {
    TEST_API_BASE_OVERRIDE
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .unwrap_or_else(|| DEFAULT_GITHUB_API_BASE.to_string())
}

/// Maximum age of a manifest timestamp before it is rejected (30 days).
///
/// Applied at every ingestion point — the GitHub-polling monitor here, plus
/// the gossip listener in `x0xd` — so a stale manifest replayed into the
/// network cannot downgrade or re-trigger long-expired upgrades.
pub const MAX_MANIFEST_AGE_SECS: u64 = 30 * 24 * 3600;

/// GitHub API release response.
#[derive(Debug, Clone, Deserialize)]
pub struct GitHubRelease {
    pub tag_name: String,
    pub body: Option<String>,
    pub assets: Vec<GitHubAsset>,
}

/// GitHub API asset response.
#[derive(Debug, Clone, Deserialize)]
pub struct GitHubAsset {
    pub name: String,
    pub browser_download_url: String,
}

/// A verified release ready for application and/or gossip broadcast.
#[derive(Debug, Clone)]
pub struct VerifiedRelease {
    /// The parsed, signature-verified manifest.
    pub manifest: ReleaseManifest,
    /// The raw manifest JSON bytes (for re-verification or logging).
    pub manifest_json: Vec<u8>,
    /// The ML-DSA-65 signature over manifest_json.
    pub signature: Vec<u8>,
    /// Pre-encoded gossip payload (length-prefixed manifest + signature).
    /// Ready for immediate publish to RELEASE_TOPIC.
    pub gossip_payload: Vec<u8>,
}

/// Monitors GitHub releases for updates.
///
/// Fallback mechanism for x0xd (startup check + 48h poll).
pub struct UpgradeMonitor {
    repo: String,
    /// Base URL for GitHub API requests ([`github_api_base`]).
    api_base: String,
    /// Base URL for github.com release pages and downloads ([`github_web_base`]).
    web_base: String,
    /// Client that does not follow redirects, so the `releases/latest`
    /// redirect's `Location` header can be read.
    no_redirect_client: Client,
    current_version: Version,
    client: Client,
    include_prereleases: bool,
}

impl UpgradeMonitor {
    /// Create a new upgrade monitor.
    ///
    /// # Arguments
    /// * `repo` - GitHub repo in "owner/repo" format (e.g. "saorsa-labs/x0x")
    /// * `binary_name` - Name of the binary to extract from archives (e.g. "x0xd", "x0x")
    /// * `current_version` - The currently running version string
    pub fn new(repo: &str, binary_name: &str, current_version: &str) -> Result<Self, String> {
        let version =
            Version::parse(current_version).map_err(|e| format!("invalid version: {e}"))?;

        let client = Client::builder()
            .user_agent(format!("{binary_name}/{current_version}"))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| format!("failed to build HTTP client: {e}"))?;
        let no_redirect_client = Client::builder()
            .user_agent(format!("{binary_name}/{current_version}"))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("failed to build HTTP client: {e}"))?;

        Ok(Self {
            repo: repo.to_string(),
            api_base: github_api_base(),
            web_base: github_web_base(),
            no_redirect_client,
            current_version: version,
            client,
            include_prereleases: false,
        })
    }

    /// Enable or disable inclusion of pre-releases in update checks.
    pub fn with_include_prereleases(mut self, include: bool) -> Self {
        self.include_prereleases = include;
        self
    }

    /// Check GitHub for a newer release with a signed manifest.
    ///
    /// Returns `Some(VerifiedRelease)` if a newer version is available with a valid
    /// signed manifest, `None` otherwise. A current or older release still has a
    /// published version; `fetch_release_for_check` keeps it.
    pub async fn check_for_updates(&self) -> Result<Option<VerifiedRelease>, ReleaseError> {
        Ok(self.fetch_release_for_check().await?.update)
    }

    /// Fetched GitHub release, including when it is not an update.
    ///
    /// `check_for_updates` returns only `update`. Callers that print the
    /// published version use this so a current CLI does not hide the release.
    pub async fn fetch_release_for_check(&self) -> Result<FetchedRelease, ReleaseError> {
        let release = self.fetch_latest_github_release().await?;
        match version_when_not_newer(&self.current_version, &release.tag_name)? {
            Some(version) => {
                debug!(
                    current_version = %self.current_version,
                    release_version = %version,
                    "Already on latest version {}",
                    self.current_version
                );
                Ok(FetchedRelease {
                    version,
                    update: None,
                })
            }
            None => {
                let latest_version = version_from_tag(&release.tag_name);
                info!(
                    current_version = %self.current_version,
                    new_version = %latest_version,
                    "New version available: {}",
                    latest_version
                );
                match self.fetch_verified_manifest(&release).await {
                    Ok(verified) => {
                        let version = verified.manifest.version.clone();
                        Ok(FetchedRelease {
                            version,
                            update: Some(verified),
                        })
                    }
                    Err(e) => {
                        warn!(
                            error = %e,
                            "Failed to fetch/verify release manifest, falling back to skip"
                        );
                        Err(e)
                    }
                }
            }
        }
    }

    /// Fetch the verified manifest for the current GitHub release, regardless of
    /// whether it's newer than the running version.
    ///
    /// Used for rebroadcasting: after a node restarts on the latest version, it
    /// should still broadcast the manifest so peers who missed the initial gossip
    /// can receive it.
    pub async fn fetch_current_manifest(&self) -> Result<Option<VerifiedRelease>, ReleaseError> {
        let release = self.fetch_latest_github_release().await?;

        match self.fetch_verified_manifest(&release).await {
            Ok(verified) => Ok(Some(verified)),
            Err(e) => {
                warn!(error = %e, "Failed to fetch/verify current release manifest");
                Err(e)
            }
        }
    }

    /// Fetch the latest GitHub release metadata, respecting the prereleases flag.
    ///
    /// The stable channel reads the tag from the `github.com/<repo>/releases/latest`
    /// redirect, and the prerelease channel from the `github.com/<repo>/releases.atom`
    /// feed. Neither goes through api.github.com, whose unauthenticated limit is
    /// 60 requests an hour per IP. The API is only a last resort.
    async fn fetch_latest_github_release(&self) -> Result<GitHubRelease, ReleaseError> {
        let primary = if self.include_prereleases {
            self.latest_tag_from_feed().await
        } else {
            self.latest_tag_from_redirect().await
        };
        let primary_error = match primary {
            Ok(tag) => {
                let base = format!(
                    "{}/{}/releases/download/{}",
                    self.web_base.trim_end_matches('/'),
                    self.repo,
                    tag
                );
                let assets = ["release-manifest.json", "release-manifest.json.sig"]
                    .into_iter()
                    .map(|name| GitHubAsset {
                        name: name.to_string(),
                        browser_download_url: format!("{base}/{name}"),
                    })
                    .collect();
                return Ok(GitHubRelease {
                    tag_name: tag,
                    body: None,
                    assets,
                });
            }
            Err(e) => e,
        };
        debug!("github.com release lookup failed ({primary_error}); trying the GitHub API");
        let fallback = if self.include_prereleases {
            self.fetch_latest_release_including_prereleases().await
        } else {
            self.fetch_latest_release_from_api().await
        };
        fallback.map_err(|api_error| {
            ReleaseError::ManifestFetchFailed(format!(
                "could not find the latest release: {primary_error}; GitHub API fallback failed: {api_error}. This is usually GitHub rate-limiting or a network problem; try again in a few minutes, or install an explicit version with the installer (--version v0.73.0 with install.sh, -Version v0.73.0 with install.ps1)"
            ))
        })
    }

    /// Read the latest stable tag from the `releases/latest` redirect.
    async fn latest_tag_from_redirect(&self) -> Result<String, String> {
        let url = format!(
            "{}/{}/releases/latest",
            self.web_base.trim_end_matches('/'),
            self.repo
        );
        debug!("Checking for updates from: {}", url);
        let response = self
            .no_redirect_client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("releases/latest redirect request failed: {e}"))?;
        if !response.status().is_redirection() {
            return Err(format!(
                "releases/latest answered {} instead of a redirect",
                response.status()
            ));
        }
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok());
        release_tag_from_location(location)
            .map(str::to_string)
            .ok_or_else(|| {
                format!(
                    "releases/latest redirect had no release tag in its Location header ({})",
                    location.unwrap_or("missing")
                )
            })
    }

    /// Read the newest release tag, prereleases included, from the releases feed.
    async fn latest_tag_from_feed(&self) -> Result<String, String> {
        let url = format!(
            "{}/{}/releases.atom",
            self.web_base.trim_end_matches('/'),
            self.repo
        );
        debug!("Checking for updates (including prereleases) from: {}", url);
        let body = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("releases feed request failed: {e}"))?
            .error_for_status()
            .map_err(|e| format!("releases feed error: {e}"))?
            .text()
            .await
            .map_err(|e| format!("releases feed read failed: {e}"))?;
        first_release_tag_in_feed(&body)
            .map(str::to_string)
            .ok_or_else(|| "releases feed named no release tag".to_string())
    }

    /// Last-resort GitHub API lookup of the latest stable release.
    async fn fetch_latest_release_from_api(&self) -> Result<GitHubRelease, String> {
        let api_url = format!("{}/repos/{}/releases/latest", self.api_base, self.repo);
        self.api_get(&api_url)
            .await?
            .json::<GitHubRelease>()
            .await
            .map_err(|e| format!("Failed to parse GitHub release: {e}"))
    }

    /// GET an API URL, sending GITHUB_TOKEN or GH_TOKEN when one is set.
    async fn api_get(&self, api_url: &str) -> Result<reqwest::Response, String> {
        let mut request = self.client.get(api_url);
        // Never send the token anywhere except the GitHub API.
        if self.api_base == DEFAULT_GITHUB_API_BASE {
            if let Some(token) = github_token() {
                request = request.bearer_auth(token);
            }
        }
        request
            .send()
            .await
            .map_err(|e| format!("GitHub API request failed: {e}"))?
            .error_for_status()
            .map_err(|e| format!("GitHub API error: {e}"))
    }

    /// Fetch and verify the signed release manifest from a GitHub release.
    ///
    /// Downloads `release-manifest.json` and `release-manifest.json.sig` from the
    /// release assets, verifies the ML-DSA-65 signature (Stage 1), and returns
    /// a `VerifiedRelease` with pre-encoded gossip payload.
    pub async fn fetch_verified_manifest(
        &self,
        release: &GitHubRelease,
    ) -> Result<VerifiedRelease, ReleaseError> {
        self.fetch_verified_manifest_with_key(release, RELEASE_SIGNING_KEY)
            .await
    }

    async fn fetch_verified_manifest_with_key(
        &self,
        release: &GitHubRelease,
        trusted_key: &[u8],
    ) -> Result<VerifiedRelease, ReleaseError> {
        info!("Fetching release manifest from GitHub");

        let manifest_asset = release
            .assets
            .iter()
            .find(|a| a.name == "release-manifest.json")
            .ok_or_else(|| {
                ReleaseError::ManifestFetchFailed("release missing release-manifest.json".into())
            })?;

        let sig_asset = release
            .assets
            .iter()
            .find(|a| a.name == "release-manifest.json.sig")
            .ok_or_else(|| {
                ReleaseError::ManifestFetchFailed(
                    "release missing release-manifest.json.sig".into(),
                )
            })?;
        let manifest_url = &manifest_asset.browser_download_url;
        let sig_url = &sig_asset.browser_download_url;

        let manifest_bytes = self
            .client
            .get(manifest_url)
            .send()
            .await
            .map_err(|e| ReleaseError::ManifestFetchFailed(e.to_string()))?
            .error_for_status()
            .map_err(|e| ReleaseError::ManifestFetchFailed(e.to_string()))?
            .bytes()
            .await
            .map_err(|e| ReleaseError::ManifestFetchFailed(e.to_string()))?;

        let sig_bytes = self
            .client
            .get(sig_url)
            .send()
            .await
            .map_err(|e| ReleaseError::ManifestFetchFailed(e.to_string()))?
            .error_for_status()
            .map_err(|e| ReleaseError::ManifestFetchFailed(e.to_string()))?
            .bytes()
            .await
            .map_err(|e| ReleaseError::ManifestFetchFailed(e.to_string()))?;

        let manifest = verify_eligible_manifest(&manifest_bytes, &sig_bytes, trusted_key)?;

        let manifest_json = manifest_bytes.to_vec();
        let signature = sig_bytes.to_vec();
        let gossip_payload = encode_signed_manifest(&manifest_json, &signature);

        Ok(VerifiedRelease {
            manifest,
            manifest_json,
            signature,
            gossip_payload,
        })
    }

    /// Fetch the latest release including pre-releases by listing all releases
    /// and returning the first one (which GitHub returns sorted newest-first).
    async fn fetch_latest_release_including_prereleases(&self) -> Result<GitHubRelease, String> {
        let api_url = format!("{}/repos/{}/releases?per_page=1", self.api_base, self.repo);
        debug!(
            "Checking for updates (including prereleases) from: {}",
            api_url
        );

        let releases: Vec<GitHubRelease> = self
            .api_get(&api_url)
            .await?
            .json()
            .await
            .map_err(|e| format!("Failed to parse GitHub releases: {e}"))?;

        releases
            .into_iter()
            .next()
            .ok_or_else(|| "no releases found".to_string())
    }
}

/// A fetched GitHub release and, when it is newer, its verified manifest.
pub struct FetchedRelease {
    /// Tag version when this binary is current or ahead. Manifest version
    /// when a newer release verified.
    pub version: String,
    /// Set only when the release is newer and its manifest verifies.
    pub update: Option<VerifiedRelease>,
}

/// Published semver from `tag` when that release is not newer than `current`.
///
/// `Ok(None)` means the tag is newer, so the caller verifies the manifest and
/// uses that version. `Ok(Some)` is the version a current check must keep.
pub(crate) fn version_when_not_newer(
    current: &Version,
    tag: &str,
) -> Result<Option<String>, ReleaseError> {
    let published = version_from_tag(tag);
    let latest = Version::parse(published).map_err(|e| {
        ReleaseError::ManifestFetchFailed(format!("Invalid version in tag '{tag}': {e}"))
    })?;
    if latest <= *current {
        Ok(Some(published.to_string()))
    } else {
        Ok(None)
    }
}

/// GitHub token for the last-resort API fallback, from `GITHUB_TOKEN` or `GH_TOKEN`.
fn github_token() -> Option<String> {
    ["GITHUB_TOKEN", "GH_TOKEN"].into_iter().find_map(|name| {
        std::env::var(name)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    })
}

/// Release tag named by a `releases/tag/<tag>` Location header.
///
/// Accepts absolute or relative Locations, a trailing slash, and a query or
/// fragment. `None` when the header is missing or names no tag. The tag is
/// only a lookup hint: it must be a plain path segment, and the signed
/// manifest still decides whether the release is eligible.
pub fn release_tag_from_location(location: Option<&str>) -> Option<&str> {
    let location = location?.trim();
    let location = location.split(['?', '#']).next().unwrap_or("");
    let location = location.strip_suffix('/').unwrap_or(location);
    let (before, tag) = location.rsplit_once('/')?;
    if !before.ends_with("/releases/tag") && before != "releases/tag" {
        return None;
    }
    let plain = !tag.is_empty()
        && tag != "."
        && tag != ".."
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'));
    plain.then_some(tag)
}

/// First release tag linked from a GitHub `releases.atom` feed, which lists
/// the newest release first and includes prereleases.
pub fn first_release_tag_in_feed(feed: &str) -> Option<&str> {
    let mut rest = feed;
    while let Some(index) = rest.find("/releases/tag/") {
        let after = &rest[index + "/releases/tag/".len()..];
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+')))
            .unwrap_or(after.len());
        let tag = &after[..end];
        if !tag.is_empty() {
            return Some(tag);
        }
        rest = after;
    }
    None
}

/// Strip the `v` prefix from a git tag to get the semver version.
pub fn version_from_tag(tag: &str) -> &str {
    tag.strip_prefix('v').unwrap_or(tag)
}

/// Enforce manifest eligibility at every ingestion, forwarding and apply boundary.
///
/// The existing name is retained for callers. In addition to timestamp limits,
/// this checks the schema version, signed channel/version consistency and the
/// unconditional prerelease ban (D186). No configuration flag can bypass these rules.
pub fn validate_manifest_timestamp(manifest: &ReleaseManifest) -> Result<(), ReleaseError> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| ReleaseError::InvalidManifest(format!("invalid local clock: {error}")))?
        .as_secs();
    validate_manifest_at(manifest, now)
}

fn validate_manifest_at(manifest: &ReleaseManifest, now: u64) -> Result<(), ReleaseError> {
    // Decoding ignores unknown fields, so a newer schema could carry security
    // fields this build would silently drop.
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(ReleaseError::InvalidManifest(format!(
            "unsupported manifest schema_version {} (expected {SCHEMA_VERSION})",
            manifest.schema_version
        )));
    }
    let version = Version::parse(&manifest.version)
        .map_err(|error| ReleaseError::InvalidManifest(format!("invalid version: {error}")))?;
    match manifest.channel.as_str() {
        "stable" if version.pre.is_empty() => {}
        "stable" | "prerelease" if (manifest.channel == "stable") != version.pre.is_empty() => {
            return Err(ReleaseError::InvalidManifest(
                "channel/version mismatch".into(),
            ));
        }
        "prerelease" => {
            return Err(ReleaseError::InvalidManifest(
                "prerelease manifests are prohibited".into(),
            ));
        }
        _ => {
            return Err(ReleaseError::InvalidManifest(
                "unknown manifest channel".into(),
            ))
        }
    }
    if manifest.timestamp == 0 {
        return Err(ReleaseError::InvalidManifest(
            "manifest timestamp is zero".into(),
        ));
    }
    const MAX_FUTURE_SKEW_SECS: u64 = 5 * 60;
    if manifest.timestamp.saturating_sub(now) > MAX_FUTURE_SKEW_SECS {
        return Err(ReleaseError::ManifestTimestampInFuture {
            timestamp: manifest.timestamp,
            now,
            max_future_skew_secs: MAX_FUTURE_SKEW_SECS,
        });
    }
    if now.saturating_sub(manifest.timestamp) > MAX_MANIFEST_AGE_SECS {
        return Err(ReleaseError::InvalidManifest(
            "manifest too old: exceeds 30 days".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_from_tag_strips_v() {
        assert_eq!(version_from_tag("v0.4.0"), "0.4.0");
        assert_eq!(version_from_tag("0.4.0"), "0.4.0");
        assert_eq!(version_from_tag("v1.2.3-rc1"), "1.2.3-rc1");
    }

    #[test]
    fn version_when_not_newer_keeps_the_published_release() {
        let current = Version::parse("1.2.3").unwrap();
        assert_eq!(
            version_when_not_newer(&current, "v1.2.3")
                .unwrap()
                .as_deref(),
            Some("1.2.3")
        );
        assert_eq!(
            version_when_not_newer(&current, "v1.0.0")
                .unwrap()
                .as_deref(),
            Some("1.0.0"),
            "a local build ahead of the release still keeps that release"
        );
        assert!(version_when_not_newer(&current, "v1.3.0")
            .unwrap()
            .is_none());
        assert!(version_when_not_newer(&current, "not-a-version").is_err());
    }

    #[tokio::test]
    async fn current_release_keeps_the_published_release() {
        let (base, seen) = stub_release_server(vec![(
            "/owner/repo/releases/latest",
            "302 Found",
            Some("https://github.com/owner/repo/releases/tag/v1.2.3"),
            "",
        )])
        .await;

        let mut current = UpgradeMonitor::new("owner/repo", "x0x", "1.2.3").unwrap();
        current.api_base = base.clone();
        current.web_base = base.clone();
        let fetched = current.fetch_release_for_check().await.unwrap();
        assert_eq!(fetched.version, "1.2.3");
        assert!(fetched.update.is_none());
        assert!(current.check_for_updates().await.unwrap().is_none());

        let mut ahead = UpgradeMonitor::new("owner/repo", "x0x", "1.4.0").unwrap();
        ahead.api_base = base.clone();
        ahead.web_base = base;
        let fetched = ahead.fetch_release_for_check().await.unwrap();
        assert_eq!(fetched.version, "1.2.3");
        assert!(fetched.update.is_none());
        assert!(seen
            .lock()
            .unwrap()
            .iter()
            .all(|path| path == "/owner/repo/releases/latest"));
    }

    #[test]
    fn validate_manifest_timestamp_accepts_recent() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let manifest = ReleaseManifest {
            schema_version: 1,
            version: "0.19.42".to_string(),
            channel: "stable".to_owned(),
            timestamp: now - 3600, // 1 hour ago
            assets: vec![],
            skill_url: String::new(),
            skill_sha256: [0u8; 32],
        };
        assert!(validate_manifest_timestamp(&manifest).is_ok());
    }

    #[test]
    fn validate_manifest_timestamp_rejects_old() {
        let manifest = ReleaseManifest {
            schema_version: 1,
            version: "0.19.42".to_string(),
            channel: "stable".to_owned(),
            timestamp: 1000000, // way in the past
            assets: vec![],
            skill_url: String::new(),
            skill_sha256: [0u8; 32],
        };
        assert!(validate_manifest_timestamp(&manifest).is_err());
    }

    #[test]
    fn validate_manifest_timestamp_rejects_zero() {
        let manifest = ReleaseManifest {
            schema_version: 1,
            version: "0.19.42".to_string(),
            channel: "stable".to_owned(),
            timestamp: 0, // missing signed time is not eligible
            assets: vec![],
            skill_url: String::new(),
            skill_sha256: [0u8; 32],
        };
        assert!(validate_manifest_timestamp(&manifest).is_err());
    }

    #[test]
    fn validate_manifest_timestamp_rejects_future() {
        let far_future = 9999999999;
        let manifest = ReleaseManifest {
            schema_version: 1,
            version: "0.19.42".to_string(),
            channel: "stable".to_owned(),
            timestamp: far_future,
            assets: vec![],
            skill_url: String::new(),
            skill_sha256: [0u8; 32],
        };
        assert!(validate_manifest_timestamp(&manifest).is_err());
    }

    #[test]
    fn upgrade_monitor_new_parses_version() {
        let monitor = UpgradeMonitor::new("saorsa-labs/x0x", "x0xd", "0.19.42").unwrap();
        assert_eq!(monitor.repo, "saorsa-labs/x0x");
        assert_eq!(monitor.current_version.to_string(), "0.19.42");
        assert!(!monitor.include_prereleases);
    }

    #[test]
    fn upgrade_monitor_new_rejects_invalid_version() {
        let result = UpgradeMonitor::new("saorsa-labs/x0x", "x0xd", "not-a-version");
        assert!(result.is_err());
    }

    #[test]
    fn upgrade_monitor_with_prereleases() {
        let monitor = UpgradeMonitor::new("saorsa-labs/x0x", "x0xd", "0.19.42")
            .unwrap()
            .with_include_prereleases(true);
        assert!(monitor.include_prereleases);
    }

    #[test]
    fn github_release_deserializes() {
        let json = r#"{
            "tag_name": "v0.19.42",
            "body": "Release notes",
            "assets": [
                {"name": "x0d-x86_64-linux-gnu.tar.gz", "browser_download_url": "https://example.com/asset.tar.gz"},
                {"name": "release-manifest.json", "browser_download_url": "https://example.com/manifest.json"},
                {"name": "release-manifest.json.sig", "browser_download_url": "https://example.com/manifest.json.sig"}
            ]
        }"#;
        let release: GitHubRelease = serde_json::from_str(json).unwrap();
        assert_eq!(release.tag_name, "v0.19.42");
        assert_eq!(release.assets.len(), 3);
        assert_eq!(release.assets[0].name, "x0d-x86_64-linux-gnu.tar.gz");
        assert_eq!(release.assets[1].name, "release-manifest.json");
        assert_eq!(release.assets[2].name, "release-manifest.json.sig");
    }

    #[test]
    fn github_release_deserializes_without_body() {
        let json = r#"{
            "tag_name": "v0.18.0",
            "assets": []
        }"#;
        let release: GitHubRelease = serde_json::from_str(json).unwrap();
        assert_eq!(release.tag_name, "v0.18.0");
        assert!(release.body.is_none());
        assert!(release.assets.is_empty());
    }

    async fn serve_manifest_assets(
        manifest_status: &'static str,
        manifest_body: &[u8],
        sig_status: &'static str,
        sig_body: &[u8],
    ) -> (String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (manifest_body, sig_body) = (manifest_body.to_vec(), sig_body.to_vec());
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let n = socket.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let (status, body) = if req.starts_with("GET /manifest ") {
                    (manifest_status, &manifest_body)
                } else {
                    (sig_status, &sig_body)
                };
                let header = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                socket.write_all(header.as_bytes()).await.unwrap();
                socket.write_all(body).await.unwrap();
            }
        });
        (
            format!("http://{addr}/manifest"),
            format!("http://{addr}/sig"),
        )
    }

    fn release_with_manifest_urls(manifest_url: String, sig_url: String) -> GitHubRelease {
        GitHubRelease {
            tag_name: "v99.99.99".to_string(),
            body: None,
            assets: vec![
                GitHubAsset {
                    name: "release-manifest.json".to_string(),
                    browser_download_url: manifest_url,
                },
                GitHubAsset {
                    name: "release-manifest.json.sig".to_string(),
                    browser_download_url: sig_url,
                },
            ],
        }
    }

    #[tokio::test]
    async fn signed_manifest_eligibility_on_monitor_and_apply_paths() {
        use serde_json::{json, Value};
        let (public, secret) = saorsa_pqc::api::sig::ml_dsa_65()
            .generate_keypair()
            .unwrap();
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
            let signature =
                super::super::signature::sign_with_context(&secret.to_bytes(), &bytes).unwrap();
            assert_eq!(
                verify_eligible_manifest(&bytes, &signature, &public.to_bytes()).is_ok(),
                eligible,
                "{wire}"
            );
            for include in [false, true] {
                let (url, sig_url) =
                    serve_manifest_assets("200 OK", &bytes, "200 OK", &signature).await;
                let monitor = UpgradeMonitor::new("test/test", "x0xd", "0.1.0")
                    .unwrap()
                    .with_include_prereleases(include);
                let result = monitor
                    .fetch_verified_manifest_with_key(
                        &release_with_manifest_urls(url, sig_url),
                        &public.to_bytes(),
                    )
                    .await;
                assert_eq!(
                    result.is_ok(),
                    eligible,
                    "include_prereleases={include}: {wire}"
                );
            }
            let mut tampered = bytes.clone();
            tampered.push(b' ');
            assert!(matches!(
                verify_eligible_manifest(&tampered, &signature, &public.to_bytes()),
                Err(ReleaseError::ManifestSignatureInvalid)
            ));
        }
        for schema_version in [0, SCHEMA_VERSION + 1, u32::MAX] {
            let mut wire = base.clone();
            wire["schema_version"] = json!(schema_version);
            let bytes = serde_json::to_vec(&wire).unwrap();
            let signature =
                super::super::signature::sign_with_context(&secret.to_bytes(), &bytes).unwrap();
            let expected = format!("unsupported manifest schema_version {schema_version} ");
            assert!(matches!(
                verify_eligible_manifest(&bytes, &signature, &public.to_bytes()),
                Err(ReleaseError::InvalidManifest(reason)) if reason.starts_with(&expected)
            ));
        }
        let mut manifest: ReleaseManifest = serde_json::from_value(base).unwrap();
        manifest.timestamp = now + 300;
        assert!(validate_manifest_at(&manifest, now).is_ok());
        manifest.timestamp += 1;
        assert!(matches!(
            validate_manifest_at(&manifest, now),
            Err(ReleaseError::ManifestTimestampInFuture {
                max_future_skew_secs: 300,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn fetch_verified_manifest_rejects_missing_manifest_asset() {
        let monitor = UpgradeMonitor::new("saorsa-labs/x0x", "x0xd", "0.19.42").unwrap();
        let release = GitHubRelease {
            tag_name: "v0.19.43".to_string(),
            body: None,
            assets: vec![GitHubAsset {
                name: "release-manifest.json.sig".to_string(),
                browser_download_url: "https://example.com/manifest.sig".to_string(),
            }],
        };

        let err = monitor.fetch_verified_manifest(&release).await.unwrap_err();
        assert!(format!("{err:?}").contains("release-manifest.json"));
    }

    #[tokio::test]
    async fn fetch_verified_manifest_rejects_missing_signature_asset() {
        let monitor = UpgradeMonitor::new("saorsa-labs/x0x", "x0xd", "0.19.42").unwrap();
        let release = GitHubRelease {
            tag_name: "v0.19.43".to_string(),
            body: None,
            assets: vec![GitHubAsset {
                name: "release-manifest.json".to_string(),
                browser_download_url: "https://example.com/manifest.json".to_string(),
            }],
        };

        let err = monitor.fetch_verified_manifest(&release).await.unwrap_err();
        assert!(format!("{err:?}").contains("release-manifest.json.sig"));
    }

    #[tokio::test]
    async fn fetch_verified_manifest_rejects_manifest_http_error() {
        let (manifest_url, sig_url) =
            serve_manifest_assets("500 Internal Server Error", b"boom", "200 OK", b"sig").await;
        let monitor = UpgradeMonitor::new("saorsa-labs/x0x", "x0xd", "0.19.42").unwrap();
        let release = release_with_manifest_urls(manifest_url, sig_url);

        let err = monitor.fetch_verified_manifest(&release).await.unwrap_err();
        assert!(matches!(err, ReleaseError::ManifestFetchFailed(_)));
    }

    #[tokio::test]
    async fn fetch_verified_manifest_rejects_signature_http_error() {
        let manifest = br#"{"schema_version":1,"version":"99.99.99","timestamp":0,"assets":[],"skill_url":"","skill_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
        let (manifest_url, sig_url) =
            serve_manifest_assets("200 OK", manifest, "404 Not Found", b"missing").await;
        let monitor = UpgradeMonitor::new("saorsa-labs/x0x", "x0xd", "0.19.42").unwrap();
        let release = release_with_manifest_urls(manifest_url, sig_url);

        let err = monitor.fetch_verified_manifest(&release).await.unwrap_err();
        assert!(matches!(err, ReleaseError::ManifestFetchFailed(_)));
    }

    #[tokio::test]
    async fn fetch_verified_manifest_rejects_invalid_signature_bytes() {
        let manifest = br#"{"schema_version":1,"version":"99.99.99","timestamp":0,"assets":[],"skill_url":"","skill_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
        let (manifest_url, sig_url) =
            serve_manifest_assets("200 OK", manifest, "200 OK", b"not a valid signature").await;
        let monitor = UpgradeMonitor::new("saorsa-labs/x0x", "x0xd", "0.19.42").unwrap();
        let release = release_with_manifest_urls(manifest_url, sig_url);

        let err = monitor.fetch_verified_manifest(&release).await.unwrap_err();
        assert!(matches!(err, ReleaseError::ManifestSignatureInvalid));
    }
    #[test]
    fn release_tag_from_location_parses_redirects() {
        let base = "https://github.com/saorsa-labs/x0x/releases/tag/";
        for (location, expected) in [
            (Some(format!("{base}v0.73.0")), Some("v0.73.0")),
            (Some(format!("{base}v0.73.0/")), Some("v0.73.0")),
            (
                Some("/saorsa-labs/x0x/releases/tag/v0.73.0/".to_string()),
                Some("v0.73.0"),
            ),
            (
                Some(format!(" {base}v0.73.0?from=latest#notes ")),
                Some("v0.73.0"),
            ),
            (Some(format!("{base}v0.74.0-rc.1")), Some("v0.74.0-rc.1")),
            (None, None),
            (Some(String::new()), None),
            (Some(base.to_string()), None),
            (
                Some("https://github.com/saorsa-labs/x0x/releases".to_string()),
                None,
            ),
            (Some(format!("{base}..")), None),
            (Some(format!("{base}v0.73.0/extra")), None),
            (Some(format!("{base}v0.73.0%2f..")), None),
        ] {
            assert_eq!(
                release_tag_from_location(location.as_deref()),
                expected,
                "{location:?}"
            );
        }
    }

    /// Stub HTTP server. Routes map request paths to (status, Location, body).
    async fn stub_release_server(
        routes: Vec<(
            &'static str,
            &'static str,
            Option<&'static str>,
            &'static str,
        )>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = request.split_whitespace().nth(1).unwrap_or("").to_string();
                log.lock().unwrap().push(path.clone());
                let (status, location, body) = routes
                    .iter()
                    .find(|(route, _, _, _)| *route == path)
                    .map(|(_, status, location, body)| (*status, *location, *body))
                    .unwrap_or(("403 Forbidden", None, ""));
                let location = location
                    .map(|l| format!("Location: {l}\r\n"))
                    .unwrap_or_default();
                let response = format!(
                    "HTTP/1.1 {status}\r\n{location}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        (format!("http://{addr}"), seen)
    }

    fn stub_monitor(base: &str) -> UpgradeMonitor {
        let mut monitor = UpgradeMonitor::new("owner/repo", "x0x", "1.0.0").unwrap();
        monitor.api_base = base.to_string();
        monitor.web_base = base.to_string();
        monitor
    }

    #[tokio::test]
    async fn redirect_lookup_pins_manifest_to_tag_without_api() {
        let (base, seen) = stub_release_server(vec![(
            "/owner/repo/releases/latest",
            "302 Found",
            Some("/owner/repo/releases/tag/v1.2.3/"),
            "",
        )])
        .await;
        let monitor = stub_monitor(&base);
        let release = monitor.fetch_latest_github_release().await.unwrap();
        assert_eq!(release.tag_name, "v1.2.3");
        let urls: Vec<_> = release
            .assets
            .iter()
            .map(|a| a.browser_download_url.clone())
            .collect();
        assert_eq!(
            urls,
            vec![
                format!("{base}/owner/repo/releases/download/v1.2.3/release-manifest.json"),
                format!("{base}/owner/repo/releases/download/v1.2.3/release-manifest.json.sig"),
            ]
        );
        assert_eq!(*seen.lock().unwrap(), vec!["/owner/repo/releases/latest"]);
        // A missing manifest still fails closed.
        assert!(monitor.fetch_verified_manifest(&release).await.is_err());
    }

    #[tokio::test]
    async fn missing_location_uses_api_fallback() {
        let (base, seen) = stub_release_server(vec![
            ("/owner/repo/releases/latest", "302 Found", None, ""),
            (
                "/repos/owner/repo/releases/latest",
                "200 OK",
                None,
                r#"{"tag_name":"v1.2.3","assets":[]}"#,
            ),
        ])
        .await;
        let release = stub_monitor(&base)
            .fetch_latest_github_release()
            .await
            .unwrap();
        assert_eq!(release.tag_name, "v1.2.3");
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                "/owner/repo/releases/latest",
                "/repos/owner/repo/releases/latest"
            ]
        );
    }

    #[tokio::test]
    async fn all_release_lookups_failing_gives_clear_error() {
        let (base, _) = stub_release_server(vec![]).await;
        let err = stub_monitor(&base)
            .fetch_latest_github_release()
            .await
            .unwrap_err()
            .to_string();
        for text in [
            "could not find the latest release",
            "GitHub rate-limiting",
            "network problem",
            "try again in a few minutes",
            "--version v0.73.0 with install.sh",
            "-Version v0.73.0 with install.ps1",
        ] {
            assert!(err.contains(text), "{err}");
        }
    }

    #[tokio::test]
    async fn prerelease_lookup_uses_releases_feed() {
        let (base, seen) = stub_release_server(vec![(
            "/owner/repo/releases.atom",
            "200 OK",
            None,
            r#"<feed><link href="https://github.com/owner/repo/releases"/><entry><link href="https://github.com/owner/repo/releases/tag/v1.3.0-rc.1"/></entry><entry><link href="https://github.com/owner/repo/releases/tag/v1.2.3"/></entry></feed>"#,
        )])
        .await;
        let release = stub_monitor(&base)
            .with_include_prereleases(true)
            .fetch_latest_github_release()
            .await
            .unwrap();
        assert_eq!(release.tag_name, "v1.3.0-rc.1");
        assert_eq!(*seen.lock().unwrap(), vec!["/owner/repo/releases.atom"]);
        assert_eq!(first_release_tag_in_feed("<feed></feed>"), None);
    }
}
