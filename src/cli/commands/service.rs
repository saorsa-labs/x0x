//! Remote MCP service registry commands (`x0x service add|list|remove`).
//!
//! Stores only non-secret configured HTTPS service URLs in a `0600` JSON
//! registry. OAuth credentials live exclusively in the OS keychain via
//! `OsKeychainStore`, never in environment variables or plaintext files.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::cli::commands::mcp_keychain::{KeychainDeleteStatus, OsKeychainStore};
use crate::cli::commands::mcp_tasks;
use crate::cli::{print_value, OutputFormat};

pub const SERVICE_REGISTRY_FILENAME: &str = "mcp-services.json";
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_METADATA_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub url: String,
    pub metadata_url: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ServiceRegistry {
    #[serde(default)]
    services: Vec<ServiceEntry>,
}

pub fn registry_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SERVICE_REGISTRY_FILENAME)
}

/// Validate a remote MCP service URL and return its RFC 9728 metadata URL.
pub fn validate_service_url(url: &str) -> Result<String> {
    mcp_tasks::protected_resource_metadata_url(url).map_err(|e| anyhow::anyhow!(e))
}

fn load_registry(path: &Path) -> Result<ServiceRegistry> {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse service registry {}", path.display())),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(ServiceRegistry::default()),
        Err(err) => {
            Err(err).with_context(|| format!("failed to read service registry {}", path.display()))
        }
    }
}

fn save_registry(path: &Path, registry: &ServiceRegistry) -> Result<()> {
    let bytes =
        serde_json::to_vec_pretty(registry).context("failed to serialize service registry JSON")?;
    x0x_identity::secret_file::write_secret_file(path, &bytes)
        .with_context(|| format!("failed to write service registry {}", path.display()))
}

fn canonical_resource_eq(got: &str, expected: &str) -> bool {
    if got == expected {
        return true;
    }
    let (Ok(g), Ok(e)) = (reqwest::Url::parse(got), reqwest::Url::parse(expected)) else {
        return false;
    };
    g.scheme() == "https"
        && e.scheme() == "https"
        && g.username().is_empty()
        && g.password().is_none()
        && g.query().is_none()
        && g.fragment().is_none()
        && g.path() == "/"
        && e.path() == "/"
        && g.as_str() == e.as_str()
}

fn is_ipv4_ssrf_blocked(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || a == 0
        || (a == 100 && (b & 0xc0) == 64)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 240
}

fn is_ipv6_ssrf_blocked(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_ipv4_ssrf_blocked(v4);
    }
    let segs = ip.segments();
    if matches!(
        segs[..6],
        [0x0064, 0xff9b, 0, 0, 0, 0] | [0, 0, 0, 0, 0xffff, 0]
    ) {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_ipv4_ssrf_blocked(v4);
    }
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_ipv4_ssrf_blocked(v4);
    }
    if segs[0] == 0x2002 {
        let v4 = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        );
        return is_ipv4_ssrf_blocked(v4);
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
        || segs[..4] == [0x0100, 0, 0, 0]
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001)
        || (segs[0] == 0x2001 && segs[1] == 0x0000)
        || (segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000)
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
}

fn is_ssrf_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_ipv4_ssrf_blocked(v4),
        IpAddr::V6(v6) => is_ipv6_ssrf_blocked(v6),
    }
}

struct ProbeDnsResolver;

impl Resolve for ProbeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if resolved.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    ErrorKind::NotFound,
                    format!("metadata host `{host}` resolved to no addresses"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &resolved {
                if is_ssrf_blocked_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "refusing RFC 9728 metadata probe to blocked IP address {}",
                            addr.ip()
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

fn validate_metadata_document(metadata: &Value, expected_resource: &str) -> Result<()> {
    if !metadata.is_object() {
        anyhow::bail!("RFC 9728 metadata must be a JSON object");
    }
    let resource = metadata
        .get("resource")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("RFC 9728 metadata is missing required `resource` field"))?;
    if !canonical_resource_eq(resource, expected_resource) {
        anyhow::bail!(
            "RFC 9728 metadata `resource` mismatch: expected {expected_resource}, got {resource}"
        );
    }
    if let Some(raw_servers) = metadata.get("authorization_servers") {
        let servers = raw_servers.as_array().ok_or_else(|| {
            anyhow::anyhow!("RFC 9728 metadata `authorization_servers` must be an array")
        })?;
        for entry in servers {
            let server_url = entry.as_str().ok_or_else(|| {
                anyhow::anyhow!("RFC 9728 metadata `authorization_servers` entries must be strings")
            })?;
            mcp_tasks::parse_strict_https_url(server_url, "authorization_servers entry")
                .map_err(|e| anyhow::anyhow!("invalid RFC 9728 metadata: {e}"))?;
        }
    }
    Ok(())
}

fn ensure_probe_host_not_blocked_ip(metadata_url: &str) -> Result<()> {
    let parsed =
        reqwest::Url::parse(metadata_url).context("invalid RFC 9728 metadata probe URL")?;
    if let Some(host_str) = parsed.host_str() {
        let stripped = host_str
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_str);
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            if is_ssrf_blocked_ip(ip) {
                anyhow::bail!("refusing RFC 9728 metadata probe to blocked IP address {ip}");
            }
        }
    }
    Ok(())
}

async fn probe_metadata(metadata_url: &str, expected_resource: &str) -> Result<Value> {
    ensure_probe_host_not_blocked_ip(metadata_url)?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(ProbeDnsResolver))
        .timeout(PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("failed to build HTTP client for RFC 9728 metadata probe")?;
    let mut resp = client
        .get(metadata_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .with_context(|| format!("failed to probe RFC 9728 metadata at {metadata_url}"))?;
    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("RFC 9728 metadata probe at {metadata_url} returned HTTP {status}");
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("failed to read RFC 9728 metadata body from {metadata_url}"))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_METADATA_BYTES {
            anyhow::bail!(
                "RFC 9728 metadata at {metadata_url} exceeds {MAX_METADATA_BYTES} byte limit"
            );
        }
        buf.extend_from_slice(&chunk);
    }
    let body: Value = serde_json::from_slice(&buf)
        .with_context(|| format!("RFC 9728 metadata at {metadata_url} is not valid JSON"))?;
    validate_metadata_document(&body, expected_resource)
        .with_context(|| format!("RFC 9728 metadata validation failed for {metadata_url}"))?;
    Ok(body)
}

fn upsert_entry(registry: &mut ServiceRegistry, entry: ServiceEntry) {
    if let Some(existing) = registry.services.iter_mut().find(|e| e.url == entry.url) {
        *existing = entry;
    } else {
        registry.services.push(entry);
    }
}

/// Validate `url`, probe RFC 9728 protected-resource metadata, and record only
/// the non-secret service URL in the `0600` registry JSON.
pub async fn add(data_dir: &Path, url: &str, format: OutputFormat) -> Result<()> {
    let normalized_url = mcp_tasks::normalize_service_url(url).map_err(|e| anyhow::anyhow!(e))?;
    let metadata_url = validate_service_url(&normalized_url)?;
    let metadata = probe_metadata(&metadata_url, &normalized_url).await?;
    let path = registry_path(data_dir);
    let mut registry = load_registry(&path)?;
    upsert_entry(
        &mut registry,
        ServiceEntry {
            url: normalized_url.clone(),
            metadata_url: metadata_url.clone(),
        },
    );
    save_registry(&path, &registry)?;

    match format {
        OutputFormat::Json => {
            print_value(
                format,
                &json!({
                    "url": normalized_url,
                    "metadata_url": metadata_url,
                    "authorization_servers": metadata
                        .get("authorization_servers")
                        .cloned()
                        .unwrap_or_else(|| json!([])),
                    "stored_secrets": false,
                }),
            );
        }
        OutputFormat::Text => {
            println!("Added remote MCP service: {normalized_url}");
            println!("Metadata URL: {metadata_url}");
        }
    }
    Ok(())
}

/// List configured remote MCP service URLs from the `0600` registry JSON.
pub fn list(data_dir: &Path, format: OutputFormat) -> Result<()> {
    let registry = load_registry(&registry_path(data_dir))?;
    match format {
        OutputFormat::Json => {
            print_value(format, &json!({ "services": registry.services }));
        }
        OutputFormat::Text => {
            if registry.services.is_empty() {
                println!("No remote MCP services configured.");
            } else {
                for entry in &registry.services {
                    println!("{}", entry.url);
                }
            }
        }
    }
    Ok(())
}

fn keychain_delete_note(status: KeychainDeleteStatus) -> Option<&'static str> {
    match status {
        KeychainDeleteStatus::Deleted => None,
        KeychainDeleteStatus::NotFound => Some("Note: no keychain entry existed for this service."),
        KeychainDeleteStatus::NoUnlockedMatch => Some(
            "Note: no unlocked keychain entry matched this service (on Linux, a locked keyring may still hold an entry).",
        ),
        KeychainDeleteStatus::BackendUnavailable => {
            Some("Note: no OS keychain backend available on this host.")
        }
    }
}

/// Remove `url` by deleting its OS keychain entry first, then removing it from the registry JSON.
pub fn remove(data_dir: &Path, url: &str, format: OutputFormat) -> Result<()> {
    let normalized_url = mcp_tasks::normalize_service_url(url).map_err(|e| anyhow::anyhow!(e))?;
    let delete_status = OsKeychainStore::default()
        .delete_if_backend_available(&normalized_url)
        .map_err(|e| {
            anyhow::anyhow!("failed to delete OS keychain entry for {normalized_url}: {e}")
        })?;
    let keychain_deleted = delete_status == KeychainDeleteStatus::Deleted;

    let path = registry_path(data_dir);
    let mut registry = load_registry(&path)?;
    let before = registry.services.len();
    registry.services.retain(|e| {
        let entry_norm = mcp_tasks::normalize_service_url(&e.url).unwrap_or_else(|_| e.url.clone());
        entry_norm != normalized_url
    });
    let removed = registry.services.len() != before;
    if removed {
        save_registry(&path, &registry)?;
    }

    match format {
        OutputFormat::Json => {
            print_value(
                format,
                &json!({
                    "url": normalized_url,
                    "removed_from_registry": removed,
                    "keychain_deleted": keychain_deleted,
                }),
            );
        }
        OutputFormat::Text => {
            if removed {
                println!("Removed remote MCP service: {normalized_url}");
            } else {
                println!("Remote MCP service was not in registry: {normalized_url}");
            }
            if let Some(note) = keychain_delete_note(delete_status) {
                println!("{note}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn validate_service_url_accepts_https_and_rejects_invalid() {
        assert_eq!(
            validate_service_url("https://mcp.example.com/").unwrap(),
            "https://mcp.example.com/.well-known/oauth-protected-resource"
        );
        assert_eq!(
            validate_service_url("https://mcp.example.com/v1/").unwrap(),
            "https://mcp.example.com/.well-known/oauth-protected-resource/v1/"
        );
        assert!(validate_service_url("http://mcp.example.com/v1/").is_err());
        assert!(validate_service_url("https://user:pass@mcp.example.com/").is_err());
        assert!(validate_service_url("https://mcp.example.com/?token=secret").is_err());
        assert!(validate_service_url("https://mcp.example.com/#frag").is_err());
        assert!(validate_service_url("not-a-url").is_err());
    }

    #[test]
    fn validate_metadata_document_enforces_resource_and_auth_servers() {
        let expected = "https://mcp.example.com/v1/";
        assert!(validate_metadata_document(
            &json!({
                "resource": expected,
                "authorization_servers": ["https://auth.example.com/"]
            }),
            expected
        )
        .is_ok());
        assert!(validate_metadata_document(&json!({}), expected).is_err());
        assert!(validate_metadata_document(
            &json!({ "resource": "https://evil.example.com/v1/" }),
            expected
        )
        .is_err());
        assert!(validate_metadata_document(
            &json!({
                "resource": expected,
                "authorization_servers": ["http://auth.example.com/"]
            }),
            expected
        )
        .is_err());
        assert!(validate_metadata_document(
            &json!({
                "resource": expected,
                "authorization_servers": "https://auth.example.com/"
            }),
            expected
        )
        .is_err());
    }

    #[test]
    fn validate_metadata_document_accepts_root_url_without_trailing_slash() {
        assert!(validate_metadata_document(
            &json!({ "resource": "https://mcp.example.com" }),
            "https://mcp.example.com/"
        )
        .is_ok());
        assert!(validate_metadata_document(
            &json!({ "resource": "https://mcp.example.com/" }),
            "https://mcp.example.com/"
        )
        .is_ok());
        assert!(validate_metadata_document(
            &json!({ "resource": "https://mcp.example.com/v1" }),
            "https://mcp.example.com/v1/"
        )
        .is_err());
    }

    #[test]
    fn probe_ssrf_guard_blocks_private_and_loopback_ips() {
        assert!(ensure_probe_host_not_blocked_ip("https://127.0.0.1/").is_err());
        assert!(ensure_probe_host_not_blocked_ip("https://[::1]/").is_err());
        assert!(ensure_probe_host_not_blocked_ip("https://169.254.169.254/").is_err());
        assert!(ensure_probe_host_not_blocked_ip("https://10.0.0.1/").is_err());
        assert!(ensure_probe_host_not_blocked_ip("https://192.168.1.1/").is_err());
        assert!(ensure_probe_host_not_blocked_ip("https://93.184.216.34/").is_ok());
        assert!(ensure_probe_host_not_blocked_ip("https://mcp.example.com/").is_ok());
        assert!(is_ssrf_blocked_ip("100.64.0.1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("fc00::1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("fe80::1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("64:ff9b:1::1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("2001::1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("fec0::1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("2001:2::1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("100::1".parse().unwrap()));
        assert!(!is_ssrf_blocked_ip("2001:1::1".parse().unwrap()));
        assert!(!is_ssrf_blocked_ip("64:ff9b::5db8:d822".parse().unwrap()));
    }

    #[test]
    fn registry_round_trip_deduplicates_and_enforces_0600() {
        let dir = tempfile::tempdir().unwrap();
        let path = registry_path(dir.path());
        let mut reg = load_registry(&path).unwrap();
        assert!(reg.services.is_empty());

        upsert_entry(
            &mut reg,
            ServiceEntry {
                url: "https://mcp.example.com/v1/".to_string(),
                metadata_url: "https://mcp.example.com/.well-known/oauth-protected-resource/v1/"
                    .to_string(),
            },
        );
        upsert_entry(
            &mut reg,
            ServiceEntry {
                url: "https://mcp.example.com/v1/".to_string(),
                metadata_url: "https://mcp.example.com/.well-known/oauth-protected-resource/v1/"
                    .to_string(),
            },
        );
        save_registry(&path, &reg).unwrap();

        let loaded = load_registry(&path).unwrap();
        assert_eq!(loaded.services.len(), 1);
        assert_eq!(loaded.services[0].url, "https://mcp.example.com/v1/");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn keychain_delete_note_reports_status_accurately() {
        assert_eq!(keychain_delete_note(KeychainDeleteStatus::Deleted), None);
        assert_eq!(
            keychain_delete_note(KeychainDeleteStatus::NotFound),
            Some("Note: no keychain entry existed for this service.")
        );
        let linux_note = keychain_delete_note(KeychainDeleteStatus::NoUnlockedMatch).unwrap();
        assert!(linux_note.contains("no unlocked keychain entry matched"));
        assert!(linux_note.contains("locked keyring"));
        assert!(!linux_note.contains("no keychain entry existed"));
        assert_eq!(
            keychain_delete_note(KeychainDeleteStatus::BackendUnavailable),
            Some("Note: no OS keychain backend available on this host.")
        );
    }
}
