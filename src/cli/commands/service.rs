//! Remote MCP service registry commands (`x0x service add|list|remove`).
//!
//! Stores only non-secret configured HTTPS service URLs in a `0600` JSON
//! registry. OAuth credentials live exclusively in the OS keychain via
//! [`OsKeychainStore`], never in environment variables or plaintext files.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::cli::commands::mcp_keychain::OsKeychainStore;
use crate::cli::commands::mcp_tasks::{self, SecretStore};
use crate::cli::{print_value, OutputFormat};

pub const SERVICE_REGISTRY_FILENAME: &str = "mcp-services.json";
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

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

async fn probe_metadata(metadata_url: &str) -> Result<Value> {
    let client = reqwest::Client::builder()
        .timeout(PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("failed to build HTTP client for RFC 9728 metadata probe")?;
    let resp = client
        .get(metadata_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .with_context(|| format!("failed to probe RFC 9728 metadata at {metadata_url}"))?;
    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("RFC 9728 metadata probe at {metadata_url} returned HTTP {status}");
    }
    let body: Value = resp
        .json()
        .await
        .with_context(|| format!("RFC 9728 metadata at {metadata_url} is not valid JSON"))?;
    if !body.is_object() {
        anyhow::bail!("RFC 9728 metadata at {metadata_url} must be a JSON object");
    }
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
    let metadata_url = validate_service_url(url)?;
    let metadata = probe_metadata(&metadata_url).await?;
    let path = registry_path(data_dir);
    let mut registry = load_registry(&path)?;
    upsert_entry(
        &mut registry,
        ServiceEntry {
            url: url.to_string(),
            metadata_url: metadata_url.clone(),
        },
    );
    save_registry(&path, &registry)?;

    match format {
        OutputFormat::Json => {
            print_value(
                format,
                &json!({
                    "url": url,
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
            println!("Added remote MCP service: {url}");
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

/// Remove `url` from the registry JSON and delete its OS keychain entry.
pub fn remove(data_dir: &Path, url: &str, format: OutputFormat) -> Result<()> {
    let _ = validate_service_url(url)?;
    let path = registry_path(data_dir);
    let mut registry = load_registry(&path)?;
    let before = registry.services.len();
    registry.services.retain(|e| e.url != url);
    let removed = registry.services.len() != before;
    if removed {
        save_registry(&path, &registry)?;
    }

    OsKeychainStore::default()
        .delete(url)
        .map_err(|e| anyhow::anyhow!("failed to delete OS keychain entry for {url}: {e}"))?;

    match format {
        OutputFormat::Json => {
            print_value(
                format,
                &json!({
                    "url": url,
                    "removed_from_registry": removed,
                    "keychain_deleted": true,
                }),
            );
        }
        OutputFormat::Text => {
            if removed {
                println!("Removed remote MCP service: {url}");
            } else {
                println!("Remote MCP service was not in registry: {url}");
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
            validate_service_url("https://mcp.example.com/v1/").unwrap(),
            "https://mcp.example.com/.well-known/oauth-protected-resource/v1"
        );
        assert!(validate_service_url("http://mcp.example.com/v1/").is_err());
        assert!(validate_service_url("https://user:pass@mcp.example.com/").is_err());
        assert!(validate_service_url("https://mcp.example.com/?token=secret").is_err());
        assert!(validate_service_url("https://mcp.example.com/#frag").is_err());
        assert!(validate_service_url("not-a-url").is_err());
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
                metadata_url: "https://mcp.example.com/.well-known/oauth-protected-resource/v1"
                    .to_string(),
            },
        );
        upsert_entry(
            &mut reg,
            ServiceEntry {
                url: "https://mcp.example.com/v1/".to_string(),
                metadata_url: "https://mcp.example.com/.well-known/oauth-protected-resource/v1"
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
}
