use std::path::Path;
#[cfg(any(feature = "cli", feature = "rider"))]
use std::time::Duration;

use crate::error::Error;

/// Longer than the daemon's whole default send budget (about 70.75 s on
/// `direct_message_send_config()`), so the CLI and rider receive the daemon's
/// 504 body instead of timing out first.
#[cfg(any(feature = "cli", feature = "rider"))]
pub const DIRECT_SEND_TIMEOUT: Duration = Duration::from_secs(90);

/// Read the daemon's bearer token from its effective data directory.
pub fn read_api_token_in(data_dir: &Path) -> Option<String> {
    std::fs::read_to_string(data_dir.join("api-token"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Returns `true` when `url` targets a loopback host (`127.0.0.0/8`, `::1`, `localhost`).
pub fn is_loopback_url(url: &str) -> bool {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|host| {
            host == "localhost"
                || host
                    .strip_prefix('[')
                    .and_then(|h| h.strip_suffix(']'))
                    .unwrap_or(&host)
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        })
}

/// Build a `reqwest::Client` that bypasses ambient HTTP proxies for loopback targets
/// so local bearer tokens never leave the machine and sandboxed shells can reach
/// `127.0.0.1` even when `HTTP_PROXY` is set.
pub(crate) fn build_reqwest_client(
    base_url: &str,
    builder: reqwest::ClientBuilder,
) -> Result<reqwest::Client, reqwest::Error> {
    let builder = if is_loopback_url(base_url) {
        builder.no_proxy()
    } else {
        builder
    };
    builder.build()
}

/// Build an HTTP client that bypasses ambient HTTP proxies for loopback targets.
#[cfg(any(feature = "cli", feature = "rider"))]
pub fn build_http_client(
    base_url: &str,
    builder: reqwest::ClientBuilder,
) -> anyhow::Result<reqwest::Client> {
    build_reqwest_client(base_url, builder).map_err(Into::into)
}

pub(crate) fn instance_dir_name(name: Option<&str>) -> String {
    match name {
        Some(n) => format!("x0x-{n}"),
        None => "x0x".to_string(),
    }
}

pub(crate) fn validate_instance_name(name: &str) -> Result<(), Error> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(Error::InvalidInput(format!(
            "invalid instance name {name:?}"
        )));
    }
    Ok(())
}

pub(crate) fn normalize_base_url(raw: &str) -> Result<String, Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidInput("base URL cannot be empty".into()));
    }
    if trimmed.contains(char::is_whitespace) || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::InvalidInput(
            "base URL cannot contain whitespace or control characters".into(),
        ));
    }
    let candidate = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let parsed = reqwest::Url::parse(&candidate)
        .map_err(|e| Error::InvalidInput(format!("invalid base URL {raw:?}: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(Error::InvalidInput(format!(
            "base URL must be an http:// or https:// URL with a host: {raw:?}"
        )));
    }
    if !matches!(parsed.path(), "" | "/") || parsed.query().is_some() || parsed.fragment().is_some()
    {
        return Err(Error::InvalidInput(format!(
            "base URL must not include a path, query, or fragment: {raw:?}"
        )));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

fn not_running_port_error(name: Option<&str>, reason: &str, port_file: &Path) -> Error {
    Error::NotRunning {
        instance: name.map(str::to_string),
        base_url: None,
        message: match name {
            Some(n) => format!(
                "Named instance '{n}' is not running ({reason} {}). Start it with: x0x --name {n} start",
                port_file.display()
            ),
            None => format!(
                "Default instance 'x0x' is not running ({reason} {}). Start it with: x0x start",
                port_file.display()
            ),
        },
    }
}

pub(crate) fn discover_base_url_in_instance_dir(
    name: Option<&str>,
    instance_dir: &Path,
) -> Result<String, Error> {
    if let Some(n) = name {
        validate_instance_name(n)?;
    }
    let port_file = instance_dir.join("api.port");
    let raw = match std::fs::read_to_string(&port_file) {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(not_running_port_error(name, "missing", &port_file));
        }
        Err(e) => {
            return Err(Error::NotRunning {
                instance: name.map(str::to_string),
                base_url: None,
                message: format!("failed to read {}: {e}", port_file.display()),
            });
        }
    };
    let addr = raw.trim();
    if addr.is_empty() {
        return Err(not_running_port_error(name, "empty", &port_file));
    }
    normalize_base_url(addr)
}

pub(crate) fn discover_instance_base_url(
    name: Option<&str>,
    data_dir: &Path,
) -> Result<String, Error> {
    if let Some(n) = name {
        validate_instance_name(n)?;
    }
    let dir = data_dir.join(instance_dir_name(name));
    discover_base_url_in_instance_dir(name, &dir)
}

#[cfg(any(feature = "cli", feature = "rider"))]
pub(crate) fn resolve_base_url_in_instance_dir(
    name: Option<&str>,
    api_override: Option<&str>,
    instance_dir: &Path,
) -> anyhow::Result<String> {
    if let Some(api) = api_override {
        if api.starts_with("http://") || api.starts_with("https://") {
            return Ok(api.to_string());
        }
        return Ok(format!("http://{api}"));
    }
    discover_base_url_in_instance_dir(name, instance_dir).map_err(|e| anyhow::anyhow!("{e}"))
}

#[cfg(any(feature = "cli", feature = "rider"))]
pub(crate) fn resolve_base_url(
    name: Option<&str>,
    api_override: Option<&str>,
    data_dir: &Path,
) -> anyhow::Result<String> {
    if let Some(api) = api_override {
        if api.starts_with("http://") || api.starts_with("https://") {
            return Ok(api.to_string());
        }
        return Ok(format!("http://{api}"));
    }
    discover_instance_base_url(name, data_dir).map_err(|e| anyhow::anyhow!("{e}"))
}
