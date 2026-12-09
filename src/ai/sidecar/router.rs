//! Discovery and `/health` probing for `fae`'s shared per-machine `llama-server` router (D13).

use std::time::Duration;

/// Environment variable naming `fae`'s shared local `llama-server` router.
pub const FAE_LLAMA_SHARED_SERVER_URL_ENV: &str = "FAE_LLAMA_SHARED_SERVER_URL";

/// A validated, healthy shared local `llama-server` router already running on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedRouter {
    /// Canonical loopback base URL (`http://127.0.0.1:<port>` or `http://[::1]:<port>`).
    pub base_url: String,
}

/// Validate a shared-router URL strictly as `http://127.0.0.1:<port>` or `http://[::1]:<port>`.
///
/// Accepts an optional single trailing `/` and returns the canonical base URL without
/// a trailing slash. Rejects non-loopback hosts, hostnames (`localhost`), non-HTTP
/// schemes, missing or zero ports, paths, queries, fragments, userinfo, and whitespace.
#[must_use]
pub fn parse_shared_router_url(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }

    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    let rest = trimmed.strip_prefix("http://")?;
    let (host, port_str) = if let Some(after_v6) = rest.strip_prefix("[::1]:") {
        ("[::1]", after_v6)
    } else if let Some(after_v4) = rest.strip_prefix("127.0.0.1:") {
        ("127.0.0.1", after_v4)
    } else {
        return None;
    };

    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }

    Some(format!("http://{host}:{port}"))
}

/// Validate `raw_url` and probe `<base_url>/health` within `timeout`.
///
/// Returns `Some(SharedRouter)` only when the URL passes [`parse_shared_router_url`]
/// and responds with a 2xx HTTP status on `/health`.
pub async fn probe_shared_router_url(raw_url: &str, timeout: Duration) -> Option<SharedRouter> {
    let base_url = parse_shared_router_url(raw_url)?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .ok()?;
    let health_url = format!("{base_url}/health");
    let response = client.get(&health_url).send().await.ok()?;
    if response.status().is_success() {
        Some(SharedRouter { base_url })
    } else {
        None
    }
}

/// Read [`FAE_LLAMA_SHARED_SERVER_URL_ENV`] and probe `/health` if set to a valid loopback URL.
pub async fn discover_shared_router(timeout: Duration) -> Option<SharedRouter> {
    let raw = std::env::var(FAE_LLAMA_SHARED_SERVER_URL_ENV).ok()?;
    probe_shared_router_url(&raw, timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::Router;

    #[test]
    fn parse_shared_router_url_accepts_only_loopback_ip_and_port() {
        assert_eq!(
            parse_shared_router_url("http://127.0.0.1:8080"),
            Some("http://127.0.0.1:8080".to_string())
        );
        assert_eq!(
            parse_shared_router_url("http://127.0.0.1:8080/"),
            Some("http://127.0.0.1:8080".to_string())
        );
        assert_eq!(
            parse_shared_router_url("http://[::1]:11434"),
            Some("http://[::1]:11434".to_string())
        );
        assert_eq!(
            parse_shared_router_url("http://[::1]:65535/"),
            Some("http://[::1]:65535".to_string())
        );

        for rejected in [
            "",
            "https://127.0.0.1:8080",
            "https://[::1]:8080",
            "http://localhost:8080",
            "http://127.0.0.2:8080",
            "http://0.0.0.0:8080",
            "http://192.168.1.10:8080",
            "http://example.com:8080",
            "http://[::]:8080",
            "http://[::ffff:127.0.0.1]:8080",
            "http://127.0.0.1",
            "http://[::1]",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:+8080",
            "http://127.0.0.1:8080/v1",
            "http://127.0.0.1:8080//",
            "http://127.0.0.1:8080?x=1",
            "http://127.0.0.1:8080#frag",
            "http://user@127.0.0.1:8080",
            "http://127.0.0.1:8080@evil.test",
            " http://127.0.0.1:8080",
            "http://127.0.0.1:8080 ",
            "http://127.0.0.1:8080\n",
        ] {
            assert_eq!(
                parse_shared_router_url(rejected),
                None,
                "expected {rejected:?} to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn probe_shared_router_url_succeeds_for_healthy_and_fails_for_unhealthy() {
        let healthy_app = Router::new().route("/health", get(|| async { StatusCode::OK }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, healthy_app).await;
        });

        let url = format!("http://127.0.0.1:{}", addr.port());
        let discovered = probe_shared_router_url(&url, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(discovered.base_url, url);
        server.abort();

        let unhealthy_app =
            Router::new().route("/health", get(|| async { StatusCode::SERVICE_UNAVAILABLE }));
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let server2 = tokio::spawn(async move {
            let _ = axum::serve(listener2, unhealthy_app).await;
        });

        let url2 = format!("http://127.0.0.1:{}", addr2.port());
        assert!(probe_shared_router_url(&url2, Duration::from_secs(2))
            .await
            .is_none());
        server2.abort();

        // Non-loopback URL is rejected before any network attempt.
        assert!(
            probe_shared_router_url("http://example.com:8080", Duration::from_millis(200))
                .await
                .is_none()
        );
    }
}
