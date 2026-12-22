//! A2A-over-x0x push notification configuration, SSRF validation, signing, and delivery.

use crate::a2a::binding::{encode_envelope, BindingEnvelope};
use crate::dm::{DmError, DmSendConfig};
use crate::groups::card::AgentCard;
use crate::identity::{AgentId, AgentKeypair};
use crate::Agent;
use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaSignature,
};
use ant_quic::MlDsaPublicKey;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Domain-separation prefix for ML-DSA-65 signatures over A2A push payloads.
const A2A_PUSH_SIGNATURE_DOMAIN: &[u8] = b"x0x-a2a-push-v1\0";

/// Default maximum clock skew accepted when verifying signed push payloads.
pub const DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Maximum tasks tracked per sender in [`PushReplayGuard`].
const MAX_PUSH_REPLAY_ENTRIES_PER_SENDER: usize = 512;

/// Maximum tasks tracked across all senders in [`PushReplayGuard`].
const MAX_PUSH_REPLAY_ENTRIES: usize = 8192;

/// Maximum tasks held in [`RetainedPushes`].
const MAX_RETAINED_PUSHES: usize = 512;

/// Maximum total payload bytes held in [`RetainedPushes`]. Above
/// [`crate::direct::MAX_DIRECT_PAYLOAD_SIZE`], so one push always fits.
const MAX_RETAINED_PUSH_BYTES: usize = 32 * 1024 * 1024;

/// Receive ACK wait applied to DM pushes when the send config sets none.
const PUSH_RAW_QUIC_ACK_TIMEOUT: Duration = Duration::from_secs(4);

/// Authentication metadata attached to a [`PushNotificationConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PushAuthenticationInfo {
    /// Supported authentication schemes (e.g. `["Bearer"]` or `["HMAC-SHA256"]`).
    pub schemes: Vec<String>,
    /// Optional secret credential (omitted when echoing config back via `get`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<String>,
}

impl PushAuthenticationInfo {
    fn has_scheme(&self, scheme: &str) -> bool {
        self.schemes.iter().any(|s| s.eq_ignore_ascii_case(scheme))
    }

    /// Return a copy with secret credentials stripped.
    #[must_use]
    pub fn redacted(&self) -> Self {
        Self {
            schemes: self.schemes.clone(),
            credentials: None,
        }
    }
}

/// Client-supplied A2A push notification configuration for a task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PushNotificationConfig {
    /// Destination URL: `x0x://agent/<id-or-card>` or `https://...`.
    ///
    /// Gossip topic targets (`x0x://topic/...`) are intentionally unsupported
    /// because public topics expose notification tokens and task content in
    /// cleartext to any subscriber.
    pub url: String,
    /// Optional opaque token echoed with every push notification for this task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Optional authentication descriptor for webhook callbacks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication: Option<PushAuthenticationInfo>,
}

impl PushNotificationConfig {
    /// Return a copy with webhook secret credentials removed.
    #[must_use]
    pub fn redacted(&self) -> Self {
        Self {
            url: self.url.clone(),
            token: self.token.clone(),
            authentication: self
                .authentication
                .as_ref()
                .map(PushAuthenticationInfo::redacted),
        }
    }
}

/// Validated delivery target for a push notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushTarget {
    /// Direct x0x message push to the task owner's `AgentId`.
    X0xAgent(AgentId),
    /// SSRF-guarded HTTP(S) webhook callback.
    Webhook(reqwest::Url),
}

/// Server policy governing push notification validation and delivery.
#[derive(Debug, Clone)]
pub struct PushPolicy {
    /// Explicitly allow `http://` and loopback webhook targets (default `false`).
    pub allow_insecure_loopback: bool,
    /// Request timeout applied to outbound webhook deliveries.
    pub delivery_timeout: Duration,
    /// How long an undelivered notification is retried before it is dropped.
    pub retry_deadline: Duration,
    /// Delay before the first retry; doubles per consecutive failure.
    pub retry_initial_backoff: Duration,
    /// Upper bound on the delay between retries.
    pub retry_max_backoff: Duration,
    /// Maximum undelivered notifications queued per task. The oldest is dropped
    /// first, so the terminal notification is always kept.
    pub max_pending_per_task: usize,
}

impl PushPolicy {
    pub(crate) fn retry_delay(&self, consecutive_failures: u32) -> Duration {
        let factor = 2u32.saturating_pow(consecutive_failures.saturating_sub(1).min(31));
        self.retry_initial_backoff
            .saturating_mul(factor)
            .min(self.retry_max_backoff)
    }
}

impl Default for PushPolicy {
    fn default() -> Self {
        Self {
            allow_insecure_loopback: false,
            delivery_timeout: Duration::from_secs(10),
            retry_deadline: Duration::from_secs(24 * 60 * 60),
            retry_initial_backoff: Duration::from_secs(1),
            retry_max_backoff: Duration::from_secs(300),
            max_pending_per_task: 64,
        }
    }
}

/// Errors produced when validating, signing, verifying, or delivering push notifications.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PushConfigError {
    /// URL could not be parsed or was empty.
    #[error("invalid push notification URL: {0}")]
    InvalidUrl(String),
    /// URL carried embedded userinfo credentials.
    #[error("push notification URL must not contain embedded credentials")]
    UrlContainsCredentials,
    /// URL used a disallowed scheme (must be `https://` or `x0x://agent/`).
    #[error("push notification URL must use https:// or x0x://agent/")]
    NonHttpsUrl,
    /// URL had no host component.
    #[error("push notification URL is missing a host")]
    MissingHost,
    /// Hostname is disallowed by SSRF policy (e.g. `localhost`, `*.local`).
    #[error("push notification host {0:?} is blocked by SSRF policy")]
    BlockedHost(String),
    /// Resolved or literal IP address is disallowed by SSRF policy.
    #[error("push notification IP {0} is blocked by SSRF policy")]
    BlockedIp(IpAddr),
    /// `x0x://agent/...` target does not match the task's authenticated owner.
    #[error("push notification agent target must match the task owner")]
    UnauthorizedTarget,
    /// The named field cannot be sent as an HTTP header value.
    #[error("push notification {0} is not a valid HTTP header value")]
    InvalidHeaderValue(&'static str),
    /// Signing or signature verification failed.
    #[error("push notification signature error: {0}")]
    SignFailed(String),
    /// Push notification timestamp is outside the accepted freshness window.
    #[error("push notification timestamp outside freshness window")]
    StaleTimestamp,
    /// Delivering the push notification failed; a later attempt may succeed.
    #[error("push notification delivery failed: {0}")]
    DeliveryFailed(String),
    /// The target or the local encoder refused the notification permanently.
    #[error("push notification rejected: {0}")]
    Rejected(String),
}

impl PushConfigError {
    /// Return `true` when a later delivery attempt may succeed.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::DeliveryFailed(_))
    }

    fn from_dm(err: &DmError) -> Self {
        match err {
            DmError::RecipientRejected { .. }
            | DmError::PayloadTooLarge { .. }
            | DmError::EnvelopeConstruction(_) => Self::Rejected(err.to_string()),
            _ => Self::DeliveryFailed(err.to_string()),
        }
    }
}

/// Validated push notification configuration bound to a task.
#[derive(Debug, Clone)]
pub struct ValidatedPushConfig {
    /// Original configuration supplied by the task owner.
    pub raw: PushNotificationConfig,
    /// Parsed and policy-checked target.
    pub target: PushTarget,
}

/// One task update to sign and deliver.
#[derive(Debug, Clone, Copy)]
pub struct PushNotification<'a> {
    /// Task identifier this event belongs to.
    pub task_id: &'a str,
    /// Incarnation of the task stream; higher for each reuse of `task_id`.
    pub epoch: u64,
    /// Monotonic sequence number within `epoch`.
    pub seq: u64,
    /// Task status or artifact update event payload.
    pub event: &'a Value,
}

/// Signed task update payload delivered over DM or webhook.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedPushPayload {
    /// Task identifier this event belongs to.
    pub task_id: String,
    /// Incarnation of the task stream. A server that reuses a task id signs a
    /// higher epoch, so `seq` restarting at 0 is not mistaken for a replay.
    pub epoch: u64,
    /// Monotonic sequence number within `epoch`.
    pub seq: u64,
    /// Task status or artifact update event payload.
    pub event: Value,
    /// Optional client-configured notification token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Unix timestamp in seconds when the server signed this notification.
    pub timestamp: u64,
    /// Hex-encoded `AgentId` of the signing server agent.
    pub sender_agent_id: String,
    /// Hex-encoded ML-DSA-65 public key of the signing server agent.
    pub sender_public_key: String,
    /// Hex-encoded detached ML-DSA-65 signature over the canonical payload bytes.
    pub signature: String,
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
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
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
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        let server_v4 = Ipv4Addr::new(
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
            (segs[3] >> 8) as u8,
            (segs[3] & 0xff) as u8,
        );
        let client_v4 = Ipv4Addr::new(
            !((segs[6] >> 8) as u8),
            !((segs[6] & 0xff) as u8),
            !((segs[7] >> 8) as u8),
            !((segs[7] & 0xff) as u8),
        );
        return is_ipv4_ssrf_blocked(server_v4) || is_ipv4_ssrf_blocked(client_v4);
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || (segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0)
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001)
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
}

/// Returns `true` if connecting to `ip` must be refused by SSRF policy.
#[must_use]
pub fn is_ip_ssrf_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_ipv4_ssrf_blocked(v4),
        IpAddr::V6(v6) => is_ipv6_ssrf_blocked(v6),
    }
}

fn check_ip_allowed(ip: IpAddr, allow_insecure_loopback: bool) -> Result<(), PushConfigError> {
    if allow_insecure_loopback && ip.is_loopback() {
        return Ok(());
    }
    if is_ip_ssrf_blocked(ip) {
        return Err(PushConfigError::BlockedIp(ip));
    }
    Ok(())
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn is_localhost_name(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost")
}

fn parse_agent_id_hex(s: &str) -> Option<AgentId> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = hex::decode(s).ok()?;
    let mut id = [0u8; 32];
    id.copy_from_slice(&bytes);
    Some(AgentId(id))
}

fn parse_x0x_agent_target(url: &str) -> Result<AgentId, PushConfigError> {
    let suffix = url
        .strip_prefix("x0x://agent/")
        .ok_or_else(|| PushConfigError::InvalidUrl("expected x0x://agent/<id>".to_string()))?;
    if let Some(agent_id) = parse_agent_id_hex(suffix) {
        return Ok(agent_id);
    }
    let card = AgentCard::from_link(url)
        .map_err(|e| PushConfigError::InvalidUrl(format!("invalid x0x agent link: {e}")))?;
    parse_agent_id_hex(&card.agent_id)
        .ok_or_else(|| PushConfigError::InvalidUrl("agent card contained invalid agent_id".into()))
}

/// Credentials used only as an HMAC key never become a header, so any bytes are
/// allowed there.
fn validate_webhook_headers(cfg: &PushNotificationConfig) -> Result<(), PushConfigError> {
    let is_header_value = |value: &str| HeaderValue::from_str(value).is_ok();
    if cfg.token.as_deref().is_some_and(|t| !is_header_value(t)) {
        return Err(PushConfigError::InvalidHeaderValue("token"));
    }
    if let Some(auth) = &cfg.authentication {
        if auth.has_scheme("bearer")
            && auth
                .credentials
                .as_deref()
                .is_some_and(|c| !is_header_value(c))
        {
            return Err(PushConfigError::InvalidHeaderValue(
                "authentication.credentials",
            ));
        }
    }
    Ok(())
}

/// Validate a push notification configuration for a task owned by `owner`.
///
/// Security invariants:
/// - `x0x://agent/` targets must resolve to `owner` (no DM amplification to third parties).
/// - `x0x://topic/` targets are rejected so notification tokens and task content
///   are never broadcast in cleartext on public gossip topics.
/// - HTTP(S) webhook targets reject embedded credentials, non-HTTPS schemes,
///   private/loopback/link-local/reserved IPs, and `localhost`/`*.local` hosts
///   unless `policy.allow_insecure_loopback` is explicitly enabled.
///
/// Hostnames are checked again at DNS time by [`WebhookClient`].
pub fn validate_push_config(
    owner: &AgentId,
    cfg: &PushNotificationConfig,
    policy: &PushPolicy,
) -> Result<ValidatedPushConfig, PushConfigError> {
    let trimmed = cfg.url.trim();
    if trimmed.is_empty() {
        return Err(PushConfigError::InvalidUrl("URL is empty".to_string()));
    }

    let target = if trimmed.starts_with("x0x://agent/") {
        let target_agent = parse_x0x_agent_target(trimmed)?;
        if target_agent != *owner {
            return Err(PushConfigError::UnauthorizedTarget);
        }
        PushTarget::X0xAgent(target_agent)
    } else if trimmed.starts_with("x0x://topic/") {
        return Err(PushConfigError::NonHttpsUrl);
    } else {
        let url =
            reqwest::Url::parse(trimmed).map_err(|e| PushConfigError::InvalidUrl(e.to_string()))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(PushConfigError::UrlContainsCredentials);
        }
        let raw_host = url.host_str().ok_or(PushConfigError::MissingHost)?;
        let host = normalize_host(raw_host);
        if host.is_empty() {
            return Err(PushConfigError::MissingHost);
        }

        let is_loopback_ip = host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        let scheme_ok = url.scheme() == "https"
            || (policy.allow_insecure_loopback
                && url.scheme() == "http"
                && (host == "localhost" || is_loopback_ip));
        if !scheme_ok {
            return Err(PushConfigError::NonHttpsUrl);
        }

        if !policy.allow_insecure_loopback && (is_localhost_name(&host) || host.ends_with(".local"))
        {
            return Err(PushConfigError::BlockedHost(host));
        }

        if let Ok(ip) = host.parse::<IpAddr>() {
            check_ip_allowed(ip, policy.allow_insecure_loopback)?;
        }

        validate_webhook_headers(cfg)?;
        PushTarget::Webhook(url)
    };

    Ok(ValidatedPushConfig {
        raw: cfg.clone(),
        target,
    })
}

struct SsrfCheckedResolver {
    allow_insecure_loopback: bool,
}

impl Resolve for SsrfCheckedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_insecure_loopback = self.allow_insecure_loopback;
        Box::pin(async move {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if resolved.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "DNS returned no addresses",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &resolved {
                if let Err(err) = check_ip_allowed(addr.ip(), allow_insecure_loopback) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        err.to_string(),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

/// SSRF-guarded HTTP client for webhook deliveries.
///
/// Disables proxies and redirects so every connection target passes the
/// DNS-time address check. Clones share one connection pool.
#[derive(Debug, Clone)]
pub struct WebhookClient(reqwest::Client);

impl WebhookClient {
    /// Build a client enforcing `policy`.
    ///
    /// # Errors
    ///
    /// Returns [`PushConfigError::DeliveryFailed`] if TLS setup fails.
    pub fn new(policy: &PushPolicy) -> Result<Self, PushConfigError> {
        reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(SsrfCheckedResolver {
                allow_insecure_loopback: policy.allow_insecure_loopback,
            }))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(policy.delivery_timeout)
            .build()
            .map(Self)
            .map_err(|e| PushConfigError::DeliveryFailed(e.to_string()))
    }
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn push_signable_bytes(
    notification: &PushNotification<'_>,
    timestamp: u64,
    token: Option<&str>,
    sender_agent_id: &[u8],
    sender_public_key: &[u8],
) -> Result<Vec<u8>, PushConfigError> {
    let canonical_event = serde_json::to_vec(&canonicalize_json(notification.event))
        .map_err(|e| PushConfigError::SignFailed(format!("event serialize: {e}")))?;
    let mut buf = Vec::with_capacity(128 + canonical_event.len() + sender_public_key.len());
    buf.extend_from_slice(A2A_PUSH_SIGNATURE_DOMAIN);
    push_len_prefixed(&mut buf, notification.task_id.as_bytes());
    buf.extend_from_slice(&notification.epoch.to_le_bytes());
    buf.extend_from_slice(&notification.seq.to_le_bytes());
    buf.extend_from_slice(&timestamp.to_le_bytes());
    buf.push(u8::from(token.is_some()));
    push_len_prefixed(&mut buf, token.unwrap_or("").as_bytes());
    push_len_prefixed(&mut buf, &canonical_event);
    push_len_prefixed(&mut buf, sender_agent_id);
    push_len_prefixed(&mut buf, sender_public_key);
    Ok(buf)
}

/// Sign a task update notification using the server agent's ML-DSA-65 keypair.
pub fn sign_push_payload(
    keypair: &AgentKeypair,
    notification: &PushNotification<'_>,
    token: Option<String>,
    timestamp: u64,
) -> Result<SignedPushPayload, PushConfigError> {
    let sender_agent_id_bytes = keypair.agent_id().0;
    let sender_public_key_bytes = keypair.public_key().as_bytes();
    let signable = push_signable_bytes(
        notification,
        timestamp,
        token.as_deref(),
        &sender_agent_id_bytes,
        sender_public_key_bytes,
    )?;
    let sig = sign_with_ml_dsa(keypair.secret_key(), &signable)
        .map_err(|e| PushConfigError::SignFailed(format!("ml-dsa sign: {e:?}")))?;
    Ok(SignedPushPayload {
        task_id: notification.task_id.to_string(),
        epoch: notification.epoch,
        seq: notification.seq,
        event: notification.event.clone(),
        token,
        timestamp,
        sender_agent_id: hex::encode(sender_agent_id_bytes),
        sender_public_key: hex::encode(sender_public_key_bytes),
        signature: hex::encode(sig.as_bytes()),
    })
}

/// Verify the ML-DSA-65 signature and key-to-AgentId binding of a push payload.
///
/// When `expected_sender` is `Some`, the verified signer must match it.
pub fn verify_push_payload(
    payload: &SignedPushPayload,
    expected_sender: Option<&AgentId>,
) -> Result<AgentId, PushConfigError> {
    let pk_bytes = hex::decode(&payload.sender_public_key)
        .map_err(|e| PushConfigError::SignFailed(format!("bad sender_public_key hex: {e}")))?;
    let pubkey = MlDsaPublicKey::from_bytes(&pk_bytes)
        .map_err(|e| PushConfigError::SignFailed(format!("bad sender_public_key: {e:?}")))?;
    let derived_id = AgentId::from_public_key(&pubkey);
    let claimed_id = parse_agent_id_hex(&payload.sender_agent_id)
        .ok_or_else(|| PushConfigError::SignFailed("bad sender_agent_id hex".to_string()))?;
    if derived_id != claimed_id {
        return Err(PushConfigError::SignFailed(
            "sender_agent_id does not match SHA-256 of sender_public_key".to_string(),
        ));
    }
    if let Some(expected) = expected_sender {
        if derived_id != *expected {
            return Err(PushConfigError::SignFailed(
                "signed push sender does not match expected peer".to_string(),
            ));
        }
    }
    let sig_bytes = hex::decode(&payload.signature)
        .map_err(|e| PushConfigError::SignFailed(format!("bad signature hex: {e}")))?;
    let sig = MlDsaSignature::from_bytes(&sig_bytes)
        .map_err(|e| PushConfigError::SignFailed(format!("bad signature: {e:?}")))?;
    let signable = push_signable_bytes(
        &PushNotification {
            task_id: &payload.task_id,
            epoch: payload.epoch,
            seq: payload.seq,
            event: &payload.event,
        },
        payload.timestamp,
        payload.token.as_deref(),
        &derived_id.0,
        &pk_bytes,
    )?;
    verify_with_ml_dsa(&pubkey, &signable, &sig).map_err(|e| {
        PushConfigError::SignFailed(format!("signature verification failed: {e:?}"))
    })?;
    Ok(derived_id)
}

/// Verify the ML-DSA-65 signature, sender binding, and timestamp freshness of a push payload.
pub fn verify_push_payload_fresh(
    payload: &SignedPushPayload,
    expected_sender: Option<&AgentId>,
    now_unix_secs: u64,
    max_skew_secs: u64,
) -> Result<AgentId, PushConfigError> {
    let signer = verify_push_payload(payload, expected_sender)?;
    if payload.timestamp.abs_diff(now_unix_secs) > max_skew_secs {
        return Err(PushConfigError::StaleTimestamp);
    }
    Ok(signer)
}

struct PushReplayEntry {
    position: (u64, u64),
    latest_timestamp: u64,
}

impl PushReplayEntry {
    fn is_expired(&self, now_unix_secs: u64) -> bool {
        // Twice the skew window: once expired, every payload already seen for
        // this task is refused by the freshness check.
        self.latest_timestamp
            .saturating_add(2 * DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS)
            < now_unix_secs
    }
}

fn remove_oldest_replay_entry(tasks: &mut HashMap<String, PushReplayEntry>) {
    if let Some(oldest) = tasks
        .iter()
        .min_by_key(|(_, entry)| entry.latest_timestamp)
        .map(|(task_id, _)| task_id.clone())
    {
        tasks.remove(&oldest);
    }
}

/// Bounded replay guard requiring `(epoch, seq)` to increase per
/// `(sender, task_id)`.
///
/// An unexpired entry is evicted only by a new task from the same sender, when
/// that sender is at its own cap or the guard is full. No sender can evict
/// another sender's unexpired entry. When the guard is full, a push from a
/// sender with no entries is refused until entries expire.
pub(crate) struct PushReplayGuard {
    senders: Mutex<HashMap<AgentId, HashMap<String, PushReplayEntry>>>,
}

impl PushReplayGuard {
    pub(crate) fn new() -> Self {
        Self {
            senders: Mutex::new(HashMap::new()),
        }
    }

    /// Pass a payload that already passed [`verify_push_payload_fresh`] to
    /// `hand_off`, and record it only if `hand_off` accepts it.
    ///
    /// Returns `false` for a replay, a full guard, or a refused hand-off.
    pub(crate) fn check_and_record(
        &self,
        sender: AgentId,
        payload: &SignedPushPayload,
        now_unix_secs: u64,
        hand_off: impl FnOnce() -> bool,
    ) -> bool {
        let Ok(mut senders) = self.senders.lock() else {
            return false;
        };
        let position = (payload.epoch, payload.seq);
        if let Some(entry) = senders
            .get_mut(&sender)
            .and_then(|tasks| tasks.get_mut(&payload.task_id))
        {
            // A refused duplicate still extends the entry, or its later
            // timestamp would outlive the entry and be accepted once more.
            entry.latest_timestamp = entry.latest_timestamp.max(payload.timestamp);
            if position <= entry.position || !hand_off() {
                return false;
            }
            entry.position = position;
            return true;
        }

        let total: usize = senders.values().map(HashMap::len).sum();
        let sender_len = senders.get(&sender).map_or(0, HashMap::len);
        if total >= MAX_PUSH_REPLAY_ENTRIES || sender_len >= MAX_PUSH_REPLAY_ENTRIES_PER_SENDER {
            senders.retain(|_, tasks| {
                tasks.retain(|_, entry| !entry.is_expired(now_unix_secs));
                !tasks.is_empty()
            });
        }
        let full = senders.values().map(HashMap::len).sum::<usize>() >= MAX_PUSH_REPLAY_ENTRIES;
        let own_len = senders.get(&sender).map_or(0, HashMap::len);
        if full && own_len == 0 {
            tracing::warn!(
                sender = %hex::encode(sender.0),
                "A2A push replay guard is full; refusing a push from a new sender"
            );
            return false;
        }
        if !hand_off() {
            return false;
        }
        if full || own_len >= MAX_PUSH_REPLAY_ENTRIES_PER_SENDER {
            if let Some(own) = senders.get_mut(&sender) {
                remove_oldest_replay_entry(own);
            }
        }
        senders.entry(sender).or_default().insert(
            payload.task_id.clone(),
            PushReplayEntry {
                position,
                latest_timestamp: payload.timestamp,
            },
        );
        true
    }
}

struct RetainedPush<T> {
    id: u64,
    position: (u64, u64),
    bytes: usize,
    value: T,
}

struct RetainedPushMap<T> {
    last_id: u64,
    senders: HashMap<AgentId, HashMap<String, RetainedPush<T>>>,
}

impl<T> RetainedPushMap<T> {
    /// Drop the oldest entries of the heaviest sender until within bounds. The
    /// entry `newest` is never dropped.
    fn enforce_bounds(&mut self, newest: u64) {
        loop {
            let entries = || self.senders.values().flat_map(HashMap::values);
            let over_bytes = entries().map(|e| e.bytes).sum::<usize>() > MAX_RETAINED_PUSH_BYTES;
            if !over_bytes && entries().count() <= MAX_RETAINED_PUSHES {
                return;
            }
            let victim = self
                .senders
                .iter()
                .filter_map(|(sender, tasks)| {
                    let (task_id, oldest) = tasks
                        .iter()
                        .filter(|(_, e)| e.id != newest)
                        .min_by_key(|(_, e)| e.id)?;
                    let weight = if over_bytes {
                        tasks.values().map(|e| e.bytes).sum()
                    } else {
                        tasks.len()
                    };
                    Some(((weight, Reverse(oldest.id)), *sender, task_id.clone()))
                })
                .max_by_key(|(rank, _, _)| *rank);
            let Some((_, sender, task_id)) = victim else {
                return;
            };
            tracing::debug!(%task_id, "A2A push retention full; dropping an older push");
            if let Some(tasks) = self.senders.get_mut(&sender) {
                tasks.remove(&task_id);
                if tasks.is_empty() {
                    self.senders.remove(&sender);
                }
            }
        }
    }
}

/// Bounded store of the last verified push per `(sender, task_id)`.
///
/// The sender's retry ends at the transport ACK, so a push that no local
/// consumer was attached for exists only here.
pub(crate) struct RetainedPushes<T>(Mutex<RetainedPushMap<T>>);

impl<T: Clone> RetainedPushes<T> {
    pub(crate) fn new() -> Self {
        Self(Mutex::new(RetainedPushMap {
            last_id: 0,
            senders: HashMap::new(),
        }))
    }

    /// Retain the value `build` makes from the new entry's id, and return it.
    ///
    /// Ids increase with each call. Returns `None` when a push at the same or a
    /// later `(epoch, seq)` is already held for this task.
    pub(crate) fn retain(
        &self,
        sender: AgentId,
        payload: &SignedPushPayload,
        bytes: usize,
        build: impl FnOnce(u64) -> T,
    ) -> Option<T> {
        let mut map = self.0.lock().ok()?;
        let position = (payload.epoch, payload.seq);
        if map
            .senders
            .get(&sender)
            .and_then(|tasks| tasks.get(&payload.task_id))
            .is_some_and(|held| position <= held.position)
        {
            return None;
        }
        map.last_id += 1;
        let id = map.last_id;
        let value = build(id);
        map.senders.entry(sender).or_default().insert(
            payload.task_id.clone(),
            RetainedPush {
                id,
                position,
                bytes,
                value: value.clone(),
            },
        );
        map.enforce_bounds(id);
        Some(value)
    }

    /// Held pushes with their ids, oldest first.
    pub(crate) fn snapshot(&self) -> Vec<(u64, T)> {
        let Ok(map) = self.0.lock() else {
            return Vec::new();
        };
        let mut held: Vec<(u64, T)> = map
            .senders
            .values()
            .flat_map(HashMap::values)
            .map(|entry| (entry.id, entry.value.clone()))
            .collect();
        held.sort_by_key(|(id, _)| *id);
        held
    }
}

/// Compute lowercase hex RFC 2104 HMAC-SHA256 over `"{timestamp}.{body}"`.
#[must_use]
pub fn hmac_sha256_hex(secret: &[u8], timestamp: u64, body: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut k_pad = Zeroizing::new([0u8; BLOCK_SIZE]);
    if secret.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(secret);
        k_pad[..32].copy_from_slice(&hashed);
    } else {
        k_pad[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = Zeroizing::new([0u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0u8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] = k_pad[i] ^ 0x36;
        opad[i] = k_pad[i] ^ 0x5c;
    }

    let prefix = format!("{timestamp}.");
    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(prefix.as_bytes());
    inner.update(body);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

pub(crate) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn current_unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Make one attempt to deliver a signed task update to a validated target.
///
/// The payload is signed per attempt, so a retry carries a current timestamp
/// and passes the receiver's freshness window.
///
/// # Errors
///
/// [`PushConfigError::is_retryable`] separates transient failures from
/// permanent ones.
pub async fn deliver_push_notification(
    agent: &Agent,
    send_config: &DmSendConfig,
    webhook_client: &WebhookClient,
    config: &ValidatedPushConfig,
    notification: &PushNotification<'_>,
) -> Result<(), PushConfigError> {
    let timestamp = current_unix_secs();
    let signed = sign_push_payload(
        agent.identity().agent_keypair(),
        notification,
        config.raw.token.clone(),
        timestamp,
    )?;

    match &config.target {
        PushTarget::X0xAgent(peer) => {
            let corr_id = format!("push-{}-{}", Uuid::new_v4(), notification.seq);
            let envelope = BindingEnvelope::new_push(
                corr_id,
                notification.task_id.to_string(),
                notification.seq,
                &signed,
            )
            .map_err(|e| PushConfigError::Rejected(e.to_string()))?;
            let bytes =
                encode_envelope(&envelope).map_err(|e| PushConfigError::Rejected(e.to_string()))?;
            // Success must mean the recipient has the frame; otherwise a push
            // stored for an offline peer goes stale without being retried.
            let mut send_config = send_config.clone();
            send_config.require_gossip_ack = true;
            send_config
                .raw_quic_receive_ack_timeout
                .get_or_insert(PUSH_RAW_QUIC_ACK_TIMEOUT);
            agent
                .send_direct_with_config(peer, bytes, send_config)
                .await
                .map_err(|e| PushConfigError::from_dm(&e))?;
            Ok(())
        }
        PushTarget::Webhook(url) => {
            let body = serde_json::to_vec(&signed)
                .map_err(|e| PushConfigError::Rejected(e.to_string()))?;
            let mut req = webhook_client
                .0
                .post(url.clone())
                .header("Content-Type", "application/json")
                .header("X-X0x-Agent-Id", &signed.sender_agent_id)
                .header("X-X0x-Agent-Public-Key", &signed.sender_public_key)
                .header("X-X0x-Timestamp", timestamp.to_string())
                .header("X-X0x-Signature", &signed.signature);

            if let Some(tok) = &config.raw.token {
                req = req.header("X-A2A-Notification-Token", tok);
            }
            if let Some(auth) = &config.raw.authentication {
                if let Some(cred) = &auth.credentials {
                    let has_bearer = auth.has_scheme("bearer");
                    let has_hmac = auth.has_scheme("hmac-sha256");
                    if has_bearer {
                        req = req.header("Authorization", format!("Bearer {cred}"));
                    }
                    if has_hmac || !has_bearer {
                        let mac = hmac_sha256_hex(cred.as_bytes(), timestamp, &body);
                        req = req.header("X-A2A-Hmac-Signature", format!("t={timestamp},v1={mac}"));
                    }
                }
            }

            let resp = req
                .body(body)
                .send()
                .await
                .map_err(|e| PushConfigError::DeliveryFailed(e.to_string()))?;
            let status = resp.status();
            if status.is_success() {
                return Ok(());
            }
            let reason = format!("webhook responded with HTTP {status}");
            // Redirects are never followed, so a 3xx cannot succeed on retry.
            let permanent = status.is_client_error() || status.is_redirection();
            let transient = !permanent || matches!(status.as_u16(), 408 | 425 | 429);
            Err(if transient {
                PushConfigError::DeliveryFailed(reason)
            } else {
                PushConfigError::Rejected(reason)
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use serde_json::json;
    use tokio::sync::oneshot;

    fn test_kp() -> AgentKeypair {
        AgentKeypair::generate().expect("keypair")
    }

    fn note<'a>(task_id: &'a str, epoch: u64, seq: u64, event: &'a Value) -> PushNotification<'a> {
        PushNotification {
            task_id,
            epoch,
            seq,
            event,
        }
    }

    fn cfg(url: &str) -> PushNotificationConfig {
        PushNotificationConfig {
            url: url.to_string(),
            token: Some("tok-1".to_string()),
            authentication: None,
        }
    }

    #[test]
    fn ssrf_rejects_loopback_private_link_local_and_special_ips() {
        let owner = test_kp().agent_id();
        let default_policy = PushPolicy::default();
        for url in [
            "https://127.0.0.1/hook",
            "https://[::1]/hook",
            "https://localhost/hook",
            "https://sub.localhost/hook",
            "https://printer.local/hook",
            "https://10.0.0.1/hook",
            "https://172.16.0.1/hook",
            "https://192.168.1.1/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.64.0.1/hook",
            "https://[fe80::1]/hook",
            "https://[fc00::1]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[::ffff:169.254.169.254]/hook",
            "http://example.com/hook",
            "http://127.0.0.1:8080/hook",
            "https://user:pass@example.com/hook",
        ] {
            assert!(
                validate_push_config(&owner, &cfg(url), &default_policy).is_err(),
                "must reject {url}"
            );
        }
    }

    #[test]
    fn webhook_allows_https_public_and_opt_in_loopback() {
        let owner = test_kp().agent_id();
        let default_policy = PushPolicy::default();
        assert!(matches!(
            validate_push_config(
                &owner,
                &cfg("https://example.com/a2a-hook"),
                &default_policy
            )
            .expect("public https allowed")
            .target,
            PushTarget::Webhook(_)
        ));

        let loopback_policy = PushPolicy {
            allow_insecure_loopback: true,
            delivery_timeout: Duration::from_secs(5),
            ..PushPolicy::default()
        };
        assert!(matches!(
            validate_push_config(&owner, &cfg("http://127.0.0.1:9999/hook"), &loopback_policy)
                .expect("explicit loopback allowed")
                .target,
            PushTarget::Webhook(_)
        ));
        assert!(
            validate_push_config(&owner, &cfg("https://10.0.0.5/hook"), &loopback_policy).is_err()
        );
    }

    #[test]
    fn x0x_agent_target_requires_owner_and_accepts_hex_or_card_link() {
        let owner_kp = test_kp();
        let owner = owner_kp.agent_id();
        let other = test_kp().agent_id();
        let policy = PushPolicy::default();

        let hex_url = format!("x0x://agent/{}", hex::encode(owner.0));
        assert_eq!(
            validate_push_config(&owner, &cfg(&hex_url), &policy)
                .expect("owner hex allowed")
                .target,
            PushTarget::X0xAgent(owner)
        );

        let mut card = AgentCard::new("Owner".to_string(), &owner, &hex::encode([9u8; 32]));
        card.sign(&owner_kp).expect("sign card");
        let card_link = card.to_link();
        assert_eq!(
            validate_push_config(&owner, &cfg(&card_link), &policy)
                .expect("owner card link allowed")
                .target,
            PushTarget::X0xAgent(owner)
        );

        let other_url = format!("x0x://agent/{}", hex::encode(other.0));
        assert_eq!(
            validate_push_config(&owner, &cfg(&other_url), &policy).unwrap_err(),
            PushConfigError::UnauthorizedTarget
        );
    }

    #[test]
    fn x0x_topic_targets_are_rejected() {
        let owner = test_kp().agent_id();
        let policy = PushPolicy::default();

        for url in [
            "x0x://topic/a2a.push.task-42",
            "x0x://topic/a2a.push.task-42.sub",
            "x0x://topic/x0x/presence",
        ] {
            assert_eq!(
                validate_push_config(&owner, &cfg(url), &policy).unwrap_err(),
                PushConfigError::NonHttpsUrl,
                "must reject topic target {url}"
            );
        }
    }

    #[test]
    fn verify_push_payload_fresh_rejects_stale_and_future_timestamps() {
        let server_kp = test_kp();
        let server_id = server_kp.agent_id();
        let event = json!({"kind": "status-update", "status": {"state": "working"}});
        let now = 1_700_000_000;

        let fresh =
            sign_push_payload(&server_kp, &note("t1", 1, 0, &event), None, now - 10).expect("sign");
        assert_eq!(
            verify_push_payload_fresh(
                &fresh,
                Some(&server_id),
                now,
                DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS
            )
            .expect("fresh payload accepted"),
            server_id
        );

        let too_old = sign_push_payload(
            &server_kp,
            &note("t1", 1, 1, &event),
            None,
            now - DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS - 1,
        )
        .expect("sign");
        assert_eq!(
            verify_push_payload_fresh(
                &too_old,
                Some(&server_id),
                now,
                DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS
            )
            .unwrap_err(),
            PushConfigError::StaleTimestamp
        );

        let too_future = sign_push_payload(
            &server_kp,
            &note("t1", 1, 2, &event),
            None,
            now + DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS + 1,
        )
        .expect("sign");
        assert_eq!(
            verify_push_payload_fresh(
                &too_future,
                Some(&server_id),
                now,
                DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS
            )
            .unwrap_err(),
            PushConfigError::StaleTimestamp
        );
    }

    fn unsigned(task_id: &str, epoch: u64, seq: u64, timestamp: u64) -> SignedPushPayload {
        SignedPushPayload {
            task_id: task_id.to_string(),
            epoch,
            seq,
            event: Value::Null,
            token: None,
            timestamp,
            sender_agent_id: String::new(),
            sender_public_key: String::new(),
            signature: String::new(),
        }
    }

    #[test]
    fn replay_guard_accepts_reused_task_ids_and_refuses_replays() {
        let sender = AgentId([1; 32]);
        let now = 1_700_000_000;
        let guard = PushReplayGuard::new();
        let check = |task: &str, epoch, seq| {
            guard.check_and_record(sender, &unsigned(task, epoch, seq, now), now, || true)
        };
        assert!(check("t1", 1, 0));
        assert!(check("t1", 1, 1));
        assert!(!check("t1", 1, 1));
        assert!(!check("t1", 1, 0));
        assert!(check("t2", 1, 0));
        assert!(check("t1", 2, 0), "a reused task id restarts at seq 0");
        assert!(!check("t1", 1, 9), "an older epoch must stay refused");
    }

    #[test]
    fn replay_guard_entry_outlives_every_payload_it_has_seen() {
        let sender = AgentId([1; 32]);
        let skew = DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS;
        let t0 = 1_700_000_000;
        let guard = PushReplayGuard::new();
        assert!(guard.check_and_record(sender, &unsigned("t", 1, 0, t0), t0, || true));
        let resent = unsigned("t", 1, 0, t0 + skew);
        assert!(!guard.check_and_record(sender, &resent, t0 + skew, || true));

        let last_fresh = t0 + 2 * skew;
        for i in 1..MAX_PUSH_REPLAY_ENTRIES_PER_SENDER {
            let filler = unsigned(&format!("f{i}"), 1, 0, last_fresh);
            assert!(guard.check_and_record(sender, &filler, last_fresh, || true));
        }
        assert!(!guard.check_and_record(sender, &resent, last_fresh, || true));

        let expired_at = t0 + 3 * skew + 1;
        let newcomer = unsigned("new", 1, 0, expired_at);
        assert!(guard.check_and_record(sender, &newcomer, expired_at, || true));
        let senders = guard.senders.lock().expect("lock");
        assert!(!senders[&sender].contains_key("t"), "expired entry pruned");
        assert!(senders[&sender].contains_key("f1"), "live entry kept");
    }

    #[test]
    fn one_sender_cannot_evict_another_senders_replay_state() {
        let now = 1_700_000_000;
        let guard = PushReplayGuard::new();
        let victim = AgentId([1; 32]);
        let captured = unsigned("victim-task", 1, 0, now - 1);
        assert!(guard.check_and_record(victim, &captured, now, || true));

        let flooder = AgentId([2; 32]);
        for i in 0..(MAX_PUSH_REPLAY_ENTRIES + 10) {
            let push = unsigned(&format!("t{i}"), 1, 0, now);
            assert!(guard.check_and_record(flooder, &push, now, || true));
        }
        assert!(!guard.check_and_record(victim, &captured, now, || true));
        let senders = guard.senders.lock().expect("lock");
        assert_eq!(senders[&flooder].len(), MAX_PUSH_REPLAY_ENTRIES_PER_SENDER);
    }

    #[test]
    fn full_replay_guard_refuses_new_senders_instead_of_evicting_others() {
        let now = 1_700_000_000;
        let guard = PushReplayGuard::new();
        let accept = |sender: u8, push: &SignedPushPayload, now| {
            guard.check_and_record(AgentId([sender; 32]), push, now, || true)
        };
        let senders = u8::try_from(MAX_PUSH_REPLAY_ENTRIES / MAX_PUSH_REPLAY_ENTRIES_PER_SENDER)
            .expect("sender count");
        let captured: Vec<SignedPushPayload> = (0..MAX_PUSH_REPLAY_ENTRIES_PER_SENDER)
            .map(|i| unsigned(&format!("t{i}"), 1, 0, now))
            .collect();
        for sender in 0..senders {
            assert!(captured.iter().all(|push| accept(sender, push, now)));
        }

        for newcomer in senders..=u8::MAX {
            assert!(!accept(newcomer, &unsigned("new", 1, 0, now), now));
        }
        let own_new = unsigned("own-new", 1, 0, now + 1);
        assert!(accept(0, &own_new, now), "a known sender evicts its own");

        for sender in 1..senders {
            assert!(!captured.iter().any(|push| accept(sender, push, now)));
        }

        let expired_at = now + 2 * DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS + 2;
        assert!(accept(
            senders,
            &unsigned("new", 1, 0, expired_at),
            expired_at
        ));
    }

    #[test]
    fn refused_hand_off_is_not_recorded_as_seen() {
        let sender = AgentId([1; 32]);
        let now = 1_700_000_000;
        let guard = PushReplayGuard::new();
        for push in [unsigned("t", 1, 0, now), unsigned("t", 1, 1, now)] {
            assert!(!guard.check_and_record(sender, &push, now, || false));
            assert!(guard.check_and_record(sender, &push, now, || true));
            assert!(!guard.check_and_record(sender, &push, now, || true));
        }
    }

    #[test]
    fn retained_pushes_keep_the_latest_per_task_within_bounds() {
        let store = RetainedPushes::new();
        let retain = |sender: u8, task: &str, seq, bytes| {
            let push = unsigned(task, 1, seq, 0);
            store.retain(AgentId([sender; 32]), &push, bytes, |_| {
                (sender, task.to_string(), seq)
            })
        };
        assert!(retain(1, "quiet", 0, 10).is_some());
        assert!(retain(1, "quiet", 2, 10).is_some());
        assert!(
            retain(1, "quiet", 1, 10).is_none(),
            "older than the held one"
        );

        for i in 0..(MAX_RETAINED_PUSHES + 5) {
            assert!(retain(2, &format!("t{i}"), 0, 10).is_some());
        }
        let held = store.snapshot();
        assert_eq!(held.len(), MAX_RETAINED_PUSHES);
        assert_eq!(held[0].1, (1, "quiet".to_string(), 2));
        assert_eq!(held[1].1 .1, "t6");
        assert!(held.windows(2).all(|pair| pair[0].0 < pair[1].0));

        assert!(retain(2, "huge", 0, MAX_RETAINED_PUSH_BYTES - 10).is_some());
        let held: Vec<_> = store.snapshot().into_iter().map(|(_, v)| v.1).collect();
        assert_eq!(held, ["quiet", "huge"]);
    }

    #[test]
    fn retry_delay_doubles_up_to_the_cap() {
        let policy = PushPolicy {
            retry_initial_backoff: Duration::from_secs(1),
            retry_max_backoff: Duration::from_secs(10),
            ..PushPolicy::default()
        };
        let delays: Vec<u64> = (1..=5).map(|n| policy.retry_delay(n).as_secs()).collect();
        assert_eq!(delays, [1, 2, 4, 8, 10]);
        assert_eq!(policy.retry_delay(u32::MAX), Duration::from_secs(10));
    }

    #[tokio::test]
    async fn ssrf_resolver_rejects_blocked_addresses_at_dns_time() {
        let resolve = |allow_insecure_loopback| {
            SsrfCheckedResolver {
                allow_insecure_loopback,
            }
            .resolve("localhost".parse::<Name>().expect("name"))
        };
        assert!(resolve(false).await.is_err());
        assert!(resolve(true).await.is_ok());
    }

    /// The proxy variables are process-wide, so the delivery runs in a child
    /// process instead of changing the environment of concurrent tests.
    #[test]
    fn webhook_client_ignores_http_proxy_env() {
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").expect("bind fake proxy");
        proxy.set_nonblocking(true).expect("nonblocking");
        let proxy_url = format!("http://{}", proxy.local_addr().expect("proxy addr"));

        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "a2a::push::tests::webhook_delivery_attaches_authenticated_headers_and_verifies",
            ])
            .env("HTTP_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .expect("run child test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "child delivery failed: {stdout}");
        assert!(stdout.contains("1 passed"), "child ran no test: {stdout}");
        assert_eq!(
            proxy.accept().expect_err("proxy must be bypassed").kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn sign_and_verify_push_payload_detects_tampering() {
        let server_kp = test_kp();
        let other_id = test_kp().agent_id();
        let event = json!({
            "kind": "status-update",
            "status": {"state": "working"},
            "b": 2,
            "a": 1,
        });
        let signed = sign_push_payload(
            &server_kp,
            &note("task-7", 1, 3, &event),
            Some("tok-xyz".to_string()),
            1_700_000_000,
        )
        .expect("sign");

        let round_trip: SignedPushPayload =
            serde_json::from_slice(&serde_json::to_vec(&signed).expect("encode")).expect("decode");
        assert_eq!(
            verify_push_payload(&round_trip, Some(&server_kp.agent_id())).expect("verify"),
            server_kp.agent_id()
        );
        assert!(verify_push_payload(&round_trip, Some(&other_id)).is_err());

        let mut tampered_event = round_trip.clone();
        tampered_event.event = json!({"kind": "status-update", "status": {"state": "failed"}});
        assert!(verify_push_payload(&tampered_event, None).is_err());

        let mut tampered_seq = round_trip.clone();
        tampered_seq.seq = 4;
        assert!(verify_push_payload(&tampered_seq, None).is_err());

        let mut tampered_epoch = round_trip.clone();
        tampered_epoch.epoch = 2;
        assert!(verify_push_payload(&tampered_epoch, None).is_err());

        let mut tampered_token = round_trip;
        tampered_token.token = Some("other-tok".to_string());
        assert!(verify_push_payload(&tampered_token, None).is_err());
    }

    #[test]
    fn signature_survives_json_round_trips_of_floats() {
        let server_kp = test_kp();
        let mut floats = vec![
            0.0,
            -0.0,
            0.1 + 0.2,
            1.0 / 3.0,
            1e23,
            122.416_294_033_786_58,
            f64::EPSILON,
            f64::MIN_POSITIVE,
            f64::from_bits(1),
            f64::from_bits(0x000f_ffff_ffff_ffff),
            f64::MAX,
            f64::MIN,
        ];
        let mut bits: u64 = 0x9e37_79b9_7f4a_7c15;
        while floats.len() < 20_000 {
            bits ^= bits << 13;
            bits ^= bits >> 7;
            bits ^= bits << 17;
            for candidate in [
                f64::from_bits(bits),
                (bits >> 11) as f64 / (1u64 << 53) as f64,
            ] {
                if candidate.is_finite() {
                    floats.push(candidate);
                }
            }
        }
        let event = json!({"kind": "artifact-update", "values": floats});
        let signed = sign_push_payload(&server_kp, &note("t", 1, 0, &event), None, 1_700_000_000)
            .expect("sign");
        let envelope = BindingEnvelope::new_push("c".to_string(), "t".to_string(), 0, &signed)
            .expect("envelope");
        let received =
            crate::a2a::binding::decode_envelope(&encode_envelope(&envelope).expect("encode"))
                .expect("decode");
        let received: SignedPushPayload =
            serde_json::from_value(received.jsonrpc).expect("payload");
        assert!(verify_push_payload(&received, Some(&server_kp.agent_id())).is_ok());
        assert_eq!(received.event, event);
    }

    #[test]
    fn webhook_header_values_are_validated_at_config_time() {
        let owner = test_kp().agent_id();
        let check = |url: &str, token: &str, scheme: &str, credentials: &str| {
            let cfg = PushNotificationConfig {
                url: url.to_string(),
                token: Some(token.to_string()),
                authentication: Some(PushAuthenticationInfo {
                    schemes: vec![scheme.to_string()],
                    credentials: Some(credentials.to_string()),
                }),
            };
            validate_push_config(&owner, &cfg, &PushPolicy::default()).map(|_| ())
        };
        let hook = "https://example.com/hook";
        assert_eq!(check(hook, "tok", "Bearer", "cred"), Ok(()));
        assert_eq!(
            check(hook, "tok\n", "Bearer", "cred"),
            Err(PushConfigError::InvalidHeaderValue("token"))
        );
        assert_eq!(
            check(hook, "tok", "bearer", "cr\r\ned"),
            Err(PushConfigError::InvalidHeaderValue(
                "authentication.credentials"
            ))
        );
        assert_eq!(check(hook, "tok", "HMAC-SHA256", "cr\ned"), Ok(()));
        let agent_url = format!("x0x://agent/{}", hex::encode(owner.0));
        assert_eq!(check(&agent_url, "tok\n", "Bearer", "cred"), Ok(()));
    }

    #[tokio::test]
    async fn webhook_delivery_attaches_authenticated_headers_and_verifies() {
        let (tx, rx) = oneshot::channel::<(HeaderMap, Bytes)>();
        let tx = Arc::new(tokio::sync::Mutex::new(Some(tx)));
        let app = Router::new().route(
            "/hook",
            post({
                let tx = Arc::clone(&tx);
                move |headers: HeaderMap, body: Bytes| {
                    let tx = Arc::clone(&tx);
                    async move {
                        if let Some(sender) = tx.lock().await.take() {
                            let _ = sender.send((headers, body));
                        }
                        StatusCode::OK
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let data_dir = tempfile::tempdir().expect("tempdir");
        let agent = Agent::builder()
            .with_identity_dir(data_dir.path())
            .with_machine_key(data_dir.path().join("machine.key"))
            .with_agent_key(test_kp())
            .with_peer_cache_disabled()
            .with_contact_store_path(data_dir.path().join("contacts.json"))
            .build()
            .await
            .expect("agent");

        let config = PushNotificationConfig {
            url: format!("http://{addr}/hook"),
            token: Some("secret-tok".to_string()),
            authentication: Some(PushAuthenticationInfo {
                schemes: vec!["Bearer".to_string(), "HMAC-SHA256".to_string()],
                credentials: Some("cred-123".to_string()),
            }),
        };
        let policy = PushPolicy {
            allow_insecure_loopback: true,
            delivery_timeout: Duration::from_secs(5),
            ..PushPolicy::default()
        };
        let validated = validate_push_config(&agent.agent_id(), &config, &policy).expect("valid");
        let event =
            json!({"kind": "status-update", "status": {"state": "completed"}, "final": true});
        deliver_push_notification(
            &agent,
            &DmSendConfig::default(),
            &WebhookClient::new(&policy).expect("client"),
            &validated,
            &note("task-99", 1, 5, &event),
        )
        .await
        .expect("deliver");

        let (headers, body) = rx.await.expect("webhook received");
        server.abort();

        assert_eq!(
            headers
                .get("x-a2a-notification-token")
                .and_then(|v| v.to_str().ok()),
            Some("secret-tok")
        );
        assert_eq!(
            headers.get("authorization").and_then(|v| v.to_str().ok()),
            Some("Bearer cred-123")
        );
        let ts: u64 = headers
            .get("x-x0x-timestamp")
            .and_then(|v| v.to_str().ok())
            .expect("ts")
            .parse()
            .expect("u64");
        let expected_mac = format!("t={ts},v1={}", hmac_sha256_hex(b"cred-123", ts, &body));
        assert_eq!(
            headers
                .get("x-a2a-hmac-signature")
                .and_then(|v| v.to_str().ok()),
            Some(expected_mac.as_str())
        );

        let payload: SignedPushPayload = serde_json::from_slice(&body).expect("json body");
        assert_eq!(
            verify_push_payload(&payload, Some(&agent.agent_id())).expect("sig verifies"),
            agent.agent_id()
        );
        assert_eq!(
            headers.get("x-x0x-signature").and_then(|v| v.to_str().ok()),
            Some(payload.signature.as_str())
        );
    }

    #[test]
    fn signature_separates_absent_token_from_empty_token() {
        let server_kp = test_kp();
        let event = json!({});
        let mut signed =
            sign_push_payload(&server_kp, &note("t", 1, 0, &event), None, 1).expect("sign");
        assert!(verify_push_payload(&signed, None).is_ok());
        signed.token = Some(String::new());
        assert!(verify_push_payload(&signed, None).is_err());
    }

    #[test]
    fn redacted_strips_authentication_credentials() {
        let cfg = PushNotificationConfig {
            url: "https://example.com/hook".to_string(),
            token: Some("tok".to_string()),
            authentication: Some(PushAuthenticationInfo {
                schemes: vec!["Bearer".to_string()],
                credentials: Some("top-secret".to_string()),
            }),
        };
        let redacted = cfg.redacted();
        assert_eq!(redacted.token.as_deref(), Some("tok"));
        assert!(redacted.authentication.expect("auth").credentials.is_none());
    }
}
