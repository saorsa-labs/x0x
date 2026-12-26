//! A2A-over-x0x push notification configuration, SSRF validation, signing, and delivery.

use crate::a2a::binding::{encode_envelope, BindingEnvelope, KIND_PUSH_RECEIPT, MAX_PEER_ID_BYTES};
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

/// Domain-separation prefix for ML-DSA-65 signatures over push receipts.
const A2A_PUSH_RECEIPT_SIGNATURE_DOMAIN: &[u8] = b"x0x-a2a-push-receipt-v1\0";

/// Longest receipt `reason` copied into local errors and logs.
const MAX_RECEIPT_REASON_CHARS: usize = 128;

/// Default maximum clock skew accepted when verifying signed push payloads.
pub const DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Maximum tasks tracked per sender in [`PushReplayGuard`].
const MAX_PUSH_REPLAY_ENTRIES_PER_SENDER: usize = 512;

/// Maximum tasks tracked across all senders in [`PushReplayGuard`].
const MAX_PUSH_REPLAY_ENTRIES: usize = 8192;

/// Maximum tasks held in [`RetainedPushes`].
const MAX_RETAINED_PUSHES: usize = 512;

/// Maximum total payload bytes held in [`RetainedPushes`]. Above
/// [`crate::direct::MAX_DIRECT_QUIC_PAYLOAD_BYTES`], so one push always fits.
const MAX_RETAINED_PUSH_BYTES: usize = 32 * 1024 * 1024;

/// Receive ACK wait applied to DM pushes when the send config sets none.
const PUSH_RAW_QUIC_ACK_TIMEOUT: Duration = Duration::from_secs(4);

/// Maximum byte length of a push notification URL, except signed
/// `x0x://agent/` card-link targets (see [`MAX_PUSH_CARD_LINK_BYTES`]).
pub const MAX_PUSH_URL_BYTES: usize = 4096;
/// Maximum byte length of a signed `x0x://agent/` card-link push target: the
/// existing card-link limit, since signed cards are far larger than 4096 bytes.
pub const MAX_PUSH_CARD_LINK_BYTES: usize = x0x_identity::card_wire::MAX_AGENT_CARD_RAW_LINK_BYTES;
/// Maximum byte length of an HTTP(S) webhook push notification URL.
pub const MAX_PUSH_WEBHOOK_URL_BYTES: usize = 2048;
/// Maximum byte length of a push notification opaque token.
pub const MAX_PUSH_TOKEN_BYTES: usize = 512;
/// Maximum byte length of push authentication credentials.
pub const MAX_PUSH_CREDENTIALS_BYTES: usize = 1024;
/// Maximum number of authentication schemes in a push config.
pub const MAX_PUSH_AUTH_SCHEMES: usize = 8;
/// Maximum byte length of a single authentication scheme name.
pub const MAX_PUSH_AUTH_SCHEME_BYTES: usize = 64;
/// Default global concurrency cap for outbound HTTP(S) webhook deliveries.
pub const DEFAULT_MAX_CONCURRENT_WEBHOOKS: usize = 16;
/// Default per-peer concurrency cap for outbound HTTP(S) webhook deliveries.
pub const DEFAULT_MAX_CONCURRENT_WEBHOOKS_PER_PEER: usize = 2;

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
    /// Explicitly allow outbound HTTP(S) webhook push targets (default `false`).
    /// When `false`, only `x0x://agent/` push targets are accepted.
    pub allow_webhook_targets: bool,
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
    /// How long to wait for a [`SignedPushReceipt`] after the transport ACK of
    /// a DM push. A peer that sends none in this time counts as notified.
    pub receipt_timeout: Duration,
    /// Maximum concurrent outbound HTTP(S) webhook deliveries across all peers.
    pub max_concurrent_webhooks: usize,
    /// Maximum concurrent outbound HTTP(S) webhook deliveries for a single task owner.
    pub max_concurrent_webhooks_per_peer: usize,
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
            allow_webhook_targets: false,
            allow_insecure_loopback: false,
            delivery_timeout: Duration::from_secs(10),
            retry_deadline: Duration::from_secs(24 * 60 * 60),
            retry_initial_backoff: Duration::from_secs(1),
            retry_max_backoff: Duration::from_secs(300),
            max_pending_per_task: 64,
            receipt_timeout: Duration::from_secs(10),
            max_concurrent_webhooks: DEFAULT_MAX_CONCURRENT_WEBHOOKS,
            max_concurrent_webhooks_per_peer: DEFAULT_MAX_CONCURRENT_WEBHOOKS_PER_PEER,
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
    /// Remote HTTP(S) webhook targets are disabled by server policy.
    #[error("remote webhook push targets are not enabled by server policy")]
    WebhooksDisabled,
    /// The named field cannot be sent as an HTTP header value.
    #[error("push notification {0} is not a valid HTTP header value")]
    InvalidHeaderValue(&'static str),
    /// The named field exceeded its maximum allowed length or count.
    #[error("push notification {field} exceeds maximum limit of {max}")]
    FieldTooLong {
        /// Name of the field that exceeded the limit.
        field: &'static str,
        /// Maximum allowed length or count.
        max: usize,
    },
    /// Signing or signature verification failed.
    #[error("push notification signature error: {0}")]
    SignFailed(String),
    /// Push notification timestamp is outside the accepted freshness window.
    #[error("push notification timestamp outside freshness window")]
    StaleTimestamp,
    /// Delivering the push notification failed; a later attempt may succeed.
    #[error("push notification delivery failed: {0}")]
    DeliveryFailed(String),
    /// The recipient got the notification but cannot accept it yet.
    #[error("push notification deferred by the recipient: {reason}")]
    Deferred {
        /// Reason given in the recipient's receipt.
        reason: String,
        /// Shortest useful wait before the next attempt, when known.
        retry_after_secs: Option<u64>,
    },
    /// The target or the local encoder refused the notification permanently.
    #[error("push notification rejected: {0}")]
    Rejected(String),
}

impl PushConfigError {
    /// Return `true` when a later delivery attempt may succeed.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::DeliveryFailed(_) | Self::Deferred { .. })
    }

    fn from_dm(err: &DmError) -> Self {
        if dm_error_is_permanent(err) {
            Self::Rejected(err.to_string())
        } else {
            Self::DeliveryFailed(err.to_string())
        }
    }
}

/// `true` when sending the same DM again cannot succeed.
pub(crate) fn dm_error_is_permanent(err: &DmError) -> bool {
    // The recipient's next advert can raise this cap.
    if matches!(
        err,
        DmError::PayloadTooLarge {
            limit: crate::dm::DmPayloadLimit::PeerAdvertMissing,
            ..
        }
    ) {
        return false;
    }
    matches!(
        err,
        DmError::RecipientRejected { .. }
            | DmError::PayloadTooLarge { .. }
            | DmError::EnvelopeConstruction(_)
    )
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
    // NAT64 (RFC 6052) and IPv4-translated (RFC 2765) prefixes.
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
fn validate_push_field_lengths(cfg: &PushNotificationConfig) -> Result<(), PushConfigError> {
    // A signed `x0x://agent/` card link (anything after the prefix that is not a
    // bare 64-hex agent id) may be up to the card-link limit; every other URL
    // keeps the 4096-byte cap (webhooks are capped again at 2048 below).
    let url_max = match cfg.url.trim().strip_prefix("x0x://agent/") {
        Some(suffix) if parse_agent_id_hex(suffix).is_none() => MAX_PUSH_CARD_LINK_BYTES,
        _ => MAX_PUSH_URL_BYTES,
    };
    if cfg.url.len() > url_max {
        return Err(PushConfigError::FieldTooLong {
            field: "url",
            max: url_max,
        });
    }
    if cfg
        .token
        .as_deref()
        .is_some_and(|t| t.len() > MAX_PUSH_TOKEN_BYTES)
    {
        return Err(PushConfigError::FieldTooLong {
            field: "token",
            max: MAX_PUSH_TOKEN_BYTES,
        });
    }
    if let Some(auth) = &cfg.authentication {
        if auth.schemes.len() > MAX_PUSH_AUTH_SCHEMES {
            return Err(PushConfigError::FieldTooLong {
                field: "authentication.schemes",
                max: MAX_PUSH_AUTH_SCHEMES,
            });
        }
        if auth
            .schemes
            .iter()
            .any(|scheme| scheme.len() > MAX_PUSH_AUTH_SCHEME_BYTES)
        {
            return Err(PushConfigError::FieldTooLong {
                field: "authentication.schemes[]",
                max: MAX_PUSH_AUTH_SCHEME_BYTES,
            });
        }
        if auth
            .credentials
            .as_deref()
            .is_some_and(|c| c.len() > MAX_PUSH_CREDENTIALS_BYTES)
        {
            return Err(PushConfigError::FieldTooLong {
                field: "authentication.credentials",
                max: MAX_PUSH_CREDENTIALS_BYTES,
            });
        }
    }
    Ok(())
}

pub fn validate_push_config(
    owner: &AgentId,
    cfg: &PushNotificationConfig,
    policy: &PushPolicy,
) -> Result<ValidatedPushConfig, PushConfigError> {
    validate_push_field_lengths(cfg)?;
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
    } else if !policy.allow_webhook_targets {
        return Err(PushConfigError::WebhooksDisabled);
    } else {
        if trimmed.len() > MAX_PUSH_WEBHOOK_URL_BYTES {
            return Err(PushConfigError::FieldTooLong {
                field: "url",
                max: MAX_PUSH_WEBHOOK_URL_BYTES,
            });
        }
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
    verify_signer(
        &payload.sender_agent_id,
        &payload.sender_public_key,
        &payload.signature,
        expected_sender,
        |signer, public_key| {
            push_signable_bytes(
                &PushNotification {
                    task_id: &payload.task_id,
                    epoch: payload.epoch,
                    seq: payload.seq,
                    event: &payload.event,
                },
                payload.timestamp,
                payload.token.as_deref(),
                &signer.0,
                public_key,
            )
        },
    )
}

fn verify_signer(
    agent_id_hex: &str,
    public_key_hex: &str,
    signature_hex: &str,
    expected: Option<&AgentId>,
    signable: impl FnOnce(&AgentId, &[u8]) -> Result<Vec<u8>, PushConfigError>,
) -> Result<AgentId, PushConfigError> {
    let pk_bytes = hex::decode(public_key_hex)
        .map_err(|e| PushConfigError::SignFailed(format!("bad public key hex: {e}")))?;
    let pubkey = MlDsaPublicKey::from_bytes(&pk_bytes)
        .map_err(|e| PushConfigError::SignFailed(format!("bad public key: {e:?}")))?;
    let derived_id = AgentId::from_public_key(&pubkey);
    let claimed_id = parse_agent_id_hex(agent_id_hex)
        .ok_or_else(|| PushConfigError::SignFailed("bad agent id hex".to_string()))?;
    if derived_id != claimed_id {
        return Err(PushConfigError::SignFailed(
            "agent id does not match SHA-256 of the public key".to_string(),
        ));
    }
    if expected.is_some_and(|expected| derived_id != *expected) {
        return Err(PushConfigError::SignFailed(
            "signer does not match expected peer".to_string(),
        ));
    }
    let sig_bytes = hex::decode(signature_hex)
        .map_err(|e| PushConfigError::SignFailed(format!("bad signature hex: {e}")))?;
    let sig = MlDsaSignature::from_bytes(&sig_bytes)
        .map_err(|e| PushConfigError::SignFailed(format!("bad signature: {e:?}")))?;
    verify_with_ml_dsa(&pubkey, &signable(&derived_id, &pk_bytes)?, &sig).map_err(|e| {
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

/// Why a verified push was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PushRefusal {
    /// The timestamp is outside the freshness window: the clocks disagree, or
    /// delivery was slow.
    StaleTimestamp,
    /// A push with a higher epoch was seen for this task, as after a server
    /// restart that moved its clock back.
    LowerEpoch { retry_after_secs: u64 },
    /// The replay guard has no room for a new sender.
    GuardFull,
    /// Local state is unavailable.
    Unavailable,
}

impl PushRefusal {
    fn reason(self) -> &'static str {
        match self {
            Self::StaleTimestamp => "stale-timestamp",
            Self::LowerEpoch { .. } => "lower-epoch",
            Self::GuardFull => "guard-full",
            Self::Unavailable => "unavailable",
        }
    }

    fn retry_after_secs(self) -> Option<u64> {
        match self {
            Self::LowerEpoch { retry_after_secs } => Some(retry_after_secs),
            _ => None,
        }
    }
}

/// What a receiver did with one verified push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PushAdmission {
    /// Kept and handed to local consumers.
    Accepted,
    /// This push, or a later one of the same epoch, was accepted before.
    Duplicate,
    /// Not kept; the sender should try again.
    Refused(PushRefusal),
}

/// Seconds until every payload already seen for a task, the newest signed at
/// `latest_timestamp`, is refused by the freshness check. `None` once that
/// holds.
fn replay_window_remaining(latest_timestamp: u64, now_unix_secs: u64) -> Option<u64> {
    // Twice the skew window: a payload may be signed up to one window ahead of
    // the receiver's clock and stays fresh for one window after that.
    let expires_at = latest_timestamp.saturating_add(2 * DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS + 1);
    expires_at
        .checked_sub(now_unix_secs)
        .filter(|left| *left > 0)
}

struct PushReplayEntry {
    position: (u64, u64),
    latest_timestamp: u64,
}

impl PushReplayEntry {
    fn is_expired(&self, now_unix_secs: u64) -> bool {
        replay_window_remaining(self.latest_timestamp, now_unix_secs).is_none()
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
/// `(sender, task_id)` until the entry expires.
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
    /// Returns the result of `hand_off`, or why it was not called.
    pub(crate) fn check_and_record(
        &self,
        sender: AgentId,
        payload: &SignedPushPayload,
        now_unix_secs: u64,
        hand_off: impl FnOnce() -> PushAdmission,
    ) -> PushAdmission {
        let Ok(mut senders) = self.senders.lock() else {
            return PushAdmission::Refused(PushRefusal::Unavailable);
        };
        let position = (payload.epoch, payload.seq);
        let known = senders
            .get_mut(&sender)
            .and_then(|tasks| tasks.get_mut(&payload.task_id));
        if let Some((entry, retry_after_secs)) = known.and_then(|entry| {
            let left = replay_window_remaining(entry.latest_timestamp, now_unix_secs)?;
            Some((entry, left))
        }) {
            // Must not extend the entry, or a server whose epoch went back
            // would keep itself refused by retrying.
            if payload.epoch < entry.position.0 {
                return PushAdmission::Refused(PushRefusal::LowerEpoch { retry_after_secs });
            }
            // A refused duplicate does extend it, or its later timestamp would
            // outlive the entry and be accepted once more.
            entry.latest_timestamp = entry.latest_timestamp.max(payload.timestamp);
            if position <= entry.position {
                return PushAdmission::Duplicate;
            }
            let admission = hand_off();
            if admission == PushAdmission::Accepted {
                entry.position = position;
            }
            return admission;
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
            return PushAdmission::Refused(PushRefusal::GuardFull);
        }
        let admission = hand_off();
        if admission != PushAdmission::Accepted {
            return admission;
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
        admission
    }
}

struct RetainedPush<T> {
    id: u64,
    position: (u64, u64),
    timestamp: u64,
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
/// The sender's retry ends once the push is accepted, so a push that no local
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
    /// Ids increase with each call. Refuses a push when one at the same or a
    /// later `(epoch, seq)` is already held for this task. A lower epoch is
    /// allowed again once the held push has left the replay window.
    pub(crate) fn retain(
        &self,
        sender: AgentId,
        payload: &SignedPushPayload,
        now_unix_secs: u64,
        bytes: usize,
        build: impl FnOnce(u64) -> T,
    ) -> Result<T, PushAdmission> {
        let Ok(mut map) = self.0.lock() else {
            return Err(PushAdmission::Refused(PushRefusal::Unavailable));
        };
        let position = (payload.epoch, payload.seq);
        if let Some(held) = map
            .senders
            .get(&sender)
            .and_then(|tasks| tasks.get(&payload.task_id))
        {
            if payload.epoch < held.position.0 {
                if let Some(retry_after_secs) =
                    replay_window_remaining(held.timestamp, now_unix_secs)
                {
                    return Err(PushAdmission::Refused(PushRefusal::LowerEpoch {
                        retry_after_secs,
                    }));
                }
            } else if position <= held.position {
                return Err(PushAdmission::Duplicate);
            }
        }
        map.last_id += 1;
        let id = map.last_id;
        let value = build(id);
        map.senders.entry(sender).or_default().insert(
            payload.task_id.clone(),
            RetainedPush {
                id,
                position,
                timestamp: payload.timestamp,
                bytes,
                value: value.clone(),
            },
        );
        map.enforce_bounds(id);
        Ok(value)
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

/// Verify a push from `sender`, retain it, and pass it to `publish`.
///
/// Every push that is not accepted is logged.
///
/// # Errors
///
/// Returns an error when `corr_id` or the `task_id` is longer than
/// [`MAX_PEER_ID_BYTES`], or the signature does not verify for `sender`. Such a
/// push gets no receipt.
#[allow(clippy::too_many_arguments)]
pub(crate) fn admit_push<T: Clone>(
    guard: &PushReplayGuard,
    retained: &RetainedPushes<T>,
    sender: AgentId,
    corr_id: &str,
    payload: &SignedPushPayload,
    bytes: usize,
    build: impl FnOnce(u64) -> T,
    publish: impl FnOnce(T),
) -> Result<PushAdmission, PushConfigError> {
    // The replay guard bounds its entries by count, not by size, and a receipt
    // echoes both ids.
    if corr_id.len().max(payload.task_id.len()) > MAX_PEER_ID_BYTES {
        tracing::warn!(
            sender = %hex::encode(sender.0),
            corr_id_len = corr_id.len(),
            task_id_len = payload.task_id.len(),
            "dropping A2A push with an oversized id"
        );
        return Err(PushConfigError::Rejected(format!(
            "corrId and task id are limited to {MAX_PEER_ID_BYTES} bytes"
        )));
    }
    let now = current_unix_secs();
    let admission = match verify_push_payload_fresh(
        payload,
        Some(&sender),
        now,
        DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS,
    ) {
        Ok(_) => guard.check_and_record(sender, payload, now, || {
            match retained.retain(sender, payload, now, bytes, build) {
                Ok(value) => {
                    publish(value);
                    PushAdmission::Accepted
                }
                Err(admission) => admission,
            }
        }),
        Err(PushConfigError::StaleTimestamp) => PushAdmission::Refused(PushRefusal::StaleTimestamp),
        Err(err) => {
            tracing::warn!(sender = %hex::encode(sender.0), %err, "dropping A2A push that failed verification");
            return Err(err);
        }
    };
    let (task_id, epoch, seq) = (&payload.task_id, payload.epoch, payload.seq);
    match admission {
        PushAdmission::Accepted => {}
        PushAdmission::Duplicate => {
            tracing::debug!(%task_id, epoch, seq, "dropping A2A push that was already accepted");
        }
        PushAdmission::Refused(refusal) => {
            tracing::warn!(
                sender = %hex::encode(sender.0),
                %task_id,
                epoch,
                seq,
                reason = refusal.reason(),
                signed_at = payload.timestamp,
                received_at = now,
                "refusing A2A push"
            );
        }
    }
    Ok(admission)
}

/// Signed answer to one DM push, carried by [`KIND_PUSH_RECEIPT`].
///
/// The transport ACK shows only that the push arrived. This shows whether the
/// receiver kept it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedPushReceipt {
    /// Correlation id of the push envelope this answers.
    pub corr_id: String,
    /// Task identifier of the push.
    pub task_id: String,
    /// Epoch of the push.
    pub epoch: u64,
    /// Sequence number of the push.
    pub seq: u64,
    /// `true` when this push, or a later one of the same epoch, was kept.
    pub accepted: bool,
    /// Why the push was not kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `true` when a later attempt may be accepted.
    #[serde(default)]
    pub retryable: bool,
    /// Shortest useful wait before the next attempt, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    /// Hex-encoded `AgentId` of the receiver.
    pub receiver_agent_id: String,
    /// Hex-encoded ML-DSA-65 public key of the receiver.
    pub receiver_public_key: String,
    /// Hex-encoded detached ML-DSA-65 signature over the fields above.
    pub signature: String,
}

impl SignedPushReceipt {
    fn signable_bytes(&self, receiver: &AgentId, public_key: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256 + public_key.len());
        buf.extend_from_slice(A2A_PUSH_RECEIPT_SIGNATURE_DOMAIN);
        push_len_prefixed(&mut buf, self.corr_id.as_bytes());
        push_len_prefixed(&mut buf, self.task_id.as_bytes());
        buf.extend_from_slice(&self.epoch.to_le_bytes());
        buf.extend_from_slice(&self.seq.to_le_bytes());
        buf.push(u8::from(self.accepted));
        buf.push(u8::from(self.reason.is_some()));
        push_len_prefixed(&mut buf, self.reason.as_deref().unwrap_or("").as_bytes());
        buf.push(u8::from(self.retryable));
        buf.push(u8::from(self.retry_after_secs.is_some()));
        buf.extend_from_slice(&self.retry_after_secs.unwrap_or(0).to_le_bytes());
        push_len_prefixed(&mut buf, &receiver.0);
        push_len_prefixed(&mut buf, public_key);
        buf
    }

    pub(crate) fn sign(
        keypair: &AgentKeypair,
        corr_id: String,
        payload: &SignedPushPayload,
        admission: PushAdmission,
    ) -> Result<Self, PushConfigError> {
        let refusal = match admission {
            PushAdmission::Accepted | PushAdmission::Duplicate => None,
            PushAdmission::Refused(refusal) => Some(refusal),
        };
        let receiver = keypair.agent_id();
        let public_key = keypair.public_key().as_bytes();
        let mut receipt = Self {
            corr_id,
            task_id: payload.task_id.clone(),
            epoch: payload.epoch,
            seq: payload.seq,
            accepted: refusal.is_none(),
            reason: refusal.map(|r| r.reason().to_string()),
            retryable: refusal.is_some(),
            retry_after_secs: refusal.and_then(PushRefusal::retry_after_secs),
            receiver_agent_id: hex::encode(receiver.0),
            receiver_public_key: hex::encode(public_key),
            signature: String::new(),
        };
        let signature = sign_with_ml_dsa(
            keypair.secret_key(),
            &receipt.signable_bytes(&receiver, public_key),
        )
        .map_err(|e| PushConfigError::SignFailed(format!("ml-dsa sign: {e:?}")))?;
        receipt.signature = hex::encode(signature.as_bytes());
        Ok(receipt)
    }

    /// Verify that `receiver` signed this receipt.
    ///
    /// # Errors
    ///
    /// Returns [`PushConfigError::SignFailed`] when it did not.
    pub fn verify(&self, receiver: &AgentId) -> Result<(), PushConfigError> {
        verify_signer(
            &self.receiver_agent_id,
            &self.receiver_public_key,
            &self.signature,
            Some(receiver),
            |signer, public_key| Ok(self.signable_bytes(signer, public_key)),
        )
        .map(|_| ())
    }

    pub(crate) fn into_result(self) -> Result<(), PushConfigError> {
        if self.accepted {
            return Ok(());
        }
        let reason: String = self
            .reason
            .unwrap_or_default()
            .chars()
            .take(MAX_RECEIPT_REASON_CHARS)
            .flat_map(char::escape_default)
            .collect();
        Err(if self.retryable {
            PushConfigError::Deferred {
                reason,
                retry_after_secs: self.retry_after_secs,
            }
        } else {
            PushConfigError::Rejected(reason)
        })
    }
}

/// Tell `peer` what became of its push. A failure is logged.
pub(crate) async fn send_push_receipt(
    agent: &Agent,
    send_config: DmSendConfig,
    peer: AgentId,
    corr_id: String,
    payload: &SignedPushPayload,
    admission: PushAdmission,
) {
    let encoded = SignedPushReceipt::sign(
        agent.identity().agent_keypair(),
        corr_id.clone(),
        payload,
        admission,
    )
    .and_then(|receipt| {
        BindingEnvelope::new(KIND_PUSH_RECEIPT, corr_id, &receipt)
            .and_then(|envelope| encode_envelope(&envelope))
            .map_err(|e| PushConfigError::Rejected(e.to_string()))
    });
    let result = match encoded {
        Ok(bytes) => agent
            .send_direct_with_config(&peer, bytes, send_config)
            .await
            .map_err(|e| PushConfigError::from_dm(&e)),
        Err(err) => Err(err),
    };
    if let Err(err) = result {
        tracing::warn!(peer = %hex::encode(peer.0), %err, ?admission, "failed to send A2A push receipt");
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
/// permanent ones. For a DM target, `Ok` means the transport ACK; it does not
/// wait for the [`SignedPushReceipt`].
pub async fn deliver_push_notification(
    agent: &Agent,
    send_config: &DmSendConfig,
    webhook_client: &WebhookClient,
    config: &ValidatedPushConfig,
    notification: &PushNotification<'_>,
) -> Result<(), PushConfigError> {
    let corr_id = new_push_corr_id(notification.seq);
    deliver_push(
        agent,
        send_config,
        || Ok(webhook_client.clone()),
        config,
        notification,
        corr_id,
    )
    .await
}

fn is_ssrf_permission_denied(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                return true;
            }
        }
        cur = e.source();
    }
    false
}

fn classify_webhook_send_error(err: reqwest::Error) -> PushConfigError {
    if is_ssrf_permission_denied(&err) {
        PushConfigError::Rejected(err.to_string())
    } else {
        PushConfigError::DeliveryFailed(err.to_string())
    }
}

pub(crate) fn new_push_corr_id(seq: u64) -> String {
    format!("push-{}-{seq}", Uuid::new_v4())
}

/// `webhook_client` is called only for a webhook target.
pub(crate) async fn deliver_push(
    agent: &Agent,
    send_config: &DmSendConfig,
    webhook_client: impl FnOnce() -> Result<WebhookClient, PushConfigError>,
    config: &ValidatedPushConfig,
    notification: &PushNotification<'_>,
    corr_id: String,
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
            let mut req = webhook_client()?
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
                .map_err(classify_webhook_send_error)?;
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
    fn webhook_targets_are_disabled_by_default() {
        let owner = test_kp().agent_id();
        let default_policy = PushPolicy::default();
        assert!(!default_policy.allow_webhook_targets);
        for url in ["https://example.com/a2a-hook", "http://127.0.0.1:9999/hook"] {
            assert_eq!(
                validate_push_config(&owner, &cfg(url), &default_policy).unwrap_err(),
                PushConfigError::WebhooksDisabled,
                "must refuse webhook target {url} under default policy"
            );
        }
        let hex_url = format!("x0x://agent/{}", hex::encode(owner.0));
        assert!(validate_push_config(&owner, &cfg(&hex_url), &default_policy).is_ok());
    }

    #[test]
    fn ssrf_rejects_loopback_private_link_local_and_special_ips() {
        let owner = test_kp().agent_id();
        let default_policy = PushPolicy {
            allow_webhook_targets: true,
            ..PushPolicy::default()
        };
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
            "https://[::ffff:0:127.0.0.1]/hook",
            "https://[::ffff:0:169.254.169.254]/hook",
            "https://[64:ff9b::10.0.0.1]/hook",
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
        let webhook_policy = PushPolicy {
            allow_webhook_targets: true,
            ..PushPolicy::default()
        };
        assert!(matches!(
            validate_push_config(
                &owner,
                &cfg("https://example.com/a2a-hook"),
                &webhook_policy
            )
            .expect("public https allowed")
            .target,
            PushTarget::Webhook(_)
        ));

        let loopback_policy = PushPolicy {
            allow_webhook_targets: true,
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
    fn push_config_enforces_field_length_caps() {
        let owner = test_kp().agent_id();
        let policy = PushPolicy {
            allow_webhook_targets: true,
            ..PushPolicy::default()
        };
        let agent_url = format!("x0x://agent/{}", hex::encode(owner.0));

        // Oversized overall URL (not an `x0x://agent/` card link)
        let long_agent_url = format!("x0x://topic/{}", "a".repeat(MAX_PUSH_URL_BYTES));
        assert_eq!(
            validate_push_config(&owner, &cfg(&long_agent_url), &policy).unwrap_err(),
            PushConfigError::FieldTooLong {
                field: "url",
                max: MAX_PUSH_URL_BYTES,
            }
        );

        // A signed card link longer than 4096 bytes is allowed, up to the card-link limit.
        let owner_kp = test_kp();
        let owner = owner_kp.agent_id();
        let mut card = AgentCard::new("Owner".to_string(), &owner, &hex::encode([9u8; 32]));
        card.sign(&owner_kp).expect("sign card");
        let card_link = card.to_link();
        assert!(card_link.len() > MAX_PUSH_URL_BYTES);
        assert!(validate_push_config(&owner, &cfg(&card_link), &policy).is_ok());
        let too_long_card_link = format!(
            "x0x://agent/{}",
            "A".repeat(MAX_PUSH_CARD_LINK_BYTES - "x0x://agent/".len() + 1)
        );
        assert_eq!(
            validate_push_config(&owner, &cfg(&too_long_card_link), &policy).unwrap_err(),
            PushConfigError::FieldTooLong {
                field: "url",
                max: MAX_PUSH_CARD_LINK_BYTES,
            }
        );

        // Oversized webhook URL
        let long_webhook_url = format!(
            "https://example.com/{}",
            "a".repeat(MAX_PUSH_WEBHOOK_URL_BYTES)
        );
        assert_eq!(
            validate_push_config(&owner, &cfg(&long_webhook_url), &policy).unwrap_err(),
            PushConfigError::FieldTooLong {
                field: "url",
                max: MAX_PUSH_WEBHOOK_URL_BYTES,
            }
        );

        // Oversized token
        let mut c = cfg(&agent_url);
        c.token = Some("t".repeat(MAX_PUSH_TOKEN_BYTES + 1));
        assert_eq!(
            validate_push_config(&owner, &c, &policy).unwrap_err(),
            PushConfigError::FieldTooLong {
                field: "token",
                max: MAX_PUSH_TOKEN_BYTES,
            }
        );

        // Oversized credentials
        let mut c = cfg(&agent_url);
        c.authentication = Some(PushAuthenticationInfo {
            schemes: vec!["Bearer".to_string()],
            credentials: Some("c".repeat(MAX_PUSH_CREDENTIALS_BYTES + 1)),
        });
        assert_eq!(
            validate_push_config(&owner, &c, &policy).unwrap_err(),
            PushConfigError::FieldTooLong {
                field: "authentication.credentials",
                max: MAX_PUSH_CREDENTIALS_BYTES,
            }
        );

        // Too many schemes
        let mut c = cfg(&agent_url);
        c.authentication = Some(PushAuthenticationInfo {
            schemes: (0..=MAX_PUSH_AUTH_SCHEMES)
                .map(|i| format!("s{i}"))
                .collect(),
            credentials: None,
        });
        assert_eq!(
            validate_push_config(&owner, &c, &policy).unwrap_err(),
            PushConfigError::FieldTooLong {
                field: "authentication.schemes",
                max: MAX_PUSH_AUTH_SCHEMES,
            }
        );

        // Oversized single scheme
        let mut c = cfg(&agent_url);
        c.authentication = Some(PushAuthenticationInfo {
            schemes: vec!["s".repeat(MAX_PUSH_AUTH_SCHEME_BYTES + 1)],
            credentials: None,
        });
        assert_eq!(
            validate_push_config(&owner, &c, &policy).unwrap_err(),
            PushConfigError::FieldTooLong {
                field: "authentication.schemes[]",
                max: MAX_PUSH_AUTH_SCHEME_BYTES,
            }
        );
    }

    #[tokio::test]
    async fn ssrf_permission_denied_maps_to_permanent_rejected() {
        let policy = PushPolicy {
            allow_webhook_targets: true,
            allow_insecure_loopback: false,
            delivery_timeout: Duration::from_secs(5),
            ..PushPolicy::default()
        };
        let client = WebhookClient::new(&policy).expect("client");
        // localhost resolves to loopback, which SsrfCheckedResolver rejects with PermissionDenied.
        let req_err = client
            .0
            .post("https://localhost:443/hook")
            .send()
            .await
            .expect_err("SSRF resolver must reject loopback resolution");
        let push_err = classify_webhook_send_error(req_err);
        assert!(
            matches!(push_err, PushConfigError::Rejected(_)),
            "expected permanent Rejected, got {push_err:?}"
        );
        assert!(
            !push_err.is_retryable(),
            "SSRF PermissionDenied must not be retried for 24h"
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

    fn admit(
        guard: &PushReplayGuard,
        sender: AgentId,
        push: &SignedPushPayload,
        now: u64,
        hand_off_accepts: bool,
    ) -> bool {
        let handed_off = if hand_off_accepts {
            PushAdmission::Accepted
        } else {
            PushAdmission::Refused(PushRefusal::Unavailable)
        };
        guard.check_and_record(sender, push, now, || handed_off) == PushAdmission::Accepted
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
            admit(&guard, sender, &unsigned(task, epoch, seq, now), now, true)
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
        assert!(admit(&guard, sender, &unsigned("t", 1, 0, t0), t0, true));
        let resent = unsigned("t", 1, 0, t0 + skew);
        assert!(!admit(&guard, sender, &resent, t0 + skew, true));

        let last_fresh = t0 + 2 * skew;
        for i in 1..MAX_PUSH_REPLAY_ENTRIES_PER_SENDER {
            let filler = unsigned(&format!("f{i}"), 1, 0, last_fresh);
            assert!(admit(&guard, sender, &filler, last_fresh, true));
        }
        assert!(!admit(&guard, sender, &resent, last_fresh, true));

        let expired_at = t0 + 3 * skew + 1;
        let newcomer = unsigned("new", 1, 0, expired_at);
        assert!(admit(&guard, sender, &newcomer, expired_at, true));
        let senders = guard.senders.lock().expect("lock");
        assert!(!senders[&sender].contains_key("t"), "expired entry pruned");
        assert!(senders[&sender].contains_key("f1"), "live entry kept");
    }

    #[test]
    fn lower_epoch_is_accepted_once_the_replay_window_has_passed() {
        let sender = AgentId([1; 32]);
        let t0 = 1_700_000_000;
        let window = 2 * DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS;
        let guard = PushReplayGuard::new();
        let store = RetainedPushes::new();
        let offer = |epoch, seq, now| {
            let push = unsigned("t", epoch, seq, now);
            guard.check_and_record(sender, &push, now, || {
                match store.retain(sender, &push, now, 10, |_| (epoch, seq)) {
                    Ok(_) => PushAdmission::Accepted,
                    Err(admission) => admission,
                }
            })
        };
        let lower_epoch =
            |retry_after_secs| PushAdmission::Refused(PushRefusal::LowerEpoch { retry_after_secs });
        assert_eq!(offer(9, 4, t0), PushAdmission::Accepted);
        assert_eq!(offer(3, 0, t0 + 10), lower_epoch(window - 9));
        assert_eq!(
            offer(3, 0, t0 + window),
            lower_epoch(1),
            "a refused retry must not extend the entry"
        );
        assert_eq!(offer(3, 0, t0 + window + 1), PushAdmission::Accepted);
        assert_eq!(offer(3, 1, t0 + window + 2), PushAdmission::Accepted);
        assert_eq!(offer(3, 1, t0 + window + 3), PushAdmission::Duplicate);
        assert_eq!(store.snapshot().pop().map(|(_, v)| v), Some((3, 1)));

        let later = t0 + 10 * window;
        assert_eq!(
            offer(3, 1, later),
            PushAdmission::Duplicate,
            "a held push is not delivered twice after its guard entry expired"
        );
    }

    #[test]
    fn receipt_signature_covers_the_verdict_and_the_receiver() {
        let kp = test_kp();
        let push = unsigned("t", 7, 3, 0);
        let refused = PushAdmission::Refused(PushRefusal::LowerEpoch {
            retry_after_secs: 42,
        });
        let receipt = SignedPushReceipt::sign(&kp, "c".to_string(), &push, refused).expect("sign");
        let wire = serde_json::to_vec(&receipt).expect("encode");
        let receipt: SignedPushReceipt = serde_json::from_slice(&wire).expect("decode");
        receipt.verify(&kp.agent_id()).expect("authentic");
        assert!(receipt.verify(&test_kp().agent_id()).is_err());

        for tamper in [
            |r: &mut SignedPushReceipt| r.accepted = true,
            |r: &mut SignedPushReceipt| r.retryable = false,
            |r: &mut SignedPushReceipt| r.retry_after_secs = None,
            |r: &mut SignedPushReceipt| r.reason = None,
            |r: &mut SignedPushReceipt| r.corr_id.push('x'),
            |r: &mut SignedPushReceipt| r.seq += 1,
        ] {
            let mut forged = receipt.clone();
            tamper(&mut forged);
            assert!(forged.verify(&kp.agent_id()).is_err());
        }
        assert_eq!(
            receipt.into_result(),
            Err(PushConfigError::Deferred {
                reason: "lower-epoch".to_string(),
                retry_after_secs: Some(42),
            })
        );
        let duplicate =
            SignedPushReceipt::sign(&kp, "c".to_string(), &push, PushAdmission::Duplicate)
                .expect("sign");
        assert_eq!(duplicate.into_result(), Ok(()));
    }

    #[test]
    fn a_push_with_an_oversized_id_leaves_no_state() {
        let kp = test_kp();
        let guard = PushReplayGuard::new();
        let retained = RetainedPushes::new();
        let offer = |corr_id_len: usize, task_id_len: usize| {
            let task_id = "t".repeat(task_id_len);
            let push = sign_push_payload(&kp, &note(&task_id, 1, 0, &Value::Null), None, {
                current_unix_secs()
            })
            .expect("sign");
            admit_push(
                &guard,
                &retained,
                kp.agent_id(),
                &"c".repeat(corr_id_len),
                &push,
                1,
                |_| (),
                |()| {},
            )
        };
        for (corr_id_len, task_id_len) in [(1, MAX_PEER_ID_BYTES + 1), (MAX_PEER_ID_BYTES + 1, 1)] {
            assert!(matches!(
                offer(corr_id_len, task_id_len),
                Err(PushConfigError::Rejected(_))
            ));
        }
        assert!(guard.senders.lock().expect("lock").is_empty());
        assert!(retained.snapshot().is_empty());
        assert_eq!(
            offer(MAX_PEER_ID_BYTES, MAX_PEER_ID_BYTES),
            Ok(PushAdmission::Accepted)
        );
    }

    #[test]
    fn one_sender_cannot_evict_another_senders_replay_state() {
        let now = 1_700_000_000;
        let guard = PushReplayGuard::new();
        let victim = AgentId([1; 32]);
        let captured = unsigned("victim-task", 1, 0, now - 1);
        assert!(admit(&guard, victim, &captured, now, true));

        let flooder = AgentId([2; 32]);
        for i in 0..(MAX_PUSH_REPLAY_ENTRIES + 10) {
            let push = unsigned(&format!("t{i}"), 1, 0, now);
            assert!(admit(&guard, flooder, &push, now, true));
        }
        assert!(!admit(&guard, victim, &captured, now, true));
        let senders = guard.senders.lock().expect("lock");
        assert_eq!(senders[&flooder].len(), MAX_PUSH_REPLAY_ENTRIES_PER_SENDER);
    }

    #[test]
    fn full_replay_guard_refuses_new_senders_instead_of_evicting_others() {
        let now = 1_700_000_000;
        let guard = PushReplayGuard::new();
        let accept = |sender: u8, push: &SignedPushPayload, now| {
            admit(&guard, AgentId([sender; 32]), push, now, true)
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
            assert!(!admit(&guard, sender, &push, now, false));
            assert!(admit(&guard, sender, &push, now, true));
            assert!(!admit(&guard, sender, &push, now, true));
        }
    }

    #[test]
    fn retained_pushes_keep_the_latest_per_task_within_bounds() {
        let store = RetainedPushes::new();
        let retain = |sender: u8, task: &str, seq, bytes| {
            let push = unsigned(task, 1, seq, 0);
            store.retain(AgentId([sender; 32]), &push, 0, bytes, |_| {
                (sender, task.to_string(), seq)
            })
        };
        assert!(retain(1, "quiet", 0, 10).is_ok());
        assert!(retain(1, "quiet", 2, 10).is_ok());
        assert!(
            retain(1, "quiet", 1, 10).is_err(),
            "older than the held one"
        );

        for i in 0..(MAX_RETAINED_PUSHES + 5) {
            assert!(retain(2, &format!("t{i}"), 0, 10).is_ok());
        }
        let held = store.snapshot();
        assert_eq!(held.len(), MAX_RETAINED_PUSHES);
        assert_eq!(held[0].1, (1, "quiet".to_string(), 2));
        assert_eq!(held[1].1 .1, "t6");
        assert!(held.windows(2).all(|pair| pair[0].0 < pair[1].0));

        assert!(retain(2, "huge", 0, MAX_RETAINED_PUSH_BYTES - 10).is_ok());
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
            let policy = PushPolicy {
                allow_webhook_targets: true,
                ..PushPolicy::default()
            };
            validate_push_config(&owner, &cfg, &policy).map(|_| ())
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
            allow_webhook_targets: true,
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
