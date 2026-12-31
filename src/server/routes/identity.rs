//! Identity route handlers (`category: "identity"`) for the x0x daemon:
//! `/agent`, `/introduction`, `/announce`, `/agent/card`,
//! `/.well-known/agent-card.json`, `/agent/card/import`, `/agent/sign`,
//! `/agent/verify`, `/agent/user-id`.
//!
//! Extracted verbatim from `server/mod.rs` (#125 / WS1.4 routes-1).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate as x0x;

use super::super::state::AppState;
use super::super::{api_error, bad_request, parse_optional_json};
use super::named_groups::has_withdrawn_same_stable_group_record;
use super::status::ApiResponse;

/// POST /agent/sign request body — a caller payload to sign with the
/// agent's ML-DSA-65 secret key under a mandatory external domain.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct AgentSignRequest {
    /// Required domain-separation string naming the caller's application
    /// protocol (e.g. `"x0x-symphony-handoff-v1"`). The daemon signs the
    /// length-prefixed external DST `[0xF0] | magic | len(context) | context |
    /// payload` (see [`crate::api::agent_signing`]), which is provably disjoint
    /// from every internal x0x signing input. Must match `[a-z0-9._-]{1,64}`
    /// and must not name an internal signing domain (issue #133).
    context: String,
    /// Base64-encoded bytes to sign. The signature is computed over the DST
    /// assembled from `context` and these bytes; callers should canonicalize
    /// structured payloads.
    payload_b64: String,
}

/// POST /agent/verify request body — a detached ML-DSA-65 signature to
/// verify against caller-supplied public key material.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct AgentVerifyRequest {
    /// Base64-encoded bytes the signature was computed over. Same caveat
    /// as `/agent/sign`: the bytes are taken verbatim, so the caller must
    /// reproduce the exact canonical serialization that was signed.
    payload_b64: String,
    /// Base64-encoded detached ML-DSA-65 signature (3309 bytes decoded).
    signature_b64: String,
    /// Base64-encoded ML-DSA-65 public key (1952 bytes decoded).
    public_key_b64: String,
    /// Required domain-separation string; verification is performed over
    /// the same external DST as `/agent/sign`
    /// (`[0xF0] | magic | len(context) | context | payload`, issue #133), so a
    /// signature produced by `/agent/sign` round-trips through `/agent/verify`.
    context: String,
    /// Optional signing-scheme identifier. When the field is present —
    /// including as JSON null — it must be exactly
    /// `x0x.agent-sign.v2.ml-dsa-65`; anything else is rejected with 400
    /// so a future scheme migration is explicit rather than silent.
    /// Deserialized via `deserialize_present` because a plain
    /// `Option<String>` folds present-but-null into `None` and would
    /// silently accept `"algorithm": null`.
    #[serde(default, deserialize_with = "deserialize_present")]
    algorithm: Option<serde_json::Value>,
}

/// The `warning` field of a `POST /identity/revoke` answer that revoked this
/// daemon's own machine (#1108).
const OWN_MACHINE_REVOKED_WARNING: &str = "This machine is now revoked for good. Other peers refuse it and every agent on it. x0xd does not stop itself: it keeps running and peers refuse it. To use this computer on the network again, stop x0xd, delete machine.key and start x0xd to get a new machine identity.";

/// Serializes own-machine revocations in this process (#1108).
static OWN_MACHINE_REVOKE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// POST /announce request body.
#[derive(Debug, Default, Deserialize)]
pub(in crate::server) struct AnnounceIdentityRequest {
    #[serde(default)]
    include_user_identity: bool,
    #[serde(default)]
    human_consent: bool,
    /// #1107: withdraw the recorded consent to user-identity disclosure
    /// before this (anonymous) announce.
    #[serde(default)]
    withdraw_consent: bool,
}

/// GET /agent
pub(in crate::server) async fn agent_info(
    State(state): State<Arc<AppState>>,
) -> Json<ApiResponse<AgentData>> {
    use base64::Engine as _;
    let profile = state.profile.read().await;
    Json(ApiResponse {
        ok: true,
        data: AgentData {
            agent_id: hex::encode(state.agent.agent_id().as_bytes()),
            machine_id: hex::encode(state.agent.machine_id().as_bytes()),
            user_id: state.agent.user_id().map(|u| hex::encode(u.as_bytes())),
            agent_public_key: hex::encode(
                state
                    .agent
                    .identity()
                    .agent_keypair()
                    .public_key()
                    .as_bytes(),
            ),
            kem_public_key_b64: BASE64.encode(&state.agent_kem_keypair.public_bytes),
            human_name: profile.human_name.clone(),
            display_name: profile.display_name.clone(),
            machine_name: profile.machine_name.clone(),
            user_identity_consented: state.agent.user_identity_consented(),
        },
    })
}

/// Query parameters for GET /introduction.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct IntroductionQuery {
    /// Connecting peer's agent ID (hex). Determines trust-gated response.
    #[serde(default)]
    peer: Option<String>,
}

/// GET /introduction — serve this agent's introduction card, trust-gated.
///
/// Pass `?peer=<hex agent_id>` to receive a card filtered by the peer's
/// trust level. Without `?peer`, the response is the public (Unknown) view.
///
/// - **Blocked**: 403 Forbidden
/// - **Unknown**: display name, identity words, public services only
/// - **Known**: above + machine_id, certificate status, broader services
/// - **Trusted**: everything — all services, full details
pub(in crate::server) async fn introduction(
    State(state): State<Arc<AppState>>,
    axum::extract::Query(query): axum::extract::Query<IntroductionQuery>,
) -> axum::response::Response {
    use axum::response::IntoResponse;

    // Resolve the peer's trust level.
    let peer_trust = if let Some(ref peer_hex) = query.peer {
        let Ok(peer_bytes) = hex::decode(peer_hex) else {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({"error": "invalid peer agent_id hex"})),
            )
                .into_response();
        };
        if peer_bytes.len() != 32 {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({"error": "peer agent_id must be 32 bytes"})),
            )
                .into_response();
        }
        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(&peer_bytes);
        let peer_id = x0x::identity::AgentId(id_bytes);
        state.contacts.read().await.trust_level(&peer_id)
    } else {
        x0x::contacts::TrustLevel::Unknown
    };

    // Blocked peers get nothing.
    if peer_trust == x0x::contacts::TrustLevel::Blocked {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({"error": "blocked"})),
        )
            .into_response();
    }

    let identity = state.agent.identity();

    // Full service catalogue — filtered below by peer trust.
    let all_services = vec![
        x0x::identity::ServiceEntry {
            name: "presence".to_string(),
            description: "Online/offline presence visibility".to_string(),
            min_trust: "unknown".to_string(),
        },
        x0x::identity::ServiceEntry {
            name: "direct-message".to_string(),
            description: "Send and receive direct encrypted messages".to_string(),
            min_trust: "known".to_string(),
        },
        x0x::identity::ServiceEntry {
            name: "mls-group".to_string(),
            description: "Join MLS encrypted group conversations".to_string(),
            min_trust: "known".to_string(),
        },
        x0x::identity::ServiceEntry {
            name: "file-transfer".to_string(),
            description: "Send and receive files".to_string(),
            min_trust: "trusted".to_string(),
        },
        x0x::identity::ServiceEntry {
            name: "payment".to_string(),
            description: "Payment address exchange".to_string(),
            min_trust: "trusted".to_string(),
        },
    ];

    // Filter services: only return those where peer trust >= min_trust.
    let peer_rank = peer_trust.rank();
    let visible_services: Vec<_> = all_services
        .into_iter()
        .filter(|s| {
            s.min_trust
                .parse::<x0x::contacts::TrustLevel>()
                .map(|t| peer_rank >= t.rank())
                .unwrap_or(false)
        })
        .collect();

    let card =
        match x0x::identity::IntroductionCard::from_identity(identity, None, visible_services) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("failed to build introduction card: {e}");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    axum::Json(serde_json::json!({
                        "error": "failed to build introduction card",
                        "detail": format!("{e}"),
                    })),
                )
                    .into_response();
            }
        };

    // Build response — Unknown gets a minimal card, Known/Trusted get progressively more.
    let data = match peer_trust {
        x0x::contacts::TrustLevel::Unknown => IntroductionCardData {
            agent_id: hex::encode(card.agent_id.as_bytes()),
            machine_id: None,
            user_id: None,
            certificate: None,
            display_name: card.display_name,
            identity_words: card.identity_words,
            services: card
                .services
                .iter()
                .map(|s| ServiceEntryData {
                    name: s.name.clone(),
                    description: s.description.clone(),
                    min_trust: s.min_trust.clone(),
                })
                .collect(),
            signature: None,
        },
        x0x::contacts::TrustLevel::Known => IntroductionCardData {
            agent_id: hex::encode(card.agent_id.as_bytes()),
            machine_id: Some(hex::encode(card.machine_id.as_bytes())),
            user_id: card.user_id.map(|u| hex::encode(u.as_bytes())),
            certificate: card.certificate.as_ref().map(|_| "(present)".to_string()),
            display_name: card.display_name,
            identity_words: card.identity_words,
            services: card
                .services
                .iter()
                .map(|s| ServiceEntryData {
                    name: s.name.clone(),
                    description: s.description.clone(),
                    min_trust: s.min_trust.clone(),
                })
                .collect(),
            signature: Some(hex::encode(&card.signature[..8])),
        },
        // Trusted — full card.
        _ => IntroductionCardData {
            agent_id: hex::encode(card.agent_id.as_bytes()),
            machine_id: Some(hex::encode(card.machine_id.as_bytes())),
            user_id: card.user_id.map(|u| hex::encode(u.as_bytes())),
            certificate: card.certificate.as_ref().map(|_| "(present)".to_string()),
            display_name: card.display_name,
            identity_words: card.identity_words,
            services: card
                .services
                .iter()
                .map(|s| ServiceEntryData {
                    name: s.name.clone(),
                    description: s.description.clone(),
                    min_trust: s.min_trust.clone(),
                })
                .collect(),
            signature: Some(hex::encode(&card.signature[..8])),
        },
    };

    axum::Json(ApiResponse { ok: true, data }).into_response()
}

/// POST /announce — accepts optional JSON body (empty body defaults to no user identity).
pub(in crate::server) async fn announce_identity(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let req: AnnounceIdentityRequest = match parse_optional_json(&headers, &body) {
        Ok(r) => r,
        Err(resp) => return resp.into_response(),
    };
    // Issue #446: binding the HUMAN user identity into the public
    // announce is an owner act — the binding propagates through the
    // network and cannot be retracted by expiring the token that
    // minted it. A session bearer may still announce the agent alone
    // (`include_user_identity` unset/false).
    if req.include_user_identity && !actor.is_durable_owner() {
        return api_error(
            StatusCode::FORBIDDEN,
            "announcing the human user identity requires the durable API token (owner act)",
        )
        .into_response();
    }
    // #1107: withdrawing the consent is the owner's decision, like giving
    // it. The durable record and the in-memory flag are cleared before the
    // anonymous announce, so a failed publish cannot leave consent on.
    if req.withdraw_consent {
        if req.include_user_identity {
            return bad_request(
                "withdraw_consent cannot be combined with include_user_identity: true",
            )
            .into_response();
        }
        if !actor.is_durable_owner() {
            return api_error(
                StatusCode::FORBIDDEN,
                "withdrawing the user-identity consent requires the durable API token (owner act)",
            )
            .into_response();
        }
        if let Err(e) = state.agent.withdraw_user_identity_consent().await {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("could not remove the user-identity consent record: {e}"),
            )
            .into_response();
        }
    }
    match state
        .agent
        .announce_identity(req.include_user_identity, req.human_consent)
        .await
    {
        Ok(()) => {
            let mut body = serde_json::json!({
                "ok": true,
                "include_user_identity": req.include_user_identity,
            });
            if req.withdraw_consent {
                body["consent_withdrawn"] = serde_json::Value::Bool(true);
            }
            (StatusCode::OK, Json(body)).into_response()
        }
        // The withdrawal is already done when the announce fails; say so.
        Err(e) if req.withdraw_consent => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": format!("{e}"),
                "consent_withdrawn": true,
            })),
        )
            .into_response(),
        Err(e) => bad_request(format!("{e}")).into_response(),
    }
}

/// Request body for POST /agent/card/import.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct ImportCardRequest {
    /// Card link (`x0x://agent/...`) or raw base64.
    card: String,
    /// Trust level to assign (default: "known").
    #[serde(default = "default_import_trust")]
    trust_level: String,
}

fn default_import_trust() -> String {
    "known".to_string()
}

/// Request body for GET /agent/card query params.
#[derive(Debug, Default, Deserialize)]
pub(in crate::server) struct CardQuery {
    /// Display name to include in the card. DEPRECATED (ADR-0036): the
    /// daemon-persisted profile (`PUT /profile`) takes precedence; this
    /// parameter is only a fallback for installs that never stored one.
    #[serde(default)]
    pub(in crate::server) display_name: Option<String>,
    /// Whether to include group invites.
    #[serde(default)]
    pub(in crate::server) include_groups: Option<bool>,
    /// Include loopback/private interface addresses for local testnet cards.
    ///
    /// The default remains false so copy-pasteable cards do not leak
    /// unroutable RFC1918/loopback addresses to remote recipients.
    #[serde(default)]
    pub(in crate::server) include_local_addresses: bool,
    /// Whether to include plain (non-group) KV store topics in the card
    /// (default: false; group-store topics are never included).
    #[serde(default)]
    pub(in crate::server) include_stores: bool,
    /// Omit dial addresses from the card (default: false).
    #[serde(default)]
    pub(in crate::server) no_addresses: bool,
    /// Encode the shareable link in compact binary v3 format (default: false).
    #[serde(default)]
    pub(in crate::server) compact: bool,
}

/// Assemble observed and interface hints while keeping shared cards public-only.
fn card_addresses(
    local_addr: std::net::SocketAddr,
    external_addrs: &[std::net::SocketAddr],
    interface_addrs: impl IntoIterator<Item = std::net::SocketAddr>,
    include_local: bool,
) -> Vec<String> {
    // ant-quic >= 0.27.50 honors an explicit interface bind exactly (its PR
    // #274), so a daemon bound to a specific IP is unreachable on every
    // other interface address — loopback is just the common case. Interface
    // hints are guesses at best: before that fix they were accidentally
    // true (the socket bound wildcard), on any other interface they are
    // lies. Advertising them anyway makes dialers burn the local probe
    // ladder on dead addresses before the one live bound address (x0x ranks
    // same-LAN IPv4 first and excludes loopback from the fast probes), which
    // pushed same-host /agents/connect past a 20 s client budget (#638).
    // Observed addresses stay untouched: they are empirical reports, and a
    // specifically bound listener cannot earn a report on another interface.
    let specifically_bound = x0x::is_specific_interface_bind(local_addr);
    let mut addresses: Vec<String> = external_addrs
        .iter()
        .filter(|addr| include_local || x0x::is_publicly_advertisable(**addr))
        .map(ToString::to_string)
        .collect();
    for addr in interface_addrs {
        if specifically_bound && addr.ip() != local_addr.ip() {
            continue;
        }
        if !include_local && !x0x::is_publicly_advertisable(addr) {
            continue;
        }
        let text = addr.to_string();
        if !addresses.contains(&text) {
            addresses.push(text);
        }
    }
    // An explicitly bound loopback listener is usable in local testnets even
    // when no peer has reported an external address and interface discovery
    // deliberately excludes loopback. Never add this hint to shared cards.
    if include_local
        && local_addr.port() != 0
        && !local_addr.ip().is_unspecified()
        && !local_addr.ip().is_multicast()
        && !addresses.contains(&local_addr.to_string())
    {
        addresses.push(local_addr.to_string());
    }
    if include_local {
        prioritize_local_card_addresses(&mut addresses);
    }
    addresses
}

#[cfg(test)]
mod card_address_tests {
    use super::card_addresses;

    #[test]
    fn local_bind_requires_opt_in_and_a_usable_destination() {
        for bind in ["127.0.0.1:5483", "[::1]:5483", "192.168.1.2:5483"] {
            assert!(card_addresses(bind.parse().unwrap(), &[], [], false).is_empty());
        }
        for bind in [
            "0.0.0.0:5483",
            "[::]:5483",
            "127.0.0.1:0",
            "[::1]:0",
            "224.0.0.1:5483",
            "[ff02::1]:5483",
        ] {
            assert!(card_addresses(bind.parse().unwrap(), &[], [], true).is_empty());
        }
    }

    #[test]
    fn existing_hints_keep_scope_order_and_duplicate_suppression() {
        let local = "127.0.0.1:5483".parse().unwrap();
        let external = ["8.8.8.8:5483".parse().unwrap(), local];
        let interfaces = [
            "192.168.1.2:5483".parse().unwrap(),
            "8.8.8.8:5483".parse().unwrap(),
        ];
        assert_eq!(
            card_addresses(local, &external, interfaces, false),
            vec!["8.8.8.8:5483"]
        );
        // #638: with an explicit loopback bind the interface hints are
        // unreachable by construction and are suppressed; observed
        // addresses keep their scope order.
        assert_eq!(
            card_addresses(local, &external, interfaces, true),
            vec!["127.0.0.1:5483", "8.8.8.8:5483"]
        );
    }

    /// #638 regression: ant-quic 0.27.50 honors an explicit P2P bind, so a
    /// loopback-bound daemon's card must not advertise the host's other
    /// interface addresses (LAN, CGNAT/utun) — they are undialable, and the
    /// connect ladder ranks them ahead of the one live loopback address.
    #[test]
    fn explicit_loopback_bind_suppresses_undialable_interface_hints() {
        let local = "127.0.0.1:5483".parse().unwrap();
        let interfaces = [
            "192.168.1.89:5483".parse().unwrap(),
            "100.112.232.91:5483".parse().unwrap(),
        ];
        assert_eq!(
            card_addresses(local, &[], interfaces, true),
            vec!["127.0.0.1:5483"]
        );
        // A wildcard listener really is reachable on every interface, so
        // those hints stay advertised.
        let wildcard = "0.0.0.0:5483".parse().unwrap();
        assert_eq!(
            card_addresses(wildcard, &[], interfaces, true),
            vec!["192.168.1.89:5483", "100.112.232.91:5483"]
        );
        // A port-0 pseudo-address is not a usable listener; hint filtering
        // keys off a real bind, matching the loopback-hint branch below.
        let port_zero = "127.0.0.1:0".parse().unwrap();
        assert_eq!(
            card_addresses(port_zero, &[], interfaces, true),
            vec!["192.168.1.89:5483", "100.112.232.91:5483"]
        );
    }

    /// #638 generalisation: ANY specifically bound listener — not just
    /// loopback — filters interface hints down to the bound address. A
    /// daemon bound to one LAN IP must not advertise the host's other
    /// interfaces (utun/CGNAT), which ant-quic 0.27.50 will never reach it
    /// on.
    #[test]
    fn explicit_lan_bind_keeps_only_the_bound_interface_hint() {
        let bound = "192.168.1.89:5483".parse().unwrap();
        let interfaces = [
            "192.168.1.89:5483".parse().unwrap(),
            "100.112.232.91:5483".parse().unwrap(),
        ];
        assert_eq!(
            card_addresses(bound, &[], interfaces, true),
            vec!["192.168.1.89:5483"]
        );
    }

    #[test]
    fn explicit_loopback_bind_is_available_without_discovery() {
        for bind in ["127.0.0.1:5483", "[::1]:5483"] {
            let local = bind.parse().unwrap();
            assert_eq!(card_addresses(local, &[], [], true), vec![bind]);
        }
    }
}

fn prioritize_local_card_addresses(addresses: &mut [String]) {
    addresses.sort_by_key(|addr| {
        addr.parse::<std::net::SocketAddr>()
            .map(x0x::is_publicly_advertisable)
            .unwrap_or(true)
    });
}

/// #469 A1b: v4 mint population — the SAME base-state fields plus the v4
/// additions (public-meta snapshot, roster projection, explicit signed
/// creator, intended joiner) and NO legacy fat roster. Signing and the
/// size/secret bookkeeping happen in `mint_signed_invite`
/// (named_groups.rs) — the single mint authority; this only assembles.
pub(in crate::server) fn populate_invite_base_state_v4(
    invite: &mut x0x::groups::invite::SignedInvite,
    info: &x0x::groups::GroupInfo,
    intended_joiner: Option<x0x::identity::AgentId>,
) {
    invite.stable_group_id = Some(info.stable_group_id().to_string());
    invite.group_created_at = Some(info.created_at);
    invite.group_description = Some(info.description.clone());
    invite.policy = Some(info.policy.clone());
    invite.genesis_creation_nonce = info.genesis.as_ref().map(|g| g.creation_nonce.clone());
    invite.base_state_revision = Some(info.state_revision);
    invite.base_state_hash = Some(info.state_hash.clone());
    // #458 r3: the base hash commits to the Home metadata digest — carry
    // the metadata so the joiner's stub can actually recompute it.
    invite.base_home = info.home.clone();
    // #469 A1: the v4 roster carrier is the PROJECTION — exactly what
    // `roster_root_of_projection` hashes (role, state, TreeKEM key-package
    // hash, certificate digest). No certificate BYTES, no KEM/TreeKEM
    // material: the base-consistency recompute works from the projection
    // alone (D2 makes digest-only members hash identically on the joiner),
    // and the size budget holds at a roster cap instead of the 3rd member
    // (issue #188/#205). The legacy fat `base_members_v2` is never set on
    // v4 invites — the E1 view constructor refuses it.
    // #1023: the digest-only projection — the invite link is DM-budgeted
    // and is not a certificate carrier; the bytes travel with the
    // retained-commit chain instead.
    // #646 r3 (blocker 2): this helper ALWAYS carries the projection
    // inline (v4) — past the cap, `sign_v4` refuses `base_roster` as
    // oversize exactly as before #646, so a caller like
    // `mint_reseat_invite` never signs or stores an invite its redeem
    // side (`check_reseat_invite`, which requires the inline roster)
    // cannot use. The ordinary mint path opts into the v6
    // content-addressed carrier through
    // [`populate_invite_base_state`].
    let projection = x0x::groups::state_commit::roster_projection_digest_only(&info.members_v2);
    invite.base_roster = Some(projection);
    invite.base_roster_root = None;
    invite.base_members_v2 = None;
    // #469 D1: exact public-meta snapshot — the precise input of
    // `compute_public_meta_hash`, so the joiner recomputes the base state
    // hash bit-for-bit even for non-default tags/avatar/banner.
    invite.public_meta = Some(info.public_meta());
    // #469 D1: explicit signed creator — genesis creator when known (the
    // genesis record is the stable identity), else the local creator field.
    invite.creator = Some(
        info.genesis
            .as_ref()
            .map(|g| g.creator_agent_id.clone())
            .unwrap_or_else(|| hex::encode(info.creator.as_bytes())),
    );
    // #469 A4: addressed invites carry the intended joiner.
    invite.intended_joiner = intended_joiner.map(|agent| hex::encode(agent.as_bytes()));
    invite.base_prev_state_hash = info.prev_state_hash.clone();
    invite.secure_plane = Some(info.secure_plane);
    invite.base_secret_epoch = Some(info.secret_epoch);
    invite.base_security_binding = info.security_binding.clone();
}

/// #646 (D13): the v6-capable mint population for the ORDINARY invite
/// path (`assemble_signed_v4_invite`). A projection past the inline cap
/// no longer rides the link: the invite becomes v6 and carries the
/// projection's CONTENT ADDRESS (its roster root); the joiner fetches the
/// projection from the inviter and admits it only when it re-derives this
/// signed root. At or under the cap the invite stays v4, byte-identical
/// to pre-#646 links. The re-seat path keeps
/// [`populate_invite_base_state_v4`]: its redeem side needs the inline
/// roster (r3 blocker 2).
pub(in crate::server) fn populate_invite_base_state(
    invite: &mut x0x::groups::invite::SignedInvite,
    info: &x0x::groups::GroupInfo,
    intended_joiner: Option<x0x::identity::AgentId>,
) {
    populate_invite_base_state_v4(invite, info, intended_joiner);
    let over_cap = invite
        .base_roster
        .as_ref()
        .is_some_and(|roster| roster.len() > x0x::groups::invite::MAX_INVITE_ROSTER_ENTRIES);
    if over_cap {
        let projection = invite.base_roster.take().unwrap_or_default();
        invite.version = x0x::groups::invite::INVITE_VERSION_V6;
        invite.base_roster_root = Some(x0x::groups::state_commit::roster_root_of_projection(
            &projection,
        ));
    }
}

/// GET /agent/card — generate a shareable identity card.
///
/// r3 (Fable 1): owner-axis groups (Home metadata or an OwnerCertified
/// admission axis) mint/reuse a countersigned invite link ONLY under a
/// DURABLE-owner actor — the countersigned link is a device-admission
/// credential, exactly like `POST /groups/:id/invite` (its #446 durable
/// fence). A session bearer (or a rider, or a direct handler call with
/// no actor context) gets the group OMITTED with a recorded reason.
// #1166 S5 ceiling: the card-invite mint filter reuses the authority
// predicate in a background loop (skip-and-count, not refuse) — it is
// not a route admission gate, so it is not a group_access core.
pub(in crate::server) async fn get_agent_card(
    State(state): State<Arc<AppState>>,
    actor: Option<axum::extract::Extension<crate::server::rider_auth::ActorContext>>,
    axum::extract::Query(query): axum::extract::Query<CardQuery>,
) -> impl IntoResponse {
    let agent_id = state.agent.agent_id();
    let mut card = build_base_card(
        &state,
        query.display_name,
        query.include_local_addresses,
        query.no_addresses,
    )
    .await;

    // Optionally include group invite links (#469 E3 transaction):
    // reuse-or-mint under the group's membership lock, durably persisted
    // before the link is returned; a group that cannot be served is
    // OMITTED with a diagnostic — never fails the whole card.
    if query.include_groups.unwrap_or(false) {
        // r3 (Fable 1): owner-axis mint/reuse authority. The card surface
        // is reachable by browser SESSION bearers; the countersigned
        // owner-axis link is a device-admission credential and demands
        // the same durable-owner proof as the explicit mint route.
        let durable_owner = actor.as_ref().is_some_and(|a| a.is_durable_owner());
        // Phase 1 (read-only): pick candidate groups and REUSE links that
        // need no mutation.
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        let mut mint_candidates: Vec<String> = Vec::new();
        {
            let groups = state.named_groups.read().await;
            for (map_key, info) in groups.iter() {
                if info.withdrawn
                    || has_withdrawn_same_stable_group_record(
                        &groups,
                        &info.mls_group_id,
                        Some(info.stable_group_id()),
                    )
                {
                    continue;
                }
                let inviter_hex = hex::encode(agent_id.as_bytes());
                // Only active admins may mint; others are skipped silently.
                // #1166 S5 ceiling: the card filter is a background
                // skip-and-count, not route admission — allow at the call.
                #[allow(clippy::disallowed_methods)]
                if crate::server::routes::named_groups::require_admin_or_above(info, &inviter_hex)
                    .is_err()
                {
                    state
                        .groups_diagnostics
                        .record_invite_refusal(map_key, "card_invite_omitted_non_admin");
                    continue;
                }
                // r3 (Fable 1): owner-axis fence keyed on the SAME policy
                // axis as `home_mutation_requires_durable` — Home metadata
                // OR an OwnerCertified admission. Without a durable owner
                // the group is omitted entirely (no mint, no REUSE — an
                // already-recorded Card link is equally a device-admission
                // credential).
                let owner_axis = info.home.is_some()
                    || info.policy.admission.owner_certified_user_id().is_some();
                if owner_axis && !durable_owner {
                    state.groups_diagnostics.record_invite_refusal(
                        map_key,
                        "card_invite_omitted_owner_axis_no_durable_owner",
                    );
                    continue;
                }
                if let Some(reusable) = info.reusable_card_invite(now_secs) {
                    if let Some(link) = reusable.signed_link.clone() {
                        card.groups.push(x0x::groups::card::CardGroup {
                            name: info.name.clone(),
                            invite_link: link,
                        });
                        continue;
                    }
                }
                mint_candidates.push(map_key.clone());
            }
        }
        // Phase 2 (mutating): mint each candidate through the single v4
        // authority under its membership lock, then persist durably before
        // the link is returned.
        for map_key in mint_candidates {
            let membership_lock =
                crate::server::routes::named_groups::group_membership_lock(&state, &map_key).await;
            let _guard = membership_lock.lock().await;
            let inviter_hex = hex::encode(agent_id.as_bytes());
            // r1 (Codex 9): re-check admin authority UNDER the
            // membership lock — the phase-1 preselection ran under a
            // read lock and a demotion could have landed in between
            // (TOCTOU).
            {
                let groups = state.named_groups.read().await;
                let Some(info) = groups.get(&map_key) else {
                    continue;
                };
                // #1166 S5 ceiling: same authority predicate, same
                // background-mint ruling as phase 1.
                #[allow(clippy::disallowed_methods)]
                if crate::server::routes::named_groups::require_admin_or_above(info, &inviter_hex)
                    .is_err()
                {
                    state
                        .groups_diagnostics
                        .record_invite_refusal(&map_key, "card_invite_omitted_non_admin");
                    continue;
                }
            }
            // r5 (Codex 4): re-run the REUSE check inside the serialized
            // section too — phase 1's scan ran unlocked, so two
            // concurrent card GETs can both miss reuse and each mint.
            // The second getter under the lock must serve the link the
            // first one minted, not a second issuance record.
            {
                let groups = state.named_groups.read().await;
                if let Some(reused) = groups
                    .get(&map_key)
                    .and_then(|info| info.reusable_card_invite(now_secs))
                    .and_then(|record| record.signed_link.clone())
                {
                    let name = groups
                        .get(&map_key)
                        .map(|info| info.name.clone())
                        .unwrap_or_default();
                    card.groups.push(x0x::groups::card::CardGroup {
                        name,
                        invite_link: reused,
                    });
                    continue;
                }
            }
            // r4 (addendum item 6): the card mint runs through the SAME
            // single actor-aware mint transaction as the explicit route
            // — owner-axis durable fence, live cap, signed v4 assembly,
            // secret recording and the durable persist are one unit
            // (with the Card origin so the link is reusable).
            match crate::server::routes::named_groups::mint_invite_transaction(
                &state,
                &map_key,
                x0x::groups::invite::DEFAULT_EXPIRY_SECS,
                None,
                x0x::groups::InviteOrigin::Card,
                durable_owner,
            )
            .await
            {
                Ok((_invite, link)) => {
                    let name = {
                        let groups = state.named_groups.read().await;
                        groups
                            .get(&map_key)
                            .map(|info| info.name.clone())
                            .unwrap_or_default()
                    };
                    card.groups.push(x0x::groups::card::CardGroup {
                        name,
                        invite_link: link,
                    });
                }
                Err(refusal) => {
                    let reason = match refusal {
                        crate::server::routes::named_groups::MintInviteRefusal::CapReached {
                            ..
                        } => "card_invite_omitted_cap_reached",
                        crate::server::routes::named_groups::MintInviteRefusal::OwnerAxisNoDurableOwner => {
                            "card_invite_omitted_owner_axis_no_durable_owner"
                        }
                        crate::server::routes::named_groups::MintInviteRefusal::OwnerKeyUnavailable => {
                            "card_invite_omitted_owner_axis"
                        }
                        crate::server::routes::named_groups::MintInviteRefusal::NotDurable => {
                            "card_invite_omitted_not_durable"
                        }
                        crate::server::routes::named_groups::MintInviteRefusal::LeaflessSeatNotRemoved {
                            ..
                        } => "card_invite_omitted_leafless_seat_not_removed",
                        crate::server::routes::named_groups::MintInviteRefusal::TooLarge { .. }
                        | crate::server::routes::named_groups::MintInviteRefusal::TooLargeBytes {
                            ..
                        }
                        | crate::server::routes::named_groups::MintInviteRefusal::Signing(_) => {
                            "card_invite_omitted_mint_failed"
                        }
                    };
                    tracing::warn!(
                        group_id = %map_key,
                        "card invite mint refused; omitting group from card: {refusal:?}"
                    );
                    state
                        .groups_diagnostics
                        .record_invite_refusal(&map_key, reason);
                }
            }
        }
    }

    let link =
        match finish_signed_card(&state, &mut card, query.include_stores, query.compact).await {
            Ok(link) => link,
            Err(e) => {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to sign agent card: {e}"),
                )
                .into_response();
            }
        };

    Json(serde_json::json!({
        "ok": true,
        "card": card,
        "link": link,
    }))
    .into_response()
}

/// Build the base identity card every card surface shares: identity ids,
/// display name (the stored profile wins, ADR-0036), DM capabilities (ADR
/// 0030 §3: the card carries the same protocol version the mesh advert
/// claims) and public-only reachability hints. Group invites and stores
/// are each caller's own concern.
pub(in crate::server) async fn build_base_card(
    state: &Arc<AppState>,
    display_name_fallback: Option<String>,
    include_local_addresses: bool,
    no_addresses: bool,
) -> x0x::groups::card::AgentCard {
    let agent_id = state.agent.agent_id();
    let machine_id = hex::encode(state.agent.machine_id().as_bytes());
    let profile = state.profile.read().await;
    let display_name = profile
        .display_name
        .clone()
        .or(display_name_fallback)
        .unwrap_or_default();

    let mut card = x0x::groups::card::AgentCard::new(display_name, &agent_id, &machine_id);
    card.owner_name = profile.human_name.clone();
    drop(profile);
    card.dm_capabilities = Some(
        state
            .agent
            .current_dm_capabilities()
            .with_kem_public_key(state.agent_kem_keypair.public_bytes.clone()),
    );

    card.user_id = state.agent.user_id().map(|u| hex::encode(u.as_bytes()));

    // Observed addresses and interface hints remain public-only by default,
    // and can be omitted entirely with `no_addresses=true`.
    if !no_addresses {
        if let Some(network) = state.agent.network() {
            if let Some(ns) = network.node_status().await {
                card.addresses = card_addresses(
                    ns.local_addr,
                    &ns.external_addrs,
                    x0x::collect_local_interface_addrs(ns.local_addr.port()),
                    include_local_addresses,
                );
            }
        }
    }
    card
}

#[cfg(test)]
fn fail_card_sign_set(
) -> &'static std::sync::Mutex<std::collections::HashSet<x0x::identity::AgentId>> {
    static SET: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<x0x::identity::AgentId>>,
    > = std::sync::OnceLock::new();
    SET.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

#[cfg(test)]
pub(in crate::server) struct FailCardSignGuard(x0x::identity::AgentId);

#[cfg(test)]
impl Drop for FailCardSignGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = fail_card_sign_set().lock() {
            guard.remove(&self.0);
        }
    }
}

#[cfg(test)]
pub(in crate::server) fn arm_fail_card_sign_for_testing(
    agent_id: x0x::identity::AgentId,
) -> FailCardSignGuard {
    if let Ok(mut guard) = fail_card_sign_set().lock() {
        guard.insert(agent_id);
    }
    FailCardSignGuard(agent_id)
}

/// Optionally attach plain-store topics (group-store topics are never
/// included), sign the card (ADR-0017) so its reachability hints and
/// capability advertisements are tamper-evident in transit, and return the
/// link encoding.
///
/// # Errors
///
/// Returns an error if signing fails; an unsigned card is never returned.
pub(in crate::server) async fn finish_signed_card(
    state: &Arc<AppState>,
    card: &mut x0x::groups::card::AgentCard,
    include_stores: bool,
    compact: bool,
) -> Result<String, x0x::error::IdentityError> {
    if include_stores {
        let stores: Vec<(String, x0x::KvStoreHandle)> = {
            let guard = state.kv_stores.read().await;
            guard
                .iter()
                .map(|(topic, handle)| (topic.clone(), handle.clone()))
                .collect()
        };
        let mut plain_topics = Vec::new();
        for (topic, handle) in stores {
            if topic.starts_with("x0x/group/") || handle.is_group_store().await {
                continue;
            }
            plain_topics.push(topic);
        }
        plain_topics.sort();
        for topic in plain_topics {
            card.stores.push(x0x::groups::card::CardStore {
                name: topic.clone(),
                topic,
            });
        }
    }

    #[cfg(test)]
    if fail_card_sign_set()
        .lock()
        .is_ok_and(|set| set.contains(&state.agent.agent_id()))
    {
        return Err(x0x::error::IdentityError::CertificateVerification(
            "injected card sign failure".to_string(),
        ));
    }

    card.sign(state.agent.identity().agent_keypair())
        .inspect_err(|e| tracing::error!("failed to sign agent card: {e}"))?;

    if compact {
        card.to_link_v3()
            .map_err(x0x::error::IdentityError::Serialization)
    } else {
        Ok(card.to_link())
    }
}

/// GET /.well-known/agent-card.json — A2A-compatible discovery card (ADR-0017).
///
/// Serves the local agent's identity as a Google A2A Agent Card so the agent
/// is discoverable by the A2A ecosystem. The underlying x0x card is signed,
/// and the signature/public key are surfaced as `x0x`-namespaced extensions.
pub(in crate::server) async fn get_a2a_agent_card(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let agent_id = state.agent.agent_id();
    let machine_id = hex::encode(state.agent.machine_id().as_bytes());

    let mut card = x0x::groups::card::AgentCard::new(String::new(), &agent_id, &machine_id);
    // ADR 0030 §3: the card must carry the same protocol version the mesh
    // advert claims. Hardcoding v1 here made an imported card contradict the
    // live advert, and a lower-version card import would then have to be
    // ignored by the capability store.
    card.dm_capabilities = Some(
        state
            .agent
            .current_dm_capabilities()
            .with_kem_public_key(state.agent_kem_keypair.public_bytes.clone()),
    );
    card.user_id = state.agent.user_id().map(|u| hex::encode(u.as_bytes()));

    // Only globally-advertisable addresses belong in a publicly-served card.
    if let Some(network) = state.agent.network() {
        if let Some(ns) = network.node_status().await {
            card.addresses = ns
                .external_addrs
                .iter()
                .filter(|a| x0x::is_publicly_advertisable(**a))
                .map(|a| a.to_string())
                .collect();
        }
    }

    // Issue #2430: the public A2A discovery card omits store topics by default
    // (group-store topics are never included; plain-store topics stay off
    // cards unless explicitly opted in).

    if let Err(e) = card.sign(state.agent.identity().agent_keypair()) {
        tracing::warn!("failed to sign A2A agent card: {e}");
    }

    let certificate_b64 = state.agent.identity().agent_certificate().and_then(|c| {
        use base64::Engine;
        bincode::serialize(c)
            .ok()
            .map(|b| base64::engine::general_purpose::STANDARD.encode(b))
    });

    let ctx = x0x::a2a::A2aContext {
        version: env!("CARGO_PKG_VERSION").to_string(),
        exec_enabled: state.exec_service.enabled(),
        certificate_b64,
        capabilities: x0x::a2a::A2aCapabilities::default(),
    };

    // `Json` sets `content-type: application/json`.
    Json(x0x::a2a::a2a_card_from(&card, &ctx))
}

/// POST /agent/card/import — import an agent card to contacts.
pub(in crate::server) async fn import_agent_card(
    State(state): State<Arc<AppState>>,
    actor: Option<axum::extract::Extension<crate::server::rider_auth::ActorContext>>,
    Json(req): Json<ImportCardRequest>,
) -> impl IntoResponse {
    // Parse card
    let card = match x0x::groups::card::AgentCard::from_link(&req.card) {
        Ok(c) => c,
        Err(e) => {
            return bad_request(format!("invalid card: {e}"));
        }
    };

    // ADR-0017: fail closed on unsigned or tampered cards across all encodings
    // (legacy JSON and compact v3). Every imported card must carry a valid
    // signature whose embedded key hashes to agent_id.
    if card.signature.is_none() {
        return bad_request("agent card is unsigned; only signed cards can be imported");
    }
    if let Err(e) = card.verify_signature() {
        return bad_request(format!("agent card signature invalid: {e}"));
    }

    // Parse trust level — surface the FromStr error rather than silently
    // coercing unknown values to Known. Matches the AddContactRequest path.
    let trust: x0x::contacts::TrustLevel = match req.trust_level.parse() {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    };

    // Parse agent ID
    let agent_id_bytes: [u8; 32] = match hex::decode(&card.agent_id) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        }
        _ => {
            return bad_request("invalid agent_id in card");
        }
    };
    let agent_id = x0x::identity::AgentId(agent_id_bytes);

    // Add to contacts.
    //
    // Import must never change an existing deliberate trust decision. Two
    // rules protect prior intent:
    //   1. Blocked is sticky — a deliberately blocked agent (gossip/DMs
    //      silently dropped) cannot be un-blocked by a card re-import.
    //   2. Floor at existing level — for non-blocked contacts the effective
    //      trust is max(existing, requested), so a re-import (default
    //      "known") never downgrades a Trusted peer.
    // Explicit changes (upgrade, downgrade, un-block) remain available via
    // PATCH /contacts/:id or POST /contacts/trust.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let (effective_trust, change_ignored) = {
        let mut store = state.contacts.write().await;
        let existing = store.get(&agent_id).cloned();

        let (eff, ignored) = match &existing {
            // Blocked is an explicit deny — sticky on import regardless of
            // the requested level.
            Some(c) if c.trust_level == trust => (trust, false),
            Some(c) if c.trust_level == x0x::contacts::TrustLevel::Blocked => {
                (x0x::contacts::TrustLevel::Blocked, true)
            }
            // For non-blocked existing contacts, floor at existing level.
            Some(c) if c.trust_level.rank() >= trust.rank() => (c.trust_level, true),
            _ => (trust, false),
        };

        // The peer chose `display_name`, so it never replaces a label the
        // local user set and is never recorded as one. When the card writes
        // the label, record card provenance so it is distinguished from
        // legacy pre-provenance labels (#2977).
        let local_label = store.local_label(&agent_id).map(str::to_string);
        let label_is_local = local_label.is_some();
        let card_label = if label_is_local {
            None
        } else {
            x0x::contacts::validate_contact_label(&card.display_name)
                .ok()
                .flatten()
        };
        let label_is_card = if label_is_local {
            false
        } else if card_label.is_some() {
            true
        } else {
            existing.as_ref().is_some_and(|c| c.label.is_some()) && store.is_card_label(&agent_id)
        };
        let contact = x0x::contacts::Contact {
            agent_id,
            trust_level: eff,
            label: local_label
                .or(card_label)
                .or_else(|| existing.as_ref().and_then(|c| c.label.clone())),
            // Preserve provenance from any prior add.
            added_at: existing.as_ref().map_or(now, |c| c.added_at),
            last_seen: existing.as_ref().and_then(|c| c.last_seen),
            identity_type: existing
                .as_ref()
                .map_or(x0x::contacts::IdentityType::default(), |c| c.identity_type),
            machines: existing.as_ref().map_or(Vec::new(), |c| c.machines.clone()),
            // Card-derived fields always refresh on re-import.
            dm_capabilities: card.dm_capabilities.clone(),
        };

        store.set_card_time(&agent_id, card.created_at);
        if label_is_local {
            store.add_with_local_label(contact);
        } else if label_is_card {
            store.add_with_card_label(contact);
        } else {
            store.add(contact);
        }
        (eff, ignored)
    };
    super::contacts::sync_contact_relationship(&state, agent_id).await;

    // Also populate the identity discovery cache so connect_to_agent / send_direct
    // can find this agent without waiting for gossip announcements.
    let machine_id_bytes: [u8; 32] = hex::decode(&card.machine_id)
        .ok()
        .and_then(|b| b.try_into().ok())
        .unwrap_or([0u8; 32]);
    let addresses: Vec<std::net::SocketAddr> = card
        .addresses
        .iter()
        .filter_map(|a| a.parse().ok())
        .collect();

    let capability_store = state.agent.capability_store();
    let mut inserted_dm_capability = false;
    if machine_id_bytes != [0u8; 32] {
        if let Some(caps) = card.dm_capabilities.clone() {
            if caps.gossip_inbox && !caps.kem_public_key.is_empty() {
                // ADR 0030 §3: card imports go through `insert_from_card`, so a
                // stale or legacy card cannot lower a live signed advert's
                // protocol version and quarantine strict sends to that peer.
                inserted_dm_capability = capability_store.insert_from_card(
                    agent_id,
                    x0x::identity::MachineId(machine_id_bytes),
                    caps,
                    card.created_at.saturating_mul(1_000),
                );
            }
        }
    }
    tracing::debug!(
        target: "dm.trace",
        stage = "agent_card_import_capability",
        agent_id = %hex::encode(agent_id.as_bytes()),
        machine_id = %hex::encode(machine_id_bytes),
        card_has_capability = card.dm_capabilities.is_some(),
        inserted = inserted_dm_capability,
        capability_store_entries = capability_store.len(),
    );

    if machine_id_bytes != [0u8; 32] || !addresses.is_empty() {
        // ADR 0115: a card the local user imports is a
        // local-user pin, an authority source for this (agent, machine).
        state
            .agent
            .pin_card_binding(x0x::DiscoveredAgent {
                self_name: None,
                agent_id,
                machine_id: x0x::identity::MachineId(machine_id_bytes),
                user_id: None,
                addresses,
                announced_at: now,
                last_seen: now,
                machine_public_key: Vec::new(),
                nat_type: None,
                can_receive_direct: None,
                is_relay: None,
                is_coordinator: None,
                reachable_via: Vec::new(),
                relay_candidates: Vec::new(),
                cert_not_after: None,
                agent_certificate: None,
                agent_public_key: Vec::new(),
                cert_digest: None,
            })
            .await;
        // The pin above is process memory only. Keep the machine with the
        // contact too, as the other contact routes do, so that a restart
        // does not forget which machine this contact was imported with.
        super::contacts::seed_contact_machine(&state, agent_id).await;
    } else {
        state.agent.seed_contact_name(&agent_id).await;
    }

    // ADR-0023 §4: agent cards are Replaceable — latest per agent id,
    // verified above.
    if let Some(history) = state.agent.history() {
        if let Ok(card_json) = serde_json::to_vec(&card) {
            let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap_or(i64::MAX);
            history.record(x0x::history::HistoryRecord {
                msg_id: x0x::history::HistoryRecord::compute_msg_id(None, &card_json),
                scope: x0x::history::Scope::Dm(card.agent_id.clone()),
                author_agent: Some(card.agent_id.clone()),
                author_machine: Some(card.machine_id.clone()),
                author_pubkey: card
                    .agent_public_key
                    .as_ref()
                    .and_then(|pk| hex::decode(pk).ok()),
                sent_at_ms: now_ms,
                seen_at_ms: now_ms,
                direction: x0x::history::Direction::Inbound,
                content_type: "application/json".to_string(),
                payload: card_json,
                signed_artifact: None,
                signature: None,
                sig_context: None,
                provenance: x0x::history::Provenance::VerifiedEnvelope,
                replace_key: Some(format!("agent-card:{}", card.agent_id)),
                thread_root: None,
                thread_parent: None,
                ingress_sender_agent: None,
                logical_request_id: None,
            });
        }
    }

    // ADR 0074 §1 (a deliberately narrower reading): a durable owner may
    // bind a petname from a certified card when the contact is Known or
    // Trusted (see `bind_owner_from_card`). Unknown and Blocked stay
    // unbound. Session and rider imports still add the contact — they
    // never write a binding.
    let durable = actor
        .as_ref()
        .is_some_and(|axum::extract::Extension(a)| a.is_durable_owner());
    let owner_label = if durable {
        super::names::bind_owner_from_card(&state, &card, effective_trust).await
    } else {
        serde_json::Value::Null
    };
    let released_queued_dms = super::contacts::maybe_release_queued_dms(
        &state,
        actor.as_ref(),
        agent_id,
        trust == x0x::contacts::TrustLevel::Trusted
            && effective_trust == x0x::contacts::TrustLevel::Trusted,
    )
    .await;

    let mut body = serde_json::json!({
        "ok": true,
        "agent_id": card.agent_id,
        "display_name": card.display_name,
        "owner_label": owner_label,
        "trust_level": format!("{effective_trust:?}"),
        "trust_change_ignored": change_ignored,
        "groups": card.groups.len(),
        "stores": card.stores.len(),
    });
    if released_queued_dms > 0 {
        body["released_queued_dms"] = serde_json::json!(released_queued_dms);
    }

    (StatusCode::OK, Json(body))
}

/// Maximum payload size accepted by `POST /agent/sign` / `/agent/verify`,
/// in bytes. External signing is for hashes, manifests, and audit records —
/// not blobs. Mirrors [`crate::api::agent_signing::MAX_PAYLOAD_BYTES`] (kept
/// as a local const so the 413 path can format the limit without importing
/// the helper into every handler call site).
const AGENT_SIGN_MAX_PAYLOAD_BYTES: usize = crate::api::agent_signing::MAX_PAYLOAD_BYTES;

/// Stable scheme identifier returned by `POST /agent/sign` and accepted by
/// `/agent/verify`. The `v2` scheme signs the domain-separated external DST
/// (issue #133); the pre-#133 `v1` scheme (optional `domain || 0x00 ||
/// payload` / raw payload) is no longer produced.
const AGENT_SIGN_SCHEME_ID: &str = crate::api::agent_signing::SCHEME_ID;

/// POST /agent/sign — produce a detached ML-DSA-65 signature over a
/// caller-supplied payload using this agent's signing key.
///
/// Rationale. x0xd already signs gossip frames at the transport layer
/// (saorsa-gossip-identity), but transport-layer signatures don't survive
/// a database read. Applications that persist signed records to disk or
/// to distributed storage (audit logs, governance votes, content
/// metadata) need a detached signature that can be verified later from
/// the stored bytes alone, by a verifier that may have never been on the
/// network when the signature was issued. This endpoint provides that
/// primitive without exposing the secret key itself.
///
/// Authentication. Bearer-token authenticated like every other endpoint
/// — only callers with the agent's local API token can sign as the agent.
///
/// Payload. `payload_b64` is base64-decoded to the raw payload, which is
/// taken verbatim (the caller owns the canonical serialization of any
/// structured payload — e.g. `serde_canonical_json`, `postcard`, or an
/// explicit field-order convention). Payloads are capped at 64 KiB:
/// external signing is for hashes, manifests, and audit records, not blobs.
///
/// Domain separation (issue #133, mandatory). The signature is *never*
/// computed over the raw payload. A required `context` string — matching
/// `[a-z0-9._-]{1,64}` and not naming an internal x0x signing domain
/// (see `INTERNAL_CONTEXT_DENYLIST` in `src/api/agent_signing.rs`) — binds
/// the signature to a single application protocol. The canonical signed
/// bytes are the external DST
///
/// ```text
/// [0xF0] | b"x0x.external-agent-sign.v1" | len(context):u32 BE | context | payload
/// ```
///
/// That prologue is provably disjoint from every internal x0x signing
/// input (none begins with `[0xF0] | magic`), so an external signature
/// can never be replayed as a protocol message; the `0xF0` namespace tag
/// and the length-prefixed context make the boundary unambiguous. The
/// `context` is echoed in the response so a verifier knows the
/// canonical-bytes shape without out-of-band information.
///
/// Scheme. Returns the stable identifier `x0x.agent-sign.v2.ml-dsa-65`.
/// The `.v2` pins the API-envelope version; the magic's `.v1` pins the DST
/// byte layout — two independent axes (see `src/api/agent_signing.rs`). A
/// future scheme migration is therefore explicit in the response, not
/// silent.
///
/// Response. Returns the agent_id (hex, 32 bytes), the agent's public
/// key (base64), the signature (base64), the context (echoed), and the
/// scheme identifier. All values are wire-format ready for inclusion in
/// the signed record.
pub(in crate::server) async fn agent_sign(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    Json(req): Json<AgentSignRequest>,
) -> impl IntoResponse {
    // Issue #446: signing mints PERMANENT detached ML-DSA-65 signatures
    // that outlive any token by design — the owner.rs rationale ("a
    // 10-minute session bearer must not mint 90-day credentials")
    // applies verbatim. Riders never reach this handler (ADR-0039
    // deny-by-default); session bearers are fenced here.
    if !actor.is_durable_owner() {
        return api_error(
            StatusCode::FORBIDDEN,
            "agent signing requires the durable API token (detached signatures outlive any session token)",
        );
    }
    let payload = match BASE64.decode(&req.payload_b64) {
        Ok(bytes) => bytes,
        Err(e) => {
            return bad_request(format!("invalid base64 payload: {e}"));
        }
    };

    // ADR-0043 AgentSigningGate (§6): `may_sign = holds_key ∧ custodian ==
    // this machine`. This daemon's agent with NO move log fails open
    // (pre-0043 behavior); once a log exists, quiesced (mid-move /
    // retire-pending source) and quarantined (un-activated target) states
    // refuse to sign — zero live signers during a transfer is derived, not
    // tracked.
    let signing_agent = state.agent.agent_id();
    if !state.agent.signing_gate_allows(&signing_agent).await {
        return api_error(
            StatusCode::CONFLICT,
            "signing refused: this machine is not the agent's custodian (ADR-0043 signing gate — quiesced or quarantined)",
        );
    }

    if payload.is_empty() {
        return bad_request("payload must be non-empty");
    }

    if payload.len() > AGENT_SIGN_MAX_PAYLOAD_BYTES {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "payload exceeds maximum signable size of {} bytes",
                AGENT_SIGN_MAX_PAYLOAD_BYTES
            ),
        );
    }

    // Mandatory external domain separation (issue #133): sign the
    // length-prefixed external DST `[0xF0] | magic | len(context) | context |
    // payload`, which is provably disjoint from every internal x0x signing
    // input (see `src/api/agent_signing.rs`). `context` is required and
    // validated — there is no raw-payload signing path.
    if let Err(e) = crate::api::agent_signing::validate_context(&req.context) {
        return bad_request(e.to_string());
    }
    let canonical = crate::api::agent_signing::assemble_buffer(&req.context, &payload);

    let identity = state.agent.identity();
    let keypair = identity.agent_keypair();

    let signature = match ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(
        keypair.secret_key(),
        &canonical,
    ) {
        Ok(sig) => sig,
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("signing failed: {e:?}"),
            );
        }
    };

    let signature_b64 = BASE64.encode(signature.as_bytes());
    let public_key_b64 = BASE64.encode(keypair.public_key().as_bytes());
    let agent_id_hex = hex::encode(state.agent.agent_id().as_bytes());

    let mut resp = serde_json::json!({
        "ok": true,
        "agent_id": agent_id_hex,
        "public_key_b64": public_key_b64,
        "signature_b64": signature_b64,
        "algorithm": AGENT_SIGN_SCHEME_ID,
    });
    // Echo the context so a verifier knows the canonical-bytes shape
    // without out-of-band context.
    resp["context"] = serde_json::Value::String(req.context);

    (StatusCode::OK, Json(resp))
}

/// POST /agent/verify — verify a detached ML-DSA-65 signature against a
/// caller-supplied public key (issue #106).
///
/// Rationale. The counterpart to `POST /agent/sign`: applications that
/// persist signed records read them back — often on machines that never
/// authored them — and must verify from the stored bytes alone. Without
/// this endpoint every consumer would bundle its own FIPS-204 library and
/// re-derive x0x's canonical external DST framing, which would drift the
/// moment the convention evolves.
///
/// Statelessness. Verification uses only caller-supplied public material:
/// no key access, no identity state. The handler deliberately takes no
/// `State` extractor so this property is enforced at compile time.
///
/// Authentication. Bearer-token authenticated like every other endpoint.
///
/// Semantics. A failed signature check is a *result*, not an error:
/// `200` with `valid: false`. `400` is reserved for malformed input (bad
/// base64, empty payload, wrong key or signature length, an invalid or
/// internal-reserved `context`, or an unknown `algorithm`); `413` for
/// payloads over the 64 KiB cap — mirroring `/agent/sign` exactly.
/// Verification is performed over the *same* external DST as signing,
/// `[0xF0] | magic | len(context):u32 BE | context | payload`, using the
/// caller-supplied `context` (required, validated identically to
/// `/agent/sign`). A signature produced for one context therefore does
/// not verify under any other — and raw-payload verification is no longer
/// a valid input.
pub(in crate::server) async fn agent_verify(
    Json(req): Json<AgentVerifyRequest>,
) -> impl IntoResponse {
    let payload = match BASE64.decode(&req.payload_b64) {
        Ok(bytes) => bytes,
        Err(e) => {
            return bad_request(format!("invalid base64 payload: {e}"));
        }
    };

    if payload.is_empty() {
        return bad_request("payload must be non-empty");
    }

    if payload.len() > AGENT_SIGN_MAX_PAYLOAD_BYTES {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "payload exceeds maximum verifiable size of {} bytes",
                AGENT_SIGN_MAX_PAYLOAD_BYTES
            ),
        );
    }

    // Same canonical-bytes assembly as `agent_sign`: the verifier must
    // reconstruct exactly the bytes the signer committed to.
    if let Err(e) = crate::api::agent_signing::validate_context(&req.context) {
        return bad_request(e.to_string());
    }
    let canonical = crate::api::agent_signing::assemble_buffer(&req.context, &payload);

    // A present `algorithm` must be exactly the supported scheme string;
    // JSON null and non-string values are present-but-wrong, not omitted.
    if let Some(algorithm) = req.algorithm.as_ref() {
        if algorithm.as_str() != Some(AGENT_SIGN_SCHEME_ID) {
            return bad_request(format!(
                "unsupported algorithm: {algorithm} (expected {AGENT_SIGN_SCHEME_ID})"
            ));
        }
    }

    let signature_bytes = match BASE64.decode(&req.signature_b64) {
        Ok(bytes) => bytes,
        Err(e) => {
            return bad_request(format!("invalid base64 signature: {e}"));
        }
    };

    // A wrong-length signature is malformed input, not a failed check —
    // reject it with 400 so a truncated paste never reads as `valid: false`.
    if signature_bytes.len() != ant_quic::crypto::raw_public_keys::pqc::ML_DSA_65_SIGNATURE_SIZE {
        return bad_request(format!(
            "signature must be exactly {} bytes for ML-DSA-65, got {}",
            ant_quic::crypto::raw_public_keys::pqc::ML_DSA_65_SIGNATURE_SIZE,
            signature_bytes.len()
        ));
    }

    let signature = match ant_quic::crypto::raw_public_keys::pqc::MlDsaSignature::from_bytes(
        &signature_bytes,
    ) {
        Ok(sig) => sig,
        Err(e) => {
            return bad_request(format!("invalid signature format: {e:?}"));
        }
    };

    let public_key_bytes = match BASE64.decode(&req.public_key_b64) {
        Ok(bytes) => bytes,
        Err(e) => {
            return bad_request(format!("invalid base64 public key: {e}"));
        }
    };

    // An ML-DSA-65 public key is exactly 1952 bytes; anything else is a
    // wrong-key-type paste and gets 400, never a confusing `valid: false`.
    if public_key_bytes.len() != ant_quic::crypto::raw_public_keys::pqc::ML_DSA_65_PUBLIC_KEY_SIZE {
        return bad_request(format!(
            "public key must be exactly {} bytes for ML-DSA-65, got {}",
            ant_quic::crypto::raw_public_keys::pqc::ML_DSA_65_PUBLIC_KEY_SIZE,
            public_key_bytes.len()
        ));
    }

    let public_key =
        match ant_quic::crypto::raw_public_keys::pqc::MlDsaPublicKey::from_bytes(&public_key_bytes)
        {
            Ok(pk) => pk,
            Err(e) => {
                return bad_request(format!("invalid public key format: {e:?}"));
            }
        };

    let valid = ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(
        &public_key,
        &canonical,
        &signature,
    )
    .is_ok();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "valid": valid,
            "algorithm": AGENT_SIGN_SCHEME_ID,
        })),
    )
}

/// POST /agent/user-id request body (#2416). Every field is optional;
/// an empty body or no body means "create a fresh owner key".
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct CreateUserIdRequest {
    /// 64-hex FIPS 204 seed to import.
    #[serde(default)]
    from_seed: Option<String>,
    /// Owner's human name, stored in the self-profile.
    #[serde(default)]
    human_name: Option<String>,
    /// Publish the user identity in announces (explicit consent). Default false.
    #[serde(default)]
    publish_in_announces: Option<bool>,
    /// Never accepted: rotation stays CLI-only.
    #[serde(default)]
    rotate_owner: Option<bool>,
}

fn user_id_error(
    status: StatusCode,
    code: &str,
    detail: Option<String>,
) -> axum::response::Response {
    let mut body = serde_json::json!({ "ok": false, "error": code });
    if let Some(detail) = detail {
        body["detail"] = serde_json::Value::String(detail);
    }
    (status, Json(body)).into_response()
}

/// Loopback check for POST /agent/user-id (#2416): true for loopback
/// addresses and for IPv4-mapped IPv6 loopback (for example
/// ::ffff:127.0.0.1), which a dual-stack listener reports for a local
/// IPv4 client. Other mapped addresses stay non-local.
fn peer_is_local(ip: std::net::IpAddr) -> bool {
    if x0x::connect::is_loopback(ip) {
        return true;
    }
    match ip {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
        std::net::IpAddr::V4(_) => false,
    }
}

/// Serializes live owner creation within this daemon.
static USER_ID_CREATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// POST /agent/user-id — create (or import from seed) the owner user id and
/// load the user key live (#2416). Owner sync is built only at start-up, so
/// `requires_restart` is true while this process runs without it: until then
/// `/sync/devices` and `/owner/machines` answer `409`.
///
/// Localhost only, durable API token only. Idempotent: an existing owner is
/// returned (200), never overwritten; rotation is never available here.
pub(in crate::server) async fn create_agent_user_id(
    State(state): State<Arc<AppState>>,
    connect_info: Option<axum::extract::ConnectInfo<std::net::SocketAddr>>,
    actor: Option<axum::extract::Extension<crate::server::rider_auth::ActorContext>>,
    body: Bytes,
) -> axum::response::Response {
    // Loopback first, from the accepted peer address only; a missing
    // ConnectInfo fails closed.
    let loopback = connect_info
        .map(|peer| peer_is_local(peer.0.ip()))
        .unwrap_or(false);
    if !loopback {
        return user_id_error(
            StatusCode::FORBIDDEN,
            "localhost_only",
            Some("POST /agent/user-id is only accepted from localhost".to_string()),
        );
    }
    let durable = actor.is_some_and(|axum::extract::Extension(a)| a.is_durable_owner());
    if !durable {
        return user_id_error(
            StatusCode::FORBIDDEN,
            "durable_token_required",
            Some("POST /agent/user-id requires the durable API token".to_string()),
        );
    }

    let req: CreateUserIdRequest = if body.is_empty() {
        CreateUserIdRequest::default()
    } else {
        match serde_json::from_slice::<CreateUserIdRequest>(&body) {
            Ok(r) => r,
            Err(e) => {
                // Classify on serde's message, but never return it: serde
                // echoes the offending value (for example a mistyped
                // numeric from_seed), which must not leak into the body.
                let msg = e.to_string();
                let code = if msg.contains("unknown field") {
                    if msg.contains("unknown field `rotate_owner`") {
                        "rotation_not_supported"
                    } else {
                        "invalid_request"
                    }
                } else if msg.contains("human_name") {
                    "invalid_human_name"
                } else if msg.contains("from_seed")
                    || (msg.contains("invalid type")
                        && String::from_utf8_lossy(&body).contains("from_seed"))
                {
                    "invalid_seed"
                } else {
                    "invalid_request"
                };
                let detail = match code {
                    "rotation_not_supported" => {
                        "rotation is not available through the API; use x0x user-id create --rotate-owner"
                    }
                    "invalid_seed" => "from_seed must be a 64-hex string",
                    "invalid_human_name" => "human_name must be a string",
                    _ => "request body must be a JSON object with optional from_seed, human_name and publish_in_announces",
                };
                return user_id_error(StatusCode::BAD_REQUEST, code, Some(detail.to_string()));
            }
        }
    };
    if req.rotate_owner.is_some() {
        return user_id_error(
            StatusCode::BAD_REQUEST,
            "rotation_not_supported",
            Some(
                "rotation is not available through the API; use x0x user-id create --rotate-owner"
                    .to_string(),
            ),
        );
    }
    if let Some(seed) = &req.from_seed {
        let t = seed.trim();
        if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
            return user_id_error(
                StatusCode::BAD_REQUEST,
                "invalid_seed",
                Some("from_seed must be 64 hex chars encoding 32 bytes".to_string()),
            );
        }
    }
    let human_name = match &req.human_name {
        Some(name) => {
            if let Err(reason) = crate::profile::SelfProfile::validate_name("human_name", name) {
                return user_id_error(StatusCode::BAD_REQUEST, "invalid_human_name", Some(reason));
            }
            Some(name.trim().to_string())
        }
        None => None,
    };
    let publish = req.publish_in_announces.unwrap_or(false);

    let Some(key_path) = state.agent.user_key_storage_path() else {
        return user_id_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "persistence_failed",
            Some("no user key path is resolvable".to_string()),
        );
    };

    let _guard = USER_ID_CREATE_LOCK.lock().await;

    // A certificate-only device is bound to its issuer: creating a
    // different owner here would orphan that binding.
    let live_user = state.agent.identity().user_keypair().is_some();
    let cert_issuer = if live_user {
        None
    } else {
        state
            .agent
            .agent_certificate()
            .and_then(|c| c.user_id().ok())
    };

    // The owner the running daemon is bound to, if any. Passed into
    // ensure_owner_live so a create that the daemon could not bind is
    // refused BEFORE a new key or owner record is written.
    let bound_owner = state.agent.user_id().or(cert_issuer);
    let from_seed = req.from_seed.as_deref().map(str::trim);
    let ensured = match crate::cli::commands::user_id::ensure_owner_live(
        key_path.clone(),
        from_seed,
        bound_owner,
    )
    .await
    {
        Ok(e) => e,
        Err(e) => {
            use crate::cli::commands::user_id::EnsureOwnerError as E;
            return match e {
                E::InvalidSeed(m) => {
                    user_id_error(StatusCode::BAD_REQUEST, "invalid_seed", Some(m))
                }
                E::IdentityMismatch {
                    existing,
                    requested,
                } => user_id_error(
                    StatusCode::CONFLICT,
                    "owner_identity_mismatch",
                    Some(if requested == "a new random owner" {
                        format!(
                            "this install is bound to owner {}; creating a new random owner is refused",
                            crate::cli::commands::user_id::short_id(&existing)
                        )
                    } else {
                        format!(
                            "this install already has owner {}; the seed derives {}",
                            crate::cli::commands::user_id::short_id(&existing),
                            crate::cli::commands::user_id::short_id(&requested)
                        )
                    }),
                ),
                E::StoreCorrupt(m) => {
                    user_id_error(StatusCode::CONFLICT, "owner_store_corrupt", Some(m))
                }
                E::LockBusy(m) => user_id_error(StatusCode::LOCKED, "owner_lock_busy", Some(m)),
                E::Persistence(m) => user_id_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "persistence_failed",
                    Some(m),
                ),
            };
        }
    };
    let owner_id = ensured.keypair.user_id();
    let owner_hex = hex::encode(owner_id.as_bytes());

    if let Some(issuer) = cert_issuer {
        if issuer != owner_id {
            return user_id_error(
                StatusCode::CONFLICT,
                "owner_identity_mismatch",
                Some(
                    "this device holds an agent certificate issued by a different owner"
                        .to_string(),
                ),
            );
        }
    }
    if let Some(current) = state.agent.user_id() {
        if current != owner_id {
            return user_id_error(
                StatusCode::CONFLICT,
                "owner_identity_mismatch",
                Some("the running daemon is bound to a different owner".to_string()),
            );
        }
    }

    // Certificate: keep a valid one for this owner and agent, else issue.
    let cert_path = state.agent.agent_certificate_storage_path();
    let current_cert = state.agent.agent_certificate().cloned();
    let cert_ok = current_cert.as_ref().is_some_and(|c| {
        c.user_id().ok() == Some(owner_id)
            && c.agent_id().ok() == Some(state.agent.agent_id())
            && c.verify().is_ok()
    });
    let certificate = if cert_ok {
        current_cert
    } else {
        match crate::identity::AgentCertificate::issue(
            &ensured.keypair,
            state.agent.identity().agent_keypair(),
        ) {
            Ok(cert) => {
                if let Some(p) = &cert_path {
                    if let Err(e) = crate::storage::save_agent_certificate_to(&cert, p).await {
                        return user_id_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "persistence_failed",
                            Some(format!("failed to write agent certificate: {e}")),
                        );
                    }
                }
                Some(cert)
            }
            Err(e) => {
                return user_id_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "persistence_failed",
                    Some(format!("failed to issue agent certificate: {e}")),
                );
            }
        }
    };
    let Some(certificate) = certificate else {
        return user_id_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "persistence_failed",
            Some("no agent certificate".to_string()),
        );
    };

    // Bind when no owner is live yet, or when the same owner is live but
    // its certificate in use is missing or does not verify (the identity
    // then installs this certificate live). A usable live certificate is
    // left untouched.
    let live_cert_usable = live_user
        && state.agent.agent_certificate().is_some_and(|c| {
            c.user_id().ok() == Some(owner_id)
                && c.agent_id().ok() == Some(state.agent.agent_id())
                && c.verify().is_ok()
        });
    if !live_cert_usable {
        if let Err(e) = state
            .agent
            .bind_owner_live(&ensured.keypair, certificate.clone())
        {
            return match e {
                crate::BindOwnerLiveError::Refused(refusal) => user_id_error(
                    StatusCode::CONFLICT,
                    "owner_identity_mismatch",
                    Some(format!("live owner load refused: {refusal:?}")),
                ),
                crate::BindOwnerLiveError::Storage(err) => user_id_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "persistence_failed",
                    Some(format!("live owner load failed: {err}")),
                ),
            };
        }
    }
    let agent_certificate_issued = state
        .agent
        .agent_certificate()
        .is_some_and(|c| c.user_id().ok() == Some(owner_id));

    // human_name: stored in the self-profile (PUT /profile), applied on
    // creation; an existing owner keeps its stored name unless a name is
    // given and none is stored.
    if let Some(name) = human_name {
        let mut profile = state.profile.write().await;
        if ensured.created || profile.human_name.is_none() {
            // Persist first, then update memory, so a failed write never
            // leaves the in-memory profile ahead of disk.
            let mut next = profile.clone();
            next.human_name = Some(name);
            if let Err(e) = next.save_to(&state.profile_path).await {
                return user_id_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "persistence_failed",
                    Some(format!("failed to persist profile: {e}")),
                );
            }
            *profile = next;
        }
    }
    let stored_human_name = state.profile.read().await.human_name.clone();

    let mut published = state.agent.user_identity_consented();
    if publish && !published {
        match state.agent.announce_identity(true, true).await {
            Ok(()) => published = true,
            Err(e) => tracing::warn!("POST /agent/user-id: consented announce failed: {e}"),
        }
    }

    let status = if ensured.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(serde_json::json!({
            "ok": true,
            "user_id": owner_hex,
            "human_name": stored_human_name,
            "created": ensured.created,
            "agent_certificate_issued": agent_certificate_issued,
            "publish_in_announces": published,
            "requires_restart": state.owner_sync.is_none(),
        })),
    )
        .into_response()
}

/// GET /agent/user-id
pub(in crate::server) async fn agent_user_id_handler(
    State(state): State<Arc<AppState>>,
) -> Json<serde_json::Value> {
    let user_id = state.agent.user_id().map(|uid| hex::encode(uid.0));
    Json(serde_json::json!({
        "ok": true,
        "user_id": user_id,
    }))
}

/// Deserialize a field as `Some(value)` whenever the field is present —
/// even when the value is JSON null — so present-but-null can be
/// distinguished from an omitted field (serde's `Option<T>` maps both
/// to `None`).
fn deserialize_present<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Agent identity response.
#[derive(Debug, Serialize)]
pub(in crate::server) struct AgentData {
    agent_id: String,
    machine_id: String,
    user_id: Option<String>,
    /// Hex of the agent's ML-DSA-65 public key (#1108). `agent_id` is the
    /// identity hash of this key. It is the value that
    /// `POST /owner/agents/issue` takes as `agent_public_key`.
    agent_public_key: String,
    /// Base64 of the agent's ML-KEM-768 public key. Used by other daemons to
    /// seal group-shared-secret envelopes to this agent.
    kem_public_key_b64: String,
    /// ADR-0036 self-profile names (daemon-persisted, `PUT /profile`).
    #[serde(skip_serializing_if = "Option::is_none")]
    human_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_name: Option<String>,
    /// Whether this daemon has consented to publicly announce its user identity.
    user_identity_consented: bool,
}

/// Introduction card response (fields vary by trust level).
#[derive(Debug, Serialize)]
pub(in crate::server) struct IntroductionCardData {
    agent_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate: Option<String>,
    display_name: Option<String>,
    identity_words: String,
    services: Vec<ServiceEntryData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
}

/// Service entry in an introduction card.
#[derive(Debug, Serialize)]
pub(in crate::server) struct ServiceEntryData {
    name: String,
    description: String,
    min_trust: String,
}

// ── Key lifecycle — revocation ────────────────────────────────────────────────

/// POST /identity/revoke — request body.
///
/// The caller identifies the subject to revoke and provides an optional reason.
/// The one-id form revokes the daemon's own agent (signed with the agent key)
/// or its own machine (signed with the machine key). It supplies no subject
/// certificate, so it cannot issue user-authority revocations. For a
/// registered sub-agent, use `DELETE /owner/agents/:id`. The both-id binding
/// form uses the owner key and requires a subject certificate and `move_epoch`.
/// Every form requires the durable API token.
#[derive(Debug, Clone, Deserialize)]
pub(in crate::server) struct RevokeRequest {
    /// Which subject to revoke. Exactly one field must be present for
    /// Agent/Machine subjects; BOTH `agent_id` and `machine_id` (with
    /// `move_epoch`) select the ADR-0043 binding form — an owner-key
    /// issued, permanent `(agent, machine)` tombstone on the v2 carrier.
    agent_id: Option<String>,
    machine_id: Option<String>,
    /// Binding form only: the move epoch ordering the tombstone against
    /// placement records (§7.1). Required when both ids are present.
    move_epoch: Option<u64>,
    /// Optional human-readable reason string (stored in the record).
    reason: Option<String>,
}

/// POST /identity/revoke — issue and publish a signed revocation.
///
/// Returns `200 OK` with the serialised revocation record on success.
/// Every form rejects a non-durable token with `403` before any field check.
/// Returns `400` if `reason` is too long, neither subject field is set, an id
/// is malformed, or both fields are set without `move_epoch`. Returns `403` if
/// the issuer lacks authority.
pub(in crate::server) async fn identity_revoke(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    Json(body): Json<RevokeRequest>,
) -> impl IntoResponse {
    use x0x::revocation::RevokedSubject;
    if !actor.is_durable_owner() {
        return api_error(
            StatusCode::FORBIDDEN,
            "identity revocation requires the durable API token (not a session token)",
        );
    }
    // #1857: the reason is inside the signed record and is stored by every
    // peer, so it has a size limit.
    if body
        .reason
        .as_ref()
        .is_some_and(|reason| reason.len() > x0x::revocation::MAX_REVOCATION_REASON_BYTES)
    {
        return bad_request(format!(
            "reason is longer than {} bytes",
            x0x::revocation::MAX_REVOCATION_REASON_BYTES
        ));
    }
    // ADR-0043 both-fields form: owner-key issued binding tombstone.
    if let (Some(agent_hex), Some(machine_hex)) =
        (body.agent_id.as_deref(), body.machine_id.as_deref())
    {
        let Some(epoch) = body.move_epoch else {
            return bad_request("binding revocation requires move_epoch");
        };
        let agent = hex::decode(agent_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .map(x0x::identity::AgentId);
        let machine = hex::decode(machine_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .map(x0x::identity::MachineId);
        let (Some(agent), Some(machine)) = (agent, machine) else {
            return bad_request("agent_id and machine_id must be 32-byte hex");
        };
        return match state
            .agent
            .revoke_binding(&agent, &machine, epoch, body.reason.clone())
            .await
        {
            Ok(record) => (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "subject": record.subject_hex(),
                    "subject_kind": record.subject_kind(),
                    "issuer": hex::encode(record.issuer_public_key_hash()),
                    "revoked_at": record.revoked_at,
                    "reason": record.reason,
                })),
            ),
            Err(e @ x0x::error::IdentityError::Storage(_)) => api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("binding revocation applied and published; not durable: {e}"),
            ),
            Err(e) => api_error(
                StatusCode::FORBIDDEN,
                format!("binding revocation rejected (owner key + certificate required): {e}"),
            ),
        };
    }

    let subject = match (body.agent_id.as_deref(), body.machine_id.as_deref()) {
        (Some(hex), None) => {
            let bytes = hex::decode(hex)
                .ok()
                .and_then(|b| b.try_into().ok())
                .map(x0x::identity::AgentId);
            match bytes {
                Some(id) => RevokedSubject::Agent(id),
                None => return bad_request("agent_id must be 32-byte hex"),
            }
        }
        (None, Some(hex)) => {
            let bytes = hex::decode(hex)
                .ok()
                .and_then(|b| b.try_into().ok())
                .map(x0x::identity::MachineId);
            match bytes {
                Some(id) => RevokedSubject::Machine(id),
                None => return bad_request("machine_id must be 32-byte hex"),
            }
        }
        (Some(_), Some(_)) => return bad_request("supply exactly one of agent_id or machine_id"),
        (None, None) => return bad_request("supply exactly one of agent_id or machine_id"),
    };

    // #1108: this daemon's own machine. Only the machine key can revoke a
    // machine, and this daemon holds that key. Any other machine id falls
    // through to the agent-key signer and is refused with 403.
    let own_machine = matches!(
        &subject,
        RevokedSubject::Machine(machine) if *machine == state.agent.machine_id()
    );
    // A repeat must not sign another record: the set has no size limit.
    // The lock makes the check and the signing one step, so two calls at
    // once sign one record.
    let _own_machine_guard = if own_machine {
        Some(OWN_MACHINE_REVOKE_LOCK.lock().await)
    } else {
        None
    };
    if own_machine {
        let held = state.agent.own_machine_revocation().await;
        if let Some(record) = held {
            // The same fields as the first answer, and the flag.
            return (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "subject": record.subject_hex(),
                    "subject_kind": record.subject_kind(),
                    "issuer": hex::encode(record.issuer_public_key_hash()),
                    "revoked_at": record.revoked_at,
                    "reason": record.reason,
                    "already_revoked": true,
                    "warning": OWN_MACHINE_REVOKED_WARNING,
                })),
            );
        }
    }
    let outcome = if own_machine {
        state.agent.revoke_own_machine(body.reason).await
    } else {
        let issuer_keypair = state.agent.identity().agent_keypair();
        state
            .agent
            .revoke(issuer_keypair, subject, body.reason, None)
            .await
    };
    match outcome {
        Ok(record) => {
            let mut resp = serde_json::json!({
                "ok": true,
                "subject": record.subject_hex(),
                "subject_kind": record.subject_kind(),
                "issuer": hex::encode(record.issuer_public_key_hash()),
                "revoked_at": record.revoked_at,
                "reason": record.reason,
            });
            if own_machine {
                resp["warning"] = serde_json::json!(OWN_MACHINE_REVOKED_WARNING);
            }
            (StatusCode::OK, Json(resp))
        }
        Err(e @ x0x::error::IdentityError::Storage(_)) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("revocation applied and published; not durable: {e}"),
        ),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("authority") || msg.contains("rejected") {
                api_error(
                    StatusCode::FORBIDDEN,
                    format!("issuer lacks authority to revoke this subject: {e}"),
                )
            } else {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("revocation failed: {e}"),
                )
            }
        }
    }
}

/// One row of `GET /identity/revocations`.
///
/// `subject`, `subject_kind`, `issuer`, `revoked_at` and `reason` are in
/// every row. The other fields name the parts of the subject and depend on
/// `subject_kind` (#1108).
fn revocation_row(record: &x0x::revocation::RevocationRecord) -> serde_json::Value {
    use x0x::revocation::RevokedSubject;

    let mut row = serde_json::json!({
        "subject": record.subject_hex(),
        "subject_kind": record.subject_kind(),
        "issuer": hex::encode(record.issuer_public_key_hash()),
        "revoked_at": record.revoked_at,
        "reason": record.reason,
    });
    match &record.subject {
        RevokedSubject::Agent(agent) => {
            row["agent_id"] = serde_json::json!(hex::encode(agent.as_bytes()));
        }
        RevokedSubject::Machine(machine) => {
            row["machine_id"] = serde_json::json!(hex::encode(machine.as_bytes()));
        }
        RevokedSubject::AgentMachineBinding(binding) => {
            row["agent_id"] = serde_json::json!(hex::encode(binding.agent.as_bytes()));
            row["machine_id"] = serde_json::json!(hex::encode(binding.machine.as_bytes()));
            row["move_epoch"] = serde_json::json!(binding.move_epoch);
        }
        RevokedSubject::ShareGrant(grant) => {
            row["grant_id"] = serde_json::json!(hex::encode(grant.grant_id));
            row["owner"] = serde_json::json!(hex::encode(grant.owner.as_bytes()));
            row["grant_expiry"] = serde_json::json!(grant.grant_expiry);
        }
    }
    row
}

/// GET /identity/revocations — list every revocation record held by this
/// daemon: agent, machine, binding and share-grant subjects (#1108).
pub(in crate::server) async fn identity_revocations(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let mut records = state.agent.all_revocation_records().await;
    // Oldest first; the record hash makes the order of equal times stable.
    records.sort_by_cached_key(|r| (r.revoked_at, r.record_hash()));
    let items: Vec<serde_json::Value> = records.iter().map(revocation_row).collect();
    // #1857: records that are too large to send. While this is not 0, no
    // peer that waits for a resync can open from this daemon.
    let unsendable = state
        .agent
        .revocation_set()
        .read()
        .await
        .unsendable_record_count();
    (
        StatusCode::OK,
        Json(serde_json::json!({ "revocations": items, "unsendable_records": unsendable })),
    )
}

#[cfg(test)]
#[path = "identity_listing_tests.rs"]
mod listing_tests;

#[cfg(test)]
#[path = "identity_card_tests.rs"]
mod card_tests;

#[cfg(test)]
mod owner_act_tests {
    //! Issue #446: the owner-act matrix, end-to-end through the REAL
    //! `auth_middleware` and the REAL handlers on a mini-router — no
    //! test-only shims. Every surface listed here must:
    //!
    //! - 403 a browser SESSION bearer (typed error naming the durable
    //!   requirement),
    //! - 403 a rider token (ADR-0039 deny-by-default middleware),
    //! - admit the DURABLE token past the gate (the asserted non-403
    //!   outcome is whatever the handler does next with the given body).
    //!
    //! `owner_act_matrix_universal` below asserts all three arms for
    //! every static gated surface in ONE test. Target-conditional
    //! surfaces (`PATCH /groups/:id` and `PATCH /groups/:id/policy` on a
    //! Home-metadata group) are pinned in `routes::home::tests`.
    use super::*;
    use crate::server::rider_auth::ActorContext;
    use axum::body::to_bytes;
    use axum::http::Request;
    use axum::routing::{delete, post};
    use tower::ServiceExt;

    /// The fixture's durable API token (`secure_endpoint_test_state_at`
    /// hard-codes `"test-token"`).
    const DURABLE: &str = "test-token";

    async fn matrix_state() -> anyhow::Result<(Arc<AppState>, tempfile::TempDir)> {
        let dir = tempfile::tempdir()?;
        let state = crate::server::routes::home::tests::owned_state(dir.path(), [0x42; 32]).await?;
        Ok((state, dir))
    }

    fn matrix_router(state: Arc<AppState>) -> axum::Router {
        use crate::server::auth::{auth_middleware, refresh_session};
        use crate::server::delegations::delegate_group_authority;
        use crate::server::routes::direct::direct_send;
        use crate::server::routes::exec::{exec_cancel, exec_result, exec_run};
        use crate::server::routes::home::rename_home;
        use crate::server::routes::status::shutdown_handler;
        use crate::server::routes::sync::{enroll_device, unenroll_device};
        use crate::server::routes::upgrade::{apply_upgrade, clear_upgrade_hold};
        axum::Router::new()
            .route("/agent", axum::routing::get(agent_info))
            .route("/agent/sign", post(agent_sign))
            .route("/identity/revoke", post(identity_revoke))
            .route("/announce", post(announce_identity))
            .route("/exec/run", post(exec_run))
            .route("/exec/run/:request_id", axum::routing::get(exec_result))
            .route("/exec/cancel", post(exec_cancel))
            .route("/shutdown", post(shutdown_handler))
            .route("/sync/devices/enroll", post(enroll_device))
            .route("/sync/devices/:machine_id", delete(unenroll_device))
            .route("/groups/:id/delegate", post(delegate_group_authority))
            .route("/home/rename", post(rename_home))
            .route("/upgrade/apply", post(apply_upgrade))
            .route("/upgrade/clear-hold", post(clear_upgrade_hold))
            .route("/direct/send", post(direct_send))
            .route("/auth/session/refresh", post(refresh_session))
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&state),
                auth_middleware,
            ))
            .with_state(state)
    }

    async fn call(
        app: &axum::Router,
        method: &str,
        path: &str,
        bearer: &str,
        body: serde_json::Value,
    ) -> (axum::http::StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .expect("request builds");
        let resp = app.clone().oneshot(req).await.expect("router answers");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("body reads");
        let json = serde_json::from_slice(&bytes).unwrap_or_default();
        (status, json)
    }

    async fn session_token(state: &AppState) -> String {
        state.sessions.issue()
    }

    async fn rider_token(state: &AppState) -> String {
        let mut store = state.rider_tokens.lock().await;
        let (token, _record) = store
            .issue(
                "aa".repeat(32),
                Vec::new(),
                None,
                60,
                String::new(),
                None,
                None,
                crate::server::rider_auth::unix_now_secs(),
                Vec::new(),
            )
            .await
            .expect("rider token issues");
        token
    }

    fn assert_durable_403(json: &serde_json::Value) {
        let err = json["error"].as_str().unwrap_or_default();
        assert!(
            err.contains("durable API token"),
            "typed 403 must name the durable requirement, got: {err:?}"
        );
    }

    // #893: session refresh accepts ONLY a live session bearer and yields a
    // token with exactly the same authority (still refused on owner acts),
    // while the replaced token stops working. Drives the real middleware.
    #[tokio::test]
    async fn session_refresh_accepts_only_sessions_and_does_not_widen() -> anyhow::Result<()> {
        let (state, _dir) = matrix_state().await?;
        let app = matrix_router(Arc::clone(&state));
        let path = "/auth/session/refresh";
        let empty = serde_json::json!({});

        let (status, json) = call(&app, "POST", path, DURABLE, empty.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "durable bearer: {json}");
        assert!(json.get("session_token").is_none());

        let (status, json) = call(
            &app,
            "POST",
            path,
            &rider_token(&state).await,
            empty.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "rider token: {json}");
        assert!(json.get("session_token").is_none());

        let old = session_token(&state).await;
        let (status, json) = call(&app, "POST", path, &old, empty.clone()).await;
        assert_eq!(status, StatusCode::OK, "session bearer: {json}");
        let fresh = json["session_token"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(!fresh.is_empty() && fresh != old);
        assert_eq!(json["expires_in"], 600);

        let (status, json) = call(&app, "POST", path, &old, empty.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "replaced token: {json}");

        let sign = serde_json::json!({
            "context": "example.test",
            "payload_b64": BASE64.encode(b"matrix payload"),
        });
        let (status, json) = call(&app, "POST", "/agent/sign", &fresh, sign).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "refreshed session on owner act: {json}"
        );
        assert_durable_403(&json);
        Ok(())
    }

    /// Echoes whether the middleware resolved the request to the session
    /// actor (`Owner { durable: false }`) that the #866/#874/#877/#879
    /// membership gates key on.
    async fn echo_actor(
        axum::Extension(actor): axum::Extension<ActorContext>,
    ) -> axum::Json<serde_json::Value> {
        axum::Json(serde_json::json!({
            "session_actor": matches!(actor, ActorContext::Owner { durable: false }),
        }))
    }

    async fn get_status(
        app: &axum::Router,
        path: &str,
        bearer: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder().method("GET").uri(path);
        if let Some(bearer) = bearer {
            builder = builder.header("authorization", format!("Bearer {bearer}"));
        }
        let req = builder
            .body(axum::body::Body::empty())
            .expect("request builds");
        let resp = app.clone().oneshot(req).await.expect("router answers");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("body reads");
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[tokio::test]
    async fn session_revoke_ends_only_the_callers_session() -> anyhow::Result<()> {
        use crate::server::auth::{auth_middleware, refresh_session, revoke_session};
        use axum::routing::get;
        let (state, _dir) = matrix_state().await?;
        let app = axum::Router::new()
            .route("/auth/session/refresh", post(refresh_session))
            .route("/auth/session/revoke", post(revoke_session))
            .route("/agent", get(echo_actor))
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&state),
                auth_middleware,
            ))
            .with_state(Arc::clone(&state));

        let durable = state.api_token.clone();
        let empty = serde_json::json!({});
        let (status, _) = call(
            &app,
            "POST",
            "/auth/session/revoke",
            &durable,
            empty.clone(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "the durable token is not a session"
        );

        let mine = session_token(&state).await;
        let other = session_token(&state).await;
        let (status, json) = call(
            &app,
            "POST",
            "/auth/session/refresh",
            &mine,
            serde_json::json!({ "idle_ms": 1500 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "refresh with activity: {json}");
        assert_eq!(json["idle_timeout_secs"], 3600);
        let mine = json["session_token"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let (status, _) = call(
            &app,
            "POST",
            "/auth/session/refresh",
            &mine,
            serde_json::json!({ "idle_ms": "soon" }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "a malformed claim is refused"
        );

        let (status, json) = call(&app, "POST", "/auth/session/revoke", &mine, empty.clone()).await;
        assert_eq!(status, StatusCode::OK, "revoke: {json}");
        assert_eq!(json["revoked"], true);
        let (status, _) = get_status(&app, "/agent", Some(&mine)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "a revoked session ends");
        let (status, _) = call(&app, "POST", "/auth/session/refresh", &mine, empty).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a revoked session cannot refresh"
        );
        let (status, _) = get_status(&app, "/agent", Some(&other)).await;
        assert_eq!(status, StatusCode::OK, "another session is untouched");

        let lapsed = session_token(&state).await;
        state.sessions.expire_for_test(&lapsed);
        let (status, json) = call(
            &app,
            "POST",
            "/auth/session/revoke",
            &lapsed,
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "a lapsed token can revoke: {json}");
        assert_eq!(json["revoked"], true);
        let (status, _) = call(
            &app,
            "POST",
            "/auth/session/refresh",
            &lapsed,
            serde_json::json!({}),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a revoked lapsed session cannot refresh"
        );
        Ok(())
    }

    #[tokio::test]
    async fn lapsed_session_reaches_only_refresh_and_recovers() -> anyhow::Result<()> {
        use crate::server::auth::{auth_middleware, refresh_session};
        use axum::routing::get;
        let (state, _dir) = matrix_state().await?;
        let app = axum::Router::new()
            .route("/auth/session/refresh", post(refresh_session))
            .route("/agent", get(echo_actor))
            .route("/ws/direct", get(echo_actor))
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&state),
                auth_middleware,
            ))
            .with_state(Arc::clone(&state));

        let lapsed = session_token(&state).await;
        state.sessions.expire_for_test(&lapsed);

        let (status, _) = get_status(&app, "/agent", Some(&lapsed)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "REST on a lapsed token");
        let (status, _) = get_status(&app, &format!("/ws/direct?token={lapsed}"), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "WS on a lapsed token");

        let empty = serde_json::json!({});
        let (status, json) = call(
            &app,
            "POST",
            "/auth/session/refresh",
            &lapsed,
            empty.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "refresh within grace: {json}");
        let fresh = json["session_token"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(!fresh.is_empty() && fresh != lapsed);

        let (status, json) = get_status(&app, "/agent", Some(&fresh)).await;
        assert_eq!(status, StatusCode::OK, "recovered session: {json}");
        assert_eq!(json["session_actor"], true);
        let (status, json) = call(&app, "POST", "/auth/session/refresh", &lapsed, empty).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "swapped token: {json}");
        Ok(())
    }

    // #893: after a refresh the replaced token must fail on EVERY route
    // class — REST (bearer), WS connect and SSE connect (`?token=`) — and the
    // fresh token must pass all three as the SAME session actor, so the
    // session-vs-durable membership gates see no change across a refresh.
    // The echo handlers stand in for the real WS/SSE handlers: the auth
    // decision is made by the real middleware before any handler runs.
    #[tokio::test]
    async fn refreshed_session_revokes_old_token_on_rest_ws_and_sse() -> anyhow::Result<()> {
        use crate::server::auth::{auth_middleware, refresh_session};
        use axum::routing::get;
        let (state, _dir) = matrix_state().await?;
        let app = axum::Router::new()
            .route("/auth/session/refresh", post(refresh_session))
            .route("/agent", get(echo_actor))
            .route("/ws/direct", get(echo_actor))
            .route("/peers/events", get(echo_actor))
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&state),
                auth_middleware,
            ))
            .with_state(Arc::clone(&state));

        let old = session_token(&state).await;
        let (status, json) = call(
            &app,
            "POST",
            "/auth/session/refresh",
            &old,
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "refresh: {json}");
        let fresh = json["session_token"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(!fresh.is_empty());

        for (label, token) in [("old", old.as_str()), ("fresh", fresh.as_str())] {
            let checks = [
                ("REST", get_status(&app, "/agent", Some(token)).await),
                (
                    "WS",
                    get_status(&app, &format!("/ws/direct?token={token}"), None).await,
                ),
                (
                    "SSE",
                    get_status(&app, &format!("/peers/events?token={token}"), None).await,
                ),
            ];
            for (class, (status, json)) in checks {
                if label == "old" {
                    assert_eq!(
                        status,
                        StatusCode::UNAUTHORIZED,
                        "old token on {class}: {json}"
                    );
                } else {
                    assert_eq!(status, StatusCode::OK, "fresh token on {class}: {json}");
                    assert_eq!(
                        json["session_actor"], true,
                        "{class}: actor must stay the session actor"
                    );
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn owner_act_matrix_agent_sign() -> anyhow::Result<()> {
        let (state, _dir) = matrix_state().await?;
        let app = matrix_router(Arc::clone(&state));
        let body = serde_json::json!({
            "context": "example.test",
            "payload_b64": BASE64.encode(b"matrix payload"),
        });

        let (status, json) = call(
            &app,
            "POST",
            "/agent/sign",
            &session_token(&state).await,
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "session bearer: {json}");
        assert_durable_403(&json);

        let (status, json) = call(
            &app,
            "POST",
            "/agent/sign",
            &rider_token(&state).await,
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "rider token: {json}");
        assert!(json["error"].as_str().unwrap_or_default().contains("rider"));

        let (status, json) = call(&app, "POST", "/agent/sign", DURABLE, body).await;
        assert_eq!(status, StatusCode::OK, "durable bearer: {json}");
        assert_eq!(json["ok"], true);
        assert!(json["signature_b64"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        Ok(())
    }

    #[tokio::test]
    async fn owner_act_matrix_exec() -> anyhow::Result<()> {
        let (state, _dir) = matrix_state().await?;
        let app = matrix_router(Arc::clone(&state));
        // Empty argv: the handler's own validation must be REACHED by the
        // durable bearer (400) but never by the session bearer (403 fires
        // first — the gate precedes validation).
        let run_body = serde_json::json!({ "agent_id": "ab".repeat(32), "argv": [] });
        let (status, json) = call(
            &app,
            "POST",
            "/exec/run",
            &session_token(&state).await,
            run_body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "session bearer: {json}");
        assert_durable_403(&json);
        let (status, json) = call(
            &app,
            "POST",
            "/exec/run",
            &rider_token(&state).await,
            run_body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "rider token: {json}");
        let (status, json) = call(&app, "POST", "/exec/run", DURABLE, run_body).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "durable reaches validation: {json}"
        );

        let cancel_body = serde_json::json!({ "request_id": "not-hex" });
        let (status, json) = call(
            &app,
            "POST",
            "/exec/cancel",
            &session_token(&state).await,
            cancel_body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "session bearer: {json}");
        assert_durable_403(&json);
        let (status, json) = call(
            &app,
            "POST",
            "/exec/cancel",
            &rider_token(&state).await,
            cancel_body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "rider token: {json}");
        let (status, json) = call(&app, "POST", "/exec/cancel", DURABLE, cancel_body).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "durable reaches validation: {json}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn owner_act_matrix_shutdown() -> anyhow::Result<()> {
        let (state, _dir) = matrix_state().await?;
        let app = matrix_router(Arc::clone(&state));
        let empty = serde_json::json!({});

        let (status, json) = call(
            &app,
            "POST",
            "/shutdown",
            &session_token(&state).await,
            empty.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "session bearer: {json}");
        assert_durable_403(&json);
        let (status, json) = call(
            &app,
            "POST",
            "/shutdown",
            &rider_token(&state).await,
            empty.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "rider token: {json}");

        let (status, json) = call(&app, "POST", "/shutdown", DURABLE, empty).await;
        assert_eq!(status, StatusCode::OK, "durable bearer: {json}");
        assert_eq!(json["ok"], true);
        Ok(())
    }

    #[tokio::test]
    async fn owner_act_matrix_sync_devices() -> anyhow::Result<()> {
        let (state, _dir) = matrix_state().await?;
        let app = matrix_router(Arc::clone(&state));
        let empty = serde_json::json!({});

        let (status, json) = call(
            &app,
            "POST",
            "/sync/devices/enroll",
            &session_token(&state).await,
            empty.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "session bearer: {json}");
        assert_durable_403(&json);
        let (status, json) = call(
            &app,
            "POST",
            "/sync/devices/enroll",
            &rider_token(&state).await,
            empty.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "rider token: {json}");

        // Durable: a true end-to-end enrollment of THIS machine.
        let (status, json) =
            call(&app, "POST", "/sync/devices/enroll", DURABLE, empty.clone()).await;
        assert_eq!(status, StatusCode::OK, "durable bearer: {json}");
        assert_eq!(json["ok"], true);
        let machine = json["machine_id"].as_str().expect("machine_id").to_string();

        let path = format!("/sync/devices/{machine}");
        let (status, json) = call(
            &app,
            "DELETE",
            &path,
            &session_token(&state).await,
            empty.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "session bearer: {json}");
        assert_durable_403(&json);
        let (status, json) = call(
            &app,
            "DELETE",
            &path,
            &rider_token(&state).await,
            empty.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "rider token: {json}");
        let (status, json) = call(&app, "DELETE", &path, DURABLE, empty).await;
        assert_eq!(status, StatusCode::OK, "durable bearer: {json}");
        assert_eq!(json["ok"], true);
        Ok(())
    }

    #[tokio::test]
    async fn owner_act_matrix_delegate() -> anyhow::Result<()> {
        let (state, _dir) = matrix_state().await?;
        let app = matrix_router(Arc::clone(&state));
        // Well-formed body so ONLY the gate can produce the 403; the
        // durable arm reaches the group lookup (404 — no such group).
        let body = serde_json::json!({
            "to_agent": "cd".repeat(32),
            "scope": "send_as",
            "expiry_ms": 1735689600000_u64,
        });
        let (status, json) = call(
            &app,
            "POST",
            "/groups/some-group/delegate",
            &session_token(&state).await,
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "session bearer: {json}");
        assert_durable_403(&json);
        let (status, json) = call(
            &app,
            "POST",
            "/groups/some-group/delegate",
            &rider_token(&state).await,
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "rider token: {json}");
        let (status, json) = call(&app, "POST", "/groups/some-group/delegate", DURABLE, body).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "durable reaches group lookup: {json}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn owner_act_matrix_announce_user_identity() -> anyhow::Result<()> {
        let (state, _dir) = matrix_state().await?;
        let app = matrix_router(Arc::clone(&state));
        let with_identity =
            serde_json::json!({ "include_user_identity": true, "human_consent": true });
        let without_identity = serde_json::json!({ "include_user_identity": false });

        let (status, json) = call(
            &app,
            "POST",
            "/announce",
            &session_token(&state).await,
            with_identity.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "session bearer: {json}");
        assert_durable_403(&json);
        let (status, json) = call(
            &app,
            "POST",
            "/announce",
            &rider_token(&state).await,
            with_identity.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "rider token: {json}");

        // Durable passes the gate; the fixture agent has no gossip
        // runtime, so the handler's own error (400) is the proof the
        // gate was cleared — a 200 needs a networked daemon, which the
        // ignored daemon_api suite covers with the durable token.
        let (status, json) = call(&app, "POST", "/announce", DURABLE, with_identity).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "durable clears the gate: {json}"
        );

        // The gate is body-conditional: announcing the agent ALONE
        // stays session-allowed (unchanged behavior, not a 403).
        let (status, _json) = call(
            &app,
            "POST",
            "/announce",
            &session_token(&state).await,
            without_identity,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "plain announce stays session-allowed (400 = gossip runtime absent, NOT 403)"
        );
        Ok(())
    }

    /// #1107: withdrawing the consent is an owner act, and it cannot be
    /// combined with a disclosure.
    #[tokio::test]
    async fn owner_act_matrix_withdraw_consent() -> anyhow::Result<()> {
        let (state, _dir) = matrix_state().await?;
        let app = matrix_router(Arc::clone(&state));
        let withdraw = serde_json::json!({ "withdraw_consent": true });

        let (status, json) = call(
            &app,
            "POST",
            "/announce",
            &session_token(&state).await,
            withdraw.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "session bearer: {json}");
        let (status, json) = call(
            &app,
            "POST",
            "/announce",
            &rider_token(&state).await,
            withdraw.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "rider token: {json}");

        // Durable clears the gate and the withdrawal runs; the fixture
        // agent has no gossip runtime, so the anonymous announce after it
        // answers 400 with the handler's own error.
        let (status, json) = call(&app, "POST", "/announce", DURABLE, withdraw).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "durable: {json}");
        assert!(
            json["error"]
                .as_str()
                .is_some_and(|e| e.contains("gossip runtime")),
            "the withdrawal passed and the announce failed: {json}"
        );
        assert_eq!(
            json["consent_withdrawn"], true,
            "a failed announce still reports the withdrawal: {json}"
        );

        let both = serde_json::json!({
            "include_user_identity": true,
            "human_consent": true,
            "withdraw_consent": true,
        });
        let (status, json) = call(&app, "POST", "/announce", DURABLE, both).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "combined: {json}");
        assert!(
            json["error"]
                .as_str()
                .is_some_and(|e| e.contains("withdraw_consent cannot be combined")),
            "combined request is refused before any change: {json}"
        );
        Ok(())
    }

    /// The next identity announce frame on the announce topic. The v3
    /// `payload_version` is `0` for an anonymous announce.
    async fn next_announce_frame(
        wire: &mut crate::gossip::pubsub::Subscription,
    ) -> crate::announce_v3::IdentityAnnouncementV3 {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let msg = tokio::time::timeout_at(deadline, wire.recv())
                .await
                .expect("an identity announcement was published")
                .expect("the wire subscription stays open");
            if crate::announce_v3::is_v3_payload(&msg.payload) {
                return crate::announce_v3::deserialize_v3(&msg.payload)
                    .expect("the identity announce wire frame decodes");
            }
        }
    }

    /// A real loopback agent with its identity directory at `dir`, so the
    /// consent record path is `dir/user-consent.bin`.
    async fn consent_state(dir: &std::path::Path) -> anyhow::Result<Arc<AppState>> {
        let user = crate::identity::UserKeypair::from_seed(&[0x42; 32])?;
        let config = crate::network::NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse()?),
            bootstrap_nodes: Vec::new(),
            network_id: Some(format!("withdraw-consent-{}", rand::random::<u32>())),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..crate::network::NetworkConfig::default()
        };
        let agent = Arc::new(
            crate::Agent::builder()
                .with_identity_dir(dir)
                .with_machine_key(dir.join("machine.key"))
                .with_agent_key_path(dir.join("agent.key"))
                .with_agent_cert_path(dir.join("agent.cert"))
                .with_user_key(user)
                .with_contact_store_path(dir.join("contacts.json"))
                .with_peer_cache_disabled()
                .with_network_config(config)
                .build()
                .await?,
        );
        crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(dir, agent).await
    }

    /// #1107: the durable owner token withdraws the consent through
    /// `POST /announce`. The answer is 200 with `consent_withdrawn`, the
    /// record file is gone, and the announce published by the withdrawal
    /// and the next ordinary announce are both anonymous on the wire.
    #[tokio::test]
    async fn withdraw_consent_removes_the_record_and_announces_anonymously() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let state = consent_state(dir.path()).await?;
        let agent = Arc::clone(&state.agent);
        let app = matrix_router(Arc::clone(&state));
        let mut wire = agent.subscribe(crate::IDENTITY_ANNOUNCE_TOPIC).await?;
        let record = dir.path().join("user-consent.bin");

        let consent = serde_json::json!({ "include_user_identity": true, "human_consent": true });
        let (status, json) = call(&app, "POST", "/announce", DURABLE, consent).await;
        assert_eq!(status, StatusCode::OK, "consented announce: {json}");
        assert!(record.exists(), "the consented announce writes the record");
        assert_ne!(
            next_announce_frame(&mut wire).await.payload_version,
            0,
            "the consented announce is an identity announce"
        );
        assert!(agent.user_identity_consented());

        let withdraw = serde_json::json!({ "withdraw_consent": true });
        let (status, json) = call(&app, "POST", "/announce", DURABLE, withdraw).await;
        assert_eq!(status, StatusCode::OK, "withdrawal: {json}");
        assert_eq!(json["consent_withdrawn"], true, "withdrawal: {json}");
        assert!(!record.exists(), "the withdrawal removes the record");
        assert!(!agent.user_identity_consented());
        assert_eq!(
            next_announce_frame(&mut wire).await.payload_version,
            0,
            "the announce published by the withdrawal is anonymous"
        );

        // The next ordinary announce, in a later second, is anonymous too.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let (status, json) = call(&app, "POST", "/announce", DURABLE, serde_json::json!({})).await;
        assert_eq!(status, StatusCode::OK, "plain announce: {json}");
        assert!(json.get("consent_withdrawn").is_none(), "{json}");
        assert_eq!(
            next_announce_frame(&mut wire).await.payload_version,
            0,
            "the next announce after the withdrawal is anonymous"
        );
        assert!(!record.exists(), "an anonymous announce writes no record");
        agent.shutdown().await;
        Ok(())
    }

    /// #1107: the record can be neither removed nor emptied (a directory
    /// is at its path). The withdrawal answers 500 and the daemon stops the
    /// disclosure for this run.
    #[tokio::test]
    async fn withdraw_consent_storage_failure_answers_500() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let record = dir.path().join("user-consent.bin");
        std::fs::create_dir(&record)?;
        std::fs::write(record.join("blocker"), b"x")?;
        let state = consent_state(dir.path()).await?;
        let app = matrix_router(Arc::clone(&state));

        let consent = serde_json::json!({ "include_user_identity": true, "human_consent": true });
        let (status, json) = call(&app, "POST", "/announce", DURABLE, consent).await;
        assert_eq!(status, StatusCode::OK, "consented announce: {json}");
        assert!(state.agent.user_identity_consented());

        let withdraw = serde_json::json!({ "withdraw_consent": true });
        let (status, json) = call(&app, "POST", "/announce", DURABLE, withdraw).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{json}");
        assert!(
            json["error"]
                .as_str()
                .is_some_and(|e| e.contains("could not remove the user-identity consent record")),
            "{json}"
        );
        assert!(json.get("consent_withdrawn").is_none(), "{json}");
        assert!(!state.agent.user_identity_consented());
        state.agent.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn get_agent_exposes_user_identity_consented_before_and_after_announce(
    ) -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let state = consent_state(dir.path()).await?;
        let app = matrix_router(Arc::clone(&state));

        let (status, json) = call(&app, "GET", "/agent", DURABLE, serde_json::json!({})).await;
        assert_eq!(status, StatusCode::OK, "initial GET /agent: {json}");
        assert_eq!(json["user_identity_consented"], false, "{json}");

        let (status, json) = call(
            &app,
            "POST",
            "/announce",
            DURABLE,
            serde_json::json!({ "include_user_identity": true, "human_consent": true }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "consented announce: {json}");

        let (status, json) = call(&app, "GET", "/agent", DURABLE, serde_json::json!({})).await;
        assert_eq!(status, StatusCode::OK, "GET /agent after announce: {json}");
        assert_eq!(json["user_identity_consented"], true, "{json}");

        let (status, json) = call(
            &app,
            "POST",
            "/announce",
            DURABLE,
            serde_json::json!({ "withdraw_consent": true }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "withdraw consent: {json}");

        let (status, json) = call(&app, "GET", "/agent", DURABLE, serde_json::json!({})).await;
        assert_eq!(status, StatusCode::OK, "GET /agent after withdraw: {json}");
        assert_eq!(json["user_identity_consented"], false, "{json}");

        state.agent.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn owner_act_matrix_home_rename() -> anyhow::Result<()> {
        let (state, _dir) = matrix_state().await?;
        crate::server::routes::home::provision_home(&state).await;
        let app = matrix_router(Arc::clone(&state));
        let body = serde_json::json!({ "name": "Round 2 Home" });

        let (status, json) = call(
            &app,
            "POST",
            "/home/rename",
            &session_token(&state).await,
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "session bearer: {json}");
        let (status, json) = call(
            &app,
            "POST",
            "/home/rename",
            &rider_token(&state).await,
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "rider token: {json}");
        let (status, json) = call(&app, "POST", "/home/rename", DURABLE, body).await;
        assert_eq!(status, StatusCode::OK, "durable bearer renames: {json}");
        assert_eq!(json["ok"], true);
        Ok(())
    }

    #[tokio::test]
    async fn owner_act_matrix_upgrade_apply() -> anyhow::Result<()> {
        // Verdict item 3: /upgrade/apply swaps the binary and drives the
        // SAME shutdown channels as /shutdown — it must not be reachable
        // with a session token. Gated at the ROUTE layer (auth.rs
        // classification) so the upgrade handler itself is untouched
        // (sibling session HS-F4 owns the rollback work).
        let (state, _dir) = matrix_state().await?;
        let app = matrix_router(Arc::clone(&state));
        let empty = serde_json::json!({});

        let (status, json) = call(
            &app,
            "POST",
            "/upgrade/apply",
            &session_token(&state).await,
            empty.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "session bearer: {json}");
        assert_durable_403(&json);
        let (status, json) = call(
            &app,
            "POST",
            "/upgrade/apply",
            &rider_token(&state).await,
            empty.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "rider token: {json}");
        // Durable clears the route gate; the fixture has self-update
        // disabled, so the handler reports its own (non-403) outcome —
        // the point is that the lifecycle gate was passed only with
        // the durable token.
        let (status, json) = call(&app, "POST", "/upgrade/apply", DURABLE, empty).await;
        assert_ne!(
            status,
            StatusCode::FORBIDDEN,
            "durable clears the route gate: {json}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn owner_act_matrix_direct_send_exec_prefix() -> anyhow::Result<()> {
        // Verdict item 1: reserved exec frames ride DMs behind
        // `x0x-exec-v1\0`; the receiver routes them into the exec
        // service. Crafting that prefix through the generic /direct/send
        // egress must require the durable owner, while ordinary DM
        // payloads stay session-allowed.
        let (state, _dir) = matrix_state().await?;
        let app = matrix_router(Arc::clone(&state));
        let exec_payload = {
            let mut bytes = x0x::exec::EXEC_DM_PREFIX.to_vec();
            bytes.extend_from_slice(b"bincode-frame-bytes");
            serde_json::json!({
                "agent_id": "ab".repeat(32),
                "payload": BASE64.encode(bytes),
            })
        };
        let plain_payload = serde_json::json!({
            "agent_id": "ab".repeat(32),
            "payload": BASE64.encode(b"an ordinary dm"),
        });

        let (status, json) = call(
            &app,
            "POST",
            "/direct/send",
            &session_token(&state).await,
            exec_payload.clone(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "session bearer must not craft exec frames: {json}"
        );
        assert!(json["error"]
            .as_str()
            .unwrap_or_default()
            .contains("durable"));

        // The same session bearer may still send an ordinary DM (the
        // fixture agent has no route to the peer, so the handler
        // reports a send failure — anything but 403).
        let (status, json) = call(
            &app,
            "POST",
            "/direct/send",
            &session_token(&state).await,
            plain_payload.clone(),
        )
        .await;
        assert_ne!(
            status,
            StatusCode::FORBIDDEN,
            "ordinary DM payloads stay session-allowed: {json}"
        );

        // Durable may carry the reserved prefix (its /exec/* authority
        // subsumes the transport); with no route the send fails past
        // the gate.
        let (status, json) = call(&app, "POST", "/direct/send", DURABLE, exec_payload).await;
        assert_ne!(
            status,
            StatusCode::FORBIDDEN,
            "durable clears the exec-prefix egress gate: {json}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn owner_act_matrix_session_403_precedes_body_extraction() -> anyhow::Result<()> {
        // Verdict item 4: the typed 403 must be universal for the routed
        // surfaces — the route-layer gate fires BEFORE axum's Json
        // extractor, so even a MALFORMED body cannot surface an
        // extraction error in front of the authorization decision.
        let (state, _dir) = matrix_state().await?;
        let app = matrix_router(Arc::clone(&state));
        for path in [
            "/agent/sign",
            "/exec/run",
            "/exec/cancel",
            "/home/rename",
            "/upgrade/apply",
            "/groups/x/delegate",
        ] {
            let req = Request::builder()
                .method("POST")
                .uri(path)
                .header(
                    "authorization",
                    format!("Bearer {}", session_token(&state).await),
                )
                .header("content-type", "application/json")
                .body(axum::body::Body::from("this is {{{ not json"))
                .expect("request builds");
            let resp = app.clone().oneshot(req).await.expect("router answers");
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "{path} with a session bearer and a malformed body must be 403 pre-extractor"
            );
        }
        Ok(())
    }

    /// Review round 3 (verdict item 4): the universal typed-403 proof in
    /// ONE matrix test — every static gated surface through the REAL
    /// `auth_middleware` + real handler: session → typed 403, rider →
    /// 403, durable → past the gate. This is the production decision
    /// path itself; the auth.rs matrix pins the pure route table.
    #[tokio::test]
    async fn owner_act_matrix_universal() -> anyhow::Result<()> {
        let (state, _dir) = matrix_state().await?;
        crate::server::routes::home::provision_home(&state).await;
        let app = matrix_router(Arc::clone(&state));
        let exec_payload = {
            let mut bytes = x0x::exec::EXEC_DM_PREFIX.to_vec();
            bytes.extend_from_slice(b"bincode");
            serde_json::json!({
                "agent_id": "ab".repeat(32),
                "payload": BASE64.encode(bytes),
            })
        };
        // (method, path, body). The durable arm asserts ≠403 — the exact
        // past-gate outcome is pinned per surface in the tests above.
        let surfaces: &[(&str, &str, serde_json::Value)] = &[
            (
                "POST",
                "/agent/sign",
                serde_json::json!({
                    "context": "example.test",
                    "payload_b64": BASE64.encode(b"universal"),
                }),
            ),
            (
                "POST",
                "/exec/run",
                serde_json::json!({
                    "agent_id": "ab".repeat(32), "argv": []
                }),
            ),
            (
                "GET",
                &format!("/exec/run/{}", "ab".repeat(16)),
                serde_json::json!({}),
            ),
            (
                "POST",
                "/exec/cancel",
                serde_json::json!({ "request_id": "not-hex" }),
            ),
            ("POST", "/shutdown", serde_json::json!({})),
            ("POST", "/upgrade/apply", serde_json::json!({})),
            // #1376: a GUI session token cannot clear a release hold.
            (
                "POST",
                "/upgrade/clear-hold?version=9.9.9",
                serde_json::json!({}),
            ),
            ("POST", "/sync/devices/enroll", serde_json::json!({})),
            (
                "DELETE",
                &format!("/sync/devices/{}", "00".repeat(32)),
                serde_json::json!({}),
            ),
            (
                "POST",
                "/groups/some-group/delegate",
                serde_json::json!({
                    "to_agent": "cd".repeat(32),
                    "scope": "send_as",
                    "expiry_ms": 1735689600000_u64,
                }),
            ),
            (
                "POST",
                "/home/rename",
                serde_json::json!({ "name": "Universal" }),
            ),
            ("POST", "/direct/send", exec_payload),
        ];
        for (method, path, body) in surfaces {
            let (status, json) = call(
                &app,
                method,
                path,
                &session_token(&state).await,
                body.clone(),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{method} {path} session: {json}"
            );
            assert!(
                json["error"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("durable API token"),
                "{method} {path} session 403 must name the durable requirement: {json}"
            );

            let (status, json) =
                call(&app, method, path, &rider_token(&state).await, body.clone()).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{method} {path} rider: {json}"
            );

            let (status, json) = call(&app, method, path, DURABLE, body.clone()).await;
            assert_ne!(
                status,
                StatusCode::FORBIDDEN,
                "{method} {path} durable must clear the gate: {json}"
            );
        }
        Ok(())
    }

    /// WHY: a revocation is permanent and outlives any session, so a
    /// session token must not issue one in any form of the route.
    #[tokio::test]
    async fn identity_revoke_requires_durable_token_in_every_form() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        // The default identity dir is shared by all tests and can hold
        // revocation records from other tests.
        let agent = x0x::Agent::builder()
            .with_identity_dir(dir.path())
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key(x0x::identity::AgentKeypair::generate()?)
            .with_contact_store_path(dir.path().join("contacts.json"))
            .build()
            .await?;
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::new(agent),
        )
        .await?;
        let app = matrix_router(Arc::clone(&state));
        let path = "/identity/revoke";
        let agent = hex::encode(state.agent.agent_id().as_bytes());
        let machine = hex::encode(state.agent.machine_id().as_bytes());
        let own_agent = serde_json::json!({ "agent_id": agent, "reason": "retired" });

        let session = session_token(&state).await;
        for body in [
            own_agent.clone(),
            serde_json::json!({ "agent_id": "not-hex" }),
            serde_json::json!({ "machine_id": machine }),
            serde_json::json!({ "machine_id": "4e".repeat(32) }),
            serde_json::json!({ "agent_id": agent, "machine_id": machine, "move_epoch": 0 }),
            serde_json::json!({}),
            serde_json::json!({
                "agent_id": agent,
                "reason": "r".repeat(x0x::revocation::MAX_REVOCATION_REASON_BYTES + 1),
            }),
        ] {
            let (status, json) = call(&app, "POST", path, &session, body.clone()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "session {body}: {json}");
            assert_durable_403(&json);
        }
        assert!(state.agent.all_revocation_records().await.is_empty());

        let (status, json) = call(&app, "POST", path, DURABLE, own_agent).await;
        assert_eq!(status, StatusCode::OK, "durable bearer: {json}");
        assert_eq!(json["subject_kind"], "agent");
        assert_eq!(json["subject"], agent);
        let records = state.agent.all_revocation_records().await;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].subject_hex(), agent);
        Ok(())
    }

    /// Belt-and-braces: the resolved actor for the durable token is
    /// `Owner { durable: true }` and for a session bearer
    /// `Owner { durable: false }` — the exact predicate the gates use.
    #[test]
    fn actor_context_durability_predicate() {
        assert!(ActorContext::Owner { durable: true }.is_durable_owner());
        assert!(!ActorContext::Owner { durable: false }.is_durable_owner());
        assert!(!ActorContext::Rider {
            sub_agent_id: String::new(),
            token_id: 1,
            token_hash: String::new(),
            groups: Vec::new(),
            scopes: Vec::new(),
            stores: Vec::new(),
        }
        .is_durable_owner());
    }
}

#[cfg(test)]
mod issue1099_tests {
    use super::*;
    use axum::{routing::post, Router};
    use tower::ServiceExt;

    async fn offline_state() -> (Arc<AppState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(dir.path())
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key_path(dir.path().join("agent.key"))
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .build()
                .await
                .unwrap(),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            agent,
        )
        .await
        .unwrap();
        (state, dir)
    }

    async fn import(card: x0x::groups::card::AgentCard, state: Arc<AppState>) {
        // Real axum handler and HTTP path, invoked in process without a listener.
        let app = Router::new()
            .route("/agent/card/import", post(import_agent_card))
            .with_state(state);
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/agent/card/import")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "card": card.to_link(), "trust_level": "known"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn issue1099_route_newer_signed_card_preserves_verified_lacks_bit() {
        let (state, _dir) = offline_state().await;
        assert!(state.agent.network().is_none());
        let key = x0x::identity::AgentKeypair::generate().unwrap();
        let recipient = key.agent_id();
        let machine = x0x::identity::MachineId([2; 32]);
        let mut card =
            x0x::groups::card::AgentCard::new("peer".into(), &recipient, &hex::encode(machine.0));
        card.dm_capabilities = Some(x0x::dm::DmCapabilities::v2_durable_gossip_ready(vec![
            2;
            1184
        ]));
        card.sign(&key).unwrap();
        let store = state.agent.capability_store();
        let mut caps = x0x::dm::DmCapabilities::v2_durable_gossip_ready(vec![1; 1184]);
        caps.application_registry = Default::default();
        assert!(store.insert(recipient, machine, caps, card.created_at * 1_000 - 1));
        import(card, Arc::clone(&state)).await;
        assert!(matches!(
            store.require_payload_capability(&recipient, x0x::share_grant::SHARE_GRANT_DM_PREFIX),
            Err(x0x::dm::DmError::RecipientUpgradeRequired {
                capability: "share_grant_v1"
            })
        ));
        assert_eq!(
            store.lookup(&recipient).unwrap().kem_public_key,
            vec![2; 1184]
        );
    }

    #[tokio::test]
    async fn issue1099_route_uses_signed_card_timestamp_for_ordering_and_expiry() {
        let (state, _dir) = offline_state().await;
        assert!(state.agent.network().is_none());
        let key = x0x::identity::AgentKeypair::generate().unwrap();
        let recipient = key.agent_id();
        let machine = x0x::identity::MachineId([2; 32]);
        let mut card =
            x0x::groups::card::AgentCard::new("peer".into(), &recipient, &hex::encode(machine.0));
        card.created_at -= 600;
        card.dm_capabilities = Some(x0x::dm::DmCapabilities::v2_durable_gossip_ready(vec![
            2;
            1184
        ]));
        card.sign(&key).unwrap();
        let store = state.agent.capability_store();
        let before = std::time::Instant::now();
        import(card.clone(), Arc::clone(&state)).await;
        assert!(store.lookup(&recipient).is_some());
        card.created_at -= 1;
        card.dm_capabilities.as_mut().unwrap().kem_public_key = vec![3; 1184];
        card.sign(&key).unwrap();
        import(card.clone(), Arc::clone(&state)).await;
        assert_eq!(
            store.lookup(&recipient).unwrap().kem_public_key,
            vec![2; 1184]
        );
        assert!(
            store
                .lookup_binding_at(&recipient, before + std::time::Duration::from_secs(301))
                .is_none(),
            "route must derive TTL from the signed card timestamp"
        );
        // A stale signed card must not create capability state at all.
        let other = x0x::identity::AgentKeypair::generate().unwrap();
        card.agent_id = hex::encode(other.agent_id().0);
        card.created_at -= 901;
        card.sign(&other).unwrap();
        import(card, state).await;
        assert!(store.lookup(&other.agent_id()).is_none());
    }
}

#[cfg(test)]
pub(in crate::server::routes) mod revocation_persistence_tests {
    use super::*;
    use crate::server::rider_auth::ActorContext;
    use axum::body::to_bytes;

    pub(in crate::server::routes) async fn state_at(dir: &std::path::Path) -> Arc<AppState> {
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(dir)
                .with_machine_key(dir.join("machine.key"))
                .with_agent_key_path(dir.join("agent.key"))
                .with_agent_cert_path(dir.join("agent.cert"))
                .with_contact_store_path(dir.join("contacts.json"))
                .with_user_key(x0x::identity::UserKeypair::generate().unwrap())
                .with_peer_cache_disabled()
                .with_network_config(x0x::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                    bootstrap_nodes: vec![],
                    mdns_enabled: false,
                    ..x0x::network::NetworkConfig::default()
                })
                .build()
                .await
                .unwrap(),
        );
        super::super::named_groups::tests::secure_endpoint_test_state_at(dir, agent)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn binding_revoke_reports_own_store_durability_1116() {
        // The real route must return 200 for blocked v1 only, and 500
        // with an applied/publication message for its blocked v2 store.
        for blocked in ["revocations.bin", "revocations-v2.bin"] {
            let dir = tempfile::tempdir().unwrap();
            let state = state_at(dir.path()).await;
            assert_eq!(state.agent.move_mint_placements().await.unwrap(), 1);
            let agent_id = state.agent.agent_id();
            let machine_id = state.agent.machine_id();
            let revocations = state.agent.revocation_set();
            let moves = state.agent.move_state();
            let path = dir.path().join(blocked);
            tokio::fs::write(&path, b"unreadable").await.unwrap();
            {
                let revoked = revocations.read().await;
                let placements = moves.read().await;
                assert_eq!(
                    x0x::key_move::enforce_pairing(
                        &revoked,
                        placements.placement_view(),
                        &agent_id,
                        &machine_id,
                    ),
                    None,
                    "binding must be allowed before revoke with {blocked} blocked"
                );
            }
            let response = identity_revoke(
                State(Arc::clone(&state)),
                axum::extract::Extension(ActorContext::Owner { durable: true }),
                Json(RevokeRequest {
                    agent_id: Some(hex::encode(state.agent.agent_id().as_bytes())),
                    machine_id: Some(hex::encode(state.agent.machine_id().as_bytes())),
                    move_epoch: Some(0),
                    reason: None,
                }),
            )
            .await
            .into_response();
            let status = response.status();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            if blocked == "revocations.bin" {
                assert_eq!(status, StatusCode::OK);
                let restored = x0x::revocation::RevocationSet::from_bytes_v2(
                    &tokio::fs::read(dir.path().join("revocations-v2.bin"))
                        .await
                        .unwrap(),
                )
                .unwrap();
                assert!(
                    restored.is_binding_revoked(&state.agent.agent_id(), &state.agent.machine_id())
                );
            } else {
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
                assert!(String::from_utf8(body.to_vec())
                    .unwrap()
                    .contains("applied and published; not durable"));
            }
            {
                // revocation_records() is the legacy v1 snapshot and omits
                // bindings. Check the live B/P gate used by delivery instead.
                let revoked = revocations.read().await;
                let placements = moves.read().await;
                assert!(
                    revoked.is_binding_revoked(&agent_id, &machine_id),
                    "binding revoke must remain applied in memory with {blocked} blocked"
                );
                assert_eq!(
                    x0x::key_move::enforce_pairing(
                        &revoked,
                        placements.placement_view(),
                        &agent_id,
                        &machine_id,
                    ),
                    Some(x0x::key_move::PairingDenial::BindingRevoked),
                    "delivery must deny the binding with {blocked} blocked"
                );
            }
            assert_ne!(
                tokio::fs::read(&path).await.ok().as_deref(),
                Some(b"unreadable".as_slice()),
                "the live path no longer holds the corrupt payload"
            );
            state.agent.shutdown().await;
        }
    }
}

#[cfg(test)]
mod issue1458_tests {
    use super::populate_invite_base_state_v4;
    use crate::groups::invite::SignedInvite;
    use crate::groups::{GroupInfo, GroupPolicyPreset, GroupRole};
    use crate::identity::AgentKeypair;

    /// #1458: a v4 invite minted by the daemon mint path
    /// (`populate_invite_base_state_v4` + `sign_v4`) by a promoted
    /// non-creator admin must still carry creator provenance. The v4 mint
    /// never sets the legacy `base_members_v2`, so provenance must come
    /// from the signed `creator` field, never from the unsigned `inviter`.
    #[test]
    fn promoted_admin_v4_invite_carries_signed_creator_provenance() {
        let creator = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let creator_hex = hex::encode(creator.agent_id().as_bytes());
        let admin_hex = hex::encode(admin.agent_id().as_bytes());

        let mut info = GroupInfo::with_policy(
            "T".to_string(),
            "desc".to_string(),
            creator.agent_id(),
            "aa".repeat(16),
            GroupPolicyPreset::PublicOpen.to_policy(),
        );
        info.add_member(
            admin_hex.clone(),
            GroupRole::Admin,
            Some(creator_hex.clone()),
            None,
        );
        info.recompute_state_hash();

        let mut invite = SignedInvite::new(
            info.mls_group_id.clone(),
            info.name.clone(),
            &admin.agent_id(),
            3600,
        );
        populate_invite_base_state_v4(&mut invite, &info, None);
        invite
            .sign_v4(&admin, None)
            .expect("admin signs the v4 invite");

        let link = invite.encode_link().expect("v4 invite under budget");
        let parsed = SignedInvite::from_link(&link).expect("v4 link parses");
        parsed
            .verify_v4_signatures()
            .expect("v4 invite signature verifies");
        assert!(
            parsed.base_members_v2.is_none(),
            "v4 mint is projection-only"
        );
        assert_eq!(parsed.inviter, admin_hex);
        assert_eq!(
            parsed
                .creator_agent_id_from_base_state()
                .expect("creator provenance derives from the signed v4 creator"),
            creator_hex,
            "creator provenance must be the group creator, not the inviting admin"
        );
    }
}

#[cfg(test)]
mod issue2416_tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::extract::ConnectInfo;
    use axum::http::Request;
    use std::net::SocketAddr;
    use tower::ServiceExt;

    const DURABLE: &str = "test-token";

    async fn fresh_state() -> (Arc<AppState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = Arc::new(
            crate::Agent::builder()
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(crate::identity::AgentKeypair::generate().expect("agent key"))
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_user_key_path(dir.path().join("user.key"))
                .with_identity_dir(dir.path())
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .build()
                .await
                .expect("offline agent"),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            agent,
        )
        .await
        .expect("state");
        (state, dir)
    }

    fn router(state: Arc<AppState>) -> axum::Router {
        crate::server::build_api_router(&state)
    }

    struct Reply {
        status: StatusCode,
        json: serde_json::Value,
    }

    async fn post(
        app: &axum::Router,
        bearer: Option<&str>,
        peer: Option<&str>,
        body: &str,
    ) -> Reply {
        let mut req = Request::builder()
            .method("POST")
            .uri("/agent/user-id")
            .header("content-type", "application/json");
        if let Some(b) = bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        let mut req = req
            .body(axum::body::Body::from(body.to_string()))
            .expect("request");
        if let Some(p) = peer {
            let addr: SocketAddr = p.parse().expect("peer addr");
            req.extensions_mut().insert(ConnectInfo(addr));
        }
        let resp = app.clone().oneshot(req).await.expect("router answers");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        let json = serde_json::from_slice(&bytes).unwrap_or_default();
        Reply { status, json }
    }

    async fn get_user_id(app: &axum::Router) -> serde_json::Value {
        let req = Request::builder()
            .method("GET")
            .uri("/agent/user-id")
            .header("authorization", format!("Bearer {DURABLE}"))
            .body(axum::body::Body::empty())
            .expect("request");
        let resp = app.clone().oneshot(req).await.expect("router answers");
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    const LOCAL: Option<&str> = Some("127.0.0.1:40000");

    #[tokio::test]
    async fn issue2416_create_user_id_returns_201_then_200_idempotent() {
        let (state, dir) = fresh_state().await;
        let app = router(Arc::clone(&state));
        assert!(state.agent.user_id().is_none());

        let r = post(&app, Some(DURABLE), LOCAL, "{}").await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
        assert_eq!(r.json["ok"], true);
        assert_eq!(r.json["created"], true);
        assert_eq!(r.json["agent_certificate_issued"], true);
        assert_eq!(r.json["publish_in_announces"], false);
        assert_eq!(r.json["requires_restart"], true);
        let uid = r.json["user_id"].as_str().expect("user_id").to_string();
        assert_eq!(uid.len(), 64);
        assert!(dir.path().join("user.key").exists());
        assert!(dir.path().join("owner.json").exists());
        assert!(dir.path().join("agent.cert").exists());

        // Live identity sees the new owner without a restart, including
        // through a cloned Arc<Identity>-backed accessor and GET.
        assert_eq!(
            state.agent.user_id().map(|u| hex::encode(u.as_bytes())),
            Some(uid.clone())
        );
        assert!(state.agent.agent_certificate().is_some());
        let g = get_user_id(&app).await;
        assert_eq!(g["user_id"], uid);

        let r2 = post(&app, Some(DURABLE), LOCAL, "").await;
        assert_eq!(r2.status, StatusCode::OK, "{}", r2.json);
        assert_eq!(r2.json["created"], false);
        assert_eq!(r2.json["user_id"], uid);
    }

    /// Owner sync is built only at start-up, so the owner routes stay closed
    /// after a live create and the reply must ask for the restart.
    #[tokio::test]
    async fn issue2416_owner_routes_need_the_restart_that_a_live_create_reports() {
        async fn call(state: &Arc<AppState>, method: &str, uri: &str) -> StatusCode {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {DURABLE}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(if method == "POST" {
                    "{}"
                } else {
                    ""
                }))
                .expect("request");
            router(Arc::clone(state))
                .oneshot(req)
                .await
                .expect("router answers")
                .status()
        }
        const OWNER_ROUTES: [(&str, &str); 3] = [
            ("GET", "/sync/devices"),
            ("POST", "/sync/devices/enroll"),
            ("GET", "/owner/machines"),
        ];

        let (state, first) = fresh_state().await;
        for body in ["{}", ""] {
            let r = post(&router(Arc::clone(&state)), Some(DURABLE), LOCAL, body).await;
            assert!(r.status.is_success(), "{}", r.json);
            assert_eq!(r.json["requires_restart"], true, "{}", r.json);
            for (method, uri) in OWNER_ROUTES {
                assert_eq!(
                    call(&state, method, uri).await,
                    StatusCode::CONFLICT,
                    "{uri}"
                );
            }
        }

        // A daemon that starts with the key that the live create wrote.
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["user.key", "owner.json"] {
            std::fs::copy(first.path().join(name), dir.path().join(name)).expect("copy");
        }
        let agent = Arc::new(
            crate::Agent::builder()
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(crate::identity::AgentKeypair::generate().expect("agent key"))
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_user_key_path(dir.path().join("user.key"))
                .with_identity_dir(dir.path())
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .build()
                .await
                .expect("offline agent"),
        );
        let started = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            agent,
        )
        .await
        .expect("state");
        assert!(
            started.owner_sync.is_some(),
            "owner sync runs from start-up"
        );
        for (method, uri) in OWNER_ROUTES {
            assert_eq!(call(&started, method, uri).await, StatusCode::OK, "{uri}");
        }
        let r = post(&router(Arc::clone(&started)), Some(DURABLE), LOCAL, "{}").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json);
        assert_eq!(r.json["requires_restart"], false, "{}", r.json);
    }

    #[tokio::test]
    async fn issue2416_from_seed_is_deterministic_and_mismatch_is_409() {
        let (state, _dir) = fresh_state().await;
        let app = router(state);
        let seed_a = "11".repeat(32);
        let seed_b = "22".repeat(32);
        let expected = crate::identity::UserKeypair::from_seed(&[0x11; 32]).expect("seed");
        let r = post(
            &app,
            Some(DURABLE),
            LOCAL,
            &serde_json::json!({ "from_seed": seed_a }).to_string(),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
        assert_eq!(
            r.json["user_id"],
            hex::encode(expected.user_id().as_bytes())
        );

        let same = post(
            &app,
            Some(DURABLE),
            LOCAL,
            &serde_json::json!({ "from_seed": seed_a }).to_string(),
        )
        .await;
        assert_eq!(same.status, StatusCode::OK, "{}", same.json);

        let other = post(
            &app,
            Some(DURABLE),
            LOCAL,
            &serde_json::json!({ "from_seed": seed_b }).to_string(),
        )
        .await;
        assert_eq!(other.status, StatusCode::CONFLICT, "{}", other.json);
        assert_eq!(other.json["error"], "owner_identity_mismatch");
        let g = get_user_id(&app).await;
        assert_eq!(g["user_id"], hex::encode(expected.user_id().as_bytes()));
    }

    #[tokio::test]
    async fn issue2416_human_name_is_stored_and_invalid_name_is_400() {
        let (state, _dir) = fresh_state().await;
        let app = router(Arc::clone(&state));
        let bad = post(
            &app,
            Some(DURABLE),
            LOCAL,
            &serde_json::json!({ "human_name": "bad\u{7}name" }).to_string(),
        )
        .await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST, "{}", bad.json);
        assert_eq!(bad.json["error"], "invalid_human_name");
        assert!(state.agent.user_id().is_none(), "nothing created on 400");

        let ok = post(
            &app,
            Some(DURABLE),
            LOCAL,
            &serde_json::json!({ "human_name": "  Ada  " }).to_string(),
        )
        .await;
        assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.json);
        assert_eq!(ok.json["human_name"], "Ada");
    }

    #[tokio::test]
    async fn issue2416_invalid_seed_unknown_field_and_rotation_are_400() {
        let (state, _dir) = fresh_state().await;
        let app = router(state);
        for body in [
            "{\"from_seed\":\"xyz\"}",
            "{\"from_seed\":1234}",
            "{\"from_seed\":\"abcd\"}",
        ] {
            let r = post(&app, Some(DURABLE), LOCAL, body).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}: {}", r.json);
            assert_eq!(r.json["error"], "invalid_seed", "{body}");
        }
        let r = post(&app, Some(DURABLE), LOCAL, "{\"rotate_owner\":true}").await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
        assert_eq!(r.json["error"], "rotation_not_supported");
        let r = post(&app, Some(DURABLE), LOCAL, "{\"surprise\":1}").await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
        assert_eq!(r.json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn issue2416_publish_in_announces_defaults_off() {
        let (state, _dir) = fresh_state().await;
        let app = router(Arc::clone(&state));
        let r = post(&app, Some(DURABLE), LOCAL, "{}").await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
        assert_eq!(r.json["publish_in_announces"], false);
        assert!(!state.agent.user_identity_consented());
        // Offline agent has no gossip runtime, so a requested consented
        // announce cannot publish; consent must stay off and the call
        // still succeeds idempotently.
        let r = post(
            &app,
            Some(DURABLE),
            LOCAL,
            "{\"publish_in_announces\":true}",
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json);
        assert_eq!(r.json["publish_in_announces"], false);
    }

    #[tokio::test]
    async fn issue2416_session_rider_and_missing_auth_are_refused() {
        let (state, _dir) = fresh_state().await;
        let session = state.sessions.issue();
        let app = router(Arc::clone(&state));
        let r = post(&app, Some(&session), LOCAL, "{}").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
        let r = post(&app, None, LOCAL, "{}").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.json);
        assert!(state.agent.user_id().is_none());
    }

    #[tokio::test]
    async fn issue2416_non_loopback_and_missing_connect_info_are_403_localhost_only() {
        let (state, _dir) = fresh_state().await;
        let app = router(Arc::clone(&state));
        let r = post(&app, Some(DURABLE), Some("192.0.2.10:40000"), "{}").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
        assert_eq!(r.json["error"], "localhost_only");
        let r = post(&app, Some(DURABLE), Some("[::ffff:192.0.2.10]:40000"), "{}").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
        assert_eq!(r.json["error"], "localhost_only");
        let r = post(&app, Some(DURABLE), None, "{}").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
        assert_eq!(r.json["error"], "localhost_only");
        let r = post(&app, Some(DURABLE), Some("[::1]:40000"), "{}").await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    }

    #[tokio::test]
    async fn issue2416_ipv4_mapped_loopback_is_localhost() {
        let (state, _dir) = fresh_state().await;
        let app = router(Arc::clone(&state));
        let r = post(&app, Some(DURABLE), Some("[::ffff:127.0.0.1]:40000"), "{}").await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    }

    #[tokio::test]
    async fn issue2416_bad_request_detail_never_echoes_body_values() {
        let (state, dir) = fresh_state().await;
        let app = router(state);
        for (body, code) in [
            ("{\"from_seed\":98765432109876543210}", "invalid_seed"),
            ("{\"from_seed\":\"xyz\"}", "invalid_seed"),
            ("{\"human_name\":424242}", "invalid_request"),
            ("{\"surprise\":\"leaky-value-123\"}", "invalid_request"),
            ("{\"from_seed\": ", "invalid_request"),
        ] {
            let r = post(&app, Some(DURABLE), LOCAL, body).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}: {}", r.json);
            assert_eq!(r.json["error"], code, "{body}: {}", r.json);
            let text = r.json.to_string();
            for leak in ["98765432109876543210", "424242", "leaky-value-123", "xyz"] {
                assert!(!text.contains(leak), "{body} leaked {leak}: {text}");
            }
        }
        assert!(!dir.path().join("user.key").exists());
    }

    #[tokio::test]
    async fn issue2416_fresh_rotate_lock_is_423() {
        let (state, dir) = fresh_state().await;
        let app = router(Arc::clone(&state));
        std::fs::write(dir.path().join("user.key.ownerlock"), b"").expect("lock");
        let r = post(&app, Some(DURABLE), LOCAL, "{}").await;
        assert_eq!(r.status, StatusCode::LOCKED, "{}", r.json);
        assert_eq!(r.json["error"], "owner_lock_busy");
        assert!(state.agent.user_id().is_none());
    }

    #[tokio::test]
    async fn issue2416_corrupt_owner_store_is_409() {
        let (state, dir) = fresh_state().await;
        let app = router(state);
        std::fs::write(dir.path().join("owner.json"), b"{not json").expect("owner");
        let r = post(&app, Some(DURABLE), LOCAL, "{}").await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json);
        assert_eq!(r.json["error"], "owner_store_corrupt");

        let (state, dir) = fresh_state().await;
        let app = router(state);
        std::fs::write(dir.path().join("user.key"), b"garbage").expect("key");
        let r = post(&app, Some(DURABLE), LOCAL, "{}").await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json);
        assert_eq!(r.json["error"], "owner_store_corrupt");
    }

    async fn rebuild_state(dir: &std::path::Path) -> Arc<AppState> {
        let agent = Arc::new(
            crate::Agent::builder()
                .with_machine_key(dir.join("machine.key"))
                .with_agent_key_path(dir.join("agent.key"))
                .with_agent_cert_path(dir.join("agent.cert"))
                .with_user_key_path(dir.join("user.key"))
                .with_identity_dir(dir)
                .with_contact_store_path(dir.join("contacts.json"))
                .with_peer_cache_disabled()
                .build()
                .await
                .expect("offline agent"),
        );
        crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(dir, agent)
            .await
            .expect("state")
    }

    #[tokio::test]
    async fn issue2416_refused_bound_owner_create_writes_nothing() {
        // A certificate-only device issued by owner A: creating a fresh
        // random owner, or importing a seed for owner B, is refused before
        // any key or owner record is written.
        // Start with a persisted agent key and no user key, then add an
        // owner-issued certificate and restart so the daemon is
        // certificate-only.
        let dir = tempfile::tempdir().expect("tempdir");
        let first = rebuild_state(dir.path()).await;
        let issuer = crate::identity::UserKeypair::from_seed(&[0x41; 32]).expect("issuer");
        let cert = crate::identity::AgentCertificate::issue(
            &issuer,
            first.agent.identity().agent_keypair(),
        )
        .expect("cert");
        crate::storage::save_agent_certificate_to(&cert, dir.path().join("agent.cert"))
            .await
            .expect("save cert");
        drop(first);
        let state = rebuild_state(dir.path()).await;
        assert!(
            state.agent.user_id().is_none(),
            "expected certificate-only start"
        );
        assert!(
            state.agent.agent_certificate().is_some(),
            "expected cert loaded"
        );
        let app = router(Arc::clone(&state));
        let seed_hex = "42".repeat(32);
        for body in [
            "{}".to_string(),
            serde_json::json!({ "from_seed": seed_hex }).to_string(),
        ] {
            let r = post(&app, Some(DURABLE), LOCAL, &body).await;
            assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json);
            assert_eq!(r.json["error"], "owner_identity_mismatch");
            assert!(
                !dir.path().join("user.key").exists(),
                "refused create wrote user.key"
            );
            assert!(
                !dir.path().join("owner.json").exists(),
                "refused create wrote owner.json"
            );
        }
        // The issuer's own seed is accepted and bound live.
        let issuer_hex = "41".repeat(32);
        let r = post(
            &app,
            Some(DURABLE),
            LOCAL,
            &serde_json::json!({ "from_seed": issuer_hex }).to_string(),
        )
        .await;
        assert!(r.status.is_success(), "{}", r.json);
        assert_eq!(r.json["user_id"], hex::encode(issuer.user_id().as_bytes()));
        assert_eq!(state.agent.user_id(), Some(issuer.user_id()));
    }

    #[tokio::test]
    async fn issue2416_bound_owner_with_unverifiable_cert_gets_cert_live() {
        // Daemon started with the owner key but an agent.cert whose
        // signature does not verify (load does not check signatures).
        // POST must issue a fresh certificate AND make it the live one.
        let dir = tempfile::tempdir().expect("tempdir");
        let first = rebuild_state(dir.path()).await;
        let app = router(Arc::clone(&first));
        let r = post(&app, Some(DURABLE), LOCAL, "{}").await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
        drop(app);
        drop(first);

        let cert_path = dir.path().join("agent.cert");
        let mut bytes = std::fs::read(&cert_path).expect("read cert");
        let n = bytes.len();
        bytes[n - 12] ^= 0xff;
        std::fs::write(&cert_path, &bytes).expect("corrupt cert");

        let state = rebuild_state(dir.path()).await;
        assert!(state.agent.user_id().is_some(), "owner key loaded");
        let before_ok = state
            .agent
            .agent_certificate()
            .is_some_and(|c| c.verify().is_ok());
        assert!(!before_ok, "corrupted cert must not verify at start");

        let app = router(Arc::clone(&state));
        let r = post(&app, Some(DURABLE), LOCAL, "{}").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json);
        assert_eq!(r.json["created"], false);
        assert_eq!(r.json["agent_certificate_issued"], true, "{}", r.json);
        let live = state.agent.agent_certificate().expect("live cert");
        assert!(live.verify().is_ok(), "live certificate must verify");
        assert_eq!(live.user_id().ok(), state.agent.user_id());
        let on_disk = crate::storage::load_agent_certificate_from(&cert_path)
            .await
            .expect("disk cert");
        assert!(on_disk.verify().is_ok(), "disk certificate rewritten");
    }

    #[tokio::test]
    async fn issue2416_existing_disk_owner_written_while_running_is_loaded_live() {
        // The CLI wrote a key while the daemon ran (old behaviour): the
        // endpoint returns that owner (200) and loads it live.
        let (state, dir) = fresh_state().await;
        let kp = crate::identity::UserKeypair::from_seed(&[0x33; 32]).expect("seed");
        crate::storage::save_user_keypair_to(&kp, dir.path().join("user.key"))
            .await
            .expect("write key");
        let app = router(Arc::clone(&state));
        let r = post(&app, Some(DURABLE), LOCAL, "{}").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json);
        assert_eq!(r.json["created"], false);
        assert_eq!(r.json["user_id"], hex::encode(kp.user_id().as_bytes()));
        assert_eq!(state.agent.user_id(), Some(kp.user_id()));
    }
}
