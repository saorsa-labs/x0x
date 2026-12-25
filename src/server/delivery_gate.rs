//! #1229 stored-delivery refusal.
//!
//! Live pubsub drops a revoked or Blocked sender in `decode_for_delivery`.
//! Stored reads use the same agent checks. Direct-message replay also drops
//! a revoked originating machine and a revoked agent–machine binding, matching
//! live DM delivery.

use super::state::AppState;
use super::{parse_agent_id_hex, parse_machine_id_hex};
use crate::contacts::TrustLevel;
use crate::history::{HistoryRecord, Scope};

/// True when the revocation state is incomplete and requires a resync.
async fn revocation_resync_required(state: &AppState) -> bool {
    if state
        .agent
        .revocation_set()
        .read()
        .await
        .revocation_resync_required()
    {
        tracing::debug!("stored delivery skipped: revocation state requires resync");
        return true;
    }
    false
}

fn warn_unreadable_author(author_hex: &str, error: &str) {
    tracing::warn!(
        author = ?author_hex,
        %error,
        "stored delivery refused: sender id is unreadable"
    );
}

/// True when live pubsub delivery would drop this sender.
///
/// The check matches `decode_for_delivery`: a revocation resync hold, the
/// revocation set, then the contact store's revoked keys, then `Blocked`. An
/// author hex that does not decode to an agent id is refused, because no
/// revocation or block can be checked against it.
pub(in crate::server) async fn stored_sender_delivery_refused(
    state: &AppState,
    author_hex: &str,
) -> bool {
    if revocation_resync_required(state).await {
        return true;
    }
    let agent = match parse_agent_id_hex(author_hex) {
        Ok(agent) => agent,
        Err(error) => {
            warn_unreadable_author(author_hex, &error);
            return true;
        }
    };
    if state
        .agent
        .revocation_set()
        .read()
        .await
        .is_agent_revoked(&agent)
    {
        tracing::debug!(
            author = %author_hex,
            "stored delivery skipped: sender is revoked"
        );
        return true;
    }
    let contacts = state.contacts.read().await;
    if contacts.is_revoked(&agent) || contacts.trust_level(&agent) == TrustLevel::Blocked {
        tracing::debug!(
            author = %author_hex,
            "stored delivery skipped: sender is blocked"
        );
        return true;
    }
    false
}

/// True when a stored direct message must not be replayed.
///
/// Agent refusal matches pubsub delivery. A parsed `author_machine` is also
/// refused when that machine is revoked, or when the agent–machine binding
/// is revoked. That matches live DM delivery (`inbound_peer_revoked` and
/// the ADR-0043 pairing gate). An unparseable author is refused. A missing
/// author, or a missing or unparseable machine, is not a refusal by itself.
pub(in crate::server) async fn stored_dm_delivery_refused(
    state: &AppState,
    author_hex: Option<&str>,
    machine_hex: Option<&str>,
) -> bool {
    if revocation_resync_required(state).await {
        return true;
    }
    if let Some(author) = author_hex {
        if stored_sender_delivery_refused(state, author).await {
            return true;
        }
    }
    let Some(machine_hex) = machine_hex else {
        return false;
    };
    let Ok(machine) = parse_machine_id_hex(machine_hex) else {
        return false;
    };
    let set = state.agent.revocation_set();
    let revoked = set.read().await;
    if revoked.is_machine_revoked(&machine) {
        tracing::debug!(
            machine = %machine_hex,
            "stored DM skipped: originating machine is revoked"
        );
        return true;
    }
    if let Some(author_hex) = author_hex {
        if let Ok(author) = parse_agent_id_hex(author_hex) {
            if revoked.is_binding_revoked(&author, &machine) {
                tracing::debug!(
                    author = %author_hex,
                    machine = %machine_hex,
                    "stored DM skipped: agent-machine binding is revoked"
                );
                return true;
            }
        }
    }
    false
}

/// Verdict for stored-history delivery checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::server) enum DeliveryDecision {
    Allow,
    Refuse,
    ResyncHold,
}

/// Evaluate whether a stored history row may be delivered, keeping a
/// temporary `revocation_resync_required()` hold distinct from refusal. An
/// author that is present but unparseable is refused.
pub(in crate::server) async fn history_record_delivery_decision(
    state: &AppState,
    record: &HistoryRecord,
) -> DeliveryDecision {
    let parsed_author = record
        .author_agent
        .as_deref()
        .map(parse_agent_id_hex)
        .transpose();
    let author_agent = parsed_author.as_ref().ok().copied().flatten();
    let author_machine = if matches!(record.scope, Scope::Dm(_)) {
        record
            .author_machine
            .as_deref()
            .and_then(|hex| parse_machine_id_hex(hex).ok())
    } else {
        None
    };

    {
        let set = state.agent.revocation_set();
        let revoked = set.read().await;
        if revoked.revocation_resync_required() {
            tracing::debug!("stored delivery held: revocation state requires resync");
            return DeliveryDecision::ResyncHold;
        }
        if let Err(error) = &parsed_author {
            warn_unreadable_author(record.author_agent.as_deref().unwrap_or(""), error);
            return DeliveryDecision::Refuse;
        }
        if let Some(agent) = author_agent {
            if revoked.is_agent_revoked(&agent) {
                tracing::debug!(
                    author = record.author_agent.as_deref().unwrap_or(""),
                    "stored delivery skipped: sender is revoked"
                );
                return DeliveryDecision::Refuse;
            }
        }
        if let Some(machine) = author_machine {
            if revoked.is_machine_revoked(&machine) {
                tracing::debug!(
                    machine = record.author_machine.as_deref().unwrap_or(""),
                    "stored DM skipped: originating machine is revoked"
                );
                return DeliveryDecision::Refuse;
            }
            if let Some(agent) = author_agent {
                if revoked.is_binding_revoked(&agent, &machine) {
                    tracing::debug!(
                        author = record.author_agent.as_deref().unwrap_or(""),
                        machine = record.author_machine.as_deref().unwrap_or(""),
                        "stored DM skipped: agent-machine binding is revoked"
                    );
                    return DeliveryDecision::Refuse;
                }
            }
        }
    }

    if let Some(agent) = author_agent {
        let contacts = state.contacts.read().await;
        if contacts.is_revoked(&agent) || contacts.trust_level(&agent) == TrustLevel::Blocked {
            tracing::debug!(
                author = record.author_agent.as_deref().unwrap_or(""),
                "stored delivery skipped: sender is blocked"
            );
            return DeliveryDecision::Refuse;
        }
    }

    DeliveryDecision::Allow
}

/// True when a history read must hide this row.
///
/// Direct-message rows use [`stored_dm_delivery_refused`]. Every other scope
/// uses the agent check only, matching live pubsub delivery. A row with no
/// author stays.
pub(in crate::server) async fn history_record_delivery_refused(
    state: &AppState,
    record: &HistoryRecord,
) -> bool {
    !matches!(
        history_record_delivery_decision(state, record).await,
        DeliveryDecision::Allow
    )
}
