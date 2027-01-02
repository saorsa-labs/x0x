//! Opt-in authority key resend for active keyless TreeKEM seats (#3000).
//!
//! Disabled by default (`[groups] treekem_authority_key_resend = false`).
//! When enabled on an active authority holding the group's TreeKEM ratchet,
//! re-serves a live, non-stale staged Welcome (including one whose earlier
//! stream already emitted `Complete`) through the ADR 0107 guarded Welcome
//! stream, under strict per-seat and per-group rate limits and bounded
//! tracking tables.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use crate as x0x;
use crate::identity::AgentId;
use crate::server::state::AppState;

use super::{
    group_membership_lock_for_known_group, handle_welcome_fetch_request,
    join_artifact_serving_refusal, parse_agent_id_hex, purge_member_join_artifacts,
    welcome_epoch_is_stale, JoinArtifactRefusal, LogHexId, PENDING_WELCOME_TTL,
    WELCOME_FETCH_HANDLER_TIMEOUT,
};
#[cfg(test)]
use super::{handle_welcome_fetch_request_via, WelcomeBlobMessage};

pub(super) const AUTHORITY_KEY_RESEND_COOLDOWN: Duration = Duration::from_secs(60);
pub(super) const AUTHORITY_KEY_RESEND_WINDOW: Duration = Duration::from_secs(3600);
pub(super) const AUTHORITY_KEY_RESEND_MAX_PER_SEAT_WINDOW: usize = 3;
pub(super) const AUTHORITY_KEY_RESEND_MAX_PER_GROUP_WINDOW: usize = 16;
pub(super) const AUTHORITY_KEY_RESEND_MAX_TRACKED_SEATS: usize = 256;
pub(super) const AUTHORITY_KEY_RESEND_MAX_TRACKED_GROUPS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RateLimitRefusal {
    SeatCooldown,
    SeatWindowExceeded,
    GroupWindowExceeded,
    SeatTableFull,
    GroupTableFull,
}

#[derive(Debug, Default)]
pub(in crate::server) struct AuthorityKeyResendLimiter {
    per_seat: HashMap<(String, String), VecDeque<tokio::time::Instant>>,
    per_group: HashMap<String, VecDeque<tokio::time::Instant>>,
}

impl AuthorityKeyResendLimiter {
    pub(in crate::server) fn new() -> Self {
        Self::default()
    }

    fn prune_expired(&mut self, now: tokio::time::Instant) {
        self.per_seat.retain(|_, history| {
            while let Some(&oldest) = history.front() {
                if now.saturating_duration_since(oldest) >= AUTHORITY_KEY_RESEND_WINDOW {
                    history.pop_front();
                } else {
                    break;
                }
            }
            !history.is_empty()
        });
        self.per_group.retain(|_, history| {
            while let Some(&oldest) = history.front() {
                if now.saturating_duration_since(oldest) >= AUTHORITY_KEY_RESEND_WINDOW {
                    history.pop_front();
                } else {
                    break;
                }
            }
            !history.is_empty()
        });
    }

    /// Check per-seat cooldown, per-seat/per-group window caps, and table
    /// bounds, recording `now` only when every bound allows it. Fails closed
    /// when active tracking tables are full so distinct-key floods cannot
    /// flush live rate-limit history.
    pub(super) fn try_record(
        &mut self,
        group_id: &str,
        member_hex: &str,
        now: tokio::time::Instant,
    ) -> std::result::Result<(), RateLimitRefusal> {
        self.prune_expired(now);

        let seat_key = (group_id.to_string(), member_hex.to_string());
        if let Some(history) = self.per_seat.get(&seat_key) {
            if let Some(&last) = history.back() {
                if now.saturating_duration_since(last) < AUTHORITY_KEY_RESEND_COOLDOWN {
                    return Err(RateLimitRefusal::SeatCooldown);
                }
            }
            if history.len() >= AUTHORITY_KEY_RESEND_MAX_PER_SEAT_WINDOW {
                return Err(RateLimitRefusal::SeatWindowExceeded);
            }
        } else if self.per_seat.len() >= AUTHORITY_KEY_RESEND_MAX_TRACKED_SEATS {
            return Err(RateLimitRefusal::SeatTableFull);
        }

        if let Some(history) = self.per_group.get(group_id) {
            if history.len() >= AUTHORITY_KEY_RESEND_MAX_PER_GROUP_WINDOW {
                return Err(RateLimitRefusal::GroupWindowExceeded);
            }
        } else if self.per_group.len() >= AUTHORITY_KEY_RESEND_MAX_TRACKED_GROUPS {
            return Err(RateLimitRefusal::GroupTableFull);
        }

        self.per_seat.entry(seat_key).or_default().push_back(now);
        self.per_group
            .entry(group_id.to_string())
            .or_default()
            .push_back(now);
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn tracked_seat_count(&self) -> usize {
        self.per_seat.len()
    }

    #[cfg(test)]
    pub(super) fn tracked_group_count(&self) -> usize {
        self.per_group.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AuthorityKeyResendRefusal {
    UnknownGroup,
    NotTreeKemGroup,
    NotAuthority,
    AuthorityRevoked,
    AuthorityKeyless,
    InvalidTarget,
    SelfTarget,
    SeatNotActive,
    SeatBanned,
    SeatRevoked,
    RevocationResync,
    GroupWithdrawn,
    GroupQuarantined,
    NoEligibleAdmin,
    SeatIneligible(&'static str),
    NoStagedWelcome,
    StagedWelcomeStaleEpoch,
    AlreadyStreaming,
    AdmissionBusy,
    RateLimited(RateLimitRefusal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AuthorityKeyResendOutcome {
    Disabled,
    Resent {
        welcome_id: String,
        group_id: String,
        epoch: u64,
        byte_len: u64,
    },
    Refused(AuthorityKeyResendRefusal),
}

enum PrepareStop {
    Disabled,
    Refused(AuthorityKeyResendRefusal),
}

struct PreparedAuthorityKeyResend {
    target_agent: AgentId,
    welcome_id: String,
    welcome_group: String,
    epoch: u64,
    byte_len: u64,
    ticket: super::fair_admission::AdmissionTicket,
}

fn map_serving_refusal(refusal: JoinArtifactRefusal) -> AuthorityKeyResendRefusal {
    match refusal {
        JoinArtifactRefusal::UnknownGroup => AuthorityKeyResendRefusal::UnknownGroup,
        JoinArtifactRefusal::GroupWithdrawn => AuthorityKeyResendRefusal::GroupWithdrawn,
        JoinArtifactRefusal::GroupQuarantined => AuthorityKeyResendRefusal::GroupQuarantined,
        JoinArtifactRefusal::NotActive => AuthorityKeyResendRefusal::SeatNotActive,
        JoinArtifactRefusal::Banned => AuthorityKeyResendRefusal::SeatBanned,
        JoinArtifactRefusal::Revoked => AuthorityKeyResendRefusal::SeatRevoked,
        JoinArtifactRefusal::RevocationResync => AuthorityKeyResendRefusal::RevocationResync,
        JoinArtifactRefusal::NoEligibleAdmin => AuthorityKeyResendRefusal::NoEligibleAdmin,
        other => AuthorityKeyResendRefusal::SeatIneligible(other.reason()),
    }
}

/// Caller must hold the group's membership lock so authority checks, target
/// eligibility, staged-Welcome selection, and rate-limit recording linearize
/// with membership mutations (removals, bans, revocations, withdrawals).
async fn prepare_authority_key_resend_locked(
    state: &Arc<AppState>,
    group_key: &str,
    member_agent_id: &str,
) -> std::result::Result<PreparedAuthorityKeyResend, PrepareStop> {
    if !state.groups_config.treekem_authority_key_resend {
        return Err(PrepareStop::Disabled);
    }

    let (resolved_key, info) = {
        let groups = state.named_groups.read().await;
        match crate::server::resolve_group_entry_locked(&groups, group_key) {
            Some((key, info)) => (key.to_string(), info.clone()),
            None => {
                return Err(PrepareStop::Refused(
                    AuthorityKeyResendRefusal::UnknownGroup,
                ))
            }
        }
    };

    if info.secure_plane != x0x::mls::SecureGroupPlane::TreeKem {
        return Err(PrepareStop::Refused(
            AuthorityKeyResendRefusal::NotTreeKemGroup,
        ));
    }

    let local_agent = state.agent.agent_id();
    let local_hex = hex::encode(local_agent.as_bytes());
    let local_is_authority = info
        .caller_role(&local_hex)
        .is_some_and(|role| role.at_least(x0x::groups::GroupRole::Admin));
    if !local_is_authority {
        return Err(PrepareStop::Refused(
            AuthorityKeyResendRefusal::NotAuthority,
        ));
    }

    {
        let revocation_set = state.agent.revocation_set();
        let set = revocation_set.read().await;
        if set.is_agent_revoked(&local_agent) {
            return Err(PrepareStop::Refused(
                AuthorityKeyResendRefusal::AuthorityRevoked,
            ));
        }
        if set.revocation_resync_required() {
            return Err(PrepareStop::Refused(
                AuthorityKeyResendRefusal::RevocationResync,
            ));
        }
    }

    let names = [
        resolved_key.as_str(),
        info.stable_group_id(),
        info.mls_group_id.as_str(),
    ];
    let authority_holds_keys = {
        let trees = state.treekem_groups.read().await;
        names.iter().any(|name| trees.contains_key(*name))
    };
    if !authority_holds_keys {
        return Err(PrepareStop::Refused(
            AuthorityKeyResendRefusal::AuthorityKeyless,
        ));
    }

    let Ok(target_agent) = parse_agent_id_hex(member_agent_id) else {
        return Err(PrepareStop::Refused(
            AuthorityKeyResendRefusal::InvalidTarget,
        ));
    };
    let member_hex = hex::encode(target_agent.as_bytes());
    if member_hex == local_hex {
        return Err(PrepareStop::Refused(AuthorityKeyResendRefusal::SelfTarget));
    }

    if let Some(refusal) = join_artifact_serving_refusal(state, &resolved_key, &member_hex).await {
        if refusal.is_definitive() {
            purge_member_join_artifacts(state, &resolved_key, &member_hex).await;
        }
        return Err(PrepareStop::Refused(map_serving_refusal(refusal)));
    }

    let selected = {
        let welcomes = state.pending_welcomes.read().await;
        let live: Vec<_> = welcomes
            .iter()
            .filter(|(_, pending)| {
                pending.joiner_agent == member_hex
                    && names.contains(&pending.group_id.as_str())
                    && pending.created_at.elapsed() < PENDING_WELCOME_TTL
            })
            .collect();
        if live.is_empty() {
            return Err(PrepareStop::Refused(
                AuthorityKeyResendRefusal::NoStagedWelcome,
            ));
        }
        let fresh = live
            .into_iter()
            .filter(|(_, pending)| !welcome_epoch_is_stale(pending.epoch, info.secret_epoch))
            .max_by_key(|(_, pending)| pending.created_at);
        let Some((id, pending)) = fresh else {
            return Err(PrepareStop::Refused(
                AuthorityKeyResendRefusal::StagedWelcomeStaleEpoch,
            ));
        };
        (
            id.clone(),
            pending.group_id.clone(),
            pending.epoch,
            pending.bytes.len() as u64,
        )
    };
    let (welcome_id, welcome_group, epoch, byte_len) = selected;

    let streaming = state
        .pending_welcome_streams
        .lock()
        .await
        .as_ref()
        .is_some_and(|streams| streams.contains_key(&welcome_id));
    if streaming {
        return Err(PrepareStop::Refused(
            AuthorityKeyResendRefusal::AlreadyStreaming,
        ));
    }

    let Ok(ticket) = state
        .welcome_fetch_admission
        .try_admit(&welcome_id, &welcome_group)
    else {
        return Err(PrepareStop::Refused(
            AuthorityKeyResendRefusal::AdmissionBusy,
        ));
    };

    // Final fallible check: keep `pending.complete_sent` unchanged so every
    // subsequent `MemberJoined` replay stays routed through the rate-limited
    // resend path even if a resent stream fails before emitting `Complete`.
    let rate_limit = state
        .authority_key_resend
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .try_record(
            info.stable_group_id(),
            &member_hex,
            tokio::time::Instant::now(),
        );
    if let Err(reason) = rate_limit {
        drop(ticket);
        return Err(PrepareStop::Refused(
            AuthorityKeyResendRefusal::RateLimited(reason),
        ));
    }

    tracing::info!(
        group_id = %LogHexId::group(info.stable_group_id()),
        member = %LogHexId::agent(&member_hex),
        welcome_id = %LogHexId::new("welcome", &welcome_id),
        epoch,
        "opt-in authority key resend scheduled for active keyless TreeKEM seat"
    );

    Ok(PreparedAuthorityKeyResend {
        target_agent,
        welcome_id,
        welcome_group,
        epoch,
        byte_len,
        ticket,
    })
}

fn spawn_prepared_resend(
    state: &Arc<AppState>,
    prepared: PreparedAuthorityKeyResend,
) -> AuthorityKeyResendOutcome {
    let outcome = AuthorityKeyResendOutcome::Resent {
        welcome_id: prepared.welcome_id.clone(),
        group_id: prepared.welcome_group.clone(),
        epoch: prepared.epoch,
        byte_len: prepared.byte_len,
    };
    let task_state = Arc::clone(state);
    state.spawn_detached(async move {
        let _ticket = prepared.ticket;
        let _ = tokio::time::timeout(
            WELCOME_FETCH_HANDLER_TIMEOUT,
            handle_welcome_fetch_request(
                &task_state,
                &prepared.target_agent,
                prepared.welcome_group,
                prepared.welcome_id,
                None,
            ),
        )
        .await;
    });
    outcome
}

/// Active-replay hook called from `answer_active_member_joined_replay` while
/// the caller already holds the group's membership lock. The actual stream
/// runs in a detached task so it acquires the membership lock only after the
/// caller releases it.
pub(super) async fn try_resend_on_active_replay_locked(
    state: &Arc<AppState>,
    group_key: &str,
    member_agent_id: &str,
) -> AuthorityKeyResendOutcome {
    match prepare_authority_key_resend_locked(state, group_key, member_agent_id).await {
        Ok(prepared) => spawn_prepared_resend(state, prepared),
        Err(PrepareStop::Disabled) => AuthorityKeyResendOutcome::Disabled,
        Err(PrepareStop::Refused(reason)) => AuthorityKeyResendOutcome::Refused(reason),
    }
}

/// Opt-in authority key resend for one active keyless TreeKEM seat.
#[allow(dead_code)]
pub(super) async fn resend_treekem_keys_for_seat(
    state: &Arc<AppState>,
    group_key: &str,
    member_agent_id: &str,
) -> AuthorityKeyResendOutcome {
    if !state.groups_config.treekem_authority_key_resend {
        return AuthorityKeyResendOutcome::Disabled;
    }
    let Some(lock) = group_membership_lock_for_known_group(state, group_key).await else {
        return AuthorityKeyResendOutcome::Refused(AuthorityKeyResendRefusal::UnknownGroup);
    };
    let prepared = {
        let _membership_guard = lock.lock().await;
        prepare_authority_key_resend_locked(state, group_key, member_agent_id).await
    };
    match prepared {
        Ok(prepared) => spawn_prepared_resend(state, prepared),
        Err(PrepareStop::Disabled) => AuthorityKeyResendOutcome::Disabled,
        Err(PrepareStop::Refused(reason)) => AuthorityKeyResendOutcome::Refused(reason),
    }
}

/// Injectable-transport variant for deterministic unit testing.
#[cfg(test)]
pub(super) async fn resend_treekem_keys_for_seat_via<S, F>(
    state: &Arc<AppState>,
    group_key: &str,
    member_agent_id: &str,
    transport: S,
) -> AuthorityKeyResendOutcome
where
    S: FnMut(WelcomeBlobMessage) -> F + Send + 'static,
    F: std::future::Future<Output = std::result::Result<(), String>> + Send + 'static,
{
    if !state.groups_config.treekem_authority_key_resend {
        return AuthorityKeyResendOutcome::Disabled;
    }
    let Some(lock) = group_membership_lock_for_known_group(state, group_key).await else {
        return AuthorityKeyResendOutcome::Refused(AuthorityKeyResendRefusal::UnknownGroup);
    };
    let prepared = {
        let _membership_guard = lock.lock().await;
        prepare_authority_key_resend_locked(state, group_key, member_agent_id).await
    };
    match prepared {
        Ok(prepared) => {
            let outcome = AuthorityKeyResendOutcome::Resent {
                welcome_id: prepared.welcome_id.clone(),
                group_id: prepared.welcome_group.clone(),
                epoch: prepared.epoch,
                byte_len: prepared.byte_len,
            };
            let _ticket = prepared.ticket;
            handle_welcome_fetch_request_via(
                state,
                &prepared.target_agent,
                prepared.welcome_group,
                prepared.welcome_id,
                None,
                transport,
            )
            .await;
            outcome
        }
        Err(PrepareStop::Disabled) => AuthorityKeyResendOutcome::Disabled,
        Err(PrepareStop::Refused(reason)) => AuthorityKeyResendOutcome::Refused(reason),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;

    use super::*;
    use crate::server::routes::named_groups::{
        agent_treekem_seed, answer_active_member_joined_replay,
        group_membership_lock_for_known_group, now_millis_u64, stage_treekem_welcome,
        tests::secure_endpoint_test_state, WELCOME_RETAINED_EPOCH_WINDOW,
    };
    use x0x::identity::{AgentKeypair, MachineId};

    fn enable_opt_in(state: &mut Arc<AppState>) {
        Arc::get_mut(state)
            .expect("unique test AppState")
            .groups_config
            .treekem_authority_key_resend = true;
    }

    async fn seed_authority_treekem_group(
        state: &AppState,
        local_role: x0x::groups::GroupRole,
        install_ratchet: bool,
        members: &[&str],
    ) -> (String, x0x::groups::GroupInfo) {
        let local_agent = state.agent.agent_id();
        let local_hex = hex::encode(local_agent.as_bytes());
        let creator = if local_role == x0x::groups::GroupRole::Owner {
            local_agent
        } else {
            AgentId([0x42; 32])
        };
        let mut info = x0x::groups::GroupInfo::with_policy(
            "resend-test".to_string(),
            String::new(),
            creator,
            "ab".repeat(32),
            x0x::groups::GroupPolicy::default(),
        );
        info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
        if local_role != x0x::groups::GroupRole::Owner {
            info.add_member(local_hex.clone(), local_role, None, None);
        }
        for member in members {
            info.add_member(
                (*member).to_string(),
                x0x::groups::GroupRole::Member,
                None,
                None,
            );
        }
        info.genesis = Some(x0x::groups::state_commit::GroupGenesis::with_existing_id(
            "51".repeat(32),
            hex::encode(creator.as_bytes()),
            info.created_at,
            String::new(),
        ));
        let key = info.mls_group_id.clone();
        state
            .named_groups
            .write()
            .await
            .insert(key.clone(), info.clone());
        if install_ratchet {
            let group_bytes = hex::decode(&key).expect("hex mls id");
            let seed = agent_treekem_seed(&state.agent, &group_bytes);
            let tk = x0x::mls::TreeKemMlsGroup::create(group_bytes, local_agent, &seed)
                .expect("create treekem group");
            state
                .treekem_groups
                .write()
                .await
                .insert(key.clone(), Arc::new(tokio::sync::Mutex::new(tk)));
        }
        (key, info)
    }

    async fn stage_completed_welcome(
        state: &AppState,
        group_id: &str,
        member_hex: &str,
        epoch: u64,
    ) -> String {
        let welcome =
            stage_treekem_welcome(state, group_id, member_hex, vec![7, 8, 9, 10], epoch).await;
        if let Some(pending) = state
            .pending_welcomes
            .write()
            .await
            .get_mut(&welcome.welcome_id)
        {
            pending.complete_sent = true;
        }
        welcome.welcome_id
    }

    async fn wait_welcome_stream_done(state: &AppState, welcome_id: &str) {
        let handle = state
            .pending_welcome_streams
            .lock()
            .await
            .as_mut()
            .and_then(|streams| streams.remove(welcome_id));
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }

    fn recording_transport(
        frames: Arc<StdMutex<Vec<WelcomeBlobMessage>>>,
        state: Arc<AppState>,
    ) -> impl FnMut(
        WelcomeBlobMessage,
    ) -> futures::future::BoxFuture<'static, std::result::Result<(), String>>
           + Send
           + 'static {
        move |msg: WelcomeBlobMessage| {
            let frames = Arc::clone(&frames);
            let state = Arc::clone(&state);
            Box::pin(async move {
                if let WelcomeBlobMessage::Chunk {
                    ref welcome_id,
                    sequence,
                    ..
                } = msg
                {
                    if let Some(slot) = state.pending_welcome_acks.read().await.get(welcome_id) {
                        slot.record_ack(sequence);
                    }
                }
                frames.lock().unwrap_or_else(|p| p.into_inner()).push(msg);
                Ok(())
            })
        }
    }

    fn counting_transport(
        calls: Arc<AtomicUsize>,
    ) -> impl FnMut(WelcomeBlobMessage) -> futures::future::Ready<std::result::Result<(), String>>
           + Send
           + 'static {
        move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            futures::future::ready(Ok(()))
        }
    }

    async fn revoke_agent(state: &AppState, subject: &AgentKeypair) {
        let record = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::Agent(subject.agent_id()),
            subject.public_key(),
            subject.secret_key(),
            now_millis_u64() / 1_000,
            Some("test".to_string()),
        )
        .expect("sign revocation");
        let revocation_set = state.agent.revocation_set();
        assert!(revocation_set
            .write()
            .await
            .verify_and_insert(record, None)
            .expect("revocation verifies"));
    }

    #[tokio::test(start_paused = true)]
    async fn default_off_performs_no_resend_on_direct_call_or_active_replay() {
        let (state, _dir) = secure_endpoint_test_state().await.expect("state");
        assert!(!state.groups_config.treekem_authority_key_resend);

        let member = AgentId([0x11; 32]);
        let member_hex = hex::encode(member.as_bytes());
        let (key, info) = seed_authority_treekem_group(
            &state,
            x0x::groups::GroupRole::Owner,
            true,
            &[&member_hex],
        )
        .await;
        let welcome_id = stage_completed_welcome(&state, &key, &member_hex, 0).await;
        let calls = Arc::new(AtomicUsize::new(0));

        let outcome = resend_treekem_keys_for_seat_via(
            &state,
            &key,
            &member_hex,
            counting_transport(Arc::clone(&calls)),
        )
        .await;
        assert_eq!(outcome, AuthorityKeyResendOutcome::Disabled);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            state
                .authority_key_resend
                .lock()
                .expect("limiter")
                .tracked_seat_count(),
            0
        );

        let lock = group_membership_lock_for_known_group(&state, &key)
            .await
            .expect("group lock");
        let _guard = lock.lock().await;
        answer_active_member_joined_replay(
            &state,
            &key,
            &info,
            &member_hex,
            Some("attempt-off".to_string()),
            None,
        )
        .await;
        assert_eq!(state.welcome_fetch_admission.asked_total(), 0);
        assert!(state
            .pending_welcomes
            .read()
            .await
            .get(&welcome_id)
            .is_some_and(|pending| pending.complete_sent));
    }

    #[tokio::test(start_paused = true)]
    async fn opt_in_on_resends_for_active_keyless_seat_and_active_replay() {
        let (mut state, _dir) = secure_endpoint_test_state().await.expect("state");
        enable_opt_in(&mut state);

        let member = AgentId([0x22; 32]);
        let member_hex = hex::encode(member.as_bytes());
        assert!(state.agent.capability_store().insert(
            member,
            MachineId([0x23; 32]),
            x0x::dm::DmCapabilities::v1_gossip_ready(vec![9u8; 1184]),
            x0x::dm::now_unix_ms(),
        ));
        let (key, info) = seed_authority_treekem_group(
            &state,
            x0x::groups::GroupRole::Owner,
            true,
            &[&member_hex],
        )
        .await;
        let welcome_id = stage_completed_welcome(&state, &key, &member_hex, 0).await;

        let frames = Arc::new(StdMutex::new(Vec::new()));
        let outcome = resend_treekem_keys_for_seat_via(
            &state,
            &key,
            &member_hex,
            recording_transport(Arc::clone(&frames), Arc::clone(&state)),
        )
        .await;
        assert_eq!(
            outcome,
            AuthorityKeyResendOutcome::Resent {
                welcome_id: welcome_id.clone(),
                group_id: key.clone(),
                epoch: 0,
                byte_len: 4,
            }
        );
        wait_welcome_stream_done(&state, &welcome_id).await;

        let sent = frames.lock().expect("frames").clone();
        assert!(
            sent.iter()
                .any(|m| matches!(m, WelcomeBlobMessage::Offer { welcome_id: id, .. } if id == &welcome_id)),
            "expected Offer frame, got {sent:?}"
        );
        assert!(
            sent.iter()
                .any(|m| matches!(m, WelcomeBlobMessage::Chunk { welcome_id: id, .. } if id == &welcome_id)),
            "expected Chunk frame, got {sent:?}"
        );
        assert!(
            sent.iter()
                .any(|m| matches!(m, WelcomeBlobMessage::Complete { welcome_id: id } if id == &welcome_id)),
            "expected Complete frame, got {sent:?}"
        );

        // Advance past cooldown and verify active MemberJoined replay also triggers resend
        // while keeping `complete_sent = true`.
        assert!(state
            .pending_welcomes
            .read()
            .await
            .get(&welcome_id)
            .is_some_and(|pending| pending.complete_sent));
        tokio::time::advance(AUTHORITY_KEY_RESEND_COOLDOWN + Duration::from_secs(1)).await;

        let lock = group_membership_lock_for_known_group(&state, &key)
            .await
            .expect("group lock");
        let _guard = lock.lock().await;
        answer_active_member_joined_replay(
            &state,
            &key,
            &info,
            &member_hex,
            Some("attempt-on".to_string()),
            None,
        )
        .await;
        assert_eq!(state.welcome_fetch_admission.asked_total(), 2);
        assert!(state
            .pending_welcomes
            .read()
            .await
            .get(&welcome_id)
            .is_some_and(|pending| pending.complete_sent));
    }

    #[tokio::test(start_paused = true)]
    async fn incomplete_active_replay_resend_stays_rate_limited_on_immediate_repeat() {
        let (mut state, _dir) = secure_endpoint_test_state().await.expect("state");
        enable_opt_in(&mut state);

        let member = AgentId([0x29; 32]);
        let member_hex = hex::encode(member.as_bytes());
        let (key, info) = seed_authority_treekem_group(
            &state,
            x0x::groups::GroupRole::Owner,
            true,
            &[&member_hex],
        )
        .await;
        let welcome_id = stage_completed_welcome(&state, &key, &member_hex, 0).await;

        // Simulate a failed/incomplete resend stream (transport returns Err, so no
        // `Complete` is ever sent) and verify `complete_sent` remains `true`.
        let failing_calls = Arc::new(AtomicUsize::new(0));
        let failing_calls_clone = Arc::clone(&failing_calls);
        let first = resend_treekem_keys_for_seat_via(&state, &key, &member_hex, move |_| {
            failing_calls_clone.fetch_add(1, Ordering::SeqCst);
            futures::future::ready(Err("simulated transport failure".to_string()))
        })
        .await;
        assert!(matches!(first, AuthorityKeyResendOutcome::Resent { .. }));
        wait_welcome_stream_done(&state, &welcome_id).await;
        assert!(failing_calls.load(Ordering::SeqCst) >= 1);
        assert!(state
            .pending_welcomes
            .read()
            .await
            .get(&welcome_id)
            .is_some_and(|pending| pending.complete_sent));

        let asked_before_repeat = state.welcome_fetch_admission.asked_total();
        let lock = group_membership_lock_for_known_group(&state, &key)
            .await
            .expect("group lock");
        let _guard = lock.lock().await;

        // Direct locked hook must refuse with `SeatCooldown` rather than bypassing
        // the limiter through the uncompleted branch.
        let repeat_direct = try_resend_on_active_replay_locked(&state, &key, &member_hex).await;
        assert_eq!(
            repeat_direct,
            AuthorityKeyResendOutcome::Refused(AuthorityKeyResendRefusal::RateLimited(
                RateLimitRefusal::SeatCooldown
            ))
        );

        // And `answer_active_member_joined_replay` routes through the same
        // rate-limited path without spawning a stream or clearing `complete_sent`.
        answer_active_member_joined_replay(
            &state,
            &key,
            &info,
            &member_hex,
            Some("attempt-repeat".to_string()),
            None,
        )
        .await;
        assert!(state
            .pending_welcomes
            .read()
            .await
            .get(&welcome_id)
            .is_some_and(|pending| pending.complete_sent));
        assert_eq!(state.welcome_fetch_admission.in_flight(), 0);
        // Both checks above took and released an admission ticket before hitting
        // the rate limiter, and spawned zero new Welcome streams.
        assert_eq!(
            state.welcome_fetch_admission.asked_total(),
            asked_before_repeat + 2
        );
    }

    #[tokio::test(start_paused = true)]
    async fn refuses_non_authority_keyless_authority_and_revoked_authority() {
        let member = AgentId([0x31; 32]);
        let member_hex = hex::encode(member.as_bytes());
        let calls = Arc::new(AtomicUsize::new(0));

        // Plain Member is not an authority.
        {
            let (mut state, _dir) = secure_endpoint_test_state().await.expect("state");
            enable_opt_in(&mut state);
            let (key, _) = seed_authority_treekem_group(
                &state,
                x0x::groups::GroupRole::Member,
                true,
                &[&member_hex],
            )
            .await;
            stage_completed_welcome(&state, &key, &member_hex, 0).await;

            let outcome = resend_treekem_keys_for_seat_via(
                &state,
                &key,
                &member_hex,
                counting_transport(Arc::clone(&calls)),
            )
            .await;
            assert_eq!(
                outcome,
                AuthorityKeyResendOutcome::Refused(AuthorityKeyResendRefusal::NotAuthority)
            );
        }

        // Active Admin without local TreeKEM keys cannot resend.
        {
            let (mut state, _dir) = secure_endpoint_test_state().await.expect("state");
            enable_opt_in(&mut state);
            let (key, _) = seed_authority_treekem_group(
                &state,
                x0x::groups::GroupRole::Admin,
                false,
                &[&member_hex],
            )
            .await;
            stage_completed_welcome(&state, &key, &member_hex, 0).await;

            let outcome = resend_treekem_keys_for_seat_via(
                &state,
                &key,
                &member_hex,
                counting_transport(Arc::clone(&calls)),
            )
            .await;
            assert_eq!(
                outcome,
                AuthorityKeyResendOutcome::Refused(AuthorityKeyResendRefusal::AuthorityKeyless)
            );
        }

        // Revoked local authority is refused fail-closed.
        {
            let (mut state, _dir) = secure_endpoint_test_state().await.expect("state");
            enable_opt_in(&mut state);
            let (key, _) = seed_authority_treekem_group(
                &state,
                x0x::groups::GroupRole::Owner,
                true,
                &[&member_hex],
            )
            .await;
            stage_completed_welcome(&state, &key, &member_hex, 0).await;
            revoke_agent(&state, state.agent.identity().agent_keypair()).await;

            let outcome = resend_treekem_keys_for_seat_via(
                &state,
                &key,
                &member_hex,
                counting_transport(Arc::clone(&calls)),
            )
            .await;
            assert_eq!(
                outcome,
                AuthorityKeyResendOutcome::Refused(AuthorityKeyResendRefusal::AuthorityRevoked)
            );
        }

        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn refuses_removed_banned_revoked_and_stale_target_seats() {
        let calls = Arc::new(AtomicUsize::new(0));

        // Removed seat.
        {
            let (mut state, _dir) = secure_endpoint_test_state().await.expect("state");
            enable_opt_in(&mut state);
            let member = AgentId([0x41; 32]);
            let member_hex = hex::encode(member.as_bytes());
            let (key, mut info) = seed_authority_treekem_group(
                &state,
                x0x::groups::GroupRole::Owner,
                true,
                &[&member_hex],
            )
            .await;
            let welcome_id = stage_completed_welcome(&state, &key, &member_hex, 0).await;
            info.remove_member(&member_hex, None);
            state.named_groups.write().await.insert(key.clone(), info);

            let outcome = resend_treekem_keys_for_seat_via(
                &state,
                &key,
                &member_hex,
                counting_transport(Arc::clone(&calls)),
            )
            .await;
            assert_eq!(
                outcome,
                AuthorityKeyResendOutcome::Refused(AuthorityKeyResendRefusal::SeatNotActive)
            );
            assert!(!state
                .pending_welcomes
                .read()
                .await
                .contains_key(&welcome_id));
        }

        // Banned seat.
        {
            let (mut state, _dir) = secure_endpoint_test_state().await.expect("state");
            enable_opt_in(&mut state);
            let member = AgentId([0x42; 32]);
            let member_hex = hex::encode(member.as_bytes());
            let (key, mut info) = seed_authority_treekem_group(
                &state,
                x0x::groups::GroupRole::Owner,
                true,
                &[&member_hex],
            )
            .await;
            let welcome_id = stage_completed_welcome(&state, &key, &member_hex, 0).await;
            info.ban_member(&member_hex, None);
            state.named_groups.write().await.insert(key.clone(), info);

            let outcome = resend_treekem_keys_for_seat_via(
                &state,
                &key,
                &member_hex,
                counting_transport(Arc::clone(&calls)),
            )
            .await;
            assert_eq!(
                outcome,
                AuthorityKeyResendOutcome::Refused(AuthorityKeyResendRefusal::SeatBanned)
            );
            assert!(!state
                .pending_welcomes
                .read()
                .await
                .contains_key(&welcome_id));
        }

        // Revoked seat.
        {
            let (mut state, _dir) = secure_endpoint_test_state().await.expect("state");
            enable_opt_in(&mut state);
            let revoked_kp = AgentKeypair::generate().expect("kp");
            let member_hex = hex::encode(revoked_kp.agent_id().as_bytes());
            let (key, _) = seed_authority_treekem_group(
                &state,
                x0x::groups::GroupRole::Owner,
                true,
                &[&member_hex],
            )
            .await;
            let welcome_id = stage_completed_welcome(&state, &key, &member_hex, 0).await;
            revoke_agent(&state, &revoked_kp).await;

            let outcome = resend_treekem_keys_for_seat_via(
                &state,
                &key,
                &member_hex,
                counting_transport(Arc::clone(&calls)),
            )
            .await;
            assert_eq!(
                outcome,
                AuthorityKeyResendOutcome::Refused(AuthorityKeyResendRefusal::SeatRevoked)
            );
            assert!(!state
                .pending_welcomes
                .read()
                .await
                .contains_key(&welcome_id));
        }

        // Stale-epoch Welcome.
        {
            let (mut state, _dir) = secure_endpoint_test_state().await.expect("state");
            enable_opt_in(&mut state);
            let member = AgentId([0x43; 32]);
            let member_hex = hex::encode(member.as_bytes());
            let (key, mut info) = seed_authority_treekem_group(
                &state,
                x0x::groups::GroupRole::Owner,
                true,
                &[&member_hex],
            )
            .await;
            info.secret_epoch = 2 + WELCOME_RETAINED_EPOCH_WINDOW;
            state.named_groups.write().await.insert(key.clone(), info);
            stage_completed_welcome(&state, &key, &member_hex, 1).await;

            let outcome = resend_treekem_keys_for_seat_via(
                &state,
                &key,
                &member_hex,
                counting_transport(Arc::clone(&calls)),
            )
            .await;
            assert_eq!(
                outcome,
                AuthorityKeyResendOutcome::Refused(
                    AuthorityKeyResendRefusal::StagedWelcomeStaleEpoch
                )
            );
        }

        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn enforces_cooldown_window_caps_and_table_bounds() {
        let (mut state, _dir) = secure_endpoint_test_state().await.expect("state");
        enable_opt_in(&mut state);

        let member = AgentId([0x55; 32]);
        let member_hex = hex::encode(member.as_bytes());
        let (key, _) = seed_authority_treekem_group(
            &state,
            x0x::groups::GroupRole::Owner,
            true,
            &[&member_hex],
        )
        .await;
        let welcome_id = stage_completed_welcome(&state, &key, &member_hex, 0).await;

        for attempt in 0..AUTHORITY_KEY_RESEND_MAX_PER_SEAT_WINDOW {
            let frames = Arc::new(StdMutex::new(Vec::new()));
            let outcome = resend_treekem_keys_for_seat_via(
                &state,
                &key,
                &member_hex,
                recording_transport(Arc::clone(&frames), Arc::clone(&state)),
            )
            .await;
            assert!(
                matches!(outcome, AuthorityKeyResendOutcome::Resent { .. }),
                "attempt {attempt} should succeed: {outcome:?}"
            );
            wait_welcome_stream_done(&state, &welcome_id).await;

            // Immediate repeat within cooldown is refused.
            let repeat = resend_treekem_keys_for_seat_via(
                &state,
                &key,
                &member_hex,
                counting_transport(Arc::new(AtomicUsize::new(0))),
            )
            .await;
            assert_eq!(
                repeat,
                AuthorityKeyResendOutcome::Refused(AuthorityKeyResendRefusal::RateLimited(
                    RateLimitRefusal::SeatCooldown
                ))
            );

            tokio::time::advance(AUTHORITY_KEY_RESEND_COOLDOWN + Duration::from_secs(1)).await;
        }

        // Next attempt within the 1h window hits the per-seat window cap.
        let capped = resend_treekem_keys_for_seat_via(
            &state,
            &key,
            &member_hex,
            counting_transport(Arc::new(AtomicUsize::new(0))),
        )
        .await;
        assert_eq!(
            capped,
            AuthorityKeyResendOutcome::Refused(AuthorityKeyResendRefusal::RateLimited(
                RateLimitRefusal::SeatWindowExceeded
            ))
        );

        // Limiter unit checks for per-group cap and fail-closed table bounds.
        let mut limiter = AuthorityKeyResendLimiter::new();
        let t0 = tokio::time::Instant::now();
        for i in 0..AUTHORITY_KEY_RESEND_MAX_PER_GROUP_WINDOW {
            assert_eq!(limiter.try_record("g-cap", &format!("m-{i}"), t0), Ok(()));
        }
        assert_eq!(
            limiter.try_record("g-cap", "m-overflow", t0),
            Err(RateLimitRefusal::GroupWindowExceeded)
        );

        let mut seat_bounded = AuthorityKeyResendLimiter::new();
        for i in 0..AUTHORITY_KEY_RESEND_MAX_TRACKED_SEATS {
            let group = format!("g-{}", i / AUTHORITY_KEY_RESEND_MAX_PER_GROUP_WINDOW);
            assert_eq!(
                seat_bounded.try_record(&group, &format!("s-{i}"), t0),
                Ok(())
            );
        }
        assert_eq!(
            seat_bounded.tracked_seat_count(),
            AUTHORITY_KEY_RESEND_MAX_TRACKED_SEATS
        );
        assert_eq!(
            seat_bounded.try_record("g-fresh", "s-overflow", t0),
            Err(RateLimitRefusal::SeatTableFull)
        );
        // Advancing past the sliding window prunes expired entries and recovers.
        let t_after = t0 + AUTHORITY_KEY_RESEND_WINDOW + Duration::from_secs(1);
        assert_eq!(
            seat_bounded.try_record("g-fresh", "s-after", t_after),
            Ok(())
        );
        assert_eq!(seat_bounded.tracked_seat_count(), 1);
        assert_eq!(seat_bounded.tracked_group_count(), 1);

        let mut group_bounded = AuthorityKeyResendLimiter::new();
        for i in 0..AUTHORITY_KEY_RESEND_MAX_TRACKED_GROUPS {
            assert_eq!(
                group_bounded.try_record(&format!("grp-{i}"), "member-0", t0),
                Ok(())
            );
        }
        assert_eq!(
            group_bounded.tracked_group_count(),
            AUTHORITY_KEY_RESEND_MAX_TRACKED_GROUPS
        );
        assert_eq!(
            group_bounded.try_record("grp-overflow", "member-0", t0),
            Err(RateLimitRefusal::GroupTableFull)
        );
    }
}
