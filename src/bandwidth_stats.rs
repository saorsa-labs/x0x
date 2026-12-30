//! Process-wide counters for the traffic x0x originates on a schedule, for
//! `GET /diagnostics/gossip` (`bandwidth`). They are local: nothing here is
//! sent to a peer.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde::Serialize;

use crate::groups::CardSignerRole;

/// Why this daemon originated an identity-class gossip publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IdentityPublishTrigger {
    /// Scheduled periodic heartbeat timer tick.
    PeriodicHeartbeat,
    /// Startup join, delayed join reannounce, new/deferred gossip neighbour, or enrolled peer connect.
    OnConnect,
    /// Local reachability, relay address, auto-promote/demote, resume, or consent/cert change.
    OnChange,
    /// Explicit caller/API/pairing announce (`announce_identity`, `announce_user_identity`).
    Manual,
    /// Other identity-class origin publishes (announce blob requests/responses or fallback).
    Other,
}

const IDENTITY_RATE_WINDOW_SECS: u64 = 60;

/// The counters. Every field only grows.
#[derive(Debug)]
pub(crate) struct BandwidthStats {
    pub(crate) revocation_publish_local: AtomicU64,
    pub(crate) revocation_publish_heartbeat_change: AtomicU64,
    pub(crate) revocation_publish_heartbeat_fallback: AtomicU64,
    pub(crate) revocation_publish_snapshot_new: AtomicU64,
    pub(crate) revocation_publish_snapshot_reconnect: AtomicU64,
    pub(crate) revocation_publish_snapshot_generation_bypass: AtomicU64,
    pub(crate) snapshot_sent: AtomicU64,
    pub(crate) snapshot_not_sent: AtomicU64,
    pub(crate) snapshot_aborted: AtomicU64,
    pub(crate) snapshot_skipped_cooldown: AtomicU64,
    pub(crate) snapshot_bucket_empty: AtomicU64,
    pub(crate) snapshot_upload_fault: AtomicU64,
    pub(crate) snapshot_never_admitted: AtomicU64,
    pub(crate) snapshot_disconnected: AtomicU64,
    pub(crate) card_published_owner: AtomicU64,
    pub(crate) card_published_delegated_admin: AtomicU64,
    pub(crate) card_withheld_undelegated_admin: AtomicU64,
    pub(crate) card_withheld_member: AtomicU64,
    pub(crate) card_withheld_non_member: AtomicU64,
    /// Withdrawn cards not announced because the cutoff passed.
    pub(crate) card_withheld_withdrawn_cutoff: AtomicU64,
    /// Cards refused at ingest because they had already expired.
    pub(crate) card_refused_expired: AtomicU64,
    /// Cards refused at ingest because their timestamps were malformed or out of bounds.
    pub(crate) card_refused_invalid_timestamp: AtomicU64,
    /// Cards refused at ingest by authority, delegation, or revision rules.
    pub(crate) card_refused_authority: AtomicU64,
    /// Cards dropped because they did not map to the shard topic they arrived on.
    pub(crate) card_refused_shard_mismatch: AtomicU64,
    /// Cards refused because the signer already held its per-shard quota.
    pub(crate) card_refused_quota_refused: AtomicU64,
    pub(crate) outbox_retries: AtomicU64,
    /// Obligations made due at once because the member reconnected.
    pub(crate) outbox_reconnect_retries: AtomicU64,
    pub(crate) digest_extension_sent: AtomicU64,
    /// Request-triggered digest extensions put off to the next slot.
    pub(crate) digest_extension_delayed: AtomicU64,
    /// Outbound `x0x/caps/v1/request/targeted-v2` broadcasts suppressed by the negative cache.
    pub(crate) caps_targeted_neg_cache_hits: AtomicU64,
    /// Outbound `x0x/caps/v1/request/targeted-v2` attempts skipped due to backoff or cooldown.
    pub(crate) caps_targeted_backoff_skips: AtomicU64,
    /// No-reply / timeout outcomes recorded into the targeted-request negative cache.
    pub(crate) caps_targeted_neg_cache_misses_recorded: AtomicU64,
    /// Targeted-request negative-cache entries cleared on capability response or inbound contact.
    pub(crate) caps_targeted_neg_cache_clears: AtomicU64,
    /// Targeted-request negative-cache entries evicted to preserve bounded capacity.
    pub(crate) caps_targeted_neg_cache_evictions: AtomicU64,
    /// Identity-class publishes originated by periodic heartbeat ticks.
    pub(crate) identity_publish_periodic_heartbeat: AtomicU64,
    /// Identity-class publishes originated by peer/network connect or neighbour triggers.
    pub(crate) identity_publish_on_connect: AtomicU64,
    /// Identity-class publishes originated by local state/reachability/consent changes.
    pub(crate) identity_publish_on_change: AtomicU64,
    /// Identity-class publishes originated by explicit/manual callers.
    pub(crate) identity_publish_manual: AtomicU64,
    /// Identity-class publishes originated by other paths (e.g. announce blob traffic).
    pub(crate) identity_publish_other: AtomicU64,
    /// Monotonic origin for average and sliding-window origin-rate computation.
    origin: Instant,
    /// Current 60-second bucket index for lock-free recent-rate estimation.
    identity_rate_window_idx: AtomicU64,
    /// Identity publishes observed in `identity_rate_window_idx`.
    identity_rate_current_count: AtomicU64,
    /// Identity publishes observed in `identity_rate_window_idx - 1`.
    identity_rate_prev_count: AtomicU64,
}

impl Default for BandwidthStats {
    fn default() -> Self {
        Self {
            revocation_publish_local: AtomicU64::new(0),
            revocation_publish_heartbeat_change: AtomicU64::new(0),
            revocation_publish_heartbeat_fallback: AtomicU64::new(0),
            revocation_publish_snapshot_new: AtomicU64::new(0),
            revocation_publish_snapshot_reconnect: AtomicU64::new(0),
            revocation_publish_snapshot_generation_bypass: AtomicU64::new(0),
            snapshot_sent: AtomicU64::new(0),
            snapshot_not_sent: AtomicU64::new(0),
            snapshot_aborted: AtomicU64::new(0),
            snapshot_skipped_cooldown: AtomicU64::new(0),
            snapshot_bucket_empty: AtomicU64::new(0),
            snapshot_upload_fault: AtomicU64::new(0),
            snapshot_never_admitted: AtomicU64::new(0),
            snapshot_disconnected: AtomicU64::new(0),
            card_published_owner: AtomicU64::new(0),
            card_published_delegated_admin: AtomicU64::new(0),
            card_withheld_undelegated_admin: AtomicU64::new(0),
            card_withheld_member: AtomicU64::new(0),
            card_withheld_non_member: AtomicU64::new(0),
            card_withheld_withdrawn_cutoff: AtomicU64::new(0),
            card_refused_expired: AtomicU64::new(0),
            card_refused_invalid_timestamp: AtomicU64::new(0),
            card_refused_authority: AtomicU64::new(0),
            card_refused_shard_mismatch: AtomicU64::new(0),
            card_refused_quota_refused: AtomicU64::new(0),
            outbox_retries: AtomicU64::new(0),
            outbox_reconnect_retries: AtomicU64::new(0),
            digest_extension_sent: AtomicU64::new(0),
            digest_extension_delayed: AtomicU64::new(0),
            caps_targeted_neg_cache_hits: AtomicU64::new(0),
            caps_targeted_backoff_skips: AtomicU64::new(0),
            caps_targeted_neg_cache_misses_recorded: AtomicU64::new(0),
            caps_targeted_neg_cache_clears: AtomicU64::new(0),
            caps_targeted_neg_cache_evictions: AtomicU64::new(0),
            identity_publish_periodic_heartbeat: AtomicU64::new(0),
            identity_publish_on_connect: AtomicU64::new(0),
            identity_publish_on_change: AtomicU64::new(0),
            identity_publish_manual: AtomicU64::new(0),
            identity_publish_other: AtomicU64::new(0),
            origin: Instant::now(),
            identity_rate_window_idx: AtomicU64::new(0),
            identity_rate_current_count: AtomicU64::new(0),
            identity_rate_prev_count: AtomicU64::new(0),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RevocationPublishesSnapshot {
    pub(crate) local: u64,
    pub(crate) heartbeat_change: u64,
    pub(crate) heartbeat_fallback: u64,
    pub(crate) snapshot_new: u64,
    pub(crate) snapshot_reconnect: u64,
    pub(crate) snapshot_generation_bypass: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RevocationSnapshotsSnapshot {
    pub(crate) sent: u64,
    pub(crate) not_sent: u64,
    pub(crate) aborted: u64,
    pub(crate) skipped_cooldown: u64,
    pub(crate) bucket_empty: u64,
    pub(crate) upload_fault: u64,
    pub(crate) never_admitted: u64,
    pub(crate) disconnected: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SpaceCardPublishedSnapshot {
    pub(crate) owner: u64,
    pub(crate) delegated_admin: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SpaceCardWithheldSnapshot {
    pub(crate) undelegated_admin: u64,
    pub(crate) member: u64,
    pub(crate) non_member: u64,
    pub(crate) withdrawn_cutoff: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SpaceCardsSnapshot {
    pub(crate) published: SpaceCardPublishedSnapshot,
    pub(crate) withheld: SpaceCardWithheldSnapshot,
    pub(crate) refused_expired: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct BootstrapOutboxSnapshot {
    pub(crate) retries: u64,
    pub(crate) reconnect_retries: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CapabilityDigestExtensionSnapshot {
    pub(crate) sent: u64,
    pub(crate) delayed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CapabilityTargetedRequestsSnapshot {
    pub(crate) neg_cache_hits: u64,
    pub(crate) backoff_skips: u64,
    pub(crate) neg_cache_misses_recorded: u64,
    pub(crate) neg_cache_clears: u64,
    pub(crate) neg_cache_evictions: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct IdentityPublishesSnapshot {
    pub(crate) total: u64,
    pub(crate) periodic_heartbeat: u64,
    pub(crate) on_connect: u64,
    pub(crate) on_change: u64,
    pub(crate) manual: u64,
    pub(crate) other: u64,
    pub(crate) recent_per_minute: f64,
    pub(crate) avg_per_minute: f64,
}

/// Immutable snapshot of [`BandwidthStats`], serialized into `GET /diagnostics/gossip`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct BandwidthStatsSnapshot {
    pub(crate) revocation_publishes: RevocationPublishesSnapshot,
    pub(crate) revocation_snapshots: RevocationSnapshotsSnapshot,
    pub(crate) space_cards: SpaceCardsSnapshot,
    pub(crate) bootstrap_outbox: BootstrapOutboxSnapshot,
    pub(crate) capability_digest_extension: CapabilityDigestExtensionSnapshot,
    pub(crate) capability_targeted_requests: CapabilityTargetedRequestsSnapshot,
    pub(crate) identity_publishes: IdentityPublishesSnapshot,
}

static STATS: std::sync::LazyLock<BandwidthStats> =
    std::sync::LazyLock::new(BandwidthStats::default);

/// The process-wide counters.
pub(crate) fn stats() -> &'static BandwidthStats {
    &STATS
}

/// Add one to a counter.
pub(crate) fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

impl BandwidthStats {
    /// Count one public Space card that left this daemon or was withheld,
    /// by what the signer is in the Space.
    pub(crate) fn note_card(&self, role: CardSignerRole) {
        bump(match role {
            CardSignerRole::Owner => &self.card_published_owner,
            CardSignerRole::DelegatedAdmin => &self.card_published_delegated_admin,
            CardSignerRole::UndelegatedAdmin => &self.card_withheld_undelegated_admin,
            CardSignerRole::Member => &self.card_withheld_member,
            CardSignerRole::NonMember => &self.card_withheld_non_member,
        });
    }

    fn advance_identity_rate_window(&self, elapsed_secs: u64) -> u64 {
        let bucket = elapsed_secs / IDENTITY_RATE_WINDOW_SECS;
        loop {
            let cur = self.identity_rate_window_idx.load(Ordering::Acquire);
            if bucket <= cur {
                return elapsed_secs % IDENTITY_RATE_WINDOW_SECS;
            }
            if self
                .identity_rate_window_idx
                .compare_exchange(cur, bucket, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let prev = if bucket == cur + 1 {
                    self.identity_rate_current_count.swap(0, Ordering::AcqRel)
                } else {
                    self.identity_rate_current_count.store(0, Ordering::Release);
                    0
                };
                self.identity_rate_prev_count.store(prev, Ordering::Release);
                return elapsed_secs % IDENTITY_RATE_WINDOW_SECS;
            }
        }
    }

    /// Record one originated identity-class gossip publish attributed to `trigger`.
    pub(crate) fn record_identity_publish(&self, trigger: IdentityPublishTrigger) {
        let elapsed_secs = self.origin.elapsed().as_secs();
        self.record_identity_publish_at(trigger, elapsed_secs);
    }

    /// Deterministic clock seam for [`Self::record_identity_publish`].
    pub(crate) fn record_identity_publish_at(
        &self,
        trigger: IdentityPublishTrigger,
        elapsed_secs: u64,
    ) {
        bump(match trigger {
            IdentityPublishTrigger::PeriodicHeartbeat => &self.identity_publish_periodic_heartbeat,
            IdentityPublishTrigger::OnConnect => &self.identity_publish_on_connect,
            IdentityPublishTrigger::OnChange => &self.identity_publish_on_change,
            IdentityPublishTrigger::Manual => &self.identity_publish_manual,
            IdentityPublishTrigger::Other => &self.identity_publish_other,
        });
        let _ = self.advance_identity_rate_window(elapsed_secs);
        self.identity_rate_current_count
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Read a point-in-time snapshot of all bandwidth counters.
    pub(crate) fn snapshot(&self) -> BandwidthStatsSnapshot {
        self.snapshot_at(self.origin.elapsed().as_secs())
    }

    /// Deterministic clock seam for [`Self::snapshot`].
    pub(crate) fn snapshot_at(&self, elapsed_secs: u64) -> BandwidthStatsSnapshot {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let in_window_secs = self.advance_identity_rate_window(elapsed_secs);
        let cur_window = read(&self.identity_rate_current_count);
        let prev_window = read(&self.identity_rate_prev_count);
        let prev_weight =
            (IDENTITY_RATE_WINDOW_SECS - in_window_secs) as f64 / IDENTITY_RATE_WINDOW_SECS as f64;
        let recent_per_minute = cur_window as f64 + prev_window as f64 * prev_weight;

        let periodic_heartbeat = read(&self.identity_publish_periodic_heartbeat);
        let on_connect = read(&self.identity_publish_on_connect);
        let on_change = read(&self.identity_publish_on_change);
        let manual = read(&self.identity_publish_manual);
        let other = read(&self.identity_publish_other);
        let total = periodic_heartbeat
            .saturating_add(on_connect)
            .saturating_add(on_change)
            .saturating_add(manual)
            .saturating_add(other);
        let avg_per_minute = if total == 0 {
            0.0
        } else {
            (total as f64 * IDENTITY_RATE_WINDOW_SECS as f64) / elapsed_secs.max(1) as f64
        };

        BandwidthStatsSnapshot {
            revocation_publishes: RevocationPublishesSnapshot {
                local: read(&self.revocation_publish_local),
                heartbeat_change: read(&self.revocation_publish_heartbeat_change),
                heartbeat_fallback: read(&self.revocation_publish_heartbeat_fallback),
                snapshot_new: read(&self.revocation_publish_snapshot_new),
                snapshot_reconnect: read(&self.revocation_publish_snapshot_reconnect),
                snapshot_generation_bypass: read(
                    &self.revocation_publish_snapshot_generation_bypass,
                ),
            },
            revocation_snapshots: RevocationSnapshotsSnapshot {
                sent: read(&self.snapshot_sent),
                not_sent: read(&self.snapshot_not_sent),
                aborted: read(&self.snapshot_aborted),
                skipped_cooldown: read(&self.snapshot_skipped_cooldown),
                bucket_empty: read(&self.snapshot_bucket_empty),
                upload_fault: read(&self.snapshot_upload_fault),
                never_admitted: read(&self.snapshot_never_admitted),
                disconnected: read(&self.snapshot_disconnected),
            },
            space_cards: SpaceCardsSnapshot {
                published: SpaceCardPublishedSnapshot {
                    owner: read(&self.card_published_owner),
                    delegated_admin: read(&self.card_published_delegated_admin),
                },
                withheld: SpaceCardWithheldSnapshot {
                    undelegated_admin: read(&self.card_withheld_undelegated_admin),
                    member: read(&self.card_withheld_member),
                    non_member: read(&self.card_withheld_non_member),
                    withdrawn_cutoff: read(&self.card_withheld_withdrawn_cutoff),
                },
                refused_expired: read(&self.card_refused_expired),
            },
            bootstrap_outbox: BootstrapOutboxSnapshot {
                retries: read(&self.outbox_retries),
                reconnect_retries: read(&self.outbox_reconnect_retries),
            },
            capability_digest_extension: CapabilityDigestExtensionSnapshot {
                sent: read(&self.digest_extension_sent),
                delayed: read(&self.digest_extension_delayed),
            },
            capability_targeted_requests: CapabilityTargetedRequestsSnapshot {
                neg_cache_hits: read(&self.caps_targeted_neg_cache_hits),
                backoff_skips: read(&self.caps_targeted_backoff_skips),
                neg_cache_misses_recorded: read(&self.caps_targeted_neg_cache_misses_recorded),
                neg_cache_clears: read(&self.caps_targeted_neg_cache_clears),
                neg_cache_evictions: read(&self.caps_targeted_neg_cache_evictions),
            },
            identity_publishes: IdentityPublishesSnapshot {
                total,
                periodic_heartbeat,
                on_connect,
                on_change,
                manual,
                other,
                recent_per_minute,
                avg_per_minute,
            },
        }
    }

    /// The counters, grouped for `GET /diagnostics/gossip`.
    pub(crate) fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self.snapshot()).unwrap_or_else(|_| serde_json::json!({}))
    }
}

/// The traffic class of a gossip topic name.
fn topic_class(name: &str) -> &'static str {
    const PREFIXES: [(&str, &str); 11] = [
        ("x0x/caps/", "capabilities"),
        ("x0x.identity.", "identity"),
        ("x0x.machine.", "identity"),
        ("x0x.user.", "identity"),
        ("x0x/announce/", "identity"),
        ("x0x.rendezvous.", "rendezvous"),
        ("x0x.revocation.", "revocation"),
        ("x0x.discovery.groups", "space_cards"),
        ("x0x.directory.", "space_cards"),
        ("x0x/dm/", "direct_messages"),
        ("x0x.move.", "key_move"),
    ];
    PREFIXES
        .iter()
        .find(|(prefix, _)| name.starts_with(prefix))
        .map_or("other", |(_, class)| class)
}

/// Sum the `outbound_by_topic_named` rows of the egress diagnostics into
/// `{class: bytes}`. Presence beacons have no topic, so they are not here:
/// `pubsub_stages.outbound_by_kind` holds them.
pub(crate) fn outbound_bytes_by_class(rows: &serde_json::Value) -> BTreeMap<&'static str, u64> {
    let mut by_class = BTreeMap::new();
    for row in rows.as_array().into_iter().flatten() {
        let class = topic_class(row["name"].as_str().unwrap_or_default());
        let bytes: u64 = row["outbound"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(_, kind)| kind["bytes"].as_u64())
            .sum();
        let total: &mut u64 = by_class.entry(class).or_default();
        *total = total.saturating_add(bytes);
    }
    by_class
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_bytes_are_summed_by_topic_class() {
        let rows = serde_json::json!([
            {"name": crate::REVOCATION_TOPIC,
             "outbound": {"eager": {"msgs": 1, "bytes": 100}, "ihave": {"msgs": 1, "bytes": 5}}},
            {"name": crate::REVOCATION_V3_TOPIC, "outbound": {"eager": {"msgs": 1, "bytes": 10}}},
            {"name": crate::groups::topic_for(crate::groups::ShardKind::Id, 7),
             "outbound": {"eager": {"msgs": 1, "bytes": 7}}},
            {"name": "x0x.discovery.groups", "outbound": {"eager": {"msgs": 1, "bytes": 3}}},
            {"name": crate::dm_capability::DM_CAPABILITY_DIGEST_TOPIC,
             "outbound": {"eager": {"msgs": 1, "bytes": 2}}},
            {"name": "unknown-hex", "outbound": {"eager": {"msgs": 1, "bytes": 1}}},
        ]);
        assert_eq!(
            outbound_bytes_by_class(&rows),
            BTreeMap::from([
                ("revocation", 115),
                ("space_cards", 10),
                ("capabilities", 2),
                ("other", 1),
            ])
        );
        assert!(outbound_bytes_by_class(&serde_json::Value::Null).is_empty());
    }

    #[test]
    fn a_card_is_counted_under_its_signer_role() {
        let stats = BandwidthStats::default();
        for role in [
            CardSignerRole::Owner,
            CardSignerRole::Owner,
            CardSignerRole::DelegatedAdmin,
            CardSignerRole::UndelegatedAdmin,
            CardSignerRole::Member,
            CardSignerRole::NonMember,
        ] {
            stats.note_card(role);
        }
        let json = stats.to_json();
        assert_eq!(json["space_cards"]["published"]["owner"], 2);
        assert_eq!(json["space_cards"]["published"]["delegated_admin"], 1);
        assert_eq!(json["space_cards"]["withheld"]["undelegated_admin"], 1);
        assert_eq!(json["space_cards"]["withheld"]["member"], 1);
        assert_eq!(json["space_cards"]["withheld"]["non_member"], 1);
    }

    #[test]
    fn identity_publish_trigger_counters_and_rates_appear_in_snapshot_and_json() {
        let stats = BandwidthStats::default();

        // Bucket 0 (0..60s): record publishes across every trigger reason.
        stats.record_identity_publish_at(IdentityPublishTrigger::PeriodicHeartbeat, 10);
        stats.record_identity_publish_at(IdentityPublishTrigger::PeriodicHeartbeat, 20);
        stats.record_identity_publish_at(IdentityPublishTrigger::OnConnect, 25);
        stats.record_identity_publish_at(IdentityPublishTrigger::OnConnect, 25);
        stats.record_identity_publish_at(IdentityPublishTrigger::OnConnect, 26);
        stats.record_identity_publish_at(IdentityPublishTrigger::OnChange, 30);
        stats.record_identity_publish_at(IdentityPublishTrigger::Manual, 40);
        stats.record_identity_publish_at(IdentityPublishTrigger::Manual, 41);
        stats.record_identity_publish_at(IdentityPublishTrigger::Other, 50);

        let snap60 = stats.snapshot_at(60);
        assert_eq!(snap60.identity_publishes.periodic_heartbeat, 2);
        assert_eq!(snap60.identity_publishes.on_connect, 3);
        assert_eq!(snap60.identity_publishes.on_change, 1);
        assert_eq!(snap60.identity_publishes.manual, 2);
        assert_eq!(snap60.identity_publishes.other, 1);
        assert_eq!(snap60.identity_publishes.total, 9);
        assert!((snap60.identity_publishes.recent_per_minute - 9.0).abs() < f64::EPSILON);
        assert!((snap60.identity_publishes.avg_per_minute - 9.0).abs() < f64::EPSILON);

        // Halfway through bucket 1 (t=90s): 2 new publishes + 50% weight of bucket 0 (9).
        stats.record_identity_publish_at(IdentityPublishTrigger::OnConnect, 90);
        stats.record_identity_publish_at(IdentityPublishTrigger::OnChange, 90);
        let snap90 = stats.snapshot_at(90);
        assert_eq!(snap90.identity_publishes.total, 11);
        assert_eq!(snap90.identity_publishes.on_connect, 4);
        assert_eq!(snap90.identity_publishes.on_change, 2);
        assert!((snap90.identity_publishes.recent_per_minute - 6.5).abs() < 1e-9);

        // Two+ idle minutes later (t=240s): sliding recent rate decays to 0 while totals persist.
        let snap240 = stats.snapshot_at(240);
        assert_eq!(snap240.identity_publishes.total, 11);
        assert_eq!(snap240.identity_publishes.recent_per_minute, 0.0);
        assert!((snap240.identity_publishes.avg_per_minute - 2.75).abs() < 1e-9);

        // Serialized JSON (consumed by GET /diagnostics/gossip) exposes all trigger counters.
        let json = serde_json::to_value(&snap90).expect("snapshot json");
        assert_eq!(json["identity_publishes"]["total"], 11);
        assert_eq!(json["identity_publishes"]["periodic_heartbeat"], 2);
        assert_eq!(json["identity_publishes"]["on_connect"], 4);
        assert_eq!(json["identity_publishes"]["on_change"], 2);
        assert_eq!(json["identity_publishes"]["manual"], 2);
        assert_eq!(json["identity_publishes"]["other"], 1);
        assert!(json["identity_publishes"]["recent_per_minute"].is_number());
        assert!(json["identity_publishes"]["avg_per_minute"].is_number());
    }

    #[test]
    fn capability_targeted_request_counters_appear_in_snapshot_and_json() {
        let stats = BandwidthStats::default();
        bump(&stats.caps_targeted_neg_cache_hits);
        bump(&stats.caps_targeted_neg_cache_hits);
        bump(&stats.caps_targeted_backoff_skips);
        bump(&stats.caps_targeted_backoff_skips);
        bump(&stats.caps_targeted_backoff_skips);
        bump(&stats.caps_targeted_neg_cache_misses_recorded);
        bump(&stats.caps_targeted_neg_cache_clears);
        bump(&stats.caps_targeted_neg_cache_evictions);

        let snap = stats.snapshot_at(10);
        assert_eq!(snap.capability_targeted_requests.neg_cache_hits, 2);
        assert_eq!(snap.capability_targeted_requests.backoff_skips, 3);
        assert_eq!(
            snap.capability_targeted_requests.neg_cache_misses_recorded,
            1
        );
        assert_eq!(snap.capability_targeted_requests.neg_cache_clears, 1);
        assert_eq!(snap.capability_targeted_requests.neg_cache_evictions, 1);

        let json = stats.to_json();
        assert_eq!(json["capability_targeted_requests"]["neg_cache_hits"], 2);
        assert_eq!(json["capability_targeted_requests"]["backoff_skips"], 3);
        assert_eq!(
            json["capability_targeted_requests"]["neg_cache_misses_recorded"],
            1
        );
        assert_eq!(json["capability_targeted_requests"]["neg_cache_clears"], 1);
        assert_eq!(
            json["capability_targeted_requests"]["neg_cache_evictions"],
            1
        );
    }
}
