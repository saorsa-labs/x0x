//! Process-wide counters for the traffic x0x originates on a schedule, for
//! `GET /diagnostics/gossip` (`bandwidth`). They are local: nothing here is
//! sent to a peer.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::groups::CardSignerRole;

/// The counters. Every field only grows.
#[derive(Debug, Default)]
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

    /// The counters, grouped for `GET /diagnostics/gossip`.
    pub(crate) fn to_json(&self) -> serde_json::Value {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        serde_json::json!({
            "revocation_publishes": {
                "local": read(&self.revocation_publish_local),
                "heartbeat_change": read(&self.revocation_publish_heartbeat_change),
                "heartbeat_fallback": read(&self.revocation_publish_heartbeat_fallback),
                "snapshot_new": read(&self.revocation_publish_snapshot_new),
                "snapshot_reconnect": read(&self.revocation_publish_snapshot_reconnect),
                "snapshot_generation_bypass":
                    read(&self.revocation_publish_snapshot_generation_bypass),
            },
            "revocation_snapshots": {
                "sent": read(&self.snapshot_sent),
                "not_sent": read(&self.snapshot_not_sent),
                "aborted": read(&self.snapshot_aborted),
                "skipped_cooldown": read(&self.snapshot_skipped_cooldown),
                "bucket_empty": read(&self.snapshot_bucket_empty),
                "upload_fault": read(&self.snapshot_upload_fault),
                "never_admitted": read(&self.snapshot_never_admitted),
                "disconnected": read(&self.snapshot_disconnected),
            },
            "space_cards": {
                "published": {
                    "owner": read(&self.card_published_owner),
                    "delegated_admin": read(&self.card_published_delegated_admin),
                },
                "withheld": {
                    "undelegated_admin": read(&self.card_withheld_undelegated_admin),
                    "member": read(&self.card_withheld_member),
                    "non_member": read(&self.card_withheld_non_member),
                    "withdrawn_cutoff": read(&self.card_withheld_withdrawn_cutoff),
                },
                "refused_expired": read(&self.card_refused_expired),
            },
            "bootstrap_outbox": {
                "retries": read(&self.outbox_retries),
                "reconnect_retries": read(&self.outbox_reconnect_retries),
            },
            "capability_digest_extension": {
                "sent": read(&self.digest_extension_sent),
                "delayed": read(&self.digest_extension_delayed),
            },
        })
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
}
