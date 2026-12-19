//! Shared foreign-owner quarantine report and hook boundary for CLI and core.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::OnceLock;

/// Subdirectory under the daemon data directory holding Tier-1 owner-sync state.
pub const OWNER_SYNC_SUBDIR: &str = "sync";

/// Summary of foreign-owner sync entries quarantined during an owner change.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct QuarantineReport {
    /// Quarantine directory path when one or more items were moved.
    pub quarantine_dir: Option<PathBuf>,
    /// Number of register records moved.
    pub records_moved: usize,
    /// Number of device enrollments moved.
    pub enrollments_moved: usize,
    /// Number of pending profile-apply entries moved.
    pub pending_applies_moved: usize,
    /// Number of pending journal-intent entries moved.
    pub journal_intents_moved: usize,
}

impl QuarantineReport {
    /// Total number of quarantined items across all sync files.
    #[must_use]
    pub fn total_moved(&self) -> usize {
        self.records_moved
            + self.enrollments_moved
            + self.pending_applies_moved
            + self.journal_intents_moved
    }
}

/// Boxed future returned by the registered foreign-owner quarantine hook.
pub type QuarantineFuture<'a> =
    Pin<Box<dyn Future<Output = Result<QuarantineReport, String>> + Send + 'a>>;

/// Function pointer registered by core to execute foreign-owner sync quarantine.
pub type QuarantineHook = for<'a> fn(&'a Path, [u8; 32]) -> QuarantineFuture<'a>;

static QUARANTINE_HOOK: OnceLock<QuarantineHook> = OnceLock::new();

/// Register the core foreign-owner quarantine implementation.
pub fn register_quarantine_hook(hook: QuarantineHook) {
    let _ = QUARANTINE_HOOK.set(hook);
}

/// Quarantine foreign-owner sync state under `data_dir` for `new_owner_id`.
///
/// # Errors
///
/// Returns an error if the registered quarantine hook fails, or if sync state
/// exists on disk while no core quarantine handler has been registered.
pub async fn quarantine_foreign_owner_state(
    data_dir: &Path,
    new_owner_id: [u8; 32],
) -> Result<QuarantineReport, String> {
    if let Some(hook) = QUARANTINE_HOOK.get() {
        return hook(data_dir, new_owner_id).await;
    }
    if !data_dir.join(OWNER_SYNC_SUBDIR).exists() {
        return Ok(QuarantineReport::default());
    }
    Err("owner-sync quarantine handler is not registered".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_report_totals_and_serializes() {
        let report = QuarantineReport {
            quarantine_dir: Some(PathBuf::from("/tmp/sync/quarantine-1")),
            records_moved: 2,
            enrollments_moved: 1,
            pending_applies_moved: 3,
            journal_intents_moved: 4,
        };
        assert_eq!(report.total_moved(), 10);

        let value = serde_json::to_value(&report).expect("serialize quarantine report");
        assert_eq!(value["records_moved"], 2);
        assert_eq!(value["enrollments_moved"], 1);
        assert_eq!(value["pending_applies_moved"], 3);
        assert_eq!(value["journal_intents_moved"], 4);
        assert_eq!(value["quarantine_dir"], "/tmp/sync/quarantine-1");
    }
}
