//! Shared inventory and read-only metadata scanner for `x0x` secret files
//! and directories.
//!
//! Both `x0x doctor` and daemon startup tightening consume this single list so
//! checks and repairs stay aligned across the data and identity directories.

use std::path::{Path, PathBuf};

#[cfg(any(unix, test))]
use std::collections::HashSet;
#[cfg(any(unix, test))]
use std::fs;
#[cfg(any(unix, test))]
use std::io;

/// Resolve the instance data directory inside `data_root`.
///
/// Matches the daemon and `DaemonClient` convention: `x0x` for the default
/// instance, `x0x-<name>` for a named instance.
pub(crate) fn instance_data_dir_in(data_root: &Path, name: Option<&str>) -> PathBuf {
    match name {
        Some(instance) => data_root.join(format!("x0x-{instance}")),
        None => data_root.join("x0x"),
    }
}

/// Resolve the default or named instance data directory from `dirs::data_dir()`.
pub(crate) fn resolve_instance_data_dir(name: Option<&str>) -> Option<PathBuf> {
    dirs::data_dir().map(|root| instance_data_dir_in(&root, name))
}

/// Secret files stored at the root of an instance data directory.
///
/// SQLite databases live in [`SQLITE_SECRET_DBS`] so their `-wal` and `-shm`
/// sidecars are always covered alongside the primary database file.
#[cfg(any(unix, test))]
pub(crate) const DATA_SECRET_FILES: &[&str] = &[
    "api-token",
    "rider-tokens.json",
    "harnesses.json",
    "wake-state.json",
    "profile.json",
    "owner.json",
    "contacts.json",
    "sticky-capabilities.json",
    "delegation-floors.json",
    "owner-cert-journal.jsonl",
    "named_groups.json",
    "home-suite-groups.json",
    "agent_kem.key",
    "user.key",
    "agent.key",
    "machine.key",
    "machine-kem.key",
    "agent.cert",
    "user-consent.bin",
    "revocations.bin",
    "revocations-v2.bin",
    "revocations-v3.bin",
    "revoked-machine-links.bin",
    "revocation-quarantine.bin",
    "share-grant-outbox.bin",
    "share-grants.bin",
    "share-grant-links.bin",
    "moves.bin",
    "move-bundles.bin",
    "placement-blobs.bin",
];

/// SQLite databases stored in the instance data directory root.
///
/// Each entry also covers its `-wal` and `-shm` sidecars via
/// [`sqlite_sidecar_paths`].
#[cfg(any(unix, test))]
pub(crate) const SQLITE_SECRET_DBS: &[&str] = &[
    "history.db",
    "dm_requests.db",
    "connect_requests.db",
    "rider_inbox.db",
    "direct_send_outbox.db",
    "webhook_state.db",
];

/// Secret files stored in an identity directory (`~/.x0x`, `~/.x0x-<name>`,
/// `<data_dir>/identity`, or a configured `identity_dir`).
#[cfg(any(unix, test))]
pub(crate) const IDENTITY_SECRET_FILES: &[&str] = &[
    "user.key",
    "agent.key",
    "machine.key",
    "machine-kem.key",
    "agent.cert",
    "owner.json",
    "user-consent.bin",
    "revocations.bin",
    "revocations-v2.bin",
    "revocations-v3.bin",
    "revoked-machine-links.bin",
    "revocation-quarantine.bin",
    "share-grant-outbox.bin",
    "share-grants.bin",
    "share-grant-links.bin",
    "owner-cert-journal.jsonl",
    "moves.bin",
    "move-bundles.bin",
    "placement-blobs.bin",
];

/// Secret files stored inside each `<data_dir>/harnesses/<label>/` directory.
#[cfg(any(unix, test))]
pub(crate) const HARNESS_SECRET_FILES: &[&str] =
    &["agent.key", "rider.token", "state.json", "pending-ack.json"];

/// Shared harness peer directory file under `<data_dir>/harnesses/`.
#[cfg(any(unix, test))]
pub(crate) const HARNESS_PEERS_FILE: &str = "peers.json";

/// Return the `-wal` and `-shm` sidecar paths associated with a SQLite DB.
#[cfg(any(unix, test))]
pub(crate) fn sqlite_sidecar_paths(db: &Path) -> [PathBuf; 2] {
    let mut wal = db.as_os_str().to_owned();
    wal.push("-wal");
    let mut shm = db.as_os_str().to_owned();
    shm.push("-shm");
    [PathBuf::from(wal), PathBuf::from(shm)]
}

/// Whether a file name in a data or identity directory is a secret sibling
/// (corrupt delegation-floor backup, quarantine copy, or format backup).
#[cfg(any(unix, test))]
pub(crate) fn is_secret_sibling_name(name: &str) -> bool {
    name.starts_with("delegation-floors.json.corrupt.")
        || name.contains(".quarantined-")
        || name.contains(".unsupported-1604-")
}

/// Resolve the default `x0x` identity home, honouring `X0X_HOME`.
///
/// In unit-test builds (`#[cfg(test)]`), never falls back to the user's real
/// home directory when `X0X_HOME` is unset or empty.
#[cfg(any(unix, test))]
pub(crate) fn resolve_default_identity_home() -> Option<PathBuf> {
    if let Ok(value) = std::env::var("X0X_HOME") {
        if !value.is_empty() {
            return Some(PathBuf::from(value));
        }
    }
    #[cfg(test)]
    {
        None
    }
    #[cfg(not(test))]
    {
        x0x_identity::storage::resolve_x0x_home(None, dirs::home_dir())
    }
}

/// Resolve the separate identity directory for `data_dir`, given `x0x_home`.
///
/// Maps `.../x0x` to `x0x_home` and `.../x0x-<instance>` to `.x0x-<instance>`
/// beside `x0x_home` (matching `x0x_identity::storage::resolve_x0x_instance_dir`).
#[cfg(any(unix, test))]
pub(crate) fn resolve_identity_dir_for_data_dir(
    data_dir: &Path,
    x0x_home: Option<&Path>,
) -> Option<PathBuf> {
    let home = x0x_home?;
    let name = data_dir.file_name()?.to_str()?;
    if name == "x0x" {
        return Some(home.to_path_buf());
    }
    let instance = name.strip_prefix("x0x-").filter(|s| !s.is_empty())?;
    x0x_identity::storage::resolve_x0x_instance_dir(Some(home.to_path_buf()), instance)
}

/// Resolve the separate identity directory for `data_dir` using
/// [`resolve_default_identity_home`].
#[cfg(any(unix, test))]
pub(crate) fn resolve_default_identity_dir_for_data_dir(data_dir: &Path) -> Option<PathBuf> {
    resolve_identity_dir_for_data_dir(data_dir, resolve_default_identity_home().as_deref())
}

/// Kind of filesystem entry seen during [`scan_secret_inventory`].
#[cfg(any(unix, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretEntryKind {
    Directory,
    File,
    Symlink,
}

/// Metadata-only record for one discovered secret file, directory, or symlink.
#[cfg(any(unix, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecretEntry {
    pub(crate) path: PathBuf,
    pub(crate) kind: SecretEntryKind,
    #[cfg(unix)]
    pub(crate) mode: u32,
}

/// Result of a metadata-only scan of secret paths under `data_dir` and
/// optional `identity_dir`.
#[cfg(any(unix, test))]
#[derive(Debug, Default)]
pub(crate) struct SecretInventoryScan {
    pub(crate) data_dir_present: bool,
    pub(crate) identity_dir_present: bool,
    pub(crate) entries: Vec<SecretEntry>,
    pub(crate) read_errors: Vec<(PathBuf, String)>,
}

#[cfg(any(unix, test))]
struct ScanCollector {
    seen_paths: HashSet<PathBuf>,
    seen_errors: HashSet<PathBuf>,
    entries: Vec<SecretEntry>,
    read_errors: Vec<(PathBuf, String)>,
}

#[cfg(any(unix, test))]
impl ScanCollector {
    fn new() -> Self {
        Self {
            seen_paths: HashSet::new(),
            seen_errors: HashSet::new(),
            entries: Vec::new(),
            read_errors: Vec::new(),
        }
    }

    fn record_error(&mut self, path: &Path, err: &io::Error) {
        if self.seen_errors.insert(path.to_path_buf()) {
            self.read_errors.push((path.to_path_buf(), err.to_string()));
        }
    }

    fn inspect_entry(&mut self, path: &Path) -> Option<SecretEntryKind> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return None,
            Err(err) => {
                self.record_error(path, &err);
                return None;
            }
        };
        let kind = if meta.file_type().is_symlink() {
            SecretEntryKind::Symlink
        } else if meta.is_dir() {
            SecretEntryKind::Directory
        } else {
            SecretEntryKind::File
        };
        if self.seen_paths.insert(path.to_path_buf()) {
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o777
            };
            self.entries.push(SecretEntry {
                path: path.to_path_buf(),
                kind,
                #[cfg(unix)]
                mode,
            });
        }
        Some(kind)
    }

    fn scan_secret_siblings(&mut self, dir: &Path) {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) => {
                self.record_error(dir, &err);
                return;
            }
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if is_secret_sibling_name(&name.to_string_lossy()) {
                self.inspect_entry(&entry.path());
            }
        }
    }

    fn scan_identity_dir(&mut self, dir: &Path) -> bool {
        match self.inspect_entry(dir) {
            None => false,
            Some(SecretEntryKind::Directory) => {
                for name in IDENTITY_SECRET_FILES {
                    self.inspect_entry(&dir.join(name));
                }
                self.scan_secret_siblings(dir);
                true
            }
            Some(SecretEntryKind::Symlink | SecretEntryKind::File) => true,
        }
    }

    fn scan_harnesses_dir(&mut self, dir: &Path) {
        if self.inspect_entry(dir) != Some(SecretEntryKind::Directory) {
            return;
        }
        self.inspect_entry(&dir.join(HARNESS_PEERS_FILE));
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) => {
                self.record_error(dir, &err);
                return;
            }
        };
        for entry in entries.flatten() {
            let child = entry.path();
            if self.inspect_entry(&child) == Some(SecretEntryKind::Directory) {
                for name in HARNESS_SECRET_FILES {
                    self.inspect_entry(&child.join(name));
                }
            }
        }
    }

    fn scan_direct_children(&mut self, dir: &Path) {
        if self.inspect_entry(dir) != Some(SecretEntryKind::Directory) {
            return;
        }
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) => {
                self.record_error(dir, &err);
                return;
            }
        };
        for entry in entries.flatten() {
            self.inspect_entry(&entry.path());
        }
    }

    fn scan_data_dir(&mut self, data_dir: &Path) -> bool {
        match self.inspect_entry(data_dir) {
            None => false,
            Some(SecretEntryKind::Symlink | SecretEntryKind::File) => true,
            Some(SecretEntryKind::Directory) => {
                for name in DATA_SECRET_FILES {
                    self.inspect_entry(&data_dir.join(name));
                }
                for db_name in SQLITE_SECRET_DBS {
                    let db_path = data_dir.join(db_name);
                    self.inspect_entry(&db_path);
                    for sidecar in sqlite_sidecar_paths(&db_path) {
                        self.inspect_entry(&sidecar);
                    }
                }
                self.scan_secret_siblings(data_dir);
                self.scan_identity_dir(&data_dir.join("identity"));
                self.scan_harnesses_dir(&data_dir.join("harnesses"));
                self.scan_direct_children(&data_dir.join("sync"));
                self.scan_direct_children(&data_dir.join("treekem"));
                true
            }
        }
    }
}

/// Inspect secret files and directories under `data_dir` (and `identity_dir`
/// when supplied) using `symlink_metadata` only.
///
/// Symlinks are recorded and never followed; file contents are never opened or
/// read.
#[cfg(any(unix, test))]
pub(crate) fn scan_secret_inventory(
    data_dir: &Path,
    identity_dir: Option<&Path>,
) -> SecretInventoryScan {
    let mut collector = ScanCollector::new();
    let data_dir_present = collector.scan_data_dir(data_dir);
    let identity_dir_present = match identity_dir {
        Some(id_dir) if id_dir == data_dir && data_dir_present => {
            // `DATA_SECRET_FILES` and `IDENTITY_SECRET_FILES` share most
            // entries; deduplication skips already-inspected paths.
            if collector.inspect_entry(id_dir) == Some(SecretEntryKind::Directory) {
                for name in IDENTITY_SECRET_FILES {
                    collector.inspect_entry(&id_dir.join(name));
                }
            }
            true
        }
        Some(id_dir) if id_dir == data_dir => false,
        Some(id_dir) => collector.scan_identity_dir(id_dir),
        None => false,
    };

    SecretInventoryScan {
        data_dir_present,
        identity_dir_present,
        entries: collector.entries,
        read_errors: collector.read_errors,
    }
}

/// Format a filesystem path for inclusion in a copy-pasteable shell `chmod`
/// command, single-quoting paths that contain spaces or shell metacharacters.
#[cfg(any(unix, test))]
pub(crate) fn format_shell_path(path: &Path) -> String {
    let raw = path.display().to_string();
    if !raw.is_empty()
        && raw.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ':' | '@' | ',')
        })
    {
        raw
    } else {
        let escaped = raw.replace('\'', "'\\''");
        format!("'{escaped}'")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_lists_contacts_sqlite_dbs_and_sidecars() {
        assert!(DATA_SECRET_FILES.contains(&"contacts.json"));
        assert!(DATA_SECRET_FILES.contains(&"api-token"));
        assert!(DATA_SECRET_FILES.contains(&"named_groups.json"));
        assert!(DATA_SECRET_FILES.contains(&"home-suite-groups.json"));

        for db in [
            "history.db",
            "dm_requests.db",
            "connect_requests.db",
            "rider_inbox.db",
            "direct_send_outbox.db",
            "webhook_state.db",
        ] {
            assert!(SQLITE_SECRET_DBS.contains(&db), "missing db {db}");
        }

        for id_file in [
            "user.key",
            "agent.key",
            "machine.key",
            "machine-kem.key",
            "agent.cert",
            "owner.json",
            "owner-cert-journal.jsonl",
            "moves.bin",
            "move-bundles.bin",
            "placement-blobs.bin",
            "revocation-quarantine.bin",
        ] {
            assert!(
                IDENTITY_SECRET_FILES.contains(&id_file),
                "missing identity file {id_file}"
            );
        }

        for harness_file in ["agent.key", "rider.token", "state.json", "pending-ack.json"] {
            assert!(HARNESS_SECRET_FILES.contains(&harness_file));
        }
        assert_eq!(HARNESS_PEERS_FILE, "peers.json");

        let sidecars = sqlite_sidecar_paths(Path::new("/tmp/x0x/history.db"));
        assert_eq!(
            sidecars,
            [
                PathBuf::from("/tmp/x0x/history.db-wal"),
                PathBuf::from("/tmp/x0x/history.db-shm"),
            ]
        );

        assert!(is_secret_sibling_name("delegation-floors.json.corrupt.123"));
        assert!(is_secret_sibling_name("revocations-v3.bin.quarantined-1"));
        assert!(is_secret_sibling_name(
            "home-suite-groups.json.unsupported-1604-deadbeef"
        ));
        assert!(!is_secret_sibling_name("daemon.log"));
    }

    #[test]
    fn instance_and_identity_path_resolution_honours_x0x_home_and_names() {
        let root = Path::new("/tmp/data-root");
        assert_eq!(
            instance_data_dir_in(root, None),
            PathBuf::from("/tmp/data-root/x0x")
        );
        assert_eq!(
            instance_data_dir_in(root, Some("alice")),
            PathBuf::from("/tmp/data-root/x0x-alice")
        );

        let x0x_home = Path::new("/tmp/custom-home/.x0x");
        assert_eq!(
            resolve_identity_dir_for_data_dir(&root.join("x0x"), Some(x0x_home)),
            Some(PathBuf::from("/tmp/custom-home/.x0x"))
        );
        assert_eq!(
            resolve_identity_dir_for_data_dir(&root.join("x0x-alice"), Some(x0x_home)),
            Some(PathBuf::from("/tmp/custom-home/.x0x-alice"))
        );
        assert_eq!(
            resolve_identity_dir_for_data_dir(&root.join("custom-dir"), Some(x0x_home)),
            None
        );
        assert_eq!(
            resolve_identity_dir_for_data_dir(&root.join("x0x"), None),
            None
        );
    }

    #[test]
    fn format_shell_path_quotes_spaces_and_leaves_plain_paths_unquoted() {
        assert_eq!(
            format_shell_path(Path::new("/tmp/x0x/api-token")),
            "/tmp/x0x/api-token"
        );
        assert_eq!(
            format_shell_path(Path::new(
                "/Users/a/Library/Application Support/x0x/api-token"
            )),
            "'/Users/a/Library/Application Support/x0x/api-token'"
        );
        assert_eq!(
            format_shell_path(Path::new("/tmp/it's/secret")),
            "'/tmp/it'\\''s/secret'"
        );
    }
}
