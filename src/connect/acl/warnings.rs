//! Advisory findings about a loaded connect ACL. They are logged and shown in
//! `/diagnostics/connect`; they never refuse a policy.

use std::path::Path;

use super::{ConnectPolicy, OwnerTarget};

/// Widest owner port range accepted without a warning.
const MAX_QUIET_RANGE_PORTS: u32 = 1024;

/// TCP ports this daemon itself listens on.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DaemonPorts {
    pub(crate) api: u16,
    pub(crate) socks: Option<u16>,
}

/// Findings for `policy` and the file it was loaded from.
pub(crate) fn connect_acl_warnings(policy: &ConnectPolicy, ports: DaemonPorts) -> Vec<String> {
    let warnings = target_warnings(policy, ports);
    #[cfg(unix)]
    let warnings = {
        // SAFETY: geteuid takes no arguments and cannot fail.
        let euid = unsafe { libc::geteuid() };
        // Root can rewrite any ACL anyway, and system links on the default
        // paths (macOS `/etc`) are root-owned.
        [warnings, file_warnings(policy.path(), &[0, euid])].concat()
    };
    warnings
}

fn target_warnings(policy: &ConnectPolicy, ports: DaemonPorts) -> Vec<String> {
    let ConnectPolicy::Enabled(acl) = policy else {
        return Vec::new();
    };
    let targets = acl
        .allow
        .iter()
        .flat_map(|e| e.targets.iter().copied().map(OwnerTarget::Exact))
        .chain(
            acl.owner_allow
                .iter()
                .chain(&acl.grant_allow)
                .flat_map(|e| e.targets.iter().cloned()),
        );
    let mut warnings = Vec::new();
    for target in targets {
        let (start, end) = match &target {
            OwnerTarget::Exact(addr) => (addr.port(), addr.port()),
            OwnerTarget::PortRange { start, end, .. } => (*start, *end),
        };
        let width = u32::from(end) - u32::from(start) + 1;
        if width > MAX_QUIET_RANGE_PORTS {
            warnings.push(format!(
                "target {target} spans {width} ports (more than {MAX_QUIET_RANGE_PORTS}); \
                 list only the ports you need"
            ));
        }
        for (service, port) in [("REST API", Some(ports.api)), ("SOCKS", ports.socks)] {
            let Some(port) = port.filter(|p| (start..=end).contains(p)) else {
                continue;
            };
            warnings.push(format!(
                "target {target} includes this daemon's own {service} port {port}; \
                 a forwarded peer reaches it as a local client"
            ));
        }
    }
    let mut seen = std::collections::HashSet::new();
    warnings.retain(|w| seen.insert(w.clone()));
    warnings
}

/// Permission and symlink-ownership findings. A missing file has none.
#[cfg(unix)]
fn file_warnings(path: &Path, trusted_uids: &[u32]) -> Vec<String> {
    use std::os::unix::fs::MetadataExt;

    let mut warnings = Vec::new();
    let Ok(metadata) = std::fs::metadata(path) else {
        return warnings;
    };
    let mode = metadata.mode() & 0o7777;
    let writers = match (mode & 0o020 != 0, mode & 0o002 != 0) {
        (true, true) => Some("group- and world-writable"),
        (true, false) => Some("group-writable"),
        (false, true) => Some("world-writable"),
        (false, false) => None,
    };
    if let Some(writers) = writers {
        warnings.push(format!(
            "ACL file {} is {writers} (mode {mode:04o}); other local users may be able to \
             grant themselves access, run `chmod go-w` on it",
            abbreviate_home(path)
        ));
    }
    if let Some((link, uid)) = foreign_symlink(path, trusted_uids) {
        warnings.push(format!(
            "ACL file {} is reached through symlink {} owned by another user (uid {uid}), \
             who can redirect it",
            abbreviate_home(path),
            abbreviate_home(&link)
        ));
    }
    warnings
}

/// First symlink on the way to `path`, in any component, whose owner is not
/// in `trusted_uids`.
#[cfg(unix)]
fn foreign_symlink(path: &Path, trusted_uids: &[u32]) -> Option<(std::path::PathBuf, u32)> {
    use std::os::unix::fs::MetadataExt;

    /// Matches the usual kernel limit on symlinks in one lookup.
    const MAX_LINKS: usize = 40;

    let mut current = std::path::absolute(path).ok()?;
    for _ in 0..MAX_LINKS {
        let mut prefixes: Vec<&Path> = current.ancestors().collect();
        prefixes.reverse();
        let (link, uid) = prefixes.into_iter().find_map(|prefix| {
            let metadata = std::fs::symlink_metadata(prefix).ok()?;
            metadata
                .is_symlink()
                .then(|| (prefix.to_path_buf(), metadata.uid()))
        })?;
        if !trusted_uids.contains(&uid) {
            return Some((link, uid));
        }
        let mut next = link.parent()?.join(std::fs::read_link(&link).ok()?);
        // `extend`, not `join`: joining an empty remainder would append a
        // trailing slash, which makes the next lstat follow the link.
        next.extend(current.strip_prefix(&link).ok()?.components());
        current = next;
    }
    None
}

/// `path` for display, with the home directory shown as `~`.
pub(crate) fn abbreviate_home(path: &Path) -> String {
    abbreviate_home_in(path, dirs::home_dir().as_deref())
}

fn abbreviate_home_in(path: &Path, home: Option<&Path>) -> String {
    // A home of `/` (or an empty one) would match every path.
    home.filter(|home| home.parent().is_some())
        .and_then(|home| path.strip_prefix(home).ok())
        .map_or_else(
            || path.display().to_string(),
            |rest| Path::new("~").join(rest).display().to_string(),
        )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::super::parse_connect_policy;
    use super::*;

    const PORTS: DaemonPorts = DaemonPorts {
        api: 12700,
        socks: Some(1080),
    };

    fn owner_warnings(target: &str) -> Vec<String> {
        entry_warnings("principal = \"owner\"", target, PORTS)
    }

    fn entry_warnings(selector: &str, target: &str, ports: DaemonPorts) -> Vec<String> {
        let text = format!(
            "[connect]\nenabled = true\n[[connect.allow]]\n{selector}\ntargets = [\"{target}\"]\n"
        );
        let policy = parse_connect_policy(Path::new("/test/acl.toml"), 0, &text)
            .expect("warnings never refuse a policy");
        assert!(policy.enabled());
        target_warnings(&policy, ports)
    }

    #[test]
    fn range_width_warns_only_above_1024_ports() {
        assert!(owner_warnings("127.0.0.1:20000-21023").is_empty());
        let warnings = owner_warnings("127.0.0.1:20000-21024");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("127.0.0.1:20000-21024 spans 1025 ports"),
            "{warnings:?}"
        );
    }

    #[test]
    fn full_range_warns_about_width_and_both_daemon_ports() {
        let warnings = owner_warnings("127.0.0.1:1-65535");
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(warnings[0].contains("spans 65535 ports"));
        assert!(warnings[1].contains("REST API port 12700"));
        assert!(warnings[2].contains("SOCKS port 1080"));
    }

    #[test]
    fn daemon_ports_match_at_range_edges_only_when_included() {
        assert_eq!(owner_warnings("127.0.0.1:12700-12710").len(), 1);
        assert_eq!(owner_warnings("[::1]:12690-12700").len(), 1);
        assert!(owner_warnings("127.0.0.1:12701-12710").is_empty());
        assert!(owner_warnings("127.0.0.1:12690-12699").is_empty());
    }

    #[test]
    fn exact_daemon_port_warns_for_every_entry_kind() {
        let id = "ab".repeat(32);
        let pair = format!("agent_id = \"{id}\"\nmachine_id = \"{id}\"");
        for selector in [
            pair.as_str(),
            "principal = \"owner\"",
            "principal = \"grant\"",
        ] {
            let api = entry_warnings(selector, "127.0.0.1:12700", PORTS);
            assert_eq!(api.len(), 1, "{selector}: {api:?}");
            assert!(api[0].contains("REST API port 12700"), "{api:?}");
            let socks = entry_warnings(selector, "127.0.0.1:1080", PORTS);
            assert_eq!(socks.len(), 1, "{selector}: {socks:?}");
            assert!(socks[0].contains("SOCKS port 1080"), "{socks:?}");
            assert!(entry_warnings(selector, "127.0.0.1:22", PORTS).is_empty());
        }
    }

    #[test]
    fn socks_off_and_disabled_policy_give_no_target_warnings() {
        let ports = DaemonPorts {
            socks: None,
            ..PORTS
        };
        assert!(entry_warnings("principal = \"owner\"", "127.0.0.1:1080", ports).is_empty());
        assert!(target_warnings(&ConnectPolicy::default(), PORTS).is_empty());
    }

    #[test]
    fn repeated_targets_warn_once() {
        assert_eq!(
            owner_warnings("127.0.0.1:12700\", \"127.0.0.1:12700").len(),
            1
        );
    }

    #[test]
    fn home_is_abbreviated_only_as_a_whole_component_prefix() {
        let home = Some(Path::new("/home/ann"));
        let show = |path: &str| abbreviate_home_in(Path::new(path), home);
        assert_eq!(show("/home/ann/.x0x/acl.toml"), "~/.x0x/acl.toml");
        assert_eq!(show("/home/anna/acl.toml"), "/home/anna/acl.toml");
        assert_eq!(show("/etc/x0x/acl.toml"), "/etc/x0x/acl.toml");
        for home in [None, Some(Path::new("/")), Some(Path::new(""))] {
            assert_eq!(
                abbreviate_home_in(Path::new("/etc/acl.toml"), home),
                "/etc/acl.toml"
            );
        }
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
        use std::path::PathBuf;

        struct Fixture {
            _dir: tempfile::TempDir,
            root: PathBuf,
            acl: PathBuf,
            uid: u32,
        }

        fn fixture(mode: u32) -> Fixture {
            let dir = tempfile::tempdir().unwrap();
            // Canonical, so the only symlinks are the ones a test creates.
            let root = dir.path().canonicalize().unwrap();
            let acl = root.join("connect-acl.toml");
            std::fs::write(&acl, "[connect]\nenabled = false\n").unwrap();
            std::fs::set_permissions(&acl, std::fs::Permissions::from_mode(mode)).unwrap();
            let uid = std::fs::metadata(&acl).unwrap().uid();
            Fixture {
                _dir: dir,
                root,
                acl,
                uid,
            }
        }

        #[test]
        fn only_group_or_world_writable_modes_warn() {
            for (mode, expected) in [
                (0o600, None),
                (0o644, None),
                (0o664, Some("is group-writable (mode 0664)")),
                (0o602, Some("is world-writable (mode 0602)")),
                (0o666, Some("is group- and world-writable (mode 0666)")),
            ] {
                let fx = fixture(mode);
                let warnings = file_warnings(&fx.acl, &[fx.uid]);
                match expected {
                    None => assert!(warnings.is_empty(), "{mode:o}: {warnings:?}"),
                    Some(text) => {
                        assert_eq!(warnings.len(), 1, "{mode:o}: {warnings:?}");
                        assert!(warnings[0].contains(text), "{warnings:?}");
                    }
                }
            }
        }

        #[test]
        fn missing_file_has_no_warnings() {
            let fx = fixture(0o600);
            assert!(file_warnings(&fx.root.join("absent.toml"), &[]).is_empty());
        }

        #[test]
        fn mode_is_checked_on_the_symlink_target() {
            let fx = fixture(0o666);
            let link = fx.root.join("link.toml");
            symlink(&fx.acl, &link).unwrap();
            assert_eq!(file_warnings(&link, &[fx.uid]).len(), 1);
        }

        #[test]
        fn symlink_warns_only_when_its_owner_is_not_trusted() {
            let fx = fixture(0o600);
            let link = fx.root.join("link.toml");
            symlink("connect-acl.toml", &link).unwrap();
            assert!(file_warnings(&link, &[fx.uid]).is_empty());

            let warnings = file_warnings(&link, &[fx.uid + 1]);
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(warnings[0].contains("owned by another user"));
            assert_eq!(
                foreign_symlink(&link, &[fx.uid + 1]),
                Some((link, fx.uid)),
                "the relative link itself is reported"
            );
            assert!(
                file_warnings(&fx.acl, &[fx.uid + 1]).is_empty(),
                "a direct path has no symlink to report"
            );
        }

        #[test]
        fn symlinked_parent_directory_is_reported() {
            let fx = fixture(0o600);
            let dir_link = fx.root.join("dir-link");
            symlink(&fx.root, &dir_link).unwrap();
            let through = dir_link.join("connect-acl.toml");
            assert_eq!(
                foreign_symlink(&through, &[fx.uid + 1]),
                Some((dir_link, fx.uid))
            );
            assert_eq!(foreign_symlink(&through, &[fx.uid]), None);
        }

        #[test]
        fn symlink_chains_are_followed_and_loops_end() {
            let fx = fixture(0o600);
            let second = fx.root.join("second");
            let first = fx.root.join("first");
            symlink(&fx.acl, &second).unwrap();
            symlink(&second, &first).unwrap();
            assert_eq!(foreign_symlink(&first, &[fx.uid]), None);

            let looped = fx.root.join("looped");
            symlink(&looped, &looped).unwrap();
            assert_eq!(foreign_symlink(&looped, &[fx.uid]), None);
            assert!(file_warnings(&looped, &[]).is_empty());
        }
    }
}
