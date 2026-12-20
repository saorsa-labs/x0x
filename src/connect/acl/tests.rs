//! Tests for connect::acl — the fail-closed load matrix (A) and loopback-only
//! target validation matrix (B). See ADR-0019 and `docs/connect-acl.md`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::Path;

use super::*;
use crate::exec::acl::{parse_agent_id, parse_machine_id};
use crate::server::InstanceName;

// ===========================================================================
// Matrix A — fail-closed load matrix (mirror exec::acl tests one-for-one)
// ===========================================================================

#[tokio::test]
async fn load_policy_missing_file_at_default_path_is_disabled() {
    // A path that definitely doesn't exist, loaded in DefaultPath mode ⇒ Disabled.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("no-such-connect-acl.toml");
    let policy = load_connect_policy(Some(&path), LoadMode::DefaultPath)
        .await
        .unwrap();
    assert!(!policy.enabled());
    if let ConnectPolicy::Disabled { reason, .. } = &policy {
        assert_eq!(reason, "acl_missing");
    } else {
        panic!("expected Disabled");
    }
}

#[tokio::test]
async fn load_policy_missing_file_at_explicit_path_is_hard_error() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("no-such-connect-acl.toml");
    let err = load_connect_policy(Some(&path), LoadMode::ExplicitPath)
        .await
        .unwrap_err();
    assert!(
        matches!(err, ConnectAclError::Missing(_)),
        "ExplicitPath missing ⇒ Missing: {err}"
    );
}

#[tokio::test]
async fn load_policy_malformed_toml_is_hard_error() {
    let path = Path::new("/tmp/x");
    let err = parse_connect_policy(path, 0, "this is not toml {{{").unwrap_err();
    assert!(
        matches!(err, ConnectAclError::Parse { .. }),
        "bad toml ⇒ Parse: {err}"
    );
}

#[test]
fn load_policy_missing_connect_section_is_disabled() {
    let policy = parse_connect_policy(Path::new("/tmp/x"), 0, "[other]\nfoo = 1\n").unwrap();
    if let ConnectPolicy::Disabled { reason, .. } = &policy {
        assert_eq!(reason, "missing_connect_section");
    } else {
        panic!("expected Disabled for missing [connect] section");
    }
}

#[test]
fn load_policy_enabled_false_is_disabled() {
    // enabled defaults to false, so an empty [connect] section disables.
    let policy = parse_connect_policy(Path::new("/tmp/x"), 0, "[connect]\n").unwrap();
    if let ConnectPolicy::Disabled { reason, .. } = &policy {
        assert_eq!(reason, "connect_disabled");
    } else {
        panic!("expected Disabled for enabled=false");
    }
    // explicit false too
    let policy =
        parse_connect_policy(Path::new("/tmp/x"), 0, "[connect]\nenabled = false\n").unwrap();
    assert!(!policy.enabled());
}

#[test]
fn load_policy_unknown_key_is_hard_error() {
    // deny_unknown_fields: a misspelled key must fail loudly.
    let err = parse_connect_policy(
        Path::new("/tmp/x"),
        0,
        "[connect]\nenabled = true\nenable = true\n", // typo: "enable"
    )
    .unwrap_err();
    assert!(
        matches!(err, ConnectAclError::Parse { .. }),
        "unknown field ⇒ Parse: {err}"
    );
}

#[test]
fn load_policy_unknown_key_in_entry_is_hard_error() {
    let err = parse_connect_policy(
        Path::new("/tmp/x"),
        0,
        "[connect]\nenabled = true\n\
         [[connect.allow]]\nagent_id = \"deadbeef\"\nmachine_id = \"deadbeef\"\n\
         targets = [\"127.0.0.1:22\"]\ntaregts = [\"x\"]\n", // typo
    )
    .unwrap_err();
    assert!(
        matches!(err, ConnectAclError::Parse { .. }),
        "unknown entry field ⇒ Parse: {err}"
    );
}

#[test]
fn default_connect_acl_path_returns_expected() {
    let p = default_connect_acl_path();
    let s = p.display().to_string();
    assert!(s.ends_with("connect-acl.toml"), "path: {s}");
}

#[test]
fn connect_policy_default_is_disabled() {
    // The embedded-serve default must be default-deny.
    let p = ConnectPolicy::default();
    assert!(!p.enabled());
    if let ConnectPolicy::Disabled { reason, .. } = &p {
        assert_eq!(reason, "no connect ACL configured");
    } else {
        panic!("default must be Disabled");
    }
}

#[test]
fn connect_policy_enabled_flag_and_path() {
    let p = ConnectPolicy::default();
    assert!(!p.enabled());
    assert_eq!(p.path(), default_connect_acl_path());
    let summary = p.summary();
    assert!(!summary.enabled);
    assert!(summary.disabled_reason.is_some());
}

// ===========================================================================
// Matrix B — loopback-only target validation (every non-loopback = hard error)
// ===========================================================================

fn assert_target_rejected(raw: &str) {
    let err = parse_target(raw).unwrap_err();
    // Sanity: the error message is non-empty and actionable.
    assert!(
        !err.is_empty(),
        "parse_target({raw:?}) rejected with empty message"
    );
}

#[test]
fn target_rejects_lan_and_public_addresses() {
    // Every one of these MUST be a load-time hard error.
    for bad in [
        "192.168.1.10:80",
        "10.0.0.1:22",
        "0.0.0.0:80",
        "8.8.8.8:53",
        "[::]:80",
        "[2001:db8::1]:443",
        "[fe80::1]:22",
    ] {
        assert_target_rejected(bad);
    }
}

#[test]
fn target_rejects_v4_mapped_ipv6() {
    // ::ffff:127.0.0.1 is not loopback under Ipv6Addr::is_loopback — fail-closed.
    let err = parse_target("[::ffff:127.0.0.1]:22").unwrap_err();
    assert!(
        err.contains("127.0.0.1:22") || err.contains("loopback"),
        "v4-mapped message should be actionable: {err}"
    );
}

#[test]
fn target_rejects_hostname_localhost() {
    // localhost does not parse as SocketAddr ⇒ removes the resolver from the TCB.
    let err = parse_target("localhost:22").unwrap_err();
    assert!(
        err.contains("numeric IP") || err.contains("hostname"),
        "hostname rejected: {err}"
    );
}

#[test]
fn target_rejects_port_zero() {
    let err = parse_target("127.0.0.1:0").unwrap_err();
    assert!(err.contains("port 0"), "port 0 rejected: {err}");
}

#[test]
fn target_rejects_leading_zero_octets() {
    // Rust's parser rejects leading-zero octets (octal ambiguity).
    assert_target_rejected("127.000.000.1:22");
}

#[test]
fn target_rejects_missing_port() {
    assert_target_rejected("127.0.0.1");
}

#[test]
fn target_rejects_empty_string() {
    assert_target_rejected("");
}

#[test]
fn target_rejects_empty_targets_list_at_load() {
    let id = "ab".repeat(32);
    let err = parse_connect_policy(
        Path::new("/tmp/x"),
        0,
        &format!(
            "[connect]\nenabled = true\n\
             [[connect.allow]]\nagent_id = \"{id}\"\nmachine_id = \"{id}\"\ntargets = []\n"
        ),
    )
    .unwrap_err();
    assert!(matches!(err, ConnectAclError::Invalid { .. }));
    assert!(format!("{err}").contains("at least one target"));
}

#[test]
fn target_accepts_valid_loopback_addresses() {
    // Accept side: these load successfully.
    assert!(parse_target("127.0.0.1:22").is_ok());
    assert!(parse_target("127.255.255.254:9").is_ok()); // all of 127.0.0.0/8
    assert!(parse_target("[::1]:8080").is_ok());
}

// ===========================================================================
// Matrix B continued — full-file load with valid loopback targets
// ===========================================================================

fn valid_agent_hex() -> String {
    // 64 hex chars (32 bytes) — a syntactically valid agent id.
    "ab".repeat(32)
}

#[test]
fn parse_loads_valid_loopback_acl() {
    let toml = format!(
        "[connect]\nenabled = true\n\
         [[connect.allow]]\n\
         description = \"laptop sshd\"\n\
         agent_id = \"{a}\"\n\
         machine_id = \"{m}\"\n\
         targets = [\"127.0.0.1:22\", \"[::1]:8080\"]\n",
        a = valid_agent_hex(),
        m = valid_agent_hex(),
    );
    let policy = parse_connect_policy(Path::new("/tmp/x"), 123, &toml).unwrap();
    let acl = match policy {
        ConnectPolicy::Enabled(a) => a,
        _ => panic!("expected Enabled"),
    };
    assert_eq!(acl.allow.len(), 1);
    assert_eq!(acl.allow[0].targets.len(), 2);
    assert_eq!(acl.loaded_at_unix_ms, 123);
    let summary = ConnectPolicy::Enabled(acl).summary();
    assert!(summary.enabled);
    assert_eq!(summary.target_entry_count, 2);
}

#[test]
fn parse_rejects_non_loopback_target_at_load() {
    let toml = format!(
        "[connect]\nenabled = true\n\
         [[connect.allow]]\nagent_id = \"{a}\"\nmachine_id = \"{m}\"\n\
         targets = [\"192.168.1.5:22\"]\n",
        a = valid_agent_hex(),
        m = valid_agent_hex(),
    );
    let err = parse_connect_policy(Path::new("/tmp/x"), 0, &toml).unwrap_err();
    assert!(matches!(err, ConnectAclError::Invalid { .. }));
}

#[test]
fn parse_rejects_bad_agent_hex_at_load() {
    let toml = "[connect]\nenabled = true\n\
         [[connect.allow]]\nagent_id = \"not-hex\"\nmachine_id = \"ab\"\n\
         targets = [\"127.0.0.1:22\"]\n";
    let err = parse_connect_policy(Path::new("/tmp/x"), 0, toml).unwrap_err();
    assert!(matches!(err, ConnectAclError::Invalid { .. }));
    assert!(format!("{err}").contains("agent_id"));
}

#[test]
fn is_loopback_factored_correctly() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    assert!(is_loopback(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    assert!(is_loopback(IpAddr::V4(Ipv4Addr::new(127, 255, 255, 254))));
    assert!(is_loopback(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!is_loopback(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(!is_loopback(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    // v4-mapped is NOT loopback
    let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001);
    assert!(!is_loopback(IpAddr::V6(mapped)));
}

// ===========================================================================
// is_allowed exact-triple matching
// ===========================================================================

#[test]
fn is_allowed_exact_triple_semantics() {
    let agent = parse_agent_id(&"ab".repeat(32)).unwrap();
    let machine = parse_machine_id(&"cd".repeat(32)).unwrap();
    let t22: SocketAddr = "127.0.0.1:22".parse().unwrap();
    let t23: SocketAddr = "127.0.0.1:23".parse().unwrap();
    let t_v6: SocketAddr = "[::1]:22".parse().unwrap();
    let acl = ConnectAcl {
        loaded_from: Path::new("/tmp/x").to_path_buf(),
        loaded_at_unix_ms: 0,
        allow: vec![ConnectAllowEntry {
            description: None,
            agent_id: agent,
            machine_id: machine,
            targets: vec![t22],
        }],
        owner_allow: Vec::new(),
        grant_allow: Vec::new(),
    };
    assert!(acl.is_allowed(&agent, &machine, &t22));
    // wrong port
    assert!(!acl.is_allowed(&agent, &machine, &t23));
    // v4 vs v6 are distinct grants
    assert!(!acl.is_allowed(&agent, &machine, &t_v6));
    // wrong pair
    let other_agent = parse_agent_id(&"99".repeat(32)).unwrap();
    assert!(!acl.is_allowed(&other_agent, &machine, &t22));
}

// ===========================================================================
// Matrix D — doc TOML examples parsed correctly
// ===========================================================================

/// The minimal ACL shown in `docs/connect-acl.md` must load as `Enabled`
/// with the expected entry and target counts.
#[test]
fn docs_minimal_acl_example_parses_correctly() {
    let agent_hex = "01".repeat(32);
    let machine_hex = "02".repeat(32);
    let text = format!(
        r#"
[connect]
enabled = true

[[connect.allow]]
description = "ops-laptop"
agent_id = "{agent_hex}"
machine_id = "{machine_hex}"
targets = ["127.0.0.1:22", "127.0.0.1:5900", "[::1]:8080"]
"#
    );
    let policy = parse_connect_policy(Path::new("connect-acl.toml"), 0, &text)
        .expect("docs minimal example must parse");
    let ConnectPolicy::Enabled(acl) = &policy else {
        panic!("expected Enabled policy");
    };
    assert_eq!(acl.allow.len(), 1, "one allow entry");
    assert_eq!(acl.allow[0].targets.len(), 3, "three targets");
    let agent = parse_agent_id(&agent_hex).unwrap();
    let machine = parse_machine_id(&machine_hex).unwrap();
    let t22: SocketAddr = "127.0.0.1:22".parse().unwrap();
    assert!(acl.is_allowed(&agent, &machine, &t22));
}

/// An unknown field in `[connect]` must be a hard parse error
/// (`deny_unknown_fields` — ADR-0019).
#[test]
fn unknown_field_in_connect_section_is_hard_error() {
    let text = r#"
[connect]
enabled = true
taregts = []
"#;
    let result = parse_connect_policy(Path::new("test.toml"), 0, text);
    assert!(result.is_err(), "misspelled field must be an error");
}

/// An unknown field in `[[connect.allow]]` must be a hard parse error.
#[test]
fn unknown_field_in_allow_entry_is_hard_error() {
    let agent_hex = "01".repeat(32);
    let machine_hex = "02".repeat(32);
    let text = format!(
        r#"
[connect]
enabled = true

[[connect.allow]]
agent_id = "{agent_hex}"
machine_id = "{machine_hex}"
targets = ["127.0.0.1:22"]
unknown_key = "surprise"
"#
    );
    let result = parse_connect_policy(Path::new("test.toml"), 0, &text);
    assert!(
        result.is_err(),
        "unknown field in allow entry must be an error"
    );
}

// ===========================================================================
// Plane-specific default path (#189)
// ===========================================================================

#[test]
fn default_connect_acl_path_for_is_plane_scoped_and_safe() {
    // A named instance gets its own default path in the same directory as the
    // base default, named connect-acl-<name>.toml.
    let name =
        InstanceName::try_from("testnet".to_owned()).expect("testnet is a valid instance name");
    let testnet = default_connect_acl_path_for(&name);
    let base = default_connect_acl_path();
    let base_dir = base
        .parent()
        .expect("base default connect-ACL path has a parent dir");
    assert_eq!(
        testnet.parent(),
        Some(base_dir),
        "named-instance default lives in the same dir as the base default"
    );
    assert!(
        testnet
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "connect-acl-testnet.toml"),
        "named-instance default must be connect-acl-<name>.toml, got {testnet:?}"
    );

    // The base default is unchanged for unnamed daemons.
    assert_ne!(base, testnet, "named and base defaults must differ");
    assert!(
        base.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "connect-acl.toml"),
        "base default must stay connect-acl.toml, got {base:?}"
    );
}

/// Path derivation is guarded by the `InstanceName` type, not a `debug_assert!`
/// that vanishes in release builds.
///
/// The path-injection vectors below cannot be constructed as an `InstanceName`
/// in ANY build profile — `TryFrom` validation is not `cfg(debug_assertions)`
/// gated — so they can never reach `default_connect_acl_path_for`. Path safety
/// is therefore the `&InstanceName` signature itself: the function is
/// statically impossible to call with a raw traversal string, which is why it
/// carries no internal assertion and stays correct in release builds.
#[test]
fn default_connect_acl_path_for_is_type_gated_not_debug_asserted() {
    // Premise: every path-injection vector is unconstructible in debug and
    // release alike, so none can reach the path function.
    for injection in &["/", "\\", "..", "../etc/passwd", "/etc/passwd"] {
        assert!(
            InstanceName::try_from((*injection).to_owned()).is_err(),
            "{injection:?}: must be unconstructible, else it could reach the path function"
        );
    }

    // Consequence: every constructible name maps to a well-formed path under
    // the base directory with the connect-acl-<name>.toml shape — no internal
    // assertion or validation required inside the path function. The names here
    // are deliberately distinct from the named-path test's "testnet" case.
    let base = default_connect_acl_path();
    let base_dir = base
        .parent()
        .expect("base default connect-ACL path has a parent dir");
    for raw in &["ci", "x0x-443", "ProdNode1", "build-"] {
        let name = InstanceName::try_from((*raw).to_owned())
            .unwrap_or_else(|e| panic!("{raw:?}: valid, got {e}"));
        let path = default_connect_acl_path_for(&name);
        assert_eq!(path.parent(), Some(base_dir), "{raw:?}: wrong directory");
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_else(|| panic!("{raw:?}: non-UTF-8 filename"));
        let expected = format!("connect-acl-{raw}.toml");
        assert_eq!(
            fname,
            expected.as_str(),
            "{raw:?}: filename must be connect-acl-<name>.toml"
        );
    }
}

#[tokio::test]
async fn load_policy_missing_plane_specific_default_is_disabled() {
    // #189: a named instance's plane-specific default, when missing, must be
    // Disabled (NOT a hard error) — matching the base default's fail-closed
    // behaviour so an unconfigured plane stays disabled.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("connect-acl-testnet.toml");
    let policy = load_connect_policy(Some(&path), LoadMode::DefaultPath)
        .await
        .unwrap();
    assert!(!policy.enabled());
    if let ConnectPolicy::Disabled { reason, .. } = &policy {
        assert_eq!(reason, "acl_missing");
    } else {
        panic!("expected Disabled for a missing plane-specific default");
    }
}

// ===========================================================================
// ADR-0070 §1 — `principal = "owner"` selector
// ===========================================================================

const OWNER_ENTRY_TOML: &str = "[connect]\nenabled = true\n\
     [[connect.allow]]\nprincipal = \"owner\"\ntargets = [\"127.0.0.1:22\"]\n";

#[test]
fn owner_principal_entry_parses_with_explicit_targets() {
    let policy = parse_connect_policy(Path::new("/tmp/x"), 0, OWNER_ENTRY_TOML).unwrap();
    let ConnectPolicy::Enabled(acl) = &policy else {
        panic!("expected Enabled");
    };
    assert!(acl.allow.is_empty(), "owner entry is not an exact pair");
    assert_eq!(acl.owner_allow.len(), 1);
    let t22: SocketAddr = "127.0.0.1:22".parse().unwrap();
    assert_eq!(acl.owner_allow[0].targets, vec![OwnerTarget::Exact(t22)]);
    assert_eq!(policy.summary().allow_entry_count, 1);
}

#[test]
fn owner_principal_matches_owner_trusted_pairs_only_and_exact_targets() {
    // WHY: the owner selector must never widen access to a non-owner pair
    // (owner_trusted = false) or to an unlisted port.
    let policy = parse_connect_policy(Path::new("/tmp/x"), 0, OWNER_ENTRY_TOML).unwrap();
    let ConnectPolicy::Enabled(acl) = &policy else {
        panic!("expected Enabled");
    };
    let agent = parse_agent_id(&"aa".repeat(32)).unwrap();
    let machine = parse_machine_id(&"bb".repeat(32)).unwrap();
    let t22: SocketAddr = "127.0.0.1:22".parse().unwrap();
    let t80: SocketAddr = "127.0.0.1:80".parse().unwrap();
    assert!(acl.is_allowed_for_principal(&agent, &machine, true, &t22));
    assert!(!acl.is_allowed_for_principal(&agent, &machine, false, &t22));
    assert!(!acl.is_allowed_for_principal(&agent, &machine, true, &t80));
    // The exact-pair API never sees owner entries.
    assert!(acl.entry_for(&agent, &machine).is_none());
    assert!(!acl.is_allowed(&agent, &machine, &t22));
}

#[test]
fn owner_principal_with_pair_ids_is_rejected() {
    // Mixing selectors is ambiguous; fail loudly rather than guess.
    let text = format!(
        "[connect]\nenabled = true\n[[connect.allow]]\nprincipal = \"owner\"\n\
         agent_id = \"{}\"\ntargets = [\"127.0.0.1:22\"]\n",
        "aa".repeat(32)
    );
    let err = parse_connect_policy(Path::new("/tmp/x"), 0, &text).unwrap_err();
    assert!(matches!(err, ConnectAclError::Invalid { .. }), "{err}");
}

#[test]
fn unknown_principal_is_rejected() {
    // An unrecognised selector must fail the load closed, never be ignored.
    // ("grant" is a real principal since ADR-0070 slice 3; see below.)
    for principal in ["nobody", "Owner", "anyone"] {
        let text = format!(
            "[connect]\nenabled = true\n[[connect.allow]]\nprincipal = \"{principal}\"\n\
             targets = [\"127.0.0.1:22\"]\n"
        );
        let err = parse_connect_policy(Path::new("/tmp/x"), 0, &text).unwrap_err();
        assert!(
            matches!(err, ConnectAclError::Invalid { .. }),
            "{principal}: {err}"
        );
    }
}

#[test]
fn grant_principal_entry_parses_into_grant_allow() {
    // ADR-0070 §2 (slice 3): "grant" was reserved in slice 1 and is now a
    // real selector. It must land in `grant_allow` only — never as an exact
    // pair or an owner entry — so a grant cannot widen either of those.
    let text = "[connect]\nenabled = true\n[[connect.allow]]\nprincipal = \"grant\"\n\
                targets = [\"127.0.0.1:22\"]\n";
    let policy = parse_connect_policy(Path::new("/tmp/x"), 0, text).unwrap();
    let ConnectPolicy::Enabled(acl) = &policy else {
        panic!("expected Enabled");
    };
    assert!(acl.allow.is_empty(), "grant entry is not an exact pair");
    assert!(
        acl.owner_allow.is_empty(),
        "grant entry is not an owner entry"
    );
    assert_eq!(acl.grant_allow.len(), 1);
    let t22: SocketAddr = "127.0.0.1:22".parse().unwrap();
    assert_eq!(acl.grant_allow[0].targets, vec![OwnerTarget::Exact(t22)]);
    assert_eq!(policy.summary().allow_entry_count, 1);
}

#[test]
fn entry_without_principal_or_ids_is_rejected() {
    let text = "[connect]\nenabled = true\n[[connect.allow]]\ntargets = [\"127.0.0.1:22\"]\n";
    let err = parse_connect_policy(Path::new("/tmp/x"), 0, text).unwrap_err();
    assert!(matches!(err, ConnectAclError::Invalid { .. }), "{err}");
}

#[test]
fn owner_principal_targets_stay_loopback_only() {
    let text = "[connect]\nenabled = true\n[[connect.allow]]\nprincipal = \"owner\"\n\
                targets = [\"10.0.0.1:22\"]\n";
    let err = parse_connect_policy(Path::new("/tmp/x"), 0, text).unwrap_err();
    assert!(matches!(err, ConnectAclError::Invalid { .. }), "{err}");
}

// ===========================================================================
// ADR-0074 Q4 — owner port ranges (SOCKS5 / slice 4)
// ===========================================================================

#[test]
fn owner_principal_accepts_loopback_port_range() {
    let text = "[connect]\nenabled = true\n\
         [[connect.allow]]\nprincipal = \"owner\"\n\
         targets = [\"127.0.0.1:8000-8090\", \"[::1]:9000-9002\"]\n";
    let policy = parse_connect_policy(Path::new("/tmp/x"), 0, text).unwrap();
    let ConnectPolicy::Enabled(acl) = &policy else {
        panic!("expected Enabled");
    };
    assert_eq!(acl.owner_allow.len(), 1);
    assert_eq!(
        acl.owner_allow[0].targets,
        vec![
            OwnerTarget::PortRange {
                ip: "127.0.0.1".parse().unwrap(),
                start: 8000,
                end: 8090,
            },
            OwnerTarget::PortRange {
                ip: "::1".parse().unwrap(),
                start: 9000,
                end: 9002,
            },
        ]
    );
    let agent = parse_agent_id(&"aa".repeat(32)).unwrap();
    let machine = parse_machine_id(&"bb".repeat(32)).unwrap();
    let allowed: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let edge_low: SocketAddr = "127.0.0.1:8000".parse().unwrap();
    let edge_high: SocketAddr = "127.0.0.1:8090".parse().unwrap();
    let denied: SocketAddr = "127.0.0.1:8091".parse().unwrap();
    let v6_ok: SocketAddr = "[::1]:9001".parse().unwrap();
    assert!(acl.is_allowed_for_principal(&agent, &machine, true, &allowed));
    assert!(acl.is_allowed_for_principal(&agent, &machine, true, &edge_low));
    assert!(acl.is_allowed_for_principal(&agent, &machine, true, &edge_high));
    assert!(!acl.is_allowed_for_principal(&agent, &machine, true, &denied));
    assert!(acl.is_allowed_for_principal(&agent, &machine, true, &v6_ok));
}

#[test]
fn grant_and_pair_principals_refuse_port_ranges() {
    for (label, text) in [
        (
            "grant",
            "[connect]\nenabled = true\n[[connect.allow]]\nprincipal = \"grant\"\n\
             targets = [\"127.0.0.1:8000-8090\"]\n",
        ),
        (
            "pair",
            &format!(
                "[connect]\nenabled = true\n[[connect.allow]]\n\
                 agent_id = \"{a}\"\nmachine_id = \"{m}\"\n\
                 targets = [\"127.0.0.1:8000-8090\"]\n",
                a = "aa".repeat(32),
                m = "bb".repeat(32),
            ),
        ),
    ] {
        let err = parse_connect_policy(Path::new("/tmp/x"), 0, text).unwrap_err();
        assert!(
            matches!(err, ConnectAclError::Invalid { .. }),
            "{label}: {err}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("port range") || msg.contains("numeric IP:port") || msg.contains("owner"),
            "{label}: unexpected message: {msg}"
        );
    }
}

#[test]
fn owner_port_range_rejects_non_loopback_and_inverted() {
    for text in [
        "[connect]\nenabled = true\n[[connect.allow]]\nprincipal = \"owner\"\n\
         targets = [\"192.168.1.5:8000-8090\"]\n",
        "[connect]\nenabled = true\n[[connect.allow]]\nprincipal = \"owner\"\n\
         targets = [\"127.0.0.1:8090-8000\"]\n",
        "[connect]\nenabled = true\n[[connect.allow]]\nprincipal = \"owner\"\n\
         targets = [\"127.0.0.1:0-10\"]\n",
    ] {
        let err = parse_connect_policy(Path::new("/tmp/x"), 0, text).unwrap_err();
        assert!(matches!(err, ConnectAclError::Invalid { .. }), "{err}");
    }
}

/// #2476 item 2: same-owner connect and exec stay opt-in. The docs must say
/// that owner setup writes no `principal = "owner"` ACL entry.
#[test]
fn issue2476_owner_acl_entry_documented_as_opt_in() {
    let connect_doc = include_str!("../../../docs/connect-acl.md");
    let exec_doc = include_str!("../../../docs/exec.md");
    assert!(
        connect_doc.contains("Same-owner connect is opt-in (#2476)")
            && connect_doc.contains(r#"never writes a `principal = "owner"` entry"#),
        "docs/connect-acl.md must document the owner connect entry as opt-in (#2476)"
    );
    assert!(
        exec_doc.contains("Same-owner exec is opt-in (#2476)")
            && exec_doc.contains(r#"Owner setup never writes a `principal = "owner"` entry"#),
        "docs/exec.md must document the owner exec entry as opt-in (#2476)"
    );
}
