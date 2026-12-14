//! Parity tests pinning `docs/manifests/install-facts.json`, `SKILL.md`,
//! `.well-known/agent.json`, `scripts/install.sh`, and `x0x::dm::MAX_PAYLOAD_BYTES`.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;

fn repo_file(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

fn contains_flag_token(text: &str, flag: &str) -> bool {
    text.match_indices(flag).any(|(idx, _)| {
        let before_ok = idx == 0
            || !text[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-');
        let after_idx = idx + flag.len();
        let after_ok = after_idx == text.len()
            || !text[after_idx..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-');
        before_ok && after_ok
    })
}

fn parse_install_sh_flags(install_sh: &str) -> BTreeSet<String> {
    let start = install_sh
        .find("case \"$1\" in")
        .expect("scripts/install.sh must contain option case block");
    let rest = &install_sh[start..];
    let end = rest
        .find("esac")
        .expect("scripts/install.sh option case block must terminate with esac");
    let body = &rest[..end];

    let mut flags = BTreeSet::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if !trimmed.ends_with(')') || trimmed.starts_with('*') {
            continue;
        }
        let pattern = trimmed.trim_end_matches(')').trim();
        for alt in pattern.split('|') {
            let tok = alt.trim();
            if tok.starts_with('-') {
                let name = tok.split('=').next().unwrap_or(tok);
                flags.insert(name.to_string());
            }
        }
    }
    flags
}

#[test]
fn direct_message_payload_limit_matches_manifests_and_skill() {
    let facts: Value = serde_json::from_str(&repo_file("docs/manifests/install-facts.json"))
        .expect("docs/manifests/install-facts.json must be valid JSON");

    let facts_limit = facts["direct_send_max_payload_bytes"]
        .as_u64()
        .expect("direct_send_max_payload_bytes must be an unsigned integer");
    assert_eq!(x0x::dm::MAX_PAYLOAD_BYTES as u64, facts_limit);

    let agent_card_raw = repo_file(".well-known/agent.json");
    assert!(
        !agent_card_raw.contains("16 MB"),
        ".well-known/agent.json must not claim 16 MB DM payload limit"
    );
    let agent_card: Value =
        serde_json::from_str(&agent_card_raw).expect(".well-known/agent.json must be valid JSON");
    let dm_features = agent_card["capabilities"]
        .as_array()
        .expect("capabilities must be an array")
        .iter()
        .find(|cap| cap["type"].as_str() == Some("direct-messaging"))
        .and_then(|cap| cap["features"].as_array())
        .expect("direct-messaging capability must have features array");
    assert!(
        dm_features
            .iter()
            .any(|feat| feat.as_str() == Some("49,152 byte max payload (/direct/send)")),
        "direct-messaging features must declare \"49,152 byte max payload (/direct/send)\""
    );

    let skill_md = repo_file("SKILL.md");
    assert!(
        skill_md
            .lines()
            .any(|line| line.contains("/direct/send") && line.contains("49,152")),
        "SKILL.md must document the 49,152-byte /direct/send DM payload limit"
    );
}

#[test]
fn skill_md_and_install_facts_match_install_sh() {
    let facts: Value = serde_json::from_str(&repo_file("docs/manifests/install-facts.json"))
        .expect("docs/manifests/install-facts.json must be valid JSON");
    let install_sh = repo_file("scripts/install.sh");
    let skill_md = repo_file("SKILL.md");

    let sh_flags = parse_install_sh_flags(&install_sh);
    let fact_flags: BTreeSet<String> = facts["installer_flags"]
        .as_array()
        .expect("installer_flags must be an array")
        .iter()
        .map(|entry| {
            entry["flag"]
                .as_str()
                .expect("installer_flags item must have string flag")
                .to_string()
        })
        .collect();
    assert_eq!(
        fact_flags, sh_flags,
        "docs/manifests/install-facts.json flags must match scripts/install.sh"
    );

    for flag in &fact_flags {
        assert!(
            contains_flag_token(&skill_md, flag),
            "SKILL.md must document supported install.sh flag {flag}"
        );
    }

    let forbidden_flags = facts["forbidden_flags"]
        .as_array()
        .expect("forbidden_flags must be an array");
    for flag_val in forbidden_flags {
        let flag = flag_val
            .as_str()
            .expect("forbidden_flags entry must be string");
        assert!(
            !sh_flags.contains(flag),
            "scripts/install.sh must not support forbidden flag {flag}"
        );
        assert!(
            !contains_flag_token(&skill_md, flag),
            "SKILL.md must not document forbidden flag {flag}"
        );
    }

    assert!(
        skill_md.contains("<!-- BEGIN GENERATED: install -->")
            && skill_md.contains("<!-- END GENERATED: install -->"),
        "SKILL.md must contain generated install block markers"
    );
    assert!(
        !skill_md.contains("does **not** verify GPG signatures"),
        "SKILL.md must not falsely claim install.sh skips GPG verification"
    );
    assert!(
        skill_md.contains("ML-DSA-65") && skill_md.contains("GPG"),
        "SKILL.md must document both ML-DSA-65 manifest and GPG verification"
    );
    assert!(
        skill_md.contains("authorized") && skill_md.contains("--no-start"),
        "SKILL.md install section must preserve the human-authorization and --no-start guardrail"
    );
    assert!(
        !skill_md.contains("| sh"),
        "SKILL.md must not instruct pipe-to-shell"
    );
    assert!(
        !skill_md.contains("cargo add x0x"),
        "SKILL.md must not suggest stale crates.io `cargo add x0x` while publishing is paused (#2451)"
    );
}
