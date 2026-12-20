//! #2653: durable DMs (the default) report `path: "gossip_inbox"` even when a
//! live direct connection to the recipient exists, because
//! `Agent::preferred_raw_attempt_allowed` refuses the preferred raw-QUIC
//! attempt whenever `require_durable_app_ack` is set (ADR-0030: durable ACK
//! semantics are only produced by the gossip inbox). That is by design, so
//! #2653 asks for docs wording: say durable sends use the gossip inbox by
//! design and name `observed_ack_ingress` as the field that shows how the
//! durable ACK came back. These tests pin that wording in the skill page,
//! the API reference and the `x0x direct send` help, so it cannot silently
//! drift back to leaving readers to infer that `gossip_inbox` means "no
//! direct connection".

use std::path::Path;

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn skill_messaging_says_durable_sends_use_the_gossip_inbox_by_design() {
    let doc = read("docs/skill/messaging.md");
    let doc = doc.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        doc.contains("Durable sends to another agent use the gossip inbox by design"),
        "#2653: docs/skill/messaging.md must say durable sends use the gossip inbox by design"
    );
    assert!(
        doc.contains("`path` is `gossip_inbox` even with a live direct connection"),
        "#2653: docs/skill/messaging.md must say path is gossip_inbox even with a live direct connection"
    );
    assert!(
        doc.contains("`observed_ack_ingress` shows how the ACK returned (#2653)"),
        "#2653: docs/skill/messaging.md must name observed_ack_ingress"
    );
}

#[test]
fn api_reference_says_durable_send_path_is_gossip_inbox_even_when_connected() {
    let doc = read("docs/api-reference.md");
    let start = doc
        .find("### Direct send ACK transport diagnostics")
        .expect("ACK transport diagnostics section present");
    let section = &doc[start..];
    let end = section[4..]
        .find("\n### ")
        .map(|i| i + 4)
        .unwrap_or(section.len());
    let section = &section[..end];
    // Help text and docs wrap lines; compare on normalised whitespace.
    let section = section.split_whitespace().collect::<Vec<_>>().join(" ");
    for needle in [
        "published to that agent's gossip inbox by design, even when a live direct connection to the recipient exists",
        "reports `path: \"gossip_inbox\"`",
        "That value says nothing about whether a direct connection exists.",
        "A send to the local agent reports `path: \"loopback\"`.",
        "it selects the raw-QUIC fast path only for non-durable sends",
        "`observed_ack_ingress: \"direct_typed\"`",
        "(#2653)",
    ] {
        assert!(
            section.contains(needle),
            "#2653: ACK transport diagnostics section missing {needle:?}"
        );
    }
}

#[test]
fn direct_send_help_says_prefer_raw_quic_is_ignored_by_durable_sends() {
    let src = read("src/bin/x0x.rs");
    let flag = src
        .find("prefer_raw_quic_if_connected: Option<bool>,")
        .expect("prefer_raw_quic_if_connected flag present");
    // The doc comment sits directly above the field.
    let doc = &src[flag.saturating_sub(1500)..flag];
    let doc = &doc[doc
        .rfind("/// Prefer the raw QUIC lane")
        .expect("flag doc comment")..];
    let doc = doc.replace("///", " ");
    let doc = doc.split_whitespace().collect::<Vec<_>>().join(" ");
    for needle in [
        "Ignored by durable sends (the default)",
        "gossip inbox by design",
        "reports `path: gossip_inbox`",
        "It only affects sends with --no-durable-ack.",
    ] {
        assert!(
            doc.contains(needle),
            "#2653: --prefer-raw-quic-if-connected help missing {needle:?}"
        );
    }
}
