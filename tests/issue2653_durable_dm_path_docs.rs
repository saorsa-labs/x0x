use std::path::Path;

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn skill_messaging_says_durable_sends_use_the_gossip_inbox_by_design() {
    let doc = read("docs/skill/messaging.md");
    let doc = doc.split_whitespace().collect::<Vec<_>>().join(" ");
    for needle in ["gossip inbox", "gossip_inbox", "observed_ack_ingress"] {
        assert!(
            doc.contains(needle),
            "#2653: docs/skill/messaging.md missing {needle:?}"
        );
    }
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
    let section = section[..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for needle in [
        "gossip inbox",
        "gossip_inbox",
        "loopback",
        "non-durable",
        "observed_ack_ingress",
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
    let before_flag = &src[..flag];
    let doc = &before_flag[before_flag
        .rfind("/// Prefer the raw QUIC lane")
        .expect("flag doc comment")..];
    let doc = doc.replace("///", " ");
    let doc = doc.split_whitespace().collect::<Vec<_>>().join(" ");
    for needle in [
        "Ignored by durable sends",
        "gossip inbox",
        "gossip_inbox",
        "--no-durable-ack",
    ] {
        assert!(
            doc.contains(needle),
            "#2653: --prefer-raw-quic-if-connected help missing {needle:?}"
        );
    }
}
