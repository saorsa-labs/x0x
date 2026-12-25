//! Embedded web GUI asset for x0x.

/// Compiled-in single-file web GUI HTML served at `GET /gui`.
pub const INDEX_HTML: &str = include_str!("../assets/x0x-gui.html");

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::INDEX_HTML;

    const PINNED_INDEX_HTML_SHA256: &str =
        "e68e6b010839ffd5b4a44ff2f4d012b5841de3c5e2df62d0a4cdfa5faf627d8b";

    #[test]
    fn index_html_matches_pinned_sha256() {
        let digest = Sha256::digest(INDEX_HTML.as_bytes());
        let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            actual, PINNED_INDEX_HTML_SHA256,
            "x0x_gui::INDEX_HTML SHA-256 drifted from the pinned asset digest"
        );
    }
}
