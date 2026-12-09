//! Embedded web GUI asset for x0x.

/// Compiled-in single-file web GUI HTML served at `GET /gui`.
pub const INDEX_HTML: &str = include_str!("../assets/x0x-gui.html");

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::INDEX_HTML;

    const ORIGIN_MAIN_INDEX_HTML_SHA256: &str =
        "4232b27ca8397f69f3fa129e2dccd4bc7078ec42944dbe1002015b7810d57a52";

    #[test]
    fn index_html_matches_pinned_sha256() {
        let digest = Sha256::digest(INDEX_HTML.as_bytes());
        let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            actual, ORIGIN_MAIN_INDEX_HTML_SHA256,
            "x0x_gui::INDEX_HTML SHA-256 drifted from the pinned origin/main asset digest"
        );
    }
}
