//! Embedded web GUI asset for x0x.

/// Compiled-in single-file web GUI HTML served at `GET /gui`.
pub const INDEX_HTML: &str = include_str!("../assets/x0x-gui.html");

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::INDEX_HTML;

    const PINNED_INDEX_HTML_SHA256: &str =
        "d7a24b7b8335e58126c8de5117e21f4e57459c8c4a9310f21e2914e74e7a9bdc";
=======
        "f2a51c8357297ebfe4a40dbe25031955fc9769636e6fb3c3fa38cb26f12059b5";
>>>>>>> 2b8636c0eed06fc073122165b35f152386b286ba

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
