//! Embedded web GUI asset for x0x.

/// Compiled-in single-file web GUI HTML served at `GET /gui`.
pub const INDEX_HTML: &str = include_str!("../assets/x0x-gui.html");

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::INDEX_HTML;

    const PINNED_INDEX_HTML_SHA256: &str =
        "a081f9e26ae0dbadf9466499a3473c6c09873453ca882f740588280a17db8622";
=======
        "f2a51c8357297ebfe4a40dbe25031955fc9769636e6fb3c3fa38cb26f12059b5";
>>>>>>> 2b8636c0eed06fc073122165b35f152386b286ba
=======
        "a27f93d431d383163ed6e06d25bac9947324c9baef529f3bd0cfbdb98d84f329";
>>>>>>> 61a46621191e2cf7bf9c679341e9169454f015b0
=======
        "899eecb29050f1aeef8d96b7618cd62f15e4a3c22c6d8253314cb197705e2755";
>>>>>>> 20255136454defd355e4894026d19176d22f5e3e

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
