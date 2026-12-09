/// The card file NAME is single-quoted inside the recipe's `cat` command
/// and travels in the `GET /onboard?card_file=` query string, so it must
/// stay a bare, URL-safe file name: ASCII alphanumeric plus `.`, `-`, `_`.
pub fn validate_card_file_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(format!(
            "invalid card file name {name:?}: use only ASCII letters, digits, '.', '-' and '_'"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_card_file_name_accepts_safe_names_and_rejects_breakouts() {
        assert!(validate_card_file_name("x0x-invite-card.txt").is_ok());
        assert!(validate_card_file_name("a'b").is_err());
        assert!(validate_card_file_name("dir/name").is_err());
        assert!(validate_card_file_name("a b.txt").is_err());
        assert!(validate_card_file_name("").is_err());
    }
}
