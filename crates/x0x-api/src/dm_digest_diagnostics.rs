/// Parse the exact-agent diagnostic filter without allocating from input length.
///
/// # Errors
/// Returns an error unless the input is exactly 32 bytes of hexadecimal.
pub fn parse_agent_filter(value: &str) -> Result<[u8; 32], &'static str> {
    let mut bytes = [0; 32];
    if value.len() != 64 || hex::decode_to_slice(value, &mut bytes).is_err() {
        return Err("agent must be exactly 64 hexadecimal characters (32 bytes)");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_agent_filter_accepts_64_hex_and_rejects_invalid() {
        assert_eq!(parse_agent_filter(&"AB".repeat(32)), Ok([0xab; 32]));
        for input in [
            "".to_string(),
            "a".repeat(63),
            "a".repeat(65),
            "g".repeat(64),
            "é".repeat(32),
        ] {
            assert!(parse_agent_filter(&input).is_err());
        }
    }
}
