//! NAT-PMP (RFC 6886) codec for the public-address and UDP-mapping opcodes.

use std::net::Ipv4Addr;

use super::PortMappingError;

const NATPMP_VERSION: u8 = 0;
const OPCODE_PUBLIC_ADDR: u8 = 0;
const OPCODE_MAP_UDP: u8 = 1;
const RESPONSE_BIT: u8 = 0x80;
const RESULT_UNSUPPORTED_VERSION: u16 = 1;

pub(crate) const NATPMP_PUBLIC_ADDR_RESPONSE_LEN: usize = 12;
pub(crate) const NATPMP_MAP_RESPONSE_LEN: usize = 16;

/// Successful NAT-PMP UDP mapping response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NatPmpMapResult {
    pub internal_port: u16,
    pub external_port: u16,
    /// Zero confirms a deletion.
    pub lifetime_secs: u32,
    pub epoch_secs: u32,
}

pub(crate) fn encode_natpmp_public_addr_request() -> [u8; 2] {
    [NATPMP_VERSION, OPCODE_PUBLIC_ADDR]
}

/// `lifetime_secs == 0` with `external_port == 0` deletes the mapping.
pub(crate) fn encode_natpmp_map_request(
    internal_port: u16,
    external_port: u16,
    lifetime_secs: u32,
) -> [u8; 12] {
    let mut buf = [0u8; 12];
    buf[0] = NATPMP_VERSION;
    buf[1] = OPCODE_MAP_UDP;
    buf[4..6].copy_from_slice(&internal_port.to_be_bytes());
    buf[6..8].copy_from_slice(&external_port.to_be_bytes());
    buf[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
    buf
}

/// Validates version, opcode and result code; returns the epoch on success.
fn check_header(buf: &[u8], opcode: u8, min_len: usize) -> Result<u32, PortMappingError> {
    if buf.len() < 4 {
        return Err(PortMappingError::Malformed(format!(
            "NAT-PMP response too short: {} bytes",
            buf.len()
        )));
    }
    if buf[0] != NATPMP_VERSION {
        return Err(PortMappingError::Malformed(format!(
            "unexpected NAT-PMP version {}",
            buf[0]
        )));
    }
    if buf[1] != (RESPONSE_BIT | opcode) {
        return Err(PortMappingError::Malformed(format!(
            "unexpected NAT-PMP opcode byte {:#04x}",
            buf[1]
        )));
    }
    let result_code = u16::from_be_bytes([buf[2], buf[3]]);
    if result_code == RESULT_UNSUPPORTED_VERSION {
        return Err(PortMappingError::UnsupportedVersion);
    }
    if result_code != 0 {
        return Err(PortMappingError::NatPmpResult(result_code));
    }
    if buf.len() < min_len {
        return Err(PortMappingError::Malformed(format!(
            "NAT-PMP response length {} below {}",
            buf.len(),
            min_len
        )));
    }
    Ok(u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]))
}

pub(crate) fn decode_natpmp_public_addr_response(buf: &[u8]) -> Result<Ipv4Addr, PortMappingError> {
    check_header(buf, OPCODE_PUBLIC_ADDR, NATPMP_PUBLIC_ADDR_RESPONSE_LEN)?;
    Ok(Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]))
}

pub(crate) fn decode_natpmp_map_response(buf: &[u8]) -> Result<NatPmpMapResult, PortMappingError> {
    let epoch_secs = check_header(buf, OPCODE_MAP_UDP, NATPMP_MAP_RESPONSE_LEN)?;
    Ok(NatPmpMapResult {
        internal_port: u16::from_be_bytes([buf[8], buf[9]]),
        external_port: u16::from_be_bytes([buf[10], buf[11]]),
        lifetime_secs: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
        epoch_secs,
    })
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Server-side encoders used by the codec tests and the mock gateway.

    use super::*;

    pub(crate) fn encode_public_addr_response(
        result_code: u16,
        ip: Ipv4Addr,
    ) -> [u8; NATPMP_PUBLIC_ADDR_RESPONSE_LEN] {
        let mut buf = [0u8; NATPMP_PUBLIC_ADDR_RESPONSE_LEN];
        buf[1] = RESPONSE_BIT | OPCODE_PUBLIC_ADDR;
        buf[2..4].copy_from_slice(&result_code.to_be_bytes());
        buf[4..8].copy_from_slice(&77u32.to_be_bytes());
        buf[8..12].copy_from_slice(&ip.octets());
        buf
    }

    pub(crate) fn encode_map_response(
        result_code: u16,
        internal_port: u16,
        external_port: u16,
        lifetime_secs: u32,
    ) -> [u8; NATPMP_MAP_RESPONSE_LEN] {
        let mut buf = [0u8; NATPMP_MAP_RESPONSE_LEN];
        buf[1] = RESPONSE_BIT | OPCODE_MAP_UDP;
        buf[2..4].copy_from_slice(&result_code.to_be_bytes());
        buf[4..8].copy_from_slice(&77u32.to_be_bytes());
        buf[8..10].copy_from_slice(&internal_port.to_be_bytes());
        buf[10..12].copy_from_slice(&external_port.to_be_bytes());
        buf[12..16].copy_from_slice(&lifetime_secs.to_be_bytes());
        buf
    }

    /// Returns `(internal_port, external_port, lifetime_secs)`.
    pub(crate) fn parse_map_request(buf: &[u8]) -> Option<(u16, u16, u32)> {
        if buf.len() < 12 || buf[0] != NATPMP_VERSION || buf[1] != OPCODE_MAP_UDP {
            return None;
        }
        Some((
            u16::from_be_bytes([buf[4], buf[5]]),
            u16::from_be_bytes([buf[6], buf[7]]),
            u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    #[test]
    fn natpmp_public_addr_roundtrip() {
        assert_eq!(encode_natpmp_public_addr_request(), [0, 0]);
        let ip = Ipv4Addr::new(81, 2, 3, 4);
        let response = encode_public_addr_response(0, ip);
        assert_eq!(decode_natpmp_public_addr_response(&response).ok(), Some(ip));
    }

    #[test]
    fn natpmp_udp_map_request_layout_and_response_roundtrip() {
        let request = encode_natpmp_map_request(9000, 9000, 7200);
        assert_eq!(
            request,
            [0, 1, 0, 0, 0x23, 0x28, 0x23, 0x28, 0, 0, 0x1c, 0x20]
        );
        assert_eq!(parse_map_request(&request), Some((9000, 9000, 7200)));

        let response = encode_map_response(0, 9000, 41000, 3600);
        let result = decode_natpmp_map_response(&response).expect("success");
        assert_eq!(
            result,
            NatPmpMapResult {
                internal_port: 9000,
                external_port: 41000,
                lifetime_secs: 3600,
                epoch_secs: 77,
            }
        );
    }

    #[test]
    fn natpmp_delete_request_uses_zero_lifetime_and_port() {
        let request = encode_natpmp_map_request(9000, 0, 0);
        assert_eq!(parse_map_request(&request), Some((9000, 0, 0)));
        let ack = encode_map_response(0, 9000, 0, 0);
        assert_eq!(
            decode_natpmp_map_response(&ack)
                .map(|r| r.lifetime_secs)
                .ok(),
            Some(0)
        );
    }

    #[test]
    fn natpmp_error_result_codes() {
        for code in [2u16, 3, 4, 5] {
            let response = encode_map_response(code, 9000, 0, 0);
            assert!(matches!(
                decode_natpmp_map_response(&response),
                Err(PortMappingError::NatPmpResult(c)) if c == code
            ));
        }
        let unsupported = encode_public_addr_response(1, Ipv4Addr::UNSPECIFIED);
        assert!(matches!(
            decode_natpmp_public_addr_response(&unsupported),
            Err(PortMappingError::UnsupportedVersion)
        ));
        // Error replies may be truncated to the 8-byte header.
        let refused = encode_public_addr_response(3, Ipv4Addr::UNSPECIFIED);
        assert!(matches!(
            decode_natpmp_public_addr_response(&refused[..8]),
            Err(PortMappingError::NatPmpResult(3))
        ));
    }

    #[test]
    fn natpmp_malformed_responses_are_rejected() {
        assert!(matches!(
            decode_natpmp_public_addr_response(&[0, 128]),
            Err(PortMappingError::Malformed(_))
        ));
        let mut wrong_version = encode_public_addr_response(0, Ipv4Addr::LOCALHOST);
        wrong_version[0] = 2;
        assert!(matches!(
            decode_natpmp_public_addr_response(&wrong_version),
            Err(PortMappingError::Malformed(_))
        ));
        // A public-address reply is not a mapping reply.
        let public = encode_public_addr_response(0, Ipv4Addr::LOCALHOST);
        assert!(matches!(
            decode_natpmp_map_response(&public),
            Err(PortMappingError::Malformed(_))
        ));
        let short_map = encode_map_response(0, 9000, 9000, 60);
        assert!(matches!(
            decode_natpmp_map_response(&short_map[..12]),
            Err(PortMappingError::Malformed(_))
        ));
    }
}
