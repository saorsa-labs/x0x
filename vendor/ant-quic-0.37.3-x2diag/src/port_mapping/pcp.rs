//! PCP (RFC 6887) `MAP` opcode codec.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use super::PortMappingError;

/// PCP and NAT-PMP share the same server port.
pub(crate) const PCP_SERVER_PORT: u16 = 5351;
pub(crate) const PCP_VERSION: u8 = 2;
/// Common header (24) plus the `MAP` opcode body (36).
pub(crate) const PCP_MAP_LEN: usize = 60;
/// RFC 6887 §7: PCP messages never exceed 1100 octets.
pub(crate) const PCP_MAX_MESSAGE_LEN: usize = 1100;

const OPCODE_MAP: u8 = 1;
const RESPONSE_BIT: u8 = 0x80;
const PROTOCOL_UDP: u8 = 17;
const RESULT_SUCCESS: u8 = 0;
const RESULT_UNSUPP_VERSION: u8 = 1;
/// End of the `MAP` nonce, which follows the 24-byte common header.
const PCP_NONCE_END: usize = 36;

/// Successful PCP `MAP` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PcpMapResult {
    pub internal_port: u16,
    /// IPv4-mapped addresses are unwrapped to IPv4.
    pub external_addr: SocketAddr,
    /// Zero confirms a deletion.
    pub lifetime_secs: u32,
    pub epoch_secs: u32,
}

/// IPv4 addresses travel as `::ffff:a.b.c.d` (RFC 6887 §5).
fn ip_to_pcp_bytes(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn ip_from_pcp_bytes(bytes: [u8; 16]) -> IpAddr {
    let v6 = Ipv6Addr::from(bytes);
    match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    }
}

/// Encode a PCP `MAP` request for UDP.
///
/// `lifetime_secs == 0` deletes the mapping identified by `nonce` and
/// `internal_port`.
pub(crate) fn encode_pcp_map_request(
    nonce: [u8; 12],
    client_ip: IpAddr,
    internal_port: u16,
    suggested_external: SocketAddr,
    lifetime_secs: u32,
) -> [u8; PCP_MAP_LEN] {
    let mut buf = [0u8; PCP_MAP_LEN];
    buf[0] = PCP_VERSION;
    buf[1] = OPCODE_MAP;
    buf[4..8].copy_from_slice(&lifetime_secs.to_be_bytes());
    buf[8..24].copy_from_slice(&ip_to_pcp_bytes(client_ip));
    buf[24..36].copy_from_slice(&nonce);
    buf[36] = PROTOCOL_UDP;
    buf[40..42].copy_from_slice(&internal_port.to_be_bytes());
    buf[42..44].copy_from_slice(&suggested_external.port().to_be_bytes());
    buf[44..60].copy_from_slice(&ip_to_pcp_bytes(suggested_external.ip()));
    buf
}

/// Decode a PCP `MAP` response.
///
/// A NAT-PMP-only server answers a version-2 request with a version-0
/// `UNSUPP_VERSION` reply, so both shapes map to
/// [`PortMappingError::UnsupportedVersion`] to trigger the NAT-PMP fallback.
/// A reply long enough to carry the `MAP` nonce must echo ours first, so a
/// spoofed LAN datagram cannot force the downgrade.
pub(crate) fn decode_pcp_map_response(
    buf: &[u8],
    expected_nonce: &[u8; 12],
) -> Result<PcpMapResult, PortMappingError> {
    if buf.len() < 4 {
        return Err(PortMappingError::Malformed(format!(
            "PCP response too short: {} bytes",
            buf.len()
        )));
    }
    if buf[3] == RESULT_UNSUPP_VERSION || buf[0] != PCP_VERSION {
        if buf.len() >= PCP_NONCE_END && buf[24..PCP_NONCE_END] != expected_nonce[..] {
            return Err(PortMappingError::NonceMismatch);
        }
        return Err(PortMappingError::UnsupportedVersion);
    }
    if buf[1] != (RESPONSE_BIT | OPCODE_MAP) {
        return Err(PortMappingError::Malformed(format!(
            "unexpected PCP opcode byte {:#04x}",
            buf[1]
        )));
    }
    if buf.len() < PCP_MAP_LEN || buf.len() > PCP_MAX_MESSAGE_LEN {
        return Err(PortMappingError::Malformed(format!(
            "PCP MAP response length {} out of range",
            buf.len()
        )));
    }
    // Check the nonce before the result code so an off-path error reply
    // cannot tear down our request.
    if buf[24..PCP_NONCE_END] != expected_nonce[..] {
        return Err(PortMappingError::NonceMismatch);
    }
    let result_code = buf[3];
    if result_code != RESULT_SUCCESS {
        return Err(PortMappingError::PcpResult(result_code));
    }
    if buf[36] != PROTOCOL_UDP {
        return Err(PortMappingError::Malformed(format!(
            "PCP MAP response protocol {} is not UDP",
            buf[36]
        )));
    }

    let lifetime_secs = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let epoch_secs = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let internal_port = u16::from_be_bytes([buf[40], buf[41]]);
    let external_port = u16::from_be_bytes([buf[42], buf[43]]);
    let mut ip_bytes = [0u8; 16];
    ip_bytes.copy_from_slice(&buf[44..60]);

    Ok(PcpMapResult {
        internal_port,
        external_addr: SocketAddr::new(ip_from_pcp_bytes(ip_bytes), external_port),
        lifetime_secs,
        epoch_secs,
    })
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Server-side helpers used by the codec tests and the mock gateway.

    use super::*;

    /// Parsed view of a PCP `MAP` request, as a server would see it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct PcpMapRequest {
        pub nonce: [u8; 12],
        pub client_ip: IpAddr,
        pub internal_port: u16,
        pub suggested_external: SocketAddr,
        pub lifetime_secs: u32,
    }

    pub(crate) fn parse_map_request(buf: &[u8]) -> Option<PcpMapRequest> {
        if buf.len() < PCP_MAP_LEN || buf[0] != PCP_VERSION || buf[1] != OPCODE_MAP {
            return None;
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&buf[24..36]);
        let mut client = [0u8; 16];
        client.copy_from_slice(&buf[8..24]);
        let mut suggested = [0u8; 16];
        suggested.copy_from_slice(&buf[44..60]);
        Some(PcpMapRequest {
            nonce,
            client_ip: ip_from_pcp_bytes(client),
            internal_port: u16::from_be_bytes([buf[40], buf[41]]),
            suggested_external: SocketAddr::new(
                ip_from_pcp_bytes(suggested),
                u16::from_be_bytes([buf[42], buf[43]]),
            ),
            lifetime_secs: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        })
    }

    pub(crate) fn encode_map_response(
        nonce: [u8; 12],
        result_code: u8,
        internal_port: u16,
        external: SocketAddr,
        lifetime_secs: u32,
    ) -> [u8; PCP_MAP_LEN] {
        let mut buf = [0u8; PCP_MAP_LEN];
        buf[0] = PCP_VERSION;
        buf[1] = RESPONSE_BIT | OPCODE_MAP;
        buf[3] = result_code;
        buf[4..8].copy_from_slice(&lifetime_secs.to_be_bytes());
        buf[8..12].copy_from_slice(&1234u32.to_be_bytes());
        buf[24..36].copy_from_slice(&nonce);
        buf[36] = PROTOCOL_UDP;
        buf[40..42].copy_from_slice(&internal_port.to_be_bytes());
        buf[42..44].copy_from_slice(&external.port().to_be_bytes());
        buf[44..60].copy_from_slice(&ip_to_pcp_bytes(external.ip()));
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use std::net::Ipv4Addr;

    const NONCE: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    #[test]
    fn pcp_ipv4_map_request_layout() {
        let client = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
        let suggested = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let buf = encode_pcp_map_request(NONCE, client, 9000, suggested, 3600);

        assert_eq!(buf[0], 2, "version");
        assert_eq!(buf[1], 1, "MAP request opcode with R bit clear");
        assert_eq!(&buf[2..4], &[0, 0]);
        assert_eq!(u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]), 3600);
        assert_eq!(
            &buf[8..24],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 20]
        );
        assert_eq!(&buf[24..36], &NONCE);
        assert_eq!(buf[36], 17, "UDP");
        assert_eq!(&buf[37..40], &[0, 0, 0]);
        assert_eq!(u16::from_be_bytes([buf[40], buf[41]]), 9000);
        assert_eq!(u16::from_be_bytes([buf[42], buf[43]]), 0);
        // IPv4 "no preference" is ::ffff:0.0.0.0, not ::.
        assert_eq!(
            &buf[44..60],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0]
        );

        let parsed = parse_map_request(&buf).expect("server parses request");
        assert_eq!(parsed.client_ip, client);
        assert_eq!(parsed.suggested_external, suggested);
    }

    #[test]
    fn pcp_ipv4_mapped_response_roundtrip_unwraps_to_ipv4() {
        let external: SocketAddr = "8.8.4.4:40000".parse().expect("addr");
        let response = encode_map_response(NONCE, 0, 9000, external, 1800);
        let result = decode_pcp_map_response(&response, &NONCE).expect("success");
        assert_eq!(result.external_addr, external);
        assert!(result.external_addr.is_ipv4());
        assert_eq!(result.internal_port, 9000);
        assert_eq!(result.lifetime_secs, 1800);
        assert_eq!(result.epoch_secs, 1234);
    }

    #[test]
    fn pcp_ipv6_pinhole_request_and_response_roundtrip() {
        let global: Ipv6Addr = "2001:4860:1:2::10".parse().expect("v6");
        let suggested = SocketAddr::new(IpAddr::V6(global), 9001);
        let buf = encode_pcp_map_request(NONCE, IpAddr::V6(global), 9001, suggested, 7200);
        assert_eq!(&buf[8..24], &global.octets());
        assert_eq!(&buf[44..60], &global.octets());

        let parsed = parse_map_request(&buf).expect("parse");
        assert_eq!(parsed.client_ip, IpAddr::V6(global));
        assert_eq!(parsed.suggested_external, suggested);

        let response = encode_map_response(NONCE, 0, 9001, suggested, 7200);
        let result = decode_pcp_map_response(&response, &NONCE).expect("success");
        assert_eq!(result.external_addr, suggested);
        assert!(result.external_addr.is_ipv6(), "global IPv6 stays IPv6");
    }

    #[test]
    fn pcp_response_nonce_mismatch_is_rejected() {
        let external: SocketAddr = "8.8.4.4:40000".parse().expect("addr");
        let response = encode_map_response([9; 12], 0, 9000, external, 1800);
        assert!(matches!(
            decode_pcp_map_response(&response, &NONCE),
            Err(PortMappingError::NonceMismatch)
        ));
        // Error replies are nonce-checked too.
        let error = encode_map_response([9; 12], 2, 9000, external, 0);
        assert!(matches!(
            decode_pcp_map_response(&error, &NONCE),
            Err(PortMappingError::NonceMismatch)
        ));
    }

    #[test]
    fn pcp_unsupported_version_signals_natpmp_fallback() {
        // NAT-PMP server reply: version 0, opcode 128+1, result 1.
        let natpmp_reply = [0u8, 129, 0, 1, 0, 0, 0, 7];
        assert!(matches!(
            decode_pcp_map_response(&natpmp_reply, &NONCE),
            Err(PortMappingError::UnsupportedVersion)
        ));
        // PCP server advertising a different version with UNSUPP_VERSION.
        let mut pcp_reply = [0u8; 24];
        pcp_reply[0] = 1;
        pcp_reply[1] = 0x81;
        pcp_reply[3] = 1;
        assert!(matches!(
            decode_pcp_map_response(&pcp_reply, &NONCE),
            Err(PortMappingError::UnsupportedVersion)
        ));
    }

    #[test]
    fn spoofed_unsupported_version_with_wrong_nonce_is_ignored() {
        let external: SocketAddr = "8.8.4.4:40000".parse().expect("addr");
        // Full-length UNSUPP_VERSION carrying someone else's nonce.
        let spoofed = encode_map_response([9; 12], 1, 9000, external, 0);
        assert!(matches!(
            decode_pcp_map_response(&spoofed, &NONCE),
            Err(PortMappingError::NonceMismatch)
        ));
        let mut spoofed_version = encode_map_response([9; 12], 0, 9000, external, 0);
        spoofed_version[0] = 1;
        assert!(matches!(
            decode_pcp_map_response(&spoofed_version, &NONCE),
            Err(PortMappingError::NonceMismatch)
        ));
        // The same reply echoing our nonce still triggers the fallback.
        let genuine = encode_map_response(NONCE, 1, 9000, external, 0);
        assert!(matches!(
            decode_pcp_map_response(&genuine, &NONCE),
            Err(PortMappingError::UnsupportedVersion)
        ));
    }

    #[test]
    fn pcp_error_result_codes_and_malformed_input() {
        let external: SocketAddr = "8.8.4.4:40000".parse().expect("addr");
        let not_authorized = encode_map_response(NONCE, 2, 9000, external, 0);
        assert!(matches!(
            decode_pcp_map_response(&not_authorized, &NONCE),
            Err(PortMappingError::PcpResult(2))
        ));
        let ok = encode_map_response(NONCE, 0, 9000, external, 10);
        assert!(matches!(
            decode_pcp_map_response(&ok[..40], &NONCE),
            Err(PortMappingError::Malformed(_))
        ));
        assert!(matches!(
            decode_pcp_map_response(&[2, 0x81], &NONCE),
            Err(PortMappingError::Malformed(_))
        ));
        let mut wrong_opcode = ok;
        wrong_opcode[1] = 0x82;
        assert!(matches!(
            decode_pcp_map_response(&wrong_opcode, &NONCE),
            Err(PortMappingError::Malformed(_))
        ));
    }

    #[test]
    fn pcp_lifetime_zero_delete_roundtrip() {
        let suggested = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let client = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let buf = encode_pcp_map_request(NONCE, client, 9000, suggested, 0);
        let parsed = parse_map_request(&buf).expect("parse");
        assert_eq!(parsed.lifetime_secs, 0);
        assert_eq!(parsed.nonce, NONCE);

        let response = encode_map_response(NONCE, 0, 9000, suggested, 0);
        let result = decode_pcp_map_response(&response, &NONCE).expect("delete ack");
        assert_eq!(result.lifetime_secs, 0);
    }
}
