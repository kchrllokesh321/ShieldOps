//! Kernel-Network payload decoding.
//!
//! Connect events use the same leading layout as the data events: PID and size as
//! little-endian u32, addresses in network byte order, ports in network byte order.
//! The PID is in the payload. The ETW header process id is not used.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// TCP connection attempted.
pub const TCP_CONNECT_V4: u16 = 12;
/// TCP connection established.
pub const TCP_ACCEPT_OR_ESTABLISHED_V4: u16 = 15;
/// TCP connection attempt failed. The template may omit the process id.
pub const TCP_FAIL_V4: u16 = 17;
pub const TCP_CONNECT_V6: u16 = 28;
pub const TCP_ACCEPT_OR_ESTABLISHED_V6: u16 = 31;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectPayload {
    pub pid: u32,
    pub dest: IpAddr,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Short,
    BadAddress,
}

/// Decode the leading connect fields. `ipv6` selects 16-byte addresses.
pub fn decode_connect(payload: &[u8], ipv6: bool) -> Result<ConnectPayload, DecodeError> {
    let addr_len = if ipv6 { 16 } else { 4 };
    let need = 8 + addr_len * 2 + 4;
    if payload.len() < need {
        return Err(DecodeError::Short);
    }
    let pid = u32::from_le_bytes(payload[0..4].try_into().map_err(|_| DecodeError::Short)?);
    let dest = if ipv6 {
        let bytes: [u8; 16] = payload[8..24].try_into().map_err(|_| DecodeError::Short)?;
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        let bytes: [u8; 4] = payload[8..12].try_into().map_err(|_| DecodeError::Short)?;
        IpAddr::V4(Ipv4Addr::from(bytes))
    };
    let port_at = 8 + addr_len * 2;
    let port = u16::from_be_bytes(
        payload[port_at..port_at + 2]
            .try_into()
            .map_err(|_| DecodeError::Short)?,
    );
    if pid == 0 {
        return Err(DecodeError::BadAddress);
    }
    Ok(ConnectPayload { pid, dest, port })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_connect_uses_payload_pid_and_network_order_port() {
        let mut payload = vec![0u8; 8 + 8 + 4];
        payload[0..4].copy_from_slice(&4242u32.to_le_bytes());
        payload[8..12].copy_from_slice(&[127, 0, 0, 1]);
        payload[12..16].copy_from_slice(&[10, 0, 0, 2]);
        payload[16..18].copy_from_slice(&443u16.to_be_bytes());
        payload[18..20].copy_from_slice(&51234u16.to_be_bytes());
        let got = decode_connect(&payload, false).expect("decode");
        assert_eq!(got.pid, 4242);
        assert_eq!(got.dest, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(got.port, 443);
    }

    #[test]
    fn short_payload_is_rejected() {
        assert_eq!(decode_connect(&[1, 2, 3], false), Err(DecodeError::Short));
    }

    #[test]
    fn ipv6_connect_reads_sixteen_byte_destination() {
        let mut payload = vec![0u8; 8 + 32 + 4];
        payload[0..4].copy_from_slice(&7u32.to_le_bytes());
        payload[8] = 0x20;
        payload[23] = 1;
        payload[40..42].copy_from_slice(&80u16.to_be_bytes());
        let got = decode_connect(&payload, true).expect("decode");
        assert_eq!(got.pid, 7);
        assert_eq!(got.port, 80);
        assert!(matches!(got.dest, IpAddr::V6(_)));
    }
}
