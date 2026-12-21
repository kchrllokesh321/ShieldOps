//! Fixed layout shared with `bpf/monitor.bpf.c`. Decoding does not use `unsafe`.

pub const PATH_LEN: usize = 192;
pub const EVENT_SIZE: usize = 4 + 4 * 5 + 8 + 2 + 2 + 16 + 16 + PATH_LEN + PATH_LEN;

pub const KIND_FORK: u8 = 1;
pub const KIND_EXEC: u8 = 2;
pub const KIND_EXIT: u8 = 3;
pub const KIND_FILE: u8 = 4;
pub const KIND_CONNECT: u8 = 5;

pub const OP_READ: u8 = 1;
pub const OP_WRITE: u8 = 2;
pub const OP_CREATE: u8 = 3;
pub const OP_DELETE: u8 = 4;
pub const OP_RENAME: u8 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEvent {
    pub kind: u8,
    pub op: u8,
    pub proto: u8,
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub flags: u32,
    pub ktime_ns: u64,
    pub family: u16,
    pub port: u16,
    pub addr: [u8; 16],
    pub comm: String,
    pub path: String,
    pub path2: String,
}

pub fn decode_event(bytes: &[u8]) -> Option<RawEvent> {
    if bytes.len() < EVENT_SIZE {
        return None;
    }
    let u16_at = |o: usize| u16::from_le_bytes([bytes[o], bytes[o + 1]]);
    let u32_at = |o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(o..o + 4)?.try_into().ok()?))
    };
    let u64_at = |o: usize| -> Option<u64> {
        Some(u64::from_le_bytes(bytes.get(o..o + 8)?.try_into().ok()?))
    };
    let mut addr = [0u8; 16];
    addr.copy_from_slice(&bytes[36..52]);
    Some(RawEvent {
        kind: bytes[0],
        op: bytes[1],
        proto: bytes[2],
        pid: u32_at(4)?,
        tgid: u32_at(8)?,
        ppid: u32_at(12)?,
        uid: u32_at(16)?,
        flags: u32_at(20)?,
        ktime_ns: u64_at(24)?,
        family: u16_at(32),
        port: u16_at(34),
        addr,
        comm: cstr(&bytes[52..68]),
        path: cstr(&bytes[68..68 + PATH_LEN]),
        path2: cstr(&bytes[68 + PATH_LEN..68 + PATH_LEN * 2]),
    })
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_c_struct() {
        // Packed C struct: 4 + 20 + 8 + 4 + 16 + 16 + 192 + 192 = 452.
        assert_eq!(EVENT_SIZE, 452);
        assert_eq!(EVENT_SIZE % 4, 0);
    }

    #[test]
    fn decodes_a_connect_record() {
        let mut buf = vec![0u8; EVENT_SIZE];
        buf[0] = KIND_CONNECT;
        buf[4..8].copy_from_slice(&42u32.to_le_bytes());
        buf[8..12].copy_from_slice(&42u32.to_le_bytes());
        buf[32..34].copy_from_slice(&2u16.to_le_bytes());
        buf[34..36].copy_from_slice(&443u16.to_le_bytes());
        buf[36..40].copy_from_slice(&[1, 2, 3, 4]);
        let ev = decode_event(&buf).expect("decode");
        assert_eq!(ev.tgid, 42);
        assert_eq!(ev.port, 443);
        assert_eq!(&ev.addr[..4], &[1, 2, 3, 4]);
    }

    #[test]
    fn rejects_short_buffer() {
        assert!(decode_event(&[0u8; 8]).is_none());
    }

    #[test]
    fn malformed_bytes_do_not_panic() {
        let mut buf = vec![0xffu8; EVENT_SIZE];
        buf[0] = 99;
        let ev = decode_event(&buf).expect("full-size record still decodes");
        assert_eq!(ev.kind, 99);
        assert!(decode_event(&buf[..EVENT_SIZE - 1]).is_none());
    }
}
