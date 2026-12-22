//! Decode Microsoft-Windows-Kernel-File payloads without TDH.
//!
//! Read and write events carry FileObject and FileKey, not a path. Create
//! carries FileObject and FileName. NameCreate carries FileKey and FileName.
//! Versions 0 and 1 differ in field order. Pointer width comes from the event
//! header, not from the consumer process.

/// Fields needed to name a file operation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileFields {
    pub key: u64,
    pub object: u64,
    pub path: Option<String>,
}

/// Decode one Kernel-File payload. `pointer_size` is 4 or 8.
pub fn decode_file_event(
    id: u16,
    version: u8,
    pointer_size: usize,
    payload: &[u8],
) -> Option<FileFields> {
    if pointer_size != 4 && pointer_size != 8 {
        return None;
    }
    let mut cur = Cursor {
        payload,
        offset: 0,
        pointer_size,
    };
    match (id, version) {
        (10 | 11, _) => {
            let key = cur.pointer()?;
            let path = cur.utf16_z();
            Some(FileFields {
                key,
                object: 0,
                path,
            })
        }
        (12 | 30, 0) => {
            cur.pointer()?;
            cur.pointer()?;
            let object = cur.pointer()?;
            cur.u32()?;
            cur.u32()?;
            cur.u32()?;
            Some(FileFields {
                key: 0,
                object,
                path: cur.utf16_z(),
            })
        }
        (12 | 30, 1) => {
            cur.pointer()?;
            let object = cur.pointer()?;
            cur.u32()?;
            cur.u32()?;
            cur.u32()?;
            cur.u32()?;
            Some(FileFields {
                key: 0,
                object,
                path: cur.utf16_z(),
            })
        }
        (13 | 14, 0) => {
            cur.pointer()?;
            cur.pointer()?;
            let object = cur.pointer()?;
            let key = cur.pointer()?;
            Some(FileFields {
                key,
                object,
                path: None,
            })
        }
        (13 | 14, 1) => {
            cur.pointer()?;
            let object = cur.pointer()?;
            let key = cur.pointer()?;
            cur.u32()?;
            Some(FileFields {
                key,
                object,
                path: None,
            })
        }
        (15 | 16, 0) => {
            cur.u64()?;
            cur.pointer()?;
            cur.pointer()?;
            let object = cur.pointer()?;
            let key = cur.pointer()?;
            Some(FileFields {
                key,
                object,
                path: None,
            })
        }
        (15 | 16, 1) => {
            cur.u64()?;
            cur.pointer()?;
            let object = cur.pointer()?;
            let key = cur.pointer()?;
            Some(FileFields {
                key,
                object,
                path: None,
            })
        }
        (18, 0) => {
            cur.pointer()?;
            cur.pointer()?;
            let object = cur.pointer()?;
            let key = cur.pointer()?;
            Some(FileFields {
                key,
                object,
                path: None,
            })
        }
        (18, 1) => {
            cur.pointer()?;
            let object = cur.pointer()?;
            let key = cur.pointer()?;
            Some(FileFields {
                key,
                object,
                path: None,
            })
        }
        (26 | 27, 0) => {
            cur.pointer()?;
            cur.pointer()?;
            let object = cur.pointer()?;
            let key = cur.pointer()?;
            cur.pointer()?;
            cur.u32()?;
            Some(FileFields {
                key,
                object,
                path: cur.utf16_z(),
            })
        }
        (26 | 27, 1) => {
            cur.pointer()?;
            let object = cur.pointer()?;
            let key = cur.pointer()?;
            cur.pointer()?;
            cur.u32()?;
            cur.u32()?;
            Some(FileFields {
                key,
                object,
                path: cur.utf16_z(),
            })
        }
        _ => None,
    }
}

struct Cursor<'a> {
    payload: &'a [u8],
    offset: usize,
    pointer_size: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let end = self.offset.checked_add(n)?;
        let slice = self.payload.get(self.offset..end)?;
        self.offset = end;
        Some(slice)
    }

    fn pointer(&mut self) -> Option<u64> {
        let pointer_size = self.pointer_size;
        let bytes = self.take(pointer_size)?;
        if pointer_size == 4 {
            let raw: [u8; 4] = bytes.try_into().ok()?;
            Some(u64::from(u32::from_le_bytes(raw)))
        } else {
            let raw: [u8; 8] = bytes.try_into().ok()?;
            Some(u64::from_le_bytes(raw))
        }
    }

    fn u32(&mut self) -> Option<u32> {
        let raw: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(u32::from_le_bytes(raw))
    }

    fn u64(&mut self) -> Option<u64> {
        let raw: [u8; 8] = self.take(8)?.try_into().ok()?;
        Some(u64::from_le_bytes(raw))
    }

    fn utf16_z(&mut self) -> Option<String> {
        let rest = self.payload.get(self.offset..)?;
        if rest.len() < 2 {
            return None;
        }
        let mut units = Vec::new();
        for chunk in rest.as_chunks::<2>().0 {
            let unit = u16::from_le_bytes(*chunk);
            if unit == 0 {
                break;
            }
            units.push(unit);
        }
        let text = String::from_utf16_lossy(&units);
        if text.is_empty() { None } else { Some(text) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_ptr(buf: &mut Vec<u8>, value: u64) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(buf: &mut Vec<u8>, value: u32) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn push_utf16(buf: &mut Vec<u8>, text: &str) {
        for unit in text.encode_utf16() {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
    }

    #[test]
    fn create_v1_then_read_v1_share_file_object() {
        let mut create = Vec::new();
        push_ptr(&mut create, 1);
        push_ptr(&mut create, 0xabc);
        push_u32(&mut create, 7);
        push_u32(&mut create, 0);
        push_u32(&mut create, 0);
        push_u32(&mut create, 0);
        push_utf16(
            &mut create,
            r"\Device\HarddiskVolume3\Users\Ada\project\.env",
        );
        let created = decode_file_event(12, 1, 8, &create).expect("create");
        assert_eq!(created.object, 0xabc);
        assert_eq!(created.key, 0);
        assert!(created.path.expect("path").ends_with(".env"));

        let mut read = Vec::new();
        read.extend_from_slice(&0u64.to_le_bytes());
        push_ptr(&mut read, 2);
        push_ptr(&mut read, 0xabc);
        push_ptr(&mut read, 0xdef);
        push_u32(&mut read, 9);
        let read = decode_file_event(15, 1, 8, &read).expect("read");
        assert_eq!(read.object, 0xabc);
        assert_eq!(read.key, 0xdef);
        assert!(read.path.is_none());
    }

    #[test]
    fn name_create_carries_file_key_and_path() {
        let mut payload = Vec::new();
        push_ptr(&mut payload, 0x44);
        push_utf16(&mut payload, r"\Device\HarddiskVolume3\Temp\a.env");
        let fields = decode_file_event(10, 0, 8, &payload).expect("name");
        assert_eq!(fields.key, 0x44);
        assert_eq!(fields.object, 0);
        assert!(fields.path.expect("path").contains("a.env"));
    }

    #[test]
    fn version_zero_read_uses_thread_id_pointer() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0u64.to_le_bytes());
        push_ptr(&mut payload, 1);
        push_ptr(&mut payload, 2);
        push_ptr(&mut payload, 0x10);
        push_ptr(&mut payload, 0x20);
        let fields = decode_file_event(15, 0, 8, &payload).expect("read");
        assert_eq!(fields.object, 0x10);
        assert_eq!(fields.key, 0x20);
    }

    #[test]
    fn short_payload_is_rejected() {
        assert!(decode_file_event(15, 1, 8, &[0, 1, 2]).is_none());
    }

    #[test]
    fn thirty_two_bit_pointers_are_zero_extended() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x55u32.to_le_bytes());
        push_utf16(&mut payload, r"C:\a.env");
        let fields = decode_file_event(10, 0, 4, &payload).expect("name");
        assert_eq!(fields.key, 0x55);
    }
}
