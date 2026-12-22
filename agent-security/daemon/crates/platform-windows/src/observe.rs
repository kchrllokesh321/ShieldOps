//! Host-independent classification of Kernel-File event ids and collector counters.
//!
//! The ETW callback uses this so a dropped file event always has a reason that
//! tests can check on any host.

use serde::Serialize;

pub const FILE_NAME_CREATE: u16 = 10;
pub const FILE_NAME_DELETE: u16 = 11;
pub const FILE_CREATE: u16 = 12;
pub const FILE_CLOSE: u16 = 14;
pub const FILE_READ: u16 = 15;
pub const FILE_WRITE: u16 = 16;
pub const FILE_SET_DELETE: u16 = 18;
pub const FILE_DELETE_PATH: u16 = 26;
pub const FILE_RENAME_PATH: u16 = 27;
pub const FILE_CREATE_NEW: u16 = 30;

/// What the collector should do with one Kernel-File event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileDisposition {
    /// Name mapping only. Not an observation.
    MapOnly,
    Read,
    Write,
    Create,
    DeleteAttempt,
    Delete,
    Rename,
    Unsupported,
}

pub fn classify_file_event(id: u16) -> FileDisposition {
    match id {
        FILE_READ => FileDisposition::Read,
        FILE_WRITE => FileDisposition::Write,
        FILE_CREATE_NEW => FileDisposition::Create,
        FILE_SET_DELETE => FileDisposition::DeleteAttempt,
        FILE_DELETE_PATH | FILE_NAME_DELETE => FileDisposition::Delete,
        FILE_RENAME_PATH => FileDisposition::Rename,
        FILE_NAME_CREATE | FILE_CREATE | FILE_CLOSE => FileDisposition::MapOnly,
        _ => FileDisposition::Unsupported,
    }
}

/// Counters for ETW records that never became queued observations, plus queue delivery.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CollectorStats {
    pub raw_records: u64,
    pub process_observations: u64,
    pub file_observations: u64,
    pub network_observations: u64,
    pub self_skipped: u64,
    pub file_map_only: u64,
    pub file_unwatched: u64,
    pub file_unresolved: u64,
    pub file_unsupported: u64,
    pub file_decode_failed: u64,
    pub file_name_present: u64,
    pub file_map_hit: u64,
    pub network_ignored: u64,
    pub process_ignored: u64,
    pub other_provider: u64,
    pub queue_dropped: u64,
    pub malformed: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_ids_keep_mapping_events_out_of_observations() {
        assert_eq!(classify_file_event(FILE_READ), FileDisposition::Read);
        assert_eq!(
            classify_file_event(FILE_CREATE_NEW),
            FileDisposition::Create
        );
        assert_eq!(classify_file_event(FILE_CREATE), FileDisposition::MapOnly);
        assert_eq!(classify_file_event(FILE_CLOSE), FileDisposition::MapOnly);
        assert_eq!(classify_file_event(99), FileDisposition::Unsupported);
    }
}
