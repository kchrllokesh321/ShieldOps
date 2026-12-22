//! Normalized event model shared by every ShieldOps agent-security component.
//!
//! Platform adapters translate OS-specific telemetry (eBPF, ETW, Endpoint Security, …) into
//! [`Event`]s. Everything downstream — attribution, redaction, policy evaluation, the local
//! queue and the backend — only ever sees this model.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use uuid::Uuid;

pub const SCHEMA_VERSION: u16 = 1;

/// Upper bounds applied by [`Event::truncate`] so a single process cannot bloat the queue.
pub const MAX_ARGV: usize = 64;
pub const MAX_ARG_LEN: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EventKind {
    #[serde(rename = "process.exec")]
    ProcessExec,
    #[serde(rename = "process.exit")]
    ProcessExit,
    #[serde(rename = "file.read")]
    FileRead,
    #[serde(rename = "file.write")]
    FileWrite,
    #[serde(rename = "file.create")]
    FileCreate,
    #[serde(rename = "file.rename")]
    FileRename,
    #[serde(rename = "file.delete")]
    FileDelete,
    #[serde(rename = "net.connect")]
    NetConnect,
    #[serde(rename = "net.listen")]
    NetListen,
    #[serde(rename = "net.dns")]
    NetDns,
}

impl EventKind {
    pub const ALL: [EventKind; 10] = [
        EventKind::ProcessExec,
        EventKind::ProcessExit,
        EventKind::FileRead,
        EventKind::FileWrite,
        EventKind::FileCreate,
        EventKind::FileRename,
        EventKind::FileDelete,
        EventKind::NetConnect,
        EventKind::NetListen,
        EventKind::NetDns,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::ProcessExec => "process.exec",
            EventKind::ProcessExit => "process.exit",
            EventKind::FileRead => "file.read",
            EventKind::FileWrite => "file.write",
            EventKind::FileCreate => "file.create",
            EventKind::FileRename => "file.rename",
            EventKind::FileDelete => "file.delete",
            EventKind::NetConnect => "net.connect",
            EventKind::NetListen => "net.listen",
            EventKind::NetDns => "net.dns",
        }
    }

    pub fn is_file(self) -> bool {
        matches!(
            self,
            EventKind::FileRead
                | EventKind::FileWrite
                | EventKind::FileCreate
                | EventKind::FileRename
                | EventKind::FileDelete
        )
    }

    pub fn is_network(self) -> bool {
        matches!(
            self,
            EventKind::NetConnect | EventKind::NetListen | EventKind::NetDns
        )
    }

    /// Operations that change state. Used to decide which events must never be evicted.
    pub fn is_mutation(self) -> bool {
        matches!(
            self,
            EventKind::FileWrite
                | EventKind::FileCreate
                | EventKind::FileRename
                | EventKind::FileDelete
                | EventKind::ProcessExec
        )
    }
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    #[default]
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Ebpf,
    Fanotify,
    Audit,
    Etw,
    Wfp,
    Es,
    Ne,
    Poll,
    #[default]
    Replay,
}

/// The process that performed an operation.
///
/// `start_time` is the OS process start time in nanoseconds since boot (Linux), FILETIME
/// (Windows) or the audit-token pidversion (macOS). Together with `pid` it identifies a
/// process uniquely even when PIDs are reused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Actor {
    pub pid: u32,
    #[serde(default)]
    pub ppid: u32,
    #[serde(default)]
    pub start_time: u64,
    pub exe: String,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_sha256: Option<String>,
    /// Code-signing identity: Authenticode publisher, macOS Team ID, or distro package owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Object {
    File {
        path: String,
        /// Destination for renames.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_path: Option<String>,
    },
    Network {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ip: Option<IpAddr>,
        #[serde(default)]
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        #[serde(default)]
        protocol: Protocol,
    },
    /// The image started by a `process.exec`, or the process that exited.
    Process {
        pid: u32,
        #[serde(default)]
        start_time: u64,
        exe: String,
        #[serde(default)]
        argv: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exe_sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signer: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Tcp,
    Udp,
}

/// Whether the operating system reported an attempt, a completed operation, or a failure.
/// Older events omit this field. A missing value means the collector did not distinguish
/// the two, which is the Linux observation behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationResult {
    Attempted,
    Succeeded,
    Failed,
    Unknown,
}

/// How completely this event was collected. `partial` means a required piece, such as a
/// file path, could not be resolved and the stored fields should not be treated as a full
/// observation of the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectionStatus {
    Complete,
    Partial,
}

/// How sure the daemon is that an AI agent caused an event.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Ancestry is fully observed and contains no agent: an ordinary user or system process.
    #[serde(rename = "none")]
    NoAgent,
    /// Attribution could not be determined because the ancestry has a gap (process started
    /// before the daemon, lost events). Handled conservatively by the policy engine.
    #[default]
    Unknown,
    /// Name, argv or ancestry matched an agent, without a cryptographic identity.
    Likely,
    /// Started through the ShieldOps launcher, or signer/hash matched the catalog.
    Confirmed,
}

impl Confidence {
    pub fn is_attributed(self) -> bool {
        matches!(self, Confidence::Likely | Confidence::Confirmed)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::NoAgent => "none",
            Confidence::Unknown => "unknown",
            Confidence::Likely => "likely",
            Confidence::Confirmed => "confirmed",
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Attribution {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    pub confidence: Confidence,
    /// PIDs from the actor up to the process that matched the agent catalog.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<u32>,
    /// Which signal produced the attribution, for audit and debugging.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Attribution {
    pub fn no_agent() -> Self {
        Attribution {
            confidence: Confidence::NoAgent,
            ..Default::default()
        }
    }

    pub fn unknown() -> Self {
        Attribution {
            confidence: Confidence::Unknown,
            reason: Some("process ancestry not fully observed".into()),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    #[serde(default = "default_schema_version")]
    pub schema_version: u16,
    #[serde(default = "Uuid::now_v7")]
    pub id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default = "Timestamp::now")]
    pub ts: Timestamp,
    pub kind: EventKind,
    pub actor: Actor,
    pub object: Object,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<Attribution>,
    #[serde(default)]
    pub source: Source,
    /// Attempt versus completed operation, when the collector can tell them apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_result: Option<OperationResult>,
    /// Whether every field the collector expects for this event was resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_status: Option<CollectionStatus>,
}

fn default_schema_version() -> u16 {
    SCHEMA_VERSION
}

#[derive(Debug, thiserror::Error)]
pub enum EventError {
    #[error("invalid event JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported event schema_version {0} (supported: {SCHEMA_VERSION})")]
    UnsupportedSchema(u16),
    #[error("object type does not match event kind {kind}")]
    ObjectMismatch { kind: EventKind },
}

impl Event {
    pub fn from_json(line: &str) -> Result<Event, EventError> {
        let event: Event = serde_json::from_str(line)?;
        event.validate()?;
        Ok(event)
    }

    pub fn validate(&self) -> Result<(), EventError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(EventError::UnsupportedSchema(self.schema_version));
        }
        let ok = match (&self.object, self.kind) {
            (Object::File { .. }, k) => k.is_file(),
            (Object::Network { .. }, k) => k.is_network(),
            (Object::Process { .. }, k) => {
                matches!(k, EventKind::ProcessExec | EventKind::ProcessExit)
            }
        };
        if ok {
            Ok(())
        } else {
            Err(EventError::ObjectMismatch { kind: self.kind })
        }
    }

    /// Clamp argv sizes. Called by the normalizer before redaction and storage.
    pub fn truncate(&mut self) {
        truncate_argv(&mut self.actor.argv);
        if let Object::Process { argv, .. } = &mut self.object {
            truncate_argv(argv);
        }
    }

    pub fn file_path(&self) -> Option<&str> {
        match &self.object {
            Object::File { path, .. } => Some(path),
            _ => None,
        }
    }
}

fn truncate_argv(argv: &mut Vec<String>) {
    if argv.len() > MAX_ARGV {
        let dropped = argv.len() - MAX_ARGV + 1;
        argv.truncate(MAX_ARGV - 1);
        argv.push(format!("«{dropped} more args truncated»"));
    }
    for arg in argv.iter_mut() {
        if arg.len() > MAX_ARG_LEN {
            let mut cut = MAX_ARG_LEN;
            while !arg.is_char_boundary(cut) {
                cut -= 1;
            }
            arg.truncate(cut);
            arg.push('…');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_file_event() {
        let e = Event::from_json(
            r#"{"kind":"file.read","actor":{"pid":10,"exe":"/usr/bin/cat"},
               "object":{"type":"file","path":"/home/a/.ssh/id_ed25519"}}"#,
        )
        .expect("valid");
        assert_eq!(e.kind, EventKind::FileRead);
        assert_eq!(e.file_path(), Some("/home/a/.ssh/id_ed25519"));
        assert_eq!(e.schema_version, SCHEMA_VERSION);
    }

    #[test]
    fn rejects_mismatched_object() {
        let err = Event::from_json(
            r#"{"kind":"net.connect","actor":{"pid":1,"exe":"x"},
               "object":{"type":"file","path":"/tmp/x"}}"#,
        )
        .expect_err("mismatch");
        assert!(matches!(err, EventError::ObjectMismatch { .. }));
    }

    #[test]
    fn rejects_unknown_schema() {
        let err = Event::from_json(
            r#"{"schema_version":99,"kind":"file.read","actor":{"pid":1,"exe":"x"},
               "object":{"type":"file","path":"/tmp/x"}}"#,
        )
        .expect_err("schema");
        assert!(matches!(err, EventError::UnsupportedSchema(99)));
    }

    #[test]
    fn truncates_large_argv() {
        let mut e = Event::from_json(
            r#"{"kind":"file.read","actor":{"pid":1,"exe":"x"},
               "object":{"type":"file","path":"/tmp/x"}}"#,
        )
        .expect("valid");
        e.actor.argv = (0..200)
            .map(|i| format!("{i}{}", "é".repeat(400)))
            .collect();
        e.truncate();
        assert_eq!(e.actor.argv.len(), MAX_ARGV);
        assert!(
            e.actor
                .argv
                .last()
                .expect("last")
                .contains("more args truncated")
        );
        assert!(e.actor.argv[0].len() <= MAX_ARG_LEN + '…'.len_utf8());
    }

    #[test]
    fn kind_round_trips_through_json() {
        for k in EventKind::ALL {
            let s = serde_json::to_string(&k).expect("ser");
            assert_eq!(s, format!("\"{}\"", k.as_str()));
            let back: EventKind = serde_json::from_str(&s).expect("de");
            assert_eq!(back, k);
        }
    }
}
