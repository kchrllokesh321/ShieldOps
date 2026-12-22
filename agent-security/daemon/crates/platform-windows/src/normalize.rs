//! Turn decoded Windows observations into the shared event schema.

use crate::paths::{display_path, path_is_watched};
use crate::procs::{LiveProcess, ProcessIndex};
use events::{
    Actor, CollectionStatus, Event, EventKind, Object, OperationResult, Protocol, Source,
};
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub enum Observation {
    ProcessStart {
        pid: u32,
        ppid: u32,
        start_time: u64,
        exe: String,
        argv: Vec<String>,
        sha256: Option<String>,
    },
    ProcessStop {
        pid: u32,
        start_time: u64,
        exe: String,
    },
    File {
        pid: u32,
        kind: EventKind,
        path: String,
        target_path: Option<String>,
        result: OperationResult,
        resolved: bool,
    },
    Connect {
        pid: u32,
        ip: IpAddr,
        port: u16,
        result: OperationResult,
    },
}

/// Normalize one observation. Returns `None` when the event should not be stored,
/// for example an unwatched file path or a file event whose path was not resolved.
pub fn normalize(obs: Observation, procs: &mut ProcessIndex) -> Option<Event> {
    match obs {
        Observation::ProcessStart {
            pid,
            ppid,
            start_time,
            exe,
            argv,
            sha256,
        } => {
            let exe = display_path(&exe);
            procs.start(LiveProcess {
                pid,
                ppid,
                start_time,
                exe: exe.clone(),
                exited: false,
            });
            let parent = actor_for(ppid, procs);
            Some(event(
                EventKind::ProcessExec,
                parent,
                Object::Process {
                    pid,
                    start_time,
                    exe,
                    argv,
                    exe_sha256: sha256,
                    signer: None,
                },
                OperationResult::Succeeded,
                CollectionStatus::Complete,
            ))
        }
        Observation::ProcessStop {
            pid,
            start_time,
            exe,
        } => {
            let known = procs.get_including_exited(pid).cloned();
            if !procs.stop(pid, start_time) && known.is_none() {
                // Still record the exit. Identity is partial when creation time was not seen.
            }
            let start = if start_time != 0 {
                start_time
            } else {
                known.as_ref().map(|p| p.start_time).unwrap_or(0)
            };
            let ppid = known.as_ref().map(|p| p.ppid).unwrap_or(0);
            let exe = if exe.is_empty() {
                known.as_ref().map(|p| p.exe.clone()).unwrap_or_default()
            } else {
                display_path(&exe)
            };
            let status = if start == 0 {
                CollectionStatus::Partial
            } else {
                CollectionStatus::Complete
            };
            Some(event(
                EventKind::ProcessExit,
                Actor {
                    pid,
                    ppid,
                    start_time: start,
                    exe: exe.clone(),
                    argv: Vec::new(),
                    exe_sha256: None,
                    signer: None,
                    user: None,
                },
                Object::Process {
                    pid,
                    start_time: start,
                    exe,
                    argv: Vec::new(),
                    exe_sha256: None,
                    signer: None,
                },
                OperationResult::Succeeded,
                status,
            ))
        }
        Observation::File {
            pid,
            kind,
            path,
            target_path,
            result,
            resolved,
        } => {
            if !kind.is_file() || path.is_empty() || !resolved {
                return None;
            }
            let path = display_path(&path);
            let target_path = target_path.map(|t| display_path(&t));
            let watched =
                path_is_watched(&path) || target_path.as_deref().is_some_and(path_is_watched);
            if !watched {
                return None;
            }
            Some(event(
                kind,
                actor_for(pid, procs),
                Object::File { path, target_path },
                result,
                CollectionStatus::Complete,
            ))
        }
        Observation::Connect {
            pid,
            ip,
            port,
            result,
        } => Some(event(
            EventKind::NetConnect,
            actor_for(pid, procs),
            Object::Network {
                ip: Some(ip),
                port,
                hostname: None,
                protocol: Protocol::Tcp,
            },
            result,
            CollectionStatus::Complete,
        )),
    }
}

fn actor_for(pid: u32, procs: &ProcessIndex) -> Actor {
    if let Some(live) = procs.get(pid).or_else(|| procs.get_including_exited(pid)) {
        return Actor {
            pid,
            ppid: live.ppid,
            start_time: live.start_time,
            exe: live.exe.clone(),
            argv: Vec::new(),
            exe_sha256: None,
            signer: None,
            user: None,
        };
    }
    Actor {
        pid,
        ppid: 0,
        start_time: 0,
        exe: String::new(),
        argv: Vec::new(),
        exe_sha256: None,
        signer: None,
        user: None,
    }
}

fn event(
    kind: EventKind,
    actor: Actor,
    object: Object,
    result: OperationResult,
    collection: CollectionStatus,
) -> Event {
    Event {
        schema_version: events::SCHEMA_VERSION,
        id: uuid::Uuid::now_v7(),
        device_id: None,
        ts: jiff::Timestamp::now(),
        kind,
        actor,
        object,
        attribution: None,
        source: Source::Etw,
        operation_result: Some(result),
        collection_status: Some(collection),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn child_start_keeps_parent_creation_time() {
        let mut procs = ProcessIndex::default();
        let parent = normalize(
            Observation::ProcessStart {
                pid: 10,
                ppid: 1,
                start_time: 50,
                exe: r"C:\Tools\claude.exe".into(),
                argv: vec!["claude.exe".into()],
                sha256: None,
            },
            &mut procs,
        )
        .expect("parent");
        assert_eq!(parent.source, Source::Etw);
        let child = normalize(
            Observation::ProcessStart {
                pid: 11,
                ppid: 10,
                start_time: 60,
                exe: r"C:\Windows\System32\cmd.exe".into(),
                argv: Vec::new(),
                sha256: None,
            },
            &mut procs,
        )
        .expect("child");
        assert_eq!(child.actor.pid, 10);
        assert_eq!(child.actor.start_time, 50);
        assert_eq!(child.operation_result, Some(OperationResult::Succeeded));
    }

    #[test]
    fn unwatched_and_unresolved_files_are_dropped() {
        let mut procs = ProcessIndex::default();
        assert!(
            normalize(
                Observation::File {
                    pid: 3,
                    kind: EventKind::FileRead,
                    path: r"C:\Temp\notes.txt".into(),
                    target_path: None,
                    result: OperationResult::Succeeded,
                    resolved: true,
                },
                &mut procs,
            )
            .is_none()
        );
        assert!(
            normalize(
                Observation::File {
                    pid: 3,
                    kind: EventKind::FileRead,
                    path: String::new(),
                    target_path: None,
                    result: OperationResult::Unknown,
                    resolved: false,
                },
                &mut procs,
            )
            .is_none()
        );
    }

    #[test]
    fn watched_read_and_connect_attempt_are_normalized() {
        let mut procs = ProcessIndex::default();
        let read = normalize(
            Observation::File {
                pid: 3,
                kind: EventKind::FileRead,
                path: r"C:\Users\Ada\.ssh\id_rsa".into(),
                target_path: None,
                result: OperationResult::Succeeded,
                resolved: true,
            },
            &mut procs,
        )
        .expect("read");
        assert_eq!(read.kind, EventKind::FileRead);
        assert_eq!(read.collection_status, Some(CollectionStatus::Complete));
        let connect = normalize(
            Observation::Connect {
                pid: 3,
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 443,
                result: OperationResult::Attempted,
            },
            &mut procs,
        )
        .expect("connect");
        assert_eq!(connect.operation_result, Some(OperationResult::Attempted));
        assert!(connect.validate().is_ok());
    }

    #[test]
    fn exit_without_creation_time_is_partial() {
        let mut procs = ProcessIndex::default();
        let exit = normalize(
            Observation::ProcessStop {
                pid: 99,
                start_time: 0,
                exe: "gone.exe".into(),
            },
            &mut procs,
        )
        .expect("exit");
        assert_eq!(exit.collection_status, Some(CollectionStatus::Partial));
    }
}
