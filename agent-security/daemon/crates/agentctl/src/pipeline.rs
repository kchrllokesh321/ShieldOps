//! Windows observation accounting and the record decision.
//!
//! Normalization and policy evaluation stay unchanged. This module only records
//! why an observation was stored or intentionally left out of the queue.

use attribution::ProcessTable;
use events::Event;
use platform_windows::{CollectorStats, NormalizeReject, Observation};
#[cfg(test)]
use platform_windows::{ProcessIndex, normalize_observation};
use policy::Engine;
use queue::Queue;
use redact::Redactor;
use serde::Serialize;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PipelineStats {
    pub observations: u64,
    pub process_observations: u64,
    pub file_observations: u64,
    pub network_observations: u64,
    pub normalized: u64,
    pub rejected_not_file: u64,
    pub rejected_empty_path: u64,
    pub rejected_unresolved_path: u64,
    pub rejected_unwatched_path: u64,
    pub evaluated: u64,
    pub recorded: u64,
    pub filtered: u64,
}

impl PipelineStats {
    pub fn note_observation(&mut self, obs: &Observation) {
        self.observations += 1;
        match obs {
            Observation::ProcessStart { .. } | Observation::ProcessStop { .. } => {
                self.process_observations += 1;
            }
            Observation::File { .. } => self.file_observations += 1,
            Observation::Connect { .. } => self.network_observations += 1,
        }
    }

    pub fn note_reject(&mut self, reason: NormalizeReject) {
        match reason {
            NormalizeReject::NotFile => self.rejected_not_file += 1,
            NormalizeReject::EmptyPath => self.rejected_empty_path += 1,
            NormalizeReject::UnresolvedPath => self.rejected_unresolved_path += 1,
            NormalizeReject::UnwatchedPath => self.rejected_unwatched_path += 1,
        }
    }

    #[cfg(test)]
    pub fn rejected(&self) -> u64 {
        self.rejected_not_file
            + self.rejected_empty_path
            + self.rejected_unresolved_path
            + self.rejected_unwatched_path
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    Recorded,
    Filtered,
}

/// Redact, attribute, evaluate, and store only when the existing policy rule says so.
pub fn evaluate_and_record(
    event: &mut Event,
    table: &ProcessTable,
    engine: &Engine,
    redactor: &Redactor,
    queue: &mut Queue,
) -> Result<RecordOutcome, queue::QueueError> {
    event.truncate();
    redactor.redact_event(event);
    let attribution = table.attribute_actor(&event.actor);
    event.attribution = Some(attribution.clone());
    let decision = engine.evaluate(event, &attribution);
    if decision.should_record() {
        queue.record(event, Some(&decision))?;
        Ok(RecordOutcome::Recorded)
    } else {
        Ok(RecordOutcome::Filtered)
    }
}

pub fn diagnostics_json(
    pipeline: &PipelineStats,
    collector: &CollectorStats,
    lost: u64,
) -> serde_json::Value {
    serde_json::json!({
        "observations": pipeline.observations,
        "process_observations": pipeline.process_observations,
        "file_observations": pipeline.file_observations,
        "network_observations": pipeline.network_observations,
        "normalized": pipeline.normalized,
        "normalization_rejected": {
            "not_file": pipeline.rejected_not_file,
            "empty_path": pipeline.rejected_empty_path,
            "unresolved_path": pipeline.rejected_unresolved_path,
            "unwatched_path": pipeline.rejected_unwatched_path,
        },
        "evaluated": pipeline.evaluated,
        "recorded": pipeline.recorded,
        "filtered": pipeline.filtered,
        "lost": lost,
        "collector": collector,
        "note": "filtered means the event was evaluated and should_record() was false. It is not a collector failure. File coverage is limited to watched path markers.",
    })
}

#[cfg(test)]
pub fn take_event(
    obs: Observation,
    procs: &mut ProcessIndex,
    stats: &mut PipelineStats,
) -> Option<Event> {
    stats.note_observation(&obs);
    match normalize_observation(obs, procs) {
        Ok(event) => {
            stats.normalized += 1;
            Some(event)
        }
        Err(reason) => {
            stats.note_reject(reason);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use attribution::{Catalog, ProcInfo};
    use events::EventKind;
    use platform_windows::LiveProcess;
    use policy::{PolicyBundle, TargetOs};
    use queue::QueueConfig;

    const POLICY: &str = include_str!("../../../../policies/examples/protect-secrets.yaml");
    const CATALOG: &str = include_str!("../../../../policies/agent-catalog.yaml");

    fn seeded() -> (ProcessTable, ProcessIndex) {
        let catalog = Catalog::from_yaml(CATALOG).expect("catalog");
        let mut table = ProcessTable::new(catalog);
        let mut procs = ProcessIndex::default();
        let snap = vec![
            LiveProcess {
                pid: 10,
                ppid: 1,
                start_time: 50,
                exe: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
                exited: false,
            },
            LiveProcess {
                pid: 1,
                ppid: 0,
                start_time: 1,
                exe: r"C:\Windows\System32\smss.exe".into(),
                exited: false,
            },
        ];
        table.seed(
            snap.iter()
                .map(|p| ProcInfo {
                    pid: p.pid,
                    ppid: p.ppid,
                    start_time: p.start_time,
                    exe: p.exe.clone(),
                    argv: Vec::new(),
                    sha256: None,
                    signer: None,
                })
                .collect(),
        );
        procs.seed(snap);
        (table, procs)
    }

    fn engine() -> Engine {
        let mut bundle = PolicyBundle::parse(POLICY).expect("policy");
        bundle.mode = policy::Mode::Observe;
        Engine::new(&bundle, TargetOs::Windows).expect("engine")
    }

    fn run(
        obs: Observation,
        table: &mut ProcessTable,
        procs: &mut ProcessIndex,
        queue: &mut Queue,
    ) -> RecordOutcome {
        let mut stats = PipelineStats::default();
        let mut event = take_event(obs, procs, &mut stats).expect("normalized");
        let outcome = evaluate_and_record(&mut event, table, &engine(), &Redactor::new(), queue)
            .expect("record");
        if let (EventKind::ProcessExec, events::Object::Process { .. }) =
            (&event.kind, &event.object)
        {
            table.observe_exec(&event.actor, &event.object);
        }
        outcome
    }

    #[test]
    fn cmd_and_temp_env_are_normalized_then_filtered_outside_policy_scope() {
        let (mut table, mut procs) = seeded();
        let mut queue = Queue::open_in_memory(QueueConfig::default()).expect("queue");
        let start = run(
            Observation::ProcessStart {
                pid: 40,
                ppid: 10,
                start_time: 80,
                exe: r"C:\Windows\System32\cmd.exe".into(),
                argv: vec![r"C:\Windows\System32\cmd.exe".into()],
                sha256: None,
            },
            &mut table,
            &mut procs,
            &mut queue,
        );
        assert_eq!(start, RecordOutcome::Filtered);
        let read = run(
            Observation::File {
                pid: 40,
                kind: EventKind::FileRead,
                path: r"C:\Users\Ada\project\.env".into(),
                target_path: None,
                result: events::OperationResult::Succeeded,
                resolved: true,
            },
            &mut table,
            &mut procs,
            &mut queue,
        );
        assert_eq!(read, RecordOutcome::Filtered);
        assert_eq!(queue.stats().expect("stats").events, 0);
    }

    #[test]
    fn agent_env_read_is_recorded_without_changing_should_record() {
        let (mut table, mut procs) = seeded();
        let mut queue = Queue::open_in_memory(QueueConfig::default()).expect("queue");
        let start = run(
            Observation::ProcessStart {
                pid: 41,
                ppid: 10,
                start_time: 90,
                exe: r"C:\Temp\claude.exe".into(),
                argv: vec![r"C:\Temp\claude.exe".into()],
                sha256: None,
            },
            &mut table,
            &mut procs,
            &mut queue,
        );
        // process.exec is attributed to the parent. powershell is not an agent, so the
        // start itself is outside policy scope. The later file read is attributed to claude.exe.
        assert_eq!(start, RecordOutcome::Filtered);
        let read = run(
            Observation::File {
                pid: 41,
                kind: EventKind::FileRead,
                path: r"C:\Users\Ada\AppData\Local\Temp\phase3.env".into(),
                target_path: None,
                result: events::OperationResult::Succeeded,
                resolved: true,
            },
            &mut table,
            &mut procs,
            &mut queue,
        );
        assert_eq!(read, RecordOutcome::Recorded);
        let stats = queue.stats().expect("stats");
        assert_eq!(stats.events, 1);
        assert!(queue.verify_chain().expect("chain").ok);
    }

    #[test]
    fn accounting_balances_normalized_rejected_recorded_and_filtered() {
        let (table, mut procs) = seeded();
        let mut queue = Queue::open_in_memory(QueueConfig::default()).expect("queue");
        let mut stats = PipelineStats::default();
        let engine = engine();
        let redactor = Redactor::new();
        let observations = [
            Observation::ProcessStart {
                pid: 40,
                ppid: 10,
                start_time: 80,
                exe: r"C:\Windows\System32\cmd.exe".into(),
                argv: vec!["cmd.exe".into()],
                sha256: None,
            },
            Observation::File {
                pid: 10,
                kind: EventKind::FileRead,
                path: r"C:\Temp\notes.txt".into(),
                target_path: None,
                result: events::OperationResult::Succeeded,
                resolved: true,
            },
            Observation::File {
                pid: 10,
                kind: EventKind::FileRead,
                path: String::new(),
                target_path: None,
                result: events::OperationResult::Unknown,
                resolved: false,
            },
        ];
        for obs in observations {
            if let Some(mut event) = take_event(obs, &mut procs, &mut stats) {
                stats.evaluated += 1;
                match evaluate_and_record(&mut event, &table, &engine, &redactor, &mut queue)
                    .expect("eval")
                {
                    RecordOutcome::Recorded => stats.recorded += 1,
                    RecordOutcome::Filtered => stats.filtered += 1,
                }
            }
        }
        assert_eq!(stats.observations, 3);
        assert_eq!(stats.normalized, 1);
        assert_eq!(stats.rejected(), 2);
        assert_eq!(stats.rejected_unwatched_path, 1);
        assert_eq!(stats.rejected_unresolved_path, 1);
        assert_eq!(stats.evaluated, stats.recorded + stats.filtered);
        assert_eq!(stats.observations, stats.normalized + stats.rejected());
        assert_eq!(stats.recorded, 0);
        assert_eq!(stats.filtered, 1);
    }

    #[test]
    fn unknown_dotenv_read_is_recorded_by_existing_shadow_deny() {
        let catalog = Catalog::from_yaml(CATALOG).expect("catalog");
        let mut table = ProcessTable::new(catalog);
        let mut procs = ProcessIndex::default();
        let mut queue = Queue::open_in_memory(QueueConfig::default()).expect("queue");
        // `**/.env` matches a file named `.env`. A watched name such as `phase3.env`
        // is collected, then left unrecorded unless the actor is attributed.
        let outcome = run(
            Observation::File {
                pid: 77,
                kind: EventKind::FileRead,
                path: r"C:\Users\Ada\project\.env".into(),
                target_path: None,
                result: events::OperationResult::Succeeded,
                resolved: true,
            },
            &mut table,
            &mut procs,
            &mut queue,
        );
        assert_eq!(outcome, RecordOutcome::Recorded);
        assert_eq!(queue.stats().expect("stats").events, 1);
    }

    #[test]
    fn diagnostics_json_keeps_filtered_separate_from_recorded() {
        let pipeline = PipelineStats {
            observations: 2,
            normalized: 2,
            evaluated: 2,
            filtered: 2,
            ..PipelineStats::default()
        };
        let value = diagnostics_json(&pipeline, &CollectorStats::default(), 0);
        assert_eq!(value["filtered"], 2);
        assert_eq!(value["recorded"], 0);
        assert_eq!(value["lost"], 0);
    }
}
