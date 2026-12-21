//! Platform adapter interface shared by the Linux, Windows and macOS adapters.
//!
//! Every adapter reports a [`CapabilitySet`] detected at runtime, so the daemon and the
//! dashboard only ever claim protections the host can actually provide. Monitoring and
//! enforcement are reported separately per category.

use events::Event;
use serde::{Deserialize, Serialize};
use std::io::BufRead;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Process,
    File,
    Network,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Enforcement {
    /// The host cannot block this category.
    Unavailable,
    /// Blocking only for agents started through `shieldops-agent-run` (Landlock, seccomp,
    /// AppContainer, job objects, dedicated cgroup).
    LaunchedOnly,
    /// Synchronous blocking for any process (BPF LSM, fanotify, WFP, Endpoint Security).
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    pub category: Category,
    /// Mechanism providing monitoring, or `None` when this category is not observed.
    pub monitor: Option<String>,
    pub enforcement: Enforcement,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforce_mechanism: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySet {
    pub adapter: String,
    pub os: String,
    pub capabilities: Vec<Capability>,
}

impl CapabilitySet {
    pub fn get(&self, c: Category) -> Option<&Capability> {
        self.capabilities.iter().find(|x| x.category == c)
    }

    pub fn can_enforce(&self, c: Category) -> bool {
        self.get(c)
            .is_some_and(|x| x.enforcement != Enforcement::Unavailable)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("line {line}: {source}")]
    BadEvent {
        line: usize,
        #[source]
        source: events::EventError,
    },
    #[error("{0} is not supported by this adapter")]
    Unsupported(&'static str),
}

/// Returned by the event sink to keep going or stop the adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Continue,
    Stop,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RunSummary {
    pub events: u64,
    /// Events the OS or the adapter reported as lost (ring-buffer overrun, ETW buffer drop).
    pub lost: u64,
}

/// A concrete blocking measure the enforcement layer asks an adapter to install, for
/// mechanisms that are configured ahead of time rather than answered per event
/// (WFP filters, cgroup connect programs, Landlock rulesets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementPlan {
    pub rule_id: String,
    pub category: Category,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedEnforcement {
    pub id: String,
    pub plan: EnforcementPlan,
    pub mechanism: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verification {
    Verified,
    Unverified,
    Failed,
}

pub trait PlatformAdapter {
    fn name(&self) -> &str;

    fn capabilities(&self) -> CapabilitySet;

    /// Deliver events to `sink` until the source ends or the sink returns [`Flow::Stop`].
    fn run(&mut self, sink: &mut dyn FnMut(Event) -> Flow) -> Result<RunSummary, AdapterError>;

    fn install_enforcement(
        &mut self,
        _plan: &EnforcementPlan,
    ) -> Result<AppliedEnforcement, AdapterError> {
        Err(AdapterError::Unsupported("enforcement"))
    }

    fn remove_enforcement(&mut self, _id: &str) -> Result<(), AdapterError> {
        Err(AdapterError::Unsupported("enforcement"))
    }

    /// Check independently that an installed measure is still in place and effective.
    fn verify(&self, _applied: &AppliedEnforcement) -> Verification {
        Verification::Unverified
    }
}

/// Replays newline-delimited JSON events from a file or stdin. Used by
/// `shieldops-agent policy evaluate` and by tests; it observes nothing on the host.
pub struct ReplayAdapter<R: BufRead> {
    reader: R,
}

impl<R: BufRead> ReplayAdapter<R> {
    pub fn new(reader: R) -> Self {
        ReplayAdapter { reader }
    }
}

impl<R: BufRead> PlatformAdapter for ReplayAdapter<R> {
    fn name(&self) -> &str {
        "replay"
    }

    fn capabilities(&self) -> CapabilitySet {
        let cap = |category| Capability {
            category,
            monitor: Some("replay".into()),
            enforcement: Enforcement::Unavailable,
            enforce_mechanism: None,
            note: Some("recorded events; nothing on this host is observed or blocked".into()),
        };
        CapabilitySet {
            adapter: "replay".into(),
            os: std::env::consts::OS.into(),
            capabilities: vec![
                cap(Category::Process),
                cap(Category::File),
                cap(Category::Network),
            ],
        }
    }

    fn run(&mut self, sink: &mut dyn FnMut(Event) -> Flow) -> Result<RunSummary, AdapterError> {
        let mut summary = RunSummary::default();
        let mut line = String::new();
        let mut n = 0usize;
        loop {
            line.clear();
            if self.reader.read_line(&mut line)? == 0 {
                break;
            }
            n += 1;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            let event = Event::from_json(trimmed)
                .map_err(|source| AdapterError::BadEvent { line: n, source })?;
            summary.events += 1;
            if sink(event) == Flow::Stop {
                break;
            }
        }
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const LINES: &str = r#"# comment
{"kind":"file.read","actor":{"pid":1,"exe":"/bin/cat"},"object":{"type":"file","path":"/etc/hosts"}}

{"kind":"net.connect","actor":{"pid":1,"exe":"/bin/curl"},"object":{"type":"network","ip":"10.0.0.1","port":443}}
"#;

    #[test]
    fn replays_events_and_skips_comments() {
        let mut a = ReplayAdapter::new(Cursor::new(LINES));
        let mut seen = Vec::new();
        let s = a
            .run(&mut |e| {
                seen.push(e.kind);
                Flow::Continue
            })
            .expect("run");
        assert_eq!(s.events, 2);
        assert_eq!(seen.len(), 2);
    }

    #[test]
    fn reports_line_numbers() {
        let mut a = ReplayAdapter::new(Cursor::new("\n{\"kind\":\"bogus\"}\n"));
        let err = a.run(&mut |_| Flow::Continue).expect_err("bad");
        assert!(
            matches!(err, AdapterError::BadEvent { line: 2, .. }),
            "{err}"
        );
    }

    #[test]
    fn stop_ends_early() {
        let mut a = ReplayAdapter::new(Cursor::new(LINES));
        let s = a.run(&mut |_| Flow::Stop).expect("run");
        assert_eq!(s.events, 1);
    }

    #[test]
    fn replay_never_claims_enforcement() {
        let a = ReplayAdapter::new(Cursor::new(""));
        let caps = a.capabilities();
        for c in [Category::Process, Category::File, Category::Network] {
            assert!(!caps.can_enforce(c));
        }
        let mut a = a;
        assert!(
            a.install_enforcement(&EnforcementPlan {
                rule_id: "r".into(),
                category: Category::File,
                description: String::new()
            })
            .is_err()
        );
    }
}
