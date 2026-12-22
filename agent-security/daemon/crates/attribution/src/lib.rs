//! Agent discovery and process attribution.
//!
//! Answers "which AI agent, if any, caused this event?" with an explicit [`Confidence`].
//! Signals, strongest first:
//!
//! 1. the process was started by the ShieldOps launcher ([`ProcessTable::register_launched`]),
//! 2. executable SHA-256, or code signer *and* name/argv, matched the [`Catalog`],
//! 3. executable name / path / argv matched the catalog,
//! 4. ancestry: descendants inherit the attribution of the closest attributed ancestor.
//!
//! Processes are keyed by `(pid, start_time)` so PID reuse never transfers an attribution.

use events::{Actor, Attribution, Confidence, Object};
use serde::Deserialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

pub const CATALOG_SCHEMA_VERSION: u16 = 1;
const EXITED_RETENTION: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    #[error("cannot read catalog: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid catalog YAML: {0}")]
    Yaml(#[from] serde_norway::Error),
    #[error("unsupported catalog schema_version {0}")]
    Schema(u16),
    #[error("agent {0:?}: {1}")]
    Invalid(String, &'static str),
    #[error("duplicate agent id {0:?}")]
    Duplicate(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub schema_version: u16,
    pub agents: Vec<AgentDef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDef {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(rename = "match")]
    pub matchers: Vec<Matcher>,
    /// Code-signing identities that upgrade a name/argv match to `confirmed`.
    #[serde(default)]
    pub signers: Vec<String>,
    /// Known executable hashes; a hash match alone is `confirmed`.
    #[serde(default)]
    pub sha256: Vec<String>,
}

/// All fields that are present must match. Within a field, any listed value matches.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Matcher {
    /// Executable basename, case-insensitive (`claude`, `node.exe`).
    #[serde(default)]
    pub exe_names: Vec<String>,
    /// Substring of the full executable path, case-insensitive.
    #[serde(default)]
    pub path_contains: Vec<String>,
    /// Substring of any argv element.
    #[serde(default)]
    pub argv_contains: Vec<String>,
}

/// Facts about one process image, independent of how they were observed.
#[derive(Debug, Clone, Copy)]
pub struct ProcFacts<'a> {
    pub exe: &'a str,
    pub argv: &'a [String],
    pub sha256: Option<&'a str>,
    pub signer: Option<&'a str>,
}

impl<'a> From<&'a Actor> for ProcFacts<'a> {
    fn from(a: &'a Actor) -> Self {
        ProcFacts {
            exe: &a.exe,
            argv: &a.argv,
            sha256: a.exe_sha256.as_deref(),
            signer: a.signer.as_deref(),
        }
    }
}

impl Catalog {
    pub fn empty() -> Self {
        Catalog {
            schema_version: CATALOG_SCHEMA_VERSION,
            agents: Vec::new(),
        }
    }

    pub fn from_yaml(text: &str) -> Result<Self, CatalogError> {
        let catalog: Catalog = serde_norway::from_str(text)?;
        catalog.validate()?;
        Ok(catalog)
    }

    pub fn load(path: &Path) -> Result<Self, CatalogError> {
        Self::from_yaml(&std::fs::read_to_string(path)?)
    }

    fn validate(&self) -> Result<(), CatalogError> {
        if self.schema_version != CATALOG_SCHEMA_VERSION {
            return Err(CatalogError::Schema(self.schema_version));
        }
        let mut seen = std::collections::HashSet::new();
        for a in &self.agents {
            if a.id.is_empty() || !a.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return Err(CatalogError::Invalid(
                    a.id.clone(),
                    "id must be [A-Za-z0-9-]+",
                ));
            }
            if !seen.insert(a.id.as_str()) {
                return Err(CatalogError::Duplicate(a.id.clone()));
            }
            if a.matchers.is_empty() && a.sha256.is_empty() {
                return Err(CatalogError::Invalid(
                    a.id.clone(),
                    "needs at least one matcher or sha256",
                ));
            }
            for m in &a.matchers {
                if m.exe_names.is_empty()
                    && m.path_contains.is_empty()
                    && m.argv_contains.is_empty()
                {
                    return Err(CatalogError::Invalid(
                        a.id.clone(),
                        "empty matcher matches everything",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Identify the agent a single process image belongs to, ignoring ancestry.
    /// Agents are checked in catalog order; the first match wins, so list specific
    /// agents before generic ones.
    pub fn identify(&self, facts: ProcFacts<'_>) -> Option<Attribution> {
        for agent in &self.agents {
            if let Some(sha) = facts.sha256
                && agent.sha256.iter().any(|h| h.eq_ignore_ascii_case(sha))
            {
                return Some(attr(
                    &agent.id,
                    Confidence::Confirmed,
                    "sha256 matched catalog",
                ));
            }
            if agent.matchers.iter().any(|m| m.matches(facts)) {
                let signed = facts
                    .signer
                    .is_some_and(|s| agent.signers.iter().any(|known| known == s));
                return Some(if signed {
                    attr(
                        &agent.id,
                        Confidence::Confirmed,
                        "signer and name matched catalog",
                    )
                } else {
                    attr(&agent.id, Confidence::Likely, "name/argv matched catalog")
                });
            }
        }
        None
    }
}

impl Matcher {
    fn matches(&self, f: ProcFacts<'_>) -> bool {
        let base = basename(f.exe);
        let name_ok = self.exe_names.is_empty()
            || self.exe_names.iter().any(|n| n.eq_ignore_ascii_case(base));
        let path_ok = self.path_contains.is_empty() || {
            let lower = f.exe.to_ascii_lowercase().replace('\\', "/");
            self.path_contains
                .iter()
                .any(|p| lower.contains(&p.to_ascii_lowercase()))
        };
        let argv_ok = self.argv_contains.is_empty()
            || self
                .argv_contains
                .iter()
                .any(|needle| f.argv.iter().any(|a| a.contains(needle.as_str())));
        name_ok && path_ok && argv_ok
    }
}

fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn attr(agent: &str, confidence: Confidence, reason: &str) -> Attribution {
    Attribution {
        agent_id: Some(agent.to_string()),
        confidence,
        chain: Vec::new(),
        reason: Some(reason.to_string()),
    }
}

#[derive(Debug, Clone)]
struct Entry {
    start_time: u64,
    attribution: Attribution,
    exited: bool,
}

/// A snapshot of one running process, used to seed the table when the daemon starts.
#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub start_time: u64,
    pub exe: String,
    pub argv: Vec<String>,
    pub sha256: Option<String>,
    pub signer: Option<String>,
}

/// Live process tree with per-process attribution.
pub struct ProcessTable {
    catalog: Catalog,
    procs: HashMap<u32, Vec<Entry>>,
    launched: HashMap<(u32, u64), String>,
    exited: VecDeque<(u32, u64)>,
}

impl ProcessTable {
    pub fn new(catalog: Catalog) -> Self {
        ProcessTable {
            catalog,
            procs: HashMap::new(),
            launched: HashMap::new(),
            exited: VecDeque::new(),
        }
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub fn len(&self) -> usize {
        self.procs.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Record that the ShieldOps launcher started `agent_id` as this process. Must be called
    /// before the process's exec event is observed.
    pub fn register_launched(&mut self, pid: u32, start_time: u64, agent_id: &str) {
        self.launched
            .insert((pid, start_time), agent_id.to_string());
    }

    /// Seed the table from a process listing taken at daemon start-up.
    ///
    /// A parent is applied only after that parent has been attributed. Start time is
    /// not a safe order: Windows stores `0` when the creation time cannot be read, and
    /// a child can otherwise be visited before a parent that is present in the listing.
    /// A process whose parent is absent from the listing stays `unknown`.
    pub fn seed(&mut self, snapshot: Vec<ProcInfo>) {
        let present: HashSet<u32> = snapshot.iter().map(|p| p.pid).collect();
        let mut pending = snapshot;
        loop {
            let before = pending.len();
            let mut deferred = Vec::new();
            for p in pending {
                let parent_pending =
                    p.ppid != 0 && present.contains(&p.ppid) && self.lookup(p.ppid, None).is_none();
                if parent_pending {
                    deferred.push(p);
                    continue;
                }
                self.seed_one(p);
            }
            if deferred.is_empty() {
                break;
            }
            if deferred.len() == before {
                for p in deferred {
                    self.seed_one(p);
                }
                break;
            }
            pending = deferred;
        }
    }

    fn seed_one(&mut self, p: ProcInfo) {
        let parent = if p.ppid == 0 {
            Some(Attribution::no_agent())
        } else {
            self.lookup(p.ppid, None)
        };
        let facts = ProcFacts {
            exe: &p.exe,
            argv: &p.argv,
            sha256: p.sha256.as_deref(),
            signer: p.signer.as_deref(),
        };
        let a = self.resolve(p.pid, p.start_time, facts, parent);
        self.insert(p.pid, p.start_time, a);
    }

    /// Process a `process.exec` event. Returns the attribution of the *new* image.
    pub fn observe_exec(&mut self, actor: &Actor, object: &Object) -> Option<Attribution> {
        let Object::Process {
            pid,
            start_time,
            exe,
            argv,
            exe_sha256,
            signer,
        } = object
        else {
            return None;
        };
        let parent = Some(self.attribute_actor(actor));
        let facts = ProcFacts {
            exe,
            argv,
            sha256: exe_sha256.as_deref(),
            signer: signer.as_deref(),
        };
        let a = self.resolve(*pid, *start_time, facts, parent);
        self.insert(*pid, *start_time, a.clone());
        Some(a)
    }

    /// Record a fork. The child inherits the parent's attribution until it execs a new image.
    /// `child_start` must differ from any previous process that used the same pid.
    pub fn observe_fork(
        &mut self,
        parent: &Actor,
        child_pid: u32,
        child_start: u64,
    ) -> Attribution {
        let parent_attr = self.attribute_actor(parent);
        let inherited = if parent_attr.confidence.is_attributed() {
            let mut chain = Vec::with_capacity(parent_attr.chain.len() + 1);
            chain.push(child_pid);
            chain.extend(
                parent_attr
                    .chain
                    .iter()
                    .copied()
                    .filter(|&c| c != child_pid),
            );
            Attribution {
                chain,
                reason: Some("descendant of attributed process".into()),
                ..parent_attr
            }
        } else if parent_attr.confidence == Confidence::Unknown {
            Attribution::unknown()
        } else {
            Attribution::no_agent()
        };
        self.insert(child_pid, child_start, inherited.clone());
        inherited
    }

    pub fn observe_exit(&mut self, pid: u32, start_time: u64) {
        if let Some(entries) = self.procs.get_mut(&pid) {
            for e in entries
                .iter_mut()
                .filter(|e| e.start_time == start_time || start_time == 0)
            {
                e.exited = true;
            }
        }
        self.launched.remove(&(pid, start_time));
        self.exited.push_back((pid, start_time));
        while self.exited.len() > EXITED_RETENTION {
            if let Some((p, st)) = self.exited.pop_front()
                && let Some(entries) = self.procs.get_mut(&p)
            {
                entries.retain(|e| !(e.exited && (e.start_time == st || st == 0)));
                if entries.is_empty() {
                    self.procs.remove(&p);
                }
            }
        }
    }

    /// Attribution for the process that performed an operation.
    pub fn attribute_actor(&self, actor: &Actor) -> Attribution {
        let st = (actor.start_time != 0).then_some(actor.start_time);
        if let Some(a) = self.lookup(actor.pid, st) {
            return a;
        }
        if let Some(mut a) = self.catalog.identify(ProcFacts::from(actor)) {
            a.chain = vec![actor.pid];
            return a;
        }
        // init has no ancestry to miss. A missing ppid deserializes as 0, so ppid alone is
        // not trusted here.
        if actor.pid == 1 {
            return Attribution::no_agent();
        }
        Attribution::unknown()
    }

    fn resolve(
        &self,
        pid: u32,
        start_time: u64,
        facts: ProcFacts<'_>,
        parent: Option<Attribution>,
    ) -> Attribution {
        if let Some(agent) = self.launched.get(&(pid, start_time)) {
            let mut a = attr(
                agent,
                Confidence::Confirmed,
                "started by shieldops launcher",
            );
            a.chain = vec![pid];
            return a;
        }
        if let Some(mut own) = self.catalog.identify(facts) {
            own.chain = vec![pid];
            return own;
        }
        match parent {
            Some(p) if p.confidence.is_attributed() => {
                let mut chain = Vec::with_capacity(p.chain.len() + 1);
                chain.push(pid);
                chain.extend(p.chain.iter().copied().filter(|&c| c != pid));
                Attribution {
                    chain,
                    reason: Some("descendant of attributed process".into()),
                    ..p
                }
            }
            Some(p) if p.confidence == Confidence::Unknown => Attribution::unknown(),
            Some(_) => Attribution::no_agent(),
            None => Attribution::unknown(),
        }
    }

    /// Most recent entry for `pid` that started at or before `start_time`.
    fn lookup(&self, pid: u32, start_time: Option<u64>) -> Option<Attribution> {
        let entries = self.procs.get(&pid)?;
        let found = match start_time {
            Some(st) => entries.iter().rfind(|e| e.start_time == st).or_else(|| {
                entries
                    .iter()
                    .filter(|e| e.start_time <= st && !e.exited)
                    .max_by_key(|e| e.start_time)
            }),
            None => entries
                .iter()
                .filter(|e| !e.exited)
                .max_by_key(|e| e.start_time),
        };
        found.map(|e| e.attribution.clone())
    }

    fn insert(&mut self, pid: u32, start_time: u64, attribution: Attribution) {
        let entries = self.procs.entry(pid).or_default();
        if let Some(e) = entries.iter_mut().find(|e| e.start_time == start_time) {
            // exec() in place: same process, new image.
            e.attribution = attribution;
            e.exited = false;
        } else {
            entries.push(Entry {
                start_time,
                attribution,
                exited: false,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CATALOG: &str = r#"
schema_version: 1
agents:
  - id: claude-code
    name: Claude Code
    vendor: Anthropic
    signers: ["Anthropic PBC"]
    match:
      - exe_names: [claude, claude.exe]
      - exe_names: [node, node.exe]
        argv_contains: ["@anthropic-ai/claude-code"]
  - id: aider
    name: Aider
    match:
      - argv_contains: ["aider"]
        exe_names: [python3, python, aider]
"#;

    fn table() -> ProcessTable {
        ProcessTable::new(Catalog::from_yaml(CATALOG).expect("catalog"))
    }

    fn actor(pid: u32, ppid: u32, st: u64, exe: &str) -> Actor {
        Actor {
            pid,
            ppid,
            start_time: st,
            exe: exe.into(),
            ..Default::default()
        }
    }

    fn exec(pid: u32, st: u64, exe: &str, argv: &[&str]) -> Object {
        Object::Process {
            pid,
            start_time: st,
            exe: exe.into(),
            argv: argv.iter().map(|s| s.to_string()).collect(),
            exe_sha256: None,
            signer: None,
        }
    }

    fn seeded() -> ProcessTable {
        let mut t = table();
        t.seed(vec![
            ProcInfo {
                pid: 1,
                ppid: 0,
                start_time: 1,
                exe: "/sbin/init".into(),
                argv: vec![],
                sha256: None,
                signer: None,
            },
            ProcInfo {
                pid: 100,
                ppid: 1,
                start_time: 10,
                exe: "/bin/bash".into(),
                argv: vec![],
                sha256: None,
                signer: None,
            },
        ]);
        t
    }

    #[test]
    fn catalog_identifies_by_argv_and_name() {
        let c = Catalog::from_yaml(CATALOG).expect("catalog");
        let argv = vec![
            "node".to_string(),
            "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js".into(),
        ];
        let a = c
            .identify(ProcFacts {
                exe: "/usr/bin/node",
                argv: &argv,
                sha256: None,
                signer: None,
            })
            .expect("match");
        assert_eq!(a.agent_id.as_deref(), Some("claude-code"));
        assert_eq!(a.confidence, Confidence::Likely);
        let plain = vec!["node".to_string(), "server.js".into()];
        assert!(
            c.identify(ProcFacts {
                exe: "/usr/bin/node",
                argv: &plain,
                sha256: None,
                signer: None
            })
            .is_none()
        );
    }

    #[test]
    fn signer_upgrades_to_confirmed_but_signer_alone_does_not_match() {
        let c = Catalog::from_yaml(CATALOG).expect("catalog");
        let a = c
            .identify(ProcFacts {
                exe: "C:\\Tools\\claude.exe",
                argv: &[],
                sha256: None,
                signer: Some("Anthropic PBC"),
            })
            .expect("match");
        assert_eq!(a.confidence, Confidence::Confirmed);
        assert!(
            c.identify(ProcFacts {
                exe: "/usr/bin/other",
                argv: &[],
                sha256: None,
                signer: Some("Anthropic PBC")
            })
            .is_none()
        );
    }

    #[test]
    fn descendants_inherit_attribution() {
        let mut t = seeded();
        let a = t
            .observe_exec(
                &actor(100, 1, 10, "/bin/bash"),
                &exec(200, 20, "/usr/bin/claude", &["claude"]),
            )
            .expect("exec");
        assert_eq!(a.agent_id.as_deref(), Some("claude-code"));

        let sh = t
            .observe_exec(
                &actor(200, 100, 20, "/usr/bin/claude"),
                &exec(300, 30, "/bin/sh", &["sh", "-c", "cat ~/.ssh/id_rsa"]),
            )
            .expect("exec");
        assert_eq!(sh.agent_id.as_deref(), Some("claude-code"));
        assert_eq!(sh.confidence, Confidence::Likely);
        assert_eq!(sh.chain, vec![300, 200]);

        let cat = t.attribute_actor(&actor(300, 200, 30, "/bin/sh"));
        assert_eq!(cat.agent_id.as_deref(), Some("claude-code"));
    }

    #[test]
    fn exec_in_place_keeps_attribution() {
        let mut t = seeded();
        t.observe_exec(
            &actor(100, 1, 10, "/bin/bash"),
            &exec(200, 20, "/usr/bin/claude", &[]),
        );
        let a = t
            .observe_exec(
                &actor(200, 100, 20, "/usr/bin/claude"),
                &exec(200, 20, "/usr/bin/git", &["git", "push"]),
            )
            .expect("exec");
        assert_eq!(a.agent_id.as_deref(), Some("claude-code"));
    }

    #[test]
    fn user_shell_is_not_an_agent() {
        let mut t = seeded();
        let a = t
            .observe_exec(
                &actor(100, 1, 10, "/bin/bash"),
                &exec(201, 21, "/usr/bin/vim", &["vim"]),
            )
            .expect("exec");
        assert_eq!(a.confidence, Confidence::NoAgent);
        assert!(a.agent_id.is_none());
    }

    #[test]
    fn unseen_actor_is_unknown() {
        let t = seeded();
        let a = t.attribute_actor(&actor(4242, 4000, 99, "/usr/bin/curl"));
        assert_eq!(a.confidence, Confidence::Unknown);
    }

    #[test]
    fn launcher_registration_is_confirmed() {
        let mut t = seeded();
        t.register_launched(500, 50, "aider");
        let a = t
            .observe_exec(
                &actor(100, 1, 10, "/bin/bash"),
                &exec(500, 50, "/usr/bin/python3", &["python3", "app.py"]),
            )
            .expect("exec");
        assert_eq!(a.agent_id.as_deref(), Some("aider"));
        assert_eq!(a.confidence, Confidence::Confirmed);
    }

    #[test]
    fn pid_reuse_does_not_transfer_attribution() {
        let mut t = seeded();
        t.observe_exec(
            &actor(100, 1, 10, "/bin/bash"),
            &exec(200, 20, "/usr/bin/claude", &[]),
        );
        t.observe_exit(200, 20);
        let reused = t
            .observe_exec(
                &actor(100, 1, 10, "/bin/bash"),
                &exec(200, 90, "/usr/bin/top", &["top"]),
            )
            .expect("exec");
        assert_eq!(reused.confidence, Confidence::NoAgent);
        let a = t.attribute_actor(&actor(200, 100, 90, "/usr/bin/top"));
        assert_eq!(a.confidence, Confidence::NoAgent);
    }

    #[test]
    fn fork_inherits_parent_until_exec() {
        let mut t = seeded();
        t.observe_exec(
            &actor(100, 1, 10, "/bin/bash"),
            &exec(200, 20, "/usr/bin/claude", &["claude"]),
        );
        let child = t.observe_fork(&actor(200, 100, 20, "/usr/bin/claude"), 300, 30);
        assert_eq!(child.agent_id.as_deref(), Some("claude-code"));
        assert_eq!(child.confidence, Confidence::Likely);
        let user = t.observe_fork(&actor(100, 1, 10, "/bin/bash"), 301, 31);
        assert_eq!(user.confidence, Confidence::NoAgent);
        let gap = t.observe_fork(&actor(4242, 1, 9, "/usr/bin/curl"), 302, 32);
        assert_eq!(gap.confidence, Confidence::Unknown);
    }

    fn proc(pid: u32, ppid: u32, start_time: u64, exe: &str) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            start_time,
            exe: exe.into(),
            argv: Vec::new(),
            sha256: None,
            signer: None,
        }
    }

    #[test]
    fn seed_attributes_child_after_parent_even_when_child_sorts_first() {
        let mut t = table();
        // Creation time 0 means the Windows snapshot could not read the child's time.
        // PID order would also visit this child before its parent.
        t.seed(vec![
            proc(40, 50, 0, r"C:\Windows\System32\cmd.exe"),
            proc(
                50,
                1,
                10,
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            ),
            proc(1, 0, 1, r"C:\Windows\System32\smss.exe"),
        ]);
        let child = t.attribute_actor(&actor(40, 50, 0, r"C:\Windows\System32\cmd.exe"));
        assert_eq!(child.confidence, Confidence::NoAgent);
        let parent = t.attribute_actor(&actor(
            50,
            1,
            10,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ));
        assert_eq!(parent.confidence, Confidence::NoAgent);
    }

    #[test]
    fn seed_keeps_unknown_when_parent_is_absent() {
        let mut t = table();
        t.seed(vec![proc(40, 50, 10, r"C:\Windows\System32\cmd.exe")]);
        let child = t.attribute_actor(&actor(40, 50, 10, r"C:\Windows\System32\cmd.exe"));
        assert_eq!(child.confidence, Confidence::Unknown);
    }

    #[test]
    fn rejects_catch_all_matcher() {
        let bad = "schema_version: 1\nagents:\n  - id: x\n    name: X\n    match:\n      - {}\n";
        assert!(matches!(
            Catalog::from_yaml(bad),
            Err(CatalogError::Invalid(..))
        ));
    }
}
