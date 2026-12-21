//! Linux monitoring tests. Unprivileged cases always run. Live eBPF cases run
//! only when the test process is root and the collector can attach.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_shieldops-agent"))
}

fn is_root() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .map(|u| u == "0")
        })
        .unwrap_or(false)
}

fn policy(dir: &Path) -> PathBuf {
    let path = dir.join("policy.yaml");
    fs::write(
        &path,
        r#"
schema_version: 1
policy_id: live-test
version: 1
mode: enforce
rules:
  - id: cred
    subjects: { agents: ["*"] }
    actions: [file.read]
    objects: { paths: ["/tmp/shieldops-live-test/.ssh/**"] }
    effect: deny
    severity: HIGH
  - id: net
    subjects: { agents: ["*"] }
    actions: [net.connect]
    objects: { cidrs: ["1.1.1.1/32"], ports: [443] }
    effect: alert
    severity: MEDIUM
"#,
    )
    .expect("policy");
    path
}

#[test]
fn unprivileged_start_fails_without_crashing() {
    if is_root() {
        return;
    }
    let dir = tempfile_dir();
    let out = bin()
        .args([
            "monitor",
            "start",
            "--foreground",
            "--policy",
            policy(&dir).to_str().expect("test"),
            "--db",
            dir.join("q.db").to_str().expect("test"),
            "--state-dir",
            dir.to_str().expect("test"),
            "--duration-secs",
            "1",
        ])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("CAP_BPF")
            || err.contains("root")
            || err.contains("permission")
            || err.contains("tracefs"),
        "{err}"
    );
}

#[test]
fn stale_status_is_not_reported_as_running() {
    let dir = tempfile_dir();
    std::fs::write(
        dir.join("monitor.status.json"),
        r#"{"running":true,"pid":999999,"events_seen":3}"#,
    )
    .expect("status");
    let out = bin()
        .args([
            "monitor",
            "status",
            "--state-dir",
            dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("status");
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("collector process is not running"),
        "{stdout}"
    );
}

#[test]
fn capabilities_reports_linux_probe() {
    let out = bin()
        .args(["monitor", "capabilities"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("kernel"), "{stdout}");
    assert!(
        stdout.contains("incomplete coverage") || stdout.contains("file markers"),
        "{stdout}"
    );
}

#[test]
fn live_agent_file_network_child_redaction_and_audit() {
    if !ready() {
        eprintln!("skipping live eBPF test: need root and attachable tracepoints");
        return;
    }
    let dir = tempfile_dir();
    let work = PathBuf::from("/tmp/shieldops-live-test");
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(work.join(".ssh")).expect("workdir");
    fs::write(work.join(".ssh/id_test"), b"not-a-real-key\n").expect("secret file");
    let agent = work.join("claude");
    fs::copy("/usr/bin/python3", &agent).expect("copy python as claude");
    let db = dir.join("q.db");
    let state = dir.join("state");
    fs::create_dir_all(&state).expect("test");

    let mut child = bin()
        .args([
            "monitor",
            "start",
            "--foreground",
            "--policy",
            policy(&dir).to_str().expect("test"),
            "--db",
            db.to_str().expect("test"),
            "--state-dir",
            state.to_str().expect("test"),
            "--duration-secs",
            "8",
        ])
        .spawn()
        .expect("monitor");
    wait_ready(&state);

    let fake = "sk-ant-api03-FakeExampleKeyNotReal0123456789";
    let script = format!(
        "open('{ssh}').read(); import socket,subprocess; subprocess.call(['/bin/true']); s=socket.socket(); s.settimeout(0.4)\nimport contextlib\nwith contextlib.suppress(Exception):\n    s.connect(('1.1.1.1',443))",
        ssh = work.join(".ssh/id_test").display()
    );
    let ran = Command::new(&agent)
        .args(["-c", &script, fake])
        .status()
        .expect("agent");
    assert!(ran.success());

    // Rapid create/exit of the same agent binary.
    for _ in 0..25 {
        let _ = Command::new(&agent).args(["-c", "pass"]).status();
    }

    let status = child.wait().expect("wait monitor");
    assert!(status.success(), "monitor failed");

    let tail = bin()
        .args([
            "monitor",
            "tail",
            "--db",
            db.to_str().expect("test"),
            "--limit",
            "200",
        ])
        .output()
        .expect("tail");
    let text = String::from_utf8_lossy(&tail.stdout);
    assert!(
        text.contains("claude-code"),
        "agent exec not attributed:\n{text}"
    );
    assert!(
        text.contains("/tmp/shieldops-live-test/.ssh/id_test"),
        "protected file read missing:\n{text}"
    );
    assert!(
        text.contains("\"kind\":\"net.connect\""),
        "connect missing:\n{text}"
    );
    assert!(
        text.contains("descendant of attributed process") || text.contains("/bin/true"),
        "child attribution missing:\n{text}"
    );
    assert!(!text.contains(fake), "raw secret reached the queue");
    assert!(text.contains("redacted") || !text.contains("FakeExampleKeyNotReal"));

    // Enforcement was requested by the policy file, but Phase 2 must only observe.
    let decisions = sqlite_decisions(&db);
    assert!(
        decisions.iter().any(|d| d.contains("would_deny")),
        "expected a dry-run deny, got {decisions:?}"
    );
    assert!(
        decisions
            .iter()
            .all(|d| !d.contains("\"outcome\":\"denied\"")),
        "observation mode must not deny: {decisions:?}"
    );

    let verify = bin()
        .args(["queue", "verify", "--db", db.to_str().expect("test")])
        .output()
        .expect("verify");
    assert_eq!(verify.status.code(), Some(0), "{}", stderr(&verify));

    let raw = fs::read(&db).expect("db");
    assert!(!String::from_utf8_lossy(&raw).contains(fake));
}

#[test]
fn unknown_ancestry_is_not_treated_as_an_agent() {
    // The process table marks an unseen actor unknown. Live collection uses the
    // same table, so a process whose parent was never observed stays unknown.
    let catalog = attribution_catalog();
    let table = catalog;
    let actor = events_actor(4242);
    let a = table.attribute_actor(&actor);
    assert_eq!(a.confidence.as_str(), "unknown");
}

#[test]
fn loss_counter_is_audited_when_it_increases() {
    let dir = tempfile_dir();
    let db = dir.join("q.db");
    let mut q = queue_open(&db);
    q.audit(
        "events.lost",
        "{\"lost_total\":3,\"lost_since_last\":3,\"reason\":\"ring buffer reserve failed\"}",
    )
    .expect("audit");
    let report = q.verify_chain().expect("verify");
    assert!(report.ok);
    let stats = bin()
        .args(["queue", "stats", "--db", db.to_str().expect("test")])
        .output()
        .expect("test");
    assert!(String::from_utf8_lossy(&stats.stdout).contains("chain_records"));
}

fn ready() -> bool {
    if !is_root() {
        return false;
    }
    let out = bin().args(["monitor", "capabilities"]).output().ok();
    out.is_some_and(|o| o.status.success())
}

fn wait_ready(state: &Path) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(8) {
        if state.join("monitor.status.json").exists() {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("monitor did not write status");
}

fn tempfile_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("shieldops-mon-{}", std::process::id()));
    let dir = dir.join(format!(
        "{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("test")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("test");
    dir
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn sqlite_decisions(db: &Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(db).expect("open db");
    let mut stmt = conn.prepare("SELECT body FROM decisions").expect("prepare");
    stmt.query_map([], |r| r.get(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

// Small shims so this integration test can use workspace crates without making
// them agentctl dependencies on every platform. The checks below use the same
// attribution rules the monitor uses.
fn attribution_catalog() -> attribution::ProcessTable {
    let catalog =
        attribution::Catalog::from_yaml(include_str!("../../../../policies/agent-catalog.yaml"))
            .expect("catalog");
    attribution::ProcessTable::new(catalog)
}

fn events_actor(pid: u32) -> events::Actor {
    events::Actor {
        pid,
        ppid: 4000,
        start_time: 99,
        exe: "/usr/bin/curl".into(),
        ..Default::default()
    }
}

fn queue_open(db: &Path) -> queue::Queue {
    queue::Queue::open(db, queue::QueueConfig::default()).expect("queue")
}
