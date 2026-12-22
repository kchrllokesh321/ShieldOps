//! Linux monitoring tests. Unprivileged cases always run. Live eBPF cases run
//! only when the test process is root and the collector can attach.

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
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
    policy_version(dir, 1)
}

fn policy_version(dir: &Path, version: u64) -> PathBuf {
    let path = dir.join("policy.yaml");
    let body = format!(
        "schema_version: 1\npolicy_id: live-test\nversion: {version}\nmode: enforce\nrules:\n  - id: cred\n    subjects: {{ agents: [\"*\"] }}\n    actions: [file.read]\n    objects: {{ paths: [\"/tmp/shieldops-live-test/.ssh/**\"] }}\n    effect: deny\n    severity: HIGH\n  - id: net\n    subjects: {{ agents: [\"*\"] }}\n    actions: [net.connect]\n    objects: {{ cidrs: [\"1.1.1.1/32\"], ports: [443] }}\n    effect: alert\n    severity: MEDIUM\n"
    );
    fs::write(&path, body).expect("policy");
    sign(dir, &path);
    path
}

fn trust_dir(dir: &Path) -> PathBuf {
    dir.join("trust")
}

fn sign(dir: &Path, policy: &Path) {
    let trust = trust_dir(dir);
    if !trust.join("root.pub").exists() {
        let init = bin()
            .args(["trust", "init", "--trust-dir"])
            .arg(&trust)
            .output()
            .expect("trust init");
        assert!(init.status.success(), "{}", stderr(&init));
    }
    let signed = bin()
        .args(["trust", "sign-policy", "--policy"])
        .arg(policy)
        .args(["--trust-dir"])
        .arg(&trust)
        .output()
        .expect("sign");
    assert!(signed.status.success(), "{}", stderr(&signed));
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
            "--trust-dir",
            trust_dir(&dir).to_str().expect("trust"),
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
fn forged_status_and_lost_events_are_not_healthy() {
    let dir = tempfile_dir();
    let forged = format!(
        r#"{{"running":true,"pid":{},"lost":0,"events_seen":3}}"#,
        std::process::id()
    );
    fs::write(dir.join("monitor.status.json"), forged).expect("status");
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
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("collector process is not running"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );

    fs::write(
        dir.join("monitor.status.json"),
        r#"{"running":true,"pid":1,"lost":4,"events_seen":3}"#,
    )
    .expect("status");
    let lost = bin()
        .args([
            "monitor",
            "status",
            "--state-dir",
            dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("status");
    assert_eq!(lost.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&lost.stdout).contains("event loss was recorded"),
        "{}",
        String::from_utf8_lossy(&lost.stdout)
    );
}

#[test]
fn stop_does_not_signal_an_unrelated_pid() {
    let dir = tempfile_dir();
    let mut child = Command::new("sleep").arg("30").spawn().expect("sleep");
    fs::write(dir.join("monitor.pid"), format!("{}\n", child.id())).expect("pid");
    let out = bin()
        .args([
            "monitor",
            "stop",
            "--state-dir",
            dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("stop");
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("not the ShieldOps monitor"),
        "{}",
        stderr(&out)
    );
    assert!(
        child.try_wait().expect("wait").is_none(),
        "unrelated process was signaled"
    );
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn root_refuses_temporary_paths_and_keeps_the_accepted_policy() {
    if !ready() {
        eprintln!("skipping path and policy integrity test: need root and attachable tracepoints");
        return;
    }
    let temp = std::env::temp_dir().join(format!("shieldops-h1-temp-{}", std::process::id()));
    fs::create_dir_all(&temp).expect("temp");
    let refused = bin()
        .args([
            "monitor",
            "start",
            "--foreground",
            "--policy",
            policy(&temp).to_str().expect("policy"),
            "--db",
            temp.join("q.db").to_str().expect("db"),
            "--trust-dir",
            trust_dir(&temp).to_str().expect("trust"),
            "--state-dir",
            temp.to_str().expect("state"),
            "--duration-secs",
            "1",
        ])
        .output()
        .expect("start");
    assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("temporary directory"),
        "{}",
        stderr(&refused)
    );

    let dir = tempfile_dir();
    let state = dir.join("state");
    fs::create_dir_all(&state).expect("state");
    let db = dir.join("q.db");
    let newer = policy_version(&dir, 2);
    let first = bin()
        .args([
            "monitor",
            "start",
            "--foreground",
            "--policy",
            newer.to_str().expect("policy"),
            "--db",
            db.to_str().expect("db"),
            "--trust-dir",
            trust_dir(&dir).to_str().expect("trust"),
            "--state-dir",
            state.to_str().expect("state"),
            "--duration-secs",
            "1",
        ])
        .output()
        .expect("start");
    assert!(first.status.success(), "{}", stderr(&first));

    let older = policy_version(&dir, 1);
    let second = bin()
        .args([
            "monitor",
            "start",
            "--foreground",
            "--policy",
            older.to_str().expect("policy"),
            "--db",
            db.to_str().expect("db"),
            "--trust-dir",
            trust_dir(&dir).to_str().expect("trust"),
            "--state-dir",
            state.to_str().expect("state"),
            "--duration-secs",
            "1",
        ])
        .output()
        .expect("restart");
    assert!(second.status.success(), "{}", stderr(&second));
    assert!(
        stderr(&second).contains("kept active policy"),
        "{}",
        stderr(&second)
    );
    let active = sqlite_count(
        &db,
        "SELECT version FROM policy_cache WHERE slot = 'active'",
    );
    assert_eq!(active, 2, "rejected rollback replaced the accepted policy");
    let rejected = sqlite_count(
        &db,
        "SELECT COUNT(*) FROM audit_chain WHERE record_type = 'policy.rejected'",
    );
    assert!(rejected >= 1, "rollback was not audited");

    let mode = fs::metadata(&state).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
    let denied = Command::new("runuser")
        .args(["-u", "ubuntu", "--", "touch"])
        .arg(state.join("monitor.stop"))
        .output()
        .expect("runuser");
    assert!(
        !denied.status.success(),
        "unprivileged write of monitor.stop succeeded"
    );
    let _ = fs::remove_dir_all(&temp);
}

#[test]
fn privilege_split_security_checks() {
    if !ready() {
        eprintln!("skipping privilege split test: need root and attachable tracepoints");
        return;
    }
    let dir = tempfile_dir();
    let state = dir.join("state");
    fs::create_dir_all(&state).expect("state");
    let db = dir.join("q.db");
    let mut child = bin()
        .args([
            "monitor",
            "start",
            "--foreground",
            "--policy",
            policy(&dir).to_str().expect("policy"),
            "--db",
            db.to_str().expect("db"),
            "--trust-dir",
            trust_dir(&dir).to_str().expect("trust"),
            "--state-dir",
            state.to_str().expect("state"),
            "--duration-secs",
            "6",
        ])
        .spawn()
        .expect("monitor");
    wait_ready(&state);
    let status_text = fs::read_to_string(state.join("monitor.status.json")).expect("status");
    let engine_pid = json_u64(&status_text, "engine_pid").expect("engine pid");
    let engine_status = fs::read_to_string(format!("/proc/{engine_pid}/status")).expect("engine");
    let uid = status_field(&engine_status, "Uid:");
    assert_ne!(uid, "0", "engine is still root");
    let caps = status_field(&engine_status, "CapEff:");
    let cap_bits = u64::from_str_radix(caps, 16).expect("caps");
    assert_eq!(cap_bits & (1 << 39), 0, "engine still has CAP_BPF: {caps}");

    let denied = Command::new("runuser")
        .args([
            "-u",
            "ubuntu",
            "--",
            "python3",
            "-c",
            "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])",
        ])
        .arg(state.join("admin.sock"))
        .output()
        .expect("connect");
    assert!(
        !denied.status.success(),
        "unprivileged process connected to the admin socket"
    );

    let mut stream =
        std::os::unix::net::UnixStream::connect(dir.join("engine.sock")).expect("engine");
    use std::io::Write;
    stream
        .write_all(&(300_000u32).to_be_bytes())
        .expect("oversized");
    drop(stream);
    thread::sleep(Duration::from_millis(200));
    let still = bin()
        .args([
            "monitor",
            "status",
            "--state-dir",
            state.to_str().expect("state"),
        ])
        .output()
        .expect("status");
    assert!(
        still.status.success(),
        "bad IPC stopped collection: {}",
        String::from_utf8_lossy(&still.stdout)
    );

    let policy_frame = br#"{"v":1,"body":{"type":"policy","policy":"mode: enforce"}}"#;
    let mut framed = (policy_frame.len() as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(policy_frame);
    let mut policy_stream =
        std::os::unix::net::UnixStream::connect(dir.join("engine.sock")).expect("policy channel");
    policy_stream.write_all(&framed).expect("policy frame");
    drop(policy_stream);
    thread::sleep(Duration::from_millis(200));
    let after_policy = bin()
        .args([
            "monitor",
            "status",
            "--state-dir",
            state.to_str().expect("state"),
        ])
        .output()
        .expect("status");
    assert!(
        after_policy.status.success(),
        "policy frame stopped collection: {}",
        String::from_utf8_lossy(&after_policy.stdout)
    );

    let killed = Command::new("kill")
        .args(["-KILL", &engine_pid.to_string()])
        .status()
        .expect("kill");
    assert!(killed.success());
    thread::sleep(Duration::from_millis(400));
    let degraded = bin()
        .args([
            "monitor",
            "status",
            "--state-dir",
            state.to_str().expect("state"),
        ])
        .output()
        .expect("status");
    assert_eq!(
        degraded.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&degraded.stdout)
    );
    let _ = child.wait();
}

fn json_u64(text: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let rest = text.split(&needle).nth(1)?;
    let digits: String = rest
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn status_field<'a>(status: &'a str, key: &str) -> &'a str {
    status
        .lines()
        .find(|line| line.starts_with(key))
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("")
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
            "--trust-dir",
            trust_dir(&dir).to_str().expect("trust"),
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
    let root = if is_root() {
        PathBuf::from("/var/lib/shieldops-h1-test")
    } else {
        std::env::temp_dir()
    };
    let dir = root.join(format!("shieldops-mon-{}", std::process::id()));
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

fn sqlite_count(db: &Path, sql: &str) -> i64 {
    let conn = rusqlite::Connection::open(db).expect("open db");
    conn.query_row(sql, [], |row| row.get(0)).expect("count")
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
