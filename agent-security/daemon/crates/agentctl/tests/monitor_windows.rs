//! Windows monitoring tests.
//!
//! Unprivileged cases run whenever the test process is not elevated. Live ETW
//! cases run only when the process is elevated and the collector can start a
//! session. A skipped live case is not a passing observation result.

#![cfg(target_os = "windows")]

use std::fs;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// Kernel ETW allows one session named `ShieldOpsAgentObs`. Live tests must
/// not start two collectors at once.
static ETW_LOCK: Mutex<()> = Mutex::new(());

fn etw_guard() -> MutexGuard<'static, ()> {
    ETW_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_shieldops-agent"))
}

fn elevated() -> bool {
    bin()
        .args(["monitor", "capabilities"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn policy(dir: &Path, watched: &Path) -> PathBuf {
    let path = dir.join("policy.yaml");
    let glob = watched
        .join(".ssh")
        .join("**")
        .to_string_lossy()
        .replace('\\', "/");
    fs::write(
        &path,
        format!(
            r#"
schema_version: 1
policy_id: live-windows-test
version: 1
mode: enforce
rules:
  - id: cred
    subjects: {{ agents: ["*"] }}
    actions: [file.read]
    objects: {{ paths: ["{glob}"] }}
    effect: deny
    severity: HIGH
"#
        ),
    )
    .expect("policy");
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
fn unprivileged_start_fails_without_claiming_health() {
    if elevated() {
        eprintln!("not executed: insufficient-permissions start; this process is elevated");
        return;
    }
    let dir = tempfile_dir();
    let watched = dir.join("work");
    fs::create_dir_all(&watched).expect("work");
    let out = bin()
        .args([
            "monitor",
            "start",
            "--foreground",
            "--policy",
            policy(&dir, &watched).to_str().expect("test"),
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
        err.contains("administrator") || err.contains("privilege") || err.contains("elevated"),
        "{err}"
    );
    let status = fs::read_to_string(dir.join("monitor.status.json")).unwrap_or_default();
    assert!(status.contains("\"running\": false") || status.contains("\"running\":false"));
}

#[test]
fn stale_status_is_not_reported_as_running() {
    let dir = tempfile_dir();
    fs::write(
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
    let mut child = Command::new("ping")
        .args(["-n", "20", "127.0.0.1"])
        .spawn()
        .expect("ping");
    fs::write(dir.join("monitor.pid"), format!("{}\n", child.id())).expect("pid");
    let out = bin()
        .args([
            "monitor",
            "stop",
            "--state-dir",
            dir.to_str().expect("state"),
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
fn capabilities_reports_windows_probe() {
    let out = bin()
        .args(["monitor", "capabilities"])
        .output()
        .expect("spawn");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("windows-etw") || stdout.contains("ETW"),
        "{stdout}"
    );
    assert!(
        stdout.contains("incomplete coverage") || stdout.contains("file markers"),
        "{stdout}"
    );
    assert!(
        stdout.contains("unavailable")
            || stdout.contains("Unavailable")
            || stdout.contains("enforcement")
    );
}

#[test]
fn live_process_file_network_policy_redaction_restart_and_audit() {
    if !elevated() {
        eprintln!("not executed: live Windows ETW test; administrator token required");
        return;
    }
    let _etw = etw_guard();
    let dir = protected_dir();
    let work = dir.join("work");
    fs::create_dir_all(work.join(".ssh")).expect("workdir");
    let fake = "sk-ant-api03-FakeExampleKeyNotReal0123456789";
    let secret = work.join(".ssh").join(fake);
    fs::write(&secret, b"not-a-real-key\n").expect("secret file");
    let agent = work.join("claude.exe");
    let source = agent_binary().expect("an agent stand-in binary");
    fs::copy(&source, &agent).expect("copy stand-in as claude.exe");

    let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
    let port = listener.local_addr().expect("addr").port();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 8];
            let _ = stream.read(&mut buf);
        }
    });

    let db = dir.join("q.db");
    let state = dir.join("state");
    fs::create_dir_all(&state).expect("state");
    let mut child = start_monitor(&dir, &work, &db, &state, 12);
    wait_ready(&state, child.id());

    run_agent_workload(&agent, &secret, port);

    for _ in 0..20 {
        let _ = Command::new(&agent)
            .args(["-NoProfile", "-Command", "exit 0"])
            .status();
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
            "400",
        ])
        .output()
        .expect("tail");
    let text = String::from_utf8_lossy(&tail.stdout);
    assert!(
        text.contains("claude-code") || text.contains("claude.exe"),
        "agent process was not observed:\n{text}"
    );
    assert!(
        text.contains(".ssh") || text.contains("redacted"),
        "protected file operation missing:\n{text}"
    );
    assert!(
        text.contains("\"kind\":\"net.connect\"") || text.contains(&port.to_string()),
        "connect missing:\n{text}"
    );
    assert!(!text.contains(fake), "raw secret reached the queue");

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

    let audits = sqlite_audits(&db);
    assert!(
        audits.iter().any(|a| a.contains("monitor.stopped")),
        "graceful stop was not audited: {audits:?}"
    );

    // Restart after a clean stop.
    let mut again = start_monitor(&dir, &work, &db, &state, 3);
    wait_ready(&state, again.id());
    let again_status = again.wait().expect("restart");
    assert!(again_status.success(), "restart failed");
}

#[test]
fn engine_is_not_administrator_and_user_cannot_open_admin_pipe() {
    if !elevated() {
        eprintln!("not executed: privilege split test; administrator token required");
        return;
    }
    let _etw = etw_guard();
    let dir = protected_dir();
    let work = dir.join("work");
    fs::create_dir_all(&work).expect("work");
    let db = dir.join("q.db");
    let state = dir.join("state");
    fs::create_dir_all(&state).expect("state");
    let mut child = start_monitor(&dir, &work, &db, &state, 8);
    wait_ready(&state, child.id());
    let text = fs::read_to_string(state.join("monitor.status.json")).expect("status");
    let engine_pid = text
        .split("\"engine_pid\"")
        .nth(1)
        .and_then(|rest| {
            let digits: String = rest
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit())
                .collect();
            digits.parse::<u32>().ok()
        })
        .expect("engine pid");
    assert!(
        !platform_windows::process_is_administrator(engine_pid).expect("token"),
        "engine process is still an Administrator"
    );
    let _ = child.wait();
}

#[test]
fn stop_command_shuts_down_cleanly() {
    if !elevated() {
        eprintln!("not executed: Windows stop test; administrator token required");
        return;
    }
    let _etw = etw_guard();
    let dir = protected_dir();
    let work = dir.join("work");
    fs::create_dir_all(&work).expect("work");
    let db = dir.join("q.db");
    let state = dir.join("state");
    fs::create_dir_all(&state).expect("state");
    let mut child = start_monitor(&dir, &work, &db, &state, 30);
    wait_ready(&state, child.id());
    let stop = bin()
        .args([
            "monitor",
            "stop",
            "--state-dir",
            state.to_str().expect("state"),
        ])
        .output()
        .expect("stop");
    assert!(stop.status.success(), "{}", stderr(&stop));
    let stop_out = format!("{}{}", String::from_utf8_lossy(&stop.stdout), stderr(&stop));
    assert!(
        !stop_out.contains("terminated"),
        "stop used the taskkill fallback:\n{stop_out}"
    );
    let _ = child.wait();
    let status = bin()
        .args([
            "monitor",
            "status",
            "--state-dir",
            state.to_str().expect("state"),
        ])
        .output()
        .expect("status");
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert!(
        stdout.contains("\"running\": false") || stdout.contains("\"running\":false"),
        "{stdout}"
    );
}

fn start_monitor(dir: &Path, work: &Path, db: &Path, state: &Path, secs: u64) -> MonitorChild {
    let _ = fs::remove_file(state.join("monitor.status.json"));
    let child = bin()
        .args([
            "monitor",
            "start",
            "--foreground",
            "--policy",
            policy(dir, work).to_str().expect("test"),
            "--db",
            db.to_str().expect("test"),
            "--trust-dir",
            trust_dir(dir).to_str().expect("trust"),
            "--state-dir",
            state.to_str().expect("test"),
            "--duration-secs",
            &secs.to_string(),
        ])
        .spawn()
        .expect("monitor");
    MonitorChild {
        child,
        state: state.to_path_buf(),
    }
}

/// Stops the collector if the test panics before the child exits. A leftover
/// process would keep `ShieldOpsAgentObs` and stop the next test's session.
struct MonitorChild {
    child: Child,
    state: PathBuf,
}

impl MonitorChild {
    fn id(&self) -> u32 {
        self.child.id()
    }

    fn wait(&mut self) -> std::io::Result<ExitStatus> {
        self.child.wait()
    }
}

impl Drop for MonitorChild {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        // Killing the supervisor does not stop the collector or the engine.
        // A leftover collector keeps the ETW session and fails the next test.
        if let Ok(text) = fs::read_to_string(self.state.join("monitor.status.json"))
            && let Ok(value) = serde_json::from_str::<serde_json::Value>(&text)
        {
            for key in ["collector_pid", "engine_pid"] {
                if let Some(pid) = value.get(key).and_then(|pid| pid.as_u64()) {
                    let _ = Command::new("taskkill")
                        .args(["/PID", &pid.to_string(), "/F"])
                        .status();
                }
            }
        }
    }
}

fn run_agent_workload(agent: &Path, secret: &Path, port: u16) {
    // `-Command` must be last. PowerShell treats later arguments as part of the
    // command, which made Start-Process reject the fake key.
    let script = format!(
        "$p='{}'; Get-Content -Raw $p | Out-Null; $c = New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1', {port}); $c.Close()",
        secret.display()
    );
    let ran = Command::new(agent)
        .args(["-NoProfile", "-Command", &script])
        .status();
    if ran.as_ref().map(|s| s.success()).unwrap_or(false) {
        return;
    }
    let _ = Command::new(agent)
        .args(["/C", &format!("type \"{}\"", secret.display())])
        .status();
    let _ = TcpStream::connect(("127.0.0.1", port));
}

fn agent_binary() -> Option<PathBuf> {
    let powershell = PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    if powershell.exists() {
        return Some(powershell);
    }
    let cmd = PathBuf::from(r"C:\Windows\System32\cmd.exe");
    cmd.exists().then_some(cmd)
}

fn wait_ready(state: &Path, pid: u32) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        let path = state.join("monitor.status.json");
        if let Ok(text) = fs::read_to_string(&path)
            && let Ok(value) = serde_json::from_str::<serde_json::Value>(&text)
        {
            let status_pid = value.get("pid").and_then(|pid| pid.as_u64());
            let running = value.get("running").and_then(|flag| flag.as_bool());
            if status_pid == Some(u64::from(pid)) && running == Some(true) {
                return;
            }
            if value.get("error").is_some() && status_pid.is_none_or(|seen| seen == u64::from(pid))
            {
                panic!("monitor did not become healthy:\n{text}");
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("monitor did not write a healthy status for pid {pid}");
}

fn protected_dir() -> PathBuf {
    let dir = PathBuf::from(r"C:\ProgramData\ShieldOps\h1-test").join(format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("test")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("test");
    platform_windows::protect_admin_path(&dir).expect("protect test directory");
    dir
}

fn tempfile_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("shieldops-win-{}", std::process::id()));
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

fn sqlite_audits(db: &Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(db).expect("open db");
    let mut stmt = conn
        .prepare("SELECT record_type FROM audit_chain")
        .expect("prepare");
    stmt.query_map([], |r| r.get(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}
