//! Windows monitoring tests.
//!
//! Unprivileged cases run whenever the test process is not elevated. Live ETW
//! cases run only when the process is elevated and the collector can start a
//! session. A skipped live case is not a passing observation result.

#![cfg(target_os = "windows")]

use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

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
    path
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
    let dir = tempfile_dir();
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
    wait_ready(&state);

    let script = format!(
        "$p='{}'; Get-Content -Raw $p | Out-Null; try {{ $c = New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1', {port}); $c.Close() }} catch {{}}; Start-Process -FilePath '{}' -ArgumentList '/c','exit' -Wait",
        secret.display(),
        agent.display()
    );
    let ran = Command::new(&agent)
        .args(["-NoProfile", "-Command", &script, fake])
        .status();
    // PowerShell copied to claude.exe accepts -Command. If the stand-in is not
    // PowerShell, fall back to a cmd read of the watched file.
    if ran.as_ref().map(|s| !s.success()).unwrap_or(true) {
        let _ = Command::new(&agent)
            .args(["/C", &format!("type \"{}\"", secret.display())])
            .status();
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    }

    for _ in 0..20 {
        let _ = Command::new(&agent).args(["/C", "exit"]).status();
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
    wait_ready(&state);
    let again_status = again.wait().expect("restart");
    assert!(again_status.success(), "restart failed");
}

#[test]
fn stop_command_shuts_down_cleanly() {
    if !elevated() {
        eprintln!("not executed: Windows stop test; administrator token required");
        return;
    }
    let dir = tempfile_dir();
    let work = dir.join("work");
    fs::create_dir_all(&work).expect("work");
    let db = dir.join("q.db");
    let state = dir.join("state");
    fs::create_dir_all(&state).expect("state");
    let mut child = start_monitor(&dir, &work, &db, &state, 30);
    wait_ready(&state);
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

fn start_monitor(
    dir: &Path,
    work: &Path,
    db: &Path,
    state: &Path,
    secs: u64,
) -> std::process::Child {
    bin()
        .args([
            "monitor",
            "start",
            "--foreground",
            "--policy",
            policy(dir, work).to_str().expect("test"),
            "--db",
            db.to_str().expect("test"),
            "--state-dir",
            state.to_str().expect("test"),
            "--duration-secs",
            &secs.to_string(),
        ])
        .spawn()
        .expect("monitor")
}

fn agent_binary() -> Option<PathBuf> {
    let powershell = PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    if powershell.exists() {
        return Some(powershell);
    }
    let cmd = PathBuf::from(r"C:\Windows\System32\cmd.exe");
    cmd.exists().then_some(cmd)
}

fn wait_ready(state: &Path) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        let path = state.join("monitor.status.json");
        if path.exists() {
            let text = fs::read_to_string(&path).unwrap_or_default();
            if text.contains("\"running\": true") || text.contains("\"running\":true") {
                return;
            }
            if text.contains("\"running\": false") || text.contains("error") {
                panic!("monitor did not become healthy:\n{text}");
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("monitor did not write a healthy status");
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
