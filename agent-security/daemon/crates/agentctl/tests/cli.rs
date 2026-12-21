use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_shieldops-agent"))
}

fn policies() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../policies")
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().expect("spawn shieldops-agent")
}

fn path(rel: &str) -> String {
    policies().join(rel).to_string_lossy().into_owned()
}

fn evaluate_json(policy: &str, extra: &[&str]) -> (Vec<Value>, Output) {
    let p = path(policy);
    let e = path("samples/claude-session.jsonl");
    let mut args = vec![
        "policy",
        "evaluate",
        "--policy",
        &p,
        "--events",
        &e,
        "--target-os",
        "linux",
        "--format",
        "json",
    ];
    args.extend_from_slice(extra);
    let out = run(&args);
    let lines = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("json line"))
        .collect();
    (lines, out)
}

fn outcome_for(lines: &[Value], path_or_arg: &str) -> String {
    lines
        .iter()
        .find(|l| l["event"].to_string().contains(path_or_arg))
        .unwrap_or_else(|| panic!("no decision for {path_or_arg}"))["decision"]["outcome"]
        .as_str()
        .expect("outcome")
        .to_string()
}

#[test]
fn validates_every_example() {
    for name in [
        "observe-default.yaml",
        "protect-secrets.yaml",
        "egress-allowlist.yaml",
    ] {
        for os in ["linux", "macos", "windows"] {
            let out = run(&[
                "policy",
                "validate",
                &path(&format!("examples/{name}")),
                "--target-os",
                os,
            ]);
            assert!(
                out.status.success(),
                "{name} {os}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[test]
fn evaluates_sample_session_with_expected_outcomes() {
    let (lines, out) = evaluate_json("examples/protect-secrets.yaml", &[]);
    assert!(out.status.success());
    assert_eq!(
        outcome_for(&lines, "\"path\":\"/home/alice/.ssh/id_ed25519\""),
        "denied"
    );
    assert_eq!(outcome_for(&lines, "/home/alice/.bashrc"), "denied");
    assert_eq!(
        outcome_for(&lines, "/var/lib/shieldops-agent/queue.db"),
        "denied"
    );
    assert_eq!(outcome_for(&lines, "systemctl"), "alerted");
    assert_eq!(
        outcome_for(&lines, "/home/alice/.aws/credentials"),
        "alerted"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l["event"].to_string().contains("/home/alice/.ssh/config")),
        "non-agent activity must not be recorded"
    );
}

#[test]
fn mode_override_turns_enforcement_into_dry_run() {
    let (lines, _) = evaluate_json("examples/protect-secrets.yaml", &["--mode", "observe"]);
    assert!(lines.iter().all(|l| l["decision"]["verdict"] == "allow"));
    assert_eq!(outcome_for(&lines, "/home/alice/.bashrc"), "would_deny");
}

#[test]
fn secrets_never_reach_output() {
    let (lines, _) = evaluate_json("examples/observe-default.yaml", &["--all"]);
    let all = lines.iter().map(Value::to_string).collect::<String>();
    assert!(!all.contains("FakeExampleKeyNotReal"), "token leaked");
    assert!(all.contains("«redacted:"));
}

#[test]
fn fail_on_sets_exit_code() {
    let (_, out) = evaluate_json("examples/protect-secrets.yaml", &["--fail-on", "denied"]);
    assert_eq!(out.status.code(), Some(3));
    let (_, ok) = evaluate_json("examples/egress-allowlist.yaml", &["--fail-on", "alerted"]);
    assert_eq!(ok.status.code(), Some(0));
}

#[test]
fn queue_records_and_detects_tampering() {
    let dir = tempfile::tempdir().expect("tmp");
    let db = dir.path().join("q.db");
    let db_s = db.to_string_lossy().into_owned();
    let (_, out) = evaluate_json("examples/protect-secrets.yaml", &["--db", &db_s]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let raw = std::fs::read(&db).expect("db");
    assert!(
        !String::from_utf8_lossy(&raw).contains("FakeExampleKeyNotReal"),
        "token in db"
    );

    let ok = run(&["queue", "verify", "--db", &db_s]);
    assert_eq!(
        ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok.stdout)
    );

    assert!(tamper_chain(&db), "found a denied decision to tamper with");
    let bad = run(&["queue", "verify", "--db", &db_s]);
    assert_eq!(bad.status.code(), Some(4));
}

/// Edit a stored audit-chain record directly, bypassing the queue API.
fn tamper_chain(db: &std::path::Path) -> bool {
    let conn = rusqlite::Connection::open(db).expect("open");
    let n = conn
        .execute(
            "UPDATE audit_chain SET body = replace(body, '\"outcome\":\"denied\"', '\"outcome\":\"allowed\"') \
             WHERE seq = (SELECT MIN(seq) FROM audit_chain WHERE body LIKE '%\"outcome\":\"denied\"%')",
            [],
        )
        .expect("update");
    n == 1
}

#[test]
fn rejects_invalid_policy_with_clear_error() {
    let dir = tempfile::tempdir().expect("tmp");
    let bad = dir.path().join("bad.yaml");
    std::fs::write(
        &bad,
        "schema_version: 1\npolicy_id: x\nversion: 1\nrules:\n  - {id: a, subjects: {agents: ['*'], applies_to_unknown: true}, actions: [file.read], effect: allow}\n",
    )
    .expect("write");
    let out = run(&["policy", "validate", &bad.to_string_lossy()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("allow rules cannot apply to unknown"));
}

#[test]
fn redact_subcommand_filters_stdin() {
    use std::io::Write;
    let mut child = bin()
        .arg("redact")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"GROQ_API_KEY=gsk_Fake0Example1Key2Value3Abc4Def5\n")
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(!s.contains("gsk_Fake0Example"), "{s}");
}
