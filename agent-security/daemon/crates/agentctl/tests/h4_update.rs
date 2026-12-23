//! H4 signed-update checks. Live crash recovery runs only as root on Linux.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static WORKDIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_shieldops-agent"))
}

fn workdir() -> PathBuf {
    let seq = WORKDIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "shieldops-h4-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos(),
        seq
    ));
    fs::create_dir_all(&dir).expect("dir");
    dir
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().expect("spawn")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn path_text(path: impl AsRef<Path>) -> String {
    path.as_ref().to_str().expect("utf8 path").to_string()
}

fn init(trust: &Path) {
    let out = run(&["release", "init", "--trust-dir", &path_text(trust)]);
    assert!(out.status.success(), "{}", stderr(&out));
}

fn pack(binary: &Path, version: u64, out: &Path, trust: &Path) {
    let packed = run(&[
        "release",
        "pack",
        "--binary",
        &path_text(binary),
        "--version",
        &version.to_string(),
        "--out",
        &path_text(out),
        "--trust-dir",
        &path_text(trust),
    ]);
    assert!(packed.status.success(), "{}", stderr(&packed));
}

fn binary_name() -> &'static str {
    if cfg!(windows) {
        "shieldops-agent.exe"
    } else {
        "shieldops-agent"
    }
}

#[test]
fn unsigned_and_wrong_key_packages_are_refused() {
    let dir = workdir();
    let trust = dir.join("trust");
    let other = dir.join("other");
    init(&trust);
    init(&other);
    let package = dir.join("pkg");
    pack(
        Path::new(env!("CARGO_BIN_EXE_shieldops-agent")),
        1,
        &package,
        &trust,
    );

    let unsigned = dir.join("unsigned");
    fs::create_dir_all(&unsigned).expect("unsigned");
    fs::copy(
        package.join("manifest.json"),
        unsigned.join("manifest.json"),
    )
    .expect("manifest");
    fs::copy(package.join(binary_name()), unsigned.join(binary_name())).expect("binary");
    let refused = run(&[
        "release",
        "verify",
        "--package",
        &path_text(&unsigned),
        "--trust-dir",
        &path_text(&trust),
    ]);
    assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("unsigned"),
        "{}",
        stderr(&refused)
    );

    let wrong = run(&[
        "release",
        "verify",
        "--package",
        &path_text(&package),
        "--trust-dir",
        &path_text(&other),
    ]);
    assert_eq!(wrong.status.code(), Some(2), "{}", stderr(&wrong));
    assert!(
        stderr(&wrong).contains("pinned release key"),
        "{}",
        stderr(&wrong)
    );
}

#[test]
fn downgrade_is_refused_and_failed_update_rolls_back() {
    let dir = workdir();
    let trust = dir.join("trust");
    init(&trust);
    let install = dir.join("install");
    let db = dir.join("queue.db");
    let v1 = dir.join("v1");
    let v2 = dir.join("v2");
    pack(
        Path::new(env!("CARGO_BIN_EXE_shieldops-agent")),
        1,
        &v1,
        &trust,
    );
    pack(
        Path::new(env!("CARGO_BIN_EXE_shieldops-agent")),
        2,
        &v2,
        &trust,
    );
    let applied = run(&[
        "release",
        "apply",
        "--package",
        &path_text(&v2),
        "--install-dir",
        &path_text(&install),
        "--trust-dir",
        &path_text(&trust),
        "--db",
        &path_text(&db),
    ]);
    assert!(applied.status.success(), "{}", stderr(&applied));

    let down = run(&[
        "release",
        "apply",
        "--package",
        &path_text(&v1),
        "--install-dir",
        &path_text(&install),
        "--trust-dir",
        &path_text(&trust),
        "--db",
        &path_text(&db),
    ]);
    assert_eq!(down.status.code(), Some(2), "{}", stderr(&down));
    assert!(stderr(&down).contains("not newer"), "{}", stderr(&down));
    let queue = queue::Queue::open(&db, queue::QueueConfig::default()).expect("queue");
    let chain = queue.verify_chain().expect("chain");
    assert!(chain.ok);
    let audit = fs::read(dir.join("queue.db")).expect("db bytes");
    let text = String::from_utf8_lossy(&audit);
    assert!(
        text.contains("update.rejected"),
        "downgrade was not audited"
    );

    let bad = dir.join("bad");
    fs::create_dir_all(&bad).expect("bad");
    let broken = bad.join(binary_name());
    fs::write(&broken, b"not a shieldops binary\n").expect("broken");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&broken, fs::Permissions::from_mode(0o755)).expect("mode");
    }
    let bad_pkg = dir.join("bad-pkg");
    pack(&broken, 3, &bad_pkg, &trust);
    let before = fs::read(install.join(binary_name())).expect("installed");
    let failed = run(&[
        "release",
        "apply",
        "--package",
        &path_text(&bad_pkg),
        "--install-dir",
        &path_text(&install),
        "--trust-dir",
        &path_text(&trust),
        "--db",
        &path_text(&db),
    ]);
    assert_eq!(failed.status.code(), Some(2), "{}", stderr(&failed));
    assert!(
        stderr(&failed).contains("previous binary was restored"),
        "{}",
        stderr(&failed)
    );
    let after = fs::read(install.join(binary_name())).expect("restored");
    assert_eq!(before, after);
    assert_eq!(
        fs::read_to_string(install.join("installed.version"))
            .expect("version")
            .trim(),
        "2"
    );
}

#[test]
fn administrator_recovery_installs_an_older_signed_version_and_audits() {
    if !is_admin() {
        eprintln!("not executed: downgrade recovery needs an administrator");
        return;
    }
    let dir = workdir();
    let trust = dir.join("trust");
    init(&trust);
    let install = dir.join("install");
    let db = dir.join("queue.db");
    let v1 = dir.join("v1");
    let v2 = dir.join("v2");
    pack(
        Path::new(env!("CARGO_BIN_EXE_shieldops-agent")),
        1,
        &v1,
        &trust,
    );
    pack(
        Path::new(env!("CARGO_BIN_EXE_shieldops-agent")),
        2,
        &v2,
        &trust,
    );
    let applied = run(&[
        "release",
        "apply",
        "--package",
        &path_text(&v2),
        "--install-dir",
        &path_text(&install),
        "--trust-dir",
        &path_text(&trust),
        "--db",
        &path_text(&db),
    ]);
    assert!(applied.status.success(), "{}", stderr(&applied));
    let recovered = run(&[
        "release",
        "apply",
        "--package",
        &path_text(&v1),
        "--install-dir",
        &path_text(&install),
        "--trust-dir",
        &path_text(&trust),
        "--db",
        &path_text(&db),
        "--recover",
    ]);
    assert!(recovered.status.success(), "{}", stderr(&recovered));
    assert_eq!(
        fs::read_to_string(install.join("installed.version"))
            .expect("version")
            .trim(),
        "1"
    );
    let audit = fs::read(&db).expect("db");
    assert!(
        String::from_utf8_lossy(&audit).contains("update.recovery"),
        "recovery was not audited"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn recovery_without_administrator_is_refused() {
    if is_admin() {
        eprintln!("not executed: recovery refusal needs a process that is not an administrator");
        return;
    }
    let dir = workdir();
    let trust = dir.join("trust");
    init(&trust);
    let install = dir.join("install");
    let v1 = dir.join("v1");
    let v2 = dir.join("v2");
    pack(
        Path::new(env!("CARGO_BIN_EXE_shieldops-agent")),
        1,
        &v1,
        &trust,
    );
    pack(
        Path::new(env!("CARGO_BIN_EXE_shieldops-agent")),
        2,
        &v2,
        &trust,
    );
    let applied = run(&[
        "release",
        "apply",
        "--package",
        &path_text(&v2),
        "--install-dir",
        &path_text(&install),
        "--trust-dir",
        &path_text(&trust),
    ]);
    assert!(applied.status.success(), "{}", stderr(&applied));
    let recover = run(&[
        "release",
        "apply",
        "--package",
        &path_text(&v1),
        "--install-dir",
        &path_text(&install),
        "--trust-dir",
        &path_text(&trust),
        "--recover",
    ]);
    assert_eq!(recover.status.code(), Some(2), "{}", stderr(&recover));
    assert!(
        stderr(&recover).contains("recovery needs"),
        "{}",
        stderr(&recover)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn agent_user_cannot_replace_install_files() {
    if !is_admin() {
        eprintln!("not executed: install-directory protection needs root");
        return;
    }
    let dir = PathBuf::from(format!("/var/lib/shieldops-h4-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("dir");
    let trust = dir.join("trust");
    init(&trust);
    let install = dir.join("install");
    let package = dir.join("pkg");
    pack(
        Path::new(env!("CARGO_BIN_EXE_shieldops-agent")),
        1,
        &package,
        &trust,
    );
    let applied = run(&[
        "release",
        "apply",
        "--package",
        &path_text(&package),
        "--install-dir",
        &path_text(&install),
        "--trust-dir",
        &path_text(&trust),
    ]);
    assert!(applied.status.success(), "{}", stderr(&applied));
    let target = install.join("shieldops-agent");
    let attempt = Command::new("runuser")
        .args(["-u", "ubuntu", "--", "sh", "-c"])
        .arg(format!("echo tamper >> {}", target.display()))
        .output()
        .expect("runuser");
    assert!(
        !attempt.status.success(),
        "agent user replaced the installed binary"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn collector_crash_restart_stays_degraded_until_health_passes() {
    if !is_admin() {
        eprintln!("not executed: crash recovery needs root");
        return;
    }
    let dir = PathBuf::from(format!(
        "/var/lib/shieldops-h4-crash-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("state")).expect("state");
    let trust = dir.join("trust");
    let init_trust = bin()
        .args(["trust", "init", "--trust-dir"])
        .arg(&trust)
        .output()
        .expect("trust");
    assert!(init_trust.status.success(), "{}", stderr(&init_trust));
    let policy = dir.join("policy.yaml");
    fs::write(
        &policy,
        "schema_version: 1\npolicy_id: h4\nversion: 1\nmode: observe\nrules:\n  - id: all\n    subjects: { agents: [\"*\"] }\n    actions: [file.read]\n    effect: audit\n",
    )
    .expect("policy");
    let signed = bin()
        .args(["trust", "sign-policy", "--policy"])
        .arg(&policy)
        .args(["--trust-dir"])
        .arg(&trust)
        .output()
        .expect("sign");
    assert!(signed.status.success(), "{}", stderr(&signed));
    let state = dir.join("state");
    let db = dir.join("queue.db");
    let start = |foreground_secs: &str| {
        bin()
            .args(["monitor", "start", "--policy"])
            .arg(&policy)
            .args(["--db"])
            .arg(&db)
            .args(["--state-dir"])
            .arg(&state)
            .args(["--trust-dir"])
            .arg(&trust)
            .args(["--duration-secs", foreground_secs])
            .output()
            .expect("start")
    };
    let started = start("30");
    assert!(started.status.success(), "{}", stderr(&started));
    let status_text = fs::read_to_string(state.join("monitor.status.json")).expect("status");
    let status: serde_json::Value = serde_json::from_str(&status_text).expect("json");
    let collector = status
        .get("collector_pid")
        .and_then(|v| v.as_u64())
        .expect("collector pid");
    let killed = Command::new("kill")
        .args(["-9", &collector.to_string()])
        .status()
        .expect("kill");
    assert!(killed.success());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
    while std::time::Instant::now() < deadline && !state.join("health.gap").exists() {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(
        state.join("health.gap").exists(),
        "crash did not record a health gap"
    );
    let restarted = start("20");
    assert!(restarted.status.success(), "{}", stderr(&restarted));
    let mut saw_degraded = false;
    let observe_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < observe_deadline {
        let degraded = bin()
            .args(["monitor", "status", "--state-dir"])
            .arg(&state)
            .output()
            .expect("status");
        if degraded.status.code() == Some(2)
            && String::from_utf8_lossy(&degraded.stdout).contains("degraded")
        {
            saw_degraded = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        saw_degraded,
        "restart reported healthy before health checks passed"
    );
    let healthy_deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
    let mut healthy = false;
    while std::time::Instant::now() < healthy_deadline {
        let now = bin()
            .args(["monitor", "status", "--state-dir"])
            .arg(&state)
            .output()
            .expect("status");
        if now.status.success() {
            healthy = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let _ = bin()
        .args(["monitor", "stop", "--state-dir"])
        .arg(&state)
        .output();
    let _ = fs::remove_dir_all(&dir);
    assert!(healthy, "status stayed degraded after health checks");
}

fn is_admin() -> bool {
    #[cfg(unix)]
    {
        fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                status.lines().find_map(|line| {
                    line.strip_prefix("Uid:")
                        .and_then(|rest| rest.split_whitespace().next())
                        .map(|uid| uid == "0")
                })
            })
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        platform_windows::probe().elevated
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}
