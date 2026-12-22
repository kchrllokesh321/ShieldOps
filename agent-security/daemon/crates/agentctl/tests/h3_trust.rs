//! H3 signature, identity, and install checks. These do not start the collector.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_shieldops-agent"))
}

fn workdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "shieldops-h3-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("dir");
    dir
}

fn run(args: &[String]) -> Output {
    bin().args(args).output().expect("spawn")
}

fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_string()).collect()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn path_text(path: impl AsRef<Path>) -> String {
    path.as_ref().to_str().expect("utf8 path").to_string()
}

fn init(trust: &Path) {
    let out = run(&args(&["trust", "init", "--trust-dir", &path_text(trust)]));
    assert!(out.status.success(), "{}", stderr(&out));
}

fn write_policy(path: &Path, version: u64, effect: &str) {
    fs::write(
        path,
        format!(
            "schema_version: 1\npolicy_id: h3\nversion: {version}\nmode: observe\nrules:\n  - id: all\n    subjects: {{ agents: [\"*\"] }}\n    actions: [file.read]\n    effect: {effect}\n"
        ),
    )
    .expect("policy");
}

fn sign(policy: &Path, trust: &Path, extra: &[&str]) {
    let mut owned = args(&[
        "trust",
        "sign-policy",
        "--policy",
        &path_text(policy),
        "--trust-dir",
        &path_text(trust),
    ]);
    owned.extend(extra.iter().map(|part| (*part).to_string()));
    let out = run(&owned);
    assert!(out.status.success(), "{}", stderr(&out));
}

fn install(policy: &Path, trust: &Path, db: &Path) -> Output {
    run(&args(&[
        "policy",
        "install",
        "--policy",
        &path_text(policy),
        "--trust-dir",
        &path_text(trust),
        "--db",
        &path_text(db),
    ]))
}

#[test]
fn unsigned_wrong_key_expired_target_and_rollback_are_rejected() {
    let dir = workdir();
    let trust = dir.join("trust");
    let other = dir.join("other");
    init(&trust);
    init(&other);
    let db = dir.join("q.db");
    let policy = dir.join("policy.yaml");

    write_policy(&policy, 1, "deny");
    let unsigned = install(&policy, &trust, &db);
    assert_eq!(unsigned.status.code(), Some(2), "{}", stderr(&unsigned));
    assert!(
        stderr(&unsigned).contains("unsigned"),
        "{}",
        stderr(&unsigned)
    );

    sign(&policy, &other, &[]);
    let wrong = install(&policy, &trust, &db);
    assert_eq!(wrong.status.code(), Some(2), "{}", stderr(&wrong));

    write_policy(&policy, 2, "deny");
    sign(&policy, &trust, &["--expires-at", "2020-01-01T00:00:00Z"]);
    let expired = install(&policy, &trust, &db);
    assert_eq!(expired.status.code(), Some(2), "{}", stderr(&expired));
    assert!(stderr(&expired).contains("expired"), "{}", stderr(&expired));

    write_policy(&policy, 3, "deny");
    sign(&policy, &trust, &["--target", "dev-someone-else"]);
    let target = install(&policy, &trust, &db);
    assert_eq!(target.status.code(), Some(2), "{}", stderr(&target));
    assert!(
        stderr(&target).contains("does not target"),
        "{}",
        stderr(&target)
    );

    write_policy(&policy, 4, "deny");
    sign(&policy, &trust, &[]);
    let accepted = install(&policy, &trust, &db);
    assert!(accepted.status.success(), "{}", stderr(&accepted));

    let text = fs::read_to_string(&policy).expect("read");
    fs::write(&policy, text.replace("mode: observe", "mode: enforce")).expect("edit");
    let copied = install(&policy, &trust, &db);
    assert_eq!(copied.status.code(), Some(2), "{}", stderr(&copied));

    write_policy(&policy, 3, "allow");
    sign(&policy, &trust, &[]);
    let lower = install(&policy, &trust, &db);
    assert_eq!(lower.status.code(), Some(2), "{}", stderr(&lower));
    assert!(stderr(&lower).contains("lower"), "{}", stderr(&lower));
}

#[test]
fn backend_cannot_install_unsigned_deny_all_or_allow_all() {
    let dir = workdir();
    let trust = dir.join("trust");
    init(&trust);
    let db = dir.join("q.db");
    for (name, effect) in [("deny-all.yaml", "deny"), ("allow-all.yaml", "allow")] {
        let policy = dir.join(name);
        write_policy(&policy, 1, effect);
        let out = install(&policy, &trust, &db);
        assert_eq!(out.status.code(), Some(2), "{name}: {}", stderr(&out));
        assert!(stderr(&out).contains("unsigned"), "{}", stderr(&out));
    }
    assert!(
        !db.exists() || {
            let conn = rusqlite::Connection::open(&db).expect("db");
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM policy_cache WHERE slot = 'active'",
                    [],
                    |row| row.get(0),
                )
                .unwrap_or(0);
            count == 0
        }
    );
}

#[test]
fn stolen_public_metadata_cannot_sign_a_chain_head() {
    let dir = workdir();
    let trust = dir.join("trust");
    init(&trust);
    let db = dir.join("q.db");
    let policy = dir.join("policy.yaml");
    write_policy(&policy, 1, "audit");
    sign(&policy, &trust, &[]);
    let installed = install(&policy, &trust, &db);
    assert!(installed.status.success(), "{}", stderr(&installed));

    let head = dir.join("head.json");
    let exported = run(&args(&[
        "audit",
        "export-head",
        "--db",
        &path_text(&db),
        "--trust-dir",
        &path_text(&trust),
        "--out",
        &path_text(&head),
    ]));
    assert!(exported.status.success(), "{}", stderr(&exported));
    let verified = run(&args(&[
        "audit",
        "verify-head",
        "--head",
        &path_text(&head),
        "--trust-dir",
        &path_text(&trust),
    ]));
    assert!(verified.status.success(), "{}", stderr(&verified));

    let stolen = dir.join("stolen");
    fs::create_dir_all(&stolen).expect("stolen");
    for name in ["device.id", "device.pub", "root.pub", "policy.pub"] {
        fs::copy(trust.join(name), stolen.join(name)).expect("copy");
    }
    let forged = dir.join("forged.json");
    let denied = run(&args(&[
        "audit",
        "export-head",
        "--db",
        &path_text(&db),
        "--trust-dir",
        &path_text(&stolen),
        "--out",
        &path_text(&forged),
    ]));
    assert_eq!(denied.status.code(), Some(2), "{}", stderr(&denied));
    assert!(!forged.exists());
}

#[test]
fn revoked_policy_key_marks_the_device_untrusted() {
    let dir = workdir();
    let trust = dir.join("trust");
    init(&trust);
    let identity = run(&args(&[
        "trust",
        "identity",
        "--trust-dir",
        &path_text(&trust),
    ]));
    assert!(identity.status.success(), "{}", stderr(&identity));
    let text = String::from_utf8_lossy(&identity.stdout);
    let key_id = text
        .lines()
        .find(|line| line.starts_with("policy key"))
        .and_then(|line| line.split_whitespace().last())
        .expect("key id")
        .to_string();
    let revoked = run(&args(&[
        "trust",
        "revoke",
        "--key-id",
        &key_id,
        "--trust-dir",
        &path_text(&trust),
    ]));
    assert!(revoked.status.success(), "{}", stderr(&revoked));
    let status = run(&args(&[
        "trust",
        "status",
        "--trust-dir",
        &path_text(&trust),
    ]));
    assert_eq!(status.status.code(), Some(2), "{}", stderr(&status));
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert!(stdout.contains("\"trusted\": false") || stdout.contains("\"trusted\":false"));

    let policy = dir.join("policy.yaml");
    write_policy(&policy, 1, "deny");
    sign(&policy, &trust, &[]);
    let installed = install(&policy, &trust, &dir.join("q.db"));
    assert_eq!(installed.status.code(), Some(2), "{}", stderr(&installed));
    assert!(
        stderr(&installed).contains("revoked"),
        "{}",
        stderr(&installed)
    );
}
