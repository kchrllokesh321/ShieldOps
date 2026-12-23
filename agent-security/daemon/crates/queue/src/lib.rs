//! Local SQLite event queue and hash-chained audit log.
//!
//! * Events and decisions are stored after redaction; nothing here ever sees a raw secret.
//! * Every recorded event hash, decision, policy change and eviction is appended to `audit_chain`,
//!   where `hash_n = SHA-256(hash_{n-1} ‖ seq ‖ type ‖ body)`. [`Queue::verify_chain`] (and later
//!   the backend) detects edits, deletions and reordering. The chain is not tamper-proof against a
//!   writer who can rewrite the database and recompute every hash.
//! * Policies are accepted only with a strictly increasing version (rollback protection).
//! * Size is bounded: low-value events are evicted first and the eviction itself is audited.

use events::Event;
use jiff::Timestamp;
use policy::{Decision, Outcome, PolicyBundle};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

const SCHEMA_VERSION: i64 = 1;
const GENESIS: [u8; 32] = [0u8; 32];

#[derive(Debug, thiserror::Error)]
pub enum QueueError {
    #[error("sqlite: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("queue database schema {found} is newer than supported {SCHEMA_VERSION}")]
    FutureSchema { found: i64 },
    #[error("policy rejected: {0}")]
    PolicyRejected(String),
}

pub type Result<T> = std::result::Result<T, QueueError>;

/// One local event waiting for backend upload. Bodies are the redacted JSON already stored.
#[derive(Debug, Clone)]
pub struct PendingUpload {
    pub id: String,
    pub event: String,
    pub decision: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct QueueConfig {
    /// Soft cap on stored events. Low-priority events beyond it are evicted.
    pub max_events: u64,
}

impl Default for QueueConfig {
    fn default() -> Self {
        QueueConfig {
            max_events: 500_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Stats {
    pub events: u64,
    pub decisions: u64,
    pub chain_records: u64,
    pub events_dropped: u64,
    pub active_policy: Option<(String, u64)>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ChainReport {
    pub records: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_bad_seq: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    pub head: String,
}

pub struct Queue {
    conn: Connection,
    cfg: QueueConfig,
}

impl Queue {
    pub fn open(path: &Path, cfg: QueueConfig) -> Result<Self> {
        let conn = Connection::open(path)?;
        restrict_permissions(path)?;
        Self::init(conn, cfg)
    }

    pub fn open_in_memory(cfg: QueueConfig) -> Result<Self> {
        Self::init(Connection::open_in_memory()?, cfg)
    }

    fn init(conn: Connection, cfg: QueueConfig) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(QueueError::FutureSchema { found: version });
        }
        if version < 1 {
            conn.execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS events (
                    id          TEXT PRIMARY KEY,
                    ts_ms       INTEGER NOT NULL,
                    kind        TEXT NOT NULL,
                    agent_id    TEXT,
                    confidence  TEXT NOT NULL,
                    priority    INTEGER NOT NULL,
                    body        TEXT NOT NULL,
                    uploaded    INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS events_evict ON events(priority, ts_ms);
                CREATE TABLE IF NOT EXISTS decisions (
                    id             INTEGER PRIMARY KEY,
                    event_id       TEXT NOT NULL,
                    ts             TEXT NOT NULL,
                    outcome        TEXT NOT NULL,
                    rule_id        TEXT,
                    policy_version INTEGER NOT NULL,
                    policy_sha256  TEXT NOT NULL,
                    chain_seq      INTEGER NOT NULL,
                    body           TEXT NOT NULL,
                    uploaded       INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS decisions_event ON decisions(event_id);
                CREATE TABLE IF NOT EXISTS audit_chain (
                    seq          INTEGER PRIMARY KEY,
                    ts           TEXT NOT NULL,
                    record_type  TEXT NOT NULL,
                    body         TEXT NOT NULL,
                    prev_hash    BLOB NOT NULL,
                    record_hash  BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS policy_cache (
                    slot         TEXT PRIMARY KEY,
                    policy_id    TEXT NOT NULL,
                    version      INTEGER NOT NULL,
                    sha256       TEXT NOT NULL,
                    body         TEXT NOT NULL,
                    received_at  TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS kv (
                    key   TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                "#,
            )?;
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        let queue = Queue { conn, cfg };
        queue.reseal_event_hashes()?;
        Ok(queue)
    }

    /// Store an (already redacted) event and, optionally, the decision made for it.
    pub fn record(&mut self, event: &Event, decision: Option<&Decision>) -> Result<()> {
        let cap = self.cfg.max_events;
        let tx = self.conn.transaction()?;
        let attribution = event.attribution.clone().unwrap_or_default();
        let body = serde_json::to_string(event)?;
        tx.execute(
            "INSERT OR REPLACE INTO events (id, ts_ms, kind, agent_id, confidence, priority, body)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                event.id.to_string(),
                event.ts.as_millisecond(),
                event.kind.as_str(),
                attribution.agent_id,
                attribution.confidence.as_str(),
                priority(decision),
                body,
            ],
        )?;
        let digest = hex::encode(Sha256::digest(body.as_bytes()));
        append(
            &tx,
            "event",
            &serde_json::json!({"id": event.id.to_string(), "sha256": digest}).to_string(),
        )?;
        if let Some(d) = decision {
            let body = serde_json::to_string(d)?;
            let seq = append(&tx, "decision", &body)?;
            tx.execute(
                "INSERT INTO decisions (event_id, ts, outcome, rule_id, policy_version, policy_sha256, chain_seq, body)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    d.event_id,
                    event.ts.to_string(),
                    d.outcome.as_str(),
                    d.rule_id,
                    d.policy_version as i64,
                    d.policy_sha256,
                    seq,
                    body,
                ],
            )?;
        }
        evict(&tx, cap)?;
        tx.commit()?;
        Ok(())
    }

    /// Accept a policy bundle as the active policy. The version must be strictly greater than
    /// the active one, so an older (possibly more permissive) bundle cannot be replayed.
    /// Both acceptance and rejection are written to the audit chain.
    pub fn accept_policy(&mut self, bundle: &PolicyBundle) -> Result<()> {
        bundle
            .validate()
            .map_err(|e| QueueError::PolicyRejected(e.to_string()))?;
        let tx = self.conn.transaction()?;
        let current: Option<(String, i64)> = tx
            .query_row(
                "SELECT policy_id, version FROM policy_cache WHERE slot = 'active'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let sha = bundle.sha256();
        if let Some((cur_id, cur_ver)) = &current
            && bundle.version as i64 <= *cur_ver
        {
            let reason = format!(
                "version {} of {} is not newer than active {} version {}",
                bundle.version, bundle.policy_id, cur_id, cur_ver
            );
            let body = serde_json::json!({
                "policy_id": bundle.policy_id, "version": bundle.version,
                "sha256": sha, "reason": reason,
            });
            append(&tx, "policy.rejected", &body.to_string())?;
            tx.commit()?;
            return Err(QueueError::PolicyRejected(reason));
        }
        tx.execute(
            "INSERT OR REPLACE INTO policy_cache (slot, policy_id, version, sha256, body, received_at)
             VALUES ('active', ?1, ?2, ?3, ?4, ?5)",
            params![
                bundle.policy_id,
                bundle.version as i64,
                sha,
                serde_json::to_string(bundle)?,
                Timestamp::now().to_string(),
            ],
        )?;
        let body = serde_json::json!({
            "policy_id": bundle.policy_id, "version": bundle.version, "sha256": sha,
            "mode": bundle.mode, "previous": current.map(|(id, v)| serde_json::json!({"policy_id": id, "version": v})),
        });
        append(&tx, "policy.accepted", &body.to_string())?;
        tx.commit()?;
        Ok(())
    }

    /// The cached active policy, for offline evaluation after a restart.
    pub fn active_policy(&self) -> Result<Option<PolicyBundle>> {
        let body: Option<String> = self
            .conn
            .query_row(
                "SELECT body FROM policy_cache WHERE slot = 'active'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match body {
            None => Ok(None),
            Some(b) => {
                let bundle: PolicyBundle = serde_json::from_str(&b)?;
                Ok(Some(bundle))
            }
        }
    }

    pub fn stats(&self) -> Result<Stats> {
        let count = |sql: &str| -> Result<u64> {
            Ok(self.conn.query_row(sql, [], |r| r.get::<_, i64>(0))? as u64)
        };
        let dropped: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM kv WHERE key = 'events_dropped'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let active = self
            .conn
            .query_row(
                "SELECT policy_id, version FROM policy_cache WHERE slot = 'active'",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64)),
            )
            .optional()?;
        Ok(Stats {
            events: count("SELECT COUNT(*) FROM events")?,
            decisions: count("SELECT COUNT(*) FROM decisions")?,
            chain_records: count("SELECT COUNT(*) FROM audit_chain")?,
            events_dropped: dropped.and_then(|v| v.parse().ok()).unwrap_or(0),
            active_policy: active,
        })
    }

    /// Recompute the whole chain and cross-check every stored decision against it.
    pub fn verify_chain(&self) -> Result<ChainReport> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, record_type, body, prev_hash, record_hash FROM audit_chain ORDER BY seq",
        )?;
        let mut rows = stmt.query([])?;
        let mut prev = GENESIS.to_vec();
        let mut expected_seq = 1i64;
        let mut records = 0u64;
        let fail = |seq: i64, msg: String, head: &[u8], records: u64| ChainReport {
            records,
            ok: false,
            first_bad_seq: Some(seq),
            problem: Some(msg),
            head: hex::encode(head),
        };
        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            let rtype: String = row.get(1)?;
            let body: String = row.get(2)?;
            let stored_prev: Vec<u8> = row.get(3)?;
            let stored_hash: Vec<u8> = row.get(4)?;
            records += 1;
            if seq != expected_seq {
                return Ok(fail(
                    expected_seq,
                    format!("missing record(s): expected seq {expected_seq}, found {seq}"),
                    &prev,
                    records,
                ));
            }
            if stored_prev != prev {
                return Ok(fail(
                    seq,
                    "prev_hash does not link to previous record".into(),
                    &prev,
                    records,
                ));
            }
            let h = chain_hash(&prev, seq, &rtype, &body);
            if h.as_slice() != stored_hash.as_slice() {
                return Ok(fail(
                    seq,
                    "record contents do not match record_hash".into(),
                    &prev,
                    records,
                ));
            }
            prev = h.to_vec();
            expected_seq += 1;
        }
        drop(rows);
        drop(stmt);

        if let Some(report) = self.verify_event_hashes(&prev, records)? {
            return Ok(report);
        }

        let mut stmt = self.conn.prepare(
            "SELECT d.chain_seq, d.body, c.body FROM decisions d LEFT JOIN audit_chain c ON c.seq = d.chain_seq",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            let decision: String = row.get(1)?;
            let chained: Option<String> = row.get(2)?;
            if chained.as_deref() != Some(decision.as_str()) {
                return Ok(fail(
                    seq,
                    "decision row differs from its audit-chain record".into(),
                    &prev,
                    records,
                ));
            }
        }
        Ok(ChainReport {
            records,
            ok: true,
            first_bad_seq: None,
            problem: None,
            head: hex::encode(&prev),
        })
    }

    /// Append an operational record (monitor start/stop, event loss, capability gaps) to the
    /// hash chain. The body must already be free of secrets.
    pub fn audit(&mut self, record_type: &str, body: &str) -> Result<i64> {
        let tx = self.conn.transaction()?;
        let seq = append(&tx, record_type, body)?;
        tx.commit()?;
        Ok(seq)
    }

    /// Events that have not been uploaded, oldest first, with the decision body when one exists.
    pub fn unuploaded(&self, limit: u64) -> Result<Vec<PendingUpload>> {
        let mut stmt = self.conn.prepare(
            "SELECT e.id, e.body, d.body
             FROM events e
             LEFT JOIN decisions d ON d.event_id = e.id
             WHERE e.uploaded = 0
             ORDER BY e.ts_ms, e.id
             LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit as i64], |r| {
            Ok(PendingUpload {
                id: r.get(0)?,
                event: r.get(1)?,
                decision: r.get(2)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Mark events uploaded only after the backend has accepted the batch.
    pub fn mark_uploaded(&mut self, ids: &[String]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for id in ids {
            tx.execute("UPDATE events SET uploaded = 1 WHERE id = ?1", [id])?;
            tx.execute(
                "UPDATE decisions SET uploaded = 1 WHERE event_id = ?1",
                [id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Newest stored event bodies, newest first. Used by `monitor tail`.
    pub fn recent_events(&self, limit: u64) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT body FROM events ORDER BY ts_ms DESC, id DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit as i64], |r| r.get(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Escape hatch for tamper tests and tooling; not used by the daemon.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    fn verify_event_hashes(&self, head: &[u8], records: u64) -> Result<Option<ChainReport>> {
        let mut latest = std::collections::HashMap::new();
        let mut stmt = self
            .conn
            .prepare("SELECT body FROM audit_chain WHERE record_type = 'event' ORDER BY seq")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            let value: serde_json::Value = serde_json::from_str(&row?)?;
            let id = value
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let sha = value
                .get("sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            latest.insert(id, sha);
        }
        let mut events = self.conn.prepare("SELECT id, body FROM events")?;
        let rows =
            events.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (id, body) = row?;
            let digest = hex::encode(Sha256::digest(body.as_bytes()));
            if latest.get(&id) != Some(&digest) {
                return Ok(Some(ChainReport {
                    records,
                    ok: false,
                    first_bad_seq: None,
                    problem: Some(format!("event {id} does not match its audit hash")),
                    head: hex::encode(head),
                }));
            }
        }
        Ok(None)
    }

    /// Older databases stored events outside the hash chain. If the existing
    /// chain still verifies, record a hash of each current event body once.
    fn reseal_event_hashes(&self) -> Result<()> {
        let hashed: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM audit_chain WHERE record_type = 'event'",
            [],
            |r| r.get(0),
        )?;
        let events: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        if hashed > 0 || events == 0 {
            return Ok(());
        }
        if !self.chain_links_ok()? {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        let bodies: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, body FROM events")?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<std::result::Result<_, _>>()?
        };
        for (id, body) in &bodies {
            let digest = hex::encode(Sha256::digest(body.as_bytes()));
            append(
                &tx,
                "event",
                &serde_json::json!({"id": id, "sha256": digest}).to_string(),
            )?;
        }
        append(
            &tx,
            "events.resealed",
            &serde_json::json!({"count": bodies.len()}).to_string(),
        )?;
        tx.commit()?;
        Ok(())
    }

    fn chain_links_ok(&self) -> Result<bool> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, record_type, body, prev_hash, record_hash FROM audit_chain ORDER BY seq",
        )?;
        let mut rows = stmt.query([])?;
        let mut prev = GENESIS.to_vec();
        let mut expected = 1i64;
        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            let rtype: String = row.get(1)?;
            let body: String = row.get(2)?;
            let stored_prev: Vec<u8> = row.get(3)?;
            let stored_hash: Vec<u8> = row.get(4)?;
            if seq != expected || stored_prev != prev {
                return Ok(false);
            }
            let hash = chain_hash(&prev, seq, &rtype, &body);
            if hash.as_slice() != stored_hash.as_slice() {
                return Ok(false);
            }
            prev = hash.to_vec();
            expected += 1;
        }
        Ok(true)
    }
}

fn priority(decision: Option<&Decision>) -> i64 {
    match decision.map(|d| d.outcome) {
        Some(Outcome::Denied | Outcome::WouldDeny | Outcome::Alerted) => 1,
        _ => 0,
    }
}

fn chain_hash(prev: &[u8], seq: i64, record_type: &str, body: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(seq.to_le_bytes());
    h.update((record_type.len() as u64).to_le_bytes());
    h.update(record_type.as_bytes());
    h.update(body.as_bytes());
    h.finalize().into()
}

fn append(tx: &Transaction<'_>, record_type: &str, body: &str) -> Result<i64> {
    let last: Option<(i64, Vec<u8>)> = tx
        .query_row(
            "SELECT seq, record_hash FROM audit_chain ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (seq, prev) = match last {
        Some((s, h)) => (s + 1, h),
        None => (1, GENESIS.to_vec()),
    };
    let hash = chain_hash(&prev, seq, record_type, body);
    tx.execute(
        "INSERT INTO audit_chain (seq, ts, record_type, body, prev_hash, record_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![seq, Timestamp::now().to_string(), record_type, body, prev, hash.to_vec()],
    )?;
    Ok(seq)
}

/// Evict the oldest low-priority events (and their decision rows) above the cap. Decisions
/// remain provable through the audit chain. High-priority events (denied, would_deny,
/// alerted) are never evicted here; they leave the device only once uploaded.
fn evict(tx: &Transaction<'_>, cap: u64) -> Result<()> {
    let total: i64 = tx.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
    let excess = total - cap as i64;
    if excess <= 0 {
        return Ok(());
    }
    let ids: Vec<String> = {
        let mut stmt =
            tx.prepare("SELECT id FROM events WHERE priority = 0 ORDER BY ts_ms, id LIMIT ?1")?;
        stmt.query_map([excess], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?
    };
    if ids.is_empty() {
        return Ok(());
    }
    for id in &ids {
        tx.execute("DELETE FROM decisions WHERE event_id = ?1", [id])?;
        tx.execute("DELETE FROM events WHERE id = ?1", [id])?;
    }
    let n = ids.len() as i64;
    tx.execute(
        "INSERT INTO kv (key, value) VALUES ('events_dropped', ?1)
         ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + ?1",
        [n],
    )?;
    append(
        tx,
        "events.evicted",
        &serde_json::json!({ "count": n, "reason": "queue cap" }).to_string(),
    )?;
    Ok(())
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<()> {
    // Windows ACLs are applied by the installer on C:\ProgramData\ShieldOps\Agent.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use events::{Actor, Attribution, Confidence, EventKind, Object, Source};
    use policy::{Engine, TargetOs};

    const POLICY: &str = r#"
schema_version: 1
policy_id: t
version: 1
mode: enforce
rules:
  - id: deny-ssh
    subjects: { agents: ["*"] }
    actions: [file.read]
    objects: { paths: ["~/.ssh/**"] }
    effect: deny
  - id: audit-tmp
    subjects: { agents: ["*"] }
    actions: [file.write]
    objects: { paths: ["/tmp/**"] }
    effect: audit
"#;

    fn ev(kind: EventKind, path: &str) -> Event {
        Event {
            schema_version: events::SCHEMA_VERSION,
            id: uuid::Uuid::now_v7(),
            device_id: None,
            ts: Timestamp::now(),
            kind,
            actor: Actor {
                pid: 1,
                exe: "/bin/sh".into(),
                ..Default::default()
            },
            object: Object::File {
                path: path.into(),
                target_path: None,
            },
            attribution: Some(Attribution {
                agent_id: Some("claude-code".into()),
                confidence: Confidence::Likely,
                ..Default::default()
            }),
            source: Source::Replay,
            operation_result: None,
            collection_status: None,
        }
    }

    fn bundle(version: u64) -> PolicyBundle {
        let mut b = PolicyBundle::parse(POLICY).expect("policy");
        b.version = version;
        b
    }

    fn decide(e: &Engine, event: &Event) -> Decision {
        e.evaluate(event, event.attribution.as_ref().expect("attributed"))
    }

    #[test]
    fn records_and_verifies_chain() {
        let mut q = Queue::open_in_memory(QueueConfig::default()).expect("open");
        q.accept_policy(&bundle(1)).expect("accept");
        let e = Engine::new(&bundle(1), TargetOs::Linux).expect("engine");
        for p in ["/home/a/.ssh/id_rsa", "/home/a/.ssh/config"] {
            let event = ev(EventKind::FileRead, p);
            q.record(&event, Some(&decide(&e, &event))).expect("record");
        }
        let stats = q.stats().expect("stats");
        assert_eq!(stats.events, 2);
        assert_eq!(stats.decisions, 2);
        assert_eq!(stats.chain_records, 5);
        assert_eq!(stats.active_policy, Some(("t".into(), 1)));
        let report = q.verify_chain().expect("verify");
        assert!(report.ok, "{report:?}");
        assert_eq!(report.records, 5);
    }

    #[test]
    fn loss_audit_record_stays_on_the_chain() {
        let mut q = Queue::open_in_memory(QueueConfig::default()).expect("open");
        q.audit(
            "events.lost",
            &serde_json::json!({"lost_total": 4, "lost_since_last": 4}).to_string(),
        )
        .expect("audit");
        let report = q.verify_chain().expect("verify");
        assert!(report.ok, "{report:?}");
        assert_eq!(report.records, 1);
    }

    #[test]
    fn detects_edited_decision() {
        let mut q = Queue::open_in_memory(QueueConfig::default()).expect("open");
        let e = Engine::new(&bundle(1), TargetOs::Linux).expect("engine");
        let event = ev(EventKind::FileRead, "/home/a/.ssh/id_rsa");
        q.record(&event, Some(&decide(&e, &event))).expect("record");
        q.connection()
            .execute(
                "UPDATE audit_chain SET body = replace(body, 'denied', 'allowed')",
                [],
            )
            .expect("tamper");
        let report = q.verify_chain().expect("verify");
        assert!(!report.ok);
        assert_eq!(report.first_bad_seq, Some(2));
    }

    #[test]
    fn detects_edited_event_body() {
        let mut q = Queue::open_in_memory(QueueConfig::default()).expect("open");
        let e = Engine::new(&bundle(1), TargetOs::Linux).expect("engine");
        let event = ev(EventKind::FileRead, "/home/a/.ssh/id_rsa");
        q.record(&event, Some(&decide(&e, &event))).expect("record");
        q.connection()
            .execute(
                "UPDATE events SET body = replace(body, 'id_rsa', 'id_rsa.pub')",
                [],
            )
            .expect("tamper");
        let report = q.verify_chain().expect("verify");
        assert!(!report.ok, "{report:?}");
    }

    #[test]
    fn detects_decision_table_tampering() {
        let mut q = Queue::open_in_memory(QueueConfig::default()).expect("open");
        let e = Engine::new(&bundle(1), TargetOs::Linux).expect("engine");
        let event = ev(EventKind::FileRead, "/home/a/.ssh/id_rsa");
        q.record(&event, Some(&decide(&e, &event))).expect("record");
        q.connection()
            .execute(
                "UPDATE decisions SET body = replace(body, 'denied', 'allowed')",
                [],
            )
            .expect("tamper");
        assert!(!q.verify_chain().expect("verify").ok);
    }

    #[test]
    fn detects_deleted_record() {
        let mut q = Queue::open_in_memory(QueueConfig::default()).expect("open");
        q.accept_policy(&bundle(1)).expect("v1");
        q.accept_policy(&bundle(2)).expect("v2");
        q.accept_policy(&bundle(3)).expect("v3");
        q.connection()
            .execute("DELETE FROM audit_chain WHERE seq = 2", [])
            .expect("tamper");
        let report = q.verify_chain().expect("verify");
        assert!(!report.ok);
        assert_eq!(report.first_bad_seq, Some(2));
    }

    #[test]
    fn rejects_policy_rollback_and_audits_it() {
        let mut q = Queue::open_in_memory(QueueConfig::default()).expect("open");
        q.accept_policy(&bundle(5)).expect("v5");
        let err = q.accept_policy(&bundle(4)).expect_err("rollback");
        assert!(matches!(err, QueueError::PolicyRejected(_)));
        assert!(q.accept_policy(&bundle(5)).is_err(), "same version replay");
        assert_eq!(q.active_policy().expect("active").expect("some").version, 5);
        let rejected: i64 = q
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM audit_chain WHERE record_type = 'policy.rejected'",
                [],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(rejected, 2);
        assert!(q.verify_chain().expect("verify").ok);
    }

    #[test]
    fn eviction_keeps_high_priority_events() {
        let mut q = Queue::open_in_memory(QueueConfig { max_events: 3 }).expect("open");
        let e = Engine::new(&bundle(1), TargetOs::Linux).expect("engine");
        let denied = ev(EventKind::FileRead, "/home/a/.ssh/id_rsa");
        q.record(&denied, Some(&decide(&e, &denied)))
            .expect("record");
        for i in 0..10 {
            let low = ev(EventKind::FileWrite, &format!("/tmp/f{i}"));
            q.record(&low, Some(&decide(&e, &low))).expect("record");
        }
        let stats = q.stats().expect("stats");
        assert_eq!(stats.events, 3);
        assert_eq!(stats.events_dropped, 8);
        let kept: i64 = q
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM events WHERE id = ?1",
                [denied.id.to_string()],
                |r| r.get(0),
            )
            .expect("kept");
        assert_eq!(kept, 1);
        assert!(q.verify_chain().expect("verify").ok);
    }

    #[test]
    fn persists_policy_across_reopen() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("queue.db");
        {
            let mut q = Queue::open(&path, QueueConfig::default()).expect("open");
            q.accept_policy(&bundle(7)).expect("accept");
        }
        let q = Queue::open(&path, QueueConfig::default()).expect("reopen");
        assert_eq!(q.active_policy().expect("active").expect("some").version, 7);
        assert!(q.verify_chain().expect("verify").ok);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
