//! Windows live observation. Forces the policy engine into observation mode and
//! never installs a blocking hook. Events are redacted before they are evaluated
//! or stored.

use crate::pipeline::{PipelineStats, RecordOutcome, diagnostics_json, evaluate_and_record};
use crate::{load_catalog, load_policy};
use anyhow::{Context, Result, bail};
use attribution::{ProcInfo, ProcessTable};
use events::{EventKind, Object};
use platform_windows::{
    Observation, ProcessIndex, WindowsCollector, capabilities as win_caps, enrich_start,
    normalize_observation, pid_alive, probe, process_cpu_ms, seed_processes,
};
use policy::{Engine, Mode, TargetOs};
use queue::{Queue, QueueConfig};
use redact::Redactor;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

pub struct MonitorOpts {
    pub policy: PathBuf,
    pub db: PathBuf,
    pub state_dir: PathBuf,
    pub catalog: Option<PathBuf>,
    pub duration: Option<Duration>,
    pub foreground: bool,
}

#[derive(Default)]
struct Counters {
    seen: u64,
    recorded: u64,
    lost_audited: u64,
    pipeline: PipelineStats,
}

pub fn capabilities() -> Result<ExitCode> {
    let probe = probe();
    println!("{}", serde_json::to_string_pretty(&probe)?);
    println!("{}", serde_json::to_string_pretty(&win_caps())?);
    println!(
        "file markers (incomplete coverage): {}",
        platform_windows::WATCHED_MARKERS.join(", ")
    );
    Ok(if probe.supported {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

pub fn start(opts: MonitorOpts) -> Result<ExitCode> {
    if !opts.foreground {
        return start_detached(&opts);
    }
    run_foreground(opts)
}

pub fn stop(state_dir: &Path) -> Result<ExitCode> {
    let pid_path = state_dir.join("monitor.pid");
    let pid = fs::read_to_string(&pid_path)
        .with_context(|| format!("no monitor pid file in {}", state_dir.display()))?;
    let pid = pid.trim().to_string();
    if !pid_is_alive(&pid) || !crate::integrity::process_is_monitor(&pid) {
        bail!("pid {pid} is not the ShieldOps monitor");
    }
    fs::write(state_dir.join("monitor.stop"), b"stop\n")?;
    for _ in 0..300 {
        if !pid_is_alive(&pid) {
            let _ = fs::remove_file(&pid_path);
            println!("monitor stopped");
            return Ok(ExitCode::SUCCESS);
        }
        thread::sleep(Duration::from_millis(100));
    }
    // Fallback only for the collector named in the pid file. This is not policy enforcement.
    if let Ok(raw) = pid.parse::<u32>() {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &raw.to_string(), "/F"])
            .status();
    }
    for _ in 0..20 {
        if !pid_is_alive(&pid) {
            let _ = fs::remove_file(&pid_path);
            println!("monitor stopped");
            return Ok(ExitCode::SUCCESS);
        }
        thread::sleep(Duration::from_millis(100));
    }
    bail!("monitor pid {pid} did not exit");
}

pub fn status(state_dir: &Path) -> Result<ExitCode> {
    let path = state_dir.join("monitor.status.json");
    let text = fs::read_to_string(&path)
        .with_context(|| format!("no status file at {}", path.display()))?;
    let mut value: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::json!({
        "running": false,
        "error": "status file is not valid JSON",
    }));
    let claimed_running = value
        .get("running")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let pid = value
        .get("pid")
        .and_then(|v| v.as_u64())
        .map(|p| p.to_string())
        .or_else(|| {
            fs::read_to_string(state_dir.join("monitor.pid"))
                .ok()
                .map(|s| s.trim().to_string())
        });
    let lost = value.get("lost").and_then(|v| v.as_u64()).unwrap_or(0);
    if claimed_running && lost > 0 {
        value["running"] = serde_json::json!(false);
        value["error"] = serde_json::json!("event loss was recorded; monitoring is not healthy");
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(ExitCode::from(2));
    }
    if claimed_running
        && pid
            .as_deref()
            .is_none_or(|p| !pid_is_alive(p) || !crate::integrity::process_is_monitor(p))
    {
        value["running"] = serde_json::json!(false);
        value["stale"] = serde_json::json!(true);
        value["error"] = serde_json::json!(
            "collector process is not running; the last status file was left behind after termination"
        );
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(ExitCode::from(2));
    }
    if value.get("error").is_some() && !claimed_running {
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(ExitCode::from(2));
    }
    if claimed_running
        && value
            .get("sources")
            .and_then(|s| s.get("healthy"))
            .and_then(|v| v.as_bool())
            == Some(false)
    {
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(ExitCode::from(2));
    }
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
    Ok(ExitCode::SUCCESS)
}

pub fn tail(db: &Path, limit: u64) -> Result<ExitCode> {
    if !db.exists() {
        bail!("{} does not exist", db.display());
    }
    let q = Queue::open(db, QueueConfig::default())?;
    for body in q.recent_events(limit)?.into_iter().rev() {
        println!("{body}");
    }
    Ok(ExitCode::SUCCESS)
}

fn start_detached(opts: &MonitorOpts) -> Result<ExitCode> {
    fs::create_dir_all(&opts.state_dir)?;
    let _ = fs::remove_file(opts.state_dir.join("monitor.status.json"));
    let exe = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("monitor")
        .arg("start")
        .arg("--foreground")
        .arg("--policy")
        .arg(&opts.policy)
        .arg("--db")
        .arg(&opts.db)
        .arg("--state-dir")
        .arg(&opts.state_dir);
    if let Some(c) = &opts.catalog {
        cmd.arg("--catalog").arg(c);
    }
    if let Some(d) = opts.duration {
        cmd.arg("--duration-secs").arg(d.as_secs().to_string());
    }
    let log = fs::File::create(opts.state_dir.join("monitor.log"))?;
    let err = log.try_clone()?;
    cmd.stdout(log).stderr(err);
    let child = cmd.spawn().context("starting monitor")?;
    let pid = child.id();
    for _ in 0..50 {
        if status_ready(&opts.state_dir, pid) {
            println!("monitor started pid {pid}");
            return Ok(ExitCode::SUCCESS);
        }
        if !pid_alive(pid) {
            let log = fs::read_to_string(opts.state_dir.join("monitor.log")).unwrap_or_default();
            bail!("monitor exited during startup:\n{log}");
        }
        thread::sleep(Duration::from_millis(100));
    }
    bail!("monitor did not become ready");
}

fn status_ready(state_dir: &Path, pid: u32) -> bool {
    let Ok(text) = fs::read_to_string(state_dir.join("monitor.status.json")) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    value.get("pid").and_then(|v| v.as_u64()) == Some(u64::from(pid))
        && value.get("running").and_then(|v| v.as_bool()) == Some(true)
}

fn run_foreground(opts: MonitorOpts) -> Result<ExitCode> {
    fs::create_dir_all(&opts.state_dir)?;
    let _ = fs::remove_file(opts.state_dir.join("monitor.stop"));

    let probe = probe();
    if !probe.supported {
        write_status(
            &opts.state_dir,
            &serde_json::json!({
                "running": false,
                "error": probe.reason,
                "probe": probe,
            }),
        )?;
        bail!("{}", probe.reason);
    }

    crate::integrity::refuse_temp_path(&opts.state_dir, "state directory")?;
    crate::integrity::refuse_temp_path(&opts.db, "database")?;
    crate::integrity::refuse_temp_path(&opts.policy, "policy")?;
    crate::integrity::prepare_install_dir(&opts.state_dir)?;
    if let Some(parent) = opts.db.parent()
        && (opts.db == crate::integrity::default_db() || parent == opts.state_dir)
    {
        fs::create_dir_all(parent)?;
        crate::integrity::prepare_install_dir(parent)?;
    }
    platform_windows::protect_admin_path(&opts.policy).map_err(|e| anyhow::anyhow!("{e}"))?;
    if opts.db.exists() {
        platform_windows::protect_admin_path(&opts.db).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    crate::integrity::refuse_untrusted_paths(&opts.state_dir, &opts.db, &opts.policy)?;
    fs::write(
        opts.state_dir.join("monitor.pid"),
        format!("{}\n", std::process::id()),
    )?;

    let mut bundle = load_policy(&opts.policy)?;
    // Observation only, even if the bundle asks to enforce.
    bundle.mode = Mode::Observe;
    let mut table = ProcessTable::new(load_catalog(opts.catalog.as_deref())?);
    let snapshot = seed_processes();
    table.seed(
        snapshot
            .iter()
            .map(|p| ProcInfo {
                pid: p.pid,
                ppid: p.ppid,
                start_time: p.start_time,
                exe: p.exe.clone(),
                argv: Vec::new(),
                sha256: None,
                signer: None,
            })
            .collect(),
    );
    let mut procs = ProcessIndex::default();
    procs.seed(snapshot);

    let redactor = Redactor::new();
    let mut queue = Queue::open(&opts.db, QueueConfig::default())
        .with_context(|| format!("opening {}", opts.db.display()))?;
    platform_windows::protect_admin_path(&opts.db).map_err(|e| anyhow::anyhow!("{e}"))?;
    bundle = crate::accept_or_keep(&mut queue, bundle)?;
    let engine = Engine::new(&bundle, TargetOs::Windows)?;

    let mut collector = match WindowsCollector::open(std::process::id()) {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("cannot start monitoring: {e}. {}", probe.reason);
            write_status(
                &opts.state_dir,
                &serde_json::json!({"running": false, "error": msg, "probe": probe}),
            )?;
            bail!("{msg}");
        }
    };
    if !collector.health().healthy() {
        let msg = "a required ETW source failed to start; monitoring is not healthy".to_string();
        write_status(
            &opts.state_dir,
            &serde_json::json!({"running": false, "error": msg, "sources": collector.health()}),
        )?;
        bail!("{msg}");
    }

    let caps = win_caps();
    queue.audit(
        "monitor.started",
        &serde_json::json!({
            "mode": "observe",
            "policy_id": engine.policy_id(),
            "policy_version": engine.version(),
            "capabilities": caps,
            "sources": collector.health(),
        })
        .to_string(),
    )?;

    let mut counters = Counters::default();
    let started = Instant::now();
    let mut last_lost = 0u64;
    let process_cpu_start = process_cpu_ms();
    let mut stop_deadline: Option<Instant> = None;

    loop {
        if stop_deadline.is_none() && opts.state_dir.join("monitor.stop").exists() {
            stop_deadline = Some(Instant::now() + Duration::from_secs(20));
        }
        if stop_deadline.is_none()
            && let Some(limit) = opts.duration
            && started.elapsed() >= limit
        {
            break;
        }
        let batch = match collector.poll() {
            Ok(batch) => batch,
            Err(e) => {
                let msg = format!("ETW read failed: {e}");
                write_failed_status(&opts.state_dir, &msg)?;
                bail!("{msg}");
            }
        };
        let batch_empty = batch.is_empty();
        for obs in batch {
            counters.seen += 1;
            match handle_obs(
                obs,
                &mut table,
                &mut procs,
                &engine,
                &redactor,
                &mut queue,
                &mut counters,
            ) {
                Ok(true) => counters.recorded += 1,
                Ok(false) => {}
                Err(e) => {
                    let msg = format!("event store failed: {e:#}");
                    write_failed_status(&opts.state_dir, &msg)?;
                    bail!("{msg}");
                }
            }
        }
        let lost = collector.lost();
        if lost > last_lost {
            let delta = lost - last_lost;
            if let Err(e) = queue.audit(
                "events.lost",
                &serde_json::json!({
                    "lost_total": lost,
                    "lost_since_last": delta,
                    "reason": "ETW buffer or collector queue dropped events; the traced process was not blocked",
                })
                .to_string(),
            ) {
                let msg = format!("event store failed: {e}");
                write_failed_status(&opts.state_dir, &msg)?;
                bail!("{msg}");
            }
            counters.lost_audited += delta;
            last_lost = lost;
        }
        let health = collector.health().clone();
        write_status(
            &opts.state_dir,
            &serde_json::json!({
                "running": health.healthy(),
                "pid": std::process::id(),
                "mode": "observe",
                "enforcement": "unavailable",
                "policy_id": engine.policy_id(),
                "policy_version": engine.version(),
                "events_seen": counters.seen,
                "events_recorded": counters.recorded,
                "lost": lost,
                "malformed": collector.malformed(),
                "unresolved_files": collector.unresolved_files(),
                "diagnostics": diagnostics_json(&counters.pipeline, &collector.stats(), lost),
                "elapsed_ms": started.elapsed().as_millis(),
                "process_cpu_ms": process_cpu_ms().saturating_sub(process_cpu_start),
                "capabilities": caps,
                "sources": {
                    "process": health.process,
                    "file": health.file,
                    "network": health.network,
                    "healthy": health.healthy(),
                },
                "note": "Observation only. Not every file or network operation is collected. start_time is a Windows FILETIME.",
            }),
        )?;
        if !health.healthy() {
            let msg = "an ETW source is no longer running; monitoring is not healthy";
            write_failed_status(&opts.state_dir, msg)?;
            bail!("{msg}");
        }
        if let Some(deadline) = stop_deadline
            && (batch_empty || Instant::now() >= deadline)
        {
            break;
        }
        if stop_deadline.is_none() {
            thread::sleep(Duration::from_millis(15));
        }
    }

    let lost = collector.lost();
    queue.audit(
        "monitor.stopped",
        &serde_json::json!({
            "events_seen": counters.seen,
            "events_recorded": counters.recorded,
            "lost": lost,
            "malformed": collector.malformed(),
            "elapsed_ms": started.elapsed().as_millis(),
            "diagnostics": diagnostics_json(&counters.pipeline, &collector.stats(), lost),
        })
        .to_string(),
    )?;
    write_status(
        &opts.state_dir,
        &serde_json::json!({
            "running": false,
            "events_seen": counters.seen,
            "events_recorded": counters.recorded,
            "lost": lost,
            "malformed": collector.malformed(),
            "elapsed_ms": started.elapsed().as_millis(),
            "process_cpu_ms": process_cpu_ms().saturating_sub(process_cpu_start),
            "diagnostics": diagnostics_json(&counters.pipeline, &collector.stats(), lost),
        }),
    )?;
    let _ = fs::remove_file(opts.state_dir.join("monitor.pid"));
    Ok(ExitCode::SUCCESS)
}

fn handle_obs(
    mut obs: Observation,
    table: &mut ProcessTable,
    procs: &mut ProcessIndex,
    engine: &Engine,
    redactor: &Redactor,
    queue: &mut Queue,
    counters: &mut Counters,
) -> Result<bool> {
    if let Observation::ProcessStart {
        pid,
        exe,
        sha256,
        argv,
        ..
    } = &mut obs
    {
        let (path, hash) = enrich_start(*pid, exe);
        if !path.is_empty() {
            *exe = path;
        }
        *sha256 = hash;
        if argv.is_empty() {
            argv.push(exe.clone());
        }
    }
    counters.pipeline.note_observation(&obs);
    let mut event = match normalize_observation(obs, procs) {
        Ok(event) => {
            counters.pipeline.normalized += 1;
            event
        }
        Err(reason) => {
            counters.pipeline.note_reject(reason);
            return Ok(false);
        }
    };
    counters.pipeline.evaluated += 1;
    let outcome = evaluate_and_record(&mut event, table, engine, redactor, queue)?;
    match (&event.kind, &event.object) {
        (EventKind::ProcessExec, object) => {
            table.observe_exec(&event.actor, object);
        }
        (
            EventKind::ProcessExit,
            Object::Process {
                pid, start_time, ..
            },
        ) => {
            table.observe_exit(*pid, *start_time);
        }
        _ => {}
    }
    let recorded = outcome == RecordOutcome::Recorded;
    if recorded {
        counters.pipeline.recorded += 1;
    } else {
        counters.pipeline.filtered += 1;
    }
    Ok(recorded)
}

fn write_failed_status(dir: &Path, error: &str) -> Result<()> {
    write_status(
        dir,
        &serde_json::json!({
            "running": false,
            "error": error,
            "note": "Monitoring stopped because of an error. This is not a healthy collector.",
        }),
    )
}

fn write_status(dir: &Path, value: &serde_json::Value) -> Result<()> {
    let path = dir.join("monitor.status.json");
    let tmp = dir.join("monitor.status.json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    fs::rename(tmp, path)?;
    Ok(())
}

fn pid_is_alive(pid: &str) -> bool {
    pid.parse::<u32>().ok().is_some_and(pid_alive)
}
