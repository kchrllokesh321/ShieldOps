//! Linux live observation. Forces the policy engine into observation mode and never
//! installs a blocking hook. Events are redacted before they are evaluated or stored.

use crate::load_catalog;
use anyhow::{Context, Result, bail};
use attribution::ProcessTable;
use events::{Actor, Event, EventKind, Object, Protocol, Source};
use platform_linux::raw::{
    KIND_CONNECT, KIND_EXEC, KIND_EXIT, KIND_FILE, KIND_FORK, OP_CREATE, OP_DELETE, OP_READ,
    OP_RENAME, OP_WRITE, RawEvent,
};
use platform_linux::{LinuxCollector, probe};
use policy::{Engine, Mode, TargetOs};
use queue::{Queue, QueueConfig};
use redact::Redactor;
use std::collections::HashMap;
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
    pub trust_dir: PathBuf,
    pub duration: Option<Duration>,
    pub foreground: bool,
}

struct LiveProc {
    start_time: u64,
    ppid: u32,
    exe: String,
}

pub fn capabilities() -> Result<ExitCode> {
    let p = probe();
    println!("{}", serde_json::to_string_pretty(&p)?);
    #[cfg(target_os = "linux")]
    {
        println!(
            "file markers (incomplete coverage): {}",
            platform_linux::WATCHED_MARKERS.join(", ")
        );
    }
    Ok(if p.supported {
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
    let pid = pid.trim();
    if !pid_alive(pid) || !crate::integrity::process_is_monitor(pid) {
        bail!("pid {pid} is not the ShieldOps monitor");
    }
    fs::write(state_dir.join("monitor.stop"), b"stop\n")?;
    // The loop notices the stop file, finishes the records already in the ring,
    // and writes the stop audit record itself. A full ring can take longer than
    // a few seconds to store. A signal is only a fallback if that does not happen.
    for _ in 0..300 {
        if !pid_alive(pid) {
            let _ = fs::remove_file(&pid_path);
            println!("monitor stopped");
            return Ok(ExitCode::SUCCESS);
        }
        thread::sleep(Duration::from_millis(100));
    }
    let _ = std::process::Command::new("kill")
        .args(["-TERM", pid])
        .status();
    for _ in 0..20 {
        if !pid_alive(pid) {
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
            .is_none_or(|p| !pid_alive(p) || !crate::integrity::process_is_monitor(p))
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
        && let Some(engine_pid) = value.get("engine_pid").and_then(|v| v.as_u64())
        && !pid_alive(&engine_pid.to_string())
    {
        value["running"] = serde_json::json!(false);
        value["error"] =
            serde_json::json!("engine process is not running; monitoring is not healthy");
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(ExitCode::from(2));
    }
    if claimed_running && required_source_down(&value) {
        value["running"] = serde_json::json!(false);
        value["error"] =
            serde_json::json!("a required tracepoint is not attached; monitoring is not healthy");
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(ExitCode::from(2));
    }
    if let Some(db) = value.get("db").and_then(|v| v.as_str())
        && let Some(reason) = crate::trust::sidecar_untrusted(Path::new(db))
    {
        value["trusted"] = serde_json::json!(false);
        value["error"] = serde_json::json!(reason);
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(ExitCode::from(2));
    }
    if value.get("trusted").and_then(|v| v.as_bool()) == Some(false) {
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(ExitCode::from(2));
    }
    if let Some(reason) = crate::health::gap_reason(state_dir) {
        value["degraded"] = serde_json::json!(true);
        value["error"] = serde_json::json!(format!(
            "monitoring is degraded after {reason}; health checks have not passed"
        ));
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
        .arg(&opts.state_dir)
        .arg("--trust-dir")
        .arg(&opts.trust_dir);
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
    // Wait until the child writes status or exits.
    for _ in 0..50 {
        if status_ready(&opts.state_dir, pid) {
            println!("monitor started pid {pid}");
            return Ok(ExitCode::SUCCESS);
        }
        if !pid_alive(&pid.to_string()) {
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
        && (value.get("running").and_then(|v| v.as_bool()) == Some(true)
            || value.get("degraded").and_then(|v| v.as_bool()) == Some(true))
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
    crate::integrity::refuse_temp_path(&opts.trust_dir, "trust directory")?;
    if is_root() {
        crate::integrity::prepare_install_dir(&opts.state_dir)?;
        if let Some(parent) = opts.db.parent()
            && (opts.db == crate::integrity::default_db() || parent == opts.state_dir)
        {
            crate::integrity::prepare_install_dir(parent)?;
        }
    }
    if !is_root() {
        bail!("monitor start needs root so the collector and engine can be separated");
    }
    crate::privilege::ensure_engine_account(&opts.state_dir)?;
    crate::privilege::grant_engine_access(&opts.state_dir, &opts.db, &opts.policy)?;
    crate::privilege::grant_engine_trust_read(&opts.trust_dir)?;
    crate::integrity::refuse_untrusted_paths(&opts.state_dir, &opts.db, &opts.policy)?;
    crate::update::refuse_tampered_binary(&opts.trust_dir)?;
    crate::trust::preflight(&opts.policy, &opts.trust_dir, &opts.db)?;
    fs::write(
        opts.state_dir.join("monitor.pid"),
        format!("{}\n", std::process::id()),
    )?;
    let _ = fs::remove_file(engine_stop_path(&opts.db));
    spawn_roles(&opts, &probe)
}

fn spawn_roles(opts: &MonitorOpts, probe: &platform_linux::Probe) -> Result<ExitCode> {
    let exe = std::env::current_exe()?;
    let engine_exe = crate::privilege::engine_executable(&opts.state_dir)?;
    let mut engine_cmd = crate::privilege::engine_command(&engine_exe, &opts.state_dir)?;
    engine_cmd
        .arg("monitor")
        .arg("engine")
        .arg("--policy")
        .arg(&opts.policy)
        .arg("--db")
        .arg(&opts.db)
        .arg("--state-dir")
        .arg(&opts.state_dir)
        .arg("--trust-dir")
        .arg(&opts.trust_dir);
    if let Some(catalog) = &opts.catalog {
        engine_cmd.arg("--catalog").arg(catalog);
    }
    let mut engine = engine_cmd.spawn().context("starting engine")?;
    let socket = opts
        .db
        .parent()
        .unwrap_or(Path::new("."))
        .join("engine.sock");
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < ready_deadline && !socket.exists() {
        if engine.try_wait()?.is_some() {
            bail!("engine exited before the collector channel was ready");
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !socket.exists() {
        let _ = engine.kill();
        bail!("engine did not open the collector channel");
    }

    let mut collector_cmd = std::process::Command::new(&exe);
    collector_cmd
        .arg("monitor")
        .arg("collect")
        .arg("--state-dir")
        .arg(&opts.state_dir)
        .arg("--db")
        .arg(&opts.db)
        .arg("--ignore-pid")
        .arg(std::process::id().to_string())
        .arg("--ignore-pid")
        .arg(engine.id().to_string());
    let mut collector = collector_cmd.spawn().context("starting collector")?;
    let engine_uid = crate::privilege::engine_uid().unwrap_or(u32::MAX);
    let admin = bind_admin(&opts.state_dir)?;
    let started = Instant::now();
    let mut healthy_since = None;
    let degraded = crate::health::gap_reason(&opts.state_dir).is_some();
    write_status(
        &opts.state_dir,
        &serde_json::json!({
            "running": !degraded,
            "degraded": degraded,
            "pid": std::process::id(),
            "collector_pid": collector.id(),
            "engine_pid": engine.id(),
            "engine_uid": engine_uid,
            "mode": "observe",
            "enforcement": "unavailable",
            "lost": 0,
            "trusted": crate::trust::sidecar_untrusted(&opts.db).is_none(),
            "db": opts.db,
            "trust_dir": opts.trust_dir,
            "probe": probe,
            "note": "Observation only. Collector and engine are separate processes.",
        }),
    )?;

    loop {
        if opts.state_dir.join("monitor.stop").exists()
            || opts
                .duration
                .is_some_and(|limit| started.elapsed() >= limit)
        {
            let _ = fs::write(opts.state_dir.join("monitor.stop"), b"stop\n");
            let _ = fs::write(engine_stop_path(&opts.db), b"stop\n");
            wait_for_exit(&mut collector, Duration::from_secs(3));
            wait_for_exit(&mut engine, Duration::from_secs(3));
            let health = read_collector_health(&opts.state_dir);
            write_status(
                &opts.state_dir,
                &serde_json::json!({
                    "running": false,
                    "lost": health.0,
                    "events_seen": health.1,
                    "elapsed_ms": started.elapsed().as_millis(),
                }),
            )?;
            let _ = fs::remove_file(opts.state_dir.join("admin.sock"));
            let _ = fs::remove_file(opts.state_dir.join("monitor.pid"));
            let _ = fs::remove_file(&socket);
            return Ok(ExitCode::SUCCESS);
        }
        if let Some(status) = engine.try_wait()? {
            let _ = collector.kill();
            let _ = collector.wait();
            let msg = format!("engine exited ({status}); monitoring is not healthy");
            let _ = crate::health::record_gap(&opts.state_dir, "engine crash");
            write_failed_status(&opts.state_dir, &msg)?;
            bail!("{msg}");
        }
        if let Some(status) = collector.try_wait()? {
            let _ = engine.kill();
            let _ = engine.wait();
            let msg = format!("collector exited ({status}); monitoring is not healthy");
            let _ = crate::health::record_gap(&opts.state_dir, "collector crash");
            write_failed_status(&opts.state_dir, &msg)?;
            bail!("{msg}");
        }
        let health = read_collector_health(&opts.state_dir);
        crate::health::note_health(
            &opts.state_dir,
            health.0 == 0 && collector_reported_health(&opts.state_dir),
            &mut healthy_since,
        );
        let degraded = crate::health::gap_reason(&opts.state_dir).is_some();
        write_status(
            &opts.state_dir,
            &serde_json::json!({
                "running": health.0 == 0 && !degraded,
                "degraded": degraded,
                "pid": std::process::id(),
                "collector_pid": collector.id(),
                "engine_pid": engine.id(),
                "engine_uid": engine_uid,
                "mode": "observe",
                "enforcement": "unavailable",
                "lost": health.0,
                "events_seen": health.1,
                "trusted": crate::trust::sidecar_untrusted(&opts.db).is_none(),
                "db": opts.db,
                "trust_dir": opts.trust_dir,
                "probe": probe,
                "note": "Observation only. Collector and engine are separate processes.",
            }),
        )?;
        serve_admin(&admin);
        thread::sleep(Duration::from_millis(50));
    }
}

fn engine_stop_path(db: &Path) -> PathBuf {
    db.parent().unwrap_or(Path::new(".")).join("engine.stop")
}

fn engine_should_stop(_state_dir: &Path, db: &Path) -> bool {
    // The state directory stays mode 0700, so the engine watches a stop file
    // in the database directory instead.
    engine_stop_path(db).exists()
}

fn wait_for_exit(child: &mut std::process::Child, limit: Duration) {
    let start = Instant::now();
    while start.elapsed() < limit {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(_) => return,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn bind_admin(state_dir: &Path) -> Result<std::os::unix::net::UnixListener> {
    let path = state_dir.join("admin.sock");
    let listener = crate::ipc::bind_unix(&path)?;
    fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    Ok(listener)
}

fn serve_admin(listener: &std::os::unix::net::UnixListener) {
    let Ok((mut stream, _)) = listener.accept() else {
        return;
    };
    let _ = stream.set_nonblocking(false);
    let Ok(uid) = crate::ipc::peer_uid(&stream) else {
        return;
    };
    if uid != 0 {
        return;
    }
    match crate::ipc::read_frame(&mut stream) {
        Ok(frame) if matches!(frame.body, crate::ipc::Body::Health { .. }) => {
            let _ = crate::ipc::write_frame(
                &mut stream,
                &crate::ipc::Frame {
                    v: crate::ipc::SCHEMA,
                    body: crate::ipc::Body::Health {
                        lost: 0,
                        healthy: true,
                    },
                },
            );
        }
        _ => {}
    }
}

fn collector_reported_health(state_dir: &Path) -> bool {
    let Ok(text) = fs::read_to_string(state_dir.join("collector.health.json")) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    value
        .get("healthy")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn read_collector_health(state_dir: &Path) -> (u64, u64) {
    let Ok(text) = fs::read_to_string(state_dir.join("collector.health.json")) else {
        return (0, 0);
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return (0, 0);
    };
    (
        value.get("lost").and_then(|v| v.as_u64()).unwrap_or(0),
        value
            .get("events_seen")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
    )
}

pub fn engine(
    policy: &Path,
    db: &Path,
    state_dir: &Path,
    catalog: Option<&Path>,
    trust_dir: &Path,
) -> Result<ExitCode> {
    let live = crate::trust::load_live_policy(policy, trust_dir, db)?;
    let mut bundle = live.bundle;
    bundle.mode = Mode::Observe;
    let mut table = ProcessTable::new(load_catalog(catalog)?);
    seed_table(&mut table);
    let redactor = Redactor::new();
    let mut queue = Queue::open(db, QueueConfig::default())
        .with_context(|| format!("opening {}", db.display()))?;
    bundle = crate::accept_or_keep(&mut queue, bundle)?;
    crate::trust::note_accepted(db, &bundle, live.verified)?;
    let engine = Engine::new(&bundle, TargetOs::Linux)?;
    queue.audit(
        "monitor.started",
        &serde_json::json!({
            "mode": "observe",
            "policy_id": engine.policy_id(),
            "policy_version": engine.version(),
        })
        .to_string(),
    )?;
    platform_linux::apply_engine_seccomp().map_err(|e| anyhow::anyhow!("{e}"))?;
    let socket = db.parent().unwrap_or(Path::new(".")).join("engine.sock");
    let listener = crate::ipc::bind_unix(&socket)?;
    fs::set_permissions(&socket, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    let mut recorded = 0u64;
    loop {
        if engine_should_stop(state_dir, db) {
            break;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false)?;
                let Ok(uid) = crate::ipc::peer_uid(&stream) else {
                    continue;
                };
                if uid != 0 {
                    continue;
                }
                while let Ok(frame) = crate::ipc::read_frame(&mut stream) {
                    match frame.body {
                        crate::ipc::Body::Event { event } => {
                            let mut event = *event;
                            finish_event(&mut event, &table, &engine, &redactor, &mut queue)?;
                            match (&event.kind, &event.object) {
                                (EventKind::ProcessExec, object) => {
                                    table.observe_exec(&event.actor, object);
                                }
                                (
                                    EventKind::ProcessExit,
                                    Object::Process {
                                        pid, start_time, ..
                                    },
                                ) => table.observe_exit(*pid, *start_time),
                                _ => {}
                            }
                            recorded = queue.stats().map(|stats| stats.events).unwrap_or(recorded);
                        }
                        crate::ipc::Body::Fork {
                            parent_pid,
                            parent_start,
                            child_pid,
                            child_start,
                        } => {
                            let parent = Actor {
                                pid: parent_pid,
                                start_time: parent_start,
                                ..Actor::default()
                            };
                            table.observe_fork(&parent, child_pid, child_start);
                        }
                        crate::ipc::Body::Health { lost, .. } if lost > 0 => {
                            queue.audit(
                                "events.lost",
                                &serde_json::json!({"lost_total": lost}).to_string(),
                            )?;
                        }
                        crate::ipc::Body::Health { .. } | crate::ipc::Body::Stop => {}
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => return Err(err.into()),
        }
    }
    queue.audit(
        "monitor.stopped",
        &serde_json::json!({"events_recorded": recorded}).to_string(),
    )?;
    Ok(ExitCode::SUCCESS)
}

pub fn collect(state_dir: &Path, db: &Path, ignore: &[u32]) -> Result<ExitCode> {
    let socket = db.parent().unwrap_or(Path::new(".")).join("engine.sock");
    let mut stream = loop {
        match std::os::unix::net::UnixStream::connect(&socket) {
            Ok(stream) => break stream,
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    };
    let mut collector = LinuxCollector::open(std::process::id())
        .map_err(|e| anyhow::anyhow!("cannot start monitoring: {e}"))?;
    let mut procs = HashMap::<u32, LiveProc>::new();
    seed_procs(&mut procs);
    let mut table = ProcessTable::new(load_catalog(None)?);
    let mut seen_lost = 0u64;
    let mut seen = 0u64;
    loop {
        if state_dir.join("monitor.stop").exists() || !state_dir.join("monitor.pid").exists() {
            let _ = crate::ipc::write_frame(
                &mut stream,
                &crate::ipc::Frame {
                    v: crate::ipc::SCHEMA,
                    body: crate::ipc::Body::Stop,
                },
            );
            break;
        }
        let batch = collector
            .poll_raw()
            .map_err(|e| anyhow::anyhow!("ring-buffer read failed: {e}"))?;
        for raw in batch {
            if ignore.contains(&raw.tgid) {
                continue;
            }
            emit_raw(&raw, &mut table, &mut procs, &mut collector, &mut stream)?;
            seen = seen.saturating_add(1);
        }
        let lost = collector.lost();
        let _ = fs::write(
            state_dir.join("collector.health.json"),
            serde_json::json!({"lost": lost, "events_seen": seen, "healthy": true}).to_string(),
        );
        if lost != seen_lost {
            seen_lost = lost;
            crate::ipc::write_frame(
                &mut stream,
                &crate::ipc::Frame {
                    v: crate::ipc::SCHEMA,
                    body: crate::ipc::Body::Health {
                        lost,
                        healthy: true,
                    },
                },
            )?;
        }
        thread::sleep(Duration::from_millis(15));
    }
    Ok(ExitCode::SUCCESS)
}

fn emit_raw(
    raw: &RawEvent,
    table: &mut ProcessTable,
    procs: &mut HashMap<u32, LiveProc>,
    collector: &mut LinuxCollector,
    stream: &mut std::os::unix::net::UnixStream,
) -> Result<()> {
    let mut sink = Vec::new();
    handle_raw(raw, table, procs, collector, &mut sink)?;
    if raw.kind == KIND_FORK {
        let parent = actor_for(raw.ppid, procs);
        crate::ipc::write_frame(
            stream,
            &crate::ipc::Frame {
                v: crate::ipc::SCHEMA,
                body: crate::ipc::Body::Fork {
                    parent_pid: raw.ppid,
                    parent_start: parent.start_time,
                    child_pid: raw.tgid,
                    child_start: start_time(raw.tgid, raw.ktime_ns),
                },
            },
        )?;
    }
    for event in sink {
        crate::ipc::write_frame(
            stream,
            &crate::ipc::Frame {
                v: crate::ipc::SCHEMA,
                body: crate::ipc::Body::Event {
                    event: Box::new(event),
                },
            },
        )?;
    }
    Ok(())
}

fn handle_raw(
    raw: &RawEvent,
    table: &mut ProcessTable,
    procs: &mut HashMap<u32, LiveProc>,
    collector: &mut LinuxCollector,
    out: &mut Vec<Event>,
) -> Result<bool> {
    match raw.kind {
        KIND_FORK => {
            let parent = actor_for(raw.ppid, procs);
            let start = start_time(raw.tgid, raw.ktime_ns);
            let exe = platform_linux::linux_exe(raw.tgid).unwrap_or_else(|| raw.comm.clone());
            procs.insert(
                raw.tgid,
                LiveProc {
                    start_time: start,
                    ppid: raw.ppid,
                    exe,
                },
            );
            let _ = collector.set_parent(raw.tgid, raw.ppid);
            table.observe_fork(&parent, raw.tgid, start);
            Ok(false)
        }
        KIND_EXEC => {
            let start = start_time(raw.tgid, raw.ktime_ns);
            let exe = platform_linux::linux_exe(raw.tgid)
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| {
                    if raw.path.is_empty() {
                        raw.comm.clone()
                    } else {
                        raw.path.clone()
                    }
                });
            let argv = {
                let live = platform_linux::linux_argv(raw.tgid);
                if live.is_empty() {
                    vec![raw.comm.clone()]
                } else {
                    live
                }
            };
            let ppid = if raw.ppid != 0 {
                raw.ppid
            } else {
                platform_linux::linux_ppid(raw.tgid).unwrap_or(0)
            };
            let parent = actor_for(ppid, procs);
            let event = Event {
                schema_version: events::SCHEMA_VERSION,
                id: uuid_now(),
                device_id: None,
                ts: jiff_now(),
                kind: EventKind::ProcessExec,
                actor: parent,
                object: Object::Process {
                    pid: raw.tgid,
                    start_time: start,
                    exe: exe.clone(),
                    argv,
                    exe_sha256: None,
                    signer: None,
                },
                attribution: None,
                source: Source::Ebpf,
                operation_result: None,
                collection_status: None,
            };
            procs.insert(
                raw.tgid,
                LiveProc {
                    start_time: start,
                    ppid,
                    exe,
                },
            );
            table.observe_exec(&event.actor, &event.object);
            out.push(event);
            Ok(true)
        }
        KIND_EXIT => {
            let live = procs.remove(&raw.tgid);
            let start = live.as_ref().map(|p| p.start_time).unwrap_or(raw.ktime_ns);
            let exe = live
                .as_ref()
                .map(|p| p.exe.clone())
                .unwrap_or_else(|| raw.comm.clone());
            let ppid = live.as_ref().map(|p| p.ppid).unwrap_or(raw.ppid);
            let event = base_event(
                EventKind::ProcessExit,
                Actor {
                    pid: raw.tgid,
                    ppid,
                    start_time: start,
                    exe: exe.clone(),
                    argv: vec![raw.comm.clone()],
                    exe_sha256: None,
                    signer: None,
                    user: Some(raw.uid.to_string()),
                },
                Object::Process {
                    pid: raw.tgid,
                    start_time: start,
                    exe,
                    argv: Vec::new(),
                    exe_sha256: None,
                    signer: None,
                },
            );
            table.observe_exit(raw.tgid, start);
            out.push(event);
            Ok(true)
        }
        KIND_FILE => {
            let kind = match raw.op {
                OP_READ => EventKind::FileRead,
                OP_WRITE => EventKind::FileWrite,
                OP_CREATE => EventKind::FileCreate,
                OP_DELETE => EventKind::FileDelete,
                OP_RENAME => EventKind::FileRename,
                _ => return Ok(false),
            };
            if raw.path.is_empty() {
                return Ok(false);
            }
            let path = resolve_path(raw.tgid, &raw.path);
            let watched = platform_linux::path_is_watched(&path)
                || platform_linux::path_is_watched(&raw.path)
                || (!raw.path2.is_empty()
                    && (platform_linux::path_is_watched(&raw.path2)
                        || platform_linux::path_is_watched(&resolve_path(raw.tgid, &raw.path2))));
            if !watched {
                return Ok(false);
            }
            let target = if raw.op == OP_RENAME && !raw.path2.is_empty() {
                Some(resolve_path(raw.tgid, &raw.path2))
            } else {
                None
            };
            let mut event = base_event(
                kind,
                actor_for(raw.tgid, procs),
                Object::File {
                    path,
                    target_path: target,
                },
            );
            event.actor.user = Some(raw.uid.to_string());
            out.push(event);
            Ok(true)
        }
        KIND_CONNECT => {
            let ip = match raw.family {
                2 => Some(std::net::IpAddr::from([
                    raw.addr[0],
                    raw.addr[1],
                    raw.addr[2],
                    raw.addr[3],
                ])),
                10 => Some(std::net::IpAddr::from(raw.addr)),
                _ => None,
            };
            let event = base_event(
                EventKind::NetConnect,
                actor_for(raw.tgid, procs),
                Object::Network {
                    ip,
                    port: raw.port,
                    hostname: None,
                    protocol: Protocol::Tcp,
                },
            );
            out.push(event);
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn finish_event(
    event: &mut Event,
    table: &ProcessTable,
    engine: &Engine,
    redactor: &Redactor,
    queue: &mut Queue,
) -> Result<()> {
    event.truncate();
    redactor.redact_event(event);
    let attribution = table.attribute_actor(&event.actor);
    event.attribution = Some(attribution.clone());
    let decision = engine.evaluate(event, &attribution);
    if decision.should_record() {
        queue.record(event, Some(&decision))?;
    }
    Ok(())
}

fn base_event(kind: EventKind, actor: Actor, object: Object) -> Event {
    Event {
        schema_version: events::SCHEMA_VERSION,
        id: uuid_now(),
        device_id: None,
        ts: jiff_now(),
        kind,
        actor,
        object,
        attribution: None,
        source: Source::Ebpf,
        operation_result: None,
        collection_status: None,
    }
}

fn actor_for(pid: u32, procs: &HashMap<u32, LiveProc>) -> Actor {
    if let Some(p) = procs.get(&pid) {
        return Actor {
            pid,
            ppid: p.ppid,
            start_time: p.start_time,
            exe: p.exe.clone(),
            argv: platform_linux::linux_argv(pid),
            exe_sha256: None,
            signer: None,
            user: None,
        };
    }
    Actor {
        pid,
        ppid: platform_linux::linux_ppid(pid).unwrap_or(0),
        start_time: platform_linux::linux_start_time_ns(pid).unwrap_or(0),
        exe: platform_linux::linux_exe(pid).unwrap_or_default(),
        argv: platform_linux::linux_argv(pid),
        exe_sha256: None,
        signer: None,
        user: None,
    }
}

fn start_time(pid: u32, fallback: u64) -> u64 {
    platform_linux::linux_start_time_ns(pid).unwrap_or(fallback)
}

fn resolve_path(pid: u32, path: &str) -> String {
    if path.starts_with('/') {
        return path.to_string();
    }
    match platform_linux::linux_cwd(pid) {
        Some(cwd) => Path::new(&cwd).join(path).to_string_lossy().into_owned(),
        None => path.to_string(),
    }
}

fn seed_table(table: &mut ProcessTable) {
    let mut snap = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(start) = platform_linux::linux_start_time_ns(pid) else {
            continue;
        };
        snap.push(attribution::ProcInfo {
            pid,
            ppid: platform_linux::linux_ppid(pid).unwrap_or(0),
            start_time: start,
            exe: platform_linux::linux_exe(pid).unwrap_or_default(),
            argv: platform_linux::linux_argv(pid),
            sha256: None,
            signer: None,
        });
    }
    table.seed(snap);
}

fn seed_procs(procs: &mut HashMap<u32, LiveProc>) {
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(start) = platform_linux::linux_start_time_ns(pid) else {
            continue;
        };
        procs.insert(
            pid,
            LiveProc {
                start_time: start,
                ppid: platform_linux::linux_ppid(pid).unwrap_or(0),
                exe: platform_linux::linux_exe(pid).unwrap_or_default(),
            },
        );
    }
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

fn required_source_down(value: &serde_json::Value) -> bool {
    let Some(attaches) = value.get("attaches").and_then(|v| v.as_array()) else {
        return false;
    };
    attaches.iter().any(|item| {
        let tracepoint = item
            .get("tracepoint")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let attached = item
            .get("attached")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        !attached
            && (tracepoint.ends_with("sched_process_fork")
                || tracepoint.ends_with("sched_process_exec")
                || tracepoint.ends_with("sched_process_exit"))
    })
}

fn is_root() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("Uid:"))
                .and_then(|line| line.split_whitespace().nth(1).map(|uid| uid == "0"))
        })
        .unwrap_or(false)
}

fn pid_alive(pid: &str) -> bool {
    let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    // A zombie still has a /proc entry, but it is not a running collector.
    !status
        .lines()
        .any(|line| line.starts_with("State:") && line.contains('Z'))
}

fn uuid_now() -> uuid::Uuid {
    uuid::Uuid::now_v7()
}

fn jiff_now() -> jiff::Timestamp {
    jiff::Timestamp::now()
}
