//! Windows live observation. Forces the policy engine into observation mode and
//! never installs a blocking hook. Events are redacted before they are evaluated
//! or stored.

use crate::load_catalog;
use crate::pipeline::{PipelineStats, diagnostics_json, evaluate_and_record};
use anyhow::{Context, Result, bail};
use attribution::{ProcInfo, ProcessTable};
use events::{EventKind, Object};
use platform_windows::{
    Observation, ProcessIndex, WindowsCollector, capabilities as win_caps, enrich_start,
    normalize_observation, pid_alive, probe, seed_processes,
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
    pub trust_dir: PathBuf,
    pub duration: Option<Duration>,
    pub foreground: bool,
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
    let roles = status_role_pids(state_dir);
    fs::write(state_dir.join("monitor.stop"), b"stop\n")?;
    for _ in 0..300 {
        if !pid_is_alive(&pid) {
            stop_role_processes(&roles);
            let _ = fs::remove_file(&pid_path);
            println!("monitor stopped");
            return Ok(ExitCode::SUCCESS);
        }
        thread::sleep(Duration::from_millis(100));
    }
    // Fallback only for ShieldOps processes named by this monitor. This is not policy enforcement.
    if let Ok(raw) = pid.parse::<u32>() {
        taskkill_monitor(raw);
    }
    stop_role_processes(&roles);
    for _ in 0..20 {
        if !pid_is_alive(&pid) && roles_stopped(&roles) {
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
        && let Some(engine_pid) = value.get("engine_pid").and_then(|v| v.as_u64())
        && !pid_alive(engine_pid as u32)
    {
        value["running"] = serde_json::json!(false);
        value["error"] =
            serde_json::json!("engine process is not running; monitoring is not healthy");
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
    for _ in 0..150 {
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
    if !platform_windows::probe().elevated {
        bail!(
            "monitor start needs an elevated administrator token so the collector and engine can be separated"
        );
    }
    crate::integrity::prepare_install_dir(&opts.state_dir)?;
    if let Some(parent) = opts.db.parent() {
        fs::create_dir_all(parent)?;
        crate::integrity::prepare_install_dir(parent)?;
    }
    platform_windows::protect_admin_path(&opts.policy).map_err(|e| anyhow::anyhow!("{e}"))?;
    if opts.db.exists() {
        platform_windows::protect_admin_path(&opts.db).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    crate::privilege::ensure_engine_account(&opts.state_dir)?;
    platform_windows::protect_admin_path(&opts.trust_dir).map_err(|e| anyhow::anyhow!("{e}"))?;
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
    prepare_engine_log(&opts.db)?;
    let result = spawn_roles(&opts, &probe);
    if result.is_err() {
        let _ = fs::remove_file(opts.state_dir.join("monitor.pid"));
    }
    result
}

fn spawn_roles(opts: &MonitorOpts, probe: &platform_windows::Probe) -> Result<ExitCode> {
    let engine_exe = crate::privilege::engine_executable(&opts.state_dir)?;
    let mut args = vec![
        "monitor".into(),
        "engine".into(),
        "--policy".into(),
        opts.policy.display().to_string(),
        "--db".into(),
        opts.db.display().to_string(),
        "--state-dir".into(),
        opts.state_dir.display().to_string(),
        "--trust-dir".into(),
        opts.trust_dir.display().to_string(),
    ];
    if let Some(catalog) = &opts.catalog {
        args.push("--catalog".into());
        args.push(catalog.display().to_string());
    }
    let mut engine = platform_windows::spawn_engine(&engine_exe, &args, &opts.state_dir)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let startup = Instant::now();
    while startup.elapsed() < Duration::from_millis(300) {
        if let Some(code) = engine.try_wait().map_err(|e| anyhow::anyhow!("{e}"))? {
            let msg = engine_exit_message(&opts.db, code, "before the collector channel was ready");
            write_failed_status(&opts.state_dir, &msg)?;
            bail!("{msg}");
        }
        thread::sleep(Duration::from_millis(50));
    }

    let exe = std::env::current_exe()?;
    let mut collector = std::process::Command::new(&exe)
        .arg("monitor")
        .arg("collect")
        .arg("--state-dir")
        .arg(&opts.state_dir)
        .arg("--db")
        .arg(&opts.db)
        .arg("--ignore-pid")
        .arg(std::process::id().to_string())
        .arg("--ignore-pid")
        .arg(engine.id().to_string())
        .spawn()
        .context("starting collector")?;
    let collector_pid = collector_pid_path(&opts.db);
    fs::write(&collector_pid, format!("{}\n", collector.id()))?;
    platform_windows::grant_engine_read(&collector_pid).map_err(|e| anyhow::anyhow!("{e}"))?;
    let started = Instant::now();
    let mut healthy_since = None;
    let admin_state = opts.state_dir.clone();
    thread::spawn(move || serve_admin(&admin_state));
    loop {
        grant_queue_files(&opts.db);
        let health = read_collector_health(&opts.state_dir);
        crate::health::note_health(
            &opts.state_dir,
            health.healthy && health.lost == 0,
            &mut healthy_since,
        );
        let degraded = crate::health::gap_reason(&opts.state_dir).is_some();
        write_status(
            &opts.state_dir,
            &serde_json::json!({
                "running": health.healthy && health.lost == 0 && !degraded,
                "degraded": degraded,
                "pid": std::process::id(),
                "collector_pid": collector.id(),
                "engine_pid": engine.id(),
                "engine_account": "ShieldOpsEngine",
                "mode": "observe",
                "enforcement": "unavailable",
                "lost": health.lost,
                "events_seen": health.seen,
                "trusted": crate::trust::sidecar_untrusted(&opts.db).is_none(),
                "db": opts.db,
                "trust_dir": opts.trust_dir,
                "probe": probe,
                "sources": {"healthy": health.healthy},
                "note": "Observation only. Collector and engine are separate processes.",
            }),
        )?;
        if opts.state_dir.join("monitor.stop").exists()
            || opts
                .duration
                .is_some_and(|limit| started.elapsed() >= limit)
        {
            let _ = fs::write(opts.state_dir.join("monitor.stop"), b"stop\n");
            let stop = engine_stop_path(&opts.db);
            let _ = fs::write(&stop, b"stop\n");
            let _ = platform_windows::grant_engine_read(&stop);
            wait_child(&mut collector);
            wait_engine(&mut engine);
            write_status(
                &opts.state_dir,
                &serde_json::json!({
                    "running": false,
                    "lost": health.lost,
                    "events_seen": health.seen,
                    "elapsed_ms": started.elapsed().as_millis(),
                }),
            )?;
            let _ = fs::remove_file(opts.state_dir.join("monitor.pid"));
            return Ok(ExitCode::SUCCESS);
        }
        if engine
            .try_wait()
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .is_some()
        {
            let _ = collector.kill();
            let _ = collector.wait();
            let code = engine.try_wait().ok().flatten().unwrap_or(1);
            let msg = engine_exit_message(&opts.db, code, "monitoring is not healthy");
            let _ = crate::health::record_gap(&opts.state_dir, "engine crash");
            write_failed_status(&opts.state_dir, &msg)?;
            bail!("{msg}");
        }
        if let Some(status) = collector.try_wait()? {
            let _ = engine.kill();
            let msg = format!("collector exited ({status}); monitoring is not healthy");
            let _ = crate::health::record_gap(&opts.state_dir, "collector crash");
            write_failed_status(&opts.state_dir, &msg)?;
            bail!("{msg}");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

pub fn engine(
    policy: &Path,
    db: &Path,
    state_dir: &Path,
    catalog: Option<&Path>,
    trust_dir: &Path,
) -> Result<ExitCode> {
    let result = engine_run(policy, db, state_dir, catalog, trust_dir);
    if let Err(err) = &result {
        let _ = fs::write(engine_log_path(db), format!("{err:#}\n"));
    }
    result
}

fn engine_run(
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
    let redactor = Redactor::new();
    let mut queue = Queue::open(db, QueueConfig::default())
        .with_context(|| format!("opening {}", db.display()))?;
    bundle = crate::accept_or_keep(&mut queue, bundle)?;
    crate::trust::note_accepted(db, &bundle, live.verified)?;
    let engine = Engine::new(&bundle, TargetOs::Windows)?;
    queue.audit(
        "monitor.started",
        &serde_json::json!({
            "mode": "observe",
            "policy_id": engine.policy_id(),
            "policy_version": engine.version(),
        })
        .to_string(),
    )?;
    let name = platform_windows::pipe_name(state_dir, "engine");
    let mut recorded = 0u64;
    while !engine_stop_path(db).exists() {
        let stop_db = db.to_path_buf();
        let mut pipe = match platform_windows::create_server_until(&name, true, || {
            engine_stop_path(&stop_db).exists()
        }) {
            Ok(pipe) => pipe,
            Err(_) => {
                if engine_stop_path(db).exists() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let Ok(pid) = pipe.client_pid() else {
            continue;
        };
        if !collector_client_ok(db, pid) {
            continue;
        }
        while let Ok(frame) = crate::ipc::read_frame(&mut pipe) {
            match frame.body {
                crate::ipc::Body::Event { event } => {
                    let mut event = *event;
                    evaluate_and_record(&mut event, &table, &engine, &redactor, &mut queue)?;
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
                crate::ipc::Body::Health { lost, .. } if lost > 0 => {
                    queue.audit(
                        "events.lost",
                        &serde_json::json!({"lost_total": lost}).to_string(),
                    )?;
                }
                crate::ipc::Body::Fork { .. }
                | crate::ipc::Body::Health { .. }
                | crate::ipc::Body::Stop => {}
            }
        }
    }
    queue.audit(
        "monitor.stopped",
        &serde_json::json!({"events_recorded": recorded}).to_string(),
    )?;
    Ok(ExitCode::SUCCESS)
}

pub fn collect(state_dir: &Path, _db: &Path, ignore: &[u32]) -> Result<ExitCode> {
    let name = platform_windows::pipe_name(state_dir, "engine");
    let mut pipe = loop {
        match platform_windows::connect_client(&name) {
            Ok(pipe) => break pipe,
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    };
    let mut collector = WindowsCollector::open(std::process::id())
        .map_err(|e| anyhow::anyhow!("cannot start monitoring: {e}"))?;
    let mut procs = ProcessIndex::default();
    procs.seed(seed_processes());
    let mut seen = 0u64;
    let mut seen_lost = 0u64;
    let mut pipeline = PipelineStats::default();
    loop {
        if state_dir.join("monitor.stop").exists() || !state_dir.join("monitor.pid").exists() {
            let _ = crate::ipc::write_frame(
                &mut pipe,
                &crate::ipc::Frame {
                    v: crate::ipc::SCHEMA,
                    body: crate::ipc::Body::Stop,
                },
            );
            break;
        }
        let batch = collector
            .poll()
            .map_err(|e| anyhow::anyhow!("ETW read failed: {e}"))?;
        for mut obs in batch {
            if let Observation::ProcessStart {
                pid,
                exe,
                sha256,
                argv,
                ..
            } = &mut obs
            {
                if ignore.contains(pid) {
                    continue;
                }
                let (path, hash) = enrich_start(*pid, exe);
                if !path.is_empty() {
                    *exe = path;
                }
                *sha256 = hash;
                if argv.is_empty() {
                    argv.push(exe.clone());
                }
            }
            if observation_pid(&obs).is_some_and(|pid| ignore.contains(&pid)) {
                continue;
            }
            seen = seen.saturating_add(1);
            pipeline.note_observation(&obs);
            match normalize_observation(obs, &mut procs) {
                Ok(event) => {
                    pipeline.normalized += 1;
                    crate::ipc::write_frame(
                        &mut pipe,
                        &crate::ipc::Frame {
                            v: crate::ipc::SCHEMA,
                            body: crate::ipc::Body::Event {
                                event: Box::new(event),
                            },
                        },
                    )?;
                }
                Err(reason) => pipeline.note_reject(reason),
            }
        }
        let lost = collector.lost();
        let health = collector.health();
        let _ = fs::write(
            state_dir.join("collector.health.json"),
            serde_json::json!({
                "lost": lost,
                "events_seen": seen,
                "healthy": health.healthy(),
                "diagnostics": diagnostics_json(&pipeline, &collector.stats(), lost),
            })
            .to_string(),
        );
        if lost != seen_lost {
            seen_lost = lost;
            crate::ipc::write_frame(
                &mut pipe,
                &crate::ipc::Frame {
                    v: crate::ipc::SCHEMA,
                    body: crate::ipc::Body::Health {
                        lost,
                        healthy: health.healthy(),
                    },
                },
            )?;
        }
        thread::sleep(Duration::from_millis(15));
    }
    Ok(ExitCode::SUCCESS)
}

fn observation_pid(obs: &Observation) -> Option<u32> {
    match obs {
        Observation::ProcessStart { pid, .. }
        | Observation::ProcessStop { pid, .. }
        | Observation::File { pid, .. }
        | Observation::Connect { pid, .. } => Some(*pid),
    }
}

fn collector_client_ok(db: &Path, pid: u32) -> bool {
    let Some(expected) = wait_collector_pid(db) else {
        return false;
    };
    if pid != expected {
        return false;
    }
    // The engine account often cannot open an elevated collector. A failed
    // lookup is not a rejection. A successful lookup that shows a different
    // image, or a token that is not an administrator, is rejected.
    if let Some(image) = platform_windows::process_image(pid)
        && !image
            .rsplit(['/', '\\'])
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case("shieldops-agent.exe"))
    {
        return false;
    }
    !matches!(platform_windows::process_is_administrator(pid), Ok(false))
}

fn wait_collector_pid(db: &Path) -> Option<u32> {
    let path = collector_pid_path(db);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if engine_stop_path(db).exists() {
            return None;
        }
        if let Ok(text) = fs::read_to_string(&path)
            && let Ok(pid) = text.trim().parse::<u32>()
        {
            return Some(pid);
        }
        thread::sleep(Duration::from_millis(50));
    }
    None
}

fn serve_admin(state_dir: &Path) {
    let name = platform_windows::pipe_name(state_dir, "admin");
    while !state_dir.join("monitor.stop").exists() {
        let Ok(mut pipe) = platform_windows::create_server(&name, false) else {
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        let Ok(pid) = pipe.client_pid() else {
            continue;
        };
        if !platform_windows::process_is_administrator(pid).unwrap_or(false) {
            continue;
        }
        if let Ok(frame) = crate::ipc::read_frame(&mut pipe)
            && matches!(frame.body, crate::ipc::Body::Health { .. })
        {
            let _ = crate::ipc::write_frame(
                &mut pipe,
                &crate::ipc::Frame {
                    v: crate::ipc::SCHEMA,
                    body: crate::ipc::Body::Health {
                        lost: 0,
                        healthy: true,
                    },
                },
            );
        }
    }
}

struct CollectorHealth {
    lost: u64,
    seen: u64,
    healthy: bool,
}

fn read_collector_health(state_dir: &Path) -> CollectorHealth {
    let Ok(text) = fs::read_to_string(state_dir.join("collector.health.json")) else {
        return CollectorHealth {
            lost: 0,
            seen: 0,
            healthy: false,
        };
    };
    let value = serde_json::from_str::<serde_json::Value>(&text).unwrap_or(serde_json::json!({}));
    CollectorHealth {
        lost: value.get("lost").and_then(|v| v.as_u64()).unwrap_or(0),
        seen: value
            .get("events_seen")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        healthy: value
            .get("healthy")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
    }
}

fn engine_stop_path(db: &Path) -> PathBuf {
    db.parent().unwrap_or(Path::new(".")).join("engine.stop")
}

fn collector_pid_path(db: &Path) -> PathBuf {
    db.parent().unwrap_or(Path::new(".")).join("collector.pid")
}

fn engine_log_path(db: &Path) -> PathBuf {
    db.parent().unwrap_or(Path::new(".")).join("engine.log")
}

fn prepare_engine_log(db: &Path) -> Result<()> {
    let path = engine_log_path(db);
    let _ = fs::remove_file(&path);
    fs::write(&path, b"")?;
    platform_windows::grant_engine_modify(&path).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}

fn engine_exit_message(db: &Path, code: u32, when: &str) -> String {
    let mut msg = format!("engine exited ({code}) {when}");
    if let Ok(detail) = fs::read_to_string(engine_log_path(db)) {
        let detail = detail.trim();
        if !detail.is_empty() {
            msg.push_str(": ");
            msg.push_str(detail);
        }
    }
    msg
}

fn grant_queue_files(db: &Path) {
    for path in [db.to_path_buf(), sidecar(db, "-wal"), sidecar(db, "-shm")] {
        if path.exists() {
            let _ = platform_windows::grant_engine_modify(&path);
        }
    }
}

fn sidecar(db: &Path, suffix: &str) -> PathBuf {
    let mut path = db.as_os_str().to_os_string();
    path.push(suffix);
    path.into()
}

fn wait_engine(engine: &mut platform_windows::EngineChild) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        if engine.try_wait().ok().flatten().is_some() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = engine.kill();
    let _ = engine.wait();
}

fn wait_child(child: &mut std::process::Child) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        if child.try_wait().ok().flatten().is_some() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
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

struct RolePids {
    collector: Option<u32>,
    engine: Option<u32>,
}

fn status_role_pids(state_dir: &Path) -> RolePids {
    let Ok(text) = fs::read_to_string(state_dir.join("monitor.status.json")) else {
        return RolePids {
            collector: None,
            engine: None,
        };
    };
    let value = serde_json::from_str::<serde_json::Value>(&text).unwrap_or(serde_json::json!({}));
    RolePids {
        collector: value
            .get("collector_pid")
            .and_then(|pid| pid.as_u64())
            .map(|pid| pid as u32),
        engine: value
            .get("engine_pid")
            .and_then(|pid| pid.as_u64())
            .map(|pid| pid as u32),
    }
}

fn roles_stopped(roles: &RolePids) -> bool {
    roles.collector.is_none_or(|pid| !pid_alive(pid))
        && roles.engine.is_none_or(|pid| !pid_alive(pid))
}

fn stop_role_processes(roles: &RolePids) {
    for pid in [roles.collector, roles.engine].into_iter().flatten() {
        if pid_alive(pid) && crate::integrity::process_is_monitor(&pid.to_string()) {
            taskkill_monitor(pid);
        }
    }
}

fn taskkill_monitor(pid: u32) {
    let _ = std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/F"])
        .status();
}
