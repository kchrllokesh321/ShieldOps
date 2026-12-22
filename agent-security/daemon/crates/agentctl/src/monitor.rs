//! Linux live observation. Forces the policy engine into observation mode and never
//! installs a blocking hook. Events are redacted before they are evaluated or stored.

use crate::{load_catalog, load_policy};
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
    pub duration: Option<Duration>,
    pub foreground: bool,
}

#[derive(Default)]
struct Counters {
    seen: u64,
    recorded: u64,
    forks: u64,
    lost_audited: u64,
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
    if claimed_running && required_source_down(&value) {
        value["running"] = serde_json::json!(false);
        value["error"] =
            serde_json::json!("a required tracepoint is not attached; monitoring is not healthy");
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

    if is_root() {
        crate::integrity::prepare_install_dir(&opts.state_dir)?;
        if let Some(parent) = opts.db.parent()
            && (opts.db == crate::integrity::default_db() || parent == opts.state_dir)
        {
            crate::integrity::prepare_install_dir(parent)?;
        }
    }
    crate::integrity::refuse_untrusted_paths(&opts.state_dir, &opts.db, &opts.policy)?;
    fs::write(
        opts.state_dir.join("monitor.pid"),
        format!("{}\n", std::process::id()),
    )?;

    let mut bundle = load_policy(&opts.policy)?;
    // Phase 2 is observation only, even if the bundle asks to enforce.
    bundle.mode = Mode::Observe;
    let mut table = ProcessTable::new(load_catalog(opts.catalog.as_deref())?);
    seed_table(&mut table);
    let redactor = Redactor::new();
    let mut queue = Queue::open(&opts.db, QueueConfig::default())
        .with_context(|| format!("opening {}", opts.db.display()))?;
    bundle = crate::accept_or_keep(&mut queue, bundle)?;
    let engine = Engine::new(&bundle, TargetOs::Linux)?;

    let mut collector = match LinuxCollector::open(std::process::id()) {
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

    let caps = collector.capabilities();
    queue.audit(
        "monitor.started",
        &serde_json::json!({
            "mode": "observe",
            "policy_id": engine.policy_id(),
            "policy_version": engine.version(),
            "capabilities": caps,
            "attaches": collector.attaches,
        })
        .to_string(),
    )?;

    let mut procs = HashMap::<u32, LiveProc>::new();
    seed_procs(&mut procs);
    let mut counters = Counters::default();
    let started = Instant::now();
    let mut last_lost = 0u64;
    let process_cpu_start = process_cpu_ms();
    let mut stop_deadline: Option<Instant> = None;

    loop {
        if stop_deadline.is_none() && opts.state_dir.join("monitor.stop").exists() {
            // Keep reading until the ring is empty or the flush deadline passes.
            // Status, loss accounting and this deadline are checked between batches.
            stop_deadline = Some(Instant::now() + Duration::from_secs(20));
        }
        if stop_deadline.is_none()
            && let Some(limit) = opts.duration
            && started.elapsed() >= limit
        {
            break;
        }
        let batch = match collector.poll_raw() {
            Ok(batch) => batch,
            Err(e) => {
                let msg = format!("ring-buffer read failed: {e}");
                write_failed_status(&opts.state_dir, &msg)?;
                bail!("{msg}");
            }
        };
        let batch_empty = batch.is_empty();
        for raw in batch {
            counters.seen += 1;
            if raw.kind == KIND_FORK {
                counters.forks += 1;
            }
            match handle_raw(
                &raw,
                &mut table,
                &mut procs,
                &engine,
                &redactor,
                &mut queue,
                &mut collector,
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
                    "reason": "ring buffer reserve failed; the traced process was not blocked",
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
        let elapsed = started.elapsed();
        write_status(
            &opts.state_dir,
            &serde_json::json!({
                "running": true,
                "pid": std::process::id(),
                "mode": "observe",
                "enforcement": "unavailable",
                "policy_id": engine.policy_id(),
                "policy_version": engine.version(),
                "events_seen": counters.seen,
                "events_recorded": counters.recorded,
                "forks": counters.forks,
                "lost": lost,
                "elapsed_ms": elapsed.as_millis(),
                "process_cpu_ms": process_cpu_ms().saturating_sub(process_cpu_start),
                "capabilities": caps,
                "attaches": collector.attaches,
                "note": "Observation only. Not every file or network operation is collected.",
            }),
        )?;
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
            "elapsed_ms": started.elapsed().as_millis(),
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
            "elapsed_ms": started.elapsed().as_millis(),
            "process_cpu_ms": process_cpu_ms().saturating_sub(process_cpu_start),
        }),
    )?;
    let _ = fs::remove_file(opts.state_dir.join("monitor.pid"));
    let _ = process_cpu_start;
    Ok(ExitCode::SUCCESS)
}

fn handle_raw(
    raw: &RawEvent,
    table: &mut ProcessTable,
    procs: &mut HashMap<u32, LiveProc>,
    engine: &Engine,
    redactor: &Redactor,
    queue: &mut Queue,
    collector: &mut LinuxCollector,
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
            let mut event = Event {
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
            let before = queue.stats().map(|s| s.events).unwrap_or(0);
            finish_event(&mut event, table, engine, redactor, queue)?;
            table.observe_exec(&event.actor, &event.object);
            Ok(recorded_after(queue, before))
        }
        KIND_EXIT => {
            let live = procs.remove(&raw.tgid);
            let start = live.as_ref().map(|p| p.start_time).unwrap_or(raw.ktime_ns);
            let exe = live
                .as_ref()
                .map(|p| p.exe.clone())
                .unwrap_or_else(|| raw.comm.clone());
            let ppid = live.as_ref().map(|p| p.ppid).unwrap_or(raw.ppid);
            let mut event = base_event(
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
            let before = queue.stats().map(|s| s.events).unwrap_or(0);
            finish_event(&mut event, table, engine, redactor, queue)?;
            table.observe_exit(raw.tgid, start);
            Ok(recorded_after(queue, before))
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
            let before = queue.stats().map(|s| s.events).unwrap_or(0);
            finish_event(&mut event, table, engine, redactor, queue)?;
            Ok(recorded_after(queue, before))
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
            let mut event = base_event(
                EventKind::NetConnect,
                actor_for(raw.tgid, procs),
                Object::Network {
                    ip,
                    port: raw.port,
                    hostname: None,
                    protocol: Protocol::Tcp,
                },
            );
            let before = queue.stats().map(|s| s.events).unwrap_or(0);
            finish_event(&mut event, table, engine, redactor, queue)?;
            Ok(recorded_after(queue, before))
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

fn recorded_after(queue: &Queue, before: u64) -> bool {
    queue.stats().map(|s| s.events > before).unwrap_or(false)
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

fn process_cpu_ms() -> u64 {
    let Ok(stat) = fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let Some(rest) = stat.rsplit_once(')').map(|(_, r)| r) else {
        return 0;
    };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // utime and stime are fields 14 and 15 of stat, index 11 and 12 after the state field.
    let utime: u64 = fields.get(11).and_then(|s| s.parse().ok()).unwrap_or(0);
    let stime: u64 = fields.get(12).and_then(|s| s.parse().ok()).unwrap_or(0);
    (utime + stime).saturating_mul(10)
}

fn uuid_now() -> uuid::Uuid {
    uuid::Uuid::now_v7()
}

fn jiff_now() -> jiff::Timestamp {
    jiff::Timestamp::now()
}
