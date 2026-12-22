//! `shieldops-agent` — local tool for the ShieldOps AI Agent Security module.
//!
//! Phase 1 works fully offline on recorded events: validate policies, evaluate them against
//! event logs, test redaction, and inspect / verify a local queue database. It never executes
//! commands found in events or policies.

use anyhow::{Context, Result, bail};
use attribution::{Catalog, ProcessTable};
use clap::{Args, Parser, Subcommand, ValueEnum};
use events::{Event, EventKind, Object};
use platform::{Flow, PlatformAdapter, ReplayAdapter};
use policy::{Decision, Engine, Mode, Outcome, PolicyBundle, TargetOs};
use queue::{Queue, QueueConfig};
use redact::Redactor;
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "windows"))]
mod integrity;
#[cfg(any(target_os = "linux", target_os = "windows"))]
mod ipc;
#[cfg(target_os = "linux")]
mod monitor;
#[cfg(target_os = "windows")]
mod monitor_windows;
#[cfg(any(test, target_os = "windows"))]
mod pipeline;
#[cfg(any(target_os = "linux", target_os = "windows"))]
mod privilege;

const BUILTIN_CATALOG: &str = include_str!("../../../../policies/agent-catalog.yaml");

#[derive(Parser)]
#[command(
    name = "shieldops-agent",
    version,
    about = "ShieldOps AI Agent Security — local policy and event tool"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate and evaluate policy bundles.
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Validate an agent catalog.
    #[command(subcommand)]
    Catalog(CatalogCmd),
    /// Redact secrets from stdin, line by line (to test redaction rules).
    Redact,
    /// Inspect a local queue database.
    #[command(subcommand)]
    Queue(QueueCmd),
    /// Start, stop and inspect live monitoring (observation only).
    #[command(subcommand)]
    Monitor(MonitorCmd),
}

#[derive(Subcommand)]
enum MonitorCmd {
    /// Report whether this host can load the eBPF collector.
    Capabilities,
    /// Start observation. Detaches unless --foreground is set.
    Start {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        catalog: Option<PathBuf>,
        /// Stop automatically after this many seconds. Useful for tests.
        #[arg(long)]
        duration_secs: Option<u64>,
        #[arg(long)]
        foreground: bool,
    },
    /// Ask a running monitor to stop.
    Stop {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Print the monitor status file.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Print recent redacted events from the queue.
    Tail {
        #[arg(long)]
        db: PathBuf,
        #[arg(long, default_value_t = 20)]
        limit: u64,
    },
    /// Collector role. Started by `monitor start`.
    #[command(hide = true)]
    Collect {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        ignore_pid: Vec<u32>,
    },
    /// Policy and audit role. Started by `monitor start` without collector privilege.
    #[command(hide = true)]
    Engine {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        catalog: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Check a policy bundle and print a summary.
    Validate {
        file: PathBuf,
        #[arg(long, value_parser = parse_os)]
        target_os: Option<TargetOs>,
    },
    /// Evaluate a policy against newline-delimited JSON events, offline.
    Evaluate(EvaluateArgs),
}

#[derive(Args)]
struct EvaluateArgs {
    #[arg(long)]
    policy: PathBuf,
    /// Events file (JSON Lines), or `-` for stdin.
    #[arg(long)]
    events: PathBuf,
    /// Agent catalog. Defaults to the catalog built into this binary.
    #[arg(long)]
    catalog: Option<PathBuf>,
    /// Override the bundle's mode, e.g. to dry-run an enforcing policy.
    #[arg(long, value_enum)]
    mode: Option<ModeArg>,
    #[arg(long, value_parser = parse_os)]
    target_os: Option<TargetOs>,
    /// Also record events and decisions into this queue database.
    #[arg(long)]
    db: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Format::Table)]
    format: Format,
    /// Show every event, including unrecorded non-agent activity.
    #[arg(long)]
    all: bool,
    /// Exit with status 3 if any decision has one of these outcomes (for CI policy tests).
    #[arg(long, value_enum, value_delimiter = ',')]
    fail_on: Vec<OutcomeArg>,
}

#[derive(Subcommand)]
enum CatalogCmd {
    Check { file: Option<PathBuf> },
}

#[derive(Subcommand)]
enum QueueCmd {
    Stats {
        #[arg(long)]
        db: PathBuf,
    },
    Verify {
        #[arg(long)]
        db: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    Observe,
    Enforce,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Format {
    Table,
    Json,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum OutcomeArg {
    Denied,
    WouldDeny,
    Alerted,
    Audited,
}

impl OutcomeArg {
    fn matches(self, o: Outcome) -> bool {
        matches!(
            (self, o),
            (OutcomeArg::Denied, Outcome::Denied)
                | (OutcomeArg::WouldDeny, Outcome::WouldDeny)
                | (OutcomeArg::Alerted, Outcome::Alerted)
                | (OutcomeArg::Audited, Outcome::Audited)
        )
    }
}

fn parse_os(s: &str) -> std::result::Result<TargetOs, String> {
    TargetOs::parse(s).ok_or_else(|| format!("unknown OS {s:?}; use linux, macos or windows"))
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Policy(PolicyCmd::Validate { file, target_os }) => validate(&file, target_os),
        Command::Policy(PolicyCmd::Evaluate(args)) => evaluate(args),
        Command::Catalog(CatalogCmd::Check { file }) => {
            let c = load_catalog(file.as_deref())?;
            println!("catalog OK: {} agents", c.agents.len());
            for a in &c.agents {
                println!("  {:<14} {}", a.id, a.name);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Redact => {
            let r = Redactor::new();
            let stdout = io::stdout();
            let mut out = stdout.lock();
            for line in io::stdin().lock().lines() {
                writeln!(out, "{}", r.redact_str(&line?))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Queue(QueueCmd::Stats { db }) => {
            let q = open_existing(&db)?;
            println!("{}", serde_json::to_string_pretty(&q.stats()?)?);
            Ok(ExitCode::SUCCESS)
        }
        Command::Monitor(cmd) => monitor_cmd(cmd),
        Command::Queue(QueueCmd::Verify { db }) => {
            let q = open_existing(&db)?;
            let report = q.verify_chain()?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(4)
            })
        }
    }
}

fn monitor_cmd(cmd: MonitorCmd) -> Result<ExitCode> {
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = cmd;
        bail!(
            "live monitoring is implemented on Linux and Windows; this operating system is not supported"
        );
    }
    #[cfg(target_os = "linux")]
    {
        match cmd {
            MonitorCmd::Capabilities => monitor::capabilities(),
            MonitorCmd::Start {
                policy,
                db,
                state_dir,
                catalog,
                duration_secs,
                foreground,
            } => monitor::start(monitor::MonitorOpts {
                policy,
                db: db.unwrap_or_else(integrity::default_db),
                state_dir: state_dir.unwrap_or_else(integrity::default_state_dir),
                catalog,
                duration: duration_secs.map(Duration::from_secs),
                foreground,
            }),
            MonitorCmd::Stop { state_dir } => {
                monitor::stop(&state_dir.unwrap_or_else(integrity::default_state_dir))
            }
            MonitorCmd::Status { state_dir } => {
                monitor::status(&state_dir.unwrap_or_else(integrity::default_state_dir))
            }
            MonitorCmd::Tail { db, limit } => monitor::tail(&db, limit),
            MonitorCmd::Collect {
                state_dir,
                db,
                ignore_pid,
            } => monitor::collect(&state_dir, &db, &ignore_pid),
            MonitorCmd::Engine {
                policy,
                db,
                state_dir,
                catalog,
            } => monitor::engine(&policy, &db, &state_dir, catalog.as_deref()),
        }
    }
    #[cfg(target_os = "windows")]
    {
        match cmd {
            MonitorCmd::Capabilities => monitor_windows::capabilities(),
            MonitorCmd::Start {
                policy,
                db,
                state_dir,
                catalog,
                duration_secs,
                foreground,
            } => monitor_windows::start(monitor_windows::MonitorOpts {
                policy,
                db: db.unwrap_or_else(integrity::default_db),
                state_dir: state_dir.unwrap_or_else(integrity::default_state_dir),
                catalog,
                duration: duration_secs.map(Duration::from_secs),
                foreground,
            }),
            MonitorCmd::Stop { state_dir } => {
                monitor_windows::stop(&state_dir.unwrap_or_else(integrity::default_state_dir))
            }
            MonitorCmd::Status { state_dir } => {
                monitor_windows::status(&state_dir.unwrap_or_else(integrity::default_state_dir))
            }
            MonitorCmd::Tail { db, limit } => monitor_windows::tail(&db, limit),
            MonitorCmd::Collect {
                state_dir,
                db,
                ignore_pid,
            } => monitor_windows::collect(&state_dir, &db, &ignore_pid),
            MonitorCmd::Engine {
                policy,
                db,
                state_dir,
                catalog,
            } => monitor_windows::engine(&policy, &db, &state_dir, catalog.as_deref()),
        }
    }
}

fn open_existing(db: &Path) -> Result<Queue> {
    if !db.exists() {
        bail!("{} does not exist", db.display());
    }
    Queue::open(db, QueueConfig::default()).with_context(|| format!("opening {}", db.display()))
}

/// Accept `bundle`, or keep the policy already stored in the queue.
/// A rejected bundle is not evaluated.
pub fn accept_or_keep(queue: &mut Queue, bundle: PolicyBundle) -> Result<PolicyBundle> {
    match queue.accept_policy(&bundle) {
        Ok(()) => Ok(bundle),
        Err(queue::QueueError::PolicyRejected(reason)) => {
            let mut kept = queue.active_policy()?.with_context(|| {
                format!("policy rejected and no accepted policy is stored: {reason}")
            })?;
            eprintln!("warning: kept active policy ({reason})");
            kept.mode = Mode::Observe;
            Ok(kept)
        }
        Err(e) => Err(e.into()),
    }
}

fn load_policy(path: &Path) -> Result<PolicyBundle> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    PolicyBundle::parse(&text).with_context(|| format!("in {}", path.display()))
}

fn load_catalog(path: Option<&Path>) -> Result<Catalog> {
    match path {
        Some(p) => Catalog::load(p).with_context(|| format!("in {}", p.display())),
        None => Catalog::from_yaml(BUILTIN_CATALOG).context("built-in catalog"),
    }
}

fn validate(file: &Path, os: Option<TargetOs>) -> Result<ExitCode> {
    let bundle = load_policy(file)?;
    let os = os.unwrap_or_else(TargetOs::current);
    let engine = Engine::new(&bundle, os)?;
    println!(
        "policy OK: {} v{} ({} mode)",
        bundle.policy_id, bundle.version, bundle.mode
    );
    println!("  sha256        {}", bundle.sha256());
    println!("  rules         {}", engine.rule_count());
    println!("  built-in      {}", engine.builtin_rule_ids().join(", "));
    println!("  compiled for  {os:?}");
    for r in &bundle.rules {
        let acts: Vec<&str> = r.actions.iter().map(|a| a.as_str()).collect();
        let dry = if r.observe_only {
            " (observe_only)"
        } else {
            ""
        };
        println!(
            "  - {:<40} {:<6} {:<8} {}{dry}",
            r.id,
            r.effect.as_str(),
            r.severity,
            acts.join(",")
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn evaluate(args: EvaluateArgs) -> Result<ExitCode> {
    let mut bundle = load_policy(&args.policy)?;
    if let Some(m) = args.mode {
        bundle.mode = match m {
            ModeArg::Observe => Mode::Observe,
            ModeArg::Enforce => Mode::Enforce,
        };
    }
    let os = args.target_os.unwrap_or_else(TargetOs::current);
    let engine = Engine::new(&bundle, os)?;
    let mut table = ProcessTable::new(load_catalog(args.catalog.as_deref())?);
    let redactor = Redactor::new();
    let mut queue = match &args.db {
        Some(p) => {
            let mut q = Queue::open(p, QueueConfig::default())
                .with_context(|| format!("opening {}", p.display()))?;
            match q.accept_policy(&bundle) {
                Ok(()) => {}
                Err(queue::QueueError::PolicyRejected(reason)) => {
                    eprintln!(
                        "warning: {} kept its active policy ({reason}); decisions below are still \
                         recorded with this bundle's id and sha256",
                        p.display()
                    );
                }
                Err(e) => return Err(e.into()),
            }
            Some(q)
        }
        None => None,
    };

    let reader: Box<dyn BufRead> = if args.events.as_os_str() == "-" {
        Box::new(BufReader::new(io::stdin()))
    } else {
        let f = std::fs::File::open(&args.events)
            .with_context(|| format!("opening {}", args.events.display()))?;
        Box::new(BufReader::new(f))
    };
    let mut adapter = ReplayAdapter::new(reader);

    let stdout = io::stdout();
    let mut out = stdout.lock();
    if args.format == Format::Table {
        writeln!(
            out,
            "policy {} v{} | mode {} | sha256 {}",
            engine.policy_id(),
            engine.version(),
            engine.mode(),
            &engine.sha256()[..12]
        )?;
        writeln!(
            out,
            "{:<4} {:<13} {:<24} {:<11} {:<32} object",
            "#", "kind", "agent", "outcome", "rule"
        )?;
    }

    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut failed = false;
    let mut index = 0u64;
    let mut sink_err: Option<anyhow::Error> = None;

    let summary = adapter.run(&mut |mut event: Event| {
        index += 1;
        let result = (|| -> Result<()> {
            event.truncate();
            redactor.redact_event(&mut event);
            let attribution = table.attribute_actor(&event.actor);
            event.attribution = Some(attribution.clone());
            let decision = engine.evaluate(&event, &attribution);
            match (&event.kind, &event.object) {
                (EventKind::ProcessExec, obj) => {
                    table.observe_exec(&event.actor, obj);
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
            *counts.entry(decision.outcome.as_str()).or_default() += 1;
            if args.fail_on.iter().any(|f| f.matches(decision.outcome)) {
                failed = true;
            }
            let record = decision.should_record();
            if let (Some(q), true) = (queue.as_mut(), record) {
                q.record(&event, Some(&decision))?;
            }
            if record || args.all {
                print_decision(&mut out, args.format, index, &event, &decision)?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => Flow::Continue,
            Err(e) => {
                sink_err = Some(e);
                Flow::Stop
            }
        }
    })?;
    if let Some(e) = sink_err {
        return Err(e);
    }

    if args.format == Format::Table {
        let parts: Vec<String> = counts.iter().map(|(k, v)| format!("{k}={v}")).collect();
        writeln!(
            out,
            "\n{} events evaluated: {}",
            summary.events,
            parts.join(" ")
        )?;
        if let Some(q) = &queue {
            let report = q.verify_chain()?;
            writeln!(
                out,
                "queue: {} chain records, integrity {}",
                report.records,
                if report.ok { "OK" } else { "FAILED" }
            )?;
        }
    }
    Ok(if failed {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    })
}

fn print_decision(
    out: &mut impl Write,
    format: Format,
    index: u64,
    event: &Event,
    d: &Decision,
) -> Result<()> {
    match format {
        Format::Json => {
            let line = serde_json::json!({ "event": event, "decision": d });
            writeln!(out, "{line}")?;
        }
        Format::Table => {
            let agent = match &d.agent_id {
                Some(a) => format!("{a} ({})", d.confidence),
                None => format!("- ({})", d.confidence),
            };
            writeln!(
                out,
                "{:<4} {:<13} {:<24} {:<11} {:<32} {}",
                index,
                event.kind.as_str(),
                agent,
                d.outcome.as_str(),
                d.rule_id.as_deref().unwrap_or("-"),
                describe(event)
            )?;
        }
    }
    Ok(())
}

fn describe(event: &Event) -> String {
    match &event.object {
        Object::File {
            path,
            target_path: Some(t),
        } => format!("{path} -> {t}"),
        Object::File { path, .. } => path.clone(),
        Object::Network {
            ip, port, hostname, ..
        } => {
            let dest = hostname
                .clone()
                .or_else(|| ip.map(|i| i.to_string()))
                .unwrap_or_else(|| "?".into());
            format!("{dest}:{port}")
        }
        Object::Process { exe, argv, .. } => {
            if argv.is_empty() {
                exe.clone()
            } else {
                argv.join(" ")
            }
        }
    }
}
