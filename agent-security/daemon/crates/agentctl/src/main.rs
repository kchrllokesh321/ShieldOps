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
mod backend;
#[cfg(any(target_os = "linux", target_os = "windows"))]
mod health;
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
mod service;
#[cfg(any(target_os = "linux", target_os = "windows"))]
mod trust;
mod update;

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
    /// Initialize trust, sign policy, and manage keys.
    #[command(subcommand)]
    Trust(TrustCmd),
    /// Export and verify a device-signed audit chain head.
    #[command(subcommand)]
    Audit(AuditCmd),
    /// Pack, verify, and apply a signed release. This is the update path.
    #[command(subcommand)]
    Release(ReleaseCmd),
    /// Install or remove the observation service.
    #[command(subcommand)]
    Service(ServiceCmd),
    /// Enroll with the backend, pull a signed policy, and upload events.
    #[command(subcommand)]
    Backend(BackendCmd),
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
        /// Pinned keys and device identity. Defaults to the install trust directory.
        #[arg(long)]
        trust_dir: Option<PathBuf>,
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
        #[arg(long)]
        trust_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum TrustCmd {
    /// Create the offline root, policy key, and device key.
    Init {
        #[arg(long)]
        trust_dir: Option<PathBuf>,
    },
    /// Sign a policy file with the current policy key.
    SignPolicy {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        trust_dir: Option<PathBuf>,
        #[arg(long)]
        expires_at: Option<String>,
        #[arg(long)]
        target: Option<String>,
    },
    /// Verify a policy signature against the pinned key.
    VerifyPolicy {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        trust_dir: Option<PathBuf>,
    },
    /// Replace the policy signing key. The new delegation is signed by the root.
    Rotate {
        #[arg(long)]
        trust_dir: Option<PathBuf>,
    },
    /// Add a policy key to the root-signed revocation list.
    Revoke {
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        trust_dir: Option<PathBuf>,
    },
    /// Print whether the pinned policy key is still trusted.
    Status {
        #[arg(long)]
        trust_dir: Option<PathBuf>,
    },
    /// Print the device id and public key. The private key is not printed.
    Identity {
        #[arg(long)]
        trust_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ReleaseCmd {
    /// Create the release signing key. The private key stays in the trust directory.
    Init {
        #[arg(long)]
        trust_dir: Option<PathBuf>,
    },
    /// Write a signed package directory for one binary.
    Pack {
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        version: u64,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        trust_dir: Option<PathBuf>,
    },
    /// Verify a package against the pinned release key.
    Verify {
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        trust_dir: Option<PathBuf>,
    },
    /// Install a verified package. A failed self-check restores the previous binary.
    Apply {
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        install_dir: Option<PathBuf>,
        #[arg(long)]
        trust_dir: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        /// Administrator recovery that may install an older signed version.
        #[arg(long)]
        recover: bool,
    },
}

#[derive(Subcommand)]
enum ServiceCmd {
    /// Copy the binary into the install directory and register the service.
    Install {
        #[arg(long)]
        install_dir: Option<PathBuf>,
    },
    /// Stop and remove the service registration. The install directory is left in place.
    Uninstall,
    /// Service entry point. Windows starts this from the service control manager.
    Run,
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Sign the current chain head with the device key.
    ExportHead {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        trust_dir: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a signed chain head against the pinned device public key.
    VerifyHead {
        #[arg(long)]
        head: PathBuf,
        #[arg(long)]
        trust_dir: Option<PathBuf>,
        /// Enrolled device id. Used by the backend with --public-key.
        #[arg(long)]
        device_id: Option<String>,
        /// Enrolled device public key. Used by the backend with --device-id.
        #[arg(long)]
        public_key: Option<String>,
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
    /// Install a signed policy. This is the local stand-in for a backend delivery.
    Install {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        trust_dir: Option<PathBuf>,
    },
    /// Verify a policy signature against a public key. Used by the backend.
    VerifySignature {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        policy_pub: String,
        #[arg(long)]
        key_id: String,
    },
}

#[derive(Subcommand)]
enum BackendCmd {
    /// Register this device public key with a one-time enrollment token.
    Enroll {
        #[arg(long)]
        url: String,
        #[arg(long)]
        token: String,
        #[arg(long)]
        trust_dir: Option<PathBuf>,
    },
    /// Download the published policy and install it only if local trust checks pass.
    PullPolicy {
        #[arg(long)]
        url: String,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        trust_dir: Option<PathBuf>,
    },
    /// Upload unsent redacted events and the signed chain head.
    Upload {
        #[arg(long)]
        url: String,
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        trust_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 500)]
        limit: u64,
    },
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
        Command::Policy(PolicyCmd::Install {
            policy,
            db,
            trust_dir,
        }) => trust_install(&policy, &db, trust_dir),
        Command::Policy(PolicyCmd::VerifySignature {
            policy,
            policy_pub,
            key_id,
        }) => policy_verify_signature(&policy, &policy_pub, &key_id),
        Command::Trust(cmd) => trust_cmd(cmd),
        Command::Backend(cmd) => backend_cmd(cmd),
        Command::Audit(cmd) => audit_cmd(cmd),
        Command::Release(cmd) => release_cmd(cmd),
        Command::Service(cmd) => service_cmd(cmd),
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
                trust_dir,
                duration_secs,
                foreground,
            } => monitor::start(monitor::MonitorOpts {
                policy,
                db: db.unwrap_or_else(integrity::default_db),
                state_dir: state_dir.unwrap_or_else(integrity::default_state_dir),
                catalog,
                trust_dir: trust_dir.unwrap_or_else(integrity::default_trust_dir),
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
                trust_dir,
            } => monitor::engine(&policy, &db, &state_dir, catalog.as_deref(), &trust_dir),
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
                trust_dir,
                duration_secs,
                foreground,
            } => monitor_windows::start(monitor_windows::MonitorOpts {
                policy,
                db: db.unwrap_or_else(integrity::default_db),
                state_dir: state_dir.unwrap_or_else(integrity::default_state_dir),
                catalog,
                trust_dir: trust_dir.unwrap_or_else(integrity::default_trust_dir),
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
                trust_dir,
            } => monitor_windows::engine(&policy, &db, &state_dir, catalog.as_deref(), &trust_dir),
        }
    }
}

fn release_cmd(cmd: ReleaseCmd) -> Result<ExitCode> {
    match cmd {
        ReleaseCmd::Init { trust_dir } => update::init_key(&release_trust_dir(trust_dir)?),
        ReleaseCmd::Pack {
            binary,
            version,
            out,
            trust_dir,
        } => update::pack(&binary, version, &out, &release_trust_dir(trust_dir)?),
        ReleaseCmd::Verify { package, trust_dir } => {
            update::verify(&package, &release_trust_dir(trust_dir)?)
        }
        ReleaseCmd::Apply {
            package,
            install_dir,
            trust_dir,
            db,
            recover,
        } => update::apply(
            &package,
            &install_dir.unwrap_or_else(update::default_install_dir),
            &release_trust_dir(trust_dir)?,
            db.as_deref(),
            recover,
        ),
    }
}

fn service_cmd(cmd: ServiceCmd) -> Result<ExitCode> {
    match cmd {
        ServiceCmd::Install { install_dir } => {
            service::install(&install_dir.unwrap_or_else(service::default_install_dir))
        }
        ServiceCmd::Uninstall => service::uninstall(),
        ServiceCmd::Run => service::run(),
    }
}

fn release_trust_dir(trust_dir: Option<PathBuf>) -> Result<PathBuf> {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        Ok(trust_dir.unwrap_or_else(integrity::default_trust_dir))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        trust_dir.context("trust directory is required on this operating system")
    }
}

fn trust_dir_or_default(trust_dir: Option<PathBuf>) -> Result<PathBuf> {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        Ok(trust_dir.unwrap_or_else(integrity::default_trust_dir))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        trust_dir.context("trust directory is required on this operating system")
    }
}

fn policy_verify_signature(policy: &Path, policy_pub: &str, key_id: &str) -> Result<ExitCode> {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        trust::verify_signature_only(policy, policy_pub, key_id)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (policy, policy_pub, key_id);
        bail!("policy signature verification is implemented on Linux and Windows");
    }
}

fn backend_cmd(cmd: BackendCmd) -> Result<ExitCode> {
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = cmd;
        bail!("backend sync is implemented on Linux and Windows");
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        match cmd {
            BackendCmd::Enroll {
                url,
                token,
                trust_dir,
            } => {
                backend::refuse_command_url(&url)?;
                backend::enroll(&url, &token, &trust_dir_or_default(trust_dir)?)
            }
            BackendCmd::PullPolicy {
                url,
                policy,
                db,
                trust_dir,
            } => {
                backend::refuse_command_url(&url)?;
                backend::pull_policy(&url, &policy, &db, &trust_dir_or_default(trust_dir)?)
            }
            BackendCmd::Upload {
                url,
                db,
                trust_dir,
                limit,
            } => {
                backend::refuse_command_url(&url)?;
                backend::upload(&url, &db, &trust_dir_or_default(trust_dir)?, limit)
            }
        }
    }
}

fn trust_install(policy: &Path, db: &Path, trust_dir: Option<PathBuf>) -> Result<ExitCode> {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        trust::install(policy, &trust_dir_or_default(trust_dir)?, db)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (policy, db, trust_dir);
        bail!("signed policy install is implemented on Linux and Windows");
    }
}

fn trust_cmd(cmd: TrustCmd) -> Result<ExitCode> {
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = cmd;
        bail!("trust commands are implemented on Linux and Windows");
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        match cmd {
            TrustCmd::Init { trust_dir } => trust::init(&trust_dir_or_default(trust_dir)?),
            TrustCmd::SignPolicy {
                policy,
                trust_dir,
                expires_at,
                target,
            } => trust::sign_policy(
                &policy,
                &trust_dir_or_default(trust_dir)?,
                expires_at.as_deref(),
                target.as_deref(),
            ),
            TrustCmd::VerifyPolicy { policy, trust_dir } => {
                trust::verify_policy_cmd(&policy, &trust_dir_or_default(trust_dir)?)
            }
            TrustCmd::Rotate { trust_dir } => trust::rotate(&trust_dir_or_default(trust_dir)?),
            TrustCmd::Revoke { key_id, trust_dir } => {
                trust::revoke(&trust_dir_or_default(trust_dir)?, &key_id)
            }
            TrustCmd::Status { trust_dir } => trust::status(&trust_dir_or_default(trust_dir)?),
            TrustCmd::Identity { trust_dir } => trust::identity(&trust_dir_or_default(trust_dir)?),
        }
    }
}

fn audit_cmd(cmd: AuditCmd) -> Result<ExitCode> {
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = cmd;
        bail!("audit export is implemented on Linux and Windows");
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        match cmd {
            AuditCmd::ExportHead { db, trust_dir, out } => {
                trust::export_head(&db, &trust_dir_or_default(trust_dir)?, &out)
            }
            AuditCmd::VerifyHead {
                head,
                trust_dir,
                device_id,
                public_key,
            } => {
                if let (Some(device_id), Some(public_key)) = (device_id, public_key) {
                    trust::verify_head_public(&head, &device_id, &public_key)
                } else {
                    trust::verify_head(&head, &trust_dir_or_default(trust_dir)?)
                }
            }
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
