//! Install and run the observation service. This does not enable enforcement.

use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[cfg(target_os = "linux")]
const UNIT: &str = include_str!("../../../../deploy/systemd/shieldops-agent.service");

pub fn install(install_dir: &Path) -> Result<ExitCode> {
    #[cfg(target_os = "linux")]
    {
        install_linux(install_dir)
    }
    #[cfg(target_os = "windows")]
    {
        install_windows(install_dir)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = install_dir;
        bail!("the macOS launch daemon is deferred; live monitoring is not implemented on macOS");
    }
}

pub fn uninstall() -> Result<ExitCode> {
    #[cfg(target_os = "linux")]
    {
        require_root()?;
        let _ = Command::new("systemctl")
            .args(["disable", "--now", "shieldops-agent.service"])
            .status();
        let _ = fs::remove_file("/etc/systemd/system/shieldops-agent.service");
        let _ = Command::new("systemctl").arg("daemon-reload").status();
        println!("removed shieldops-agent.service");
        Ok(ExitCode::SUCCESS)
    }
    #[cfg(target_os = "windows")]
    {
        require_admin()?;
        let _ = Command::new("sc.exe")
            .args(["stop", "ShieldOpsAgent"])
            .status();
        let status = Command::new("sc.exe")
            .args(["delete", "ShieldOpsAgent"])
            .status()?;
        if !status.success() {
            bail!("sc.exe delete ShieldOpsAgent failed");
        }
        println!("removed ShieldOpsAgent");
        Ok(ExitCode::SUCCESS)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        bail!("the macOS launch daemon is deferred");
    }
}

pub fn run() -> Result<ExitCode> {
    #[cfg(target_os = "windows")]
    {
        platform_windows::set_service_state_dir(&crate::integrity::default_state_dir());
        platform_windows::run_windows_service(windows_service_body)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(ExitCode::SUCCESS)
    }
    #[cfg(target_os = "linux")]
    {
        crate::monitor::start(crate::monitor::MonitorOpts {
            policy: PathBuf::from("/etc/shieldops-agent/policy.yaml"),
            db: crate::integrity::default_db(),
            state_dir: crate::integrity::default_state_dir(),
            catalog: None,
            trust_dir: crate::integrity::default_trust_dir(),
            duration: None,
            foreground: true,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        bail!("the macOS launch daemon is deferred");
    }
}

#[cfg(target_os = "windows")]
fn windows_service_body() -> i32 {
    let result = crate::monitor_windows::start(crate::monitor_windows::MonitorOpts {
        policy: PathBuf::from(r"C:\ProgramData\ShieldOps\Agent\policy.yaml"),
        db: crate::integrity::default_db(),
        state_dir: crate::integrity::default_state_dir(),
        catalog: None,
        trust_dir: crate::integrity::default_trust_dir(),
        duration: None,
        foreground: true,
    });
    match result {
        Ok(code) if code == ExitCode::SUCCESS => 0,
        Ok(_) => 1,
        Err(err) => {
            eprintln!("error: {err:#}");
            1
        }
    }
}

#[cfg(target_os = "linux")]
fn install_linux(install_dir: &Path) -> Result<ExitCode> {
    require_root()?;
    fs::create_dir_all(install_dir)?;
    let exe = std::env::current_exe()?;
    let dest = install_dir.join("shieldops-agent");
    if exe != dest {
        fs::copy(&exe, &dest).with_context(|| format!("copying {}", exe.display()))?;
    }
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(install_dir, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;
    let chown_dir = Command::new("chown")
        .args(["0:0"])
        .arg(install_dir)
        .status()?;
    let chown_bin = Command::new("chown").args(["0:0"]).arg(&dest).status()?;
    if !chown_dir.success() || !chown_bin.success() {
        bail!("cannot set install directory owner");
    }
    fs::write("/etc/systemd/system/shieldops-agent.service", UNIT)?;
    let reload = Command::new("systemctl").arg("daemon-reload").status()?;
    if !reload.success() {
        bail!("systemctl daemon-reload failed");
    }
    println!("installed {}", dest.display());
    println!("unit: /etc/systemd/system/shieldops-agent.service");
    println!("enable with: systemctl enable --now shieldops-agent.service");
    Ok(ExitCode::SUCCESS)
}

#[cfg(target_os = "windows")]
fn install_windows(install_dir: &Path) -> Result<ExitCode> {
    require_admin()?;
    fs::create_dir_all(install_dir)?;
    platform_windows::protect_admin_path(install_dir).map_err(|e| anyhow::anyhow!("{e}"))?;
    let exe = std::env::current_exe()?;
    let dest = install_dir.join("shieldops-agent.exe");
    if exe != dest {
        fs::copy(&exe, &dest).with_context(|| format!("copying {}", exe.display()))?;
    }
    platform_windows::protect_admin_path(&dest).map_err(|e| anyhow::anyhow!("{e}"))?;
    let bin = format!("\"{}\" service run", dest.display());
    let created = Command::new("sc.exe")
        .args([
            "create",
            "ShieldOpsAgent",
            "binPath=",
            &bin,
            "start=",
            "demand",
            "obj=",
            "LocalSystem",
            "DisplayName=",
            "ShieldOps Agent Security",
        ])
        .status()?;
    if !created.success() {
        bail!("sc.exe create ShieldOpsAgent failed");
    }
    let _ = Command::new("sc.exe")
        .args([
            "failure",
            "ShieldOpsAgent",
            "reset=",
            "0",
            "actions=",
            "restart/2000",
        ])
        .status()?;
    println!("installed {}", dest.display());
    println!("service: ShieldOpsAgent");
    println!("start with: sc.exe start ShieldOpsAgent");
    Ok(ExitCode::SUCCESS)
}

#[cfg(target_os = "linux")]
fn require_root() -> Result<()> {
    let uid = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("Uid:")
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|uid| uid.parse::<u32>().ok())
            })
        })
        .unwrap_or(u32::MAX);
    if uid != 0 {
        bail!("service install needs root");
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn require_admin() -> Result<()> {
    if !platform_windows::probe().elevated {
        bail!("service install needs an elevated administrator token");
    }
    Ok(())
}

pub fn default_install_dir() -> PathBuf {
    crate::update::default_install_dir()
}
