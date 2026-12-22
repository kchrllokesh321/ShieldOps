//! Local path and process checks for observation status.
//!
//! A monitor start refuses a state directory, database, or policy file that a
//! non-administrator can rewrite. Status treats a pid as the collector only
//! when that process image is `shieldops-agent`.

use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

pub fn default_state_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\ProgramData\ShieldOps\Agent")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/run/shieldops-agent")
    }
}

pub fn default_db() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\ProgramData\ShieldOps\Agent\queue.db")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/var/lib/shieldops-agent/queue.db")
    }
}

/// Create an administrator-owned directory for the default install locations.
pub fn prepare_install_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        std::fs::create_dir_all(path)?;
        platform_windows::protect_admin_path(path).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn refuse_untrusted_paths(state_dir: &Path, db: &Path, policy: &Path) -> Result<()> {
    check_dir(state_dir, "state directory")?;
    let db_parent = db
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    check_dir(db_parent, "database directory")?;
    if db.exists() {
        check_file(db, "database")?;
    }
    check_file(policy, "policy")?;
    Ok(())
}

fn check_dir(path: &Path, label: &str) -> Result<()> {
    refuse_temp_path(path, label)?;
    if !path.is_dir() {
        bail!("{label} {} does not exist", path.display());
    }
    check_not_writable_by_others(path, label)
}

fn check_file(path: &Path, label: &str) -> Result<()> {
    refuse_temp_path(path, label)?;
    if !path.is_file() {
        bail!("{label} {} does not exist", path.display());
    }
    check_not_writable_by_others(path, label)?;
    if let Some(parent) = path.parent() {
        check_dir(parent, &format!("{label} directory"))?;
    }
    Ok(())
}

/// Refuse a path before it is created or rewritten.
pub fn refuse_temp_path(path: &Path, label: &str) -> Result<()> {
    if under_user_temp(path) {
        bail!(
            "{label} {} is under a user-writable temporary directory",
            path.display()
        );
    }
    Ok(())
}

fn under_user_temp(path: &Path) -> bool {
    let text = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if text == "/tmp"
        || text.starts_with("/tmp/")
        || text == "/var/tmp"
        || text.starts_with("/var/tmp/")
        || text.contains("/appdata/local/temp/")
        || text.ends_with("/appdata/local/temp")
    {
        return true;
    }
    let temp = std::env::temp_dir()
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let temp = temp.trim_end_matches('/');
    !temp.is_empty() && (text == temp || text.starts_with(&format!("{temp}/")))
}

fn check_not_writable_by_others(path: &Path, label: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mut current = Some(path);
        while let Some(item) = current {
            let meta = std::fs::metadata(item)?;
            let mode = meta.mode();
            if meta.uid() != 0 {
                bail!(
                    "{label} {} is owned by uid {}, not root",
                    item.display(),
                    meta.uid()
                );
            }
            if mode & 0o022 != 0 {
                bail!("{label} {} is writable by group or other", item.display());
            }
            if item == Path::new("/") {
                break;
            }
            current = item.parent();
        }
    }
    #[cfg(windows)]
    {
        platform_windows::admin_path_ok(path).map_err(|e| anyhow::anyhow!("{label}: {e}"))?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, label);
    }
    Ok(())
}

pub fn process_is_monitor(pid: &str) -> bool {
    let Ok(pid) = pid.parse::<u32>() else {
        return false;
    };
    let Some(image) = process_image(pid) else {
        return false;
    };
    let name = image
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&image)
        .trim_end_matches(" (deleted)");
    let named = name.eq_ignore_ascii_case("shieldops-agent")
        || name.eq_ignore_ascii_case("shieldops-agent.exe");
    named && process_is_monitor_command(pid)
}

fn process_is_monitor_command(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            return false;
        };
        raw.split(|b| *b == 0).any(|arg| arg == b"monitor")
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        true
    }
}

fn process_image(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }
    #[cfg(windows)]
    {
        platform_windows::process_image(pid)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = pid;
        None
    }
}
