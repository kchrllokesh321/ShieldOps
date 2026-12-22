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
        PathBuf::from(r"C:\ProgramData\ShieldOps\Agent\state")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/run/shieldops-agent")
    }
}

pub fn default_trust_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\ProgramData\ShieldOps\Agent\trust")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/var/lib/shieldops-agent/trust")
    }
}

pub fn default_db() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\ProgramData\ShieldOps\Agent\queue\queue.db")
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
    let db_parent = db
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if state_dir == db_parent {
        bail!(
            "state directory {} must not be the database directory",
            state_dir.display()
        );
    }
    check_dir(state_dir, "state directory", false)?;
    check_dir(db_parent, "database directory", true)?;
    if db.exists() {
        check_file(db, "database", true, db_parent)?;
    }
    // The policy file stays administrator-only. Its directory may be the
    // database directory, and that directory can grant the engine write.
    check_file(policy, "policy", false, db_parent)?;
    Ok(())
}

fn check_dir(path: &Path, label: &str, allow_engine_write: bool) -> Result<()> {
    refuse_temp_path(path, label)?;
    if !path.is_dir() {
        bail!("{label} {} does not exist", path.display());
    }
    check_not_writable_by_others(path, label, allow_engine_write)
}

fn check_file(path: &Path, label: &str, allow_engine_write: bool, db_parent: &Path) -> Result<()> {
    refuse_temp_path(path, label)?;
    if !path.is_file() {
        bail!("{label} {} does not exist", path.display());
    }
    check_not_writable_by_others(path, label, allow_engine_write)?;
    if let Some(parent) = path.parent() {
        let parent_allows_engine = parent == db_parent;
        check_dir(parent, &format!("{label} directory"), parent_allows_engine)?;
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

fn check_not_writable_by_others(path: &Path, label: &str, allow_engine_write: bool) -> Result<()> {
    #[cfg(unix)]
    {
        let _ = allow_engine_write;
        use std::os::unix::fs::MetadataExt;
        let mut current = Some(path);
        let mut first = true;
        while let Some(item) = current {
            let meta = std::fs::metadata(item)?;
            let mode = meta.mode();
            let engine = crate::privilege::engine_uid();
            let engine_gid = crate::privilege::engine_gid();
            let engine_owned_ok = first && label.starts_with("database");
            let owner_ok = meta.uid() == 0 || (engine_owned_ok && engine == Some(meta.uid()));
            let checking_state_dir = first && label.starts_with("state");
            first = false;
            if !owner_ok {
                bail!(
                    "{label} {} is owned by uid {}, not root",
                    item.display(),
                    meta.uid()
                );
            }
            let group_write = mode & 0o020 != 0;
            let other_write = mode & 0o002 != 0;
            let sticky_engine_dir = group_write
                && !other_write
                && mode & 0o1000 != 0
                && meta.uid() == 0
                && engine_gid == Some(meta.gid())
                && !checking_state_dir;
            if other_write
                || (group_write && !sticky_engine_dir)
                || (checking_state_dir && mode & 0o022 != 0)
            {
                bail!("{label} {} is writable by group or other", item.display());
            }
            if checking_state_dir && meta.uid() != 0 {
                bail!(
                    "{label} {} is owned by uid {}, not root",
                    item.display(),
                    meta.uid()
                );
            }
            if item == Path::new("/") {
                break;
            }
            current = item.parent();
        }
    }
    #[cfg(windows)]
    {
        platform_windows::trusted_path_ok(path, allow_engine_write)
            .map_err(|e| anyhow::anyhow!("{label}: {e}"))?;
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
