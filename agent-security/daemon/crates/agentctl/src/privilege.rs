//! Engine identity for the privilege split.
//!
//! The collector keeps the privilege required to attach telemetry. The engine
//! runs as `shieldops` on Linux and as a dedicated local account on Windows.
//! A database directory that also holds the state directory stays
//! administrator-owned. The engine receives write access only where the queue
//! needs it.

use anyhow::Result;
#[cfg(unix)]
use anyhow::{Context, bail};
use std::path::Path;
#[cfg(unix)]
use std::process::Command;

#[cfg(target_os = "linux")]
pub const ENGINE_USER: &str = "shieldops";

#[cfg(unix)]
pub fn engine_uid() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        uid_of(ENGINE_USER)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(unix)]
pub fn engine_gid() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        gid_of(ENGINE_USER)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Create the engine account when the monitor is started by an administrator.
pub fn ensure_engine_account(state_dir: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = state_dir;
        if uid_of(ENGINE_USER).is_some() {
            return Ok(());
        }
        let status = Command::new("useradd")
            .args([
                "--system",
                "--user-group",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                ENGINE_USER,
            ])
            .status()
            .context("creating the shieldops account")?;
        if !status.success() || uid_of(ENGINE_USER).is_none() {
            bail!("cannot create the shieldops engine account");
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        platform_windows::ensure_engine_account(state_dir).map_err(|e| anyhow::anyhow!("{e}"))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = state_dir;
        Ok(())
    }
}

/// Let the engine read pinned public trust files. Private keys stay unreadable.
pub fn grant_engine_trust_read(trust_dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let gid = engine_gid().context("shieldops group is missing")?;
        if trust_dir.exists() {
            std::fs::set_permissions(trust_dir, std::fs::Permissions::from_mode(0o755))?;
            chown(trust_dir, 0, gid)?;
        }
        for name in crate::trust::public_files() {
            let path = trust_dir.join(name);
            if path.exists() {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
                chown(&path, 0, gid)?;
            }
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        platform_windows::grant_engine_traverse(trust_dir).map_err(|e| anyhow::anyhow!("{e}"))?;
        for name in crate::trust::public_files() {
            let path = trust_dir.join(name);
            if path.exists() {
                platform_windows::grant_engine_read(&path).map_err(|e| anyhow::anyhow!("{e}"))?;
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = trust_dir;
        Ok(())
    }
}

/// Let the engine read a root-owned policy and write the queue, without giving
/// it write access to the state directory.
pub fn grant_engine_access(state_dir: &Path, db: &Path, policy: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let uid = engine_uid().context("shieldops account is missing")?;
        let gid = engine_gid().context("shieldops group is missing")?;
        let _ = state_dir;
        if let Some(parent) = policy.parent() {
            allow_group_read(parent, gid)?;
        }
        if policy.exists() {
            std::fs::set_permissions(policy, std::fs::Permissions::from_mode(0o640))?;
            chown(policy, 0, gid)?;
        }
        let db_dir = db.parent().unwrap_or(Path::new("."));
        if shares_state_tree(db_dir, state_dir, policy) {
            // Keep the shared directory administrator-owned. The sticky bit
            // stops the engine from renaming the root-owned state directory.
            reclaim_shared_dir(db_dir, gid)?;
        } else {
            chown_if_admin_or_engine(db_dir, uid, gid)?;
            std::fs::set_permissions(db_dir, std::fs::Permissions::from_mode(0o700))?;
        }
        for path in [db.to_path_buf(), wal_path(db), shm_path(db)] {
            if path.exists() {
                chown(&path, uid, gid)?;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            }
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        platform_windows::grant_engine_access(state_dir, db, policy)
            .map_err(|e| anyhow::anyhow!("{e}"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (state_dir, db, policy);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub fn engine_command(exe: &Path, state_dir: &Path) -> Result<Command> {
    #[cfg(target_os = "linux")]
    {
        let _ = state_dir;
        let uid = engine_uid().context("shieldops account is missing")?;
        let gid = engine_gid().context("shieldops group is missing")?;
        let mut cmd = Command::new("setpriv");
        cmd.args([
            "--reuid",
            &uid.to_string(),
            "--regid",
            &gid.to_string(),
            "--clear-groups",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--",
        ]);
        cmd.arg(exe);
        Ok(cmd)
    }
    #[cfg(windows)]
    {
        platform_windows::engine_command(exe, state_dir).map_err(|e| anyhow::anyhow!("{e}"))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (exe, state_dir);
        Ok(Command::new(exe))
    }
}

/// Executable the engine account can read. On Windows the build directory may
/// be inside another user's profile, so the supervisor copies the binary.
pub fn engine_executable(state_dir: &Path) -> Result<std::path::PathBuf> {
    #[cfg(windows)]
    {
        platform_windows::stage_engine_executable(state_dir).map_err(|e| anyhow::anyhow!("{e}"))
    }
    #[cfg(not(windows))]
    {
        let _ = state_dir;
        std::env::current_exe().context("current executable")
    }
}

#[cfg(unix)]
fn shares_state_tree(db_dir: &Path, state_dir: &Path, policy: &Path) -> bool {
    state_dir.starts_with(db_dir) || policy.starts_with(db_dir)
}

#[cfg(unix)]
fn reclaim_shared_dir(path: &Path, gid: u32) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::metadata(path)?;
    let engine = engine_uid();
    if meta.uid() != 0 && engine != Some(meta.uid()) {
        bail!(
            "database directory {} is owned by uid {}, not root",
            path.display(),
            meta.uid()
        );
    }
    chown(path, 0, gid)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o1770))?;
    Ok(())
}

#[cfg(unix)]
fn chown_if_admin_or_engine(path: &Path, uid: u32, gid: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path)?;
    if meta.uid() != 0 && meta.uid() != uid {
        bail!(
            "database directory {} is owned by uid {}, not root",
            path.display(),
            meta.uid()
        );
    }
    chown(path, uid, gid)
}

#[cfg(unix)]
fn allow_group_read(path: &Path, gid: u32) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !path.is_dir() {
        return Ok(());
    }
    let meta = std::fs::metadata(path)?;
    if meta.uid() != 0 {
        return Ok(());
    }
    chown(path, 0, gid)?;
    let mode = (meta.mode() | 0o050) & !0o022;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o7777))?;
    Ok(())
}

#[cfg(unix)]
fn wal_path(db: &Path) -> std::path::PathBuf {
    let mut path = db.as_os_str().to_os_string();
    path.push("-wal");
    path.into()
}

#[cfg(unix)]
fn shm_path(db: &Path) -> std::path::PathBuf {
    let mut path = db.as_os_str().to_os_string();
    path.push("-shm");
    path.into()
}

#[cfg(unix)]
fn chown(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let status = Command::new("chown")
        .arg(format!("{uid}:{gid}"))
        .arg(path)
        .status()
        .with_context(|| format!("chown {}", path.display()))?;
    if !status.success() {
        bail!("chown failed for {}", path.display());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn uid_of(name: &str) -> Option<u32> {
    passwd_field(name, 2)
}

#[cfg(target_os = "linux")]
fn gid_of(name: &str) -> Option<u32> {
    passwd_field(name, 3)
}

#[cfg(target_os = "linux")]
fn passwd_field(name: &str, index: usize) -> Option<u32> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in text.lines() {
        let mut parts = line.split(':');
        if parts.next() == Some(name) {
            return parts.nth(index - 1)?.parse().ok();
        }
    }
    None
}
