//! Windows observation adapter.
//!
//! On Windows this crate starts an ETW real-time session for process, file, and
//! TCP connect events and turns them into [`events::Event`]s. It never blocks a
//! process and it never installs an enforcement hook. On other operating systems
//! the adapter reports that Windows monitoring is unavailable.
//!
//! `unsafe` is allowed only in this crate, because the ETW and process APIs are
//! FFI. The rest of the workspace keeps `unsafe_code = forbid`.

pub mod file_decode;
pub mod files;
pub mod health;
pub mod network;
pub mod normalize;
pub mod observe;
pub mod paths;
pub mod procs;
pub mod queue;

#[cfg(windows)]
mod acl;
#[cfg(windows)]
mod dpapi;
#[cfg(windows)]
mod engine;
#[cfg(windows)]
mod etw;
#[cfg(windows)]
mod host;
#[cfg(windows)]
mod pipe;
#[cfg(windows)]
mod service;

pub use health::{SourceHealth, SourceState};
pub use normalize::{NormalizeReject, Observation, normalize, normalize_observation};
pub use observe::{CollectorStats, FileDisposition, classify_file_event};
pub use paths::{WATCHED_MARKERS, path_is_watched};
pub use procs::{LiveProcess, ProcessIndex};

use platform::{Capability, CapabilitySet, Category, Enforcement};

#[derive(Debug, Clone, serde::Serialize)]
pub struct Probe {
    pub supported: bool,
    pub elevated: bool,
    pub reason: String,
}

pub fn probe() -> Probe {
    #[cfg(windows)]
    {
        let elevated = host::elevated();
        Probe {
            supported: elevated,
            elevated,
            reason: if elevated {
                "administrator token is present; ETW session start is attempted at monitor start"
                    .into()
            } else {
                "Windows ETW kernel monitoring needs an elevated administrator token or SeSystemProfilePrivilege"
                    .into()
            },
        }
    }
    #[cfg(not(windows))]
    {
        Probe {
            supported: false,
            elevated: false,
            reason: "Windows ETW monitoring is not available on this operating system".into(),
        }
    }
}

pub fn capabilities() -> CapabilitySet {
    let note =
        "observation only; ETW can drop events and does not see every file or network operation";
    let monitor = |category, mechanism: &str| Capability {
        category,
        monitor: Some(mechanism.into()),
        enforcement: Enforcement::Unavailable,
        enforce_mechanism: None,
        note: Some(note.into()),
    };
    CapabilitySet {
        adapter: "windows-etw".into(),
        os: std::env::consts::OS.into(),
        capabilities: vec![
            monitor(Category::Process, "Microsoft-Windows-Kernel-Process"),
            monitor(Category::File, "Microsoft-Windows-Kernel-File"),
            monitor(Category::Network, "Microsoft-Windows-Kernel-Network"),
        ],
    }
}

#[cfg(windows)]
pub use etw::WindowsCollector;

#[cfg(windows)]
pub fn seed_processes() -> Vec<LiveProcess> {
    host::snapshot()
}

#[cfg(windows)]
pub fn enrich_start(pid: u32, exe: &str) -> (String, Option<String>) {
    let path = host::image_path(pid).unwrap_or_else(|| exe.to_string());
    let hash = host::sha256_file(&path);
    (path, hash)
}

#[cfg(windows)]
pub fn pid_alive(pid: u32) -> bool {
    host::pid_alive(pid)
}

#[cfg(windows)]
pub fn process_image(pid: u32) -> Option<String> {
    host::image_path(pid)
}

#[cfg(windows)]
pub fn protect_admin_path(path: &std::path::Path) -> Result<(), String> {
    acl::protect_admin_path(path)
}

#[cfg(windows)]
pub fn admin_path_ok(path: &std::path::Path) -> Result<(), String> {
    acl::admin_path_ok(path)
}

#[cfg(windows)]
pub fn trusted_path_ok(path: &std::path::Path, allow_engine_write: bool) -> Result<(), String> {
    acl::trusted_path_ok(path, allow_engine_write)
}

#[cfg(windows)]
pub fn ensure_engine_account(state_dir: &std::path::Path) -> Result<(), String> {
    engine::ensure_engine_account(state_dir)
}

#[cfg(windows)]
pub fn protect_machine(plain: &[u8]) -> Result<Vec<u8>, String> {
    dpapi::protect(plain)
}

#[cfg(windows)]
pub fn unprotect_machine(blob: &[u8]) -> Result<Vec<u8>, String> {
    dpapi::unprotect(blob)
}

#[cfg(windows)]
pub fn grant_engine_read(path: &std::path::Path) -> Result<(), String> {
    acl::grant_engine_read(path)
}

#[cfg(windows)]
pub fn grant_engine_traverse(path: &std::path::Path) -> Result<(), String> {
    const READ_EXECUTE: u32 = 0x0012_00A9;
    acl::grant_engine_ace(path, READ_EXECUTE, false)
}

#[cfg(windows)]
pub fn grant_engine_modify(path: &std::path::Path) -> Result<(), String> {
    const MODIFY: u32 = 0x0013_01BF;
    acl::grant_engine_ace(path, MODIFY, false)
}

#[cfg(windows)]
pub fn grant_engine_access(
    state_dir: &std::path::Path,
    db: &std::path::Path,
    policy: &std::path::Path,
) -> Result<(), String> {
    acl::grant_engine_access(state_dir, db, policy)
}

#[cfg(windows)]
pub fn stage_engine_executable(state_dir: &std::path::Path) -> Result<std::path::PathBuf, String> {
    engine::stage_engine_executable(state_dir)
}

#[cfg(windows)]
pub fn engine_command(
    exe: &std::path::Path,
    state_dir: &std::path::Path,
) -> Result<std::process::Command, String> {
    engine::engine_command(exe, state_dir)
}

#[cfg(windows)]
pub use engine::{EngineChild, process_is_administrator, spawn_engine};

#[cfg(windows)]
pub use pipe::{PipeStream, connect_client, create_server, create_server_until, pipe_name};

#[cfg(windows)]
pub use service::{run_windows_service, set_service_state_dir};

#[cfg(windows)]
pub fn process_cpu_ms() -> u64 {
    host::process_cpu_ms()
}

#[cfg(not(windows))]
pub struct WindowsCollector;

#[cfg(not(windows))]
impl WindowsCollector {
    pub fn open(_self_pid: u32) -> Result<Self, platform::AdapterError> {
        Err(platform::AdapterError::Unsupported("windows etw"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_never_claim_enforcement() {
        let caps = capabilities();
        for category in [Category::Process, Category::File, Category::Network] {
            assert!(!caps.can_enforce(category));
        }
    }

    #[test]
    fn probe_on_non_windows_is_unsupported() {
        if cfg!(windows) {
            return;
        }
        let probe = probe();
        assert!(!probe.supported);
        assert!(probe.reason.contains("not available"));
    }
}
