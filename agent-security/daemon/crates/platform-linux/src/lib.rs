//! Linux observation adapter.
//!
//! On Linux this crate loads observation-only eBPF tracepoint programs and turns
//! ring-buffer records into [`events::Event`]s. It never blocks a process and it
//! never installs an enforcement hook. On other operating systems the adapter
//! reports that live monitoring is unavailable.

pub mod raw;

#[cfg(target_os = "linux")]
mod linux;

pub use raw::{EVENT_SIZE, RawEvent, decode_event};

#[cfg(target_os = "linux")]
pub use linux::{
    LinuxCollector, Probe, apply_engine_seccomp, linux_argv, linux_cwd, linux_exe, linux_ppid,
    linux_start_time_ns, peer_uid, probe,
};

#[cfg(not(target_os = "linux"))]
mod stub;

#[cfg(not(target_os = "linux"))]
pub use stub::{LinuxCollector, Probe, probe};

/// Markers mirrored from the eBPF path filter. Documented as incomplete: a file
/// operation whose path contains none of these strings is not collected.
pub const WATCHED_MARKERS: &[&str] = &[
    ".ssh",
    ".aws",
    ".env",
    ".gnupg",
    ".kube",
    ".docker",
    ".netrc",
    "git-credentials",
    "gcloud",
    ".azure",
    ".bashrc",
    ".zshrc",
    ".profile",
    "autostart",
    "shieldops-agent",
    "LaunchAgents",
];

pub fn path_is_watched(path: &str) -> bool {
    WATCHED_MARKERS.iter().any(|m| path.contains(m))
}
