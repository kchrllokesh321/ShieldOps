//! Userspace loader for the observation-only eBPF programs.

use crate::raw::{RawEvent, decode_event};
use aya::maps::{Array, HashMap, MapData, RingBuf};
use aya::programs::TracePoint;
use aya::{Ebpf, EbpfLoader};
use platform::{AdapterError, Capability, CapabilitySet, Category, Enforcement};
use std::fs;
use std::path::Path;

const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/monitor.bpf.o"));

/// Result of checking whether this host can load the collector.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Probe {
    pub supported: bool,
    pub reason: String,
    pub kernel: String,
    pub btf: bool,
    pub tracefs: bool,
    pub effective_caps: String,
}

pub fn probe() -> Probe {
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_else(|_| "unknown".into())
        .trim()
        .to_string();
    let btf = Path::new("/sys/kernel/btf/vmlinux").exists();
    let tracefs = Path::new("/sys/kernel/tracing/events").exists()
        || Path::new("/sys/kernel/debug/tracing/events").exists();
    let caps = effective_caps();
    let privileged = caps_include(&caps, 39) || uid_is_root(); // CAP_BPF = 39
    let reason = if !tracefs {
        "tracefs is not mounted or not readable; mount tracefs and retry".into()
    } else if !privileged {
        "loading eBPF programs needs root or CAP_BPF and CAP_PERFMON".into()
    } else {
        "kernel and privileges look sufficient; load is attempted at start".into()
    };
    Probe {
        supported: tracefs && privileged,
        reason,
        kernel,
        btf,
        tracefs,
        effective_caps: caps,
    }
}

fn uid_is_root() -> bool {
    fs::read_to_string("/proc/self/status").ok().and_then(|s| {
        s.lines()
            .find(|l| l.starts_with("Uid:"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|u| u.parse::<u32>().ok())
    }) == Some(0)
}

fn effective_caps() -> String {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("CapEff:"))
                .map(|l| l.trim().to_string())
        })
        .unwrap_or_else(|| "CapEff: unknown".into())
}

fn caps_include(line: &str, bit: u32) -> bool {
    let hex = line.split_whitespace().last().unwrap_or("0");
    u64::from_str_radix(hex, 16)
        .map(|v| v & (1 << bit) != 0)
        .unwrap_or(false)
}

/// One attached tracepoint and whether the kernel accepted it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AttachReport {
    pub program: String,
    pub tracepoint: String,
    pub attached: bool,
    pub detail: String,
}

pub struct LinuxCollector {
    ebpf: Ebpf,
    ring: RingBuf<MapData>,
    pub attaches: Vec<AttachReport>,
    pub lost_seen: u64,
}

impl LinuxCollector {
    /// Load programs, publish tracepoint offsets, and attach every probe that exists.
    /// A missing optional tracepoint is recorded and monitoring continues.
    pub fn open(self_tgid: u32) -> Result<Self, AdapterError> {
        let probe = probe();
        if !probe.tracefs {
            return Err(AdapterError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                probe.reason,
            )));
        }
        let mut ebpf = EbpfLoader::new().load(OBJECT).map_err(|e| {
            AdapterError::Io(std::io::Error::other(format!("load eBPF object: {e}")))
        })?;

        let offsets = read_offsets(self_tgid)?;
        {
            let map = ebpf.map_mut("CONFIG").ok_or_else(|| missing("CONFIG"))?;
            let mut array: Array<_, [u8; OFFSET_BYTES]> = Array::try_from(map).map_err(map_err)?;
            array
                .set(0, &offsets, 0)
                .map_err(|e| AdapterError::Io(std::io::Error::other(e.to_string())))?;
        }
        let programs = [
            ("on_fork", "sched", "sched_process_fork", true),
            ("on_exec", "sched", "sched_process_exec", true),
            ("on_exit", "sched", "sched_process_exit", true),
            ("on_open", "syscalls", "sys_enter_open", false),
            ("on_openat", "syscalls", "sys_enter_openat", false),
            ("on_openat2", "syscalls", "sys_enter_openat2", false),
            ("on_unlink", "syscalls", "sys_enter_unlink", false),
            ("on_unlinkat", "syscalls", "sys_enter_unlinkat", false),
            ("on_rename", "syscalls", "sys_enter_rename", false),
            ("on_renameat", "syscalls", "sys_enter_renameat", false),
            ("on_renameat2", "syscalls", "sys_enter_renameat2", false),
            ("on_connect", "syscalls", "sys_enter_connect", false),
        ];
        let mut attaches = Vec::new();
        for (program, category, name, required) in programs {
            let result = attach(&mut ebpf, program, category, name);
            let (attached, detail) = match result {
                Ok(()) => (true, "attached".into()),
                Err(e) => (false, e.chars().take(240).collect()),
            };
            if required && !attached {
                return Err(AdapterError::Io(std::io::Error::other(format!(
                    "required tracepoint {category}/{name} failed: {detail}"
                ))));
            }
            attaches.push(AttachReport {
                program: program.into(),
                tracepoint: format!("{category}/{name}"),
                attached,
                detail,
            });
        }

        seed_parents(&mut ebpf)?;

        let map = ebpf.take_map("EVENTS").ok_or_else(|| missing("EVENTS"))?;
        let ring = RingBuf::try_from(map).map_err(map_err)?;
        Ok(LinuxCollector {
            ebpf,
            ring,
            attaches,
            lost_seen: 0,
        })
    }

    pub fn capabilities(&self) -> CapabilitySet {
        let attached = |prefix: &str| {
            self.attaches
                .iter()
                .any(|a| a.attached && a.tracepoint.contains(prefix))
        };
        let file_ok = attached("sys_enter_open");
        let net_ok = attached("sys_enter_connect");
        CapabilitySet {
            adapter: "linux-ebpf".into(),
            os: "linux".into(),
            capabilities: vec![
                Capability {
                    category: Category::Process,
                    monitor: Some("ebpf-tracepoint".into()),
                    enforcement: Enforcement::Unavailable,
                    enforce_mechanism: None,
                    note: Some(
                        "sched_process_fork/exec/exit; observation only, nothing is blocked".into(),
                    ),
                },
                Capability {
                    category: Category::File,
                    monitor: file_ok.then(|| "ebpf-tracepoint".into()),
                    enforcement: Enforcement::Unavailable,
                    enforce_mechanism: None,
                    note: Some(
                        "open/openat/openat2/unlink/rename when the path contains a watched marker; not every file operation".into(),
                    ),
                },
                Capability {
                    category: Category::Network,
                    monitor: net_ok.then(|| "ebpf-tracepoint".into()),
                    enforcement: Enforcement::Unavailable,
                    enforce_mechanism: None,
                    note: Some(
                        "TCP/UDP connect attempts with an IP destination; DNS, listen, and unix sockets are not collected".into(),
                    ),
                },
            ],
        }
    }

    /// Read up to `POLL_BATCH` ring-buffer records. Does not block.
    ///
    /// The monitor checks the stop file, the loss counter, and the status file
    /// between batches. Draining an unbounded backlog in one call delayed those
    /// checks until every queued record had been written to SQLite.
    pub fn poll_raw(&mut self) -> Result<Vec<RawEvent>, AdapterError> {
        let mut out = Vec::new();
        let mut taken = 0usize;
        while taken < POLL_BATCH {
            let Some(item) = self.ring.next() else {
                break;
            };
            taken += 1;
            let bytes: &[u8] = &item;
            if let Some(ev) = decode_event(bytes)
                && ev.kind != 0
            {
                out.push(ev);
            }
        }
        self.lost_seen = self.read_lost()?;
        Ok(out)
    }

    pub fn lost(&mut self) -> u64 {
        self.read_lost().unwrap_or(self.lost_seen)
    }

    fn read_lost(&mut self) -> Result<u64, AdapterError> {
        let map = self.ebpf.map_mut("LOST").ok_or_else(|| missing("LOST"))?;
        let array: Array<_, u64> = Array::try_from(map).map_err(map_err)?;
        array
            .get(&0, 0)
            .map_err(|e| AdapterError::Io(std::io::Error::other(e.to_string())))
    }

    pub fn set_parent(&mut self, pid: u32, ppid: u32) -> Result<(), AdapterError> {
        let map = self.ebpf.map_mut("PPIDS").ok_or_else(|| missing("PPIDS"))?;
        let mut parents: HashMap<_, u32, u32> = HashMap::try_from(map).map_err(map_err)?;
        parents
            .insert(&pid, &ppid, 0)
            .map_err(|e| AdapterError::Io(std::io::Error::other(e.to_string())))
    }
}

const OFFSET_BYTES: usize = 27 * 4;

/// Records consumed from the ring before the collector returns to its control loop.
const POLL_BATCH: usize = 256;

fn missing(name: &'static str) -> AdapterError {
    AdapterError::Io(std::io::Error::other(format!("eBPF map {name} missing")))
}

fn map_err(e: aya::maps::MapError) -> AdapterError {
    AdapterError::Io(std::io::Error::other(e.to_string()))
}

fn attach(ebpf: &mut Ebpf, program: &str, category: &str, name: &str) -> Result<(), String> {
    let prog = ebpf
        .program_mut(program)
        .ok_or_else(|| format!("program {program} missing from object"))?;
    let tp: &mut TracePoint = prog.try_into().map_err(|e| format!("{e}"))?;
    tp.load().map_err(|e| format!("verifier: {e}"))?;
    tp.attach(category, name)
        .map_err(|e| format!("attach: {e}"))?;
    Ok(())
}

fn seed_parents(ebpf: &mut Ebpf) -> Result<(), AdapterError> {
    let map = ebpf.map_mut("PPIDS").ok_or_else(|| missing("PPIDS"))?;
    let mut parents: HashMap<_, u32, u32> = HashMap::try_from(map).map_err(map_err)?;
    let Ok(entries) = fs::read_dir("/proc") else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if let Some(ppid) = read_ppid(pid) {
            let _ = parents.insert(&pid, &ppid, 0);
        }
    }
    Ok(())
}

pub fn linux_ppid(pid: u32) -> Option<u32> {
    read_ppid(pid)
}
pub fn linux_start_time_ns(pid: u32) -> Option<u64> {
    read_start_time_ns(pid)
}
pub fn linux_exe(pid: u32) -> Option<String> {
    read_exe(pid)
}
pub fn linux_argv(pid: u32) -> Vec<String> {
    read_argv(pid)
}
pub fn linux_cwd(pid: u32) -> Option<String> {
    read_cwd(pid)
}

pub fn read_ppid(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // comm may contain spaces and parentheses; ppid is the field after the last ')'.
    let rest = stat.rsplit_once(')')?.1;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse().ok()
}

/// Start time in nanoseconds since boot, from /proc/<pid>/stat field 22.
pub fn read_start_time_ns(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.rsplit_once(')')?.1;
    let ticks: u64 = rest.split_whitespace().nth(19)?.parse().ok()?;
    let hz = 100u64; // USER_HZ is 100 on the architectures this phase supports.
    Some(ticks.saturating_mul(1_000_000_000 / hz))
}

pub fn read_exe(pid: u32) -> Option<String> {
    fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

pub fn read_argv(pid: u32) -> Vec<String> {
    let Ok(bytes) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return Vec::new();
    };
    bytes
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

pub fn read_cwd(pid: u32) -> Option<String> {
    fs::read_link(format!("/proc/{pid}/cwd"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

fn trace_root() -> &'static str {
    if Path::new("/sys/kernel/tracing/events").exists() {
        "/sys/kernel/tracing/events"
    } else {
        "/sys/kernel/debug/tracing/events"
    }
}

fn field_offset(category: &str, event: &str, field: &str) -> u32 {
    let path = format!("{}/{}/{}/format", trace_root(), category, event);
    let Ok(text) = fs::read_to_string(&path) else {
        return u32::MAX;
    };
    parse_field_offset(&text, field).unwrap_or(u32::MAX)
}

/// Parse one `field:… name; offset:N;` line from a tracefs format file.
pub fn parse_field_offset(format: &str, field: &str) -> Option<u32> {
    for line in format.lines() {
        let line = line.trim();
        if !line.starts_with("field:") {
            continue;
        }
        // The field name is the last token before ';', possibly with [N] or a pointer star.
        let Some((decl, rest)) = line.split_once(';') else {
            continue;
        };
        let name = decl
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_start_matches('*')
            .split('[')
            .next()
            .unwrap_or("");
        if name != field {
            continue;
        }
        let offset = rest
            .split(';')
            .find_map(|part| part.trim().strip_prefix("offset:"))?;
        return offset.trim().parse().ok();
    }
    None
}

fn read_offsets(self_tgid: u32) -> Result<[u8; OFFSET_BYTES], AdapterError> {
    let vals = [
        field_offset("sched", "sched_process_exec", "filename"),
        field_offset("sched", "sched_process_exec", "pid"),
        field_offset("sched", "sched_process_fork", "parent_pid"),
        field_offset("sched", "sched_process_fork", "child_pid"),
        field_offset("sched", "sched_process_exit", "pid"),
        field_offset("syscalls", "sys_enter_open", "filename"),
        field_offset("syscalls", "sys_enter_open", "flags"),
        field_offset("syscalls", "sys_enter_openat", "filename"),
        field_offset("syscalls", "sys_enter_openat", "flags"),
        field_offset("syscalls", "sys_enter_openat2", "filename"),
        field_offset("syscalls", "sys_enter_openat2", "how"),
        field_offset("syscalls", "sys_enter_unlink", "pathname"),
        field_offset("syscalls", "sys_enter_unlinkat", "pathname"),
        field_offset("syscalls", "sys_enter_unlinkat", "flag"),
        field_offset("syscalls", "sys_enter_rename", "oldname"),
        field_offset("syscalls", "sys_enter_rename", "newname"),
        field_offset("syscalls", "sys_enter_renameat", "oldname"),
        field_offset("syscalls", "sys_enter_renameat", "newname"),
        field_offset("syscalls", "sys_enter_renameat2", "oldname"),
        field_offset("syscalls", "sys_enter_renameat2", "newname"),
        field_offset("syscalls", "sys_enter_connect", "uservaddr"),
        field_offset("syscalls", "sys_enter_connect", "addrlen"),
        self_tgid,
    ];
    let (pidns_dev, pidns_ino) = pid_namespace_id();
    let extra = [
        pidns_dev as u32,
        (pidns_dev >> 32) as u32,
        pidns_ino as u32,
        (pidns_ino >> 32) as u32,
    ];
    if vals[0] == u32::MAX || vals[2] == u32::MAX || vals[4] == u32::MAX {
        return Err(AdapterError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "cannot read sched tracepoint formats; monitoring needs permission to read tracefs",
        )));
    }
    let mut out = [0u8; OFFSET_BYTES];
    for (i, v) in vals.iter().chain(extra.iter()).enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    Ok(out)
}

fn pid_namespace_id() -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    match fs::metadata("/proc/self/ns/pid") {
        Ok(meta) => (meta.dev(), meta.ino()),
        Err(_) => (0, 0),
    }
}

/// Drop syscalls the policy engine does not need. The collector does not call this.
pub fn apply_engine_seccomp() -> Result<(), String> {
    const DENY: &[u32] = &[
        101, // ptrace
        165, // mount
        166, // umount2
        167, // swapon
        168, // swapoff
        169, // reboot
        175, // init_module
        176, // delete_module
        246, // kexec_load
        298, // perf_event_open
        304, // open_by_handle_at
        311, // process_vm_writev
        313, // finit_module
        320, // kexec_file_load
        321, // bpf
        323, // userfaultfd
    ];
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err("PR_SET_NO_NEW_PRIVS failed".into());
        }
    }
    let mut filter = Vec::with_capacity(DENY.len() + 4);
    // Load architecture and refuse anything other than x86_64.
    filter.push(stmt(0x20, 4));
    filter.push(jump(0x15, 1, 0, 0xC000_003E));
    filter.push(stmt(0x06, 0x8000_0000)); // SECCOMP_RET_KILL_PROCESS
    filter.push(stmt(0x20, 0)); // load syscall number
    for (index, nr) in DENY.iter().enumerate() {
        let remaining = DENY.len() - index;
        // If this syscall matches, skip the rest of the compares and the allow, then errno.
        filter.push(jump(0x15, remaining as u8, 0, *nr));
    }
    filter.push(stmt(0x06, 0x7fff_0000)); // SECCOMP_RET_ALLOW
    filter.push(stmt(0x06, 0x0005_0000 | libc::EPERM as u32)); // SECCOMP_RET_ERRNO
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as libc::c_ulong,
            &prog as *const libc::sock_fprog as libc::c_ulong,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err("seccomp filter was not installed".into());
    }
    Ok(())
}

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// UID of the process on the other end of a connected Unix socket.
pub fn peer_uid(stream: &std::os::unix::net::UnixStream) -> Result<u32, String> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err("SO_PEERCRED failed".into());
    }
    Ok(cred.uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXEC: &str = "\
	field:__data_loc char[] filename;\toffset:8;\tsize:4;\tsigned:0;\n\
	field:pid_t pid;\toffset:12;\tsize:4;\tsigned:1;\n";

    #[test]
    fn parses_tracefs_offsets() {
        assert_eq!(parse_field_offset(EXEC, "filename"), Some(8));
        assert_eq!(parse_field_offset(EXEC, "pid"), Some(12));
        assert_eq!(parse_field_offset(EXEC, "missing"), None);
    }

    #[test]
    fn unprivileged_probe_does_not_panic() {
        let p = probe();
        assert!(!p.kernel.is_empty());
    }
}
