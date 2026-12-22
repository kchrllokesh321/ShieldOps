//! Process identity keyed by PID and creation FILETIME.
//!
//! Windows reuses PIDs. A late exit for an earlier process must not remove the
//! process that currently holds that PID.

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveProcess {
    pub pid: u32,
    pub ppid: u32,
    /// Creation time as a Windows FILETIME: 100 ns intervals since 1601-01-01 UTC.
    pub start_time: u64,
    pub exe: String,
    pub exited: bool,
}

#[derive(Debug, Default)]
pub struct ProcessIndex {
    current: HashMap<u32, LiveProcess>,
}

impl ProcessIndex {
    pub fn seed(&mut self, procs: impl IntoIterator<Item = LiveProcess>) {
        for proc in procs {
            self.current.insert(proc.pid, proc);
        }
    }

    /// Record a start. A new creation time replaces the previous holder of the PID.
    pub fn start(&mut self, proc: LiveProcess) {
        self.current.insert(proc.pid, proc);
    }

    /// Record an exit. Returns false when the exit belongs to an earlier process
    /// that reused this PID, or when the PID was never seen.
    pub fn stop(&mut self, pid: u32, start_time: u64) -> bool {
        match self.current.get_mut(&pid) {
            Some(live) if start_time == 0 || live.start_time == start_time => {
                live.exited = true;
                true
            }
            _ => false,
        }
    }

    pub fn get(&self, pid: u32) -> Option<&LiveProcess> {
        self.current.get(&pid).filter(|p| !p.exited)
    }

    pub fn get_including_exited(&self, pid: u32) -> Option<&LiveProcess> {
        self.current.get(&pid)
    }
}

/// FILETIME is stored as the raw 64-bit value. It is not a Linux boot-time counter.
pub fn filetime_u64(low: u32, high: u32) -> u64 {
    (u64::from(high) << 32) | u64::from(low)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, start: u64, exe: &str) -> LiveProcess {
        LiveProcess {
            pid,
            ppid: 1,
            start_time: start,
            exe: exe.into(),
            exited: false,
        }
    }

    #[test]
    fn pid_reuse_keeps_the_new_process() {
        let mut index = ProcessIndex::default();
        index.start(proc(40, 100, "old.exe"));
        assert!(index.stop(40, 100));
        index.start(proc(40, 200, "new.exe"));
        assert!(!index.stop(40, 100));
        let live = index.get(40).expect("new process");
        assert_eq!(live.start_time, 200);
        assert_eq!(live.exe, "new.exe");
    }

    #[test]
    fn filetime_packs_high_and_low() {
        assert_eq!(filetime_u64(1, 2), (2u64 << 32) | 1);
    }
}
