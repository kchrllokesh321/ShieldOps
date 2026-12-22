use crate::raw::RawEvent;
use platform::{AdapterError, CapabilitySet, Category, Enforcement};

#[derive(Debug, Clone)]
pub struct Probe {
    pub supported: bool,
    pub reason: String,
}

pub fn probe() -> Probe {
    Probe {
        supported: false,
        reason: "Linux eBPF monitoring is not available on this operating system".into(),
    }
}

pub struct LinuxCollector;

impl LinuxCollector {
    pub fn open() -> Result<Self, AdapterError> {
        Err(AdapterError::Unsupported("linux ebpf"))
    }

    pub fn capabilities_static() -> CapabilitySet {
        let cap = |category| platform::Capability {
            category,
            monitor: None,
            enforcement: Enforcement::Unavailable,
            enforce_mechanism: None,
            note: Some("this stub is the Linux adapter compiled for a non-Linux host".into()),
        };
        CapabilitySet {
            adapter: "linux-ebpf".into(),
            os: std::env::consts::OS.into(),
            capabilities: vec![
                cap(Category::Process),
                cap(Category::File),
                cap(Category::Network),
            ],
        }
    }

    pub fn lost(&self) -> u64 {
        0
    }

    pub fn poll_raw(&mut self) -> Result<Vec<RawEvent>, AdapterError> {
        Ok(Vec::new())
    }
}
