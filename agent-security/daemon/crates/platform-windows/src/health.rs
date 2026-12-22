//! Collector health. A required source that fails is not reported as healthy.

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    Pending,
    Running,
    Failed,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SourceHealth {
    pub process: SourceState,
    pub file: SourceState,
    pub network: SourceState,
}

impl SourceHealth {
    pub fn pending() -> Self {
        SourceHealth {
            process: SourceState::Pending,
            file: SourceState::Pending,
            network: SourceState::Pending,
        }
    }

    pub fn all_running() -> Self {
        SourceHealth {
            process: SourceState::Running,
            file: SourceState::Running,
            network: SourceState::Running,
        }
    }

    /// Monitoring is healthy only when every required source is running.
    pub fn healthy(&self) -> bool {
        self.process == SourceState::Running
            && self.file == SourceState::Running
            && self.network == SourceState::Running
    }
}

/// Map a Win32 status from session start or provider enable to a stable reason.
pub fn permission_failure(code: u32) -> bool {
    // ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD
    code == 5 || code == 1314
}

pub fn source_start_error(source: &str, code: u32) -> String {
    if permission_failure(code) {
        format!(
            "{source} ETW subscription failed with Windows error {code}: administrator rights or SeSystemProfilePrivilege are required"
        )
    } else {
        format!("{source} ETW subscription failed with Windows error {code}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_failed_source_is_not_healthy() {
        let mut health = SourceHealth::all_running();
        health.file = SourceState::Failed;
        assert!(!health.healthy());
        assert!(SourceHealth::all_running().healthy());
    }

    #[test]
    fn access_denied_is_a_permission_failure() {
        assert!(permission_failure(5));
        assert!(source_start_error("file", 5).contains("administrator"));
        assert!(!permission_failure(87));
    }
}
