//! Windows service dispatcher for the observation supervisor.
//!
//! The service process stays in the foreground until the service control
//! manager asks it to stop. A collector crash returns a non-zero exit so the
//! service can restart.

#![cfg(windows)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerW, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows::core::PCWSTR;

const SERVICE_NAME: &str = "ShieldOpsAgent";

static STOP: AtomicBool = AtomicBool::new(false);
static STATUS: AtomicIsize = AtomicIsize::new(0);
static STATE_DIR: OnceLock<PathBuf> = OnceLock::new();
static mut WORK: Option<fn() -> i32> = None;

pub fn set_service_state_dir(path: &Path) {
    let _ = STATE_DIR.set(path.to_path_buf());
}

pub fn run_windows_service(work: fn() -> i32) -> Result<(), String> {
    STOP.store(false, Ordering::SeqCst);
    unsafe {
        WORK = Some(work);
    }
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: windows::core::PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .map_err(|err| format!("service run must be started by the service control manager: {err}"))
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows::core::PWSTR) {
    let name = wide(SERVICE_NAME);
    let handle = match unsafe { RegisterServiceCtrlHandlerW(PCWSTR(name.as_ptr()), Some(handler)) }
    {
        Ok(handle) => handle,
        Err(_) => return,
    };
    STATUS.store(handle.0 as isize, Ordering::SeqCst);
    report(SERVICE_START_PENDING, 0, 1);
    report(SERVICE_RUNNING, SERVICE_ACCEPT_STOP, 0);
    let code = unsafe { WORK.map(|work| work()).unwrap_or(1) };
    report_stopped(code);
}

unsafe extern "system" fn handler(control: u32) {
    if control != SERVICE_CONTROL_STOP {
        return;
    }
    STOP.store(true, Ordering::SeqCst);
    if let Some(dir) = STATE_DIR.get() {
        let _ = std::fs::write(dir.join("monitor.stop"), b"stop\n");
    }
    report(SERVICE_STOP_PENDING, 0, 1);
}

fn report(state: SERVICE_STATUS_CURRENT_STATE, accept: u32, checkpoint: u32) {
    let handle = SERVICE_STATUS_HANDLE(STATUS.load(Ordering::SeqCst) as *mut core::ffi::c_void);
    if handle.is_invalid() {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accept,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: 3000,
    };
    let _ = unsafe { SetServiceStatus(handle, &status) };
}

fn report_stopped(code: i32) {
    let handle = SERVICE_STATUS_HANDLE(STATUS.load(Ordering::SeqCst) as *mut core::ffi::c_void);
    if handle.is_invalid() {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: SERVICE_STOPPED,
        dwControlsAccepted: 0,
        dwWin32ExitCode: if code == 0 { 0 } else { 1 },
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    let _ = unsafe { SetServiceStatus(handle, &status) };
}

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain(Some(0)).collect()
}
