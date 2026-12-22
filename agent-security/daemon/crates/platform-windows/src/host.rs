//! Windows process, path, and privilege helpers. Observation only.

#![cfg(windows)]

use crate::paths::{display_path, nt_to_dos};
use crate::procs::{LiveProcess, filetime_u64};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, PSID, SECURITY_MAX_SID_SIZE,
    SID_IDENTIFIER_AUTHORITY, WinBuiltinAdministratorsSid,
};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{PCWSTR, PWSTR};

const STILL_ACTIVE: u32 = 259;
const HASH_LIMIT: u64 = 32 * 1024 * 1024;

pub fn elevated() -> bool {
    unsafe { administrators_member() }.unwrap_or(false)
}

unsafe fn administrators_member() -> windows::core::Result<bool> {
    let mut sid = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sid_len = sid.len() as u32;
    unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            None,
            Some(PSID(sid.as_mut_ptr().cast())),
            &mut sid_len,
        )?;
        let mut member = windows::core::BOOL(0);
        CheckTokenMembership(None, PSID(sid.as_mut_ptr().cast()), &mut member)?;
        Ok(member.as_bool())
    }
}

pub fn pid_alive(pid: u32) -> bool {
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let mut code = 0u32;
        let ok = GetExitCodeProcess(handle, &mut code).is_ok();
        let _ = CloseHandle(handle);
        ok && code == STILL_ACTIVE
    }
}

pub fn process_cpu_ms() -> u64 {
    unsafe {
        let handle = windows::Win32::System::Threading::GetCurrentProcess();
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        if GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user).is_err() {
            return 0;
        }
        let ticks = filetime_u64(kernel.dwLowDateTime, kernel.dwHighDateTime)
            + filetime_u64(user.dwLowDateTime, user.dwHighDateTime);
        ticks / 10_000
    }
}

pub fn volume_map() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = vec![0u16; 512];
        let n = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
        if n == 0 {
            continue;
        }
        let device = String::from_utf16_lossy(&buf)
            .trim_end_matches('\0')
            .to_string();
        if !device.is_empty() {
            out.push((device, drive));
        }
    }
    out
}

pub fn image_path(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(handle);
        if ok.is_err() || len == 0 {
            return None;
        }
        Some(display_path(&String::from_utf16_lossy(
            &buf[..len as usize],
        )))
    }
}

pub fn start_time(pid: u32) -> Option<u64> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let ok = GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user);
        let _ = CloseHandle(handle);
        if ok.is_err() {
            return None;
        }
        Some(filetime_u64(created.dwLowDateTime, created.dwHighDateTime))
    }
}

pub fn snapshot() -> Vec<LiveProcess> {
    let volumes = volume_map();
    let mut out = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return out;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                if pid != 0 {
                    let exe = image_path(pid).unwrap_or_else(|| {
                        let name = String::from_utf16_lossy(&entry.szExeFile)
                            .trim_end_matches('\0')
                            .to_string();
                        nt_to_dos(&name, &volumes)
                    });
                    out.push(LiveProcess {
                        pid,
                        ppid: entry.th32ParentProcessID,
                        start_time: start_time(pid).unwrap_or(0),
                        exe,
                        exited: false,
                    });
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    out
}

pub fn sha256_file(path: &str) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > HASH_LIMIT {
        return None;
    }
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

pub fn dos_path(raw: &str, volumes: &[(String, String)]) -> String {
    nt_to_dos(raw, volumes)
}

#[allow(dead_code)]
fn _keep_handle(_: HANDLE) {}

// SID authority import kept so the security feature set is explicit if the
// well-known SID helper changes shape across windows crate releases.
#[allow(dead_code)]
fn _sid_authority() -> SID_IDENTIFIER_AUTHORITY {
    SID_IDENTIFIER_AUTHORITY::default()
}
