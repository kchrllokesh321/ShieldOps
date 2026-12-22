//! Dedicated Windows account for the policy engine.
//!
//! The password is stored only in an administrator-owned file. The engine
//! process is started with that account and is not an Administrator.

#![cfg(windows)]

use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::NetworkManagement::NetManagement::{
    NERR_UserExists, NetUserAdd, NetUserSetInfo, UF_DONT_EXPIRE_PASSWD, UF_NORMAL_ACCOUNT,
    UF_SCRIPT, USER_INFO_1, USER_INFO_1003, USER_PRIV_USER,
};
use windows::Win32::Security::{
    LOGON32_LOGON_BATCH, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LogonUserW,
    LookupAccountNameW, SID_NAME_USE,
};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessAsUserW, PROCESS_INFORMATION, STARTUPINFOW,
};
use windows::core::{PCWSTR, PWSTR};

pub const ENGINE_ACCOUNT: &str = "ShieldOpsEngine";

pub fn ensure_engine_account(state_dir: &Path) -> Result<(), String> {
    let password = load_or_create_password(state_dir)?;
    let mut name = wide_str(ENGINE_ACCOUNT);
    let mut pass = wide_str(&password);
    let info = USER_INFO_1 {
        usri1_name: PWSTR(name.as_mut_ptr()),
        usri1_password: PWSTR(pass.as_mut_ptr()),
        usri1_priv: USER_PRIV_USER,
        usri1_flags: UF_SCRIPT
            | UF_DONT_EXPIRE_PASSWD
            | windows::Win32::NetworkManagement::NetManagement::USER_ACCOUNT_FLAGS(
                UF_NORMAL_ACCOUNT,
            ),
        ..Default::default()
    };
    let status = unsafe { NetUserAdd(PCWSTR::null(), 1, &info as *const _ as *const u8, None) };
    if status != 0 && status != NERR_UserExists {
        return Err(format!("NetUserAdd failed: {status}"));
    }
    if status == NERR_UserExists {
        let update = USER_INFO_1003 {
            usri1003_password: PWSTR(pass.as_mut_ptr()),
        };
        let updated = unsafe {
            NetUserSetInfo(
                PCWSTR::null(),
                PCWSTR(name.as_ptr()),
                1003,
                &update as *const _ as *const u8,
                None,
            )
        };
        if updated != 0 {
            return Err(format!("NetUserSetInfo failed: {updated}"));
        }
    }
    crate::acl::protect_admin_path(&cred_path(state_dir))?;
    let _ = engine_sid()?;
    Ok(())
}

pub fn engine_sid() -> Result<Vec<u8>, String> {
    let name = wide_str(ENGINE_ACCOUNT);
    let mut sid_len = 0u32;
    let mut domain_len = 0u32;
    let mut use_kind = SID_NAME_USE::default();
    unsafe {
        let _ = LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(name.as_ptr()),
            None,
            &mut sid_len,
            None,
            &mut domain_len,
            &mut use_kind,
        );
    }
    if sid_len == 0 {
        return Err("ShieldOpsEngine account is missing".into());
    }
    let mut sid = vec![0u8; sid_len as usize];
    let mut domain = vec![0u16; domain_len as usize];
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(name.as_ptr()),
            Some(windows::Win32::Security::PSID(sid.as_mut_ptr() as *mut _)),
            &mut sid_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut use_kind,
        )
        .map_err(|e| format!("LookupAccountNameW failed: {e}"))?;
    }
    sid.truncate(sid_len as usize);
    Ok(sid)
}

pub fn stage_engine_executable(state_dir: &Path) -> Result<PathBuf, String> {
    let source = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = state_dir.join("bin");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    crate::acl::protect_admin_path(&dir)?;
    let dest = dir.join("shieldops-agent.exe");
    std::fs::copy(&source, &dest).map_err(|e| e.to_string())?;
    crate::acl::protect_admin_path(&dest)?;
    crate::acl::grant_engine_ace(&dir, 0x0012_00A9, true)?;
    crate::acl::grant_engine_ace(&dest, 0x0012_00A9, false)?;
    Ok(dest)
}

pub fn engine_command(exe: &Path, state_dir: &Path) -> Result<Command, String> {
    let _ = (exe, state_dir);
    Err("Windows engine processes are started with the engine account token".into())
}

pub struct EngineChild {
    process: HANDLE,
    pid: u32,
}

impl EngineChild {
    pub fn id(&self) -> u32 {
        self.pid
    }

    pub fn try_wait(&mut self) -> Result<Option<u32>, String> {
        let mut code = 0u32;
        unsafe {
            windows::Win32::System::Threading::GetExitCodeProcess(self.process, &mut code)
                .map_err(|e| e.to_string())?;
        }
        if code == 259 {
            Ok(None)
        } else {
            Ok(Some(code))
        }
    }

    pub fn kill(&mut self) -> Result<(), String> {
        unsafe {
            windows::Win32::System::Threading::TerminateProcess(self.process, 1)
                .map_err(|e| e.to_string())
        }
    }

    pub fn wait(&mut self) -> Result<(), String> {
        while self.try_wait()?.is_none() {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        Ok(())
    }
}

impl Drop for EngineChild {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.process);
        }
    }
}

pub fn spawn_engine(exe: &Path, args: &[String], state_dir: &Path) -> Result<EngineChild, String> {
    enable_launch_privileges()?;
    let password = std::fs::read_to_string(cred_path(state_dir)).map_err(|e| e.to_string())?;
    let token = logon(password.trim())?;
    let mut command = format!("\"{}\"", exe.display());
    for arg in args {
        command.push(' ');
        command.push_str(&quote(arg));
    }
    let mut command_wide: Vec<u16> = command.encode_utf16().chain(std::iter::once(0)).collect();
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    let spawned = unsafe {
        CreateProcessAsUserW(
            Some(token),
            PCWSTR::null(),
            Some(PWSTR(command_wide.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_NO_WINDOW,
            None,
            PCWSTR::null(),
            &startup,
            &mut info,
        )
    };
    unsafe {
        let _ = CloseHandle(token);
        if spawned.is_ok() {
            let _ = CloseHandle(info.hThread);
        }
    }
    spawned.map_err(|e| format!("starting engine as {ENGINE_ACCOUNT} failed: {e}"))?;
    Ok(EngineChild {
        process: info.hProcess,
        pid: info.dwProcessId,
    })
}

pub fn process_is_administrator(pid: u32) -> Result<bool, String> {
    use windows::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, PSID, SECURITY_MAX_SID_SIZE,
        WinBuiltinAdministratorsSid,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_INFORMATION,
    };
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid)
            .map_err(|e| format!("OpenProcess failed: {e}"))?;
        let mut token = HANDLE::default();
        let opened = OpenProcessToken(process, windows::Win32::Security::TOKEN_QUERY, &mut token);
        let _ = CloseHandle(process);
        opened.map_err(|e| format!("OpenProcessToken failed: {e}"))?;
        let mut sid = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut sid_len = sid.len() as u32;
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            None,
            Some(PSID(sid.as_mut_ptr().cast())),
            &mut sid_len,
        )
        .map_err(|e| e.to_string())?;
        let mut member = windows::core::BOOL(0);
        let checked = CheckTokenMembership(Some(token), PSID(sid.as_mut_ptr().cast()), &mut member);
        let _ = CloseHandle(token);
        checked.map_err(|e| e.to_string())?;
        Ok(member.as_bool())
    }
}

fn enable_launch_privileges() -> Result<(), String> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
        SE_ASSIGNPRIMARYTOKEN_NAME, SE_INCREASE_QUOTA_NAME, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .map_err(|e| format!("OpenProcessToken failed: {e}"))?;
        let result = (|| {
            for name in [SE_ASSIGNPRIMARYTOKEN_NAME, SE_INCREASE_QUOTA_NAME] {
                let mut luid = LUID::default();
                LookupPrivilegeValueW(PCWSTR::null(), name, &mut luid)
                    .map_err(|e| format!("LookupPrivilegeValueW failed: {e}"))?;
                let privileges = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    Privileges: [LUID_AND_ATTRIBUTES {
                        Luid: luid,
                        Attributes: SE_PRIVILEGE_ENABLED,
                    }],
                };
                AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None)
                    .map_err(|e| format!("AdjustTokenPrivileges failed: {e}"))?;
                let err = windows::Win32::Foundation::GetLastError();
                if err.0 != 0 {
                    return Err(format!(
                        "cannot enable the privilege required to start the engine: {}",
                        err.0
                    ));
                }
            }
            Ok(())
        })();
        let _ = CloseHandle(token);
        result
    }
}

fn logon(password: &str) -> Result<HANDLE, String> {
    let user = wide_str(ENGINE_ACCOUNT);
    let domain = wide_str(".");
    let pass = wide_str(password);
    let mut token = HANDLE::default();
    let interactive = unsafe {
        LogonUserW(
            PCWSTR(user.as_ptr()),
            PCWSTR(domain.as_ptr()),
            PCWSTR(pass.as_ptr()),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    };
    if interactive.is_ok() {
        return Ok(token);
    }
    unsafe {
        LogonUserW(
            PCWSTR(user.as_ptr()),
            PCWSTR(domain.as_ptr()),
            PCWSTR(pass.as_ptr()),
            LOGON32_LOGON_BATCH,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
        .map_err(|e| format!("LogonUserW failed: {e}"))?;
    }
    Ok(token)
}

fn load_or_create_password(state_dir: &Path) -> Result<String, String> {
    let path = cred_path(state_dir);
    if let Ok(existing) = std::fs::read_to_string(&path)
        && !existing.trim().is_empty()
    {
        return Ok(existing.trim().to_string());
    }
    let password = format!("Sh1eld!{}", uuid::Uuid::now_v7().simple());
    std::fs::write(&path, &password).map_err(|e| e.to_string())?;
    Ok(password)
}

fn cred_path(state_dir: &Path) -> PathBuf {
    state_dir.join("engine.cred")
}

fn quote(arg: &str) -> String {
    if arg.contains(' ') {
        format!("\"{arg}\"")
    } else {
        arg.to_string()
    }
}

fn wide_str(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}
