//! Authenticated local named pipes for the collector and the administrator.

#![cfg(windows)]

use std::io::{self, Read, Write};
use std::path::Path;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE, FlushFileBuffers, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    NAMED_PIPE_MODE, PIPE_NOWAIT, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    SetNamedPipeHandleState, WaitNamedPipeW,
};
use windows::core::PCWSTR;

pub struct PipeStream {
    handle: HANDLE,
    server: bool,
}

unsafe impl Send for PipeStream {}

impl PipeStream {
    pub fn client_pid(&self) -> Result<u32, String> {
        let mut pid = 0u32;
        unsafe {
            GetNamedPipeClientProcessId(self.handle, &mut pid)
                .map_err(|e| format!("GetNamedPipeClientProcessId failed: {e}"))?;
        }
        Ok(pid)
    }
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read = 0u32;
        unsafe {
            ReadFile(self.handle, Some(buf), Some(&mut read), None)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        Ok(read as usize)
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut written = 0u32;
        unsafe {
            WriteFile(self.handle, Some(buf), Some(&mut written), None)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        unsafe {
            FlushFileBuffers(self.handle).map_err(|e| io::Error::other(e.to_string()))?;
        }
        Ok(())
    }
}

impl Drop for PipeStream {
    fn drop(&mut self) {
        unsafe {
            if self.server {
                let _ = DisconnectNamedPipe(self.handle);
            }
            let _ = CloseHandle(self.handle);
        }
    }
}

pub fn pipe_name(state_dir: &Path, role: &str) -> String {
    let mut hash = 0u64;
    for byte in state_dir.to_string_lossy().bytes() {
        hash = hash.wrapping_mul(16777619) ^ u64::from(byte);
    }
    format!(r"\\.\pipe\shieldops-{role}-{hash:x}")
}

pub fn create_server(name: &str, allow_engine: bool) -> Result<PipeStream, String> {
    create_server_until(name, allow_engine, || false)
}

pub fn create_server_until(
    name: &str,
    allow_engine: bool,
    stop: impl Fn() -> bool,
) -> Result<PipeStream, String> {
    let descriptor = security_descriptor(allow_engine)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    let wide = wide_str(name);
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(wide.as_ptr()),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT,
            1,
            64 * 1024,
            64 * 1024,
            0,
            Some(&attributes),
        )
    };
    unsafe {
        let _ = windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(
            descriptor.0,
        )));
    }
    if handle == INVALID_HANDLE_VALUE {
        return Err(format!("CreateNamedPipeW failed for {name}"));
    }
    loop {
        if stop() {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err("pipe wait stopped".into());
        }
        let connected = unsafe { ConnectNamedPipe(handle, None) };
        match connected {
            Ok(()) => break,
            Err(err) => {
                let code = err.code().0 as u32 & 0xffff;
                // ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, ERROR_NO_DATA
                if code == ERROR_PIPE_CONNECTED.0 {
                    break;
                }
                if code == 232 {
                    break;
                }
                if code == 536 {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return Err(format!("ConnectNamedPipe failed: {err}"));
            }
        }
    }
    let blocking = PIPE_WAIT;
    unsafe {
        let _ = SetNamedPipeHandleState(handle, Some(&blocking as *const _), None, None);
    }
    Ok(PipeStream {
        handle,
        server: true,
    })
}

pub fn connect_client(name: &str) -> Result<PipeStream, String> {
    let wide = wide_str(name);
    unsafe {
        let _ = WaitNamedPipeW(PCWSTR(wide.as_ptr()), 200);
    }
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0 | GENERIC_WRITE.0,
            FILE_SHARE_MODE(0),
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .map_err(|e| format!("cannot open {name}: {e}"))?;
    Ok(PipeStream {
        handle,
        server: false,
    })
}

fn security_descriptor(allow_engine: bool) -> Result<PSECURITY_DESCRIPTOR, String> {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    if allow_engine {
        let sid = crate::engine::engine_sid()?;
        sddl.push_str(&format!("(A;;GA;;;{})", sid_string(&sid)?));
    }
    let wide = wide_str(&sddl);
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
        .map_err(|e| format!("pipe security descriptor failed: {e}"))?;
    }
    Ok(descriptor)
}

fn sid_string(sid: &[u8]) -> Result<String, String> {
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::PSID;
    let mut text = PWSTR::null();
    unsafe {
        ConvertSidToStringSidW(PSID(sid.as_ptr() as *mut _), &mut text)
            .map_err(|e| format!("ConvertSidToStringSidW failed: {e}"))?;
        let mut len = 0usize;
        while *text.0.add(len) != 0 {
            len += 1;
        }
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(text.0, len));
        let _ = windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(
            text.0 as *mut _,
        )));
        Ok(value)
    }
}

use windows::core::PWSTR;

fn wide_str(value: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

const _: NAMED_PIPE_MODE = PIPE_WAIT;
