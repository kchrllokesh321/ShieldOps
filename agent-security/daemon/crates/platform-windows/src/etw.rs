//! Real-time ETW session for process, file, and TCP connect observation.
//!
//! The session is observation only. It does not install a WFP filter, a
//! minifilter, or any other blocking hook.

#![cfg(windows)]

use crate::files::FileNames;
use crate::health::{SourceHealth, SourceState, source_start_error};
use crate::host::{dos_path, volume_map};
use crate::network::{
    TCP_ACCEPT_OR_ESTABLISHED_V4, TCP_ACCEPT_OR_ESTABLISHED_V6, TCP_CONNECT_V4, TCP_CONNECT_V6,
    decode_connect,
};
use crate::normalize::Observation;
use crate::queue::{BoundedQueue, EVENT_QUEUE_CAP, POLL_BATCH};
use events::{EventKind, OperationResult};
use platform::AdapterError;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_RECORD, EVENT_TRACE_CONTROL_QUERY,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, PROPERTY_DATA_DESCRIPTOR, ProcessTrace,
    StartTraceW, TdhGetProperty, TdhGetPropertySize, WNODE_FLAG_TRACED_GUID,
};
use windows::core::{GUID, PCWSTR, PWSTR};

const SESSION: &str = "ShieldOpsAgentObs";
const PROVIDER_PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const PROVIDER_FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
const PROVIDER_NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);

const KEYWORD_PROCESS: u64 = 0x10;
const KEYWORD_FILE: u64 = 0x10 | 0x20 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800 | 0x1000;
const KEYWORD_NETWORK: u64 = 0x10 | 0x20;

const FILE_NAME_CREATE: u16 = 10;
const FILE_NAME_DELETE: u16 = 11;
const FILE_CREATE: u16 = 12;
const FILE_CLOSE: u16 = 14;
const FILE_READ: u16 = 15;
const FILE_WRITE: u16 = 16;
const FILE_SET_DELETE: u16 = 18;
const FILE_DELETE_PATH: u16 = 26;
const FILE_RENAME_PATH: u16 = 27;
const FILE_CREATE_NEW: u16 = 30;

struct Shared {
    queue: BoundedQueue<Observation>,
    files: std::sync::Mutex<FileNames>,
    volumes: Vec<(String, String)>,
    self_pid: u32,
    dropped: AtomicU64,
    malformed: AtomicU64,
    unresolved: AtomicU64,
    stop: AtomicBool,
}

pub struct WindowsCollector {
    shared: Arc<Shared>,
    session: CONTROLTRACE_HANDLE,
    trace: PROCESSTRACE_HANDLE,
    thread: Option<JoinHandle<()>>,
    _logger: Vec<u16>,
    props: Vec<u8>,
    health: SourceHealth,
    session_lost: u64,
}

impl WindowsCollector {
    pub fn open(self_pid: u32) -> Result<Self, AdapterError> {
        let mut props = property_buffer();
        stop_session(&mut props);
        let session = start_session(&mut props).map_err(|code| {
            AdapterError::Io(std::io::Error::other(source_start_error("session", code)))
        })?;

        let mut health = SourceHealth::pending();
        enable(session, &PROVIDER_PROCESS, KEYWORD_PROCESS, "process").inspect_err(|_| {
            let _ = stop_handle(session, &mut props);
        })?;
        health.process = SourceState::Running;
        enable(session, &PROVIDER_FILE, KEYWORD_FILE, "file").inspect_err(|_| {
            let _ = stop_handle(session, &mut props);
        })?;
        health.file = SourceState::Running;
        enable(session, &PROVIDER_NETWORK, KEYWORD_NETWORK, "network").inspect_err(|_| {
            let _ = stop_handle(session, &mut props);
        })?;
        health.network = SourceState::Running;

        let shared = Arc::new(Shared {
            queue: BoundedQueue::new(EVENT_QUEUE_CAP),
            files: std::sync::Mutex::new(FileNames::default()),
            volumes: volume_map(),
            self_pid,
            dropped: AtomicU64::new(0),
            malformed: AtomicU64::new(0),
            unresolved: AtomicU64::new(0),
            stop: AtomicBool::new(false),
        });

        let mut logger: Vec<u16> = SESSION.encode_utf16().chain(std::iter::once(0)).collect();
        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: PWSTR(logger.as_mut_ptr()),
            Anonymous1: windows::Win32::System::Diagnostics::Etw::EVENT_TRACE_LOGFILEW_0 {
                ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
            },
            Anonymous2: windows::Win32::System::Diagnostics::Etw::EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(on_event),
            },
            Context: Arc::as_ptr(&shared) as *mut std::ffi::c_void,
            ..Default::default()
        };

        let trace = unsafe { OpenTraceW(&mut logfile) };
        if trace.Value == u64::MAX {
            let _ = stop_handle(session, &mut props);
            return Err(AdapterError::Io(std::io::Error::other(
                "OpenTraceW failed; the ETW session was stopped",
            )));
        }

        let thread = thread::Builder::new()
            .name("shieldops-etw".into())
            .spawn(move || {
                let _status = unsafe { ProcessTrace(&[trace], None, None) };
            })
            .map_err(AdapterError::Io)?;

        Ok(WindowsCollector {
            shared,
            session,
            trace,
            thread: Some(thread),
            _logger: logger,
            props,
            health,
            session_lost: 0,
        })
    }

    pub fn health(&self) -> &SourceHealth {
        &self.health
    }

    pub fn poll(&mut self) -> Result<Vec<Observation>, AdapterError> {
        if self.thread.as_ref().is_some_and(|t| t.is_finished())
            && !self.shared.stop.load(Ordering::SeqCst)
        {
            self.health.process = SourceState::Failed;
            self.health.file = SourceState::Failed;
            self.health.network = SourceState::Failed;
            return Err(AdapterError::Io(std::io::Error::other(
                "ETW consumer thread stopped; monitoring is not healthy",
            )));
        }
        self.refresh_loss();
        Ok(self.shared.queue.pop_batch(POLL_BATCH))
    }

    pub fn lost(&self) -> u64 {
        self.session_lost + self.shared.dropped.load(Ordering::SeqCst)
    }

    pub fn malformed(&self) -> u64 {
        self.shared.malformed.load(Ordering::SeqCst)
    }

    pub fn unresolved_files(&self) -> u64 {
        self.shared.unresolved.load(Ordering::SeqCst)
    }

    fn refresh_loss(&mut self) {
        let mut props = property_buffer();
        let name: Vec<u16> = SESSION.encode_utf16().chain(std::iter::once(0)).collect();
        let status = unsafe {
            ControlTraceW(
                self.session,
                PCWSTR(name.as_ptr()),
                props.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        if status.is_ok() {
            let header = unsafe { &*props.as_ptr().cast::<EVENT_TRACE_PROPERTIES>() };
            self.session_lost = u64::from(header.EventsLost)
                + u64::from(header.LogBuffersLost)
                + u64::from(header.RealTimeBuffersLost);
        }
    }
}

impl Drop for WindowsCollector {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        unsafe {
            let _ = CloseTrace(self.trace);
        }
        let _ = stop_handle(self.session, &mut self.props);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn enable(
    session: CONTROLTRACE_HANDLE,
    provider: &GUID,
    keyword: u64,
    name: &str,
) -> Result<(), AdapterError> {
    let status = unsafe { EnableTraceEx2(session, provider, 1, 4, keyword, 0, 0, None) };
    if status.is_ok() {
        Ok(())
    } else {
        Err(AdapterError::Io(std::io::Error::other(source_start_error(
            name, status.0,
        ))))
    }
}

fn property_buffer() -> Vec<u8> {
    let name_bytes = (SESSION.len() + 1) * 2;
    let len = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + name_bytes + 2;
    let mut buf = vec![0u8; len];
    let props = unsafe { &mut *buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>() };
    props.Wnode.BufferSize = len as u32;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 1;
    props.BufferSize = 64;
    props.MinimumBuffers = 8;
    props.MaximumBuffers = 64;
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.FlushTimer = 1;
    props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    let name: Vec<u16> = SESSION.encode_utf16().chain(std::iter::once(0)).collect();
    let offset = props.LoggerNameOffset as usize;
    for (i, unit) in name.iter().enumerate() {
        let at = offset + i * 2;
        buf[at] = unit.to_le_bytes()[0];
        buf[at + 1] = unit.to_le_bytes()[1];
    }
    buf
}

fn start_session(props: &mut [u8]) -> Result<CONTROLTRACE_HANDLE, u32> {
    let mut handle = CONTROLTRACE_HANDLE::default();
    let name: Vec<u16> = SESSION.encode_utf16().chain(std::iter::once(0)).collect();
    let status = unsafe {
        StartTraceW(
            &mut handle,
            PCWSTR(name.as_ptr()),
            props.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
        )
    };
    if status.is_ok() {
        Ok(handle)
    } else if status.0 == 183 {
        stop_session(props);
        let status = unsafe {
            StartTraceW(
                &mut handle,
                PCWSTR(name.as_ptr()),
                props.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            )
        };
        if status.is_ok() {
            Ok(handle)
        } else {
            Err(status.0)
        }
    } else {
        Err(status.0)
    }
}

fn stop_session(props: &mut [u8]) {
    let name: Vec<u16> = SESSION.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name.as_ptr()),
            props.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

fn stop_handle(handle: CONTROLTRACE_HANDLE, props: &mut [u8]) -> WIN32_ERROR {
    let name: Vec<u16> = SESSION.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        ControlTraceW(
            handle,
            PCWSTR(name.as_ptr()),
            props.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            EVENT_TRACE_CONTROL_STOP,
        )
    }
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let record = unsafe { &*record };
    if record.UserContext.is_null() {
        return;
    }
    let shared = unsafe { &*(record.UserContext as *const Shared) };
    if shared.stop.load(Ordering::Relaxed) {
        return;
    }
    if let Err(()) = handle_record(shared, record) {
        shared.malformed.fetch_add(1, Ordering::Relaxed);
    }
}

fn handle_record(shared: &Shared, record: &EVENT_RECORD) -> Result<(), ()> {
    let provider = record.EventHeader.ProviderId;
    let id = record.EventHeader.EventDescriptor.Id;
    if provider == PROVIDER_PROCESS {
        return handle_process(shared, record, id);
    }
    if provider == PROVIDER_FILE {
        return handle_file(shared, record, id);
    }
    if provider == PROVIDER_NETWORK {
        return handle_network(shared, record, id);
    }
    Ok(())
}

fn handle_process(shared: &Shared, record: &EVENT_RECORD, id: u16) -> Result<(), ()> {
    if id == 1 {
        let pid = prop_u32(record, "ProcessID").ok_or(())?;
        if pid == shared.self_pid {
            return Ok(());
        }
        let ppid = prop_u32(record, "ParentProcessID").unwrap_or(0);
        let start = prop_u64(record, "CreateTime").unwrap_or(0);
        let image = prop_string(record, "ImageName").unwrap_or_default();
        let exe = dos_path(&image, &shared.volumes);
        push(
            shared,
            Observation::ProcessStart {
                pid,
                ppid,
                start_time: start,
                exe,
                argv: Vec::new(),
                sha256: None,
            },
        );
        return Ok(());
    }
    if id == 2 {
        let pid = prop_u32(record, "ProcessID").ok_or(())?;
        if pid == shared.self_pid {
            return Ok(());
        }
        let start = prop_u64(record, "CreateTime").unwrap_or(0);
        let image = prop_string(record, "ImageName").unwrap_or_default();
        push(
            shared,
            Observation::ProcessStop {
                pid,
                start_time: start,
                exe: dos_path(&image, &shared.volumes),
            },
        );
    }
    Ok(())
}

fn handle_file(shared: &Shared, record: &EVENT_RECORD, id: u16) -> Result<(), ()> {
    let pid = record.EventHeader.ProcessId;
    if pid == shared.self_pid {
        return Ok(());
    }
    let key = prop_u64(record, "FileKey").unwrap_or(0);
    let object = prop_u64(record, "FileObject").unwrap_or(0);
    let named = prop_string(record, "FileName")
        .or_else(|| prop_string(record, "FilePath"))
        .map(|p| dos_path(&p, &shared.volumes));
    let cached = shared
        .files
        .lock()
        .ok()
        .and_then(|files| files.lookup(key, object).map(str::to_string));

    // RenamePath carries the destination. Keep the previous path as the source.
    if id != FILE_RENAME_PATH
        && let Some(path) = named.as_ref()
        && let Ok(mut files) = shared.files.lock()
    {
        if key != 0 {
            files.remember_key(key, path.clone());
        }
        if object != 0 {
            files.remember_object(object, path.clone());
        }
    }

    let path = if id == FILE_RENAME_PATH {
        cached.clone().or(named.clone())
    } else {
        named.clone().or(cached)
    };

    let kind = match id {
        FILE_READ => Some((EventKind::FileRead, OperationResult::Succeeded)),
        FILE_WRITE => Some((EventKind::FileWrite, OperationResult::Succeeded)),
        FILE_CREATE_NEW => Some((EventKind::FileCreate, OperationResult::Succeeded)),
        FILE_SET_DELETE => Some((EventKind::FileDelete, OperationResult::Attempted)),
        FILE_DELETE_PATH | FILE_NAME_DELETE => {
            Some((EventKind::FileDelete, OperationResult::Succeeded))
        }
        FILE_RENAME_PATH => Some((EventKind::FileRename, OperationResult::Succeeded)),
        FILE_NAME_CREATE | FILE_CREATE | FILE_CLOSE => None,
        _ => None,
    };

    if (id == FILE_CLOSE || id == FILE_NAME_DELETE)
        && let Ok(mut files) = shared.files.lock()
    {
        if id == FILE_CLOSE {
            files.forget_object(object);
        }
        if id == FILE_NAME_DELETE {
            files.forget_key(key);
        }
    }

    let Some((kind, result)) = kind else {
        return Ok(());
    };
    let Some(path) = path else {
        shared.unresolved.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    };
    if !crate::paths::path_is_watched(&path) {
        return Ok(());
    }
    let target = if kind == EventKind::FileRename {
        named.clone()
    } else {
        None
    };
    push(
        shared,
        Observation::File {
            pid,
            kind,
            path,
            target_path: target,
            result,
            resolved: true,
        },
    );
    Ok(())
}

fn handle_network(shared: &Shared, record: &EVENT_RECORD, id: u16) -> Result<(), ()> {
    let ipv6 = matches!(id, TCP_CONNECT_V6 | TCP_ACCEPT_OR_ESTABLISHED_V6);
    let result = match id {
        TCP_CONNECT_V4 | TCP_CONNECT_V6 => OperationResult::Attempted,
        TCP_ACCEPT_OR_ESTABLISHED_V4 | TCP_ACCEPT_OR_ESTABLISHED_V6 => OperationResult::Succeeded,
        // Event 17 is a failed connect. Its template is not the connect layout
        // and may omit the process id, so it is not decoded as a connect.
        _ => return Ok(()),
    };
    if record.UserData.is_null() || record.UserDataLength == 0 {
        return Err(());
    }
    let payload = unsafe {
        std::slice::from_raw_parts(record.UserData.cast::<u8>(), record.UserDataLength as usize)
    };
    let decoded = decode_connect(payload, ipv6).map_err(|_| ())?;
    if decoded.pid == shared.self_pid {
        return Ok(());
    }
    push(
        shared,
        Observation::Connect {
            pid: decoded.pid,
            ip: decoded.dest,
            port: decoded.port,
            result,
        },
    );
    Ok(())
}

fn push(shared: &Shared, obs: Observation) {
    if !shared.queue.push(obs) {
        shared.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

fn prop_bytes(record: &EVENT_RECORD, name: &str) -> Option<Vec<u8>> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let desc = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: wide.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut size = 0u32;
    let status = unsafe { TdhGetPropertySize(record, None, &[desc], &mut size) };
    if status != 0 || size == 0 || size > 64 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let status = unsafe { TdhGetProperty(record, None, &[desc], &mut buf) };
    if status != 0 {
        return None;
    }
    Some(buf)
}

fn prop_u32(record: &EVENT_RECORD, name: &str) -> Option<u32> {
    let bytes = prop_bytes(record, name)?;
    let raw: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

fn prop_u64(record: &EVENT_RECORD, name: &str) -> Option<u64> {
    let bytes = prop_bytes(record, name)?;
    if bytes.len() >= 8 {
        let raw: [u8; 8] = bytes.get(..8)?.try_into().ok()?;
        return Some(u64::from_le_bytes(raw));
    }
    prop_u32(record, name).map(u64::from)
}

fn prop_string(record: &EVENT_RECORD, name: &str) -> Option<String> {
    let bytes = prop_bytes(record, name)?;
    if bytes.len() >= 2 && bytes.len() % 2 == 0 {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|u| *u != 0)
            .collect();
        let text = String::from_utf16_lossy(&units);
        if !text.is_empty() {
            return Some(text);
        }
    }
    let text = String::from_utf8_lossy(&bytes)
        .trim_end_matches('\0')
        .to_string();
    if text.is_empty() { None } else { Some(text) }
}
