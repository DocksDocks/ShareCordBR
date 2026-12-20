use crate::discord::{DiscordInstallation, TargetMode, collect_routing_targets};
use crate::log_watcher::{DualLogTailer, StreamSplitter};
use crate::route_table::{AdapterStats, RouteController, query_adapter_stats, query_uplink_mtu};
use crate::routes::{
    IpPrefix, RoutingMode, exclude_peer_ip, extend_excluding_peer_ip, full_mode_prefixes,
    invalidate_dns_cache, resolve_discord_hosts_cached_for, resolve_single_host_bounded_v4_first,
    split_base_prefixes,
};
use crate::settings::{
    SingBoxAssets, atomic_replace_file, atomic_replace_file_with_budget, read_file_retry,
    unique_temp_path,
};
use crate::singbox::{
    ProbeInboundConfig, TUN_INTERFACE_NAME, build_singbox_config, inject_probe_inbound,
    serialize_singbox_config_bytes, serialize_wg_probe_config_bytes,
    validate_config_bytes_with_singbox, verify_and_lock_singbox, verify_singbox_binary,
};
use crate::wireguard::WireGuardConfig;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const STDERR_RING_CAP: usize = 64;
const STDERR_LINE_MAX_CHARS: usize = 240;
const STDERR_READ_CAP_BYTES: usize = 4096;
const PEER_DNS_TTL: Duration = Duration::from_secs(60);
const DEFAULT_PEER_DNS_TIMEOUT: Duration = Duration::from_millis(1500);
const DIAG_DNS_TIMEOUT: Duration = Duration::from_millis(2000);
const DAEMON_THREAD_STACK_BYTES: usize = 256 * 1024;

static RUN_ID_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub active: bool,
    pub pid: u32,
    #[serde(default)]
    pub run_id: String,
    pub mode: String,
    pub active_stream_routes: usize,
    #[serde(default)]
    pub active_camera_routes: usize,
    #[serde(default)]
    pub extra_media_routes: usize,
    pub endpoint: String,
    pub error: Option<String>,
    pub updated_unix_ms: u64,
    #[serde(default)]
    pub wg_e2e_ok: Option<bool>,
    #[serde(default)]
    pub wg_e2e_rtt_ms: Option<u32>,
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn next_run_id(started_ms: u64) -> String {
    let seq = RUN_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}-{started_ms}-{seq}", std::process::id())
}

pub fn runtime_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("runtime")
}

pub fn status_file_path(data_dir: &Path) -> PathBuf {
    runtime_dir(data_dir).join("daemon-status.json")
}

pub fn daemon_diag_log_path(data_dir: &Path) -> PathBuf {
    runtime_dir(data_dir).join("daemon-diag.txt")
}

fn write_daemon_diag_log(
    data_dir: &Path,
    lines: &[String],
    stderr_buf: Option<&Arc<Mutex<VecDeque<String>>>>,
) {
    let path = daemon_diag_log_path(data_dir);
    let mut out = String::with_capacity(2048);
    for line in lines {
        out.push_str(line);
        out.push('\n');
    }
    if let Some(buf) = stderr_buf
        && let Ok(guard) = buf.lock()
        && !guard.is_empty()
    {
        out.push_str("--- sing-box stderr (tail) ---\n");
        for line in guard.iter() {
            out.push_str(line);
            out.push('\n');
        }
    }
    let tmp = unique_temp_path(&path);
    if let Err(e) = fs::write(&tmp, out.as_bytes()) {
        if e.kind() == std::io::ErrorKind::NotFound {
            let _ = fs::create_dir_all(runtime_dir(data_dir));
            if fs::write(&tmp, out.as_bytes()).is_err() {
                return;
            }
        } else {
            return;
        }
    }
    if atomic_replace_file(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

pub fn stop_signal_path(data_dir: &Path) -> PathBuf {
    runtime_dir(data_dir).join("stop.signal")
}

pub fn probe_signal_path(data_dir: &Path) -> PathBuf {
    runtime_dir(data_dir).join("probe.signal")
}

pub fn stop_run_signal_path(data_dir: &Path, run_id: &str) -> PathBuf {
    if run_id.is_empty() {
        stop_signal_path(data_dir)
    } else {
        runtime_dir(data_dir).join(format!("stop.{run_id}.signal"))
    }
}

pub fn runtime_config_path(data_dir: &Path) -> PathBuf {
    runtime_dir(data_dir).join("sing-box.json")
}

pub fn runtime_run_config_path(data_dir: &Path, run_id: &str) -> PathBuf {
    if run_id.is_empty() {
        runtime_config_path(data_dir)
    } else {
        runtime_dir(data_dir).join(format!("sing-box.{run_id}.json"))
    }
}

pub fn runtime_routes_path(data_dir: &Path) -> PathBuf {
    runtime_dir(data_dir).join("daemon-routes.json")
}

fn scrub_and_remove_file(path: &Path) {
    let Ok(mut file) = fs::OpenOptions::new().read(true).write(true).open(path) else {
        if let Err(e) = fs::remove_file(path)
            && e.kind() != std::io::ErrorKind::NotFound
        {}
        return;
    };
    if let Ok(meta) = file.metadata() {
        let mut remaining = meta.len().min(256 * 1024) as usize;
        let zeros = [0u8; 4096];
        while remaining > 0 {
            let chunk = remaining.min(zeros.len());
            if file.write_all(&zeros[..chunk]).is_err() {
                break;
            }
            remaining -= chunk;
        }
    }
    drop(file);
    let _ = fs::remove_file(path);
}

fn read_and_scrub_file(path: &Path) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut file = match fs::OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                let _ = fs::remove_file(path);
            }
            return Err(e);
        }
    };
    let mut bytes = Zeroizing::new(Vec::with_capacity(4096));
    let read_res = file.read_to_end(&mut bytes);
    let scrub_len = bytes.len().min(256 * 1024);
    if scrub_len > 0 && file.seek(SeekFrom::Start(0)).is_ok() {
        let zeros = [0u8; 4096];
        let mut remaining = scrub_len;
        while remaining > 0 {
            let chunk = remaining.min(zeros.len());
            if file.write_all(&zeros[..chunk]).is_err() {
                break;
            }
            remaining -= chunk;
        }
    }
    drop(file);
    let _ = fs::remove_file(path);
    read_res?;
    Ok(bytes)
}

/// Cleans stale runtime files assuming caller already verified no daemon is active.
pub fn cleanup_stale_runtime_unchecked(data_dir: &Path) {
    let rt = runtime_dir(data_dir);
    if let Ok(entries) = fs::read_dir(&rt) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if (s.starts_with("sing-box") && s.ends_with(".json"))
                || (s.starts_with("daemon-routes") && s.ends_with(".json"))
                || (s.starts_with("stop") && s.ends_with(".signal"))
                || s == "probe.signal"
            {
                let p = entry.path();
                if s.starts_with("sing-box") {
                    scrub_and_remove_file(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
}

pub fn cleanup_stale_runtime(data_dir: &Path) {
    if !read_daemon_status(data_dir).is_some_and(|s| s.active) {
        cleanup_stale_runtime_unchecked(data_dir);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaemonStatusRead {
    Ok(DaemonStatus),
    Missing,
    TransientError,
}

pub fn try_read_daemon_status(data_dir: &Path) -> DaemonStatusRead {
    let path = status_file_path(data_dir);
    let raw = match read_file_retry(&path, Duration::from_millis(180)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return DaemonStatusRead::Missing,
        Err(_) => return DaemonStatusRead::TransientError,
    };
    let parsed = match serde_json::from_slice::<DaemonStatus>(&raw) {
        Ok(status) => status,
        Err(_) => {
            // Brief single retry in case of a mid-write/AV hiccup returning truncated content.
            thread::sleep(Duration::from_millis(20));
            let retry_raw = match read_file_retry(&path, Duration::from_millis(80)) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return DaemonStatusRead::Missing;
                }
                Err(_) => return DaemonStatusRead::TransientError,
            };
            match serde_json::from_slice::<DaemonStatus>(&retry_raw) {
                Ok(status) => status,
                Err(_) => return DaemonStatusRead::TransientError,
            }
        }
    };
    let mut status = parsed;
    if status.active && !is_daemon_process_alive(status.pid, &status.run_id) {
        status.active = false;
    }
    DaemonStatusRead::Ok(status)
}

pub fn read_daemon_status(data_dir: &Path) -> Option<DaemonStatus> {
    match try_read_daemon_status(data_dir) {
        DaemonStatusRead::Ok(status) => Some(status),
        DaemonStatusRead::Missing | DaemonStatusRead::TransientError => None,
    }
}

struct StatusWriter {
    dir: PathBuf,
    status_path: PathBuf,
    buf: Vec<u8>,
}

impl StatusWriter {
    fn new(data_dir: &Path) -> Self {
        let dir = runtime_dir(data_dir);
        let status_path = dir.join("daemon-status.json");
        Self {
            dir,
            status_path,
            buf: Vec::with_capacity(256),
        }
    }

    fn write(&mut self, status: &DaemonStatus) {
        self.buf.clear();
        if serde_json::to_writer(&mut self.buf, status).is_err() {
            return;
        }
        let tmp = unique_temp_path(&self.status_path);
        if let Err(e) = fs::write(&tmp, &self.buf) {
            if e.kind() == std::io::ErrorKind::NotFound {
                let _ = fs::create_dir_all(&self.dir);
                if fs::write(&tmp, &self.buf).is_err() {
                    return;
                }
            } else {
                return;
            }
        }
        if atomic_replace_file_with_budget(&tmp, &self.status_path, Duration::from_millis(250))
            .is_err()
        {
            let _ = fs::remove_file(&tmp);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn make_status(
    active: bool,
    pid: u32,
    run_id: String,
    mode: String,
    active_stream_routes: usize,
    extra_media_routes: usize,
    endpoint: String,
    error: Option<String>,
) -> DaemonStatus {
    DaemonStatus {
        active,
        pid,
        run_id,
        mode,
        active_stream_routes,
        active_camera_routes: 0,
        extra_media_routes,
        endpoint,
        error,
        updated_unix_ms: unix_ms(),
        wg_e2e_ok: None,
        wg_e2e_rtt_ms: None,
    }
}

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0u32;
    let res = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    unsafe { CloseHandle(token) };
    res != 0 && elevation.TokenIsElevated != 0
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

#[cfg(windows)]
pub fn is_process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return false;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let mut code = 0u32;
    let ok = unsafe { GetExitCodeProcess(handle, &mut code) };
    unsafe { CloseHandle(handle) };
    ok != 0 && code == STILL_ACTIVE as u32
}

#[cfg(not(windows))]
pub fn is_process_alive(_pid: u32) -> bool {
    false
}

/// Checks if the elevated tunnel daemon PID is alive, handling Standard-User over-the-shoulder
/// UAC (`ERROR_ACCESS_DENIED`) safely by confirming the `ShareCordBR` adapter still exists so a
/// recycled system PID after a crash never causes a false positive.
#[cfg(windows)]
pub fn is_daemon_process_alive(pid: u32, run_id: &str) -> bool {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, GetLastError, STILL_ACTIVE,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if !run_id.is_empty() && win_ipc::is_alive_event_present_for_run(run_id) {
        return true;
    }
    if pid == 0 {
        return false;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        let err = unsafe { GetLastError() };
        return err == ERROR_ACCESS_DENIED && query_adapter_stats(TUN_INTERFACE_NAME).is_some();
    }
    let mut code = 0u32;
    let ok = unsafe { GetExitCodeProcess(handle, &mut code) };
    unsafe { CloseHandle(handle) };
    ok != 0 && code == STILL_ACTIVE as u32
}

#[cfg(not(windows))]
pub fn is_daemon_process_alive(_pid: u32, _run_id: &str) -> bool {
    false
}

#[cfg(windows)]
mod win_ipc {
    use core::ffi::c_void;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
        FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
        FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING, ReadDirectoryChangesW,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateMutexW, GetCurrentProcess, OpenEventW, OpenProcessToken, SetEvent,
    };

    const EVENT_MODIFY_STATE: u32 = 0x0002;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    fn wide_z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    fn current_user_sid_string() -> Option<String> {
        let mut token: HANDLE = core::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
            || token.is_null()
        {
            return None;
        }
        let mut needed: u32 = 0;
        let _ =
            unsafe { GetTokenInformation(token, TokenUser, core::ptr::null_mut(), 0, &mut needed) };
        if needed == 0 || needed > 4096 {
            unsafe { CloseHandle(token) };
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        unsafe { CloseHandle(token) };
        if ok == 0 {
            return None;
        }
        let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut sid_str_ptr: *mut u16 = core::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(tu.User.Sid, &mut sid_str_ptr) } == 0
            || sid_str_ptr.is_null()
        {
            return None;
        }
        let mut len = 0usize;
        while unsafe { *sid_str_ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { core::slice::from_raw_parts(sid_str_ptr, len) };
        let out = String::from_utf16_lossy(slice);
        unsafe { LocalFree(sid_str_ptr as *mut c_void) };
        Some(out)
    }

    struct SecurityDescGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SecurityDescGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn build_medium_integrity_sd() -> Option<SecurityDescGuard> {
        // Grant Medium-integrity UI (including over-the-shoulder Standard Users in the session)
        // access to signal/wait on High-integrity daemon events.
        let sddl = if let Some(sid) = current_user_sid_string() {
            format!("D:(A;;GA;;;{sid})(A;;GA;;;IU)(A;;GA;;;BA)S:(ML;;NW;;;ME)")
        } else {
            "D:(A;;GA;;;AU)(A;;GA;;;BA)S:(ML;;NW;;;ME)".to_owned()
        };
        let sddl_w = wide_z(&sddl);
        let mut sd: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            None
        } else {
            Some(SecurityDescGuard(sd))
        }
    }

    pub struct OwnedHandle(pub HANDLE);
    unsafe impl Send for OwnedHandle {}
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
                self.0 = core::ptr::null_mut();
            }
        }
    }

    pub fn create_shared_event(name: &str, manual_reset: bool) -> Option<OwnedHandle> {
        let name_w = wide_z(name);
        let sd_guard = build_medium_integrity_sd();
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: core::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_guard.as_ref().map_or(core::ptr::null_mut(), |g| g.0),
            bInheritHandle: 0,
        };
        let sa_ptr = if sd_guard.is_some() {
            &mut sa as *mut _
        } else {
            core::ptr::null_mut()
        };
        let h = unsafe { CreateEventW(sa_ptr, i32::from(manual_reset), 0, name_w.as_ptr()) };
        if h.is_null() {
            None
        } else {
            Some(OwnedHandle(h))
        }
    }

    pub fn signal_named_event(name: &str) {
        let name_w = wide_z(name);
        let h = unsafe { OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, 0, name_w.as_ptr()) };
        if !h.is_null() {
            unsafe {
                let _ = SetEvent(h);
                CloseHandle(h);
            }
        }
    }

    pub fn is_named_event_present(name: &str) -> bool {
        let name_w = wide_z(name);
        let h = unsafe { OpenEventW(SYNCHRONIZE, 0, name_w.as_ptr()) };
        if h.is_null() {
            false
        } else {
            unsafe { CloseHandle(h) };
            true
        }
    }

    pub fn is_alive_event_present_for_run(run_id: &str) -> bool {
        const PREFIX: &str = r"Local\ShareCordBR-Alive-";
        let mut stack_buf = [0u16; 128];
        let mut len = 0usize;
        let mut fits = true;
        for unit in PREFIX.encode_utf16().chain(run_id.encode_utf16()) {
            if len >= stack_buf.len() - 1 {
                fits = false;
                break;
            }
            stack_buf[len] = unit;
            len += 1;
        }
        if fits {
            stack_buf[len] = 0;
            let h = unsafe { OpenEventW(SYNCHRONIZE, 0, stack_buf.as_ptr()) };
            if h.is_null() {
                false
            } else {
                unsafe { CloseHandle(h) };
                true
            }
        } else {
            is_named_event_present(&alive_event_name_for_run(run_id))
        }
    }

    pub fn reset_event(h: &OwnedHandle) {
        if !h.0.is_null() {
            unsafe {
                let _ = windows_sys::Win32::System::Threading::ResetEvent(h.0);
            }
        }
    }

    pub fn try_acquire_daemon_mutex() -> Option<OwnedHandle> {
        let name_w = wide_z(r"Local\ShareCordBR-TunnelDaemon");
        let h = unsafe { CreateMutexW(core::ptr::null(), 0, name_w.as_ptr()) };
        if h.is_null() {
            return None;
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(h) };
            return None;
        }
        Some(OwnedHandle(h))
    }

    pub struct DirWatcher {
        dir_handle: OwnedHandle,
        event: OwnedHandle,
        ov: Box<OVERLAPPED>,
        buf: Box<[u8; 256]>,
        pending: bool,
    }

    impl DirWatcher {
        pub fn new(path: &Path) -> Option<Self> {
            let path_w = wide_z(&path.to_string_lossy());
            let dh = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    FILE_LIST_DIRECTORY,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    core::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                    core::ptr::null_mut(),
                )
            };
            const INVALID: HANDLE = -1isize as HANDLE;
            if dh.is_null() || dh == INVALID {
                return None;
            }
            let ev = unsafe { CreateEventW(core::ptr::null(), 0, 0, core::ptr::null()) };
            if ev.is_null() {
                unsafe { CloseHandle(dh) };
                return None;
            }
            let mut ov = Box::new(unsafe { core::mem::zeroed::<OVERLAPPED>() });
            ov.hEvent = ev;
            let mut watcher = Self {
                dir_handle: OwnedHandle(dh),
                event: OwnedHandle(ev),
                ov,
                buf: Box::new([0u8; 256]),
                pending: false,
            };
            watcher.rearm();
            Some(watcher)
        }

        pub fn event_handle(&self) -> HANDLE {
            self.event.0
        }

        pub fn rearm(&mut self) {
            if self.pending {
                return;
            }
            let mut bytes = 0u32;
            let ok = unsafe {
                ReadDirectoryChangesW(
                    self.dir_handle.0,
                    self.buf.as_mut_ptr().cast(),
                    self.buf.len() as u32,
                    1, // watch process-* subdirectories
                    FILE_NOTIFY_CHANGE_FILE_NAME
                        | FILE_NOTIFY_CHANGE_DIR_NAME
                        | FILE_NOTIFY_CHANGE_SIZE
                        | FILE_NOTIFY_CHANGE_LAST_WRITE,
                    &mut bytes,
                    &mut *self.ov,
                    None,
                )
            };
            self.pending = ok != 0;
        }

        pub fn mark_signaled(&mut self) {
            self.pending = false;
            self.rearm();
        }
    }

    impl Drop for DirWatcher {
        fn drop(&mut self) {
            if self.pending {
                use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult};
                let _ = unsafe { CancelIoEx(self.dir_handle.0, &*self.ov) };
                let mut transferred = 0u32;
                let _ = unsafe {
                    GetOverlappedResult(self.dir_handle.0, &*self.ov, &mut transferred, 1)
                };
                self.pending = false;
            }
        }
    }

    pub fn stop_event_name_for_run(run_id: &str) -> String {
        format!(r"Local\ShareCordBR-Stop-{run_id}")
    }

    pub fn ready_event_name_for_run(run_id: &str) -> String {
        format!(r"Local\ShareCordBR-Ready-{run_id}")
    }

    pub fn probe_event_name_for_run(run_id: &str) -> String {
        format!(r"Local\ShareCordBR-Probe-{run_id}")
    }

    pub fn alive_event_name_for_run(run_id: &str) -> String {
        format!(r"Local\ShareCordBR-Alive-{run_id}")
    }

    pub const GLOBAL_STOP_EVENT: &str = r"Local\ShareCordBR-Stop";

    pub struct IpInterfaceWatcher {
        handle: HANDLE,
        event: OwnedHandle,
    }

    unsafe extern "system" fn ip_if_cb(
        ctx: *const c_void,
        _row: *const windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPINTERFACE_ROW,
        _kind: windows_sys::Win32::NetworkManagement::IpHelper::MIB_NOTIFICATION_TYPE,
    ) {
        if !ctx.is_null() {
            let ev = ctx as HANDLE;
            unsafe {
                let _ = SetEvent(ev);
            }
        }
    }

    impl IpInterfaceWatcher {
        pub fn new() -> Option<Self> {
            use windows_sys::Win32::NetworkManagement::IpHelper::NotifyIpInterfaceChange;
            use windows_sys::Win32::Networking::WinSock::AF_INET;

            let ev = unsafe { CreateEventW(core::ptr::null(), 0, 0, core::ptr::null()) };
            if ev.is_null() {
                return None;
            }
            let mut handle: HANDLE = core::ptr::null_mut();
            let rc = unsafe {
                NotifyIpInterfaceChange(
                    AF_INET,
                    Some(ip_if_cb),
                    ev as *const c_void,
                    0,
                    &mut handle,
                )
            };
            if rc != 0 || handle.is_null() {
                unsafe { CloseHandle(ev) };
                return None;
            }
            Some(Self {
                handle,
                event: OwnedHandle(ev),
            })
        }

        pub fn event_handle(&self) -> HANDLE {
            self.event.0
        }
    }

    impl Drop for IpInterfaceWatcher {
        fn drop(&mut self) {
            use windows_sys::Win32::NetworkManagement::IpHelper::CancelMibChangeNotify2;
            if !self.handle.is_null() {
                let _ = unsafe { CancelMibChangeNotify2(self.handle) };
                self.handle = core::ptr::null_mut();
            }
        }
    }
}

/// Shared single-threaded non-blocking WinSock2 `select()` TCP connect probe multiplexer.
/// Avoids `WSAPoll` (broken `WSAECONNREFUSED` on older Windows 10 builds — Bug 309411).
#[cfg(windows)]
pub(crate) fn probe_tcp_targets_select(
    targets: &[SocketAddr],
    hard_deadline: Duration,
    early_stop_count: usize,
) -> Vec<(usize, u32)> {
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, FD_SET, FIONBIO, IN_ADDR, IN6_ADDR, INVALID_SOCKET, IPPROTO_TCP,
        SO_ERROR, SOCK_STREAM, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET, SOCKET_ERROR,
        SOL_SOCKET, TIMEVAL, WSADATA, WSAECONNREFUSED, WSAEINPROGRESS, WSAEWOULDBLOCK,
        WSAGetLastError, WSAStartup, closesocket, connect, getsockopt, ioctlsocket, select, socket,
    };

    static WSA_INIT: std::sync::Once = std::sync::Once::new();
    WSA_INIT.call_once(|| {
        let mut data: WSADATA = unsafe { core::mem::zeroed() };
        let _ = unsafe { WSAStartup(0x0202, &mut data) };
    });

    const FD_SETSIZE: usize = 64;

    struct OwnedSock(SOCKET);
    impl Drop for OwnedSock {
        fn drop(&mut self) {
            if self.0 != INVALID_SOCKET {
                unsafe {
                    let _ = closesocket(self.0);
                }
            }
        }
    }

    let start = Instant::now();
    let deadline = start + hard_deadline;
    let mut pending: Vec<(usize, OwnedSock)> = Vec::with_capacity(targets.len().min(FD_SETSIZE));
    let mut results: Vec<(usize, u32)> = Vec::with_capacity(targets.len());

    for (idx, addr) in targets.iter().enumerate().take(FD_SETSIZE) {
        let fam = if addr.is_ipv4() { AF_INET } else { AF_INET6 };
        let raw_s = unsafe { socket(i32::from(fam), SOCK_STREAM, IPPROTO_TCP) };
        if raw_s == INVALID_SOCKET {
            continue;
        }
        let mut nonblock: u32 = 1;
        if unsafe { ioctlsocket(raw_s, FIONBIO, &mut nonblock) } == SOCKET_ERROR {
            unsafe {
                let _ = closesocket(raw_s);
            }
            continue;
        }
        let rc = match *addr {
            SocketAddr::V4(v4) => {
                let mut sa: SOCKADDR_IN = unsafe { core::mem::zeroed() };
                sa.sin_family = AF_INET;
                sa.sin_port = v4.port().to_be();
                let mut in_addr: IN_ADDR = unsafe { core::mem::zeroed() };
                in_addr.S_un.S_addr = u32::from_ne_bytes(v4.ip().octets());
                sa.sin_addr = in_addr;
                unsafe {
                    connect(
                        raw_s,
                        (&raw const sa).cast::<SOCKADDR>(),
                        core::mem::size_of::<SOCKADDR_IN>() as i32,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                let mut sa: SOCKADDR_IN6 = unsafe { core::mem::zeroed() };
                sa.sin6_family = AF_INET6;
                sa.sin6_port = v6.port().to_be();
                let mut in6: IN6_ADDR = unsafe { core::mem::zeroed() };
                in6.u.Byte = v6.ip().octets();
                sa.sin6_addr = in6;
                unsafe {
                    connect(
                        raw_s,
                        (&raw const sa).cast::<SOCKADDR>(),
                        core::mem::size_of::<SOCKADDR_IN6>() as i32,
                    )
                }
            }
        };
        if rc == 0 {
            let ms = start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
            results.push((idx, ms));
            unsafe {
                let _ = closesocket(raw_s);
            }
            if early_stop_count > 0 && results.len() >= early_stop_count {
                return results;
            }
            continue;
        }
        let wsa_err = unsafe { WSAGetLastError() };
        if wsa_err == WSAEWOULDBLOCK || wsa_err == WSAEINPROGRESS {
            pending.push((idx, OwnedSock(raw_s)));
        } else if wsa_err == WSAECONNREFUSED {
            let ms = start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
            results.push((idx, ms));
            unsafe {
                let _ = closesocket(raw_s);
            }
            if early_stop_count > 0 && results.len() >= early_stop_count {
                return results;
            }
        } else {
            unsafe {
                let _ = closesocket(raw_s);
            }
        }
    }

    while !pending.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let mut write_set: FD_SET = unsafe { core::mem::zeroed() };
        let mut except_set: FD_SET = unsafe { core::mem::zeroed() };
        for (_, sock) in &pending {
            let w_n = write_set.fd_count as usize;
            if w_n < FD_SETSIZE {
                write_set.fd_array[w_n] = sock.0;
                write_set.fd_count += 1;
            }
            let e_n = except_set.fd_count as usize;
            if e_n < FD_SETSIZE {
                except_set.fd_array[e_n] = sock.0;
                except_set.fd_count += 1;
            }
        }
        let rem = deadline.saturating_duration_since(now);
        let tv = TIMEVAL {
            tv_sec: rem.as_secs() as i32,
            tv_usec: rem.subsec_micros() as i32,
        };
        let ready = unsafe {
            select(
                0,
                core::ptr::null_mut(),
                &mut write_set,
                &mut except_set,
                &tv,
            )
        };
        if ready <= 0 {
            break;
        }
        let elapsed_ms = start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
        let mut still_pending = Vec::with_capacity(pending.len());
        for (idx, sock) in pending {
            let in_w = (0..write_set.fd_count as usize).any(|i| write_set.fd_array[i] == sock.0);
            let in_e = (0..except_set.fd_count as usize).any(|i| except_set.fd_array[i] == sock.0);
            if !in_w && !in_e {
                still_pending.push((idx, sock));
                continue;
            }
            let mut so_err: i32 = 0;
            let mut opt_len = core::mem::size_of::<i32>() as i32;
            let g_rc = unsafe {
                getsockopt(
                    sock.0,
                    SOL_SOCKET,
                    SO_ERROR,
                    (&raw mut so_err).cast(),
                    &mut opt_len,
                )
            };
            if g_rc == 0 && (so_err == 0 || so_err == WSAECONNREFUSED) {
                results.push((idx, elapsed_ms));
            }
            // OwnedSock drops and closes socket immediately.
        }
        pending = still_pending;
        if early_stop_count > 0 && results.len() >= early_stop_count {
            break;
        }
    }

    results
}

#[cfg(not(windows))]
pub(crate) fn probe_tcp_targets_select(
    targets: &[SocketAddr],
    hard_deadline: Duration,
    early_stop_count: usize,
) -> Vec<(usize, u32)> {
    let mut out = Vec::new();
    for (idx, addr) in targets.iter().enumerate() {
        let start = Instant::now();
        let res = TcpStream::connect_timeout(addr, hard_deadline);
        let ok = res.is_ok()
            || matches!(&res, Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused);
        if ok {
            out.push((idx, start.elapsed().as_millis() as u32));
            if early_stop_count > 0 && out.len() >= early_stop_count {
                break;
            }
        }
    }
    out
}

struct PeerDnsCacheEntry {
    fetched_at: Instant,
    ip: IpAddr,
}

static PEER_DNS_CACHE: OnceLock<Mutex<std::collections::HashMap<String, PeerDnsCacheEntry>>> =
    OnceLock::new();

pub fn invalidate_peer_dns_cache() {
    if let Some(lock) = PEER_DNS_CACHE.get() {
        lock.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
    invalidate_dns_cache();
}

pub fn resolve_peer_ip(host: &str, _port: u16) -> Option<IpAddr> {
    resolve_peer_ip_bounded(host, DEFAULT_PEER_DNS_TIMEOUT, None)
}

pub fn resolve_peer_ip_bounded(
    host: &str,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    let cache = PEER_DNS_CACHE.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    let key = host.to_ascii_lowercase();
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(&key)
            && entry.fetched_at.elapsed() < PEER_DNS_TTL
        {
            return Some(entry.ip);
        }
    }
    let resolved = resolve_single_host_bounded_v4_first(host, timeout, cancel)?;
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(
        key,
        PeerDnsCacheEntry {
            fetched_at: Instant::now(),
            ip: resolved,
        },
    );
    Some(resolved)
}

fn resolve_endpoint_host(endpoint: &str) -> Option<IpAddr> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    if let Some((raw_host, _raw_port)) = trimmed.rsplit_once(':') {
        let host = raw_host.trim_matches(['[', ']']);
        return resolve_peer_ip(host, 51820);
    }
    resolve_peer_ip(trimmed, 51820)
}

pub struct PreparedTunnelConfig {
    pub config_json: Zeroizing<Vec<u8>>,
    pub peer_ip: Option<IpAddr>,
    pub base_split_routes: Vec<IpPrefix>,
    pub full_static_prefixes: Vec<IpPrefix>,
}

/// Fast connect-path config preparation using bounded async DNS, TTL cache, uplink MTU clamp,
/// and zero-DOM typed JSON serialization directly into `Zeroizing<Vec<u8>>`.
pub fn prepare_tunnel_config(
    wg: &WireGuardConfig,
    target_mode: TargetMode,
    routing_mode: RoutingMode,
    installs: &[DiscordInstallation],
    assets: &SingBoxAssets,
) -> Result<PreparedTunnelConfig, String> {
    let never = AtomicBool::new(false);
    prepare_tunnel_config_with_cancel(wg, target_mode, routing_mode, installs, assets, &never)
}

pub fn prepare_tunnel_config_with_cancel(
    wg: &WireGuardConfig,
    target_mode: TargetMode,
    routing_mode: RoutingMode,
    installs: &[DiscordInstallation],
    _assets: &SingBoxAssets,
    cancel: &AtomicBool,
) -> Result<PreparedTunnelConfig, String> {
    let targets = collect_routing_targets(target_mode, installs);
    if targets.process_paths.is_empty() && targets.process_names.is_empty() {
        return Err("Nenhum processo Discord selecionado ou encontrado para o modo atual.".into());
    }
    let include_direct = routing_mode == RoutingMode::Full;
    let resolved = resolve_discord_hosts_cached_for(include_direct, Some(cancel));
    if cancel.load(Ordering::Acquire) {
        return Err("Conexão cancelada.".into());
    }
    let peer_ip = resolve_peer_ip_bounded(
        &wg.peer.endpoint_host,
        DEFAULT_PEER_DNS_TIMEOUT,
        Some(cancel),
    );
    if cancel.load(Ordering::Acquire) {
        return Err("Conexão cancelada.".into());
    }
    let uplink_mtu = peer_ip.and_then(query_uplink_mtu);

    let base_split_routes = exclude_peer_ip(&split_base_prefixes(&resolved), peer_ip);
    let full_static_prefixes = if routing_mode == RoutingMode::Full {
        exclude_peer_ip(&full_mode_prefixes(&resolved), peer_ip)
    } else {
        Vec::new()
    };
    let route_addresses = match routing_mode {
        RoutingMode::Full => &full_static_prefixes,
        RoutingMode::SplitVoiceBr => &base_split_routes,
    };
    let config_json = serialize_singbox_config_bytes(
        wg,
        &targets,
        routing_mode,
        route_addresses,
        peer_ip,
        uplink_mtu,
    )?;
    Ok(PreparedTunnelConfig {
        config_json,
        peer_ip,
        base_split_routes,
        full_static_prefixes,
    })
}

pub fn build_and_validate_config(
    wg: &WireGuardConfig,
    target_mode: TargetMode,
    routing_mode: RoutingMode,
    installs: &[DiscordInstallation],
    assets: &SingBoxAssets,
) -> Result<serde_json::Value, String> {
    verify_singbox_binary(&assets.exe_path, &assets.manifest_path)?;
    let prepared = prepare_tunnel_config(wg, target_mode, routing_mode, installs, assets)?;
    validate_config_bytes_with_singbox(&assets.exe_path, &prepared.config_json)?;
    let val = serde_json::from_slice(&prepared.config_json).unwrap_or_else(|_| {
        build_singbox_config(
            wg,
            &collect_routing_targets(target_mode, installs),
            routing_mode,
            &prepared.base_split_routes,
            prepared.peer_ip,
        )
    });
    Ok(val)
}

pub fn start_tunnel_elevated(
    data_dir: &Path,
    wg: &WireGuardConfig,
    target_mode: TargetMode,
    routing_mode: RoutingMode,
    installs: &[DiscordInstallation],
    assets: &SingBoxAssets,
) -> Result<(), String> {
    let never_cancel = AtomicBool::new(false);
    start_tunnel_elevated_with_progress(
        data_dir,
        wg,
        target_mode,
        routing_mode,
        installs,
        assets,
        &never_cancel,
        |_| {},
    )
}

#[allow(clippy::too_many_arguments)]
pub fn start_tunnel_elevated_with_progress<F>(
    data_dir: &Path,
    wg: &WireGuardConfig,
    target_mode: TargetMode,
    routing_mode: RoutingMode,
    installs: &[DiscordInstallation],
    assets: &SingBoxAssets,
    cancel: &AtomicBool,
    on_stage: F,
) -> Result<(), String>
where
    F: FnMut(&'static str),
{
    start_tunnel_elevated_with_hooks(
        data_dir,
        wg,
        target_mode,
        routing_mode,
        installs,
        assets,
        cancel,
        on_stage,
        || {},
    )
}

fn spawn_prewarm_file_page_cache(path: PathBuf) -> std::io::Result<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("prewarm-singbox".into())
        .stack_size(DAEMON_THREAD_STACK_BYTES)
        .spawn(move || {
            if let Ok(mut f) = File::open(&path) {
                // Heap-allocate the read sink: a 256 KiB stack array overflows a 256 KiB stack.
                let mut sink = vec![0u8; 64 * 1024];
                while matches!(f.read(&mut sink), Ok(n) if n > 0) {}
            }
        })
}

#[allow(clippy::too_many_arguments)]
pub fn start_tunnel_elevated_with_hooks<F, P>(
    data_dir: &Path,
    wg: &WireGuardConfig,
    target_mode: TargetMode,
    routing_mode: RoutingMode,
    installs: &[DiscordInstallation],
    assets: &SingBoxAssets,
    cancel: &AtomicBool,
    mut on_stage: F,
    on_daemon_launched: P,
) -> Result<(), String>
where
    F: FnMut(&'static str),
    P: FnOnce(),
{
    if let Some(status) = read_daemon_status(data_dir)
        && status.active
    {
        return Ok(());
    }
    if cancel.load(Ordering::Acquire) {
        return Err("Conexão cancelada.".into());
    }

    on_stage("Validando perfil WireGuard…");
    let prepared =
        prepare_tunnel_config_with_cancel(wg, target_mode, routing_mode, installs, assets, cancel)?;
    if cancel.load(Ordering::Acquire) {
        return Err("Conexão cancelada.".into());
    }

    let peer_ip = prepared.peer_ip;
    let started_ms = unix_ms();
    let run_id = next_run_id(started_ms);
    let rt_dir = runtime_dir(data_dir);
    let cfg_path = runtime_run_config_path(data_dir, &run_id);

    // Clear stale stop signals before spawning a fresh daemon instance.
    let _ = fs::remove_file(stop_signal_path(data_dir));
    let _ = fs::remove_file(stop_run_signal_path(data_dir, &run_id));

    // Atomic write with lazy create_dir_all.
    let tmp_cfg = unique_temp_path(&cfg_path);
    if let Err(e) = fs::write(&tmp_cfg, &*prepared.config_json) {
        if e.kind() == std::io::ErrorKind::NotFound {
            fs::create_dir_all(&rt_dir)
                .map_err(|ce| format!("Falha ao preparar diretorio de execucao: {ce}"))?;
            fs::write(&tmp_cfg, &*prepared.config_json).map_err(|we| {
                format!("Falha ao gravar configuracao temporaria do sing-box: {we}")
            })?;
        } else {
            return Err(format!(
                "Falha ao gravar configuracao temporaria do sing-box: {e}"
            ));
        }
    }
    if let Err(e) = atomic_replace_file(&tmp_cfg, &cfg_path) {
        let _ = fs::remove_file(&tmp_cfg);
        return Err(format!(
            "Falha ao finalizar configuracao temporaria do sing-box: {e}"
        ));
    }

    let current_exe = match std::env::current_exe() {
        Ok(exe) if exe.is_file() => exe,
        Ok(_) => {
            scrub_and_remove_file(&cfg_path);
            return Err(
                "O executável foi atualizado enquanto estava aberto. Feche e abra o ShareCordBR novamente."
                    .into(),
            );
        }
        Err(e) => {
            scrub_and_remove_file(&cfg_path);
            return Err(format!(
                "Nao foi possivel localizar o proprio executavel: {e}"
            ));
        }
    };

    // Pre-warm sing-box.exe into the OS page cache during UAC think-time so daemon SHA-256 hits RAM.
    let _ = spawn_prewarm_file_page_cache(assets.exe_path.clone());

    let mut args = vec![
        "--tunnel-daemon".to_owned(),
        "--state-dir".to_owned(),
        data_dir.to_string_lossy().into_owned(),
        "--mode".to_owned(),
        routing_mode.cli_value().to_owned(),
        "--config".to_owned(),
        cfg_path.to_string_lossy().into_owned(),
        "--singbox".to_owned(),
        assets.exe_path.to_string_lossy().into_owned(),
        "--manifest".to_owned(),
        assets.manifest_path.to_string_lossy().into_owned(),
        "--endpoint".to_owned(),
        format!("{}:{}", wg.peer.endpoint_host, wg.peer.endpoint_port),
        "--run-id".to_owned(),
        run_id.clone(),
    ];
    if let Some(ip) = peer_ip {
        args.push("--peer-ip".to_owned());
        args.push(ip.to_string());
    }
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let p = PathBuf::from(appdata);
        args.push("--user-appdata".to_owned());
        args.push(p.to_string_lossy().into_owned());
    }
    if let Some(localappdata) = std::env::var_os("LOCALAPPDATA") {
        let p = PathBuf::from(localappdata);
        args.push("--user-localappdata".to_owned());
        args.push(p.to_string_lossy().into_owned());
    }

    // Create cross-integrity ready event before launching daemon so wakeup is <1 ms.
    #[cfg(windows)]
    let ready_event =
        win_ipc::create_shared_event(&win_ipc::ready_event_name_for_run(&run_id), true);
    let mut local_child: Option<Child> = None;
    let _spawn_guard = crate::settings::enter_normal_priority_for_spawn();
    let elevated_child = if is_elevated() {
        on_stage("Iniciando adaptador de rede ShareCordBR…");
        let mut cmd = Command::new(&current_exe);
        cmd.args(&args);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        match cmd.spawn() {
            Ok(child) => {
                local_child = Some(child);
                None
            }
            Err(e) => {
                scrub_and_remove_file(&cfg_path);
                return Err(format!("Falha ao iniciar daemon do tunel: {e}"));
            }
        }
    } else {
        on_stage("Aprove o aviso de administrador do Windows (UAC)…");
        match launch_elevated_self(&current_exe, &args) {
            Ok(child) => {
                on_stage("Iniciando adaptador de rede ShareCordBR…");
                child
            }
            Err(err) => {
                scrub_and_remove_file(&cfg_path);
                return Err(err);
            }
        }
    };

    // Allow caller to overlap Discord stop with daemon startup immediately after UAC approval.
    drop(_spawn_guard);
    on_daemon_launched();

    wait_for_daemon_ready(
        data_dir,
        &cfg_path,
        &run_id,
        started_ms,
        #[cfg(windows)]
        ready_event.as_ref().map(|h| h.0),
        elevated_child.as_ref(),
        local_child.as_mut(),
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
fn wait_for_daemon_ready(
    data_dir: &Path,
    cfg_path: &Path,
    run_id: &str,
    started_ms: u64,
    #[cfg(windows)] ready_event: Option<windows_sys::Win32::Foundation::HANDLE>,
    elevated_child: Option<&ElevatedChild>,
    mut local_child: Option<&mut Child>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(26);
    let stop_run_file = stop_run_signal_path(data_dir, run_id);

    let signal_stop_and_wait = |elev: Option<&ElevatedChild>, loc: &mut Option<&mut Child>| {
        let _ = fs::create_dir_all(runtime_dir(data_dir));
        let _ = fs::write(&stop_run_file, b"stop");
        #[cfg(windows)]
        {
            if !run_id.is_empty() {
                win_ipc::signal_named_event(&win_ipc::stop_event_name_for_run(run_id));
            } else {
                win_ipc::signal_named_event(win_ipc::GLOBAL_STOP_EVENT);
            }
        }
        scrub_and_remove_file(cfg_path);
        // Wait briefly so Daemon #1 exits before any retry Connect #2 can start.
        #[cfg(windows)]
        if let Some(child) = elev {
            child.wait_timeout(Duration::from_secs(3));
        }
        if let Some(child) = loc.as_deref_mut() {
            let wait_end = Instant::now() + Duration::from_secs(3);
            while Instant::now() < wait_end {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    };

    loop {
        if cancel.load(Ordering::Acquire) {
            signal_stop_and_wait(elevated_child, &mut local_child);
            return Err("Conexão cancelada.".into());
        }
        if let Some(status) = read_daemon_status(data_dir)
            && status_matches_run(&status, run_id, started_ms)
        {
            if let Some(err) = status.error
                && !status.active
            {
                return Err(err);
            }
            if status.active {
                return Ok(());
            }
        }
        let exited_code = if let Some(child) = elevated_child {
            child.try_exit_code()
        } else if let Some(child) = local_child.as_deref_mut() {
            match child.try_wait() {
                Ok(Some(st)) => Some(st.code().unwrap_or(1) as u32),
                _ => None,
            }
        } else {
            None
        };
        if let Some(code) = exited_code {
            for wait_ms in [0u64, 30, 80] {
                if wait_ms > 0 {
                    thread::sleep(Duration::from_millis(wait_ms));
                }
                if let Some(status) = read_daemon_status(data_dir)
                    && status_matches_run(&status, run_id, started_ms)
                {
                    if let Some(err) = status.error
                        && !status.active
                    {
                        return Err(err);
                    }
                    if status.active {
                        return Ok(());
                    }
                }
            }
            scrub_and_remove_file(cfg_path);
            return Err(format!(
                "O processo elevado encerrou antes de iniciar o túnel (código {code})."
            ));
        }
        if Instant::now() >= deadline {
            signal_stop_and_wait(elevated_child, &mut local_child);
            return Err("Tempo limite aguardando o adaptador Wintun iniciar.".into());
        }

        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Threading::WaitForMultipleObjects;
            let mut wait_handles = Vec::with_capacity(2);
            if let Some(ev) = ready_event {
                wait_handles.push(ev);
            }
            if let Some(child) = elevated_child
                && !child.0.is_null()
            {
                wait_handles.push(child.0);
            }
            if !wait_handles.is_empty() {
                unsafe {
                    WaitForMultipleObjects(wait_handles.len() as u32, wait_handles.as_ptr(), 0, 50);
                }
            } else {
                thread::sleep(Duration::from_millis(35));
            }
        }
        #[cfg(not(windows))]
        thread::sleep(Duration::from_millis(35));
    }
}

fn status_matches_run(status: &DaemonStatus, expected_run_id: &str, started_ms: u64) -> bool {
    if !expected_run_id.is_empty() && !status.run_id.is_empty() {
        status.run_id == expected_run_id
    } else {
        status.updated_unix_ms >= started_ms
    }
}

#[cfg(windows)]
struct ElevatedChild(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl ElevatedChild {
    fn try_exit_code(&self) -> Option<u32> {
        use windows_sys::Win32::Foundation::STILL_ACTIVE;
        use windows_sys::Win32::System::Threading::GetExitCodeProcess;

        if self.0.is_null() {
            return None;
        }
        let mut code = 0u32;
        let ok = unsafe { GetExitCodeProcess(self.0, &mut code) };
        (ok != 0 && code != STILL_ACTIVE as u32).then_some(code)
    }

    fn wait_timeout(&self, timeout: Duration) {
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        if !self.0.is_null() {
            unsafe {
                WaitForSingleObject(self.0, timeout.as_millis().min(u32::MAX as u128) as u32);
            }
        }
    }
}

#[cfg(windows)]
impl Drop for ElevatedChild {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[cfg(not(windows))]
struct ElevatedChild;

#[cfg(not(windows))]
impl ElevatedChild {
    fn try_exit_code(&self) -> Option<u32> {
        None
    }
}

#[cfg(windows)]
fn find_own_window_hwnd() -> windows_sys::Win32::Foundation::HWND {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, GetForegroundWindow, GetWindowThreadProcessId,
    };

    let own_pid = std::process::id();
    let fg = unsafe { GetForegroundWindow() };
    if !fg.is_null() {
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(fg, &mut pid) };
        if pid == own_pid {
            return fg;
        }
    }

    let title_w: Vec<u16> = "ShareCordBR\0".encode_utf16().collect();
    let found = unsafe { FindWindowW(std::ptr::null(), title_w.as_ptr()) };
    if !found.is_null() {
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(found, &mut pid) };
        if pid == own_pid {
            return found;
        }
    }
    std::ptr::null_mut()
}

#[cfg(windows)]
fn launch_elevated_self(exe: &Path, args: &[String]) -> Result<Option<ElevatedChild>, String> {
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_FLAG_NO_UI, SEE_MASK_NO_CONSOLE, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
        SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    let hr = unsafe {
        CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
    let _com = ComGuard(hr >= 0);

    let op_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let file_w: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let joined_args = args
        .iter()
        .map(|a| quote_win_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let params_w: Vec<u16> = joined_args
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask =
        SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI | SEE_MASK_NO_CONSOLE;
    sei.hwnd = find_own_window_hwnd();
    sei.lpVerb = op_w.as_ptr();
    sei.lpFile = file_w.as_ptr();
    sei.lpParameters = params_w.as_ptr();
    sei.nShow = SW_HIDE;

    if unsafe { ShellExecuteExW(&mut sei) } == 0 {
        return Err("Permissao de administrador (UAC) cancelada ou recusada pelo Windows.".into());
    }
    let child = (!sei.hProcess.is_null()).then_some(ElevatedChild(sei.hProcess));
    Ok(child)
}

#[cfg(not(windows))]
fn launch_elevated_self(_exe: &Path, _args: &[String]) -> Result<Option<ElevatedChild>, String> {
    Err("Elevacao UAC disponivel apenas no Windows.".into())
}

fn quote_win_arg(arg: &str) -> String {
    if !arg.contains([' ', '\t', '"']) {
        return arg.to_owned();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Non-blocking stop signal for `on_quit` when connect is still in flight.
pub fn signal_tunnel_stop_fast(data_dir: &Path) {
    let rt = runtime_dir(data_dir);
    let _ = fs::create_dir_all(&rt);
    let _ = fs::write(stop_signal_path(data_dir), b"stop");
    if let Some(status) = read_daemon_status(data_dir)
        && !status.run_id.is_empty()
    {
        let _ = fs::write(stop_run_signal_path(data_dir, &status.run_id), b"stop");
        #[cfg(windows)]
        win_ipc::signal_named_event(&win_ipc::stop_event_name_for_run(&status.run_id));
    }
    #[cfg(windows)]
    win_ipc::signal_named_event(win_ipc::GLOBAL_STOP_EVENT);
}

pub fn stop_tunnel(data_dir: &Path) -> Result<(), String> {
    let status_snapshot = read_daemon_status(data_dir).filter(|s| s.active);
    let tracked_pid = status_snapshot.as_ref().map(|s| s.pid);
    let tracked_run_id = status_snapshot
        .as_ref()
        .map(|s| s.run_id.as_str())
        .unwrap_or("");
    let signal = stop_signal_path(data_dir);
    let run_signal = stop_run_signal_path(data_dir, tracked_run_id);

    if let Err(e) = fs::write(&signal, b"stop") {
        if e.kind() == std::io::ErrorKind::NotFound {
            fs::create_dir_all(runtime_dir(data_dir))
                .map_err(|ce| format!("Falha ao acessar runtime: {ce}"))?;
            fs::write(&signal, b"stop")
                .map_err(|we| format!("Falha ao sinalizar parada do tunel: {we}"))?;
        } else {
            return Err(format!("Falha ao sinalizar parada do tunel: {e}"));
        }
    }
    if run_signal != signal {
        let _ = fs::write(&run_signal, b"stop");
    }
    #[cfg(windows)]
    let had_alive_event = !tracked_run_id.is_empty()
        && win_ipc::is_named_event_present(&win_ipc::alive_event_name_for_run(tracked_run_id));
    #[cfg(windows)]
    {
        if !tracked_run_id.is_empty() {
            win_ipc::signal_named_event(&win_ipc::stop_event_name_for_run(tracked_run_id));
        }
        win_ipc::signal_named_event(win_ipc::GLOBAL_STOP_EVENT);
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut delay_ms = 12u64;
    loop {
        let alive_event_still_up = {
            #[cfg(windows)]
            {
                had_alive_event && win_ipc::is_alive_event_present_for_run(tracked_run_id)
            }
            #[cfg(not(windows))]
            {
                false
            }
        };
        let still_running = match read_daemon_status(data_dir) {
            Some(s) if s.active => true,
            None if tracked_pid.is_some_and(|p| is_daemon_process_alive(p, tracked_run_id)) => true,
            _ => alive_event_still_up,
        };
        if !still_running {
            break;
        }
        if Instant::now() >= deadline {
            let _ = fs::remove_file(&signal);
            if run_signal != signal {
                let _ = fs::remove_file(&run_signal);
            }
            return Err("O daemon do tunel nao encerrou no tempo esperado.".into());
        }
        thread::sleep(Duration::from_millis(delay_ms));
        delay_ms = (delay_ms * 2).min(60);
    }

    let _ = fs::remove_file(&signal);
    if run_signal != signal {
        let _ = fs::remove_file(&run_signal);
    }
    cleanup_stale_runtime_unchecked(data_dir);
    Ok(())
}

pub struct DaemonArgs {
    pub state_dir: PathBuf,
    pub mode: RoutingMode,
    pub config_path: PathBuf,
    pub singbox_exe: PathBuf,
    pub manifest_path: PathBuf,
    pub endpoint: String,
    pub peer_ip: Option<IpAddr>,
    pub run_id: String,
    pub user_appdata: Option<PathBuf>,
    pub user_localappdata: Option<PathBuf>,
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => format!("{}...", &s[..idx]),
        None => s.to_owned(),
    }
}

fn latest_stderr_line_with_fatal(
    buf: &Arc<Mutex<VecDeque<String>>>,
    first_fatal: Option<&Arc<Mutex<Option<String>>>>,
) -> Option<String> {
    if let Some(slot) = first_fatal
        && let Ok(g) = slot.lock()
        && let Some(line) = g.as_ref()
    {
        return Some(line.clone());
    }
    let guard = buf.lock().ok()?;
    for line in guard.iter().rev() {
        let upper = line.to_ascii_uppercase();
        if upper.contains("PANIC") || upper.contains("FATAL") || upper.contains("ERROR") {
            return Some(line.clone());
        }
    }
    guard.back().cloned()
}

#[cfg(test)]
fn latest_stderr_line(buf: &Arc<Mutex<VecDeque<String>>>) -> Option<String> {
    latest_stderr_line_with_fatal(buf, None)
}

struct StderrDrain {
    lines: Arc<Mutex<VecDeque<String>>>,
    first_fatal: Arc<Mutex<Option<String>>>,
    done: Arc<(Mutex<bool>, Condvar)>,
}

impl StderrDrain {
    fn wait_briefly(&self, timeout: Duration) {
        let (lock, cvar) = &*self.done;
        let Ok(guard) = lock.lock() else {
            return;
        };
        let _ = cvar.wait_timeout_while(guard, timeout, |finished| !*finished);
    }
}

fn spawn_stderr_drain(stderr: Option<std::process::ChildStderr>) -> StderrDrain {
    spawn_stderr_drain_with_handshake(stderr, None)
}

/// Lossy UTF-8 byte reader with 4 KiB line cap so localized pt-BR Windows-1252 error strings
/// never terminate the stderr drain pipe early.
fn spawn_stderr_drain_with_handshake(
    stderr: Option<std::process::ChildStderr>,
    handshake_flag: Option<Arc<AtomicBool>>,
) -> StderrDrain {
    let lines = Arc::new(Mutex::new(VecDeque::with_capacity(STDERR_RING_CAP)));
    let first_fatal = Arc::new(Mutex::new(None));
    let done = Arc::new((Mutex::new(false), Condvar::new()));
    let Some(mut stream) = stderr else {
        if let Ok(mut g) = done.0.lock() {
            *g = true;
        }
        return StderrDrain {
            lines,
            first_fatal,
            done,
        };
    };
    let ring = Arc::clone(&lines);
    let fatal_slot = Arc::clone(&first_fatal);
    let done_sig = Arc::clone(&done);
    let spawned = thread::Builder::new()
        .name("singbox-stderr".into())
        .stack_size(DAEMON_THREAD_STACK_BYTES)
        .spawn(move || {
            let mut chunk = [0u8; 1024];
            let mut line_buf: Vec<u8> = Vec::with_capacity(512);
            let flush_line = |raw: &mut Vec<u8>| {
                if raw.is_empty() {
                    return;
                }
                let lossy = String::from_utf8_lossy(raw);
                let trimmed = lossy.trim();
                if !trimmed.is_empty() {
                    let lower = trimmed.to_ascii_lowercase();
                    if let Some(ref flag) = handshake_flag
                        && lower.contains("received handshake response")
                    {
                        flag.store(true, Ordering::Release);
                    }
                    let cleaned = truncate_chars(trimmed, STDERR_LINE_MAX_CHARS);
                    if (lower.contains("panic:") || trimmed.to_ascii_uppercase().contains("FATAL"))
                        && let Ok(mut fg) = fatal_slot.lock()
                        && fg.is_none()
                    {
                        *fg = Some(cleaned.clone());
                    }
                    if let Ok(mut guard) = ring.lock() {
                        if guard.len() >= STDERR_RING_CAP {
                            guard.pop_front();
                        }
                        guard.push_back(cleaned);
                    }
                }
                raw.clear();
                if raw.capacity() > 512 {
                    raw.shrink_to(512);
                }
            };

            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => {
                        flush_line(&mut line_buf);
                        break;
                    }
                    Ok(n) => {
                        let mut slice = &chunk[..n];
                        while !slice.is_empty() {
                            if let Some(nl) = memchr::memchr(b'\n', slice) {
                                let part = &slice[..nl];
                                let room = STDERR_READ_CAP_BYTES.saturating_sub(line_buf.len());
                                if room > 0 {
                                    line_buf.extend_from_slice(&part[..part.len().min(room)]);
                                }
                                flush_line(&mut line_buf);
                                slice = &slice[nl + 1..];
                            } else {
                                let room = STDERR_READ_CAP_BYTES.saturating_sub(line_buf.len());
                                if room > 0 {
                                    line_buf.extend_from_slice(&slice[..slice.len().min(room)]);
                                }
                                break;
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        flush_line(&mut line_buf);
                        break;
                    }
                }
            }
            if let Ok(mut g) = done_sig.0.lock() {
                *g = true;
                done_sig.1.notify_all();
            }
        });
    if spawned.is_err()
        && let Ok(mut g) = done.0.lock()
    {
        *g = true;
    }
    StderrDrain {
        lines,
        first_fatal,
        done,
    }
}

fn format_singbox_failure(prefix: &str, drain: &StderrDrain) -> String {
    match latest_stderr_line_with_fatal(&drain.lines, Some(&drain.first_fatal)) {
        Some(detail) => format!("{prefix}: {detail}"),
        None => prefix.to_owned(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireGuardE2eOutcome {
    Working { rtt_ms: u32 },
    HandshakeOkNoData,
    NoHandshake,
    Unavailable(String),
}

fn allocate_probe_inbound() -> Result<ProbeInboundConfig, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Falha ao reservar porta local de teste: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Falha ao obter porta local de teste: {e}"))?
        .port();
    drop(listener);

    let mut user_bytes = [0u8; 16];
    let mut pass_bytes = [0u8; 16];
    getrandom::fill(&mut user_bytes)
        .and_then(|()| getrandom::fill(&mut pass_bytes))
        .map_err(|_| "Falha ao gerar credencial local temporária para teste.".to_owned())?;

    let mut username = Zeroizing::new(String::with_capacity(32));
    for b in user_bytes {
        let _ = write!(&mut *username, "{b:02x}");
    }
    let mut password = Zeroizing::new(String::with_capacity(32));
    for b in pass_bytes {
        let _ = write!(&mut *password, "{b:02x}");
    }
    Ok(ProbeInboundConfig {
        port,
        username,
        password,
    })
}

pub(crate) fn parse_http_status_code(resp: &[u8]) -> Option<u16> {
    let end = resp
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(resp.len());
    let line = std::str::from_utf8(&resp[..end]).ok()?;
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))?;
    if rest.len() < 3 || !rest.as_bytes()[..3].iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest[..3].parse::<u16>().ok()
}

pub(crate) fn is_remote_http_success(code: u16) -> bool {
    matches!(code, 200 | 204 | 301 | 302 | 307 | 308)
}

fn probe_http_via_proxy(
    probe: &ProbeInboundConfig,
    target_ip: &str,
    host_header: &str,
    deadline: Instant,
    should_abort: &mut dyn FnMut() -> bool,
) -> Result<u32, &'static str> {
    let proxy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, probe.port));
    let mut stream = loop {
        if should_abort() {
            return Err("aborted");
        }
        let now = Instant::now();
        if now >= deadline {
            return Err("timeout");
        }
        let connect_slice = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(250));
        match TcpStream::connect_timeout(&proxy_addr, connect_slice) {
            Ok(s) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                thread::sleep(Duration::from_millis(30));
            }
            Err(_) => return Err("connect_failed"),
        }
    };

    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

    let mut raw_creds = Zeroizing::new(String::with_capacity(
        probe.username.len() + 1 + probe.password.len(),
    ));
    raw_creds.push_str(probe.username.as_str());
    raw_creds.push(':');
    raw_creds.push_str(probe.password.as_str());
    let auth_b64 = Zeroizing::new(BASE64.encode(raw_creds.as_bytes()));
    let mut req = Zeroizing::new(String::with_capacity(192 + auth_b64.len()));
    let _ = write!(
        &mut *req,
        "HEAD http://{target_ip}/ HTTP/1.1\r\nHost: {host_header}\r\nProxy-Authorization: Basic {}\r\nConnection: close\r\n\r\n",
        auth_b64.as_str()
    );

    let rtt_start = Instant::now();
    if stream.write_all(req.as_bytes()).is_err() {
        return Err("write_failed");
    }

    let mut buf = [0u8; 512];
    let mut total = 0usize;
    loop {
        if should_abort() {
            return Err("aborted");
        }
        let now = Instant::now();
        if now >= deadline {
            return Err("timeout");
        }
        let read_slice = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(200));
        let _ = stream.set_read_timeout(Some(read_slice));
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if memchr::memchr(b'\n', &buf[..total]).is_some() || total == buf.len() {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return Err("read_failed"),
        }
    }

    if total == 0 {
        return Err("eof");
    }
    let Some(code) = parse_http_status_code(&buf[..total]) else {
        return Err("bad_http");
    };
    if !is_remote_http_success(code) {
        return Err("proxy_error");
    }
    let rtt_ms = rtt_start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;

    // Drain remaining response headers cleanly before closing so Windows sends FIN instead of RST
    // and sing-box inbound/http does not log WSAECONNABORTED errors.
    let mut header_end_seen = buf[..total].windows(4).any(|w| w == b"\r\n\r\n");
    if !header_end_seen {
        let mut tail = [0u8; 3];
        let mut tail_len = total.min(3);
        tail[..tail_len].copy_from_slice(&buf[total - tail_len..total]);
        let drain_deadline = Instant::now()
            + Duration::from_millis(60).min(deadline.saturating_duration_since(Instant::now()));
        let mut drained = 0usize;
        let mut drain_buf = [0u8; 512];
        while drained < 4096 && !header_end_seen {
            let now = Instant::now();
            if now >= drain_deadline {
                break;
            }
            let slice = drain_deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(25));
            let _ = stream.set_read_timeout(Some(slice));
            match stream.read(&mut drain_buf) {
                Ok(0) => break,
                Ok(n) => {
                    drained += n;
                    let mut combined = [0u8; 515];
                    combined[..tail_len].copy_from_slice(&tail[..tail_len]);
                    combined[tail_len..tail_len + n].copy_from_slice(&drain_buf[..n]);
                    let full_len = tail_len + n;
                    if combined[..full_len].windows(4).any(|w| w == b"\r\n\r\n") {
                        header_end_seen = true;
                    }
                    let new_tail_len = full_len.min(3);
                    tail[..new_tail_len]
                        .copy_from_slice(&combined[full_len - new_tail_len..full_len]);
                    tail_len = new_tail_len;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    Ok(rtt_ms)
}

struct LiveProbeResult {
    rtt_ms: Option<u32>,
    trace: String,
}

fn probe_wg_through_live_proxy(
    probe: &ProbeInboundConfig,
    extra_ip: Option<IpAddr>,
    total_budget: Duration,
    should_abort: &mut dyn FnMut() -> bool,
) -> LiveProbeResult {
    let mut targets: Vec<(String, &'static str)> = vec![("1.0.0.1".to_owned(), "1.0.0.1")];
    if let Some(IpAddr::V4(v4)) = extra_ip {
        let s = v4.to_string();
        if s != "1.0.0.1" && s != "1.1.1.1" {
            targets.push((s, "discord.com"));
        }
    }
    targets.push(("1.1.1.1".to_owned(), "1.1.1.1"));

    let overall_deadline = Instant::now() + total_budget;
    let first_budget = total_budget.mul_f64(0.35).min(Duration::from_millis(1800));
    let mut trace = String::new();

    for (idx, (ip, host)) in targets.iter().enumerate() {
        if should_abort() {
            if !trace.is_empty() {
                trace.push(',');
            }
            let _ = write!(&mut trace, "{ip}:aborted");
            return LiveProbeResult {
                rtt_ms: None,
                trace,
            };
        }
        let now = Instant::now();
        if now >= overall_deadline {
            break;
        }
        let remaining_total = overall_deadline.saturating_duration_since(now);
        let remaining_targets = (targets.len() - idx) as u32;
        let slice = if idx == 0 {
            first_budget.min(remaining_total)
        } else {
            remaining_total
                .checked_div(remaining_targets)
                .unwrap_or(remaining_total)
        };
        let target_deadline = (now + slice).min(overall_deadline);
        if !trace.is_empty() {
            trace.push(',');
        }
        match probe_http_via_proxy(probe, ip, host, target_deadline, should_abort) {
            Ok(rtt_ms) => {
                let _ = write!(&mut trace, "{ip}:{rtt_ms}ms");
                return LiveProbeResult {
                    rtt_ms: Some(rtt_ms),
                    trace,
                };
            }
            Err(reason) => {
                let _ = write!(&mut trace, "{ip}:{reason}");
            }
        }
    }
    LiveProbeResult {
        rtt_ms: None,
        trace,
    }
}

/// Spawns a temporary no-TUN / no-admin `sing-box` instance to verify that `wg-out` completes
/// the WireGuard handshake AND passes real internet data end-to-end.
pub fn probe_wireguard_e2e(
    wg: &WireGuardConfig,
    singbox_exe: &Path,
    manifest_path: &Path,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> WireGuardE2eOutcome {
    let verified_guard = match verify_and_lock_singbox(singbox_exe, manifest_path) {
        Ok(g) => g,
        Err(e) => return WireGuardE2eOutcome::Unavailable(e),
    };
    let probe = match allocate_probe_inbound() {
        Ok(p) => p,
        Err(e) => return WireGuardE2eOutcome::Unavailable(e),
    };
    let peer_ip = resolve_peer_ip_bounded(&wg.peer.endpoint_host, DIAG_DNS_TIMEOUT, cancel);
    let uplink_mtu = peer_ip.and_then(query_uplink_mtu);
    let config_bytes = match serialize_wg_probe_config_bytes(wg, peer_ip, uplink_mtu, &probe, None)
    {
        Ok(b) => b,
        Err(e) => return WireGuardE2eOutcome::Unavailable(e),
    };

    let mut cmd = Command::new(verified_guard.path());
    cmd.args(["run", "-c", "stdin", "--disable-color"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env("GOGC", "200")
        .env("GOMEMLIMIT", "64MiB")
        .env("GOMAXPROCS", "2")
        .env_remove("GODEBUG");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return WireGuardE2eOutcome::Unavailable(format!(
                "Falha ao iniciar teste sing-box: {e}"
            ));
        }
    };
    drop(verified_guard);
    let _job = JobGuard::attach(&child);

    let saw_handshake = Arc::new(AtomicBool::new(false));
    let stderr_drain =
        spawn_stderr_drain_with_handshake(child.stderr.take(), Some(Arc::clone(&saw_handshake)));
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&config_bytes);
        let _ = stdin.flush();
    }
    drop(config_bytes);

    let mut exited_early = false;
    let probe_res = probe_wg_through_live_proxy(&probe, None, timeout, &mut || {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return true;
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            exited_early = true;
            return true;
        }
        false
    });

    if !exited_early && matches!(child.try_wait(), Ok(Some(_))) {
        exited_early = true;
    }
    let _ = child.kill();
    let _ = child.wait();
    stderr_drain.wait_briefly(Duration::from_millis(80));

    if let Some(rtt_ms) = probe_res.rtt_ms {
        WireGuardE2eOutcome::Working { rtt_ms }
    } else if exited_early {
        WireGuardE2eOutcome::Unavailable(format_singbox_failure(
            "sing-box encerrou durante o teste",
            &stderr_drain,
        ))
    } else if saw_handshake.load(Ordering::Acquire) {
        WireGuardE2eOutcome::HandshakeOkNoData
    } else {
        WireGuardE2eOutcome::NoHandshake
    }
}

fn parse_route_addresses_from_config_bytes(bytes: &[u8]) -> Option<Vec<IpPrefix>> {
    #[derive(Deserialize)]
    struct CfgPeek {
        #[serde(default)]
        inbounds: Vec<InboundPeek>,
    }
    #[derive(Deserialize)]
    struct InboundPeek {
        #[serde(default)]
        route_address: Vec<String>,
    }
    let peek: CfgPeek = serde_json::from_slice(bytes).ok()?;
    let addrs = peek.inbounds.into_iter().next()?.route_address;
    if addrs.is_empty() {
        return None;
    }
    let parsed: Vec<IpPrefix> = addrs
        .iter()
        .filter_map(|s| IpPrefix::parse(s).ok())
        .collect();
    (!parsed.is_empty()).then_some(parsed)
}

pub fn run_tunnel_daemon(args: DaemonArgs) -> Result<(), String> {
    crate::settings::set_process_background_mode(false);
    let pid = std::process::id();
    let mode_label = args.mode.cli_value().to_owned();
    let mut status_writer = StatusWriter::new(&args.state_dir);
    let mut status_doc = make_status(
        false,
        pid,
        args.run_id.clone(),
        mode_label,
        0,
        0,
        args.endpoint.clone(),
        None,
    );
    let stop_file = stop_signal_path(&args.state_dir);
    let stop_run_file = stop_run_signal_path(&args.state_dir, &args.run_id);
    let probe_signal = probe_signal_path(&args.state_dir);
    let _ = fs::remove_file(&probe_signal);

    #[cfg(windows)]
    let _daemon_mutex = match win_ipc::try_acquire_daemon_mutex() {
        Some(m) => m,
        None => {
            scrub_and_remove_file(&args.config_path);
            // Never overwrite the live daemon's daemon-status.json when mutex acquisition fails.
            return Err("Outra instancia do daemon do tunel ja esta em execucao.".to_owned());
        }
    };

    #[cfg(windows)]
    let alive_event = if !args.run_id.is_empty() {
        win_ipc::create_shared_event(&win_ipc::alive_event_name_for_run(&args.run_id), true)
    } else {
        None
    };
    #[cfg(windows)]
    let stop_event_run = if !args.run_id.is_empty() {
        win_ipc::create_shared_event(&win_ipc::stop_event_name_for_run(&args.run_id), true)
    } else {
        None
    };
    #[cfg(windows)]
    let stop_event_global = win_ipc::create_shared_event(win_ipc::GLOBAL_STOP_EVENT, true);
    #[cfg(windows)]
    if let Some(ref ev) = stop_event_global {
        // Reset any stale manual-reset signal left by an earlier daemon run; never reset stop_event_run.
        win_ipc::reset_event(ev);
    }
    #[cfg(windows)]
    let ready_event = if !args.run_id.is_empty() {
        win_ipc::create_shared_event(&win_ipc::ready_event_name_for_run(&args.run_id), true)
    } else {
        None
    };
    #[cfg(windows)]
    let probe_event_run = if !args.run_id.is_empty() {
        win_ipc::create_shared_event(&win_ipc::probe_event_name_for_run(&args.run_id), false)
    } else {
        None
    };
    #[cfg(windows)]
    let signal_ready = || {
        if let Some(ev) = &ready_event {
            unsafe {
                let _ = windows_sys::Win32::System::Threading::SetEvent(ev.0);
            }
        }
    };
    #[cfg(not(windows))]
    let signal_ready = || {};

    // Authoritative SHA-256 verification + FILE_SHARE_READ lock held across Command::spawn().
    let verified_guard = match verify_and_lock_singbox(&args.singbox_exe, &args.manifest_path) {
        Ok(g) => g,
        Err(err) => {
            scrub_and_remove_file(&args.config_path);
            status_doc.error = Some(err.clone());
            status_doc.updated_unix_ms = unix_ms();
            status_writer.write(&status_doc);
            signal_ready();
            return Err(err);
        }
    };

    let config_bytes = match read_and_scrub_file(&args.config_path) {
        Ok(bytes) => bytes,
        Err(e) => {
            let err = format!("Falha ao ler configuracao do tunel: {e}");
            status_doc.error = Some(err.clone());
            status_doc.updated_unix_ms = unix_ms();
            status_writer.write(&status_doc);
            signal_ready();
            return Err(err);
        }
    };

    // Extract static prefixes directly from in-RAM config JSON (no daemon-routes.json file!).
    let cfg_prefixes = parse_route_addresses_from_config_bytes(&config_bytes);
    let peer_ip = args
        .peer_ip
        .or_else(|| resolve_endpoint_host(&status_doc.endpoint));

    // Skip redundant 20-host DNS resolution when the pre-built config already embeds route prefixes.
    let resolved_for_bypass = if cfg_prefixes.is_none() {
        Some(resolve_discord_hosts_cached_for(true, None))
    } else {
        None
    };
    let gateway_probe_ip = resolved_for_bypass
        .as_ref()
        .and_then(|r| r.gateway_ips.iter().copied().find(|ip| ip.is_ipv4()))
        .or_else(|| {
            cfg_prefixes.as_ref().and_then(|prefs| {
                prefs.iter().find_map(|p| match p {
                    IpPrefix::V4(v4, _) => Some(IpAddr::V4(*v4)),
                    IpPrefix::V6(..) => None,
                })
            })
        })
        .unwrap_or(IpAddr::V4(Ipv4Addr::new(162, 159, 135, 232)));
    let probe_cfg = allocate_probe_inbound().ok();
    let config_bytes = match probe_cfg.as_ref() {
        Some(probe) => inject_probe_inbound(&config_bytes, probe, Some(gateway_probe_ip))
            .unwrap_or(config_bytes),
        None => config_bytes,
    };

    #[cfg(windows)]
    let if_watcher = win_ipc::IpInterfaceWatcher::new();

    let mut cmd = Command::new(verified_guard.path());
    cmd.args(["run", "-c", "stdin", "--disable-color"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    // Bound Go runtime workers/GC pacing so userspace WireGuard stays lean without GC thrashing.
    cmd.env("GOGC", "40")
        .env("GOMEMLIMIT", "64MiB")
        .env("GOMAXPROCS", "2")
        .env_remove("GODEBUG");

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const ABOVE_NORMAL_PRIORITY_CLASS: u32 = 0x0000_8000;
        cmd.creation_flags(CREATE_NO_WINDOW | ABOVE_NORMAL_PRIORITY_CLASS);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let err = format!("Falha ao iniciar sing-box: {e}");
            status_doc.error = Some(err.clone());
            status_doc.updated_unix_ms = unix_ms();
            status_writer.write(&status_doc);
            signal_ready();
            return Err(err);
        }
    };
    drop(verified_guard);

    // Spawn stderr drain BEFORE writing stdin to eliminate 4 KiB pipe deadlock risk.
    let stderr_drain = spawn_stderr_drain(child.stderr.take());
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&config_bytes);
        let _ = stdin.flush();
    }
    drop(config_bytes);

    let _job = JobGuard::attach(&child);

    // Overlap DualLogTailer seeding with Wintun adapter creation (preferring UI user dirs under UAC).
    let app_data = args
        .user_appdata
        .clone()
        .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from));
    let local_app_data = args
        .user_localappdata
        .clone()
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from));
    let tailer_app_data = app_data.clone();
    let tailer_local_app_data = local_app_data.clone();
    let seed_mode = args.mode;
    let seed_handle = thread::Builder::new()
        .name("log-seed".into())
        .stack_size(DAEMON_THREAD_STACK_BYTES)
        .spawn(move || {
            let mut splitter = StreamSplitter::new();
            let tailer = if seed_mode == RoutingMode::Full {
                DualLogTailer::new_seeded_with_cap(
                    tailer_app_data,
                    tailer_local_app_data,
                    &mut splitter,
                    128 * 1024,
                )
            } else {
                DualLogTailer::new_seeded(tailer_app_data, tailer_local_app_data, &mut splitter)
            };
            (splitter, tailer)
        })
        .ok();

    let stop_reason = || -> Option<&'static str> {
        if stop_run_file.exists() {
            return Some("stop_run_file");
        }
        if stop_file.exists() {
            return Some("stop_file");
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
            use windows_sys::Win32::System::Threading::WaitForSingleObject;
            if let Some(ev) = &stop_event_run
                && unsafe { WaitForSingleObject(ev.0, 0) } == WAIT_OBJECT_0
            {
                return Some("stop_event_run");
            }
            if let Some(ev) = &stop_event_global
                && unsafe { WaitForSingleObject(ev.0, 0) } == WAIT_OBJECT_0
            {
                return Some("stop_event_global");
            }
        }
        None
    };
    let should_stop = || stop_reason().is_some();

    let daemon_start = Instant::now();
    let adapter_deadline = daemon_start + Duration::from_secs(12);
    let mut route_ctrl = loop {
        if should_stop() {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&stop_file);
            if stop_run_file != stop_file {
                let _ = fs::remove_file(&stop_run_file);
            }
            status_doc.active = false;
            status_doc.error = Some("Conexão cancelada.".into());
            status_doc.updated_unix_ms = unix_ms();
            status_writer.write(&status_doc);
            signal_ready();
            return Err("Conexão cancelada.".into());
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                stderr_drain.wait_briefly(Duration::from_millis(80));
                let err = format_singbox_failure(
                    &format!("sing-box encerrou ao iniciar ({status})"),
                    &stderr_drain,
                );
                status_doc.error = Some(err.clone());
                status_doc.updated_unix_ms = unix_ms();
                status_writer.write(&status_doc);
                write_daemon_diag_log(
                    &args.state_dir,
                    &[
                        format!("ts_ms={}", unix_ms()),
                        format!("phase=startup_exit mode={}", args.mode.cli_value()),
                        format!("endpoint={}", args.endpoint),
                        format!("error={err}"),
                    ],
                    Some(&stderr_drain.lines),
                );
                signal_ready();
                return Err(err);
            }
            Ok(None) => {}
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let err = format!("Erro ao verificar sing-box: {e}");
                status_doc.error = Some(err.clone());
                status_doc.updated_unix_ms = unix_ms();
                status_writer.write(&status_doc);
                signal_ready();
                return Err(err);
            }
        }

        if RouteController::is_adapter_alias_up(TUN_INTERFACE_NAME) {
            match RouteController::try_open_adapter_with_notify(
                TUN_INTERFACE_NAME,
                args.mode == RoutingMode::SplitVoiceBr,
            ) {
                Ok(Some(ctrl)) => break ctrl,
                Ok(None) => {}
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    status_doc.error = Some(err.clone());
                    status_doc.updated_unix_ms = unix_ms();
                    status_writer.write(&status_doc);
                    signal_ready();
                    return Err(err);
                }
            }
        }

        if Instant::now() >= adapter_deadline {
            let _ = child.kill();
            let _ = child.wait();
            stderr_drain.wait_briefly(Duration::from_millis(80));
            let err = format_singbox_failure(
                &format!("Adaptador '{TUN_INTERFACE_NAME}' nao ficou disponivel em 12s"),
                &stderr_drain,
            );
            status_doc.error = Some(err.clone());
            status_doc.updated_unix_ms = unix_ms();
            status_writer.write(&status_doc);
            write_daemon_diag_log(
                &args.state_dir,
                &[
                    format!("ts_ms={}", unix_ms()),
                    format!("phase=adapter_timeout mode={}", args.mode.cli_value()),
                    format!("endpoint={}", args.endpoint),
                    format!("error={err}"),
                ],
                Some(&stderr_drain.lines),
            );
            signal_ready();
            return Err(err);
        }

        #[cfg(windows)]
        if let Some(w) = &if_watcher {
            use windows_sys::Win32::System::Threading::WaitForSingleObject;
            unsafe {
                WaitForSingleObject(w.event_handle(), 30);
            }
        } else {
            thread::sleep(Duration::from_millis(25));
        }
        #[cfg(not(windows))]
        thread::sleep(Duration::from_millis(25));
    };
    #[cfg(windows)]
    drop(if_watcher);
    let adapter_ms = daemon_start.elapsed().as_millis();

    let (base_split_routes, full_static_prefixes) = match (args.mode, cfg_prefixes) {
        (RoutingMode::Full, Some(full)) => (Vec::new(), full),
        (RoutingMode::SplitVoiceBr, Some(base)) => (base, Vec::new()),
        (RoutingMode::Full, None) => (
            Vec::new(),
            exclude_peer_ip(
                &full_mode_prefixes(resolved_for_bypass.as_ref().unwrap()),
                peer_ip,
            ),
        ),
        (RoutingMode::SplitVoiceBr, None) => (
            exclude_peer_ip(
                &split_base_prefixes(resolved_for_bypass.as_ref().unwrap()),
                peer_ip,
            ),
            Vec::new(),
        ),
    };
    drop(resolved_for_bypass);

    let (mut splitter, mut tailer) =
        seed_handle
            .and_then(|jh| jh.join().ok())
            .unwrap_or_else(|| {
                let mut s = StreamSplitter::new();
                let t = if args.mode == RoutingMode::Full {
                    DualLogTailer::new_seeded_with_cap(
                        app_data.clone(),
                        local_app_data.clone(),
                        &mut s,
                        128 * 1024,
                    )
                } else {
                    DualLogTailer::new_seeded(app_data.clone(), local_app_data.clone(), &mut s)
                };
                (s, t)
            });

    // Base static bypass contains only the WireGuard peer IP; CDN/updates/latency are bypassed
    // at L7 SNI inside sing-box so shared Cloudflare gateway VIPs never lose L3 coverage.
    let mut base_bypass_ips: Vec<IpAddr> = Vec::with_capacity(8);
    if let Some(pip) = peer_ip {
        base_bypass_ips.push(pip);
    }

    let fib_start = Instant::now();
    if args.mode == RoutingMode::SplitVoiceBr {
        let mut initial_desired: Vec<IpPrefix> = Vec::with_capacity(base_split_routes.len() + 32);
        initial_desired.extend_from_slice(&base_split_routes);
        let dynamic = splitter.active_tun_prefixes_for_bypass();
        extend_excluding_peer_ip(&mut initial_desired, &dynamic, peer_ip);

        let mut bypass_now = base_bypass_ips.clone();
        for vip in splitter.active_voice_ips() {
            if !bypass_now.contains(&vip) {
                bypass_now.push(vip);
            }
        }
        if let Err(err) = route_ctrl.sync_split(&initial_desired, &bypass_now, true) {
            let _ = child.kill();
            let _ = child.wait();
            status_doc.error = Some(err.clone());
            status_doc.updated_unix_ms = unix_ms();
            status_writer.write(&status_doc);
            write_daemon_diag_log(
                &args.state_dir,
                &[
                    format!("ts_ms={}", unix_ms()),
                    format!("phase=sync_split_failed mode={}", args.mode.cli_value()),
                    format!("endpoint={}", args.endpoint),
                    format!("phys_gw={}", route_ctrl.physical_gateway_summary()),
                    format!("error={err}"),
                ],
                Some(&stderr_drain.lines),
            );
            signal_ready();
            return Err(err);
        }
    } else {
        // In Full mode, wait until sing-box `auto_route` actually installs gateway FIB routes.
        let route_deadline = Instant::now() + Duration::from_secs(6);
        while !route_ctrl.routes_ip_via_adapter(gateway_probe_ip) {
            if should_stop() {
                let _ = child.kill();
                let _ = child.wait();
                route_ctrl.clear();
                let _ = fs::remove_file(&stop_file);
                if stop_run_file != stop_file {
                    let _ = fs::remove_file(&stop_run_file);
                }
                status_doc.active = false;
                status_doc.error = Some("Conexão cancelada.".into());
                status_doc.updated_unix_ms = unix_ms();
                status_writer.write(&status_doc);
                signal_ready();
                return Err("Conexão cancelada.".into());
            }
            if let Ok(Some(status)) = child.try_wait() {
                stderr_drain.wait_briefly(Duration::from_millis(80));
                let err = format_singbox_failure(
                    &format!("sing-box encerrou ao configurar rotas ({status})"),
                    &stderr_drain,
                );
                route_ctrl.clear();
                status_doc.error = Some(err.clone());
                status_doc.updated_unix_ms = unix_ms();
                status_writer.write(&status_doc);
                signal_ready();
                return Err(err);
            }
            if Instant::now() >= route_deadline {
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
    }
    let route_verified = route_ctrl.routes_ip_via_adapter(gateway_probe_ip);
    let fib_ms = fib_start.elapsed().as_millis();

    // Stage 3: real end-to-end `wg-out` data-plane barrier via loopback `probe-in`.
    let dataplane_start = Instant::now();
    let mut wg_e2e_ok: Option<bool> = None;
    let mut wg_e2e_rtt_ms: Option<u32> = None;
    let mut wg_e2e_trace = String::new();
    if route_verified && let Some(ref probe) = probe_cfg {
        let mut early_exit_status = None;
        let probed = probe_wg_through_live_proxy(
            probe,
            Some(gateway_probe_ip),
            Duration::from_secs(6),
            &mut || {
                if should_stop() {
                    return true;
                }
                if let Ok(Some(st)) = child.try_wait() {
                    early_exit_status = Some(st);
                    return true;
                }
                false
            },
        );
        wg_e2e_trace = probed.trace;
        if should_stop() {
            let _ = child.kill();
            let _ = child.wait();
            route_ctrl.clear();
            let _ = fs::remove_file(&stop_file);
            if stop_run_file != stop_file {
                let _ = fs::remove_file(&stop_run_file);
            }
            let _ = fs::remove_file(&probe_signal);
            status_doc.active = false;
            status_doc.error = Some("Conexão cancelada.".into());
            status_doc.updated_unix_ms = unix_ms();
            status_writer.write(&status_doc);
            signal_ready();
            return Err("Conexão cancelada.".into());
        }
        if early_exit_status.is_none()
            && let Ok(Some(st)) = child.try_wait()
        {
            early_exit_status = Some(st);
        }
        if let Some(status) = early_exit_status {
            stderr_drain.wait_briefly(Duration::from_millis(80));
            let err = format_singbox_failure(
                &format!("sing-box encerrou durante verificacao ({status})"),
                &stderr_drain,
            );
            route_ctrl.clear();
            let _ = fs::remove_file(&probe_signal);
            status_doc.error = Some(err.clone());
            status_doc.updated_unix_ms = unix_ms();
            status_writer.write(&status_doc);
            signal_ready();
            return Err(err);
        }
        let Some(rtt_ms) = probed.rtt_ms else {
            let dataplane_ms = dataplane_start.elapsed().as_millis();
            let phys_gw_summary = route_ctrl.physical_gateway_summary();
            let _ = child.kill();
            let _ = child.wait();
            route_ctrl.clear();
            let _ = fs::remove_file(&stop_file);
            if stop_run_file != stop_file {
                let _ = fs::remove_file(&stop_run_file);
            }
            let _ = fs::remove_file(&probe_signal);
            let err = "O túnel WireGuard iniciou, mas não houve passagem de dados pela internet (possível bloqueio/limite de 1 aparelho na conta Proton Free, certificado expirado ou UDP bloqueado). Clique em Proton → Atualizar servidor mais rápido ou use Testar conexão.".to_owned();
            write_daemon_diag_log(
                &args.state_dir,
                &[
                    format!("ts_ms={}", unix_ms()),
                    format!("phase=wg_e2e_failed mode={}", args.mode.cli_value()),
                    format!("run_id={}", args.run_id),
                    format!("endpoint={}", args.endpoint),
                    format!(
                        "peer_ip={}",
                        peer_ip.map_or_else(|| "none".into(), |ip| ip.to_string())
                    ),
                    format!("phys_gw={phys_gw_summary}"),
                    format!("gateway_probe_ip={gateway_probe_ip}"),
                    format!("adapter_ms={adapter_ms} fib_ms={fib_ms} dataplane_ms={dataplane_ms}"),
                    format!("route_verified={route_verified} wg_e2e_ok=false"),
                    format!("wg_e2e_trace={wg_e2e_trace}"),
                    format!("error={err}"),
                ],
                Some(&stderr_drain.lines),
            );
            status_doc.active = false;
            status_doc.wg_e2e_ok = Some(false);
            status_doc.wg_e2e_rtt_ms = None;
            status_doc.error = Some(err.clone());
            status_doc.updated_unix_ms = unix_ms();
            status_writer.write(&status_doc);
            signal_ready();
            return Err(err);
        };
        wg_e2e_ok = Some(true);
        wg_e2e_rtt_ms = Some(rtt_ms);
    }

    // Brief cancellable settle so Windows NLA finishes propagating routes after E2E proof.
    let settle_ms = if wg_e2e_ok == Some(true) { 250 } else { 450 };
    let settle_deadline = Instant::now() + Duration::from_millis(settle_ms);
    while Instant::now() < settle_deadline {
        if should_stop() {
            let _ = child.kill();
            let _ = child.wait();
            route_ctrl.clear();
            let _ = fs::remove_file(&stop_file);
            if stop_run_file != stop_file {
                let _ = fs::remove_file(&stop_run_file);
            }
            let _ = fs::remove_file(&probe_signal);
            status_doc.active = false;
            status_doc.error = Some("Conexão cancelada.".into());
            status_doc.updated_unix_ms = unix_ms();
            status_writer.write(&status_doc);
            signal_ready();
            return Err("Conexão cancelada.".into());
        }
        if let Ok(Some(status)) = child.try_wait() {
            stderr_drain.wait_briefly(Duration::from_millis(80));
            let err = format_singbox_failure(
                &format!("sing-box encerrou antes de estabilizar ({status})"),
                &stderr_drain,
            );
            route_ctrl.clear();
            let _ = fs::remove_file(&probe_signal);
            status_doc.error = Some(err.clone());
            status_doc.updated_unix_ms = unix_ms();
            status_writer.write(&status_doc);
            signal_ready();
            return Err(err);
        }
        thread::sleep(Duration::from_millis(50));
    }
    let dataplane_ms = dataplane_start.elapsed().as_millis();

    let phys_gw_summary = route_ctrl.physical_gateway_summary();
    let active_diag_lines = vec![
        format!("ts_ms={}", unix_ms()),
        format!("phase=active mode={}", args.mode.cli_value()),
        format!("run_id={}", args.run_id),
        format!("endpoint={}", args.endpoint),
        format!(
            "peer_ip={}",
            peer_ip.map_or_else(|| "none".into(), |ip| ip.to_string())
        ),
        format!("phys_gw={phys_gw_summary}"),
        format!("gateway_probe_ip={gateway_probe_ip}"),
        format!("adapter_ms={adapter_ms} fib_ms={fib_ms} dataplane_ms={dataplane_ms}"),
        format!(
            "route_verified={route_verified} wg_e2e_ok={} wg_e2e_rtt_ms={}",
            wg_e2e_ok.map_or_else(|| "none".into(), |v| v.to_string()),
            wg_e2e_rtt_ms.map_or_else(|| "none".into(), |v| v.to_string())
        ),
        format!("wg_e2e_trace={wg_e2e_trace}"),
    ];
    write_daemon_diag_log(
        &args.state_dir,
        &active_diag_lines,
        Some(&stderr_drain.lines),
    );
    drop(phys_gw_summary);
    drop(wg_e2e_trace);
    invalidate_peer_dns_cache();

    #[cfg(windows)]
    let mut dir_watchers: Vec<win_ipc::DirWatcher> = if args.mode == RoutingMode::SplitVoiceBr {
        tailer
            .watch_dirs()
            .iter()
            .filter_map(|p| win_ipc::DirWatcher::new(p))
            .collect()
    } else {
        Vec::new()
    };

    let mut exit_err: Option<String> = None;
    let exit_reason: String;
    let mut last_reported_streams = splitter.cached_stream_count();
    let mut last_reported_cameras = splitter.cached_camera_count();
    let mut last_full_extras: Vec<IpPrefix> = Vec::new();
    let mut desired_buf: Vec<IpPrefix> = Vec::with_capacity(base_split_routes.len() + 32);
    let mut bypass_buf: Vec<IpAddr> = Vec::with_capacity(base_bypass_ips.len() + 8);
    let mut last_rescan = Instant::now();
    let mut dir_event_fired = false;
    let mut probe_requested = false;
    let mut force_scan = false;

    status_doc.active = true;
    status_doc.active_stream_routes = last_reported_streams;
    status_doc.active_camera_routes = last_reported_cameras;
    status_doc.extra_media_routes = 0;
    status_doc.error = None;
    status_doc.wg_e2e_ok = wg_e2e_ok;
    status_doc.wg_e2e_rtt_ms = wg_e2e_rtt_ms;
    status_doc.updated_unix_ms = unix_ms();
    status_writer.write(&status_doc);
    signal_ready();
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        unsafe {
            crate::settings::trim_process_handle_working_set(child.as_raw_handle());
        }
    }
    crate::settings::trim_process_memory();

    loop {
        let check_files = {
            #[cfg(windows)]
            {
                force_scan || stop_event_run.is_none() || stop_event_global.is_none()
            }
            #[cfg(not(windows))]
            {
                true
            }
        };
        if check_files {
            if let Some(reason) = stop_reason() {
                exit_reason = reason.to_owned();
                break;
            }
        } else {
            #[cfg(windows)]
            {
                use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
                use windows_sys::Win32::System::Threading::WaitForSingleObject;
                if let Some(ev) = &stop_event_run
                    && unsafe { WaitForSingleObject(ev.0, 0) } == WAIT_OBJECT_0
                {
                    exit_reason = "stop_event_run".to_owned();
                    break;
                }
                if let Some(ev) = &stop_event_global
                    && unsafe { WaitForSingleObject(ev.0, 0) } == WAIT_OBJECT_0
                {
                    exit_reason = "stop_event_global".to_owned();
                    break;
                }
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                stderr_drain.wait_briefly(Duration::from_millis(80));
                exit_reason = format!("singbox_exit_{status}");
                exit_err = Some(format_singbox_failure(
                    &format!("sing-box encerrou inesperadamente ({status})"),
                    &stderr_drain,
                ));
                break;
            }
            Ok(None) => {}
            Err(e) => {
                exit_reason = format!("singbox_wait_err_{e}");
                exit_err = Some(format!("Erro monitorando sing-box: {e}"));
                break;
            }
        }

        if probe_requested || (check_files && probe_signal.exists()) {
            probe_requested = false;
            let _ = fs::remove_file(&probe_signal);
            if let Some(ref probe) = probe_cfg {
                let res = probe_wg_through_live_proxy(
                    probe,
                    Some(gateway_probe_ip),
                    Duration::from_secs(4),
                    &mut || should_stop() || matches!(child.try_wait(), Ok(Some(_))),
                );
                status_doc.wg_e2e_ok = Some(res.rtt_ms.is_some());
                status_doc.wg_e2e_rtt_ms = res.rtt_ms;
                status_doc.updated_unix_ms = unix_ms();
                status_writer.write(&status_doc);
            }
        }

        let gw_changed = route_ctrl.refresh_physical_gateway_if_changed();
        if gw_changed {
            invalidate_peer_dns_cache();
        }

        let now = Instant::now();
        force_scan = now.saturating_duration_since(last_rescan) >= Duration::from_secs(3)
            || (dir_event_fired
                && now.saturating_duration_since(last_rescan) >= Duration::from_millis(1500));
        dir_event_fired = false;
        let split_changed = tailer.poll_with_scan(&mut splitter, now, force_scan);
        if force_scan {
            last_rescan = now;
            if !splitter.is_pending() {
                let _ = crate::settings::trim_process_memory_throttled(Duration::from_secs(180));
            }
        }

        match args.mode {
            RoutingMode::SplitVoiceBr => {
                if split_changed || gw_changed {
                    desired_buf.clear();
                    desired_buf.extend_from_slice(&base_split_routes);
                    let dynamic = splitter.active_tun_prefixes_for_bypass();
                    extend_excluding_peer_ip(&mut desired_buf, &dynamic, peer_ip);

                    bypass_buf.clear();
                    bypass_buf.extend_from_slice(&base_bypass_ips);
                    for vip in splitter.active_voice_ips() {
                        if !bypass_buf.contains(&vip) {
                            bypass_buf.push(vip);
                        }
                    }
                    let _ = route_ctrl.sync_split(&desired_buf, &bypass_buf, false);

                    if split_changed {
                        let stream_count = splitter.cached_stream_count();
                        let camera_count = splitter.cached_camera_count();
                        if stream_count != last_reported_streams
                            || camera_count != last_reported_cameras
                        {
                            last_reported_streams = stream_count;
                            last_reported_cameras = camera_count;
                            status_doc.active_stream_routes = stream_count;
                            status_doc.active_camera_routes = camera_count;
                            status_doc.updated_unix_ms = unix_ms();
                            status_writer.write(&status_doc);
                        }
                    }
                }
            }
            RoutingMode::Full => {
                if splitter.take_media_dirty() {
                    desired_buf.clear();
                    for ip in splitter.all_media_ips() {
                        if Some(ip) != peer_ip
                            && !full_static_prefixes
                                .iter()
                                .any(|prefix| prefix.contains(ip))
                        {
                            desired_buf.push(IpPrefix::from_ip(ip));
                        }
                    }
                    desired_buf.sort_unstable();
                    desired_buf.dedup();
                    if desired_buf != last_full_extras {
                        let _ = route_ctrl.sync_with_options(&desired_buf, false);
                        last_full_extras.clear();
                        last_full_extras.extend_from_slice(&desired_buf);
                        status_doc.extra_media_routes = last_full_extras.len();
                        status_doc.updated_unix_ms = unix_ms();
                        status_writer.write(&status_doc);
                    }
                }
            }
        }

        // Bounded adaptive timeout (NEVER INFINITE: un-flushed NTFS WriteFile emits 0 dir events).
        let wait_ms: u32 = match args.mode {
            RoutingMode::SplitVoiceBr => {
                if splitter.is_pending() {
                    15
                } else if splitter.has_active_voice()
                    || splitter.has_active_camera_hold()
                    || last_reported_streams > 0
                    || last_reported_cameras > 0
                {
                    25
                } else {
                    250
                }
            }
            RoutingMode::Full => {
                if split_changed {
                    40
                } else {
                    1000
                }
            }
        };

        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
            use windows_sys::Win32::System::Threading::WaitForMultipleObjects;

            let mut handles: [HANDLE; 64] = [core::ptr::null_mut(); 64];
            let mut handle_count = 0usize;
            if let Some(ev) = &stop_event_run {
                handles[handle_count] = ev.0;
                handle_count += 1;
            }
            if let Some(ev) = &stop_event_global {
                handles[handle_count] = ev.0;
                handle_count += 1;
            }
            let probe_idx = probe_event_run.as_ref().map(|ev| {
                let i = handle_count;
                handles[handle_count] = ev.0;
                handle_count += 1;
                i
            });
            handles[handle_count] = child.as_raw_handle() as HANDLE;
            handle_count += 1;
            let dir_start = handle_count;
            for dw in &dir_watchers {
                if handle_count < handles.len() {
                    handles[handle_count] = dw.event_handle();
                    handle_count += 1;
                }
            }
            let rc = unsafe {
                WaitForMultipleObjects(handle_count as u32, handles.as_ptr(), 0, wait_ms)
            };
            let idx = rc.wrapping_sub(WAIT_OBJECT_0) as usize;
            if probe_idx == Some(idx) {
                probe_requested = true;
            } else if idx >= dir_start && idx < handle_count {
                let dw_idx = idx - dir_start;
                dir_watchers[dw_idx].mark_signaled();
                dir_event_fired = true;
            }
        }
        #[cfg(not(windows))]
        {
            let _ = &mut dir_event_fired;
            thread::sleep(Duration::from_millis(u64::from(wait_ms)));
        }
    }

    // Capture final adapter stats before stopping sing-box & clearing routes.
    let final_stats = route_ctrl.stats();
    let _ = child.kill();
    let _ = child.wait();
    route_ctrl.clear();
    let _ = fs::remove_file(&stop_file);
    if stop_run_file != stop_file {
        let _ = fs::remove_file(&stop_run_file);
    }
    let _ = fs::remove_file(&probe_signal);

    let mut exit_diag = active_diag_lines;
    exit_diag.push(format!("exit_ts_ms={}", unix_ms()));
    if !exit_reason.is_empty() {
        exit_diag.push(format!("exit_reason={exit_reason}"));
    }
    if let Some(st) = final_stats {
        exit_diag.push(format!(
            "final_rx_bytes={} final_tx_bytes={}",
            st.in_octets, st.out_octets
        ));
    }
    if let Some(ref e) = exit_err {
        exit_diag.push(format!("exit_error={e}"));
    }
    write_daemon_diag_log(&args.state_dir, &exit_diag, Some(&stderr_drain.lines));

    // Release watchers, routes, job, and stop/probe events before publishing inactive status so
    // an immediate reconnect cannot race against stale handles or the global stop event.
    #[cfg(windows)]
    drop(dir_watchers);
    drop(route_ctrl);
    drop(_job);
    #[cfg(windows)]
    {
        drop(probe_event_run);
        drop(stop_event_run);
        drop(stop_event_global);
    }

    status_doc.active = false;
    status_doc.active_stream_routes = 0;
    status_doc.active_camera_routes = 0;
    status_doc.extra_media_routes = 0;
    status_doc.error = exit_err.clone();
    status_doc.updated_unix_ms = unix_ms();
    status_writer.write(&status_doc);

    #[cfg(windows)]
    {
        drop(alive_event);
        drop(_daemon_mutex);
    }

    match exit_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

pub fn probe_direct_tcp_rtt(host: &str, port: u16) -> Option<u128> {
    let ip = resolve_single_host_bounded_v4_first(host, DIAG_DNS_TIMEOUT, None)?;
    let addr = SocketAddr::new(ip, port);
    let start = Instant::now();
    if TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok() {
        Some(start.elapsed().as_millis())
    } else {
        None
    }
}

/// Measures round-trip latency to a WireGuard peer using single-threaded non-blocking `select()`,
/// returning immediately on the first reply across ports `443` and `port`.
pub fn probe_endpoint_rtt_ms(host: &str, port: u16) -> Option<u32> {
    let ip = resolve_peer_ip(host, port)?;
    probe_endpoint_rtt_ms_with_ip(ip, port)
}

pub fn probe_endpoint_rtt_ms_with_ip(ip: IpAddr, port: u16) -> Option<u32> {
    let targets: Vec<SocketAddr> = if port == 443 {
        vec![SocketAddr::new(ip, 443)]
    } else {
        vec![SocketAddr::new(ip, 443), SocketAddr::new(ip, port)]
    };
    let hits = probe_tcp_targets_select(&targets, Duration::from_millis(550), 1);
    hits.into_iter().map(|(_, ms)| ms).min()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunnelDiagnosis {
    pub tunnel_active: bool,
    pub adapter_up: bool,
    pub adapter_stats: Option<AdapterStats>,
    pub peer_resolved_ip: Option<IpAddr>,
    pub peer_udp_route_ok: bool,
    pub base_br_rtt_ms: Option<u128>,
    pub discord_tcp_rtt_ms: Option<u128>,
    pub wg_e2e: Option<WireGuardE2eOutcome>,
}

fn request_live_daemon_probe(data_dir: &Path) -> Option<WireGuardE2eOutcome> {
    let initial = read_daemon_status(data_dir)?;
    if !initial.active {
        return None;
    }
    let before_ms = initial.updated_unix_ms;
    let run_id = initial.run_id.clone();
    let probe_path = probe_signal_path(data_dir);
    let _ = fs::create_dir_all(runtime_dir(data_dir));
    let _ = fs::write(&probe_path, b"probe");
    #[cfg(windows)]
    if !run_id.is_empty() {
        win_ipc::signal_named_event(&win_ipc::probe_event_name_for_run(&run_id));
    }

    let deadline = Instant::now() + Duration::from_millis(4500);
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
        let Some(st) = read_daemon_status(data_dir) else {
            break;
        };
        if !st.active {
            return Some(WireGuardE2eOutcome::NoHandshake);
        }
        if !probe_path.exists() && st.updated_unix_ms > before_ms {
            return match st.wg_e2e_ok {
                Some(true) => Some(WireGuardE2eOutcome::Working {
                    rtt_ms: st.wg_e2e_rtt_ms.unwrap_or(0),
                }),
                Some(false) => Some(WireGuardE2eOutcome::HandshakeOkNoData),
                None => None,
            };
        }
    }
    let _ = fs::remove_file(&probe_path);
    match read_daemon_status(data_dir).and_then(|s| s.wg_e2e_ok.map(|ok| (ok, s.wg_e2e_rtt_ms))) {
        Some((true, rtt)) => Some(WireGuardE2eOutcome::Working {
            rtt_ms: rtt.unwrap_or(0),
        }),
        Some((false, _)) => Some(WireGuardE2eOutcome::HandshakeOkNoData),
        None => None,
    }
}

fn check_udp_route_to_peer(ip: IpAddr, port: u16) -> bool {
    let bind_addr = match ip {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return false;
    };
    sock.connect((ip, port)).is_ok()
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

impl TunnelDiagnosis {
    pub fn format_summary(&self) -> (String, bool) {
        let br_str = self
            .base_br_rtt_ms
            .map_or_else(|| "indisp.".into(), |ms| format!("{ms}ms"));
        let discord_str = self
            .discord_tcp_rtt_ms
            .map_or_else(|| "falhou".into(), |ms| format!("{ms}ms"));

        if self.tunnel_active {
            match &self.wg_e2e {
                Some(WireGuardE2eOutcome::HandshakeOkNoData | WireGuardE2eOutcome::NoHandshake) => {
                    return (
                        "Túnel ativo, mas SEM passagem de dados pela internet (0 bytes). No Proton Free isso ocorre se a conta estiver conectada em outro aparelho/app ou o certificado bloqueou — desconecte outros aparelhos ou troque de servidor.".into(),
                        true,
                    );
                }
                Some(WireGuardE2eOutcome::Working { rtt_ms }) => {
                    let rx_tx = match self.adapter_stats {
                        Some(stats) => format!(
                            " • RX {} / TX {}",
                            format_bytes(stats.in_octets),
                            format_bytes(stats.out_octets),
                        ),
                        None => String::new(),
                    };
                    let peer_str = self
                        .peer_resolved_ip
                        .map_or_else(|| "indef.".into(), |ip| ip.to_string());
                    return (
                        format!(
                            "Túnel OK (dados validados em {rtt_ms}ms){rx_tx} • Peer {peer_str} • BR {br_str}"
                        ),
                        false,
                    );
                }
                Some(WireGuardE2eOutcome::Unavailable(_)) | None => {}
            }
            match self.adapter_stats {
                Some(stats) if stats.in_octets == 0 => {
                    let msg = format!(
                        "Adaptador {TUN_INTERFACE_NAME} ativo (TX {}, RX 0 B) — nenhum pacote de retorno do WireGuard ainda. Verifique porta UDP/firewall ou troque o .conf.",
                        format_bytes(stats.out_octets),
                    );
                    (msg, true)
                }
                Some(stats) => {
                    let peer_str = self
                        .peer_resolved_ip
                        .map_or_else(|| "indef.".into(), |ip| ip.to_string());
                    let msg = format!(
                        "Túnel OK • RX {} / TX {} • Peer {peer_str} • BR {br_str} | Peer RTT {discord_str}",
                        format_bytes(stats.in_octets),
                        format_bytes(stats.out_octets),
                    );
                    (msg, self.discord_tcp_rtt_ms.is_none())
                }
                None => (
                    format!("Daemon ativo, mas adaptador {TUN_INTERFACE_NAME} nao respondeu."),
                    true,
                ),
            }
        } else {
            let Some(peer_ip) = self.peer_resolved_ip else {
                return (
                    format!(
                        "Falha ao resolver Endpoint WireGuard via DNS (BR {br_str} | Discord {discord_str})."
                    ),
                    true,
                );
            };
            match &self.wg_e2e {
                Some(WireGuardE2eOutcome::Working { rtt_ms }) => {
                    return (
                        format!(
                            "WireGuard OK (dados validados em {rtt_ms}ms) • Peer {peer_ip} • BR {br_str} | Discord {discord_str}"
                        ),
                        false,
                    );
                }
                Some(WireGuardE2eOutcome::HandshakeOkNoData) => {
                    return (
                        "Handshake WireGuard OK, mas o servidor não deixou passar dados (0 bytes). No Proton Free isso ocorre se a conta estiver conectada em outro aparelho/app ou o certificado bloqueou — troque de servidor ou baixe outro .conf.".into(),
                        true,
                    );
                }
                Some(WireGuardE2eOutcome::NoHandshake) => {
                    return (
                        format!(
                            "Sem resposta de handshake WireGuard do peer {peer_ip} (UDP bloqueado pela rede/firewall ou chave revogada)."
                        ),
                        true,
                    );
                }
                Some(WireGuardE2eOutcome::Unavailable(_)) | None => {}
            }
            if !self.peer_udp_route_ok {
                return (
                    format!(
                        "Sem rota UDP para o peer {peer_ip} (BR {br_str} | Discord {discord_str})."
                    ),
                    true,
                );
            }
            let msg = format!(
                "Pronto (túnel desligado) • Peer {peer_ip} acessível via UDP • BR {br_str} | Discord {discord_str}"
            );
            (msg, self.discord_tcp_rtt_ms.is_none())
        }
    }
}

pub fn diagnose_tunnel(
    wg: &WireGuardConfig,
    data_dir: &Path,
    assets: Option<&SingBoxAssets>,
) -> TunnelDiagnosis {
    let tunnel_active = read_daemon_status(data_dir).is_some_and(|s| s.active);
    let adapter_stats = query_adapter_stats(TUN_INTERFACE_NAME);
    let adapter_up = adapter_stats.is_some();
    let (peer_resolved_ip, base_br_rtt_ms, discord_tcp_rtt_ms, wg_e2e) = thread::scope(|scope| {
        let h_peer =
            scope.spawn(|| resolve_peer_ip_bounded(&wg.peer.endpoint_host, DIAG_DNS_TIMEOUT, None));
        let h_br = scope.spawn(|| probe_direct_tcp_rtt("1.1.1.1", 443));
        let h_dc = scope.spawn(|| {
            if tunnel_active {
                None
            } else {
                probe_direct_tcp_rtt("discord.com", 443)
            }
        });
        let h_e2e = scope.spawn(|| {
            if tunnel_active {
                request_live_daemon_probe(data_dir)
            } else {
                assets.map(|a| {
                    probe_wireguard_e2e(
                        wg,
                        &a.exe_path,
                        &a.manifest_path,
                        Duration::from_secs(5),
                        None,
                    )
                })
            }
        });
        (
            h_peer.join().unwrap_or(None),
            h_br.join().unwrap_or(None),
            h_dc.join().unwrap_or(None),
            h_e2e.join().unwrap_or(None),
        )
    });
    // When tunnel is active, `sing-box` `stack: "mixed"` accepts discord.com TCP locally at 0 ms;
    // measure real physical-NIC RTT to the WireGuard peer instead.
    let effective_rtt = if tunnel_active {
        peer_resolved_ip
            .and_then(|ip| probe_endpoint_rtt_ms_with_ip(ip, wg.peer.endpoint_port))
            .map(u128::from)
    } else {
        discord_tcp_rtt_ms
    };
    let peer_udp_route_ok = !tunnel_active
        && peer_resolved_ip.is_some_and(|ip| check_udp_route_to_peer(ip, wg.peer.endpoint_port));

    TunnelDiagnosis {
        tunnel_active,
        adapter_up,
        adapter_stats,
        peer_resolved_ip,
        peer_udp_route_ok,
        base_br_rtt_ms,
        discord_tcp_rtt_ms: effective_rtt,
        wg_e2e,
    }
}

fn redact_sensitive_log_line(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    for needle in [
        "private_key",
        "privatekey",
        "preshared_key",
        "presharedkey",
        "authorization",
        "access_token",
        "refresh_token",
        "\"token\"",
        "\"secret\"",
        "\"password\"",
        "\"cookie\"",
        "\"set-cookie\"",
    ] {
        if lower.contains(needle) {
            return format!("[redacted line containing {needle}]");
        }
    }
    line.to_owned()
}

fn find_newest_phoenix_log() -> Option<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from)?;
    let mut best: Option<(SystemTime, PathBuf)> = None;
    for root in ["DiscordPhoenix", "DiscordDevelopment", "Discord"] {
        let logs_dir = local.join(root).join("logs");
        let direct = logs_dir.join("libdiscord.log");
        if let Ok(meta) = fs::metadata(&direct)
            && meta.is_file()
            && let Ok(mtime) = meta.modified()
            && best.as_ref().is_none_or(|(t, _)| mtime > *t)
        {
            best = Some((mtime, direct));
        }
        let Ok(entries) = fs::read_dir(&logs_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with("process-") {
                continue;
            }
            let cand = entry.path().join("libdiscord.log");
            if let Ok(meta) = fs::metadata(&cand)
                && meta.is_file()
                && let Ok(mtime) = meta.modified()
                && best.as_ref().is_none_or(|(t, _)| mtime > *t)
            {
                best = Some((mtime, cand));
            }
        }
    }
    best.map(|(_, p)| p)
}

fn append_phoenix_log_tail(out: &mut String, path: &Path) {
    const MAX_READ_BYTES: u64 = 512 * 1024;
    const MAX_LINES: usize = 120;
    const MAX_OUT_BYTES: usize = 32 * 1024;
    let Ok(mut file) = File::open(path) else {
        let _ = writeln!(out, "(unable to open {})", path.display());
        return;
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(MAX_READ_BYTES);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return;
    }
    let mut raw = Vec::new();
    if file.read_to_end(&mut raw).is_err() {
        return;
    }
    let text = String::from_utf8_lossy(&raw);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| {
            let l = line.to_ascii_lowercase();
            l.contains("voice")
                || l.contains("media")
                || l.contains("ice")
                || l.contains("stun")
                || l.contains("transport")
                || l.contains("error")
                || l.contains("warn")
                || l.contains("golive")
                || l.contains("dave")
                || l.contains("udp")
        })
        .collect();
    let tail_start = lines.len().saturating_sub(MAX_LINES);
    let _ = writeln!(out, "source={}", path.display());
    let mut written = 0usize;
    for line in &lines[tail_start..] {
        let safe = redact_sensitive_log_line(line);
        let clipped = truncate_chars(&safe, 400);
        if written + clipped.len() + 1 > MAX_OUT_BYTES {
            out.push_str("...(truncated at 32 KiB)\n");
            break;
        }
        out.push_str(&clipped);
        out.push('\n');
        written += clipped.len() + 1;
    }
}

/// Writes a sanitized diagnostic report (no private keys, preshared keys, passwords, or OAuth tokens).
pub fn export_diagnostic_report(
    data_dir: &Path,
    settings: &crate::settings::AppSettings,
    installs: &[DiscordInstallation],
    assets: Option<&SingBoxAssets>,
    out_path: &Path,
) -> Result<PathBuf, String> {
    let mut report = String::with_capacity(8192);
    let _ = writeln!(report, "=== ShareCordBR Diagnostic Report ===");
    let _ = writeln!(report, "version={}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(report, "timestamp_unix_ms={}", unix_ms());
    let _ = writeln!(report, "target_mode={:?}", settings.target_mode);
    let _ = writeln!(report, "routing_mode={:?}", settings.routing_mode);
    let _ = writeln!(
        report,
        "auto_restart_discord={}",
        settings.auto_restart_discord
    );
    let _ = writeln!(report, "minimize_to_tray={}", settings.minimize_to_tray);

    report.push_str("\n=== Active WireGuard Profile (sanitized) ===\n");
    let loaded_wg = settings
        .active_profile_path
        .as_deref()
        .and_then(|p| crate::wireguard::load_profile_file(p).ok().map(|w| (p, w)));
    if let Some((path, ref wg)) = loaded_wg {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("profile.conf");
        let sum = wg.summary(name);
        let _ = writeln!(report, "profile_name={}", sum.profile_name);
        let _ = writeln!(report, "endpoint={}", sum.endpoint_display);
        let _ = writeln!(report, "effective_mtu={}", sum.effective_mtu);
        let _ = writeln!(report, "has_ipv6={}", sum.has_ipv6);
        let _ = writeln!(report, "client_addresses={:?}", sum.client_addresses);
        let _ = writeln!(
            report,
            "location={:?}/{:?}/{:?}",
            sum.country_code, sum.city, sum.server_name
        );
        let diag = diagnose_tunnel(wg, data_dir, assets);
        let (summary, is_warn) = diag.format_summary();
        report.push_str("\n=== Live Tunnel Diagnosis ===\n");
        let _ = writeln!(report, "tunnel_active={}", diag.tunnel_active);
        let _ = writeln!(report, "adapter_up={}", diag.adapter_up);
        let _ = writeln!(report, "adapter_stats={:?}", diag.adapter_stats);
        let _ = writeln!(report, "peer_resolved_ip={:?}", diag.peer_resolved_ip);
        let _ = writeln!(report, "peer_udp_route_ok={}", diag.peer_udp_route_ok);
        let _ = writeln!(report, "base_br_rtt_ms={:?}", diag.base_br_rtt_ms);
        let _ = writeln!(report, "discord_tcp_rtt_ms={:?}", diag.discord_tcp_rtt_ms);
        let _ = writeln!(report, "wg_e2e={:?}", diag.wg_e2e);
        let _ = writeln!(report, "summary_warn={is_warn} summary={summary}");
    } else {
        report.push_str("(no active valid WireGuard profile loaded)\n");
    }

    report.push_str("\n=== daemon-status.json ===\n");
    match fs::read_to_string(status_file_path(data_dir)) {
        Ok(text) => {
            report.push_str(&text);
            if !text.ends_with('\n') {
                report.push('\n');
            }
        }
        Err(_) => report.push_str("(missing)\n"),
    }

    report.push_str("\n=== daemon-diag.txt ===\n");
    match fs::read_to_string(daemon_diag_log_path(data_dir)) {
        Ok(text) => {
            report.push_str(&text);
            if !text.ends_with('\n') {
                report.push('\n');
            }
        }
        Err(_) => report.push_str("(missing)\n"),
    }

    report.push_str("\n=== Detected Discord Installations ===\n");
    for inst in installs {
        let _ = writeln!(
            report,
            "kind={} version={} exe={} has_media_exe={} running={}",
            inst.kind.label(),
            inst.version,
            inst.executable.display(),
            inst.has_media_exe,
            inst.running
        );
    }
    let targets = collect_routing_targets(settings.target_mode, installs);
    let _ = writeln!(report, "targets.process_paths={:?}", targets.process_paths);
    let _ = writeln!(report, "targets.process_names={:?}", targets.process_names);
    let _ = writeln!(
        report,
        "targets.process_path_regex={:?}",
        targets.process_path_regex
    );

    report.push_str("\n=== Discord Phoenix Log Tail (filtered & redacted) ===\n");
    if let Some(log_path) = find_newest_phoenix_log() {
        append_phoenix_log_tail(&mut report, &log_path);
    } else {
        report.push_str("(no libdiscord.log found)\n");
    }

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = unique_temp_path(out_path);
    fs::write(&tmp, report.as_bytes())
        .map_err(|e| format!("Falha ao gravar relatório de diagnóstico: {e}"))?;
    if let Err(e) = atomic_replace_file(&tmp, out_path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Falha ao finalizar relatório de diagnóstico: {e}"));
    }
    Ok(out_path.to_path_buf())
}

#[cfg(windows)]
struct JobGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl JobGuard {
    fn attach(child: &Child) -> Option<Self> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };

        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return None;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok_info = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok_info == 0 {
            unsafe { CloseHandle(job) };
            return None;
        }
        let proc_handle = child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        if unsafe { AssignProcessToJobObject(job, proc_handle) } == 0 {
            unsafe { CloseHandle(job) };
            return None;
        }
        Some(Self { handle: job })
    }
}

#[cfg(windows)]
impl Drop for JobGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        unsafe { CloseHandle(self.handle) };
    }
}

#[cfg(not(windows))]
struct JobGuard;

#[cfg(not(windows))]
impl JobGuard {
    fn attach(_child: &Child) -> Option<Self> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnosis_summary_warns_on_zero_rx_and_reports_healthy_tunnel() {
        let warn_diag = TunnelDiagnosis {
            tunnel_active: true,
            adapter_up: true,
            adapter_stats: Some(AdapterStats {
                in_octets: 0,
                out_octets: 1480,
            }),
            peer_resolved_ip: Some("185.159.157.2".parse().unwrap()),
            peer_udp_route_ok: true,
            base_br_rtt_ms: Some(12),
            discord_tcp_rtt_ms: Some(110),
            wg_e2e: None,
        };
        let (msg, is_warn) = warn_diag.format_summary();
        assert!(is_warn);
        assert!(msg.contains("RX 0 B"));

        let ok_diag = TunnelDiagnosis {
            tunnel_active: true,
            adapter_up: true,
            adapter_stats: Some(AdapterStats {
                in_octets: 65536,
                out_octets: 32768,
            }),
            peer_resolved_ip: Some("185.159.157.2".parse().unwrap()),
            peer_udp_route_ok: true,
            base_br_rtt_ms: Some(11),
            discord_tcp_rtt_ms: Some(115),
            wg_e2e: None,
        };
        let (ok_msg, ok_warn) = ok_diag.format_summary();
        assert!(!ok_warn);
        assert!(ok_msg.contains("RX 64.0 KB / TX 32.0 KB"));
    }

    #[test]
    fn parse_http_status_and_remote_success_classification() {
        assert_eq!(parse_http_status_code(b"HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(
            parse_http_status_code(b"HTTP/1.0 301 Moved Permanently\r\n"),
            Some(301)
        );
        assert_eq!(
            parse_http_status_code(b"HTTP/1.1 204 No Content\n"),
            Some(204)
        );
        assert_eq!(
            parse_http_status_code(b"HTTP/1.1 407 Proxy Auth\r\n"),
            Some(407)
        );
        assert_eq!(
            parse_http_status_code(b"HTTP/1.1 502 Bad Gateway\r\n"),
            Some(502)
        );
        assert_eq!(parse_http_status_code(b"NOT_HTTP"), None);
        assert_eq!(parse_http_status_code(b"HTTP/1.1 20"), None);

        for code in [200, 204, 301, 302, 307, 308] {
            assert!(is_remote_http_success(code), "expected {code} to succeed");
        }
        for code in [400, 403, 404, 407, 500, 502, 503, 504] {
            assert!(!is_remote_http_success(code), "expected {code} to fail");
        }
    }

    #[test]
    fn diagnosis_summary_classifies_wg_e2e_outcomes() {
        let jailed_active = TunnelDiagnosis {
            tunnel_active: true,
            adapter_up: true,
            adapter_stats: Some(AdapterStats {
                in_octets: 472_652,
                out_octets: 472_964,
            }),
            peer_resolved_ip: Some("151.243.141.162".parse().unwrap()),
            peer_udp_route_ok: true,
            base_br_rtt_ms: Some(15),
            discord_tcp_rtt_ms: Some(140),
            wg_e2e: Some(WireGuardE2eOutcome::HandshakeOkNoData),
        };
        let (msg, warn) = jailed_active.format_summary();
        assert!(
            warn,
            "active tunnel with 0 E2E data must warn even with RX > 0"
        );
        assert!(msg.contains("SEM passagem de dados"));

        let working_active = TunnelDiagnosis {
            wg_e2e: Some(WireGuardE2eOutcome::Working { rtt_ms: 145 }),
            ..jailed_active.clone()
        };
        let (msg, warn) = working_active.format_summary();
        assert!(!warn);
        assert!(msg.contains("145ms"));
        assert!(msg.contains("Túnel OK (dados validados"));

        let jailed_inactive = TunnelDiagnosis {
            tunnel_active: false,
            wg_e2e: Some(WireGuardE2eOutcome::HandshakeOkNoData),
            ..jailed_active.clone()
        };
        let (msg, warn) = jailed_inactive.format_summary();
        assert!(warn);
        assert!(msg.contains("Handshake WireGuard OK"));

        let no_hs = TunnelDiagnosis {
            tunnel_active: false,
            wg_e2e: Some(WireGuardE2eOutcome::NoHandshake),
            ..jailed_active.clone()
        };
        let (msg, warn) = no_hs.format_summary();
        assert!(warn);
        assert!(msg.contains("Sem resposta de handshake"));

        let working_inactive = TunnelDiagnosis {
            tunnel_active: false,
            wg_e2e: Some(WireGuardE2eOutcome::Working { rtt_ms: 120 }),
            ..jailed_active
        };
        let (msg, warn) = working_inactive.format_summary();
        assert!(!warn);
        assert!(msg.contains("WireGuard OK (dados validados em 120ms)"));
    }

    #[test]
    fn stderr_ring_prefers_fatal_and_error_lines() {
        let buf = Arc::new(Mutex::new(VecDeque::new()));
        {
            let mut g = buf.lock().unwrap();
            g.push_back("INFO[0000] starting".to_owned());
            g.push_back("FATAL[0001] bind error".to_owned());
            g.push_back("WARN[0001] cleanup".to_owned());
        }
        assert_eq!(
            latest_stderr_line(&buf).as_deref(),
            Some("FATAL[0001] bind error")
        );
    }

    #[test]
    fn wait_for_daemon_ready_cancels_cleanly_and_scrubs_config() {
        let dir = std::env::temp_dir().join(format!(
            "sharecord-tunnel-cancel-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let run_id = "test-run-1";
        let cfg_path = dir.join("sing-box.test-run-1.json");
        fs::write(&cfg_path, b"{\"secret\":true}").unwrap();
        let cancel = AtomicBool::new(true);

        let err = wait_for_daemon_ready(
            &dir,
            &cfg_path,
            run_id,
            unix_ms(),
            #[cfg(windows)]
            None,
            None,
            None,
            &cancel,
        )
        .expect_err("expected cancellation error");
        assert!(err.contains("cancelada"));
        assert!(!cfg_path.exists(), "temporary config should be scrubbed");
        assert!(
            stop_run_signal_path(&dir, run_id).exists(),
            "per-run stop signal should be written on cancel"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_diagnostic_report_sanitizes_keys_and_writes_summary() {
        use crate::discord::DiscordKind;
        use crate::settings::AppSettings;

        let dir = std::env::temp_dir().join(format!(
            "sharecord-diag-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let conf_path = dir.join("proton-test.conf");
        let secret_priv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let secret_psk = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
        let conf_body = format!(
            "[Interface]\nPrivateKey = {secret_priv}\nAddress = 10.2.0.2/32\n\n[Peer]\nPublicKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\nPresharedKey = {secret_psk}\nEndpoint = 185.159.157.2:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        fs::write(&conf_path, conf_body).unwrap();

        let settings = AppSettings {
            target_mode: TargetMode::Phoenix,
            routing_mode: RoutingMode::Full,
            active_profile_path: Some(conf_path),
            ..AppSettings::default()
        };
        let installs = vec![DiscordInstallation {
            kind: DiscordKind::PhoenixOfficial,
            version: "2.0.101991".into(),
            install_dir: dir.join("phoenix"),
            executable: dir.join("phoenix").join("DiscordDevelopment.exe"),
            helper_exes: vec![dir.join("phoenix").join("discord_media.exe")],
            has_media_exe: true,
            has_legacy_asar_patch: false,
            resources_dir: None,
            running: true,
        }];
        let out_path = dir.join("ShareCordBR-diagnostico.txt");
        export_diagnostic_report(&dir, &settings, &installs, None, &out_path).expect("export ok");

        let content = fs::read_to_string(&out_path).expect("read report");
        assert!(content.contains("ShareCordBR Diagnostic Report"));
        assert!(content.contains("version="));
        assert!(content.contains("target_mode=Phoenix"));
        assert!(content.contains("routing_mode=Full"));
        assert!(content.contains("DiscordDevelopment.exe"));
        assert!(!content.contains(secret_priv));
        assert!(!content.contains(secret_psk));
        assert!(!content.contains("PrivateKey"));
        assert!(!content.contains("PresharedKey"));
        assert!(
            redact_sensitive_log_line("{\"authorization\":\"Bearer xyz\"}").contains("redacted")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn try_read_daemon_status_reports_missing_on_empty_dir() {
        let dir = std::env::temp_dir().join(format!(
            "sharecord-status-missing-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(try_read_daemon_status(&dir), DaemonStatusRead::Missing);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_http_via_proxy_drains_headers_without_server_abort() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 512];
            let _ = sock.read(&mut req_buf);
            let mut resp = String::from("HTTP/1.1 301 Moved Permanently\r\n");
            for i in 0..20 {
                let _ = write!(&mut resp, "X-Pad-{i}: 0123456789abcdef0123456789\r\n");
            }
            resp.push_str("\r\n");
            sock.write_all(resp.as_bytes()).expect("server write_all");
            sock.flush().expect("server flush");
            let mut eof = [0u8; 16];
            let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
            let n = sock.read(&mut eof).expect("graceful close without RST");
            assert_eq!(n, 0);
        });

        let probe = ProbeInboundConfig {
            port,
            username: Zeroizing::new("user".into()),
            password: Zeroizing::new("pass".into()),
        };
        let rtt = probe_http_via_proxy(
            &probe,
            "1.0.0.1",
            "1.0.0.1",
            Instant::now() + Duration::from_secs(2),
            &mut || false,
        )
        .expect("probe ok");
        assert!(rtt < 2000);
        server.join().expect("server thread ok");
    }

    #[test]
    fn stderr_drain_preserves_panic_header_across_long_stack_trace() {
        let mut child = if cfg!(windows) {
            let mut cmd = Command::new("cmd");
            cmd.args([
                "/C",
                "echo panic: runtime nil pointer 1>&2 & for /L %i in (1,1,140) do @echo goroutine %i frame 1>&2",
            ]);
            cmd.stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        } else {
            let mut cmd = Command::new("sh");
            cmd.args([
                "-c",
                "echo 'panic: runtime nil pointer' >&2; i=1; while [ $i -le 140 ]; do echo \"goroutine $i frame\" >&2; i=$((i+1)); done",
            ]);
            cmd.stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        };
        let drain = spawn_stderr_drain(child.stderr.take());
        let _ = child.wait();
        drain.wait_briefly(Duration::from_secs(2));
        let msg = format_singbox_failure("sing-box encerrou", &drain);
        assert!(
            msg.contains("panic: runtime nil pointer"),
            "expected panic header preserved, got: {msg}"
        );
    }

    #[test]
    fn prewarm_file_page_cache_runs_safely_on_bounded_stack() {
        let path = std::env::temp_dir().join(format!(
            "sharecord-prewarm-{}-{}.bin",
            std::process::id(),
            unix_ms()
        ));
        let data = vec![0x5Au8; 320 * 1024];
        fs::write(&path, &data).expect("write temp prewarm file");
        let jh = spawn_prewarm_file_page_cache(path.clone()).expect("spawn prewarm thread");
        jh.join().expect("prewarm thread should not overflow stack");
        let _ = fs::remove_file(&path);
    }
}
