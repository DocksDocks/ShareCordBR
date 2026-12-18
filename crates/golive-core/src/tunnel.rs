use crate::discord::{DiscordInstallation, TargetMode, collect_routing_targets};
use crate::log_watcher::{DualLogTailer, StreamSplitter};
use crate::route_table::{AdapterStats, RouteController, query_adapter_stats};
use crate::routes::{
    IpPrefix, RoutingMode, exclude_peer_ip, full_mode_prefixes, is_public_routable,
    resolve_discord_hosts, split_base_prefixes,
};
use crate::settings::{SingBoxAssets, atomic_replace_file, unique_temp_path};
use crate::singbox::{
    TUN_INTERFACE_NAME, build_singbox_config, validate_config_with_singbox, verify_singbox_binary,
};
use crate::wireguard::WireGuardConfig;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const STDERR_RING_CAP: usize = 24;
const STDERR_LINE_MAX_CHARS: usize = 240;
const READY_POLL_MS: &[u64] = &[20, 35, 60, 100, 150];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub active: bool,
    pub pid: u32,
    pub mode: String,
    pub active_stream_routes: usize,
    #[serde(default)]
    pub extra_media_routes: usize,
    pub endpoint: String,
    pub error: Option<String>,
    pub updated_unix_ms: u64,
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn runtime_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("runtime")
}

pub fn status_file_path(data_dir: &Path) -> PathBuf {
    runtime_dir(data_dir).join("daemon-status.json")
}

pub fn stop_signal_path(data_dir: &Path) -> PathBuf {
    runtime_dir(data_dir).join("stop.signal")
}

pub fn runtime_config_path(data_dir: &Path) -> PathBuf {
    runtime_dir(data_dir).join("sing-box.json")
}

pub fn runtime_routes_path(data_dir: &Path) -> PathBuf {
    runtime_dir(data_dir).join("daemon-routes.json")
}

#[derive(Serialize, Deserialize)]
struct PrecomputedRoutes {
    base_split_routes: Vec<String>,
    full_static_prefixes: Vec<String>,
    peer_ip: Option<IpAddr>,
}

fn save_precomputed_routes(
    data_dir: &Path,
    base_split_routes: &[IpPrefix],
    full_static_prefixes: &[IpPrefix],
    peer_ip: Option<IpAddr>,
) {
    let payload = PrecomputedRoutes {
        base_split_routes: base_split_routes
            .iter()
            .map(|p| p.to_cidr_string())
            .collect(),
        full_static_prefixes: full_static_prefixes
            .iter()
            .map(|p| p.to_cidr_string())
            .collect(),
        peer_ip,
    };
    if let Ok(bytes) = serde_json::to_vec(&payload) {
        let path = runtime_routes_path(data_dir);
        let tmp = unique_temp_path(&path);
        if fs::write(&tmp, &bytes).is_ok() {
            let _ = atomic_replace_file(&tmp, &path);
        }
    }
}

fn load_and_remove_precomputed_routes(
    data_dir: &Path,
) -> Option<(Vec<IpPrefix>, Vec<IpPrefix>, Option<IpAddr>)> {
    let path = runtime_routes_path(data_dir);
    let raw = fs::read(&path).ok()?;
    let _ = fs::remove_file(&path);
    let parsed: PrecomputedRoutes = serde_json::from_slice(&raw).ok()?;
    let base = parsed
        .base_split_routes
        .iter()
        .filter_map(|s| IpPrefix::parse(s).ok())
        .collect();
    let full = parsed
        .full_static_prefixes
        .iter()
        .filter_map(|s| IpPrefix::parse(s).ok())
        .collect();
    Some((base, full, parsed.peer_ip))
}

fn scrub_and_remove_file(path: &Path) {
    if let Ok(mut file) = fs::OpenOptions::new().write(true).open(path)
        && let Ok(meta) = file.metadata()
    {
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
    let _ = fs::remove_file(path);
}

pub fn cleanup_stale_runtime(data_dir: &Path) {
    if !read_daemon_status(data_dir).is_some_and(|s| s.active) {
        scrub_and_remove_file(&runtime_config_path(data_dir));
        let _ = fs::remove_file(runtime_routes_path(data_dir));
        let _ = fs::remove_file(stop_signal_path(data_dir));
    }
}

pub fn read_daemon_status(data_dir: &Path) -> Option<DaemonStatus> {
    let raw = fs::read_to_string(status_file_path(data_dir)).ok()?;
    let mut status: DaemonStatus = serde_json::from_str(&raw).ok()?;
    if status.active && !is_process_alive(status.pid) {
        status.active = false;
    }
    Some(status)
}

fn write_daemon_status(data_dir: &Path, status: &DaemonStatus) {
    let path = status_file_path(data_dir);
    let tmp = unique_temp_path(&path);
    let Ok(bytes) = serde_json::to_vec(status) else {
        return;
    };
    if let Err(e) = fs::write(&tmp, &bytes) {
        if e.kind() == std::io::ErrorKind::NotFound {
            let _ = fs::create_dir_all(runtime_dir(data_dir));
            if fs::write(&tmp, &bytes).is_err() {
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

fn make_status(
    active: bool,
    pid: u32,
    mode: String,
    active_stream_routes: usize,
    extra_media_routes: usize,
    endpoint: String,
    error: Option<String>,
) -> DaemonStatus {
    DaemonStatus {
        active,
        pid,
        mode,
        active_stream_routes,
        extra_media_routes,
        endpoint,
        error,
        updated_unix_ms: unix_ms(),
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
fn is_process_alive(pid: u32) -> bool {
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
fn is_process_alive(_pid: u32) -> bool {
    false
}

pub fn resolve_peer_ip(host: &str, port: u16) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    (host, port)
        .to_socket_addrs()
        .ok()?
        .map(|s| s.ip())
        .find(|ip| is_public_routable(*ip))
}

fn resolve_endpoint_host(endpoint: &str) -> Option<IpAddr> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return Some(sock.ip());
    }
    if let Some((raw_host, raw_port)) = trimmed.rsplit_once(':')
        && let Ok(port) = raw_port.parse::<u16>()
    {
        let host = raw_host.trim_matches(['[', ']']);
        return resolve_peer_ip(host, port);
    }
    resolve_peer_ip(trimmed, 51820)
}

pub struct PreparedTunnelConfig {
    pub config: serde_json::Value,
    pub peer_ip: Option<IpAddr>,
    pub base_split_routes: Vec<IpPrefix>,
    pub full_static_prefixes: Vec<IpPrefix>,
}

/// Fast connect-path config preparation: skips duplicate 74 MB SHA-256 and pre-UAC `sing-box check`
/// because the elevated daemon runs authoritative SHA-256 verification and captures `sing-box run` errors.
pub fn prepare_tunnel_config(
    wg: &WireGuardConfig,
    target_mode: TargetMode,
    routing_mode: RoutingMode,
    installs: &[DiscordInstallation],
    assets: &SingBoxAssets,
) -> Result<PreparedTunnelConfig, String> {
    if !assets.exe_path.is_file() || !assets.manifest_path.is_file() {
        return Err(format!(
            "Binario sing-box nao encontrado em {}. Execute scripts/prepare-singbox.ps1.",
            assets.exe_path.display()
        ));
    }
    let targets = collect_routing_targets(target_mode, installs);
    if targets.process_paths.is_empty() && targets.process_names.is_empty() {
        return Err("Nenhum processo Discord selecionado ou encontrado para o modo atual.".into());
    }
    let (resolved, peer_ip) = std::thread::scope(|scope| {
        let h_hosts = scope.spawn(resolve_discord_hosts);
        let h_peer = scope.spawn(|| resolve_peer_ip(&wg.peer.endpoint_host, wg.peer.endpoint_port));
        (
            h_hosts.join().unwrap_or_default(),
            h_peer.join().unwrap_or(None),
        )
    });
    let base_split_routes = exclude_peer_ip(&split_base_prefixes(&resolved), peer_ip);
    let full_static_prefixes = exclude_peer_ip(&full_mode_prefixes(&resolved), peer_ip);
    let route_addresses = match routing_mode {
        RoutingMode::Full => &full_static_prefixes,
        RoutingMode::SplitVoiceBr => &base_split_routes,
    };
    let config = build_singbox_config(wg, &targets, routing_mode, route_addresses, peer_ip);
    Ok(PreparedTunnelConfig {
        config,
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
    validate_config_with_singbox(&assets.exe_path, &prepared.config)?;
    Ok(prepared.config)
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
    mut on_stage: F,
) -> Result<(), String>
where
    F: FnMut(&'static str),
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
    let prepared = prepare_tunnel_config(wg, target_mode, routing_mode, installs, assets)?;
    if cancel.load(Ordering::Acquire) {
        return Err("Conexão cancelada.".into());
    }

    let peer_ip = prepared.peer_ip;
    let rt_dir = runtime_dir(data_dir);
    fs::create_dir_all(&rt_dir)
        .map_err(|e| format!("Falha ao preparar diretorio de execucao: {e}"))?;

    let _ = fs::remove_file(stop_signal_path(data_dir));

    let cfg_path = runtime_config_path(data_dir);
    let cfg_bytes = serde_json::to_vec(&prepared.config)
        .map_err(|e| format!("Falha ao serializar configuracao do sing-box: {e}"))?;
    fs::write(&cfg_path, &cfg_bytes)
        .map_err(|e| format!("Falha ao gravar configuracao temporaria do sing-box: {e}"))?;
    save_precomputed_routes(
        data_dir,
        &prepared.base_split_routes,
        &prepared.full_static_prefixes,
        peer_ip,
    );

    let current_exe = match std::env::current_exe() {
        Ok(exe) if exe.is_file() => exe,
        Ok(_) => {
            scrub_and_remove_file(&cfg_path);
            let _ = fs::remove_file(runtime_routes_path(data_dir));
            return Err(
                "O executável foi atualizado enquanto estava aberto. Feche e abra o ShareCordBR novamente."
                    .into(),
            );
        }
        Err(e) => {
            scrub_and_remove_file(&cfg_path);
            let _ = fs::remove_file(runtime_routes_path(data_dir));
            return Err(format!(
                "Nao foi possivel localizar o proprio executavel: {e}"
            ));
        }
    };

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
    ];
    if let Some(ip) = peer_ip {
        args.push("--peer-ip".to_owned());
        args.push(ip.to_string());
    }

    // Clear stale daemon status before spawning so we never misread an earlier run's state.
    let started_ms = unix_ms();
    let _ = fs::remove_file(status_file_path(data_dir));

    let mut local_child: Option<Child> = None;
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
                let _ = fs::remove_file(runtime_routes_path(data_dir));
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
                let _ = fs::remove_file(runtime_routes_path(data_dir));
                return Err(err);
            }
        }
    };

    wait_for_daemon_ready(
        data_dir,
        &cfg_path,
        started_ms,
        elevated_child.as_ref(),
        local_child.as_mut(),
        cancel,
    )
}

fn wait_for_daemon_ready(
    data_dir: &Path,
    cfg_path: &Path,
    started_ms: u64,
    elevated_child: Option<&ElevatedChild>,
    mut local_child: Option<&mut Child>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut poll_idx = 0usize;
    loop {
        if cancel.load(Ordering::Acquire) {
            let _ = fs::create_dir_all(runtime_dir(data_dir));
            let _ = fs::write(stop_signal_path(data_dir), b"stop");
            scrub_and_remove_file(cfg_path);
            let _ = fs::remove_file(runtime_routes_path(data_dir));
            if read_daemon_status(data_dir).is_some_and(|s| s.active) {
                let _ = stop_tunnel(data_dir);
            }
            return Err("Conexão cancelada.".into());
        }
        if let Some(status) = read_daemon_status(data_dir)
            && status.updated_unix_ms >= started_ms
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
            // Check immediately before sleeping briefly in case status flush is in flight.
            for wait_ms in [0u64, 30, 80] {
                if wait_ms > 0 {
                    thread::sleep(Duration::from_millis(wait_ms));
                }
                if let Some(status) = read_daemon_status(data_dir)
                    && status.updated_unix_ms >= started_ms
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
            let _ = fs::remove_file(runtime_routes_path(data_dir));
            return Err(format!(
                "O processo elevado encerrou antes de iniciar o túnel (código {code})."
            ));
        }
        if Instant::now() >= deadline {
            scrub_and_remove_file(cfg_path);
            let _ = fs::remove_file(runtime_routes_path(data_dir));
            return Err("Tempo limite aguardando o adaptador Wintun iniciar.".into());
        }
        let delay = READY_POLL_MS[poll_idx.min(READY_POLL_MS.len() - 1)];
        poll_idx = poll_idx.saturating_add(1);
        thread::sleep(Duration::from_millis(delay));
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
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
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
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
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

pub fn stop_tunnel(data_dir: &Path) -> Result<(), String> {
    let tracked_pid = read_daemon_status(data_dir)
        .filter(|s| s.active)
        .map(|s| s.pid);
    let signal = stop_signal_path(data_dir);
    let rt = runtime_dir(data_dir);
    fs::create_dir_all(&rt).map_err(|e| format!("Falha ao acessar runtime: {e}"))?;
    fs::write(&signal, b"stop").map_err(|e| format!("Falha ao sinalizar parada do tunel: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut delay_ms = 20u64;
    loop {
        match read_daemon_status(data_dir) {
            Some(s) if s.active => {
                if Instant::now() >= deadline {
                    return Err("O daemon do tunel nao encerrou no tempo esperado.".into());
                }
            }
            None if tracked_pid.is_some_and(is_process_alive) => {
                if Instant::now() >= deadline {
                    return Err("O daemon do tunel nao encerrou no tempo esperado.".into());
                }
            }
            _ => break,
        }
        thread::sleep(Duration::from_millis(delay_ms));
        delay_ms = (delay_ms * 2).min(80);
    }

    let _ = fs::remove_file(&signal);
    scrub_and_remove_file(&runtime_config_path(data_dir));
    let _ = fs::remove_file(runtime_routes_path(data_dir));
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
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => format!("{}...", &s[..idx]),
        None => s.to_owned(),
    }
}

fn latest_stderr_line(buf: &Arc<Mutex<VecDeque<String>>>) -> Option<String> {
    let guard = buf.lock().ok()?;
    for line in guard.iter().rev() {
        let upper = line.to_ascii_uppercase();
        if upper.contains("FATAL") || upper.contains("ERROR") {
            return Some(line.clone());
        }
    }
    guard.back().cloned()
}

struct StderrDrain {
    lines: Arc<Mutex<VecDeque<String>>>,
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
    let lines = Arc::new(Mutex::new(VecDeque::with_capacity(STDERR_RING_CAP)));
    let done = Arc::new((Mutex::new(false), Condvar::new()));
    let Some(stream) = stderr else {
        if let Ok(mut g) = done.0.lock() {
            *g = true;
        }
        return StderrDrain { lines, done };
    };
    let ring = Arc::clone(&lines);
    let done_sig = Arc::clone(&done);
    let spawned = thread::Builder::new()
        .name("singbox-stderr".into())
        .spawn(move || {
            let reader = BufReader::new(stream);
            for line_res in reader.lines() {
                let Ok(raw) = line_res else {
                    break;
                };
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let cleaned = truncate_chars(trimmed, STDERR_LINE_MAX_CHARS);
                if let Ok(mut guard) = ring.lock() {
                    if guard.len() >= STDERR_RING_CAP {
                        guard.pop_front();
                    }
                    guard.push_back(cleaned);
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
    StderrDrain { lines, done }
}

fn format_singbox_failure(prefix: &str, stderr_buf: &Arc<Mutex<VecDeque<String>>>) -> String {
    match latest_stderr_line(stderr_buf) {
        Some(detail) => format!("{prefix}: {detail}"),
        None => prefix.to_owned(),
    }
}

pub fn run_tunnel_daemon(args: DaemonArgs) -> Result<(), String> {
    let pid = std::process::id();
    let mode_label = args.mode.cli_value().to_owned();
    let mut status_doc = make_status(false, pid, mode_label, 0, 0, args.endpoint, None);
    let stop_file = stop_signal_path(&args.state_dir);

    if let Err(err) = verify_singbox_binary(&args.singbox_exe, &args.manifest_path) {
        scrub_and_remove_file(&args.config_path);
        let _ = fs::remove_file(runtime_routes_path(&args.state_dir));
        status_doc.error = Some(err.clone());
        status_doc.updated_unix_ms = unix_ms();
        write_daemon_status(&args.state_dir, &status_doc);
        return Err(err);
    }

    let mut config_bytes = match fs::read(&args.config_path) {
        Ok(bytes) => {
            scrub_and_remove_file(&args.config_path);
            bytes
        }
        Err(e) => {
            scrub_and_remove_file(&args.config_path);
            let _ = fs::remove_file(runtime_routes_path(&args.state_dir));
            let err = format!("Falha ao ler configuracao do tunel: {e}");
            status_doc.error = Some(err.clone());
            status_doc.updated_unix_ms = unix_ms();
            write_daemon_status(&args.state_dir, &status_doc);
            return Err(err);
        }
    };

    let mut cmd = Command::new(&args.singbox_exe);
    cmd.args(["run", "-c", "stdin", "--disable-color"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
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
            config_bytes.fill(0);
            let _ = fs::remove_file(runtime_routes_path(&args.state_dir));
            let err = format!("Falha ao iniciar sing-box: {e}");
            status_doc.error = Some(err.clone());
            status_doc.updated_unix_ms = unix_ms();
            write_daemon_status(&args.state_dir, &status_doc);
            return Err(err);
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&config_bytes);
        let _ = stdin.flush();
    }
    config_bytes.fill(0);

    let stderr_drain = spawn_stderr_drain(child.stderr.take());
    let _job = JobGuard::attach(&child);

    // Wait for sing-box to create the Wintun adapter while watching for exit or early cancellation
    let adapter_deadline = Instant::now() + Duration::from_secs(12);
    let mut poll_idx = 0usize;
    let mut route_ctrl = loop {
        if stop_file.exists() {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(runtime_routes_path(&args.state_dir));
            let _ = fs::remove_file(&stop_file);
            status_doc.active = false;
            status_doc.error = Some("Conexão cancelada.".into());
            status_doc.updated_unix_ms = unix_ms();
            write_daemon_status(&args.state_dir, &status_doc);
            return Err("Conexão cancelada.".into());
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                stderr_drain.wait_briefly(Duration::from_millis(80));
                let _ = fs::remove_file(runtime_routes_path(&args.state_dir));
                let err = format_singbox_failure(
                    &format!("sing-box encerrou ao iniciar ({status})"),
                    &stderr_drain.lines,
                );
                status_doc.error = Some(err.clone());
                status_doc.updated_unix_ms = unix_ms();
                write_daemon_status(&args.state_dir, &status_doc);
                return Err(err);
            }
            Ok(None) => {}
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(runtime_routes_path(&args.state_dir));
                let err = format!("Erro ao verificar sing-box: {e}");
                status_doc.error = Some(err.clone());
                status_doc.updated_unix_ms = unix_ms();
                write_daemon_status(&args.state_dir, &status_doc);
                return Err(err);
            }
        }

        match RouteController::try_open_adapter(TUN_INTERFACE_NAME) {
            Ok(Some(ctrl)) => break ctrl,
            Ok(None) => {}
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(runtime_routes_path(&args.state_dir));
                status_doc.error = Some(err.clone());
                status_doc.updated_unix_ms = unix_ms();
                write_daemon_status(&args.state_dir, &status_doc);
                return Err(err);
            }
        }

        if Instant::now() >= adapter_deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(runtime_routes_path(&args.state_dir));
            let err = format_singbox_failure(
                &format!("Adaptador '{TUN_INTERFACE_NAME}' nao ficou disponivel em 12s"),
                &stderr_drain.lines,
            );
            status_doc.error = Some(err.clone());
            status_doc.updated_unix_ms = unix_ms();
            write_daemon_status(&args.state_dir, &status_doc);
            return Err(err);
        }
        let delay = READY_POLL_MS[poll_idx.min(READY_POLL_MS.len() - 1)];
        poll_idx = poll_idx.saturating_add(1);
        thread::sleep(Duration::from_millis(delay));
    };

    let (base_split_routes, full_static_prefixes, peer_ip) = if let Some((
        base,
        full,
        cached_peer,
    )) =
        load_and_remove_precomputed_routes(&args.state_dir)
    {
        (base, full, args.peer_ip.or(cached_peer))
    } else {
        let p_ip = args
            .peer_ip
            .or_else(|| resolve_endpoint_host(&status_doc.endpoint));
        let resolved_hosts = resolve_discord_hosts();
        (
            exclude_peer_ip(&split_base_prefixes(&resolved_hosts), p_ip),
            exclude_peer_ip(&full_mode_prefixes(&resolved_hosts), p_ip),
            p_ip,
        )
    };

    if args.mode == RoutingMode::SplitVoiceBr
        && let Err(err) = route_ctrl.sync(&base_split_routes)
    {
        let _ = child.kill();
        let _ = child.wait();
        status_doc.error = Some(err.clone());
        status_doc.updated_unix_ms = unix_ms();
        write_daemon_status(&args.state_dir, &status_doc);
        return Err(err);
    }

    let mut splitter = StreamSplitter::new();
    let mut tailer = DualLogTailer::new_seeded(
        std::env::var_os("APPDATA").map(PathBuf::from),
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
        &mut splitter,
    );
    let mut exit_err: Option<String> = None;

    let mut last_reported_streams = 0usize;
    let mut last_full_extras: Vec<IpPrefix> = Vec::new();
    let mut desired_buf: Vec<IpPrefix> = Vec::with_capacity(base_split_routes.len() + 32);

    status_doc.active = true;
    status_doc.active_stream_routes = 0;
    status_doc.extra_media_routes = 0;
    status_doc.error = None;
    status_doc.updated_unix_ms = unix_ms();
    write_daemon_status(&args.state_dir, &status_doc);

    loop {
        if stop_file.exists() {
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                stderr_drain.wait_briefly(Duration::from_millis(80));
                if !status.success() {
                    exit_err = Some(format_singbox_failure(
                        &format!("sing-box encerrou inesperadamente ({status})"),
                        &stderr_drain.lines,
                    ));
                }
                break;
            }
            Ok(None) => {}
            Err(e) => {
                exit_err = Some(format!("Erro monitorando sing-box: {e}"));
                break;
            }
        }

        let now = Instant::now();
        let split_changed = tailer.poll(&mut splitter, now);

        match args.mode {
            RoutingMode::SplitVoiceBr => {
                if split_changed {
                    desired_buf.clear();
                    desired_buf.extend_from_slice(&base_split_routes);
                    let dynamic = exclude_peer_ip(&splitter.active_prefixes(now), peer_ip);
                    desired_buf.extend_from_slice(&dynamic);
                    let _ = route_ctrl.sync_with_options(&desired_buf, false);

                    let stream_count = splitter.active_stream_count();
                    if stream_count != last_reported_streams {
                        last_reported_streams = stream_count;
                        status_doc.active_stream_routes = stream_count;
                        status_doc.updated_unix_ms = unix_ms();
                        write_daemon_status(&args.state_dir, &status_doc);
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
                        write_daemon_status(&args.state_dir, &status_doc);
                    }
                }
            }
        }

        let poll_interval = match args.mode {
            RoutingMode::SplitVoiceBr => {
                if splitter.is_pending() {
                    Duration::from_millis(20)
                } else if last_reported_streams > 0 {
                    Duration::from_millis(50)
                } else {
                    Duration::from_millis(100)
                }
            }
            RoutingMode::Full => {
                if split_changed {
                    Duration::from_millis(50)
                } else {
                    Duration::from_millis(150)
                }
            }
        };
        thread::sleep(poll_interval);
    }

    route_ctrl.clear();
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_file(&stop_file);

    status_doc.active = false;
    status_doc.active_stream_routes = 0;
    status_doc.extra_media_routes = 0;
    status_doc.error = exit_err.clone();
    status_doc.updated_unix_ms = unix_ms();
    write_daemon_status(&args.state_dir, &status_doc);

    match exit_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

pub fn probe_direct_tcp_rtt(host: &str, port: u16) -> Option<u128> {
    let addr = if let Ok(ip) = host.parse::<IpAddr>() {
        std::net::SocketAddr::new(ip, port)
    } else {
        let mut addrs = (host, port).to_socket_addrs().ok()?;
        let mut fallback_v6 = None;
        let mut chosen = None;
        for a in addrs.by_ref() {
            if a.is_ipv4() {
                chosen = Some(a);
                break;
            } else if fallback_v6.is_none() {
                fallback_v6 = Some(a);
            }
        }
        chosen.or(fallback_v6)?
    };
    let start = Instant::now();
    if TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok() {
        Some(start.elapsed().as_millis())
    } else {
        None
    }
}

/// Measures round-trip latency to a WireGuard peer using concurrent TCP SYN->SYN-ACK/RST probes.
pub fn probe_endpoint_rtt_ms(host: &str, port: u16) -> Option<u32> {
    let ip = resolve_peer_ip(host, port)?;
    probe_endpoint_rtt_ms_with_ip(ip, port)
}

pub fn probe_endpoint_rtt_ms_with_ip(ip: IpAddr, port: u16) -> Option<u32> {
    let ports: &[u16] = if port == 443 { &[443] } else { &[443, port] };
    let results: Vec<Option<u32>> = std::thread::scope(|scope| {
        let handles: Vec<_> = ports
            .iter()
            .map(|&probe_port| {
                scope.spawn(move || {
                    let addr = std::net::SocketAddr::new(ip, probe_port);
                    let mut best: Option<u32> = None;
                    for _ in 0..2 {
                        let start = Instant::now();
                        let res = TcpStream::connect_timeout(&addr, Duration::from_millis(550));
                        let got_reply = match &res {
                            Ok(_) => true,
                            Err(e) => e.kind() == std::io::ErrorKind::ConnectionRefused,
                        };
                        if got_reply {
                            let ms = start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
                            best = Some(best.map_or(ms, |prev| prev.min(ms)));
                        } else if matches!(&res, Err(e) if e.kind() == std::io::ErrorKind::TimedOut)
                        {
                            break;
                        }
                    }
                    best
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    results.into_iter().flatten().min()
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
                        "Túnel OK • RX {} / TX {} • Peer {peer_str} • BR {br_str} | Discord {discord_str}",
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

pub fn diagnose_tunnel(wg: &WireGuardConfig, data_dir: &Path) -> TunnelDiagnosis {
    let tunnel_active = read_daemon_status(data_dir).is_some_and(|s| s.active);
    let adapter_stats = query_adapter_stats(TUN_INTERFACE_NAME);
    let adapter_up = adapter_stats.is_some();
    let (peer_resolved_ip, base_br_rtt_ms, discord_tcp_rtt_ms) = std::thread::scope(|scope| {
        let h_peer = scope.spawn(|| resolve_peer_ip(&wg.peer.endpoint_host, wg.peer.endpoint_port));
        let h_br = scope.spawn(|| probe_direct_tcp_rtt("1.1.1.1", 443));
        let h_dc = scope.spawn(|| probe_direct_tcp_rtt("discord.com", 443));
        (
            h_peer.join().unwrap_or(None),
            h_br.join().unwrap_or(None),
            h_dc.join().unwrap_or(None),
        )
    });
    let peer_udp_route_ok = !tunnel_active
        && peer_resolved_ip.is_some_and(|ip| check_udp_route_to_peer(ip, wg.peer.endpoint_port));

    TunnelDiagnosis {
        tunnel_active,
        adapter_up,
        adapter_stats,
        peer_resolved_ip,
        peer_udp_route_ok,
        base_br_rtt_ms,
        discord_tcp_rtt_ms,
    }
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
        };
        let (ok_msg, ok_warn) = ok_diag.format_summary();
        assert!(!ok_warn);
        assert!(ok_msg.contains("RX 64.0 KB / TX 32.0 KB"));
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
        let cfg_path = dir.join("sing-box.json");
        fs::write(&cfg_path, b"{\"secret\":true}").unwrap();
        let cancel = AtomicBool::new(true);

        let err = wait_for_daemon_ready(&dir, &cfg_path, unix_ms(), None, None, &cancel)
            .expect_err("expected cancellation error");
        assert!(err.contains("cancelada"));
        assert!(!cfg_path.exists(), "temporary config should be scrubbed");
        assert!(
            stop_signal_path(&dir).exists(),
            "stop signal should be written unconditionally on cancel"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
