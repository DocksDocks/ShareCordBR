#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

mod captcha_webview;
mod embedded_runtime;
mod ui;

use golive_core::discord::{TargetMode, collect_routing_targets, discover_installations};
use golive_core::proton::proton_session_path;
use golive_core::routes::{RoutingMode, resolve_discord_hosts_cached};
use golive_core::settings::{
    AppSettings, data_dir, load_settings, resolve_singbox_assets_in, set_process_background_mode,
    trim_process_memory, try_claim_trim_cooldown,
};
use golive_core::tunnel::{
    DaemonArgs, DaemonStatus, DaemonStatusRead, build_and_validate_config,
    cleanup_stale_runtime_unchecked, is_daemon_process_alive, read_daemon_status,
    run_tunnel_daemon, signal_tunnel_stop_fast, status_file_path, stop_tunnel,
    try_read_daemon_status,
};
use golive_core::wireguard::{
    discover_confs_in_limited, find_newest_valid_conf_in, load_profile_file,
};
use rune::{
    App, AppSpec, CloseResponse, CpuFirst, GpuMemoryPolicy, Label, QuitReason, QuitResponse,
    Titlebar, Tray, TrayEvent, TraySpec, Tx, WindowHandle,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use ui::{
    AppState, PollerWake, TITLEBAR_HEIGHT, build_tray_icon, build_tray_menu,
    finish_downloaded_proton_import, toggle_tunnel_async, view,
};

const APP_ID: &str = "br.com.sharecordbr.app";
const DOWNLOADS_WATCH_TTL_MS: u64 = 10 * 60 * 1000;
const BG_THREAD_STACK_BYTES: usize = 512 * 1024;
const TRIM_THREAD_STACK_BYTES: usize = 256 * 1024;
static STOP_POLLER: AtomicBool = AtomicBool::new(false);
static TRIM_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

fn spawn_memory_trim(delay: Duration, throttled_gap: Option<Duration>) {
    if let Some(gap) = throttled_gap
        && !try_claim_trim_cooldown(gap)
    {
        return;
    }
    if TRIM_IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let spawned = thread::Builder::new()
        .name("mem-trim".into())
        .stack_size(TRIM_THREAD_STACK_BYTES)
        .spawn(move || {
            struct ResetFlag;
            impl Drop for ResetFlag {
                fn drop(&mut self) {
                    TRIM_IN_FLIGHT.store(false, Ordering::Release);
                }
            }
            let _reset = ResetFlag;
            if !delay.is_zero() {
                thread::sleep(delay);
            }
            trim_process_memory();
        });
    if spawned.is_err() {
        TRIM_IN_FLIGHT.store(false, Ordering::Release);
    }
}

fn on_window_rest(s: &mut AppState, _tx: &mut Tx) -> bool {
    s.trim_idle_memory();
    if !s.headless {
        // Delay slightly so Rune finishes RuntimeCore::rest() / CpuPainter::give_back() first.
        spawn_memory_trim(Duration::from_millis(200), Some(Duration::from_secs(30)));
    }
    false
}

fn on_memory_warning(s: &mut AppState, tx: &mut Tx) -> bool {
    s.trim_idle_memory();
    tx.request_cold_trim();
    if !s.headless {
        spawn_memory_trim(Duration::ZERO, None);
    }
    false
}

fn on_window_visibility(s: &mut AppState, visible: bool, _tx: &mut Tx) {
    if s.headless {
        return;
    }
    if visible {
        set_process_background_mode(false);
    } else {
        s.trim_idle_memory();
        set_process_background_mode(true);
        spawn_memory_trim(Duration::from_millis(200), Some(Duration::from_secs(15)));
    }
}

fn on_window_close(s: &mut AppState, tx: &mut Tx) {
    s.show_license_modal = false;
    s.show_settings_modal = false;
    if !s.is_applying_update() {
        s.show_update_modal = false;
    }
    if s.proton_modal
        .as_ref()
        .is_some_and(|m| !m.busy && m.hv.is_none() && m.pending_session.is_none())
    {
        s.close_proton_modal();
    }
    if s.proton_modal.is_none() {
        s.watch_downloads_since.store(0, Ordering::Release);
    }
    s.trim_idle_memory();
    tx.request_cold_trim();
    if !s.headless {
        set_process_background_mode(true);
        spawn_memory_trim(Duration::from_millis(250), None);
    }
}

fn file_meta_stamp(path: &Path) -> Option<(u64, SystemTime)> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()?))
}

fn daemon_status_visual_eq(a: &Option<DaemonStatus>, b: &Option<DaemonStatus>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => {
            x.active == y.active
                && x.active_stream_routes == y.active_stream_routes
                && x.active_camera_routes == y.active_camera_routes
                && x.endpoint == y.endpoint
                && x.error == y.error
                && x.wg_e2e_ok == y.wg_e2e_ok
                && x.wg_e2e_rtt_ms == y.wg_e2e_rtt_ms
        }
        _ => false,
    }
}

fn daemon_status_lifecycle_eq(a: &Option<DaemonStatus>, b: &Option<DaemonStatus>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => {
            daemon_status_visual_eq(a, b)
                && x.pid == y.pid
                && x.run_id == y.run_id
                && x.mode == y.mode
        }
        _ => false,
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn filter_rune_args(raw_args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw_args.len());
    let mut iter = raw_args.iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--autostart" => {}
            "--wait-pid" | "--cleanup-old-exe" => {
                let _ = iter.next();
            }
            _ => out.push(arg.clone()),
        }
    }
    out
}

fn run_cli_fast_paths(args: &[String]) -> Option<i32> {
    if args.iter().any(|a| a == "--tunnel-daemon") {
        let Some(state_dir) = parse_flag_value(args, "--state-dir").map(PathBuf::from) else {
            eprintln!("missing --state-dir");
            return Some(2);
        };
        let Some(mode_raw) = parse_flag_value(args, "--mode") else {
            eprintln!("missing --mode");
            return Some(2);
        };
        let Some(mode) = RoutingMode::from_cli(&mode_raw) else {
            eprintln!("invalid --mode: {mode_raw}");
            return Some(2);
        };
        let Some(config_path) = parse_flag_value(args, "--config").map(PathBuf::from) else {
            eprintln!("missing --config");
            return Some(2);
        };
        let Some(singbox_exe) = parse_flag_value(args, "--singbox").map(PathBuf::from) else {
            eprintln!("missing --singbox");
            return Some(2);
        };
        let Some(manifest_path) = parse_flag_value(args, "--manifest").map(PathBuf::from) else {
            eprintln!("missing --manifest");
            return Some(2);
        };
        let endpoint = parse_flag_value(args, "--endpoint").unwrap_or_default();
        let peer_ip = parse_flag_value(args, "--peer-ip").and_then(|s| s.parse().ok());
        let run_id = parse_flag_value(args, "--run-id").unwrap_or_default();
        let user_appdata = parse_flag_value(args, "--user-appdata").map(PathBuf::from);
        let user_localappdata = parse_flag_value(args, "--user-localappdata").map(PathBuf::from);

        return Some(
            match run_tunnel_daemon(DaemonArgs {
                state_dir,
                mode,
                config_path,
                singbox_exe,
                manifest_path,
                endpoint,
                peer_ip,
                run_id,
                user_appdata,
                user_localappdata,
            }) {
                Ok(()) => 0,
                Err(err) => {
                    eprintln!("GOLIVE_DAEMON_ERROR {err}");
                    1
                }
            },
        );
    }

    if args.iter().any(|a| a == "--check-runtime") {
        let dir = match data_dir() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("{e}");
                return Some(1);
            }
        };
        let extracted_stamp = match embedded_runtime::ensure_extracted_strict(&dir) {
            Ok(st) => st,
            Err(e) => {
                eprintln!("Embedded runtime extraction failed: {e}");
                return Some(1);
            }
        };
        let assets = match resolve_singbox_assets_in(&dir, cfg!(feature = "embed-runtime")) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("{e}");
                return Some(1);
            }
        };
        let already_verified = cfg!(feature = "embed-runtime")
            && extracted_stamp
                .as_ref()
                .is_some_and(|st| st.exe_path == assets.exe_path);
        if !already_verified
            && let Err(e) =
                golive_core::singbox::verify_singbox_binary(&assets.exe_path, &assets.manifest_path)
        {
            eprintln!("Runtime verification failed: {e}");
            return Some(1);
        }
        println!("ShareCordBR runtime OK: {}", assets.exe_path.display());
        return Some(0);
    }

    if args.iter().any(|a| a == "--check-discovery") {
        let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) else {
            eprintln!("LOCALAPPDATA not set");
            return Some(1);
        };
        let installs = discover_installations(&local, None);
        println!("Detected {} Discord installation(s):", installs.len());
        for inst in &installs {
            let exe_name = inst
                .executable
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Discord.exe");
            println!(
                "  - {} | version={} | exe={} | has_media_exe={} | running={} | legacy_asar={}",
                inst.kind.label(),
                inst.version,
                exe_name,
                inst.has_media_exe,
                inst.running,
                inst.has_legacy_asar_patch
            );
        }
        for mode in [TargetMode::Normal, TargetMode::Phoenix, TargetMode::Both] {
            let t = collect_routing_targets(mode, &installs);
            println!(
                "  Targets[{:?}]: {} path(s), {} regex(es), names={:?}",
                mode,
                t.process_paths.len(),
                t.process_path_regex.len(),
                t.process_names
            );
        }
        return Some(0);
    }

    if let Some(conf_path) = parse_flag_value(args, "--check-config").map(PathBuf::from) {
        let wg = match load_profile_file(&conf_path) {
            Ok(w) => w,
            Err(e) => {
                eprintln!("Invalid WireGuard config: {e}");
                return Some(1);
            }
        };
        let sum = wg.summary(
            conf_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("profile.conf"),
        );
        println!(
            "WireGuard profile OK: endpoint={}, ipv6_tunnel={}, mtu={}",
            sum.endpoint_display, sum.has_ipv6, sum.effective_mtu
        );
        let dir = data_dir().ok();
        if let Some(d) = dir.as_deref() {
            let _ = embedded_runtime::ensure_extracted(d);
        }
        let assets = match dir
            .as_deref()
            .map(|d| resolve_singbox_assets_in(d, cfg!(feature = "embed-runtime")))
            .unwrap_or_else(golive_core::settings::resolve_singbox_assets)
        {
            Ok(a) => a,
            Err(e) => {
                eprintln!("{e}");
                return Some(1);
            }
        };
        let installs = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|l| discover_installations(&l, None))
            .unwrap_or_default();

        for mode in [RoutingMode::Full, RoutingMode::SplitVoiceBr] {
            if let Err(e) =
                build_and_validate_config(&wg, TargetMode::Both, mode, &installs, &assets)
            {
                eprintln!("sing-box check failed ({mode:?}): {e}");
                return Some(1);
            }
        }
        println!("sing-box v1.14.10 validation OK for Full and SplitVoiceBr.");
        return Some(0);
    }

    None
}

fn on_close_request(s: &mut AppState, tx: &mut Tx) -> CloseResponse {
    if s.is_applying_update() {
        return CloseResponse::Defer;
    }
    if s.settings.minimize_to_tray && (s.is_tunnel_active() || (s.busy && !s.busy_disconnecting)) {
        CloseResponse::Close
    } else {
        tx.quit();
        CloseResponse::Defer
    }
}

fn on_quit_request(s: &mut AppState, _reason: QuitReason, _tx: &mut Tx) -> QuitResponse {
    let _ = s;
    QuitResponse::Quit
}

fn on_quit(s: &mut AppState, _tx: &mut Tx) {
    STOP_POLLER.store(true, Ordering::Release);
    s.poller_wake.notify();
    s.cancel_connect.store(true, Ordering::Release);
    s.captcha_handle.request_close();
    if !s.headless {
        if s.busy && !s.busy_disconnecting {
            signal_tunnel_stop_fast(&s.data_dir);
        } else if !s.busy_disconnecting
            && (s.is_tunnel_active() || read_daemon_status(&s.data_dir).is_some_and(|d| d.active))
        {
            let _ = stop_tunnel(&s.data_dir);
        }
    }
}

fn default_app_state() -> AppState {
    AppState::new(true)
}

struct PrewarmData {
    boot_dir: PathBuf,
    settings: AppSettings,
    status: Option<DaemonStatus>,
    status_meta: Option<(u64, SystemTime)>,
    extracted_stamp: Option<embedded_runtime::ExtractedStamp>,
    wg_summary: Option<golive_core::wireguard::WireGuardSummary>,
}

struct StartupSnapshot {
    dir: PathBuf,
    initial_status: Option<DaemonStatus>,
    initial_meta: Option<(u64, SystemTime)>,
    custom_phoenix_exe: Option<PathBuf>,
    has_active_profile: bool,
    needs_singbox_verify: bool,
}

#[derive(Clone)]
struct BackgroundServicesCtx {
    headless: bool,
    start_minimized: bool,
    services_started: Arc<AtomicBool>,
    update_check_started: Arc<AtomicBool>,
    update_dir: Arc<Mutex<Option<PathBuf>>>,
    app_handle: rune::AppHandle<AppState>,
    tray_slot: Arc<Mutex<Option<Tray>>>,
    watch_downloads_since: Arc<AtomicU64>,
    poller_wake: Arc<PollerWake>,
    connect_started: Arc<AtomicBool>,
    startup_scrub_lock: Arc<Mutex<()>>,
    startup_snapshot: Arc<Mutex<Option<StartupSnapshot>>>,
}

fn start_update_check_once(ctx: &BackgroundServicesCtx) {
    if ctx.headless || ctx.update_check_started.swap(true, Ordering::AcqRel) {
        return;
    }
    let upd_dir = ctx
        .update_dir
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_else(|| data_dir().unwrap_or_else(|_| std::env::temp_dir().join("ShareCordBR")));
    let h_upd = ctx.app_handle.clone();
    let _ = thread::Builder::new()
        .name("update-check".into())
        .stack_size(BG_THREAD_STACK_BYTES)
        .spawn(move || {
            if let Some(info) =
                golive_core::update::check_latest_update_cached(&upd_dir, env!("CARGO_PKG_VERSION"))
            {
                h_upd.update(move |s: &mut AppState, _| {
                    s.available_update = Some(info);
                });
            }
        });
}

fn start_background_services_once(ctx: &BackgroundServicesCtx) {
    if ctx.headless || ctx.services_started.swap(true, Ordering::AcqRel) {
        return;
    }

    let snap = ctx
        .startup_snapshot
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_else(|| StartupSnapshot {
            dir: data_dir().unwrap_or_else(|_| std::env::temp_dir().join("ShareCordBR")),
            initial_status: None,
            initial_meta: None,
            custom_phoenix_exe: None,
            has_active_profile: false,
            needs_singbox_verify: true,
        });
    let dir = snap.dir;
    *ctx.update_dir.lock().unwrap_or_else(|e| e.into_inner()) = Some(dir.clone());
    let initial_status = snap.initial_status;
    let initial_meta = snap.initial_meta;
    let custom_phoenix_exe = snap.custom_phoenix_exe;
    let has_active_profile = snap.has_active_profile;
    let needs_singbox_verify = snap.needs_singbox_verify;
    let initial_active = initial_status.as_ref().is_some_and(|d| d.active);
    ctx.app_handle.update_if(move |s: &mut AppState, _| {
        s.last_tray_active = Some(initial_active);
        if initial_active {
            ui::refresh_peer_rtt_async(s);
        }
        false
    });

    // Install tray icon off the UI thread so startup never waits on Shell_NotifyIcon.
    let h_tray = ctx.app_handle.clone();
    let tray_slot_bg = Arc::clone(&ctx.tray_slot);
    let fallback_open = ctx.start_minimized;
    let _ = thread::Builder::new()
        .name("tray-init".into())
        .stack_size(BG_THREAD_STACK_BYTES)
        .spawn(move || {
            let h_cb = h_tray.clone();
            let spec = TraySpec::new(APP_ID, "ShareCordBR", build_tray_icon(initial_active))
                .tooltip("ShareCordBR")
                .menu(build_tray_menu(initial_active));
            match Tray::new(spec, move |ev: TrayEvent| match ev {
                TrayEvent::Activate { token } => {
                    if let Some(tok) = token {
                        h_cb.activate(tok);
                    } else {
                        h_cb.open();
                    }
                }
                TrayEvent::Menu(id) => match id.as_str() {
                    "open" => h_cb.open(),
                    "toggle" => h_cb.update(|s: &mut AppState, _| toggle_tunnel_async(s)),
                    "quit" => h_cb.quit(),
                    _ => {}
                },
                _ => {}
            }) {
                Ok(tray) => {
                    *tray_slot_bg.lock().unwrap_or_else(|e| e.into_inner()) = Some(tray);
                    h_tray.update_if(|s: &mut AppState, _| {
                        s.last_tray_active = None;
                        s.sync_tray();
                        false
                    });
                }
                Err(err) => {
                    eprintln!("tray unavailable: {err}");
                    if fallback_open {
                        h_tray.open();
                    }
                }
            }
        });

    // Background startup scan: cleanup, login-item status/refresh, extraction (cold only), discovery, DNS prewarm
    let h_boot = ctx.app_handle.clone();
    let boot_task_dir = dir.clone();
    let connect_started_flag = Arc::clone(&ctx.connect_started);
    let scrub_lock = Arc::clone(&ctx.startup_scrub_lock);
    let trim_after_boot = ctx.start_minimized;
    let _ = thread::Builder::new()
        .name("startup-scan".into())
        .stack_size(BG_THREAD_STACK_BYTES)
        .spawn(move || {
            golive_core::update::cleanup_leftover_old_exe();

            let login_opts = ui::login_item_options();
            let login_status = rune::login_item::status_with(&login_opts);
            if login_status == rune::LoginItemStatus::Enabled {
                // Keep HKCU\...\Run pointing to the current path if the portable exe moved or updated.
                let _ = rune::login_item::enable_with(&login_opts);
            }

            let extracted_res = if needs_singbox_verify && cfg!(feature = "embed-runtime") {
                embedded_runtime::ensure_extracted(&boot_task_dir)
            } else {
                Ok(None)
            };
            let singbox_check = if needs_singbox_verify {
                Some(match extracted_res {
                    Ok(Some(stamp)) => Ok(Some((stamp.exe_path, stamp.size, stamp.mtime))),
                    Ok(None) => {
                        resolve_singbox_assets_in(&boot_task_dir, cfg!(feature = "embed-runtime"))
                            .and_then(|assets| {
                                golive_core::singbox::verify_singbox_binary(
                                    &assets.exe_path,
                                    &assets.manifest_path,
                                )?;
                                let stamp = file_meta_stamp(&assets.exe_path)
                                    .map(|(len, mtime)| (assets.exe_path, len, mtime));
                                Ok::<_, String>(stamp)
                            })
                    }
                    Err(e) => Err(e),
                })
            } else {
                None
            };

            // Pre-warm Discord DNS cache alongside filesystem discovery.
            let installs = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .map(|local| {
                    golive_core::discord::discover_installations(
                        &local,
                        custom_phoenix_exe.as_deref(),
                    )
                })
                .unwrap_or_default();
            let download_confs = if has_active_profile {
                Vec::new()
            } else if let Some(dl) =
                std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("Downloads"))
            {
                discover_confs_in_limited(&dl, 2)
            } else {
                Vec::new()
            };
            let has_saved_proton_session = proton_session_path(&boot_task_dir).is_file();
            if !trim_after_boot {
                let _ = resolve_discord_hosts_cached(None);
            }

            h_boot.update_if(move |s: &mut AppState, _| {
                let mut changed = false;
                if s.login_item_status != Some(login_status) {
                    s.login_item_status = Some(login_status);
                    changed = true;
                }
                if s.installs != installs {
                    s.installs = installs;
                    changed = true;
                }
                if s.download_confs != download_confs {
                    s.download_confs = download_confs;
                    changed = true;
                }
                if s.has_saved_proton_session != has_saved_proton_session {
                    s.has_saved_proton_session = has_saved_proton_session;
                    changed = true;
                }
                if let Some(check) = singbox_check {
                    changed = true;
                    match check {
                        Ok(stamp) => {
                            s.singbox_ready = true;
                            s.singbox_stamp = stamp;
                            s.singbox_detail = "sing-box 1.14.10 pronto".into();
                        }
                        Err(e) => {
                            s.singbox_ready = false;
                            s.singbox_stamp = None;
                            s.singbox_detail = e.clone();
                            s.status_is_error = true;
                            s.show_notice = true;
                            s.status_message = e;
                        }
                    }
                    s.bump_settings_card_rev();
                }
                if changed {
                    s.recompute_cached_labels();
                }
                changed
            });

            // Cleanup runs last so it never stalls UI readiness or races an active connect.
            if !initial_active && !connect_started_flag.load(Ordering::Acquire) {
                let _guard = scrub_lock.lock().unwrap_or_else(|e| e.into_inner());
                if !connect_started_flag.load(Ordering::Acquire)
                    && !read_daemon_status(&boot_task_dir).is_some_and(|d| d.active)
                {
                    cleanup_stale_runtime_unchecked(&boot_task_dir);
                }
            }
            if trim_after_boot {
                set_process_background_mode(true);
                trim_process_memory();
            }
        });

    // Adaptive event-driven daemon + Downloads .conf monitor
    let h_poll = ctx.app_handle.clone();
    let watch_dl = Arc::clone(&ctx.watch_downloads_since);
    let wake = Arc::clone(&ctx.poller_wake);
    let _ = thread::Builder::new()
        .name("status-poller".into())
        .stack_size(BG_THREAD_STACK_BYTES)
        .spawn(move || {
            let status_path = status_file_path(&dir);
            let downloads_dir =
                std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("Downloads"));
            let mut last_seen = initial_status;
            let mut last_meta = initial_meta;
            let mut last_seq = 0u64;
            let mut liveness_misses: u8 = 0;

            while !STOP_POLLER.load(Ordering::Acquire) {
                let was_active = last_seen.as_ref().is_some_and(|d| d.active);
                let watch_since = watch_dl.load(Ordering::Acquire);
                let wait = if was_active || watch_since > 0 {
                    Duration::from_millis(1000)
                } else {
                    Duration::from_millis(10_000)
                };
                let prev_seq = last_seq;
                wake.wait_timeout(&mut last_seq, wait);
                if STOP_POLLER.load(Ordering::Acquire) {
                    break;
                }
                let explicitly_woken = prev_seq != last_seq;

                let meta = file_meta_stamp(&status_path);
                let should_read_status = if explicitly_woken || meta != last_meta {
                    true
                } else if was_active {
                    let pid = last_seen.as_ref().map_or(0, |d| d.pid);
                    let run_id = last_seen.as_ref().map_or("", |d| d.run_id.as_str());
                    if is_daemon_process_alive(pid, run_id) {
                        liveness_misses = 0;
                        false
                    } else {
                        liveness_misses = liveness_misses.saturating_add(1);
                        liveness_misses >= 2
                    }
                } else {
                    false
                };

                if should_read_status {
                    let next = match try_read_daemon_status(&dir) {
                        DaemonStatusRead::TransientError => None,
                        DaemonStatusRead::Missing => {
                            last_meta = None;
                            liveness_misses = 0;
                            Some(None)
                        }
                        DaemonStatusRead::Ok(st) => {
                            if st.active {
                                last_meta = meta;
                            } else {
                                last_meta = if was_active { None } else { meta };
                            }
                            liveness_misses = 0;
                            Some(Some(st))
                        }
                    };
                    if let Some(next) = next
                        && (explicitly_woken || !daemon_status_lifecycle_eq(&next, &last_seen))
                    {
                        let visual_changed = !daemon_status_visual_eq(&next, &last_seen);
                        last_seen = next.clone();
                        h_poll.update_if(move |s: &mut AppState, _| {
                            if s.busy {
                                return false;
                            }
                            let prev_visual_eq = daemon_status_visual_eq(&s.daemon_status, &next);
                            if !daemon_status_lifecycle_eq(&s.daemon_status, &next) {
                                let dropped_active = s.is_tunnel_active()
                                    && !next.as_ref().is_some_and(|d| d.active);
                                if dropped_active {
                                    s.status_is_error = true;
                                    s.status_message =
                                        next.as_ref().and_then(|d| d.error.clone()).unwrap_or_else(
                                            || "O túnel foi encerrado inesperadamente.".into(),
                                        );
                                    s.show_notice = true;
                                } else if let Some(ref d) = next
                                    && !d.active
                                    && let Some(ref err) = d.error
                                {
                                    s.status_is_error = true;
                                    s.status_message = err.clone();
                                    s.show_notice = true;
                                }
                                s.daemon_status = next;
                                if visual_changed || !prev_visual_eq {
                                    s.recompute_hero_location();
                                    s.sync_tray();
                                    return true;
                                }
                            }
                            false
                        });
                    }
                }

                let watch_since = watch_dl.load(Ordering::Acquire);
                if watch_since > 0 {
                    if now_unix_ms().saturating_sub(watch_since) > DOWNLOADS_WATCH_TTL_MS {
                        watch_dl.store(0, Ordering::Release);
                        h_poll.update_if(|s: &mut AppState, _| s.is_proton_fallback_open());
                    } else if let Some(dl_dir) = downloads_dir.as_deref()
                        && let Some(found_conf) = find_newest_valid_conf_in(dl_dir, watch_since)
                    {
                        watch_dl.store(0, Ordering::Release);
                        h_poll.update(move |s: &mut AppState, _| {
                            finish_downloaded_proton_import(s, found_conf);
                        });
                    }
                }
            }
        });
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = run_cli_fast_paths(&args) {
        std::process::exit(code);
    }

    golive_core::update::handle_post_update_cleanup(&args);
    let start_minimized = args.iter().any(|a| a == "--autostart");
    let rune_args = filter_rune_args(&args);

    let headless = rune::is_headless();
    if !headless && !rune::single_instance(APP_ID) {
        return;
    }

    rune::ensure_el_hooks();
    rune::set_app_id(APP_ID);
    rune::set_labels(|label| match label {
        Label::Minimize => Some("Minimizar".into()),
        Label::Maximize => Some("Maximizar".into()),
        Label::Restore => Some("Restaurar".into()),
        Label::Close => Some("Fechar".into()),
        Label::Cut => Some("Recortar".into()),
        Label::Copy => Some("Copiar".into()),
        Label::Paste => Some("Colar".into()),
        Label::SelectAll => Some("Selecionar tudo".into()),
        Label::Undo => Some("Desfazer".into()),
        Label::Redo => Some("Refazer".into()),
        _ => None,
    });

    if !headless {
        #[cfg(target_os = "windows")]
        rune::set_app_icon_resource(1);
    }

    let mut spec = AppSpec::<AppState> {
        scenes: &[
            ("idle", |s| *s = AppState::for_scene("idle")),
            ("ready", |s| *s = AppState::for_scene("ready")),
            ("update-available", |s| {
                *s = AppState::for_scene("update-available")
            }),
            ("update-modal", |s| *s = AppState::for_scene("update-modal")),
            ("update-downloading", |s| {
                *s = AppState::for_scene("update-downloading")
            }),
            ("active-phoenix", |s| {
                *s = AppState::for_scene("active-phoenix")
            }),
            ("active-split", |s| *s = AppState::for_scene("active-split")),
            ("settings", |s| *s = AppState::for_scene("settings")),
            ("advanced", |s| *s = AppState::for_scene("settings")),
            ("proton-login", |s| *s = AppState::for_scene("proton-login")),
            ("proton-saved", |s| *s = AppState::for_scene("proton-saved")),
            ("proton-fallback", |s| {
                *s = AppState::for_scene("proton-fallback")
            }),
            ("proton-captcha", |s| {
                *s = AppState::for_scene("proton-captcha")
            }),
            ("connecting", |s| *s = AppState::for_scene("connecting")),
            ("error", |s| *s = AppState::for_scene("error")),
        ],
        ..AppSpec::new("ShareCordBR", (500.0, 610.0), default_app_state, view)
    };
    spec.min_size = Some((460.0, 520.0));
    spec.families = ("Segoe UI", "Consolas");

    let tray_slot: Arc<Mutex<Option<Tray>>> = Arc::new(Mutex::new(None));
    let services_started = Arc::new(AtomicBool::new(false));
    let update_check_started = Arc::new(AtomicBool::new(false));
    let update_dir: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
    let watch_downloads_since = Arc::new(AtomicU64::new(0));
    let poller_wake = Arc::new(PollerWake::default());
    let connect_started = Arc::new(AtomicBool::new(false));
    let startup_scrub_lock = Arc::new(Mutex::new(()));
    let startup_snapshot: Arc<Mutex<Option<StartupSnapshot>>> = Arc::new(Mutex::new(None));

    let mut app = App::new(spec)
        .args(rune_args)
        .titlebar(Titlebar::new(TITLEBAR_HEIGHT))
        .keep_running()
        .task_pool_keep_threads(0)
        .cpu_first(CpuFirst::Only)
        .release_gpu_when_closed()
        .release_gpu_when_minimized(Duration::from_secs(5))
        .gpu_memory_policy(GpuMemoryPolicy::Manual {
            block_size: (4 * 1024 * 1024)..(4 * 1024 * 1024),
        })
        .frame_latency(1)
        .on_rest(on_window_rest)
        .on_memory_warning(on_memory_warning)
        .on_visibility(on_window_visibility)
        .on_close(on_window_close)
        .on_close_request(on_close_request)
        .on_quit_request_with_reason(on_quit_request)
        .on_quit(on_quit);

    if !headless {
        app = app.on_window(|_: &WindowHandle| {
            set_process_background_mode(false);
        });
    }

    if start_minimized && !headless {
        app = app.windowless();
    }

    let app_handle = app.handle();
    let bg_ctx = BackgroundServicesCtx {
        headless,
        start_minimized,
        services_started,
        update_check_started,
        update_dir,
        app_handle: app_handle.clone(),
        tray_slot: Arc::clone(&tray_slot),
        watch_downloads_since: Arc::clone(&watch_downloads_since),
        poller_wake: Arc::clone(&poller_wake),
        connect_started: Arc::clone(&connect_started),
        startup_scrub_lock: Arc::clone(&startup_scrub_lock),
        startup_snapshot: Arc::clone(&startup_snapshot),
    };
    let init_bg_ctx = bg_ctx.clone();
    let ready_bg_ctx = bg_ctx;

    let init_handle = app_handle;
    let init_tray = Arc::clone(&tray_slot);
    let init_watch = Arc::clone(&watch_downloads_since);
    let init_wake = Arc::clone(&poller_wake);
    let init_connect_started = Arc::clone(&connect_started);
    let init_scrub_lock = Arc::clone(&startup_scrub_lock);
    let init_snapshot = Arc::clone(&startup_snapshot);

    app = app
        .init_send(
            move || -> Option<PrewarmData> {
                if headless {
                    return None;
                }
                let boot_dir =
                    data_dir().unwrap_or_else(|_| std::env::temp_dir().join("ShareCordBR"));
                let settings = load_settings(&boot_dir);
                let status_path = status_file_path(&boot_dir);
                let status_meta = file_meta_stamp(&status_path);
                let status = read_daemon_status(&boot_dir);
                let extracted_stamp = if cfg!(feature = "embed-runtime") {
                    embedded_runtime::quick_stamp_check(&boot_dir)
                } else {
                    None
                };
                let wg_summary = settings.active_profile_path.as_ref().and_then(|path| {
                    load_profile_file(path).ok().map(|cfg| {
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("perfil.conf")
                            .to_owned();
                        cfg.summary(name)
                    })
                });
                Some(PrewarmData {
                    boot_dir,
                    settings,
                    status,
                    status_meta,
                    extracted_stamp,
                    wg_summary,
                })
            },
            move |prewarm| {
                let mut st = match prewarm {
                    None => AppState::new(true),
                    Some(data) => {
                        let snap = StartupSnapshot {
                            dir: data.boot_dir.clone(),
                            initial_status: data.status.clone(),
                            initial_meta: data.status_meta,
                            custom_phoenix_exe: data.settings.custom_phoenix_exe.clone(),
                            has_active_profile: data.wg_summary.is_some(),
                            needs_singbox_verify: data.extracted_stamp.is_none(),
                        };
                        *init_snapshot.lock().unwrap_or_else(|e| e.into_inner()) = Some(snap);
                        AppState::new_startup(
                            data.boot_dir,
                            data.settings,
                            data.status,
                            data.extracted_stamp,
                            data.wg_summary,
                        )
                    }
                };
                st.app_handle = Some(init_handle);
                st.tray = init_tray;
                st.watch_downloads_since = init_watch;
                st.poller_wake = init_wake;
                st.connect_started = init_connect_started;
                st.startup_scrub_lock = init_scrub_lock;
                if start_minimized && !headless {
                    // Windowless launch does not trigger `on_ready` until a window is opened.
                    start_background_services_once(&init_bg_ctx);
                }
                st
            },
        )
        .on_ready(move |_: &WindowHandle| {
            set_process_background_mode(false);
            start_background_services_once(&ready_bg_ctx);
            start_update_check_once(&ready_bg_ctx);
        });

    app.run();
    STOP_POLLER.store(true, Ordering::Release);
    poller_wake.notify();
    let tray = tray_slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    drop(tray);
}

#[cfg(test)]
mod tests {
    use super::filter_rune_args;

    #[test]
    fn filter_rune_args_strips_app_owned_flags_and_preserves_rune_flags() {
        let raw = vec![
            "ShareCordBR.exe".into(),
            "--autostart".into(),
            "--wait-pid".into(),
            "1234".into(),
            "--cleanup-old-exe".into(),
            "C:\\App\\ShareCordBR.exe.old".into(),
            "--scene".into(),
            "ready".into(),
        ];
        assert_eq!(filter_rune_args(&raw), vec!["--scene", "ready"]);
    }
}
