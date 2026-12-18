#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

mod captcha_webview;
mod embedded_runtime;
mod ui;

use golive_core::discord::{TargetMode, collect_routing_targets, discover_installations};
use golive_core::proton::load_saved_proton_session_summary;
use golive_core::routes::RoutingMode;
use golive_core::settings::{
    AppSettings, data_dir, embedded_runtime_dir, load_settings, resolve_singbox_assets,
};
use golive_core::tunnel::{
    DaemonArgs, DaemonStatus, build_and_validate_config, cleanup_stale_runtime, read_daemon_status,
    run_tunnel_daemon, status_file_path, stop_tunnel,
};
use golive_core::wireguard::{
    discover_download_confs, find_newest_valid_download_conf, load_profile_file,
};
use rune::{
    App, AppSpec, CloseResponse, Label, QuitReason, QuitResponse, Titlebar, Tray, TrayEvent,
    TraySpec, Tx, WindowHandle,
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
const APP_ICON_PNG: &[u8] = include_bytes!("../assets/icon-256.png");
const DOWNLOADS_WATCH_TTL_MS: u64 = 10 * 60 * 1000;
static STOP_POLLER: AtomicBool = AtomicBool::new(false);

fn file_meta_stamp(path: &Path) -> Option<(u64, SystemTime)> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()?))
}

fn dir_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok()?.modified().ok()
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

        return Some(
            match run_tunnel_daemon(DaemonArgs {
                state_dir,
                mode,
                config_path,
                singbox_exe,
                manifest_path,
                endpoint,
                peer_ip,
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
        if let Err(e) = embedded_runtime::ensure_extracted_strict(&dir) {
            eprintln!("Embedded runtime extraction failed: {e}");
            return Some(1);
        }
        let assets = match resolve_singbox_assets() {
            Ok(a) => a,
            Err(e) => {
                eprintln!("{e}");
                return Some(1);
            }
        };
        let embedded_exe = embedded_runtime_dir(&dir).join("sing-box.exe");
        let already_verified = cfg!(feature = "embed-runtime") && assets.exe_path == embedded_exe;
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
        if let Ok(dir) = data_dir() {
            let _ = embedded_runtime::ensure_extracted(&dir);
        }
        let assets = match resolve_singbox_assets() {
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
    if s.settings.minimize_to_tray && s.is_tunnel_active() {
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
    if !s.headless && s.is_tunnel_active() {
        let _ = stop_tunnel(&s.data_dir);
    }
}

fn default_app_state() -> AppState {
    AppState::new(true)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = run_cli_fast_paths(&args) {
        std::process::exit(code);
    }

    rune::ensure_el_hooks();
    let headless = rune::is_headless();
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

    let mut boot_dir = PathBuf::new();
    let mut boot_settings = AppSettings::default();
    let mut boot_status: Option<DaemonStatus> = None;
    let mut boot_singbox_ready = false;
    if !headless {
        if !rune::single_instance(APP_ID) {
            return;
        }
        if let Err(err) = rune::set_app_icon(APP_ICON_PNG.to_vec()) {
            eprintln!("window icon unavailable: {err}");
        }
        boot_dir = data_dir().unwrap_or_else(|_| std::env::temp_dir().join("ShareCordBR"));
        if let Err(err) = embedded_runtime::ensure_extracted(&boot_dir) {
            eprintln!("embedded runtime extract error: {err}");
        }
        boot_settings = load_settings(&boot_dir);
        boot_status = read_daemon_status(&boot_dir);
        let emb_exe = embedded_runtime_dir(&boot_dir).join("sing-box.exe");
        boot_singbox_ready = cfg!(feature = "embed-runtime")
            && embedded_runtime::is_stamp_valid(&boot_dir, &emb_exe);
    }

    let mut spec = AppSpec::<AppState> {
        scenes: &[
            ("idle", |s| *s = AppState::for_scene("idle")),
            ("ready", |s| *s = AppState::for_scene("ready")),
            ("update-available", |s| {
                *s = AppState::for_scene("update-available")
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

    let tray_slot: Arc<Mutex<Option<Tray>>> = Arc::new(Mutex::new(None));
    let tray_installed = Arc::new(AtomicBool::new(false));
    let watch_downloads_since = Arc::new(AtomicU64::new(0));
    let poller_wake = Arc::new(PollerWake::default());
    let startup_cleanup_lock = Arc::new(Mutex::new(()));

    let mut app = App::new(spec)
        .titlebar(Titlebar::new(TITLEBAR_HEIGHT))
        .keep_running()
        .release_gpu_when_closed()
        .on_close_request(on_close_request)
        .on_quit_request_with_reason(on_quit_request)
        .on_quit(on_quit);

    let app_handle = app.handle();
    let init_handle = app_handle.clone();
    let init_tray = Arc::clone(&tray_slot);
    let init_watch = Arc::clone(&watch_downloads_since);
    let init_wake = Arc::clone(&poller_wake);
    let init_cleanup_lock = Arc::clone(&startup_cleanup_lock);
    let init_dir = boot_dir.clone();
    let init_settings = boot_settings.clone();
    let init_status = boot_status.clone();

    let ready_handle = app_handle.clone();
    let ready_tray = Arc::clone(&tray_slot);
    let poller_watch = Arc::clone(&watch_downloads_since);
    let poller_wake_ready = Arc::clone(&poller_wake);
    let ready_cleanup_lock = Arc::clone(&startup_cleanup_lock);
    let ready_dir = boot_dir;
    let ready_custom_phoenix = boot_settings.custom_phoenix_exe;
    let ready_status = boot_status;

    app = app
        .init(move || {
            let mut st = if headless {
                AppState::new(true)
            } else {
                AppState::new_startup(init_dir, init_settings, init_status, boot_singbox_ready)
            };
            st.app_handle = Some(init_handle);
            st.tray = init_tray;
            st.watch_downloads_since = init_watch;
            st.poller_wake = init_wake;
            st.startup_cleanup_lock = init_cleanup_lock;
            st
        })
        .on_ready(move |_: &WindowHandle| {
            if headless || tray_installed.swap(true, Ordering::AcqRel) {
                return;
            }
            let h_cb = ready_handle.clone();
            let dir = ready_dir.clone();
            let initial_status = ready_status.clone();
            let initial_active = initial_status.as_ref().is_some_and(|d| d.active);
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
                    *ready_tray.lock().unwrap_or_else(|e| e.into_inner()) = Some(tray);
                }
                Err(err) => eprintln!("tray unavailable: {err}"),
            }

            // Probe endpoint latency in background so connected pill shows live ping immediately
            let custom_phoenix_exe = ready_custom_phoenix.clone();
            let needs_singbox_verify = !boot_singbox_ready;
            ready_handle.update(move |s: &mut AppState, _| {
                s.last_tray_active = Some(initial_active);
                ui::refresh_peer_rtt_async(s);
            });

            // Single background startup task for filesystem discovery, DPAPI summary, and stale cleanup
            let h_boot = ready_handle.clone();
            let boot_task_dir = dir.clone();
            let cleanup_lock = Arc::clone(&ready_cleanup_lock);
            let _ = thread::Builder::new()
                .name("startup-scan".into())
                .spawn(move || {
                    if !initial_active {
                        let _guard = cleanup_lock.lock().unwrap_or_else(|e| e.into_inner());
                        if !read_daemon_status(&boot_task_dir).is_some_and(|d| d.active) {
                            cleanup_stale_runtime(&boot_task_dir);
                        }
                    }
                    let installs = std::env::var_os("LOCALAPPDATA")
                        .map(PathBuf::from)
                        .map(|local| {
                            golive_core::discord::discover_installations(
                                &local,
                                custom_phoenix_exe.as_deref(),
                            )
                        })
                        .unwrap_or_default();
                    let download_confs = discover_download_confs();
                    let saved_account =
                        load_saved_proton_session_summary(&boot_task_dir).map(|s| s.account_label);
                    let singbox_check = if needs_singbox_verify {
                        Some(resolve_singbox_assets().and_then(|assets| {
                            golive_core::singbox::verify_singbox_binary(
                                &assets.exe_path,
                                &assets.manifest_path,
                            )?;
                            let stamp = file_meta_stamp(&assets.exe_path)
                                .map(|(len, mtime)| (assets.exe_path, len, mtime));
                            Ok::<_, String>(stamp)
                        }))
                    } else {
                        None
                    };

                    h_boot.update(move |s: &mut AppState, _| {
                        s.installs = installs;
                        s.download_confs = download_confs;
                        s.saved_proton_account = saved_account;
                        if let Some(check) = singbox_check {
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
                        }
                        s.recompute_cached_labels();
                    });
                });

            // Silent cached GitHub release check (12h TTL + ETag / 304)
            let h_upd = ready_handle.clone();
            let upd_dir = dir.clone();
            let _ = thread::Builder::new()
                .name("update-check".into())
                .spawn(move || {
                    if let Some(info) = golive_core::update::check_latest_update_cached(
                        &upd_dir,
                        env!("CARGO_PKG_VERSION"),
                    ) {
                        h_upd.update(move |s: &mut AppState, _| {
                            s.available_update = Some(info);
                        });
                    }
                });

            // Adaptive event-driven daemon + Downloads .conf monitor
            let h_poll = ready_handle.clone();
            let watch_dl = Arc::clone(&poller_watch);
            let wake = Arc::clone(&poller_wake_ready);
            let _ = thread::Builder::new()
                .name("status-poller".into())
                .spawn(move || {
                    let status_path = status_file_path(&dir);
                    let downloads_dir =
                        std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("Downloads"));
                    let mut last_seen = initial_status;
                    let mut last_meta = file_meta_stamp(&status_path);
                    let mut last_dl_mtime: Option<SystemTime> = None;
                    let mut last_seq = 0u64;

                    while !STOP_POLLER.load(Ordering::Acquire) {
                        let was_active = last_seen.as_ref().is_some_and(|d| d.active);
                        let watch_since = watch_dl.load(Ordering::Acquire);
                        let wait = if was_active || watch_since > 0 {
                            Duration::from_millis(1000)
                        } else {
                            Duration::from_millis(3000)
                        };
                        wake.wait_timeout(&mut last_seq, wait);
                        if STOP_POLLER.load(Ordering::Acquire) {
                            break;
                        }

                        let meta = file_meta_stamp(&status_path);
                        if meta != last_meta || was_active {
                            last_meta = meta;
                            let next = read_daemon_status(&dir);
                            if next != last_seen {
                                last_seen = next.clone();
                                h_poll.update_if(move |s: &mut AppState, _| {
                                    if s.daemon_status != next {
                                        if let Some(ref d) = next
                                            && !d.active
                                            && let Some(ref err) = d.error
                                        {
                                            s.status_is_error = true;
                                            s.status_message = err.clone();
                                            s.show_notice = true;
                                        }
                                        s.daemon_status = next;
                                        s.recompute_hero_location();
                                        s.sync_tray();
                                        true
                                    } else {
                                        false
                                    }
                                });
                            }
                        }

                        let watch_since = watch_dl.load(Ordering::Acquire);
                        if watch_since > 0 {
                            if now_unix_ms().saturating_sub(watch_since) > DOWNLOADS_WATCH_TTL_MS {
                                watch_dl.store(0, Ordering::Release);
                                last_dl_mtime = None;
                                h_poll.update_if(|_, _| true);
                            } else {
                                let cur_dl_mtime = downloads_dir.as_deref().and_then(dir_mtime);
                                if cur_dl_mtime.is_none() || cur_dl_mtime != last_dl_mtime {
                                    last_dl_mtime = cur_dl_mtime;
                                    if let Some(found_conf) =
                                        find_newest_valid_download_conf(watch_since)
                                    {
                                        watch_dl.store(0, Ordering::Release);
                                        last_dl_mtime = None;
                                        h_poll.update(move |s: &mut AppState, _| {
                                            finish_downloaded_proton_import(s, found_conf);
                                        });
                                    }
                                }
                            }
                        } else {
                            last_dl_mtime = None;
                        }
                    }
                });
        });

    app.run();
    STOP_POLLER.store(true, Ordering::Release);
    poller_wake.notify();
    drop(tray_slot.lock().unwrap_or_else(|e| e.into_inner()).take());
}
