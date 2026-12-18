#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

mod captcha_webview;
mod embedded_runtime;
mod ui;

use golive_core::discord::{TargetMode, collect_routing_targets, discover_installations};
use golive_core::routes::RoutingMode;
use golive_core::settings::{data_dir, resolve_singbox_assets};
use golive_core::tunnel::{
    DaemonArgs, build_and_validate_config, read_daemon_status, run_tunnel_daemon, stop_tunnel,
};
use golive_core::wireguard::{find_newest_valid_download_conf, load_profile_file};
use rune::{
    App, AppSpec, CloseResponse, Label, QuitReason, QuitResponse, Titlebar, Tray, TrayEvent,
    TraySpec, Tx, WindowHandle,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use ui::{
    AppState, TITLEBAR_HEIGHT, build_tray_icon, build_tray_menu, finish_downloaded_proton_import,
    toggle_tunnel_async, view,
};

const APP_ID: &str = "br.com.sharecordbr.app";
const APP_ICON_PNG: &[u8] = include_bytes!("../assets/icon-256.png");
static STOP_POLLER: AtomicBool = AtomicBool::new(false);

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
        if let Err(e) = embedded_runtime::ensure_extracted(&dir) {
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
        if let Err(e) =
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
    if !s.headless && s.is_tunnel_active() {
        let _ = stop_tunnel(&s.data_dir);
    }
}

fn default_app_state() -> AppState {
    AppState::new(rune::is_headless())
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

    if !headless {
        if !rune::single_instance(APP_ID) {
            return;
        }
        if let Err(err) = rune::set_app_icon(APP_ICON_PNG.to_vec()) {
            eprintln!("window icon unavailable: {err}");
        }
        if let Ok(dir) = data_dir()
            && let Err(err) = embedded_runtime::ensure_extracted(&dir)
        {
            eprintln!("embedded runtime extract error: {err}");
        }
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
    let ready_handle = app_handle.clone();
    let ready_tray = Arc::clone(&tray_slot);
    let poller_watch = Arc::clone(&watch_downloads_since);

    app = app
        .init(move || {
            let mut st = AppState::new(headless);
            st.app_handle = Some(init_handle);
            st.tray = init_tray;
            st.watch_downloads_since = init_watch;
            st
        })
        .on_ready(move |_: &WindowHandle| {
            if headless || tray_installed.swap(true, Ordering::AcqRel) {
                return;
            }
            let h_cb = ready_handle.clone();
            let dir = data_dir().unwrap_or_else(|_| std::env::temp_dir().join("ShareCordBR"));
            let initial_active = read_daemon_status(&dir).is_some_and(|d| d.active);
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
            ready_handle.update(|s: &mut AppState, _| {
                ui::refresh_peer_rtt_async(s);
            });

            // Silent one-shot GitHub release check (shows update icon only when newer version exists)
            let h_upd = ready_handle.clone();
            thread::spawn(move || {
                if let Some(info) =
                    golive_core::update::check_for_app_update(env!("CARGO_PKG_VERSION"))
                {
                    h_upd.update(move |s: &mut AppState, _| {
                        s.available_update = Some(info);
                    });
                }
            });

            // Lightweight background daemon + Downloads .conf monitor
            let h_poll = ready_handle.clone();
            let watch_dl = Arc::clone(&poller_watch);
            thread::spawn(move || {
                let mut last_seen = read_daemon_status(&dir);
                while !STOP_POLLER.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(1500));
                    if STOP_POLLER.load(Ordering::Acquire) {
                        break;
                    }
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
                                s.sync_tray();
                                true
                            } else {
                                false
                            }
                        });
                    }

                    let watch_since = watch_dl.load(Ordering::Acquire);
                    if watch_since > 0
                        && let Some(found_conf) = find_newest_valid_download_conf(watch_since)
                    {
                        watch_dl.store(0, Ordering::Release);
                        h_poll.update(move |s: &mut AppState, _| {
                            finish_downloaded_proton_import(s, found_conf);
                        });
                    }
                }
            });
        });

    app.run();
    STOP_POLLER.store(true, Ordering::Release);
    drop(tray_slot.lock().unwrap_or_else(|e| e.into_inner()).take());
}
