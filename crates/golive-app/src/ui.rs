use golive_core::discord::{
    DiscordInstallation, TargetMode, discover_installations, relaunch_executables,
    restore_legacy_asar_patch, stop_selected_processes_with_cooldown,
};
use golive_core::proton::{
    PROTON_DOWNLOADS_URL, PROTON_SIGNUP_URL, ProtonAuthError, ProtonHumanVerification,
    ProtonHvStage, ProtonPendingSession, cleanup_captcha_profile,
    load_saved_proton_session_summary, login_and_generate_profile_with_options,
    logout_pending_session, logout_saved_proton_session, open_captcha_popup,
    refresh_saved_proton_profile,
};
use golive_core::routes::RoutingMode;
use golive_core::settings::{
    AppSettings, data_dir, embedded_runtime_dir, load_settings, resolve_singbox_assets,
    save_settings,
};
use golive_core::singbox::verify_singbox_binary;
use golive_core::tunnel::{
    DaemonStatus, build_and_validate_config, diagnose_tunnel, probe_direct_tcp_rtt,
    probe_endpoint_rtt_ms, read_daemon_status, start_tunnel_elevated_with_progress, stop_tunnel,
};
use golive_core::update::AppUpdateInfo;
use golive_core::wireguard::{
    WireGuardConfig, WireGuardSummary, discover_download_confs, import_profile_file_parsed,
    load_profile_file,
};
use rune::tok::{Family, TextStyle, motion, radius, space};
use rune::{
    AppHandle, ChromeInsets, Color, Cx, El, FileDialogOptions, LineCap, Path, ScrollSpec,
    SecretInput, Shape, TextEdit, Tray, TrayIcon, TrayItem, Tx, canvas, col, el, hex, oklch,
    oklcha, row, secret_input, spacer, text, text_input,
};
use std::borrow::Cow;
use std::fs;
use std::path::{Path as StdPath, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

#[derive(Default)]
pub struct PollerWake {
    lock: Mutex<u64>,
    cv: Condvar,
}

impl PollerWake {
    pub fn notify(&self) {
        let mut g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        *g = g.wrapping_add(1);
        self.cv.notify_all();
    }

    pub fn wait_timeout(&self, last_seq: &mut u64, timeout: Duration) {
        let g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if *g != *last_seq {
            *last_seq = *g;
            return;
        }
        let (g, _) = self
            .cv
            .wait_timeout(g, timeout)
            .unwrap_or_else(|e| e.into_inner());
        *last_seq = *g;
    }
}

fn file_meta_stamp(path: &StdPath) -> Option<(u64, SystemTime)> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()?))
}

const LICENSE_TEXT: &str = include_str!("../../../LICENSE");
pub const TITLEBAR_HEIGHT: f32 = 44.0;

const T_BRAND: TextStyle = TextStyle::new(14.5, 650.0).tracking(-0.2);
const T_HERO: TextStyle = TextStyle::new(20.0, 700.0).tracking(-0.4);
const T_SUBTITLE: TextStyle = TextStyle::new(12.5, 420.0);
const T_ROW: TextStyle = TextStyle::new(13.0, 520.0);
const T_BTN: TextStyle = TextStyle::new(13.5, 600.0);
const T_LABEL: TextStyle = TextStyle::new(12.0, 520.0);
const T_CAPTION: TextStyle = TextStyle::new(11.5, 450.0);
const T_MONO: TextStyle = TextStyle::new(11.5, 480.0).family(Family::SystemMono);

pub struct AppState {
    pub settings: AppSettings,
    pub data_dir: PathBuf,
    pub installs: Vec<DiscordInstallation>,
    pub download_confs: Vec<PathBuf>,
    pub wg_summary: Option<WireGuardSummary>,
    pub peer_rtt_ms: Option<u32>,
    pub peer_rtt_endpoint: String,
    pub peer_rtt_gen: u64,
    pub peer_rtt_inflight: Option<String>,
    pub singbox_ready: bool,
    pub singbox_stamp: Option<(PathBuf, u64, SystemTime)>,
    pub singbox_detail: String,
    pub daemon_status: Option<DaemonStatus>,
    pub busy: bool,
    pub diag_busy: bool,
    pub busy_disconnecting: bool,
    pub busy_stage: String,
    pub cancel_connect: Arc<AtomicBool>,
    pub status_message: String,
    pub status_is_error: bool,
    pub show_notice: bool,
    pub show_settings_modal: bool,
    pub available_update: Option<AppUpdateInfo>,
    pub drag_hover: bool,
    pub show_license_modal: bool,
    pub show_proton_modal: bool,
    pub proton_fallback_mode: bool,
    pub proton_force_login_form: bool,
    pub proton_remember_session: bool,
    pub saved_proton_account: Option<String>,
    pub proton_email: TextEdit,
    pub proton_password: SecretInput,
    pub proton_2fa: TextEdit,
    pub proton_needs_2fa: bool,
    pub proton_hv: Option<ProtonHumanVerification>,
    pub proton_pending_session: Option<ProtonPendingSession>,
    pub proton_captcha_open: bool,
    pub proton_busy: bool,
    pub proton_req_gen: u64,
    pub proton_error: Option<String>,
    pub watch_downloads_since: Arc<AtomicU64>,
    pub poller_wake: Arc<PollerWake>,
    pub startup_cleanup_lock: Arc<Mutex<()>>,
    pub last_tray_active: Option<bool>,
    pub cached_server_label: String,
    pub cached_hero_location: String,
    pub cached_tech_endpoint: String,
    pub cached_install_summary: String,
    pub cached_download_chips: Vec<(String, String, PathBuf)>,
    pub app_handle: Option<AppHandle<AppState>>,
    pub tray: Arc<Mutex<Option<Tray>>>,
    pub headless: bool,
}

impl AppState {
    pub fn new(headless: bool) -> Self {
        let dir = if headless {
            PathBuf::new()
        } else {
            data_dir().unwrap_or_else(|_| std::env::temp_dir().join("ShareCordBR"))
        };
        let settings = if headless {
            AppSettings::default()
        } else {
            load_settings(&dir)
        };
        let mut state = Self::from_parts(headless, dir, settings, None, false);
        if !headless {
            state.load_active_profile_summary();
            state.daemon_status = read_daemon_status(&state.data_dir);
            let emb_exe = embedded_runtime_dir(&state.data_dir).join("sing-box.exe");
            if cfg!(feature = "embed-runtime")
                && crate::embedded_runtime::is_stamp_valid(&state.data_dir, &emb_exe)
            {
                state.singbox_ready = true;
                state.singbox_stamp =
                    file_meta_stamp(&emb_exe).map(|(len, mtime)| (emb_exe, len, mtime));
                state.singbox_detail = "sing-box 1.14.10 pronto".into();
            }
            state.recompute_cached_labels();
        }
        state
    }

    pub fn new_startup(
        dir: PathBuf,
        settings: AppSettings,
        initial_status: Option<DaemonStatus>,
        singbox_stamp_ready: bool,
    ) -> Self {
        let mut state = Self::from_parts(false, dir, settings, initial_status, singbox_stamp_ready);
        state.load_active_profile_summary();
        if singbox_stamp_ready {
            let emb_exe = embedded_runtime_dir(&state.data_dir).join("sing-box.exe");
            state.singbox_stamp =
                file_meta_stamp(&emb_exe).map(|(len, mtime)| (emb_exe, len, mtime));
            state.singbox_detail = "sing-box 1.14.10 pronto".into();
        }
        state.recompute_cached_labels();
        state
    }

    fn from_parts(
        headless: bool,
        dir: PathBuf,
        settings: AppSettings,
        daemon_status: Option<DaemonStatus>,
        singbox_ready: bool,
    ) -> Self {
        Self {
            settings,
            data_dir: dir,
            installs: Vec::new(),
            download_confs: Vec::new(),
            wg_summary: None,
            peer_rtt_ms: None,
            peer_rtt_endpoint: String::new(),
            peer_rtt_gen: 0,
            peer_rtt_inflight: None,
            singbox_ready,
            singbox_stamp: None,
            singbox_detail: String::new(),
            daemon_status,
            busy: false,
            diag_busy: false,
            busy_disconnecting: false,
            busy_stage: String::new(),
            cancel_connect: Arc::new(AtomicBool::new(false)),
            status_message: String::new(),
            status_is_error: false,
            show_notice: false,
            show_settings_modal: false,
            available_update: None,
            drag_hover: false,
            show_license_modal: false,
            show_proton_modal: false,
            proton_fallback_mode: false,
            proton_force_login_form: false,
            proton_remember_session: true,
            saved_proton_account: None,
            proton_email: TextEdit::new(""),
            proton_password: SecretInput::empty().single_line(),
            proton_2fa: TextEdit::new(""),
            proton_needs_2fa: false,
            proton_hv: None,
            proton_pending_session: None,
            proton_captcha_open: false,
            proton_busy: false,
            proton_req_gen: 0,
            proton_error: None,
            watch_downloads_since: Arc::new(AtomicU64::new(0)),
            poller_wake: Arc::new(PollerWake::default()),
            startup_cleanup_lock: Arc::new(Mutex::new(())),
            last_tray_active: None,
            cached_server_label: String::new(),
            cached_hero_location: String::new(),
            cached_tech_endpoint: String::new(),
            cached_install_summary: "Nenhum executável Discord localizado".into(),
            cached_download_chips: Vec::new(),
            app_handle: None,
            tray: Arc::new(Mutex::new(None)),
            headless,
        }
    }

    pub fn for_scene(scene: &str) -> Self {
        let mut s = Self::new(true);
        s.singbox_ready = true;
        s.singbox_detail = "sing-box 1.14.10 pronto".into();
        match scene {
            "idle" => {
                s.populate_demo_installs();
            }
            "ready" => {
                s.apply_demo_ready_scene(false, RoutingMode::Full);
            }
            "update-available" => {
                s.apply_demo_ready_scene(false, RoutingMode::Full);
                s.available_update = Some(AppUpdateInfo {
                    version: "1.1.0".into(),
                    release_url: "https://github.com/DocksDocks/ShareCordBR/releases/tag/v1.1.0"
                        .into(),
                });
            }
            "active-phoenix" => {
                s.settings.target_mode = TargetMode::Phoenix;
                s.apply_demo_ready_scene(true, RoutingMode::Full);
            }
            "active-split" => {
                s.settings.target_mode = TargetMode::Both;
                s.apply_demo_ready_scene(true, RoutingMode::SplitVoiceBr);
            }
            "settings" | "advanced" => {
                s.apply_demo_ready_scene(false, RoutingMode::Full);
                s.show_settings_modal = true;
                s.show_notice = true;
                s.status_message =
                    "Peer 185.159.157.2 acessível via UDP • BR 12ms | Discord 108ms".into();
            }
            "proton-login" => {
                s.populate_demo_installs();
                s.show_proton_modal = true;
                s.proton_fallback_mode = false;
            }
            "proton-saved" => {
                s.apply_demo_ready_scene(false, RoutingMode::SplitVoiceBr);
                s.show_proton_modal = true;
                s.saved_proton_account = Some("usuario@proton.me".into());
            }
            "proton-fallback" => {
                s.populate_demo_installs();
                s.show_proton_modal = true;
                s.proton_fallback_mode = true;
                s.watch_downloads_since.store(1, Ordering::Release);
                s.proton_error = Some(
                    "O Proton pediu verificação humana (CAPTCHA). Baixe o .conf grátis pelo navegador — importamos automaticamente."
                        .into(),
                );
            }
            "proton-captcha" => {
                s.populate_demo_installs();
                s.show_proton_modal = true;
                s.proton_hv = Some(ProtonHumanVerification {
                    url: "https://verify.proton.me/?methods=captcha&token=demo".into(),
                    token: "demo".into(),
                    token_type: "captcha".into(),
                    stage: ProtonHvStage::PreAuth,
                });
            }
            "connecting" => {
                s.apply_demo_ready_scene(false, RoutingMode::SplitVoiceBr);
                s.busy = true;
                s.busy_stage = "Aprove o aviso de administrador do Windows (UAC)…".into();
            }
            "error" => {
                s.apply_demo_ready_scene(false, RoutingMode::Full);
                s.status_is_error = true;
                s.show_notice = true;
                s.status_message =
                    "Permissão de administrador recusada pelo Windows ao iniciar o túnel.".into();
            }
            _ => {
                s.apply_demo_ready_scene(false, RoutingMode::Full);
            }
        }
        s.recompute_cached_labels();
        s
    }

    fn populate_demo_installs(&mut self) {
        use golive_core::discord::DiscordKind;
        self.installs = vec![
            DiscordInstallation {
                kind: DiscordKind::NormalStable,
                version: "1.0.9273".into(),
                install_dir: PathBuf::from(r"Discord\app-1.0.9273"),
                executable: PathBuf::from(r"Discord\app-1.0.9273\Discord.exe"),
                helper_exes: Vec::new(),
                has_media_exe: false,
                has_legacy_asar_patch: false,
                resources_dir: None,
                running: true,
            },
            DiscordInstallation {
                kind: DiscordKind::PhoenixOfficial,
                version: "2.0.101686".into(),
                install_dir: PathBuf::from(r"Discord\phoenix-2.0.101686"),
                executable: PathBuf::from(r"Discord\phoenix-2.0.101686\DiscordDevelopment.exe"),
                helper_exes: vec![PathBuf::from(
                    r"Discord\phoenix-2.0.101686\discord_media.exe",
                )],
                has_media_exe: true,
                has_legacy_asar_patch: false,
                resources_dir: None,
                running: true,
            },
        ];
    }

    fn apply_demo_ready_scene(&mut self, active: bool, mode: RoutingMode) {
        self.settings.routing_mode = mode;
        self.populate_demo_installs();
        self.wg_summary = Some(WireGuardSummary {
            profile_name: "proton-us-free-1.conf".into(),
            endpoint_display: "185.159.157.2:51820".into(),
            endpoint_host: "185.159.157.2".into(),
            endpoint_port: 51820,
            has_ipv6: false,
            effective_mtu: 1420,
            client_addresses: vec!["10.2.0.2/32".into()],
            server_name: Some("US-FREE#42".into()),
            city: Some("Miami".into()),
            country_code: Some("US".into()),
        });
        self.peer_rtt_ms = Some(104);
        self.peer_rtt_endpoint = "185.159.157.2:51820".into();
        if active {
            self.daemon_status = Some(DaemonStatus {
                active: true,
                pid: 4242,
                mode: mode.cli_value().into(),
                active_stream_routes: if mode == RoutingMode::SplitVoiceBr {
                    1
                } else {
                    0
                },
                extra_media_routes: 0,
                endpoint: "185.159.157.2:51820".into(),
                error: None,
                updated_unix_ms: 0,
            });
        }
    }

    pub fn is_tunnel_active(&self) -> bool {
        self.daemon_status.as_ref().is_some_and(|d| d.active)
    }

    pub fn is_watching_downloads(&self) -> bool {
        self.watch_downloads_since.load(Ordering::Acquire) > 0
    }

    pub fn arm_downloads_watcher(&self) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(1)
            .max(1);
        self.watch_downloads_since.store(now_ms, Ordering::Release);
        self.poller_wake.notify();
    }

    pub fn recompute_hero_location(&mut self) {
        self.cached_hero_location = match &self.wg_summary {
            Some(sum) => sum.hero_connection_label(self.peer_rtt_ms),
            None => self
                .daemon_status
                .as_ref()
                .map(|d| d.endpoint.clone())
                .unwrap_or_default(),
        };
    }

    pub fn recompute_cached_labels(&mut self) {
        if let Some(sum) = &self.wg_summary {
            self.cached_server_label = sum.display_server_label();
            let ipv6_note = if sum.has_ipv6 {
                "IPv4 + IPv6"
            } else {
                "IPv4 (IPv6 bloqueado)"
            };
            self.cached_tech_endpoint = format!(
                "Endpoint {} • MTU {} • {ipv6_note}",
                sum.endpoint_display, sum.effective_mtu
            );
        } else {
            self.cached_server_label.clear();
            self.cached_tech_endpoint.clear();
        }
        self.recompute_hero_location();

        self.cached_install_summary = if self.installs.is_empty() {
            "Nenhum executável Discord localizado".to_owned()
        } else {
            self.installs
                .iter()
                .map(|inst| {
                    let exe = inst
                        .executable
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("Discord.exe");
                    if inst.has_media_exe {
                        format!("{exe} + discord_media ({})", inst.version)
                    } else {
                        format!("{exe} ({})", inst.version)
                    }
                })
                .collect::<Vec<_>>()
                .join(" | ")
        };

        self.cached_download_chips = self
            .download_confs
            .iter()
            .take(2)
            .map(|path| {
                let fname = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("vpn.conf");
                let short = if fname.chars().count() > 20 {
                    let prefix: String = fname.chars().take(19).collect();
                    format!("{prefix}…")
                } else {
                    fname.to_owned()
                };
                let label = format!("Usar {short}");
                (short, label, path.clone())
            })
            .collect();
    }

    fn load_active_profile_summary(&mut self) {
        if let Some(path) = &self.settings.active_profile_path {
            match load_profile_file(path) {
                Ok(cfg) => {
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("perfil.conf")
                        .to_owned();
                    self.wg_summary = Some(cfg.summary(name));
                }
                Err(_) => {
                    self.wg_summary = None;
                }
            }
        } else {
            self.wg_summary = None;
        }
    }

    pub fn clear_proton_hv_state(&mut self) {
        self.proton_hv = None;
        self.proton_captcha_open = false;
        let pending = self.proton_pending_session.take();
        if !self.headless {
            let dir = self.data_dir.clone();
            if pending.is_some() || dir.join("captcha-webview").exists() {
                let _ = rune::task::spawn("proton-cleanup", move || {
                    if let Some(ps) = pending {
                        logout_pending_session(ps);
                    }
                    cleanup_captcha_profile(&dir);
                });
            }
        }
    }

    pub fn open_proton_modal(&mut self, fallback: bool) {
        self.clear_proton_hv_state();
        self.proton_req_gen = self.proton_req_gen.wrapping_add(1);
        self.show_proton_modal = true;
        self.proton_fallback_mode = fallback;
        self.proton_force_login_form = false;
        self.proton_error = None;
    }

    pub fn close_proton_modal(&mut self) {
        self.proton_req_gen = self.proton_req_gen.wrapping_add(1);
        self.clear_proton_hv_state();
        self.proton_password.clear_and_hide();
        self.proton_2fa.clear();
        self.proton_needs_2fa = false;
        self.proton_busy = false;
        self.proton_error = None;
        self.proton_fallback_mode = false;
        self.proton_force_login_form = false;
        self.show_proton_modal = false;
        self.watch_downloads_since.store(0, Ordering::Release);
        self.poller_wake.notify();
    }

    fn verify_singbox_cached(&mut self) {
        match resolve_singbox_assets() {
            Ok(assets) => {
                let meta = file_meta_stamp(&assets.exe_path);
                if let Some((len, mtime)) = meta
                    && self
                        .singbox_stamp
                        .as_ref()
                        .is_some_and(|(p, l, m)| p == &assets.exe_path && *l == len && *m == mtime)
                {
                    self.singbox_ready = true;
                    self.singbox_detail = "sing-box 1.14.10 pronto".into();
                    return;
                }
                let emb_exe = embedded_runtime_dir(&self.data_dir).join("sing-box.exe");
                if cfg!(feature = "embed-runtime")
                    && assets.exe_path == emb_exe
                    && crate::embedded_runtime::is_stamp_valid(&self.data_dir, &assets.exe_path)
                {
                    self.singbox_ready = true;
                    self.singbox_stamp = meta.map(|(len, mtime)| (assets.exe_path, len, mtime));
                    self.singbox_detail = "sing-box 1.14.10 pronto".into();
                    return;
                }
                match verify_singbox_binary(&assets.exe_path, &assets.manifest_path) {
                    Ok(()) => {
                        self.singbox_ready = true;
                        self.singbox_stamp = meta.map(|(len, mtime)| (assets.exe_path, len, mtime));
                        self.singbox_detail = "sing-box 1.14.10 pronto".into();
                    }
                    Err(e) => {
                        self.singbox_ready = false;
                        self.singbox_stamp = None;
                        self.singbox_detail = e.clone();
                        self.status_is_error = true;
                        self.show_notice = true;
                        self.status_message = e;
                    }
                }
            }
            Err(e) => {
                self.singbox_ready = false;
                self.singbox_stamp = None;
                self.singbox_detail = e.clone();
                self.status_is_error = true;
                self.show_notice = true;
                self.status_message = e;
            }
        }
    }

    pub fn refresh_local_state(&mut self) {
        if self.headless {
            self.recompute_cached_labels();
            return;
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            self.installs =
                discover_installations(&local, self.settings.custom_phoenix_exe.as_deref());
        }
        self.download_confs = discover_download_confs();
        self.daemon_status = read_daemon_status(&self.data_dir);
        self.saved_proton_account =
            load_saved_proton_session_summary(&self.data_dir).map(|s| s.account_label);
        self.verify_singbox_cached();
        self.load_active_profile_summary();
        self.recompute_cached_labels();
    }

    pub fn persist_settings(&self) {
        if !self.headless {
            let _ = save_settings(&self.data_dir, &self.settings);
        }
    }

    pub fn sync_tray(&mut self) {
        let active = self.is_tunnel_active();
        if self.last_tray_active == Some(active) {
            return;
        }
        if let Ok(guard) = self.tray.lock()
            && let Some(tray) = guard.as_ref()
        {
            let _ = tray.set_icon(build_tray_icon(active));
            tray.set_menu(build_tray_menu(active));
            self.last_tray_active = Some(active);
        }
    }
}

pub fn finish_downloaded_proton_import(s: &mut AppState, path: PathBuf) {
    s.close_proton_modal();
    import_selected_conf(s, path);
    if !s.status_is_error {
        s.status_message = "Perfil importado automaticamente de Downloads.".into();
    }
}

pub fn build_tray_menu(active: bool) -> Vec<TrayItem> {
    vec![
        TrayItem::action("open", "Abrir ShareCordBR"),
        TrayItem::Separator,
        TrayItem::action("toggle", if active { "Desconectar" } else { "Conectar" }),
        TrayItem::Separator,
        TrayItem::action("quit", "Sair"),
    ]
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = px - ax;
    let wy = py - ay;
    let len_sq = vx * vx + vy * vy;
    let t = if len_sq > 0.0 {
        ((wx * vx + wy * vy) / len_sq).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let dx = px - (ax + t * vx);
    let dy = py - (ay + t * vy);
    (dx * dx + dy * dy).sqrt()
}

pub fn build_tray_icon(active: bool) -> TrayIcon {
    const SIZE: u32 = 32;
    static ACTIVE_PIXELS: OnceLock<Vec<u8>> = OnceLock::new();
    static IDLE_PIXELS: OnceLock<Vec<u8>> = OnceLock::new();
    let cache = if active { &ACTIVE_PIXELS } else { &IDLE_PIXELS };
    let pixels = cache.get_or_init(|| {
        let center = (SIZE as f32 - 1.0) * 0.5;
        let base_rgb = if active {
            [34.0_f32, 197.0, 94.0]
        } else {
            [91.0_f32, 104.0, 245.0]
        };

        let mut pixels = vec![0u8; (SIZE * SIZE * 4) as usize];
        for y in 0..SIZE {
            for x in 0..SIZE {
                let px = x as f32;
                let py = y as f32;
                // Rounded squircle SDF inside 32x32 grid
                let dx = (px - center).abs() - 7.0;
                let dy = (py - center).abs() - 7.0;
                let outside = dx.max(0.0).hypot(dy.max(0.0));
                let inside = dx.max(dy).min(0.0);
                let sdf_box = outside + inside - 6.0;
                let bg_cov = (0.75 - sdf_box).clamp(0.0, 1.0);

                if bg_cov <= 0.0 {
                    continue;
                }

                // White upward share/upload chevron + stem
                let d_stem = dist_to_segment(px, py, 15.5, 9.5, 15.5, 22.0);
                let d_left = dist_to_segment(px, py, 10.0, 15.0, 15.5, 9.5);
                let d_right = dist_to_segment(px, py, 15.5, 9.5, 21.0, 15.0);
                let d_arrow = d_stem.min(d_left).min(d_right) - 1.45;
                let arrow_cov = (0.65 - d_arrow).clamp(0.0, 1.0);

                let r = base_rgb[0] * (1.0 - arrow_cov) + 255.0 * arrow_cov;
                let g = base_rgb[1] * (1.0 - arrow_cov) + 255.0 * arrow_cov;
                let b = base_rgb[2] * (1.0 - arrow_cov) + 255.0 * arrow_cov;

                let idx = ((y * SIZE + x) * 4) as usize;
                pixels[idx] = r.round() as u8;
                pixels[idx + 1] = g.round() as u8;
                pixels[idx + 2] = b.round() as u8;
                pixels[idx + 3] = (bg_cov * 255.0).round() as u8;
            }
        }
        pixels
    });
    TrayIcon::rgba(SIZE, SIZE, pixels.clone())
}

#[derive(Clone, Copy)]
struct Palette {
    bg: Color,
    surface: Color,
    well: Color,
    control_bg: Color,
    indicator: Color,
    border: Color,
    border_strong: Color,
    hover: Color,
    press: Color,
    text: Color,
    text_secondary: Color,
    text_muted: Color,
    shadow: Color,
    knob: Color,
    indigo: Color,
    indigo_hi: Color,
    emerald: Color,
    crimson: Color,
    crimson_hi: Color,
    amber: Color,
    hair: f32,
}

fn palette(dark: bool, scale: f32) -> Palette {
    let hair = 1.0 / scale.max(1.0);
    let indigo = hex("#5B68F5").unwrap_or_else(|| oklch(0.58, 0.20, 270.0));
    let indigo_hi = hex("#717DF8").unwrap_or_else(|| oklch(0.64, 0.19, 270.0));
    let emerald = hex("#22C55E").unwrap_or_else(|| oklch(0.72, 0.18, 145.0));
    let crimson = hex("#E5484D").unwrap_or_else(|| oklch(0.58, 0.21, 25.0));
    let crimson_hi = hex("#F05A5F").unwrap_or_else(|| oklch(0.63, 0.20, 25.0));
    let amber = hex("#F5A524").unwrap_or_else(|| oklch(0.76, 0.16, 75.0));

    if dark {
        Palette {
            bg: oklch(0.145, 0.008, 265.0),
            surface: oklch(0.195, 0.009, 265.0),
            well: oklch(0.162, 0.007, 265.0),
            control_bg: oklch(0.245, 0.008, 265.0),
            indicator: oklch(0.325, 0.010, 265.0),
            border: oklcha(1.0, 0.0, 0.0, 0.08),
            border_strong: oklcha(1.0, 0.0, 0.0, 0.14),
            hover: oklcha(1.0, 0.0, 0.0, 0.05),
            press: oklcha(1.0, 0.0, 0.0, 0.09),
            text: oklch(0.96, 0.004, 265.0),
            text_secondary: oklch(0.69, 0.008, 265.0),
            text_muted: oklch(0.54, 0.008, 265.0),
            shadow: oklcha(0.0, 0.0, 0.0, 0.45),
            knob: oklch(0.985, 0.0, 0.0),
            indigo,
            indigo_hi,
            emerald,
            crimson,
            crimson_hi,
            amber,
            hair,
        }
    } else {
        Palette {
            bg: oklch(0.965, 0.004, 265.0),
            surface: Color::WHITE,
            well: oklch(0.935, 0.005, 265.0),
            control_bg: oklch(0.915, 0.005, 265.0),
            indicator: Color::WHITE,
            border: oklcha(0.0, 0.0, 0.0, 0.08),
            border_strong: oklcha(0.0, 0.0, 0.0, 0.14),
            hover: oklcha(0.0, 0.0, 0.0, 0.04),
            press: oklcha(0.0, 0.0, 0.0, 0.08),
            text: oklch(0.18, 0.008, 265.0),
            text_secondary: oklch(0.45, 0.008, 265.0),
            text_muted: oklch(0.58, 0.008, 265.0),
            shadow: oklcha(0.0, 0.0, 0.0, 0.12),
            knob: Color::WHITE,
            indigo,
            indigo_hi,
            emerald,
            crimson,
            crimson_hi,
            amber,
            hair,
        }
    }
}

pub fn view(s: &AppState, cx: &mut Cx<AppState>) -> El {
    let dark = cx.system_dark();
    let p = palette(dark, cx.env().scale);
    cx.caption_color(if dark { Color::WHITE } else { Color::BLACK });
    cx.titlebar_height(TITLEBAR_HEIGHT);
    let insets = cx.chrome_insets();
    let active = s.is_tunnel_active();

    let mut body = col()
        .key("scroll-body")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .px(20.0)
        .pt(4.0)
        .pb(6.0)
        .gap(10.0)
        .child(render_hero_card(s, p, active));

    if s.show_notice || s.status_is_error {
        body = body.child(render_notice_banner(s, p));
    }

    body = body.child(render_settings_card(s, p));

    let bottom_note = row()
        .key("bottom-caption")
        .w_full()
        .px(20.0)
        .py(10.0)
        .justify_center()
        .child(
            text("Outros jogos e apps seguem fora da VPN")
                .font(T_CAPTION)
                .color(p.text_muted),
        );

    let mut root = col()
        .key("root")
        .w_full()
        .h_full()
        .fill(p.bg)
        .accepts_extensions(&["conf"])
        .on_drop_hover(|s: &mut AppState, over, _| s.drag_hover = over)
        .on_drop_files(|s: &mut AppState, files, _| {
            s.drag_hover = false;
            if let Some(file) = files.first() {
                import_selected_conf(s, file.clone());
            }
        })
        .child(render_titlebar(s, p, insets))
        .child(body)
        .child(bottom_note);

    if s.drag_hover {
        root = root.child(render_drop_overlay(p));
    }
    if s.show_settings_modal {
        root = root.child(render_settings_modal(s, p));
    }
    if s.show_proton_modal {
        root = root.child(render_proton_modal(s, p));
    }
    if s.show_license_modal {
        root = root.child(render_license_modal(p));
    }

    root
}

fn hairline(p: Palette) -> El {
    el().w_full().h(p.hair).fill(p.border).a11y_hidden()
}

fn dot(color: Color) -> El {
    el().size(7.0, 7.0).radius(3.5).fill(color).a11y_hidden()
}

fn brand_mark(p: Palette) -> El {
    let shape = Shape::new()
        .line([2.5, 9.5], [7.0, 4.0], 1.7, LineCap::Round, Color::WHITE)
        .line([7.0, 4.0], [11.5, 9.5], 1.7, LineCap::Round, Color::WHITE)
        .line([7.0, 4.0], [7.0, 11.5], 1.7, LineCap::Round, Color::WHITE);

    el().key("brand-mark")
        .size(22.0, 22.0)
        .radius(6.5)
        .continuous_corners()
        .fill(p.indigo)
        .gradient(p.indigo_hi, p.indigo)
        .border(p.hair, oklcha(1.0, 0.0, 0.0, 0.22))
        .center()
        .a11y_hidden()
        .child(canvas(shape).size(14.0, 14.0))
}

fn hero_power_icon(color: Color) -> El {
    static RING_PTS: OnceLock<Vec<[f32; 2]>> = OnceLock::new();
    let ring = RING_PTS.get_or_init(|| {
        let mut pts = Vec::with_capacity(28);
        let start_deg = -48.0_f32;
        let end_deg = 228.0_f32;
        for i in 0..=26 {
            let frac = i as f32 / 26.0;
            let rad = (start_deg + (end_deg - start_deg) * frac).to_radians();
            pts.push([12.0 + 7.5 * rad.cos(), 12.8 + 7.5 * rad.sin()]);
        }
        pts
    });
    let shape = Shape::new().stroke(ring.clone(), 2.2, color).line(
        [12.0, 3.2],
        [12.0, 11.2],
        2.2,
        LineCap::Round,
        color,
    );

    canvas(shape).size(24.0, 24.0).a11y_hidden()
}

fn hero_check_icon(color: Color) -> El {
    static CHECK_RING_PTS: OnceLock<Vec<[f32; 2]>> = OnceLock::new();
    let ring = CHECK_RING_PTS.get_or_init(|| circle_pts(12.0, 12.0, 9.0, 32));
    let shape = Shape::new()
        .stroke(ring.clone(), 1.8, color.alpha(0.45))
        .stroke(vec![[7.8, 12.2], [10.8, 15.2], [16.5, 9.0]], 2.3, color);

    canvas(shape).size(24.0, 24.0).a11y_hidden()
}

fn circle_pts(cx: f32, cy: f32, radius: f32, steps: usize) -> Vec<[f32; 2]> {
    (0..=steps)
        .map(|i| {
            let rad = (i as f32 / steps as f32) * std::f32::consts::TAU;
            [cx + radius * rad.cos(), cy + radius * rad.sin()]
        })
        .collect()
}

const LUCIDE_SETTINGS_OUTER_D: &str = "M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z";

fn gear_outer_path() -> &'static Path {
    static GEAR_PATH: OnceLock<Path> = OnceLock::new();
    GEAR_PATH.get_or_init(|| {
        let mut path = Path::from_svg(LUCIDE_SETTINGS_OUTER_D);
        let scale = 16.0 / 24.0;
        for sub in &mut path.subpaths {
            for pt in &mut sub.points {
                pt[0] *= scale;
                pt[1] *= scale;
            }
        }
        path
    })
}

fn gear_icon(color: Color) -> El {
    static GEAR_INNER_PTS: OnceLock<Vec<[f32; 2]>> = OnceLock::new();
    let inner = GEAR_INNER_PTS.get_or_init(|| circle_pts(8.0, 8.0, 2.0, 24));
    let shape = Shape::new()
        .stroke_path(gear_outer_path(), 1.35, LineCap::Round, color)
        .stroke_with(inner.clone(), true, 1.35, LineCap::Round, color);
    canvas(shape).size(16.0, 16.0).a11y_hidden()
}

fn update_icon(color: Color) -> El {
    static UPDATE_CHEVRON: &[[f32; 2]] = &[[4.2, 6.4], [7.0, 9.2], [9.8, 6.4]];
    static UPDATE_TRAY: &[[f32; 2]] = &[[2.5, 10.0], [2.5, 11.7], [11.5, 11.7], [11.5, 10.0]];
    let shape = Shape::new()
        .line([7.0, 2.2], [7.0, 9.0], 1.6, LineCap::Round, color)
        .stroke(UPDATE_CHEVRON.to_vec(), 1.6, color)
        .stroke(UPDATE_TRAY.to_vec(), 1.5, color);
    canvas(shape).size(14.0, 14.0).a11y_hidden()
}

fn close_icon(color: Color) -> El {
    let shape = Shape::new()
        .line([2.0, 2.0], [8.0, 8.0], 1.6, LineCap::Round, color)
        .line([8.0, 2.0], [2.0, 8.0], 1.6, LineCap::Round, color);
    canvas(shape).size(10.0, 10.0).a11y_hidden()
}

#[derive(Clone, Copy)]
enum BtnTone {
    Accent,
    Neutral,
    Subtle,
    Amber,
}

fn compact_button(
    key: &'static str,
    label: &str,
    tone: BtnTone,
    p: Palette,
    enabled: bool,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    let (bg, fg, border_col) = match tone {
        BtnTone::Accent => (p.indigo, Color::WHITE, p.indigo),
        BtnTone::Neutral => (p.control_bg, p.text, p.border),
        BtnTone::Subtle => (p.well, p.text_secondary, p.border),
        BtnTone::Amber => (p.amber, Color::BLACK, p.amber),
    };
    let mut b = row()
        .key(key)
        .role("button")
        .label(label)
        .h(28.0)
        .px(10.0)
        .center()
        .radius(radius::MD)
        .continuous_corners()
        .fill(if enabled { bg } else { bg.alpha(0.45) })
        .border(p.hair, border_col);
    if enabled {
        b = b
            .focusable(true)
            .hover(p.hover)
            .press(p.press)
            .on_press(on_press);
    }
    b.child(
        text(label)
            .font(T_LABEL)
            .color(if enabled { fg } else { fg.alpha(0.55) })
            .a11y_hidden(),
    )
}

fn render_titlebar(s: &AppState, p: Palette, insets: ChromeInsets) -> El {
    let mut left = row()
        .gap(8.0)
        .center_y()
        .child(brand_mark(p))
        .child(text("ShareCordBR").font(T_BRAND).color(p.text))
        .child(text("1.0").font(T_CAPTION).color(p.text_muted));

    if let Some(update) = &s.available_update {
        let release_url = update.release_url.clone();
        let update_label = format!("Atualização disponível: v{}", update.version);
        left = left.child(
            row()
                .key("btn-update")
                .role("button")
                .label(update_label)
                .size(26.0, 26.0)
                .center()
                .radius(7.0)
                .continuous_corners()
                .fill(p.emerald.alpha(0.16))
                .border(p.hair, p.emerald.alpha(0.45))
                .focusable(true)
                .hover(p.emerald.alpha(0.28))
                .press(p.emerald.alpha(0.36))
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    if let Err(err) = tx.open_url(&release_url) {
                        s.status_is_error = true;
                        s.show_notice = true;
                        s.status_message =
                            format!("Não foi possível abrir a página de atualização ({err}).");
                    }
                })
                .child(update_icon(p.emerald)),
        );
    }

    let settings_btn = row()
        .key("btn-settings")
        .role("button")
        .label("Configurações")
        .size(28.0, 28.0)
        .center()
        .radius(7.0)
        .continuous_corners()
        .fill(if s.show_settings_modal {
            p.hover
        } else {
            Color::TRANSPARENT
        })
        .focusable(true)
        .hover(p.hover)
        .press(p.press)
        .on_press(|s: &mut AppState| s.show_settings_modal = !s.show_settings_modal)
        .child(gear_icon(if s.show_settings_modal {
            p.text
        } else {
            p.text_secondary
        }));

    row()
        .key("titlebar")
        .w_full()
        .h(TITLEBAR_HEIGHT)
        .center_y()
        .window_drag()
        .pl(insets.leading + 20.0)
        .pr(insets.trailing + 8.0)
        .gap(8.0)
        .child(left)
        .child(el().grow(1.0))
        .child(settings_btn)
}

fn render_hero_card(s: &AppState, p: Palette, active: bool) -> El {
    let has_conf = s.wg_summary.is_some();

    let accent = if s.busy {
        p.amber
    } else if active {
        p.emerald
    } else if s.status_is_error && !has_conf {
        p.crimson
    } else {
        p.indigo
    };

    let (title, subtitle): (&'static str, Cow<'_, str>) = if s.busy {
        let stage = if s.busy_stage.trim().is_empty() {
            Cow::Borrowed("Aplicando configuração de rede do túnel.")
        } else {
            Cow::Borrowed(s.busy_stage.as_str())
        };
        (
            if s.busy_disconnecting {
                "Desconectando…"
            } else {
                "Conectando…"
            },
            stage,
        )
    } else if active {
        let sub = match s.settings.routing_mode {
            RoutingMode::Full => Cow::Borrowed("Go Live, câmera e voz do Discord pela VPN"),
            RoutingMode::SplitVoiceBr => {
                let streams = s
                    .daemon_status
                    .as_ref()
                    .map_or(0, |d| d.active_stream_routes);
                match streams {
                    0 => Cow::Borrowed("Go Live pela VPN • Voz direta no Brasil"),
                    1 => Cow::Borrowed("Go Live pela VPN (1 stream ativa) • Voz no Brasil"),
                    n => Cow::Owned(format!(
                        "Go Live pela VPN ({n} streams ativas) • Voz no Brasil"
                    )),
                }
            }
        };
        ("Conectado", sub)
    } else if has_conf {
        let sub = match s.settings.target_mode {
            TargetMode::Normal => "Pronto para Discord Normal",
            TargetMode::Phoenix => "Pronto para Discord Phoenix",
            TargetMode::Both => "Pronto para Discord Normal e Phoenix",
        };
        ("Desconectado", Cow::Borrowed(sub))
    } else {
        (
            "Configure uma VPN grátis",
            Cow::Borrowed("Entre com Proton VPN Free ou importe qualquer arquivo .conf WireGuard."),
        )
    };

    let emblem = el()
        .key("hero-emblem")
        .size(48.0, 48.0)
        .radius(24.0)
        .fill(accent.alpha(0.16))
        .border(p.hair, accent.alpha(0.32))
        .center()
        .child(if active {
            hero_check_icon(accent)
        } else {
            hero_power_icon(accent)
        });

    let mut card = col()
        .key("hero-card")
        .w_full()
        .padding(18.0)
        .gap(10.0)
        .items_center()
        .radius(16.0)
        .continuous_corners()
        .fill(p.surface)
        .radial_gradient(
            [0.5, 0.0],
            260.0,
            [(0.0, accent.alpha(0.14)), (1.0, Color::TRANSPARENT)],
        )
        .border(p.hair, p.border)
        .shadow(4.0, 16.0, p.shadow)
        .child(emblem)
        .child(
            col()
                .w_full()
                .gap(4.0)
                .items_center()
                .child(text(title).font(T_HERO).color(p.text))
                .child(
                    text(subtitle.as_ref())
                        .font(T_SUBTITLE)
                        .color(p.text_secondary)
                        .wrap(),
                ),
        );

    if active && !s.busy {
        let loc_text = s.cached_hero_location.as_str();
        if !loc_text.is_empty() {
            card = card.child(
                row()
                    .key("hero-location-pill")
                    .px(10.0)
                    .py(4.0)
                    .gap(6.0)
                    .center_y()
                    .radius(999.0)
                    .fill(p.well)
                    .border(p.hair, p.border)
                    .child(dot(p.emerald))
                    .child(
                        text(loc_text)
                            .key("hero-location-text")
                            .font(T_CAPTION)
                            .color(p.text_secondary),
                    ),
            );
        }
    }

    if !has_conf {
        let mut import_alt = row()
            .key("btn-hero-import")
            .role("button")
            .label("Já tenho um arquivo .conf")
            .h(28.0)
            .px(12.0)
            .center()
            .radius(8.0)
            .continuous_corners();
        if !s.busy {
            import_alt = import_alt
                .focusable(true)
                .hover(p.hover)
                .press(p.press)
                .on_press(|_: &mut AppState, tx: &mut Tx| open_conf_picker(tx));
        }
        import_alt = import_alt.child(
            text("Já tenho um arquivo .conf")
                .font(T_LABEL)
                .color(p.text_secondary)
                .a11y_hidden(),
        );

        card = card
            .child(hero_cta_button(
                "btn-open-proton",
                "Entrar com Proton VPN (grátis)",
                p.indigo,
                p.indigo_hi,
                !s.busy,
                p,
                |s, _| s.open_proton_modal(false),
            ))
            .child(import_alt);
    } else if s.busy && !s.busy_disconnecting {
        card = card.child(hero_cta_button(
            "btn-cancel-connect",
            "Cancelar",
            p.control_bg,
            p.control_bg,
            true,
            p,
            |s, _| {
                s.cancel_connect.store(true, Ordering::Release);
                s.busy_stage = "Cancelando…".into();
            },
        ));
    } else if active {
        card = card.child(hero_cta_button(
            "btn-toggle-tunnel",
            "Desconectar",
            p.crimson,
            p.crimson_hi,
            !s.busy,
            p,
            |s, _| toggle_tunnel_async(s),
        ));
    } else {
        let can_connect = !s.busy && s.singbox_ready;
        card = card.child(hero_cta_button(
            "btn-toggle-tunnel",
            "Conectar",
            p.indigo,
            p.indigo_hi,
            can_connect,
            p,
            |s, _| toggle_tunnel_async(s),
        ));
    }

    card
}

fn hero_cta_button(
    key: &'static str,
    label: &str,
    bg: Color,
    bg_top: Color,
    enabled: bool,
    p: Palette,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    let mut btn = row()
        .key(key)
        .role("button")
        .label(label)
        .w_full()
        .h(42.0)
        .center()
        .radius(10.0)
        .continuous_corners()
        .fill(if enabled { bg } else { bg.alpha(0.45) })
        .border(p.hair, oklcha(1.0, 0.0, 0.0, 0.16));

    if enabled {
        btn = btn
            .gradient(bg_top, bg)
            .shadow(3.0, 12.0, bg.alpha(0.32))
            .focusable(true)
            .hover(p.hover)
            .press(p.press)
            .on_press(on_press);
    }

    btn.child(
        text(label)
            .font(T_BTN)
            .color(if enabled {
                Color::WHITE
            } else {
                Color::WHITE.alpha(0.65)
            })
            .a11y_hidden(),
    )
}

fn render_notice_banner(s: &AppState, p: Palette) -> El {
    let (bg, border, fg) = if s.status_is_error {
        (p.crimson.alpha(0.14), p.crimson.alpha(0.35), p.crimson)
    } else {
        (p.surface, p.border_strong, p.text_secondary)
    };

    let close_btn = row()
        .key("btn-dismiss-notice")
        .role("button")
        .label("Fechar aviso")
        .size(22.0, 22.0)
        .center()
        .radius(6.0)
        .continuous_corners()
        .focusable(true)
        .hover(p.hover)
        .press(p.press)
        .on_press(|s: &mut AppState| {
            s.show_notice = false;
            s.status_is_error = false;
        })
        .child(close_icon(fg));

    row()
        .key("notice-banner")
        .w_full()
        .px(14.0)
        .py(10.0)
        .gap(10.0)
        .center_y()
        .radius(10.0)
        .continuous_corners()
        .fill(bg)
        .border(p.hair, border)
        .child(
            col().grow(1.0).child(
                text(s.status_message.as_str())
                    .key("status-message")
                    .font(T_LABEL)
                    .color(fg)
                    .w_full()
                    .wrap(),
            ),
        )
        .child(close_btn)
}

fn render_settings_card(s: &AppState, p: Palette) -> El {
    let mut card = col()
        .key("settings-card")
        .w_full()
        .radius(14.0)
        .continuous_corners()
        .fill(p.surface)
        .border(p.hair, p.border);

    // Row 1: Discord client selector + subtle status dots (single pass over installs)
    let mut has_normal = false;
    let mut has_phoenix = false;
    let mut normal_running = false;
    let mut phoenix_running = false;
    let mut has_legacy_asar = false;
    for inst in &s.installs {
        if inst.kind.is_phoenix() {
            has_phoenix = true;
            phoenix_running |= inst.running;
        } else {
            has_normal = true;
            normal_running |= inst.running;
        }
        if inst.has_legacy_asar_patch && inst.resources_dir.is_some() {
            has_legacy_asar = true;
        }
    }

    let mut status_row = row().gap(8.0).center_y();
    if !has_normal && !has_phoenix {
        status_row = status_row.child(
            text("Nenhuma instalação encontrada")
                .font(T_CAPTION)
                .color(p.text_muted),
        );
    } else {
        if has_normal {
            status_row = status_row
                .child(dot(if normal_running {
                    p.emerald
                } else {
                    p.text_muted
                }))
                .child(text("Normal").font(T_CAPTION).color(p.text_secondary));
        }
        if has_phoenix {
            status_row = status_row
                .child(dot(if phoenix_running {
                    p.emerald
                } else {
                    p.text_muted
                }))
                .child(text("Phoenix").font(T_CAPTION).color(p.text_secondary));
        }
    }

    let discord_row = row()
        .key("row-discord")
        .w_full()
        .px(16.0)
        .py(12.0)
        .gap(12.0)
        .center_y()
        .child(
            col()
                .grow(1.0)
                .gap(3.0)
                .child(text("Discord").font(T_ROW).color(p.text))
                .child(status_row),
        )
        .child(target_segmented(p, s.settings.target_mode, !s.busy));

    card = card.child(discord_row);

    if has_legacy_asar {
        let restore_btn = compact_button(
            "btn-restore-legacy",
            "Restaurar Discord",
            BtnTone::Amber,
            p,
            !s.busy,
            |s, _| {
                let Some(res_dir) = s
                    .installs
                    .iter()
                    .find_map(|i| i.has_legacy_asar_patch.then_some(i.resources_dir.clone()))
                    .flatten()
                else {
                    s.show_notice = true;
                    s.status_message = "Nenhum backup antigo encontrado.".into();
                    return;
                };
                match restore_legacy_asar_patch(&res_dir) {
                    Ok(true) => {
                        s.refresh_local_state();
                        s.status_is_error = false;
                        s.show_notice = true;
                        s.status_message =
                            "Backup restaurado. O Discord voltou ao original.".into();
                    }
                    Ok(false) => {
                        s.show_notice = true;
                        s.status_message = "Nenhum backup antigo encontrado.".into();
                    }
                    Err(e) => {
                        s.status_is_error = true;
                        s.show_notice = true;
                        s.status_message = e;
                    }
                }
            },
        );
        card = card.child(
            row()
                .key("legacy-warning-row")
                .w_full()
                .px(16.0)
                .pb(10.0)
                .gap(10.0)
                .center_y()
                .child(
                    text("Patch antigo encontrado em app.asar.")
                        .font(T_CAPTION)
                        .color(p.amber),
                )
                .child(spacer())
                .child(restore_btn),
        );
    }

    card = card.child(hairline(p));

    // Row 2: VPN profile (Proton login shortcut or WireGuard .conf import)
    let profile_desc = if s.wg_summary.is_some() {
        s.cached_server_label.as_str()
    } else {
        "Arraste .conf ou entre com Proton"
    };
    let import_label = if s.wg_summary.is_some() {
        "Trocar .conf"
    } else {
        "Importar .conf"
    };

    let vpn_row = row()
        .key("row-vpn")
        .w_full()
        .px(16.0)
        .py(12.0)
        .gap(10.0)
        .center_y()
        .child(
            col()
                .grow(1.0)
                .gap(2.0)
                .child(text("Servidor VPN").font(T_ROW).color(p.text))
                .child(
                    text(profile_desc)
                        .font(T_CAPTION)
                        .color(if s.wg_summary.is_some() {
                            p.text_secondary
                        } else {
                            p.text_muted
                        }),
                ),
        )
        .child(compact_button(
            "btn-row-proton",
            "Proton",
            BtnTone::Subtle,
            p,
            !s.busy,
            |s, _| s.open_proton_modal(false),
        ))
        .child(compact_button(
            "btn-import-conf",
            import_label,
            BtnTone::Neutral,
            p,
            !s.busy,
            |_, tx| open_conf_picker(tx),
        ));

    card = card.child(vpn_row);

    if !s.cached_download_chips.is_empty() {
        const DL_CHIP_KEYS: [&str; 2] = ["dl-conf-0", "dl-conf-1"];
        let mut dl_row = row()
            .key("downloads-confs-row")
            .w_full()
            .px(16.0)
            .pb(10.0)
            .gap(6.0)
            .center_y()
            .child(text("Em Downloads:").font(T_CAPTION).color(p.text_muted));
        for (i, (short, aria_label, path)) in s.cached_download_chips.iter().enumerate() {
            let p_clone = path.clone();
            let mut chip = row()
                .key(DL_CHIP_KEYS[i])
                .role("button")
                .label(aria_label.as_str())
                .h(24.0)
                .px(8.0)
                .center()
                .radius(6.0)
                .continuous_corners()
                .fill(p.well)
                .border(p.hair, p.border);
            if !s.busy {
                chip = chip.focusable(true).hover(p.hover).press(p.press).on_press(
                    move |s: &mut AppState| {
                        import_selected_conf(s, p_clone.clone());
                    },
                );
            }
            dl_row = dl_row.child(
                chip.child(
                    text(short.as_str())
                        .font(T_CAPTION)
                        .color(p.text)
                        .a11y_hidden(),
                ),
            );
        }
        card = card.child(dl_row);
    }

    card = card.child(hairline(p));

    // Row 3: Voice calls mode
    let voice_desc = match s.settings.routing_mode {
        RoutingMode::Full => "Tudo pela VPN",
        RoutingMode::SplitVoiceBr => "Menor ping direto no Brasil",
    };

    let voice_row = row()
        .key("row-voice")
        .w_full()
        .px(16.0)
        .py(12.0)
        .gap(12.0)
        .center_y()
        .child(
            col()
                .grow(1.0)
                .gap(2.0)
                .child(text("Chamadas de voz").font(T_ROW).color(p.text))
                .child(text(voice_desc).font(T_CAPTION).color(p.text_secondary)),
        )
        .child(routing_segmented(p, s.settings.routing_mode, !s.busy));

    card.child(voice_row)
}

fn target_segmented(p: Palette, current: TargetMode, enabled: bool) -> El {
    let modes = [
        (TargetMode::Normal, "Normal", "target-Normal"),
        (TargetMode::Phoenix, "Phoenix", "target-Phoenix"),
        (TargetMode::Both, "Ambos", "target-Ambos"),
    ];
    let (w, h, pad) = (204.0, 30.0, 3.0);
    let seg = (w - 2.0 * pad) / 3.0;
    let idx = modes
        .iter()
        .position(|(m, _, _)| *m == current)
        .unwrap_or(2);

    let mut segs = row().key("target-segments");
    for (i, (m, label, key)) in modes.into_iter().enumerate() {
        let selected = i == idx;
        let mut cell = el()
            .key(key)
            .role("segment")
            .label(label)
            .checked(selected)
            .size(seg, h - 2.0 * pad)
            .center()
            .radius(radius::SM)
            .continuous_corners()
            .child(
                text(label)
                    .font(T_LABEL)
                    .color(if selected { p.text } else { p.text_secondary })
                    .a11y_hidden(),
            );
        if enabled {
            cell = cell
                .focusable(true)
                .hover(if selected {
                    Color::TRANSPARENT
                } else {
                    p.hover
                })
                .on_press(move |s: &mut AppState| {
                    s.settings.target_mode = m;
                    s.persist_settings();
                });
        }
        segs = segs.child(cell);
    }

    el().key("target-segmented")
        .role("segmented")
        .size(w, h)
        .padding(pad)
        .radius(9.0)
        .continuous_corners()
        .fill(p.well)
        .border(p.hair, p.border)
        .motion(motion::SNAPPY)
        .child(
            el().key("target-indicator")
                .size(seg, h - 2.0 * pad)
                .absolute(pad + idx as f32 * seg, pad)
                .radius(6.5)
                .continuous_corners()
                .fill(p.indicator)
                .shadow(1.0, 3.0, p.shadow)
                .lead(motion::LEAD, motion::DEFAULT)
                .a11y_hidden(),
        )
        .child(segs)
}

fn routing_segmented(p: Palette, current: RoutingMode, enabled: bool) -> El {
    let modes = [
        (RoutingMode::Full, "Na VPN", "mode-Na VPN"),
        (RoutingMode::SplitVoiceBr, "Direta BR", "mode-Direta BR"),
    ];
    let (w, h, pad) = (176.0, 30.0, 3.0);
    let seg = (w - 2.0 * pad) / 2.0;
    let idx = modes
        .iter()
        .position(|(m, _, _)| *m == current)
        .unwrap_or(0);

    let mut segs = row().key("routing-segments");
    for (i, (m, label, key)) in modes.into_iter().enumerate() {
        let selected = i == idx;
        let mut cell = el()
            .key(key)
            .role("segment")
            .label(label)
            .checked(selected)
            .size(seg, h - 2.0 * pad)
            .center()
            .radius(radius::SM)
            .continuous_corners()
            .child(
                text(label)
                    .font(T_LABEL)
                    .color(if selected { p.text } else { p.text_secondary })
                    .a11y_hidden(),
            );
        if enabled {
            cell = cell
                .focusable(true)
                .hover(if selected {
                    Color::TRANSPARENT
                } else {
                    p.hover
                })
                .on_press(move |s: &mut AppState| {
                    s.settings.routing_mode = m;
                    s.persist_settings();
                });
        }
        segs = segs.child(cell);
    }

    el().key("routing-segmented")
        .role("segmented")
        .size(w, h)
        .padding(pad)
        .radius(9.0)
        .continuous_corners()
        .fill(p.well)
        .border(p.hair, p.border)
        .motion(motion::SNAPPY)
        .child(
            el().key("routing-indicator")
                .size(seg, h - 2.0 * pad)
                .absolute(pad + idx as f32 * seg, pad)
                .radius(6.5)
                .continuous_corners()
                .fill(p.indicator)
                .shadow(1.0, 3.0, p.shadow)
                .lead(motion::LEAD, motion::DEFAULT)
                .a11y_hidden(),
        )
        .child(segs)
}

fn render_settings_modal(s: &AppState, p: Palette) -> El {
    let close_btn = row()
        .key("btn-close-settings")
        .role("button")
        .label("Fechar")
        .size(26.0, 26.0)
        .center()
        .radius(7.0)
        .continuous_corners()
        .fill(p.well)
        .border(p.hair, p.border)
        .focusable(true)
        .hover(p.hover)
        .press(p.press)
        .on_press(|s: &mut AppState| s.show_settings_modal = false)
        .child(close_icon(p.text_secondary));

    let custom_name = s
        .settings
        .custom_phoenix_exe
        .as_ref()
        .and_then(|path| path.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("Automático");

    let custom_row = row()
        .key("row-custom-phoenix")
        .w_full()
        .center_y()
        .justify_between()
        .gap(8.0)
        .child(
            col()
                .grow(1.0)
                .gap(1.0)
                .child(text("Discord Phoenix portátil").font(T_LABEL).color(p.text))
                .child(text(custom_name).font(T_CAPTION).color(p.text_muted)),
        )
        .child(compact_button(
            "btn-pick-phoenix",
            "Selecionar .exe",
            BtnTone::Neutral,
            p,
            !s.busy,
            |_, tx| {
                let options = FileDialogOptions {
                    title: "Selecionar executável do Discord Phoenix".into(),
                    ..FileDialogOptions::default()
                }
                .filter("Executável Windows", &["exe"]);
                tx.open_files(options, |s: &mut AppState, res, _| match res {
                    Ok(Some(paths)) => {
                        if let Some(exe) = paths.into_iter().next() {
                            s.settings.custom_phoenix_exe = Some(exe);
                            s.persist_settings();
                            s.refresh_local_state();
                            s.status_is_error = false;
                            s.show_notice = true;
                            s.status_message = "Executável do Discord Phoenix configurado.".into();
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        s.status_is_error = true;
                        s.show_notice = true;
                        s.status_message = format!("Erro no seletor de arquivo: {e}");
                    }
                });
            },
        ));

    let mut tech_box = col()
        .key("tech-details")
        .w_full()
        .padding(10.0)
        .gap(3.0)
        .radius(8.0)
        .continuous_corners()
        .fill(p.well);

    if !s.cached_tech_endpoint.is_empty() {
        tech_box = tech_box.child(
            text(s.cached_tech_endpoint.as_str())
                .font(T_MONO)
                .color(p.text_secondary)
                .w_full()
                .wrap(),
        );
    }

    tech_box = tech_box
        .child(
            text(s.cached_install_summary.as_str())
                .font(T_MONO)
                .color(p.text_muted)
                .w_full()
                .wrap(),
        )
        .child(
            text(s.singbox_detail.as_str())
                .font(T_MONO)
                .color(p.text_muted),
        );

    let can_diag = !s.busy && !s.diag_busy && s.singbox_ready && s.wg_summary.is_some();
    let tools_row = row()
        .key("settings-tools-row")
        .w_full()
        .gap(6.0)
        .center_y()
        .child(compact_button(
            "btn-refresh",
            "Atualizar",
            BtnTone::Neutral,
            p,
            !s.busy,
            |s, _| {
                s.refresh_local_state();
                s.status_is_error = false;
                s.show_notice = true;
                s.status_message = "Lista de aplicativos atualizada.".into();
            },
        ))
        .child(compact_button(
            "btn-validate",
            "Validar",
            BtnTone::Neutral,
            p,
            can_diag,
            |s, _| validate_config_async(s),
        ))
        .child(compact_button(
            "btn-diagnose",
            "Testar conexão",
            BtnTone::Neutral,
            p,
            can_diag,
            |s, _| diagnose_tunnel_async(s),
        ))
        .child(spacer())
        .child(compact_button(
            "btn-license",
            "Licença MIT",
            BtnTone::Subtle,
            p,
            true,
            |s, _| s.show_license_modal = true,
        ));

    let mut dialog = col()
        .key("settings-dialog")
        .role("dialog")
        .label("Configurações")
        .modal_tx(true, |s: &mut AppState, _| s.show_settings_modal = false)
        .w(440.0)
        .padding(18.0)
        .gap(11.0)
        .radius(14.0)
        .continuous_corners()
        .fill(p.surface)
        .border(p.hair, p.border_strong)
        .shadow(8.0, 24.0, p.shadow)
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(text("Configurações").font(T_BRAND).color(p.text))
                .child(close_btn),
        )
        .child(hairline(p))
        .child(switch_row(
            p,
            "toggle-restart",
            "Reiniciar Discord ao conectar",
            s.settings.auto_restart_discord,
            !s.busy,
            |s| {
                s.settings.auto_restart_discord = !s.settings.auto_restart_discord;
                s.persist_settings();
            },
        ))
        .child(switch_row(
            p,
            "toggle-tray",
            "Manter na bandeja ao fechar",
            s.settings.minimize_to_tray,
            !s.busy,
            |s| {
                s.settings.minimize_to_tray = !s.settings.minimize_to_tray;
                s.persist_settings();
            },
        ))
        .child(hairline(p))
        .child(custom_row)
        .child(tech_box);

    if (s.show_notice || s.status_is_error) && !s.status_message.is_empty() {
        let fg = if s.status_is_error {
            p.crimson
        } else {
            p.text_secondary
        };
        let bg = if s.status_is_error {
            p.crimson.alpha(0.12)
        } else {
            p.well
        };
        let border = if s.status_is_error {
            p.crimson.alpha(0.35)
        } else {
            p.border
        };
        dialog = dialog.child(
            row()
                .key("settings-status-line")
                .w_full()
                .px(10.0)
                .py(7.0)
                .radius(8.0)
                .continuous_corners()
                .fill(bg)
                .border(p.hair, border)
                .child(
                    text(s.status_message.as_str())
                        .font(T_CAPTION)
                        .color(fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    dialog = dialog.child(hairline(p)).child(tools_row);

    el().key("settings-scrim")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .fill(Color::BLACK.alpha(0.60))
        .center()
        .child(dialog)
}

fn switch_row(
    p: Palette,
    key: &'static str,
    label: &str,
    on: bool,
    enabled: bool,
    on_toggle: fn(&mut AppState),
) -> El {
    let (w, h, k) = (36.0, 20.0, 16.0);
    let inset = (h - k) / 2.0;
    let switch = el()
        .size(w, h)
        .radius(h / 2.0)
        .fill(if on { p.indigo } else { p.control_bg })
        .border(p.hair, if on { p.indigo } else { p.border_strong })
        .motion(motion::SNAPPY)
        .a11y_hidden()
        .child(
            el().size(k, k)
                .absolute(if on { w - k - inset } else { inset }, inset)
                .radius(k / 2.0)
                .fill(p.knob)
                .shadow(1.0, 3.0, p.shadow),
        );

    let mut r = row()
        .key(key)
        .role("switch")
        .label(label)
        .checked(on)
        .w_full()
        .h(30.0)
        .px(space::S1)
        .center_y()
        .justify_between()
        .radius(radius::SM)
        .continuous_corners()
        .child(text(label).font(T_LABEL).color(p.text).a11y_hidden())
        .child(switch);

    if enabled {
        r = r
            .focusable(true)
            .hover(p.hover)
            .press(p.press)
            .on_press(on_toggle);
    }
    r
}

fn render_proton_modal(s: &AppState, p: Palette) -> El {
    let showing_saved = s.saved_proton_account.is_some()
        && !s.proton_force_login_form
        && !s.proton_fallback_mode
        && s.proton_hv.is_none();

    let title = if s.proton_fallback_mode {
        "Baixar .conf do Proton"
    } else if s.proton_hv.is_some() {
        "Verificação humana"
    } else if showing_saved {
        "Conta Proton VPN"
    } else {
        "Entrar com Proton VPN"
    };

    let close_btn = row()
        .key("btn-close-proton")
        .role("button")
        .label("Fechar")
        .size(26.0, 26.0)
        .center()
        .radius(7.0)
        .continuous_corners()
        .fill(p.well)
        .border(p.hair, p.border)
        .focusable(true)
        .hover(p.hover)
        .press(p.press)
        .on_press(|s: &mut AppState| s.close_proton_modal())
        .child(close_icon(p.text_secondary));

    let mut dialog = col()
        .key("proton-dialog")
        .role("dialog")
        .label(title)
        .modal_tx(true, |s: &mut AppState, _| s.close_proton_modal())
        .w(430.0)
        .padding(20.0)
        .gap(12.0)
        .radius(16.0)
        .continuous_corners()
        .fill(p.surface)
        .border(p.hair, p.border_strong)
        .shadow(8.0, 24.0, p.shadow)
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(text(title).font(T_BRAND).color(p.text))
                .child(close_btn),
        );

    if showing_saved {
        let account = s.saved_proton_account.as_deref().unwrap_or("Proton VPN");
        let saved_box = col()
            .key("proton-saved-info")
            .w_full()
            .padding(12.0)
            .gap(6.0)
            .radius(10.0)
            .continuous_corners()
            .fill(p.well)
            .border(p.hair, p.border)
            .child(
                row().gap(8.0).center_y().child(dot(p.emerald)).child(
                    text(format!("Conectado como {account}"))
                        .font(T_LABEL)
                        .color(p.text),
                ),
            )
            .child(
                text("Sessão criptografada pelo Windows (DPAPI). Sua senha não fica salva.")
                    .font(T_CAPTION)
                    .color(p.text_secondary)
                    .w_full()
                    .wrap(),
            );

        dialog = dialog.child(saved_box);

        if let Some(err) = &s.proton_error {
            dialog = dialog.child(
                row()
                    .key("proton-saved-err")
                    .w_full()
                    .px(12.0)
                    .py(8.0)
                    .radius(8.0)
                    .continuous_corners()
                    .fill(p.crimson.alpha(0.14))
                    .border(p.hair, p.crimson.alpha(0.32))
                    .child(
                        text(err.as_str())
                            .font(T_CAPTION)
                            .color(p.crimson)
                            .w_full()
                            .wrap(),
                    ),
            );
        }

        let refresh_label = if s.proton_busy {
            "Buscando servidor…"
        } else {
            "Atualizar servidor mais rápido"
        };

        let bottom_row = row()
            .w_full()
            .center_y()
            .gap(6.0)
            .child(compact_button(
                "btn-proton-switch-account",
                "Trocar conta",
                BtnTone::Neutral,
                p,
                !s.proton_busy,
                |s, _| {
                    s.proton_force_login_form = true;
                    s.proton_error = None;
                },
            ))
            .child(compact_button(
                "btn-switch-fallback",
                "Usar arquivo .conf",
                BtnTone::Subtle,
                p,
                !s.proton_busy,
                |s, _| {
                    s.proton_fallback_mode = true;
                    s.proton_error = None;
                },
            ))
            .child(spacer())
            .child(compact_button(
                "btn-proton-logout",
                "Sair da conta",
                BtnTone::Subtle,
                p,
                !s.proton_busy,
                |s, _| logout_saved_proton_async(s),
            ));

        dialog = dialog
            .child(hero_cta_button(
                "btn-proton-refresh-server",
                refresh_label,
                p.indigo,
                p.indigo_hi,
                !s.proton_busy,
                p,
                |s, _| refresh_saved_proton_async(s),
            ))
            .child(bottom_row);
    } else if !s.proton_fallback_mode && s.proton_hv.is_none() {
        let email_box = row()
            .key("box-proton-email")
            .w_full()
            .h(38.0)
            .px(12.0)
            .center_y()
            .radius(9.0)
            .continuous_corners()
            .fill(p.well)
            .border(p.hair, p.border_strong)
            .child(
                text_input(&s.proton_email, T_ROW)
                    .key("input-proton-email")
                    .single_line()
                    .placeholder("E-mail ou usuário do Proton", p.text_muted)
                    .color(p.text)
                    .caret(p.indigo, p.indigo.alpha(0.28))
                    .w_full()
                    .focusable(!s.proton_busy)
                    .on_edit(|s: &mut AppState| &mut s.proton_email)
                    .on_submit(|s: &mut AppState, _| submit_proton_login_async(s)),
            );

        let pass_box = row()
            .key("box-proton-pass")
            .w_full()
            .h(38.0)
            .px(12.0)
            .center_y()
            .radius(9.0)
            .continuous_corners()
            .fill(p.well)
            .border(p.hair, p.border_strong)
            .child(
                secret_input(&s.proton_password, T_ROW)
                    .key("input-proton-pass")
                    .placeholder("Senha", p.text_muted)
                    .color(p.text)
                    .caret(p.indigo, p.indigo.alpha(0.28))
                    .w_full()
                    .focusable(!s.proton_busy)
                    .on_secret_edit(|s: &mut AppState| &mut s.proton_password)
                    .on_submit(|s: &mut AppState, _| submit_proton_login_async(s)),
            );

        dialog = dialog
            .child(
                text("Conta gratuita funciona. A senha não fica salva.")
                    .font(T_CAPTION)
                    .color(p.text_secondary)
                    .w_full()
                    .wrap(),
            )
            .child(email_box)
            .child(pass_box);

        if s.proton_needs_2fa {
            let tfa_box = row()
                .key("box-proton-2fa")
                .w_full()
                .h(38.0)
                .px(12.0)
                .center_y()
                .radius(9.0)
                .continuous_corners()
                .fill(p.well)
                .border(p.hair, p.indigo.alpha(0.5))
                .child(
                    text_input(&s.proton_2fa, T_ROW)
                        .key("input-proton-2fa")
                        .single_line()
                        .placeholder("Código 2FA (6 dígitos)", p.text_muted)
                        .color(p.text)
                        .caret(p.indigo, p.indigo.alpha(0.28))
                        .w_full()
                        .focusable(!s.proton_busy)
                        .on_edit(|s: &mut AppState| &mut s.proton_2fa)
                        .on_submit(|s: &mut AppState, _| submit_proton_login_async(s)),
                );
            dialog = dialog.child(tfa_box);
        }

        if let Some(err) = &s.proton_error {
            dialog = dialog.child(
                row()
                    .key("proton-login-err")
                    .w_full()
                    .px(12.0)
                    .py(8.0)
                    .radius(8.0)
                    .continuous_corners()
                    .fill(p.crimson.alpha(0.14))
                    .border(p.hair, p.crimson.alpha(0.32))
                    .child(
                        text(err.as_str())
                            .font(T_CAPTION)
                            .color(p.crimson)
                            .w_full()
                            .wrap(),
                    ),
            );
        }

        let submit_label = if s.proton_busy {
            "Conectando conta…"
        } else {
            "Conectar conta"
        };

        let footer_row = row()
            .w_full()
            .center_y()
            .justify_between()
            .child(compact_button(
                "btn-proton-signup",
                "Criar conta grátis",
                BtnTone::Neutral,
                p,
                !s.proton_busy,
                |s, tx| {
                    if !s.headless
                        && let Err(err) = tx.open_url(PROTON_SIGNUP_URL)
                    {
                        s.proton_error = Some(format!(
                            "Não foi possível abrir o navegador ({err}). Acesse account.protonvpn.com/signup."
                        ));
                    }
                },
            ))
            .child(compact_button(
                "btn-switch-fallback",
                "Usar arquivo .conf",
                BtnTone::Subtle,
                p,
                !s.proton_busy,
                |s, _| {
                    s.proton_fallback_mode = true;
                    s.proton_error = None;
                },
            ));

        dialog = dialog
            .child(hero_cta_button(
                "btn-proton-submit",
                submit_label,
                p.indigo,
                p.indigo_hi,
                !s.proton_busy,
                p,
                |s, _| submit_proton_login_async(s),
            ))
            .child(
                col()
                    .w_full()
                    .gap(2.0)
                    .child(switch_row(
                        p,
                        "toggle-proton-remember",
                        "Manter sessão salva (criptografada)",
                        s.proton_remember_session,
                        !s.proton_busy,
                        |s| s.proton_remember_session = !s.proton_remember_session,
                    ))
                    .child(
                        text("Salva só o token no Windows (DPAPI) — nunca sua senha.")
                            .font(T_CAPTION)
                            .color(p.text_muted)
                            .w_full()
                            .wrap(),
                    ),
            )
            .child(footer_row);
    } else if !s.proton_fallback_mode && s.proton_hv.is_some() {
        dialog = dialog.child(
            text("O Proton pediu CAPTCHA para confirmar o login.")
                .font(T_CAPTION)
                .color(p.text_secondary)
                .w_full()
                .wrap(),
        );

        if let Some(err) = &s.proton_error {
            dialog = dialog.child(
                row()
                    .key("proton-hv-err")
                    .w_full()
                    .px(12.0)
                    .py(9.0)
                    .radius(9.0)
                    .continuous_corners()
                    .fill(p.amber.alpha(0.14))
                    .border(p.hair, p.amber.alpha(0.38))
                    .child(
                        text(err.as_str())
                            .font(T_CAPTION)
                            .color(p.amber)
                            .w_full()
                            .wrap(),
                    ),
            );
        }

        let captcha_steps = col()
            .key("proton-captcha-steps")
            .w_full()
            .padding(12.0)
            .gap(6.0)
            .radius(10.0)
            .continuous_corners()
            .fill(p.well)
            .border(p.hair, p.border)
            .child(
                text("1. Resolva o CAPTCHA na janela do Proton que abriu.")
                    .font(T_LABEL)
                    .color(p.text)
                    .w_full()
                    .wrap(),
            )
            .child(
                text("2. Ao concluir, o app continua sozinho (ou clique abaixo).")
                    .font(T_LABEL)
                    .color(p.text_secondary)
                    .w_full()
                    .wrap(),
            );

        let continue_label = if s.proton_busy {
            "Verificando…"
        } else {
            "Já resolvi — Continuar"
        };

        let bottom_row = row()
            .w_full()
            .center_y()
            .justify_between()
            .child(compact_button(
                "btn-reopen-captcha",
                "Abrir CAPTCHA",
                BtnTone::Neutral,
                p,
                !s.proton_busy,
                |s, tx| {
                    if let Some(url) = s.proton_hv.as_ref().map(|h| h.url.clone()) {
                        launch_captcha_window(s, tx, &url);
                    }
                },
            ))
            .child(compact_button(
                "btn-switch-fallback",
                "Baixar .conf",
                BtnTone::Subtle,
                p,
                !s.proton_busy,
                |s, _| {
                    s.clear_proton_hv_state();
                    s.proton_password.clear_and_hide();
                    s.proton_2fa.clear();
                    s.proton_needs_2fa = false;
                    s.proton_fallback_mode = true;
                    s.proton_error = None;
                    s.arm_downloads_watcher();
                },
            ));

        dialog = dialog
            .child(captcha_steps)
            .child(hero_cta_button(
                "btn-proton-hv-continue",
                continue_label,
                p.indigo,
                p.indigo_hi,
                !s.proton_busy,
                p,
                |s, _| submit_proton_login_async(s),
            ))
            .child(bottom_row);
    } else {
        if let Some(reason) = &s.proton_error {
            dialog = dialog.child(
                row()
                    .key("proton-fallback-reason")
                    .w_full()
                    .px(12.0)
                    .py(9.0)
                    .radius(9.0)
                    .continuous_corners()
                    .fill(p.amber.alpha(0.14))
                    .border(p.hair, p.amber.alpha(0.38))
                    .child(
                        text(reason.as_str())
                            .font(T_CAPTION)
                            .color(p.amber)
                            .w_full()
                            .wrap(),
                    ),
            );
        }

        let steps_box = col()
            .key("proton-fallback-steps")
            .w_full()
            .padding(12.0)
            .gap(6.0)
            .radius(10.0)
            .continuous_corners()
            .fill(p.well)
            .border(p.hair, p.border)
            .child(
                text("1. Clique em Abrir site do Proton e entre na sua conta.")
                    .font(T_LABEL)
                    .color(p.text)
                    .w_full()
                    .wrap(),
            )
            .child(
                text("2. Em WireGuard configuration, escolha Windows, um servidor Free e clique em Create → Download.")
                    .font(T_LABEL)
                    .color(p.text_secondary)
                    .w_full()
                    .wrap(),
            )
            .child(
                text("3. O ShareCordBR detecta e importa o arquivo sozinho assim que baixar.")
                    .font(T_LABEL)
                    .color(p.text_secondary)
                    .w_full()
                    .wrap(),
            );

        dialog = dialog.child(steps_box).child(hero_cta_button(
            "btn-open-proton-web",
            "Abrir site do Proton (.conf grátis)",
            p.indigo,
            p.indigo_hi,
            true,
            p,
            |s, tx| {
                s.arm_downloads_watcher();
                if let Err(err) = tx.open_url(PROTON_DOWNLOADS_URL) {
                    s.proton_error = Some(format!(
                        "Não foi possível abrir o navegador automaticamente ({err}). Abra account.protonvpn.com/downloads."
                    ));
                }
            },
        ));

        if s.is_watching_downloads() {
            dialog = dialog.child(
                row()
                    .key("watching-downloads-pill")
                    .w_full()
                    .py(4.0)
                    .gap(8.0)
                    .center()
                    .child(dot(p.emerald))
                    .child(
                        text("Aguardando .conf em Downloads…")
                            .font(T_CAPTION)
                            .color(p.text_secondary),
                    ),
            );
        }

        let bottom_row = row()
            .w_full()
            .center_y()
            .justify_between()
            .child(compact_button(
                "btn-fallback-pick",
                "Escolher arquivo…",
                BtnTone::Neutral,
                p,
                true,
                |_, tx| open_conf_picker(tx),
            ))
            .child(compact_button(
                "btn-back-login",
                "Voltar ao login",
                BtnTone::Subtle,
                p,
                true,
                |s, _| {
                    s.proton_fallback_mode = false;
                    s.proton_error = None;
                },
            ));

        dialog = dialog.child(bottom_row);
    }

    el().key("proton-scrim")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .fill(Color::BLACK.alpha(0.62))
        .center()
        .child(dialog)
}

fn render_drop_overlay(p: Palette) -> El {
    el().key("drop-overlay")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .fill(p.bg.alpha(0.86))
        .center()
        .child(
            col()
                .padding(24.0)
                .radius(16.0)
                .continuous_corners()
                .fill(p.surface)
                .border(2.0, p.indigo)
                .items_center()
                .gap(6.0)
                .child(hero_power_icon(p.indigo))
                .child(text("Solte o arquivo .conf aqui").font(T_BTN).color(p.text)),
        )
}

fn render_license_modal(p: Palette) -> El {
    let close_btn = compact_button(
        "btn-close-license",
        "Fechar",
        BtnTone::Accent,
        p,
        true,
        |s, _| s.show_license_modal = false,
    );

    let dialog = col()
        .key("license-dialog")
        .role("dialog")
        .label("Licença MIT")
        .modal_tx(true, |s: &mut AppState, _| s.show_license_modal = false)
        .w(450.0)
        .h(440.0)
        .padding(16.0)
        .gap(10.0)
        .radius(14.0)
        .continuous_corners()
        .fill(p.surface)
        .border(p.hair, p.border_strong)
        .shadow(8.0, 24.0, p.shadow)
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(text("Licença MIT").font(T_BRAND).color(p.text))
                .child(close_btn),
        )
        .child(hairline(p))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .scroll(ScrollSpec::default())
                .gap(10.0)
                .child(
                    text(LICENSE_TEXT)
                        .font(T_MONO)
                        .color(p.text_secondary)
                        .w_full()
                        .wrap(),
                )
                .child(hairline(p))
                .child(
                    text(
                        "O binário externo runtime/sing-box.exe segue a licença GPL-3.0-or-later (veja runtime/SINGBOX_LICENSE e THIRD_PARTY_NOTICES.md).",
                    )
                    .font(T_CAPTION)
                    .color(p.text_muted)
                    .w_full()
                    .wrap(),
                ),
        );

    el().key("license-scrim")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .fill(Color::BLACK.alpha(0.58))
        .center()
        .child(dialog)
}

fn open_conf_picker(tx: &mut Tx) {
    let options = FileDialogOptions {
        title: "Escolher perfil WireGuard (.conf)".into(),
        ..FileDialogOptions::default()
    }
    .filter("Perfil WireGuard", &["conf"]);
    tx.open_files(options, |s: &mut AppState, res, _| match res {
        Ok(Some(paths)) => {
            if let Some(src) = paths.into_iter().next() {
                s.close_proton_modal();
                import_selected_conf(s, src);
            }
        }
        Ok(None) => {}
        Err(e) => {
            s.status_is_error = true;
            s.show_notice = true;
            s.status_message = format!("Erro ao abrir seletor de .conf: {e}");
        }
    });
}

pub fn refresh_peer_rtt_async(s: &mut AppState) {
    if s.headless {
        return;
    }
    let Some(sum) = s.wg_summary.as_ref() else {
        return;
    };
    let endpoint_display = sum.endpoint_display.clone();
    if s.peer_rtt_endpoint == endpoint_display && s.peer_rtt_ms.is_some() {
        return;
    }
    if s.peer_rtt_inflight.as_deref() == Some(endpoint_display.as_str()) {
        return;
    }
    let Some(handle) = s.app_handle.clone() else {
        return;
    };
    let host = sum.endpoint_host.clone();
    let port = sum.endpoint_port;
    s.peer_rtt_gen = s.peer_rtt_gen.wrapping_add(1);
    let rtt_gen = s.peer_rtt_gen;
    if s.peer_rtt_endpoint != endpoint_display {
        s.peer_rtt_ms = None;
        s.peer_rtt_endpoint = endpoint_display.clone();
        s.recompute_hero_location();
    }
    s.peer_rtt_inflight = Some(endpoint_display.clone());

    let spawned = std::thread::Builder::new()
        .name("probe-peer-rtt".into())
        .spawn(move || {
            let rtt = probe_endpoint_rtt_ms(&host, port);
            handle.update(move |s: &mut AppState, _| {
                if s.peer_rtt_gen == rtt_gen && s.peer_rtt_endpoint == endpoint_display {
                    s.peer_rtt_inflight = None;
                    s.peer_rtt_ms = rtt;
                    s.recompute_hero_location();
                }
            });
        });
    if spawned.is_err() {
        s.peer_rtt_inflight = None;
    }
}

fn import_selected_conf(s: &mut AppState, src: PathBuf) {
    match import_profile_file_parsed(&src, &s.data_dir) {
        Ok((dest, cfg)) => {
            let fname = dest
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("perfil.conf")
                .to_owned();
            let sum = cfg.summary(fname.clone());
            let endpoint_changed = s.peer_rtt_endpoint != sum.endpoint_display;
            s.settings.active_profile_path = Some(dest);
            s.persist_settings();
            s.wg_summary = Some(sum);
            if endpoint_changed {
                s.peer_rtt_gen = s.peer_rtt_gen.wrapping_add(1);
                s.peer_rtt_inflight = None;
                s.peer_rtt_endpoint.clear();
                s.peer_rtt_ms = None;
            }
            s.recompute_cached_labels();
            refresh_peer_rtt_async(s);
            s.status_is_error = false;
            s.show_notice = true;
            s.status_message = format!("Perfil carregado: {fname}");
        }
        Err(e) => {
            s.status_is_error = true;
            s.show_notice = true;
            s.status_message = e;
        }
    }
}

fn open_captcha_fallback(s: &mut AppState, tx: &mut Tx, url: &str) {
    if !open_captcha_popup(url, &s.data_dir)
        && let Err(err) = tx.open_url(url)
    {
        s.proton_error = Some(format!(
            "Não foi possível abrir o CAPTCHA automaticamente ({err}). Tente baixar o .conf pelo navegador."
        ));
    }
}

fn launch_captcha_window(s: &mut AppState, tx: &mut Tx, url: &str) {
    if s.headless || s.proton_captcha_open {
        return;
    }
    let Some(handle) = s.app_handle.clone() else {
        open_captcha_fallback(s, tx, url);
        return;
    };

    s.proton_captcha_open = true;
    let url_owned = url.to_owned();
    let data_dir = s.data_dir.clone();
    let spawn_res = std::thread::Builder::new()
        .name("proton-captcha".into())
        .spawn(move || {
            let outcome = crate::captcha_webview::run_captcha_webview(&url_owned, &data_dir);
            handle.update(move |s: &mut AppState, tx| {
                s.proton_captcha_open = false;
                match outcome {
                    crate::captcha_webview::CaptchaWindowOutcome::Solved { override_token } => {
                        if s.show_proton_modal {
                            if let (Some(hv), Some((tok, typ))) =
                                (s.proton_hv.as_mut(), override_token)
                            {
                                hv.token = tok;
                                hv.token_type = typ;
                            }
                            if s.proton_hv.is_some() {
                                submit_proton_login_async(s);
                            }
                        }
                    }
                    crate::captcha_webview::CaptchaWindowOutcome::Unavailable => {
                        if s.show_proton_modal && s.proton_hv.is_some() {
                            open_captcha_fallback(s, tx, &url_owned);
                        }
                    }
                    crate::captcha_webview::CaptchaWindowOutcome::ClosedByUser => {}
                }
            });
        });

    if spawn_res.is_err() {
        s.proton_captcha_open = false;
        open_captcha_fallback(s, tx, url);
    }
}

fn submit_proton_login_async(s: &mut AppState) {
    if s.proton_busy {
        return;
    }
    let has_pending = s.proton_pending_session.is_some();
    let email = s.proton_email.text.trim().to_owned();
    let password = Zeroizing::new(s.proton_password.expose_secret(|pw| pw.to_owned()));
    let two_factor = {
        let raw = s.proton_2fa.text.trim().to_owned();
        if raw.is_empty() { None } else { Some(raw) }
    };

    if !has_pending && (email.is_empty() || password.is_empty()) {
        s.proton_error = Some("Preencha o e-mail e a senha da sua conta Proton.".into());
        return;
    }
    if !has_pending && s.proton_needs_2fa && two_factor.is_none() {
        s.proton_error = Some("Digite o código 2FA de 6 dígitos.".into());
        return;
    }

    let Some(handle) = s.app_handle.clone() else {
        return;
    };

    let hv = s.proton_hv.clone();
    let pending = s.proton_pending_session.take();
    let remember_session = s.proton_remember_session;

    s.proton_req_gen = s.proton_req_gen.wrapping_add(1);
    let req_gen = s.proton_req_gen;
    s.proton_busy = true;
    s.proton_error = None;
    let data_dir = s.data_dir.clone();

    let spawn_res = rune::task::spawn("proton-login", move || {
        let result = login_and_generate_profile_with_options(
            &email,
            &password,
            two_factor.as_deref(),
            hv.as_ref(),
            pending,
            &data_dir,
            remember_session,
        );
        drop(password);

        handle.update(move |s: &mut AppState, tx| {
            handle_proton_profile_result(s, tx, req_gen, result);
        });
    });
    if spawn_res.is_err() {
        s.proton_busy = false;
        s.proton_error = Some("Não foi possível iniciar o login agora. Tente novamente.".into());
    }
}

fn handle_proton_profile_result(
    s: &mut AppState,
    tx: &mut Tx,
    req_gen: u64,
    result: Result<golive_core::proton::ProtonGeneratedProfile, ProtonAuthError>,
) {
    if req_gen != s.proton_req_gen {
        if let Err(
            ProtonAuthError::HumanVerificationRequired {
                pending_session: Some(ps),
                ..
            }
            | ProtonAuthError::HumanVerificationIncomplete {
                pending_session: Some(ps),
                ..
            },
        ) = result
            && !s.headless
        {
            let ps = *ps;
            let _ = rune::task::spawn("proton-stale-logout", move || logout_pending_session(ps));
        }
        return;
    }
    s.proton_busy = false;
    match result {
        Ok(generated) => {
            s.close_proton_modal();
            if generated.session_saved {
                s.saved_proton_account = generated.account_label;
            }
            s.settings.active_profile_path = Some(generated.profile_path);
            s.persist_settings();
            s.load_active_profile_summary();
            s.peer_rtt_gen = s.peer_rtt_gen.wrapping_add(1);
            s.peer_rtt_inflight = None;
            if let (Some(rtt), Some(sum)) = (generated.measured_rtt_ms, s.wg_summary.as_ref()) {
                s.peer_rtt_endpoint = sum.endpoint_display.clone();
                s.peer_rtt_ms = Some(rtt);
                s.recompute_cached_labels();
            } else {
                s.peer_rtt_endpoint.clear();
                s.peer_rtt_ms = None;
                s.recompute_cached_labels();
                refresh_peer_rtt_async(s);
            }
            s.status_is_error = false;
            s.show_notice = true;
            let location = if generated.city.trim().is_empty() {
                generated.country.clone()
            } else {
                format!("{}, {}", generated.city, generated.country)
            };
            s.status_message = match generated.measured_rtt_ms {
                Some(rtt) => format!(
                    "Servidor Proton pronto: {} ({location} • {rtt}ms)",
                    generated.server_name
                ),
                None => format!(
                    "Servidor Proton pronto: {} ({location})",
                    generated.server_name
                ),
            };
        }
        Err(ProtonAuthError::HumanVerificationRequired {
            verification,
            pending_session,
        }) => {
            let verification = *verification;
            let url = verification.url.clone();
            s.proton_hv = Some(verification);
            s.proton_pending_session = pending_session.map(|ps| *ps);
            s.proton_fallback_mode = false;
            s.proton_error = None;
            launch_captcha_window(s, tx, &url);
        }
        Err(ProtonAuthError::HumanVerificationIncomplete {
            message,
            pending_session,
        }) => {
            s.proton_pending_session = pending_session.map(|ps| *ps);
            s.proton_error = Some(message);
        }
        Err(ProtonAuthError::SessionExpired(msg)) => {
            s.clear_proton_hv_state();
            s.saved_proton_account = None;
            s.proton_force_login_form = true;
            s.proton_error = Some(msg);
        }
        Err(ProtonAuthError::InvalidInput(msg) | ProtonAuthError::InvalidCredentials(msg)) => {
            s.clear_proton_hv_state();
            s.proton_error = Some(msg);
        }
        Err(ProtonAuthError::TwoFactorRequired) => {
            s.clear_proton_hv_state();
            s.proton_needs_2fa = true;
            s.proton_error = Some("Digite o código de 6 dígitos do seu autenticador (2FA).".into());
        }
        Err(ProtonAuthError::FallbackSuggested { reason, .. }) => {
            s.clear_proton_hv_state();
            s.proton_password.clear_and_hide();
            s.proton_2fa.clear();
            s.proton_needs_2fa = false;
            s.proton_fallback_mode = true;
            s.proton_error = Some(reason);
            s.arm_downloads_watcher();
        }
    }
}

fn refresh_saved_proton_async(s: &mut AppState) {
    if s.proton_busy {
        return;
    }
    let Some(handle) = s.app_handle.clone() else {
        return;
    };
    s.proton_req_gen = s.proton_req_gen.wrapping_add(1);
    let req_gen = s.proton_req_gen;
    s.proton_busy = true;
    s.proton_error = None;
    let data_dir = s.data_dir.clone();

    let spawn_res = rune::task::spawn("proton-refresh", move || {
        let result = refresh_saved_proton_profile(&data_dir);
        handle.update(move |s: &mut AppState, tx| {
            handle_proton_profile_result(s, tx, req_gen, result);
        });
    });
    if spawn_res.is_err() {
        s.proton_busy = false;
        s.proton_error = Some("Não foi possível atualizar o servidor agora.".into());
    }
}

fn logout_saved_proton_async(s: &mut AppState) {
    if s.proton_busy {
        return;
    }
    let Some(handle) = s.app_handle.clone() else {
        return;
    };
    s.proton_req_gen = s.proton_req_gen.wrapping_add(1);
    let req_gen = s.proton_req_gen;
    s.proton_busy = true;
    s.proton_error = None;
    let data_dir = s.data_dir.clone();

    let spawn_res = rune::task::spawn("proton-logout-saved", move || {
        logout_saved_proton_session(&data_dir);
        handle.update(move |s: &mut AppState, _| {
            if req_gen != s.proton_req_gen {
                return;
            }
            s.proton_busy = false;
            s.saved_proton_account = None;
            s.proton_force_login_form = false;
            s.proton_error = None;
        });
    });
    if spawn_res.is_err() {
        s.proton_busy = false;
        s.proton_error = Some("Não foi possível sair da conta agora.".into());
    }
}

pub fn toggle_tunnel_async(s: &mut AppState) {
    if s.busy {
        return;
    }
    let currently_active = s.is_tunnel_active();
    let Some(handle) = s.app_handle.clone() else {
        return;
    };

    s.cancel_connect.store(false, Ordering::Release);
    s.busy = true;
    s.busy_disconnecting = currently_active;
    s.busy_stage = if currently_active {
        "Encerrando túnel…".into()
    } else {
        "Validando perfil WireGuard…".into()
    };
    s.status_is_error = false;
    s.show_notice = false;

    let data_dir = s.data_dir.clone();
    let settings = s.settings.clone();
    let installs = s.installs.clone();
    let cancel = Arc::clone(&s.cancel_connect);
    let cleanup_lock = Arc::clone(&s.startup_cleanup_lock);

    if currently_active {
        let h_stage = handle.clone();
        let spawned = std::thread::Builder::new()
            .name("tunnel-op".into())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut stopped_exes = Vec::new();
                    if settings.auto_restart_discord {
                        h_stage.update(|s: &mut AppState, _| {
                            s.busy_stage = "Fechando Discord…".into();
                        });
                        let live_installs = std::env::var_os("LOCALAPPDATA")
                            .map(PathBuf::from)
                            .map(|l| {
                                discover_installations(&l, settings.custom_phoenix_exe.as_deref())
                            })
                            .unwrap_or_else(|| installs.clone());
                        stopped_exes = stop_selected_processes_with_cooldown(
                            settings.target_mode,
                            &live_installs,
                            0,
                        );
                    }
                    h_stage.update(|s: &mut AppState, _| {
                        s.busy_stage = "Encerrando túnel…".into();
                    });
                    let res = stop_tunnel(&data_dir);
                    if !stopped_exes.is_empty() {
                        h_stage.update(|s: &mut AppState, _| {
                            s.busy_stage = "Reabrindo Discord…".into();
                        });
                        relaunch_executables(&stopped_exes);
                    }
                    let daemon_status = read_daemon_status(&data_dir);
                    (res, daemon_status)
                }));
                let (res, daemon_status) = match outcome {
                    Ok(pair) => pair,
                    Err(_) => (
                        Err("Erro interno inesperado ao desconectar o túnel.".into()),
                        read_daemon_status(&data_dir),
                    ),
                };
                handle.update(move |s: &mut AppState, _| {
                    s.busy = false;
                    s.busy_disconnecting = false;
                    s.busy_stage.clear();
                    s.daemon_status = daemon_status;
                    s.recompute_hero_location();
                    match res {
                        Ok(()) => {
                            s.status_is_error = false;
                            s.show_notice = false;
                        }
                        Err(e) => {
                            s.status_is_error = true;
                            s.show_notice = true;
                            s.status_message = e;
                        }
                    }
                    s.sync_tray();
                    s.poller_wake.notify();
                });
            });
        if let Err(err) = spawned {
            s.busy = false;
            s.busy_disconnecting = false;
            s.busy_stage.clear();
            s.status_is_error = true;
            s.show_notice = true;
            s.status_message = format!("Falha ao iniciar operação de túnel: {err}");
        }
    } else {
        let Some(profile_path) = settings.active_profile_path.clone() else {
            s.busy = false;
            s.busy_disconnecting = false;
            s.busy_stage.clear();
            s.status_is_error = true;
            s.show_notice = true;
            s.status_message = "Escolha um arquivo .conf primeiro.".into();
            return;
        };
        let spawned = std::thread::Builder::new()
            .name("tunnel-op".into())
            .spawn(move || {
                let h_stage = handle.clone();
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let wg: WireGuardConfig = load_profile_file(&profile_path)?;
                    let assets = resolve_singbox_assets()?;
                    let _startup_guard = cleanup_lock.lock().unwrap_or_else(|e| e.into_inner());
                    start_tunnel_elevated_with_progress(
                        &data_dir,
                        &wg,
                        settings.target_mode,
                        settings.routing_mode,
                        &installs,
                        &assets,
                        &cancel,
                        |stage| {
                            let msg = stage.to_owned();
                            h_stage.update(move |s: &mut AppState, _| {
                                s.busy_stage = msg;
                            });
                        },
                    )?;
                    drop(_startup_guard);
                    if settings.auto_restart_discord {
                        h_stage.update(|s: &mut AppState, _| {
                            s.busy_stage = "Reiniciando Discord…".into();
                        });
                        let live_installs = std::env::var_os("LOCALAPPDATA")
                            .map(PathBuf::from)
                            .map(|l| {
                                discover_installations(&l, settings.custom_phoenix_exe.as_deref())
                            })
                            .unwrap_or_else(|| installs.clone());
                        let stopped_exes = stop_selected_processes_with_cooldown(
                            settings.target_mode,
                            &live_installs,
                            80,
                        );
                        if !stopped_exes.is_empty() {
                            relaunch_executables(&stopped_exes);
                        }
                    }
                    Ok::<(), String>(())
                }));
                let result = match outcome {
                    Ok(r) => r,
                    Err(_) => Err("Erro interno inesperado ao iniciar o túnel.".into()),
                };
                let daemon_status = read_daemon_status(&data_dir);

                handle.update(move |s: &mut AppState, _| {
                    s.busy = false;
                    s.busy_disconnecting = false;
                    s.busy_stage.clear();
                    s.daemon_status = daemon_status;
                    s.recompute_hero_location();
                    match result {
                        Ok(()) => {
                            s.status_is_error = false;
                            s.show_notice = false;
                            if let Some(sum) = s.wg_summary.as_ref()
                                && (s.peer_rtt_endpoint != sum.endpoint_display
                                    || s.peer_rtt_ms.is_none())
                            {
                                refresh_peer_rtt_async(s);
                            }
                        }
                        Err(e) => {
                            s.status_is_error = true;
                            s.show_notice = true;
                            s.status_message = e;
                        }
                    }
                    s.sync_tray();
                    s.poller_wake.notify();
                });
            });
        if let Err(err) = spawned {
            s.busy = false;
            s.busy_disconnecting = false;
            s.busy_stage.clear();
            s.status_is_error = true;
            s.show_notice = true;
            s.status_message = format!("Falha ao iniciar operação de túnel: {err}");
        }
    }
}

fn validate_config_async(s: &mut AppState) {
    if s.busy || s.diag_busy {
        return;
    }
    let Some(profile_path) = s.settings.active_profile_path.clone() else {
        s.status_is_error = true;
        s.show_notice = true;
        s.status_message = "Importe um arquivo .conf antes de validar.".into();
        return;
    };
    let Some(handle) = s.app_handle.clone() else {
        return;
    };
    s.diag_busy = true;
    s.status_is_error = false;
    s.show_notice = true;
    s.status_message = "Validando perfil WireGuard…".into();

    let settings = s.settings.clone();
    let installs = s.installs.clone();

    let spawn_res = rune::task::spawn("validate-config", move || {
        let res = std::thread::scope(|scope| -> Result<String, String> {
            let rtt_handle = scope.spawn(|| probe_direct_tcp_rtt("1.1.1.1", 443));
            let wg = load_profile_file(&profile_path)?;
            let assets = resolve_singbox_assets()?;
            let _ = build_and_validate_config(
                &wg,
                settings.target_mode,
                settings.routing_mode,
                &installs,
                &assets,
            )?;
            let rtt = rtt_handle.join().ok().flatten();
            Ok(match rtt {
                Some(ms) => format!("Perfil válido (ping base: {ms} ms)."),
                None => "Perfil válido.".into(),
            })
        });

        handle.update(move |s: &mut AppState, _| {
            s.diag_busy = false;
            s.show_notice = true;
            match res {
                Ok(msg) => {
                    s.status_is_error = false;
                    s.status_message = msg;
                }
                Err(e) => {
                    s.status_is_error = true;
                    s.status_message = e;
                }
            }
        });
    });
    if spawn_res.is_err() {
        s.diag_busy = false;
        s.status_is_error = true;
        s.show_notice = true;
        s.status_message = "Não foi possível iniciar a validação agora.".into();
    }
}

fn diagnose_tunnel_async(s: &mut AppState) {
    if s.busy || s.diag_busy {
        return;
    }
    let Some(profile_path) = s.settings.active_profile_path.clone() else {
        s.status_is_error = true;
        s.show_notice = true;
        s.status_message = "Importe um arquivo .conf antes de testar a conexão.".into();
        return;
    };
    let Some(handle) = s.app_handle.clone() else {
        return;
    };
    s.diag_busy = true;
    s.status_is_error = false;
    s.show_notice = true;
    s.status_message = "Testando conexão e latência…".into();

    let data_dir = s.data_dir.clone();
    let spawn_res = rune::task::spawn("diagnose-tunnel", move || {
        let res = load_profile_file(&profile_path).map(|wg| {
            let diag = diagnose_tunnel(&wg, &data_dir);
            diag.format_summary()
        });

        handle.update(move |s: &mut AppState, _| {
            s.diag_busy = false;
            s.show_notice = true;
            match res {
                Ok((msg, is_err)) => {
                    s.status_is_error = is_err;
                    s.status_message = msg;
                }
                Err(e) => {
                    s.status_is_error = true;
                    s.status_message = e;
                }
            }
        });
    });
    if spawn_res.is_err() {
        s.diag_busy = false;
        s.status_is_error = true;
        s.show_notice = true;
        s.status_message = "Não foi possível iniciar o diagnóstico agora.".into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    #[test]
    fn ui_switches_target_and_routing_modes_and_opens_license_modal() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.5,
        };
        let mut rt = Runtime::new(AppState::for_scene("ready"), view, (500.0, 610.0), env);
        rt.frame(0.0);
        assert_eq!(rt.state.settings.target_mode, TargetMode::Both);
        assert_eq!(rt.state.settings.routing_mode, RoutingMode::Full);
        assert!(!rt.state.show_settings_modal);

        // Click Phoenix segment
        rt.try_click("target-Phoenix")
            .expect("Phoenix segment click");
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.settings.target_mode, TargetMode::Phoenix);

        // Click Normal segment
        rt.try_click("target-Normal").expect("Normal segment click");
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.settings.target_mode, TargetMode::Normal);

        // Switch voice routing mode to Direta BR
        rt.try_click("mode-Direta BR")
            .expect("Direta BR segment click");
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.settings.routing_mode, RoutingMode::SplitVoiceBr);

        // Open Configurações modal via gear icon in titlebar
        rt.try_click("btn-settings")
            .expect("settings gear button click");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_settings_modal);

        // Toggle auto_restart_discord switch
        rt.try_click("toggle-restart")
            .expect("restart switch click");
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.settings.auto_restart_discord);

        // Verify refresh button updates notice cleanly inside settings modal
        rt.try_click("btn-refresh").expect("refresh button click");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_notice);
        assert!(!rt.state.status_is_error);

        // Verify diagnose button triggers missing .conf notice cleanly
        rt.try_click("btn-diagnose").expect("diagnose button click");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_notice);
        assert!(rt.state.status_is_error);
        assert!(rt.state.status_message.contains(".conf"));

        // Open and close License modal stacked over settings modal
        rt.try_click("btn-license").expect("license button click");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_license_modal);

        rt.try_click("btn-close-license")
            .expect("close license button click");
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.show_license_modal);
        assert!(rt.state.show_settings_modal);

        rt.try_click("btn-close-settings")
            .expect("close settings button click");
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.show_settings_modal);
    }

    #[test]
    fn update_icon_only_renders_when_update_is_available() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.5,
        };
        let mut ready = Runtime::new(AppState::for_scene("ready"), view, (500.0, 610.0), env);
        ready.frame(0.0);
        assert!(ready.try_click("btn-update").is_err());

        let mut updatable = Runtime::new(
            AppState::for_scene("update-available"),
            view,
            (500.0, 610.0),
            env,
        );
        updatable.frame(0.0);
        assert!(updatable.try_click("btn-update").is_ok());
    }

    #[test]
    fn proton_modal_opens_switches_to_fallback_and_closes() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.5,
        };
        let mut rt = Runtime::new(AppState::for_scene("idle"), view, (520.0, 680.0), env);
        rt.frame(0.0);
        assert!(!rt.state.show_proton_modal);

        rt.try_click("btn-open-proton")
            .expect("open proton modal from hero");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_proton_modal);
        assert!(!rt.state.proton_fallback_mode);

        rt.try_click("btn-proton-signup")
            .expect("signup button click in headless");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_proton_modal);
        assert!(!rt.state.proton_fallback_mode);

        rt.try_click("btn-switch-fallback")
            .expect("switch to option 1 fallback");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.proton_fallback_mode);

        rt.try_click("btn-back-login")
            .expect("switch back to option 2 login");
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.proton_fallback_mode);

        rt.try_click("btn-close-proton")
            .expect("close proton modal");
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.show_proton_modal);
    }

    #[test]
    fn proton_captcha_view_can_switch_to_fallback_and_close() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.5,
        };
        let mut rt = Runtime::new(
            AppState::for_scene("proton-captcha"),
            view,
            (520.0, 680.0),
            env,
        );
        rt.frame(0.0);
        assert!(rt.state.show_proton_modal);
        assert!(rt.state.proton_hv.is_some());
        assert!(!rt.state.proton_fallback_mode);

        rt.try_click("btn-switch-fallback")
            .expect("switch from captcha to fallback");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.proton_hv.is_none());
        assert!(rt.state.proton_fallback_mode);

        rt.try_click("btn-close-proton")
            .expect("close proton modal");
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.show_proton_modal);
    }

    #[test]
    fn all_headless_scenes_render_without_panicking() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.0,
        };
        for scene in [
            "idle",
            "ready",
            "update-available",
            "active-phoenix",
            "active-split",
            "settings",
            "advanced",
            "proton-login",
            "proton-saved",
            "proton-fallback",
            "proton-captcha",
            "connecting",
            "error",
        ] {
            let mut rt = Runtime::new(AppState::for_scene(scene), view, (500.0, 610.0), env);
            rt.frame(0.0);
            rt.frame(1.0 / 60.0);
        }
    }

    #[test]
    fn proton_saved_scene_switches_account_and_remember_toggle_flips() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.5,
        };
        let mut rt = Runtime::new(
            AppState::for_scene("proton-saved"),
            view,
            (500.0, 610.0),
            env,
        );
        rt.frame(0.0);
        assert!(rt.state.show_proton_modal);
        assert!(rt.state.saved_proton_account.is_some());
        assert!(!rt.state.proton_force_login_form);

        rt.try_click("btn-proton-switch-account")
            .expect("switch account click");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.proton_force_login_form);
        assert!(rt.state.proton_remember_session);

        rt.try_click("toggle-proton-remember")
            .expect("remember session toggle click");
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.proton_remember_session);

        rt.try_click("btn-close-proton")
            .expect("close proton modal");
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.show_proton_modal);
    }

    #[test]
    fn connecting_scene_cancel_button_sets_cancel_flag() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.5,
        };
        let mut state = AppState::for_scene("connecting");
        // Even if the daemon reports active mid-connect while restarting Discord, keep cancel visible.
        state.daemon_status = Some(DaemonStatus {
            active: true,
            pid: 9999,
            mode: "split".into(),
            active_stream_routes: 0,
            extra_media_routes: 0,
            endpoint: "185.159.157.2:51820".into(),
            error: None,
            updated_unix_ms: 0,
        });
        let mut rt = Runtime::new(state, view, (500.0, 610.0), env);
        rt.frame(0.0);
        assert!(rt.state.busy);
        assert!(!rt.state.busy_disconnecting);
        assert!(!rt.state.cancel_connect.load(Ordering::Acquire));

        rt.try_click("btn-cancel-connect")
            .expect("cancel button click");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.cancel_connect.load(Ordering::Acquire));
    }

    #[test]
    fn gear_outer_path_parses_within_canvas_bounds() {
        let path = gear_outer_path();
        assert!(!path.is_empty());
        let [min_x, min_y, width, height] = path.bounds().expect("gear bounds");
        assert!(min_x >= 0.0 && min_y >= 0.0);
        assert!(min_x + width <= 16.0 && min_y + height <= 16.0);
    }

    #[test]
    fn active_split_scene_shows_location_label() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.5,
        };
        let state = AppState::for_scene("active-split");
        let label = state
            .wg_summary
            .as_ref()
            .expect("demo summary")
            .hero_connection_label(state.peer_rtt_ms);
        assert!(label.contains("Miami, EUA"));
        assert!(label.contains("US-FREE#42"));
        assert!(label.contains("104 ms"));
        let mut rt = Runtime::new(state, view, (500.0, 610.0), env);
        rt.frame(0.0);
        rt.frame(1.0 / 60.0);
    }
}
