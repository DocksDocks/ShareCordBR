use crate::captcha_webview::{CaptchaWindowHandle, CaptchaWindowOutcome};
use crate::embedded_runtime::ExtractedStamp;
use golive_core::discord::{
    DiscordInstallation, TargetMode, discover_and_stop_selected, discover_installations,
    relaunch_executables, restore_legacy_asar_patch, stop_selected_processes_with_cooldown,
};
use golive_core::proton::{
    PROTON_DOWNLOADS_URL, PROTON_SIGNUP_URL, ProtonAuthError, ProtonGeneratedProfile,
    ProtonHumanVerification, ProtonHvStage, ProtonPendingSession, cleanup_captcha_profile,
    load_saved_proton_session_summary, login_and_generate_profile_with_options,
    logout_pending_session, logout_saved_proton_session, open_captcha_popup,
    prewarm_proton_session_async, proton_session_path, refresh_saved_proton_profile,
};
use golive_core::routes::RoutingMode;
use golive_core::settings::{
    AppSettings, data_dir, load_settings, resolve_singbox_assets_in, save_settings,
};
use golive_core::singbox::verify_singbox_binary;
use golive_core::tunnel::{
    DaemonStatus, DaemonStatusRead, build_and_validate_config, diagnose_tunnel,
    export_diagnostic_report, probe_direct_tcp_rtt, probe_endpoint_rtt_ms, read_daemon_status,
    start_tunnel_elevated_with_hooks, stop_tunnel, try_read_daemon_status,
};
use golive_core::update::{
    AppUpdateInfo, UpdateApplyError, check_for_app_update, check_latest_update_force,
    download_update_to_staging, spawn_relaunch_after_update, swap_executable_files,
};
use golive_core::wireguard::{
    WireGuardConfig, WireGuardSummary, discover_confs_in_limited, import_profile_file_parsed,
    load_profile_file,
};
use rune::el::text_fmt;
use rune::tok::{Family, TextStyle, motion, radius, space};
use rune::{
    AppHandle, ChromeInsets, Color, Cx, El, FileDialogOptions, LineCap, LoginItemOptions,
    LoginItemStatus, Path, ScrollSpec, SecretInput, Shape, TextEdit, Tray, TrayIcon, TrayItem, Tx,
    canvas, col, edit_access_opt, el, hex, memo, oklch, row, secret_edit_access_opt, secret_input,
    spacer, text, text_input, text_static,
};
use std::borrow::Cow;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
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

fn spawn_guarded(name: &'static str, f: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
    rune::task::spawn(name, move || {
        let _ = catch_unwind(AssertUnwindSafe(f));
    })
}

fn file_meta_stamp(path: &StdPath) -> Option<(u64, SystemTime)> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()?))
}

#[inline]
fn color_key(c: Color) -> [u32; 4] {
    [c.r.to_bits(), c.g.to_bits(), c.b.to_bits(), c.a.to_bits()]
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
const T_MONO: TextStyle = TextStyle::new(11.5, 480.0).family(Family::Mono);

pub struct ProtonModalState {
    pub fallback_mode: bool,
    pub force_login_form: bool,
    pub remember_session: bool,
    pub email: TextEdit,
    pub password: SecretInput,
    pub two_fa: TextEdit,
    pub needs_2fa: bool,
    pub hv: Option<ProtonHumanVerification>,
    pub pending_session: Option<ProtonPendingSession>,
    pub captcha_open: bool,
    pub busy: bool,
    pub error: Option<String>,
}

impl ProtonModalState {
    fn new(fallback_mode: bool) -> Self {
        Self {
            fallback_mode,
            force_login_form: false,
            remember_session: true,
            email: TextEdit::new(""),
            password: SecretInput::empty().single_line(),
            two_fa: TextEdit::new(""),
            needs_2fa: false,
            hv: None,
            pending_session: None,
            captcha_open: false,
            busy: false,
            error: None,
        }
    }
}

pub fn login_item_options() -> LoginItemOptions {
    LoginItemOptions::new()
        .app_id("ShareCordBR")
        .arg("--autostart")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdatePhase {
    Idle,
    Checking,
    Downloading { downloaded: u64, total: Option<u64> },
    Verifying,
    Applying,
    Failed { message: String, not_writable: bool },
}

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
    pub login_item_status: Option<LoginItemStatus>,
    pub login_item_busy: bool,
    pub available_update: Option<AppUpdateInfo>,
    pub update_check_busy: bool,
    pub show_update_modal: bool,
    pub update_phase: UpdatePhase,
    pub cancel_update: Arc<AtomicBool>,
    pub update_gen: u64,
    pub drag_hover: bool,
    pub show_license_modal: bool,
    pub proton_modal: Option<Box<ProtonModalState>>,
    pub has_saved_proton_session: bool,
    pub saved_proton_account: Option<String>,
    pub proton_summary_loading: bool,
    pub proton_req_gen: u64,
    pub refresh_gen: u64,
    pub settings_card_rev: u64,
    pub captcha_handle: CaptchaWindowHandle,
    pub watch_downloads_since: Arc<AtomicU64>,
    pub poller_wake: Arc<PollerWake>,
    pub connect_started: Arc<AtomicBool>,
    pub startup_scrub_lock: Arc<Mutex<()>>,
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
            state.has_saved_proton_session = proton_session_path(&state.data_dir).is_file();
            if cfg!(feature = "embed-runtime")
                && let Some(stamp) = crate::embedded_runtime::quick_stamp_check(&state.data_dir)
            {
                state.singbox_ready = true;
                state.singbox_stamp = Some((stamp.exe_path, stamp.size, stamp.mtime));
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
        extracted_stamp: Option<ExtractedStamp>,
        wg_summary: Option<WireGuardSummary>,
    ) -> Self {
        let ready = extracted_stamp.is_some();
        let mut state = Self::from_parts(false, dir, settings, initial_status, ready);
        state.wg_summary = wg_summary;
        if let Some(stamp) = extracted_stamp {
            state.singbox_stamp = Some((stamp.exe_path, stamp.size, stamp.mtime));
            state.singbox_detail = "sing-box 1.14.10 pronto".into();
        } else {
            state.singbox_detail = "Preparando sing-box…".into();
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
            login_item_status: if headless {
                Some(LoginItemStatus::Disabled)
            } else {
                None
            },
            login_item_busy: false,
            available_update: None,
            update_check_busy: false,
            show_update_modal: false,
            update_phase: UpdatePhase::Idle,
            cancel_update: Arc::new(AtomicBool::new(false)),
            update_gen: 0,
            drag_hover: false,
            show_license_modal: false,
            proton_modal: None,
            has_saved_proton_session: false,
            saved_proton_account: None,
            proton_summary_loading: false,
            proton_req_gen: 0,
            refresh_gen: 0,
            settings_card_rev: 0,
            captcha_handle: CaptchaWindowHandle::default(),
            watch_downloads_since: Arc::new(AtomicU64::new(0)),
            poller_wake: Arc::new(PollerWake::default()),
            connect_started: Arc::new(AtomicBool::new(false)),
            startup_scrub_lock: Arc::new(Mutex::new(())),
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
                    version: "1.3.0".into(),
                    release_url: "https://github.com/DocksDocks/ShareCordBR/releases/tag/v1.3.0"
                        .into(),
                    download_url: Some(
                        "https://github.com/DocksDocks/ShareCordBR/releases/download/v1.3.0/ShareCordBR.exe"
                            .into(),
                    ),
                    sha256: Some(
                        "841638d83273084dc413ff98b052d1ad8ec7bb89f171f412c75f111b897e5e22".into(),
                    ),
                    asset_size: Some(41_099_776),
                });
            }
            "update-modal" => {
                s.apply_demo_ready_scene(false, RoutingMode::Full);
                s.available_update = Some(AppUpdateInfo {
                    version: "1.3.0".into(),
                    release_url: "https://github.com/DocksDocks/ShareCordBR/releases/tag/v1.3.0"
                        .into(),
                    download_url: Some(
                        "https://github.com/DocksDocks/ShareCordBR/releases/download/v1.3.0/ShareCordBR.exe"
                            .into(),
                    ),
                    sha256: Some(
                        "841638d83273084dc413ff98b052d1ad8ec7bb89f171f412c75f111b897e5e22".into(),
                    ),
                    asset_size: Some(41_099_776),
                });
                s.show_update_modal = true;
            }
            "update-downloading" => {
                s.apply_demo_ready_scene(false, RoutingMode::Full);
                s.available_update = Some(AppUpdateInfo {
                    version: "1.3.0".into(),
                    release_url: "https://github.com/DocksDocks/ShareCordBR/releases/tag/v1.3.0"
                        .into(),
                    download_url: Some(
                        "https://github.com/DocksDocks/ShareCordBR/releases/download/v1.3.0/ShareCordBR.exe"
                            .into(),
                    ),
                    sha256: Some(
                        "841638d83273084dc413ff98b052d1ad8ec7bb89f171f412c75f111b897e5e22".into(),
                    ),
                    asset_size: Some(41_099_776),
                });
                s.show_update_modal = true;
                s.update_phase = UpdatePhase::Downloading {
                    downloaded: 19_200_000,
                    total: Some(41_099_776),
                };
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
                s.proton_modal = Some(Box::new(ProtonModalState::new(false)));
            }
            "proton-saved" => {
                s.apply_demo_ready_scene(false, RoutingMode::SplitVoiceBr);
                s.proton_modal = Some(Box::new(ProtonModalState::new(false)));
                s.has_saved_proton_session = true;
                s.saved_proton_account = Some("usuario@proton.me".into());
            }
            "proton-fallback" => {
                s.populate_demo_installs();
                let mut pm = ProtonModalState::new(true);
                pm.error = Some(
                    "O Proton pediu verificação humana (CAPTCHA). Baixe o .conf grátis pelo navegador — importamos automaticamente."
                        .into(),
                );
                s.proton_modal = Some(Box::new(pm));
                s.watch_downloads_since.store(1, Ordering::Release);
            }
            "proton-captcha" => {
                s.populate_demo_installs();
                let mut pm = ProtonModalState::new(false);
                pm.hv = Some(ProtonHumanVerification {
                    url: "https://verify.proton.me/?methods=captcha&token=demo".into(),
                    token: "demo".into(),
                    token_type: "captcha".into(),
                    stage: ProtonHvStage::PreAuth,
                });
                s.proton_modal = Some(Box::new(pm));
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
                run_id: String::new(),
                mode: mode.cli_value().into(),
                active_stream_routes: if mode == RoutingMode::SplitVoiceBr {
                    1
                } else {
                    0
                },
                active_camera_routes: 0,
                extra_media_routes: 0,
                endpoint: "185.159.157.2:51820".into(),
                error: None,
                updated_unix_ms: 0,
                wg_e2e_ok: Some(true),
                wg_e2e_rtt_ms: Some(104),
            });
        }
    }

    pub fn is_tunnel_active(&self) -> bool {
        self.daemon_status.as_ref().is_some_and(|d| d.active)
    }

    pub fn is_applying_update(&self) -> bool {
        matches!(self.update_phase, UpdatePhase::Applying)
    }

    pub fn is_watching_downloads(&self) -> bool {
        self.watch_downloads_since.load(Ordering::Acquire) > 0
    }

    pub fn is_proton_fallback_open(&self) -> bool {
        self.proton_modal.as_ref().is_some_and(|m| m.fallback_mode)
    }

    pub fn trim_idle_memory(&mut self) {
        if !self.show_notice && !self.status_message.is_empty() {
            self.status_message.clear();
            self.status_message.shrink_to_fit();
        }
        if !self.busy && !self.busy_stage.is_empty() {
            self.busy_stage.clear();
            self.busy_stage.shrink_to_fit();
        }
        if self.download_confs.is_empty() && self.download_confs.capacity() > 0 {
            self.download_confs.shrink_to_fit();
        }
        if self.cached_download_chips.is_empty() && self.cached_download_chips.capacity() > 0 {
            self.cached_download_chips.shrink_to_fit();
        }
    }

    pub fn bump_settings_card_rev(&mut self) {
        self.settings_card_rev = self.settings_card_rev.wrapping_add(1);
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
        self.bump_settings_card_rev();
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

    pub fn clear_proton_hv_state(&mut self, keep_pending: bool) {
        self.captcha_handle.request_close();
        let pending = if let Some(pm) = self.proton_modal.as_mut() {
            pm.hv = None;
            pm.captcha_open = false;
            if keep_pending {
                None
            } else {
                pm.pending_session.take()
            }
        } else {
            None
        };
        if !self.headless {
            let dir = self.data_dir.clone();
            if pending.is_some() || (!keep_pending && dir.join("captcha-webview").exists()) {
                let _ = spawn_guarded("proton-cleanup", move || {
                    if let Some(ps) = pending {
                        logout_pending_session(ps);
                    }
                    if !keep_pending {
                        cleanup_captcha_profile(&dir);
                    }
                });
            }
        }
    }

    pub fn open_proton_modal(&mut self, fallback: bool) {
        self.clear_proton_hv_state(false);
        self.proton_req_gen = self.proton_req_gen.wrapping_add(1);
        self.proton_modal = Some(Box::new(ProtonModalState::new(fallback)));
        if !self.headless {
            prewarm_proton_session_async();
            if self.has_saved_proton_session
                && self.saved_proton_account.is_none()
                && !self.proton_summary_loading
                && let Some(handle) = self.app_handle.clone()
            {
                self.proton_summary_loading = true;
                let dir = self.data_dir.clone();
                let res = spawn_guarded("proton-summary-load", move || {
                    let loaded =
                        load_saved_proton_session_summary(&dir).map(|sum| sum.account_label);
                    handle.update_if(move |s: &mut AppState, _| {
                        s.proton_summary_loading = false;
                        let exists = loaded.is_some();
                        let changed = s.saved_proton_account != loaded
                            || s.has_saved_proton_session != exists;
                        s.has_saved_proton_session = exists;
                        s.saved_proton_account = loaded;
                        changed && s.proton_modal.is_some()
                    });
                });
                if res.is_err() {
                    self.proton_summary_loading = false;
                }
            }
        }
    }

    pub fn close_proton_modal(&mut self) {
        self.proton_req_gen = self.proton_req_gen.wrapping_add(1);
        self.clear_proton_hv_state(false);
        self.proton_modal = None;
        self.watch_downloads_since.store(0, Ordering::Release);
        self.poller_wake.notify();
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
        let guard = self.tray.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tray) = guard.as_ref() {
            let _ = tray.set_icon(build_tray_icon(active));
            tray.set_menu(build_tray_menu(active));
            self.last_tray_active = Some(active);
        }
    }
}

pub fn refresh_local_state_async(s: &mut AppState, notice_msg: Option<&'static str>) {
    if s.headless {
        s.recompute_cached_labels();
        if let Some(msg) = notice_msg {
            s.status_is_error = false;
            s.show_notice = true;
            s.status_message = msg.into();
        }
        return;
    }
    let Some(handle) = s.app_handle.clone() else {
        return;
    };
    s.refresh_gen = s.refresh_gen.wrapping_add(1);
    let rgen = s.refresh_gen;
    let dir = s.data_dir.clone();
    let custom_phoenix = s.settings.custom_phoenix_exe.clone();
    let active_profile = s.settings.active_profile_path.clone();
    let prev_stamp = s.singbox_stamp.clone();

    let spawned = spawn_guarded("refresh-local", move || {
        let installs = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|local| discover_installations(&local, custom_phoenix.as_deref()))
            .unwrap_or_default();
        let download_confs = if active_profile.is_some() {
            Vec::new()
        } else if let Some(dl) =
            std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("Downloads"))
        {
            discover_confs_in_limited(&dl, 2)
        } else {
            Vec::new()
        };
        let daemon_status_read = try_read_daemon_status(&dir);
        let has_saved = proton_session_path(&dir).is_file();
        let wg_summary = active_profile.as_ref().and_then(|path| {
            load_profile_file(path).ok().map(|cfg| {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("perfil.conf")
                    .to_owned();
                cfg.summary(name)
            })
        });
        let sb_res =
            resolve_singbox_assets_in(&dir, cfg!(feature = "embed-runtime")).and_then(|assets| {
                let meta = file_meta_stamp(&assets.exe_path);
                if let Some((len, mtime)) = meta
                    && prev_stamp
                        .as_ref()
                        .is_some_and(|(p, l, m)| p == &assets.exe_path && *l == len && *m == mtime)
                {
                    return Ok(Some((assets.exe_path, len, mtime)));
                }
                if cfg!(feature = "embed-runtime")
                    && let Some(st) = crate::embedded_runtime::quick_stamp_check(&dir)
                    && st.exe_path == assets.exe_path
                {
                    return Ok(Some((st.exe_path, st.size, st.mtime)));
                }
                verify_singbox_binary(&assets.exe_path, &assets.manifest_path)?;
                Ok(meta.map(|(len, mtime)| (assets.exe_path, len, mtime)))
            });

        handle.update_if(move |s: &mut AppState, _| {
            if s.refresh_gen != rgen {
                return false;
            }
            s.installs = installs;
            s.download_confs = download_confs;
            if !s.busy {
                match daemon_status_read {
                    DaemonStatusRead::Ok(st) => s.daemon_status = Some(st),
                    DaemonStatusRead::Missing => s.daemon_status = None,
                    DaemonStatusRead::TransientError => {}
                }
            }
            s.has_saved_proton_session = has_saved;
            if !has_saved {
                s.saved_proton_account = None;
            }
            s.wg_summary = wg_summary;
            match sb_res {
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
            s.recompute_cached_labels();
            if let Some(msg) = notice_msg
                && s.singbox_ready
            {
                s.status_is_error = false;
                s.show_notice = true;
                s.status_message = msg.into();
            }
            s.sync_tray();
            true
        });
    });
    if spawned.is_err() {
        s.status_is_error = true;
        s.show_notice = true;
        s.status_message = "Não foi possível atualizar os dados locais.".into();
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
                let dx = (px - center).abs() - 7.0;
                let dy = (py - center).abs() - 7.0;
                let outside = dx.max(0.0).hypot(dy.max(0.0));
                let inside = dx.max(dy).min(0.0);
                let sdf_box = outside + inside - 6.0;
                let bg_cov = (0.75 - sdf_box).clamp(0.0, 1.0);
                if bg_cov <= 0.0 {
                    continue;
                }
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
    static PALETTES: OnceLock<[Palette; 2]> = OnceLock::new();
    let arr = PALETTES.get_or_init(|| {
        let indigo = hex("#5B68F5").unwrap_or_else(|| oklch(0.58, 0.20, 270.0));
        let indigo_hi = hex("#717DF8").unwrap_or_else(|| oklch(0.64, 0.19, 270.0));
        let emerald = hex("#22C55E").unwrap_or_else(|| oklch(0.72, 0.18, 145.0));
        let crimson = hex("#E5484D").unwrap_or_else(|| oklch(0.58, 0.21, 25.0));
        let crimson_hi = hex("#F05A5F").unwrap_or_else(|| oklch(0.63, 0.20, 25.0));
        let amber = hex("#F5A524").unwrap_or_else(|| oklch(0.76, 0.16, 75.0));

        let light = Palette {
            bg: oklch(0.965, 0.004, 265.0),
            surface: Color::WHITE,
            well: oklch(0.935, 0.005, 265.0),
            control_bg: oklch(0.915, 0.005, 265.0),
            indicator: Color::WHITE,
            border: Color::BLACK.alpha(0.08),
            border_strong: Color::BLACK.alpha(0.14),
            hover: Color::BLACK.alpha(0.04),
            press: Color::BLACK.alpha(0.08),
            text: oklch(0.18, 0.008, 265.0),
            text_secondary: oklch(0.45, 0.008, 265.0),
            text_muted: oklch(0.58, 0.008, 265.0),
            shadow: Color::BLACK.alpha(0.12),
            knob: Color::WHITE,
            indigo,
            indigo_hi,
            emerald,
            crimson,
            crimson_hi,
            amber,
            hair: 1.0,
        };
        let dark_p = Palette {
            bg: oklch(0.145, 0.008, 265.0),
            surface: oklch(0.195, 0.009, 265.0),
            well: oklch(0.162, 0.007, 265.0),
            control_bg: oklch(0.245, 0.008, 265.0),
            indicator: oklch(0.325, 0.010, 265.0),
            border: Color::WHITE.alpha(0.08),
            border_strong: Color::WHITE.alpha(0.14),
            hover: Color::WHITE.alpha(0.05),
            press: Color::WHITE.alpha(0.09),
            text: oklch(0.96, 0.004, 265.0),
            text_secondary: oklch(0.69, 0.008, 265.0),
            text_muted: oklch(0.54, 0.008, 265.0),
            shadow: Color::BLACK.alpha(0.45),
            knob: oklch(0.985, 0.0, 0.0),
            indigo,
            indigo_hi,
            emerald,
            crimson,
            crimson_hi,
            amber,
            hair: 1.0,
        };
        [light, dark_p]
    });
    let mut p = arr[usize::from(dark)];
    p.hair = 1.0 / scale.max(1.0);
    p
}

pub fn view(s: &AppState, cx: &mut Cx<AppState>) -> El {
    let dark = cx.system_dark();
    let scale = cx.env().scale;
    let p = palette(dark, scale);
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

    body = body.child(render_settings_card(s, p, dark, scale));

    let bottom_note = memo("bottom-caption", (dark, scale.to_bits()), || {
        row()
            .key("bottom-caption")
            .w_full()
            .px(20.0)
            .py(10.0)
            .justify_center()
            .child(
                text_static("Outros jogos e apps seguem fora da VPN")
                    .font(T_CAPTION)
                    .color(p.text_muted),
            )
    });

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
        .child(render_titlebar(s, p, dark, scale, insets))
        .child(body)
        .child(bottom_note);

    if s.drag_hover {
        root = root.child(render_drop_overlay(p));
    }
    if s.show_settings_modal {
        root = root.child(render_settings_modal(s, p));
    }
    if s.show_update_modal && s.available_update.is_some() {
        root = root.child(render_update_modal(s, p));
    }
    if let Some(pm) = s.proton_modal.as_deref() {
        root = root.child(render_proton_modal(s, pm, p));
    }
    if s.show_license_modal {
        root = root.child(render_license_modal(p));
    }

    root
}

fn hairline(key: &'static str, p: Palette) -> El {
    el().key(key)
        .w_full()
        .h(p.hair)
        .fill(p.border)
        .a11y_hidden()
}

fn dot(color: Color) -> El {
    el().size(7.0, 7.0).radius(3.5).fill(color).a11y_hidden()
}

fn brand_mark(p: Palette) -> El {
    memo(
        "brand-mark",
        (color_key(p.indigo), p.hair.to_bits()),
        || {
            let shape = Shape::new()
                .line([2.5, 9.5], [7.0, 4.0], 1.7, LineCap::Round, Color::WHITE)
                .line([7.0, 4.0], [11.5, 9.5], 1.7, LineCap::Round, Color::WHITE)
                .line([7.0, 4.0], [7.0, 11.5], 1.7, LineCap::Round, Color::WHITE);

            el().key("brand-mark")
                .size(22.0, 22.0)
                .radius(6.5)
                .gradient(p.indigo_hi, p.indigo)
                .border(p.hair, Color::WHITE.alpha(0.22))
                .center()
                .a11y_hidden()
                .child(canvas(shape).size(14.0, 14.0))
        },
    )
}

fn hero_power_icon(key: &'static str, color: Color) -> El {
    memo(key, color_key(color), || {
        static RING_PTS: OnceLock<Vec<[f32; 2]>> = OnceLock::new();
        let ring = RING_PTS.get_or_init(|| {
            let mut pts = Vec::with_capacity(27);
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
    })
}

fn hero_check_icon(color: Color) -> El {
    memo("hero-check-icon", color_key(color), || {
        let shape = Shape::new()
            .line([5.8, 10.2], [8.8, 13.2], 2.3, LineCap::Round, color)
            .line([8.8, 13.2], [14.5, 7.0], 2.3, LineCap::Round, color);
        el().size(20.0, 20.0)
            .radius(10.0)
            .border(1.8, color.alpha(0.45))
            .center()
            .a11y_hidden()
            .child(canvas(shape).size(20.0, 20.0))
    })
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
    memo("gear-icon", color_key(color), || {
        static GEAR_INNER_PTS: OnceLock<Vec<[f32; 2]>> = OnceLock::new();
        let inner = GEAR_INNER_PTS.get_or_init(|| circle_pts(8.0, 8.0, 2.0, 12));
        let shape = Shape::new()
            .stroke_path(gear_outer_path(), 1.35, LineCap::Round, color)
            .stroke_with(inner.clone(), true, 1.35, LineCap::Round, color);
        canvas(shape).size(16.0, 16.0).a11y_hidden()
    })
}

fn update_icon(color: Color) -> El {
    memo("update-icon", color_key(color), || {
        static UPDATE_CHEVRON: &[[f32; 2]] = &[[4.2, 6.4], [7.0, 9.2], [9.8, 6.4]];
        static UPDATE_TRAY: &[[f32; 2]] = &[[2.5, 10.0], [2.5, 11.7], [11.5, 11.7], [11.5, 10.0]];
        let shape = Shape::new()
            .line([7.0, 2.2], [7.0, 9.0], 1.6, LineCap::Round, color)
            .stroke(UPDATE_CHEVRON.to_vec(), 1.6, color)
            .stroke(UPDATE_TRAY.to_vec(), 1.5, color);
        canvas(shape).size(14.0, 14.0).a11y_hidden()
    })
}

fn close_icon(key: &'static str, color: Color) -> El {
    memo(key, color_key(color), || {
        let shape = Shape::new()
            .line([2.0, 2.0], [8.0, 8.0], 1.6, LineCap::Round, color)
            .line([8.0, 2.0], [2.0, 8.0], 1.6, LineCap::Round, color);
        canvas(shape).size(10.0, 10.0).a11y_hidden()
    })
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
    label: &'static str,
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
        text_static(label)
            .font(T_LABEL)
            .color(if enabled { fg } else { fg.alpha(0.55) })
            .a11y_hidden(),
    )
}

fn app_display_version() -> &'static str {
    let v = env!("CARGO_PKG_VERSION");
    v.strip_suffix(".0").unwrap_or(v)
}

fn render_titlebar(s: &AppState, p: Palette, dark: bool, scale: f32, insets: ChromeInsets) -> El {
    let update_ver = s.available_update.as_ref().map(|u| u.version.as_str());
    memo(
        "titlebar",
        (
            dark,
            scale.to_bits(),
            s.show_settings_modal,
            s.show_update_modal,
            update_ver,
            insets.leading.to_bits(),
            insets.trailing.to_bits(),
        ),
        || {
            let mut left = row()
                .key("titlebar-left")
                .gap(8.0)
                .center_y()
                .child(brand_mark(p))
                .child(text_static("ShareCordBR").font(T_BRAND).color(p.text))
                .child(
                    text_static(app_display_version())
                        .font(T_CAPTION)
                        .color(p.text_muted),
                );

            if let Some(ver) = update_ver {
                let update_label = format!("Atualização disponível: v{ver}");
                left = left.child(
                    row()
                        .key("btn-update")
                        .role("button")
                        .label(update_label)
                        .size(26.0, 26.0)
                        .center()
                        .radius(7.0)
                        .fill(if s.show_update_modal {
                            p.emerald.alpha(0.28)
                        } else {
                            p.emerald.alpha(0.16)
                        })
                        .border(p.hair, p.emerald.alpha(0.45))
                        .focusable(true)
                        .hover(p.emerald.alpha(0.28))
                        .press(p.emerald.alpha(0.36))
                        .on_press(|s: &mut AppState| {
                            if s.available_update.is_some() {
                                s.show_settings_modal = false;
                                if matches!(s.update_phase, UpdatePhase::Failed { .. }) {
                                    s.update_phase = UpdatePhase::Idle;
                                }
                                s.show_update_modal = true;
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
                .fill(if s.show_settings_modal {
                    p.hover
                } else {
                    Color::TRANSPARENT
                })
                .focusable(true)
                .hover(p.hover)
                .press(p.press)
                .on_press(|s: &mut AppState| {
                    if !matches!(s.update_phase, UpdatePhase::Applying) {
                        s.show_update_modal = false;
                    }
                    s.show_settings_modal = !s.show_settings_modal;
                })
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
                .child(el().key("titlebar-spacer").grow(1.0))
                .child(settings_btn)
        },
    )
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
        let active_mode = s
            .daemon_status
            .as_ref()
            .and_then(|d| RoutingMode::from_cli(&d.mode))
            .unwrap_or(s.settings.routing_mode);
        let sub = match active_mode {
            RoutingMode::Full => Cow::Borrowed("Go Live, câmera e voz do Discord pela VPN"),
            RoutingMode::SplitVoiceBr => {
                let (streams, cameras) = s
                    .daemon_status
                    .as_ref()
                    .map_or((0, 0), |d| (d.active_stream_routes, d.active_camera_routes));
                match (streams, cameras) {
                    (0, 0) => Cow::Borrowed("Go Live e câmera na VPN • Voz direta no Brasil"),
                    (0, _) => Cow::Borrowed("Câmera ativa pela VPN"),
                    (1, 0) => Cow::Borrowed("Go Live pela VPN (1 stream ativa) • Voz no Brasil"),
                    (n, 0) => Cow::Owned(format!(
                        "Go Live pela VPN ({n} streams ativas) • Voz no Brasil"
                    )),
                    (1, _) => Cow::Borrowed("Go Live (1 stream) e câmera pela VPN"),
                    (n, _) => Cow::Owned(format!("Go Live ({n} streams) e câmera pela VPN")),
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

    let subtitle_el = match subtitle {
        Cow::Borrowed(lit) => text(lit),
        Cow::Owned(owned) => text(owned),
    }
    .font(T_SUBTITLE)
    .color(p.text_secondary)
    .wrap();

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
            hero_power_icon("hero-power-icon", accent)
        });

    let glow = el()
        .key("hero-glow")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .radius(16.0)
        .radial_gradient(
            [0.5, 0.0],
            260.0,
            [(0.0, accent.alpha(0.14)), (1.0, Color::TRANSPARENT)],
        )
        .a11y_hidden();

    let mut card = col()
        .key("hero-card")
        .w_full()
        .padding(18.0)
        .gap(10.0)
        .items_center()
        .radius(16.0)
        .continuous_corners()
        .fill(p.surface)
        .border(p.hair, p.border)
        .shadow(4.0, 16.0, p.shadow)
        .child(glow)
        .child(emblem)
        .child(
            col()
                .key("hero-copy")
                .w_full()
                .gap(4.0)
                .items_center()
                .child(text_static(title).font(T_HERO).color(p.text))
                .child(subtitle_el),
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
            .radius(8.0);
        if !s.busy {
            import_alt = import_alt
                .focusable(true)
                .hover(p.hover)
                .press(p.press)
                .on_press(|_: &mut AppState, tx: &mut Tx| open_conf_picker(tx));
        }
        import_alt = import_alt.child(
            text_static("Já tenho um arquivo .conf")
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
    label: &'static str,
    bg: Color,
    bg_top: Color,
    enabled: bool,
    p: Palette,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    let use_gradient = enabled && bg_top != bg;
    let mut btn = row()
        .key(key)
        .role("button")
        .label(label)
        .w_full()
        .h(42.0)
        .center()
        .radius(10.0)
        .border(p.hair, Color::WHITE.alpha(0.16));

    if use_gradient {
        btn = btn.gradient(bg_top, bg).shadow(3.0, 12.0, bg.alpha(0.32));
    } else {
        btn = btn.fill(if enabled { bg } else { bg.alpha(0.45) });
    }

    if enabled {
        btn = btn
            .focusable(true)
            .hover(p.hover)
            .press(p.press)
            .on_press(on_press);
    }

    btn.child(
        text_static(label)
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
        .focusable(true)
        .hover(p.hover)
        .press(p.press)
        .on_press(|s: &mut AppState| {
            s.show_notice = false;
            s.status_is_error = false;
        })
        .child(close_icon("close-icon-notice", fg));

    row()
        .key("notice-banner")
        .w_full()
        .px(14.0)
        .py(10.0)
        .gap(10.0)
        .center_y()
        .radius(10.0)
        .fill(bg)
        .border(p.hair, border)
        .child(
            col().key("notice-text-wrap").grow(1.0).child(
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

fn render_settings_card(s: &AppState, p: Palette, dark: bool, scale: f32) -> El {
    memo(
        "settings-card",
        (
            dark,
            scale.to_bits(),
            s.settings_card_rev,
            s.busy,
            s.settings.target_mode as u8,
            s.settings.routing_mode as u8,
        ),
        || {
            let mut card = col()
                .key("settings-card")
                .w_full()
                .radius(14.0)
                .continuous_corners()
                .fill(p.surface)
                .border(p.hair, p.border);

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

            let mut status_row = row().key("discord-status-dots").gap(8.0).center_y();
            if !has_normal && !has_phoenix {
                status_row = status_row.child(
                    text_static("Nenhuma instalação encontrada")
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
                        .child(
                            text_static("Normal")
                                .font(T_CAPTION)
                                .color(p.text_secondary),
                        );
                }
                if has_phoenix {
                    status_row = status_row
                        .child(dot(if phoenix_running {
                            p.emerald
                        } else {
                            p.text_muted
                        }))
                        .child(
                            text_static("Phoenix")
                                .font(T_CAPTION)
                                .color(p.text_secondary),
                        );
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
                        .key("row-discord-copy")
                        .grow(1.0)
                        .gap(3.0)
                        .child(text_static("Discord").font(T_ROW).color(p.text))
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
                            .find_map(|i| {
                                i.has_legacy_asar_patch.then_some(i.resources_dir.clone())
                            })
                            .flatten()
                        else {
                            s.show_notice = true;
                            s.status_message = "Nenhum backup antigo encontrado.".into();
                            return;
                        };
                        match restore_legacy_asar_patch(&res_dir) {
                            Ok(true) => {
                                refresh_local_state_async(
                                    s,
                                    Some("Backup restaurado. O Discord voltou ao original."),
                                );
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
                            text_static("Patch antigo encontrado em app.asar.")
                                .font(T_CAPTION)
                                .color(p.amber),
                        )
                        .child(spacer())
                        .child(restore_btn),
                );
            }

            card = card.child(hairline("div-discord-vpn", p));

            let has_conf = s.wg_summary.is_some();
            let profile_desc_el = if has_conf {
                text(s.cached_server_label.as_str())
                    .font(T_CAPTION)
                    .color(p.text_secondary)
            } else {
                text_static("Arraste .conf ou entre com Proton")
                    .font(T_CAPTION)
                    .color(p.text_muted)
            };
            let import_label = if has_conf {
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
                        .key("row-vpn-copy")
                        .grow(1.0)
                        .gap(2.0)
                        .child(text_static("Servidor VPN").font(T_ROW).color(p.text))
                        .child(profile_desc_el),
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
                    .child(
                        text_static("Em Downloads:")
                            .font(T_CAPTION)
                            .color(p.text_muted),
                    );
                for (i, (short, aria_label, _)) in s.cached_download_chips.iter().enumerate() {
                    let mut chip = row()
                        .key(DL_CHIP_KEYS[i])
                        .role("button")
                        .label(aria_label.as_str())
                        .h(24.0)
                        .px(8.0)
                        .center()
                        .radius(6.0)
                        .fill(p.well)
                        .border(p.hair, p.border);
                    if !s.busy {
                        chip = chip.focusable(true).hover(p.hover).press(p.press).on_press(
                            move |s: &mut AppState| {
                                if let Some((_, _, path)) = s.cached_download_chips.get(i) {
                                    let p = path.clone();
                                    import_selected_conf(s, p);
                                }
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

            card = card.child(hairline("div-vpn-voice", p));

            let voice_desc = match s.settings.routing_mode {
                RoutingMode::Full => "Go Live, câmera e voz pela VPN",
                RoutingMode::SplitVoiceBr => "Voz BR • Move p/ VPN ao ligar câmera ou tela",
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
                        .key("row-voice-copy")
                        .grow(1.0)
                        .gap(2.0)
                        .child(text_static("Voz e câmera").font(T_ROW).color(p.text))
                        .child(
                            text_static(voice_desc)
                                .font(T_CAPTION)
                                .color(p.text_secondary),
                        ),
                )
                .child(routing_segmented(p, s.settings.routing_mode, !s.busy));

            card.child(voice_row)
        },
    )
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
            .child(
                text_static(label)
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
                    if s.settings.target_mode != m {
                        s.settings.target_mode = m;
                        s.persist_settings();
                        if s.is_tunnel_active() {
                            s.status_is_error = false;
                            s.show_notice = true;
                            s.status_message =
                                "Desconecte e conecte novamente para aplicar a alteração.".into();
                        }
                    }
                });
        }
        segs = segs.child(cell);
    }

    el().key("target-segmented")
        .role("segmented")
        .size(w, h)
        .padding(pad)
        .radius(9.0)
        .fill(p.well)
        .border(p.hair, p.border)
        .motion(motion::SNAPPY)
        .child(
            el().key("target-indicator")
                .size(seg, h - 2.0 * pad)
                .absolute(pad + idx as f32 * seg, pad)
                .radius(6.5)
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
            .child(
                text_static(label)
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
                    if s.settings.routing_mode != m {
                        s.settings.routing_mode = m;
                        s.persist_settings();
                        if s.is_tunnel_active() {
                            s.status_is_error = false;
                            s.show_notice = true;
                            s.status_message =
                                "Desconecte e conecte novamente para aplicar a alteração.".into();
                        }
                    }
                });
        }
        segs = segs.child(cell);
    }

    el().key("routing-segmented")
        .role("segmented")
        .size(w, h)
        .padding(pad)
        .radius(9.0)
        .fill(p.well)
        .border(p.hair, p.border)
        .motion(motion::SNAPPY)
        .child(
            el().key("routing-indicator")
                .size(seg, h - 2.0 * pad)
                .absolute(pad + idx as f32 * seg, pad)
                .radius(6.5)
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
        .fill(p.well)
        .border(p.hair, p.border)
        .focusable(true)
        .hover(p.hover)
        .press(p.press)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            s.show_settings_modal = false;
            tx.request_cold_trim();
        })
        .child(close_icon("close-icon-settings", p.text_secondary));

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
                .key("row-custom-phoenix-copy")
                .grow(1.0)
                .gap(1.0)
                .child(
                    text_static("Discord Phoenix portátil")
                        .font(T_LABEL)
                        .color(p.text),
                )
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
                            refresh_local_state_async(
                                s,
                                Some("Executável do Discord Phoenix configurado."),
                            );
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
        .fill(p.well);

    if !s.cached_tech_endpoint.is_empty() {
        tech_box = tech_box.child(
            text(s.cached_tech_endpoint.as_str())
                .key("tech-endpoint-line")
                .font(T_MONO)
                .color(p.text_secondary)
                .w_full()
                .wrap(),
        );
    }

    tech_box = tech_box
        .child(
            text(s.cached_install_summary.as_str())
                .key("tech-installs-line")
                .font(T_MONO)
                .color(p.text_muted)
                .w_full()
                .wrap(),
        )
        .child(
            text(s.singbox_detail.as_str())
                .key("tech-singbox-line")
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
                refresh_local_state_async(s, Some("Lista de aplicativos atualizada."));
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
        .child(compact_button(
            "btn-export-log",
            "Logs",
            BtnTone::Neutral,
            p,
            !s.busy && !s.diag_busy,
            |s, _| export_diagnostics_async(s),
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
        .modal_tx(true, |s: &mut AppState, tx| {
            s.show_settings_modal = false;
            tx.request_cold_trim();
        })
        .w(440.0)
        .padding(16.0)
        .gap(9.0)
        .radius(14.0)
        .continuous_corners()
        .fill(p.surface)
        .border(p.hair, p.border_strong)
        .shadow(8.0, 24.0, p.shadow)
        .child(
            row()
                .key("settings-header")
                .w_full()
                .center_y()
                .justify_between()
                .child(text_static("Configurações").font(T_BRAND).color(p.text))
                .child(close_btn),
        )
        .child(hairline("settings-div-1", p))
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
        .child(switch_row(
            p,
            "toggle-autostart",
            "Iniciar com o Windows",
            matches!(s.login_item_status, Some(LoginItemStatus::Enabled)),
            !s.login_item_busy && !s.busy,
            toggle_autostart_async,
        ));

    if s.login_item_status == Some(LoginItemStatus::RequiresApproval) {
        dialog = dialog.child(
            row()
                .key("autostart-approval-hint")
                .w_full()
                .px(8.0)
                .py(5.0)
                .gap(8.0)
                .center_y()
                .justify_between()
                .radius(8.0)
                .fill(p.amber.alpha(0.12))
                .border(p.hair, p.amber.alpha(0.35))
                .child(
                    text_static("Desativado no Gerenciador de Tarefas do Windows")
                        .font(T_CAPTION)
                        .color(p.amber)
                        .grow(1.0)
                        .wrap(),
                )
                .child(compact_button(
                    "btn-open-startup-settings",
                    "Abrir",
                    BtnTone::Subtle,
                    p,
                    true,
                    |s, tx| {
                        if !s.headless
                            && let Err(err) = tx.open_url("ms-settings:startupapps")
                        {
                            s.status_is_error = true;
                            s.show_notice = true;
                            s.status_message = format!(
                                "Não foi possível abrir os aplicativos de inicialização ({err})."
                            );
                        }
                    },
                )),
        );
    }

    let update_subtitle = if let Some(ref upd) = s.available_update {
        text(format!("Disponível: v{}", upd.version))
            .font(T_CAPTION)
            .color(p.emerald)
    } else {
        text(format!("Versão atual {}", app_display_version()))
            .font(T_CAPTION)
            .color(p.text_muted)
    };
    let updates_row = row()
        .key("row-check-updates")
        .w_full()
        .center_y()
        .justify_between()
        .gap(8.0)
        .child(
            col()
                .key("row-check-updates-copy")
                .grow(1.0)
                .gap(1.0)
                .child(text_static("Atualizações").font(T_LABEL).color(p.text))
                .child(update_subtitle),
        )
        .child(compact_button(
            "btn-check-updates",
            if s.update_check_busy {
                "Verificando…"
            } else {
                "Procurar por atualizações"
            },
            BtnTone::Neutral,
            p,
            !s.busy && !s.update_check_busy,
            |s, _| check_updates_manual_async(s),
        ));

    dialog = dialog
        .child(hairline("settings-div-2", p))
        .child(custom_row)
        .child(updates_row)
        .child(tech_box);

    if (s.show_notice || s.status_is_error) && !s.status_message.is_empty() {
        let (fg, bg, border) = if s.status_is_error {
            (p.crimson, p.crimson.alpha(0.12), p.crimson.alpha(0.35))
        } else {
            (p.text_secondary, p.well, p.border)
        };
        dialog = dialog.child(
            row()
                .key("settings-status-line")
                .w_full()
                .px(10.0)
                .py(7.0)
                .radius(8.0)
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

    dialog = dialog.child(hairline("settings-div-3", p)).child(tools_row);

    el().key("settings-scrim")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .fill(Color::BLACK.alpha(0.60))
        .center()
        .child(dialog)
}

fn switch_row(
    p: Palette,
    key: &'static str,
    label: &'static str,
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
        .child(text_static(label).font(T_LABEL).color(p.text).a11y_hidden())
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

fn format_mb_pt_br(bytes: u64) -> String {
    let tenths = (bytes as f64 / (1024.0 * 1024.0) * 10.0).round() as u64;
    format!("{},{} MB", tenths / 10, tenths % 10)
}

fn close_update_modal(s: &mut AppState) {
    if matches!(s.update_phase, UpdatePhase::Applying) {
        return;
    }
    if matches!(
        s.update_phase,
        UpdatePhase::Checking | UpdatePhase::Downloading { .. } | UpdatePhase::Verifying
    ) {
        cancel_self_update(s);
    }
    s.show_update_modal = false;
}

fn cancel_self_update(s: &mut AppState) {
    if matches!(s.update_phase, UpdatePhase::Applying) {
        return;
    }
    s.cancel_update.store(true, Ordering::Release);
    s.update_gen = s.update_gen.wrapping_add(1);
    s.update_phase = UpdatePhase::Idle;
}

fn toggle_autostart_async(s: &mut AppState) {
    let want_enable = !matches!(s.login_item_status, Some(LoginItemStatus::Enabled));
    let opts = login_item_options();
    if s.headless {
        // Keep headless tests completely isolated from the host Windows Registry
        // (`Runtime::new` does not automatically enable Rune's in-memory login_item store).
        s.login_item_status = Some(if want_enable {
            LoginItemStatus::Enabled
        } else {
            LoginItemStatus::Disabled
        });
        return;
    }
    if s.login_item_busy {
        return;
    }
    let Some(handle) = s.app_handle.clone() else {
        return;
    };
    s.login_item_busy = true;
    let spawn_res = spawn_guarded("login-item-toggle", move || {
        let res = if want_enable {
            rune::login_item::enable_with(&opts)
        } else {
            rune::login_item::disable_with(&opts)
        };
        let status = rune::login_item::status_with(&opts);
        handle.update(move |s: &mut AppState, _| {
            s.login_item_busy = false;
            s.login_item_status = Some(status);
            match res {
                Ok(LoginItemStatus::RequiresApproval) => {
                    s.status_is_error = false;
                    s.show_notice = true;
                    s.status_message =
                        "Reative o ShareCordBR em Gerenciador de Tarefas → Aplicativos de inicialização."
                            .into();
                }
                Ok(_) => {}
                Err(err) => {
                    s.status_is_error = true;
                    s.show_notice = true;
                    s.status_message = format!("Não foi possível alterar a inicialização ({err}).");
                }
            }
        });
    });
    if spawn_res.is_err() {
        s.login_item_busy = false;
        s.status_is_error = true;
        s.show_notice = true;
        s.status_message = "Não foi possível alterar a inicialização agora.".into();
    }
}

fn check_updates_manual_async(s: &mut AppState) {
    if s.update_check_busy || s.busy {
        return;
    }
    if s.headless {
        s.status_is_error = false;
        s.show_notice = true;
        s.status_message = format!(
            "Você já está na versão mais recente ({}).",
            app_display_version()
        );
        return;
    }
    let Some(handle) = s.app_handle.clone() else {
        return;
    };
    s.update_check_busy = true;
    s.status_is_error = false;
    s.show_notice = true;
    s.status_message = "Procurando por atualizações…".into();
    let data_dir = s.data_dir.clone();

    let spawn_res = spawn_guarded("manual-update-check", move || {
        let res = check_latest_update_force(&data_dir, env!("CARGO_PKG_VERSION"));
        handle.update(move |s: &mut AppState, _| {
            s.update_check_busy = false;
            match res {
                Ok(Some(info)) => {
                    s.available_update = Some(info);
                    s.show_notice = false;
                    s.status_is_error = false;
                    s.show_settings_modal = false;
                    if matches!(s.update_phase, UpdatePhase::Failed { .. }) {
                        s.update_phase = UpdatePhase::Idle;
                    }
                    s.show_update_modal = true;
                }
                Ok(None) => {
                    s.available_update = None;
                    s.status_is_error = false;
                    s.show_notice = true;
                    s.status_message = format!(
                        "Você já está na versão mais recente ({}).",
                        app_display_version()
                    );
                }
                Err(err) => {
                    s.status_is_error = true;
                    s.show_notice = true;
                    s.status_message = format!("Não foi possível verificar atualizações: {err}");
                }
            }
        });
    });
    if spawn_res.is_err() {
        s.update_check_busy = false;
        s.status_is_error = true;
        s.show_notice = true;
        s.status_message = "Não foi possível verificar atualizações agora.".into();
    }
}

fn start_self_update_async(s: &mut AppState) {
    if s.busy {
        s.status_is_error = false;
        s.show_notice = true;
        s.status_message = "Aguarde a operação do túnel terminar antes de atualizar.".into();
        return;
    }
    if matches!(
        s.update_phase,
        UpdatePhase::Checking
            | UpdatePhase::Downloading { .. }
            | UpdatePhase::Verifying
            | UpdatePhase::Applying
    ) {
        return;
    }
    let Some(mut info) = s.available_update.clone() else {
        return;
    };
    s.update_gen = s.update_gen.wrapping_add(1);
    let my_gen = s.update_gen;
    s.cancel_update.store(false, Ordering::Release);

    if s.headless {
        s.update_phase = UpdatePhase::Downloading {
            downloaded: 0,
            total: info.asset_size,
        };
        return;
    }
    let Some(handle) = s.app_handle.clone() else {
        return;
    };

    s.update_phase = if info.can_self_update() {
        UpdatePhase::Downloading {
            downloaded: 0,
            total: info.asset_size,
        }
    } else {
        UpdatePhase::Checking
    };

    let cancel = Arc::clone(&s.cancel_update);
    let data_dir = s.data_dir.clone();

    let spawn_res = spawn_guarded("app-self-update", move || {
        let report_failure = |handle: &AppHandle<AppState>, err: UpdateApplyError| {
            if matches!(err, UpdateApplyError::Cancelled) {
                return;
            }
            let not_writable = matches!(err, UpdateApplyError::NotWritable(_));
            let message = err.to_string();
            handle.update_if(move |s: &mut AppState, _| {
                if s.update_gen == my_gen {
                    s.update_phase = UpdatePhase::Failed {
                        message,
                        not_writable,
                    };
                    true
                } else {
                    false
                }
            });
        };

        if !info.can_self_update() {
            let Some(refreshed) = check_for_app_update(env!("CARGO_PKG_VERSION")) else {
                report_failure(
                    &handle,
                    UpdateApplyError::MissingMetadata(
                        "Não foi possível obter os dados de verificação da release. Baixe pela página do GitHub."
                            .into(),
                    ),
                );
                return;
            };
            if cancel.load(Ordering::Acquire) {
                return;
            }
            if !refreshed.can_self_update() {
                report_failure(
                    &handle,
                    UpdateApplyError::MissingMetadata(
                        "Esta release não traz hash SHA-256 para atualização automática. Baixe pela página do GitHub."
                            .into(),
                    ),
                );
                return;
            }
            info = refreshed.clone();
            handle.update_if(move |s: &mut AppState, _| {
                if s.update_gen == my_gen {
                    s.available_update = Some(refreshed);
                    s.update_phase = UpdatePhase::Downloading {
                        downloaded: 0,
                        total: info.asset_size,
                    };
                    true
                } else {
                    false
                }
            });
        }

        let current_exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(err) => {
                report_failure(
                    &handle,
                    UpdateApplyError::Apply(format!(
                        "Não foi possível localizar o executável atual ({err})."
                    )),
                );
                return;
            }
        };
        let Some(exe_dir) = current_exe.parent() else {
            report_failure(
                &handle,
                UpdateApplyError::Apply("Pasta do executável inválida.".into()),
            );
            return;
        };

        let mut last_push = std::time::Instant::now()
            .checked_sub(Duration::from_millis(200))
            .unwrap_or_else(std::time::Instant::now);
        let mut last_pct: u64 = u64::MAX;

        let staged_tmp =
            match download_update_to_staging(&info, exe_dir, &cancel, |downloaded, total| {
                let pct = total
                    .filter(|&t| t > 0)
                    .map(|t| downloaded.saturating_mul(100) / t)
                    .unwrap_or(0);
                let finished = total.is_some_and(|t| downloaded >= t);
                let now = std::time::Instant::now();
                if finished
                    || pct != last_pct
                        && (now.duration_since(last_push) >= Duration::from_millis(80) || pct == 0)
                    || now.duration_since(last_push) >= Duration::from_millis(200)
                {
                    last_push = now;
                    last_pct = pct;
                    let h = handle.clone();
                    h.update_if(move |s: &mut AppState, _| {
                        if s.update_gen == my_gen {
                            s.update_phase = if finished {
                                UpdatePhase::Verifying
                            } else {
                                UpdatePhase::Downloading { downloaded, total }
                            };
                            true
                        } else {
                            false
                        }
                    });
                }
            }) {
                Ok(path) => path,
                Err(err) => {
                    report_failure(&handle, err);
                    return;
                }
            };

        if cancel.load(Ordering::Acquire) {
            let _ = fs::remove_file(&staged_tmp);
            return;
        }

        handle.update_if(move |s: &mut AppState, _| {
            if s.update_gen == my_gen {
                s.update_phase = UpdatePhase::Applying;
                true
            } else {
                false
            }
        });

        if cancel.load(Ordering::Acquire) {
            let _ = fs::remove_file(&staged_tmp);
            return;
        }
        if read_daemon_status(&data_dir).is_some_and(|d| d.active)
            && let Err(err) = stop_tunnel(&data_dir)
        {
            let _ = fs::remove_file(&staged_tmp);
            report_failure(
                &handle,
                UpdateApplyError::Apply(format!(
                    "Não foi possível encerrar o túnel antes de atualizar ({err})."
                )),
            );
            return;
        }

        let backup_exe = match swap_executable_files(&current_exe, &staged_tmp) {
            Ok(p) => p,
            Err(err) => {
                report_failure(&handle, err);
                return;
            }
        };

        // Release single-instance pipe before starting the replacement executable.
        rune::release_instance();
        match spawn_relaunch_after_update(&current_exe, &backup_exe) {
            Ok(()) => {
                handle.quit();
            }
            Err(err) => {
                report_failure(&handle, err);
            }
        }
    });

    if spawn_res.is_err() {
        s.update_phase = UpdatePhase::Failed {
            message: "Não foi possível iniciar a atualização agora.".into(),
            not_writable: false,
        };
    }
}

fn render_update_modal(s: &AppState, p: Palette) -> El {
    let Some(info) = s.available_update.as_ref() else {
        return el().key("update-empty");
    };
    let is_applying = matches!(s.update_phase, UpdatePhase::Applying);
    let can_close = !is_applying;

    let close_btn = row()
        .key("btn-close-update")
        .role("button")
        .label("Fechar")
        .size(26.0, 26.0)
        .center()
        .radius(7.0)
        .fill(p.well)
        .border(p.hair, p.border)
        .focusable(can_close)
        .hover(if can_close { p.hover } else { p.well })
        .press(if can_close { p.press } else { p.well })
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            close_update_modal(s);
            tx.request_cold_trim();
        })
        .child(close_icon("close-icon-update", p.text_secondary));

    let version_line = format!("ShareCordBR {} → {}", app_display_version(), info.version);
    let detail_line = match info.asset_size {
        Some(sz) => format!(
            "Download direto do GitHub • {} • Verificação SHA-256",
            format_mb_pt_br(sz)
        ),
        None => "Verificação de integridade SHA-256 antes de aplicar.".to_owned(),
    };

    let mut info_box = col()
        .key("update-info-box")
        .w_full()
        .padding(12.0)
        .gap(4.0)
        .radius(10.0)
        .fill(p.well)
        .border(p.hair, p.border)
        .child(text(version_line).font(T_ROW).color(p.text))
        .child(
            text(detail_line)
                .font(T_CAPTION)
                .color(p.text_secondary)
                .w_full()
                .wrap(),
        );
    if s.is_tunnel_active() && matches!(s.update_phase, UpdatePhase::Idle) {
        info_box = info_box.child(
            text_static("O túnel ativo será desconectado antes de reiniciar.")
                .font(T_CAPTION)
                .color(p.amber)
                .w_full()
                .wrap(),
        );
    }

    let mut dialog = col()
        .key("update-dialog")
        .role("dialog")
        .label("Atualização disponível")
        .modal_tx(can_close, |s: &mut AppState, tx| {
            close_update_modal(s);
            tx.request_cold_trim();
        })
        .w(420.0)
        .padding(20.0)
        .gap(12.0)
        .radius(16.0)
        .continuous_corners()
        .fill(p.surface)
        .border(p.hair, p.border_strong)
        .shadow(8.0, 24.0, p.shadow)
        .child(
            row()
                .key("update-header")
                .w_full()
                .center_y()
                .justify_between()
                .child(
                    text_static("Atualização disponível")
                        .font(T_BRAND)
                        .color(p.text),
                )
                .child(close_btn),
        )
        .child(info_box);

    let track_w = 380.0;
    match &s.update_phase {
        UpdatePhase::Idle => {
            dialog = dialog
                .child(hero_cta_button(
                    "btn-start-update",
                    "Baixar e atualizar agora",
                    p.indigo,
                    p.indigo_hi,
                    true,
                    p,
                    |s, _| start_self_update_async(s),
                ))
                .child(compact_button(
                    "btn-update-github",
                    "Abrir no GitHub",
                    BtnTone::Subtle,
                    p,
                    true,
                    |s, tx| {
                        if !s.headless
                            && let Some(url) =
                                s.available_update.as_ref().map(|u| u.release_url.clone())
                            && let Err(err) = tx.open_url(&url)
                        {
                            s.update_phase = UpdatePhase::Failed {
                                message: format!("Não foi possível abrir o navegador ({err})."),
                                not_writable: false,
                            };
                        }
                    },
                ));
        }
        UpdatePhase::Checking => {
            dialog = dialog
                .child(
                    col()
                        .key("update-progress-group")
                        .w_full()
                        .gap(6.0)
                        .child(
                            text_static("Consultando release no GitHub…")
                                .font(T_CAPTION)
                                .color(p.text_secondary),
                        )
                        .child(
                            el().key("update-progress-track")
                                .w(track_w)
                                .h(8.0)
                                .radius(4.0)
                                .fill(p.well)
                                .border(p.hair, p.border)
                                .child(
                                    el().key("update-progress-fill")
                                        .w(track_w * 0.15)
                                        .h(8.0)
                                        .radius(4.0)
                                        .fill(p.emerald),
                                ),
                        ),
                )
                .child(hero_cta_button(
                    "btn-cancel-update",
                    "Cancelar download",
                    p.control_bg,
                    p.control_bg,
                    true,
                    p,
                    |s, _| cancel_self_update(s),
                ));
        }
        UpdatePhase::Downloading { downloaded, total } => {
            let (label, frac) = match total {
                Some(t) if *t > 0 => {
                    let f = (*downloaded as f32 / *t as f32).clamp(0.0, 1.0);
                    let pct = (f * 100.0).round() as u32;
                    (
                        format!(
                            "Baixando atualização… {} / {} ({pct}%)",
                            format_mb_pt_br(*downloaded),
                            format_mb_pt_br(*t)
                        ),
                        f,
                    )
                }
                _ => (
                    format!("Baixando atualização… {}", format_mb_pt_br(*downloaded)),
                    0.35,
                ),
            };
            dialog = dialog
                .child(
                    col()
                        .key("update-progress-group")
                        .w_full()
                        .gap(6.0)
                        .child(text(label).font(T_CAPTION).color(p.text_secondary))
                        .child(
                            el().key("update-progress-track")
                                .w(track_w)
                                .h(8.0)
                                .radius(4.0)
                                .fill(p.well)
                                .border(p.hair, p.border)
                                .child(
                                    el().key("update-progress-fill")
                                        .w((track_w * frac).clamp(0.0, track_w))
                                        .h(8.0)
                                        .radius(4.0)
                                        .fill(p.emerald),
                                ),
                        ),
                )
                .child(hero_cta_button(
                    "btn-cancel-update",
                    "Cancelar download",
                    p.control_bg,
                    p.control_bg,
                    true,
                    p,
                    |s, _| cancel_self_update(s),
                ));
        }
        UpdatePhase::Verifying => {
            dialog = dialog
                .child(
                    col()
                        .key("update-progress-group")
                        .w_full()
                        .gap(6.0)
                        .child(
                            text_static("Verificando integridade SHA-256…")
                                .font(T_CAPTION)
                                .color(p.text_secondary),
                        )
                        .child(
                            el().key("update-progress-track")
                                .w(track_w)
                                .h(8.0)
                                .radius(4.0)
                                .fill(p.well)
                                .border(p.hair, p.border)
                                .child(
                                    el().key("update-progress-fill")
                                        .w(track_w)
                                        .h(8.0)
                                        .radius(4.0)
                                        .fill(p.emerald),
                                ),
                        ),
                )
                .child(hero_cta_button(
                    "btn-update-applying",
                    "Aplicando atualização…",
                    p.indigo,
                    p.indigo,
                    false,
                    p,
                    |_, _| {},
                ));
        }
        UpdatePhase::Applying => {
            dialog = dialog
                .child(
                    col()
                        .key("update-progress-group")
                        .w_full()
                        .gap(6.0)
                        .child(
                            text_static("Aplicando atualização e reiniciando…")
                                .font(T_CAPTION)
                                .color(p.text_secondary),
                        )
                        .child(
                            el().key("update-progress-track")
                                .w(track_w)
                                .h(8.0)
                                .radius(4.0)
                                .fill(p.well)
                                .border(p.hair, p.border)
                                .child(
                                    el().key("update-progress-fill")
                                        .w(track_w)
                                        .h(8.0)
                                        .radius(4.0)
                                        .fill(p.emerald),
                                ),
                        ),
                )
                .child(hero_cta_button(
                    "btn-update-applying",
                    "Aplicando atualização…",
                    p.indigo,
                    p.indigo,
                    false,
                    p,
                    |_, _| {},
                ));
        }
        UpdatePhase::Failed {
            message,
            not_writable,
        } => {
            dialog = dialog.child(
                row()
                    .key("update-error-box")
                    .w_full()
                    .px(12.0)
                    .py(9.0)
                    .radius(8.0)
                    .fill(p.crimson.alpha(0.12))
                    .border(p.hair, p.crimson.alpha(0.35))
                    .child(
                        text(message.as_str())
                            .font(T_CAPTION)
                            .color(p.crimson)
                            .w_full()
                            .wrap(),
                    ),
            );
            if *not_writable {
                dialog = dialog.child(hero_cta_button(
                    "btn-update-github",
                    "Abrir no GitHub",
                    p.indigo,
                    p.indigo_hi,
                    true,
                    p,
                    |s, tx| {
                        if !s.headless
                            && let Some(url) =
                                s.available_update.as_ref().map(|u| u.release_url.clone())
                        {
                            let _ = tx.open_url(&url);
                        }
                    },
                ));
            } else {
                dialog = dialog
                    .child(hero_cta_button(
                        "btn-start-update",
                        "Tentar novamente",
                        p.indigo,
                        p.indigo_hi,
                        true,
                        p,
                        |s, _| start_self_update_async(s),
                    ))
                    .child(compact_button(
                        "btn-update-github",
                        "Abrir no GitHub",
                        BtnTone::Subtle,
                        p,
                        true,
                        |s, tx| {
                            if !s.headless
                                && let Some(url) =
                                    s.available_update.as_ref().map(|u| u.release_url.clone())
                            {
                                let _ = tx.open_url(&url);
                            }
                        },
                    ));
            }
        }
    }

    el().key("update-scrim")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .fill(Color::BLACK.alpha(0.60))
        .center()
        .child(dialog)
}

fn render_proton_modal(s: &AppState, pm: &ProtonModalState, p: Palette) -> El {
    let showing_saved = (s.saved_proton_account.is_some() || s.has_saved_proton_session)
        && !pm.force_login_form
        && !pm.fallback_mode
        && pm.hv.is_none();

    let title = if pm.fallback_mode {
        "Baixar .conf do Proton"
    } else if pm.hv.is_some() {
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
        .fill(p.well)
        .border(p.hair, p.border)
        .focusable(true)
        .hover(p.hover)
        .press(p.press)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            s.close_proton_modal();
            tx.request_cold_trim();
        })
        .child(close_icon("close-icon-proton", p.text_secondary));

    let mut dialog = col()
        .key("proton-dialog")
        .role("dialog")
        .label(title)
        .modal_tx(true, |s: &mut AppState, tx| {
            s.close_proton_modal();
            tx.request_cold_trim();
        })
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
                .key("proton-header")
                .w_full()
                .center_y()
                .justify_between()
                .child(text_static(title).font(T_BRAND).color(p.text))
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
            .fill(p.well)
            .border(p.hair, p.border)
            .child(
                row()
                    .key("proton-saved-row")
                    .gap(8.0)
                    .center_y()
                    .child(dot(p.emerald))
                    .child(
                        text_fmt(format_args!("Conectado como {account}"))
                            .font(T_LABEL)
                            .color(p.text),
                    ),
            )
            .child(
                text_static("Sessão criptografada pelo Windows (DPAPI). Sua senha não fica salva.")
                    .font(T_CAPTION)
                    .color(p.text_secondary)
                    .w_full()
                    .wrap(),
            );

        dialog = dialog.child(saved_box);

        if let Some(err) = &pm.error {
            dialog = dialog.child(
                row()
                    .key("proton-saved-err")
                    .w_full()
                    .px(12.0)
                    .py(8.0)
                    .radius(8.0)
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

        let refresh_label = if pm.busy {
            "Buscando servidor…"
        } else {
            "Atualizar servidor mais rápido"
        };

        let bottom_row = row()
            .key("proton-saved-footer")
            .w_full()
            .center_y()
            .gap(6.0)
            .child(compact_button(
                "btn-proton-switch-account",
                "Trocar conta",
                BtnTone::Neutral,
                p,
                !pm.busy,
                |s, _| {
                    if let Some(pm) = s.proton_modal.as_mut() {
                        pm.force_login_form = true;
                        pm.error = None;
                    }
                },
            ))
            .child(compact_button(
                "btn-switch-fallback",
                "Usar arquivo .conf",
                BtnTone::Subtle,
                p,
                !pm.busy,
                |s, _| {
                    if let Some(pm) = s.proton_modal.as_mut() {
                        pm.fallback_mode = true;
                        pm.error = None;
                    }
                },
            ))
            .child(spacer())
            .child(compact_button(
                "btn-proton-logout",
                "Sair da conta",
                BtnTone::Subtle,
                p,
                !pm.busy,
                |s, _| logout_saved_proton_async(s),
            ));

        dialog = dialog
            .child(hero_cta_button(
                "btn-proton-refresh-server",
                refresh_label,
                p.indigo,
                p.indigo_hi,
                !pm.busy,
                p,
                |s, _| refresh_saved_proton_async(s),
            ))
            .child(bottom_row);
    } else if !pm.fallback_mode && pm.hv.is_none() {
        let email_box = row()
            .key("box-proton-email")
            .w_full()
            .h(38.0)
            .px(12.0)
            .center_y()
            .radius(9.0)
            .fill(p.well)
            .border(p.hair, p.border_strong)
            .child(
                text_input(&pm.email, T_ROW)
                    .key("input-proton-email")
                    .single_line()
                    .placeholder("E-mail ou usuário do Proton", p.text_muted)
                    .color(p.text)
                    .caret(p.indigo, p.indigo.alpha(0.28))
                    .w_full()
                    .focusable(!pm.busy)
                    .on_edit_opt(edit_access_opt(|s: &mut AppState| {
                        s.proton_modal.as_mut().map(|m| &mut m.email)
                    }))
                    .on_submit(|s: &mut AppState, _| submit_proton_login_async(s)),
            );

        let pass_box = row()
            .key("box-proton-pass")
            .w_full()
            .h(38.0)
            .px(12.0)
            .center_y()
            .radius(9.0)
            .fill(p.well)
            .border(p.hair, p.border_strong)
            .child(
                secret_input(&pm.password, T_ROW)
                    .key("input-proton-pass")
                    .placeholder("Senha", p.text_muted)
                    .color(p.text)
                    .caret(p.indigo, p.indigo.alpha(0.28))
                    .w_full()
                    .focusable(!pm.busy)
                    .on_secret_edit_opt(secret_edit_access_opt(|s: &mut AppState| {
                        s.proton_modal.as_mut().map(|m| &mut m.password)
                    }))
                    .on_submit(|s: &mut AppState, _| submit_proton_login_async(s)),
            );

        dialog = dialog
            .child(
                text_static("Conta gratuita funciona. A senha não fica salva.")
                    .key("proton-login-hint")
                    .font(T_CAPTION)
                    .color(p.text_secondary)
                    .w_full()
                    .wrap(),
            )
            .child(email_box)
            .child(pass_box);

        if pm.needs_2fa {
            let tfa_box = row()
                .key("box-proton-2fa")
                .w_full()
                .h(38.0)
                .px(12.0)
                .center_y()
                .radius(9.0)
                .fill(p.well)
                .border(p.hair, p.indigo.alpha(0.5))
                .child(
                    text_input(&pm.two_fa, T_ROW)
                        .key("input-proton-2fa")
                        .single_line()
                        .placeholder("Código 2FA (6 dígitos)", p.text_muted)
                        .color(p.text)
                        .caret(p.indigo, p.indigo.alpha(0.28))
                        .w_full()
                        .focusable(!pm.busy)
                        .on_edit_opt(edit_access_opt(|s: &mut AppState| {
                            s.proton_modal.as_mut().map(|m| &mut m.two_fa)
                        }))
                        .on_submit(|s: &mut AppState, _| submit_proton_login_async(s)),
                );
            dialog = dialog.child(tfa_box);
        }

        if let Some(err) = &pm.error {
            dialog = dialog.child(
                row()
                    .key("proton-login-err")
                    .w_full()
                    .px(12.0)
                    .py(8.0)
                    .radius(8.0)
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

        let submit_label = if pm.busy {
            "Conectando conta…"
        } else {
            "Conectar conta"
        };

        let footer_row = row()
            .key("proton-login-footer")
            .w_full()
            .center_y()
            .justify_between()
            .child(compact_button(
                "btn-proton-signup",
                "Criar conta grátis",
                BtnTone::Neutral,
                p,
                !pm.busy,
                |s, tx| {
                    if !s.headless
                        && let Err(err) = tx.open_url(PROTON_SIGNUP_URL)
                        && let Some(pm) = s.proton_modal.as_mut()
                    {
                        pm.error = Some(format!(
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
                !pm.busy,
                |s, _| {
                    if let Some(pm) = s.proton_modal.as_mut() {
                        pm.fallback_mode = true;
                        pm.error = None;
                    }
                },
            ));

        dialog = dialog
            .child(hero_cta_button(
                "btn-proton-submit",
                submit_label,
                p.indigo,
                p.indigo_hi,
                !pm.busy,
                p,
                |s, _| submit_proton_login_async(s),
            ))
            .child(
                col()
                    .key("proton-remember-group")
                    .w_full()
                    .gap(2.0)
                    .child(switch_row(
                        p,
                        "toggle-proton-remember",
                        "Manter sessão salva (criptografada)",
                        pm.remember_session,
                        !pm.busy,
                        |s| {
                            if let Some(pm) = s.proton_modal.as_mut() {
                                pm.remember_session = !pm.remember_session;
                            }
                        },
                    ))
                    .child(
                        text_static("Salva só o token no Windows (DPAPI) — nunca sua senha.")
                            .font(T_CAPTION)
                            .color(p.text_muted)
                            .w_full()
                            .wrap(),
                    ),
            )
            .child(footer_row);
    } else if !pm.fallback_mode && pm.hv.is_some() {
        dialog = dialog.child(
            text_static("O Proton pediu CAPTCHA para confirmar o login.")
                .key("proton-captcha-hint")
                .font(T_CAPTION)
                .color(p.text_secondary)
                .w_full()
                .wrap(),
        );

        if let Some(err) = &pm.error {
            dialog = dialog.child(
                row()
                    .key("proton-hv-err")
                    .w_full()
                    .px(12.0)
                    .py(9.0)
                    .radius(9.0)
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
            .fill(p.well)
            .border(p.hair, p.border)
            .child(
                text_static("1. Resolva o CAPTCHA na janela do Proton que abriu.")
                    .font(T_LABEL)
                    .color(p.text)
                    .w_full()
                    .wrap(),
            )
            .child(
                text_static("2. Ao concluir, o app continua sozinho (ou clique abaixo).")
                    .font(T_LABEL)
                    .color(p.text_secondary)
                    .w_full()
                    .wrap(),
            );

        let continue_label = if pm.busy {
            "Verificando…"
        } else {
            "Já resolvi — Continuar"
        };

        let bottom_row = row()
            .key("proton-captcha-footer")
            .w_full()
            .center_y()
            .justify_between()
            .child(compact_button(
                "btn-reopen-captcha",
                "Abrir CAPTCHA",
                BtnTone::Neutral,
                p,
                !pm.busy,
                |s, tx| {
                    let (is_open, url) = match s.proton_modal.as_ref() {
                        Some(pm) => (pm.captcha_open, pm.hv.as_ref().map(|h| h.url.clone())),
                        None => (false, None),
                    };
                    if is_open {
                        s.captcha_handle.focus();
                    } else if let Some(url) = url {
                        launch_captcha_window(s, tx, &url);
                    }
                },
            ))
            .child(compact_button(
                "btn-switch-fallback",
                "Baixar .conf",
                BtnTone::Subtle,
                p,
                !pm.busy,
                |s, _| {
                    s.clear_proton_hv_state(false);
                    if let Some(pm) = s.proton_modal.as_mut() {
                        pm.password.clear_and_hide();
                        pm.two_fa.clear();
                        pm.needs_2fa = false;
                        pm.fallback_mode = true;
                        pm.error = None;
                    }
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
                !pm.busy,
                p,
                |s, _| submit_proton_login_async(s),
            ))
            .child(bottom_row);
    } else {
        if let Some(reason) = &pm.error {
            dialog = dialog.child(
                row()
                    .key("proton-fallback-reason")
                    .w_full()
                    .px(12.0)
                    .py(9.0)
                    .radius(9.0)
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
            .fill(p.well)
            .border(p.hair, p.border)
            .child(
                text_static("1. Clique em Abrir site do Proton e entre na sua conta.")
                    .font(T_LABEL)
                    .color(p.text)
                    .w_full()
                    .wrap(),
            )
            .child(
                text_static("2. Em WireGuard configuration, escolha Windows, um servidor Free e clique em Create → Download.")
                    .font(T_LABEL)
                    .color(p.text_secondary)
                    .w_full()
                    .wrap(),
            )
            .child(
                text_static("3. O ShareCordBR detecta e importa o arquivo sozinho assim que baixar.")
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
                if let Err(err) = tx.open_url(PROTON_DOWNLOADS_URL)
                    && let Some(pm) = s.proton_modal.as_mut()
                {
                    pm.error = Some(format!(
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
                        text_static("Aguardando .conf em Downloads…")
                            .font(T_CAPTION)
                            .color(p.text_secondary),
                    ),
            );
        }

        let bottom_row = row()
            .key("proton-fallback-footer")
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
                    if let Some(pm) = s.proton_modal.as_mut() {
                        pm.fallback_mode = false;
                        pm.error = None;
                    }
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
                .key("drop-overlay-card")
                .padding(24.0)
                .radius(16.0)
                .continuous_corners()
                .fill(p.surface)
                .border(2.0, p.indigo)
                .items_center()
                .gap(6.0)
                .child(hero_power_icon("drop-overlay-icon", p.indigo))
                .child(
                    text_static("Solte o arquivo .conf aqui")
                        .font(T_BTN)
                        .color(p.text),
                ),
        )
}

fn render_license_modal(p: Palette) -> El {
    let close_btn = compact_button(
        "btn-close-license",
        "Fechar",
        BtnTone::Accent,
        p,
        true,
        |s, tx| {
            s.show_license_modal = false;
            tx.request_cold_trim();
        },
    );

    let dialog = col()
        .key("license-dialog")
        .role("dialog")
        .label("Licença MIT")
        .modal_tx(true, |s: &mut AppState, tx| {
            s.show_license_modal = false;
            tx.request_cold_trim();
        })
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
                .key("license-header")
                .w_full()
                .center_y()
                .justify_between()
                .child(text_static("Licença MIT").font(T_BRAND).color(p.text))
                .child(close_btn),
        )
        .child(hairline("license-div-1", p))
        .child(
            col()
                .key("license-scroll")
                .w_full()
                .grow(1.0)
                .scroll(ScrollSpec::default())
                .gap(10.0)
                .child(
                    text_static(LICENSE_TEXT)
                        .font(T_MONO)
                        .color(p.text_secondary)
                        .w_full()
                        .wrap(),
                )
                .child(hairline("license-div-2", p))
                .child(
                    text_static(
                        "O binário externo runtime/sing-box.exe segue a licença GPL-3.0-or-later (veja runtime/SINGBOX_LICENSE e THIRD_PARTY_NOTICES.md).",
                    )
                    .font(T_CAPTION)
                    .color(p.text_muted)
                    .w_full()
                    .wrap(),
                ),
        );

    el().pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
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

    let spawned = spawn_guarded("probe-peer-rtt", move || {
        let rtt = probe_endpoint_rtt_ms(&host, port);
        handle.update_if(move |s: &mut AppState, _| {
            if s.peer_rtt_gen == rtt_gen && s.peer_rtt_endpoint == endpoint_display {
                s.peer_rtt_inflight = None;
                let changed = s.peer_rtt_ms != rtt;
                s.peer_rtt_ms = rtt;
                if changed {
                    s.recompute_hero_location();
                }
                changed && s.is_tunnel_active()
            } else {
                false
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
            s.download_confs.clear();
            s.download_confs.shrink_to_fit();
            s.cached_download_chips.clear();
            s.cached_download_chips.shrink_to_fit();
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
            s.status_message = if s.is_tunnel_active() {
                format!(
                    "Perfil carregado: {fname}. Desconecte e conecte novamente para aplicar a alteração."
                )
            } else {
                format!("Perfil carregado: {fname}")
            };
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
        && let Some(pm) = s.proton_modal.as_mut()
    {
        pm.error = Some(format!(
            "Não foi possível abrir o CAPTCHA automaticamente ({err}). Tente baixar o .conf pelo navegador."
        ));
    }
}

fn launch_captcha_window(s: &mut AppState, tx: &mut Tx, url: &str) {
    if s.headless {
        return;
    }
    let Some(pm) = s.proton_modal.as_mut() else {
        return;
    };
    if pm.captcha_open {
        s.captcha_handle.focus();
        return;
    }
    let Some(handle) = s.app_handle.clone() else {
        open_captcha_fallback(s, tx, url);
        return;
    };

    pm.captcha_open = true;
    s.captcha_handle.reset();
    let req_gen = s.proton_req_gen;
    let url_owned = url.to_owned();
    let data_dir = s.data_dir.clone();
    let cap_handle = s.captcha_handle.clone();
    let spawn_res = std::thread::Builder::new()
        .name("proton-captcha".into())
        .stack_size(1024 * 1024)
        .spawn(move || {
            let outcome =
                crate::captcha_webview::run_captcha_webview(&url_owned, &data_dir, &cap_handle);
            handle.update_if(move |s: &mut AppState, tx| {
                if s.proton_req_gen != req_gen {
                    return false;
                }
                let Some(pm) = s.proton_modal.as_mut() else {
                    return false;
                };
                pm.captcha_open = false;
                match outcome {
                    CaptchaWindowOutcome::Solved { override_token } => {
                        if let (Some(hv), Some((tok, typ))) = (pm.hv.as_mut(), override_token) {
                            hv.token = tok;
                            hv.token_type = typ;
                        }
                        if pm.hv.is_some() {
                            submit_proton_login_async(s);
                            true
                        } else {
                            false
                        }
                    }
                    CaptchaWindowOutcome::Unavailable => {
                        if pm.hv.is_some() {
                            open_captcha_fallback(s, tx, &url_owned);
                            true
                        } else {
                            false
                        }
                    }
                    CaptchaWindowOutcome::ClosedByUser | CaptchaWindowOutcome::Cancelled => false,
                }
            });
        });

    if spawn_res.is_err() {
        if let Some(pm) = s.proton_modal.as_mut() {
            pm.captcha_open = false;
        }
        open_captcha_fallback(s, tx, url);
    }
}

fn submit_proton_login_async(s: &mut AppState) {
    let (email, password, two_factor, hv, pending, remember_session) = {
        let Some(pm) = s.proton_modal.as_mut() else {
            return;
        };
        if pm.busy {
            return;
        }
        let has_pending = pm.pending_session.is_some();
        let email = pm.email.text.trim().to_owned();
        let password = Zeroizing::new(pm.password.expose_secret(|pw| pw.to_owned()));
        let two_factor = {
            let raw = pm.two_fa.text.trim().to_owned();
            if raw.is_empty() { None } else { Some(raw) }
        };
        if !has_pending && (email.is_empty() || password.is_empty()) {
            pm.error = Some("Preencha o e-mail e a senha da sua conta Proton.".into());
            return;
        }
        if !has_pending && needs_2fa_missing(pm.needs_2fa, two_factor.as_deref()) {
            pm.error = Some("Digite o código 2FA de 6 dígitos.".into());
            return;
        }
        let hv = pm.hv.clone();
        let pending = pm.pending_session.take();
        let remember_session = pm.remember_session;
        pm.busy = true;
        pm.error = None;
        (email, password, two_factor, hv, pending, remember_session)
    };

    let Some(handle) = s.app_handle.clone() else {
        if let Some(pm) = s.proton_modal.as_mut() {
            pm.busy = false;
        }
        return;
    };

    s.proton_req_gen = s.proton_req_gen.wrapping_add(1);
    let req_gen = s.proton_req_gen;
    let data_dir = s.data_dir.clone();

    let spawn_res = spawn_guarded("proton-login", move || {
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

        handle.update_if(move |s: &mut AppState, tx| {
            handle_proton_profile_result(s, tx, req_gen, result)
        });
    });
    if spawn_res.is_err()
        && let Some(pm) = s.proton_modal.as_mut()
    {
        pm.busy = false;
        pm.error = Some("Não foi possível iniciar o login agora. Tente novamente.".into());
    }
}

#[inline]
fn needs_2fa_missing(needs_2fa: bool, two_factor: Option<&str>) -> bool {
    needs_2fa && two_factor.is_none()
}

fn handle_proton_profile_result(
    s: &mut AppState,
    tx: &mut Tx,
    req_gen: u64,
    result: Result<ProtonGeneratedProfile, ProtonAuthError>,
) -> bool {
    if req_gen != s.proton_req_gen {
        if let Err(
            ProtonAuthError::HumanVerificationRequired {
                pending_session: Some(ps),
                ..
            }
            | ProtonAuthError::HumanVerificationIncomplete {
                pending_session: Some(ps),
                ..
            }
            | ProtonAuthError::TwoFactorRequired {
                pending_session: Some(ps),
            },
        ) = result
            && !s.headless
        {
            let ps = *ps;
            let _ = spawn_guarded("proton-stale-logout", move || logout_pending_session(ps));
        }
        return false;
    }
    if let Some(pm) = s.proton_modal.as_mut() {
        pm.busy = false;
    }
    match result {
        Ok(generated) => {
            s.close_proton_modal();
            if generated.session_saved {
                s.has_saved_proton_session = true;
                s.saved_proton_account = generated.account_label;
            }
            s.settings.active_profile_path = Some(generated.profile_path);
            s.persist_settings();
            s.wg_summary = Some(generated.summary);
            s.download_confs.clear();
            s.download_confs.shrink_to_fit();
            s.cached_download_chips.clear();
            s.cached_download_chips.shrink_to_fit();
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
            let location = if generated.city.trim().is_empty() {
                generated.country.clone()
            } else {
                format!("{}, {}", generated.city, generated.country)
            };
            s.show_notice = true;
            if let Some(warn) = generated.probe_warning {
                s.status_is_error = true;
                s.status_message = format!("{} ({location}) — {warn}", generated.server_name);
            } else {
                s.status_is_error = false;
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
        }
        Err(ProtonAuthError::HumanVerificationRequired {
            verification,
            pending_session,
        }) => {
            let verification = *verification;
            let url = verification.url.clone();
            if let Some(pm) = s.proton_modal.as_mut() {
                pm.hv = Some(verification);
                pm.pending_session = pending_session.map(|ps| *ps);
                pm.fallback_mode = false;
                pm.error = None;
            }
            launch_captcha_window(s, tx, &url);
        }
        Err(ProtonAuthError::HumanVerificationIncomplete {
            message,
            pending_session,
        }) => {
            if let Some(pm) = s.proton_modal.as_mut() {
                pm.pending_session = pending_session.map(|ps| *ps);
                pm.error = Some(message);
            }
        }
        Err(ProtonAuthError::SessionExpired(msg)) => {
            s.clear_proton_hv_state(false);
            s.has_saved_proton_session = false;
            s.saved_proton_account = None;
            if let Some(pm) = s.proton_modal.as_mut() {
                pm.force_login_form = true;
                pm.error = Some(msg);
            }
        }
        Err(ProtonAuthError::InvalidInput(msg) | ProtonAuthError::InvalidCredentials(msg)) => {
            s.clear_proton_hv_state(false);
            if let Some(pm) = s.proton_modal.as_mut() {
                pm.error = Some(msg);
            }
        }
        Err(ProtonAuthError::TwoFactorRequired { pending_session }) => {
            let keep_pending = pending_session.is_some();
            s.clear_proton_hv_state(keep_pending);
            if let Some(pm) = s.proton_modal.as_mut() {
                if let Some(ps) = pending_session {
                    pm.pending_session = Some(*ps);
                }
                pm.needs_2fa = true;
                pm.error = Some("Digite o código de 6 dígitos do seu autenticador (2FA).".into());
            }
        }
        Err(ProtonAuthError::FallbackSuggested { reason, .. }) => {
            s.clear_proton_hv_state(false);
            if let Some(pm) = s.proton_modal.as_mut() {
                pm.password.clear_and_hide();
                pm.two_fa.clear();
                pm.needs_2fa = false;
                pm.fallback_mode = true;
                pm.error = Some(reason);
            }
            s.arm_downloads_watcher();
        }
    }
    true
}

fn refresh_saved_proton_async(s: &mut AppState) {
    if let Some(pm) = s.proton_modal.as_mut() {
        if pm.busy {
            return;
        }
        pm.busy = true;
        pm.error = None;
    } else {
        return;
    }
    let Some(handle) = s.app_handle.clone() else {
        if let Some(pm) = s.proton_modal.as_mut() {
            pm.busy = false;
        }
        return;
    };
    s.proton_req_gen = s.proton_req_gen.wrapping_add(1);
    let req_gen = s.proton_req_gen;
    let data_dir = s.data_dir.clone();

    let spawn_res = spawn_guarded("proton-refresh", move || {
        let result = refresh_saved_proton_profile(&data_dir);
        handle.update_if(move |s: &mut AppState, tx| {
            handle_proton_profile_result(s, tx, req_gen, result)
        });
    });
    if spawn_res.is_err()
        && let Some(pm) = s.proton_modal.as_mut()
    {
        pm.busy = false;
        pm.error = Some("Não foi possível atualizar o servidor agora.".into());
    }
}

fn logout_saved_proton_async(s: &mut AppState) {
    if let Some(pm) = s.proton_modal.as_mut() {
        if pm.busy {
            return;
        }
        pm.busy = true;
        pm.error = None;
    } else {
        return;
    }
    let Some(handle) = s.app_handle.clone() else {
        if let Some(pm) = s.proton_modal.as_mut() {
            pm.busy = false;
        }
        return;
    };
    s.proton_req_gen = s.proton_req_gen.wrapping_add(1);
    let req_gen = s.proton_req_gen;
    let data_dir = s.data_dir.clone();

    let spawn_res = spawn_guarded("proton-logout-saved", move || {
        logout_saved_proton_session(&data_dir);
        handle.update_if(move |s: &mut AppState, _| {
            if req_gen != s.proton_req_gen {
                return false;
            }
            s.has_saved_proton_session = false;
            s.saved_proton_account = None;
            if let Some(pm) = s.proton_modal.as_mut() {
                pm.busy = false;
                pm.force_login_form = false;
                pm.error = None;
            }
            true
        });
    });
    if spawn_res.is_err()
        && let Some(pm) = s.proton_modal.as_mut()
    {
        pm.busy = false;
        pm.error = Some("Não foi possível sair da conta agora.".into());
    }
}

pub fn toggle_tunnel_async(s: &mut AppState) {
    if s.busy || s.is_applying_update() {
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
    let connect_started = Arc::clone(&s.connect_started);
    let scrub_lock = Arc::clone(&s.startup_scrub_lock);

    if currently_active {
        let h_stage = handle.clone();
        let spawned = std::thread::Builder::new()
            .name("tunnel-op".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    let (res, stopped_exes) = std::thread::scope(|scope| {
                        let stop_discord_job = settings.auto_restart_discord.then(|| {
                            let installs_ref = &installs;
                            let custom_phoenix = settings.custom_phoenix_exe.as_deref();
                            let mode = settings.target_mode;
                            scope.spawn(move || {
                                let live_installs = std::env::var_os("LOCALAPPDATA")
                                    .map(PathBuf::from)
                                    .map(|l| discover_installations(&l, custom_phoenix))
                                    .unwrap_or_else(|| installs_ref.clone());
                                stop_selected_processes_with_cooldown(mode, &live_installs, 0)
                            })
                        });
                        let res = stop_tunnel(&data_dir);
                        let stopped_exes = stop_discord_job
                            .and_then(|j| j.join().ok())
                            .unwrap_or_default();
                        (res, stopped_exes)
                    });
                    if !stopped_exes.is_empty() {
                        h_stage.update(|s: &mut AppState, _| {
                            s.busy_stage = "Reabrindo Discord…".into();
                        });
                        relaunch_executables(&stopped_exes);
                    }
                    let daemon_status_read = try_read_daemon_status(&data_dir);
                    (res, daemon_status_read)
                }));
                let (res, daemon_status_read) = match outcome {
                    Ok(pair) => pair,
                    Err(_) => (
                        Err("Erro interno inesperado ao desconectar o túnel.".into()),
                        try_read_daemon_status(&data_dir),
                    ),
                };
                handle.update(move |s: &mut AppState, _| {
                    s.busy = false;
                    s.busy_disconnecting = false;
                    s.busy_stage.clear();
                    match daemon_status_read {
                        DaemonStatusRead::Ok(st) => s.daemon_status = Some(st),
                        DaemonStatusRead::Missing => s.daemon_status = None,
                        DaemonStatusRead::TransientError => {}
                    }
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
        connect_started.store(true, Ordering::Release);
        let spawned = std::thread::Builder::new()
            .name("tunnel-op".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                let h_stage = handle.clone();
                let cancel_stage = Arc::clone(&cancel);
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    let wg: WireGuardConfig = match load_profile_file(&profile_path) {
                        Ok(w) => w,
                        Err(e) => return (Err(e), Vec::new()),
                    };
                    let assets =
                        match resolve_singbox_assets_in(&data_dir, cfg!(feature = "embed-runtime"))
                        {
                            Ok(a) => a,
                            Err(e) => return (Err(e), Vec::new()),
                        };
                    let _scrub_guard = scrub_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let live_connect_installs = std::env::var_os("LOCALAPPDATA")
                        .map(PathBuf::from)
                        .map(|local| {
                            discover_installations(&local, settings.custom_phoenix_exe.as_deref())
                        })
                        .filter(|v| !v.is_empty())
                        .unwrap_or_else(|| installs.clone());
                    type DiscordStopJob =
                        Option<std::thread::JoinHandle<(Vec<DiscordInstallation>, Vec<PathBuf>)>>;
                    let stop_handle: Mutex<DiscordStopJob> = Mutex::new(None);
                    let custom_phoenix = settings.custom_phoenix_exe.clone();
                    let target_mode = settings.target_mode;
                    let auto_restart = settings.auto_restart_discord;

                    let mut start_res = start_tunnel_elevated_with_hooks(
                        &data_dir,
                        &wg,
                        target_mode,
                        settings.routing_mode,
                        &live_connect_installs,
                        &assets,
                        &cancel,
                        |stage| {
                            if !cancel_stage.load(Ordering::Acquire) {
                                let msg = stage.to_owned();
                                h_stage.update_if(move |s: &mut AppState, _| {
                                    if !s.cancel_connect.load(Ordering::Acquire)
                                        && s.busy_stage != msg
                                    {
                                        s.busy_stage = msg;
                                        true
                                    } else {
                                        false
                                    }
                                });
                            }
                        },
                        || {
                            if auto_restart {
                                let cp = custom_phoenix.clone();
                                if let Ok(jh) = std::thread::Builder::new()
                                    .name("discord-stop-overlap".into())
                                    .stack_size(512 * 1024)
                                    .spawn(move || {
                                        let Some(local) =
                                            std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
                                        else {
                                            return (Vec::new(), Vec::new());
                                        };
                                        discover_and_stop_selected(
                                            &local,
                                            cp.as_deref(),
                                            target_mode,
                                        )
                                    })
                                {
                                    *stop_handle.lock().unwrap_or_else(|e| e.into_inner()) =
                                        Some(jh);
                                }
                            }
                        },
                    );
                    drop(_scrub_guard);

                    let overlap_res = stop_handle
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take()
                        .and_then(|jh| jh.join().ok());
                    let (mut live_installs, stopped_exes) = overlap_res.unwrap_or_default();
                    if live_installs.is_empty() {
                        live_installs = live_connect_installs;
                    }

                    if !stopped_exes.is_empty() {
                        // Let VPN routes & WireGuard handshake settle before relaunching Discord.
                        if start_res.is_ok() && !cancel.load(Ordering::Acquire) {
                            h_stage.update_if(|s: &mut AppState, _| {
                                if !s.cancel_connect.load(Ordering::Acquire) {
                                    s.busy_stage = "Aguardando VPN estabilizar…".into();
                                    true
                                } else {
                                    false
                                }
                            });
                            let mut cancelled_during_settle = false;
                            for _ in 0..12 {
                                if cancel.load(Ordering::Acquire) {
                                    cancelled_during_settle = true;
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(50));
                            }
                            if cancelled_during_settle {
                                let _ = stop_tunnel(&data_dir);
                                start_res = Err("Conexão cancelada.".into());
                            } else {
                                h_stage.update_if(|s: &mut AppState, _| {
                                    if !s.cancel_connect.load(Ordering::Acquire) {
                                        s.busy_stage = "Reabrindo Discord…".into();
                                        true
                                    } else {
                                        false
                                    }
                                });
                            }
                        }
                        // Always relaunch Discord if we stopped it — even on failure or cancellation!
                        relaunch_executables(&stopped_exes);
                    }
                    (start_res, live_installs)
                }));
                let (result, live_installs) = match outcome {
                    Ok(pair) => pair,
                    Err(_) => (
                        Err("Erro interno inesperado ao iniciar o túnel.".into()),
                        Vec::new(),
                    ),
                };
                let daemon_status_read = try_read_daemon_status(&data_dir);

                handle.update(move |s: &mut AppState, _| {
                    s.busy = false;
                    s.busy_disconnecting = false;
                    s.busy_stage.clear();
                    let status_after = match daemon_status_read {
                        DaemonStatusRead::Ok(st) => {
                            s.daemon_status = Some(st.clone());
                            Some(Ok(st))
                        }
                        DaemonStatusRead::Missing => {
                            s.daemon_status = None;
                            Some(Err(()))
                        }
                        DaemonStatusRead::TransientError => None,
                    };
                    if !live_installs.is_empty() {
                        s.installs = live_installs;
                        s.recompute_cached_labels();
                    } else {
                        s.recompute_hero_location();
                    }
                    match result {
                        Ok(()) => match status_after {
                            Some(Ok(st)) if !st.active => {
                                s.status_is_error = true;
                                s.show_notice = true;
                                s.status_message = st.error.unwrap_or_else(|| {
                                    "O túnel encerrou logo após conectar.".into()
                                });
                            }
                            Some(Err(())) => {
                                s.status_is_error = true;
                                s.show_notice = true;
                                s.status_message =
                                    "O arquivo de status do túnel não foi encontrado após conectar."
                                        .into();
                            }
                            _ => {
                                s.status_is_error = false;
                                s.show_notice = false;
                                if let Some(sum) = s.wg_summary.as_ref()
                                    && (s.peer_rtt_endpoint != sum.endpoint_display
                                        || s.peer_rtt_ms.is_none())
                                {
                                    refresh_peer_rtt_async(s);
                                }
                            }
                        },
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

    let data_dir = s.data_dir.clone();
    let settings = s.settings.clone();
    let installs = s.installs.clone();

    let spawn_res = spawn_guarded("validate-config", move || {
        let res = (|| -> Result<String, String> {
            let wg = load_profile_file(&profile_path)?;
            let assets = resolve_singbox_assets_in(&data_dir, cfg!(feature = "embed-runtime"))?;
            let rtt = std::thread::scope(|scope| -> Result<Option<u128>, String> {
                let rtt_handle = scope.spawn(|| probe_direct_tcp_rtt("1.1.1.1", 443));
                let _ = build_and_validate_config(
                    &wg,
                    settings.target_mode,
                    settings.routing_mode,
                    &installs,
                    &assets,
                )?;
                Ok(rtt_handle.join().ok().flatten())
            })?;
            Ok(match rtt {
                Some(ms) => format!("Perfil válido (ping base: {ms} ms)."),
                None => "Perfil válido.".into(),
            })
        })();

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

fn export_diagnostics_async(s: &mut AppState) {
    if s.busy || s.diag_busy {
        return;
    }
    if s.headless {
        s.status_is_error = false;
        s.show_notice = true;
        s.status_message = "Diagnóstico salvo em ShareCordBR-diagnostico.txt.".into();
        return;
    }
    let Some(handle) = s.app_handle.clone() else {
        return;
    };
    s.diag_busy = true;
    s.status_is_error = false;
    s.show_notice = true;
    s.status_message = "Gerando relatório de diagnóstico…".into();

    let data_dir = s.data_dir.clone();
    let settings = s.settings.clone();
    let installs = s.installs.clone();

    let spawn_res = spawn_guarded("export-diagnostics", move || {
        let live_installs = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|local| discover_installations(&local, settings.custom_phoenix_exe.as_deref()))
            .filter(|v| !v.is_empty())
            .unwrap_or(installs);
        let out_path = std::env::var_os("USERPROFILE")
            .map(|home| PathBuf::from(home).join("Desktop"))
            .filter(|desktop| desktop.is_dir())
            .unwrap_or_else(|| data_dir.clone())
            .join("ShareCordBR-diagnostico.txt");

        let assets = resolve_singbox_assets_in(&data_dir, cfg!(feature = "embed-runtime")).ok();
        let res = export_diagnostic_report(
            &data_dir,
            &settings,
            &live_installs,
            assets.as_ref(),
            &out_path,
        );
        if let Ok(ref saved_path) = res {
            let _ = rune::reveal_path(saved_path);
        }

        handle.update(move |s: &mut AppState, _| {
            s.diag_busy = false;
            s.show_notice = true;
            match res {
                Ok(path) => {
                    s.status_is_error = false;
                    s.status_message = format!("Diagnóstico salvo em {}.", path.display());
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
        s.status_message = "Não foi possível gerar o diagnóstico agora.".into();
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
    s.status_message = "Testando túnel WireGuard (envio e retorno)…".into();

    let data_dir = s.data_dir.clone();
    let spawn_res = spawn_guarded("diagnose-tunnel", move || {
        let assets = resolve_singbox_assets_in(&data_dir, cfg!(feature = "embed-runtime")).ok();
        let res = load_profile_file(&profile_path).map(|wg| {
            let diag = diagnose_tunnel(&wg, &data_dir, assets.as_ref());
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

        rt.try_click("target-Phoenix")
            .expect("Phoenix segment click");
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.settings.target_mode, TargetMode::Phoenix);

        rt.try_click("target-Normal").expect("Normal segment click");
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.settings.target_mode, TargetMode::Normal);

        rt.try_click("mode-Direta BR")
            .expect("Direta BR segment click");
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.settings.routing_mode, RoutingMode::SplitVoiceBr);

        rt.try_click("btn-settings")
            .expect("settings gear button click");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_settings_modal);

        rt.try_click("toggle-restart")
            .expect("restart switch click");
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.settings.auto_restart_discord);

        rt.try_click("btn-refresh").expect("refresh button click");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_notice);
        assert!(!rt.state.status_is_error);

        rt.try_click("btn-diagnose").expect("diagnose button click");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_notice);
        assert!(rt.state.status_is_error);
        assert!(rt.state.status_message.contains(".conf"));

        rt.try_click("btn-export-log")
            .expect("export logs button click");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_notice);
        assert!(!rt.state.status_is_error);
        assert!(
            rt.state
                .status_message
                .contains("ShareCordBR-diagnostico.txt")
        );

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
        updatable
            .try_click("btn-update")
            .expect("open update modal");
        updatable.frame(1.0 / 60.0);
        assert!(updatable.state.show_update_modal);

        updatable
            .try_click("btn-close-update")
            .expect("close update modal");
        updatable.frame(1.0 / 60.0);
        assert!(!updatable.state.show_update_modal);
    }

    #[test]
    fn update_modal_starts_and_cancels_download_in_headless() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.5,
        };
        let mut rt = Runtime::new(
            AppState::for_scene("update-available"),
            view,
            (500.0, 610.0),
            env,
        );
        rt.frame(0.0);
        rt.try_click("btn-update").expect("open update modal");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_update_modal);
        assert_eq!(rt.state.update_phase, UpdatePhase::Idle);

        rt.try_click("btn-start-update")
            .expect("start update download");
        rt.frame(1.0 / 60.0);
        assert!(matches!(
            rt.state.update_phase,
            UpdatePhase::Downloading { .. }
        ));

        rt.try_click("btn-cancel-update")
            .expect("cancel update download");
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.update_phase, UpdatePhase::Idle);
        assert!(rt.state.cancel_update.load(Ordering::Acquire));

        rt.try_click("btn-close-update")
            .expect("close update modal");
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.show_update_modal);
    }

    #[test]
    fn autostart_switch_toggles_login_item_in_settings_modal() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.5,
        };
        let mut rt = Runtime::new(AppState::for_scene("ready"), view, (500.0, 610.0), env);
        rt.frame(0.0);
        rt.try_click("btn-settings").expect("settings button click");
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.login_item_status, Some(LoginItemStatus::Disabled));

        rt.try_click("toggle-autostart")
            .expect("enable autostart switch");
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.login_item_status, Some(LoginItemStatus::Enabled));

        rt.try_click("toggle-autostart")
            .expect("disable autostart switch");
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.login_item_status, Some(LoginItemStatus::Disabled));

        rt.state.login_item_status = Some(LoginItemStatus::RequiresApproval);
        rt.frame(1.0 / 60.0);
        assert!(rt.try_click("btn-open-startup-settings").is_ok());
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
        assert!(rt.state.proton_modal.is_none());

        rt.try_click("btn-open-proton")
            .expect("open proton modal from hero");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.proton_modal.is_some());
        assert!(!rt.state.proton_modal.as_ref().unwrap().fallback_mode);

        rt.try_click("btn-proton-signup")
            .expect("signup button click in headless");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.proton_modal.is_some());
        assert!(!rt.state.proton_modal.as_ref().unwrap().fallback_mode);

        rt.try_click("btn-switch-fallback")
            .expect("switch to option 1 fallback");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.proton_modal.as_ref().unwrap().fallback_mode);

        rt.try_click("btn-back-login")
            .expect("switch back to option 2 login");
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.proton_modal.as_ref().unwrap().fallback_mode);

        rt.try_click("btn-close-proton")
            .expect("close proton modal");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.proton_modal.is_none());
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
        assert!(rt.state.proton_modal.as_ref().unwrap().hv.is_some());
        assert!(!rt.state.proton_modal.as_ref().unwrap().fallback_mode);

        rt.try_click("btn-switch-fallback")
            .expect("switch from captcha to fallback");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.proton_modal.as_ref().unwrap().hv.is_none());
        assert!(rt.state.proton_modal.as_ref().unwrap().fallback_mode);

        rt.try_click("btn-close-proton")
            .expect("close proton modal");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.proton_modal.is_none());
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
            "update-modal",
            "update-downloading",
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
        assert!(rt.state.proton_modal.is_some());
        assert!(rt.state.saved_proton_account.is_some());
        assert!(!rt.state.proton_modal.as_ref().unwrap().force_login_form);

        rt.try_click("btn-proton-switch-account")
            .expect("switch account click");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.proton_modal.as_ref().unwrap().force_login_form);
        assert!(rt.state.proton_modal.as_ref().unwrap().remember_session);

        rt.try_click("toggle-proton-remember")
            .expect("remember session toggle click");
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.proton_modal.as_ref().unwrap().remember_session);

        rt.try_click("btn-close-proton")
            .expect("close proton modal");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.proton_modal.is_none());
    }

    #[test]
    fn connecting_scene_cancel_button_sets_cancel_flag() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.5,
        };
        let mut state = AppState::for_scene("connecting");
        state.daemon_status = Some(DaemonStatus {
            active: true,
            pid: 9999,
            run_id: String::new(),
            mode: "split".into(),
            active_stream_routes: 0,
            active_camera_routes: 0,
            extra_media_routes: 0,
            endpoint: "185.159.157.2:51820".into(),
            error: None,
            updated_unix_ms: 0,
            wg_e2e_ok: None,
            wg_e2e_rtt_ms: None,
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

    #[test]
    fn active_split_scene_with_camera_route_renders_cleanly() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.5,
        };
        let mut state = AppState::for_scene("active-split");
        state
            .daemon_status
            .as_mut()
            .expect("active daemon status")
            .active_camera_routes = 1;
        let mut rt = Runtime::new(state, view, (500.0, 610.0), env);
        rt.frame(0.0);
        rt.frame(1.0 / 60.0);
        assert_eq!(
            rt.state
                .daemon_status
                .as_ref()
                .map(|d| d.active_camera_routes),
            Some(1)
        );
    }

    #[test]
    fn manual_update_check_button_works_in_settings_modal() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.5,
        };
        let mut rt = Runtime::new(AppState::for_scene("ready"), view, (500.0, 610.0), env);
        rt.frame(0.0);
        rt.try_click("btn-settings").expect("open settings modal");
        rt.frame(1.0 / 60.0);
        rt.try_click("btn-check-updates")
            .expect("click check updates button");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_notice);
        assert!(!rt.state.status_is_error);
        assert!(rt.state.status_message.contains("versão mais recente"));
    }

    #[test]
    fn trim_idle_memory_reclaims_hidden_buffers_and_preserves_visible_state() {
        let mut s = AppState::for_scene("ready");
        s.show_notice = false;
        s.status_message = "x".repeat(256);
        s.busy = false;
        s.busy_stage = "y".repeat(128);
        s.download_confs.reserve(8);
        s.cached_download_chips.reserve(8);
        s.trim_idle_memory();
        assert!(s.status_message.is_empty());
        assert_eq!(s.status_message.capacity(), 0);
        assert!(s.busy_stage.is_empty());
        assert_eq!(s.busy_stage.capacity(), 0);
        assert_eq!(s.download_confs.capacity(), 0);
        assert_eq!(s.cached_download_chips.capacity(), 0);

        s.show_notice = true;
        s.status_message = "aviso ativo".into();
        s.busy = true;
        s.busy_stage = "Conectando…".into();
        s.trim_idle_memory();
        assert_eq!(s.status_message, "aviso ativo");
        assert_eq!(s.busy_stage, "Conectando…");
    }

    #[test]
    fn cpu_only_app_config_renders_all_core_scenes_in_headless() {
        rune::ensure_el_hooks();
        let env = Env {
            system_dark: true,
            scale: 1.5,
        };
        let mut rt = rune::App::new(rune::AppSpec::new(
            "ShareCordBR",
            (500.0, 610.0),
            || AppState::for_scene("ready"),
            view,
        ))
        .cpu_first(rune::CpuFirst::Only)
        .release_gpu_when_closed()
        .release_gpu_when_minimized(Duration::from_secs(5))
        .gpu_memory_policy(rune::GpuMemoryPolicy::Manual {
            block_size: (4 * 1024 * 1024)..(4 * 1024 * 1024),
        })
        .frame_latency(1)
        .rest_after(Duration::from_secs(5))
        .headless_runtime((500.0, 610.0), env);
        for scene in [
            "idle",
            "ready",
            "active-phoenix",
            "active-split",
            "settings",
            "proton-login",
        ] {
            rt.state = AppState::for_scene(scene);
            rt.frame(0.0);
            rt.frame(1.0 / 60.0);
        }
    }
}
