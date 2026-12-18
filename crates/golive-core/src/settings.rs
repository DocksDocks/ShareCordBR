use crate::discord::TargetMode;
use crate::routes::RoutingMode;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Returns a PID- and sequence-scoped temporary sibling path to prevent concurrent collisions.
pub fn unique_temp_path(dest: &Path) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tmp".to_owned());
    dest.with_file_name(format!("{name}.{pid}.{seq}.tmp"))
}

/// Atomically replaces `dest` with `tmp` without a pre-delete gap.
/// Retries briefly on transient Windows sharing violations (e.g. antivirus scans).
pub fn atomic_replace_file(tmp: &Path, dest: &Path) -> io::Result<()> {
    let mut last_err = None;
    for attempt in 0..4 {
        match fs::rename(tmp, dest) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let raw = e.raw_os_error();
                let transient = matches!(e.kind(), io::ErrorKind::PermissionDenied)
                    || matches!(raw, Some(5) | Some(32) | Some(33));
                last_err = Some(e);
                if !transient || attempt == 3 {
                    break;
                }
                thread::sleep(Duration::from_millis(5 * (attempt as u64 + 1)));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("rename failed")))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub target_mode: TargetMode,
    pub routing_mode: RoutingMode,
    pub active_profile_path: Option<PathBuf>,
    pub custom_phoenix_exe: Option<PathBuf>,
    pub auto_restart_discord: bool,
    pub minimize_to_tray: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            target_mode: TargetMode::Both,
            routing_mode: RoutingMode::Full,
            active_profile_path: None,
            custom_phoenix_exe: None,
            auto_restart_discord: true,
            minimize_to_tray: true,
        }
    }
}

pub fn data_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    Ok(base.join("ShareCordBR"))
}

pub fn load_settings(dir: &Path) -> AppSettings {
    let path = dir.join("settings.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return AppSettings::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_settings(dir: &Path, settings: &AppSettings) -> Result<(), String> {
    let path = dir.join("settings.json");
    let tmp = unique_temp_path(&path);
    let body = serde_json::to_vec_pretty(settings)
        .map_err(|e| format!("Falha ao serializar configuracoes: {e}"))?;
    if let Err(e) = fs::write(&tmp, &body) {
        if e.kind() == io::ErrorKind::NotFound {
            fs::create_dir_all(dir)
                .map_err(|ce| format!("Falha ao criar pasta de configuracoes: {ce}"))?;
            fs::write(&tmp, &body).map_err(|we| format!("Falha ao gravar configuracoes: {we}"))?;
        } else {
            return Err(format!("Falha ao gravar configuracoes: {e}"));
        }
    }
    if let Err(e) = atomic_replace_file(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Falha ao salvar configuracoes: {e}"));
    }
    Ok(())
}

pub struct SingBoxAssets {
    pub exe_path: PathBuf,
    pub manifest_path: PathBuf,
}

pub fn embedded_runtime_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("bin")
}

pub fn resolve_singbox_assets() -> Result<SingBoxAssets, String> {
    resolve_singbox_assets_prefer_embedded(false)
}

pub fn resolve_singbox_assets_prefer_embedded(
    prefer_embedded: bool,
) -> Result<SingBoxAssets, String> {
    fn check_dir(base: PathBuf, vendor_layout: bool) -> Option<SingBoxAssets> {
        let exe_path = if vendor_layout {
            base.join("sing-box").join("sing-box.exe")
        } else {
            base.join("sing-box.exe")
        };
        let manifest_path = base.join("singbox-manifest.json");
        if exe_path.is_file() && manifest_path.is_file() {
            Some(SingBoxAssets {
                exe_path,
                manifest_path,
            })
        } else {
            None
        }
    }

    if prefer_embedded
        && let Ok(dir) = data_dir()
        && let Some(found) = check_dir(embedded_runtime_dir(&dir), false)
    {
        return Ok(found);
    }

    let current_exe = std::env::current_exe().ok();
    let exe_dir = current_exe.as_deref().and_then(Path::parent);
    if let Some(dir) = exe_dir
        && let Some(found) = check_dir(dir.join("runtime"), false)
    {
        return Ok(found);
    }

    if !prefer_embedded
        && let Ok(dir) = data_dir()
        && let Some(found) = check_dir(embedded_runtime_dir(&dir), false)
    {
        return Ok(found);
    }

    if let Some(dir) = exe_dir
        && let Some(found) = check_dir(dir.join("vendor"), true)
    {
        return Ok(found);
    }

    if cfg!(debug_assertions)
        && let Ok(cwd) = std::env::current_dir()
    {
        if let Some(found) = check_dir(cwd.join("runtime"), false) {
            return Ok(found);
        }
        if let Some(found) = check_dir(cwd.join("vendor"), true) {
            return Ok(found);
        }
    }

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if let Some(workspace_root) = manifest_dir.parent().and_then(Path::parent)
        && let Some(found) = check_dir(workspace_root.join("vendor"), true)
    {
        return Ok(found);
    }
    if let Some(found) = check_dir(manifest_dir.join("vendor"), true) {
        return Ok(found);
    }

    Err(
        "sing-box.exe ou singbox-manifest.json nao encontrado. Execute scripts/prepare-singbox.ps1."
            .into(),
    )
}
