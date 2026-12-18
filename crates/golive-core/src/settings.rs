use crate::discord::TargetMode;
use crate::routes::RoutingMode;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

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
        .or_else(|| std::env::temp_dir().into());
    let root = base
        .ok_or_else(|| "LOCALAPPDATA nao esta definido.".to_owned())?
        .join("ShareCordBR");
    Ok(root)
}

pub fn load_settings(dir: &Path) -> AppSettings {
    let path = dir.join("settings.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return AppSettings::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_settings(dir: &Path, settings: &AppSettings) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("Falha ao criar pasta de configuracoes: {e}"))?;
    let path = dir.join("settings.json");
    let tmp = dir.join("settings.json.tmp");
    let body = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("Falha ao serializar configuracoes: {e}"))?;
    fs::write(&tmp, body.as_bytes()).map_err(|e| format!("Falha ao gravar configuracoes: {e}"))?;
    if path.exists() {
        let _ = fs::remove_file(&path);
    }
    fs::rename(&tmp, &path).map_err(|e| format!("Falha ao salvar configuracoes: {e}"))?;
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
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        candidates.push((
            exe_dir.join("runtime").join("sing-box.exe"),
            exe_dir.join("runtime").join("singbox-manifest.json"),
        ));
    }
    if let Ok(dir) = data_dir() {
        let bin_dir = embedded_runtime_dir(&dir);
        candidates.push((
            bin_dir.join("sing-box.exe"),
            bin_dir.join("singbox-manifest.json"),
        ));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        candidates.push((
            exe_dir.join("vendor").join("sing-box").join("sing-box.exe"),
            exe_dir.join("vendor").join("singbox-manifest.json"),
        ));
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push((
            cwd.join("runtime").join("sing-box.exe"),
            cwd.join("runtime").join("singbox-manifest.json"),
        ));
        candidates.push((
            cwd.join("vendor").join("sing-box").join("sing-box.exe"),
            cwd.join("vendor").join("singbox-manifest.json"),
        ));
    }
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if let Some(workspace_root) = manifest_dir.parent().and_then(Path::parent) {
        candidates.push((
            workspace_root
                .join("vendor")
                .join("sing-box")
                .join("sing-box.exe"),
            workspace_root.join("vendor").join("singbox-manifest.json"),
        ));
    }
    candidates.push((
        manifest_dir
            .join("vendor")
            .join("sing-box")
            .join("sing-box.exe"),
        manifest_dir.join("vendor").join("singbox-manifest.json"),
    ));

    for (exe_path, manifest_path) in candidates {
        if exe_path.is_file() && manifest_path.is_file() {
            return Ok(SingBoxAssets {
                exe_path,
                manifest_path,
            });
        }
    }

    Err(
        "sing-box.exe ou singbox-manifest.json nao encontrado. Execute scripts/prepare-singbox.ps1."
            .into(),
    )
}
