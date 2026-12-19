use crate::discord::TargetMode;
use crate::routes::RoutingMode;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Returns a PID- and sequence-scoped temporary sibling path to prevent concurrent collisions.
pub fn unique_temp_path(dest: &Path) -> PathBuf {
    use std::fmt::Write as _;
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let base = dest.file_name().unwrap_or_else(|| "tmp".as_ref());
    let mut file_name = OsString::with_capacity(base.len() + 32);
    file_name.push(base);
    let mut suffix = String::with_capacity(32);
    let _ = write!(&mut suffix, ".{pid}.{seq}.tmp");
    file_name.push(&suffix);
    dest.with_file_name(file_name)
}

/// Atomically replaces `dest` with `tmp` without a pre-delete gap.
/// Retries briefly on transient Windows sharing violations (e.g. antivirus scans).
pub fn atomic_replace_file(tmp: &Path, dest: &Path) -> io::Result<()> {
    atomic_replace_file_with_budget(tmp, dest, Duration::from_millis(250))
}

/// Reads a file while retrying briefly on transient Windows sharing/access violations.
pub fn read_file_retry(path: &Path, max_wait: Duration) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + max_wait;
    let mut attempt: u64 = 0;
    loop {
        match fs::read(path) {
            Ok(bytes) => return Ok(bytes),
            Err(e) => {
                if e.kind() == io::ErrorKind::NotFound {
                    return Err(e);
                }
                let raw = e.raw_os_error();
                let transient = matches!(e.kind(), io::ErrorKind::PermissionDenied)
                    || matches!(raw, Some(5) | Some(32) | Some(33));
                let now = Instant::now();
                if !transient || now >= deadline {
                    return Err(e);
                }
                attempt = attempt.saturating_add(1);
                let sleep_ms = (5 * attempt).min(40);
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(Duration::from_millis(sleep_ms).min(remaining));
            }
        }
    }
}

/// Atomically replaces `dest` with `tmp`, retrying transient sharing violations up to `max_wait`.
pub fn atomic_replace_file_with_budget(
    tmp: &Path,
    dest: &Path,
    max_wait: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + max_wait;
    let mut attempt: u64 = 0;
    loop {
        match fs::rename(tmp, dest) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let raw = e.raw_os_error();
                let transient = matches!(e.kind(), io::ErrorKind::PermissionDenied)
                    || matches!(raw, Some(5) | Some(32) | Some(33));
                let now = Instant::now();
                if !transient || now >= deadline {
                    return Err(e);
                }
                attempt = attempt.saturating_add(1);
                let sleep_ms = (5 * attempt).min(50);
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(Duration::from_millis(sleep_ms).min(remaining));
            }
        }
    }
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
    let Ok(raw) = fs::read(path) else {
        return AppSettings::default();
    };
    serde_json::from_slice(&raw).unwrap_or_default()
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
    let dir = data_dir().ok();
    resolve_singbox_assets_opt_in(dir.as_deref(), prefer_embedded)
}

pub fn resolve_singbox_assets_in(
    data_dir: &Path,
    prefer_embedded: bool,
) -> Result<SingBoxAssets, String> {
    resolve_singbox_assets_opt_in(Some(data_dir), prefer_embedded)
}

fn resolve_singbox_assets_opt_in(
    known_data_dir: Option<&Path>,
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
        && let Some(dir) = known_data_dir
        && let Some(found) = check_dir(embedded_runtime_dir(dir), false)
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
        && let Some(dir) = known_data_dir
        && let Some(found) = check_dir(embedded_runtime_dir(dir), false)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_file_retry_handles_missing_and_existing_files() {
        let dir = std::env::temp_dir().join(format!(
            "sharecord-settings-retry-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("missing.json");
        let start = Instant::now();
        let err = read_file_retry(&missing, Duration::from_millis(200)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(start.elapsed() < Duration::from_millis(150));

        let existing = dir.join("ok.json");
        fs::write(&existing, b"{\"ok\":true}").unwrap();
        assert_eq!(
            read_file_retry(&existing, Duration::from_millis(200)).unwrap(),
            b"{\"ok\":true}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
