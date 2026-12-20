use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetMode {
    Normal,
    Phoenix,
    #[default]
    Both,
}

impl TargetMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "Discord Normal",
            Self::Phoenix => "Discord Phoenix",
            Self::Both => "Ambos (Normal + Phoenix)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Phoenix => "Phoenix",
            Self::Both => "Ambos",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscordKind {
    NormalStable,
    NormalPtb,
    NormalCanary,
    PhoenixOfficial,
    PhoenixStandalone,
    PhoenixCustom,
}

impl DiscordKind {
    pub fn is_phoenix(self) -> bool {
        matches!(
            self,
            Self::PhoenixOfficial | Self::PhoenixStandalone | Self::PhoenixCustom
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::NormalStable => "Discord (Normal)",
            Self::NormalPtb => "Discord PTB",
            Self::NormalCanary => "Discord Canary",
            Self::PhoenixOfficial => "Discord Phoenix (Oficial)",
            Self::PhoenixStandalone => "Discord Phoenix (Standalone)",
            Self::PhoenixCustom => "Discord Phoenix (Personalizado)",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscordInstallation {
    pub kind: DiscordKind,
    pub version: String,
    pub install_dir: PathBuf,
    pub executable: PathBuf,
    pub helper_exes: Vec<PathBuf>,
    pub has_media_exe: bool,
    pub has_legacy_asar_patch: bool,
    pub resources_dir: Option<PathBuf>,
    pub running: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutingTargets {
    pub process_paths: Vec<String>,
    pub process_path_regex: Vec<String>,
    pub process_names: Vec<String>,
}

pub fn parse_version_parts(raw: &str) -> Option<Vec<u32>> {
    let trimmed = raw
        .trim()
        .trim_start_matches("app-")
        .trim_start_matches("phoenix-");
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for piece in trimmed.split('.') {
        let num = piece.parse::<u32>().ok()?;
        parts.push(num);
    }
    if parts.is_empty() { None } else { Some(parts) }
}

fn compare_versions_desc(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    let len = a.len().max(b.len());
    for i in 0..len {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        match bv.cmp(&av) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

fn normalized_path_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn is_exe_running(exe_dir: &Path, exe: &Path, running_keys: &[String]) -> bool {
    let exe_key = normalized_path_key(exe);
    let mut dir_prefix = normalized_path_key(exe_dir);
    if !dir_prefix.ends_with('\\') {
        dir_prefix.push('\\');
    }
    running_keys
        .iter()
        .any(|key| key == &exe_key || key.starts_with(dir_prefix.as_str()))
}

fn has_electron_runtime_files(dir: &Path) -> bool {
    dir.join("icudtl.dat").is_file()
        && dir.join("resources.pak").is_file()
        && dir.join("locales").is_dir()
}

pub fn has_legacy_asar_in_resources(resources_dir: &Path) -> bool {
    resources_dir.join("app.golive-original.asar").is_file()
        || resources_dir.join("app.asar.golive-original").is_file()
}

pub fn restore_legacy_asar_patch(resources_dir: &Path) -> Result<bool, String> {
    let backup = if resources_dir.join("app.golive-original.asar").is_file() {
        resources_dir.join("app.golive-original.asar")
    } else if resources_dir.join("app.asar.golive-original").is_file() {
        resources_dir.join("app.asar.golive-original")
    } else {
        return Ok(false);
    };

    let current_asar = resources_dir.join("app.asar");
    if current_asar.exists() {
        let old_loader = resources_dir.join("app.asar.golive-legacy-backup");
        if old_loader.exists() {
            let _ = fs::remove_file(&old_loader);
        }
        fs::rename(&current_asar, &old_loader).map_err(|e| {
            format!("Feche o Discord Normal antes de restaurar o app.asar original: {e}")
        })?;
        if let Err(err) = fs::rename(&backup, &current_asar) {
            let _ = fs::rename(&old_loader, &current_asar);
            return Err(format!("Falha ao restaurar app.asar original: {err}"));
        }
        let _ = fs::remove_file(&old_loader);
    } else {
        fs::rename(&backup, &current_asar)
            .map_err(|e| format!("Falha ao restaurar app.asar original: {e}"))?;
    }

    Ok(true)
}

fn collect_phoenix_helpers(dir: &Path) -> (Vec<PathBuf>, bool) {
    let mut helpers = Vec::new();
    let media = dir.join("discord_media.exe");
    let has_media = media.is_file();
    if has_media {
        helpers.push(media);
    }
    let sys_helper = dir.join("DiscordSystemHelper.exe");
    if sys_helper.is_file() {
        helpers.push(sys_helper);
    }
    (helpers, has_media)
}

fn extract_phoenix_version_from_path(dir: &Path) -> String {
    let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    if let Some(rest) = name.strip_prefix("phoenix-") {
        return rest.to_owned();
    }
    for token in name.split('-') {
        if token.chars().filter(|c| *c == '.').count() >= 2 && parse_version_parts(token).is_some()
        {
            return token.to_owned();
        }
    }
    "standalone".to_owned()
}

pub fn discover_installations_with_running(
    local_app_data: &Path,
    custom_phoenix_exe: Option<&Path>,
    running_paths: &[PathBuf],
) -> Vec<DiscordInstallation> {
    let mut found = Vec::new();
    let mut seen_dirs = BTreeSet::new();
    let running_keys: Vec<String> = running_paths
        .iter()
        .map(|p| normalized_path_key(p))
        .collect();

    // 1. Normal Electron channels (Stable, PTB, Canary) + Official Discord Phoenix under %LOCALAPPDATA%\Discord\phoenix-*
    for (folder, exe_name, kind) in [
        ("Discord", "Discord.exe", DiscordKind::NormalStable),
        ("DiscordPTB", "DiscordPTB.exe", DiscordKind::NormalPtb),
        (
            "DiscordCanary",
            "DiscordCanary.exe",
            DiscordKind::NormalCanary,
        ),
    ] {
        let root = local_app_data.join(folder);
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        let mut candidates: Vec<(Vec<u32>, String, PathBuf)> = Vec::new();
        let mut phoenix_candidates: Vec<(Vec<u32>, String, PathBuf)> = Vec::new();
        let scan_phoenix = kind == DiscordKind::NormalStable;

        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if let Some(rest) = name.strip_prefix("app-") {
                let Some(parts) = parse_version_parts(name) else {
                    continue;
                };
                let path = entry.path();
                let exe = path.join(exe_name);
                if exe.is_file() && has_electron_runtime_files(&path) {
                    candidates.push((parts, rest.to_owned(), path));
                }
            } else if scan_phoenix && let Some(rest) = name.strip_prefix("phoenix-") {
                let Some(parts) = parse_version_parts(name) else {
                    continue;
                };
                let path = entry.path();
                if path.join("Discord.exe").is_file() {
                    phoenix_candidates.push((parts, rest.to_owned(), path));
                }
            }
        }
        candidates.sort_by(|a, b| compare_versions_desc(&a.0, &b.0));
        if let Some((_, version, dir)) = candidates.first().cloned() {
            let exe = dir.join(exe_name);
            let mut helpers = Vec::new();
            let updater = root.join("Update.exe");
            if updater.is_file() {
                helpers.push(updater);
            }
            let res_dir = dir.join("resources");
            let has_res_dir = res_dir.is_dir();
            let legacy = has_res_dir && has_legacy_asar_in_resources(&res_dir);
            let mut running = is_exe_running(&dir, &exe, &running_keys);
            for (_, _, old_dir) in candidates.iter().skip(1) {
                let old_exe = old_dir.join(exe_name);
                if is_exe_running(old_dir, &old_exe, &running_keys) {
                    running = true;
                }
                helpers.push(old_exe);
            }
            seen_dirs.insert(normalized_path_key(&dir));
            found.push(DiscordInstallation {
                kind,
                version,
                install_dir: dir,
                executable: exe,
                helper_exes: helpers,
                has_media_exe: false,
                has_legacy_asar_patch: legacy,
                resources_dir: has_res_dir.then_some(res_dir),
                running,
            });
        }
        if scan_phoenix {
            phoenix_candidates.sort_by(|a, b| compare_versions_desc(&a.0, &b.0));
            if let Some((_, version, dir)) = phoenix_candidates.first().cloned() {
                let exe = dir.join("Discord.exe");
                let (mut helpers, has_media_exe) = collect_phoenix_helpers(&dir);
                let mut running = is_exe_running(&dir, &exe, &running_keys);
                for (_, _, old_dir) in phoenix_candidates.iter().skip(1) {
                    let old_exe = old_dir.join("Discord.exe");
                    if is_exe_running(old_dir, &old_exe, &running_keys) {
                        running = true;
                    }
                    helpers.push(old_exe);
                }
                seen_dirs.insert(normalized_path_key(&dir));
                found.push(DiscordInstallation {
                    kind: DiscordKind::PhoenixOfficial,
                    version,
                    install_dir: dir,
                    executable: exe,
                    helper_exes: helpers,
                    has_media_exe,
                    has_legacy_asar_patch: false,
                    resources_dir: None,
                    running,
                });
            }
        }
    }

    // 2. Standalone / Sunbird DiscordPhoenix under %LOCALAPPDATA%\DiscordPhoenix
    let phoenix_root = local_app_data.join("DiscordPhoenix");
    if phoenix_root.is_dir() {
        let mut dirs_to_check = vec![phoenix_root.clone()];
        let app_sub = phoenix_root.join("app");
        let mut seen_check = BTreeSet::new();
        seen_check.insert(normalized_path_key(&phoenix_root));
        if app_sub.is_dir() && seen_check.insert(normalized_path_key(&app_sub)) {
            dirs_to_check.push(app_sub);
        }
        if let Ok(entries) = fs::read_dir(&phoenix_root) {
            for entry in entries.flatten() {
                if let Ok(ft) = entry.file_type()
                    && ft.is_dir()
                {
                    let p = entry.path();
                    if seen_check.insert(normalized_path_key(&p)) {
                        dirs_to_check.push(p);
                    }
                }
            }
        }
        for dir in dirs_to_check {
            if seen_dirs.contains(&normalized_path_key(&dir)) {
                continue;
            }
            for exe_name in ["DiscordDevelopment.exe", "Discord.exe"] {
                let exe = dir.join(exe_name);
                if exe.is_file() {
                    let (helpers, has_media_exe) = collect_phoenix_helpers(&dir);
                    let running = is_exe_running(&dir, &exe, &running_keys);
                    seen_dirs.insert(normalized_path_key(&dir));
                    found.push(DiscordInstallation {
                        kind: DiscordKind::PhoenixStandalone,
                        version: extract_phoenix_version_from_path(&dir),
                        install_dir: dir.clone(),
                        executable: exe,
                        helper_exes: helpers,
                        has_media_exe,
                        has_legacy_asar_patch: false,
                        resources_dir: None,
                        running,
                    });
                    break;
                }
            }
        }
    }

    // 3. Running portable / patched Phoenix processes (e.g., DiscordDevelopment.exe)
    for proc_path in running_paths {
        let Some(fname) = proc_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(dir) = proc_path.parent() else {
            continue;
        };
        let dir_key = normalized_path_key(dir);
        if seen_dirs.contains(&dir_key) {
            continue;
        }
        let is_phoenix_dev = fname.eq_ignore_ascii_case("DiscordDevelopment.exe");
        let is_phoenix_with_media = (fname.eq_ignore_ascii_case("Discord.exe")
            || fname.eq_ignore_ascii_case("discord_media.exe"))
            && dir.join("discord_media.exe").is_file();

        if is_phoenix_dev || is_phoenix_with_media {
            let main_exe = if fname.eq_ignore_ascii_case("discord_media.exe") {
                let dev_exe = dir.join("DiscordDevelopment.exe");
                if dev_exe.is_file() {
                    dev_exe
                } else {
                    let disc_exe = dir.join("Discord.exe");
                    if disc_exe.is_file() {
                        disc_exe
                    } else {
                        proc_path.clone()
                    }
                }
            } else {
                proc_path.clone()
            };
            if main_exe.is_file() {
                let (helpers, has_media_exe) = collect_phoenix_helpers(dir);
                seen_dirs.insert(dir_key);
                found.push(DiscordInstallation {
                    kind: DiscordKind::PhoenixStandalone,
                    version: extract_phoenix_version_from_path(dir),
                    install_dir: dir.to_path_buf(),
                    executable: main_exe,
                    helper_exes: helpers,
                    has_media_exe,
                    has_legacy_asar_patch: false,
                    resources_dir: None,
                    running: true,
                });
            }
        }
    }

    // 4. Explicitly configured custom Phoenix executable
    if let Some(custom) = custom_phoenix_exe
        && custom.is_file()
        && let Some(dir) = custom.parent()
    {
        let dir_key = normalized_path_key(dir);
        if !seen_dirs.contains(&dir_key) {
            let (helpers, has_media_exe) = collect_phoenix_helpers(dir);
            let running = is_exe_running(dir, custom, &running_keys);
            seen_dirs.insert(dir_key);
            found.push(DiscordInstallation {
                kind: DiscordKind::PhoenixCustom,
                version: extract_phoenix_version_from_path(dir),
                install_dir: dir.to_path_buf(),
                executable: custom.to_path_buf(),
                helper_exes: helpers,
                has_media_exe,
                has_legacy_asar_patch: false,
                resources_dir: None,
                running,
            });
        }
    }

    found
}

pub fn discover_installations(
    local_app_data: &Path,
    custom_phoenix_exe: Option<&Path>,
) -> Vec<DiscordInstallation> {
    let custom_name = custom_phoenix_exe
        .and_then(Path::file_name)
        .and_then(|n| n.to_str());
    let running = enumerate_discord_process_paths(custom_name);
    discover_installations_with_running(local_app_data, custom_phoenix_exe, &running)
}

/// Discovers installed Discord clients and stops matching processes in a single enumeration pass.
pub fn discover_and_stop_selected(
    local_app_data: &Path,
    custom_phoenix_exe: Option<&Path>,
    mode: TargetMode,
) -> (Vec<DiscordInstallation>, Vec<PathBuf>) {
    let installs = discover_installations(local_app_data, custom_phoenix_exe);
    let relaunch = stop_selected_processes_with_cooldown(mode, &installs, 80);
    (installs, relaunch)
}

pub fn collect_routing_targets(
    mode: TargetMode,
    installs: &[DiscordInstallation],
) -> RoutingTargets {
    let mut paths = BTreeSet::new();
    let mut regexes = BTreeSet::new();
    let mut names = BTreeSet::new();

    let include_normal = matches!(mode, TargetMode::Normal | TargetMode::Both);
    let include_phoenix = matches!(mode, TargetMode::Phoenix | TargetMode::Both);

    let has_phoenix_discord_exe = installs.iter().any(|inst| {
        inst.kind.is_phoenix()
            && inst
                .executable
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("Discord.exe"))
    });

    for inst in installs {
        let is_phoenix = inst.kind.is_phoenix();
        let selected = (is_phoenix && include_phoenix) || (!is_phoenix && include_normal);
        if !selected {
            continue;
        }
        paths.insert(inst.executable.to_string_lossy().into_owned());
        for helper in &inst.helper_exes {
            paths.insert(helper.to_string_lossy().into_owned());
        }
    }

    if include_normal {
        regexes.insert(
            r"(?i).*\\AppData\\Local\\Discord(PTB|Canary)?\\app-[^\\]+\\Discord(PTB|Canary)?\.exe$"
                .to_owned(),
        );
        regexes.insert(r"(?i).*\\AppData\\Local\\Discord(PTB|Canary)?\\Update\.exe$".to_owned());
        names.insert("DiscordPTB.exe".to_owned());
        names.insert("DiscordCanary.exe".to_owned());
        if matches!(mode, TargetMode::Normal) && !has_phoenix_discord_exe {
            // Only fall back to bare Discord.exe if no Phoenix conflict was found
            names.insert("Discord.exe".to_owned());
        }
    }

    if include_phoenix {
        regexes.insert(
            r"(?i).*\\AppData\\Local\\Discord\\phoenix-[^\\]+\\(Discord|discord_media|DiscordSystemHelper)\.exe$"
                .to_owned(),
        );
        names.insert("DiscordDevelopment.exe".to_owned());
        names.insert("discord_media.exe".to_owned());
    }

    if matches!(mode, TargetMode::Both) {
        names.insert("Discord.exe".to_owned());
        names.insert("DiscordSystemHelper.exe".to_owned());
    }

    RoutingTargets {
        process_paths: paths.into_iter().collect(),
        process_path_regex: regexes.into_iter().collect(),
        process_names: names.into_iter().collect(),
    }
}

pub fn selected_installations(
    mode: TargetMode,
    installs: &[DiscordInstallation],
) -> Vec<&DiscordInstallation> {
    installs
        .iter()
        .filter(|inst| match mode {
            TargetMode::Normal => !inst.kind.is_phoenix(),
            TargetMode::Phoenix => inst.kind.is_phoenix(),
            TargetMode::Both => true,
        })
        .collect()
}

fn is_discord_process_name(name: &str, custom_exe_name: Option<&str>) -> bool {
    matches_any_ascii_ci(
        name,
        &[
            "discord.exe",
            "discordptb.exe",
            "discordcanary.exe",
            "discorddevelopment.exe",
            "discord_media.exe",
            "discordsystemhelper.exe",
            "update.exe",
            "updater_bootstrap.exe",
            "updater_launcher.exe",
        ],
    ) || custom_exe_name.is_some_and(|c| name.eq_ignore_ascii_case(c))
}

fn matches_any_ascii_ci(name: &str, targets: &[&str]) -> bool {
    targets.iter().any(|t| name.eq_ignore_ascii_case(t))
}

#[cfg(windows)]
fn entry_exe_name(sz_exe_file: &[u16]) -> String {
    let end = sz_exe_file
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(sz_exe_file.len());
    String::from_utf16_lossy(&sz_exe_file[..end])
}

#[cfg(windows)]
fn utf16_eq_ascii_ci(units: &[u16], target: &str) -> bool {
    let bytes = target.as_bytes();
    if units.len() != bytes.len() {
        return false;
    }
    units
        .iter()
        .zip(bytes.iter())
        .all(|(&u, &b)| u <= 0x7F && (u as u8).eq_ignore_ascii_case(&b))
}

#[cfg(windows)]
fn is_discord_process_name_utf16(units: &[u16], custom_exe_name: Option<&str>) -> bool {
    const TARGETS: &[&str] = &[
        "discord.exe",
        "discordptb.exe",
        "discordcanary.exe",
        "discorddevelopment.exe",
        "discord_media.exe",
        "discordsystemhelper.exe",
        "update.exe",
        "updater_bootstrap.exe",
        "updater_launcher.exe",
    ];
    TARGETS.iter().any(|t| utf16_eq_ascii_ci(units, t))
        || custom_exe_name.is_some_and(|c| {
            if c.is_ascii() {
                utf16_eq_ascii_ci(units, c)
            } else {
                String::from_utf16_lossy(units).eq_ignore_ascii_case(c)
            }
        })
}

#[cfg(windows)]
fn nt_query_process_buf(mut f: impl FnMut(&[u8])) -> bool {
    use core::ffi::c_void;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    type NtQueryFn = unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(lpmodulename: *const u16) -> *mut c_void;
        fn GetProcAddress(hmodule: *mut c_void, lpprocname: *const u8) -> *mut c_void;
    }

    static FN: OnceLock<Option<NtQueryFn>> = OnceLock::new();
    let Some(nt_query) = *FN.get_or_init(|| {
        let name_w: [u16; 10] = [
            b'n' as u16,
            b't' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            b'.' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            0,
        ];
        let hmod = unsafe { GetModuleHandleW(name_w.as_ptr()) };
        if hmod.is_null() {
            return None;
        }
        let proc = unsafe { GetProcAddress(hmod, c"NtQuerySystemInformation".as_ptr().cast()) };
        if proc.is_null() {
            return None;
        }
        Some(unsafe { core::mem::transmute::<*mut c_void, NtQueryFn>(proc) })
    }) else {
        return false;
    };

    const SYSTEM_PROCESS_INFORMATION: u32 = 5;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    const MIN_CAP: usize = 128 * 1024;
    const MAX_CACHED_CAP: usize = 4 * 1024 * 1024;
    static LAST_PROC_BUF_CAP: AtomicUsize = AtomicUsize::new(256 * 1024);

    let mut cap = LAST_PROC_BUF_CAP
        .load(Ordering::Acquire)
        .clamp(MIN_CAP, MAX_CACHED_CAP);
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..6 {
        buf.resize(cap, 0);
        let mut needed: u32 = 0;
        let status = unsafe {
            nt_query(
                SYSTEM_PROCESS_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut needed,
            )
        };
        if status >= 0 {
            let next_hint = (needed as usize)
                .saturating_add(32 * 1024)
                .clamp(MIN_CAP, MAX_CACHED_CAP);
            LAST_PROC_BUF_CAP.store(next_hint, Ordering::Release);
            let _ = core::mem::size_of::<UnicodeString>();
            f(&buf);
            return true;
        }
        if status != STATUS_INFO_LENGTH_MISMATCH {
            return false;
        }
        cap = (needed as usize)
            .max(cap.saturating_mul(2))
            .saturating_add(64 * 1024);
        if cap > 16 * 1024 * 1024 {
            return false;
        }
    }
    false
}

#[cfg(windows)]
fn nt_list_processes() -> Option<Vec<(u32, u32, String)>> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[repr(C)]
    struct SystemProcessInfoHeader {
        next_entry_offset: u32,
        number_of_threads: u32,
        working_set_private_size: i64,
        hard_fault_count: u32,
        number_of_threads_high_watermark: u32,
        cycle_time: u64,
        create_time: i64,
        user_time: i64,
        kernel_time: i64,
        image_name: UnicodeString,
        base_priority: i32,
        unique_process_id: usize,
        inherited_from_unique_process_id: usize,
    }

    let mut out = Vec::with_capacity(64);
    let ok = nt_query_process_buf(|buf| {
        let mut offset = 0usize;
        while offset + core::mem::size_of::<SystemProcessInfoHeader>() <= buf.len() {
            let info = unsafe { &*(buf.as_ptr().add(offset) as *const SystemProcessInfoHeader) };
            let pid = info.unique_process_id as u32;
            let ppid = info.inherited_from_unique_process_id as u32;
            if pid > 4 {
                let name = if !info.image_name.buffer.is_null() && info.image_name.length > 0 {
                    let units = (info.image_name.length / 2) as usize;
                    let slice =
                        unsafe { core::slice::from_raw_parts(info.image_name.buffer, units) };
                    String::from_utf16_lossy(slice)
                } else {
                    String::new()
                };
                out.push((pid, ppid, name));
            }
            if info.next_entry_offset == 0 {
                break;
            }
            let next = offset.saturating_add(info.next_entry_offset as usize);
            if next <= offset || next >= buf.len() {
                break;
            }
            offset = next;
        }
    });
    ok.then_some(out)
}

#[cfg(windows)]
fn nt_list_filtered_pids(custom_exe_name: Option<&str>, filter_names: bool) -> Option<Vec<u32>> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[repr(C)]
    struct SystemProcessInfoHeader {
        next_entry_offset: u32,
        number_of_threads: u32,
        working_set_private_size: i64,
        hard_fault_count: u32,
        number_of_threads_high_watermark: u32,
        cycle_time: u64,
        create_time: i64,
        user_time: i64,
        kernel_time: i64,
        image_name: UnicodeString,
        base_priority: i32,
        unique_process_id: usize,
        inherited_from_unique_process_id: usize,
    }

    let mut out = Vec::with_capacity(if filter_names { 32 } else { 256 });
    let ok = nt_query_process_buf(|buf| {
        let mut offset = 0usize;
        while offset + core::mem::size_of::<SystemProcessInfoHeader>() <= buf.len() {
            let info = unsafe { &*(buf.as_ptr().add(offset) as *const SystemProcessInfoHeader) };
            let pid = info.unique_process_id as u32;
            if pid > 4 {
                if !filter_names {
                    out.push(pid);
                } else if !info.image_name.buffer.is_null() && info.image_name.length > 0 {
                    let units = (info.image_name.length / 2) as usize;
                    let slice =
                        unsafe { core::slice::from_raw_parts(info.image_name.buffer, units) };
                    if is_discord_process_name_utf16(slice, custom_exe_name) {
                        out.push(pid);
                    }
                }
            }
            if info.next_entry_offset == 0 {
                break;
            }
            let next = offset.saturating_add(info.next_entry_offset as usize);
            if next <= offset || next >= buf.len() {
                break;
            }
            offset = next;
        }
    });
    ok.then_some(out)
}

#[cfg(windows)]
fn toolhelp_list_processes() -> Vec<(u32, u32, String)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let mut out = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return out;
    }
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            if entry.th32ProcessID > 4 {
                out.push((
                    entry.th32ProcessID,
                    entry.th32ParentProcessID,
                    entry_exe_name(&entry.szExeFile),
                ));
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    out
}

#[cfg(windows)]
fn list_processes() -> Vec<(u32, u32, String)> {
    nt_list_processes().unwrap_or_else(toolhelp_list_processes)
}

#[cfg(windows)]
fn enumerate_process_paths_filtered(
    custom_exe_name: Option<&str>,
    filter_names: bool,
) -> Vec<PathBuf> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    let pids = nt_list_filtered_pids(custom_exe_name, filter_names).unwrap_or_else(|| {
        let procs = toolhelp_list_processes();
        procs
            .into_iter()
            .filter_map(|(pid, _, name)| {
                (!filter_names || is_discord_process_name(&name, custom_exe_name)).then_some(pid)
            })
            .collect()
    });

    let mut out = Vec::new();
    for pid in pids {
        let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if !proc_handle.is_null() {
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok =
                unsafe { QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len) };
            unsafe { CloseHandle(proc_handle) };
            if ok != 0 && len > 0 {
                out.push(PathBuf::from(String::from_utf16_lossy(
                    &buf[..len as usize],
                )));
            }
        }
    }
    out
}

#[cfg(windows)]
fn enumerate_discord_process_paths(custom_exe_name: Option<&str>) -> Vec<PathBuf> {
    enumerate_process_paths_filtered(custom_exe_name, true)
}

#[cfg(windows)]
pub fn enumerate_running_process_paths() -> Vec<PathBuf> {
    enumerate_process_paths_filtered(None, false)
}

#[cfg(not(windows))]
fn enumerate_discord_process_paths(_custom_exe_name: Option<&str>) -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn enumerate_running_process_paths() -> Vec<PathBuf> {
    Vec::new()
}

fn is_versioned_discord_dir_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("app-") || lower.starts_with("phoenix-")
}

fn build_dir_prefixes(selected: &[&DiscordInstallation]) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_dir = |dir: &Path, main_exe: &Path| {
        let mut dir_key = normalized_path_key(dir);
        if !dir_key.ends_with('\\') {
            dir_key.push('\\');
        }
        if seen.insert(dir_key.clone()) {
            out.push((dir_key, main_exe.to_path_buf()));
        }
    };
    for inst in selected {
        push_dir(&inst.install_dir, &inst.executable);
        for helper in &inst.helper_exes {
            if let Some(parent) = helper.parent()
                && let Some(dir_name) = parent.file_name().and_then(|n| n.to_str())
                && is_versioned_discord_dir_name(dir_name)
            {
                push_dir(parent, &inst.executable);
            }
        }
    }
    out
}

#[cfg(any(windows, test))]
fn build_exact_helper_paths(selected: &[&DiscordInstallation]) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for inst in selected {
        for helper in &inst.helper_exes {
            let key = normalized_path_key(helper);
            if seen.insert(key.clone()) {
                out.push((key, inst.executable.clone()));
            }
        }
    }
    out
}

fn match_dir_prefix<'a>(
    process_path: &Path,
    dir_prefixes: &'a [(String, PathBuf)],
) -> Option<&'a PathBuf> {
    let key = normalized_path_key(process_path);
    dir_prefixes
        .iter()
        .find(|(dir_prefix, _)| key.starts_with(dir_prefix.as_str()))
        .map(|(_, main_exe)| main_exe)
}

#[cfg(any(windows, test))]
fn match_target_process<'a>(
    process_path: &Path,
    dir_prefixes: &'a [(String, PathBuf)],
    exact_helpers: &'a [(String, PathBuf)],
) -> Option<&'a PathBuf> {
    if let Some(main_exe) = match_dir_prefix(process_path, dir_prefixes) {
        return Some(main_exe);
    }
    let key = normalized_path_key(process_path);
    exact_helpers
        .iter()
        .find(|(helper_key, _)| key == helper_key.as_str())
        .map(|(_, main_exe)| main_exe)
}

fn resolve_relaunch_executable(exe: &Path) -> Option<PathBuf> {
    if exe.is_file() {
        return Some(exe.to_path_buf());
    }
    let fname = exe.file_name()?;
    let parent = exe.parent()?;
    let parent_name = parent.file_name()?.to_str()?;
    let prefix = if parent_name.len() >= 4 && parent_name[..4].eq_ignore_ascii_case("app-") {
        "app-"
    } else if parent_name.len() >= 8 && parent_name[..8].eq_ignore_ascii_case("phoenix-") {
        "phoenix-"
    } else {
        return None;
    };
    let root = parent.parent()?;
    let mut candidates: Vec<(Vec<u32>, PathBuf)> = Vec::new();
    for entry in fs::read_dir(root).ok()?.flatten() {
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let dir_name = entry.file_name();
        let Some(name_str) = dir_name.to_str() else {
            continue;
        };
        if name_str.len() < prefix.len() || !name_str[..prefix.len()].eq_ignore_ascii_case(prefix) {
            continue;
        }
        let Some(parts) = parse_version_parts(name_str) else {
            continue;
        };
        let candidate = entry.path().join(fname);
        if candidate.is_file() {
            candidates.push((parts, candidate));
        }
    }
    candidates.sort_by(|a, b| compare_versions_desc(&a.0, &b.0));
    candidates.into_iter().next().map(|(_, p)| p)
}

pub fn stop_selected_processes(mode: TargetMode, installs: &[DiscordInstallation]) -> Vec<PathBuf> {
    stop_selected_processes_with_cooldown(mode, installs, 80)
}

#[cfg(windows)]
pub fn stop_selected_processes_with_cooldown(
    mode: TargetMode,
    installs: &[DiscordInstallation],
    cooldown_ms: u64,
) -> Vec<PathBuf> {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        QueryFullProcessImageNameW, TerminateProcess, WaitForMultipleObjects,
    };

    let selected = selected_installations(mode, installs);
    if selected.is_empty() {
        return Vec::new();
    }

    let dir_prefixes = build_dir_prefixes(&selected);
    let exact_helpers = build_exact_helper_paths(&selected);
    let custom_name = selected
        .iter()
        .find(|i| i.kind == DiscordKind::PhoenixCustom)
        .and_then(|i| i.executable.file_name())
        .and_then(|n| n.to_str());

    let mut to_relaunch = Vec::new();
    let mut seen_relaunch = BTreeSet::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2000);
    let mut any_wait_incomplete = false;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const MAX_WAIT_HANDLES: usize = 64;

    // Up to 2 passes terminating root/parent processes first so Electron cannot respawn children.
    for pass in 0..2 {
        let procs = list_processes();
        let mut matched: Vec<(u32, u32, PathBuf)> = Vec::new();
        for (pid, ppid, name) in procs {
            if !is_discord_process_name(&name, custom_name) {
                continue;
            }
            let query_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !query_handle.is_null() {
                let mut buf = [0u16; 1024];
                let mut len = buf.len() as u32;
                let ok = unsafe {
                    QueryFullProcessImageNameW(query_handle, 0, buf.as_mut_ptr(), &mut len)
                };
                unsafe { CloseHandle(query_handle) };
                if ok != 0 && len > 0 {
                    let path = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
                    if let Some(main_exe) =
                        match_target_process(&path, &dir_prefixes, &exact_helpers)
                    {
                        matched.push((pid, ppid, main_exe.clone()));
                    }
                }
            }
        }
        if matched.is_empty() {
            break;
        }

        let matched_pids: BTreeSet<u32> = matched.iter().map(|(pid, _, _)| *pid).collect();
        matched.sort_by_key(|(_, ppid, _)| usize::from(matched_pids.contains(ppid)));

        let mut handles_to_wait = Vec::with_capacity(matched.len());
        for (pid, _, main_exe) in matched {
            let term_handle = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
                    0,
                    pid,
                )
            };
            if !term_handle.is_null() {
                let terminated = unsafe { TerminateProcess(term_handle, 0) } != 0;
                if terminated {
                    let main_key = normalized_path_key(&main_exe);
                    if seen_relaunch.insert(main_key) {
                        to_relaunch.push(main_exe);
                    }
                    handles_to_wait.push(term_handle);
                } else {
                    // Record for relaunch only if the process already exited during terminate.
                    let mut exit_code = 0u32;
                    let exited = unsafe {
                        windows_sys::Win32::System::Threading::GetExitCodeProcess(
                            term_handle,
                            &mut exit_code,
                        ) != 0
                            && exit_code != windows_sys::Win32::Foundation::STILL_ACTIVE as u32
                    };
                    if exited {
                        let main_key = normalized_path_key(&main_exe);
                        if seen_relaunch.insert(main_key) {
                            to_relaunch.push(main_exe);
                        }
                    }
                    unsafe { CloseHandle(term_handle) };
                }
            }
        }

        let mut pass_incomplete = false;
        for chunk in handles_to_wait.chunks(MAX_WAIT_HANDLES) {
            let remaining_ms = deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_millis() as u32;
            if remaining_ms == 0 {
                pass_incomplete = true;
                break;
            }
            let rc = unsafe {
                WaitForMultipleObjects(chunk.len() as u32, chunk.as_ptr(), 1, remaining_ms)
            };
            if rc != WAIT_OBJECT_0 {
                pass_incomplete = true;
            }
        }
        for handle in handles_to_wait {
            unsafe { CloseHandle(handle) };
        }
        if pass_incomplete {
            any_wait_incomplete = true;
        }
        if pass == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
    }

    if !to_relaunch.is_empty() {
        let wait_ms = if any_wait_incomplete {
            cooldown_ms.max(150)
        } else {
            cooldown_ms
        };
        if wait_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(wait_ms));
        }
    }

    to_relaunch
}

#[cfg(not(windows))]
pub fn stop_selected_processes_with_cooldown(
    _mode: TargetMode,
    _installs: &[DiscordInstallation],
    _cooldown_ms: u64,
) -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(windows)]
pub fn relaunch_executables(exes: &[PathBuf]) {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;

    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    let _spawn_guard = crate::settings::enter_normal_priority_for_spawn();

    let mut shell_fallback: Vec<PathBuf> = Vec::new();
    for raw_exe in exes {
        let Some(exe) = resolve_relaunch_executable(raw_exe) else {
            continue;
        };
        let mut cmd = std::process::Command::new(&exe);
        if let Some(dir) = exe.parent() {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
        if cmd.spawn().is_err() {
            shell_fallback.push(exe);
        }
    }

    if shell_fallback.is_empty() {
        return;
    }

    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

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

    let op_w: Vec<u16> = "open\0".encode_utf16().collect();
    for exe in shell_fallback {
        let exe_w: Vec<u16> = exe
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let dir_w: Option<Vec<u16>> = exe.parent().map(|dir| {
            dir.to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect()
        });
        let dir_ptr = dir_w.as_ref().map_or(std::ptr::null(), |buf| buf.as_ptr());

        let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
        sei.lpVerb = op_w.as_ptr();
        sei.lpFile = exe_w.as_ptr();
        sei.lpDirectory = dir_ptr;
        sei.nShow = SW_SHOWNORMAL;
        unsafe { ShellExecuteExW(&mut sei) };
    }
}

#[cfg(not(windows))]
pub fn relaunch_executables(exes: &[PathBuf]) {
    use std::process::Stdio;

    for raw_exe in exes {
        let Some(exe) = resolve_relaunch_executable(raw_exe) else {
            continue;
        };
        let mut cmd = std::process::Command::new(&exe);
        if let Some(dir) = exe.parent() {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = cmd.spawn();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("golive-discord-test-{label}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn create_file(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, b"stub").unwrap();
    }

    #[test]
    fn sorts_numeric_versions_and_isolates_normal_from_phoenix() {
        let root = make_temp_dir("dual");
        // Normal Discord with two versions + legacy backup
        create_file(&root.join("Discord/app-1.0.998/Discord.exe"));
        create_file(&root.join("Discord/app-1.0.998/icudtl.dat"));
        create_file(&root.join("Discord/app-1.0.998/resources.pak"));
        fs::create_dir_all(root.join("Discord/app-1.0.998/locales")).unwrap();

        create_file(&root.join("Discord/app-1.0.9273/Discord.exe"));
        create_file(&root.join("Discord/app-1.0.9273/icudtl.dat"));
        create_file(&root.join("Discord/app-1.0.9273/resources.pak"));
        fs::create_dir_all(root.join("Discord/app-1.0.9273/locales")).unwrap();
        create_file(&root.join("Discord/app-1.0.9273/resources/app.asar"));
        create_file(&root.join("Discord/app-1.0.9273/resources/app.golive-original.asar"));
        create_file(&root.join("Discord/Update.exe"));

        // Official Phoenix
        create_file(&root.join("Discord/phoenix-2.0.101321/Discord.exe"));
        create_file(&root.join("Discord/phoenix-2.0.101321/discord_media.exe"));
        create_file(&root.join("Discord/phoenix-2.0.101321/DiscordSystemHelper.exe"));

        // Portable patched Phoenix running from Downloads
        let portable_exe = root.join("Downloads/discord-phoenix-2.0.101686/DiscordDevelopment.exe");
        create_file(&portable_exe);
        create_file(&root.join("Downloads/discord-phoenix-2.0.101686/discord_media.exe"));

        let installs =
            discover_installations_with_running(&root, None, std::slice::from_ref(&portable_exe));

        let normal = installs
            .iter()
            .find(|i| i.kind == DiscordKind::NormalStable)
            .expect("should find normal discord");
        assert_eq!(normal.version, "1.0.9273");
        assert!(normal.has_legacy_asar_patch);

        let phoenix_official = installs
            .iter()
            .find(|i| i.kind == DiscordKind::PhoenixOfficial)
            .expect("should find official phoenix");
        assert_eq!(phoenix_official.version, "2.0.101321");
        assert!(phoenix_official.has_media_exe);

        let phoenix_portable = installs
            .iter()
            .find(|i| i.kind == DiscordKind::PhoenixStandalone)
            .expect("should find running portable phoenix");
        assert_eq!(phoenix_portable.version, "2.0.101686");
        assert!(phoenix_portable.running);

        // Normal-only mode MUST NOT include bare "Discord.exe" in process_names or Phoenix paths
        let normal_targets = collect_routing_targets(TargetMode::Normal, &installs);
        assert!(
            !normal_targets
                .process_names
                .iter()
                .any(|n| n == "Discord.exe")
        );
        assert!(
            !normal_targets
                .process_paths
                .iter()
                .any(|p| p.contains("phoenix-2.0.101321") || p.contains("DiscordDevelopment"))
        );
        assert!(
            normal_targets
                .process_paths
                .iter()
                .any(|p| p.contains("1.0.9273"))
        );

        // Phoenix-only mode MUST include Phoenix paths + DiscordDevelopment.exe + discord_media.exe, and NOT Normal Discord.exe
        let phoenix_targets = collect_routing_targets(TargetMode::Phoenix, &installs);
        assert!(
            !phoenix_targets
                .process_names
                .iter()
                .any(|n| n == "Discord.exe")
        );
        assert!(
            !phoenix_targets
                .process_paths
                .iter()
                .any(|p| p.contains("1.0.9273"))
        );
        assert!(
            phoenix_targets
                .process_names
                .iter()
                .any(|n| n == "DiscordDevelopment.exe")
        );
        assert!(
            phoenix_targets
                .process_names
                .iter()
                .any(|n| n == "discord_media.exe")
        );

        // Restores legacy v0.2 asar patch cleanly
        let res_dir = normal.resources_dir.as_ref().unwrap();
        assert!(restore_legacy_asar_patch(res_dir).unwrap());
        assert!(!has_legacy_asar_in_resources(res_dir));
        assert!(res_dir.join("app.asar").is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dir_prefix_matches_helpers_without_matching_siblings() {
        let install_dir = PathBuf::from(r"C:\Apps\discord-phoenix-2.0.101686-win-x64");
        let main_exe = install_dir.join("DiscordDevelopment.exe");
        let inst = DiscordInstallation {
            kind: DiscordKind::PhoenixStandalone,
            version: "2.0.101686".to_owned(),
            install_dir: install_dir.clone(),
            executable: main_exe.clone(),
            helper_exes: vec![install_dir.join("discord_media.exe")],
            has_media_exe: true,
            has_legacy_asar_patch: false,
            resources_dir: None,
            running: true,
        };
        let selected = [(&inst)];
        let prefixes = build_dir_prefixes(&selected);

        assert_eq!(match_dir_prefix(&main_exe, &prefixes), Some(&main_exe));
        assert_eq!(
            match_dir_prefix(&install_dir.join("discord_media.exe"), &prefixes),
            Some(&main_exe)
        );
        assert_eq!(
            match_dir_prefix(
                &install_dir.join("Discord Development Helper (Crash Handler).exe"),
                &prefixes
            ),
            Some(&main_exe)
        );
        assert_eq!(
            match_dir_prefix(
                Path::new(r"c:/apps/discord-phoenix-2.0.101686-win-x64/sub/helper.exe"),
                &prefixes
            ),
            Some(&main_exe)
        );
        assert_eq!(
            match_dir_prefix(
                Path::new(r"C:\Apps\discord-phoenix-2.0.101686-win-x64-old\DiscordDevelopment.exe"),
                &prefixes
            ),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn stop_selected_processes_returns_promptly_when_nothing_matches() {
        let dir = make_temp_dir("stop-prompt");
        let inst = DiscordInstallation {
            kind: DiscordKind::PhoenixStandalone,
            version: "2.0.101686".to_owned(),
            install_dir: dir.clone(),
            executable: dir.join("DiscordDevelopment.exe"),
            helper_exes: Vec::new(),
            has_media_exe: false,
            has_legacy_asar_patch: false,
            resources_dir: None,
            running: false,
        };
        let start = std::time::Instant::now();
        let stopped = stop_selected_processes(TargetMode::Phoenix, &[inst]);
        assert!(stopped.is_empty());
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn staged_update_detects_older_running_version_and_matches_both_dirs() {
        let root = make_temp_dir("staged-update");
        let old_exe = root.join("Discord/app-1.0.9273/Discord.exe");
        let new_exe = root.join("Discord/app-1.0.9275/Discord.exe");
        let update_exe = root.join("Discord/Update.exe");
        let phoenix_exe = root.join("Discord/phoenix-2.0.101321/Discord.exe");

        create_file(&old_exe);
        create_file(&root.join("Discord/app-1.0.9273/icudtl.dat"));
        create_file(&root.join("Discord/app-1.0.9273/resources.pak"));
        fs::create_dir_all(root.join("Discord/app-1.0.9273/locales")).unwrap();

        create_file(&new_exe);
        create_file(&root.join("Discord/app-1.0.9275/icudtl.dat"));
        create_file(&root.join("Discord/app-1.0.9275/resources.pak"));
        fs::create_dir_all(root.join("Discord/app-1.0.9275/locales")).unwrap();
        create_file(&update_exe);
        create_file(&phoenix_exe);

        let installs =
            discover_installations_with_running(&root, None, std::slice::from_ref(&old_exe));
        let normal = installs
            .iter()
            .find(|i| i.kind == DiscordKind::NormalStable)
            .expect("normal discord");
        assert_eq!(normal.version, "1.0.9275");
        assert!(normal.running);
        assert!(normal.helper_exes.contains(&old_exe));

        let selected = vec![normal];
        let prefixes = build_dir_prefixes(&selected);
        let helpers = build_exact_helper_paths(&selected);
        assert_eq!(
            match_target_process(&old_exe, &prefixes, &helpers),
            Some(&new_exe)
        );
        assert_eq!(
            match_target_process(&new_exe, &prefixes, &helpers),
            Some(&new_exe)
        );
        assert_eq!(
            match_target_process(&update_exe, &prefixes, &helpers),
            Some(&new_exe)
        );
        assert_eq!(
            match_target_process(&phoenix_exe, &prefixes, &helpers),
            None
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn normal_targets_include_bare_discord_exe_only_without_phoenix_conflict() {
        let root = make_temp_dir("normal-bare");
        let normal_exe = root.join("Discord/app-1.0.9275/Discord.exe");
        create_file(&normal_exe);
        create_file(&root.join("Discord/app-1.0.9275/icudtl.dat"));
        create_file(&root.join("Discord/app-1.0.9275/resources.pak"));
        fs::create_dir_all(root.join("Discord/app-1.0.9275/locales")).unwrap();

        let installs_no_phoenix = discover_installations_with_running(&root, None, &[]);
        let targets_no_phoenix = collect_routing_targets(TargetMode::Normal, &installs_no_phoenix);
        assert!(
            targets_no_phoenix
                .process_names
                .iter()
                .any(|n| n == "Discord.exe")
        );

        create_file(&root.join("Discord/phoenix-2.0.101321/Discord.exe"));
        let installs_with_phoenix = discover_installations_with_running(&root, None, &[]);
        let targets_with_phoenix =
            collect_routing_targets(TargetMode::Normal, &installs_with_phoenix);
        assert!(
            !targets_with_phoenix
                .process_names
                .iter()
                .any(|n| n == "Discord.exe")
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_relaunch_executable_falls_back_to_newest_version() {
        let root = make_temp_dir("relaunch-fb");
        let old_exe = root.join("Discord/app-1.0.9273/Discord.exe");
        let new_exe = root.join("Discord/app-1.0.9275/Discord.exe");
        create_file(&new_exe);
        assert_eq!(resolve_relaunch_executable(&old_exe), Some(new_exe));
        let _ = fs::remove_dir_all(&root);
    }
}
