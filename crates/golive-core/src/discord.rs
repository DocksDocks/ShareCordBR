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

fn is_exe_running(exe_dir: &Path, exe: &Path, running_paths: &[PathBuf]) -> bool {
    let exe_key = normalized_path_key(exe);
    let dir_key = normalized_path_key(exe_dir);
    running_paths.iter().any(|p| {
        let key = normalized_path_key(p);
        key == exe_key || key.starts_with(&format!("{dir_key}\\"))
    })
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

    // 1. Normal Electron channels (Stable, PTB, Canary)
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
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with("app-") {
                continue;
            }
            let Some(parts) = parse_version_parts(name) else {
                continue;
            };
            let exe = path.join(exe_name);
            if exe.is_file() && has_electron_runtime_files(&path) {
                candidates.push((parts, name.trim_start_matches("app-").to_owned(), path));
            }
        }
        candidates.sort_by(|a, b| compare_versions_desc(&a.0, &b.0));
        if let Some((_, version, dir)) = candidates.into_iter().next() {
            let exe = dir.join(exe_name);
            let mut helpers = Vec::new();
            let updater = root.join("Update.exe");
            if updater.is_file() {
                helpers.push(updater);
            }
            let res_dir = dir.join("resources");
            let legacy = res_dir.is_dir() && has_legacy_asar_in_resources(&res_dir);
            let running = is_exe_running(&dir, &exe, running_paths);
            seen_dirs.insert(normalized_path_key(&dir));
            found.push(DiscordInstallation {
                kind,
                version,
                install_dir: dir,
                executable: exe,
                helper_exes: helpers,
                has_media_exe: false,
                has_legacy_asar_patch: legacy,
                resources_dir: res_dir.is_dir().then_some(res_dir),
                running,
            });
        }
    }

    // 2. Official Discord Phoenix channel under %LOCALAPPDATA%\Discord\phoenix-*
    let official_root = local_app_data.join("Discord");
    if let Ok(entries) = fs::read_dir(&official_root) {
        let mut phoenix_candidates: Vec<(Vec<u32>, String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with("phoenix-") {
                continue;
            }
            let Some(parts) = parse_version_parts(name) else {
                continue;
            };
            let exe = path.join("Discord.exe");
            if exe.is_file() {
                phoenix_candidates.push((
                    parts,
                    name.trim_start_matches("phoenix-").to_owned(),
                    path,
                ));
            }
        }
        phoenix_candidates.sort_by(|a, b| compare_versions_desc(&a.0, &b.0));
        if let Some((_, version, dir)) = phoenix_candidates.into_iter().next() {
            let exe = dir.join("Discord.exe");
            let (helpers, has_media_exe) = collect_phoenix_helpers(&dir);
            let running = is_exe_running(&dir, &exe, running_paths);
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

    // 3. Standalone / Sunbird DiscordPhoenix under %LOCALAPPDATA%\DiscordPhoenix
    let phoenix_root = local_app_data.join("DiscordPhoenix");
    if phoenix_root.is_dir() {
        let mut dirs_to_check = vec![phoenix_root.clone(), phoenix_root.join("app")];
        if let Ok(entries) = fs::read_dir(&phoenix_root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    dirs_to_check.push(p);
                }
            }
        }
        for dir in dirs_to_check {
            if !dir.is_dir() || seen_dirs.contains(&normalized_path_key(&dir)) {
                continue;
            }
            for exe_name in ["DiscordDevelopment.exe", "Discord.exe"] {
                let exe = dir.join(exe_name);
                if exe.is_file() {
                    let (helpers, has_media_exe) = collect_phoenix_helpers(&dir);
                    let running = is_exe_running(&dir, &exe, running_paths);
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

    // 4. Running portable / patched Phoenix processes (e.g., DiscordDevelopment.exe)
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
                if dir.join("DiscordDevelopment.exe").is_file() {
                    dir.join("DiscordDevelopment.exe")
                } else if dir.join("Discord.exe").is_file() {
                    dir.join("Discord.exe")
                } else {
                    proc_path.clone()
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

    // 5. Explicitly configured custom Phoenix executable
    if let Some(custom) = custom_phoenix_exe
        && custom.is_file()
        && let Some(dir) = custom.parent()
    {
        let dir_key = normalized_path_key(dir);
        if !seen_dirs.contains(&dir_key) {
            let (helpers, has_media_exe) = collect_phoenix_helpers(dir);
            let running = is_exe_running(dir, custom, running_paths);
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
    let running = enumerate_running_process_paths();
    discover_installations_with_running(local_app_data, custom_phoenix_exe, &running)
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

    let mut has_normal_discord_exe = false;
    let mut has_phoenix_discord_exe = false;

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
        if !is_phoenix
            && inst
                .executable
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("Discord.exe"))
        {
            has_normal_discord_exe = true;
        }
        if is_phoenix
            && inst
                .executable
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("Discord.exe"))
        {
            has_phoenix_discord_exe = true;
        }
    }

    if include_normal {
        regexes.insert(r"(?i).*\\AppData\\Local\\Discord\\app-[^\\]+\\Discord\.exe$".to_owned());
        regexes.insert(r"(?i).*\\AppData\\Local\\Discord(PTB|Canary)?\\Update\.exe$".to_owned());
        names.insert("DiscordPTB.exe".to_owned());
        names.insert("DiscordCanary.exe".to_owned());
        if !has_normal_discord_exe && matches!(mode, TargetMode::Normal) && !has_phoenix_discord_exe
        {
            // Only fall back to bare Discord.exe if no Phoenix conflict was found
            let any_phoenix_discord_exe = installs.iter().any(|i| {
                i.kind.is_phoenix()
                    && i.executable
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case("Discord.exe"))
            });
            if !any_phoenix_discord_exe {
                names.insert("Discord.exe".to_owned());
            }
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

#[cfg(windows)]
pub fn enumerate_running_process_paths() -> Vec<PathBuf> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    let mut out = Vec::new();
    // SAFETY: Win32 snapshot handle is checked against INVALID_HANDLE_VALUE and closed below.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return out;
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let pid = entry.th32ProcessID;
            if pid > 4 {
                let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                if !proc_handle.is_null() {
                    let mut buf = [0u16; 1024];
                    let mut len = buf.len() as u32;
                    let ok = unsafe {
                        QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len)
                    };
                    unsafe { CloseHandle(proc_handle) };
                    if ok != 0 && len > 0 {
                        let s = String::from_utf16_lossy(&buf[..len as usize]);
                        out.push(PathBuf::from(s));
                    }
                }
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }

    unsafe { CloseHandle(snap) };
    out
}

#[cfg(not(windows))]
pub fn enumerate_running_process_paths() -> Vec<PathBuf> {
    Vec::new()
}

fn build_dir_prefixes(selected: &[&DiscordInstallation]) -> Vec<(String, PathBuf)> {
    selected
        .iter()
        .map(|inst| {
            let mut dir_key = normalized_path_key(&inst.install_dir);
            if !dir_key.ends_with('\\') {
                dir_key.push('\\');
            }
            (dir_key, inst.executable.clone())
        })
        .collect()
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

#[cfg(windows)]
pub fn stop_selected_processes(mode: TargetMode, installs: &[DiscordInstallation]) -> Vec<PathBuf> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    };

    let selected = selected_installations(mode, installs);
    if selected.is_empty() {
        return Vec::new();
    }

    let dir_prefixes = build_dir_prefixes(&selected);

    let mut to_relaunch = Vec::new();
    let mut seen_relaunch = BTreeSet::new();

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return to_relaunch;
    }

    let mut pids_to_kill = Vec::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let pid = entry.th32ProcessID;
            if pid > 4 {
                let proc_handle = unsafe {
                    let h = OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
                        0,
                        pid,
                    );
                    if h.is_null() {
                        OpenProcess(
                            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                            0,
                            pid,
                        )
                    } else {
                        h
                    }
                };
                if !proc_handle.is_null() {
                    let mut kept_handle = false;
                    let mut buf = [0u16; 1024];
                    let mut len = buf.len() as u32;
                    let ok = unsafe {
                        QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len)
                    };
                    if ok != 0 && len > 0 {
                        let path = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
                        if let Some(main_exe) = match_dir_prefix(&path, &dir_prefixes) {
                            pids_to_kill.push(proc_handle);
                            kept_handle = true;
                            let main_key = normalized_path_key(main_exe);
                            if seen_relaunch.insert(main_key) {
                                to_relaunch.push(main_exe.clone());
                            }
                        }
                    }
                    if !kept_handle {
                        unsafe { CloseHandle(proc_handle) };
                    }
                }
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };

    for &handle in &pids_to_kill {
        unsafe {
            TerminateProcess(handle, 0);
        }
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2000);
    for handle in pids_to_kill.iter().copied() {
        let remaining_ms = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis() as u32;
        if remaining_ms > 0 {
            unsafe {
                WaitForSingleObject(handle, remaining_ms);
            }
        }
        unsafe {
            CloseHandle(handle);
        }
    }

    if !pids_to_kill.is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(400));
    }

    to_relaunch
}

#[cfg(not(windows))]
pub fn stop_selected_processes(
    _mode: TargetMode,
    _installs: &[DiscordInstallation],
) -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(windows)]
pub fn relaunch_executables(exes: &[PathBuf]) {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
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

    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const DETACHED_PROCESS: u32 = 0x0000_0008;

    let hr = unsafe {
        CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
    let _com = ComGuard(hr >= 0);

    let op_w: Vec<u16> = "open\0".encode_utf16().collect();
    for exe in exes {
        if !exe.is_file() {
            continue;
        }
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

        if unsafe { ShellExecuteExW(&mut sei) } == 0 {
            let mut cmd = std::process::Command::new(exe);
            if let Some(dir) = exe.parent() {
                cmd.current_dir(dir);
            }
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
            let _ = cmd.spawn();
        }
    }
}

#[cfg(not(windows))]
pub fn relaunch_executables(exes: &[PathBuf]) {
    use std::process::Stdio;

    for exe in exes {
        if !exe.is_file() {
            continue;
        }
        let mut cmd = std::process::Command::new(exe);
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
}
