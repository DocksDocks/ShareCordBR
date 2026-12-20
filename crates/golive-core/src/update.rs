use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const APP_RELEASES_API_HOST: &str = "api.github.com";
pub const APP_RELEASES_API_PATH: &str = "/repos/DocksDocks/ShareCordBR/releases/latest";
pub const APP_RELEASES_URL_PREFIX: &str = "https://github.com/DocksDocks/ShareCordBR/releases/";
pub const APP_RELEASE_ASSET_NAME: &str = "ShareCordBR.exe";
pub const APP_DOWNLOAD_URL_PREFIX: &str =
    "https://github.com/DocksDocks/ShareCordBR/releases/download/";
pub const MIN_UPDATE_EXE_BYTES: u64 = 1024 * 1024;
pub const MAX_UPDATE_EXE_BYTES: u64 = 256 * 1024 * 1024;

const APP_UPDATE_USER_AGENT: &str = concat!("ShareCordBR/", env!("CARGO_PKG_VERSION"));
const UPDATE_CACHE_FILE: &str = "update-cache.json";
const UPDATE_CACHE_TTL_SECS: u64 = 30 * 60;
const STALE_TEMP_MAX_AGE_SECS: u64 = 60 * 60;
const DOWNLOAD_DEADLINE: Duration = Duration::from_secs(600);
const MAX_REDIRECT_HOPS: usize = 5;
const UPDATE_TMP_PREFIX: &str = "ShareCordBR.exe.update.";

static UPDATE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Metadata for a newer stable GitHub release of ShareCordBR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUpdateInfo {
    pub version: String,
    pub release_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_size: Option<u64>,
}

impl AppUpdateInfo {
    /// Returns `true` when verified in-app self-update metadata is complete.
    pub fn can_self_update(&self) -> bool {
        self.download_url.is_some() && self.sha256.is_some() && self.asset_size.is_some()
    }
}

/// Typed error returned while downloading, verifying, or applying an in-app update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateApplyError {
    Cancelled,
    NotWritable(String),
    MissingMetadata(String),
    Network(String),
    Integrity(String),
    Apply(String),
}

impl fmt::Display for UpdateApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("Atualização cancelada."),
            Self::NotWritable(msg)
            | Self::MissingMetadata(msg)
            | Self::Network(msg)
            | Self::Integrity(msg)
            | Self::Apply(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for UpdateApplyError {}

#[derive(Debug, Default, Serialize)]
struct UpdateCache {
    last_checked_unix_secs: u64,
    etag: Option<String>,
    cached_update: Option<AppUpdateInfo>,
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn save_update_cache(data_dir: &Path, cache: &UpdateCache) {
    let path = data_dir.join(UPDATE_CACHE_FILE);
    let tmp = crate::settings::unique_temp_path(&path);
    let Ok(bytes) = serde_json::to_vec(cache) else {
        return;
    };
    if let Err(err) = fs::write(&tmp, &bytes) {
        if err.kind() == io::ErrorKind::NotFound
            && fs::create_dir_all(data_dir).is_ok()
            && fs::write(&tmp, &bytes).is_ok()
        {
            // Retry succeeded after lazy directory creation.
        } else {
            return;
        }
    }
    if crate::settings::atomic_replace_file(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

#[cfg(test)]
fn valid_cached_update(
    info: Option<&AppUpdateInfo>,
    current_version: &str,
) -> Option<AppUpdateInfo> {
    let info = info?;
    let remote = parse_semver_triplet(&info.version)?;
    let current = parse_semver_triplet(current_version)?;
    if remote > current && info.release_url.starts_with(APP_RELEASES_URL_PREFIX) {
        let (download_url, sha256, asset_size) = validate_asset_metadata(
            info.download_url.as_deref(),
            info.sha256.as_deref(),
            info.asset_size,
        );
        Some(AppUpdateInfo {
            version: info.version.clone(),
            release_url: info.release_url.clone(),
            download_url,
            sha256,
            asset_size,
        })
    } else {
        None
    }
}

#[derive(Deserialize)]
struct GithubReleaseAsset<'a> {
    #[serde(borrow, default)]
    name: Cow<'a, str>,
    #[serde(borrow, default)]
    browser_download_url: Cow<'a, str>,
    #[serde(default)]
    size: u64,
    #[serde(borrow, default)]
    digest: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct GithubLatestRelease<'a> {
    #[serde(borrow, default)]
    tag_name: Cow<'a, str>,
    #[serde(borrow, default)]
    html_url: Cow<'a, str>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(borrow, default)]
    assets: Vec<GithubReleaseAsset<'a>>,
}

#[derive(Deserialize)]
struct UpdateCacheRef<'a> {
    #[serde(default)]
    last_checked_unix_secs: u64,
    #[serde(borrow, default)]
    etag: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    cached_update: Option<AppUpdateInfoRef<'a>>,
}

#[derive(Deserialize)]
struct AppUpdateInfoRef<'a> {
    #[serde(borrow)]
    version: Cow<'a, str>,
    #[serde(borrow)]
    release_url: Cow<'a, str>,
    #[serde(borrow, default)]
    download_url: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    sha256: Option<Cow<'a, str>>,
    #[serde(default)]
    asset_size: Option<u64>,
}

/// Parses a GitHub release digest (`"sha256:<64 hex>"`) into lowercase 64-character hex.
pub fn parse_sha256_digest(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex = if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("sha256:") {
        &trimmed[7..]
    } else {
        return None;
    };
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex.to_ascii_lowercase())
}

/// Parses an absolute `https://` URL into `(lowercase_host, port, path_and_query)`.
/// Rejects `http://`, userinfo (`@`), control characters, whitespace, and invalid ports.
pub fn parse_https_url(url: &str) -> Option<(String, u16, String)> {
    if url
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    let (authority, raw_path) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host_raw, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') || p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port = p_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        (h, port)
    } else {
        (authority, 443u16)
    };
    if host_raw.is_empty() || host_raw.starts_with('.') || host_raw.ends_with('.') {
        return None;
    }
    let path_without_fragment = raw_path.split('#').next().unwrap_or("/");
    let path = if path_without_fragment.is_empty() {
        "/".to_owned()
    } else if path_without_fragment.starts_with('?') {
        format!("/{path_without_fragment}")
    } else {
        path_without_fragment.to_owned()
    };
    Some((host_raw.to_ascii_lowercase(), port, path))
}

/// Validates that an initial download URL points to a ShareCordBR GitHub release asset over HTTPS.
pub fn is_allowed_download_url(url: &str) -> bool {
    url.starts_with(APP_DOWNLOAD_URL_PREFIX)
        && parse_https_url(url).is_some_and(|(host, _, _)| host == "github.com")
}

/// Validates that a redirect target host belongs to GitHub or its release asset CDN.
pub fn is_allowed_redirect_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower == "github.com" {
        return true;
    }
    if let Some(prefix) = lower.strip_suffix(".githubusercontent.com") {
        return !prefix.is_empty() && !prefix.ends_with('.');
    }
    if let Some(prefix) = lower.strip_suffix(".github.com") {
        return !prefix.is_empty() && !prefix.ends_with('.');
    }
    false
}

fn validate_asset_metadata(
    download_url: Option<&str>,
    sha256: Option<&str>,
    asset_size: Option<u64>,
) -> (Option<String>, Option<String>, Option<u64>) {
    let Some(url) = download_url.map(str::trim) else {
        return (None, None, None);
    };
    let Some(raw_sha) = sha256.map(str::trim) else {
        return (None, None, None);
    };
    let Some(size) = asset_size else {
        return (None, None, None);
    };
    let valid_sha = if raw_sha.len() == 64 && raw_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(raw_sha.to_ascii_lowercase())
    } else {
        parse_sha256_digest(raw_sha)
    };
    if is_allowed_download_url(url)
        && let Some(hex) = valid_sha
        && (MIN_UPDATE_EXE_BYTES..=MAX_UPDATE_EXE_BYTES).contains(&size)
    {
        (Some(url.to_owned()), Some(hex), Some(size))
    } else {
        (None, None, None)
    }
}

fn valid_cached_update_ref(
    info: Option<&AppUpdateInfoRef<'_>>,
    current_version: &str,
) -> Option<AppUpdateInfo> {
    let info = info?;
    let remote = parse_semver_triplet(info.version.as_ref())?;
    let current = parse_semver_triplet(current_version)?;
    if remote > current && info.release_url.starts_with(APP_RELEASES_URL_PREFIX) {
        let (download_url, sha256, asset_size) = validate_asset_metadata(
            info.download_url.as_deref(),
            info.sha256.as_deref(),
            info.asset_size,
        );
        Some(AppUpdateInfo {
            version: info.version.as_ref().to_owned(),
            release_url: info.release_url.as_ref().to_owned(),
            download_url,
            sha256,
            asset_size,
        })
    } else {
        None
    }
}

/// Parses a stable semantic version (`v1.2.3`, `1.2`, or `1.2.3+build`) into `(major, minor, patch)`.
/// Pre-release versions containing `-` return `None`.
pub fn parse_semver_triplet(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim();
    let without_prefix = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let core = without_prefix
        .split_once('+')
        .map_or(without_prefix, |(base, _)| base);
    if core.is_empty() || core.contains('-') {
        return None;
    }

    let mut parts = core.split('.');
    let major = parse_ascii_u64(parts.next()?)?;
    let minor = parse_ascii_u64(parts.next()?)?;
    let patch = match parts.next() {
        Some(p) => parse_ascii_u64(p)?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_ascii_u64(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

/// Returns update metadata when `body` describes a newer stable release from the ShareCordBR repo.
pub fn parse_newer_release(body: &[u8], current_version: &str) -> Option<AppUpdateInfo> {
    let release: GithubLatestRelease<'_> = serde_json::from_slice(body).ok()?;
    if release.draft || release.prerelease {
        return None;
    }

    let remote = parse_semver_triplet(release.tag_name.as_ref())?;
    let current = parse_semver_triplet(current_version)?;
    if remote <= current {
        return None;
    }

    let url = release.html_url.trim();
    if !url.starts_with(APP_RELEASES_URL_PREFIX) {
        return None;
    }

    let (download_url, sha256, asset_size) = release
        .assets
        .iter()
        .find(|a| a.name.trim().eq_ignore_ascii_case(APP_RELEASE_ASSET_NAME))
        .map(|a| {
            validate_asset_metadata(
                Some(a.browser_download_url.as_ref()),
                a.digest.as_deref(),
                Some(a.size),
            )
        })
        .unwrap_or((None, None, None));

    Some(AppUpdateInfo {
        version: format!("{}.{}.{}", remote.0, remote.1, remote.2),
        release_url: url.to_owned(),
        download_url,
        sha256,
        asset_size,
    })
}

/// Checks GitHub Releases using a 30-minute persistent cache and `If-None-Match` ETag revalidation.
#[cfg(windows)]
fn check_latest_update_impl(
    data_dir: &Path,
    current_version: &str,
    force: bool,
) -> Result<Option<AppUpdateInfo>, String> {
    let now = unix_secs_now();
    let raw_cache = fs::read(data_dir.join(UPDATE_CACHE_FILE)).ok();
    let parsed_cache: UpdateCacheRef<'_> = raw_cache
        .as_deref()
        .and_then(|b| serde_json::from_slice(b).ok())
        .unwrap_or(UpdateCacheRef {
            last_checked_unix_secs: 0,
            etag: None,
            cached_update: None,
        });
    let cached_valid =
        valid_cached_update_ref(parsed_cache.cached_update.as_ref(), current_version);
    let cache_needs_upgrade = cached_valid.as_ref().is_some_and(|u| !u.can_self_update());
    if !force
        && !cache_needs_upgrade
        && parsed_cache.last_checked_unix_secs > 0
        && now.saturating_sub(parsed_cache.last_checked_unix_secs) < UPDATE_CACHE_TTL_SECS
    {
        return Ok(cached_valid);
    }

    let headers: Cow<'_, str> = if !cache_needs_upgrade
        && let Some(etag) = parsed_cache.etag.as_deref()
        && !etag.is_empty()
        && !etag.contains('\r')
        && !etag.contains('\n')
    {
        let mut h = String::with_capacity(56 + etag.len());
        h.push_str("Accept: application/vnd.github+json\r\nIf-None-Match: ");
        h.push_str(etag);
        h.push_str("\r\n");
        Cow::Owned(h)
    } else {
        Cow::Borrowed("Accept: application/vnd.github+json\r\n")
    };

    let resp = crate::proton::winhttp_request_with_options(
        APP_RELEASES_API_HOST,
        APP_UPDATE_USER_AGENT,
        "GET",
        APP_RELEASES_API_PATH,
        headers.as_ref(),
        None,
        &crate::proton::FAST_HTTP_TIMEOUTS,
        256 * 1024,
        true,
    );
    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            crate::settings::trim_process_memory();
            return Err(e);
        }
    };

    if resp.status == 304 {
        let updated_cache = UpdateCache {
            last_checked_unix_secs: now,
            etag: parsed_cache.etag.map(|e| e.into_owned()),
            cached_update: cached_valid.clone(),
        };
        save_update_cache(data_dir, &updated_cache);
        crate::settings::trim_process_memory();
        return Ok(cached_valid);
    }

    if !(200..300).contains(&resp.status) {
        crate::settings::trim_process_memory();
        return Err(format!("GitHub retornou HTTP {}.", resp.status));
    }

    let newer = parse_newer_release(&resp.body, current_version);
    let updated_cache = UpdateCache {
        last_checked_unix_secs: now,
        etag: resp.etag,
        cached_update: newer.clone(),
    };
    save_update_cache(data_dir, &updated_cache);
    crate::settings::trim_process_memory();
    Ok(newer)
}

/// Checks GitHub Releases using a 30-minute persistent cache and `If-None-Match` ETag revalidation.
#[cfg(windows)]
pub fn check_latest_update_cached(data_dir: &Path, current_version: &str) -> Option<AppUpdateInfo> {
    if let Ok(found) = check_latest_update_impl(data_dir, current_version, false) {
        return found;
    }
    let raw_cache = fs::read(data_dir.join(UPDATE_CACHE_FILE)).ok()?;
    let parsed_cache: UpdateCacheRef<'_> = serde_json::from_slice(&raw_cache).ok()?;
    valid_cached_update_ref(parsed_cache.cached_update.as_ref(), current_version)
}

/// Forces an immediate GitHub Releases check bypassing the 30-minute cache TTL (keeps ETag/304).
#[cfg(windows)]
pub fn check_latest_update_force(
    data_dir: &Path,
    current_version: &str,
) -> Result<Option<AppUpdateInfo>, String> {
    check_latest_update_impl(data_dir, current_version, true)
}

#[cfg(not(windows))]
pub fn check_latest_update_cached(
    _data_dir: &Path,
    _current_version: &str,
) -> Option<AppUpdateInfo> {
    None
}

#[cfg(not(windows))]
pub fn check_latest_update_force(
    _data_dir: &Path,
    _current_version: &str,
) -> Result<Option<AppUpdateInfo>, String> {
    Err("Verificação disponível apenas no Windows.".into())
}

/// Silently checks GitHub Releases for a newer stable version of ShareCordBR.
#[cfg(windows)]
pub fn check_for_app_update(current_version: &str) -> Option<AppUpdateInfo> {
    let resp = crate::proton::winhttp_request_with_options(
        APP_RELEASES_API_HOST,
        APP_UPDATE_USER_AGENT,
        "GET",
        APP_RELEASES_API_PATH,
        "Accept: application/vnd.github+json\r\n",
        None,
        &crate::proton::FAST_HTTP_TIMEOUTS,
        256 * 1024,
        false,
    )
    .ok()?;
    if !(200..300).contains(&resp.status) {
        return None;
    }
    parse_newer_release(&resp.body, current_version)
}

/// Stub on non-Windows targets where WinHTTP is unavailable.
#[cfg(not(windows))]
pub fn check_for_app_update(_current_version: &str) -> Option<AppUpdateInfo> {
    None
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(mut self) -> PathBuf {
        self.armed = false;
        std::mem::take(&mut self.path)
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed && !self.path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn create_staging_file(exe_dir: &Path) -> Result<(PathBuf, fs::File), UpdateApplyError> {
    let pid = std::process::id();
    for _ in 0..8 {
        let seq = UPDATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = exe_dir.join(format!("{UPDATE_TMP_PREFIX}{pid}.{seq}.tmp"));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err)
                if err.kind() == io::ErrorKind::PermissionDenied
                    || err.raw_os_error() == Some(5) =>
            {
                return Err(UpdateApplyError::NotWritable(
                    "Esta pasta exige permissão de administrador para atualizar automaticamente. Baixe pela página do GitHub ou mova o ShareCordBR.exe para uma pasta do seu usuário.".into(),
                ));
            }
            Err(err) => {
                return Err(UpdateApplyError::Apply(format!(
                    "Não foi possível criar arquivo temporário na pasta do aplicativo ({err})."
                )));
            }
        }
    }
    Err(UpdateApplyError::Apply(
        "Não foi possível reservar arquivo temporário para a atualização.".into(),
    ))
}

#[cfg(windows)]
fn to_wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn query_header_wide(h_req: *mut core::ffi::c_void, name: &str) -> Option<String> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};
    use windows_sys::Win32::Networking::WinHttp::{WINHTTP_QUERY_CUSTOM, WinHttpQueryHeaders};
    let name_w = to_wide_z(name);
    let mut stack_buf = [0u16; 512];
    let mut byte_len = (stack_buf.len() * 2) as u32;
    let mut idx: u32 = 0;
    let ok = unsafe {
        WinHttpQueryHeaders(
            h_req,
            WINHTTP_QUERY_CUSTOM,
            name_w.as_ptr(),
            stack_buf.as_mut_ptr().cast(),
            &mut byte_len,
            &mut idx,
        )
    };
    if ok != 0 && byte_len > 0 {
        let u16_len = (byte_len as usize / 2).min(stack_buf.len());
        let s = String::from_utf16_lossy(&stack_buf[..u16_len])
            .trim()
            .to_owned();
        return (!s.is_empty()).then_some(s);
    }
    if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || byte_len == 0 || byte_len > 16384 {
        return None;
    }
    let mut heap_buf = vec![0u16; (byte_len as usize).div_ceil(2)];
    let mut heap_byte_len = (heap_buf.len() * 2) as u32;
    idx = 0;
    let ok2 = unsafe {
        WinHttpQueryHeaders(
            h_req,
            WINHTTP_QUERY_CUSTOM,
            name_w.as_ptr(),
            heap_buf.as_mut_ptr().cast(),
            &mut heap_byte_len,
            &mut idx,
        )
    };
    if ok2 != 0 && heap_byte_len > 0 {
        let u16_len = (heap_byte_len as usize / 2).min(heap_buf.len());
        let s = String::from_utf16_lossy(&heap_buf[..u16_len])
            .trim()
            .to_owned();
        (!s.is_empty()).then_some(s)
    } else {
        None
    }
}

/// Streams a GitHub release `ShareCordBR.exe` asset directly to a temporary file inside `exe_dir`,
/// validating HTTPS redirects, PE header (`MZ`), exact size, and hardware-accelerated SHA-256.
#[cfg(windows)]
pub fn download_update_to_staging<F>(
    info: &AppUpdateInfo,
    exe_dir: &Path,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<PathBuf, UpdateApplyError>
where
    F: FnMut(u64, Option<u64>),
{
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE,
        WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, WINHTTP_OPTION_REDIRECT_POLICY,
        WINHTTP_OPTION_REDIRECT_POLICY_NEVER, WINHTTP_PROTOCOL_FLAG_HTTP2,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect,
        WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReadData,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
    };

    struct WinHttpHandle(*mut core::ffi::c_void);
    impl Drop for WinHttpHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    let initial_url = info.download_url.as_deref().ok_or_else(|| {
        UpdateApplyError::MissingMetadata(
            "A release não trouxe link direto para ShareCordBR.exe. Abra a página no GitHub."
                .into(),
        )
    })?;
    if !is_allowed_download_url(initial_url) {
        return Err(UpdateApplyError::Integrity(
            "Link de download inválido para esta release.".into(),
        ));
    }
    let expected_sha_hex = info.sha256.as_deref().ok_or_else(|| {
        UpdateApplyError::MissingMetadata(
            "A release não trouxe hash SHA-256 para validação. Baixe pela página do GitHub.".into(),
        )
    })?;
    let expected_hash = crate::singbox::decode_hex_32(expected_sha_hex).ok_or_else(|| {
        UpdateApplyError::MissingMetadata(
            "Hash SHA-256 inválido na release. Baixe pela página do GitHub.".into(),
        )
    })?;
    let expected_size = info.asset_size.ok_or_else(|| {
        UpdateApplyError::MissingMetadata(
            "Tamanho do arquivo ausente na release. Baixe pela página do GitHub.".into(),
        )
    })?;
    if !(MIN_UPDATE_EXE_BYTES..=MAX_UPDATE_EXE_BYTES).contains(&expected_size) {
        return Err(UpdateApplyError::Integrity(
            "Tamanho reportado pela release está fora do intervalo esperado.".into(),
        ));
    }

    if cancel.load(Ordering::Acquire) {
        return Err(UpdateApplyError::Cancelled);
    }

    let (staged_path, file) = create_staging_file(exe_dir)?;
    let guard = TempFileGuard::new(staged_path.clone());

    let ua_w = to_wide_z(APP_UPDATE_USER_AGENT);
    let h_session = unsafe {
        WinHttpOpen(
            ua_w.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if h_session.is_null() {
        return Err(UpdateApplyError::Network(
            "Não foi possível inicializar a conexão HTTPS.".into(),
        ));
    }
    let _g_session = WinHttpHandle(h_session);

    unsafe {
        WinHttpSetTimeouts(h_session, 10_000, 10_000, 15_000, 30_000);
        let http2_flags: u32 = WINHTTP_PROTOCOL_FLAG_HTTP2;
        let _ = WinHttpSetOption(
            h_session,
            WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL,
            (&raw const http2_flags).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let redirect_policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        let _ = WinHttpSetOption(
            h_session,
            WINHTTP_OPTION_REDIRECT_POLICY,
            (&raw const redirect_policy).cast(),
            std::mem::size_of::<u32>() as u32,
        );
    }

    let deadline = Instant::now() + DOWNLOAD_DEADLINE;
    let mut current_url = initial_url.to_owned();
    let method_w = to_wide_z("GET");
    let headers_w = to_wide_z("Accept: application/octet-stream\r\n");

    let mut active_conn: Option<WinHttpHandle> = None;
    let mut active_req: Option<WinHttpHandle> = None;

    for hop in 0..=MAX_REDIRECT_HOPS {
        if cancel.load(Ordering::Acquire) {
            return Err(UpdateApplyError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(UpdateApplyError::Network(
                "Tempo esgotado ao baixar a atualização.".into(),
            ));
        }
        let (host, port, path) = parse_https_url(&current_url).ok_or_else(|| {
            UpdateApplyError::Integrity(
                "Redirecionamento HTTPS inválido durante o download.".into(),
            )
        })?;
        let allowed = if hop == 0 {
            is_allowed_download_url(&current_url)
        } else {
            is_allowed_redirect_host(&host)
        };
        if !allowed {
            return Err(UpdateApplyError::Integrity(
                "Servidor de download não autorizado para esta atualização.".into(),
            ));
        }

        // Drop previous request before closing its parent connection.
        drop(active_req.take());
        drop(active_conn.take());

        let host_w = to_wide_z(&host);
        let h_conn = unsafe { WinHttpConnect(h_session, host_w.as_ptr(), port, 0) };
        if h_conn.is_null() {
            return Err(UpdateApplyError::Network(
                "Não foi possível conectar ao servidor de download do GitHub.".into(),
            ));
        }
        active_conn = Some(WinHttpHandle(h_conn));

        let path_w = to_wide_z(&path);
        let h_req = unsafe {
            WinHttpOpenRequest(
                h_conn,
                method_w.as_ptr(),
                path_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        if h_req.is_null() {
            return Err(UpdateApplyError::Network(
                "Falha ao abrir requisição de download HTTPS.".into(),
            ));
        }
        active_req = Some(WinHttpHandle(h_req));

        let sent = unsafe {
            WinHttpSendRequest(
                h_req,
                headers_w.as_ptr(),
                u32::MAX,
                std::ptr::null(),
                0,
                0,
                0,
            )
        };
        if sent == 0 {
            return Err(UpdateApplyError::Network(
                "Falha ao enviar solicitação de download (verifique sua internet).".into(),
            ));
        }
        if unsafe { WinHttpReceiveResponse(h_req, std::ptr::null_mut()) } == 0 {
            return Err(UpdateApplyError::Network(
                "Tempo esgotado aguardando resposta do servidor de download.".into(),
            ));
        }

        let mut status_code: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        let mut header_idx: u32 = 0;
        unsafe {
            WinHttpQueryHeaders(
                h_req,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                std::ptr::null(),
                (&raw mut status_code).cast(),
                &mut status_len,
                &mut header_idx,
            );
        }

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECT_HOPS {
                return Err(UpdateApplyError::Network(
                    "Muitos redirecionamentos ao baixar a atualização.".into(),
                ));
            }
            let location = query_header_wide(h_req, "Location").ok_or_else(|| {
                UpdateApplyError::Network(
                    "Resposta de redirecionamento sem destino ao baixar a atualização.".into(),
                )
            })?;
            current_url = location;
            continue;
        }

        if status_code != 200 {
            return Err(UpdateApplyError::Network(format!(
                "O servidor respondeu com erro HTTP {status_code} ao baixar a atualização."
            )));
        }
        break;
    }

    let h_req = active_req.as_ref().map(|h| h.0).ok_or_else(|| {
        UpdateApplyError::Network("Falha ao concluir conexão de download.".into())
    })?;
    if let Some(cl_raw) = query_header_wide(h_req, "Content-Length")
        && let Ok(cl) = cl_raw.parse::<u64>()
        && (cl > MAX_UPDATE_EXE_BYTES || cl != expected_size)
    {
        return Err(UpdateApplyError::Integrity(
            "O tamanho do arquivo no servidor não corresponde à release oficial.".into(),
        ));
    }

    struct DownloadTrimGuard;
    impl Drop for DownloadTrimGuard {
        fn drop(&mut self) {
            crate::settings::trim_process_memory();
        }
    }
    let _trim_guard = DownloadTrimGuard;

    let mut writer = BufWriter::with_capacity(64 * 1024, file);
    let mut hasher = crate::singbox::FastSha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut downloaded: u64 = 0;
    let mut header_bytes = [0u8; 2];
    let mut header_seen = 0usize;

    on_progress(0, Some(expected_size));

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(UpdateApplyError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(UpdateApplyError::Network(
                "Tempo esgotado durante o download da atualização.".into(),
            ));
        }

        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            WinHttpReadData(
                h_req,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut read_bytes,
            )
        };
        if ok == 0 {
            return Err(UpdateApplyError::Network(
                "Conexão interrompida durante o download da atualização.".into(),
            ));
        }
        if read_bytes == 0 {
            break;
        }

        let chunk = &buf[..read_bytes as usize];
        if header_seen < 2 {
            let copy_len = (2 - header_seen).min(chunk.len());
            header_bytes[header_seen..header_seen + copy_len].copy_from_slice(&chunk[..copy_len]);
            header_seen += copy_len;
            if header_seen == 2 && &header_bytes != b"MZ" {
                return Err(UpdateApplyError::Integrity(
                    "O arquivo baixado não é um executável Windows válido.".into(),
                ));
            }
        }

        downloaded = downloaded.saturating_add(chunk.len() as u64);
        if downloaded > MAX_UPDATE_EXE_BYTES || downloaded > expected_size {
            return Err(UpdateApplyError::Integrity(
                "O arquivo baixado excedeu o tamanho esperado da release.".into(),
            ));
        }

        writer.write_all(chunk).map_err(|err| {
            UpdateApplyError::Apply(format!("Falha ao gravar arquivo de atualização ({err})."))
        })?;
        hasher.update(chunk);
        on_progress(downloaded, Some(expected_size));
    }

    // Release WinHTTP handles before flushing and returning.
    drop(active_req);
    drop(active_conn);

    writer.flush().map_err(|err| {
        UpdateApplyError::Apply(format!(
            "Falha ao finalizar arquivo de atualização ({err})."
        ))
    })?;
    let file = writer.into_inner().map_err(|err| {
        UpdateApplyError::Apply(format!(
            "Falha ao gravar buffer de atualização ({}).",
            err.error()
        ))
    })?;
    file.sync_data().map_err(|err| {
        UpdateApplyError::Apply(format!(
            "Falha ao sincronizar arquivo de atualização ({err})."
        ))
    })?;
    drop(file);

    if header_seen < 2 || &header_bytes != b"MZ" {
        return Err(UpdateApplyError::Integrity(
            "O arquivo baixado está incompleto ou inválido.".into(),
        ));
    }
    if downloaded < MIN_UPDATE_EXE_BYTES || downloaded != expected_size {
        return Err(UpdateApplyError::Integrity(
            "O tamanho do arquivo baixado não confere com a release.".into(),
        ));
    }
    let actual_hash = hasher.finalize();
    if actual_hash != expected_hash {
        return Err(UpdateApplyError::Integrity(
            "A verificação SHA-256 falhou. O download foi descartado por segurança.".into(),
        ));
    }

    Ok(guard.disarm())
}

#[cfg(not(windows))]
pub fn download_update_to_staging<F>(
    _info: &AppUpdateInfo,
    _exe_dir: &Path,
    _cancel: &AtomicBool,
    _on_progress: F,
) -> Result<PathBuf, UpdateApplyError>
where
    F: FnMut(u64, Option<u64>),
{
    Err(UpdateApplyError::Network(
        "Auto-atualização suportada apenas no Windows.".into(),
    ))
}

/// Returns the `.old` backup path next to `exe_path` (e.g. `ShareCordBR.exe.old`).
pub fn old_backup_path_for(exe_path: &Path) -> PathBuf {
    let base = exe_path.file_name().unwrap_or_else(|| "app.exe".as_ref());
    let mut name = OsString::with_capacity(base.len() + 4);
    name.push(base);
    name.push(".old");
    exe_path.with_file_name(name)
}

/// Atomically replaces `current_exe` with `staged_tmp` using a `.old` backup rename,
/// rolling back if the second rename fails.
pub fn swap_executable_files(
    current_exe: &Path,
    staged_tmp: &Path,
) -> Result<PathBuf, UpdateApplyError> {
    let backup_exe = old_backup_path_for(current_exe);
    let _ = fs::remove_file(&backup_exe);

    if let Err(err) = crate::settings::atomic_replace_file_with_budget(
        current_exe,
        &backup_exe,
        Duration::from_millis(500),
    ) {
        let _ = fs::remove_file(staged_tmp);
        if err.kind() == io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(5) {
            return Err(UpdateApplyError::NotWritable(
                "Esta pasta exige permissão de administrador para substituir o executável. Baixe pela página do GitHub.".into(),
            ));
        }
        return Err(UpdateApplyError::Apply(format!(
            "Não foi possível preparar a substituição do executável ({err})."
        )));
    }

    if let Err(err) = crate::settings::atomic_replace_file_with_budget(
        staged_tmp,
        current_exe,
        Duration::from_millis(1500),
    ) {
        let _ = crate::settings::atomic_replace_file_with_budget(
            &backup_exe,
            current_exe,
            Duration::from_millis(1000),
        );
        let _ = fs::remove_file(staged_tmp);
        return Err(UpdateApplyError::Apply(format!(
            "Não foi possível aplicar o novo executável ({err}). A versão anterior foi mantida."
        )));
    }

    Ok(backup_exe)
}

/// Spawns the newly swapped executable passing the current PID so it waits before cleaning `.old`.
pub fn spawn_relaunch_after_update(
    current_exe: &Path,
    backup_exe: &Path,
) -> Result<(), UpdateApplyError> {
    let _spawn_guard = crate::settings::enter_normal_priority_for_spawn();
    Command::new(current_exe)
        .arg("--wait-pid")
        .arg(std::process::id().to_string())
        .arg("--cleanup-old-exe")
        .arg(backup_exe)
        .spawn()
        .map(|_| ())
        .map_err(|err| {
            UpdateApplyError::Apply(format!(
                "Atualização aplicada, mas não foi possível reabrir automaticamente ({err}). Abra o ShareCordBR novamente."
            ))
        })
}

/// Ensures `--cleanup-old-exe` only ever removes a regular `.old` sibling file next to `current_exe`.
pub fn is_safe_old_exe_cleanup_target(current_exe: &Path, target: &Path) -> bool {
    let Some(file_name) = target.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if file_name.len() <= 4 || !file_name[file_name.len() - 4..].eq_ignore_ascii_case(".old") {
        return false;
    }
    let (Some(cur_parent), Some(tgt_parent)) = (current_exe.parent(), target.parent()) else {
        return false;
    };
    let same_dir = match (fs::canonicalize(cur_parent), fs::canonicalize(tgt_parent)) {
        (Ok(a), Ok(b)) => a == b,
        _ => cur_parent == tgt_parent,
    };
    if !same_dir {
        return false;
    }
    fs::symlink_metadata(target).is_ok_and(|m| m.is_file())
}

#[cfg(windows)]
fn wait_for_pid_exit(pid: u32, timeout_ms: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject};

    const SYNCHRONIZE: u32 = 0x0010_0000;
    if pid == 0 || pid == std::process::id() {
        return;
    }
    let handle = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
    if !handle.is_null() {
        unsafe {
            let _ = WaitForSingleObject(handle, timeout_ms);
            CloseHandle(handle);
        }
    }
}

#[cfg(not(windows))]
fn wait_for_pid_exit(_pid: u32, _timeout_ms: u32) {}

/// Handles `--wait-pid <pid>` and `--cleanup-old-exe <path>` passed during self-update relaunch.
/// Must run before claiming the single-instance lock.
pub fn handle_post_update_cleanup(args: &[String]) {
    if let Some(pid_raw) = args
        .windows(2)
        .find(|w| w[0] == "--wait-pid")
        .map(|w| w[1].as_str())
        && let Ok(pid) = pid_raw.parse::<u32>()
    {
        wait_for_pid_exit(pid, 10_000);
    }

    if let Some(old_path) = args
        .windows(2)
        .find(|w| w[0] == "--cleanup-old-exe")
        .map(|w| PathBuf::from(&w[1]))
        && let Ok(current_exe) = std::env::current_exe()
        && is_safe_old_exe_cleanup_target(&current_exe, &old_path)
    {
        for _ in 0..15 {
            match fs::remove_file(&old_path) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(_) => thread::sleep(Duration::from_millis(100)),
            }
        }
    }
}

/// Best-effort startup cleanup of leftover `.old` backups and stale update temp files (> 1h old).
pub fn cleanup_leftover_old_exe() {
    let Ok(current_exe) = std::env::current_exe() else {
        return;
    };
    let backup = old_backup_path_for(&current_exe);
    if backup.is_file() {
        let _ = fs::remove_file(&backup);
    }
    let Some(exe_dir) = current_exe.parent() else {
        return;
    };
    let now = SystemTime::now();
    let Ok(entries) = fs::read_dir(exe_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !name.starts_with(UPDATE_TMP_PREFIX) || !name.ends_with(".tmp") {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
            && let Ok(modified) = meta.modified()
            && now
                .duration_since(modified)
                .is_ok_and(|age| age.as_secs() > STALE_TEMP_MAX_AGE_SECS)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SHA256: &str = "841638d83273084dc413ff98b052d1ad8ec7bb89f171f412c75f111b897e5e22";

    fn release_json(tag: &str, url: &str, draft: bool, prerelease: bool) -> Vec<u8> {
        serde_json::json!({
            "tag_name": tag,
            "html_url": url,
            "draft": draft,
            "prerelease": prerelease,
        })
        .to_string()
        .into_bytes()
    }

    fn release_with_asset_json(
        tag: &str,
        html_url: &str,
        download_url: &str,
        size: u64,
        digest: Option<&str>,
    ) -> Vec<u8> {
        let mut asset = serde_json::json!({
            "name": APP_RELEASE_ASSET_NAME,
            "browser_download_url": download_url,
            "size": size,
        });
        if let Some(d) = digest {
            asset["digest"] = serde_json::Value::String(d.to_owned());
        }
        serde_json::json!({
            "tag_name": tag,
            "html_url": html_url,
            "draft": false,
            "prerelease": false,
            "assets": [asset],
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn parse_newer_release_detects_patch_minor_and_major_updates() {
        for (tag, expected) in [
            ("v1.0.1", "1.0.1"),
            ("v1.1.0", "1.1.0"),
            ("2.0", "2.0.0"),
            ("V1.2.3+build.9", "1.2.3"),
        ] {
            let url = format!("{APP_RELEASES_URL_PREFIX}tag/{tag}");
            let body = release_json(tag, &url, false, false);
            assert_eq!(
                parse_newer_release(&body, "1.0.0"),
                Some(AppUpdateInfo {
                    version: expected.to_owned(),
                    release_url: url,
                    download_url: None,
                    sha256: None,
                    asset_size: None,
                })
            );
        }
    }

    #[test]
    fn parse_newer_release_extracts_verified_exe_asset_metadata() {
        let html_url = format!("{APP_RELEASES_URL_PREFIX}tag/v1.2.0");
        let dl_url = format!("{APP_DOWNLOAD_URL_PREFIX}v1.2.0/ShareCordBR.exe");
        let digest = format!("sha256:{}", SAMPLE_SHA256.to_ascii_uppercase());
        let body = release_with_asset_json("v1.2.0", &html_url, &dl_url, 41_099_776, Some(&digest));
        let info = parse_newer_release(&body, "1.1.0").expect("should parse release");
        assert!(info.can_self_update());
        assert_eq!(info.download_url.as_deref(), Some(dl_url.as_str()));
        assert_eq!(info.sha256.as_deref(), Some(SAMPLE_SHA256));
        assert_eq!(info.asset_size, Some(41_099_776));
    }

    #[test]
    fn parse_newer_release_drops_invalid_asset_metadata_safely() {
        let html_url = format!("{APP_RELEASES_URL_PREFIX}tag/v1.2.0");
        let dl_url = format!("{APP_DOWNLOAD_URL_PREFIX}v1.2.0/ShareCordBR.exe");
        let valid_digest = format!("sha256:{SAMPLE_SHA256}");

        for (url, size, digest) in [
            (
                "https://evil.example/ShareCordBR.exe",
                41_099_776,
                Some(valid_digest.as_str()),
            ),
            (dl_url.as_str(), 1024, Some(valid_digest.as_str())),
            (dl_url.as_str(), 41_099_776, Some("md5:abc")),
            (dl_url.as_str(), 41_099_776, Some("sha256:deadbeef")),
            (dl_url.as_str(), 41_099_776, None),
        ] {
            let body = release_with_asset_json("v1.2.0", &html_url, url, size, digest);
            let info = parse_newer_release(&body, "1.1.0").expect("release itself is still valid");
            assert!(!info.can_self_update());
            assert_eq!(info.download_url, None);
            assert_eq!(info.sha256, None);
            assert_eq!(info.asset_size, None);
        }
    }

    #[test]
    fn parse_newer_release_ignores_equal_older_prerelease_draft_and_untrusted_urls() {
        let valid_url = format!("{APP_RELEASES_URL_PREFIX}tag/v1.1.0");
        assert!(
            parse_newer_release(&release_json("v1.0.0", &valid_url, false, false), "1.0.0")
                .is_none()
        );
        assert!(
            parse_newer_release(&release_json("v0.9.9", &valid_url, false, false), "1.0.0")
                .is_none()
        );
        assert!(
            parse_newer_release(&release_json("v1.1.0", &valid_url, true, false), "1.0.0")
                .is_none()
        );
        assert!(
            parse_newer_release(&release_json("v1.1.0", &valid_url, false, true), "1.0.0")
                .is_none()
        );
        assert!(
            parse_newer_release(
                &release_json("v1.1.0-beta.1", &valid_url, false, false),
                "1.0.0"
            )
            .is_none()
        );
        assert!(
            parse_newer_release(
                &release_json(
                    "v1.1.0",
                    "https://example.com/releases/v1.1.0",
                    false,
                    false
                ),
                "1.0.0"
            )
            .is_none()
        );
        assert!(parse_newer_release(&release_json("v1.1.0", "", false, false), "1.0.0").is_none());
        assert!(parse_newer_release(b"{not json", "1.0.0").is_none());
    }

    #[test]
    fn cached_update_invalidates_once_current_version_catches_up() {
        let info = AppUpdateInfo {
            version: "1.1.0".into(),
            release_url: format!("{APP_RELEASES_URL_PREFIX}tag/v1.1.0"),
            download_url: None,
            sha256: None,
            asset_size: None,
        };
        assert_eq!(
            valid_cached_update(Some(&info), "1.0.0"),
            Some(info.clone())
        );
        assert_eq!(valid_cached_update(Some(&info), "1.1.0"), None);
    }

    #[test]
    fn legacy_update_cache_deserializes_without_asset_fields() {
        let legacy = format!(
            r#"{{"last_checked_unix_secs":1700000000,"etag":"\"abc\"","cached_update":{{"version":"1.2.0","release_url":"{APP_RELEASES_URL_PREFIX}tag/v1.2.0"}}}}"#
        );
        let parsed: UpdateCacheRef<'_> =
            serde_json::from_str(&legacy).expect("legacy cache should deserialize");
        let valid = valid_cached_update_ref(parsed.cached_update.as_ref(), "1.1.0")
            .expect("legacy cached update stays valid");
        assert_eq!(valid.version, "1.2.0");
        assert!(!valid.can_self_update());
    }

    #[test]
    fn url_and_redirect_host_validation_enforces_https_and_github_allowlist() {
        assert_eq!(
            parse_https_url(
                "https://github.com/DocksDocks/ShareCordBR/releases/download/v1.2.0/ShareCordBR.exe"
            ),
            Some((
                "github.com".to_owned(),
                443,
                "/DocksDocks/ShareCordBR/releases/download/v1.2.0/ShareCordBR.exe".to_owned()
            ))
        );
        assert_eq!(
            parse_https_url("https://release-assets.githubusercontent.com:443/a/b?token=1#frag"),
            Some((
                "release-assets.githubusercontent.com".to_owned(),
                443,
                "/a/b?token=1".to_owned()
            ))
        );
        assert!(parse_https_url("http://github.com/foo").is_none());
        assert!(parse_https_url("https://user@github.com/foo").is_none());
        assert!(parse_https_url("https://github.com:0/foo").is_none());
        assert!(parse_https_url("https://github.com/foo bar").is_none());
        assert!(parse_https_url("https://github.com/\r\n").is_none());

        assert!(is_allowed_redirect_host("github.com"));
        assert!(is_allowed_redirect_host("objects.githubusercontent.com"));
        assert!(is_allowed_redirect_host(
            "release-assets.githubusercontent.com"
        ));
        assert!(is_allowed_redirect_host("codeload.github.com"));
        assert!(!is_allowed_redirect_host("evil.com"));
        assert!(!is_allowed_redirect_host("evilgithub.com"));
        assert!(!is_allowed_redirect_host(".githubusercontent.com"));
        assert!(!is_allowed_redirect_host("githubusercontent.com"));
    }

    #[test]
    fn swap_executable_files_replaces_and_rolls_back_on_missing_staged() {
        let dir = std::env::temp_dir().join(format!(
            "sharecordbr-update-swap-test-{}-{}",
            std::process::id(),
            unix_secs_now()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");

        let current = dir.join("ShareCordBR.exe");
        let staged = dir.join("ShareCordBR.exe.update.tmp");
        fs::write(&current, b"old-binary").expect("write old");
        fs::write(&staged, b"new-binary").expect("write new");

        let backup = swap_executable_files(&current, &staged).expect("swap succeeds");
        assert_eq!(backup, dir.join("ShareCordBR.exe.old"));
        assert_eq!(fs::read(&current).expect("read new"), b"new-binary");
        assert_eq!(fs::read(&backup).expect("read old"), b"old-binary");
        assert!(!staged.exists());

        // Missing staged file must roll back backup -> current.
        let missing_staged = dir.join("does-not-exist.tmp");
        let err = swap_executable_files(&current, &missing_staged).unwrap_err();
        assert!(matches!(err, UpdateApplyError::Apply(_)));
        assert_eq!(fs::read(&current).expect("rolled back"), b"new-binary");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_target_check_allows_only_sibling_old_files() {
        let dir = std::env::temp_dir().join(format!(
            "sharecordbr-cleanup-check-{}-{}",
            std::process::id(),
            unix_secs_now()
        ));
        let other = dir.join("other");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&other).expect("create dirs");

        let exe = dir.join("ShareCordBR.exe");
        let valid_old = dir.join("ShareCordBR.exe.old");
        let wrong_ext = dir.join("ShareCordBR.exe.bak");
        let wrong_dir = other.join("ShareCordBR.exe.old");
        for p in [&exe, &valid_old, &wrong_ext, &wrong_dir] {
            fs::write(p, b"x").expect("write fixture");
        }

        assert!(is_safe_old_exe_cleanup_target(&exe, &valid_old));
        assert!(!is_safe_old_exe_cleanup_target(&exe, &wrong_ext));
        assert!(!is_safe_old_exe_cleanup_target(&exe, &wrong_dir));
        assert!(!is_safe_old_exe_cleanup_target(
            &exe,
            &dir.join("missing.old")
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_cache_ttl_is_thirty_minutes() {
        assert_eq!(UPDATE_CACHE_TTL_SECS, 1800);
    }
}
