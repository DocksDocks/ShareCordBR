use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const APP_RELEASES_API_HOST: &str = "api.github.com";
pub const APP_RELEASES_API_PATH: &str = "/repos/DocksDocks/ShareCordBR/releases/latest";
pub const APP_RELEASES_URL_PREFIX: &str = "https://github.com/DocksDocks/ShareCordBR/releases/";
const APP_UPDATE_USER_AGENT: &str = concat!("ShareCordBR/", env!("CARGO_PKG_VERSION"));
const UPDATE_CACHE_FILE: &str = "update-cache.json";
const UPDATE_CACHE_TTL_SECS: u64 = 12 * 60 * 60;

/// Metadata for a newer stable GitHub release of ShareCordBR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUpdateInfo {
    pub version: String,
    pub release_url: String,
}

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
        Some(info.clone())
    } else {
        None
    }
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
}

fn valid_cached_update_ref(
    info: Option<&AppUpdateInfoRef<'_>>,
    current_version: &str,
) -> Option<AppUpdateInfo> {
    let info = info?;
    let remote = parse_semver_triplet(info.version.as_ref())?;
    let current = parse_semver_triplet(current_version)?;
    if remote > current && info.release_url.starts_with(APP_RELEASES_URL_PREFIX) {
        Some(AppUpdateInfo {
            version: info.version.as_ref().to_owned(),
            release_url: info.release_url.as_ref().to_owned(),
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

    Some(AppUpdateInfo {
        version: format!("{}.{}.{}", remote.0, remote.1, remote.2),
        release_url: url.to_owned(),
    })
}

/// Checks GitHub Releases using a 12-hour persistent cache and `If-None-Match` ETag revalidation.
#[cfg(windows)]
pub fn check_latest_update_cached(data_dir: &Path, current_version: &str) -> Option<AppUpdateInfo> {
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
    if parsed_cache.last_checked_unix_secs > 0
        && now.saturating_sub(parsed_cache.last_checked_unix_secs) < UPDATE_CACHE_TTL_SECS
    {
        return cached_valid;
    }

    let headers: Cow<'_, str> = if let Some(etag) = parsed_cache.etag.as_deref()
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

    let Ok(resp) = crate::proton::winhttp_request_with_options(
        APP_RELEASES_API_HOST,
        APP_UPDATE_USER_AGENT,
        "GET",
        APP_RELEASES_API_PATH,
        headers.as_ref(),
        None,
        &crate::proton::FAST_HTTP_TIMEOUTS,
        256 * 1024,
        true,
    ) else {
        return cached_valid;
    };

    if resp.status == 304 {
        let updated_cache = UpdateCache {
            last_checked_unix_secs: now,
            etag: parsed_cache.etag.map(|e| e.into_owned()),
            cached_update: cached_valid.clone(),
        };
        save_update_cache(data_dir, &updated_cache);
        return cached_valid;
    }

    if !(200..300).contains(&resp.status) {
        return cached_valid;
    }

    let newer = parse_newer_release(&resp.body, current_version);
    let updated_cache = UpdateCache {
        last_checked_unix_secs: now,
        etag: resp.etag,
        cached_update: newer.clone(),
    };
    save_update_cache(data_dir, &updated_cache);
    newer
}

#[cfg(not(windows))]
pub fn check_latest_update_cached(
    _data_dir: &Path,
    _current_version: &str,
) -> Option<AppUpdateInfo> {
    None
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

#[cfg(test)]
mod tests {
    use super::*;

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
                })
            );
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
        };
        assert_eq!(
            valid_cached_update(Some(&info), "1.0.0"),
            Some(info.clone())
        );
        assert_eq!(valid_cached_update(Some(&info), "1.1.0"), None);
    }
}
