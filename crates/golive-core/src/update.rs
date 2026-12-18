use serde::Deserialize;

pub const APP_RELEASES_API_HOST: &str = "api.github.com";
pub const APP_RELEASES_API_PATH: &str = "/repos/DocksDocks/ShareCordBR/releases/latest";
pub const APP_RELEASES_URL_PREFIX: &str = "https://github.com/DocksDocks/ShareCordBR/releases/";
const APP_UPDATE_USER_AGENT: &str = "ShareCordBR/1.0";

/// Metadata for a newer stable GitHub release of ShareCordBR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUpdateInfo {
    pub version: String,
    pub release_url: String,
}

#[derive(Deserialize)]
struct GithubLatestRelease {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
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
    let release: GithubLatestRelease = serde_json::from_slice(body).ok()?;
    if release.draft || release.prerelease {
        return None;
    }

    let remote = parse_semver_triplet(&release.tag_name)?;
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

/// Silently checks GitHub Releases for a newer stable version of ShareCordBR.
#[cfg(windows)]
pub fn check_for_app_update(current_version: &str) -> Option<AppUpdateInfo> {
    let (status, body) = crate::proton::winhttp_request(
        APP_RELEASES_API_HOST,
        APP_UPDATE_USER_AGENT,
        "GET",
        APP_RELEASES_API_PATH,
        "Accept: application/vnd.github+json\r\n",
        None,
    )
    .ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    parse_newer_release(&body, current_version)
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
}
