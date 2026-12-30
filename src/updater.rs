use std::cmp::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::{Client, StatusCode};
use serde::Deserialize;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/alanoursland/cloudmaker/releases/latest";
pub const RELEASES_PAGE_URL: &str = "https://github.com/alanoursland/cloudmaker/releases";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone)]
pub struct ReleaseUpdateInfo {
    pub version: String,
    pub tag_name: String,
    pub html_url: String,
    pub installer_asset_url: Option<String>,
    pub installer_asset_name: Option<String>,
    pub body: String,
}

#[derive(Debug, Clone)]
pub enum UpdateCheckOutcome {
    UpToDate {
        current_version: String,
        note: Option<String>,
    },
    UpdateAvailable(ReleaseUpdateInfo),
}

#[derive(Debug, Deserialize)]
struct GithubReleaseDto {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GithubAssetDto>,
}

#[derive(Debug, Deserialize)]
struct GithubAssetDto {
    name: String,
    browser_download_url: String,
}

/// Checks GitHub Releases asynchronously with strict connect (5s) and request (8s) timeouts.
pub async fn check_for_updates() -> Result<UpdateCheckOutcome> {
    check_for_updates_from_url(DEFAULT_GITHUB_LATEST_RELEASE_URL, CURRENT_VERSION).await
}

pub async fn check_for_updates_from_url(
    api_url: &str,
    current_version: &str,
) -> Result<UpdateCheckOutcome> {
    let mut builder = Client::builder()
        .use_rustls_tls()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent(format!("cloudmaker/{current_version}"));

    if api_url.starts_with("http://127.0.0.1") || api_url.starts_with("http://localhost") {
        builder = builder.no_proxy();
    }

    let client = builder.build().context("failed building HTTP update client")?;

    let resp = client
        .get(api_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .context("could not reach GitHub update server")?;

    // GitHub returns 404 on `/releases/latest` when a repository has no published releases yet
    if resp.status() == StatusCode::NOT_FOUND {
        return Ok(UpdateCheckOutcome::UpToDate {
            current_version: current_version.to_string(),
            note: Some("No published releases on GitHub yet.".to_string()),
        });
    }

    if !resp.status().is_success() {
        bail!("GitHub API returned HTTP {}", resp.status());
    }

    let dto: GithubReleaseDto = resp
        .json()
        .await
        .context("invalid JSON in GitHub release response")?;

    if dto.draft || dto.prerelease {
        return Ok(UpdateCheckOutcome::UpToDate {
            current_version: current_version.to_string(),
            note: None,
        });
    }

    let latest_clean = dto.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    if is_newer_version(current_version, &latest_clean) {
        let (asset_name, asset_url) = pick_platform_installer(&dto.assets)
            .map(|a| (Some(a.name.clone()), Some(a.browser_download_url.clone())))
            .unwrap_or((None, None));

        Ok(UpdateCheckOutcome::UpdateAvailable(ReleaseUpdateInfo {
            version: latest_clean,
            tag_name: dto.tag_name,
            html_url: dto.html_url,
            installer_asset_url: asset_url,
            installer_asset_name: asset_name,
            body: dto.body.unwrap_or_default().trim().to_string(),
        }))
    } else {
        Ok(UpdateCheckOutcome::UpToDate {
            current_version: current_version.to_string(),
            note: None,
        })
    }
}

fn pick_platform_installer(assets: &[GithubAssetDto]) -> Option<&GithubAssetDto> {
    pick_installer_for_os_arch(assets, std::env::consts::OS, std::env::consts::ARCH)
}

fn pick_installer_for_os_arch<'a>(
    assets: &'a [GithubAssetDto],
    target_os: &str,
    target_arch: &str,
) -> Option<&'a GithubAssetDto> {
    let exts: &[&str] = match target_os {
        "windows" => &[".exe", ".msi"],
        "macos" => &[".dmg", ".pkg"],
        _ => &[".deb", ".appimage", ".tar.gz"],
    };

    assets
        .iter()
        .filter_map(|asset| {
            let lower = asset.name.to_ascii_lowercase();
            let ext_rank = exts.iter().position(|ext| lower.ends_with(ext))?;
            if asset_mentions_foreign_arch(&lower, target_arch) {
                return None;
            }
            let mut score: i32 = 100 - (ext_rank as i32 * 15);
            if asset_matches_arch(&lower, target_arch) {
                score += 30;
            }
            if lower.contains("setup") || lower.contains("install") {
                score += 20;
            }
            if lower.contains("portable") {
                score -= 10;
            }
            Some((score, asset))
        })
        .max_by_key(|(score, _)| *score)
        .map(|(_, asset)| asset)
}

fn asset_matches_arch(lower_name: &str, target_arch: &str) -> bool {
    match target_arch {
        "x86_64" => {
            lower_name.contains("x64")
                || lower_name.contains("x86_64")
                || lower_name.contains("amd64")
                || lower_name.contains("universal")
        }
        "aarch64" => {
            lower_name.contains("arm64")
                || lower_name.contains("aarch64")
                || lower_name.contains("universal")
        }
        other => lower_name.contains(other),
    }
}

fn asset_mentions_foreign_arch(lower_name: &str, target_arch: &str) -> bool {
    if lower_name.contains("universal") {
        return false;
    }
    match target_arch {
        "x86_64" => lower_name.contains("arm64") || lower_name.contains("aarch64"),
        "aarch64" => {
            lower_name.contains("x64")
                || lower_name.contains("x86_64")
                || lower_name.contains("amd64")
        }
        _ => false,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Option<String>,
}

fn parse_semver(raw: &str) -> Option<ParsedSemver> {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    if clean.is_empty() {
        return None;
    }
    let (core, pre) = match clean.split_once('-') {
        Some((c, p)) => (c, Some(p.to_string())),
        None => (clean, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts
        .next()
        .unwrap_or("0")
        .split('+')
        .next()?
        .parse::<u64>()
        .ok()?;

    Some(ParsedSemver {
        major,
        minor,
        patch,
        prerelease: pre,
    })
}

/// Returns `true` strictly when `candidate` is newer than `current` according to SemVer rules.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    let (Some(cur), Some(cand)) = (parse_semver(current), parse_semver(candidate)) else {
        return false;
    };

    match (
        cand.major.cmp(&cur.major),
        cand.minor.cmp(&cur.minor),
        cand.patch.cmp(&cur.patch),
    ) {
        (Ordering::Greater, _, _) => true,
        (Ordering::Less, _, _) => false,
        (Ordering::Equal, Ordering::Greater, _) => true,
        (Ordering::Equal, Ordering::Less, _) => false,
        (Ordering::Equal, Ordering::Equal, Ordering::Greater) => true,
        (Ordering::Equal, Ordering::Equal, Ordering::Less) => false,
        (Ordering::Equal, Ordering::Equal, Ordering::Equal) => {
            // Stable 0.2.0 is newer than 0.2.0-rc.1
            cur.prerelease.is_some() && cand.prerelease.is_none()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;
    use tokio::net::TcpListener;

    #[test]
    fn compares_semver_accurately() {
        assert!(is_newer_version("0.1.0", "0.2.0"));
        assert!(is_newer_version("v0.1.9", "v0.1.10"));
        assert!(is_newer_version("0.2.0", "0.10.0"));
        assert!(is_newer_version("0.2.0-beta.1", "0.2.0"));
        assert!(!is_newer_version("0.2.0", "0.2.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert!(!is_newer_version("0.2.0", "0.2.0-rc.1"));
    }

    #[test]
    fn picks_matching_arch_and_prefers_setup_installer() {
        let assets = vec![
            GithubAssetDto {
                name: "cloudmaker-portable-0.2.0-x64.exe".to_string(),
                browser_download_url: "https://example.invalid/portable-x64.exe".to_string(),
            },
            GithubAssetDto {
                name: "Cloudmaker-Setup-0.2.0-arm64.exe".to_string(),
                browser_download_url: "https://example.invalid/setup-arm64.exe".to_string(),
            },
            GithubAssetDto {
                name: "Cloudmaker-Setup-0.2.0-x64.exe".to_string(),
                browser_download_url: "https://example.invalid/setup-x64.exe".to_string(),
            },
            GithubAssetDto {
                name: "cloudmaker_0.2.0_amd64.deb".to_string(),
                browser_download_url: "https://example.invalid/amd64.deb".to_string(),
            },
        ];

        assert_eq!(
            pick_installer_for_os_arch(&assets, "windows", "x86_64").map(|a| a.name.as_str()),
            Some("Cloudmaker-Setup-0.2.0-x64.exe")
        );
        assert_eq!(
            pick_installer_for_os_arch(&assets, "windows", "aarch64").map(|a| a.name.as_str()),
            Some("Cloudmaker-Setup-0.2.0-arm64.exe")
        );
        assert_eq!(
            pick_installer_for_os_arch(&assets, "linux", "x86_64").map(|a| a.name.as_str()),
            Some("cloudmaker_0.2.0_amd64.deb")
        );
    }

    #[tokio::test]
    async fn handles_update_available_not_found_and_server_error() {
        crate::crypto::install_default_crypto_provider();

        let app = Router::new()
            .route(
                "/newer",
                get(|| async {
                    axum::Json(serde_json::json!({
                        "tag_name": "v0.2.0",
                        "html_url": "https://github.com/alanoursland/cloudmaker/releases/tag/v0.2.0",
                        "body": "Added local network crosswire transfers.",
                        "draft": false,
                        "prerelease": false,
                        "assets": [{
                            "name": "Cloudmaker-Setup-0.2.0-x64.exe",
                            "browser_download_url": "https://github.com/alanoursland/cloudmaker/releases/download/v0.2.0/Cloudmaker-Setup-0.2.0-x64.exe"
                        }]
                    }))
                }),
            )
            .route("/no_releases", get(|| async { StatusCode::NOT_FOUND }))
            .route(
                "/fail",
                get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let newer = check_for_updates_from_url(&format!("http://127.0.0.1:{port}/newer"), "0.1.0")
            .await
            .unwrap();
        match newer {
            UpdateCheckOutcome::UpdateAvailable(info) => {
                assert_eq!(info.version, "0.2.0");
                assert!(info.body.contains("crosswire"));
                #[cfg(target_os = "windows")]
                assert_eq!(
                    info.installer_asset_name.as_deref(),
                    Some("Cloudmaker-Setup-0.2.0-x64.exe")
                );
            }
            other => panic!("expected UpdateAvailable, got {other:?}"),
        }

        let no_rel =
            check_for_updates_from_url(&format!("http://127.0.0.1:{port}/no_releases"), "0.1.0")
                .await
                .unwrap();
        assert!(matches!(no_rel, UpdateCheckOutcome::UpToDate { .. }));

        let failed = check_for_updates_from_url(&format!("http://127.0.0.1:{port}/fail"), "0.1.0").await;
        assert!(failed.is_err());
    }
}
