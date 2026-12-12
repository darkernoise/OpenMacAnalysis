// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2026 Joel Blackthorne
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Background GitHub release update checker.
//!
//! Spawns a dedicated non-blocking OS thread (`github-update-checker`) to query
//! the public GitHub Releases API for `darkernoise/OpenMacAnalysis`, compares
//! the published semantic version against the running `CARGO_PKG_VERSION`, and
//! delivers an [`UpdateStatus`] result back to the UI thread over an `mpsc`
//! channel while triggering an immediate `egui` repaint.

use std::process::Command;
use std::sync::mpsc::{self, Receiver};
use std::thread;

/// GitHub REST API endpoint returning the latest published release JSON.
pub const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/darkernoise/OpenMacAnalysis/releases/latest";

/// GitHub REST API fallback endpoint returning the newest git tag when no release exists yet.
const GITHUB_TAGS_API: &str =
    "https://api.github.com/repos/darkernoise/OpenMacAnalysis/tags?per_page=1";

/// Public web URL for browsing all OpenMacAnalysis GitHub releases.
pub const GITHUB_RELEASES_WEB_URL: &str =
    "https://github.com/darkernoise/OpenMacAnalysis/releases";

/// Parsed three-component semantic version (`major.minor.patch`) used for update comparisons.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer {
    /// Breaking major release number.
    pub major: u64,
    /// Backwards-compatible feature minor release number.
    pub minor: u64,
    /// Bug-fix patch release number.
    pub patch: u64,
}

impl SemVer {
    /// Parses a version string such as `"1.0.0"`, `"v1.0.0"`, `"v1.0"`, or `"1.2.3-rc.1"`.
    ///
    /// Strips leading `'v'`/`'V'` prefixes and ignores optional `-prerelease` or
    /// `+build` suffixes when comparing core release numbers.
    ///
    /// # Parameters
    /// - `raw`: Raw tag or Cargo package version string.
    ///
    /// # Returns
    /// `Some(SemVer)` when at least a numeric major and minor component are present,
    /// or `None` if parsing fails.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().trim_start_matches(['v', 'V']);
        // Strip optional pre-release (`-...`) and build metadata (`+...`) suffixes.
        let core = trimmed.split(['-', '+']).next()?;
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next()?.parse::<u64>().ok()?;
        let patch = match parts.next() {
            Some(p) => p.parse::<u64>().ok()?,
            None => 0,
        };
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

/// Lifecycle state of the asynchronous GitHub version update check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateStatus {
    /// Background thread is actively querying GitHub for the latest release.
    Checking,
    /// Running version is equal to or newer than the latest published GitHub release.
    UpToDate {
        /// Normalized latest tag/version string reported by GitHub (e.g., `"v1.0.0"`).
        latest_version: String,
        /// Clickable GitHub release page URL.
        release_url: String,
    },
    /// A newer version is available on GitHub Releases.
    UpdateAvailable {
        /// Currently running application version (e.g., `"1.0.0"`).
        current_version: String,
        /// Newer tag/version string published on GitHub (e.g., `"v1.1.0"`).
        latest_version: String,
        /// Human-readable release title from GitHub.
        release_name: String,
        /// Clickable GitHub release page URL.
        release_url: String,
        /// Optional direct download URL for the macOS `.zip` release asset.
        download_url: Option<String>,
        /// Optional `YYYY-MM-DD` release publication date.
        published_date: Option<String>,
    },
    /// Update check failed (offline, timeout, HTTP error, or malformed response).
    Error(String),
}

/// Metadata extracted from a GitHub Releases API JSON payload.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ReleaseInfo {
    /// Git tag name (e.g., `"v1.0.0"`).
    tag_name: String,
    /// Optional human-readable release title.
    name: String,
    /// Web URL of the release page.
    html_url: String,
    /// Optional direct `.zip` asset download URL.
    download_url: Option<String>,
    /// Optional `YYYY-MM-DD` publication date.
    published_date: Option<String>,
}

/// Spawns a dedicated background OS thread to check GitHub for a newer release
/// than `current_version` and notifies `ctx` to repaint as soon as a result arrives.
///
/// # Parameters
/// - `current_version`: Running Cargo package version (typically `env!("CARGO_PKG_VERSION")`).
/// - `ctx`: Global `egui` context cloned into the worker thread to wake the UI loop.
///
/// # Returns
/// An `mpsc::Receiver<UpdateStatus>` that receives exactly one terminal [`UpdateStatus`]
/// once the background HTTP request completes.
pub fn spawn_update_check(
    current_version: &'static str,
    ctx: egui::Context,
) -> Receiver<UpdateStatus> {
    let (tx, rx) = mpsc::channel();
    let builder = thread::Builder::new().name("github-update-checker".to_string());

    let spawn_result = builder.spawn(move || {
        let status = check_github_for_update(current_version);
        let _ = tx.send(status);
        ctx.request_repaint();
    });

    // If OS thread spawning ever fails, deliver an error immediately on the channel.
    if let Err(err) = spawn_result {
        let (err_tx, err_rx) = mpsc::channel();
        let _ = err_tx.send(UpdateStatus::Error(format!(
            "Failed to start update thread: {err}"
        )));
        return err_rx;
    }

    rx
}

/// Synchronously queries the GitHub Releases API (with a tag-list fallback) and
/// compares the remote version against `current_version`.
///
/// Runs inside the background worker thread created by [`spawn_update_check`].
///
/// # Parameters
/// - `current_version`: Running application version string.
///
/// # Returns
/// Resolved [`UpdateStatus`] describing whether an update is available, up to date, or unreachable.
fn check_github_for_update(current_version: &str) -> UpdateStatus {
    let user_agent = format!("OpenMacAnalysis/{current_version}");

    match fetch_github_json(GITHUB_LATEST_RELEASE_API, &user_agent) {
        Ok(body) => evaluate_release_json(&body, current_version),
        Err(err) if err.contains("404") => {
            // No formal GitHub Release published yet: fall back to checking the newest git tag.
            match fetch_github_json(GITHUB_TAGS_API, &user_agent) {
                Ok(tags_body) => evaluate_tags_json(&tags_body, current_version),
                Err(tag_err) => UpdateStatus::Error(tag_err),
            }
        }
        Err(err) => UpdateStatus::Error(err),
    }
}

/// Executes macOS `/usr/bin/curl` to fetch a JSON document from the GitHub REST API.
///
/// Using the native system `curl` avoids bundling a heavy TLS stack, respects
/// macOS system proxies and certificates, and enforces strict connection/total
/// timeouts so background checks never hang.
///
/// # Parameters
/// - `url`: Target GitHub REST API URL.
/// - `user_agent`: Required `User-Agent` header value accepted by GitHub's API.
///
/// # Returns
/// `Ok(String)` containing the raw JSON body on HTTP 2xx, or `Err(String)` describing the failure.
fn fetch_github_json(url: &str, user_agent: &str) -> Result<String, String> {
    let output = Command::new("/usr/bin/curl")
        .args([
            "-sS",
            "-L",
            "--connect-timeout",
            "5",
            "--max-time",
            "10",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "X-GitHub-Api-Version: 2022-11-28",
            "-H",
            &format!("User-Agent: {user_agent}"),
            "-w",
            "\n%{http_code}",
            url,
        ])
        .output()
        .map_err(|e| format!("Could not invoke curl: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            "Network unavailable".to_string()
        } else {
            format!("Network error: {stderr}")
        });
    }

    let raw = String::from_utf8_lossy(&output.stdout);
    let (body, status_str) = raw
        .rsplit_once('\n')
        .ok_or_else(|| "Unexpected empty HTTP response".to_string())?;
    let http_code: u16 = status_str
        .trim()
        .parse()
        .map_err(|_| "Unparseable HTTP status code".to_string())?;

    match http_code {
        200..=299 => Ok(body.to_string()),
        403 => Err("GitHub API rate limit reached (HTTP 403)".to_string()),
        404 => Err("No published GitHub release found (HTTP 404)".to_string()),
        code => Err(format!("GitHub API returned HTTP {code}")),
    }
}

/// Parses a GitHub `/releases/latest` JSON payload and compares it to `current_version`.
///
/// # Parameters
/// - `json`: Raw JSON response body from GitHub Releases API.
/// - `current_version`: Currently running Cargo package version string.
///
/// # Returns
/// [`UpdateStatus::UpdateAvailable`], [`UpdateStatus::UpToDate`], or [`UpdateStatus::Error`].
fn evaluate_release_json(json: &str, current_version: &str) -> UpdateStatus {
    let Some(info) = parse_release_info(json) else {
        return UpdateStatus::Error("Could not parse GitHub release metadata".to_string());
    };
    compare_versions(current_version, info)
}

/// Parses a GitHub `/tags?per_page=1` JSON array payload as a fallback when no Release exists.
///
/// # Parameters
/// - `json`: Raw JSON response body from GitHub Tags API.
/// - `current_version`: Currently running Cargo package version string.
///
/// # Returns
/// [`UpdateStatus`] comparing `current_version` against the newest tag, or `UpToDate` if no tags exist.
fn evaluate_tags_json(json: &str, current_version: &str) -> UpdateStatus {
    if let Some(tag) = extract_json_string_at_depth(json, "name", 2) {
        let info = ReleaseInfo {
            tag_name: tag.clone(),
            name: format!("OpenMacAnalysis {tag}"),
            html_url: GITHUB_RELEASES_WEB_URL.to_string(),
            download_url: None,
            published_date: None,
        };
        return compare_versions(current_version, info);
    }

    UpdateStatus::UpToDate {
        latest_version: normalize_tag_display(current_version),
        release_url: GITHUB_RELEASES_WEB_URL.to_string(),
    }
}

/// Compares `current_version` against a parsed [`ReleaseInfo`] using [`SemVer`] ordering.
///
/// # Parameters
/// - `current_version`: Currently running version string.
/// - `info`: Parsed remote release metadata from GitHub.
///
/// # Returns
/// [`UpdateStatus::UpdateAvailable`] if `remote > current`, [`UpdateStatus::UpToDate`] otherwise,
/// or [`UpdateStatus::Error`] if either version string is non-numeric.
fn compare_versions(current_version: &str, info: ReleaseInfo) -> UpdateStatus {
    let Some(current) = SemVer::parse(current_version) else {
        return UpdateStatus::Error(format!("Invalid local version: {current_version}"));
    };
    let Some(remote) = SemVer::parse(&info.tag_name) else {
        return UpdateStatus::Error(format!(
            "Unrecognized remote version tag: {}",
            info.tag_name
        ));
    };

    let display_latest = normalize_tag_display(&info.tag_name);
    if remote > current {
        UpdateStatus::UpdateAvailable {
            current_version: normalize_tag_display(current_version),
            latest_version: display_latest,
            release_name: info.name,
            release_url: info.html_url,
            download_url: info.download_url,
            published_date: info.published_date,
        }
    } else {
        UpdateStatus::UpToDate {
            latest_version: display_latest,
            release_url: info.html_url,
        }
    }
}

/// Normalizes a version or tag string to always start with a single lowercase `'v'` (e.g., `"v1.0.0"`).
///
/// # Parameters
/// - `raw`: Raw version or tag string.
///
/// # Returns
/// Display string prefixed with `'v'`.
fn normalize_tag_display(raw: &str) -> String {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    format!("v{clean}")
}

/// Extracts top-level release metadata and optional `.zip` asset download URL from GitHub JSON.
///
/// # Parameters
/// - `json`: Raw JSON string returned by `/repos/:owner/:repo/releases/latest`.
///
/// # Returns
/// `Some(ReleaseInfo)` when at least a top-level `"tag_name"` is present, otherwise `None`.
fn parse_release_info(json: &str) -> Option<ReleaseInfo> {
    let tag_name = extract_json_string_at_depth(json, "tag_name", 1)?;
    let name = extract_json_string_at_depth(json, "name", 1)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("OpenMacAnalysis {tag_name}"));
    let html_url = extract_json_string_at_depth(json, "html_url", 1)
        .unwrap_or_else(|| GITHUB_RELEASES_WEB_URL.to_string());
    let published_date = extract_json_string_at_depth(json, "published_at", 1)
        .map(|s| s.chars().take(10).collect::<String>())
        .filter(|s| s.len() == 10);
    let download_url = extract_preferred_asset_url(json);

    Some(ReleaseInfo {
        tag_name,
        name,
        html_url,
        download_url,
        published_date,
    })
}

/// Scans a JSON payload for the first string property named `target_key` at the exact
/// container nesting depth `target_depth` (`1` for top-level object fields, `2` for
/// objects inside a top-level array).
///
/// Properly skips quoted string contents and escape sequences so nested objects
/// (such as `"author": { "html_url": "..." }`) never shadow top-level fields.
///
/// # Parameters
/// - `json`: Raw JSON text to scan.
/// - `target_key`: Exact unescaped property key name to locate.
/// - `target_depth`: Required `{}`/`[]` nesting depth at which the key must appear.
///
/// # Returns
/// `Some(String)` containing the unescaped string value, or `None` if not found.
fn extract_json_string_at_depth(
    json: &str,
    target_key: &str,
    target_depth: usize,
) -> Option<String> {
    let bytes = json.as_bytes();
    let mut i = 0;
    let mut depth: usize = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' => {
                let (token, next_i) = read_json_string(json, i)?;
                i = next_i;

                // Skip whitespace following the quoted string to check if it is an object key.
                let mut look = i;
                while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                    look += 1;
                }
                if look < bytes.len() && bytes[look] == b':' {
                    look += 1;
                    while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                        look += 1;
                    }
                    if depth == target_depth && token == target_key && look < bytes.len() {
                        if bytes[look] == b'"' {
                            let (val, _) = read_json_string(json, look)?;
                            return Some(val);
                        }
                    }
                    i = look;
                }
            }
            _ => i += 1,
        }
    }

    None
}

/// Searches a GitHub release JSON payload for a `"browser_download_url"` pointing to
/// a macOS archive (`.zip` or `.dmg`), falling back to the first asset download URL.
///
/// # Parameters
/// - `json`: Raw JSON text returned by GitHub Releases API.
///
/// # Returns
/// `Some(String)` with the best matching asset URL, or `None` if no assets are attached.
fn extract_preferred_asset_url(json: &str) -> Option<String> {
    let bytes = json.as_bytes();
    let mut i = 0;
    let mut fallback: Option<String> = None;

    while i < bytes.len() {
        if bytes[i] == b'"' {
            let (token, next_i) = read_json_string(json, i)?;
            i = next_i;
            if token == "browser_download_url" {
                let mut look = i;
                while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                    look += 1;
                }
                if look < bytes.len() && bytes[look] == b':' {
                    look += 1;
                    while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                        look += 1;
                    }
                    if look < bytes.len() && bytes[look] == b'"' {
                        let (url, end_i) = read_json_string(json, look)?;
                        i = end_i;
                        let lower = url.to_ascii_lowercase();
                        if lower.ends_with(".zip") || lower.ends_with(".dmg") {
                            return Some(url);
                        }
                        if fallback.is_none() {
                            fallback = Some(url);
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }

    fallback
}

/// Reads and unescapes a JSON double-quoted string beginning at byte offset `start`.
///
/// # Parameters
/// - `json`: Full JSON input string.
/// - `start`: Byte index of the opening `'"'` character.
///
/// # Returns
/// `Some((unescaped, next_index))` positioned immediately after the closing quote,
/// or `None` if the string is unterminated.
fn read_json_string(json: &str, start: usize) -> Option<(String, usize)> {
    let mut chars = json[start..].char_indices();
    if chars.next()?.1 != '"' {
        return None;
    }

    let mut out = String::new();
    while let Some((rel_idx, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, start + rel_idx + 1)),
            '\\' => {
                let (_, esc) = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies semantic version parsing and comparison across common GitHub tag formats.
    #[test]
    fn semver_parsing_and_ordering() {
        let v1_0 = SemVer::parse("1.0").unwrap();
        let v1_0_0 = SemVer::parse("v1.0.0").unwrap();
        let v1_0_1 = SemVer::parse("v1.0.1").unwrap();
        let v1_2_0 = SemVer::parse("V1.2.0-beta.1").unwrap();
        let v2_0_0 = SemVer::parse("2.0.0").unwrap();

        assert_eq!(v1_0, v1_0_0);
        assert!(v1_0_1 > v1_0_0);
        assert!(v1_2_0 > v1_0_1);
        assert!(v2_0_0 > v1_2_0);
        assert!(SemVer::parse("not-a-version").is_none());
    }

    /// Verifies top-level release extraction ignores nested `author.html_url` and detects updates.
    #[test]
    fn parses_github_release_json_and_detects_update() {
        let sample = r#"{
            "url": "https://api.github.com/repos/darkernoise/OpenMacAnalysis/releases/1",
            "html_url": "https://github.com/darkernoise/OpenMacAnalysis/releases/tag/v1.1.0",
            "tag_name": "v1.1.0",
            "name": "OpenMacAnalysis v1.1.0",
            "published_at": "2026-12-12T02:30:00Z",
            "author": {
                "login": "darkernoise",
                "html_url": "https://github.com/darkernoise"
            },
            "assets": [
                {
                    "name": "OpenMacAnalysis-macOS-arm64.zip",
                    "browser_download_url": "https://github.com/darkernoise/OpenMacAnalysis/releases/download/v1.1.0/OpenMacAnalysis-macOS-arm64.zip"
                }
            ]
        }"#;

        let status = evaluate_release_json(sample, "1.0.0");
        assert_eq!(
            status,
            UpdateStatus::UpdateAvailable {
                current_version: "v1.0.0".to_string(),
                latest_version: "v1.1.0".to_string(),
                release_name: "OpenMacAnalysis v1.1.0".to_string(),
                release_url: "https://github.com/darkernoise/OpenMacAnalysis/releases/tag/v1.1.0"
                    .to_string(),
                download_url: Some(
                    "https://github.com/darkernoise/OpenMacAnalysis/releases/download/v1.1.0/OpenMacAnalysis-macOS-arm64.zip"
                        .to_string()
                ),
                published_date: Some("2026-12-12".to_string()),
            }
        );

        let same = evaluate_release_json(sample, "1.1.0");
        assert_eq!(
            same,
            UpdateStatus::UpToDate {
                latest_version: "v1.1.0".to_string(),
                release_url: "https://github.com/darkernoise/OpenMacAnalysis/releases/tag/v1.1.0"
                    .to_string(),
            }
        );
    }

    /// Verifies tag-array fallback parsing when no formal GitHub release exists yet.
    #[test]
    fn parses_tags_fallback_json() {
        let tags = r#"[{"name": "v1.0.0", "commit": {"sha": "abc123"}}]"#;
        let up_to_date = evaluate_tags_json(tags, "1.0.0");
        assert!(matches!(up_to_date, UpdateStatus::UpToDate { .. }));

        let newer = evaluate_tags_json(tags, "0.9.0");
        assert!(matches!(newer, UpdateStatus::UpdateAvailable { .. }));
    }
}
