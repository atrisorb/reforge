//! Native harmony with `atrisorb/driftwatch` supercharged for Reverse Engineering.
//!
//! Combines:
//! 1. **Auto-discovery & native MCP/store bridge** to a local `atrisorb/driftwatch`
//!    installation (`platforms.json` + `mcp/server.js`).
//! 2. **Pure-Rust multi-registry Drift Auditor** (npm, crates.io, PyPI, GitHub Releases Atom)
//!    that works out-of-the-box with zero Node setup.
//! 3. **RE Target Dependency Extractor**: automatically discovers exact SDK/crate/package
//!    versions from reverse-engineered binaries (Rust crate paths, Go modules) AND
//!    extracted workspaces (`package.json`, `Cargo.toml`, `go.mod`, `requirements.txt`),
//!    produces a severity-ranked Drift Matrix, and optionally syncs them into Driftwatch!

use crate::connectors::{McpBridgeConfig, McpTransport, mcp};
use crate::error::{ReforgeError, Result};
use crate::re::extract_strings;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Ecosystem of a dependency discovered in a workspace or reverse-engineered target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DepEcosystem {
    Npm,
    Cargo,
    Pypi,
    Go,
    Github,
}

impl DepEcosystem {
    /// Short label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Cargo => "cargo",
            Self::Pypi => "pypi",
            Self::Go => "go",
            Self::Github => "github",
        }
    }
}

/// Dependency extracted from a workspace manifest or binary artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredDependency {
    /// Package / crate / module name.
    pub name: String,
    /// Observed version (if present).
    pub version: Option<String>,
    /// Ecosystem.
    pub ecosystem: DepEcosystem,
    /// Where it was observed (`[SEEN]` provenance).
    pub source: String,
}

/// Severity classification for version drift / upstream changelog impact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DriftSeverity {
    /// Up to date with upstream latest release.
    Current,
    /// Patch or minor release behind.
    MinorDrift,
    /// Major version behind (likely breaking API / ABI differences!).
    MajorDrift,
    /// Changelog/release notes mention security/CVE/breaking/deprecation.
    SecurityOrBreaking,
    /// Could not query upstream registry.
    Unknown,
}

impl DriftSeverity {
    /// Display badge.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Current => "CURRENT",
            Self::MinorDrift => "MINOR-DRIFT",
            Self::MajorDrift => "MAJOR-DRIFT",
            Self::SecurityOrBreaking => "BREAKING/SEC",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// Single audited dependency drift record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftEntry {
    /// Dependency name.
    pub name: String,
    /// Ecosystem.
    pub ecosystem: DepEcosystem,
    /// Version observed in target/workspace.
    pub observed_version: Option<String>,
    /// Latest upstream version discovered.
    pub latest_version: Option<String>,
    /// Drift severity.
    pub severity: DriftSeverity,
    /// Short release note / impact summary.
    pub summary: String,
    /// Provenance path.
    pub source: String,
}

/// Complete RE Drift Audit Report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftAuditReport {
    /// Target file or directory audited.
    pub target: String,
    /// Whether local `atrisorb/driftwatch` installation was detected.
    pub driftwatch_mcp_detected: bool,
    /// Audited dependencies ranked highest-severity first.
    pub entries: Vec<DriftEntry>,
}

impl DriftAuditReport {
    /// Render a concise, token-efficient Markdown Drift Matrix.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::with_capacity(2048);
        let _ = writeln!(
            out,
            "### Reforge x Driftwatch Target Audit: `{}`",
            self.target
        );
        let _ = writeln!(
            out,
            "- **Local `atrisorb/driftwatch` Bridge**: {}",
            if self.driftwatch_mcp_detected {
                "CONNECTED"
            } else {
                "Native Rust Fallback (install `atrisorb/driftwatch` for full stateful monitoring)"
            }
        );
        let _ = writeln!(out, "- **Dependencies Audited**: {}\n", self.entries.len());

        if self.entries.is_empty() {
            out.push_str(
                "No recognizable package/crate manifests or embedded version markers found.\n",
            );
            return out;
        }

        out.push_str(
            "| Severity | Ecosystem | Package | Observed [SEEN] | Latest Upstream | Notes |\n",
        );
        out.push_str("|---|---|---|---|---|---|\n");
        for e in &self.entries {
            let _ = writeln!(
                out,
                "| **{}** | `{}` | `{}` | `{}` | `{}` | {} |",
                e.severity.badge(),
                e.ecosystem.label(),
                e.name,
                e.observed_version.as_deref().unwrap_or("?"),
                e.latest_version.as_deref().unwrap_or("?"),
                e.summary
            );
        }
        out
    }
}

/// Platform entry matching `atrisorb/driftwatch`'s `platforms.json` schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftwatchPlatform {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub url: String,
    #[serde(default)]
    pub detect: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Bridge to a local `atrisorb/driftwatch` installation + native Rust registry auditor.
#[derive(Debug, Clone)]
pub struct DriftwatchBridge {
    http: reqwest::Client,
    /// Path to `mcp/server.js` if `atrisorb/driftwatch` is installed locally.
    pub server_js_path: Option<PathBuf>,
    /// Path to Driftwatch `platforms.json` store if found.
    pub store_platforms_path: Option<PathBuf>,
}

impl Default for DriftwatchBridge {
    fn default() -> Self {
        Self::discover()
    }
}

impl DriftwatchBridge {
    /// Auto-discover local `atrisorb/driftwatch` installation across env vars,
    /// common tool paths, and `~/.driftwatch`.
    #[must_use]
    pub fn discover() -> Self {
        let http = reqwest::Client::builder()
            .user_agent(concat!("reforge-driftwatch/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(12))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let mut candidates = Vec::new();
        if let Ok(custom) = std::env::var("REFORGE_DRIFTWATCH_DIR") {
            candidates.push(PathBuf::from(custom).join("mcp").join("server.js"));
        }
        candidates.push(PathBuf::from(r"F:\tools\driftwatch\mcp\server.js"));
        if let Some(home) = dirs::home_dir() {
            candidates.push(home.join("driftwatch").join("mcp").join("server.js"));
            candidates.push(
                home.join("tools")
                    .join("driftwatch")
                    .join("mcp")
                    .join("server.js"),
            );
            candidates.push(home.join(".driftwatch").join("mcp").join("server.js"));
        }

        let server_js_path = candidates.into_iter().find(|p| p.is_file());
        let store_platforms_path = dirs::home_dir()
            .map(|h| h.join(".driftwatch").join("platforms.json"))
            .filter(|p| p.is_file());

        Self {
            http,
            server_js_path,
            store_platforms_path,
        }
    }

    /// Build a live `McpBridgeConfig` if local `atrisorb/driftwatch` was found.
    #[must_use]
    pub fn mcp_bridge_config(&self) -> Option<McpBridgeConfig> {
        let server_js = self.server_js_path.as_ref()?;
        Some(McpBridgeConfig {
            transport: McpTransport::Stdio,
            command: Some("node".to_owned()),
            args: vec![server_js.display().to_string()],
            env: BTreeMap::new(),
            url: None,
            headers: BTreeMap::new(),
        })
    }

    /// Invoke any `atrisorb/driftwatch` MCP tool directly (`get_digest`, `check_updates`,
    /// `list_platforms`, `add_platform`, `search_changelog`, `assess_update`).
    ///
    /// # Errors
    /// Returns `ReforgeError::Connector` if local `driftwatch` is not installed or RPC fails.
    pub async fn call_driftwatch_mcp(&self, tool_name: &str, args: Value) -> Result<String> {
        let bridge = self.mcp_bridge_config().ok_or_else(|| {
            ReforgeError::Connector(
                "local `atrisorb/driftwatch` server.js not found; set REFORGE_DRIFTWATCH_DIR or clone https://github.com/atrisorb/driftwatch".to_owned(),
            )
        })?;
        mcp::call_mcp_tool(&bridge, tool_name, args).await
    }

    /// Audit a workspace directory OR reverse-engineered binary file against
    /// upstream registries (npm, crates.io, PyPI) and rank version drift!
    ///
    /// # Errors
    /// Returns an error if the target path does not exist.
    pub async fn audit_target(&self, target: &Path, max_deps: usize) -> Result<DriftAuditReport> {
        if !target.exists() {
            return Err(ReforgeError::ReEngine(format!(
                "drift audit target does not exist: {}",
                target.display()
            )));
        }

        let deps = extract_dependencies_from_path(target, max_deps.clamp(1, 40))?;
        let mut entries = Vec::with_capacity(deps.len());

        for dep in deps {
            let entry = self.check_single_dependency(&dep).await;
            entries.push(entry);
        }

        // Rank highest-impact findings first: SecurityOrBreaking > MajorDrift > MinorDrift > Current > Unknown
        entries.sort_by_key(|e| match e.severity {
            DriftSeverity::SecurityOrBreaking => 0,
            DriftSeverity::MajorDrift => 1,
            DriftSeverity::MinorDrift => 2,
            DriftSeverity::Current => 3,
            DriftSeverity::Unknown => 4,
        });

        Ok(DriftAuditReport {
            target: target.display().to_string(),
            driftwatch_mcp_detected: self.server_js_path.is_some(),
            entries,
        })
    }

    /// Register discovered dependencies from a target into local `atrisorb/driftwatch`
    /// (`add_platform` via MCP when available).
    ///
    /// # Errors
    /// Returns an error if local `driftwatch` MCP is unavailable.
    pub async fn sync_target_to_driftwatch(
        &self,
        target: &Path,
        max_deps: usize,
    ) -> Result<Vec<String>> {
        let deps = extract_dependencies_from_path(target, max_deps.clamp(1, 20))?;
        let mut synced = Vec::new();
        for dep in deps {
            let (kind, url) = match dep.ecosystem {
                DepEcosystem::Npm => ("npm", dep.name.clone()),
                DepEcosystem::Pypi => ("pypi", dep.name.clone()),
                DepEcosystem::Cargo => (
                    "url_watch",
                    format!("https://crates.io/crates/{}", dep.name),
                ),
                DepEcosystem::Go => ("url_watch", format!("https://pkg.go.dev/{}", dep.name)),
                DepEcosystem::Github => ("feed", dep.name.clone()),
            };
            let res = self
                .call_driftwatch_mcp(
                    "add_platform",
                    json!({
                        "name": dep.name,
                        "type": kind,
                        "url": url,
                        "detect": [dep.name],
                        "note": format!("Auto-registered by reforge from {}", dep.source),
                    }),
                )
                .await;
            match res {
                Ok(_) => synced.push(format!("+ {} ({kind})", dep.name)),
                Err(e) => synced.push(format!("! {} ({e})", dep.name)),
            }
        }
        Ok(synced)
    }

    async fn check_single_dependency(&self, dep: &DiscoveredDependency) -> DriftEntry {
        let latest = match dep.ecosystem {
            DepEcosystem::Npm => self.fetch_npm_latest(&dep.name).await,
            DepEcosystem::Cargo => self.fetch_crates_io_latest(&dep.name).await,
            DepEcosystem::Pypi => self.fetch_pypi_latest(&dep.name).await,
            DepEcosystem::Github => self.fetch_github_latest(&dep.name).await,
            DepEcosystem::Go => self.fetch_go_latest(&dep.name).await,
        };

        let (severity, summary) = match (&dep.version, &latest) {
            (Some(obs), Some((lat, note))) => {
                let sev = compare_semver_drift(obs, lat, note);
                (sev, note.clone())
            }
            (None, Some((lat, note))) => (
                DriftSeverity::Unknown,
                format!("latest={lat} (observed version unknown) {note}"),
            ),
            _ => (
                DriftSeverity::Unknown,
                "upstream registry lookup unavailable or offline".to_owned(),
            ),
        };

        DriftEntry {
            name: dep.name.clone(),
            ecosystem: dep.ecosystem,
            observed_version: dep.version.clone(),
            latest_version: latest.map(|(v, _)| v),
            severity,
            summary,
            source: dep.source.clone(),
        }
    }

    async fn fetch_npm_latest(&self, pkg: &str) -> Option<(String, String)> {
        let encoded = pkg.replace('/', "%2F");
        let url = format!("https://registry.npmjs.org/{encoded}/latest");
        let resp = self.http.get(&url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let val: Value = resp.json().await.ok()?;
        let ver = val["version"].as_str()?.to_owned();
        let deprecated = val["deprecated"].as_str();
        let note = match deprecated {
            Some(msg) if !msg.is_empty() => {
                let clipped: String = msg.chars().take(80).collect();
                format!("DEPRECATED: {clipped}")
            }
            _ => "npm latest".to_owned(),
        };
        Some((ver, note))
    }

    async fn fetch_crates_io_latest(&self, crate_name: &str) -> Option<(String, String)> {
        let url = format!("https://crates.io/api/v1/crates/{crate_name}");
        let resp = self.http.get(&url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let val: Value = resp.json().await.ok()?;
        let ver = val["crate"]["max_stable_version"]
            .as_str()
            .or_else(|| val["crate"]["newest_version"].as_str())?
            .to_owned();
        Some((ver, "crates.io latest".to_owned()))
    }

    async fn fetch_pypi_latest(&self, pkg: &str) -> Option<(String, String)> {
        let url = format!("https://pypi.org/pypi/{pkg}/json");
        let resp = self.http.get(&url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let val: Value = resp.json().await.ok()?;
        let ver = val["info"]["version"].as_str()?.to_owned();
        Some((ver, "PyPI latest".to_owned()))
    }

    async fn fetch_go_latest(&self, module: &str) -> Option<(String, String)> {
        let encoded = encode_go_module_path(module);
        let url = format!("https://proxy.golang.org/{encoded}/@latest");
        let resp = self.http.get(&url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let val: Value = resp.json().await.ok()?;
        let ver = val["Version"].as_str()?.trim_start_matches('v').to_owned();
        Some((ver, "proxy.golang.org latest".to_owned()))
    }

    async fn fetch_github_latest(&self, repo: &str) -> Option<(String, String)> {
        let url = format!("https://api.github.com/repos/{repo}/releases/latest");
        let mut req = self.http.get(&url);
        if let Some(tok) = crate::config::resolve_env_with_registry_fallback("GITHUB_TOKEN")
            .or_else(|| crate::config::resolve_env_with_registry_fallback("GH_TOKEN"))
        {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let val: Value = resp.json().await.ok()?;
        let tag = val["tag_name"].as_str()?.trim_start_matches('v').to_owned();
        let body = val["body"].as_str().unwrap_or("");
        let lower = body.to_ascii_lowercase();
        let note =
            if lower.contains("security") || lower.contains("cve-") || lower.contains("breaking") {
                "GitHub release mentions breaking/security changes".to_owned()
            } else {
                "GitHub latest release".to_owned()
            };
        Some((tag, note))
    }
}

/// Extract exact dependencies & versions from a directory (`package.json`, `Cargo.toml`,
/// `go.mod`, `requirements.txt`) OR directly from a compiled binary (Rust crate paths
/// `/cargo/registry/src/.../<crate>-<ver>/src`!).
///
/// # Errors
/// Returns an error if reading files fails.
pub fn extract_dependencies_from_path(
    target: &Path,
    max_deps: usize,
) -> Result<Vec<DiscoveredDependency>> {
    let mut deps = Vec::new();
    let mut seen = BTreeSet::new();

    if target.is_dir() {
        // 1. package.json (Node / Electron / Web)
        let pkg_json = target.join("package.json");
        if pkg_json.is_file()
            && let Ok(raw) = std::fs::read_to_string(&pkg_json)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
        {
            for section in ["dependencies", "devDependencies"] {
                if let Some(obj) = val[section].as_object() {
                    for (name, ver) in obj {
                        if seen.insert((DepEcosystem::Npm, name.clone())) {
                            deps.push(DiscoveredDependency {
                                name: name.clone(),
                                version: ver.as_str().map(clean_semver_prefix),
                                ecosystem: DepEcosystem::Npm,
                                source: pkg_json.display().to_string(),
                            });
                        }
                    }
                }
            }
        }

        // 2. Cargo.toml (Rust)
        let cargo_toml = target.join("Cargo.toml");
        if cargo_toml.is_file()
            && let Ok(raw) = std::fs::read_to_string(&cargo_toml)
            && let Ok(val) = toml::from_str::<toml::Value>(&raw)
            && let Some(tbl) = val.get("dependencies").and_then(toml::Value::as_table)
        {
            for (name, spec) in tbl {
                let ver = spec
                    .as_str()
                    .or_else(|| spec.get("version").and_then(toml::Value::as_str))
                    .map(clean_semver_prefix);
                if seen.insert((DepEcosystem::Cargo, name.clone())) {
                    deps.push(DiscoveredDependency {
                        name: name.clone(),
                        version: ver,
                        ecosystem: DepEcosystem::Cargo,
                        source: cargo_toml.display().to_string(),
                    });
                }
            }
        }

        // 3. requirements.txt (Python)
        let reqs = target.join("requirements.txt");
        if reqs.is_file()
            && let Ok(raw) = std::fs::read_to_string(&reqs)
        {
            for line in raw.lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                let (name, ver) = split_py_req(l);
                if !name.is_empty() && seen.insert((DepEcosystem::Pypi, name.clone())) {
                    deps.push(DiscoveredDependency {
                        name,
                        version: ver,
                        ecosystem: DepEcosystem::Pypi,
                        source: reqs.display().to_string(),
                    });
                }
            }
        }

        // 3b. pyproject.toml (PEP 621 / uv)
        let pyproject = target.join("pyproject.toml");
        if pyproject.is_file()
            && let Ok(raw) = std::fs::read_to_string(&pyproject)
            && let Ok(val) = toml::from_str::<toml::Value>(&raw)
            && let Some(arr) = val
                .get("project")
                .and_then(|p| p.get("dependencies"))
                .and_then(toml::Value::as_array)
        {
            for item in arr {
                if let Some(spec) = item.as_str() {
                    let (name, ver) = split_py_req(spec.trim());
                    if !name.is_empty() && seen.insert((DepEcosystem::Pypi, name.clone())) {
                        deps.push(DiscoveredDependency {
                            name,
                            version: ver,
                            ecosystem: DepEcosystem::Pypi,
                            source: pyproject.display().to_string(),
                        });
                    }
                }
            }
        }

        // 4. go.mod (Go)
        let go_mod = target.join("go.mod");
        if go_mod.is_file()
            && let Ok(raw) = std::fs::read_to_string(&go_mod)
        {
            for line in raw.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 && parts[0].contains('.') && parts[1].starts_with('v') {
                    let name = parts[0].to_owned();
                    let ver = Some(parts[1].trim_start_matches('v').to_owned());
                    if seen.insert((DepEcosystem::Go, name.clone())) {
                        deps.push(DiscoveredDependency {
                            name,
                            version: ver,
                            ecosystem: DepEcosystem::Go,
                            source: go_mod.display().to_string(),
                        });
                    }
                }
            }
        }
    } else if target.is_file() {
        let fname = target.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if matches!(
            fname,
            "package.json" | "Cargo.toml" | "requirements.txt" | "pyproject.toml" | "go.mod"
        ) {
            if let Some(parent) = target.parent() {
                return extract_dependencies_from_path(parent, max_deps);
            }
        } else {
            // Binary RE mode: extract embedded Rust crate versions (`crate-1.2.3/src`)
            let hits = extract_strings(
                target,
                8,
                Some(r"[a-z0-9_-]+-[0-9]+\.[0-9]+\.[0-9]+[/\\]src"),
                300,
                false,
            )?;
            let crate_re = Regex::new(r"([a-z][a-z0-9_-]{1,40})-([0-9]+\.[0-9]+\.[0-9]+)[/\\]src")
                .expect("valid static regex");
            for hit in hits {
                for cap in crate_re.captures_iter(&hit.value) {
                    let name = cap[1].to_owned();
                    let ver = cap[2].to_owned();
                    if seen.insert((DepEcosystem::Cargo, name.clone())) {
                        deps.push(DiscoveredDependency {
                            name,
                            version: Some(ver),
                            ecosystem: DepEcosystem::Cargo,
                            source: format!("{}@0x{:x}", target.display(), hit.offset),
                        });
                    }
                }
            }
        }
    }

    deps.truncate(max_deps);
    Ok(deps)
}

fn clean_semver_prefix(raw: &str) -> String {
    raw.trim()
        .trim_start_matches(['^', '~', '=', '>', '<', 'v', ' '])
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_owned()
}

fn split_py_req(line: &str) -> (String, Option<String>) {
    let without_marker = line.split(';').next().unwrap_or(line).trim();
    for sep in ["==", ">=", "~=", "<=", "!=", ">", "<"] {
        if let Some((n, v)) = without_marker.split_once(sep) {
            let pkg = n.split('[').next().unwrap_or(n).trim().to_owned();
            let ver = v.split(',').next().unwrap_or(v).trim().to_owned();
            return (pkg, (!ver.is_empty()).then_some(ver));
        }
    }
    let pkg = without_marker
        .split('[')
        .next()
        .unwrap_or(without_marker)
        .trim()
        .to_owned();
    (pkg, None)
}

/// Encode a Go module path for `proxy.golang.org` by escaping uppercase ASCII letters
/// as `!<lowercase>` per the Go Module Proxy specification.
fn encode_go_module_path(module: &str) -> String {
    let mut out = String::with_capacity(module.len() + 8);
    for ch in module.chars() {
        if ch.is_ascii_uppercase() {
            out.push('!');
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn compare_semver_drift(observed: &str, latest: &str, note: &str) -> DriftSeverity {
    let lower_note = note.to_ascii_lowercase();
    if lower_note.contains("deprecated")
        || lower_note.contains("security")
        || lower_note.contains("breaking")
        || lower_note.contains("cve-")
    {
        return DriftSeverity::SecurityOrBreaking;
    }

    let parse = |s: &str| -> Option<(u64, u64, u64)> {
        let clean = clean_semver_prefix(s);
        let mut parts = clean.split('.');
        let maj = parts.next()?.parse().ok()?;
        let min = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
        let pat = parts
            .next()
            .and_then(|p| p.split('-').next())
            .and_then(|p| p.parse().ok())
            .unwrap_or(0);
        Some((maj, min, pat))
    };

    match (parse(observed), parse(latest)) {
        (Some((omaj, omin, opat)), Some((lmaj, lmin, lpat))) => {
            if lmaj > omaj {
                DriftSeverity::MajorDrift
            } else if lmaj == omaj && (lmin > omin || (lmin == omin && lpat > opat)) {
                DriftSeverity::MinorDrift
            } else {
                DriftSeverity::Current
            }
        }
        _ => DriftSeverity::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn extracts_deps_from_cargo_and_binary_crate_strings() -> Result<()> {
        let dir = tempdir()?;
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n[dependencies]\ntokio = { version = \"1.40\" }\nserde = \"1.0.200\"\n",
        )?;
        let deps = extract_dependencies_from_path(dir.path(), 20)?;
        assert_eq!(deps.len(), 2);
        assert!(
            deps.iter()
                .any(|d| d.name == "tokio" && d.version.as_deref() == Some("1.40"))
        );

        // Binary with embedded rust crate path
        let bin = dir.path().join("sample.bin");
        std::fs::write(
            &bin,
            b"\x00\x00/cargo/registry/src/reqwest-0.11.24/src/lib.rs\x00",
        )?;
        let bin_deps = extract_dependencies_from_path(&bin, 20)?;
        assert_eq!(bin_deps.len(), 1);
        assert_eq!(bin_deps[0].name, "reqwest");
        assert_eq!(bin_deps[0].version.as_deref(), Some("0.11.24"));
        Ok(())
    }

    #[test]
    fn semver_drift_classification_works() {
        assert_eq!(
            compare_semver_drift("1.2.3", "1.2.3", "ok"),
            DriftSeverity::Current
        );
        assert_eq!(
            compare_semver_drift("1.2.3", "1.4.0", "ok"),
            DriftSeverity::MinorDrift
        );
        assert_eq!(
            compare_semver_drift("1.2.3", "2.0.0", "ok"),
            DriftSeverity::MajorDrift
        );
        assert_eq!(
            compare_semver_drift("1.2.3", "1.2.4", "DEPRECATED: migrate"),
            DriftSeverity::SecurityOrBreaking
        );
    }

    #[test]
    fn extracts_pyproject_toml_and_encodes_go_module_paths() -> Result<()> {
        let dir = tempdir()?;
        std::fs::write(
            dir.path().join("pyproject.toml"),
            "[project]\nname = \"demo\"\ndependencies = [\"httpx[http2]>=0.28.0\", \"pydantic==2.11.0; python_version >= '3.11'\"]\n",
        )?;
        let deps = extract_dependencies_from_path(dir.path(), 20)?;
        assert!(
            deps.iter()
                .any(|d| d.name == "httpx" && d.version.as_deref() == Some("0.28.0"))
        );
        assert!(
            deps.iter()
                .any(|d| d.name == "pydantic" && d.version.as_deref() == Some("2.11.0"))
        );

        assert_eq!(
            encode_go_module_path("github.com/Azure/azure-sdk-for-go"),
            "github.com/!azure/azure-sdk-for-go"
        );
        Ok(())
    }
}
