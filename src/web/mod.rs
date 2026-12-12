//! Native Web, Playwright, HAR, and SourceMap Reverse Engineering toolkit.
//!
//! Combines:
//! - Fast pure-Rust static web recon (`web_static_recon`) — headers, frameworks,
//!   `<script src>`, hydration JSON blobs, source maps, API hints.
//! - Native Playwright dynamic capture (`playwright_capture`) — rendered DOM,
//!   XHR/Fetch/GraphQL/WebSocket network inventory, JS chunks, storage keys,
//!   and desktop/mobile screenshots in an isolated sandbox directory.
//! - Pure-Rust HAR distiller (`parse_har_summary`) and path-safe SourceMap
//!   unpacker (`unpack_sourcemap`).

use crate::error::{ReforgeError, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

/// Result of fast static HTTP web reconnaissance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebReconReport {
    /// Final resolved URL.
    pub url: String,
    /// HTTP status code.
    pub status: u16,
    /// Key identifying response headers.
    pub headers: BTreeMap<String, String>,
    /// Detected frontend/backend frameworks and bundlers.
    pub frameworks: Vec<String>,
    /// External script URLs discovered in HTML.
    pub scripts: Vec<String>,
    /// Stylesheet / preload asset links.
    pub stylesheets: Vec<String>,
    /// Discovered API / GraphQL / WebSocket path hints.
    pub api_hints: Vec<String>,
    /// Hydration state blocks found (`__NEXT_DATA__`, `__NUXT__`, etc.).
    pub hydration_markers: Vec<String>,
    /// Page title (if present).
    pub title: Option<String>,
}

impl WebReconReport {
    /// Render a compact, evidence-tagged Markdown summary.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::with_capacity(1536);
        let _ = writeln!(out, "### Static Web RE Recon: `{}`", self.url);
        let _ = writeln!(
            out,
            "- **HTTP Status [SEEN]**: {} | **Title**: {}",
            self.status,
            self.title.as_deref().unwrap_or("(none)")
        );
        if !self.frameworks.is_empty() {
            let _ = writeln!(
                out,
                "- **Detected Stack [SEEN]**: {}",
                self.frameworks.join(", ")
            );
        }
        if !self.hydration_markers.is_empty() {
            let _ = writeln!(
                out,
                "- **Hydration State [SEEN]**: {}",
                self.hydration_markers.join(", ")
            );
        }
        if !self.headers.is_empty() {
            out.push_str("- **Key Headers [SEEN]**: ");
            let pairs: Vec<String> = self
                .headers
                .iter()
                .map(|(k, v)| format!("`{k}: {v}`"))
                .collect();
            let _ = writeln!(out, "{}", pairs.join(" | "));
        }
        if !self.scripts.is_empty() {
            let _ = writeln!(out, "\n**Scripts ({})**:", self.scripts.len());
            for s in self.scripts.iter().take(25) {
                let _ = writeln!(out, "  - `{s}`");
            }
        }
        if !self.api_hints.is_empty() {
            let _ = writeln!(
                out,
                "\n**API / Endpoint Hints ({})**:",
                self.api_hints.len()
            );
            for a in self.api_hints.iter().take(25) {
                let _ = writeln!(out, "  - `{a}`");
            }
        }
        out
    }
}

/// Result of a Playwright dynamic capture saved to the sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaywrightCaptureReport {
    pub url: String,
    pub output_dir: PathBuf,
    pub final_url: String,
    pub title: String,
    pub network_requests_count: usize,
    pub api_endpoints: Vec<String>,
    pub script_urls: Vec<String>,
    pub storage_keys: Vec<String>,
    pub console_errors: Vec<String>,
    pub screenshots: Vec<PathBuf>,
    pub dom_snapshot_path: PathBuf,
    pub network_json_path: PathBuf,
}

impl PlaywrightCaptureReport {
    /// Render concise Markdown summary of the Playwright capture.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::with_capacity(1536);
        let _ = writeln!(out, "### Playwright Dynamic Capture: `{}`", self.final_url);
        let _ = writeln!(
            out,
            "- **Title [SEEN]**: {} | **Total Requests**: {}",
            self.title, self.network_requests_count
        );
        let _ = writeln!(
            out,
            "- **Artifacts**: DOM=`{}`, Network=`{}`",
            self.dom_snapshot_path.display(),
            self.network_json_path.display()
        );
        if !self.screenshots.is_empty() {
            let shots: Vec<String> = self
                .screenshots
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            let _ = writeln!(out, "- **Screenshots**: {}", shots.join(", "));
        }
        if !self.api_endpoints.is_empty() {
            let _ = writeln!(
                out,
                "\n**Observed XHR/Fetch/GraphQL Endpoints ({})**:",
                self.api_endpoints.len()
            );
            for ep in self.api_endpoints.iter().take(30) {
                let _ = writeln!(out, "  - `{ep}`");
            }
        }
        if !self.storage_keys.is_empty() {
            let _ = writeln!(
                out,
                "\n**Browser Storage Keys (values redacted)**: {}",
                self.storage_keys.join(", ")
            );
        }
        if !self.console_errors.is_empty() {
            let _ = writeln!(out, "\n**Console Errors ({})**:", self.console_errors.len());
            for e in self.console_errors.iter().take(10) {
                let _ = writeln!(out, "  - {e}");
            }
        }
        out
    }
}

/// Fast pure-Rust HTTP static recon on `url` (no browser launch required).
///
/// # Errors
/// Returns `ReforgeError::ReEngine` if the URL cannot be fetched.
pub async fn web_static_recon(url: &str) -> Result<WebReconReport> {
    let client = reqwest::Client::builder()
        .user_agent(concat!("reforge-web-re/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| ReforgeError::ReEngine(format!("http client init failed: {e}")))?;

    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| ReforgeError::ReEngine(format!("web recon request failed: {e}")))?;

    let status = resp.status().as_u16();
    let final_url = resp.url().to_string();

    let interesting_headers = [
        "server",
        "x-powered-by",
        "content-type",
        "x-vercel-id",
        "x-vercel-cache",
        "cf-ray",
        "x-nextjs-cache",
        "x-nextjs-prerender",
        "content-security-policy",
        "access-control-allow-origin",
        "strict-transport-security",
    ];
    let mut headers = BTreeMap::new();
    for (k, v) in resp.headers() {
        let name = k.as_str().to_ascii_lowercase();
        if interesting_headers.contains(&name.as_str())
            && let Ok(val) = v.to_str()
        {
            headers.insert(name, val.chars().take(180).collect());
        }
    }

    let html = resp
        .text()
        .await
        .map_err(|e| ReforgeError::ReEngine(format!("failed reading HTML body: {e}")))?;

    Ok(parse_static_html(final_url, status, headers, &html))
}

fn parse_static_html(
    final_url: String,
    status: u16,
    headers: BTreeMap<String, String>,
    html: &str,
) -> WebReconReport {
    let title_re = Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("valid static regex");
    let title = title_re
        .captures(html)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().chars().take(140).collect());

    let script_re = Regex::new(r#"(?i)<script[^>]+src=["']([^"']+)["']"#).expect("valid regex");
    let scripts: Vec<String> = script_re
        .captures_iter(html)
        .map(|c| c[1].to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let link_re =
        Regex::new(r#"(?i)<link[^>]+href=["']([^"']+\.css[^"']*)["']"#).expect("valid regex");
    let stylesheets: Vec<String> = link_re
        .captures_iter(html)
        .map(|c| c[1].to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let api_re = Regex::new(
        r#"["']((?:https?://[^"']+|)/(?:api|graphql|v[0-9]+|rpc|_next/data)[^"'\s]{0,120})["']"#,
    )
    .expect("valid regex");
    let api_hints: Vec<String> = api_re
        .captures_iter(html)
        .map(|c| c[1].to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(40)
        .collect();

    let mut frameworks = Vec::new();
    let mut hydration_markers = Vec::new();

    if html.contains("__NEXT_DATA__")
        || html.contains("self.__next_f")
        || html.contains("/_next/static/")
    {
        frameworks.push("Next.js".to_owned());
        if html.contains("__NEXT_DATA__") {
            hydration_markers.push("__NEXT_DATA__".to_owned());
        }
        if html.contains("self.__next_f") {
            hydration_markers.push("self.__next_f (RSC)".to_owned());
        }
    }
    if html.contains("__NUXT__") || html.contains("__NUXT_DATA__") || html.contains("/_nuxt/") {
        frameworks.push("Nuxt.js".to_owned());
        if html.contains("__NUXT_DATA__") {
            hydration_markers.push("__NUXT_DATA__".to_owned());
        } else {
            hydration_markers.push("__NUXT__".to_owned());
        }
    }
    if html.contains("__remixContext") || html.contains("__reactRouterContext") {
        frameworks.push("React Router / Remix".to_owned());
        if html.contains("__reactRouterContext") {
            hydration_markers.push("__reactRouterContext".to_owned());
        } else {
            hydration_markers.push("__remixContext".to_owned());
        }
    }
    if html.contains("data-reactroot") || html.contains("__REACT") {
        frameworks.push("React".to_owned());
    }
    if html.contains("ng-version=") {
        frameworks.push("Angular".to_owned());
    }
    if html.contains("data-sveltekit") || html.contains("__sveltekit") {
        frameworks.push("SvelteKit".to_owned());
    }
    if html.contains("astro-island") {
        frameworks.push("Astro".to_owned());
    }
    if html.contains("q:container") {
        frameworks.push("Qwik".to_owned());
    }
    if html.contains("/@vite/") || html.contains("vite/client") || html.contains("__vite_plugin") {
        frameworks.push("Vite".to_owned());
    }
    if html.contains("window.__INITIAL_STATE__") {
        hydration_markers.push("window.__INITIAL_STATE__".to_owned());
    }
    if html.contains("__APOLLO_STATE__") {
        hydration_markers.push("__APOLLO_STATE__".to_owned());
    }
    if html.contains("sourceMappingURL") {
        hydration_markers.push("sourceMappingURL present".to_owned());
    }

    WebReconReport {
        url: final_url,
        status,
        headers,
        frameworks,
        scripts,
        stylesheets,
        api_hints,
        hydration_markers,
        title,
    }
}

/// Drive native headless **Playwright** to capture rendered DOM, XHR/Fetch/GraphQL
/// traffic, script assets, storage keys, and multi-viewport screenshots into `out_dir`.
///
/// # Errors
/// Returns `ReforgeError::ReEngine` if Node/Playwright is unavailable or execution fails.
pub async fn playwright_capture(
    url: &str,
    out_dir: &Path,
    capture_screenshots: bool,
    wait_ms: u64,
) -> Result<PlaywrightCaptureReport> {
    std::fs::create_dir_all(out_dir)?;
    let script_path = out_dir.join("reforge_pw_capture.mjs");
    let dom_path = out_dir.join("dom.html");
    let net_path = out_dir.join("network.json");
    let summary_path = out_dir.join("summary.json");

    let capture_script = r#"
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';

async function loadPlaywright() {
  for (const name of ['playwright', 'playwright-core']) {
    try {
      return await import(name);
    } catch {}
  }
  const searchRoots = [];
  if (process.env.NODE_PATH) {
    for (const seg of process.env.NODE_PATH.split(path.delimiter)) {
      if (seg.trim()) searchRoots.push(seg.trim());
    }
  }
  try {
    const npmBin = process.platform === 'win32' ? 'npm.cmd' : 'npm';
    const globalRoot = execFileSync(npmBin, ['root', '-g'], { encoding: 'utf8', timeout: 5000 }).trim();
    if (globalRoot) searchRoots.push(globalRoot);
  } catch {}
  const req = createRequire(import.meta.url);
  for (const root of searchRoots) {
    for (const name of ['playwright', 'playwright-core']) {
      const cand = path.join(root, name);
      if (fs.existsSync(cand)) {
        try {
          return req(cand);
        } catch {}
      }
    }
  }
  console.error('Playwright module not found. Install via `npm i -g playwright && npx playwright install chromium` or `reforge setup`.');
  process.exit(42);
}

const pw = await loadPlaywright();

const targetUrl = process.argv[2];
const outDir = process.argv[3];
const takeShots = process.argv[4] === 'true';
const waitMs = Number(process.argv[5] || '1500');

const browser = await pw.chromium.launch({ headless: true });
const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
const page = await context.newPage();

const requests = [];
const apiEndpoints = new Set();
const scriptUrls = new Set();
const consoleErrors = [];

page.on('console', (msg) => {
  if (msg.type() === 'error') consoleErrors.push(msg.text().slice(0, 240));
});

page.on('response', async (res) => {
  try {
    const req = res.request();
    const rtype = req.resourceType();
    const rurl = req.url();
    const method = req.method();
    const status = res.status();
    const ct = res.headers()['content-type'] || '';
    if (rtype === 'script') scriptUrls.add(rurl);
    if (['xhr', 'fetch', 'websocket'].includes(rtype) || ct.includes('json')) {
      apiEndpoints.add(`${method} ${status} ${rurl}`);
    }
    requests.push({ method, url: rurl, resourceType: rtype, status, contentType: ct });
  } catch {}
});

await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 25000 }).catch(() => {});
await page.waitForLoadState('networkidle', { timeout: 6000 }).catch(() => {});
if (waitMs > 0) await page.waitForTimeout(waitMs);

const finalUrl = page.url();
const title = await page.title().catch(() => '');
const html = await page.content().catch(() => '');
fs.writeFileSync(path.join(outDir, 'dom.html'), html, 'utf8');

const storageKeys = await page.evaluate(() => {
  const keys = [];
  try { for (let i = 0; i < localStorage.length; i++) keys.push('local:' + localStorage.key(i)); } catch {}
  try { for (let i = 0; i < sessionStorage.length; i++) keys.push('session:' + sessionStorage.key(i)); } catch {}
  return keys.slice(0, 80);
}).catch(() => []);

const screenshots = [];
if (takeShots) {
  const desktopShot = path.join(outDir, 'desktop-1440.png');
  await page.screenshot({ path: desktopShot, fullPage: false }).catch(() => {});
  screenshots.push(desktopShot);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(300);
  const mobileShot = path.join(outDir, 'mobile-390.png');
  await page.screenshot({ path: mobileShot, fullPage: false }).catch(() => {});
  screenshots.push(mobileShot);
}

fs.writeFileSync(path.join(outDir, 'network.json'), JSON.stringify(requests, null, 2), 'utf8');
const summary = {
  finalUrl,
  title,
  networkRequestsCount: requests.length,
  apiEndpoints: Array.from(apiEndpoints).slice(0, 120),
  scriptUrls: Array.from(scriptUrls).slice(0, 80),
  storageKeys,
  consoleErrors: consoleErrors.slice(0, 30),
  screenshots,
};
fs.writeFileSync(path.join(outDir, 'summary.json'), JSON.stringify(summary, null, 2), 'utf8');
await browser.close();
"#;
    std::fs::write(&script_path, capture_script)?;

    let output = tokio::time::timeout(
        Duration::from_secs(60),
        Command::new("node")
            .arg(&script_path)
            .arg(url)
            .arg(out_dir)
            .arg(if capture_screenshots { "true" } else { "false" })
            .arg(wait_ms.clamp(0, 15_000).to_string())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| ReforgeError::ReEngine("Playwright capture timed out after 60s".to_owned()))?
    .map_err(|e| ReforgeError::ReEngine(format!("failed launching node for Playwright: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ReforgeError::ReEngine(format!(
            "Playwright capture failed (exit {}): {}",
            output.status.code().unwrap_or(-1),
            stderr.trim()
        )));
    }

    let raw_summary = std::fs::read_to_string(&summary_path)?;
    let val: Value = serde_json::from_str(&raw_summary)?;

    let str_list = |key: &str| -> Vec<String> {
        val[key]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };

    Ok(PlaywrightCaptureReport {
        url: url.to_owned(),
        output_dir: out_dir.to_path_buf(),
        final_url: val["finalUrl"].as_str().unwrap_or(url).to_owned(),
        title: val["title"].as_str().unwrap_or("").to_owned(),
        network_requests_count: val["networkRequestsCount"].as_u64().unwrap_or(0) as usize,
        api_endpoints: str_list("apiEndpoints"),
        script_urls: str_list("scriptUrls"),
        storage_keys: str_list("storageKeys"),
        console_errors: str_list("consoleErrors"),
        screenshots: str_list("screenshots")
            .into_iter()
            .map(PathBuf::from)
            .collect(),
        dom_snapshot_path: dom_path,
        network_json_path: net_path,
    })
}

/// Pure-Rust HAR analyzer that compresses massive `.har` network logs into a
/// compact deduplicated API endpoint inventory (zero token waste).
///
/// # Errors
/// Returns an error if the HAR file cannot be read or parsed as JSON.
pub fn parse_har_summary(har_path: &Path, max_endpoints: usize) -> Result<String> {
    let raw = std::fs::read_to_string(har_path)?;
    let val: Value = serde_json::from_str(&raw)?;
    let entries = val["log"]["entries"]
        .as_array()
        .ok_or_else(|| ReforgeError::ReEngine("HAR file missing `log.entries` array".to_owned()))?;

    let mut grouped: BTreeMap<(String, String), (usize, Vec<u64>, String)> = BTreeMap::new();
    for entry in entries {
        let method = entry["request"]["method"]
            .as_str()
            .unwrap_or("GET")
            .to_owned();
        let full_url = entry["request"]["url"].as_str().unwrap_or("");
        // Strip query string params for clean endpoint grouping
        let base_url = full_url.split('?').next().unwrap_or(full_url).to_owned();
        let status = entry["response"]["status"].as_u64().unwrap_or(0);
        let mime = entry["response"]["content"]["mimeType"]
            .as_str()
            .unwrap_or("")
            .to_owned();

        let slot = grouped
            .entry((method, base_url))
            .or_insert_with(|| (0, Vec::new(), mime));
        slot.0 += 1;
        if !slot.1.contains(&status) {
            slot.1.push(status);
        }
    }

    let cap = max_endpoints.clamp(10, 300);
    let mut out = format!(
        "### HAR API Inventory: `{}` ({} total requests -> {} unique endpoints)\n\n",
        har_path.display(),
        entries.len(),
        grouped.len()
    );
    out.push_str("| Method | Endpoint [SEEN] | Hits | Status | MIME |\n|---|---|---|---|---|\n");
    for ((method, url), (hits, statuses, mime)) in grouped.into_iter().take(cap) {
        let st: Vec<String> = statuses.iter().map(ToString::to_string).collect();
        let _ = writeln!(
            out,
            "| `{method}` | `{url}` | {hits} | {} | `{mime}` |",
            st.join(",")
        );
    }
    Ok(out)
}

/// Pure-Rust SourceMap (`.js.map`) unpacker with ArtCraft-style hostile-input path bounds.
///
/// # Errors
/// Returns an error if the sourcemap cannot be parsed or unpacked.
pub fn unpack_sourcemap(map_path: &Path, out_dir: &Path) -> Result<String> {
    let meta = std::fs::metadata(map_path)?;
    if meta.len() > 64 * 1024 * 1024 {
        return Err(ReforgeError::ReEngine(
            "sourcemap exceeds 64 MiB hostile-input safety bound".to_owned(),
        ));
    }

    let raw = std::fs::read_to_string(map_path)?;
    let val: Value = serde_json::from_str(&raw)?;
    let sources = val["sources"]
        .as_array()
        .ok_or_else(|| ReforgeError::ReEngine("sourcemap missing `sources` array".to_owned()))?;
    let contents = val["sourcesContent"].as_array();

    std::fs::create_dir_all(out_dir)?;
    let mut unpacked = 0usize;
    let mut listed = Vec::new();

    for (idx, src_val) in sources.iter().enumerate() {
        if unpacked >= 500 {
            break;
        }
        let Some(src_name) = src_val.as_str() else {
            continue;
        };
        listed.push(src_name.to_owned());
        if let Some(body) = contents.and_then(|c| c.get(idx)).and_then(Value::as_str) {
            let safe_rel = sanitize_relative_path(src_name);
            let dest = out_dir.join(&safe_rel);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&dest, body)?;
            unpacked += 1;
        }
    }

    let mut out = format!(
        "### SourceMap Inspection: `{}`\n- **Total `sources[]` [SEEN]**: {}\n- **Unpacked `sourcesContent` files**: {} -> `{}`\n",
        map_path.display(),
        sources.len(),
        unpacked,
        out_dir.display()
    );
    for s in listed.iter().take(25) {
        let _ = writeln!(out, "  - `{s}`");
    }
    if listed.len() > 25 {
        let _ = writeln!(out, "  - ... (+{} more)", listed.len() - 25);
    }
    Ok(out)
}

/// Strictly confine any unpacked sourcemap/archive path inside its target directory
/// (zero path traversal, inspired by ArtCraft `craft-ext-store`).
fn sanitize_relative_path(raw: &str) -> PathBuf {
    let stripped = raw
        .trim_start_matches("webpack:///")
        .trim_start_matches("vite:///")
        .trim_start_matches("file:///")
        .replace([':', '*', '?', '"', '<', '>', '|'], "_");
    let mut clean = PathBuf::new();
    for comp in Path::new(&stripped).components() {
        if let Component::Normal(seg) = comp {
            clean.push(seg);
        }
    }
    if clean.as_os_str().is_empty() {
        PathBuf::from("source.js")
    } else {
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_har_and_unpacks_sourcemap_safely() -> Result<()> {
        let dir = tempdir()?;
        let har = dir.path().join("trace.har");
        std::fs::write(
            &har,
            r#"{"log":{"entries":[
                {"request":{"method":"POST","url":"https://api.example.test/v1/auth?token=abc"},"response":{"status":200,"content":{"mimeType":"application/json"}}},
                {"request":{"method":"POST","url":"https://api.example.test/v1/auth?token=xyz"},"response":{"status":401,"content":{"mimeType":"application/json"}}}
            ]}}"#,
        )?;
        let summary = parse_har_summary(&har, 50)?;
        assert!(summary.contains("https://api.example.test/v1/auth"));
        assert!(summary.contains("| 2 |"));

        let map = dir.path().join("bundle.js.map");
        std::fs::write(
            &map,
            r#"{"version":3,"sources":["webpack:///../../escape/src/app.ts"],"sourcesContent":["export const x = 42;"]}"#,
        )?;
        let unpack_dir = dir.path().join("unpacked");
        let report = unpack_sourcemap(&map, &unpack_dir)?;
        assert!(report.contains("Unpacked `sourcesContent` files**: 1"));
        assert!(unpack_dir.join("escape/src/app.ts").is_file());
        Ok(())
    }

    #[test]
    fn static_html_detects_nextjs_rsc_without_vite_false_positive() {
        let html = r#"<!doctype html><html><head><title>Invite Portal</title></head>
            <body><p>Accept your team invite and track activity.</p>
            <script>self.__next_f.push([1,"0:[]\n"])</script></body></html>"#;
        let rep = parse_static_html(
            "https://example.test/invite".to_owned(),
            200,
            BTreeMap::new(),
            html,
        );
        assert!(rep.frameworks.iter().any(|f| f == "Next.js"));
        assert!(rep.hydration_markers.iter().any(|m| m.contains("__next_f")));
        assert!(
            !rep.frameworks.iter().any(|f| f == "Vite"),
            "words like 'invite'/'activity' must not falsely trigger Vite detection"
        );
    }
}
