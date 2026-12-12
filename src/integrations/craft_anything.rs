//! Standalone integration for **`storytold/craft-anything`** (`craft-anything-cli` / `craft-anything`).
//!
//! `craft-anything` is an independent pure-Rust reverse-engineering & evidence engine
//! (NOT a creative app in the Craft App Suite). Reforge integrates it with **zero duplication**:
//!
//! - **Reforge** remains the sole multi-provider LLM client, agent orchestrator, prompt-injection
//!   spotlighting firewall, 3-stage context-hygiene engine, Stage 3 Context7/Driftwatch enricher,
//!   and Git/Diff workbench.
//! - **`craft-anything-cli`** plugs in cleanly as:
//!   1. A live **MCP 2.0 Stdio Server** (`craft-anything-cli mcp --clean-room`) exposed via the
//!      standalone `craft-anything` Connector.
//!   2. A **Stage 2 (`Extract & Inventory`)** complementary deep-evidence probe when installed.
//!   3. A **Stage 6 (`Verify & Parity Gate`)** automated visual pixel-diff engine via
//!      `craft-anything-cli --clean-room web-pixels-compare @compare.json`.
//! - Reforge **never** spawns `craft-anything-cli rebuild` inside `reforge pipeline`, avoiding
//!   competing nested builder loops.

use crate::connectors::schema::{McpBridgeConfig, McpTransport};
use crate::error::{ReforgeError, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

/// Discovery & runtime bridge for standalone `storytold/craft-anything`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CraftAnythingBridge {
    /// Resolved `craft-anything-cli` executable (CLI + MCP stdio server), if installed.
    pub cli_path: Option<PathBuf>,
    /// Resolved `craft-anything` desktop GUI binary, if installed.
    pub gui_path: Option<PathBuf>,
}

/// Structured output from `craft-anything-cli --clean-room web-pixels-compare @compare.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PixelCompareReport {
    pub before_path: PathBuf,
    pub after_path: PathBuf,
    pub compare_json_path: PathBuf,
    pub success: bool,
    pub exit_code: Option<i32>,
    pub raw_output: String,
}

impl CraftAnythingBridge {
    /// Discover `craft-anything-cli` and `craft-anything` across `PATH` and OS-standard dirs.
    #[must_use]
    pub fn discover() -> Self {
        let cli_path = find_binary(&["craft-anything-cli"]);
        let gui_path = find_binary(&["craft-anything"]);
        Self { cli_path, gui_path }
    }

    /// True if `craft-anything-cli` (required for MCP & headless probes) is installed.
    #[must_use]
    pub fn is_cli_installed(&self) -> bool {
        self.cli_path.is_some()
    }

    /// Construct the deterministic MCP 2.0 stdio bridge config for `craft-anything-cli mcp`.
    #[must_use]
    pub fn mcp_bridge_config(clean_room: bool, project_dir: Option<&Path>) -> McpBridgeConfig {
        let mut args = vec![
            "mcp".to_owned(),
            if clean_room {
                "--clean-room".to_owned()
            } else {
                "--deep".to_owned()
            },
        ];
        if let Some(dir) = project_dir {
            args.push("--project".to_owned());
            args.push(dir.display().to_string());
        }
        McpBridgeConfig {
            transport: McpTransport::Stdio,
            command: Some("craft-anything-cli".to_owned()),
            args,
            url: None,
            env: BTreeMap::new(),
            headers: BTreeMap::new(),
        }
    }

    /// Run `craft-anything-cli --version`.
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if the CLI is missing or fails.
    pub async fn version(&self) -> Result<String> {
        self.run_cli(&["--version"]).await
    }

    /// Run `craft-anything-cli doctor` (environment & embedded inspection engine diagnostics).
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if the CLI is missing or fails.
    pub async fn doctor(&self) -> Result<String> {
        self.run_cli(&["doctor"]).await
    }

    /// Run `craft-anything-cli commands` (list all available inspection toolsets).
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if the CLI is missing or fails.
    pub async fn commands(&self) -> Result<String> {
        self.run_cli(&["commands"]).await
    }

    /// Write the canonical `@compare.json` payload inside `work_dir` for `web-pixels-compare`.
    ///
    /// # Errors
    /// Returns an error if creating `work_dir` or writing `compare.json` fails.
    pub fn write_compare_manifest(
        before_png: &Path,
        after_png: &Path,
        work_dir: &Path,
    ) -> Result<PathBuf> {
        std::fs::create_dir_all(work_dir)?;
        let before_abs =
            std::fs::canonicalize(before_png).unwrap_or_else(|_| before_png.to_path_buf());
        let after_abs =
            std::fs::canonicalize(after_png).unwrap_or_else(|_| after_png.to_path_buf());
        let compare_json_path = work_dir.join("compare.json");
        let payload = json!({
            "before": { "path": before_abs },
            "after": { "path": after_abs }
        });
        std::fs::write(&compare_json_path, serde_json::to_string_pretty(&payload)?)?;
        Ok(compare_json_path)
    }

    /// Execute `craft-anything-cli --clean-room web-pixels-compare @<compare.json>` for Stage 6
    /// visual parity verification.
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if `craft-anything-cli` is not installed or execution fails.
    pub async fn compare_web_pixels(
        &self,
        before_png: &Path,
        after_png: &Path,
        work_dir: &Path,
    ) -> Result<PixelCompareReport> {
        let bin = self.cli_path.as_deref().ok_or_else(|| {
            ReforgeError::ReEngine(
                "`craft-anything-cli` (storytold/craft-anything) is not installed".to_owned(),
            )
        })?;
        let compare_json_path = Self::write_compare_manifest(before_png, after_png, work_dir)?;
        let at_arg = format!("@{}", compare_json_path.display());

        let output = tokio::time::timeout(
            Duration::from_secs(30),
            Command::new(bin)
                .args(["--clean-room", "web-pixels-compare", &at_arg])
                .output(),
        )
        .await
        .map_err(|_| {
            ReforgeError::ReEngine("`craft-anything-cli web-pixels-compare` timed out".to_owned())
        })??;

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let raw_output = if stderr.trim().is_empty() {
            stdout
        } else {
            format!("{stdout}\n{stderr}")
        };

        Ok(PixelCompareReport {
            before_path: before_png.to_path_buf(),
            after_path: after_png.to_path_buf(),
            compare_json_path,
            success: output.status.success(),
            exit_code: output.status.code(),
            raw_output,
        })
    }

    /// Render a compact Markdown status summary.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::with_capacity(512);
        let _ = writeln!(
            out,
            "### Craft Anything Engine (`storytold/craft-anything` — Standalone)"
        );
        let _ = writeln!(
            out,
            "- **CLI / MCP Server (`craft-anything-cli`)**: {}",
            self.cli_path
                .as_ref()
                .map_or_else(|| "not installed".to_owned(), |p| p.display().to_string())
        );
        let _ = writeln!(
            out,
            "- **Desktop App (`craft-anything`)**: {}",
            self.gui_path
                .as_ref()
                .map_or_else(|| "not installed".to_owned(), |p| p.display().to_string())
        );
        let _ = writeln!(
            out,
            "- **Reforge Pipeline Role**: MCP 2.0 Stdio probe server (`craft-anything-cli mcp --clean-room`) + Stage 2 evidence enrichment + Stage 6 `web-pixels-compare` visual parity (zero duplication with Reforge orchestrator)."
        );
        out
    }

    async fn run_cli(&self, args: &[&str]) -> Result<String> {
        let bin = self.cli_path.as_deref().ok_or_else(|| {
            ReforgeError::ReEngine(
                "`craft-anything-cli` (storytold/craft-anything) is not installed; install via `git clone https://github.com/storytold/craft-anything && cargo install --path craft-anything/apps/craft-anything-cli`".to_owned(),
            )
        })?;
        let output = tokio::time::timeout(
            Duration::from_secs(15),
            Command::new(bin).args(args).output(),
        )
        .await
        .map_err(|_| {
            ReforgeError::ReEngine("`craft-anything-cli` timed out after 15s".to_owned())
        })??;

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if !output.status.success() {
            return Err(ReforgeError::ReEngine(format!(
                "`craft-anything-cli {}` failed ({}): {}",
                args.join(" "),
                output.status,
                stderr.trim()
            )));
        }
        Ok(if stderr.trim().is_empty() {
            stdout
        } else {
            format!("{stdout}\n{stderr}")
        })
    }
}

fn find_binary(names: &[&str]) -> Option<PathBuf> {
    if let Some(p) = names.iter().find_map(|b| crate::re::tools::find_on_path(b)) {
        return Some(p);
    }
    if let Some(home) = dirs::home_dir() {
        for name in names {
            let bin = if cfg!(windows) {
                format!("{name}.exe")
            } else {
                (*name).to_owned()
            };
            for dir in [
                home.join(".cargo").join("bin"),
                home.join(".local").join("bin"),
            ] {
                let candidate = dir.join(&bin);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}
