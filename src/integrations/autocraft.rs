//! Standalone integration for **`storytold/autocraft`** (GitHub Backlog & Single-Gate Merge Harness)
//! and its standalone DevOps sibling **`storytold/craft-repo-status-app`**.
//!
//! `autocraft` is a TypeScript / Node 24+ / `pnpm` / SQLite (`mirror.db`) / `gh` CLI
//! repository maintenance harness — completely independent of the creative Craft App Suite.
//! It is strictly opt-in in Reforge pipelines (`--autocraft` or `reforge autocraft handoff`).

use crate::error::{ReforgeError, Result};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

/// Genuine item lifecycle states defined by `storytold/autocraft`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoCraftItemState {
    NotStarted,
    Working,
    Waiting,
    NeedsAnswer,
    OnHold,
    Merged,
    Closed,
}

impl AutoCraftItemState {
    /// Canonical string representation used in `storytold/autocraft`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::Working => "working",
            Self::Waiting => "waiting",
            Self::NeedsAnswer => "needs_answer",
            Self::OnHold => "on_hold",
            Self::Merged => "merged",
            Self::Closed => "closed",
        }
    }
}

/// Host discovery snapshot for standalone `storytold/autocraft` & `storytold/craft-repo-status-app`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoCraftBridge {
    /// Resolved `autocraft` task runner binary, if installed.
    pub cli_path: Option<PathBuf>,
    /// Resolved `autocraft-server` operator CLI binary, if installed.
    pub server_path: Option<PathBuf>,
    /// Resolved local SQLite mirror DB (`$AUTOCRAFT_DB` or default `mirror.db`), if present.
    pub mirror_db_path: Option<PathBuf>,
    /// Resolved standalone sibling `craft-repo-status-app` binary, if installed.
    pub repo_status_app_path: Option<PathBuf>,
}

/// Strictly read-only summary of AutoCraft's local SQLite mirror (`mirror.db`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoCraftMirrorSummary {
    pub path: PathBuf,
    pub valid_sqlite_header: bool,
    pub size_bytes: u64,
    pub tables: Vec<String>,
}

/// Inputs for building an opt-in AutoCraft-aligned handoff packet from a Reforge pipeline run.
#[derive(Debug, Clone)]
pub struct AutoCraftHandoffInput<'a> {
    pub pipeline_id: &'a str,
    pub target: &'a str,
    pub mode: &'a str,
    pub goal: &'a str,
    pub target_stack: &'a str,
    pub mechanical_checks: &'a [(String, bool)],
    pub artifacts: Value,
}

impl AutoCraftBridge {
    /// Discover `autocraft`, `autocraft-server`, `mirror.db`, and `craft-repo-status-app`.
    #[must_use]
    pub fn discover() -> Self {
        let cli_path = find_autocraft_bin("autocraft");
        let server_path = find_autocraft_bin("autocraft-server");
        let mirror_db_path = discover_mirror_db();
        let repo_status_app_path = crate::re::tools::find_on_path("craft-repo-status")
            .or_else(|| crate::re::tools::find_on_path("craft-status"));

        Self {
            cli_path,
            server_path,
            mirror_db_path,
            repo_status_app_path,
        }
    }

    /// Inspect a SQLite mirror file strictly read-only (header check + optional `sqlite3 -readonly`).
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if no mirror DB exists or cannot be read.
    pub async fn inspect_mirror_summary_at(path: &Path) -> Result<AutoCraftMirrorSummary> {
        let meta = std::fs::metadata(path)?;
        let mut f = File::open(path)?;
        let mut header = [0u8; 16];
        let n = f.read(&mut header)?;
        let valid_sqlite_header = n == 16 && &header == b"SQLite format 3\0";

        let mut tables = Vec::new();
        if valid_sqlite_header
            && let Some(sqlite_bin) = crate::re::tools::find_on_path("sqlite3")
        {
            let uri = format!("file:{}?mode=ro", path.display());
            if let Ok(Ok(out)) = tokio::time::timeout(
                Duration::from_secs(5),
                Command::new(sqlite_bin)
                    .args([
                        "-readonly",
                        &uri,
                        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name LIMIT 40;",
                    ])
                    .output(),
            )
            .await
                && out.status.success()
            {
                tables = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .map(|l| l.trim().to_owned())
                    .filter(|l| !l.is_empty())
                    .collect();
            }
        }

        Ok(AutoCraftMirrorSummary {
            path: path.to_path_buf(),
            valid_sqlite_header,
            size_bytes: meta.len(),
            tables,
        })
    }

    /// Inspect the discovered `mirror.db` on this machine, if present.
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if no mirror DB was found.
    pub async fn inspect_mirror_summary(&self) -> Result<AutoCraftMirrorSummary> {
        let path = self.mirror_db_path.as_deref().ok_or_else(|| {
            ReforgeError::ReEngine(
                "AutoCraft mirror DB not found (set AUTOCRAFT_DB or run `autocraft-server sync`)"
                    .to_owned(),
            )
        })?;
        Self::inspect_mirror_summary_at(path).await
    }

    /// Build an opt-in AutoCraft-aligned handoff packet using genuine `storytold/autocraft`
    /// item lifecycle states (`waiting` with explicit `wait_condition`, or `needs_answer` with
    /// explicit `maintainer_question` and `model_recommendation`).
    #[must_use]
    pub fn build_handoff_packet(input: &AutoCraftHandoffInput<'_>) -> Value {
        let all_checks_passed = input.mechanical_checks.iter().all(|(_, ok)| *ok);
        let item_state = if all_checks_passed {
            AutoCraftItemState::Waiting
        } else {
            AutoCraftItemState::NeedsAnswer
        };

        let failed_cmds: Vec<&str> = input
            .mechanical_checks
            .iter()
            .filter(|(_, ok)| !*ok)
            .map(|(cmd, _)| cmd.as_str())
            .collect();

        let wait_condition = if item_state == AutoCraftItemState::Waiting {
            Some("maintainer_review_and_ci_green")
        } else {
            None
        };

        let maintainer_prompt = if item_state == AutoCraftItemState::NeedsAnswer {
            Some(json!({
                "question": format!(
                    "Mechanical verification failed for: {}. Should Reforge patch and retry or accept spec-only artifacts?",
                    failed_cmds.join(", ")
                ),
                "model_recommendation": "Inspect `05-verify.md`, fix failing build/test diagnostics in Stage 5, and re-run verification before pushing through AutoCraft's single write gate."
            }))
        } else {
            None
        };

        json!({
            "schema": "reforge.autocraft.packet.v2",
            "tool": "storytold/autocraft",
            "pipeline_id": input.pipeline_id,
            "generated_at": Timestamp::now().to_string(),
            "target": input.target,
            "mode": input.mode,
            "goal": input.goal,
            "target_stack": input.target_stack,
            "item_state": item_state.as_str(),
            "wait_condition": wait_condition,
            "maintainer_prompt": maintainer_prompt,
            "single_gate": {
                "mechanical_checks_passed": all_checks_passed,
                "checks": input
                    .mechanical_checks
                    .iter()
                    .map(|(cmd, ok)| json!({ "command": cmd, "passed": ok }))
                    .collect::<Vec<_>>(),
                "requires_human_approval_before_push": true
            },
            "artifacts": input.artifacts
        })
    }

    /// Render a compact Markdown status summary.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::with_capacity(512);
        let _ = writeln!(
            out,
            "### AutoCraft GitHub Backlog Harness (`storytold/autocraft` — Standalone)"
        );
        let _ = writeln!(
            out,
            "- **`autocraft` CLI**: {}",
            self.cli_path
                .as_ref()
                .map_or_else(|| "not installed".to_owned(), |p| p.display().to_string())
        );
        let _ = writeln!(
            out,
            "- **`autocraft-server` CLI**: {}",
            self.server_path
                .as_ref()
                .map_or_else(|| "not installed".to_owned(), |p| p.display().to_string())
        );
        let _ = writeln!(
            out,
            "- **Local SQLite Mirror (`mirror.db`)**: {}",
            self.mirror_db_path
                .as_ref()
                .map_or_else(|| "not found (set AUTOCRAFT_DB)".to_owned(), |p| p.display().to_string())
        );
        let _ = writeln!(
            out,
            "- **Craft Repo Status (`storytold/craft-repo-status-app`)**: {}",
            self.repo_status_app_path
                .as_ref()
                .map_or_else(|| "not installed".to_owned(), |p| p.display().to_string())
        );
        let _ = writeln!(
            out,
            "- **Integration Mode**: Opt-in (`reforge pipeline run ... --autocraft` or `reforge autocraft handoff <run-id>`)."
        );
        out
    }
}

fn find_autocraft_bin(name: &str) -> Option<PathBuf> {
    if let Some(p) = crate::re::tools::find_on_path(name) {
        return Some(p);
    }
    let home = dirs::home_dir()?;
    // A cloned checkout with dependencies installed: the package declares `src/cli.ts`
    // as its entry point (run with `node`), and does not link it into `node_modules/.bin`.
    let checkout = home.join(".autocraft");
    let entry_point = checkout.join("src").join("cli.ts");
    if checkout.join("node_modules").is_dir() && entry_point.is_file() {
        return Some(entry_point);
    }
    let candidates = if cfg!(windows) {
        vec![
            home.join(".autocraft")
                .join("node_modules")
                .join(".bin")
                .join(format!("{name}.cmd")),
            home.join(".autocraft")
                .join("node_modules")
                .join(".bin")
                .join(format!("{name}.exe")),
        ]
    } else {
        vec![
            home.join(".autocraft")
                .join("node_modules")
                .join(".bin")
                .join(name),
            home.join(".local").join("share").join("pnpm").join(name),
        ]
    };
    candidates.into_iter().find(|p| p.is_file())
}

fn discover_mirror_db() -> Option<PathBuf> {
    if let Some(env_db) = std::env::var_os("AUTOCRAFT_DB") {
        let p = PathBuf::from(env_db);
        if p.is_file() {
            return Some(p);
        }
    }
    let mut candidates = Vec::new();
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join(".local").join("share").join("autocraft").join("mirror.db"));
    }
    if let Some(local) = dirs::data_local_dir() {
        candidates.push(local.join("autocraft").join("mirror.db"));
    }
    candidates.into_iter().find(|p| p.is_file())
}
