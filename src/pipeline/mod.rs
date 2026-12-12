//! Structured 6-stage Hybrid Reverse Engineering Pipeline Engine.
//!
//! Orchestrates deterministic and agentic Reforge tools in strict harmony:
//! `1. Ingest` -> `2. Extract` -> `3. Enrich (Context7 + Driftwatch)`
//! -> `4. Spec` -> `5. Build (Clean-Room)` -> `6. Verify & Parity Gate`.
//!
//! Every stage writes structured JSON & Markdown artifacts into
//! `.reforge/pipelines/<run-id>/` and generates a deterministic
//! `REFORGE_PIPELINE.md` handbook automatically read by the LLM on every turn.

pub mod classifier;
pub mod handbook;

pub use classifier::{
    ClassificationConfidence, ClassificationResult, PipelineBlueprint, PipelineKind,
    ask_llm_to_choose_pipeline, classify_target_deterministic,
};
pub use handbook::generate_pipeline_handbook;

use crate::agent::{AgentEngine, AgentEvent, ApprovalResponse};
use crate::config::AppConfig;
use crate::connectors::ConnectorRegistry;
use crate::error::{ReforgeError, Result};
use crate::integrations::{
    Context7Client, CraftAnythingBridge, CraftSuiteBridge, DriftwatchBridge, InddCliBridge,
    extract_dependencies_from_path, inspect_indd_native,
};
use crate::re::{DiskVolume, EnvironmentProbe, SandboxManager, extract_strings, triage_file};
use crate::session::{ChatMessage, Session};
use crate::web::{playwright_capture, web_static_recon};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Analysis mode governing how deeply internal code vs exterior behavior is analyzed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PipelineMode {
    /// Behavioral/API/interface specification focused on independent clean-room reimplementation.
    #[default]
    CleanRoom,
    /// Full internal structural, symbol, section, and protocol analysis.
    Deep,
}

impl PipelineMode {
    /// Display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::CleanRoom => "clean-room",
            Self::Deep => "deep",
        }
    }
}

/// Ordered stages of a structured Reforge RE pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PipelineStage {
    Ingest = 1,
    Extract = 2,
    Enrich = 3,
    Spec = 4,
    Build = 5,
    Verify = 6,
}

impl PipelineStage {
    /// All stages in execution order.
    pub const ALL: &'static [Self] = &[
        Self::Ingest,
        Self::Extract,
        Self::Enrich,
        Self::Spec,
        Self::Build,
        Self::Verify,
    ];

    /// Display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ingest => "1. Ingest & Sandbox",
            Self::Extract => "2. Extract & Inventory",
            Self::Enrich => "3. Enrich (Context7 + Driftwatch)",
            Self::Spec => "4. Spec Synthesis",
            Self::Build => "5. Clean-Room Build",
            Self::Verify => "6. Verify & Parity Gate",
        }
    }
}

/// Execution status of a single stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StageStatus {
    Pending,
    Completed,
    Skipped,
    Failed,
}

/// Recorded stage telemetry & produced artifact paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageRecord {
    pub stage: PipelineStage,
    pub status: StageStatus,
    pub summary: String,
    pub artifacts: Vec<PathBuf>,
    pub completed_at: Option<Timestamp>,
}

/// Target kind (local artifact/directory or live web URL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    File,
    Directory,
    Url,
}

/// Persistent manifest of a single pipeline run (`manifest.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineRun {
    pub id: String,
    #[serde(default)]
    pub kind: PipelineKind,
    pub target: String,
    pub target_kind: TargetKind,
    pub goal: String,
    pub mode: PipelineMode,
    pub target_stack: String,
    pub use_playwright: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub run_dir: PathBuf,
    pub staged_copy: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handbook_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_disk: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub skipped_optional_tools: BTreeSet<String>,
    pub stages: Vec<StageRecord>,
}

impl PipelineRun {
    /// Return the status of a specific stage.
    #[must_use]
    pub fn stage_status(&self, stage: PipelineStage) -> StageStatus {
        self.stages
            .iter()
            .find(|s| s.stage == stage)
            .map_or(StageStatus::Pending, |s| s.status)
    }

    fn mark_stage(
        &mut self,
        stage: PipelineStage,
        status: StageStatus,
        summary: String,
        artifacts: Vec<PathBuf>,
    ) {
        if let Some(slot) = self.stages.iter_mut().find(|s| s.stage == stage) {
            slot.status = status;
            slot.summary = summary;
            slot.artifacts = artifacts;
            slot.completed_at = Some(Timestamp::now());
        }
        self.updated_at = Timestamp::now();
    }

    /// Format a compact Markdown/CLI status card for this run.
    #[must_use]
    pub fn format_status(&self) -> String {
        let mut out = String::with_capacity(1024);
        let _ = writeln!(out, "=== Pipeline Run `{}` ===", self.id);
        let _ = writeln!(
            out,
            "Archetype: {} ({}) | Mode: {} | Stack: {}",
            self.kind.blueprint().display_name,
            self.kind.blueprint().slug,
            self.mode.label(),
            self.target_stack
        );
        let _ = writeln!(out, "Target : {} ({:?})", self.target, self.target_kind);
        let _ = writeln!(out, "Goal   : {}", self.goal);
        let _ = writeln!(out, "Dir    : {}", self.run_dir.display());
        if let Some(ref hb) = self.handbook_path {
            let _ = writeln!(out, "Handbook: {} (always loaded by LLM)", hb.display());
        }
        out.push_str("\nStages:\n");
        for s in &self.stages {
            let icon = match s.status {
                StageStatus::Completed => "[OK]",
                StageStatus::Pending => "[..]",
                StageStatus::Skipped => "[--]",
                StageStatus::Failed => "[XX]",
            };
            let _ = writeln!(out, "  {icon} {:<36} {}", s.stage.label(), s.summary);
        }
        out
    }
}

/// Options controlling a pipeline execution.
#[derive(Debug, Clone)]
pub struct PipelineOptions {
    pub kind: PipelineKind,
    pub target: String,
    pub goal: String,
    pub mode: PipelineMode,
    pub target_stack: String,
    pub through: PipelineStage,
    pub use_playwright: bool,
    pub enable_network_enrichment: bool,
    pub offline_deterministic_only: bool,
}

/// Persistent store for pipeline runs under `.reforge/pipelines/` (or user dir).
#[derive(Debug, Clone)]
pub struct PipelineStore {
    root: PathBuf,
}

impl PipelineStore {
    /// Construct a pipeline store rooted at `root`.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Save a pipeline run manifest atomically.
    ///
    /// # Errors
    /// Returns an error if directory creation or writing fails.
    pub fn save(&self, run: &PipelineRun) -> Result<()> {
        std::fs::create_dir_all(&run.run_dir)?;
        let path = run.run_dir.join("manifest.json");
        crate::persistence::write_atomic(&path, serde_json::to_vec_pretty(run)?)?;
        Ok(())
    }

    /// Load a pipeline run by ID (exact or prefix match).
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if the ID is missing, empty or ambiguous.
    pub fn load(&self, id_or_prefix: &str) -> Result<PipelineRun> {
        let id_or_prefix = id_or_prefix.trim();
        if id_or_prefix.is_empty() {
            return Err(ReforgeError::ReEngine("pipeline ID cannot be empty".into()));
        }
        let mut candidate = None;
        let mut ambiguous = false;
        for run in self.list() {
            if run.id == id_or_prefix {
                return Ok(run);
            }
            if run.id.starts_with(id_or_prefix) && candidate.replace(run).is_some() {
                ambiguous = true;
            }
        }
        if ambiguous {
            return Err(ReforgeError::ReEngine(format!(
                "ambiguous pipeline ID '{id_or_prefix}', specify more characters"
            )));
        }
        if let Some(run) = candidate {
            return Ok(run);
        }
        Err(ReforgeError::ReEngine(format!(
            "pipeline run '{id_or_prefix}' not found under {}",
            self.root.display()
        )))
    }

    /// List all pipeline runs sorted newest-first.
    #[must_use]
    pub fn list(&self) -> Vec<PipelineRun> {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut runs = Vec::new();
        for entry in entries.flatten() {
            let manifest = entry.path().join("manifest.json");
            if let Ok(raw) = std::fs::read_to_string(manifest)
                && let Ok(run) = serde_json::from_str::<PipelineRun>(&raw)
            {
                runs.push(run);
            }
        }
        runs.sort_by_key(|r| std::cmp::Reverse(r.updated_at));
        runs
    }

    /// Create a new initialized `PipelineRun` manifest.
    #[must_use]
    pub fn create_run(&self, opts: &PipelineOptions) -> PipelineRun {
        let now = Timestamp::now();
        let short_id = Uuid::new_v4().to_string()[..8].to_owned();
        let run_id = format!("{}-{short_id}", now.strftime("%Y%m%d-%H%M%S"));
        let target_kind = classify_target_kind(&opts.target);
        let run_dir = self.root.join(&run_id);

        let stages = PipelineStage::ALL
            .iter()
            .map(|&stage| StageRecord {
                stage,
                status: StageStatus::Pending,
                summary: "pending".to_owned(),
                artifacts: Vec::new(),
                completed_at: None,
            })
            .collect();

        PipelineRun {
            id: run_id,
            kind: opts.kind,
            target: opts.target.clone(),
            target_kind,
            goal: opts.goal.clone(),
            mode: opts.mode,
            target_stack: opts.target_stack.clone(),
            use_playwright: opts.use_playwright,
            created_at: now,
            updated_at: now,
            run_dir,
            staged_copy: None,
            handbook_path: None,
            selected_disk: None,
            skipped_optional_tools: BTreeSet::new(),
            stages,
        }
    }
}

/// Write the deterministic `REFORGE_PIPELINE.md` handbook inside `<run_dir>` AND
/// mirror it to `<project_reforge_dir>/REFORGE_PIPELINE.md` so the LLM always reads it.
///
/// # Errors
/// Returns an error if creating directories or writing files fails.
pub fn write_pipeline_handbook(
    run: &mut PipelineRun,
    project_reforge_dir: &Path,
    env: &EnvironmentProbe,
    selected_disk: Option<&DiskVolume>,
    skipped_optional: &BTreeSet<String>,
) -> Result<PathBuf> {
    std::fs::create_dir_all(&run.run_dir)?;
    run.selected_disk = selected_disk.map(|d| d.name.clone());
    run.skipped_optional_tools = skipped_optional.clone();

    let content = generate_pipeline_handbook(
        run,
        run.kind.blueprint(),
        env,
        selected_disk,
        skipped_optional,
    );
    let run_hb = run.run_dir.join("REFORGE_PIPELINE.md");
    std::fs::write(&run_hb, &content)?;

    // Mirror active handbook at `.reforge/REFORGE_PIPELINE.md` (CLAUDE.md pattern!)
    if std::fs::create_dir_all(project_reforge_dir).is_ok() {
        let _ = std::fs::write(project_reforge_dir.join("REFORGE_PIPELINE.md"), &content);
    }

    run.handbook_path = Some(run_hb.clone());
    Ok(run_hb)
}

/// Execute or resume a structured 6-stage RE pipeline up to `through`.
///
/// # Errors
/// Returns an error if a required stage fails.
#[allow(clippy::too_many_arguments)]
pub async fn execute_pipeline(
    store: &PipelineStore,
    run: &mut PipelineRun,
    through: PipelineStage,
    enable_network_enrichment: bool,
    offline_deterministic_only: bool,
    cfg: &AppConfig,
    env: &EnvironmentProbe,
    sandbox: &SandboxManager,
    registry: &ConnectorRegistry,
) -> Result<()> {
    std::fs::create_dir_all(&run.run_dir)?;
    // Ensure deterministic REFORGE_PIPELINE.md always exists before executing stages
    if run.handbook_path.is_none() {
        let project_reforge = store.root.parent().unwrap_or(&store.root).to_path_buf();
        let skipped = run.skipped_optional_tools.clone();
        let _ = write_pipeline_handbook(run, &project_reforge, env, None, &skipped);
    }
    store.save(run)?;

    // -------------------------------------------------------------------------
    // STAGE 1: Ingest & Sandbox (100% deterministic)
    // -------------------------------------------------------------------------
    if through >= PipelineStage::Ingest
        && run.stage_status(PipelineStage::Ingest) != StageStatus::Completed
    {
        match run.target_kind {
            TargetKind::File => {
                let p = resolve_target_path(&run.target, &env.cwd);
                let staged = sandbox.stage_copy(&p)?;
                run.staged_copy = Some(staged.copy_path.clone());
                run.mark_stage(
                    PipelineStage::Ingest,
                    StageStatus::Completed,
                    format!(
                        "staged isolated copy -> {} (sha={})",
                        staged.copy_path.display(),
                        staged.short_hash
                    ),
                    vec![staged.copy_path],
                );
            }
            TargetKind::Directory => {
                let p = resolve_target_path(&run.target, &env.cwd);
                if !p.is_dir() {
                    return Err(ReforgeError::ReEngine(format!(
                        "directory target does not exist: {}",
                        p.display()
                    )));
                }
                run.staged_copy = Some(p.clone());
                run.mark_stage(
                    PipelineStage::Ingest,
                    StageStatus::Completed,
                    format!("indexed directory target {}", p.display()),
                    vec![p],
                );
            }
            TargetKind::Url => {
                run.mark_stage(
                    PipelineStage::Ingest,
                    StageStatus::Completed,
                    format!("registered web target {}", run.target),
                    Vec::new(),
                );
            }
        }
        store.save(run)?;
    }

    // -------------------------------------------------------------------------
    // STAGE 2: Extract & Inventory (100% deterministic + Playwright for Web)
    // -------------------------------------------------------------------------
    let extract_md_path = run.run_dir.join("01-extract.md");
    let extract_json_path = run.run_dir.join("01-extract.json");
    if through >= PipelineStage::Extract
        && run.stage_status(PipelineStage::Extract) != StageStatus::Completed
    {
        let mut extract_md = String::with_capacity(4096);
        let mut discovered_deps = Vec::new();
        let mut detected_frameworks: Vec<String> = Vec::new();
        let mut artifacts = vec![extract_md_path.clone(), extract_json_path.clone()];

        match run.target_kind {
            TargetKind::File => {
                let target_path = run
                    .staged_copy
                    .clone()
                    .unwrap_or_else(|| resolve_target_path(&run.target, &env.cwd));
                let triage = triage_file(&target_path, cfg.re.max_preview_items)?;
                let strings = extract_strings(&target_path, cfg.re.min_string_len, None, 80, true)?;
                discovered_deps =
                    extract_dependencies_from_path(&target_path, 25).unwrap_or_default();

                extract_md.push_str(&triage.to_compact_markdown());
                let _ = writeln!(
                    extract_md,
                    "\n### Top Extracted Strings ({})",
                    strings.len()
                );
                for s in strings.iter().take(40) {
                    let _ = writeln!(
                        extract_md,
                        "- `0x{:08x}` [{}] `{}`",
                        s.offset, s.encoding, s.value
                    );
                }

                for marker in &triage.markers {
                    if marker.contains("Rust") {
                        detected_frameworks.push("rust".to_owned());
                    }
                    if marker.contains("Go") {
                        detected_frameworks.push("go".to_owned());
                    }
                    if marker.contains("Electron") {
                        detected_frameworks.push("electron".to_owned());
                    }
                    if marker.contains("Flutter") {
                        detected_frameworks.push("flutter".to_owned());
                    }
                }

                let mut indd_json = serde_json::Value::Null;
                let ext_lower = target_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if matches!(ext_lower.as_str(), "indd" | "indt")
                    || triage.detected_format.contains("InDesign")
                {
                    if let Ok(indd_rep) = inspect_indd_native(&target_path) {
                        extract_md.push('\n');
                        extract_md.push_str(&indd_rep.to_markdown());
                        indd_json =
                            serde_json::to_value(&indd_rep).unwrap_or(serde_json::Value::Null);
                    }
                    let indd_cli = InddCliBridge::discover();
                    if indd_cli.binary_path.is_some()
                        && let Ok(info_out) = indd_cli.run_info(&target_path).await
                    {
                        let _ = writeln!(
                            extract_md,
                            "\n#### `indd info` (`storytold/indd-utils`)\n```text\n{}\n```",
                            truncate_for_prompt(&info_out, 2000)
                        );
                    }
                }

                // Craft App Suite format routing & companion `<slug>-cli` / MCP readiness.
                let craft_suite = CraftSuiteBridge::discover();
                let craft_suite_route = craft_suite.route_file(&target_path);
                if let Some(ref route) = craft_suite_route {
                    let _ = writeln!(
                        extract_md,
                        "\n### Craft App Suite Format Synergy\n- **App**: {} (`{}` / `{}`)\n- **Role**: {}\n- **CLI / MCP Ready**: {} (`craft_suite_inspect` `action='mcp_list'` / `mcp_call` / `cli`)\n- **Note**: {}",
                        route.app_name,
                        route.app_slug,
                        route.repo,
                        route.role,
                        if route.mcp_ready {
                            "YES"
                        } else {
                            "not installed locally"
                        },
                        route.note
                    );
                }

                // Complementary standalone `craft-anything-cli` Stage 2 capability probe (zero duplication).
                let mut craft_anything_json = serde_json::Value::Null;
                if !run.skipped_optional_tools.contains("craft-anything") {
                    let ca = CraftAnythingBridge::discover();
                    if ca.is_cli_installed() {
                        let ver = ca.version().await.unwrap_or_else(|_| "unknown".to_owned());
                        let _ = writeln!(
                            extract_md,
                            "\n### Craft Anything Deep Probe Engine (`storytold/craft-anything`)\n- **CLI/MCP Ready**: `{}` (use `conn__craft_anything__*` MCP probes in Stage 4; never nest `rebuild`).",
                            ver.trim()
                        );
                        craft_anything_json = json!({
                            "installed": true,
                            "version": ver.trim(),
                            "mcp_mode": run.mode.label(),
                        });
                    }
                }

                let json_payload = json!({
                    "triage": triage,
                    "strings_sample": strings,
                    "dependencies": discovered_deps,
                    "frameworks": detected_frameworks,
                    "indd_native": indd_json,
                    "craft_suite_route": craft_suite_route,
                    "craft_anything": craft_anything_json,
                });
                std::fs::write(
                    &extract_json_path,
                    serde_json::to_string_pretty(&json_payload)?,
                )?;
            }
            TargetKind::Directory => {
                let dir_path = run
                    .staged_copy
                    .clone()
                    .unwrap_or_else(|| resolve_target_path(&run.target, &env.cwd));
                discovered_deps = extract_dependencies_from_path(&dir_path, 30).unwrap_or_default();
                let _ = writeln!(
                    extract_md,
                    "### Directory Extraction Inventory: `{}`\n",
                    dir_path.display()
                );
                let _ = writeln!(
                    extract_md,
                    "- **Discovered Dependencies [SEEN]**: {}",
                    discovered_deps.len()
                );
                for d in &discovered_deps {
                    let _ = writeln!(
                        extract_md,
                        "  - `{}` ({}) ver=`{}` via `{}`",
                        d.name,
                        d.ecosystem.label(),
                        d.version.as_deref().unwrap_or("?"),
                        d.source
                    );
                }
                let json_payload = json!({
                    "directory": dir_path,
                    "dependencies": discovered_deps,
                });
                std::fs::write(
                    &extract_json_path,
                    serde_json::to_string_pretty(&json_payload)?,
                )?;
            }
            TargetKind::Url => {
                let recon = web_static_recon(&run.target).await?;
                detected_frameworks.extend(recon.frameworks.clone());
                extract_md.push_str(&recon.to_markdown());

                let mut pw_json = serde_json::Value::Null;
                if run.use_playwright {
                    let pw_dir = run.run_dir.join("playwright");
                    match playwright_capture(&run.target, &pw_dir, true, 1500).await {
                        Ok(pw) => {
                            extract_md.push('\n');
                            extract_md.push_str(&pw.to_markdown());
                            artifacts.push(pw.dom_snapshot_path.clone());
                            artifacts.push(pw.network_json_path.clone());
                            pw_json = serde_json::to_value(&pw).unwrap_or(serde_json::Value::Null);
                        }
                        Err(e) => {
                            let _ = writeln!(
                                extract_md,
                                "\n> Playwright capture skipped/unavailable: {e} (fell back cleanly to static HTTP recon)"
                            );
                        }
                    }
                }

                let json_payload = json!({
                    "web_recon": recon,
                    "playwright": pw_json,
                    "frameworks": detected_frameworks,
                });
                std::fs::write(
                    &extract_json_path,
                    serde_json::to_string_pretty(&json_payload)?,
                )?;
            }
        }

        std::fs::write(&extract_md_path, &extract_md)?;
        run.mark_stage(
            PipelineStage::Extract,
            StageStatus::Completed,
            format!(
                "extracted inventory ({} deps, {} frameworks) -> 01-extract.md",
                discovered_deps.len(),
                detected_frameworks.len()
            ),
            artifacts,
        );
        store.save(run)?;
    }

    // -------------------------------------------------------------------------
    // STAGE 3: Enrich (Context7 Live Docs + atrisorb/driftwatch Target Audit)
    // -------------------------------------------------------------------------
    let enrich_md_path = run.run_dir.join("02-enrichment.md");
    if through >= PipelineStage::Enrich
        && run.stage_status(PipelineStage::Enrich) != StageStatus::Completed
    {
        let mut enrich_md = String::with_capacity(4096);
        enrich_md.push_str("# Stage 3: Docs & Drift Enrichment (Context7 + Driftwatch)\n\n");

        if !enable_network_enrichment {
            enrich_md.push_str(
                "Network enrichment disabled (`--offline`). Local deterministic mode active.\n",
            );
            std::fs::write(&enrich_md_path, &enrich_md)?;
            run.mark_stage(
                PipelineStage::Enrich,
                StageStatus::Skipped,
                "offline mode (network enrichment skipped)".to_owned(),
                vec![enrich_md_path.clone()],
            );
        } else {
            // 3A. Driftwatch target audit
            let dw = DriftwatchBridge::discover();
            let mut dep_names: Vec<String> = Vec::new();
            if let Some(ref local_target) = run.staged_copy
                && let Ok(audit) = dw.audit_target(local_target, 15).await
            {
                for e in audit.entries.iter().take(4) {
                    dep_names.push(e.name.clone());
                }
                enrich_md.push_str(&audit.to_markdown());
                enrich_md.push('\n');
            }

            // Also include frameworks detected during Stage 2
            if let Ok(raw_ext) = std::fs::read_to_string(&extract_json_path)
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw_ext)
                && let Some(arr) = v["frameworks"].as_array()
            {
                for fw in arr.iter().filter_map(|x| x.as_str()) {
                    if !dep_names.iter().any(|d| d.eq_ignore_ascii_case(fw)) {
                        dep_names.push(fw.to_owned());
                    }
                }
            }

            // 3B. Context7 RE-focused documentation lookup for top discovered libs
            let c7 = Context7Client::new(None, sandbox.root());
            let mut c7_hits = 0usize;
            for lib in dep_names.into_iter().take(3) {
                let concept = format!("{} architecture API reference", run.goal);
                if let Ok(doc) = c7.resolve_and_query_re(&lib, &concept, 2400).await {
                    let _ = writeln!(
                        enrich_md,
                        "### Context7 Docs: `{}` (`{}`{})\n\n{}\n",
                        lib,
                        doc.library_id,
                        if doc.from_cache { ", cached" } else { "" },
                        doc.content
                    );
                    c7_hits += 1;
                }
            }

            std::fs::write(&enrich_md_path, &enrich_md)?;
            run.mark_stage(
                PipelineStage::Enrich,
                StageStatus::Completed,
                format!("Driftwatch audit + {c7_hits} Context7 doc lookup(s) -> 02-enrichment.md"),
                vec![enrich_md_path.clone()],
            );
        }
        store.save(run)?;
    }

    // -------------------------------------------------------------------------
    // STAGE 4: Spec Synthesis (Agentic with Strict Evidence Discipline)
    // -------------------------------------------------------------------------
    let spec_md_path = run.run_dir.join("03-spec.md");
    if through >= PipelineStage::Spec
        && run.stage_status(PipelineStage::Spec) != StageStatus::Completed
    {
        let extract_text = std::fs::read_to_string(&extract_md_path).unwrap_or_default();
        let enrich_text = std::fs::read_to_string(&enrich_md_path).unwrap_or_default();

        if offline_deterministic_only
            || cfg
                .current_provider()
                .and_then(|p| p.resolve_api_key())
                .is_none()
                && !is_local_provider(cfg)
        {
            let skeleton = build_deterministic_spec_skeleton(run, &extract_text, &enrich_text);
            std::fs::write(&spec_md_path, &skeleton)?;
            run.mark_stage(
                PipelineStage::Spec,
                StageStatus::Completed,
                "generated deterministic evidence-backed spec skeleton -> 03-spec.md".to_owned(),
                vec![spec_md_path.clone()],
            );
        } else {
            let prompt = format!(
                "You are executing Stage 4 (Spec Synthesis) of a Reforge {} RE pipeline.\n\
                 Target: `{}` | Goal: {}\n\
                 Target Clean-Room Stack: `{}`\n\n\
                 Synthesize a crisp, complete, evidence-backed Technical Specification in Markdown.\n\
                 MANDATORY SECTIONS:\n\
                 1. Observed Facts (`[SEEN]` with exact file:offset, symbol, header, or URL)\n\
                 2. Inferred Architecture & Contracts (`[INFERRED]`)\n\
                 3. Unknowns / Verification Needed (`[UNKNOWN]`)\n\
                 4. Data Models, Interfaces / API / IPC Surface\n\
                 5. Clean-Room Implementation Blueprint for `{}`\n\n\
                 --- STAGE 2 EXTRACT ---\n{}\n\n\
                 --- STAGE 3 ENRICHMENT (Context7 + Driftwatch) ---\n{}",
                run.mode.label(),
                run.target,
                run.goal,
                run.target_stack,
                run.target_stack,
                truncate_for_prompt(&extract_text, 12_000),
                truncate_for_prompt(&enrich_text, 8_000),
            );
            let spec_body =
                run_pipeline_agent_step(run, prompt, cfg, env, sandbox, registry).await?;
            std::fs::write(&spec_md_path, &spec_body)?;
            run.mark_stage(
                PipelineStage::Spec,
                StageStatus::Completed,
                format!(
                    "agent synthesized evidence-backed spec ({} B) -> 03-spec.md",
                    spec_body.len()
                ),
                vec![spec_md_path.clone()],
            );
        }
        store.save(run)?;
    }

    // -------------------------------------------------------------------------
    // STAGE 5: Clean-Room Build
    // -------------------------------------------------------------------------
    let build_dir = run.run_dir.join("build");
    let build_log_path = run.run_dir.join("04-build.md");
    if through >= PipelineStage::Build
        && run.stage_status(PipelineStage::Build) != StageStatus::Completed
    {
        std::fs::create_dir_all(&build_dir)?;
        let spec_text = std::fs::read_to_string(&spec_md_path).unwrap_or_default();

        if offline_deterministic_only
            || cfg
                .current_provider()
                .and_then(|p| p.resolve_api_key())
                .is_none()
                && !is_local_provider(cfg)
        {
            let note = format!(
                "# Stage 5: Clean-Room Build Scaffold\n\n\
                 Offline/no-API-key mode: prepared build workspace `{}` targeting `{}`.\n\
                 Configure a provider (`reforge` -> F3) and run `reforge pipeline resume {}` to execute full agentic code synthesis.\n",
                build_dir.display(),
                run.target_stack,
                run.id
            );
            std::fs::write(&build_log_path, &note)?;
            run.mark_stage(
                PipelineStage::Build,
                StageStatus::Skipped,
                format!(
                    "scaffolded build dir {} (configure provider to synthesize code)",
                    build_dir.display()
                ),
                vec![build_log_path.clone(), build_dir.clone()],
            );
        } else {
            let prompt = format!(
                "You are executing Stage 5 (Clean-Room Build) of a Reforge pipeline.\n\
                 Write a clean-room `{}` implementation inside `{}` fulfilling the specification below.\n\
                 Include unit tests verifying core behaviors.\n\
                 Use `write_file` to create all files strictly under `{}`.\n\n\
                 --- STAGE 4 SPECIFICATION ---\n{}",
                run.target_stack,
                build_dir.display(),
                build_dir.display(),
                truncate_for_prompt(&spec_text, 14_000),
            );
            let build_summary =
                run_pipeline_agent_step(run, prompt, cfg, env, sandbox, registry).await?;
            std::fs::write(&build_log_path, &build_summary)?;
            run.mark_stage(
                PipelineStage::Build,
                StageStatus::Completed,
                format!(
                    "synthesized clean-room `{}` build -> {}",
                    run.target_stack,
                    build_dir.display()
                ),
                vec![build_log_path.clone(), build_dir.clone()],
            );
        }
        store.save(run)?;
    }

    // -------------------------------------------------------------------------
    // STAGE 6: Verify & Parity Gate (+ optional craft-anything pixel parity)
    // -------------------------------------------------------------------------
    let verify_md_path = run.run_dir.join("05-verify.md");
    let verify_gate_path = run.run_dir.join("06-verify-gate.json");
    if through >= PipelineStage::Verify
        && run.stage_status(PipelineStage::Verify) != StageStatus::Completed
    {
        let mechanical_checks = run_mechanical_build_checks(&build_dir).await;
        let all_checks_passed = mechanical_checks.iter().all(|(_, ok, _)| *ok);

        // Optional Stage 6 visual parity check via standalone `craft-anything-cli --clean-room web-pixels-compare`
        let ref_png = run.run_dir.join("playwright").join("desktop.png");
        let cand_png = build_dir.join("screenshot.png");
        let mut pixel_parity_json = serde_json::Value::Null;
        if ref_png.is_file()
            && cand_png.is_file()
            && !run.skipped_optional_tools.contains("craft-anything")
        {
            let ca = CraftAnythingBridge::discover();
            if ca.is_cli_installed() {
                match ca
                    .compare_web_pixels(&ref_png, &cand_png, &run.run_dir)
                    .await
                {
                    Ok(rep) => {
                        pixel_parity_json =
                            serde_json::to_value(&rep).unwrap_or(serde_json::Value::Null);
                    }
                    Err(e) => {
                        pixel_parity_json = json!({ "error": e.to_string() });
                    }
                }
            }
        }

        let mut verify_md = String::with_capacity(2048);
        let _ = writeln!(
            verify_md,
            "# Stage 6: Verification & Parity Gate (`{}`)\n",
            run.id
        );
        let _ = writeln!(
            verify_md,
            "- **Target**: `{}` ({})",
            run.target,
            run.mode.label()
        );
        let _ = writeln!(verify_md, "- **Build Dir**: `{}`", build_dir.display());
        let _ = writeln!(
            verify_md,
            "- **Mechanical Gate**: {}\n",
            if mechanical_checks.is_empty() {
                "NO BUILD MANIFEST DETECTED (spec-only run)"
            } else if all_checks_passed {
                "PASSED"
            } else {
                "ATTENTION REQUIRED"
            }
        );

        for (cmd, ok, out) in &mechanical_checks {
            let _ = writeln!(
                verify_md,
                "### Check `{cmd}` — {}\n```text\n{}\n```\n",
                if *ok { "PASS" } else { "FAIL" },
                truncate_for_prompt(out, 2000)
            );
        }
        if !pixel_parity_json.is_null() {
            let _ = writeln!(
                verify_md,
                "### Visual Pixel Parity (`craft-anything-cli --clean-room web-pixels-compare`)\n```json\n{}\n```\n",
                serde_json::to_string_pretty(&pixel_parity_json).unwrap_or_default()
            );
        }
        std::fs::write(&verify_md_path, &verify_md)?;

        let artifacts_json = json!({
            "extract_md": extract_md_path,
            "extract_json": extract_json_path,
            "enrichment_md": enrich_md_path,
            "spec_md": spec_md_path,
            "build_dir": build_dir,
            "verify_md": verify_md_path
        });

        let check_pairs: Vec<(String, bool)> = mechanical_checks
            .iter()
            .map(|(cmd, ok, _)| (cmd.clone(), *ok))
            .collect();

        // Neutral Stage 6 verification gate artifact (always emitted).
        let verify_gate = json!({
            "schema": "reforge.verify.gate.v1",
            "pipeline_id": run.id,
            "archetype": run.kind.blueprint().slug,
            "generated_at": Timestamp::now().to_string(),
            "target": run.target,
            "mode": run.mode.label(),
            "goal": run.goal,
            "target_stack": run.target_stack,
            "gate": {
                "mechanical_checks_passed": all_checks_passed,
                "checks": check_pairs
                    .iter()
                    .map(|(cmd, ok)| json!({ "command": cmd, "passed": ok }))
                    .collect::<Vec<_>>(),
                "craft_anything_pixel_parity": pixel_parity_json,
                "requires_human_approval_before_push": true
            },
            "artifacts": artifacts_json
        });
        std::fs::write(
            &verify_gate_path,
            serde_json::to_string_pretty(&verify_gate)?,
        )?;

        let stage_artifacts = vec![verify_md_path.clone(), verify_gate_path.clone()];
        let summary = format!(
            "verified ({} mechanical check(s)) -> 06-verify-gate.json",
            mechanical_checks.len()
        );

        run.mark_stage(
            PipelineStage::Verify,
            StageStatus::Completed,
            summary,
            stage_artifacts,
        );
        store.save(run)?;
    }

    Ok(())
}

async fn run_pipeline_agent_step(
    run: &PipelineRun,
    prompt: String,
    cfg: &AppConfig,
    env: &EnvironmentProbe,
    sandbox: &SandboxManager,
    registry: &ConnectorRegistry,
) -> Result<String> {
    let mut connectors = cfg.connectors.default_enabled.clone();
    // Enable ONLY the connectors recommended by this pipeline's matched archetype
    // (never force creative-suite or GitHub-backlog connectors onto unrelated targets).
    for id in run.kind.blueprint().recommended_connectors {
        connectors.insert((*id).to_owned());
    }
    if run.use_playwright {
        connectors.insert("web-playwright-re".to_owned());
    }
    // Automatically bridge standalone `craft-anything` MCP probes when installed on host.
    if !run.skipped_optional_tools.contains("craft-anything")
        && env.tool("craft-anything").is_some_and(|t| t.is_installed())
    {
        connectors.insert("craft-anything".to_owned());
    }
    let mut session = Session::new(
        cfg.active_provider.clone(),
        cfg.current_model(),
        cfg.agent.security_profile,
        connectors,
    );
    session.push_message(ChatMessage::user(prompt));

    let engine = AgentEngine::new();
    let (tx, mut rx) = mpsc::unbounded_channel::<AgentEvent>();
    let cancel = CancellationToken::new();

    let cfg_c = cfg.clone();
    let env_c = env.clone();
    let sb_c = sandbox.clone();
    let reg_c = registry.clone();
    let tx_c = tx.clone();

    let handle = tokio::spawn(async move {
        engine
            .run_turn(session, &cfg_c, &env_c, &sb_c, &reg_c, tx_c, cancel)
            .await
    });

    let mut final_text = String::new();
    while let Some(ev) = rx.recv().await {
        match ev {
            AgentEvent::ApprovalNeeded(req) => {
                // In pipeline mode, allow sandbox/workspace writes inside pipeline dir; deny destructive.
                let decision = match req.risk {
                    crate::agent::ActionRisk::InstallOrDestructive => ApprovalResponse::Deny,
                    _ => ApprovalResponse::AllowOnce,
                };
                let _ = req.responder.send(decision);
            }
            AgentEvent::TurnComplete(sess) => {
                if let Some(last) = sess.messages.iter().rev().find(|m| {
                    m.role == crate::session::MessageRole::Assistant && !m.content.is_empty()
                }) {
                    final_text = last.content.clone();
                }
                break;
            }
            AgentEvent::Error(e) => {
                return Err(ReforgeError::ReEngine(format!(
                    "pipeline agent step error: {e}"
                )));
            }
            _ => {}
        }
    }
    let _ = handle.await;
    Ok(final_text)
}

async fn run_mechanical_build_checks(build_dir: &Path) -> Vec<(String, bool, String)> {
    let mut results = Vec::new();
    if build_dir.join("Cargo.toml").is_file() {
        let out = tokio::process::Command::new("cargo")
            .args(["test"])
            .current_dir(build_dir)
            .output()
            .await;
        if let Ok(o) = out {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            results.push(("cargo test".to_owned(), o.status.success(), combined));
        }
    } else if build_dir.join("package.json").is_file() {
        let out = tokio::process::Command::new("npm")
            .args(["test"])
            .current_dir(build_dir)
            .output()
            .await;
        if let Ok(o) = out {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            results.push(("npm test".to_owned(), o.status.success(), combined));
        }
    } else if build_dir.join("go.mod").is_file() {
        let out = tokio::process::Command::new("go")
            .args(["test", "./..."])
            .current_dir(build_dir)
            .output()
            .await;
        if let Ok(o) = out {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            results.push(("go test ./...".to_owned(), o.status.success(), combined));
        }
    }
    results
}

fn build_deterministic_spec_skeleton(run: &PipelineRun, extract: &str, enrich: &str) -> String {
    format!(
        "# Stage 4: Evidence-Backed Specification (`{}`)\n\n\
         - **Target**: `{}`\n\
         - **Mode**: `{}` | **Clean-Room Stack**: `{}`\n\
         - **Goal**: {}\n\n\
         ## 1. Observed Evidence (`[SEEN]`)\n\n{}\n\n\
         ## 2. Upstream Docs & Drift Context (Context7 + Driftwatch)\n\n{}\n\n\
         ## 3. Clean-Room Requirements (`[INFERRED]` / `[UNKNOWN]`)\n\n\
         - Reimplement observed behavior cleanly in `{}`.\n\
         - Verify parity in Stage 6 (`05-verify.md` + `06-verify-gate.json`).\n",
        run.id,
        run.target,
        run.mode.label(),
        run.target_stack,
        run.goal,
        extract,
        enrich,
        run.target_stack
    )
}

fn classify_target_kind(target: &str) -> TargetKind {
    let lower = target.trim().to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        TargetKind::Url
    } else if Path::new(target).is_dir() {
        TargetKind::Directory
    } else {
        TargetKind::File
    }
}

fn resolve_target_path(raw: &str, cwd: &Path) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() { p } else { cwd.join(p) }
}

fn is_local_provider(cfg: &AppConfig) -> bool {
    cfg.current_provider()
        .is_some_and(crate::config::ProviderConfig::is_local)
}

fn truncate_for_prompt(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigManager;
    use tempfile::tempdir;

    #[tokio::test]
    async fn deterministic_6_stage_pipeline_produces_verify_gate() -> Result<()> {
        let dir = tempdir()?;
        let sample = dir.path().join("demo.wasm");
        std::fs::write(
            &sample,
            b"\x00asm\x01\x00\x00\x00reforge_pipeline_marker\x00",
        )?;

        let store = PipelineStore::new(dir.path().join("pipelines"));
        let opts = PipelineOptions {
            kind: PipelineKind::WebAssemblyModule,
            target: sample.display().to_string(),
            goal: "Analyze WASM exports and prepare clean-room Rust spec".to_owned(),
            mode: PipelineMode::CleanRoom,
            target_stack: "rust".to_owned(),
            through: PipelineStage::Verify,
            use_playwright: false,
            enable_network_enrichment: false,
            offline_deterministic_only: true,
        };
        let mut run = store.create_run(&opts);
        let cfg = AppConfig::default();
        let cfg_mgr = ConfigManager {
            user_dir: dir.path().join("u"),
            project_dir: dir.path().join("p"),
            project_config_exists: false,
            user_config_exists: false,
        };
        let env = EnvironmentProbe::scan(dir.path().to_path_buf());
        let sandbox = SandboxManager::new(Some(&dir.path().join("sandbox")));
        let reg = ConnectorRegistry::load(&cfg_mgr, false, cfg.connectors.dedup_strategy);

        execute_pipeline(
            &store,
            &mut run,
            PipelineStage::Verify,
            false,
            true,
            &cfg,
            &env,
            &sandbox,
            &reg,
        )
        .await?;

        assert_eq!(
            run.stage_status(PipelineStage::Ingest),
            StageStatus::Completed
        );
        assert_eq!(
            run.stage_status(PipelineStage::Extract),
            StageStatus::Completed
        );
        assert_eq!(
            run.stage_status(PipelineStage::Spec),
            StageStatus::Completed
        );
        assert_eq!(
            run.stage_status(PipelineStage::Verify),
            StageStatus::Completed
        );
        assert!(run.run_dir.join("01-extract.md").is_file());
        assert!(run.run_dir.join("03-spec.md").is_file());
        assert!(run.run_dir.join("06-verify-gate.json").is_file());

        assert!(store.load("").is_err());
        assert_eq!(store.load(&run.id[..8])?.id, run.id);
        let mut another = store.create_run(&opts);
        another.id = format!("{}-other", &run.id[..8]);
        another.run_dir = store.root.join(&another.id);
        store.save(&another)?;
        assert!(store.load(&run.id[..8]).is_err());
        let loaded = store.load(&run.id)?;
        assert_eq!(loaded.id, run.id);
        Ok(())
    }
}
