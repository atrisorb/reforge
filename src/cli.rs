//! Command-line argument parsing (`clap`) and headless subcommand execution.

use crate::agent::{AgentEngine, AgentEvent, ApprovalResponse};
use crate::awareness::format_awareness_summary;
use crate::config::{AppConfig, ConfigManager, ConfigScope, SecurityProfile};
use crate::connectors::{ConnectorRegistry, ConversionAction};
use crate::error::Result;
use crate::integrations::{
    AutoCraftBridge, AutoCraftHandoffInput, Context7Client, CraftAnythingBridge, CraftSuiteBridge,
    DriftwatchBridge, InddCliBridge, TokenCraftClient, inspect_indd_native,
    validate_and_inspect_craft_theme,
};
use crate::pipeline::{
    ClassificationConfidence, PipelineKind, PipelineMode, PipelineOptions, PipelineStage,
    PipelineStore, ask_llm_to_choose_pipeline, classify_target_deterministic, execute_pipeline,
    write_pipeline_handbook,
};
use crate::re::{
    EnvironmentProbe, SandboxManager, StorageSnapshot, extract_strings, format_mb, hexdump_slice,
    triage_file,
};
use crate::session::{ChatMessage, Session};
use crate::setup::{run_interactive_preflight, run_interactive_setup};
use crate::theme::logo::{render_cli_session_banner, render_logo_png, render_logo_svg};
use crate::theme::resolve_theme;
use crate::tui::run_tui;
use crate::web::{parse_har_summary, playwright_capture, unpack_sourcemap, web_static_recon};
use clap::{Parser, Subcommand, ValueEnum};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Universal cross-platform CLI/TUI LLM agent client specialized for reverse engineering.
#[derive(Debug, Parser)]
#[command(
    name = "reforge",
    version,
    about = "Universal cross-platform CLI/TUI LLM agent client specialized for software reverse engineering",
    long_about = None
)]
pub struct Cli {
    /// Override active LLM provider ID (e.g. openai, anthropic, gemini, xai, mistral, deepseek, openrouter, ollama).
    #[arg(long, global = true)]
    pub provider: Option<String>,

    /// Override active model name.
    #[arg(long, global = true)]
    pub model: Option<String>,

    /// Override theme slug (obsidian, forge-ember, tokyo-night, catppuccin, nord, solarized, high-contrast-dark, high-contrast-light, colorblind-safe, monochrome).
    #[arg(long, global = true)]
    pub theme: Option<String>,

    /// Override security profile (read-only, assisted, autonomous).
    #[arg(long, global = true, value_enum)]
    pub profile: Option<CliSecurityProfile>,

    /// Force pure ASCII glyphs & reduced motion for screen readers or legacy terminals.
    #[arg(long, global = true)]
    pub ascii: bool,

    /// Skip the automatic first-run optional RE tool setup wizard.
    #[arg(long, global = true)]
    pub no_setup: bool,

    /// Optional subcommand (defaults to launching the interactive TUI).
    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// CLI enum mirror for `SecurityProfile`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliSecurityProfile {
    ReadOnly,
    Assisted,
    Autonomous,
}

impl From<CliSecurityProfile> for SecurityProfile {
    fn from(v: CliSecurityProfile) -> Self {
        match v {
            CliSecurityProfile::ReadOnly => Self::ReadOnly,
            CliSecurityProfile::Assisted => Self::Assisted,
            CliSecurityProfile::Autonomous => Self::Autonomous,
        }
    }
}

/// CLI enum mirror for `ConfigScope`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliScope {
    User,
    Project,
}

impl From<CliScope> for ConfigScope {
    fn from(v: CliScope) -> Self {
        match v {
            CliScope::User => Self::User,
            CliScope::Project => Self::Project,
        }
    }
}

/// Supported CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Launch the interactive full-screen TUI workbench (default).
    Chat,
    /// Run the interactive one-by-one optional RE tools installer & setup wizard.
    Setup,
    /// Run a headless / scriptable single-turn agent task.
    Ask {
        /// Prompt instruction for the RE agent.
        prompt: String,
        /// Optional target file path to triage and attach as context before asking.
        #[arg(short, long)]
        file: Option<PathBuf>,
        /// Enable extra connector ID(s) for this turn.
        #[arg(short, long)]
        connector: Vec<String>,
        /// Auto-approve assisted prompts (respecting security profile).
        #[arg(short = 'y', long)]
        yes: bool,
        /// Emit final result as structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Instant zero-dependency pure-Rust RE triage on any artifact (0 LLM tokens!).
    Triage {
        /// Target file path (PE, ELF, Mach-O, WASM, APK, ASAR, SQLite, PCAP, firmware, JS).
        file: PathBuf,
        /// Output full JSON report.
        #[arg(long)]
        json: bool,
        /// Also print top printable strings.
        #[arg(long)]
        strings: bool,
        /// Also print first 256 bytes hexdump.
        #[arg(long)]
        hexdump: bool,
    },
    /// Manage unified Connectors and deterministically convert foreign skills/MCP/plugins.
    Connector {
        #[command(subcommand)]
        action: ConnectorCmd,
    },
    /// Manage User-scope and Project-scope configuration.
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Diagnose host OS, RE tools, active providers, scopes, and connectors.
    Doctor,
    /// Structured 6-stage RE pipeline: Ingest -> Extract -> Enrich -> Spec -> Build -> Verify & Parity Gate.
    Pipeline {
        #[command(subcommand)]
        action: PipelineCmd,
    },
    /// Native Web & Playwright RE tools (static recon, Playwright capture, HAR, SourceMap).
    Web {
        #[command(subcommand)]
        action: WebCmd,
    },
    /// Native harmony with `atrisorb/driftwatch`: audit RE targets/workspaces and sync platforms.
    Drift {
        #[command(subcommand)]
        action: DriftCmd,
    },
    /// Query live version-aware Context7 documentation (cached locally for RE & clean-room builds).
    Docs {
        /// Library/framework name (optionally version-tagged, e.g. 'tokio', 'electron', 'next.js').
        library: String,
        /// Focused single-concept query.
        concept: String,
    },
    /// Offline deterministic Prompt-Injection, Stealth-Unicode & Secret-DLP security tools.
    Defense {
        #[command(subcommand)]
        action: DefenseCmd,
    },
    /// Render the pixel-perfect REFORGE CLI brand logo or export canonical SVG/PNG assets.
    #[command(alias = "banner")]
    Logo {
        /// Optional destination path to export the canonical pixel-art SVG (`crispEdges`).
        #[arg(long)]
        svg: Option<PathBuf>,
        /// Optional destination path to export the lossless canonical RGBA PNG.
        #[arg(long)]
        png: Option<PathBuf>,
        /// Integer pixel scale factor for SVG/PNG export (default: 12 -> 840x144 px).
        #[arg(long, default_value_t = 12)]
        scale: u32,
    },
    /// Total Git synergy: status, colorized diff, log, blame, DLP/Trojan-Source scan, gated commit, checkpoint, and AI diff review.
    Git {
        #[command(subcommand)]
        action: GitCmd,
    },
    /// Universal pure-Rust diff between ANY two files or binary artifacts (unified text diff OR RE Structural Binary Diff).
    Diff {
        /// Baseline / old file or binary artifact path.
        target_a: PathBuf,
        /// Target / new file or binary artifact path.
        target_b: PathBuf,
        /// Force RE Structural Binary Diff mode (sections, imports, exports, strings, entropy, byte deltas).
        #[arg(short, long)]
        binary: bool,
        /// Context lines for unified text diff (default 3).
        #[arg(short = 'U', long, default_value_t = 3)]
        context: usize,
        /// Emit structured JSON report.
        #[arg(long)]
        json: bool,
    },
    /// Craft App Suite (ArtCraft collection): launcher, 16 creative apps, format router, `theme.json`, & standalone `indd-utils`.
    Craft {
        #[command(subcommand)]
        action: CraftCmd,
    },
    /// Standalone `storytold/craft-anything` RE Deep Engine: MCP status, `doctor`, `commands`, & `web-pixels-compare`.
    CraftAnything {
        #[command(subcommand)]
        action: CraftAnythingCmd,
    },
    /// Standalone `storytold/tokencraft` multi-modal AI Gateway: `/ready`, `/v1/catalog/models`, & `/v1/quotes`.
    Tokencraft {
        #[command(subcommand)]
        action: TokencraftCmd,
    },
    /// Standalone `storytold/autocraft` GitHub backlog harness & `craft-repo-status-app` (opt-in handoff & read-only `mirror.db`).
    Autocraft {
        #[command(subcommand)]
        action: AutocraftCmd,
    },
}

/// Craft App Suite (ArtCraft collection) + standalone `indd-utils` CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum CraftCmd {
    /// Inspect `craft-launcher`, `artcraft` core, `craft-extensions` store, and all 16 Craft Apps.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// List all 16 canonical Craft App Suite apps and their supported formats.
    Apps,
    /// Route a file path to its canonical Craft Suite app (and report whether installed).
    Route {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Validate a Craft `theme.json` or `material.json` palette (code-free + WCAG 2.1 contrast).
    Theme {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect an Adobe InDesign `.indd`/`.indt` file (pure-Rust header/XMP + standalone `indd` CLI / sandbox IDML).
    Indd {
        file: PathBuf,
        /// Convert to `.idml` strictly inside the isolated RE sandbox (requires `indd` CLI).
        #[arg(long)]
        convert_idml: bool,
        #[arg(long)]
        json: bool,
    },
}

/// Standalone `storytold/craft-anything` subcommands.
#[derive(Debug, Subcommand)]
pub enum CraftAnythingCmd {
    /// Show `craft-anything-cli` / `craft-anything` discovery & Reforge MCP bridge status.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// List all inspection toolsets exposed by `craft-anything-cli commands`.
    Commands,
    /// Run `craft-anything-cli doctor`.
    Doctor,
    /// Run visual pixel parity via `craft-anything-cli --clean-room web-pixels-compare @compare.json`.
    Compare {
        before_png: PathBuf,
        after_png: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

/// Standalone `storytold/tokencraft` AI Gateway subcommands.
#[derive(Debug, Subcommand)]
pub enum TokencraftCmd {
    /// Probe TokenCraft readiness (`GET /ready`) and local binary status.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Fetch models & modalities from `GET /v1/catalog/models`.
    Catalog {
        #[arg(long)]
        json: bool,
    },
    /// Request a pre-flight quote via `POST /v1/quotes`.
    Quote {
        model: String,
        #[arg(long, default_value = "llm")]
        modality: String,
        #[arg(long, default_value_t = 1000)]
        units: u64,
    },
}

/// Standalone `storytold/autocraft` GitHub backlog harness subcommands.
#[derive(Debug, Subcommand)]
pub enum AutocraftCmd {
    /// Check `autocraft`, `autocraft-server`, read-only `mirror.db`, and `craft-repo-status-app`.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Emit an opt-in AutoCraft packet (`06-autocraft-handoff.json`) for an existing pipeline run ID.
    Handoff {
        run_id: String,
    },
}

/// Git & Diff synergy CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum GitCmd {
    /// Show structured Git repository status (branch, ahead/behind, staged/unstaged/untracked + line stats).
    Status {
        /// Emit structured JSON snapshot.
        #[arg(long)]
        json: bool,
    },
    /// Show colorized unified diff (working tree, staged, revision range, or single path).
    Diff {
        /// Inspect staged (--cached) diff.
        #[arg(long)]
        staged: bool,
        /// Show compact `--stat` summary only.
        #[arg(long)]
        stat: bool,
        /// Base revision or range (e.g. `HEAD~1`, `main..HEAD`).
        #[arg(long)]
        range: Option<String>,
        /// Optional file/directory path filter.
        path: Option<String>,
        /// Disable lockfile/minified noise collapsing.
        #[arg(long)]
        raw: bool,
    },
    /// Show compact commit log.
    Log {
        /// Max commits to display (default 15).
        #[arg(short = 'n', long, default_value_t = 15)]
        limit: usize,
        /// Optional file path filter.
        #[arg(long)]
        path: Option<String>,
        /// Optional commit message search filter.
        #[arg(long)]
        grep: Option<String>,
        /// Optional revision range.
        #[arg(long)]
        range: Option<String>,
        /// Emit structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show a specific commit with colorized diff.
    Show {
        /// Commit hash, tag, or ref (default HEAD).
        #[arg(default_value = "HEAD")]
        rev: String,
        /// Show metadata and `--stat` only.
        #[arg(long)]
        stat: bool,
    },
    /// Bounded `git blame` for a file or line range.
    Blame {
        /// File path inside repository.
        path: String,
        /// 1-based start line.
        #[arg(long)]
        start: Option<usize>,
        /// 1-based inclusive end line.
        #[arg(long)]
        end: Option<usize>,
    },
    /// Stage specific paths (or `--all` for `git add -A`).
    Stage {
        /// Paths to stage.
        paths: Vec<String>,
        /// Stage all changes (`git add -A`).
        #[arg(short = 'A', long)]
        all: bool,
    },
    /// Unstage specific paths (`git reset HEAD --`).
    Unstage {
        /// Paths to unstage.
        paths: Vec<String>,
    },
    /// Commit staged changes after mandatory Secret-DLP & Trojan-Source BiDi security scan.
    Commit {
        /// Commit message.
        #[arg(short, long)]
        message: String,
        /// Override pre-commit secret/BiDi block (only for intentional test fixtures!).
        #[arg(long)]
        allow_secrets: bool,
    },
    /// Zero-token deterministic Secret-DLP, Trojan-Source BiDi & Prompt-Injection audit of a diff.
    Scan {
        /// Scan staged diff (default) or working-tree unstaged diff (`--unstaged`).
        #[arg(long)]
        unstaged: bool,
        /// Emit structured JSON audit report.
        #[arg(long)]
        json: bool,
    },
    /// Create a safe, non-destructive Reforge Git checkpoint without modifying the working tree.
    Checkpoint {
        /// Optional short label (e.g. `before-refactor`).
        label: Option<String>,
    },
    /// Headless LLM engineering & security review of working-tree, staged, or revision diff.
    Review {
        /// Review staged (`--cached`) diff.
        #[arg(long)]
        staged: bool,
        /// Review a specific commit or range (e.g. `HEAD~1..HEAD`).
        #[arg(long)]
        range: Option<String>,
        /// Auto-approve assisted prompts (suspended if tainted).
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

/// Prompt-injection defense & hygiene CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum DefenseCmd {
    /// Deterministically scan a file (SKILL.md, HTML/DOM dump, strings, log) for prompt injection & stealth Unicode (0 LLM tokens).
    Scan {
        /// Target file path to scan.
        path: PathBuf,
        /// Emit structured JSON scan report.
        #[arg(long)]
        json: bool,
    },
}

/// CLI enum mirror for `PipelineMode`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliPipelineMode {
    CleanRoom,
    Deep,
}

impl From<CliPipelineMode> for PipelineMode {
    fn from(v: CliPipelineMode) -> Self {
        match v {
            CliPipelineMode::CleanRoom => Self::CleanRoom,
            CliPipelineMode::Deep => Self::Deep,
        }
    }
}

/// CLI enum mirror for `PipelineStage`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliPipelineStage {
    Ingest,
    Extract,
    Enrich,
    Spec,
    Build,
    Verify,
}

impl From<CliPipelineStage> for PipelineStage {
    fn from(v: CliPipelineStage) -> Self {
        match v {
            CliPipelineStage::Ingest => Self::Ingest,
            CliPipelineStage::Extract => Self::Extract,
            CliPipelineStage::Enrich => Self::Enrich,
            CliPipelineStage::Spec => Self::Spec,
            CliPipelineStage::Build => Self::Build,
            CliPipelineStage::Verify => Self::Verify,
        }
    }
}

/// Pipeline CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum PipelineCmd {
    /// Run a new structured 6-stage RE pipeline against ANY file, directory, or URL
    /// (deterministically classified across 14 archetypes, with LLM ambiguity fallback,
    /// interactive dependency/disk preflight gate, and deterministic `REFORGE_PIPELINE.md`).
    Run {
        /// Target file, directory, or http(s) URL.
        target: String,
        /// Optional explicit pipeline archetype slug (skips auto-classification; see `pipeline blueprints`).
        #[arg(long)]
        kind: Option<String>,
        /// Objective for spec/build synthesis.
        #[arg(short, long, default_value = "Understand architecture, contracts, and produce clean-room spec")]
        goal: String,
        /// Clean-room behavioral mode vs deep internal analysis mode.
        #[arg(long, value_enum, default_value_t = CliPipelineMode::CleanRoom)]
        mode: CliPipelineMode,
        /// Target stack for clean-room build (defaults to archetype default if omitted).
        #[arg(long)]
        stack: Option<String>,
        /// Stop after this stage.
        #[arg(long, value_enum, default_value_t = CliPipelineStage::Verify)]
        through: CliPipelineStage,
        /// Enable Playwright browser capture for web URL targets.
        #[arg(long)]
        playwright: bool,
        /// Skip the interactive dependency/disk preflight gate.
        #[arg(long)]
        skip_preflight: bool,
        /// Run deterministic offline stages only (skip network Context7/Driftwatch and LLM synthesis).
        #[arg(long)]
        offline: bool,
        /// Opt-in: also emit a standalone `storytold/autocraft` single-gate packet (`06-autocraft-handoff.json`) in Stage 6.
        #[arg(long)]
        autocraft: bool,
    },
    /// Deterministically classify a target and inspect its matched archetype & required/optional tools.
    Classify { target: String },
    /// List all 14 built-in agnostic pipeline blueprints and their required/optional toolchains.
    Blueprints,
    /// List persisted pipeline runs.
    List,
    /// Show detailed status and artifacts for a pipeline run ID (or prefix).
    Status { id: String },
    /// Resume an existing pipeline run through a target stage.
    Resume {
        id: String,
        #[arg(long, value_enum, default_value_t = CliPipelineStage::Verify)]
        through: CliPipelineStage,
        #[arg(long)]
        offline: bool,
    },
}

/// Web & Playwright RE subcommands.
#[derive(Debug, Subcommand)]
pub enum WebCmd {
    /// Fast zero-browser static HTTP web recon.
    Recon { url: String },
    /// Native headless Playwright DOM + XHR/Fetch/GraphQL + multi-viewport screenshot capture.
    Capture {
        url: String,
        /// Disable desktop/mobile screenshots.
        #[arg(long)]
        no_screenshots: bool,
        /// Post-load wait time in milliseconds.
        #[arg(long, default_value_t = 1500)]
        wait_ms: u64,
    },
    /// Distill a `.har` archive into a compact deduplicated API endpoint inventory.
    Har {
        file: PathBuf,
        #[arg(long, default_value_t = 80)]
        max_endpoints: usize,
    },
    /// Safely unpack a JavaScript `.js.map` sourcemap into the RE sandbox.
    Sourcemap { file: PathBuf },
}

/// Driftwatch CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum DriftCmd {
    /// Audit a workspace OR reverse-engineered binary against upstream registries.
    Audit {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value_t = 20)]
        max_deps: usize,
    },
    /// Register discovered dependencies from a target into local `atrisorb/driftwatch`.
    Sync {
        path: PathBuf,
        #[arg(long, default_value_t = 15)]
        max_deps: usize,
    },
    /// Query live `get_digest` from local `atrisorb/driftwatch` MCP server.
    Digest,
}

/// Connector CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum ConnectorCmd {
    /// List all available built-in, user, and project connectors.
    List,
    /// Deterministically import & convert ANY skill (SKILL.md), MCP JSON, plugin dir, or rules file.
    Import {
        /// Path to foreign file or directory.
        path: PathBuf,
        /// Target persistence scope.
        #[arg(long, value_enum, default_value_t = CliScope::User)]
        scope: CliScope,
    },
    /// Inspect full metadata and capability hash of a connector.
    Inspect {
        /// Connector ID.
        id: String,
    },
    /// Remove a user- or project-scope connector.
    Remove {
        /// Connector ID.
        id: String,
    },
}

/// Config CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum ConfigCmd {
    /// Print effective merged configuration (API keys redacted).
    Show,
    /// Show exact User Scope and Project Scope file paths.
    Path,
    /// Set a configuration value by dot-path key (e.g. `ui.theme`, `active_provider`, `agent.security_profile`).
    Set {
        /// Dot-path key.
        key: String,
        /// New value.
        value: String,
        /// Target scope to save into.
        #[arg(long, value_enum, default_value_t = CliScope::User)]
        scope: CliScope,
    },
    /// Reset a scope's config file to defaults.
    Reset {
        /// Target scope to reset.
        #[arg(long, value_enum, default_value_t = CliScope::User)]
        scope: CliScope,
    },
}

/// Top-level CLI entrypoint.
///
/// # Errors
/// Returns an error if config loading, I/O, or subcommand execution fails.
pub async fn run_cli(cli: Cli) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let mut cfg_mgr = ConfigManager::discover(&cwd);
    let mut cfg = cfg_mgr.load()?;

    // Apply global CLI overrides
    if let Some(ref prov) = cli.provider {
        cfg.active_provider = prov.clone();
    }
    if let Some(ref model) = cli.model {
        cfg.active_model = Some(model.clone());
    }
    if let Some(ref theme) = cli.theme {
        cfg.ui.theme = theme.clone();
    }
    if let Some(prof) = cli.profile {
        cfg.agent.security_profile = prof.into();
    }
    if cli.ascii {
        cfg.ui.ascii_only = true;
        cfg.ui.reduced_motion = true;
    }

    let env = EnvironmentProbe::scan(cwd.clone());
    let sandbox = SandboxManager::new(cfg.re.sandbox_root.as_deref());
    let mut registry = ConnectorRegistry::load(
        &cfg_mgr,
        cfg.connectors.auto_import_inbox,
        cfg.connectors.dedup_strategy,
    );

    match cli.command {
        None | Some(Commands::Chat) => {
            // First-run one-by-one optional RE tools setup wizard
            if !cfg.re.setup_completed && !cli.no_setup && std::io::IsTerminal::is_terminal(&io::stdin()) {
                run_interactive_setup(&mut cfg_mgr, &mut cfg, &cwd)?;
            }
            loop {
                let fresh_env = EnvironmentProbe::scan(cwd.clone());
                let fresh_reg = ConnectorRegistry::load(
                    &cfg_mgr,
                    cfg.connectors.auto_import_inbox,
                    cfg.connectors.dedup_strategy,
                );
                let (want_setup, mgr_back, cfg_back) =
                    run_tui(cwd.clone(), cfg_mgr, cfg, fresh_env, sandbox.clone(), fresh_reg)
                        .await?;
                cfg_mgr = mgr_back;
                cfg = cfg_back;
                if want_setup {
                    run_interactive_setup(&mut cfg_mgr, &mut cfg, &cwd)?;
                } else {
                    break;
                }
            }
        }
        Some(Commands::Setup) => {
            run_interactive_setup(&mut cfg_mgr, &mut cfg, &cwd)?;
        }
        Some(Commands::Triage {
            file,
            json,
            strings,
            hexdump,
        }) => {
            let report = triage_file(&file, cfg.re.max_preview_items)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", report.to_compact_markdown());
                if strings {
                    let hits = extract_strings(&file, cfg.re.min_string_len, None, 60, true)?;
                    println!("### Top Printable Strings ({})", hits.len());
                    for h in hits {
                        println!("  0x{:08x} [{}] {}", h.offset, h.encoding, h.value);
                    }
                }
                if hexdump {
                    println!("\n### Header Hexdump (first 256 bytes)");
                    println!("{}", hexdump_slice(&file, 0, 256)?);
                }
            }
        }
        Some(Commands::Ask {
            prompt,
            file,
            connector,
            yes,
            json,
        }) => {
            run_headless_ask(
                &cfg, &env, &sandbox, &registry, prompt, file, connector, yes, json,
            )
            .await?;
        }
        Some(Commands::Connector { action }) => match action {
            ConnectorCmd::List => {
                println!(
                    "{:<24} {:<9} {:<12} {:<8} DESCRIPTION",
                    "ID", "SCOPE", "ORIGIN", "TOKENS"
                );
                println!("{}", "-".repeat(86));
                for c in registry.all() {
                    let desc: String = c.description.chars().take(48).collect();
                    println!(
                        "{:<24} {:<9} {:<12} ~{:<7} {}",
                        c.id,
                        c.scope.label(),
                        c.origin.badge(),
                        c.estimated_tokens(),
                        desc
                    );
                }
            }
            ConnectorCmd::Import { path, scope } => {
                let report =
                    registry.import_path(&path, scope.into(), cfg.connectors.dedup_strategy)?;
                println!("Converted source: {}", report.source);
                for act in report.actions {
                    match act {
                        ConversionAction::Created { id, origin } => {
                            println!("  [CREATED] {id} (origin: {})", origin.badge());
                        }
                        ConversionAction::Updated { id, origin } => {
                            println!("  [UPDATED] {id} (origin: {})", origin.badge());
                        }
                        ConversionAction::Deduplicated {
                            candidate_id,
                            existing_id,
                            reason,
                        } => {
                            println!(
                                "  [DEDUPLICATED] {candidate_id} -> existing '{existing_id}' ({reason})"
                            );
                        }
                    }
                }
                for warn in report.security_warnings {
                    eprintln!("  [SECURITY WARNING] {warn}");
                }
            }
            ConnectorCmd::Inspect { id } => {
                if let Some(c) = registry.get(&id) {
                    println!("{}", toml::to_string_pretty(c)?);
                } else {
                    eprintln!("Connector '{id}' not found.");
                }
            }
            ConnectorCmd::Remove { id } => {
                registry.remove(&id)?;
                println!("Removed connector '{id}'.");
            }
        },
        Some(Commands::Config { action }) => match action {
            ConfigCmd::Show => {
                println!("{}", toml::to_string_pretty(&cfg.redacted_clone())?);
            }
            ConfigCmd::Path => {
                println!(
                    "User Scope    : {} (exists: {})",
                    cfg_mgr.config_path(ConfigScope::User).display(),
                    cfg_mgr.user_config_exists
                );
                println!(
                    "Project Scope : {} (exists: {})",
                    cfg_mgr.config_path(ConfigScope::Project).display(),
                    cfg_mgr.project_config_exists
                );
            }
            ConfigCmd::Set { key, value, scope } => {
                cfg.set_by_key(&key, &value)?;
                let path = cfg_mgr.save(&cfg, scope.into())?;
                println!("Updated '{key}' = '{value}' -> {}", path.display());
            }
            ConfigCmd::Reset { scope } => {
                let _ = cfg_mgr.reset(scope.into())?;
                println!(
                    "Reset {} scope config to defaults.",
                    ConfigScope::from(scope).label()
                );
            }
        },
        Some(Commands::Doctor) => {
            let deep_env = EnvironmentProbe::scan_deep(cwd.clone());
            let storage = StorageSnapshot::scan_live();
            let sess = Session::new(
                cfg.active_provider.clone(),
                cfg.current_model(),
                cfg.agent.security_profile,
                cfg.connectors.default_enabled.clone(),
            );
            let meta = vec![
                format!(
                    "Host: {} ({}) | Shell: {} | RE Tools: {}/{}",
                    deep_env.os,
                    deep_env.arch,
                    deep_env.shell,
                    deep_env.installed_count(),
                    deep_env.tools.len()
                ),
                format!(
                    "Model: {}:{} | Profile: {} | Theme: {}",
                    cfg.active_provider,
                    cfg.current_model(),
                    cfg.agent.security_profile.label(),
                    cfg.ui.theme
                ),
                format!(
                    "Defense: {} | DLP: {} | Prompt Cache: {}",
                    cfg.agent.prompt_injection_defense.label(),
                    cfg.agent.secret_redaction.label(),
                    if cfg.agent.prompt_caching { "ON" } else { "OFF" }
                ),
            ];
            println!();
            print!(
                "{}",
                render_cli_session_banner(
                    env!("CARGO_PKG_VERSION"),
                    "Universal Reverse Engineering Agent — Host & Environment Doctor",
                    &meta,
                    cfg.ui.ascii_only,
                )
            );
            println!();
            println!(
                "{}",
                format_awareness_summary(&cfg, &deep_env, &sandbox, &registry, &sess)
            );
            println!("User Config   : {}", cfg_mgr.config_path(ConfigScope::User).display());
            println!("Project Config: {}", cfg_mgr.config_path(ConfigScope::Project).display());
            println!("\nMounted Storage Volumes:");
            for vol in &storage.volumes {
                println!(
                    "  - {:<24} [{:<6}] {}",
                    vol.name,
                    vol.file_system,
                    vol.display_space()
                );
            }
            println!("\nProviders:");
            for p in cfg.providers.values() {
                let active = if p.id == cfg.active_provider { "*" } else { " " };
                println!(
                    "  {active} {:<18} [{:<28}] {}",
                    p.id,
                    p.protocol.label(),
                    p.auth_status_label()
                );
            }
            let config_warnings = cfg.audit_legacy_config();
            if !config_warnings.is_empty() {
                println!(
                    "\nConfig Migration Advisories (non-destructive — existing config.toml overrides defaults):"
                );
                for w in &config_warnings {
                    println!("  [WARN] {}: {}", w.target, w.detail);
                    println!("         -> {}", w.suggestion);
                }
                if config_warnings.len() >= 2 {
                    println!(
                        "  Tip: Keep API keys in env vars and run `reforge config reset --scope user` (or edit via F3) to refresh built-in presets."
                    );
                }
            }
            println!("\nIntegrations:");
            let dw = DriftwatchBridge::discover();
            println!(
                "  - atrisorb/driftwatch : {}",
                dw.server_js_path
                    .as_ref()
                    .map(|p| format!("CONNECTED ({})", p.display()))
                    .unwrap_or_else(|| "Native Rust Registry Auditor active (set REFORGE_DRIFTWATCH_DIR for local MCP)".to_owned())
            );
            println!("  - Context7 Live Docs  : READY (https://mcp.context7.com/mcp + local sandbox cache)");
            let craft_suite = CraftSuiteBridge::discover();
            println!(
                "  - Craft App Suite     : launcher={} | {}/{} apps installed | extensions_store={}",
                if craft_suite.launcher_path.is_some() { "FOUND" } else { "missing" },
                craft_suite.installed_app_count(),
                craft_suite.apps.len(),
                craft_suite
                    .extensions_store_dir
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), |p| p.display().to_string())
            );
            let ca_bridge = CraftAnythingBridge::discover();
            println!(
                "  - Craft Anything      : {} (standalone MCP stdio + Stage 6 web-pixels-compare)",
                ca_bridge
                    .cli_path
                    .as_ref()
                    .map_or_else(|| "not installed (Reforge native triage active)".to_owned(), |p| format!("READY ({})", p.display()))
            );
            let tc_client = TokenCraftClient::from_config(&cfg);
            println!(
                "  - TokenCraft Gateway  : {} (standalone preset -> {})",
                tc_client
                    .binary_path
                    .as_ref()
                    .map_or_else(|| "remote/not installed".to_owned(), |p| format!("FOUND ({})", p.display())),
                tc_client.root_url
            );
            let indd_bridge = InddCliBridge::discover();
            println!(
                "  - indd-utils (INDD)   : {} (standalone CLI + built-in pure-Rust header/XMP fallback)",
                indd_bridge
                    .binary_path
                    .as_ref()
                    .map_or_else(|| "not installed (pure-Rust fallback active)".to_owned(), |p| format!("READY ({})", p.display()))
            );
            let ac_bridge = AutoCraftBridge::discover();
            println!(
                "  - AutoCraft & Status  : cli={} | mirror_db={} | repo-status={} (standalone GitHub automation, opt-in)",
                if ac_bridge.cli_path.is_some() || ac_bridge.server_path.is_some() { "FOUND" } else { "missing" },
                if ac_bridge.mirror_db_path.is_some() { "FOUND" } else { "none" },
                if ac_bridge.repo_status_app_path.is_some() { "FOUND" } else { "missing" }
            );
            println!("\nLLM Hygiene & Prompt-Injection Defense:");
            println!(
                "  - Spotlighting & Taint: mode={} | DLP={} | Compound shell & path guard=ACTIVE",
                cfg.agent.prompt_injection_defense.label(),
                cfg.agent.secret_redaction.label()
            );
            println!(
                "  - Context Hygiene     : auto_prune={} (keep_recent={}) | duplicate_read_guard={} | prompt_caching={} | effort={}",
                cfg.agent.auto_prune_tool_outputs,
                cfg.agent.keep_recent_tool_results,
                cfg.agent.duplicate_call_guard,
                cfg.agent.prompt_caching,
                cfg.agent.reasoning_effort.label()
            );
            println!("\nMissing Optional RE Tools (run `reforge setup` to install one-by-one):");
            for t in deep_env.missing_tools() {
                println!(
                    "  - {:<16} ({:<16} | ~{:<7}) -> {}",
                    t.id,
                    t.category,
                    format_mb(t.estimated_disk_mb),
                    t.install_command
                        .as_deref()
                        .unwrap_or("manual install / native fallback ready")
                );
            }
        }
        Some(Commands::Pipeline { action }) => {
            let store = PipelineStore::new(cfg_mgr.project_dir.join("pipelines"));
            match action {
                PipelineCmd::Blueprints => {
                    println!(
                        "{:<26} {:<10} {:<26} REQUIRED TOOLS",
                        "SLUG", "STACK", "ARCHETYPE"
                    );
                    println!("{}", "-".repeat(94));
                    for k in PipelineKind::ALL {
                        let bp = k.blueprint();
                        let short_name: String = bp.display_name.chars().take(25).collect();
                        let req = if bp.required_tools.is_empty() {
                            "(native built-ins)".to_owned()
                        } else {
                            bp.required_tools.join(", ")
                        };
                        println!(
                            "{:<26} {:<10} {:<26} {}",
                            bp.slug, bp.default_stack, short_name, req
                        );
                    }
                }
                PipelineCmd::Classify { target } => {
                    let cls = classify_target_deterministic(&target, &cwd);
                    let bp = cls.kind.blueprint();
                    println!("Target     : {target}");
                    println!("Pipeline   : {} (`{}`)", bp.display_name, bp.slug);
                    println!("Confidence : {:?}", cls.confidence);
                    println!("Evidence   : {}", cls.evidence.join(" ; "));
                    println!("Required   : {:?}", bp.required_tools);
                    println!("Optional   : {:?}", bp.optional_tools);
                    if !cls.alternatives.is_empty() {
                        let alts: Vec<&str> = cls
                            .alternatives
                            .iter()
                            .map(|k| k.blueprint().slug)
                            .collect();
                        println!("Alternatives: {}", alts.join(", "));
                    }
                }
                PipelineCmd::Run {
                    target,
                    kind,
                    goal,
                    mode,
                    stack,
                    through,
                    playwright,
                    skip_preflight,
                    offline,
                    autocraft,
                } => {
                    let mut active_env = EnvironmentProbe::scan_deep(cwd.clone());
                    let storage = StorageSnapshot::scan_live();

                    // 1. Resolve pipeline archetype deterministically (or ask user -> LLM when ambiguous!)
                    let chosen_kind = if let Some(ref slug) = kind {
                        PipelineKind::from_slug(slug).ok_or_else(|| {
                            crate::error::ReforgeError::Config(format!(
                                "unknown pipeline archetype '{slug}'; run `reforge pipeline blueprints`"
                            ))
                        })?
                    } else {
                        let cls = classify_target_deterministic(&target, &cwd);
                        if cls.confidence == ClassificationConfidence::Ambiguous
                            && !offline
                            && std::io::IsTerminal::is_terminal(&io::stdin())
                        {
                            resolve_ambiguous_pipeline_interactively(
                                &target,
                                &goal,
                                &cls,
                                &cfg,
                                &active_env,
                                &storage,
                            )
                            .await?
                        } else {
                            cls.kind
                        }
                    };

                    let bp = chosen_kind.blueprint();
                    let resolved_stack = stack.unwrap_or_else(|| bp.default_stack.to_owned());

                    // 2. Interactive Dependency & Disk Preflight Gate (locked required + multi-select optional + live disk refresh!)
                    let mut selected_disk = storage
                        .volumes
                        .get(storage.default_index_for_path(&cwd))
                        .cloned();
                    let mut skipped_optional = std::collections::BTreeSet::new();

                    if !skip_preflight && !offline {
                        let theme = resolve_theme(&cfg.ui.theme, cfg.ui.accessibility_mode);
                        let pre = run_interactive_preflight(
                            bp,
                            active_env,
                            &cwd,
                            theme,
                            cfg.ui.ascii_only,
                        )?;
                        active_env = pre.refreshed_env;
                        if !pre.approved {
                            println!("Pipeline preflight cancelled by user (no tools installed).");
                            return Ok(());
                        }
                        selected_disk = pre.selected_disk;
                        skipped_optional = pre.skipped_optional;
                    }

                    // 3. Create run & deterministically write REFORGE_PIPELINE.md (always loaded by LLM!)
                    let opts = PipelineOptions {
                        kind: chosen_kind,
                        target,
                        goal,
                        mode: mode.into(),
                        target_stack: resolved_stack,
                        through: through.into(),
                        use_playwright: playwright || chosen_kind == PipelineKind::WebApplication,
                        enable_network_enrichment: !offline,
                        offline_deterministic_only: offline,
                        emit_autocraft_handoff: autocraft,
                    };
                    let mut run = store.create_run(&opts);
                    let hb_path = write_pipeline_handbook(
                        &mut run,
                        &cfg_mgr.project_dir,
                        &active_env,
                        selected_disk.as_ref(),
                        &skipped_optional,
                    )?;
                    println!(
                        "Generated deterministic pipeline handbook: {} (mirrored to .reforge/REFORGE_PIPELINE.md)",
                        hb_path.display()
                    );

                    // 4. Execute structured 6-stage pipeline
                    execute_pipeline(
                        &store,
                        &mut run,
                        opts.through,
                        opts.enable_network_enrichment,
                        opts.offline_deterministic_only,
                        &cfg,
                        &active_env,
                        &sandbox,
                        &registry,
                    )
                    .await?;
                    println!("{}", run.format_status());
                }
                PipelineCmd::List => {
                    let runs = store.list();
                    if runs.is_empty() {
                        println!("No pipeline runs yet. Start one with `reforge pipeline run <target>`.");
                    } else {
                        println!(
                            "{:<25} {:<20} {:<10} TARGET",
                            "RUN ID", "ARCHETYPE", "STACK"
                        );
                        println!("{}", "-".repeat(84));
                        for r in runs {
                            println!(
                                "{:<25} {:<20} {:<10} {}",
                                r.id,
                                r.kind.blueprint().slug,
                                r.target_stack,
                                r.target
                            );
                        }
                    }
                }
                PipelineCmd::Status { id } => {
                    let run = store.load(&id)?;
                    println!("{}", run.format_status());
                }
                PipelineCmd::Resume {
                    id,
                    through,
                    offline,
                } => {
                    let mut run = store.load(&id)?;
                    let deep_env = EnvironmentProbe::scan_deep(cwd.clone());
                    execute_pipeline(
                        &store,
                        &mut run,
                        through.into(),
                        !offline,
                        offline,
                        &cfg,
                        &deep_env,
                        &sandbox,
                        &registry,
                    )
                    .await?;
                    println!("{}", run.format_status());
                }
            }
        }
        Some(Commands::Web { action }) => match action {
            WebCmd::Recon { url } => {
                let rep = web_static_recon(&url).await?;
                println!("{}", rep.to_markdown());
            }
            WebCmd::Capture {
                url,
                no_screenshots,
                wait_ms,
            } => {
                let ts = jiff::Timestamp::now().strftime("%Y%m%d-%H%M%S");
                let out_dir = sandbox.root().join("playwright").join(ts.to_string());
                let rep = playwright_capture(&url, &out_dir, !no_screenshots, wait_ms).await?;
                println!("{}", rep.to_markdown());
            }
            WebCmd::Har {
                file,
                max_endpoints,
            } => {
                println!("{}", parse_har_summary(&file, max_endpoints)?);
            }
            WebCmd::Sourcemap { file } => {
                let stem = file
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("sourcemap");
                let out_dir = sandbox.root().join("sourcemaps").join(stem);
                println!("{}", unpack_sourcemap(&file, &out_dir)?);
            }
        },
        Some(Commands::Drift { action }) => {
            let dw = DriftwatchBridge::discover();
            match action {
                DriftCmd::Audit { path, max_deps } => {
                    let rep = dw.audit_target(&path, max_deps).await?;
                    println!("{}", rep.to_markdown());
                }
                DriftCmd::Sync { path, max_deps } => {
                    let lines = dw.sync_target_to_driftwatch(&path, max_deps).await?;
                    println!("Synced {} dependency entries to local driftwatch:", lines.len());
                    for l in lines {
                        println!("  {l}");
                    }
                }
                DriftCmd::Digest => {
                    let out = dw
                        .call_driftwatch_mcp("get_digest", serde_json::json!({}))
                        .await?;
                    println!("{out}");
                }
            }
        }
        Some(Commands::Docs { library, concept }) => {
            let c7 = Context7Client::new(None, sandbox.root());
            let res = c7.resolve_and_query_re(&library, &concept, 12_000).await?;
            println!(
                "### Context7 `{}` ({})\n\n{}",
                res.library_id,
                if res.from_cache { "cached" } else { "live" },
                res.content
            );
        }
        Some(Commands::Defense { action }) => match action {
            DefenseCmd::Scan { path, json } => {
                let raw = std::fs::read_to_string(&path)?;
                let report = crate::agent::scan_prompt_injection(&raw, None);
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("=== REFORGE PROMPT-INJECTION SCAN ===");
                    println!("Target          : {}", path.display());
                    println!("Risk            : {} (score: {})", report.risk.label(), report.score);
                    println!("Stealth Unicode : {} char(s) detected", report.invisible_chars_stripped);
                    if report.findings.is_empty() {
                        println!("Findings        : none (clean)");
                    } else {
                        println!("Findings ({}):", report.findings.len());
                        for f in &report.findings {
                            println!("  - [{}] {}: {}", f.severity.label(), f.category, f.detail);
                        }
                    }
                }
            }
        },
        Some(Commands::Logo { svg, png, scale }) => {
            let meta = vec![
                format!(
                    "Host: {} ({}) | Shell: {} | RE Tools: {}/{}",
                    env.os,
                    env.arch,
                    env.shell,
                    env.installed_count(),
                    env.tools.len()
                ),
                format!(
                    "Active: {}:{} | Profile: {} | Theme: {}",
                    cfg.active_provider,
                    cfg.current_model(),
                    cfg.agent.security_profile.label(),
                    cfg.ui.theme
                ),
                "Parity: 70x12 solid-block wordmark (70x6 half-blocks) -> 100% pixel & RGB identical across CLI/TUI/SVG/PNG"
                    .to_owned(),
            ];
            println!();
            print!(
                "{}",
                render_cli_session_banner(
                    env!("CARGO_PKG_VERSION"),
                    "Universal Cross-Platform Reverse Engineering CLI Agent",
                    &meta,
                    cfg.ui.ascii_only,
                )
            );
            if let Some(svg_path) = svg {
                if let Some(parent) = svg_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&svg_path, render_logo_svg(scale))?;
                println!("  Exported canonical SVG -> {}", svg_path.display());
            }
            if let Some(png_path) = png {
                if let Some(parent) = png_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&png_path, render_logo_png(scale))?;
                println!("  Exported canonical PNG -> {}", png_path.display());
            }
        }
        Some(Commands::Git { action }) => {
            handle_cli_git(&cwd, action, &cfg, &env, &sandbox, &registry).await?;
        }
        Some(Commands::Diff {
            target_a,
            target_b,
            binary,
            context,
            json,
        }) => {
            let p_a = if target_a.is_absolute() {
                target_a
            } else {
                cwd.join(target_a)
            };
            let p_b = if target_b.is_absolute() {
                target_b
            } else {
                cwd.join(target_b)
            };
            let out = crate::git::diff_files_auto(&p_a, &p_b, binary, context)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                match out {
                    crate::git::UniversalDiffOutput::Text {
                        path_a,
                        path_b,
                        identical,
                        additions,
                        deletions,
                        unified,
                    } => {
                        if identical {
                            println!("IDENTICAL [SEEN]: `{path_a}` == `{path_b}` (0 changes)");
                        } else {
                            println!("Text Diff [SEEN]: `{path_a}` vs `{path_b}` (+{additions} / -{deletions})\n");
                            print!("{}", crate::git::render_diff_ansi(&unified, cfg.ui.ascii_only));
                        }
                    }
                    crate::git::UniversalDiffOutput::Binary(rep) => {
                        println!("{}", rep.format_markdown());
                    }
                }
            }
        }
        Some(Commands::Craft { action }) => {
            let bridge = CraftSuiteBridge::discover();
            match action {
                CraftCmd::Status { json } => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&bridge)?);
                    } else {
                        println!("{}", bridge.to_markdown());
                    }
                }
                CraftCmd::Apps => {
                    println!(
                        "{:<16} {:<26} {:<28} STATUS",
                        "APP", "REPO", "FORMATS"
                    );
                    println!("{}", "-".repeat(88));
                    for app in &bridge.apps {
                        let st = if app.installed { "INSTALLED" } else { "via craft-launcher" };
                        println!(
                            "{:<16} {:<26} {:<28} {st}",
                            app.name,
                            app.repo,
                            app.extensions.join(",")
                        );
                    }
                }
                CraftCmd::Route { file, json } => {
                    let p = if file.is_absolute() { file } else { cwd.join(file) };
                    if let Some(route) = bridge.route_file(&p) {
                        if json {
                            println!("{}", serde_json::to_string_pretty(&route)?);
                        } else {
                            println!("Target : {}", route.target.display());
                            println!("App    : {} ({})", route.app_name, route.repo);
                            println!("Role   : {}", route.role);
                            println!(
                                "Status : {}",
                                route.installed_path.as_ref().map_or_else(
                                    || "not installed locally".to_owned(),
                                    |x| format!("INSTALLED ({})", x.display())
                                )
                            );
                            println!("Note   : {}", route.note);
                        }
                    } else {
                        println!("No canonical Craft App Suite routing for `{}`.", p.display());
                    }
                }
                CraftCmd::Theme { path, json } => {
                    let p = if path.is_absolute() { path } else { cwd.join(path) };
                    let rep = validate_and_inspect_craft_theme(&p)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep)?);
                    } else {
                        println!(
                            "Craft {} `{}`: code_free={} | tokens={} | fg={} | bg={} | WCAG={}",
                            rep.format,
                            rep.name,
                            rep.code_free,
                            rep.color_tokens_found,
                            rep.fg_hex.as_deref().unwrap_or("n/a"),
                            rep.bg_hex.as_deref().unwrap_or("n/a"),
                            rep.wcag_grade
                        );
                    }
                }
                CraftCmd::Indd {
                    file,
                    convert_idml,
                    json,
                } => {
                    let p = if file.is_absolute() { file } else { cwd.join(file) };
                    let rep = inspect_indd_native(&p)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep)?);
                    } else {
                        println!("{}", rep.to_markdown());
                    }
                    if convert_idml {
                        let cli = InddCliBridge::discover();
                        let out_idml = cli.convert_to_idml_in_sandbox(&p, &sandbox).await?;
                        println!("Converted sandbox IDML -> {}", out_idml.display());
                    }
                }
            }
        }
        Some(Commands::CraftAnything { action }) => {
            let bridge = CraftAnythingBridge::discover();
            match action {
                CraftAnythingCmd::Status { json } => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&bridge)?);
                    } else {
                        println!("{}", bridge.to_markdown());
                    }
                }
                CraftAnythingCmd::Commands => {
                    println!("{}", bridge.commands().await?);
                }
                CraftAnythingCmd::Doctor => {
                    println!("{}", bridge.doctor().await?);
                }
                CraftAnythingCmd::Compare {
                    before_png,
                    after_png,
                    json,
                } => {
                    let b = if before_png.is_absolute() {
                        before_png
                    } else {
                        cwd.join(before_png)
                    };
                    let a = if after_png.is_absolute() {
                        after_png
                    } else {
                        cwd.join(after_png)
                    };
                    let work_dir = sandbox.root().join("craft-anything-compare");
                    let rep = bridge.compare_web_pixels(&b, &a, &work_dir).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep)?);
                    } else {
                        println!(
                            "Pixel Compare (success={}):\n{}",
                            rep.success, rep.raw_output
                        );
                    }
                }
            }
        }
        Some(Commands::Tokencraft { action }) => {
            let client = TokenCraftClient::from_config(&cfg);
            match action {
                TokencraftCmd::Status { json } => {
                    let health = client.check_ready().await;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&health)?);
                    } else {
                        println!(
                            "TokenCraft ({}): ready={} | latency={}ms | detail={}",
                            health.root_url, health.ready, health.latency_ms, health.detail
                        );
                    }
                }
                TokencraftCmd::Catalog { json } => {
                    let entries = client.fetch_catalog().await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&entries)?);
                    } else {
                        for e in entries {
                            println!(
                                "  - {:<36} [{}] provider={}",
                                e.id,
                                e.modality.as_deref().unwrap_or("llm"),
                                e.provider.as_deref().unwrap_or("-")
                            );
                        }
                    }
                }
                TokencraftCmd::Quote {
                    model,
                    modality,
                    units,
                } => {
                    let quote = client.request_quote(&model, &modality, units).await?;
                    println!("{}", serde_json::to_string_pretty(&quote)?);
                }
            }
        }
        Some(Commands::Autocraft { action }) => {
            let bridge = AutoCraftBridge::discover();
            match action {
                AutocraftCmd::Status { json } => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&bridge)?);
                    } else {
                        println!("{}", bridge.to_markdown());
                        if let Ok(mirror) = bridge.inspect_mirror_summary().await {
                            println!(
                                "Mirror DB `{}`: valid_sqlite={} | size={} B | tables={}",
                                mirror.path.display(),
                                mirror.valid_sqlite_header,
                                mirror.size_bytes,
                                mirror.tables.len()
                            );
                        }
                    }
                }
                AutocraftCmd::Handoff { run_id } => {
                    let store = PipelineStore::new(cfg_mgr.project_dir.join("pipelines"));
                    let run = store.load(&run_id)?;
                    let gate_path = run.run_dir.join("06-verify-gate.json");
                    let checks: Vec<(String, bool)> = std::fs::read_to_string(&gate_path)
                        .ok()
                        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                        .and_then(|v| v["gate"]["checks"].as_array().cloned())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|c| {
                                    Some((c["command"].as_str()?.to_owned(), c["passed"].as_bool()?))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let artifacts = serde_json::json!({
                        "extract_md": run.run_dir.join("01-extract.md"),
                        "extract_json": run.run_dir.join("01-extract.json"),
                        "enrichment_md": run.run_dir.join("02-enrichment.md"),
                        "spec_md": run.run_dir.join("03-spec.md"),
                        "build_dir": run.run_dir.join("build"),
                        "verify_md": run.run_dir.join("05-verify.md"),
                        "verify_gate_json": gate_path,
                    });
                    let packet = AutoCraftBridge::build_handoff_packet(&AutoCraftHandoffInput {
                        pipeline_id: &run.id,
                        target: &run.target,
                        mode: run.mode.label(),
                        goal: &run.goal,
                        target_stack: &run.target_stack,
                        mechanical_checks: &checks,
                        artifacts,
                    });
                    let out_path = run.run_dir.join("06-autocraft-handoff.json");
                    std::fs::write(&out_path, serde_json::to_string_pretty(&packet)?)?;
                    println!("Emitted opt-in AutoCraft packet -> {}", out_path.display());
                }
            }
        }
    }

    Ok(())
}

async fn handle_cli_git(
    cwd: &std::path::Path,
    action: GitCmd,
    cfg: &AppConfig,
    env: &EnvironmentProbe,
    sandbox: &SandboxManager,
    registry: &ConnectorRegistry,
) -> Result<()> {
    match action {
        GitCmd::Status { json } => {
            let snap = crate::git::inspect_repo(cwd);
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                print!("{}", snap.format_status_report());
            }
        }
        GitCmd::Diff {
            staged,
            stat,
            range,
            path,
            raw,
        } => {
            let text = crate::git::git_diff(
                cwd,
                &crate::git::GitDiffOptions {
                    staged,
                    ref_a: range,
                    path,
                    stat_only: stat,
                    ..crate::git::GitDiffOptions::default()
                },
            )?;
            if text.trim().is_empty() {
                println!("(no diff changes)");
            } else if stat || raw {
                print!("{}", crate::git::render_diff_ansi(&text, cfg.ui.ascii_only));
            } else {
                let distilled = crate::git::distill_diff_for_llm(&text, 256_000, true);
                print!(
                    "{}",
                    crate::git::render_diff_ansi(&distilled.rendered, cfg.ui.ascii_only)
                );
            }
        }
        GitCmd::Log {
            limit,
            path,
            grep,
            range,
            json,
        } => {
            let commits = crate::git::git_log(
                cwd,
                limit,
                path.as_deref(),
                grep.as_deref(),
                range.as_deref(),
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&commits)?);
            } else {
                for c in commits {
                    let refs = if c.refs.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", c.refs)
                    };
                    println!(
                        "{} | {:14} | {:14} | {}{refs}",
                        c.short_hash,
                        c.relative_date,
                        c.author.chars().take(14).collect::<String>(),
                        c.subject
                    );
                }
            }
        }
        GitCmd::Show { rev, stat } => {
            let text = crate::git::git_show(cwd, &rev, None, stat)?;
            print!("{}", crate::git::render_diff_ansi(&text, cfg.ui.ascii_only));
        }
        GitCmd::Blame { path, start, end } => {
            let text = crate::git::git_blame(cwd, &path, start, end)?;
            print!("{text}");
        }
        GitCmd::Stage { paths, all } => {
            let msg = if all || paths.is_empty() {
                crate::git::git_stage_all(cwd)?
            } else {
                crate::git::git_stage(cwd, &paths)?
            };
            println!("{msg}");
        }
        GitCmd::Unstage { paths } => {
            let msg = crate::git::git_unstage(cwd, &paths)?;
            println!("{msg}");
        }
        GitCmd::Commit {
            message,
            allow_secrets,
        } => {
            let res = crate::git::git_commit(cwd, &message, allow_secrets, cfg)?;
            println!("Committed `{}` cleanly.\n{}", res.commit_hash, res.summary);
        }
        GitCmd::Scan { unstaged, json } => {
            let audit = crate::git::audit_repo_diff(cwd, !unstaged, cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&audit)?);
            } else {
                print!("{}", audit.format_summary());
            }
            if audit.should_block_commit() {
                return Err(crate::error::ReforgeError::ToolExecution {
                    tool: "git_scan".to_owned(),
                    message: "Diff security scan detected secret(s) or Trojan-Source BiDi character(s)."
                        .to_owned(),
                });
            }
        }
        GitCmd::Checkpoint { label } => {
            let ck = crate::git::git_checkpoint(cwd, label.as_deref())?;
            println!(
                "Checkpoint created: `{}` -> `{}` (dirty_snapshot={})",
                ck.ref_name, ck.commit_hash, ck.dirty_snapshot
            );
        }
        GitCmd::Review { staged, range, yes } => {
            let raw = if let Some(ref r) = range {
                crate::git::git_diff(
                    cwd,
                    &crate::git::GitDiffOptions {
                        ref_a: Some(r.clone()),
                        ..crate::git::GitDiffOptions::default()
                    },
                )?
            } else {
                let first = crate::git::git_diff(
                    cwd,
                    &crate::git::GitDiffOptions {
                        staged,
                        ..crate::git::GitDiffOptions::default()
                    },
                )?;
                if first.trim().is_empty() && !staged {
                    crate::git::git_diff(
                        cwd,
                        &crate::git::GitDiffOptions {
                            staged: true,
                            ..crate::git::GitDiffOptions::default()
                        },
                    )?
                } else {
                    first
                }
            };
            if raw.trim().is_empty() {
                println!("No diff changes to review.");
                return Ok(());
            }
            let distilled = crate::git::distill_diff_for_llm(&raw, 18_000, true);
            let audit = crate::git::scan_diff_security(&raw, cfg);
            let prompt = format!(
                "Perform a rigorous engineering & security review of this diff. Cite exact `file:line` with `[SEEN]` tags, identify bugs, security/DLP regressions, and performance issues.\n\nPre-scan: {}\n\n```diff\n{}\n```",
                if audit.should_block_commit() {
                    format!(
                        "BLOCKED ({} secret hit(s), BiDi={})",
                        audit.secret_hits, audit.has_trojan_source_bidi
                    )
                } else {
                    "CLEAN".to_owned()
                },
                distilled.rendered
            );
            run_headless_ask(cfg, env, sandbox, registry, prompt, None, Vec::new(), yes, false)
                .await?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_headless_ask(
    cfg: &AppConfig,
    env: &EnvironmentProbe,
    sandbox: &SandboxManager,
    registry: &ConnectorRegistry,
    prompt: String,
    file: Option<PathBuf>,
    extra_connectors: Vec<String>,
    auto_yes: bool,
    json_output: bool,
) -> Result<()> {
    let mut enabled = cfg.connectors.default_enabled.clone();
    for c in extra_connectors {
        enabled.insert(c);
    }

    let mut session = Session::new(
        cfg.active_provider.clone(),
        cfg.current_model(),
        cfg.agent.security_profile,
        enabled,
    );

    if !json_output && std::io::IsTerminal::is_terminal(&io::stderr()) {
        let meta = vec![
            format!(
                "Session: {}:{} | Profile: {}",
                cfg.active_provider,
                cfg.current_model(),
                cfg.agent.security_profile.label()
            ),
            format!(
                "Host: {} ({}) | Connectors: {} active",
                env.os,
                env.arch,
                session.enabled_connectors.len()
            ),
        ];
        eprintln!();
        eprint!(
            "{}",
            render_cli_session_banner(
                env!("CARGO_PKG_VERSION"),
                "CLI Reverse Engineering Session",
                &meta,
                cfg.ui.ascii_only,
            )
        );
        eprintln!();
    }

    let full_prompt = if let Some(ref fpath) = file {
        let triage = triage_file(fpath, cfg.re.max_preview_items)?;
        format!("{}\n\nUser request:\n{prompt}", triage.to_compact_markdown())
    } else {
        prompt
    };
    session.push_message(ChatMessage::user(full_prompt));

    let engine = AgentEngine::new();
    let (tx, mut rx) = mpsc::unbounded_channel::<AgentEvent>();
    let cancel = CancellationToken::new();

    let cfg_clone = cfg.clone();
    let env_clone = env.clone();
    let sandbox_clone = sandbox.clone();
    let reg_clone = registry.clone();
    let tx_clone = tx.clone();

    let handle = tokio::spawn(async move {
        engine
            .run_turn(
                session,
                &cfg_clone,
                &env_clone,
                &sandbox_clone,
                &reg_clone,
                tx_clone,
                cancel,
            )
            .await
    });

    while let Some(ev) = rx.recv().await {
        match ev {
            AgentEvent::TextDelta(chunk) if !json_output => {
                print!("{chunk}");
                let _ = io::stdout().flush();
            }
            AgentEvent::ToolStarted { name, args_summary } if !json_output => {
                eprintln!("\n[tool] {name} {args_summary}");
            }
            AgentEvent::SecurityAlert {
                source,
                risk,
                summary,
            } => {
                eprintln!("\n[SECURITY ALERT — {} in `{source}`] {summary}", risk.label());
            }
            AgentEvent::Notice(msg) if !json_output => {
                eprintln!("\n[notice] {msg}");
            }
            AgentEvent::ApprovalNeeded(req) => {
                // NEVER auto-approve via `--yes` if prompt-injection taint interlock escalated this action!
                let decision = if auto_yes && !req.taint_escalated {
                    ApprovalResponse::AllowOnce
                } else {
                    if req.taint_escalated {
                        eprintln!(
                            "\n[!! TAINT INTERLOCK — PROMPT INJECTION SUSPECTED !!] --yes auto-approve suspended!"
                        );
                    }
                    eprint!(
                        "\n[APPROVAL] {} ({}) reason={} args={}\nAllow? [y]es{} / [N]o: ",
                        req.tool_name,
                        req.risk.label(),
                        req.reason,
                        req.arguments_preview,
                        if req.taint_escalated {
                            ""
                        } else {
                            " / [a]ll pattern"
                        }
                    );
                    let _ = io::stderr().flush();
                    let mut line = String::new();
                    let _ = io::stdin().lock().read_line(&mut line);
                    match line.trim().to_ascii_lowercase().as_str() {
                        "y" | "yes" => ApprovalResponse::AllowOnce,
                        "a" | "all" if !req.taint_escalated => ApprovalResponse::AllowPattern,
                        _ => ApprovalResponse::Deny,
                    }
                };
                let _ = req.responder.send(decision);
            }
            AgentEvent::TurnComplete(final_session) => {
                if json_output {
                    println!("{}", serde_json::to_string_pretty(&final_session)?);
                } else {
                    println!();
                }
                break;
            }
            AgentEvent::Error(err) => {
                eprintln!("\n[ERROR] {err}");
                break;
            }
            _ => {}
        }
    }

    let _ = handle.await;
    Ok(())
}

/// Interactive prompt shown whenever deterministic pipeline classification is `Ambiguous`,
/// asking whether the user wants the environment-aware LLM to decide or prefers choosing manually.
async fn resolve_ambiguous_pipeline_interactively(
    target: &str,
    goal: &str,
    cls: &crate::pipeline::ClassificationResult,
    cfg: &AppConfig,
    env: &EnvironmentProbe,
    storage: &StorageSnapshot,
) -> Result<PipelineKind> {
    let mut out = io::stdout();
    let stdin = io::stdin();
    let mut reader = stdin.lock();

    writeln!(out, "\n==================================================================")?;
    writeln!(out, "  AMBIGUOUS TARGET — Deterministic Pipeline Classification Uncertain")?;
    writeln!(out, "==================================================================")?;
    writeln!(out, "  Target   : {target}")?;
    writeln!(out, "  Evidence : {}", cls.evidence.join(" ; "))?;
    writeln!(
        out,
        "  Default  : {} (`{}`)",
        cls.kind.blueprint().display_name,
        cls.kind.blueprint().slug
    )?;
    writeln!(out, "\n  How would you like to choose the pipeline?")?;
    writeln!(out, "    [1] Let the environment-aware LLM choose the optimal pipeline")?;
    writeln!(out, "    [2] Pick manually from all 14 Reforge pipeline archetypes")?;
    writeln!(out, "    [3] Keep heuristic default (`{}`)", cls.kind.blueprint().slug)?;
    write!(out, "  Choice [1/2/3]: ")?;
    out.flush()?;

    let mut line = String::new();
    reader.read_line(&mut line)?;
    match line.trim() {
        "1" => {
            writeln!(out, "  -> Asking environment-aware LLM to choose optimal pipeline...")?;
            out.flush()?;
            match ask_llm_to_choose_pipeline(target, goal, cls, cfg, env, storage).await {
                Ok((chosen, reason)) => {
                    writeln!(
                        out,
                        "  -> LLM selected `{}` ({}): {reason}",
                        chosen.blueprint().slug,
                        chosen.blueprint().display_name
                    )?;
                    Ok(chosen)
                }
                Err(err) => {
                    writeln!(
                        out,
                        "  -> LLM selection unavailable ({err}); falling back to manual/default."
                    )?;
                    Ok(cls.kind)
                }
            }
        }
        "2" => {
            writeln!(out, "\n  Available Pipelines:")?;
            for (idx, k) in PipelineKind::ALL.iter().enumerate() {
                let bp = k.blueprint();
                writeln!(out, "    {:>2}. {:<24} — {}", idx + 1, bp.slug, bp.display_name)?;
            }
            write!(out, "  Enter number (1-{}): ", PipelineKind::ALL.len())?;
            out.flush()?;
            line.clear();
            reader.read_line(&mut line)?;
            if let Ok(num) = line.trim().parse::<usize>()
                && (1..=PipelineKind::ALL.len()).contains(&num)
            {
                return Ok(PipelineKind::ALL[num - 1]);
            }
            Ok(cls.kind)
        }
        _ => Ok(cls.kind),
    }
}
