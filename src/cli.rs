//! Command-line argument parsing (`clap`) and headless subcommand execution.

use crate::agent::{AgentEngine, AgentEvent, ApprovalResponse};
use crate::awareness::format_awareness_summary;
use crate::config::{AppConfig, ConfigManager, ConfigScope, SecurityProfile};
use crate::connectors::{ConnectorRegistry, ConversionAction};
use crate::error::Result;
use crate::integrations::{Context7Client, DriftwatchBridge};
use crate::pipeline::{
    PipelineMode, PipelineOptions, PipelineStage, PipelineStore, execute_pipeline,
};
use crate::re::{EnvironmentProbe, SandboxManager, extract_strings, hexdump_slice, triage_file};
use crate::session::{ChatMessage, Session};
use crate::setup::run_interactive_setup;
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
    /// Override active LLM provider ID (e.g. openai, anthropic, gemini, openrouter, ollama).
    #[arg(long, global = true)]
    pub provider: Option<String>,

    /// Override active model name.
    #[arg(long, global = true)]
    pub model: Option<String>,

    /// Override theme slug (obsidian, catppuccin, nord, solarized, high-contrast-dark, high-contrast-light, colorblind-safe, monochrome).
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
    /// Structured 6-stage RE pipeline: Ingest -> Extract -> Enrich -> Spec -> Build -> Verify + AutoCraft Handoff.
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
        /// Library/framework name (e.g. 'tokio', 'electron', 'next.js 15').
        library: String,
        /// Focused single-concept query.
        concept: String,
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
    /// Run a new structured 6-stage RE pipeline against a file, directory, or URL.
    Run {
        /// Target file, directory, or http(s) URL.
        target: String,
        /// Objective for spec/build synthesis.
        #[arg(short, long, default_value = "Understand architecture, contracts, and produce clean-room spec")]
        goal: String,
        /// Clean-room behavioral mode vs deep internal analysis mode.
        #[arg(long, value_enum, default_value_t = CliPipelineMode::CleanRoom)]
        mode: CliPipelineMode,
        /// Target stack for clean-room build (rust, typescript, python, go).
        #[arg(long, default_value = "rust")]
        stack: String,
        /// Stop after this stage.
        #[arg(long, value_enum, default_value_t = CliPipelineStage::Verify)]
        through: CliPipelineStage,
        /// Enable Playwright browser capture for web URL targets.
        #[arg(long)]
        playwright: bool,
        /// Run deterministic offline stages only (skip network Context7/Driftwatch and LLM synthesis).
        #[arg(long)]
        offline: bool,
    },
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
            let sess = Session::new(
                cfg.active_provider.clone(),
                cfg.current_model(),
                cfg.agent.security_profile,
                cfg.connectors.default_enabled.clone(),
            );
            println!("=== REFORGE DOCTOR ===\n");
            println!(
                "{}",
                format_awareness_summary(&cfg, &env, &sandbox, &registry, &sess)
            );
            println!("User Config   : {}", cfg_mgr.config_path(ConfigScope::User).display());
            println!("Project Config: {}", cfg_mgr.config_path(ConfigScope::Project).display());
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
            println!("  - ArtCraft Suite      : TokenCraft preset + AutoCraft handoff + acadrust/indd-utils routing + craft-extensions converter");
            println!("\nMissing Optional RE Tools (run `reforge setup` to install one-by-one):");
            for t in env.missing_tools() {
                println!(
                    "  - {:<16} ({:<14}) -> {}",
                    t.id,
                    t.category,
                    t.install_command
                        .as_deref()
                        .unwrap_or("manual install / native fallback ready")
                );
            }
        }
        Some(Commands::Pipeline { action }) => {
            let store = PipelineStore::new(cfg_mgr.project_dir.join("pipelines"));
            match action {
                PipelineCmd::Run {
                    target,
                    goal,
                    mode,
                    stack,
                    through,
                    playwright,
                    offline,
                } => {
                    let opts = PipelineOptions {
                        target,
                        goal,
                        mode: mode.into(),
                        target_stack: stack,
                        through: through.into(),
                        use_playwright: playwright,
                        enable_network_enrichment: !offline,
                        offline_deterministic_only: offline,
                    };
                    let mut run = store.create_run(&opts);
                    execute_pipeline(
                        &store,
                        &mut run,
                        opts.through,
                        opts.enable_network_enrichment,
                        opts.offline_deterministic_only,
                        &cfg,
                        &env,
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
                        println!("{:<25} {:<11} {:<10} TARGET", "RUN ID", "MODE", "STACK");
                        println!("{}", "-".repeat(78));
                        for r in runs {
                            println!(
                                "{:<25} {:<11} {:<10} {}",
                                r.id,
                                r.mode.label(),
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
                    execute_pipeline(
                        &store,
                        &mut run,
                        through.into(),
                        !offline,
                        offline,
                        &cfg,
                        &env,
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
                let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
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
            AgentEvent::ApprovalNeeded(req) => {
                let decision = if auto_yes {
                    ApprovalResponse::AllowOnce
                } else {
                    eprint!(
                        "\n[APPROVAL] {} ({}) args={}\nAllow? [y]es / [a]ll pattern / [N]o: ",
                        req.tool_name,
                        req.risk.label(),
                        req.arguments_preview
                    );
                    let _ = io::stderr().flush();
                    let mut line = String::new();
                    let _ = io::stdin().lock().read_line(&mut line);
                    match line.trim().to_ascii_lowercase().as_str() {
                        "y" | "yes" => ApprovalResponse::AllowOnce,
                        "a" | "all" => ApprovalResponse::AllowPattern,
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
