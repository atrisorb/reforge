//! Command-line argument parsing (`clap`) and headless subcommand execution.

use crate::agent::{AgentEngine, AgentEvent, ApprovalResponse};
use crate::awareness::format_awareness_summary;
use crate::config::{AppConfig, ConfigManager, ConfigScope, SecurityProfile};
use crate::connectors::{ConnectorRegistry, ConversionAction};
use crate::error::Result;
use crate::re::{EnvironmentProbe, SandboxManager, extract_strings, hexdump_slice, triage_file};
use crate::session::{ChatMessage, Session};
use crate::setup::run_interactive_setup;
use crate::tui::run_tui;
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
